//! T292: TUN data-plane stand - epoll path vs the io_uring fast path of
//! `svwin_transport::uring`, on one and four queues.
//!
//! Needs `CAP_NET_ADMIN` for the TUN and the dummy route; run it in a
//! throwaway network namespace:
//!
//! ```bash
//! cargo build --release -p svwin-bench --example tun_uring_dataplane
//! unshare -Urn ./target/release/examples/tun_uring_dataplane --queues 4 --runs 3
//! ```
//!
//! RX: a UDP generator feeds the TUN (one socket per queue, distinct source
//! ports, so the kernel's flow hash spreads them), each queue is read by one
//! worker. TX: each queue worker writes IP packets that a dummy route
//! swallows. Both paths use the same worker code; only the device differs
//! (`TunPacketDevice` versus `UringTun`).
//!
//! One `RESULT` line per run carries MiB/s, pps, TUN-side syscalls, CPU per
//! packet and p50/p99 packet latency; the last lines are the medians.

use std::io;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use svwin_transport::tun::{RawTunFd, TunPacketDevice, open_multi_queue_with};
use svwin_transport::uring::UringTun;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const MTU: usize = 1500;
const HEADROOM: usize = 64;
const SLOT: usize = MTU + HEADROOM;
const UDP_PAYLOAD: usize = 1400;
const UDP_OVERHEAD: usize = 28;
const TUN_ADDR: &str = "10.97.0.1/24";
const TUN_PEER: [u8; 4] = [10, 97, 0, 2];
const TX_DST: [u8; 4] = [10, 99, 0, 1];
const TX_SUBNET: &str = "10.99.0.0/24";
const PORT: u16 = 9999;
/// Generator stays at most this many bytes ahead of the readers.
const WINDOW: u64 = 16 * 1024 * 1024;
/// Idle read timeout: lets a worker notice the end of the run.
const IDLE: Duration = Duration::from_millis(5);

fn main() -> io::Result<()> {
    let args = Args::parse();
    let mut queue_counts = vec![1usize];
    if args.queues != 1 {
        queue_counts.push(args.queues);
    }
    println!(
        "INFO queues={queue_counts:?} mib={} runs={}",
        args.mib, args.runs
    );
    let _dummy = Dummy::create("svwd")?;
    for queues_n in queue_counts {
        let name = format!("svwq{}", std::process::id() % 10_000);
        // A TUN per queue count: RX spreads flows over *all* queues of the
        // interface, so a 1-queue measurement needs a 1-queue TUN.
        let tun = open_multi_queue_with(&name, queues_n, false)?;
        let name = tun.name().to_owned();
        ip(&["addr", "add", TUN_ADDR, "dev", &name])?;
        ip(&["link", "set", "mtu", &MTU.to_string(), "dev", &name])?;
        ip(&["link", "set", "txqueuelen", "20000", "dev", &name])?;
        ip(&["link", "set", &name, "up"])?;
        let queues: Vec<RawTunFd> = tun.into_parts().1;
        for dir in [Dir::Rx, Dir::Tx] {
            for path in [Path::Tokio, Path::Uring] {
                let mut rows = Vec::new();
                for run in 0..args.runs {
                    let row = run_case(&queues, path, dir, args.mib)?;
                    println!("{} run={run}", row.line());
                    rows.push(row);
                }
                println!("{}", Row::median(&rows));
            }
        }
        drop(queues);
        let _ = Command::new("ip").args(["link", "del", &name]).status();
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Arguments
// ---------------------------------------------------------------------------

struct Args {
    queues: usize,
    mib: u64,
    runs: usize,
}

impl Args {
    fn parse() -> Self {
        let mut args = Self {
            queues: 4,
            mib: 100,
            runs: 3,
        };
        let mut it = std::env::args().skip(1);
        while let Some(arg) = it.next() {
            match arg.as_str() {
                "--queues" => {
                    args.queues = it.next().and_then(|v| v.parse().ok()).expect("--queues")
                }
                "--mib" => args.mib = it.next().and_then(|v| v.parse().ok()).expect("--mib"),
                "--runs" => args.runs = it.next().and_then(|v| v.parse().ok()).expect("--runs"),
                other => panic!("unknown argument {other}"),
            }
        }
        args.queues = args.queues.max(1);
        args
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Dir {
    Rx,
    Tx,
}

impl Dir {
    fn name(self) -> &'static str {
        match self {
            Self::Rx => "rx",
            Self::Tx => "tx",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Path {
    Tokio,
    Uring,
}

impl Path {
    fn name(self) -> &'static str {
        match self {
            Self::Tokio => "tokio",
            Self::Uring => "uring",
        }
    }
}

// ---------------------------------------------------------------------------
// Devices
// ---------------------------------------------------------------------------

enum Device {
    Tokio(TunPacketDevice),
    Uring(Box<UringTun>),
}

impl Device {
    fn new(fd: RawTunFd, path: Path) -> io::Result<Self> {
        match path {
            Path::Tokio => Ok(Self::Tokio(TunPacketDevice::new(fd, MTU, HEADROOM)?)),
            Path::Uring => Ok(Self::Uring(Box::new(UringTun::new(
                fd, SLOT, MTU, HEADROOM,
            )?))),
        }
    }

    /// TUN-side syscalls: readv/writev attempts, or ring `io_uring_enter`.
    fn syscalls(&self) -> u64 {
        match self {
            Self::Tokio(device) => {
                let stats = device.stats();
                stats.read_syscalls + stats.write_syscalls
            }
            Self::Uring(device) => {
                let stats = device.stats();
                stats.rx_enters + stats.tx_enters
            }
        }
    }

    async fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Tokio(device) => device.read(buf).await,
            Self::Uring(device) => device.read(buf).await,
        }
    }

    async fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        match self {
            Self::Tokio(device) => device.write_all(buf).await,
            Self::Uring(device) => device.write_all(buf).await,
        }
    }

    async fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Tokio(device) => device.flush().await,
            Self::Uring(device) => device.flush().await,
        }
    }
}

// ---------------------------------------------------------------------------
// Measurement
// ---------------------------------------------------------------------------

#[derive(Clone, Default)]
struct Stats {
    bytes: u64,
    packets: u64,
    syscalls: u64,
    latencies_ns: Vec<u64>,
}

impl Stats {
    fn merge(&mut self, other: Stats) {
        self.bytes += other.bytes;
        self.packets += other.packets;
        self.syscalls += other.syscalls;
        self.latencies_ns.extend(other.latencies_ns);
    }
}

struct Row {
    case: String,
    wall: Duration,
    cpu: Duration,
    stats: Stats,
}

impl Row {
    fn line(&self) -> String {
        let mut lat = self.stats.latencies_ns.clone();
        lat.sort_unstable();
        let mib_s = mib_per_sec(self.stats.bytes, self.wall);
        let pps = self.stats.packets as f64 / self.wall.as_secs_f64();
        let cpu_us = self.cpu.as_secs_f64() * 1e6 / self.stats.packets.max(1) as f64;
        let sys_per_packet = self.stats.syscalls as f64 / self.stats.packets.max(1) as f64;
        format!(
            "RESULT case={} mib_s={mib_s:.1} pps={pps:.0} syscalls={} sys_per_packet={sys_per_packet:.3} \
             cpu_us_per_packet={cpu_us:.2} p50_us={:.1} p99_us={:.1}",
            self.case,
            self.stats.syscalls,
            percentile(&lat, 0.50) as f64 / 1000.0,
            percentile(&lat, 0.99) as f64 / 1000.0,
        )
    }

    /// Median MiB/s over the runs, with the other columns from that run.
    fn median(rows: &[Row]) -> String {
        let mut sorted: Vec<&Row> = rows.iter().collect();
        sorted.sort_by(|a, b| {
            mib_per_sec(a.stats.bytes, a.wall)
                .partial_cmp(&mib_per_sec(b.stats.bytes, b.wall))
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        let mid = sorted[sorted.len() / 2];
        let mut lat = mid.stats.latencies_ns.clone();
        lat.sort_unstable();
        format!(
            "MEDIAN case={} mib_s={:.1} pps={:.0} sys_per_packet={:.3} cpu_us_per_packet={:.2} p50_us={:.1} p99_us={:.1}",
            mid.case,
            mib_per_sec(mid.stats.bytes, mid.wall),
            mid.stats.packets as f64 / mid.wall.as_secs_f64(),
            mid.stats.syscalls as f64 / mid.stats.packets.max(1) as f64,
            mid.cpu.as_secs_f64() * 1e6 / mid.stats.packets.max(1) as f64,
            percentile(&lat, 0.50) as f64 / 1000.0,
            percentile(&lat, 0.99) as f64 / 1000.0,
        )
    }
}

fn mib_per_sec(bytes: u64, time: Duration) -> f64 {
    if time.is_zero() {
        return 0.0;
    }
    bytes as f64 / (1024.0 * 1024.0) / time.as_secs_f64()
}

fn percentile(sorted: &[u64], p: f64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = ((sorted.len() - 1) as f64 * p).round() as usize;
    sorted[idx]
}

fn cpu_time() -> Duration {
    // SAFETY: `usage` is a valid writable `rusage`; RUSAGE_SELF is always
    // defined.
    let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
    // SAFETY: as above.
    let rc = unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut usage) };
    assert_eq!(rc, 0);
    let tv = |time: libc::timeval| Duration::new(time.tv_sec as u64, time.tv_usec as u32 * 1000);
    tv(usage.ru_utime) + tv(usage.ru_stime)
}

fn push_latency(stats: &mut Stats, elapsed: Duration, packets: u64) {
    if packets == 0 {
        return;
    }
    stats.latencies_ns.push(elapsed.as_nanos() as u64 / packets);
}

// ---------------------------------------------------------------------------
// One case
// ---------------------------------------------------------------------------

fn run_case(queues: &[RawTunFd], path: Path, dir: Dir, mib: u64) -> io::Result<Row> {
    let target = mib * 1024 * 1024;
    let read = Arc::new(AtomicU64::new(0));
    let done = Arc::new(AtomicBool::new(false));
    let cpu0 = cpu_time();
    let start = Instant::now();
    let results: Vec<Stats> = match dir {
        Dir::Rx => run_rx(queues, path, target, &read, &done)?,
        Dir::Tx => run_tx(queues, path, target)?,
    };
    let wall = start.elapsed();
    let cpu = cpu_time() - cpu0;
    let mut stats = Stats::default();
    for result in results {
        stats.merge(result);
    }
    Ok(Row {
        case: format!("{}-{}-q{}", dir.name(), path.name(), queues.len()),
        wall,
        cpu,
        stats,
    })
}

/// RX: the generator fills the TUN, one worker per queue reads it.
fn run_rx(
    queues: &[RawTunFd],
    path: Path,
    target: u64,
    read: &Arc<AtomicU64>,
    done: &Arc<AtomicBool>,
) -> io::Result<Vec<Stats>> {
    std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for fd in queues {
            let dup = RawTunFd::duplicate_fd(fd.as_raw_fd())?;
            let read = Arc::clone(read);
            let done = Arc::clone(done);
            handles.push(scope.spawn(move || -> io::Result<Stats> {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()?;
                runtime.block_on(async move {
                    let mut device = Device::new(dup, path)?;
                    let mut scratch = vec![0u8; SLOT];
                    let mut stats = Stats::default();
                    let mut ops = 0u64;
                    loop {
                        let t0 = Instant::now();
                        match tokio::time::timeout(IDLE, device.read(&mut scratch)).await {
                            Ok(Ok(n)) => {
                                let elapsed = t0.elapsed();
                                ops += 1;
                                stats.bytes += n as u64;
                                stats.packets += 1;
                                push_latency(&mut stats, elapsed, 1);
                                if read.fetch_add(n as u64, Ordering::Relaxed) + n as u64 >= target
                                {
                                    done.store(true, Ordering::Release);
                                    break;
                                }
                            }
                            Ok(Err(error)) => return Err(error),
                            Err(_timeout) => {
                                if done.load(Ordering::Acquire) {
                                    break;
                                }
                            }
                        }
                    }
                    stats.syscalls = device.syscalls();
                    eprintln!("NOTE queue read {} bytes in {ops} ops", stats.bytes);
                    if let Device::Uring(uring) = &device
                        && let Some(reason) = uring.degrade_reason()
                    {
                        eprintln!("WARN uring degraded: {reason}");
                    }
                    Ok(stats)
                })
            }));
        }

        // Generator: several sockets per queue (distinct flows, so the
        // kernel's flow hash spreads them), throttled to a window ahead of
        // the readers.
        let flows = (queues.len() * 4).max(4);
        let sockets: Vec<std::net::UdpSocket> = (0..flows)
            .map(|_| std::net::UdpSocket::bind("0.0.0.0:0"))
            .collect::<Result<_, _>>()?;
        let dst = std::net::SocketAddrV4::new(TUN_PEER.into(), PORT);
        let payload = [0x5au8; UDP_PAYLOAD];
        let mut generated = 0u64;
        let mut turn = 0usize;
        while generated < target && !done.load(Ordering::Acquire) {
            if generated.saturating_sub(read.load(Ordering::Relaxed)) >= WINDOW {
                std::hint::spin_loop();
                continue;
            }
            let socket = &sockets[turn % sockets.len()];
            turn += 1;
            socket.send_to(&payload, dst)?;
            generated += UDP_PAYLOAD as u64;
        }
        // The readers stop at `target`; a dropped packet would leave them
        // waiting forever, so the wait is bounded and the shortfall reported.
        let deadline = Instant::now() + Duration::from_secs(10);
        while !done.load(Ordering::Acquire) && Instant::now() < deadline {
            std::hint::spin_loop();
        }
        if !done.load(Ordering::Acquire) {
            eprintln!(
                "WARN rx short: read={} of {target} (packets dropped?)",
                read.load(Ordering::Relaxed)
            );
            done.store(true, Ordering::Release);
        }

        let mut results = Vec::new();
        for handle in handles {
            results.push(handle.join().expect("worker panicked")?);
        }
        Ok(results)
    })
}

/// TX: one worker per queue writes IP packets routed to the dummy device.
fn run_tx(queues: &[RawTunFd], path: Path, target: u64) -> io::Result<Vec<Stats>> {
    let per_queue = target / queues.len() as u64;
    std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for fd in queues {
            let dup = RawTunFd::duplicate_fd(fd.as_raw_fd())?;
            handles.push(scope.spawn(move || -> io::Result<Stats> {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()?;
                runtime.block_on(async move {
                    let mut device = Device::new(dup, path)?;
                    let packet = tx_udp_packet();
                    let mut stats = Stats::default();
                    const BATCH: usize = 32;
                    while stats.bytes < per_queue {
                        let n = BATCH
                            .min(((per_queue - stats.bytes) / packet.len() as u64).max(1) as usize);
                        let t0 = Instant::now();
                        for _ in 0..n {
                            device.write_all(&packet).await?;
                        }
                        device.flush().await?;
                        let elapsed = t0.elapsed();
                        stats.bytes += (n * packet.len()) as u64;
                        stats.packets += n as u64;
                        push_latency(&mut stats, elapsed, n as u64);
                    }
                    stats.syscalls = device.syscalls();
                    if let Device::Uring(uring) = &device
                        && let Some(reason) = uring.degrade_reason()
                    {
                        eprintln!("WARN uring degraded: {reason}");
                    }
                    Ok(stats)
                })
            }));
        }
        let mut results = Vec::new();
        for handle in handles {
            results.push(handle.join().expect("worker panicked")?);
        }
        Ok(results)
    })
}

// ---------------------------------------------------------------------------
// TUN helpers
// ---------------------------------------------------------------------------

struct Dummy {
    name: String,
}

impl Dummy {
    fn create(prefix: &str) -> io::Result<Self> {
        let name = format!("{prefix}{}", std::process::id() % 10_000);
        ip(&["link", "add", &name, "type", "dummy"])?;
        ip(&["link", "set", &name, "up"])?;
        ip(&["route", "add", TX_SUBNET, "dev", &name])?;
        std::fs::write("/proc/sys/net/ipv4/ip_forward", "1")?;
        Ok(Self { name })
    }
}

impl Drop for Dummy {
    fn drop(&mut self) {
        let _ = Command::new("ip")
            .args(["link", "del", &self.name])
            .status();
    }
}

fn ip(args: &[&str]) -> io::Result<()> {
    let status = Command::new("ip").args(args).status()?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!("ip {} failed", args.join(" "))))
    }
}

fn checksum(data: &[u8], mut sum: u32) -> u16 {
    let mut rest = data;
    while let [a, b, tail @ ..] = rest {
        sum += u32::from(u16::from_be_bytes([*a, *b]));
        rest = tail;
    }
    if let [last] = rest {
        sum += u32::from(*last) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// One IPv4/UDP packet written into the TUN (checksum 0 = none, valid for
/// IPv4; the kernel only validates the IP header).
fn tx_udp_packet() -> Vec<u8> {
    let total = UDP_OVERHEAD + UDP_PAYLOAD;
    let mut p = vec![0x33u8; total];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    p[4..6].copy_from_slice(&1u16.to_be_bytes());
    p[8] = 64;
    p[9] = 17;
    p[12..16].copy_from_slice(&TUN_PEER);
    p[16..20].copy_from_slice(&TX_DST);
    let ip = checksum(&p[..20], 0);
    p[10..12].copy_from_slice(&ip.to_be_bytes());
    p[20..22].copy_from_slice(&50000u16.to_be_bytes());
    p[22..24].copy_from_slice(&PORT.to_be_bytes());
    p[24..26].copy_from_slice(&((8 + UDP_PAYLOAD) as u16).to_be_bytes());
    p
}
