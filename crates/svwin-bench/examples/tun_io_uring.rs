//! T248: io_uring batch read/write PoC for the TUN path.
//!
//! This is a stand-alone stand, not a production path: the production data
//! plane keeps its blocking TUN threads and the tokio adapters in
//! `svwin-transport::tun`. The example only answers whether batching TUN
//! reads/writes through one io_uring ring is worth an integration.
//!
//! Two modes:
//!
//! * `--self-test` (default, no privileges): batched read/write over a
//!   datagram socketpair, plus the compatibility checks an integration needs:
//!   ring availability and the fallback decision, timeout + cancellation, and
//!   descriptor close while a request is in flight.
//! * `--bench` (needs `CAP_NET_ADMIN`, e.g. `unshare -Urn`): creates its own
//!   TUN interface `svwt<pid>` and compares the current tokio per-packet path
//!   (`TunPacketDevice` / `GsoDevice` + `read`/`write_all`) with the io_uring
//!   batch path on the same device:
//!   - RX: a UDP socket sends to the TUN peer address, the TUN fd is read;
//!   - TX: IP packets are written to the TUN and routed to a throwaway dummy
//!     interface, so the write side is measured without a user-space drain.
//!
//!   `--gso on` switches the TUN to `IFF_VNET_HDR` + `TUNSETOFFLOAD`. RX then
//!   generates `UDP_SEGMENT` bursts and TX writes coalesced TCPv4 TSO
//!   super-packets through the same `TxBatch` framing the production GSO path
//!   uses.
//!
//! Nothing touches the machine's real tunnel: the TUN and the dummy device
//! live in the caller's (throwaway) network namespace and are deleted on drop.
//!
//! ```bash
//! # no root needed
//! cargo run -p svwin-bench --example tun_io_uring
//! # benchmark (release build; inside a throwaway namespace)
//! unshare -Urn cargo run --release -p svwin-bench --example tun_io_uring -- \
//!     --bench --path uring --dir rx --gso off
//! ```
//!
//! One `RESULT` line per run carries the numbers; the medians are printed in
//! the final table. `docs/bench/io-uring.md` records the measured matrix.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::process::Command;
use std::time::{Duration, Instant};

use io_uring::{IoUring, opcode, types};
use svwin_transport::gso::{self, GsoDevice, TxBatch, VNET_HDR_LEN};
use svwin_transport::tun::{RawTunFd, RawTunIo, TunPacketDevice};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// IP MTU of the stand's TUN.
const MTU: usize = 1500;
/// UDP payload of one plain packet (IP total = 1400 + 28).
const UDP_PAYLOAD: usize = 1400;
/// IP header + UDP header.
const UDP_OVERHEAD: usize = 28;
/// IP header + TCP header.
const TCP_OVERHEAD: usize = 40;
/// TCP payload of one segment fed to the GSO coalescer.
const TCP_PAYLOAD: usize = 1400;
/// Segments per GSO burst / super-packet.
const SEGMENTS: usize = 46;
/// Address of the TUN in the stand's namespace.
const TUN_ADDR: &str = "10.97.0.1/24";
/// Peer address routed into the TUN (RX generator destination).
const TUN_PEER: [u8; 4] = [10, 97, 0, 2];
/// TX destination routed to the dummy device (never delivered locally).
const TX_DST: [u8; 4] = [10, 99, 0, 1];
/// Subnet of the dummy route.
const TX_SUBNET: &str = "10.99.0.0/24";
/// UDP port of the RX generator.
const PORT: u16 = 9999;
/// `user_data` of the timeout request in the self-test.
const TIMEOUT_TAG: u64 = u64::MAX;

fn main() -> io::Result<()> {
    let args = Args::parse();
    match args.mode {
        Mode::SelfTest => self_test(),
        Mode::Bench => bench(&args),
    }
}

// ---------------------------------------------------------------------------
// Arguments
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    SelfTest,
    Bench,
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

struct Args {
    mode: Mode,
    path: Path,
    dir: Dir,
    gso: bool,
    batch: usize,
    mib: usize,
    conns: usize,
    runs: usize,
}

impl Default for Args {
    fn default() -> Self {
        Self {
            mode: Mode::SelfTest,
            path: Path::Uring,
            dir: Dir::Rx,
            gso: false,
            batch: 64,
            mib: 100,
            conns: 10_000,
            runs: 3,
        }
    }
}

impl Args {
    fn parse() -> Self {
        let mut args = Self::default();
        let mut it = std::env::args().skip(1);
        while let Some(arg) = it.next() {
            let mut value = || it.next().unwrap_or_else(|| panic!("{arg} needs a value"));
            match arg.as_str() {
                "--self-test" => args.mode = Mode::SelfTest,
                "--bench" => args.mode = Mode::Bench,
                "--path" => {
                    args.path = match value().as_str() {
                        "tokio" => Path::Tokio,
                        "uring" => Path::Uring,
                        other => panic!("unknown path {other}"),
                    }
                }
                "--dir" => {
                    args.dir = match value().as_str() {
                        "rx" => Dir::Rx,
                        "tx" => Dir::Tx,
                        other => panic!("unknown direction {other}"),
                    }
                }
                "--gso" => {
                    args.gso = match value().as_str() {
                        "on" => true,
                        "off" => false,
                        other => panic!("unknown gso mode {other}"),
                    }
                }
                "--batch" => args.batch = value().parse().expect("batch"),
                "--mib" => args.mib = value().parse().expect("mib"),
                "--conns" => args.conns = value().parse().expect("conns"),
                "--runs" => args.runs = value().parse().expect("runs"),
                "--help" | "-h" => {
                    println!(
                        "tun_io_uring [--self-test | --bench [--path tokio|uring] \
                         [--dir rx|tx] [--gso on|off] [--batch N] [--mib N] \
                         [--conns N] [--runs N]]"
                    );
                    std::process::exit(0);
                }
                other => panic!("unknown argument {other}"),
            }
        }
        args
    }
}

// ---------------------------------------------------------------------------
// io_uring primitives
// ---------------------------------------------------------------------------

/// Opens a ring, or reports why the platform cannot (kernel < 5.1, seccomp,
/// `kernel.io_uring_disabled`, ...).
fn open_ring(entries: u32) -> io::Result<IoUring> {
    IoUring::new(entries)
}

/// Which I/O path an integration should use given ring availability.
///
/// This is the fallback rule an integration would encode: no ring (old
/// kernel, seccomp, disabled sysctl) means keep the existing tokio/blocking
/// path, never fail the tunnel.
fn pick_path(ring_available: bool) -> Path {
    if ring_available {
        Path::Uring
    } else {
        Path::Tokio
    }
}

/// Pushes `entry` into the submission queue.
///
/// # Safety
///
/// The buffers referenced by `entry` must stay alive and unmoved until its
/// completion is reaped (the lifetime contract of the `io_uring` crate).
unsafe fn push(ring: &mut IoUring, entry: io_uring::squeue::Entry) {
    // SAFETY: the caller upholds the buffer lifetime contract.
    unsafe {
        ring.submission()
            .push(&entry)
            .expect("ring is large enough")
    };
}

/// Submits the queued entries and waits for `want` completions.
fn submit_wait(ring: &mut IoUring, want: usize) -> io::Result<()> {
    loop {
        match ring.submit_and_wait(want) {
            Ok(0) if ring.completion().is_empty() => continue,
            Ok(_) => return Ok(()),
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
}

/// Drains the completion queue, yielding `(user_data, result)` pairs.
fn completions(ring: &mut IoUring) -> impl Iterator<Item = (u64, i32)> + '_ {
    ring.completion().map(|cqe| (cqe.user_data(), cqe.result()))
}

// ---------------------------------------------------------------------------
// Self-test: no privileges, socketpair only
// ---------------------------------------------------------------------------

fn dgram_pair() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0 as RawFd; 2];
    // SAFETY: `fds` has room for two descriptors and the call fills them on
    // success.
    let rc = unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
            0,
            fds.as_mut_ptr(),
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fresh descriptors owned by this function.
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

fn self_test() -> io::Result<()> {
    match open_ring(128) {
        Ok(ring) => {
            drop(ring);
            println!(
                "SELFTEST ring=available fallback={}",
                pick_path(true).name()
            );
        }
        Err(err) => {
            println!(
                "SELFTEST ring=unavailable ({err}) fallback={}",
                pick_path(false).name()
            );
            return Ok(());
        }
    }

    self_test_batch_roundtrip()?;
    self_test_timeout_cancel()?;
    self_test_close_keeps_request_alive()?;
    println!("SELFTEST ok");
    Ok(())
}

/// 64 writes and 64 reads submitted as one batch each, over a datagram
/// socketpair: every datagram arrives intact and in order.
fn self_test_batch_roundtrip() -> io::Result<()> {
    const N: usize = 64;
    let (ours, peer) = dgram_pair()?;
    let ours = RawTunFd::from_owned(ours);
    let fd = ours.as_raw_fd();
    let mut ring = open_ring((2 * N) as u32)?;
    let wbufs: Vec<Vec<u8>> = (0..N).map(|i| vec![i as u8; 64 + i]).collect();
    let mut rbufs: Vec<Vec<u8>> = (0..N).map(|_| vec![0u8; 256]).collect();

    for (i, buf) in wbufs.iter().enumerate() {
        let entry = opcode::Write::new(types::Fd(fd), buf.as_ptr(), buf.len() as u32)
            .build()
            .user_data(i as u64);
        // SAFETY: `wbufs` outlives the ring and is not touched until the
        // completions are reaped below.
        unsafe { push(&mut ring, entry) };
    }
    submit_wait(&mut ring, N)?;
    let mut written = 0;
    for (tag, result) in completions(&mut ring) {
        assert_eq!(result as usize, wbufs[tag as usize].len(), "write {tag}");
        written += 1;
    }
    assert_eq!(written, N);

    for (i, buf) in rbufs.iter_mut().enumerate() {
        // The peer end reads what the writes above queued.
        let entry = opcode::Read::new(
            types::Fd(peer.as_raw_fd()),
            buf.as_mut_ptr(),
            buf.len() as u32,
        )
        .build()
        .user_data(i as u64);
        // SAFETY: `rbufs` outlives the ring and is not touched until the
        // completions are reaped below.
        unsafe { push(&mut ring, entry) };
    }
    submit_wait(&mut ring, N)?;
    let mut read = 0;
    for (tag, result) in completions(&mut ring) {
        let i = tag as usize;
        assert_eq!(result as usize, wbufs[i].len(), "read {i}");
        assert_eq!(&rbufs[i][..wbufs[i].len()], &wbufs[i][..], "datagram {i}");
        read += 1;
    }
    assert_eq!(read, N);
    drop(peer);
    println!("SELFTEST batch_roundtrip=ok reads={N} writes={N}");
    Ok(())
}

/// A timeout wakes the loop, then `AsyncCancel` stops every pending read:
/// all requests complete (with `-ECANCELED`) before their buffers are freed.
fn self_test_timeout_cancel() -> io::Result<()> {
    const N: usize = 64;
    let (ours, _peer) = dgram_pair()?;
    let ours = RawTunFd::from_owned(ours);
    let fd = ours.as_raw_fd();
    let mut ring = open_ring((2 * N + 2) as u32)?;
    let mut bufs: Vec<Vec<u8>> = (0..N).map(|_| vec![0u8; 64]).collect();

    for (i, buf) in bufs.iter_mut().enumerate() {
        let entry = opcode::Read::new(types::Fd(fd), buf.as_mut_ptr(), buf.len() as u32)
            .build()
            .user_data(i as u64);
        // SAFETY: `bufs` outlives the ring; the reads are cancelled and
        // reaped below before it is freed.
        unsafe { push(&mut ring, entry) };
    }
    let timespec = types::Timespec::from(Duration::from_millis(50));
    let timeout = opcode::Timeout::new(&timespec)
        .build()
        .user_data(TIMEOUT_TAG);
    // SAFETY: `timespec` lives until the completion is reaped below.
    unsafe { push(&mut ring, timeout) };
    ring.submit()?;

    let mut timed_out = false;
    while !timed_out {
        submit_wait(&mut ring, 1)?;
        for (tag, result) in completions(&mut ring) {
            if tag == TIMEOUT_TAG {
                assert_eq!(result, -libc::ETIME, "timeout completion");
                timed_out = true;
            } else {
                panic!("read {tag} completed before the timeout: {result}");
            }
        }
    }

    for i in 0..N {
        let entry = opcode::AsyncCancel::new(i as u64)
            .build()
            .user_data(1000 + i as u64);
        // SAFETY: a cancel request references no buffer.
        unsafe { push(&mut ring, entry) };
    }
    ring.submit()?;
    let mut canceled = 0;
    let mut cancel_enoent = 0;
    while canceled < N {
        submit_wait(&mut ring, 1)?;
        for (tag, result) in completions(&mut ring) {
            if tag < N as u64 {
                assert_eq!(result, -libc::ECANCELED, "read {tag} should be canceled");
                canceled += 1;
            } else if result < 0 {
                cancel_enoent += 1;
            }
        }
    }
    println!("SELFTEST timeout_cancel=ok canceled={canceled} cancel_enoent={cancel_enoent}");
    Ok(())
}

/// Closing a descriptor does not cancel an in-flight io_uring request: the
/// kernel keeps the file alive, the request completes when the peer sends,
/// and only then may the buffer be reused.
fn self_test_close_keeps_request_alive() -> io::Result<()> {
    let (ours, peer) = dgram_pair()?;
    let raw = ours.as_raw_fd();
    let mut ring = open_ring(8)?;
    let mut buf = vec![0u8; 64];

    let entry = opcode::Read::new(types::Fd(raw), buf.as_mut_ptr(), buf.len() as u32)
        .build()
        .user_data(7);
    // SAFETY: `buf` outlives the ring and is only inspected after the
    // completion is reaped.
    unsafe { push(&mut ring, entry) };
    ring.submit()?;
    // The read is armed on the socket; close our descriptor.
    drop(ours);

    let msg = b"after-close";
    // SAFETY: `peer` is a live socketpair end for the whole call.
    let rc = unsafe { libc::write(peer.as_raw_fd(), msg.as_ptr().cast(), msg.len()) };
    assert_eq!(rc as usize, msg.len());

    submit_wait(&mut ring, 1)?;
    let (tag, result) = completions(&mut ring).next().expect("one completion");
    assert_eq!(tag, 7);
    assert_eq!(result as usize, msg.len(), "request survived the close");
    assert_eq!(&buf[..msg.len()], msg);
    println!("SELFTEST close_in_flight=ok (request kept the file alive, then completed)");
    Ok(())
}

// ---------------------------------------------------------------------------
// TUN stand
// ---------------------------------------------------------------------------

/// One TUN interface created for the stand and deleted on drop.
struct Tun {
    fd: OwnedFd,
    name: String,
}

impl Tun {
    fn create(name: &str, vnet: bool) -> io::Result<Self> {
        const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
        const IFF_TUN: u16 = 0x0001;
        const IFF_NO_PI: u16 = 0x1000;
        const IFF_VNET_HDR: u16 = 0x4000;
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/net/tun")?;
        let fd: OwnedFd = file.into();
        let mut request = [0u8; 40];
        request[..name.len()].copy_from_slice(name.as_bytes());
        let flags = IFF_TUN | IFF_NO_PI | if vnet { IFF_VNET_HDR } else { 0 };
        request[16..18].copy_from_slice(&flags.to_ne_bytes());
        // SAFETY: `request` is a full `ifreq` and `fd` is a live TUN
        // descriptor; the kernel only reads the buffer.
        let rc = unsafe { libc::ioctl(fd.as_raw_fd(), TUNSETIFF, request.as_ptr()) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            fd,
            name: name.to_owned(),
        })
    }

    fn ip(&self, args: &[&str]) -> io::Result<()> {
        let mut full = Vec::with_capacity(args.len() + 3);
        full.push("ip");
        full.extend_from_slice(args);
        full.push("dev");
        full.push(&self.name);
        run(&full)
    }

    fn raw(&self) -> io::Result<RawTunFd> {
        RawTunFd::duplicate_fd(self.fd.as_raw_fd())
    }
}

impl Drop for Tun {
    fn drop(&mut self) {
        let _ = Command::new("ip")
            .args(["link", "del", &self.name])
            .status();
    }
}

/// Throwaway dummy device that swallows TX packets after routing.
struct Dummy {
    name: String,
}

impl Dummy {
    fn create(name: &str) -> io::Result<Self> {
        run(&["ip", "link", "add", name, "type", "dummy"])?;
        run(&["ip", "link", "set", name, "up"])?;
        run(&["ip", "route", "add", TX_SUBNET, "dev", name])?;
        std::fs::write("/proc/sys/net/ipv4/ip_forward", "1")?;
        Ok(Self {
            name: name.to_owned(),
        })
    }
}

impl Drop for Dummy {
    fn drop(&mut self) {
        let _ = Command::new("ip")
            .args(["link", "del", &self.name])
            .status();
    }
}

fn run(cmd: &[&str]) -> io::Result<()> {
    let status = Command::new(cmd[0]).args(&cmd[1..]).status()?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!("{} failed", cmd.join(" "))))
    }
}

fn bench(args: &Args) -> io::Result<()> {
    let name = format!("svwt{}", std::process::id() % 10_000);
    let tun = match Tun::create(&name, args.gso) {
        Ok(tun) => tun,
        Err(err) => {
            eprintln!(
                "cannot create TUN {name}: {err}; run inside a namespace with CAP_NET_ADMIN \
                 (unshare -Urn)"
            );
            return Err(err);
        }
    };
    let offload = if args.gso {
        let offload = gso::apply_offload(tun.fd.as_raw_fd())?;
        println!("INFO gso=on offload=0x{:x}", offload.mask);
        offload.mask
    } else {
        0
    };
    tun.ip(&["addr", "add", TUN_ADDR])?;
    tun.ip(&["link", "set", "txqueuelen", "20000"])?;
    tun.ip(&["link", "set", "mtu", &MTU.to_string()])?;
    tun.ip(&["link", "set", "up"])?;
    let _dummy = if args.dir == Dir::Tx {
        Some(Dummy::create(&format!(
            "svwd{}",
            std::process::id() % 10_000
        ))?)
    } else {
        None
    };

    println!(
        "INFO case={}-{}-{} batch={} mib={} conns={} runs={}",
        args.dir.name(),
        if args.gso { "gso" } else { "plain" },
        args.path.name(),
        args.batch,
        args.mib,
        args.conns,
        args.runs
    );
    let mut rows = Vec::new();
    for run in 0..args.runs {
        let row = match (args.dir, args.path) {
            (Dir::Rx, Path::Tokio) => rx_tokio(&tun, args, offload)?,
            (Dir::Rx, Path::Uring) => rx_uring(&tun, args)?,
            (Dir::Tx, Path::Tokio) => tx_tokio(&tun, args, offload)?,
            (Dir::Tx, Path::Uring) => tx_uring(&tun, args, offload)?,
        };
        println!("{} run={run}", row.line());
        rows.push(row);
    }
    println!("{}", Row::table(&rows));
    Ok(())
}

// ---------------------------------------------------------------------------
// Measurement
// ---------------------------------------------------------------------------

/// One measured case. `bytes` are payload bytes over the TUN, `io` is the
/// time spent inside the read/write operations (generation and draining are
/// excluded), `cpu` is user+system time of the whole process.
#[derive(Clone, Default)]
struct Stats {
    bytes: u64,
    packets: u64,
    io: Duration,
    cpu: Duration,
    latencies_ns: Vec<u64>,
}

struct Row {
    case: String,
    stats: Stats,
}

impl Row {
    fn line(&self) -> String {
        let mut lat = self.stats.latencies_ns.clone();
        lat.sort_unstable();
        format!(
            "RESULT case={} bytes={} packets={} io_ms={:.1} mib_s={:.1} cpu_ms={:.1} \
             p50_us={:.1} p99_us={:.1}",
            self.case,
            self.stats.bytes,
            self.stats.packets,
            self.stats.io.as_secs_f64() * 1e3,
            mib_per_sec(self.stats.bytes, self.stats.io),
            self.stats.cpu.as_secs_f64() * 1e3,
            percentile(&lat, 0.50) as f64 / 1000.0,
            percentile(&lat, 0.99) as f64 / 1000.0,
        )
    }

    fn table(rows: &[Row]) -> String {
        let mut out =
            String::from("| case | MiB/s | CPU s | p50 us | p99 us |\n|---|---|---|---|---|\n");
        for row in rows {
            let mut lat = row.stats.latencies_ns.clone();
            lat.sort_unstable();
            out.push_str(&format!(
                "| {} | {:.1} | {:.3} | {:.1} | {:.1} |\n",
                row.case,
                mib_per_sec(row.stats.bytes, row.stats.io),
                row.stats.cpu.as_secs_f64(),
                percentile(&lat, 0.50) as f64 / 1000.0,
                percentile(&lat, 0.99) as f64 / 1000.0,
            ));
        }
        out
    }
}

fn mib_per_sec(bytes: u64, time: Duration) -> f64 {
    if time.is_zero() {
        return 0.0;
    }
    bytes as f64 / (1024.0 * 1024.0) / time.as_secs_f64()
}

fn percentile(sorted_us: &[u64], p: f64) -> u64 {
    if sorted_us.is_empty() {
        return 0;
    }
    let idx = ((sorted_us.len() - 1) as f64 * p).round() as usize;
    sorted_us[idx]
}

/// User + system CPU time of the process.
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

fn push_latency(stats: &mut Stats, elapsed: Duration, requests: u64) {
    if requests == 0 {
        return;
    }
    stats
        .latencies_ns
        .push(elapsed.as_nanos() as u64 / requests);
}

// ---------------------------------------------------------------------------
// RX: read from the TUN
// ---------------------------------------------------------------------------

/// UDP generator: sends to the TUN peer address so the kernel hands the
/// packets to the TUN read queue. Returns UDP payload bytes per unit.
struct RxGen {
    sock: std::net::UdpSocket,
    dst: std::net::SocketAddrV4,
    payload: Vec<u8>,
    gso: bool,
}

impl RxGen {
    fn new(cfg: &Args) -> io::Result<Self> {
        let sock = std::net::UdpSocket::bind("0.0.0.0:0")?;
        let dst = std::net::SocketAddrV4::new(TUN_PEER.into(), PORT);
        let payload = if cfg.gso {
            vec![0x5au8; UDP_PAYLOAD * SEGMENTS]
        } else {
            vec![0x5au8; UDP_PAYLOAD]
        };
        Ok(Self {
            sock,
            dst,
            payload,
            gso: cfg.gso,
        })
    }

    /// One plain 1400-byte datagram, independent of the GSO mode.
    fn send_plain(&mut self) -> io::Result<()> {
        self.sock.send_to(&self.payload[..UDP_PAYLOAD], self.dst)?;
        Ok(())
    }

    fn send_unit(&mut self) -> io::Result<usize> {
        if self.gso {
            send_udp_gso(&self.sock, self.dst, &self.payload)?;
            Ok(UDP_PAYLOAD * SEGMENTS)
        } else {
            self.sock.send_to(&self.payload, self.dst)?;
            Ok(UDP_PAYLOAD)
        }
    }
}

/// One `sendmsg` with a `UDP_SEGMENT` control message.
fn send_udp_gso(
    sock: &std::net::UdpSocket,
    dst: std::net::SocketAddrV4,
    payload: &[u8],
) -> io::Result<usize> {
    // SAFETY: `sockaddr_in` is plain-old-data; zero is a valid bit pattern.
    let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    addr.sin_family = libc::AF_INET as libc::sa_family_t;
    addr.sin_port = dst.port().to_be();
    addr.sin_addr.s_addr = u32::from_ne_bytes(dst.ip().octets());
    let mut iov = libc::iovec {
        iov_base: payload.as_ptr() as *mut libc::c_void,
        iov_len: payload.len(),
    };
    let mut cmsg = [0u8; 32];
    // SAFETY: `msghdr` is plain-old-data; zero is a valid bit pattern.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_name = &mut addr as *mut _ as *mut libc::c_void;
    msg.msg_namelen = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg.as_mut_ptr().cast();
    msg.msg_controllen = cmsg.len();
    // SAFETY: the control buffer is large enough for one UDP_SEGMENT
    // message and `msg` describes live buffers.
    unsafe {
        let hdr = libc::CMSG_FIRSTHDR(&msg);
        (*hdr).cmsg_level = libc::IPPROTO_UDP;
        (*hdr).cmsg_type = 103; // UDP_SEGMENT
        (*hdr).cmsg_len = libc::CMSG_LEN(2) as _;
        std::ptr::copy_nonoverlapping(
            (UDP_PAYLOAD as u16).to_ne_bytes().as_ptr(),
            libc::CMSG_DATA(hdr),
            2,
        );
        msg.msg_controllen = libc::CMSG_SPACE(2) as _;
        let rc = libc::sendmsg(sock.as_raw_fd(), &msg, 0);
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(rc as usize)
    }
}

/// Bytes of one TUN read that are UDP payload: the IP+UDP headers and, for a
/// vnet-hdr TUN, the virtio header are not counted.
fn rx_payload(n: usize, vnet: bool) -> usize {
    n.saturating_sub(UDP_OVERHEAD + if vnet { VNET_HDR_LEN } else { 0 })
}

/// Reader side of the RX stand.
enum RxReader {
    TokioPlain(TunPacketDevice),
    TokioGso(GsoDevice<RawTunIo>),
    Uring(UringReader),
}

impl RxReader {
    fn tokio_plain(fd: RawTunFd) -> io::Result<Self> {
        Ok(Self::TokioPlain(TunPacketDevice::new(fd, MTU, 0)?))
    }

    fn tokio_gso(fd: RawTunFd, offload: u32) -> io::Result<Self> {
        Ok(Self::TokioGso(GsoDevice::with_offload(
            RawTunIo::new(fd)?,
            MTU,
            offload,
        )))
    }

    fn uring(fd: RawTunFd, batch: usize, vnet: bool) -> io::Result<Self> {
        // Non-blocking keeps io_uring on the poll path instead of parking
        // requests on io-wq workers.
        fd.set_nonblocking(true)?;
        let buf_size = if vnet {
            gso::MAX_GSO_BUFFER + VNET_HDR_LEN
        } else {
            MTU
        };
        Ok(Self::Uring(UringReader::new(fd, batch, buf_size, vnet)?))
    }

    /// Reads up to `batch` requests, returning UDP payload bytes.
    async fn read_batch(&mut self, batch: usize, scratch: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::TokioPlain(device) => {
                let mut bytes = 0;
                for _ in 0..batch {
                    bytes += rx_payload(device.read(scratch).await?, false);
                }
                Ok(bytes)
            }
            Self::TokioGso(device) => {
                let mut bytes = 0;
                for _ in 0..batch {
                    bytes += rx_payload(device.read(scratch).await?, false);
                }
                Ok(bytes)
            }
            Self::Uring(reader) => reader.read_batch(batch),
        }
    }
}

/// Batch reader over one io_uring ring.
///
/// All requests of a batch are submitted with one `io_uring_enter` and all
/// completions are reaped before any buffer is reused: a buffer is only ever
/// handed to the kernel while its batch is in flight.
struct UringReader {
    ring: IoUring,
    /// Keeps the descriptor open for the whole life of the ring.
    fd: RawTunFd,
    bufs: Vec<Vec<u8>>,
    vnet: bool,
}

impl UringReader {
    fn new(fd: RawTunFd, depth: usize, buf_size: usize, vnet: bool) -> io::Result<Self> {
        Ok(Self {
            ring: open_ring(depth.next_power_of_two() as u32)?,
            fd,
            bufs: (0..depth).map(|_| vec![0u8; buf_size]).collect(),
            vnet,
        })
    }

    fn read_batch(&mut self, batch: usize) -> io::Result<usize> {
        let batch = batch.min(self.bufs.len());
        {
            let mut sq = self.ring.submission();
            for (i, buf) in self.bufs.iter_mut().take(batch).enumerate() {
                let entry = opcode::Read::new(
                    types::Fd(self.fd.as_raw_fd()),
                    buf.as_mut_ptr(),
                    buf.len() as u32,
                )
                .build()
                .user_data(i as u64);
                // SAFETY: the buffers live in `self.bufs` until every
                // completion of this batch is reaped below.
                unsafe { sq.push(&entry).expect("depth-sized ring") };
            }
        }
        submit_wait(&mut self.ring, batch)?;
        let mut bytes = 0usize;
        let mut done = 0usize;
        for (_, result) in completions(&mut self.ring) {
            if result < 0 {
                return Err(io::Error::from_raw_os_error(-result));
            }
            bytes += rx_payload(result as usize, self.vnet);
            done += 1;
        }
        assert_eq!(done, batch, "every submitted read completes");
        Ok(bytes)
    }
}

fn rx_tokio(tun: &Tun, cfg: &Args, offload: u32) -> io::Result<Row> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        let fd = tun.raw()?;
        let reader = if cfg.gso {
            RxReader::tokio_gso(fd, offload)?
        } else {
            RxReader::tokio_plain(fd)?
        };
        drive_rx(reader, cfg, "tokio").await
    })
}

fn rx_uring(tun: &Tun, cfg: &Args) -> io::Result<Row> {
    let fd = tun.raw()?;
    let reader = RxReader::uring(fd, cfg.batch, cfg.gso)?;
    // The io_uring path needs no reactor; the driver runs on the same
    // current-thread runtime so both paths share the exact loop.
    let runtime = tokio::runtime::Builder::new_current_thread().build()?;
    runtime.block_on(drive_rx(reader, cfg, "uring"))
}

async fn drive_rx(mut reader: RxReader, cfg: &Args, path: &str) -> io::Result<Row> {
    let mut generator = RxGen::new(cfg)?;
    let mut scratch = vec![0u8; gso::MAX_GSO_BUFFER + VNET_HDR_LEN];
    let target = cfg.mib as u64 * 1024 * 1024;
    // The generator stays a full batch ahead of the reader: every read of a
    // batch is then guaranteed to have a packet queued (a GSO burst is either
    // one coalesced packet or `SEGMENTS` segments, both at least one read),
    // and the queue never grows beyond one window.
    let unit = if cfg.gso {
        UDP_PAYLOAD * SEGMENTS
    } else {
        UDP_PAYLOAD
    };
    let window = (cfg.batch * unit) as u64;
    let mut stats = Stats::default();
    let cpu0 = cpu_time();
    let mut generated = 0u64;
    while generated < window {
        generated += generator.send_unit()? as u64;
    }
    while stats.bytes < target {
        // One unit is at least one read; never submit more reads than the
        // remaining target can pay for (a GSO read may carry a whole burst).
        let want = cfg
            .batch
            .min(((target - stats.bytes) / unit as u64).max(1) as usize);
        let t0 = Instant::now();
        let got = reader.read_batch(want, &mut scratch).await? as u64;
        let elapsed = t0.elapsed();
        stats.io += elapsed;
        stats.bytes += got;
        stats.packets += want as u64;
        push_latency(&mut stats, elapsed, want as u64);
        while generated < stats.bytes + window {
            generated += generator.send_unit()? as u64;
        }
    }
    if cfg.conns > 0 {
        // Drain what the window left in the queue so the short round trips
        // only see their own packet. One read at a time: backlog > 0
        // guarantees a packet, and a GSO read may carry several.
        let mut drained = stats.bytes;
        while drained < generated {
            let got = reader.read_batch(1, &mut scratch).await? as u64;
            if got == 0 {
                break;
            }
            drained += got;
        }
        let carry = drained.saturating_sub(generated);
        conns_phase(&mut reader, &mut generator, cfg, &mut stats, carry).await?;
    }
    stats.cpu = cpu_time() - cpu0;
    Ok(Row {
        case: format!("rx-{}-{path}", if cfg.gso { "gso" } else { "plain" }),
        stats,
    })
}

/// 10k short round trips: one packet sent, one read completed, as a stand-in
/// for 10k short connections (a real flow setup needs a userspace TCP peer and
/// is out of scope for this PoC).
async fn conns_phase(
    reader: &mut RxReader,
    generator: &mut RxGen,
    cfg: &Args,
    stats: &mut Stats,
    carry: u64,
) -> io::Result<()> {
    let mut scratch = vec![0u8; gso::MAX_GSO_BUFFER + VNET_HDR_LEN];
    let mut lat = Vec::with_capacity(cfg.conns);
    // Bytes already read by an oversized batch and not attributed yet.
    let mut pending = carry;
    for _ in 0..cfg.conns {
        // One plain datagram per pseudo-connection, also on a vnet TUN.
        generator.send_plain()?;
        let t0 = Instant::now();
        while pending < UDP_PAYLOAD as u64 {
            let got = reader.read_batch(1, &mut scratch).await? as u64;
            if got == 0 {
                return Err(io::Error::other("connection read returned no bytes"));
            }
            pending += got;
        }
        pending -= UDP_PAYLOAD as u64;
        lat.push(t0.elapsed().as_nanos() as u64);
    }
    lat.sort_unstable();
    println!(
        "RESULT case=conns-{}-{} n={} p50_us={:.1} p99_us={:.1}",
        if cfg.gso { "gso" } else { "plain" },
        cfg.path.name(),
        cfg.conns,
        percentile(&lat, 0.50) as f64 / 1000.0,
        percentile(&lat, 0.99) as f64 / 1000.0,
    );
    stats.latencies_ns.extend(lat);
    Ok(())
}

// ---------------------------------------------------------------------------
// TX: write into the TUN
// ---------------------------------------------------------------------------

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

fn pseudo_v4(src: [u8; 4], dst: [u8; 4], proto: u8, len: u16) -> u32 {
    let mut sum = u32::from(u16::from_be_bytes([src[0], src[1]]));
    sum += u32::from(u16::from_be_bytes([src[2], src[3]]));
    sum += u32::from(u16::from_be_bytes([dst[0], dst[1]]));
    sum += u32::from(u16::from_be_bytes([dst[2], dst[3]]));
    sum + u32::from(proto) + u32::from(len)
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

/// One IPv4/TCP segment for the GSO coalescer.
fn tcp_packet(seq: u32, last: bool) -> Vec<u8> {
    let total = TCP_OVERHEAD + TCP_PAYLOAD;
    let mut p = vec![0u8; total];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    p[4..6].copy_from_slice(&1u16.to_be_bytes());
    p[8] = 64;
    p[9] = 6;
    p[12..16].copy_from_slice(&TUN_PEER);
    p[16..20].copy_from_slice(&TX_DST);
    let ip = checksum(&p[..20], 0);
    p[10..12].copy_from_slice(&ip.to_be_bytes());
    p[20..22].copy_from_slice(&443u16.to_be_bytes());
    p[22..24].copy_from_slice(&50000u16.to_be_bytes());
    p[24..28].copy_from_slice(&seq.to_be_bytes());
    p[28..32].copy_from_slice(&7u32.to_be_bytes());
    p[32] = 5 << 4;
    p[33] = 0x10 | if last { 0x08 } else { 0 };
    p[34..36].copy_from_slice(&65535u16.to_be_bytes());
    let psum = pseudo_v4(TUN_PEER, TX_DST, 6, (20 + TCP_PAYLOAD) as u16);
    let csum = checksum(&p[20..], psum);
    p[36..38].copy_from_slice(&csum.to_be_bytes());
    p
}

/// Writer side of the TX stand.
enum TxWriter {
    TokioPlain(TunPacketDevice),
    TokioGso(GsoDevice<RawTunIo>),
    Uring(UringWriter),
}

impl TxWriter {
    fn new_tokio(fd: RawTunFd, cfg: &Args, offload: u32) -> io::Result<Self> {
        if cfg.gso {
            Ok(Self::TokioGso(GsoDevice::with_offload(
                RawTunIo::new(fd)?,
                MTU,
                offload,
            )))
        } else {
            Ok(Self::TokioPlain(TunPacketDevice::new(fd, MTU, 0)?))
        }
    }

    fn new_uring(fd: RawTunFd, cfg: &Args, offload: u32) -> io::Result<Self> {
        fd.set_nonblocking(true)?;
        let mut writer = UringWriter::new(fd, cfg.batch, cfg.gso)?;
        if cfg.gso {
            let mut batch = TxBatch::with_offload(offload);
            for i in 0..SEGMENTS {
                assert!(batch.push(&tcp_packet((i * TCP_PAYLOAD) as u32, i + 1 == SEGMENTS)));
            }
            let wire = batch.take().expect("one TSO group");
            for buf in &mut writer.bufs {
                buf.clear();
                buf.extend_from_slice(&wire);
            }
        } else {
            let packet = tx_udp_packet();
            for buf in &mut writer.bufs {
                buf.clear();
                buf.extend_from_slice(&packet);
            }
        }
        Ok(Self::Uring(writer))
    }

    /// Writes `batch` units; returns IP bytes accepted by the TUN.
    async fn write_batch(
        &mut self,
        batch: usize,
        plain: &[u8],
        segments: &[Vec<u8>],
    ) -> io::Result<usize> {
        match self {
            Self::TokioPlain(device) => {
                for _ in 0..batch {
                    device.write_all(plain).await?;
                }
                Ok(batch * plain.len())
            }
            Self::TokioGso(device) => {
                for _ in 0..batch {
                    for segment in segments {
                        device.write_all(segment).await?;
                    }
                    device.flush().await?;
                }
                Ok(batch * segments.iter().map(Vec::len).sum::<usize>())
            }
            Self::Uring(writer) => writer.write_batch(batch),
        }
    }
}

/// Batch writer over one io_uring ring. Every buffer is prepared once at
/// construction; a buffer is reused only after its completions are reaped.
struct UringWriter {
    ring: IoUring,
    /// Keeps the descriptor open for the whole life of the ring.
    fd: RawTunFd,
    bufs: Vec<Vec<u8>>,
    vnet: bool,
}

impl UringWriter {
    fn new(fd: RawTunFd, depth: usize, vnet: bool) -> io::Result<Self> {
        Ok(Self {
            ring: open_ring(depth.next_power_of_two() as u32)?,
            fd,
            bufs: (0..depth).map(|_| Vec::new()).collect(),
            vnet,
        })
    }

    fn write_batch(&mut self, batch: usize) -> io::Result<usize> {
        let batch = batch.min(self.bufs.len());
        {
            let mut sq = self.ring.submission();
            for (i, buf) in self.bufs.iter().take(batch).enumerate() {
                let entry = opcode::Write::new(
                    types::Fd(self.fd.as_raw_fd()),
                    buf.as_ptr(),
                    buf.len() as u32,
                )
                .build()
                .user_data(i as u64);
                // SAFETY: the buffers live in `self.bufs` until every
                // completion of this batch is reaped below.
                unsafe { sq.push(&entry).expect("depth-sized ring") };
            }
        }
        submit_wait(&mut self.ring, batch)?;
        let mut bytes = 0usize;
        let mut done = 0usize;
        for (_, result) in completions(&mut self.ring) {
            if result < 0 {
                return Err(io::Error::from_raw_os_error(-result));
            }
            bytes += result as usize - if self.vnet { VNET_HDR_LEN } else { 0 };
            done += 1;
        }
        assert_eq!(done, batch, "every submitted write completes");
        Ok(bytes)
    }
}

fn tx_tokio(tun: &Tun, cfg: &Args, offload: u32) -> io::Result<Row> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        let writer = TxWriter::new_tokio(tun.raw()?, cfg, offload)?;
        drive_tx(writer, cfg, "tokio").await
    })
}

fn tx_uring(tun: &Tun, cfg: &Args, offload: u32) -> io::Result<Row> {
    let writer = TxWriter::new_uring(tun.raw()?, cfg, offload)?;
    let runtime = tokio::runtime::Builder::new_current_thread().build()?;
    runtime.block_on(drive_tx(writer, cfg, "uring"))
}

async fn drive_tx(mut writer: TxWriter, cfg: &Args, path: &str) -> io::Result<Row> {
    let plain = tx_udp_packet();
    let segments: Vec<Vec<u8>> = (0..SEGMENTS)
        .map(|i| tcp_packet((i * TCP_PAYLOAD) as u32, i + 1 == SEGMENTS))
        .collect();
    let target = cfg.mib as u64 * 1024 * 1024;
    let unit_bytes: u64 = if cfg.gso {
        segments.iter().map(|s| s.len() as u64).sum()
    } else {
        plain.len() as u64
    };
    let mut stats = Stats::default();
    let cpu0 = cpu_time();
    while stats.bytes < target {
        let units = ((target - stats.bytes) / unit_bytes)
            .max(1)
            .min(cfg.batch as u64) as usize;
        let t0 = Instant::now();
        let written = writer.write_batch(units, &plain, &segments).await?;
        let elapsed = t0.elapsed();
        stats.io += elapsed;
        stats.bytes += written as u64;
        stats.packets += if cfg.gso {
            (units * SEGMENTS) as u64
        } else {
            units as u64
        };
        push_latency(&mut stats, elapsed, units as u64);
    }
    stats.cpu = cpu_time() - cpu0;
    Ok(Row {
        case: format!("tx-{}-{path}", if cfg.gso { "gso" } else { "plain" }),
        stats,
    })
}
