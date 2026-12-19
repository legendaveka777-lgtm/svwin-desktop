//! Real-TUN UDP GSO/GRO bench, runnable without root inside a net namespace:
//!
//! ```text
//! unshare -Urn --map-root-user -- \
//!   target/release/examples/udp-tun-bench [--iters N] [--rx-mb N] [--tx-packets N]
//! ```
//!
//! It creates its own interface (`svwudp0`), configures it and deletes it on
//! exit; the host tunnel is never touched.
//!
//! Two directions, each measured with offload negotiated and with
//! `TUNSETOFFLOAD = 0` (the per-packet path, same vnet framing):
//!
//! * RX (kernel -> TUN -> userspace): a local sender uses `UDP_SEGMENT` for
//!   bulk/QUIC-sized bursts and plain `sendto` for DNS-sized datagrams; the
//!   reader goes through [`GsoDevice`], so the offload arm gets one descriptor
//!   read per burst and the baseline one per packet.
//! * TX (userspace -> TUN -> kernel -> local socket): [`GsoDevice`] coalesces
//!   equal-size datagrams of one flow; a receiver thread checks every
//!   datagram's payload sequence (a bad checksum or a bad split is a drop, so
//!   the count diverges) and the run reports descriptor writes per packet.
//!
//! Patterns: 1400 B bulk, 1200 B QUIC-like, mixed 100..1200 B over 1-3 flows,
//! and 60 B DNS. Metrics: packets/s, MiB/s, CPU us/packet, p50/p99 of one
//! descriptor read (RX) or one 64-packet flush (TX), syscalls per packet.
//! Medians over `--iters` runs (default 5).

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use svwin_transport::gso::{self, GsoDevice, GsoStats};
use svwin_transport::tun::{RawTunFd, RawTunIo};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const MTU: usize = 1500;
const IFACE: &str = "svwudp0";
const LOCAL: [u8; 4] = [10, 99, 0, 1];
const PEER: [u8; 4] = [10, 99, 0, 2];
const PORT: u16 = 9999;
/// The stack's TX batch: one flush per 64 packets.
const ROUND: usize = 64;

// ---------------------------------------------------------------------------
// TUN interface
// ---------------------------------------------------------------------------

struct BenchTun {
    fd: OwnedFd,
    name: String,
}

impl BenchTun {
    fn create(name: &str) -> io::Result<Self> {
        const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
        const IFF_TUN: u16 = 0x0001;
        const IFF_NO_PI: u16 = 0x1000;
        const IFF_VNET_HDR: u16 = 0x4000;
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/net/tun")?;
        let fd: OwnedFd = file.into();
        let mut req = [0u8; 40];
        req[..name.len()].copy_from_slice(name.as_bytes());
        req[16..18].copy_from_slice(&(IFF_TUN | IFF_NO_PI | IFF_VNET_HDR).to_ne_bytes());
        // SAFETY: `req` is a full `ifreq`; `fd` is a live TUN descriptor.
        let rc = unsafe { libc::ioctl(fd.as_raw_fd(), TUNSETIFF, req.as_ptr()) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            fd,
            name: name.to_owned(),
        })
    }

    fn raw(&self) -> RawTunFd {
        RawTunFd::duplicate_fd(self.fd.as_raw_fd()).expect("dup")
    }

    fn setup(&self) -> io::Result<()> {
        run_ip(&["link", "set", "lo", "up"])?;
        // Deep queue: a burst is sent before it is read; overflow would
        // measure drops instead of syscalls.
        run_ip(&["link", "set", &self.name, "txqueuelen", "20000"])?;
        run_ip(&["link", "set", &self.name, "up"])?;
        run_ip(&["addr", "add", "10.99.0.1/24", "dev", &self.name])
    }

    /// Pins the virtio header to the 10-byte layout [`GsoDevice`] speaks.
    fn set_vnet_hdr_sz(&self) -> io::Result<()> {
        const TUNSETVNETHDRSZ: libc::c_ulong = 0x4004_54d8;
        let size: libc::c_int = gso::VNET_HDR_LEN as libc::c_int;
        // SAFETY: `size` is a live `int` and the descriptor is a TUN.
        let rc = unsafe { libc::ioctl(self.fd.as_raw_fd(), TUNSETVNETHDRSZ, &size) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// `TUNSETOFFLOAD` with an explicit mask (0 disables every offload while
    /// keeping the 10-byte vnet header framing).
    fn set_offload(&self, mask: u32) -> io::Result<()> {
        const TUNSETOFFLOAD: libc::c_ulong = 0x4004_54d0;
        // SAFETY: the ioctl takes the mask by value on a live TUN descriptor.
        let rc = unsafe { libc::ioctl(self.fd.as_raw_fd(), TUNSETOFFLOAD, mask as libc::c_ulong) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

impl Drop for BenchTun {
    fn drop(&mut self) {
        let _ = Command::new("ip")
            .args(["link", "del", &self.name])
            .status();
    }
}

fn run_ip(args: &[&str]) -> io::Result<()> {
    let status = Command::new("ip").args(args).status()?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!("ip {} failed", args.join(" "))))
    }
}

/// Offload mask for the "after" arm: whatever the kernel accepts (USO bits
/// included when the kernel knows them), or `None` when it refuses all.
fn negotiate(tun: &BenchTun) -> Option<u32> {
    match gso::apply_offload(tun.fd.as_raw_fd()) {
        Ok(offload) => Some(offload.mask),
        Err(error) => {
            eprintln!("offload negotiation failed: {error}");
            None
        }
    }
}

// ---------------------------------------------------------------------------
// CPU accounting
// ---------------------------------------------------------------------------

#[derive(Default, Clone, Copy)]
struct Cpu {
    user_us: u64,
    sys_us: u64,
}

impl Cpu {
    fn thread() -> Self {
        // SAFETY: a zeroed `rusage` is valid for the call.
        let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
        // SAFETY: `usage` is a valid `rusage`.
        unsafe { libc::getrusage(libc::RUSAGE_THREAD, &mut usage) };
        Self::from(usage)
    }

    fn process() -> Self {
        // SAFETY: a zeroed `rusage` is valid for the call.
        let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
        // SAFETY: `usage` is a valid `rusage`.
        unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut usage) };
        Self::from(usage)
    }

    fn from(usage: libc::rusage) -> Self {
        Self {
            user_us: (usage.ru_utime.tv_sec * 1_000_000 + usage.ru_utime.tv_usec) as u64,
            sys_us: (usage.ru_stime.tv_sec * 1_000_000 + usage.ru_stime.tv_usec) as u64,
        }
    }

    fn since(self, earlier: Self) -> Self {
        Self {
            user_us: self.user_us.saturating_sub(earlier.user_us),
            sys_us: self.sys_us.saturating_sub(earlier.sys_us),
        }
    }

    fn total_us(self) -> u64 {
        self.user_us + self.sys_us
    }
}

// ---------------------------------------------------------------------------
// Packet builders and checksums
// ---------------------------------------------------------------------------

fn checksum(mut data: &[u8], mut sum: u32) -> u16 {
    while let [a, b, rest @ ..] = data {
        sum += u32::from(u16::from_be_bytes([*a, *b]));
        data = rest;
    }
    if let [last] = data {
        sum += u32::from(*last) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn pseudo_v4(src: [u8; 4], dst: [u8; 4], proto: u8, len: u16) -> u32 {
    let mut sum = 0u32;
    for pair in [src, dst] {
        sum += u32::from(u16::from_be_bytes([pair[0], pair[1]]));
        sum += u32::from(u16::from_be_bytes([pair[2], pair[3]]));
    }
    sum + u32::from(proto) + u32::from(len)
}

/// IPv4 header of `proto` from [`PEER`] to [`LOCAL`] (TX direction).
fn ipv4_header_tx(proto: u8, payload_len: u16) -> [u8; 20] {
    let mut h = [0u8; 20];
    h[0] = 0x45;
    h[2..4].copy_from_slice(&(20 + payload_len).to_be_bytes());
    h[8] = 64;
    h[9] = proto;
    h[12..16].copy_from_slice(&PEER);
    h[16..20].copy_from_slice(&LOCAL);
    let sum = checksum(&h, 0);
    h[10..12].copy_from_slice(&sum.to_be_bytes());
    h
}

/// One UDP/IPv4 datagram injected into the TUN; payload starts with the flow
/// and sequence number so the receiver can verify order and content.
fn udp_packet(flow: u8, seq: u32, payload_len: usize) -> Vec<u8> {
    let total = 28 + payload_len;
    let mut p = vec![0u8; total];
    p[..20].copy_from_slice(&ipv4_header_tx(17, (8 + payload_len) as u16));
    p[20..22].copy_from_slice(&(40_000 + u16::from(flow)).to_be_bytes());
    p[22..24].copy_from_slice(&PORT.to_be_bytes());
    p[24..26].copy_from_slice(&((8 + payload_len) as u16).to_be_bytes());
    p[28] = flow;
    if payload_len >= 5 {
        p[29..33].copy_from_slice(&seq.to_be_bytes());
    }
    for (i, byte) in p[33..].iter_mut().enumerate() {
        *byte = (seq as usize).wrapping_add(i).wrapping_mul(31) as u8;
    }
    let psum = pseudo_v4(PEER, LOCAL, 17, (8 + payload_len) as u16);
    let sum = checksum(&p[20..], psum);
    p[26..28].copy_from_slice(&sum.to_be_bytes());
    p
}

// ---------------------------------------------------------------------------
// Sender side (used by the RX arm)
// ---------------------------------------------------------------------------

fn udp_socket() -> OwnedFd {
    // SAFETY: a plain socket creation; the descriptor is owned on return.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    assert!(fd >= 0, "socket: {}", io::Error::last_os_error());
    // SAFETY: fresh descriptor.
    unsafe { OwnedFd::from_raw_fd(fd) }
}

fn sockaddr_peer() -> libc::sockaddr_in {
    // SAFETY: `sockaddr_in` is plain-old-data; zero is a valid bit pattern.
    let mut dst: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    dst.sin_family = libc::AF_INET as libc::sa_family_t;
    dst.sin_port = PORT.to_be();
    dst.sin_addr.s_addr = u32::from_ne_bytes(PEER);
    dst
}

/// One `UDP_SEGMENT` datagram: `segment` payload bytes per datagram,
/// `segments` datagrams. Returns the payload bytes accepted.
fn send_segment(fd: RawFd, segment: usize, segments: usize) -> usize {
    let dst = sockaddr_peer();
    let payload = vec![0xab_u8; segment * segments];
    let mut cmsg = [0u8; 32];
    let mut iov = libc::iovec {
        iov_base: payload.as_ptr() as *mut libc::c_void,
        iov_len: payload.len(),
    };
    // SAFETY: `msghdr` is plain-old-data.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_name = &dst as *const _ as *mut libc::c_void;
    msg.msg_namelen = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg.as_mut_ptr().cast();
    msg.msg_controllen = cmsg.len();
    // SAFETY: the control buffer is ours and large enough for one cmsg.
    unsafe {
        let hdr = libc::CMSG_FIRSTHDR(&msg);
        (*hdr).cmsg_level = libc::IPPROTO_UDP;
        (*hdr).cmsg_type = 103; // UDP_SEGMENT
        (*hdr).cmsg_len = libc::CMSG_LEN(2) as _;
        std::ptr::copy_nonoverlapping(
            (segment as u16).to_ne_bytes().as_ptr(),
            libc::CMSG_DATA(hdr),
            2,
        );
        msg.msg_controllen = libc::CMSG_SPACE(2) as _;
    }
    // SAFETY: `msg` describes live buffers for the duration of the call.
    let n = unsafe { libc::sendmsg(fd, &msg, 0) };
    assert!(n >= 0, "sendmsg: {}", io::Error::last_os_error());
    n as usize
}

fn send_plain(fd: RawFd, payload_len: usize) -> usize {
    let dst = sockaddr_peer();
    let payload = vec![0xcd_u8; payload_len];
    // SAFETY: `payload` and `dst` are live for the call.
    let n = unsafe {
        libc::sendto(
            fd,
            payload.as_ptr().cast(),
            payload.len(),
            0,
            &dst as *const _ as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    };
    assert!(n >= 0, "sendto: {}", io::Error::last_os_error());
    n as usize
}

// ---------------------------------------------------------------------------
// Metrics
// ---------------------------------------------------------------------------

fn percentile(sorted: &[f64], q: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    sorted[((sorted.len() - 1) as f64 * q) as usize]
}

fn median(values: &mut [f64]) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    values.sort_by(|a, b| a.partial_cmp(b).unwrap());
    values[values.len() / 2]
}

#[derive(Clone, Copy, Default)]
struct Run {
    packets: u64,
    bytes: u64,
    reads: u64,
    writes: u64,
    wall_s: f64,
    cpu_us: u64,
    p50_us: f64,
    p99_us: f64,
}

impl Run {
    fn pps(&self) -> f64 {
        self.packets as f64 / self.wall_s
    }
    fn mib_s(&self) -> f64 {
        self.bytes as f64 / self.wall_s / (1024.0 * 1024.0)
    }
    fn cpu_us_per_packet(&self) -> f64 {
        self.cpu_us as f64 / self.packets.max(1) as f64
    }
    fn syscalls_per_packet(&self) -> f64 {
        self.reads.max(self.writes) as f64 / self.packets.max(1) as f64
    }
}

fn summary(label: &str, runs: &[Run]) {
    let mut pps = runs.iter().map(Run::pps).collect::<Vec<_>>();
    let mut mib = runs.iter().map(Run::mib_s).collect::<Vec<_>>();
    let mut cpu = runs.iter().map(Run::cpu_us_per_packet).collect::<Vec<_>>();
    let mut p50 = runs.iter().map(|r| r.p50_us).collect::<Vec<_>>();
    let mut p99 = runs.iter().map(|r| r.p99_us).collect::<Vec<_>>();
    let mut sysc = runs
        .iter()
        .map(Run::syscalls_per_packet)
        .collect::<Vec<_>>();
    let last = runs[runs.len() - 1];
    let pps_lo = pps.iter().copied().fold(f64::MAX, f64::min);
    let pps_hi = pps.iter().copied().fold(f64::MIN, f64::max);
    let pps_med = median(&mut pps);
    println!(
        "{label:<28} packets={:>7} pps={pps_med:>10.0} [{pps_lo:>9.0}..{pps_hi:>9.0}] \
         MiB/s={:>7.1} cpu_us/pkt={:>6.2} p50={:>7.1}us p99={:>8.1}us syscalls/pkt={:>5.3} \
         (median of {})",
        last.packets,
        median(&mut mib),
        median(&mut cpu),
        median(&mut p50),
        median(&mut p99),
        median(&mut sysc),
        runs.len(),
    );
}

// ---------------------------------------------------------------------------
// RX: kernel -> TUN -> GsoDevice
// ---------------------------------------------------------------------------

#[derive(Clone)]
enum RxFlow {
    /// `UDP_SEGMENT` burst of `segments` datagrams of `segment` payload bytes.
    Gso { segment: usize, segments: usize },
    /// `segments` individual datagrams of `payload` bytes (DNS-sized).
    Plain { payload: usize, segments: usize },
}

impl RxFlow {
    fn packets(&self) -> usize {
        match self {
            RxFlow::Gso { segments, .. } | RxFlow::Plain { segments, .. } => *segments,
        }
    }

    fn send(&self, fd: RawFd) {
        match self {
            RxFlow::Gso { segment, segments } => {
                send_segment(fd, *segment, *segments);
            }
            RxFlow::Plain { payload, segments } => {
                for _ in 0..*segments {
                    send_plain(fd, *payload);
                }
            }
        }
    }
}

struct RxPattern {
    name: &'static str,
    flows: Vec<RxFlow>,
    rounds: usize,
}

fn rx_patterns(rx_mb: u64) -> Vec<RxPattern> {
    // Roughly `rx_mb` of payload per run, split into rounds.
    let bursts =
        |bytes_per_round: usize| ((rx_mb * 1024 * 1024) as usize / bytes_per_round.max(1)).max(1);
    vec![
        RxPattern {
            name: "bulk-1400",
            flows: vec![RxFlow::Gso {
                segment: 1400,
                segments: 46,
            }],
            rounds: bursts(1400 * 46),
        },
        RxPattern {
            name: "quic-1200",
            flows: vec![RxFlow::Gso {
                segment: 1200,
                segments: 32,
            }],
            rounds: bursts(1200 * 32),
        },
        RxPattern {
            name: "quic-mixed-3flows",
            flows: vec![
                RxFlow::Gso {
                    segment: 200,
                    segments: 8,
                },
                RxFlow::Gso {
                    segment: 600,
                    segments: 8,
                },
                RxFlow::Gso {
                    segment: 1200,
                    segments: 8,
                },
            ],
            rounds: bursts((200 + 600 + 1200) * 8),
        },
        RxPattern {
            name: "dns-60",
            flows: vec![RxFlow::Plain {
                payload: 60,
                segments: 256,
            }],
            rounds: bursts(60 * 256),
        },
    ]
}

async fn rx_run(pattern: &RxPattern, offload: bool) -> io::Result<Run> {
    let tun = BenchTun::create(IFACE)?;
    tun.set_vnet_hdr_sz()?;
    tun.setup()?;
    let mask = if offload {
        match negotiate(&tun) {
            Some(mask) => mask,
            None => return Err(io::Error::other("offload refused")),
        }
    } else {
        tun.set_offload(0)?;
        0
    };
    let senders: Vec<OwnedFd> = pattern.flows.iter().map(|_| udp_socket()).collect();
    let mut device = GsoDevice::with_offload(RawTunIo::new(tun.raw())?, MTU, mask);
    let expected: usize = pattern.flows.iter().map(RxFlow::packets).sum();
    let mut buf = vec![0u8; MTU + 64];
    let mut latencies = Vec::with_capacity(pattern.rounds * expected);
    let cpu0 = Cpu::process();
    let started = Instant::now();
    let mut packets = 0u64;
    let mut bytes = 0u64;
    for _ in 0..pattern.rounds {
        for (fd, flow) in senders.iter().zip(&pattern.flows) {
            flow.send(fd.as_raw_fd());
        }
        let mut got = 0usize;
        while got < expected {
            let read_started = Instant::now();
            let n = tokio::time::timeout(Duration::from_secs(2), device.read(&mut buf))
                .await
                .map_err(|_| io::Error::other("TUN read timed out"))??;
            latencies.push(read_started.elapsed().as_secs_f64() * 1e6);
            if n == 0 {
                continue;
            }
            got += 1;
            packets += 1;
            bytes += n as u64;
        }
    }
    let wall_s = started.elapsed().as_secs_f64();
    let cpu = Cpu::process().since(cpu0);
    let stats: GsoStats = device.stats();
    latencies.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let run = Run {
        packets,
        bytes,
        reads: stats.rx_reads,
        writes: 0,
        wall_s,
        cpu_us: cpu.total_us(),
        p50_us: percentile(&latencies, 0.5),
        p99_us: percentile(&latencies, 0.99),
    };
    eprintln!(
        "  {:<28} offload={:<3} mask={mask:#x} gso_reads={} segs/read={:.2}",
        pattern.name,
        if offload { "on" } else { "off" },
        stats.rx_gso,
        stats.rx_segments_per_read()
    );
    drop(tun);
    Ok(run)
}

// ---------------------------------------------------------------------------
// TX: GsoDevice -> TUN -> local socket
// ---------------------------------------------------------------------------

struct TxPattern {
    name: &'static str,
    flows: u8,
    packets: usize,
    sizes: &'static [usize],
}

fn tx_patterns(packets: usize) -> Vec<TxPattern> {
    vec![
        TxPattern {
            name: "udp-1400-1flow",
            flows: 1,
            packets,
            sizes: &[1400],
        },
        TxPattern {
            name: "udp-1200-3flows",
            flows: 3,
            packets,
            sizes: &[1200],
        },
        TxPattern {
            name: "quic-mixed-3flows",
            flows: 3,
            packets,
            sizes: &[100, 300, 600, 900, 1200],
        },
        TxPattern {
            name: "dns-60-1flow",
            flows: 1,
            packets,
            sizes: &[60],
        },
    ]
}

struct Receiver {
    expected: Vec<u32>,
    received: Vec<u32>,
    bytes: u64,
    bad: u64,
}

fn receiver_thread(
    socket: std::net::UdpSocket,
    flows: usize,
    expected_total: usize,
    stop: std::sync::Arc<AtomicBool>,
) -> std::thread::JoinHandle<Receiver> {
    std::thread::spawn(move || {
        socket
            .set_read_timeout(Some(Duration::from_millis(50)))
            .expect("read timeout");
        let mut state = Receiver {
            expected: vec![0; flows],
            received: vec![0; flows],
            bytes: 0,
            bad: 0,
        };
        let mut buf = vec![0u8; 2048];
        let mut idle = 0;
        loop {
            match socket.recv(&mut buf) {
                Ok(n) => {
                    idle = 0;
                    state.bytes += n as u64;
                    let flow = buf[0] as usize;
                    if flow < flows && n >= 5 {
                        let seq = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]);
                        if seq != state.expected[flow] {
                            state.bad += 1;
                        }
                        state.expected[flow] = seq + 1;
                        state.received[flow] += 1;
                    } else {
                        state.bad += 1;
                    }
                }
                Err(_) => {
                    idle += 1;
                    let total: u32 = state.received.iter().sum();
                    if total as usize >= expected_total
                        || (stop.load(Ordering::Relaxed) && idle >= 2)
                    {
                        break;
                    }
                }
            }
        }
        state
    })
}

async fn tx_run(pattern: &TxPattern, offload: bool) -> io::Result<Run> {
    let tun = BenchTun::create(IFACE)?;
    tun.set_vnet_hdr_sz()?;
    tun.setup()?;
    let mask = if offload {
        match negotiate(&tun) {
            Some(mask) => mask,
            None => return Err(io::Error::other("offload refused")),
        }
    } else {
        tun.set_offload(0)?;
        0
    };
    let socket = std::net::UdpSocket::bind((std::net::Ipv4Addr::from(LOCAL), PORT))?;
    socket.set_nonblocking(false)?;
    // Deep receive queue: a slow reader must backpressure the writer, not
    // make the kernel drop datagrams.
    let rcvbuf: libc::c_int = 8 * 1024 * 1024;
    // SAFETY: the socket is live and `rcvbuf` outlives the call.
    unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            &rcvbuf as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
    let stop = std::sync::Arc::new(AtomicBool::new(false));
    let receiver = receiver_thread(
        socket,
        pattern.flows as usize,
        pattern.packets,
        stop.clone(),
    );

    let mut device = GsoDevice::with_offload(RawTunIo::new(tun.raw())?, MTU, mask);
    let cpu0 = Cpu::thread();
    let started = Instant::now();
    let mut flush_us = Vec::with_capacity(pattern.packets / ROUND + 1);
    let mut bytes = 0u64;
    // Per-flow sequence: the receiver checks each flow's stream independently.
    let mut flow_seq = vec![0u32; pattern.flows as usize];
    for seq in 0..pattern.packets {
        let flow = (seq % pattern.flows as usize) as u8;
        let size = pattern.sizes[seq % pattern.sizes.len()];
        let packet = udp_packet(flow, flow_seq[flow as usize], size);
        flow_seq[flow as usize] += 1;
        bytes += packet.len() as u64;
        device.write_all(&packet).await?;
        if (seq + 1) % ROUND == 0 {
            let flush_started = Instant::now();
            device.flush().await?;
            flush_us.push(flush_started.elapsed().as_secs_f64() * 1e6);
        }
    }
    let flush_started = Instant::now();
    device.flush().await?;
    flush_us.push(flush_started.elapsed().as_secs_f64() * 1e6);
    let wall_s = started.elapsed().as_secs_f64();
    let cpu = Cpu::thread().since(cpu0);
    let stats = device.stats();
    drop(device);
    drop(tun);
    // Give the receiver its grace period (two 200 ms timeouts past the last
    // datagram) and check that every injected datagram arrived intact.
    stop.store(true, Ordering::Relaxed);
    let state = receiver.join().expect("receiver");
    let received: u32 = state.received.iter().sum();
    if received as usize != pattern.packets || state.bad != 0 {
        return Err(io::Error::other(format!(
            "{}: wrote {} packets, receiver got {received} (bad {})",
            pattern.name, pattern.packets, state.bad
        )));
    }
    flush_us.sort_by(|a, b| a.partial_cmp(b).unwrap());
    Ok(Run {
        packets: stats.tx_packets,
        bytes,
        reads: 0,
        writes: stats.tx_writes,
        wall_s,
        cpu_us: cpu.total_us(),
        p50_us: percentile(&flush_us, 0.5),
        p99_us: percentile(&flush_us, 0.99),
    })
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

struct Args {
    iters: usize,
    rx_mb: u64,
    tx_packets: usize,
}

impl Args {
    fn parse() -> Self {
        let mut args = Self {
            iters: 5,
            rx_mb: 64,
            tx_packets: 20_000,
        };
        let mut it = std::env::args().skip(1);
        while let Some(arg) = it.next() {
            match arg.as_str() {
                "--iters" => args.iters = it.next().expect("value").parse().expect("iters"),
                "--rx-mb" => args.rx_mb = it.next().expect("value").parse().expect("mb"),
                "--tx-packets" => {
                    args.tx_packets = it.next().expect("value").parse().expect("packets")
                }
                other => panic!("unknown argument {other}"),
            }
        }
        args
    }
}

fn io_pressure() -> String {
    std::fs::read_to_string("/proc/pressure/io")
        .map(|s| s.trim().replace('\n', " "))
        .unwrap_or_else(|_| "n/a".to_owned())
}
/// Runs the `off` and `gso` arms in alternating pairs (A/B, B/A, ...) and
/// reports both medians plus the median of the per-pair ratios. The paired
/// ratio is what survives background drift: a slow minute hits both arms of
/// a pair, not just one.
fn paired<F, Fut>(
    runtime: &tokio::runtime::Runtime,
    label: &str,
    iters: usize,
    mut run: F,
) -> io::Result<()>
where
    F: FnMut(bool) -> Fut,
    Fut: std::future::Future<Output = io::Result<Run>>,
{
    let mut off = Vec::with_capacity(iters);
    let mut gso = Vec::with_capacity(iters);
    for i in 0..iters {
        if i % 2 == 0 {
            off.push(runtime.block_on(run(false))?);
            gso.push(runtime.block_on(run(true))?);
        } else {
            gso.push(runtime.block_on(run(true))?);
            off.push(runtime.block_on(run(false))?);
        }
    }
    summary(&format!("{label} off"), &off);
    summary(&format!("{label} gso"), &gso);
    let mut pps = off
        .iter()
        .zip(&gso)
        .map(|(o, g)| g.pps() / o.pps())
        .collect::<Vec<_>>();
    let mut cpu = off
        .iter()
        .zip(&gso)
        .map(|(o, g)| g.cpu_us_per_packet() / o.cpu_us_per_packet())
        .collect::<Vec<_>>();
    println!(
        "{label:<28} paired gso/off: pps ×{:.2} cpu/pkt ×{:.2} (median of {iters})",
        median(&mut pps),
        median(&mut cpu),
    );
    Ok(())
}

fn main() -> io::Result<()> {
    let args = Args::parse();
    println!("io.pressure: {}", io_pressure());
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");

    println!(
        "\n# RX (kernel -> TUN -> GsoDevice), median of {}",
        args.iters
    );
    for pattern in rx_patterns(args.rx_mb) {
        paired(
            &runtime,
            &format!("rx {}", pattern.name),
            args.iters,
            |gso| rx_run(&pattern, gso),
        )?;
    }

    println!(
        "\n# TX (GsoDevice -> TUN -> local socket), median of {}",
        args.iters
    );
    for pattern in tx_patterns(args.tx_packets) {
        paired(
            &runtime,
            &format!("tx {}", pattern.name),
            args.iters,
            |gso| tx_run(&pattern, gso),
        )?;
    }
    Ok(())
}
