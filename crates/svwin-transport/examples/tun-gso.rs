//! TUN GSO/GRO benchmark: the descriptor boundary before and after
//! `IFF_VNET_HDR` + `TUNSETOFFLOAD`.
//!
//! Run as root (it creates its own interface `svwtest0`, never touching the
//! system tunnel):
//!
//! ```text
//! sudo -E cargo run --release -p svwin-transport --example tun-gso
//! ```
//!
//! Three measurements:
//!
//! * `rx` - a local UDP sender uses `UDP_SEGMENT`; the kernel hands one GSO read
//!   per 46 segments with offload and one packet per read without it. This
//!   exercises the real segmenting/delivering kernel path.
//! * `tx` - userspace writes TCP packets; one write per packet versus GSO
//!   writes of up to 64 KiB.
//! * `lat` - adapter latency over a socketpair, one packet per flush versus a
//!   32-packet batch (p50/p99), to show batching adds no timer delay.
//!
//! `--mark` sets `SO_MARK` on the sender: on hosts with policy routing
//! (`ip rule`) a marked socket resolves through the main table, where the
//! connected route of the test address lives. It never changes routes. The
//! default mark is derived from `ip -4 rule show` (the live tunnel's
//! fwmark, see `scripts/bench/bypass_mark.py`), not a hardcoded 1.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::process::Command;
use std::time::Instant;

use svwin_transport::gso::{
    self, GsoDevice, VIRTIO_NET_HDR_GSO_ECN, VIRTIO_NET_HDR_GSO_UDP_L4, VNET_HDR_LEN, VirtioNetHdr,
};
use svwin_transport::tun::{RawTunFd, RawTunIo, TunDevice};
use tokio::io::AsyncWriteExt;

const MTU: usize = 1500;
const TEST_ADDR: &str = "10.99.0.1/24";
const TEST_DST: [u8; 4] = [10, 99, 0, 2];

struct Args {
    name: String,
    mark: u32,
    rx_mb: u64,
    tx_packets: usize,
    latency_iters: usize,
}

impl Args {
    fn parse() -> Self {
        let mut args = Self {
            name: "svwtest0".to_owned(),
            mark: bypass_mark(),
            rx_mb: 64,
            tx_packets: 100_000,
            latency_iters: 20_000,
        };
        let mut it = std::env::args().skip(1);
        while let Some(arg) = it.next() {
            match arg.as_str() {
                "--name" => args.name = it.next().expect("--name value"),
                "--mark" => {
                    args.mark = it.next().expect("--mark value").parse().expect("mark");
                }
                "--rx-mb" => {
                    args.rx_mb = it.next().expect("--rx-mb value").parse().expect("mb");
                }
                "--tx-packets" => {
                    args.tx_packets = it
                        .next()
                        .expect("--tx-packets value")
                        .parse()
                        .expect("packets");
                }
                "--latency-iters" => {
                    args.latency_iters = it
                        .next()
                        .expect("--latency-iters value")
                        .parse()
                        .expect("iters");
                }
                "--help" | "-h" => {
                    println!(
                        "usage: tun-gso [--name N] [--mark N] [--rx-mb N] [--tx-packets N] [--latency-iters N]"
                    );
                    std::process::exit(0);
                }
                other => panic!("unknown argument {other}"),
            }
        }
        args
    }
}

fn main() {
    let args = Args::parse();
    // SAFETY: `geteuid` has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("tun-gso needs root (TUNSETIFF/TUNSETOFFLOAD)");
        std::process::exit(1);
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");

    println!("host: {}", linux_release());
    println!("config: name={} mark={} mtu={MTU}", args.name, args.mark);
    println!();
    rx_benchmarks(&runtime, &args);
    println!();
    tx_benchmarks(&runtime, &args);
    println!();
    latency_benchmark(&runtime, &args);
}

fn linux_release() -> String {
    std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|s| s.trim().to_owned())
        .unwrap_or_else(|_| "unknown".to_owned())
}

// ---------------------------------------------------------------------------
// Interface helpers
// ---------------------------------------------------------------------------

struct TestTun {
    fd: OwnedFd,
    name: String,
}

impl TestTun {
    fn create(name: &str, vnet: bool) -> io::Result<Self> {
        const TUNSETIFF: libc::c_ulong = 0x400454ca;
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
        let flags = IFF_TUN | IFF_NO_PI | if vnet { IFF_VNET_HDR } else { 0 };
        req[16..18].copy_from_slice(&flags.to_ne_bytes());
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

    fn has_vnet_header(&self) -> bool {
        let mut req = [0u8; 40];
        // SAFETY: `req` is a full `ifreq` and the descriptor is live.
        let rc = unsafe { libc::ioctl(self.fd.as_raw_fd(), 0x800454d2, req.as_mut_ptr()) };
        rc >= 0 && u16::from_ne_bytes([req[16], req[17]]) & 0x4000 != 0
    }

    fn up(&self) -> io::Result<()> {
        // The RX phase floods the queue with 46-packet bursts; without a deep
        // queue the baseline (one packet per read) drops and the comparison
        // measures drops instead of syscalls.
        run_ip(&["link", "set", &self.name, "txqueuelen", "20000"])?;
        run_ip(&["link", "set", &self.name, "up"])
    }

    fn add_address(&self) -> io::Result<()> {
        run_ip(&["addr", "add", TEST_ADDR, "dev", &self.name])
    }
}

impl Drop for TestTun {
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

// ---------------------------------------------------------------------------
// CPU accounting
// ---------------------------------------------------------------------------

#[derive(Default, Clone, Copy)]
struct Cpu {
    user_us: u64,
    sys_us: u64,
}

impl Cpu {
    fn now() -> Self {
        let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
        // SAFETY: `usage` is a valid `rusage` for the call.
        unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut usage) };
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

    fn total_ms(self) -> f64 {
        (self.user_us + self.sys_us) as f64 / 1000.0
    }
}

// ---------------------------------------------------------------------------
// Packet builders
// ---------------------------------------------------------------------------

fn checksum(mut data: &[u8], mut sum: u32) -> u16 {
    while let [a, b, rest @ ..] = data {
        sum += u32::from(u16::from_be_bytes([*a, *b]));
        data = rest;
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

fn ipv4_header(proto: u8, payload_len: u16) -> [u8; 20] {
    let mut h = [0u8; 20];
    h[0] = 0x45;
    h[2..4].copy_from_slice(&(20 + payload_len).to_be_bytes());
    h[4..6].copy_from_slice(&1u16.to_be_bytes());
    h[8] = 64;
    h[9] = proto;
    h[12..16].copy_from_slice(&[10, 99, 0, 1]);
    h[16..20].copy_from_slice(&TEST_DST);
    let sum = checksum(&h, 0);
    h[10..12].copy_from_slice(&sum.to_be_bytes());
    h
}

/// IPv4 + TCP packet with a valid checksum.
fn tcp_packet(seq: u32, payload_len: usize, last: bool) -> Vec<u8> {
    let mut p = vec![0u8; 40 + payload_len];
    p[..20].copy_from_slice(&ipv4_header(6, (20 + payload_len) as u16));
    p[20..22].copy_from_slice(&443u16.to_be_bytes());
    p[22..24].copy_from_slice(&50000u16.to_be_bytes());
    p[24..28].copy_from_slice(&seq.to_be_bytes());
    p[28..32].copy_from_slice(&7u32.to_be_bytes());
    p[32] = 5 << 4;
    p[33] = 0x10 | if last { 0x08 } else { 0 };
    p[34..36].copy_from_slice(&65535u16.to_be_bytes());
    for (i, byte) in p[40..].iter_mut().enumerate() {
        *byte = (i & 0xff) as u8;
    }
    let psum = pseudo_v4([10, 99, 0, 1], TEST_DST, 6, (20 + payload_len) as u16);
    let sum = checksum(&p[20..], psum);
    p[36..38].copy_from_slice(&sum.to_be_bytes());
    p
}

// ---------------------------------------------------------------------------
// RX: local UDP_SEGMENT through the TUN
// ---------------------------------------------------------------------------

fn rx_benchmarks(_runtime: &tokio::runtime::Runtime, args: &Args) {
    let segment = 1400usize;
    let segments = 46usize;
    let bursts = args.rx_mb * 1024 * 1024 / (segment * segments) as u64;
    // One burst at a time: send 46 segments, then read exactly what that
    // burst produced. This keeps the TUN queue out of the measurement and
    // compares syscalls per byte, not drops.
    for offload in [false, true] {
        let tun = TestTun::create(&args.name, offload).expect("create TUN");
        tun.up().expect("link up");
        tun.add_address().expect("address");
        if offload {
            match gso::apply_offload(tun.fd.as_raw_fd()) {
                Ok(mask) => {
                    assert!(tun.has_vnet_header(), "IFF_VNET_HDR must be set");
                    println!("rx offload=on: {}", describe_offload(mask));
                }
                Err(error) => {
                    println!("rx offload=on: negotiation failed: {error}; skipped");
                    continue;
                }
            }
        }
        let socket = udp_sender(args.mark);
        let mut buf = vec![0u8; 70_000];
        let cpu = Cpu::now();
        let started = Instant::now();
        let mut reads = 0u64;
        let mut packets = 0u64;
        let mut bytes = 0u64;
        let mut noise = 0u64;
        let mut timeouts = 0u64;
        'outer: for _ in 0..bursts {
            if send_gso_burst(socket.as_raw_fd(), segment, segments) != (segment * segments) {
                break;
            }
            let wanted = if offload { 1 } else { segments };
            let mut got = 0usize;
            while got < wanted {
                let Some(n) = read_tun(tun.fd.as_raw_fd(), &mut buf) else {
                    timeouts += 1;
                    break 'outer;
                };
                reads += 1;
                if is_test_udp(&buf[..n], offload) {
                    got += 1;
                    packets += if offload { segments as u64 } else { 1 };
                    bytes += n as u64;
                } else {
                    noise += 1;
                }
            }
        }
        let elapsed = started.elapsed();
        let cpu = Cpu::now().since(cpu);
        println!(
            "rx offload={:<3} bytes={:>10} reads={:>7} packets={:>7} segs/read={:>6.2} \
             noise={noise} timeouts={timeouts} wall={:>7.1} ms cpu={:>7.1} ms ({:>4.1}%) {:.2} Gbit/s",
            if offload { "on" } else { "off" },
            bytes,
            reads,
            packets,
            packets as f64 / reads.max(1) as f64,
            elapsed.as_secs_f64() * 1000.0,
            cpu.total_ms(),
            cpu.total_ms() / (elapsed.as_secs_f64() * 1000.0) * 100.0,
            bytes as f64 * 8.0 / elapsed.as_secs_f64() / 1e9,
        );
        drop(tun);
    }
}

/// Blocking read with a 2 s poll timeout; `None` on timeout.
fn read_tun(fd: RawFd, buf: &mut [u8]) -> Option<usize> {
    let mut pollfd = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: one valid `pollfd` for the call.
    let ready = unsafe { libc::poll(&mut pollfd, 1, 2000) };
    if ready <= 0 {
        return None;
    }
    // SAFETY: `buf` is a live mutable slice and `fd` is open.
    let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
    (n > 0).then_some(n as usize)
}

fn is_test_udp(packet: &[u8], vnet: bool) -> bool {
    let packet = if vnet {
        match VirtioNetHdr::parse(packet) {
            Ok(hdr) if hdr.gso_type & !VIRTIO_NET_HDR_GSO_ECN == VIRTIO_NET_HDR_GSO_UDP_L4 => {
                &packet[VNET_HDR_LEN..]
            }
            _ => return false,
        }
    } else {
        packet
    };
    packet.len() > 28
        && packet[0] >> 4 == 4
        && packet[9] == 17
        && u16::from_be_bytes([packet[22], packet[23]]) == 9999
}

/// Bypass mark of the live tunnel from `ip -4 rule show` (same derivation
/// as `scripts/bench/bypass_mark.py`): the `fwmark ... lookup main`
/// companion of a `lookup 1000..=1255` rule, else the first such fwmark
/// rule, else the historical 1 when `ip` cannot be read.
fn bypass_mark() -> u32 {
    let Ok(out) = Command::new("ip").args(["-4", "rule", "show"]).output() else {
        return 1;
    };
    if !out.status.success() {
        return 1;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut rules: Vec<(Option<u32>, Option<u32>, Option<&str>)> = Vec::new();
    for line in text.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        let prio = tokens
            .first()
            .and_then(|t| t.trim_end_matches(':').parse::<u32>().ok());
        let (mut fwmark, mut lookup) = (None, None);
        for w in tokens.windows(2) {
            match w[0] {
                "fwmark" => {
                    let v = w[1].split('/').next().unwrap_or("");
                    fwmark = u32::from_str_radix(v.strip_prefix("0x").unwrap_or(v), 16).ok();
                }
                "lookup" => lookup = Some(w[1]),
                _ => {}
            }
        }
        rules.push((prio, fwmark, lookup));
    }
    for (prio, _, lookup) in &rules {
        let Some(table) = lookup.and_then(|v| v.parse::<u32>().ok()) else {
            continue;
        };
        if !(1000..=1255).contains(&table) {
            continue;
        }
        if let Some(p) = prio
            && *p > 0
            && let Some(&(_, Some(mark), _)) = rules
                .iter()
                .find(|(pp, m, l)| *pp == Some(*p - 1) && m.is_some() && *l == Some("main"))
        {
            return mark;
        }
        let paired = 0x5300 + (table - 1000);
        if rules
            .iter()
            .any(|(_, m, l)| *m == Some(paired) && *l == Some("main"))
        {
            return paired;
        }
    }
    rules
        .iter()
        .find_map(|(_, m, l)| (*l == Some("main")).then_some(*m).flatten())
        .unwrap_or(1)
}

fn udp_sender(mark: u32) -> OwnedFd {
    // SAFETY: a plain socket creation; the descriptor is closed on drop.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    assert!(fd >= 0, "socket: {}", io::Error::last_os_error());
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    if mark != 0 {
        let value: libc::c_int = mark as libc::c_int;
        // SAFETY: `fd` is live and `value` outlives the call.
        let rc = unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_MARK,
                &value as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        assert_eq!(rc, 0, "SO_MARK: {}", io::Error::last_os_error());
    }
    fd
}

/// Sends one `UDP_SEGMENT` datagram covering `segment * segments` payload
/// bytes; returns the UDP payload length accepted.
fn send_gso_burst(fd: RawFd, segment: usize, segments: usize) -> usize {
    let mut dst: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    dst.sin_family = libc::AF_INET as libc::sa_family_t;
    dst.sin_port = 9999u16.to_be();
    dst.sin_addr.s_addr = u32::from_ne_bytes(TEST_DST);
    let payload = vec![0xabu8; segment * segments];
    let mut cmsg = [0u8; 32];
    let mut iov = libc::iovec {
        iov_base: payload.as_ptr() as *mut libc::c_void,
        iov_len: payload.len(),
    };
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_name = &mut dst as *mut _ as *mut libc::c_void;
    msg.msg_namelen = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg.as_mut_ptr().cast();
    msg.msg_controllen = cmsg.len();
    // SAFETY: build the UDP_SEGMENT control message in our buffer.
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

// ---------------------------------------------------------------------------
// TX: userspace writes into the TUN
// ---------------------------------------------------------------------------

fn tx_benchmarks(runtime: &tokio::runtime::Runtime, args: &Args) {
    let payload = 1400usize;
    let packets: Vec<Vec<u8>> = (0..args.tx_packets)
        .map(|i| {
            let seq = (i * payload) as u32;
            tcp_packet(seq, payload, i + 1 == args.tx_packets)
        })
        .collect();
    let total_bytes: u64 = packets.iter().map(|p| p.len() as u64).sum();

    for offload in [false, true] {
        let tun = TestTun::create(&args.name, offload).expect("create TUN");
        tun.up().expect("link up");
        let mut offload_mask = 0u32;
        if offload {
            match gso::apply_offload(tun.fd.as_raw_fd()) {
                Ok(mask) => {
                    offload_mask = mask.mask;
                    println!("tx offload=on: {}", describe_offload(mask));
                }
                Err(error) => {
                    println!("tx offload=on: negotiation failed: {error}; skipped");
                    continue;
                }
            }
        }
        let cpu = Cpu::now();
        let started = Instant::now();
        let (writes, segments) = runtime.block_on(async {
            let raw = tun.raw();
            match offload {
                true => {
                    let mut device = TunDevice::gso(raw, MTU, offload_mask).expect("gso device");
                    write_batches(&mut device, &packets, 64 * 1024).await;
                    let stats = device.gso_stats().expect("gso stats");
                    (stats.tx_writes, stats.tx_packets)
                }
                false => {
                    let mut device = TunDevice::plain(raw, MTU, 64).expect("plain device");
                    write_batches(&mut device, &packets, 64 * 1024).await;
                    let stats = device.packet_stats().expect("plain stats");
                    (stats.write_syscalls, stats.tx_packets)
                }
            }
        });
        let elapsed = started.elapsed();
        let cpu = Cpu::now().since(cpu);
        println!(
            "tx offload={:<3} bytes={:>10} writes={:>7} packets={:>7} segs/write={:>6.2} \
             wall={:>7.1} ms cpu={:>7.1} ms ({:>4.1}%) {:.2} Gbit/s",
            if offload { "on" } else { "off" },
            total_bytes,
            writes,
            segments,
            segments as f64 / writes.max(1) as f64,
            elapsed.as_secs_f64() * 1000.0,
            cpu.total_ms(),
            cpu.total_ms() / (elapsed.as_secs_f64() * 1000.0) * 100.0,
            total_bytes as f64 * 8.0 / elapsed.as_secs_f64() / 1e9,
        );
        drop(tun);
    }
}

/// Mimics the stack writer: write packets and flush once per 64 KiB round.
async fn write_batches<W: tokio::io::AsyncWrite + Unpin>(
    device: &mut W,
    packets: &[Vec<u8>],
    byte_cap: usize,
) {
    let mut bytes = 0usize;
    for packet in packets {
        device.write_all(packet).await.expect("write");
        bytes += packet.len();
        if bytes >= byte_cap {
            device.flush().await.expect("flush");
            bytes = 0;
        }
    }
    device.flush().await.expect("flush");
}

fn describe_offload(offload: gso::Offload) -> String {
    format!(
        "offload mask 0x{:x} (tso4={} tso6={} uso={})",
        offload.mask,
        offload.tso4(),
        offload.tso6(),
        offload.uso()
    )
}

// ---------------------------------------------------------------------------
// Latency: GsoDevice over a socketpair, batch 1 vs 32
// ---------------------------------------------------------------------------

fn latency_benchmark(runtime: &tokio::runtime::Runtime, args: &Args) {
    use std::sync::atomic::{AtomicBool, Ordering};
    for batch in [1usize, 32] {
        let mut fds = [0 as RawFd; 2];
        // SAFETY: `fds` has room for two descriptors; `socketpair` fills both.
        let rc = unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM, 0, fds.as_mut_ptr()) };
        assert_eq!(rc, 0, "socketpair: {}", io::Error::last_os_error());
        // SAFETY: fresh descriptors owned by us.
        let (device_fd, peer_fd) =
            unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
        // A large send buffer removes the socketpair from the latency
        // measurement: the numbers are the adapter plus one write syscall,
        // which is what the kernel does with a TUN write as well.
        let sndbuf: libc::c_int = 8 * 1024 * 1024;
        for fd in [fds[0], fds[1]] {
            // SAFETY: both descriptors are live; `sndbuf` outlives the call.
            unsafe {
                libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_SNDBUF,
                    &sndbuf as *const _ as *const libc::c_void,
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
            }
        }
        // The drainer may start after the measured loop on a busy machine, so
        // it stops on a flag instead of relying on EOF ordering.
        let done = std::sync::Arc::new(AtomicBool::new(false));
        let drainer_done = std::sync::Arc::clone(&done);
        let drainer = std::thread::spawn(move || {
            // SAFETY: `peer_fd` is live for the whole thread.
            unsafe {
                let flags = libc::fcntl(peer_fd.as_raw_fd(), libc::F_GETFL);
                libc::fcntl(peer_fd.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK);
            }
            let mut buf = vec![0u8; 70_000];
            let mut total = 0u64;
            loop {
                // SAFETY: `peer_fd` is live; `buf` is writable.
                let n =
                    unsafe { libc::read(peer_fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
                if n > 0 {
                    total += n as u64;
                    continue;
                }
                if drainer_done.load(Ordering::Relaxed) {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_micros(50));
            }
            total
        });
        let latency = runtime.block_on(async {
            let raw = RawTunFd::from_owned(device_fd);
            let io = RawTunIo::new(raw).expect("register");
            let mut device = GsoDevice::new(io, MTU);
            let packets: Vec<Vec<u8>> = (0..batch)
                .map(|i| tcp_packet((i * 1400) as u32, 1400, i + 1 == batch))
                .collect();
            let mut samples = Vec::with_capacity(args.latency_iters);
            for _ in 0..args.latency_iters {
                let started = Instant::now();
                for packet in &packets {
                    device.write_all(packet).await.expect("write");
                }
                device.flush().await.expect("flush");
                samples.push(started.elapsed().as_secs_f64() * 1e6);
            }
            samples.sort_by(|a, b| a.partial_cmp(b).unwrap());
            let p = |q: f64| samples[((samples.len() - 1) as f64 * q) as usize];
            (p(0.5), p(0.99), p(0.999))
        });
        done.store(true, Ordering::Relaxed);
        let drained = drainer.join().expect("drainer");
        println!(
            "lat batch={batch:<2} packets={:>7} drained={drained:>10} p50={:>7.1} us \
             p99={:>7.1} us p999={:>8.1} us per-packet p99={:>6.1} us",
            args.latency_iters * batch,
            latency.0,
            latency.1,
            latency.2,
            latency.1 / batch as f64,
        );
    }
}
