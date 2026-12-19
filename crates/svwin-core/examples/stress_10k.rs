//! Full-path stress after the optimization wave: 10 000 concurrent TCP
//! connections through the userspace stack, a VLESS-encryption mock and an
//! echo backend; 1 000 UDP flows; 1 000 mux sessions; plus 10 open/close
//! cycles of 1 000 connections that must return RSS to the baseline.
//!
//! ```text
//! peer --raw TCP--> NetStack --> accept --> VLESS-mock relay --> echo
//!                                       \--> UDP echo (1 000 flows)
//! MuxOutbound (1 000 sessions) --> in-memory carrier --> mux echo
//! ```
//!
//! One process per run (RSS and the allocator are process-wide). A counting
//! global allocator tracks live/peak heap bytes; `/proc/self/status` gives
//! RSS/VmHWM, `/proc/self/fd` the fd count and `/proc/self/stat` process CPU.
//!
//! Run:
//!   cargo run -p svwin-core --release --example stress_10k -- \
//!       --conns 10000 --udp-flows 1000 --mux-sessions 1000 --cycles 10
//!
//! `--legacy` turns the wave's runtime knobs back to their pre-wave values
//! (no adaptive buffers, no BDP autotune, pacing off, 128 KiB socket buffers,
//! effectively unbounded mux queue budget) for an in-binary before/after.

#[cfg(not(feature = "stress-jemalloc"))]
use std::alloc::System;
use std::alloc::{GlobalAlloc, Layout};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use svwin_core::mux::{MuxCarrier, MuxOptions, MuxOutbound};
use svwin_core::outbound::{BoxedStream, Outbound, OutboundError, Target};
use svwin_proto::vless::VlessAddress;
use svwin_transport::pacing::{PacingConfig, PacingMode};
use svwin_transport::stack::{
    BufferAdaptation, BufferAutotune, NetStack, StackConfig, StackHandle, TcpAbortHandle,
    TcpIncoming, TcpStream, UdpMeta,
};
#[cfg(feature = "stress-jemalloc")]
use tikv_jemallocator::Jemalloc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::net::{TcpListener, TcpStream as EchoStream};
use tokio::runtime::Runtime;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;
use tokio::time::timeout;

const STACK_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
const PEER_IP: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);
const APP_PORT: u16 = 443;
const UDP_PORT: u16 = 53;
const TIMEOUT: Duration = Duration::from_secs(60);
/// How long a UDP socket without traffic is kept by the stand's stack.
const UDP_IDLE: Duration = Duration::from_secs(3);
/// Pause after closing connections, before RSS is sampled again: the socket
/// pool returns buffers on its idle timeout.
const POOL_IDLE: Duration = Duration::from_millis(1500);

const TCP_FIN: u8 = 0x01;
const TCP_SYN: u8 = 0x02;
const TCP_ACK: u8 = 0x10;

// ---------------------------------------------------------------------------
// Counting allocator
// ---------------------------------------------------------------------------

/// Counts heap traffic while forwarding to the production release allocator
/// (jemalloc, T185); the counters are what distinguishes a leak from an
/// allocator that has not returned pages yet.
struct Counting<A>(A);

static ALLOCS: AtomicUsize = AtomicUsize::new(0);
static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

fn record_alloc(size: usize) {
    ALLOCS.fetch_add(1, Ordering::Relaxed);
    let live = LIVE.fetch_add(size, Ordering::Relaxed) + size;
    PEAK.fetch_max(live, Ordering::Relaxed);
}

fn record_dealloc(size: usize) {
    LIVE.fetch_sub(size, Ordering::Relaxed);
}

unsafe impl<A: GlobalAlloc> GlobalAlloc for Counting<A> {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        record_alloc(layout.size());
        // SAFETY: forwarded from the caller.
        unsafe { self.0.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        record_dealloc(layout.size());
        // SAFETY: forwarded from the caller.
        unsafe { self.0.dealloc(ptr, layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        record_alloc(layout.size());
        // SAFETY: forwarded from the caller.
        unsafe { self.0.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        record_alloc(new_size);
        record_dealloc(layout.size());
        // SAFETY: forwarded from the caller.
        unsafe { self.0.realloc(ptr, layout, new_size) }
    }
}

#[cfg(feature = "stress-jemalloc")]
#[global_allocator]
static GLOBAL: Counting<Jemalloc> = Counting(Jemalloc);

#[cfg(not(feature = "stress-jemalloc"))]
#[global_allocator]
static GLOBAL: Counting<System> = Counting(System);

#[derive(Clone, Copy, Default)]
struct Heap {
    live: usize,
    peak: usize,
}

fn heap() -> Heap {
    Heap {
        live: LIVE.load(Ordering::Relaxed),
        peak: PEAK.load(Ordering::Relaxed),
    }
}

/// Number of allocations so far (diagnostic, not part of the RSS check).
fn alloc_count() -> usize {
    ALLOCS.load(Ordering::Relaxed)
}

// ---------------------------------------------------------------------------
// Arguments
// ---------------------------------------------------------------------------

struct Args {
    conns: usize,
    udp_flows: usize,
    mux_sessions: usize,
    payload: usize,
    record: usize,
    cycles: usize,
    cycle_conns: usize,
    retain: Duration,
    legacy: bool,
    adaptive: bool,
    autotune: bool,
    pacing: bool,
    out: PathBuf,
}

impl Args {
    fn parse() -> Self {
        let argv: Vec<String> = std::env::args().skip(1).collect();
        let flag = |name: &str| -> Option<String> {
            argv.iter()
                .position(|arg| arg == name)
                .and_then(|index| argv.get(index + 1))
                .cloned()
        };
        let flag_usize = |name: &str, default: usize| -> usize {
            flag(name)
                .and_then(|value| value.parse().ok())
                .unwrap_or(default)
        };
        Self {
            conns: flag_usize("--conns", 10_000),
            udp_flows: flag_usize("--udp-flows", 1000),
            mux_sessions: flag_usize("--mux-sessions", 1000),
            payload: flag_usize("--payload", 256),
            record: flag_usize("--record", 1024).max(64),
            cycles: flag_usize("--cycles", 10),
            cycle_conns: flag_usize("--cycle-conns", 1000),
            retain: Duration::from_secs(flag_usize("--retain-secs", 30) as u64),
            legacy: argv.iter().any(|arg| arg == "--legacy"),
            adaptive: !argv.iter().any(|arg| arg == "--no-adaptive"),
            autotune: !argv.iter().any(|arg| arg == "--no-autotune"),
            pacing: !argv.iter().any(|arg| arg == "--no-pacing"),
            out: flag("--out")
                .unwrap_or_else(|| "dist/stress-10k.csv".to_string())
                .into(),
        }
    }

    fn stack_config(&self, conns: usize) -> StackConfig {
        let mut config = StackConfig {
            max_tcp_sockets: conns + 256,
            tcp_listen_backlog: 16,
            tcp_accept_queue: 256,
            udp_socket_idle: UDP_IDLE,
            ..StackConfig::default()
        };
        config.tcp_socket_buf = 128 * 1024;
        if !self.legacy && self.adaptive {
            config.adaptive_buffers = Some(BufferAdaptation {
                above_conns: 2000,
                socket_buf: 16 * 1024,
            });
        }
        if !self.legacy && self.autotune {
            config.tcp_buffer_autotune = Some(BufferAutotune::default());
        } else {
            config.tcp_buffer_autotune = None;
        }
        config.pacing = if self.legacy || !self.pacing {
            PacingConfig {
                mode: PacingMode::Off,
                ..PacingConfig::default()
            }
        } else {
            PacingConfig::default()
        };
        config
    }

    fn mux_options(&self) -> MuxOptions {
        MuxOptions {
            // Pre-wave the budget was per-session (64 x 8 KiB), i.e. unbounded
            // in the number of sessions; 512 MiB stands in for "no global cap"
            // at 1000 sessions.
            queue_budget_bytes: if self.legacy {
                512 * 1024 * 1024
            } else {
                MuxOptions::default().queue_budget_bytes
            },
            ..MuxOptions::default()
        }
    }
}

// ---------------------------------------------------------------------------
// Process metrics
// ---------------------------------------------------------------------------

fn clock_ticks() -> u64 {
    static HZ: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *HZ.get_or_init(|| {
        String::from_utf8_lossy(
            &std::process::Command::new("getconf")
                .arg("CLK_TCK")
                .output()
                .expect("getconf CLK_TCK")
                .stdout,
        )
        .trim()
        .parse()
        .unwrap_or(100)
    })
}

fn cpu_ticks() -> u64 {
    let stat = std::fs::read_to_string("/proc/self/stat").unwrap_or_default();
    let Some(after) = stat.rsplit_once(')').map(|(_, rest)| rest) else {
        return 0;
    };
    let fields: Vec<&str> = after.split_whitespace().collect();
    fields
        .get(11)
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0)
        + fields
            .get(12)
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0)
}

fn rss_kb() -> (u64, u64) {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let mut rss = 0;
    let mut hwm = 0;
    for line in status.lines() {
        if let Some(value) = line.strip_prefix("VmRSS:") {
            rss = value
                .trim()
                .trim_end_matches("kB")
                .trim()
                .parse()
                .unwrap_or(0);
        } else if let Some(value) = line.strip_prefix("VmHWM:") {
            hwm = value
                .trim()
                .trim_end_matches("kB")
                .trim()
                .parse()
                .unwrap_or(0);
        }
    }
    (rss, hwm)
}

fn fd_count() -> u64 {
    std::fs::read_dir("/proc/self/fd")
        .map(|entries| entries.filter_map(Result::ok).count() as u64)
        .unwrap_or(0)
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return f64::NAN;
    }
    sorted[(((sorted.len() - 1) as f64) * p).round() as usize]
}

fn mib(kb: u64) -> f64 {
    kb as f64 / 1024.0
}

// ---------------------------------------------------------------------------
// Packet construction and parsing
// ---------------------------------------------------------------------------

fn checksum(bytes: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let (chunks, remainder) = bytes.as_chunks::<2>();
    for chunk in chunks {
        sum += u32::from(u16::from_be_bytes(*chunk));
    }
    if let [last] = remainder {
        sum += u32::from(*last) << 8;
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn l4_checksum(src: Ipv4Addr, dst: Ipv4Addr, protocol: u8, segment: &[u8]) -> u16 {
    let mut pseudo = Vec::with_capacity(12 + segment.len());
    pseudo.extend_from_slice(&src.octets());
    pseudo.extend_from_slice(&dst.octets());
    pseudo.push(0);
    pseudo.push(protocol);
    pseudo.extend_from_slice(&(segment.len() as u16).to_be_bytes());
    pseudo.extend_from_slice(segment);
    checksum(&pseudo)
}

fn ipv4_packet(src: Ipv4Addr, dst: Ipv4Addr, protocol: u8, payload: &[u8]) -> Vec<u8> {
    let total = 20 + payload.len();
    let mut packet = vec![0u8; total];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    packet[4..6].copy_from_slice(&1u16.to_be_bytes());
    packet[8] = 64;
    packet[9] = protocol;
    packet[12..16].copy_from_slice(&src.octets());
    packet[16..20].copy_from_slice(&dst.octets());
    let header = checksum(&packet[..20]);
    packet[10..12].copy_from_slice(&header.to_be_bytes());
    packet[20..].copy_from_slice(payload);
    packet
}

fn tcp_packet(
    src: SocketAddr,
    dst: SocketAddr,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let mut segment = vec![0u8; 20];
    segment[0..2].copy_from_slice(&src.port().to_be_bytes());
    segment[2..4].copy_from_slice(&dst.port().to_be_bytes());
    segment[4..8].copy_from_slice(&seq.to_be_bytes());
    segment[8..12].copy_from_slice(&ack.to_be_bytes());
    segment[12] = 5 << 4;
    segment[13] = flags;
    segment[14..16].copy_from_slice(&65535u16.to_be_bytes());
    segment.extend_from_slice(payload);
    let (IpAddr::V4(src_ip), IpAddr::V4(dst_ip)) = (src.ip(), dst.ip()) else {
        panic!("stress harness uses IPv4 only");
    };
    let csum = l4_checksum(src_ip, dst_ip, 6, &segment);
    segment[16..18].copy_from_slice(&csum.to_be_bytes());
    ipv4_packet(src_ip, dst_ip, 6, &segment)
}

fn udp_packet(src: SocketAddr, dst: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut segment = vec![0u8; 8];
    segment[0..2].copy_from_slice(&src.port().to_be_bytes());
    segment[2..4].copy_from_slice(&dst.port().to_be_bytes());
    segment[4..6].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    segment.extend_from_slice(payload);
    let (IpAddr::V4(src_ip), IpAddr::V4(dst_ip)) = (src.ip(), dst.ip()) else {
        panic!("stress harness uses IPv4 only");
    };
    let csum = l4_checksum(src_ip, dst_ip, 17, &segment);
    segment[6..8].copy_from_slice(&csum.to_be_bytes());
    ipv4_packet(src_ip, dst_ip, 17, &segment)
}

struct Parsed {
    protocol: u8,
    payload: Vec<u8>,
}

fn parse(packet: &[u8]) -> Parsed {
    let ihl = usize::from(packet[0] & 0x0f) * 4;
    let total = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    Parsed {
        protocol: packet[9],
        payload: packet[ihl..total].to_vec(),
    }
}

struct TcpFields {
    flags: u8,
    payload: Vec<u8>,
    seq: u32,
}

fn tcp_fields(segment: &[u8]) -> TcpFields {
    let header = usize::from(segment[12] >> 4) * 4;
    TcpFields {
        flags: segment[13],
        payload: segment[header..].to_vec(),
        seq: u32::from_be_bytes([segment[4], segment[5], segment[6], segment[7]]),
    }
}

fn udp_fields(segment: &[u8]) -> (u16, u16, Vec<u8>) {
    let src = u16::from_be_bytes([segment[0], segment[1]]);
    let dst = u16::from_be_bytes([segment[2], segment[3]]);
    (src, dst, segment[8..].to_vec())
}

// ---------------------------------------------------------------------------
// In-memory packet device and harness
// ---------------------------------------------------------------------------

struct PacketDevice {
    rx: mpsc::UnboundedReceiver<Bytes>,
    tx: mpsc::UnboundedSender<Bytes>,
}

impl AsyncRead for PacketDevice {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(packet)) => {
                if packet.len() > buf.remaining() {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "packet does not fit into the read buffer",
                    )));
                }
                buf.put_slice(&packet);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(None) => Poll::Ready(Ok(())),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for PacketDevice {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.tx
            .send(Bytes::copy_from_slice(buf))
            .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?;
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

fn packet_device() -> (PacketDevice, PacketDevice) {
    let (to_stack_tx, to_stack_rx) = mpsc::unbounded_channel();
    let (from_stack_tx, from_stack_rx) = mpsc::unbounded_channel();
    (
        PacketDevice {
            rx: to_stack_rx,
            tx: from_stack_tx,
        },
        PacketDevice {
            rx: from_stack_rx,
            tx: to_stack_tx,
        },
    )
}

struct Harness {
    device: PacketDevice,
    handle: StackHandle,
    tcp: mpsc::Receiver<TcpIncoming>,
}

impl Harness {
    fn new(config: StackConfig) -> Self {
        let (stack_device, test_device) = packet_device();
        let handle = NetStack::spawn(stack_device, config);
        let tcp = handle.tcp_incoming().expect("TCP accept queue");
        let mut udp_in = handle.udp_incoming().expect("UDP queue");
        let sender = handle.udp_sender();
        tokio::spawn(async move {
            while let Some((meta, payload)) = udp_in.recv().await {
                let reply = UdpMeta {
                    src: meta.dst,
                    dst: meta.src,
                };
                if sender.send(reply, payload).await.is_err() {
                    break;
                }
            }
        });
        Self {
            device: test_device,
            handle,
            tcp,
        }
    }

    async fn send(&mut self, packet: &[u8]) {
        self.device.write_all(packet).await.expect("device write");
    }

    async fn recv(&mut self) -> Vec<u8> {
        let mut buffer = vec![0u8; 4096];
        let len = timeout(TIMEOUT, self.device.read(&mut buffer))
            .await
            .expect("timed out waiting for a packet")
            .expect("device read failed");
        buffer.truncate(len);
        buffer
    }

    fn drain(&mut self) {
        while self.device.rx.try_recv().is_ok() {}
    }

    async fn shutdown(self) {
        timeout(TIMEOUT, self.handle.shutdown())
            .await
            .expect("shutdown timed out")
            .expect("shutdown failed");
    }
}

struct Peer {
    src: SocketAddr,
    dst: SocketAddr,
    seq: u32,
    ack: u32,
}

impl Peer {
    fn new(source_port: u16) -> Self {
        Self {
            src: SocketAddr::new(IpAddr::V4(STACK_IP), source_port),
            dst: SocketAddr::new(IpAddr::V4(PEER_IP), APP_PORT),
            seq: 1000,
            ack: 0,
        }
    }

    fn packet(&self, flags: u8, payload: &[u8]) -> Vec<u8> {
        tcp_packet(self.src, self.dst, self.seq, self.ack, flags, payload)
    }

    fn syn(&mut self) -> Vec<u8> {
        let packet = self.packet(TCP_SYN, &[]);
        self.seq = self.seq.wrapping_add(1);
        packet
    }

    fn ack(&self) -> Vec<u8> {
        self.packet(TCP_ACK, &[])
    }

    fn data(&mut self, payload: &[u8]) -> Vec<u8> {
        let packet = self.packet(TCP_ACK, payload);
        self.seq = self.seq.wrapping_add(payload.len() as u32);
        packet
    }

    fn absorb(&mut self, packet: &[u8]) {
        let parsed = parse(packet);
        let fields = tcp_fields(&parsed.payload);
        self.ack = fields
            .seq
            .wrapping_add(fields.payload.len() as u32)
            .wrapping_add(u32::from(fields.flags & TCP_SYN != 0))
            .wrapping_add(u32::from(fields.flags & TCP_FIN != 0));
    }
}

async fn handshake(harness: &mut Harness, peer: &mut Peer) -> TcpIncoming {
    harness.send(&peer.syn()).await;
    loop {
        let packet = harness.recv().await;
        let parsed = parse(&packet);
        if parsed.protocol != 6 {
            continue;
        }
        let fields = tcp_fields(&parsed.payload);
        if fields.flags & (TCP_SYN | TCP_ACK) == TCP_SYN | TCP_ACK {
            peer.absorb(&packet);
            break;
        }
    }
    harness.send(&peer.ack()).await;
    timeout(TIMEOUT, harness.tcp.recv())
        .await
        .expect("accept timed out")
        .expect("accept queue closed")
}

async fn recv_echo(harness: &mut Harness, peer: &mut Peer, len: usize) -> Vec<u8> {
    loop {
        let packet = harness.recv().await;
        let parsed = parse(&packet);
        if parsed.protocol != 6 {
            continue;
        }
        let fields = tcp_fields(&parsed.payload);
        peer.absorb(&packet);
        if fields.payload.len() == len {
            harness.send(&peer.ack()).await;
            return fields.payload;
        }
    }
}

async fn close_all(harness: &mut Harness, aborts: &[TcpAbortHandle]) {
    for abort in aborts {
        abort.abort().await;
    }
    let deadline = Instant::now() + TIMEOUT;
    loop {
        let active = harness.handle.stats().tcp_active;
        if active == 0 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "connections did not close: {active} active"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    harness.drain();
}

// ---------------------------------------------------------------------------
// VLESS-encryption mock
// ---------------------------------------------------------------------------

/// Mock of the VLESS record layer: each write is framed as
/// `len:u16 | nonce:u32 | payload xor keystream`, and the echoed record is
/// decrypted back. Cheap on purpose - it measures the extra copy/frame path and
/// the buffers, not the cipher.
struct MockVless {
    key: u32,
    plain: Vec<u8>,
    record: Vec<u8>,
    reply: Vec<u8>,
    decrypted: Vec<u8>,
}

impl MockVless {
    fn new(record: usize) -> Self {
        Self {
            key: 0x9E37_79B9,
            plain: vec![0u8; record],
            record: Vec::with_capacity(record + 8),
            reply: vec![0u8; record + 8],
            decrypted: Vec::with_capacity(record),
        }
    }

    fn next_key(&mut self) -> u32 {
        self.key = self.key.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        self.key
    }

    fn keystream(key: u32, index: usize) -> u8 {
        key.rotate_left((index % 32) as u32) as u8
    }

    fn encrypt(&mut self, len: usize) {
        let key = self.next_key();
        self.record.clear();
        self.record.extend_from_slice(&(len as u16).to_be_bytes());
        self.record.extend_from_slice(&key.to_be_bytes());
        for index in 0..len {
            let byte = self.plain[index];
            self.record.push(byte ^ Self::keystream(key, index));
        }
    }

    fn decrypt(&mut self, len: usize) -> io::Result<()> {
        if len < 6 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "short record"));
        }
        let payload_len = usize::from(u16::from_be_bytes([self.reply[0], self.reply[1]]));
        let nonce =
            u32::from_be_bytes([self.reply[2], self.reply[3], self.reply[4], self.reply[5]]);
        if len != payload_len + 6 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "bad record len"));
        }
        // The echo returns the record unchanged, so the keystream is derived
        // from the nonce carried by the record itself.
        let key = nonce;
        self.decrypted.clear();
        for index in 6..len {
            let byte = self.reply[index];
            self.decrypted.push(byte ^ Self::keystream(key, index - 6));
        }
        Ok(())
    }
}

/// One connection through the mock: plaintext from the stack is framed and
/// sent to the echo, the echoed record is decrypted and written back.
async fn mock_relay(mut stream: TcpStream, echo_port: u16, record: usize) {
    let Ok(mut echo) = EchoStream::connect(("127.0.0.1", echo_port)).await else {
        return;
    };
    let mut mock = MockVless::new(record);
    loop {
        let n = match stream.read(&mut mock.plain).await {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        mock.encrypt(n);
        if echo.write_all(&mock.record).await.is_err() {
            break;
        }
        let len = mock.record.len();
        if echo.read_exact(&mut mock.reply[..len]).await.is_err() {
            break;
        }
        if mock.decrypt(len).is_err() {
            break;
        }
        if stream.write_all(&mock.decrypted).await.is_err() {
            break;
        }
    }
}

// ---------------------------------------------------------------------------
// Echo backend
// ---------------------------------------------------------------------------

fn spawn_echo() -> u16 {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let runtime = Runtime::new().expect("echo runtime");
        runtime.block_on(async move {
            let listener = TcpListener::bind(("127.0.0.1", 0))
                .await
                .expect("bind echo");
            tx.send(listener.local_addr().expect("echo addr").port())
                .expect("send echo port");
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let (mut read, mut write) = socket.into_split();
                    let _ = tokio::io::copy(&mut read, &mut write).await;
                });
            }
        });
    });
    rx.recv().expect("echo port")
}

// ---------------------------------------------------------------------------
// UDP flows
// ---------------------------------------------------------------------------

/// Sends one datagram per flow and collects the echoes, keeping at most
/// `WINDOW` datagrams in flight. The stack's UDP socket is per local port and
/// its receive buffer holds `UDP_RX_PACKETS` (32) datagrams: a larger burst to
/// one port is dropped by smoltcp silently, which is a capacity limit, not a
/// leak. Returns `(ok, lost)`.
async fn udp_flows(harness: &mut Harness, flows: usize) -> (usize, usize) {
    const WINDOW: usize = 32;
    let mut pending = vec![false; flows];
    let mut outstanding: Vec<usize> = Vec::with_capacity(WINDOW);
    let mut next = 0usize;
    let mut ok = 0usize;
    let mut lost = 0usize;

    while next < flows || !outstanding.is_empty() {
        while next < flows && outstanding.len() < WINDOW {
            let payload = format!("flow-{next}").into_bytes();
            let src = SocketAddr::new(IpAddr::V4(STACK_IP), flow_port(next));
            let dst = SocketAddr::new(IpAddr::V4(STACK_IP), UDP_PORT);
            harness.send(&udp_packet(src, dst, &payload)).await;
            pending[next] = true;
            outstanding.push(next);
            next += 1;
        }
        let Ok(packet) = timeout(Duration::from_secs(2), harness.recv()).await else {
            // A lost datagram stalls this window: count the rest as lost.
            lost += outstanding.len();
            for index in outstanding.drain(..) {
                pending[index] = false;
            }
            continue;
        };
        let parsed = parse(&packet);
        if parsed.protocol != 17 {
            continue;
        }
        let (src, _dst, data) = udp_fields(&parsed.payload);
        if src != UDP_PORT || data.len() < 5 {
            continue;
        }
        let Ok(index) = String::from_utf8_lossy(&data[5..]).parse::<usize>() else {
            continue;
        };
        if index < flows && pending[index] {
            pending[index] = false;
            outstanding.retain(|&pending_index| pending_index != index);
            ok += 1;
        }
    }
    (ok, lost)
}

fn flow_port(index: usize) -> u16 {
    40_000u16.wrapping_add(index as u16)
}

// ---------------------------------------------------------------------------
// Mux load
// ---------------------------------------------------------------------------

const STATUS_KEEP: u8 = 0x02;
const STATUS_NEW: u8 = 0x01;
const OPTION_DATA: u8 = 0x01;

type ServerFn = Arc<
    dyn Fn(DuplexStream) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>
        + Send
        + Sync,
>;

struct TestCarrier {
    server: ServerFn,
    opens: Arc<AtomicUsize>,
}

impl TestCarrier {
    fn new<F, Fut>(server: F) -> Arc<Self>
    where
        F: Fn(DuplexStream) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = ()> + Send + 'static,
    {
        Arc::new(Self {
            server: Arc::new(move |stream| Box::pin(server(stream))),
            opens: Arc::new(AtomicUsize::new(0)),
        })
    }
}

impl MuxCarrier for TestCarrier {
    fn open_carrier(
        &self,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<BoxedStream, OutboundError>> + Send + '_>>
    {
        let server = Arc::clone(&self.server);
        self.opens.fetch_add(1, Ordering::Relaxed);
        Box::pin(async move {
            let (client, server_half) = tokio::io::duplex(64 * 1024);
            tokio::spawn(server(server_half));
            Ok(Box::new(client) as BoxedStream)
        })
    }
}

async fn read_frame(server: &mut DuplexStream) -> Option<(u16, u8, u8, Bytes)> {
    let meta_len = usize::from(server.read_u16().await.ok()?);
    let mut meta = vec![0u8; meta_len];
    server.read_exact(&mut meta).await.ok()?;
    if meta.len() < 4 {
        return None;
    }
    let id = u16::from_be_bytes([meta[0], meta[1]]);
    let status = meta[2];
    let option = meta[3];
    let payload = if option & OPTION_DATA != 0 {
        let len = usize::from(server.read_u16().await.ok()?);
        let mut data = vec![0u8; len];
        server.read_exact(&mut data).await.ok()?;
        Bytes::from(data)
    } else {
        Bytes::new()
    };
    Some((id, status, option, payload))
}

async fn write_data(server: &mut DuplexStream, id: u16, payload: &[u8]) -> io::Result<()> {
    let mut out = Vec::with_capacity(8 + payload.len());
    out.extend_from_slice(&4u16.to_be_bytes());
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&[STATUS_KEEP, OPTION_DATA]);
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    server.write_all(&out).await
}

async fn serve_echo(mut server: DuplexStream) {
    while let Some((id, status, _, payload)) = read_frame(&mut server).await {
        if (status == STATUS_KEEP || status == STATUS_NEW)
            && !payload.is_empty()
            && write_data(&mut server, id, &payload).await.is_err()
        {
            return;
        }
    }
}

fn mux_target() -> Target {
    Target {
        address: VlessAddress::Ipv4(Ipv4Addr::LOCALHOST),
        port: 8080,
    }
}

/// 1 000 mux streams opened and echoed, held open until [`Self::finish`].
struct MuxLoad {
    tasks: JoinSet<()>,
    release: watch::Sender<bool>,
    latencies: Vec<f64>,
    opens: Arc<AtomicUsize>,
    outbound: Arc<MuxOutbound>,
}

impl MuxLoad {
    async fn start(sessions: usize, payload_len: usize, options: MuxOptions) -> Self {
        let carrier = TestCarrier::new(serve_echo);
        let opens = Arc::clone(&carrier.opens);
        let outbound = Arc::new(MuxOutbound::new(carrier as Arc<dyn MuxCarrier>, options));
        let (ready_tx, mut ready_rx) = mpsc::channel::<f64>(sessions.max(1));
        let (release, release_rx) = watch::channel(false);
        let mut tasks = JoinSet::new();
        for _ in 0..sessions {
            let outbound = Arc::clone(&outbound);
            let ready_tx = ready_tx.clone();
            let mut release = release_rx.clone();
            tasks.spawn(async move {
                let started = Instant::now();
                let mut stream =
                    match timeout(Duration::from_secs(5), outbound.connect(mux_target())).await {
                        Ok(Ok(stream)) => stream,
                        Ok(Err(err)) => {
                            eprintln!("mux: connect error {err:?}");
                            let _ = ready_tx.send(f64::NAN).await;
                            return;
                        }
                        Err(_) => {
                            eprintln!("mux: connect timeout");
                            let _ = ready_tx.send(f64::NAN).await;
                            return;
                        }
                    };
                let payload = vec![0xA5u8; payload_len];
                let mut echoed = vec![0u8; payload.len()];
                let w = timeout(Duration::from_secs(5), stream.write_all(&payload)).await;
                let f = timeout(Duration::from_secs(5), stream.flush()).await;
                let r = timeout(Duration::from_secs(5), stream.read_exact(&mut echoed)).await;
                if w.is_err() || f.is_err() || r.is_err() {
                    eprintln!("mux: stuck write={w:?} flush={f:?} read={r:?}");
                }
                if w.is_err() || f.is_err() || r.is_err() {
                    let _ = ready_tx.send(f64::NAN).await;
                    return;
                }
                let _ = ready_tx.send(started.elapsed().as_secs_f64() * 1e3).await;
                let _ = release.wait_for(|value| *value).await;
                drop(stream);
            });
        }
        drop(ready_tx);
        let mut latencies = Vec::with_capacity(sessions);
        for _ in 0..sessions {
            if let Some(latency) = ready_rx.recv().await {
                latencies.push(latency);
            }
        }
        latencies.sort_by(|a, b| a.partial_cmp(b).expect("finite"));
        Self {
            tasks,
            release,
            latencies,
            opens,
            outbound,
        }
    }

    async fn finish(mut self) -> usize {
        let _ = self.release.send(true);
        while self.tasks.join_next().await.is_some() {}
        self.outbound.queue_budget_used()
    }
}

// ---------------------------------------------------------------------------
// Phases
// ---------------------------------------------------------------------------

struct Row {
    conns: usize,
    tcp_ok: usize,
    udp_ok: usize,
    udp_lost: usize,
    mux_ok: usize,
    setup_s: f64,
    p50: f64,
    p95: f64,
    p99: f64,
    throughput_mib: f64,
    cpu_pct: f64,
    rss_peak: u64,
    hwm: u64,
    rss_closed: u64,
    rss_retained: u64,
    fd_peak: u64,
    fd_after: u64,
    live_peak: usize,
    live_after: usize,
    alloc_peak: usize,
    tcp_active_after: u64,
    udp_sockets_after: u64,
    mux_budget_after: usize,
    mux_opens: usize,
}

async fn run_main(args: &Args, echo_port: u16) -> Row {
    let config = args.stack_config(args.conns);
    let mut harness = Harness::new(config);
    let hz = clock_ticks();
    let ticks_before = cpu_ticks();
    let (rss_before, _) = rss_kb();
    let live_before = heap().live;

    let started = Instant::now();
    let mut aborts: Vec<TcpAbortHandle> = Vec::with_capacity(args.conns);
    let mut relays: Vec<tokio::task::JoinHandle<()>> = Vec::with_capacity(args.conns);
    let mut latencies: Vec<f64> = Vec::with_capacity(args.conns);
    let payload = vec![0x5Au8; args.payload];

    for index in 0..args.conns {
        let mut peer = Peer::new(10_000u16.wrapping_add(index as u16));
        let connection_started = Instant::now();
        let incoming = handshake(&mut harness, &mut peer).await;
        let stream = incoming.stream;
        aborts.push(stream.abort_handle());
        let record = args.record;
        relays.push(tokio::spawn(mock_relay(stream, echo_port, record)));
        harness.send(&peer.data(&payload)).await;
        let echoed = recv_echo(&mut harness, &mut peer, payload.len()).await;
        assert_eq!(echoed, payload, "echo payload mismatch");
        latencies.push(connection_started.elapsed().as_secs_f64() * 1e3);
    }
    let tcp_setup = started.elapsed();

    let (udp_ok, udp_lost) = udp_flows(&mut harness, args.udp_flows).await;

    let mux_started = Instant::now();
    let mux = MuxLoad::start(args.mux_sessions, args.payload, args.mux_options()).await;
    let mux_setup = mux_started.elapsed();
    let mux_ok = mux.latencies.iter().filter(|v| v.is_finite()).count();
    let mux_opens = mux.opens.load(Ordering::Relaxed);
    let mux_budget_peak = mux.outbound.queue_budget_used();

    let setup = started.elapsed();
    let ticks = cpu_ticks();
    let cpu_pct = (ticks - ticks_before) as f64 / hz as f64 / setup.as_secs_f64() * 100.0;
    let (rss_peak, hwm) = rss_kb();
    let fd_peak = fd_count();
    let heap_peak = heap();

    // Close everything and let the pools return their buffers.
    let mux_budget_after = mux.finish().await;
    for task in relays {
        task.abort();
    }
    close_all(&mut harness, &aborts).await;
    tokio::time::sleep(POOL_IDLE).await;
    let (rss_closed, _) = rss_kb();
    let fd_after = fd_count();
    let heap_after = heap();

    // Retention: the stack keeps running, nothing is connected.
    tokio::time::sleep(args.retain).await;
    let (rss_retained, _) = rss_kb();
    let stats = harness.handle.stats();
    let tcp_active_after = stats.tcp_active;
    let udp_sockets_after = stats.udp_sockets;
    harness.shutdown().await;
    let heap_final = heap();

    let tcp_ok = latencies.len();
    latencies.sort_by(|a, b| a.partial_cmp(b).expect("finite"));
    let p50 = percentile(&latencies, 0.5);
    let p95 = percentile(&latencies, 0.95);
    let p99 = percentile(&latencies, 0.99);
    // One payload through the stack in each direction.
    let bytes = (args.conns * args.payload * 2) as f64;
    let throughput_mib = bytes / (1024.0 * 1024.0) / tcp_setup.as_secs_f64();

    println!(
        "  tcp {tcp_ok}/{} in {:.2}s, udp {udp_ok}/{} (lost {udp_lost}), mux {mux_ok}/{} over {mux_opens} carriers in {:.2}s",
        args.conns,
        tcp_setup.as_secs_f64(),
        args.udp_flows,
        args.mux_sessions,
        mux_setup.as_secs_f64()
    );
    println!(
        "  rss before {:.0} MiB, peak {:.0} MiB, after close {:.0} MiB, retained {:.0} MiB, hwm {:.0} MiB",
        mib(rss_before),
        mib(rss_peak),
        mib(rss_closed),
        mib(rss_retained),
        mib(hwm)
    );
    println!(
        "  heap live before {:.1} MiB, peak {:.1} MiB (peak total {:.1} MiB), after {:.1} MiB, final {:.1} MiB, {} allocs; fds peak {fd_peak}, after {fd_after}",
        live_before as f64 / 1048576.0,
        heap_peak.live as f64 / 1048576.0,
        heap_peak.peak as f64 / 1048576.0,
        heap_after.live as f64 / 1048576.0,
        heap_final.live as f64 / 1048576.0,
        alloc_count(),
    );
    println!(
        "  after: tcp_active {tcp_active_after}, udp_sockets {udp_sockets_after}, mux budget {mux_budget_after} (peak {mux_budget_peak})"
    );

    Row {
        conns: args.conns,
        tcp_ok,
        udp_ok,
        udp_lost,
        mux_ok,
        setup_s: setup.as_secs_f64(),
        p50,
        p95,
        p99,
        throughput_mib,
        cpu_pct,
        rss_peak,
        hwm,
        rss_closed,
        rss_retained,
        fd_peak,
        fd_after,
        live_peak: heap_peak.live,
        live_after: heap_final.live,
        alloc_peak: heap_peak.peak,
        tcp_active_after,
        udp_sockets_after,
        mux_budget_after,
        mux_opens,
    }
}

/// 10 cycles of `conns` connections: every cycle opens, echoes, closes and
/// waits for the pools; RSS after the first cycle is the baseline.
async fn run_cycles(args: &Args, echo_port: u16) -> Vec<(u64, usize)> {
    let config = args.stack_config(args.cycle_conns);
    let mut harness = Harness::new(config);
    let payload = vec![0x5Au8; args.payload];
    let mut rows = Vec::with_capacity(args.cycles);
    for cycle in 0..args.cycles {
        let mut aborts = Vec::with_capacity(args.cycle_conns);
        let mut relays = Vec::with_capacity(args.cycle_conns);
        for index in 0..args.cycle_conns {
            let mut peer = Peer::new(20_000u16.wrapping_add(index as u16));
            let incoming = handshake(&mut harness, &mut peer).await;
            let stream = incoming.stream;
            aborts.push(stream.abort_handle());
            relays.push(tokio::spawn(mock_relay(stream, echo_port, args.record)));
            harness.send(&peer.data(&payload)).await;
            let echoed = recv_echo(&mut harness, &mut peer, payload.len()).await;
            assert_eq!(echoed, payload, "echo payload mismatch");
        }
        for task in relays {
            task.abort();
        }
        close_all(&mut harness, &aborts).await;
        tokio::time::sleep(POOL_IDLE).await;
        let (rss, _) = rss_kb();
        rows.push((rss, heap().live));
        println!(
            "  cycle {}/{}: rss {:.0} MiB, heap live {:.1} MiB",
            cycle + 1,
            args.cycles,
            mib(rss),
            heap().live as f64 / 1048576.0
        );
    }
    harness.shutdown().await;
    rows
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

fn main() {
    let args = Args::parse();
    if let Some(parent) = args.out.parent() {
        std::fs::create_dir_all(parent).expect("create output dir");
    }
    let echo_port = spawn_echo();
    let runtime = Runtime::new().expect("runtime");
    runtime.block_on(async {
        println!(
            "stress_10k: conns={} udp_flows={} mux_sessions={} payload={} record={} cycles={}x{} retain={}s legacy={} adaptive={} autotune={} pacing={}",
            args.conns,
            args.udp_flows,
            args.mux_sessions,
            args.payload,
            args.record,
            args.cycles,
            args.cycle_conns,
            args.retain.as_secs(),
            args.legacy,
            args.adaptive,
            args.autotune,
            args.pacing
        );

        println!("cycles:");
        let cycles = run_cycles(&args, echo_port).await;
        if cycles.len() >= 2 {
            // The first cycle still faults in the socket pool; the second is
            // the steady-state baseline.
            let base = cycles[1].0 as f64;
            let last = cycles.last().expect("cycles").0 as f64;
            let delta = (last - base) / base * 100.0;
            println!(
                "  rss baseline (cycle 2) {:.0} MiB -> final {:.0} MiB ({delta:+.1}%, limit +-5%)",
                mib(base as u64),
                mib(last as u64)
            );
            println!(
                "  heap baseline {:.1} MiB -> final {:.1} MiB",
                cycles[1].1 as f64 / 1048576.0,
                cycles.last().expect("cycles").1 as f64 / 1048576.0
            );
        }

        println!("main phase:");
        let row = run_main(&args, echo_port).await;
        println!(
            "  setup {:.2}s, p50 {:.2} ms, p95 {:.2} ms, p99 {:.2} ms, throughput {:.1} MiB/s, cpu {:.0}%",
            row.setup_s, row.p50, row.p95, row.p99, row.throughput_mib, row.cpu_pct
        );

        // Leak gates: a run either proves full release or says which counter
        // did not come back.
        let checks = [
            ("tcp connections", row.tcp_ok == args.conns),
            ("tcp active after close", row.tcp_active_after == 0),
            ("udp flows", row.udp_ok == args.udp_flows),
            ("mux sessions", row.mux_ok == args.mux_sessions),
            ("mux queue budget", row.mux_budget_after == 0),
            ("udp sockets after retention", row.udp_sockets_after == 0),
        ];
        for (name, passed) in checks {
            println!("  check {name}: {}", if passed { "PASS" } else { "FAIL" });
        }
        let cycle_delta = cycles
            .get(1)
            .zip(cycles.last())
            .map(|(first, last)| (last.0 as f64 - first.0 as f64) / first.0 as f64 * 100.0)
            .unwrap_or(0.0);
        println!(
            "  check cycle rss (+-5%): {} ({cycle_delta:+.1}%)",
            if cycle_delta.abs() <= 5.0 { "PASS" } else { "FAIL" }
        );

        use std::io::Write as _;
        let mut csv = std::fs::File::create(&args.out).expect("create csv");
        csv.write_all(
            b"conns,tcp_ok,udp_ok,udp_lost,mux_ok,mux_opens,setup_s,p50_ms,p95_ms,p99_ms,throughput_mib_s,cpu_pct,rss_peak_kb,hwm_kb,rss_closed_kb,rss_retained_kb,fd_peak,fd_after,alloc_live_peak,alloc_peak,alloc_live_after,tcp_active_after,udp_sockets_after,mux_budget_after\n",
        )
        .expect("csv header");
        let line = format!(
            "{},{},{},{},{},{},{:.2},{:.2},{:.2},{:.2},{:.1},{:.1},{},{},{},{},{},{},{},{},{},{},{},{}\n",
            row.conns,
            row.tcp_ok,
            row.udp_ok,
            row.udp_lost,
            row.mux_ok,
            row.mux_opens,
            row.setup_s,
            row.p50,
            row.p95,
            row.p99,
            row.throughput_mib,
            row.cpu_pct,
            row.rss_peak,
            row.hwm,
            row.rss_closed,
            row.rss_retained,
            row.fd_peak,
            row.fd_after,
            row.live_peak,
            row.alloc_peak,
            row.live_after,
            row.tcp_active_after,
            row.udp_sockets_after,
            row.mux_budget_after,
        );
        csv.write_all(line.as_bytes()).expect("csv row");
        print!("{line}");
    });
}
