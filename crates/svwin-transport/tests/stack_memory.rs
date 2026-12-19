//! Memory under load: RSS and heap traffic of the userspace stack.
//!
//! Opens real TCP connections through [`NetStack`] over an in-memory packet
//! device (full handshake), holds them, then closes them and checks that the
//! memory comes back. A counting global allocator tracks live bytes and the
//! number of large heap allocations; `/proc/self/statm` provides RSS.
//!
//! The heavy measurements run in one test on purpose: RSS is process-wide and
//! parallel tests would pollute it. Run with
//! `cargo test -p svwin-transport --test stack_memory -- --nocapture`.

use std::alloc::{GlobalAlloc, Layout, System};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use svwin_transport::stack::{
    BufferAdaptation, NetStack, StackConfig, StackHandle, TcpIncoming, TcpStream,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::runtime::Runtime;
use tokio::sync::mpsc;
use tokio::time::timeout;

const STACK_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
const TIMEOUT: Duration = Duration::from_secs(10);

const TCP_FIN: u8 = 0x01;
const TCP_SYN: u8 = 0x02;
const TCP_ACK: u8 = 0x10;

// ---------------------------------------------------------------------------
// Counting allocator
// ---------------------------------------------------------------------------

/// Allocations at or above this size are "large": socket buffers (128 KiB),
/// stream chunks (64 KiB) and relay buffers land here; small bookkeeping
/// allocations do not.
const LARGE: usize = 32 * 1024;

struct Counting;

static ALLOCS: AtomicUsize = AtomicUsize::new(0);
static LARGE_ALLOCS: AtomicUsize = AtomicUsize::new(0);
static LIVE: AtomicUsize = AtomicUsize::new(0);
static LARGE_LIVE: AtomicUsize = AtomicUsize::new(0);
static LARGE_LIVE_BYTES: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);
fn record_alloc(size: usize) {
    ALLOCS.fetch_add(1, Ordering::Relaxed);
    if size >= LARGE {
        LARGE_ALLOCS.fetch_add(1, Ordering::Relaxed);
        LARGE_LIVE.fetch_add(1, Ordering::Relaxed);
        LARGE_LIVE_BYTES.fetch_add(size, Ordering::Relaxed);
    }
    let live = LIVE.fetch_add(size, Ordering::Relaxed) + size;
    PEAK.fetch_max(live, Ordering::Relaxed);
}

fn record_dealloc(size: usize) {
    LIVE.fetch_sub(size, Ordering::Relaxed);
    if size >= LARGE {
        LARGE_LIVE.fetch_sub(1, Ordering::Relaxed);
        LARGE_LIVE_BYTES.fetch_sub(size, Ordering::Relaxed);
    }
}

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        record_alloc(layout.size());
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        record_dealloc(layout.size());
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        record_dealloc(layout.size());
        if new_size >= LARGE {
            LARGE_ALLOCS.fetch_add(1, Ordering::Relaxed);
            LARGE_LIVE.fetch_add(1, Ordering::Relaxed);
            LARGE_LIVE_BYTES.fetch_add(new_size, Ordering::Relaxed);
        }
        LIVE.fetch_add(new_size, Ordering::Relaxed);
        let live = LIVE.load(Ordering::Relaxed);
        PEAK.fetch_max(live, Ordering::Relaxed);
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

#[derive(Debug, Clone, Copy)]
struct Memory {
    allocs: usize,
    large_allocs: usize,
    live: usize,
    large_live: usize,
    large_live_bytes: usize,
    peak: usize,
    rss: usize,
}

fn memory() -> Memory {
    Memory {
        allocs: ALLOCS.load(Ordering::Relaxed),
        large_allocs: LARGE_ALLOCS.load(Ordering::Relaxed),
        live: LIVE.load(Ordering::Relaxed),
        large_live: LARGE_LIVE.load(Ordering::Relaxed),
        large_live_bytes: LARGE_LIVE_BYTES.load(Ordering::Relaxed),
        peak: PEAK.load(Ordering::Relaxed),
        rss: rss(),
    }
}

/// Resident set size in bytes, or 0 where `/proc` is unavailable.
fn rss() -> usize {
    let Ok(statm) = std::fs::read_to_string("/proc/self/statm") else {
        return 0;
    };
    let pages: usize = statm
        .split_whitespace()
        .nth(1)
        .and_then(|field| field.parse().ok())
        .unwrap_or(0);
    pages * page_size()
}

fn page_size() -> usize {
    // SAFETY: `sysconf` is always safe to call.
    let size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    usize::try_from(size).unwrap_or(4096)
}

/// Returns free heap pages to the OS so RSS reflects live data, not the
/// allocator's retained arenas.
fn trim() {
    #[cfg(target_env = "gnu")]
    {
        // SAFETY: `malloc_trim` only releases free pages of the allocator.
        unsafe {
            libc::malloc_trim(0);
        }
    }
}

/// Gives the stack tasks time to release closed sockets, then trims.
async fn sleep_trim() {
    tokio::time::sleep(Duration::from_millis(100)).await;
    trim();
}

/// Waits out the socket pool's idle timeout so retained buffers are released,
/// then trims the allocator.
async fn settle() {
    tokio::time::sleep(Duration::from_millis(1200)).await;
    trim();
}

fn mib(bytes: usize) -> f64 {
    bytes as f64 / (1024.0 * 1024.0)
}

// ---------------------------------------------------------------------------
// Packet construction and parsing (same wire format as tests/stack.rs)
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
        panic!("memory harness uses IPv4 only");
    };
    let csum = l4_checksum(src_ip, dst_ip, 6, &segment);
    segment[16..18].copy_from_slice(&csum.to_be_bytes());
    ipv4_packet(src_ip, dst_ip, 6, &segment)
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

// ---------------------------------------------------------------------------
// In-memory packet device and harness
// ---------------------------------------------------------------------------

/// In-memory packet device: one read is one complete IP packet.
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
    fn new() -> Self {
        Self::with_config(StackConfig::default())
    }

    fn with_config(config: StackConfig) -> Self {
        let (stack_device, test_device) = packet_device();
        let handle = NetStack::spawn(stack_device, config);
        let tcp = handle.tcp_incoming().expect("TCP accept queue");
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
        let mut buffer = vec![0u8; 2048];
        let len = timeout(TIMEOUT, self.device.read(&mut buffer))
            .await
            .expect("timed out waiting for a packet")
            .expect("device read failed");
        buffer.truncate(len);
        buffer
    }

    async fn recv_until(&mut self, mut predicate: impl FnMut(&[u8]) -> bool) -> Vec<u8> {
        timeout(TIMEOUT, async {
            loop {
                let packet = self.recv().await;
                if predicate(&packet) {
                    return packet;
                }
            }
        })
        .await
        .expect("timed out waiting for a matching packet")
    }

    /// Drops packets the stack already wrote but the test never read, so their
    /// buffers do not show up as live memory.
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

struct TcpPeer {
    src: SocketAddr,
    dst: SocketAddr,
    seq: u32,
    ack: u32,
}

impl TcpPeer {
    fn new(dst_port: u16, source_port: u16) -> Self {
        Self {
            src: SocketAddr::new(IpAddr::V4(STACK_IP), source_port),
            dst: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), dst_port),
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

    #[allow(dead_code)]
    fn data(&mut self, payload: &[u8]) -> Vec<u8> {
        let packet = self.packet(TCP_ACK, payload);
        self.seq = self.seq.wrapping_add(payload.len() as u32);
        packet
    }

    #[allow(dead_code)]
    fn fin(&mut self) -> Vec<u8> {
        let packet = self.packet(TCP_FIN | TCP_ACK, &[]);
        self.seq = self.seq.wrapping_add(1);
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

async fn handshake(harness: &mut Harness, peer: &mut TcpPeer) -> TcpIncoming {
    harness.send(&peer.syn()).await;
    let synack = harness
        .recv_until(|packet| {
            let parsed = parse(packet);
            parsed.protocol == 6 && {
                let fields = tcp_fields(&parsed.payload);
                fields.flags & (TCP_SYN | TCP_ACK) == TCP_SYN | TCP_ACK
            }
        })
        .await;
    peer.absorb(&synack);
    harness.send(&peer.ack()).await;
    timeout(TIMEOUT, harness.tcp.recv())
        .await
        .expect("accept timed out")
        .expect("accept queue closed")
}

// ---------------------------------------------------------------------------
// Measurement
// ---------------------------------------------------------------------------

/// Opens `count` connections (source ports from `first_port`), keeping the
/// accepted streams alive.
async fn open_connections(
    harness: &mut Harness,
    count: usize,
    first_port: u16,
    streams: &mut Vec<TcpStream>,
) {
    for index in 0..count {
        let port = first_port.wrapping_add(index as u16);
        let mut peer = TcpPeer::new(443, port);
        let incoming = handshake(harness, &mut peer).await;
        streams.push(incoming.stream);
    }
    harness.drain();
}

/// Aborts every stream and waits until the stack released the sockets.
async fn close_connections(harness: &mut Harness, streams: Vec<TcpStream>) {
    let deadline = Instant::now() + TIMEOUT;
    for mut stream in streams {
        stream.abort().await;
    }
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

/// Serializes the memory tests: the allocator counters are process-wide.
static MEMORY_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn memory_guard() -> std::sync::MutexGuard<'static, ()> {
    MEMORY_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn percent(after: usize, baseline: usize) -> f64 {
    (after as f64 - baseline as f64) / baseline as f64 * 100.0
}

/// Opens and closes one connection `cycles` times.
async fn churn(harness: &mut Harness, cycles: u16, first_port: u16) {
    for cycle in 0..cycles {
        let mut streams = Vec::new();
        open_connections(harness, 1, first_port.wrapping_add(cycle), &mut streams).await;
        close_connections(harness, streams).await;
    }
}

/// 64 open connections stay at the measured window floor plus a small
/// bookkeeping allowance per connection.
///
/// Before T424 the autotune target started at the configured ceiling, so the
/// growth budget was spent on the first sockets even when no connection had
/// moved a byte: 64 connections held 16.8 MiB (256 KiB each). The floor is
/// 64 KiB per direction (T315: the measured throughput floor), i.e. 128 KiB
/// of windows per connection; the allowance covers the per-connection
/// bookkeeping (queues, stream, socket).
#[test]
fn connection_memory_stays_at_the_window_floor() {
    let _guard = memory_guard();
    let runtime = Runtime::new().expect("runtime");
    runtime.block_on(async {
        let mut harness = Harness::new();
        // One warm connection so the pool and the estimator have a sample.
        churn(&mut harness, 1, 40_000).await;
        settle().await;
        let baseline = memory();
        let mut streams = Vec::with_capacity(64);
        open_connections(&mut harness, 64, 50_000, &mut streams).await;
        sleep_trim().await;
        let open = memory();
        let per_conn = (open.live - baseline.live) / 64;
        println!("64 conns: {per_conn} bytes/conn live");
        // 2 x 64 KiB window + 12 KiB bookkeeping (stream, socket, a transient
        // listener and the accept queue block).
        assert!(
            per_conn <= 2 * 64 * 1024 + 12 * 1024,
            "a connection holds {per_conn} bytes, above the window floor budget"
        );
        close_connections(&mut harness, streams).await;
        settle().await;
        harness.shutdown().await;
    });
}

/// 1000 open/close cycles must not grow memory: the socket pool reuses the
/// buffers and RSS returns to the baseline within 5 %.
#[test]
fn open_close_cycles_release_memory() {
    let _guard = memory_guard();
    let runtime = Runtime::new().expect("runtime");
    runtime.block_on(async {
        let mut harness = Harness::new();
        churn(&mut harness, 10, 10_000).await;
        settle().await;
        let baseline = memory();
        println!(
            "baseline: rss={:.1} MiB live={:.1} MiB large_live={}",
            mib(baseline.rss),
            mib(baseline.live),
            baseline.large_live
        );

        churn(&mut harness, 1000, 20_000).await;
        settle().await;
        let after = memory();
        let large_allocs = after.large_allocs - baseline.large_allocs;
        println!(
            "1000 cycles: large_allocs={large_allocs} allocs={} rss={:.1} MiB ({:+.1}%) \
             live={:.1} MiB ({:+.1}%) large_live={}",
            after.allocs - baseline.allocs,
            mib(after.rss),
            percent(after.rss, baseline.rss),
            mib(after.live),
            percent(after.live, baseline.live),
            after.large_live,
        );

        // Without the pool every cycle allocated two 128 KiB socket buffers.
        assert!(
            large_allocs <= 8,
            "socket buffers were not reused: {large_allocs} large allocations"
        );
        assert!(
            after.large_live <= baseline.large_live,
            "socket buffers leaked: {} live > {} baseline",
            after.large_live,
            baseline.large_live
        );
        let rss = percent(after.rss, baseline.rss);
        assert!(
            rss.abs() <= 5.0,
            "RSS did not return to baseline: {rss:+.1}%"
        );
        harness.shutdown().await;
    });
}

/// An idle stack returns its packet-ring slots: after the burst's connections
/// are closed and the ring idle timeout elapses, live heap is back at the
/// pre-stack baseline (B1, T379). Before the lazy rings, one stack pinned
/// `(256 + 512) x 2 KiB` from creation for its whole life.
#[test]
fn idle_stack_returns_packet_rings() {
    let _guard = memory_guard();
    let runtime = Runtime::new().expect("runtime");
    runtime.block_on(async {
        let before = memory();
        let mut harness = Harness::new();
        let mut streams = Vec::new();
        open_connections(&mut harness, 1, 10, &mut streams).await;
        close_connections(&mut harness, streams).await;
        // Longer than RING_IDLE_TRIM (1 s) plus the socket pool drain.
        tokio::time::sleep(Duration::from_millis(1500)).await;
        trim();
        let after = memory();
        println!(
            "idle stack: live {:.1} MiB vs {:.1} MiB before (delta {} KiB)",
            mib(after.live),
            mib(before.live),
            (after.live as f64 - before.live as f64) / 1024.0
        );
        // What remains is the stack's bookkeeping (tasks, channels, one
        // listener), not packet slots: allow 256 KiB over the baseline.
        assert!(
            after.live <= before.live + 256 * 1024,
            "idle stack kept {} KiB",
            (after.live - before.live) / 1024
        );
        harness.shutdown().await;
    });
}

/// Load profile: RSS at 1/64/256/512/1000 connections and after closing them.
///
/// 1000 is the north-star flow-scale point (the socket floor dominates from
/// there: 2 x 64 KiB per connection); ignored by default because it holds up
/// to ~150 MiB and opens 1833 connections. Run with `--ignored --nocapture
/// --test-threads=1` in release.
#[test]
#[ignore = "heavy: 512 concurrent connections"]
fn memory_profile() {
    let _guard = memory_guard();
    let runtime = Runtime::new().expect("runtime");
    runtime.block_on(async {
        // One stack for every measurement: the baseline is the idle stack, not
        // a process without one (one idle listener is part of steady state).
        let mut harness = Harness::new();
        churn(&mut harness, 1, 50_000).await;
        settle().await;

        let baseline = memory();
        println!(
            "baseline (idle stack): rss={:.1} MiB live={:.1} MiB large_live={}",
            mib(baseline.rss),
            mib(baseline.live),
            baseline.large_live
        );

        for count in [1usize, 64, 256, 512, 1000] {
            let before = memory();
            let mut streams = Vec::with_capacity(count);
            open_connections(&mut harness, count, 50_000, &mut streams).await;
            sleep_trim().await;
            let open = memory();
            println!(
                "{count:>3} open:   rss={:.1} MiB (+{:.1}) live={:.1} MiB (+{:.1}) \
                 large_live={} large_bytes={:.1} MiB large_allocs={} peak={:.1} MiB",
                mib(open.rss),
                mib(open.rss.saturating_sub(before.rss)),
                mib(open.live),
                mib(open.live.saturating_sub(before.live)),
                open.large_live,
                mib(open.large_live_bytes),
                open.large_allocs - before.large_allocs,
                mib(open.peak),
            );
            close_connections(&mut harness, streams).await;
            settle().await;
            let closed = memory();
            println!(
                "{count:>3} closed: rss={:.1} MiB ({:+.1}% vs baseline) live={:.1} MiB \
                 ({:+.1}% vs baseline) large_live={} ({} bytes)",
                mib(closed.rss),
                percent(closed.rss, baseline.rss),
                mib(closed.live),
                percent(closed.live, baseline.live),
                closed.large_live,
                closed.large_live_bytes,
            );
        }
        harness.shutdown().await;
    });
}

/// 5000 concurrent connections stay within the adaptive buffer budget and
/// release everything after they close.
///
/// Ignored by default (heavy, minutes in a debug build); run with
/// `cargo test --release -p svwin-transport --test stack_memory -- --ignored
/// --nocapture --test-threads=1`.
#[test]
#[ignore = "heavy: 5000 concurrent connections"]
fn five_thousand_connections_release_memory() {
    let _guard = memory_guard();
    let runtime = Runtime::new().expect("runtime");
    runtime.block_on(async {
        let config = StackConfig {
            max_tcp_sockets: 6000,
            tcp_listen_backlog: 16,
            adaptive_buffers: Some(BufferAdaptation {
                above_conns: 2000,
                socket_buf: 16 * 1024,
            }),
            ..StackConfig::default()
        };
        let mut harness = Harness::with_config(config);
        churn(&mut harness, 1, 60_000).await;
        settle().await;
        let baseline = memory();

        let mut streams = Vec::with_capacity(5000);
        open_connections(&mut harness, 5000, 50_000, &mut streams).await;
        sleep_trim().await;
        let open = memory();
        println!(
            "5000 open: rss={:.1} MiB live={:.1} MiB large_live={} ({} bytes)",
            mib(open.rss),
            mib(open.live),
            open.large_live,
            open.large_live_bytes
        );
        assert_eq!(harness.handle.stats().tcp_active, 5000);
        // All 128 KiB buffers would be 1.28 GiB; adaptation must keep the
        // socket buffers well below that.
        assert!(
            open.large_live_bytes < 900 * 1024 * 1024,
            "adaptive buffers did not apply: {} bytes",
            open.large_live_bytes
        );

        close_connections(&mut harness, streams).await;
        settle().await;
        let closed = memory();
        println!(
            "5000 closed: rss={:.1} MiB ({:+.1}%) live={:.1} MiB large_live={}",
            mib(closed.rss),
            percent(closed.rss, baseline.rss),
            mib(closed.live),
            closed.large_live
        );
        assert_eq!(harness.handle.stats().tcp_active, 0);
        assert!(
            closed.large_live <= baseline.large_live,
            "socket buffers leaked: {} live > {} baseline",
            closed.large_live,
            baseline.large_live
        );
        let rss = percent(closed.rss, baseline.rss);
        assert!(
            rss.abs() <= 15.0 || closed.rss <= baseline.rss + 8 * 1024 * 1024,
            "RSS did not return: {rss:+.1}%"
        );
        harness.shutdown().await;
    });
}
