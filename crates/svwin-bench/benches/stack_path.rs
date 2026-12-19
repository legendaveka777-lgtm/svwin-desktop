//! Path stand: the userspace TCP stack over an emulated network path.
//!
//! A smoltcp peer (a complete TCP endpoint with multi-megabyte buffers) is
//! connected to [`NetStack`] through a link emulator that applies one-way
//! delay, independent packet loss and a token-bucket rate limit - the software
//! equivalent of `tc netem` without root. For every RTT/loss/bandwidth cell the
//! stand opens warm-up connections (the stack's window estimate converges over
//! connections; live sockets cannot be resized), then measures one bulk
//! transfer in each direction and prints throughput, p50/p99 one-way delay of
//! the 64 KiB milestones, process CPU and retransmitted segments.
//!
//! Run: `cargo bench -p svwin-bench --bench stack_path`
//!
//! Environment:
//! - `STACK_PATH_MODES` - `0` (autotune off), `1` (on) or `0,1` (default).
//! - `STACK_PATH_RTT_MS` - comma list, default `10,50,150`.
//! - `STACK_PATH_LOSS_PCT` - comma list, default `0,1,3`.
//! - `STACK_PATH_MBIT` - comma list, default `50,200,1000`.
//! - `STACK_PATH_BYTES` - measured transfer size, default 4 MiB.
//! - `STACK_PATH_MTU` - path MTU, default 1500.
//! - `STACK_PATH_BUF` - floor buffer per direction, default 128 KiB (with
//!   autotune on it is the starting point; with it off it is the fixed size).

use std::cmp::Reverse;
use std::collections::{BinaryHeap, VecDeque};
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp;
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, Ipv4Address};
use svwin_transport::stack::{
    BufferAutotune, NetStack, StackConfig, StackHandle, TcpIncoming, TcpStream,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::runtime::Runtime;
use tokio::sync::{Notify, mpsc, oneshot};
use tokio::time::{sleep_until, timeout};

const STACK_IP: Ipv4Address = Ipv4Address::new(10, 0, 0, 2);
const PEER_IP: Ipv4Address = Ipv4Address::new(10, 0, 0, 99);
const APP_PORT: u16 = 443;
const FIRST_PEER_PORT: u16 = 40_000;
/// Peer socket buffers per direction. Large enough that the stack under test
/// is the bottleneck, not the peer's window.
const PEER_BUF: usize = 8 * 1024 * 1024;
/// Peer segment size for an MTU (IPv4 and TCP headers are 40 bytes).
fn peer_mss(mtu: usize) -> usize {
    mtu - 40
}
/// Warm-up connections before the measured one. The estimate can double once
/// per rate window and the stack only applies it to *new* sockets, so it takes
/// several connections to reach the 2 MiB cap on a high-RTT path.
const WARM_CONNS: usize = 10;
/// Bytes per warm-up connection. Long enough that the steady state dominates
/// the rate window: a short transfer averages the handshake in and measures a
/// rate far below the window/RTT the estimate needs.
const WARM_BYTES: usize = 1024 * 1024;
/// A stuck transfer must fail the run instead of hanging it.
const CELL_TIMEOUT: Duration = Duration::from_secs(120);
const TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Direction {
    /// Peer -> stack -> application (the stack receives).
    Upload,
    /// Application -> stack -> peer (the stack sends).
    Download,
}

impl Direction {
    fn name(self) -> &'static str {
        match self {
            Direction::Upload => "up",
            Direction::Download => "down",
        }
    }
}

/// One network path: symmetric delay, loss per packet and rate per direction.
#[derive(Debug, Clone, Copy)]
struct LinkConfig {
    rtt: Duration,
    loss: f64,
    /// Bits per second, per direction.
    rate: u64,
}

// ---------------------------------------------------------------------------
// Deterministic RNG and link shaper
// ---------------------------------------------------------------------------

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed | 1)
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn unit(&mut self) -> f64 {
        (self.next_u64() >> 11) as f64 / (1u64 << 53) as f64
    }
}

/// Delay + loss + serialization for one direction.
struct Shaper {
    delay: Duration,
    loss: f64,
    rate: u64,
    /// When the last scheduled packet finished serializing.
    next_free: Instant,
}

impl Shaper {
    fn new(link: LinkConfig) -> Self {
        Self {
            delay: link.rtt / 2,
            loss: link.loss,
            rate: link.rate,
            next_free: Instant::now(),
        }
    }

    /// Release time of one packet, or `None` when it is lost.
    fn schedule(&mut self, now: Instant, len: usize, rng: &mut Rng) -> Option<Instant> {
        if rng.unit() < self.loss {
            return None;
        }
        let start = (now + self.delay).max(self.next_free);
        let serial = Duration::from_secs_f64(len as f64 * 8.0 / self.rate as f64);
        self.next_free = start + serial;
        Some(start)
    }
}

#[derive(Default)]
struct LinkCounters {
    /// Retransmitted data segments peer -> stack.
    up_retransmits: AtomicU64,
    /// Retransmitted data segments stack -> peer.
    down_retransmits: AtomicU64,
}

/// Counts data segments whose sequence range was already seen: a retransmit.
#[derive(Default)]
struct SeqTracker {
    highest_end: Option<u32>,
}

impl SeqTracker {
    fn observe(&mut self, packet: &[u8], retransmits: &AtomicU64) {
        // Medium::Ip: the packet starts with the IP header.
        if packet.len() < 20 || packet[0] >> 4 != 4 || packet[9] != 6 {
            return;
        }
        let ihl = usize::from(packet[0] & 0x0f) * 4;
        if packet.len() < ihl + 20 {
            return;
        }
        let seq = u32::from_be_bytes([
            packet[ihl + 4],
            packet[ihl + 5],
            packet[ihl + 6],
            packet[ihl + 7],
        ]);
        let header = usize::from(packet[ihl + 12] >> 4) * 4;
        let total = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
        if total < ihl + header {
            return;
        }
        let payload = total - ihl - header;
        if packet[ihl + 13] & 0x02 != 0 {
            // A new connection has a new sequence space: forget the old one,
            // otherwise its random ISN looks like a retransmit.
            self.highest_end = None;
            return;
        }
        if payload == 0 {
            let flags = packet[ihl + 13];
            if std::env::var_os("STACK_PATH_DEBUG").is_some() && flags & 0x12 == 0x12 {
                let mut offset = ihl + 20;
                while offset + 1 < total {
                    match packet[offset] {
                        0 => break,
                        1 => offset += 1,
                        3 if offset + 2 < total => {
                            eprintln!("debug synack ws_shift={}", packet[offset + 2]);
                            break;
                        }
                        _ if offset + 1 < total => {
                            let len = packet[offset + 1] as usize;
                            if len < 2 {
                                break;
                            }
                            offset += len;
                        }
                        _ => break,
                    }
                }
            }
            return;
        }
        let end = seq.wrapping_add(payload as u32);
        match self.highest_end {
            Some(highest) if (seq.wrapping_sub(highest) as i32) < 0 => {
                retransmits.fetch_add(1, Ordering::Relaxed);
            }
            _ => {}
        }
        let newer = match self.highest_end {
            None => true,
            Some(highest) => (end.wrapping_sub(highest) as i32) > 0,
        };
        if newer {
            self.highest_end = Some(end);
        }
    }
}

// ---------------------------------------------------------------------------
// In-memory packet device for the smoltcp peer
// ---------------------------------------------------------------------------

/// In-memory packet device: one poll is one whole IP packet.
struct PeerDevice {
    incoming: mpsc::UnboundedReceiver<Bytes>,
    outgoing: mpsc::UnboundedSender<Bytes>,
    mtu: usize,
}

impl Device for PeerDevice {
    type RxToken<'a> = PeerRxToken;
    type TxToken<'a> = PeerTxToken;

    fn receive(
        &mut self,
        _timestamp: SmolInstant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let packet = self.incoming.try_recv().ok()?;
        Some((PeerRxToken(packet), PeerTxToken(self.outgoing.clone())))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(PeerTxToken(self.outgoing.clone()))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

struct PeerRxToken(Bytes);

impl RxToken for PeerRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct PeerTxToken(mpsc::UnboundedSender<Bytes>);

impl TxToken for PeerTxToken {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buffer = vec![0u8; len];
        let result = f(&mut buffer);
        let _ = self.0.send(Bytes::from(buffer));
        result
    }
}

// ---------------------------------------------------------------------------
// Link emulator
// ---------------------------------------------------------------------------

fn retransmits_of(packet: &[u8], tracker: &mut SeqTracker, counter: &AtomicU64) {
    tracker.observe(packet, counter);
}

/// The four ends of the emulated link: two from the endpoints, two to them.
struct LinkChannels {
    from_peer: mpsc::UnboundedReceiver<Bytes>,
    from_stack: mpsc::UnboundedReceiver<Bytes>,
    to_peer: mpsc::UnboundedSender<Bytes>,
    to_stack: mpsc::UnboundedSender<Bytes>,
}

async fn link_task(
    channels: LinkChannels,
    peer_wake: Arc<Notify>,
    link: LinkConfig,
    counters: Arc<LinkCounters>,
    mut shutdown: oneshot::Receiver<()>,
) {
    let LinkChannels {
        mut from_peer,
        mut from_stack,
        to_peer,
        to_stack,
    } = channels;
    let mut up = Shaper::new(link);
    let mut down = Shaper::new(link);
    let mut rng = Rng::new(0x5eed_5eed);
    let mut up_tracker = SeqTracker::default();
    let mut down_tracker = SeqTracker::default();
    // (release time, sequence, to_stack, packet); sequence keeps FIFO order
    // for packets released at the same instant.
    let mut queue: BinaryHeap<Reverse<(Instant, u64, bool, Bytes)>> = BinaryHeap::new();
    let mut sequence = 0u64;
    loop {
        // Release everything due before waiting for more input: a busy link
        // must never starve the release branch (biased select prefers the
        // packet branches, and both sides can be ready continuously).
        let now = Instant::now();
        while let Some(Reverse((at, ..))) = queue.peek() {
            if *at > now {
                break;
            }
            let Reverse((_, _, to_stack_side, packet)) = queue.pop().expect("peeked");
            if to_stack_side {
                let _ = to_stack.send(packet);
            } else {
                let _ = to_peer.send(packet);
                peer_wake.notify_one();
            }
        }
        let next = queue.peek().map(|Reverse((at, ..))| *at);
        let sleep = async {
            match next {
                Some(at) => sleep_until(at.into()).await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            biased;
            _ = &mut shutdown => break,
            packet = from_peer.recv() => {
                let Some(packet) = packet else { break };
                retransmits_of(&packet, &mut up_tracker, &counters.up_retransmits);
                if let Some(at) = up.schedule(Instant::now(), packet.len(), &mut rng) {
                    sequence += 1;
                    queue.push(Reverse((at, sequence, true, packet)));
                }
            }
            packet = from_stack.recv() => {
                let Some(packet) = packet else { break };
                retransmits_of(&packet, &mut down_tracker, &counters.down_retransmits);
                if let Some(at) = down.schedule(Instant::now(), packet.len(), &mut rng) {
                    sequence += 1;
                    queue.push(Reverse((at, sequence, false, packet)));
                }
            }
            _ = sleep, if next.is_some() => {}
        }
    }
}

// ---------------------------------------------------------------------------
// smoltcp peer
// ---------------------------------------------------------------------------

struct Peer {
    iface: Interface,
    sockets: SocketSet<'static>,
    device: PeerDevice,
    wake: Arc<Notify>,
}

impl Peer {
    fn new(device: PeerDevice, wake: Arc<Notify>) -> Self {
        let mut config = IfaceConfig::new(HardwareAddress::Ip);
        config.random_seed = 0x5eed;
        let mut device = device;
        let mut iface = Interface::new(config, &mut device, SmolInstant::now());
        iface.update_ip_addrs(|addrs| {
            addrs
                .push(IpCidr::new(IpAddress::Ipv4(PEER_IP), 24))
                .expect("peer address");
        });
        iface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Address::new(10, 0, 0, 1))
            .expect("peer route");
        Self {
            iface,
            sockets: SocketSet::new(Vec::new()),
            device,
            wake,
        }
    }

    fn poll(&mut self) {
        let _ = self
            .iface
            .poll(SmolInstant::now(), &mut self.device, &mut self.sockets);
    }

    async fn wait(&mut self) {
        let delay = self.iface.poll_delay(SmolInstant::now(), &self.sockets);
        match delay {
            Some(delay) if delay.total_micros() != 0 => {
                tokio::select! {
                    _ = self.wake.notified() => {}
                    _ = tokio::time::sleep(Duration::from_micros(delay.total_micros())) => {}
                }
            }
            // smoltcp wants an immediate poll: yield instead of sleeping.
            Some(_) => tokio::task::yield_now().await,
            None => self.wake.notified().await,
        }
    }

    async fn connect(&mut self, local_port: u16) -> SocketHandle {
        let handle = self.sockets.add(tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; PEER_BUF]),
            tcp::SocketBuffer::new(vec![0u8; PEER_BUF]),
        ));
        {
            let socket = self.sockets.get_mut::<tcp::Socket>(handle);
            // The peer is the environment, not the subject: no congestion
            // control, so its slow start never hides the stack's window.
            socket.set_congestion_control(tcp::CongestionControl::None);
            // Quick ACKs: the peer is the environment, its 10 ms delayed-ACK
            // timer would show up as path latency.
            socket.set_ack_delay(None);
            socket
                .connect(
                    self.iface.context(),
                    (IpAddress::Ipv4(STACK_IP), APP_PORT),
                    local_port,
                )
                .expect("peer connect");
        }
        loop {
            self.poll();
            let state = self.sockets.get::<tcp::Socket>(handle).state();
            match state {
                tcp::State::Established => return handle,
                tcp::State::Closed | tcp::State::TimeWait => {
                    panic!("peer connection failed: {state:?}")
                }
                _ => {}
            }
            timeout(TIMEOUT, self.wait()).await.expect("peer connect");
        }
    }

    /// Sends `bytes` and waits until they are acknowledged.
    async fn send(&mut self, handle: SocketHandle, bytes: usize, tags: Arc<Mutex<Tags>>) {
        let mss = peer_mss(self.device.mtu);
        let payload = vec![0x5au8; mss];
        let mut sent = 0usize;
        let mut waits = 0usize;
        loop {
            self.poll();
            {
                let socket = self.sockets.get_mut::<tcp::Socket>(handle);
                while sent < bytes && socket.can_send() {
                    let chunk = (bytes - sent).min(mss);
                    let written = socket.send_slice(&payload[..chunk]).expect("peer send");
                    sent += written;
                    tags.lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .mark(sent as u64);
                }
                if sent == bytes && socket.send_queue() == 0 {
                    if std::env::var_os("STACK_PATH_DEBUG").is_some() {
                        eprintln!("debug peer send: {bytes} bytes in {waits} waits");
                    }
                    return;
                }
                assert!(socket.may_send(), "peer socket closed during upload");
            }
            timeout(TIMEOUT, self.wait()).await.expect("peer send");
            waits += 1;
        }
    }

    /// Receives `bytes` and records their one-way delay.
    async fn recv(&mut self, handle: SocketHandle, bytes: usize, tags: Arc<Mutex<Tags>>) {
        let mut received = 0usize;
        loop {
            self.poll();
            {
                let socket = self.sockets.get_mut::<tcp::Socket>(handle);
                while socket.can_recv() {
                    let got = socket
                        .recv(|data| (data.len(), data.len()))
                        .expect("peer recv");
                    received += got;
                    tags.lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .observe(received as u64);
                }
                if received >= bytes {
                    return;
                }
                assert!(socket.may_recv(), "peer socket closed during download");
            }
            timeout(TIMEOUT, self.wait()).await.expect("peer recv");
        }
    }

    /// Graceful close, then drop the socket (its buffers are huge).
    async fn close(&mut self, handle: SocketHandle) {
        self.sockets.get_mut::<tcp::Socket>(handle).close();
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            self.poll();
            let socket = self.sockets.get::<tcp::Socket>(handle);
            if !socket.is_active() || Instant::now() > deadline {
                break;
            }
            let _ = timeout(Duration::from_millis(50), self.wait()).await;
        }
        self.sockets.remove(handle);
    }
}

// ---------------------------------------------------------------------------
// In-memory TUN for the stack under test
// ---------------------------------------------------------------------------

struct StackDevice {
    incoming: mpsc::UnboundedReceiver<Bytes>,
    outgoing: mpsc::UnboundedSender<Bytes>,
}

impl AsyncRead for StackDevice {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.incoming.poll_recv(cx) {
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

impl AsyncWrite for StackDevice {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.outgoing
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

// ---------------------------------------------------------------------------
// Latency tags
// ---------------------------------------------------------------------------

/// Sender-side timestamps matched against the receiver's progress: the
/// one-way delay of every 64 KiB-ish milestone.
#[derive(Default)]
struct Tags {
    marks: VecDeque<(u64, Instant)>,
    samples: Vec<Duration>,
}

impl Tags {
    fn mark(&mut self, offset: u64) {
        self.marks.push_back((offset, Instant::now()));
    }

    fn observe(&mut self, delivered: u64) {
        let now = Instant::now();
        while let Some(&(end, at)) = self.marks.front() {
            if end > delivered {
                break;
            }
            self.marks.pop_front();
            self.samples.push(now.saturating_duration_since(at));
        }
    }

    fn percentiles(&mut self) -> (Duration, Duration) {
        self.samples.sort_unstable();
        let at = |p: usize| {
            if self.samples.is_empty() {
                Duration::ZERO
            } else {
                self.samples[(self.samples.len() - 1) * p / 100]
            }
        };
        (at(50), at(99))
    }
}

// ---------------------------------------------------------------------------
// One cell
// ---------------------------------------------------------------------------

struct Row {
    rtt_ms: u128,
    loss_pct: f64,
    mbit: u64,
    autotune: bool,
    direction: Direction,
    mbps: f64,
    p50: Duration,
    p99: Duration,
    cpu_pct: f64,
    retransmits: u64,
}

fn cpu_time() -> Duration {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `clock_gettime` writes into a valid `timespec`.
    unsafe {
        libc::clock_gettime(libc::CLOCK_PROCESS_CPUTIME_ID, &mut ts);
    }
    Duration::new(ts.tv_sec as u64, ts.tv_nsec as u32)
}

async fn accept(tcp: &mut mpsc::Receiver<TcpIncoming>) -> TcpIncoming {
    timeout(TIMEOUT, tcp.recv())
        .await
        .expect("accept timed out")
        .expect("accept queue closed")
}

/// Reads `bytes` from the stream and matches the peer's send tags.
async fn consume_upload(stream: &mut TcpStream, bytes: usize, tags: Arc<Mutex<Tags>>) {
    let mut received = 0usize;
    let mut buffer = vec![0u8; 64 * 1024];
    let mut reads = 0usize;
    let started = Instant::now();
    while received < bytes {
        let read = timeout(TIMEOUT, stream.read(&mut buffer))
            .await
            .expect("stream read timed out")
            .expect("stream read");
        assert!(read > 0, "stream closed after {received} of {bytes} bytes");
        received += read;
        reads += 1;
        tags.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .observe(received as u64);
    }
    if std::env::var_os("STACK_PATH_DEBUG").is_some() {
        eprintln!(
            "debug consume: {received} bytes in {reads} reads over {:?}",
            started.elapsed()
        );
    }
}

/// Writes `bytes` into the stream and tags every chunk.
async fn consume_download(stream: &mut TcpStream, bytes: usize, tags: Arc<Mutex<Tags>>) {
    let payload = vec![0xa5u8; 64 * 1024];
    let mut written = 0usize;
    while written < bytes {
        let chunk = (bytes - written).min(payload.len());
        stream
            .write_all(&payload[..chunk])
            .await
            .expect("stream write");
        written += chunk;
        tags.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .mark(written as u64);
    }
}

/// Runs one TCP connection in `direction` and returns (tags, seconds).
async fn transfer(
    peer: &mut Peer,
    tcp: &mut mpsc::Receiver<TcpIncoming>,
    stack_stats: &svwin_transport::stack::StackStatsHandle,
    port: u16,
    bytes: usize,
    direction: Direction,
) -> (Arc<Mutex<Tags>>, Duration) {
    let tags = Arc::new(Mutex::new(Tags::default()));
    let started = Instant::now();
    let (handle, incoming) = tokio::join!(peer.connect(port), accept(tcp));
    if std::env::var_os("STACK_PATH_DEBUG").is_some() {
        eprintln!(
            "debug {:?}: connect+accept {:?}",
            direction,
            started.elapsed()
        );
    }
    let mut stream = incoming.stream;
    let started = Instant::now();
    match direction {
        Direction::Upload => {
            // The consumer runs as its own task: the peer's poll loop must
            // not be able to starve the application read on the same task.
            let consumer_tags = Arc::clone(&tags);
            let consumer =
                tokio::spawn(
                    async move { consume_upload(&mut stream, bytes, consumer_tags).await },
                );
            peer.send(handle, bytes, Arc::clone(&tags)).await;
            consumer.await.expect("consumer task");
        }
        Direction::Download => {
            let consumer_tags = Arc::clone(&tags);
            let consumer =
                tokio::spawn(
                    async move { consume_download(&mut stream, bytes, consumer_tags).await },
                );
            peer.recv(handle, bytes, Arc::clone(&tags)).await;
            consumer.await.expect("consumer task");
        }
    }
    let elapsed = started.elapsed();
    if std::env::var_os("STACK_PATH_DEBUG").is_some() {
        let socket = peer.sockets.get::<tcp::Socket>(handle);
        eprintln!(
            "debug {:?}: state={:?} send_queue={} recv_queue={} elapsed={:?}",
            direction,
            socket.state(),
            socket.send_queue(),
            socket.recv_queue(),
            elapsed,
        );
    }
    if std::env::var_os("STACK_PATH_DEBUG").is_some() {
        let stats = stack_stats.snapshot();
        eprintln!(
            "debug stats: rx_packets={} tx_packets={} poll_rounds={}",
            stats.rx_packets, stats.tx_packets, stats.poll_rounds
        );
    }
    peer.close(handle).await;
    (tags, elapsed)
}

#[allow(clippy::too_many_arguments)]
async fn run_cell(
    link: LinkConfig,
    autotune: bool,
    direction: Direction,
    bytes: usize,
    mtu: usize,
    socket_buf: usize,
) -> Row {
    let wake = Arc::new(Notify::new());
    let (to_peer, to_peer_rx) = mpsc::unbounded_channel();
    let (from_peer, from_peer_rx) = mpsc::unbounded_channel();
    let (to_stack, to_stack_rx) = mpsc::unbounded_channel();
    let (from_stack, from_stack_rx) = mpsc::unbounded_channel();
    let counters = Arc::new(LinkCounters::default());
    let (shutdown, shutdown_rx) = oneshot::channel();
    let link_task = tokio::spawn(link_task(
        LinkChannels {
            from_peer: from_peer_rx,
            from_stack: from_stack_rx,
            to_peer,
            to_stack,
        },
        Arc::clone(&wake),
        link,
        Arc::clone(&counters),
        shutdown_rx,
    ));
    let peer_device = PeerDevice {
        incoming: to_peer_rx,
        outgoing: from_peer,
        mtu,
    };
    let mut peer = Peer::new(peer_device, wake);
    let stack_device = StackDevice {
        incoming: to_stack_rx,
        outgoing: from_stack,
    };
    let config = StackConfig {
        mtu,
        tcp_socket_buf: socket_buf,
        tcp_buffer_autotune: autotune.then_some(BufferAutotune::default()),
        ..StackConfig::default()
    };
    let stack: StackHandle = NetStack::spawn(stack_device, config);
    let mut tcp = stack.tcp_incoming().expect("TCP accept queue");
    let stats = stack.stats_handle();

    let mut port = FIRST_PEER_PORT;
    if autotune {
        for _ in 0..WARM_CONNS {
            timeout(
                CELL_TIMEOUT,
                transfer(&mut peer, &mut tcp, &stats, port, WARM_BYTES, direction),
            )
            .await
            .expect("warm-up transfer timed out");
            port = port.wrapping_add(1);
        }
    }

    // Warm-up traffic must not leak into the measured counters.
    let retransmits_before = match direction {
        Direction::Upload => counters.up_retransmits.load(Ordering::Relaxed),
        Direction::Download => counters.down_retransmits.load(Ordering::Relaxed),
    };
    let cpu_start = cpu_time();
    let (tags, elapsed) = timeout(
        CELL_TIMEOUT,
        transfer(&mut peer, &mut tcp, &stats, port, bytes, direction),
    )
    .await
    .expect("measured transfer timed out");
    let cpu = cpu_time().saturating_sub(cpu_start).as_secs_f64();
    let (p50, p99) = tags
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .percentiles();
    let retransmits = match direction {
        Direction::Upload => counters.up_retransmits.load(Ordering::Relaxed),
        Direction::Download => counters.down_retransmits.load(Ordering::Relaxed),
    }
    .saturating_sub(retransmits_before);

    drop(tcp);
    timeout(TIMEOUT, stack.shutdown())
        .await
        .expect("stack shutdown timed out")
        .expect("stack shutdown");
    let _ = shutdown.send(());
    let _ = link_task.await;

    let seconds = elapsed.as_secs_f64();
    Row {
        rtt_ms: link.rtt.as_millis(),
        loss_pct: link.loss * 100.0,
        mbit: link.rate / 1_000_000,
        autotune,
        direction,
        mbps: bytes as f64 * 8.0 / seconds / 1e6,
        p50,
        p99,
        cpu_pct: cpu / seconds * 100.0,
        retransmits,
    }
}

fn parse_list<T: std::str::FromStr + Copy>(name: &str, default: &[T]) -> Vec<T> {
    match std::env::var(name) {
        Ok(value) => value
            .split(',')
            .filter(|part| !part.is_empty())
            .map(|part| part.trim().parse().ok().expect("list value"))
            .collect(),
        Err(_) => default.to_vec(),
    }
}

fn main() {
    let modes: Vec<u64> = parse_list("STACK_PATH_MODES", &[0, 1]);
    let rtts: Vec<u64> = parse_list("STACK_PATH_RTT_MS", &[10, 50, 150]);
    let losses: Vec<f64> = parse_list("STACK_PATH_LOSS_PCT", &[0.0, 1.0, 3.0]);
    let rates: Vec<u64> = parse_list("STACK_PATH_MBIT", &[50, 200, 1000]);
    let bytes: usize = std::env::var("STACK_PATH_BYTES")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(4 * 1024 * 1024);
    let mtu: usize = std::env::var("STACK_PATH_MTU")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(1500);
    let socket_buf: usize = std::env::var("STACK_PATH_BUF")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(128 * 1024);

    let runtime = Runtime::new().expect("runtime");
    println!("rtt_ms,loss_pct,mbit,autotune,dir,mbps,p50_ms,p99_ms,cpu_pct,retrans,bytes");
    for rtt in rtts {
        for loss in &losses {
            for rate in &rates {
                let link = LinkConfig {
                    rtt: Duration::from_millis(rtt),
                    loss: loss / 100.0,
                    rate: rate * 1_000_000,
                };
                for mode in &modes {
                    // Lossy cells are RTO-bound: a shorter transfer keeps the
                    // matrix finite without changing what it shows.
                    let bytes = if link.loss > 0.0 {
                        bytes.min(1024 * 1024)
                    } else {
                        bytes
                    };
                    for direction in [Direction::Upload, Direction::Download] {
                        let row = runtime.block_on(run_cell(
                            link,
                            *mode == 1,
                            direction,
                            bytes,
                            mtu,
                            socket_buf,
                        ));
                        println!(
                            "{},{:.0},{},{},{},{:.1},{:.1},{:.1},{:.0},{},{}",
                            row.rtt_ms,
                            row.loss_pct,
                            row.mbit,
                            u8::from(row.autotune),
                            row.direction.name(),
                            row.mbps,
                            row.p50.as_secs_f64() * 1e3,
                            row.p99.as_secs_f64() * 1e3,
                            row.cpu_pct,
                            row.retransmits,
                            bytes,
                        );
                    }
                }
            }
        }
    }
}
