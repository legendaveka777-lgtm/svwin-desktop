//! TCP relay between the userspace stack and an outbound (design §1.1, §3.3),
//! plus the datagram side of the tunnel: DNS interception and UDP NAT
//! (design §4, §5).
//!
//! [`run_session`] owns the accept loop: every [`TcpIncoming`] from the stack
//! is sniffed (HTTP/TLS, or QUIC for UDP), turned into a [`FlowMeta`], routed
//! to an outbound by the [`Router`] and pumped in both directions with
//! half-close semantics under the Xray policy timeouts ([`StreamPolicy`]).
//! [`relay_tcp`] drives one connection and stays public so per-route code and
//! tests can use it directly. In parallel, `serve_udp` answers DNS queries
//! from the TUN (UDP port 53) through a [`DnsResolver`] and relays every other
//! datagram through a NAT table of per-destination [`UdpSession`]s. TCP port
//! 53 is answered by the same resolver with RFC 7766 framing; TCP port 853
//! (DoT) is recognized by its TLS SNI and proxied to the upstream server.
//!
//! # Fake-IP destinations
//!
//! With fake-IP DNS (design §5.6) an application connects to a synthetic
//! address that only stands for a name. Before routing, every TCP connection
//! and UDP datagram whose destination belongs to the resolver's fake-IP pool is
//! reverse-resolved: the [`FlowMeta`] carries the domain and no `dst_ip`, and
//! the outbound is asked for the domain ([`VlessAddress::Domain`]) instead of
//! the fake address, so the server - or the direct connector - resolves it.
//! A fake address whose mapping expired or was evicted is sniffed as a last
//! resort; without a recovered name it is rejected: it has no real destination
//! and must never be dialed.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::ops::{Deref, DerefMut};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use svwin_proto::vless::VlessAddress;
use svwin_transport::dns::DnsResolver;
use svwin_transport::stack::{StackHandle, TcpIncoming, TcpStream, UdpMeta, UdpSender};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, watch};
use tokio::task::JoinSet;

use crate::outbound::{Outbound, OutboundError, ProxyStream, Target, UdpRecv, UdpSend, UdpSession};
use crate::router::Router;
use crate::routing::{FlowMeta, Network};
use crate::sniff::{
    MAX_SNIFF_BYTES, PrefixedStream, QuicSniffer, SNIFF_DEADLINE, SniffOutcome, SniffProtocol,
    Sniffed, SniffingConfig, sniff_stream,
};

/// Deadline for the outbound connect and handshake (design §3.5).
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Read and write buffer of one relay direction.
///
/// [`tokio::io::copy_bidirectional`] defaults to 8 KiB per direction. With 64
/// KiB the host bench copies the same payload with ~27% less CPU per Mbit and
/// ~19% more throughput than at 8 KiB; 32 KiB is worse and 128 KiB buys ~5%
/// for twice the memory (docs/relay-buffers.md). A direction holds one buffer
/// only while it carries bytes: an idle direction (its next read pending)
/// returns it to the pool, so a connection waiting on its peer holds no
/// 64 KiB extent (docs/bench/1.5-relay-memory.md).
///
/// This is not a send-queue-depth knob: the unsent queue of an outbound socket
/// is capped by `TCP_NOTSENT_LOWAT` (svwin-transport `sockopts`), so a larger
/// buffer only costs memory. 1 MiB per direction left `notsent` at one MSS and
/// raised RSS by ~60 MiB (docs/bench/1.5-relay-queue.md).
pub const RELAY_BUFFER_SIZE: usize = 64 * 1024;

/// Idle buffers kept by the process-wide relay pool.
///
/// Two buffers are enough for one connection; the rest cover a burst of
/// concurrent connections. Anything beyond the cap is dropped instead of
/// retained, so a burst cannot pin tens of MiB of RSS forever.
const DEFAULT_BUFFER_POOL_BUFFERS: usize = 64;

/// Point-in-time counters of a [`BufferPool`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BufferPoolStats {
    /// Buffers allocated because the pool was empty (cumulative).
    pub allocated: u64,
    /// Checkouts served from a returned buffer (cumulative).
    pub reused: u64,
    /// Buffers idle in the pool right now.
    pub idle: usize,
}

/// Recycles [`RELAY_BUFFER_SIZE`] buffers between relay directions.
///
/// A [`Transfer`] checks out one buffer when a burst begins and returns it as
/// soon as its direction is idle again (the next read pends), so the buffer is
/// owned only while bytes are in flight and the next burst reuses the same
/// allocation instead of calling the allocator. The pool is bounded: with
/// `max_buffers == 0` it behaves like per-burst allocation (nothing is
/// retained).
#[derive(Debug)]
pub struct BufferPool {
    free: Mutex<Vec<Vec<u8>>>,
    max: usize,
    allocated: AtomicU64,
    reused: AtomicU64,
    /// Buffers currently checked out; test-only (the memory oracles read it),
    /// never compiled into a product build.
    #[cfg(test)]
    checked_out: AtomicU64,
    /// Bytes wiped by `put`; test-only proof that rejected buffers are not.
    #[cfg(test)]
    zeroed_bytes: AtomicU64,
}

impl BufferPool {
    /// A pool that keeps at most `max_buffers` idle buffers.
    #[must_use]
    pub fn new(max_buffers: usize) -> Self {
        Self {
            free: Mutex::new(Vec::new()),
            max: max_buffers,
            allocated: AtomicU64::new(0),
            reused: AtomicU64::new(0),
            #[cfg(test)]
            checked_out: AtomicU64::new(0),
            #[cfg(test)]
            zeroed_bytes: AtomicU64::new(0),
        }
    }

    /// Current counters.
    #[must_use]
    pub fn stats(&self) -> BufferPoolStats {
        BufferPoolStats {
            allocated: self.allocated.load(Ordering::Relaxed),
            reused: self.reused.load(Ordering::Relaxed),
            idle: self.lock().len(),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Vec<Vec<u8>>> {
        // A panic while holding the pool must not poison every later relay.
        self.free
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn take(self: &Arc<Self>) -> PooledBuffer {
        #[cfg(test)]
        self.checked_out.fetch_add(1, Ordering::Relaxed);
        let pooled = self.lock().pop();
        match pooled {
            Some(buffer) => {
                self.reused.fetch_add(1, Ordering::Relaxed);
                PooledBuffer {
                    pool: Arc::clone(self),
                    buffer,
                }
            }
            None => {
                self.allocated.fetch_add(1, Ordering::Relaxed);
                PooledBuffer {
                    pool: Arc::clone(self),
                    buffer: vec![0u8; RELAY_BUFFER_SIZE],
                }
            }
        }
    }

    fn put(&self, mut buffer: Vec<u8>) {
        #[cfg(test)]
        self.checked_out.fetch_sub(1, Ordering::Relaxed);
        // Check the cap before wiping: a buffer the pool will not keep is
        // dropped, so zeroing it first is a 64 KiB memset per direction of
        // every short connection spent for nothing.
        if self.lock().len() >= self.max {
            return;
        }
        // Never leave one connection's bytes at rest for the next one.
        buffer.fill(0);
        #[cfg(test)]
        self.zeroed_bytes
            .fetch_add(buffer.len() as u64, Ordering::Relaxed);
        let mut free = self.lock();
        if free.len() < self.max {
            free.push(buffer);
        }
    }
}

/// One buffer checked out of a [`BufferPool`], returned on drop.
struct PooledBuffer {
    pool: Arc<BufferPool>,
    buffer: Vec<u8>,
}

impl Deref for PooledBuffer {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.buffer
    }
}

impl DerefMut for PooledBuffer {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.buffer
    }
}

impl Drop for PooledBuffer {
    fn drop(&mut self) {
        self.pool.put(std::mem::take(&mut self.buffer));
    }
}

/// Process-wide pool used by the standalone relay entry points.
fn default_buffer_pool() -> &'static Arc<BufferPool> {
    static POOL: OnceLock<Arc<BufferPool>> = OnceLock::new();
    POOL.get_or_init(|| Arc::new(BufferPool::new(DEFAULT_BUFFER_POOL_BUFFERS)))
}

/// [`tokio::io::copy_bidirectional`] with [`RELAY_BUFFER_SIZE`] buffers and the
/// default [`StreamPolicy`]; the relay loop used for one connection.
///
/// # Errors
///
/// Same as [`tokio::io::copy_bidirectional`].
pub async fn copy_relay<A, B>(a: &mut A, b: &mut B) -> io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    copy_with_policy(a, b, StreamPolicy::default(), None).await
}

/// [`copy_with_policy`] for a caller that owns a connection slot.
///
/// `slot` is released as soon as one direction half closed: from then on the
/// connection only drains the other direction, bounded by `policy`, and a
/// connection whose app side is gone must not keep counting against the
/// connection limit while it waits for the peer (Xray keeps the peer open for
/// up to `downlinkOnly` after the client's FIN).
pub async fn copy_relay_with_policy<A, B>(
    a: &mut A,
    b: &mut B,
    policy: StreamPolicy,
    slot: OwnedSemaphorePermit,
) -> io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    copy_with_policy(a, b, policy, Some(slot)).await
}

/// [`copy_relay_with_policy`] that may run without a connection slot.
///
/// Used by retries: the slot of the failed attempt was released when its
/// future ended, and the retry must not exceed the caller's concurrency cap
/// by acquiring a second one.
pub async fn copy_relay_without_slot<A, B>(
    a: &mut A,
    b: &mut B,
    policy: StreamPolicy,
) -> io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    copy_with_policy(a, b, policy, None).await
}

/// [`copy_relay`] drawing its buffers from `pool` instead of the process-wide
/// one; the pool is the buffer arena of the caller's connection set.
///
/// # Errors
///
/// Same as [`copy_relay`].
pub async fn copy_relay_with_pool<A, B>(
    a: &mut A,
    b: &mut B,
    pool: &Arc<BufferPool>,
) -> io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    copy_with_policy_and_pool(a, b, StreamPolicy::default(), pool, None).await
}

#[cfg(target_os = "linux")]
mod splice_linux;

/// The plain OS socket behind a boxed outbound stream, when it has one.
///
/// Only the direct outbound ([`crate::outbound::direct::PlainTcpStream`])
/// qualifies; TLS/REALITY/VLESS and every other wrapped stream return `None`
/// and keep the userspace copy path.
pub fn plain_tcp_stream(stream: &dyn ProxyStream) -> Option<&tokio::net::TcpStream> {
    stream
        .as_any()
        .downcast_ref::<crate::outbound::direct::PlainTcpStream>()
        .map(crate::outbound::direct::PlainTcpStream::as_tcp)
}

/// The plain OS socket behind a boxed outbound stream, mutably.
///
/// The io_uring receive fast path takes over the read side of exactly this
/// socket ([`svwin_transport::uring_socket::UringTcp`]); every other stream
/// keeps the userspace copy path.
#[cfg(all(target_os = "linux", feature = "io-uring"))]
pub fn plain_tcp_stream_mut(stream: &mut dyn ProxyStream) -> Option<&mut tokio::net::TcpStream> {
    stream
        .as_any_mut()
        .downcast_mut::<crate::outbound::direct::PlainTcpStream>()
        .map(crate::outbound::direct::PlainTcpStream::as_tcp_mut)
}

/// Whether `stream` can take the Linux `splice(2)` path (see [`splice_relay`]).
pub fn is_spliceable(stream: &dyn ProxyStream) -> bool {
    cfg!(target_os = "linux") && plain_tcp_stream(stream).is_some()
}

/// Zero-copy bidirectional relay between two plain TCP streams (Linux only).
///
/// Both ends must be real OS sockets and must not be touched concurrently by
/// anyone else for the duration of the call — the TUN stack stream has no fd,
/// so this path serves socket-to-socket relays (the SOCKS5 inbound with a
/// direct outbound), never the tunnel relay. Half-close and [`StreamPolicy`]
/// semantics match [`copy_with_policy`]: EOF on one side drains the pipe to
/// the other side and delivers the FIN, a policy timeout ends the relay with
/// the counts delivered so far, and `slot` is released at the first
/// half-close.
///
/// # Errors
///
/// Same failures as the copy path, plus `Unsupported` on non-Linux targets.
pub async fn splice_relay(
    a: &tokio::net::TcpStream,
    b: &tokio::net::TcpStream,
    policy: StreamPolicy,
    slot: Option<OwnedSemaphorePermit>,
) -> io::Result<(u64, u64)> {
    #[cfg(target_os = "linux")]
    {
        splice_linux::splice_relay(a, b, policy, slot).await
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (a, b, policy);
        drop(slot);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "splice relay is Linux-only",
        ))
    }
}

/// DNS port intercepted from the tunnel (design §5.1).
const DNS_PORT: u16 = 53;
/// DNS over TLS port (RFC 7858): recognized by SNI and proxied.
const DOT_PORT: u16 = 853;
/// Idle timeout of one intercepted DNS-over-TCP connection (design §4.4).
///
/// RFC 7766 lets one TCP connection carry many queries; the deadline runs per
/// message, so an active connection lives on while a silent one is closed.
const DNS_TCP_IDLE: Duration = Duration::from_secs(10);
/// DNS response code SERVFAIL, counted as a failed answer.
const RCODE_SERVFAIL: u8 = 2;
/// Upper bound on DNS datagrams resolved at once.
///
/// Matches the resolver's own upstream limit. Beyond it the intake waits
/// instead of spawning tasks without bound; the bounded stack queue provides
/// the backpressure.
const MAX_CONCURRENT_DNS: usize = 64;

/// Default idle timeout of one UDP NAT session (design §4.4).
pub const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// Default upper bound on simultaneous UDP NAT sessions (design §4.4).
pub const MAX_UDP_SESSIONS: usize = 4096;

/// Datagrams queued for one UDP session before excess ones are dropped.
///
/// Datagrams entering the queue come from the TUN and are bounded by the stack
/// MTU (~1500 B), so a full table of 4096 sessions holds at most ~100 MiB of
/// queued uplink payload - small enough for a phone, deep enough for QUIC
/// bursts.
/// Datagrams buffered per UDP session before the relay drops (backpressure).
/// 64 slots absorb a game burst (voice/QUIC packets arrive in trains); the
/// stack's own 256-deep incoming queue bounds the total in flight.
const UDP_SESSION_QUEUE: usize = 64;
/// Datagrams of one session flushed to the transport in a single batch.
const UDP_BATCH_MAX: usize = 32;
/// Byte budget of one uplink batch (matches the mux shard batching turn).
const UDP_BATCH_BYTES: usize = 256 * 1024;
/// Datagrams taken from the stack queue per `serve_udp` turn without
/// re-entering `select!` (one timer/waker setup per burst, not per datagram).
const UDP_BURST_MAX: usize = 64;

/// Flows held at once while their QUIC ClientHello is reassembled.
///
/// Each held flow keeps at most [`MAX_SNIFF_BYTES`] of datagrams, so this caps
/// the reassembly memory at 8 MiB; past it the oldest flow is routed without a
/// sniffed name instead of growing.
const MAX_PENDING_SNIFFS: usize = 256;

/// Datagrams held for one flow while its QUIC ClientHello is reassembled.
///
/// The byte cap alone does not bound the count: an empty datagram carries no
/// bytes but still takes a slot in the replay vector, so a flood of them
/// could grow one held flow without bound. A QUIC Initial is at least 1200
/// bytes (RFC 9000 §14.1), so a 32 KiB ClientHello needs at most ~28
/// datagrams; 256 is nine times that margin.
const MAX_PENDING_DATAGRAMS: usize = 256;

/// Monotonic tick shared by all UDP sessions; it orders NAT entries for LRU
/// eviction and is not a clock, only a sequence.
static UDP_ACTIVITY: AtomicU64 = AtomicU64::new(0);

fn next_udp_activity() -> u64 {
    UDP_ACTIVITY.fetch_add(1, Ordering::Relaxed)
}

/// Tunables of the UDP relay.
///
/// Production uses [`Default`]; tests shorten the idle timeout and the
/// session limit to observe both without waiting or opening thousands of
/// sockets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpRelayOptions {
    /// A session with no datagram in either direction for this long is closed.
    pub idle_timeout: Duration,
    /// Maximum number of simultaneous NAT entries; `0` is treated as `1`.
    pub max_sessions: usize,
}

impl Default for UdpRelayOptions {
    fn default() -> Self {
        Self {
            idle_timeout: UDP_IDLE_TIMEOUT,
            max_sessions: MAX_UDP_SESSIONS,
        }
    }
}

/// Xray policy timeouts applied to one relayed stream.
///
/// Xray closes a connection when it stays idle (`connIdle`) and gives the
/// remaining direction a short grace period after one half closed:
/// `downlinkOnly` after the uplink ended, `uplinkOnly` after the downlink ended
/// (`features/policy` defaults 300 s / 1 s / 1 s).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamPolicy {
    /// Closes a connection with no traffic in either direction.
    pub connection_idle: Duration,
    /// Grace for the downlink after the uplink (client) half closed.
    pub downlink_only: Duration,
    /// Grace for the uplink after the downlink (remote) half closed.
    pub uplink_only: Duration,
}

impl Default for StreamPolicy {
    fn default() -> Self {
        Self {
            connection_idle: Duration::from_secs(300),
            downlink_only: Duration::from_secs(1),
            uplink_only: Duration::from_secs(1),
        }
    }
}

/// Tunables of one tunnel session.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SessionOptions {
    /// UDP NAT limits.
    pub udp: UdpRelayOptions,
    /// Inbound protocol sniffing.
    pub sniffing: SniffingConfig,
    /// Per-stream closing timeouts.
    pub stream_policy: StreamPolicy,
}

/// Byte counters of one relayed TCP connection.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RelayStats {
    /// Bytes copied from the tunnel client to the outbound stream.
    pub client_to_outbound: u64,
    /// Bytes copied from the outbound stream back to the tunnel client.
    pub outbound_to_client: u64,
}

/// Counters of the datagram side of a session.
///
/// DNS queries are intercepted on UDP and TCP port 53; every other UDP
/// datagram is relayed through the NAT table, or dropped when no session can
/// carry it. The counters are relaxed atomics: they are diagnostic, not
/// synchronization.
#[derive(Debug, Default)]
pub struct SessionStats {
    dns_queries: AtomicU64,
    dns_answered: AtomicU64,
    dns_failed: AtomicU64,
    dns_tcp_fallback: AtomicU64,
    dns_dot_connections: AtomicU64,
    udp_sessions: AtomicU64,
    udp_bytes: AtomicU64,
    udp_dropped: AtomicU64,
}

/// Point-in-time copy of [`SessionStats`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SessionStatsSnapshot {
    /// DNS queries received from the tunnel (UDP datagrams and TCP messages).
    pub dns_queries: u64,
    /// DNS replies with a non-SERVFAIL response code sent back to the tunnel.
    pub dns_answered: u64,
    /// DNS queries that got no answer (no resolver, malformed, upstream
    /// failure or SERVFAIL).
    pub dns_failed: u64,
    /// DNS-over-TCP connections handed back to the relay because the resolver
    /// could not answer their first query (direct fallback).
    pub dns_tcp_fallback: u64,
    /// DoT (TCP port 853) flows recognized by their TLS SNI and proxied to the
    /// upstream server.
    pub dns_dot_connections: u64,
    /// UDP NAT sessions opened (cumulative).
    pub udp_sessions: u64,
    /// UDP payload bytes relayed in both directions.
    pub udp_bytes: u64,
    /// UDP datagrams dropped: no UDP-capable outbound, session limit, queue
    /// overflow or a failed send.
    pub udp_dropped: u64,
}

impl SessionStats {
    /// Current counters.
    pub fn snapshot(&self) -> SessionStatsSnapshot {
        SessionStatsSnapshot {
            dns_queries: self.dns_queries.load(Ordering::Relaxed),
            dns_answered: self.dns_answered.load(Ordering::Relaxed),
            dns_failed: self.dns_failed.load(Ordering::Relaxed),
            dns_tcp_fallback: self.dns_tcp_fallback.load(Ordering::Relaxed),
            dns_dot_connections: self.dns_dot_connections.load(Ordering::Relaxed),
            udp_sessions: self.udp_sessions.load(Ordering::Relaxed),
            udp_bytes: self.udp_bytes.load(Ordering::Relaxed),
            udp_dropped: self.udp_dropped.load(Ordering::Relaxed),
        }
    }

    fn inc(counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::Relaxed);
    }

    fn add(counter: &AtomicU64, by: u64) {
        counter.fetch_add(by, Ordering::Relaxed);
    }
}

/// Errors of the TCP relay.
#[derive(Debug, Error)]
pub enum RelayError {
    /// The outbound could not open a connection.
    #[error("outbound connection failed: {0}")]
    Outbound(#[from] OutboundError),
    /// Reading or writing one side of the relay failed.
    #[error("relay I/O failed: {0}")]
    Io(#[from] io::Error),
    /// The outbound connect did not finish before the deadline.
    #[error("relay timed out after {0:?}")]
    Timeout(Duration),
}

/// Relays one accepted TCP connection through `outbound`.
///
/// Bytes flow in both directions until both sides have seen EOF. When one side
/// closes its write half, the other side is shut down for writing (FIN) while
/// the remaining direction keeps draining (design §3.3).
///
/// # Errors
///
/// Returns [`RelayError::Outbound`] when the outbound cannot connect,
/// [`RelayError::Timeout`] when the connect exceeds [`CONNECT_TIMEOUT`] (the
/// carried duration is the time actually waited) and [`RelayError::Io`] when
/// either direction fails. On every error the tunnel-side stream is aborted
/// with a RST instead of a partial FIN (design §3.3 item 4).
pub async fn relay_tcp(
    incoming: TcpIncoming,
    outbound: &dyn Outbound,
) -> Result<RelayStats, RelayError> {
    let target = target_from(incoming.meta.original_dst);
    relay_tcp_to(incoming, target, outbound).await
}

/// Relays one accepted TCP connection to an explicit `target`.
///
/// [`relay_tcp`] derives the target from the original destination; this entry
/// point exists for fake-IP flows, where the destination address only stands
/// for a domain and the outbound must receive the name instead.
///
/// # Errors
///
/// Same as [`relay_tcp`].
pub async fn relay_tcp_to(
    incoming: TcpIncoming,
    target: Target,
    outbound: &dyn Outbound,
) -> Result<RelayStats, RelayError> {
    let TcpIncoming { mut stream, .. } = incoming;
    let result = relay_to(&mut stream, target, outbound, StreamPolicy::default(), None).await;
    if result.is_err() {
        stream.abort().await;
    }
    result
}

/// Relays one connection whose first bytes were already read by sniffing.
///
/// The bytes are replayed by [`PrefixedStream`], so this behaves like
/// [`relay_tcp_to`] with an explicit policy and a stream that is already
/// partly consumed.
///
/// # Errors
///
/// Same as [`relay_tcp_to`].
pub async fn relay_prefixed_to(
    stream: PrefixedStream,
    target: Target,
    outbound: &dyn Outbound,
    policy: StreamPolicy,
) -> Result<RelayStats, RelayError> {
    relay_prefixed_to_with_slot(stream, target, outbound, policy, None).await
}

/// [`relay_prefixed_to`] holding a connection slot that is released at the
/// first half-close (see [`copy_relay_with_policy`]).
async fn relay_prefixed_to_with_slot(
    mut stream: PrefixedStream,
    target: Target,
    outbound: &dyn Outbound,
    policy: StreamPolicy,
    slot: Option<OwnedSemaphorePermit>,
) -> Result<RelayStats, RelayError> {
    let result = relay_to(&mut stream, target, outbound, policy, slot).await;
    if result.is_err() {
        stream.abort().await;
    }
    result
}

/// Connects to `target` through `outbound` and pumps both directions with the
/// session policy; the caller keeps ownership of the tunnel stream and aborts
/// it on error.
async fn relay_to<S>(
    mut stream: S,
    target: Target,
    outbound: &dyn Outbound,
    policy: StreamPolicy,
    slot: Option<OwnedSemaphorePermit>,
) -> Result<RelayStats, RelayError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let started = Instant::now();
    let mut remote = match tokio::time::timeout(CONNECT_TIMEOUT, outbound.connect(target)).await {
        Ok(Ok(remote)) => remote,
        Ok(Err(error)) => return Err(error.into()),
        Err(_) => return Err(RelayError::Timeout(started.elapsed())),
    };
    // The outbound side of the relay is a real socket on the direct path:
    // the io_uring reactor (data plane v2) or the per-socket multishot
    // receive takes over its read side when enabled, otherwise the adapter
    // is a transparent passthrough.
    #[cfg(all(target_os = "linux", feature = "io-uring"))]
    if let Some(tcp) = plain_tcp_stream_mut(&mut *remote) {
        if let Some(reactor) = svwin_transport::dp2::global_reactor() {
            let mut wrapped = svwin_transport::dp2::Dp2Tcp::new(reactor, tcp);
            let (client_to_outbound, outbound_to_client) =
                copy_with_policy(&mut stream, &mut wrapped, policy, slot).await?;
            return Ok(RelayStats {
                client_to_outbound,
                outbound_to_client,
            });
        }
        let mut wrapped = svwin_transport::uring_socket::UringTcp::new(tcp);
        let (client_to_outbound, outbound_to_client) =
            copy_with_policy(&mut stream, &mut wrapped, policy, slot).await?;
        return Ok(RelayStats {
            client_to_outbound,
            outbound_to_client,
        });
    }
    let (client_to_outbound, outbound_to_client) =
        copy_with_policy(&mut stream, &mut remote, policy, slot).await?;
    Ok(RelayStats {
        client_to_outbound,
        outbound_to_client,
    })
}

/// Bidirectional copy bounded by the session policy.
///
/// The loop follows Xray's activity timer: every completed read or write
/// resets the deadline of the current phase, the phase being `connIdle` while
/// both directions are open, `downlinkOnly` after the uplink half closed and
/// `uplinkOnly` after the downlink half closed. On timeout the streams are
/// dropped by the caller, which closes them gracefully.
///
/// Both directions are driven by one poll loop (like
/// [`tokio::io::copy_bidirectional`]): a direction whose peer stops reading
/// only parks its own write, it never stalls the other direction, and every
/// wait - including a blocked write - is bounded by the policy deadline.
async fn copy_with_policy<A, B>(
    tunnel: &mut A,
    remote: &mut B,
    policy: StreamPolicy,
    slot: Option<OwnedSemaphorePermit>,
) -> io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    copy_with_policy_and_pool(tunnel, remote, policy, default_buffer_pool(), slot).await
}

/// [`copy_with_policy`] with an explicit buffer arena.
async fn copy_with_policy_and_pool<A, B>(
    tunnel: &mut A,
    remote: &mut B,
    policy: StreamPolicy,
    pool: &Arc<BufferPool>,
    mut slot: Option<OwnedSemaphorePermit>,
) -> io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    let mut up = Transfer::new(pool);
    let mut down = Transfer::new(pool);
    let mut last_activity = 0u64;
    let mut deadline = tokio::time::Instant::now() + policy.connection_idle;
    let timer = tokio::time::sleep_until(deadline);
    tokio::pin!(timer);
    std::future::poll_fn(|cx| {
        let up_poll = poll_transfer(cx, &mut up, tunnel, remote);
        let down_poll = poll_transfer(cx, &mut down, remote, tunnel);
        if let Poll::Ready(Err(error)) = up_poll {
            return Poll::Ready(Err(error));
        }
        if let Poll::Ready(Err(error)) = down_poll {
            return Poll::Ready(Err(error));
        }

        // One direction half closed: the rest is a drain bounded by the
        // policy below, so the slot goes back to new connections now instead
        // of after the peer's own close timeout.
        if up.done() || down.done() {
            slot.take();
        }

        // A completed half-close switches the phase; moved bytes restart it.
        let activity = up.copied + down.copied + u64::from(up.done()) + u64::from(down.done());
        if activity != last_activity {
            last_activity = activity;
            let phase = if up.done() && !down.done() {
                policy.downlink_only
            } else if down.done() && !up.done() {
                policy.uplink_only
            } else {
                policy.connection_idle
            };
            deadline = tokio::time::Instant::now() + phase;
            timer.as_mut().reset(deadline);
        }

        if up.done() && down.done() {
            return Poll::Ready(Ok((up.copied, down.copied)));
        }
        if timer.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Ok((up.copied, down.copied)));
        }
        Poll::Pending
    })
    .await
}

/// First read of a direction stages here, and only a full head promotes the
/// direction to its 64 KiB pooled buffer: a burst starts with a full head, a
/// trickle never leaves it. An idle direction (its read pending) returns the
/// pooled buffer, so a connection waiting on its peer holds no 64 KiB extent.
const RELAY_HEAD_SIZE: usize = 256;

/// Bytes one direction may move in a single poll before it yields.
///
/// Both directions share one poll loop, and a direction whose source and sink
/// are both always ready would otherwise keep the loop for itself: the peer
/// direction is polled only after it returns, so its request/response and the
/// policy timer could wait for an unbounded amount of work (a livelock on
/// memory or loopback streams, where neither side ever pends). The budget
/// bounds that wait deterministically: after this many bytes moved, the
/// direction returns `Pending` with a self-wake, so the peer and the timer get
/// their turn before the next slice.
///
/// The value is a representative of an interval, not a point: it must be far
/// above one buffer (a normal burst never reaches it, so no extra wakeups are
/// paid on real paths) and small enough that a saturated yield costs at most
/// ~0.8 ms at 10 Gbit/s. 1 MiB = 16 relay buffers is that knee.
const RELAY_POLL_BUDGET: u64 = 1024 * 1024;

/// One direction of a relay: read from the source, write to the sink, then
/// shut the sink down when the source ends.
struct Transfer {
    pool: Arc<BufferPool>,
    /// Taken when a burst begins, returned when the direction goes idle (or
    /// ends), so it is held only while it carries bytes.
    buffer: Option<PooledBuffer>,
    /// Staging area of the first read, before `buffer` is taken.
    head: [u8; RELAY_HEAD_SIZE],
    filled: usize,
    written: usize,
    /// A source error that arrived after a burst was staged: the burst is
    /// delivered first (as the old per-read loop did), then the error ends the
    /// direction.
    deferred: Option<io::Error>,
    state: TransferState,
    copied: u64,
    /// Bytes read from the source plus bytes written to the sink over the
    /// life of the direction; [`poll_transfer`] compares it against
    /// [`RELAY_POLL_BUDGET`] to bound one direction's run per poll.
    moved: u64,
}

impl Transfer {
    fn new(pool: &Arc<BufferPool>) -> Self {
        Self {
            pool: Arc::clone(pool),
            buffer: None,
            head: [0; RELAY_HEAD_SIZE],
            filled: 0,
            written: 0,
            deferred: None,
            state: TransferState::Reading,
            copied: 0,
            moved: 0,
        }
    }

    /// Bytes staged for writing, from the head or the pooled buffer.
    fn pending(&self) -> &[u8] {
        match &self.buffer {
            Some(buffer) => &buffer[self.written..self.filled],
            None => &self.head[self.written..self.filled],
        }
    }

    /// The source ended and its FIN was delivered (or the sink failed to
    /// accept it).
    fn done(&self) -> bool {
        self.state == TransferState::Done
    }

    /// Reads the next chunk into `head` or `buffer`, moving the direction to
    /// the next state.
    ///
    /// The read always fills `[filled..]`, so a promoted head is completed by
    /// one read behind it and the whole burst goes out in a single write. A
    /// pending read with nothing staged means the direction is idle: the
    /// pooled buffer is dropped (the pool, not the connection, is its cache)
    /// and the next full head read takes it again.
    fn read<R>(&mut self, cx: &mut Context<'_>, source: &mut R) -> Poll<io::Result<()>>
    where
        R: AsyncRead + Unpin + ?Sized,
    {
        if self.buffer.is_some() {
            let start = self.filled;
            let read = {
                let buffer = self.buffer.as_mut().expect("checked above");
                let mut buf = tokio::io::ReadBuf::new(&mut buffer[start..]);
                match Pin::new(&mut *source).poll_read(cx, &mut buf) {
                    Poll::Ready(Ok(())) => Some(buf.filled().len()),
                    Poll::Ready(Err(error)) if start > 0 => {
                        // Deliver the staged burst, then report the error.
                        self.deferred = Some(error);
                        Some(0)
                    }
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Pending => None,
                }
            };
            match read {
                // The source ended: deliver what is staged, then shut down.
                Some(0) if start > 0 => self.state = TransferState::Writing,
                Some(0) => {
                    self.buffer = None;
                    self.state = TransferState::ShuttingDown;
                }
                Some(read) => {
                    self.filled += read;
                    self.moved += read as u64;
                    self.state = TransferState::Writing;
                }
                // A burst is staged: write it; the buffer stays checked out
                // only while it carries bytes.
                None if start > 0 => self.state = TransferState::Writing,
                None => {
                    self.buffer = None;
                    return Poll::Pending;
                }
            }
            return Poll::Ready(Ok(()));
        }
        let mut buf = tokio::io::ReadBuf::new(&mut self.head);
        match Pin::new(&mut *source).poll_read(cx, &mut buf) {
            Poll::Ready(Ok(())) => {
                let read = buf.filled().len();
                self.moved += read as u64;
                if read == 0 {
                    self.state = TransferState::ShuttingDown;
                } else if read == self.head.len() {
                    // A full head means the source has a burst: switch to the
                    // full-size buffer before writing so the rest goes out in
                    // the same write instead of a 256-byte one.
                    let mut buffer = self.pool.take();
                    buffer[..read].copy_from_slice(&self.head[..read]);
                    self.buffer = Some(buffer);
                    self.filled = read;
                    self.written = 0;
                    // Stay reading: one read behind the staged head.
                } else {
                    self.filled = read;
                    self.written = 0;
                    self.state = TransferState::Writing;
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Pending,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TransferState {
    Reading,
    Writing,
    /// The buffer is on the wire; push whatever the sink still buffers
    /// (TLS records, padded VLESS blocks) before going back to reading.
    Flushing,
    ShuttingDown,
    Done,
}

/// Advances one direction until it would block, end, or finish.
fn poll_transfer<R, W>(
    cx: &mut Context<'_>,
    transfer: &mut Transfer,
    source: &mut R,
    sink: &mut W,
) -> Poll<io::Result<()>>
where
    R: AsyncRead + Unpin + ?Sized,
    W: AsyncWrite + Unpin + ?Sized,
{
    let start_moved = transfer.moved;
    loop {
        // A direction that never pends (source and sink always ready) yields
        // after a fixed amount of work so the peer direction and the policy
        // timer are polled; the self-wake resumes it right after.
        if transfer.moved - start_moved >= RELAY_POLL_BUDGET {
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        match transfer.state {
            TransferState::Reading => match transfer.read(cx, source) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            },
            TransferState::Writing => {
                match Pin::new(&mut *sink).poll_write(cx, transfer.pending()) {
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                    }
                    Poll::Ready(Ok(written)) => {
                        transfer.written += written;
                        transfer.copied += written as u64;
                        transfer.moved += written as u64;
                        if transfer.written == transfer.filled {
                            transfer.state = TransferState::Flushing;
                        }
                    }
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Pending => return Poll::Pending,
                }
            }
            TransferState::Flushing => match Pin::new(&mut *sink).poll_flush(cx) {
                Poll::Ready(Ok(())) => {
                    // A staged burst was delivered for a source that then
                    // failed: the error ends the direction now.
                    if let Some(error) = transfer.deferred.take() {
                        return Poll::Ready(Err(error));
                    }
                    // The chunk is on the wire: the next read starts a new one.
                    transfer.filled = 0;
                    transfer.written = 0;
                    transfer.state = TransferState::Reading;
                }
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            },
            TransferState::ShuttingDown => match Pin::new(&mut *sink).poll_shutdown(cx) {
                Poll::Ready(Ok(())) => transfer.state = TransferState::Done,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            },
            TransferState::Done => return Poll::Ready(Ok(())),
        }
    }
}

/// Runs the TCP accept loop of one session until the stack shuts down.
///
/// Every accepted connection is sniffed when its domain is unknown, routed by
/// `router` and relayed. At most `max_conns` relays run at once (`0` is
/// treated as `1`); a relay that half closed releases its slot and only
/// drains the other direction under the stream policy. An error in one
/// connection closes only that connection; the loop keeps serving the rest
/// (design principle 5).
///
/// In parallel, UDP datagrams are consumed: port 53 is answered by `dns` (when
/// configured) and everything else is relayed through the NAT table with the
/// default [`SessionOptions`] (UDP limits, sniffing, stream policy). `stats`
/// collects the counters for the caller.
///
/// When the loop exits, the datagram task and running relays are aborted and
/// the stack is shut down and joined.
///
/// # Errors
///
/// Returns [`RelayError::Io`] when an accept or datagram queue was already
/// taken, or the stack failed to shut down cleanly.
pub async fn run_session(
    stack: StackHandle,
    router: Arc<Router>,
    max_conns: usize,
    dns: Option<Arc<DnsResolver>>,
    stats: Arc<SessionStats>,
) -> Result<(), RelayError> {
    run_session_with_udp_options(
        stack,
        router,
        max_conns,
        dns,
        stats,
        UdpRelayOptions::default(),
    )
    .await
}

/// [`run_session`] with explicit UDP relay tunables.
///
/// # Errors
///
/// Same as [`run_session`].
pub async fn run_session_with_udp_options(
    stack: StackHandle,
    router: Arc<Router>,
    max_conns: usize,
    dns: Option<Arc<DnsResolver>>,
    stats: Arc<SessionStats>,
    udp_options: UdpRelayOptions,
) -> Result<(), RelayError> {
    run_session_with_options(
        stack,
        router,
        max_conns,
        dns,
        stats,
        SessionOptions {
            udp: udp_options,
            ..SessionOptions::default()
        },
    )
    .await
}

/// Runs one session with explicit UDP, sniffing and stream-policy options.
///
/// # Errors
///
/// Same as [`run_session`].
pub async fn run_session_with_options(
    stack: StackHandle,
    router: Arc<Router>,
    max_conns: usize,
    dns: Option<Arc<DnsResolver>>,
    stats: Arc<SessionStats>,
    options: SessionOptions,
) -> Result<(), RelayError> {
    let Some(mut incoming) = stack.tcp_incoming() else {
        return Err(RelayError::Io(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "TCP accept queue already taken",
        )));
    };
    let Some(udp_incoming) = stack.udp_incoming() else {
        return Err(RelayError::Io(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "UDP datagram queue already taken",
        )));
    };
    let mut shutdown = stack.shutdown_signal();
    let tcp_dns = dns.clone();
    let udp_options = options.clone();
    let udp_task = tokio::spawn(serve_udp(
        udp_incoming,
        stack.udp_sender(),
        dns,
        Arc::clone(&router),
        udp_options,
        Arc::clone(&stats),
        stack.shutdown_signal(),
    ));
    let permits = Arc::new(Semaphore::new(max_conns.max(1)));
    let mut tasks: JoinSet<()> = JoinSet::new();
    loop {
        let connection = tokio::select! {
            biased;
            () = shutdown_requested(&mut shutdown) => break,
            connection = incoming.recv() => connection,
        };
        let Some(connection) = connection else {
            break;
        };
        let permit = tokio::select! {
            biased;
            () = shutdown_requested(&mut shutdown) => break,
            permit = Arc::clone(&permits).acquire_owned() => match permit {
                Ok(permit) => permit,
                Err(_) => break,
            },
        };
        let router = Arc::clone(&router);
        let dns = tcp_dns.clone();
        let sniffing = options.sniffing.clone();
        let policy = options.stream_policy;
        let stats = Arc::clone(&stats);
        tasks.spawn(async move {
            serve_tcp_connection(
                connection,
                &router,
                dns.as_deref(),
                &sniffing,
                policy,
                &stats,
                permit,
            )
            .await;
        });
        while tasks.try_join_next().is_some() {}
    }
    // The stack is stopping: no more bytes can flow through the tunnel, so
    // in-flight DNS resolutions and relays are aborted instead of waiting for
    // a peer or an upstream that may never answer.
    udp_task.abort();
    let _ = udp_task.await;
    tasks.shutdown().await;
    stack
        .shutdown()
        .await
        .map_err(|error| RelayError::Io(io::Error::other(error.to_string())))?;
    Ok(())
}

/// Serves one accepted TCP connection: terminates DNS on port 53 (and
/// recognizes DoT on 853), reverse-resolves a fake address, sniffs the first
/// bytes when the domain is still unknown, routes the flow and relays it.
async fn serve_tcp_connection(
    mut connection: TcpIncoming,
    router: &Router,
    dns: Option<&DnsResolver>,
    sniffing: &SniffingConfig,
    policy: StreamPolicy,
    stats: &SessionStats,
    permit: OwnedSemaphorePermit,
) {
    // DNS over TCP is answered locally. When the resolver cannot answer the
    // first query, `serve_dns_tcp` pushes the bytes back and returns false, so
    // the connection continues down the normal relay path (direct fallback).
    if connection.meta.original_dst.port() == DNS_PORT
        && let Some(dns) = dns
        && serve_dns_tcp(&mut connection.stream, dns, stats).await
    {
        return;
    }
    let destination = fake_destination(dns, connection.meta.original_dst);
    // A live fake mapping already names the flow; sniffing it would only add
    // the cache deadline.
    let dot = connection.meta.original_dst.port() == DOT_PORT;
    // DoT is DNS by convention, so its SNI is sniffed even when general
    // sniffing is off: the flow must still be counted and routed as DNS.
    let dot_sniffing;
    let sniffing = if dot && !sniffing.overrides(SniffProtocol::Tls) {
        dot_sniffing = SniffingConfig {
            enabled: true,
            dest_override: vec![SniffProtocol::Tls],
        };
        &dot_sniffing
    } else {
        sniffing
    };
    let (sniffed, prefix) =
        if matches!(destination, Some(FakeDestination::Domain(_))) || !sniffing.enabled {
            (None, Bytes::new())
        } else {
            let (sniffed, prefix) = sniff_stream(&mut connection.stream, sniffing).await;
            (sniffed, prefix)
        };
    if dot
        && matches!(
            sniffed.as_ref().map(|found| found.protocol),
            Some(SniffProtocol::Tls)
        )
    {
        // TLS cannot be terminated without a certificate the application
        // trusts, so DoT is proxied end-to-end to its upstream server: the
        // handshake stays valid and the flow is visible/countable.
        SessionStats::inc(&stats.dns_dot_connections);
        log::debug!("dns: DoT flow on 853 recognized by SNI, proxying to the upstream");
    }
    let (domain, synthetic) = match destination {
        Some(FakeDestination::Domain(domain)) => (Some(domain), true),
        Some(FakeDestination::Unresolved) => match sniffed.as_ref().and_then(Sniffed::domain) {
            // The mapping expired between the DNS answer and the connect, but
            // the protocol still carried the name: dial that instead.
            Some(domain) => (Some(Arc::from(domain)), true),
            None => {
                // No real destination and no name: fail closed with a RST.
                connection.stream.abort().await;
                return;
            }
        },
        None => (
            sniffed.as_ref().and_then(Sniffed::domain).map(Arc::from),
            false,
        ),
    };
    if let Some(found) = &sniffed
        && let Some(info_hash) = found.info_hash
    {
        // BitTorrent carries no domain: the flow keeps its IP route, but the
        // protocol and swarm are visible for protocol rules and logs.
        log::debug!(
            "sniffed {} handshake, info_hash={info_hash:02x?}",
            found.protocol.name()
        );
    }
    let flow = FlowMeta {
        domain: domain.as_deref().map(str::to_owned),
        // A synthetic address is not a destination: IP rules must not see it.
        dst_ip: (!synthetic).then(|| connection.meta.original_dst.ip()),
        dst_port: connection.meta.original_dst.port(),
        network: Network::Tcp,
        app_uid: None,
        // Protocol-only sniff results (BitTorrent) carry no domain but still
        // feed `protocol` routing rules.
        protocol: sniffed
            .as_ref()
            .map(|found| found.protocol.name().to_owned()),
    };
    let target = target_for(connection.meta.original_dst, domain.as_deref());
    let outbound = select_outbound(router, dns, &flow).await;
    let stream = PrefixedStream::new(prefix, connection.stream);
    if let Err(error) = relay_prefixed_to_with_slot(
        stream,
        target.clone(),
        outbound.as_ref(),
        policy,
        Some(permit),
    )
    .await
    {
        // Field clue for "connected but nothing loads": which flow died and why.
        log::warn!("relay failed: target={target:?}: {error}");
    }
}

/// Routes a flow, resolving its domain first when the strategy needs an
/// address and the flow carries none (fake-IP).
async fn select_outbound(
    router: &Router,
    dns: Option<&DnsResolver>,
    flow: &FlowMeta,
) -> Arc<dyn Outbound> {
    if router.needs_resolution(flow)
        && let (Some(dns), Some(domain)) = (dns, flow.domain.as_deref())
        && let Some(ip) = dns.lookup_routing(domain).await.first().copied()
    {
        return router.select_with_ip(flow, Some(ip));
    }
    router.select(flow)
}

/// Answers DNS queries from the tunnel and relays other UDP datagrams.
///
/// Port 53 goes through `dns`; without a resolver, or when the resolver cannot
/// produce a reply, the query is counted as failed. Every other port goes
/// through the NAT table: one UDP session per (source, destination) pair,
/// reused by all datagrams of that pair, closed after
/// [`UdpRelayOptions::idle_timeout`] of silence or when the session fails.
///
/// Each DNS datagram is resolved in its own task, bounded by
/// [`MAX_CONCURRENT_DNS`]: one silent upstream must not serialize the whole
/// pipeline behind it. The loop never touches TCP state, so DNS latency cannot
/// stall relays either. On shutdown every spawned task is aborted and joined,
/// which drops the sessions and closes their sockets.
async fn serve_udp(
    mut incoming: mpsc::Receiver<(UdpMeta, Bytes)>,
    sender: UdpSender,
    dns: Option<Arc<DnsResolver>>,
    router: Arc<Router>,
    options: SessionOptions,
    stats: Arc<SessionStats>,
    mut shutdown: watch::Receiver<bool>,
) {
    let permits = Arc::new(Semaphore::new(MAX_CONCURRENT_DNS));
    let mut dns_tasks: JoinSet<()> = JoinSet::new();
    let mut nat = UdpNat::new(options.udp);
    let dispatch = UdpDispatch {
        sender: &sender,
        router: &router,
        stats: &stats,
        dns: dns.as_ref(),
        sniffing: &options.sniffing,
    };
    let mut burst: Vec<(UdpMeta, Bytes)> = Vec::with_capacity(UDP_BURST_MAX);
    'session: loop {
        while dns_tasks.try_join_next().is_some() {}
        nat.reap();
        let deadline = nat.next_deadline();
        let datagram = tokio::select! {
            biased;
            () = shutdown_requested(&mut shutdown) => break,
            () = wait_deadline(deadline) => {
                // A held flow reached the sniffing deadline.
                nat.expire(tokio::time::Instant::now(), &dispatch);
                continue;
            }
            datagram = incoming.recv() => datagram,
        };
        let Some(first) = datagram else {
            break;
        };
        // Drain the burst the stack already queued: one `select!` (timer +
        // waker setup) per burst instead of per datagram. Order is arrival
        // order, and nothing waits to accumulate — `try_recv` only takes
        // what is already there.
        burst.clear();
        burst.push(first);
        while burst.len() < UDP_BURST_MAX {
            match incoming.try_recv() {
                Ok(datagram) => burst.push(datagram),
                Err(_) => break,
            }
        }
        for (meta, payload) in burst.drain(..) {
            if meta.dst.port() != DNS_PORT {
                nat.dispatch(meta, payload, &dispatch);
                continue;
            }
            SessionStats::inc(&stats.dns_queries);
            let Some(dns) = &dns else {
                SessionStats::inc(&stats.dns_failed);
                continue;
            };
            let permit = tokio::select! {
                biased;
                () = shutdown_requested(&mut shutdown) => break 'session,
                permit = Arc::clone(&permits).acquire_owned() => match permit {
                    Ok(permit) => permit,
                    Err(_) => break 'session,
                },
            };
            let dns = Arc::clone(dns);
            let sender = sender.clone();
            let stats = Arc::clone(&stats);
            dns_tasks.spawn(async move {
                let _permit = permit;
                answer_dns(meta, &payload, &dns, &sender, &stats).await;
            });
        }
    }
    // The session is stopping: in-flight resolutions are cancelled instead of
    // waiting for an upstream that may never answer, and dropping the session
    // tasks closes their sockets.
    dns_tasks.shutdown().await;
    nat.shutdown().await;
}

/// Handles shared by every datagram dispatch of one session.
struct UdpDispatch<'a> {
    sender: &'a UdpSender,
    router: &'a Arc<Router>,
    stats: &'a Arc<SessionStats>,
    dns: Option<&'a Arc<DnsResolver>>,
    sniffing: &'a SniffingConfig,
}

/// One NAT entry: the uplink queue and when the session last carried a
/// datagram (an [`UDP_ACTIVITY`] tick, shared with the session task).
struct UdpEntry {
    queue: mpsc::Sender<Bytes>,
    last_used: Arc<AtomicU64>,
}

/// One flow whose first datagrams are held while its QUIC ClientHello is
/// reassembled: the datagrams are replayed in order once the flow is routed.
struct PendingSniff {
    sniffer: QuicSniffer,
    datagrams: Vec<Bytes>,
    /// Total bytes held, bounded by [`MAX_SNIFF_BYTES`].
    bytes: usize,
    /// When the flow is routed (or dropped) even without a complete hello.
    deadline: tokio::time::Instant,
    /// The destination is synthetic (fake IP): without a name it cannot be
    /// routed and its datagrams are dropped.
    synthetic: bool,
}

/// NAT table of the UDP relay: one session per (source, destination) pair.
struct UdpNat {
    sessions: HashMap<UdpKey, UdpEntry>,
    /// Flows waiting for the rest of their QUIC ClientHello.
    pending: HashMap<UdpKey, PendingSniff>,
    tasks: JoinSet<()>,
    done_tx: mpsc::UnboundedSender<UdpKey>,
    done_rx: mpsc::UnboundedReceiver<UdpKey>,
    options: UdpRelayOptions,
}

impl UdpNat {
    fn new(options: UdpRelayOptions) -> Self {
        let (done_tx, done_rx) = mpsc::unbounded_channel();
        Self {
            sessions: HashMap::new(),
            pending: HashMap::new(),
            tasks: JoinSet::new(),
            done_tx,
            done_rx,
            options,
        }
    }

    /// Forgets sessions whose tasks have ended.
    fn reap(&mut self) {
        while let Ok(key) = self.done_rx.try_recv() {
            // The entry may already belong to a newer session for the same
            // key: only a closed queue means the one that reported is gone.
            let dead = self
                .sessions
                .get(&key)
                .is_some_and(|entry| entry.queue.is_closed());
            if dead {
                self.sessions.remove(&key);
            }
        }
        while self.tasks.try_join_next().is_some() {}
    }

    /// Routes one non-DNS datagram: queue it to an existing session, continue
    /// accumulating a held QUIC Initial, or open a new session.
    fn dispatch(&mut self, meta: UdpMeta, payload: Bytes, relay: &UdpDispatch<'_>) {
        let key = UdpKey {
            src: meta.src,
            dst: meta.dst,
        };
        // An established flow is never sniffed again: its route is fixed.
        let payload = match self.sessions.get(&key) {
            Some(entry) => {
                entry
                    .last_used
                    .store(next_udp_activity(), Ordering::Relaxed);
                match entry.queue.try_send(payload) {
                    Ok(()) => return,
                    Err(mpsc::error::TrySendError::Full(_)) => {
                        SessionStats::inc(&relay.stats.udp_dropped);
                        return;
                    }
                    Err(mpsc::error::TrySendError::Closed(returned)) => {
                        // The task ended but its completion is not reaped yet:
                        // reopen instead of losing the first datagram after idle.
                        returned
                    }
                }
            }
            None => payload,
        };
        if self
            .sessions
            .get(&key)
            .is_some_and(|entry| entry.queue.is_closed())
        {
            self.sessions.remove(&key);
        }
        // A flow already waiting for the rest of its ClientHello: the next
        // Initial (or any terminal datagram) decides it.
        if let Some(pending) = self.pending.get_mut(&key) {
            pending.bytes += payload.len();
            pending.datagrams.push(payload);
            let datagram = pending.datagrams.last().expect("just pushed");
            let outcome = pending.sniffer.feed(datagram);
            if outcome == SniffOutcome::NeedMoreData
                && pending.bytes < MAX_SNIFF_BYTES
                && pending.datagrams.len() < MAX_PENDING_DATAGRAMS
            {
                return;
            }
            let pending = self.pending.remove(&key).expect("pending entry");
            let domain = match outcome {
                SniffOutcome::Found(found) => Some(Arc::from(found.domain)),
                _ => None,
            };
            self.finish_pending(key, pending, domain, relay);
            return;
        }
        self.route_new(key, meta, payload, relay);
    }

    /// Routes the first datagram of a flow: a live fake mapping names it
    /// directly, otherwise the QUIC ClientHello is sniffed while the datagram
    /// is held, bounded by [`SNIFF_DEADLINE`] and [`MAX_SNIFF_BYTES`].
    fn route_new(&mut self, key: UdpKey, meta: UdpMeta, payload: Bytes, relay: &UdpDispatch<'_>) {
        let fake = fake_destination(relay.dns.map(Arc::as_ref), meta.dst);
        let synthetic = fake.is_some();
        if let Some(FakeDestination::Domain(domain)) = fake {
            self.open_session(key, vec![payload], Some(domain), true, relay);
            return;
        }
        if !relay.sniffing.overrides(SniffProtocol::Quic) {
            if synthetic {
                SessionStats::inc(&relay.stats.udp_dropped);
            } else {
                self.open_session(key, vec![payload], None, false, relay);
            }
            return;
        }
        let mut sniffer = QuicSniffer::new();
        match sniffer.feed(&payload) {
            SniffOutcome::Found(found) => self.open_session(
                key,
                vec![payload],
                Some(Arc::from(found.domain)),
                synthetic,
                relay,
            ),
            SniffOutcome::NeedMoreData => {
                if self.pending.len() >= MAX_PENDING_SNIFFS {
                    self.expire_oldest_pending(relay);
                }
                let bytes = payload.len();
                self.pending.insert(
                    key,
                    PendingSniff {
                        sniffer,
                        datagrams: vec![payload],
                        bytes,
                        deadline: tokio::time::Instant::now() + SNIFF_DEADLINE,
                        synthetic,
                    },
                );
            }
            SniffOutcome::Unknown => {
                if synthetic {
                    SessionStats::inc(&relay.stats.udp_dropped);
                } else {
                    self.open_session(key, vec![payload], None, false, relay);
                }
            }
        }
    }

    /// Routes a held flow: all datagrams go to one session in arrival order,
    /// or are dropped when a fake address got no name.
    fn finish_pending(
        &mut self,
        key: UdpKey,
        pending: PendingSniff,
        domain: Option<Arc<str>>,
        relay: &UdpDispatch<'_>,
    ) {
        if pending.synthetic && domain.is_none() {
            SessionStats::add(&relay.stats.udp_dropped, pending.datagrams.len() as u64);
            return;
        }
        self.open_session(key, pending.datagrams, domain, pending.synthetic, relay);
    }

    /// Earliest deadline of a held flow, for the relay's timer.
    fn next_deadline(&self) -> Option<tokio::time::Instant> {
        self.pending.values().map(|pending| pending.deadline).min()
    }

    /// Routes every held flow whose deadline has passed.
    fn expire(&mut self, now: tokio::time::Instant, relay: &UdpDispatch<'_>) {
        let due: Vec<UdpKey> = self
            .pending
            .iter()
            .filter(|(_, pending)| pending.deadline <= now)
            .map(|(key, _)| *key)
            .collect();
        for key in due {
            if let Some(pending) = self.pending.remove(&key) {
                self.finish_pending(key, pending, None, relay);
            }
        }
    }

    /// Routes the held flow closest to its deadline (pending table full).
    fn expire_oldest_pending(&mut self, relay: &UdpDispatch<'_>) {
        let oldest = self
            .pending
            .iter()
            .min_by_key(|(_, pending)| pending.deadline)
            .map(|(key, _)| *key);
        if let Some(key) = oldest
            && let Some(pending) = self.pending.remove(&key)
        {
            self.finish_pending(key, pending, None, relay);
        }
    }

    /// Opens the NAT session for a flow and queues its first datagrams.
    fn open_session(
        &mut self,
        key: UdpKey,
        datagrams: Vec<Bytes>,
        domain: Option<Arc<str>>,
        synthetic: bool,
        relay: &UdpDispatch<'_>,
    ) {
        if self.sessions.len() >= self.options.max_sessions.max(1) {
            // Design §4.4: evict the least recently used entry instead of
            // refusing every new destination once the table is full.
            let oldest = self
                .sessions
                .iter()
                .min_by_key(|(_, entry)| entry.last_used.load(Ordering::Relaxed))
                .map(|(key, _)| *key);
            if let Some(oldest) = oldest {
                self.sessions.remove(&oldest);
            }
        }
        // Room for every held datagram, so reassembly never loses one.
        let (queue, queued) = mpsc::channel(UDP_SESSION_QUEUE.max(datagrams.len()));
        for payload in datagrams {
            let _ = queue.try_send(payload);
        }
        let last_used = Arc::new(AtomicU64::new(next_udp_activity()));
        self.sessions.insert(
            key,
            UdpEntry {
                queue,
                last_used: Arc::clone(&last_used),
            },
        );
        let context = UdpSessionContext {
            key,
            sender: relay.sender.clone(),
            stats: Arc::clone(relay.stats),
            idle: self.options.idle_timeout,
            last_used,
            domain,
            synthetic,
        };
        self.tasks.spawn(run_udp_session(
            context,
            queued,
            Arc::clone(relay.router),
            relay.dns.cloned(),
            self.done_tx.clone(),
        ));
    }

    /// Aborts every session task; dropping them closes their sockets.
    async fn shutdown(mut self) {
        self.tasks.shutdown().await;
    }
}

/// Identity of one NAT entry: the app socket and the destination it talks to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct UdpKey {
    src: SocketAddr,
    dst: SocketAddr,
}

/// Removes the NAT entry when its session task ends, however it ends.
struct UdpSessionDone {
    key: UdpKey,
    done: mpsc::UnboundedSender<UdpKey>,
}

impl Drop for UdpSessionDone {
    fn drop(&mut self) {
        let _ = self.done.send(self.key);
    }
}

/// State shared by one UDP session task and its pump.
struct UdpSessionContext {
    key: UdpKey,
    sender: UdpSender,
    stats: Arc<SessionStats>,
    idle: Duration,
    /// Last activity tick, shared with the NAT table for LRU eviction.
    last_used: Arc<AtomicU64>,
    /// Domain behind a fake-IP destination or recovered by sniffing; the
    /// outbound gets the name.
    domain: Option<Arc<str>>,
    /// Whether the destination address is synthetic (fake IP): it must not be
    /// matched by IP rules.
    synthetic: bool,
}

/// Opens one UDP session and pumps it until it idles out or fails.
///
/// Opening, sending and forwarding are all bounded by the idle deadline: a
/// stuck `write_all` (proxy backpressure), a slow resolver or a full outgoing
/// queue closes the session instead of pinning the NAT entry forever.
async fn run_udp_session(
    context: UdpSessionContext,
    mut queue: mpsc::Receiver<Bytes>,
    router: Arc<Router>,
    dns: Option<Arc<DnsResolver>>,
    done: mpsc::UnboundedSender<UdpKey>,
) {
    let _done = UdpSessionDone {
        key: context.key,
        done,
    };
    let mut deadline = tokio::time::Instant::now() + context.idle;
    let flow = FlowMeta {
        domain: context.domain.as_deref().map(str::to_owned),
        dst_ip: (!context.synthetic).then(|| context.key.dst.ip()),
        dst_port: context.key.dst.port(),
        network: Network::Udp,
        app_uid: None,
        // UDP sniffing recovers a QUIC domain; the protocol itself is not
        // carried into the session yet (documented in routing-remains.md).
        protocol: None,
    };
    let outbound = select_outbound(&router, dns.as_deref(), &flow).await;
    let target = target_for(context.key.dst, context.domain.as_deref());
    let mut session = match tokio::time::timeout_at(deadline, outbound.open_udp(target)).await {
        Ok(Ok(session)) => session,
        Ok(Err(_)) | Err(_) => {
            // Everything queued so far is undeliverable.
            SessionStats::add(&context.stats.udp_dropped, queue.len() as u64);
            return;
        }
    };
    SessionStats::inc(&context.stats.udp_sessions);
    let undelivered = pump_udp_session(&mut session, &mut queue, &context, &mut deadline).await;
    SessionStats::add(&context.stats.udp_dropped, undelivered);
}

/// Relays datagrams until the session idles out or fails; returns the number
/// of datagrams that were received but not delivered (counted as dropped).
async fn pump_udp_session(
    session: &mut Box<dyn UdpSession>,
    queue: &mut mpsc::Receiver<Bytes>,
    context: &UdpSessionContext,
    deadline: &mut tokio::time::Instant,
) -> u64 {
    if let Some((send, recv)) = session.take_halves() {
        return pump_split_udp_session(send, recv, queue, context).await;
    }
    let reply_meta = UdpMeta {
        src: context.key.dst,
        dst: context.key.src,
    };
    // Uplink datagrams received while the session cannot be polled for send
    // (a `recv` is in flight) accumulate here; the loop flushes them first,
    // as one batch: one deadline, one transport write, one flush — instead
    // of a channel round trip per datagram (games/QUIC send in trains).
    let mut batch: Vec<Bytes> = Vec::with_capacity(UDP_BATCH_MAX);
    loop {
        if !batch.is_empty() {
            // Top the batch up with whatever is already queued (no waiting:
            // the first datagram's latency is unchanged).
            let mut batch_bytes: usize = batch.iter().map(Bytes::len).sum();
            while batch.len() < UDP_BATCH_MAX && batch_bytes < UDP_BATCH_BYTES {
                match queue.try_recv() {
                    Ok(payload) => {
                        batch_bytes += payload.len();
                        batch.push(payload);
                    }
                    Err(_) => break,
                }
            }
            let sent_bytes = batch_bytes as u64;
            match tokio::time::timeout_at(*deadline, session.send_batch(&batch)).await {
                Ok(Ok(())) => {
                    SessionStats::add(&context.stats.udp_bytes, sent_bytes);
                    touch_udp_session(context, deadline);
                    batch.clear();
                }
                Ok(Err(_)) | Err(_) => {
                    return batch.len() as u64 + queue.len() as u64;
                }
            }
            continue;
        }
        tokio::select! {
            payload = queue.recv() => match payload {
                Some(payload) => {
                    batch.push(payload);
                    touch_udp_session(context, deadline);
                }
                None => return 0,
            },
            received = session.recv() => match received {
                Ok(payload) => {
                    let length = payload.len() as u64;
                    let forwarded =
                        tokio::time::timeout_at(*deadline, context.sender.send(reply_meta, payload))
                            .await;
                    match forwarded {
                        Ok(Ok(())) => {
                            SessionStats::add(&context.stats.udp_bytes, length);
                            touch_udp_session(context, deadline);
                        }
                        Ok(Err(_)) | Err(_) => {
                            return 1 + queue.len() as u64;
                        }
                    }
                }
                Err(_) => return queue.len() as u64,
            },
            () = tokio::time::sleep_until(*deadline) => {
                return queue.len() as u64;
            }
        }
    }
}

/// Pumps a session whose halves are independent (VLESS UDP is one duplex TCP
/// stream, so `take_halves` splits it).
///
/// Both halves run concurrently in this task instead of alternating: a
/// `send_batch` blocked on a full socket buffer no longer stops replies from
/// being read and forwarded (T324, U1). One shared idle deadline is touched by
/// traffic in *either* direction, so a send-only or receive-only stream is not
/// closed by the idle half.
async fn pump_split_udp_session(
    mut send: Box<dyn UdpSend>,
    mut recv: Box<dyn UdpRecv>,
    queue: &mut mpsc::Receiver<Bytes>,
    context: &UdpSessionContext,
) -> u64 {
    let reply_meta = UdpMeta {
        src: context.key.dst,
        dst: context.key.src,
    };
    let activity = UdpActivity::new(context.idle);
    let (stop_tx, stop_rx) = watch::channel(false);

    let replies = {
        let stop_tx = stop_tx.clone();
        let mut stop_rx = stop_rx.clone();
        let activity = &activity;
        async move {
            loop {
                tokio::select! {
                    _ = stop_rx.changed() => return 0,
                    () = activity.expired() => {
                        let _ = stop_tx.send(true);
                        return 0;
                    }
                    received = recv.recv() => {
                        let Ok(payload) = received else {
                            let _ = stop_tx.send(true);
                            return 0;
                        };
                        let length = payload.len() as u64;
                        // The outgoing queue can back up too: forwarding stays
                        // bounded by the same idle deadline as in the
                        // serialized pump.
                        let forwarded = tokio::select! {
                            _ = stop_rx.changed() => None,
                            () = activity.expired() => None,
                            result = context.sender.send(reply_meta, payload) => Some(result),
                        };
                        match forwarded {
                            Some(Ok(())) => {
                                SessionStats::add(&context.stats.udp_bytes, length);
                                touch_udp_activity(context, activity);
                            }
                            _ => {
                                let _ = stop_tx.send(true);
                                return 1;
                            }
                        }
                    }
                }
            }
        }
    };

    let uplink = {
        let stop_tx = stop_tx.clone();
        let mut stop_rx = stop_rx.clone();
        let activity = &activity;
        async move {
            let mut batch: Vec<Bytes> = Vec::with_capacity(UDP_BATCH_MAX);
            loop {
                if !batch.is_empty() {
                    // Top the batch up with whatever is already queued (no
                    // waiting: the first datagram's latency is unchanged).
                    let mut batch_bytes: usize = batch.iter().map(Bytes::len).sum();
                    while batch.len() < UDP_BATCH_MAX && batch_bytes < UDP_BATCH_BYTES {
                        match queue.try_recv() {
                            Ok(payload) => {
                                batch_bytes += payload.len();
                                batch.push(payload);
                            }
                            Err(_) => break,
                        }
                    }
                    let sent_bytes = batch_bytes as u64;
                    let result = tokio::select! {
                        _ = stop_rx.changed() => {
                            return batch.len() as u64 + queue.len() as u64;
                        }
                        () = activity.expired() => {
                            return batch.len() as u64 + queue.len() as u64;
                        }
                        result = send.send_batch(&batch) => result,
                    };
                    match result {
                        Ok(()) => {
                            SessionStats::add(&context.stats.udp_bytes, sent_bytes);
                            touch_udp_activity(context, activity);
                            batch.clear();
                        }
                        Err(_) => {
                            let _ = stop_tx.send(true);
                            return batch.len() as u64 + queue.len() as u64;
                        }
                    }
                    continue;
                }
                tokio::select! {
                    _ = stop_rx.changed() => return queue.len() as u64,
                    () = activity.expired() => {
                        let _ = stop_tx.send(true);
                        return queue.len() as u64;
                    }
                    payload = queue.recv() => match payload {
                        Some(payload) => {
                            batch.push(payload);
                            touch_udp_activity(context, activity);
                        }
                        None => {
                            let _ = stop_tx.send(true);
                            return 0;
                        }
                    },
                }
            }
        }
    };

    let (replies_undelivered, uplink_undelivered) = tokio::join!(replies, uplink);
    replies_undelivered + uplink_undelivered
}

/// Idle deadline shared by both halves of a split UDP session (T324, U2).
///
/// A touch from either direction moves the one deadline, so a stream that
/// only sends or only receives is not closed by the idle other half. A
/// sleeper that wakes at a stale deadline re-checks the shared value and goes
/// back to sleep when the other half has since reported traffic.
pub struct UdpActivity {
    last: Mutex<tokio::time::Instant>,
    idle: Duration,
}

impl UdpActivity {
    pub fn new(idle: Duration) -> Self {
        Self {
            last: Mutex::new(tokio::time::Instant::now()),
            idle,
        }
    }

    /// Records traffic in either direction.
    pub fn touch(&self) {
        *self
            .last
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = tokio::time::Instant::now();
    }

    /// Resolves only when the shared deadline passed without a touch.
    pub async fn expired(&self) {
        loop {
            let deadline = *self
                .last
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                + self.idle;
            tokio::time::sleep_until(deadline).await;
            let last = *self
                .last
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if last + self.idle > tokio::time::Instant::now() {
                continue;
            }
            return;
        }
    }
}

/// Restarts the idle deadline and records the activity for LRU eviction.
fn touch_udp_session(context: &UdpSessionContext, deadline: &mut tokio::time::Instant) {
    *deadline = tokio::time::Instant::now() + context.idle;
    context
        .last_used
        .store(next_udp_activity(), Ordering::Relaxed);
}

/// Records traffic in either direction of a split session: moves the shared
/// idle deadline and the NAT entry's LRU tick, like [`touch_udp_session`].
fn touch_udp_activity(context: &UdpSessionContext, activity: &UdpActivity) {
    activity.touch();
    context
        .last_used
        .store(next_udp_activity(), Ordering::Relaxed);
}

/// Serves DNS over TCP (RFC 7766) on one tunnel connection.
///
/// Each message is a 2-byte big-endian length followed by the DNS message
/// (RFC 1035 §4.2.2); one connection may carry several queries. Every message
/// is answered by `dns` with the full (untruncated) reply, and a connection
/// that stays silent for [`DNS_TCP_IDLE`] is closed.
///
/// The first query decides the fate of the connection: when the resolver
/// cannot answer it (a frame that is not DNS, or SERVFAIL because no upstream
/// replied) the bytes read so far are pushed back into the stream and the
/// connection is relayed to its real destination instead - the direct
/// fallback that keeps an application's TCP retry working when local
/// resolution is down or the queried server is a private one this resolver
/// does not know.
///
/// Returns `true` when the connection was consumed, `false` when the caller
/// must relay it.
///
/// Public like [`relay_tcp`] so per-route code, tests and benches can drive the
/// DNS-over-TCP handler on an accepted stream without a full session.
pub async fn serve_dns_tcp(
    stream: &mut TcpStream,
    dns: &DnsResolver,
    stats: &SessionStats,
) -> bool {
    let mut frame = Vec::new();
    let mut answered = false;
    loop {
        match read_dns_message(stream, &mut frame, DNS_TCP_IDLE).await {
            Ok(Some(query)) => {
                SessionStats::inc(&stats.dns_queries);
                let Ok(reply) = dns.resolve_tcp(&query).await else {
                    SessionStats::inc(&stats.dns_failed);
                    return give_up(stream, frame, answered, stats);
                };
                // SERVFAIL is a reply, but it is not an answer.
                let servfail = reply
                    .get(3)
                    .is_some_and(|flags| flags & 0x0f == RCODE_SERVFAIL);
                if servfail && !answered {
                    SessionStats::inc(&stats.dns_failed);
                    return give_up(stream, frame, answered, stats);
                }
                if write_dns_message(stream, &reply).await.is_err() {
                    SessionStats::inc(&stats.dns_failed);
                    return true;
                }
                if servfail {
                    SessionStats::inc(&stats.dns_failed);
                } else {
                    SessionStats::inc(&stats.dns_answered);
                }
                answered = true;
                // Keep a pipelined second message that arrived in the same
                // read: only the answered frame is dropped.
                frame.drain(..2 + query.len());
            }
            // Clean end of stream, or an idle timeout with nothing read: no
            // bytes to hand anywhere.
            Ok(None) if frame.is_empty() => return true,
            // A partial frame: the peer may not be speaking DNS at all, so
            // replay what was read and let the relay take over.
            Ok(None) => return give_up(stream, frame, answered, stats),
            // Not a DNS frame: hand the bytes to the relay unchanged.
            Err(_) => return give_up(stream, frame, answered, stats),
        }
    }
}

/// Ends local DNS serving: after an answer the connection is just closed,
/// before one the consumed bytes are replayed to the relay.
fn give_up(stream: &mut TcpStream, frame: Vec<u8>, answered: bool, stats: &SessionStats) -> bool {
    if answered {
        return true;
    }
    SessionStats::inc(&stats.dns_tcp_fallback);
    stream.unread(Bytes::from(frame));
    false
}

/// Reads one length-prefixed DNS message, appending every consumed byte to
/// `frame` (the replay buffer of a fallback).
///
/// Returns `Ok(None)` on a clean EOF or when `idle` expires before the message
/// is complete; `Err` when the stream fails or the prefix announces an empty
/// message.
async fn read_dns_message<S>(
    stream: &mut S,
    frame: &mut Vec<u8>,
    idle: Duration,
) -> io::Result<Option<Vec<u8>>>
where
    S: AsyncRead + Unpin + ?Sized,
{
    let deadline = tokio::time::Instant::now() + idle;
    while frame.len() < 2 {
        if !read_dns_chunk(stream, frame, deadline).await? {
            return Ok(None);
        }
    }
    let length = usize::from(u16::from_be_bytes([frame[0], frame[1]]));
    if length == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "zero-length DNS message",
        ));
    }
    while frame.len() < 2 + length {
        if !read_dns_chunk(stream, frame, deadline).await? {
            return Ok(None);
        }
    }
    Ok(Some(frame[2..2 + length].to_vec()))
}

/// Reads once more into `frame` before `deadline`; `false` on EOF or expiry.
async fn read_dns_chunk<S>(
    stream: &mut S,
    frame: &mut Vec<u8>,
    deadline: tokio::time::Instant,
) -> io::Result<bool>
where
    S: AsyncRead + Unpin + ?Sized,
{
    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
    if remaining.is_zero() {
        return Ok(false);
    }
    let mut chunk = [0u8; 4096];
    match tokio::time::timeout(remaining, stream.read(&mut chunk)).await {
        Err(_) => Ok(false),
        Ok(Err(error)) => Err(error),
        Ok(Ok(0)) => Ok(false),
        Ok(Ok(read)) => {
            frame.extend_from_slice(&chunk[..read]);
            Ok(true)
        }
    }
}

/// Writes one length-prefixed DNS message.
async fn write_dns_message(stream: &mut TcpStream, reply: &[u8]) -> io::Result<()> {
    let Ok(length) = u16::try_from(reply.len()) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "DNS reply does not fit the 2-byte TCP frame",
        ));
    };
    stream.write_all(&length.to_be_bytes()).await?;
    stream.write_all(reply).await?;
    stream.flush().await
}

/// Resolves one DNS datagram and sends the reply back into the tunnel.
async fn answer_dns(
    meta: UdpMeta,
    payload: &[u8],
    dns: &DnsResolver,
    sender: &UdpSender,
    stats: &SessionStats,
) {
    match dns.handle_packet(meta, payload).await {
        Some((reply_meta, reply)) => {
            // SERVFAIL is a reply, but it is not an answer.
            let servfail = reply
                .get(3)
                .is_some_and(|flags| flags & 0x0f == RCODE_SERVFAIL);
            match sender.send(reply_meta, reply).await {
                Ok(()) if servfail => SessionStats::inc(&stats.dns_failed),
                Ok(()) => SessionStats::inc(&stats.dns_answered),
                Err(_) => SessionStats::inc(&stats.dns_failed),
            }
        }
        None => SessionStats::inc(&stats.dns_failed),
    }
}

/// Sleeps until `deadline`; never resolves when no flow is held.
async fn wait_deadline(deadline: Option<tokio::time::Instant>) {
    match deadline {
        Some(deadline) => tokio::time::sleep_until(deadline).await,
        None => std::future::pending().await,
    }
}

/// Resolves when the stack requests shutdown (or the signal is gone).
async fn shutdown_requested(shutdown: &mut watch::Receiver<bool>) {
    loop {
        if *shutdown.borrow_and_update() {
            return;
        }
        if shutdown.changed().await.is_err() {
            return;
        }
    }
}

fn target_from(dst: SocketAddr) -> Target {
    let address = match dst.ip() {
        IpAddr::V4(ip) => VlessAddress::Ipv4(ip),
        IpAddr::V6(ip) => VlessAddress::Ipv6(ip),
    };
    Target {
        address,
        port: dst.port(),
    }
}

/// Target of one flow: the domain when the destination was a fake IP, the
/// address itself otherwise.
fn target_for(dst: SocketAddr, domain: Option<&str>) -> Target {
    match domain {
        Some(domain) => Target {
            address: VlessAddress::Domain(domain.into()),
            port: dst.port(),
        },
        None => target_from(dst),
    }
}

/// What a destination address from the fake-IP pool resolved to.
#[derive(Debug, Clone, PartialEq, Eq)]
enum FakeDestination {
    /// The synthetic address still maps to this domain.
    Domain(Arc<str>),
    /// The address is synthetic but its mapping expired or was evicted.
    Unresolved,
}

/// Reverse-resolves a fake-IP destination, if `dst` belongs to the pool.
fn fake_destination(dns: Option<&DnsResolver>, dst: SocketAddr) -> Option<FakeDestination> {
    let dns = dns?;
    if !dns.is_fake_ip(dst.ip()) {
        return None;
    }
    Some(match dns.domain_for_fake_ip(dst.ip()) {
        Some(domain) => FakeDestination::Domain(domain),
        None => FakeDestination::Unresolved,
    })
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::net::Ipv6Addr;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    use svwin_transport::dns::DnsConfig;
    use svwin_transport::stack::{NetStack, StackConfig};
    use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadBuf, duplex};
    use tokio::time::timeout;

    use super::*;
    use crate::outbound::{BoxedStream, OpenUdpFuture};
    use crate::router::OutboundSet;
    use crate::routing::RoutingTable;

    /// Stream whose read side is already at EOF; writes still go through.
    struct ReadEof<S>(S);

    impl<S: AsyncRead + Unpin> AsyncRead for ReadEof<S> {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            _buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    impl<S: AsyncWrite + Unpin> AsyncWrite for ReadEof<S> {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<io::Result<usize>> {
            Pin::new(&mut self.get_mut().0).poll_write(cx, buf)
        }

        fn poll_flush(
            self: Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().0).poll_flush(cx)
        }

        fn poll_shutdown(
            self: Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().0).poll_shutdown(cx)
        }
    }

    fn aaaa_query(name: &str, id: u16) -> Vec<u8> {
        let mut message = Vec::new();
        message.extend_from_slice(&id.to_be_bytes());
        message.extend_from_slice(&0x0100u16.to_be_bytes());
        message.extend_from_slice(&1u16.to_be_bytes());
        message.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
        for label in name.split('.') {
            message.push(u8::try_from(label.len()).expect("label fits"));
            message.extend_from_slice(label.as_bytes());
        }
        message.push(0);
        message.extend_from_slice(&28u16.to_be_bytes());
        message.extend_from_slice(&1u16.to_be_bytes());
        message
    }

    fn fake_dns() -> DnsResolver {
        DnsResolver::new(
            DnsConfig {
                fake_ip: true,
                ..DnsConfig::default()
            },
            Arc::new(crate::outbound::NoopProtector),
        )
    }

    #[tokio::test]
    async fn fake_destination_maps_an_ipv6_fake_address() {
        let dns = fake_dns();
        let reply = dns
            .resolve(&aaaa_query("example.com", 1))
            .await
            .expect("AAAA reply");
        let raw: [u8; 16] = reply[reply.len() - 16..].try_into().expect("16-byte AAAA");
        let address = IpAddr::V6(Ipv6Addr::from(raw));
        let dst = SocketAddr::new(address, 443);

        assert_eq!(
            fake_destination(Some(&dns), dst),
            Some(FakeDestination::Domain("example.com".into()))
        );
        let target = target_for(dst, Some("example.com"));
        assert_eq!(target.address, VlessAddress::Domain("example.com".into()));
        assert_eq!(target.port, 443);
    }

    #[tokio::test(start_paused = true)]
    async fn idle_stream_is_closed_by_the_policy() {
        let (mut tunnel, _tunnel_peer) = duplex(64);
        let (mut remote, _remote_peer) = duplex(64);
        let policy = StreamPolicy {
            connection_idle: Duration::from_secs(10),
            ..StreamPolicy::default()
        };
        let started = tokio::time::Instant::now();
        let stats = copy_with_policy(&mut tunnel, &mut remote, policy, None)
            .await
            .expect("idle close is not an I/O error");
        assert_eq!(stats, (0, 0));
        assert_eq!(started.elapsed(), Duration::from_secs(10));
    }

    #[tokio::test(start_paused = true)]
    async fn half_closed_uplink_waits_downlink_only() {
        let (tunnel, _tunnel_peer) = duplex(64);
        let (mut remote, _remote_peer) = duplex(64);
        let mut tunnel = ReadEof(tunnel);
        let policy = StreamPolicy {
            connection_idle: Duration::from_secs(300),
            downlink_only: Duration::from_secs(2),
            uplink_only: Duration::from_secs(3),
        };
        let started = tokio::time::Instant::now();
        let stats = copy_with_policy(&mut tunnel, &mut remote, policy, None)
            .await
            .expect("clean close");
        assert_eq!(stats, (0, 0));
        // The uplink ended at t=0: the remaining downlink gets 2 s, not the
        // 300 s idle timeout.
        assert_eq!(started.elapsed(), Duration::from_secs(2));
    }

    #[tokio::test(start_paused = true)]
    async fn traffic_extends_the_idle_deadline() {
        let (mut tunnel, mut tunnel_peer) = duplex(64);
        let (mut remote, mut remote_peer) = duplex(64);
        let policy = StreamPolicy {
            connection_idle: Duration::from_secs(10),
            ..StreamPolicy::default()
        };
        let sender = tokio::spawn(async move {
            for _ in 0..3 {
                tokio::time::sleep(Duration::from_secs(5)).await;
                tunnel_peer.write_all(b"x").await.expect("write");
            }
            tunnel_peer.shutdown().await.expect("half close");
        });
        let receiver = tokio::spawn(async move {
            let mut got = Vec::new();
            let mut buffer = [0u8; 8];
            loop {
                match remote_peer.read(&mut buffer).await {
                    Ok(0) | Err(_) => return got,
                    Ok(read) => got.extend_from_slice(&buffer[..read]),
                }
            }
        });
        let started = tokio::time::Instant::now();
        let stats = copy_with_policy(&mut tunnel, &mut remote, policy, None)
            .await
            .expect("clean close");
        sender.await.expect("sender");
        assert_eq!(receiver.await.expect("receiver"), b"xxx");
        assert_eq!(stats.0, 3);
        // Three datagrams 5 s apart keep the 10 s idle deadline alive; after
        // the uplink closes the downlink ends too, so the relay finishes at
        // 15 s, before the 1 s grace would expire at 16 s.
        let elapsed = started.elapsed();
        assert!(
            elapsed >= Duration::from_secs(15) && elapsed <= Duration::from_secs(16),
            "unexpected elapsed: {elapsed:?}"
        );
    }

    #[tokio::test]
    async fn blocked_uplink_write_does_not_stall_the_downlink() {
        // Small duplex buffers: a 2 KiB uplink write fills the remote side,
        // whose peer never reads, so the relay parks that write half-way.
        let (mut tunnel, mut tunnel_peer) = duplex(1024);
        let (mut remote, mut remote_peer) = duplex(1024);
        let relay = tokio::spawn(async move {
            copy_with_policy(&mut tunnel, &mut remote, StreamPolicy::default(), None).await
        });
        tunnel_peer
            .write_all(&[0xAA; 2048])
            .await
            .expect("uplink write");

        // The downlink must still be carried while the uplink write is parked.
        remote_peer
            .write_all(b"down")
            .await
            .expect("downlink write");
        let mut got = [0u8; 4];
        timeout(Duration::from_secs(1), tunnel_peer.read_exact(&mut got))
            .await
            .expect("downlink stalled behind the uplink write")
            .expect("downlink read");
        assert_eq!(&got, b"down");
        relay.abort();
    }

    /// Sink that holds written bytes until it is flushed, then reports them.
    struct FlushSink {
        delivered: mpsc::UnboundedSender<Vec<u8>>,
        buffered: Vec<u8>,
    }

    impl AsyncRead for FlushSink {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    impl AsyncWrite for FlushSink {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.buffered.extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            let this = self.as_mut().get_mut();
            if !this.buffered.is_empty() {
                let buffered = std::mem::take(&mut this.buffered);
                let _ = this.delivered.send(buffered);
            }
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.poll_flush(cx)
        }
    }

    #[tokio::test]
    async fn buffered_writes_are_flushed_before_the_relay_idles() {
        // The sink accepts writes into its own buffer; only a flush moves
        // them out. The uplink source stays open and silent afterwards, so
        // without a flush step the bytes would sit there until the deadline.
        let (mut tunnel, mut tunnel_peer) = duplex(1024);
        let (delivered, mut delivered_rx) = mpsc::unbounded_channel();
        let mut remote = FlushSink {
            delivered,
            buffered: Vec::new(),
        };
        let relay = tokio::spawn(async move {
            copy_with_policy(&mut tunnel, &mut remote, StreamPolicy::default(), None).await
        });
        tunnel_peer
            .write_all(b"payload")
            .await
            .expect("uplink write");
        let got = timeout(Duration::from_secs(1), delivered_rx.recv())
            .await
            .expect("buffered bytes were not flushed")
            .expect("delivered");
        assert_eq!(got, b"payload");
        relay.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn blocked_write_is_bounded_by_the_policy() {
        // The remote peer never reads: the relay's write stays pending, and
        // only the policy deadline can end the connection.
        let (mut tunnel, mut tunnel_peer) = duplex(1024);
        let (mut remote, _remote_peer) = duplex(1024);
        let policy = StreamPolicy {
            connection_idle: Duration::from_millis(100),
            ..StreamPolicy::default()
        };
        let writer = tokio::spawn(async move {
            let _ = tunnel_peer.write_all(&vec![0u8; 64 * 1024]).await;
        });
        let started = tokio::time::Instant::now();
        let stats = timeout(
            Duration::from_secs(5),
            copy_with_policy(&mut tunnel, &mut remote, policy, None),
        )
        .await
        .expect("the policy deadline must end a blocked write")
        .expect("a deadline close is not an I/O error");
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "closed after {:?}, not the policy deadline",
            started.elapsed()
        );
        assert!(stats.0 > 0, "the accepted bytes are counted");
        writer.abort();
    }

    #[test]
    fn real_ipv6_destination_is_not_fake() {
        let dns = fake_dns();
        let address: IpAddr = "2001:db8::1".parse().expect("v6");
        let dst = SocketAddr::new(address, 80);
        assert_eq!(fake_destination(Some(&dns), dst), None);
        assert_eq!(
            target_for(dst, None).address,
            VlessAddress::Ipv6("2001:db8::1".parse().expect("v6"))
        );
    }

    // --- copy_relay: the primitive the relay pumps bytes with -------------

    #[tokio::test]
    async fn copy_relay_preserves_large_payloads_in_both_directions() {
        let (mut a, peer_a) = duplex(64 * 1024);
        let (mut b, peer_b) = duplex(64 * 1024);
        let relay = tokio::spawn(async move { copy_relay(&mut a, &mut b).await });

        // Bigger than one relay buffer: the copy must refill and flush several
        // times, and both directions are pushed at once.
        let up: Vec<u8> = (0..1_000_000).map(|index| (index % 251) as u8).collect();
        let down: Vec<u8> = (0..1_000_000).map(|index| (index % 253) as u8).collect();
        let (mut a_r, mut a_w) = tokio::io::split(peer_a);
        let (mut b_r, mut b_w) = tokio::io::split(peer_b);
        let up_echo = up.clone();
        let down_echo = down.clone();
        let a_task = tokio::spawn(async move {
            // Read and write at the same time, or both peers block on full
            // buffers while neither drains.
            let write = async {
                a_w.write_all(&up_echo).await.expect("a write");
                a_w.shutdown().await.expect("a shutdown");
            };
            let read = async {
                let mut received = Vec::new();
                a_r.read_to_end(&mut received).await.expect("a read");
                received
            };
            let ((), received) = tokio::join!(write, read);
            received
        });
        let b_task = tokio::spawn(async move {
            let write = async {
                b_w.write_all(&down_echo).await.expect("b write");
                b_w.shutdown().await.expect("b shutdown");
            };
            let read = async {
                let mut received = Vec::new();
                b_r.read_to_end(&mut received).await.expect("b read");
                received
            };
            let ((), received) = tokio::join!(write, read);
            received
        });

        let copied = timeout(Duration::from_secs(30), relay)
            .await
            .expect("relay timed out")
            .expect("relay task panicked")
            .expect("relay failed");
        assert_eq!(copied, (up.len() as u64, down.len() as u64));
        assert_eq!(a_task.await.expect("a task"), down, "b -> a payload");
        assert_eq!(b_task.await.expect("b task"), up, "a -> b payload");
    }

    /// The io_uring relay fast path takes over exactly the plain outbound
    /// socket; a wrapped stream keeps the userspace copy path.
    #[cfg(all(target_os = "linux", feature = "io-uring"))]
    #[tokio::test]
    async fn plain_tcp_stream_mut_downcasts_only_plain_sockets() {
        use std::sync::Arc;

        use svwin_proto::vless::VlessAddress;

        use crate::outbound::direct::DirectOutbound;
        use crate::outbound::{BoxedStream, NoopProtector, Outbound, Target};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let direct = DirectOutbound::new(Arc::new(NoopProtector));
        let target = Target {
            address: VlessAddress::Ipv4(addr.ip().to_string().parse().expect("ipv4")),
            port: addr.port(),
        };
        let mut boxed = direct.connect(target).await.expect("direct connect");
        assert!(plain_tcp_stream_mut(&mut *boxed).is_some());

        let (duplex_side, _peer) = duplex(64);
        let mut boxed: BoxedStream = Box::new(duplex_side);
        assert!(plain_tcp_stream_mut(&mut *boxed).is_none());
    }

    #[tokio::test]
    async fn copy_relay_propagates_half_close() {
        let (mut a, mut peer_a) = duplex(1024);
        let (mut b, mut peer_b) = duplex(1024);
        let relay = tokio::spawn(async move { copy_relay(&mut a, &mut b).await });

        peer_a.write_all(b"request").await.expect("request");
        peer_a.shutdown().await.expect("half-close");
        let mut request = Vec::new();
        peer_b
            .read_to_end(&mut request)
            .await
            .expect("request read");
        assert_eq!(request, b"request", "FIN reaches the other side");

        // The reply still flows after the peer saw EOF.
        peer_b.write_all(b"after-eof").await.expect("reply");
        peer_b.shutdown().await.expect("reply close");
        let mut reply = Vec::new();
        peer_a.read_to_end(&mut reply).await.expect("reply read");
        assert_eq!(reply, b"after-eof");

        let copied = timeout(Duration::from_secs(5), relay)
            .await
            .expect("relay timed out")
            .expect("relay task panicked")
            .expect("relay failed");
        assert_eq!(copied, (7, 9));
    }

    /// One full relay over a duplex pair: `payload` goes a -> b, then both
    /// peers half-close so the relay finishes.
    async fn relay_once(pool: &Arc<BufferPool>, payload: &[u8]) {
        let (mut a, mut peer_a) = duplex(2 * RELAY_BUFFER_SIZE);
        let (mut b, mut peer_b) = duplex(2 * RELAY_BUFFER_SIZE);
        let relay = tokio::spawn({
            let pool = Arc::clone(pool);
            async move { copy_relay_with_pool(&mut a, &mut b, &pool).await }
        });
        peer_a.write_all(payload).await.expect("payload write");
        peer_a.shutdown().await.expect("uplink close");
        let mut received = Vec::new();
        peer_b
            .read_to_end(&mut received)
            .await
            .expect("payload read");
        assert_eq!(received, payload);
        peer_b.shutdown().await.expect("downlink close");
        timeout(Duration::from_secs(5), relay)
            .await
            .expect("relay timed out")
            .expect("relay task panicked")
            .expect("relay failed");
    }

    #[tokio::test]
    async fn relay_takes_buffers_only_after_the_first_byte() {
        let pool = Arc::new(BufferPool::new(4));
        let (mut a, mut peer_a) = duplex(2 * RELAY_BUFFER_SIZE);
        let (mut b, mut peer_b) = duplex(2 * RELAY_BUFFER_SIZE);
        let relay = tokio::spawn({
            let pool = Arc::clone(&pool);
            async move { copy_relay_with_pool(&mut a, &mut b, &pool).await }
        });
        // Let the relay park in its first read: nothing moved yet, so no
        // 64 KiB buffer may be checked out.
        tokio::time::sleep(Duration::from_millis(50)).await;
        let idle = pool.stats();
        assert_eq!(idle.allocated + idle.reused, 0, "idle relay took a buffer");
        let payload = vec![0x7Bu8; 4 * 1024];
        peer_a.write_all(&payload).await.expect("payload write");
        peer_a.shutdown().await.expect("uplink close");
        let mut received = Vec::new();
        peer_b
            .read_to_end(&mut received)
            .await
            .expect("payload read");
        assert_eq!(received, payload);
        peer_b.shutdown().await.expect("downlink close");
        timeout(Duration::from_secs(5), relay)
            .await
            .expect("relay timed out")
            .expect("relay task panicked")
            .expect("relay failed");
        let stats = pool.stats();
        assert_eq!(stats.allocated, 1, "only the direction that moved bytes");
        assert_eq!(stats.idle, 1, "returned to the pool");
    }

    #[tokio::test]
    async fn sub_head_burst_never_takes_a_pooled_buffer() {
        // A request smaller than the staging head is carried entirely inline:
        // the 64 KiB extent is never checked out for it.
        let pool = Arc::new(BufferPool::new(4));
        relay_once(&pool, b"ping").await;
        let stats = pool.stats();
        assert_eq!(stats.allocated + stats.reused, 0, "took a buffer for 4 B");
        assert_eq!(stats.idle, 0);
    }

    #[tokio::test]
    async fn an_idle_direction_returns_its_buffer_to_the_pool() {
        let pool = Arc::new(BufferPool::new(4));
        let (mut a, mut peer_a) = duplex(2 * RELAY_BUFFER_SIZE);
        let (mut b, mut peer_b) = duplex(2 * RELAY_BUFFER_SIZE);
        let relay = tokio::spawn({
            let pool = Arc::clone(&pool);
            async move { copy_relay_with_pool(&mut a, &mut b, &pool).await }
        });
        let payload = vec![0x7Bu8; 4 * 1024];
        peer_a.write_all(&payload).await.expect("payload write");
        let mut received = vec![0u8; payload.len()];
        peer_b
            .read_exact(&mut received)
            .await
            .expect("payload read");
        assert_eq!(received, payload);

        // Both directions are now parked on a read: the burst is delivered,
        // so the pooled buffer must be back in the pool instead of being
        // pinned to the connection until it closes.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let stats = pool.stats();
            if stats.idle == 1 {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "idle direction kept its buffer: {stats:?}"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(
            pool.checked_out.load(Ordering::Relaxed),
            0,
            "no buffer may stay checked out while the relay is parked"
        );
        relay.abort();
    }

    /// Sink that records every write length and forwards the bytes to its
    /// duplex peer; its read side never completes.
    struct RecordingSink {
        inner: tokio::io::DuplexStream,
        writes: Arc<std::sync::Mutex<Vec<usize>>>,
    }

    impl AsyncRead for RecordingSink {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    impl AsyncWrite for RecordingSink {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let written = match Pin::new(&mut self.inner).poll_write(cx, buf) {
                Poll::Ready(Ok(written)) => written,
                other => return other,
            };
            self.writes.lock().expect("writes").push(buf.len());
            Poll::Ready(Ok(written))
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    #[tokio::test]
    async fn a_full_head_burst_is_written_once() {
        let pool = Arc::new(BufferPool::new(4));
        let (mut source, mut source_peer) = duplex(2 * RELAY_BUFFER_SIZE);
        let (sink_inner, mut sink_peer) = duplex(2 * RELAY_BUFFER_SIZE);
        let writes = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut sink = RecordingSink {
            inner: sink_inner,
            writes: Arc::clone(&writes),
        };
        let relay = tokio::spawn({
            let pool = Arc::clone(&pool);
            async move { copy_relay_with_pool(&mut source, &mut sink, &pool).await }
        });
        // Bigger than the head but smaller than the pooled buffer: the head
        // fills, the rest is read behind it and the whole burst is one write
        // (the old split wrote [256, rest]).
        let payload = vec![0x7Bu8; 1000];
        source_peer
            .write_all(&payload)
            .await
            .expect("payload write");
        let mut received = vec![0u8; payload.len()];
        sink_peer
            .read_exact(&mut received)
            .await
            .expect("sink read");
        assert_eq!(received, payload);
        let writes = writes.lock().expect("writes").clone();
        assert_eq!(
            writes,
            vec![payload.len()],
            "the burst must go out in one write: {writes:?}"
        );
        relay.abort();
    }

    #[tokio::test]
    async fn buffer_pool_reuses_buffers_between_relays() {
        let pool = Arc::new(BufferPool::new(4));
        // A burst bigger than the head: the direction promotes to the pooled
        // buffer (a sub-head payload would never leave the inline staging).
        let payload = vec![0x7Bu8; 1024];
        for _ in 0..3 {
            relay_once(&pool, &payload).await;
        }
        let stats = pool.stats();
        assert_eq!(
            stats.allocated, 1,
            "one buffer for the one moving direction"
        );
        assert_eq!(stats.reused, 2, "the buffer is reused by the next relays");
        assert_eq!(stats.idle, 1, "returned buffer waits in the pool");
    }

    #[tokio::test]
    async fn buffer_pool_without_capacity_allocates_every_relay() {
        let pool = Arc::new(BufferPool::new(0));
        let payload = vec![0x7Bu8; 1024];
        for _ in 0..2 {
            relay_once(&pool, &payload).await;
        }
        let stats = pool.stats();
        assert_eq!(stats.allocated, 2, "one buffer per moving relay direction");
        assert_eq!(stats.reused, 0, "nothing is retained");
        assert_eq!(stats.idle, 0);
    }

    #[test]
    fn a_full_pool_does_not_zero_the_buffers_it_drops() {
        let pool = Arc::new(BufferPool::new(1));
        let first = pool.take();
        let second = pool.take();
        drop(first); // fits: wiped and kept
        assert_eq!(pool.stats().idle, 1);
        drop(second); // rejected: a 64 KiB memset for nothing
        assert_eq!(pool.stats().idle, 1);
        assert_eq!(
            pool.zeroed_bytes.load(Ordering::Relaxed),
            RELAY_BUFFER_SIZE as u64,
            "a buffer the pool does not keep was wiped anyway"
        );
    }

    #[cfg(target_os = "linux")]
    fn vm_rss_kib() -> u64 {
        let status = std::fs::read_to_string("/proc/self/status").expect("status");
        status
            .lines()
            .find_map(|line| line.strip_prefix("VmRSS:"))
            .and_then(|value| value.split_whitespace().next())
            .and_then(|value| value.parse().ok())
            .expect("VmRSS")
    }

    /// N concurrent relays that never move a byte: how much RSS an idle
    /// connection costs. Not part of the normal run; the numbers go into the
    /// task report.
    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore = "measurement: run with --ignored --nocapture"]
    async fn idle_relays_memory() {
        let n: usize = std::env::var("SVWIN_IDLE_N")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(1000);
        let pool = Arc::new(BufferPool::new(64));
        let before = vm_rss_kib();
        let mut peers = Vec::with_capacity(2 * n);
        let mut tasks = Vec::with_capacity(n);
        for _ in 0..n {
            let (mut a, peer_a) = duplex(1024);
            let (mut b, peer_b) = duplex(1024);
            peers.push(peer_a);
            peers.push(peer_b);
            tasks.push(tokio::spawn({
                let pool = Arc::clone(&pool);
                async move { copy_relay_with_pool(&mut a, &mut b, &pool).await }
            }));
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        let during = vm_rss_kib();
        let stats = pool.stats();
        println!(
            "idle relays n={n}: RSS {before} -> {during} KiB (delta {} KiB, {} B/conn), \
             pool allocated={} idle={}",
            during.saturating_sub(before),
            during.saturating_sub(before) * 1024 / n as u64,
            stats.allocated,
            stats.idle,
        );
        for task in tasks {
            task.abort();
        }
        drop(peers);
        tokio::time::sleep(Duration::from_millis(300)).await;
        let after = vm_rss_kib();
        println!("idle relays after abort: RSS {after} KiB");
    }

    /// N concurrent relays, one 8 KiB burst in each direction per flow, then
    /// every peer stays silent but open: how many 64 KiB buffers stay checked
    /// out while the flows are "active" but waiting on the peer, and what the
    /// stand costs in RSS. Run with `--ignored --nocapture`; the numbers go
    /// into the task report.
    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore = "measurement: run with --ignored --nocapture"]
    async fn parked_after_burst_relays_memory() {
        let n: usize = std::env::var("SVWIN_ACTIVE_N")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(512);
        // A pool large enough for every direction, so nothing is dropped and
        // `allocated + reused - idle` is the exact checked-out count.
        let pool = Arc::new(BufferPool::new(4096));
        let before = vm_rss_kib();
        let mut tasks = Vec::with_capacity(n);
        let mut peers = Vec::with_capacity(n);
        for _ in 0..n {
            let (mut a, peer_a) = duplex(RELAY_BUFFER_SIZE);
            let (mut b, peer_b) = duplex(RELAY_BUFFER_SIZE);
            peers.push((peer_a, peer_b));
            tasks.push(tokio::spawn({
                let pool = Arc::clone(&pool);
                async move { copy_relay_with_pool(&mut a, &mut b, &pool).await }
            }));
        }
        let payload = [0x5Au8; 8192];
        let mut got = [0u8; 8192];
        let mut held = Vec::with_capacity(n);
        for (mut peer_a, mut peer_b) in peers {
            peer_a.write_all(&payload).await.expect("uplink burst");
            peer_b.read_exact(&mut got).await.expect("uplink echo");
            peer_b.write_all(&payload).await.expect("downlink burst");
            peer_a.read_exact(&mut got).await.expect("downlink echo");
            // Both peers stay open: the relays are parked, not closed.
            held.push((peer_a, peer_b));
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        let during = vm_rss_kib();
        let stats = pool.stats();
        let checked_out = pool.checked_out.load(Ordering::Relaxed) as usize;
        println!(
            "parked after one burst n={n}: checked_out={checked_out} buffers \
             ({} KiB of relay buffers), pool idle={}, RSS {before} -> \
             {during} KiB (delta {} KiB)",
            checked_out * RELAY_BUFFER_SIZE / 1024,
            stats.idle,
            during.saturating_sub(before),
        );
        for task in tasks {
            task.abort();
        }
        drop(held);
        tokio::time::sleep(Duration::from_millis(300)).await;
        println!("parked after burst, after abort: RSS {} KiB", vm_rss_kib());
    }

    /// One-way bulk throughput of the relay copy loop (1 GiB per run, three
    /// runs). The lazy first read must not cost measurable throughput.
    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "measurement: run with --ignored --nocapture"]
    async fn relay_throughput_measurement() {
        let mib: usize = std::env::var("SVWIN_MIB")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(1024);
        for _ in 0..3 {
            let (mut a, mut peer_a) = duplex(2 * RELAY_BUFFER_SIZE);
            let (mut b, peer_b) = duplex(2 * RELAY_BUFFER_SIZE);
            let relay = tokio::spawn(async move { copy_relay(&mut a, &mut b).await });
            let payload = vec![0xA5u8; RELAY_BUFFER_SIZE];
            let started = std::time::Instant::now();
            let writer = tokio::spawn(async move {
                let total = mib * 1024 * 1024;
                let mut sent = 0;
                while sent < total {
                    let chunk = payload.len().min(total - sent);
                    peer_a.write_all(&payload[..chunk]).await.expect("write");
                    sent += chunk;
                }
                peer_a.shutdown().await.expect("shutdown");
            });
            let reader = tokio::spawn(async move {
                let mut peer_b = peer_b;
                let mut sink = vec![0u8; RELAY_BUFFER_SIZE];
                let mut received = 0usize;
                loop {
                    let n = peer_b.read(&mut sink).await.expect("read");
                    if n == 0 {
                        break;
                    }
                    received += n;
                }
                received
            });
            writer.await.expect("writer");
            // The reader owns its half and drops it at the end of the task,
            // which ends the opposite relay direction.
            let received = reader.await.expect("reader");
            relay.await.expect("relay task").expect("relay");
            let secs = started.elapsed().as_secs_f64();
            println!(
                "relay one-way {} MiB in {:.3} s = {:.0} MiB/s",
                received / 1048576,
                secs,
                received as f64 / 1048576.0 / secs
            );
        }
    }

    /// 256 connections x 64 KiB, sequential churn: allocator calls and RSS
    /// with and without the pool. Not part of the normal run; the numbers go
    /// into the task report.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "measurement: run with --ignored --nocapture"]
    async fn buffer_pool_measurement_256_connections() {
        // One variant per process: a second run in the same process would
        // measure on top of the first one's retained allocator memory.
        let max: usize = std::env::var("SVWIN_POOL_MAX")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(0);
        let payload = vec![0x5Au8; RELAY_BUFFER_SIZE];
        let pool = Arc::new(BufferPool::new(max));
        let before = vm_rss_kib();
        for _ in 0..256 {
            relay_once(&pool, &payload).await;
        }
        let after = vm_rss_kib();
        let stats = pool.stats();
        println!(
            "pool max={max}: allocated={} reused={} idle={} RSS {before} -> {after} KiB",
            stats.allocated, stats.reused, stats.idle
        );
        assert_eq!(stats.allocated + stats.reused, 512);
    }

    #[tokio::test]
    async fn copy_relay_keeps_the_other_direction_live_behind_a_slow_reader() {
        let (mut a, peer_a) = duplex(4 * 1024);
        let (mut b, peer_b) = duplex(4 * 1024);
        let relay = tokio::spawn(async move { copy_relay(&mut a, &mut b).await });

        let (mut a_r, mut a_w) = tokio::io::split(peer_a);
        let (mut b_r, mut b_w) = tokio::io::split(peer_b);

        let payload = vec![0x5Au8; 64 * 1024];
        let payload_len = payload.len();
        let writer = tokio::spawn(async move {
            b_w.write_all(&payload).await.expect("big write");
            b_w.shutdown().await.expect("big shutdown");
        });

        // The reader takes one chunk and stalls, so the b -> a direction of
        // the relay blocks on the full duplex buffer.
        let (resume_tx, resume_rx) = tokio::sync::oneshot::channel();
        let reader = tokio::spawn(async move {
            let mut first = vec![0u8; 1024];
            a_r.read_exact(&mut first).await.expect("first chunk");
            resume_rx.await.expect("resume signal");
            let mut rest = Vec::new();
            a_r.read_to_end(&mut rest).await.expect("drain");
            first.len() + rest.len()
        });

        // The reverse direction must still carry a message while b -> a is
        // blocked, otherwise the directions are serialized and can deadlock.
        a_w.write_all(b"ping").await.expect("ping write");
        a_w.shutdown().await.expect("ping close");
        let mut ping = [0u8; 4];
        timeout(Duration::from_secs(5), b_r.read_exact(&mut ping))
            .await
            .expect("a -> b stalled behind the slow reader")
            .expect("ping read");
        assert_eq!(&ping, b"ping");
        resume_tx.send(()).expect("resume");

        let total = timeout(Duration::from_secs(10), reader)
            .await
            .expect("reader timed out")
            .expect("reader task");
        assert_eq!(total, payload_len);
        let copied = timeout(Duration::from_secs(10), relay)
            .await
            .expect("relay timed out")
            .expect("relay task panicked")
            .expect("relay failed");
        assert_eq!(copied, (4, payload_len as u64));
        timeout(Duration::from_secs(10), writer)
            .await
            .expect("writer timed out")
            .expect("writer task");
    }

    /// Source that hands out `left` bytes as fast as it is polled, then EOF;
    /// its write side records how much of the peer direction's gush had been
    /// delivered when the reverse payload arrived.
    struct GushSource {
        left: usize,
        delivered: Arc<AtomicU64>,
        peer_at_reverse: Arc<AtomicU64>,
    }

    impl AsyncRead for GushSource {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            static FILL: [u8; RELAY_BUFFER_SIZE] = [0x5A; RELAY_BUFFER_SIZE];
            let this = self.get_mut();
            if this.left == 0 {
                return Poll::Ready(Ok(())); // EOF
            }
            let take = buf.remaining().min(this.left).min(FILL.len());
            buf.put_slice(&FILL[..take]);
            this.left -= take;
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for GushSource {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let this = self.get_mut();
            this.peer_at_reverse
                .store(this.delivered.load(Ordering::Relaxed), Ordering::Relaxed);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// Sink of the gushing direction: accepts and counts everything; its read
    /// side yields one reverse payload and then EOF.
    struct CountSink {
        delivered: Arc<AtomicU64>,
        reverse_sent: bool,
    }

    impl AsyncWrite for CountSink {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.delivered
                .fetch_add(buf.len() as u64, Ordering::Relaxed);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncRead for CountSink {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            if this.reverse_sent {
                return Poll::Ready(Ok(())); // EOF
            }
            this.reverse_sent = true;
            buf.put_slice(b"ping");
            Poll::Ready(Ok(()))
        }
    }

    /// A direction that never pends (source and sink always ready) must not
    /// starve the other one: the reverse payload is expected to arrive within
    /// one poll budget of the gushing direction's progress, not after all of
    /// it. Without the budget the reverse direction is polled only once the
    /// gusher is exhausted.
    #[tokio::test]
    async fn one_direction_cannot_starve_the_other() {
        let gush = 2 * RELAY_POLL_BUDGET as usize;
        let delivered = Arc::new(AtomicU64::new(0));
        let peer_at_reverse = Arc::new(AtomicU64::new(u64::MAX));
        let mut source = GushSource {
            left: gush,
            delivered: Arc::clone(&delivered),
            peer_at_reverse: Arc::clone(&peer_at_reverse),
        };
        let mut sink = CountSink {
            delivered: Arc::clone(&delivered),
            reverse_sent: false,
        };
        copy_relay(&mut source, &mut sink)
            .await
            .expect("relay over ready streams");
        assert_eq!(
            delivered.load(Ordering::Relaxed),
            gush as u64,
            "the whole gush must still be delivered"
        );
        let at = peer_at_reverse.load(Ordering::Relaxed);
        assert!(
            at <= RELAY_POLL_BUDGET + 2 * RELAY_BUFFER_SIZE as u64,
            "the reverse payload waited for {at} B of the gushing direction"
        );
    }

    /// Yields `data` once, then fails every read.
    struct FailingStream {
        data: Vec<u8>,
        served: bool,
    }

    impl AsyncRead for FailingStream {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            if this.served {
                return Poll::Ready(Err(io::Error::other("boom")));
            }
            this.served = true;
            let take = this.data.len().min(buf.remaining());
            buf.put_slice(&this.data[..take]);
            this.data.drain(..take);
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for FailingStream {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn copy_relay_returns_read_errors() {
        let mut failing = FailingStream {
            data: b"partial".to_vec(),
            served: false,
        };
        let (mut b, mut peer_b) = duplex(1024);
        let error = copy_relay(&mut failing, &mut b)
            .await
            .expect_err("a read error must fail the copy");
        assert_eq!(error.to_string(), "boom");
        // Bytes read before the error were already delivered.
        let mut received = [0u8; 7];
        peer_b
            .read_exact(&mut received)
            .await
            .expect("pre-error bytes");
        assert_eq!(&received, b"partial");
    }

    #[tokio::test]
    async fn copy_relay_delivers_a_staged_burst_before_a_read_error() {
        // The error arrives on the read behind a promoted head: the staged
        // 256 bytes must still reach the sink before the relay fails, exactly
        // like the old per-read loop (which wrote them before reading again).
        let data: Vec<u8> = (0..300).map(|index| (index % 251) as u8).collect();
        let mut failing = FailingStream {
            data: data.clone(),
            served: false,
        };
        let (mut b, mut peer_b) = duplex(1024);
        let error = copy_relay(&mut failing, &mut b)
            .await
            .expect_err("a read error must fail the copy");
        assert_eq!(error.to_string(), "boom");
        let mut received = vec![0u8; RELAY_HEAD_SIZE];
        peer_b
            .read_exact(&mut received)
            .await
            .expect("staged bytes");
        assert_eq!(received, data[..RELAY_HEAD_SIZE]);
    }

    // --- UDP NAT: idle timeout, eviction and error handling ----------------

    /// What the mock UDP outbound does when a session is opened.
    #[derive(Clone, Copy)]
    enum UdpBehavior {
        /// Accepts datagrams; `recv` never completes.
        Silent,
        /// Fails the first `recv`, as a broken socket would.
        FailingRecv,
    }

    struct SilentUdpSession;

    impl UdpSession for SilentUdpSession {
        fn send<'a>(
            &'a mut self,
            _payload: &'a [u8],
        ) -> Pin<Box<dyn std::future::Future<Output = Result<(), OutboundError>> + Send + 'a>>
        {
            Box::pin(async { Ok(()) })
        }

        fn recv(
            &mut self,
        ) -> Pin<Box<dyn std::future::Future<Output = Result<Bytes, OutboundError>> + Send + '_>>
        {
            Box::pin(std::future::pending())
        }
    }

    struct FailingUdpSession;

    impl UdpSession for FailingUdpSession {
        fn send<'a>(
            &'a mut self,
            _payload: &'a [u8],
        ) -> Pin<Box<dyn std::future::Future<Output = Result<(), OutboundError>> + Send + 'a>>
        {
            Box::pin(async { Ok(()) })
        }

        fn recv(
            &mut self,
        ) -> Pin<Box<dyn std::future::Future<Output = Result<Bytes, OutboundError>> + Send + '_>>
        {
            Box::pin(async { Err(OutboundError::Blocked) })
        }
    }

    struct MockUdpOutbound {
        behavior: UdpBehavior,
    }

    impl Outbound for MockUdpOutbound {
        fn connect<'a>(
            &'a self,
            _target: Target,
        ) -> Pin<
            Box<dyn std::future::Future<Output = Result<BoxedStream, OutboundError>> + Send + 'a>,
        > {
            Box::pin(async { Err(OutboundError::Blocked) })
        }

        fn open_udp<'a>(&'a self, _target: Target) -> OpenUdpFuture<'a> {
            let behavior = self.behavior;
            Box::pin(async move {
                match behavior {
                    UdpBehavior::Silent => Ok(Box::new(SilentUdpSession) as Box<dyn UdpSession>),
                    UdpBehavior::FailingRecv => {
                        Ok(Box::new(FailingUdpSession) as Box<dyn UdpSession>)
                    }
                }
            })
        }
    }

    fn udp_router(behavior: UdpBehavior) -> Arc<Router> {
        let mut outbounds = OutboundSet::default();
        outbounds
            .insert("mock", Arc::new(MockUdpOutbound { behavior }))
            .expect("insert mock outbound");
        Arc::new(Router::from_parts(
            outbounds,
            RoutingTable::new(Vec::new(), "mock", None),
        ))
    }

    /// Session that records every `send_batch` call's payloads, in order.
    struct RecordingUdpSession {
        batches: Arc<std::sync::Mutex<Vec<Vec<Bytes>>>>,
    }

    impl UdpSession for RecordingUdpSession {
        fn send<'a>(
            &'a mut self,
            payload: &'a [u8],
        ) -> Pin<Box<dyn std::future::Future<Output = Result<(), OutboundError>> + Send + 'a>>
        {
            self.batches
                .lock()
                .expect("batches")
                .push(vec![Bytes::copy_from_slice(payload)]);
            Box::pin(async { Ok(()) })
        }

        fn send_batch<'a>(
            &'a mut self,
            payloads: &'a [Bytes],
        ) -> Pin<Box<dyn std::future::Future<Output = Result<(), OutboundError>> + Send + 'a>>
        {
            self.batches
                .lock()
                .expect("batches")
                .push(payloads.to_vec());
            Box::pin(async { Ok(()) })
        }

        fn recv(
            &mut self,
        ) -> Pin<Box<dyn std::future::Future<Output = Result<Bytes, OutboundError>> + Send + '_>>
        {
            Box::pin(std::future::pending())
        }
    }

    /// T189: a queued burst reaches the transport as ONE `send_batch` call
    /// (not one `send` per datagram), payloads in arrival order — and a lone
    /// datagram is flushed immediately without waiting for company.
    #[tokio::test]
    async fn udp_pump_flushes_burst_as_one_batch() {
        let (sender, _stack, _peer) = udp_sender();
        let batches = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut session: Box<dyn UdpSession> = Box::new(RecordingUdpSession {
            batches: Arc::clone(&batches),
        });
        let (queue_tx, mut queue) = mpsc::channel(UDP_SESSION_QUEUE);
        let expected: Vec<Bytes> = (0..10u8).map(|i| Bytes::from(vec![i; 64])).collect();
        for payload in &expected {
            queue_tx.try_send(payload.clone()).expect("queue");
        }
        let context = UdpSessionContext {
            key: udp_key(53_53),
            sender,
            stats: Arc::new(SessionStats::default()),
            idle: Duration::from_secs(60),
            last_used: Arc::new(AtomicU64::new(0)),
            domain: None,
            synthetic: false,
        };
        let mut deadline = tokio::time::Instant::now() + Duration::from_secs(60);
        let pump = tokio::spawn(async move {
            pump_udp_session(&mut session, &mut queue, &context, &mut deadline).await
        });
        let wait_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            if !batches.lock().expect("batches").is_empty() {
                break;
            }
            assert!(
                tokio::time::Instant::now() < wait_deadline,
                "pump did not flush the burst"
            );
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        // One more datagram must flush on its own (no accumulation delay).
        queue_tx
            .try_send(Bytes::from_static(b"solo"))
            .expect("queue");
        loop {
            if batches.lock().expect("batches").len() >= 2 {
                break;
            }
            assert!(
                tokio::time::Instant::now() < wait_deadline,
                "pump did not flush the solo datagram"
            );
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        pump.abort();
        let batches = batches.lock().expect("batches");
        assert_eq!(batches.len(), 2, "burst must be one batch, solo one more");
        assert_eq!(batches[0], expected, "order and payloads preserved");
        assert_eq!(batches[1], vec![Bytes::from_static(b"solo")]);
    }

    /// T324: a session that hands out independent halves; its send blocks
    /// until released while the receive half already has one reply. The
    /// joined methods behave like the blocked half too, so the test fails
    /// on a pump that never calls `take_halves`.
    struct SplitBlockingUdpSession {
        send_started: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
    }

    struct BlockingUdpSend {
        send_started: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
    }

    impl UdpSend for BlockingUdpSend {
        fn send_batch<'a>(
            &'a mut self,
            _payloads: &'a [Bytes],
        ) -> Pin<Box<dyn std::future::Future<Output = Result<(), OutboundError>> + Send + 'a>>
        {
            Box::pin(async move {
                self.send_started.notify_one();
                self.release.notified().await;
                Ok(())
            })
        }
    }

    struct OneReplyUdpRecv {
        replied: bool,
    }

    impl UdpRecv for OneReplyUdpRecv {
        fn recv(
            &mut self,
        ) -> Pin<Box<dyn std::future::Future<Output = Result<Bytes, OutboundError>> + Send + '_>>
        {
            Box::pin(async move {
                if !self.replied {
                    self.replied = true;
                    return Ok(Bytes::from_static(b"reply-while-send-blocked"));
                }
                std::future::pending().await
            })
        }
    }

    impl UdpSession for SplitBlockingUdpSession {
        fn send<'a>(
            &'a mut self,
            _payload: &'a [u8],
        ) -> Pin<Box<dyn std::future::Future<Output = Result<(), OutboundError>> + Send + 'a>>
        {
            Box::pin(async {
                self.send_started.notify_one();
                self.release.notified().await;
                Ok(())
            })
        }

        fn recv(
            &mut self,
        ) -> Pin<Box<dyn std::future::Future<Output = Result<Bytes, OutboundError>> + Send + '_>>
        {
            Box::pin(std::future::pending())
        }

        fn take_halves(&mut self) -> Option<(Box<dyn UdpSend>, Box<dyn UdpRecv>)> {
            Some((
                Box::new(BlockingUdpSend {
                    send_started: Arc::clone(&self.send_started),
                    release: Arc::clone(&self.release),
                }),
                Box::new(OneReplyUdpRecv { replied: false }),
            ))
        }
    }

    /// One round of the T324 (U1) scenario: a reply is available on the
    /// receive half while `send_batch` is blocked; returns how long the reply
    /// took to reach the tunnel, or `None` when it never arrived (the idle
    /// deadline ended the session first: a false close).
    async fn reply_latency_while_send_blocks() -> Option<Duration> {
        let (sender, _stack, mut peer) = udp_sender();
        let send_started = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let mut session: Box<dyn UdpSession> = Box::new(SplitBlockingUdpSession {
            send_started: Arc::clone(&send_started),
            release: Arc::clone(&release),
        });
        let (queue_tx, mut queue) = mpsc::channel(UDP_SESSION_QUEUE);
        queue_tx
            .try_send(Bytes::from_static(b"ping"))
            .expect("queue");
        let context = UdpSessionContext {
            key: udp_key(53_53),
            sender,
            stats: Arc::new(SessionStats::default()),
            idle: Duration::from_millis(500),
            last_used: Arc::new(AtomicU64::new(0)),
            domain: None,
            synthetic: false,
        };
        let mut deadline = tokio::time::Instant::now() + Duration::from_millis(500);
        let pump = tokio::spawn(async move {
            pump_udp_session(&mut session, &mut queue, &context, &mut deadline).await
        });
        tokio::time::timeout(Duration::from_secs(2), send_started.notified())
            .await
            .expect("the send is in flight");
        let started = tokio::time::Instant::now();
        let mut buffer = [0u8; 2048];
        let read = tokio::time::timeout(Duration::from_secs(2), peer.read(&mut buffer)).await;
        let elapsed = started.elapsed();
        release.notify_one();
        pump.abort();
        let length = read.ok()?.ok()?;
        let reply = b"reply-while-send-blocked";
        assert!(
            buffer[..length]
                .windows(reply.len())
                .any(|window| window == reply),
            "reply payload not found in the tunnel write"
        );
        Some(elapsed)
    }

    /// T324 (U1): a reply must reach the tunnel while `send_batch` is blocked
    /// on a full socket. On the serialized loop the reply is never read: the
    /// pump stays inside the send until the idle deadline ends the session.
    #[tokio::test]
    async fn udp_pump_forwards_replies_while_a_send_blocks() {
        let elapsed = reply_latency_while_send_blocks()
            .await
            .expect("a reply must be forwarded while the send blocks");
        assert!(
            elapsed < Duration::from_secs(1),
            "reply took {elapsed:?} behind a blocked send"
        );
    }

    /// T324 measurement stand (U1): p50/p95/p99 of the reply delivery while
    /// the send is blocked, plus the number of rounds where the reply was
    /// lost to the idle deadline (a false close). Run with
    /// `cargo test -p svwin-core --lib t324_measure -- --ignored --nocapture`.
    #[tokio::test]
    #[ignore = "measurement stand"]
    async fn t324_measure_reply_latency_behind_a_blocked_send() {
        const ROUNDS: usize = 20;
        let mut samples = Vec::new();
        let mut lost = 0;
        for _ in 0..ROUNDS {
            match reply_latency_while_send_blocks().await {
                Some(latency) => samples.push(latency),
                None => lost += 1,
            }
        }
        samples.sort_unstable();
        let at = |quantile: f64| samples[((samples.len() - 1) as f64 * quantile).round() as usize];
        let quantiles = if samples.is_empty() {
            "p50=- p95=- p99=- max=-".to_string()
        } else {
            format!(
                "p50={:?} p95={:?} p99={:?} max={:?}",
                at(0.50),
                at(0.95),
                at(0.99),
                samples[samples.len() - 1],
            )
        };
        eprintln!(
            "T324 U1 reply-while-send-blocked: delivered={}/{ROUNDS} lost={lost} {quantiles}",
            samples.len(),
        );
    }

    /// A real `UdpSender` is only handed out by a stack handle. The stack is
    /// never fed packets here; it exists so reply sends have a valid channel.
    fn udp_sender() -> (UdpSender, StackHandle, tokio::io::DuplexStream) {
        let (device, peer) = duplex(1024);
        let stack = NetStack::spawn(device, StackConfig::default());
        let sender = stack.udp_sender();
        (sender, stack, peer)
    }

    fn udp_meta(port: u16) -> UdpMeta {
        UdpMeta {
            src: "10.0.0.2:12345".parse().expect("source"),
            dst: SocketAddr::from(([203, 0, 113, 7], port)),
        }
    }

    fn udp_key(port: u16) -> UdpKey {
        let meta = udp_meta(port);
        UdpKey {
            src: meta.src,
            dst: meta.dst,
        }
    }

    #[tokio::test]
    async fn udp_session_idles_out_and_frees_its_entry() {
        let (sender, _stack, _peer) = udp_sender();
        let router = udp_router(UdpBehavior::Silent);
        let stats = Arc::new(SessionStats::default());
        let sniffing = SniffingConfig::default();
        let dispatch = UdpDispatch {
            sender: &sender,
            router: &router,
            stats: &stats,
            dns: None,
            sniffing: &sniffing,
        };
        let mut nat = UdpNat::new(UdpRelayOptions {
            idle_timeout: Duration::from_millis(100),
            max_sessions: 8,
        });

        nat.dispatch(udp_meta(443), Bytes::from_static(b"hello"), &dispatch);
        assert_eq!(nat.sessions.len(), 1);

        tokio::time::sleep(Duration::from_millis(180)).await;
        nat.reap();
        assert!(nat.sessions.is_empty(), "idle session kept its NAT entry");
    }

    #[tokio::test]
    async fn udp_traffic_extends_the_idle_deadline() {
        let (sender, _stack, _peer) = udp_sender();
        let router = udp_router(UdpBehavior::Silent);
        let stats = Arc::new(SessionStats::default());
        let sniffing = SniffingConfig::default();
        let dispatch = UdpDispatch {
            sender: &sender,
            router: &router,
            stats: &stats,
            dns: None,
            sniffing: &sniffing,
        };
        let mut nat = UdpNat::new(UdpRelayOptions {
            idle_timeout: Duration::from_millis(100),
            max_sessions: 8,
        });

        nat.dispatch(udp_meta(443), Bytes::from_static(b"first"), &dispatch);
        // Three datagrams keep it alive past the original deadline.
        for _ in 0..3 {
            tokio::time::sleep(Duration::from_millis(60)).await;
            nat.dispatch(udp_meta(443), Bytes::from_static(b"more"), &dispatch);
        }
        nat.reap();
        assert_eq!(
            nat.sessions.len(),
            1,
            "traffic must keep the session alive past the first deadline"
        );

        tokio::time::sleep(Duration::from_millis(180)).await;
        nat.reap();
        assert!(nat.sessions.is_empty(), "silent session must expire");
    }

    #[tokio::test]
    async fn udp_table_evicts_the_oldest_entry_at_the_cap() {
        let (sender, _stack, _peer) = udp_sender();
        let router = udp_router(UdpBehavior::Silent);
        let stats = Arc::new(SessionStats::default());
        let sniffing = SniffingConfig::default();
        let dispatch = UdpDispatch {
            sender: &sender,
            router: &router,
            stats: &stats,
            dns: None,
            sniffing: &sniffing,
        };
        let mut nat = UdpNat::new(UdpRelayOptions {
            idle_timeout: Duration::from_secs(60),
            max_sessions: 2,
        });

        // Empty datagram lists keep the activity ticks deterministic: the
        // session pump does not touch `last_used` before it receives one.
        for port in [1001, 1002] {
            nat.open_session(udp_key(port), Vec::new(), None, false, &dispatch);
        }
        // A datagram for 1001 makes it the most recently used entry, so
        // eviction must pick 1002 (insertion order alone would pick 1001).
        nat.dispatch(udp_meta(1001), Bytes::from_static(b"x"), &dispatch);
        nat.open_session(udp_key(1003), Vec::new(), None, false, &dispatch);

        assert_eq!(nat.sessions.len(), 2);
        assert!(
            !nat.sessions.contains_key(&udp_key(1002)),
            "the least recently used entry must be evicted"
        );
        assert!(nat.sessions.contains_key(&udp_key(1001)));
        assert!(
            nat.sessions.contains_key(&udp_key(1003)),
            "a new destination must not be refused at the cap"
        );
    }

    /// One real QUIC Initial datagram from quinn: enough for the sniffer to
    /// hold the flow while it waits for the rest of the ClientHello.
    async fn quic_initial() -> Vec<u8> {
        let tls = rustls::ClientConfig::builder()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
        let quic = quinn::crypto::rustls::QuicClientConfig::try_from(tls).expect("QUIC config");
        let mut endpoint = quinn::Endpoint::client("0.0.0.0:0".parse().expect("bind address"))
            .expect("client endpoint");
        endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic)));
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("server socket");
        let address = server.local_addr().expect("server address");
        let _connecting = endpoint
            .connect(address, "split.example.com")
            .expect("connect");
        let mut datagram = vec![0u8; 4096];
        let (length, _) =
            tokio::time::timeout(Duration::from_secs(5), server.recv_from(&mut datagram))
                .await
                .expect("a QUIC Initial in time")
                .expect("recv");
        datagram.truncate(length);
        datagram
    }

    /// A held QUIC flow must bound its datagram count, not only its bytes: an
    /// empty datagram costs no byte but still takes one replay slot, so
    /// without a count cap a flood of them grows the held flow without bound.
    #[tokio::test]
    async fn a_held_udp_flow_bounds_its_datagram_count() {
        let initial = quic_initial().await;
        let (sender, _stack, _peer) = udp_sender();
        let router = udp_router(UdpBehavior::Silent);
        let stats = Arc::new(SessionStats::default());
        let sniffing = SniffingConfig::default();
        let dispatch = UdpDispatch {
            sender: &sender,
            router: &router,
            stats: &stats,
            dns: None,
            sniffing: &sniffing,
        };
        let mut nat = UdpNat::new(UdpRelayOptions {
            idle_timeout: Duration::from_secs(60),
            max_sessions: 8,
        });
        nat.dispatch(udp_meta(443), Bytes::from(initial), &dispatch);
        assert_eq!(nat.pending.len(), 1, "the Initial is held for reassembly");
        for _ in 0..10_000 {
            nat.dispatch(udp_meta(443), Bytes::new(), &dispatch);
        }
        assert!(
            nat.pending.is_empty(),
            "the held flow must be routed once its datagram cap is reached"
        );
        assert_eq!(nat.sessions.len(), 1, "the held flow opened its session");
    }

    #[tokio::test]
    async fn udp_socket_error_closes_the_session_exactly_once() {
        let (sender, _stack, _peer) = udp_sender();
        let router = udp_router(UdpBehavior::FailingRecv);
        let stats = Arc::new(SessionStats::default());
        let sniffing = SniffingConfig::default();
        let dispatch = UdpDispatch {
            sender: &sender,
            router: &router,
            stats: &stats,
            dns: None,
            sniffing: &sniffing,
        };
        let mut nat = UdpNat::new(UdpRelayOptions::default());

        nat.dispatch(udp_meta(443), Bytes::from_static(b"boom"), &dispatch);
        tokio::time::sleep(Duration::from_millis(80)).await;

        assert_eq!(
            nat.done_rx.len(),
            1,
            "a failed session must report completion exactly once"
        );
        nat.reap();
        assert!(nat.sessions.is_empty());

        // The key is free again: the next datagram opens a fresh session.
        nat.dispatch(udp_meta(443), Bytes::from_static(b"retry"), &dispatch);
        assert_eq!(nat.sessions.len(), 1);
    }

    #[tokio::test]
    async fn ten_thousand_short_sessions_do_not_grow_the_table() {
        let (sender, _stack, _peer) = udp_sender();
        let router = udp_router(UdpBehavior::Silent);
        let stats = Arc::new(SessionStats::default());
        let sniffing = SniffingConfig::default();
        let dispatch = UdpDispatch {
            sender: &sender,
            router: &router,
            stats: &stats,
            dns: None,
            sniffing: &sniffing,
        };
        let cap = 8;
        let mut nat = UdpNat::new(UdpRelayOptions {
            idle_timeout: Duration::from_millis(10),
            max_sessions: cap,
        });

        for index in 0..10_000u16 {
            nat.dispatch(
                udp_meta(10_000 + index),
                Bytes::from_static(b"x"),
                &dispatch,
            );
            assert!(
                nat.sessions.len() <= cap,
                "table grew past its cap at session {index}"
            );
        }

        // Every short session idles out; the table returns to empty.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            nat.reap();
            if nat.sessions.is_empty() || tokio::time::Instant::now() >= deadline {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            nat.sessions.is_empty(),
            "{} entries survived 10k short sessions",
            nat.sessions.len()
        );
    }

    /// Accepts one loopback connection and returns the server side plus the
    /// client side that the test writes into.
    async fn dns_frame_pair() -> (tokio::net::TcpStream, tokio::net::TcpStream) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let address = listener.local_addr().expect("address");
        let client = tokio::spawn(async move { tokio::net::TcpStream::connect(address).await });
        let (server, _) = listener.accept().await.expect("accept");
        (server, client.await.expect("join").expect("connect"))
    }

    #[tokio::test]
    async fn read_dns_message_times_out_on_a_partial_frame() {
        let (mut server, mut client) = dns_frame_pair().await;
        client.write_all(&[0, 20, 1, 2, 3]).await.expect("write");
        let mut frame = Vec::new();
        let started = tokio::time::Instant::now();
        let result = read_dns_message(&mut server, &mut frame, Duration::from_millis(50)).await;
        assert!(
            matches!(result, Ok(None)),
            "an idle deadline is a clean give-up, not an error: {result:?}"
        );
        // The deadline itself is 50 ms; the upper bound is only a
        // "did not hang" guard and must tolerate a starved scheduler.
        assert!(started.elapsed() < Duration::from_secs(10));
        assert_eq!(frame, [0, 20, 1, 2, 3], "consumed bytes stay replayable");
    }

    #[tokio::test]
    async fn read_dns_message_reports_eof_mid_frame_as_a_clean_give_up() {
        let (mut server, mut client) = dns_frame_pair().await;
        client.write_all(&[0, 20, 1, 2, 3]).await.expect("write");
        drop(client);
        let mut frame = Vec::new();
        let result = read_dns_message(&mut server, &mut frame, Duration::from_secs(1)).await;
        assert!(
            matches!(result, Ok(None)),
            "EOF is not an error: {result:?}"
        );
        assert_eq!(frame, [0, 20, 1, 2, 3]);
    }

    /// Two messages in one read stay framed one after the other, and a prefix
    /// announcing the maximal frame followed by a trickle gives up cleanly at
    /// the idle deadline with the consumed bytes still replayable and the
    /// buffer bounded by one frame.
    #[tokio::test]
    async fn read_dns_message_keeps_pipelined_frames_and_bounds_an_oversized_one() {
        let (mut server, mut client) = dns_frame_pair().await;
        client
            .write_all(&[0, 3, b'a', b'b', b'c', 0, 2, b'd', b'e'])
            .await
            .expect("write");
        let mut frame = Vec::new();
        let first = read_dns_message(&mut server, &mut frame, Duration::from_secs(1))
            .await
            .expect("first message")
            .expect("first answered");
        assert_eq!(first, b"abc");
        // The caller (serve_dns_tcp) drops only the answered frame.
        frame.drain(..2 + first.len());
        assert_eq!(frame, [0, 2, b'd', b'e'], "the pipelined tail is kept");
        let second = read_dns_message(&mut server, &mut frame, Duration::from_secs(1))
            .await
            .expect("second message")
            .expect("second answered");
        assert_eq!(second, b"de");
        frame.drain(..2 + second.len());

        client.write_all(&[0xff, 0xff]).await.expect("prefix");
        for _ in 0..3 {
            client.write_all(&[0u8; 100]).await.expect("dribble");
        }
        let result = read_dns_message(&mut server, &mut frame, Duration::from_millis(50)).await;
        assert!(
            matches!(result, Ok(None)),
            "a slow oversized frame is a clean give-up: {result:?}"
        );
        assert_eq!(&frame[..2], &[0xff, 0xff], "the prefix is replayable");
        assert!(
            frame.len() <= 2 + usize::from(u16::MAX) + 4096,
            "frame grew to {}",
            frame.len()
        );
    }

    #[tokio::test]
    async fn read_dns_message_rejects_a_zero_length_prefix() {
        let (mut server, mut client) = dns_frame_pair().await;
        client.write_all(&[0, 0]).await.expect("write");
        let mut frame = Vec::new();
        let result = read_dns_message(&mut server, &mut frame, Duration::from_secs(1)).await;
        assert!(
            matches!(result, Err(ref error) if error.kind() == io::ErrorKind::InvalidData),
            "a zero-length frame is invalid: {result:?}"
        );
    }
}
