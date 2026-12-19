//! Mux.Cool: several logical streams and datagrams over one proxy connection.
//!
//! Mux.Cool is Xray's smux-like layer: one physical proxy connection (for
//! example VLESS with `cmd = Mux`) carries many logical streams, each owning a
//! `u16` session id. Reusing the physical connection skips a TLS/REALITY and
//! proxy handshake per short connection.
//!
//! Wire format (`proxy/vless/multiplex/frame.go` in Xray-core):
//!
//! ```text
//! frame:    meta_len:u16 BE | meta | [data_len:u16 BE | data]
//! meta:     session_id:u16 BE | status:u8 | option:u8 | [target] | [global_id:8]
//! target:   network:u8 (1 TCP, 2 UDP) | port:u16 BE | addr_type:u8 | addr
//! status:   1 New, 2 Keep, 3 End, 4 KeepAlive
//! option:   0x01 Data, 0x02 Error
//! ```
//!
//! `New` opens a session and carries the destination; `Keep` carries payload
//! (and the destination again for UDP packets, so the server knows where to
//! send them); `End` closes one direction; `KeepAlive` is ignored by current
//! Xray. XUDP is UDP over the same frames: a `New` frame with a UDP target plus
//! an 8-byte global id, then one length-prefixed packet per `Keep` frame. The
//! address is written port first, as in the VLESS header.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::future::Future;
use std::hash::{BuildHasherDefault, Hasher};
use std::io;
use std::ops::Range;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use bytes::{Buf, Bytes, BytesMut};
use svwin_proto::config::{MuxConfig, Udp443Policy};
use svwin_proto::vless::VlessAddress;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf, ReadHalf};
use tokio::sync::{Mutex, Notify, mpsc};

use crate::outbound::{
    BoxedStream, OpenUdpFuture, Outbound, OutboundError, Target, UdpRecv, UdpSend, UdpSession,
};

/// Largest payload of one stream frame; Xray splits stream data at 8 KiB.
const STREAM_CHUNK: usize = 8 * 1024;

/// Frames encoded in one physical write turn, as in Xray's `encodeBatch`.
const FRAMES_PER_TURN: usize = 4;

/// Largest metadata block Xray accepts (`readBlock(reader, 512, ...)`).
const MAX_METADATA: usize = 512;

/// Frames buffered per stream on the fast path before the delivery moves to
/// the session's overflow.
///
/// This per-session depth is only a fairness valve between sessions of one
/// connection; the memory bound is the process-wide [`QueueBudget`]: without
/// it, queued payload per session times thousands of sessions is hundreds of
/// MiB of worst case. The overflow is what keeps a slow session from parking
/// the frame reader (head-of-line blocking): it is drained by its own task and
/// bounded by the same budget, so the reader keeps serving the other sessions
/// until the budget itself is exhausted.
const INBOUND_QUEUE: usize = 64;

/// Default process-wide budget of mux inbound queued payload, in bytes.
///
/// Sized by Little's law (`docs/bench/memory-budgets.md`): at a 1 Gbit/s
/// ingress (`125 MB/s`) a budget of 8 MiB holds `W = L/λ ≈ 64 ms` of queued
/// frames — one mobile RTT of headroom, after which the frame readers stop
/// reading the wire and backpressure propagates to the peer instead of
/// memory growing.
pub const DEFAULT_QUEUE_BUDGET_BYTES: usize = 8 * 1024 * 1024;

/// Environment override for [`DEFAULT_QUEUE_BUDGET_BYTES`], read once when
/// the process-wide budget is created.
const QUEUE_BUDGET_ENV: &str = "SVWIN_MUX_QUEUE_BUDGET_BYTES";

/// Minimum bytes one inbound delivery is charged to [`QueueBudget`].
///
/// A delivery costs its envelope - the [`Inbound`] value, its slot in a
/// session channel or overflow node - whatever its payload, and a data frame
/// may legally carry zero bytes (an empty UDP datagram, a keep frame with the
/// data option). Charging only the payload would let a peer queue deliveries
/// for free and grow a session's overflow without bound; the envelope size is
/// the floor that makes the budget bound the memory, not just the bytes.
const MIN_DELIVERY_CHARGE: usize = std::mem::size_of::<Inbound>();

/// Process-wide byte budget for payload queued inside the mux layer.
///
/// The frame reader acquires a [`QueuePermit`] for every delivery before
/// enqueueing it and waits when the budget is exhausted (backpressure: it
/// stops reading the physical connection, so the peer's flow control closes
/// the window instead of this process buffering). The permit travels with
/// the delivery and releases its bytes when the receiving stream consumes
/// or drops it, so the sum of queued payload over all sessions of all
/// connections in the process stays within `limit` (plus at most one
/// in-flight delivery larger than the limit when the budget is empty, the
/// progress guarantee for a single oversize frame).
pub struct QueueBudget {
    limit: usize,
    used: AtomicUsize,
    /// Ledger owner resolved once: the per-delivery charge used to hash the
    /// owner name through the ledger's `HashMap` on every frame.
    owner: &'static svwin_transport::memory::Owner,
    /// Woken (`notify_waiters`) on a release while someone waits; waiters
    /// re-race the CAS.
    freed: Notify,
    /// Tasks currently waiting in [`Self::acquire`]. A release only touches
    /// the `Notify` waiter list when it is non-zero: `notify_waiters` takes
    /// the list lock even when nobody waits, and releases happen on every
    /// delivered payload of every connection.
    waiters: AtomicUsize,
}

impl QueueBudget {
    /// A budget of `limit` bytes (a zero limit still admits one delivery at
    /// a time, see [`Self::acquire`]).
    pub fn new(limit: usize) -> Self {
        Self {
            limit: limit.max(1),
            used: AtomicUsize::new(0),
            owner: svwin_transport::memory::ledger().must_owner("mux-inbound"),
            freed: Notify::new(),
            waiters: AtomicUsize::new(0),
        }
    }

    /// The one budget shared by every [`MuxOutbound`] of the process.
    ///
    /// Created lazily with `limit` from the first outbound that asks (later
    /// outbounds share it, whatever their own option says — the point is a
    /// bound on the process, not on one outbound), unless
    /// `SVWIN_MUX_QUEUE_BUDGET_BYTES` overrides it.
    pub fn global(limit: usize) -> Arc<Self> {
        static GLOBAL: std::sync::OnceLock<Arc<QueueBudget>> = std::sync::OnceLock::new();
        Arc::clone(GLOBAL.get_or_init(|| {
            let env_limit = std::env::var(QUEUE_BUDGET_ENV)
                .ok()
                .and_then(|value| value.parse::<usize>().ok())
                .filter(|value| *value > 0);
            let limit = env_limit.unwrap_or(limit);
            // The ledger's declared ceiling follows the effective budget
            // (an env override must show up in the diagnostics, not hide).
            svwin_transport::memory::ledger()
                .must_owner("mux-inbound")
                .set_hard(limit as u64);
            Arc::new(Self::new(limit))
        }))
    }

    /// Byte ceiling of this budget.
    pub fn limit(&self) -> usize {
        self.limit
    }

    /// Payload bytes currently charged to the budget (queued in mux queues
    /// or held by a receiving stream's read buffer).
    pub fn used(&self) -> usize {
        self.used.load(Ordering::Acquire)
    }

    /// Charges `bytes` to the budget, waiting for releases while it is full.
    ///
    /// A single delivery larger than the limit is admitted while the budget
    /// is empty; otherwise such a delivery could never make progress.
    pub async fn acquire(self: &Arc<Self>, bytes: usize) -> QueuePermit {
        loop {
            if let Some(permit) = self.try_acquire(bytes) {
                return permit;
            }
            // Count the waiter before registering the waker: a release either
            // sees the count (and notifies) or its bytes are already visible
            // to the re-check below (the CAS reads the same `used`). The
            // guard decrements on every exit, including cancellation of this
            // future by an aborted task: a leaked count would make every
            // later release take the `Notify` waiter list lock for nothing.
            self.waiters.fetch_add(1, Ordering::SeqCst);
            let _waiter = Waiter::new(&self.waiters);
            let notified = self.freed.notified();
            tokio::pin!(notified);
            // Register the waker before re-checking, so a release racing the
            // re-check still wakes us.
            let _ = notified.as_mut().enable();
            if let Some(permit) = self.try_acquire(bytes) {
                return permit;
            }
            notified.await;
        }
    }

    /// Non-blocking [`Self::acquire`].
    pub fn try_acquire(self: &Arc<Self>, bytes: usize) -> Option<QueuePermit> {
        let mut used = self.used.load(Ordering::Acquire);
        loop {
            if used > 0 && used.saturating_add(bytes) > self.limit {
                return None;
            }
            let next = used.saturating_add(bytes);
            // SeqCst (not AcqRel): the waiter-count handshake in `acquire` /
            // `release` is a store-buffer pattern and needs a total order
            // between the CAS and the release's `fetch_sub`. On x86 a
            // successful CAS is the same `lock cmpxchg`.
            match self
                .used
                .compare_exchange_weak(used, next, Ordering::SeqCst, Ordering::SeqCst)
            {
                Ok(_) => {
                    return Some(QueuePermit {
                        budget: Arc::clone(self),
                        bytes,
                        _memory: self.owner.charge(bytes),
                    });
                }
                Err(observed) => used = observed,
            }
        }
    }

    fn release(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        self.used.fetch_sub(bytes, Ordering::SeqCst);
        if self.waiters.load(Ordering::SeqCst) > 0 {
            self.freed.notify_waiters();
        }
    }
}

/// Decrements the waiter count of a [`QueueBudget`] on drop, so a cancelled
/// [`QueueBudget::acquire`] cannot leave it inflated.
struct Waiter<'a>(&'a AtomicUsize);

impl<'a> Waiter<'a> {
    fn new(waiters: &'a AtomicUsize) -> Self {
        Self(waiters)
    }
}

impl Drop for Waiter<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl fmt::Debug for QueueBudget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QueueBudget")
            .field("limit", &self.limit)
            .field("used", &self.used())
            .finish()
    }
}

/// One charge against a [`QueueBudget`]; dropping it frees the bytes and
/// wakes the frame readers waiting for room.
#[derive(Debug)]
pub struct QueuePermit {
    budget: Arc<QueueBudget>,
    bytes: usize,
    /// Same bytes in the process-wide memory ledger; dropped with the permit
    /// so a leaked charge cannot outlive its queue slot.
    _memory: svwin_transport::memory::MemoryPermit,
}

impl QueuePermit {
    /// Bytes this permit currently holds.
    pub fn bytes(&self) -> usize {
        self.bytes
    }
}

impl Drop for QueuePermit {
    fn drop(&mut self) {
        self.budget.release(self.bytes);
    }
}

/// Bytes pulled from the physical stream per reader fill. One fill feeds
/// hundreds of small frames; a frame straddling the fill is reassembled.
const READ_CHUNK: usize = 64 * 1024;

/// Consecutive same-session stream frames coalesced into one delivery.
const RUN_MAX_FRAMES: usize = 16;
/// Payload bytes of one coalesced delivery before a flush. With the
/// 64-message queue this bounds queued payload per session at
/// `INBOUND_QUEUE * RUN_MAX_BYTES` = 512 KiB, whatever the frame size.
const RUN_MAX_BYTES: usize = 8 * 1024;

/// Session-table shards, pinned by `session_id % SESSION_SHARDS`.
const SESSION_SHARDS: usize = 4;

/// Default streams per physical connection when `mux.concurrency` is unset.
pub const DEFAULT_CONCURRENCY: u16 = 8;

/// Destination Xray's mux client asks a proxy protocol to open when that
/// protocol has no dedicated mux command (Trojan): the inbound dispatcher
/// answers a request for this address with a mux server.
pub const MUX_COOL_ADDRESS: &str = "v1.mux.cool";

/// Port Xray's mux client pairs with [`MUX_COOL_ADDRESS`]; the server checks
/// only the address, but the client sends the same port for every protocol.
pub const MUX_COOL_PORT: u16 = 9527;

/// Xray retires a physical connection after this many sessions.
const DEFAULT_MAX_REUSE: u32 = 1024;

/// Xray's client closes an idle mux connection after 16 seconds.
pub const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(16);

/// HTTPS/QUIC port governed by [`MuxOptions::udp443`].
const UDP_443: u16 = 443;

/// The frame writer boundary and the frames it consumes.
pub mod writer;

/// Fair per-session scheduling of the writer (DRR, opt-in).
pub mod scheduler;

/// Live-session counter shared by the tasks of one connection.
mod active;

use active::ActiveSessions;

use writer::{
    FrameTarget, MuxWriter, NETWORK_TCP, NETWORK_UDP, OPTION_DATA, OPTION_ERROR, OutFrame,
    STATUS_END, STATUS_KEEP, STATUS_KEEPALIVE, STATUS_NEW,
};

use scheduler::{MuxScheduler, SelectedWriter};

/// How many streams share one physical connection and when it retires.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MuxOptions {
    /// Streams multiplexed over one connection (Xray `concurrency`).
    pub concurrency: u16,
    /// Streams of the UDP pool; `0` means [`Self::concurrency`] (Xray
    /// `xudpConcurrency`).
    pub xudp_concurrency: u16,
    /// Routing of UDP/443 (QUIC) while mux is enabled (Xray
    /// `xudpProxyUDP443`).
    pub udp443: Udp443Policy,
    /// Sessions per connection before it is retired (Xray `maxReuseTimes`).
    pub max_reuse: u32,
    /// Idle time before a connection with no open streams is closed.
    pub idle_timeout: Duration,
    /// Process-wide budget of queued inbound payload bytes (see
    /// [`QueueBudget`]). The first [`MuxOutbound`] created in the process
    /// sets it via [`QueueBudget::global`]; later outbounds share that
    /// budget. `SVWIN_MUX_QUEUE_BUDGET_BYTES` overrides it.
    pub queue_budget_bytes: usize,
    /// Outbound writer scheduling: the hierarchical priority DRR (default),
    /// plain fair DRR or the legacy FIFO ([`MuxScheduler`]).
    /// `SVWIN_MUX_SCHEDULER=fifo|drr|priority` overrides it.
    pub scheduler: MuxScheduler,
    /// Fixed byte quantum of the fair writer; `None` adapts it to the number
    /// of active sessions (a bounded round). Only meaningful with
    /// [`MuxScheduler::Drr`] and [`MuxScheduler::Priority`].
    pub scheduler_quantum: Option<usize>,
}

impl Default for MuxOptions {
    fn default() -> Self {
        Self {
            concurrency: DEFAULT_CONCURRENCY,
            xudp_concurrency: 0,
            udp443: Udp443Policy::Allow,
            max_reuse: DEFAULT_MAX_REUSE,
            idle_timeout: DEFAULT_IDLE_TIMEOUT,
            queue_budget_bytes: DEFAULT_QUEUE_BUDGET_BYTES,
            scheduler: MuxScheduler::default(),
            scheduler_quantum: None,
        }
    }
}

impl MuxOptions {
    /// Maps the configuration model onto mux options.
    ///
    /// `concurrency = 0` falls back to [`DEFAULT_CONCURRENCY`];
    /// `xudpConcurrency` unset or `0` reuses `concurrency`, as in Xray.
    pub fn from_config(config: &MuxConfig) -> Self {
        let concurrency = config
            .concurrency
            .filter(|value| *value > 0)
            .unwrap_or(DEFAULT_CONCURRENCY);
        Self {
            concurrency,
            xudp_concurrency: config.xudp_concurrency.unwrap_or(0),
            udp443: config.xudp_proxy_udp443,
            scheduler: MuxScheduler::from_env(),
            ..Self::default()
        }
    }
}

/// Errors of the Mux.Cool layer.
#[derive(Debug, thiserror::Error)]
pub enum MuxError {
    /// Physical connection I/O failed.
    #[error("mux I/O error: {0}")]
    Io(#[from] io::Error),
    /// The peer sent frames that do not follow the Mux.Cool wire format.
    #[error("mux protocol error: {0}")]
    Protocol(&'static str),
    /// All 65535 session ids of a connection are in use.
    #[error("mux session ids exhausted")]
    Exhausted,
    /// The mux connection is closed.
    #[error("mux connection closed")]
    Closed,
}

/// Opens physical connections that carry mux frames.
///
/// Each protocol that supports the VLESS-style Mux command implements this:
/// the carrier is the proxy stream *before* any target is negotiated.
pub trait MuxCarrier: Send + Sync {
    /// Dials the proxy and returns a stream that carries mux frames.
    fn open_carrier(
        &self,
    ) -> Pin<Box<dyn Future<Output = Result<BoxedStream, OutboundError>> + Send + '_>>;

    /// Opens the protocol's native UDP relay, bypassing mux.
    ///
    /// Used by `xudpProxyUDP443: skip`. Protocols that can only carry UDP
    /// inside mux (VLESS+Vision) keep this default and report
    /// [`OutboundError::Unsupported`].
    fn open_native_udp<'a>(&'a self, _target: Target) -> OpenUdpFuture<'a> {
        Box::pin(async { Err(OutboundError::Unsupported("udp".to_string())) })
    }

    /// Network-change invalidation (T225): drop the carrier's pooled
    /// physical state. Idempotent; the default pools nothing.
    fn rebind(&self) -> crate::outbound::RebindStats {
        crate::outbound::RebindStats::default()
    }
}

/// An outbound that multiplexes every stream over shared physical connections.
pub struct MuxOutbound {
    carrier: Arc<dyn MuxCarrier>,
    tcp: Pool,
    udp: Pool,
    budget: Arc<QueueBudget>,
    /// Streams that must not ride the carrier (VLESS+Vision only allows UDP
    /// inside Mux): TCP goes through this outbound unchanged, UDP still
    /// multiplexes.
    tcp_fallback: Option<Arc<dyn Outbound>>,
}

impl MuxOutbound {
    /// Wraps `carrier` with a mux pool.
    pub fn new(carrier: Arc<dyn MuxCarrier>, options: MuxOptions) -> Self {
        let budget = QueueBudget::global(options.queue_budget_bytes);
        Self::with_budget(carrier, options, budget)
    }

    /// Same as [`Self::new`] with an explicit queue budget instead of the
    /// process-wide one. Exists for tests that need an isolated, tiny
    /// budget; production code uses the global budget.
    pub(crate) fn with_budget(
        carrier: Arc<dyn MuxCarrier>,
        options: MuxOptions,
        budget: Arc<QueueBudget>,
    ) -> Self {
        Self {
            carrier: carrier.clone(),
            tcp: Pool::new(carrier.clone(), options, false, Arc::clone(&budget)),
            udp: Pool::new(carrier, options, true, Arc::clone(&budget)),
            budget,
            tcp_fallback: None,
        }
    }

    /// Sends TCP streams through `fallback` instead of the carrier.
    ///
    /// VLESS with XTLS Vision is the case this exists for: the server's mux
    /// handler allows only UDP (`AllowedNetwork = UDP`), so a TCP `New` frame
    /// is rejected and the stream fails. UDP keeps using the mux pool (XUDP),
    /// which is the only way to carry it on a Vision flow.
    pub fn with_tcp_fallback(mut self, fallback: Arc<dyn Outbound>) -> Self {
        self.tcp_fallback = Some(fallback);
        self
    }

    /// Payload bytes currently charged to this outbound's queue budget.
    pub fn queue_budget_used(&self) -> usize {
        self.budget.used()
    }

    /// Byte ceiling of this outbound's queue budget.
    pub fn queue_budget_limit(&self) -> usize {
        self.budget.limit()
    }

    /// Options this outbound was built with.
    pub fn options(&self) -> MuxOptions {
        self.tcp.options
    }

    /// Sends a `KeepAlive` frame on every live connection. Current Xray
    /// ignores it (idle connections are closed by timer), so this exists to
    /// exercise the wire format against the real server.
    #[cfg(test)]
    pub(crate) async fn send_keepalive(&self) -> Result<(), OutboundError> {
        self.tcp.send_keepalive().await
    }
}

impl fmt::Debug for MuxOutbound {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MuxOutbound")
            .field("options", &self.tcp.options)
            .finish_non_exhaustive()
    }
}

impl Outbound for MuxOutbound {
    fn connect<'a>(
        &'a self,
        target: Target,
    ) -> Pin<Box<dyn Future<Output = Result<BoxedStream, OutboundError>> + Send + 'a>> {
        Box::pin(async move {
            validate_target(&target)?;
            if let Some(fallback) = &self.tcp_fallback {
                return fallback.connect(target).await;
            }
            let opened = self.tcp.open().await?;
            Ok(Box::new(MuxStream::new(opened, target)) as BoxedStream)
        })
    }

    fn open_udp<'a>(&'a self, target: Target) -> OpenUdpFuture<'a> {
        Box::pin(async move {
            validate_target(&target)?;
            if target.port == UDP_443 {
                match self.tcp.options.udp443 {
                    Udp443Policy::Reject => return Err(OutboundError::Blocked),
                    Udp443Policy::Skip => {
                        return match self.carrier.open_native_udp(target.clone()).await {
                            Ok(session) => Ok(session),
                            // VLESS+Vision only accepts UDP inside Mux, so
                            // "skip" stays on XUDP there instead of breaking
                            // QUIC.
                            Err(OutboundError::Unsupported(_)) => self.open_xudp(target).await,
                            Err(err) => Err(err),
                        };
                    }
                    Udp443Policy::Allow => {}
                }
            }
            self.open_xudp(target).await
        })
    }

    fn rebind(&self) -> crate::outbound::RebindStats {
        // Physical carriers belong to the dead path: closing them fails
        // their streams at once and the next flow dials a fresh carrier
        // on the new network (T225).
        let mut stats = self.carrier.rebind();
        if let Some(fallback) = &self.tcp_fallback {
            let direct = fallback.rebind();
            stats.tunnels_dropped += direct.tunnels_dropped;
            stats.pools_cleared += direct.pools_cleared;
        }
        stats.tunnels_dropped += self.tcp.invalidate();
        stats.tunnels_dropped += self.udp.invalidate();
        stats.pools_cleared += 2;
        stats
    }
}

impl MuxOutbound {
    /// Opens one XUDP session on the UDP pool.
    async fn open_xudp(&self, target: Target) -> Result<Box<dyn UdpSession>, OutboundError> {
        let opened = self.udp.open().await?;
        Ok(Box::new(MuxUdpSession::new(opened, target)) as Box<dyn UdpSession>)
    }
}

/// Rejects a destination the mux address encoding cannot carry.
fn validate_target(target: &Target) -> Result<(), MuxError> {
    if let VlessAddress::Domain(domain) = &target.address
        && (domain.is_empty() || domain.len() > usize::from(u8::MAX))
    {
        return Err(MuxError::Protocol(
            "target domain must be 1..=255 bytes for a mux frame",
        ));
    }
    Ok(())
}

/// One mux connection shared by streams of one pool.
struct MuxSession {
    shared: Arc<Shared>,
    max_reuse: u32,
    created: AtomicU32,
}

impl MuxSession {
    /// Splits `carrier` and starts the frame reader and the idle timer.
    fn start(
        carrier: BoxedStream,
        options: MuxOptions,
        capacity: usize,
        packet: bool,
        budget: Arc<QueueBudget>,
    ) -> Self {
        let (read_half, write_half) = tokio::io::split(carrier);
        let shared = Arc::new(Shared {
            budget,
            capacity: capacity.max(1),
            writer: SelectedWriter::spawn(write_half, options.scheduler, options.scheduler_quantum),
            sessions: (0..SESSION_SHARDS)
                .map(|_| StdMutex::new(SessionMap::default()))
                .collect(),
            packet,
            next_id: AtomicU16::new(1),
            active: ActiveSessions::new(),
            closed: AtomicBool::new(false),
            close_notify: Notify::new(),
            activity: Notify::new(),
            generation: AtomicU64::new(0),
            idle: options.idle_timeout,
        });
        tokio::spawn(run_reader(Arc::clone(&shared), read_half));
        tokio::spawn(run_idle(Arc::clone(&shared)));
        Self {
            shared,
            max_reuse: options.max_reuse,
            created: AtomicU32::new(0),
        }
    }

    fn is_closed(&self) -> bool {
        self.shared.closed.load(Ordering::Acquire)
    }

    /// Writes one `KeepAlive` frame on this connection.
    #[cfg(test)]
    async fn send_keepalive(&self) -> io::Result<()> {
        if self.shared.closed.load(Ordering::Acquire) {
            return Ok(());
        }
        self.shared.writer.write(&[OutFrame::keepalive()]).await
    }

    /// Registers one session if this connection has capacity; `None` means
    /// the caller must open another physical connection.
    async fn try_open(&self) -> Result<Option<OpenedSession>, MuxError> {
        if self.is_closed() {
            return Ok(None);
        }
        if self.max_reuse > 0 && self.created.load(Ordering::Acquire) >= self.max_reuse {
            return Ok(None);
        }
        if !self.shared.active.try_reserve(self.shared.capacity) {
            return Ok(None);
        }
        let (tx, rx) = mpsc::channel(INBOUND_QUEUE);
        let mut tx = Some(tx);
        let mut id = 0;
        for _ in 0..=u16::MAX {
            let candidate = self.shared.next_id.fetch_add(1, Ordering::AcqRel);
            if candidate == 0 {
                continue;
            }
            // The closed check and the insert happen under the same shard
            // lock that close() drains under, so a raced close cannot
            // resurrect a session on a closed connection.
            let mut sessions = lock_sessions(self.shared.session_shard(candidate));
            if self.shared.closed.load(Ordering::Acquire) {
                self.shared.active.release();
                return Ok(None);
            }
            if let std::collections::hash_map::Entry::Vacant(slot) = sessions.entry(candidate) {
                slot.insert(SessionEntry {
                    sink: SessionSink {
                        tx: tx.take().expect("one tx"),
                        overflow: Arc::new(SessionOverflow::default()),
                    },
                });
                id = candidate;
                break;
            }
        }
        if id == 0 {
            self.shared.active.release();
            return Err(MuxError::Exhausted);
        }
        self.created.fetch_add(1, Ordering::AcqRel);
        self.shared.generation.fetch_add(1, Ordering::AcqRel);
        self.shared.activity.notify_one();
        Ok(Some(OpenedSession {
            shared: self.shared.clone(),
            id,
            rx,
            state: Arc::new(StreamState::default()),
        }))
    }
}

/// One logical stream registered on a mux connection.
struct OpenedSession {
    shared: Arc<Shared>,
    id: u16,
    rx: mpsc::Receiver<Inbound>,
    state: Arc<StreamState>,
}

/// State shared with the tasks a stream spawns on close.
#[derive(Default)]
struct StreamState {
    first_sent: AtomicBool,
    ended: AtomicBool,
}

impl StreamState {
    fn first_sent(&self) -> bool {
        self.first_sent.load(Ordering::Acquire)
    }

    fn ended(&self) -> bool {
        self.ended.load(Ordering::Acquire)
    }
}

/// Registry entry of one live session.
struct SessionEntry {
    sink: SessionSink,
}

/// Delivery handle of one session: the bounded channel plus its overflow.
#[derive(Clone)]
struct SessionSink {
    tx: mpsc::Sender<Inbound>,
    overflow: Arc<SessionOverflow>,
}

impl SessionSink {
    /// Delivers one item without ever waiting for this session's channel.
    ///
    /// The fast path is the plain `try_send` (one atomic load first): while no
    /// drainer is active the channel is the only queue. When it is full the
    /// item moves to the overflow instead, so the frame reader keeps serving
    /// the other sessions of the connection; the memory bound stays the
    /// global [`QueueBudget`], which was charged before this call.
    fn deliver(&self, item: Inbound) {
        if !self.overflow.active.load(Ordering::Acquire) {
            match self.tx.try_send(item) {
                Ok(()) | Err(mpsc::error::TrySendError::Closed(_)) => return,
                Err(mpsc::error::TrySendError::Full(item)) => self.enqueue(item),
            }
            return;
        }
        self.enqueue(item);
    }

    /// Delivers the session's final `End` behind every queued delivery.
    ///
    /// A channel that is full simply loses the flag (the receiver still sees
    /// EOF once the senders drop), but an `End` may never overtake overflowed
    /// data: that would make the receiver treat later data as post-EOF.
    fn deliver_end(&self, error: bool) {
        let mut state = self
            .overflow
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if state.draining {
            state.queued.push_back(Inbound::End { error });
            return;
        }
        drop(state);
        let _ = self.tx.try_send(Inbound::End { error });
    }

    /// Appends to the overflow, starting its drainer on the first item.
    fn enqueue(&self, item: Inbound) {
        let spawn = {
            let mut state = self
                .overflow
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            state.queued.push_back(item);
            if state.draining {
                false
            } else {
                state.draining = true;
                self.overflow.active.store(true, Ordering::Release);
                true
            }
        };
        if spawn {
            self.spawn_drainer();
        }
    }

    fn spawn_drainer(&self) {
        // Outside a runtime (network-change invalidation from a JNI thread)
        // nothing could run the drainer; the queue is dropped with the
        // connection and its budget permits with it.
        if tokio::runtime::Handle::try_current().is_err() {
            return;
        }
        let overflow = Arc::clone(&self.overflow);
        let tx = self.tx.clone();
        tokio::spawn(async move { overflow.drain(tx).await });
    }
}

/// Overflow of one session whose channel is full.
///
/// The frame reader is the only consumer of the physical connection: parking
/// it on one slow stream stops every other stream (head-of-line blocking).
/// Items that do not fit the channel wait here instead, charged to the global
/// [`QueueBudget`] that bounds them, and one drainer task feeds them into the
/// channel in FIFO order. While the drainer runs every new delivery joins the
/// queue, so a session's order is "channel, then overflow" and never
/// interleaved.
struct SessionOverflow {
    /// Fast-path hint: `true` while a drainer may still hold deliveries.
    ///
    /// Cleared by the drainer only after its last send completed and it saw
    /// the queue empty under `state`, so a reader that sees `false` and
    /// `try_send`s directly is ordered after every overflowed delivery.
    active: AtomicBool,
    state: StdMutex<OverflowState>,
}

impl Default for SessionOverflow {
    fn default() -> Self {
        Self {
            active: AtomicBool::new(false),
            state: StdMutex::new(OverflowState::default()),
        }
    }
}

#[derive(Default)]
struct OverflowState {
    queued: VecDeque<Inbound>,
    /// Mirrors `active` under the lock; only transitions here decide who
    /// owns the queue.
    draining: bool,
}

impl SessionOverflow {
    /// Feeds the queue into `tx` until it is empty, then gives the fast path
    /// back. Fails out (and drops the queue, releasing its permits) when the
    /// receiver is gone.
    async fn drain(self: Arc<Self>, tx: mpsc::Sender<Inbound>) {
        loop {
            let item = {
                let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
                match state.queued.pop_front() {
                    Some(item) => item,
                    None => {
                        state.draining = false;
                        self.active.store(false, Ordering::Release);
                        return;
                    }
                }
            };
            if tx.send(item).await.is_err() {
                let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
                state.queued.clear();
                state.draining = false;
                self.active.store(false, Ordering::Release);
                return;
            }
        }
    }
}

/// What the frame reader delivers to one stream.
///
/// `Data` carries the delivery's [`QueuePermit`]: the bytes stay charged to
/// the global budget while the value sits in a session channel or a stream's
/// read buffer, and are freed when the receiving side drops it.
enum Inbound {
    Data(Bytes, QueuePermit),
    End { error: bool },
}

/// Fast hasher for the `u16` session table: SipHash is wasted on a small
/// integer key that is looked up for every inbound frame.
#[derive(Default)]
struct FastHasher(u64);

impl FastHasher {
    fn add(&mut self, value: u64) {
        self.0 = (self.0.rotate_left(5) ^ value).wrapping_mul(0x517c_c1b7_2722_0a95);
    }
}

impl Hasher for FastHasher {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.add(u64::from(byte));
        }
    }

    fn write_u16(&mut self, value: u16) {
        self.add(u64::from(value));
    }

    fn write_u32(&mut self, value: u32) {
        self.add(u64::from(value));
    }

    fn write_u64(&mut self, value: u64) {
        self.add(value);
    }

    fn write_usize(&mut self, value: usize) {
        self.add(value as u64);
    }
}

/// One shard of the session table.
type SessionMap = HashMap<u16, SessionEntry, BuildHasherDefault<FastHasher>>;

fn lock_sessions(shard: &StdMutex<SessionMap>) -> std::sync::MutexGuard<'_, SessionMap> {
    shard
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// State shared by every stream of one physical connection.
struct Shared {
    /// Process-wide inbound queue budget shared by every connection; the
    /// reader acquires from it before enqueueing a delivery.
    budget: Arc<QueueBudget>,
    capacity: usize,
    writer: SelectedWriter,
    /// Sharded by session id; locks are `std` and never held across an
    /// await, so the frame reader's per-frame lookup is a short sync
    /// critical section instead of an async mutex round-trip.
    sessions: Vec<StdMutex<SessionMap>>,
    /// XUDP pool: datagram boundaries must survive dispatch, so the
    /// reader never coalesces frames there.
    packet: bool,
    next_id: AtomicU16,
    active: ActiveSessions,
    closed: AtomicBool,
    close_notify: Notify,
    activity: Notify,
    generation: AtomicU64,
    idle: Duration,
}

impl Shared {
    fn session_shard(&self, id: u16) -> &StdMutex<SessionMap> {
        &self.sessions[usize::from(id) % SESSION_SHARDS]
    }

    /// Delivery handle of `id`, if registered. The hot reader path.
    fn session_sink(&self, id: u16) -> Option<SessionSink> {
        lock_sessions(self.session_shard(id))
            .get(&id)
            .map(|entry| entry.sink.clone())
    }

    /// Removes `id` and returns its entry.
    fn take_session(&self, id: u16) -> Option<SessionEntry> {
        lock_sessions(self.session_shard(id)).remove(&id)
    }

    /// Drains every shard; used once on close.
    fn drain_sessions(&self) -> Vec<SessionEntry> {
        let mut entries = Vec::new();
        for shard in &self.sessions {
            entries.extend(lock_sessions(shard).drain().map(|(_, entry)| entry));
        }
        entries
    }

    /// Marks the connection closed, ends every stream and half-closes the
    /// physical writer.
    async fn close(&self, error: Option<io::Error>) {
        if self.begin_close(error.is_some()) {
            self.writer.close().await;
        }
    }

    /// Synchronous part of [`Self::close`]: flips the closed flag, wakes
    /// waiters and ends every stream now; the writer half-close stays
    /// async (see the caller). Returns whether this call won the close.
    /// Used by pool invalidation (T225), which runs outside a runtime.
    fn begin_close(&self, failed: bool) -> bool {
        if self.closed.swap(true, Ordering::AcqRel) {
            return false;
        }
        self.close_notify.notify_waiters();
        let entries = self.drain_sessions();
        self.active.close_all();
        for entry in entries {
            // A full queue means the stream is not reading; dropping the
            // sender gives it EOF after the queued data instead of stalling
            // every other stream. An overflowed session gets the flag behind
            // its queued data instead (never before it).
            entry.sink.deliver_end(failed);
        }
        true
    }

    /// Removes `id`; returns whether it was still registered.
    fn unregister(&self, id: u16) -> bool {
        let removed = self.take_session(id).is_some();
        if removed {
            self.active.release();
            self.generation.fetch_add(1, Ordering::AcqRel);
        }
        self.activity.notify_one();
        removed
    }
}

/// One parsed frame inside a reader chunk; `None` from [`parse_frame`]
/// means the chunk ends mid-frame and more bytes are needed.
struct ParsedFrame {
    meta: FrameMeta,
    /// Payload slice relative to the chunk start ([`parse_frame`] is
    /// called on `chunk[pos..]`, so callers add their cursor back).
    payload: Option<Range<usize>>,
    total_len: usize,
}

/// Parses one frame from the front of `buf` without allocating.
///
/// Validation matches the old header reader exactly: metadata length is
/// checked as soon as its two bytes are present (shorter than the session
/// header and over the 512-byte limit are rejected even if the rest of
/// the frame has not arrived), and the status must be known. A payload is
/// present only for `New`/`Keep` with the Data option, as before; other
/// statuses never carry one on this path.
fn parse_frame(buf: &[u8]) -> io::Result<Option<ParsedFrame>> {
    if buf.len() < 2 {
        return Ok(None);
    }
    let meta_len = usize::from(u16::from_be_bytes([buf[0], buf[1]]));
    if meta_len < 4 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "mux metadata shorter than a session header",
        ));
    }
    if meta_len > MAX_METADATA {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "mux metadata too large",
        ));
    }
    if buf.len() < 2 + meta_len {
        return Ok(None);
    }
    let session_id = u16::from_be_bytes([buf[2], buf[3]]);
    let status = buf[4];
    if !(STATUS_NEW..=STATUS_KEEPALIVE).contains(&status) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unknown mux session status",
        ));
    }
    let option = buf[5];
    let carries_data = option & OPTION_DATA != 0;
    let mut total_len = 2 + meta_len;
    let mut payload = None;
    if carries_data && (status == STATUS_NEW || status == STATUS_KEEP) {
        if buf.len() < total_len + 2 {
            return Ok(None);
        }
        let len = usize::from(u16::from_be_bytes([buf[total_len], buf[total_len + 1]]));
        total_len += 2;
        if buf.len() < total_len + len {
            return Ok(None);
        }
        payload = Some(total_len..total_len + len);
        total_len += len;
    }
    Ok(Some(ParsedFrame {
        meta: FrameMeta::new(session_id, status, option),
        payload,
        total_len,
    }))
}

/// Whether `buf` holds a complete metadata block of a `Keep`/Data frame
/// whose payload is still missing. Used only to classify a mid-frame EOF
/// the way the old per-field reader did: a truncated `Keep` payload is an
/// error close, anything shorter is a clean one.
fn is_keep_data_pending(buf: &[u8]) -> bool {
    if buf.len() < 6 {
        return false;
    }
    let meta_len = usize::from(u16::from_be_bytes([buf[0], buf[1]]));
    if buf.len() < 2 + meta_len || !(4..=MAX_METADATA).contains(&meta_len) {
        return false;
    }
    buf[4] == STATUS_KEEP && buf[5] & OPTION_DATA != 0
}

/// Accumulates consecutive payloads of one stream session into a single
/// queue delivery.
///
/// A lone payload stays a zero-copy `Bytes` slice of the reader chunk;
/// only a run of 2+ frames is copied once into `merged` (capacity kept
/// across runs) to save one channel send and wakeup per frame. Packet
/// (XUDP) connections never coalesce: each frame is one datagram.
struct PendingRun {
    session: u16,
    sink: Option<SessionSink>,
    resolved: bool,
    first: Option<Bytes>,
    merged: BytesMut,
    frames: usize,
    bytes: usize,
    coalesce: bool,
    /// Global inbound budget charged per flush (see [`QueueBudget`]).
    budget: Arc<QueueBudget>,
}

impl PendingRun {
    fn new(coalesce: bool, budget: Arc<QueueBudget>) -> Self {
        Self {
            session: 0,
            sink: None,
            resolved: false,
            first: None,
            merged: BytesMut::new(),
            frames: 0,
            bytes: 0,
            coalesce,
            budget,
        }
    }

    fn pending_for(&self, session: u16) -> bool {
        self.frames > 0 && self.resolved && self.session == session
    }

    /// Delivers the accumulated payload, if any. `keep_tx` retains the
    /// resolved sender for the next frame of a size-triggered flush
    /// inside one burst; any other flush re-resolves on the next payload.
    async fn flush(&mut self, keep_tx: bool) {
        if self.frames == 0 {
            if !keep_tx {
                self.sink = None;
                self.resolved = false;
            }
            return;
        }
        let payload = if self.frames == 1 {
            self.first.take().expect("one payload held separately")
        } else {
            // Hand the run out as one Bytes and keep the tail capacity for
            // the next run: `split_to` gives the payload an exact-size
            // buffer, while the old copy paid a second allocation and a full
            // memcpy per coalesced run.
            let len = self.merged.len();
            self.merged.split_to(len).freeze()
        };
        self.frames = 0;
        self.bytes = 0;
        let sink = if keep_tx {
            self.sink.clone()
        } else {
            self.sink.take()
        };
        if !keep_tx {
            self.resolved = false;
        }
        if let Some(sink) = sink {
            // Charge the global budget before enqueueing; the await is the
            // backpressure point — while it waits, this reader does not read
            // more from the physical connection. The permit moves with the
            // delivery and is released by the receiving stream. The delivery
            // itself never waits on one session's queue: a slow stream
            // overflows into its budget-charged queue instead of parking the
            // reader of every other stream. The floor keeps a zero-length
            // (or tiny) delivery from being free: its envelope is not.
            let charged = payload.len().max(MIN_DELIVERY_CHARGE);
            let permit = self.budget.acquire(charged).await;
            sink.deliver(Inbound::Data(payload, permit));
        }
    }

    /// Adds one payload, flushing the previous run on a session change.
    async fn push(&mut self, shared: &Shared, session: u16, payload: Bytes) {
        if self.frames > 0 && session != self.session {
            self.flush(false).await;
        }
        if !self.resolved || session != self.session {
            self.sink = shared.session_sink(session);
            self.session = session;
            self.resolved = true;
        }
        if self.sink.is_none() {
            return; // unknown session: payload dropped, as before
        }
        self.bytes += payload.len();
        if self.frames == 0 {
            self.first = Some(payload);
        } else {
            if self.frames == 1
                && let Some(first) = self.first.take()
            {
                self.merged.extend_from_slice(&first);
            }
            self.merged.extend_from_slice(&payload);
        }
        self.frames += 1;
        if !self.coalesce || self.frames >= RUN_MAX_FRAMES || self.bytes >= RUN_MAX_BYTES {
            self.flush(self.coalesce).await;
        }
    }
}

/// Reads frames until the physical connection ends.
///
/// One physical read fills a 64 KiB chunk and every complete frame in it
/// is parsed from slices (payloads are `Bytes::slice` of the chunk, no
/// per-frame allocation, no per-field awaits). A frame split by the
/// chunk boundary is reassembled by copying only the partial tail and
/// appending the next read; the reassembled buffer then becomes the
/// chunk. The pending run is flushed before every blocking fill, so a
/// quiet stream never waits for the next frame to see its data.
async fn run_reader(shared: Arc<Shared>, mut reader: ReadHalf<BoxedStream>) {
    let mut run = PendingRun::new(!shared.packet, Arc::clone(&shared.budget));
    let mut chunk: Bytes = Bytes::new();
    let mut pos = 0usize;
    loop {
        loop {
            match parse_frame(&chunk[pos..]) {
                Ok(Some(frame)) => {
                    let payload = frame
                        .payload
                        .map(|range| chunk.slice(pos + range.start..pos + range.end));
                    pos += frame.total_len;
                    match frame.meta.status {
                        STATUS_NEW => {
                            // Reverse mux: not used by this client, the
                            // payload (already consumed) is dropped.
                        }
                        STATUS_KEEP => {
                            if let Some(payload) = payload {
                                run.push(&shared, frame.meta.session_id, payload).await;
                            }
                        }
                        STATUS_END => {
                            if run.pending_for(frame.meta.session_id) {
                                run.flush(false).await;
                            }
                            if let Some(entry) = shared.take_session(frame.meta.session_id) {
                                shared.active.release();
                                shared.generation.fetch_add(1, Ordering::AcqRel);
                                // The idle timer resets on session changes;
                                // it has nothing to do with payload movement.
                                shared.activity.notify_one();
                                entry
                                    .sink
                                    .deliver_end(frame.meta.option & OPTION_ERROR != 0);
                            }
                        }
                        STATUS_KEEPALIVE => {}
                        _ => unreachable!("parse_frame validates the status"),
                    }
                }
                Ok(None) => break,
                Err(err) => {
                    run.flush(false).await;
                    shared.close(Some(err)).await;
                    return;
                }
            }
        }

        // Chunk exhausted or ending mid-frame: deliver what we hold
        // before blocking on the next fill.
        run.flush(false).await;

        if pos < chunk.len() {
            // Straddled frame: copy the partial tail once and append
            // reads until the frame parses whole.
            let mut assembled = BytesMut::with_capacity(READ_CHUNK);
            assembled.extend_from_slice(&chunk[pos..]);
            pos = 0;
            loop {
                match parse_frame(&assembled) {
                    Ok(Some(_)) => {
                        chunk = assembled.freeze();
                        break;
                    }
                    Ok(None) => match reader.read_buf(&mut assembled).await {
                        Ok(0) => {
                            let error = is_keep_data_pending(&assembled);
                            shared
                                .close(error.then(|| {
                                    io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "mux frame truncated",
                                    )
                                }))
                                .await;
                            return;
                        }
                        Ok(_) => {}
                        Err(err) => {
                            if is_keep_data_pending(&assembled) {
                                shared.close(Some(err)).await;
                            } else {
                                let clean = err.kind() == io::ErrorKind::UnexpectedEof
                                    || err.kind() == io::ErrorKind::ConnectionReset;
                                shared.close((!clean).then_some(err)).await;
                            }
                            return;
                        }
                    },
                    Err(err) => {
                        shared.close(Some(err)).await;
                        return;
                    }
                }
            }
        } else {
            let mut fresh = BytesMut::with_capacity(READ_CHUNK);
            match reader.read_buf(&mut fresh).await {
                Ok(0) => {
                    shared.close(None).await;
                    return;
                }
                Ok(_) => {
                    chunk = fresh.freeze();
                    pos = 0;
                }
                Err(err) => {
                    let clean = err.kind() == io::ErrorKind::UnexpectedEof
                        || err.kind() == io::ErrorKind::ConnectionReset;
                    shared.close((!clean).then_some(err)).await;
                    return;
                }
            }
        }
    }
}

/// Closes an idle connection with no open streams, like Xray's 16 s client
/// timer.
async fn run_idle(shared: Arc<Shared>) {
    loop {
        let generation = shared.generation.load(Ordering::Acquire);
        tokio::select! {
            _ = shared.close_notify.notified() => return,
            _ = shared.activity.notified() => {}
            _ = tokio::time::sleep(shared.idle) => {
                if shared.generation.load(Ordering::Acquire) == generation
                    && shared.active.get() == 0
                {
                    shared.close(None).await;
                    return;
                }
            }
        }
    }
}

/// A multiplexed byte stream.
pub struct MuxStream {
    shared: Arc<Shared>,
    id: u16,
    target: Target,
    state: Arc<StreamState>,
    rx: mpsc::Receiver<Inbound>,
    read_buf: Bytes,
    /// Budget charge of `read_buf`; freed once the buffer is fully drained
    /// (or replaced), matching the bytes this stream still holds.
    read_permit: Option<QueuePermit>,
    remote_end: bool,
    new_future: Option<Pin<Box<dyn Future<Output = io::Result<()>> + Send>>>,
    write_future: Option<Pin<Box<dyn Future<Output = io::Result<usize>> + Send>>>,
    flush_future: Option<Pin<Box<dyn Future<Output = io::Result<()>> + Send>>>,
    shutdown_future: Option<Pin<Box<dyn Future<Output = io::Result<()>> + Send>>>,
}

impl MuxStream {
    fn new(opened: OpenedSession, target: Target) -> Self {
        Self {
            shared: opened.shared,
            id: opened.id,
            target,
            state: opened.state,
            rx: opened.rx,
            read_buf: Bytes::new(),
            read_permit: None,
            remote_end: false,
            new_future: None,
            write_future: None,
            flush_future: None,
            shutdown_future: None,
        }
    }

    fn ensure_new(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.state.first_sent() {
            return Poll::Ready(Ok(()));
        }
        let future = self.new_future.get_or_insert_with(|| {
            Box::pin(send_new(
                Arc::clone(&self.shared),
                self.id,
                self.target.clone(),
                Arc::clone(&self.state),
            ))
        });
        match future.as_mut().poll(cx) {
            Poll::Ready(result) => {
                self.new_future = None;
                Poll::Ready(result)
            }
            Poll::Pending => Poll::Pending,
        }
    }

    /// Drives a pending write future to completion and reports how many
    /// caller bytes it consumed; `None` means there was nothing pending.
    ///
    /// The count must be handed back to `poll_write`: the future already
    /// wrote that data, and framing the same buffer again would duplicate it
    /// on the wire.
    fn poll_pending_write(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Option<usize>>> {
        let Some(future) = self.write_future.as_mut() else {
            return Poll::Ready(Ok(None));
        };
        match future.as_mut().poll(cx) {
            Poll::Ready(result) => {
                self.write_future = None;
                Poll::Ready(result.map(Some))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncRead for MuxStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            if !this.read_buf.is_empty() {
                let len = buf.remaining().min(this.read_buf.len());
                buf.put_slice(&this.read_buf[..len]);
                // Advancing the handle avoids the refcount pair a
                // `split_to` per read paid for a slice that is dropped
                // immediately anyway.
                this.read_buf.advance(len);
                if this.read_buf.is_empty() {
                    // Fully handed to the caller: free the budget charge.
                    this.read_permit = None;
                }
                return Poll::Ready(Ok(()));
            }
            if this.remote_end {
                return Poll::Ready(Ok(()));
            }
            // Server-speaks-first protocols need the New frame before the
            // server knows the target and can answer.
            ready!(this.ensure_new(cx))?;
            match this.rx.poll_recv(cx) {
                Poll::Ready(Some(Inbound::Data(data, permit))) => {
                    this.read_buf = data;
                    this.read_permit = Some(permit);
                }
                Poll::Ready(Some(Inbound::End { error })) => {
                    this.remote_end = true;
                    if error {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::ConnectionReset,
                            "mux stream ended with an error",
                        )));
                    }
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(None) => {
                    this.remote_end = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for MuxStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if this.remote_end || this.state.ended() || this.shared.closed.load(Ordering::Acquire) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "mux stream is closed",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if let Some(written) = ready!(this.poll_pending_write(cx))? {
            return Poll::Ready(Ok(written));
        }
        if let Some(future) = this.flush_future.as_mut() {
            match future.as_mut().poll(cx) {
                Poll::Ready(result) => {
                    this.flush_future = None;
                    result?;
                }
                Poll::Pending => return Poll::Pending,
            }
        }
        if this.write_future.is_none() {
            let len = buf.len().min(STREAM_CHUNK * FRAMES_PER_TURN);
            let data = Bytes::copy_from_slice(&buf[..len]);
            this.write_future = Some(Box::pin(write_chunk(
                Arc::clone(&this.shared),
                this.id,
                this.target.clone(),
                Arc::clone(&this.state),
                data,
            )));
        }
        match this
            .write_future
            .as_mut()
            .expect("just set")
            .as_mut()
            .poll(cx)
        {
            Poll::Ready(result) => {
                this.write_future = None;
                Poll::Ready(result)
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        let _ = ready!(this.poll_pending_write(cx))?;
        if this.flush_future.is_none() {
            this.flush_future = Some(Box::pin(flush_writer(Arc::clone(&this.shared))));
        }
        match this
            .flush_future
            .as_mut()
            .expect("just set")
            .as_mut()
            .poll(cx)
        {
            Poll::Ready(result) => {
                this.flush_future = None;
                Poll::Ready(result)
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        let _ = ready!(this.poll_pending_write(cx))?;
        if this.state.ended() {
            return Poll::Ready(Ok(()));
        }
        if this.shutdown_future.is_none() {
            this.shutdown_future = Some(Box::pin(send_end(
                Arc::clone(&this.shared),
                this.id,
                Arc::clone(&this.state),
            )));
        }
        match this
            .shutdown_future
            .as_mut()
            .expect("just set")
            .as_mut()
            .poll(cx)
        {
            Poll::Ready(result) => {
                this.shutdown_future = None;
                Poll::Ready(result)
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl Drop for MuxStream {
    fn drop(&mut self) {
        close_stream(&self.shared, self.id, &self.state);
    }
}

/// UDP over Mux.Cool (XUDP): one mux session per datagram peer, each datagram
/// framed as a length-prefixed packet.
pub struct MuxUdpSession {
    /// `None` once [`UdpSession::take_halves`] moved the connection state into
    /// the halves; the husk then only reports that it was split.
    shared: Option<Arc<Shared>>,
    id: u16,
    target: Target,
    global_id: [u8; 8],
    state: Arc<StreamState>,
    /// `None` once the receive half took the deliveries.
    rx: Option<mpsc::Receiver<Inbound>>,
}

impl MuxUdpSession {
    fn new(opened: OpenedSession, target: Target) -> Self {
        let mut global_id = [0u8; 8];
        // Xray keys its server-side XUDP flow by this opaque id; a random one
        // per session keeps concurrent sessions from sharing a flow.
        let _ = getrandom::fill(&mut global_id);
        Self {
            shared: Some(opened.shared),
            id: opened.id,
            target,
            global_id,
            state: opened.state,
            rx: Some(opened.rx),
        }
    }
}

impl UdpSession for MuxUdpSession {
    fn send<'a>(
        &'a mut self,
        payload: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<(), OutboundError>> + Send + 'a>> {
        Box::pin(async move {
            let shared = self.shared.clone().ok_or_else(halves_taken)?;
            if shared.closed.load(Ordering::Acquire) {
                return Err(MuxError::Closed.into());
            }
            if payload.len() > usize::from(u16::MAX) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "UDP payload exceeds the mux packet length field",
                )
                .into());
            }
            let first = !self.state.first_sent.swap(true, Ordering::AcqRel);
            let target = FrameTarget {
                address: self.target.address.clone(),
                port: self.target.port,
                network: NETWORK_UDP,
                global_id: first.then_some(self.global_id),
            };
            let frame = OutFrame {
                session: self.id,
                status: if first { STATUS_NEW } else { STATUS_KEEP },
                option: OPTION_DATA,
                target: Some(target),
                payload: Bytes::copy_from_slice(payload),
            };
            shared.writer.write(&[frame]).await?;
            Ok(())
        })
    }

    /// Whole burst as one writer submission: one shard job, one encoded
    /// buffer, one physical write + flush for every datagram, instead of a
    /// channel round trip per datagram. Frame bytes are identical to sending
    /// the datagrams one by one (target on every frame, global id first only).
    fn send_batch<'a>(
        &'a mut self,
        payloads: &'a [Bytes],
    ) -> Pin<Box<dyn Future<Output = Result<(), OutboundError>> + Send + 'a>> {
        Box::pin(async move {
            let shared = self.shared.clone().ok_or_else(halves_taken)?;
            if shared.closed.load(Ordering::Acquire) {
                return Err(MuxError::Closed.into());
            }
            send_xudp_batch(
                &shared,
                self.id,
                &self.target,
                self.global_id,
                &self.state,
                payloads,
            )
            .await
        })
    }

    /// XUDP frames datagrams onto the shared carrier stream both ways, so the
    /// relay can run the send and the receive half in separate tasks: a send
    /// blocked on a full carrier socket no longer delays replies (the same
    /// split as VLESS UDP, T290).
    fn take_halves(&mut self) -> Option<(Box<dyn UdpSend>, Box<dyn UdpRecv>)> {
        let rx = self.rx.take()?;
        let shared = self.shared.take()?;
        Some((
            Box::new(MuxUdpSend {
                shared: Arc::clone(&shared),
                id: self.id,
                target: self.target.clone(),
                global_id: self.global_id,
                state: Arc::clone(&self.state),
            }),
            Box::new(MuxUdpRecv {
                rx,
                shared,
                id: self.id,
                state: Arc::clone(&self.state),
            }),
        ))
    }

    fn recv(&mut self) -> Pin<Box<dyn Future<Output = Result<Bytes, OutboundError>> + Send + '_>> {
        Box::pin(async move {
            match self.rx.as_mut().ok_or_else(halves_taken)?.recv().await {
                // The permit drops at the end of this arm: the budget covers
                // bytes queued inside mux, and the caller now owns `data`.
                Some(Inbound::Data(data, _permit)) => Ok(data),
                Some(Inbound::End { error }) => Err(xudp_end_error(error)),
                None => Err(MuxError::Closed.into()),
            }
        })
    }
}

impl Drop for MuxUdpSession {
    fn drop(&mut self) {
        // Once split, the receive half owns the close: it outlives the send
        // half in the relay and must unregister exactly once.
        if let Some(shared) = &self.shared {
            close_stream(shared, self.id, &self.state);
        }
    }
}

/// Send half of a split [`MuxUdpSession`].
struct MuxUdpSend {
    shared: Arc<Shared>,
    id: u16,
    target: Target,
    global_id: [u8; 8],
    state: Arc<StreamState>,
}

impl UdpSend for MuxUdpSend {
    fn send_batch<'a>(
        &'a mut self,
        payloads: &'a [Bytes],
    ) -> Pin<Box<dyn Future<Output = Result<(), OutboundError>> + Send + 'a>> {
        Box::pin(async move {
            if self.shared.closed.load(Ordering::Acquire) {
                return Err(MuxError::Closed.into());
            }
            send_xudp_batch(
                &self.shared,
                self.id,
                &self.target,
                self.global_id,
                &self.state,
                payloads,
            )
            .await
        })
    }
}

/// Receive half of a split [`MuxUdpSession`]; closes the mux session on drop.
struct MuxUdpRecv {
    rx: mpsc::Receiver<Inbound>,
    shared: Arc<Shared>,
    id: u16,
    state: Arc<StreamState>,
}

impl UdpRecv for MuxUdpRecv {
    fn recv(&mut self) -> Pin<Box<dyn Future<Output = Result<Bytes, OutboundError>> + Send + '_>> {
        Box::pin(async move {
            match self.rx.recv().await {
                Some(Inbound::Data(data, _permit)) => Ok(data),
                Some(Inbound::End { error }) => Err(xudp_end_error(error)),
                None => Err(MuxError::Closed.into()),
            }
        })
    }
}

impl Drop for MuxUdpRecv {
    fn drop(&mut self) {
        close_stream(&self.shared, self.id, &self.state);
    }
}

fn xudp_end_error(error: bool) -> OutboundError {
    if error {
        io::Error::new(
            io::ErrorKind::ConnectionReset,
            "mux UDP session ended with an error",
        )
        .into()
    } else {
        io::Error::new(io::ErrorKind::UnexpectedEof, "mux UDP session ended").into()
    }
}

/// Error of using the husk left after [`UdpSession::take_halves`].
fn halves_taken() -> OutboundError {
    io::Error::new(
        io::ErrorKind::BrokenPipe,
        "mux UDP session was split into halves",
    )
    .into()
}

/// Encodes one XUDP burst as mux frames and writes it in one submission.
async fn send_xudp_batch(
    shared: &Shared,
    id: u16,
    target: &Target,
    global_id: [u8; 8],
    state: &StreamState,
    payloads: &[Bytes],
) -> Result<(), OutboundError> {
    // Validate the whole burst before touching the wire: a batch must not
    // land half-written because its tail is oversize.
    if payloads.iter().any(|p| p.len() > usize::from(u16::MAX)) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "UDP payload exceeds the mux packet length field",
        )
        .into());
    }
    if payloads.is_empty() {
        return Ok(());
    }
    let first = !state.first_sent.swap(true, Ordering::AcqRel);
    let mut frames = Vec::with_capacity(payloads.len());
    for (index, payload) in payloads.iter().enumerate() {
        let frame_first = first && index == 0;
        frames.push(OutFrame {
            session: id,
            status: if frame_first { STATUS_NEW } else { STATUS_KEEP },
            option: OPTION_DATA,
            target: Some(FrameTarget {
                address: target.address.clone(),
                port: target.port,
                network: NETWORK_UDP,
                global_id: frame_first.then_some(global_id),
            }),
            // A refcount bump, not the copy `send(&[u8])` pays.
            payload: payload.clone(),
        });
    }
    shared.writer.write(&frames).await?;
    Ok(())
}

/// Unregisters a dropped stream and sends its `End` (best effort).
fn close_stream(shared: &Arc<Shared>, id: u16, state: &Arc<StreamState>) {
    // Free the pool slot synchronously: unregistering is a short lock/atomic
    // section without awaits, while the old spawned task added a scheduler
    // round trip to every closed stream before the slot was reusable.
    shared.unregister(id);
    let first = state.first_sent();
    let ended = state.ended();
    if tokio::runtime::Handle::try_current().is_ok() {
        if first && !ended {
            let shared = Arc::clone(shared);
            let state = Arc::clone(state);
            tokio::spawn(async move {
                let _ = send_end(shared, id, state).await;
            });
        }
    } else {
        // No runtime: the connection is being torn down with the runtime, so
        // there is nobody left to send End to.
        shared.closed.store(true, Ordering::Release);
    }
}

/// Sends one `New` frame without payload (read-before-write case).
async fn send_new(
    shared: Arc<Shared>,
    id: u16,
    target: Target,
    state: Arc<StreamState>,
) -> io::Result<()> {
    if shared.closed.load(Ordering::Acquire) {
        return Err(closed_error());
    }
    if state.first_sent.swap(true, Ordering::AcqRel) {
        return Ok(());
    }
    let target = FrameTarget {
        address: target.address,
        port: target.port,
        network: NETWORK_TCP,
        global_id: None,
    };
    shared.writer.write(&[OutFrame::new(id, target)]).await
}

/// Writes up to four data frames of one stream under the writer lock.
async fn write_chunk(
    shared: Arc<Shared>,
    id: u16,
    target: Target,
    state: Arc<StreamState>,
    data: Bytes,
) -> io::Result<usize> {
    if shared.closed.load(Ordering::Acquire) {
        return Err(closed_error());
    }
    let mut frames = Vec::with_capacity(FRAMES_PER_TURN);
    let mut offset = 0;
    for frame in 0..FRAMES_PER_TURN {
        if offset >= data.len() {
            break;
        }
        let len = STREAM_CHUNK.min(data.len() - offset);
        let new = frame == 0 && !state.first_sent.swap(true, Ordering::AcqRel);
        let payload = data.slice(offset..offset + len);
        frames.push(if new {
            OutFrame::data_new(
                id,
                FrameTarget {
                    address: target.address.clone(),
                    port: target.port,
                    network: NETWORK_TCP,
                    global_id: None,
                },
                payload,
            )
        } else {
            OutFrame::data(id, payload)
        });
        offset += len;
    }
    shared.writer.write(&frames).await?;
    Ok(offset)
}

/// Sends `End` for one stream (idempotent through `state.ended`).
async fn send_end(shared: Arc<Shared>, id: u16, state: Arc<StreamState>) -> io::Result<()> {
    if shared.closed.load(Ordering::Acquire) {
        return Ok(());
    }
    if state.ended.swap(true, Ordering::AcqRel) {
        return Ok(());
    }
    shared.writer.write(&[OutFrame::end(id)]).await
}

async fn flush_writer(shared: Arc<Shared>) -> io::Result<()> {
    shared.writer.flush().await
}

fn closed_error() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "mux connection is closed")
}

/// Pool of mux connections for one traffic kind (streams or datagrams).
struct Pool {
    carrier: Arc<dyn MuxCarrier>,
    options: MuxOptions,
    packet: bool,
    /// Budget shared with every connection this pool dials (and, for
    /// `MuxOutbound`, with the other pool).
    budget: Arc<QueueBudget>,
    state: Mutex<PoolState>,
    /// Network-change generation (T225): bumped by `invalidate`; workers
    /// dialed under an older generation are closed at the next `open`.
    generation: AtomicU64,
}

/// Pooled connections and the network-change generation.
///
/// Lock order (T304): `Pool::state` is an async mutex taken before any
/// session shard lock (`Shared::sessions`, std) or writer shard queue; the
/// reverse order does not exist. The frame reader only takes one session
/// shard at a time, the writer tasks never touch `PoolState`, and
/// [`Pool::invalidate`] uses `try_lock` precisely so it cannot wait for a
/// dial that waits for it. [`Pool::open`] holds `state` across the carrier
/// dial, so nothing reachable from `open_carrier` may call back into the
/// same pool: no cycle is known, and this ordering argument is what keeps
/// it that way.
#[derive(Default)]
struct PoolState {
    workers: Vec<Arc<MuxSession>>,
    generation: u64,
}

/// Closes drained workers: the synchronous half now, the writer
/// half-close spawned when a runtime is available (rebind can run on a
/// JNI thread outside the tunnel runtime; the writer task then ends
/// when the last `Shared` reference drops).
fn close_workers(workers: &[Arc<MuxSession>]) {
    for worker in workers {
        if worker.shared.begin_close(true) {
            let shared = Arc::clone(&worker.shared);
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    shared.writer.close().await;
                });
            }
        }
    }
}

impl Pool {
    fn new(
        carrier: Arc<dyn MuxCarrier>,
        options: MuxOptions,
        packet: bool,
        budget: Arc<QueueBudget>,
    ) -> Self {
        Self {
            carrier,
            options,
            packet,
            budget,
            state: Mutex::new(PoolState::default()),
            generation: AtomicU64::new(0),
        }
    }

    /// Network-change invalidation (T225): bumps the pool generation
    /// and, when the lock is free, closes every pooled connection now
    /// (streams get an immediate error instead of hanging on a dead
    /// path). Under contention the bump alone suffices: the next
    /// `open` drains the stale generation. Returns connections closed
    /// synchronously.
    fn invalidate(&self) -> usize {
        let generation = self.generation.fetch_add(1, Ordering::AcqRel) + 1;
        match self.state.try_lock() {
            Ok(mut state) => {
                state.generation = generation;
                let workers: Vec<Arc<MuxSession>> = std::mem::take(&mut state.workers);
                let closed = workers.len();
                drop(state);
                close_workers(&workers);
                closed
            }
            Err(_) => 0,
        }
    }

    fn capacity(&self) -> usize {
        let configured = if self.packet && self.options.xudp_concurrency > 0 {
            self.options.xudp_concurrency
        } else {
            self.options.concurrency
        };
        usize::from(configured.max(1))
    }

    /// Opens a session on a connection with capacity, dialing one when every
    /// connection is full.
    async fn open(&self) -> Result<OpenedSession, OutboundError> {
        let mut state = self.state.lock().await;
        let generation = self.generation.load(Ordering::Acquire);
        if state.generation != generation {
            // A network-change invalidation ran while the lock was busy:
            // every pooled connection belongs to the dead path.
            state.generation = generation;
            let stale: Vec<Arc<MuxSession>> = std::mem::take(&mut state.workers);
            drop(state);
            close_workers(&stale);
            state = self.state.lock().await;
        }
        state.workers.retain(|worker| !worker.is_closed());
        for worker in &state.workers {
            if let Some(opened) = worker.try_open().await? {
                return Ok(opened);
            }
        }
        let carrier = self.carrier.open_carrier().await?;
        let worker = Arc::new(MuxSession::start(
            carrier,
            self.options,
            self.capacity(),
            self.packet,
            Arc::clone(&self.budget),
        ));
        let opened = worker.try_open().await?.ok_or(MuxError::Exhausted)?;
        state.workers.push(worker);
        Ok(opened)
    }

    #[cfg(test)]
    async fn send_keepalive(&self) -> Result<(), OutboundError> {
        let state = self.state.lock().await;
        for worker in &state.workers {
            worker.send_keepalive().await?;
        }
        Ok(())
    }
}

/// Decoded frame header.
struct FrameMeta {
    session_id: u16,
    status: u8,
    option: u8,
}

impl FrameMeta {
    fn new(session_id: u16, status: u8, option: u8) -> Self {
        Self {
            session_id,
            status,
            option,
        }
    }
}

/// Reads one frame header. Test helper: the production reader parses
/// frames from chunk slices via [`parse_frame`] instead.
#[cfg(test)]
async fn read_meta<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<FrameMeta> {
    let len = reader.read_u16().await?;
    let len = usize::from(len);
    if len < 4 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "mux metadata shorter than a session header",
        ));
    }
    if len > MAX_METADATA {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "mux metadata too large",
        ));
    }
    // Metadata is at most MAX_METADATA bytes: keep it on the stack instead of
    // allocating a Vec for every received frame.
    let mut meta = [0u8; MAX_METADATA];
    reader.read_exact(&mut meta[..len]).await?;
    let session_id = u16::from_be_bytes([meta[0], meta[1]]);
    let status = meta[2];
    if !(STATUS_NEW..=STATUS_KEEPALIVE).contains(&status) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unknown mux session status",
        ));
    }
    Ok(FrameMeta::new(session_id, status, meta[3]))
}

/// Reads one length-prefixed frame payload. Test helper, see [`read_meta`].
#[cfg(test)]
async fn read_payload<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<Bytes> {
    let len = usize::from(reader.read_u16().await?);
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload).await?;
    Ok(Bytes::from(payload))
}

#[cfg(test)]
pub(crate) mod tests;

#[cfg(test)]
mod interop;

#[cfg(test)]
mod loopback;
