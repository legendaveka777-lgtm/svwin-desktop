//! VLESS outbound over TCP or TLS (design §3.1, §4.2).

use std::future::Future;
use std::io;
use std::io::IoSlice;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker, ready};
use std::time::{Duration, Instant};

use bytes::{Buf, BufMut, Bytes, BytesMut};
use svwin_proto::config::{
    Endpoint, FinalMask, Flow, GrpcOptions, HttpOptions, TransportKind, XhttpMode,
};
use svwin_proto::vless::{VLESS_VERSION, VlessCommand, VlessError};
use svwin_transport::reality::{
    DEFAULT_REALITY_TIMEOUT, DownlinkSplice, RealityClientOptions, RealityStream,
    clear_hello_template_cache, connect_reality, connect_reality_x25519,
};
#[cfg(test)]
use svwin_transport::reality::{connect_reality_with_roots, connect_reality_x25519_with_roots};
use svwin_transport::tls::{TlsClientOptions, TlsError, connect_tls, connect_tls_no_resumption};
#[cfg(test)]
use svwin_transport::tls::{connect_tls_with_roots, connect_tls_with_roots_no_resumption};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use uuid::Uuid;

use super::preconnect::{PreconnectOptions, PreconnectPool, PreconnectStats, ReadyTunnel};
use super::{
    BoxedStream, DialStrategy, OpenUdpFuture, Outbound, OutboundError, SharedProtector, Target,
    UdpRecv, UdpSend, UdpSession,
};
use vision::{VisionPadder, VisionUnpadder};

pub mod encoding;
pub mod encryption;
mod vision;

use self::encryption::ClientInstance;

/// Default deadline for TCP connect, TLS handshake and the VLESS exchange.
///
/// Xray caps only the TCP dial (16 s) and lets the handshake run: VLESS
/// encryption servers may dribble their padding over tens of seconds by
/// design. A 10 s total cap failed servers Xray connected to, so this stays
/// generous while still bounding a dead peer.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(60);

/// Deadline of one speculative background dial for the preconnect pool.
///
/// Unlike a request dial, nobody waits on a refill: it is better to give up
/// and start a fresh attempt than to spend a pool slot on one blackholed TCP
/// connect. A lost SYN retransmits for tens of seconds (T363 measured 30.5 s
/// on the NL path while the socket sat in SYN-SENT), and with every slot
/// stuck the pool serves nothing until [`DEFAULT_CONNECT_TIMEOUT`] expires.
/// 15 s covers two retransmit rungs with margin and still bounds the freeze;
/// a server that needs longer loses only its speculative dials, and every
/// request keeps dialing normally.
pub const PRECONNECT_DIAL_TIMEOUT: Duration = Duration::from_secs(15);

/// One speculative background dial, bounded by [`PRECONNECT_DIAL_TIMEOUT`].
async fn refill_dial<F, T>(dial: F) -> Result<T, OutboundError>
where
    F: std::future::Future<Output = Result<T, OutboundError>>,
{
    match tokio::time::timeout(PRECONNECT_DIAL_TIMEOUT, dial).await {
        Ok(result) => result,
        Err(_) => Err(OutboundError::Timeout(PRECONNECT_DIAL_TIMEOUT)),
    }
}

/// Smallest handshake budget worth starting another attempt with.
///
/// Below this even a fast TCP dial + hello cannot finish, so the last error
/// is reported instead of spending the rest of the budget. 250 ms is the
/// connect stagger: a normal WAN round trip fits with margin, while the
/// handshake CPU itself is ~150 µs.
const MIN_REALITY_RETRY: Duration = Duration::from_millis(250);

/// Delay before a second TCP connect to the same endpoint is raced.
///
/// A single address gets no Happy Eyeballs race, so a lost SYN waits for the
/// kernel's retransmission timer (RTO, 1 s on Linux) before anything moves:
/// the measured connect p95 tail on the FI stand was 1.08-1.12 s against a
/// 62 ms RTT (T416). A second connect opens a fresh socket - a new source
/// port, hence a new ECMP hash and possibly a different path - and the first
/// success wins; the loser is dropped. 250 ms is the RFC 8305 stagger and far
/// above a normal WAN RTT, so the backup starts only when the first attempt
/// is actually late, never on a healthy path.
const HEDGE_DELAY: Duration = Duration::from_millis(250);

/// Longest a request waits for an in-flight preconnect dial before dialing
/// its own connection (T404 join, T450).
///
/// The wait only pays off when the joined dial finishes inside it: the dial
/// it replaces costs about two round trips (T416), so waiting several times
/// that is a loss whenever the dial is stuck - the request then pays the
/// wait *and* its own dial. One stagger (the same 250 ms the TCP attempts
/// use) is a few round trips on a WAN path: long enough to collect a healthy
/// refill that is already underway, short enough that a stuck refill costs a
/// fraction of the old one-second budget.
const PRECONNECT_JOIN_MAX: Duration = HEDGE_DELAY;

/// Life of one TCP connect attempt before it is abandoned for a fresh socket.
///
/// A connect that has not completed after this long is not making progress on
/// a live path: the SYN (and its kernel retransmits at 1 s, 3 s) were lost.
/// Keeping the socket alive only preserves an ever-growing RTO; a new socket
/// restarts at the initial 1 s RTO with a new source port (new ECMP hash).
/// 3 s covers two retransmission rungs and is 50x a normal WAN RTT, so a slow
/// but answering server still connects on its first attempt.
const DIAL_ATTEMPT_CAP: Duration = Duration::from_secs(3);

/// Upper bound on TCP connect attempts (sockets) per dial.
///
/// With [`HEDGE_DELAY`] staggering this covers 4.25 s with six chances. The
/// bound matters under overload: a dead server must not turn every request
/// into an unbounded SYN storm, and the caller's failover plan (or the one
/// retry of [`VlessOutbound::connect_with`]) is the next level of escalation.
const DIAL_MAX_ATTEMPTS: usize = 6;

/// Idle window of one transport handshake attempt (REALITY or TLS).
///
/// The handshake idle deadline is what keeps a slow server alive (any byte
/// resets it), while a silent peer is cut. 3 s is ten times a slow WAN RTT
/// and two RTO rungs: a peer that moved nothing for that long is stalled, and
/// a fresh connection has a better chance than waiting out the full 10 s
/// default - which alone exceeds an 8 s CONNECT timeout.
const HANDSHAKE_IDLE_CAP: Duration = Duration::from_secs(3);

/// Lower bound of the first handshake attempt's idle window when a retry is
/// still possible (T450).
///
/// A working handshake produces its first peer bytes after about one round
/// trip, so the window of the first draw is `max(this, 2 x the TCP connect
/// time of the same attempt)`, clamped to [`HANDSHAKE_IDLE_CAP`]: on a WAN
/// path a silent hello is cut after a few hundred ms instead of the full
/// three seconds, while on a slow path the window scales with the measured
/// round trip and a working handshake is not cut. The retry keeps the rest of
/// the budget (up to the full cap), so a genuinely slow server still gets its
/// long window on the second draw. Attempts stay sequential: a single-use TLS
/// ticket is never replayed concurrently. The TCP time is a local measurement
/// of this attempt, not client identity or configuration - the same
/// deterministic formula runs everywhere.
const HANDSHAKE_FIRST_IDLE: Duration = HEDGE_DELAY;

/// Handshake attempts per connect phase, each on a fresh TCP connection.
///
/// Two attempts of at most [`HANDSHAKE_IDLE_CAP`] keep a stalled handshake
/// under 6.3 s while a second draw still covers a per-connection stall
/// (overloaded free servers drop or park individual connections). A third
/// attempt would push the total past the 8 s CONNECT budget.
const HANDSHAKE_MAX_ATTEMPTS: usize = 2;

/// Static schedule of one bounded connect phase: attempts are started every
/// `stagger`, each attempt lives at most `attempt_cap`, at most `max_attempts`
/// are started and the phase never runs past `deadline`.
///
/// This is a deterministic policy of fixed constants - no environment
/// switches, no per-client adaptation. It replaces the two-attempt hedge of
/// T421 for the phases where one late attempt used to hide the whole budget:
/// a stuck TCP connect, a stuck REALITY handshake and a stuck TLS handshake
/// all get fresh sockets, while the healthy path still opens exactly one.
#[derive(Clone, Copy, Debug)]
struct AttemptSchedule {
    stagger: Duration,
    attempt_cap: Duration,
    max_attempts: usize,
    deadline: Duration,
}

impl AttemptSchedule {
    /// TCP dial schedule inside one `dial_timeout` budget.
    fn for_dial(dial_timeout: Duration) -> Self {
        let cap = DIAL_ATTEMPT_CAP
            .min(dial_timeout)
            .max(Duration::from_millis(1));
        Self {
            stagger: HEDGE_DELAY,
            attempt_cap: cap,
            max_attempts: DIAL_MAX_ATTEMPTS,
            deadline: dial_timeout.max(cap),
        }
    }
}

/// Runs `start()` on the schedule: the first attempt at once, the next ones
/// every `stagger`, each abandoned after `attempt_cap`, all of them gone at
/// the deadline. The first success wins and every loser is dropped (closing
/// its socket). A real failure is reported as soon as no attempt is left
/// running; a phase exhausted by caps or the deadline reports `exhausted()`.
async fn scheduled_attempts<T, E, F, Fut>(
    schedule: AttemptSchedule,
    exhausted: impl Fn() -> E,
    mut start: F,
) -> Result<T, E>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, E>> + Send,
{
    let began = tokio::time::Instant::now();
    let deadline = began + schedule.deadline;
    let mut attempts: Vec<(tokio::time::Instant, Pin<Box<Fut>>)> = Vec::new();
    let mut started = 0usize;
    let mut next_start = began;
    let mut last_error: Option<E> = None;
    // A real failure ends the schedule: like the two-attempt hedge, an error
    // is never a reason to start another attempt (that is the caller's retry
    // policy). Already started attempts are still awaited.
    let mut failed = false;
    let timer = tokio::time::sleep_until(next_start);
    tokio::pin!(timer);
    std::future::poll_fn(|cx| {
        loop {
            // Poll every live attempt: a success wins immediately, a real error
            // frees its slot and is remembered.
            let mut index = 0;
            while index < attempts.len() {
                match attempts[index].1.as_mut().poll(cx) {
                    Poll::Ready(Ok(value)) => return Poll::Ready(Ok(value)),
                    Poll::Ready(Err(error)) => {
                        attempts.swap_remove(index);
                        last_error = Some(error);
                        failed = true;
                    }
                    Poll::Pending => index += 1,
                }
            }
            let now = tokio::time::Instant::now();
            // Abandon attempts that outlived their cap (or the phase deadline):
            // their socket is closed and an old RTO is never waited out.
            let before = attempts.len();
            attempts.retain(|(started_at, _)| {
                now < deadline && now.duration_since(*started_at) < schedule.attempt_cap
            });
            if attempts.len() != before && last_error.is_none() {
                last_error = Some(exhausted());
            }
            // Start every attempt that is due.
            let mut started_any = false;
            while !failed && started < schedule.max_attempts && now >= next_start && now < deadline
            {
                attempts.push((now, Box::pin(start())));
                started += 1;
                started_any = true;
                next_start += schedule.stagger;
            }
            // Poll the fresh attempts in this same call: their first poll starts
            // the connect (and registers its timer), so a backup never waits for
            // the next scheduled event to begin.
            if started_any {
                continue;
            }
            if attempts.is_empty() {
                if let Some(error) = last_error.take() {
                    return Poll::Ready(Err(error));
                }
                if started >= schedule.max_attempts || now >= deadline {
                    return Poll::Ready(Err(exhausted()));
                }
            }
            // Sleep exactly until the next event: a start, a cap or the deadline.
            let mut next = deadline;
            if !failed && started < schedule.max_attempts {
                next = next.min(next_start);
            }
            for (started_at, _) in &attempts {
                next = next.min(*started_at + schedule.attempt_cap);
            }
            if now >= next {
                continue;
            }
            timer.as_mut().reset(next);
            match timer.as_mut().poll(cx) {
                Poll::Ready(()) => continue,
                Poll::Pending => return Poll::Pending,
            }
        }
    })
    .await
}

/// Transport security of a VLESS connection.
#[derive(Clone, Debug)]
pub enum VlessSecurity {
    /// Plain TCP.
    None,
    /// TLS 1.2/1.3 over TCP.
    Tls(TlsClientOptions),
    /// REALITY (TLS 1.3 with a REALITY-shaped ClientHello).
    Reality(RealityClientOptions),
    /// ShadowTLS v3: a TLS-looking layer that carries the VLESS stream
    /// (design §3.9).
    ShadowTls(super::shadowtls::ShadowTlsOptions),
}

/// What the caller guarantees about re-sending one proxied request.
///
/// A replayed 0-RTT ticket can fail on its first response record for two
/// reasons the client cannot tell apart: the server rejected the ticket (the
/// request was never processed), or the ticket was accepted and the first
/// record was corrupted or lost (the request may already have run). 0-RTT is
/// therefore **at-least-once**: a reported failure does not prove the request
/// was not executed. The retry decision belongs to the request, not to the
/// error class:
///
/// - [`Self::NonIdempotent`] (default): once request bytes were sent, a
///   0-RTT failure is returned to the caller and never retried.
/// - [`Self::Idempotent`]: the caller promises a retry has the same effect as
///   one send, so a rejected 0-RTT ticket may redial 1-RTT and replay the
///   request; duplicates on the wire collapse to one effect (at-most-once
///   outcome).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RequestSemantics {
    /// The request may have side effects (a CONNECT, an upload, a POST):
    /// never resend it after request bytes were sent.
    #[default]
    NonIdempotent,
    /// Re-sending the request is harmless (a read-only query, an
    /// application-level request id): a rejected 0-RTT ticket may retry.
    Idempotent,
}

/// VLESS outbound connector.
#[derive(Clone, Debug)]
pub struct VlessOutbound {
    uuid: Uuid,
    flow: Option<Flow>,
    /// Cached `(version | uuid | addons_len | addons)` header prefix (T176):
    /// depends only on `uuid` + `flow`, built once at construction.
    prefix: encoding::RequestPrefix,
    security: VlessSecurity,
    /// How the bytes reach the proxy: plain TCP (with `security` on top),
    /// mKCP, or an HTTP-shaped layer (WS, gRPC, HTTPUpgrade).
    transport: TransportKind,
    /// Extra camouflage around the raw TCP stream (`streamSettings.finalmask`),
    /// applied below TLS/REALITY exactly like Xray's socket-level masks.
    finalmask: FinalMask,
    /// Proxy server endpoint, set by the factory so [`Outbound::connect`] can
    /// dial without an extra argument.
    endpoint: Option<Endpoint>,
    /// Excludes the proxy connection from the VPN tunnel.
    protector: SharedProtector,
    /// Address families kept when dialing the server (`sockopt.domainStrategy`).
    domain_strategy: DialStrategy,
    /// Happy Eyeballs policy for the server dial (`sockopt.happyEyeballs`).
    happy_eyeballs: super::HappyEyeballs,
    /// TCP connect deadline of the server dial (`sockopt.dialTimeout`, T365):
    /// bounds a silent server's SYN without touching the session deadline.
    dial_timeout: Duration,
    /// Learned REALITY hello shape of this endpoint,
    /// [`RealityShape`] as a `u8`: some servers negotiate
    /// X25519MLKEM768, cannot complete it with the placeholder ML-KEM share
    /// and need the X25519-only retry. Remembering the result avoids paying a
    /// failed handshake on every new flow.
    reality_shape: Arc<AtomicU8>,
    /// VLESS Encryption shared by every connection of this outbound.
    encryption: Option<Arc<ClientInstance>>,
    /// Pool of fully established tunnels for short-lived TCP streams
    /// (T191). `None` disables preconnecting; mux and UDP never use it.
    preconnect: Option<Arc<PreconnectPool>>,
    /// Live UDP sessions of this outbound (shared by clones). The auto
    /// preconnect gate pauses refill while any are active (T211).
    udp_active: Arc<AtomicUsize>,
    /// HTTP/2 connections shared by this outbound's XHTTP sessions.
    xhttp_pool: crate::transport::xhttp::H2Pool,
    /// Idle HTTP/1.1 connections shared by this outbound's XHTTP sessions
    /// (one session per connection at a time, reused sequentially).
    xhttp_h1_pool: crate::transport::xhttp::H1Pool,
    /// h2 connections shared by this outbound's gRPC streams (T353).
    grpc_pool: crate::transport::grpc::GrpcPool,
    /// Default retry policy of requests opened through this outbound (S4).
    request_semantics: RequestSemantics,
}

/// ClientHello shape a REALITY endpoint was last seen accepting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum RealityShape {
    /// No successful connection yet: try the hybrid hello first.
    Unknown = 0,
    /// The server completes the handshake with the hybrid key share.
    Hybrid = 1,
    /// The server rejected the hybrid share: use plain X25519.
    X25519Only = 2,
}

impl RealityShape {
    fn load(cell: &AtomicU8) -> Self {
        match cell.load(Ordering::Relaxed) {
            1 => Self::Hybrid,
            2 => Self::X25519Only,
            _ => Self::Unknown,
        }
    }

    fn store(self, cell: &AtomicU8) {
        cell.store(self as u8, Ordering::Relaxed);
    }

    /// Forgets `expected` after a failed attempt, unless another attempt has
    /// stored a newer shape in the meantime: a successful handshake must win
    /// over a stale failure.
    fn forget(cell: &AtomicU8, expected: Self) {
        let _ = cell.compare_exchange(
            expected as u8,
            Self::Unknown as u8,
            Ordering::Relaxed,
            Ordering::Relaxed,
        );
    }
}

impl VlessOutbound {
    /// Creates a connector that is not bound to a server endpoint.
    pub fn new(
        uuid: Uuid,
        flow: Option<Flow>,
        tls: Option<TlsClientOptions>,
        protector: SharedProtector,
    ) -> Self {
        Self::new_with_security(uuid, flow, security_from_tls(tls), protector)
    }

    /// Creates a connector bound to `endpoint`.
    pub fn new_with_endpoint(
        endpoint: Endpoint,
        uuid: Uuid,
        flow: Option<Flow>,
        tls: Option<TlsClientOptions>,
        protector: SharedProtector,
    ) -> Self {
        Self::new_with_endpoint_security(endpoint, uuid, flow, security_from_tls(tls), protector)
    }

    /// Creates a connector with an explicit transport security layer.
    pub fn new_with_security(
        uuid: Uuid,
        flow: Option<Flow>,
        security: VlessSecurity,
        protector: SharedProtector,
    ) -> Self {
        // A rebuilt outbound means new settings: drop the shaped-hello
        // templates so the next REALITY connection rebuilds its shape.
        if matches!(security, VlessSecurity::Reality(_)) {
            clear_hello_template_cache();
        }
        Self {
            prefix: encoding::RequestPrefix::new(uuid, flow),
            uuid,
            flow,
            security,
            transport: TransportKind::Tcp,
            finalmask: FinalMask::default(),
            endpoint: None,
            protector,
            domain_strategy: DialStrategy::AsIs,
            happy_eyeballs: super::HappyEyeballs::Auto,
            dial_timeout: super::DEFAULT_DIAL_TIMEOUT,
            reality_shape: Arc::new(AtomicU8::new(RealityShape::Unknown as u8)),
            encryption: None,
            preconnect: None,
            udp_active: Arc::new(AtomicUsize::new(0)),
            xhttp_pool: crate::transport::xhttp::H2Pool::default(),
            xhttp_h1_pool: crate::transport::xhttp::H1Pool::default(),
            grpc_pool: crate::transport::grpc::GrpcPool::new(),
            request_semantics: RequestSemantics::NonIdempotent,
        }
    }

    /// Replaces the transport (mKCP instead of plain TCP, or an HTTP-shaped
    /// layer such as WS, gRPC or HTTPUpgrade).
    ///
    /// For XHTTP this also applies the profile's `xmux` limits to the shared
    /// h2 pool (T419): the fields live in `xhttpSettings.extra.other` as
    /// preserved JSON, and the pool is built here because this is the one
    /// place that sees both the outbound and its transport. Without `xmux`
    /// the pool keeps its own tuned defaults.
    pub fn with_transport(mut self, transport: TransportKind) -> Self {
        if let TransportKind::Xhttp(options) = &transport
            && let Some(xmux) = crate::transport::xhttp::XmuxConfig::from_extra(&options.extra)
        {
            self.xhttp_pool = crate::transport::xhttp::H2Pool::new(
                crate::transport::xhttp::PoolConfig::default().with_xmux(&xmux),
            );
        }
        self.transport = transport;
        self
    }

    /// Applies `streamSettings.finalmask` around the raw TCP stream.
    pub fn with_finalmask(mut self, finalmask: FinalMask) -> Self {
        self.finalmask = finalmask;
        self
    }

    /// Transport this connector was built with.
    pub fn transport(&self) -> &TransportKind {
        &self.transport
    }

    /// Counters of the shared XHTTP h2 pool (tests check connection reuse).
    #[cfg(test)]
    pub(crate) fn xhttp_pool_stats(&self) -> crate::transport::xhttp::PoolStats {
        self.xhttp_pool.stats()
    }

    /// Limits of the shared XHTTP h2 pool (tests check the xmux plumbing).
    #[cfg(test)]
    pub(crate) fn xhttp_pool_limits(&self) -> crate::transport::xhttp::PoolConfig {
        self.xhttp_pool.limits()
    }

    /// Applies `sockopt.domainStrategy` to the server dial.
    pub fn with_domain_strategy(mut self, strategy: DialStrategy) -> Self {
        self.domain_strategy = strategy;
        self
    }

    /// Applies `sockopt.happyEyeballs` to the server dial.
    pub fn with_happy_eyeballs(mut self, happy: super::HappyEyeballs) -> Self {
        self.happy_eyeballs = happy;
        self
    }

    /// Applies the TCP connect deadline of the server dial
    /// (`sockopt.dialTimeout`, T365). Only the SYN/connect is bounded; the
    /// TLS/REALITY handshake and the session keep their own deadlines.
    pub fn with_dial_timeout(mut self, timeout: Duration) -> Self {
        self.dial_timeout = timeout;
        self
    }

    /// Installs the shared VLESS Encryption layer.
    ///
    /// The same instance is reused by every connection so the 0-RTT ticket
    /// learned on one connection is available to the next.
    pub fn with_encryption(mut self, encryption: Arc<ClientInstance>) -> Self {
        self.encryption = Some(encryption);
        self
    }

    /// Whether the outbound runs VLESS Encryption.
    pub fn has_encryption(&self) -> bool {
        self.encryption.is_some()
    }

    /// Sets the default [`RequestSemantics`] for requests opened through this
    /// outbound (S4).
    ///
    /// The default is [`RequestSemantics::NonIdempotent`]: a 0-RTT ticket
    /// rejection after request bytes were sent is reported, never retried.
    /// A caller that knows its requests are idempotent can opt into the
    /// transparent 1-RTT retry.
    pub fn with_request_semantics(mut self, semantics: RequestSemantics) -> Self {
        self.request_semantics = semantics;
        self
    }

    /// Keeps `options.connections` fully established TCP tunnels ready for
    /// short-lived streams (T191, TLS/REALITY since T218).
    ///
    /// Only plain TCP transports use the pool (any security layer — none,
    /// TLS, REALITY, ShadowTLS, with or without VLESS Encryption): mux
    /// carriers and UDP sessions have their own pools. Every pooled tunnel
    /// is a separate full handshake — TLS without session resumption,
    /// REALITY always full, VLESS Encryption a full 1-RTT exchange — so a
    /// preconnect never replays a cached ticket and the regular connect
    /// path keeps its resumption/0-RTT behaviour unchanged. The pool is
    /// bound to one endpoint; a different server closes its tunnels.
    pub fn with_preconnect(mut self, options: PreconnectOptions) -> Self {
        self.preconnect = Some(PreconnectPool::new(options));
        self
    }

    /// Counters of the preconnect pool, `None` when it is disabled.
    pub fn preconnect_stats(&self) -> Option<PreconnectStats> {
        self.preconnect.as_ref().map(|pool| pool.stats())
    }

    /// Clears the preconnect counters (keeps ready tunnels).
    pub fn reset_preconnect_stats(&self) {
        if let Some(pool) = &self.preconnect {
            pool.reset_stats();
        }
    }

    /// Drops the preconnect pool entirely: every connection dials fresh,
    /// exactly as an outbound built without preconnecting (T211 `off`).
    pub fn disable_preconnect(mut self) -> Self {
        self.preconnect = None;
        self
    }

    /// Closes every preconnected tunnel; the pool stays disabled until the
    /// outbound is rebuilt.
    pub fn close_preconnect(&self) {
        if let Some(pool) = &self.preconnect {
            pool.close();
        }
    }

    /// Creates a connector bound to `endpoint` with an explicit transport
    /// security layer.
    pub fn new_with_endpoint_security(
        endpoint: Endpoint,
        uuid: Uuid,
        flow: Option<Flow>,
        security: VlessSecurity,
        protector: SharedProtector,
    ) -> Self {
        if matches!(security, VlessSecurity::Reality(_)) {
            clear_hello_template_cache();
        }
        Self {
            prefix: encoding::RequestPrefix::new(uuid, flow),
            uuid,
            flow,
            security,
            transport: TransportKind::Tcp,
            finalmask: FinalMask::default(),
            endpoint: Some(endpoint),
            protector,
            domain_strategy: DialStrategy::AsIs,
            happy_eyeballs: super::HappyEyeballs::Auto,
            dial_timeout: super::DEFAULT_DIAL_TIMEOUT,
            reality_shape: Arc::new(AtomicU8::new(RealityShape::Unknown as u8)),
            encryption: None,
            preconnect: None,
            udp_active: Arc::new(AtomicUsize::new(0)),
            xhttp_pool: crate::transport::xhttp::H2Pool::default(),
            xhttp_h1_pool: crate::transport::xhttp::H1Pool::default(),
            grpc_pool: crate::transport::grpc::GrpcPool::new(),
            request_semantics: RequestSemantics::NonIdempotent,
        }
    }

    /// Transport security this connector was built with.
    pub fn security(&self) -> &VlessSecurity {
        &self.security
    }

    /// Connects to `endpoint` and asks it to open `target`, with the default timeout.
    ///
    /// Uses the outbound's [`RequestSemantics`] (non-idempotent unless set by
    /// [`Self::with_request_semantics`]): with a replayed 0-RTT ticket, a
    /// failure after request bytes were sent is reported, not retried.
    pub async fn connect_to(
        &self,
        endpoint: &Endpoint,
        target: Target,
    ) -> Result<BoxedStream, OutboundError> {
        self.connect_to_with_timeout_and_semantics(
            endpoint,
            target,
            DEFAULT_CONNECT_TIMEOUT,
            self.request_semantics,
        )
        .await
    }

    /// Connects to `endpoint` and asks it to open `target`, bounded by `timeout`.
    pub async fn connect_to_with_timeout(
        &self,
        endpoint: &Endpoint,
        target: Target,
        timeout: Duration,
    ) -> Result<BoxedStream, OutboundError> {
        self.connect_to_with_timeout_and_semantics(
            endpoint,
            target,
            timeout,
            self.request_semantics,
        )
        .await
    }

    /// [`Self::connect_to`] with an explicit [`RequestSemantics`] for this
    /// request, overriding the outbound default.
    pub async fn connect_to_with_semantics(
        &self,
        endpoint: &Endpoint,
        target: Target,
        semantics: RequestSemantics,
    ) -> Result<BoxedStream, OutboundError> {
        self.connect_to_with_timeout_and_semantics(
            endpoint,
            target,
            DEFAULT_CONNECT_TIMEOUT,
            semantics,
        )
        .await
    }

    /// [`Self::connect_to_with_timeout`] with an explicit [`RequestSemantics`]
    /// for this request, overriding the outbound default.
    pub async fn connect_to_with_timeout_and_semantics(
        &self,
        endpoint: &Endpoint,
        target: Target,
        timeout: Duration,
        semantics: RequestSemantics,
    ) -> Result<BoxedStream, OutboundError> {
        self.connect_with(endpoint, target, timeout, Trust::Platform, semantics)
            .await
    }

    /// Test-only variant of [`Self::connect_to_with_timeout`] with explicit roots.
    #[cfg(test)]
    pub(crate) async fn connect_with_roots(
        &self,
        endpoint: &Endpoint,
        target: Target,
        timeout: Duration,
        roots: Vec<rustls::pki_types::CertificateDer<'static>>,
    ) -> Result<BoxedStream, OutboundError> {
        self.connect_with(
            endpoint,
            target,
            timeout,
            Trust::Roots(roots),
            self.request_semantics,
        )
        .await
    }

    async fn connect_with(
        &self,
        endpoint: &Endpoint,
        target: Target,
        timeout: Duration,
        trust: Trust,
        semantics: RequestSemantics,
    ) -> Result<BoxedStream, OutboundError> {
        let started = tokio::time::Instant::now();
        let mut retried = false;
        loop {
            let remaining = timeout.saturating_sub(started.elapsed());
            if remaining.is_zero() {
                return Err(OutboundError::Timeout(timeout));
            }
            // Reserve a slice of the deadline for one retry, so a black-holed
            // dial still leaves time for the retry that usually succeeds. The
            // first attempt keeps all but the reserve (at least half), so a
            // merely slow handshake still completes.
            const RETRY_RESERVE: Duration = Duration::from_secs(3);
            let attempt = if retried {
                remaining
            } else {
                remaining
                    .saturating_sub(RETRY_RESERVE)
                    .max(remaining / 2)
                    .max(Duration::from_millis(1))
            };
            match tokio::time::timeout(
                attempt,
                self.connect_inner(endpoint, target.clone(), trust.clone(), semantics),
            )
            .await
            {
                Ok(Ok(stream)) => return Ok(stream),
                Ok(Err(err)) if !retried && err.is_transient() => {
                    retried = true;
                    log::debug!("vless connect failed, retrying once: {err}");
                }
                Ok(Err(err)) => return Err(err),
                Err(_) if !retried => {
                    retried = true;
                    log::debug!("vless connect timed out after {attempt:?}, retrying once");
                }
                Err(_) => return Err(OutboundError::Timeout(timeout)),
            }
        }
    }

    /// Opens a Mux.Cool carrier to `endpoint`: a VLESS connection with
    /// `cmd = Mux`, which has no destination of its own.
    pub async fn connect_mux_to(&self, endpoint: &Endpoint) -> Result<BoxedStream, OutboundError> {
        match tokio::time::timeout(
            DEFAULT_CONNECT_TIMEOUT,
            self.connect_mux_inner(endpoint, Trust::Platform),
        )
        .await
        {
            Ok(result) => result,
            Err(_) => Err(OutboundError::Timeout(DEFAULT_CONNECT_TIMEOUT)),
        }
    }

    async fn connect_mux_inner(
        &self,
        endpoint: &Endpoint,
        trust: Trust,
    ) -> Result<BoxedStream, OutboundError> {
        let (stream, splice, _) = self.connect_stream(endpoint, trust).await?;
        let request = encoding::encode_mux_inline(&self.prefix);
        let vision =
            matches!(self.flow, Some(Flow::XtlsRprxVision)).then(|| VisionUnpadder::new(self.uuid));
        let padder =
            matches!(self.flow, Some(Flow::XtlsRprxVision)).then(|| VisionPadder::new(self.uuid));
        Ok(Box::new(
            VlessResponse::new(stream, vision)
                .with_header(request)
                .with_padder(padder)
                .with_splice(splice),
        ))
    }

    async fn connect_inner(
        &self,
        endpoint: &Endpoint,
        target: Target,
        trust: Trust,
        semantics: RequestSemantics,
    ) -> Result<BoxedStream, OutboundError> {
        let trust_for_refill = trust.clone();
        // A replayed 0-RTT ticket is only proven by the server's first
        // record, but waiting for it here stalled every connect until the
        // target spoke (T264). Pooled tunnels never replay a ticket (their
        // dial is a full exchange), so only a replayed session gets the
        // lazy retry wrapper. Whether it may actually retry depends on the
        // request semantics, not on the error class (S4): a failed first
        // record does not prove the request was not processed.
        let (stream, splice, replayed) = match self.take_preconnected(endpoint, &trust).await {
            Some(tunnel) => {
                let (stream, splice) = tunnel.into_parts();
                (stream, splice, false)
            }
            // The replay fact comes back from the handshake itself: checking
            // the cache before the dial races with concurrent dials that take
            // or store the ticket (T331 T2).
            None => self.connect_stream(endpoint, trust.clone()).await?,
        };
        let session = self.open(stream, target.clone(), splice).await?;
        let result: BoxedStream = if replayed {
            Box::new(ZeroRttRetry::new(
                // The returned stream must not keep the pool (and its
                // sockets) alive: only the dial configuration is cloned.
                VlessOutbound {
                    preconnect: None,
                    ..self.clone()
                },
                endpoint.clone(),
                trust,
                target,
                session,
                semantics,
            ))
        } else {
            Box::new(session)
        };
        // Auto pools refill only now that a connection has succeeded: a
        // tunnel that was never connected (or whose dials keep failing)
        // holds no background sockets. Explicit pools already refilled in
        // `take_preconnected`.
        if self.preconnect_is_auto() {
            self.spawn_preconnect_refill(endpoint, &trust_for_refill);
        }
        // T238: keep one warm h2 connection ahead of the next first
        // request (no-op unless the pool is empty and h2 is proven).
        self.spawn_xhttp_warm_refill(endpoint, &trust_for_refill);
        Ok(result)
    }

    /// Whether the pool exists and uses the auto gate (T211).
    fn preconnect_is_auto(&self) -> bool {
        self.preconnect_pool()
            .is_some_and(|pool| pool.options().is_auto())
    }

    /// Whether auto refill/takes must pause because UDP sessions are live.
    fn preconnect_paused_for_udp(&self) -> bool {
        self.preconnect_is_auto() && self.udp_active.load(Ordering::Relaxed) > 0
    }

    /// Whether a still-valid VLESS Encryption 0-RTT ticket is cached.
    ///
    /// Speculative dials stand down then (early dial T246, pool refill
    /// T257): the ordinary dial replays the ticket in one cheap flight,
    /// and a background tunnel would only pay a full exchange to refresh
    /// it — and then intercept every later dial, so the ticket is never
    /// replayed at all. Always `false` without encryption or with a
    /// 1-RTT config (which never caches), so those profiles are unchanged.
    fn has_cached_ticket(&self) -> bool {
        self.encryption
            .as_ref()
            .is_some_and(|encryption| encryption.has_cached_ticket())
    }

    /// Pool used by plain TCP and gRPC streams: mux carriers and UDP sessions
    /// have their own pools, and the HTTP-shaped transports manage their own
    /// connection reuse. gRPC still pays the h2 handshake per dial, but the
    /// TCP dial and REALITY handshake are the bulk of setup (T310).
    fn preconnect_pool(&self) -> Option<&Arc<PreconnectPool>> {
        if !matches!(self.transport, TransportKind::Tcp | TransportKind::Grpc(_)) {
            return None;
        }
        self.preconnect.as_ref()
    }

    /// Pops a ready tunnel for `endpoint` (if any). Explicit pools top up
    /// here, in the background; auto pools top up in the caller after success
    /// and stay paused while UDP sessions are active. A tunnel the server
    /// already closed is discarded by the pool, so the caller falls back to a
    /// fresh dial.
    ///
    /// An empty pool first joins a background dial already in flight (T404)
    /// instead of opening a second connection: the wait is bounded by
    /// [`PRECONNECT_JOIN_MAX`] and by the dials that existed at the miss.
    async fn take_preconnected(&self, endpoint: &Endpoint, trust: &Trust) -> Option<ReadyTunnel> {
        if self.preconnect_paused_for_udp() {
            return None;
        }
        let pool = self.preconnect_pool()?;
        let tunnel = pool.take_waiting(endpoint, PRECONNECT_JOIN_MAX).await;
        if !pool.options().is_auto() {
            self.spawn_preconnect_refill(endpoint, trust);
        }
        tunnel
    }

    /// Dials tunnels until the pool is full again or one dial fails.
    ///
    /// Runs detached: the task keeps only a weak pool reference, so it
    /// stops at its next step once the outbound (server/network/settings
    /// change) is dropped instead of keeping pooled sockets alive.
    ///
    /// Stands down while a 0-RTT ticket is cached (T257, mirroring the
    /// early-dial stand-down of T246): a background dial is always a full
    /// exchange (`handshake_full`), and the pooled tunnel it publishes
    /// would intercept the next ordinary dials, so a plain-TCP profile
    /// with encryption would never replay its ticket. Ready tunnels
    /// dialed before the ticket existed are still served by
    /// `take_preconnected`; once the pool drains, refills stay off until
    /// the ticket expires or is invalidated.
    fn spawn_preconnect_refill(&self, endpoint: &Endpoint, trust: &Trust) {
        if self.preconnect_paused_for_udp() {
            if let Some(pool) = self.preconnect_pool() {
                pool.record_refill_pause_udp();
            }
            return;
        }
        if self.has_cached_ticket() {
            if let Some(pool) = self.preconnect_pool() {
                pool.record_refill_pause_ticket();
            }
            return;
        }
        let Some(pool) = self.preconnect_pool().cloned() else {
            return;
        };
        if !pool.reserve(endpoint) {
            pool.record_reserve_refusal(true);
            return;
        }
        pool.record_refill();
        // The refill dials the endpoint (and trusts the roots) of the
        // request that triggered it, so a server change rebinds the pool
        // instead of topping up tunnels for a stale server.
        let endpoint = endpoint.clone();
        let trust = trust.clone();
        // The dialer must not hold the pool: a detached task with a strong
        // reference would keep the pool (and its sockets) alive forever.
        let dialer = VlessOutbound {
            preconnect: None,
            ..self.clone()
        };
        let weak = Arc::downgrade(&pool);
        let mut shutdown = pool.shutdown();
        tokio::spawn(async move {
            loop {
                // A concurrent ordinary dial may have cached a ticket
                // while this refill was queued: release the reserved slot
                // and stand down instead of dialing a full exchange the
                // next dial would rather replay cheaply (T257).
                if dialer.has_cached_ticket() {
                    if let Some(pool) = weak.upgrade() {
                        pool.cancel();
                        pool.record_refill_pause_ticket();
                    }
                    return;
                }
                // The receiver fires when the pool is closed or dropped, so a
                // settings/server change cancels an in-flight dial instead of
                // leaving it to run out its timeout.
                let Some(pool) = weak.upgrade() else {
                    return;
                };
                let dial_started = pool.dial_started();
                drop(pool);
                let result = tokio::select! {
                    result = dialer.dial_preconnected(&endpoint, &trust) => result,
                    _ = shutdown.changed() => return,
                };
                // Never hold the pool across the dial: once the outbound is
                // dropped (server/network/settings change) the weak reference
                // fails and the freshly dialed tunnel is closed unused.
                let Some(pool) = weak.upgrade() else {
                    return;
                };
                pool.dial_finished(dial_started);
                match result {
                    Ok((stream, splice)) => {
                        if !pool.publish(ReadyTunnel::new(stream, splice, endpoint.clone())) {
                            return;
                        }
                    }
                    Err(error) => {
                        log::debug!("preconnect: background dial failed: {error}");
                        pool.record_dial_failure();
                        pool.cancel();
                        // Policy: stop after one failure; the next short
                        // connection triggers a new attempt.
                        return;
                    }
                }
                if !pool.reserve(&endpoint) {
                    pool.record_reserve_refusal(false);
                    return;
                }
                drop(pool);
            }
        });
    }

    /// One background dial for the pool, bounded by
    /// [`PRECONNECT_DIAL_TIMEOUT`].
    ///
    /// Always a separate full handshake at every layer: TLS without session
    /// resumption, REALITY (already never resumed), and a full 1-RTT VLESS
    /// Encryption exchange. A cached TLS/0-RTT ticket may be replayed only
    /// once and cannot be validated before the VLESS request, so reusing
    /// it here could poison the caches of real connections — and a run of
    /// resumed sessions would be a recognisable pattern.
    async fn dial_preconnected(
        &self,
        endpoint: &Endpoint,
        trust: &Trust,
    ) -> Result<(BoxedStream, Option<Arc<DownlinkSplice>>), OutboundError> {
        let dial = self.connect_stream_opts(endpoint, trust.clone(), false, true);
        let (stream, splice, _) = refill_dial(dial).await?;
        Ok((stream, splice))
    }

    /// Dials the proxy, applies the transport stack and then VLESS
    /// Encryption. The encryption sits on the physical stream, before the
    /// VLESS/Mux header. If a cached 0-RTT ticket was used and the handshake
    /// failed, the cache is dropped and the transport is redialed once with a
    /// full 1-RTT exchange (Xray behaviour).
    ///
    /// The third value reports whether the returned stream actually replayed
    /// a 0-RTT ticket (always `false` for a full exchange).
    async fn connect_stream(
        &self,
        endpoint: &Endpoint,
        trust: Trust,
    ) -> Result<(BoxedStream, Option<Arc<DownlinkSplice>>, bool), OutboundError> {
        self.connect_stream_opts(endpoint, trust, true, false).await
    }

    /// [`Self::connect_stream`] with control over replay: background
    /// preconnects pass `allow_0rtt = false` (full VLESS Encryption
    /// exchange) and `fresh = true` (TLS without session resumption, so
    /// every pooled tunnel is its own full handshake).
    async fn connect_stream_opts(
        &self,
        endpoint: &Endpoint,
        trust: Trust,
        allow_0rtt: bool,
        fresh: bool,
    ) -> Result<(BoxedStream, Option<Arc<DownlinkSplice>>, bool), OutboundError> {
        // Each recovery runs at most once: one redial for a dropped transport
        // connection, one 1-RTT retry for a rejected 0-RTT ticket.
        let mut retried_transport = false;
        let mut retried_encryption = false;
        loop {
            let (stream, splice) =
                match self.connect_transport(endpoint, trust.clone(), fresh).await {
                    Ok(connected) => connected,
                    // A dropped TCP connection or a reset during the transport
                    // handshake leaves nothing consumed from the caller: one
                    // fresh dial is safe and hides the flaky-server failure.
                    Err(err) if !retried_transport && err.is_transient() => {
                        retried_transport = true;
                        log::debug!("vless transport connect failed, retrying once: {err}");
                        continue;
                    }
                    Err(err) => return Err(err),
                };
            let Some(encryption) = &self.encryption else {
                return Ok((stream, splice, false));
            };
            let handshake = if allow_0rtt {
                encryption.handshake_tracked(stream).await
            } else {
                encryption
                    .handshake_full(stream)
                    .await
                    .map(|stream| (stream, false))
            };
            match handshake {
                Ok((encrypted, replayed)) => {
                    crate::stage::StageTrace::mark_current(crate::stage::Stage::Enc);
                    return Ok((Box::new(encrypted), None, replayed));
                }
                Err(err) => {
                    if retried_encryption || !allow_0rtt || !encryption.invalidate_ticket() {
                        return Err(err.into());
                    }
                    retried_encryption = true;
                    log::debug!("vless encryption 0-RTT handshake failed, retrying 1-RTT: {err}");
                }
            }
        }
    }

    /// Dials the proxy and applies the transport security and transport
    /// layers. The second value is the Vision direct-copy handle when the
    /// security layer supports it.
    async fn connect_transport(
        &self,
        endpoint: &Endpoint,
        trust: Trust,
        fresh: bool,
    ) -> Result<(BoxedStream, Option<Arc<DownlinkSplice>>), OutboundError> {
        if let TransportKind::Mkcp(options) = &self.transport {
            // mKCP carries its own encryption; the config validator rejects
            // TLS/REALITY on top of it, and a programmatic combination fails
            // here instead of silently dropping the TLS layer.
            if !matches!(self.security, VlessSecurity::None) {
                return Err(OutboundError::Unsupported(
                    "vless mkcp combined with tls/reality".to_string(),
                ));
            }
            let stream = crate::transport::mkcp::MkcpTransport::connect(
                endpoint,
                options,
                self.protector.as_ref(),
            )
            .await?;
            return Ok((Box::new(stream), None));
        }
        if let TransportKind::Xhttp(options) = &self.transport {
            return self.connect_xhttp(endpoint, options, trust).await;
        }
        // gRPC multiplexes its streams over one h2 connection: reuse a warm
        // pooled one instead of dialing TCP + REALITY + h2 per stream (T353).
        if let TransportKind::Grpc(options) = &self.transport {
            return self.connect_grpc(endpoint, options, trust, fresh).await;
        }
        let secure = !matches!(self.security, VlessSecurity::None);
        let (stream, alpn, splice) = self.secure_stream(endpoint, &trust, fresh).await?;
        // The HTTP-shaped layers sit between TLS and the VLESS header
        // (design §3.12). The factory fills the ALPN defaults per transport.
        let security_info = crate::transport::SecurityInfo {
            server_name: self.server_name(),
            secure,
            alpn: alpn.as_deref(),
            force_h2: matches!(self.security, VlessSecurity::Reality(_)),
        };
        let stream =
            crate::transport::wrap(stream, &self.transport, endpoint, &security_info, None)
                .await
                .map_err(OutboundError::from)?;
        Ok((stream, splice))
    }

    /// Connects one gRPC stream, reusing a pooled h2 connection when one is
    /// alive (T353). Only an empty pool pays the TCP + REALITY + h2
    /// handshake; every further proxied stream is multiplexed onto the warm
    /// connection exactly like Xray's `gun` transport.
    async fn connect_grpc(
        &self,
        endpoint: &Endpoint,
        options: &GrpcOptions,
        trust: Trust,
        fresh: bool,
    ) -> Result<(BoxedStream, Option<Arc<DownlinkSplice>>), OutboundError> {
        let authority = crate::transport::grpc_authority(self.server_name(), endpoint);
        let secure = !matches!(self.security, VlessSecurity::None);
        if let Some(stream) = self.grpc_pool.try_stream(&authority, options, secure) {
            return Ok((Box::new(stream), None));
        }
        let (stream, _alpn, _splice) = self.secure_stream(endpoint, &trust, fresh).await?;
        // The downlink splice belongs to one TLS connection; streams sharing
        // an h2 connection cannot each switch it to raw copy, so gRPC keeps
        // the ordinary decrypted path.
        let stream = self
            .grpc_pool
            .connect(stream, options, &authority, secure)
            .await
            .map_err(|error| OutboundError::from(crate::transport::TransportError::from(error)))?;
        Ok((Box::new(stream), None))
    }

    /// Identity of this outbound's XHTTP server: host header, server
    /// identity, h2 pool key and request base for `endpoint` + `options`.
    fn xhttp_identity(
        &self,
        endpoint: &Endpoint,
        options: &HttpOptions,
    ) -> (String, String, String, crate::transport::xhttp::Base) {
        let secure = !matches!(self.security, VlessSecurity::None);
        let host =
            crate::transport::host_header(options.host.as_deref(), self.server_name(), endpoint);
        let server = crate::transport::server_identity(endpoint);
        let base = crate::transport::xhttp::Base::with_server_extra(
            &host,
            &server,
            &options.path,
            secure,
            &options.extra,
        );
        let key = format!("{server}|{host}|{}", options.path);
        (host, server, key, base)
    }

    /// Connects an XHTTP session, reusing the pooled HTTP/2 connection of this
    /// outbound when one is alive and below its session limit. The pool is
    /// adaptive (T229): sessions balance least-loaded-first, a saturated
    /// pool opens further connections up to its cap (dial-coalesced), and
    /// surplus idle connections are closed keeping one warm.
    ///
    /// HTTP/2 multiplexes every VLESS session as its own streams on one
    /// TCP/TLS(REALITY) connection (T194). HTTP/1.1 cannot multiplex, so its
    /// pool idles finished connections between sessions instead (T206): a
    /// download GET or packet-up POST connection that ended at a clean
    /// boundary carries the next session, while streaming POSTs keep
    /// `Connection: close` and are dialed per session.
    async fn connect_xhttp(
        &self,
        endpoint: &Endpoint,
        options: &HttpOptions,
        trust: Trust,
    ) -> Result<(BoxedStream, Option<Arc<DownlinkSplice>>), OutboundError> {
        let secure = !matches!(self.security, VlessSecurity::None);
        let (host, server, key, base) = self.xhttp_identity(endpoint, options);
        if let Some(lease) = self.xhttp_pool.acquire(&key)
            && let Some(stream) = self.connect_pooled_h2(lease, options, base.clone()).await?
        {
            return Ok((stream, None));
        }
        // A burst of first sessions must not dial-storm: when a dial is
        // already in flight for this key (or the pool is at its connection
        // cap, all full), wait for the connection/slot it produces.
        if let Some(lease) = self
            .xhttp_pool
            .acquire_waiting(&key, Duration::from_secs(10))
            .await
            && let Some(stream) = self.connect_pooled_h2(lease, options, base.clone()).await?
        {
            return Ok((stream, None));
        }
        if let Some(stream) = self
            .try_pooled_h1(endpoint, options, &base, trust.clone())
            .await
        {
            return Ok((stream, None));
        }
        // Reserve against the connection cap before the slow dial; at the
        // cap, wait for a slot instead of dialing a connection the pool
        // would refuse.
        let reservation = self.xhttp_pool.reserve_dial(&key);
        if reservation.is_none()
            && let Some(lease) = self
                .xhttp_pool
                .acquire_waiting(&key, Duration::from_secs(10))
                .await
            && let Some(stream) = self.connect_pooled_h2(lease, options, base.clone()).await?
        {
            return Ok((stream, None));
        }
        let (stream, alpn, splice) = self.secure_stream(endpoint, &trust, false).await?;
        // REALITY never negotiates an ALPN but Xray still runs XHTTP over h2.
        let h2 =
            matches!(self.security, VlessSecurity::Reality(_)) || alpn.as_deref() == Some(b"h2");
        if !h2 {
            // The dial slot was for an h2 connection; release it (this also
            // wakes sessions waiting on a pending dial for this key).
            self.xhttp_pool.record_h1(&key);
            drop(reservation);
            // HTTP/1.1: the download GET and the upload request cannot
            // multiplex, so stream-up and packet-up dial a second connection.
            let dialer: Option<Arc<dyn crate::transport::xhttp::Dialer>> =
                Some(Arc::new(XhttpDialer {
                    outbound: self.clone(),
                    endpoint: endpoint.clone(),
                    trust,
                }));
            let stream = crate::transport::xhttp::connect_with_dialer_key_pooled(
                stream,
                options,
                &host,
                &server,
                crate::transport::xhttp::HttpVersion::H1,
                secure,
                dialer,
                Some(self.xhttp_h1_pool.clone()),
            )
            .await
            .map_err(xhttp_error)?;
            return Ok((Box::new(stream), splice));
        }
        // The freshly dialed connection becomes the shared h2 connection; the
        // splice handle belongs to the connection, not to this session.
        let lease = match reservation {
            Some(reservation) => {
                self.xhttp_pool
                    .handshake_reserved(reservation, stream)
                    .await
            }
            // The cap filled while dialing: handshake() drops the extra
            // stream and takes a hard-limit slot on a live connection.
            None => self.xhttp_pool.handshake(key, stream).await,
        }
        .map_err(xhttp_error)?;
        let stream = lease.connect(options, base).await.map_err(xhttp_error)?;
        Ok((Box::new(stream), None))
    }

    /// Opens one session on a pooled h2 lease: `Ok(Some)` on success,
    /// `Ok(None)` when the connection itself failed (the caller dials
    /// again), `Err` for a server-side rejection.
    async fn connect_pooled_h2(
        &self,
        lease: crate::transport::xhttp::H2Lease,
        options: &HttpOptions,
        base: crate::transport::xhttp::Base,
    ) -> Result<Option<BoxedStream>, OutboundError> {
        match lease.connect(options, base).await {
            Ok(stream) => Ok(Some(Box::new(stream))),
            Err(error) if error.is_connection_level() => {
                log::debug!("pooled XHTTP h2 connection failed ({error}), dialing again");
                Ok(None)
            }
            Err(error) => Err(xhttp_error(error)),
        }
    }

    /// Dials one h2 connection ahead of the first request and parks it in
    /// the pool with zero sessions (T238): the TCP + TLS/REALITY + h2
    /// handshake is paid here, in the preconnect moment, instead of on
    /// the first user flow. No VLESS header or XHTTP stream is sent.
    ///
    /// Only HTTP/2 conns are warmed: REALITY always runs h2, TLS only
    /// once a completed session proved ALPN `h2` for this key (or when
    /// `discover` — an explicit `preconnect()` — dials to find out). A
    /// server that negotiates HTTP/1.1 is recorded and never probed
    /// again. Returns whether a warm connection now sits in the pool.
    async fn warm_xhttp_connection(
        &self,
        endpoint: &Endpoint,
        options: &HttpOptions,
        trust: &Trust,
        discover: bool,
    ) -> Result<bool, OutboundError> {
        let (_, _, key, _) = self.xhttp_identity(endpoint, options);
        // Plain TCP and ShadowTLS never negotiate an ALPN, so they can
        // never carry h2: record h1 without spending a dial on discovery.
        if matches!(
            self.security,
            VlessSecurity::None | VlessSecurity::ShadowTls(_)
        ) {
            self.xhttp_pool.record_h1(&key);
            return Ok(false);
        }
        let forced_h2 = matches!(self.security, VlessSecurity::Reality(_));
        if !forced_h2 && self.xhttp_pool.is_h1_known(&key) {
            return Ok(false);
        }
        if !discover && !forced_h2 && !self.xhttp_pool.is_h2_known(&key) {
            return Ok(false);
        }
        if self.xhttp_pool.has_live_connection(&key) {
            return Ok(false);
        }
        let Some(reservation) = self.xhttp_pool.reserve_dial(&key) else {
            return Ok(false);
        };
        let (stream, alpn, _splice) = self.secure_stream(endpoint, trust, false).await?;
        // REALITY never negotiates an ALPN but Xray still runs XHTTP over h2.
        let h2 = forced_h2 || alpn.as_deref() == Some(b"h2");
        if !h2 {
            self.xhttp_pool.record_h1(&key);
            drop(reservation);
            drop(stream);
            return Ok(false);
        }
        let warmed = self
            .xhttp_pool
            .warm_reserved(reservation, stream)
            .await
            .map_err(xhttp_error)?;
        Ok(warmed)
    }

    /// Background refill of the warm h2 connection after a successful
    /// connection (T238), mirroring the auto preconnect refill: detached,
    /// single-shot, stops at the first failure (the next successful
    /// connection triggers a new attempt). No-op for non-XHTTP transports
    /// and while a live connection already covers the key.
    fn spawn_xhttp_warm_refill(&self, endpoint: &Endpoint, trust: &Trust) {
        let TransportKind::Xhttp(options) = &self.transport else {
            return;
        };
        let (_, _, key, _) = self.xhttp_identity(endpoint, options);
        let forced_h2 = matches!(self.security, VlessSecurity::Reality(_));
        if !forced_h2 && !self.xhttp_pool.is_h2_known(&key) {
            return;
        }
        if self.xhttp_pool.has_live_connection(&key) {
            return;
        }
        let options = options.clone();
        let endpoint = endpoint.clone();
        let trust = trust.clone();
        // The dialer must not hold the TCP preconnect pool: a detached
        // task with a strong reference would keep its sockets alive.
        let dialer = VlessOutbound {
            preconnect: None,
            ..self.clone()
        };
        tokio::spawn(async move {
            match tokio::time::timeout(
                DEFAULT_CONNECT_TIMEOUT,
                dialer.warm_xhttp_connection(&endpoint, &options, &trust, false),
            )
            .await
            {
                Ok(Ok(_)) => {}
                Ok(Err(error)) => log::debug!("xhttp warm dial failed: {error}"),
                Err(_) => log::debug!("xhttp warm dial timed out"),
            }
        });
    }

    /// Opens a session on idle pooled HTTP/1.1 connections, if any.
    ///
    /// Pooled connections exist only after a completed h1 session on this
    /// key, so the server is known to speak HTTP/1.1 here and no dialect
    /// discovery (TLS/ALPN) is needed. Any failure to open the session —
    /// a pooled download the server rejects, a silently dead connection —
    /// falls through to a fresh dial; nothing has been handed to the
    /// caller yet, so the retry cannot replay payload.
    async fn try_pooled_h1(
        &self,
        endpoint: &Endpoint,
        options: &HttpOptions,
        base: &crate::transport::xhttp::Base,
        trust: Trust,
    ) -> Option<BoxedStream> {
        let mode = crate::transport::xhttp::resolved_mode(options, base)?;
        let key = base.pool_key();
        let download_banned = self.xhttp_h1_pool.download_banned(key);
        let (down, up) = match mode {
            XhttpMode::StreamOne => (Some(self.xhttp_h1_pool.take(key, true)?), None),
            XhttpMode::StreamUp => {
                if download_banned {
                    return None;
                }
                (Some(self.xhttp_h1_pool.take(key, true)?), None)
            }
            XhttpMode::PacketUp => {
                let down = if download_banned {
                    None
                } else {
                    self.xhttp_h1_pool.take(key, true)
                };
                let up = self.xhttp_h1_pool.take(key, false);
                if down.is_none() && up.is_none() {
                    return None;
                }
                (down, up)
            }
            XhttpMode::Auto => return None,
        };
        let dialer: Arc<dyn crate::transport::xhttp::Dialer> = Arc::new(XhttpDialer {
            outbound: self.clone(),
            endpoint: endpoint.clone(),
            trust,
        });
        match crate::transport::xhttp::connect_h1_pooled(
            options,
            base.clone(),
            down,
            up,
            dialer,
            self.xhttp_h1_pool.clone(),
        )
        .await
        {
            Ok(stream) => Some(Box::new(stream)),
            Err(error) => {
                log::debug!("pooled XHTTP h1 connection failed ({error}), dialing again");
                None
            }
        }
    }

    /// Establishes the plain TLS layer for the Vision flow with the
    /// splice-capable stream: the VLESS layer can then switch the downlink to
    /// raw copy at an exact outer-record boundary (T288/T289).
    async fn connect_tls_spliced(
        tcp: TcpStream,
        options: &TlsClientOptions,
        trust: &Trust,
        fresh: bool,
    ) -> Result<svwin_transport::tls_splice::SplicedTlsStream, OutboundError> {
        let resume = !fresh;
        let roots = match trust {
            Trust::Platform => None,
            #[cfg(test)]
            Trust::Roots(roots) => Some(roots.clone()),
        };
        svwin_transport::tls_splice::connect_tls_spliced(tcp, options, roots, resume)
            .await
            .map_err(OutboundError::Tls)
    }

    /// Runs one TLS handshake with a bounded, retried attempt on a fresh TCP
    /// connection (T431).
    ///
    /// A TLS handshake has no deadline of its own: a server that accepts TCP
    /// and then goes silent used to hold the request until the session
    /// deadline (up to 57 s for the first attempt of
    /// [`VlessOutbound::connect_with`]). The first attempt here is cut after
    /// [`HANDSHAKE_FIRST_IDLE`] and the retry after [`HANDSHAKE_IDLE_CAP`], on
    /// a new socket, so a stalled peer costs at most one stagger plus one
    /// window while a moving handshake only pays the retry if it really
    /// stalled. Attempts are sequential, so a resumed session's single-use
    /// ticket is never replayed concurrently.
    async fn tls_attempts<T, F, Fut>(
        &self,
        endpoint: &Endpoint,
        mut handshake: F,
    ) -> Result<T, OutboundError>
    where
        F: FnMut(TcpStream) -> Fut,
        Fut: Future<Output = Result<T, OutboundError>> + Send,
    {
        let mut last_error = None;
        for attempt in 0..HANDSHAKE_MAX_ATTEMPTS {
            let tcp_started = Instant::now();
            let tcp = self.dial(endpoint).await?;
            let tcp_time = tcp_started.elapsed();
            // The first draw is cut after two measured TCP round trips (at
            // least one stagger) so a stalled peer does not hold the request
            // for a full cap before the retry starts; the last draw keeps the
            // full cap (T450).
            let idle = if attempt + 1 < HANDSHAKE_MAX_ATTEMPTS {
                HANDSHAKE_FIRST_IDLE
                    .max(tcp_time.saturating_mul(2))
                    .min(HANDSHAKE_IDLE_CAP)
            } else {
                HANDSHAKE_IDLE_CAP
            };
            match tokio::time::timeout(idle, handshake(tcp)).await {
                Ok(Ok(value)) => return Ok(value),
                Ok(Err(error)) if error.is_transient() => last_error = Some(error),
                Ok(Err(error)) => return Err(error),
                Err(_) => last_error = Some(OutboundError::Timeout(idle)),
            }
        }
        Err(last_error.unwrap_or(OutboundError::Timeout(HANDSHAKE_IDLE_CAP)))
    }

    /// Dials the server and applies the transport security layer, without
    /// the HTTP-shaped transport. Also used by the XHTTP upload connection,
    /// which must run inside the same TLS/REALITY session settings.
    async fn secure_stream(
        &self,
        endpoint: &Endpoint,
        trust: &Trust,
        fresh: bool,
    ) -> Result<(BoxedStream, Option<Vec<u8>>, Option<Arc<DownlinkSplice>>), OutboundError> {
        let mut alpn: Option<Vec<u8>> = None;
        let mut splice = None;
        let stream: BoxedStream = match &self.security {
            VlessSecurity::None => Box::new(self.dial(endpoint).await?),
            VlessSecurity::Tls(options) => {
                // `fresh` (preconnect): a full handshake with no session
                // resumption, so each pooled tunnel is independent.
                if self.flow == Some(Flow::XtlsRprxVision) {
                    // Vision may switch the downlink to raw copy
                    // (`command = 2`): the outer TLS has to stop decrypting
                    // at an exact record boundary, which only the
                    // record-fed splice stream can do (T288/T289).
                    let tls = self
                        .tls_attempts(endpoint, move |tcp| {
                            let options = options.clone();
                            let trust = trust.clone();
                            async move {
                                Self::connect_tls_spliced(tcp, &options, &trust, fresh).await
                            }
                        })
                        .await?;
                    alpn = tls.alpn_protocol().map(<[u8]>::to_vec);
                    self.check_grpc_alpn(alpn.as_deref())?;
                    splice = Some(tls.downlink_splice());
                    Box::new(tls)
                } else {
                    let tls = self
                        .tls_attempts(endpoint, move |tcp| {
                            let options = options.clone();
                            let trust = trust.clone();
                            async move {
                                match (&trust, fresh) {
                                    (Trust::Platform, true) => {
                                        connect_tls_no_resumption(tcp, &options).await
                                    }
                                    (Trust::Platform, false) => connect_tls(tcp, &options).await,
                                    #[cfg(test)]
                                    (Trust::Roots(roots), true) => {
                                        connect_tls_with_roots_no_resumption(
                                            tcp,
                                            &options,
                                            roots.iter().cloned(),
                                        )
                                        .await
                                    }
                                    #[cfg(test)]
                                    (Trust::Roots(roots), false) => {
                                        connect_tls_with_roots(tcp, &options, roots.iter().cloned())
                                            .await
                                    }
                                }
                                .map_err(OutboundError::from)
                            }
                        })
                        .await?;
                    alpn = tls.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);
                    self.check_grpc_alpn(alpn.as_deref())?;
                    Box::new(tls)
                }
            }
            VlessSecurity::Reality(options) => {
                let reality = self.dial_reality(endpoint, options, trust).await?;
                alpn = reality.alpn_protocol().map(<[u8]>::to_vec);
                splice = Some(reality.downlink_splice());
                self.check_grpc_alpn(alpn.as_deref())?;
                Box::new(reality)
            }
            VlessSecurity::ShadowTls(options) => {
                let tcp = self.dial(endpoint).await?;
                match trust {
                    Trust::Platform => Box::new(super::shadowtls::connect(tcp, options).await?),
                    #[cfg(test)]
                    Trust::Roots(roots) => Box::new(
                        super::shadowtls::connect_with_roots(tcp, options, roots.iter().cloned())
                            .await?,
                    ),
                }
            }
        };
        if !matches!(self.security, VlessSecurity::None) {
            crate::stage::StageTrace::mark_current(crate::stage::Stage::Tls);
        }
        Ok((stream, alpn, splice))
    }

    /// gRPC is HTTP/2: a TLS layer that negotiated a different ALPN cannot
    /// carry it.
    fn check_grpc_alpn(&self, alpn: Option<&[u8]>) -> Result<(), OutboundError> {
        if !matches!(self.transport, TransportKind::Grpc(_)) {
            return Ok(());
        }
        match alpn {
            Some(protocol) if protocol != b"h2" => Err(OutboundError::Unsupported(format!(
                "grpc requires ALPN h2, negotiated {:?}",
                String::from_utf8_lossy(protocol)
            ))),
            _ => Ok(()),
        }
    }

    /// TLS server name of the configured security layer, if any.
    fn server_name(&self) -> Option<&str> {
        match &self.security {
            VlessSecurity::None => None,
            VlessSecurity::Tls(options) => options.server_name.as_deref(),
            VlessSecurity::Reality(options) => Some(options.server_name.as_str()),
            VlessSecurity::ShadowTls(options) => Some(options.sni.as_str()),
        }
    }

    /// Opens the proxy TCP connection, protected before it connects: the SYN
    /// must leave the tunnel, not loop back into our own TUN.
    ///
    /// `streamSettings.finalmask` runs here, on the raw socket and before any
    /// TLS/REALITY handshake, which is where Xray applies it too.
    async fn dial(&self, endpoint: &Endpoint) -> Result<TcpStream, OutboundError> {
        crate::stage::StageTrace::attempt_current();
        crate::stage::StageTrace::mark_current(crate::stage::Stage::Dial);
        // One address with a lost SYN waits a full kernel RTO before the
        // retransmit; fresh attempts started every HEDGE_DELAY race it on new
        // sockets (new source ports, new ECMP hashes), and each attempt is
        // capped so an old socket's growing RTO is never waited out to the
        // whole dial budget. Multi-address endpoints already race inside
        // `connect_tcp_with`; the schedule then only adds a backup when that
        // whole race is late, which is exactly the black-hole case.
        let schedule = AttemptSchedule::for_dial(self.dial_timeout);
        let attempt_timeout = schedule.attempt_cap;
        let connect = || {
            super::connect_tcp_with(
                &endpoint.host,
                endpoint.port,
                self.protector.as_ref(),
                self.domain_strategy,
                self.happy_eyeballs,
                attempt_timeout,
            )
        };
        let mut tcp = scheduled_attempts(
            schedule,
            || OutboundError::Timeout(self.dial_timeout),
            connect,
        )
        .await?;
        if !self.finalmask.is_empty() {
            crate::transport::finalmask::apply_client_mask(
                &mut tcp,
                &self.finalmask,
                crate::transport::finalmask::DEFAULT_MASK_READ_TIMEOUT,
            )
            .await?;
        }
        Ok(tcp)
    }

    /// Dials the REALITY server, retrying once with the other ClientHello
    /// shape when the first handshake fails before a certificate arrives.
    ///
    /// Every attempt is a new connection with its own `ClientConfig`,
    /// secrets and key share: nothing from a failed hello is reused. The
    /// learned shape is stored only after a completed REALITY handshake, so
    /// a failure never poisons it (T63).
    async fn dial_reality(
        &self,
        endpoint: &Endpoint,
        options: &RealityClientOptions,
        trust: &Trust,
    ) -> Result<RealityStream, OutboundError> {
        let known = RealityShape::load(&self.reality_shape);
        // Unknown and Hybrid both try the hybrid hello first; only a
        // remembered X25519-only shape starts without it.
        let mut include_hybrid = known != RealityShape::X25519Only;
        // Idle budget of the handshake, shared by every attempt; the TCP
        // dials are outside it (each has its own bounded connect path).
        let timeout = options.reality_timeout.unwrap_or(DEFAULT_REALITY_TIMEOUT);
        let started = Instant::now();
        let mut last_error = None;
        for attempt in 0..HANDSHAKE_MAX_ATTEMPTS {
            let remaining = timeout.saturating_sub(started.elapsed());
            if attempt > 0 && remaining < MIN_REALITY_RETRY {
                break;
            }
            let tcp_started = Instant::now();
            let tcp = self.dial(endpoint).await?;
            let tcp_time = tcp_started.elapsed();
            // One attempt never gets the whole idle budget: a hello the server
            // silently dropped would otherwise hold the request for the whole
            // default 10 s with no second draw. The idle window still resets on
            // every byte, so a slow but moving handshake is not cut.
            //
            // First draw (T450): cut it after two measured TCP round trips
            // (clamped to [one stagger, the cap]) instead of the whole cap. A
            // working handshake answers within about one RTT, so on a fast
            // path a silent hello is detected in a fraction of the old three
            // seconds; on a slow path the window scales with the path and a
            // working handshake is not cut. The retry keeps the rest of the
            // budget, up to the full cap.
            let remaining = timeout.saturating_sub(started.elapsed());
            let idle = if attempt + 1 < HANDSHAKE_MAX_ATTEMPTS {
                remaining
                    .min(HANDSHAKE_IDLE_CAP)
                    .min(HANDSHAKE_FIRST_IDLE.max(tcp_time.saturating_mul(2)))
                    .max(Duration::from_millis(1))
            } else {
                remaining
                    .min(HANDSHAKE_IDLE_CAP)
                    .max(Duration::from_millis(1))
            };
            let mut attempt_options = options.clone();
            attempt_options.reality_timeout = Some(idle);
            match reality_handshake(tcp, &attempt_options, trust, include_hybrid).await {
                Ok(stream) => {
                    RealityShape::store(
                        if include_hybrid {
                            RealityShape::Hybrid
                        } else {
                            RealityShape::X25519Only
                        },
                        &self.reality_shape,
                    );
                    return Ok(stream);
                }
                // The other hello shape may still complete: a server that
                // rejected the hybrid share can accept X25519-only, and one
                // that requires the hybrid share can reject X25519-only.
                Err(err) if retryable_handshake_error(&err) => {
                    include_hybrid = !include_hybrid;
                    last_error = Some(map_reality_error(err));
                }
                // A silent peer: the same shape gets one fresh connection.
                // Nothing about a timeout says the hello shape was wrong.
                Err(err @ TlsError::Timeout(_)) => {
                    last_error = Some(map_reality_error(err));
                }
                // Decoy classification, an untrusted certificate or a
                // configuration error is final: another hello cannot fix it.
                Err(err) => {
                    RealityShape::forget(&self.reality_shape, known);
                    return Err(map_reality_error(err));
                }
            }
        }
        // No attempt authenticated: forget the learned shape and try the
        // hybrid hello again next time.
        RealityShape::forget(&self.reality_shape, known);
        Err(last_error.unwrap_or_else(|| OutboundError::Timeout(timeout)))
    }

    /// Opens a VLESS UDP session to `target` through `endpoint`.
    ///
    /// The request header uses `cmd = UDP`; after it, every datagram is framed
    /// with Xray's 2-byte big-endian length prefix in both directions.
    pub async fn open_udp_to(
        &self,
        endpoint: &Endpoint,
        target: Target,
    ) -> Result<Box<dyn UdpSession>, OutboundError> {
        match tokio::time::timeout(
            DEFAULT_CONNECT_TIMEOUT,
            self.open_udp_inner(endpoint, target, Trust::Platform),
        )
        .await
        {
            Ok(result) => result,
            Err(_) => Err(OutboundError::Timeout(DEFAULT_CONNECT_TIMEOUT)),
        }
    }

    async fn open_udp_inner(
        &self,
        endpoint: &Endpoint,
        target: Target,
        trust: Trust,
    ) -> Result<Box<dyn UdpSession>, OutboundError> {
        // Vision is a TCP flow: Xray sends UDP with an empty addons field even
        // when the share link sets xtls-rprx-vision (the flow stays in the
        // config for TCP). `encode_request_with_command` drops the flow for
        // `cmd = UDP` and no Vision padder wraps this stream, so the request is
        // a plain VLESS UDP one (T266: the old early rejection made UDP fail
        // where Xray works).
        // Registered before the dial so the auto preconnect gate pauses
        // refill for the whole lifetime of the session (T211). The guard
        // is moved into the session; a failed setup drops it here.
        let guard = UdpActiveGuard::enter(&self.udp_active);
        let mut stream = self.connect_stream(endpoint, trust).await?.0;
        // UDP carries no addons, so the cached Vision prefix must not be
        // reused here.
        let request = encoding::encode_request_with_command(
            &target,
            self.uuid,
            self.flow,
            VlessCommand::Udp,
        )?;
        stream.write_all(&request).await?;
        stream.flush().await?;
        // The response header arrives with the first reply; `VlessResponse`
        // strips it lazily, exactly as on the TCP path.
        let framed: BoxedStream = Box::new(VlessResponse::new(stream, None));
        Ok(Box::new(VlessUdpSession {
            stream: Some(framed),
            buffer: BytesMut::new(),
            _guard: Some(guard),
        }))
    }

    /// Wraps `stream` for one TCP request: the request header is sent lazily
    /// and the response header is stripped on the first read.
    async fn open(
        &self,
        stream: BoxedStream,
        target: Target,
        splice: Option<Arc<DownlinkSplice>>,
    ) -> Result<VlessResponse<BoxedStream>, OutboundError> {
        let request =
            encoding::encode_with_prefix_inline(&self.prefix, &target, VlessCommand::Tcp)?;
        // The header is not written here: Xray's buffered writer sends it
        // together with the first body bytes (or before the first read for
        // server-speaks-first protocols), so the Vision padding can hide it.
        // The response header is not awaited either: Xray/V2Ray send it with
        // the first response payload, so blocking on it would stall every
        // client-speaks-first protocol (HTTP, TLS inside the tunnel, ...)
        // until the target answers. `VlessResponse` strips it on first read.
        let vision =
            matches!(self.flow, Some(Flow::XtlsRprxVision)).then(|| VisionUnpadder::new(self.uuid));
        // The uplink direct-copy handshake needs a transport that owns its
        // socket below the outer TLS: only then may the padder send
        // `command = 2`, because the peer stops decrypting the uplink there.
        let raw_uplink = splice
            .as_ref()
            .is_some_and(|splice| splice.raw_uplink_supported());
        let padder = matches!(self.flow, Some(Flow::XtlsRprxVision))
            .then(|| VisionPadder::new(self.uuid).with_raw_uplink(raw_uplink));
        Ok(VlessResponse::new(stream, vision)
            .with_header(request)
            .with_padder(padder)
            .with_splice(splice))
    }
}

impl VlessOutbound {
    /// Network-change invalidation (T225): pooled tunnels and XHTTP
    /// connections belong to the dead path and are dropped now, instead
    /// of being handed to the next flow to fail by timeout. The VLESS
    /// Encryption ticket cache and the process-wide TLS session cache
    /// deliberately survive, so the next dial still replays 0-RTT /
    /// resumed TLS on the new path.
    fn rebind_pools(&self) -> crate::outbound::RebindStats {
        let mut stats = crate::outbound::RebindStats::default();
        if let Some(pool) = &self.preconnect {
            stats.tunnels_dropped += pool.invalidate();
            stats.pools_cleared += 1;
        }
        stats.tunnels_dropped += self.xhttp_pool.invalidate();
        stats.tunnels_dropped += self.xhttp_h1_pool.invalidate();
        stats.tunnels_dropped += self.grpc_pool.clear();
        stats.pools_cleared += 3;
        stats
    }
}

impl Outbound for VlessOutbound {
    fn connect<'a>(
        &'a self,
        target: Target,
    ) -> Pin<Box<dyn Future<Output = Result<BoxedStream, OutboundError>> + Send + 'a>> {
        Box::pin(async move {
            let endpoint = self
                .endpoint
                .as_ref()
                .ok_or(OutboundError::MissingEndpoint)?;
            self.connect_to(endpoint, target).await
        })
    }

    /// Early dial (T219): a speculative tunnel for the next TCP stream.
    ///
    /// It stands down ([`OutboundError::Unsupported`]) while a 0-RTT ticket
    /// is cached: the ordinary dial replays that ticket in one cheap flight,
    /// and a preconnect must never replay it itself, so a full exchange here
    /// would only refresh the ticket and put its cost in front of the
    /// request (T246). Without a ticket it dials a full 1-RTT exchange, so a
    /// tunnel discarded unused (wrong route, aborted client handshake) never
    /// touches the ticket cache. Only plain TCP streams qualify, exactly like
    /// the pool; other transports manage their own connection reuse and
    /// report `Unsupported` without dialing.
    fn preconnect<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<ReadyTunnel, OutboundError>> + Send + 'a>> {
        Box::pin(async move {
            if let TransportKind::Xhttp(options) = &self.transport {
                let endpoint = self
                    .endpoint
                    .as_ref()
                    .ok_or(OutboundError::MissingEndpoint)?;
                let options = options.clone();
                let endpoint = endpoint.clone();
                // Warm one h2 connection ahead of the first request
                // (T238). XHTTP has no ReadyTunnel shape: the warmed
                // connection lives in the pool, so report `Unsupported`
                // and the caller falls back to `connect()`, which
                // acquires the warm lease. A failed warm dial is
                // swallowed for the same reason: `connect()` surfaces
                // the real error on its own dial.
                let _ = tokio::time::timeout(
                    DEFAULT_CONNECT_TIMEOUT,
                    self.warm_xhttp_connection(&endpoint, &options, &Trust::Platform, true),
                )
                .await;
                return Err(OutboundError::Unsupported("preconnect".to_string()));
            }
            if !matches!(self.transport, TransportKind::Tcp) {
                return Err(OutboundError::Unsupported("preconnect".to_string()));
            }
            let endpoint = self
                .endpoint
                .as_ref()
                .ok_or(OutboundError::MissingEndpoint)?;
            // A ready pooled tunnel is the cheapest early dial: hand it out
            // instead of paying a fresh handshake. The refill after the
            // connection succeeds is triggered by `connect_preconnected`.
            if let Some(tunnel) = self.take_preconnected(endpoint, &Trust::Platform).await {
                return Ok(tunnel);
            }
            // The ordinary dial replays a cached 0-RTT ticket; this
            // speculative one must not (a discarded tunnel would only
            // refresh it), so it yields instead of paying a full exchange.
            if self.has_cached_ticket() {
                return Err(OutboundError::Unsupported("preconnect".to_string()));
            }
            let (stream, splice) = self.dial_preconnected(endpoint, &Trust::Platform).await?;
            Ok(ReadyTunnel::new(stream, splice, endpoint.clone()))
        })
    }

    /// Uses an early-dialed tunnel for `target`. A tunnel the peer closed
    /// while the caller was talking to its client is discarded and replaced
    /// by a fresh dial, matching the pool's stale-entry policy.
    fn connect_preconnected<'a>(
        &'a self,
        mut tunnel: ReadyTunnel,
        target: Target,
    ) -> Pin<Box<dyn Future<Output = Result<BoxedStream, OutboundError>> + Send + 'a>> {
        Box::pin(async move {
            let endpoint = tunnel.endpoint().clone();
            let opened = if tunnel.is_alive() {
                let (stream, splice) = tunnel.into_parts();
                self.open(stream, target, splice).await?
            } else {
                let (stream, splice, _) = self.connect_stream(&endpoint, Trust::Platform).await?;
                self.open(stream, target, splice).await?
            };
            // The early dial is the main path once pooled tunnels exist, so
            // the auto refill that `connect_inner` does after a success has
            // to happen here too: otherwise consuming a pooled tunnel would
            // leave the pool empty forever.
            if self.preconnect_is_auto() {
                self.spawn_preconnect_refill(&endpoint, &Trust::Platform);
            }
            Ok(Box::new(opened) as BoxedStream)
        })
    }

    fn open_udp<'a>(&'a self, target: Target) -> OpenUdpFuture<'a> {
        Box::pin(async move {
            let endpoint = self
                .endpoint
                .as_ref()
                .ok_or(OutboundError::MissingEndpoint)?;
            self.open_udp_to(endpoint, target).await
        })
    }

    fn rebind(&self) -> crate::outbound::RebindStats {
        self.rebind_pools()
    }
}

impl crate::mux::MuxCarrier for VlessOutbound {
    fn open_carrier(
        &self,
    ) -> Pin<Box<dyn Future<Output = Result<BoxedStream, OutboundError>> + Send + '_>> {
        Box::pin(async move {
            let endpoint = self
                .endpoint
                .as_ref()
                .ok_or(OutboundError::MissingEndpoint)?;
            self.connect_mux_to(endpoint).await
        })
    }

    fn open_native_udp<'a>(&'a self, target: Target) -> OpenUdpFuture<'a> {
        // Vision answers `Unsupported`, which lets the mux layer keep QUIC on
        // XUDP; plain VLESS carries UDP natively (`cmd = UDP`).
        self.open_udp(target)
    }

    fn rebind(&self) -> crate::outbound::RebindStats {
        self.rebind_pools()
    }
}

/// VLESS UDP stream: the proxy connection after a `cmd = UDP` request header.
///
/// Xray frames each datagram as `length:u16 BE | payload` in both directions
/// (`LengthPacketReader`/`MultiLengthPacketWriter` in Xray-core). One session
/// is bound to one target, so datagrams carry no address.
struct VlessUdpSession {
    /// The duplex stream until [`UdpSession::take_halves`] splits it.
    stream: Option<BoxedStream>,
    /// Received bytes not yet parsed into a complete datagram.
    buffer: BytesMut,
    /// Keeps the outbound's active-UDP count raised until this session ends.
    _guard: Option<UdpActiveGuard>,
}

/// Write half of a split [`VlessUdpSession`].
struct VlessUdpSend {
    stream: tokio::io::WriteHalf<BoxedStream>,
}

/// Read half of a split [`VlessUdpSession`].
struct VlessUdpRecv {
    stream: tokio::io::ReadHalf<BoxedStream>,
    buffer: BytesMut,
    _guard: UdpActiveGuard,
}

/// The error of using a session whose stream now lives in its halves.
fn halves_taken() -> OutboundError {
    io::Error::new(
        io::ErrorKind::BrokenPipe,
        "VLESS UDP stream was split into halves",
    )
    .into()
}

/// Writes one datagram as `length:u16 BE | payload`.
async fn write_datagram<W: AsyncWrite + Unpin>(
    stream: &mut W,
    payload: &[u8],
) -> Result<(), OutboundError> {
    let length = u16::try_from(payload.len()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "UDP payload exceeds 65535 bytes",
        )
    })?;
    // Length prefix and payload go out as one vectored write: on a TLS
    // stream they become one record and one flush, not two. tokio has no
    // `write_all_vectored`, so advance the two slices by hand until both are
    // on the wire.
    let length = length.to_be_bytes();
    let mut head: &[u8] = &length;
    let mut body = payload;
    loop {
        let bufs = [IoSlice::new(head), IoSlice::new(body)];
        let written = stream.write_vectored(&bufs).await?;
        if written == 0 {
            return Err(io::Error::from(io::ErrorKind::WriteZero).into());
        }
        if written < head.len() {
            head = &head[written..];
        } else {
            body = &body[written - head.len()..];
            head = &[];
        }
        if head.is_empty() && body.is_empty() {
            break;
        }
    }
    stream.flush().await?;
    Ok(())
}

/// One concatenated buffer and one flush for the whole burst; on the wire the
/// length-prefixed records are byte-identical to single sends.
async fn write_batch<W: AsyncWrite + Unpin>(
    stream: &mut W,
    payloads: &[Bytes],
) -> Result<(), OutboundError> {
    if payloads.is_empty() {
        return Ok(());
    }
    let total: usize = payloads.iter().map(|p| p.len() + 2).sum();
    let mut packet = BytesMut::with_capacity(total);
    for payload in payloads {
        let length = u16::try_from(payload.len()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "UDP payload exceeds 65535 bytes",
            )
        })?;
        packet.extend_from_slice(&length.to_be_bytes());
        packet.extend_from_slice(payload);
    }
    stream.write_all(&packet).await?;
    stream.flush().await?;
    Ok(())
}

/// Reads one length-prefixed datagram, keeping the unparsed tail in `buffer`.
async fn read_datagram<R: AsyncRead + Unpin>(
    stream: &mut R,
    buffer: &mut BytesMut,
) -> Result<Bytes, OutboundError> {
    loop {
        if buffer.len() >= 2 {
            let length = usize::from(u16::from_be_bytes([buffer[0], buffer[1]]));
            if buffer.len() >= 2 + length {
                buffer.advance(2);
                return Ok(buffer.split_to(length).freeze());
            }
        }
        if stream.read_buf(buffer).await? == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "VLESS UDP stream closed mid-datagram",
            )
            .into());
        }
    }
}

/// RAII counter of live UDP sessions on one outbound (T211 auto gate).
struct UdpActiveGuard(Arc<AtomicUsize>);

impl UdpActiveGuard {
    fn enter(counter: &Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::Relaxed);
        Self(Arc::clone(counter))
    }
}

impl Drop for UdpActiveGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

impl UdpSession for VlessUdpSession {
    fn send<'a>(
        &'a mut self,
        payload: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<(), OutboundError>> + Send + 'a>> {
        Box::pin(async move {
            let stream = self.stream.as_mut().ok_or_else(halves_taken)?;
            write_datagram(stream, payload).await
        })
    }

    fn send_batch<'a>(
        &'a mut self,
        payloads: &'a [Bytes],
    ) -> Pin<Box<dyn Future<Output = Result<(), OutboundError>> + Send + 'a>> {
        Box::pin(async move {
            let stream = self.stream.as_mut().ok_or_else(halves_taken)?;
            write_batch(stream, payloads).await
        })
    }

    fn take_halves(&mut self) -> Option<(Box<dyn UdpSend>, Box<dyn UdpRecv>)> {
        let stream = self.stream.take()?;
        let guard = self._guard.take()?;
        let buffer = std::mem::take(&mut self.buffer);
        let (read, write) = tokio::io::split(stream);
        Some((
            Box::new(VlessUdpSend { stream: write }),
            Box::new(VlessUdpRecv {
                stream: read,
                buffer,
                _guard: guard,
            }),
        ))
    }

    fn recv(&mut self) -> Pin<Box<dyn Future<Output = Result<Bytes, OutboundError>> + Send + '_>> {
        Box::pin(async move {
            let stream = self.stream.as_mut().ok_or_else(halves_taken)?;
            read_datagram(stream, &mut self.buffer).await
        })
    }
}

impl UdpSend for VlessUdpSend {
    fn send_batch<'a>(
        &'a mut self,
        payloads: &'a [Bytes],
    ) -> Pin<Box<dyn Future<Output = Result<(), OutboundError>> + Send + 'a>> {
        Box::pin(async move { write_batch(&mut self.stream, payloads).await })
    }
}

impl UdpRecv for VlessUdpRecv {
    fn recv(&mut self) -> Pin<Box<dyn Future<Output = Result<Bytes, OutboundError>> + Send + '_>> {
        Box::pin(async move { read_datagram(&mut self.stream, &mut self.buffer).await })
    }
}

/// Redials the XHTTP upload connection through the same transport security.
struct XhttpDialer {
    outbound: VlessOutbound,
    endpoint: Endpoint,
    trust: Trust,
}

impl crate::transport::xhttp::Dialer for XhttpDialer {
    fn dial(&self) -> Pin<Box<dyn Future<Output = io::Result<BoxedStream>> + Send + '_>> {
        Box::pin(async move {
            let (stream, _, _) = self
                .outbound
                .secure_stream(&self.endpoint, &self.trust, false)
                .await
                .map_err(|error| io::Error::other(error.to_string()))?;
            Ok(stream)
        })
    }
}

/// Maps an XHTTP error into the outbound error chain.
fn xhttp_error(error: crate::transport::xhttp::XhttpError) -> OutboundError {
    crate::transport::TransportError::from(error).into()
}

/// How the TLS handshake trusts the server certificate.
#[derive(Clone, Debug)]
enum Trust {
    /// System/platform root store.
    Platform,
    /// Explicit roots, only used by host tests.
    #[cfg(test)]
    Roots(Vec<rustls::pki_types::CertificateDer<'static>>),
}

fn security_from_tls(tls: Option<TlsClientOptions>) -> VlessSecurity {
    match tls {
        Some(options) => VlessSecurity::Tls(options),
        None => VlessSecurity::None,
    }
}

/// Whether a failed REALITY handshake may succeed with the other ClientHello
/// shape.
///
/// A server that cannot complete our hello answers with an alert or a
/// decryption failure before any certificate: that is what the other shape
/// (hybrid or X25519-only) can fix. Decoy classification is final, and a
/// timeout has no budget left for a retry.
fn retryable_handshake_error(err: &TlsError) -> bool {
    // Only a handshake-level failure can be fixed by another hello shape:
    // configuration errors, a decoy session or an untrusted certificate are
    // final.
    matches!(err, TlsError::RealityHandshake(_))
}

/// Runs one REALITY handshake, with or without the hybrid key share.
async fn reality_handshake(
    tcp: TcpStream,
    options: &RealityClientOptions,
    trust: &Trust,
    include_hybrid: bool,
) -> Result<RealityStream, TlsError> {
    match trust {
        Trust::Platform if include_hybrid => connect_reality(tcp, options).await,
        Trust::Platform => connect_reality_x25519(tcp, options).await,
        #[cfg(test)]
        Trust::Roots(roots) if include_hybrid => {
            connect_reality_with_roots(tcp, options, roots.clone()).await
        }
        #[cfg(test)]
        Trust::Roots(roots) => connect_reality_x25519_with_roots(tcp, options, roots.clone()).await,
    }
}

/// Keeps a decoy handshake distinguishable from generic TLS failures.
fn map_reality_error(err: TlsError) -> OutboundError {
    match err {
        TlsError::RealityDecoy => OutboundError::RealityDecoy,
        other => OutboundError::Tls(other),
    }
}

/// Uplink bytes the Vision padder may buffer before it applies backpressure.
///
/// The padder can encode a write it could not hand to the stream; past this
/// the adapter stops accepting new writes instead of growing without limit.
const MAX_PENDING_WRITE: usize = 128 * 1024;

/// Inner read outcome that arrived in the same poll that already delivered
/// bytes to the caller.
///
/// Returning it now would make the caller lose the delivered bytes (an
/// `AsyncRead` poll returns either bytes or an error), and dropping it would
/// lose it forever when the stream reports it only once. It is kept and
/// reported by the next poll, like [`Transfer`](crate::relay::Transfer)'s
/// deferred source error after a staged burst.
#[derive(Debug)]
enum DeferredRead {
    Error(io::Error),
    Eof,
}

/// Wakes every task that may be waiting on the uplink write side.
///
/// The inner stream has one write-waker slot, but two tasks can wait on it:
/// the writer (whose poll owns the slot) and the reader, which either parks on
/// an unsent request header (T322 W5) or drains the writer's queue from its
/// read path (T288/T289/T316). Registering either raw waker would lose the
/// other one when the slot owner is cancelled, so the registered waker is this
/// broadcast: it holds both and a wake reaches whichever tasks are still
/// alive.
#[derive(Default)]
struct WriteWake {
    /// Both waiters under one lock: a registration updates both and a wake
    /// takes both, so a second mutex only ever cost an extra lock/unlock per
    /// write poll.
    slots: std::sync::Mutex<WriteWakeSlots>,
}

#[derive(Default)]
struct WriteWakeSlots {
    /// Waker of the task that currently polls the inner writer.
    current: Option<Waker>,
    /// Waker of the reader that may need the same wake.
    reader: Option<Waker>,
}

impl WriteWake {
    /// Registers the polling task (and the parked reader) in the slots.
    ///
    /// A waker clone is an atomic refcount pair on every write poll, and in a
    /// relay the same two tasks re-register over and over: keep the stored
    /// waker when `will_wake` says it is the same task.
    fn register(&self, current: &Waker, reader: Option<&Waker>) {
        let mut slots = self.slots.lock().expect("write wake");
        if !slots.current.as_ref().is_some_and(|w| w.will_wake(current)) {
            slots.current = Some(current.clone());
        }
        if let Some(reader) = reader
            && !slots.reader.as_ref().is_some_and(|w| w.will_wake(reader))
        {
            slots.reader = Some(reader.clone());
        }
    }

    /// Records the parked reader without touching the polling task's slot
    /// (the header path registered the writer's waker already).
    fn park_reader(&self, reader: &Waker) {
        let mut slots = self.slots.lock().expect("write wake");
        if !slots.reader.as_ref().is_some_and(|w| w.will_wake(reader)) {
            slots.reader = Some(reader.clone());
        }
    }

    /// Drops both wakers: nobody waits on the slot any more, and they must
    /// not keep their tasks alive through this stream.
    fn clear(&self) {
        let mut slots = self.slots.lock().expect("write wake");
        slots.current = None;
        slots.reader = None;
    }
}

impl std::task::Wake for WriteWake {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        let (current, reader) = {
            let mut slots = self.slots.lock().expect("write wake");
            (slots.current.take(), slots.reader.take())
        };
        // The same task may be both waiters (read path polling the header
        // with no parked writer): wake it once, not twice.
        if let (Some(current), Some(reader)) = (&current, &reader)
            && current.will_wake(reader)
        {
            current.wake_by_ref();
            return;
        }
        if let Some(waker) = current {
            waker.wake();
        }
        if let Some(waker) = reader {
            waker.wake();
        }
    }
}

/// Registers `poll_waker` (and optionally a second waiter) in the shared write
/// broadcast and returns the waker to hand to the inner stream.
fn broadcast_waker(
    write_wake: &mut Option<Arc<WriteWake>>,
    poll_waker: &Waker,
    reader: Option<&Waker>,
) -> Waker {
    let broadcast = match write_wake {
        Some(broadcast) => Arc::clone(broadcast),
        None => {
            let broadcast = Arc::new(WriteWake::default());
            *write_wake = Some(Arc::clone(&broadcast));
            broadcast
        }
    };
    broadcast.register(poll_waker, reader);
    Waker::from(broadcast)
}

/// Polls the inner writer with a waker that also carries the parked reader.
///
/// A writer registering in the single write slot after the reader parked must
/// not drop the reader's only wake: the registration becomes the [`WriteWake`]
/// broadcast holding both, so cancelling either task cannot strand the other.
/// With no parked reader this is exactly `poll(cx)` (no waker clone, no lock).
fn poll_uplink<T>(
    reader_waker: &Option<Waker>,
    write_wake: &mut Option<Arc<WriteWake>>,
    cx: &mut Context<'_>,
    poll: impl FnOnce(&mut Context<'_>) -> Poll<T>,
) -> Poll<T> {
    match reader_waker {
        Some(reader) => {
            let waker = broadcast_waker(write_wake, cx.waker(), Some(reader));
            poll(&mut Context::from_waker(&waker))
        }
        None => poll(cx),
    }
}

/// Stream adapter that strips the VLESS response header from the first
/// server-to-client bytes, and Vision padding when the flow is
/// `xtls-rprx-vision`.
///
/// The server writes the response header together with its first payload (or
/// not at all until it has something to say), so it is consumed lazily on the
/// first read instead of blocking the connect path. Bytes that arrive after
/// the header stay buffered and are delivered to the caller unchanged.
struct VlessResponse<S> {
    inner: S,
    /// Encoded VLESS request header, sent together with the first body
    /// bytes (or before the first read) like Xray's buffered writer.
    header: encoding::RequestHeader,
    /// At least one byte of the VLESS request header reached the inner
    /// writer. Once true, a 0-RTT failure can no longer prove the request was
    /// not processed, so a retry needs the caller's idempotence promise (S4).
    request_started: bool,
    /// Received bytes not yet delivered: the response header until it is
    /// complete, then the start of the payload.
    buffered: BytesMut,
    /// Outcome of the inner read that arrived after bytes were delivered in
    /// the same poll: reported by the next poll ([`DeferredRead`]).
    deferred_read: Option<DeferredRead>,
    /// Whether the response header has been consumed.
    header_consumed: bool,
    /// Vision downlink unpadder, present only for the Vision flow.
    vision: Option<VisionUnpadder>,
    /// Vision uplink padder, present only for the Vision flow.
    padder: Option<VisionPadder>,
    /// Encoded padding blocks not yet accepted by the inner writer.
    pending_write: BytesMut,
    /// Switch to the raw downlink once Vision requests direct copy.
    splice: Option<Arc<DownlinkSplice>>,
    /// Waker of the task currently waiting for the uplink to drain.
    ///
    /// The read path drains `pending_write` opportunistically (T288/T289),
    /// but it must not register the reader's waker on the inner stream's
    /// write readiness: a split stream has one write-waker slot, so that
    /// overwrites the writer's registration and the writer sleeps forever
    /// (T316). `None` when nobody waits on the uplink.
    write_waker: Option<Waker>,
    /// Reader waker waiting for a still-unsent request header.
    ///
    /// The first read may have to finish writing the header; when that write
    /// is pending the reader has no registration anywhere, so it is kept
    /// here and woken once the header is fully sent (T322 W5).
    header_waker: Option<Waker>,
    /// Waker of the reader parked in the inner read slot.
    ///
    /// The inner stream has one write-waker slot. A writer that registers
    /// there *after* the reader parked (a direct body write, the final flush
    /// of `poll_flush`, `poll_shutdown`) would replace the only wake the
    /// reader has for uplink progress: cancelling that writer then leaves a
    /// dead waker in the slot and the reader sleeps forever behind it (T597).
    /// While this is set, every write-side registration is a [`WriteWake`]
    /// broadcast that also carries the reader.
    reader_waker: Option<Waker>,
    /// Broadcast waker registered in the inner write slot while a header
    /// write or a read-path drain is pending: it wakes both the polling
    /// writer and the reader, so cancelling one of them cannot leave the
    /// other behind a dead waker.
    write_wake: Option<Arc<WriteWake>>,
    /// Bytes reached the inner writer since its last successful flush.
    ///
    /// The read path must flush them before it waits for the downlink (T364),
    /// but with nothing written it can skip the flush and the waker
    /// bookkeeping entirely (T412).
    uplink_dirty: bool,
    /// A Vision `command = 2` block was queued: the transport may switch its
    /// uplink to raw copy only once this block fully left the outer TLS.
    ///
    /// Until then no new byte may be encrypted after it: the peer stops
    /// decrypting at the command, so a byte that follows through the outer
    /// TLS would corrupt the inner stream. Writes are held (Pending) until
    /// the block is flushed.
    uplink_direct_pending: bool,
}

impl<S> VlessResponse<S> {
    fn new(inner: S, vision: Option<VisionUnpadder>) -> Self {
        Self {
            inner,
            header: encoding::RequestHeader::empty(),
            request_started: false,
            buffered: BytesMut::new(),
            deferred_read: None,
            header_consumed: false,
            vision,
            padder: None,
            pending_write: BytesMut::new(),
            splice: None,
            write_waker: None,
            header_waker: None,
            reader_waker: None,
            write_wake: None,
            uplink_dirty: false,
            uplink_direct_pending: false,
        }
    }

    /// Whether any byte of the VLESS request header reached the inner writer.
    /// Used by [`ZeroRttRetry`] (body bytes are tracked by its replay buffer):
    /// a 0-RTT failure after this point cannot prove the server did not
    /// process the request.
    fn request_started(&self) -> bool {
        self.request_started
    }

    /// Attaches the request header, sent lazily with the first body write or
    /// the first read.
    fn with_header(mut self, header: encoding::RequestHeader) -> Self {
        self.header = header;
        self
    }

    /// Attaches the uplink Vision padder.
    fn with_padder(mut self, padder: Option<VisionPadder>) -> Self {
        self.padder = padder;
        self
    }

    /// Attaches the direct-copy switch of the TLS layer below.
    fn with_splice(mut self, splice: Option<Arc<DownlinkSplice>>) -> Self {
        // A Vision unpadder that has not finished its padding phase may still
        // see the direct-copy command: keep the TLS layer from reading ahead
        // into the record after the command until it is processed (T425).
        if let Some(splice) = &splice
            && self
                .vision
                .as_ref()
                .is_some_and(|vision| !vision.is_passthrough())
        {
            splice.watch();
        }
        self.splice = splice;
        self
    }
}

/// Bytes pulled from the wire per underlying read.
///
/// The old value was a 512-byte stack scratch: one 64 KiB relay buffer then
/// cost 128 reads, each with its own poll round-trip, TLS record bookkeeping
/// and Vision pass, and the relay wrote the downlink out in 512-byte pieces
/// (T366). 16 KiB is the largest TLS record, so one read returns a whole
/// record, and it bounds the read-ahead `buffered` may hold per connection.
const READ_CHUNK: usize = 16 * 1024;

/// Sets `slot` to `cx`'s waker, reusing the stored one when it is the same
/// task: a waker clone per poll is an atomic refcount pair on every write.
fn set_waker(slot: &mut Option<Waker>, cx: &Context<'_>) {
    match slot {
        Some(waker) if waker.will_wake(cx.waker()) => {}
        _ => *slot = Some(cx.waker().clone()),
    }
}

impl<S: AsyncRead + Unpin> VlessResponse<S> {
    /// Pulls more bytes from the wire into `buffered`; `false` means EOF.
    fn read_more(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        self.buffered.reserve(READ_CHUNK);
        // Read straight into the spare capacity of `buffered` without
        // zeroing it: `resize` would memset the whole chunk on every poll,
        // and a TLS read fills at most one record of it. A stack scratch plus
        // extend_from_slice would copy the bytes a second time.
        let spare = self.buffered.spare_capacity_mut();
        let len = READ_CHUNK.min(spare.len());
        let mut read_buf = ReadBuf::uninit(&mut spare[..len]);
        let polled = Pin::new(&mut self.inner).poll_read(cx, &mut read_buf);
        if polled.is_pending() {
            // While the inner read is pending the reader is registered in the
            // read slot; a writer registering in the write slot afterwards
            // must carry this waker too (T597).
            self.reader_waker = Some(cx.waker().clone());
        }
        ready!(polled)?;
        let filled = read_buf.filled().len();
        // SAFETY: the inner reader initialized exactly `filled` bytes of the
        // spare capacity it was given, and the length is only raised now.
        unsafe { self.buffered.advance_mut(filled) };
        Poll::Ready(Ok(filled > 0))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for VlessResponse<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        // This poll supersedes the previous read-slot registration: it is set
        // again only if this poll really parks in the inner read (T597).
        this.reader_waker = None;
        // No room in the caller's buffer: nothing to do, and never read ahead
        // into `buffered` on behalf of a poll that cannot deliver (standard
        // AsyncRead contract for an empty buffer).
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        // An outcome of the inner stream kept from the previous poll (bytes
        // were delivered then) is reported before reading anything else.
        if let Some(deferred) = this.deferred_read.take() {
            return match deferred {
                DeferredRead::Error(error) => Poll::Ready(Err(error)),
                DeferredRead::Eof => Poll::Ready(Ok(())),
            };
        }
        // Uplink work is only polled when there is some (T412): on a bulk
        // downlink the request header is out and nothing is queued, so the
        // reader used to clone a waker and flush the inner writer on every
        // poll for no reason.
        let uplink_idle = this.header.is_empty()
            && this.pending_write.is_empty()
            && !this.uplink_dirty
            && !this.uplink_direct_pending;
        if !uplink_idle {
            // Uplink work done from the read path runs under the waiting
            // writer's waker, never the reader's: the inner stream has one
            // waker slot per direction, so the reader's registration would
            // overwrite the writer's and the writer would never wake again
            // (T316).
            let uplink_waker = this
                .write_waker
                .clone()
                .unwrap_or_else(|| cx.waker().clone());
            let mut uplink_cx = Context::from_waker(&uplink_waker);
            // Server-speaks-first: the request header must be on the wire
            // before any response can arrive.
            match this.poll_header(&mut uplink_cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending => {
                    // The write side kept the reader out of both waker slots:
                    // park its waker here so the completing header wakes it
                    // (T322 W5), and put it in the broadcast too so a wake
                    // that races with the writer's cancellation reaches it.
                    this.header_waker = Some(cx.waker().clone());
                    if let Some(broadcast) = &this.write_wake {
                        broadcast.park_reader(cx.waker());
                    }
                    return Poll::Pending;
                }
            }
            // Keep a queued Vision block moving while waiting for the
            // downlink: a large write is accepted past the socket's buffer,
            // and only the server's downstream echo frees the space. If the
            // read path never drains it, write-then-read callers deadlock
            // (T289: 1 MiB echo over VLESS+Vision+TLS left 835 KiB queued
            // while the read waited).
            if let Poll::Ready(Err(err)) = this.drain_uplink_from_read(cx) {
                return Poll::Ready(Err(err));
            }
        }
        loop {
            // A Vision write is accepted whole even when the inner writer
            // took only a part of it (`poll_write` must report the caller's
            // buffer as written). This task is the only one that can push the
            // rest out, so drain it while the caller waits for the downlink:
            // otherwise a write-then-read peer waits forever for an echo of
            // bytes still sitting in `pending_write` (T288).
            if !this.pending_write.is_empty()
                && let Poll::Ready(Err(err)) = this.drain_uplink_from_read(cx)
            {
                return Poll::Ready(Err(err));
            }
            if !this.header_consumed {
                // Zero-copy parse (`version | addons_len | addons`); `Short`
                // is "need more bytes", a bad version is final (T176).
                match encoding::decode_response(&this.buffered) {
                    Ok(header) => {
                        let consumed = header.consumed();
                        this.buffered.advance(consumed);
                        this.header_consumed = true;
                        crate::stage::StageTrace::mark_current(crate::stage::Stage::Resp);
                        continue;
                    }
                    Err(VlessError::UnsupportedVersion(version)) => {
                        log::warn!(
                            "vless: response header has unsupported version {version} (expected {VLESS_VERSION})"
                        );
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!(
                                "invalid VLESS response header: unsupported VLESS version {version} (expected {VLESS_VERSION})"
                            ),
                        )));
                    }
                    Err(VlessError::Short) => match ready!(this.read_more(cx))? {
                        true => continue,
                        false => {
                            log::warn!("vless: response header truncated");
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "VLESS response header truncated",
                            )));
                        }
                    },
                    Err(_) => unreachable!("decode_response only yields Short/UnsupportedVersion"),
                }
            }

            let mut need_more = false;
            if let Some(vision) = this.vision.as_mut() {
                // Once the padding phase is over the unpadder only copies
                // bytes through; skip it and let the plain path below hand
                // `buffered` (or the wire directly) to the caller (T366).
                if !vision.is_passthrough() {
                    // Unpad straight into the caller's buffer (T412): the
                    // content of each block used to pass through an
                    // intermediate `ready` buffer, so a padded downlink paid
                    // two copies per byte instead of one.
                    let before = buf.filled().len();
                    vision.push_sink(&mut this.buffered, buf);
                    if vision.is_passthrough()
                        && let Some(splice) = &this.splice
                    {
                        // The padding phase is over: no command can arrive
                        // any more, full read-ahead is safe (T425).
                        splice.unwatch();
                    }
                    if let Some(padder) = this.padder.as_mut() {
                        padder.observe(&buf.filled()[before..]);
                    }
                    if vision.take_direct()
                        && let Some(splice) = &this.splice
                    {
                        splice.request();
                    }
                    if buf.filled().len() > before {
                        crate::stage::StageTrace::mark_current(crate::stage::Stage::First);
                        return Poll::Ready(Ok(()));
                    }
                    need_more = !vision.is_passthrough();
                }
            }
            // `buffered` is the caller's only while the unpadder is not
            // holding it: in a padding phase the leftover bytes are an
            // incomplete block, not payload.
            let passthrough = this
                .vision
                .as_ref()
                .is_none_or(VisionUnpadder::is_passthrough);
            let mut delivered = false;
            if passthrough && !this.buffered.is_empty() {
                let len = buf.remaining().min(this.buffered.len());
                buf.put_slice(&this.buffered[..len]);
                this.buffered.advance(len);
                crate::stage::StageTrace::mark_current(crate::stage::Stage::First);
                if buf.remaining() == 0 {
                    return Poll::Ready(Ok(()));
                }
                // Keep filling the caller's buffer with the inner stream
                // below instead of returning one read-ahead chunk per poll:
                // the relay then moves one 64 KiB buffer per wakeup, not
                // four 16 KiB ones (T369).
                delivered = true;
            }

            if need_more {
                match ready!(this.read_more(cx))? {
                    true => continue,
                    false => {
                        // A clean EOF at a Vision block boundary is a normal
                        // end of stream: Xray closes without a final block
                        // when the padding phase never saw an end command.
                        // Only a partially received block is an error.
                        let clean_eof = this.buffered.is_empty()
                            && this
                                .vision
                                .as_ref()
                                .is_some_and(VisionUnpadder::is_clean_eof);
                        if clean_eof {
                            return Poll::Ready(Ok(()));
                        }
                        log::warn!("vless: vision padding truncated");
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "Vision padding truncated",
                        )));
                    }
                }
            }
            let before = buf.filled().len();
            let polled = Pin::new(&mut this.inner).poll_read(cx, buf);
            if polled.is_pending() && !delivered {
                // Parked in the inner read slot: recorded so a writer that
                // registers in the write slot afterwards includes this reader
                // in its broadcast (T597).
                this.reader_waker = Some(cx.waker().clone());
            }
            if matches!(polled, Poll::Ready(Ok(()))) {
                if let Some(padder) = this.padder.as_mut() {
                    padder.observe(&buf.filled()[before..]);
                }
                if buf.filled().len() > before {
                    crate::stage::StageTrace::mark_current(crate::stage::Stage::First);
                }
            }
            if delivered {
                // Bytes are already in the caller's buffer: an error cannot be
                // returned now without the caller losing them, but it must not
                // be dropped either (a stream may report it only once). Keep
                // it, and a same-poll EOF too, for the next poll.
                match polled {
                    Poll::Ready(Err(error)) => {
                        this.deferred_read = Some(DeferredRead::Error(error));
                        return Poll::Ready(Ok(()));
                    }
                    Poll::Ready(Ok(())) if buf.filled().len() == before => {
                        this.deferred_read = Some(DeferredRead::Eof);
                        return Poll::Ready(Ok(()));
                    }
                    _ => return Poll::Ready(Ok(())),
                }
            }
            return polled;
        }
    }
}

impl<S: AsyncWrite + Unpin> VlessResponse<S> {
    /// Wakes a reader parked on the request header once it is fully written.
    fn header_finished(&mut self) {
        if let Some(waker) = self.header_waker.take() {
            waker.wake();
        }
        self.clear_write_wake();
    }

    /// Drops both wakers of the write broadcast: nobody waits on the write
    /// slot any more, and the broadcast must not keep its tasks alive.
    fn clear_write_wake(&mut self) {
        if let Some(broadcast) = &self.write_wake {
            broadcast.clear();
        }
    }

    /// Waker to register in the inner write slot: the shared broadcast when
    /// one exists (it carries every task that may wait on the slot), the raw
    /// waker otherwise.
    fn uplink_broadcast(&mut self, poll_waker: &Waker, reader: Option<&Waker>) -> Waker {
        broadcast_waker(&mut self.write_wake, poll_waker, reader)
    }

    /// Drains queued uplink work from the read path.
    ///
    /// The inner stream is polled with the parked writer's waker, never the
    /// reader's alone (T316). A writer whose queue was completed here is
    /// woken: the drain consumed its readiness registration, so without the
    /// wake it would sleep until an unrelated event on the socket.
    ///
    /// While a writer is parked, the registered waker is a broadcast holding
    /// both tasks (T588): the writer may be cancelled between this poll and
    /// the writable event, and a raw registration would then wake only the
    /// dead task while the reader, parked behind it, sleeps forever.
    fn drain_uplink_from_read(&mut self, cx: &Context<'_>) -> Poll<io::Result<()>> {
        let parked = self.write_waker.clone();
        let waker = match &parked {
            Some(parked) => self.uplink_broadcast(parked, Some(cx.waker())),
            None => cx.waker().clone(),
        };
        let mut uplink_cx = Context::from_waker(&waker);
        match self.poll_drain_pending(&mut uplink_cx) {
            Poll::Ready(Ok(())) => {
                self.settle_uplink_direct();
                self.clear_write_wake();
                if let Some(waker) = parked {
                    waker.wake();
                }
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }

    /// Writes the pending request header, if any.
    fn poll_header(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let had_header = !self.header.is_empty();
        if had_header {
            // One write-waker slot, two possible waiters (the polling writer
            // and a parked reader): register a broadcast that wakes both, so
            // cancelling one cannot strand the other on a dead waker.
            let waker = self.uplink_broadcast(cx.waker(), None);
            let mut broadcast_cx = Context::from_waker(&waker);
            while !self.header.is_empty() {
                match Pin::new(&mut self.inner)
                    .poll_write(&mut broadcast_cx, self.header.as_slice())
                {
                    Poll::Ready(Ok(0)) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                    Poll::Ready(Ok(written)) => {
                        self.request_started = true;
                        self.uplink_dirty = true;
                        self.header.advance(written);
                    }
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Pending => return Poll::Pending,
                }
            }
        }
        if had_header {
            crate::stage::StageTrace::mark_current(crate::stage::Stage::Hdr);
        }
        // A reader parks on the header write when it cannot register its own
        // waker anywhere; wake it now that the header is on the wire.
        self.header_finished();
        Poll::Ready(Ok(()))
    }

    /// Writes out the pending Vision block, if any.
    fn poll_drain_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.pending_write.is_empty() {
            let polled = poll_uplink(&self.reader_waker, &mut self.write_wake, cx, |cx| {
                Pin::new(&mut self.inner).poll_write(cx, &self.pending_write)
            });
            match polled {
                Poll::Ready(Ok(0)) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Poll::Ready(Ok(written)) => {
                    self.uplink_dirty = true;
                    self.pending_write.advance(written);
                }
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending => return Poll::Pending,
            }
        }
        // An inner writer may accept bytes into its own buffer and still owe
        // the wire a flush (TLS: the record is queued while the socket is
        // full). `poll_write` must report those bytes as written, so the
        // flush is our job; without it a write-then-read caller waits for an
        // echo of bytes that never left the TLS buffer (T364). When nothing
        // was written since the last flush there is nothing to push out, and
        // the read path can skip this call entirely (T412).
        if self.uplink_dirty {
            ready!(poll_uplink(
                &self.reader_waker,
                &mut self.write_wake,
                cx,
                |cx| Pin::new(&mut self.inner).poll_flush(cx)
            ))?;
            self.uplink_dirty = false;
        }
        // Nothing waits on the uplink any more: drop the waker so it cannot
        // keep its task alive through this stream.
        self.write_waker = None;
        Poll::Ready(Ok(()))
    }

    /// After the `command = 2` block is fully flushed through the outer TLS,
    /// let the transport switch its uplink writer to raw copy.
    ///
    /// Called only when [`Self::poll_drain_pending`] returned `Ready(Ok)`,
    /// i.e. the block is on the wire (or in the kernel) and the flush is
    /// done: from then on every byte bypasses rustls, and TCP order keeps
    /// the inner TLS stream intact.
    fn settle_uplink_direct(&mut self) {
        if !self.uplink_direct_pending {
            return;
        }
        self.uplink_direct_pending = false;
        if let Some(splice) = &self.splice {
            splice.request_uplink();
        }
    }

    /// Writes the lazy request header and the caller's first buffer with one
    /// vectored underlying call (T176), instead of header-then-body as two
    /// writes (two TLS records / two syscalls on the first write of every
    /// connection). Partial header writes advance `header` and retry; a
    /// `Pending` after partial progress leaves `buf` unconsumed for the
    /// caller to resend, exactly like [`Self::poll_header`].
    fn poll_write_with_header(
        &mut self,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        loop {
            if self.header.is_empty() {
                let one = [IoSlice::new(buf)];
                return self.poll_write_chain(cx, &one);
            }
            let header_len = self.header.len();
            // The header may be pending: register the broadcast, not the raw
            // waker, so a reader parked on it is not lost to cancellation.
            let waker = self.uplink_broadcast(cx.waker(), None);
            let mut broadcast_cx = Context::from_waker(&waker);
            let chain = [IoSlice::new(self.header.as_slice()), IoSlice::new(buf)];
            match Pin::new(&mut self.inner).poll_write_vectored(&mut broadcast_cx, &chain) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                Poll::Ready(Ok(written)) if written > header_len => {
                    self.request_started = true;
                    self.uplink_dirty = true;
                    self.header.clear();
                    self.header_finished();
                    return Poll::Ready(Ok(written - header_len));
                }
                Poll::Ready(Ok(written)) if written == header_len => {
                    self.request_started = true;
                    self.uplink_dirty = true;
                    self.header.clear();
                    self.header_finished();
                    let one = [IoSlice::new(buf)];
                    return self.poll_write_chain(cx, &one);
                }
                Poll::Ready(Ok(written)) => {
                    self.request_started = true;
                    self.uplink_dirty = true;
                    self.header.advance(written);
                }
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }

    /// Writes the pending block and `bufs` with one underlying call whenever
    /// both are non-empty: a backpressured write then costs one TLS flush
    /// instead of one per piece.
    fn poll_write_chain(
        &mut self,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let [buf] = bufs else {
            ready!(self.poll_drain_pending(cx))?;
            let polled = poll_uplink(&self.reader_waker, &mut self.write_wake, cx, |cx| {
                Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
            });
            if let Poll::Ready(Ok(written)) = &polled {
                self.uplink_dirty |= *written > 0;
            }
            return polled;
        };
        loop {
            if self.pending_write.is_empty() {
                let polled = poll_uplink(&self.reader_waker, &mut self.write_wake, cx, |cx| {
                    Pin::new(&mut self.inner).poll_write(cx, buf)
                });
                if let Poll::Ready(Ok(written)) = &polled {
                    self.uplink_dirty |= *written > 0;
                }
                return polled;
            }
            let pending = self.pending_write.len();
            let result = poll_uplink(&self.reader_waker, &mut self.write_wake, cx, |cx| {
                let chain = [IoSlice::new(&self.pending_write), *buf];
                Pin::new(&mut self.inner).poll_write_vectored(cx, &chain)
            });
            match result {
                Poll::Ready(Ok(0)) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                // Only the pending block went out: keep draining it before
                // the caller's buffer, so a write never reports 0 bytes.
                Poll::Ready(Ok(written)) if written < pending => {
                    self.uplink_dirty = true;
                    self.pending_write.advance(written);
                }
                Poll::Ready(Ok(written)) => {
                    self.uplink_dirty |= written > 0;
                    self.pending_write.clear();
                    // Exactly the pending block went out: keep going so a
                    // non-empty caller buffer is never answered with 0.
                    if written > pending {
                        return Poll::Ready(Ok(written - pending));
                    }
                }
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for VlessResponse<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        set_waker(&mut this.write_waker, cx);
        // The command = 2 block queued the raw-uplink switch: nothing may be
        // encrypted after it, so new writes wait until it is fully flushed.
        if this.uplink_direct_pending {
            match this.poll_drain_pending(cx) {
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Ready(Ok(())) => this.settle_uplink_direct(),
                Poll::Pending => return Poll::Pending,
            }
        }
        // No padding to frame (never had it, or the phase is over) and no
        // queued block: hand the buffer straight to the inner writer. The
        // old path copied every write into `pending_write` only to drain it
        // back out, one full 64 KiB copy per relay buffer (T369).
        let framing = this.padder.as_ref().is_some_and(VisionPadder::is_padding);
        if !framing && this.pending_write.is_empty() {
            // First write of the connection: header + body in one vectored
            // call (falls through to the plain chain once the header is gone).
            return this.poll_write_with_header(cx, buf);
        }
        ready!(this.poll_header(cx))?;
        if this.padder.is_none() {
            return this.poll_write_chain(cx, &[IoSlice::new(buf)]);
        }
        if buf.is_empty() {
            ready!(this.poll_drain_pending(cx))?;
            return Poll::Ready(Ok(0));
        }
        // Backpressure: never swallow writes into an unbounded buffer when
        // the stream cannot take them. Try to drain first; if it is still
        // behind, report Pending without accepting `buf` (the caller resends
        // it, so `padder.observe` must not see it twice).
        if !this.pending_write.is_empty() {
            match this.poll_drain_pending(cx) {
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending if this.pending_write.len() >= MAX_PENDING_WRITE => {
                    return Poll::Pending;
                }
                Poll::Ready(Ok(())) | Poll::Pending => {}
            }
        }
        let padder = this.padder.as_mut().expect("checked above");
        padder.observe(buf);
        // Append straight into the pending buffer: reuses its capacity and
        // skips the per-write allocation/copy of `encode` (T176).
        padder.encode_into(buf, &mut this.pending_write);
        // The padder just ended the padding phase with a direct-copy block:
        // the transport switches only after that block left the outer TLS.
        if padder.take_direct() {
            this.uplink_direct_pending = true;
        }
        // Best effort: whatever the writer cannot take now stays queued, and
        // the caller's bytes are accepted either way.
        match this.poll_drain_pending(cx) {
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Ready(Ok(())) => {
                this.settle_uplink_direct();
                Poll::Ready(Ok(buf.len()))
            }
            Poll::Pending => Poll::Ready(Ok(buf.len())),
        }
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        set_waker(&mut this.write_waker, cx);
        ready!(this.poll_header(cx))?;
        if this.padder.is_some() {
            // Padding is per logical write: keep block boundaries by handling
            // the slices one at a time.
            let mut written = 0;
            for buf in bufs {
                if buf.is_empty() {
                    continue;
                }
                match Pin::new(&mut *this).poll_write(cx, buf) {
                    Poll::Ready(Ok(count)) => written += count,
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    // The previous slices were accepted: report that progress.
                    Poll::Pending if written > 0 => return Poll::Ready(Ok(written)),
                    Poll::Pending => return Poll::Pending,
                }
            }
            return Poll::Ready(Ok(written));
        }
        this.poll_write_chain(cx, bufs)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        set_waker(&mut this.write_waker, cx);
        ready!(this.poll_header(cx))?;
        ready!(this.poll_drain_pending(cx))?;
        this.settle_uplink_direct();
        ready!(poll_uplink(
            &this.reader_waker,
            &mut this.write_wake,
            cx,
            |cx| Pin::new(&mut this.inner).poll_flush(cx)
        ))?;
        this.uplink_dirty = false;
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // Flush the pending Vision block and the request header first, then
        // propagate the half-close: the server must see the end of the
        // client stream, and the downlink stays readable afterwards.
        ready!(self.as_mut().poll_flush(cx))?;
        let this = &mut *self;
        poll_uplink(&this.reader_waker, &mut this.write_wake, cx, |cx| {
            Pin::new(&mut this.inner).poll_shutdown(cx)
        })
    }
}

/// Uplink bytes kept for a possible 0-RTT retry.
///
/// A retry is only possible while the server has not answered and the whole
/// request fits here, so an idempotent request can be replayed verbatim. Past
/// this size the retry is dropped instead of buffering an unbounded request:
/// a truncated replay would send a partial request, which is worse than the
/// error.
const REPLAY_LIMIT: usize = 16 * 1024;

/// In-flight 1-RTT redial (and uplink replay) of [`ZeroRttRetry`].
type RedialFuture = Pin<Box<dyn Future<Output = io::Result<VlessResponse<BoxedStream>>> + Send>>;

/// Optional lazy 1-RTT retry for a replayed 0-RTT ticket.
///
/// Whether a replayed ticket was accepted is only visible in the server's
/// first record, so waiting for it in [`VlessOutbound::connect_inner`] stalled
/// every connect until the target spoke (T264). This wrapper watches that
/// record on the caller's first read instead. A [`ZeroRttRejected`] error does
/// **not** prove the ticket was rejected: a corrupted first record after a
/// processed request looks identical. The retry therefore follows the
/// request's [`RequestSemantics`], not the error class (S4):
///
/// - nothing of the request was sent yet: the failure cannot have executed
///   anything, so one 1-RTT redial with a replay of the recorded bytes is
///   safe;
/// - request bytes were sent: retry only when the caller declared the
///   request idempotent, otherwise the error is returned to the caller.
///
/// Any other outcome keeps the stream untouched.
///
/// [`ZeroRttRejected`]: encryption::ZeroRttRejected
struct ZeroRttRetry {
    /// Dial configuration for the retry, without the preconnect pool.
    outbound: VlessOutbound,
    endpoint: Endpoint,
    trust: Trust,
    target: Target,
    /// What the caller promised about re-sending this request.
    semantics: RequestSemantics,
    /// Current session; `None` while the retry dial is in flight.
    session: Option<VlessResponse<BoxedStream>>,
    /// Uplink bytes accepted by the 0-RTT session and not yet answered.
    replay: BytesMut,
    /// Recording stopped: the server answered or the buffer is full.
    replay_stopped: bool,
    /// The replay buffer overflowed before the server answered: a retry
    /// would resend a truncated request, so a rejection must surface
    /// instead of being retried.
    replay_truncated: bool,
    /// The one allowed retry was already started.
    retried: bool,
    /// In-flight 1-RTT redial and replay.
    redial: Option<RedialFuture>,
    /// The redial failed: the stream is fused and every later poll returns
    /// this error instead of panicking on the missing session (T331 T5).
    failed: Option<io::Error>,
}

impl ZeroRttRetry {
    fn new(
        outbound: VlessOutbound,
        endpoint: Endpoint,
        trust: Trust,
        target: Target,
        session: VlessResponse<BoxedStream>,
        semantics: RequestSemantics,
    ) -> Self {
        Self {
            outbound,
            endpoint,
            trust,
            target,
            semantics,
            session: Some(session),
            replay: BytesMut::new(),
            replay_stopped: false,
            replay_truncated: false,
            retried: false,
            redial: None,
            failed: None,
        }
    }

    fn stop_replay(&mut self) {
        self.replay_stopped = true;
        self.replay.clear();
    }

    /// Whether a 0-RTT failure may still be retried on 1-RTT.
    ///
    /// A typed `ZeroRttRejected` is not proof that the ticket was rejected: a
    /// corrupted first record after a processed request produces the same
    /// error. A retry therefore also requires that no request byte could have
    /// reached the server, or the caller's idempotence promise. The whole
    /// uplink must be recorded (a truncated buffer would resend a partial
    /// request) and the server must not have answered.
    fn retry_allowed(&self) -> bool {
        !self.retried
            && !self.replay_stopped
            && !self.replay_truncated
            && (self.semantics == RequestSemantics::Idempotent || !self.request_sent())
    }

    /// Whether any request byte could have reached the server: the VLESS
    /// header written by the session, or body bytes accepted by this wrapper.
    fn request_sent(&self) -> bool {
        !self.replay.is_empty()
            || self
                .session
                .as_ref()
                .is_some_and(VlessResponse::request_started)
    }

    fn record(&mut self, data: &[u8]) {
        if self.replay_stopped {
            return;
        }
        if self.replay.len() + data.len() > REPLAY_LIMIT {
            // Past the limit the retry can no longer resend the whole
            // request: keep the flag so a rejection is reported, not retried.
            self.replay_truncated = true;
            self.stop_replay();
            return;
        }
        self.replay.extend_from_slice(data);
    }

    /// Starts the one 1-RTT retry.
    ///
    /// Only reached through [`Self::retry_allowed`]: either no request byte
    /// was sent (nothing could have been executed), or the caller declared
    /// the request idempotent, so a duplicate is harmless by contract.
    fn retry(&mut self) {
        debug_assert!(
            self.retry_allowed(),
            "retry after a truncated replay, a response byte or an unproven request"
        );
        log::debug!(
            "vless encryption: replayed 0-RTT ticket was rejected, redialing 1-RTT and replaying {} uplink bytes",
            self.replay.len()
        );
        self.retried = true;
        let replay = std::mem::take(&mut self.replay);
        self.replay_stopped = true;
        self.session = None;
        let outbound = self.outbound.clone();
        let endpoint = self.endpoint.clone();
        let trust = self.trust.clone();
        let target = self.target.clone();
        self.redial = Some(Box::pin(async move {
            let dial = async {
                let (stream, splice, _) = outbound
                    .connect_stream_opts(&endpoint, trust, false, false)
                    .await
                    .map_err(|error| io::Error::other(error.to_string()))?;
                let mut session = outbound
                    .open(stream, target, splice)
                    .await
                    .map_err(|error| io::Error::other(error.to_string()))?;
                if !replay.is_empty() {
                    session.write_all(&replay).await?;
                }
                Ok(session)
            };
            // The retry runs after `connect_to`'s own deadline returned, so
            // it carries the same bound itself.
            match tokio::time::timeout(DEFAULT_CONNECT_TIMEOUT, dial).await {
                Ok(result) => result,
                Err(_) => Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "1-RTT retry after a rejected 0-RTT ticket timed out",
                )),
            }
        }));
    }

    /// Drives a pending retry; `Ready(Ok(()))` means the session is usable.
    fn poll_redial(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(error) = &self.failed {
            // Fused after the one redial failed: a repeated poll gets the
            // same error, never a panic on the empty session slot.
            return Poll::Ready(Err(io::Error::new(error.kind(), error.to_string())));
        }
        let Some(redial) = self.redial.as_mut() else {
            return Poll::Ready(Ok(()));
        };
        match redial.as_mut().poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(session)) => {
                self.redial = None;
                self.session = Some(session);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(error)) => {
                self.redial = None;
                self.session = None;
                self.failed = Some(io::Error::new(error.kind(), error.to_string()));
                Poll::Ready(Err(error))
            }
        }
    }

    /// The session to poll after [`Self::poll_redial`] succeeded; a fused
    /// stream yields its stored error instead of panicking.
    fn active_session(&mut self) -> io::Result<&mut VlessResponse<BoxedStream>> {
        if let Some(error) = &self.failed {
            return Err(io::Error::new(error.kind(), error.to_string()));
        }
        self.session
            .as_mut()
            .ok_or_else(|| io::Error::other("VLESS 0-RTT retry: session is missing"))
    }
}

/// Whether `error` is the record layer's typed first-record failure.
///
/// It is produced both when the server rejected the 0-RTT ticket and when an
/// accepted ticket's first record was corrupted, so it says nothing about
/// whether the request was processed: [`ZeroRttRetry`] decides on request
/// semantics, not on this error alone (S4).
fn is_zero_rtt_rejection(error: &io::Error) -> bool {
    error.get_ref().is_some_and(|inner| {
        inner
            .downcast_ref::<encryption::ZeroRttRejected>()
            .is_some()
    })
}

impl AsyncRead for ZeroRttRetry {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            let this = self.as_mut().get_mut();
            ready!(this.poll_redial(cx))?;
            let before = buf.filled().len();
            let polled = {
                let session = this.active_session()?;
                Pin::new(session).poll_read(cx, buf)
            };
            match polled {
                Poll::Ready(Ok(())) => {
                    if buf.filled().len() > before {
                        // The server answered: the request was processed and
                        // must never be replayed.
                        this.stop_replay();
                    }
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Err(error))
                    if this.retry_allowed() && is_zero_rtt_rejection(&error) =>
                {
                    this.retry();
                }
                Poll::Ready(Err(error)) => {
                    this.stop_replay();
                    return Poll::Ready(Err(error));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for ZeroRttRetry {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        ready!(this.poll_redial(cx))?;
        let polled = {
            let session = this.active_session()?;
            Pin::new(session).poll_write(cx, buf)
        };
        if let Poll::Ready(Ok(written)) = &polled {
            this.record(&buf[..*written]);
        }
        polled
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        ready!(this.poll_redial(cx))?;
        let session = this.active_session()?;
        Pin::new(session).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        ready!(this.poll_redial(cx))?;
        let session = this.active_session()?;
        Pin::new(session).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod bench_wake;
#[cfg(test)]
mod reality_lab;
#[cfg(test)]
pub(crate) mod tests;
