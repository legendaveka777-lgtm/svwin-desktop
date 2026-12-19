//! Server health tracking and failover.
//!
//! [`FailoverOutbound`] is an [`Outbound`] over an ordered server list: every
//! connection starts at the active server and falls through to the next one
//! when it fails, so a dead server costs one failed dial instead of a dead
//! tunnel. A successful connection moves the active pointer to the server that
//! actually answered.
//!
//! The health monitor probes the user path - a plain socket that TUN policy
//! routing sends into the tunnel, or the local SOCKS5 server - not one server
//! outbound in isolation: a probe that bypasses the local data path can report
//! a working tunnel as dead. The probe is `GET /generate_204` (HTTP 200 and
//! 204 both count), and its result is classified: a success is `Healthy`; a
//! single timeout or error is a warning that changes nothing; only the second
//! consecutive failure moves the active pointer, and only while the rx/tx
//! counters show no user traffic.
//!
//! The cadence is adaptive ([`AdaptiveProbePolicy`], T243): consecutive
//! successes back the interval off exponentially from the configured base up
//! to a cap, while a failure or a degraded RTT resets it to a fast floor so
//! the second failure (and the verdict it carries) arrives quickly. While
//! user traffic is flowing the probe is skipped altogether - bytes moving
//! through the same path (T144) already prove it works. The two-failure
//! verdict itself is unchanged.

use std::fmt;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use svwin_core::bandit::{FailureClass, ServerBandit};
use svwin_core::outbound::{
    BoxedStream, OpenUdpFuture, Outbound, OutboundError, RebindStats, Target, UdpSession,
};
use svwin_core::ping::{PROBE_PATH, probe_target};
use svwin_proto::vless::VlessAddress;
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::ping::PingCache;
use crate::route_watch::{Debouncer, ROUTE_DEBOUNCE, RouteSource};
use crate::socks5::{self, Socks5Stats};

const HEALTH_UNKNOWN: u8 = 0;
const HEALTHY: u8 = 1;
const UNHEALTHY: u8 = 2;

/// Bytes a finished probe can still leave in the counters (TCP teardown,
/// delayed ACKs). Anything above this between two probes is user traffic.
const PROBE_RESIDUE: u64 = 4096;

/// Longest HTTP status line the probe accepts.
const MAX_STATUS_LINE: usize = 256;

/// Health of one server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Health {
    /// No probe has completed yet.
    Unknown,
    /// The last real probe succeeded.
    Healthy,
    /// Two consecutive probes failed while the tunnel was idle.
    Unhealthy,
}

impl Health {
    fn from_u8(value: u8) -> Self {
        match value {
            HEALTHY => Self::Healthy,
            UNHEALTHY => Self::Unhealthy,
            _ => Self::Unknown,
        }
    }
}

/// One server of the failover list.
struct Slot {
    tag: String,
    outbound: std::sync::Arc<dyn Outbound>,
    health: AtomicU8,
    /// Consecutive failed probes.
    failures: AtomicU32,
    latency_ms: AtomicU64,
    last_error: Mutex<Option<String>>,
}

/// Immutable status of one server for logs and tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerStatus {
    /// Routing tag.
    pub tag: String,
    /// Last known health.
    pub health: Health,
    /// Consecutive failed probes.
    pub failures: u32,
    /// Last successful probe latency, in milliseconds.
    pub latency_ms: Option<u64>,
    /// Last failure reason.
    pub last_error: Option<String>,
    /// Whether this server currently receives new connections.
    pub active: bool,
}

/// Snapshot published by the monitor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MonitorSnapshot {
    /// Tag of the active server.
    pub active: String,
    /// Status of every server.
    pub servers: Vec<ServerStatus>,
}

/// Errors while building the failover list.
#[derive(Debug, Error)]
pub enum FailoverError {
    /// No server was supplied.
    #[error("no server to fail over between")]
    Empty,
}

/// An outbound that tries the active server first and the rest on failure.
pub struct FailoverOutbound {
    slots: Vec<Slot>,
    active: AtomicUsize,
    attempts: usize,
    /// Selector feedback: updated by dials, probes and switches, consulted
    /// for the next active server. Attached before the set is shared.
    feedback: Option<Arc<dyn FailoverFeedback>>,
    /// Publishes the active tag to watchers (the subscription refresher),
    /// so a background refresh never resurrects an abandoned server.
    selection: Option<watch::Sender<String>>,
    /// When the active pointer last moved: a connect-time move is damped
    /// for [`SWITCH_DWELL`], so one flaky dial cannot flap the tunnel.
    last_switch: Mutex<Option<Instant>>,
}

/// Minimum time between two connect-time active moves.
///
/// The health verdict (two failed probes while idle) always switches: it has
/// the evidence. A single successful dial through another server is weaker -
/// the previous active may just have had one bad handshake - so the pointer
/// stays put for this long after any move.
const SWITCH_DWELL: Duration = Duration::from_secs(30);

impl std::fmt::Debug for FailoverOutbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FailoverOutbound")
            .field("active", &self.active_index())
            .field(
                "servers",
                &self.slots.iter().map(|s| &s.tag).collect::<Vec<_>>(),
            )
            .finish()
    }
}

/// How one path probe ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeOutcome {
    /// The target answered HTTP 200/204, after the given latency.
    Success(Duration),
    /// Nothing answered before the timeout.
    Timeout,
    /// The connection or the HTTP exchange failed.
    Failure(String),
}

impl ProbeOutcome {
    fn error(&self) -> String {
        match self {
            Self::Success(latency) => format!("{} ms", latency.as_millis()),
            Self::Timeout => "connection timed out".to_owned(),
            Self::Failure(error) => error.clone(),
        }
    }
}

/// Sink of what the failover and the health monitor learn about a server.
///
/// The production implementation is [`BanditFeedback`] (posterior updates,
/// cooldown, cache invalidation and persistence); tests use recorders. Every
/// method has a no-op default so a partial sink stays small.
pub trait FailoverFeedback: Send + Sync {
    /// A dial through `tag` failed.
    fn connect_failed(&self, tag: &str, class: FailureClass) {
        let _ = (tag, class);
    }

    /// A dial through `tag` connected.
    fn connect_succeeded(&self, tag: &str) {
        let _ = tag;
    }

    /// A path probe through `tag` failed (timeout or error).
    fn probe_failed(&self, tag: &str) {
        let _ = tag;
    }

    /// A path probe through `tag` answered after `latency`.
    fn probe_succeeded(&self, tag: &str, latency: Duration) {
        let _ = (tag, latency);
    }

    /// The active server moved from `from` to `to`.
    fn switched(&self, from: &str, to: &str) {
        let _ = (from, to);
    }

    /// Preference order of the failover candidates, best first.
    fn preferred(&self, candidates: &[&str]) -> Vec<String> {
        candidates.iter().map(|tag| (*tag).to_owned()).collect()
    }
}

/// Which side a failed dial points at.
///
/// The mapping is fixed and conservative: an unreachable network address is a
/// local outage (no server is at fault), a protection or configuration error
/// is the client's, and everything else - a timeout, a TLS/REALITY failure, a
/// reset, a refused connection - is charged to the server. A wrong guess is
/// bounded by the cooldown (the server is retried after the TTL), never a ban.
pub fn classify_failure(error: &OutboundError) -> FailureClass {
    match error {
        OutboundError::Io(error) => classify_io(error),
        OutboundError::Protect(_)
        | OutboundError::Unsupported(_)
        | OutboundError::Blocked
        | OutboundError::MissingEndpoint
        | OutboundError::VmessLegacyAlterId(_) => FailureClass::Client,
        _ => FailureClass::Server,
    }
}

fn classify_io(error: &std::io::Error) -> FailureClass {
    use std::io::ErrorKind;
    match error.kind() {
        ErrorKind::NetworkUnreachable
        | ErrorKind::HostUnreachable
        | ErrorKind::NetworkDown
        | ErrorKind::AddrNotAvailable => FailureClass::Network,
        ErrorKind::Unsupported | ErrorKind::PermissionDenied | ErrorKind::InvalidInput => {
            FailureClass::Client
        }
        _ => FailureClass::Server,
    }
}

/// Shortest gap between two bandit writes from live feedback.
///
/// A burst of failed dials (a dead server under load) must not turn into a
/// file write per dial; a switch writes immediately, because losing it to a
/// crash would resurrect the dead server on the next start.
pub const FEEDBACK_SAVE_INTERVAL_SECS: u64 = 30;

/// Clock of the feedback, Unix seconds; injectable for deterministic tests.
pub type FeedbackClock = Arc<dyn Fn() -> u64 + Send + Sync>;

/// [`FailoverFeedback`] over the persisted [`ServerBandit`] state.
///
/// It is the return path T426 found missing: a dead or degraded server used
/// to stay at the top of the posterior because nothing outside the startup
/// selection ever updated it. Every server-attributed failure now updates the
/// posterior, drops the remembered speed and starts a bounded cooldown; the
/// on-disk ping cache of the same server is invalidated too, so the GUI's next
/// calibration (and the next auto-select) does not trust a measurement taken
/// before the failure.
pub struct BanditFeedback {
    inner: Mutex<FeedbackState>,
}

impl fmt::Debug for BanditFeedback {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BanditFeedback").finish_non_exhaustive()
    }
}

struct FeedbackState {
    bandit: ServerBandit,
    bandit_path: Option<PathBuf>,
    ping_cache_path: Option<PathBuf>,
    clock: FeedbackClock,
    last_save: u64,
    dirty: bool,
    /// Servers whose ping cache entry must be dropped at the next save.
    pending_ping: std::collections::BTreeSet<String>,
}

impl Drop for FeedbackState {
    fn drop(&mut self) {
        if self.dirty || !self.pending_ping.is_empty() {
            let now = (self.clock)();
            self.save_with_now(now);
        }
    }
}

impl FeedbackState {
    fn save_if_due(&mut self, now: u64) {
        if !self.dirty || now < self.last_save.saturating_add(FEEDBACK_SAVE_INTERVAL_SECS) {
            return;
        }
        self.save_with_now(now);
    }

    fn save_with_now(&mut self, now: u64) {
        if let Some(path) = &self.bandit_path {
            if let Some(parent) = path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            if let Err(error) = self.bandit.save(path) {
                log::warn!("bandit feedback: cannot save {}: {error}", path.display());
            }
        }
        self.flush_ping_cache();
        self.last_save = now;
        self.dirty = false;
    }

    /// Drops the pending tags from the on-disk ping cache (best effort).
    fn flush_ping_cache(&mut self) {
        if self.pending_ping.is_empty() {
            return;
        }
        if let Some(path) = &self.ping_cache_path {
            let mut cache = PingCache::load_from(path);
            let mut removed = 0;
            for tag in &self.pending_ping {
                removed += cache.invalidate_tag(tag);
            }
            if removed > 0
                && let Err(error) = cache.save_to(path)
            {
                log::debug!(
                    "bandit feedback: cannot rewrite ping cache {}: {error}",
                    path.display()
                );
            }
        }
        self.pending_ping.clear();
    }
}

impl BanditFeedback {
    /// Wraps `bandit`; `bandit_path` is where the state is persisted (`None`
    /// keeps it in memory).
    pub fn new(bandit: ServerBandit, bandit_path: Option<PathBuf>, clock: FeedbackClock) -> Self {
        Self {
            inner: Mutex::new(FeedbackState {
                bandit,
                bandit_path,
                ping_cache_path: None,
                clock,
                last_save: 0,
                dirty: false,
                pending_ping: std::collections::BTreeSet::new(),
            }),
        }
    }

    /// Also invalidates the ping cache at `path` when a server fails.
    #[must_use]
    pub fn with_ping_cache(self, path: PathBuf) -> Self {
        {
            let mut state = self.lock();
            state.ping_cache_path = Some(path);
        }
        self
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, FeedbackState> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl FailoverFeedback for BanditFeedback {
    fn connect_failed(&self, tag: &str, class: FailureClass) {
        if class != FailureClass::Server {
            log::debug!(
                "failover: {tag} failed ({}) - not the server's fault",
                class.label()
            );
            return;
        }
        let mut state = self.lock();
        let now = (state.clock)();
        state.bandit.record_live_failure(tag, class, now);
        state.pending_ping.insert(tag.to_owned());
        state.dirty = true;
        state.save_if_due(now);
    }

    fn connect_succeeded(&self, tag: &str) {
        // A working dial clears a cooldown but adds no outcome: a neutral
        // "it works" would dilute the measured speed signal of a good arm.
        // Revival is confirmed by the next probe, which carries a latency.
        let mut state = self.lock();
        let now = (state.clock)();
        if state.bandit.clear_cooldown(tag) {
            state.dirty = true;
            state.save_if_due(now);
        }
    }

    fn probe_failed(&self, tag: &str) {
        let mut state = self.lock();
        let now = (state.clock)();
        state
            .bandit
            .record_live_failure(tag, FailureClass::Server, now);
        state.pending_ping.insert(tag.to_owned());
        state.dirty = true;
        state.save_if_due(now);
    }

    fn probe_succeeded(&self, tag: &str, latency: Duration) {
        let mut state = self.lock();
        let now = (state.clock)();
        let millis = latency.as_secs_f64() * 1000.0;
        state.bandit.record_live_success(tag, Some(millis));
        state.dirty = true;
        state.save_if_due(now);
    }

    fn switched(&self, from: &str, to: &str) {
        log::info!("failover: {from} -> {to}; the selector is updated");
        let mut state = self.lock();
        let now = (state.clock)();
        state.pending_ping.insert(from.to_owned());
        state.save_with_now(now);
    }

    fn preferred(&self, candidates: &[&str]) -> Vec<String> {
        let state = self.lock();
        let now = (state.clock)();
        state.bandit.preferred_order(candidates, now)
    }
}

/// What [`FailoverOutbound::report_probe`] decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeDecision {
    /// The probe answered.
    Healthy,
    /// One failure recorded: warning only, nothing changed.
    Retry,
    /// Two failures in a row, but the tunnel carries traffic: keep the server.
    Busy,
    /// Two failures in a row and no traffic: the active pointer moved.
    Switched {
        /// New active index.
        next: usize,
    },
}

impl FailoverOutbound {
    /// Builds the list; the first server is active.
    ///
    /// # Errors
    ///
    /// [`FailoverError::Empty`] when `servers` is empty.
    pub fn new(
        servers: Vec<(String, std::sync::Arc<dyn Outbound>)>,
    ) -> Result<Self, FailoverError> {
        if servers.is_empty() {
            return Err(FailoverError::Empty);
        }
        let slots: Vec<Slot> = servers
            .into_iter()
            .map(|(tag, outbound)| Slot {
                tag,
                outbound,
                health: AtomicU8::new(HEALTH_UNKNOWN),
                failures: AtomicU32::new(0),
                latency_ms: AtomicU64::new(0),
                last_error: Mutex::new(None),
            })
            .collect();
        let count = slots.len();
        Ok(Self {
            slots,
            active: AtomicUsize::new(0),
            attempts: count.min(3),
            feedback: None,
            selection: None,
            last_switch: Mutex::new(None),
        })
    }

    /// Attaches the selector feedback; call before the set is shared.
    pub fn attach_feedback(&mut self, feedback: Arc<dyn FailoverFeedback>) {
        self.feedback = Some(feedback);
    }

    /// Attaches a watcher of the active tag; call before the set is shared.
    pub fn attach_selection(&mut self, selection: watch::Sender<String>) {
        self.selection = Some(selection);
    }

    /// Index of the active server.
    pub fn active_index(&self) -> usize {
        self.active.load(Ordering::Relaxed) % self.slots.len()
    }

    /// Tag of the active server.
    pub fn active_tag(&self) -> &str {
        &self.slots[self.active_index()].tag
    }

    /// Number of servers.
    pub fn len(&self) -> usize {
        self.slots.len()
    }

    /// Whether the list is empty (never true after [`FailoverOutbound::new`]).
    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    /// Outbound of server `index`.
    pub fn outbound(&self, index: usize) -> std::sync::Arc<dyn Outbound> {
        std::sync::Arc::clone(&self.slots[index % self.slots.len()].outbound)
    }

    /// Tag of server `index`.
    pub fn tag(&self, index: usize) -> &str {
        &self.slots[index % self.slots.len()].tag
    }

    /// Makes `index` the active server; returns whether it changed.
    ///
    /// A real change is reported to the feedback (the selector learns which
    /// server was abandoned), and only a real change counts: a successful
    /// dial through the already active server is not a switch.
    pub fn switch_to(&self, index: usize) -> bool {
        let index = index % self.slots.len();
        let previous = self.active.swap(index, Ordering::Relaxed) % self.slots.len();
        if previous == index {
            return false;
        }
        if let Some(feedback) = &self.feedback {
            feedback.switched(&self.slots[previous].tag, &self.slots[index].tag);
        }
        if let Some(selection) = &self.selection {
            let tag = self.slots[index].tag.clone();
            selection.send_if_modified(|current| {
                if *current == tag {
                    false
                } else {
                    *current = tag;
                    true
                }
            });
        }
        *self
            .last_switch
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Instant::now());
        true
    }

    /// Moves the active pointer after a successful dial, damped: a move less
    /// than [`SWITCH_DWELL`] ago holds, so one flaky handshake cannot flap the
    /// tunnel between two working servers. The health verdict calls
    /// [`Self::switch_to`] directly and is not damped.
    fn connect_switch(&self, index: usize) {
        if index == self.active_index() {
            return;
        }
        if self.may_switch_at(Instant::now()) {
            self.switch_to(index);
        }
    }

    /// Whether a connect-time move is allowed at `now`: at least
    /// [`SWITCH_DWELL`] after the previous move (or no previous move).
    fn may_switch_at(&self, now: Instant) -> bool {
        self.last_switch
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_none_or(|at| now.saturating_duration_since(at) >= SWITCH_DWELL)
    }

    /// Records a successful connection or probe.
    pub fn report_success(&self, index: usize, latency: Option<Duration>) {
        let slot = &self.slots[index % self.slots.len()];
        slot.health.store(HEALTHY, Ordering::Relaxed);
        slot.failures.store(0, Ordering::Relaxed);
        *slot
            .last_error
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        if let Some(latency) = latency {
            let millis = u64::try_from(latency.as_millis()).unwrap_or(u64::MAX);
            slot.latency_ms.store(millis.max(1), Ordering::Relaxed);
        }
    }

    /// Records one path probe.
    ///
    /// A success clears the failure streak. A single timeout or error only
    /// increments it and stores the reason: it is a warning, not a verdict.
    /// The second consecutive failure marks the server [`Health::Unhealthy`]
    /// and moves the active pointer, but only when `traffic_active` is false:
    /// bytes moving through the tunnel prove the path works, so in that case
    /// the probe, not the server, is what lied.
    pub fn report_probe(
        &self,
        index: usize,
        outcome: &ProbeOutcome,
        traffic_active: bool,
    ) -> ProbeDecision {
        let index = index % self.slots.len();
        let slot = &self.slots[index];
        match outcome {
            ProbeOutcome::Success(latency) => {
                self.report_success(index, Some(*latency));
                if let Some(feedback) = &self.feedback {
                    feedback.probe_succeeded(&slot.tag, *latency);
                }
                ProbeDecision::Healthy
            }
            ProbeOutcome::Timeout | ProbeOutcome::Failure(_) => {
                let failures = slot.failures.fetch_add(1, Ordering::Relaxed) + 1;
                *slot
                    .last_error
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(outcome.error());
                if failures < 2 {
                    self.feedback_probe_failed(index);
                    return ProbeDecision::Retry;
                }
                if traffic_active {
                    // Bytes are moving through the path: the probe, not the
                    // server, is what lied (T144). No penalty.
                    return ProbeDecision::Busy;
                }
                self.feedback_probe_failed(index);
                slot.health.store(UNHEALTHY, Ordering::Relaxed);
                if index == self.active_index() && self.slots.len() > 1 {
                    let next = self.next_index(index);
                    slot.failures.store(0, Ordering::Relaxed);
                    self.slots[next].failures.store(0, Ordering::Relaxed);
                    self.switch_to(next);
                    return ProbeDecision::Switched { next };
                }
                ProbeDecision::Retry
            }
        }
    }

    fn feedback_probe_failed(&self, index: usize) {
        if let Some(feedback) = &self.feedback {
            feedback.probe_failed(&self.slots[index].tag);
        }
    }

    /// Server to take over from `from`: the feedback's best candidate, or
    /// the next one around the ring without it.
    fn next_index(&self, from: usize) -> usize {
        let count = self.slots.len();
        if count <= 1 {
            return from;
        }
        if let Some(feedback) = &self.feedback {
            let candidates: Vec<&str> = (0..count)
                .filter(|index| *index != from)
                .map(|index| self.slots[index].tag.as_str())
                .collect();
            if let Some(tag) = feedback.preferred(&candidates).first()
                && let Some(index) =
                    (0..count).find(|index| *index != from && &self.slots[*index].tag == tag)
            {
                return index;
            }
        }
        (from + 1) % count
    }

    /// Current status of every server.
    pub fn statuses(&self) -> Vec<ServerStatus> {
        let active = self.active_index();
        self.slots
            .iter()
            .enumerate()
            .map(|(index, slot)| ServerStatus {
                tag: slot.tag.clone(),
                health: Health::from_u8(slot.health.load(Ordering::Relaxed)),
                failures: slot.failures.load(Ordering::Relaxed),
                latency_ms: match slot.latency_ms.load(Ordering::Relaxed) {
                    0 => None,
                    millis => Some(millis),
                },
                last_error: slot
                    .last_error
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clone(),
                active: index == active,
            })
            .collect()
    }

    /// Snapshot of the current state.
    pub fn snapshot(&self) -> MonitorSnapshot {
        MonitorSnapshot {
            active: self.active_tag().to_owned(),
            servers: self.statuses(),
        }
    }

    /// Runs `target` through the servers in order, starting at the active one.
    ///
    /// With feedback attached the ring is reordered best-first (a server in
    /// cooldown goes last), so a dead active server costs no attempt before a
    /// live one; without feedback the plain ring order is kept.
    fn order(&self) -> std::vec::IntoIter<usize> {
        let start = self.active_index();
        let count = self.slots.len();
        let mut indices: Vec<usize> = (0..count).map(|offset| (start + offset) % count).collect();
        if let Some(feedback) = &self.feedback {
            let tags: Vec<&str> = indices
                .iter()
                .map(|index| self.slots[*index].tag.as_str())
                .collect();
            let preferred = feedback.preferred(&tags);
            indices.sort_by_key(|index| {
                preferred
                    .iter()
                    .position(|tag| tag == &self.slots[*index].tag)
                    .unwrap_or(usize::MAX)
            });
        }
        indices.truncate(self.attempts.min(count));
        indices.into_iter()
    }
}

impl Outbound for FailoverOutbound {
    fn connect<'a>(
        &'a self,
        target: Target,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<BoxedStream, OutboundError>> + Send + 'a>>
    {
        Box::pin(async move {
            let mut last_error = None;
            for index in self.order() {
                match self.slots[index].outbound.connect(target.clone()).await {
                    Ok(stream) => {
                        self.report_success(index, None);
                        self.connect_switch(index);
                        if let Some(feedback) = &self.feedback {
                            feedback.connect_succeeded(&self.slots[index].tag);
                        }
                        return Ok(stream);
                    }
                    Err(error) => {
                        if let Some(feedback) = &self.feedback {
                            feedback
                                .connect_failed(&self.slots[index].tag, classify_failure(&error));
                        }
                        last_error = Some(error);
                    }
                }
            }
            Err(last_error.unwrap_or(OutboundError::Unsupported("no server".to_owned())))
        })
    }

    fn open_udp<'a>(&'a self, target: Target) -> OpenUdpFuture<'a> {
        Box::pin(async move {
            let mut last_error = None;
            for index in self.order() {
                match self.slots[index].outbound.open_udp(target.clone()).await {
                    Ok(session) => {
                        self.report_success(index, None);
                        self.connect_switch(index);
                        if let Some(feedback) = &self.feedback {
                            feedback.connect_succeeded(&self.slots[index].tag);
                        }
                        return Ok(session as Box<dyn UdpSession>);
                    }
                    Err(error) => {
                        if let Some(feedback) = &self.feedback {
                            feedback
                                .connect_failed(&self.slots[index].tag, classify_failure(&error));
                        }
                        last_error = Some(error);
                    }
                }
            }
            Err(last_error.unwrap_or(OutboundError::Unsupported("no server".to_owned())))
        })
    }

    /// Only when every server could serve one endpoint-independent channel:
    /// `open_udp` tries them in order, so a single per-destination server in
    /// the list would silently turn the channel into a wrong mapping.
    fn udp_endpoint_independent(&self) -> bool {
        self.slots
            .iter()
            .all(|slot| slot.outbound.udp_endpoint_independent())
    }

    /// Network-change fast path (T225): every server of the list rebinds
    /// its pooled physical state in place; the desktop route watcher
    /// (`spawn_monitor`) calls this when the default route changes.
    fn rebind(&self) -> RebindStats {
        let mut stats = RebindStats::default();
        for slot in &self.slots {
            stats.absorb(slot.outbound.rebind());
        }
        stats
    }
}

/// Byte counters of the running data plane.
pub trait TrafficCounters: fmt::Debug + Send + Sync {
    /// Bytes sent into the tunnel and received from it since start.
    fn totals(&self) -> (u64, u64);
}

impl TrafficCounters for Socks5Stats {
    fn totals(&self) -> (u64, u64) {
        (
            self.up_bytes.load(Ordering::Relaxed),
            self.down_bytes.load(Ordering::Relaxed),
        )
    }
}

impl TrafficCounters for svwin_transport::stack::StackStatsHandle {
    fn totals(&self) -> (u64, u64) {
        let stats = self.snapshot();
        (stats.rx_bytes, stats.tx_bytes)
    }
}

/// Attachable source of traffic counters.
///
/// In TUN mode the data plane starts after the monitor, so the counters are
/// attached later; until then [`TrafficMeter::totals`] is `None` and the
/// monitor treats the tunnel as idle.
#[derive(Debug, Clone, Default)]
pub struct TrafficMeter {
    counters: std::sync::Arc<Mutex<Option<std::sync::Arc<dyn TrafficCounters>>>>,
}

impl TrafficMeter {
    /// Creates an empty meter.
    pub fn new() -> Self {
        Self::default()
    }

    /// Attaches the counters of the running data plane.
    pub fn attach<T: TrafficCounters + 'static>(&self, counters: std::sync::Arc<T>) {
        let counters: std::sync::Arc<dyn TrafficCounters> = counters;
        *self
            .counters
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(counters);
    }

    /// Current `(tx, rx)` byte totals, `None` before the data plane started.
    pub fn totals(&self) -> Option<(u64, u64)> {
        let counters = self
            .counters
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        counters.map(|counters| counters.totals())
    }
}

/// How the monitor reaches the probe target: the same path as user traffic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbePath {
    /// A plain socket. In TUN mode policy routing sends it into the tunnel
    /// exactly like an application connection; without a TUN it is a direct
    /// connection.
    Tunnel,
    /// Through the local SOCKS5 server, the data path of SOCKS mode.
    Socks5(SocketAddr),
}

impl ProbePath {
    /// Probes `target` over HTTP, bounded by `timeout`.
    pub async fn probe(&self, target: &Target, timeout: Duration) -> ProbeOutcome {
        match tokio::time::timeout(timeout, self.probe_inner(target)).await {
            Ok(Ok(latency)) => ProbeOutcome::Success(latency),
            Ok(Err(error)) => ProbeOutcome::Failure(error.to_string()),
            Err(_) => ProbeOutcome::Timeout,
        }
    }

    async fn probe_inner(&self, target: &Target) -> Result<Duration, ProbeError> {
        let started = Instant::now();
        let mut stream = match self {
            Self::Tunnel => {
                let host = target_host(&target.address);
                TcpStream::connect((host.as_str(), target.port)).await?
            }
            Self::Socks5(proxy) => socks5::open_tunnel(*proxy, target).await?,
        };
        let host = probe_host(&target.address);
        let request = format!(
            "GET {PROBE_PATH} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: SvWin/{}\r\nAccept: */*\r\nConnection: close\r\n\r\n",
            env!("CARGO_PKG_VERSION")
        );
        stream.write_all(request.as_bytes()).await?;
        stream.flush().await?;

        let mut line = Vec::with_capacity(32);
        let mut byte = [0u8; 1];
        while !line.ends_with(b"\n") && line.len() < MAX_STATUS_LINE {
            stream.read_exact(&mut byte).await?;
            line.push(byte[0]);
        }
        validate_probe_status(&line)?;
        Ok(started.elapsed())
    }
}

/// Errors of one path probe.
#[derive(Debug, Error)]
enum ProbeError {
    /// The TCP connection or the HTTP exchange failed.
    #[error("connection failed: {0}")]
    Io(#[from] std::io::Error),
    /// The SOCKS5 proxy refused the tunnel.
    #[error("socks5: {0}")]
    Socks5(#[from] socks5::Socks5Error),
    /// The target answered, but not with HTTP 200/204.
    #[error("unexpected probe response: {0}")]
    UnexpectedResponse(String),
}

/// Host part of a target address, without brackets (for `connect`).
fn target_host(address: &VlessAddress) -> String {
    match address {
        VlessAddress::Domain(domain) => domain.to_string(),
        VlessAddress::Ipv4(ip) => ip.to_string(),
        VlessAddress::Ipv6(ip) => ip.to_string(),
    }
}

/// Host part of a target address, bracketed for an HTTP `Host` header.
fn probe_host(address: &VlessAddress) -> String {
    match address {
        VlessAddress::Ipv6(ip) => format!("[{ip}]"),
        other => target_host(other),
    }
}

/// Accepts an HTTP/1.x status line with 200 or 204.
fn validate_probe_status(line: &[u8]) -> Result<(), ProbeError> {
    let line = std::str::from_utf8(line)
        .map_err(|_| ProbeError::UnexpectedResponse("non-UTF-8 status line".to_owned()))?
        .trim_end();
    let mut parts = line.split_whitespace();
    let version = parts.next().unwrap_or_default();
    let status = parts.next().unwrap_or_default();
    if version.starts_with("HTTP/1.") && (status == "200" || status == "204") {
        Ok(())
    } else {
        Err(ProbeError::UnexpectedResponse(line.to_owned()))
    }
}

/// Tunables of the health monitor.
#[derive(Debug, Clone)]
pub struct MonitorConfig {
    /// Base delay between probes; the adaptive policy grows the actual
    /// delay from here up to its cap (see [`AdaptiveProbePolicy`]).
    pub interval: Duration,
    /// Probe timeout.
    pub timeout: Duration,
    /// Probe destination; the default is the captive-portal check.
    pub target: Target,
    /// Path the probe takes; must match the user data path.
    pub path: ProbePath,
    /// Live byte counters of the data plane, when the mode has them.
    pub traffic: TrafficMeter,
    /// Adaptive cadence (T243): back off while probes succeed, reset to the
    /// fast floor on failure or RTT degradation, and skip probes while user
    /// traffic flows. When false the monitor keeps the legacy fixed
    /// `interval` cadence exactly.
    pub adaptive: bool,
}

impl Default for MonitorConfig {
    fn default() -> Self {
        Self {
            interval: Duration::from_secs(30),
            timeout: Duration::from_secs(5),
            target: probe_target(),
            path: ProbePath::Tunnel,
            traffic: TrafficMeter::default(),
            adaptive: true,
        }
    }
}

/// Adaptive probe cadence (T243).
///
/// The monitor used to probe on a fixed 30 s interval forever, even on a
/// tunnel that had been stable for hours: every probe is a network round
/// trip through the tunnel plus a task wakeup (the T226 timers inventory
/// counts this probe as an exact deadline). Instead:
///
/// - every successful probe with a stable RTT doubles the interval, from
///   `base` up to `max` (6x base, capped at 300 s; 180 s for the 30 s base);
/// - a timeout, a failure, or a success whose RTT degraded against the
///   recent baseline resets the interval to `fast` (base/3, capped at 15 s;
///   10 s for the 30 s base), so the second failure - the one that carries
///   the verdict - follows within seconds instead of a whole interval;
/// - flowing user traffic (rx/tx growing past the probe residue) counts as
///   proof of life through the very path the probe would take (T144), so
///   the probe is skipped and the backoff keeps growing.
///
/// The worst case detection time for a server that dies right after a
/// successful probe is therefore bounded and computable:
/// `max + fast + 2 * timeout` (see [`Self::detection_bound`]; 200 s with the
/// defaults). The two-consecutive-failures verdict is untouched: failures
/// still only switch the active server while the tunnel is idle.
#[derive(Debug, Clone)]
pub struct AdaptiveProbePolicy {
    base: Duration,
    fast: Duration,
    max: Duration,
    current: Duration,
    enabled: bool,
    /// EWMA of successful probe RTTs (ms); the degradation reference. An
    /// EWMA (not a min) lets the baseline follow a permanently slower path
    /// or a failover to another server instead of pinning the cadence at
    /// `fast` forever.
    baseline_ms: Option<u64>,
    consecutive_successes: u32,
}

/// RTT must exceed `factor * baseline` *and* `baseline + floor` to count as
/// degraded, so single-digit-ms wobble on a fast path is not an alarm while
/// a doubling on a slow path is.
const RTT_DEGRADED_FACTOR: u64 = 2;
const RTT_DEGRADED_FLOOR_MS: u64 = 50;

impl AdaptiveProbePolicy {
    /// Builds the policy for a configured base interval. The bounds scale
    /// with `base` so small bases (tests) keep proportional behaviour:
    /// `fast` is base/3 capped at 15 s, `max` is 6x base capped at 300 s
    /// and never below `base`.
    pub fn new(base: Duration, enabled: bool) -> Self {
        let fast = (base / 3).min(Duration::from_secs(15));
        let max = base
            .saturating_mul(6)
            .min(Duration::from_secs(300))
            .max(base);
        Self {
            base,
            fast,
            max,
            current: base,
            enabled,
            baseline_ms: None,
            consecutive_successes: 0,
        }
    }

    /// Whether adaptation is on; when off every delay is the base interval.
    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// The un-adapted (configured) interval.
    pub fn base_interval(&self) -> Duration {
        self.base
    }

    /// Interval restored on failure or RTT degradation.
    pub fn fast_interval(&self) -> Duration {
        self.fast
    }

    /// Longest interval the backoff reaches.
    pub fn max_interval(&self) -> Duration {
        self.max
    }

    /// Delay to use for the next cycle right now.
    pub fn current_interval(&self) -> Duration {
        if self.enabled {
            self.current
        } else {
            self.base
        }
    }

    /// Successful probes in a row since the last failure/degradation.
    pub fn consecutive_successes(&self) -> u32 {
        self.consecutive_successes
    }

    /// Worst case time from a server dying immediately after a successful
    /// probe to the two-failure verdict: the rest of the capped interval,
    /// one timed-out probe, the fast interval after the first failure, and
    /// the second (timed-out) probe. With adaptation disabled this is the
    /// legacy bound `2 * base + 2 * timeout`.
    pub fn detection_bound(&self, timeout: Duration) -> Duration {
        if self.enabled {
            self.max
                .saturating_add(self.fast)
                .saturating_add(timeout.saturating_mul(2))
        } else {
            self.base
                .saturating_mul(2)
                .saturating_add(timeout.saturating_mul(2))
        }
    }

    /// Whether `latency` is degraded against the recent baseline. The first
    /// success only seeds the baseline and is never degraded.
    pub fn is_degraded(&self, latency: Duration) -> bool {
        let Some(baseline) = self.baseline_ms else {
            return false;
        };
        let millis = latency_ms(latency);
        millis > baseline.saturating_mul(RTT_DEGRADED_FACTOR)
            && millis > baseline.saturating_add(RTT_DEGRADED_FLOOR_MS)
    }

    /// Records a traffic-flow check that skipped the probe (user bytes
    /// moved through the tunnel) and returns the delay to the next check.
    /// Flowing traffic is proof of life, so the backoff grows exactly like
    /// a stable success; without known counters the caller must not call
    /// this (no traffic evidence).
    pub fn interval_after_traffic(&mut self) -> Duration {
        if !self.enabled {
            return self.base;
        }
        self.consecutive_successes = self.consecutive_successes.saturating_add(1);
        self.current = self.grown();
        self.current
    }

    /// Records a finished probe and returns the delay to the next probe.
    /// A stable success doubles the interval (capped); a degraded success
    /// or any failure resets it to `fast`.
    pub fn interval_after_outcome(&mut self, outcome: &ProbeOutcome) -> Duration {
        if !self.enabled {
            return self.base;
        }
        match outcome {
            ProbeOutcome::Success(latency) => {
                let degraded = self.is_degraded(*latency);
                self.observe_rtt(*latency);
                if degraded {
                    self.consecutive_successes = 0;
                    self.current = self.fast;
                } else {
                    self.consecutive_successes = self.consecutive_successes.saturating_add(1);
                    self.current = self.grown();
                }
                self.current
            }
            ProbeOutcome::Timeout | ProbeOutcome::Failure(_) => {
                self.consecutive_successes = 0;
                self.current = self.fast;
                self.current
            }
        }
    }

    /// Next interval after one more stable success/traffic evidence.
    fn grown(&self) -> Duration {
        self.current.saturating_mul(2).min(self.max)
    }

    /// EWMA (3/4 old + 1/4 new) of success RTTs.
    fn observe_rtt(&mut self, latency: Duration) {
        let millis = latency_ms(latency);
        self.baseline_ms = Some(match self.baseline_ms {
            None => millis,
            Some(baseline) => baseline.saturating_mul(3).saturating_add(millis) / 4,
        });
    }
}

/// Probe latency in whole milliseconds, floored at 1 so a sub-millisecond
/// success never seeds a zero baseline (every later probe would look
/// degraded).
fn latency_ms(latency: Duration) -> u64 {
    u64::try_from(latency.as_millis())
        .unwrap_or(u64::MAX)
        .max(1)
}

/// Columns of one `/proc/net/route` (IPv4) line that identify a route.
///
/// The line is `Iface Destination Gateway Flags RefCnt Use Metric Mask MTU
/// Window IRTT`; `RefCnt` and `Use` are live route-cache counters the kernel
/// bumps on lookups, not identity, so they are excluded (T476). Everything
/// else - including `Metric` - describes the route itself.
const IPV4_ROUTE_FIELDS: [usize; 9] = [0, 1, 2, 3, 6, 7, 8, 9, 10];

/// Columns of one `/proc/net/ipv6_route` line that identify a route.
///
/// The line is `dest dest_prefix src src_prefix next_hop metric refcnt use
/// flags iface`; `refcnt` and `use` are the same volatile counters as above.
const IPV6_ROUTE_FIELDS: [usize; 8] = [0, 1, 2, 3, 4, 5, 8, 9];

/// Route-identifying fields of every line, one normalized line each, sorted.
///
/// Sorting makes the fingerprint independent of the order the kernel lists
/// the table in; a malformed short line keeps whatever fields it has, so it
/// still contributes something stable.
fn stable_route_lines(text: &str, fields: &[usize]) -> Vec<String> {
    let mut lines: Vec<String> = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .filter_map(|line| {
            let parts: Vec<&str> = line.split_whitespace().collect();
            let kept: Vec<&str> = fields
                .iter()
                .filter_map(|index| parts.get(*index).copied())
                .collect();
            (!kept.is_empty()).then(|| kept.join(" "))
        })
        .collect();
    lines.sort();
    lines
}

/// FNV-1a fingerprint of a routing table snapshot: deterministic and
/// allocation-free, only equality matters (watcher change detection).
fn fingerprint_routes(v4: &str, v6: &str) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in stable_route_lines(v4, &IPV4_ROUTE_FIELDS)
        .iter()
        .flat_map(|line| line.bytes().chain(std::iter::once(b'\n')))
        .chain(
            stable_route_lines(v6, &IPV6_ROUTE_FIELDS)
                .iter()
                .flat_map(|line| line.bytes().chain(std::iter::once(b'\n'))),
        )
    {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// Fingerprint of the current default routes (Linux `/proc/net/route*`).
/// Other platforms have no watcher source here and report a constant,
/// which disables the desktop fast path (legacy watchdog behaviour).
pub(crate) fn route_fingerprint() -> u64 {
    #[cfg(target_os = "linux")]
    {
        let v4 = std::fs::read_to_string("/proc/net/route").unwrap_or_default();
        let v6 = std::fs::read_to_string("/proc/net/ipv6_route").unwrap_or_default();
        fingerprint_routes(&v4, &v6)
    }
    #[cfg(not(target_os = "linux"))]
    {
        0
    }
}

/// Re-checks the route fingerprint once and rebinds pooled physical
/// sockets when it changed (T225). The fingerprint is the only truth:
/// netlink events (T245) and 1 s ticks both funnel here, so a link flap
/// that settles back to the same routes never rebinds, and concurrent
/// callers cannot double-fire because this runs only on the monitor task.
///
/// MTU note (T141): the desktop TUN/stack MTU is fixed at startup by
/// design (see docs/bench/netchange.md); rebinding reopens the physical
/// sockets, so QUIC transports pick the new path MTU up on reopen while
/// the Android/JNI MTU policy is untouched.
fn check_route_changed(failover: &FailoverOutbound, last_route: &mut u64) {
    let route = route_fingerprint();
    if route != *last_route {
        *last_route = route;
        let stats = failover.rebind();
        log::info!(
            "network change: rebound physical sockets in place                          (tunnels_dropped={}, pools_cleared={}, quic_rebound={}, quic_failed={})",
            stats.tunnels_dropped,
            stats.pools_cleared,
            stats.quic_sockets_rebound,
            stats.quic_rebind_failures,
        );
    }
}

/// Sleeps until the next probe deadline, watching for a default-route
/// change (T225) so pooled sockets rebind within a second instead of at
/// the next probe - which, with the adaptive cadence (T243), may be
/// minutes away. The probe itself is an exact deadline in the T226 sense:
/// the sleep returns at `wait`, never materially past it (a debounced
/// route check may add one fingerprint read).
///
/// With the netlink source (T245) the sleep blocks in epoll until the
/// deadline, shutdown, or a route event; events are debounced
/// ([`ROUTE_DEBOUNCE`]) and only then re-checked. With the polling
/// fallback the legacy at-most-1 s tick cadence runs exactly as before.
/// Returns true when shutdown was signalled.
async fn sleep_until_next_probe(
    wait: Duration,
    shutdown: &mut watch::Receiver<bool>,
    failover: &FailoverOutbound,
    last_route: &mut u64,
    source: &mut RouteSource,
    debouncer: &mut Debouncer,
) -> bool {
    let deadline = Instant::now() + wait;
    loop {
        let now = Instant::now();
        if now >= deadline {
            // A debounced event may still be pending at the deadline;
            // the fingerprint is authoritative, so check it once here
            // rather than carrying the pending event into the next cycle.
            debouncer.clear();
            check_route_changed(failover, last_route);
            return false;
        }
        let remaining = deadline - now;
        #[cfg(target_os = "linux")]
        let netlink_fd = match &*source {
            RouteSource::Netlink(fd) => Some(std::sync::Arc::clone(fd)),
            RouteSource::Polling => None,
        };
        #[cfg(target_os = "linux")]
        if let Some(fd) = netlink_fd {
            if debouncer.take_due(now) {
                check_route_changed(failover, last_route);
                continue;
            }
            // Wake at the earlier of the probe deadline and the moment
            // the pending event's quiet window elapses.
            let nap = debouncer
                .due_in(now)
                .map_or(remaining, |due| due.min(remaining));
            tokio::select! {
                _ = tokio::time::sleep(nap) => {
                    if debouncer.take_due(Instant::now()) {
                        check_route_changed(failover, last_route);
                    }
                }
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        return true;
                    }
                }
                event = crate::route_watch::await_route_event(&fd) => {
                    match event {
                        crate::route_watch::RouteEvent::Relevant => {
                            debouncer.on_event(Instant::now())
                        }
                        crate::route_watch::RouteEvent::Irrelevant => {}
                        crate::route_watch::RouteEvent::Fatal => {
                            log::warn!(
                                "route watcher: netlink socket died; falling back to the 1 s route tick"
                            );
                            *source = RouteSource::Polling;
                        }
                    }
                }
            }
            continue;
        }
        // Polling fallback (legacy T225 cadence): tick at most once a
        // second and re-check the fingerprint on every tick.
        let tick = Duration::from_secs(1).min(remaining);
        tokio::select! {
            _ = tokio::time::sleep(tick) => {}
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    return true;
                }
                continue;
            }
        }
        check_route_changed(failover, last_route);
    }
}

/// Starts the periodic health probe.
///
/// Returns the task handle and a receiver of snapshots. The first probe runs
/// immediately; a status is published only after it completes, so `Unknown`
/// really means "no request answered yet". With adaptation enabled,
/// intervals between probes follow [`AdaptiveProbePolicy`] and probes are
/// skipped while user traffic flows.
pub fn spawn_monitor(
    failover: std::sync::Arc<FailoverOutbound>,
    config: MonitorConfig,
    mut shutdown: watch::Receiver<bool>,
) -> (JoinHandle<()>, watch::Receiver<MonitorSnapshot>) {
    let (snapshot_tx, snapshot_rx) = watch::channel(failover.snapshot());
    let task = tokio::spawn(async move {
        // Sampled after every probe so the probe's own bytes are not counted
        // as user traffic at the next tick.
        let mut last_traffic = config.traffic.totals();
        // Default-route fingerprint for the T225 network-change watcher:
        // a change rebinds pooled physical sockets immediately instead
        // of waiting for two failed probes. Since T245 the fingerprint
        // is re-checked on netlink route events (debounced) instead of
        // on a 1 s tick, with the tick kept as fallback.
        let mut last_route = route_fingerprint();
        let mut route_source = RouteSource::open();
        let mut debouncer = Debouncer::new(ROUTE_DEBOUNCE);
        let mut policy = AdaptiveProbePolicy::new(config.interval, config.adaptive);
        loop {
            if *shutdown.borrow() {
                break;
            }
            let traffic_active = match (config.traffic.totals(), last_traffic) {
                (Some(now), Some(previous)) => {
                    now.0.saturating_sub(previous.0) + now.1.saturating_sub(previous.1)
                        > PROBE_RESIDUE
                }
                _ => false,
            };
            // T243: bytes moving through the tunnel prove the probe path
            // (T144) works right now, so the probe would only duplicate the
            // evidence at network + wakeup cost. Skip it and let the
            // backoff grow as if it had succeeded; no snapshot is published
            // because no health state changed. Adaptation off keeps the
            // legacy probe-every-interval behaviour.
            if traffic_active && policy.is_enabled() {
                let wait = policy.interval_after_traffic();
                last_traffic = config.traffic.totals();
                log::debug!("health: traffic flowing; skipping probe, next check in {wait:?}");
                if sleep_until_next_probe(
                    wait,
                    &mut shutdown,
                    &failover,
                    &mut last_route,
                    &mut route_source,
                    &mut debouncer,
                )
                .await
                {
                    break;
                }
                continue;
            }
            let index = failover.active_index();
            let outcome = config.path.probe(&config.target, config.timeout).await;
            // A successful probe went through the failover itself, which moves
            // the active pointer to the server that answered: credit that one,
            // not the server that was active when the probe started.
            let attributed = match &outcome {
                ProbeOutcome::Success(_) => failover.active_index(),
                _ => index,
            };
            let decision = failover.report_probe(attributed, &outcome, traffic_active);
            let tag = failover.tag(attributed);
            match decision {
                ProbeDecision::Healthy => {
                    if let ProbeOutcome::Success(latency) = &outcome {
                        log::debug!("health: {tag} ok in {} ms", latency.as_millis());
                    }
                }
                ProbeDecision::Retry => {
                    log::warn!("health: {tag} probe failed ({}); retrying", outcome.error())
                }
                ProbeDecision::Busy => log::warn!(
                    "health: {tag} failed twice ({}) but traffic is flowing; keeping it",
                    outcome.error()
                ),
                ProbeDecision::Switched { next } => log::warn!(
                    "health: {tag} failed twice ({}); switching to {}",
                    outcome.error(),
                    failover.tag(next)
                ),
            }
            last_traffic = config.traffic.totals();
            let _ = snapshot_tx.send(failover.snapshot());
            // A degraded-RTT success is still Healthy for the verdict, but
            // the cadence must not back off on it.
            if let ProbeOutcome::Success(latency) = &outcome
                && policy.is_enabled()
                && policy.is_degraded(*latency)
            {
                log::warn!(
                    "health: {tag} ok in {} ms but RTT degraded; probing at the fast interval",
                    latency.as_millis()
                );
            }
            let wait = policy.interval_after_outcome(&outcome);
            log::debug!("health: next probe in {wait:?}");
            if sleep_until_next_probe(
                wait,
                &mut shutdown,
                &failover,
                &mut last_route,
                &mut route_source,
                &mut debouncer,
            )
            .await
            {
                break;
            }
        }
    });
    (task, snapshot_rx)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::time::Instant;

    use svwin_core::outbound::NoopProtector;
    use svwin_core::outbound::direct::DirectOutbound;
    use svwin_core::router::{OutboundSet, Router};
    use svwin_core::routing::RoutingTable;
    use svwin_proto::vless::VlessAddress;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    /// Outbound that always fails with a connection error.
    #[derive(Debug)]
    struct FailingOutbound;

    impl Outbound for FailingOutbound {
        fn connect<'a>(
            &'a self,
            _target: Target,
        ) -> Pin<
            Box<dyn std::future::Future<Output = Result<BoxedStream, OutboundError>> + Send + 'a>,
        > {
            Box::pin(async {
                Err(OutboundError::Io(std::io::Error::new(
                    std::io::ErrorKind::ConnectionRefused,
                    "refused by test",
                )))
            })
        }
    }

    /// Outbound that succeeds with an empty stream.
    #[derive(Debug)]
    struct SucceedingOutbound;

    impl Outbound for SucceedingOutbound {
        fn connect<'a>(
            &'a self,
            _target: Target,
        ) -> Pin<
            Box<dyn std::future::Future<Output = Result<BoxedStream, OutboundError>> + Send + 'a>,
        > {
            Box::pin(async { Ok(Box::new(tokio::io::empty()) as BoxedStream) })
        }
    }

    fn target() -> Target {
        Target {
            address: VlessAddress::Ipv4(std::net::Ipv4Addr::LOCALHOST),
            port: 80,
        }
    }

    fn failover() -> FailoverOutbound {
        FailoverOutbound::new(vec![
            (
                "a".to_owned(),
                Arc::new(FailingOutbound) as Arc<dyn Outbound>,
            ),
            (
                "b".to_owned(),
                Arc::new(SucceedingOutbound) as Arc<dyn Outbound>,
            ),
        ])
        .expect("failover")
    }

    /// Outbound that counts rebinds (T225 fan-out check).
    #[derive(Debug, Default)]
    struct RebindCountingOutbound {
        rebinds: std::sync::atomic::AtomicUsize,
    }

    impl Outbound for RebindCountingOutbound {
        fn connect<'a>(
            &'a self,
            _target: Target,
        ) -> Pin<Box<dyn Future<Output = Result<BoxedStream, OutboundError>> + Send + 'a>> {
            Box::pin(async { Err(OutboundError::Blocked) })
        }

        fn rebind(&self) -> RebindStats {
            self.rebinds.fetch_add(1, Ordering::SeqCst);
            RebindStats {
                tunnels_dropped: 2,
                pools_cleared: 1,
                ..Default::default()
            }
        }
    }

    #[test]
    fn failover_rebind_reaches_every_server_once() {
        let counting = || Arc::new(RebindCountingOutbound::default()) as Arc<dyn Outbound>;
        let failover = FailoverOutbound::new(vec![
            ("a".to_owned(), counting()),
            ("b".to_owned(), counting()),
        ])
        .expect("failover");
        let stats = failover.rebind();
        assert_eq!(stats.tunnels_dropped, 4, "{stats:?}");
        assert_eq!(stats.pools_cleared, 2, "{stats:?}");
    }

    /// Outbound that fails like a REALITY handshake that hit its idle
    /// deadline, after a short delay.
    #[derive(Debug)]
    struct SlowTimeoutOutbound {
        delay: std::time::Duration,
    }

    impl Outbound for SlowTimeoutOutbound {
        fn connect<'a>(
            &'a self,
            _target: Target,
        ) -> Pin<Box<dyn Future<Output = Result<BoxedStream, OutboundError>> + Send + 'a>> {
            Box::pin(async move {
                tokio::time::sleep(self.delay).await;
                Err(OutboundError::Tls(svwin_transport::tls::TlsError::Timeout(
                    self.delay,
                )))
            })
        }
    }

    /// A handshake timeout on the active server falls through to the next
    /// one instead of stalling the tunnel (T274).
    #[tokio::test]
    async fn failover_switches_away_from_a_timed_out_handshake() {
        let failover = FailoverOutbound::new(vec![
            (
                "dead".to_owned(),
                Arc::new(SlowTimeoutOutbound {
                    delay: std::time::Duration::from_millis(50),
                }) as Arc<dyn Outbound>,
            ),
            (
                "live".to_owned(),
                Arc::new(SucceedingOutbound) as Arc<dyn Outbound>,
            ),
        ])
        .expect("failover");
        let started = Instant::now();
        let stream = failover
            .connect(target())
            .await
            .expect("the second server answers");
        drop(stream);
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "the dead server costs one timeout, not the tunnel: {:?}",
            started.elapsed()
        );
        assert_eq!(failover.active_tag(), "live");
    }

    /// T245: the fingerprint check rebinds exactly once per real change;
    /// a stable table (the common case) never rebinds, whatever woke us.
    #[test]
    fn route_check_rebinds_once_per_fingerprint_change() {
        let counting = Arc::new(RebindCountingOutbound::default());
        let failover = FailoverOutbound::new(vec![(
            "a".to_owned(),
            Arc::clone(&counting) as Arc<dyn Outbound>,
        )])
        .expect("failover");
        let mut last_route = route_fingerprint();
        check_route_changed(&failover, &mut last_route);
        assert_eq!(counting.rebinds.load(Ordering::SeqCst), 0, "stable table");
        // Pretend the table changed under us: exactly one rebind, and the
        // stored fingerprint now matches again.
        last_route ^= 1;
        check_route_changed(&failover, &mut last_route);
        assert_eq!(counting.rebinds.load(Ordering::SeqCst), 1);
        check_route_changed(&failover, &mut last_route);
        assert_eq!(counting.rebinds.load(Ordering::SeqCst), 1, "dedup holds");
    }

    /// T245 fallback: the polling sleep keeps the exact probe deadline
    /// and honours shutdown promptly, exactly like the legacy tick.
    #[tokio::test]
    async fn polling_sleep_keeps_the_deadline_and_stops_on_shutdown() {
        let failover = failover();
        let (_tx, mut rx) = watch::channel(false);
        let mut last_route = route_fingerprint();
        let mut source = RouteSource::Polling;
        let mut debouncer = Debouncer::new(ROUTE_DEBOUNCE);
        let started = Instant::now();
        let shutdown = sleep_until_next_probe(
            Duration::from_millis(250),
            &mut rx,
            &failover,
            &mut last_route,
            &mut source,
            &mut debouncer,
        )
        .await;
        assert!(!shutdown);
        assert!(
            started.elapsed() >= Duration::from_millis(250),
            "sleep must not return before the deadline: {:?}",
            started.elapsed()
        );

        let (tx, mut rx) = watch::channel(false);
        let mut source = RouteSource::Polling;
        let mut debouncer = Debouncer::new(ROUTE_DEBOUNCE);
        let started = Instant::now();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(100)).await;
            let _ = tx.send(true);
        });
        let shutdown = sleep_until_next_probe(
            Duration::from_secs(60),
            &mut rx,
            &failover,
            &mut last_route,
            &mut source,
            &mut debouncer,
        )
        .await;
        assert!(shutdown);
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "shutdown must cut the sleep instantly: {:?}",
            started.elapsed()
        );
    }

    /// T245: a monitor on the event-driven source stops promptly too -
    /// dropping the task must not leave an epoll registration spinning.
    #[tokio::test]
    async fn monitor_on_netlink_source_stops_on_shutdown() {
        let counting = Arc::new(RebindCountingOutbound::default());
        let failover = Arc::new(
            FailoverOutbound::new(vec![(
                "local".to_owned(),
                Arc::clone(&counting) as Arc<dyn Outbound>,
            )])
            .expect("failover"),
        );
        let config = MonitorConfig {
            interval: Duration::from_secs(3600),
            timeout: Duration::from_millis(200),
            target: target(),
            path: ProbePath::Tunnel,
            traffic: TrafficMeter::default(),
            adaptive: true,
        };
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (task, _snapshots) = spawn_monitor(Arc::clone(&failover), config, shutdown_rx);
        tokio::time::sleep(Duration::from_millis(300)).await;
        let started = Instant::now();
        let _ = shutdown_tx.send(true);
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("monitor must stop")
            .expect("monitor task");
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    fn route_line_v4(iface: &str, dest: &str, gateway: &str, metric: u32) -> String {
        format!("{iface}\t{dest}\t{gateway}\t0003\t0\t0\t{metric}\t00000000\t0\t0\t0\n")
    }

    fn route_line_v6(dest: &str, metric: &str, refcnt: u32, use_count: u32, iface: &str) -> String {
        format!(
            "{dest} 40 00000000000000000000000000000000 00 \
             00000000000000000000000000000000 {metric} {refcnt:08x} {use_count:08x} \
             00000001 {iface}\n"
        )
    }

    #[test]
    fn route_fingerprint_tracks_content_changes() {
        let base = fingerprint_routes("Iface\tDestination", "");
        assert_eq!(base, fingerprint_routes("Iface\tDestination", ""));
        assert_ne!(base, fingerprint_routes("Iface\tOther", ""));
        assert_ne!(base, fingerprint_routes("Iface\tDestination", "v6"));
    }

    /// `/proc/net/route*` carries live route-cache counters (`RefCnt`/`Use`
    /// for IPv4, `refcnt`/`use` for IPv6) that the kernel bumps on lookups.
    /// Hashing them turned traffic into fake "network changed" rebinds.
    #[test]
    fn route_fingerprint_ignores_the_route_cache_counters() {
        let v4_a = route_line_v4("enp6s0", "00000000", "0100A8C0", 100);
        let v4_b = route_line_v4("enp6s0", "00000000", "0100A8C0", 100)
            .replace("\t0\t0\t100", "\t7\t1234\t100");
        assert_ne!(v4_a, v4_b, "the fixture differs only in the counters");
        let v6_a = route_line_v6("fd000000000000000000000000000000", "00000100", 2, 0, "tun0");
        let v6_b = route_line_v6(
            "fd000000000000000000000000000000",
            "00000100",
            9,
            4_242,
            "tun0",
        );
        assert_ne!(v6_a, v6_b);
        assert_eq!(
            fingerprint_routes(&v4_a, &v6_a),
            fingerprint_routes(&v4_b, &v6_b),
            "counter churn is not a route change"
        );
    }

    #[test]
    fn route_fingerprint_tracks_real_route_changes() {
        let v4 = route_line_v4("enp6s0", "00000000", "0100A8C0", 100);
        let v6 = route_line_v6("fd000000000000000000000000000000", "00000100", 2, 0, "tun0");
        let base = fingerprint_routes(&v4, &v6);
        for changed in [
            route_line_v4("enp6s0", "00000000", "0200A8C0", 100), // gateway
            route_line_v4("enp6s0", "00000000", "0100A8C0", 200), // metric
            route_line_v4("enp7s0", "00000000", "0100A8C0", 100), // iface
        ] {
            assert_ne!(base, fingerprint_routes(&changed, &v6), "{changed:?}");
        }
        for changed in [
            route_line_v6("fd000000000000000000000000000000", "00000200", 2, 0, "tun0"), // metric
            route_line_v6("fd000000000000000000000000000000", "00000100", 2, 0, "eth0"), // iface
            route_line_v6("fe800000000000000000000000000000", "00000100", 2, 0, "tun0"), // prefix
        ] {
            assert_ne!(base, fingerprint_routes(&v4, &changed), "{changed:?}");
        }
    }

    #[test]
    fn route_fingerprint_is_independent_of_the_table_order() {
        let a = route_line_v4("a", "00000000", "0100A8C0", 100);
        let b = route_line_v4("b", "0000000A", "00000000", 0);
        assert_eq!(
            fingerprint_routes(&format!("{a}{b}"), ""),
            fingerprint_routes(&format!("{b}{a}"), ""),
            "the kernel may list the same table in another order"
        );
    }

    fn success_ms(millis: u64) -> ProbeOutcome {
        ProbeOutcome::Success(Duration::from_millis(millis))
    }

    #[test]
    fn adaptive_interval_grows_exponentially_to_the_cap() {
        let mut policy = AdaptiveProbePolicy::new(Duration::from_secs(30), true);
        assert_eq!(policy.base_interval(), Duration::from_secs(30));
        assert_eq!(policy.fast_interval(), Duration::from_secs(10));
        assert_eq!(policy.max_interval(), Duration::from_secs(180));
        assert_eq!(policy.current_interval(), Duration::from_secs(30));
        for expected in [60, 120, 180, 180, 180] {
            assert_eq!(
                policy.interval_after_outcome(&success_ms(100)),
                Duration::from_secs(expected),
                "growth step to {expected}s"
            );
        }
        assert_eq!(policy.consecutive_successes(), 5);
    }

    #[test]
    fn adaptive_interval_resets_to_fast_on_failure() {
        let mut policy = AdaptiveProbePolicy::new(Duration::from_secs(30), true);
        for _ in 0..4 {
            policy.interval_after_outcome(&success_ms(100));
        }
        assert_eq!(policy.current_interval(), Duration::from_secs(180));
        assert_eq!(
            policy.interval_after_outcome(&ProbeOutcome::Timeout),
            Duration::from_secs(10)
        );
        assert_eq!(policy.consecutive_successes(), 0);
        // Regrowth starts from the fast floor, not from the base.
        assert_eq!(
            policy.interval_after_outcome(&success_ms(100)),
            Duration::from_secs(20)
        );
        assert_eq!(
            policy.interval_after_outcome(&ProbeOutcome::Failure("refused".to_owned())),
            Duration::from_secs(10)
        );
    }

    #[test]
    fn adaptive_interval_resets_when_rtt_degrades() {
        let mut policy = AdaptiveProbePolicy::new(Duration::from_secs(30), true);
        policy.interval_after_outcome(&success_ms(100)); // seeds baseline
        policy.interval_after_outcome(&success_ms(100));
        assert_eq!(policy.current_interval(), Duration::from_secs(120));
        // 250 ms > 2*100 and > 100+50: degraded, back to fast.
        assert!(policy.is_degraded(Duration::from_millis(250)));
        assert_eq!(
            policy.interval_after_outcome(&success_ms(250)),
            Duration::from_secs(10)
        );
        assert_eq!(policy.consecutive_successes(), 0);
        // Back at the old RTT the cadence regrows from fast.
        assert_eq!(
            policy.interval_after_outcome(&success_ms(100)),
            Duration::from_secs(20)
        );
    }

    #[test]
    fn rtt_wobble_inside_the_threshold_is_not_degradation() {
        let mut policy = AdaptiveProbePolicy::new(Duration::from_secs(30), true);
        policy.interval_after_outcome(&success_ms(100));
        // 190 ms is under both 2*baseline and baseline+50 margins combined
        // as AND: it must clear *both* to count as degraded.
        assert!(!policy.is_degraded(Duration::from_millis(190)));
        assert_eq!(
            policy.interval_after_outcome(&success_ms(190)),
            Duration::from_secs(120)
        );
        // A permanently slower path re-baselines via the EWMA instead of
        // staying at the fast interval forever.
        let mut shifted = AdaptiveProbePolicy::new(Duration::from_secs(30), true);
        for _ in 0..3 {
            shifted.interval_after_outcome(&success_ms(100));
        }
        assert_eq!(
            shifted.interval_after_outcome(&success_ms(300)),
            Duration::from_secs(10)
        );
        assert_eq!(
            shifted.interval_after_outcome(&success_ms(300)),
            Duration::from_secs(20),
            "new normal RTT must stop looking degraded"
        );
    }

    #[test]
    fn flowing_traffic_grows_the_interval_like_a_success() {
        let mut policy = AdaptiveProbePolicy::new(Duration::from_secs(30), true);
        assert_eq!(policy.interval_after_traffic(), Duration::from_secs(60));
        assert_eq!(policy.interval_after_traffic(), Duration::from_secs(120));
        assert_eq!(policy.interval_after_traffic(), Duration::from_secs(180));
        assert_eq!(policy.interval_after_traffic(), Duration::from_secs(180));
        // Traffic after a failure regrows from the fast floor.
        policy.interval_after_outcome(&ProbeOutcome::Timeout);
        assert_eq!(policy.interval_after_traffic(), Duration::from_secs(20));
    }

    #[test]
    fn disabled_adaptation_keeps_the_fixed_interval() {
        let mut policy = AdaptiveProbePolicy::new(Duration::from_secs(30), false);
        assert!(!policy.is_enabled());
        for outcome in [
            success_ms(100),
            success_ms(900),
            ProbeOutcome::Timeout,
            ProbeOutcome::Failure("x".to_owned()),
        ] {
            assert_eq!(
                policy.interval_after_outcome(&outcome),
                Duration::from_secs(30),
                "{outcome:?}"
            );
        }
        assert_eq!(policy.interval_after_traffic(), Duration::from_secs(30));
        assert_eq!(policy.current_interval(), Duration::from_secs(30));
    }

    #[test]
    fn detection_bound_is_capped_and_scalable() {
        let adaptive = AdaptiveProbePolicy::new(Duration::from_secs(30), true);
        // max(180) + fast(10) + 2*timeout(5) = 200 s worst case.
        assert_eq!(
            adaptive.detection_bound(Duration::from_secs(5)),
            Duration::from_secs(200)
        );
        let legacy = AdaptiveProbePolicy::new(Duration::from_secs(30), false);
        assert_eq!(
            legacy.detection_bound(Duration::from_secs(5)),
            Duration::from_secs(70)
        );
        // Scaled bases (tests) keep proportional bounds.
        let scaled = AdaptiveProbePolicy::new(Duration::from_millis(50), true);
        assert_eq!(scaled.max_interval(), Duration::from_millis(300));
        assert!(scaled.detection_bound(Duration::from_millis(300)) < Duration::from_secs(1));
    }

    #[test]
    fn bounds_scale_with_the_base_interval() {
        // --health-interval honoured proportionally: a 90 s base tops out at
        // the 300 s ceiling and resets to the 15 s floor.
        let policy = AdaptiveProbePolicy::new(Duration::from_secs(90), true);
        assert_eq!(policy.fast_interval(), Duration::from_secs(15));
        assert_eq!(policy.max_interval(), Duration::from_secs(300));
        // A huge base never shrinks below itself.
        let huge = AdaptiveProbePolicy::new(Duration::from_secs(600), true);
        assert_eq!(huge.max_interval(), Duration::from_secs(600));
    }

    #[test]
    fn rejects_empty_list() {
        assert!(matches!(
            FailoverOutbound::new(Vec::new()),
            Err(FailoverError::Empty)
        ));
    }

    #[tokio::test]
    async fn connect_fails_over_and_moves_to_the_working_server() {
        let failover = failover();
        assert_eq!(failover.active_tag(), "a");
        let _stream = failover.connect(target()).await.expect("second server");
        assert_eq!(failover.active_tag(), "b");
        let statuses = failover.statuses();
        assert_eq!(statuses[0].health, Health::Unknown, "a dial is not a probe");
        assert_eq!(statuses[1].health, Health::Healthy);
    }

    #[test]
    fn a_single_timeout_is_a_warning() {
        let failover = failover();
        assert_eq!(
            failover.report_probe(0, &ProbeOutcome::Timeout, false),
            ProbeDecision::Retry
        );
        assert_eq!(failover.active_tag(), "a");
        assert_eq!(failover.statuses()[0].health, Health::Unknown);
        assert_eq!(
            failover.statuses()[0].last_error.as_deref(),
            Some("connection timed out")
        );
    }

    #[test]
    fn two_failures_switch_the_server() {
        let failover = failover();
        let _ = failover.report_probe(0, &ProbeOutcome::Timeout, false);
        assert_eq!(
            failover.report_probe(0, &ProbeOutcome::Timeout, false),
            ProbeDecision::Switched { next: 1 }
        );
        assert_eq!(failover.active_tag(), "b");
        assert_eq!(failover.statuses()[0].health, Health::Unhealthy);
    }

    #[test]
    fn traffic_blocks_the_switch_until_it_stops() {
        let failover = failover();
        let _ = failover.report_probe(0, &ProbeOutcome::Timeout, true);
        assert_eq!(
            failover.report_probe(0, &ProbeOutcome::Timeout, true),
            ProbeDecision::Busy
        );
        assert_eq!(failover.active_tag(), "a");
        // The tunnel went idle: the next failure completes the switch.
        assert_eq!(
            failover.report_probe(0, &ProbeOutcome::Timeout, false),
            ProbeDecision::Switched { next: 1 }
        );
    }

    #[test]
    fn success_resets_the_failure_streak() {
        let failover = failover();
        let _ = failover.report_probe(0, &ProbeOutcome::Timeout, false);
        let _ = failover.report_probe(0, &ProbeOutcome::Success(Duration::from_millis(12)), false);
        assert_eq!(failover.statuses()[0].health, Health::Healthy);
        assert_eq!(
            failover.report_probe(0, &ProbeOutcome::Timeout, false),
            ProbeDecision::Retry
        );
        assert_eq!(failover.active_tag(), "a");
    }

    #[test]
    fn hard_failure_is_classified_like_a_timeout() {
        let failover = failover();
        let outcome = ProbeOutcome::Failure("connection refused".to_owned());
        assert_eq!(
            failover.report_probe(0, &outcome, false),
            ProbeDecision::Retry
        );
        assert_eq!(
            failover.report_probe(0, &outcome, false),
            ProbeDecision::Switched { next: 1 }
        );
    }

    /// Local HTTP server answering every request with `status`.
    async fn http_server(status: &'static str) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("http");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let mut buffer = [0u8; 1024];
                    let _ = socket.read(&mut buffer).await;
                    let _ = socket
                        .write_all(
                            format!("HTTP/1.1 {status} X\r\nContent-Length: 0\r\n\r\n").as_bytes(),
                        )
                        .await;
                });
            }
        });
        addr
    }

    fn local_target(addr: SocketAddr) -> Target {
        Target {
            address: VlessAddress::Ipv4(std::net::Ipv4Addr::LOCALHOST),
            port: addr.port(),
        }
    }

    #[tokio::test]
    async fn tunnel_path_accepts_200_and_204() {
        for status in ["204 No Content", "200 OK"] {
            let addr = http_server(status).await;
            let outcome = ProbePath::Tunnel
                .probe(&local_target(addr), Duration::from_secs(2))
                .await;
            assert!(
                matches!(outcome, ProbeOutcome::Success(_)),
                "{status}: {outcome:?}"
            );
        }
    }

    #[tokio::test]
    async fn tunnel_path_rejects_a_non_probe_answer() {
        let addr = http_server("500 Internal Server Error").await;
        let outcome = ProbePath::Tunnel
            .probe(&local_target(addr), Duration::from_secs(2))
            .await;
        assert!(
            matches!(outcome, ProbeOutcome::Failure(ref error) if error.contains("500")),
            "{outcome:?}"
        );
    }

    #[tokio::test]
    async fn tunnel_path_times_out_on_a_silent_server() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("silent");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            let Ok((socket, _)) = listener.accept().await else {
                return;
            };
            // Hold the connection open without answering.
            tokio::time::sleep(Duration::from_secs(5)).await;
            drop(socket);
        });
        let outcome = ProbePath::Tunnel
            .probe(&local_target(addr), Duration::from_millis(150))
            .await;
        assert_eq!(outcome, ProbeOutcome::Timeout);
    }

    /// Router sending everything to a direct outbound.
    fn direct_router() -> Arc<Router> {
        let protector: svwin_core::outbound::SharedProtector = Arc::new(NoopProtector);
        let mut set = OutboundSet::default();
        set.insert(
            "direct",
            Arc::new(DirectOutbound::new(protector)) as Arc<dyn Outbound>,
        )
        .expect("insert");
        Arc::new(Router::from_parts(
            set,
            RoutingTable::new(Vec::new(), "direct", None),
        ))
    }

    #[tokio::test]
    async fn socks_path_reaches_the_target_through_the_local_proxy() {
        let backend = http_server("204 No Content").await;
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("socks");
        let proxy = listener.local_addr().expect("addr");
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let server = tokio::spawn(async move {
            let _ = socks5::serve(
                listener,
                direct_router(),
                socks5::Socks5Options::default(),
                shutdown_rx,
            )
            .await;
        });

        let outcome = ProbePath::Socks5(proxy)
            .probe(&local_target(backend), Duration::from_secs(2))
            .await;
        assert!(matches!(outcome, ProbeOutcome::Success(_)), "{outcome:?}");

        let _ = shutdown_tx.send(true);
        let _ = server.await;
    }

    #[tokio::test]
    async fn socks_path_fails_when_the_proxy_is_down() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("proxy");
        let proxy = listener.local_addr().expect("addr");
        drop(listener);
        let outcome = ProbePath::Socks5(proxy)
            .probe(&target(), Duration::from_secs(2))
            .await;
        assert!(matches!(outcome, ProbeOutcome::Failure(_)), "{outcome:?}");
    }

    #[tokio::test]
    async fn monitor_marks_healthy_only_after_a_real_probe() {
        let addr = http_server("204 No Content").await;
        let protector: svwin_core::outbound::SharedProtector = Arc::new(NoopProtector);
        let direct = Arc::new(DirectOutbound::new(protector)) as Arc<dyn Outbound>;
        let failover =
            Arc::new(FailoverOutbound::new(vec![("local".to_owned(), direct)]).expect("failover"));
        let config = MonitorConfig {
            interval: Duration::from_secs(60),
            timeout: Duration::from_secs(2),
            target: local_target(addr),
            path: ProbePath::Tunnel,
            traffic: TrafficMeter::default(),
            adaptive: true,
        };
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (task, mut snapshots) = spawn_monitor(Arc::clone(&failover), config, shutdown_rx);
        let deadline = Instant::now() + Duration::from_secs(5);
        let snapshot = loop {
            let snapshot = snapshots.borrow().clone();
            if snapshot.servers[0].health == Health::Healthy {
                break snapshot;
            }
            assert!(Instant::now() < deadline, "monitor did not report healthy");
            snapshots.changed().await.expect("snapshot");
        };
        assert_eq!(snapshot.servers[0].tag, "local");
        assert!(snapshot.servers[0].latency_ms.is_some());
        let _ = shutdown_tx.send(true);
        let _ = task.await;
    }

    #[tokio::test]
    async fn monitor_switches_after_two_failed_probes() {
        // Nothing listens on this port: every probe fails fast.
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("addr");
        let closed = listener.local_addr().expect("addr").port();
        drop(listener);
        let protector: svwin_core::outbound::SharedProtector = Arc::new(NoopProtector);
        let direct = Arc::new(DirectOutbound::new(protector)) as Arc<dyn Outbound>;
        let failover = Arc::new(
            FailoverOutbound::new(vec![
                ("a".to_owned(), Arc::clone(&direct)),
                ("b".to_owned(), direct),
            ])
            .expect("failover"),
        );
        let config = MonitorConfig {
            interval: Duration::from_millis(50),
            timeout: Duration::from_secs(2),
            target: Target {
                address: VlessAddress::Ipv4(std::net::Ipv4Addr::LOCALHOST),
                port: closed,
            },
            path: ProbePath::Tunnel,
            traffic: TrafficMeter::default(),
            adaptive: true,
        };
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (task, mut snapshots) = spawn_monitor(Arc::clone(&failover), config, shutdown_rx);
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let snapshot = snapshots.borrow_and_update().clone();
            if snapshot.servers[0].health == Health::Unhealthy && snapshot.active == "b" {
                break;
            }
            assert!(Instant::now() < deadline, "no switch: {snapshot:?}");
            snapshots.changed().await.expect("snapshot");
        }
        let _ = shutdown_tx.send(true);
        let _ = task.await;
    }

    /// HTTP server counting hits; while `alive` is false it accepts and
    /// immediately drops the connection (a killed server, from the probe's
    /// point of view).
    async fn toggleable_http_server(
        alive: Arc<std::sync::atomic::AtomicBool>,
        hits: Arc<AtomicUsize>,
    ) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("http");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                let alive = Arc::clone(&alive);
                let hits = Arc::clone(&hits);
                tokio::spawn(async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    if !alive.load(Ordering::SeqCst) {
                        return;
                    }
                    let mut buffer = [0u8; 1024];
                    let _ = socket.read(&mut buffer).await;
                    let _ = socket
                        .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                        .await;
                });
            }
        });
        addr
    }

    /// Test byte counters the test itself feeds (the probe path is a plain
    /// loopback socket, so probe bytes never enter these counters).
    #[derive(Debug, Default)]
    struct FakeCounters {
        sent: AtomicU64,
        received: AtomicU64,
    }

    impl TrafficCounters for FakeCounters {
        fn totals(&self) -> (u64, u64) {
            (
                self.sent.load(Ordering::Relaxed),
                self.received.load(Ordering::Relaxed),
            )
        }
    }

    fn direct_failover(tags: &[&str]) -> Arc<FailoverOutbound> {
        let protector: svwin_core::outbound::SharedProtector = Arc::new(NoopProtector);
        let servers: Vec<(String, Arc<dyn Outbound>)> = tags
            .iter()
            .map(|tag| {
                (
                    (*tag).to_owned(),
                    Arc::new(DirectOutbound::new(Arc::clone(&protector))) as Arc<dyn Outbound>,
                )
            })
            .collect();
        Arc::new(FailoverOutbound::new(servers).expect("failover"))
    }

    #[tokio::test]
    async fn monitor_skips_probes_while_traffic_is_flowing() {
        let alive = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let hits = Arc::new(AtomicUsize::new(0));
        let addr = toggleable_http_server(Arc::clone(&alive), Arc::clone(&hits)).await;
        let counters = Arc::new(FakeCounters::default());
        let traffic = TrafficMeter::new();
        traffic.attach(Arc::clone(&counters));
        let failover = direct_failover(&["local"]);
        let config = MonitorConfig {
            interval: Duration::from_millis(50),
            timeout: Duration::from_secs(2),
            target: local_target(addr),
            path: ProbePath::Tunnel,
            traffic,
            adaptive: true,
        };
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (task, mut snapshots) = spawn_monitor(failover, config, shutdown_rx);
        // The first probe runs immediately and reports healthy.
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if snapshots.borrow().servers[0].health == Health::Healthy {
                break;
            }
            assert!(Instant::now() < deadline, "monitor did not report healthy");
            snapshots.changed().await.expect("snapshot");
        }
        assert_eq!(hits.load(Ordering::SeqCst), 1, "exactly the first probe");

        // User traffic starts flowing: every wakeup must skip the probe.
        let pump_counters = Arc::clone(&counters);
        let pump = tokio::spawn(async move {
            loop {
                pump_counters.received.fetch_add(8192, Ordering::Relaxed);
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        });
        // Let any already-scheduled probe settle, then require silence:
        // several (growing, capped at 300 ms scaled) checks pass with no
        // new probe while traffic keeps flowing.
        tokio::time::sleep(Duration::from_millis(200)).await;
        let settled = hits.load(Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(800)).await;
        assert_eq!(
            hits.load(Ordering::SeqCst),
            settled,
            "probes must be skipped while traffic flows"
        );

        // Traffic stops: probing resumes within the capped interval.
        pump.abort();
        let deadline = Instant::now() + Duration::from_secs(5);
        while hits.load(Ordering::SeqCst) == settled {
            assert!(Instant::now() < deadline, "probing did not resume");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let _ = shutdown_tx.send(true);
        let _ = task.await;
    }

    #[tokio::test]
    async fn monitor_detects_a_killed_server_within_the_scaled_bound() {
        let alive = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let hits = Arc::new(AtomicUsize::new(0));
        let addr = toggleable_http_server(Arc::clone(&alive), Arc::clone(&hits)).await;
        let failover = direct_failover(&["a", "b"]);
        let config = MonitorConfig {
            interval: Duration::from_millis(50),
            timeout: Duration::from_millis(300),
            target: local_target(addr),
            path: ProbePath::Tunnel,
            traffic: TrafficMeter::default(),
            adaptive: true,
        };
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (task, mut snapshots) = spawn_monitor(failover, config, shutdown_rx);
        let healthy_deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if snapshots.borrow().servers[0].health == Health::Healthy {
                break;
            }
            assert!(Instant::now() < healthy_deadline, "never healthy");
            snapshots.changed().await.expect("snapshot");
        }
        // Let the backoff grow to its scaled cap (300 ms), then kill the
        // server: the worst detection phase.
        tokio::time::sleep(Duration::from_millis(800)).await;
        assert!(
            hits.load(Ordering::SeqCst) >= 3,
            "backoff should have grown"
        );
        alive.store(false, Ordering::SeqCst);
        let killed_at = Instant::now();
        // Scaled bound: max(300 ms) + 2 failures at fast(16 ms) + timeouts
        // (dropped connections fail immediately, no timeout wait) < 1 s;
        // assert with headroom for a loaded machine.
        let deadline = killed_at + Duration::from_secs(2);
        loop {
            let snapshot = snapshots.borrow_and_update().clone();
            if snapshot.servers[0].health == Health::Unhealthy && snapshot.active == "b" {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "no detection within bound: {snapshot:?} after {:?}",
                killed_at.elapsed()
            );
            snapshots.changed().await.expect("snapshot");
        }
        assert!(
            killed_at.elapsed() < Duration::from_millis(1500),
            "detection took {:?}",
            killed_at.elapsed()
        );
        let _ = shutdown_tx.send(true);
        let _ = task.await;
    }

    #[tokio::test]
    async fn monitor_with_adaptation_disabled_probes_through_traffic() {
        let alive = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let hits = Arc::new(AtomicUsize::new(0));
        let addr = toggleable_http_server(Arc::clone(&alive), Arc::clone(&hits)).await;
        let counters = Arc::new(FakeCounters::default());
        let traffic = TrafficMeter::new();
        traffic.attach(Arc::clone(&counters));
        let config = MonitorConfig {
            interval: Duration::from_millis(50),
            timeout: Duration::from_secs(2),
            target: local_target(addr),
            path: ProbePath::Tunnel,
            traffic,
            adaptive: false,
        };
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (task, _snapshots) = spawn_monitor(direct_failover(&["local"]), config, shutdown_rx);
        let pump_counters = Arc::clone(&counters);
        let pump = tokio::spawn(async move {
            loop {
                pump_counters.received.fetch_add(8192, Ordering::Relaxed);
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        });
        tokio::time::sleep(Duration::from_millis(400)).await;
        pump.abort();
        assert!(
            hits.load(Ordering::SeqCst) >= 3,
            "fixed cadence must keep probing under traffic, got {}",
            hits.load(Ordering::SeqCst)
        );
        let _ = shutdown_tx.send(true);
        let _ = task.await;
    }

    /// T365 oracle: a black-holed first server must cost the dial bound, not
    /// the whole session deadline, before the failover moves to the live one.
    ///
    /// `#[ignore]`: it waits for the real deadlines (60 s before, 16 s after).
    /// Run with
    /// `cargo test -p svwin-desktop --lib blackhole_first_server_fails_over -- --ignored --nocapture`.
    #[tokio::test]
    #[ignore = "measures real dial deadlines (about 80 s)"]
    async fn blackhole_first_server_fails_over_after_the_dial_bound() {
        use std::os::fd::AsRawFd;

        use svwin_core::outbound::vless::VlessOutbound;
        use svwin_proto::config::Endpoint;
        use uuid::Uuid;

        // Black hole: a listener whose accept queue is full. The kernel drops
        // further SYNs silently (no RST, no SYN-ACK), like a dead server.
        let blackhole = std::net::TcpListener::bind("127.0.0.1:0").expect("blackhole bind");
        assert_eq!(
            unsafe { libc::listen(blackhole.as_raw_fd(), 0) },
            0,
            "listen"
        );
        blackhole.set_nonblocking(true).expect("nonblocking");
        let blackhole_addr = blackhole.local_addr().expect("blackhole addr");
        let _filler = std::net::TcpStream::connect(blackhole_addr).expect("fill accept queue");
        let _blackhole_listener = TcpListener::from_std(blackhole).expect("tokio listener");

        // Live server: a local echo endpoint reached by the direct outbound.
        let echo = TcpListener::bind("127.0.0.1:0").await.expect("echo bind");
        let echo_addr = echo.local_addr().expect("echo addr");
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = echo.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let mut buffer = [0u8; 64];
                    loop {
                        match socket.read(&mut buffer).await {
                            Ok(0) | Err(_) => break,
                            Ok(read) => {
                                if socket.write_all(&buffer[..read]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });

        let target = Target {
            address: VlessAddress::Ipv4(std::net::Ipv4Addr::LOCALHOST),
            port: echo_addr.port(),
        };
        // 60 s is the old behaviour: the session deadline is all a silent
        // server gets. 16 s is the new dial bound (Xray's TCP dial cap).
        for dial_timeout in [Duration::from_secs(60), Duration::from_secs(16)] {
            let blackhole_outbound = VlessOutbound::new_with_endpoint(
                Endpoint {
                    host: blackhole_addr.ip().to_string(),
                    port: blackhole_addr.port(),
                },
                Uuid::nil(),
                None,
                None,
                Arc::new(NoopProtector),
            )
            .with_dial_timeout(dial_timeout);
            let live_outbound = DirectOutbound::new(Arc::new(NoopProtector));
            let failover = FailoverOutbound::new(vec![
                (
                    "blackhole".to_owned(),
                    Arc::new(blackhole_outbound) as Arc<dyn Outbound>,
                ),
                (
                    "live".to_owned(),
                    Arc::new(live_outbound) as Arc<dyn Outbound>,
                ),
            ])
            .expect("failover");
            let started = Instant::now();
            let mut stream = failover
                .connect(target.clone())
                .await
                .expect("live server answers");
            stream.write_all(b"ping").await.expect("write");
            let mut reply = [0u8; 4];
            stream.read_exact(&mut reply).await.expect("read");
            let elapsed = started.elapsed();
            assert_eq!(&reply, b"ping");
            assert_eq!(failover.active_tag(), "live");
            println!("dial_timeout {dial_timeout:?}: first byte after {elapsed:?}");
            assert!(
                elapsed + Duration::from_millis(100) >= dial_timeout,
                "the black hole must cost its dial bound first: {elapsed:?}"
            );
        }
    }

    // --- T434: the failover and the health monitor feed the selector ---

    /// Feedback that records what it receives; `order` overrides preference.
    #[derive(Debug, Default)]
    struct RecordingFeedback {
        events: Mutex<Vec<String>>,
        order: Mutex<Vec<String>>,
    }

    impl RecordingFeedback {
        fn events(&self) -> Vec<String> {
            self.events
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone()
        }
    }

    impl FailoverFeedback for RecordingFeedback {
        fn connect_failed(&self, tag: &str, class: FailureClass) {
            self.events
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(format!("connect_failed:{tag}:{}", class.label()));
        }

        fn connect_succeeded(&self, tag: &str) {
            self.events
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(format!("connect_ok:{tag}"));
        }

        fn probe_failed(&self, tag: &str) {
            self.events
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(format!("probe_failed:{tag}"));
        }

        fn probe_succeeded(&self, tag: &str, latency: Duration) {
            self.events
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(format!("probe_ok:{tag}:{}", latency.as_millis()));
        }

        fn switched(&self, from: &str, to: &str) {
            self.events
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(format!("switch:{from}->{to}"));
        }

        fn preferred(&self, candidates: &[&str]) -> Vec<String> {
            let order = self
                .order
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if order.is_empty() {
                return candidates.iter().map(|tag| (*tag).to_owned()).collect();
            }
            let mut preferred: Vec<String> = order
                .iter()
                .filter(|tag| candidates.contains(&tag.as_str()))
                .cloned()
                .collect();
            let missing: Vec<String> = candidates
                .iter()
                .filter(|tag| !preferred.iter().any(|known| known == *tag))
                .map(|tag| (*tag).to_owned())
                .collect();
            preferred.extend(missing);
            preferred
        }
    }

    fn succeeding(tag: &str) -> (String, Arc<dyn Outbound>) {
        (
            tag.to_owned(),
            Arc::new(SucceedingOutbound) as Arc<dyn Outbound>,
        )
    }

    #[tokio::test]
    async fn a_failed_dial_feeds_the_selector_and_a_success_clears_it() {
        let recorder = Arc::new(RecordingFeedback::default());
        let mut failover = FailoverOutbound::new(vec![
            (
                "a".to_owned(),
                Arc::new(FailingOutbound) as Arc<dyn Outbound>,
            ),
            succeeding("b"),
        ])
        .expect("failover");
        failover.attach_feedback(recorder.clone());
        let _stream = failover.connect(target()).await.expect("b answers");
        assert_eq!(
            recorder.events(),
            ["connect_failed:a:server", "switch:a->b", "connect_ok:b"]
        );
    }

    #[test]
    fn dial_errors_are_classified_by_blame() {
        let io = |kind| OutboundError::Io(std::io::Error::new(kind, "x"));
        assert_eq!(
            classify_failure(&io(std::io::ErrorKind::NetworkUnreachable)),
            FailureClass::Network
        );
        assert_eq!(
            classify_failure(&io(std::io::ErrorKind::HostUnreachable)),
            FailureClass::Network
        );
        assert_eq!(
            classify_failure(&io(std::io::ErrorKind::PermissionDenied)),
            FailureClass::Client
        );
        assert_eq!(
            classify_failure(&OutboundError::Unsupported("x".to_owned())),
            FailureClass::Client
        );
        assert_eq!(
            classify_failure(&io(std::io::ErrorKind::ConnectionRefused)),
            FailureClass::Server
        );
        assert_eq!(
            classify_failure(&OutboundError::Timeout(Duration::from_secs(1))),
            FailureClass::Server
        );
    }

    #[test]
    fn a_busy_probe_is_not_evidence_after_the_first_warning() {
        let recorder = Arc::new(RecordingFeedback::default());
        let mut failover = failover();
        failover.attach_feedback(recorder.clone());
        let _ = failover.report_probe(0, &ProbeOutcome::Timeout, true);
        assert_eq!(recorder.events(), ["probe_failed:a"], "one warning");
        let _ = failover.report_probe(0, &ProbeOutcome::Timeout, true);
        assert_eq!(
            recorder.events(),
            ["probe_failed:a"],
            "Busy means the probe lied: no second penalty"
        );
        assert_eq!(failover.active_tag(), "a");
    }

    #[test]
    fn the_switch_takes_the_preferred_server_not_the_next_one() {
        let recorder = Arc::new(RecordingFeedback::default());
        *recorder
            .order
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            vec!["c".to_owned(), "b".to_owned()];
        let mut failover =
            FailoverOutbound::new(vec![succeeding("a"), succeeding("b"), succeeding("c")])
                .expect("failover");
        failover.attach_feedback(recorder.clone());
        let _ = failover.report_probe(0, &ProbeOutcome::Timeout, false);
        assert_eq!(
            failover.report_probe(0, &ProbeOutcome::Timeout, false),
            ProbeDecision::Switched { next: 2 }
        );
        assert_eq!(failover.active_tag(), "c");
    }

    #[test]
    fn a_connect_switch_waits_for_the_dwell() {
        let failover = FailoverOutbound::new(vec![
            (
                "a".to_owned(),
                Arc::new(FailingOutbound) as Arc<dyn Outbound>,
            ),
            succeeding("b"),
        ])
        .expect("failover");
        let base = Instant::now();
        *failover
            .last_switch
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(base);
        assert!(!failover.may_switch_at(base + Duration::from_secs(1)));
        assert!(failover.may_switch_at(base + SWITCH_DWELL));
        assert!(
            failover.may_switch_at(base + SWITCH_DWELL + Duration::from_secs(1)),
            "the dwell is a minimum, not an exact instant"
        );
    }

    #[test]
    fn a_switch_publishes_the_new_active_tag() {
        let (tx, rx) = watch::channel("a".to_owned());
        let mut failover =
            FailoverOutbound::new(vec![succeeding("a"), succeeding("b")]).expect("failover");
        failover.attach_selection(tx);
        assert!(failover.switch_to(1));
        assert_eq!(*rx.borrow(), "b");
        assert!(!failover.switch_to(1), "no change, no event");
        assert_eq!(*rx.borrow(), "b");
    }

    fn fake_clock(start: u64) -> (Arc<AtomicU64>, FeedbackClock) {
        let clock = Arc::new(AtomicU64::new(start));
        let handle = Arc::clone(&clock);
        (clock, Arc::new(move || handle.load(Ordering::Relaxed)))
    }

    #[test]
    fn a_dead_server_is_cooled_down_and_returns_after_revival() {
        let (clock, now) = fake_clock(1_000);
        let mut bandit = ServerBandit::new(7);
        for _ in 0..20 {
            bandit.record(
                "a",
                svwin_core::bandit::BanditOutcome::Success {
                    mbps: Some(50.0),
                    rtt_ms: Some(10.0),
                },
            );
            bandit.record(
                "b",
                svwin_core::bandit::BanditOutcome::Success {
                    mbps: Some(5.0),
                    rtt_ms: Some(300.0),
                },
            );
        }
        bandit.remember_speed("a", 50.0, 1_000);
        let path = std::env::temp_dir().join(format!(
            "svwin-supervisor-bandit-{}.json",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let feedback = Arc::new(BanditFeedback::new(bandit, Some(path.clone()), now));
        let mut failover =
            FailoverOutbound::new(vec![succeeding("a"), succeeding("b")]).expect("failover");
        failover.attach_feedback(feedback.clone());
        assert_eq!(failover.active_tag(), "a");

        // The chosen server dies: two failed probes move the pointer and
        // cool it down.
        let _ = failover.report_probe(0, &ProbeOutcome::Timeout, false);
        assert_eq!(
            failover.report_probe(0, &ProbeOutcome::Timeout, false),
            ProbeDecision::Switched { next: 1 }
        );
        assert_eq!(failover.active_tag(), "b");
        {
            let state = feedback.lock();
            assert!(state.bandit.suspect("a", 1_000));
            assert_eq!(
                state
                    .bandit
                    .cached_speed("a", 1_000, Duration::from_secs(300)),
                None,
                "the failed server loses its speed memory"
            );
            assert!(!state.bandit.suspect("b", 1_000));
        }
        // The cooldown is already on disk: a restart still avoids it.
        let loaded = ServerBandit::load(&path, 1).expect("load").expect("state");
        assert!(loaded.suspect("a", 1_000));

        // After the TTL the revived server is preferred again (it kept the
        // better posterior), not banned.
        clock.store(1_121, Ordering::Relaxed);
        let order = feedback.preferred(&["a", "b"]);
        assert_eq!(order.first().map(String::as_str), Some("a"), "{order:?}");

        drop(failover);
        drop(feedback);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_working_dial_clears_the_cooldown_without_diluting_the_posterior() {
        let (_, now) = fake_clock(1_000);
        let mut bandit = ServerBandit::new(5);
        for _ in 0..20 {
            bandit.record(
                "a",
                svwin_core::bandit::BanditOutcome::Success {
                    mbps: Some(50.0),
                    rtt_ms: Some(10.0),
                },
            );
        }
        bandit.record_live_failure("a", FailureClass::Server, 1_000);
        let before = bandit.arm("a").expect("arm").mean();
        let feedback = BanditFeedback::new(bandit, None, now);
        feedback.connect_succeeded("a");
        let state = feedback.lock();
        assert!(!state.bandit.suspect("a", 1_000));
        assert_eq!(
            state.bandit.arm("a").expect("arm").mean(),
            before,
            "a dial clears the cooldown, it does not add a neutral outcome"
        );
    }

    #[test]
    fn a_network_outage_does_not_cool_any_server() {
        let (_, now) = fake_clock(1_000);
        let feedback = BanditFeedback::new(ServerBandit::new(1), None, now);
        feedback.connect_failed("a", FailureClass::Network);
        let state = feedback.lock();
        assert!(!state.bandit.suspect("a", 1_000));
        assert!(state.bandit.arm("a").is_none(), "no arm is even created");
    }

    #[test]
    fn a_switch_invalidates_the_ping_cache_of_the_abandoned_server() {
        let (_, now) = fake_clock(1_000);
        let dir = std::env::temp_dir().join(format!("svwin-feedback-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let ping_path = dir.join("ping-cache.json");
        let mut cache = PingCache::default();
        for tag in ["a", "b"] {
            cache.insert(
                format!("source:{tag}:127.0.0.1:443"),
                crate::ping::ServerPing {
                    tag: tag.to_owned(),
                    name: tag.to_owned(),
                    country: None,
                    tcp_ms: Some(10),
                    real_ms: Some(20),
                    error: None,
                },
                std::time::SystemTime::now(),
            );
        }
        cache.save_to(&ping_path).expect("save");
        let feedback =
            BanditFeedback::new(ServerBandit::new(1), None, now).with_ping_cache(ping_path.clone());
        feedback.switched("a", "b");
        let reloaded = PingCache::load_from(&ping_path);
        assert_eq!(reloaded.len(), 1, "only the abandoned server is dropped");
        assert!(
            reloaded
                .fresh(
                    "source:a:127.0.0.1:443",
                    std::time::SystemTime::now(),
                    Duration::from_secs(300)
                )
                .is_none()
        );
        assert!(
            reloaded
                .fresh(
                    "source:b:127.0.0.1:443",
                    std::time::SystemTime::now(),
                    Duration::from_secs(300)
                )
                .is_some()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
