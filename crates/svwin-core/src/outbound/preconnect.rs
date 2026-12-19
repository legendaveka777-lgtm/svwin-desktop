//! Pool of preconnected tunnels for short-lived proxied streams (T191).
//!
//! A *ready tunnel* is a physical connection whose transport stack (TCP,
//! TLS/REALITY, HTTP-shaped layers) and VLESS Encryption handshake are
//! complete, but which has not sent a VLESS request header yet. Opening a
//! short connection then costs one header write instead of a full dial plus
//! handshake.
//!
//! The pool is bounded ([`PreconnectOptions::connections`]), expires idle
//! tunnels after [`PreconnectOptions::ttl`], refills in the background and
//! stops refilling at the first dial error. It is owned by one outbound: when
//! the outbound is rebuilt (server, network or settings change), the pool is
//! dropped and every pooled socket is closed with it.
//!
//! The pool is bound to a single endpoint at a time (T218): a tunnel dialed
//! for one server is never handed out for another, and asking for a
//! different endpoint closes every ready tunnel instead of holding tunnels
//! to several servers at once. Every published tunnel is one full transport
//! handshake (fresh TLS/REALITY, no session resumption — the dialer in
//! `vless.rs` enforces that) plus a full 1-RTT VLESS Encryption exchange, so
//! no 0-RTT ticket is ever replayed by a background dial.
//!
//! Entries are validated before they are handed out: a tunnel the server has
//! already closed (or that sent bytes before the request) is discarded and the
//! caller dials a fresh one, so a stale entry never reaches the data path.
//!
//! # Joining an in-flight dial (T404)
//!
//! When a request finds the pool empty but a background dial is already in
//! flight, it may wait for that dial instead of opening a second connection:
//! [`PreconnectPool::take_waiting`] blocks up to a fixed budget and never
//! queues more waiters than there are dials to wait for ([`State::waiters`]).
//! A waiter only waits for the dials that existed when it started; dials
//! started later do not extend its wait. This turns a guaranteed miss into a
//! hit with the same or lower latency (the dial started earlier) and no extra
//! socket, while a burst (many requests, few dials) falls back to dialing in
//! parallel instead of serializing behind the pool.

use std::collections::VecDeque;
use std::fmt;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use svwin_proto::config::Endpoint;
use svwin_transport::reality::DownlinkSplice;
use tokio::io::{AsyncRead, ReadBuf};

use super::BoxedStream;

/// Ready tunnels kept by default.
pub const DEFAULT_CONNECTIONS: usize = 2;
/// Upper bound accepted by [`PreconnectOptions::new`]: each ready tunnel is a
/// full socket plus TLS and encryption buffers, and more than four cannot be
/// consumed by short connections fast enough to stay inside the TTL.
pub const MAX_CONNECTIONS: usize = 4;
/// Idle lifetime of a ready tunnel.
pub const DEFAULT_TTL: Duration = Duration::from_secs(30);

/// Hard upper bound on how long a request may wait for a background dial that
/// is already in flight before it dials its own connection.
///
/// The wait only happens when a dial exists (so the handshake is already
/// paid) and the request is one of at most `inflight` waiters. The caller
/// picks the actual budget: the VLESS request path passes one stagger
/// (`PRECONNECT_JOIN_MAX` in `vless.rs`, T450) because a join can save at
/// most one dial, while this constant stays the pool-level cap for callers
/// that want the old generous one-second window.
pub const PRECONNECT_WAIT_MAX: Duration = Duration::from_secs(1);

/// Pool sizing: how many tunnels to keep and how long they may idle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PreconnectOptions {
    /// Target number of ready tunnels, clamped to `1..=`[`MAX_CONNECTIONS`].
    connections: usize,
    /// Maximum age of a ready tunnel; older ones are closed unused.
    ttl: Duration,
    /// Auto gate (T211 default): refill only after a successful connection
    /// and never while a UDP session is active. Explicit pools refill on
    /// every take, as before T211.
    auto: bool,
}

impl Default for PreconnectOptions {
    fn default() -> Self {
        Self {
            connections: DEFAULT_CONNECTIONS,
            ttl: DEFAULT_TTL,
            auto: false,
        }
    }
}

impl PreconnectOptions {
    /// Explicit options (`auto` off) with `connections` clamped to
    /// `1..=`[`MAX_CONNECTIONS`] and `ttl` clamped to at least one millisecond.
    pub fn new(connections: usize, ttl: Duration) -> Self {
        Self {
            connections: connections.clamp(1, MAX_CONNECTIONS),
            ttl: ttl.max(Duration::from_millis(1)),
            auto: false,
        }
    }

    /// Auto-gated options (T211 default): same sizing, but the outbound
    /// only refills after a successful connection and pauses while UDP
    /// sessions are active, so an idle or never-connected tunnel holds
    /// nothing.
    pub fn auto(connections: usize, ttl: Duration) -> Self {
        Self {
            auto: true,
            ..Self::new(connections, ttl)
        }
    }

    /// Whether this pool uses the auto gate.
    pub fn is_auto(&self) -> bool {
        self.auto
    }

    /// Ready tunnels to keep (`1..=`[`MAX_CONNECTIONS`]).
    pub fn connections(&self) -> usize {
        self.connections
    }

    /// Maximum idle age of a ready tunnel.
    pub fn ttl(&self) -> Duration {
        self.ttl
    }
}

/// One fully established physical connection waiting for a VLESS request.
pub struct ReadyTunnel {
    stream: BoxedStream,
    splice: Option<Arc<DownlinkSplice>>,
    created: Instant,
    /// Server this tunnel was dialed to; the pool never serves it elsewhere.
    endpoint: Endpoint,
    /// Pool epoch at publish time (T225): a network-change invalidation
    /// bumps the epoch, and `take` discards tunnels from an older epoch
    /// even when a pre-change dial completes just after the invalidation
    /// (its handshake finished on the dead path's timeline).
    epoch: u64,
}

impl fmt::Debug for ReadyTunnel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReadyTunnel")
            .field("age", &self.created.elapsed())
            .field("splice", &self.splice.is_some())
            .finish_non_exhaustive()
    }
}

impl ReadyTunnel {
    /// Wraps an established stream and its optional Vision direct-copy handle.
    /// `endpoint` is the server the tunnel was dialed to.
    pub fn new(
        stream: BoxedStream,
        splice: Option<Arc<DownlinkSplice>>,
        endpoint: Endpoint,
    ) -> Self {
        Self {
            stream,
            splice,
            created: Instant::now(),
            endpoint,
            epoch: 0,
        }
    }

    /// Server this tunnel was dialed to.
    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    /// Time since the tunnel finished its handshake.
    pub fn age(&self) -> Duration {
        self.created.elapsed()
    }

    /// Splits the tunnel into the stream and its Vision splice handle.
    pub fn into_parts(self) -> (BoxedStream, Option<Arc<DownlinkSplice>>) {
        (self.stream, self.splice)
    }

    /// Whether the peer still holds the connection open.
    ///
    /// Polls one read without blocking: `Pending` means an idle, healthy
    /// connection; EOF, an error or unexpected bytes mean the tunnel cannot
    /// carry a request any more. A no-op waker is enough because the stream is
    /// only polled once and dropped (or handed to a caller that registers its
    /// own waker on the next read).
    pub(crate) fn is_alive(&mut self) -> bool {
        let mut byte = [0u8; 1];
        let mut buf = ReadBuf::new(&mut byte);
        let mut cx = Context::from_waker(Waker::noop());
        // Pending means an idle, open connection. EOF, an error, or
        // unsolicited bytes before the request header mean the tunnel cannot
        // be reused.
        matches!(
            Pin::new(&mut self.stream).poll_read(&mut cx, &mut buf),
            Poll::Pending
        )
    }
}

/// Counters of one pool since creation or the last reset.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PreconnectStats {
    /// Tunnels currently ready.
    pub ready: usize,
    /// Requests served from the pool.
    pub hits: u64,
    /// Requests that found nothing usable and dialed a fresh connection.
    pub misses: u64,
    /// Successful background dials.
    pub dials: u64,
    /// Failed background dials (the refill stops after one).
    pub dial_failures: u64,
    /// Tunnels dropped because they exceeded the TTL.
    pub expired: u64,
    /// Tunnels dropped because the peer had closed them.
    pub dead: u64,
    /// Times the pool was rebound to another endpoint, closing every ready
    /// tunnel that belonged to the previous server.
    pub endpoint_changes: u64,
    /// Tunnels dropped by a network-change invalidation (T225), counted
    /// at invalidation time and when `take` discards a stale epoch.
    pub invalidated: u64,
    /// Current pool epoch; bumps on every invalidation.
    pub epoch: u64,
    /// Background refill tasks actually started (they reserved a slot).
    pub refills: u64,
    /// Refill requests that stood down because a 0-RTT ticket was cached
    /// (T257).
    pub refill_pauses_ticket: u64,
    /// Refill requests that stood down because UDP sessions were active
    /// (T211).
    pub refill_pauses_udp: u64,
    /// Refill requests refused by [`PreconnectPool::reserve`] when a refill
    /// task was being spawned (pool full or closed).
    pub reserve_refusals_spawn: u64,
    /// Reservations refused after a refill task published a tunnel (the pool
    /// is full again, so the task exits).
    pub reserve_refusals_loop: u64,
    /// Successful dials whose [`PreconnectPool::publish`] was refused (full,
    /// closed, wrong endpoint or expired).
    pub publish_refusals: u64,
    /// Background dials in flight right now.
    pub dial_inflight: u64,
    /// High-water mark of concurrent background dials.
    pub dial_max: u64,
    /// Total time spent in successful and failed background dials.
    pub dial_micros: u64,
    /// Longest single background dial.
    pub dial_max_micros: u64,
    /// Requests that joined an in-flight background dial instead of dialing.
    pub waits: u64,
    /// Of those, requests served with the tunnel they waited for.
    pub wait_hits: u64,
    /// Waits that gave up after the fixed budget without a tunnel.
    pub wait_timeouts: u64,
    /// Requests that would have waited but found more waiters than dials
    /// and dialed their own connection instead.
    pub waiters_refused: u64,
    /// Requests waiting for an in-flight dial right now.
    pub waiters: usize,
}

impl PreconnectStats {
    /// Fraction of requests served from the pool, `0.0` when none ran.
    pub fn hit_rate(&self) -> f64 {
        let total = self.hits + self.misses;
        if total == 0 {
            0.0
        } else {
            self.hits as f64 / total as f64
        }
    }
}

#[derive(Debug, Default)]
struct Counters {
    hits: AtomicU64,
    misses: AtomicU64,
    dials: AtomicU64,
    dial_failures: AtomicU64,
    expired: AtomicU64,
    dead: AtomicU64,
    endpoint_changes: AtomicU64,
    invalidated: AtomicU64,
    refills: AtomicU64,
    refill_pauses_ticket: AtomicU64,
    refill_pauses_udp: AtomicU64,
    reserve_refusals_spawn: AtomicU64,
    reserve_refusals_loop: AtomicU64,
    publish_refusals: AtomicU64,
    dial_inflight: AtomicU64,
    dial_max: AtomicU64,
    dial_micros: AtomicU64,
    dial_max_micros: AtomicU64,
    waits: AtomicU64,
    wait_hits: AtomicU64,
    wait_timeouts: AtomicU64,
    waiters_refused: AtomicU64,
}

#[derive(Default)]
struct State {
    ready: VecDeque<ReadyTunnel>,
    /// Background dials that reserved a slot but have not published yet.
    inflight: usize,
    closed: bool,
    /// The one server every ready tunnel belongs to; `None` until the first
    /// reserve/take/publish binds the pool.
    endpoint: Option<Endpoint>,
    /// Bumped by every network-change invalidation (T225).
    epoch: u64,
    /// Reservations that ended (published or cancelled). A waiter records
    /// `completed + inflight` when it starts and stops waiting once that many
    /// reservations have ended, so later dials never extend its wait.
    completed: u64,
    /// Requests currently waiting for an in-flight dial.
    waiters: usize,
}

/// Releases the waiter slot even when the wait future is dropped from
/// outside (the caller's deadline, a closed relay): the slot is the burst
/// guard (`waiters <= inflight`), so a cancelled wait must not disable
/// joining for every later request.
struct WaiterSlot<'a> {
    pool: &'a PreconnectPool,
    held: bool,
}

impl Drop for WaiterSlot<'_> {
    fn drop(&mut self) {
        if self.held {
            let mut state = self.pool.lock();
            state.waiters = state.waiters.saturating_sub(1);
        }
    }
}

/// Bounded pool of preconnected tunnels shared by every clone of one
/// outbound.
pub struct PreconnectPool {
    options: PreconnectOptions,
    state: Mutex<State>,
    /// A janitor task is running (it exits once the pool stays empty).
    janitor: AtomicBool,
    /// Cancels background dials when the pool is closed or dropped: the
    /// sender lives here, every refill task holds a receiver.
    shutdown: tokio::sync::watch::Sender<bool>,
    /// Version of the pool state: every publish, cancel, take, rebind,
    /// invalidation and close bumps it. The janitor sleeps on it instead of
    /// polling, so an idle pool costs no wakeup.
    changes: tokio::sync::watch::Sender<u64>,
    /// Wakes exactly one waiting request per finished dial (or all of them
    /// on a rebind/close), so a burst does not thundering-herd and a waiter
    /// that loses the tunnel to another is not left waiting for dials it
    /// cannot get.
    waiter_wake: tokio::sync::Notify,
    counters: Counters,
}

impl fmt::Debug for PreconnectPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreconnectPool")
            .field("options", &self.options)
            .field("stats", &self.stats())
            .finish_non_exhaustive()
    }
}

impl PreconnectPool {
    /// Creates a pool; it fills only when [`Self::reserve`] is called by a
    /// refill task.
    pub fn new(options: PreconnectOptions) -> Arc<Self> {
        let (shutdown, _) = tokio::sync::watch::channel(false);
        let (changes, _) = tokio::sync::watch::channel(0);
        Arc::new(Self {
            options,
            state: Mutex::new(State::default()),
            janitor: AtomicBool::new(false),
            shutdown,
            changes,
            waiter_wake: tokio::sync::Notify::new(),
            counters: Counters::default(),
        })
    }

    /// Receiver that resolves when the pool is closed or dropped, for
    /// background dials to cancel themselves.
    pub fn shutdown(&self) -> tokio::sync::watch::Receiver<bool> {
        self.shutdown.subscribe()
    }

    /// Pool sizing.
    pub fn options(&self) -> PreconnectOptions {
        self.options
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Snapshot of the counters plus the current ready count.
    pub fn stats(&self) -> PreconnectStats {
        let state = self.lock();
        PreconnectStats {
            ready: state.ready.len(),
            invalidated: self.counters.invalidated.load(Ordering::Relaxed),
            epoch: state.epoch,
            hits: self.counters.hits.load(Ordering::Relaxed),
            misses: self.counters.misses.load(Ordering::Relaxed),
            dials: self.counters.dials.load(Ordering::Relaxed),
            dial_failures: self.counters.dial_failures.load(Ordering::Relaxed),
            expired: self.counters.expired.load(Ordering::Relaxed),
            dead: self.counters.dead.load(Ordering::Relaxed),
            endpoint_changes: self.counters.endpoint_changes.load(Ordering::Relaxed),
            refills: self.counters.refills.load(Ordering::Relaxed),
            refill_pauses_ticket: self.counters.refill_pauses_ticket.load(Ordering::Relaxed),
            refill_pauses_udp: self.counters.refill_pauses_udp.load(Ordering::Relaxed),
            reserve_refusals_spawn: self.counters.reserve_refusals_spawn.load(Ordering::Relaxed),
            reserve_refusals_loop: self.counters.reserve_refusals_loop.load(Ordering::Relaxed),
            publish_refusals: self.counters.publish_refusals.load(Ordering::Relaxed),
            dial_inflight: self.counters.dial_inflight.load(Ordering::Relaxed),
            dial_max: self.counters.dial_max.load(Ordering::Relaxed),
            dial_micros: self.counters.dial_micros.load(Ordering::Relaxed),
            dial_max_micros: self.counters.dial_max_micros.load(Ordering::Relaxed),
            waits: self.counters.waits.load(Ordering::Relaxed),
            wait_hits: self.counters.wait_hits.load(Ordering::Relaxed),
            wait_timeouts: self.counters.wait_timeouts.load(Ordering::Relaxed),
            waiters_refused: self.counters.waiters_refused.load(Ordering::Relaxed),
            waiters: state.waiters,
        }
    }

    /// Clears the counters, keeping the ready tunnels.
    ///
    /// The live dial gauge is left alone (it counts dials that still occupy a
    /// slot); only its high-water mark restarts.
    pub fn reset_stats(&self) {
        for counter in [
            &self.counters.hits,
            &self.counters.misses,
            &self.counters.dials,
            &self.counters.dial_failures,
            &self.counters.expired,
            &self.counters.dead,
            &self.counters.endpoint_changes,
            &self.counters.invalidated,
            &self.counters.refills,
            &self.counters.refill_pauses_ticket,
            &self.counters.refill_pauses_udp,
            &self.counters.reserve_refusals_spawn,
            &self.counters.reserve_refusals_loop,
            &self.counters.publish_refusals,
            &self.counters.dial_micros,
            &self.counters.dial_max_micros,
            &self.counters.dial_max,
            &self.counters.waits,
            &self.counters.wait_hits,
            &self.counters.wait_timeouts,
            &self.counters.waiters_refused,
        ] {
            counter.store(0, Ordering::Relaxed);
        }
    }

    /// Bumps the state version, waking the janitor.
    fn bump(&self) {
        self.changes
            .send_modify(|version| *version = version.wrapping_add(1));
    }

    /// Wakes one waiting request: one dial finished, one waiter may proceed.
    fn wake_one(&self) {
        self.waiter_wake.notify_one();
    }

    /// Wakes every waiting request: the pool changed under all of them.
    fn wake_all(&self) {
        self.waiter_wake.notify_waiters();
    }

    /// Closes every pooled tunnel and stops refills; in-flight dials publish
    /// nothing and close their stream instead.
    pub fn close(&self) {
        let mut state = self.lock();
        state.closed = true;
        state.ready.clear();
        state.endpoint = None;
        drop(state);
        self.bump();
        self.wake_all();
        let _ = self.shutdown.send(true);
    }

    /// Binds the pool to `endpoint`, closing every ready tunnel of a
    /// previous server. In-flight dials keep their slot count (so the limit
    /// stays exact) but are refused at publish time for the old endpoint.
    /// Must be called with the state locked.
    fn rebind(&self, state: &mut State, endpoint: &Endpoint) {
        if state.endpoint.as_ref() == Some(endpoint) {
            return;
        }
        let had_endpoint = state.endpoint.is_some();
        state.endpoint = Some(endpoint.clone());
        state.ready.clear();
        if had_endpoint {
            self.counters
                .endpoint_changes
                .fetch_add(1, Ordering::Relaxed);
        }
        self.bump();
        self.wake_all();
    }

    /// Network-change invalidation (T225): drops every ready tunnel and
    /// bumps the epoch, without closing the pool — refills keep working
    /// and now dial on the new path. Returns how many ready tunnels were
    /// dropped synchronously. Tunnels still in flight get the new epoch
    /// stamped at publish only when their handshake completes after this
    /// call (a dial that finished before the change is discarded by
    /// `take` through its older epoch).
    pub fn invalidate(&self) -> usize {
        let mut state = self.lock();
        state.epoch += 1;
        let dropped = state.ready.len();
        state.ready.clear();
        drop(state);
        if dropped > 0 {
            self.counters
                .invalidated
                .fetch_add(dropped as u64, Ordering::Relaxed);
        }
        self.bump();
        self.wake_all();
        dropped
    }

    /// Current pool epoch.
    pub fn epoch(&self) -> u64 {
        self.lock().epoch
    }

    /// Whether the pool was closed.
    pub fn is_closed(&self) -> bool {
        self.lock().closed
    }

    /// Takes the oldest fresh, live tunnel for `endpoint`.
    ///
    /// Expired and dead entries are closed on the way; `None` counts a miss.
    /// A different endpoint rebinds the pool: ready tunnels of the previous
    /// server are closed, never handed out.
    pub fn take(self: &Arc<Self>, endpoint: &Endpoint) -> Option<ReadyTunnel> {
        let mut state = self.lock();
        if state.closed {
            self.counters.misses.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        self.rebind(&mut state, endpoint);
        match self.pop_ready(&mut state) {
            Some(tunnel) => {
                self.counters.hits.fetch_add(1, Ordering::Relaxed);
                Some(tunnel)
            }
            None => {
                self.counters.misses.fetch_add(1, Ordering::Relaxed);
                None
            }
        }
    }

    /// Pops the oldest fresh, live tunnel, closing expired, stale-epoch and
    /// dead entries on the way. Counts the drops but neither a hit nor a
    /// miss (callers decide what the outcome means).
    fn pop_ready(&self, state: &mut State) -> Option<ReadyTunnel> {
        let ttl = self.options.ttl;
        loop {
            let mut tunnel = state.ready.pop_front()?;
            if tunnel.age() >= ttl {
                self.counters.expired.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            if tunnel.epoch != state.epoch {
                self.counters.invalidated.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            if !tunnel.is_alive() {
                self.counters.dead.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            return Some(tunnel);
        }
    }

    /// Like [`Self::take`], but a miss first joins a background dial that is
    /// already in flight (T404) instead of opening another connection.
    ///
    /// The wait is bounded three ways: a fixed `max_wait` budget, the
    /// completion of the dials that existed at the first miss (dials started
    /// later never extend it), and a burst guard that refuses to queue more
    /// waiters than there are in-flight dials. A served wait counts as a hit
    /// (`wait_hits`); a wait that ends without a tunnel counts one miss,
    /// exactly like [`Self::take`].
    pub async fn take_waiting(
        self: &Arc<Self>,
        endpoint: &Endpoint,
        max_wait: Duration,
    ) -> Option<ReadyTunnel> {
        let deadline = tokio::time::Instant::now() + max_wait;
        // Reservations that must end before this waiter gives up.
        let mut target: Option<u64> = None;
        let mut waited = false;
        let mut took: Option<ReadyTunnel> = None;
        // Cancellation-safe slot: dropping this future (deadline, relay
        // shutdown) releases the count through the guard instead of leaving
        // the pool believing a waiter is still queued.
        let mut slot = WaiterSlot {
            pool: self,
            held: false,
        };
        loop {
            // Register before reading the state: a wake after this point is
            // kept as a permit, a wake before it is visible in the state.
            let notified = self.waiter_wake.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut state = self.lock();
                if state.closed {
                    break;
                }
                self.rebind(&mut state, endpoint);
                if let Some(tunnel) = self.pop_ready(&mut state) {
                    // More tunnels may still be ready: pass the wake on to
                    // the next waiter instead of leaving it asleep.
                    if !state.ready.is_empty() {
                        self.wake_one();
                    }
                    took = Some(tunnel);
                    break;
                }
                let goal = *target.get_or_insert(state.completed + state.inflight as u64);
                if state.inflight == 0 || state.completed >= goal {
                    break;
                }
                if !slot.held {
                    if state.waiters >= state.inflight {
                        self.counters
                            .waiters_refused
                            .fetch_add(1, Ordering::Relaxed);
                        break;
                    }
                    state.waiters += 1;
                    slot.held = true;
                }
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                self.counters.wait_timeouts.fetch_add(1, Ordering::Relaxed);
                break;
            }
            if !waited {
                self.counters.waits.fetch_add(1, Ordering::Relaxed);
                waited = true;
            }
            if tokio::time::timeout(remaining, notified).await.is_err() {
                self.counters.wait_timeouts.fetch_add(1, Ordering::Relaxed);
                break;
            }
        }
        match took {
            Some(tunnel) => {
                self.counters.hits.fetch_add(1, Ordering::Relaxed);
                if waited {
                    self.counters.wait_hits.fetch_add(1, Ordering::Relaxed);
                }
                Some(tunnel)
            }
            None => {
                self.counters.misses.fetch_add(1, Ordering::Relaxed);
                None
            }
        }
    }

    /// Reserves one refill slot for `endpoint`: `true` means the caller must
    /// dial one tunnel to that server and then either [`Self::publish`] it
    /// or [`Self::cancel`] the slot.
    pub fn reserve(&self, endpoint: &Endpoint) -> bool {
        let mut state = self.lock();
        if state.closed {
            return false;
        }
        self.rebind(&mut state, endpoint);
        if state.ready.len() + state.inflight >= self.options.connections {
            return false;
        }
        state.inflight += 1;
        true
    }

    /// Releases a reservation without publishing a tunnel.
    pub fn cancel(&self) {
        let mut state = self.lock();
        state.inflight = state.inflight.saturating_sub(1);
        state.completed += 1;
        drop(state);
        self.bump();
        self.wake_one();
    }

    /// Publishes a dialed tunnel, consuming its reservation.
    ///
    /// Returns `false` when the pool was closed, is already full, or the
    /// tunnel belongs to another endpoint than the bound one; the tunnel is
    /// closed by the caller dropping it.
    pub fn publish(self: &Arc<Self>, tunnel: ReadyTunnel) -> bool {
        self.counters.dials.fetch_add(1, Ordering::Relaxed);
        let published = {
            let mut state = self.lock();
            state.inflight = state.inflight.saturating_sub(1);
            state.completed += 1;
            self.publish_locked(&mut state, tunnel)
        };
        self.bump();
        if published {
            self.ensure_janitor();
        }
        // One dial ended either way: one waiter may re-evaluate.
        self.wake_one();
        published
    }

    /// Body of [`Self::publish`] under the state lock.
    fn publish_locked(&self, state: &mut State, mut tunnel: ReadyTunnel) -> bool {
        tunnel.epoch = state.epoch;
        match &state.endpoint {
            None => state.endpoint = Some(tunnel.endpoint().clone()),
            Some(bound) if bound != tunnel.endpoint() => {
                self.counters
                    .publish_refusals
                    .fetch_add(1, Ordering::Relaxed);
                return false;
            }
            _ => {}
        }
        if state.closed
            || state.ready.len() >= self.options.connections
            || tunnel.age() >= self.options.ttl
        {
            self.counters
                .publish_refusals
                .fetch_add(1, Ordering::Relaxed);
            return false;
        }
        state.ready.push_back(tunnel);
        true
    }

    /// Counts one failed background dial.
    pub fn record_dial_failure(&self) {
        self.counters.dial_failures.fetch_add(1, Ordering::Relaxed);
    }

    /// Counts one refill task that started dialing.
    pub fn record_refill(&self) {
        self.counters.refills.fetch_add(1, Ordering::Relaxed);
    }

    /// Counts one refill request that stood down because a 0-RTT ticket was
    /// cached (T257).
    pub fn record_refill_pause_ticket(&self) {
        self.counters
            .refill_pauses_ticket
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Counts one refill request that stood down because UDP was active
    /// (T211).
    pub fn record_refill_pause_udp(&self) {
        self.counters
            .refill_pauses_udp
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Counts one refused reservation; `spawn` tells a refill task being
    /// created apart from the reserve at the end of a refill loop.
    pub fn record_reserve_refusal(&self, spawn: bool) {
        let counter = if spawn {
            &self.counters.reserve_refusals_spawn
        } else {
            &self.counters.reserve_refusals_loop
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    /// Marks the start of one background dial and returns its instant.
    pub fn dial_started(&self) -> Instant {
        let now = self.counters.dial_inflight.fetch_add(1, Ordering::Relaxed) + 1;
        self.counters.dial_max.fetch_max(now, Ordering::Relaxed);
        Instant::now()
    }

    /// Marks the end of one background dial started at `start`.
    pub fn dial_finished(&self, start: Instant) {
        self.counters.dial_inflight.fetch_sub(1, Ordering::Relaxed);
        let micros = start.elapsed().as_micros() as u64;
        self.counters
            .dial_micros
            .fetch_add(micros, Ordering::Relaxed);
        self.counters
            .dial_max_micros
            .fetch_max(micros, Ordering::Relaxed);
    }

    /// Drops expired tunnels; returns when the next one expires, `None` when
    /// nothing is left to watch.
    fn prune(&self) -> Option<Instant> {
        let mut state = self.lock();
        let ttl = self.options.ttl;
        let before = state.ready.len();
        state.ready.retain(|tunnel| tunnel.age() < ttl);
        let expired = before - state.ready.len();
        if expired > 0 {
            self.counters
                .expired
                .fetch_add(expired as u64, Ordering::Relaxed);
        }
        state.ready.iter().map(|tunnel| tunnel.created + ttl).min()
    }

    /// Starts the TTL janitor unless it already runs.
    ///
    /// The task sleeps until the next tunnel expires (or a state change
    /// wakes it), so an idle pool costs no periodic wakeup at all. It holds
    /// a [`std::sync::Weak`] reference: dropping the outbound (and with it
    /// the pool) lets it exit instead of keeping sockets alive past a
    /// server/network/settings change.
    fn ensure_janitor(self: &Arc<Self>) {
        if self.janitor.swap(true, Ordering::AcqRel) {
            return;
        }
        let weak = Arc::downgrade(self);
        let mut changes = self.changes.subscribe();
        tokio::spawn(async move {
            loop {
                let Some(pool) = weak.upgrade() else {
                    return;
                };
                let Some(next) = pool.prune() else {
                    pool.janitor.store(false, Ordering::Release);
                    // A publish may have raced with the empty check: restart
                    // the janitor if an entry appeared after the store.
                    if pool.prune().is_some() {
                        pool.ensure_janitor();
                    }
                    return;
                };
                let delay = next
                    .saturating_duration_since(Instant::now())
                    .max(Duration::from_millis(1));
                drop(pool);
                tokio::select! {
                    () = tokio::time::sleep(delay) => {}
                    changed = changes.changed() => {
                        if changed.is_err() {
                            return;
                        }
                    }
                }
            }
        });
    }
}

impl Drop for PreconnectPool {
    fn drop(&mut self) {
        let state = self.state.get_mut().unwrap_or_else(|e| e.into_inner());
        state.closed = true;
        state.ready.clear();
        state.endpoint = None;
        let _ = self.shutdown.send(true);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn options(connections: usize, ttl: Duration) -> PreconnectOptions {
        PreconnectOptions::new(connections, ttl)
    }

    fn ep(port: u16) -> Endpoint {
        Endpoint {
            host: "127.0.0.1".to_string(),
            port,
        }
    }

    /// A live tunnel (client half) and the server half that keeps it open.
    fn tunnel() -> (ReadyTunnel, tokio::io::DuplexStream) {
        tunnel_at(ep(443))
    }

    fn tunnel_at(endpoint: Endpoint) -> (ReadyTunnel, tokio::io::DuplexStream) {
        let (client, server) = tokio::io::duplex(64);
        (ReadyTunnel::new(Box::new(client), None, endpoint), server)
    }

    fn publish(pool: &Arc<PreconnectPool>, tunnel: ReadyTunnel) -> bool {
        assert!(pool.reserve(tunnel.endpoint()));
        pool.publish(tunnel)
    }

    #[tokio::test]
    async fn take_returns_a_live_tunnel_and_counts_a_hit() {
        let pool = PreconnectPool::new(options(1, DEFAULT_TTL));
        let (ready, _server) = tunnel();
        assert!(publish(&pool, ready));
        assert!(pool.take(&ep(443)).is_some());
        let stats = pool.stats();
        assert_eq!(stats.hits, 1);
        assert_eq!(stats.misses, 0);
        assert_eq!(stats.ready, 0);
        assert_eq!(stats.hit_rate(), 1.0);
    }

    #[tokio::test]
    async fn take_discards_a_tunnel_the_peer_closed() {
        let pool = PreconnectPool::new(options(2, DEFAULT_TTL));
        let (dead, server) = tunnel();
        drop(server);
        assert!(publish(&pool, dead));
        let (live, _server) = tunnel();
        assert!(publish(&pool, live));

        assert!(
            pool.take(&ep(443)).is_some(),
            "the live tunnel is handed out"
        );
        let stats = pool.stats();
        assert_eq!(stats.dead, 1);
        assert_eq!(stats.hits, 1);
        assert_eq!(stats.ready, 0);
    }

    #[tokio::test]
    async fn take_discards_an_expired_tunnel() {
        let pool = PreconnectPool::new(options(1, Duration::from_millis(5)));
        let (mut ready, _server) = tunnel();
        ready.created = Instant::now() - Duration::from_secs(1);
        {
            let mut state = pool.lock();
            state.endpoint = Some(ep(443));
            state.ready.push_back(ready);
        }
        assert!(pool.take(&ep(443)).is_none());
        let stats = pool.stats();
        assert_eq!(stats.expired, 1);
        assert_eq!(stats.misses, 1);
        assert_eq!(stats.ready, 0);
    }

    #[tokio::test]
    async fn reservations_respect_the_limit() {
        let pool = PreconnectPool::new(options(2, DEFAULT_TTL));
        assert!(pool.reserve(&ep(443)));
        assert!(pool.reserve(&ep(443)));
        assert!(!pool.reserve(&ep(443)), "two slots are already reserved");
        pool.cancel();
        assert!(pool.reserve(&ep(443)));
    }

    #[tokio::test]
    async fn publish_beyond_the_limit_is_refused_and_closed() {
        let pool = PreconnectPool::new(options(1, DEFAULT_TTL));
        // A reservation sees a free slot, then another publish fills it: the
        // racing publish must be refused instead of overflowing the limit.
        assert!(pool.reserve(&ep(443)));
        let (first, _server) = tunnel();
        {
            let mut state = pool.lock();
            state.endpoint = Some(ep(443));
            state.ready.push_back(first);
        }
        let (second, _server) = tunnel();
        assert!(!pool.publish(second), "pool is full");
        let stats = pool.stats();
        assert_eq!(stats.ready, 1);
        assert_eq!(stats.publish_refusals, 1, "the refused publish is counted");
    }

    #[test]
    fn dial_gauge_tracks_concurrency_and_time() {
        let pool = PreconnectPool::new(options(1, DEFAULT_TTL));
        let first = pool.dial_started();
        let _second = pool.dial_started();
        let stats = pool.stats();
        assert_eq!(stats.dial_inflight, 2);
        assert_eq!(stats.dial_max, 2, "high-water mark of concurrent dials");
        pool.dial_finished(first);
        let stats = pool.stats();
        assert_eq!(stats.dial_inflight, 1);
        assert_eq!(
            stats.dial_micros, stats.dial_max_micros,
            "one finished dial feeds both the sum and the maximum"
        );
    }

    #[test]
    fn refill_counters_are_reported_and_reset() {
        let pool = PreconnectPool::new(options(1, DEFAULT_TTL));
        pool.record_refill();
        pool.record_refill_pause_ticket();
        pool.record_refill_pause_udp();
        pool.record_reserve_refusal(true);
        pool.record_reserve_refusal(false);
        let stats = pool.stats();
        assert_eq!(stats.refills, 1);
        assert_eq!(stats.refill_pauses_ticket, 1);
        assert_eq!(stats.refill_pauses_udp, 1);
        assert_eq!(stats.reserve_refusals_spawn, 1);
        assert_eq!(stats.reserve_refusals_loop, 1);
        pool.reset_stats();
        let stats = pool.stats();
        assert_eq!(stats.refills, 0);
        assert_eq!(stats.refill_pauses_ticket, 0);
        assert_eq!(
            stats.reserve_refusals_spawn + stats.reserve_refusals_loop,
            0
        );
    }

    #[tokio::test]
    async fn close_drops_ready_tunnels_and_stops_reservations() {
        let pool = PreconnectPool::new(options(2, DEFAULT_TTL));
        let (ready, _server) = tunnel();
        assert!(publish(&pool, ready));
        pool.close();
        assert!(pool.is_closed());
        assert_eq!(pool.stats().ready, 0);
        assert!(!pool.reserve(&ep(443)));
        assert!(pool.take(&ep(443)).is_none());
    }

    #[tokio::test]
    async fn janitor_expires_idle_tunnels_after_the_ttl() {
        let pool = PreconnectPool::new(options(1, Duration::from_millis(20)));
        let (ready, _server) = tunnel();
        assert!(publish(&pool, ready));
        assert_eq!(pool.stats().ready, 1);
        tokio::time::sleep(Duration::from_millis(120)).await;
        let stats = pool.stats();
        assert_eq!(stats.ready, 0, "the janitor closes idle tunnels");
        assert!(stats.expired >= 1);
    }

    #[tokio::test]
    async fn close_and_drop_cancel_background_dials() {
        let pool = PreconnectPool::new(options(1, DEFAULT_TTL));
        let mut receiver = pool.shutdown();
        pool.close();
        assert!(receiver.changed().await.is_ok(), "close notifies dials");

        let pool = PreconnectPool::new(options(1, DEFAULT_TTL));
        let mut receiver = pool.shutdown();
        drop(pool);
        let resolved = tokio::time::timeout(Duration::from_secs(1), receiver.changed()).await;
        assert!(resolved.is_ok(), "drop wakes background dials");
    }

    #[tokio::test]
    async fn options_are_clamped_to_the_supported_range() {
        assert_eq!(options(0, DEFAULT_TTL).connections, 1);
        assert_eq!(options(100, DEFAULT_TTL).connections, MAX_CONNECTIONS);
        assert_eq!(options(2, Duration::ZERO).ttl, Duration::from_millis(1));
    }

    /// T225: a network-change invalidation drops ready tunnels at once,
    /// bumps the epoch, and a tunnel published afterwards (dialed on the
    /// new path) is served again; a stale-epoch entry is discarded.
    #[tokio::test]
    async fn invalidate_drops_ready_tunnels_and_bumps_the_epoch() {
        let pool = PreconnectPool::new(options(2, DEFAULT_TTL));
        let (ready, mut server) = tunnel();
        assert!(publish(&pool, ready));
        assert_eq!(pool.stats().epoch, 0);
        assert_eq!(pool.stats().ready, 1);

        assert_eq!(pool.invalidate(), 1, "ready tunnel dropped synchronously");
        assert_eq!(pool.stats().ready, 0);
        assert_eq!(pool.stats().epoch, 1);
        assert_eq!(pool.stats().invalidated, 1);
        assert!(!pool.is_closed(), "pool stays usable after invalidation");
        // The dropped tunnel's socket is closed: the peer sees EOF.
        let mut byte = [0u8; 1];
        let read = tokio::time::timeout(Duration::from_secs(1), server.read(&mut byte)).await;
        assert!(
            matches!(read, Ok(Ok(0))),
            "peer sees EOF after invalidation"
        );

        // A tunnel dialed after the change publishes under the new epoch
        // and is handed out; a stale-epoch front entry is discarded.
        let (stale, _stale_server) = tunnel();
        let mut stale = stale;
        stale.epoch = 0;
        {
            let mut state = pool.lock();
            state.ready.push_back(stale);
        }
        let (fresh, _fresh_server) = tunnel();
        assert!(publish(&pool, fresh));
        assert!(
            pool.take(&ep(443)).is_some(),
            "fresh tunnel served after discarding stale"
        );
        let stats = pool.stats();
        assert_eq!(stats.invalidated, 2, "stale epoch counted at take");
        assert!(pool.take(&ep(443)).is_none(), "pool drained");
    }

    #[tokio::test]
    async fn a_dropped_pool_releases_its_tunnels() {
        let pool = PreconnectPool::new(options(1, DEFAULT_TTL));
        let (ready, mut server) = tunnel();
        assert!(publish(&pool, ready));
        let weak = Arc::downgrade(&pool);
        drop(pool);
        assert!(weak.upgrade().is_none());
        // The server half sees EOF once the pooled client half is dropped.
        let mut byte = [0u8; 1];
        let read = tokio::time::timeout(Duration::from_secs(1), server.read(&mut byte)).await;
        assert!(matches!(read, Ok(Ok(0))));
        let _ = server.write_all(b"x").await;
    }

    /// T218: ready tunnels belong to one server. Asking for another
    /// endpoint closes them (the server half sees EOF) and counts a miss,
    /// so tunnels to several servers are never held at once.
    #[tokio::test]
    async fn endpoint_change_closes_ready_tunnels() {
        let pool = PreconnectPool::new(options(2, DEFAULT_TTL));
        let (ready, mut server) = tunnel_at(ep(443));
        assert!(publish(&pool, ready));
        assert_eq!(pool.stats().ready, 1);

        assert!(
            pool.take(&ep(8443)).is_none(),
            "foreign tunnel not handed out"
        );
        let stats = pool.stats();
        assert_eq!(stats.ready, 0);
        assert_eq!(stats.misses, 1);
        assert_eq!(stats.endpoint_changes, 1);

        let mut byte = [0u8; 1];
        let read = tokio::time::timeout(Duration::from_secs(1), server.read(&mut byte)).await;
        assert!(
            matches!(read, Ok(Ok(0))),
            "closed tunnel releases its socket"
        );
    }

    #[tokio::test]
    async fn publish_for_another_endpoint_is_refused() {
        let pool = PreconnectPool::new(options(2, DEFAULT_TTL));
        assert!(pool.reserve(&ep(443)));
        let (foreign, _server) = tunnel_at(ep(8443));
        assert!(!pool.publish(foreign), "bound to ep(443) only");
        assert_eq!(pool.stats().ready, 0);
    }

    #[tokio::test]
    async fn reserve_for_a_new_endpoint_rebinds_and_clears() {
        let pool = PreconnectPool::new(options(2, DEFAULT_TTL));
        let (ready, _server) = tunnel_at(ep(443));
        assert!(publish(&pool, ready));
        assert!(pool.reserve(&ep(8443)));
        let stats = pool.stats();
        assert_eq!(stats.ready, 0, "previous server tunnels are closed");
        assert_eq!(stats.endpoint_changes, 1);
    }

    // -- T404: a miss joins an in-flight dial instead of opening another ----

    /// Waits until the pool reports `want` watchers.
    async fn wait_waiters(pool: &Arc<PreconnectPool>, want: usize) {
        for _ in 0..400 {
            if pool.stats().waiters >= want {
                return;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        panic!("no waiter registered: {:?}", pool.stats());
    }

    #[tokio::test]
    async fn a_waiter_gets_the_tunnel_of_an_inflight_dial() {
        let pool = PreconnectPool::new(options(1, DEFAULT_TTL));
        assert!(pool.reserve(&ep(443)));
        let publisher = {
            let pool = Arc::clone(&pool);
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(20)).await;
                let (ready, server) = tunnel();
                assert!(pool.publish(ready));
                // Keep the peer half open until the test ends.
                server
            })
        };
        let taken = pool.take_waiting(&ep(443), Duration::from_secs(1)).await;
        assert!(taken.is_some(), "the in-flight tunnel is handed out");
        let stats = pool.stats();
        assert_eq!(stats.hits, 1);
        assert_eq!(stats.misses, 0);
        assert_eq!(stats.waits, 1);
        assert_eq!(stats.wait_hits, 1);
        assert_eq!(stats.wait_timeouts, 0);
        let _server = publisher.await.expect("publisher");
    }

    #[tokio::test]
    async fn a_waiter_dials_when_the_inflight_dial_fails() {
        let pool = PreconnectPool::new(options(1, DEFAULT_TTL));
        assert!(pool.reserve(&ep(443)));
        let canceller = {
            let pool = Arc::clone(&pool);
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(20)).await;
                pool.cancel();
            })
        };
        let taken = pool.take_waiting(&ep(443), Duration::from_secs(1)).await;
        assert!(taken.is_none(), "a failed dial yields no tunnel");
        let stats = pool.stats();
        assert_eq!(stats.misses, 1);
        assert_eq!(stats.waits, 1);
        assert_eq!(stats.wait_hits, 0);
        assert_eq!(stats.wait_timeouts, 0, "a finished dial is not a timeout");
        canceller.await.expect("canceller");
    }

    #[tokio::test]
    async fn waiting_is_bounded_by_the_budget() {
        let pool = PreconnectPool::new(options(1, DEFAULT_TTL));
        assert!(pool.reserve(&ep(443)));
        let started = Instant::now();
        let taken = pool.take_waiting(&ep(443), Duration::from_millis(30)).await;
        assert!(taken.is_none());
        assert!(
            started.elapsed() >= Duration::from_millis(30),
            "waited {:?}",
            started.elapsed()
        );
        let stats = pool.stats();
        assert_eq!(stats.waits, 1);
        assert_eq!(stats.wait_timeouts, 1);
        assert_eq!(stats.misses, 1);
        assert_eq!(stats.waiters, 0, "the waiter count is released");
        pool.cancel();
    }

    #[tokio::test]
    async fn a_burst_does_not_queue_more_waiters_than_dials() {
        let pool = PreconnectPool::new(options(1, DEFAULT_TTL));
        assert!(pool.reserve(&ep(443)));
        let waiter = {
            let pool = Arc::clone(&pool);
            tokio::spawn(async move { pool.take_waiting(&ep(443), Duration::from_secs(1)).await })
        };
        wait_waiters(&pool, 1).await;
        // One dial, one waiter: the second request dials its own connection
        // instead of queueing behind the same handshake.
        let before = pool.stats();
        let refused = pool.take_waiting(&ep(443), Duration::from_secs(1)).await;
        assert!(refused.is_none());
        let stats = pool.stats();
        assert_eq!(stats.waiters_refused - before.waiters_refused, 1);
        assert_eq!(
            stats.waits - before.waits,
            0,
            "the refused request never slept"
        );
        pool.cancel();
        assert!(waiter.await.expect("waiter").is_none());
    }

    /// A waiter future is dropped from outside when the connect deadline
    /// expires or the relay closes. Its slot is the burst guard
    /// (`waiters <= inflight`): a leaked slot silently disables joining for
    /// every later request, so a cancelled wait must release it.
    #[tokio::test]
    async fn a_cancelled_waiter_releases_its_slot() {
        let pool = PreconnectPool::new(options(1, DEFAULT_TTL));
        assert!(pool.reserve(&ep(443)));
        let cancelled = tokio::time::timeout(
            Duration::from_millis(20),
            pool.take_waiting(&ep(443), Duration::from_secs(1)),
        )
        .await;
        assert!(
            cancelled.is_err(),
            "the inflight dial never finishes: the wait must be cancelled by the timeout"
        );
        assert_eq!(
            pool.stats().waiters,
            0,
            "a cancelled wait must not leak its waiter slot"
        );
        // The slot is really free again: a new request may join the dial.
        let waiter = {
            let pool = Arc::clone(&pool);
            tokio::spawn(async move { pool.take_waiting(&ep(443), Duration::from_secs(1)).await })
        };
        wait_waiters(&pool, 1).await;
        pool.cancel();
        assert!(waiter.await.expect("waiter").is_none());
    }

    /// Concurrent producers and consumers hammer reserve/publish/take/
    /// take_waiting/cancel/invalidate at once. The capacity invariant
    /// (`ready + inflight <= connections`) must hold at every observation,
    /// no task may panic, and the waiter gauge must return to zero. Each
    /// worker uses a deterministic xorshift, so a failing step is
    /// reproducible from the worker/step printed by the assertion.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_take_return_keeps_the_pool_consistent() {
        let connections = MAX_CONNECTIONS;
        let pool = PreconnectPool::new(options(connections, Duration::from_secs(30)));
        let endpoint = ep(443);
        let mut tasks = Vec::new();
        for worker in 0..16u64 {
            let pool = Arc::clone(&pool);
            let endpoint = endpoint.clone();
            tasks.push(tokio::spawn(async move {
                let mut seed = worker.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
                // Peer halves of published tunnels stay open for the task, so
                // `take` exercises the live path instead of discarding dead
                // entries.
                let mut peers = Vec::new();
                for step in 0..64u64 {
                    seed ^= seed << 13;
                    seed ^= seed >> 7;
                    seed ^= seed << 17;
                    match seed % 6 {
                        0 => {
                            if pool.reserve(&endpoint) {
                                let (tunnel, peer) = tunnel_at(endpoint.clone());
                                peers.push(peer);
                                let _ = pool.publish(tunnel);
                            }
                        }
                        1 => {
                            let _ = pool.take(&endpoint);
                        }
                        2 => {
                            let _ = pool.take_waiting(&endpoint, Duration::from_millis(2)).await;
                        }
                        3 => pool.cancel(),
                        4 => {
                            pool.invalidate();
                        }
                        _ => {
                            let _ = pool.stats();
                        }
                    }
                    {
                        let state = pool.lock();
                        assert!(
                            state.ready.len() + state.inflight <= connections,
                            "worker {worker} step {step}: ready {} + inflight {} > {connections}",
                            state.ready.len(),
                            state.inflight
                        );
                    }
                    tokio::task::yield_now().await;
                }
            }));
        }
        for task in tasks {
            task.await.expect("pool worker panicked");
        }
        assert_eq!(pool.stats().waiters, 0, "no waiter slot may leak");
        // The pool still works after the storm.
        assert!(pool.reserve(&endpoint));
        let (tunnel, _peer) = tunnel_at(endpoint.clone());
        assert!(pool.publish(tunnel));
        assert!(pool.take(&endpoint).is_some());
    }

    #[tokio::test]
    async fn a_waiter_wakes_when_the_pool_closes() {
        let pool = PreconnectPool::new(options(1, DEFAULT_TTL));
        assert!(pool.reserve(&ep(443)));
        let closer = {
            let pool = Arc::clone(&pool);
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(20)).await;
                pool.close();
            })
        };
        let taken = pool.take_waiting(&ep(443), Duration::from_secs(1)).await;
        assert!(taken.is_none());
        assert!(
            pool.stats().wait_timeouts == 0,
            "a close is not a timeout: {:?}",
            pool.stats()
        );
        closer.await.expect("closer");
    }
}
