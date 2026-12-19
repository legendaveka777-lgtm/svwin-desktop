//! Token-bucket pacing and a BBR-like rate controller.
//!
//! The send path of the stack writes a whole batch of packets as fast as the
//! device accepts them. On a shallow bottleneck that batch arrives as one
//! burst: the queue tail-drops part of it, and the loss is attributed by the
//! transport to congestion even though the average rate was below capacity.
//! Pacing spreads the same bytes over time - one packet per `MTU / rate` -
//! so the bottleneck sees a smooth stream and the loss rate reflects the real
//! rate, not the burst size.
//!
//! Two pieces, both pure functions of an injected monotonic [`Instant`] (no
//! clock, no sleeping, no I/O, so tests and the simulation bench can step
//! them with a virtual clock):
//!
//! - [`TokenBucket`] - the transmission schedule. Tokens accrue at `rate`
//!   bytes per second up to a small burst allowance; a packet that needs more
//!   tokens than are available is delayed by exactly the deficit.
//! - [`BbrEstimator`] - the rate. A windowed minimum-RTT filter and a
//!   windowed maximum-delivery-rate filter give the bandwidth-delay product
//!   (`BDP = min_rtt * max_bw`); the pacing rate is `gain * max_bw` and the
//!   congestion window is `cwnd_gain * BDP` (2 by default, 2.25 in
//!   ProbeBW_UP, 0.5 in ProbeRtt). A four-state machine (Startup, Drain,
//!   ProbeBw, ProbeRtt) probes for more bandwidth and periodically drains the
//!   queue to re-measure the minimum RTT. Rate changes are hysteretic: a
//!   change smaller than [`RATE_HYSTERESIS`] is held for half an RTT before it
//!   is applied, so a noisy sample cannot make the rate oscillate.
//!
//! The controller is deliberately loss-tolerant: a loss does not cut the
//! bandwidth estimate (that is what collapses Cubic-style senders on a 1%
//! loss path), it only ends Startup early and can force a ProbeRtt. The
//! window, not the rate, carries the loss response.
//!
//! The window response follows the BBRv3 shape
//! (`draft-ietf-ccwg-bbr-04`, 2025): a long-term inflight bound
//! (`inflight_hi`, the draft's `inflight_longterm`) is lowered only when a
//! loss round was sent while probing for bandwidth, and is probed back up
//! while the path stays clean. The bound is only lowered by loss that also
//! shows a standing queue: isolated random loss on a clean path is not a
//! pipe signal (measured - see docs/bench/pacing-loss-window.md). The
//! pacing rate itself is never lowered by loss: `max_bw` is a long-term
//! estimate and the loss response bounds the window, not the rate. ECN-CE
//! marks are a congestion signal without loss: they cap the window at the
//! current value and stop the upward probe, but never cut the rate or force
//! a ProbeRtt. A loss-detection timeout (or QUIC persistent congestion,
//! which is what a PTO escalates to) enters ProbeRtt without touching the
//! rate: the exponential backoff is the PTO timer's job (it belongs to
//! QUIC), not the controller's.
//!
//! [`Pacer`] combines both and is what an ACK-clocked send path (the QUIC
//! outbound, `svwin_core::outbound::quic_pacing`) drives. The TUN stack does
//! not: between the stack and the TUN device there is no ACK clock, so it uses
//! only [`TokenBucket`] at the measured device rate (`stack::WriteShaper`) and
//! never feeds local write-completion times into [`BbrEstimator`].

use std::collections::VecDeque;
use std::time::{Duration, Instant};

/// Smallest RTT or interval the estimator accepts (guards divisions).
pub const MIN_RTT: Duration = Duration::from_micros(1);
/// Largest RTT the estimator accepts: a stalled peer must not pin the window.
pub const MAX_RTT: Duration = Duration::from_secs(60);
/// Token-bucket burst allowance at the current rate (at least two MTUs).
const BURST: Duration = Duration::from_millis(2);
/// BBR Startup pacing gain, `4*ln(2)` ~= 2.77: the minimum gain that still
/// doubles the sending rate each round (`draft-ietf-ccwg-bbr-07` §2.5, §5.3.1.1).
const STARTUP_GAIN: f64 = 2.77;
/// BBR Drain pacing gain: at or below `1 / cwnd_gain` so one round drains the
/// Startup queue (§2.5, §5.3.2).
const DRAIN_GAIN: f64 = 0.5;
/// ProbeBW pacing gains, one cycle of eight RTTs: slot 0 is ProbeBW_UP
/// (1.25), slot 1 ProbeBW_DOWN (0.75), the rest ProbeBW_CRUISE/REFILL (1.0)
/// (`draft-ietf-ccwg-bbr-07` §5.3.3, §5.6.1). Two deliberate differences,
/// both documented in docs/bench/bbr-draft-align.md: the draft's cycle is
/// adaptive (2-3 s or 62-63 rounds) while this is a fixed eight-slot cycle
/// (T306), and DOWN keeps the BBRv1 0.75 because the draft's 0.90 is paired
/// with a DOWN phase that ends as soon as the queue drains - with one fixed
/// DOWN RTT per cycle, 0.90 measured a 10x larger queue and no throughput
/// gain.
const PROBE_BW_GAIN: [f64; 8] = [1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0];
/// ProbeBW_UP cwnd gain: above the default so the flow can send faster than
/// before even when cwnd was the limit (§5.3.3.5, §5.6.1).
const PROBE_UP_CWND_GAIN: f64 = 2.25;
/// Default cwnd gain, used outside ProbeBW_UP and ProbeRTT (§2.6).
const DEFAULT_CWND_GAIN: f64 = 2.0;
/// ProbeRTT cwnd gain: drain to half the estimated BDP (§2.16.2, §5.6.4.5).
const PROBE_RTT_CWND_GAIN: f64 = 0.5;
/// Pacing margin: pace one percent below the modeled bandwidth to drive the
/// queue down (`BBR.PacingMarginPercent`, §2.5, §5.6.2).
const PACING_MARGIN: f64 = 0.99;
/// Bandwidth growth below this in a round ends Startup.
const FULL_BW_GROWTH: f64 = 1.25;
/// Rounds without bandwidth growth before leaving Startup.
const FULL_BW_ROUNDS: u32 = 3;
/// Time the window stays pinned at its minimum in ProbeRtt.
const PROBE_RTT_TIME: Duration = Duration::from_millis(200);
/// Longest the minimum RTT may stay unchanged before ProbeRtt.
const PROBE_RTT_INTERVAL: Duration = Duration::from_secs(10);
/// Relative rate change the hysteresis accepts immediately.
pub const RATE_HYSTERESIS: f64 = 0.10;
/// Queueing delay above which the controller stops probing upward.
const QUEUE_HIGH: Duration = Duration::from_millis(20);
/// Queueing delay below which probing resumes (the hysteresis band between
/// [`QUEUE_HIGH`] and this value keeps the guard from flapping).
const QUEUE_LOW: Duration = Duration::from_millis(5);
/// Upper bound of the congestion window.
const MAX_CWND: u64 = 256 * 1024 * 1024;
/// Packets in the initial window.
const INITIAL_WINDOW_PACKETS: u64 = 10;
/// Floor of the congestion window.
const MIN_WINDOW_PACKETS: u64 = 4;
/// Loss ratio of a round above which the inflight bound adapts. BBRv3 uses
/// the same 2% (`BBR.LossThresh`) to leave Startup: below it, isolated loss is
/// not a pipe signal.
const LOSS_BOUND_THRESHOLD: f64 = 0.02;
/// Multiplicative decrease of the short-term model on a lossy round
/// (`BBR.Beta` in draft-ietf-ccwg-bbr-04, value 0.7).
const LOSS_BETA: f64 = 0.7;
/// Per-round recovery of the inflight bound while probing without loss.
const INFLIGHT_BOUND_PROBE: f64 = 1.10;
/// EWMA weight of one ECN-CE mark in [`BbrEstimator::ecn_alpha`].
const ECN_WEIGHT: f64 = 0.25;
/// ECN-CE ratio above which the controller stops probing upward.
const ECN_THRESHOLD: f64 = 0.01;

/// Policy of the send-path pacing.
///
/// [`Auto`](Self::Auto) is the default: the path is paced when it needs it,
/// with a circuit breaker that steps aside on a clean path that pacing would
/// slow down (see [`PacingGuard`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum PacingMode {
    /// Pace when the path benefits, guarded by the clean-path breaker.
    #[default]
    Auto,
    /// Always pace.
    On,
    /// Never pace.
    Off,
}

impl PacingMode {
    /// Config-file spelling (`auto`, `on`, `off`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::On => "on",
            Self::Off => "off",
        }
    }
}

impl std::fmt::Display for PacingMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for PacingMode {
    type Err = ();

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "on" => Ok(Self::On),
            "off" => Ok(Self::Off),
            _ => Err(()),
        }
    }
}

/// Static configuration of pacing.
///
/// [`Default`] is [`PacingMode::Auto`]. On an ACK-clocked path (QUIC) the
/// [`PacingGuard`] disables pacing while a clean path would lose throughput.
/// On the TUN write path there is no ACK clock: the mode only selects whether
/// the local burst shaper runs, and no guard or gain is applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacingConfig {
    /// Pacing policy of the send path.
    pub mode: PacingMode,
    /// IP MTU of the path (the token-bucket quantum).
    pub mtu: usize,
    /// Rate before the first bandwidth sample, bytes per second.
    pub initial_rate: u64,
    /// Floor of the estimated rate, bytes per second.
    pub min_rate: u64,
    /// Ceiling of the estimated rate, bytes per second.
    pub max_rate: u64,
    /// Window of the minimum-RTT filter.
    pub min_rtt_window: Duration,
    /// Window of the maximum-bandwidth filter.
    pub bandwidth_window: Duration,
}

impl Default for PacingConfig {
    fn default() -> Self {
        Self {
            mode: PacingMode::Auto,
            mtu: 1500,
            // 10 Mbit/s: a mobile link, neither optimistic nor starved.
            initial_rate: 1_250_000,
            min_rate: 1_250,
            max_rate: 1_250_000_000,
            min_rtt_window: Duration::from_secs(10),
            bandwidth_window: Duration::from_secs(2),
        }
    }
}

impl PacingConfig {
    /// The default configuration with pacing off.
    pub fn disabled() -> Self {
        Self {
            mode: PacingMode::Off,
            ..Self::default()
        }
    }

    /// The default configuration with pacing always on.
    pub fn enabled() -> Self {
        Self {
            mode: PacingMode::On,
            ..Self::default()
        }
    }

    /// Sets the pacing policy.
    #[must_use]
    pub fn with_mode(mut self, mode: PacingMode) -> Self {
        self.mode = mode;
        self
    }

    /// Whether the policy can pace at all (`auto` and `on`).
    pub fn is_enabled(&self) -> bool {
        self.mode != PacingMode::Off
    }

    /// Sets the MTU.
    #[must_use]
    pub fn with_mtu(mut self, mtu: usize) -> Self {
        self.mtu = mtu.max(1);
        self
    }

    /// Sets the initial rate, bytes per second.
    #[must_use]
    pub fn with_initial_rate(mut self, rate: u64) -> Self {
        self.initial_rate = rate;
        self
    }

    /// Clamps `rate` into `[min_rate, max_rate]`.
    fn clamp_rate(&self, rate: f64) -> f64 {
        if !rate.is_finite() || rate <= 0.0 {
            return self.min_rate as f64;
        }
        rate.clamp(self.min_rate as f64, self.max_rate as f64)
    }
}

/// Clamps an RTT sample to `[MIN_RTT, MAX_RTT]`.
fn clamp_rtt(rtt: Duration) -> Duration {
    rtt.clamp(MIN_RTT, MAX_RTT)
}

/// RTT above which pacing is mandatory: a long path needs its sends spread.
pub const FORCE_RTT: Duration = Duration::from_millis(40);
/// Loss ratio above which pacing is mandatory.
pub const FORCE_LOSS: f64 = 0.005;
/// RTT at or below which a lossless path counts as clean.
pub const CLEAN_RTT: Duration = Duration::from_millis(5);
/// Relative throughput a clean path may lose before the breaker opens.
pub const CLEAN_MARGIN: f64 = 0.02;
/// How long the breaker keeps pacing off after a clean-path regression.
pub const BREAKER_HOLD: Duration = Duration::from_secs(10);
/// Length of one measurement window of the guard.
pub const GUARD_WINDOW: Duration = Duration::from_secs(1);
/// Consecutive regressed windows that open the breaker.
pub const REGRESS_WINDOWS: u32 = 2;

/// Pacing policy resolved against the path's own measurements.
///
/// The policy is [`PacingMode`], the decision is made per measurement window
/// ([`GUARD_WINDOW`]) from ACK feedback only - no clock, no I/O - so tests and
/// the simulation bench drive it with a virtual clock:
///
/// - `off` never paces, `on` always does.
/// - `auto` forces pacing on when the path is clearly not clean: RTT above
///   [`FORCE_RTT`] or more than [`FORCE_LOSS`] of the window lost.
/// - `auto` on a clean path (lossless, RTT at or below [`CLEAN_RTT`])
///   keeps a baseline of the *unpaced* throughput and opens a circuit
///   breaker - pacing off for [`BREAKER_HOLD`] - after [`REGRESS_WINDOWS`]
///   consecutive windows that delivered less than `1 - CLEAN_MARGIN` of it.
///   A path that is clean and fast must not be slowed by the pacer.
///
/// While the breaker is open the unpaced windows refresh the baseline, so
/// when it closes the comparison starts from the current path, not a stale
/// one. A loss or a long RTT at any time closes the breaker immediately:
/// pacing is the safe state on a path that is not clean.
#[derive(Debug, Clone)]
pub struct PacingGuard {
    mode: PacingMode,
    /// Current decision: whether the send path may pace.
    pacing: bool,
    /// Start of the current measurement window.
    window_start: Instant,
    /// Minimum RTT seen in the current window.
    window_min_rtt: Option<Duration>,
    /// Bytes delivered in the current window.
    delivered: u64,
    /// Bytes lost in the current window.
    lost: u64,
    /// Throughput of the last unpaced clean window, bytes per second.
    baseline: Option<f64>,
    /// End of the open breaker, if any.
    breaker_until: Option<Instant>,
    /// Consecutive clean windows below the baseline.
    regressed: u32,
    /// The first paced window after enabling is not compared: the rate
    /// estimator has not converged yet.
    warmup: bool,
}

impl PacingGuard {
    /// Creates the guard for `mode` at `now`.
    pub fn new(mode: PacingMode, now: Instant) -> Self {
        Self {
            mode,
            // `auto` starts unpaced for one window to measure the path.
            pacing: mode == PacingMode::On,
            window_start: now,
            window_min_rtt: None,
            delivered: 0,
            lost: 0,
            baseline: None,
            breaker_until: None,
            regressed: 0,
            warmup: false,
        }
    }

    /// The configured policy.
    pub fn mode(&self) -> PacingMode {
        self.mode
    }

    /// Whether the send path may pace right now.
    pub fn pacing(&self) -> bool {
        match self.mode {
            PacingMode::On => true,
            PacingMode::Off => false,
            PacingMode::Auto => self.pacing,
        }
    }

    /// Whether the circuit breaker is open (pacing suspended) at `now`.
    pub fn breaker_open(&self, now: Instant) -> bool {
        self.breaker_until.is_some_and(|until| now < until)
    }

    /// Feeds one delivery sample: `delivered` bytes acknowledged after `rtt`,
    /// and `lost` bytes declared lost over the same window.
    ///
    /// `rtt` is `None` for a pure loss event, which must not move the
    /// minimum-RTT estimate.
    pub fn observe(&mut self, now: Instant, delivered: u64, lost: u64, rtt: Option<Duration>) {
        if self.mode != PacingMode::Auto {
            return;
        }
        self.delivered = self.delivered.saturating_add(delivered);
        self.lost = self.lost.saturating_add(lost);
        if let Some(rtt) = rtt {
            let rtt = clamp_rtt(rtt);
            self.window_min_rtt = Some(self.window_min_rtt.map_or(rtt, |min| min.min(rtt)));
        }
        // A path that is not clean needs pacing now, not at the window end.
        if self.window_min_rtt.is_some_and(|rtt| rtt > FORCE_RTT) || self.loss_ratio() > FORCE_LOSS
        {
            self.force_on();
        }
        let elapsed = now.saturating_duration_since(self.window_start);
        if elapsed >= GUARD_WINDOW {
            if elapsed >= GUARD_WINDOW * 2 {
                // Nothing was measured across the gap: a night of idling is
                // not a throughput regression, and walking the gap one window
                // at a time is O(elapsed/GUARD_WINDOW) on the ACK path. Drop
                // the partial window and re-anchor at `now`; the next window
                // measures the path fresh.
                self.delivered = 0;
                self.lost = 0;
                self.window_min_rtt = None;
                self.window_start = now;
                if self.pacing {
                    self.warmup = true;
                }
            } else {
                // One late window: judge it over the span it really covers
                // instead of pretending the bytes arrived within one second.
                self.close_window(now, elapsed);
                self.window_start = now;
            }
        }
    }

    /// Loss ratio of the current window.
    fn loss_ratio(&self) -> f64 {
        let total = self.delivered + self.lost;
        if total == 0 {
            0.0
        } else {
            self.lost as f64 / total as f64
        }
    }

    /// Pacing is mandatory: the path is not clean.
    fn force_on(&mut self) {
        self.pacing = true;
        self.breaker_until = None;
        self.regressed = 0;
        // The path changed; an old clean-path baseline is not comparable.
        self.baseline = None;
        self.warmup = true;
    }

    /// Closes one measurement window spanning `span` and updates the decision.
    fn close_window(&mut self, now: Instant, span: Duration) {
        let delivered = self.delivered;
        let lost = self.lost;
        let min_rtt = self.window_min_rtt.take();
        self.delivered = 0;
        self.lost = 0;
        let Some(rtt) = min_rtt else {
            return;
        };
        let total = delivered + lost;
        if total == 0 {
            return;
        }
        let rate = delivered as f64 / span.as_secs_f64().max(f64::MIN_POSITIVE);
        let loss = lost as f64 / total as f64;

        if rtt > FORCE_RTT || loss > FORCE_LOSS {
            self.force_on();
            return;
        }
        // Between clean and forced: the path is not clean enough to judge the
        // pacer, so pacing is the safe state, but there is no comparable
        // baseline to run the breaker against.
        if rtt > CLEAN_RTT {
            self.pacing = true;
            self.breaker_until = None;
            self.baseline = None;
            self.regressed = 0;
            return;
        }
        // Clean path: this is where the breaker lives.
        if let Some(until) = self.breaker_until {
            if now < until {
                // Still open: this window is the fresh unpaced measurement.
                self.baseline = Some(rate);
                return;
            }
            self.breaker_until = None;
            self.pacing = true;
            self.warmup = true;
            self.regressed = 0;
            return;
        }
        if !self.pacing {
            // First window, or first after the breaker closed: baseline.
            self.baseline = Some(rate);
            self.pacing = true;
            self.warmup = true;
            return;
        }
        let Some(baseline) = self.baseline else {
            self.baseline = Some(rate);
            self.warmup = true;
            return;
        };
        if self.warmup {
            self.warmup = false;
            return;
        }
        if rate < baseline * (1.0 - CLEAN_MARGIN) {
            self.regressed += 1;
            if self.regressed >= REGRESS_WINDOWS {
                self.pacing = false;
                self.breaker_until = Some(now + BREAKER_HOLD);
                self.regressed = 0;
                self.baseline = None;
            }
        } else {
            self.regressed = 0;
        }
    }
}

/// Token bucket: the transmission schedule.
///
/// Refills at `rate` bytes per second, holds at most
/// `max(2 * MTU, rate * 2 ms)` bytes and never goes negative. The state only
/// advances when the caller passes an [`Instant`], so it is deterministic.
#[derive(Debug, Clone)]
pub struct TokenBucket {
    rate: f64,
    capacity: f64,
    tokens: f64,
    last: Instant,
    mtu: f64,
}

impl TokenBucket {
    /// Creates a full bucket at `rate` bytes per second.
    pub fn new(rate: u64, mtu: usize, now: Instant) -> Self {
        let mtu = mtu.max(1) as f64;
        let rate = rate.max(1) as f64;
        let capacity = (rate * BURST.as_secs_f64()).max(2.0 * mtu);
        Self {
            rate,
            capacity,
            tokens: capacity,
            last: now,
            mtu,
        }
    }

    /// Current rate in bytes per second.
    pub fn rate(&self) -> u64 {
        self.rate as u64
    }

    /// Bytes available right now. Refills first.
    pub fn tokens(&mut self, now: Instant) -> f64 {
        self.refill(now);
        self.tokens
    }

    /// Changes the rate; tokens above the new capacity are dropped.
    pub fn set_rate(&mut self, rate: u64, now: Instant) {
        self.refill(now);
        self.rate = rate.max(1) as f64;
        self.capacity = (self.rate * BURST.as_secs_f64()).max(2.0 * self.mtu);
        self.tokens = self.tokens.min(self.capacity);
    }

    /// Changes the MTU (and with it the minimum burst).
    pub fn set_mtu(&mut self, mtu: usize, now: Instant) {
        self.refill(now);
        self.mtu = mtu.max(1) as f64;
        self.capacity = (self.rate * BURST.as_secs_f64()).max(2.0 * self.mtu);
        self.tokens = self.tokens.min(self.capacity);
    }

    fn refill(&mut self, now: Instant) {
        let elapsed = now.saturating_duration_since(self.last);
        if elapsed.is_zero() {
            return;
        }
        self.last = now;
        self.tokens = (self.tokens + elapsed.as_secs_f64() * self.rate).min(self.capacity);
    }

    /// How long until `len` bytes may be sent; zero when they may go now.
    ///
    /// Does not consume. A length above the burst capacity is served at the
    /// capacity rate (it is sent as one burst when the bucket is full), so the
    /// wait is always bounded by `capacity / rate`.
    pub fn delay(&mut self, len: usize, now: Instant) -> Duration {
        self.refill(now);
        let len = (len.max(1) as f64).min(self.capacity);
        let missing = len - self.tokens;
        if missing <= 0.0 {
            return Duration::ZERO;
        }
        Duration::from_secs_f64(missing / self.rate).max(MIN_RTT)
    }

    /// Consumes `len` bytes if the bucket holds them; reports whether it did.
    pub fn try_consume(&mut self, len: usize, now: Instant) -> bool {
        self.refill(now);
        let len = (len.max(1) as f64).min(self.capacity);
        if self.tokens + f64::EPSILON >= len {
            self.tokens -= len;
            true
        } else {
            false
        }
    }
}

/// EWMA round-trip time with jitter, RFC 6298 style.
///
/// Used for the pacing delay and the ProbeRtt fallback; the minimum filter,
/// not this average, is what the BDP uses (an average hides the queue).
#[derive(Debug, Clone, Copy)]
pub struct EwmaRtt {
    srtt: Duration,
    rttvar: Duration,
    initialized: bool,
}

impl Default for EwmaRtt {
    fn default() -> Self {
        Self {
            srtt: Duration::ZERO,
            rttvar: Duration::ZERO,
            initialized: false,
        }
    }
}

impl EwmaRtt {
    /// Adds a sample and returns the smoothed RTT.
    pub fn sample(&mut self, rtt: Duration) -> Duration {
        let rtt = clamp_rtt(rtt);
        if !self.initialized {
            self.srtt = rtt;
            self.rttvar = rtt / 2;
            self.initialized = true;
            return self.srtt;
        }
        let diff = self.srtt.abs_diff(rtt);
        // srtt = 7/8 srtt + 1/8 rtt, rttvar = 3/4 rttvar + 1/4 |srtt - rtt|.
        self.rttvar = self.rttvar * 3 / 4 + diff / 4;
        self.srtt = self.srtt * 7 / 8 + rtt / 8;
        self.srtt
    }

    /// Smoothed RTT, zero before the first sample.
    pub fn srtt(&self) -> Duration {
        self.srtt
    }

    /// Mean deviation (jitter), zero before the first sample.
    pub fn jitter(&self) -> Duration {
        self.rttvar
    }

    /// Whether at least one sample was seen.
    pub fn is_initialized(&self) -> bool {
        self.initialized
    }
}

/// Windowed minimum over `(Instant, Duration)` samples.
///
/// A monotonic deque: samples are kept in arrival order with strictly
/// increasing RTTs, so the front is always the minimum and an expired
/// minimum costs one pop instead of a rescan. `now` must be non-decreasing.
#[derive(Debug, Clone)]
pub struct MinRttFilter {
    window: Duration,
    samples: VecDeque<(Instant, Duration)>,
}

impl MinRttFilter {
    /// Creates an empty filter keeping samples for `window`.
    pub fn new(window: Duration) -> Self {
        Self {
            window: window.max(MIN_RTT),
            samples: VecDeque::new(),
        }
    }

    /// Adds a sample, clamped into the accepted RTT range.
    pub fn sample(&mut self, now: Instant, rtt: Duration) {
        let rtt = clamp_rtt(rtt);
        // Any older sample not smaller than this one can never be the
        // minimum again while this one lives.
        while self.samples.back().is_some_and(|&(_, back)| back >= rtt) {
            self.samples.pop_back();
        }
        self.samples.push_back((now, rtt));
        self.expire(now);
    }

    fn expire(&mut self, now: Instant) {
        while let Some(&(at, _)) = self.samples.front() {
            if now.saturating_duration_since(at) > self.window {
                self.samples.pop_front();
            } else {
                break;
            }
        }
    }

    /// Minimum over the window, expired first.
    pub fn min(&mut self, now: Instant) -> Option<Duration> {
        self.expire(now);
        self.samples.front().map(|&(_, rtt)| rtt)
    }

    /// Whether every sample left the window.
    pub fn is_empty(&mut self, now: Instant) -> bool {
        self.expire(now);
        self.samples.is_empty()
    }
}

/// Windowed maximum over `(Instant, f64)` samples.
///
/// The monotonic-deque counterpart of [`MinRttFilter`]: the front is always
/// the maximum, so expiry is O(1) amortized. `now` must be non-decreasing.
#[derive(Debug, Clone)]
pub struct MaxBandwidthFilter {
    window: Duration,
    samples: VecDeque<(Instant, f64)>,
}

impl MaxBandwidthFilter {
    /// Creates an empty filter keeping samples for `window`.
    pub fn new(window: Duration) -> Self {
        Self {
            window: window.max(MIN_RTT),
            samples: VecDeque::new(),
        }
    }

    /// Adds a sample; non-finite and non-positive values are ignored.
    pub fn sample(&mut self, now: Instant, rate: f64) {
        if !rate.is_finite() || rate <= 0.0 {
            return;
        }
        while self.samples.back().is_some_and(|&(_, back)| back <= rate) {
            self.samples.pop_back();
        }
        self.samples.push_back((now, rate));
        self.expire(now);
    }

    fn expire(&mut self, now: Instant) {
        while let Some(&(at, _)) = self.samples.front() {
            if now.saturating_duration_since(at) > self.window {
                self.samples.pop_front();
            } else {
                break;
            }
        }
    }

    /// Maximum over the window, expired first.
    pub fn max(&mut self, now: Instant) -> Option<f64> {
        self.expire(now);
        self.samples.front().map(|&(_, rate)| rate)
    }
}

/// Delivery-rate sampler over ACK events.
///
/// The rate of one packet is not `bytes / packet_rtt`: a pipe delivers many
/// packets per RTT, and ACKs of one batch arrive together. Like BBR's
/// `rate_sample`, the rate is `bytes delivered since the last sample / time
/// since the last sample`, so a batch of ACKs delivered over an interval
/// measures the pipe, not one packet.
#[derive(Debug, Clone, Default)]
pub struct RateSampler {
    delivered: u64,
    prior_delivered: u64,
    last_sample: Option<Instant>,
}

impl RateSampler {
    /// Adds `bytes` delivered at `now` and returns a rate sample when the
    /// interval since the previous sample is at least `min_interval`.
    ///
    /// `min_interval` is the aggregation floor: ACKs of one flow arrive in
    /// bursts even when the bottleneck is smooth, and a rate computed over a
    /// few-microsecond gap between two of them would overstate the pipe by
    /// the burst factor. Waiting for an interval of the order of the RTT
    /// averages the burst out; the bytes are not lost, they accumulate.
    pub fn sample(&mut self, now: Instant, bytes: u64, min_interval: Duration) -> Option<f64> {
        self.delivered = self.delivered.saturating_add(bytes);
        let Some(last) = self.last_sample else {
            // The first ACK opens the interval: its bytes were delivered
            // before it started and must not inflate the next sample.
            self.prior_delivered = self.delivered;
            self.last_sample = Some(now);
            return None;
        };
        let interval = now.saturating_duration_since(last);
        if interval < min_interval.max(MIN_RTT) {
            // Short ACK burst: keep accumulating.
            return None;
        }
        let delivered = self.delivered - self.prior_delivered;
        self.prior_delivered = self.delivered;
        self.last_sample = Some(now);
        let rate = delivered as f64 / interval.as_secs_f64();
        rate.is_finite().then_some(rate)
    }

    /// Starts a new sampling epoch (after an idle period).
    pub fn reset(&mut self, now: Instant) {
        self.prior_delivered = self.delivered;
        self.last_sample = Some(now);
    }
}

/// State of the BBR-like controller.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum BbrState {
    /// Doubling the rate every round until bandwidth stops growing.
    #[default]
    Startup,
    /// Draining the queue Startup built, at 0.5 of the rate.
    Drain,
    /// Steady probing: 8-round gain cycle around the estimated bandwidth.
    ProbeBw,
    /// Window pinned low for one `PROBE_RTT_TIME` to re-measure the floor.
    ProbeRtt,
}

/// One sample of the controller, for diagnostics and the bench.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct BbrMetrics {
    /// Committed pacing rate, bytes per second.
    pub pacing_rate: f64,
    /// Congestion window, bytes.
    pub cwnd: u64,
    /// Bandwidth-delay product the window was derived from.
    pub bdp: u64,
    /// Minimum RTT over the filter window, zero before the first sample.
    pub min_rtt: Duration,
    /// Smoothed RTT.
    pub srtt: Duration,
    /// Maximum delivery rate over the filter window.
    pub max_bw: f64,
    /// Current state.
    pub state: BbrState,
}

/// BBR-like rate and window estimator.
///
/// The model is BBRv1 in its essentials: a windowed min-RTT, a windowed
/// max-bandwidth, `BDP = min_rtt * max_bw`, a pacing rate of `gain * max_bw`
/// and a window of `cwnd_gain * BDP`. What it does not do: per-packet round tracking
/// (a round is one minimum RTT of wall time), ECN, and app-limited detection.
#[derive(Debug, Clone)]
pub struct BbrEstimator {
    config: PacingConfig,
    mtu: u64,
    min_rtt: MinRttFilter,
    max_bw: MaxBandwidthFilter,
    rate: RateSampler,
    srtt: EwmaRtt,
    state: BbrState,
    /// Committed rate, bytes per second.
    pacing_rate: f64,
    cwnd: u64,
    /// Start of the current round.
    round_start: Instant,
    /// Rounds since the estimator was created.
    rounds: u64,
    /// Bandwidth at the last growth check.
    full_bw: f64,
    /// Rounds without [`FULL_BW_GROWTH`] growth.
    full_bw_rounds: u32,
    /// Position in [`PROBE_BW_GAIN`].
    cycle_index: usize,
    /// Start of the current probe-bw cycle slot.
    cycle_start: Instant,
    /// When the current ProbeRtt ends, if one is running.
    probe_rtt_until: Option<Instant>,
    /// When the last ProbeRtt started (the 10 s interval is measured from
    /// here, so a finished probe does not immediately trigger the next).
    last_probe_rtt: Instant,
    /// Candidate rate waiting for the hysteresis hold.
    pending_rate: Option<f64>,
    /// When the candidate was first seen.
    pending_since: Option<Instant>,
    /// Losses reported since the last round (startup exit).
    round_lost: u64,
    /// Bytes acknowledged since the last round.
    round_acked: u64,
    /// ECN-CE marks seen since the last round.
    round_ce: u64,
    /// Bytes in flight reported at the end of the last ACK batch.
    last_inflight: u64,
    /// Loss/ECN-derived upper bound on the window, bytes; `None` = no bound.
    inflight_hi: Option<f64>,
    /// Rounds elapsed when Drain started: Drain gives up after three
    /// (§5.3.2).
    drain_start_round: u64,
    /// Cwnd target saved when ProbeRTT starts (`BBR.probe_rtt_cwnd`): half
    /// the BDP measured before the min-RTT sample expired (§5.6.4.5).
    probe_rtt_cwnd: Option<u64>,
    /// ECN-CE ratio, EWMA over marks with a per-round decay.
    ecn_alpha: f64,
    /// Latched delay-governor state: true between [`QUEUE_HIGH`] and
    /// [`QUEUE_LOW`].
    over_queue: bool,
}

impl BbrEstimator {
    /// Creates an estimator from `config`, starting in Startup.
    pub fn new(config: PacingConfig, now: Instant) -> Self {
        let mtu = config.mtu.max(1) as u64;
        let initial = config.clamp_rate(config.initial_rate as f64);
        Self {
            config,
            mtu,
            min_rtt: MinRttFilter::new(config.min_rtt_window),
            max_bw: MaxBandwidthFilter::new(config.bandwidth_window),
            rate: RateSampler::default(),
            srtt: EwmaRtt::default(),
            state: BbrState::Startup,
            pacing_rate: initial,
            cwnd: mtu * INITIAL_WINDOW_PACKETS,
            round_start: now,
            rounds: 0,
            full_bw: 0.0,
            full_bw_rounds: 0,
            cycle_index: 0,
            cycle_start: now,
            probe_rtt_until: None,
            last_probe_rtt: now,
            pending_rate: None,
            pending_since: None,
            round_lost: 0,
            round_acked: 0,
            round_ce: 0,
            last_inflight: 0,
            inflight_hi: None,
            drain_start_round: 0,
            probe_rtt_cwnd: None,
            ecn_alpha: 0.0,
            over_queue: false,
        }
    }

    /// Current MTU.
    pub fn mtu(&self) -> u64 {
        self.mtu
    }

    /// Updates the MTU (PMTUD moved the path).
    pub fn set_mtu(&mut self, mtu: u16) {
        self.mtu = u64::from(mtu).max(1);
        self.cwnd = self.cwnd.max(self.mtu * MIN_WINDOW_PACKETS);
    }

    /// Current state.
    pub fn state(&self) -> BbrState {
        self.state
    }

    /// Committed pacing rate, bytes per second.
    pub fn pacing_rate(&self) -> u64 {
        self.pacing_rate as u64
    }

    /// Congestion window, bytes.
    pub fn cwnd(&self) -> u64 {
        self.cwnd
    }

    /// Smoothed RTT.
    pub fn srtt(&self) -> Duration {
        self.srtt.srtt()
    }

    /// Snapshot of the estimator.
    pub fn metrics(&mut self, now: Instant) -> BbrMetrics {
        let min_rtt = self.min_rtt.min(now).unwrap_or(Duration::ZERO);
        let max_bw = self.max_bw.max(now).unwrap_or(0.0);
        BbrMetrics {
            pacing_rate: self.pacing_rate,
            cwnd: self.cwnd,
            bdp: (min_rtt.as_secs_f64() * max_bw) as u64,
            min_rtt,
            srtt: self.srtt.srtt(),
            max_bw,
            state: self.state,
        }
    }

    /// One acknowledged chunk: `bytes` sent at `sent` were delivered after
    /// `rtt`. Drives the bandwidth, RTT and state estimates.
    pub fn on_ack(&mut self, now: Instant, _sent: Instant, bytes: u64, rtt: Duration) {
        let rtt = clamp_rtt(rtt);
        self.round_acked = self.round_acked.saturating_add(bytes);
        self.srtt.sample(rtt);
        self.min_rtt.sample(now, rtt);
        // Aggregate rate samples over at least a quarter RTT: one ACK pair is
        // a burst, a quarter RTT is the pipe.
        let min_interval = self
            .min_rtt
            .min(now)
            .unwrap_or_else(|| self.srtt.srtt().max(MIN_RTT))
            / 4;
        if let Some(sample) = self.rate.sample(now, bytes, min_interval) {
            self.max_bw.sample(now, self.config.clamp_rate(sample));
        }
        self.advance_round(now);
        self.recompute(now);
    }

    /// One congestion event: `lost_bytes` were declared lost.
    ///
    /// The bandwidth estimate is kept (loss is not treated as the congestion
    /// signal); Startup ends early and persistent loss forces a ProbeRtt.
    pub fn on_loss(&mut self, now: Instant, lost_bytes: u64, persistent: bool) {
        self.round_lost = self.round_lost.saturating_add(lost_bytes);
        if persistent {
            // QUIC escalates a PTO without progress to persistent
            // congestion; that is a timeout-shaped event, not a bandwidth
            // sample.
            self.on_timeout(now);
            return;
        }
        if self.state == BbrState::Startup && self.round_lost > self.cwnd / 4 {
            self.enter_drain();
        }
        self.recompute(now);
    }

    /// One ECN-CE signal: the peer saw a congested mark, no packet was lost.
    ///
    /// CE is congestion without loss, so it must not be punished like loss:
    /// the rate is untouched, ProbeRtt is not entered, and the only response
    /// is a cap of the window at its current size (plus stopping the upward
    /// probe until the marks stop). A sender that ignores ECN would also
    /// ignore the queue signal it is designed to carry.
    pub fn on_ecn(&mut self, now: Instant) {
        self.round_ce = self.round_ce.saturating_add(1);
        self.ecn_alpha = self.ecn_alpha * (1.0 - ECN_WEIGHT) + ECN_WEIGHT;
        self.recompute(now);
    }

    /// End of one ACK batch: `in_flight` is what remains in flight after it.
    ///
    /// Before the batch `in_flight + acked` bytes were on the wire, which is
    /// the pipe estimate the inflight bound is compared against - quinn only
    /// knows it here, not per ACK.
    pub fn on_ack_end(&mut self, _now: Instant, in_flight: u64) {
        self.last_inflight = in_flight;
    }

    /// A loss-detection timeout: the path may have changed, re-measure it.
    ///
    /// The rate is deliberately kept: a PTO on a lossy path is usually a
    /// spurious timeout, and halving here would rebuild the 1%-loss collapse
    /// this controller exists to avoid. QUIC's own PTO timer does the
    /// exponential backoff of the *timer*; the controller cuts the window and
    /// drains the queue for one ProbeRtt to re-measure the floor. This is an
    /// explicit signal, so it may start a probe even inside the periodic 10 s
    /// interval; it never extends a probe that is already running.
    pub fn on_timeout(&mut self, now: Instant) {
        self.enter_probe_rtt(now);
        self.cwnd = self.cwnd.min(self.mtu * MIN_WINDOW_PACKETS);
        self.recompute(now);
    }

    /// ECN-CE ratio, EWMA. Zero when no marks were seen recently.
    pub fn ecn_alpha(&self) -> f64 {
        self.ecn_alpha
    }

    /// Current loss/ECN-derived window bound, bytes (`None` = unbounded).
    pub fn inflight_hi(&self) -> Option<u64> {
        self.inflight_hi.map(|bound| bound as u64)
    }

    /// The application had nothing to send before these ACKs: the rate
    /// samples understate the path, so they must not move the max filter.
    pub fn on_app_limited(&mut self, now: Instant) {
        // A stall produces a long interval with almost no delivered bytes;
        // it must not become the next bandwidth sample.
        self.rate.reset(now);
        self.round_start = now;
        self.round_acked = 0;
        self.round_lost = 0;
        self.round_ce = 0;
        self.pending_rate = None;
        self.pending_since = None;
        // The path may have changed while idle: forget the full-bandwidth
        // verdict so Startup can grow again, and restart the probe cycle at
        // its upward slot. No rate decay - the estimate is re-learned from
        // delivery in one or two RTTs.
        self.full_bw = 0.0;
        self.full_bw_rounds = 0;
        if self.state == BbrState::ProbeBw {
            self.cycle_index = 0;
            self.cycle_start = now;
        }
        // No ProbeRtt here: the idle period already drained the queue, and
        // the draft skips the probe on an idle restart for exactly that
        // reason (§5.3.4.2). Fresh samples refill the min-RTT filter.
    }

    fn enter_drain(&mut self) {
        self.state = BbrState::Drain;
        self.drain_start_round = self.rounds;
    }

    fn enter_probe_rtt(&mut self, now: Instant) {
        if self.state == BbrState::ProbeRtt {
            // Already draining: a second timeout must not extend the pin.
            // The exponential backoff of the PTO timer belongs to QUIC.
            return;
        }
        self.state = BbrState::ProbeRtt;
        self.probe_rtt_until = Some(now + PROBE_RTT_TIME);
        // Save the drain target before the min-RTT sample expires: half the
        // BDP measured so far, floored at the pipelining minimum
        // (`BBR.probe_rtt_cwnd`, §5.6.4.5).
        let floor = self.mtu * MIN_WINDOW_PACKETS;
        let half_bdp = (self.bdp(now) as f64 * PROBE_RTT_CWND_GAIN) as u64;
        self.probe_rtt_cwnd = Some(half_bdp.max(floor));
        // ProbeRTT holds its target for at least one packet-timed round: the
        // round starts now (§5.3.4.1).
        self.round_start = now;
        // Restart the interval clock: the next *periodic* probe is 10 s away,
        // so leaving ProbeRtt cannot immediately re-enter it.
        self.last_probe_rtt = now;
    }

    /// One round of wall time (a minimum RTT) advanced the state machine.
    fn advance_round(&mut self, now: Instant) {
        let min_rtt = self
            .min_rtt
            .min(now)
            .unwrap_or(self.srtt.srtt())
            .max(MIN_RTT);
        if now.saturating_duration_since(self.round_start) < min_rtt {
            return;
        }
        self.round_start = now;
        self.rounds = self.rounds.saturating_add(1);
        self.finish_round(now);
        match self.state {
            BbrState::Startup => {
                let bw = self.max_bw.max(now).unwrap_or(0.0);
                if bw < self.full_bw * FULL_BW_GROWTH {
                    self.full_bw_rounds = self.full_bw_rounds.saturating_add(1);
                } else {
                    self.full_bw = bw;
                    self.full_bw_rounds = 0;
                }
                if self.full_bw_rounds >= FULL_BW_ROUNDS {
                    self.enter_drain();
                }
            }
            BbrState::Drain => {
                // Leave once the queue is estimated drained, or after three
                // rounds if the Startup bandwidth was overestimated
                // (§5.3.2). Without an inflight report `last_inflight` is
                // zero and this is the old one-round drain.
                if self.last_inflight <= self.bdp(now) || self.rounds > self.drain_start_round + 3 {
                    self.state = BbrState::ProbeBw;
                    self.cycle_index = 0;
                    self.cycle_start = now;
                }
            }
            BbrState::ProbeBw => {
                if now.saturating_duration_since(self.cycle_start) >= min_rtt {
                    self.cycle_start = now;
                    self.cycle_index = (self.cycle_index + 1) % PROBE_BW_GAIN.len();
                }
                if now.saturating_duration_since(self.last_probe_rtt) >= PROBE_RTT_INTERVAL
                    || self.min_rtt.is_empty(now)
                {
                    self.enter_probe_rtt(now);
                }
            }
            BbrState::ProbeRtt => {
                // This arm only runs on a round boundary, and entering
                // ProbeRTT restarted the round: one full round has elapsed.
                // Leave once the 200 ms timer is done too (§5.3.4.1).
                if self.probe_rtt_until.is_some_and(|until| now >= until) {
                    self.state = BbrState::ProbeBw;
                    self.probe_rtt_until = None;
                    self.probe_rtt_cwnd = None;
                    // The next periodic probe is a full interval after this
                    // one ends (`BBR.min_rtt_stamp = Now()` on exit, §5.3.4.3).
                    self.last_probe_rtt = now;
                    self.cycle_index = 0;
                    self.cycle_start = now;
                    self.round_start = now;
                }
            }
        }
    }

    /// Closes one round: adapts the loss/ECN bounds from the round's
    /// delivery and loss counters.
    ///
    /// This is the BBRv3 two-timescale response
    /// (`draft-ietf-ccwg-bbr-04` §5.5.10, §5.6):
    ///
    /// - a loss round sent while *probing* lowers the long-term inflight
    ///   bound to the inflight at which loss crossed [`LOSS_BOUND_THRESHOLD`]
    ///   (never below `Beta * min(BDP, cwnd)`);
    /// - the rate is never touched by loss: `max_bw` is the long-term
    ///   estimate, and the window carries the loss response.
    ///
    /// ECN-CE marks mean the buffer is at its marking threshold: shave the
    /// window and stop the upward probe, but never force a ProbeRtt.
    fn finish_round(&mut self, now: Instant) {
        let total = self.round_acked + self.round_lost;
        let floor = (self.mtu * MIN_WINDOW_PACKETS) as f64;
        let loss_ratio = if total == 0 {
            0.0
        } else {
            self.round_lost as f64 / total as f64
        };
        // Bytes that were on the wire during the round: what is still in
        // flight plus what the round delivered. This stands in for the
        // draft's `RS.tx_in_flight`/`inflight_latest`.
        let pipe = (self.last_inflight + self.round_acked).max(total) as f64;
        let bdp = (self.bdp(now) as f64).max(floor);
        // Loss is only evidence of an oversized inflight when the path also
        // shows a standing queue: isolated random loss on a clean path says
        // nothing about the pipe (measured: unconditional bounds cost 10x
        // throughput on a 3% random-loss path, see the report).
        let min_rtt = self.min_rtt.min(now).unwrap_or(Duration::ZERO);
        let queued = self.srtt.srtt().saturating_sub(min_rtt) >= QUEUE_LOW;
        let probing = self.state == BbrState::Startup
            || (self.state == BbrState::ProbeBw && self.cycle_index == 0);
        if loss_ratio > LOSS_BOUND_THRESHOLD && queued {
            if probing {
                // BBRHandleInflightTooHigh(): uniform-loss interpolation of
                // the inflight at which the loss ratio crossed the threshold
                // (the shape of BBRInflightAtLoss()).
                let at_loss = pipe * LOSS_BOUND_THRESHOLD / loss_ratio;
                let target = bdp.min(self.cwnd as f64);
                let bound = at_loss.max(LOSS_BETA * target).max(floor);
                self.inflight_hi = Some(self.inflight_hi.map_or(bound, |hi| hi.min(bound)));
            }
        } else if self.state == BbrState::ProbeBw
            && let Some(hi) = self.inflight_hi
        {
            let probed = (hi * INFLIGHT_BOUND_PROBE).min(MAX_CWND as f64);
            self.inflight_hi = Some(probed);
        }
        if self.round_ce > 0 {
            // Never below one BDP: the bound keeps the window near the
            // pipe, it does not collapse it on a path whose 2-BDP target
            // always shows some queue.
            let bound = (self.cwnd as f64 * 0.95).max(bdp);
            self.inflight_hi = Some(self.inflight_hi.map_or(bound, |hi| hi.min(bound)));
        } else {
            // One round without marks halves the estimate; below a tenth of
            // a percent it is noise.
            self.ecn_alpha *= 0.5;
            if self.ecn_alpha < 0.001 {
                self.ecn_alpha = 0.0;
            }
        }
        self.round_acked = 0;
        self.round_lost = 0;
        self.round_ce = 0;
    }

    /// The bandwidth-delay product at `now`, bytes.
    fn bdp(&mut self, now: Instant) -> u64 {
        let min_rtt = self.min_rtt.min(now).unwrap_or(Duration::ZERO);
        let max_bw = self.max_bw.max(now).unwrap_or(0.0);
        (min_rtt.as_secs_f64() * max_bw) as u64
    }

    /// Gain of the current state.
    fn gain(&self) -> f64 {
        match self.state {
            BbrState::Startup => STARTUP_GAIN,
            BbrState::Drain => DRAIN_GAIN,
            BbrState::ProbeBw => PROBE_BW_GAIN[self.cycle_index % PROBE_BW_GAIN.len()],
            BbrState::ProbeRtt => 1.0,
        }
    }

    /// Recomputes the window from the BDP and, hysteretically, the rate.
    fn recompute(&mut self, now: Instant) {
        if self.min_rtt.min(now).is_none() && self.max_bw.max(now).is_none() {
            // Nothing measured yet: an early loss or ECN event must not
            // shrink the initial window to the floor before one RTT sample.
            return;
        }
        let min_rtt = self
            .min_rtt
            .min(now)
            .unwrap_or(self.srtt.srtt().max(MIN_RTT));
        let max_bw = self
            .max_bw
            .max(now)
            .unwrap_or(self.config.initial_rate as f64);

        // Delay governor: a standing queue means the rate is already at or
        // above the path's capacity, so probing further only fills buffers.
        // The band between QUEUE_HIGH and QUEUE_LOW is the hysteresis.
        let queue = self.srtt.srtt().saturating_sub(min_rtt);
        if queue >= QUEUE_HIGH {
            self.over_queue = true;
        } else if queue <= QUEUE_LOW {
            self.over_queue = false;
        }

        let bdp = (min_rtt.as_secs_f64() * max_bw).max(self.mtu as f64);
        let floor = self.mtu * MIN_WINDOW_PACKETS;
        // The loss/ECN bounds cap the gain-scaled BDP target; the floor still
        // wins.
        let ceiling = self
            .inflight_hi
            .map_or(MAX_CWND, |hi| (hi as u64).clamp(floor, MAX_CWND));
        let cwnd_gain = match self.state {
            BbrState::ProbeRtt => PROBE_RTT_CWND_GAIN,
            BbrState::ProbeBw if self.cycle_index.is_multiple_of(PROBE_BW_GAIN.len()) => {
                PROBE_UP_CWND_GAIN
            }
            _ => DEFAULT_CWND_GAIN,
        };
        let target_window = if self.state == BbrState::ProbeRtt {
            // The target saved at entry, not the live BDP: min_rtt may have
            // just expired.
            self.probe_rtt_cwnd
                .unwrap_or((cwnd_gain * bdp) as u64)
                .clamp(floor, ceiling)
        } else {
            ((cwnd_gain * bdp) as u64).clamp(floor, ceiling)
        };
        self.cwnd = target_window;

        let mut gain = self.gain();
        if self.over_queue && matches!(self.state, BbrState::Startup | BbrState::ProbeBw) {
            gain = gain.min(PROBE_BW_GAIN[1]);
        }
        // ECN-CE is a queue signal, not a rate signal: stop probing upward
        // (gain above 1) but never pace below the estimated bandwidth.
        if self.ecn_alpha > ECN_THRESHOLD
            && matches!(self.state, BbrState::Startup | BbrState::ProbeBw)
        {
            gain = gain.min(1.0);
        }
        let target = self.config.clamp_rate(max_bw * gain * PACING_MARGIN);
        let relative = target / self.pacing_rate - 1.0;
        if relative.abs() <= RATE_HYSTERESIS {
            // Inside the dead band: forget the candidate, keep the rate.
            self.pending_rate = None;
            self.pending_since = None;
            return;
        }
        if relative > 0.0 && self.state == BbrState::Startup {
            // Startup exists to grow; the dead band must not freeze it at
            // the initial rate while every round's target grows by >10%.
            self.pacing_rate = target;
            self.pending_rate = None;
            self.pending_since = None;
            return;
        }
        // Hold a candidate for half an RTT (bounded) before committing it:
        // a single noisy sample cannot move the rate.
        let hold = (min_rtt / 2).clamp(Duration::from_millis(1), Duration::from_millis(100));
        match (self.pending_rate, self.pending_since) {
            (Some(pending), Some(since))
                if (pending / target - 1.0).abs() <= RATE_HYSTERESIS
                    && now.saturating_duration_since(since) >= hold =>
            {
                self.pacing_rate = target;
                self.pending_rate = None;
                self.pending_since = None;
            }
            (Some(pending), Some(_)) if (pending / target - 1.0).abs() <= RATE_HYSTERESIS => {}
            _ => {
                self.pending_rate = Some(target);
                self.pending_since = Some(now);
            }
        }
    }
}

/// Counters of a [`Pacer`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PacerStats {
    /// Packets accepted for sending.
    pub packets: u64,
    /// Bytes accepted for sending.
    pub bytes: u64,
    /// Total time the pacer asked the caller to wait.
    pub waited: Duration,
    /// Times the pacer asked the caller to wait.
    pub waits: u64,
}

/// Token bucket + BBR-like estimator + clean-path guard: what a send path
/// drives.
#[derive(Debug)]
pub struct Pacer {
    bucket: TokenBucket,
    estimator: BbrEstimator,
    guard: PacingGuard,
    stats: PacerStats,
}

impl Pacer {
    /// Creates a pacer from `config` at `now`.
    pub fn new(config: PacingConfig, now: Instant) -> Self {
        let estimator = BbrEstimator::new(config, now);
        let bucket = TokenBucket::new(estimator.pacing_rate(), config.mtu, now);
        Self {
            bucket,
            estimator,
            guard: PacingGuard::new(config.mode, now),
            stats: PacerStats::default(),
        }
    }

    /// Whether the policy can pace at all.
    pub fn is_enabled(&self) -> bool {
        self.estimator.config.is_enabled()
    }

    /// Whether the guard lets the path pace right now.
    pub fn pacing(&self) -> bool {
        self.guard.pacing()
    }

    /// Schedules `len` bytes at `now`.
    ///
    /// `None` means send now (the tokens were consumed); `Some(wait)` means
    /// sleep `wait` and call again - the wait is finite for any rate above
    /// zero, so a packet never starves. With the clean-path breaker open the
    /// packet is never delayed.
    pub fn on_send(&mut self, len: usize, now: Instant) -> Option<Duration> {
        if !self.guard.pacing() {
            return None;
        }
        let wait = self.bucket.delay(len, now);
        if wait.is_zero() {
            if self.bucket.try_consume(len, now) {
                self.stats.packets = self.stats.packets.saturating_add(1);
                self.stats.bytes = self.stats.bytes.saturating_add(len as u64);
            }
            None
        } else {
            self.stats.waits = self.stats.waits.saturating_add(1);
            self.stats.waited = self.stats.waited.saturating_add(wait);
            Some(wait)
        }
    }

    /// Feeds one delivered chunk back to the rate estimator and the guard.
    pub fn on_ack(&mut self, now: Instant, sent: Instant, bytes: u64, rtt: Duration) {
        self.estimator.on_ack(now, sent, bytes, rtt);
        self.bucket.set_rate(self.estimator.pacing_rate(), now);
        self.guard.observe(now, bytes, 0, Some(rtt));
    }

    /// Feeds one congestion event back to the rate estimator and the guard.
    pub fn on_loss(&mut self, now: Instant, lost_bytes: u64, persistent: bool) {
        self.estimator.on_loss(now, lost_bytes, persistent);
        self.bucket.set_rate(self.estimator.pacing_rate(), now);
        self.guard.observe(now, 0, lost_bytes, None);
    }

    /// Feeds a loss-detection timeout back to the rate estimator.
    pub fn on_timeout(&mut self, now: Instant) {
        self.estimator.on_timeout(now);
        self.bucket.set_rate(self.estimator.pacing_rate(), now);
    }

    /// Current pacing rate, bytes per second.
    pub fn rate(&self) -> u64 {
        self.bucket.rate()
    }

    /// Current congestion window, bytes.
    pub fn cwnd(&self) -> u64 {
        self.estimator.cwnd()
    }

    /// Current controller state.
    pub fn state(&self) -> BbrState {
        self.estimator.state()
    }

    /// Counters since the pacer was created.
    pub fn stats(&self) -> PacerStats {
        self.stats
    }

    /// Snapshot of the estimator.
    pub fn metrics(&mut self, now: Instant) -> BbrMetrics {
        self.estimator.metrics(now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MTU: usize = 1500;

    fn at(ms: u64) -> Instant {
        // One process-wide origin: the module never reads the clock, so tests
        // are deterministic regardless of the wall time.
        static BASE: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
        *BASE.get_or_init(Instant::now) + Duration::from_millis(ms)
    }

    #[test]
    fn config_defaults_to_auto_and_constructors_pick_a_mode() {
        let config = PacingConfig::default();
        assert_eq!(config.mode, PacingMode::Auto);
        assert!(config.is_enabled());
        assert_eq!(PacingConfig::enabled().mode, PacingMode::On);
        assert_eq!(PacingConfig::disabled().mode, PacingMode::Off);
        assert!(!PacingConfig::disabled().is_enabled());
    }

    #[test]
    fn pacing_mode_parses_the_config_spelling() {
        use std::str::FromStr as _;
        assert_eq!(PacingMode::from_str("auto"), Ok(PacingMode::Auto));
        assert_eq!(PacingMode::from_str(" ON "), Ok(PacingMode::On));
        assert_eq!(PacingMode::from_str("off"), Ok(PacingMode::Off));
        assert!(PacingMode::from_str("sometimes").is_err());
        for mode in [PacingMode::Auto, PacingMode::On, PacingMode::Off] {
            assert_eq!(PacingMode::from_str(mode.as_str()), Ok(mode));
            assert_eq!(mode.to_string(), mode.as_str());
        }
    }

    #[test]
    fn bucket_holds_two_mtus_of_burst() {
        let mut bucket = TokenBucket::new(1_000_000, MTU, at(0));
        assert!(bucket.tokens(at(0)) >= 2.0 * MTU as f64);
        // 3 packets cannot leave at once at 10 Mbit/s.
        assert!(bucket.try_consume(MTU, at(0)));
        assert!(bucket.try_consume(MTU, at(0)));
        assert!(!bucket.try_consume(MTU, at(0)));
    }

    #[test]
    fn bucket_delay_matches_the_deficit() {
        let now = at(0);
        let mut bucket = TokenBucket::new(1_000_000, MTU, now); // 1 MB/s
        while bucket.try_consume(MTU, now) {}
        let wait = bucket.delay(MTU, now);
        // At most one MTU is missing, at 1 MB/s that is <= 1.5 ms.
        assert!(wait <= Duration::from_millis(2), "{wait:?}");
        // After waiting, the packet fits.
        assert!(bucket.try_consume(MTU, now + wait));
    }

    #[test]
    fn bucket_refills_with_time() {
        let now = at(0);
        let mut bucket = TokenBucket::new(1_000_000, MTU, now);
        while bucket.try_consume(MTU, now) {}
        assert!(!bucket.try_consume(MTU, now));
        assert!(bucket.try_consume(MTU, now + Duration::from_millis(2)));
    }

    #[test]
    fn bucket_never_starves_at_min_rate() {
        let now = at(0);
        let mut bucket = TokenBucket::new(1, MTU, now); // 1 byte/s floor
        while bucket.try_consume(MTU, now) {}
        assert!(!bucket.try_consume(MTU, now));
        let wait = bucket.delay(MTU, now);
        // Bounded by the burst capacity over the rate, i.e. finite.
        assert!(wait <= Duration::from_secs(3000), "{wait:?}");
        assert!(bucket.try_consume(MTU, now + wait));
    }

    #[test]
    fn bucket_rate_change_is_safe() {
        let now = at(0);
        let mut bucket = TokenBucket::new(1_000_000, MTU, now);
        while bucket.try_consume(MTU, now) {}
        bucket.set_rate(10, now);
        assert_eq!(bucket.rate(), 10);
        let wait = bucket.delay(MTU, now);
        assert!(wait > Duration::ZERO);
        assert!(bucket.try_consume(MTU, now + wait));
    }

    #[test]
    fn bucket_grid_never_starves_and_stays_capped() {
        // Grid oracle over rates, MTUs and lengths: the bucket never holds
        // more than its capacity, and a packet is served after its advertised
        // delay. `delay` is computed in f64 seconds and `Duration` is
        // quantized to nanoseconds, so the exact wait can undershoot by less
        // than one clock tick; the `MIN_RTT` floor of `delay` always covers
        // that, which is what the second bound asserts (a larger residual
        // would mean a real starvation bug, not rounding).
        let mut rate = 1u64;
        while rate <= 1_000_000_000 {
            for mtu in [1usize, 64, 1500, 65535] {
                let mut bucket = TokenBucket::new(rate, mtu, at(0));
                let mut now = at(0);
                for step in 0..60usize {
                    let len = (step * 7919) % (mtu + 100) + 1;
                    let wait = bucket.delay(len, now);
                    if !wait.is_zero() {
                        now += wait;
                    }
                    if !bucket.try_consume(len, now) {
                        let extra = bucket.delay(len, now);
                        assert!(!extra.is_zero() && extra <= MIN_RTT, "{extra:?}");
                        now += extra;
                        assert!(
                            bucket.try_consume(len, now),
                            "rate {rate} mtu {mtu} len {len} still refused"
                        );
                    }
                    assert!(
                        bucket.tokens(now) <= bucket.capacity + 1e-6,
                        "rate {rate}: tokens above capacity"
                    );
                    now += Duration::from_micros((step as u64 * 13) % 1000);
                }
            }
            rate *= 7;
        }
    }

    #[test]
    fn ewma_follows_samples_and_reports_jitter() {
        let mut rtt = EwmaRtt::default();
        assert!(!rtt.is_initialized());
        assert_eq!(
            rtt.sample(Duration::from_millis(100)),
            Duration::from_millis(100)
        );
        let smoothed = rtt.sample(Duration::from_millis(200));
        assert!(smoothed > Duration::from_millis(100));
        assert!(smoothed < Duration::from_millis(200));
        assert!(rtt.jitter() > Duration::ZERO);
    }

    #[test]
    fn min_filter_expires_and_rescans() {
        let mut filter = MinRttFilter::new(Duration::from_secs(10));
        filter.sample(at(0), Duration::from_millis(50));
        filter.sample(at(100), Duration::from_millis(10));
        filter.sample(at(200), Duration::from_millis(80));
        assert_eq!(filter.min(at(300)), Some(Duration::from_millis(10)));
        // Still inside the window at exactly 10 s.
        assert_eq!(filter.min(at(10_100)), Some(Duration::from_millis(10)));
        // The 10 ms and 50 ms samples left the window; 80 ms remains.
        assert_eq!(filter.min(at(10_150)), Some(Duration::from_millis(80)));
        assert!(!filter.is_empty(at(10_150)));
        assert!(filter.is_empty(at(30_000)));
        assert_eq!(filter.min(at(30_000)), None);
    }

    #[test]
    fn min_filter_survives_zero_and_huge_rtt() {
        let mut filter = MinRttFilter::new(Duration::from_secs(10));
        filter.sample(at(0), Duration::ZERO);
        assert_eq!(filter.min(at(0)), Some(MIN_RTT));
        filter.sample(at(1), Duration::from_secs(3600));
        assert_eq!(filter.min(at(1)), Some(MIN_RTT));
        assert!(filter.min(at(1)).unwrap() <= MAX_RTT);
    }

    #[test]
    fn max_bw_filter_keeps_the_peak_until_it_expires() {
        let mut filter = MaxBandwidthFilter::new(Duration::from_secs(2));
        filter.sample(at(0), 1_000_000.0);
        filter.sample(at(100), 500_000.0);
        assert_eq!(filter.max(at(200)), Some(1_000_000.0));
        assert_eq!(filter.max(at(2_100)), Some(500_000.0));
        assert_eq!(filter.max(at(5_000)), None);
    }

    #[test]
    fn max_bw_filter_ignores_invalid_samples() {
        let mut filter = MaxBandwidthFilter::new(Duration::from_secs(2));
        filter.sample(at(0), f64::NAN);
        filter.sample(at(0), f64::INFINITY);
        filter.sample(at(0), -5.0);
        filter.sample(at(0), 0.0);
        assert_eq!(filter.max(at(0)), None);
    }

    #[test]
    fn rate_sampler_measures_a_pipe_not_a_packet() {
        let mut sampler = RateSampler::default();
        // Ten packets delivered in one ACK batch at t=0: no interval yet.
        for _ in 0..10 {
            assert_eq!(sampler.sample(at(0), 1200, Duration::from_micros(1)), None);
        }
        // The next ACK one millisecond later closes the interval: eleven
        // packets over 1 ms, not one packet over one RTT.
        let sample = sampler
            .sample(at(1), 1200, Duration::from_micros(1))
            .expect("sample");
        assert!(sample > 10_000_000.0, "{sample}");
        assert!(sample < 20_000_000.0, "{sample}");
    }

    #[test]
    fn estimator_starts_in_startup_with_a_window() {
        let estimator = BbrEstimator::new(PacingConfig::enabled(), at(0));
        assert_eq!(estimator.state(), BbrState::Startup);
        assert_eq!(estimator.cwnd(), MTU as u64 * INITIAL_WINDOW_PACKETS);
        assert!(estimator.pacing_rate() > 0);
    }

    #[test]
    fn estimator_grows_the_rate_with_bandwidth() {
        let mut estimator = BbrEstimator::new(PacingConfig::enabled(), at(0));
        let start = estimator.pacing_rate();
        // 12 KB acknowledged every 2 ms = 6 MB/s, above the 1.25 MB/s start.
        for step in 0..40 {
            let now = at(step * 2);
            estimator.on_ack(now, now, 12_000, Duration::from_millis(10));
        }
        assert!(
            estimator.pacing_rate() > start,
            "{} -> {}",
            start,
            estimator.pacing_rate()
        );
    }

    #[test]
    fn estimator_bdp_and_window_are_two_bdp() {
        let mut estimator = BbrEstimator::new(PacingConfig::enabled(), at(0));
        let mut now = at(0);
        // 100 ms RTT, 1 MB/s delivered.
        for step in 0..30 {
            let sent = now;
            now = at(100 + step * 100);
            estimator.on_ack(now, sent, 100_000, Duration::from_millis(100));
        }
        let metrics = estimator.metrics(now);
        assert!(metrics.min_rtt >= Duration::from_millis(100));
        let bdp = metrics.min_rtt.as_secs_f64() * metrics.max_bw;
        assert!((metrics.bdp as f64 - bdp).abs() < 2.0);
        assert!(
            metrics.cwnd >= (2.0 * bdp) as u64
                || metrics.cwnd == estimator.mtu() * MIN_WINDOW_PACKETS
        );
    }

    #[test]
    fn estimator_hysteresis_damps_small_changes() {
        let mut estimator = BbrEstimator::new(PacingConfig::enabled(), at(0));
        let mut now = at(0);
        // Alternate between two rates within 10%: the committed rate must
        // not follow every sample.
        let mut changes = 0;
        let mut last = estimator.pacing_rate();
        for step in 0..200 {
            let sent = now;
            now = at(step * 10);
            let bytes = if step % 2 == 0 { 10_000 } else { 10_500 };
            estimator.on_ack(now, sent, bytes, Duration::from_millis(10));
            if estimator.pacing_rate() != last {
                changes += 1;
                last = estimator.pacing_rate();
            }
        }
        assert!(changes <= 20, "{changes} rate changes in 200 samples");
    }

    #[test]
    fn estimator_accepts_large_changes() {
        let mut estimator = BbrEstimator::new(PacingConfig::enabled(), at(0));
        let mut now = at(0);
        let start = estimator.pacing_rate();
        for step in 0..50 {
            let sent = now;
            now = at(step * 10);
            estimator.on_ack(now, sent, 100_000, Duration::from_millis(10));
        }
        assert!(
            estimator.pacing_rate() > start * 2,
            "{} -> {}",
            start,
            estimator.pacing_rate()
        );
    }

    #[test]
    fn loss_does_not_collapse_the_rate() {
        let mut estimator = BbrEstimator::new(PacingConfig::enabled(), at(0));
        let mut now = at(0);
        for step in 0..30 {
            let sent = now;
            now = at(step * 10);
            estimator.on_ack(now, sent, 50_000, Duration::from_millis(10));
        }
        let before = estimator.pacing_rate();
        for _ in 0..10 {
            estimator.on_loss(now, MTU as u64, false);
        }
        assert!(
            estimator.pacing_rate() >= before / 2,
            "{} -> {}",
            before,
            estimator.pacing_rate()
        );
        // Persistent loss only re-measures the floor.
        estimator.on_loss(now, MTU as u64, true);
        assert_eq!(estimator.state(), BbrState::ProbeRtt);
    }

    #[test]
    fn timeout_pins_the_window() {
        let mut estimator = BbrEstimator::new(PacingConfig::enabled(), at(0));
        estimator.on_timeout(at(10));
        assert_eq!(estimator.state(), BbrState::ProbeRtt);
        assert_eq!(estimator.cwnd(), estimator.mtu() * MIN_WINDOW_PACKETS);
    }

    #[test]
    fn huge_rtt_does_not_overflow_or_stall() {
        let mut estimator = BbrEstimator::new(PacingConfig::enabled(), at(0));
        estimator.on_ack(at(1), at(0), 1, Duration::from_secs(10_000));
        let metrics = estimator.metrics(at(1));
        assert!(metrics.min_rtt <= MAX_RTT);
        assert!(metrics.pacing_rate.is_finite());
        assert!(metrics.cwnd > 0);
    }

    #[test]
    fn zero_rtt_sample_is_clamped() {
        let mut estimator = BbrEstimator::new(PacingConfig::enabled(), at(0));
        estimator.on_ack(at(0), at(0), 1500, Duration::ZERO);
        let metrics = estimator.metrics(at(0));
        assert_eq!(metrics.min_rtt, MIN_RTT);
        assert!(metrics.pacing_rate.is_finite() && metrics.pacing_rate > 0.0);
    }

    #[test]
    fn pacer_never_starves() {
        let now = at(0);
        let mut pacer = Pacer::new(PacingConfig::enabled().with_initial_rate(1), now);
        let mut clock = now;
        for _ in 0..10 {
            let mut waits = 0;
            while let Some(wait) = pacer.on_send(1500, clock) {
                clock += wait;
                waits += 1;
                assert!(waits < 1000, "pacer starved");
            }
        }
        assert!(pacer.stats().packets >= 10);
    }

    #[test]
    fn pacer_rate_is_stable_under_steady_feedback() {
        let now = at(0);
        let mut pacer = Pacer::new(PacingConfig::enabled(), now);
        let mut clock = now;
        let mut rates = Vec::new();
        for step in 0..500 {
            let sent = clock;
            clock = at(step);
            pacer.on_ack(clock, sent, 20_000, Duration::from_millis(10));
            rates.push(pacer.rate());
        }
        let last = &rates[rates.len() / 2..];
        let min = *last.iter().min().unwrap();
        let max = *last.iter().max().unwrap();
        assert!(max <= min * 2, "rate oscillates {min}..{max}");
    }

    #[test]
    fn pacer_disabled_flag_is_visible() {
        assert!(!Pacer::new(PacingConfig::disabled(), at(0)).is_enabled());
        assert!(Pacer::new(PacingConfig::enabled(), at(0)).is_enabled());
        assert!(Pacer::new(PacingConfig::default(), at(0)).is_enabled());
    }

    #[test]
    fn metrics_before_any_sample_are_finite() {
        let mut estimator = BbrEstimator::new(PacingConfig::enabled(), at(0));
        let metrics = estimator.metrics(at(0));
        assert_eq!(metrics.min_rtt, Duration::ZERO);
        assert_eq!(metrics.max_bw, 0.0);
        assert!(metrics.pacing_rate > 0.0);
        assert!(metrics.cwnd > 0);
    }

    /// Feeds one full guard window at `rate` bytes per second and 1 ms RTT
    /// (lossless), and returns the clock at its end.
    fn feed_window(guard: &mut PacingGuard, start: Instant, rate: f64) -> Instant {
        let delivered = (rate * GUARD_WINDOW.as_secs_f64()) as u64;
        let mut now = start;
        for _ in 0..10 {
            now += GUARD_WINDOW / 10;
            guard.observe(now, delivered / 10, 0, Some(Duration::from_millis(1)));
        }
        now
    }

    /// Same window shape through a [`Pacer`]'s ACK path.
    fn feed_pacer_window(pacer: &mut Pacer, start: Instant, rate: f64) -> Instant {
        let delivered = (rate * GUARD_WINDOW.as_secs_f64()) as u64;
        let mut now = start;
        for _ in 0..10 {
            now += GUARD_WINDOW / 10;
            pacer.on_ack(now, now, delivered / 10, Duration::from_millis(1));
        }
        now
    }

    #[test]
    fn guard_on_and_off_ignore_the_path() {
        let mut on = PacingGuard::new(PacingMode::On, at(0));
        let mut off = PacingGuard::new(PacingMode::Off, at(0));
        let mut now = at(0);
        for _ in 0..5 {
            now = feed_window(&mut on, now, 1_000_000.0);
            now = feed_window(&mut off, now, 1_000_000.0);
            assert!(on.pacing());
            assert!(!off.pacing());
        }
        // Neither mode opens a breaker.
        assert!(!on.breaker_open(now));
        assert!(!off.breaker_open(now));
    }

    #[test]
    fn guard_forces_pacing_above_40ms_rtt() {
        let mut guard = PacingGuard::new(PacingMode::Auto, at(0));
        guard.observe(at(1), 10_000, 0, Some(Duration::from_millis(50)));
        assert!(guard.pacing());
        // A path with a long RTT does not open the clean-path breaker.
        let now = feed_window(&mut guard, at(1), 10_000.0);
        assert!(guard.pacing());
        assert!(!guard.breaker_open(now));
    }

    #[test]
    fn guard_forces_pacing_above_half_percent_loss() {
        let mut guard = PacingGuard::new(PacingMode::Auto, at(0));
        // 100 lost of 10 100 total is ~1%, above the 0.5% threshold.
        guard.observe(at(1), 10_000, 100, Some(Duration::from_millis(1)));
        assert!(guard.pacing());
        // 10 of 10 010 is ~0.1%: not forced, the guard stays in its
        // baseline window.
        let mut low = PacingGuard::new(PacingMode::Auto, at(0));
        low.observe(at(1), 10_000, 10, Some(Duration::from_millis(1)));
        assert!(!low.pacing());
    }

    #[test]
    fn guard_keeps_pacing_when_clean_throughput_holds() {
        let mut guard = PacingGuard::new(PacingMode::Auto, at(0));
        assert!(!guard.pacing(), "auto starts with a baseline window");
        let mut now = feed_window(&mut guard, at(0), 100_000_000.0);
        assert!(guard.pacing(), "pacing starts after the baseline");
        now = feed_window(&mut guard, now, 100_000_000.0); // warmup
        now = feed_window(&mut guard, now, 100_000_000.0); // compared, holds
        assert!(guard.pacing());
        assert!(!guard.breaker_open(now));
    }

    #[test]
    fn guard_opens_the_breaker_after_two_regressed_windows() {
        let mut guard = PacingGuard::new(PacingMode::Auto, at(0));
        let mut now = feed_window(&mut guard, at(0), 100_000_000.0); // baseline
        assert!(guard.pacing());
        now = feed_window(&mut guard, now, 100_000_000.0); // warmup
        now = feed_window(&mut guard, now, 90_000_000.0); // 10% below: one
        assert!(guard.pacing());
        assert!(!guard.breaker_open(now));
        now = feed_window(&mut guard, now, 90_000_000.0); // two: open
        assert!(!guard.pacing());
        assert!(guard.breaker_open(now));
        // While open, the unpaced windows refresh the baseline and keep it
        // closed.
        now = feed_window(&mut guard, now, 90_000_000.0);
        assert!(!guard.pacing());
        // After BREAKER_HOLD the guard re-enables pacing.
        while guard.breaker_open(now) {
            now = feed_window(&mut guard, now, 90_000_000.0);
        }
        assert!(guard.pacing());
    }

    #[test]
    fn guard_reanchors_after_a_long_idle_instead_of_walking_it() {
        let mut guard = PacingGuard::new(PacingMode::Auto, at(0));
        let mut now = feed_window(&mut guard, at(0), 100_000_000.0); // baseline
        now = feed_window(&mut guard, now, 100_000_000.0); // warmup
        now = feed_window(&mut guard, now, 100_000_000.0); // compared, holds
        assert!(guard.pacing());
        let baseline = guard.baseline;
        let regressed = guard.regressed;

        // An hour later one lonely ACK: O(1), the idle window is dropped
        // rather than counted as a throughput regression.
        let after = now + Duration::from_secs(3600);
        guard.observe(after, 1_000, 0, Some(Duration::from_millis(1)));
        assert_eq!(guard.window_start, after, "the window re-anchors at now");
        assert_eq!(guard.delivered, 0, "the idle window is dropped");
        assert_eq!(guard.regressed, regressed, "idle is not a regression");
        assert_eq!(guard.baseline, baseline);
        assert!(
            !guard.breaker_open(after),
            "a long idle must not open the breaker"
        );
        assert!(guard.warmup, "the first window after idle is not compared");
    }

    #[test]
    fn guard_loss_closes_the_breaker() {
        let mut guard = PacingGuard::new(PacingMode::Auto, at(0));
        let mut now = feed_window(&mut guard, at(0), 100_000_000.0);
        now = feed_window(&mut guard, now, 100_000_000.0);
        now = feed_window(&mut guard, now, 90_000_000.0);
        now = feed_window(&mut guard, now, 90_000_000.0);
        assert!(guard.breaker_open(now));
        // A lossy sample makes pacing mandatory again immediately.
        guard.observe(now, 0, 10_000, None);
        assert!(guard.pacing());
        assert!(!guard.breaker_open(now));
    }

    #[test]
    fn guard_mid_rtt_turns_pacing_on() {
        let mut guard = PacingGuard::new(PacingMode::Auto, at(0));
        assert!(!guard.pacing());
        let mut now = at(0);
        for _ in 0..10 {
            now += GUARD_WINDOW / 10;
            guard.observe(now, 10_000, 0, Some(Duration::from_millis(10)));
        }
        assert!(
            guard.pacing(),
            "a 10 ms path is not clean: pacing is the safe state"
        );
    }

    #[test]
    fn guard_starts_auto_paced_on_a_lossy_path() {
        let mut guard = PacingGuard::new(PacingMode::Auto, at(0));
        // The very first sample has 1% loss: no baseline window is spent.
        guard.observe(at(1), 10_000, 100, Some(Duration::from_millis(50)));
        assert!(guard.pacing());
    }

    /// Feeds `count` rounds of ACKs, `bytes` per round, and returns the clock
    /// after them.
    fn feed_rounds(
        estimator: &mut BbrEstimator,
        start_ms: u64,
        rtt_ms: u64,
        bytes: u64,
        count: u32,
    ) -> u64 {
        // Several ACKs per round, like a real ACK stream: the rate hysteresis
        // needs more than one sample inside the hold time to commit.
        const ACKS: u32 = 5;
        let mut t = start_ms;
        for _ in 0..count {
            for _ in 0..ACKS {
                t += rtt_ms / u64::from(ACKS);
                estimator.on_ack(
                    at(t),
                    at(t.saturating_sub(rtt_ms)),
                    bytes / u64::from(ACKS),
                    Duration::from_millis(rtt_ms),
                );
            }
        }
        t
    }

    #[test]
    fn estimator_converges_to_the_delivery_rate_in_two_rounds() {
        let mut estimator = BbrEstimator::new(PacingConfig::enabled(), at(0));
        // 50 ms RTT, 150 KB per RTT = 3 MB/s.
        feed_rounds(&mut estimator, 0, 50, 150_000, 3);
        let metrics = estimator.metrics(at(150));
        assert!(
            metrics.max_bw >= 2_700_000.0,
            "max_bw {} after 3 rounds",
            metrics.max_bw
        );
        // The window follows the BDP, not the losses.
        assert!(metrics.cwnd >= (metrics.min_rtt.as_secs_f64() * 2_700_000.0) as u64);
    }

    #[test]
    fn one_percent_loss_does_not_lower_the_window_bound() {
        let mut estimator = BbrEstimator::new(PacingConfig::enabled(), at(0));
        let mut t = feed_rounds(&mut estimator, 0, 50, 150_000, 5);
        let rate = estimator.pacing_rate();
        let cwnd = estimator.cwnd();
        // A round with 1% loss (1500 of 151_500) and no queue. Below
        // BBR.LossThresh = 2%, so the bound does not react.
        estimator.on_ack(at(t + 50), at(t), 150_000, Duration::from_millis(50));
        estimator.on_loss(at(t + 50), 1_500, false);
        assert_eq!(estimator.pacing_rate(), rate, "loss must not cut the rate");
        t += 50;
        feed_rounds(&mut estimator, t, 50, 150_000, 2);
        assert_eq!(estimator.inflight_hi(), None, "random loss is not a bound");
        assert!(estimator.cwnd() >= cwnd / 2, "window kept");
    }

    #[test]
    fn startup_loss_exit_keeps_the_quarter_of_window_rule() {
        let mut estimator = BbrEstimator::new(PacingConfig::enabled(), at(0));
        assert_eq!(estimator.state(), BbrState::Startup);
        // 3% loss does not end Startup: the BBRv3 2% high-loss exit also
        // requires a full recovery round and six discontiguous lost ranges,
        // which this round model does not track (see the report).
        estimator.on_loss(at(1), 3_000, false);
        assert_eq!(estimator.state(), BbrState::Startup);
        // A round losing more than a quarter of the window does.
        estimator.on_loss(at(2), estimator.cwnd() / 4 + 1, false);
        assert_eq!(estimator.state(), BbrState::Drain);
    }

    /// One round of ACKs inside the current ProbeBw slot, then closes it.
    /// `rtt_ms` above the earlier minimum is what creates a standing queue.
    fn feed_one_round(
        estimator: &mut BbrEstimator,
        start_ms: u64,
        acked: u64,
        lost: u64,
        rtt_ms: u64,
    ) {
        for step in 0..5 {
            estimator.on_ack(
                at(start_ms + step * 10),
                at(start_ms + step * 10 - rtt_ms),
                acked / 5,
                Duration::from_millis(rtt_ms),
            );
        }
        if lost > 0 {
            estimator.on_loss(at(start_ms + 45), lost, false);
        }
        // The ACK that crosses the round boundary closes the round.
        estimator.on_ack(
            at(start_ms + 50),
            at(start_ms),
            0,
            Duration::from_millis(rtt_ms),
        );
    }

    #[test]
    fn loss_while_probing_lowers_the_long_term_bound() {
        let mut estimator = BbrEstimator::new(PacingConfig::enabled(), at(0));
        let mut t = feed_rounds(&mut estimator, 0, 50, 150_000, 6);
        // Force the next round into the bandwidth-probing slot (gain 1.25).
        estimator.cycle_index = 0;
        estimator.cycle_start = at(t);
        estimator.round_start = at(t);
        // ~3.8% loss with 40 ms of queue over the 50 ms minimum.
        feed_one_round(&mut estimator, t, 100_000, 4_000, 90);
        let bound = estimator
            .inflight_hi()
            .expect("probing loss bounds inflight");
        assert!(bound >= estimator.mtu() * MIN_WINDOW_PACKETS);
        // Clean probing rounds probe the bound back up.
        for _ in 0..3 {
            t += 50;
            estimator.cycle_index = 0;
            estimator.cycle_start = at(t);
            estimator.round_start = at(t);
            feed_one_round(&mut estimator, t, 20_000, 0, 50);
        }
        assert!(estimator.inflight_hi().unwrap() > bound, "bound recovers");
    }

    #[test]
    fn loss_while_cruising_keeps_the_rate_and_the_window() {
        let mut estimator = BbrEstimator::new(PacingConfig::enabled(), at(0));
        let t = feed_rounds(&mut estimator, 0, 50, 150_000, 6);
        let max_bw = estimator.metrics(at(t)).max_bw;
        let rate = estimator.pacing_rate();
        // A lossy round in a non-probing slot (gain 1.0).
        estimator.cycle_index = 3;
        estimator.cycle_start = at(t);
        estimator.round_start = at(t);
        feed_one_round(&mut estimator, t, 100_000, 4_000, 90);
        assert_eq!(
            estimator.inflight_hi(),
            None,
            "no long-term bound off-probe"
        );
        assert!(
            estimator.metrics(at(t + 50)).max_bw >= max_bw,
            "max_bw is never reduced by loss"
        );
        assert_eq!(
            estimator.pacing_rate(),
            rate,
            "the rate is not a loss signal"
        );
    }

    #[test]
    fn ecn_caps_the_window_without_cutting_the_rate() {
        let mut estimator = BbrEstimator::new(PacingConfig::enabled(), at(0));
        let mut t = feed_rounds(&mut estimator, 0, 50, 150_000, 5);
        let rate = estimator.pacing_rate();
        let state = estimator.state();
        for _ in 0..4 {
            estimator.on_ecn(at(t));
        }
        assert_eq!(estimator.pacing_rate(), rate, "ECN is not a rate signal");
        assert_eq!(estimator.state(), state, "ECN is not a timeout");
        assert!(estimator.ecn_alpha() > ECN_THRESHOLD);
        t += 50;
        estimator.on_ack(at(t), at(t - 50), 150_000, Duration::from_millis(50));
        // A CE-marked round caps the window at about the current one.
        let capped = estimator.cwnd();
        assert!(capped >= estimator.mtu() * MIN_WINDOW_PACKETS);
        // No marks for several rounds: the ratio decays to zero.
        feed_rounds(&mut estimator, t, 50, 150_000, 16);
        assert_eq!(estimator.ecn_alpha(), 0.0);
    }

    #[test]
    fn timeout_holds_the_rate_and_backs_off_the_probe() {
        let mut estimator = BbrEstimator::new(PacingConfig::enabled(), at(0));
        let t = feed_rounds(&mut estimator, 0, 50, 150_000, 5);
        let rate = estimator.pacing_rate();
        estimator.on_timeout(at(t + 1));
        assert_eq!(estimator.state(), BbrState::ProbeRtt);
        assert_eq!(estimator.pacing_rate(), rate, "PTO must not halve the rate");
        // ProbeRTT drains to half the BDP measured before the pin (floored at
        // MinPipeCwnd), not to the pipelining floor (§5.6.4.5).
        let bdp = estimator.metrics(at(t + 1)).bdp;
        let expected = (bdp / 2).max(estimator.mtu() * MIN_WINDOW_PACKETS);
        assert_eq!(estimator.cwnd(), expected);
        let first = estimator.probe_rtt_until.expect("pin");
        // A second timeout neither extends the pin nor cuts the rate.
        estimator.on_timeout(at(t + 2));
        assert_eq!(estimator.probe_rtt_until, Some(first));
        assert_eq!(estimator.pacing_rate(), rate);
        // After the pin the controller returns to ProbeBw and the window
        // recovers to the BDP in one round.
        let mut now = (first - at(0)).as_millis() as u64 + 1;
        now = feed_rounds(&mut estimator, now, 50, 150_000, 2);
        assert_eq!(estimator.state(), BbrState::ProbeBw);
        let _ = now;
        assert!(estimator.cwnd() > estimator.mtu() * MIN_WINDOW_PACKETS);
    }

    #[test]
    fn probe_rtt_starts_at_most_once_per_interval() {
        let mut estimator = BbrEstimator::new(PacingConfig::enabled(), at(0));
        // A steady 50 ms pipe, no queue, no loss: the min RTT never improves,
        // so the interval is the only thing that can keep the probe away.
        let mut t = feed_rounds(&mut estimator, 0, 50, 150_000, 5);
        let mut starts = Vec::new();
        let mut in_probe = estimator.state() == BbrState::ProbeRtt;
        if in_probe {
            starts.push(estimator.last_probe_rtt);
        }
        // 60 s of rounds: six intervals.
        for _ in 0..1200 {
            t = feed_rounds(&mut estimator, t, 50, 150_000, 1);
            let probe = estimator.state() == BbrState::ProbeRtt;
            if probe && !in_probe {
                starts.push(estimator.last_probe_rtt);
            }
            in_probe = probe;
        }
        assert!(
            starts.len() >= 5,
            "the probe must still run: {} starts",
            starts.len()
        );
        for pair in starts.windows(2) {
            let gap = pair[1].saturating_duration_since(pair[0]);
            assert!(
                gap >= PROBE_RTT_INTERVAL,
                "ProbeRtt re-entered after {gap:?}"
            );
        }
    }

    #[test]
    fn idle_restart_relearns_the_rate_in_two_rounds() {
        let mut estimator = BbrEstimator::new(PacingConfig::enabled(), at(0));
        let mut t = feed_rounds(&mut estimator, 0, 50, 50_000, 5);
        // Idle: the app had nothing to send, then comes back with more
        // bandwidth available.
        estimator.on_app_limited(at(t + 1_000));
        t += 1_000;
        feed_rounds(&mut estimator, t, 50, 200_000, 2);
        let metrics = estimator.metrics(at(t + 100));
        assert!(
            metrics.max_bw >= 3_600_000.0,
            "max_bw {} after restart",
            metrics.max_bw
        );
        assert_eq!(metrics.state, BbrState::ProbeBw);
        assert!(estimator.pacing_rate() >= 2_800_000);
    }

    #[test]
    fn pacer_exposes_the_breaker_decision() {
        let mut pacer = Pacer::new(PacingConfig::default(), at(0));
        assert!(!pacer.pacing(), "auto starts with a baseline window");
        let mut now = feed_pacer_window(&mut pacer, at(0), 100_000.0);
        assert!(pacer.pacing());
        now = feed_pacer_window(&mut pacer, now, 100_000.0); // warmup
        now = feed_pacer_window(&mut pacer, now, 90_000.0);
        now = feed_pacer_window(&mut pacer, now, 90_000.0);
        assert!(!pacer.pacing());
        assert!(pacer.guard.breaker_open(now));
    }

    #[test]
    fn gains_match_the_documented_model() {
        // draft-ietf-ccwg-bbr-07 §5.6.1 summary table, except the two
        // documented differences (fixed eight-slot cycle; DOWN gain).
        assert_eq!(STARTUP_GAIN, 2.77, "StartupPacingGain = 4*ln(2)");
        assert_eq!(DRAIN_GAIN, 0.5, "DrainPacingGain");
        assert_eq!(PROBE_BW_GAIN[0], 1.25, "ProbeBW_UP pacing gain");
        // The draft uses 0.90 in a DOWN phase that ends when the queue is
        // drained; this fixed cycle spends one RTT there, where 0.75 measured
        // a smaller queue at the same throughput (docs/bench/bbr-draft-align.md).
        assert_eq!(PROBE_BW_GAIN[1], 0.75, "ProbeBW_DOWN pacing gain");
        assert!(
            PROBE_BW_GAIN[2..].iter().all(|gain| *gain == 1.0),
            "ProbeBW_CRUISE/REFILL pacing gain"
        );
        assert_eq!(PROBE_UP_CWND_GAIN, 2.25, "ProbeBW_UP cwnd gain");
        assert_eq!(DEFAULT_CWND_GAIN, 2.0, "DefaultCwndGain");
        assert_eq!(PROBE_RTT_CWND_GAIN, 0.5, "ProbeRTTCwndGain");
        assert_eq!(PACING_MARGIN, 0.99, "PacingMarginPercent = 1%");
    }

    #[test]
    fn pacing_margin_and_startup_gain_scale_the_model_rate() {
        let mut estimator = BbrEstimator::new(PacingConfig::enabled(), at(0));
        // 100 KB every 10 ms = 10 MB/s; the first ACK only opens the
        // interval, the second one produces the rate sample.
        estimator.on_ack(at(0), at(0), 100_000, Duration::from_millis(10));
        estimator.on_ack(at(10), at(0), 100_000, Duration::from_millis(10));
        assert_eq!(estimator.state(), BbrState::Startup);
        let expected = 10_000_000.0 * STARTUP_GAIN * PACING_MARGIN;
        let rate = estimator.pacing_rate() as f64;
        assert!((rate - expected).abs() <= 2.0, "{rate} vs {expected}");
    }

    #[test]
    fn probe_bw_up_and_cruise_cwnd_gains_match_the_draft() {
        let mut estimator = BbrEstimator::new(PacingConfig::enabled(), at(0));
        feed_rounds(&mut estimator, 0, 50, 150_000, 6);
        estimator.state = BbrState::ProbeBw;
        estimator.cycle_index = 0; // ProbeBW_UP
        estimator.recompute(at(0));
        let bdp = estimator.bdp(at(0)) as f64;
        assert_eq!(estimator.cwnd(), (PROBE_UP_CWND_GAIN * bdp) as u64);
        estimator.cycle_index = 2; // ProbeBW_CRUISE
        estimator.recompute(at(0));
        assert_eq!(estimator.cwnd(), (DEFAULT_CWND_GAIN * bdp) as u64);
    }

    #[test]
    fn probe_rtt_waits_for_one_round_trip_after_the_timer() {
        let mut estimator = BbrEstimator::new(PacingConfig::enabled(), at(0));
        // A 500 ms path: one round is longer than the 200 ms ProbeRTT timer.
        estimator.on_ack(at(500), at(0), 10_000, Duration::from_millis(500));
        estimator.on_timeout(at(600));
        assert_eq!(estimator.state(), BbrState::ProbeRtt);
        // The 200 ms timer is done but the round is not: stay pinned.
        estimator.on_ack(at(801), at(301), 1_000, Duration::from_millis(500));
        assert_eq!(estimator.state(), BbrState::ProbeRtt);
        // One round after entry: leave.
        estimator.on_ack(at(1101), at(601), 1_000, Duration::from_millis(500));
        assert_eq!(estimator.state(), BbrState::ProbeBw);
    }
}
