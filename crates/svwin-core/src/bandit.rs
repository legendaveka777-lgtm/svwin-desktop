//! Thompson-sampling server selector for auto mode.
//!
//! The current auto mode measures every server again on each connect
//! attempt and ranks the fresh numbers: it keeps no memory of past
//! outcomes, so one noisy probe (a congested link, a slow handshake) can
//! send the tunnel to a worse server, and a cold server is never tried
//! again once it loses one round. This module keeps a Beta posterior per
//! server instead and picks by sampling it (Thompson sampling), which
//! balances exploiting the known-good servers against exploring the rest
//! with regret that grows as `O(sqrt(T))` on a stationary bandit.
//!
//! # Model
//!
//! Every server is an arm with `Beta(alpha, beta)`, starting from the
//! uniform `Beta(1, 1)` prior. One attempt adds a fractional reward
//! `r in [0, 1]` to `alpha` and `1 - r` to `beta`:
//!
//! - a failed attempt (no connection, timeout, error) is `r = 0`;
//! - a successful attempt is `r = 0.5 + 0.5 * q`, where `q` blends the
//!   measured throughput (`ln(1 + mbps) / ln(1 + ref)`, capped at 1) and
//!   latency (`1 - rtt / ref`, capped at [0, 1]) with
//!   [`BanditConfig::speed_weight`] / [`BanditConfig::latency_weight`].
//!   A success without measurements is the neutral `r = 0.5`.
//!
//! # Non-stationarity
//!
//! Mobile networks change: an old outcome must not outweigh the last
//! twenty. Each update first decays the arm towards the prior,
//! `alpha <- prior + gamma * (alpha - prior)` (same for `beta`), so with
//! `gamma = 0.98` the effective memory is `1 / (1 - gamma) = 50`
//! outcomes, and the total pseudo-count is additionally capped at
//! [`BanditConfig::window`] (`50`). Both mechanisms are independent: the
//! cap bounds a burst of identical outcomes, the decay forgets them over
//! time.
//!
//! # Exploration
//!
//! Thompson sampling already explores, but with a sharp posterior it can
//! starve an arm for a long time. With probability
//! [`BanditConfig::exploration`] (`0.10`) [`ServerBandit::rank`] moves a
//! uniformly random key to the front regardless of its posterior.
//!
//! # Live feedback and cooldown
//!
//! Probes are not the only evidence: the running tunnel knows when a dial or
//! probe through a server fails. [`ServerBandit::record_live_failure`] adds
//! that failure to the posterior, drops the speed memory and puts the arm
//! into an exponential cooldown (60 s, doubled per consecutive failure,
//! capped at 30 min) during which [`ServerBandit::available_top`] skips it.
//! The cooldown expires: the server is re-checked, and a success clears it
//! ([`ServerBandit::record_live_success`]) - never a permanent ban. Only
//! failures the server can be blamed for count: a network outage or a
//! client/configuration error is not evidence about the server.
//!
//! # Persistence
//!
//! [`ServerBandit::save`] writes the arms as JSON (`0600` on Unix,
//! atomic replace through a temporary file); [`ServerBandit::load`]
//! ignores a missing or corrupt file, because a cache must never break a
//! connect attempt.

use std::collections::BTreeMap;
use std::io;
use std::path::Path;
use std::time::Duration;

use serde_json::{Value, json};

/// Version of the persisted state document.
///
/// `1` covers documents from before the per-arm speed memory: its fields are
/// optional, so an old file loads (the speed memory starts empty) and an old
/// binary ignores the new fields.
pub const BANDIT_STATE_VERSION: u64 = 1;

/// Hyper-parameters of the selector.
///
/// [`Default`] is the tuned configuration: uniform `Beta(1, 1)` prior,
/// `gamma = 0.98` decay (effective window 50), hard window 50, 10%
/// forced exploration.
#[derive(Debug, Clone, PartialEq)]
pub struct BanditConfig {
    /// `alpha` of the prior (success pseudo-count).
    pub prior_success: f64,
    /// `beta` of the prior (failure pseudo-count).
    pub prior_failure: f64,
    /// Per-update forgetting factor in `(0, 1]`; the effective memory is
    /// `1 / (1 - decay)` outcomes.
    pub decay: f64,
    /// Hard cap of the total pseudo-count per arm.
    pub window: usize,
    /// Probability of the forced random exploration pick.
    pub exploration: f64,
    /// Weight of the throughput term in the success reward.
    pub speed_weight: f64,
    /// Weight of the latency term in the success reward.
    pub latency_weight: f64,
    /// Throughput that scores `q = 1` on the speed term.
    pub speed_reference_mbps: f64,
    /// Latency that scores `q = 0` on the latency term.
    pub latency_reference_ms: f64,
    /// Outcomes (across the keys) below which the selector is cold.
    pub warm_min_outcomes: f64,
    /// Arms with at least one effective outcome needed to be warm.
    pub warm_min_arms: usize,
    /// Upper bound of stored arms (bounded memory for hostile key sets).
    pub max_arms: usize,
    /// First cooldown of a server that failed a live attempt, seconds.
    pub failure_cooldown_secs: u64,
    /// Cap of the exponential cooldown, seconds: a repeatedly failing
    /// server is re-checked at most this rarely, never banned.
    pub failure_cooldown_max_secs: u64,
}

impl Default for BanditConfig {
    fn default() -> Self {
        Self {
            prior_success: 1.0,
            prior_failure: 1.0,
            decay: 0.98,
            window: 50,
            exploration: 0.10,
            speed_weight: 0.7,
            latency_weight: 0.3,
            speed_reference_mbps: 50.0,
            latency_reference_ms: 500.0,
            warm_min_outcomes: 8.0,
            warm_min_arms: 2,
            max_arms: 256,
            failure_cooldown_secs: 60,
            failure_cooldown_max_secs: 1800,
        }
    }
}

impl BanditConfig {
    /// Clamps every field into its valid range: corrupt callers (JNI,
    /// a settings file) must not produce NaNs or an unbounded window.
    #[must_use]
    pub fn normalized(mut self) -> Self {
        self.prior_success = finite_or(self.prior_success, 1.0).max(1e-3);
        self.prior_failure = finite_or(self.prior_failure, 1.0).max(1e-3);
        self.decay = finite_or(self.decay, 0.98).clamp(0.0, 1.0);
        self.window = self.window.clamp(1, 100_000);
        self.exploration = finite_or(self.exploration, 0.0).clamp(0.0, 1.0);
        self.speed_weight = finite_or(self.speed_weight, 0.0).max(0.0);
        self.latency_weight = finite_or(self.latency_weight, 0.0).max(0.0);
        self.speed_reference_mbps = finite_or(self.speed_reference_mbps, 50.0).max(1e-3);
        self.latency_reference_ms = finite_or(self.latency_reference_ms, 500.0).max(1e-3);
        self.warm_min_outcomes = finite_or(self.warm_min_outcomes, 8.0).max(0.0);
        self.warm_min_arms = self.warm_min_arms.min(1024);
        self.max_arms = self.max_arms.clamp(1, 100_000);
        self.failure_cooldown_secs = self.failure_cooldown_secs.clamp(1, 86_400);
        self.failure_cooldown_max_secs = self
            .failure_cooldown_max_secs
            .clamp(self.failure_cooldown_secs, 604_800);
        self
    }
}

fn finite_or(value: f64, fallback: f64) -> f64 {
    if value.is_finite() { value } else { fallback }
}

/// One finished attempt, as fed to [`ServerBandit::record`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum BanditOutcome {
    /// The attempt failed: no connection, a timeout or an error.
    Failure,
    /// The attempt connected; measurements are optional.
    Success {
        /// Measured download throughput, megabits per second.
        mbps: Option<f64>,
        /// Measured latency, milliseconds.
        rtt_ms: Option<f64>,
    },
}

impl BanditOutcome {
    /// Fractional reward in `[0, 1]` (see the module documentation).
    #[must_use]
    pub fn reward(&self, config: &BanditConfig) -> f64 {
        match self {
            Self::Failure => 0.0,
            Self::Success { mbps, rtt_ms } => {
                let mut weighted = 0.0;
                let mut weight = 0.0;
                if let Some(mbps) = mbps.filter(|value| value.is_finite() && *value >= 0.0) {
                    let quality = (1.0 + mbps).ln() / (1.0 + config.speed_reference_mbps).ln();
                    weighted += config.speed_weight * quality.min(1.0);
                    weight += config.speed_weight;
                }
                if let Some(rtt) = rtt_ms.filter(|value| value.is_finite() && *value >= 0.0) {
                    let quality = 1.0 - (rtt / config.latency_reference_ms).min(1.0);
                    weighted += config.latency_weight * quality;
                    weight += config.latency_weight;
                }
                let quality = if weight > 0.0 { weighted / weight } else { 0.0 };
                0.5 + 0.5 * quality
            }
        }
    }
}

/// Who is to blame for a failed live attempt, as far as the selector is
/// concerned.
///
/// Only [`FailureClass::Server`] is evidence about the server. A network
/// outage fails every server at once (penalizing them all would empty the
/// candidate list for a local reason) and a client/configuration error is not
/// the server's fault either.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureClass {
    /// The server itself did not answer: timeout, handshake, reset, refused.
    Server,
    /// The local network path: no route, DNS, link down.
    Network,
    /// The client or its configuration: unsupported protocol, blocked,
    /// invalid settings, socket protection.
    Client,
}

impl FailureClass {
    /// Stable short label for logs and tests.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Server => "server",
            Self::Network => "network",
            Self::Client => "client",
        }
    }
}

/// Posterior of one server.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct BanditArm {
    alpha: f64,
    beta: f64,
    outcomes: u64,
    successes: u64,
    failures: u64,
    /// Last measured download speed and when it was measured (Unix
    /// seconds); the short-lived speed cache of the selector.
    last_speed_mbps: Option<f64>,
    last_speed_at: Option<u64>,
    /// Consecutive live failures since the last live success: drives the
    /// exponential cooldown.
    consecutive_failures: u32,
    /// Unix time until which the arm is excluded from candidate selection.
    suspect_until: Option<u64>,
    /// When the last live failure was recorded (Unix seconds).
    last_failure_at: Option<u64>,
}

impl BanditArm {
    fn fresh(config: &BanditConfig) -> Self {
        Self {
            alpha: config.prior_success,
            beta: config.prior_failure,
            outcomes: 0,
            successes: 0,
            failures: 0,
            last_speed_mbps: None,
            last_speed_at: None,
            consecutive_failures: 0,
            suspect_until: None,
            last_failure_at: None,
        }
    }

    /// Success pseudo-count (prior included).
    #[must_use]
    pub fn alpha(&self) -> f64 {
        self.alpha
    }

    /// Failure pseudo-count (prior included).
    #[must_use]
    pub fn beta(&self) -> f64 {
        self.beta
    }

    /// Raw attempts recorded on this arm.
    #[must_use]
    pub fn outcomes(&self) -> u64 {
        self.outcomes
    }

    /// Successful attempts recorded on this arm.
    #[must_use]
    pub fn successes(&self) -> u64 {
        self.successes
    }

    /// Failed attempts recorded on this arm.
    #[must_use]
    pub fn failures(&self) -> u64 {
        self.failures
    }

    /// Posterior mean `alpha / (alpha + beta)`.
    #[must_use]
    pub fn mean(&self) -> f64 {
        self.alpha / (self.alpha + self.beta)
    }

    /// Decayed evidence still carried by this arm, prior excluded.
    #[must_use]
    pub fn effective_samples(&self, config: &BanditConfig) -> f64 {
        ((self.alpha - config.prior_success) + (self.beta - config.prior_failure)).max(0.0)
    }

    /// Last measured download speed with its measurement time (Unix
    /// seconds), if this arm ever had a successful speed probe.
    #[must_use]
    pub fn last_speed(&self) -> Option<(f64, u64)> {
        self.last_speed_mbps.zip(self.last_speed_at)
    }

    /// The remembered speed when it is younger than `ttl` at `now`.
    ///
    /// A measurement from the future (the clock moved back) is distrusted
    /// and treated as expired: re-measuring is cheap, trusting a wrong rate
    /// is not.
    #[must_use]
    pub fn cached_speed(&self, now: u64, ttl: Duration) -> Option<f64> {
        let (mbps, at) = self.last_speed()?;
        if at > now {
            return None;
        }
        (Duration::from_secs(now - at) <= ttl).then_some(mbps)
    }

    /// Consecutive live failures since the last live success.
    #[must_use]
    pub fn consecutive_failures(&self) -> u32 {
        self.consecutive_failures
    }

    /// Unix time until which the arm is excluded from selection, if it is.
    #[must_use]
    pub fn suspect_until(&self) -> Option<u64> {
        self.suspect_until
    }

    /// When the last live failure was recorded.
    #[must_use]
    pub fn last_failure_at(&self) -> Option<u64> {
        self.last_failure_at
    }

    /// Whether the arm is still cooling at `now`.
    ///
    /// A record from the future (the clock moved back) is distrusted and
    /// treated as expired, like a speed measurement from the future: a
    /// wrong ban is worse than one early retry.
    #[must_use]
    pub fn is_suspect(&self, now: u64) -> bool {
        match (self.suspect_until, self.last_failure_at) {
            (Some(until), Some(at)) if now >= at => now < until,
            _ => false,
        }
    }

    /// Seconds left of the cooldown at `now` (`0` when not cooling).
    #[must_use]
    pub fn cooldown_remaining(&self, now: u64) -> u64 {
        if !self.is_suspect(now) {
            return 0;
        }
        self.suspect_until.unwrap_or(now).saturating_sub(now)
    }
}

/// Deterministic `SplitMix64` generator: Thompson sampling needs randomness,
/// but a seed must reproduce a run exactly (tests, bug reports).
#[derive(Debug, Clone)]
struct BanditRng {
    state: u64,
}

impl BanditRng {
    fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Uniform in `[0, 1)`.
    fn next_f64(&mut self) -> f64 {
        (self.next_u64() >> 11) as f64 / (1u64 << 53) as f64
    }

    /// Uniform in `(0, 1)` (for logarithms).
    fn next_nonzero_f64(&mut self) -> f64 {
        loop {
            let value = self.next_f64();
            if value > 0.0 {
                return value;
            }
        }
    }

    /// Standard normal (Box-Muller).
    fn next_normal(&mut self) -> f64 {
        let first = self.next_nonzero_f64();
        let second = self.next_f64();
        (-2.0 * first.ln()).sqrt() * (std::f64::consts::TAU * second).cos()
    }

    /// `Gamma(shape, 1)` for `shape > 0` (Marsaglia-Tsang).
    ///
    /// The `shape >= 1` algorithm is boosted for smaller shapes with
    /// `Gamma(s) = Gamma(s + 1) * U^(1/s)`, `U ~ Uniform(0, 1)`: without it
    /// `d = s - 1/3` is negative (NaN, the acceptance test never passes and
    /// the loop spins) or zero (infinite `c`) below `1`.
    fn gamma(&mut self, shape: f64) -> f64 {
        debug_assert!(shape > 0.0, "gamma shape must be positive: {shape}");
        if shape < 1.0 {
            let boost = self.next_nonzero_f64().powf(1.0 / shape);
            return self.gamma(shape + 1.0) * boost;
        }
        let d = shape - 1.0 / 3.0;
        let c = 1.0 / (9.0 * d).sqrt();
        loop {
            let x = self.next_normal();
            let base = 1.0 + c * x;
            if base <= 0.0 {
                continue;
            }
            let v = base * base * base;
            let u = self.next_nonzero_f64();
            if u.ln() < 0.5 * x * x + d - d * v + d * v.ln() {
                return d * v;
            }
        }
    }

    /// `Beta(a, b)` for `a, b > 0` as the normalized pair of gammas.
    ///
    /// Both draws can underflow to zero for extremely small shapes; the
    /// symmetric mean is returned instead of `0/0 = NaN`.
    fn beta(&mut self, a: f64, b: f64) -> f64 {
        let x = self.gamma(a);
        let y = self.gamma(b);
        let total = x + y;
        if total > 0.0 { x / total } else { 0.5 }
    }
}

/// Best score first, ties by list order.
fn rank_compare(left: &(usize, f64), right: &(usize, f64)) -> std::cmp::Ordering {
    right
        .1
        .total_cmp(&left.1)
        .then_with(|| left.0.cmp(&right.0))
}

/// Per-server posteriors plus the sampler state.
#[derive(Debug, Clone)]
pub struct ServerBandit {
    config: BanditConfig,
    arms: BTreeMap<String, BanditArm>,
    rng: BanditRng,
    rounds: u64,
}

impl ServerBandit {
    /// Fresh selector with the default configuration and a seeded sampler.
    #[must_use]
    pub fn new(seed: u64) -> Self {
        Self::with_config(seed, BanditConfig::default())
    }

    /// Fresh selector with an explicit (normalized) configuration.
    #[must_use]
    pub fn with_config(seed: u64, config: BanditConfig) -> Self {
        Self {
            config: config.normalized(),
            arms: BTreeMap::new(),
            rng: BanditRng::new(seed),
            rounds: 0,
        }
    }

    /// Effective configuration.
    #[must_use]
    pub fn config(&self) -> &BanditConfig {
        &self.config
    }

    /// Attempts recorded since creation (persistence does not restore it).
    #[must_use]
    pub fn rounds(&self) -> u64 {
        self.rounds
    }

    /// Posterior of `key`, if the arm was ever recorded.
    #[must_use]
    pub fn arm(&self, key: &str) -> Option<&BanditArm> {
        self.arms.get(key)
    }

    /// Number of stored arms.
    #[must_use]
    pub fn arm_count(&self) -> usize {
        self.arms.len()
    }

    /// Mutable arm of `key`, creating it (and evicting the least-evidenced
    /// arm when [`BanditConfig::max_arms`] is reached) on first touch.
    fn arm_mut(&mut self, key: &str) -> &mut BanditArm {
        if !self.arms.contains_key(key) && self.arms.len() >= self.config.max_arms {
            let victim = self
                .arms
                .iter()
                .min_by(|left, right| {
                    left.1
                        .effective_samples(&self.config)
                        .total_cmp(&right.1.effective_samples(&self.config))
                        .then_with(|| left.0.cmp(right.0))
                })
                .map(|(key, _)| key.clone());
            if let Some(victim) = victim {
                self.arms.remove(&victim);
            }
        }
        let config = &self.config;
        self.arms
            .entry(key.to_owned())
            .or_insert_with(|| BanditArm::fresh(config))
    }

    /// Records one attempt on `key`: decay towards the prior, add the
    /// reward, then enforce the hard window cap.
    pub fn record(&mut self, key: &str, outcome: BanditOutcome) {
        self.rounds = self.rounds.saturating_add(1);
        let config = self.config.clone();
        let arm = self.arm_mut(key);
        arm.alpha = config.prior_success + (arm.alpha - config.prior_success) * config.decay;
        arm.beta = config.prior_failure + (arm.beta - config.prior_failure) * config.decay;
        let reward = outcome.reward(&config).clamp(0.0, 1.0);
        arm.alpha += reward;
        arm.beta += 1.0 - reward;
        arm.outcomes = arm.outcomes.saturating_add(1);
        match outcome {
            BanditOutcome::Failure => arm.failures = arm.failures.saturating_add(1),
            BanditOutcome::Success { .. } => arm.successes = arm.successes.saturating_add(1),
        }
        let effective = arm.effective_samples(&config);
        if effective > config.window as f64 {
            let scale = config.window as f64 / effective;
            arm.alpha = config.prior_success + (arm.alpha - config.prior_success) * scale;
            arm.beta = config.prior_failure + (arm.beta - config.prior_failure) * scale;
        }
    }

    /// Remembered download speed of `key` when it is younger than `ttl`.
    #[must_use]
    pub fn cached_speed(&self, key: &str, now: u64, ttl: Duration) -> Option<f64> {
        self.arms.get(key)?.cached_speed(now, ttl)
    }

    /// Stores the last measured speed of `key` for the short-lived cache.
    ///
    /// Non-finite or non-positive rates are ignored: they would poison the
    /// ranking with a value no probe can legitimately return.
    pub fn remember_speed(&mut self, key: &str, mbps: f64, now: u64) {
        if !mbps.is_finite() || mbps <= 0.0 {
            return;
        }
        let arm = self.arm_mut(key);
        arm.last_speed_mbps = Some(mbps);
        arm.last_speed_at = Some(now);
    }

    /// Drops the remembered speed of `key` (a failed server must not keep
    /// ranking on a measurement taken before it died).
    pub fn invalidate_speed(&mut self, key: &str) {
        if let Some(arm) = self.arms.get_mut(key) {
            arm.last_speed_mbps = None;
            arm.last_speed_at = None;
        }
    }

    /// Records a failed live attempt (a dial or probe of the running
    /// tunnel) on `key` at `now`.
    ///
    /// Only a [`FailureClass::Server`] failure is evidence about the
    /// server: it is penalized like any failed attempt, its speed memory is
    /// dropped and the arm enters an exponential cooldown (base
    /// [`BanditConfig::failure_cooldown_secs`], doubled per consecutive
    /// failure, capped at [`BanditConfig::failure_cooldown_max_secs`]).
    /// During the cooldown [`Self::available_top`] skips the arm, but
    /// [`Self::top`] falls back to it when every arm is cooling: a retry
    /// after the TTL, never a permanent ban. Network and client failures
    /// change nothing - they are not the server's fault.
    pub fn record_live_failure(&mut self, key: &str, class: FailureClass, now: u64) {
        if class != FailureClass::Server {
            return;
        }
        let config = self.config.clone();
        {
            let arm = self.arm_mut(key);
            let failures = arm.consecutive_failures.saturating_add(1).min(32);
            arm.consecutive_failures = failures;
            let shift = (failures - 1).min(16);
            let backoff = config
                .failure_cooldown_secs
                .saturating_mul(1u64 << shift)
                .min(config.failure_cooldown_max_secs);
            let until = now.saturating_add(backoff);
            arm.suspect_until = Some(arm.suspect_until.unwrap_or(0).max(until));
            arm.last_failure_at = Some(now);
            arm.last_speed_mbps = None;
            arm.last_speed_at = None;
        }
        self.record(key, BanditOutcome::Failure);
    }

    /// Records a successful live attempt on `key` (a dial or probe that
    /// answered): clears the cooldown and the failure streak, and adds a
    /// neutral success (the measurement, when any, is `rtt_ms`).
    ///
    /// Returns whether a cooldown or failure streak was cleared.
    pub fn record_live_success(&mut self, key: &str, rtt_ms: Option<f64>) -> bool {
        let cleared = self.clear_cooldown(key);
        self.record(key, BanditOutcome::Success { mbps: None, rtt_ms });
        cleared
    }

    /// Clears the cooldown and the failure streak of `key` without adding an
    /// outcome (the caller already recorded the success); returns whether
    /// anything was cleared.
    pub fn clear_cooldown(&mut self, key: &str) -> bool {
        let cleared = self
            .arms
            .get(key)
            .is_some_and(|arm| arm.consecutive_failures > 0 || arm.suspect_until.is_some());
        if let Some(arm) = self.arms.get_mut(key) {
            arm.consecutive_failures = 0;
            arm.suspect_until = None;
            arm.last_failure_at = None;
        }
        cleared
    }

    /// Whether `key` is cooling down at `now` after a live failure.
    #[must_use]
    pub fn suspect(&self, key: &str, now: u64) -> bool {
        self.arms.get(key).is_some_and(|arm| arm.is_suspect(now))
    }

    /// Seconds left of the cooldown of `key` at `now`.
    #[must_use]
    pub fn cooldown_remaining(&self, key: &str, now: u64) -> u64 {
        self.arms
            .get(key)
            .map_or(0, |arm| arm.cooldown_remaining(now))
    }

    /// Posterior mean of `key` (the prior mean for an unknown key).
    fn posterior_mean(&self, key: &str) -> f64 {
        self.arms.get(key).map_or_else(
            || self.config.prior_success / (self.config.prior_success + self.config.prior_failure),
            BanditArm::mean,
        )
    }

    /// [`Self::top`] restricted to the arms that are not cooling at `now`.
    ///
    /// When every key is cooling, the cooldown is not obeyed blindly: the
    /// soonest-expiring arm (then the better posterior) is returned first,
    /// so a selection or failover always has a candidate - the last resort
    /// rule of the whitelist pools stays intact.
    pub fn available_top<S: AsRef<str>>(
        &mut self,
        keys: &[S],
        count: usize,
        now: u64,
    ) -> Vec<String> {
        let count = count.min(keys.len());
        if count == 0 {
            return Vec::new();
        }
        let ready: Vec<&str> = keys
            .iter()
            .map(AsRef::as_ref)
            .filter(|key| !self.suspect(key, now))
            .collect();
        if !ready.is_empty() {
            return self.top(&ready, count);
        }
        let mut all: Vec<(usize, &str)> = keys
            .iter()
            .enumerate()
            .map(|(index, key)| (index, key.as_ref()))
            .collect();
        all.sort_by(|left, right| {
            self.cooldown_remaining(left.1, now)
                .cmp(&self.cooldown_remaining(right.1, now))
                .then_with(|| {
                    self.posterior_mean(right.1)
                        .total_cmp(&self.posterior_mean(left.1))
                })
                .then_with(|| left.0.cmp(&right.0))
        });
        all.into_iter()
            .take(count)
            .map(|(_, key)| key.to_owned())
            .collect()
    }

    /// Deterministic preference order of `keys` at `now`: not-cooling arms
    /// first, then by posterior mean, ties by input order. Unlike
    /// [`Self::rank`] it draws no random sample: a failover must pick the
    /// best server, not explore.
    #[must_use]
    pub fn preferred_order<S: AsRef<str>>(&self, keys: &[S], now: u64) -> Vec<String> {
        let mut items: Vec<(usize, bool, f64, &str)> = keys
            .iter()
            .enumerate()
            .map(|(index, key)| {
                let key = key.as_ref();
                (index, self.suspect(key, now), self.posterior_mean(key), key)
            })
            .collect();
        items.sort_by(|left, right| {
            left.1
                .cmp(&right.1)
                .then_with(|| right.2.total_cmp(&left.2))
                .then_with(|| left.0.cmp(&right.0))
        });
        items
            .into_iter()
            .map(|(_, _, _, key)| key.to_owned())
            .collect()
    }

    /// One Thompson sample of `key` (a fresh `Beta(1, 1)` draw for an
    /// unknown key). Advances the sampler.
    pub fn sample(&mut self, key: &str) -> f64 {
        let (alpha, beta) = self.arms.get(key).map_or(
            (self.config.prior_success, self.config.prior_failure),
            |arm| (arm.alpha, arm.beta),
        );
        self.rng.beta(alpha, beta)
    }

    /// Samples every key once and returns them best-first.
    ///
    /// With probability [`BanditConfig::exploration`] one uniformly random
    /// key is moved to the front afterwards (forced exploration). The
    /// sampler advances, so the same seed and the same call sequence give
    /// the same order.
    pub fn rank<S: AsRef<str>>(&mut self, keys: &[S]) -> Vec<String> {
        let mut scored: Vec<(usize, f64)> = keys
            .iter()
            .enumerate()
            .map(|(index, key)| (index, self.sample(key.as_ref())))
            .collect();
        scored.sort_by(rank_compare);
        if !scored.is_empty() && self.rng.next_f64() < self.config.exploration {
            let lucky = (self.rng.next_u64() % scored.len() as u64) as usize;
            // `scored` is a permutation, so the lucky key is always found.
            if let Some(position) = scored.iter().position(|(index, _)| *index == lucky) {
                let item = scored.remove(position);
                scored.insert(0, item);
            }
        }
        scored
            .into_iter()
            .map(|(index, _)| keys[index].as_ref().to_owned())
            .collect()
    }

    /// The first `count` keys of [`rank`](Self::rank).
    ///
    /// Same draws, same forced exploration and same order as `rank`, but only
    /// the returned keys are materialized: the rest are selected by a partial
    /// sort instead of a full one.
    pub fn top<S: AsRef<str>>(&mut self, keys: &[S], count: usize) -> Vec<String> {
        let count = count.min(keys.len());
        if count == 0 {
            return Vec::new();
        }
        let mut scored: Vec<(usize, f64)> = keys
            .iter()
            .enumerate()
            .map(|(index, key)| (index, self.sample(key.as_ref())))
            .collect();
        if count < scored.len() {
            scored.select_nth_unstable_by(count - 1, rank_compare);
            scored.truncate(count);
        }
        scored.sort_by(rank_compare);
        if self.rng.next_f64() < self.config.exploration {
            let lucky = (self.rng.next_u64() % keys.len() as u64) as usize;
            match scored.iter().position(|(index, _)| *index == lucky) {
                Some(position) => {
                    let item = scored.remove(position);
                    scored.insert(0, item);
                }
                None => {
                    scored.pop();
                    scored.insert(0, (lucky, 0.0));
                }
            }
        }
        scored
            .into_iter()
            .map(|(index, _)| keys[index].as_ref().to_owned())
            .collect()
    }

    /// Whether the posteriors hold too little evidence to beat the plain
    /// ping/speed ranking: fewer than [`BanditConfig::warm_min_outcomes`]
    /// effective outcomes or fewer than [`BanditConfig::warm_min_arms`]
    /// arms with any.
    #[must_use]
    pub fn is_cold<S: AsRef<str>>(&self, keys: &[S]) -> bool {
        let mut total = 0.0;
        let mut warm_arms = 0usize;
        for key in keys {
            if let Some(arm) = self.arms.get(key.as_ref()) {
                let effective = arm.effective_samples(&self.config);
                total += effective;
                if effective >= 1.0 {
                    warm_arms += 1;
                }
            }
        }
        total < self.config.warm_min_outcomes || warm_arms < self.config.warm_min_arms
    }

    /// Serializes the arms (not the sampler state) as a versioned document.
    #[must_use]
    pub fn to_json(&self) -> String {
        let arms: Vec<Value> = self
            .arms
            .iter()
            .map(|(key, arm)| {
                json!({
                    "key": key,
                    "alpha": arm.alpha,
                    "beta": arm.beta,
                    "outcomes": arm.outcomes,
                    "successes": arm.successes,
                    "failures": arm.failures,
                    "last_speed_mbps": arm.last_speed_mbps,
                    "last_speed_at": arm.last_speed_at,
                    "consecutive_failures": arm.consecutive_failures,
                    "suspect_until": arm.suspect_until,
                    "last_failure_at": arm.last_failure_at,
                })
            })
            .collect();
        json!({
            "version": BANDIT_STATE_VERSION,
            "decay": self.config.decay,
            "window": self.config.window,
            "arms": arms,
        })
        .to_string()
    }

    /// Parses a document written by [`to_json`](Self::to_json).
    ///
    /// # Errors
    ///
    /// [`BanditStateError`] for malformed JSON, an unknown version, a
    /// missing arms array or an arm with a non-finite posterior.
    pub fn from_json(json_text: &str, seed: u64) -> Result<Self, BanditStateError> {
        let parsed: Value = serde_json::from_str(json_text).map_err(BanditStateError::Json)?;
        let version = parsed
            .get("version")
            .and_then(Value::as_u64)
            .ok_or(BanditStateError::MissingVersion)?;
        if version != BANDIT_STATE_VERSION {
            return Err(BanditStateError::Version(version));
        }
        let entries = parsed
            .get("arms")
            .and_then(Value::as_array)
            .ok_or(BanditStateError::MissingArms)?;
        let mut bandit = Self::new(seed);
        for entry in entries {
            let key = entry
                .get("key")
                .and_then(Value::as_str)
                .filter(|key| !key.is_empty())
                .ok_or_else(|| BanditStateError::Arm("missing key".to_owned()))?;
            let alpha = entry
                .get("alpha")
                .and_then(Value::as_f64)
                .ok_or_else(|| BanditStateError::Arm(format!("{key}: missing alpha")))?;
            let beta = entry
                .get("beta")
                .and_then(Value::as_f64)
                .ok_or_else(|| BanditStateError::Arm(format!("{key}: missing beta")))?;
            if !alpha.is_finite() || !beta.is_finite() || alpha <= 0.0 || beta <= 0.0 {
                return Err(BanditStateError::Arm(format!(
                    "{key}: non-finite or non-positive posterior"
                )));
            }
            let outcomes = entry.get("outcomes").and_then(Value::as_u64).unwrap_or(0);
            let successes = entry.get("successes").and_then(Value::as_u64).unwrap_or(0);
            let failures = entry.get("failures").and_then(Value::as_u64).unwrap_or(0);
            let last_speed_mbps = entry
                .get("last_speed_mbps")
                .and_then(Value::as_f64)
                .filter(|mbps| mbps.is_finite() && *mbps > 0.0);
            let last_speed_at = entry.get("last_speed_at").and_then(Value::as_u64);
            let consecutive_failures = entry
                .get("consecutive_failures")
                .and_then(Value::as_u64)
                .unwrap_or(0)
                .min(64) as u32;
            let last_failure_at = entry.get("last_failure_at").and_then(Value::as_u64);
            // A hostile document cannot install a permanent ban: a cooldown
            // is kept only when it is bounded by the configured cap from its
            // own failure time (a timestamp from the future is distrusted by
            // `BanditArm::is_suspect` anyway).
            let suspect_until =
                entry
                    .get("suspect_until")
                    .and_then(Value::as_u64)
                    .and_then(|until| {
                        let at = last_failure_at?;
                        (until >= at && until - at <= bandit.config.failure_cooldown_max_secs)
                            .then_some(until)
                    });
            // A hostile document cannot widen the window: clamp the evidence.
            let cap = bandit.config.window as f64;
            let mut alpha = alpha.clamp(
                bandit.config.prior_success,
                bandit.config.prior_success + cap,
            );
            let mut beta = beta.clamp(
                bandit.config.prior_failure,
                bandit.config.prior_failure + cap,
            );
            let effective =
                (alpha - bandit.config.prior_success) + (beta - bandit.config.prior_failure);
            if effective > cap {
                let scale = cap / effective;
                alpha = bandit.config.prior_success + (alpha - bandit.config.prior_success) * scale;
                beta = bandit.config.prior_failure + (beta - bandit.config.prior_failure) * scale;
            }
            bandit.arms.insert(
                key.to_owned(),
                BanditArm {
                    alpha,
                    beta,
                    outcomes,
                    successes,
                    failures,
                    last_speed_mbps,
                    last_speed_at,
                    consecutive_failures,
                    suspect_until,
                    last_failure_at,
                },
            );
            // A hostile document cannot grow the map past the configured
            // bound: same eviction as a recorded arm.
            while bandit.arms.len() > bandit.config.max_arms {
                let victim = bandit
                    .arms
                    .iter()
                    .min_by(|left, right| {
                        left.1
                            .effective_samples(&bandit.config)
                            .total_cmp(&right.1.effective_samples(&bandit.config))
                            .then_with(|| left.0.cmp(right.0))
                    })
                    .map(|(key, _)| key.clone());
                match victim {
                    Some(victim) => {
                        bandit.arms.remove(&victim);
                    }
                    None => break,
                }
            }
        }
        Ok(bandit)
    }

    /// Writes the state to `path` atomically (`0600` on Unix).
    ///
    /// # Errors
    ///
    /// Any I/O error of the temporary file, the write or the rename.
    pub fn save(&self, path: &Path) -> io::Result<()> {
        // Per-process temporary: two concurrent CLI runs cannot delete each
        // other's half-written state.
        let temporary = path.with_extension(format!("json.{}.tmp", std::process::id()));
        let _ = std::fs::remove_file(&temporary);
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        {
            use io::Write;
            let mut file = options.open(&temporary)?;
            file.write_all(self.to_json().as_bytes())?;
            file.sync_all()?;
        }
        std::fs::rename(&temporary, path)?;
        Ok(())
    }

    /// Loads the state from `path`; a missing or corrupt file gives `None`
    /// (the selector starts cold instead of failing the caller).
    ///
    /// # Errors
    ///
    /// Only I/O errors other than "not found" (permissions, I/O failure).
    pub fn load(path: &Path, seed: u64) -> io::Result<Option<Self>> {
        match std::fs::read_to_string(path) {
            Ok(text) => match Self::from_json(&text, seed) {
                Ok(bandit) => Ok(Some(bandit)),
                Err(error) => {
                    log::warn!("bandit state ignored: {error}");
                    Ok(None)
                }
            },
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }
}

/// Why a persisted bandit document could not be used.
#[derive(Debug, thiserror::Error)]
pub enum BanditStateError {
    /// The document is not valid JSON.
    #[error("invalid bandit state JSON: {0}")]
    Json(#[from] serde_json::Error),
    /// The document has no version field.
    #[error("bandit state has no version")]
    MissingVersion,
    /// The document was written by a newer format.
    #[error("unsupported bandit state version: {0}")]
    Version(u64),
    /// The document has no arms array.
    #[error("bandit state has no arms array")]
    MissingArms,
    /// One arm entry is malformed.
    #[error("invalid bandit arm: {0}")]
    Arm(String),
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    fn keys(names: &[&str]) -> Vec<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    }

    fn temp_path(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "svwin-bandit-test-{}-{name}.json",
            std::process::id()
        ))
    }

    #[test]
    fn a_fresh_arm_is_the_uniform_prior() {
        let bandit = ServerBandit::new(7);
        assert_eq!(bandit.arm("a"), None);
        assert_eq!(bandit.config().prior_success, 1.0);
        assert_eq!(bandit.config().prior_failure, 1.0);
        assert_eq!(bandit.config().exploration, 0.10);
        assert_eq!(bandit.config().window, 50);
    }

    #[test]
    fn success_and_failure_move_the_posterior_in_opposite_directions() {
        let mut bandit = ServerBandit::new(1);
        bandit.record(
            "good",
            BanditOutcome::Success {
                mbps: Some(30.0),
                rtt_ms: Some(80.0),
            },
        );
        bandit.record(
            "good",
            BanditOutcome::Success {
                mbps: Some(30.0),
                rtt_ms: Some(80.0),
            },
        );
        bandit.record("bad", BanditOutcome::Failure);
        bandit.record("bad", BanditOutcome::Failure);

        let good = bandit.arm("good").expect("good arm");
        let bad = bandit.arm("bad").expect("bad arm");
        assert_eq!(good.successes(), 2);
        assert_eq!(good.failures(), 0);
        assert!(good.mean() > 0.5, "mean {}", good.mean());
        assert_eq!(bad.failures(), 2);
        assert!(bad.mean() < 0.5, "mean {}", bad.mean());
        assert!(good.mean() > bad.mean());
    }

    #[test]
    fn a_faster_measured_server_gains_more_than_a_slow_one() {
        let mut fast = ServerBandit::new(3);
        let mut slow = ServerBandit::new(3);
        fast.record(
            "s",
            BanditOutcome::Success {
                mbps: Some(40.0),
                rtt_ms: Some(60.0),
            },
        );
        slow.record(
            "s",
            BanditOutcome::Success {
                mbps: Some(2.0),
                rtt_ms: Some(300.0),
            },
        );
        assert!(
            fast.arm("s").expect("fast").mean() > slow.arm("s").expect("slow").mean(),
            "speed and latency must order the reward"
        );
        // Failure is always the minimum reward.
        assert_eq!(BanditOutcome::Failure.reward(fast.config()), 0.0);
        let neutral = BanditOutcome::Success {
            mbps: None,
            rtt_ms: None,
        };
        assert_eq!(neutral.reward(fast.config()), 0.5);
    }

    #[test]
    fn decay_bounds_the_influence_of_old_outcomes() {
        let mut bandit = ServerBandit::new(5);
        for _ in 0..500 {
            bandit.record("a", BanditOutcome::Failure);
        }
        let after_failures = *bandit.arm("a").expect("arm");
        // The effective evidence saturates at the window, not 500.
        assert!(
            after_failures.effective_samples(bandit.config()) <= 50.0 + 1e-9,
            "effective {}",
            after_failures.effective_samples(bandit.config())
        );
        for _ in 0..100 {
            bandit.record(
                "a",
                BanditOutcome::Success {
                    mbps: Some(50.0),
                    rtt_ms: Some(20.0),
                },
            );
        }
        let recovered = *bandit.arm("a").expect("arm");
        // Recent good outcomes outweigh the old failures: with no
        // forgetting the mean would stay near 1/103.
        assert!(
            recovered.mean() > 0.7,
            "mean {} after recovery",
            recovered.mean()
        );
    }

    #[test]
    fn the_window_caps_a_burst_of_outcomes() {
        let config = BanditConfig {
            decay: 1.0, // no decay: the hard cap alone must bound the evidence
            window: 10,
            ..BanditConfig::default()
        };
        let mut bandit = ServerBandit::with_config(9, config);
        for _ in 0..100 {
            bandit.record("a", BanditOutcome::Failure);
        }
        let arm = bandit.arm("a").expect("arm");
        assert!(
            arm.effective_samples(bandit.config()) <= 10.0 + 1e-9,
            "effective {}",
            arm.effective_samples(bandit.config())
        );
    }

    #[test]
    fn exploration_forces_random_choices() {
        let config = BanditConfig {
            exploration: 1.0,
            ..BanditConfig::default()
        };
        let mut bandit = ServerBandit::with_config(11, config);
        // Make "a" clearly the best: without exploration it would lead.
        bandit.record(
            "a",
            BanditOutcome::Success {
                mbps: Some(50.0),
                rtt_ms: Some(10.0),
            },
        );
        let names = keys(&["a", "b", "c", "d"]);
        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..400 {
            seen.insert(bandit.rank(&names).first().expect("order").clone());
        }
        assert_eq!(seen.len(), names.len(), "every key must explore: {seen:?}");
    }

    #[test]
    fn without_exploration_the_best_posterior_leads() {
        let config = BanditConfig {
            exploration: 0.0,
            ..BanditConfig::default()
        };
        let mut bandit = ServerBandit::with_config(13, config);
        for _ in 0..60 {
            bandit.record(
                "best",
                BanditOutcome::Success {
                    mbps: Some(50.0),
                    rtt_ms: Some(20.0),
                },
            );
            bandit.record("worst", BanditOutcome::Failure);
        }
        let names = keys(&["worst", "best"]);
        for _ in 0..50 {
            assert_eq!(bandit.rank(&names).first().expect("order"), "best");
        }
    }

    #[test]
    fn rank_is_a_permutation_of_the_keys() {
        let mut bandit = ServerBandit::new(17);
        let names = keys(&["a", "b", "c", "d", "e"]);
        let order = bandit.rank(&names);
        assert_eq!(order.len(), names.len());
        let mut sorted = order.clone();
        sorted.sort();
        let mut expected = names.clone();
        expected.sort();
        assert_eq!(sorted, expected);
        assert_eq!(bandit.top(&names, 2).len(), 2);
        assert!(bandit.rank::<String>(&[]).is_empty());
    }

    #[test]
    fn the_same_seed_reproduces_the_run() {
        let names = keys(&["a", "b", "c", "d"]);
        let outcomes = [
            BanditOutcome::Success {
                mbps: Some(30.0),
                rtt_ms: Some(80.0),
            },
            BanditOutcome::Failure,
            BanditOutcome::Success {
                mbps: Some(10.0),
                rtt_ms: Some(200.0),
            },
            BanditOutcome::Success {
                mbps: Some(45.0),
                rtt_ms: Some(60.0),
            },
        ];
        let mut first = ServerBandit::new(42);
        let mut second = ServerBandit::new(42);
        for round in 0..200 {
            let outcome = outcomes[round % outcomes.len()];
            first.record(names[round % names.len()].as_str(), outcome);
            second.record(names[round % names.len()].as_str(), outcome);
            assert_eq!(first.rank(&names), second.rank(&names), "round {round}");
        }
        assert_eq!(first.to_json(), second.to_json());
    }

    #[test]
    fn beta_sampling_matches_its_mean() {
        // Beta(2, 5) has mean 2/7; 4000 draws must be within 0.03 of it.
        let mut rng = BanditRng::new(99);
        let draws: f64 = (0..4000).map(|_| rng.beta(2.0, 5.0)).sum();
        let mean = draws / 4000.0;
        assert!((mean - 2.0 / 7.0).abs() < 0.03, "sample mean {mean} vs 2/7");
    }

    #[test]
    fn persistence_round_trips_and_is_private() {
        let path = temp_path("roundtrip");
        let _ = std::fs::remove_file(&path);
        let mut bandit = ServerBandit::new(21);
        for _ in 0..5 {
            bandit.record(
                "a",
                BanditOutcome::Success {
                    mbps: Some(20.0),
                    rtt_ms: Some(90.0),
                },
            );
        }
        bandit.record("b", BanditOutcome::Failure);
        bandit.save(&path).expect("save");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path)
                .expect("metadata")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600, "state must be private");
        }

        let loaded = ServerBandit::load(&path, 1).expect("load").expect("state");
        assert_eq!(loaded.arm("a"), bandit.arm("a"));
        assert_eq!(loaded.arm("b"), bandit.arm("b"));
        assert_eq!(loaded.to_json(), bandit.to_json());
        std::fs::remove_file(&path).expect("cleanup");
    }

    #[test]
    fn a_missing_or_corrupt_state_starts_cold() {
        let missing = temp_path("missing");
        let _ = std::fs::remove_file(&missing);
        assert!(
            ServerBandit::load(&missing, 1)
                .expect("missing is fine")
                .is_none()
        );

        let corrupt = temp_path("corrupt");
        std::fs::write(&corrupt, "{not json").expect("write");
        assert!(
            ServerBandit::load(&corrupt, 1)
                .expect("corrupt is ignored")
                .is_none()
        );
        std::fs::remove_file(&corrupt).expect("cleanup");

        assert!(matches!(
            ServerBandit::from_json("{not json", 1),
            Err(BanditStateError::Json(_))
        ));
        assert!(matches!(
            ServerBandit::from_json("{\"version\":99,\"arms\":[]}", 1),
            Err(BanditStateError::Version(99))
        ));
        assert!(matches!(
            ServerBandit::from_json("{\"version\":1}", 1),
            Err(BanditStateError::MissingArms)
        ));
        assert!(matches!(
            ServerBandit::from_json(
                "{\"version\":1,\"arms\":[{\"key\":\"a\",\"alpha\":-1,\"beta\":1}]}",
                1
            ),
            Err(BanditStateError::Arm(_))
        ));
    }

    #[test]
    fn a_hostile_state_cannot_widen_the_window() {
        let json = r#"{"version":1,"arms":[{"key":"a","alpha":1e9,"beta":1e9}]}"#;
        let bandit = ServerBandit::from_json(json, 1).expect("clamped");
        let arm = bandit.arm("a").expect("arm");
        assert!(arm.effective_samples(bandit.config()) <= 50.0 + 1e-9);
    }

    #[test]
    fn a_hostile_state_cannot_exceed_the_arm_bound() {
        let config = BanditConfig {
            max_arms: 4,
            ..BanditConfig::default()
        };
        let mut bandit = ServerBandit::with_config(1, config);
        for index in 0..10 {
            bandit.record(&format!("k{index}"), BanditOutcome::Failure);
        }
        assert_eq!(bandit.arm_count(), 4, "record keeps the bound");

        // `from_json` has no config parameter: it starts from the default
        // bound, and a document with more arms than that is cut down.
        let arms: Vec<Value> = (0..(BanditConfig::default().max_arms + 44))
            .map(|index| json!({"key": format!("k{index}"), "alpha": 2.0, "beta": 2.0}))
            .collect();
        let document = json!({"version": 1, "arms": arms}).to_string();
        let loaded = ServerBandit::from_json(&document, 1).expect("load");
        assert_eq!(
            loaded.arm_count(),
            BanditConfig::default().max_arms,
            "loading must apply the same arm bound as recording"
        );
    }

    #[test]
    fn a_dominant_posterior_fills_the_top() {
        let config = BanditConfig {
            exploration: 0.0,
            ..BanditConfig::default()
        };
        let mut bandit = ServerBandit::with_config(5, config);
        for _ in 0..30 {
            for tag in ["dead1", "dead2", "dead3"] {
                bandit.record(
                    tag,
                    BanditOutcome::Success {
                        mbps: Some(50.0),
                        rtt_ms: Some(10.0),
                    },
                );
            }
            for tag in ["live1", "live2", "live3"] {
                bandit.record(tag, BanditOutcome::Failure);
            }
        }
        for _ in 0..100 {
            let order = bandit.top(&["live1", "dead2", "live3", "dead1", "live2", "dead3"], 3);
            let dead = order.iter().filter(|tag| tag.starts_with("dead")).count();
            assert_eq!(dead, 3, "the three best arms must lead: {order:?}");
        }
    }

    #[test]
    fn the_speed_memory_expires_and_survives_persistence() {
        let path = temp_path("speed-memory");
        let _ = std::fs::remove_file(&path);
        let mut bandit = ServerBandit::new(31);
        bandit.record(
            "a",
            BanditOutcome::Success {
                mbps: Some(25.0),
                rtt_ms: Some(90.0),
            },
        );
        bandit.remember_speed("a", 25.0, 1_000);
        let ttl = Duration::from_secs(300);
        assert_eq!(bandit.cached_speed("a", 1_000, ttl), Some(25.0));
        assert_eq!(bandit.cached_speed("a", 1_299, ttl), Some(25.0));
        assert_eq!(bandit.cached_speed("a", 1_301, ttl), None, "expired");
        // A clock that moved backwards is distrusted, not treated as fresh.
        assert_eq!(bandit.cached_speed("a", 999, ttl), None);
        // Unknown keys and impossible rates are never cached.
        assert_eq!(bandit.cached_speed("missing", 1_000, ttl), None);
        for bad in [f64::NAN, f64::INFINITY, 0.0, -1.0] {
            bandit.remember_speed("b", bad, 1_000);
        }
        assert_eq!(bandit.cached_speed("b", 1_000, ttl), None);

        bandit.save(&path).expect("save");
        let loaded = ServerBandit::load(&path, 1).expect("load").expect("state");
        assert_eq!(loaded.cached_speed("a", 1_000, ttl), Some(25.0));
        let (original, restored) = (bandit.arm("a").expect("arm"), loaded.arm("a").expect("arm"));
        assert!((original.alpha() - restored.alpha()).abs() < 1e-12);
        assert!((original.beta() - restored.beta()).abs() < 1e-12);
        assert_eq!(original.last_speed(), restored.last_speed());
        std::fs::remove_file(&path).expect("cleanup");
    }

    #[test]
    fn top_is_the_prefix_of_rank_for_every_seed_and_policy() {
        for seed in [1, 7, 42, 99, 1234] {
            for exploration in [0.0, 0.1, 1.0] {
                let config = BanditConfig {
                    exploration,
                    ..BanditConfig::default()
                };
                let names = keys(&["a", "b", "c", "d", "e", "f"]);
                let mut trained = ServerBandit::with_config(seed, config);
                for round in 0..40 {
                    let name = &names[round % names.len()];
                    let outcome = if round % 3 == 0 {
                        BanditOutcome::Failure
                    } else {
                        BanditOutcome::Success {
                            mbps: Some((round % 7) as f64 * 5.0),
                            rtt_ms: Some(40.0 + (round % 5) as f64 * 30.0),
                        }
                    };
                    trained.record(name, outcome);
                }
                for count in 0..=names.len() {
                    let mut ranked = trained.clone();
                    let mut topped = trained.clone();
                    let order = ranked.rank(&names);
                    let top = topped.top(&names, count);
                    assert_eq!(
                        top,
                        order[..count.min(order.len())].to_vec(),
                        "seed {seed}, exploration {exploration}, count {count}"
                    );
                }
            }
        }
    }

    #[test]
    fn cold_until_enough_arms_have_evidence() {
        let mut bandit = ServerBandit::new(23);
        let names = keys(&["a", "b", "c"]);
        assert!(bandit.is_cold(&names));
        for _ in 0..10 {
            bandit.record(
                "a",
                BanditOutcome::Success {
                    mbps: None,
                    rtt_ms: None,
                },
            );
        }
        // One arm is not enough: a single noisy server must not silence the rest.
        assert!(bandit.is_cold(&names));
        bandit.record("b", BanditOutcome::Failure);
        assert!(!bandit.is_cold(&names));
    }

    // --- Simulation: 1000 connect attempts, bandit against the current
    // "measure everything again" ranking ---

    /// One synthetic server: connect probability, typical speed and RTT.
    #[derive(Clone, Copy)]
    struct SimServer {
        success: f64,
        mbps: f64,
        rtt_ms: f64,
    }

    /// Expected reward of one attempt on `server` (the bandit reward model).
    fn expected_reward(config: &BanditConfig, server: SimServer) -> f64 {
        server.success
            * BanditOutcome::Success {
                mbps: Some(server.mbps),
                rtt_ms: Some(server.rtt_ms),
            }
            .reward(config)
    }

    fn sim_normal(rng: &mut BanditRng) -> f64 {
        rng.next_normal()
    }

    /// One attempt observation: did it connect, and if so the noisy speed
    /// and RTT. Noise is log-normal on speed and half-normal on latency,
    /// the way a mobile link actually jitters.
    fn observe(rng: &mut BanditRng, server: SimServer) -> (BanditOutcome, f64) {
        let connected = rng.next_f64() < server.success;
        if !connected {
            return (BanditOutcome::Failure, 0.0);
        }
        let speed_noise = (0.8 * sim_normal(rng)).exp();
        let mbps = (server.mbps * speed_noise).max(0.1);
        let rtt = (server.rtt_ms * (1.0 + 0.4 * sim_normal(rng).abs())).max(1.0);
        (
            BanditOutcome::Success {
                mbps: Some(mbps),
                rtt_ms: Some(rtt),
            },
            mbps,
        )
    }

    struct SimReport {
        bandit_regret: f64,
        baseline_regret: f64,
        bandit_good: f64,
        baseline_good: f64,
    }

    /// Runs both policies on the same noise stream and returns cumulative
    /// regret (expected reward lost against the best server) and the share
    /// of choices within 95% of the best server's expected reward.
    ///
    /// The baseline is the current auto mode: every attempt measures every
    /// server and takes the best fresh observation (no memory).
    fn simulate(seed: u64, rounds: usize) -> SimReport {
        let servers = [
            SimServer {
                success: 0.92,
                mbps: 38.0,
                rtt_ms: 70.0,
            },
            SimServer {
                success: 0.88,
                mbps: 34.0,
                rtt_ms: 85.0,
            },
            SimServer {
                success: 0.85,
                mbps: 15.0,
                rtt_ms: 110.0,
            },
            SimServer {
                success: 0.80,
                mbps: 30.0,
                rtt_ms: 180.0,
            },
            SimServer {
                success: 0.60,
                mbps: 9.0,
                rtt_ms: 140.0,
            },
            SimServer {
                success: 0.45,
                mbps: 6.0,
                rtt_ms: 260.0,
            },
        ];
        let mut bandit = ServerBandit::new(seed);
        let config = bandit.config().clone();
        let names: Vec<String> = (0..servers.len())
            .map(|index| format!("s{index}"))
            .collect();
        let rewards: Vec<f64> = servers
            .iter()
            .map(|server| expected_reward(&config, *server))
            .collect();
        let best = rewards.iter().copied().fold(f64::MIN, f64::max);
        let good_threshold = best * 0.95;

        let mut noise = BanditRng::new(seed ^ 0xA5A5_5A5A_1234_5678);
        let mut bandit_regret = 0.0;
        let mut baseline_regret = 0.0;
        let mut bandit_good = 0usize;
        let mut baseline_good = 0usize;

        for _ in 0..rounds {
            // Common random numbers: both policies see the same environment.
            let observations: Vec<(BanditOutcome, f64)> = servers
                .iter()
                .map(|server| observe(&mut noise, *server))
                .collect();

            // Current auto mode: fresh measurement of every server, best wins.
            let baseline_choice = observations
                .iter()
                .enumerate()
                .filter(|(_, (outcome, _))| matches!(outcome, BanditOutcome::Success { .. }))
                .max_by(|left, right| {
                    let left_speed = left.1.1;
                    let right_speed = right.1.1;
                    left_speed.total_cmp(&right_speed)
                })
                .map_or(0, |(index, _)| index);

            // Bandit: one choice from the posterior, then one observed outcome.
            let order = bandit.rank(&names);
            let bandit_choice = order
                .first()
                .and_then(|name| names.iter().position(|candidate| candidate == name))
                .unwrap_or(0);
            bandit.record(&names[bandit_choice], observations[bandit_choice].0);

            bandit_regret += best - rewards[bandit_choice];
            baseline_regret += best - rewards[baseline_choice];
            if rewards[bandit_choice] >= good_threshold {
                bandit_good += 1;
            }
            if rewards[baseline_choice] >= good_threshold {
                baseline_good += 1;
            }
        }

        SimReport {
            bandit_regret,
            baseline_regret,
            bandit_good: bandit_good as f64 / rounds as f64,
            baseline_good: baseline_good as f64 / rounds as f64,
        }
    }

    #[test]
    fn bandit_beats_one_shot_ranking_after_1000_attempts() {
        let report = simulate(2026, 1000);
        println!(
            "1000 attempts: bandit regret {:.2}, baseline regret {:.2}, \
             bandit good {:.1}%, baseline good {:.1}%",
            report.bandit_regret,
            report.baseline_regret,
            report.bandit_good * 100.0,
            report.baseline_good * 100.0,
        );
        assert!(
            report.bandit_regret < report.baseline_regret,
            "bandit {} vs baseline {}",
            report.bandit_regret,
            report.baseline_regret
        );
        assert!(
            report.bandit_good > report.baseline_good,
            "bandit {:.2} vs baseline {:.2}",
            report.bandit_good,
            report.baseline_good
        );
    }

    #[test]
    fn bandit_beats_one_shot_ranking_on_every_seed() {
        for seed in [1, 7, 99, 1234, 424242] {
            let report = simulate(seed, 1000);
            assert!(
                report.bandit_regret < report.baseline_regret,
                "seed {seed}: bandit {} vs baseline {}",
                report.bandit_regret,
                report.baseline_regret
            );
        }
    }

    /// Marsaglia-Tsang needs `shape >= 1`: the boost step must extend it to
    /// every positive shape (a sample mean near `shape` proves the returned
    /// draws are `Gamma(shape, 1)`, not a skewed surrogate).
    #[test]
    fn gamma_draws_are_finite_and_unbiased_for_shapes_below_one() {
        let mut rng = BanditRng::new(0x5eed);
        for shape in [0.5, 0.75, 0.999, 1.0, 2.5] {
            let samples = 4000;
            let sum: f64 = (0..samples).map(|_| rng.gamma(shape)).sum();
            let mean = sum / f64::from(samples);
            assert!(mean.is_finite(), "shape {shape}: mean {mean}");
            assert!(
                (mean - shape).abs() < 0.12 * shape.max(0.2),
                "shape {shape}: sample mean {mean} is far from {shape}"
            );
        }
    }

    /// A prior below one used to drive `gamma` into a non-terminating loop
    /// for `shape < 1/3` (the acceptance test compares against NaN forever)
    /// and into the wrong distribution for `1/3 <= shape < 1`. A watchdog
    /// thread turns a regression into a failed assertion instead of a hung
    /// test binary.
    #[test]
    fn beta_with_tiny_shapes_terminates_and_stays_in_range() {
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut rng = BanditRng::new(3);
            let value = rng.beta(0.001, 0.001);
            let _ = sender.send(value);
        });
        let value = receiver
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("beta must terminate for tiny shapes");
        assert!(value.is_finite(), "{value}");
        assert!((0.0..=1.0).contains(&value), "{value}");
    }

    #[test]
    fn a_tiny_prior_still_ranks_with_finite_samples() {
        let config = BanditConfig {
            prior_success: 0.001,
            prior_failure: 0.001,
            ..BanditConfig::default()
        };
        let mut bandit = ServerBandit::with_config(4, config);
        for _ in 0..16 {
            let sample = bandit.sample("a");
            assert!(sample.is_finite(), "{sample}");
            assert!((0.0..=1.0).contains(&sample), "{sample}");
        }
        assert_eq!(bandit.rank(&["a", "b", "c"]).len(), 3);
    }

    // --- Live feedback: cooldown, caches and last resort ---

    #[test]
    fn a_live_failure_cools_the_arm_and_drops_its_speed() {
        let mut bandit = ServerBandit::new(51);
        bandit.remember_speed("a", 40.0, 1_000);
        let ttl = Duration::from_secs(300);
        assert_eq!(bandit.cached_speed("a", 1_000, ttl), Some(40.0));

        bandit.record_live_failure("a", FailureClass::Server, 1_000);

        assert!(bandit.suspect("a", 1_000));
        assert_eq!(
            bandit.cached_speed("a", 1_000, ttl),
            None,
            "a failed server must not rank on a stale speed"
        );
        assert_eq!(bandit.arm("a").expect("arm").failures(), 1);
        // TTL: the cooldown expires, the server is retried, not banned.
        assert!(!bandit.suspect("a", 1_060));
    }

    #[test]
    fn the_cooldown_doubles_and_is_capped() {
        let config = BanditConfig {
            failure_cooldown_secs: 60,
            failure_cooldown_max_secs: 300,
            ..BanditConfig::default()
        };
        let mut bandit = ServerBandit::with_config(1, config);
        for (round, expected) in [60u64, 120, 240, 300, 300].into_iter().enumerate() {
            let now = 1_000 + round as u64 * 10_000;
            bandit.record_live_failure("a", FailureClass::Server, now);
            assert_eq!(
                bandit.cooldown_remaining("a", now),
                expected,
                "round {round}"
            );
        }
    }

    #[test]
    fn network_and_client_failures_do_not_penalize_the_server() {
        let mut bandit = ServerBandit::new(1);
        for class in [FailureClass::Network, FailureClass::Client] {
            bandit.record_live_failure("a", class, 1_000);
            assert!(!bandit.suspect("a", 1_000), "{}", class.label());
            assert_eq!(
                bandit.arm("a"),
                None,
                "{} must not even create an arm",
                class.label()
            );
        }
    }

    #[test]
    fn a_live_success_clears_the_cooldown_and_the_streak() {
        let mut bandit = ServerBandit::new(1);
        bandit.record_live_failure("a", FailureClass::Server, 1_000);
        bandit.record_live_failure("a", FailureClass::Server, 1_010);
        assert_eq!(bandit.arm("a").expect("arm").consecutive_failures(), 2);
        assert!(bandit.record_live_success("a", Some(80.0)));
        assert!(!bandit.suspect("a", 1_020));
        let arm = bandit.arm("a").expect("arm");
        assert_eq!(arm.consecutive_failures(), 0);
        assert_eq!(arm.suspect_until(), None);
        // A fresh failure starts from the base again.
        bandit.record_live_failure("a", FailureClass::Server, 2_000);
        assert_eq!(bandit.cooldown_remaining("a", 2_000), 60);
    }

    #[test]
    fn available_top_skips_cooling_arms_and_keeps_a_last_resort() {
        let config = BanditConfig {
            exploration: 0.0,
            ..BanditConfig::default()
        };
        let mut bandit = ServerBandit::with_config(7, config);
        // "dead" has the best posterior, then fails live: it must not lead.
        for _ in 0..30 {
            bandit.record(
                "dead",
                BanditOutcome::Success {
                    mbps: Some(50.0),
                    rtt_ms: Some(10.0),
                },
            );
            bandit.record("live", BanditOutcome::Failure);
        }
        bandit.record_live_failure("dead", FailureClass::Server, 1_000);
        let names = keys(&["dead", "live"]);
        for _ in 0..50 {
            assert_eq!(bandit.available_top(&names, 1, 1_000)[0], "live");
        }
        // Everything cooling: the selector still returns a candidate, the
        // soonest-expiring cooldown first.
        bandit.record_live_failure("live", FailureClass::Server, 1_000);
        bandit.record_live_failure("dead", FailureClass::Server, 1_010);
        let order = bandit.available_top(&names, 2, 1_020);
        assert_eq!(order.len(), 2);
        assert_eq!(order[0], "live", "the shorter cooldown is retried first");
    }

    #[test]
    fn preferred_order_is_deterministic_and_puts_ready_arms_first() {
        let mut bandit = ServerBandit::new(3);
        for _ in 0..10 {
            bandit.record("a", BanditOutcome::Failure);
            bandit.record(
                "b",
                BanditOutcome::Success {
                    mbps: Some(40.0),
                    rtt_ms: Some(20.0),
                },
            );
            bandit.record(
                "c",
                BanditOutcome::Success {
                    mbps: Some(5.0),
                    rtt_ms: Some(300.0),
                },
            );
        }
        bandit.record_live_failure("b", FailureClass::Server, 500);
        let order = bandit.preferred_order(&["a", "b", "c"], 500);
        assert_eq!(order, ["c", "a", "b"], "ready by mean, cooling last");
        assert_eq!(
            order,
            bandit.preferred_order(&["a", "b", "c"], 500),
            "no sampler draw: the same state gives the same answer"
        );
    }

    #[test]
    fn a_cooled_arm_is_retried_after_the_cooldown() {
        let config = BanditConfig {
            exploration: 0.0,
            ..BanditConfig::default()
        };
        let mut bandit = ServerBandit::with_config(9, config);
        bandit.record_live_failure("a", FailureClass::Server, 1_000);
        let names = keys(&["a", "b"]);
        assert_eq!(
            bandit.available_top(&names, 2, 1_000),
            ["b"],
            "a cooling arm is skipped while another one is ready"
        );
        assert!(!bandit.suspect("a", 1_060), "the cooldown always expires");
        assert_eq!(
            bandit.available_top(&names, 2, 1_060).len(),
            2,
            "after the cooldown the arm is a normal candidate again"
        );
    }

    #[test]
    fn a_hostile_state_document_cannot_ban_or_duplicate_arms() {
        let json = r#"{"version":1,"arms":[
            {"key":"a","alpha":2,"beta":2,"suspect_until":2000},
            {"key":"a","alpha":5,"beta":5,"suspect_until":99999999999,"last_failure_at":1000},
            {"key":"b","alpha":1,"beta":1,"suspect_until":18446744073709551615,"last_failure_at":0}
        ]}"#;
        let bandit = ServerBandit::from_json(json, 1).expect("hostile document loads clamped");
        assert_eq!(bandit.arm_count(), 2, "a repeated key is one arm");
        // Both cooldowns are beyond the cap measured from their own failure.
        assert!(!bandit.suspect("a", 2_000));
        assert!(!bandit.suspect("b", 2_000));
    }

    #[test]
    fn the_cooldown_survives_persistence_and_a_hostile_document_cannot_ban() {
        let path = temp_path("cooldown");
        let _ = std::fs::remove_file(&path);
        let mut bandit = ServerBandit::new(61);
        bandit.record_live_failure("a", FailureClass::Server, 1_000);
        bandit.save(&path).expect("save");
        let loaded = ServerBandit::load(&path, 1).expect("load").expect("state");
        assert!(loaded.suspect("a", 1_000));
        assert_eq!(loaded.cooldown_remaining("a", 1_000), 60);
        std::fs::remove_file(&path).expect("cleanup");

        // A cooldown beyond the configured cap is dropped on load.
        let json = r#"{"version":1,"arms":[{"key":"a","alpha":1,"beta":1,
            "suspect_until":99999999999,"last_failure_at":1000}]}"#;
        let loaded = ServerBandit::from_json(json, 1).expect("load");
        assert!(!loaded.suspect("a", 2_000));

        // One inside the cap loads as-is.
        let json = r#"{"version":1,"arms":[{"key":"a","alpha":1,"beta":1,
            "suspect_until":1300,"last_failure_at":1000}]}"#;
        let loaded = ServerBandit::from_json(json, 1).expect("load");
        assert!(loaded.suspect("a", 1_200));
        assert!(!loaded.suspect("a", 1_300));
    }

    #[test]
    fn a_clock_moved_back_does_not_keep_an_arm_banned() {
        let mut bandit = ServerBandit::new(1);
        bandit.record_live_failure("a", FailureClass::Server, 10_000);
        assert!(bandit.suspect("a", 10_001));
        assert!(
            !bandit.suspect("a", 9_000),
            "a record from the future is distrusted"
        );
    }
}
