//! Brutal congestion control for the Hysteria2 outbound.
//!
//! Brutal is hysteria's rate-based controller: instead of probing for
//! bandwidth like BBR or Cubic, it sends at a fixed rate the operator
//! configured, and the congestion window is `rate * srtt / ack_rate`. The
//! `ack_rate` is the fraction of packets acknowledged over the last five
//! seconds, clamped to at least 0.8, so a lossy link widens the window instead
//! of collapsing it.
//!
//! **Aggressive.** This deliberately ignores loss as a congestion signal. It
//! only makes sense when the configured rate is below the real path capacity;
//! otherwise it queues and drops packets for everyone sharing the bottleneck.
//! Use it with a measured rate, not a hopeful one.
//!
//! Reference: `core/internal/congestion/brutal/brutal.go` in
//! [apernet/hysteria](https://github.com/apernet/hysteria). One deliberate
//! difference: hysteria multiplies the window by two because its own pacer
//! sends at exactly the configured rate. `quinn`'s pacer refills 1.25 windows
//! per RTT from the window itself, so a 2x window would sustain twice the
//! configured rate; here the window is `rate * srtt / ack_rate` and the
//! in-flight limit keeps the average at the configured rate.

use std::any::Any;
use std::sync::Arc;
use std::time::{Duration, Instant};

use quinn::congestion::{Controller, ControllerFactory, ControllerMetrics};
use quinn_proto::RttEstimator;

/// How many one-second slots the ack rate is sampled over.
const SLOT_COUNT: usize = 5;
/// Minimum packets (acked + lost) before loss compensation kicks in.
const MIN_SAMPLE_COUNT: u64 = 50;
/// Lower clamp of the ack rate: at most a 25% window inflation.
const MIN_ACK_RATE: f64 = 0.8;
/// Window used until the first RTT sample arrives, matching hysteria.
const INITIAL_WINDOW: u64 = 10240;

/// Brutal congestion control settings.
///
/// **Aggressive:** the controller sends at [`rate_mbps`](Self::rate_mbps)
/// regardless of packet loss.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BrutalConfig {
    rate_mbps: u64,
    loss_compensation: bool,
}

impl BrutalConfig {
    /// Human-readable warning shown wherever the mode is enabled.
    pub const AGGRESSIVE: &'static str =
        "aggressive: Brutal sends at a fixed rate and ignores loss as a congestion signal";

    /// Creates a configuration for `rate_mbps` (megabits per second).
    ///
    /// A rate of zero is kept as-is but is not usable; the outbound falls
    /// back to BBR in that case ([`Self::is_usable`]).
    pub fn new(rate_mbps: u64) -> Self {
        Self {
            rate_mbps,
            loss_compensation: true,
        }
    }

    /// Parses `"50"`, `"50mbps"` or `"50 Mbps"` into a configuration.
    pub fn parse(value: &str) -> Result<Self, BrutalError> {
        let trimmed = value.trim();
        let number = trimmed
            .strip_suffix("mbps")
            .or_else(|| trimmed.strip_suffix("Mbps"))
            .unwrap_or(trimmed)
            .trim();
        let rate = number
            .parse::<u64>()
            .map_err(|_| BrutalError(value.trim().to_owned()))?;
        Ok(Self::new(rate))
    }

    /// Configured rate in megabits per second.
    pub fn rate_mbps(&self) -> u64 {
        self.rate_mbps
    }

    /// Configured rate in bytes per second.
    pub fn rate_bps(&self) -> u64 {
        self.rate_mbps.saturating_mul(1_000_000) / 8
    }

    /// Whether loss widens the window (default) or is ignored.
    pub fn loss_compensation(&self) -> bool {
        self.loss_compensation
    }

    /// Enables or disables loss compensation.
    #[must_use]
    pub fn with_loss_compensation(mut self, enabled: bool) -> Self {
        self.loss_compensation = enabled;
        self
    }

    /// Whether the rate is non-zero, i.e. whether Brutal can run at all.
    pub fn is_usable(&self) -> bool {
        self.rate_mbps > 0
    }
}

impl ControllerFactory for BrutalConfig {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(Brutal::new(self, now, current_mtu))
    }
}

/// Unparsable Brutal rate.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid Brutal rate {0:?} (expected megabits per second, e.g. 100)")]
pub struct BrutalError(pub String);

/// One second of ack/loss counters.
#[derive(Debug, Clone, Copy, Default)]
struct Slot {
    second: u64,
    acked: u64,
    lost: u64,
}

/// Brutal sender: a fixed-rate window with loss compensation.
#[derive(Debug, Clone)]
pub(super) struct Brutal {
    config: Arc<BrutalConfig>,
    mtu: u64,
    window: u64,
    ack_rate: f64,
    srtt: Duration,
    slots: [Slot; SLOT_COUNT],
    origin: Instant,
}

impl Brutal {
    fn new(config: Arc<BrutalConfig>, now: Instant, mtu: u16) -> Self {
        let mut sender = Self {
            config,
            mtu: u64::from(mtu),
            window: INITIAL_WINDOW,
            ack_rate: 1.0,
            srtt: Duration::ZERO,
            slots: [Slot::default(); SLOT_COUNT],
            origin: now,
        };
        sender.recompute_window();
        sender
    }

    /// Adds counters to the slot of the current second.
    fn record(&mut self, now: Instant, acked: u64, lost: u64) {
        let second = now.duration_since(self.origin).as_secs();
        let slot = &mut self.slots[(second as usize) % SLOT_COUNT];
        if slot.second != second {
            *slot = Slot {
                second,
                acked: 0,
                lost: 0,
            };
        }
        slot.acked += acked;
        slot.lost += lost;
    }

    /// Recomputes the ack rate over the last five seconds, then the window.
    fn update_ack_rate(&mut self, now: Instant) {
        if !self.config.loss_compensation {
            self.ack_rate = 1.0;
            return;
        }
        let current = now.duration_since(self.origin).as_secs();
        let oldest = current.saturating_sub(SLOT_COUNT as u64 - 1);
        let mut acked = 0u64;
        let mut lost = 0u64;
        for slot in &self.slots {
            if slot.second < oldest || slot.second > current {
                continue;
            }
            acked += slot.acked;
            lost += slot.lost;
        }
        if acked + lost < MIN_SAMPLE_COUNT {
            self.ack_rate = 1.0;
            return;
        }
        let rate = acked as f64 / (acked + lost) as f64;
        self.ack_rate = rate.max(MIN_ACK_RATE);
    }

    /// `rate * srtt / ack_rate`, clamped to one datagram.
    fn recompute_window(&mut self) {
        let rtt = self.srtt.as_secs_f64();
        if rtt <= 0.0 {
            self.window = INITIAL_WINDOW.max(self.mtu);
            return;
        }
        let bytes = self.config.rate_bps() as f64 * rtt / self.ack_rate;
        self.window = (bytes as u64).max(self.mtu);
    }

    /// Test hook for [`Controller::on_ack`] without an `RttEstimator`.
    fn update_rtt(&mut self, now: Instant, rtt: Duration) {
        self.srtt = rtt;
        self.record(now, 1, 0);
        self.update_ack_rate(now);
        self.recompute_window();
    }
}

impl Controller for Brutal {
    fn on_ack(
        &mut self,
        now: Instant,
        _sent: Instant,
        _bytes: u64,
        _app_limited: bool,
        rtt: &RttEstimator,
    ) {
        self.update_rtt(now, rtt.get());
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        _sent: Instant,
        _is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        // quinn reports a batch of lost packets as bytes; count packets.
        let lost = lost_bytes.div_ceil(self.mtu).max(1);
        self.record(now, 0, lost);
        self.update_ack_rate(now);
        self.recompute_window();
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.mtu = u64::from(new_mtu);
        self.recompute_window();
    }

    fn window(&self) -> u64 {
        self.window
    }

    fn metrics(&self) -> ControllerMetrics {
        let mut metrics = ControllerMetrics::default();
        metrics.congestion_window = self.window;
        metrics.pacing_rate = Some(self.config.rate_bps().saturating_mul(8));
        metrics
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        INITIAL_WINDOW
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn controller(rate_mbps: u64) -> Brutal {
        Brutal::new(Arc::new(BrutalConfig::new(rate_mbps)), Instant::now(), 1200)
    }

    #[test]
    fn parses_rates() {
        assert_eq!(BrutalConfig::parse("50").expect("rate").rate_mbps(), 50);
        assert_eq!(
            BrutalConfig::parse(" 50mbps ").expect("rate").rate_mbps(),
            50
        );
        assert_eq!(
            BrutalConfig::parse("50 Mbps").expect("rate").rate_mbps(),
            50
        );
        assert_eq!(
            BrutalConfig::parse("0")
                .expect("zero is parseable")
                .rate_mbps(),
            0
        );
        assert!(BrutalConfig::parse("fast").is_err());
        assert!(BrutalConfig::parse("").is_err());
    }

    #[test]
    fn rate_is_megabits_and_bps_is_bytes() {
        let config = BrutalConfig::new(80);
        assert_eq!(config.rate_bps(), 10_000_000);
        assert!(config.is_usable());
        assert!(!BrutalConfig::new(0).is_usable());
    }

    #[test]
    fn window_follows_rate_and_rtt() {
        let now = Instant::now();
        let mut brutal = controller(80); // 10 MB/s
        brutal.update_rtt(now, Duration::from_millis(100));
        // 10 MB/s * 0.1 s = 1 MB.
        assert_eq!(brutal.window(), 1_000_000);
    }

    #[test]
    fn window_never_drops_below_one_datagram() {
        let now = Instant::now();
        let mut brutal = controller(0);
        brutal.update_rtt(now, Duration::from_micros(1));
        assert_eq!(brutal.window(), 1200);
    }

    #[test]
    fn loss_compensation_widens_the_window() {
        let now = Instant::now();
        let mut brutal = controller(80);
        brutal.update_rtt(now, Duration::from_millis(100));
        let lossless = brutal.window();
        for _ in 0..60 {
            brutal.update_rtt(now, Duration::from_millis(100));
        }
        for _ in 0..20 {
            brutal.on_congestion_event(now, now, false, 1200);
        }
        // 60 acked / 80 total = 0.75, clamped to 0.8.
        assert!(
            (brutal.ack_rate - 0.8).abs() < f64::EPSILON,
            "{}",
            brutal.ack_rate
        );
        assert_eq!(brutal.window(), lossless * 5 / 4);
    }

    #[test]
    fn loss_compensation_can_be_disabled() {
        let now = Instant::now();
        let config = Arc::new(BrutalConfig::new(80).with_loss_compensation(false));
        let mut brutal = Brutal::new(config, now, 1200);
        brutal.update_rtt(now, Duration::from_millis(100));
        let lossless = brutal.window();
        for _ in 0..100 {
            brutal.on_congestion_event(now, now, false, 1200);
        }
        assert_eq!(brutal.ack_rate, 1.0);
        assert_eq!(brutal.window(), lossless);
    }

    #[test]
    fn few_samples_keep_the_ack_rate_at_one() {
        let now = Instant::now();
        let mut brutal = controller(80);
        brutal.update_rtt(now, Duration::from_millis(100));
        for _ in 0..10 {
            brutal.on_congestion_event(now, now, false, 1200);
        }
        assert_eq!(brutal.ack_rate, 1.0);
    }

    #[test]
    fn metrics_report_the_configured_rate() {
        let brutal = controller(80);
        let metrics = brutal.metrics();
        assert_eq!(metrics.congestion_window, brutal.window());
        assert_eq!(metrics.pacing_rate, Some(80_000_000));
        assert_eq!(metrics.ssthresh, None);
    }

    #[test]
    fn clone_box_keeps_the_window() {
        let now = Instant::now();
        let mut brutal = controller(80);
        brutal.update_rtt(now, Duration::from_millis(100));
        let window = brutal.window();
        let clone = brutal.clone_box();
        assert_eq!(clone.window(), window);
    }
}

#[cfg(test)]
mod stress_tests {
    use super::*;

    /// Mini-fuzz of the Brutal controller: random ACK RTTs, random loss
    /// events (including persistent congestion) and random MTUs must never
    /// panic (integer overflow in the rate/window math, slot indexing) and
    /// the window must stay at least one datagram while the MTU is sane.
    #[test]
    fn stress_random_events_never_panic() {
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for rate in [0u64, 1, 80, 10_000, u64::MAX] {
            let origin = Instant::now();
            let mut brutal = Brutal::new(Arc::new(BrutalConfig::new(rate)), origin, 1200);
            let mut now = origin;
            for step in 0..20_000u32 {
                now += Duration::from_micros(next() % 20_000);
                match next() % 4 {
                    0 => {
                        let rtt = Duration::from_nanos(next() % 2_000_000_000);
                        brutal.update_rtt(now, rtt);
                    }
                    1 => brutal.on_congestion_event(now, now, false, next() % 1_000_000),
                    2 => brutal.on_congestion_event(now, now, true, next() % 1_000_000),
                    _ => brutal.on_mtu_update((next() % 65_536) as u16),
                }
                assert!(
                    brutal.window() >= brutal.mtu,
                    "rate {rate} step {step}: window {} below one datagram {}",
                    brutal.window(),
                    brutal.mtu
                );
                assert!(brutal.ack_rate >= MIN_ACK_RATE && brutal.ack_rate <= 1.0);
                let _ = brutal.metrics();
            }
        }
    }
}
