//! BBR-like congestion control for the QUIC outbounds.
//!
//! [`svwin_transport::pacing`] is the controller: a windowed minimum RTT, a
//! windowed maximum delivery rate, `BDP = min_rtt * max_bw`, a pacing rate of
//! `gain * max_bw` and a window of `cwnd_gain * BDP`. This module adapts it to
//! `quinn`'s [`Controller`] trait so the QUIC pacer (which derives its rate
//! from the window and the smoothed RTT) schedules exactly that.
//!
//! Difference from `quinn`'s BBR: loss never cuts the bandwidth estimate, so
//! a 1% loss path keeps its rate instead of collapsing into recovery. The
//! window carries the loss response (Startup ends early, ProbeRtt re-measures
//! the floor), which is the property T166 asked for.
//!
//! ECN-CE marks reach the controller as congestion events with zero lost
//! bytes; they are routed to [`BbrEstimator::on_ecn`] (cap the window, stop
//! probing) instead of the loss path, so a CE mark never triggers a
//! retransmission-shaped backoff. The wire format is untouched: ECN is
//! negotiated per RFC 9000 and quinn already sends ECT(0) when the path
//! allows it, so this remains a purely client-side decision.

use std::any::Any;
use std::sync::Arc;
use std::time::Instant;

use quinn::congestion::{Controller, ControllerFactory, ControllerMetrics};
use quinn_proto::RttEstimator;
use svwin_transport::pacing::{BbrEstimator, PacingConfig};

/// Initial congestion window, matching quinn's own NewReno default.
const INITIAL_WINDOW: u64 = 10 * 1200;

/// Configuration of [`BbrLite`]: the shared pacing parameters.
#[derive(Clone, Debug, Default)]
pub struct BbrLiteConfig {
    pacing: PacingConfig,
}

impl BbrLiteConfig {
    /// Creates the configuration from the shared pacing parameters.
    pub fn new(pacing: PacingConfig) -> Self {
        Self { pacing }
    }
}

impl ControllerFactory for BbrLiteConfig {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        let pacing = PacingConfig {
            mtu: current_mtu.max(1200) as usize,
            ..self.pacing
        };
        Box::new(BbrLite {
            estimator: BbrEstimator::new(pacing, now),
        })
    }
}

/// BBR-like controller for one QUIC connection.
#[derive(Debug, Clone)]
pub struct BbrLite {
    estimator: BbrEstimator,
}

impl Controller for BbrLite {
    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &RttEstimator,
    ) {
        self.estimator.on_ack(now, sent, bytes, rtt.get());
        if app_limited {
            self.estimator.on_app_limited(now);
        }
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        app_limited: bool,
        _largest_packet_num_acked: Option<u64>,
    ) {
        self.estimator.on_ack_end(now, in_flight);
        if app_limited {
            self.estimator.on_app_limited(now);
        }
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        _sent: Instant,
        is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        if lost_bytes == 0 && !is_persistent_congestion {
            // quinn reports an ECN-CE increase as a congestion event with
            // no lost bytes (RFC 9002 §7.3): congestion without loss.
            self.estimator.on_ecn(now);
        } else {
            self.estimator
                .on_loss(now, lost_bytes, is_persistent_congestion);
        }
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.estimator.set_mtu(new_mtu);
    }

    fn window(&self) -> u64 {
        self.estimator.cwnd()
    }

    fn metrics(&self) -> ControllerMetrics {
        let mut metrics = ControllerMetrics::default();
        metrics.congestion_window = self.estimator.cwnd();
        // Bits per second, like every QUIC qlog field.
        metrics.pacing_rate = Some(self.estimator.pacing_rate().saturating_mul(8));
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
    use svwin_transport::pacing::BbrState;

    fn controller(mtu: u16) -> BbrLite {
        let config = Arc::new(BbrLiteConfig::new(PacingConfig::default()));
        let built = config.build(Instant::now(), mtu);
        *built.into_any().downcast::<BbrLite>().expect("BbrLite")
    }

    #[test]
    fn starts_with_the_initial_window() {
        let controller = controller(1200);
        assert_eq!(controller.window(), controller.initial_window());
        assert!(controller.window() >= 1200);
    }

    #[test]
    fn metrics_are_populated() {
        let controller = controller(1200);
        let metrics = controller.metrics();
        assert_eq!(metrics.congestion_window, controller.window());
        assert!(metrics.pacing_rate.is_some_and(|rate| rate > 0));
    }

    #[test]
    fn ecn_events_are_congestion_without_loss() {
        let mut controller = controller(1200);
        let before = controller.window();
        let rate = controller.estimator.pacing_rate();
        // quinn reports an ECN-CE increase as a congestion event with no
        // lost bytes (RFC 9002 §7.3).
        controller.on_congestion_event(Instant::now(), Instant::now(), false, 0);
        assert!(controller.estimator.ecn_alpha() > 0.0);
        assert_eq!(controller.estimator.pacing_rate(), rate);
        assert_ne!(controller.estimator.state(), BbrState::ProbeRtt);
        assert_eq!(controller.window(), before);
    }

    #[test]
    fn persistent_congestion_is_pto_shaped_not_loss_shaped() {
        let mut controller = controller(1200);
        let rate = controller.estimator.pacing_rate();
        controller.on_congestion_event(Instant::now(), Instant::now(), true, 1200);
        assert_eq!(controller.estimator.state(), BbrState::ProbeRtt);
        assert_eq!(controller.window(), 1200 * 4);
        assert_eq!(controller.estimator.pacing_rate(), rate, "no rate halving");
    }

    #[test]
    fn mtu_update_never_shrinks_below_four_packets() {
        let mut controller = controller(1500);
        controller.on_mtu_update(1200);
        assert!(controller.window() >= 1200 * 4);
    }

    #[test]
    fn clone_keeps_the_window() {
        let controller = controller(1200);
        let window = controller.window();
        assert_eq!(controller.clone_box().window(), window);
    }
}

#[cfg(test)]
mod stress_tests {
    use std::time::Duration;

    use super::*;

    /// Mini-fuzz of the quinn `Controller` surface: random congestion
    /// events (loss, persistent congestion, ECN-shaped zero-loss), random
    /// ACK-batch ends and random MTUs (including 0 and `u16::MAX`, which
    /// only a hostile caller would pass) must never panic and never leave
    /// the window at zero or the pacing rate non-positive.
    #[test]
    fn stress_random_events_keep_the_controller_bounded() {
        let mut state = 0x2545_f491_4f6c_dd1du64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for mtu in [1200u16, 1500, 9000, u16::MAX] {
            let config = Arc::new(BbrLiteConfig::new(PacingConfig::default()));
            let mut controller = config.build(Instant::now(), mtu);
            let mut now = Instant::now();
            for step in 0..20_000u32 {
                now += Duration::from_micros(next() % 10_000);
                match next() % 4 {
                    0 => controller.on_congestion_event(now, now, false, next() % 200_000),
                    1 => controller.on_congestion_event(now, now, true, next() % 200_000),
                    2 => controller.on_end_acks(
                        now,
                        next() % 10_000_000,
                        next() % 2 == 0,
                        Some(next()),
                    ),
                    _ => controller.on_mtu_update((next() % 65_536) as u16),
                }
                assert!(
                    controller.window() > 0,
                    "mtu {mtu} step {step}: zero window"
                );
                let metrics = controller.metrics();
                assert_eq!(metrics.congestion_window, controller.window());
                if let Some(rate) = metrics.pacing_rate {
                    assert!(rate > 0, "mtu {mtu} step {step}: zero pacing rate");
                }
                // A clone must observe the same state; the QUIC driver clones
                // the controller for migration.
                let clone = controller.clone_box();
                assert_eq!(clone.window(), controller.window());
            }
        }
    }
}
