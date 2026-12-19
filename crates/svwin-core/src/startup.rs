//! Startup phase timings (T228).
//!
//! Entry points (desktop CLI/GUI, JNI) record how long each initialisation
//! phase took — settings, subscription load, geo decode, router build, … —
//! and log one summary line, so a startup regression is visible in the log
//! instead of being inferred from wall-clock complaints. [`percentile`]
//! aggregates repeated runs for the bench report (`docs/bench/startup.md`).

use std::time::{Duration, Instant};

/// Phase durations of one startup, in recording order.
#[derive(Debug, Clone)]
pub struct StartupTimings {
    started: Instant,
    phases: Vec<(&'static str, Duration)>,
}

impl Default for StartupTimings {
    fn default() -> Self {
        Self::new()
    }
}

impl StartupTimings {
    /// Starts timing; the first [`Self::record`] typically follows settings
    /// loading, the ones after that measure each subsequent phase.
    pub fn new() -> Self {
        Self {
            started: Instant::now(),
            phases: Vec::new(),
        }
    }

    /// Records one finished phase.
    pub fn record(&mut self, phase: &'static str, duration: Duration) {
        self.phases.push((phase, duration));
    }

    /// Records a phase that just ran, returning its duration for the caller
    /// to reuse in a log line.
    pub fn record_elapsed(&mut self, phase: &'static str, started: Instant) -> Duration {
        let duration = started.elapsed();
        self.record(phase, duration);
        duration
    }

    /// Duration of the first phase recorded under `name`, if any.
    pub fn phase(&self, name: &str) -> Option<Duration> {
        self.phases
            .iter()
            .find(|(recorded, _)| *recorded == name)
            .map(|(_, duration)| *duration)
    }

    /// All recorded phases, in order.
    pub fn phases(&self) -> &[(&'static str, Duration)] {
        &self.phases
    }

    /// Time since [`Self::new`] — the whole startup so far.
    pub fn total(&self) -> Duration {
        self.started.elapsed()
    }

    /// One `info` line: `startup[<context>]: total N ms (phase=X ms, …)`.
    pub fn log(&self, context: &str) {
        let parts: Vec<String> = self
            .phases
            .iter()
            .map(|(phase, duration)| format!("{phase}={}ms", duration.as_millis()))
            .collect();
        log::info!(
            "startup[{context}]: total {} ms ({})",
            self.total().as_millis(),
            parts.join(", ")
        );
    }
}

/// `q`-quantile (`0.0..=1.0`) of `durations`; nearest-rank, `Duration::ZERO`
/// for an empty slice. Used to turn repeated startup runs into p50/p95.
pub fn percentile(durations: &[Duration], q: f64) -> Duration {
    if durations.is_empty() {
        return Duration::ZERO;
    }
    let mut sorted: Vec<Duration> = durations.to_vec();
    sorted.sort_unstable();
    let rank = (q.clamp(0.0, 1.0) * sorted.len() as f64).ceil() as usize;
    sorted[rank.saturating_sub(1).min(sorted.len() - 1)]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_phases_in_order_and_sums_total() {
        let mut timings = StartupTimings::new();
        timings.record("settings", Duration::from_millis(3));
        timings.record("subscription", Duration::from_millis(40));
        assert_eq!(timings.phase("settings"), Some(Duration::from_millis(3)));
        assert_eq!(timings.phase("missing"), None);
        assert_eq!(timings.phases().len(), 2);
        // Recorded durations are the caller's measurements, independent of
        // the wall-clock total (the test records synthetic values).
        let sum: Duration = timings.phases().iter().map(|(_, d)| *d).sum();
        assert_eq!(sum, Duration::from_millis(43));
        assert!(timings.total() >= Duration::ZERO);
    }

    #[test]
    fn percentile_is_nearest_rank() {
        let durations: Vec<Duration> = (1..=10u64).map(Duration::from_millis).collect();
        assert_eq!(percentile(&durations, 0.0), Duration::from_millis(1));
        assert_eq!(percentile(&durations, 0.5), Duration::from_millis(5));
        assert_eq!(percentile(&durations, 0.95), Duration::from_millis(10));
        assert_eq!(percentile(&durations, 1.0), Duration::from_millis(10));
        assert_eq!(percentile(&[], 0.5), Duration::ZERO);
        let shuffled = [Duration::from_millis(9), Duration::from_millis(1)];
        assert_eq!(percentile(&shuffled, 0.5), Duration::from_millis(1));
    }
}
