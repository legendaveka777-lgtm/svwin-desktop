//! Event-level tail histograms for the steady-state stands (T334).
//!
//! `scripts/bench/steady.sh` used to read only p99 over 1-second windows: with
//! ~300 points the p99 has ±1 point of error, and the tail *inside* a window is
//! invisible. A stand that owns its events emits one `HIST` line over **all**
//! events of a block instead; the harness parses the buckets and compares them
//! with the window p99.
//!
//! Format (one line, parsed by the report inside `steady.sh`):
//!
//! ```text
//! HIST label=<name> unit=<unit> n=<events> min=<v> max=<v> p50=<v> p99=<v> p999=<v> buckets=<k>:<count>,...
//! ```
//!
//! `k` is a bucket index on a fixed log grid: bucket `k` is
//! `[10^(k/10), 10^((k+1)/10))` in `unit`, `k = 0` also holds everything below
//! `1` and `k = BUCKETS-1` everything above. The grid is fixed (not derived
//! from the data), so histograms of different blocks merge by summing counts.

/// Buckets per decade: `10^(k/20)`, a 12 % bucket width.
pub const BUCKETS_PER_DECADE: usize = 20;
/// Grid buckets covering `1 .. 10^8` of the unit (microseconds: 1 µs .. 100 s).
pub const BUCKETS: usize = 160;

/// Fixed-grid bucket of `value` (in the histogram's unit).
pub fn bucket_index(value: f64) -> usize {
    if !value.is_finite() || value <= 0.0 {
        return 0;
    }
    let index = (BUCKETS_PER_DECADE as f64 * value.log10()).floor();
    if index < 0.0 {
        0
    } else {
        (index as usize).min(BUCKETS - 1)
    }
}

/// Lower edge of bucket `k` in the histogram's unit.
pub fn bucket_edge(k: usize) -> f64 {
    10f64.powf(k as f64 / BUCKETS_PER_DECADE as f64)
}

/// Formats the event histogram of `values` (already in `unit`).
///
/// Returns an empty string for no events. The caller prints the line; the
/// values are sorted in place.
pub fn hist_line(label: &str, unit: &str, values: &mut [f64]) -> String {
    if values.is_empty() {
        return String::new();
    }
    values.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let n = values.len();
    let pick = |p: f64| values[(((n - 1) as f64 * p).round() as usize).min(n - 1)];
    let mut counts = [0u64; BUCKETS];
    for &value in values.iter() {
        counts[bucket_index(value)] += 1;
    }
    let buckets = counts
        .iter()
        .enumerate()
        .filter(|(_, count)| **count > 0)
        .map(|(k, count)| format!("{k}:{count}"))
        .collect::<Vec<_>>()
        .join(",");
    format!(
        "HIST label={label} unit={unit} n={n} min={:.1} max={:.1} p50={:.1} p99={:.1} p999={:.1} buckets={buckets}",
        values[0],
        values[n - 1],
        pick(0.50),
        pick(0.99),
        pick(0.999),
    )
}

/// [`hist_line`] for durations: values are converted to microseconds.
pub fn hist_line_us(label: &str, values: &mut [std::time::Duration]) -> String {
    let mut us: Vec<f64> = values.iter().map(|d| d.as_secs_f64() * 1e6).collect();
    hist_line(label, "us", &mut us)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grid_is_stable() {
        assert_eq!(bucket_index(0.5), 0);
        assert_eq!(bucket_index(1.0), 0);
        assert_eq!(bucket_index(10.0), BUCKETS_PER_DECADE);
        assert_eq!(bucket_index(99.0), BUCKETS_PER_DECADE * 2 - 1);
        assert_eq!(bucket_index(1e9), BUCKETS - 1);
        assert!((bucket_edge(BUCKETS_PER_DECADE) - 10.0).abs() < 1e-9);
    }

    #[test]
    fn histogram_counts_every_event() {
        let mut values = vec![32.0, 33.0, 100.0, 1000.0, 1e6];
        let line = hist_line("test", "us", &mut values);
        assert!(line.starts_with("HIST label=test unit=us n=5 "));
        assert!(line.contains("p50=100.0"));
        assert!(line.contains("p99=1000000.0"));
        let total: u64 = line
            .split("buckets=")
            .nth(1)
            .unwrap()
            .split(',')
            .map(|pair| pair.split(':').nth(1).unwrap().parse::<u64>().unwrap())
            .sum();
        assert_eq!(total, 5);
    }
}
