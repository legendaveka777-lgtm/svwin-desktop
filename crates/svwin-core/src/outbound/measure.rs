//! Measurement helpers for the ignored outbound micro-benchmarks.
//!
//! Every protocol module has one `measure_*` test that moves a fixed payload
//! through the real outbound (loopback mock or a real Xray oracle) and prints
//! machine-readable lines:
//!
//! ```text
//! cargo test --release -p svwin-core --lib vmess::tests::measure -- --ignored --nocapture
//! ```
//!
//! `cpu_us_per_mib` is process CPU time (client and, for in-process mock
//! servers, the mock too) per MiB of payload; `mbit_s` is goodput. Both are
//! only comparable A/B inside one window on one host.

use std::time::{Duration, Instant};

/// CPU time (user + system) consumed by this process so far.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) fn process_cpu() -> Duration {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid out-pointer for the duration of the call.
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_PROCESS_CPUTIME_ID, &mut ts) };
    assert_eq!(rc, 0, "clock_gettime(CLOCK_PROCESS_CPUTIME_ID)");
    Duration::new(ts.tv_sec.max(0) as u64, ts.tv_nsec.max(0) as u32)
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub(crate) fn process_cpu() -> Duration {
    Duration::ZERO
}

/// Runs `task`, prints one measurement line for `bytes` transferred and
/// returns `(cpu, wall)` of the run.
pub(crate) async fn run<F>(label: &str, run: usize, bytes: u64, task: F) -> (Duration, Duration)
where
    F: std::future::Future<Output = ()>,
{
    let cpu = process_cpu();
    let start = Instant::now();
    task.await;
    let wall = start.elapsed();
    let cpu = process_cpu() - cpu;
    let mib = bytes as f64 / (1024.0 * 1024.0);
    println!(
        "MEASURE {label} run={run} mib={mib:.2} cpu_us={} wall_ms={:.3} cpu_us_per_mib={:.2} mbit_s={:.1}",
        cpu.as_micros(),
        wall.as_secs_f64() * 1e3,
        cpu.as_secs_f64() * 1e6 / mib,
        mib * 8.0 * 1024.0 * 1024.0 / wall.as_secs_f64() / 1e6,
    );
    (cpu, wall)
}

/// Median of `samples` (the empty input gives zero).
pub(crate) fn median(mut samples: Vec<Duration>) -> Duration {
    samples.sort_unstable();
    samples.get(samples.len() / 2).copied().unwrap_or_default()
}

/// Prints the summary line of one measurement test.
pub(crate) fn summary(label: &str, bytes: u64, samples: Vec<Duration>) {
    let mib = bytes as f64 / (1024.0 * 1024.0);
    let median = median(samples);
    println!(
        "MEDIAN {label} cpu_us_per_mib={:.2} over {mib:.2} MiB",
        median.as_secs_f64() * 1e6 / mib
    );
}
