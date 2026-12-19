//! Adaptive health-probe measurements (T243), `docs/bench/health-adaptive.md`.
//!
//! Two layers, labelled as such in the output:
//! - a virtual-clock schedule over a 600 s window driven by the production
//!   [`AdaptiveProbePolicy`] (and the legacy fixed cadence for "before"):
//!   probe counts/times are exact, because the policy is deterministic and
//!   the monitor mirrors the simulated loop (first probe at t=0, then
//!   outcome/traffic-driven waits);
//! - real loopback probes through [`ProbePath::Tunnel`] against a local
//!   HTTP server: per-probe latency, process CPU ticks and application
//!   bytes (request + response payload, TCP/TLS overhead excluded), used
//!   to scale the virtual counts to bytes/CPU.
//!
//! Wakeups: probe wakeups equal probe counts here; the monitor additionally
//! ticks every 1 s for the T225 route fingerprint in both versions
//! (600 ticks per 600 s, unchanged by this task - see the report).

use std::time::{Duration, Instant};

use svwin_core::outbound::Target;
use svwin_desktop::supervisor::{AdaptiveProbePolicy, ProbeOutcome, ProbePath};
use svwin_proto::vless::VlessAddress;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const WINDOW_SECS: u64 = 600;
const BASE: Duration = Duration::from_secs(30);
const TIMEOUT: Duration = Duration::from_secs(5);
const RTT: Duration = Duration::from_millis(120);
const REAL_PROBES: usize = 200;
const RESPONSE: &[u8] = b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n";

fn fixed_probe_times(window: Duration) -> Vec<Duration> {
    let mut times = Vec::new();
    let mut t = Duration::ZERO;
    loop {
        times.push(t);
        t += BASE;
        if t > window {
            return times;
        }
    }
}

/// Mirrors `spawn_monitor`: probe at t=0 (no traffic sample yet), then wait
/// by outcome; under continuous traffic every later wakeup skips the probe.
fn adaptive_schedule(window: Duration, traffic: bool) -> (Vec<Duration>, usize) {
    let mut policy = AdaptiveProbePolicy::new(BASE, true);
    let mut probes = vec![Duration::ZERO];
    let mut checks = 0usize;
    let mut t = Duration::ZERO;
    loop {
        let wait = if traffic {
            policy.interval_after_traffic()
        } else {
            policy.interval_after_outcome(&ProbeOutcome::Success(RTT))
        };
        t += wait;
        if t > window {
            return (probes, checks);
        }
        checks += 1;
        if !traffic {
            probes.push(t);
        }
    }
}

/// Policy grown to its cap by stable successes (the worst detection phase).
fn grown_policy() -> AdaptiveProbePolicy {
    let mut policy = AdaptiveProbePolicy::new(BASE, true);
    while policy.current_interval() < policy.max_interval() {
        policy.interval_after_outcome(&ProbeOutcome::Success(RTT));
    }
    policy
}

/// Detection delay when the server dies `offset` after a successful probe
/// at the capped interval: rest of the wait, one timed-out probe, the
/// fast reset, second timed-out probe (the verdict).
fn adaptive_detection(offset: Duration) -> Duration {
    let mut policy = grown_policy();
    let remaining = policy.max_interval() - offset;
    let after_first = policy.interval_after_outcome(&ProbeOutcome::Timeout);
    remaining + TIMEOUT + after_first + TIMEOUT
}

fn fixed_detection(offset: Duration) -> Duration {
    (BASE - offset) + TIMEOUT + BASE + TIMEOUT
}

fn sweep<F: Fn(Duration) -> Duration>(interval: Duration, f: F) -> (Duration, Duration) {
    let steps = 20;
    let mut max = Duration::ZERO;
    let mut total = Duration::ZERO;
    for i in 0..steps {
        let offset = interval / steps * i;
        let value = f(offset);
        max = max.max(value);
        total += value;
    }
    (max, total / steps)
}

fn proc_cpu_ticks() -> u64 {
    let stat = std::fs::read_to_string("/proc/self/stat").unwrap_or_default();
    let Some((_, rest)) = stat.rsplit_once(')') else {
        return 0;
    };
    let fields: Vec<&str> = rest.split_whitespace().collect();
    // After the comm in parentheses, fields start at field 3 (state):
    // utime is field 14 (index 11), stime field 15 (index 12).
    let ticks = |index: usize| {
        fields
            .get(index)
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0)
    };
    ticks(11) + ticks(12)
}

fn voluntary_switches() -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    status
        .lines()
        .find_map(|line| line.strip_prefix("voluntary_ctxt_switches:"))
        .and_then(|value| value.trim().parse::<u64>().ok())
        .unwrap_or(0)
}

fn request_bytes() -> usize {
    format!(
        "GET /generate_204 HTTP/1.1\r\nHost: 127.0.0.1\r\nUser-Agent: SvWin/{}\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        env!("CARGO_PKG_VERSION")
    )
    .len()
}

async fn real_probe_cost() -> (usize, Duration, u64, u64) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buffer = [0u8; 1024];
                let _ = socket.read(&mut buffer).await;
                let _ = socket.write_all(RESPONSE).await;
            });
        }
    });
    let target = Target {
        address: VlessAddress::Ipv4(std::net::Ipv4Addr::LOCALHOST),
        port: addr.port(),
    };
    let started = Instant::now();
    let mut successes = 0usize;
    for _ in 0..REAL_PROBES {
        match ProbePath::Tunnel
            .probe(&target, Duration::from_secs(2))
            .await
        {
            ProbeOutcome::Success(_) => successes += 1,
            other => panic!("probe failed: {other:?}"),
        }
    }
    (
        successes,
        started.elapsed(),
        proc_cpu_ticks(),
        voluntary_switches(),
    )
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let window = Duration::from_secs(WINDOW_SECS);
    let fixed = fixed_probe_times(window);
    let (adaptive_idle, _) = adaptive_schedule(window, false);
    let (adaptive_traffic, traffic_checks) = adaptive_schedule(window, true);

    let per_probe_bytes = (request_bytes() + RESPONSE.len()) as u64;
    let cpu_before = proc_cpu_ticks();
    let switches_before = voluntary_switches();
    let (successes, real_elapsed, cpu_after, switches_after) = real_probe_cost().await;
    let real_latency = real_elapsed / REAL_PROBES as u32;

    let fmt_times = |times: &[Duration]| {
        times
            .iter()
            .map(|t| t.as_secs().to_string())
            .collect::<Vec<_>>()
            .join(",")
    };
    println!("== T243 health-adaptive measurements ==");
    println!(
        "window={WINDOW_SECS}s base={}s timeout={}s rtt={}ms (policy max={}s fast={}s)",
        BASE.as_secs(),
        TIMEOUT.as_secs(),
        RTT.as_millis(),
        AdaptiveProbePolicy::new(BASE, true)
            .max_interval()
            .as_secs(),
        AdaptiveProbePolicy::new(BASE, true)
            .fast_interval()
            .as_secs(),
    );
    println!("-- virtual schedule (exact policy arithmetic) --");
    println!(
        "idle fixed   : probes={} times=[{}]",
        fixed.len(),
        fmt_times(&fixed)
    );
    println!(
        "idle adaptive: probes={} times=[{}]",
        adaptive_idle.len(),
        fmt_times(&adaptive_idle)
    );
    println!("traffic fixed   : probes={}", fixed.len());
    println!(
        "traffic adaptive: probes={} times=[{}] skipped-checks={}",
        adaptive_traffic.len(),
        fmt_times(&adaptive_traffic),
        traffic_checks
    );
    let (fixed_max, fixed_mean) = sweep(BASE, fixed_detection);
    let (adaptive_max, adaptive_mean) = sweep(
        AdaptiveProbePolicy::new(BASE, true).max_interval(),
        adaptive_detection,
    );
    println!(
        "detection fixed   : worst={}s mean(sweep)={}s bound={}s",
        fixed_max.as_secs(),
        fixed_mean.as_secs(),
        AdaptiveProbePolicy::new(BASE, false)
            .detection_bound(TIMEOUT)
            .as_secs()
    );
    println!(
        "detection adaptive: worst={}s mean(sweep)={}s bound={}s",
        adaptive_max.as_secs(),
        adaptive_mean.as_secs(),
        AdaptiveProbePolicy::new(BASE, true)
            .detection_bound(TIMEOUT)
            .as_secs()
    );
    println!("-- real loopback probes (ProbePath::Tunnel, local HTTP 204) --");
    println!(
        "probes={successes}/{REAL_PROBES} total_wall={:.2}ms per_probe_wall={:.3}ms",
        real_elapsed.as_secs_f64() * 1e3,
        real_latency.as_secs_f64() * 1e3,
    );
    println!(
        "cpu_ticks_delta={} (10ms/tick, both counters) voluntary_ctxt_switches_delta={}",
        cpu_after.saturating_sub(cpu_before),
        switches_after.saturating_sub(switches_before)
    );
    println!(
        "app_bytes_per_probe={per_probe_bytes} (request {} + response {})",
        request_bytes(),
        RESPONSE.len()
    );
    println!("-- scaled per-600s estimates (virtual counts x real per-probe cost) --");
    for (label, count) in [
        ("idle fixed", fixed.len()),
        ("idle adaptive", adaptive_idle.len()),
        ("traffic fixed", fixed.len()),
        ("traffic adaptive", adaptive_traffic.len()),
    ] {
        println!(
            "{label}: probes={count} app_bytes={} probe_wall_ms={:.2}",
            per_probe_bytes * count as u64,
            real_latency.as_secs_f64() * 1e3 * count as f64,
        );
    }
    println!(
        "route-fingerprint ticks (T225, unchanged): {} per {}s in both versions",
        WINDOW_SECS, WINDOW_SECS
    );
}
