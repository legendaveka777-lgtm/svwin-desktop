//! Pacing simulation: one bottleneck link, three senders, one matrix.
//!
//! Not a network emulator: packets are byte counts on a fixed 100 µs grid,
//! the bottleneck queue is a fluid drained at the link rate, and loss is
//! independent per packet. It exists to compare the *shape* of three senders
//! under identical RTT / loss / bandwidth:
//!
//! - `burst` - the pre-pacing path: a Reno window sent as one burst whenever
//!   ACKs free it (what `write_batch` does to the device without a pacer);
//! - `paced` - a token bucket at the known link rate (the ideal pacer);
//! - `bbr`   - this branch's [`Pacer`]: token bucket + BBR-like estimator,
//!   rate and BDP learned only from ACK/delay samples;
//! - `auto`  - the default policy: the same pacer, but the clean-path guard
//!   decides per window whether the token bucket may pace at all.
//!
//! Metrics per scenario: goodput, loss (the retransmit proxy), queue delay
//! p50/p99 and rate stability (coefficient of variation of the pacing rate
//! after warmup).
//!
//! ```text
//! cargo bench -p svwin-bench --bench pacing
//! ```

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use svwin_transport::pacing::{Pacer, PacingConfig, TokenBucket};

/// Packet size on the simulated path.
const MTU: usize = 1200;
/// Simulation grid.
const TICK: Duration = Duration::from_micros(100);
/// Time before metrics are taken: the estimators need to converge.
const WARMUP: Duration = Duration::from_secs(1);
/// Measured part.
const MEASURE: Duration = Duration::from_secs(3);
/// Queue limit as a time at the link rate (a 100 ms shallow buffer).
const QUEUE_TIME: Duration = Duration::from_millis(100);
/// One send batch, matching the stack's `TX_BATCH`.
const TX_BATCH: usize = 64;

/// Sender model under test.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Sender {
    Burst,
    Paced,
    Bbr,
    Auto,
}

impl Sender {
    const ALL: [Sender; 4] = [Sender::Burst, Sender::Paced, Sender::Bbr, Sender::Auto];

    fn label(self) -> &'static str {
        match self {
            Sender::Burst => "burst",
            Sender::Paced => "paced",
            Sender::Bbr => "bbr",
            Sender::Auto => "auto",
        }
    }
}

/// Metrics of one run, measured after [`WARMUP`].
#[derive(Debug, Clone, Copy, Default)]
struct Outcome {
    goodput_mbps: f64,
    loss_percent: f64,
    delay_p50_ms: f64,
    delay_p99_ms: f64,
    rate_cv: f64,
    rate_changes: u64,
}

/// Deterministic xorshift64 for reproducible loss.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    /// Uniform in [0, 1).
    fn unit(&mut self) -> f64 {
        (self.next() >> 11) as f64 / (1u64 << 53) as f64
    }
}

fn simulate(rtt: Duration, loss: f64, capacity_mbps: f64, sender: Sender) -> Outcome {
    let capacity = capacity_mbps * 1e6 / 8.0; // bytes/s
    let queue_limit = capacity * QUEUE_TIME.as_secs_f64();
    let dt = TICK.as_secs_f64();
    let tick_bytes = capacity * dt;
    let origin = Instant::now();
    let total = WARMUP + MEASURE;

    let mut rng =
        Rng(0x9E37_79B9_7F4A_7C15 ^ (rtt.as_millis() as u64) << 32 ^ (capacity_mbps as u64));
    let mut queue = 0.0f64;
    let mut inflight = 0u64;
    let mut cwnd = 10.0 * MTU as f64;
    let mut ssthresh = f64::INFINITY;
    let mut pacer = Pacer::new(
        PacingConfig::enabled()
            .with_mtu(MTU)
            .with_initial_rate((capacity / 8.0).max(50_000.0) as u64),
        origin,
    );
    let mut fixed = TokenBucket::new(capacity as u64, MTU, origin);
    // (due, bytes, rtt sample)
    let mut acks: VecDeque<(Duration, u64, Duration)> = VecDeque::new();

    let mut sent = 0u64;
    let mut ok = 0u64;
    let mut lost = 0u64;
    // The same counters over the measured period only: startup overshoot is
    // a transient and must not be averaged into steady-state loss.
    let mut m_sent = 0u64;
    let mut m_ok = 0u64;
    let mut m_lost = 0u64;
    let mut delays: Vec<Duration> = Vec::new();
    let mut rates: Vec<f64> = Vec::new();
    let mut rate_changes = 0u64;
    let mut last_rate = pacer.rate();
    let trace = std::env::var("PACING_TRACE").is_ok() && sender == Sender::Bbr;
    let mut next_trace = Duration::ZERO;

    let mut elapsed = Duration::ZERO;
    while elapsed < total {
        let now = origin + elapsed;
        let measured = elapsed >= WARMUP;

        // 1. Drain the bottleneck.
        queue = (queue - tick_bytes).max(0.0);
        // 2. Deliver ACKs that came due.
        while acks.front().is_some_and(|&(due, ..)| due <= elapsed) {
            let (due, bytes, rtt_sample) = acks.pop_front().expect("checked");
            // The pacer's clock is the exact ACK time, not the tick time:
            // quantising delivery to the 100 us grid would inflate the
            // measured rate (many ACKs in one tick).
            let ack_now = origin + due;
            inflight = inflight.saturating_sub(bytes);
            match sender {
                Sender::Burst => {
                    if cwnd < ssthresh {
                        cwnd += bytes as f64;
                    } else {
                        cwnd += MTU as f64 * MTU as f64 / cwnd.max(MTU as f64);
                    }
                }
                Sender::Paced => {}
                Sender::Bbr | Sender::Auto => {
                    let sent_at = ack_now.checked_sub(rtt_sample).unwrap_or(ack_now);
                    pacer.on_ack(ack_now, sent_at, bytes, rtt_sample);
                    let rate = pacer.rate();
                    if trace && elapsed >= next_trace {
                        next_trace = elapsed + Duration::from_millis(250);
                        let m = pacer.metrics(ack_now);
                        eprintln!(
                            "t={:>6.2}s rate={:>10.0} B/s maxbw={:>10.0} minrtt={:>6.1}ms srtt={:>6.1}ms cwnd={:>8} state={:?} inflight={}",
                            elapsed.as_secs_f64(),
                            rate as f64,
                            m.max_bw,
                            m.min_rtt.as_secs_f64() * 1e3,
                            m.srtt.as_secs_f64() * 1e3,
                            m.cwnd,
                            m.state,
                            inflight,
                        );
                    }
                    if measured {
                        rates.push(rate as f64);
                        if rate != last_rate {
                            rate_changes += 1;
                            last_rate = rate;
                        }
                    }
                }
            }
        }

        // 3. Send according to the sender model.
        let mut budget = match sender {
            Sender::Burst => ((cwnd - inflight as f64).max(0.0) as usize).min(TX_BATCH * MTU),
            Sender::Paced => usize::MAX,
            Sender::Bbr => ((pacer.cwnd().saturating_sub(inflight)) as usize).min(TX_BATCH * MTU),
            // With the breaker open the guard behaves like the burst path:
            // the window is not the limiter, the device is.
            Sender::Auto => {
                if pacer.pacing() {
                    ((pacer.cwnd().saturating_sub(inflight)) as usize).min(TX_BATCH * MTU)
                } else {
                    TX_BATCH * MTU
                }
            }
        };
        while budget >= MTU {
            let allowed = match sender {
                Sender::Burst => true,
                Sender::Paced => fixed.try_consume(MTU, now),
                Sender::Bbr => pacer.on_send(MTU, now).is_none(),
                Sender::Auto => !pacer.pacing() || pacer.on_send(MTU, now).is_none(),
            };
            if !allowed {
                break;
            }
            budget -= MTU;
            sent += MTU as u64;
            if measured {
                m_sent += MTU as u64;
            }
            inflight += MTU as u64;

            // Independent random loss, then tail drop.
            let queue_delay = Duration::from_secs_f64(queue / capacity);
            if rng.unit() < loss {
                lost += MTU as u64;
                if measured {
                    m_lost += MTU as u64;
                }
                inflight -= MTU as u64;
                match sender {
                    Sender::Burst => {
                        cwnd = (cwnd / 2.0).max(2.0 * MTU as f64);
                        ssthresh = cwnd;
                    }
                    Sender::Paced => {}
                    Sender::Bbr | Sender::Auto => pacer.on_loss(now, MTU as u64, false),
                }
            } else if queue + MTU as f64 > queue_limit {
                lost += MTU as u64;
                if measured {
                    m_lost += MTU as u64;
                }
                inflight -= MTU as u64;
                queue = queue_limit;
                match sender {
                    Sender::Burst => {
                        cwnd = (cwnd / 2.0).max(2.0 * MTU as f64);
                        ssthresh = cwnd;
                    }
                    Sender::Paced => {}
                    Sender::Bbr | Sender::Auto => pacer.on_loss(now, MTU as u64, false),
                }
            } else {
                ok += MTU as u64;
                if measured {
                    m_ok += MTU as u64;
                }
                queue += MTU as f64;
                let rtt_sample = rtt + queue_delay;
                let due = elapsed + rtt_sample;
                acks.push_back((due, MTU as u64, rtt_sample));
                if measured {
                    delays.push(queue_delay);
                }
            }
        }
        elapsed += TICK;
    }

    // Goodput and loss over the measured period: bytes that entered the
    // bottleneck without being lost, divided by the measurement time.
    let _ = (sent, ok, lost);
    let goodput_mbps = m_ok as f64 * 8.0 / (MEASURE.as_secs_f64() * 1e6);
    let loss_percent = if m_sent == 0 {
        0.0
    } else {
        m_lost as f64 * 100.0 / m_sent as f64
    };
    delays.sort_unstable();
    let p50 = percentile(&delays, 50).as_secs_f64() * 1e3;
    let p99 = percentile(&delays, 99).as_secs_f64() * 1e3;
    let rate_cv = {
        let mean = rates.iter().sum::<f64>() / rates.len().max(1) as f64;
        let var = rates.iter().map(|r| (r - mean).powi(2)).sum::<f64>() / rates.len().max(1) as f64;
        var.sqrt() / mean.max(1.0)
    };
    Outcome {
        goodput_mbps,
        loss_percent,
        delay_p50_ms: p50,
        delay_p99_ms: p99,
        rate_cv,
        rate_changes,
    }
}

fn percentile(sorted: &[Duration], percent: usize) -> Duration {
    if sorted.is_empty() {
        return Duration::ZERO;
    }
    let index = (sorted.len() - 1) * percent / 100;
    sorted[index]
}

/// Wall time of the pacer's decision path: one `on_send` + one `on_ack`.
fn pacer_cpu_ns_per_op(iterations: usize) -> f64 {
    let origin = Instant::now();
    let mut pacer = Pacer::new(
        PacingConfig::enabled()
            .with_mtu(MTU)
            .with_initial_rate(1_000_000_000),
        origin,
    );
    let mut now = origin;
    let start = Instant::now();
    for _ in 0..iterations {
        now += Duration::from_micros(20);
        let _ = pacer.on_send(MTU, now);
        pacer.on_ack(
            now,
            now - Duration::from_millis(10),
            MTU as u64,
            Duration::from_millis(10),
        );
    }
    start.elapsed().as_secs_f64() * 1e9 / iterations as f64
}

fn main() {
    println!("# pacing simulation\n");
    println!(
        "grid {} us, warmup {} s, measure {} s, queue {} ms, MTU {MTU}",
        TICK.as_micros(),
        WARMUP.as_secs(),
        MEASURE.as_secs(),
        QUEUE_TIME.as_millis()
    );
    println!();
    println!(
        "| RTT | loss | link | sender | goodput Mbit/s | loss % | queue p50 ms | queue p99 ms | rate CV | rate changes |"
    );
    println!("|---:|---:|---:|---|---:|---:|---:|---:|---:|---:|");
    for rtt_ms in [1u64, 10, 50, 150] {
        for loss_percent in [0u64, 1, 3] {
            for link_mbps in [10.0f64, 50.0, 200.0] {
                for sender in Sender::ALL {
                    if let Ok(only) = std::env::var("PACING_ONLY") {
                        let expected = format!("{rtt_ms},{loss_percent},{link_mbps:.0}");
                        if only != expected {
                            continue;
                        }
                    }
                    let outcome = simulate(
                        Duration::from_millis(rtt_ms),
                        loss_percent as f64 / 100.0,
                        link_mbps,
                        sender,
                    );
                    println!(
                        "| {rtt_ms} ms | {loss_percent}% | {link_mbps:.0} Mbit/s | {} | {:.2} | {:.2} | {:.2} | {:.2} | {:.3} | {} |",
                        sender.label(),
                        outcome.goodput_mbps,
                        outcome.loss_percent,
                        outcome.delay_p50_ms,
                        outcome.delay_p99_ms,
                        outcome.rate_cv,
                        outcome.rate_changes,
                    );
                }
            }
        }
    }
    println!();
    println!(
        "pacer CPU: {:.1} ns per on_send+on_ack",
        pacer_cpu_ns_per_op(1_000_000)
    );
}
