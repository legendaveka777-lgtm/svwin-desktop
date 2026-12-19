//! QUIC congestion-control simulation: one bottleneck, several controllers.
//!
//! Not a network emulator: packets are byte counts on a fixed 100 µs grid,
//! the bottleneck queue is a fluid drained at the link rate, loss is
//! independent per packet (plus tail drop) and every sender is paced by its
//! own token bucket, like quinn's pacer. It exists to compare the *shape* of
//! four controllers under identical RTT / loss / bandwidth:
//!
//! - `paced`   - a token bucket at the known link rate: the upper bound;
//! - `cubic`   - RFC 8312 growth with a 0.7 multiplicative decrease;
//! - `bbr-v1`  - the classic BBR: min-RTT/max-BW filters, Startup, 8-phase
//!   ProbeBw, loss shrinks the window but not the rate;
//! - `bbr-lite` - this branch's [`BbrEstimator`] (the controller `BbrLite`
//!   wraps for quinn): loss-aware inflight bounds, ECN, PTO-shaped ProbeRtt.
//!
//! Metrics per scenario: goodput, loss, queue delay p50/p99, time to 90% of
//! the path's delivery capacity (in RTTs) and, for two flows, Jain's
//! fairness index.
//!
//! ```text
//! cargo bench -p svwin-bench --bench quic_cc
//! ```

use std::cmp::Reverse;
use std::collections::{BinaryHeap, VecDeque};
use std::time::{Duration, Instant};

use svwin_transport::pacing::{
    BbrEstimator, BbrState, EwmaRtt, MaxBandwidthFilter, MinRttFilter, PacingConfig, RateSampler,
    TokenBucket,
};

/// Packet size on the simulated path.
const MTU: u64 = 1200;
/// Simulation grid.
const TICK: Duration = Duration::from_micros(100);
/// Time before metrics are taken.
const WARMUP: Duration = Duration::from_secs(1);
/// Measured part.
const MEASURE: Duration = Duration::from_secs(3);
/// Queue limit as a time at the link rate.
const QUEUE_TIME: Duration = Duration::from_millis(50);
/// Packets one sender may hand to the path per tick.
const TX_BATCH: u64 = 64;
/// Queue delay above which ECN marks CE (when the path supports ECN).
const ECN_QUEUE: Duration = Duration::from_millis(5);

/// Controller under test.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Paced,
    Cubic,
    BbrV1,
    BbrLite,
}

impl Kind {
    const ALL: [Kind; 4] = [Kind::Paced, Kind::Cubic, Kind::BbrV1, Kind::BbrLite];

    fn label(self) -> &'static str {
        match self {
            Kind::Paced => "paced",
            Kind::Cubic => "cubic",
            Kind::BbrV1 => "bbr-v1",
            Kind::BbrLite => "bbr-lite",
        }
    }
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

/// The congestion controller of one flow.
enum Cc {
    /// Ideal pacer at `rate`, bytes per second.
    Paced(u64),
    Cubic(Cubic),
    BbrV1(Box<BbrV1>),
    BbrLite(Box<BbrEstimator>),
}

impl Cc {
    fn new(kind: Kind, now: Instant, capacity: f64) -> Self {
        match kind {
            Kind::Paced => Cc::Paced(capacity as u64),
            Kind::Cubic => Cc::Cubic(Cubic::new(MTU as f64)),
            Kind::BbrV1 => Cc::BbrV1(Box::new(BbrV1::new(now, MTU))),
            Kind::BbrLite => Cc::BbrLite(Box::new(BbrEstimator::new(
                PacingConfig::enabled().with_mtu(MTU as usize),
                now,
            ))),
        }
    }

    fn on_ack(&mut self, now: Instant, sent: Instant, bytes: u64, rtt: Duration) {
        match self {
            Cc::Paced(_) => {}
            Cc::Cubic(cubic) => cubic.on_ack(now, bytes),
            Cc::BbrV1(bbr) => bbr.on_ack(now, sent, bytes, rtt),
            Cc::BbrLite(bbr) => bbr.on_ack(now, sent, bytes, rtt),
        }
    }

    fn on_loss(&mut self, now: Instant, lost: u64, srtt: Duration) {
        match self {
            Cc::Paced(_) => {}
            Cc::Cubic(cubic) => cubic.on_loss(now, srtt),
            Cc::BbrV1(bbr) => bbr.on_loss(lost),
            Cc::BbrLite(bbr) => bbr.on_loss(now, lost, false),
        }
    }

    fn on_ecn(&mut self, now: Instant, srtt: Duration) {
        match self {
            Cc::Paced(_) => {}
            // Cubic and BBRv1 treat a CE mark like a loss (one reduction).
            Cc::Cubic(cubic) => cubic.on_loss(now, srtt),
            Cc::BbrV1(bbr) => bbr.on_loss(MTU),
            Cc::BbrLite(bbr) => bbr.on_ecn(now),
        }
    }

    fn window(&self) -> u64 {
        match self {
            Cc::Paced(_) => u64::MAX / 4,
            Cc::Cubic(cubic) => cubic.window(),
            Cc::BbrV1(bbr) => bbr.window(),
            Cc::BbrLite(bbr) => bbr.cwnd(),
        }
    }

    fn pacing_rate(&self, srtt: Duration) -> u64 {
        match self {
            Cc::Paced(rate) => *rate,
            Cc::Cubic(cubic) => cubic.pacing_rate(srtt),
            Cc::BbrV1(bbr) => bbr.pacing_rate(),
            Cc::BbrLite(bbr) => bbr.pacing_rate(),
        }
    }
}

/// RFC 8312 Cubic, in bytes (`C` scaled by the MTU so the time term is in
/// seconds and the window in bytes).
struct Cubic {
    mtu: f64,
    cwnd: f64,
    w_max: f64,
    k: f64,
    epoch: Option<Instant>,
    ssthresh: f64,
    last_cut: Option<Instant>,
}

/// Cubic's `C` constant, per packet per second cubed.
const CUBIC_C: f64 = 0.4;

impl Cubic {
    fn new(mtu: f64) -> Self {
        Self {
            mtu,
            cwnd: 10.0 * mtu,
            w_max: 0.0,
            k: 0.0,
            epoch: None,
            ssthresh: f64::INFINITY,
            last_cut: None,
        }
    }

    fn window(&self) -> u64 {
        self.cwnd.max(2.0 * self.mtu) as u64
    }

    fn pacing_rate(&self, srtt: Duration) -> u64 {
        let rtt = srtt.max(Duration::from_millis(1)).as_secs_f64();
        (self.cwnd / rtt) as u64
    }

    fn on_ack(&mut self, now: Instant, bytes: u64) {
        if self.cwnd < self.ssthresh {
            self.cwnd += bytes as f64;
            return;
        }
        let Some(epoch) = self.epoch else {
            self.epoch = Some(now);
            return;
        };
        let t = now.saturating_duration_since(epoch).as_secs_f64();
        let c = CUBIC_C * self.mtu;
        let target = c * (t - self.k).powi(3) + self.w_max;
        if target > self.cwnd {
            self.cwnd += (target - self.cwnd) / self.cwnd * bytes as f64;
        } else {
            // TCP-friendly region: at least Reno's linear growth.
            self.cwnd += bytes as f64 * (self.mtu / self.cwnd);
        }
        self.cwnd = self.cwnd.max(2.0 * self.mtu);
    }

    fn on_loss(&mut self, now: Instant, srtt: Duration) {
        // One reduction per recovery episode (an RTT).
        if self.last_cut.is_some_and(|cut| {
            now.saturating_duration_since(cut) < srtt.max(Duration::from_millis(1))
        }) {
            return;
        }
        self.last_cut = Some(now);
        self.w_max = self.cwnd;
        self.cwnd *= 0.7;
        self.ssthresh = self.cwnd;
        self.epoch = Some(now);
        let c = CUBIC_C * self.mtu;
        self.k = ((self.w_max - self.cwnd) / c).max(0.0).cbrt();
        self.cwnd = self.cwnd.max(2.0 * self.mtu);
    }
}

/// Classic BBRv1 (draft-cardwell) on the shared filters.
struct BbrV1 {
    mtu: u64,
    min_rtt: MinRttFilter,
    max_bw: MaxBandwidthFilter,
    sampler: RateSampler,
    srtt: EwmaRtt,
    state: BbrState,
    cycle: usize,
    cycle_start: Instant,
    round_start: Instant,
    full_bw: f64,
    full_bw_rounds: u32,
    pacing_rate: f64,
    cwnd: u64,
    round_lost: u64,
}

/// BBRv1 startup gain: `2/ln(2)`.
const BBR_HIGH_GAIN: f64 = 2.885;
/// BBRv1 ProbeBw gain cycle.
const BBR_CYCLE: [f64; 8] = [1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0];

impl BbrV1 {
    fn new(now: Instant, mtu: u64) -> Self {
        Self {
            mtu,
            min_rtt: MinRttFilter::new(Duration::from_secs(10)),
            max_bw: MaxBandwidthFilter::new(Duration::from_secs(2)),
            sampler: RateSampler::default(),
            srtt: EwmaRtt::default(),
            state: BbrState::Startup,
            cycle: 0,
            cycle_start: now,
            round_start: now,
            full_bw: 0.0,
            full_bw_rounds: 0,
            pacing_rate: 1_250_000.0,
            cwnd: 10 * mtu,
            round_lost: 0,
        }
    }

    fn window(&self) -> u64 {
        self.cwnd
    }

    fn pacing_rate(&self) -> u64 {
        self.pacing_rate as u64
    }

    fn gain(&self) -> f64 {
        match self.state {
            BbrState::Startup => BBR_HIGH_GAIN,
            BbrState::Drain => 1.0 / BBR_HIGH_GAIN,
            BbrState::ProbeBw => BBR_CYCLE[self.cycle % BBR_CYCLE.len()],
            BbrState::ProbeRtt => 1.0,
        }
    }

    fn on_ack(&mut self, now: Instant, _sent: Instant, bytes: u64, rtt: Duration) {
        self.srtt.sample(rtt);
        self.min_rtt.sample(now, rtt);
        let floor = self.srtt.srtt().max(Duration::from_millis(1)) / 4;
        if let Some(rate) = self.sampler.sample(now, bytes, floor) {
            self.max_bw.sample(now, rate);
        }
        let min_rtt = self
            .min_rtt
            .min(now)
            .unwrap_or(Duration::from_millis(1))
            .max(Duration::from_micros(1));
        if now.saturating_duration_since(self.round_start) >= min_rtt {
            self.round_start = now;
            self.round_lost = 0;
            match self.state {
                BbrState::Startup => {
                    let bw = self.max_bw.max(now).unwrap_or(0.0);
                    if bw < self.full_bw * 1.25 {
                        self.full_bw_rounds += 1;
                    } else {
                        self.full_bw = bw;
                        self.full_bw_rounds = 0;
                    }
                    if self.full_bw_rounds >= 3 {
                        self.state = BbrState::Drain;
                    }
                }
                BbrState::Drain => {
                    self.state = BbrState::ProbeBw;
                    self.cycle = 0;
                    self.cycle_start = now;
                }
                BbrState::ProbeBw => {
                    if now.saturating_duration_since(self.cycle_start) >= min_rtt {
                        self.cycle_start = now;
                        self.cycle = (self.cycle + 1) % BBR_CYCLE.len();
                    }
                }
                BbrState::ProbeRtt => {}
            }
        }
        let max_bw = self.max_bw.max(now).unwrap_or(1_250_000.0);
        let bdp = min_rtt.as_secs_f64() * max_bw;
        self.cwnd = ((2.0 * bdp) as u64).max(4 * self.mtu);
        self.pacing_rate = (max_bw * self.gain()).max(1.0);
    }

    fn on_loss(&mut self, lost: u64) {
        self.round_lost += lost;
        // The rate is not cut; the window pays for the loss.
        self.cwnd = self.cwnd.saturating_sub(lost).max(4 * self.mtu);
        if self.state == BbrState::Startup && self.round_lost > self.cwnd / 4 {
            self.state = BbrState::Drain;
        }
    }
}

/// One flow: its controller, RTT estimate, window accounting and pacer.
struct Flow {
    cc: Cc,
    srtt: EwmaRtt,
    inflight: u64,
    bucket: TokenBucket,
}

impl Flow {
    fn new(kind: Kind, now: Instant, capacity: f64, initial_rate: u64) -> Self {
        Self {
            cc: Cc::new(kind, now, capacity),
            srtt: EwmaRtt::default(),
            inflight: 0,
            bucket: TokenBucket::new(initial_rate, MTU as usize, now),
        }
    }

    fn srtt(&self) -> Duration {
        self.srtt.srtt().max(Duration::from_millis(1))
    }
}

/// Metrics of one run, measured after [`WARMUP`].
#[derive(Debug, Clone, Copy, Default)]
struct Outcome {
    goodput_mbps: f64,
    loss_percent: f64,
    delay_p50_ms: f64,
    delay_p99_ms: f64,
    /// Time to 90% of the path's delivery capacity, in RTTs.
    convergence_rtts: f64,
    /// Jain's fairness index over the flows' goodput.
    fairness: f64,
}

/// One ACK in flight: due time, sequence (tie-break), flow, bytes, send time,
/// whether the packet was ECN-CE marked.
type Ack = (Duration, u64, usize, u64, Duration, bool);

fn simulate(
    rtt: Duration,
    loss: f64,
    capacity_mbps: f64,
    kind: Kind,
    flows: usize,
    ecn: bool,
    seed: u64,
) -> Outcome {
    let capacity = capacity_mbps * 1e6 / 8.0; // bytes/s
    let queue_limit = capacity * QUEUE_TIME.as_secs_f64();
    let dt = TICK.as_secs_f64();
    let tick_bytes = capacity * dt;
    let origin = Instant::now();
    let total = WARMUP + MEASURE;
    let initial_rate = (capacity / 8.0).clamp(50_000.0, 1_250_000.0) as u64;

    // The same seed for every controller of a scenario: they all see the
    // same loss pattern.
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15
        ^ (rtt.as_millis() as u64) << 32
        ^ ((loss * 1e6) as u64) << 16
        ^ capacity_mbps as u64
        ^ flows as u64
        ^ seed.wrapping_mul(0xA24B_AED4_963E_E407));
    let mut queue = 0.0f64;
    let mut paths: Vec<Flow> = (0..flows)
        .map(|_| Flow::new(kind, origin, capacity, initial_rate))
        .collect();
    let mut acks: BinaryHeap<Reverse<Ack>> = BinaryHeap::new();
    let mut seq = 0u64;

    // Measured-period counters.
    let mut m_sent = 0u64;
    let mut m_ok = 0u64;
    let mut m_lost = 0u64;
    let mut m_ok_per_flow = vec![0u64; flows];
    let mut delays: Vec<Duration> = Vec::new();

    // Convergence: delivered bytes in the last RTT, per flow.
    let mut recent: Vec<VecDeque<(Duration, u64)>> = vec![VecDeque::new(); flows];
    let mut recent_bytes = vec![0u64; flows];
    let mut converged: Option<Duration> = None;
    let threshold = 0.9 * capacity * (1.0 - loss);

    let mut elapsed = Duration::ZERO;
    while elapsed < total {
        let now = origin + elapsed;
        let measured = elapsed >= WARMUP;

        // 1. Drain the bottleneck.
        queue = (queue - tick_bytes).max(0.0);

        // 2. Deliver due ACKs.
        while let Some(&Reverse((due, _, flow, bytes, sent, ce))) = acks.peek() {
            if due > elapsed {
                break;
            }
            acks.pop();
            let path = &mut paths[flow];
            path.inflight = path.inflight.saturating_sub(bytes);
            let ack_now = origin + due;
            let sent_at = origin + sent;
            let sample = due.saturating_sub(sent);
            path.srtt.sample(sample);
            let srtt = path.srtt();
            path.cc.on_ack(ack_now, sent_at, bytes, sample);
            if ce {
                path.cc.on_ecn(ack_now, srtt);
            }
            if measured {
                m_ok += bytes;
                m_ok_per_flow[flow] += bytes;
                delays.push(sample.saturating_sub(rtt));
            }
            recent[flow].push_back((elapsed, bytes));
            recent_bytes[flow] += bytes;
        }

        // Convergence of the aggregate delivery rate over one RTT.
        for (deliveries, window_bytes) in recent.iter_mut().zip(recent_bytes.iter_mut()) {
            while deliveries
                .front()
                .is_some_and(|&(at, _)| elapsed.saturating_sub(at) > rtt)
            {
                let (_, bytes) = deliveries.pop_front().expect("checked");
                *window_bytes -= bytes;
            }
        }
        if converged.is_none() && elapsed > rtt {
            let delivered: u64 = recent_bytes.iter().sum();
            let rate = delivered as f64 / rtt.as_secs_f64();
            if rate >= threshold {
                converged = Some(elapsed);
            }
        }

        // 3. Send according to each flow's window and pace.
        for (flow, path) in paths.iter_mut().enumerate() {
            let rate = path.cc.pacing_rate(path.srtt());
            path.bucket.set_rate(rate.max(1), now);
            let mut budget = path
                .cc
                .window()
                .saturating_sub(path.inflight)
                .min(TX_BATCH * MTU);
            while budget >= MTU {
                if !path.bucket.try_consume(MTU as usize, now) {
                    break;
                }
                budget -= MTU;
                path.inflight += MTU;
                if measured {
                    m_sent += MTU;
                }
                if rng.unit() < loss {
                    if measured {
                        m_lost += MTU;
                    }
                    path.inflight -= MTU;
                    let srtt = path.srtt();
                    path.cc.on_loss(now, MTU, srtt);
                } else if queue + MTU as f64 > queue_limit {
                    if measured {
                        m_lost += MTU;
                    }
                    path.inflight -= MTU;
                    queue = queue_limit;
                    let srtt = path.srtt();
                    path.cc.on_loss(now, MTU, srtt);
                } else {
                    queue += MTU as f64;
                    let queue_delay = Duration::from_secs_f64(queue / capacity);
                    let ce = ecn && queue_delay > ECN_QUEUE;
                    acks.push(Reverse((
                        elapsed + rtt + queue_delay,
                        seq,
                        flow,
                        MTU,
                        elapsed,
                        ce,
                    )));
                    seq += 1;
                }
            }
        }
        elapsed += TICK;
    }

    let goodput_mbps = m_ok as f64 * 8.0 / (MEASURE.as_secs_f64() * 1e6);
    let loss_percent = if m_sent == 0 {
        0.0
    } else {
        m_lost as f64 * 100.0 / m_sent as f64
    };
    delays.sort_unstable();
    let p50 = percentile(&delays, 50).as_secs_f64() * 1e3;
    let p99 = percentile(&delays, 99).as_secs_f64() * 1e3;
    let fairness = {
        let sum = m_ok_per_flow.iter().sum::<u64>() as f64;
        let squares = m_ok_per_flow
            .iter()
            .map(|&x| (x as f64) * (x as f64))
            .sum::<f64>();
        if squares == 0.0 {
            1.0
        } else {
            sum * sum / (flows as f64 * squares)
        }
    };
    Outcome {
        goodput_mbps,
        loss_percent,
        delay_p50_ms: p50,
        delay_p99_ms: p99,
        convergence_rtts: converged.map_or(f64::NAN, |at| at.as_secs_f64() / rtt.as_secs_f64()),
        fairness,
    }
}

fn percentile(sorted: &[Duration], percent: usize) -> Duration {
    if sorted.is_empty() {
        return Duration::ZERO;
    }
    let index = (sorted.len() - 1) * percent / 100;
    sorted[index]
}

fn main() {
    println!("# QUIC congestion-control simulation\n");
    println!(
        "grid {} us, warmup {} s, measure {} s, queue {} ms, MTU {MTU}, ECN off",
        TICK.as_micros(),
        WARMUP.as_secs(),
        MEASURE.as_secs(),
        QUEUE_TIME.as_millis()
    );
    println!();
    println!(
        "| RTT | loss | link | cc | goodput Mbit/s | loss % | queue p50 ms | queue p99 ms | conv RTT |"
    );
    println!("|---:|---:|---:|---|---:|---:|---:|---:|---:|");
    let only = std::env::var("QUIC_CC_ONLY").ok();
    for rtt_ms in [10u64, 50, 150] {
        for loss_percent in [0u64, 1, 3, 5] {
            for link_mbps in [10.0f64, 50.0, 200.0] {
                if let Some(only) = &only {
                    let expected = format!("{rtt_ms},{loss_percent},{link_mbps:.0}");
                    if only != &expected {
                        continue;
                    }
                }
                for kind in Kind::ALL {
                    let outcome = simulate(
                        Duration::from_millis(rtt_ms),
                        loss_percent as f64 / 100.0,
                        link_mbps,
                        kind,
                        1,
                        false,
                        0,
                    );
                    println!(
                        "| {rtt_ms} ms | {loss_percent}% | {link_mbps:.0} Mbit/s | {} | {:.2} | {:.2} | {:.2} | {:.2} | {:.1} |",
                        kind.label(),
                        outcome.goodput_mbps,
                        outcome.loss_percent,
                        outcome.delay_p50_ms,
                        outcome.delay_p99_ms,
                        outcome.convergence_rtts,
                    );
                }
            }
        }
    }

    println!();
    println!("## Two flows, 50 ms RTT, 50 Mbit/s (Jain fairness)");
    println!();
    println!("| loss | cc | goodput Mbit/s | fairness | queue p99 ms |");
    println!("|---:|---|---:|---:|---:|");
    for loss_percent in [0u64, 1, 3, 5] {
        // The ideal pacer is not a congestion controller: with two flows it
        // would each send at the full link rate.
        for kind in [Kind::Cubic, Kind::BbrV1, Kind::BbrLite] {
            // Tail-drop collisions make one run noisy: average three seeds.
            let runs: Vec<Outcome> = (0..3)
                .map(|seed| {
                    simulate(
                        Duration::from_millis(50),
                        loss_percent as f64 / 100.0,
                        50.0,
                        kind,
                        2,
                        false,
                        seed,
                    )
                })
                .collect();
            let mean = |f: fn(&Outcome) -> f64| runs.iter().map(f).sum::<f64>() / runs.len() as f64;
            println!(
                "| {loss_percent}% | {} | {:.2} | {:.3} | {:.2} |",
                kind.label(),
                mean(|o| o.goodput_mbps),
                mean(|o| o.fairness),
                mean(|o| o.delay_p99_ms),
            );
        }
    }

    println!();
    println!("## ECN, 50 ms RTT, 50 Mbit/s, 1% loss");
    println!();
    println!("| cc | ECN off Mbit/s | ECN on Mbit/s | ECN on p99 ms |");
    println!("|---|---:|---:|---:|");
    for kind in [Kind::Cubic, Kind::BbrV1, Kind::BbrLite] {
        let mut off = 0.0;
        let mut on = 0.0;
        let mut p99 = 0.0;
        for seed in 0..3 {
            off +=
                simulate(Duration::from_millis(50), 0.01, 50.0, kind, 1, false, seed).goodput_mbps;
            let run = simulate(Duration::from_millis(50), 0.01, 50.0, kind, 1, true, seed);
            on += run.goodput_mbps;
            p99 += run.delay_p99_ms;
        }
        println!(
            "| {} | {:.2} | {:.2} | {:.2} |",
            kind.label(),
            off / 3.0,
            on / 3.0,
            p99 / 3.0,
        );
    }
}
