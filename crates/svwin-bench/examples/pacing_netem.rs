//! Pacer over a real netem bottleneck, inside a throwaway network namespace.
//!
//! Unlike `benches/pacing.rs` (a fluid simulation), this drives the real
//! [`Pacer`] over real UDP sockets whose packets cross a real `tc netem`
//! qdisc: real queueing, real delay, real random loss, real ACK clock.
//!
//! ```bash
//! sudo -n unshare -Urn target/release/examples/pacing_netem \
//!     --delay-ms 10 --loss 1 --bw-mbit 100 --seconds 20 --flows 1
//! ```
//!
//! netem is attached to `lo`, so every packet (data and ACK) crosses it
//! once: a one-way delay `d` shows up as `2d` in the measured RTT. The
//! sender is window-limited by `Pacer::cwnd()` and rate-limited by its
//! token bucket, exactly like `stack.rs`'s write path; ACKs carry a
//! cumulative byte count and the sender feeds each one back with
//! `Pacer::on_ack`, and packets that stay unacknowledged past a timeout are
//! declared lost with `Pacer::on_loss`.
//!
//! Output: one `RESULT` line per flow and one aggregate (goodput, loss,
//! RTT/queue p50/p99, Jain fairness). The cumulative delivered bytes are
//! also written to `--counter` for `scripts/bench/steady.sh netem`.

use std::io;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use svwin_transport::pacing::{Pacer, PacingConfig, PacingMode};

/// Datagram size on the path.
const MTU: usize = 1200;
/// Data header: 8-byte sequence number (payload is filler).
const HEADER: usize = 8;
/// ACK payload: cumulative delivered bytes, u64.
const ACK_LEN: usize = 8;

struct Params {
    rtt_ms: u64,
    loss: f64,
    bw_mbit: f64,
    seconds: u64,
    counter: Option<String>,
    flows: usize,
    seed: u64,
    queue_limit: u32,
}

impl Params {
    fn parse(args: impl Iterator<Item = String>) -> Self {
        let mut params = Self {
            rtt_ms: 20,
            loss: 0.0,
            bw_mbit: 100.0,
            seconds: 10,
            counter: None,
            flows: 1,
            seed: 1,
            queue_limit: 0,
        };
        let mut args = args.peekable();
        while let Some(arg) = args.next() {
            let mut value = || args.next().expect("missing value");
            match arg.as_str() {
                "--rtt-ms" => params.rtt_ms = value().parse().expect("rtt"),
                "--loss" => params.loss = value().parse().expect("loss"),
                "--bw-mbit" => params.bw_mbit = value().parse().expect("bw"),
                "--seconds" => params.seconds = value().parse().expect("seconds"),
                "--counter" => params.counter = Some(value()),
                "--flows" => params.flows = value().parse().expect("flows"),
                "--seed" => params.seed = value().parse().expect("seed"),
                "--queue-limit" => params.queue_limit = value().parse().expect("limit"),
                other => panic!("unknown argument {other}"),
            }
        }
        params
    }
}

/// Deterministic xorshift64: only the data payload varies between packets.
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
}

/// netem queue limit in packets: one BDP (a standard buffer sizing for a
/// congestion-controlled path), at least 256 packets, or the explicit flag.
fn queue_limit(params: &Params) -> u32 {
    if params.queue_limit > 0 {
        return params.queue_limit;
    }
    let bdp_bytes = params.rtt_ms as f64 / 1000.0 * params.bw_mbit * 1e6 / 8.0;
    ((bdp_bytes / MTU as f64) as u32).clamp(256, 100_000)
}

fn cmd(program: &str, args: &[&str]) -> io::Result<()> {
    let status = Command::new(program).args(args).status()?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "{program} {} failed",
            args.join(" ")
        )))
    }
}

/// Shapes only the data direction: an ingress filter on `lo` redirects
/// packets addressed to the receiver ports into `ifb0`, whose netem qdisc
/// carries the delay / loss / rate. ACKs (addressed to the senders'
/// ephemeral ports) are not shaped, so the configured loss is exactly the
/// data loss and the configured delay is exactly one RTT.
fn shaped(params: &Params, ports: &[u16], add: bool) -> io::Result<()> {
    if !add {
        let _ = cmd("tc", &["qdisc", "del", "dev", "ifb0", "root"]);
        let _ = cmd("tc", &["qdisc", "del", "dev", "lo", "ingress"]);
        let _ = cmd("ip", &["link", "del", "ifb0"]);
        return Ok(());
    }
    cmd("ip", &["link", "add", "ifb0", "type", "ifb"])?;
    cmd("ip", &["link", "set", "ifb0", "up"])?;
    cmd(
        "tc",
        &["qdisc", "add", "dev", "lo", "handle", "ffff:", "ingress"],
    )?;
    for port in ports {
        cmd(
            "tc",
            &[
                "filter",
                "add",
                "dev",
                "lo",
                "parent",
                "ffff:",
                "protocol",
                "ip",
                "u32",
                "match",
                "ip",
                "dport",
                &format!("{port}"),
                "0xffff",
                "action",
                "mirred",
                "egress",
                "redirect",
                "dev",
                "ifb0",
            ],
        )?;
    }
    cmd(
        "tc",
        &[
            "qdisc",
            "replace",
            "dev",
            "ifb0",
            "root",
            "netem",
            "delay",
            &format!("{}ms", params.rtt_ms),
            "loss",
            &format!("{}%", params.loss),
            "rate",
            &format!("{}mbit", params.bw_mbit),
            "limit",
            &queue_limit(params).to_string(),
        ],
    )
}

fn loopback() -> io::Result<()> {
    cmd("ip", &["link", "set", "lo", "up"])
}

/// What one flow measured over the whole run.
#[derive(Default)]
struct FlowOutcome {
    delivered: u64,
    lost: u64,
    sent: u64,
    /// RTT samples, microseconds, one per ACK.
    rtt_us: Vec<u64>,
}

fn percentile(sorted: &[u64], percent: usize) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    sorted[(sorted.len() - 1) * percent / 100]
}

fn main() {
    let params = Params::parse(std::env::args().skip(1));
    if let Err(error) = run(&params) {
        eprintln!("pacing_netem: {error}");
        std::process::exit(1);
    }
}

fn run(params: &Params) -> io::Result<()> {
    loopback()?;
    let result = measure(params);
    shaped(params, &[], false)?;
    result
}

fn measure(params: &Params) -> io::Result<()> {
    let origin = Instant::now();
    let total = Duration::from_secs(params.seconds);
    let stop = Arc::new(AtomicBool::new(false));
    let delivered_total = Arc::new(AtomicU64::new(0));
    let lost_total = Arc::new(AtomicU64::new(0));
    let sent_total = Arc::new(AtomicU64::new(0));

    if let Some(path) = &params.counter {
        std::fs::write(path, b"0")?;
    }

    // One receiver per flow: ACK every data packet by sequence number.
    let mut receivers = Vec::new();
    let mut ports = Vec::new();
    for _ in 0..params.flows {
        let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        sock.set_read_timeout(Some(Duration::from_millis(50)))?;
        ports.push(sock.local_addr()?.port());
        let stop = Arc::clone(&stop);
        receivers.push(std::thread::spawn(move || {
            let mut buf = [0u8; MTU];
            while !stop.load(Ordering::Relaxed) {
                match sock.recv_from(&mut buf) {
                    Ok((len, from)) if len >= HEADER => {
                        let seq = u64::from_le_bytes(buf[..HEADER].try_into().expect("header"));
                        let _ = sock.send_to(&seq.to_le_bytes(), from);
                    }
                    Ok(_) => {}
                    Err(error)
                        if matches!(
                            error.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                        ) => {}
                    Err(_) => break,
                }
            }
        }));
    }

    // One sender per flow.
    shaped(params, &ports, true)?;
    let mut senders = Vec::new();
    for (flow, port) in ports.iter().enumerate().take(params.flows) {
        let target: SocketAddr = (Ipv4Addr::LOCALHOST, *port).into();
        let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        sock.connect(target)?;
        sock.set_nonblocking(true)?;
        let stop = Arc::clone(&stop);
        let delivered_total = Arc::clone(&delivered_total);
        let lost_total = Arc::clone(&lost_total);
        let sent_total = Arc::clone(&sent_total);
        let seed = params
            .seed
            .wrapping_add(flow as u64)
            .wrapping_mul(0x9E37_79B9_7F4A_7C15);
        senders.push(std::thread::spawn(move || {
            send_flow(sock, stop, delivered_total, lost_total, sent_total, seed)
        }));
    }

    // Monitor: refresh the counter file until the run is over.
    while origin.elapsed() < total {
        std::thread::sleep(Duration::from_millis(100));
        if let Some(path) = &params.counter {
            let _ = std::fs::write(path, delivered_total.load(Ordering::Relaxed).to_string());
        }
    }
    stop.store(true, Ordering::Relaxed);

    let mut per_flow = Vec::new();
    for handle in senders {
        per_flow.push(handle.join().expect("sender thread"));
    }
    for handle in receivers {
        handle.join().expect("receiver thread");
    }

    let elapsed = total.as_secs_f64();
    let mut goodputs = Vec::new();
    let mut all_rtt = Vec::new();
    for (flow, outcome) in per_flow.iter_mut().enumerate() {
        let goodput = outcome.delivered as f64 * 8.0 / elapsed / 1e6;
        goodputs.push(goodput);
        let base = outcome.rtt_us.iter().copied().min().unwrap_or(0);
        let mut queue: Vec<u64> = outcome
            .rtt_us
            .iter()
            .map(|rtt| rtt.saturating_sub(base))
            .collect();
        queue.sort_unstable();
        let p50 = percentile(&queue, 50) as f64 / 1000.0;
        let p99 = percentile(&queue, 99) as f64 / 1000.0;
        println!(
            "RESULT flow={flow} goodput_mbps={goodput:.2} delivered={} sent={} lost={} loss_pct={:.2} base_rtt_ms={:.2} queue_p50_ms={p50:.2} queue_p99_ms={p99:.2}",
            outcome.delivered,
            outcome.sent,
            outcome.lost,
            if outcome.sent == 0 {
                0.0
            } else {
                outcome.lost as f64 * 100.0 / outcome.sent as f64
            },
            base as f64 / 1000.0,
        );
        all_rtt.append(&mut outcome.rtt_us);
    }
    all_rtt.sort_unstable();
    let sum: f64 = goodputs.iter().sum();
    let squares: f64 = goodputs.iter().map(|x| x * x).sum();
    let fairness = if squares == 0.0 {
        1.0
    } else {
        sum * sum / (goodputs.len() as f64 * squares)
    };
    let lost = lost_total.load(Ordering::Relaxed);
    let sent = sent_total.load(Ordering::Relaxed);
    println!(
        "RESULT total goodput_mbps={sum:.2} fairness={fairness:.3} loss_pct={:.2} sent={sent} lost={lost} rtt_p50_ms={:.2} rtt_p99_ms={:.2}",
        if sent == 0 {
            0.0
        } else {
            lost as f64 * 100.0 / sent as f64
        },
        percentile(&all_rtt, 50) as f64 / 1000.0,
        percentile(&all_rtt, 99) as f64 / 1000.0,
    );
    Ok(())
}

/// One sender: window from the pacer, tokens from its bucket, feedback from
/// cumulative ACKs and a loss timeout.
fn send_flow(
    sock: UdpSocket,
    stop: Arc<AtomicBool>,
    delivered_total: Arc<AtomicU64>,
    lost_total: Arc<AtomicU64>,
    sent_total: Arc<AtomicU64>,
    seed: u64,
) -> FlowOutcome {
    let mut rng = Rng(seed | 1);
    let mut pacer = Pacer::new(
        PacingConfig::enabled()
            .with_mtu(MTU)
            .with_mode(PacingMode::On),
        Instant::now(),
    );
    let mut outcome = FlowOutcome::default();
    // Sent times indexed by sequence number (a ring wide enough for any
    // window this harness reaches: 2^17 packets = 157 MB at MTU 1200).
    const RING: usize = 1 << 17;
    let mask = RING - 1;
    let mut sent_at: Vec<Option<(u64, Instant)>> = vec![None; RING];
    // Oldest sequence number not yet acked or declared lost.
    let mut oldest = 0u64;
    let mut seq = 0u64;
    let mut inflight = 0u64;
    let mut data = vec![0u8; MTU];
    let mut ack = [0u8; ACK_LEN];
    // ACK aggregation: one `on_ack` per RTT (clamped). Cumulative ACKs
    // arrive compressed by the qdisc, and the estimator's rate sample
    // divides by the gap between two calls: feeding every ACK would turn one
    // burst into a rate overestimate (BBR's own rate sample uses the data
    // send times for exactly this reason).
    let mut acked_since = 0u64;
    let mut last_acked_at = Instant::now();
    let mut newest_sent_at = Instant::now();
    let mut newest_rtt = Duration::ZERO;
    let trace = std::env::var("NETEM_TRACE").is_ok();
    let start = Instant::now();
    let mut next_trace = Duration::ZERO;

    while !stop.load(Ordering::Relaxed) {
        let now = Instant::now();
        let mut progress = false;
        // ACKs: one per delivered packet, carrying its sequence number.
        loop {
            match sock.recv(&mut ack) {
                Ok(ACK_LEN) => {
                    let acked = u64::from_le_bytes(ack);
                    // No reordering on the path: an ACK for `acked` means
                    // every lower sequence number still pending was lost
                    // (packet-threshold detection, as in RFC 9002).
                    while oldest < acked {
                        let slot = (oldest as usize) & mask;
                        if sent_at[slot].is_some_and(|(sent_seq, _)| sent_seq == oldest) {
                            sent_at[slot] = None;
                            inflight = inflight.saturating_sub(MTU as u64);
                            outcome.lost += MTU as u64;
                            lost_total.fetch_add(MTU as u64, Ordering::Relaxed);
                            pacer.on_loss(now, MTU as u64, false);
                        }
                        oldest += 1;
                    }
                    let slot = (acked as usize) & mask;
                    if let Some((sent_seq, sent)) = sent_at[slot]
                        && sent_seq == acked
                    {
                        sent_at[slot] = None;
                        progress = true;
                        inflight = inflight.saturating_sub(MTU as u64);
                        delivered_total.fetch_add(MTU as u64, Ordering::Relaxed);
                        outcome.delivered += MTU as u64;
                        let rtt = now.saturating_duration_since(sent);
                        if trace && rtt < Duration::from_millis(15) {
                            eprintln!("  short rtt {:.2}ms seq={acked}", rtt.as_secs_f64() * 1e3);
                        }
                        outcome.rtt_us.push(rtt.as_micros() as u64);
                        acked_since += MTU as u64;
                        newest_sent_at = sent;
                        newest_rtt = rtt;
                    }
                }
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(_) => break,
            }
        }
        // Flush aggregated ACK feedback once per RTT (clamped): the qdisc
        // releases packets in bursts, so a shorter window overestimates the
        // rate by the burst factor; over a whole RTT the burst averages out.
        let flush = pacer
            .metrics(now)
            .srtt
            .clamp(Duration::from_millis(20), Duration::from_millis(100));
        if acked_since > 0 && now.saturating_duration_since(last_acked_at) >= flush {
            if trace {
                let dt = now.saturating_duration_since(last_acked_at);
                eprintln!(
                    "  flush bytes={acked_since} dt={:.2}ms rate={:.1}MB/s srtt={:.1}ms",
                    dt.as_secs_f64() * 1e3,
                    acked_since as f64 / dt.as_secs_f64() / 1e6,
                    pacer.metrics(now).srtt.as_secs_f64() * 1e3,
                );
            }
            pacer.on_ack(now, newest_sent_at, acked_since, newest_rtt);
            acked_since = 0;
            last_acked_at = now;
        }
        // Loss: the oldest unacknowledged packet older than 3 RTT + 50 ms.
        // Before the first RTT sample the timeout must exceed any plausible
        // RTT, or every packet of a long-RTT path is declared lost before
        // its ACK can arrive.
        let srtt = pacer.metrics(now).srtt;
        let timeout = if srtt.is_zero() {
            Duration::from_secs(1)
        } else {
            3 * srtt + Duration::from_millis(50)
        };
        while oldest < seq {
            let slot = (oldest as usize) & mask;
            match sent_at[slot] {
                // Acked (or already declared lost): nothing pending here.
                None => oldest += 1,
                Some((sent_seq, at)) if sent_seq == oldest => {
                    if now.saturating_duration_since(at) <= timeout {
                        break;
                    }
                    sent_at[slot] = None;
                    inflight = inflight.saturating_sub(MTU as u64);
                    outcome.lost += MTU as u64;
                    lost_total.fetch_add(MTU as u64, Ordering::Relaxed);
                    pacer.on_loss(now, MTU as u64, false);
                    oldest += 1;
                }
                // Ring wrapped onto a newer packet: impossible with the
                // windows this harness reaches (RING = 2^17 packets).
                Some(_) => break,
            }
        }
        // Send while the window and the bucket allow it.
        if trace && start.elapsed() >= next_trace {
            next_trace = start.elapsed() + Duration::from_secs(1);
            let m = pacer.metrics(now);
            eprintln!(
                "t={:>5.1}s rate={:>11.0} maxbw={:>11.0} minrtt={:>5.1}ms srtt={:>5.1}ms cwnd={:>8} state={:?} inflight={}",
                start.elapsed().as_secs_f64(),
                pacer.rate() as f64,
                m.max_bw,
                m.min_rtt.as_secs_f64() * 1e3,
                m.srtt.as_secs_f64() * 1e3,
                m.cwnd,
                m.state,
                inflight,
            );
        }
        let cwnd = pacer.cwnd();
        while inflight + MTU as u64 <= cwnd {
            let now = Instant::now();
            match pacer.on_send(MTU, now) {
                None => {
                    data[HEADER..HEADER + 8].copy_from_slice(&rng.next().to_le_bytes());
                    data[..HEADER].copy_from_slice(&seq.to_le_bytes());
                    match sock.send(&data) {
                        Ok(_) => {
                            progress = true;
                            sent_at[(seq as usize) & mask] = Some((seq, now));
                            seq += 1;
                            inflight += MTU as u64;
                            outcome.sent += MTU as u64;
                            sent_total.fetch_add(MTU as u64, Ordering::Relaxed);
                        }
                        Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                        Err(_) => break,
                    }
                }
                Some(wait) => {
                    std::thread::sleep(wait.min(Duration::from_millis(2)));
                    break;
                }
            }
        }
        if !progress {
            // Window full or bucket empty and no ACK to process: do not
            // busy-spin, the CPU column of the bench would measure the
            // driver instead of the pacer.
            std::thread::sleep(Duration::from_micros(50));
        }
    }
    outcome
}
