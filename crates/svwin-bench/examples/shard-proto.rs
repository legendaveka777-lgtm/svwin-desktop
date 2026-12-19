//! T250 PoC: protocol-sharded stacks (TCP shard / UDP shard, one TUN fd).
//!
//! The host side is a throwaway network namespace, as in `multiqueue`: the
//! TUN gets `10.0.0.1/24`, a `/32` route sends the virtual destination
//! `10.9.9.9` into it, and app sockets in the namespace talk to it. Two
//! modes run the identical echo workload:
//!
//! - `single`: one stack on the one TUN descriptor (the production shape);
//! - `proto`: [`ProtoDispatcher`] reads the single descriptor and routes
//!   each packet by IP protocol to a TCP stack or a UDP stack; replies are
//!   muxed back to the same descriptor.
//!
//! Scenarios: `tcp` (pure TCP), `udp` (pure UDP ping-pong datagrams),
//! `mixed` (both concurrently, half load each), `storm` (UDP flood while a
//! TCP transfer runs) and `correctness` (pattern/order/MTU/port-53/
//! fragment/ICMP/close checks). Every case runs in its own child process
//! with a fresh namespace, so RSS and CPU are per case. The parent prints
//! the `RESULT` lines and a median table over `--repeat` runs.
//!
//! ```bash
//! unshare -Urn ./target/release/examples/shard-proto --repeat 3
//! ```

use std::collections::HashMap;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::os::unix::io::AsRawFd;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use svwin_transport::pacing::{PacingConfig, PacingMode};
use svwin_transport::shard::{ProtoCounters, ProtoDispatcher, ShardedStacks};
use svwin_transport::stack::{Ipv4Cidr, StackConfig, TcpStream, UdpMeta, UdpSender};
use svwin_transport::tun::{TunDevice, open_multi_queue};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream as HostTcpStream;
use tokio::net::UdpSocket;
use tokio::runtime::Runtime;

const TUN_ADDR: &str = "10.0.0.1/24";
const TUN_NAME: &str = "t250";
const VIRTUAL_DST: Ipv4Addr = Ipv4Addr::new(10, 9, 9, 9);
const TCP_PORT: u16 = 12345;
const UDP_PORT: u16 = 5353;
const DNS_PORT: u16 = 53;
const HOST_BIND: &str = "10.0.0.1:0";
const PATTERN_MOD: u64 = 251;

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Single,
    Proto,
}

impl Mode {
    fn name(self) -> &'static str {
        match self {
            Mode::Single => "single",
            Mode::Proto => "proto",
        }
    }
    fn shards(self) -> usize {
        match self {
            Mode::Single => 1,
            Mode::Proto => 2,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Scenario {
    Tcp,
    Udp,
    Mixed,
    Storm,
    Correctness,
}

impl Scenario {
    fn name(self) -> &'static str {
        match self {
            Scenario::Tcp => "tcp",
            Scenario::Udp => "udp",
            Scenario::Mixed => "mixed",
            Scenario::Storm => "storm",
            Scenario::Correctness => "correctness",
        }
    }
    fn parse(text: &str) -> Self {
        match text {
            "tcp" => Scenario::Tcp,
            "udp" => Scenario::Udp,
            "mixed" => Scenario::Mixed,
            "storm" => Scenario::Storm,
            "correctness" => Scenario::Correctness,
            other => panic!("unknown scenario {other}"),
        }
    }
}

struct Params {
    modes: Vec<Mode>,
    scenarios: Vec<Scenario>,
    repeat: usize,
    bytes: u64,
    datagrams: u64,
    flows: usize,
    udp_payload: usize,
    udp_concurrency: usize,
    child: bool,
}

impl Params {
    fn parse(args: impl Iterator<Item = String>) -> Self {
        let mut params = Self {
            modes: vec![Mode::Single, Mode::Proto],
            scenarios: vec![
                Scenario::Tcp,
                Scenario::Udp,
                Scenario::Mixed,
                Scenario::Storm,
                Scenario::Correctness,
            ],
            repeat: 3,
            bytes: 100 * 1024 * 1024,
            datagrams: 100_000,
            flows: 64,
            udp_payload: 512,
            udp_concurrency: 8,
            child: false,
        };
        let mut args = args.peekable();
        while let Some(arg) = args.next() {
            let mut value = || args.next().expect("missing value");
            match arg.as_str() {
                "--mode" => {
                    params.modes = value()
                        .split(',')
                        .map(|part| match part {
                            "single" => Mode::Single,
                            "proto" => Mode::Proto,
                            other => panic!("unknown mode {other}"),
                        })
                        .collect();
                }
                "--scenario" => {
                    params.scenarios = value().split(',').map(Scenario::parse).collect();
                }
                "--repeat" => params.repeat = value().parse().expect("repeat"),
                "--bytes" => params.bytes = value().parse().expect("bytes"),
                "--datagrams" => params.datagrams = value().parse().expect("datagrams"),
                "--flows" => params.flows = value().parse().expect("flows"),
                "--udp-payload" => params.udp_payload = value().parse().expect("udp payload"),
                "--udp-concurrency" => {
                    params.udp_concurrency = value().parse().expect("udp concurrency");
                }
                "--child" => params.child = true,
                other => panic!("unknown argument {other}"),
            }
        }
        params
    }

    fn child_args(&self, mode: Mode, scenario: Scenario) -> Vec<String> {
        vec![
            "--child".to_string(),
            "--mode".to_string(),
            mode.name().to_string(),
            "--scenario".to_string(),
            scenario.name().to_string(),
            "--bytes".to_string(),
            self.bytes.to_string(),
            "--datagrams".to_string(),
            self.datagrams.to_string(),
            "--flows".to_string(),
            self.flows.to_string(),
            "--udp-payload".to_string(),
            self.udp_payload.to_string(),
            "--udp-concurrency".to_string(),
            self.udp_concurrency.to_string(),
        ]
    }
}

fn main() {
    let params = Params::parse(std::env::args().skip(1));
    if !params.child {
        run_matrix(&params);
        return;
    }
    let mode = params.modes[0];
    let scenario = params.scenarios[0];
    // SAFETY: `unshare` has no memory preconditions; CLONE_NEWNET only
    // detaches the process (a throwaway namespace under the outer
    // `unshare -Urn`) from the machine's real network.
    let rc = unsafe { libc::unshare(libc::CLONE_NEWNET) };
    if rc != 0 {
        eprintln!(
            "mode={} scenario={}: cannot create a fresh network namespace: {}",
            mode.name(),
            scenario.name(),
            io::Error::last_os_error()
        );
        std::process::exit(1);
    }
    let runtime = Runtime::new().expect("tokio runtime");
    match runtime.block_on(run_case(mode, scenario, &params)) {
        Ok(()) => {}
        Err(error) => {
            eprintln!("mode={} scenario={}: {error}", mode.name(), scenario.name());
            std::process::exit(1);
        }
    }
}

/// Parent: one child per (mode, scenario, repeat), then medians.
fn run_matrix(params: &Params) {
    let mut rows: Vec<String> = Vec::new();
    let mut failed = false;
    for _run in 0..params.repeat {
        for &mode in &params.modes {
            for &scenario in &params.scenarios {
                let output = Command::new(std::env::current_exe().expect("current exe"))
                    .args(params.child_args(mode, scenario))
                    .output()
                    .expect("spawn case");
                let stdout = String::from_utf8_lossy(&output.stdout);
                print!("{stdout}");
                if !stdout.lines().any(|line| line.starts_with("RESULT ")) {
                    failed = true;
                }
                if !output.status.success() {
                    failed = true;
                    eprintln!(
                        "mode={} scenario={}: case failed: {}",
                        mode.name(),
                        scenario.name(),
                        String::from_utf8_lossy(&output.stderr).trim()
                    );
                }
                for line in stdout.lines() {
                    if line.starts_with("RESULT ") {
                        rows.push(line.to_string());
                    }
                }
            }
        }
    }
    print_median_table(&rows);
    if failed {
        std::process::exit(1);
    }
}

fn field(row: &str, name: &str) -> String {
    row.split_whitespace()
        .find_map(|part| part.strip_prefix(&format!("{name}=")).map(str::to_owned))
        .unwrap_or_default()
}

fn median(values: &mut [f64]) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    values.sort_by(|a, b| a.partial_cmp(b).expect("no NaN"));
    values[values.len() / 2]
}

fn print_median_table(rows: &[String]) {
    let mut groups: Vec<(String, String)> = Vec::new();
    for row in rows {
        let key = (field(row, "mode"), field(row, "scenario"));
        if !groups.contains(&key) {
            groups.push(key);
        }
    }
    groups.sort();
    println!(
        "\n| mode | scenario | TCP MiB/s | UDP datagrams/s | TCP conn p50 ms | TCP conn p99 ms | UDP RTT p50 ms | UDP RTT p99 ms | CPU cores | peak RSS MiB |"
    );
    println!("|---|---|---|---|---|---|---|---|---|---|");
    for (mode, scenario) in &groups {
        let selected: Vec<&String> = rows
            .iter()
            .filter(|row| field(row, "mode") == *mode && field(row, "scenario") == *scenario)
            .collect();
        let med = |name: &str| {
            let mut values: Vec<f64> = selected
                .iter()
                .map(|row| field(row, name).parse().unwrap_or(0.0))
                .collect();
            median(&mut values)
        };
        println!(
            "| {mode} | {scenario} | {:.1} | {:.0} | {:.3} | {:.3} | {:.3} | {:.3} | {:.2} | {:.0} |",
            med("tcp_mibs"),
            med("udp_dps"),
            med("tcp_conn_p50_us") / 1000.0,
            med("tcp_conn_p99_us") / 1000.0,
            med("udp_rtt_p50_us") / 1000.0,
            med("udp_rtt_p99_us") / 1000.0,
            med("cpu_cores"),
            med("rss_mib"),
        );
    }
}

struct TcpOutcome {
    bytes: u64,
    connect: Vec<Duration>,
    flows: Vec<Duration>,
}

struct UdpOutcome {
    datagrams: u64,
    rtts: Vec<Duration>,
    errors: u64,
}

#[derive(Default)]
struct CaseResult {
    tcp_mibs: f64,
    udp_dps: f64,
    tcp_conn_p50: Duration,
    tcp_conn_p99: Duration,
    tcp_flow_p50: Duration,
    tcp_flow_p99: Duration,
    udp_rtt_p50: Duration,
    udp_rtt_p99: Duration,
    cpu_cores: f64,
    per_cpu_ms: Vec<u64>,
    tcp_bytes: u64,
    udp_datagrams: u64,
    udp_errors: u64,
    flood_sent: u64,
    flood_echoed: u64,
    flood_dps: f64,
    extra: String,
}

async fn run_case(mode: Mode, scenario: Scenario, params: &Params) -> io::Result<()> {
    let _ = Command::new("ip")
        .args(["link", "del", TUN_NAME])
        .stderr(std::process::Stdio::null())
        .status();
    let fds = open_multi_queue(TUN_NAME, 1)?;
    for command in [
        vec!["link", "set", "dev", TUN_NAME, "mtu", "1500"],
        vec!["addr", "add", TUN_ADDR, "dev", TUN_NAME],
        vec!["link", "set", "dev", TUN_NAME, "up"],
        vec![
            "route",
            "add",
            &format!("{VIRTUAL_DST}/32"),
            "dev",
            TUN_NAME,
        ],
    ] {
        let status = Command::new("ip").args(&command).status()?;
        if !status.success() {
            return Err(io::Error::other(format!("ip {} failed", command.join(" "))));
        }
    }
    let device = TunDevice::plain(fds.into_iter().next().expect("one fd"), 1500, 64)?;
    // Same per-stack budgets as the T230 stand: shaping, not sharding, is
    // what keeps RSS and socket memory comparable between the modes.
    let config = StackConfig {
        mtu: 1500,
        ipv4: Ipv4Cidr::new(Ipv4Addr::new(10, 0, 0, 2), 24),
        pacing: PacingConfig::default().with_mode(PacingMode::Off),
        tcp_socket_buf: 32 * 1024,
        tcp_buffer_autotune: None,
        stream_budget: 8 * 1024 * 1024,
        max_tcp_sockets: 4096,
        ..StackConfig::default()
    };
    let (sharded, counters) = match mode {
        Mode::Single => (
            ShardedStacks::spawn(vec![device], config).expect("spawn"),
            None,
        ),
        Mode::Proto => {
            let dispatcher = ProtoDispatcher::spawn(device);
            let counters = dispatcher.counters();
            (
                ShardedStacks::spawn(dispatcher.devices(), config).expect("spawn"),
                Some(counters),
            )
        }
    };

    let echoed = Arc::new(AtomicU64::new(0));
    let accepted = Arc::new(AtomicU64::new(0));
    let udp_echoed = Arc::new(AtomicU64::new(0));
    let mut tcp_incoming = sharded.tcp_incoming().expect("TCP queue");
    let mut udp_incoming = sharded.udp_incoming().expect("UDP queue");
    let tcp_echoed = Arc::clone(&echoed);
    let tcp_accepted = Arc::clone(&accepted);
    let tcp_task = tokio::spawn(async move {
        while let Some((_shard, incoming)) = tcp_incoming.recv().await {
            tcp_accepted.fetch_add(1, Ordering::Relaxed);
            let echoed = Arc::clone(&tcp_echoed);
            tokio::spawn(async move { echo_tcp(incoming.stream, echoed).await });
        }
    });
    let udp_senders: Vec<UdpSender> = (0..mode.shards())
        .map(|shard| sharded.udp_sender(shard).expect("shard sender"))
        .collect();
    let udp_echo_count = Arc::clone(&udp_echoed);
    let udp_task = tokio::spawn(async move {
        while let Some((shard, meta, payload)) = udp_incoming.recv().await {
            if let Some(sender) = udp_senders.get(shard) {
                let _ = sender
                    .send(
                        UdpMeta {
                            src: meta.dst,
                            dst: meta.src,
                        },
                        payload,
                    )
                    .await;
                udp_echo_count.fetch_add(1, Ordering::Relaxed);
            }
        }
    });

    let tcp_target = SocketAddr::from((VIRTUAL_DST, TCP_PORT));
    let udp_target = SocketAddr::from((VIRTUAL_DST, UDP_PORT));

    // One UDP echo before anything is measured: a broken path must fail the
    // case, not produce a number.
    if !udp_pingpong_once(udp_target, b"shard-proto-probe").await {
        return Err(io::Error::other("UDP echo through the TUN failed"));
    }

    let mut result = CaseResult::default();
    match scenario {
        Scenario::Tcp => {
            let sampler = CpuSampler::start();
            let started = Instant::now();
            let outcome = run_tcp(tcp_target, params.bytes, params.flows).await?;
            let elapsed = started.elapsed();
            finish_tcp(&mut result, &outcome, elapsed);
            let cpu = sampler.stop();
            result.cpu_cores = cores(&cpu, elapsed);
            result.per_cpu_ms = cpu.per_cpu_ms();
        }
        Scenario::Udp => {
            let sampler = CpuSampler::start();
            let started = Instant::now();
            let outcome = run_udp(
                udp_target,
                params.datagrams,
                params.udp_payload,
                params.udp_concurrency,
            )
            .await?;
            let elapsed = started.elapsed();
            finish_udp(&mut result, &outcome, elapsed);
            let cpu = sampler.stop();
            result.cpu_cores = cores(&cpu, elapsed);
            result.per_cpu_ms = cpu.per_cpu_ms();
        }
        Scenario::Mixed => {
            let sampler = CpuSampler::start();
            let started = Instant::now();
            let tcp_half = params.bytes / 2;
            let udp_half = params.datagrams / 2;
            let flows = params.flows;
            let udp_payload = params.udp_payload;
            let udp_concurrency = params.udp_concurrency;
            // Each phase reports its own completion time under concurrency:
            // one lost datagram's timeout tail must not halve the other's
            // rate in the table.
            let tcp_join = tokio::spawn(async move {
                let outcome = run_tcp(tcp_target, tcp_half, flows).await;
                outcome.map(|outcome| (outcome, started.elapsed()))
            });
            let udp_join = tokio::spawn(async move {
                let outcome = run_udp(udp_target, udp_half, udp_payload, udp_concurrency).await;
                outcome.map(|outcome| (outcome, started.elapsed()))
            });
            let (tcp_outcome, tcp_elapsed) = tcp_join.await.expect("tcp task")?;
            let (udp_outcome, udp_elapsed) = udp_join.await.expect("udp task")?;
            let elapsed = started.elapsed();
            finish_tcp(&mut result, &tcp_outcome, tcp_elapsed);
            finish_udp(&mut result, &udp_outcome, udp_elapsed);
            let cpu = sampler.stop();
            result.cpu_cores = cores(&cpu, elapsed);
            result.per_cpu_ms = cpu.per_cpu_ms();
        }
        Scenario::Storm => {
            run_storm(tcp_target, udp_target, params, &mut result).await?;
        }
        Scenario::Correctness => {
            let sampler = CpuSampler::start();
            let started = Instant::now();
            let check = run_correctness(mode, &sharded, counters.as_deref()).await?;
            let elapsed = started.elapsed();
            let cpu = sampler.stop();
            result.cpu_cores = cores(&cpu, elapsed);
            result.per_cpu_ms = cpu.per_cpu_ms();
            let failed = check.contains("CONTRACT_FAIL");
            result.extra = check;
            if failed {
                return Err(io::Error::other("correctness contract failed"));
            }
        }
    }

    let (_rss, hwm) = rss_kib();
    let stats = sharded.stats();
    let per_shard = sharded.shard_stats();
    let shard_rx: Vec<u64> = per_shard.iter().map(|shard| shard.rx_packets).collect();
    let shard_udp_rx: Vec<u64> = per_shard.iter().map(|shard| shard.udp_received).collect();
    let shard_tcp_acc: Vec<u64> = per_shard.iter().map(|shard| shard.tcp_accepted).collect();
    let routed = counters.as_ref().map_or_else(
        || "routed=n/a".to_string(),
        |counters| {
            format!(
                "routed tcp={} udp={} other={}",
                counters.tcp.load(Ordering::Relaxed),
                counters.udp.load(Ordering::Relaxed),
                counters.other.load(Ordering::Relaxed),
            )
        },
    );
    println!(
        "RESULT mode={} scenario={} tcp_mibs={:.1} udp_dps={:.0} tcp_conn_p50_us={} tcp_conn_p99_us={} udp_rtt_p50_us={} udp_rtt_p99_us={} cpu_cores={:.2} rss_mib={} tcp_bytes={} udp_datagrams={} udp_errors={} flood_sent={} flood_echoed={} flood_dps={:.0}",
        mode.name(),
        scenario.name(),
        result.tcp_mibs,
        result.udp_dps,
        result.tcp_conn_p50.as_micros(),
        result.tcp_conn_p99.as_micros(),
        result.udp_rtt_p50.as_micros(),
        result.udp_rtt_p99.as_micros(),
        result.cpu_cores,
        hwm / 1024,
        result.tcp_bytes,
        result.udp_datagrams,
        result.udp_errors,
        result.flood_sent,
        result.flood_echoed,
        result.flood_dps,
    );
    println!(
        "  flow p50={:.1}ms p99={:.1}ms; per-core CPU ms {:?}; accepted={} echoed={}MiB udp_echoed={}; \
         stack rx={} tx={} udp_dropped={} tcp_dropped={}; shard rx={shard_rx:?} udp_rx={shard_udp_rx:?} \
         tcp_accepted_by_shard={shard_tcp_acc:?}; {routed}; flood_dps={:.0}; {}",
        result.tcp_flow_p50.as_secs_f64() * 1000.0,
        result.tcp_flow_p99.as_secs_f64() * 1000.0,
        result.per_cpu_ms,
        accepted.load(Ordering::Relaxed),
        echoed.load(Ordering::Relaxed) / (1024 * 1024),
        udp_echoed.load(Ordering::Relaxed),
        stats.rx_packets,
        stats.tx_packets,
        stats.udp_dropped,
        stats.tcp_dropped,
        result.flood_dps,
        result.extra,
    );

    tcp_task.abort();
    udp_task.abort();
    sharded.shutdown().await.expect("shutdown stacks");
    Ok(())
}

fn cores(cpu: &CpuTicks, elapsed: Duration) -> f64 {
    cpu.total_ms as f64 / elapsed.as_millis().max(1) as f64
}

fn finish_tcp(result: &mut CaseResult, outcome: &TcpOutcome, elapsed: Duration) {
    result.tcp_bytes = outcome.bytes;
    result.tcp_mibs = outcome.bytes as f64 / elapsed.as_secs_f64() / (1024.0 * 1024.0);
    let (p50, p99) = percentiles(&outcome.connect);
    result.tcp_conn_p50 = p50;
    result.tcp_conn_p99 = p99;
    let (p50, p99) = percentiles(&outcome.flows);
    result.tcp_flow_p50 = p50;
    result.tcp_flow_p99 = p99;
}

fn finish_udp(result: &mut CaseResult, outcome: &UdpOutcome, elapsed: Duration) {
    result.udp_datagrams = outcome.datagrams;
    result.udp_errors = outcome.errors;
    result.udp_dps = outcome.datagrams as f64 / elapsed.as_secs_f64();
    let (p50, p99) = percentiles(&outcome.rtts);
    result.udp_rtt_p50 = p50;
    result.udp_rtt_p99 = p99;
}

/// Pure TCP: `flows` concurrent streams carrying `bytes` in total, echo.
async fn run_tcp(target: SocketAddr, bytes: u64, flows: usize) -> io::Result<TcpOutcome> {
    let per_flow = (bytes / flows as u64).max(1);
    let mut joins = Vec::with_capacity(flows);
    for _ in 0..flows {
        joins.push(tokio::spawn(throughput_flow(target, per_flow)));
    }
    let mut outcome = TcpOutcome {
        bytes: 0,
        connect: Vec::with_capacity(flows),
        flows: Vec::with_capacity(flows),
    };
    for join in joins {
        let (connect, took, moved) = join.await.expect("flow task")?;
        outcome.connect.push(connect);
        outcome.flows.push(took);
        outcome.bytes += moved;
    }
    Ok(outcome)
}

/// Pure UDP: `concurrency` ping-pong sockets, `datagrams` request/replies in
/// total. Each datagram carries its sequence number; stale replies after a
/// timeout are drained, and every echoed datagram is checked.
async fn run_udp(
    target: SocketAddr,
    datagrams: u64,
    payload_len: usize,
    concurrency: usize,
) -> io::Result<UdpOutcome> {
    let mut joins = Vec::with_capacity(concurrency);
    for index in 0..concurrency {
        let mine = datagrams / concurrency as u64
            + u64::from((index as u64) < datagrams % concurrency as u64);
        joins.push(tokio::spawn(async move {
            udp_pingpong(target, mine, payload_len).await
        }));
    }
    let mut outcome = UdpOutcome {
        datagrams: 0,
        rtts: Vec::with_capacity(datagrams as usize),
        errors: 0,
    };
    for join in joins {
        let part = join.await.expect("udp task")?;
        outcome.datagrams += part.datagrams;
        outcome.errors += part.errors;
        outcome.rtts.extend(part.rtts);
    }
    Ok(outcome)
}

async fn udp_pingpong(
    target: SocketAddr,
    count: u64,
    payload_len: usize,
) -> io::Result<UdpOutcome> {
    let socket = UdpSocket::bind(HOST_BIND).await?;
    socket.connect(target).await?;
    let mut payload = vec![0u8; payload_len.max(16)];
    let mut buf = vec![0u8; 65536];
    let mut outcome = UdpOutcome {
        datagrams: 0,
        rtts: Vec::with_capacity(count as usize),
        errors: 0,
    };
    for seq in 0..count {
        fill_payload(&mut payload, seq);
        match pingpong_once(&socket, &payload, &mut buf, seq, Duration::from_millis(50)).await {
            Some(rtt) => {
                outcome.datagrams += 1;
                outcome.rtts.push(rtt);
            }
            None => outcome.errors += 1,
        }
    }
    Ok(outcome)
}

/// One ping-pong exchange on a connected socket. Drains until this sequence
/// answers or the deadline passes: a late reply from an earlier, timed-out
/// datagram is discarded, not charged to this one. The deadline is far
/// above any healthy RTT (tens of microseconds) but short enough that a
/// drop cannot stall a measurement window for seconds.
async fn pingpong_once(
    socket: &UdpSocket,
    payload: &[u8],
    buf: &mut [u8],
    seq: u64,
    timeout: Duration,
) -> Option<Duration> {
    let sent = Instant::now();
    socket.send(payload).await.ok()?;
    let deadline = sent + timeout;
    while Instant::now() < deadline {
        let remaining = deadline - Instant::now();
        match tokio::time::timeout(remaining, socket.recv(buf)).await {
            Ok(Ok(len)) => {
                if payload_seq(&buf[..len]) == Some(seq) && len == payload.len() {
                    return Some(sent.elapsed());
                }
            }
            Ok(Err(_)) | Err(_) => return None,
        }
    }
    None
}

fn fill_payload(payload: &mut [u8], seq: u64) {
    payload[..8].copy_from_slice(&seq.to_be_bytes());
    for (index, byte) in payload.iter_mut().enumerate().skip(8) {
        *byte = (seq as u8).wrapping_add(index as u8);
    }
}

fn payload_seq(payload: &[u8]) -> Option<u64> {
    let head = payload.get(..8)?;
    let mut seq = [0u8; 8];
    seq.copy_from_slice(head);
    Some(u64::from_be_bytes(seq))
}

/// Windowed UDP storm (32 ping-pong sockets, see the spawn site) while a
/// full TCP transfer runs. The storm stops when the TCP phase completes;
/// its sockets' RTTs are the UDP latency sample for this scenario.
async fn run_storm(
    tcp_target: SocketAddr,
    udp_target: SocketAddr,
    params: &Params,
    result: &mut CaseResult,
) -> io::Result<()> {
    // The storm is windowed, not spinning: 32 ping-pong sockets keep at
    // most 32 datagrams in flight, so the shared TUN queue can never fill
    // with flood packets ahead of TCP segments (an unwindowed `try_send`
    // spin starved the TCP transfer at the TUN queue before the stack ever
    // saw a packet — measured in the smoke run, then discarded). Each
    // echoed datagram still costs the stack a full receive + service +
    // reply pass, which is the pressure being measured.
    let stop = Arc::new(AtomicBool::new(false));
    let mut flooders = Vec::new();
    let flood_payload_len = params.udp_payload.max(16);
    for _ in 0..32 {
        let stop = Arc::clone(&stop);
        flooders.push(tokio::spawn(async move {
            match udp_storm_socket(udp_target, flood_payload_len, stop).await {
                Ok(outcome) => outcome,
                Err(_) => UdpOutcome {
                    datagrams: 0,
                    rtts: Vec::new(),
                    errors: 1,
                },
            }
        }));
    }

    let sampler = CpuSampler::start();
    let started = Instant::now();
    let outcome = run_tcp(tcp_target, params.bytes, params.flows).await?;
    let elapsed = started.elapsed();
    stop.store(true, Ordering::Relaxed);
    let mut storm = UdpOutcome {
        datagrams: 0,
        rtts: Vec::new(),
        errors: 0,
    };
    for flooder in flooders {
        let part = flooder.await.expect("storm socket task");
        storm.datagrams += part.datagrams;
        storm.errors += part.errors;
        storm.rtts.extend(part.rtts);
    }
    let cpu = sampler.stop();

    finish_tcp(result, &outcome, elapsed);
    result.flood_sent = storm.datagrams + storm.errors;
    result.flood_echoed = storm.datagrams;
    result.flood_dps = storm.datagrams as f64 / elapsed.as_secs_f64();
    result.udp_datagrams = storm.datagrams;
    result.udp_errors = storm.errors;
    result.udp_dps = result.flood_dps;
    let (p50, p99) = percentiles(&storm.rtts);
    result.udp_rtt_p50 = p50;
    result.udp_rtt_p99 = p99;
    result.cpu_cores = cores(&cpu, elapsed);
    result.per_cpu_ms = cpu.per_cpu_ms();
    result.extra = format!(
        "storm_rtts={} storm_errors={}",
        storm.rtts.len(),
        storm.errors
    );
    Ok(())
}

/// One storm socket: ping-pong until `stop`, collecting every RTT.
async fn udp_storm_socket(
    target: SocketAddr,
    payload_len: usize,
    stop: Arc<AtomicBool>,
) -> io::Result<UdpOutcome> {
    let socket = UdpSocket::bind(HOST_BIND).await?;
    socket.connect(target).await?;
    let mut payload = vec![0u8; payload_len];
    let mut buf = vec![0u8; 65536];
    let mut outcome = UdpOutcome {
        datagrams: 0,
        rtts: Vec::new(),
        errors: 0,
    };
    let mut seq = 0u64;
    while !stop.load(Ordering::Relaxed) {
        fill_payload(&mut payload, seq);
        match pingpong_once(&socket, &payload, &mut buf, seq, Duration::from_millis(50)).await {
            Some(rtt) => {
                outcome.datagrams += 1;
                outcome.rtts.push(rtt);
            }
            None => outcome.errors += 1,
        }
        seq = seq.wrapping_add(1);
    }
    Ok(outcome)
}

async fn udp_pingpong_once(target: SocketAddr, payload: &[u8]) -> bool {
    let Ok(socket) = UdpSocket::bind(HOST_BIND).await else {
        return false;
    };
    if socket.connect(target).await.is_err() || socket.send(payload).await.is_err() {
        return false;
    }
    let mut buf = [0u8; 65536];
    match tokio::time::timeout(Duration::from_secs(3), socket.recv(&mut buf)).await {
        Ok(Ok(len)) => &buf[..len] == payload,
        _ => false,
    }
}

/// Correctness contract, identical for both modes: ordered pattern-checked
/// TCP, clean close and RST-close reconnect, MTU-sized and DNS-port UDP,
/// routed-fragment parity (informational), ICMP echo parity
/// (informational), and — in proto mode — no TCP on the UDP shard and no
/// UDP socket traffic on the TCP shard.
async fn run_correctness(
    mode: Mode,
    sharded: &ShardedStacks,
    counters: Option<&ProtoCounters>,
) -> io::Result<String> {
    let tcp_target = SocketAddr::from((VIRTUAL_DST, TCP_PORT));
    let udp_target = SocketAddr::from((VIRTUAL_DST, UDP_PORT));
    let mut checks: Vec<(&str, bool)> = Vec::new();

    // UDP ordered ping-pong with full pattern check.
    let ordered_ok = udp_pattern_check(udp_target, 200, 64).await;
    checks.push(("udp_ordered_pattern", ordered_ok));

    // MTU-sized datagram: 1472 payload bytes fill a 1500-byte IP packet.
    let mtu_ok = udp_pattern_check(udp_target, 4, 1472).await;
    checks.push(("udp_mtu_1472", mtu_ok));

    // DNS-port datagram: the stack echoes any UDP; port 53 exercises the
    // resolver-shaped traffic path (DNS interception lives in the relay).
    let dns_ok = {
        let target = SocketAddr::from((VIRTUAL_DST, DNS_PORT));
        udp_pattern_check(target, 4, 64).await
    };
    checks.push(("udp_port53", dns_ok));

    // TCP pattern/order/integrity plus clean EOF close.
    let tcp_ok = tcp_pattern_check(tcp_target, 4, 1024 * 1024).await;
    checks.push(("tcp_pattern_eof", tcp_ok));

    // RST close (linger 0), then the listener must still accept.
    let reconnect_ok = tcp_rst_reconnect(tcp_target).await;
    checks.push(("tcp_rst_reconnect", reconnect_ok));

    // Informational parity probes (expected identical in both modes).
    let frag_echoed = udp_fragmented_echoed(udp_target).await;
    // -1: no reply within the timeout; -2/-3: raw socket unavailable.
    let icmp_echoed = icmp_echo_answered();

    // Routing assertions from the stacks' own counters.
    let route_ok = match mode {
        Mode::Single => true,
        Mode::Proto => {
            let per_shard = sharded.shard_stats();
            per_shard[1].tcp_accepted == 0
                && per_shard[0].udp_received == 0
                && counters.is_some_and(|counters| {
                    counters.tcp.load(Ordering::Relaxed) > 0
                        && counters.udp.load(Ordering::Relaxed) > 0
                })
        }
    };
    checks.push(("proto_routing", route_ok));

    let passed = checks.iter().filter(|(_, ok)| *ok).count();
    let failed: Vec<&str> = checks
        .iter()
        .filter(|(_, ok)| !ok)
        .map(|(name, _)| *name)
        .collect();
    let verdict = if failed.is_empty() {
        "ok"
    } else {
        "CONTRACT_FAIL"
    };
    Ok(format!(
        "correctness={verdict} passed={passed}/{} failed={failed:?} frag_echoed={} icmp_echoed={}",
        checks.len(),
        u8::from(frag_echoed),
        icmp_echoed,
    ))
}

async fn udp_pattern_check(target: SocketAddr, count: u64, payload_len: usize) -> bool {
    let Ok(socket) = UdpSocket::bind(HOST_BIND).await else {
        return false;
    };
    if socket.connect(target).await.is_err() {
        return false;
    }
    let mut payload = vec![0u8; payload_len];
    let mut buf = vec![0u8; 65536];
    for seq in 0..count {
        fill_payload(&mut payload, seq);
        if socket.send(&payload).await.is_err() {
            return false;
        }
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut ok = false;
        while Instant::now() < deadline {
            let remaining = deadline - Instant::now();
            match tokio::time::timeout(remaining, socket.recv(&mut buf)).await {
                Ok(Ok(len)) => {
                    if len == payload.len() && &buf[..len] == payload.as_slice() {
                        ok = true;
                        break;
                    }
                }
                Ok(Err(_)) | Err(_) => break,
            }
        }
        if !ok {
            return false;
        }
    }
    true
}

/// Sends one 3000-byte datagram (the kernel fragments it at MTU 1500) and
/// reports whether an echo came back. The stack has no fragment
/// reassembly today, so single and proto must agree (both drop).
async fn udp_fragmented_echoed(target: SocketAddr) -> bool {
    let Ok(socket) = UdpSocket::bind(HOST_BIND).await else {
        return false;
    };
    if socket.connect(target).await.is_err() {
        return false;
    }
    let mut payload = vec![0xabu8; 3000];
    payload[..8].copy_from_slice(&77u64.to_be_bytes());
    if socket.send(&payload).await.is_err() {
        return false;
    }
    let mut buf = vec![0u8; 65536];
    matches!(
        tokio::time::timeout(Duration::from_millis(1500), socket.recv(&mut buf)).await,
        Ok(Ok(len)) if len == payload.len()
    )
}

/// Sends one ICMP echo request to the virtual destination over a raw socket
/// and returns the reply type seen (`0` echo reply, `-1` none/error).
fn icmp_echo_answered() -> i32 {
    // SAFETY: plain socket syscalls with fixed buffers; the raw socket is
    // closed on every path through the drop below (fd owned by the closure
    // guard).
    struct Fd(i32);
    impl Drop for Fd {
        fn drop(&mut self) {
            // SAFETY: `self.0` is a socket fd opened below.
            unsafe {
                libc::close(self.0);
            }
        }
    }
    // SAFETY: socket() has no preconditions beyond the arguments.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_RAW, libc::IPPROTO_ICMP) };
    if fd < 0 {
        return -2; // socket() failed (e.g. no CAP_NET_RAW)
    }
    let _guard = Fd(fd);
    let timeout = libc::timeval {
        tv_sec: 1,
        tv_usec: 500_000,
    };
    // SAFETY: `timeout` outlives the call; the socket is valid.
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            &timeout as *const libc::timeval as *const libc::c_void,
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        );
    }
    let mut packet = [0u8; 16];
    packet[0] = 8; // echo request
    packet[4] = 0x25;
    packet[5] = 0x00;
    packet[6] = 0x00;
    packet[7] = 0x01;
    let checksum = internet_checksum(&packet);
    packet[2..4].copy_from_slice(&(!checksum).to_be_bytes());
    let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    addr.sin_family = libc::AF_INET as libc::sa_family_t;
    addr.sin_addr = libc::in_addr {
        s_addr: u32::from(VIRTUAL_DST).to_be(),
    };
    // SAFETY: `addr`/`packet` are valid for the call duration.
    let sent = unsafe {
        libc::sendto(
            fd,
            packet.as_ptr() as *const libc::c_void,
            packet.len(),
            0,
            &addr as *const libc::sockaddr_in as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    };
    if sent < 0 {
        return -3; // sendto() failed
    }
    let mut buf = [0u8; 2048];
    // SAFETY: `buf` is valid writable storage of the passed length.
    let received = unsafe { libc::recv(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
    if received < 20 {
        return -1;
    }
    let ihl = usize::from(buf[0] & 0x0f) * 4;
    if buf[9] != 1 || (received as usize) < ihl + 1 {
        return -1;
    }
    i32::from(buf[ihl])
}

fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    for chunk in data.chunks(2) {
        let word = if chunk.len() == 2 {
            u32::from(u16::from_be_bytes([chunk[0], chunk[1]]))
        } else {
            u32::from(chunk[0]) << 8
        };
        sum += word;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum as u16
}

/// Pattern-verified echo: byte at stream offset `i` is `i % 251`; verifies
/// order and integrity end to end, then that the echo side closes after
/// the writer half shuts down (clean EOF).
async fn tcp_pattern_check(target: SocketAddr, flows: usize, bytes: u64) -> bool {
    let mut joins = Vec::with_capacity(flows);
    for _ in 0..flows {
        joins.push(tokio::spawn(tcp_pattern_flow(target, bytes)));
    }
    for join in joins {
        match join.await {
            Ok(Ok(true)) => {}
            _ => return false,
        }
    }
    true
}

async fn tcp_pattern_flow(target: SocketAddr, bytes: u64) -> io::Result<bool> {
    let stream = HostTcpStream::connect(target).await?;
    stream.set_nodelay(true)?;
    let (mut read_half, mut write_half) = stream.into_split();
    let writer = tokio::spawn(async move {
        let mut chunk = vec![0u8; 64 * 1024];
        let mut offset = 0u64;
        while offset < bytes {
            let len = ((bytes - offset) as usize).min(chunk.len());
            for (index, byte) in chunk[..len].iter_mut().enumerate() {
                *byte = ((offset + index as u64) % PATTERN_MOD) as u8;
            }
            write_half.write_all(&chunk[..len]).await?;
            offset += len as u64;
        }
        write_half.shutdown().await
    });
    let mut buf = vec![0u8; 64 * 1024];
    let mut offset = 0u64;
    let mut ok = true;
    while offset < bytes {
        let read = read_half.read(&mut buf).await?;
        if read == 0 {
            ok = false;
            break;
        }
        for (index, byte) in buf[..read].iter().enumerate() {
            if *byte != ((offset + index as u64) % PATTERN_MOD) as u8 {
                ok = false;
                break;
            }
        }
        if !ok {
            break;
        }
        offset += read as u64;
    }
    // Clean close: after our write half shut down and every byte
    // came back, the echo side must close its side too (EOF).
    if ok {
        let mut tail = [0u8; 1];
        match tokio::time::timeout(Duration::from_secs(3), read_half.read(&mut tail)).await {
            Ok(Ok(0)) => {}
            _ => ok = false,
        }
    }
    writer.await.expect("writer task")?;
    Ok(ok && offset == bytes)
}

/// Connects, writes a burst, closes with SO_LINGER 0 (RST), then verifies a
/// fresh connection still echoes.
async fn tcp_rst_reconnect(target: SocketAddr) -> bool {
    let tcp_ok = async {
        let mut stream = HostTcpStream::connect(target).await?;
        let linger = libc::linger {
            l_onoff: 1,
            l_linger: 0,
        };
        // SAFETY: the fd is the live TCP socket; `linger` outlives the call.
        let rc = unsafe {
            libc::setsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_LINGER,
                &linger as *const libc::linger as *const libc::c_void,
                std::mem::size_of::<libc::linger>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        stream.write_all(&[0x5au8; 64 * 1024]).await?;
        Ok::<(), io::Error>(())
    }
    .await;
    if tcp_ok.is_err() {
        return false;
    }
    // The RST close drops `stream` at the end of the block above.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let Ok(mut stream) = HostTcpStream::connect(target).await else {
        return false;
    };
    if stream.write_all(b"again").await.is_err() {
        return false;
    }
    let mut buf = [0u8; 5];
    matches!(
        tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut buf)).await,
        Ok(Ok(_)) if &buf == b"again"
    )
}

/// One echo stream carrying `bytes`.
async fn throughput_flow(target: SocketAddr, bytes: u64) -> io::Result<(Duration, Duration, u64)> {
    let started = Instant::now();
    let stream = HostTcpStream::connect(target).await?;
    let connect_took = started.elapsed();
    stream.set_nodelay(true)?;
    let (mut read_half, mut write_half) = stream.into_split();
    let writer = tokio::spawn(async move {
        let chunk = vec![0x5a; 64 * 1024];
        let mut left = bytes;
        while left > 0 {
            let len = left.min(chunk.len() as u64) as usize;
            write_half.write_all(&chunk[..len]).await?;
            left -= len as u64;
        }
        write_half.shutdown().await
    });
    let mut buf = vec![0u8; 64 * 1024];
    let mut total = 0u64;
    while total < bytes {
        let read = read_half.read(&mut buf).await?;
        if read == 0 {
            break;
        }
        total += read as u64;
    }
    writer.await.expect("writer task")?;
    Ok((connect_took, started.elapsed(), total))
}

/// Echoes one accepted TCP stream until EOF.
async fn echo_tcp(mut stream: TcpStream, echoed: Arc<AtomicU64>) {
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        match stream.read(&mut buf).await {
            Ok(0) => break,
            Ok(read) => {
                if stream.write_all(&buf[..read]).await.is_err() {
                    break;
                }
                echoed.fetch_add(read as u64, Ordering::Relaxed);
            }
            Err(_) => break,
        }
    }
    let _ = stream.shutdown().await;
}

fn percentiles(sorted_input: &[Duration]) -> (Duration, Duration) {
    if sorted_input.is_empty() {
        return (Duration::ZERO, Duration::ZERO);
    }
    let mut sorted = sorted_input.to_vec();
    sorted.sort_unstable();
    let pick = |percent: usize| sorted[(sorted.len() - 1) * percent / 100];
    (pick(50), pick(99))
}

fn rss_kib() -> (u64, u64) {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let field = |name: &str| {
        status
            .lines()
            .find_map(|line| line.strip_prefix(name))
            .and_then(|rest| rest.split_whitespace().next())
            .and_then(|value| value.parse().ok())
            .unwrap_or(0)
    };
    (field("VmRSS:"), field("VmHWM:"))
}

/// Samples which CPU each thread runs on from `/proc/self/task/*/stat`.
struct CpuSampler {
    stop: Arc<AtomicBool>,
    handle: std::thread::JoinHandle<CpuTicks>,
}

#[derive(Default)]
struct CpuTicks {
    per_cpu: Vec<u64>,
    total_ms: u64,
}

impl CpuSampler {
    fn start() -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let handle = std::thread::spawn(move || {
            let hz = clock_ticks_per_second();
            let mut per_cpu: HashMap<usize, u64> = HashMap::new();
            let mut previous = task_ticks();
            while !flag.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(5));
                let now = task_ticks();
                for (tid, (cpu, ticks)) in &now {
                    if let Some((_, before)) = previous.get(tid) {
                        per_cpu
                            .entry(*cpu as usize)
                            .and_modify(|sum| *sum += ticks.saturating_sub(*before))
                            .or_insert_with(|| ticks.saturating_sub(*before));
                    }
                }
                previous = now;
            }
            let max_cpu = per_cpu.keys().copied().max().map_or(0, |cpu| cpu + 1);
            let mut per_cpu_ticks = vec![0u64; max_cpu];
            for (cpu, ticks) in per_cpu {
                per_cpu_ticks[cpu] += ticks;
            }
            let total_ticks: u64 = per_cpu_ticks.iter().sum();
            CpuTicks {
                per_cpu: per_cpu_ticks,
                total_ms: total_ticks.saturating_mul(1000) / hz.max(1),
            }
        });
        Self { stop, handle }
    }

    fn stop(self) -> CpuTicks {
        self.stop.store(true, Ordering::Relaxed);
        self.handle.join().expect("cpu sampler")
    }
}

impl CpuTicks {
    fn per_cpu_ms(&self) -> Vec<u64> {
        let hz = clock_ticks_per_second();
        self.per_cpu
            .iter()
            .map(|ticks| ticks.saturating_mul(1000) / hz.max(1))
            .collect()
    }
}

fn clock_ticks_per_second() -> u64 {
    // SAFETY: `sysconf` has no preconditions.
    let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    u64::try_from(hz).unwrap_or(100).max(1)
}

fn task_ticks() -> HashMap<i32, (i32, u64)> {
    let mut ticks = HashMap::new();
    let Ok(entries) = std::fs::read_dir("/proc/self/task") else {
        return ticks;
    };
    for entry in entries.flatten() {
        let Ok(tid) = entry.file_name().to_string_lossy().parse::<i32>() else {
            continue;
        };
        let Ok(stat) = std::fs::read_to_string(format!("/proc/self/task/{tid}/stat")) else {
            continue;
        };
        let Some(rest) = stat.rfind(')').map(|end| &stat[end + 2..]) else {
            continue;
        };
        let fields: Vec<&str> = rest.split_whitespace().collect();
        if fields.len() < 37 {
            continue;
        }
        let parse = |index: usize| fields[index].parse::<u64>().unwrap_or(0);
        let cpu = fields[36].parse::<i32>().unwrap_or(0);
        ticks.insert(tid, (cpu, parse(11) + parse(12)));
    }
    ticks
}
