//! T230 PoC: multi-queue TUN with one smoltcp stack per queue.
//!
//! The host side of the TUN is a throwaway network namespace: the TUN gets
//! `10.0.0.1/24`, a `/32` route sends the virtual destination `10.9.9.9` into
//! it, and app sockets in the namespace connect there. Every queue descriptor
//! is handed to its own `NetStack`; the kernel spreads connections over the
//! queues by their 5-tuple hash, so a connection lives in one stack. The stack
//! side echoes TCP and UDP, which closes the loop back to the app.
//!
//! Run as root inside a fresh namespace (the example needs `CAP_NET_ADMIN`
//! and must not touch the machine's real network):
//!
//! ```bash
//! unshare -Urn cargo run --release -p svwin-bench --example multiqueue -- --queues 1,2,4
//! ```
//!
//! Every queue count runs in its own child process, so RSS and per-core CPU
//! are measured per case. Output is one `RESULT` line per case plus a
//! Markdown table; the numbers in `docs/bench/multiqueue.md` come from here.

use std::collections::HashMap;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::process::Command;
use std::sync::Arc;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use svwin_transport::pacing::{PacingConfig, PacingMode};
use svwin_transport::shard::{Dispatcher, ShardedStacks};
use svwin_transport::stack::{Ipv4Cidr, StackConfig, TcpStream, UdpMeta, UdpSender};
use svwin_transport::tun::{TunDevice, open_multi_queue_with};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream as HostTcpStream;
use tokio::runtime::Runtime;
use tokio::sync::Semaphore;

/// Address of the TUN on the host side (the apps' source address).
const TUN_ADDR: &str = "10.0.0.1/24";
/// Virtual destination routed into the TUN; the stack terminates it.
const VIRTUAL_DST: Ipv4Addr = Ipv4Addr::new(10, 9, 9, 9);
/// Port the app connects to; the stack listens on it on demand.
const TCP_PORT: u16 = 12345;
/// UDP port of the echo check.
const UDP_PORT: u16 = 5353;
/// Payload of one short connection.
const SHORT_PAYLOAD: usize = 512;

fn main() {
    let params = Params::parse(std::env::args().skip(1));
    if params.queues.len() > 1 && !params.child {
        // One process per case: /proc peak RSS and the CPU sampler are then
        // per case instead of cumulative.
        let mut rows = Vec::new();
        for queues in params.queues.clone() {
            let output = Command::new(std::env::current_exe().expect("current exe"))
                .args([
                    "--child",
                    "--queues",
                    &queues.to_string(),
                    "--bytes",
                    &params.bytes.to_string(),
                    "--connections",
                    &params.connections.to_string(),
                    "--flows",
                    &params.flows.to_string(),
                    "--concurrency",
                    &params.concurrency.to_string(),
                ])
                .args(if params.mode == "dispatch" {
                    vec!["--dispatch"]
                } else {
                    Vec::new()
                })
                .args(if params.gso {
                    vec!["--gso"]
                } else {
                    Vec::new()
                })
                .args(
                    params
                        .netem
                        .as_ref()
                        .map(|spec| vec!["--netem".to_owned(), spec.clone()])
                        .unwrap_or_default(),
                )
                .args(
                    params
                        .regime
                        .as_ref()
                        .map(|name| vec!["--regime".to_owned(), name.clone()])
                        .unwrap_or_default(),
                )
                .output()
                .expect("spawn case");
            let stdout = String::from_utf8_lossy(&output.stdout);
            print!("{stdout}");
            if !output.status.success() {
                eprintln!(
                    "queues={queues}: case failed: {}",
                    String::from_utf8_lossy(&output.stderr).trim()
                );
                std::process::exit(1);
            }
            if let Some(row) = stdout.lines().find(|line| line.starts_with("RESULT ")) {
                rows.push(row.to_string());
            }
        }
        println!(
            "\n| queues | throughput | conn/s | connect p50 | connect p99 | stack CPU (cores) | peak RSS |"
        );
        println!("|---|---|---|---|---|---|---|");
        for row in rows {
            let field = |name: &str| {
                row.split_whitespace()
                    .find_map(|part| part.strip_prefix(&format!("{name}=")).map(str::to_owned))
                    .unwrap_or_default()
            };
            println!(
                "| {} | {} | {} | {} | {} | {} | {} |",
                field("queues"),
                field("throughput"),
                field("conn_s"),
                field("p50"),
                field("p99"),
                field("cpu"),
                field("rss"),
            );
        }
        return;
    }
    let queues = params.queues[0];
    if params.child {
        // Every case gets its own network namespace: 10k short connections
        // leave the ephemeral port range full of TIME_WAIT sockets for a
        // minute, which would fail the next case with EADDRNOTAVAIL.
        // SAFETY: `unshare` has no memory preconditions; CLONE_NEWNET only
        // detaches the process from the inherited namespace.
        let rc = unsafe { libc::unshare(libc::CLONE_NEWNET) };
        if rc != 0 {
            eprintln!(
                "queues={queues}: cannot create a fresh network namespace: {}",
                io::Error::last_os_error()
            );
            std::process::exit(1);
        }
    }
    let runtime = Runtime::new().expect("tokio runtime");
    match runtime.block_on(run_case(queues, &params)) {
        Ok(()) => {}
        Err(error) => {
            eprintln!("queues={queues}: {error}");
            std::process::exit(1);
        }
    }
}

/// Command line of the harness.
struct Params {
    queues: Vec<usize>,
    bytes: u64,
    connections: u64,
    flows: usize,
    concurrency: usize,
    child: bool,
    /// `kernel` (N TUN queues) or `dispatch` (one queue, userspace hash).
    mode: &'static str,
    /// Negotiate the vnet header and GSO/GRO on every queue.
    gso: bool,
    /// `tc netem` specification applied to both directions of the TUN.
    netem: Option<String>,
    /// Regime applied to the stack configuration (`default` keeps the
    /// production defaults, a name applies that regime on top of them).
    regime: Option<String>,
}

impl Params {
    fn parse(args: impl Iterator<Item = String>) -> Self {
        let mut params = Self {
            queues: vec![1, 2, 4],
            bytes: 100 * 1024 * 1024,
            connections: 10_000,
            flows: 64,
            concurrency: 64,
            child: false,
            mode: "kernel",
            gso: false,
            netem: None,
            regime: None,
        };
        let mut args = args.peekable();
        while let Some(arg) = args.next() {
            let mut value = || args.next().expect("missing value");
            match arg.as_str() {
                "--queues" => {
                    params.queues = value()
                        .split(',')
                        .map(|part| part.parse().expect("queue count"))
                        .collect();
                }
                "--bytes" => params.bytes = value().parse().expect("bytes"),
                "--connections" => params.connections = value().parse().expect("connections"),
                "--flows" => params.flows = value().parse().expect("flows"),
                "--concurrency" => params.concurrency = value().parse().expect("concurrency"),
                "--child" => params.child = true,
                "--dispatch" => params.mode = "dispatch",
                "--gso" => params.gso = true,
                "--netem" => params.netem = Some(value()),
                "--regime" => params.regime = Some(value()),
                other => panic!("unknown argument {other}"),
            }
        }
        params
    }
}

/// Applies a `tc netem` specification to both directions of the TUN.
///
/// Egress (application → stack) is a root qdisc on the TUN. Ingress
/// (stack → application, i.e. packets userspace writes into `/dev/net/tun`)
/// is redirected to an `ifb` device whose root qdisc shapes it. Returns
/// whether the ingress half could be set up; the egress half failing is an
/// error.
fn apply_netem(name: &str, spec: &str) -> io::Result<bool> {
    fn run(words: &[&str]) -> io::Result<()> {
        let status = Command::new(words[0]).args(&words[1..]).status()?;
        if !status.success() {
            return Err(io::Error::other(format!("{} failed", words.join(" "))));
        }
        Ok(())
    }
    let netem: Vec<&str> = spec.split_whitespace().collect();
    let mut egress = vec!["tc", "qdisc", "add", "dev", name, "root", "netem"];
    egress.extend(&netem);
    run(&egress)?;

    let ifb = "ifb-regime";
    let ingress = (|| -> io::Result<()> {
        run(&["ip", "link", "add", ifb, "type", "ifb"])?;
        run(&["ip", "link", "set", ifb, "up"])?;
        run(&[
            "tc", "qdisc", "add", "dev", name, "handle", "ffff:", "ingress",
        ])?;
        run(&[
            "tc", "filter", "add", "dev", name, "parent", "ffff:", "protocol", "ip", "u32",
            "match", "u32", "0", "0", "action", "mirred", "egress", "redirect", "dev", ifb,
        ])?;
        let mut qdisc = vec!["tc", "qdisc", "add", "dev", ifb, "root", "netem"];
        qdisc.extend(&netem);
        run(&qdisc)
    })();
    Ok(ingress.is_ok())
}

/// Runs one queue count and prints its `RESULT` line.
async fn run_case(queues: usize, params: &Params) -> io::Result<()> {
    steady_tail_start();
    let name = format!("t230q{queues}");
    // A crashed earlier case could have left the interface behind; this is a
    // throwaway namespace, so remove it instead of attaching to it.
    let _ = Command::new("ip")
        .args(["link", "del", name.as_str()])
        .stderr(std::process::Stdio::null())
        .status();
    // The dispatcher path has one TUN queue and hashes in userspace; the
    // kernel path has one queue per stack and lets the kernel hash.
    let tun_queues = if params.mode == "dispatch" { 1 } else { queues };
    if params.gso && params.mode == "dispatch" {
        return Err(io::Error::other("--gso needs the kernel multi-queue mode"));
    }
    let opened = open_multi_queue_with(&name, tun_queues, params.gso)?;
    let setup = || -> io::Result<()> {
        let route = format!("{VIRTUAL_DST}/32");
        let mut commands: Vec<Vec<&str>> = vec![
            vec!["link", "set", "dev", name.as_str(), "mtu", "1500"],
            vec!["addr", "add", TUN_ADDR, "dev", name.as_str()],
            vec!["link", "set", "dev", name.as_str(), "up"],
            vec!["route", "add", &route, "dev", name.as_str()],
        ];
        // Kernel TUN queue depth experiment (T347): SVWIN_BENCH_TXQLEN.
        let txqlen = std::env::var("SVWIN_BENCH_TXQLEN").unwrap_or_default();
        if !txqlen.is_empty() {
            commands.push(vec![
                "link",
                "set",
                "dev",
                name.as_str(),
                "txqlen",
                txqlen.as_str(),
            ]);
        }
        for command in commands {
            let status = Command::new("ip").args(&command).status()?;
            if !status.success() {
                return Err(io::Error::other(format!("ip {} failed", command.join(" "))));
            }
        }
        Ok(())
    };
    setup()?;
    if let Some(spec) = &params.netem {
        let ingress = apply_netem(&name, spec)?;
        println!(
            "NETEM {spec} (both directions{})",
            if ingress {
                ""
            } else {
                ", ingress unavailable: egress only"
            }
        );
    }

    let mut devices = Vec::with_capacity(tun_queues);
    for fd in opened.into_parts().1 {
        devices.push(if params.gso {
            let offload = svwin_transport::gso::apply_offload(fd.as_raw_fd())?;
            TunDevice::gso(fd, 1500, offload.mask)?
        } else {
            TunDevice::plain(fd, 1500, 64)?
        });
    }
    let mut config = if let Some(regime) = &params.regime {
        // Production defaults, optionally replaced by a regime's constants.
        // Pacing stays off below: the comparison is about the regime's
        // buffers/budgets, not about the pacing policy.
        let mut config = StackConfig::default();
        if regime != "default" {
            let regime = svwin_transport::regime::Regime::parse(regime)
                .unwrap_or_else(|| panic!("unknown regime {regime}"));
            regime.params().apply_to_stack(&mut config);
        }
        config
    } else {
        StackConfig {
            // Short connections dominate the 10k phase: keep per-socket memory
            // small and disable BDP growth so RSS reflects the sharding, not
            // the autotuner.
            tcp_socket_buf: 32 * 1024,
            tcp_buffer_autotune: None,
            stream_budget: 8 * 1024 * 1024,
            max_tcp_sockets: 4096,
            ..StackConfig::default()
        }
    };
    config.mtu = 1500;
    config.ipv4 = Ipv4Cidr::new(Ipv4Addr::new(10, 0, 0, 2), 24);
    // Pacing is a production policy; the PoC measures raw stack scaling.
    config.pacing = PacingConfig::default().with_mode(PacingMode::Off);
    // Ring/batch sweep (T347): SVWIN_BENCH_BATCH / _RX_RING / _TX_RING.
    for (env, slot) in [
        ("SVWIN_BENCH_BATCH", &mut config.batch),
        ("SVWIN_BENCH_RX_RING", &mut config.rx_ring_slots),
        ("SVWIN_BENCH_TX_RING", &mut config.tx_ring_slots),
    ] {
        if let Ok(value) = std::env::var(env)
            && let Ok(value) = value.parse::<usize>()
        {
            *slot = value;
        }
    }
    println!(
        "CONFIG batch={} rx_ring={} tx_ring={} txqlen={}",
        config.batch,
        config.rx_ring_slots,
        config.tx_ring_slots,
        std::env::var("SVWIN_BENCH_TXQLEN").unwrap_or_else(|_| "default".to_owned())
    );
    let sharded = if params.mode == "dispatch" {
        let dispatcher = Dispatcher::spawn(devices.pop().expect("one TUN queue"), queues, 0, 8192);
        ShardedStacks::spawn(dispatcher.devices(), config).expect("spawn sharded stacks")
    } else {
        ShardedStacks::spawn(devices, config).expect("spawn sharded stacks")
    };

    let echoed = Arc::new(AtomicU64::new(0));
    let accepted = Arc::new(AtomicU64::new(0));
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
    let udp_senders: Vec<UdpSender> = (0..queues)
        .map(|shard| sharded.udp_sender(shard).expect("shard sender"))
        .collect();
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
            }
        }
    });

    let target = SocketAddr::from((VIRTUAL_DST, TCP_PORT));
    let udp_target = SocketAddr::from((VIRTUAL_DST, UDP_PORT));

    // UDP sanity check through one queue before the heavy phases.
    let udp_ok = udp_echo(udp_target).await;
    if !udp_ok {
        return Err(io::Error::other("UDP echo through the TUN failed"));
    }

    // Throughput: `flows` concurrent streams carrying `bytes` in total.
    let segments_before = tcp_segments();
    let sampler = CpuSampler::start();
    let started = Instant::now();
    let per_flow = (params.bytes / params.flows as u64).max(1);
    let mut flows = Vec::with_capacity(params.flows);
    for _ in 0..params.flows {
        flows.push(tokio::spawn(throughput_flow(target, per_flow)));
    }
    let mut durations = Vec::with_capacity(params.flows);
    let mut moved = 0u64;
    for flow in flows {
        let (took, bytes) = flow.await.expect("flow task")?;
        durations.push(took);
        moved += bytes;
    }
    let elapsed = started.elapsed();
    let cpu = sampler.stop();
    durations.sort_unstable();
    let throughput = moved as f64 / elapsed.as_secs_f64() / (1024.0 * 1024.0);
    let (flow_p50, flow_p99) = percentiles(&durations);

    // Connections: 10k short connect/echo/close cycles at fixed concurrency.
    let sampler = CpuSampler::start();
    let started = Instant::now();
    let permits = Arc::new(Semaphore::new(params.concurrency));
    let mut connections = Vec::new();
    for _ in 0..params.connections {
        let permits = Arc::clone(&permits);
        connections.push(tokio::spawn(short_connection(target, permits)));
    }
    let mut latencies = Vec::with_capacity(connections.len());
    for connection in connections {
        latencies.push(connection.await.expect("connection task")?);
    }
    let connections_elapsed = started.elapsed();
    let conn_cpu = sampler.stop();
    latencies.sort_unstable();
    let (p50, p99) = percentiles(&latencies);
    let segments_after = tcp_segments();

    // Detector check: the emulated path's RTT (connection p50) and loss
    // (kernel retransmit ratio over both phases) through the same
    // RegimeDetector the tunnel uses. This is the end-to-end validation
    // against real `tc netem`, independent of the stack constants above.
    let detect_loss = match (segments_before, segments_after) {
        (Some((retrans0, out0)), Some((retrans1, out1))) if out1 > out0 + 64 => {
            (retrans1.saturating_sub(retrans0)) as f64 / (out1 - out0) as f64
        }
        _ => f64::NAN,
    };
    let mut detector = svwin_transport::regime::RegimeDetector::new(
        svwin_transport::regime::Regime::baseline(svwin_transport::regime::DeviceClass::detect()),
    );
    let mut detected = detector.regime();
    for _ in 0..8 {
        detected = detector.observe(svwin_transport::regime::RegimeSample {
            rtt: p50,
            loss: detect_loss,
            bandwidth_bytes_per_sec: Some((moved as f64 / elapsed.as_secs_f64()) as u64),
        });
    }
    println!(
        "DETECT netem={:?} rtt={:.1}ms loss={:.2}% -> {} (changes={})",
        params.netem.as_deref().unwrap_or("none"),
        p50.as_secs_f64() * 1000.0,
        detect_loss * 100.0,
        detected,
        detector.changes()
    );

    let (rss, hwm) = rss_kib();
    let stats = sharded.stats();
    let per_shard: Vec<u64> = sharded
        .shard_stats()
        .iter()
        .map(|shard| shard.rx_packets)
        .collect();
    println!(
        "RESULT queues={queues} mode={} regime={} throughput={throughput:.1}MiB/s conn_s={:.0} p50={:.2}ms p99={:.2}ms cpu={:.2}cores rss={}MiB",
        params.mode,
        params.regime.as_deref().unwrap_or("poc"),
        params.connections as f64 / connections_elapsed.as_secs_f64(),
        p50.as_secs_f64() * 1000.0,
        p99.as_secs_f64() * 1000.0,
        cpu.total_ms as f64 / elapsed.as_millis().max(1) as f64,
        hwm / 1024,
    );
    println!(
        "  flow p50={:.1}ms p99={:.1}ms; connection CPU {:.2} cores; rx packets per shard {per_shard:?}; \
         tcp accepted={} echoed={}MiB; stack rx={} tx={}",
        flow_p50.as_secs_f64() * 1000.0,
        flow_p99.as_secs_f64() * 1000.0,
        conn_cpu.total_ms as f64 / connections_elapsed.as_millis().max(1) as f64,
        accepted.load(Ordering::Relaxed),
        echoed.load(Ordering::Relaxed) / (1024 * 1024),
        stats.rx_packets,
        stats.tx_packets,
    );
    println!("  CPU per core (ms): {:?}", cpu.per_cpu_ms());
    println!("  RSS now {} MiB, peak {} MiB", rss / 1024, hwm / 1024);
    // Event-level tails (T334): every connection and every completed flow is
    // one event, so the p99 is over events, not over 1-second windows.
    for line in [
        svwin_bench::tail::hist_line_us("connect_latency", &mut latencies),
        svwin_bench::tail::hist_line_us("flow_duration", &mut durations),
    ] {
        if !line.is_empty() {
            println!("{line}");
        }
    }

    tcp_task.abort();
    udp_task.abort();
    // Closing the last queue descriptor removes the interface; nothing to
    // delete here.
    sharded.shutdown().await.expect("shutdown stacks");
    steady_tail_stop();
    Ok(())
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

/// Sends one UDP datagram to the virtual destination and waits for its echo.
async fn udp_echo(target: SocketAddr) -> bool {
    let socket = match tokio::net::UdpSocket::bind("10.0.0.1:0").await {
        Ok(socket) => socket,
        Err(_) => return false,
    };
    if socket.send_to(b"udp-ping", target).await.is_err() {
        return false;
    }
    let mut buf = [0u8; 64];
    match tokio::time::timeout(Duration::from_secs(3), socket.recv(&mut buf)).await {
        Ok(Ok(len)) => &buf[..len] == b"udp-ping",
        _ => false,
    }
}

/// Per-event write/read latency of the steady flow (T334).
///
/// The steady TUN stand runs one endless flow per block and is killed at the
/// block boundary, so a `HIST` line cannot be printed at exit. With
/// `STEADY_HIST=1` a printer thread snapshots the cumulative histogram every
/// 5 s into the block log; the report keeps the last snapshot per label.
static STEADY_TAIL: OnceLock<Arc<SteadyTail>> = OnceLock::new();

struct SteadyTail {
    write_ns: std::sync::Mutex<Vec<u64>>,
    read_ns: std::sync::Mutex<Vec<u64>>,
    stop: AtomicBool,
}

fn steady_tail_start() {
    if std::env::var("STEADY_HIST").as_deref() != Ok("1") {
        return;
    }
    let tail = Arc::new(SteadyTail {
        write_ns: std::sync::Mutex::new(Vec::new()),
        read_ns: std::sync::Mutex::new(Vec::new()),
        stop: AtomicBool::new(false),
    });
    if STEADY_TAIL.set(Arc::clone(&tail)).is_err() {
        return;
    }
    std::thread::spawn(move || {
        while !tail.stop.load(Ordering::Relaxed) {
            std::thread::sleep(Duration::from_secs(5));
            for (label, samples) in [
                ("write_latency", &tail.write_ns),
                ("read_latency", &tail.read_ns),
            ] {
                let mut values: Vec<f64> = samples
                    .lock()
                    .map(|ns| ns.iter().map(|ns| *ns as f64 / 1000.0).collect())
                    .unwrap_or_default();
                if !values.is_empty() {
                    println!("{}", svwin_bench::tail::hist_line(label, "us", &mut values));
                }
            }
        }
    });
}

fn steady_tail_stop() {
    if let Some(tail) = STEADY_TAIL.get() {
        tail.stop.store(true, Ordering::Relaxed);
    }
}

fn steady_tail_record(start: Instant, write: bool) {
    let Some(tail) = STEADY_TAIL.get() else {
        return;
    };
    let samples = if write { &tail.write_ns } else { &tail.read_ns };
    if let Ok(mut samples) = samples.lock() {
        samples.push(start.elapsed().as_nanos() as u64);
    }
}

/// One stream carrying `bytes` to the echo and reading them back.
async fn throughput_flow(target: SocketAddr, bytes: u64) -> io::Result<(Duration, u64)> {
    let started = Instant::now();
    let stream = HostTcpStream::connect(target).await?;
    stream.set_nodelay(true)?;
    let (mut read_half, mut write_half) = stream.into_split();
    let writer = tokio::spawn(async move {
        let chunk = vec![0x5a; 64 * 1024];
        let mut left = bytes;
        while left > 0 {
            let len = left.min(chunk.len() as u64) as usize;
            let write = Instant::now();
            write_half.write_all(&chunk[..len]).await?;
            steady_tail_record(write, true);
            left -= len as u64;
        }
        write_half.shutdown().await
    });
    let mut buf = vec![0u8; 64 * 1024];
    let mut total = 0u64;
    while total < bytes {
        let read_start = Instant::now();
        let read = read_half.read(&mut buf).await?;
        steady_tail_record(read_start, false);
        if read == 0 {
            break;
        }
        total += read as u64;
    }
    writer.await.expect("writer task")?;
    Ok((started.elapsed(), total))
}

/// One short connect / request / echo / close cycle; the permit bounds the
/// number of concurrent connections.
async fn short_connection(target: SocketAddr, permits: Arc<Semaphore>) -> io::Result<Duration> {
    let permit = permits.acquire_owned().await.expect("semaphore");
    let started = Instant::now();
    let mut stream = HostTcpStream::connect(target).await?;
    stream.set_nodelay(true)?;
    stream.write_all(&[0x33; SHORT_PAYLOAD]).await?;
    let mut buf = vec![0u8; SHORT_PAYLOAD];
    stream.read_exact(&mut buf).await?;
    let took = started.elapsed();
    drop(stream);
    drop(permit);
    Ok(took)
}

fn percentiles(sorted: &[Duration]) -> (Duration, Duration) {
    if sorted.is_empty() {
        return (Duration::ZERO, Duration::ZERO);
    }
    let pick = |percent: usize| {
        let index = (sorted.len() - 1) * percent / 100;
        sorted[index]
    };
    (pick(50), pick(99))
}

/// `(RetransSegs, OutSegs)` of the kernel TCP counters: the loss proxy the
/// detector consumes, measured on the shaped path itself.
fn tcp_segments() -> Option<(u64, u64)> {
    let text = std::fs::read_to_string("/proc/net/snmp").ok()?;
    let mut header: Option<Vec<String>> = None;
    for line in text.lines() {
        if !line.starts_with("Tcp:") {
            continue;
        }
        let fields: Vec<String> = line[4..].split_whitespace().map(str::to_owned).collect();
        match &header {
            None => header = Some(fields),
            Some(names) => {
                let retrans = names.iter().position(|name| name == "RetransSegs")?;
                let out = names.iter().position(|name| name == "OutSegs")?;
                let value = |index: usize| fields.get(index)?.parse::<u64>().ok();
                return Some((value(retrans)?, value(out)?));
            }
        }
    }
    None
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

/// Samples which CPU each thread runs on and for how long, from
/// `/proc/self/task/*/stat` (utime+stime deltas attributed to the processor
/// field).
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

/// Per-thread `(CPU, utime+stime)` from `/proc/self/task/*/stat`.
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
        // Fields after the parenthesised comm: index 0 is state (field 3),
        // utime/stime are fields 14/15, processor is field 39.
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
