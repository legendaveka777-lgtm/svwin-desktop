//! T297: one evaluation of a stack configuration for the search-strategy
//! comparison (`scripts/bench/search_strategies.py`).
//!
//! The stand is the TUN workload of `examples/multiqueue.rs` (the 100 MiB
//! stand) shortened to fit a 40-evaluation budget: a fresh network namespace
//! with a multi-queue TUN, one smoltcp stack per queue, TCP echo inside the
//! tunnel, one bulk-transfer phase and one short-connection phase. It prints
//! one JSON line with the medians of `--repeats` measured rounds (a warmup
//! round runs first and is not reported).
//!
//! Every knob is a real runtime setting of the stack or of the TUN:
//!
//! - `--queues N`     - TUN queues / stack shards (`--tun-queues` in the app);
//! - `--sockbuf-kib`  - `StackConfig::tcp_socket_buf`, the TCP window floor;
//! - `--budget-mib`   - `StackConfig::stream_budget`, stack -> stream bytes;
//! - `--max-socks`    - `StackConfig::max_tcp_sockets`.
//!
//! Run it inside a throwaway namespace (it needs `CAP_NET_ADMIN` and must not
//! touch the machine's real network):
//!
//! ```bash
//! unshare -Urn cargo run --release -p svwin-bench --example search_eval -- \
//!     --queues 4 --sockbuf-kib 256 --budget-mib 8 --max-socks 1024
//! ```

use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use svwin_transport::pacing::{PacingConfig, PacingMode};
use svwin_transport::shard::ShardedStacks;
use svwin_transport::stack::{BufferAutotune, Ipv4Cidr, StackConfig, TcpStream};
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
/// Payload of one short connection.
const SHORT_PAYLOAD: usize = 512;
/// A stalled connection fails the round instead of hanging it.
const CONN_TIMEOUT: Duration = Duration::from_secs(5);

fn main() {
    let params = Params::parse(std::env::args().skip(1));
    let runtime = Runtime::new().expect("tokio runtime");
    match runtime.block_on(run_case(&params)) {
        Ok(line) => println!("{line}"),
        Err(error) => {
            eprintln!("search_eval: {error}");
            std::process::exit(1);
        }
    }
}

struct Params {
    queues: usize,
    sockbuf_kib: usize,
    budget_mib: usize,
    max_socks: usize,
    bytes: u64,
    flows: usize,
    conns: u64,
    concurrency: usize,
    repeats: usize,
    autotune: bool,
    tag: String,
}

impl Params {
    fn parse(args: impl Iterator<Item = String>) -> Self {
        let mut params = Self {
            queues: 1,
            sockbuf_kib: 128,
            budget_mib: 8,
            max_socks: 1024,
            bytes: 8 * 1024 * 1024,
            flows: 8,
            conns: 300,
            concurrency: 64,
            repeats: 2,
            autotune: false,
            tag: String::new(),
        };
        let mut args = args.peekable();
        while let Some(arg) = args.next() {
            let mut value = || args.next().expect("missing value");
            match arg.as_str() {
                "--queues" => params.queues = value().parse().expect("queues"),
                "--sockbuf-kib" => params.sockbuf_kib = value().parse().expect("sockbuf-kib"),
                "--budget-mib" => params.budget_mib = value().parse().expect("budget-mib"),
                "--max-socks" => params.max_socks = value().parse().expect("max-socks"),
                "--bytes" => params.bytes = value().parse().expect("bytes"),
                "--flows" => params.flows = value().parse().expect("flows"),
                "--conns" => params.conns = value().parse().expect("conns"),
                "--concurrency" => params.concurrency = value().parse().expect("concurrency"),
                "--repeats" => params.repeats = value().parse().expect("repeats"),
                "--autotune" => params.autotune = true,
                "--tag" => params.tag = value(),
                other => panic!("unknown argument {other}"),
            }
        }
        params
    }
}

struct Round {
    throughput: f64,
    conn_s: f64,
    p99: f64,
}

async fn run_case(params: &Params) -> io::Result<String> {
    let name = format!("t297q{}", params.queues);
    let _ = Command::new("ip")
        .args(["link", "del", name.as_str()])
        .stderr(std::process::Stdio::null())
        .status();
    let opened = open_multi_queue_with(&name, params.queues, false)?;
    for command in [
        vec!["link", "set", "dev", name.as_str(), "mtu", "1500"],
        vec!["addr", "add", TUN_ADDR, "dev", name.as_str()],
        vec!["link", "set", "dev", name.as_str(), "up"],
        vec![
            "route",
            "add",
            &format!("{VIRTUAL_DST}/32"),
            "dev",
            name.as_str(),
        ],
    ] {
        let status = Command::new("ip").args(&command).status()?;
        if !status.success() {
            return Err(io::Error::other(format!("ip {} failed", command.join(" "))));
        }
    }
    let devices = opened
        .into_parts()
        .1
        .into_iter()
        .map(|fd| TunDevice::plain(fd, 1500, 64))
        .collect::<io::Result<Vec<_>>>()?;
    let config = StackConfig {
        mtu: 1500,
        ipv4: Ipv4Cidr::new(Ipv4Addr::new(10, 0, 0, 2), 24),
        // Pacing is a production policy; the stand measures raw stack
        // scaling with the other knobs.
        pacing: PacingConfig::default().with_mode(PacingMode::Off),
        tcp_socket_buf: params.sockbuf_kib * 1024,
        tcp_buffer_autotune: params.autotune.then_some(BufferAutotune::default()),
        stream_budget: params.budget_mib * 1024 * 1024,
        max_tcp_sockets: params.max_socks,
        ..StackConfig::default()
    };
    let sharded = ShardedStacks::spawn(devices, config).expect("spawn sharded stacks");

    let echoed = Arc::new(AtomicU64::new(0));
    let mut tcp_incoming = sharded.tcp_incoming().expect("TCP queue");
    let tcp_task = tokio::spawn(async move {
        while let Some((_shard, incoming)) = tcp_incoming.recv().await {
            let echoed = Arc::clone(&echoed);
            tokio::spawn(async move { echo_tcp(incoming.stream, echoed).await });
        }
    });

    let target = SocketAddr::from((VIRTUAL_DST, TCP_PORT));
    // Warmup round: opens the paths, fills pools, converges the estimators.
    let _ = round(target, params).await?;

    let mut rounds = Vec::with_capacity(params.repeats);
    for _ in 0..params.repeats {
        rounds.push(round(target, params).await?);
    }

    tcp_task.abort();
    sharded.shutdown().await.expect("shutdown stacks");

    let median = |mut values: Vec<f64>| {
        values.sort_by(f64::total_cmp);
        if values.is_empty() {
            0.0
        } else {
            values[values.len() / 2]
        }
    };
    let throughput = median(rounds.iter().map(|r| r.throughput).collect());
    let conn_s = median(rounds.iter().map(|r| r.conn_s).collect());
    let p99 = median(rounds.iter().map(|r| r.p99).collect());
    let raw = |get: fn(&Round) -> f64| {
        rounds
            .iter()
            .map(|r| format!("{:.2}", get(r)))
            .collect::<Vec<_>>()
            .join(",")
    };
    Ok(format!(
        "{{\"tag\":\"{}\",\"queues\":{},\"sockbuf_kib\":{},\"budget_mib\":{},\"max_socks\":{},\
         \"throughput\":{throughput:.2},\"conn_s\":{conn_s:.0},\"p99\":{p99:.2},\
         \"raw_throughput\":[{}],\"raw_conn_s\":[{}],\"raw_p99\":[{}]}}",
        params.tag,
        params.queues,
        params.sockbuf_kib,
        params.budget_mib,
        params.max_socks,
        raw(|r| r.throughput),
        raw(|r| r.conn_s),
        raw(|r| r.p99),
    ))
}

async fn round(target: SocketAddr, params: &Params) -> io::Result<Round> {
    // Throughput: `flows` concurrent streams carrying `bytes` in total.
    let started = Instant::now();
    let per_flow = (params.bytes / params.flows.max(1) as u64).max(1);
    let mut flows = Vec::with_capacity(params.flows);
    for _ in 0..params.flows {
        flows.push(tokio::spawn(throughput_flow(target, per_flow)));
    }
    let mut moved = 0u64;
    for flow in flows {
        moved += flow.await.expect("flow task")?;
    }
    let elapsed = started.elapsed();
    let throughput = moved as f64 / elapsed.as_secs_f64() / (1024.0 * 1024.0);

    // Connections: short connect/echo/close cycles at fixed concurrency.
    let started = Instant::now();
    let permits = Arc::new(Semaphore::new(params.concurrency));
    let mut connections = Vec::with_capacity(params.conns as usize);
    for _ in 0..params.conns {
        let permits = Arc::clone(&permits);
        connections.push(tokio::spawn(short_connection(target, permits)));
    }
    let mut latencies = Vec::with_capacity(connections.len());
    for connection in connections {
        latencies.push(connection.await.expect("connection task"));
    }
    let conn_elapsed = started.elapsed();
    latencies.sort_unstable();
    let p99 = latencies
        .get((latencies.len().saturating_sub(1)) * 99 / 100)
        .copied()
        .unwrap_or_default();
    Ok(Round {
        throughput,
        conn_s: params.conns as f64 / conn_elapsed.as_secs_f64(),
        p99: p99.as_secs_f64() * 1000.0,
    })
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

/// One stream carrying `bytes` to the echo and reading them back; returns the
/// number of bytes that made the round trip.
async fn throughput_flow(target: SocketAddr, bytes: u64) -> io::Result<u64> {
    let stream = HostTcpStream::connect(target).await?;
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
    Ok(total)
}

/// One short connect / request / echo / close cycle; the permit bounds the
/// number of concurrent connections. A failure is reported as the timeout so
/// it lands in p99 instead of disappearing.
async fn short_connection(target: SocketAddr, permits: Arc<Semaphore>) -> Duration {
    let permit = permits.acquire_owned().await.expect("semaphore");
    let started = Instant::now();
    let cycle = async {
        let mut stream = HostTcpStream::connect(target).await?;
        stream.set_nodelay(true)?;
        stream.write_all(&[0x33; SHORT_PAYLOAD]).await?;
        let mut buf = vec![0u8; SHORT_PAYLOAD];
        stream.read_exact(&mut buf).await?;
        Ok::<(), io::Error>(())
    };
    let took = match tokio::time::timeout(CONN_TIMEOUT, cycle).await {
        Ok(Ok(())) => started.elapsed(),
        Ok(Err(_)) | Err(_) => CONN_TIMEOUT,
    };
    drop(permit);
    took
}
