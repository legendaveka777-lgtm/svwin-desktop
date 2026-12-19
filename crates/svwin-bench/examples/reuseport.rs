//! T340: A/B of the SOCKS5 listener set - one shared accept loop against N
//! `SO_REUSEPORT` listeners (one per worker).
//!
//! Drives the production [`svwin_desktop::socks5`] server (bind_sharded +
//! serve_sharded) with a direct outbound to a local echo target, so the only
//! variable is the listener count. A client pool opens short SOCKS5 CONNECT
//! flows (greeting, request, payload, echo, close) and records the setup
//! (connect -> SOCKS reply) and total latencies, the achieved rate and the
//! process CPU time per connection.
//!
//! Modes:
//! - `short` (default): `--concurrency` workers, `--connections` total;
//! - `parallel`: all `--connections` at once (1000 by default), one each;
//! - `stream`: `--concurrency` long-lived flows moving data for `--seconds`,
//!   reporting MiB/s (a sharding change must not regress bulk relays);
//! - `dist`: no load, just counts which listener socket the kernel hashes
//!   each connection to.
//!
//! ```bash
//! cargo run --release -p svwin-bench --example reuseport -- --listeners 1
//! cargo run --release -p svwin-bench --example reuseport -- --listeners 4 --workers 4
//! cargo run --release -p svwin-bench --example reuseport -- --mode parallel --connections 1000
//! cargo run --release -p svwin-bench --example reuseport -- --mode stream --seconds 3
//! ```
//!
//! The process CPU time includes the in-process client and echo target; it is
//! comparable across the listener configurations of one run, not absolute.

use std::net::SocketAddr;
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::time::{Duration, Instant};

use svwin_core::outbound::SharedProtector;
use svwin_core::outbound::direct::DirectOutbound;
use svwin_core::router::{OutboundSet, Router};
use svwin_core::routing::RoutingTable;
use svwin_desktop::socks5::{Socks5Options, bind_sharded, serve_sharded};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::runtime::Builder;
use tokio::sync::watch;
use tokio::task::JoinSet;

/// Payload the client echoes back, bytes.
const PAYLOAD: usize = 64;
/// Stream-mode chunk, bytes.
const STREAM_CHUNK: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Short,
    Parallel,
    Stream,
    /// Not a load test: counts which listener socket the kernel hashes each
    /// connection to.
    Dist,
}

struct Args {
    workers: usize,
    listeners: usize,
    mode: Mode,
    connections: usize,
    concurrency: usize,
    seconds: u64,
    reps: usize,
}

impl Default for Args {
    fn default() -> Self {
        Self {
            workers: 4,
            listeners: 1,
            mode: Mode::Short,
            connections: 2000,
            concurrency: 32,
            seconds: 2,
            reps: 5,
        }
    }
}

impl Args {
    fn parse(args: impl Iterator<Item = String>) -> Result<Self, String> {
        let mut parsed = Self::default();
        let mut args = args.peekable();
        while let Some(name) = args.next() {
            let mut value = || args.next().ok_or_else(|| format!("{name}: missing value"));
            match name.as_str() {
                "--workers" => parsed.workers = value()?.parse().map_err(|_| "workers")?,
                "--listeners" => parsed.listeners = value()?.parse().map_err(|_| "listeners")?,
                "--mode" => {
                    parsed.mode = match value()?.as_str() {
                        "short" => Mode::Short,
                        "parallel" => Mode::Parallel,
                        "stream" => Mode::Stream,
                        "dist" => Mode::Dist,
                        other => return Err(format!("mode {other:?}")),
                    }
                }
                "--connections" => {
                    parsed.connections = value()?.parse().map_err(|_| "connections")?
                }
                "--concurrency" => {
                    parsed.concurrency = value()?.parse().map_err(|_| "concurrency")?
                }
                "--seconds" => parsed.seconds = value()?.parse().map_err(|_| "seconds")?,
                "--reps" => parsed.reps = value()?.parse().map_err(|_| "reps")?,
                other => return Err(format!("unknown argument {other}")),
            }
        }
        parsed.listeners = parsed.listeners.max(1);
        parsed.concurrency = parsed.concurrency.max(1);
        parsed.reps = parsed.reps.max(1);
        Ok(parsed)
    }
}

/// One repetition's numbers.
#[derive(Default, Clone)]
struct Rep {
    ok: usize,
    failed: usize,
    conns_per_s: f64,
    setup_p50_us: f64,
    setup_p99_us: f64,
    total_p50_us: f64,
    total_p99_us: f64,
    cpu_ms_per_conn: f64,
    mib_per_s: f64,
}

fn main() {
    let args = match Args::parse(std::env::args().skip(1)) {
        Ok(args) => args,
        Err(error) => {
            eprintln!("error: {error}");
            std::process::exit(2);
        }
    };
    let runtime = match Builder::new_multi_thread()
        .worker_threads(args.workers)
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("error: cannot create the runtime: {error}");
            std::process::exit(1);
        }
    };
    println!(
        "# workers={} listeners={} mode={:?} connections={} concurrency={} io.pressure {}",
        args.workers,
        args.listeners,
        args.mode,
        args.connections,
        args.concurrency,
        io_pressure()
    );
    // The distribution is one deterministic pass, not a timing.
    if args.mode == Mode::Dist {
        runtime.block_on(run_rep(&args));
        return;
    }
    // One unrecorded warmup: the first flow pays page faults, allocator
    // growth and TCP slow-start, which would otherwise land in rep 0.
    runtime.block_on(run_rep(&args));
    let mut reps = Vec::new();
    for rep in 0..args.reps {
        let numbers = runtime.block_on(run_rep(&args));
        println!(
            "rep={rep} ok={} failed={} conn/s={:.0} setup_p50={:.0}us setup_p99={:.0}us \
             total_p50={:.0}us total_p99={:.0}us cpu/conn={:.3}ms MiB/s={:.1}",
            numbers.ok,
            numbers.failed,
            numbers.conns_per_s,
            numbers.setup_p50_us,
            numbers.setup_p99_us,
            numbers.total_p50_us,
            numbers.total_p99_us,
            numbers.cpu_ms_per_conn,
            numbers.mib_per_s,
        );
        reps.push(numbers);
    }
    let median = Rep {
        ok: median_of(reps.iter().map(|r| r.ok as f64)) as usize,
        failed: median_of(reps.iter().map(|r| r.failed as f64)) as usize,
        conns_per_s: median_of(reps.iter().map(|r| r.conns_per_s)),
        setup_p50_us: median_of(reps.iter().map(|r| r.setup_p50_us)),
        setup_p99_us: median_of(reps.iter().map(|r| r.setup_p99_us)),
        total_p50_us: median_of(reps.iter().map(|r| r.total_p50_us)),
        total_p99_us: median_of(reps.iter().map(|r| r.total_p99_us)),
        cpu_ms_per_conn: median_of(reps.iter().map(|r| r.cpu_ms_per_conn)),
        mib_per_s: median_of(reps.iter().map(|r| r.mib_per_s)),
    };
    println!(
        "MEDIAN ok={} failed={} conn/s={:.0} setup_p50={:.0}us setup_p99={:.0}us \
         total_p50={:.0}us total_p99={:.0}us cpu/conn={:.3}ms MiB/s={:.1}",
        median.ok,
        median.failed,
        median.conns_per_s,
        median.setup_p50_us,
        median.setup_p99_us,
        median.total_p50_us,
        median.total_p99_us,
        median.cpu_ms_per_conn,
        median.mib_per_s,
    );
}

fn median_of(values: impl Iterator<Item = f64>) -> f64 {
    let mut values: Vec<f64> = values.collect();
    if values.is_empty() {
        return 0.0;
    }
    values.sort_by(f64::total_cmp);
    values[values.len() / 2]
}

fn io_pressure() -> String {
    std::fs::read_to_string("/proc/pressure/io")
        .ok()
        .and_then(|text| {
            text.lines()
                .next()
                .and_then(|line| line.split("avg10=").nth(1))
                .and_then(|tail| tail.split_whitespace().next())
                .map(|avg| format!("avg10={avg}"))
        })
        .unwrap_or_else(|| "n/a".to_owned())
}

/// utime+stime of this process, from `/proc/self/stat` (USER_HZ is 100 on
/// every Linux ABI this bench runs on).
fn cpu_time() -> Duration {
    let stat = std::fs::read_to_string("/proc/self/stat").unwrap_or_default();
    let Some(tail) = stat.rsplit_once(") ").map(|(_, tail)| tail) else {
        return Duration::ZERO;
    };
    let fields: Vec<&str> = tail.split_whitespace().collect();
    let ticks = |index: usize| -> u64 {
        fields
            .get(index)
            .and_then(|field| field.parse().ok())
            .unwrap_or(0)
    };
    // Field 3 is `fields[0]`; utime is field 14, stime field 15.
    let ticks = ticks(11) + ticks(12);
    Duration::from_millis(ticks * 10)
}

fn direct_router() -> Arc<Router> {
    let protector: SharedProtector = Arc::new(svwin_core::outbound::NoopProtector);
    let mut set = OutboundSet::default();
    set.insert(
        "direct",
        Arc::new(DirectOutbound::new(protector)) as Arc<dyn svwin_core::outbound::Outbound>,
    )
    .expect("insert");
    Arc::new(Router::from_parts(
        set,
        RoutingTable::new(Vec::new(), "direct", None),
    ))
}

/// Binds an ephemeral loopback port, retrying while the host's ephemeral
/// range is momentarily exhausted by other work.
async fn bind_local() -> TcpListener {
    for _ in 0..20 {
        match TcpListener::bind("127.0.0.1:0").await {
            Ok(listener) => return listener,
            Err(error) => {
                eprintln!("bind retry: {error}");
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        }
    }
    TcpListener::bind("127.0.0.1:0").await.expect("bind")
}

/// Echo target: every connection is copied back, then reset (see
/// [`abortive_close`]) so the relay's dial socket does not sit in TIME_WAIT
/// either.
async fn spawn_echo() -> SocketAddr {
    let listener = bind_local().await;
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                {
                    let (mut read, mut write) = socket.split();
                    let _ = tokio::io::copy(&mut read, &mut write).await;
                }
                abortive_close(&socket);
            });
        }
    });
    addr
}

async fn run_rep(args: &Args) -> Rep {
    if args.mode == Mode::Dist {
        return distribution(args.listeners, args.connections).await;
    }
    let echo = spawn_echo().await;
    let options = Socks5Options {
        listen: "127.0.0.1:0".parse().expect("addr"),
        reuse_port: args.listeners > 1,
        listeners: args.listeners,
        max_connections: args.connections.max(args.concurrency) + 64,
        drain_timeout: Duration::from_millis(100),
        ..Socks5Options::default()
    };
    let mut listeners = Vec::new();
    for _ in 0..20 {
        match bind_sharded(&options).await {
            Ok(bound) => {
                listeners = bound;
                break;
            }
            Err(error) => {
                eprintln!("bind retry: {error}");
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        }
    }
    assert!(!listeners.is_empty(), "SOCKS listener could not bind");
    let proxy = listeners[0].local_addr().expect("addr");
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server = tokio::spawn(serve_sharded(
        listeners,
        direct_router(),
        options,
        shutdown_rx,
    ));

    let cpu_before = cpu_time();
    let started = Instant::now();
    let mut numbers = match args.mode {
        Mode::Short => short_load(proxy, echo.port(), args.concurrency, args.connections).await,
        Mode::Parallel => parallel_load(proxy, echo.port(), args.connections).await,
        Mode::Stream => stream_load(proxy, echo.port(), args.concurrency, args.seconds).await,
        Mode::Dist => unreachable!("handled before the server starts"),
    };
    numbers.conns_per_s = numbers.ok as f64 / started.elapsed().as_secs_f64();
    let cpu = cpu_time().saturating_sub(cpu_before);
    numbers.cpu_ms_per_conn = if numbers.ok == 0 {
        0.0
    } else {
        cpu.as_secs_f64() * 1000.0 / numbers.ok as f64
    };

    shutdown_tx.send(true).expect("shutdown");
    server.await.expect("join").expect("serve");
    numbers
}

/// Closes with RST (`SO_LINGER` 0) so the client side does not accumulate
/// TIME_WAIT: thousands of short flows against one server address otherwise
/// exhaust the ephemeral port range and the next repetition measures port
/// allocation, not the listener.
fn abortive_close(stream: &TcpStream) {
    let linger = libc::linger {
        l_onoff: 1,
        l_linger: 0,
    };
    // SAFETY: a valid fd for the lifetime of the call and a linger of the
    // size the kernel expects; a refused option just keeps a normal close.
    unsafe {
        libc::setsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_LINGER,
            (&raw const linger).cast::<libc::c_void>(),
            std::mem::size_of::<libc::linger>() as libc::socklen_t,
        );
    }
}

/// One CONNECT + echo round trip; `None` on any failure.
async fn one_connection(proxy: SocketAddr, target_port: u16) -> Option<(u32, u32)> {
    let started = Instant::now();
    let mut stream = TcpStream::connect(proxy).await.ok()?;
    let _ = stream.set_nodelay(true);
    stream.write_all(&[5, 1, 0]).await.ok()?;
    let mut method = [0u8; 2];
    stream.read_exact(&mut method).await.ok()?;
    if method != [5, 0] {
        return None;
    }
    let mut request = vec![5, 1, 0, 1, 127, 0, 0, 1];
    request.extend_from_slice(&target_port.to_be_bytes());
    stream.write_all(&request).await.ok()?;
    let mut head = [0u8; 10];
    stream.read_exact(&mut head).await.ok()?;
    if head[1] != 0 {
        return None;
    }
    let setup = started.elapsed();
    let payload = [0xABu8; PAYLOAD];
    stream.write_all(&payload).await.ok()?;
    let mut echoed = [0u8; PAYLOAD];
    stream.read_exact(&mut echoed).await.ok()?;
    if echoed != payload {
        return None;
    }
    abortive_close(&stream);
    Some((
        setup.as_micros().min(u32::MAX as u128) as u32,
        started.elapsed().as_micros().min(u32::MAX as u128) as u32,
    ))
}

/// Connects `connections` times and counts which `SO_REUSEPORT` socket of the
/// set the kernel hashes each connection to: the kernel decides the worker's
/// share at SYN time, so an uneven split directly means uneven worker load.
async fn distribution(listeners: usize, connections: usize) -> Rep {
    let options = Socks5Options {
        listen: "127.0.0.1:0".parse().expect("addr"),
        reuse_port: true,
        listeners,
        ..Socks5Options::default()
    };
    let bound = bind_sharded(&options).await.expect("bind");
    let addr = bound[0].local_addr().expect("addr");
    let counts: Vec<Arc<std::sync::atomic::AtomicU64>> = (0..bound.len())
        .map(|_| Arc::new(std::sync::atomic::AtomicU64::new(0)))
        .collect();
    let mut acceptors = JoinSet::new();
    for (listener, count) in bound.into_iter().zip(counts.iter().cloned()) {
        acceptors.spawn(async move {
            let mut held = Vec::new();
            loop {
                match tokio::time::timeout(Duration::from_millis(500), listener.accept()).await {
                    Ok(Ok((stream, _))) => {
                        count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        held.push(stream);
                    }
                    _ => return,
                }
            }
        });
    }
    let mut clients = Vec::with_capacity(connections);
    for _ in 0..connections {
        if let Ok(stream) = TcpStream::connect(addr).await {
            clients.push(stream);
        }
    }
    while acceptors.join_next().await.is_some() {}
    let counts: Vec<u64> = counts
        .iter()
        .map(|count| count.load(std::sync::atomic::Ordering::Relaxed))
        .collect();
    let total: u64 = counts.iter().sum();
    let shares: Vec<String> = counts
        .iter()
        .map(|count| format!("{:.1}%", 100.0 * *count as f64 / total.max(1) as f64))
        .collect();
    println!(
        "DIST sockets={} counts={counts:?} shares={shares:?}",
        counts.len()
    );
    drop(clients);
    Rep {
        ok: total as usize,
        ..Rep::default()
    }
}

fn summarize(mut setup: Vec<u32>, mut total: Vec<u32>, ok: usize, failed: usize) -> Rep {
    setup.sort_unstable();
    total.sort_unstable();
    let percentile = |sorted: &[u32], fraction: f64| -> f64 {
        if sorted.is_empty() {
            return 0.0;
        }
        let index = ((sorted.len() - 1) as f64 * fraction).round() as usize;
        sorted[index] as f64
    };
    Rep {
        ok,
        failed,
        setup_p50_us: percentile(&setup, 0.50),
        setup_p99_us: percentile(&setup, 0.99),
        total_p50_us: percentile(&total, 0.50),
        total_p99_us: percentile(&total, 0.99),
        ..Rep::default()
    }
}

async fn short_load(proxy: SocketAddr, target: u16, concurrency: usize, connections: usize) -> Rep {
    let next = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut workers = JoinSet::new();
    for _ in 0..concurrency {
        let next = Arc::clone(&next);
        workers.spawn(async move {
            let mut setup = Vec::new();
            let mut total = Vec::new();
            let mut failed = 0;
            loop {
                let index = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if index >= connections {
                    return (setup, total, failed);
                }
                match one_connection(proxy, target).await {
                    Some((setup_us, total_us)) => {
                        setup.push(setup_us);
                        total.push(total_us);
                    }
                    None => failed += 1,
                }
            }
        });
    }
    let mut setup = Vec::new();
    let mut total = Vec::new();
    let mut failed = 0;
    while let Some(joined) = workers.join_next().await {
        let (worker_setup, worker_total, worker_failed) = joined.expect("worker");
        setup.extend(worker_setup);
        total.extend(worker_total);
        failed += worker_failed;
    }
    let ok = setup.len();
    summarize(setup, total, ok, failed)
}

async fn parallel_load(proxy: SocketAddr, target: u16, connections: usize) -> Rep {
    let started = Instant::now();
    let mut tasks = JoinSet::new();
    for _ in 0..connections {
        tasks.spawn(one_connection(proxy, target));
    }
    let mut setup = Vec::with_capacity(connections);
    let mut total = Vec::with_capacity(connections);
    let mut failed = 0;
    while let Some(joined) = tasks.join_next().await {
        match joined.expect("client") {
            Some((setup_us, total_us)) => {
                setup.push(setup_us);
                total.push(total_us);
            }
            None => failed += 1,
        }
    }
    let ok = setup.len();
    let mut numbers = summarize(setup, total, ok, failed);
    numbers.conns_per_s = ok as f64 / started.elapsed().as_secs_f64();
    numbers
}

async fn stream_load(proxy: SocketAddr, target: u16, concurrency: usize, seconds: u64) -> Rep {
    let deadline = Instant::now() + Duration::from_secs(seconds);
    let mut tasks = JoinSet::new();
    for _ in 0..concurrency {
        tasks.spawn(async move {
            let Ok(mut stream) = TcpStream::connect(proxy).await else {
                return 0u64;
            };
            let _ = stream.set_nodelay(true);
            if stream.write_all(&[5, 1, 0]).await.is_err() {
                return 0;
            }
            let mut method = [0u8; 2];
            if stream.read_exact(&mut method).await.is_err() || method != [5, 0] {
                return 0;
            }
            let mut request = vec![5, 1, 0, 1, 127, 0, 0, 1];
            request.extend_from_slice(&target.to_be_bytes());
            if stream.write_all(&request).await.is_err() {
                return 0;
            }
            let mut head = [0u8; 10];
            if stream.read_exact(&mut head).await.is_err() || head[1] != 0 {
                return 0;
            }
            let payload = [0xCDu8; STREAM_CHUNK];
            let mut echoed = vec![0u8; STREAM_CHUNK];
            let mut moved = 0u64;
            while Instant::now() < deadline {
                if stream.write_all(&payload).await.is_err() {
                    break;
                }
                if stream.read_exact(&mut echoed).await.is_err() {
                    break;
                }
                moved += STREAM_CHUNK as u64;
            }
            moved
        });
    }
    let mut moved = 0u64;
    let mut failed = 0;
    while let Some(joined) = tasks.join_next().await {
        match joined.expect("stream") {
            0 => failed += 1,
            bytes => moved += bytes,
        }
    }
    Rep {
        ok: concurrency - failed,
        failed,
        mib_per_s: moved as f64 / (1024.0 * 1024.0) / seconds as f64,
        ..Rep::default()
    }
}
