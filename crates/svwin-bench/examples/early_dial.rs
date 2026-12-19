//! Early dial (T219): SOCKS5 setup before/after, through the production
//! desktop server.
//!
//! Two stands:
//!
//! - loopback (default): a mock VLESS server over plain TCP with an echo
//!   backend, the real `VlessOutbound` behind a wrapper that sleeps
//!   `--server-delay-ms` inside dial/preconnect (a stand-in for the
//!   TLS/REALITY RTT to a real server), production `socks5::serve` on top;
//! - real (`--config <subscription>`): one VLESS over TCP outbound from an
//!   Xray playlist/subscription (TLS or REALITY included), an HTTP request
//!   to `--target` through the same SOCKS5 server; the simulated delay is 0.
//!
//! The client waits `--client-delay-ms` between the method reply and the
//! CONNECT request (the SOCKS5 client RTT early dial overlaps). With
//! pipelined local clients the delay is near zero and the win shrinks to
//! the accept→request processing time; `--client-delay-ms 0` measures that
//! overhead-only case.
//!
//! Each mode runs the same short connections with `early_dial` off and on
//! and reports p50/p95/p99 of `setup` (connect start → SOCKS5 reply) and
//! `total` (→ first payload byte back), CPU per connection, mock-server
//! handshake count (loopback stand) and the server's early-dial counters.
//!
//! ```bash
//! cargo run --release -p svwin-bench --example early_dial
//! cargo run --release -p svwin-bench --example early_dial -- \
//!     --config <subscription> --name Россия --target cp.cloudflare.com:80
//! ```

use std::future::Future;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::BytesMut;
use svwin_core::outbound::preconnect::ReadyTunnel;
use svwin_core::outbound::{
    BoxedStream, NoopProtector, OpenUdpFuture, Outbound, OutboundError, OutboundFactory,
    SharedProtector, Target,
};
use svwin_core::router::{OutboundSet, Router};
use svwin_core::routing::RoutingTable;
use svwin_desktop::socks5::{Socks5Options, Socks5Stats, serve};
use svwin_proto::config::{OutboundConfig, TransportKind};
use svwin_proto::vless::{
    VLESS_VERSION, VlessAddress, VlessError, VlessRequestHeader, VlessResponseHeader,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

const PAYLOAD: &[u8] = b"ping-payload-0123456789abcdef";

#[derive(Debug, Clone)]
struct Args {
    connections: usize,
    sessions: usize,
    client_delay: Duration,
    server_delay: Duration,
    config: Option<PathBuf>,
    name: Option<String>,
    target: String,
    http_path: String,
    timeout: Duration,
}

impl Default for Args {
    fn default() -> Self {
        Self {
            connections: 1000,
            sessions: 8,
            client_delay: Duration::from_millis(25),
            server_delay: Duration::from_millis(30),
            config: None,
            name: None,
            target: "cp.cloudflare.com:80".to_string(),
            http_path: "/generate_204".to_string(),
            timeout: Duration::from_secs(10),
        }
    }
}

fn main() {
    let args = parse_args();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    if let Err(error) = runtime.block_on(run(args)) {
        eprintln!("error: {error}");
        std::process::exit(1);
    }
}

fn parse_args() -> Args {
    let mut args = Args::default();
    let mut argv = std::env::args().skip(1);
    while let Some(arg) = argv.next() {
        let mut value = || argv.next().expect("value after flag");
        match arg.as_str() {
            "--connections" => args.connections = value().parse().expect("number"),
            "--sessions" => args.sessions = value().parse().expect("number"),
            "--client-delay-ms" => {
                args.client_delay = Duration::from_millis(value().parse().expect("milliseconds"))
            }
            "--server-delay-ms" => {
                args.server_delay = Duration::from_millis(value().parse().expect("milliseconds"))
            }
            "--config" => args.config = Some(PathBuf::from(value())),
            "--name" => args.name = Some(value()),
            "--target" => args.target = value(),
            "--path" => args.http_path = value(),
            "--timeout-ms" => {
                args.timeout = Duration::from_millis(value().parse().expect("milliseconds"))
            }
            "--help" | "-h" => {
                println!(
                    "early_dial [--connections N] [--sessions N] \
                     [--client-delay-ms N] [--server-delay-ms N] \
                     [--config FILE --name SUBSTR --target HOST:PORT --path /generate_204]"
                );
                std::process::exit(0);
            }
            other => panic!("unknown argument {other}"),
        }
    }
    args
}

// ---------------------------------------------------------------------------
// Delayed wrapper: simulated server handshake RTT inside dial/preconnect
// ---------------------------------------------------------------------------

#[derive(Default)]
struct Counters {
    preconnects: AtomicU64,
    connects: AtomicU64,
    used_tunnels: AtomicU64,
}

struct DelayedOutbound {
    inner: Arc<dyn Outbound>,
    delay: Duration,
    counters: Arc<Counters>,
}

impl Outbound for DelayedOutbound {
    fn connect<'a>(
        &'a self,
        target: Target,
    ) -> Pin<Box<dyn Future<Output = Result<BoxedStream, OutboundError>> + Send + 'a>> {
        Box::pin(async move {
            self.counters.connects.fetch_add(1, Ordering::Relaxed);
            tokio::time::sleep(self.delay).await;
            self.inner.connect(target).await
        })
    }

    fn preconnect<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<ReadyTunnel, OutboundError>> + Send + 'a>> {
        Box::pin(async move {
            self.counters.preconnects.fetch_add(1, Ordering::Relaxed);
            tokio::time::sleep(self.delay).await;
            self.inner.preconnect().await
        })
    }

    fn connect_preconnected<'a>(
        &'a self,
        tunnel: ReadyTunnel,
        target: Target,
    ) -> Pin<Box<dyn Future<Output = Result<BoxedStream, OutboundError>> + Send + 'a>> {
        Box::pin(async move {
            self.counters.used_tunnels.fetch_add(1, Ordering::Relaxed);
            self.inner.connect_preconnected(tunnel, target).await
        })
    }

    fn open_udp<'a>(&'a self, target: Target) -> OpenUdpFuture<'a> {
        self.inner.open_udp(target)
    }
}

fn router_for(outbound: Arc<dyn Outbound>) -> Arc<Router> {
    let mut set = OutboundSet::default();
    set.insert("proxy", outbound).expect("insert");
    Arc::new(Router::from_parts(
        set,
        RoutingTable::new(Vec::new(), "proxy", None),
    ))
}

// ---------------------------------------------------------------------------
// Stands
// ---------------------------------------------------------------------------

/// Mock VLESS server over plain TCP; counts accepted connections (dials).
async fn spawn_vless_echo(accepted: Arc<AtomicU64>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        loop {
            let Ok((mut tcp, _)) = listener.accept().await else {
                return;
            };
            accepted.fetch_add(1, Ordering::Relaxed);
            tokio::spawn(async move {
                let mut buf = BytesMut::new();
                let mut byte = [0u8; 1];
                loop {
                    let mut candidate = buf.clone().freeze();
                    match VlessRequestHeader::decode(&mut candidate) {
                        Ok(_) => break,
                        Err(VlessError::Short) => {
                            if tcp.read_exact(&mut byte).await.is_err() {
                                return;
                            }
                            buf.extend_from_slice(&byte);
                        }
                        Err(_) => return,
                    }
                }
                let mut response = BytesMut::new();
                VlessResponseHeader {
                    version: VLESS_VERSION,
                    addons: Vec::new(),
                }
                .encode(&mut response)
                .expect("response header");
                if tcp.write_all(&response).await.is_err() {
                    return;
                }
                let mut payload = [0u8; 4096];
                loop {
                    match tcp.read(&mut payload).await {
                        Ok(0) | Err(_) => return,
                        Ok(read) => {
                            if tcp.write_all(&payload[..read]).await.is_err() {
                                return;
                            }
                        }
                    }
                }
            });
        }
    });
    addr
}

fn uuid() -> uuid::Uuid {
    uuid::Uuid::from_bytes([
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
        0xff,
    ])
}

async fn run(args: Args) -> Result<(), String> {
    match &args.config {
        Some(path) => run_real(&args, path).await,
        None => run_loopback(&args).await,
    }
}

async fn run_loopback(args: &Args) -> Result<(), String> {
    let accepted = Arc::new(AtomicU64::new(0));
    let server = spawn_vless_echo(Arc::clone(&accepted)).await;
    let endpoint = svwin_proto::config::Endpoint {
        host: "127.0.0.1".to_string(),
        port: server.port(),
    };
    let protector: SharedProtector = Arc::new(NoopProtector);
    let vless = svwin_core::outbound::vless::VlessOutbound::new_with_endpoint(
        endpoint,
        uuid(),
        None,
        None,
        protector,
    );
    let counters = Arc::new(Counters::default());
    let delayed: Arc<dyn Outbound> = Arc::new(DelayedOutbound {
        inner: Arc::new(vless),
        delay: args.server_delay,
        counters: Arc::clone(&counters),
    });
    let target = Target {
        address: VlessAddress::Ipv4(Ipv4Addr::LOCALHOST),
        port: 9,
    };

    println!(
        "stand: loopback mock VLESS, {} connections x {} sessions, \
         client delay {:?}, simulated server delay {:?}",
        args.connections, args.sessions, args.client_delay, args.server_delay
    );
    compare(
        router_for(delayed),
        &counters,
        &accepted,
        args,
        &target,
        Mode::Echo,
    )
    .await
}

async fn run_real(args: &Args, path: &std::path::Path) -> Result<(), String> {
    let body = std::fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let subscription = svwin_subscription::parse_subscription(&body, &[])
        .map_err(|e| format!("parse subscription: {e}"))?;
    let mut chosen: Option<(String, OutboundConfig)> = None;
    for item in &subscription.items {
        let Ok(config) = svwin_proto::config::parse_outbound_value(&item.raw) else {
            continue;
        };
        let OutboundConfig::Vless { base, .. } = &config else {
            continue;
        };
        if !matches!(base.transport, TransportKind::Tcp) {
            continue;
        }
        let name = item.name.clone().unwrap_or_default();
        if args.name.as_ref().is_some_and(|want| !name.contains(want)) {
            continue;
        }
        chosen = Some((name, config));
        break;
    }
    let (name, config) = chosen.ok_or_else(|| {
        format!(
            "no VLESS over TCP outbound in {}{}",
            path.display(),
            args.name
                .as_ref()
                .map(|n| format!(" matching {n:?}"))
                .unwrap_or_default()
        )
    })?;
    let (host, port) = args
        .target
        .rsplit_once(':')
        .ok_or_else(|| format!("target must be HOST:PORT, got {:?}", args.target))?;
    let target = Target {
        address: if let Ok(ip) = host.parse::<Ipv4Addr>() {
            VlessAddress::Ipv4(ip)
        } else {
            VlessAddress::Domain(host.into())
        },
        port: port.parse().map_err(|e| format!("target port: {e}"))?,
    };
    let protector: SharedProtector = Arc::new(NoopProtector);
    let built = OutboundFactory::new(protector)
        .build(&config)
        .map_err(|e| format!("build outbound: {e}"))?;
    let counters = Arc::new(Counters::default());
    let delayed: Arc<dyn Outbound> = Arc::new(DelayedOutbound {
        inner: Arc::new(built),
        delay: Duration::ZERO,
        counters: Arc::clone(&counters),
    });
    let accepted = Arc::new(AtomicU64::new(0)); // no local mock on this stand

    println!("stand: real server {name} -> {}", args.target);
    compare(
        router_for(delayed),
        &counters,
        &accepted,
        args,
        &target,
        Mode::Http(args.http_path.clone()),
    )
    .await
}

async fn compare(
    router: Arc<Router>,
    counters: &Arc<Counters>,
    accepted: &Arc<AtomicU64>,
    args: &Args,
    target: &Target,
    mode: Mode,
) -> Result<(), String> {
    let before = measure(
        Arc::clone(&router),
        counters,
        accepted,
        args,
        target,
        mode.clone(),
        false,
    )
    .await?;
    let after = measure(
        Arc::clone(&router),
        counters,
        accepted,
        args,
        target,
        mode,
        true,
    )
    .await?;
    report(&before, &after);
    Ok(())
}

// ---------------------------------------------------------------------------
// Measurement
// ---------------------------------------------------------------------------

#[derive(Clone)]
enum Mode {
    Echo,
    Http(String),
}

struct Run {
    setup_ms: [f64; 3],
    total_ms: [f64; 3],
    cpu_us: f64,
    rss_mib: f64,
    handshakes: u64,
    preconnects: u64,
    connects: u64,
    used_tunnels: u64,
    started: u64,
    used: u64,
    failed: u64,
    discarded: u64,
    errors: Vec<String>,
}

async fn measure(
    router: Arc<Router>,
    counters: &Arc<Counters>,
    accepted: &Arc<AtomicU64>,
    args: &Args,
    target: &Target,
    mode: Mode,
    early: bool,
) -> Result<Run, String> {
    let stats = Arc::new(Socks5Stats::default());
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| e.to_string())?;
    let proxy = listener.local_addr().map_err(|e| e.to_string())?;
    let options = Socks5Options {
        early_dial: early,
        stats: Some(Arc::clone(&stats)),
        ..Socks5Options::default()
    };
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server = tokio::spawn(async move {
        let _ = serve(listener, router, options, shutdown_rx).await;
    });

    // Warmup connections are not measured; every counter snapshots after it.
    let warmup = 16usize.min(args.connections);
    run_workers(proxy, args, target, mode.clone(), warmup, args.sessions).await;

    let handshakes0 = accepted.load(Ordering::Relaxed);
    let pre0 = counters.preconnects.load(Ordering::Relaxed);
    let conn0 = counters.connects.load(Ordering::Relaxed);
    let used0 = counters.used_tunnels.load(Ordering::Relaxed);
    let started0 = stats.early_dial_started.load(Ordering::Relaxed);
    let used_stats0 = stats.early_dial_used.load(Ordering::Relaxed);
    let failed0 = stats.early_dial_failed.load(Ordering::Relaxed);
    let discarded0 = stats.early_dial_discarded.load(Ordering::Relaxed);
    let cpu_start = cpu_time();

    let (samples, errors) =
        run_workers(proxy, args, target, mode, args.connections, args.sessions).await;
    let cpu = cpu_time().saturating_sub(cpu_start);

    let _ = shutdown_tx.send(true);
    let _ = server.await;

    let mut setups: Vec<u64> = samples.iter().map(|s| s.0).collect();
    let mut totals: Vec<u64> = samples.iter().map(|s| s.1).collect();
    setups.sort_unstable();
    totals.sort_unstable();
    Ok(Run {
        setup_ms: [
            pct(&setups, 0.50) / 1e6,
            pct(&setups, 0.95) / 1e6,
            pct(&setups, 0.99) / 1e6,
        ],
        total_ms: [
            pct(&totals, 0.50) / 1e6,
            pct(&totals, 0.95) / 1e6,
            pct(&totals, 0.99) / 1e6,
        ],
        cpu_us: cpu.as_secs_f64() * 1e6 / args.connections.max(1) as f64,
        rss_mib: rss_mib(),
        handshakes: accepted.load(Ordering::Relaxed) - handshakes0,
        preconnects: counters.preconnects.load(Ordering::Relaxed) - pre0,
        connects: counters.connects.load(Ordering::Relaxed) - conn0,
        used_tunnels: counters.used_tunnels.load(Ordering::Relaxed) - used0,
        started: stats.early_dial_started.load(Ordering::Relaxed) - started0,
        used: stats.early_dial_used.load(Ordering::Relaxed) - used_stats0,
        failed: stats.early_dial_failed.load(Ordering::Relaxed) - failed0,
        discarded: stats.early_dial_discarded.load(Ordering::Relaxed) - discarded0,
        errors,
    })
}

/// Runs `total` samples across `sessions` concurrent workers.
async fn run_workers(
    proxy: SocketAddr,
    args: &Args,
    target: &Target,
    mode: Mode,
    total: usize,
    sessions: usize,
) -> (Vec<(u64, u64)>, Vec<String>) {
    let sessions = sessions.max(1);
    let base = total / sessions;
    let extra = total % sessions;
    let mut handles = Vec::with_capacity(sessions);
    for index in 0..sessions {
        let count = base + usize::from(index < extra);
        let target = target.clone();
        let mode = mode.clone();
        let client_delay = args.client_delay;
        let timeout = args.timeout;
        handles.push(tokio::spawn(async move {
            let mut samples = Vec::with_capacity(count);
            let mut errors = Vec::new();
            for _ in 0..count {
                match sample(proxy, &target, &mode, client_delay, timeout).await {
                    Ok(pair) => samples.push(pair),
                    Err(error) => {
                        if errors.len() < 4 {
                            errors.push(error);
                        }
                    }
                }
            }
            (samples, errors)
        }));
    }
    let mut samples = Vec::with_capacity(total);
    let mut errors = Vec::new();
    for handle in handles {
        match handle.await {
            Ok((mut worker_samples, worker_errors)) => {
                samples.append(&mut worker_samples);
                errors.extend(worker_errors);
            }
            Err(error) => errors.push(format!("worker: {error}")),
        }
    }
    (samples, errors)
}

/// One short connection: (setup_ns, total_ns) from connect start.
async fn sample(
    proxy: SocketAddr,
    target: &Target,
    mode: &Mode,
    client_delay: Duration,
    timeout: Duration,
) -> Result<(u64, u64), String> {
    let work = async {
        let start = Instant::now();
        let mut stream = TcpStream::connect(proxy).await.map_err(|e| e.to_string())?;
        stream
            .write_all(&[5, 1, 0])
            .await
            .map_err(|e| e.to_string())?;
        let mut method = [0u8; 2];
        stream
            .read_exact(&mut method)
            .await
            .map_err(|e| e.to_string())?;
        if method != [5, 0] {
            return Err("socks5 method rejected".to_string());
        }
        tokio::time::sleep(client_delay).await;
        stream
            .write_all(&encode_request(target))
            .await
            .map_err(|e| e.to_string())?;
        let mut head = [0u8; 10];
        stream
            .read_exact(&mut head)
            .await
            .map_err(|e| e.to_string())?;
        if head[1] != 0 {
            return Err(format!("socks5 connect refused: {}", head[1]));
        }
        let setup = start.elapsed().as_nanos() as u64;
        match mode {
            Mode::Echo => {
                stream.write_all(PAYLOAD).await.map_err(|e| e.to_string())?;
                let mut buf = vec![0u8; PAYLOAD.len()];
                stream
                    .read_exact(&mut buf)
                    .await
                    .map_err(|e| e.to_string())?;
                if buf != PAYLOAD {
                    return Err("echo mismatch".to_string());
                }
            }
            Mode::Http(path) => {
                let host = match &target.address {
                    VlessAddress::Domain(name) => name.to_string(),
                    other => format!("{other:?}"),
                };
                let request =
                    format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
                stream
                    .write_all(request.as_bytes())
                    .await
                    .map_err(|e| e.to_string())?;
                let mut byte = [0u8; 1];
                stream
                    .read_exact(&mut byte)
                    .await
                    .map_err(|e| e.to_string())?;
            }
        }
        Ok::<(u64, u64), String>((setup, start.elapsed().as_nanos() as u64))
    };
    match tokio::time::timeout(timeout, work).await {
        Ok(result) => result,
        Err(_) => Err("sample timeout".to_string()),
    }
}

fn encode_request(target: &Target) -> Vec<u8> {
    let mut out = vec![5, 1, 0];
    match &target.address {
        VlessAddress::Ipv4(ip) => {
            out.push(1);
            out.extend_from_slice(&ip.octets());
        }
        VlessAddress::Ipv6(ip) => {
            out.push(4);
            out.extend_from_slice(&ip.octets());
        }
        VlessAddress::Domain(name) => {
            out.push(3);
            out.push(name.len() as u8);
            out.extend_from_slice(name.as_bytes());
        }
    }
    out.extend_from_slice(&target.port.to_be_bytes());
    out
}

fn report(before: &Run, after: &Run) {
    println!();
    println!("| metric | before (sequential) | after (early dial) | delta |");
    println!("|---|---:|---:|---:|");
    for (name, before, after) in [
        ("setup p50 ms", before.setup_ms[0], after.setup_ms[0]),
        ("setup p95 ms", before.setup_ms[1], after.setup_ms[1]),
        ("setup p99 ms", before.setup_ms[2], after.setup_ms[2]),
        ("total (TTFB) p50 ms", before.total_ms[0], after.total_ms[0]),
        ("total (TTFB) p95 ms", before.total_ms[1], after.total_ms[1]),
        ("total (TTFB) p99 ms", before.total_ms[2], after.total_ms[2]),
        ("CPU µs/conn", before.cpu_us, after.cpu_us),
    ] {
        let delta = if before != 0.0 {
            (after - before) / before * 100.0
        } else {
            0.0
        };
        println!("| {name} | {before:.3} | {after:.3} | {delta:+.1}% |");
    }
    println!(
        "| RSS MiB | {:.1} | {:.1} | |",
        before.rss_mib, after.rss_mib
    );
    println!(
        "| server dials (mock accepts) | {} | {} | |",
        before.handshakes, after.handshakes
    );
    println!(
        "| wrapper preconnects/connects/used | 0/{} | {}/{}/{} | |",
        before.connects, after.preconnects, after.connects, after.used_tunnels
    );
    println!(
        "| socks early stats started/used/failed/discarded | — | {}/{}/{}/{} | |",
        after.started, after.used, after.failed, after.discarded
    );
    for (side, errors) in [("before", &before.errors), ("after", &after.errors)] {
        if !errors.is_empty() {
            println!("\nerrors ({side}):");
            for error in errors {
                println!("- {error}");
            }
        }
    }
}

fn pct(sorted: &[u64], fraction: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let index = ((sorted.len() as f64 - 1.0) * fraction).round() as usize;
    sorted[index.min(sorted.len() - 1)] as f64
}

fn cpu_time() -> Duration {
    // SAFETY: getrusage fills the provided struct.
    unsafe {
        let mut usage: libc::rusage = std::mem::zeroed();
        libc::getrusage(libc::RUSAGE_SELF, &mut usage);
        let user =
            usage.ru_utime.tv_sec as u64 * 1_000_000_000 + usage.ru_utime.tv_usec as u64 * 1_000;
        let system =
            usage.ru_stime.tv_sec as u64 * 1_000_000_000 + usage.ru_stime.tv_usec as u64 * 1_000;
        Duration::from_nanos(user + system)
    }
}

/// Resident set size from `/proc/self/status`, `0.0` when unavailable.
fn rss_mib() -> f64 {
    let Ok(status) = std::fs::read_to_string("/proc/self/status") else {
        return 0.0;
    };
    for line in status.lines() {
        if let Some(value) = line.strip_prefix("VmRSS:") {
            let kib: f64 = value
                .trim()
                .trim_end_matches(" kB")
                .trim()
                .parse()
                .unwrap_or(0.0);
            return kib / 1024.0;
        }
    }
    0.0
}
