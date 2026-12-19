//! Preconnect pool: short-connection setup before/after (T191).
//!
//! Two stands:
//!
//! - loopback (default): a mock VLESS server over plain TCP with an echo
//!   backend, the real `VlessOutbound` as the client;
//! - real (`--config <subscription>`): one VLESS over TCP outbound taken from
//!   an Xray playlist/subscription (TLS or REALITY included), an HTTP request
//!   to `--target` through it.
//!
//! Each stand runs the same 1000 short connections with the pool disabled and
//! with it enabled, and reports p50/p95/p99 of `open` (until the outbound
//! stream exists) and `total` (until the first response byte), CPU per
//! connection, hit rate and RSS.
//!
//! ```bash
//! cargo run --release -p svwin-bench --example preconnect
//! cargo run --release -p svwin-bench --example preconnect -- \
//!     --config /tmp/opencode/b3.tmp --name Россия --target cp.cloudflare.com:80
//! ```

use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::BytesMut;
use svwin_core::outbound::preconnect::PreconnectOptions;
use svwin_core::outbound::vless::VlessOutbound;
use svwin_core::outbound::vless::encryption::server::{ServerInstance, ServerKey};
use svwin_core::outbound::vless::encryption::{ClientInstance, EncryptionConfig, Rtt, XorMode};
use svwin_core::outbound::{
    BuiltOutbound, NoopProtector, OutboundFactory, SharedProtector, Target,
};
use svwin_proto::config::{
    Endpoint, OutboundConfig, PreconnectConfig, PreconnectMode, TransportKind,
};
use svwin_proto::vless::{
    VLESS_VERSION, VlessAddress, VlessError, VlessRequestHeader, VlessResponseHeader,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const PAYLOAD: &[u8] = b"ping-payload-0123456789abcdef";

/// Sets `SO_MARK` on a socket so the stand can leave through the same route as
/// the client daemon when a system TUN is active (mirrors the daemon's
/// protector; needs the capability to set the mark, usually root).
#[cfg(target_os = "linux")]
#[derive(Debug)]
struct MarkProtector {
    mark: u32,
}

#[cfg(target_os = "linux")]
impl svwin_core::outbound::SocketProtector for MarkProtector {
    fn protect(&self, fd: std::os::fd::RawFd) -> Result<(), svwin_core::outbound::ProtectError> {
        let value = self.mark as libc::c_int;
        // SAFETY: `fd` is a live socket owned by the caller for this call and
        // `value` is a valid `c_int` of exactly the length passed.
        let result = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_MARK,
                (&raw const value).cast(),
                std::mem::size_of_val(&value) as libc::socklen_t,
            )
        };
        if result != 0 {
            return Err(svwin_core::outbound::ProtectError::new(
                fd,
                format!("SO_MARK: {}", io::Error::last_os_error()),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
struct Args {
    connections: usize,
    sessions: usize,
    pool: usize,
    config: Option<PathBuf>,
    name: Option<String>,
    target: String,
    http_path: String,
    timeout: Duration,
    /// `SO_MARK` for the outbound sockets, so the stand can bypass a system
    /// TUN the way the client daemon does (needs the same mark, usually root).
    mark: Option<u32>,
    /// Skip the pool-disabled control run: pool studies only need the pooled
    /// half, and on a flaky server the control's warmup is what fails first.
    pooled_only: bool,
    /// Artificial handshake delay of the loopback stand: the mock VLESS
    /// Encryption server answers this late, so a pooled dial costs a
    /// realistic RTT instead of the loopback instant. `0` keeps the plain
    /// TCP echo stand.
    handshake_delay: Duration,
    /// Run the `sessions` workers concurrently instead of one after another
    /// (a burst of simultaneous short connections).
    concurrent: bool,
}

impl Default for Args {
    fn default() -> Self {
        Self {
            connections: 1000,
            sessions: 3,
            pool: 2,
            config: None,
            name: None,
            target: "cp.cloudflare.com:80".to_string(),
            http_path: "/generate_204".to_string(),
            timeout: Duration::from_secs(5),
            mark: None,
            pooled_only: false,
            handshake_delay: Duration::ZERO,
            concurrent: false,
        }
    }
}

fn main() {
    let args = parse_args();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    let result = runtime.block_on(run(args));
    if let Err(error) = result {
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
            "--pool" => args.pool = value().parse().expect("number"),
            "--config" => args.config = Some(PathBuf::from(value())),
            "--name" => args.name = Some(value()),
            "--target" => args.target = value(),
            "--path" => args.http_path = value(),
            "--timeout-ms" => {
                args.timeout = Duration::from_millis(value().parse().expect("milliseconds"))
            }
            "--pooled-only" => args.pooled_only = true,
            "--concurrent" => args.concurrent = true,
            "--handshake-delay-ms" => {
                args.handshake_delay = Duration::from_millis(value().parse().expect("milliseconds"))
            }
            "--mark" => {
                let text = value();
                let mark = match text.strip_prefix("0x") {
                    Some(hex) => u32::from_str_radix(hex, 16),
                    None => text.parse(),
                }
                .expect("mark as decimal or 0x-hex");
                args.mark = Some(mark);
            }
            "--help" | "-h" => {
                println!(
                    "preconnect [--connections N] [--sessions N] [--pool N] [--mark M] \
                     [--pooled-only] [--concurrent] [--handshake-delay-ms N] \
                     [--config FILE --name SUBSTR --target HOST:PORT \
                     --path /generate_204]"
                );
                std::process::exit(0);
            }
            other => panic!("unknown argument {other}"),
        }
    }
    args
}

async fn run(args: Args) -> Result<(), String> {
    match &args.config {
        Some(path) => run_real(&args, path).await,
        None => run_loopback(&args).await,
    }
}

impl std::fmt::Display for Args {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} connections x {} sessions, pool {}",
            self.connections, self.sessions, self.pool
        )
    }
}

// ---------------------------------------------------------------------------
// Loopback stand
// ---------------------------------------------------------------------------

async fn run_loopback(args: &Args) -> Result<(), String> {
    let protector: SharedProtector = Arc::new(NoopProtector);
    // A delayed stand runs the real VLESS Encryption handshake against a mock
    // server that answers late: one `handshake_full` of a pooled dial then
    // costs a realistic RTT. `1rtt` keeps the ticket cache empty, so the
    // T257 stand-down never masks the pool.
    let (server, encryption) = if args.handshake_delay.is_zero() {
        (spawn_vless_echo().await, None)
    } else {
        let (addr, public) = spawn_vless_encryption_echo(args.handshake_delay).await;
        let client = Arc::new(
            ClientInstance::new(
                EncryptionConfig::from_parts(
                    vec![public],
                    XorMode::Native,
                    Rtt::One,
                    "100-111-1111",
                )
                .expect("encryption config"),
            )
            .expect("client instance"),
        );
        (addr, Some(client))
    };
    let endpoint = Endpoint {
        host: "127.0.0.1".to_string(),
        port: server.port(),
    };
    let target = Target {
        address: VlessAddress::Ipv4(Ipv4Addr::LOCALHOST),
        port: 9,
    };
    let mut plain =
        VlessOutbound::new_with_endpoint(endpoint.clone(), uuid(), None, None, protector.clone());
    if let Some(client) = encryption {
        plain = plain.with_encryption(client);
    }
    // The auto-gated pool is what T211 enables by default.
    let pooled = plain
        .clone()
        .with_preconnect(PreconnectOptions::auto(args.pool, Duration::from_secs(30)));

    println!(
        "stand: loopback mock VLESS ({}), {args}",
        if args.handshake_delay.is_zero() {
            "plain TCP".to_string()
        } else {
            format!(
                "VLESS Encryption, {} ms handshake",
                args.handshake_delay.as_millis()
            )
        }
    );

    let before = measure(
        &plain,
        &endpoint,
        &target,
        args.connections,
        args.sessions,
        Mode::Echo,
        args.timeout,
        args.concurrent,
    )
    .await?;
    let after = measure(
        &pooled,
        &endpoint,
        &target,
        args.connections,
        args.sessions,
        Mode::Echo,
        args.timeout,
        args.concurrent,
    )
    .await?;
    report(Some(&before), &after);
    Ok(())
}

/// Mock VLESS Encryption server over plain TCP whose handshake answer is
/// delayed by `delay`: a pooled dial pays that delay exactly like a real
/// server RTT. Returns the listen address and the server's public key.
async fn spawn_vless_encryption_echo(delay: Duration) -> (SocketAddr, Vec<u8>) {
    let key = ServerKey::new_mlkem();
    let public = key.public_bytes();
    let server = Arc::new(
        ServerInstance::new(vec![key], XorMode::Native, 60, "100-111-1111").expect("server"),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let server = Arc::clone(&server);
            tokio::spawn(async move {
                // The RTT of the handshake: the client's hello waits for the
                // server's answer.
                tokio::time::sleep(delay).await;
                let Ok(mut stream) = server.handshake(tcp).await else {
                    return;
                };
                let Some(_header) = read_request_opt(&mut stream).await else {
                    return;
                };
                if stream.write_all(&vless_response_header()).await.is_err() {
                    return;
                }
                echo_stream(stream).await;
            });
        }
    });
    (addr, public)
}

/// Tolerant VLESS request reader (pooled tunnels may close at any time).
async fn read_request_opt<S>(stream: &mut S) -> Option<()>
where
    S: tokio::io::AsyncRead + Unpin,
{
    let mut buf = BytesMut::new();
    let mut byte = [0u8; 1];
    loop {
        let mut candidate = buf.clone().freeze();
        match VlessRequestHeader::decode(&mut candidate) {
            Ok(_) => return Some(()),
            Err(VlessError::Short) => {
                stream.read_exact(&mut byte).await.ok()?;
                buf.extend_from_slice(&byte);
            }
            Err(_) => return None,
        }
    }
}

fn vless_response_header() -> BytesMut {
    let mut response = BytesMut::new();
    VlessResponseHeader {
        version: VLESS_VERSION,
        addons: Vec::new(),
    }
    .encode(&mut response)
    .expect("response header");
    response
}

async fn echo_stream<S>(mut stream: S)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut payload = [0u8; 4096];
    loop {
        match stream.read(&mut payload).await {
            Ok(0) | Err(_) => return,
            Ok(read) => {
                if stream.write_all(&payload[..read]).await.is_err() {
                    return;
                }
            }
        }
    }
}

fn uuid() -> uuid::Uuid {
    uuid::Uuid::from_bytes([
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
        0xff,
    ])
}

/// Mock VLESS server over plain TCP: validates the request header, replies
/// with a response header and echoes the payload.
async fn spawn_vless_echo() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        loop {
            let Ok((mut tcp, _)) = listener.accept().await else {
                return;
            };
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

// ---------------------------------------------------------------------------
// Real stand
// ---------------------------------------------------------------------------

async fn run_real(args: &Args, path: &std::path::Path) -> Result<(), String> {
    let body = std::fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let subscription = svwin_subscription::parse_subscription(&body, &[])
        .map_err(|e| format!("parse subscription: {e}"))?;
    let mut chosen: Option<(String, OutboundConfig)> = None;
    for item in &subscription.items {
        // The pipeline handles both JSON entries and share links (a link
        // list has `raw = null`; converting it needs the same code the
        // client uses).
        let Ok(config) = svwin_subscription::item_to_outbound(item) else {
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
    let endpoint = match &config {
        OutboundConfig::Vless { base, .. } => base.endpoint.clone(),
        _ => unreachable!(),
    };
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
    let protector: SharedProtector = match args.mark {
        #[cfg(target_os = "linux")]
        Some(mark) => Arc::new(MarkProtector { mark }),
        _ => Arc::new(NoopProtector),
    };
    // Before = `off` (no pool, pre-T211 behaviour); after = the new `auto`
    // default, both through the real factory/config path.
    let build_with_mode = |mode: PreconnectMode| -> Result<VlessOutbound, String> {
        let mut config = config.clone();
        let OutboundConfig::Vless { base, .. } = &mut config else {
            unreachable!()
        };
        base.preconnect = PreconnectConfig {
            mode,
            connections: Some(u16::try_from(args.pool).unwrap_or(u16::MAX)),
            ttl_seconds: Some(30),
        };
        let built = OutboundFactory::new(protector.clone())
            .build(&config)
            .map_err(|e| format!("build outbound: {e}"))?;
        match built {
            BuiltOutbound::Vless(outbound) => Ok(outbound),
            _ => Err("outbound is wrapped (mux?): preconnect needs a plain VLESS outbound".into()),
        }
    };
    let plain = build_with_mode(PreconnectMode::Off)?;
    let pooled = build_with_mode(PreconnectMode::Auto)?;

    println!(
        "stand: real server {name} @ {endpoint:?} -> {}",
        args.target
    );

    let before = if args.pooled_only {
        None
    } else {
        Some(
            measure(
                &plain,
                &endpoint,
                &target,
                args.connections,
                args.sessions,
                Mode::Http(args.http_path.clone()),
                args.timeout,
                args.concurrent,
            )
            .await?,
        )
    };
    let after = measure(
        &pooled,
        &endpoint,
        &target,
        args.connections,
        args.sessions,
        Mode::Http(args.http_path.clone()),
        args.timeout,
        args.concurrent,
    )
    .await?;
    report(before.as_ref(), &after);
    Ok(())
}

// ---------------------------------------------------------------------------
// Measurement
// ---------------------------------------------------------------------------

/// How one sample ends.
#[derive(Clone)]
enum Mode {
    /// Write the payload and wait for the echo.
    Echo,
    /// Send an HTTP GET and wait for the first response byte.
    Http(String),
}

struct Run {
    open_p50: f64,
    open_p95: f64,
    open_p99: f64,
    total_p50: f64,
    total_p95: f64,
    total_p99: f64,
    cpu_us: f64,
    rss_mib: f64,
    hits: u64,
    misses: u64,
    /// Pool verdicts of the measured run: tunnels dropped as dead by the peer,
    /// expired by TTL, successful background dials and failed ones.
    dead: u64,
    expired: u64,
    dials: u64,
    dial_failures: u64,
    /// Refill instrumentation: refills started, stand-downs (ticket, UDP),
    /// refused reservations/publications, concurrent-dial high-water and
    /// dial time.
    refills: u64,
    refill_pauses_ticket: u64,
    refill_pauses_udp: u64,
    reserve_refusals_spawn: u64,
    reserve_refusals_loop: u64,
    publish_refusals: u64,
    waits: u64,
    wait_hits: u64,
    wait_timeouts: u64,
    waiters_refused: u64,
    dial_max: u64,
    dial_micros: u64,
    dial_max_micros: u64,
    /// Ready tunnels seen before each measured request, bucketed 0..=4.
    ready_hist: [u64; 5],
    /// Hit rate of each measured session, in order.
    session_hit_rates: Vec<f64>,
    errors: Vec<String>,
}

/// One `sessions`-sized worker: its samples and pool observations.
struct SessionRun {
    opens: Vec<u64>,
    totals: Vec<u64>,
    ready_hist: [u64; 5],
    /// Hit rate of this worker, `None` when the counters overlapped another
    /// concurrent worker (only the global rate is meaningful then).
    hit_rate: Option<f64>,
    errors: Vec<String>,
}

#[allow(clippy::too_many_arguments)]
async fn measure(
    outbound: &VlessOutbound,
    endpoint: &Endpoint,
    target: &Target,
    connections: usize,
    sessions: usize,
    mode: Mode,
    timeout: Duration,
    concurrent: bool,
) -> Result<Run, String> {
    let mut errors = Vec::new();
    // Warmup also fills the pool when it is enabled.
    let warmup = (connections / 20).clamp(10, 100);
    for _ in 0..warmup {
        if let Err(error) = sample(outbound, endpoint, target, &mode, timeout).await {
            if let Some(stats) = outbound.preconnect_stats() {
                eprintln!("warmup pool stats: {stats:?}");
            }
            return Err(format!("warmup: {error}"));
        }
    }
    if outbound.preconnect_stats().is_some() {
        // Let the background refill settle before the measured sessions.
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    outbound.reset_preconnect_stats();

    let cpu_start = cpu_time();
    let runs: Vec<SessionRun> = if concurrent {
        let mut handles = Vec::with_capacity(sessions);
        for _ in 0..sessions {
            let outbound = outbound.clone();
            let endpoint = endpoint.clone();
            let target = target.clone();
            let mode = mode.clone();
            handles.push(tokio::spawn(async move {
                session_run(outbound, endpoint, target, connections, mode, timeout).await
            }));
        }
        let mut runs = Vec::with_capacity(sessions);
        for handle in handles {
            match handle.await {
                Ok(run) => runs.push(run),
                Err(error) => errors.push(format!("worker: {error}")),
            }
        }
        runs
    } else {
        let mut runs = Vec::with_capacity(sessions);
        for _ in 0..sessions {
            runs.push(
                session_run(
                    outbound.clone(),
                    endpoint.clone(),
                    target.clone(),
                    connections,
                    mode.clone(),
                    timeout,
                )
                .await,
            );
        }
        runs
    };
    let cpu = cpu_time().saturating_sub(cpu_start);

    let mut opens: Vec<u64> = Vec::new();
    let mut totals: Vec<u64> = Vec::new();
    let mut ready_hist = [0u64; 5];
    let mut session_hit_rates = Vec::new();
    for run in &runs {
        opens.extend_from_slice(&run.opens);
        totals.extend_from_slice(&run.totals);
        for (bucket, count) in ready_hist.iter_mut().zip(run.ready_hist) {
            *bucket += count;
        }
        if let Some(rate) = run.hit_rate {
            session_hit_rates.push(rate);
        }
        errors.extend(run.errors.iter().cloned());
    }
    opens.sort_unstable();
    totals.sort_unstable();
    let stats = outbound.preconnect_stats();
    Ok(Run {
        open_p50: pct(&opens, 0.50) / 1000.0,
        open_p95: pct(&opens, 0.95) / 1000.0,
        open_p99: pct(&opens, 0.99) / 1000.0,
        total_p50: pct(&totals, 0.50) / 1000.0,
        total_p95: pct(&totals, 0.95) / 1000.0,
        total_p99: pct(&totals, 0.99) / 1000.0,
        cpu_us: cpu.as_secs_f64() * 1e6 / (connections * sessions.max(1)) as f64,
        rss_mib: rss_mib(),
        hits: stats.map_or(0, |s| s.hits),
        misses: stats.map_or(0, |s| s.misses),
        dead: stats.map_or(0, |s| s.dead),
        expired: stats.map_or(0, |s| s.expired),
        dials: stats.map_or(0, |s| s.dials),
        dial_failures: stats.map_or(0, |s| s.dial_failures),
        refills: stats.map_or(0, |s| s.refills),
        refill_pauses_ticket: stats.map_or(0, |s| s.refill_pauses_ticket),
        refill_pauses_udp: stats.map_or(0, |s| s.refill_pauses_udp),
        reserve_refusals_spawn: stats.map_or(0, |s| s.reserve_refusals_spawn),
        reserve_refusals_loop: stats.map_or(0, |s| s.reserve_refusals_loop),
        publish_refusals: stats.map_or(0, |s| s.publish_refusals),
        waits: stats.map_or(0, |s| s.waits),
        wait_hits: stats.map_or(0, |s| s.wait_hits),
        wait_timeouts: stats.map_or(0, |s| s.wait_timeouts),
        waiters_refused: stats.map_or(0, |s| s.waiters_refused),
        dial_max: stats.map_or(0, |s| s.dial_max),
        dial_micros: stats.map_or(0, |s| s.dial_micros),
        dial_max_micros: stats.map_or(0, |s| s.dial_max_micros),
        ready_hist,
        session_hit_rates,
        errors,
    })
}

/// One worker: `connections` short connections in a row, recording its
/// samples and the pool state before each request.
async fn session_run(
    outbound: VlessOutbound,
    endpoint: Endpoint,
    target: Target,
    connections: usize,
    mode: Mode,
    timeout: Duration,
) -> SessionRun {
    let hit_start = outbound.preconnect_stats().map(|s| (s.hits, s.misses));
    let mut opens = Vec::with_capacity(connections);
    let mut totals = Vec::with_capacity(connections);
    let mut ready_hist = [0u64; 5];
    let mut errors = Vec::new();
    for _ in 0..connections {
        if let Some(stats) = outbound.preconnect_stats() {
            ready_hist[stats.ready.min(4)] += 1;
            if std::env::var_os("SVWIN_PRECONNECT_TRACE").is_some() {
                eprintln!(
                    "REQ ready={} inflight={} hits={} misses={} dials={}",
                    stats.ready, stats.dial_inflight, stats.hits, stats.misses, stats.dials
                );
            }
        }
        match sample(&outbound, &endpoint, &target, &mode, timeout).await {
            Ok((open, total)) => {
                opens.push(open.as_nanos() as u64);
                totals.push(total.as_nanos() as u64);
            }
            Err(error) => {
                if errors.len() < 8 {
                    errors.push(error);
                }
                opens.push(u64::MAX);
                totals.push(u64::MAX);
            }
        }
    }
    let hit_rate = match (hit_start, outbound.preconnect_stats()) {
        (Some((h0, m0)), Some(stats)) => {
            let (h1, m1) = (stats.hits, stats.misses);
            let (hits, misses) = (h1.saturating_sub(h0), m1.saturating_sub(m0));
            (hits + misses > 0).then(|| hits as f64 / (hits + misses) as f64)
        }
        _ => None,
    };
    SessionRun {
        opens,
        totals,
        ready_hist,
        hit_rate,
        errors,
    }
}

async fn sample(
    outbound: &VlessOutbound,
    endpoint: &Endpoint,
    target: &Target,
    mode: &Mode,
    timeout: Duration,
) -> Result<(Duration, Duration), String> {
    let start = Instant::now();
    let connect = outbound.connect_to(endpoint, target.clone());
    let mut stream = match tokio::time::timeout(timeout, connect).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(error)) => return Err(error.to_string()),
        Err(_) => return Err("connect timeout".to_string()),
    };
    let open = start.elapsed();
    let exchange = async {
        match mode {
            Mode::Echo => {
                stream.write_all(PAYLOAD).await?;
                stream.flush().await?;
                let mut buf = [0u8; PAYLOAD.len()];
                stream.read_exact(&mut buf).await?;
            }
            Mode::Http(path) => {
                let host = match &target.address {
                    VlessAddress::Domain(name) => name.to_string(),
                    other => format!("{other:?}"),
                };
                let request =
                    format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
                stream.write_all(request.as_bytes()).await?;
                stream.flush().await?;
                let mut byte = [0u8; 1];
                stream.read_exact(&mut byte).await?;
            }
        }
        Ok::<(), io::Error>(())
    };
    match tokio::time::timeout(timeout, exchange).await {
        Ok(Ok(())) => Ok((open, start.elapsed())),
        Ok(Err(error)) => Err(error.to_string()),
        Err(_) => Err("exchange timeout".to_string()),
    }
}

fn report(before: Option<&Run>, after: &Run) {
    println!();
    println!("| metric | before | after | delta |");
    println!("|---|---:|---:|---:|");
    let row = |name: &str, before: Option<f64>, after: f64| match before {
        Some(before) => {
            let delta = if before != 0.0 {
                (after - before) / before * 100.0
            } else {
                0.0
            };
            println!("| {name} | {before:.1} | {after:.1} | {delta:+.1}% |");
        }
        None => println!("| {name} | — | {after:.1} | |"),
    };
    let rows = [
        ("open p50 µs", before.map(|r| r.open_p50), after.open_p50),
        ("open p95 µs", before.map(|r| r.open_p95), after.open_p95),
        ("open p99 µs", before.map(|r| r.open_p99), after.open_p99),
        ("total p50 µs", before.map(|r| r.total_p50), after.total_p50),
        ("total p95 µs", before.map(|r| r.total_p95), after.total_p95),
        ("total p99 µs", before.map(|r| r.total_p99), after.total_p99),
        ("CPU µs/conn", before.map(|r| r.cpu_us), after.cpu_us),
        ("RSS MiB", before.map(|r| r.rss_mib), after.rss_mib),
    ];
    for (name, before, after) in rows {
        row(name, before, after);
    }
    println!(
        "| hit rate | — | {:.1}% ({}/{}) | |",
        if after.hits + after.misses == 0 {
            0.0
        } else {
            after.hits as f64 / (after.hits + after.misses) as f64 * 100.0
        },
        after.hits,
        after.hits + after.misses
    );
    println!(
        "| pool dead/expired/dials/failed | — | {}/{}/{}/{} | |",
        after.dead, after.expired, after.dials, after.dial_failures
    );
    println!(
        "| refills/pause-ticket/pause-udp | — | {}/{}/{} | |",
        after.refills, after.refill_pauses_ticket, after.refill_pauses_udp
    );
    println!(
        "| reserve refusals spawn/loop / publish refusals | — | {}/{}/{} | |",
        after.reserve_refusals_spawn, after.reserve_refusals_loop, after.publish_refusals
    );
    println!(
        "| waits / wait hits / wait timeouts / refused | — | {}/{}/{}/{} | |",
        after.waits, after.wait_hits, after.wait_timeouts, after.waiters_refused
    );
    println!(
        "| dial max concurrent / avg ms / max ms | — | {}/{:.1}/{:.1} | |",
        after.dial_max,
        if after.dials > 0 {
            after.dial_micros as f64 / after.dials as f64 / 1000.0
        } else {
            0.0
        },
        after.dial_max_micros as f64 / 1000.0
    );
    println!(
        "| ready before request (0/1/2/3/4+) | — | {}/{}/{}/{}/{} | |",
        after.ready_hist[0],
        after.ready_hist[1],
        after.ready_hist[2],
        after.ready_hist[3],
        after.ready_hist[4]
    );
    println!(
        "| session hit rates | — | {} | |",
        after
            .session_hit_rates
            .iter()
            .map(|r| format!("{:.1}%", r * 100.0))
            .collect::<Vec<_>>()
            .join(", ")
    );
    let before_errors = before.map(|r| r.errors.as_slice()).unwrap_or_default();
    if !before_errors.is_empty() || !after.errors.is_empty() {
        println!();
        println!("errors:");
        for (side, errors) in [("before", before_errors), ("after", &after.errors)] {
            for error in errors {
                println!("- {side}: {error}");
            }
        }
    }
}

fn pct(sorted: &[u64], fraction: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let index = ((sorted.len() as f64 - 1.0) * fraction).round() as usize;
    sorted[index] as f64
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
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            let kib: f64 = rest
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
