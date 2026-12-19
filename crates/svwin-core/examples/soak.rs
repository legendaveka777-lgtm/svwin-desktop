//! Long-running soak of the SvWin VLESS+REALITY path against a local Xray
//! server: proves the core does not leak or degrade over many hours.
//!
//! Topology (all on loopback): Xray VLESS+REALITY+Vision inbound -> TCP echo;
//! Xray VLESS+REALITY (no flow) inbound -> UDP echo. The SvWin outbound runs
//! in-process behind a local TCP proxy and opens UDP sessions directly.
//!
//! Load:
//!   - steady short connections (`--cps`, default 10/s), latency recorded;
//!   - a 10 MiB upload+download transfer every `--big-every` seconds;
//!   - a UDP echo datagram every second over one session that is reopened
//!     every 60 s (exercises session setup/teardown).
//!
//! Every `--sample` seconds a CSV row is appended: RSS, high-water RSS, CPU %,
//! open fds, short-connection ok/err and p95, big-transfer Mbit/s, UDP ok/err.
//! At the end a summary (RSS start/end/max, throughput first/last, error rate)
//! is printed and written to `<out>/summary.md`.
//!
//! Usage: scripts/bench/soak.sh (see that script for env knobs).

use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine as _;
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::runtime::Runtime;
use tokio::sync::Semaphore;

use svwin_core::outbound::vless::{VlessOutbound, VlessSecurity};
use svwin_core::outbound::{NoopProtector, UdpSession};
use svwin_proto::config::{Endpoint, Flow};
use svwin_proto::vless::VlessAddress;
use svwin_transport::reality::RealityClientOptions;

const SNI: &str = "decoy.local";
const SHORT_ID_HEX: &str = "0123456789abcdef";
const UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_INFLIGHT: usize = 32;

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind ephemeral port");
    listener.local_addr().expect("local addr").port()
}

async fn wait_port(port: u16, what: &str) {
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    for _ in 0..400 {
        if TcpStream::connect(addr).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("{what} did not start on port {port}");
}

fn clock_ticks() -> u64 {
    static HZ: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *HZ.get_or_init(|| {
        String::from_utf8_lossy(
            &Command::new("getconf")
                .arg("CLK_TCK")
                .output()
                .expect("getconf CLK_TCK")
                .stdout,
        )
        .trim()
        .parse()
        .unwrap_or(100)
    })
}

fn cpu_ticks() -> u64 {
    let stat = std::fs::read_to_string("/proc/self/stat").unwrap_or_default();
    let Some(after) = stat.rsplit_once(')').map(|(_, rest)| rest) else {
        return 0;
    };
    let fields: Vec<&str> = after.split_whitespace().collect();
    let utime = fields
        .get(11)
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    let stime = fields
        .get(12)
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    utime + stime
}

fn rss_kb() -> (u64, u64) {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let mut rss = 0;
    let mut hwm = 0;
    for line in status.lines() {
        if let Some(value) = line.strip_prefix("VmRSS:") {
            rss = value
                .trim()
                .trim_end_matches("kB")
                .trim()
                .parse()
                .unwrap_or(0);
        } else if let Some(value) = line.strip_prefix("VmHWM:") {
            hwm = value
                .trim()
                .trim_end_matches("kB")
                .trim()
                .parse()
                .unwrap_or(0);
        }
    }
    (rss, hwm)
}

fn socket_fds() -> u64 {
    let Ok(entries) = std::fs::read_dir("/proc/self/fd") else {
        return 0;
    };
    entries
        .filter_map(Result::ok)
        .filter(|entry| {
            std::fs::read_link(entry.path())
                .map(|target| target.to_string_lossy().starts_with("socket:"))
                .unwrap_or(false)
        })
        .count() as u64
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return f64::NAN;
    }
    let rank = ((sorted.len() - 1) as f64 * p).round() as usize;
    sorted[rank]
}

// ---------------------------------------------------------------------------
// Arguments
// ---------------------------------------------------------------------------

struct Args {
    out: PathBuf,
    duration: Duration,
    sample: Duration,
    cps: u32,
    big_every: Duration,
    big_size: usize,
}

fn parse_args() -> Args {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let flag = |name: &str| -> Option<String> {
        argv.iter()
            .position(|arg| arg == name)
            .and_then(|index| argv.get(index + 1))
            .cloned()
    };
    Args {
        out: flag("--out")
            .unwrap_or_else(|| "dist/soak".to_string())
            .into(),
        duration: Duration::from_secs(
            flag("--duration")
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(28800),
        ),
        sample: Duration::from_secs(
            flag("--sample")
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(60),
        ),
        cps: flag("--cps")
            .and_then(|v| v.parse::<u32>().ok())
            .unwrap_or(10),
        big_every: Duration::from_secs(
            flag("--big-every")
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(300),
        ),
        big_size: flag("--big-size")
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(10 << 20),
    }
}

// ---------------------------------------------------------------------------
// Echo backends
// ---------------------------------------------------------------------------

/// `P <len> <payload>` echoes the payload back, `U <len>` discards that many
/// bytes and acknowledges, `D <len>` sends that many bytes, `Q` closes.
async fn serve_tcp_echo(mut socket: TcpStream) -> io::Result<()> {
    socket.set_nodelay(true)?;
    loop {
        let mut command = [0u8; 1];
        if socket.read_exact(&mut command).await.is_err() {
            return Ok(());
        }
        match command[0] {
            b'P' => {
                let mut length = [0u8; 8];
                socket.read_exact(&mut length).await?;
                let mut payload = vec![0u8; u64::from_be_bytes(length) as usize];
                socket.read_exact(&mut payload).await?;
                socket.write_all(&payload).await?;
            }
            b'U' => {
                let mut length = [0u8; 8];
                socket.read_exact(&mut length).await?;
                let mut remaining = u64::from_be_bytes(length);
                let mut buffer = vec![0u8; 64 * 1024];
                while remaining > 0 {
                    let take = buffer.len().min(remaining as usize);
                    let read = socket.read(&mut buffer[..take]).await?;
                    if read == 0 {
                        return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
                    }
                    remaining -= read as u64;
                }
                socket.write_all(&length).await?;
            }
            b'D' => {
                let mut length = [0u8; 8];
                socket.read_exact(&mut length).await?;
                let mut remaining = u64::from_be_bytes(length);
                let chunk = vec![0x5Au8; 64 * 1024];
                while remaining > 0 {
                    let take = chunk.len().min(remaining as usize);
                    socket.write_all(&chunk[..take]).await?;
                    remaining -= take as u64;
                }
            }
            b'Q' => return Ok(()),
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("unknown echo command {other}"),
                ));
            }
        }
    }
}

fn spawn_tcp_echo() -> u16 {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let runtime = Runtime::new().expect("echo runtime");
        runtime.block_on(async move {
            let listener = TcpListener::bind(("127.0.0.1", 0))
                .await
                .expect("bind tcp echo");
            tx.send(listener.local_addr().expect("tcp echo addr").port())
                .expect("send tcp echo port");
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    if let Err(err) = serve_tcp_echo(socket).await {
                        eprintln!("echo error: {err}");
                    }
                });
            }
        });
    });
    rx.recv().expect("tcp echo port")
}

fn spawn_udp_echo() -> u16 {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let runtime = Runtime::new().expect("udp echo runtime");
        runtime.block_on(async move {
            let socket = UdpSocket::bind(("127.0.0.1", 0))
                .await
                .expect("bind udp echo");
            tx.send(socket.local_addr().expect("udp echo addr").port())
                .expect("send udp echo port");
            let mut buffer = vec![0u8; 64 * 1024];
            loop {
                let Ok((read, peer)) = socket.recv_from(&mut buffer).await else {
                    return;
                };
                let _ = socket.send_to(&buffer[..read], peer).await;
            }
        });
    });
    rx.recv().expect("udp echo port")
}

// ---------------------------------------------------------------------------
// Xray lab
// ---------------------------------------------------------------------------

fn field<'a>(text: &'a str, prefix: &str) -> &'a str {
    text.lines()
        .find_map(|line| line.strip_prefix(prefix))
        .map(str::trim)
        .unwrap_or_else(|| panic!("xray x25519 output has no {prefix:?} line"))
}

fn write_private(path: PathBuf, contents: impl AsRef<[u8]>) {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::write(&path, contents).expect("write private file");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
        .expect("restrict private file");
}

struct Lab {
    dir: PathBuf,
    reality_port: u16,
    udp_port: u16,
    tcp_echo_port: u16,
    udp_echo_port: u16,
    public_key: String,
    children: Vec<Child>,
}

impl Lab {
    async fn start(xray: &PathBuf, out: &PathBuf) -> Self {
        let dir = std::env::current_dir()
            .expect("cwd")
            .join(out)
            .join(format!("lab-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("lab dir");

        let output = Command::new(xray)
            .arg("x25519")
            .output()
            .expect("xray x25519");
        let text = String::from_utf8_lossy(&output.stdout).to_string();
        let private_key = field(&text, "PrivateKey:").to_string();
        let public_key = field(&text, "Password (PublicKey):").to_string();

        let ca_key = KeyPair::generate().expect("CA key");
        let mut ca_params = CertificateParams::new(Vec::new()).expect("CA params");
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "SvWin Soak CA");
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        ca_params.self_signed(&ca_key).expect("CA cert");
        let issuer = Issuer::new(ca_params, ca_key);
        let leaf_key = KeyPair::generate().expect("leaf key");
        let mut leaf_params = CertificateParams::new(vec![SNI.to_string()]).expect("leaf params");
        leaf_params.distinguished_name.push(DnType::CommonName, SNI);
        leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let leaf_cert = leaf_params
            .signed_by(&leaf_key, &issuer)
            .expect("leaf cert");
        std::fs::write(dir.join("decoy.crt"), leaf_cert.pem()).expect("write decoy cert");
        write_private(dir.join("decoy.key"), leaf_key.serialize_pem());

        let tcp_echo_port = spawn_tcp_echo();
        let udp_echo_port = spawn_udp_echo();
        let reality_port = free_port();
        let udp_port = free_port();
        let decoy_port = free_port();

        let decoy_config = json!({
            "log": {"loglevel": "warning"},
            "inbounds": [{
                "listen": "127.0.0.1", "port": decoy_port, "protocol": "socks",
                "settings": {"auth": "noauth", "udp": false},
                "streamSettings": {
                    "network": "raw", "security": "tls",
                    "tlsSettings": {
                        "alpn": ["h2", "http/1.1"],
                        "certificates": [{
                            "certificateFile": dir.join("decoy.crt"),
                            "keyFile": dir.join("decoy.key"),
                        }],
                    },
                },
            }],
            "outbounds": [{"protocol": "freedom"}],
        });
        write_private(
            dir.join("decoy.json"),
            serde_json::to_vec_pretty(&decoy_config).expect("decoy json"),
        );

        let reality = json!({
            "show": true,
            "target": format!("127.0.0.1:{decoy_port}"),
            "xver": 0,
            "serverNames": [SNI],
            "privateKey": private_key,
            "shortIds": [SHORT_ID_HEX],
            "maxTimeDiff": 60_000_000_000u64,
        });
        let server_config = json!({
            "log": {"loglevel": "warning", "error": dir.join("server.log"), "access": "none"},
            "inbounds": [
                {
                    "listen": "127.0.0.1", "port": reality_port, "protocol": "vless",
                    "settings": {
                        "clients": [{"id": UUID, "flow": "xtls-rprx-vision"}],
                        "decryption": "none",
                    },
                    "streamSettings": {
                        "network": "raw", "security": "reality",
                        "realitySettings": reality,
                    },
                },
                {
                    "listen": "127.0.0.1", "port": udp_port, "protocol": "vless",
                    "settings": {
                        "clients": [{"id": UUID}],
                        "decryption": "none",
                    },
                    "streamSettings": {
                        "network": "raw", "security": "reality",
                        "realitySettings": reality,
                    },
                }
            ],
            "outbounds": [{
                "protocol": "freedom",
                "settings": {"finalRules": [{"action": "allow", "ip": ["geoip:private"]}]},
            }],
        });
        write_private(
            dir.join("server.json"),
            serde_json::to_vec_pretty(&server_config).expect("server json"),
        );

        let decoy_log = std::fs::File::create(dir.join("decoy.log")).expect("decoy log");
        let server_log = std::fs::File::create(dir.join("server-stderr.log")).expect("server log");
        let decoy = Command::new(xray)
            .env("GODEBUG", "tlsmlkem=0")
            .arg("run")
            .arg("-c")
            .arg(dir.join("decoy.json"))
            .stdout(Stdio::null())
            .stderr(decoy_log)
            .spawn()
            .expect("spawn decoy");
        let server = Command::new(xray)
            .arg("run")
            .arg("-c")
            .arg(dir.join("server.json"))
            .stdout(Stdio::null())
            .stderr(server_log)
            .spawn()
            .expect("spawn server");

        wait_port(reality_port, "Xray REALITY server").await;
        wait_port(udp_port, "Xray UDP inbound").await;
        wait_port(decoy_port, "Xray decoy").await;

        Lab {
            dir,
            reality_port,
            udp_port,
            tcp_echo_port,
            udp_echo_port,
            public_key,
            children: vec![decoy, server],
        }
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        for child in &mut self.children {
            let _ = child.kill();
            let _ = child.wait();
        }
        if std::env::var_os("SOAK_KEEP").is_none() {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }
}

// ---------------------------------------------------------------------------
// Counters
// ---------------------------------------------------------------------------

#[derive(Default)]
struct Counters {
    short_ok: AtomicU64,
    short_err: AtomicU64,
    big_ok: AtomicU64,
    big_err: AtomicU64,
    big_bytes: AtomicU64,
    udp_ok: AtomicU64,
    udp_err: AtomicU64,
    latencies_ms: Mutex<Vec<f64>>,
    big_mbits: Mutex<Vec<f64>>,
}

impl Counters {
    fn take_window(&self) -> Window {
        let mut latencies = self.latencies_ms.lock().expect("latencies");
        latencies.sort_by(|a, b| a.partial_cmp(b).expect("finite"));
        let p95 = percentile(&latencies, 0.95);
        let p50 = percentile(&latencies, 0.5);
        let max = latencies.last().copied().unwrap_or(f64::NAN);
        latencies.clear();
        let mut mbits = self.big_mbits.lock().expect("big mbits");
        let big_mbit = if mbits.is_empty() {
            0.0
        } else {
            mbits.iter().sum::<f64>() / mbits.len() as f64
        };
        mbits.clear();
        Window {
            short_ok: self.short_ok.swap(0, Ordering::Relaxed),
            short_err: self.short_err.swap(0, Ordering::Relaxed),
            big_ok: self.big_ok.swap(0, Ordering::Relaxed),
            big_err: self.big_err.swap(0, Ordering::Relaxed),
            udp_ok: self.udp_ok.swap(0, Ordering::Relaxed),
            udp_err: self.udp_err.swap(0, Ordering::Relaxed),
            big_mbit,
            p50,
            p95,
            max,
        }
    }
}

struct Window {
    short_ok: u64,
    short_err: u64,
    big_ok: u64,
    big_err: u64,
    udp_ok: u64,
    udp_err: u64,
    big_mbit: f64,
    p50: f64,
    p95: f64,
    max: f64,
}

// ---------------------------------------------------------------------------
// Load generators
// ---------------------------------------------------------------------------

/// One short connection: REALITY handshake, one 256-byte echo, close.
async fn short_connection(proxy: u16, target: u16, counters: &Counters) -> io::Result<f64> {
    let started = Instant::now();
    let mut socket = TcpStream::connect(("127.0.0.1", proxy)).await?;
    socket.set_nodelay(true)?;
    let payload = [0x5Au8; 256];
    socket.write_all(b"P").await?;
    socket
        .write_all(&(payload.len() as u64).to_be_bytes())
        .await?;
    socket.write_all(&payload).await?;
    let mut echoed = [0u8; 256];
    socket.read_exact(&mut echoed).await?;
    socket.write_all(b"Q").await?;
    let _ = target;
    let latency = started.elapsed().as_secs_f64() * 1e3;
    counters.short_ok.fetch_add(1, Ordering::Relaxed);
    counters
        .latencies_ms
        .lock()
        .expect("latencies")
        .push(latency);
    Ok(latency)
}

async fn short_loop(proxy: u16, target: u16, cps: u32, counters: Arc<Counters>) {
    let interval = Duration::from_secs_f64(1.0 / f64::from(cps.max(1)));
    let permits = Arc::new(Semaphore::new(MAX_INFLIGHT));
    let mut ticker = tokio::time::interval(interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        ticker.tick().await;
        let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
            counters.short_err.fetch_add(1, Ordering::Relaxed);
            continue;
        };
        let counters = Arc::clone(&counters);
        tokio::spawn(async move {
            if short_connection(proxy, target, &counters).await.is_err() {
                counters.short_err.fetch_add(1, Ordering::Relaxed);
            }
            drop(permit);
        });
    }
}

/// One 10 MiB transfer through the local proxy: the echo backend reflects the
/// payload, so upload and download overlap exactly like application traffic.
async fn big_transfer(proxy: u16, size: usize, counters: &Counters) -> io::Result<f64> {
    let started = Instant::now();
    let mut socket = TcpStream::connect(("127.0.0.1", proxy)).await?;
    socket.set_nodelay(true)?;
    socket.write_all(b"P").await?;
    socket.write_all(&(size as u64).to_be_bytes()).await?;
    let chunk = vec![0xA5u8; 64 * 1024];
    let mut sent = 0;
    while sent < size {
        let take = chunk.len().min(size - sent);
        socket.write_all(&chunk[..take]).await?;
        sent += take;
    }
    let mut received = 0;
    let mut buffer = vec![0u8; 64 * 1024];
    while received < size {
        let take = buffer.len().min(size - received);
        let read = socket.read(&mut buffer[..take]).await?;
        if read == 0 {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
        }
        received += read;
    }
    socket.write_all(b"Q").await?;
    let mbit = (size as f64 * 2.0 * 8.0) / started.elapsed().as_secs_f64() / 1e6;
    counters.big_ok.fetch_add(1, Ordering::Relaxed);
    counters
        .big_bytes
        .fetch_add(size as u64 * 2, Ordering::Relaxed);
    counters.big_mbits.lock().expect("big mbits").push(mbit);
    Ok(mbit)
}

fn target_addr(port: u16) -> svwin_core::outbound::Target {
    svwin_core::outbound::Target {
        address: VlessAddress::Ipv4(Ipv4Addr::LOCALHOST),
        port,
    }
}

async fn big_loop(proxy: u16, every: Duration, size: usize, counters: Arc<Counters>) {
    let mut ticker = tokio::time::interval(every);
    ticker.tick().await; // first tick completes immediately
    loop {
        ticker.tick().await;
        if big_transfer(proxy, size, &counters).await.is_err() {
            counters.big_err.fetch_add(1, Ordering::Relaxed);
        }
    }
}

async fn udp_once(session: &mut Box<dyn UdpSession>, payload: &[u8]) -> bool {
    if session.send(payload).await.is_err() {
        return false;
    }
    match tokio::time::timeout(Duration::from_secs(5), session.recv()).await {
        Ok(Ok(reply)) => reply.as_ref() == payload,
        _ => false,
    }
}

async fn udp_loop(
    endpoint: Endpoint,
    outbound: Arc<VlessOutbound>,
    target: u16,
    counters: Arc<Counters>,
) {
    let mut session: Option<Box<dyn UdpSession>> = None;
    let mut age = Duration::ZERO;
    let mut ticker = tokio::time::interval(Duration::from_secs(1));
    loop {
        ticker.tick().await;
        age += Duration::from_secs(1);
        if session.is_none() || age >= Duration::from_secs(60) {
            session = outbound
                .open_udp_to(&endpoint, target_addr(target))
                .await
                .ok();
            age = Duration::ZERO;
        }
        let payload = b"svwin-soak-udp";
        let ok = match session.as_mut() {
            Some(active) => udp_once(active, payload).await,
            None => false,
        };
        if ok {
            counters.udp_ok.fetch_add(1, Ordering::Relaxed);
        } else {
            counters.udp_err.fetch_add(1, Ordering::Relaxed);
            session = None;
        }
    }
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

fn main() {
    let args = parse_args();
    std::fs::create_dir_all(&args.out).expect("create output dir");
    let xray = std::env::var_os("SVWIN_XRAY_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/opt/happ/bin/core/xray"));
    assert!(xray.is_file(), "Xray binary not found: {}", xray.display());

    let runtime = Runtime::new().expect("runtime");
    runtime.block_on(run(args, xray));
}

async fn run(args: Args, xray: PathBuf) {
    let lab = Lab::start(&xray, &args.out).await;
    let endpoint = Endpoint {
        host: "127.0.0.1".to_string(),
        port: lab.reality_port,
    };
    let short_id: Vec<u8> = (0..SHORT_ID_HEX.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&SHORT_ID_HEX[index..index + 2], 16).expect("hex"))
        .collect();
    let uuid = uuid::Uuid::parse_str(UUID).expect("uuid");
    let reality = || RealityClientOptions {
        server_name: SNI.to_string(),
        public_key: base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(lab.public_key.trim_end_matches('='))
            .expect("base64url public key")
            .try_into()
            .expect("32-byte public key"),
        short_id: short_id.clone(),
        fingerprint: Some("chrome".to_string()),
        spider_x: None,
        mldsa65_verify: None,
        max_time: Some(CONNECT_TIMEOUT),
        reality_timeout: None,
    };
    let vision = Arc::new(VlessOutbound::new_with_endpoint_security(
        endpoint.clone(),
        uuid,
        Some(Flow::XtlsRprxVision),
        VlessSecurity::Reality(reality()),
        Arc::new(NoopProtector),
    ));
    let udp_outbound = Arc::new(VlessOutbound::new_with_endpoint_security(
        Endpoint {
            host: "127.0.0.1".to_string(),
            port: lab.udp_port,
        },
        uuid,
        None,
        VlessSecurity::Reality(reality()),
        Arc::new(NoopProtector),
    ));

    // Local TCP proxy in front of the Vision outbound, as in xray_bench.
    let proxy_port = free_port();
    let listener = TcpListener::bind(("127.0.0.1", proxy_port))
        .await
        .expect("bind client listener");
    {
        let outbound = Arc::clone(&vision);
        let endpoint = endpoint.clone();
        let target = lab.tcp_echo_port;
        tokio::spawn(async move {
            loop {
                let Ok((mut app, _)) = listener.accept().await else {
                    return;
                };
                let _ = app.set_nodelay(true);
                let outbound = Arc::clone(&outbound);
                let endpoint = endpoint.clone();
                tokio::spawn(async move {
                    if let Ok(mut tunnel) =
                        outbound.connect_to(&endpoint, target_addr(target)).await
                    {
                        let _ = tokio::io::copy_bidirectional_with_sizes(
                            &mut app,
                            &mut tunnel,
                            64 * 1024,
                            64 * 1024,
                        )
                        .await;
                    }
                });
            }
        });
    }

    let counters = Arc::new(Counters::default());
    tokio::spawn(short_loop(
        proxy_port,
        lab.tcp_echo_port,
        args.cps,
        Arc::clone(&counters),
    ));
    tokio::spawn(big_loop(
        proxy_port,
        args.big_every,
        args.big_size,
        Arc::clone(&counters),
    ));
    tokio::spawn(udp_loop(
        Endpoint {
            host: "127.0.0.1".to_string(),
            port: lab.udp_port,
        },
        udp_outbound,
        lab.udp_echo_port,
        Arc::clone(&counters),
    ));

    let started = Instant::now();
    let hz = clock_ticks();
    let mut last_ticks = cpu_ticks();
    let mut last_sample = Instant::now();
    let mut rows: Vec<String> = Vec::new();
    let mut rss_series: Vec<u64> = Vec::new();
    let mut throughput_series: Vec<f64> = Vec::new();
    use std::io::Write as _;
    let mut csv = std::fs::File::create(args.out.join("soak.csv")).expect("create csv");
    csv.write_all(
        b"ts,elapsed_s,rss_kb,hwm_kb,cpu_pct,fds,short_ok,short_err,p50_ms,p95_ms,max_ms,big_ok,big_err,big_mbit,udp_ok,udp_err\n",
    )
    .expect("csv header");
    println!(
        "soak: duration={}s sample={}s cps={} big_every={}s big_size={}MiB out={}",
        args.duration.as_secs(),
        args.sample.as_secs(),
        args.cps,
        args.big_every.as_secs(),
        args.big_size >> 20,
        args.out.display()
    );

    loop {
        let remaining = args.duration.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            break;
        }
        tokio::time::sleep(args.sample.min(remaining)).await;
        let elapsed = started.elapsed();
        let now = Instant::now();
        let secs = (now - last_sample).as_secs_f64().max(1e-3);
        let ticks = cpu_ticks();
        let cpu_pct = (ticks - last_ticks) as f64 / hz as f64 / secs * 100.0;
        last_ticks = ticks;
        last_sample = now;
        let (rss, hwm) = rss_kb();
        let window = counters.take_window();
        let big_mbit = window.big_mbit;
        rss_series.push(rss);
        throughput_series.push(big_mbit);
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let row = format!(
            "{ts},{:.0},{rss},{hwm},{cpu_pct:.1},{},{},{},{:.2},{:.2},{:.2},{},{},{big_mbit:.2},{},{}\n",
            elapsed.as_secs_f64(),
            socket_fds(),
            window.short_ok,
            window.short_err,
            window.p50,
            window.p95,
            window.max,
            window.big_ok,
            window.big_err,
            window.udp_ok,
            window.udp_err,
        );
        csv.write_all(row.as_bytes()).expect("csv row");
        csv.flush().expect("csv flush");
        rows.push(row.clone());
        print!("{row}");
        let _ = std::io::stdout().flush();
    }

    let total_short: u64 = rows
        .iter()
        .filter_map(|row| row.split(',').nth(6)?.parse::<u64>().ok())
        .sum();
    let total_short_err: u64 = rows
        .iter()
        .filter_map(|row| row.split(',').nth(7)?.parse::<u64>().ok())
        .sum();
    let total_big: u64 = rows
        .iter()
        .filter_map(|row| row.split(',').nth(11)?.parse::<u64>().ok())
        .sum();
    let total_big_err: u64 = rows
        .iter()
        .filter_map(|row| row.split(',').nth(12)?.parse::<u64>().ok())
        .sum();
    let total_udp: u64 = rows
        .iter()
        .filter_map(|row| row.split(',').nth(14)?.parse::<u64>().ok())
        .sum();
    let total_udp_err: u64 = rows
        .iter()
        .filter_map(|row| row.split(',').nth(15)?.parse::<u64>().ok())
        .sum();
    let rss_start = rss_series.first().copied().unwrap_or(0);
    let rss_end = rss_series.last().copied().unwrap_or(0);
    let rss_max = rss_series.iter().copied().max().unwrap_or(0);
    let mbit_first = throughput_series
        .iter()
        .copied()
        .find(|v| *v > 0.0)
        .unwrap_or(0.0);
    let mbit_last = throughput_series
        .iter()
        .rev()
        .copied()
        .find(|v| *v > 0.0)
        .unwrap_or(0.0);
    let errors = total_short_err + total_big_err + total_udp_err;
    let requests = total_short + total_big + total_udp;
    let error_rate = if requests > 0 {
        errors as f64 / requests as f64 * 100.0
    } else {
        0.0
    };
    let summary = format!(
        "# Soak summary\n\n\
         Duration: {} s\n\n\
         | Metric | Start | End | Max |\n|---|---|---|---|\n\
         | RSS (KiB) | {rss_start} | {rss_end} | {rss_max} |\n\
         | Big-transfer Mbit/s | {mbit_first:.1} | {mbit_last:.1} | |\n\n\
         Short connections: {total_short} ok, {total_short_err} err\n\
         Big transfers: {total_big} ok, {total_big_err} err\n\
         UDP datagrams: {total_udp} ok, {total_udp_err} err\n\
         Error rate: {error_rate:.3} %\n",
        args.duration.as_secs(),
    );
    std::fs::write(args.out.join("summary.md"), &summary).expect("write summary");
    println!(
        "done: rss {rss_start}->{rss_end} KiB (max {rss_max}), \
         big {mbit_first:.1}->{mbit_last:.1} Mbit/s, error rate {error_rate:.3} %"
    );
}
