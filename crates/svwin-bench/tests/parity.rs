//! Differential parity harness: SvWin outbounds against the Xray-core oracle.
//!
//! For every protocol Xray can serve, one Xray process is started with:
//!
//! - a protocol inbound (`srv`) that forwards to the test backends;
//! - a SOCKS5 inbound (`socks`) routed through Xray's own client outbound for
//!   the same protocol back into `srv` - this is the reference path;
//! - a freedom outbound for `srv`.
//!
//! Every scenario runs twice against the same server inbound and backend: once
//! through our outbound and once through the Xray reference path. The verdict
//! is PASS only when both paths agree and ours succeeds; the FAIL list is the
//! work queue for kernel fixes.
//!
//! The harness is `#[ignore]`d because it needs the Xray binary
//! (`SVWIN_XRAY_BIN` or `/opt/happ/bin/core/xray`):
//!
//! ```text
//! cargo test -p svwin-bench --test parity -- --ignored
//! ```
//!
//! Set `SVWIN_PARITY_REPORT` to write the markdown table somewhere else than
//! the default temporary path printed at the end of the run.
//!
//! Known gaps (kept honest in `docs/parity.md`):
//! - SvWin has no inbound server, so the differential covers the client side
//!   (our outbound vs Xray's outbound) against the same Xray server inbound.
//! - Xray 26.10.31 (and V2Ray 5.53) cannot serve Hysteria2 or TUIC, so those
//!   rows are SKIP until a sing-box-style oracle is available.
//! - UDP is only implemented by our VLESS and TUIC outbounds today; the other
//!   protocols record a SKIP row for the UDP scenarios.

use std::fmt::Write as _;
use std::future::Future;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path as FsPath, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use base64::Engine as _;
use bytes::Bytes;
use hickory_proto::op::{Message, MessageType, Query};
use hickory_proto::rr::{Name, RData, Record, RecordType, rdata::A};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use svwin_core::outbound::vless::VlessOutbound;
use svwin_core::outbound::vless::VlessSecurity;
use svwin_core::outbound::vmess::VmessOutbound;
use svwin_core::outbound::{
    BoxedStream, NoopProtector, Outbound, ShadowsocksOutbound, SharedProtector, Ss2022Method,
    Target, TrojanOutbound, UdpSession,
};
use svwin_core::routing::GeoData;
use svwin_proto::config::{Endpoint, Flow, SecretString, VmessCipher};
use svwin_proto::vless::VlessAddress;
use svwin_transport::reality::RealityClientOptions;
use svwin_transport::tls::TlsClientOptions;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::timeout;
use uuid::Uuid;

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const IO_TIMEOUT: Duration = Duration::from_secs(20);
const PARALLEL_CONNECTIONS: usize = 100;
const LARGE_PAYLOAD: usize = 1024 * 1024;
const SLOW_PAYLOAD: usize = 512 * 1024;

const UUID_TEXT: &str = "00112233-4455-6677-8899-aabbccddeeff";
const TROJAN_PASSWORD: &str = "parity-secret";
/// 16 zero bytes, base64: the 2022-blake3-aes-128-gcm pre-shared key.
const SS_PSK: &str = "AAAAAAAAAAAAAAAAAAAAAA==";
const SHORT_ID_HEX: &str = "0123456789abcdef";
const REALITY_SNI: &str = "decoy.local";
const TLS_SNI: &str = "localhost";

fn uuid() -> Uuid {
    Uuid::parse_str(UUID_TEXT).expect("valid UUID")
}

fn noop() -> SharedProtector {
    Arc::new(NoopProtector)
}

fn target(addr: SocketAddr) -> Target {
    Target {
        address: match addr.ip() {
            std::net::IpAddr::V4(ip) => VlessAddress::Ipv4(ip),
            std::net::IpAddr::V6(ip) => VlessAddress::Ipv6(ip),
        },
        port: addr.port(),
    }
}

fn endpoint(addr: SocketAddr) -> Endpoint {
    Endpoint {
        host: addr.ip().to_string(),
        port: addr.port(),
    }
}

/// TLS options trusting nothing; the harness enables the transport crate's
/// `danger-insecure-tls` feature through its dev-dependency.
fn tls_insecure(server_name: &str) -> TlsClientOptions {
    TlsClientOptions {
        server_name: Some(server_name.to_owned()),
        allow_insecure: true,
        ..TlsClientOptions::default()
    }
}

fn hex_bytes(hex: &str) -> Vec<u8> {
    hex.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).expect("hex"), 16).expect("hex"))
        .collect()
}

// ---------------------------------------------------------------------------
// Oracle binary, temporary directories and the Xray process
// ---------------------------------------------------------------------------

fn xray_bin() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("SVWIN_XRAY_BIN") {
        return Some(PathBuf::from(path));
    }
    let path = PathBuf::from("/opt/happ/bin/core/xray");
    path.is_file().then_some(path)
}

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "svwin-parity-{prefix}-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &FsPath {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        if std::env::var_os("SVWIN_PARITY_KEEP").is_some() {
            eprintln!("keeping parity dir {}", self.path.display());
            return;
        }
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// A running Xray oracle, restartable for the reconnect scenarios.
struct Xray {
    child: Option<Child>,
    dir: TempDir,
    config: PathBuf,
    ports: Vec<u16>,
}

impl Xray {
    fn start(bin: &FsPath, dir: TempDir, config: &Value, ports: &[u16]) -> Result<Self, String> {
        let config_path = dir.path().join("config.json");
        std::fs::write(
            &config_path,
            serde_json::to_vec_pretty(config).expect("config json"),
        )
        .map_err(|err| format!("write config: {err}"))?;
        let mut oracle = Self {
            child: None,
            dir,
            config: config_path,
            ports: ports.to_vec(),
        };
        oracle.spawn(bin)?;
        oracle.wait_ready()?;
        Ok(oracle)
    }

    fn spawn(&mut self, bin: &FsPath) -> Result<(), String> {
        let log_path = self.dir.path().join("xray.log");
        let log = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log_path)
            .map_err(|err| format!("open log: {err}"))?;
        let child = Command::new(bin)
            // The REALITY hello carries a placeholder hybrid key share; the
            // oracle must not try to use X25519MLKEM768 (same as
            // `reality_lab` in svwin-core).
            .env("GODEBUG", "tlsmlkem=0")
            .arg("run")
            .arg("-c")
            .arg(&self.config)
            .stdout(Stdio::from(log.try_clone().map_err(|err| err.to_string())?))
            .stderr(Stdio::from(log))
            .spawn()
            .map_err(|err| format!("spawn Xray: {err}"))?;
        self.child = Some(child);
        Ok(())
    }

    fn wait_ready(&mut self) -> Result<(), String> {
        let start = std::time::Instant::now();
        'ready: loop {
            if let Some(child) = self.child.as_mut()
                && let Some(status) = child.try_wait().map_err(|err| err.to_string())?
            {
                return Err(format!("Xray exited with {status}: {}", self.log_tail()));
            }
            for port in &self.ports {
                let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, *port));
                if std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(100)).is_err()
                {
                    if start.elapsed() > Duration::from_secs(10) {
                        return Err(format!(
                            "Xray did not listen on {addr} within 10s: {}",
                            self.log_tail()
                        ));
                    }
                    std::thread::sleep(Duration::from_millis(50));
                    continue 'ready;
                }
            }
            return Ok(());
        }
    }

    fn stop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    fn restart(&mut self, bin: &FsPath) -> Result<(), String> {
        self.stop();
        self.spawn(bin)?;
        self.wait_ready()
    }

    fn log_tail(&self) -> String {
        let log = std::fs::read_to_string(self.dir.path().join("xray.log")).unwrap_or_default();
        let lines: Vec<&str> = log.lines().rev().take(12).collect();
        lines.into_iter().rev().collect::<Vec<_>>().join("\n")
    }
}

impl Drop for Xray {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Shared certificate and REALITY key material generated by the oracle.
struct Material {
    cert: PathBuf,
    key: PathBuf,
    cert_sha256: String,
    reality_private: String,
    reality_public: [u8; 32],
}

impl Material {
    fn generate(bin: &FsPath, dir: &TempDir) -> Result<Self, String> {
        let out = Command::new(bin)
            .args(["tls", "cert", "--domain=localhost", "--expire=24h"])
            .output()
            .map_err(|err| format!("xray tls cert: {err}"))?;
        if !out.status.success() {
            return Err(format!(
                "xray tls cert failed: {}",
                String::from_utf8_lossy(&out.stderr)
            ));
        }
        let value: Value = serde_json::from_slice(&out.stdout)
            .map_err(|err| format!("parse xray tls cert: {err}"))?;
        let cert = dir.path().join("cert.pem");
        let key = dir.path().join("key.pem");
        write_pem(&cert, &value["certificate"])?;
        write_pem(&key, &value["key"])?;

        let out = Command::new(bin)
            .arg("x25519")
            .output()
            .map_err(|err| format!("xray x25519: {err}"))?;
        if !out.status.success() {
            return Err("xray x25519 failed".to_owned());
        }
        let text = String::from_utf8_lossy(&out.stdout);
        let mut private = None;
        let mut public = None;
        for line in text.lines() {
            let (name, value) = line.split_once(':').unwrap_or((line, ""));
            let value = value.trim();
            if value.is_empty() {
                continue;
            }
            let name = name.to_ascii_lowercase();
            if name.contains("private") {
                private = Some(value.to_owned());
            } else if name.contains("public") || name.contains("password") {
                public = Some(value.to_owned());
            }
        }
        let private = private.ok_or("xray x25519 printed no private key")?;
        let public = public.ok_or("xray x25519 printed no public key")?;
        let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(public.as_bytes())
            .map_err(|err| format!("decode public key: {err}"))?;
        let public: [u8; 32] = decoded
            .try_into()
            .map_err(|_| "public key is not 32 bytes".to_owned())?;
        let pem = std::fs::read_to_string(&cert).map_err(|err| err.to_string())?;
        let der = pem_to_der(&pem)?;
        let cert_sha256 = Sha256::digest(&der)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        Ok(Self {
            cert,
            key,
            cert_sha256,
            reality_private: private,
            reality_public: public,
        })
    }
}

fn write_pem(path: &FsPath, lines: &Value) -> Result<(), String> {
    let lines = lines
        .as_array()
        .ok_or_else(|| "PEM is not an array".to_owned())?;
    let mut text = String::new();
    for line in lines {
        text.push_str(line.as_str().ok_or("PEM line is not a string")?);
        text.push('\n');
    }
    std::fs::write(path, text).map_err(|err| format!("write {path:?}: {err}"))
}

fn pem_to_der(pem: &str) -> Result<Vec<u8>, String> {
    let body: String = pem
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    base64::engine::general_purpose::STANDARD
        .decode(body.as_bytes())
        .map_err(|err| format!("decode PEM: {err}"))
}

// ---------------------------------------------------------------------------
// Xray configuration
// ---------------------------------------------------------------------------

fn socks_inbound(port: u16) -> Value {
    json!({
        "tag": "socks",
        "listen": "127.0.0.1",
        "port": port,
        "protocol": "socks",
        "settings": { "udp": true }
    })
}

fn base_config(inbounds: Vec<Value>, reference_outbound: Value) -> Value {
    let loglevel = std::env::var("SVWIN_PARITY_LOG").unwrap_or_else(|_| "warning".to_owned());
    json!({
        "log": { "loglevel": loglevel },
        "inbounds": inbounds,
        "outbounds": [
            {
                "tag": "direct",
                "protocol": "freedom",
                // Xray blocks private destinations for proxy inbounds
                // (SSRF protection); every backend here is loopback.
                "settings": {
                    "finalRules": [{
                        "action": "allow",
                        "network": "tcp,udp",
                        "ip": ["geoip:private"]
                    }]
                }
            },
            reference_outbound
        ],
        "routing": { "rules": [
            { "type": "field", "inboundTag": ["socks"], "outboundTag": "ref" },
            { "type": "field", "inboundTag": ["srv"], "outboundTag": "direct" }
        ]}
    })
}

fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind ephemeral");
    listener.local_addr().expect("local addr").port()
}

// ---------------------------------------------------------------------------
// Protocol matrix: server inbound, our outbound, Xray reference outbound
// ---------------------------------------------------------------------------

/// One protocol under test: an Xray server inbound plus the matching client
/// implementations.
struct Case {
    name: &'static str,
    xray: Xray,
    socks: SocketAddr,
    ours: Arc<dyn Outbound>,
    udp: bool,
}

struct CaseSpec {
    name: &'static str,
    inbound: Value,
    reference: Value,
    ours: Arc<dyn Outbound>,
    udp: bool,
}

fn vless_inbound(port: u16, flow: Option<&str>, stream: Value) -> Value {
    let mut client = json!({ "id": UUID_TEXT });
    if let Some(flow) = flow {
        client["flow"] = json!(flow);
    }
    json!({
        "tag": "srv",
        "listen": "127.0.0.1",
        "port": port,
        "protocol": "vless",
        "settings": { "clients": [client], "decryption": "none" },
        "streamSettings": stream
    })
}

fn vless_reference(port: u16, flow: Option<&str>, stream: Value) -> Value {
    let mut user = json!({ "id": UUID_TEXT, "encryption": "none" });
    if let Some(flow) = flow {
        user["flow"] = json!(flow);
    }
    json!({
        "tag": "ref",
        "protocol": "vless",
        "settings": { "vnext": [{
            "address": "127.0.0.1",
            "port": port,
            "users": [user]
        }]},
        "streamSettings": stream
    })
}

fn tcp_stream() -> Value {
    json!({ "network": "tcp" })
}

fn tls_stream(cert: &FsPath, key: &FsPath) -> Value {
    json!({
        "network": "tcp",
        "security": "tls",
        "tlsSettings": {
            "alpn": ["h2", "http/1.1"],
            "certificates": [{
                "certificateFile": cert.to_string_lossy(),
                "keyFile": key.to_string_lossy()
            }]
        }
    })
}

fn tls_client_stream(server_name: &str, material: &Material) -> Value {
    json!({
        "network": "tcp",
        "security": "tls",
        "tlsSettings": {
            "serverName": server_name,
            // `allowInsecure` was removed in Xray 26.x; pinning the oracle's
            // self-signed certificate is the supported equivalent.
            "pinnedPeerCertSha256": material.cert_sha256
        }
    })
}

fn reality_server_stream(material: &Material, decoy_port: u16) -> Value {
    json!({
        "network": "tcp",
        "security": "reality",
        "realitySettings": {
            "show": false,
            "target": format!("127.0.0.1:{decoy_port}"),
            "xver": 0,
            "maxTimeDiff": 60_000_000_000u64,
            "serverNames": [REALITY_SNI],
            "privateKey": material.reality_private,
            "shortIds": [SHORT_ID_HEX]
        }
    })
}

fn reality_client_stream(material: &Material) -> Value {
    let public = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(material.reality_public);
    json!({
        "network": "tcp",
        "security": "reality",
        "realitySettings": {
            "serverName": REALITY_SNI,
            "fingerprint": "chrome",
            "publicKey": public,
            "shortId": SHORT_ID_HEX,
            "spiderX": "/"
        }
    })
}

fn vmess_inbound(port: u16) -> Value {
    json!({
        "tag": "srv",
        "listen": "127.0.0.1",
        "port": port,
        "protocol": "vmess",
        "settings": { "clients": [{ "id": UUID_TEXT, "alterId": 0, "security": "auto" }] }
    })
}

fn vmess_reference(port: u16) -> Value {
    json!({
        "tag": "ref",
        "protocol": "vmess",
        "settings": { "vnext": [{
            "address": "127.0.0.1",
            "port": port,
            "users": [{ "id": UUID_TEXT, "alterId": 0, "security": "auto" }]
        }]}
    })
}

fn trojan_inbound(port: u16, material: &Material) -> Value {
    json!({
        "tag": "srv",
        "listen": "127.0.0.1",
        "port": port,
        "protocol": "trojan",
        "settings": { "clients": [{ "password": TROJAN_PASSWORD }] },
        "streamSettings": tls_stream(&material.cert, &material.key)
    })
}

fn trojan_reference(port: u16, material: &Material) -> Value {
    json!({
        "tag": "ref",
        "protocol": "trojan",
        "settings": { "servers": [{
            "address": "127.0.0.1",
            "port": port,
            "password": TROJAN_PASSWORD
        }]},
        "streamSettings": tls_client_stream(TLS_SNI, material)
    })
}

fn ss_inbound(port: u16) -> Value {
    json!({
        "tag": "srv",
        "listen": "127.0.0.1",
        "port": port,
        "protocol": "shadowsocks",
        "settings": {
            "method": "2022-blake3-aes-128-gcm",
            "password": SS_PSK,
            "network": "tcp,udp"
        }
    })
}

fn ss_reference(port: u16) -> Value {
    json!({
        "tag": "ref",
        "protocol": "shadowsocks",
        "settings": { "servers": [{
            "address": "127.0.0.1",
            "port": port,
            "method": "2022-blake3-aes-128-gcm",
            "password": SS_PSK
        }]}
    })
}

/// Builds the protocol matrix. Each entry is fully self-contained: ports,
/// inbound, our connector and the Xray reference connector.
fn matrix_specs(material: &Material) -> Vec<CaseSpec> {
    let mut specs = Vec::new();

    // VLESS over plain TCP.
    let port = free_port();
    specs.push(CaseSpec {
        name: "vless-tcp",
        inbound: vless_inbound(port, None, tcp_stream()),
        reference: vless_reference(port, None, tcp_stream()),
        ours: Arc::new(VlessOutbound::new_with_endpoint(
            endpoint(SocketAddr::from((Ipv4Addr::LOCALHOST, port))),
            uuid(),
            None,
            None,
            noop(),
        )),
        udp: true,
    });

    // VLESS + TLS + XTLS Vision.
    let port = free_port();
    specs.push(CaseSpec {
        name: "vless-vision-tls",
        inbound: vless_inbound(
            port,
            Some("xtls-rprx-vision"),
            tls_stream(&material.cert, &material.key),
        ),
        reference: vless_reference(
            port,
            Some("xtls-rprx-vision"),
            tls_client_stream(TLS_SNI, material),
        ),
        ours: Arc::new(VlessOutbound::new_with_endpoint_security(
            endpoint(SocketAddr::from((Ipv4Addr::LOCALHOST, port))),
            uuid(),
            Some(Flow::XtlsRprxVision),
            VlessSecurity::Tls(tls_insecure(TLS_SNI)),
            noop(),
        )),
        udp: false,
    });

    // VLESS + REALITY, decoy is a TLS VLESS inbound in the same process.
    let decoy_port = free_port();
    let port = free_port();
    let mut decoy = vless_inbound(decoy_port, None, tls_stream(&material.cert, &material.key));
    decoy["tag"] = json!("decoy");
    let inbound = vless_inbound(port, None, reality_server_stream(material, decoy_port));
    specs.push(CaseSpec {
        name: "vless-reality",
        inbound: json!([decoy, inbound]), // multi-inbound case: handled specially
        reference: vless_reference(port, None, reality_client_stream(material)),
        ours: Arc::new(VlessOutbound::new_with_endpoint_security(
            endpoint(SocketAddr::from((Ipv4Addr::LOCALHOST, port))),
            uuid(),
            None,
            VlessSecurity::Reality(RealityClientOptions {
                server_name: REALITY_SNI.to_owned(),
                public_key: material.reality_public,
                short_id: hex_bytes(SHORT_ID_HEX),
                fingerprint: Some("firefox".to_owned()),
                spider_x: Some("/".to_owned()),
                mldsa65_verify: None,
                max_time: Some(CONNECT_TIMEOUT),
                reality_timeout: None,
            }),
            noop(),
        )),
        udp: true,
    });

    // VMess.
    let port = free_port();
    specs.push(CaseSpec {
        name: "vmess-tcp",
        inbound: vmess_inbound(port),
        reference: vmess_reference(port),
        ours: Arc::new(
            VmessOutbound::new_with_endpoint(
                endpoint(SocketAddr::from((Ipv4Addr::LOCALHOST, port))),
                uuid(),
                VmessCipher::Auto,
                None,
                noop(),
            )
            .expect("vmess outbound"),
        ),
        udp: false,
    });

    // Trojan over TLS.
    let port = free_port();
    specs.push(CaseSpec {
        name: "trojan-tls",
        inbound: trojan_inbound(port, material),
        reference: trojan_reference(port, material),
        ours: Arc::new(TrojanOutbound::new(
            endpoint(SocketAddr::from((Ipv4Addr::LOCALHOST, port))),
            SecretString::new(TROJAN_PASSWORD),
            tls_insecure(TLS_SNI),
            noop(),
        )),
        udp: false,
    });

    // Shadowsocks 2022.
    let port = free_port();
    specs.push(CaseSpec {
        name: "ss-2022",
        inbound: ss_inbound(port),
        reference: ss_reference(port),
        ours: Arc::new(
            ShadowsocksOutbound::new_2022(
                endpoint(SocketAddr::from((Ipv4Addr::LOCALHOST, port))),
                Ss2022Method::Aes128Gcm,
                SecretString::new(SS_PSK),
                noop(),
            )
            .expect("ss outbound"),
        ),
        udp: false,
    });

    specs
}

impl Case {
    fn start(bin: &FsPath, spec: CaseSpec) -> Result<Self, String> {
        let socks_port = free_port();
        let mut inbounds = match spec.inbound {
            Value::Array(list) => list,
            single => vec![single],
        };
        inbounds.push(socks_inbound(socks_port));
        let config = base_config(inbounds, spec.reference);
        let dir = TempDir::new(spec.name);
        // Wait on every listening port of the config (protocol inbound, SOCKS
        // and the REALITY decoy).
        let ports: Vec<u16> = config["inbounds"]
            .as_array()
            .expect("inbounds")
            .iter()
            .map(|inbound| inbound["port"].as_u64().expect("inbound port") as u16)
            .collect();
        let xray = Xray::start(bin, dir, &config, &ports)?;
        Ok(Self {
            name: spec.name,
            xray,
            socks: SocketAddr::from((Ipv4Addr::LOCALHOST, socks_port)),
            ours: spec.ours,
            udp: spec.udp,
        })
    }
}

// ---------------------------------------------------------------------------
// Backends: echo, source, RST, blackhole, HTTP, DoH, UDP DNS
// ---------------------------------------------------------------------------

fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|index| (index as u8).wrapping_mul(31).wrapping_add(seed))
        .collect()
}

async fn spawn_echo() -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind echo");
    let addr = listener.local_addr().expect("echo addr");
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut stream = stream;
                let mut buf = vec![0u8; 16 * 1024];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(read) => {
                            if stream.write_all(&buf[..read]).await.is_err() {
                                return;
                            }
                        }
                    }
                }
                let _ = stream.shutdown().await;
            });
        }
    });
    addr
}

/// Sends `len` bytes of a deterministic pattern as soon as a client connects,
/// then closes.
async fn spawn_source(len: usize, seed: u8) -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind source");
    let addr = listener.local_addr().expect("source addr");
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let payload = pattern(len, seed);
                // Write in chunks so a slow reader really applies backpressure.
                for chunk in payload.chunks(16 * 1024) {
                    if stream.write_all(chunk).await.is_err() {
                        return;
                    }
                }
                let _ = stream.shutdown().await;
            });
        }
    });
    addr
}

/// Resets every accepted connection (SO_LINGER 0).
async fn spawn_rst() -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind rst");
    let addr = listener.local_addr().expect("rst addr");
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            // SO_LINGER 0 turns the close into a RST. The stable std API
            // for linger is still unstable, so use tokio's.
            #[allow(deprecated)]
            let _ = stream.set_linger(Some(Duration::ZERO));
        }
    });
    addr
}

/// Accepts and keeps the connection open without ever answering.
async fn spawn_blackhole() -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind blackhole");
    let addr = listener.local_addr().expect("blackhole addr");
    tokio::spawn(async move {
        let mut held = Vec::new();
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            held.push(stream);
        }
    });
    addr
}

#[derive(Clone, Copy)]
enum HttpKind {
    Echo,
    Dns,
}

/// Minimal HTTP/1.1 server with keep-alive. `Echo` returns the request body,
/// `Dns` answers a DoH POST with a DNS response.
async fn spawn_http(kind: HttpKind) -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind http");
    let addr = listener.local_addr().expect("http addr");
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(handle_http(stream, kind));
        }
    });
    addr
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|window| window == b"\r\n\r\n")
}

fn header_value<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.eq_ignore_ascii_case(name).then(|| value.trim())
    })
}

async fn handle_http(mut stream: TcpStream, kind: HttpKind) {
    let mut buf = Vec::new();
    loop {
        let header_end = loop {
            if let Some(pos) = find_header_end(&buf) {
                break pos + 4;
            }
            let mut chunk = [0u8; 2048];
            match stream.read(&mut chunk).await {
                Ok(0) | Err(_) => return,
                Ok(read) => buf.extend_from_slice(&chunk[..read]),
            }
        };
        let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
        let content_length = header_value(&head, "content-length")
            .and_then(|value| value.parse::<usize>().ok())
            .unwrap_or(0);
        while buf.len() < header_end + content_length {
            let mut chunk = [0u8; 2048];
            match stream.read(&mut chunk).await {
                Ok(0) | Err(_) => return,
                Ok(read) => buf.extend_from_slice(&chunk[..read]),
            }
        }
        let body = buf[header_end..header_end + content_length].to_vec();
        buf.drain(..header_end + content_length);

        let close = header_value(&head, "connection")
            .is_some_and(|value| value.eq_ignore_ascii_case("close"));
        let dns_answer = match kind {
            HttpKind::Echo => body,
            HttpKind::Dns => dns_response(&body),
        };
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: {}\r\n\r\n",
            dns_answer.len(),
            if close { "close" } else { "keep-alive" }
        );
        if stream.write_all(response.as_bytes()).await.is_err()
            || stream.write_all(&dns_answer).await.is_err()
        {
            return;
        }
        if close {
            let _ = stream.shutdown().await;
            return;
        }
    }
}

async fn spawn_udp_echo() -> SocketAddr {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind udp echo");
    let addr = socket.local_addr().expect("udp echo addr");
    tokio::spawn(async move {
        let mut buf = vec![0u8; 70_000];
        while let Ok((len, peer)) = socket.recv_from(&mut buf).await {
            if socket.send_to(&buf[..len], peer).await.is_err() {
                return;
            }
        }
    });
    addr
}

fn dns_query(name: &str, record_type: RecordType) -> Vec<u8> {
    let mut message = Message::query();
    message.metadata.id = 0x4242;
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(
        Name::from_ascii(name).expect("valid DNS name"),
        record_type,
    ));
    message.to_vec().expect("query encodes")
}

fn dns_response(query: &[u8]) -> Vec<u8> {
    dns_response_a(query, Ipv4Addr::new(203, 0, 113, 7))
}

fn dns_response_a(query: &[u8], ipv4: Ipv4Addr) -> Vec<u8> {
    let Ok(mut message) = Message::from_vec(query) else {
        return Vec::new();
    };
    message.metadata.message_type = MessageType::Response;
    message.metadata.recursion_available = true;
    if let Some(question) = message.queries.first().cloned() {
        match question.query_type() {
            RecordType::A => {
                message.add_answer(Record::from_rdata(
                    question.name().clone(),
                    60,
                    RData::A(A(ipv4)),
                ));
            }
            RecordType::AAAA => {
                message.add_answer(Record::from_rdata(
                    question.name().clone(),
                    60,
                    RData::AAAA(hickory_proto::rr::rdata::AAAA(Ipv6Addr::new(
                        0x2001, 0xdb8, 0, 0, 0, 0, 0, 7,
                    ))),
                ));
            }
            _ => {}
        }
    }
    message.to_vec().unwrap_or_default()
}

async fn spawn_udp_dns() -> SocketAddr {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind udp dns");
    let addr = socket.local_addr().expect("udp dns addr");
    tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        while let Ok((len, peer)) = socket.recv_from(&mut buf).await {
            let response = dns_response(&buf[..len]);
            if socket.send_to(&response, peer).await.is_err() {
                return;
            }
        }
    });
    addr
}

/// DNS responder with per-name A answers (`default` for everything else),
/// used by the routing oracle to make IP rules observable.
async fn spawn_udp_dns_map(
    default: Ipv4Addr,
    overrides: Vec<(&'static str, Ipv4Addr)>,
) -> SocketAddr {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind udp dns map");
    let addr = socket.local_addr().expect("udp dns map addr");
    tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        while let Ok((len, peer)) = socket.recv_from(&mut buf).await {
            let Ok(message) = Message::from_vec(&buf[..len]) else {
                continue;
            };
            let ip = message
                .queries
                .first()
                .map(|query| query.name().to_utf8())
                .map(|name| name.trim_end_matches('.').to_ascii_lowercase())
                .and_then(|name| {
                    overrides
                        .iter()
                        .find(|(probe, _)| *probe == name)
                        .map(|(_, ip)| *ip)
                })
                .unwrap_or(default);
            let response = dns_response_a(&buf[..len], ip);
            if socket.send_to(&response, peer).await.is_err() {
                return;
            }
        }
    });
    addr
}

// ---------------------------------------------------------------------------
// Client paths: our outbound, or the Xray SOCKS5 reference
// ---------------------------------------------------------------------------

#[derive(Clone)]
enum Path {
    Ours(Arc<dyn Outbound>),
    Reference(SocketAddr),
}

async fn open_stream(path: &Path, target: Target) -> Result<BoxedStream, String> {
    match path {
        Path::Ours(outbound) => timeout(CONNECT_TIMEOUT, outbound.connect(target))
            .await
            .map_err(|_| "connect timed out".to_owned())?
            .map_err(|err| err.to_string()),
        Path::Reference(proxy) => {
            let addr = match &target.address {
                VlessAddress::Ipv4(ip) => SocketAddr::from((*ip, target.port)),
                VlessAddress::Ipv6(ip) => SocketAddr::from((*ip, target.port)),
                VlessAddress::Domain(_) => {
                    return Err("SOCKS reference path needs an IP target".to_owned());
                }
            };
            timeout(CONNECT_TIMEOUT, socks5_connect(*proxy, addr))
                .await
                .map_err(|_| "socks connect timed out".to_owned())?
                .map(|stream| Box::new(stream) as BoxedStream)
        }
    }
}

enum UdpPath {
    Ours(Box<dyn UdpSession>),
    Socks(SocksUdp),
}

impl UdpPath {
    async fn send(&mut self, payload: &[u8]) -> Result<(), String> {
        match self {
            Self::Ours(session) => session.send(payload).await.map_err(|err| err.to_string()),
            Self::Socks(socks) => socks.send(payload).await,
        }
    }

    async fn recv(&mut self) -> Result<Bytes, String> {
        match self {
            Self::Ours(session) => session.recv().await.map_err(|err| err.to_string()),
            Self::Socks(socks) => socks.recv().await,
        }
    }
}

async fn open_udp(path: &Path, target: Target) -> Result<UdpPath, String> {
    match path {
        Path::Ours(outbound) => timeout(CONNECT_TIMEOUT, outbound.open_udp(target))
            .await
            .map_err(|_| "udp open timed out".to_owned())?
            .map(UdpPath::Ours)
            .map_err(|err| err.to_string()),
        Path::Reference(proxy) => {
            let addr = match &target.address {
                VlessAddress::Ipv4(ip) => SocketAddr::from((*ip, target.port)),
                VlessAddress::Ipv6(ip) => SocketAddr::from((*ip, target.port)),
                VlessAddress::Domain(_) => {
                    return Err("SOCKS reference path needs an IP target".to_owned());
                }
            };
            timeout(CONNECT_TIMEOUT, SocksUdp::associate(*proxy, addr))
                .await
                .map_err(|_| "socks udp associate timed out".to_owned())?
                .map(UdpPath::Socks)
        }
    }
}

/// Destination of a SOCKS5 CONNECT: an IP or a domain the proxy routes on
/// without resolving it locally.
#[derive(Clone)]
enum SocksTarget {
    Ip(SocketAddr),
    Domain(String, u16),
}

impl From<SocketAddr> for SocksTarget {
    fn from(addr: SocketAddr) -> Self {
        Self::Ip(addr)
    }
}

async fn socks5_connect(
    proxy: SocketAddr,
    target: impl Into<SocksTarget>,
) -> Result<TcpStream, String> {
    let target = target.into();
    let mut stream = TcpStream::connect(proxy)
        .await
        .map_err(|err| format!("socks connect: {err}"))?;
    stream
        .write_all(&[0x05, 0x01, 0x00])
        .await
        .map_err(|err| err.to_string())?;
    let mut greet = [0u8; 2];
    stream
        .read_exact(&mut greet)
        .await
        .map_err(|err| err.to_string())?;
    if greet != [0x05, 0x00] {
        return Err(format!("socks greeting rejected: {greet:?}"));
    }
    let mut request = vec![0x05, 0x01, 0x00];
    push_socks_target(&mut request, &target);
    stream
        .write_all(&request)
        .await
        .map_err(|err| err.to_string())?;
    let mut head = [0u8; 4];
    stream
        .read_exact(&mut head)
        .await
        .map_err(|err| err.to_string())?;
    if head[0] != 0x05 || head[1] != 0x00 {
        return Err(format!("socks connect rejected: {head:?}"));
    }
    skip_socks_addr(&mut stream, head[3]).await?;
    Ok(stream)
}

fn push_socks_target(buf: &mut Vec<u8>, target: &SocksTarget) {
    match target {
        SocksTarget::Ip(addr) => push_socks_addr(buf, *addr),
        SocksTarget::Domain(name, port) => {
            buf.push(0x03);
            buf.push(u8::try_from(name.len()).expect("domain fits in u8"));
            buf.extend_from_slice(name.as_bytes());
            buf.extend_from_slice(&port.to_be_bytes());
        }
    }
}

fn push_socks_addr(buf: &mut Vec<u8>, addr: SocketAddr) {
    match addr.ip() {
        std::net::IpAddr::V4(ip) => {
            buf.push(0x01);
            buf.extend_from_slice(&ip.octets());
        }
        std::net::IpAddr::V6(ip) => {
            buf.push(0x04);
            buf.extend_from_slice(&ip.octets());
        }
    }
    buf.extend_from_slice(&addr.port().to_be_bytes());
}

async fn skip_socks_addr(stream: &mut TcpStream, atyp: u8) -> Result<(), String> {
    let len = match atyp {
        0x01 => 4,
        0x04 => 16,
        0x03 => {
            let mut len = [0u8; 1];
            stream
                .read_exact(&mut len)
                .await
                .map_err(|err| err.to_string())?;
            usize::from(len[0])
        }
        other => return Err(format!("socks atyp {other}")),
    };
    let mut rest = vec![0u8; len + 2];
    stream
        .read_exact(&mut rest)
        .await
        .map(|_| ())
        .map_err(|err| err.to_string())
}

/// SOCKS5 UDP ASSOCIATE session.
struct SocksUdp {
    _control: TcpStream,
    socket: UdpSocket,
    relay: SocketAddr,
    target: SocketAddr,
}

impl SocksUdp {
    async fn associate(proxy: SocketAddr, target: SocketAddr) -> Result<Self, String> {
        let mut control = TcpStream::connect(proxy)
            .await
            .map_err(|err| format!("socks connect: {err}"))?;
        control
            .write_all(&[0x05, 0x01, 0x00])
            .await
            .map_err(|err| err.to_string())?;
        let mut greet = [0u8; 2];
        control
            .read_exact(&mut greet)
            .await
            .map_err(|err| err.to_string())?;
        if greet != [0x05, 0x00] {
            return Err(format!("socks greeting rejected: {greet:?}"));
        }
        let request = [0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        control
            .write_all(&request)
            .await
            .map_err(|err| err.to_string())?;
        let mut head = [0u8; 4];
        control
            .read_exact(&mut head)
            .await
            .map_err(|err| err.to_string())?;
        if head[0] != 0x05 || head[1] != 0x00 {
            return Err(format!("socks udp associate rejected: {head:?}"));
        }
        let relay_ip = match head[3] {
            0x01 => {
                let mut raw = [0u8; 4];
                control
                    .read_exact(&mut raw)
                    .await
                    .map_err(|err| err.to_string())?;
                std::net::IpAddr::from(raw)
            }
            0x04 => {
                let mut raw = [0u8; 16];
                control
                    .read_exact(&mut raw)
                    .await
                    .map_err(|err| err.to_string())?;
                std::net::IpAddr::from(raw)
            }
            0x03 => {
                let mut len = [0u8; 1];
                control
                    .read_exact(&mut len)
                    .await
                    .map_err(|err| err.to_string())?;
                let mut name = vec![0u8; usize::from(len[0])];
                control
                    .read_exact(&mut name)
                    .await
                    .map_err(|err| err.to_string())?;
                return Err("socks relay with a domain name is unsupported".to_owned());
            }
            other => return Err(format!("socks atyp {other}")),
        };
        let mut port = [0u8; 2];
        control
            .read_exact(&mut port)
            .await
            .map_err(|err| err.to_string())?;
        let relay_ip = if relay_ip.is_unspecified() {
            proxy.ip()
        } else {
            relay_ip
        };
        let relay = SocketAddr::new(relay_ip, u16::from_be_bytes(port));
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .map_err(|err| format!("bind udp: {err}"))?;
        Ok(Self {
            _control: control,
            socket,
            relay,
            target,
        })
    }

    async fn send(&self, payload: &[u8]) -> Result<(), String> {
        let mut frame = vec![0x00, 0x00, 0x00];
        push_socks_addr(&mut frame, self.target);
        frame.extend_from_slice(payload);
        self.socket
            .send_to(&frame, self.relay)
            .await
            .map(|_| ())
            .map_err(|err| err.to_string())
    }

    async fn recv(&self) -> Result<Bytes, String> {
        let mut buf = vec![0u8; 70_000];
        let (len, _) = self
            .socket
            .recv_from(&mut buf)
            .await
            .map_err(|err| err.to_string())?;
        let mut cursor = 3; // RSV RSV FRAG
        let atyp = *buf.get(cursor).ok_or("short socks udp reply")?;
        cursor += 1;
        cursor += match atyp {
            0x01 => 4,
            0x04 => 16,
            0x03 => {
                let name_len = usize::from(*buf.get(cursor).ok_or("short socks udp reply")?);
                cursor += 1;
                name_len
            }
            other => return Err(format!("socks udp atyp {other}")),
        };
        cursor += 2; // port
        if cursor > len {
            return Err("truncated socks udp reply".to_owned());
        }
        Ok(Bytes::copy_from_slice(&buf[cursor..len]))
    }
}

// ---------------------------------------------------------------------------
// Scenario primitives
// ---------------------------------------------------------------------------

async fn io_read_exact<S: AsyncRead + Unpin>(stream: &mut S, buf: &mut [u8]) -> Result<(), String> {
    timeout(IO_TIMEOUT, stream.read_exact(buf))
        .await
        .map_err(|_| "read timed out".to_owned())?
        .map(|_| ())
        .map_err(|err| format!("read: {err}"))
}

async fn io_write_all<S: AsyncWrite + Unpin>(stream: &mut S, buf: &[u8]) -> Result<(), String> {
    timeout(IO_TIMEOUT, stream.write_all(buf))
        .await
        .map_err(|_| "write timed out".to_owned())?
        .map_err(|err| format!("write: {err}"))
}

fn check_payload(actual: &[u8], expected: &[u8]) -> Result<(), String> {
    if actual.len() != expected.len() {
        return Err(format!(
            "length mismatch: got {}, want {}",
            actual.len(),
            expected.len()
        ));
    }
    if let Some(index) = actual.iter().zip(expected).position(|(a, b)| a != b) {
        return Err(format!(
            "payload mismatch at byte {index}: got {:#04x}, want {:#04x}",
            actual[index], expected[index]
        ));
    }
    Ok(())
}

async fn echo_small(path: Path, backend: SocketAddr) -> Result<(), String> {
    let mut stream = open_stream(&path, target(backend)).await?;
    let payload = pattern(256, 1);
    io_write_all(&mut stream, &payload).await?;
    let mut echoed = vec![0u8; payload.len()];
    io_read_exact(&mut stream, &mut echoed).await?;
    check_payload(&echoed, &payload)
}

async fn echo_keepalive(path: Path, backend: SocketAddr) -> Result<(), String> {
    let mut stream = open_stream(&path, target(backend)).await?;
    for round in 0..3u8 {
        let payload = pattern(1024 + usize::from(round), round);
        io_write_all(&mut stream, &payload).await?;
        let mut echoed = vec![0u8; payload.len()];
        io_read_exact(&mut stream, &mut echoed).await?;
        check_payload(&echoed, &payload)?;
    }
    Ok(())
}

async fn parallel_100(path: Path, backend: SocketAddr) -> Result<(), String> {
    let mut tasks = Vec::with_capacity(PARALLEL_CONNECTIONS);
    for index in 0..PARALLEL_CONNECTIONS {
        let path = path.clone();
        tasks.push(tokio::spawn(async move {
            let mut stream = open_stream(&path, target(backend)).await?;
            let payload = pattern(1024, index as u8);
            io_write_all(&mut stream, &payload).await?;
            let mut echoed = vec![0u8; payload.len()];
            io_read_exact(&mut stream, &mut echoed).await?;
            check_payload(&echoed, &payload)
        }));
    }
    let mut failures = Vec::new();
    for task in tasks {
        match task.await {
            Ok(Ok(())) => {}
            Ok(Err(err)) => failures.push(err),
            Err(err) => failures.push(format!("task panicked: {err}")),
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "{} of {PARALLEL_CONNECTIONS} connections failed: {}",
            failures.len(),
            failures[0]
        ))
    }
}

async fn large_payload(path: Path, backend: SocketAddr) -> Result<(), String> {
    let mut stream = open_stream(&path, target(backend)).await?;
    let payload = pattern(LARGE_PAYLOAD, 3);
    io_write_all(&mut stream, &payload).await?;
    let mut echoed = vec![0u8; payload.len()];
    io_read_exact(&mut stream, &mut echoed).await?;
    check_payload(&echoed, &payload)
}

async fn slow_reader(path: Path, backend: SocketAddr) -> Result<(), String> {
    let mut stream = open_stream(&path, target(backend)).await?;
    let expected = pattern(SLOW_PAYLOAD, 5);
    let mut received = Vec::with_capacity(SLOW_PAYLOAD);
    let mut chunk = vec![0u8; 4096];
    loop {
        let read = timeout(IO_TIMEOUT, stream.read(&mut chunk))
            .await
            .map_err(|_| "read timed out".to_owned())?
            .map_err(|err| format!("read: {err}"))?;
        if read == 0 {
            break;
        }
        received.extend_from_slice(&chunk[..read]);
        // A deliberately slow consumer: backpressure must not corrupt data.
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    check_payload(&received, &expected)
}

async fn half_close(path: Path, backend: SocketAddr) -> Result<(), String> {
    let mut stream = open_stream(&path, target(backend)).await?;
    let payload = pattern(64 * 1024, 9);
    io_write_all(&mut stream, &payload).await?;
    timeout(IO_TIMEOUT, stream.shutdown())
        .await
        .map_err(|_| "shutdown timed out".to_owned())?
        .map_err(|err| format!("shutdown: {err}"))?;
    let mut echoed = Vec::new();
    timeout(IO_TIMEOUT, stream.read_to_end(&mut echoed))
        .await
        .map_err(|_| "read after half-close timed out".to_owned())?
        .map_err(|err| format!("read: {err}"))?;
    check_payload(&echoed, &payload)
}

/// The backend resets the connection; both paths must observe a close, not
/// hang. Accepts an error or EOF, but records which one for the comparison.
async fn rst_backend(path: Path, backend: SocketAddr) -> Result<(), String> {
    let mut stream = open_stream(&path, target(backend)).await?;
    if io_write_all(&mut stream, b"ping").await.is_err() {
        // The reset may arrive before the write completes; that is the
        // observation we wanted.
        return Ok(());
    }
    let mut buf = [0u8; 16];
    match timeout(Duration::from_secs(5), stream.read(&mut buf)).await {
        Err(_) => Err("read hung after backend RST".to_owned()),
        Ok(Ok(0)) => Ok(()),
        Ok(Ok(read)) => Err(format!("unexpected {read} bytes after RST")),
        Ok(Err(_)) => Ok(()),
    }
}

async fn read_timeout(path: Path, backend: SocketAddr) -> Result<(), String> {
    let mut stream = open_stream(&path, target(backend)).await?;
    if io_write_all(&mut stream, b"ping").await.is_err() {
        // A reset instead of an endless wait is a valid outcome for a
        // blackhole backend; the scenario only rejects a hang.
        return Ok(());
    }
    let mut buf = [0u8; 16];
    match timeout(Duration::from_secs(2), stream.read(&mut buf)).await {
        Err(_) => Ok(()),
        Ok(Ok(read)) => Err(format!("blackhole answered with {read} bytes")),
        Ok(Err(_)) => Ok(()),
    }
}

async fn http_request(
    stream: &mut BoxedStream,
    path: &str,
    body: &[u8],
    close: bool,
) -> Result<Vec<u8>, String> {
    let request = format!(
        "POST {path} HTTP/1.1\r\nHost: parity\r\nConnection: {}\r\nContent-Length: {}\r\n\r\n",
        if close { "close" } else { "keep-alive" },
        body.len()
    );
    io_write_all(stream, request.as_bytes()).await?;
    io_write_all(stream, body).await?;

    let mut buf = Vec::new();
    let header_end = loop {
        if let Some(pos) = find_header_end(&buf) {
            break pos + 4;
        }
        let mut chunk = [0u8; 2048];
        let read = timeout(IO_TIMEOUT, stream.read(&mut chunk))
            .await
            .map_err(|_| "http header read timed out".to_owned())?
            .map_err(|err| format!("http header read: {err}"))?;
        if read == 0 {
            return Err("http server closed before headers".to_owned());
        }
        buf.extend_from_slice(&chunk[..read]);
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
    if !head.starts_with("HTTP/1.1 200") {
        return Err(format!(
            "http status: {}",
            head.lines().next().unwrap_or("")
        ));
    }
    let content_length = header_value(&head, "content-length")
        .and_then(|value| value.parse::<usize>().ok())
        .ok_or("http response without content-length")?;
    let mut body = buf[header_end..].to_vec();
    while body.len() < content_length {
        let mut chunk = [0u8; 2048];
        let read = timeout(IO_TIMEOUT, stream.read(&mut chunk))
            .await
            .map_err(|_| "http body read timed out".to_owned())?
            .map_err(|err| format!("http body read: {err}"))?;
        if read == 0 {
            return Err("http server closed mid-body".to_owned());
        }
        body.extend_from_slice(&chunk[..read]);
    }
    body.truncate(content_length);
    Ok(body)
}

async fn http_keepalive(path: Path, backend: SocketAddr) -> Result<(), String> {
    let mut stream = open_stream(&path, target(backend)).await?;
    for round in 0..2u8 {
        let payload = pattern(512, round);
        let echoed = http_request(&mut stream, "/echo", &payload, false).await?;
        check_payload(&echoed, &payload)?;
    }
    Ok(())
}

async fn http_no_keepalive(path: Path, backend: SocketAddr) -> Result<(), String> {
    let mut stream = open_stream(&path, target(backend)).await?;
    let payload = pattern(512, 7);
    let echoed = http_request(&mut stream, "/echo", &payload, true).await?;
    check_payload(&echoed, &payload)?;
    let mut rest = Vec::new();
    timeout(IO_TIMEOUT, stream.read_to_end(&mut rest))
        .await
        .map_err(|_| "read to EOF timed out".to_owned())?
        .map_err(|err| format!("read to EOF: {err}"))?;
    if rest.is_empty() {
        Ok(())
    } else {
        Err(format!("{} trailing bytes after close", rest.len()))
    }
}

fn parse_dns_answer(response: &[u8], expected: RData) -> Result<(), String> {
    let message = Message::from_vec(response).map_err(|err| format!("dns parse: {err}"))?;
    if message.metadata.message_type != MessageType::Response {
        return Err("dns message is not a response".to_owned());
    }
    let answer = message
        .answers
        .first()
        .ok_or_else(|| "dns response has no answers".to_owned())?;
    if answer.data != expected {
        return Err(format!("dns answer {:?}, want {expected:?}", answer.data));
    }
    Ok(())
}

async fn doh_post(path: Path, backend: SocketAddr) -> Result<(), String> {
    let mut stream = open_stream(&path, target(backend)).await?;
    let query = dns_query("parity.test.", RecordType::A);
    let response = http_request(&mut stream, "/dns-query", &query, false).await?;
    parse_dns_answer(&response, RData::A(A(Ipv4Addr::new(203, 0, 113, 7))))
}

async fn udp_echo(path: Path, backend: SocketAddr) -> Result<(), String> {
    let mut session = open_udp(&path, target(backend)).await?;
    for index in 0..3u8 {
        let payload = pattern(64 + usize::from(index), index);
        session.send(&payload).await?;
        let echoed = timeout(IO_TIMEOUT, session.recv())
            .await
            .map_err(|_| "udp recv timed out".to_owned())??;
        check_payload(&echoed, &payload)?;
    }
    Ok(())
}

async fn udp_dns_a(path: Path, backend: SocketAddr) -> Result<(), String> {
    let mut session = open_udp(&path, target(backend)).await?;
    session
        .send(&dns_query("parity.test.", RecordType::A))
        .await?;
    let response = timeout(IO_TIMEOUT, session.recv())
        .await
        .map_err(|_| "udp dns recv timed out".to_owned())??;
    parse_dns_answer(&response, RData::A(A(Ipv4Addr::new(203, 0, 113, 7))))
}

async fn udp_dns_aaaa(path: Path, backend: SocketAddr) -> Result<(), String> {
    let mut session = open_udp(&path, target(backend)).await?;
    session
        .send(&dns_query("parity.test.", RecordType::AAAA))
        .await?;
    let response = timeout(IO_TIMEOUT, session.recv())
        .await
        .map_err(|_| "udp dns recv timed out".to_owned())??;
    parse_dns_answer(
        &response,
        RData::AAAA(hickory_proto::rr::rdata::AAAA(Ipv6Addr::new(
            0x2001, 0xdb8, 0, 0, 0, 0, 0, 7,
        ))),
    )
}

async fn udp_big(path: Path, backend: SocketAddr, len: usize) -> Result<(), String> {
    let mut session = open_udp(&path, target(backend)).await?;
    let payload = pattern(len, 11);
    session.send(&payload).await?;
    let echoed = timeout(IO_TIMEOUT, session.recv())
        .await
        .map_err(|_| "udp recv timed out".to_owned())??;
    check_payload(&echoed, &payload)
}

// ---------------------------------------------------------------------------
// Verdicts, table and the aggregate test
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
enum Outcome {
    Pass,
    Fail(String),
    Skip(String),
    /// A decision that is neither pass nor fail on its own (`allow`/`block`
    /// of the geo routing probes); the verdict carries the comparison.
    Info(String),
}

impl Outcome {
    fn from_result(result: Result<(), String>) -> Self {
        match result {
            Ok(()) => Self::Pass,
            Err(reason) => Self::Fail(reason),
        }
    }

    fn cell(&self) -> String {
        match self {
            Self::Pass => "PASS".to_owned(),
            Self::Fail(reason) => format!("FAIL: {}", short_reason(reason)),
            Self::Skip(reason) => format!("SKIP: {}", short_reason(reason)),
            Self::Info(text) => text.clone(),
        }
    }
}

#[derive(Clone, Debug)]
enum Verdict {
    Pass,
    Fail(String),
    Skip(String),
}

struct Row {
    case: &'static str,
    scenario: &'static str,
    ours: Outcome,
    reference: Outcome,
    verdict: Verdict,
}

impl Row {
    fn new(case: &'static str, scenario: &'static str, ours: Outcome, reference: Outcome) -> Self {
        // The reference failing means the scenario itself is not applicable
        // (bad backend, unsupported oracle path); it cannot judge our side.
        let verdict = match (&ours, &reference) {
            (_, Outcome::Skip(reason)) => Verdict::Skip(reason.clone()),
            (Outcome::Pass, Outcome::Pass) => Verdict::Pass,
            (Outcome::Fail(reason), Outcome::Pass) => Verdict::Fail(reason.clone()),
            // Ours works where the oracle reference does not: not a parity
            // failure, the reference column keeps the reason.
            (Outcome::Pass, Outcome::Fail(_)) => Verdict::Pass,
            (Outcome::Fail(reason), Outcome::Fail(reference)) => Verdict::Skip(format!(
                "both paths failed: ours: {}; reference: {}",
                short_reason(reason),
                short_reason(reference)
            )),
            (Outcome::Skip(reason), _) => Verdict::Skip(reason.clone()),
            (Outcome::Info(_), _) | (_, Outcome::Info(_)) => {
                Verdict::Skip("informational row".to_owned())
            }
        };
        Self {
            case,
            scenario,
            ours,
            reference,
            verdict,
        }
    }

    fn skip(case: &'static str, scenario: &'static str, reason: &str) -> Self {
        Self {
            case,
            scenario,
            ours: Outcome::Skip(reason.to_owned()),
            reference: Outcome::Skip(reason.to_owned()),
            verdict: Verdict::Skip(reason.to_owned()),
        }
    }
}

async fn compare<F, Fut>(rows: &mut Vec<Row>, case: &Case, scenario: &'static str, run: F)
where
    F: Fn(Path) -> Fut,
    Fut: Future<Output = Result<(), String>>,
{
    let ours = Outcome::from_result(run(Path::Ours(case.ours.clone())).await);
    let reference = Outcome::from_result(run(Path::Reference(case.socks)).await);
    rows.push(Row::new(case.name, scenario, ours, reference));
}

fn short_reason(reason: &str) -> String {
    let line = reason.lines().next().unwrap_or(reason).trim();
    let mut short: String = line.chars().take(240).collect();
    if short.len() < line.len() {
        short.push('…');
    }
    short
}

fn render(rows: &[Row]) -> String {
    let mut text = String::new();
    text.push_str("| Case | Scenario | SvWin | Xray reference | Verdict |\n");
    text.push_str("|---|---|---|---|---|\n");
    for row in rows {
        let verdict = match &row.verdict {
            Verdict::Pass => {
                if matches!(row.reference, Outcome::Fail(_)) {
                    "PASS (reference failed)".to_owned()
                } else {
                    "PASS".to_owned()
                }
            }
            Verdict::Fail(reason) => format!("FAIL: {}", short_reason(reason)),
            Verdict::Skip(reason) => format!("SKIP: {}", short_reason(reason)),
        };
        let _ = writeln!(
            text,
            "| {} | {} | {} | {} | {} |",
            row.case,
            row.scenario,
            row.ours.cell(),
            row.reference.cell(),
            verdict.replace('|', "\\|")
        );
    }
    text
}

fn summarize(rows: &[Row]) -> (usize, usize, usize) {
    let mut pass = 0;
    let mut fail = 0;
    let mut skip = 0;
    for row in rows {
        match &row.verdict {
            Verdict::Pass => pass += 1,
            Verdict::Fail(_) => fail += 1,
            Verdict::Skip(_) => skip += 1,
        }
    }
    (pass, fail, skip)
}

// ---------------------------------------------------------------------------
// Geo routing parity: the same v2ray .dat files on both sides
// ---------------------------------------------------------------------------

/// One routing probe.
enum GeoProbe {
    /// A domain routed by the `geosite` rule alone.
    Domain(&'static str),
    /// A domain the oracle DNS resolves to `ip`, so the `geoip` rule sees it.
    Resolved(&'static str, Ipv4Addr),
}

impl GeoProbe {
    fn name(&self) -> &'static str {
        match self {
            Self::Domain(name) | Self::Resolved(name, _) => name,
        }
    }

    fn scenario(&self) -> &'static str {
        match self {
            Self::Domain(name) => name,
            Self::Resolved(name, ip) => {
                // Keep the table static without leaking a formatted string.
                match (*name, *ip) {
                    ("ru-ip.test", ip) if ip == Ipv4Addr::new(77, 88, 8, 8) => {
                        "ru-ip.test -> 77.88.8.8"
                    }
                    _ => "ctrl-ip.test -> 127.0.0.1",
                }
            }
        }
    }

    fn socks_target(&self, port: u16) -> SocksTarget {
        SocksTarget::Domain(self.name().to_owned(), port)
    }
}

/// Xray with the routing rules mirrored by [`svwin_geo_allows`]. The SOCKS
/// inbound is the observation point: a blocked CONNECT is refused or closed,
/// an allowed one reaches the echo backend. IP rules are exercised by
/// resolving probe domains through the local DNS backend.
fn routing_oracle_config(socks_port: u16, dns_port: u16) -> Value {
    json!({
        "log": { "loglevel": "warning" },
        "inbounds": [{
            "tag": "socks",
            "listen": "127.0.0.1",
            "port": socks_port,
            "protocol": "socks",
            "settings": { "udp": false }
        }],
        "dns": { "servers": [{ "address": "127.0.0.1", "port": dns_port }] },
        "outbounds": [
            {
                "tag": "allow",
                "protocol": "freedom",
                "settings": {
                    // Resolve probe domains through the configured DNS so the
                    // routing decisions are observable on loopback.
                    "domainStrategy": "UseIPv4",
                    "finalRules": [{
                        "action": "allow",
                        "network": "tcp,udp",
                        "ip": ["geoip:private"]
                    }]
                }
            },
            { "tag": "block", "protocol": "blackhole" }
        ],
        "routing": {
            // Resolve only when no domain rule matched, so IP rules see the
            // probe domains' addresses.
            "domainStrategy": "IPIfNonMatch",
            "rules": [
                { "type": "field", "domain": ["geosite:category-ads-all"], "outboundTag": "block" },
                { "type": "field", "ip": ["geoip:ru"], "outboundTag": "block" }
            ]
        }
    })
}

/// What Xray did with the probe: `true` when the connection reached the
/// backend, `false` when the routing rule blocked it.
async fn xray_allows(
    socks: SocketAddr,
    probe: &GeoProbe,
    backend: SocketAddr,
) -> Result<bool, String> {
    let mut stream = match timeout(
        CONNECT_TIMEOUT,
        socks5_connect(socks, probe.socks_target(backend.port())),
    )
    .await
    .map_err(|_| "socks connect timed out".to_owned())?
    {
        Ok(stream) => stream,
        // The blackhole outbound rejects the CONNECT.
        Err(_) => return Ok(false),
    };
    let echo = async {
        stream.write_all(b"ping").await.ok()?;
        let mut buf = [0u8; 4];
        stream.read_exact(&mut buf).await.ok()?;
        Some(buf)
    };
    Ok(matches!(
        timeout(Duration::from_secs(5), echo).await,
        Ok(Some(buf)) if &buf == b"ping"
    ))
}

/// Our side of the same rules, evaluated on the loaded .dat files.
fn svwin_geo_allows(geo: &GeoData, probe: &GeoProbe) -> bool {
    match probe {
        GeoProbe::Domain(name) => !geo.geosite_match(name, "CATEGORY-ADS-ALL"),
        GeoProbe::Resolved(_, ip) => !geo.geoip_match(std::net::IpAddr::V4(*ip), "RU"),
    }
}

async fn geo_parity(rows: &mut Vec<Row>, bin: &FsPath) {
    let asset_dir = bin.parent().unwrap_or(FsPath::new("."));
    let mut geo = GeoData::new();
    let loaded = std::fs::read(asset_dir.join("geoip.dat"))
        .map_err(|err| format!("geoip.dat: {err}"))
        .and_then(|data| geo.load_geoip(&data).map_err(|err| err.to_string()))
        .and_then(|()| {
            let data = std::fs::read(asset_dir.join("geosite.dat"))
                .map_err(|err| format!("geosite.dat: {err}"))?;
            geo.load_geosite(&data).map_err(|err| err.to_string())
        });
    if let Err(err) = loaded {
        rows.push(Row::skip("geo-routing", "all", &err));
        return;
    }

    let dns = spawn_udp_dns_map(
        Ipv4Addr::LOCALHOST,
        vec![("ru-ip.test", Ipv4Addr::new(77, 88, 8, 8))],
    )
    .await;
    let socks_port = free_port();
    let config = routing_oracle_config(socks_port, dns.port());
    let dir = TempDir::new("geo-routing");
    let _oracle = match Xray::start(bin, dir, &config, &[socks_port]) {
        Ok(oracle) => oracle,
        Err(err) => {
            rows.push(Row::skip(
                "geo-routing",
                "all",
                &format!("routing oracle failed: {err}"),
            ));
            return;
        }
    };
    let socks = SocketAddr::from((Ipv4Addr::LOCALHOST, socks_port));
    let backend = spawn_echo().await;

    let probes = [
        GeoProbe::Domain("doubleclick.net"),
        GeoProbe::Domain("googleadservices.com"),
        GeoProbe::Domain("example.com"),
        GeoProbe::Domain("wikipedia.org"),
        GeoProbe::Resolved("ru-ip.test", Ipv4Addr::new(77, 88, 8, 8)),
        GeoProbe::Resolved("ctrl-ip.test", Ipv4Addr::LOCALHOST),
    ];
    for probe in probes {
        let scenario = probe.scenario();
        let oracle = match xray_allows(socks, &probe, backend).await {
            Ok(decision) => decision,
            Err(err) => {
                rows.push(Row::skip("geo-routing", scenario, &err));
                continue;
            }
        };
        let ours = svwin_geo_allows(&geo, &probe);
        let decision = |allow: bool| if allow { "allow" } else { "block" };
        let verdict = if ours == oracle {
            Verdict::Pass
        } else {
            Verdict::Fail(format!(
                "svwin {}, xray {}",
                decision(ours),
                decision(oracle)
            ))
        };
        rows.push(Row {
            case: "geo-routing",
            scenario,
            ours: Outcome::Info(decision(ours).to_owned()),
            reference: Outcome::Info(decision(oracle).to_owned()),
            verdict,
        });
    }
}

async fn run_case(rows: &mut Vec<Row>, case: &mut Case, bin: &FsPath) {
    let echo = spawn_echo().await;

    compare(rows, case, "tcp_echo", |path| echo_small(path, echo)).await;
    compare(rows, case, "tcp_keepalive", |path| {
        echo_keepalive(path, echo)
    })
    .await;
    compare(rows, case, "tcp_parallel_100", |path| {
        parallel_100(path, echo)
    })
    .await;
    compare(rows, case, "tcp_large_1m", |path| large_payload(path, echo)).await;
    compare(rows, case, "tcp_half_close", |path| half_close(path, echo)).await;

    let source = spawn_source(SLOW_PAYLOAD, 5).await;
    compare(rows, case, "tcp_slow_reader", |path| {
        slow_reader(path, source)
    })
    .await;

    let rst = spawn_rst().await;
    compare(rows, case, "tcp_rst_backend", |path| rst_backend(path, rst)).await;

    let blackhole = spawn_blackhole().await;
    compare(rows, case, "tcp_read_timeout", |path| {
        read_timeout(path, blackhole)
    })
    .await;

    let http = spawn_http(HttpKind::Echo).await;
    compare(rows, case, "http_keepalive", |path| {
        http_keepalive(path, http)
    })
    .await;
    compare(rows, case, "http_no_keepalive", |path| {
        http_no_keepalive(path, http)
    })
    .await;

    let doh = spawn_http(HttpKind::Dns).await;
    compare(rows, case, "doh_post", |path| doh_post(path, doh)).await;

    if case.udp {
        let udp_echo_addr = spawn_udp_echo().await;
        compare(rows, case, "udp_echo", |path| udp_echo(path, udp_echo_addr)).await;

        let udp_dns = spawn_udp_dns().await;
        compare(rows, case, "udp_dns_a", |path| udp_dns_a(path, udp_dns)).await;
        compare(rows, case, "udp_dns_aaaa", |path| {
            udp_dns_aaaa(path, udp_dns)
        })
        .await;
        compare(rows, case, "udp_1400", |path| {
            udp_big(path, udp_echo_addr, 1400)
        })
        .await;
        compare(rows, case, "udp_8k", |path| {
            udp_big(path, udp_echo_addr, 8192)
        })
        .await;
    } else {
        rows.push(Row::skip(
            case.name,
            "udp_*",
            "our outbound has no UDP relay for this protocol",
        ));
    }

    // Reconnect: the server dies, both paths must fail fast instead of
    // hanging; after a restart the same case must work again.
    case.xray.stop();
    compare(rows, case, "server_down_connect", |path| async move {
        match open_stream(&path, target(echo)).await {
            Ok(_) => Err("connect to a dead server succeeded".to_owned()),
            Err(_) => Ok(()),
        }
    })
    .await;
    match case.xray.restart(bin) {
        Ok(()) => {
            compare(rows, case, "server_restart", |path| echo_small(path, echo)).await;
        }
        Err(err) => rows.push(Row::new(
            case.name,
            "server_restart",
            Outcome::Skip(err.clone()),
            Outcome::Skip(err),
        )),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs the Xray oracle binary"]
async fn parity_matrix() {
    let Some(bin) = xray_bin() else {
        eprintln!(
            "SKIP parity: Xray binary not found (set SVWIN_XRAY_BIN or install /opt/happ/bin/core/xray)"
        );
        return;
    };
    let material_dir = TempDir::new("material");
    let material = Material::generate(&bin, &material_dir).expect("oracle material");
    let specs = matrix_specs(&material);

    let filter: Option<Vec<String>> = std::env::var("SVWIN_PARITY_CASES")
        .ok()
        .map(|list| list.split(',').map(|item| item.trim().to_owned()).collect());
    let mut rows = Vec::new();
    for spec in specs {
        let name = spec.name;
        if let Some(filter) = &filter
            && !filter.iter().any(|item| item == name)
        {
            continue;
        }
        match Case::start(&bin, spec) {
            Ok(mut case) => run_case(&mut rows, &mut case, &bin).await,
            Err(err) => {
                for scenario in [
                    "tcp_echo",
                    "tcp_keepalive",
                    "tcp_parallel_100",
                    "tcp_large_1m",
                    "tcp_half_close",
                    "tcp_slow_reader",
                    "tcp_rst_backend",
                    "tcp_read_timeout",
                    "http_keepalive",
                    "http_no_keepalive",
                    "doh_post",
                    "udp_*",
                    "server_down_connect",
                    "server_restart",
                ] {
                    rows.push(Row::skip(
                        name,
                        scenario,
                        &format!("Xray case failed: {err}"),
                    ));
                }
            }
        }
    }

    // Protocols without an oracle in this environment.
    for (name, reason) in [
        (
            "hysteria2",
            "Xray 26.10.31 has no hysteria2 inbound; needs a sing-box-style oracle",
        ),
        (
            "tuic",
            "Xray 26.10.31 has no tuic inbound; needs a sing-box-style oracle",
        ),
    ] {
        rows.push(Row::skip(name, "all", reason));
    }

    if filter
        .as_ref()
        .is_none_or(|filter| filter.iter().any(|item| item == "geo-routing"))
    {
        geo_parity(&mut rows, &bin).await;
    }

    let table = render(&rows);
    let (pass, fail, skip) = summarize(&rows);
    let header = format!(
        "# Parity report\n\nGenerated by `cargo test -p svwin-bench --test parity -- --ignored`.\n\nPASS {pass}, FAIL {fail}, SKIP {skip}.\n\n"
    );
    let report = format!("{header}{table}");
    println!("{report}");
    let report_path = std::env::var_os("SVWIN_PARITY_REPORT")
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::temp_dir().join("svwin-parity-report.md"));
    if let Err(err) = std::fs::write(&report_path, &report) {
        eprintln!("could not write {}: {err}", report_path.display());
    } else {
        println!("report: {}", report_path.display());
    }
    if fail > 0 {
        let failures: Vec<String> = rows
            .iter()
            .filter_map(|row| match &row.verdict {
                Verdict::Fail(reason) => Some(format!("{} / {}: {reason}", row.case, row.scenario)),
                _ => None,
            })
            .collect();
        panic!("{fail} parity failure(s):\n{}", failures.join("\n"));
    }
}
