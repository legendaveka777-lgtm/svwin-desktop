//! Shared harness for interop tests against the real Xray binary.
//!
//! Every protocol test module starts an Xray inbound with its own JSON
//! configuration and drives it through the outbound under test. The harness
//! here owns only the process, echo servers and TLS material; it is compiled
//! for tests and skipped when the oracle binary is not installed
//! (`SVWIN_XRAY_BIN` or `/opt/happ/bin/core/xray`).

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

use crate::outbound::BoxedStream;

/// The Xray binary used as the oracle, if it is installed.
pub(crate) fn xray_bin() -> Option<PathBuf> {
    let path = std::env::var_os("SVWIN_XRAY_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/opt/happ/bin/core/xray"));
    path.is_file().then_some(path)
}

/// Temporary directory removed on drop.
pub(crate) struct TempDir(PathBuf);

impl TempDir {
    pub(crate) fn new(name: &str) -> Self {
        // Unique per instance: two tests may pass the same `name` (both
        // vmess UDP tests used "udp") and removing each other's directory
        // while Xray is still starting silently killed the process (T371).
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("svwin-xray-{}-{seq}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }

    pub(crate) fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A running Xray process, killed on drop.
pub(crate) struct XrayServer {
    child: Child,
    pub(crate) addr: SocketAddr,
    dir: TempDir,
}

impl Drop for XrayServer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl XrayServer {
    /// Contents of the Xray log written so far.
    pub(crate) fn log(&self) -> String {
        std::fs::read_to_string(self.dir.path().join("xray.log")).unwrap_or_default()
    }

    /// Waits until Xray listens on its port. Real startups are sub-second,
    /// but the deadline is generous: the machine runs many agents in
    /// parallel and a loaded host can stall a Go process for seconds, which
    /// used to fail these tests at 10 s.
    async fn wait_ready(&mut self) -> Startup {
        const READY_DEADLINE: Duration = Duration::from_secs(60);
        let deadline = Instant::now() + READY_DEADLINE;
        loop {
            if let Ok(Some(_status)) = self.child.try_wait() {
                return Startup::Exited;
            }
            if std::net::TcpStream::connect_timeout(&self.addr, Duration::from_millis(100)).is_ok()
            {
                return Startup::Ready;
            }
            if Instant::now() >= deadline {
                panic!(
                    "Xray did not listen on {} within {READY_DEADLINE:?}: {}",
                    self.addr,
                    self.log()
                );
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

/// Outcome of waiting for Xray's listening socket.
enum Startup {
    Ready,
    /// The process ended before listening; the caller decides from the log
    /// whether it was a port collision worth retrying.
    Exited,
}

/// A protocol inbound plus a freedom outbound that may reach loopback.
pub(crate) fn base_config(inbound: Value) -> Value {
    json!({
        "log": { "loglevel": "debug" },
        "inbounds": [inbound],
        "outbounds": [{
            "protocol": "freedom",
            // Xray blocks private destinations by default for proxy
            // inbounds (SSRF protection); the echo target is loopback.
            "settings": {
                "finalRules": [{
                    "action": "allow",
                    "network": "tcp,udp",
                    "ip": ["geoip:private"]
                }]
            }
        }]
    })
}

/// Starts Xray on `port` with `config`. Returns `None` when the oracle
/// binary is not installed.
///
/// The first inbound of `config` is the one listening on `port`. `free_port`
/// only probes the port and releases it before Xray binds, so a parallel test
/// can steal it in between: when Xray exits with `EADDRINUSE`, the inbound
/// port is rewritten to a fresh one and startup retried.
pub(crate) async fn start_xray(name: &str, port: u16, config: Value) -> Option<XrayServer> {
    let bin = xray_bin()?;
    let mut config = config;
    let mut port = port;
    for attempt in 0..3 {
        let dir = TempDir::new(&format!("{name}-{attempt}"));
        let config_path = dir.path().join("config.json");
        std::fs::write(
            &config_path,
            serde_json::to_vec_pretty(&config).expect("config json"),
        )
        .expect("write config");
        let log_path = dir.path().join("xray.log");
        let log = std::fs::File::create(&log_path).expect("log file");
        let child = Command::new(&bin)
            .arg("run")
            .arg("-c")
            .arg(&config_path)
            .stdout(Stdio::from(log.try_clone().expect("clone log")))
            .stderr(Stdio::from(log))
            .spawn()
            .expect("spawn Xray");
        let addr: SocketAddr = format!("127.0.0.1:{port}").parse().expect("server addr");
        let mut server = XrayServer { child, addr, dir };
        match server.wait_ready().await {
            Startup::Ready => return Some(server),
            Startup::Exited => {
                let log = server.log();
                if log.contains("address already in use") && attempt < 2 {
                    port = free_port().await;
                    config["inbounds"][0]["port"] = json!(port);
                    continue;
                }
                panic!("Xray exited at startup on {addr}: {log}");
            }
        }
    }
    unreachable!("the retry loop returns or panics")
}

/// Reserves a free TCP port; the caller must bind it immediately.
pub(crate) async fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    listener.local_addr().expect("local addr").port()
}

/// Echo server on 127.0.0.1; returns its port. Also listens on `::1` on the
/// same port when available so a `localhost` target resolves either way.
pub(crate) async fn spawn_tcp_echo() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind echo");
    let addr = listener.local_addr().expect("echo addr");
    spawn_echo_acceptor(listener);
    if let Ok(v6) = TcpListener::bind(("::1", addr.port())).await {
        spawn_echo_acceptor(v6);
    }
    addr.port()
}

fn spawn_echo_acceptor(listener: TcpListener) {
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 16384];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(read) => {
                            if stream.write_all(&buf[..read]).await.is_err() {
                                return;
                            }
                        }
                    }
                }
            });
        }
    });
}

/// UDP echo server on 127.0.0.1; returns its port.
pub(crate) async fn spawn_udp_echo() -> u16 {
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind udp");
    let port = socket.local_addr().expect("udp addr").port();
    tokio::spawn(async move {
        let mut buf = [0u8; 65535];
        loop {
            let Ok((read, peer)) = socket.recv_from(&mut buf).await else {
                return;
            };
            if socket.send_to(&buf[..read], peer).await.is_err() {
                return;
            }
        }
    });
    port
}

/// Writes a self-signed `localhost` certificate and key into `dir`.
pub(crate) fn write_tls_cert(
    dir: &Path,
) -> (PathBuf, PathBuf, rustls::pki_types::CertificateDer<'static>) {
    let certified =
        rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).expect("certificate");
    let certificate = certified.cert.der().clone();
    let certificate_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");
    std::fs::write(&certificate_path, certified.cert.pem()).expect("certificate pem");
    std::fs::write(&key_path, certified.signing_key.serialize_pem()).expect("key pem");
    (certificate_path, key_path, certificate)
}

/// Deterministic payload that exercises every byte value.
pub(crate) fn test_payload(len: usize) -> Vec<u8> {
    (0..len).map(|index| (index % 251) as u8).collect()
}

/// Writes `payload` and reads the echo back.
pub(crate) async fn echo_roundtrip(stream: &mut BoxedStream, payload: &[u8]) {
    stream.write_all(payload).await.expect("write payload");
    let mut echoed = vec![0u8; payload.len()];
    stream.read_exact(&mut echoed).await.expect("read echo");
    assert_eq!(echoed, payload);
}
