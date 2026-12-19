//! Host tests of the REALITY production path against a real Xray server.
//!
//! The lab mirrors `crates/svwin-reality-poc/lab/run-lab.sh` but runs
//! in-process: Xray REALITY inbound -> Xray TLS decoy, with a TCP echo backend
//! behind a freedom outbound. The Xray-backed tests are `#[ignore]`d so CI
//! without the binary cannot pass them silently; run them explicitly with
//! `cargo test -p svwin-core --lib -- --ignored reality_` (the binary is
//! `SVWIN_XRAY_BIN` or `/opt/happ/bin/core/xray`).

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use base64::Engine as _;
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use serde_json::json;
use svwin_proto::config::{Flow, HttpOptions, TransportKind, XhttpExtra, XhttpMode};
use svwin_proto::vless::VlessAddress;
use svwin_transport::reality::RealityClientOptions;
use svwin_transport::tls::TlsClientOptions;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use super::{RealityShape, VlessOutbound, VlessSecurity};
use crate::outbound::vless::tests::{endpoint, uuid};
use crate::outbound::{NoopProtector, OutboundError, SharedProtector, Target};

const SNI: &str = "decoy.local";
const SHORT_ID_HEX: &str = "0123456789abcdef";
const XHTTP_PATH: &str = "/xhttp";
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Xray-backed tests start several servers on ephemeral ports; run them one
/// at a time so two labs cannot pick the same port.
static LAB_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn noop() -> SharedProtector {
    Arc::new(NoopProtector)
}

fn short_id() -> Vec<u8> {
    SHORT_ID_HEX
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let text = std::str::from_utf8(pair).expect("ASCII hex");
            u8::from_str_radix(text, 16).expect("valid hex")
        })
        .collect()
}

fn xray_binary() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("SVWIN_XRAY_BIN") {
        return Some(PathBuf::from(path));
    }
    let path = PathBuf::from("/opt/happ/bin/core/xray");
    path.is_file().then_some(path)
}

fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind ephemeral port");
    listener.local_addr().expect("local addr").port()
}

async fn wait_port(addr: SocketAddr) -> bool {
    // 30 s, not 5 s: a loaded machine can delay a Go process's startup for
    // seconds and the bound only guards against a hang (T371).
    for _ in 0..600 {
        if tokio::net::TcpStream::connect(addr).await.is_ok() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    false
}

async fn spawn_echo() -> SocketAddr {
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind echo backend");
    let addr = listener.local_addr().expect("echo addr");
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            if stream.write_all(&buf[..n]).await.is_err() {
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

/// A running Xray REALITY server, its TLS decoy and a TCP echo backend.
struct Lab {
    dir: PathBuf,
    reality: SocketAddr,
    /// REALITY + XHTTP inbound: REALITY TLS with the XHTTP sessions inside.
    reality_xhttp: SocketAddr,
    /// TLS + XHTTP stream-up inbound that only offers HTTP/1.1, which forces
    /// the upload path onto a second connection.
    tls_xhttp_stream_up: SocketAddr,
    backend: SocketAddr,
    public_key: [u8; 32],
    ca_cert: rustls::pki_types::CertificateDer<'static>,
    /// ML-DSA-65 public key of the server (`mldsa65Verify`), raw bytes.
    mldsa_verify: Vec<u8>,
    children: Vec<Child>,
}

impl Lab {
    /// Starts the lab; `None` only when the Xray binary is not available.
    async fn start() -> Option<Self> {
        let xray = xray_binary()?;
        let dir = std::env::temp_dir().join(format!(
            "svwin-reality-lab-{}-{}",
            std::process::id(),
            free_port()
        ));
        std::fs::create_dir_all(&dir).expect("lab directory");

        let reality_port = free_port();
        let xhttp_port = free_port();
        let tls_xhttp_port = free_port();
        let decoy_port = free_port();

        // X25519 keys from the same Xray build that the server runs.
        let output = Command::new(&xray)
            .arg("x25519")
            .output()
            .expect("xray x25519");
        let text = String::from_utf8_lossy(&output.stdout).to_string();
        let private_key = field(&text, "PrivateKey:");
        let public_b64 = field(&text, "Password (PublicKey):");
        let public_key: [u8; 32] = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(public_b64.trim_end_matches('='))
            .expect("x25519 public key")
            .try_into()
            .expect("32-byte x25519 public key");
        // ML-DSA-65 key pair from the same Xray build, so the server's extra
        // certificate signature can be checked against a real implementation.
        let output = Command::new(&xray)
            .arg("mldsa65")
            .output()
            .expect("xray mldsa65");
        let text = String::from_utf8_lossy(&output.stdout).to_string();
        let mldsa_seed = field(&text, "Seed:");
        let mldsa_verify = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(field(&text, "Verify:").trim_end_matches('='))
            .expect("mldsa65 verify key");

        // CA + decoy leaf certificate for the decoy TLS inbound.
        let ca_key = KeyPair::generate().expect("CA key");
        let mut ca_params = CertificateParams::new(Vec::new()).expect("CA params");
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "SvWin Test CA");
        ca_params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        let ca_cert = ca_params.self_signed(&ca_key).expect("CA certificate");
        let ca_cert_der = ca_cert.der().clone();
        let issuer = Issuer::new(ca_params, ca_key);

        let leaf_key = KeyPair::generate().expect("decoy key");
        // REALITY mimics the decoy's handshake record sizes; an ML-DSA-65
        // certificate is ~3.7 KiB, so the decoy certificate must be at least
        // that large or Xray's padding arithmetic goes negative.
        let mut names = vec![SNI.to_string()];
        for index in 0..250 {
            names.push(format!("decoy-{index}.{SNI}"));
        }
        let mut leaf_params = CertificateParams::new(names).expect("leaf params");
        leaf_params.distinguished_name.push(DnType::CommonName, SNI);
        leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        leaf_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        let leaf_cert = leaf_params
            .signed_by(&leaf_key, &issuer)
            .expect("decoy certificate");
        std::fs::write(dir.join("decoy.crt"), leaf_cert.pem()).expect("write decoy cert");
        write_private(dir.join("decoy.key"), leaf_key.serialize_pem());

        let backend = spawn_echo().await;

        let access_log = dir.join("decoy-access.log");
        let decoy_config = json!({
            "log": {"loglevel": "info", "access": access_log},
            "inbounds": [{
                "listen": "127.0.0.1", "port": decoy_port, "protocol": "socks",
                "settings": {"auth": "noauth", "udp": false},
                "streamSettings": {
                    "network": "raw", "security": "tls",
                    "tlsSettings": {
                        // The REALITY hello carries a placeholder hybrid share;
                        // the decoy must not try to use X25519MLKEM768.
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
        std::fs::write(
            dir.join("decoy.json"),
            serde_json::to_vec_pretty(&decoy_config).expect("decoy json"),
        )
        .expect("write decoy config");

        let server_config = json!({
            "log": {"loglevel": "debug", "error": dir.join("server.log"), "access": "none"},
            "inbounds": [
                {
                    "listen": "127.0.0.1", "port": reality_port, "protocol": "vless",
                    "settings": {
                        "clients": [{"id": uuid().to_string(), "flow": "xtls-rprx-vision"}],
                        "decryption": "none",
                    },
                    "streamSettings": {
                        "network": "raw", "security": "reality",
                        "realitySettings": {
                            "show": true,
                            "target": format!("127.0.0.1:{decoy_port}"),
                            "xver": 0,
                            "serverNames": [SNI],
                            "privateKey": private_key,
                            "shortIds": [SHORT_ID_HEX],
                            "maxTimeDiff": 60_000_000_000u64,
                            "mldsa65Seed": mldsa_seed,
                        },
                    },
                },
                {
                    // REALITY is the TLS layer; the XHTTP session runs inside
                    // it (Xray allows REALITY on RAW, XHTTP and gRPC).
                    "listen": "127.0.0.1", "port": xhttp_port, "protocol": "vless",
                    "settings": {
                        "clients": [{"id": uuid().to_string()}],
                        "decryption": "none",
                    },
                    "streamSettings": {
                        "network": "xhttp", "security": "reality",
                        "xhttpSettings": {"path": XHTTP_PATH, "mode": "stream-up"},
                        "realitySettings": {
                            "show": true,
                            "target": format!("127.0.0.1:{decoy_port}"),
                            "xver": 0,
                            "serverNames": [SNI],
                            "privateKey": private_key,
                            "shortIds": [SHORT_ID_HEX],
                            "maxTimeDiff": 60_000_000_000u64,
                            "mldsa65Seed": mldsa_seed,
                        },
                    },
                },
                {
                    // TLS that offers only HTTP/1.1, with XHTTP stream-up:
                    // the download GET and the upload POST must run on two
                    // connections inside the same TLS layer.
                    "listen": "127.0.0.1", "port": tls_xhttp_port, "protocol": "vless",
                    "settings": {
                        "clients": [{"id": uuid().to_string()}],
                        "decryption": "none",
                    },
                    "streamSettings": {
                        "network": "xhttp", "security": "tls",
                        "xhttpSettings": {"path": XHTTP_PATH, "mode": "stream-up"},
                        "tlsSettings": {
                            "alpn": ["http/1.1"],
                            "certificates": [{
                                "certificateFile": dir.join("decoy.crt"),
                                "keyFile": dir.join("decoy.key"),
                            }],
                        },
                    },
                },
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
        let decoy = Command::new(&xray)
            .env("GODEBUG", "tlsmlkem=0")
            .arg("run")
            .arg("-c")
            .arg(dir.join("decoy.json"))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn decoy xray");
        let server = Command::new(&xray)
            .arg("run")
            .arg("-c")
            .arg(dir.join("server.json"))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn reality xray");

        let lab = Self {
            dir,
            reality: SocketAddr::from((Ipv4Addr::LOCALHOST, reality_port)),
            reality_xhttp: SocketAddr::from((Ipv4Addr::LOCALHOST, xhttp_port)),
            tls_xhttp_stream_up: SocketAddr::from((Ipv4Addr::LOCALHOST, tls_xhttp_port)),
            backend,
            public_key,
            ca_cert: ca_cert_der,
            mldsa_verify,
            children: vec![decoy, server],
        };
        assert!(
            wait_port(lab.reality).await,
            "REALITY server did not start:\n{}",
            lab.server_log()
        );
        assert!(
            wait_port(lab.reality_xhttp).await,
            "REALITY+XHTTP server did not start:\n{}",
            lab.server_log()
        );
        assert!(
            wait_port(lab.tls_xhttp_stream_up).await,
            "TLS+XHTTP stream-up server did not start:\n{}",
            lab.server_log()
        );
        assert!(
            wait_port(SocketAddr::from((Ipv4Addr::LOCALHOST, decoy_port))).await,
            "decoy did not start"
        );
        Some(lab)
    }

    fn client_options(&self) -> RealityClientOptions {
        RealityClientOptions {
            server_name: SNI.to_string(),
            public_key: self.public_key,
            short_id: short_id(),
            fingerprint: Some("chrome".to_string()),
            spider_x: None,
            mldsa65_verify: None,
            max_time: Some(CONNECT_TIMEOUT),
            reality_timeout: None,
        }
    }

    fn client_options_with_mldsa(&self) -> RealityClientOptions {
        RealityClientOptions {
            mldsa65_verify: Some(self.mldsa_verify.clone()),
            ..self.client_options()
        }
    }

    fn decoy_access_log(&self) -> String {
        std::fs::read_to_string(self.dir.join("decoy-access.log")).unwrap_or_default()
    }

    fn server_log(&self) -> String {
        std::fs::read_to_string(self.dir.join("server.log")).unwrap_or_default()
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        for child in &mut self.children {
            let _ = child.kill();
            let _ = child.wait();
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Writes a file that contains key material with owner-only permissions.
fn write_private(path: PathBuf, contents: impl AsRef<[u8]>) {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::write(&path, contents).expect("write private file");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
        .expect("restrict private file");
}

fn field<'a>(text: &'a str, prefix: &str) -> &'a str {
    text.lines()
        .find_map(|line| line.strip_prefix(prefix))
        .map(str::trim)
        .expect("xray x25519 output field")
}

fn vless_outbound(lab: &Lab, options: RealityClientOptions) -> VlessOutbound {
    VlessOutbound::new_with_endpoint_security(
        endpoint(lab.reality),
        uuid(),
        Some(Flow::XtlsRprxVision),
        VlessSecurity::Reality(options),
        noop(),
    )
}

/// VLESS+REALITY with the XHTTP layer inside the REALITY TLS session.
fn vless_xhttp_outbound(lab: &Lab) -> VlessOutbound {
    VlessOutbound::new_with_endpoint_security(
        endpoint(lab.reality_xhttp),
        uuid(),
        None,
        VlessSecurity::Reality(lab.client_options()),
        noop(),
    )
    .with_transport(TransportKind::Xhttp(HttpOptions {
        host: None,
        path: XHTTP_PATH.to_string(),
        mode: XhttpMode::StreamUp,
        extra: XhttpExtra::default(),
    }))
}

fn target(lab: &Lab) -> Target {
    Target {
        address: VlessAddress::Ipv4(Ipv4Addr::LOCALHOST),
        port: lab.backend.port(),
    }
}

#[tokio::test]
#[ignore = "requires Xray; run with --ignored"]
async fn reality_xray_end_to_end_with_vision() {
    let _lab = LAB_LOCK.lock().await;
    // These tests are `#[ignore]`d for CI without Xray; when they are run
    // explicitly a missing binary must fail, not pass without a lab.
    let lab = Lab::start()
        .await
        .expect("Xray binary not found: set SVWIN_XRAY_BIN or install /opt/happ/bin/core/xray");
    let outbound = vless_outbound(&lab, lab.client_options());
    let mut stream = outbound
        .connect_to(&endpoint(lab.reality), target(&lab))
        .await
        .expect("REALITY connect");
    stream.write_all(b"ping").await.expect("write payload");
    let mut buf = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut buf))
        .await
        .expect("echo within the deadline")
        .expect("read echo");
    assert_eq!(&buf, b"ping");
    drop(stream);

    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        lab.decoy_access_log().trim().is_empty(),
        "decoy received a proxy request:\n{}",
        lab.decoy_access_log()
    );
    assert!(
        lab.server_log().contains(&format!(
            "received request for tcp:127.0.0.1:{}",
            lab.backend.port()
        )),
        "server did not route the VLESS request:\n{}",
        lab.server_log()
    );
}

/// Firefox and Safari ClientHello profiles complete the same REALITY + VLESS
/// path as Chrome against a real Xray server.
#[tokio::test]
#[ignore = "requires Xray; run with --ignored"]
async fn reality_xray_end_to_end_with_firefox_and_safari_fingerprints() {
    let _lab = LAB_LOCK.lock().await;
    // These tests are `#[ignore]`d for CI without Xray; when they are run
    // explicitly a missing binary must fail, not pass without a lab.
    let lab = Lab::start()
        .await
        .expect("Xray binary not found: set SVWIN_XRAY_BIN or install /opt/happ/bin/core/xray");
    for fingerprint in ["firefox", "safari"] {
        let mut options = lab.client_options();
        options.fingerprint = Some(fingerprint.to_string());
        let outbound = vless_outbound(&lab, options);
        let mut stream = outbound
            .connect_to(&endpoint(lab.reality), target(&lab))
            .await
            .unwrap_or_else(|err| panic!("{fingerprint}: {err:?}"));
        stream.write_all(b"ping").await.expect("write payload");
        let mut buf = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut buf))
            .await
            .expect("echo within the deadline")
            .expect("read echo");
        assert_eq!(&buf, b"ping", "{fingerprint}");
        drop(stream);
    }
}

/// The X25519-only fallback against the current Xray: REALITY `main` requires
/// the hybrid share during authentication, so the fallback is rejected as a
/// decoy, and the failed learned shape is reset to `Unknown`. Older servers
/// (the subscription test server) accept this hello; that check is manual
/// because such a server is not part of the lab.
#[tokio::test]
#[ignore = "requires Xray; run with --ignored"]
async fn reality_x25519_only_fallback_is_decoy_on_current_xray() {
    let _lab = LAB_LOCK.lock().await;
    // These tests are `#[ignore]`d for CI without Xray; when they are run
    // explicitly a missing binary must fail, not pass without a lab.
    let lab = Lab::start()
        .await
        .expect("Xray binary not found: set SVWIN_XRAY_BIN or install /opt/happ/bin/core/xray");
    let outbound = vless_outbound(&lab, lab.client_options());
    RealityShape::X25519Only.store(&outbound.reality_shape);
    let err = outbound
        .connect_with_roots(
            &endpoint(lab.reality),
            target(&lab),
            CONNECT_TIMEOUT,
            vec![lab.ca_cert.clone()],
        )
        .await
        .err()
        .expect("current Xray requires the hybrid share");
    assert!(
        matches!(err, OutboundError::RealityDecoy),
        "unexpected: {err:?}"
    );
    assert_eq!(
        RealityShape::load(&outbound.reality_shape),
        RealityShape::Unknown,
        "a failed learned shape must be forgotten"
    );
}

/// Plain TCP HTTP/1.1 backend: answers every complete request head with a
/// short body and keeps the connection open for the next request.
async fn spawn_http_backend() -> SocketAddr {
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind http backend");
    let addr = listener.local_addr().expect("http addr");
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut pending = Vec::new();
                let mut chunk = [0u8; 1024];
                loop {
                    let read = match stream.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(read) => read,
                    };
                    pending.extend_from_slice(&chunk[..read]);
                    while let Some(head_end) =
                        pending.windows(4).position(|window| window == b"\r\n\r\n")
                    {
                        let head: Vec<u8> = pending.drain(..head_end + 4).collect();
                        let path = head
                            .split(|byte| *byte == b' ')
                            .nth(1)
                            .map(|path| String::from_utf8_lossy(path).into_owned())
                            .unwrap_or_default();
                        let body = format!("ok:{path}");
                        let response = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{body}",
                            body.len()
                        );
                        if stream.write_all(response.as_bytes()).await.is_err() {
                            return;
                        }
                    }
                }
            });
        }
    });
    addr
}

/// Backend that waits for one byte, then pushes `payload` and keeps the
/// connection open (the caller closes it), so the tail is never cut by a
/// target FIN racing the downlink writer.
async fn spawn_firehose_backend(payload: Vec<u8>) -> SocketAddr {
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind firehose backend");
    let addr = listener.local_addr().expect("firehose addr");
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let payload = payload.clone();
            tokio::spawn(async move {
                let mut byte = [0u8; 1];
                if stream.read(&mut byte).await.is_err() {
                    return;
                }
                if stream.write_all(&payload).await.is_err() {
                    return;
                }
                // Hold the connection until the client goes away.
                let mut sink = [0u8; 1024];
                while let Ok(read) = stream.read(&mut sink).await {
                    if read == 0 {
                        return;
                    }
                }
            });
        }
    });
    addr
}

/// TLS 1.3 echo backend: the inner TLS ServerHello makes the Xray server
/// enable its XTLS direct-copy switch.
async fn spawn_tls_echo() -> (SocketAddr, rustls::pki_types::CertificateDer<'static>) {
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    use tokio_rustls::TlsAcceptor;

    let certified =
        rcgen::generate_simple_self_signed(vec!["inner.local".to_owned()]).expect("inner cert");
    let cert = certified.cert.der().clone();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        certified.signing_key.serialize_der(),
    ));
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    // Both versions: the stress test selects the inner version to tell the
    // direct-copy path (TLS 1.3 + XTLS) from the ordinary Vision one.
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .expect("inner TLS")
        .with_no_client_auth()
        .with_single_cert(vec![cert.clone()], key)
        .expect("inner certificate");
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind tls echo");
    let addr = listener.local_addr().expect("tls echo addr");
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut buf = [0u8; 4096];
                loop {
                    match tls.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(read) => {
                            if tls.write_all(&buf[..read]).await.is_err() {
                                return;
                            }
                        }
                    }
                }
            });
        }
    });
    (addr, cert)
}

fn tcp_target(addr: SocketAddr) -> Target {
    Target {
        address: VlessAddress::Ipv4(Ipv4Addr::LOCALHOST),
        port: addr.port(),
    }
}

/// One REALITY+Vision connection to `target`, as the tests use it.
async fn connect(lab: &Lab, target: Target) -> crate::outbound::BoxedStream {
    vless_outbound(lab, lab.client_options())
        .connect_to(&endpoint(lab.reality), target)
        .await
        .expect("REALITY connect")
}

async fn start_lab() -> Lab {
    Lab::start()
        .await
        .expect("Xray binary not found: set SVWIN_XRAY_BIN or install /opt/happ/bin/core/xray")
}

/// REALITY with the XHTTP layer inside the TLS session: the exact provider
/// shape (`network: xhttp`, `security: reality`) over a real Xray inbound.
#[tokio::test]
#[ignore = "requires Xray; run with --ignored"]
async fn reality_xray_xhttp_end_to_end() {
    let _lab = LAB_LOCK.lock().await;
    let lab = start_lab().await;
    let backend = lab.backend;
    let outbound = vless_xhttp_outbound(&lab);
    let mut stream = outbound
        .connect_to(&endpoint(lab.reality_xhttp), tcp_target(backend))
        .await
        .expect("REALITY+XHTTP connect");
    let payload = b"hello over reality/xhttp";
    stream.write_all(payload).await.expect("write");
    let mut echoed = vec![0u8; payload.len()];
    stream.read_exact(&mut echoed).await.expect("read echo");
    assert_eq!(echoed, payload);
    drop(stream);
}

/// Several VLESS sessions over REALITY+XHTTP share one h2 connection: each
/// session is new streams, not a new TCP/TLS handshake (T194).
#[tokio::test]
#[ignore = "requires Xray; run with --ignored"]
async fn reality_xray_xhttp_reuses_one_connection() {
    let _lab = LAB_LOCK.lock().await;
    let lab = start_lab().await;
    let backend = lab.backend;
    let outbound = vless_xhttp_outbound(&lab);
    for round in 0..3 {
        let mut stream = outbound
            .connect_to(&endpoint(lab.reality_xhttp), tcp_target(backend))
            .await
            .expect("REALITY+XHTTP connect");
        let payload = format!("reuse round {round}");
        stream.write_all(payload.as_bytes()).await.expect("write");
        let mut echoed = vec![0u8; payload.len()];
        stream.read_exact(&mut echoed).await.expect("read echo");
        assert_eq!(echoed, payload.as_bytes());
        drop(stream);
        let stats = outbound.xhttp_pool_stats();
        assert_eq!(
            stats.connections, 1,
            "round {round}: one shared h2 connection"
        );
        assert_eq!(
            stats.sessions, 0,
            "round {round}: the session slot is released"
        );
    }
}

/// XHTTP `stream-up` over HTTP/1.1: the download GET and the upload POST run
/// on two connections inside the same TLS layer, as Xray does.
#[tokio::test]
#[ignore = "requires Xray; run with --ignored"]
async fn xray_xhttp_stream_up_over_http1() {
    let _lab = LAB_LOCK.lock().await;
    let lab = start_lab().await;
    let backend = lab.backend;
    let outbound = VlessOutbound::new_with_endpoint_security(
        endpoint(lab.tls_xhttp_stream_up),
        uuid(),
        None,
        VlessSecurity::Tls(TlsClientOptions {
            server_name: Some(SNI.to_string()),
            alpn: vec![b"http/1.1".to_vec()],
            ..Default::default()
        }),
        noop(),
    )
    .with_transport(TransportKind::Xhttp(HttpOptions {
        host: None,
        path: XHTTP_PATH.to_string(),
        mode: XhttpMode::StreamUp,
        extra: XhttpExtra::default(),
    }));
    let mut stream = outbound
        .connect_with_roots(
            &endpoint(lab.tls_xhttp_stream_up),
            tcp_target(backend),
            CONNECT_TIMEOUT,
            vec![lab.ca_cert.clone()],
        )
        .await
        .expect("TLS+XHTTP stream-up connect");
    let payload = b"hello over tls/xhttp stream-up";
    stream.write_all(payload).await.expect("write");
    let mut echoed = vec![0u8; payload.len()];
    stream.read_exact(&mut echoed).await.expect("read echo");
    assert_eq!(echoed, payload);
    drop(stream);
}

/// HTTP/1.1 over the tunnel: two keep-alive requests on one VLESS flow.
#[tokio::test]
#[ignore = "requires Xray; run with --ignored"]
async fn reality_xray_http_echo() {
    let _lab = LAB_LOCK.lock().await;
    let lab = start_lab().await;
    let backend = spawn_http_backend().await;
    let mut stream = connect(&lab, tcp_target(backend)).await;
    for path in ["/first", "/second"] {
        let request =
            format!("GET {path} HTTP/1.1\r\nHost: backend\r\nConnection: keep-alive\r\n\r\n");
        stream
            .write_all(request.as_bytes())
            .await
            .expect("write request");
        let mut response = Vec::new();
        let mut buf = [0u8; 1024];
        while !response.windows(4).any(|window| window == b"\r\n\r\n") {
            let read = stream.read(&mut buf).await.expect("read response head");
            assert!(read > 0, "{path}: connection closed before the response");
            response.extend_from_slice(&buf[..read]);
        }
        let head_end = response
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .expect("response head")
            + 4;
        let text = String::from_utf8_lossy(&response[..head_end]).into_owned();
        assert!(text.starts_with("HTTP/1.1 200 OK"), "{path}: {text}");
        let expected = format!("ok:{path}");
        while response.len() < head_end + expected.len() {
            let read = stream.read(&mut buf).await.expect("read response body");
            assert!(read > 0, "{path}: connection closed before the body");
            response.extend_from_slice(&buf[..read]);
        }
        assert_eq!(
            &response[head_end..head_end + expected.len()],
            expected.as_bytes()
        );
    }
    drop(stream);
}

/// 100 concurrent VLESS+Vision+REALITY flows, each with an echo round trip.
#[tokio::test]
#[ignore = "requires Xray; run with --ignored"]
async fn reality_xray_100_parallel() {
    let _lab = LAB_LOCK.lock().await;
    let lab = start_lab().await;
    let backend = lab.backend;
    let mut tasks = tokio::task::JoinSet::new();
    for index in 0..100u32 {
        let reality = lab.reality;
        let public_key = lab.public_key;
        let short_id = short_id();
        tasks.spawn(async move {
            let options = RealityClientOptions {
                server_name: SNI.to_string(),
                public_key,
                short_id,
                fingerprint: Some("chrome".to_string()),
                spider_x: None,
                mldsa65_verify: None,
                max_time: Some(CONNECT_TIMEOUT),
                reality_timeout: None,
            };
            let outbound = VlessOutbound::new_with_endpoint_security(
                endpoint(reality),
                uuid(),
                Some(Flow::XtlsRprxVision),
                VlessSecurity::Reality(options),
                noop(),
            );
            let mut stream = outbound
                .connect_to(
                    &endpoint(reality),
                    Target {
                        address: VlessAddress::Ipv4(Ipv4Addr::LOCALHOST),
                        port: backend.port(),
                    },
                )
                .await?;
            let payload = format!("parallel-{index}").into_bytes();
            stream.write_all(&payload).await?;
            let mut echoed = vec![0u8; payload.len()];
            tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut echoed))
                .await
                .map_err(|_| {
                    OutboundError::Io(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "echo timed out",
                    ))
                })??;
            if echoed != payload {
                return Err(OutboundError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "echo mismatch",
                )));
            }
            Ok::<(), OutboundError>(())
        });
    }
    let mut passed = 0;
    let mut failures = Vec::new();
    while let Some(result) = tasks.join_next().await {
        match result.expect("task") {
            Ok(()) => passed += 1,
            Err(err) => failures.push(format!("{err:?}")),
        }
    }
    assert_eq!(passed, 100, "passed {passed}/100; failures: {failures:?}");
}

/// Half-close through VLESS + Vision + REALITY: the local write side ends but
/// the server must see the EOF (so the backend closes and the downlink ends)
/// and the response must still be readable in full afterwards.
#[tokio::test]
#[ignore = "requires Xray; run with --ignored"]
async fn reality_xray_half_close() {
    let _lab = LAB_LOCK.lock().await;
    let lab = start_lab().await;
    let backend = spawn_http_backend().await;
    let mut stream = connect(&lab, tcp_target(backend)).await;
    stream
        .write_all(b"GET /after-shutdown HTTP/1.1\r\nHost: backend\r\n\r\n")
        .await
        .expect("write request");
    stream.shutdown().await.expect("shutdown write side");
    // The HTTP backend answers and keeps the connection alive; only the
    // half-close forwarded through VLESS ends it, so `read_to_end` returning
    // proves both the EOF propagation and the complete late response.
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut response))
        .await
        .expect("downlink must end after the half-close")
        .expect("read response after shutdown");
    let text = String::from_utf8_lossy(&response);
    assert!(text.starts_with("HTTP/1.1 200 OK"), "{text}");
    assert!(text.ends_with("ok:/after-shutdown"), "{text}");
}

/// Slow reader: a 2 MiB firehose is drained 4 KiB at a time; nothing lost.
#[tokio::test]
#[ignore = "requires Xray; run with --ignored"]
async fn reality_xray_slow_reader() {
    let _lab = LAB_LOCK.lock().await;
    let lab = start_lab().await;
    let payload: Vec<u8> = (0..2 * 1024 * 1024u32)
        .map(|index| (index % 251) as u8)
        .collect();
    let backend = spawn_firehose_backend(payload.clone()).await;
    let mut stream = connect(&lab, tcp_target(backend)).await;
    stream.write_all(b"go").await.expect("trigger firehose");
    let mut received = Vec::with_capacity(payload.len());
    let mut buf = [0u8; 4096];
    while received.len() < payload.len() {
        let read = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut buf))
            .await
            .expect("slow reader must not stall")
            .expect("read firehose");
        assert!(
            read > 0,
            "firehose ended early after {} of {} bytes",
            received.len(),
            payload.len()
        );
        received.extend_from_slice(&buf[..read]);
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    assert_eq!(received, payload);
}

/// 10 MiB both ways at once through one Vision flow.
#[tokio::test]
#[ignore = "requires Xray; run with --ignored"]
async fn reality_xray_10mb() {
    let _lab = LAB_LOCK.lock().await;
    let lab = start_lab().await;
    let stream = connect(&lab, tcp_target(lab.backend)).await;
    let payload: Vec<u8> = (0..10 * 1024 * 1024u32)
        .map(|index| (index % 249) as u8)
        .collect();
    let expected = payload.clone();
    let (mut reader, mut writer) = tokio::io::split(stream);
    let written = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let written_in_task = Arc::clone(&written);
    let sender = tokio::spawn(async move {
        for chunk in payload.chunks(64 * 1024) {
            writer.write_all(chunk).await.expect("write chunk");
            written_in_task.fetch_add(chunk.len(), std::sync::atomic::Ordering::Relaxed);
        }
        writer.flush().await.expect("flush payload");
        // Keep the write half open: shutting it down would send a TLS
        // close_notify and the Xray server would drop the pending echo.
        std::future::pending::<()>().await;
    });
    let mut received = vec![0u8; expected.len()];
    let mut total = 0;
    while total < expected.len() {
        let rest = &mut received[total..];
        let read = tokio::time::timeout(Duration::from_secs(10), reader.read(rest))
            .await
            .unwrap_or_else(|_| {
                panic!(
                    "stalled: received {total} of {}, written {}",
                    expected.len(),
                    written.load(std::sync::atomic::Ordering::Relaxed)
                )
            })
            .expect("read 10 MiB");
        assert!(read > 0, "connection ended after {total} bytes");
        total += read;
    }
    sender.abort();
    assert_eq!(received, expected);
}

/// TLS inside the tunnel: the inner ServerHello makes Xray switch the
/// downlink to XTLS direct copy, which abandons the outer TLS record layer.
#[tokio::test]
#[ignore = "requires Xray; run with --ignored"]
async fn reality_xray_tls_in_tls() {
    use tokio_rustls::TlsConnector;

    let _lab = LAB_LOCK.lock().await;
    let lab = start_lab().await;
    let (backend, cert) = spawn_tls_echo().await;
    let stream = connect(&lab, tcp_target(backend)).await;

    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert).expect("inner root");
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("inner TLS 1.3")
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(config));
    let server_name =
        rustls::pki_types::ServerName::try_from("inner.local").expect("inner server name");
    let mut tls = tokio::time::timeout(
        Duration::from_secs(10),
        connector.connect(server_name, stream),
    )
    .await
    .expect("inner handshake within the deadline")
    .expect("inner TLS handshake");
    tls.write_all(b"ping").await.expect("write inner payload");
    let mut buf = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(10), tls.read_exact(&mut buf))
        .await
        .expect("inner echo within the deadline")
        .expect("read inner echo");
    assert_eq!(&buf, b"ping");
}

#[tokio::test]
#[ignore = "requires Xray; run with --ignored"]
async fn reality_wrong_public_key_returns_decoy() {
    let _lab = LAB_LOCK.lock().await;
    // These tests are `#[ignore]`d for CI without Xray; when they are run
    // explicitly a missing binary must fail, not pass without a lab.
    let lab = Lab::start()
        .await
        .expect("Xray binary not found: set SVWIN_XRAY_BIN or install /opt/happ/bin/core/xray");
    let mut options = lab.client_options();
    options.public_key = [0x42; 32];
    let outbound = vless_outbound(&lab, options);
    let err = outbound
        .connect_with_roots(
            &endpoint(lab.reality),
            target(&lab),
            CONNECT_TIMEOUT,
            vec![lab.ca_cert.clone()],
        )
        .await
        .err()
        .expect("a wrong public key must not authenticate");
    assert!(
        matches!(err, OutboundError::RealityDecoy),
        "unexpected: {err:?}"
    );
}

#[tokio::test]
#[ignore = "requires Xray; run with --ignored"]
async fn reality_wrong_short_id_returns_decoy() {
    let _lab = LAB_LOCK.lock().await;
    // These tests are `#[ignore]`d for CI without Xray; when they are run
    // explicitly a missing binary must fail, not pass without a lab.
    let lab = Lab::start()
        .await
        .expect("Xray binary not found: set SVWIN_XRAY_BIN or install /opt/happ/bin/core/xray");
    let mut options = lab.client_options();
    options.short_id = vec![0xff; 8];
    let outbound = vless_outbound(&lab, options);
    let err = outbound
        .connect_with_roots(
            &endpoint(lab.reality),
            target(&lab),
            CONNECT_TIMEOUT,
            vec![lab.ca_cert.clone()],
        )
        .await
        .err()
        .expect("a wrong short id must not authenticate");
    assert!(
        matches!(err, OutboundError::RealityDecoy),
        "unexpected: {err:?}"
    );
}

/// Byte tally of one stress round, shared with the counting wrapper below.
#[derive(Default)]
struct RoundTally {
    written: std::sync::atomic::AtomicUsize,
    read: std::sync::atomic::AtomicUsize,
}

/// Counts the inner-TLS bytes handed to / taken from the VLESS stream, so a
/// stalled round can say which direction stopped.
struct CountingStream<S> {
    inner: S,
    tally: Arc<RoundTally>,
}

impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for CountingStream<S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let polled = std::pin::Pin::new(&mut self.inner).poll_read(cx, buf);
        if let std::task::Poll::Ready(Ok(())) = &polled {
            self.tally
                .read
                .fetch_add(buf.filled().len() - before, Ordering::Relaxed);
        }
        polled
    }
}

impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for CountingStream<S> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let polled = std::pin::Pin::new(&mut self.inner).poll_write(cx, buf);
        if let std::task::Poll::Ready(Ok(n)) = &polled {
            self.tally.written.fetch_add(*n, Ordering::Relaxed);
        }
        polled
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Opens the same Vision session by hand with the uplink raw switch disabled:
/// the downlink splice stays active, the uplink keeps using the outer TLS.
/// Discriminates the uplink half of the direct-copy path from the downlink.
async fn connect_without_raw_uplink(lab: &Lab, target: Target) -> crate::outbound::BoxedStream {
    use svwin_proto::vless::VlessCommand;

    let outbound = vless_outbound(lab, lab.client_options());
    let endpoint = endpoint(lab.reality);
    let (stream, splice, _) = outbound
        .connect_stream(&endpoint, super::Trust::Platform)
        .await
        .expect("reality connect");
    let id = uuid();
    let prefix = super::encoding::RequestPrefix::new(id, Some(Flow::XtlsRprxVision));
    let header = super::encoding::encode_with_prefix_inline(&prefix, &target, VlessCommand::Tcp)
        .expect("request header");
    let response = super::VlessResponse::new(stream, Some(super::vision::VisionUnpadder::new(id)))
        .with_header(header)
        .with_padder(Some(
            super::vision::VisionPadder::new(id).with_raw_uplink(false),
        ))
        .with_splice(splice);
    Box::new(response)
}

/// Stress: TLS-in-TLS connections with 256 KiB payloads through
/// REALITY+Vision.
///
/// A large outer TLS record used to be handed to rustls in pieces without
/// tracking where the record ended: the remainder was re-read as a record
/// header and the raw inner-TLS bytes that follow the Vision direct-copy
/// command were fed into the outer TLS parser. The inner TLS stream then lost
/// or could not decrypt records (~2-7 % of rounds under CPU load; 0 after the
/// boundary tracking in `RealityStream`). This test is the end-to-end guard.
#[tokio::test]
#[ignore = "requires Xray; run with --ignored"]
async fn reality_xray_tls_in_tls_stress() {
    use tokio_rustls::TlsConnector;

    let _lab = LAB_LOCK.lock().await;
    let lab = start_lab().await;
    let (backend, cert) = spawn_tls_echo().await;
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert).expect("inner root");
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    // `SVWIN_INNER_TLS=12` pins the inner session to TLS 1.2: the Vision padder
    // then never enables XTLS, so the same stress runs the ordinary padded path
    // instead of the direct-copy switch (a discriminator).
    let versions: &[&rustls::SupportedProtocolVersion] =
        match std::env::var("SVWIN_INNER_TLS").as_deref() {
            Ok("12") => &[&rustls::version::TLS12],
            _ => &[&rustls::version::TLS13],
        };
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .expect("inner TLS")
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(config));
    let outbound = vless_outbound(&lab, lab.client_options());
    let payload: Vec<u8> = (0..256 * 1024).map(|index| (index % 251) as u8).collect();
    let mut failures = Vec::new();
    // The full run is long on a loaded host; a smaller count still exercises
    // the same per-connection path when the machine cannot afford 1000.
    let rounds: usize = std::env::var("SVWIN_TLS_IN_TLS_ROUNDS")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(1000);
    let started = std::time::Instant::now();
    for round in 0..rounds {
        // Which step was running when the round hit its deadline: a bare
        // "round timeout" cannot tell a stalled read from a stalled write.
        let mut stage = "connect";
        let tally = Arc::new(RoundTally::default());
        let round_tally = Arc::clone(&tally);
        let outcome = tokio::time::timeout(Duration::from_secs(20), async {
            // `SVWIN_UPLINK_RAW=off`: keep the downlink splice but never switch
            // the uplink to raw copy (discriminator for the rare stall).
            let stream = if std::env::var("SVWIN_UPLINK_RAW").as_deref() == Ok("off") {
                connect_without_raw_uplink(&lab, tcp_target(backend)).await
            } else {
                outbound
                    .connect_to(&endpoint(lab.reality), tcp_target(backend))
                    .await
                    .map_err(|error| format!("connect: {error}"))?
            };
            stage = "inner-handshake";
            let server_name =
                rustls::pki_types::ServerName::try_from("inner.local").expect("server name");
            let mut tls = connector
                .connect(
                    server_name,
                    CountingStream {
                        inner: stream,
                        tally: round_tally,
                    },
                )
                .await
                .map_err(|error| format!("inner handshake: {error}"))?;
            stage = "inner-write";
            tls.write_all(&payload)
                .await
                .map_err(|error| format!("inner write: {error}"))?;
            // Flush before the read-only phase. `write_all` only guarantees the
            // inner TLS *accepted* the plaintext: with the raw-uplink direct
            // copy there is real socket backpressure, so tokio-rustls may keep
            // the last 16 KiB record in its send buffer and return Ready. The
            // read path cannot flush records held above the VLESS stream, so
            // without this flush the peer never receives them and the echo
            // wait deadlocks (T535: reproduced 18/1000 before, 0/1000 after;
            // the Xray server was parked reading the uplink, all kernel queues
            // empty, and the inner TLS reported `wants_write()` right at the
            // stall).
            tls.flush()
                .await
                .map_err(|error| format!("inner flush: {error}"))?;
            stage = "inner-read";
            let mut echoed = vec![0u8; payload.len()];
            tls.read_exact(&mut echoed)
                .await
                .map_err(|error| format!("inner read: {error}"))?;
            Ok(())
        })
        .await;
        let result: Result<(), String> = match outcome {
            Ok(result) => result,
            Err(_) => Err(format!(
                "round timeout in {stage} (inner bytes written {}, read {})",
                tally.written.load(Ordering::Relaxed),
                tally.read.load(Ordering::Relaxed)
            )),
        };
        if let Err(error) = result {
            if failures.is_empty() {
                // First failure only: the Xray side of the stalled round, so a
                // server-side stall can be told from a client-side one.
                let log = lab.server_log();
                let tail = &log[log.len().saturating_sub(4000)..];
                eprintln!("first failure #{round} ({error}); xray server log tail:\n{tail}");
            }
            failures.push(format!("#{round}: {error}"));
        }
        if (round + 1) % 100 == 0 {
            eprintln!(
                "tls-in-tls: {}/{} rounds, {} failed, {:?} elapsed",
                round + 1,
                rounds,
                failures.len(),
                started.elapsed()
            );
        }
    }
    assert!(
        failures.is_empty(),
        "{}/{} failed ({:?}):\n{}",
        failures.len(),
        rounds,
        started.elapsed(),
        failures.join("\n")
    );
}
/// ML-DSA-65: with `mldsa65Seed` on the server and `mldsa65Verify` on the
/// client, the extra post-quantum signature over the hello transcript is
/// checked and the REALITY session still carries traffic.
#[tokio::test]
#[ignore = "requires Xray; run with --ignored"]
async fn reality_xray_mldsa65_end_to_end() {
    let _lab = LAB_LOCK.lock().await;
    let lab = start_lab().await;
    let outbound = vless_outbound(&lab, lab.client_options_with_mldsa());
    let mut stream = outbound
        .connect_to(&endpoint(lab.reality), target(&lab))
        .await
        .expect("REALITY connect with ML-DSA-65");
    stream.write_all(b"pq").await.expect("write payload");
    let mut buf = [0u8; 2];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut buf))
        .await
        .expect("echo within the deadline")
        .expect("read echo");
    assert_eq!(&buf, b"pq");
}

/// A wrong ML-DSA-65 key must not authenticate the certificate; it is not a
/// valid WebPKI chain either, so the connection fails instead of falling back
/// to a REALITY session.
#[tokio::test]
#[ignore = "requires Xray; run with --ignored"]
async fn reality_xray_mldsa65_wrong_key_is_rejected() {
    let _lab = LAB_LOCK.lock().await;
    let lab = start_lab().await;
    let mut options = lab.client_options();
    options.mldsa65_verify = Some(vec![0x42; 1952]);
    let outbound = vless_outbound(&lab, options);
    let err = outbound
        .connect_with_roots(
            &endpoint(lab.reality),
            target(&lab),
            CONNECT_TIMEOUT,
            vec![lab.ca_cert.clone()],
        )
        .await
        .err()
        .expect("a wrong ML-DSA-65 key must not authenticate");
    // The failed ML-DSA check falls through to the decoy path (the retry
    // hello is not authenticated), or to an untrusted-certificate error.
    assert!(
        matches!(err, OutboundError::RealityDecoy | OutboundError::Tls(_)),
        "unexpected: {err:?}"
    );
}

/// Every shaped fingerprint completes `SVWIN_INTEROP_CONNECTIONS` (default
/// 100) REALITY + Vision + TLS-in-TLS connections against Xray.
#[tokio::test]
#[ignore = "requires Xray; run with --ignored"]
async fn reality_xray_fingerprint_matrix() {
    use tokio_rustls::TlsConnector;

    let _lab = LAB_LOCK.lock().await;
    let lab = start_lab().await;
    let (backend, cert) = spawn_tls_echo().await;
    let count: usize = std::env::var("SVWIN_INTEROP_CONNECTIONS")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(100);
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert).expect("inner root");
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let inner_config = Arc::new(
        rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("inner TLS 1.3")
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );
    let connector = TlsConnector::from(inner_config);
    let server_name =
        rustls::pki_types::ServerName::try_from("inner.local").expect("inner server name");

    for fingerprint in [
        "chrome",
        "firefox",
        "safari",
        "ios",
        "android",
        "edge",
        "360",
        "qq",
        "random",
        "randomized",
    ] {
        let mut failures = Vec::new();
        for index in 0..count {
            let options = RealityClientOptions {
                server_name: SNI.to_string(),
                public_key: lab.public_key,
                short_id: short_id(),
                fingerprint: Some(fingerprint.to_string()),
                spider_x: None,
                mldsa65_verify: None,
                max_time: Some(CONNECT_TIMEOUT),
                reality_timeout: None,
            };
            let outbound = vless_outbound(&lab, options);
            let attempt = async {
                let stream = outbound
                    .connect_to(&endpoint(lab.reality), tcp_target(backend))
                    .await?;
                let mut tls = connector
                    .connect(server_name.clone(), stream)
                    .await
                    .map_err(|err| OutboundError::Io(std::io::Error::other(err.to_string())))?;
                tls.write_all(b"ping").await?;
                let mut buf = [0u8; 4];
                tls.read_exact(&mut buf).await?;
                if buf != *b"ping" {
                    return Err(OutboundError::Io(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "inner echo mismatch",
                    )));
                }
                Ok::<(), OutboundError>(())
            };
            if let Err(err) = tokio::time::timeout(Duration::from_secs(15), attempt)
                .await
                .unwrap_or_else(|_| {
                    Err(OutboundError::Io(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "connection timed out",
                    )))
                })
            {
                failures.push(format!("#{index}: {err:?}"));
            }
        }
        assert!(
            failures.is_empty(),
            "{fingerprint}: {}/{} failed: {failures:?}",
            failures.len(),
            count
        );
    }
}
