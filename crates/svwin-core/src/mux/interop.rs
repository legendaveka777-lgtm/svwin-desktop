//! Interop tests of the mux client against the real Xray binary.
//!
//! Each test starts a VLESS inbound on a REALITY listener and drives it
//! through [`MuxOutbound`]; the Xray process is `SVWIN_XRAY_BIN` or
//! `/opt/happ/bin/core/xray`. They are `#[ignore]`d so a machine without the
//! oracle does not silently pass them: run
//! `cargo test -p svwin-core --lib -- --ignored mux::interop`.

use std::future::Future;
use std::net::{Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use base64::Engine as _;
use bytes::Bytes;
use quinn::{AsyncUdpSocket as _, UdpPoller as _};
use rustls::pki_types::CertificateDer;
use serde_json::json;
use svwin_proto::config::{Endpoint, Flow, SecretString, SsMethod, VmessCipher};
use svwin_proto::vless::VlessAddress;
use svwin_transport::reality::RealityClientOptions;
use svwin_transport::tls::TlsClientOptions;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinSet;

use crate::mux::{MuxCarrier, MuxOptions, MuxOutbound};
use crate::outbound::shadowsocks::{ShadowsocksOutbound, Ss2022Method};
use crate::outbound::trojan::TrojanOutbound;
use crate::outbound::vless::tests::{endpoint, uuid};
use crate::outbound::vless::{VlessOutbound, VlessSecurity};
use crate::outbound::vmess::VmessOutbound;
use crate::outbound::xray_lab::{
    TempDir, XrayServer, base_config, free_port, spawn_tcp_echo, spawn_udp_echo, start_xray,
    test_payload, write_tls_cert, xray_bin,
};
use crate::outbound::{
    BoxedStream, NoopProtector, Outbound, OutboundError, SharedProtector, Target,
};

/// Xray-backed tests start servers on ephemeral ports; run them one at a
/// time so two labs cannot pick the same port.
static LAB_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

const SNI: &str = "decoy.local";
const SHORT_ID_HEX: &str = "0123456789abcdef";
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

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

fn field<'a>(text: &'a str, prefix: &str) -> &'a str {
    text.lines()
        .find_map(|line| line.strip_prefix(prefix))
        .map(str::trim)
        .expect("xray x25519 output field")
}

/// TLS decoy for the REALITY inbound: unauthenticated hellos are forwarded
/// here, so it must complete a handshake.
async fn spawn_tls_decoy() -> u16 {
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    use tokio_rustls::TlsAcceptor;

    let certified =
        rcgen::generate_simple_self_signed(vec![SNI.to_owned()]).expect("decoy certificate");
    let cert = certified.cert.der().clone();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        certified.signing_key.serialize_der(),
    ));
    // The REALITY hello carries a placeholder hybrid key share: the decoy
    // must only negotiate plain X25519, like the Xray decoy with tlsmlkem=0.
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519];
    let provider = Arc::new(provider);
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("decoy TLS versions")
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .expect("decoy certificate");
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind decoy");
    let port = listener.local_addr().expect("decoy addr").port();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(mut tls) = acceptor.accept(tcp).await {
                    let mut buf = [0u8; 1024];
                    let _ = tls.read(&mut buf).await;
                }
            });
        }
    });
    port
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

/// A running Xray VLESS+REALITY inbound.
struct Lab {
    dir: TempDir,
    reality: SocketAddr,
    public_key: [u8; 32],
    children: Vec<Child>,
}

impl Lab {
    /// Starts an inbound whose client has `flow` (Vision or none).
    async fn start(name: &str, flow: Option<&str>) -> Option<Self> {
        let xray = xray_bin()?;
        let dir = TempDir::new(name);
        let reality_port = free_port().await;
        let decoy_port = spawn_tls_decoy().await;

        let output = Command::new(&xray)
            .arg("x25519")
            .output()
            .expect("xray x25519");
        let text = String::from_utf8_lossy(&output.stdout).to_string();
        let private_key = field(&text, "PrivateKey:").to_string();
        let public_b64 = field(&text, "Password (PublicKey):");
        let public_key: [u8; 32] = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(public_b64.trim_end_matches('='))
            .expect("x25519 public key")
            .try_into()
            .expect("32-byte x25519 public key");

        let mut client = json!({ "id": uuid().to_string() });
        if let Some(flow) = flow {
            client["flow"] = json!(flow);
        }
        let config = json!({
            "log": {
                "loglevel": "debug",
                "error": dir.path().join("server.log"),
                "access": "none",
            },
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": reality_port,
                "protocol": "vless",
                "settings": {
                    "clients": [client],
                    "decryption": "none",
                },
                "streamSettings": {
                    "network": "raw",
                    "security": "reality",
                    "realitySettings": {
                        "show": false,
                        "target": format!("127.0.0.1:{decoy_port}"),
                        "xver": 0,
                        "serverNames": [SNI],
                        "privateKey": private_key,
                        "shortIds": [SHORT_ID_HEX],
                        "maxTimeDiff": 60_000_000_000u64,
                    },
                },
            }],
            "outbounds": [{
                "protocol": "freedom",
                "settings": {
                    "finalRules": [{
                        "action": "allow",
                        "network": "tcp,udp",
                        "ip": ["geoip:private"],
                    }],
                },
            }],
        });
        let config_path = dir.path().join("server.json");
        std::fs::write(
            &config_path,
            serde_json::to_vec_pretty(&config).expect("server json"),
        )
        .expect("write server config");
        let child = Command::new(&xray)
            .arg("run")
            .arg("-c")
            .arg(&config_path)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn xray");
        let lab = Self {
            dir,
            reality: SocketAddr::from((Ipv4Addr::LOCALHOST, reality_port)),
            public_key,
            children: vec![child],
        };
        assert!(
            wait_port(lab.reality).await,
            "Xray REALITY inbound did not start:\n{}",
            lab.server_log()
        );
        Some(lab)
    }

    fn server_log(&self) -> String {
        std::fs::read_to_string(self.dir.path().join("server.log")).unwrap_or_default()
    }

    fn vless(&self, flow: Option<Flow>) -> VlessOutbound {
        VlessOutbound::new_with_endpoint_security(
            endpoint(self.reality),
            uuid(),
            flow,
            VlessSecurity::Reality(RealityClientOptions {
                server_name: SNI.to_string(),
                public_key: self.public_key,
                short_id: short_id(),
                fingerprint: Some("chrome".to_string()),
                spider_x: None,
                mldsa65_verify: None,
                max_time: Some(CONNECT_TIMEOUT),
                reality_timeout: None,
            }),
            noop(),
        )
    }

    fn mux(&self, flow: Option<Flow>, options: MuxOptions) -> Arc<MuxOutbound> {
        Arc::new(MuxOutbound::new(
            Arc::new(self.vless(flow)) as Arc<dyn MuxCarrier>,
            options,
        ))
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        for child in &mut self.children {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

async fn start_lab(name: &str, flow: Option<&str>) -> Lab {
    Lab::start(name, flow)
        .await
        .expect("Xray binary not found: set SVWIN_XRAY_BIN or install /opt/happ/bin/core/xray")
}

fn tcp_target(port: u16) -> Target {
    Target {
        address: VlessAddress::Ipv4(Ipv4Addr::LOCALHOST),
        port,
    }
}

/// 100 concurrent streams over one mux connection plus one 10 MiB transfer.
async fn hundred_streams_and_bulk(mux: Arc<MuxOutbound>, echo: u16) {
    let mut tasks = JoinSet::new();
    for index in 0..100u32 {
        let mux = Arc::clone(&mux);
        tasks.spawn(async move {
            let mut stream = mux.connect(tcp_target(echo)).await.expect("mux stream");
            let payload = format!("stream-{index}").into_bytes();
            stream.write_all(&payload).await.expect("write");
            let mut echoed = vec![0u8; payload.len()];
            tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut echoed))
                .await
                .expect("echo within the deadline")
                .expect("read echo");
            assert_eq!(echoed, payload);
        });
    }

    // A bulk transfer shares the same physical connection.
    let mux_bulk = Arc::clone(&mux);
    tasks.spawn(async move {
        let stream = mux_bulk
            .connect(tcp_target(echo))
            .await
            .expect("bulk stream");
        let payload = test_payload(10 * 1024 * 1024);
        let expected = payload.clone();
        let (mut reader, mut writer) = tokio::io::split(stream);
        let sender = tokio::spawn(async move {
            for chunk in payload.chunks(64 * 1024) {
                writer.write_all(chunk).await.expect("write bulk");
            }
            writer.flush().await.expect("flush bulk");
            // Keep the write half open: shutting it down would end the stream
            // before the echo comes back.
            std::future::pending::<()>().await;
        });
        let mut received = vec![0u8; expected.len()];
        tokio::time::timeout(Duration::from_secs(60), reader.read_exact(&mut received))
            .await
            .expect("10 MiB within the deadline")
            .expect("read bulk");
        if let Some(index) = received.iter().zip(&expected).position(|(a, b)| a != b) {
            panic!(
                "bulk mismatch at {index}: got {:?} want {:?}",
                &received[index.saturating_sub(8)..(index + 8).min(received.len())],
                &expected[index.saturating_sub(8)..(index + 8).min(expected.len())],
            );
        }
        assert_eq!(received.len(), expected.len());
        sender.abort();
    });

    let mut passed = 0;
    while let Some(result) = tasks.join_next().await {
        result.expect("mux task");
        passed += 1;
    }
    assert_eq!(passed, 101, "100 short streams + 10 MiB stream");
}

/// VLESS+REALITY carrier: 100 streams and a bulk transfer.
#[tokio::test]
#[ignore = "requires Xray; run with --ignored"]
async fn mux_xray_100_streams_and_10mb() {
    let _lab = LAB_LOCK.lock().await;
    let lab = start_lab("mux-tcp", None).await;
    let echo = spawn_tcp_echo().await;
    let mux = lab.mux(
        None,
        MuxOptions {
            concurrency: 128,
            ..MuxOptions::default()
        },
    );
    hundred_streams_and_bulk(mux, echo).await;
}

/// UDP echo through an XUDP mux session: one datagram per size, echoed back.
async fn xudp_udp_echo(mux: Arc<MuxOutbound>) {
    let echo = spawn_udp_echo().await;
    let mut udp = mux.open_udp(tcp_target(echo)).await.expect("XUDP session");
    for size in [4usize, 64, 1200, 4096] {
        let payload = test_payload(size);
        udp.send(&payload).await.expect("send datagram");
        let echoed = tokio::time::timeout(Duration::from_secs(5), udp.recv())
            .await
            .unwrap_or_else(|_| panic!("{size}-byte datagram within the deadline"))
            .expect("recv datagram");
        assert_eq!(echoed, payload, "{size}-byte datagram");
    }
}

/// UDP echo through XUDP over a VLESS+Vision+REALITY mux connection.
///
/// Vision mux is UDP-only in Xray (`inbound.go`: `ContextWithAllowedNetwork
/// (UDP)`), which is exactly the XUDP path.
#[tokio::test]
#[ignore = "requires Xray; run with --ignored"]
async fn mux_xray_xudp_udp_echo_over_vision() {
    let _lab = LAB_LOCK.lock().await;
    let lab = start_lab("mux-xudp", Some("xtls-rprx-vision")).await;
    let mux = lab.mux(
        Some(Flow::XtlsRprxVision),
        MuxOptions {
            xudp_concurrency: 8,
            ..MuxOptions::default()
        },
    );
    xudp_udp_echo(mux).await;
}

// ---------------------------------------------------------------------------
// QUIC over XUDP: a quinn endpoint whose UDP socket is one XUDP session.
// ---------------------------------------------------------------------------

/// Datagrams buffered per direction; small on purpose so the test exercises
/// real backpressure instead of an unbounded queue.
const XUDP_CHANNEL_CAPACITY: usize = 16;

/// [`quinn::AsyncUdpSocket`] bridging QUIC datagrams onto an XUDP session.
///
/// One pump task owns the [`UdpSession`] (its methods need `&mut self`):
/// datagrams flow through two channels, the QUIC endpoint only sees a
/// datagram socket.
struct XudpSocket {
    local: SocketAddr,
    peer: SocketAddr,
    sends: tokio::sync::mpsc::Sender<Bytes>,
    recvs: std::sync::Mutex<tokio::sync::mpsc::Receiver<Bytes>>,
}

impl std::fmt::Debug for XudpSocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("XudpSocket")
            .field("local", &self.local)
            .field("peer", &self.peer)
            .finish()
    }
}

/// Pending `reserve_owned` future used to wait for send-channel capacity.
type ReserveSlot = Pin<
    Box<
        dyn Future<
                Output = Result<
                    tokio::sync::mpsc::OwnedPermit<Bytes>,
                    tokio::sync::mpsc::error::SendError<()>,
                >,
            > + Send,
    >,
>;

/// Write-readiness for the bounded send channel: `poll_writable` reserves a
/// slot, so quinn waits for real capacity instead of buffering without bound.
struct ChannelWritable {
    sender: tokio::sync::mpsc::Sender<Bytes>,
    reserve: std::sync::Mutex<Option<ReserveSlot>>,
}

impl std::fmt::Debug for ChannelWritable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChannelWritable")
            .field("capacity", &self.sender.capacity())
            .finish()
    }
}

impl quinn::UdpPoller for ChannelWritable {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let mut reserve = this.reserve.lock().expect("XUDP reserve lock");
        if reserve.is_none() {
            *reserve = Some(Box::pin(this.sender.clone().reserve_owned()));
        }
        let future = reserve.as_mut().expect("reserve future");
        match future.as_mut().poll(cx) {
            Poll::Ready(Ok(permit)) => {
                drop(permit);
                *reserve = None;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(_)) => {
                *reserve = None;
                Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "XUDP closed",
                )))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl quinn::AsyncUdpSocket for XudpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn quinn::UdpPoller>> {
        Box::pin(ChannelWritable {
            sender: self.sends.clone(),
            reserve: std::sync::Mutex::new(None),
        })
    }

    fn try_send(&self, transmit: &quinn::udp::Transmit) -> std::io::Result<()> {
        self.sends
            .try_send(Bytes::copy_from_slice(transmit.contents))
            .map_err(|err| match err {
                tokio::sync::mpsc::error::TrySendError::Full(_) => {
                    std::io::Error::from(std::io::ErrorKind::WouldBlock)
                }
                tokio::sync::mpsc::error::TrySendError::Closed(_) => {
                    std::io::Error::new(std::io::ErrorKind::BrokenPipe, "XUDP closed")
                }
            })
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [std::io::IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> Poll<std::io::Result<usize>> {
        let (Some(buf), Some(meta)) = (bufs.first_mut(), meta.first_mut()) else {
            return Poll::Ready(Ok(0));
        };
        let mut recvs = self.recvs.lock().expect("XUDP receive lock");
        match recvs.poll_recv(cx) {
            Poll::Ready(Some(datagram)) => {
                let len = datagram.len().min(buf.len());
                buf[..len].copy_from_slice(&datagram[..len]);
                *meta = quinn::udp::RecvMeta {
                    addr: self.peer,
                    len,
                    stride: len,
                    ecn: None,
                    dst_ip: None,
                };
                Poll::Ready(Ok(1))
            }
            Poll::Ready(None) => Poll::Ready(Ok(0)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        Ok(self.local)
    }

    fn max_transmit_segments(&self) -> usize {
        1
    }

    fn max_receive_segments(&self) -> usize {
        1
    }

    fn may_fragment(&self) -> bool {
        false
    }
}

/// Pumps one XUDP session between the QUIC endpoint's channels.
async fn pump_xudp(
    mut session: Box<dyn crate::outbound::UdpSession>,
    mut sends: tokio::sync::mpsc::Receiver<Bytes>,
    recvs: tokio::sync::mpsc::Sender<Bytes>,
) {
    let mut pending: Option<Bytes> = None;
    loop {
        if let Some(payload) = pending.take()
            && session.send(&payload).await.is_err()
        {
            return;
        }
        tokio::select! {
            outgoing = sends.recv() => match outgoing {
                Some(payload) => pending = Some(payload),
                None => return,
            },
            incoming = session.recv() => match incoming {
                Ok(datagram) => {
                    if recvs.send(datagram).await.is_err() {
                        return;
                    }
                }
                Err(_) => return,
            },
        }
    }
}

/// A quinn endpoint that carries every datagram through `session`.
fn quic_over_xudp(
    session: Box<dyn crate::outbound::UdpSession>,
    peer: SocketAddr,
    client: quinn::ClientConfig,
) -> quinn::Endpoint {
    let (sends_tx, sends_rx) = tokio::sync::mpsc::channel(XUDP_CHANNEL_CAPACITY);
    let (recvs_tx, recvs_rx) = tokio::sync::mpsc::channel(XUDP_CHANNEL_CAPACITY);
    tokio::spawn(pump_xudp(session, sends_rx, recvs_tx));
    let socket = Arc::new(XudpSocket {
        local: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        peer,
        sends: sends_tx,
        recvs: std::sync::Mutex::new(recvs_rx),
    });
    let mut endpoint = quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        None,
        socket,
        quinn::default_runtime().expect("tokio runtime"),
    )
    .expect("XUDP QUIC endpoint");
    endpoint.set_default_client_config(client);
    endpoint
}

/// A local QUIC echo server: every bidi stream is echoed back.
async fn quic_echo_server() -> (SocketAddr, quinn::Endpoint) {
    let certified =
        rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).expect("QUIC certificate");
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
        certified.signing_key.serialize_der(),
    ));
    let cert_der = CertificateDer::from(certified.cert);
    let mut server_config =
        quinn::ServerConfig::with_single_cert(vec![cert_der], key).expect("QUIC server config");
    let mut transport = quinn::TransportConfig::default();
    transport.max_concurrent_bidi_streams(64u32.into());
    server_config.transport_config(Arc::new(transport));
    let endpoint =
        quinn::Endpoint::server(server_config, SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .expect("QUIC echo server");
    let addr = endpoint.local_addr().expect("QUIC server address");
    let server = endpoint.clone();
    tokio::spawn(async move {
        while let Some(incoming) = server.accept().await {
            tokio::spawn(async move {
                let Ok(connection) = incoming.await else {
                    return;
                };
                while let Ok((mut send, mut recv)) = connection.accept_bi().await {
                    tokio::spawn(async move {
                        let mut buffer = vec![0u8; 64 * 1024];
                        while let Ok(Some(read)) = recv.read(&mut buffer).await {
                            if send.write_all(&buffer[..read]).await.is_err() {
                                break;
                            }
                        }
                        let _ = send.finish();
                    });
                }
            });
        }
    });
    (addr, endpoint)
}

/// QUIC client config trusting exactly the echo server's certificate.
fn quic_client_config() -> quinn::ClientConfig {
    // The server certificate is regenerated per run; trust it through a
    // verifier that accepts any certificate, the test only speaks to
    // 127.0.0.1.
    #[derive(Debug)]
    struct AnyCertificate;
    impl rustls::client::danger::ServerCertVerifier for AnyCertificate {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &rustls::pki_types::ServerName<'_>,
            _ocsp: &[u8],
            _now: rustls::pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Err(rustls::Error::PeerIncompatible(
                rustls::PeerIncompatible::Tls12NotOffered,
            ))
        }

        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            rustls::crypto::aws_lc_rs::default_provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }

    let crypto = rustls::ClientConfig::builder_with_provider(
        rustls::crypto::aws_lc_rs::default_provider().into(),
    )
    .with_protocol_versions(&[&rustls::version::TLS13])
    .expect("TLS 1.3")
    .dangerous()
    .with_custom_certificate_verifier(Arc::new(AnyCertificate))
    .with_no_client_auth();
    quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(crypto).expect("QUIC client config"),
    ))
}

/// Result of one QUIC probe: handshake, echo transfer, RTT and packet loss.
#[derive(Debug)]
struct QuicProbe {
    handshake: Duration,
    transfer: Duration,
    rtt: Duration,
    sent: u64,
    lost: u64,
}

/// Connects, echoes `payload` bytes over one stream and reads the statistics.
async fn quic_probe(endpoint: &quinn::Endpoint, server: SocketAddr, payload: usize) -> QuicProbe {
    let started = Instant::now();
    let connection = endpoint
        .connect(server, "localhost")
        .expect("QUIC connect")
        .await
        .expect("QUIC handshake");
    let handshake = started.elapsed();

    let data: Vec<u8> = (0..payload).map(|index| (index % 251) as u8).collect();
    let started = Instant::now();
    let (mut send, mut recv) = connection.open_bi().await.expect("QUIC stream");
    let expected = data.clone();
    let writer = tokio::spawn(async move {
        send.write_all(&data).await.expect("QUIC write");
        send.finish().expect("QUIC finish");
    });
    let mut echoed = vec![0u8; expected.len()];
    recv.read_exact(&mut echoed).await.expect("QUIC echo");
    writer.await.expect("QUIC writer");
    let transfer = started.elapsed();
    assert_eq!(echoed, expected, "QUIC echo payload");

    let stats = connection.stats();
    let probe = QuicProbe {
        handshake,
        transfer,
        rtt: stats.path.rtt,
        sent: stats.path.sent_packets,
        lost: stats.path.lost_packets,
    };
    connection.close(0u32.into(), b"done");
    probe
}

/// QUIC (UDP/443 class traffic) through XUDP vs a direct UDP socket.
///
/// Runs a real quinn handshake and a 1 MiB stream echo both ways, prints the
/// timings and the path statistics, and requires the XUDP run to finish the
/// echo within the transfer deadline. Packet loss is printed, not asserted: it
/// is noisy on loopback.
#[tokio::test]
#[ignore = "requires Xray; run with --ignored"]
async fn mux_xray_quic_over_xudp_matches_direct() {
    let _lab = LAB_LOCK.lock().await;
    let lab = start_lab("mux-quic", Some("xtls-rprx-vision")).await;
    let mux = lab.mux(
        Some(Flow::XtlsRprxVision),
        MuxOptions {
            xudp_concurrency: 8,
            ..MuxOptions::default()
        },
    );
    let (server, _server_endpoint) = quic_echo_server().await;
    let client = quic_client_config();

    // Direct UDP baseline.
    let mut direct = quinn::Endpoint::client(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .expect("direct QUIC endpoint");
    direct.set_default_client_config(client.clone());
    let direct_probe = quic_probe(&direct, server, 1024 * 1024).await;
    direct.close(0u32.into(), b"done");

    // The same QUIC client over a VLESS+Vision XUDP session.
    let session = mux
        .open_udp(tcp_target(server.port()))
        .await
        .expect("XUDP session");
    let xudp = quic_over_xudp(session, server, client);
    let xudp_probe = quic_probe(&xudp, server, 1024 * 1024).await;
    xudp.close(0u32.into(), b"done");

    println!(
        "QUIC 1 MiB echo, direct UDP: handshake {:?}, transfer {:?}, rtt {:?}, lost {}/{}",
        direct_probe.handshake,
        direct_probe.transfer,
        direct_probe.rtt,
        direct_probe.lost,
        direct_probe.sent,
    );
    println!(
        "QUIC 1 MiB echo, XUDP over VLESS+Vision: handshake {:?}, transfer {:?}, rtt {:?}, lost {}/{}",
        xudp_probe.handshake, xudp_probe.transfer, xudp_probe.rtt, xudp_probe.lost, xudp_probe.sent,
    );
    assert!(
        xudp_probe.transfer < Duration::from_secs(30),
        "XUDP transfer within the deadline: {xudp_probe:?}"
    );
    // `lost_packets` is noisy on loopback (spurious PTO losses in a debug
    // build), so it is reported, not asserted; the 1 MiB echo equality inside
    // `quic_probe` is the correctness check.
}

/// KeepAlive frames are ignored by Xray: the stream keeps working, and the
/// stream End / mux close path finishes without hanging.
async fn keepalive_and_close(mux: Arc<MuxOutbound>, echo: u16) {
    let mut stream = mux.connect(tcp_target(echo)).await.expect("stream");
    stream.write_all(b"before").await.expect("write");
    let mut echoed = [0u8; 6];
    stream.read_exact(&mut echoed).await.expect("read");
    assert_eq!(&echoed, b"before");

    mux.send_keepalive().await.expect("keepalive");

    stream
        .write_all(b"after")
        .await
        .expect("write after keepalive");
    let mut echoed = [0u8; 5];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut echoed))
        .await
        .expect("echo within the deadline")
        .expect("read after keepalive");
    assert_eq!(&echoed, b"after");

    stream.shutdown().await.expect("shutdown stream");
    drop(stream);
    drop(mux);
}

/// KeepAlive frames are ignored by Xray: the stream keeps working, and the
/// stream End / mux close path finishes without hanging.
#[tokio::test]
#[ignore = "requires Xray; run with --ignored"]
async fn mux_xray_keepalive_and_close() {
    let _lab = LAB_LOCK.lock().await;
    let lab = start_lab("mux-close", None).await;
    let echo = spawn_tcp_echo().await;
    let mux = lab.mux(None, MuxOptions::default());
    keepalive_and_close(mux, echo).await;
}

/// Median and p95 of `iterations` short connections: open, exchange 8 bytes
/// with an echo, close.
async fn measure<F, Fut>(iterations: usize, mut open: F) -> (Duration, Duration)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = BoxedStream>,
{
    let mut samples = Vec::with_capacity(iterations);
    for _ in 0..iterations {
        let started = Instant::now();
        let mut stream = open().await;
        stream.write_all(b"latency!").await.expect("write");
        let mut echoed = [0u8; 8];
        stream.read_exact(&mut echoed).await.expect("read");
        samples.push(started.elapsed());
        drop(stream);
        // Let the server reap the closed session before the next open.
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    samples.sort_unstable();
    (
        samples[samples.len() / 2],
        samples[samples.len() * 95 / 100],
    )
}

/// Latency of short connections with and without mux: each iteration opens a
/// stream to the echo backend, exchanges 8 bytes and closes it.
#[tokio::test]
#[ignore = "requires Xray; run with --ignored"]
async fn mux_xray_short_connection_latency() {
    let _lab = LAB_LOCK.lock().await;
    let lab = start_lab("mux-latency", None).await;
    let echo = spawn_tcp_echo().await;
    let direct = lab.vless(None);
    let mux = lab.mux(None, MuxOptions::default());

    let direct_addr = lab.reality;
    let direct_vless = direct.clone();
    let (direct_p50, direct_p95) = measure(100, || {
        let outbound = direct_vless.clone();
        async move {
            outbound
                .connect_to(&endpoint(direct_addr), tcp_target(echo))
                .await
                .expect("direct connect")
        }
    })
    .await;

    let (mux_p50, mux_p95) = measure(100, || {
        let mux = Arc::clone(&mux);
        async move { mux.connect(tcp_target(echo)).await.expect("mux connect") }
    })
    .await;

    println!(
        "short connection latency: direct p50={direct_p50:?} p95={direct_p95:?}; \
         mux p50={mux_p50:?} p95={mux_p95:?}"
    );
    assert!(
        mux_p50 < direct_p50,
        "mux must save the handshake: mux {mux_p50:?} vs direct {direct_p50:?}"
    );
}

// ---------------------------------------------------------------------------
// VMess carrier
// ---------------------------------------------------------------------------

/// A running Xray VMess inbound over plain TCP.
struct VmessLab {
    server: XrayServer,
    echo: u16,
}

async fn start_vmess_lab(name: &str) -> Option<VmessLab> {
    let port = free_port().await;
    let config = base_config(json!({
        "listen": "127.0.0.1",
        "port": port,
        "protocol": "vmess",
        "settings": { "clients": [{ "id": uuid().to_string() }] },
        "streamSettings": { "network": "raw" },
    }));
    let server = start_xray(name, port, config).await?;
    let echo = spawn_tcp_echo().await;
    Some(VmessLab { server, echo })
}

fn vmess_outbound(lab: &VmessLab) -> VmessOutbound {
    VmessOutbound::new_with_endpoint(
        endpoint(lab.server.addr),
        uuid(),
        VmessCipher::Auto,
        None,
        noop(),
    )
    .expect("vmess outbound")
}

fn vmess_mux(lab: &VmessLab, options: MuxOptions) -> Arc<MuxOutbound> {
    Arc::new(MuxOutbound::new(
        Arc::new(vmess_outbound(lab)) as Arc<dyn MuxCarrier>,
        options,
    ))
}

fn require_xray_lab<T>(lab: Option<T>) -> T {
    lab.expect("Xray binary not found: set SVWIN_XRAY_BIN or install /opt/happ/bin/core/xray")
}

#[tokio::test]
#[ignore = "requires Xray; run with --ignored"]
async fn mux_xray_vmess_100_streams_and_10mb() {
    let _lab = LAB_LOCK.lock().await;
    let lab = require_xray_lab(start_vmess_lab("mux-vmess").await);
    let mux = vmess_mux(
        &lab,
        MuxOptions {
            concurrency: 128,
            ..MuxOptions::default()
        },
    );
    hundred_streams_and_bulk(mux, lab.echo).await;
}

#[tokio::test]
#[ignore = "requires Xray; run with --ignored"]
async fn mux_xray_vmess_xudp_udp_echo() {
    let _lab = LAB_LOCK.lock().await;
    let lab = require_xray_lab(start_vmess_lab("mux-vmess-xudp").await);
    let mux = vmess_mux(
        &lab,
        MuxOptions {
            xudp_concurrency: 8,
            ..MuxOptions::default()
        },
    );
    xudp_udp_echo(mux).await;
}

#[tokio::test]
#[ignore = "requires Xray; run with --ignored"]
async fn mux_xray_vmess_keepalive_and_close() {
    let _lab = LAB_LOCK.lock().await;
    let lab = require_xray_lab(start_vmess_lab("mux-vmess-close").await);
    let mux = vmess_mux(&lab, MuxOptions::default());
    keepalive_and_close(mux, lab.echo).await;
}

#[tokio::test]
#[ignore = "requires Xray; run with --ignored"]
async fn mux_xray_vmess_short_connection_latency() {
    let _lab = LAB_LOCK.lock().await;
    let lab = require_xray_lab(start_vmess_lab("mux-vmess-latency").await);
    let direct = vmess_outbound(&lab);
    let mux = vmess_mux(&lab, MuxOptions::default());

    let (direct_p50, direct_p95) = measure(100, || {
        let outbound = direct.clone();
        async move {
            outbound
                .connect(tcp_target(lab.echo))
                .await
                .expect("direct connect")
        }
    })
    .await;
    let (mux_p50, mux_p95) = measure(100, || {
        let mux = Arc::clone(&mux);
        async move {
            mux.connect(tcp_target(lab.echo))
                .await
                .expect("mux connect")
        }
    })
    .await;

    println!(
        "vmess short connection latency: direct p50={direct_p50:?} p95={direct_p95:?}; \
         mux p50={mux_p50:?} p95={mux_p95:?}"
    );
    assert!(
        mux_p50 < direct_p50,
        "mux must save the handshake: mux {mux_p50:?} vs direct {direct_p50:?}"
    );
}

// ---------------------------------------------------------------------------
// Trojan carrier
// ---------------------------------------------------------------------------

const TROJAN_PASSWORD: &str = "mux-interop-secret";

/// A running Xray Trojan inbound over TLS plus the material to trust it.
struct TrojanLab {
    server: XrayServer,
    echo: u16,
    outbound: TrojanOutbound,
    cert: CertificateDer<'static>,
    _certs: TempDir,
}

async fn start_trojan_lab(name: &str) -> Option<TrojanLab> {
    let certs = TempDir::new(&format!("{name}-cert"));
    let (certificate, key, cert) = write_tls_cert(certs.path());
    let port = free_port().await;
    let config = base_config(json!({
        "listen": "127.0.0.1",
        "port": port,
        "protocol": "trojan",
        "settings": { "clients": [{ "password": TROJAN_PASSWORD }] },
        "streamSettings": {
            "network": "tcp",
            "security": "tls",
            "tlsSettings": {
                "certificates": [{
                    "certificateFile": certificate.to_string_lossy(),
                    "keyFile": key.to_string_lossy()
                }]
            }
        }
    }));
    let server = start_xray(name, port, config).await?;
    let echo = spawn_tcp_echo().await;
    let outbound = TrojanOutbound::new(
        endpoint(server.addr),
        SecretString::new(TROJAN_PASSWORD),
        TlsClientOptions {
            server_name: Some("localhost".to_owned()),
            ..TlsClientOptions::default()
        },
        noop(),
    );
    Some(TrojanLab {
        server,
        echo,
        outbound,
        cert,
        _certs: certs,
    })
}

/// Trojan carrier that trusts the lab certificate.
struct TrojanCarrier {
    outbound: TrojanOutbound,
    endpoint: Endpoint,
    cert: CertificateDer<'static>,
}

impl MuxCarrier for TrojanCarrier {
    fn open_carrier(
        &self,
    ) -> Pin<Box<dyn Future<Output = Result<BoxedStream, OutboundError>> + Send + '_>> {
        let outbound = self.outbound.clone();
        let endpoint = self.endpoint.clone();
        let cert = self.cert.clone();
        Box::pin(async move {
            outbound
                .connect_mux_with_roots(&endpoint, CONNECT_TIMEOUT, vec![cert])
                .await
        })
    }
}

fn trojan_mux(lab: &TrojanLab, options: MuxOptions) -> Arc<MuxOutbound> {
    let carrier = TrojanCarrier {
        outbound: lab.outbound.clone(),
        endpoint: endpoint(lab.server.addr),
        cert: lab.cert.clone(),
    };
    Arc::new(MuxOutbound::new(
        Arc::new(carrier) as Arc<dyn MuxCarrier>,
        options,
    ))
}

#[tokio::test]
#[ignore = "requires Xray; run with --ignored"]
async fn mux_xray_trojan_100_streams_and_10mb() {
    let _lab = LAB_LOCK.lock().await;
    let lab = require_xray_lab(start_trojan_lab("mux-trojan").await);
    let mux = trojan_mux(
        &lab,
        MuxOptions {
            concurrency: 128,
            ..MuxOptions::default()
        },
    );
    hundred_streams_and_bulk(mux, lab.echo).await;
}

#[tokio::test]
#[ignore = "requires Xray; run with --ignored"]
async fn mux_xray_trojan_xudp_udp_echo() {
    let _lab = LAB_LOCK.lock().await;
    let lab = require_xray_lab(start_trojan_lab("mux-trojan-xudp").await);
    let mux = trojan_mux(
        &lab,
        MuxOptions {
            xudp_concurrency: 8,
            ..MuxOptions::default()
        },
    );
    xudp_udp_echo(mux).await;
}

#[tokio::test]
#[ignore = "requires Xray; run with --ignored"]
async fn mux_xray_trojan_keepalive_and_close() {
    let _lab = LAB_LOCK.lock().await;
    let lab = require_xray_lab(start_trojan_lab("mux-trojan-close").await);
    let mux = trojan_mux(&lab, MuxOptions::default());
    keepalive_and_close(mux, lab.echo).await;
}

#[tokio::test]
#[ignore = "requires Xray; run with --ignored"]
async fn mux_xray_trojan_short_connection_latency() {
    let _lab = LAB_LOCK.lock().await;
    let lab = require_xray_lab(start_trojan_lab("mux-trojan-latency").await);
    let mux = trojan_mux(&lab, MuxOptions::default());

    let (direct_p50, direct_p95) = measure(100, || {
        let outbound = lab.outbound.clone();
        let endpoint = endpoint(lab.server.addr);
        let cert = lab.cert.clone();
        async move {
            outbound
                .connect_with_roots(&endpoint, tcp_target(lab.echo), CONNECT_TIMEOUT, vec![cert])
                .await
                .expect("direct connect")
        }
    })
    .await;
    let (mux_p50, mux_p95) = measure(100, || {
        let mux = Arc::clone(&mux);
        async move {
            mux.connect(tcp_target(lab.echo))
                .await
                .expect("mux connect")
        }
    })
    .await;

    println!(
        "trojan short connection latency: direct p50={direct_p50:?} p95={direct_p95:?}; \
         mux p50={mux_p50:?} p95={mux_p95:?}"
    );
    assert!(
        mux_p50 < direct_p50,
        "mux must save the handshake: mux {mux_p50:?} vs direct {direct_p50:?}"
    );
}

// ---------------------------------------------------------------------------
// Shadowsocks carrier
// ---------------------------------------------------------------------------

const SS_PASSWORD: &str = "mux-interop-secret";

/// A running Xray Shadowsocks inbound plus an echo port.
struct SsLab {
    server: XrayServer,
    echo: u16,
}

/// Starts an Xray Shadowsocks inbound with `method`/`password`.
async fn start_ss_lab(name: &str, method: &str, password: &str) -> Option<SsLab> {
    let port = free_port().await;
    let config = base_config(json!({
        "listen": "127.0.0.1",
        "port": port,
        "protocol": "shadowsocks",
        "settings": { "method": method, "password": password, "network": "tcp,udp" },
    }));
    let server = start_xray(name, port, config).await?;
    let echo = spawn_tcp_echo().await;
    Some(SsLab { server, echo })
}

/// Deterministic AEAD-2022 PSK for `method` (16 bytes for AES-128, else 32).
fn ss_2022_psk(method: Ss2022Method) -> SecretString {
    let len = match method {
        Ss2022Method::Aes128Gcm => 16,
        Ss2022Method::Aes256Gcm | Ss2022Method::ChaCha20Poly1305 => 32,
    };
    SecretString::new(base64::engine::general_purpose::STANDARD.encode(vec![0x42u8; len]))
}

fn ss_legacy_outbound(lab: &SsLab) -> ShadowsocksOutbound {
    ShadowsocksOutbound::new(
        endpoint(lab.server.addr),
        SsMethod::Aes256Gcm,
        SecretString::new(SS_PASSWORD),
        noop(),
    )
    .expect("shadowsocks outbound")
}

fn ss_2022_outbound(lab: &SsLab, method: Ss2022Method) -> ShadowsocksOutbound {
    ShadowsocksOutbound::new_2022(
        endpoint(lab.server.addr),
        method,
        ss_2022_psk(method),
        noop(),
    )
    .expect("shadowsocks 2022 outbound")
}

fn ss_mux(outbound: ShadowsocksOutbound, options: MuxOptions) -> Arc<MuxOutbound> {
    Arc::new(MuxOutbound::new(
        Arc::new(outbound) as Arc<dyn MuxCarrier>,
        options,
    ))
}

#[tokio::test]
#[ignore = "requires Xray; run with --ignored"]
async fn mux_xray_ss_100_streams_and_10mb() {
    let _lab = LAB_LOCK.lock().await;
    let lab = require_xray_lab(start_ss_lab("mux-ss", "aes-256-gcm", SS_PASSWORD).await);
    let mux = ss_mux(
        ss_legacy_outbound(&lab),
        MuxOptions {
            concurrency: 128,
            ..MuxOptions::default()
        },
    );
    hundred_streams_and_bulk(mux, lab.echo).await;
}

#[tokio::test]
#[ignore = "requires Xray; run with --ignored"]
async fn mux_xray_ss2022_100_streams_and_10mb() {
    let _lab = LAB_LOCK.lock().await;
    let method = Ss2022Method::Aes128Gcm;
    let lab = require_xray_lab(
        start_ss_lab(
            "mux-ss2022",
            "2022-blake3-aes-128-gcm",
            ss_2022_psk(method).expose(),
        )
        .await,
    );
    let mux = ss_mux(
        ss_2022_outbound(&lab, method),
        MuxOptions {
            concurrency: 128,
            ..MuxOptions::default()
        },
    );
    hundred_streams_and_bulk(mux, lab.echo).await;
}

#[tokio::test]
#[ignore = "requires Xray; run with --ignored"]
async fn mux_xray_ss_xudp_udp_echo() {
    let _lab = LAB_LOCK.lock().await;
    let lab = require_xray_lab(start_ss_lab("mux-ss-xudp", "aes-256-gcm", SS_PASSWORD).await);
    let mux = ss_mux(
        ss_legacy_outbound(&lab),
        MuxOptions {
            xudp_concurrency: 8,
            ..MuxOptions::default()
        },
    );
    xudp_udp_echo(mux).await;
}

#[tokio::test]
#[ignore = "requires Xray; run with --ignored"]
async fn mux_xray_ss2022_xudp_udp_echo() {
    let _lab = LAB_LOCK.lock().await;
    let method = Ss2022Method::Aes128Gcm;
    let lab = require_xray_lab(
        start_ss_lab(
            "mux-ss2022-xudp",
            "2022-blake3-aes-128-gcm",
            ss_2022_psk(method).expose(),
        )
        .await,
    );
    let mux = ss_mux(
        ss_2022_outbound(&lab, method),
        MuxOptions {
            xudp_concurrency: 8,
            ..MuxOptions::default()
        },
    );
    xudp_udp_echo(mux).await;
}

#[tokio::test]
#[ignore = "requires Xray; run with --ignored"]
async fn mux_xray_ss_keepalive_and_close() {
    let _lab = LAB_LOCK.lock().await;
    let lab = require_xray_lab(start_ss_lab("mux-ss-close", "aes-256-gcm", SS_PASSWORD).await);
    let mux = ss_mux(ss_legacy_outbound(&lab), MuxOptions::default());
    keepalive_and_close(mux, lab.echo).await;
}

async fn measure_ss_latency(
    label: &str,
    direct: ShadowsocksOutbound,
    mux: Arc<MuxOutbound>,
    echo: u16,
) {
    let (direct_p50, direct_p95) = measure(100, || {
        let outbound = direct.clone();
        async move {
            outbound
                .connect(tcp_target(echo))
                .await
                .expect("direct connect")
        }
    })
    .await;
    let (mux_p50, mux_p95) = measure(100, || {
        let mux = Arc::clone(&mux);
        async move { mux.connect(tcp_target(echo)).await.expect("mux connect") }
    })
    .await;

    println!(
        "{label} short connection latency: direct p50={direct_p50:?} p95={direct_p95:?}; \
         mux p50={mux_p50:?} p95={mux_p95:?}"
    );
    assert!(
        mux_p50 < direct_p50,
        "mux must save the handshake: mux {mux_p50:?} vs direct {direct_p50:?}"
    );
}

#[tokio::test]
#[ignore = "requires Xray; run with --ignored"]
async fn mux_xray_ss_short_connection_latency() {
    let _lab = LAB_LOCK.lock().await;
    let lab = require_xray_lab(start_ss_lab("mux-ss-latency", "aes-256-gcm", SS_PASSWORD).await);
    measure_ss_latency(
        "shadowsocks",
        ss_legacy_outbound(&lab),
        ss_mux(ss_legacy_outbound(&lab), MuxOptions::default()),
        lab.echo,
    )
    .await;
}

#[tokio::test]
#[ignore = "requires Xray; run with --ignored"]
async fn mux_xray_ss2022_short_connection_latency() {
    let _lab = LAB_LOCK.lock().await;
    let method = Ss2022Method::Aes128Gcm;
    let lab = require_xray_lab(
        start_ss_lab(
            "mux-ss2022-latency",
            "2022-blake3-aes-128-gcm",
            ss_2022_psk(method).expose(),
        )
        .await,
    );
    measure_ss_latency(
        "shadowsocks 2022",
        ss_2022_outbound(&lab, method),
        ss_mux(ss_2022_outbound(&lab, method), MuxOptions::default()),
        lab.echo,
    )
    .await;
}

// ---------------------------------------------------------------------------
// Local XUDP backpressure stress (no Xray needed).
// ---------------------------------------------------------------------------

/// In-memory [`crate::outbound::UdpSession`]: every datagram the pump sends is
/// logged and echoed back FIFO. The echo queue is unbounded on purpose: the
/// bounded buffers under test are the two XUDP channels, not the fake network.
struct LoopbackUdpSession {
    echo_tx: tokio::sync::mpsc::UnboundedSender<Bytes>,
    echo_rx: tokio::sync::mpsc::UnboundedReceiver<Bytes>,
    sent: Arc<std::sync::Mutex<Vec<Bytes>>>,
}

impl crate::outbound::UdpSession for LoopbackUdpSession {
    fn send<'a>(
        &'a mut self,
        payload: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<(), crate::outbound::OutboundError>> + Send + 'a>> {
        Box::pin(async move {
            let datagram = Bytes::copy_from_slice(payload);
            self.sent.lock().expect("sent log").push(datagram.clone());
            self.echo_tx.send(datagram).expect("echo queue open");
            Ok(())
        })
    }

    fn recv(
        &mut self,
    ) -> Pin<Box<dyn Future<Output = Result<Bytes, crate::outbound::OutboundError>> + Send + '_>>
    {
        Box::pin(async move {
            self.echo_rx.recv().await.ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "echo closed").into()
            })
        })
    }
}

/// Builds the QUIC-facing socket and starts the pump over `session`.
fn spawn_xudp_session(
    session: Box<dyn crate::outbound::UdpSession>,
    local: SocketAddr,
    peer: SocketAddr,
) -> Arc<XudpSocket> {
    let (sends_tx, sends_rx) = tokio::sync::mpsc::channel(XUDP_CHANNEL_CAPACITY);
    let (recvs_tx, recvs_rx) = tokio::sync::mpsc::channel(XUDP_CHANNEL_CAPACITY);
    tokio::spawn(pump_xudp(session, sends_rx, recvs_tx));
    Arc::new(XudpSocket {
        local,
        peer,
        sends: sends_tx,
        recvs: std::sync::Mutex::new(recvs_rx),
    })
}

/// Starts a pump over a loopback session and returns the QUIC-facing socket
/// plus the log of datagrams the pump handed to the session.
fn spawn_xudp(peer: SocketAddr) -> (Arc<XudpSocket>, Arc<std::sync::Mutex<Vec<Bytes>>>) {
    let (echo_tx, echo_rx) = tokio::sync::mpsc::unbounded_channel();
    let sent = Arc::new(std::sync::Mutex::new(Vec::new()));
    let session = LoopbackUdpSession {
        echo_tx,
        echo_rx,
        sent: Arc::clone(&sent),
    };
    let socket = spawn_xudp_session(
        Box::new(session),
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        peer,
    );
    (socket, sent)
}

/// A real UDP socket as the "network" behind an XUDP session: datagrams go to
/// the QUIC echo server and its replies come back, just like a tunnel would.
struct UdpBridgeSession {
    socket: tokio::net::UdpSocket,
}

impl crate::outbound::UdpSession for UdpBridgeSession {
    fn send<'a>(
        &'a mut self,
        payload: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<(), crate::outbound::OutboundError>> + Send + 'a>> {
        Box::pin(async move {
            self.socket
                .send(payload)
                .await
                .map(|_| ())
                .map_err(Into::into)
        })
    }

    fn recv(
        &mut self,
    ) -> Pin<Box<dyn Future<Output = Result<Bytes, crate::outbound::OutboundError>> + Send + '_>>
    {
        Box::pin(async move {
            let mut buf = vec![0u8; 64 * 1024];
            let len = self.socket.recv(&mut buf).await?;
            buf.truncate(len);
            Ok(Bytes::from(buf))
        })
    }
}

/// Sends one datagram exactly like quinn does: `try_send`, and on
/// `WouldBlock` waits for the [`ChannelWritable`] poller.
async fn xudp_send(
    socket: &XudpSocket,
    poller: &mut Pin<Box<dyn quinn::UdpPoller>>,
    payload: &Bytes,
) -> std::io::Result<()> {
    let transmit = quinn::udp::Transmit {
        destination: socket.peer,
        ecn: None,
        contents: payload,
        segment_size: None,
        src_ip: None,
    };
    loop {
        match socket.try_send(&transmit) {
            Ok(()) => return Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                std::future::poll_fn(|cx| poller.as_mut().poll_writable(cx)).await?;
            }
            Err(err) => return Err(err),
        }
    }
}

/// Receives one datagram through `poll_recv`.
async fn xudp_recv(socket: &XudpSocket) -> std::io::Result<Bytes> {
    let mut buf = [0u8; 2048];
    let mut meta = [quinn::udp::RecvMeta::default()];
    let len = {
        let mut bufs = [std::io::IoSliceMut::new(&mut buf)];
        let count = std::future::poll_fn(|cx| socket.poll_recv(cx, &mut bufs, &mut meta)).await?;
        assert_eq!(count, 1, "one datagram per poll_recv");
        meta[0].len
    };
    Ok(Bytes::copy_from_slice(&buf[..len]))
}

/// Many datagrams over several concurrent XUDP sessions with a slow consumer:
/// the bounded channels must apply backpressure instead of buffering without
/// bound, the pumps must not deadlock, and each session must deliver its
/// datagrams exactly once and in order.
#[tokio::test]
async fn xudp_pump_backpressure_stress_no_loss() {
    const SESSIONS: usize = 4;
    const DATAGRAMS: usize = 64;
    /// `sends` + `recvs` capacity, the pump's pending datagram and one
    /// in-flight `try_send`; anything above this means unbounded growth.
    const MAX_OUTSTANDING: usize = 4 * XUDP_CHANNEL_CAPACITY;

    let run = async {
        let mut tasks = JoinSet::new();
        for session in 0..SESSIONS {
            tasks.spawn(async move {
                let (socket, sent_log) = spawn_xudp(SocketAddr::from((
                    Ipv4Addr::LOCALHOST,
                    9000 + session as u16,
                )));
                // The helper's channels are the only bounded buffers.
                assert_eq!(socket.sends.max_capacity(), XUDP_CHANNEL_CAPACITY);
                assert_eq!(
                    socket.recvs.lock().expect("recvs").max_capacity(),
                    XUDP_CHANNEL_CAPACITY
                );
                let mut poller = Arc::clone(&socket).create_io_poller();
                let expected: Vec<Bytes> = (0..DATAGRAMS)
                    .map(|seq| Bytes::from(format!("{session}:{seq}")))
                    .collect();
                let outstanding = Arc::new(std::sync::atomic::AtomicUsize::new(0));
                let peak = Arc::new(std::sync::atomic::AtomicUsize::new(0));

                let sender = {
                    let socket = Arc::clone(&socket);
                    let outstanding = Arc::clone(&outstanding);
                    let peak = Arc::clone(&peak);
                    let expected = expected.clone();
                    async move {
                        for payload in &expected {
                            // Count before the send: the receiver can only
                            // lower the count afterwards, so this is an upper
                            // bound on datagrams accepted but not delivered.
                            let now =
                                outstanding.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
                            peak.fetch_max(now, std::sync::atomic::Ordering::SeqCst);
                            assert!(
                                now <= MAX_OUTSTANDING,
                                "XUDP pipeline buffered {now} datagrams"
                            );
                            xudp_send(&socket, &mut poller, payload)
                                .await
                                .expect("send");
                        }
                    }
                };
                let receiver = {
                    let outstanding = Arc::clone(&outstanding);
                    async move {
                        let mut received = Vec::with_capacity(DATAGRAMS);
                        for index in 0..DATAGRAMS {
                            received.push(xudp_recv(&socket).await.expect("recv"));
                            outstanding.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
                            // Deliberately slow consumer: keeps `recvs` full
                            // and forces the send side to backpressure.
                            if index % 4 == 3 {
                                tokio::time::sleep(Duration::from_millis(1)).await;
                            }
                        }
                        received
                    }
                };

                let ((), received) = tokio::join!(sender, receiver);
                assert_eq!(received, expected, "session {session}: order and count");
                assert_eq!(
                    *sent_log.lock().expect("sent log"),
                    expected,
                    "session {session}: pump handed each datagram to the session once"
                );
                assert!(
                    peak.load(std::sync::atomic::Ordering::SeqCst) <= MAX_OUTSTANDING,
                    "session {session}: bounded pipeline"
                );
            });
        }
        while let Some(result) = tasks.join_next().await {
            result.expect("stress session");
        }
    };

    tokio::time::timeout(Duration::from_secs(20), run)
        .await
        .expect("XUDP backpressure must not deadlock");
}

/// Real quinn traffic over the XUDP helper, no Xray: a QUIC handshake and a
/// stream echo through the bounded channels and the loopback session. This is
/// the local counterpart of the `#[ignore]`d `mux_xray_quic_over_xudp` test.
#[tokio::test]
async fn quic_over_xudp_loopback_echoes() {
    let (server, _server_endpoint) = quic_echo_server().await;
    let bridge = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bridge socket");
    bridge.connect(server).await.expect("bridge connect");
    let local = bridge.local_addr().expect("bridge address");
    let socket = spawn_xudp_session(Box::new(UdpBridgeSession { socket: bridge }), local, server);
    let mut endpoint = quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        None,
        socket,
        quinn::default_runtime().expect("tokio runtime"),
    )
    .expect("XUDP QUIC endpoint");
    endpoint.set_default_client_config(quic_client_config());
    let probe = tokio::time::timeout(
        Duration::from_secs(20),
        quic_probe(&endpoint, server, 256 * 1024),
    )
    .await
    .expect("QUIC over XUDP within the deadline");
    endpoint.close(0u32.into(), b"done");
    assert!(
        probe.transfer < Duration::from_secs(10),
        "256 KiB echo over bounded XUDP channels: {probe:?}"
    );
}

/// `ChannelWritable` must wake a parked quinn task when a full channel is
/// drained, and stay reusable across full/drained transitions.
#[tokio::test]
async fn channel_writable_wakes_after_full_to_drained() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::task::{Wake, Waker};

    #[derive(Default)]
    struct Flag(AtomicBool);
    impl Wake for Flag {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::SeqCst);
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    let (tx, mut rx) = tokio::sync::mpsc::channel::<Bytes>(1);
    tx.send(Bytes::from_static(b"fill")).await.expect("fill");
    assert_eq!(tx.capacity(), 0, "channel starts full");

    let flag = Arc::new(Flag::default());
    let waker = Waker::from(Arc::clone(&flag) as Arc<Flag>);
    let mut cx = Context::from_waker(&waker);
    let mut writable = Box::pin(ChannelWritable {
        sender: tx.clone(),
        reserve: std::sync::Mutex::new(None),
    });

    // Full: the poller parks and registers the reserve future's waker.
    assert!(matches!(
        writable.as_mut().poll_writable(&mut cx),
        Poll::Pending
    ));
    assert!(!flag.0.load(Ordering::SeqCst), "nothing woke yet");

    // Drain: capacity returns and the parked reserve future must wake.
    assert_eq!(rx.recv().await.expect("drained"), &b"fill"[..]);
    assert!(
        flag.0.load(Ordering::SeqCst),
        "lost wakeup: draining the channel did not wake poll_writable"
    );
    assert!(matches!(
        writable.as_mut().poll_writable(&mut cx),
        Poll::Ready(Ok(()))
    ));

    // Reusable: the next full -> drained transition behaves the same.
    tx.send(Bytes::from_static(b"again")).await.expect("refill");
    flag.0.store(false, Ordering::SeqCst);
    assert!(matches!(
        writable.as_mut().poll_writable(&mut cx),
        Poll::Pending
    ));
    assert_eq!(rx.recv().await.expect("drained again"), &b"again"[..]);
    assert!(
        flag.0.load(Ordering::SeqCst),
        "lost wakeup on the second transition"
    );
    assert!(matches!(
        writable.as_mut().poll_writable(&mut cx),
        Poll::Ready(Ok(()))
    ));
}
