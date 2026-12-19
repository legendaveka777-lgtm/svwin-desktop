//! Host tests for the TUIC outbound against a local QUIC mock server.
//!
//! The mock speaks the same auth, `Connect` and `Packet` framing as the
//! client, so a passing test exercises the real QUIC handshake (rustls +
//! rcgen certificate), the RFC 5705 exporter token, TCP relaying over a
//! bidirectional stream and UDP relaying over datagrams.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use svwin_proto::config::{Congestion, Endpoint, SecretString, UdpRelayMode};
use svwin_proto::vless::VlessAddress;
use svwin_transport::tls::TlsClientOptions;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use uuid::Uuid;

use super::{
    AUTHENTICATE_LEN, CMD_AUTHENTICATE, CMD_CONNECT, CMD_HEARTBEAT, CMD_PACKET, TuicError,
    TuicOutbound, VERSION, authenticate_request, decode_address, decode_packet, encode_address,
    encode_packet,
};
use crate::outbound::factory::{BuiltOutbound, OutboundFactory};
use crate::outbound::quic_session::SessionCache;
use crate::outbound::{
    BoxedStream, NoopProtector, Outbound, OutboundError, SharedProtector, Target, UdpSession,
};

const UUID_TEXT: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";
const PASSWORD: &str = "correct horse battery staple";

fn noop() -> SharedProtector {
    Arc::new(NoopProtector)
}

fn uuid() -> Uuid {
    Uuid::parse_str(UUID_TEXT).expect("test UUID")
}

fn endpoint(addr: SocketAddr) -> Endpoint {
    Endpoint {
        host: addr.ip().to_string(),
        port: addr.port(),
    }
}

fn tls_options() -> TlsClientOptions {
    TlsClientOptions {
        server_name: Some("localhost".to_owned()),
        ..TlsClientOptions::default()
    }
}

fn target() -> Target {
    Target {
        address: VlessAddress::Domain("example.com".into()),
        port: 443,
    }
}

/// What the mock server does after the QUIC handshake.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// Verify auth, echo TCP streams and UDP datagrams.
    Accept,
    /// Verify auth, then answer with a truncated UDP datagram.
    MalformedUdp,
    /// Verify auth, then close the whole connection. Only the first
    /// connection is closed; the endpoint keeps accepting so a reconnect can
    /// be tested.
    CloseOnce,
}

struct MockServer {
    addr: SocketAddr,
    cert: CertificateDer<'static>,
    heartbeats: Arc<AtomicUsize>,
    /// Exporter auth tokens seen, in connection order.
    tokens: Arc<Mutex<Vec<[u8; 32]>>>,
    endpoint: quinn::Endpoint,
    /// Same ticket keys as the accepting config, but no early data: used to
    /// test the 0-RTT rejection fallback.
    reject: quinn::ServerConfig,
}

impl MockServer {
    /// Rejects early data on new connections while still accepting the
    /// resumed session (the ticket keys are shared).
    fn reject_early_data(&self) {
        self.endpoint.set_server_config(Some(self.reject.clone()));
    }
}

fn server_tls() -> (ServerConfig, CertificateDer<'static>) {
    let certified =
        rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).expect("certificate");
    let cert = certified.cert.der().clone();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        certified.signing_key.serialize_der(),
    ));
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut tls = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .with_no_client_auth()
        .with_single_cert(vec![cert.clone()], key)
        .expect("server certificate");
    tls.alpn_protocols = vec![b"h3".to_vec()];
    // Accept 0-RTT early data, like a server with anti-replay enabled.
    tls.max_early_data_size = u32::MAX;
    (tls, cert)
}

/// Server transport with datagrams enabled and room for 100 concurrent
/// streams: TUIC native UDP mode and the parallel-stream test need them.
fn server_transport() -> quinn::TransportConfig {
    let mut transport = quinn::TransportConfig::default();
    transport.max_concurrent_bidi_streams(quinn::VarInt::from_u32(1024));
    transport.max_concurrent_uni_streams(quinn::VarInt::from_u32(1024));
    transport.datagram_receive_buffer_size(Some(1024 * 1024));
    transport.datagram_send_buffer_size(1024 * 1024);
    // The same 1500-byte path the client assumes: a datagram the client could
    // send (up to ~1460 bytes at its MTU) must be sendable back, or the echo
    // fails on a server that is only "1200 by default".
    transport.initial_mtu(crate::outbound::quic_tuning::QUIC_MTU);
    transport
}

async fn spawn_server(mode: Mode) -> MockServer {
    let (tls, cert) = server_tls();
    let mut reject_tls = tls.clone();
    reject_tls.max_early_data_size = 0;
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).expect("QUIC server");
    let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    server_config.transport_config(Arc::new(server_transport()));
    let reject_crypto =
        quinn::crypto::rustls::QuicServerConfig::try_from(reject_tls).expect("QUIC server");
    let mut reject = quinn::ServerConfig::with_crypto(Arc::new(reject_crypto));
    reject.transport_config(Arc::new(server_transport()));
    let endpoint = quinn::Endpoint::server(server_config, "127.0.0.1:0".parse().expect("addr"))
        .expect("endpoint");
    let addr = endpoint.local_addr().expect("local addr");
    let handle = endpoint.clone();
    let heartbeats = Arc::new(AtomicUsize::new(0));
    let close_once = Arc::new(AtomicBool::new(false));
    let tokens = Arc::new(Mutex::new(Vec::new()));
    let server_heartbeats = heartbeats.clone();
    let server_tokens = tokens.clone();
    tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            let heartbeats = server_heartbeats.clone();
            let close_once = close_once.clone();
            let tokens = server_tokens.clone();
            tokio::spawn(async move {
                let Ok(connection) = incoming.await else {
                    return;
                };
                handle_connection(connection, mode, heartbeats, close_once, tokens).await;
            });
        }
    });
    MockServer {
        addr,
        cert,
        heartbeats,
        tokens,
        endpoint: handle,
        reject,
    }
}

async fn handle_connection(
    connection: quinn::Connection,
    mode: Mode,
    heartbeats: Arc<AtomicUsize>,
    close_once: Arc<AtomicBool>,
    tokens: Arc<Mutex<Vec<[u8; 32]>>>,
) {
    // Auth arrives on the first unidirectional stream, before any relay stream
    // is opened by our client.
    let Ok(mut auth_stream) = connection.accept_uni().await else {
        return;
    };
    let mut auth = [0u8; 50];
    if auth_stream.read_exact(&mut auth).await.is_err() {
        return;
    }
    let mut token = [0u8; 32];
    if connection
        .export_keying_material(&mut token, uuid().as_bytes(), PASSWORD.as_bytes())
        .is_err()
    {
        return;
    }
    tokens.lock().expect("token log").push(token);
    // Independent sanity check for the test itself: label and context must
    // not be interchangeable, otherwise a swapped client would pass.
    let mut swapped = [0u8; 32];
    let _ = connection.export_keying_material(&mut swapped, PASSWORD.as_bytes(), uuid().as_bytes());
    assert_ne!(
        token, swapped,
        "test credentials must distinguish label/context"
    );
    let valid = auth[0] == VERSION
        && auth[1] == CMD_AUTHENTICATE
        && auth[2..18] == *uuid().as_bytes()
        && auth[18..50] == token;
    if !valid {
        connection.close(
            quinn::VarInt::from_u32(super::AUTH_FAILED_CODE),
            b"auth failed",
        );
        return;
    }

    if mode == Mode::CloseOnce && !close_once.swap(true, Ordering::SeqCst) {
        connection.close(0u32.into(), b"test close");
        return;
    }

    if mode == Mode::MalformedUdp {
        // Version and Packet command, then a truncated header.
        let _ = connection.send_datagram(bytes::Bytes::from_static(&[VERSION, CMD_PACKET, 0, 0]));
    }

    loop {
        tokio::select! {
            stream = connection.accept_bi() => {
                let Ok((mut send, mut recv)) = stream else {
                    return;
                };
                tokio::spawn(async move {
                    read_address(&mut recv).await;
                    let _ = tokio::io::copy(&mut recv, &mut send).await;
                });
            }
            stream = connection.accept_uni() => {
                let Ok(mut recv) = stream else {
                    return;
                };
                let connection = connection.clone();
                tokio::spawn(async move {
                    let Ok(data) = recv.read_to_end(65536).await else {
                        return;
                    };
                    // Echo Packet commands (UDP relay mode quic); Dissociate
                    // and anything else is ignored.
                    if data.first() != Some(&VERSION) || data.get(1) != Some(&CMD_PACKET) {
                        return;
                    }
                    if let Ok(mut send) = connection.open_uni().await {
                        let _ = send.write_all(&data).await;
                        let _ = send.finish();
                    }
                });
            }
            datagram = connection.read_datagram() => {
                let Ok(datagram) = datagram else {
                    return;
                };
                if datagram.as_ref() == [VERSION, super::CMD_HEARTBEAT] {
                    heartbeats.fetch_add(1, Ordering::Relaxed);
                // Echo the Packet command back unchanged: the payload and
                // associate id round-trip, the client ignores the address.
                } else if connection.send_datagram(datagram).is_err() {
                    return;
                }
            }
        }
    }
}

/// Reads and discards `version, command` plus one TUIC address.
async fn read_address(recv: &mut quinn::RecvStream) {
    let mut head = [0u8; 2];
    recv.read_exact(&mut head).await.expect("command header");
    assert_eq!(head[0], VERSION, "version");
    assert_eq!(head[1], CMD_CONNECT, "command");
    let mut kind = [0u8; 1];
    recv.read_exact(&mut kind).await.expect("address type");
    match kind[0] {
        0x00 => {
            let mut length = [0u8; 1];
            recv.read_exact(&mut length).await.expect("domain length");
            let mut domain = vec![0u8; usize::from(length[0])];
            recv.read_exact(&mut domain).await.expect("domain");
        }
        0x01 => {
            let mut raw = [0u8; 4];
            recv.read_exact(&mut raw).await.expect("IPv4");
        }
        0x02 => {
            let mut raw = [0u8; 16];
            recv.read_exact(&mut raw).await.expect("IPv6");
        }
        other => panic!("unexpected address type {other:#x}"),
    }
    let mut port = [0u8; 2];
    recv.read_exact(&mut port).await.expect("port");
}

fn outbound_with_mode(mode: UdpRelayMode) -> TuicOutbound {
    TuicOutbound::new(
        uuid(),
        SecretString::new(PASSWORD),
        Congestion::Cubic,
        mode,
        tls_options(),
        noop(),
    )
}

fn outbound() -> TuicOutbound {
    outbound_with_mode(UdpRelayMode::Native)
}

async fn connect(server: &MockServer) -> Result<BoxedStream, OutboundError> {
    outbound()
        .connect_with_roots(
            &endpoint(server.addr),
            target(),
            Duration::from_secs(5),
            vec![server.cert.clone()],
        )
        .await
}

async fn open_udp_with_mode(
    server: &MockServer,
    mode: UdpRelayMode,
) -> Result<Box<dyn UdpSession>, OutboundError> {
    outbound_with_mode(mode)
        .open_udp_with_roots(
            &endpoint(server.addr),
            target(),
            Duration::from_secs(5),
            vec![server.cert.clone()],
        )
        .await
}

async fn open_udp(server: &MockServer) -> Result<Box<dyn UdpSession>, OutboundError> {
    open_udp_with_mode(server, UdpRelayMode::Native).await
}

/// Forwards UDP between one client and `server`, delivering every datagram
/// twice and swapping every pair (the second of a pair goes out before the
/// first). QUIC must drop duplicates by packet number and reorder by packet
/// number; a TUIC session that stalls or corrupts under this is a bug.
async fn spawn_hostile_relay(server: SocketAddr) -> SocketAddr {
    async fn send(socket: &tokio::net::UdpSocket, to: Option<SocketAddr>, data: &[u8]) {
        for _ in 0..2 {
            match to {
                Some(address) => {
                    let _ = socket.send_to(data, address).await;
                }
                None => {
                    let _ = socket.send(data).await;
                }
            }
        }
    }
    async fn forward(
        socket: &tokio::net::UdpSocket,
        to: Option<SocketAddr>,
        held: &mut Option<Vec<u8>>,
        data: &[u8],
    ) {
        match held.take() {
            Some(first) => {
                send(socket, to, data).await;
                send(socket, to, &first).await;
            }
            None => *held = Some(data.to_vec()),
        }
    }

    let client_side = Arc::new(
        tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("relay bind"),
    );
    let relay_addr = client_side.local_addr().expect("relay addr");
    let server_side = Arc::new(
        tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("relay upstream bind"),
    );
    server_side.connect(server).await.expect("relay upstream");
    tokio::spawn(async move {
        let mut from_client = vec![0u8; 65535];
        let mut from_server = vec![0u8; 65535];
        let mut client: Option<SocketAddr> = None;
        let mut held_to_server: Option<Vec<u8>> = None;
        let mut held_to_client: Option<Vec<u8>> = None;
        loop {
            tokio::select! {
                received = client_side.recv_from(&mut from_client) => {
                    let Ok((len, from)) = received else { break };
                    client = Some(from);
                    forward(&server_side, None, &mut held_to_server,
                            &from_client[..len]).await;
                }
                received = server_side.recv(&mut from_server) => {
                    let Ok(len) = received else { break };
                    let Some(client) = client else { continue };
                    forward(&client_side, Some(client), &mut held_to_client,
                            &from_server[..len]).await;
                }
            }
        }
    });
    relay_addr
}

/// A 256 KiB echo through a path that reorders and duplicates every
/// datagram: handshake, exporter auth and the relayed stream must stay
/// byte-exact.
#[tokio::test]
async fn reordered_and_duplicated_datagrams_still_deliver() {
    let server = spawn_server(Mode::Accept).await;
    let relay = spawn_hostile_relay(server.addr).await;
    let stream = outbound()
        .connect_with_roots(
            &endpoint(relay),
            target(),
            Duration::from_secs(30),
            vec![server.cert.clone()],
        )
        .await
        .expect("connect through a hostile path");
    let payload: Vec<u8> = (0..256 * 1024).map(|index| (index % 251) as u8).collect();
    let (mut reader, mut writer) = tokio::io::split(stream);
    let write_payload = payload.clone();
    let expected = payload.clone();
    let transfer = async move {
        let write = async move {
            writer.write_all(&write_payload).await.expect("write");
            writer.shutdown().await.expect("shutdown");
        };
        let read = async move {
            let mut echoed = vec![0u8; expected.len()];
            reader.read_exact(&mut echoed).await.expect("read echo");
            echoed
        };
        tokio::join!(write, read)
    };
    let (_, echoed) = tokio::time::timeout(Duration::from_secs(30), transfer)
        .await
        .expect("transfer timed out");
    assert!(
        echoed == payload,
        "echoed payload differs from what was sent"
    );
}

/// A network change in the middle of a transfer: half the payload is written,
/// the socket is reopened under the live endpoint, the rest goes out on the
/// migrated path. The echoed bytes must be exactly the payload.
#[tokio::test]
async fn rebind_mid_transfer_keeps_stream_intact() {
    const SIZE: usize = 2 * 1024 * 1024;
    let server = spawn_server(Mode::Accept).await;
    let outbound = outbound_with_mode(UdpRelayMode::Native);
    let stream = outbound
        .connect_with_roots(
            &endpoint(server.addr),
            target(),
            Duration::from_secs(10),
            vec![server.cert.clone()],
        )
        .await
        .expect("connect");
    let payload: Vec<u8> = (0..SIZE).map(|index| (index % 251) as u8).collect();
    let (mut reader, mut writer) = tokio::io::split(stream);
    writer
        .write_all(&payload[..SIZE / 2])
        .await
        .expect("write first half");
    let stats = outbound.rebind();
    assert_eq!(stats.quic_sockets_rebound, 1, "{stats:?}");
    assert_eq!(stats.quic_rebind_failures, 0, "{stats:?}");
    let rest = payload[SIZE / 2..].to_vec();
    let write = async move {
        writer.write_all(&rest).await.expect("write second half");
        writer.shutdown().await.expect("shutdown");
    };
    let read = async move {
        let mut echoed = vec![0u8; SIZE];
        reader.read_exact(&mut echoed).await.expect("read echo");
        echoed
    };
    let (_, echoed) =
        tokio::time::timeout(Duration::from_secs(30), async { tokio::join!(write, read) })
            .await
            .expect("transfer timed out");
    assert!(echoed == payload, "echoed payload differs after rebind");
}

#[tokio::test]
async fn auth_and_tcp_echo() {
    let server = spawn_server(Mode::Accept).await;
    let mut stream = connect(&server).await.expect("connect");
    stream.write_all(b"ping").await.expect("write");
    let mut buf = [0u8; 4];
    stream.read_exact(&mut buf).await.expect("read echo");
    assert_eq!(&buf, b"ping");
}

/// T225: a network change reopens the TUIC socket under the live
/// endpoint; the same stream keeps echoing (QUIC connection migration).
#[tokio::test]
async fn network_change_migrates_live_connection() {
    let server = spawn_server(Mode::Accept).await;
    let outbound = outbound_with_mode(UdpRelayMode::Native);
    let mut stream = outbound
        .connect_with_roots(
            &endpoint(server.addr),
            target(),
            Duration::from_secs(5),
            vec![server.cert.clone()],
        )
        .await
        .expect("connect");
    stream.write_all(b"ping").await.expect("write");
    let mut buf = [0u8; 4];
    stream.read_exact(&mut buf).await.expect("read echo");
    assert_eq!(&buf, b"ping");

    let stats = outbound.rebind();
    assert_eq!(stats.quic_sockets_rebound, 1, "{stats:?}");
    assert_eq!(stats.quic_rebind_failures, 0, "{stats:?}");

    stream.write_all(b"pong").await.expect("write after rebind");
    let mut buf = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut buf))
        .await
        .expect("echo after migration must arrive in time")
        .expect("read echo after migration");
    assert_eq!(&buf, b"pong");
}

#[tokio::test]
async fn wrong_password_is_rejected() {
    let server = spawn_server(Mode::Accept).await;
    let bad = TuicOutbound::new(
        uuid(),
        SecretString::new("wrong password"),
        Congestion::Cubic,
        UdpRelayMode::Native,
        tls_options(),
        noop(),
    );
    let result = bad
        .connect_with_roots(
            &endpoint(server.addr),
            target(),
            Duration::from_secs(5),
            vec![server.cert.clone()],
        )
        .await;
    match result {
        // Auth rejection observed during connect (open/write failed) ...
        Err(OutboundError::Tuic(TuicError::Auth)) => {}
        Err(other) => panic!("expected an auth error, got {other:?}"),
        // ... or after it: the server close lands on the next read. The mock
        // closes with AUTH_FAILED_CODE, so the stream reports it as a
        // permission error rather than a generic connection loss.
        Ok(mut stream) => {
            let mut buf = [0u8; 1];
            let error = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf))
                .await
                .expect("read must not hang")
                .expect_err("connection must die");
            assert_eq!(
                error.kind(),
                std::io::ErrorKind::PermissionDenied,
                "{error}"
            );
        }
    }
}

#[tokio::test]
async fn udp_echo_native_mode() {
    let server = spawn_server(Mode::Accept).await;
    let mut session = open_udp(&server).await.expect("open UDP session");
    session.send(b"ping").await.expect("send");
    let reply = session.recv().await.expect("recv");
    assert_eq!(reply.as_ref(), b"ping");
}

/// T344: one associate id is one server-side UDP socket, so every
/// destination shares it and replies carry their real source address.
#[tokio::test]
async fn udp_endpoint_independent_mapping_reuses_one_association() {
    let server = spawn_server(Mode::Accept).await;
    let mut session = open_udp(&server).await.expect("open UDP session");
    assert!(session.multi_destination(), "TUIC maps per association");
    let first = Target {
        address: VlessAddress::Domain("one.example".into()),
        port: 53,
    };
    let second = Target {
        address: VlessAddress::Ipv4(std::net::Ipv4Addr::new(192, 0, 2, 7)),
        port: 443,
    };
    session.send_to(&first, b"one").await.expect("send one");
    let (source, payload) = session.recv_from().await.expect("recv one");
    assert_eq!(source, first);
    assert_eq!(payload.as_ref(), b"one");
    session.send_to(&second, b"two").await.expect("send two");
    let (source, payload) = session.recv_from().await.expect("recv two");
    assert_eq!(source, second);
    assert_eq!(payload.as_ref(), b"two");
    // The single-destination API keeps working on the same association.
    session.send(b"three").await.expect("send three");
    assert_eq!(session.recv().await.expect("recv three").as_ref(), b"three");
}

#[tokio::test]
async fn udp_echo_quic_mode() {
    let server = spawn_server(Mode::Accept).await;
    let mut session = open_udp_with_mode(&server, UdpRelayMode::Quic)
        .await
        .expect("open UDP session");
    session.send(b"ping").await.expect("send");
    let reply = session.recv().await.expect("recv");
    assert_eq!(reply.as_ref(), b"ping");
}

/// A burst goes out through one boxed future in both relay modes; every
/// datagram is encoded and sent. Native datagrams keep their order; quic-mode
/// replies ride separate server streams, so only the set is asserted.
#[tokio::test]
async fn udp_send_batch_echoes_every_datagram() {
    for mode in [UdpRelayMode::Native, UdpRelayMode::Quic] {
        let server = spawn_server(Mode::Accept).await;
        let mut session = open_udp_with_mode(&server, mode)
            .await
            .expect("open UDP session");
        let payloads: Vec<bytes::Bytes> = [b"one".as_slice(), b"two", b"three", b"four"]
            .into_iter()
            .map(bytes::Bytes::copy_from_slice)
            .collect();
        session.send_batch(&payloads).await.expect("send batch");
        let mut replies: Vec<bytes::Bytes> = Vec::new();
        for _ in &payloads {
            replies.push(session.recv().await.expect("recv"));
        }
        if mode == UdpRelayMode::Native {
            assert_eq!(replies, payloads);
        } else {
            replies.sort();
            let mut expected = payloads.clone();
            expected.sort();
            assert_eq!(replies, expected);
        }
    }
}

#[tokio::test]
async fn malformed_udp_datagram_is_protocol_error() {
    let server = spawn_server(Mode::MalformedUdp).await;
    let mut session = open_udp(&server).await.expect("open UDP session");
    let Err(error) = session.recv().await else {
        panic!("must fail");
    };
    match error {
        OutboundError::Tuic(TuicError::Protocol(message)) => {
            assert!(message.contains("truncated"), "{message}");
        }
        other => panic!("unexpected error: {other:?}"),
    }
}

#[tokio::test]
async fn silent_server_times_out() {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = socket.local_addr().expect("local addr");
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while socket.recv_from(&mut buf).await.is_ok() {}
    });
    // No server ever answers, so any trust anchor works: the handshake
    // cannot even start and the timeout must fire.
    let certified =
        rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).expect("certificate");
    let Err(error) = outbound()
        .connect_with_roots(
            &endpoint(addr),
            target(),
            Duration::from_millis(500),
            vec![certified.cert.der().clone()],
        )
        .await
    else {
        panic!("must time out");
    };
    assert!(matches!(error, OutboundError::Timeout(_)), "{error:?}");
}

#[tokio::test]
async fn unbound_outbound_reports_missing_endpoint() {
    let Err(error) = outbound().connect(target()).await else {
        panic!("must fail");
    };
    assert!(matches!(error, OutboundError::MissingEndpoint), "{error:?}");
    let Err(error) = outbound().open_udp(target()).await else {
        panic!("must fail");
    };
    assert!(matches!(error, OutboundError::MissingEndpoint), "{error:?}");
}

#[test]
fn factory_builds_tuic_from_config() {
    let factory = OutboundFactory::new(noop());
    let built = factory
        .build(&svwin_proto::config::OutboundConfig::Tuic {
            tag: "tuic".into(),
            endpoint: Endpoint {
                host: "proxy.example".into(),
                port: 443,
            },
            uuid: uuid(),
            password: SecretString::new(PASSWORD),
            congestion: Congestion::Bbr,
            udp_relay_mode: UdpRelayMode::Native,
            tls: svwin_proto::config::TlsOptions {
                server_name: Some("proxy.example".into()),
                alpn: vec![b"h3".to_vec()],
                ..svwin_proto::config::TlsOptions::default()
            },
        })
        .expect("build TUIC");
    assert!(matches!(built, BuiltOutbound::Tuic(_)));
}

#[test]
fn connect_header_matches_spec_bytes() {
    let mut out = Vec::new();
    out.push(VERSION);
    out.push(CMD_CONNECT);
    encode_address(&target(), &mut out).expect("encode");
    assert_eq!(
        out,
        vec![
            5, 1, 0, 11, b'e', b'x', b'a', b'm', b'p', b'l', b'e', b'.', b'c', b'o', b'm', 0x01,
            0xbb,
        ]
    );
}

#[test]
fn address_encoding_roundtrip() {
    for target in [
        target(),
        Target {
            address: VlessAddress::Ipv4("10.0.0.1".parse().expect("ipv4")),
            port: 80,
        },
        Target {
            address: VlessAddress::Ipv6("::1".parse().expect("ipv6")),
            port: 8443,
        },
    ] {
        let mut encoded = Vec::new();
        encode_address(&target, &mut encoded).expect("encode");
        let (decoded, consumed) = decode_address(&encoded).expect("decode");
        let (address, port) = decoded.expect("address present");
        assert_eq!(address, target.address);
        assert_eq!(port, target.port);
        assert_eq!(consumed, encoded.len());
    }
}

#[test]
fn packet_encoding_roundtrip() {
    let mut encoded = Vec::new();
    encode_packet(7, 42, 1, 0, Some(&target()), b"payload", &mut encoded).expect("encode");
    let packet = decode_packet(&encoded).expect("decode");
    assert_eq!(packet.assoc_id, 7);
    assert_eq!(packet.packet_id, 42);
    assert_eq!(packet.fragment_total, 1);
    assert_eq!(packet.fragment_id, 0);
    assert_eq!(packet.address.expect("address").1, 443);
    assert_eq!(&encoded[packet.payload_offset..], b"payload");
}

#[test]
fn packet_matches_spec_bytes() {
    let mut encoded = Vec::new();
    encode_packet(0x1234, 7, 1, 0, Some(&target()), b"hi", &mut encoded).expect("encode");
    let mut expected = vec![5, 2, 0x12, 0x34, 0x00, 0x07, 1, 0, 0, 2, 0, 11];
    expected.extend_from_slice(b"example.com");
    expected.extend_from_slice(&[0x01, 0xbb, b'h', b'i']);
    assert_eq!(encoded, expected);
}

#[test]
fn packet_with_no_address_roundtrips() {
    let mut encoded = Vec::new();
    encode_packet(1, 2, 2, 1, None, b"tail", &mut encoded).expect("encode");
    let packet = decode_packet(&encoded).expect("decode");
    assert!(packet.address.is_none());
    assert_eq!(&encoded[packet.payload_offset..], b"tail");
}

#[test]
fn truncated_packet_is_protocol_error() {
    let error = decode_packet(&[VERSION, CMD_PACKET, 0, 1]).expect_err("truncated");
    assert!(matches!(error, TuicError::Protocol(_)), "{error:?}");
}

#[test]
fn authenticate_command_matches_spec_bytes() {
    let uuid = uuid();
    let token = [0xab; 32];
    let request = authenticate_request(uuid, &token);
    assert_eq!(request.len(), AUTHENTICATE_LEN);
    assert_eq!(&request[..2], &[VERSION, CMD_AUTHENTICATE]);
    assert_eq!(&request[2..18], uuid.as_bytes());
    assert_eq!(&request[18..], &token);
}

#[test]
fn address_none_decodes_to_no_address() {
    let (address, consumed) = decode_address(&[0xff]).expect("none address");
    assert!(address.is_none());
    assert_eq!(consumed, 1);
}

#[test]
fn decode_address_rejects_malformed_fields() {
    let cases: &[&[u8]] = &[
        &[],
        &[0x03],                       // unknown address type
        &[0x00],                       // missing domain length
        &[0x00, 5, b'a'],              // truncated domain
        &[0x00, 2, 0xff, 0xfe, 0, 80], // domain is not UTF-8
        &[0x00, 1, b'a'],              // missing port
        &[0x01, 1, 2, 3, 4],           // truncated IPv4 port
        &[0x02, 1, 2, 3],              // truncated IPv6
    ];
    for data in cases {
        let error = decode_address(data).expect_err("malformed address accepted");
        assert!(
            matches!(error, TuicError::Protocol(_)),
            "{data:?}: {error:?}"
        );
    }
}

#[test]
fn decode_packet_rejects_wrong_version_command_and_heartbeat() {
    for data in [
        &[][..],                       // empty
        &[4, CMD_PACKET][..],          // wrong version
        &[VERSION][..],                // missing command
        &[VERSION, CMD_HEARTBEAT][..], // heartbeat is not a packet
        &[VERSION, CMD_CONNECT][..],   // wrong command
    ] {
        let error = decode_packet(data).expect_err("invalid packet accepted");
        assert!(
            matches!(error, TuicError::Protocol(_)),
            "{data:?}: {error:?}"
        );
    }
}

#[test]
fn decode_packet_rejects_length_mismatch() {
    let mut encoded = Vec::new();
    encode_packet(1, 1, 1, 0, None, b"hi", &mut encoded).expect("encode");

    let mut truncated = encoded.clone();
    truncated.pop();
    assert!(decode_packet(&truncated).is_err());

    let mut extended = encoded;
    extended.push(0);
    assert!(decode_packet(&extended).is_err());
}

#[test]
fn encode_packet_rejects_payload_larger_than_u16() {
    let payload = vec![0u8; usize::from(u16::MAX) + 1];
    let mut out = Vec::new();
    let error = encode_packet(1, 1, 1, 0, None, &payload, &mut out).expect_err("oversized");
    assert!(matches!(error, TuicError::Protocol(_)), "{error:?}");
    assert!(out.is_empty());
}

#[test]
fn encode_address_rejects_domain_longer_than_255_bytes() {
    let target = Target {
        address: VlessAddress::Domain("a".repeat(256).into()),
        port: 443,
    };
    let mut out = Vec::new();
    let error = encode_address(&target, &mut out).expect_err("domain too long");
    assert!(matches!(error, TuicError::Protocol(_)), "{error:?}");
}

#[test]
fn fragments_reassemble_in_order() {
    let mut set = super::Fragments::new(3);
    assert!(set.push(0, bytes::Bytes::from_static(b"a")).is_none());
    assert!(set.push(2, bytes::Bytes::from_static(b"c")).is_none());
    let joined = set
        .push(1, bytes::Bytes::from_static(b"b"))
        .expect("complete");
    assert_eq!(joined.as_ref(), b"abc");
}

#[test]
fn bbr_lite_is_the_default_controller() {
    let controller = outbound()
        .congestion_factory()
        .build(std::time::Instant::now(), 1200);
    assert!(
        controller
            .into_any()
            .is::<crate::outbound::quic_pacing::BbrLite>()
    );

    let controller = outbound()
        .with_bbr_lite(false)
        .congestion_factory()
        .build(std::time::Instant::now(), 1200);
    assert!(controller.into_any().is::<quinn::congestion::Cubic>());
}

#[test]
fn transport_config_matches_reference() {
    let transport = outbound().transport_config().expect("transport");
    let debug = format!("{transport:?}");
    for expected in [
        "stream_receive_window: 6291456",
        "receive_window: 15728640",
        "max_concurrent_uni_streams: 1024",
        "max_idle_timeout: Some(30000)",
        "keep_alive_interval: Some(10s)",
        // Shared QUIC tuning (`quic_tuning`).
        "initial_mtu: 1460",
        "min_mtu: 1200",
        "initial_rtt: 100ms",
        "enable_segmentation_offload: true",
    ] {
        assert!(debug.contains(expected), "missing {expected} in {debug}");
    }
    assert_eq!(
        outbound().endpoint_config().get_max_udp_payload_size(),
        1460
    );
}

#[tokio::test]
async fn heartbeat_datagram_is_sent() {
    let server = spawn_server(Mode::Accept).await;
    let _stream = connect(&server).await.expect("connect");
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(
        server.heartbeats.load(Ordering::Relaxed) >= 1,
        "no TUIC heartbeat datagram reached the server"
    );
}

#[tokio::test]
async fn hundred_parallel_streams() {
    let server = spawn_server(Mode::Accept).await;
    let outbound = outbound();
    let (connection, quic_endpoint, early) = outbound
        .open_connection(
            &endpoint(server.addr),
            super::Trust::Roots(vec![server.cert.clone()]),
        )
        .await
        .expect("QUIC connection");
    outbound
        .authenticate(&connection, early)
        .await
        .expect("auth");

    let mut tasks = Vec::new();
    for id in 0..100u8 {
        let outbound = outbound.clone();
        let connection = connection.clone();
        let quic_endpoint = quic_endpoint.clone();
        tasks.push(tokio::spawn(async move {
            let mut stream = outbound
                .open_tcp(&connection, quic_endpoint, target())
                .await
                .expect("open stream");
            let payload = [id; 256];
            stream.write_all(&payload).await.expect("write");
            let mut echo = [0u8; 256];
            stream.read_exact(&mut echo).await.expect("read echo");
            assert_eq!(echo, payload);
        }));
    }
    for task in tasks {
        task.await.expect("stream task");
    }
}

#[tokio::test]
async fn ten_megabyte_roundtrip() {
    const SIZE: usize = 10 * 1024 * 1024;
    let server = spawn_server(Mode::Accept).await;
    let stream = connect(&server).await.expect("connect");
    let (mut reader, mut writer) = tokio::io::split(stream);
    let payload: Vec<u8> = (0..SIZE).map(|index| (index % 251) as u8).collect();
    let expected = payload.clone();
    let transfer = async move {
        let write = async move {
            writer.write_all(&payload).await.expect("write");
            writer.shutdown().await.expect("shutdown");
        };
        let read = async move {
            let mut echo = vec![0u8; SIZE];
            reader.read_exact(&mut echo).await.expect("read echo");
            echo
        };
        tokio::join!(write, read)
    };
    let (_, echo) = tokio::time::timeout(Duration::from_secs(60), transfer)
        .await
        .expect("transfer timed out");
    assert_eq!(echo, expected);
}

#[tokio::test]
async fn half_close_keeps_read_side() {
    let server = spawn_server(Mode::Accept).await;
    let mut stream = connect(&server).await.expect("connect");
    stream.write_all(b"half").await.expect("write");
    stream.shutdown().await.expect("shutdown");
    let mut echo = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut echo))
        .await
        .expect("read timed out")
        .expect("read");
    assert_eq!(echo, b"half");
}

#[tokio::test]
async fn reconnect_after_connection_loss() {
    let server = spawn_server(Mode::CloseOnce).await;
    // The first connection is closed by the server right after auth.
    if let Ok(mut stream) = connect(&server).await {
        let _ = stream.write_all(b"gone").await;
        let mut buf = [0u8; 1];
        // Either an error or EOF; it must not hang.
        let _ = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf)).await;
    }
    // The endpoint still accepts: a fresh connector works.
    let mut stream = connect(&server).await.expect("reconnect");
    stream.write_all(b"back").await.expect("write");
    let mut buf = [0u8; 4];
    stream.read_exact(&mut buf).await.expect("read echo");
    assert_eq!(&buf, b"back");
}

fn session_cache(ttl: Duration) -> Arc<SessionCache> {
    Arc::new(SessionCache::new(ttl))
}

/// Nearest-rank percentile of sorted samples.
fn percentile(samples: &[Duration], percent: usize) -> Duration {
    let rank = (percent * samples.len()).div_ceil(100).max(1) - 1;
    samples[rank.min(samples.len() - 1)]
}

fn report(label: &str, samples: &mut [Duration]) {
    samples.sort_unstable();
    let p50 = percentile(samples, 50);
    let p95 = percentile(samples, 95);
    let mean = samples.iter().sum::<Duration>() / samples.len() as u32;
    eprintln!(
        "{label}: p50 {:.3} ms, p95 {:.3} ms, mean {:.3} ms (n={})",
        p50.as_secs_f64() * 1e3,
        p95.as_secs_f64() * 1e3,
        mean.as_secs_f64() * 1e3,
        samples.len()
    );
}

/// Manual measurement of 1-RTT vs resumed (0-RTT) time-to-first-stream:
/// `cargo test -p svwin-core --lib tuic::tests::measure -- --ignored --nocapture`.
#[tokio::test]
#[ignore = "manual measurement, not a correctness test"]
async fn measure_0rtt_latency() {
    use std::time::Instant;
    const SAMPLES: usize = 20;
    let server = spawn_server(Mode::Accept).await;
    let roots = vec![server.cert.clone()];

    let mut full_connect = Vec::with_capacity(SAMPLES);
    let mut full_auth = Vec::with_capacity(SAMPLES);
    for _ in 0..SAMPLES {
        let outbound = outbound().with_session_cache(session_cache(Duration::from_secs(60)));
        let start = Instant::now();
        let (connection, quic_endpoint, early) = outbound
            .open_connection(&endpoint(server.addr), super::Trust::Roots(roots.clone()))
            .await
            .expect("1-RTT connection");
        assert!(early.is_none());
        full_connect.push(start.elapsed());
        let start = Instant::now();
        outbound
            .authenticate(&connection, None)
            .await
            .expect("auth");
        full_auth.push(start.elapsed());
        drop((connection, quic_endpoint));
    }

    let cache = session_cache(Duration::from_secs(60));
    let outbound = outbound().with_session_cache(cache.clone());
    let (connection, quic_endpoint, _early) = outbound
        .open_connection(&endpoint(server.addr), super::Trust::Roots(roots.clone()))
        .await
        .expect("warm connection");
    wait_for_ticket(&cache).await;
    drop((connection, quic_endpoint));

    let mut resumed_connect = Vec::with_capacity(SAMPLES);
    let mut resumed_auth = Vec::with_capacity(SAMPLES);
    for _ in 0..SAMPLES {
        let start = Instant::now();
        let (connection, quic_endpoint, early) = outbound
            .open_connection(&endpoint(server.addr), super::Trust::Roots(roots.clone()))
            .await
            .expect("0-RTT connection");
        resumed_connect.push(start.elapsed());
        let early = early.expect("ticket must enable 0-RTT");
        let start = Instant::now();
        outbound
            .authenticate(&connection, Some(early))
            .await
            .expect("auth");
        resumed_auth.push(start.elapsed());
        wait_for_ticket(&cache).await;
        drop((connection, quic_endpoint));
    }

    report("tuic connect 1-RTT", &mut full_connect);
    report("tuic connect 0-RTT", &mut resumed_connect);
    report("tuic auth 1-RTT", &mut full_auth);
    report("tuic auth 0-RTT", &mut resumed_auth);
}

async fn wait_for_tokens(tokens: &Mutex<Vec<[u8; 32]>>, count: usize) {
    for _ in 0..300 {
        if tokens.lock().expect("token log").len() >= count {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("mock server did not read the auth token");
}

async fn wait_for_ticket(cache: &SessionCache) {
    let name = ServerName::try_from("localhost").expect("server name");
    // Safety bound, not a property: a loaded machine can delay the server's
    // post-handshake ticket for seconds, so wait for the event generously.
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    while !cache.has_ticket(&name) {
        assert!(
            std::time::Instant::now() < deadline,
            "mock server sent no TLS session ticket"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn zero_rtt_resumes_and_server_accepts() {
    let server = spawn_server(Mode::Accept).await;
    let cache = session_cache(Duration::from_secs(60));
    let outbound = outbound().with_session_cache(cache.clone());
    let roots = vec![server.cert.clone()];

    let (connection, quic_endpoint, early) = outbound
        .open_connection(&endpoint(server.addr), super::Trust::Roots(roots.clone()))
        .await
        .expect("first connection");
    assert!(early.is_none(), "no ticket yet: 1-RTT");
    wait_for_ticket(&cache).await;
    drop((connection, quic_endpoint));

    let (connection, quic_endpoint, early) = outbound
        .open_connection(&endpoint(server.addr), super::Trust::Roots(roots))
        .await
        .expect("second connection");
    assert!(
        early.expect("cached ticket must enable 0-RTT").await,
        "server accepts early data"
    );
    drop((connection, quic_endpoint));
}

#[tokio::test]
async fn zero_rtt_auth_and_relay() {
    // Safety bound, not a property: under a fully parallel workspace run the
    // mock QUIC handshake can take seconds, and 5 s used to expire (T341).
    const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
    let server = spawn_server(Mode::Accept).await;
    let cache = session_cache(Duration::from_secs(60));
    let outbound = outbound().with_session_cache(cache.clone());
    let roots = vec![server.cert.clone()];

    let mut first = outbound
        .connect_with_roots(
            &endpoint(server.addr),
            target(),
            CONNECT_TIMEOUT,
            roots.clone(),
        )
        .await
        .expect("first connect");
    first.write_all(b"warm").await.expect("write");
    let mut warm = [0u8; 4];
    first.read_exact(&mut warm).await.expect("read echo");
    wait_for_ticket(&cache).await;
    drop(first);

    // The handshake resumes from the ticket; auth and relay follow.
    let mut second = outbound
        .connect_with_roots(&endpoint(server.addr), target(), CONNECT_TIMEOUT, roots)
        .await
        .expect("0-RTT connect");
    second.write_all(b"early").await.expect("write");
    let mut echo = [0u8; 5];
    second.read_exact(&mut echo).await.expect("read echo");
    assert_eq!(&echo, b"early");
}

#[tokio::test]
async fn resumed_connections_use_distinct_auth_tokens() {
    let server = spawn_server(Mode::Accept).await;
    let cache = session_cache(Duration::from_secs(60));
    let outbound = outbound().with_session_cache(cache.clone());
    let roots = vec![server.cert.clone()];

    for index in 0..3 {
        let (connection, quic_endpoint, early) = outbound
            .open_connection(&endpoint(server.addr), super::Trust::Roots(roots.clone()))
            .await
            .expect("connection");
        outbound
            .authenticate(&connection, early)
            .await
            .expect("auth");
        // Keep the connection alive until the mock has read the auth stream:
        // dropping it immediately can discard the stream before delivery.
        wait_for_tokens(&server.tokens, index + 1).await;
        if index == 0 {
            wait_for_ticket(&cache).await;
        }
        drop((connection, quic_endpoint));
    }

    let tokens = server.tokens.lock().expect("token log");
    assert_eq!(tokens.len(), 3);
    for (index, token) in tokens.iter().enumerate() {
        assert!(
            !tokens[..index].contains(token),
            "connection {index} reused an exporter token"
        );
    }
}

#[tokio::test]
async fn rejected_zero_rtt_still_authenticates() {
    let server = spawn_server(Mode::Accept).await;
    let cache = session_cache(Duration::from_secs(60));
    let outbound = outbound().with_session_cache(cache.clone());
    let roots = vec![server.cert.clone()];

    let (connection, quic_endpoint, _early) = outbound
        .open_connection(&endpoint(server.addr), super::Trust::Roots(roots.clone()))
        .await
        .expect("first connection");
    wait_for_ticket(&cache).await;
    drop((connection, quic_endpoint));

    server.reject_early_data();
    let (connection, quic_endpoint, early) = outbound
        .open_connection(&endpoint(server.addr), super::Trust::Roots(roots))
        .await
        .expect("second connection");
    let early = early.expect("client still offers 0-RTT from its ticket");
    outbound
        .authenticate(&connection, Some(early))
        .await
        .expect("auth after rejected early data");
    drop((connection, quic_endpoint));
}

#[test]
fn auth_token_is_single_use() {
    let outbound = outbound();
    let token = [7u8; 32];
    assert!(outbound.authorize(&token).is_ok(), "first use is accepted");
    assert!(
        matches!(outbound.authorize(&token), Err(TuicError::Protocol(_))),
        "a repeated exporter token is a replay"
    );
    assert!(
        outbound.authorize(&[8u8; 32]).is_ok(),
        "a fresh token is accepted"
    );
}

#[tokio::test]
async fn expired_ticket_falls_back_to_full_handshake() {
    let server = spawn_server(Mode::Accept).await;
    let cache = session_cache(Duration::from_millis(100));
    let outbound = outbound().with_session_cache(cache.clone());
    let roots = vec![server.cert.clone()];
    let name = ServerName::try_from("localhost").expect("server name");

    let (connection, quic_endpoint, _early) = outbound
        .open_connection(&endpoint(server.addr), super::Trust::Roots(roots.clone()))
        .await
        .expect("first connection");
    wait_for_ticket(&cache).await;
    assert!(cache.has_ticket(&name));
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(!cache.has_ticket(&name), "ticket must expire after the TTL");
    drop((connection, quic_endpoint));

    let (connection, quic_endpoint, early) = outbound
        .open_connection(&endpoint(server.addr), super::Trust::Roots(roots))
        .await
        .expect("second connection");
    assert!(early.is_none(), "expired ticket must not enable 0-RTT");
    drop((connection, quic_endpoint));
}

// --- Persisted tickets across restarts (T249) ---------------------------

fn temp_ticket_path(tag: &str) -> (std::path::PathBuf, std::path::PathBuf) {
    use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, AtomicOrdering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "svwin-tuic-tickets-{tag}-{}-{seq}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("ticket test dir");
    let path = dir.join("quic-tickets.bin");
    (dir, path)
}

fn persisted_cache(ttl: Duration, path: &std::path::Path) -> Arc<SessionCache> {
    Arc::new(SessionCache::with_persist_path(
        ttl,
        Some(path.to_path_buf()),
        "tuic",
        vec![b"h3".to_vec()],
    ))
}

async fn wait_for_persisted(cache: &SessionCache) {
    let name = ServerName::try_from("localhost").expect("server name");
    // Same safety bound as `wait_for_ticket`: the worker writes the ticket
    // asynchronously and a loaded machine can delay it.
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    while !cache.has_persisted_ticket(&name) {
        assert!(
            std::time::Instant::now() < deadline,
            "ticket was not persisted to disk"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn persisted_ticket_survives_restart_zero_rtt() {
    let server = spawn_server(Mode::Accept).await;
    let roots = vec![server.cert.clone()];
    let (dir, path) = temp_ticket_path("restart");

    // First "process": a full dial whose ticket lands on disk.
    {
        let cache = persisted_cache(Duration::from_secs(60), &path);
        let outbound = outbound().with_session_cache(cache.clone());
        let mut stream = outbound
            .connect_with_roots(
                &endpoint(server.addr),
                target(),
                Duration::from_secs(5),
                roots.clone(),
            )
            .await
            .expect("seed connect");
        stream.write_all(b"warm").await.expect("write");
        let mut warm = [0u8; 4];
        stream.read_exact(&mut warm).await.expect("read echo");
        wait_for_ticket(&cache).await;
        wait_for_persisted(&cache).await;
    }

    // Restart: a brand-new cache (empty memory) over the same file must
    // offer the persisted ticket, and the server must accept early data.
    // TUIC still sends no application data in 0-RTT (its auth token is a
    // TLS exporter); resumption only skips the certificate flight.
    let cache = persisted_cache(Duration::from_secs(60), &path);
    assert!(!cache.has_ticket(&ServerName::try_from("localhost").unwrap()));
    let outbound = outbound().with_session_cache(cache);
    let (connection, quic_endpoint, early) = outbound
        .open_connection(&endpoint(server.addr), super::Trust::Roots(roots))
        .await
        .expect("restarted connection");
    assert!(
        early.expect("persisted ticket must enable 0-RTT").await,
        "server accepts early data from the persisted ticket"
    );
    outbound
        .authenticate(&connection, None)
        .await
        .expect("auth after restart");
    drop((connection, quic_endpoint));
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn corrupt_persisted_ticket_falls_back_and_recovers() {
    let server = spawn_server(Mode::Accept).await;
    let roots = vec![server.cert.clone()];
    let (dir, path) = temp_ticket_path("corrupt");

    {
        let cache = persisted_cache(Duration::from_secs(60), &path);
        let outbound = outbound().with_session_cache(cache.clone());
        let (_connection, quic_endpoint, _early) = outbound
            .open_connection(&endpoint(server.addr), super::Trust::Roots(roots.clone()))
            .await
            .expect("seed connection");
        wait_for_ticket(&cache).await;
        wait_for_persisted(&cache).await;
        drop((_connection, quic_endpoint));
    }

    let mut bytes = std::fs::read(&path).expect("ticket file");
    let at = bytes.len() / 2;
    bytes[at] ^= 0xFF;
    std::fs::write(&path, &bytes).expect("corrupt ticket file");

    let cache = persisted_cache(Duration::from_secs(60), &path);
    let fallback = outbound().with_session_cache(cache.clone());
    let (connection, quic_endpoint, early) = fallback
        .open_connection(&endpoint(server.addr), super::Trust::Roots(roots.clone()))
        .await
        .expect("connection after corruption");
    assert!(early.is_none(), "corrupt ticket must not enable 0-RTT");
    fallback
        .authenticate(&connection, None)
        .await
        .expect("auth falls back to a full handshake");
    wait_for_ticket(&cache).await;
    wait_for_persisted(&cache).await;
    drop((connection, quic_endpoint));

    let cache = persisted_cache(Duration::from_secs(60), &path);
    let outbound2 = outbound().with_session_cache(cache);
    let (connection, quic_endpoint, early) = outbound2
        .open_connection(&endpoint(server.addr), super::Trust::Roots(roots))
        .await
        .expect("connection after recovery");
    assert!(
        early.expect("recovered ticket must enable 0-RTT").await,
        "server accepts early data after recovery"
    );
    drop((connection, quic_endpoint));
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn expired_persisted_ticket_not_offered() {
    let server = spawn_server(Mode::Accept).await;
    let roots = vec![server.cert.clone()];
    let (dir, path) = temp_ticket_path("expired");

    {
        // 2 s, not 100 ms: persisted expiry has one-second granularity
        // (`extract_ticket` floors a sub-second TTL at 1 s), so a 100 ms TTL
        // can expire before the test even observes the persisted entry -
        // `wait_for_persisted` then races the clock and fails forever.
        let cache = persisted_cache(Duration::from_secs(2), &path);
        let outbound = outbound().with_session_cache(cache.clone());
        let (_connection, quic_endpoint, _early) = outbound
            .open_connection(&endpoint(server.addr), super::Trust::Roots(roots.clone()))
            .await
            .expect("seed connection");
        wait_for_ticket(&cache).await;
        wait_for_persisted(&cache).await;
        drop((_connection, quic_endpoint));
    }
    // Past the 2 s persisted expiry (plus the 1 s granularity margin).
    tokio::time::sleep(Duration::from_millis(3300)).await;

    let cache = persisted_cache(Duration::from_secs(60), &path);
    let outbound = outbound().with_session_cache(cache);
    let (connection, quic_endpoint, early) = outbound
        .open_connection(&endpoint(server.addr), super::Trust::Roots(roots))
        .await
        .expect("connection with expired persisted ticket");
    assert!(
        early.is_none(),
        "expired persisted ticket must not be offered"
    );
    drop((connection, quic_endpoint));
    let _ = std::fs::remove_dir_all(dir);
}

/// Byte counters of the loopback counting relay below.
struct ByteCounters {
    to_server: std::sync::atomic::AtomicU64,
    to_client: std::sync::atomic::AtomicU64,
}

/// Forwards UDP between one client and `server`, counting datagram bytes
/// in each direction. Used by the manual T249 measurement.
async fn spawn_counting_relay(server: SocketAddr) -> (SocketAddr, Arc<ByteCounters>) {
    use std::sync::atomic::AtomicU64;
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("relay bind");
    let addr = socket.local_addr().expect("relay addr");
    let counters = Arc::new(ByteCounters {
        to_server: AtomicU64::new(0),
        to_client: AtomicU64::new(0),
    });
    let counted = counters.clone();
    let socket = Arc::new(socket);
    tokio::spawn(async move {
        let mut client: Option<SocketAddr> = None;
        let mut buf = vec![0u8; 65_536];
        loop {
            let Ok((len, from)) = socket.recv_from(&mut buf).await else {
                return;
            };
            let packet = buf[..len].to_vec();
            if from == server {
                counted.to_client.fetch_add(len as u64, Ordering::Relaxed);
                if let Some(client) = client {
                    let socket = socket.clone();
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                        let _ = socket.send_to(&packet, client).await;
                    });
                }
            } else {
                counted.to_server.fetch_add(len as u64, Ordering::Relaxed);
                client = Some(from);
                let socket = socket.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    let _ = socket.send_to(&packet, server).await;
                });
            }
        }
    });
    (addr, counters)
}

#[cfg(target_os = "linux")]
fn process_cpu() -> Duration {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid out-pointer for the call's duration.
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_PROCESS_CPUTIME_ID, &mut ts) };
    assert_eq!(rc, 0, "clock_gettime(CLOCK_PROCESS_CPUTIME_ID)");
    Duration::new(ts.tv_sec.max(0) as u64, ts.tv_nsec.max(0) as u32)
}

#[cfg(not(target_os = "linux"))]
fn process_cpu() -> Duration {
    Duration::ZERO
}

fn median_duration(samples: &[Duration]) -> Duration {
    let mut sorted = samples.to_vec();
    sorted.sort_unstable();
    sorted[sorted.len() / 2]
}

fn median_u64(samples: &[u64]) -> u64 {
    let mut sorted = samples.to_vec();
    sorted.sort_unstable();
    sorted[sorted.len() / 2]
}

/// Manual T249 measurement: first dial after a restart, cold (ticket file
/// absent, the pre-T249 behaviour) vs warm (ticket file seeded by a fresh
/// seed dial), through a byte-counting relay adding 10 ms each way
/// (20 ms RTT) so segment savings are visible; the relay itself is on
/// loopback. A "restart" is a fresh session cache + outbound over the
/// same file; the server (and its ticket keys) lives throughout. CPU is
/// process CPU time — client, server and relay share the test process,
/// so the saving is the total handshake cost removed, not client-only.
/// Segments: connect return (`open_connection`), auth completion, and
/// first echo byte of a 16-byte round-trip. TUIC sends no early
/// application data, so its saving is below the handshake segment.
///
/// ```text
/// cargo test -p svwin-core --release --lib measure_persisted_restart -- --ignored --nocapture
/// ```
#[tokio::test]
#[ignore = "manual measurement, not a correctness test"]
async fn measure_persisted_restart_0rtt() {
    const SAMPLES: usize = 15;
    const PAYLOAD: [u8; 16] = *b"0123456789abcdef";
    let server = spawn_server(Mode::Accept).await;
    let roots = vec![server.cert.clone()];
    let (relay_addr, counters) = spawn_counting_relay(server.addr).await;
    let (dir, path) = temp_ticket_path("measure");

    // Each warm sample gets a freshly seeded ticket file: the server's
    // anti-replay rejects early data when the same ticket is presented
    // twice, so restoring one snapshot would measure rejections, not
    // resumption.
    let mut cold: Vec<(Duration, Duration, Duration, Duration, u64, u64)> = Vec::new();
    let mut warm: Vec<(Duration, Duration, Duration, Duration, u64, u64)> = Vec::new();
    for round in 0..SAMPLES {
        // Alternate order per round so host drift hits both variants.
        let order = if round % 2 == 0 {
            [false, true]
        } else {
            [true, false]
        };
        for &is_warm in &order {
            if is_warm {
                // Fresh seed dial (direct, outside the window): leaves a
                // brand-new ticket in the file for the measured dial.
                let seed_cache = persisted_cache(Duration::from_secs(60), &path);
                let seed_outbound = outbound().with_session_cache(seed_cache.clone());
                let mut seed = seed_outbound
                    .connect_with_roots(
                        &endpoint(server.addr),
                        target(),
                        Duration::from_secs(5),
                        roots.clone(),
                    )
                    .await
                    .expect("seed connect");
                seed.write_all(&PAYLOAD).await.expect("seed write");
                let mut seed_echo = [0u8; 16];
                seed.read_exact(&mut seed_echo).await.expect("seed echo");
                wait_for_ticket(&seed_cache).await;
                wait_for_persisted(&seed_cache).await;
                drop(seed);
            } else {
                let _ = std::fs::remove_file(&path);
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
            let tx0 = counters.to_server.load(Ordering::Relaxed);
            let rx0 = counters.to_client.load(Ordering::Relaxed);
            let cache = persisted_cache(Duration::from_secs(60), &path);
            let outbound = outbound().with_session_cache(cache.clone());
            let start = std::time::Instant::now();
            let cpu0 = process_cpu();
            let (connection, quic_endpoint, early) = outbound
                .open_connection(&endpoint(relay_addr), super::Trust::Roots(roots.clone()))
                .await
                .expect("measured connect");
            let t_connect = start.elapsed();
            let early_offered = early.is_some();
            let mut early_accepted = None;
            if let Some(accepted) = early {
                early_accepted = Some(accepted.await);
            }
            outbound
                .authenticate(&connection, None)
                .await
                .expect("measured auth");
            let t_auth = start.elapsed();
            let mut stream = outbound
                .open_tcp(&connection, quic_endpoint, target())
                .await
                .expect("measured tcp");
            stream.write_all(&PAYLOAD).await.expect("measured write");
            let mut echo = [0u8; 16];
            stream.read_exact(&mut echo).await.expect("measured echo");
            let wall = start.elapsed();
            let cpu = process_cpu().saturating_sub(cpu0);
            assert_eq!(&echo, &PAYLOAD);
            let tx = counters.to_server.load(Ordering::Relaxed) - tx0;
            let rx = counters.to_client.load(Ordering::Relaxed) - rx0;
            eprintln!(
                "SAMPLE proto=tuic variant={} early={early_offered} accepted={early_accepted:?} connect_ms={:.3} auth_ms={:.3} wall_ms={:.3} cpu_us={} tx={tx} rx={rx}",
                if is_warm { "warm" } else { "cold" },
                t_connect.as_secs_f64() * 1e3,
                t_auth.as_secs_f64() * 1e3,
                wall.as_secs_f64() * 1e3,
                cpu.as_micros()
            );
            (if is_warm { &mut warm } else { &mut cold })
                .push((t_connect, t_auth, wall, cpu, tx, rx));
            wait_for_ticket(&cache).await;
            wait_for_persisted(&cache).await;
            drop(stream);
            drop(connection);
        }
    }

    let report = |label: &str, samples: &[(Duration, Duration, Duration, Duration, u64, u64)]| {
        let connect: Vec<Duration> = samples.iter().map(|s| s.0).collect();
        let auth: Vec<Duration> = samples.iter().map(|s| s.1).collect();
        let wall: Vec<Duration> = samples.iter().map(|s| s.2).collect();
        let cpu: Vec<Duration> = samples.iter().map(|s| s.3).collect();
        let tx: Vec<u64> = samples.iter().map(|s| s.4).collect();
        let rx: Vec<u64> = samples.iter().map(|s| s.5).collect();
        let cpu_mean_us = cpu.iter().map(|d| d.as_micros()).sum::<u128>() / cpu.len() as u128;
        eprintln!(
            "MEDIAN proto=tuic variant={label} connect_ms={:.3} auth_ms={:.3} wall_ms={:.3} cpu_us={} cpu_mean_us={cpu_mean_us} tx={} rx={}",
            median_duration(&connect).as_secs_f64() * 1e3,
            median_duration(&auth).as_secs_f64() * 1e3,
            median_duration(&wall).as_secs_f64() * 1e3,
            median_duration(&cpu).as_micros(),
            median_u64(&tx),
            median_u64(&rx)
        );
        (
            median_duration(&connect),
            median_duration(&auth),
            median_duration(&wall),
            cpu_mean_us,
            median_u64(&tx),
            median_u64(&rx),
        )
    };
    let (cold_connect, cold_auth, cold_wall, cold_cpu, cold_tx, cold_rx) = report("cold", &cold);
    let (warm_connect, warm_auth, warm_wall, warm_cpu, warm_tx, warm_rx) = report("warm", &warm);
    eprintln!(
        "SAVING proto=tuic connect_ms={:.3} auth_ms={:.3} wall_ms={:.3} cpu_mean_us={} tx={} rx={}",
        (cold_connect.as_secs_f64() - warm_connect.as_secs_f64()) * 1e3,
        (cold_auth.as_secs_f64() - warm_auth.as_secs_f64()) * 1e3,
        (cold_wall.as_secs_f64() - warm_wall.as_secs_f64()) * 1e3,
        cold_cpu as i128 - warm_cpu as i128,
        cold_tx as i64 - warm_tx as i64,
        cold_rx as i64 - warm_rx as i64
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn ip_endpoint_without_server_name_uses_the_ip() {
    let endpoint = Endpoint {
        host: "203.0.113.1".to_owned(),
        port: 443,
    };
    let tls = TlsClientOptions::default();
    assert_eq!(
        super::server_name(&endpoint, &tls).expect("an IP is a certificate name"),
        "203.0.113.1"
    );
}

/// Manual bulk measurement through the local TUIC mock server (loopback,
/// full-duplex echo of `SIZE` bytes):
///
/// ```text
/// cargo test --release -p svwin-core --lib tuic::tests::measure_bulk -- --ignored --nocapture
/// ```
#[tokio::test]
#[ignore = "manual measurement, not a correctness test"]
async fn measure_bulk_cpu_per_mib() {
    use crate::outbound::measure;

    const SIZE: usize = 16 * 1024 * 1024;
    const RUNS: usize = 7;
    let server = spawn_server(Mode::Accept).await;
    let outbound = outbound();
    let payload: Vec<u8> = (0..SIZE).map(|index| (index % 251) as u8).collect();
    let mut cpu = Vec::with_capacity(RUNS);
    for run in 0..RUNS {
        let stream = outbound
            .connect_with_roots(
                &endpoint(server.addr),
                target(),
                Duration::from_secs(5),
                vec![server.cert.clone()],
            )
            .await
            .expect("connect");
        let (mut reader, mut writer) = tokio::io::split(stream);
        let write_payload = payload.clone();
        let expected = payload.clone();
        let (run_cpu, _) = measure::run("tuic-bulk", run, SIZE as u64, async move {
            let write = async move {
                writer.write_all(&write_payload).await.expect("write");
                writer.shutdown().await.expect("shutdown");
            };
            let read = async move {
                let mut echoed = vec![0u8; expected.len()];
                reader.read_exact(&mut echoed).await.expect("read echo");
                assert_eq!(echoed, expected);
            };
            tokio::join!(write, read);
        })
        .await;
        cpu.push(run_cpu);
    }
    measure::summary("tuic-bulk", SIZE as u64, cpu);
}

/// Manual UDP relay measurement across datagram sizes: `RUNS` echo round
/// trips of `BYTES` per size through one TUIC UDP session (native mode:
/// 512 B is one QUIC datagram; 1500/4096/9000 are fragmented at the path
/// MTU); prints CPU per datagram.
///
/// ```text
/// cargo test --release -p svwin-core --lib measure_udp_sizes -- --ignored --nocapture
/// ```
#[tokio::test]
#[ignore = "manual measurement, not a correctness test"]
async fn measure_udp_sizes_cpu_per_datagram() {
    use crate::outbound::measure::process_cpu;

    const RUNS: usize = 3;
    const BYTES: usize = 8 * 1024 * 1024;
    let server = spawn_server(Mode::Accept).await;
    let mut session = open_udp(&server).await.expect("udp session");
    for size in [512usize, 1500, 4096, 9000] {
        let payload = vec![0x5Au8; size];
        let datagrams = BYTES / size;
        for run in 0..RUNS {
            let cpu_start = process_cpu();
            let start = std::time::Instant::now();
            for _ in 0..datagrams {
                session.send(&payload).await.expect("send");
                let reply = session.recv().await.expect("recv");
                assert_eq!(reply.len(), payload.len());
            }
            let cpu = process_cpu() - cpu_start;
            let wall = start.elapsed();
            println!(
                "MEASURE tuic-udp-size size={size} run={run} datagrams={datagrams} \
                 cpu_us={} wall_ms={:.3} cpu_ns_per_datagram={:.1}",
                cpu.as_micros(),
                wall.as_secs_f64() * 1e3,
                cpu.as_secs_f64() * 1e9 / datagrams as f64
            );
        }
    }
}

/// Manual UDP relay measurement: `DATAGRAMS` echo round trips of a 512-byte
/// datagram through one TUIC UDP session (native mode); prints CPU per
/// datagram.
///
/// ```text
/// cargo test --release -p svwin-core --lib tuic::tests::measure_udp -- --ignored --nocapture
/// ```
#[tokio::test]
#[ignore = "manual measurement, not a correctness test"]
async fn measure_udp_cpu_per_datagram() {
    use std::time::Instant;

    const DATAGRAMS: usize = 20_000;
    const RUNS: usize = 5;

    fn cpu() -> Duration {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let mut ts = libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            // SAFETY: `ts` is a valid out-pointer for the call's duration.
            let rc = unsafe { libc::clock_gettime(libc::CLOCK_PROCESS_CPUTIME_ID, &mut ts) };
            assert_eq!(rc, 0, "clock_gettime(CLOCK_PROCESS_CPUTIME_ID)");
            Duration::new(ts.tv_sec.max(0) as u64, ts.tv_nsec.max(0) as u32)
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            Duration::ZERO
        }
    }

    let payload = [0x5Au8; 512];
    let server = spawn_server(Mode::Accept).await;
    let mut session = open_udp(&server).await.expect("udp session");
    for run in 0..RUNS {
        let start = Instant::now();
        let cpu_start = cpu();
        for _ in 0..DATAGRAMS {
            session.send(&payload).await.expect("send");
            let reply = session.recv().await.expect("recv");
            assert_eq!(reply.len(), payload.len());
        }
        let cpu = cpu() - cpu_start;
        let wall = start.elapsed();
        println!(
            "MEASURE tuic-udp run={run} datagrams={DATAGRAMS} cpu_us={} wall_ms={:.3} cpu_ns_per_datagram={:.1}",
            cpu.as_micros(),
            wall.as_secs_f64() * 1e3,
            cpu.as_secs_f64() * 1e9 / DATAGRAMS as f64
        );
    }
}

// --- T503: stress / adversarial oracles ---------------------------------
//
// Every test below is `#[ignore]`: they are long-running oracles, meant to
// be run with `--test-threads=1` (fd/task counts are process-wide and other
// tests running in parallel would make them noise):
//
// cargo test -p svwin-core --lib outbound::tuic::tests::stress \
//   -- --ignored --nocapture --test-threads=1

/// Open file descriptors of this process (the leak oracle for churn).
#[cfg(unix)]
fn open_fds() -> usize {
    std::fs::read_dir("/proc/self/fd")
        .expect("proc self fd")
        .count()
}

/// Async tasks alive on the current runtime (heartbeat and driver leaks).
fn alive_tasks() -> usize {
    tokio::runtime::Handle::current()
        .metrics()
        .num_alive_tasks()
}

/// Polls `condition` until it holds or the deadline passes: a property that
/// never holds is a leak or a hang, not a flaky wait.
async fn wait_until(what: &str, mut condition: impl FnMut() -> bool) {
    use std::time::Instant;
    let deadline = Instant::now() + Duration::from_secs(60);
    while !condition() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Sequential session churn: 200 complete TUIC dials, each one echoing one
/// byte and dropped. Every dial spawns a heartbeat task (and a QUIC driver);
/// afterwards fds and alive tasks must return to the idle baseline.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "stress oracle: run manually with --test-threads=1"]
async fn stress_session_churn_returns_fds_and_tasks_to_baseline() {
    let server = spawn_server(Mode::Accept).await;
    let outbound = outbound();
    let roots = vec![server.cert.clone()];
    drop(connect(&server).await.expect("warm connect"));
    tokio::time::sleep(Duration::from_millis(100)).await;
    let baseline_fds = open_fds();
    let baseline_tasks = alive_tasks();
    let sessions: usize = std::env::var("QUIC_STRESS_SESSIONS")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(200);

    for round in 0..sessions {
        let mut stream = outbound
            .connect_with_roots(
                &endpoint(server.addr),
                target(),
                Duration::from_secs(5),
                roots.clone(),
            )
            .await
            .unwrap_or_else(|error| panic!("round {round}: connect: {error:?}"));
        stream.write_all(b"x").await.expect("write");
        let mut echo = [0u8; 1];
        stream.read_exact(&mut echo).await.expect("read echo");
        drop(stream);
    }
    wait_until("the registry to prune", || {
        let _ = outbound.rebind();
        outbound.live_sockets.tracked() == 0
    })
    .await;
    wait_until("file descriptors to return", || {
        open_fds() <= baseline_fds + 2
    })
    .await;
    wait_until("tasks to finish", || alive_tasks() <= baseline_tasks + 2).await;
}

/// 100 concurrent full TUIC sessions on one outbound: shared exporter replay
/// set, shared session cache and 100 endpoints registering concurrently.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "stress oracle: run manually with --test-threads=1"]
async fn stress_hundred_concurrent_sessions_complete() {
    let server = spawn_server(Mode::Accept).await;
    let outbound = outbound();
    let roots = vec![server.cert.clone()];
    let mut tasks = Vec::new();
    for id in 0..100u8 {
        let outbound = outbound.clone();
        let address = endpoint(server.addr);
        let roots = roots.clone();
        tasks.push(tokio::spawn(async move {
            let payload = [id; 4096];
            let mut stream = outbound
                .connect_with_roots(&address, target(), Duration::from_secs(30), roots)
                .await
                .unwrap_or_else(|error| panic!("session {id}: connect: {error:?}"));
            stream.write_all(&payload).await.expect("write");
            let mut echo = vec![0u8; payload.len()];
            stream.read_exact(&mut echo).await.expect("read echo");
            assert_eq!(echo, payload, "session {id} echoed different bytes");
        }));
    }
    for task in tasks {
        task.await.expect("session task");
    }
}

/// Ten rebinds while an 8 MiB echo is in flight (see the Hysteria2 twin).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "stress oracle: run manually with --test-threads=1"]
async fn stress_repeated_rebinds_during_bulk_transfer() {
    const SIZE: usize = 8 * 1024 * 1024;
    let server = spawn_server(Mode::Accept).await;
    let outbound = outbound_with_mode(UdpRelayMode::Native);
    let stream = outbound
        .connect_with_roots(
            &endpoint(server.addr),
            target(),
            Duration::from_secs(10),
            vec![server.cert.clone()],
        )
        .await
        .expect("connect");
    let (mut reader, mut writer) = tokio::io::split(stream);
    let payload: Vec<u8> = (0..SIZE).map(|index| (index % 251) as u8).collect();
    let expected = payload.clone();

    let rebinder = {
        let outbound = outbound.clone();
        tokio::spawn(async move {
            for round in 0..10 {
                tokio::time::sleep(Duration::from_millis(5)).await;
                let stats = outbound.rebind();
                assert_eq!(stats.quic_rebind_failures, 0, "round {round}: {stats:?}");
                assert!(stats.quic_sockets_rebound <= 1, "round {round}: {stats:?}");
            }
        })
    };
    let write = async move {
        writer.write_all(&payload).await.expect("write");
        writer.shutdown().await.expect("shutdown");
    };
    let read = async move {
        let mut echoed = vec![0u8; SIZE];
        reader.read_exact(&mut echoed).await.expect("read echo");
        echoed
    };
    let (_, echoed) = tokio::time::timeout(Duration::from_secs(180), async {
        tokio::join!(write, read)
    })
    .await
    .expect("transfer timed out");
    rebinder.await.expect("rebinder task");
    assert!(echoed == expected, "echoed payload differs after rebinds");
}

/// UDP relay in `quic` mode: every datagram is one unidirectional stream in
/// each direction. A burst of 100 must all come back (the server mirrors each
/// stream) and the fd/task count must return to baseline after the session is
/// dropped (heartbeat task included).
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "stress oracle: run manually with --test-threads=1"]
async fn stress_quic_mode_stream_churn() {
    let server = spawn_server(Mode::Accept).await;
    let baseline_tasks = alive_tasks();
    let baseline_fds = open_fds();
    let mut session = open_udp_with_mode(&server, UdpRelayMode::Quic)
        .await
        .expect("open UDP session");
    let payloads: Vec<bytes::Bytes> = (0..100u8)
        .map(|id| bytes::Bytes::from(vec![id; 512]))
        .collect();
    session.send_batch(&payloads).await.expect("send batch");
    let mut replies: Vec<bytes::Bytes> = Vec::new();
    for _ in &payloads {
        replies.push(
            tokio::time::timeout(Duration::from_secs(10), session.recv())
                .await
                .expect("reply timed out")
                .expect("recv"),
        );
    }
    let mut expected = payloads.clone();
    replies.sort();
    expected.sort();
    assert_eq!(replies, expected, "quic-mode replies lost or corrupted");
    drop(session);
    wait_until("session tasks to finish", || {
        alive_tasks() <= baseline_tasks + 4
    })
    .await;
    wait_until("file descriptors to return", || {
        open_fds() <= baseline_fds + 2
    })
    .await;
}

/// Opening and dropping 100 UDP sessions: each owns a heartbeat task and a
/// QUIC endpoint. Nothing may accumulate.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "stress oracle: run manually with --test-threads=1"]
async fn stress_udp_session_open_close_churn() {
    let server = spawn_server(Mode::Accept).await;
    let baseline_tasks = alive_tasks();
    let baseline_fds = open_fds();
    for round in 0..100 {
        let mut session = open_udp(&server)
            .await
            .unwrap_or_else(|error| panic!("round {round}: open: {error:?}"));
        session.send(b"x").await.expect("send");
        let reply = session.recv().await.expect("recv");
        assert_eq!(reply.as_ref(), b"x");
        drop(session);
    }
    wait_until("heartbeat tasks to finish", || {
        alive_tasks() <= baseline_tasks + 4
    })
    .await;
    wait_until("file descriptors to return", || {
        open_fds() <= baseline_fds + 2
    })
    .await;
}

/// Mini-fuzz of the TUIC decoders: arbitrary bytes must produce a typed
/// error, never a panic (indexing past the address, length arithmetic).
#[test]
fn stress_decoders_never_panic_on_arbitrary_bytes() {
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state >> 32) as u8
    };
    for len in 0..=512usize {
        for _ in 0..64 {
            let data: Vec<u8> = (0..len).map(|_| next()).collect();
            let _ = decode_address(&data);
            let _ = decode_packet(&data);
            // Bias to the packet command so the header parser is reached.
            if len >= 2 {
                let mut framed = data.clone();
                framed[0] = VERSION;
                framed[1] = CMD_PACKET;
                let _ = decode_packet(&framed);
            }
        }
    }
}

/// Mixed soak: 60 rounds alternating TCP echo, UDP relay (native and quic
/// modes) and resumable connects, with a rebind every ten rounds. Afterwards
/// fds and tasks are back at their baseline.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "stress oracle: run manually with --test-threads=1"]
async fn stress_mixed_soak_keeps_resources_flat() {
    let server = spawn_server(Mode::Accept).await;
    let roots = vec![server.cert.clone()];
    let payload: Vec<u8> = (0..64 * 1024).map(|index| (index % 251) as u8).collect();
    let baseline_fds = open_fds();
    let baseline_tasks = alive_tasks();
    let outbound = outbound_with_mode(UdpRelayMode::Native);

    for round in 0..60 {
        let mode = if round % 3 == 0 {
            Some(UdpRelayMode::Native)
        } else if round % 3 == 1 {
            Some(UdpRelayMode::Quic)
        } else {
            None
        };
        match mode {
            Some(mode) => {
                let mut session = open_udp_with_mode(&server, mode)
                    .await
                    .unwrap_or_else(|error| panic!("round {round}: udp open: {error:?}"));
                let datagram = vec![round as u8; 900];
                session.send(&datagram).await.expect("udp send");
                let reply = tokio::time::timeout(Duration::from_secs(5), session.recv())
                    .await
                    .unwrap_or_else(|_| panic!("round {round}: udp echo timed out"))
                    .expect("udp reply");
                assert_eq!(reply.as_ref(), &datagram[..], "round {round}: udp echo");
                drop(session);
            }
            None => {
                let stream = outbound
                    .connect_with_roots(
                        &endpoint(server.addr),
                        target(),
                        Duration::from_secs(10),
                        roots.clone(),
                    )
                    .await
                    .unwrap_or_else(|error| panic!("round {round}: connect: {error:?}"));
                let (mut reader, mut writer) = tokio::io::split(stream);
                let write_payload = payload.clone();
                let read_expected = payload.clone();
                let transfer = async move {
                    let write = async move {
                        writer.write_all(&write_payload).await.expect("write");
                        writer.shutdown().await.expect("shutdown");
                    };
                    let read = async move {
                        let mut echoed = vec![0u8; read_expected.len()];
                        reader.read_exact(&mut echoed).await.expect("read echo");
                        assert_eq!(echoed, read_expected);
                    };
                    tokio::join!(write, read);
                };
                tokio::time::timeout(Duration::from_secs(20), transfer)
                    .await
                    .unwrap_or_else(|_| panic!("round {round}: transfer timed out"));
            }
        }
        if round % 10 == 9 {
            let stats = outbound.rebind();
            assert_eq!(stats.quic_rebind_failures, 0, "round {round}: {stats:?}");
        }
    }
    wait_until("the registry to prune", || {
        let _ = outbound.rebind();
        outbound.live_sockets.tracked() == 0
    })
    .await;
    wait_until("tasks to finish", || alive_tasks() <= baseline_tasks + 4).await;
    wait_until("file descriptors to return", || {
        open_fds() <= baseline_fds + 2
    })
    .await;
}

/// 0-RTT churn: after one warm handshake every dial resumes from the shared
/// cache (tickets are single-use, so each round waits for the next one).
/// Every resumed connection must authenticate and relay.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "stress oracle: run manually with --test-threads=1"]
async fn stress_zero_rtt_resume_churn() {
    let server = spawn_server(Mode::Accept).await;
    let cache = session_cache(Duration::from_secs(60));
    let outbound = outbound().with_session_cache(cache.clone());
    let roots = vec![server.cert.clone()];
    let mut warm = outbound
        .connect_with_roots(
            &endpoint(server.addr),
            target(),
            Duration::from_secs(5),
            roots.clone(),
        )
        .await
        .expect("warm connect");
    warm.write_all(b"warm").await.expect("warm write");
    let mut warm_echo = [0u8; 4];
    warm.read_exact(&mut warm_echo).await.expect("warm echo");
    drop(warm);
    for round in 0..30 {
        wait_for_ticket(&cache).await;
        let mut stream = outbound
            .connect_with_roots(
                &endpoint(server.addr),
                target(),
                Duration::from_secs(10),
                roots.clone(),
            )
            .await
            .unwrap_or_else(|error| panic!("round {round}: resume: {error:?}"));
        stream.write_all(b"early").await.expect("write");
        let mut echo = [0u8; 5];
        tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut echo))
            .await
            .unwrap_or_else(|_| panic!("round {round}: echo timed out"))
            .expect("read echo");
        assert_eq!(&echo, b"early");
        drop(stream);
    }
}
