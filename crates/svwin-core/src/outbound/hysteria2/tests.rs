//! Host tests for the Hysteria2 outbound against a local QUIC mock server.
//!
//! The mock speaks the same minimal HTTP/3 auth exchange and TCPRequest
//! framing as the client, so a passing test exercises the real QUIC
//! handshake (rustls + rcgen certificate), the auth status check and the
//! bidirectional stream, not just the codec helpers.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use svwin_proto::config::{Congestion, Endpoint, SecretString};
use svwin_proto::vless::VlessAddress;
use svwin_transport::tls::TlsClientOptions;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::h3::{self, H3Error};
use super::obfs::{ObfsUdpSocket, Salamander};
use super::{
    BrutalConfig, Hysteria2Config, Hysteria2Error, Hysteria2Outbound, PortHopping, QuicFingerprint,
    Trust, decode_udp_message, encode_tcp_request, encode_udp_message, format_address,
};
use crate::outbound::factory::{BuiltOutbound, OutboundFactory};
use crate::outbound::quic_replay::OneTimeTokens;
use crate::outbound::quic_session::SessionCache;
use crate::outbound::{
    BoxedStream, NoopProtector, Outbound, OutboundError, SharedProtector, Target, UdpSession,
};

const AUTH: &str = "correct horse battery staple";
const OBFS: &str = "salamander secret";

fn noop() -> SharedProtector {
    Arc::new(NoopProtector)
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

/// What the mock server does after reading the auth request.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// Check the password, answer 233, then echo TCP streams and datagrams.
    Accept,
    /// Answer 233 without `Hysteria-UDP`, then echo.
    NoUdp,
    /// Read the auth request and never answer.
    Silent,
    /// Answer with a truncated/ambiguous HTTP/3 response.
    Malformed,
    /// Authenticate, then refuse the TCP request.
    TcpError,
    /// Authenticate, then consume one TCP stream without echoing (upload
    /// benchmark) and answer `done` after the whole stream was read.
    Sink,
    /// Authenticate, echo one TCP stream, then close the whole connection.
    /// Only the first connection is closed; the endpoint keeps accepting so
    /// a reconnect can be tested.
    CloseOnce,
}

struct MockServer {
    addr: SocketAddr,
    cert: CertificateDer<'static>,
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

/// Server transport with room for 100 concurrent streams and datagrams.
fn server_transport() -> quinn::TransportConfig {
    let mut transport = quinn::TransportConfig::default();
    transport.max_concurrent_bidi_streams(quinn::VarInt::from_u32(1024));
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
    let close_once = Arc::new(AtomicBool::new(false));
    // Server-side anti-replay: a byte-identical auth request is accepted once.
    let replay = Arc::new(OneTimeTokens::new(Duration::from_secs(60), 256));
    tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            let close_once = close_once.clone();
            let replay = replay.clone();
            tokio::spawn(async move {
                let Ok(connection) = incoming.await else {
                    return;
                };
                handle_connection(connection, mode, close_once, replay).await;
            });
        }
    });
    MockServer {
        addr,
        cert,
        endpoint: handle,
        reject,
    }
}

/// Same as [`spawn_server`], but the server socket applies Salamander too.
async fn spawn_obfs_server() -> MockServer {
    let (tls, cert) = server_tls();
    let mut reject_tls = tls.clone();
    reject_tls.max_early_data_size = 0;
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).expect("QUIC server");
    let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    server_config.transport_config(Arc::new(server_transport()));
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
    socket.set_nonblocking(true).expect("nonblocking");
    let socket = tokio::net::UdpSocket::from_std(socket).expect("tokio socket");
    let obfs = Salamander::new(OBFS).expect("obfs key");
    let socket = Arc::new(ObfsUdpSocket::new(socket, obfs));
    let endpoint = quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        Some(server_config),
        socket,
        Arc::new(quinn::TokioRuntime),
    )
    .expect("endpoint");
    let addr = endpoint.local_addr().expect("local addr");
    let handle = endpoint.clone();
    let reject = quinn::ServerConfig::with_crypto(Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(reject_tls).expect("QUIC server"),
    ));
    let replay = Arc::new(OneTimeTokens::new(Duration::from_secs(60), 256));
    tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            let replay = replay.clone();
            tokio::spawn(async move {
                let Ok(connection) = incoming.await else {
                    return;
                };
                handle_connection(
                    connection,
                    Mode::Accept,
                    Arc::new(AtomicBool::new(false)),
                    replay,
                )
                .await;
            });
        }
    });
    MockServer {
        addr,
        cert,
        endpoint: handle,
        reject,
    }
}

/// RFC 9114 §4.3.1: a non-CONNECT request carries exactly one :method,
/// :scheme and :path, plus :authority.
fn validate_pseudo_headers(headers: &[(String, String)]) -> Result<(), &'static str> {
    for (name, expected) in [
        (":method", Some("POST")),
        (":scheme", Some("https")),
        (":path", Some("/auth")),
        (":authority", None),
    ] {
        match (header(headers, name), expected) {
            (None, _) => return Err(name),
            (Some(_), None) => {}
            (Some(value), Some(expected)) if value == expected => {}
            (Some(_), Some(_)) => return Err(name),
        }
    }
    Ok(())
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(entry, _)| entry == name)
        .map(|(_, value)| value.as_str())
}

/// The server-side one-time token of an auth request: its header set.
/// A replayed 0-RTT flight carries exactly the same bytes, hence the same
/// headers, while every fresh client request has a new random padding.
fn auth_token(headers: &[(String, String)]) -> Vec<u8> {
    let mut token = Vec::new();
    for (name, value) in headers {
        token.extend_from_slice(name.as_bytes());
        token.push(b'=');
        token.extend_from_slice(value.as_bytes());
        token.push(b'\n');
    }
    token
}

async fn handle_connection(
    connection: quinn::Connection,
    mode: Mode,
    close_once: Arc<AtomicBool>,
    replay: Arc<OneTimeTokens>,
) {
    let Ok((mut send, mut recv)) = connection.accept_bi().await else {
        return;
    };
    let Ok(headers) = h3::read_headers(&mut recv).await else {
        return;
    };
    if validate_pseudo_headers(&headers).is_err() {
        // quic-go rejects requests without :method/:scheme/:path.
        write_auth_response(&mut send, 400, false).await;
        connection.closed().await;
        return;
    }
    if !replay.consume(&auth_token(&headers)) {
        // The same bytes as an earlier request: a replayed 0-RTT flight.
        write_auth_response(&mut send, 403, false).await;
        connection.closed().await;
        return;
    }
    let auth = header(&headers, "hysteria-auth").unwrap_or_default();
    match mode {
        Mode::Silent => {
            // Hold the connection open; the client must time out.
            tokio::time::sleep(Duration::from_secs(30)).await;
            return;
        }
        Mode::Malformed => {
            // HEADERS frame with an empty payload: no QPACK prefix at all.
            let _ = send.write_all(&[0x01, 0x00]).await;
            let _ = send.finish();
            // Keep the connection until the client has read the frame.
            connection.closed().await;
            return;
        }
        Mode::Accept | Mode::NoUdp | Mode::TcpError | Mode::CloseOnce | Mode::Sink => {
            if auth != AUTH {
                write_auth_response(&mut send, 403, false).await;
                connection.closed().await;
                return;
            }
            write_auth_response(&mut send, 233, mode != Mode::NoUdp).await;
        }
    }

    // Datagram echo for the UDP relay tests.
    if matches!(mode, Mode::Accept | Mode::CloseOnce) {
        let datagram_connection = connection.clone();
        tokio::spawn(async move {
            while let Ok(datagram) = datagram_connection.read_datagram().await {
                if datagram_connection.send_datagram(datagram).is_err() {
                    return;
                }
            }
        });
    }

    let close_after = mode == Mode::CloseOnce && !close_once.swap(true, Ordering::SeqCst);
    while let Ok((mut send, mut recv)) = connection.accept_bi().await {
        if mode == Mode::TcpError {
            let _ = read_tcp_request(&mut recv).await;
            write_tcp_response(&mut send, false, "target unreachable").await;
            continue;
        }
        if close_after {
            let _ = read_tcp_request(&mut recv).await;
            write_tcp_response(&mut send, true, "").await;
            let _ = send.finish();
            connection.close(0u32.into(), b"test close");
            return;
        }
        if mode == Mode::Sink {
            tokio::spawn(async move {
                let Ok(_address) = read_tcp_request(&mut recv).await else {
                    return;
                };
                write_tcp_response(&mut send, true, "").await;
                let _ = tokio::io::copy(&mut recv, &mut tokio::io::sink()).await;
                // Tells the client that the whole upload was consumed.
                let _ = send.write_all(b"done").await;
                let _ = send.finish();
            });
            continue;
        }
        tokio::spawn(async move {
            let Ok(_address) = read_tcp_request(&mut recv).await else {
                return;
            };
            write_tcp_response(&mut send, true, "").await;
            let _ = tokio::io::copy(&mut recv, &mut send).await;
            let _ = send.finish();
        });
    }
}

async fn write_auth_response(send: &mut quinn::SendStream, status: u16, udp: bool) {
    let status = status.to_string();
    let mut headers = vec![(":status", status.as_str()), ("hysteria-cc-rx", "auto")];
    if udp {
        headers.push(("hysteria-udp", "true"));
    }
    let frame = h3::encode_headers(&headers).expect("encode auth response");
    let _ = send.write_all(&frame).await;
    let _ = send.finish();
}

async fn read_tcp_request(recv: &mut quinn::RecvStream) -> Result<String, H3Error> {
    let id = h3::read_varint(recv).await?;
    assert_eq!(id, 0x401, "TCPRequest frame id");
    let len = h3::read_varint(recv).await? as usize;
    let mut address = vec![0u8; len];
    tokio::io::AsyncReadExt::read_exact(recv, &mut address)
        .await
        .map_err(H3Error::Io)?;
    let padding = h3::read_varint(recv).await?;
    let mut skipped = vec![0u8; padding as usize];
    tokio::io::AsyncReadExt::read_exact(recv, &mut skipped)
        .await
        .map_err(H3Error::Io)?;
    Ok(String::from_utf8(address).expect("address is UTF-8"))
}

async fn write_tcp_response(send: &mut quinn::SendStream, ok: bool, message: &str) {
    let mut out = Vec::new();
    out.push(u8::from(!ok));
    h3::write_varint(message.len() as u64, &mut out).expect("varint");
    out.extend_from_slice(message.as_bytes());
    h3::write_varint(0, &mut out).expect("varint");
    send.write_all(&out).await.expect("write TCP response");
}

fn outbound(auth: &str, obfs: Option<Salamander>) -> Hysteria2Outbound {
    Hysteria2Outbound::new(SecretString::new(auth), obfs, tls_options(), 0, noop())
}

async fn connect(server: &MockServer, auth: &str) -> Result<BoxedStream, OutboundError> {
    outbound(auth, None)
        .connect_with_roots(
            &endpoint(server.addr),
            target(),
            Duration::from_secs(5),
            vec![server.cert.clone()],
        )
        .await
}

async fn open_udp(server: &MockServer) -> Result<Box<dyn UdpSession>, OutboundError> {
    outbound(AUTH, None)
        .open_udp_with_roots(
            &endpoint(server.addr),
            target(),
            Duration::from_secs(5),
            vec![server.cert.clone()],
        )
        .await
}

#[tokio::test]
async fn auth_success_opens_tcp_stream() {
    let server = spawn_server(Mode::Accept).await;
    let mut stream = connect(&server, AUTH).await.expect("connect");
    stream.write_all(b"ping").await.expect("write");
    let mut buf = [0u8; 4];
    stream.read_exact(&mut buf).await.expect("read echo");
    assert_eq!(&buf, b"ping");
}

/// T225: a network change reopens the QUIC socket under the live
/// endpoint; the same stream keeps echoing (connection migration), which
/// can only work if the server accepted packets from the new source
/// address on the existing connection — the old socket is closed, so a
/// broken migration would time out instead of echoing.
#[tokio::test]
async fn network_change_migrates_live_connection() {
    let server = spawn_server(Mode::Accept).await;
    let outbound = outbound(AUTH, None);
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

    let started = Instant::now();
    stream.write_all(b"pong").await.expect("write after rebind");
    let mut buf = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut buf))
        .await
        .expect("echo after migration must arrive in time")
        .expect("read echo after migration");
    assert_eq!(&buf, b"pong");
    eprintln!(
        "T225 hy2 migration: first echo after rebind in {:?}",
        started.elapsed()
    );
}

/// Same migration through the Salamander layer: the codec sits above the
/// rebindable socket, so the obfuscated stream must survive too.
#[tokio::test]
async fn network_change_migrates_live_obfuscated_connection() {
    let server = spawn_obfs_server().await;
    let obfs = Salamander::new(OBFS).expect("obfs key");
    let outbound = outbound(AUTH, Some(obfs));
    let mut stream = outbound
        .connect_with_roots(
            &endpoint(server.addr),
            target(),
            Duration::from_secs(5),
            vec![server.cert.clone()],
        )
        .await
        .expect("connect");
    let stats = outbound.rebind();
    assert_eq!(stats.quic_sockets_rebound, 1, "{stats:?}");
    stream
        .write_all(b"obfuscated")
        .await
        .expect("write after rebind");
    let mut buf = [0u8; 10];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut buf))
        .await
        .expect("echo after migration must arrive in time")
        .expect("read echo after migration");
    assert_eq!(&buf, b"obfuscated");
}

#[tokio::test]
async fn wrong_password_is_auth_error() {
    let server = spawn_server(Mode::Accept).await;
    let error = connect(&server, "wrong").await.err().expect("must fail");
    match error {
        OutboundError::Hysteria2(Hysteria2Error::Auth { status }) => assert_eq!(status, 403),
        other => panic!("unexpected error: {other:?}"),
    }
}

#[tokio::test]
async fn tcp_error_response_is_reported() {
    let server = spawn_server(Mode::TcpError).await;
    let error = connect(&server, AUTH).await.err().expect("must fail");
    match error {
        OutboundError::Hysteria2(Hysteria2Error::Tcp(message)) => {
            assert!(message.contains("target unreachable"), "{message}");
        }
        other => panic!("unexpected error: {other:?}"),
    }
}

#[tokio::test]
async fn silent_server_times_out() {
    let server = spawn_server(Mode::Silent).await;
    let error = outbound(AUTH, None)
        .connect_with_roots(
            &endpoint(server.addr),
            target(),
            Duration::from_millis(500),
            vec![server.cert.clone()],
        )
        .await
        .err()
        .expect("must time out");
    assert!(matches!(error, OutboundError::Timeout(_)), "{error:?}");
}

#[tokio::test]
async fn malformed_auth_response_is_protocol_error() {
    let server = spawn_server(Mode::Malformed).await;
    let error = connect(&server, AUTH).await.err().expect("must fail");
    match error {
        OutboundError::Hysteria2(Hysteria2Error::H3(H3Error::Truncated)) => {}
        other => panic!("unexpected error: {other:?}"),
    }
}

#[tokio::test]
async fn salamander_obfs_end_to_end() {
    let server = spawn_obfs_server().await;
    let mut stream = outbound(AUTH, Some(Salamander::new(OBFS).expect("obfs key")))
        .connect_with_roots(
            &endpoint(server.addr),
            target(),
            Duration::from_secs(5),
            vec![server.cert.clone()],
        )
        .await
        .expect("connect through obfs");
    stream.write_all(b"obfuscated").await.expect("write");
    let mut buf = [0u8; 10];
    stream.read_exact(&mut buf).await.expect("read echo");
    assert_eq!(&buf, b"obfuscated");
}

#[tokio::test]
async fn salamander_obfs_bulk_echo_uses_segmented_sends() {
    // 2 MiB in each direction: larger than the GSO batch, the stream window
    // and the receive batching, so both the `sendmmsg` and `recvmmsg` paths of
    // `ObfsUdpSocket` have to run for the echo to arrive intact.
    const SIZE: usize = 2 * 1024 * 1024;
    let server = spawn_obfs_server().await;
    let stream = outbound(AUTH, Some(Salamander::new(OBFS).expect("obfs key")))
        .connect_with_roots(
            &endpoint(server.addr),
            target(),
            Duration::from_secs(15),
            vec![server.cert.clone()],
        )
        .await
        .expect("connect through obfs");
    let (mut read, mut write) = tokio::io::split(stream);
    let payload: Vec<u8> = (0..SIZE).map(|index| (index % 251) as u8).collect();
    let expected = payload.clone();
    let writer = tokio::spawn(async move {
        write.write_all(&payload).await.expect("write");
        write.shutdown().await.expect("shutdown");
    });
    let mut echo = vec![0u8; SIZE];
    read.read_exact(&mut echo).await.expect("read echo");
    writer.await.expect("writer task");
    assert!(
        echo == expected,
        "echoed payload differs from what was sent"
    );
}

#[tokio::test]
async fn unbound_outbound_reports_missing_endpoint() {
    let error = outbound(AUTH, None)
        .connect(target())
        .await
        .err()
        .expect("must fail");
    assert!(matches!(error, OutboundError::MissingEndpoint), "{error:?}");
}

#[tokio::test]
async fn factory_builds_hysteria2_from_settings() {
    let factory = OutboundFactory::new(noop());
    let built = factory.build_hysteria2(Hysteria2Config {
        endpoint: Endpoint {
            host: "proxy.example".into(),
            port: 443,
        },
        auth: SecretString::new(AUTH),
        obfs: None,
        tls: tls_options(),
        max_rx_bps: 0,
        congestion: Congestion::Bbr,
        fingerprint: QuicFingerprint::None,
        brutal: None,
        port_hopping: None,
    });
    assert!(matches!(built, BuiltOutbound::Hysteria2(_)));
}

#[test]
fn salamander_golden_vector_from_blake2b() {
    // Independent vector: BLAKE2b-256("secret" || 000102..07) computed with
    // Python's hashlib, payload "hysteria2".
    let mut packet = hex::decode("0001020304050607e35197500bba76dc00");
    let payload_len = Salamander::new("secret")
        .expect("obfs key")
        .deobfuscate(&mut packet)
        .expect("deobfuscate");
    assert_eq!(&packet[..payload_len], b"hysteria2");
}

#[test]
fn salamander_roundtrip_and_wrong_key() {
    let obfs = Salamander::new(OBFS).expect("obfs key");
    let payload = b"a QUIC-looking datagram";
    let mut packet = Vec::new();
    obfs.obfuscate_into(payload, &mut packet)
        .expect("obfuscate");
    assert_ne!(&packet[8..], payload, "payload must be encrypted");

    let mut decoded = packet.clone();
    let len = obfs.deobfuscate(&mut decoded).expect("deobfuscate");
    assert_eq!(&decoded[..len], payload);

    let mut wrong = packet;
    let len = Salamander::new("wrong")
        .expect("obfs key")
        .deobfuscate(&mut wrong)
        .expect("deobfuscate");
    assert_ne!(&wrong[..len], payload);
}

#[test]
fn salamander_rejects_short_password() {
    let error = Salamander::new("abc").expect_err("3-byte key is too weak");
    assert!(matches!(error, super::obfs::ObfsError::WeakKey(3)));
    assert!(Salamander::new("abcd").is_ok());
}

#[test]
fn salamander_rejects_short_datagram() {
    let mut packet = [0u8; 8];
    let error = Salamander::new(OBFS)
        .expect("obfs key")
        .deobfuscate(&mut packet)
        .expect_err("8 bytes is only a salt");
    assert!(matches!(error, super::obfs::ObfsError::TooShort(8)));
}

#[test]
fn auth_request_headers_match_spec() {
    let outbound = Hysteria2Outbound::new(
        SecretString::new(AUTH),
        None,
        tls_options(),
        1_000_000,
        noop(),
    );
    let request = outbound
        .auth_request_with_padding("pinned-padding")
        .expect("auth request");

    let mut pos = 0;
    assert_eq!(
        h3::decode_varint(&request, &mut pos).expect("frame type"),
        h3::FRAME_HEADERS
    );
    let len = h3::decode_varint(&request, &mut pos).expect("frame length");
    assert_eq!(request.len(), pos + len as usize);

    let headers = h3::decode_headers(&request[pos..]).expect("decode auth headers");
    let get = |name: &str| {
        headers
            .iter()
            .find(|(entry, _)| entry == name)
            .map(|(_, value)| value.as_str())
    };
    assert_eq!(get(":method"), Some("POST"));
    assert_eq!(get(":scheme"), Some("https"));
    assert_eq!(get(":path"), Some("/auth"));
    assert_eq!(get(":authority"), Some("hysteria"));
    assert_eq!(get("hysteria-auth"), Some(AUTH));
    assert_eq!(get("hysteria-cc-rx"), Some("1000000"));
    assert_eq!(get("hysteria-padding"), Some("pinned-padding"));
    assert_eq!(headers.len(), 7, "unexpected extra headers: {headers:?}");
}

#[test]
fn auth_request_with_zero_rate_reports_zero_cc_rx() {
    let outbound = outbound(AUTH, None);
    let request = outbound
        .auth_request_with_padding("p")
        .expect("auth request");
    let mut pos = 0;
    h3::decode_varint(&request, &mut pos).expect("frame type");
    let len = h3::decode_varint(&request, &mut pos).expect("frame length");
    let headers = h3::decode_headers(&request[pos..pos + len as usize]).expect("decode");
    assert!(headers.contains(&("hysteria-cc-rx".to_string(), "0".to_string())));
}

#[test]
fn tcp_request_matches_spec_bytes() {
    let request = encode_tcp_request(&target()).expect("encode");
    let mut expected = vec![0x44, 0x01]; // varint 0x401
    expected.push(15); // varint address length
    expected.extend_from_slice(b"example.com:443");
    assert_eq!(&request[..expected.len()], expected);
    // Padding length is a varint in hysteria's [64, 512) range.
    let mut pos = expected.len();
    let padding = h3::decode_varint(&request, &mut pos).expect("padding length");
    assert!((64..512).contains(&padding), "padding {padding}");
    assert_eq!(request.len(), pos + padding as usize);
}

#[test]
fn udp_message_matches_spec_bytes() {
    let encoded =
        encode_udp_message(0x0102_0304, 0x0506, 0, 1, "example.com:443", b"hi").expect("encode");
    let mut expected = vec![1, 2, 3, 4, 5, 6, 0, 1];
    expected.push(15); // varint address length
    expected.extend_from_slice(b"example.com:443");
    expected.extend_from_slice(b"hi");
    assert_eq!(encoded, expected);

    let decoded = decode_udp_message(&encoded).expect("decode");
    assert_eq!(decoded.session_id, 0x0102_0304);
    assert_eq!(decoded.packet_id, 0x0506);
    assert_eq!(decoded.fragment_id, 0);
    assert_eq!(decoded.fragment_count, 1);
    assert_eq!(&encoded[decoded.payload_offset..], b"hi");
}

#[test]
fn truncated_udp_message_is_protocol_error() {
    let error = decode_udp_message(&[0, 0, 0, 1, 0, 0]).expect_err("truncated");
    assert!(matches!(error, Hysteria2Error::Protocol(_)), "{error:?}");
}

#[test]
fn udp_fragments_reassemble_in_order() {
    let mut set = super::UdpFragments::new(3);
    assert!(set.push(0, bytes::Bytes::from_static(b"a")).is_none());
    assert!(set.push(2, bytes::Bytes::from_static(b"c")).is_none());
    let joined = set
        .push(1, bytes::Bytes::from_static(b"b"))
        .expect("complete");
    assert_eq!(joined.as_ref(), b"abc");
}

#[test]
fn address_format_brackets_ipv6() {
    let target = Target {
        address: VlessAddress::Ipv6("::1".parse().expect("ipv6")),
        port: 8443,
    };
    assert_eq!(format_address(&target), "[::1]:8443");
    let target = Target {
        address: VlessAddress::Ipv4("10.0.0.1".parse().expect("ipv4")),
        port: 80,
    };
    assert_eq!(format_address(&target), "10.0.0.1:80");
}

#[test]
fn transport_config_matches_hysteria_defaults() {
    let transport = outbound(AUTH, None).transport_config().expect("transport");
    let debug = format!("{transport:?}");
    for expected in [
        "stream_receive_window: 8388608",
        "receive_window: 20971520",
        "max_idle_timeout: Some(30000)",
        "keep_alive_interval: Some(10s)",
        // Shared QUIC tuning (`quic_tuning`): 1460-byte UDP payload without a
        // PMTUD ramp, 1200-byte floor, 100 ms initial RTT, explicit GSO.
        "initial_mtu: 1460",
        "min_mtu: 1200",
        "initial_rtt: 100ms",
        "enable_segmentation_offload: true",
    ] {
        assert!(debug.contains(expected), "missing {expected} in {debug}");
    }
    assert_eq!(
        outbound(AUTH, None)
            .endpoint_config()
            .get_max_udp_payload_size(),
        1460
    );
}

#[test]
fn obfs_transport_config_reserves_the_salt_overhead() {
    let obfs = Salamander::new(OBFS).expect("obfs key");
    let transport = outbound(AUTH, Some(obfs))
        .transport_config()
        .expect("transport");
    let debug = format!("{transport:?}");
    assert!(
        debug.contains("initial_mtu: 1452"),
        "salamander adds 8 bytes per datagram: {debug}"
    );
    let obfs = Salamander::new(OBFS).expect("obfs key");
    assert_eq!(
        outbound(AUTH, Some(obfs))
            .endpoint_config()
            .get_max_udp_payload_size(),
        1452
    );
}

#[test]
fn chrome_fingerprint_sets_captured_parameters() {
    let outbound = outbound(AUTH, None).with_fingerprint(QuicFingerprint::Chrome);
    let transport = outbound.transport_config().expect("transport");
    let debug = format!("{transport:?}");
    for expected in [
        "stream_receive_window: 6291456",
        "receive_window: 15728640",
        "max_concurrent_bidi_streams: 100",
        "max_concurrent_uni_streams: 103",
        "max_idle_timeout: Some(30000)",
        "initial_mtu: 1250",
    ] {
        assert!(debug.contains(expected), "missing {expected} in {debug}");
    }
    assert_eq!(outbound.endpoint_config().get_max_udp_payload_size(), 1472);
}

#[test]
fn firefox_fingerprint_sets_captured_parameters() {
    let outbound = outbound(AUTH, None).with_fingerprint(QuicFingerprint::Firefox);
    let transport = outbound.transport_config().expect("transport");
    let debug = format!("{transport:?}");
    for expected in [
        "stream_receive_window: 12582912",
        "receive_window: 25165824",
        "max_concurrent_uni_streams: 100",
        "initial_mtu: 1252",
    ] {
        assert!(debug.contains(expected), "missing {expected} in {debug}");
    }
    assert_eq!(outbound.endpoint_config().get_max_udp_payload_size(), 65527);
}

#[test]
fn brutal_is_selected_and_zero_rate_falls_back_to_bbr_lite() {
    let brutal = outbound(AUTH, None).with_brutal(BrutalConfig::new(80));
    let controller = brutal.congestion_factory().build(Instant::now(), 1200);
    assert!(controller.into_any().is::<super::brutal::Brutal>());

    // A zero Brutal rate falls back to the default BBR-like controller.
    let fallback = outbound(AUTH, None).with_brutal(BrutalConfig::new(0));
    let controller = fallback.congestion_factory().build(Instant::now(), 1200);
    assert!(
        controller
            .into_any()
            .is::<crate::outbound::quic_pacing::BbrLite>()
    );

    // With bbr-lite off, the configured controller (BBR here) is used.
    let plain = outbound(AUTH, None)
        .with_brutal(BrutalConfig::new(0))
        .with_bbr_lite(false);
    let controller = plain.congestion_factory().build(Instant::now(), 1200);
    assert!(controller.into_any().is::<quinn::congestion::Bbr>());
}

#[tokio::test]
async fn port_hopping_overrides_the_endpoint_port() {
    let server = spawn_server(Mode::Accept).await;
    // The endpoint points at a dead port; hopping redirects to the server.
    let dead = SocketAddr::new(server.addr.ip(), 1);
    let hopping =
        PortHopping::new(vec![server.addr.port()], Duration::from_secs(60)).expect("hopping");
    let mut stream = outbound(AUTH, None)
        .with_port_hopping(hopping)
        .connect_with_roots(
            &endpoint(dead),
            target(),
            Duration::from_secs(5),
            vec![server.cert.clone()],
        )
        .await
        .expect("connect through the hopped port");
    stream.write_all(b"hopped").await.expect("write");
    let mut buf = [0u8; 6];
    stream.read_exact(&mut buf).await.expect("read echo");
    assert_eq!(&buf, b"hopped");
}

#[tokio::test]
async fn failed_connect_advances_the_hop_cursor() {
    let server = spawn_server(Mode::Accept).await;
    // Port 1 is dead: the first attempt has to fail and rotate to the server.
    let hopping =
        PortHopping::new(vec![1, server.addr.port()], Duration::from_secs(60)).expect("hopping");
    let outbound = outbound(AUTH, None).with_port_hopping(hopping.clone());
    let first = outbound
        .connect_with_roots(
            &endpoint(server.addr),
            target(),
            Duration::from_millis(500),
            vec![server.cert.clone()],
        )
        .await;
    assert!(first.is_err(), "port 1 cannot answer");
    assert_eq!(hopping.selected(), server.addr.port());
    outbound
        .connect_with_roots(
            &endpoint(server.addr),
            target(),
            Duration::from_secs(5),
            vec![server.cert.clone()],
        )
        .await
        .expect("second attempt uses the next port");
}

#[tokio::test]
async fn udp_echo_roundtrip() {
    let server = spawn_server(Mode::Accept).await;
    let mut session = open_udp(&server).await.expect("open UDP session");
    session.send(b"ping").await.expect("send");
    let reply = session.recv().await.expect("recv");
    assert_eq!(reply.as_ref(), b"ping");
    // The reference caps a relayed UDP payload at 4096 bytes.
    let error = session.send(&[0u8; 4097]).await.expect_err("too large");
    assert!(matches!(error, OutboundError::Hysteria2(_)), "{error:?}");
}

/// T344: one session id is one server-side UDP socket, so every destination
/// shares it and replies carry their real source address.
#[tokio::test]
async fn udp_endpoint_independent_mapping_reuses_one_association() {
    let server = spawn_server(Mode::Accept).await;
    let mut session = open_udp(&server).await.expect("open UDP session");
    assert!(
        session.multi_destination(),
        "Hysteria2 maps per association"
    );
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
async fn udp_requires_server_support() {
    let server = spawn_server(Mode::NoUdp).await;
    let error = open_udp(&server).await.err().expect("must fail");
    assert!(
        matches!(error, OutboundError::Hysteria2(Hysteria2Error::UdpDisabled)),
        "{error:?}"
    );
}

/// A burst goes out through one boxed future: every datagram is encoded and
/// sent, and the mock echoes each of them.
#[tokio::test]
async fn udp_send_batch_echoes_every_datagram() {
    let server = spawn_server(Mode::Accept).await;
    let mut session = open_udp(&server).await.expect("open UDP session");
    let payloads: Vec<bytes::Bytes> = [b"one".as_slice(), b"two", b"three", b"four"]
        .into_iter()
        .map(bytes::Bytes::copy_from_slice)
        .collect();
    session.send_batch(&payloads).await.expect("send batch");
    for expected in &payloads {
        let reply = session.recv().await.expect("recv");
        assert_eq!(&reply, expected);
    }
}

#[tokio::test]
async fn hundred_parallel_streams() {
    let server = spawn_server(Mode::Accept).await;
    let outbound = outbound(AUTH, None);
    let (connection, quic_endpoint, early) = outbound
        .open_connection(
            &endpoint(server.addr),
            Trust::Roots(vec![server.cert.clone()]),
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
    let stream = connect(&server, AUTH).await.expect("connect");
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
    let mut stream = connect(&server, AUTH).await.expect("connect");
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
    // The first connection is closed by the server once the TCP stream opens.
    if let Ok(mut stream) = connect(&server, AUTH).await {
        let _ = stream.write_all(b"gone").await;
        let mut buf = [0u8; 1];
        // Either an error or EOF; it must not hang.
        let _ = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf)).await;
    }
    // The endpoint still accepts: a fresh connector works.
    let mut stream = connect(&server, AUTH).await.expect("reconnect");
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

/// A UDP relay that delays every datagram by `one_way`, emulating an RTT
/// without root or traffic control. Only the manual benchmark uses it.
struct LatencyRelay {
    addr: SocketAddr,
    _task: tokio::task::JoinHandle<()>,
}

async fn spawn_latency_relay(server: SocketAddr, one_way: Duration) -> LatencyRelay {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("relay bind");
    let addr = socket.local_addr().expect("relay addr");
    let socket = Arc::new(socket);
    let task = tokio::spawn(async move {
        let mut client: Option<SocketAddr> = None;
        let mut buf = vec![0u8; 65_536];
        loop {
            let Ok((len, from)) = socket.recv_from(&mut buf).await else {
                return;
            };
            let packet = buf[..len].to_vec();
            let to = if from == server {
                match client {
                    Some(client) => client,
                    None => continue,
                }
            } else {
                client = Some(from);
                server
            };
            let socket = socket.clone();
            tokio::spawn(async move {
                tokio::time::sleep(one_way).await;
                let _ = socket.send_to(&packet, to).await;
            });
        }
    });
    LatencyRelay { addr, _task: task }
}

/// Manual measurement of 1-RTT vs 0-RTT connection setup and auth time, on
/// loopback and with an emulated RTT, plus the relayed throughput:
/// `cargo test -p svwin-core --lib hysteria2::tests::measure -- --ignored --nocapture`.
#[tokio::test]
#[ignore = "manual measurement, not a correctness test"]
async fn measure_0rtt_latency_and_throughput() {
    use std::time::Instant;
    const SAMPLES: usize = 20;
    let server = spawn_server(Mode::Accept).await;
    let roots = vec![server.cert.clone()];

    // Connection setup (open_connection return) and auth exchange on
    // loopback and with an emulated 20 ms RTT (10 ms each way). 0-RTT removes
    // the handshake wait from setup; whether it also speeds up auth depends on
    // when the server delivers early streams, so both are reported.
    for (label, rtt) in [
        ("loopback", Duration::ZERO),
        ("20ms-rtt", Duration::from_millis(20)),
    ] {
        let relay = if rtt.is_zero() {
            None
        } else {
            Some(spawn_latency_relay(server.addr, rtt / 2).await)
        };
        let address = relay.as_ref().map_or(server.addr, |relay| relay.addr);

        // 1-RTT: a fresh cache per sample forces a full handshake.
        let mut full_connect = Vec::with_capacity(SAMPLES);
        let mut full_auth = Vec::with_capacity(SAMPLES);
        for _ in 0..SAMPLES {
            let outbound =
                outbound(AUTH, None).with_session_cache(session_cache(Duration::from_secs(60)));
            let start = Instant::now();
            let (connection, quic_endpoint, early) = outbound
                .open_connection(&endpoint(address), Trust::Roots(roots.clone()))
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

        // 0-RTT: warm one ticket, then every connect resumes.
        let cache = session_cache(Duration::from_secs(60));
        let outbound = outbound(AUTH, None).with_session_cache(cache.clone());
        let (connection, quic_endpoint, _early) = outbound
            .open_connection(&endpoint(address), Trust::Roots(roots.clone()))
            .await
            .expect("warm connection");
        wait_for_ticket(&cache).await;
        drop((connection, quic_endpoint));

        let mut resumed_connect = Vec::with_capacity(SAMPLES);
        let mut resumed_auth = Vec::with_capacity(SAMPLES);
        for _ in 0..SAMPLES {
            let start = Instant::now();
            let (connection, quic_endpoint, early) = outbound
                .open_connection(&endpoint(address), Trust::Roots(roots.clone()))
                .await
                .expect("0-RTT connection");
            resumed_connect.push(start.elapsed());
            let early = early.expect("ticket must enable 0-RTT");
            let start = Instant::now();
            outbound
                .authenticate(&connection, Some(early))
                .await
                .expect("0-RTT auth");
            resumed_auth.push(start.elapsed());
            wait_for_ticket(&cache).await;
            drop((connection, quic_endpoint));
        }

        report(
            &format!("hysteria2 {label} connect 1-RTT"),
            &mut full_connect,
        );
        report(
            &format!("hysteria2 {label} connect 0-RTT"),
            &mut resumed_connect,
        );
        report(&format!("hysteria2 {label} auth 1-RTT"), &mut full_auth);
        report(&format!("hysteria2 {label} auth 0-RTT"), &mut resumed_auth);
        drop(relay);
    }

    // Throughput of one 10 MiB echo over a fresh connection.
    const SIZE: usize = 10 * 1024 * 1024;
    let stream = outbound(AUTH, None)
        .connect_with_roots(
            &endpoint(server.addr),
            target(),
            Duration::from_secs(5),
            roots,
        )
        .await
        .expect("throughput connect");
    let (mut reader, mut writer) = tokio::io::split(stream);
    let payload: Vec<u8> = (0..SIZE).map(|index| (index % 251) as u8).collect();
    let start = Instant::now();
    let write = async {
        writer.write_all(&payload).await.expect("write");
        writer.shutdown().await.expect("shutdown");
    };
    let read = async {
        let mut echo = vec![0u8; SIZE];
        reader.read_exact(&mut echo).await.expect("read echo");
    };
    let _ = tokio::join!(write, read);
    let elapsed = start.elapsed();
    eprintln!(
        "hysteria2 10 MiB echo throughput: {:.1} MiB/s ({:.3} s)",
        (SIZE as f64 / (1024.0 * 1024.0)) / elapsed.as_secs_f64(),
        elapsed.as_secs_f64()
    );
}

/// Manual measurement of the fingerprint's effect on the handshake and of
/// Brutal vs BBR throughput over a lossy, 100 ms RTT relay:
/// `cargo test -p svwin-core --lib hysteria2::tests::measure_brutal -- --ignored --nocapture`.
#[tokio::test]
#[ignore = "manual measurement, not a correctness test"]
async fn measure_brutal_vs_bbr_and_fingerprint() {
    const SAMPLES: usize = 8;
    const SIZE: usize = 8 * 1024 * 1024;
    const BRUTAL_MBPS: u64 = 50;
    const LOSS_PERCENT: u64 = 10;
    const RELAY_DELAY: Duration = Duration::from_millis(50);
    const RUNS: usize = 3;

    let server = spawn_server(Mode::Accept).await;
    let roots = vec![server.cert.clone()];

    // Handshake time per fingerprint (fresh cache forces a full handshake).
    for fingerprint in [
        QuicFingerprint::None,
        QuicFingerprint::Chrome,
        QuicFingerprint::Firefox,
    ] {
        let mut samples = Vec::with_capacity(SAMPLES);
        for _ in 0..SAMPLES {
            let outbound = outbound(AUTH, None)
                .with_fingerprint(fingerprint)
                .with_session_cache(session_cache(Duration::from_secs(1)));
            let start = Instant::now();
            let (connection, quic_endpoint, early) = outbound
                .open_connection(&endpoint(server.addr), Trust::Roots(roots.clone()))
                .await
                .expect("connect");
            assert!(early.is_none(), "fresh cache cannot resume");
            outbound
                .authenticate(&connection, None)
                .await
                .expect("auth");
            let _stream = connection.open_bi().await.expect("stream");
            samples.push(start.elapsed());
            drop((connection, quic_endpoint));
        }
        report(
            &format!("hysteria2 handshake fingerprint={fingerprint}"),
            &mut samples,
        );
    }

    // Upload throughput over a relay that drops 10% and adds 100 ms RTT. The
    // server only consumes, so the client's controller governs the transfer.
    let sink = spawn_server(Mode::Sink).await;
    let relay = spawn_lossy_relay(sink.addr, LOSS_PERCENT, RELAY_DELAY).await;
    let mut bbr_samples = Vec::with_capacity(RUNS);
    let mut brutal_samples = Vec::with_capacity(RUNS);
    for _ in 0..RUNS {
        bbr_samples.push(
            measure_upload_throughput(
                outbound(AUTH, None).with_congestion(Congestion::Bbr),
                relay,
                vec![sink.cert.clone()],
                SIZE,
            )
            .await,
        );
        brutal_samples.push(
            measure_upload_throughput(
                outbound(AUTH, None).with_brutal(BrutalConfig::new(BRUTAL_MBPS)),
                relay,
                vec![sink.cert.clone()],
                SIZE,
            )
            .await,
        );
    }
    let median = |samples: &mut [f64]| {
        samples.sort_by(f64::total_cmp);
        samples[samples.len() / 2]
    };
    let bbr = median(&mut bbr_samples);
    let brutal = median(&mut brutal_samples);
    eprintln!(
        "median over {RUNS} runs: bbr={bbr:.1} Mbit/s brutal({BRUTAL_MBPS} Mbps)={brutal:.1} Mbit/s"
    );
    assert!(
        brutal < BRUTAL_MBPS as f64 * 1.5,
        "brutal must respect its configured rate, got {brutal:.1} Mbit/s"
    );
}

/// Uploads `size` bytes to a [`Mode::Sink`] server through `outbound` and
/// returns the goodput in Mbit/s.
async fn measure_upload_throughput(
    outbound: Hysteria2Outbound,
    relay: SocketAddr,
    roots: Vec<CertificateDer<'static>>,
    size: usize,
) -> f64 {
    let mut stream = outbound
        .connect_with_roots(&endpoint(relay), target(), Duration::from_secs(60), roots)
        .await
        .expect("connect through relay");
    let payload: Vec<u8> = (0..size).map(|index| (index % 251) as u8).collect();
    let start = Instant::now();
    stream.write_all(&payload).await.expect("write");
    stream.shutdown().await.expect("shutdown");
    let mut done = [0u8; 4];
    stream
        .read_exact(&mut done)
        .await
        .expect("server consumed the upload");
    assert_eq!(&done, b"done");
    let elapsed = start.elapsed();
    let mbps = size as f64 * 8.0 / elapsed.as_secs_f64() / 1e6;
    eprintln!(
        "{mbps:.1} Mbit/s upload ({:.3} s for {} MiB)",
        elapsed.as_secs_f64(),
        size / (1024 * 1024)
    );
    mbps
}

/// Forwards UDP between one client and `server`, dropping
/// `loss_percent` of every hundred packets in both directions and delaying
/// each by `delay`. Returns the relay's address.
async fn spawn_lossy_relay(server: SocketAddr, loss_percent: u64, delay: Duration) -> SocketAddr {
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
        let mut counter = 0u64;
        loop {
            tokio::select! {
                received = client_side.recv_from(&mut from_client) => {
                    let Ok((len, from)) = received else { break };
                    client = Some(from);
                    counter += 1;
                    if counter % 100 < loss_percent {
                        continue;
                    }
                    let data = from_client[..len].to_vec();
                    let server_side = server_side.clone();
                    tokio::spawn(async move {
                        tokio::time::sleep(delay).await;
                        let _ = server_side.send(&data).await;
                    });
                }
                received = server_side.recv(&mut from_server) => {
                    let Ok(len) = received else { break };
                    let Some(client) = client else { continue };
                    counter += 1;
                    if counter % 100 < loss_percent {
                        continue;
                    }
                    let data = from_server[..len].to_vec();
                    let client_side = client_side.clone();
                    tokio::spawn(async move {
                        tokio::time::sleep(delay).await;
                        let _ = client_side.send_to(&data, client).await;
                    });
                }
            }
        }
    });
    relay_addr
}

/// Path shape applied by [`spawn_policy_relay`]: what a hostile network does
/// to QUIC datagrams.
#[derive(Clone, Copy, Default)]
struct PathShape {
    /// Drop every datagram larger than this many bytes (0 = no limit). Models
    /// a path whose MTU is below the client's initial MTU: QUIC must fall back
    /// to its 1200-byte floor (PMTUD black-hole detection) instead of hanging.
    max_datagram: usize,
    /// Hold every second datagram back so each pair arrives swapped. QUIC is
    /// designed for this (packet numbers order the data); a transfer that
    /// stalls or corrupts under it is a bug.
    reorder: bool,
    /// Deliver every datagram twice: QUIC must deduplicate by packet number.
    duplicate: bool,
    /// Drop this many of every hundred datagrams (both directions). QUIC must
    /// retransmit; the transfer must stay byte-exact.
    loss: u64,
}

/// Sends one datagram (twice under duplication) to the relay's other side.
async fn relay_send(
    socket: &tokio::net::UdpSocket,
    to: Option<SocketAddr>,
    data: &[u8],
    duplicate: bool,
) {
    for _ in 0..if duplicate { 2 } else { 1 } {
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

/// Applies [`PathShape`] to one datagram: drop oversized, hold/swap for
/// reorder, optionally duplicate.
async fn shape_forward(
    socket: &tokio::net::UdpSocket,
    to: Option<SocketAddr>,
    held: &mut Option<Vec<u8>>,
    counter: &mut u64,
    data: &[u8],
    shape: PathShape,
) {
    if shape.max_datagram != 0 && data.len() > shape.max_datagram {
        return;
    }
    *counter += 1;
    if shape.loss != 0 && *counter % 100 < shape.loss {
        return;
    }
    if shape.reorder {
        match held.take() {
            Some(first) => {
                relay_send(socket, to, data, shape.duplicate).await;
                relay_send(socket, to, &first, shape.duplicate).await;
            }
            None => *held = Some(data.to_vec()),
        }
    } else {
        relay_send(socket, to, data, shape.duplicate).await;
    }
}

/// Forwards UDP between one client and `server` under `shape`. Unlike
/// [`spawn_lossy_relay`] (manual throughput benchmark, one task per packet)
/// this is a single-task relay with one held datagram per direction; it is a
/// correctness oracle, not a throughput number.
async fn spawn_policy_relay(server: SocketAddr, shape: PathShape) -> SocketAddr {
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
        let mut counter = 0u64;
        loop {
            tokio::select! {
                received = client_side.recv_from(&mut from_client) => {
                    let Ok((len, from)) = received else { break };
                    client = Some(from);
                    shape_forward(&server_side, None, &mut held_to_server, &mut counter,
                                  &from_client[..len], shape).await;
                }
                received = server_side.recv(&mut from_server) => {
                    let Ok(len) = received else { break };
                    let Some(client) = client else { continue };
                    shape_forward(&client_side, Some(client), &mut held_to_client, &mut counter,
                                  &from_server[..len], shape).await;
                }
            }
        }
    });
    relay_addr
}

/// Echoes `payload` through `stream` and asserts every byte comes back.
async fn echo_payload(stream: crate::outbound::BoxedStream, payload: &[u8], timeout: Duration) {
    let (mut reader, mut writer) = tokio::io::split(stream);
    let write_payload = payload.to_vec();
    let expected = payload.to_vec();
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
    let (_, echoed) = tokio::time::timeout(timeout, transfer)
        .await
        .expect("transfer timed out");
    assert!(
        echoed == payload,
        "echoed payload differs from what was sent"
    );
}

/// A path whose MTU is below the client's initial 1460 bytes: QUIC must fall
/// back through PMTUD black-hole detection, at both ends, instead of
/// stalling. 1200 is the QUIC floor, 1450 is one byte under a full-size
/// packet. A 512 KiB echo forces full-size packets after the handshake.
#[tokio::test]
async fn path_mtu_between_1200_and_1500_still_relays_bulk() {
    for max_datagram in [1200usize, 1280, 1400, 1450] {
        let server = spawn_server(Mode::Accept).await;
        let relay = spawn_policy_relay(
            server.addr,
            PathShape {
                max_datagram,
                ..PathShape::default()
            },
        )
        .await;
        let stream = outbound(AUTH, None)
            .connect_with_roots(
                &endpoint(relay),
                target(),
                Duration::from_secs(90),
                vec![server.cert.clone()],
            )
            .await
            .expect("connect over a smaller path");
        let payload: Vec<u8> = (0..512 * 1024).map(|index| (index % 251) as u8).collect();
        echo_payload(stream, &payload, Duration::from_secs(60)).await;
    }
}

/// 10% datagram loss: QUIC retransmits, so a 1 MiB echo must still arrive
/// byte-exact (slow is fine, corrupt or stuck is a bug).
#[tokio::test]
async fn lossy_path_still_delivers_exactly() {
    let server = spawn_server(Mode::Accept).await;
    let relay = spawn_policy_relay(
        server.addr,
        PathShape {
            loss: 10,
            ..PathShape::default()
        },
    )
    .await;
    let stream = outbound(AUTH, None)
        .connect_with_roots(
            &endpoint(relay),
            target(),
            Duration::from_secs(60),
            vec![server.cert.clone()],
        )
        .await
        .expect("connect through a lossy path");
    let payload: Vec<u8> = (0..1024 * 1024).map(|index| (index % 251) as u8).collect();
    echo_payload(stream, &payload, Duration::from_secs(90)).await;
}

/// A network change in the middle of a transfer: half the payload is written,
/// the socket is reopened under the live endpoint, the rest goes out on the
/// migrated path. The echoed bytes must be exactly the payload - migration
/// keeps the stream, not a fresh connection.
#[tokio::test]
async fn rebind_mid_transfer_keeps_stream_intact() {
    const SIZE: usize = 4 * 1024 * 1024;
    let server = spawn_server(Mode::Accept).await;
    let outbound = outbound(AUTH, None);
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

/// Swapped datagrams: QUIC orders by packet number, so the transfer must be
/// byte-exact and must not stall on the reordering.
#[tokio::test]
async fn reordered_datagrams_still_deliver() {
    let server = spawn_server(Mode::Accept).await;
    let relay = spawn_policy_relay(
        server.addr,
        PathShape {
            reorder: true,
            ..PathShape::default()
        },
    )
    .await;
    let stream = outbound(AUTH, None)
        .connect_with_roots(
            &endpoint(relay),
            target(),
            Duration::from_secs(30),
            vec![server.cert.clone()],
        )
        .await
        .expect("connect through a reordering path");
    let payload: Vec<u8> = (0..256 * 1024).map(|index| (index % 251) as u8).collect();
    echo_payload(stream, &payload, Duration::from_secs(30)).await;
}

/// Duplicated datagrams: QUIC must drop the duplicates by packet number; the
/// echoed bytes must be exactly what was sent (a duplicate delivered twice
/// would corrupt the stream or the auth exchange).
#[tokio::test]
async fn duplicated_datagrams_do_not_corrupt() {
    let server = spawn_server(Mode::Accept).await;
    let relay = spawn_policy_relay(
        server.addr,
        PathShape {
            duplicate: true,
            ..PathShape::default()
        },
    )
    .await;
    let stream = outbound(AUTH, None)
        .connect_with_roots(
            &endpoint(relay),
            target(),
            Duration::from_secs(30),
            vec![server.cert.clone()],
        )
        .await
        .expect("connect through a duplicating path");
    let payload: Vec<u8> = (0..256 * 1024).map(|index| (index % 251) as u8).collect();
    echo_payload(stream, &payload, Duration::from_secs(30)).await;
}

/// A 4096-byte UDP payload over a 1200-byte path: the Hysteria2 fragmenter
/// must size fragments from the current path MTU, and the reassembler must
/// put them back together.
///
/// QUIC datagrams are unreliable: until PMTUD has converged below the
/// client's initial 1460-byte guess, fragments sent at the guessed MTU are
/// lost (nothing retransmits a datagram). A UDP application retries, so the
/// test does too - each attempt is one echo round trip, and one of them must
/// succeed once the path MTU is known.
#[tokio::test]
async fn udp_relay_fragments_over_a_1200_byte_path() {
    let server = spawn_server(Mode::Accept).await;
    let relay = spawn_policy_relay(
        server.addr,
        PathShape {
            max_datagram: 1200,
            ..PathShape::default()
        },
    )
    .await;
    let mut session = outbound(AUTH, None)
        .open_udp_with_roots(
            &endpoint(relay),
            target(),
            Duration::from_secs(90),
            vec![server.cert.clone()],
        )
        .await
        .expect("UDP session over a 1200-byte path");
    let payload = vec![0x5Au8; 4096];
    let mut delivered = None;
    for attempt in 0..8 {
        session.send(&payload).await.expect("send fragmented");
        match tokio::time::timeout(Duration::from_secs(5), session.recv()).await {
            Ok(reply) => {
                let reply = reply.expect("recv reassembled");
                assert_eq!(reply.len(), payload.len(), "reassembled length");
                assert!(reply.iter().all(|byte| *byte == 0x5A));
                delivered = Some(attempt);
                break;
            }
            Err(_) => continue,
        }
    }
    let attempt = delivered.expect("no fragmented datagram was delivered in 8 attempts");
    eprintln!("fragmented 4096-byte datagram delivered on attempt {attempt}");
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
    let outbound = outbound(AUTH, None).with_session_cache(cache.clone());
    let roots = vec![server.cert.clone()];

    let (connection, quic_endpoint, early) = outbound
        .open_connection(&endpoint(server.addr), Trust::Roots(roots.clone()))
        .await
        .expect("first connection");
    assert!(early.is_none(), "no ticket yet: 1-RTT");
    wait_for_ticket(&cache).await;
    drop((connection, quic_endpoint));

    let (connection, quic_endpoint, early) = outbound
        .open_connection(&endpoint(server.addr), Trust::Roots(roots))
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
    let outbound = outbound(AUTH, None).with_session_cache(cache.clone());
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

    // Auth travels as 0-RTT data on this connection.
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
async fn rejected_zero_rtt_falls_back_to_1rtt_auth() {
    let server = spawn_server(Mode::Accept).await;
    let cache = session_cache(Duration::from_secs(60));
    let outbound = outbound(AUTH, None).with_session_cache(cache.clone());
    let roots = vec![server.cert.clone()];

    let (connection, quic_endpoint, _early) = outbound
        .open_connection(&endpoint(server.addr), Trust::Roots(roots.clone()))
        .await
        .expect("first connection");
    wait_for_ticket(&cache).await;
    drop((connection, quic_endpoint));

    server.reject_early_data();
    let (connection, quic_endpoint, early) = outbound
        .open_connection(&endpoint(server.addr), Trust::Roots(roots))
        .await
        .expect("second connection");
    let early = early.expect("client still offers 0-RTT from its ticket");
    // The server rejects the early data; authenticate must retry over 1-RTT.
    let auth = outbound.authenticate(&connection, Some(early)).await;
    assert!(auth.is_ok(), "fallback auth failed: {:?}", auth.err());
    drop((connection, quic_endpoint));
}

#[test]
fn auth_request_is_single_use() {
    let outbound = outbound(AUTH, None);
    let request = outbound
        .auth_request_with_padding("fixed padding")
        .expect("auth request");
    assert!(outbound.authorize(&request).is_ok(), "first send");
    assert!(
        matches!(
            outbound.authorize(&request),
            Err(Hysteria2Error::Protocol(_))
        ),
        "a repeated auth request is a replay"
    );
    let fresh = outbound
        .auth_request_with_padding("other padding")
        .expect("auth request");
    assert!(
        outbound.authorize(&fresh).is_ok(),
        "fresh request bytes are accepted"
    );
}

/// Sends an auth request with pinned padding and returns its status, so a
/// test can replay the exact same bytes on a second connection.
async fn send_raw_auth(connection: &quinn::Connection, padding: &str) -> u16 {
    let (mut send, mut recv) = connection.open_bi().await.expect("auth stream");
    let request = h3::encode_headers(&[
        (":method", "POST"),
        (":scheme", "https"),
        (":path", "/auth"),
        (":authority", "hysteria"),
        ("hysteria-auth", AUTH),
        ("hysteria-cc-rx", "0"),
        ("hysteria-padding", padding),
    ])
    .expect("encode auth request");
    tokio::io::AsyncWriteExt::write_all(&mut send, &request)
        .await
        .expect("write auth request");
    send.finish().expect("finish");
    let headers = h3::read_headers(&mut recv).await.expect("auth response");
    header(&headers, ":status")
        .expect("status")
        .parse()
        .expect("status code")
}

#[tokio::test]
async fn replayed_auth_request_is_rejected() {
    let server = spawn_server(Mode::Accept).await;
    let outbound = outbound(AUTH, None);
    let roots = vec![server.cert.clone()];

    let (connection, quic_endpoint, _early) = outbound
        .open_connection(&endpoint(server.addr), Trust::Roots(roots.clone()))
        .await
        .expect("first connection");
    assert_eq!(send_raw_auth(&connection, "pinned").await, 233);
    drop((connection, quic_endpoint));

    let (connection, quic_endpoint, _early) = outbound
        .open_connection(&endpoint(server.addr), Trust::Roots(roots))
        .await
        .expect("second connection");
    assert_eq!(
        send_raw_auth(&connection, "pinned").await,
        403,
        "the byte-identical auth request is a replay"
    );
    drop((connection, quic_endpoint));
}

#[tokio::test]
async fn expired_ticket_falls_back_to_full_handshake() {
    let server = spawn_server(Mode::Accept).await;
    let cache = session_cache(Duration::from_millis(100));
    let outbound = outbound(AUTH, None).with_session_cache(cache.clone());
    let roots = vec![server.cert.clone()];
    let name = ServerName::try_from("localhost").expect("server name");

    let (connection, quic_endpoint, _early) = outbound
        .open_connection(&endpoint(server.addr), Trust::Roots(roots.clone()))
        .await
        .expect("first connection");
    wait_for_ticket(&cache).await;
    assert!(cache.has_ticket(&name));
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(!cache.has_ticket(&name), "ticket must expire after the TTL");
    drop((connection, quic_endpoint));

    let (connection, quic_endpoint, early) = outbound
        .open_connection(&endpoint(server.addr), Trust::Roots(roots))
        .await
        .expect("second connection");
    assert!(early.is_none(), "expired ticket must not enable 0-RTT");
    drop((connection, quic_endpoint));
}

// --- Persisted tickets across restarts (T249) ---------------------------

fn temp_ticket_path(tag: &str) -> (std::path::PathBuf, std::path::PathBuf) {
    use std::sync::atomic::AtomicU64;
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "svwin-hysteria2-tickets-{tag}-{}-{seq}",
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
        "hysteria2",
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
        let outbound = outbound(AUTH, None).with_session_cache(cache.clone());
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
    let cache = persisted_cache(Duration::from_secs(60), &path);
    assert!(!cache.has_ticket(&ServerName::try_from("localhost").unwrap()));
    let outbound = outbound(AUTH, None).with_session_cache(cache);
    let (connection, quic_endpoint, early) = outbound
        .open_connection(&endpoint(server.addr), Trust::Roots(roots))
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
        let outbound = outbound(AUTH, None).with_session_cache(cache.clone());
        let (_connection, quic_endpoint, _early) = outbound
            .open_connection(&endpoint(server.addr), Trust::Roots(roots.clone()))
            .await
            .expect("seed connection");
        wait_for_ticket(&cache).await;
        wait_for_persisted(&cache).await;
        drop((_connection, quic_endpoint));
    }

    // Flip one byte in the middle of the store: the MAC (or the strict
    // parser) must reject the whole file.
    let mut bytes = std::fs::read(&path).expect("ticket file");
    let at = bytes.len() / 2;
    bytes[at] ^= 0xFF;
    std::fs::write(&path, &bytes).expect("corrupt ticket file");

    let cache = persisted_cache(Duration::from_secs(60), &path);
    let fallback = outbound(AUTH, None).with_session_cache(cache.clone());
    let (connection, quic_endpoint, early) = fallback
        .open_connection(&endpoint(server.addr), Trust::Roots(roots.clone()))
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

    // The fallback handshake issued a fresh ticket: the next restart
    // resumes again.
    let cache = persisted_cache(Duration::from_secs(60), &path);
    let outbound2 = outbound(AUTH, None).with_session_cache(cache);
    let (connection, quic_endpoint, early) = outbound2
        .open_connection(&endpoint(server.addr), Trust::Roots(roots))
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
        let outbound = outbound(AUTH, None).with_session_cache(cache.clone());
        let (_connection, quic_endpoint, _early) = outbound
            .open_connection(&endpoint(server.addr), Trust::Roots(roots.clone()))
            .await
            .expect("seed connection");
        wait_for_ticket(&cache).await;
        wait_for_persisted(&cache).await;
        drop((_connection, quic_endpoint));
    }
    // Past the 2 s persisted expiry (plus the 1 s granularity margin).
    tokio::time::sleep(Duration::from_millis(3300)).await;

    let cache = persisted_cache(Duration::from_secs(60), &path);
    let outbound = outbound(AUTH, None).with_session_cache(cache);
    let (connection, quic_endpoint, early) = outbound
        .open_connection(&endpoint(server.addr), Trust::Roots(roots))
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
/// first echo byte of a 16-byte round-trip.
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
                let seed_outbound = outbound(AUTH, None).with_session_cache(seed_cache.clone());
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
            let outbound = outbound(AUTH, None).with_session_cache(cache.clone());
            let start = Instant::now();
            let cpu0 = process_cpu();
            let (connection, quic_endpoint, early) = outbound
                .open_connection(&endpoint(relay_addr), Trust::Roots(roots.clone()))
                .await
                .expect("measured connect");
            let t_connect = start.elapsed();
            let early_offered = early.is_some();
            let mut early_accepted = None;
            match early {
                Some(accepted) => {
                    let (result, accepted) =
                        tokio::join!(outbound.authenticate_once(&connection), accepted);
                    early_accepted = Some(accepted);
                    if accepted {
                        result.expect("measured auth");
                    } else {
                        outbound
                            .authenticate_once(&connection)
                            .await
                            .expect("measured auth retry");
                    }
                }
                None => {
                    outbound
                        .authenticate(&connection, None)
                        .await
                        .expect("measured auth");
                }
            }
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
                "SAMPLE proto=hysteria2 variant={} early={early_offered} accepted={early_accepted:?} connect_ms={:.3} auth_ms={:.3} wall_ms={:.3} cpu_us={} tx={tx} rx={rx}",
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
            "MEDIAN proto=hysteria2 variant={label} connect_ms={:.3} auth_ms={:.3} wall_ms={:.3} cpu_us={} cpu_mean_us={cpu_mean_us} tx={} rx={}",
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
        "SAVING proto=hysteria2 connect_ms={:.3} auth_ms={:.3} wall_ms={:.3} cpu_mean_us={} tx={} rx={}",
        (cold_connect.as_secs_f64() - warm_connect.as_secs_f64()) * 1e3,
        (cold_auth.as_secs_f64() - warm_auth.as_secs_f64()) * 1e3,
        (cold_wall.as_secs_f64() - warm_wall.as_secs_f64()) * 1e3,
        cold_cpu as i128 - warm_cpu as i128,
        cold_tx as i64 - warm_tx as i64,
        cold_rx as i64 - warm_rx as i64
    );
    let _ = std::fs::remove_dir_all(dir);
}

mod hex {
    pub fn decode(input: &str) -> Vec<u8> {
        input
            .as_bytes()
            .chunks(2)
            .map(|pair| {
                let text = std::str::from_utf8(pair).expect("hex is ASCII");
                u8::from_str_radix(text, 16).expect("hex digit")
            })
            .collect()
    }
}

/// Manual A/B of the shared QUIC tuning (`outbound/quic_tuning.rs`) over a
/// raw quinn upload through a shaped loopback relay.
///
/// ```text
/// cargo test -p svwin-core --release --lib measure_quic_tuning -- --ignored --nocapture
/// QUIC_BENCH=tuned cargo test ...      # one arm only (for strace -c)
/// ```
///
/// Three client configurations, same server:
/// - `baseline`: stock quinn (initial MTU 1200, initial RTT 333 ms, GSO on);
/// - `no-gso`:   stock quinn with `enable_segmentation_offload(false)`, i.e.
///               one datagram and one syscall per transmit;
/// - `tuned`:    [`crate::outbound::quic_tuning::apply`] (MTU 1460, initial
///               RTT 100 ms, GSO pinned on).
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "manual measurement, not a correctness test"]
async fn measure_quic_tuning() {
    const CHUNK: usize = 256 * 1024;
    let selection = std::env::var("QUIC_BENCH").unwrap_or_default();
    let channel_filter = std::env::var("QUIC_CHANNEL").unwrap_or_default();
    let server = spawn_raw_quic_sink().await;
    let roots = vec![server.cert.clone()];
    let modes = [
        ("baseline", BenchMode::Baseline),
        ("no-gso", BenchMode::NoGso),
        ("tuned", BenchMode::Tuned),
        ("rebindable", BenchMode::Rebindable),
        ("bbr", BenchMode::Bbr),
        ("bbr-lite", BenchMode::BbrLite),
    ];
    // (channel, loss %, one-way delay, transfer size, runs)
    let channels = [
        ("clean", 0, Duration::ZERO, 16 * 1024 * 1024, 5),
        (
            "mobile-rtt",
            0,
            Duration::from_millis(25),
            16 * 1024 * 1024,
            5,
        ),
        (
            "mobile-short",
            0,
            Duration::from_millis(25),
            2 * 1024 * 1024,
            9,
        ),
        ("lossy", 1, Duration::from_millis(25), 4 * 1024 * 1024, 2),
        ("lossy-3", 3, Duration::from_millis(25), 4 * 1024 * 1024, 2),
        ("lossy-5", 5, Duration::from_millis(25), 4 * 1024 * 1024, 2),
    ];
    for (channel, loss, delay, size, runs) in channels {
        if !channel_filter.is_empty() && channel_filter != channel {
            continue;
        }
        let relay = if delay.is_zero() {
            None
        } else {
            Some(spawn_shaped_relay(server.addr, loss, delay).await)
        };
        let address = relay.unwrap_or(server.addr);
        // Interleave the arms run by run: the machine is shared, so running
        // five baseline runs and then five tuned runs measures drift too.
        let mut samples: Vec<(&str, f64, Duration, Duration, Duration)> = Vec::new();
        for run in 0..runs {
            for (label, mode) in modes.iter().copied() {
                if !selection.is_empty() && selection != label {
                    continue;
                }
                let _ = run;
                let (rate, latencies, cpu) =
                    raw_upload(address, roots.clone(), mode, size, CHUNK).await;
                let mut latencies = latencies;
                latencies.sort_unstable();
                let p50 = percentile(&latencies, 50);
                let p99 = percentile(&latencies, 99);
                samples.push((label, rate, p50, p99, cpu));
            }
        }
        for (label, _) in modes {
            let arm: Vec<_> = samples.iter().filter(|(name, ..)| *name == label).collect();
            if arm.is_empty() {
                continue;
            }
            let mut rates: Vec<f64> = arm.iter().map(|(_, rate, ..)| *rate).collect();
            let mut p50s: Vec<Duration> = arm.iter().map(|(_, _, p50, ..)| *p50).collect();
            let mut p99s: Vec<Duration> = arm.iter().map(|(_, _, _, p99, _)| *p99).collect();
            let mut cpu: Vec<Duration> = arm.iter().map(|(_, _, _, _, cpu)| *cpu).collect();
            rates.sort_by(f64::total_cmp);
            p50s.sort_unstable();
            p99s.sort_unstable();
            cpu.sort_unstable();
            let median = rates.len() / 2;
            eprintln!(
                "{channel:>13} {label:>8}: {:.1} Mbit/s (median of {}), \
                 write p50 {:.2} ms p99 {:.2} ms, CPU {:.0} us/MiB",
                rates[median],
                rates.len(),
                p50s[median].as_secs_f64() * 1e3,
                p99s[median].as_secs_f64() * 1e3,
                cpu[median].as_secs_f64() * 1e6 / (size as f64 / (1024.0 * 1024.0)),
            );
        }
    }
}

/// Client configuration under test, see [`measure_quic_tuning`].
#[cfg(target_os = "linux")]
#[derive(Clone, Copy, PartialEq, Eq)]
enum BenchMode {
    Baseline,
    NoGso,
    Tuned,
    /// Tuned transport on the production [`RebindableUdpSocket`] instead of
    /// quinn's own socket: isolates what the connection-migration wrapper
    /// costs or saves.
    Rebindable,
    /// Tuned transport, `quinn`'s own BBR.
    Bbr,
    /// Tuned transport, this branch's BBR-like controller
    /// ([`crate::outbound::quic_pacing`]).
    BbrLite,
}

/// Relay with a fixed one-way delay and per-hundred loss, implemented as a
/// single-task delay line instead of one spawned task per packet: the latter
/// measured its own scheduling overhead at a few Mbit/s and hid the QUIC
/// difference under test.
#[cfg(target_os = "linux")]
async fn spawn_shaped_relay(
    server: SocketAddr,
    loss_percent: u64,
    one_way: Duration,
) -> SocketAddr {
    let client_side = bind_udp_with_buffers().await;
    let relay_addr = client_side.local_addr().expect("relay addr");
    let server_side = bind_udp_with_buffers().await;
    server_side.connect(server).await.expect("relay upstream");
    let client_side = Arc::new(client_side);
    let server_side = Arc::new(server_side);
    tokio::spawn(async move {
        let mut from_client = vec![0u8; 65_535];
        let mut from_server = vec![0u8; 65_535];
        let mut queue: std::collections::VecDeque<(Instant, Vec<u8>, bool)> =
            std::collections::VecDeque::new();
        let mut client: Option<SocketAddr> = None;
        let mut counter = 0u64;
        loop {
            let deadline = queue.front().map(|(due, _, _)| *due);
            tokio::select! {
                biased;
                _ = async {
                    match deadline {
                        Some(deadline) => tokio::time::sleep_until(deadline.into()).await,
                        None => std::future::pending().await,
                    }
                } => {
                    let now = Instant::now();
                    while queue.front().is_some_and(|(due, _, _)| *due <= now) {
                        let (_, data, to_server) = queue.pop_front().expect("checked");
                        if to_server {
                            let _ = server_side.send(&data).await;
                        } else if let Some(client) = client {
                            let _ = client_side.send_to(&data, client).await;
                        }
                    }
                }
                received = client_side.recv_from(&mut from_client) => {
                    let Ok((len, from)) = received else { break };
                    client = Some(from);
                    counter += 1;
                    if counter % 100 < loss_percent {
                        continue;
                    }
                    queue.push_back((
                        Instant::now() + one_way,
                        from_client[..len].to_vec(),
                        true,
                    ));
                }
                received = server_side.recv(&mut from_server) => {
                    let Ok(len) = received else { break };
                    counter += 1;
                    if counter % 100 < loss_percent {
                        continue;
                    }
                    queue.push_back((
                        Instant::now() + one_way,
                        from_server[..len].to_vec(),
                        false,
                    ));
                }
            }
        }
    });
    relay_addr
}

/// Binds a loopback UDP socket with multi-megabyte socket buffers: the delay
/// line queues up to a BDP of datagrams and must not drop them into a
/// default 200 KiB `SO_RCVBUF`.
#[cfg(target_os = "linux")]
async fn bind_udp_with_buffers() -> tokio::net::UdpSocket {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("relay bind");
    let size: libc::c_int = 8 * 1024 * 1024;
    let fd = std::os::fd::AsRawFd::as_raw_fd(&socket);
    for option in [libc::SO_RCVBUF, libc::SO_SNDBUF] {
        let _ = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                option,
                (&raw const size).cast(),
                std::mem::size_of_val(&size) as libc::socklen_t,
            )
        };
    }
    socket
}

/// QUIC server that reads one bidirectional stream to EOF and answers
/// `done`; the raw benchmark's upload sink.
#[cfg(target_os = "linux")]
async fn spawn_raw_quic_sink() -> MockServer {
    let (tls, cert) = server_tls();
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).expect("QUIC server");
    let server_config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
    socket.set_nonblocking(true).expect("nonblocking");
    let endpoint = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(server_config),
        socket,
        Arc::new(quinn::TokioRuntime),
    )
    .expect("endpoint");
    let addr = endpoint.local_addr().expect("local addr");
    let handle = endpoint.clone();
    let reject = quinn::ServerConfig::with_crypto(Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(server_tls().0).expect("QUIC server"),
    ));
    tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            tokio::spawn(async move {
                let Ok(connection) = incoming.await else {
                    return;
                };
                let Ok((mut send, mut recv)) = connection.accept_bi().await else {
                    return;
                };
                let _ = tokio::io::copy(&mut recv, &mut tokio::io::sink()).await;
                let _ = send.write_all(b"done").await;
                let _ = send.finish();
                // Stay alive until the client closes, so the final STREAM
                // frame is not cut off by the implicit connection close.
                let _ = connection.closed().await;
            });
        }
    });
    MockServer {
        addr,
        cert,
        endpoint: handle,
        reject,
    }
}

/// Uploads `size` bytes over a raw quinn connection opened with `tuned` or
/// the stock `quinn` transport config. Returns goodput in Mbit/s, the
/// per-chunk write latencies and the process CPU time spent in the transfer.
#[cfg(target_os = "linux")]
async fn raw_upload(
    relay: SocketAddr,
    roots: Vec<CertificateDer<'static>>,
    mode: BenchMode,
    size: usize,
    chunk: usize,
) -> (f64, Vec<Duration>, Duration) {
    let provider = super::crypto_provider();
    let verifier = super::super::quic_session::root_verifier(&roots).expect("root verifier");
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls).expect("QUIC client");
    let mut config = quinn::ClientConfig::new(Arc::new(crypto));
    let mut transport = quinn::TransportConfig::default();
    let mut endpoint_config = quinn::EndpointConfig::default();
    match mode {
        BenchMode::Baseline => {}
        BenchMode::NoGso => {
            transport.enable_segmentation_offload(false);
        }
        BenchMode::Tuned => {
            crate::outbound::quic_tuning::apply_transport(&mut transport, 0);
            crate::outbound::quic_tuning::apply_endpoint(&mut endpoint_config, 0);
        }
        BenchMode::Rebindable => {
            crate::outbound::quic_tuning::apply_transport(&mut transport, 0);
            crate::outbound::quic_tuning::apply_endpoint(&mut endpoint_config, 0);
        }
        BenchMode::Bbr => {
            crate::outbound::quic_tuning::apply_transport(&mut transport, 0);
            transport
                .congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
        }
        BenchMode::BbrLite => {
            crate::outbound::quic_tuning::apply_transport(&mut transport, 0);
            transport.congestion_controller_factory(Arc::new(
                crate::outbound::quic_pacing::BbrLiteConfig::new(
                    svwin_transport::pacing::PacingConfig::default(),
                ),
            ));
        }
    }
    config.transport_config(Arc::new(transport));

    let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
    socket.set_nonblocking(true).expect("nonblocking");
    // The production QUIC outbounds wrap their socket for connection
    // migration; the `rebindable` arm measures that wrapper against quinn's
    // own socket (which batches with recvmmsg and sends GSO bursts).
    let endpoint = if mode == BenchMode::Rebindable {
        let socket = crate::outbound::quic_rebind::RebindableUdpSocket::bind_new(
            "127.0.0.1:0".parse().expect("addr"),
            Arc::new(NoopProtector),
        )
        .expect("rebindable bind");
        quinn::Endpoint::new_with_abstract_socket(
            endpoint_config,
            None,
            Arc::new(socket),
            Arc::new(quinn::TokioRuntime),
        )
        .expect("endpoint")
    } else {
        quinn::Endpoint::new(endpoint_config, None, socket, Arc::new(quinn::TokioRuntime))
            .expect("endpoint")
    };
    let connection = endpoint
        .connect_with(config, relay, "localhost")
        .expect("connect")
        .await
        .expect("handshake");
    let (mut send, mut recv) = connection.open_bi().await.expect("stream");
    let payload = vec![0xA5u8; chunk];
    let cpu_before = process_cpu_time();
    let start = Instant::now();
    let mut latencies = Vec::with_capacity(size / chunk);
    for _ in 0..size / chunk {
        let write_start = Instant::now();
        send.write_all(&payload).await.expect("write chunk");
        latencies.push(write_start.elapsed());
    }
    send.finish().expect("finish");
    let mut done = [0u8; 4];
    recv.read_exact(&mut done).await.expect("server finished");
    let elapsed = start.elapsed();
    let cpu = process_cpu_time() - cpu_before;
    connection.close(0u32.into(), b"bench");
    endpoint.wait_idle().await;
    (
        size as f64 * 8.0 / elapsed.as_secs_f64() / 1e6,
        latencies,
        cpu,
    )
}

/// User+system CPU time of this process.
#[cfg(target_os = "linux")]
fn process_cpu_time() -> Duration {
    let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
    assert_eq!(
        unsafe { libc::getrusage(libc::RUSAGE_SELF, &raw mut usage) },
        0,
        "getrusage"
    );
    let user = Duration::new(
        usage.ru_utime.tv_sec as u64,
        usage.ru_utime.tv_usec as u32 * 1000,
    );
    let system = Duration::new(
        usage.ru_stime.tv_sec as u64,
        usage.ru_stime.tv_usec as u32 * 1000,
    );
    user + system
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

/// Manual bulk measurement through the local Hysteria2 mock server
/// (loopback, full-duplex echo of `SIZE` bytes):
///
/// ```text
/// cargo test --release -p svwin-core --lib hysteria2::tests::measure_bulk -- --ignored --nocapture
/// ```
#[tokio::test]
#[ignore = "manual measurement, not a correctness test"]
async fn measure_bulk_cpu_per_mib() {
    use crate::outbound::measure;

    const SIZE: usize = 16 * 1024 * 1024;
    const RUNS: usize = 7;
    let server = spawn_server(Mode::Accept).await;
    let outbound = outbound(AUTH, None);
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
        let (run_cpu, _) = measure::run("hysteria2-bulk", run, SIZE as u64, async move {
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
    measure::summary("hysteria2-bulk", SIZE as u64, cpu);
}

/// Manual UDP relay measurement across datagram sizes: `RUNS` echo round
/// trips of `BYTES` per size through one Hysteria2 UDP session (512 B is one
/// QUIC datagram, 1500 and 4096 are fragmented at the path MTU); prints CPU
/// per datagram.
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
    // The reference caps a relayed payload at MAX_UDP_SIZE (4096), so 9000
    // is not representable here (TUIC relays it in fragments).
    let server = spawn_server(Mode::Accept).await;
    let mut session = open_udp(&server).await.expect("udp session");
    for size in [512usize, 1500, 4096] {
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
                "MEASURE hysteria2-udp-size size={size} run={run} datagrams={datagrams} \
                 cpu_us={} wall_ms={:.3} cpu_ns_per_datagram={:.1}",
                cpu.as_micros(),
                wall.as_secs_f64() * 1e3,
                cpu.as_secs_f64() * 1e9 / datagrams as f64
            );
        }
    }
}

/// Manual UDP relay measurement: `DATAGRAMS` echo round trips of a 512-byte
/// datagram through one Hysteria2 UDP session; prints CPU per datagram.
///
/// ```text
/// cargo test --release -p svwin-core --lib hysteria2::tests::measure_udp -- --ignored --nocapture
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
            "MEASURE hysteria2-udp run={run} datagrams={DATAGRAMS} cpu_us={} wall_ms={:.3} cpu_ns_per_datagram={:.1}",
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
// cargo test -p svwin-core --lib outbound::hysteria2::tests::stress \
//   -- --ignored --nocapture --test-threads=1

/// Open file descriptors of this process (the leak oracle for churn).
#[cfg(unix)]
fn open_fds() -> usize {
    std::fs::read_dir("/proc/self/fd")
        .expect("proc self fd")
        .count()
}

/// Polls `condition` until it holds or the deadline passes: a property that
/// never holds is a leak or a hang, not a flaky wait.
async fn wait_until(what: &str, mut condition: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(60);
    while !condition() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Sequential session churn: 200 complete QUIC dials, each one echoing one
/// byte and dropped. Afterwards the live-socket registry must be empty (a
/// rebind prunes the last finished entry) and the process must return to its
/// fd baseline. Before the registry-pruning fix every finished endpoint was
/// pinned for 30 s, so the fd count grew monotonically over the loop.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "stress oracle: run manually with --test-threads=1"]
async fn stress_session_churn_returns_fds_and_registry_to_baseline() {
    let server = spawn_server(Mode::Accept).await;
    let outbound = outbound(AUTH, None);
    let roots = vec![server.cert.clone()];
    // Warm-up dial: lazily created process state (crypto provider, verifier)
    // exists before the baseline is taken.
    drop(connect(&server, AUTH).await.expect("warm connect"));
    tokio::time::sleep(Duration::from_millis(100)).await;
    let baseline = open_fds();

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
    // Nothing registers anymore: repeated rebinds prune the last entries as
    // their connections finish closing.
    wait_until("the registry to prune", || {
        let _ = outbound.rebind();
        outbound.live_sockets.tracked() == 0
    })
    .await;
    wait_until("file descriptors to return", || open_fds() <= baseline + 2).await;
}

/// 100 concurrent full sessions on one outbound: shared replay set, shared
/// session cache and 100 endpoints registering/rebinding concurrently. Every
/// stream must echo its own payload; a lost update or a deadlock shows up as
/// a missing/incorrect echo or a timeout.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "stress oracle: run manually with --test-threads=1"]
async fn stress_hundred_concurrent_sessions_complete() {
    let server = spawn_server(Mode::Accept).await;
    let outbound = outbound(AUTH, None);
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

/// Ten rebinds while an 8 MiB echo is in flight: every swap reopens the socket
/// under the live endpoint while sends and receives are pending. The stream
/// must survive all of them byte-exactly; a lost wake would hang the
/// transfer and a stale socket would corrupt it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "stress oracle: run manually with --test-threads=1"]
async fn stress_repeated_rebinds_during_bulk_transfer() {
    const SIZE: usize = 8 * 1024 * 1024;
    let server = spawn_server(Mode::Accept).await;
    let outbound = outbound(AUTH, None);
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
    let (_, echoed) = tokio::time::timeout(Duration::from_secs(120), async {
        tokio::join!(write, read)
    })
    .await
    .expect("transfer timed out");
    rebinder.await.expect("rebinder task");
    assert!(echoed == expected, "echoed payload differs after rebinds");
}

/// 0-RTT churn over a server that rejects early data: every resumed
/// connection offers early data, is rejected, re-sends auth over 1-RTT with
/// fresh padding (the replay guard must not reject the retry) and relays.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "stress oracle: run manually with --test-threads=1"]
async fn stress_zero_rtt_retry_churn() {
    let server = spawn_server(Mode::Accept).await;
    let cache = session_cache(Duration::from_secs(60));
    let outbound = outbound(AUTH, None).with_session_cache(cache.clone());
    let roots = vec![server.cert.clone()];

    let mut stream = outbound
        .connect_with_roots(
            &endpoint(server.addr),
            target(),
            Duration::from_secs(5),
            roots.clone(),
        )
        .await
        .expect("seed connect");
    stream.write_all(b"seed").await.expect("seed write");
    let mut seed = [0u8; 4];
    stream.read_exact(&mut seed).await.expect("seed echo");
    wait_for_ticket(&cache).await;
    drop(stream);

    server.reject_early_data();
    for round in 0..20 {
        wait_for_ticket(&cache).await;
        let mut stream = outbound
            .connect_with_roots(
                &endpoint(server.addr),
                target(),
                Duration::from_secs(10),
                roots.clone(),
            )
            .await
            .unwrap_or_else(|error| panic!("round {round}: connect: {error:?}"));
        stream.write_all(b"retry").await.expect("write");
        let mut echo = [0u8; 5];
        tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut echo))
            .await
            .unwrap_or_else(|_| panic!("round {round}: echo timed out"))
            .expect("read echo");
        assert_eq!(&echo, b"retry");
        drop(stream);
    }
}

/// UDP relay under 10% datagram loss: 200 fragmented 4096-byte sends with
/// interleaved receives. QUIC datagrams are unreliable, so some replies are
/// lost by design; the oracles are: no corruption of a delivered reply, no
/// protocol error from a half-received fragment set, and the session still
/// works after the burst (a final small echo).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "stress oracle: run manually with --test-threads=1"]
async fn stress_udp_fragments_under_loss() {
    let server = spawn_server(Mode::Accept).await;
    let relay = spawn_policy_relay(
        server.addr,
        PathShape {
            loss: 10,
            ..PathShape::default()
        },
    )
    .await;
    let mut session = outbound(AUTH, None)
        .open_udp_with_roots(
            &endpoint(relay),
            target(),
            Duration::from_secs(30),
            vec![server.cert.clone()],
        )
        .await
        .expect("UDP session over a lossy path");
    let payload = vec![0x5Au8; 4096];
    let mut delivered = 0usize;
    for _ in 0..200 {
        session.send(&payload).await.expect("send fragmented");
        match tokio::time::timeout(Duration::from_millis(20), session.recv()).await {
            Ok(Ok(reply)) => {
                assert_eq!(reply.len(), payload.len(), "reassembled length");
                assert!(reply.iter().all(|byte| *byte == 0x5A), "corrupted reply");
                delivered += 1;
            }
            Ok(Err(error)) => panic!("protocol error under loss: {error:?}"),
            Err(_) => {}
        }
    }
    eprintln!("delivered {delivered}/200 fragmented datagrams under 10% loss");
    // The session must still work after the burst. Datagrams are unreliable,
    // so one lost ping is not an error: retry like an application would.
    let mut reply = None;
    for _ in 0..20 {
        session.send(b"ping").await.expect("small send");
        if let Ok(Ok(payload)) = tokio::time::timeout(Duration::from_secs(2), session.recv()).await
        {
            reply = Some(payload);
            break;
        }
    }
    assert_eq!(
        reply.expect("no small echo in 20 attempts").as_ref(),
        b"ping"
    );
}

/// Mini-fuzz of the datagram/h3 decoders: arbitrary bytes must produce a
/// typed error, never a panic (indexing, subtraction or length overflow).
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
            let _ = decode_udp_message(&data);
            let _ = h3::decode_headers(&data);
            let mut pos = 0;
            let _ = h3::decode_varint(&data, &mut pos);
            // Structurally valid prefixes with random tails: a truncated
            // header that parses up to the length field.
            if len >= 8 {
                let mut framed = vec![0u8; 8];
                framed[..8].copy_from_slice(&data[..8]);
                let _ = decode_udp_message(&framed);
            }
        }
    }
}

/// Twenty live streams on one outbound while the socket registry is rebound
/// ten times: every stream keeps echoing its own bytes after every migration.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "stress oracle: run manually with --test-threads=1"]
async fn stress_rebind_storm_with_many_live_streams() {
    let server = spawn_server(Mode::Accept).await;
    let outbound = outbound(AUTH, None);
    let roots = vec![server.cert.clone()];
    let mut streams = Vec::new();
    for _ in 0..20 {
        streams.push(
            outbound
                .connect_with_roots(
                    &endpoint(server.addr),
                    target(),
                    Duration::from_secs(10),
                    roots.clone(),
                )
                .await
                .expect("connect"),
        );
    }
    let handles: Vec<_> = streams
        .into_iter()
        .enumerate()
        .map(|(id, stream)| {
            tokio::spawn(async move {
                let (mut reader, mut writer) = tokio::io::split(stream);
                for round in 0..10u8 {
                    let payload = [id as u8, round];
                    writer.write_all(&payload).await.expect("write");
                    let mut echo = [0u8; 2];
                    reader.read_exact(&mut echo).await.expect("read echo");
                    assert_eq!(echo, payload, "stream {id} round {round}");
                }
            })
        })
        .collect();
    for round in 0..10 {
        tokio::time::sleep(Duration::from_millis(5)).await;
        let stats = outbound.rebind();
        assert_eq!(stats.quic_rebind_failures, 0, "round {round}: {stats:?}");
    }
    for handle in handles {
        tokio::time::timeout(Duration::from_secs(60), handle)
            .await
            .expect("stream tasks hung")
            .expect("stream task");
    }
}

/// Mixed soak: 100 rounds alternating TCP echo, UDP relay and resumable
/// connects, with a rebind every ten rounds. Interplay oracle: every round
/// succeeds and afterwards fds, tasks and the socket registry are back at
/// their baseline (nothing accumulates across protocol paths).
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "stress oracle: run manually with --test-threads=1"]
async fn stress_mixed_soak_keeps_resources_flat() {
    let server = spawn_server(Mode::Accept).await;
    let cache = session_cache(Duration::from_secs(60));
    let outbound = outbound(AUTH, None).with_session_cache(cache.clone());
    let roots = vec![server.cert.clone()];
    let baseline_fds = open_fds();
    let payload: Vec<u8> = (0..64 * 1024).map(|index| (index % 251) as u8).collect();
    let rounds: usize = std::env::var("QUIC_SOAK_ROUNDS")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(100);

    for round in 0..rounds {
        match round % 3 {
            0 => {
                let stream = outbound
                    .connect_with_roots(
                        &endpoint(server.addr),
                        target(),
                        Duration::from_secs(10),
                        roots.clone(),
                    )
                    .await
                    .unwrap_or_else(|error| panic!("round {round}: connect: {error:?}"));
                echo_payload(stream, &payload, Duration::from_secs(10)).await;
            }
            1 => {
                let mut session = outbound
                    .open_udp_with_roots(
                        &endpoint(server.addr),
                        target(),
                        Duration::from_secs(10),
                        roots.clone(),
                    )
                    .await
                    .unwrap_or_else(|error| panic!("round {round}: udp open: {error:?}"));
                for size in [64usize, 1200, 4096] {
                    let datagram = vec![round as u8; size];
                    session.send(&datagram).await.expect("udp send");
                    let reply = tokio::time::timeout(Duration::from_secs(5), session.recv())
                        .await
                        .unwrap_or_else(|_| panic!("round {round}: udp echo timed out"))
                        .expect("udp reply");
                    assert_eq!(reply.as_ref(), &datagram[..], "round {round}: udp echo");
                }
            }
            _ => {
                // Resumes from the shared cache when a ticket is available;
                // both 1-RTT and 0-RTT paths must complete.
                let stream = outbound
                    .connect_with_roots(
                        &endpoint(server.addr),
                        target(),
                        Duration::from_secs(10),
                        roots.clone(),
                    )
                    .await
                    .unwrap_or_else(|error| panic!("round {round}: resumed connect: {error:?}"));
                echo_payload(stream, &payload[..4096], Duration::from_secs(10)).await;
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
    wait_until("file descriptors to return", || {
        open_fds() <= baseline_fds + 2
    })
    .await;
}

/// Salamander obfuscation plus rebind during an 8 MiB transfer: the codec
/// sits above the swapped socket, so both the poller delegation and the
/// per-datagram salt path have to survive five migrations.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "stress oracle: run manually with --test-threads=1"]
async fn stress_obfs_bulk_with_rebinds() {
    const SIZE: usize = 8 * 1024 * 1024;
    let server = spawn_obfs_server().await;
    let outbound = outbound(AUTH, Some(Salamander::new(OBFS).expect("obfs key")));
    let stream = outbound
        .connect_with_roots(
            &endpoint(server.addr),
            target(),
            Duration::from_secs(20),
            vec![server.cert.clone()],
        )
        .await
        .expect("connect through obfs");
    let rebinder = {
        let outbound = outbound.clone();
        tokio::spawn(async move {
            for round in 0..5 {
                tokio::time::sleep(Duration::from_millis(5)).await;
                let stats = outbound.rebind();
                assert_eq!(stats.quic_rebind_failures, 0, "round {round}: {stats:?}");
            }
        })
    };
    let payload: Vec<u8> = (0..SIZE).map(|index| (index % 251) as u8).collect();
    echo_payload(stream, &payload, Duration::from_secs(120)).await;
    rebinder.await.expect("rebinder task");
}

/// UDP relay rebinding in the middle of a burst: fragments in flight are
/// lost (datagrams are unreliable), but the session must keep working on the
/// migrated path afterwards, and a delivered fragmented reply must stay
/// intact.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "stress oracle: run manually with --test-threads=1"]
async fn stress_udp_session_survives_rebind_mid_burst() {
    let server = spawn_server(Mode::Accept).await;
    let outbound = outbound(AUTH, None);
    let mut session = outbound
        .open_udp_with_roots(
            &endpoint(server.addr),
            target(),
            Duration::from_secs(10),
            vec![server.cert.clone()],
        )
        .await
        .expect("UDP session");
    let payload = vec![0x5Au8; 4096];
    for round in 0..10 {
        session.send(&payload).await.expect("send fragmented");
        if round == 5 {
            let stats = outbound.rebind();
            assert_eq!(stats.quic_sockets_rebound, 1, "{stats:?}");
            assert_eq!(stats.quic_rebind_failures, 0, "{stats:?}");
        }
        // Datagrams are unreliable: a lost round is fine, corruption is not.
        if let Ok(Ok(reply)) = tokio::time::timeout(Duration::from_millis(50), session.recv()).await
        {
            assert_eq!(reply.len(), payload.len());
            assert!(reply.iter().all(|byte| *byte == 0x5A));
        }
    }
    // The migrated session must still relay.
    session.send(b"ping").await.expect("small send");
    let reply = tokio::time::timeout(Duration::from_secs(5), session.recv())
        .await
        .expect("post-rebind echo timed out")
        .expect("post-rebind echo");
    assert_eq!(reply.as_ref(), b"ping");
}

/// Fragmented UDP over a path that reorders every pair and duplicates every
/// datagram: fragment order is not significant and duplicates must be
/// ignored, so complete sets have to reassemble byte-exactly.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "stress oracle: run manually with --test-threads=1"]
async fn stress_udp_fragments_under_reorder_and_duplication() {
    let server = spawn_server(Mode::Accept).await;
    let relay = spawn_policy_relay(
        server.addr,
        PathShape {
            reorder: true,
            duplicate: true,
            ..PathShape::default()
        },
    )
    .await;
    let mut session = outbound(AUTH, None)
        .open_udp_with_roots(
            &endpoint(relay),
            target(),
            Duration::from_secs(30),
            vec![server.cert.clone()],
        )
        .await
        .expect("UDP session over a hostile path");
    let payload: Vec<u8> = (0..4096).map(|index| (index % 251) as u8).collect();
    let mut delivered = 0usize;
    for _ in 0..50 {
        session.send(&payload).await.expect("send fragmented");
        match tokio::time::timeout(Duration::from_millis(100), session.recv()).await {
            Ok(Ok(reply)) => {
                assert_eq!(reply.as_ref(), &payload[..], "corrupted reassembly");
                delivered += 1;
            }
            Ok(Err(error)) => panic!("protocol error under reorder/duplication: {error:?}"),
            Err(_) => {}
        }
    }
    eprintln!("delivered {delivered}/50 fragmented datagrams under reorder+duplication");
    assert!(delivered > 0, "no fragmented datagram ever reassembled");
}
