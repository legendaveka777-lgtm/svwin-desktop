//! Host tests for the naive outbound against a local h2 mock server.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use svwin_proto::config::{Endpoint, SecretString};
use svwin_proto::vless::VlessAddress;
use svwin_transport::tls::TlsClientOptions;
use tokio::io::AsyncReadExt;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio_rustls::TlsAcceptor;

use super::{NaiveError, NaiveOutbound, PaddingFramer};
use crate::outbound::{
    NoopProtector, OutboundError, ProtectError, SharedProtector, SocketProtector, Target,
};

/// Hang guard for local connects, not a performance gate: on a loaded shared
/// host a loopback TLS handshake can take seconds (T589: `Timeout(5s)`).
const CONNECT_DEADLINE: Duration = Duration::from_secs(30);
const USER: &str = "user";
const PASS: &str = "pass";

fn noop() -> SharedProtector {
    Arc::new(NoopProtector)
}

fn endpoint(addr: SocketAddr) -> Endpoint {
    Endpoint {
        host: addr.ip().to_string(),
        port: addr.port(),
    }
}

fn domain_target() -> Target {
    Target {
        address: VlessAddress::Domain("example.com".into()),
        port: 443,
    }
}

fn tls_options() -> TlsClientOptions {
    TlsClientOptions {
        server_name: Some("localhost".to_owned()),
        ..TlsClientOptions::default()
    }
}

fn outbound(addr: SocketAddr) -> NaiveOutbound {
    NaiveOutbound::new(
        endpoint(addr),
        SecretString::new(USER),
        SecretString::new(PASS),
        tls_options(),
        noop(),
    )
}

#[derive(Debug)]
enum Mode {
    Echo,
    EchoWithPadding,
    Reject,
    Reset,
    /// Answers 403 to the CONNECT.
    Refuse,
    /// Reads the tunnel until the client's end-of-stream, then echoes it back.
    EchoAfterEnd,
}

struct Seen {
    method: http::Method,
    uri: http::Uri,
    authorization: Option<String>,
    padding: Option<String>,
    padding_type_request: Option<String>,
}

struct MockServer {
    addr: SocketAddr,
    cert: CertificateDer<'static>,
    seen: oneshot::Receiver<Seen>,
}

fn server_tls_config() -> (Arc<ServerConfig>, CertificateDer<'static>) {
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
        .expect("generate certificate");
    let cert = certified.cert.der().clone();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        certified.signing_key.serialize_der(),
    ));
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .with_no_client_auth()
        .with_single_cert(vec![cert.clone()], key)
        .expect("server certificate");
    // The client must negotiate h2 even when its config lists no ALPN.
    config.alpn_protocols = vec![b"h2".to_vec()];
    (Arc::new(config), cert)
}

/// Independent encoder for the naive padding frame (one payload per call).
fn encode_frame(payload: &[u8], padding: u8, out: &mut Vec<u8>) {
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.push(padding);
    out.extend_from_slice(payload);
    out.resize(out.len() + usize::from(padding), 0);
}

/// Independent decoder for exactly one naive padding frame.
fn decode_frame(wire: &[u8]) -> Vec<u8> {
    let len = usize::from(u16::from_be_bytes([wire[0], wire[1]]));
    let padding = usize::from(wire[2]);
    assert_eq!(wire.len(), 3 + len + padding, "one complete frame");
    wire[3..3 + len].to_vec()
}

async fn spawn_server(mode: Mode) -> MockServer {
    let (config, cert) = server_tls_config();
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let acceptor = TlsAcceptor::from(config);
    let (tx, seen) = oneshot::channel();
    let mut tx = Some(tx);

    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        let Ok(tls) = acceptor.accept(tcp).await else {
            return;
        };
        let Ok(mut connection) = h2::server::handshake(tls).await else {
            return;
        };
        while let Some(accepted) = connection.accept().await {
            let Ok((request, mut respond)) = accepted else {
                return;
            };
            let (parts, mut body) = request.into_parts();
            let header = |name: &str| {
                parts
                    .headers
                    .get(name)
                    .map(|value| String::from_utf8_lossy(value.as_bytes()).into_owned())
            };
            if let Some(tx) = tx.take() {
                let _ = tx.send(Seen {
                    method: parts.method.clone(),
                    uri: parts.uri.clone(),
                    authorization: header("proxy-authorization"),
                    padding: header("padding"),
                    padding_type_request: header("padding-type-request"),
                });
            }

            match mode {
                Mode::Reject => {
                    let response = http::Response::builder()
                        .status(407)
                        .body(())
                        .expect("response");
                    let _ = respond.send_response(response, true);
                }
                Mode::Refuse => {
                    let response = http::Response::builder()
                        .status(403)
                        .body(())
                        .expect("response");
                    let _ = respond.send_response(response, true);
                }
                Mode::EchoAfterEnd => {
                    let response = http::Response::builder()
                        .status(200)
                        .body(())
                        .expect("response");
                    let Ok(mut send) = respond.send_response(response, false) else {
                        return;
                    };
                    tokio::spawn(async move {
                        let mut collected = Vec::new();
                        while let Some(Ok(chunk)) = body.data().await {
                            let _ = body.flow_control().release_capacity(chunk.len());
                            collected.extend_from_slice(&chunk);
                        }
                        let _ = send.send_data(Bytes::from(collected), true);
                    });
                }
                Mode::Echo | Mode::EchoWithPadding => {
                    let padding = matches!(mode, Mode::EchoWithPadding);
                    let mut builder = http::Response::builder().status(200);
                    if padding {
                        builder = builder.header("padding-type-reply", "1");
                    }
                    let response = builder.body(()).expect("response");
                    let Ok(mut send) = respond.send_response(response, false) else {
                        return;
                    };
                    // The connection is driven by the accept loop, so the
                    // body is handled in its own task.
                    tokio::spawn(async move {
                        if let Some(Ok(chunk)) = body.data().await {
                            let _ = body.flow_control().release_capacity(chunk.len());
                            let payload = if padding {
                                decode_frame(&chunk)
                            } else {
                                chunk.to_vec()
                            };
                            let mut wire = Vec::new();
                            if padding {
                                encode_frame(&payload, 7, &mut wire);
                            } else {
                                wire = payload;
                            }
                            let _ = send.send_data(Bytes::from(wire), false);
                        }
                        let _ = send.send_data(Bytes::new(), true);
                    });
                }
                Mode::Reset => {
                    let response = http::Response::builder()
                        .status(200)
                        .header("padding-type-reply", "1")
                        .body(())
                        .expect("response");
                    let Ok(mut send) = respond.send_response(response, false) else {
                        return;
                    };
                    // The accept loop keeps driving the connection, so the
                    // 200 headers reach the client before the reset. Then
                    // reset in the middle of a padding frame: the header
                    // promises 10 payload bytes and 2 padding bytes, only two
                    // arrive.
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        let _ = send.send_data(Bytes::from_static(&[0, 10, 2, b'x', b'y']), false);
                        send.send_reset(h2::Reason::CANCEL);
                    });
                }
            }
        }
    });

    MockServer { addr, cert, seen }
}

#[tokio::test]
async fn connect_echoes_payload_and_sends_expected_headers() {
    let server = spawn_server(Mode::Echo).await;
    let outbound = outbound(server.addr);
    let mut stream = outbound
        .connect_with_roots(
            &endpoint(server.addr),
            domain_target(),
            CONNECT_DEADLINE,
            vec![server.cert.clone()],
        )
        .await
        .expect("connect");
    stream.write_all(b"ping").await.expect("write");
    let mut echoed = [0u8; 4];
    stream.read_exact(&mut echoed).await.expect("read echo");
    assert_eq!(&echoed, b"ping");

    let seen = server.seen.await.expect("server saw request");
    assert_eq!(seen.method, http::Method::CONNECT);
    assert_eq!(
        seen.uri.authority().map(|a| a.as_str()),
        Some("example.com:443")
    );
    assert_eq!(
        seen.authorization.as_deref(),
        Some("Basic dXNlcjpwYXNz"),
        "basic credentials"
    );
    let padding = seen.padding.expect("padding header");
    assert!((16..=32).contains(&padding.len()), "padding: {padding}");
    assert_eq!(seen.padding_type_request.as_deref(), Some("1"));
}

#[tokio::test]
async fn ipv6_target_authority_is_bracketed() {
    let server = spawn_server(Mode::Echo).await;
    let outbound = outbound(server.addr);
    let target = Target {
        address: VlessAddress::Ipv6("2001:db8::1".parse().expect("ipv6")),
        port: 8443,
    };
    let mut stream = outbound
        .connect_with_roots(
            &endpoint(server.addr),
            target,
            CONNECT_DEADLINE,
            vec![server.cert.clone()],
        )
        .await
        .expect("connect");
    stream.write_all(b"ping").await.expect("write");
    let mut echoed = [0u8; 4];
    stream.read_exact(&mut echoed).await.expect("read echo");

    let seen = server.seen.await.expect("server saw request");
    assert_eq!(
        seen.uri.authority().map(|a| a.as_str()),
        Some("[2001:db8::1]:8443")
    );
}

#[tokio::test]
async fn wrong_credentials_are_reported_as_auth_error() {
    let server = spawn_server(Mode::Reject).await;
    let outbound = outbound(server.addr);
    let error = outbound
        .connect_with_roots(
            &endpoint(server.addr),
            domain_target(),
            CONNECT_DEADLINE,
            vec![server.cert.clone()],
        )
        .await
        .err()
        .expect("407 must fail");
    match error {
        OutboundError::Naive(NaiveError::Auth(status)) => assert_eq!(status, 407),
        other => panic!("unexpected error: {other:?}"),
    }
}

#[tokio::test]
async fn negotiated_padding_frames_round_trip() {
    let server = spawn_server(Mode::EchoWithPadding).await;
    let outbound = outbound(server.addr);
    let mut stream = outbound
        .connect_with_roots(
            &endpoint(server.addr),
            domain_target(),
            CONNECT_DEADLINE,
            vec![server.cert.clone()],
        )
        .await
        .expect("connect");
    stream.write_all(b"hello").await.expect("write");
    let mut echoed = [0u8; 5];
    stream.read_exact(&mut echoed).await.expect("read echo");
    assert_eq!(&echoed, b"hello");
}

#[tokio::test]
async fn reset_mid_frame_is_an_error_not_a_panic() {
    let server = spawn_server(Mode::Reset).await;
    let outbound = outbound(server.addr);
    let mut stream = outbound
        .connect_with_roots(
            &endpoint(server.addr),
            domain_target(),
            CONNECT_DEADLINE,
            vec![server.cert.clone()],
        )
        .await
        .expect("connect");
    let mut buf = [0u8; 16];
    let error = stream
        .read(&mut buf)
        .await
        .expect_err("reset must surface as an error");
    assert_eq!(error.kind(), std::io::ErrorKind::Other);
}

#[tokio::test]
async fn silent_server_times_out() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    tokio::spawn(async move {
        let (_tcp, _) = listener.accept().await.expect("accept");
        std::future::pending::<()>().await;
    });

    let outbound = outbound(addr);
    let error = outbound
        .connect_with_roots(
            &endpoint(addr),
            domain_target(),
            Duration::from_millis(200),
            Vec::new(),
        )
        .await
        .err()
        .expect("a silent TLS server must time out");
    assert!(
        matches!(error, OutboundError::Timeout(_)),
        "unexpected: {error:?}"
    );
}

/// Records protected descriptors.
#[derive(Debug, Default)]
struct RecordingProtector {
    fds: Mutex<Vec<i32>>,
}

impl SocketProtector for RecordingProtector {
    fn protect(&self, fd: std::os::fd::RawFd) -> Result<(), ProtectError> {
        self.fds.lock().expect("lock").push(fd);
        Ok(())
    }
}

#[tokio::test]
async fn protects_the_socket_before_connecting() {
    let server = spawn_server(Mode::Echo).await;
    let protector = Arc::new(RecordingProtector::default());
    let outbound = NaiveOutbound::new(
        endpoint(server.addr),
        SecretString::new(USER),
        SecretString::new(PASS),
        tls_options(),
        protector.clone(),
    );
    let stream = outbound
        .connect_with_roots(
            &endpoint(server.addr),
            domain_target(),
            CONNECT_DEADLINE,
            vec![server.cert.clone()],
        )
        .await
        .expect("connect");
    assert_eq!(
        protector.fds.lock().expect("lock").len(),
        1,
        "exactly one proxy socket is protected"
    );
    drop(stream);
}

#[test]
fn credentials_are_redacted_in_debug_output() {
    let outbound = NaiveOutbound::new(
        endpoint(SocketAddr::from(([127, 0, 0, 1], 443))),
        SecretString::new("alice"),
        SecretString::new("hunter2"),
        tls_options(),
        noop(),
    );
    let debug = format!("{outbound:?}");
    assert!(!debug.contains("hunter2"), "secret leaked: {debug}");
    assert!(!debug.contains("alice"), "username leaked: {debug}");
    assert!(debug.contains("[redacted]"), "unexpected: {debug}");
}

#[test]
fn framer_round_trips_eight_frames_then_passes_through() {
    let mut encoder = PaddingFramer::new(true);
    let mut decoder = PaddingFramer::new(true);
    for index in 0..8u8 {
        let payload = vec![index; 10];
        let mut wire = Vec::new();
        assert_eq!(encoder.encode(&payload, &mut wire), payload.len());
        let mut out = Vec::new();
        decoder.decode(&wire, &mut out);
        assert_eq!(out, payload);
    }
    let mut wire = Vec::new();
    assert_eq!(encoder.encode(b"tail", &mut wire), 4);
    assert_eq!(wire, b"tail");
    let mut out = Vec::new();
    decoder.decode(b"tail", &mut out);
    assert_eq!(out, b"tail");
}

#[test]
fn framer_decodes_split_input() {
    let mut encoder = PaddingFramer::new(true);
    let mut wire = Vec::new();
    encoder.encode(b"hello", &mut wire);

    let mut decoder = PaddingFramer::new(true);
    let mut out = Vec::new();
    decoder.decode(&wire[..2], &mut out);
    assert!(out.is_empty());
    decoder.decode(&wire[2..7], &mut out);
    decoder.decode(&wire[7..], &mut out);
    assert_eq!(out, b"hello");
}

/// The decoder keeps its state across calls: every split point of one wire
/// stream (8 padded frames plus pass-through tail) decodes to the same bytes.
#[test]
fn framer_decodes_at_every_split_point() {
    let mut encoder = PaddingFramer::new(true);
    let payloads: Vec<Vec<u8>> = (0..10u8)
        .map(|index| vec![index; 1 + usize::from(index)])
        .collect();
    let mut wire = Vec::new();
    for payload in &payloads {
        encoder.encode(payload, &mut wire);
    }
    let expected: Vec<u8> = payloads.concat();
    for split in 0..=wire.len() {
        let mut decoder = PaddingFramer::new(true);
        let mut out = Vec::new();
        decoder.decode(&wire[..split], &mut out);
        decoder.decode(&wire[split..], &mut out);
        assert_eq!(out, expected, "split at {split}");
    }
}

/// The decoder survives the most fragmented input: one byte per call.
#[test]
fn framer_decodes_one_byte_at_a_time() {
    let mut encoder = PaddingFramer::new(true);
    let mut wire = Vec::new();
    for index in 0..9u8 {
        encoder.encode(&[index; 3], &mut wire);
    }
    let mut decoder = PaddingFramer::new(true);
    let mut out = Vec::new();
    for byte in &wire {
        decoder.decode(std::slice::from_ref(byte), &mut out);
    }
    let expected: Vec<u8> = (0..9u8).flat_map(|index| [index; 3]).collect();
    assert_eq!(out, expected);
}

/// A write shutdown is a half-close: the response side keeps delivering.
#[tokio::test]
async fn half_close_keeps_the_response_side_open() {
    let server = spawn_server(Mode::EchoAfterEnd).await;
    let outbound = outbound(server.addr);
    let mut stream = outbound
        .connect_with_roots(
            &endpoint(server.addr),
            domain_target(),
            CONNECT_DEADLINE,
            vec![server.cert.clone()],
        )
        .await
        .expect("connect");
    stream.write_all(b"ping").await.expect("write");
    stream.shutdown().await.expect("half close");
    let mut echoed = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut echoed))
        .await
        .expect("the response side must survive the write shutdown")
        .expect("read echo after half-close");
    assert_eq!(&echoed, b"ping");
}

/// A non-200, non-407 answer is a refusal carrying the status.
#[tokio::test]
async fn refused_status_is_reported() {
    let server = spawn_server(Mode::Refuse).await;
    let outbound = outbound(server.addr);
    let error = outbound
        .connect_with_roots(
            &endpoint(server.addr),
            domain_target(),
            CONNECT_DEADLINE,
            vec![server.cert.clone()],
        )
        .await
        .err()
        .expect("403 must fail");
    match error {
        OutboundError::Naive(NaiveError::Refused(status)) => assert_eq!(status, 403),
        other => panic!("unexpected error: {other:?}"),
    }
}

#[test]
fn framer_without_padding_passes_through() {
    let mut framer = PaddingFramer::new(false);
    let mut out = Vec::new();
    framer.encode(b"raw", &mut out);
    assert_eq!(out, b"raw");
    let mut decoded = Vec::new();
    framer.decode(b"raw", &mut decoded);
    assert_eq!(decoded, b"raw");
}
