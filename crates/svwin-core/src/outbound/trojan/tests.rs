//! Host tests for the Trojan outbound against a local mock server.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use sha2::{Digest, Sha224};
use svwin_proto::config::{Endpoint, SecretString};
use svwin_proto::vless::VlessAddress;
use svwin_transport::tls::TlsClientOptions;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio_rustls::TlsAcceptor;

use super::TrojanOutbound;
use crate::outbound::{
    NoopProtector, OutboundError, ProtectError, SharedProtector, SocketProtector, Target,
};

/// Hang guard for local connects, not a performance gate: on a loaded shared
/// host a loopback handshake can take seconds (T589: `Timeout(5s)`).
const CONNECT_DEADLINE: Duration = Duration::from_secs(30);

fn noop() -> SharedProtector {
    Arc::new(NoopProtector)
}

fn endpoint(addr: SocketAddr) -> Endpoint {
    Endpoint {
        host: addr.ip().to_string(),
        port: addr.port(),
    }
}

fn target(address: VlessAddress) -> Target {
    Target { address, port: 443 }
}

fn domain_target() -> Target {
    target(VlessAddress::Domain("example.com".into()))
}

fn tls_options() -> TlsClientOptions {
    TlsClientOptions {
        server_name: Some("localhost".to_owned()),
        ..TlsClientOptions::default()
    }
}

pub(crate) fn password_hash(password: &str) -> String {
    Sha224::digest(password.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

async fn read_address<S: AsyncRead + Unpin>(stream: &mut S) -> (VlessAddress, u16) {
    let mut atyp = [0u8; 1];
    stream.read_exact(&mut atyp).await.expect("atyp");
    match atyp[0] {
        0x01 => {
            let mut raw = [0u8; 6];
            stream.read_exact(&mut raw).await.expect("ipv4");
            (
                VlessAddress::Ipv4(Ipv4Addr::new(raw[0], raw[1], raw[2], raw[3])),
                u16::from_be_bytes([raw[4], raw[5]]),
            )
        }
        0x03 => {
            let mut length = [0u8; 1];
            stream.read_exact(&mut length).await.expect("domain length");
            let mut domain = vec![0u8; usize::from(length[0])];
            stream.read_exact(&mut domain).await.expect("domain");
            let mut port = [0u8; 2];
            stream.read_exact(&mut port).await.expect("port");
            (
                VlessAddress::Domain(String::from_utf8(domain).expect("utf8").into()),
                u16::from_be_bytes(port),
            )
        }
        0x04 => {
            let mut raw = [0u8; 18];
            stream.read_exact(&mut raw).await.expect("ipv6");
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&raw[..16]);
            (
                VlessAddress::Ipv6(std::net::Ipv6Addr::from(octets)),
                u16::from_be_bytes([raw[16], raw[17]]),
            )
        }
        other => panic!("unexpected ATYP {other}"),
    }
}

async fn echo<S: AsyncRead + AsyncWrite + Unpin>(mut stream: S) {
    let mut buf = [0u8; 4096];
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
}

pub(crate) struct MockServer {
    pub(crate) addr: SocketAddr,
    pub(crate) seen: oneshot::Receiver<(String, u8, VlessAddress, u16)>,
    pub(crate) cert: CertificateDer<'static>,
}

/// Serves one Trojan request on `stream`.
///
/// Returns `true` when the password hash matched and the caller should echo
/// the payload. A wrong password gets the Trojan decoy response instead.
async fn serve_request<S>(
    stream: &mut S,
    expected_hash: &str,
    tx: oneshot::Sender<(String, u8, VlessAddress, u16)>,
) -> bool
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut hash = [0u8; 56];
    if stream.read_exact(&mut hash).await.is_err() {
        return false;
    }
    let mut crlf = [0u8; 2];
    if stream.read_exact(&mut crlf).await.is_err() {
        return false;
    }
    if String::from_utf8_lossy(&hash) != expected_hash {
        // Trojan decoy: a wrong password looks like an HTTP request.
        let _ = stream.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
        // Keep the socket open until the client closes, so the decoy is
        // not discarded by a reset.
        let mut buf = [0u8; 64];
        while let Ok(read) = stream.read(&mut buf).await {
            if read == 0 {
                break;
            }
        }
        return false;
    }
    let mut cmd = [0u8; 1];
    if stream.read_exact(&mut cmd).await.is_err() {
        return false;
    }
    let (address, port) = read_address(stream).await;
    if stream.read_exact(&mut crlf).await.is_err() {
        return false;
    }
    let _ = tx.send((
        String::from_utf8_lossy(&hash).into_owned(),
        cmd[0],
        address,
        port,
    ));
    true
}

/// Mock Trojan server over TLS with a fresh self-signed `localhost`
/// certificate. It closes the connection with a decoy response when the
/// password hash does not match `expected_hash`.
pub(crate) async fn spawn_server(expected_hash: String) -> MockServer {
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
        .expect("generate certificate");
    let cert = certified.cert.der().clone();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        certified.signing_key.serialize_der(),
    ));
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .with_no_client_auth()
        .with_single_cert(vec![cert.clone()], key)
        .expect("server certificate");
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let (tx, seen) = oneshot::channel();
    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        let Ok(mut tls) = acceptor.accept(tcp).await else {
            return;
        };
        if serve_request(&mut tls, &expected_hash, tx).await {
            echo(tls).await;
        }
    });
    MockServer { addr, seen, cert }
}

/// Mock Trojan server over plain TCP (no TLS).
pub(crate) struct PlainMockServer {
    pub(crate) addr: SocketAddr,
    pub(crate) seen: oneshot::Receiver<(String, u8, VlessAddress, u16)>,
}

pub(crate) async fn spawn_plain_server(expected_hash: String) -> PlainMockServer {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let (tx, seen) = oneshot::channel();
    tokio::spawn(async move {
        let (mut tcp, _) = listener.accept().await.expect("accept");
        if serve_request(&mut tcp, &expected_hash, tx).await {
            echo(tcp).await;
        }
    });
    PlainMockServer { addr, seen }
}

/// Reads a Trojan request that must target the mux dispatcher
/// (`v1.mux.cool:9527`) and returns whether the password hash matched.
async fn serve_mux_request<S>(stream: &mut S, expected_hash: &str) -> bool
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut hash = [0u8; 56];
    if stream.read_exact(&mut hash).await.is_err() {
        return false;
    }
    let mut crlf = [0u8; 2];
    if stream.read_exact(&mut crlf).await.is_err() {
        return false;
    }
    if String::from_utf8_lossy(&hash) != expected_hash {
        return false;
    }
    let mut cmd = [0u8; 1];
    if stream.read_exact(&mut cmd).await.is_err() {
        return false;
    }
    let (address, port) = read_address(stream).await;
    if stream.read_exact(&mut crlf).await.is_err() {
        return false;
    }
    assert_eq!(cmd[0], 1, "Trojan mux is a plain CONNECT");
    assert_eq!(
        address,
        VlessAddress::Domain(crate::mux::MUX_COOL_ADDRESS.into())
    );
    assert_eq!(port, crate::mux::MUX_COOL_PORT);
    true
}

/// Plain-TCP Trojan server for the mux loopback tests: after the request it
/// serves Mux.Cool echo frames. Returns the address and the accept counter.
pub(crate) async fn spawn_trojan_mux_server(password: &str) -> (SocketAddr, Arc<AtomicUsize>) {
    let expected_hash = password_hash(password);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let opens = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&opens);
    tokio::spawn(async move {
        loop {
            let Ok((mut tcp, _)) = listener.accept().await else {
                return;
            };
            counter.fetch_add(1, Ordering::SeqCst);
            let expected_hash = expected_hash.clone();
            tokio::spawn(async move {
                if serve_mux_request(&mut tcp, &expected_hash).await {
                    crate::mux::tests::serve_echo(tcp).await;
                }
            });
        }
    });
    (addr, opens)
}

fn outbound(addr: SocketAddr, password: &str) -> TrojanOutbound {
    TrojanOutbound::new(
        endpoint(addr),
        SecretString::new(password),
        tls_options(),
        noop(),
    )
}

fn plain_outbound(addr: SocketAddr, password: &str) -> TrojanOutbound {
    TrojanOutbound::new_plain(endpoint(addr), SecretString::new(password), noop())
}

#[test]
fn tls_remains_the_default_constructor() {
    let addr = SocketAddr::from(([127, 0, 0, 1], 443));
    assert!(
        outbound(addr, "secret").tls.is_some(),
        "`new` must keep wrapping the connection in TLS"
    );
    assert!(
        plain_outbound(addr, "secret").tls.is_none(),
        "`new_plain` must skip the TLS layer"
    );
}

#[tokio::test]
async fn plain_tcp_end_to_end_echoes_payload() {
    let server = spawn_plain_server(password_hash("secret")).await;
    let outbound = plain_outbound(server.addr, "secret");
    let mut stream = outbound
        .connect_to(&endpoint(server.addr), domain_target())
        .await
        .expect("plain connect");
    stream.write_all(b"ping").await.expect("write");
    let mut buf = [0u8; 4];
    stream.read_exact(&mut buf).await.expect("read echo");
    assert_eq!(&buf, b"ping");

    let (hash, cmd, address, port) = server.seen.await.expect("server saw request");
    assert_eq!(hash, password_hash("secret"));
    assert_eq!(cmd, 1);
    assert_eq!(address, VlessAddress::Domain("example.com".into()));
    assert_eq!(port, 443);
}

#[tokio::test]
async fn tls_end_to_end_echoes_payload() {
    let server = spawn_server(password_hash("secret")).await;
    let outbound = outbound(server.addr, "secret");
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
    let mut buf = [0u8; 4];
    stream.read_exact(&mut buf).await.expect("read echo");
    assert_eq!(&buf, b"ping");

    let (hash, cmd, address, port) = server.seen.await.expect("server saw request");
    assert_eq!(hash, password_hash("secret"));
    assert_eq!(cmd, 1);
    assert_eq!(address, VlessAddress::Domain("example.com".into()));
    assert_eq!(port, 443);
}

#[tokio::test]
async fn mux_carrier_requests_v1_mux_cool() {
    let server = spawn_server(password_hash("secret")).await;
    let outbound = outbound(server.addr, "secret");
    let mut stream = outbound
        .connect_mux_with_roots(
            &endpoint(server.addr),
            CONNECT_DEADLINE,
            vec![server.cert.clone()],
        )
        .await
        .expect("mux carrier");
    stream.write_all(b"ping").await.expect("write");
    let mut buf = [0u8; 4];
    stream.read_exact(&mut buf).await.expect("read echo");
    assert_eq!(&buf, b"ping");

    let (_, cmd, address, port) = server.seen.await.expect("server saw request");
    assert_eq!(cmd, 1, "Trojan mux is a plain CONNECT");
    assert_eq!(address, VlessAddress::Domain("v1.mux.cool".into()));
    assert_eq!(port, 9527);
}

#[tokio::test]
async fn ipv4_target_is_encoded() {
    let server = spawn_server(password_hash("secret")).await;
    let outbound = outbound(server.addr, "secret");
    let mut stream = outbound
        .connect_with_roots(
            &endpoint(server.addr),
            target(VlessAddress::Ipv4(Ipv4Addr::new(192, 0, 2, 1))),
            CONNECT_DEADLINE,
            vec![server.cert.clone()],
        )
        .await
        .expect("connect");
    stream.write_all(b"ping").await.expect("write");
    let mut buf = [0u8; 4];
    stream.read_exact(&mut buf).await.expect("read echo");

    let (_, _, address, port) = server.seen.await.expect("server saw request");
    assert_eq!(address, VlessAddress::Ipv4(Ipv4Addr::new(192, 0, 2, 1)));
    assert_eq!(port, 443);
}

#[tokio::test]
async fn wrong_password_yields_a_decoy_and_no_echo() {
    let server = spawn_server(password_hash("right")).await;
    let outbound = outbound(server.addr, "wrong");
    let mut stream = outbound
        .connect_with_roots(
            &endpoint(server.addr),
            domain_target(),
            CONNECT_DEADLINE,
            vec![server.cert.clone()],
        )
        .await
        .expect("connect");
    let _ = stream.write_all(b"ping").await;

    // Trojan has no authenticated response header: a wrong password looks
    // like an HTTP request to the server, which answers with a decoy. The
    // client can only observe the decoy and never gets an echo.
    let mut decoy = [0u8; 4];
    stream.read_exact(&mut decoy).await.expect("decoy response");
    assert_eq!(&decoy, b"HTTP");
    drop(stream);
}

#[tokio::test]
async fn untrusted_certificate_is_tls_error() {
    let server = spawn_server(password_hash("secret")).await;
    let outbound = outbound(server.addr, "secret");
    let error = outbound
        .connect_with_roots(
            &endpoint(server.addr),
            domain_target(),
            CONNECT_DEADLINE,
            Vec::new(),
        )
        .await
        .err()
        .expect("handshake must fail without trust");
    assert!(
        matches!(error, OutboundError::Tls(_)),
        "unexpected: {error:?}"
    );
}

#[tokio::test]
async fn silent_server_times_out() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    tokio::spawn(async move {
        // Accept and never answer the ClientHello, keeping the socket open.
        let (_tcp, _) = listener.accept().await.expect("accept");
        std::future::pending::<()>().await;
    });

    let outbound = outbound(addr, "secret");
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
    let server = spawn_server(password_hash("secret")).await;
    let protector = Arc::new(RecordingProtector::default());
    let outbound = TrojanOutbound::new(
        endpoint(server.addr),
        SecretString::new("secret"),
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
fn password_is_redacted_in_debug_output() {
    let outbound = TrojanOutbound::new(
        endpoint(SocketAddr::from(([127, 0, 0, 1], 443))),
        SecretString::new("hunter2"),
        tls_options(),
        noop(),
    );
    let debug = format!("{outbound:?}");
    assert!(!debug.contains("hunter2"), "secret leaked: {debug}");
    assert!(debug.contains("[redacted]"), "unexpected: {debug}");
}

#[test]
fn request_header_is_sha224_hex_then_connect_address() {
    let outbound = TrojanOutbound::new(
        endpoint(SocketAddr::from(([127, 0, 0, 1], 443))),
        SecretString::new("secret"),
        tls_options(),
        noop(),
    );
    let header = outbound
        .request_header(&domain_target(), super::CMD_CONNECT)
        .expect("encode header");
    let mut expected = password_hash("secret").into_bytes();
    expected.extend_from_slice(b"\r\n");
    expected.push(1);
    expected.push(3);
    expected.push(11);
    expected.extend_from_slice(b"example.com");
    expected.extend_from_slice(&443u16.to_be_bytes());
    expected.extend_from_slice(b"\r\n");
    assert_eq!(header, expected);
}

#[tokio::test]
async fn ipv6_target_is_encoded() {
    let server = spawn_server(password_hash("secret")).await;
    let outbound = outbound(server.addr, "secret");
    let address = VlessAddress::Ipv6("2001:db8::1".parse().expect("ipv6"));
    let mut stream = outbound
        .connect_with_roots(
            &endpoint(server.addr),
            target(address.clone()),
            CONNECT_DEADLINE,
            vec![server.cert.clone()],
        )
        .await
        .expect("connect");
    stream.write_all(b"ping").await.expect("write");
    let mut buf = [0u8; 4];
    stream.read_exact(&mut buf).await.expect("read echo");

    let (_, _, seen, port) = server.seen.await.expect("server saw request");
    assert_eq!(seen, address);
    assert_eq!(port, 443);
}

// ---------------------------------------------------------------------------
// UDP reply framing: cancel-safety and hostile replies
// ---------------------------------------------------------------------------

/// One reply written by the mock Trojan UDP server.
enum UdpReply {
    /// The whole frame at once.
    Whole(Vec<u8>),
    /// The whole frame, then the connection is closed.
    CloseAfter(Vec<u8>),
    /// The frame head now, the payload after the signal: models a reply read
    /// split across two polls. `head_sent` fires once the head is flushed.
    Held {
        head: Vec<u8>,
        payload: Vec<u8>,
        release: oneshot::Receiver<()>,
        head_sent: oneshot::Sender<()>,
    },
}

/// Plain-TCP Trojan UDP server: reads the request header, then follows
/// `reply`. The connection stays open until the test ends unless the reply
/// closes it.
async fn spawn_udp_reply_server(reply: UdpReply) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let expected = password_hash("secret");
    tokio::spawn(async move {
        let (mut tcp, _) = listener.accept().await.expect("accept");
        let (tx, _rx) = oneshot::channel();
        assert!(
            serve_request(&mut tcp, &expected, tx).await,
            "the client sent a Trojan request"
        );
        match reply {
            UdpReply::Whole(bytes) => tcp.write_all(&bytes).await.expect("reply"),
            UdpReply::CloseAfter(bytes) => {
                tcp.write_all(&bytes).await.expect("reply");
                tcp.shutdown().await.expect("close");
                return;
            }
            UdpReply::Held {
                head,
                payload,
                release,
                head_sent,
            } => {
                tcp.write_all(&head).await.expect("head");
                tcp.flush().await.expect("flush");
                let _ = head_sent.send(());
                release.await.expect("release");
                tcp.write_all(&payload).await.expect("payload");
            }
        }
        std::future::pending::<()>().await;
    });
    addr
}

/// Trojan UDP reply head: source address, payload length, CRLF.
fn udp_reply_head(address: &VlessAddress, port: u16, payload_len: usize) -> Vec<u8> {
    let mut head = Vec::new();
    match address {
        VlessAddress::Ipv4(ip) => {
            head.push(0x01);
            head.extend_from_slice(&ip.octets());
        }
        VlessAddress::Ipv6(ip) => {
            head.push(0x04);
            head.extend_from_slice(&ip.octets());
        }
        VlessAddress::Domain(name) => {
            head.push(0x03);
            head.push(name.len() as u8);
            head.extend_from_slice(name.as_bytes());
        }
    }
    head.extend_from_slice(&port.to_be_bytes());
    head.extend_from_slice(&(payload_len as u16).to_be_bytes());
    head.extend_from_slice(b"\r\n");
    head
}

async fn open_udp_session(addr: SocketAddr) -> Box<dyn crate::outbound::UdpSession> {
    plain_outbound(addr, "secret")
        .open_udp_to(
            &endpoint(addr),
            target(VlessAddress::Ipv4(Ipv4Addr::LOCALHOST)),
        )
        .await
        .expect("udp session")
}

/// The relay polls `recv` inside `select!` and drops the losing future. A
/// reply read halfway must survive that cancellation: the partial frame
/// belongs to the session, not to the future. Before the fix the first poll
/// consumed the head, the drop discarded it, and the next `recv` parsed the
/// payload bytes as a new address (protocol error).
///
/// The mock server reports the flushed head, and the poll loop below keeps
/// polling (without ever completing, the payload is withheld) until the head
/// has certainly been read: each poll consumes what the socket holds, so a
/// pending poll after the head is queued is parked on the payload, exactly the
/// mid-frame state the drop must survive.
#[tokio::test]
async fn udp_recv_survives_a_cancelled_poll_mid_frame() {
    let payload = b"held-payload";
    let (release, released) = oneshot::channel();
    let (head_sent, head_flushed) = oneshot::channel();
    let addr = spawn_udp_reply_server(UdpReply::Held {
        head: udp_reply_head(
            &VlessAddress::Ipv4(Ipv4Addr::LOCALHOST),
            5353,
            payload.len(),
        ),
        payload: payload.to_vec(),
        release: released,
        head_sent,
    })
    .await;
    let mut session = open_udp_session(addr).await;
    head_flushed.await.expect("the head is on the wire");

    let mut pending = Box::pin(session.recv());
    let deadline = tokio::time::Instant::now() + Duration::from_millis(300);
    loop {
        std::future::poll_fn(|cx| {
            let polled = std::future::Future::poll(pending.as_mut(), cx);
            assert!(polled.is_pending(), "the payload is withheld");
            std::task::Poll::Ready(())
        })
        .await;
        if tokio::time::Instant::now() >= deadline {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    drop(pending);
    release.send(()).expect("release");

    let reply = tokio::time::timeout(Duration::from_secs(5), session.recv())
        .await
        .expect("the resumed recv must not hang")
        .expect("a half-read frame must survive the cancelled future");
    assert_eq!(&reply[..], payload);
}

/// The source address of a reply may be a domain: it is skipped like any
/// other address.
#[tokio::test]
async fn udp_reply_with_a_domain_source_is_parsed() {
    let payload = b"domain-source";
    let mut frame = udp_reply_head(
        &VlessAddress::Domain("example.com".into()),
        443,
        payload.len(),
    );
    frame.extend_from_slice(payload);
    let addr = spawn_udp_reply_server(UdpReply::Whole(frame)).await;
    let mut session = open_udp_session(addr).await;
    let reply = session.recv().await.expect("recv");
    assert_eq!(&reply[..], payload);
}

/// Two frames in one write: the second stays buffered in the session and is
/// returned by the next `recv` without another read.
#[tokio::test]
async fn udp_two_replies_in_one_write_are_both_delivered() {
    let first = b"first";
    let second = b"second";
    let mut frame = udp_reply_head(&VlessAddress::Ipv4(Ipv4Addr::LOCALHOST), 1, first.len());
    frame.extend_from_slice(first);
    frame.extend_from_slice(&udp_reply_head(
        &VlessAddress::Ipv4(Ipv4Addr::LOCALHOST),
        2,
        second.len(),
    ));
    frame.extend_from_slice(second);
    let addr = spawn_udp_reply_server(UdpReply::Whole(frame)).await;
    let mut session = open_udp_session(addr).await;
    let reply = session.recv().await.expect("first");
    assert_eq!(&reply[..], &first[..]);
    let reply = session.recv().await.expect("second");
    assert_eq!(&reply[..], &second[..]);
}

/// A length field above the reader limit is a typed error, not an allocation.
#[tokio::test]
async fn udp_oversize_reply_is_a_typed_error() {
    let head = udp_reply_head(
        &VlessAddress::Ipv4(Ipv4Addr::LOCALHOST),
        53,
        super::MAX_UDP_PACKET + 1,
    );
    let addr = spawn_udp_reply_server(UdpReply::Whole(head)).await;
    let mut session = open_udp_session(addr).await;
    let error = session
        .recv()
        .await
        .expect_err("an oversize length must be rejected");
    assert!(
        error.to_string().contains("oversize Trojan UDP payload"),
        "{error}"
    );
}

/// The length field is followed by CRLF; anything else is a protocol error.
#[tokio::test]
async fn udp_reply_with_bad_crlf_is_rejected() {
    let mut head = udp_reply_head(&VlessAddress::Ipv4(Ipv4Addr::LOCALHOST), 53, 4);
    let end = head.len();
    head[end - 2..].copy_from_slice(b"XX");
    let addr = spawn_udp_reply_server(UdpReply::Whole(head)).await;
    let mut session = open_udp_session(addr).await;
    let error = session
        .recv()
        .await
        .expect_err("a bad CRLF must be rejected");
    assert!(
        error.to_string().contains("invalid Trojan UDP packet"),
        "{error}"
    );
}

/// EOF in the middle of a frame is an error, never a hang or a silent clean
/// end.
#[tokio::test]
async fn udp_reply_truncated_by_eof_is_an_error() {
    let head = udp_reply_head(&VlessAddress::Ipv4(Ipv4Addr::LOCALHOST), 53, 10);
    let addr = spawn_udp_reply_server(UdpReply::CloseAfter(head)).await;
    let mut session = open_udp_session(addr).await;
    let error = tokio::time::timeout(Duration::from_secs(5), session.recv())
        .await
        .expect("EOF must end the recv")
        .expect_err("a truncated frame must be an error");
    match error {
        OutboundError::Io(io) => {
            assert_eq!(io.kind(), std::io::ErrorKind::UnexpectedEof, "{io}");
        }
        other => panic!("unexpected error: {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Interop with the real Xray binary
// ---------------------------------------------------------------------------

use serde_json::json;

use crate::outbound::xray_lab::{
    TempDir, XrayServer, base_config, echo_roundtrip as echo_payload, free_port, spawn_tcp_echo,
    spawn_udp_echo, start_xray, test_payload, write_tls_cert,
};

const XRAY_PASSWORD: &str = "interop-secret";

/// A running Trojan inbound plus the material to trust it.
struct TrojanOracle {
    server: XrayServer,
    echo: u16,
    cert: CertificateDer<'static>,
    _certs: TempDir,
}

async fn start_trojan_xray(name: &str) -> Option<TrojanOracle> {
    let certs = TempDir::new(&format!("{name}-cert"));
    let (certificate, key, cert) = write_tls_cert(certs.path());
    let port = free_port().await;
    let config = base_config(json!({
        "listen": "127.0.0.1",
        "port": port,
        "protocol": "trojan",
        "settings": { "clients": [{ "password": XRAY_PASSWORD }] },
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
    Some(TrojanOracle {
        server,
        echo,
        cert,
        _certs: certs,
    })
}

fn oracle_outbound(oracle: &TrojanOracle) -> TrojanOutbound {
    outbound(oracle.server.addr, XRAY_PASSWORD)
}

async fn oracle_connect(oracle: &TrojanOracle, port: u16) -> crate::outbound::BoxedStream {
    oracle_outbound(oracle)
        .connect_with_roots(
            &endpoint(oracle.server.addr),
            Target {
                address: VlessAddress::Ipv4(Ipv4Addr::LOCALHOST),
                port,
            },
            CONNECT_DEADLINE,
            vec![oracle.cert.clone()],
        )
        .await
        .expect("connect")
}

#[tokio::test]
async fn xray_tcp_echo_end_to_end() {
    let Some(oracle) = start_trojan_xray("trojan-tcp").await else {
        return;
    };
    let mut stream = oracle_connect(&oracle, oracle.echo).await;
    echo_payload(&mut stream, b"ping").await;
}

#[tokio::test]
async fn xray_parallel_100_connections() {
    let Some(oracle) = start_trojan_xray("trojan-parallel").await else {
        return;
    };
    let outbound = oracle_outbound(&oracle);
    let cert = oracle.cert.clone();
    let addr = oracle.server.addr;
    let echo = oracle.echo;
    let mut tasks = tokio::task::JoinSet::new();
    for index in 0..100u8 {
        let outbound = outbound.clone();
        let cert = cert.clone();
        tasks.spawn(async move {
            let mut stream = outbound
                .connect_with_roots(
                    &endpoint(addr),
                    Target {
                        address: VlessAddress::Ipv4(Ipv4Addr::LOCALHOST),
                        port: echo,
                    },
                    Duration::from_secs(10),
                    vec![cert],
                )
                .await
                .expect("connect");
            let payload = [index; 64];
            stream.write_all(&payload).await.expect("write");
            let mut echoed = [0u8; 64];
            stream.read_exact(&mut echoed).await.expect("read echo");
            assert_eq!(echoed, payload);
        });
    }
    while let Some(result) = tasks.join_next().await {
        result.expect("task");
    }
}

#[tokio::test]
async fn xray_half_close_keeps_the_response_side_open() {
    let Some(oracle) = start_trojan_xray("trojan-half-close").await else {
        return;
    };
    let stream = oracle_connect(&oracle, oracle.echo).await;
    let (mut reader, mut writer) = tokio::io::split(stream);
    writer.write_all(b"half-close").await.expect("write");
    writer.shutdown().await.expect("shutdown write side");
    let mut echoed = [0u8; 10];
    reader
        .read_exact(&mut echoed)
        .await
        .expect("read after half-close");
    assert_eq!(&echoed, b"half-close");
}

#[tokio::test]
async fn xray_10_mib_roundtrip() {
    let Some(oracle) = start_trojan_xray("trojan-10mib").await else {
        return;
    };
    let stream = oracle_connect(&oracle, oracle.echo).await;
    let payload = test_payload(10 * 1024 * 1024);
    let expected = payload.clone();
    let (mut reader, mut writer) = tokio::io::split(stream);
    let write = async move {
        writer.write_all(&payload).await.expect("write payload");
        writer.shutdown().await.expect("shutdown");
    };
    let read = async {
        let mut echoed = vec![0u8; expected.len()];
        reader.read_exact(&mut echoed).await.expect("read echo");
        echoed
    };
    let ((), echoed) = tokio::join!(write, read);
    assert_eq!(echoed, expected);
}

#[tokio::test]
async fn xray_udp_echo() {
    let Some(oracle) = start_trojan_xray("trojan-udp").await else {
        return;
    };
    let echo = spawn_udp_echo().await;
    let mut session = oracle_outbound(&oracle)
        .open_udp_with_roots(
            &endpoint(oracle.server.addr),
            Target {
                address: VlessAddress::Ipv4(Ipv4Addr::LOCALHOST),
                port: echo,
            },
            CONNECT_DEADLINE,
            vec![oracle.cert.clone()],
        )
        .await
        .expect("udp session");
    for round in 0..5u8 {
        let payload = [round; 48];
        session.send(&payload).await.expect("send datagram");
        let reply = tokio::time::timeout(Duration::from_secs(5), session.recv())
            .await
            .expect("udp reply timed out")
            .expect("recv datagram");
        assert_eq!(&reply[..], &payload, "round {round}");
    }
}

/// T189: one `send_batch` delivers every datagram in order.
#[tokio::test]
async fn xray_udp_send_batch_echo() {
    let Some(oracle) = start_trojan_xray("trojan-udp-batch").await else {
        return;
    };
    let echo = spawn_udp_echo().await;
    let mut session = oracle_outbound(&oracle)
        .open_udp_with_roots(
            &endpoint(oracle.server.addr),
            Target {
                address: VlessAddress::Ipv4(Ipv4Addr::LOCALHOST),
                port: echo,
            },
            CONNECT_DEADLINE,
            vec![oracle.cert.clone()],
        )
        .await
        .expect("udp session");
    let batch: Vec<Bytes> = (0..4u8)
        .map(|round| Bytes::from(vec![round; 48 + usize::from(round) * 100]))
        .collect();
    session.send_batch(&batch).await.expect("send_batch");
    for payload in &batch {
        let reply = tokio::time::timeout(Duration::from_secs(5), session.recv())
            .await
            .expect("udp reply timed out")
            .expect("recv datagram");
        assert_eq!(&reply[..], &payload[..]);
    }
}

/// Manual bulk measurement through a real Xray Trojan inbound (loopback,
/// full-duplex echo of `SIZE` bytes). The Trojan TCP path is a plain TLS
/// stream, so this measures the TLS + relay cost, not a codec.
///
/// ```text
/// cargo test --release -p svwin-core --lib trojan::tests::measure_bulk -- --ignored --nocapture
/// ```
#[tokio::test]
#[ignore = "manual measurement, not a correctness test"]
async fn measure_bulk_cpu_per_mib() {
    use crate::outbound::measure;

    const SIZE: usize = 32 * 1024 * 1024;
    const RUNS: usize = 7;
    let Some(oracle) = start_trojan_xray("trojan-measure").await else {
        eprintln!("xray oracle unavailable: trojan measurement skipped");
        return;
    };
    let payload: Vec<u8> = (0..SIZE).map(|index| (index % 251) as u8).collect();
    let mut cpu = Vec::with_capacity(RUNS);
    for run in 0..RUNS {
        let stream = oracle_connect(&oracle, oracle.echo).await;
        let (mut reader, mut writer) = tokio::io::split(stream);
        let write_payload = payload.clone();
        let expected = payload.clone();
        let (run_cpu, _) = measure::run("trojan-bulk", run, SIZE as u64, async move {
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
    measure::summary("trojan-bulk", SIZE as u64, cpu);
}
