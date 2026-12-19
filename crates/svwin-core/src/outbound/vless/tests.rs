//! Host tests for the VLESS outbound against a local mock server.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use svwin_proto::config::{
    Endpoint, FinalMask, Flow, HeaderCustomMask, MaskItem, MaskItemKind, MaskSequence, TcpMask,
};
use svwin_proto::vless::{
    VLESS_VERSION, VlessAddress, VlessCommand, VlessError, VlessRequestHeader, VlessResponseHeader,
};
use svwin_transport::tls::TlsClientOptions;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio_rustls::TlsAcceptor;
use uuid::Uuid;

use super::encoding::flow_addons;
use super::{RequestSemantics, Trust, VlessOutbound, VlessResponse, VlessSecurity, ZeroRttRetry};
use crate::outbound::preconnect::PreconnectOptions;
use crate::outbound::{
    BoxedStream, NoopProtector, Outbound, OutboundError, ProtectError, SharedProtector,
    SocketProtector, Target,
};
use std::sync::atomic::{AtomicUsize, Ordering};

fn noop() -> SharedProtector {
    Arc::new(NoopProtector)
}

pub(crate) fn uuid() -> Uuid {
    Uuid::from_bytes([
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
        0xff,
    ])
}

pub(crate) fn target(address: VlessAddress) -> Target {
    Target { address, port: 443 }
}

pub(crate) fn endpoint(addr: SocketAddr) -> Endpoint {
    Endpoint {
        host: addr.ip().to_string(),
        port: addr.port(),
    }
}

pub(crate) fn domain() -> VlessAddress {
    VlessAddress::Domain("example.com".into())
}

/// Reads exactly one VLESS request header from the client.
///
/// One byte at a time so the caller's payload that follows the header stays in
/// the socket for the next read.
async fn read_request<S: AsyncRead + Unpin>(stream: &mut S) -> VlessRequestHeader {
    let mut buf = BytesMut::new();
    let mut byte = [0u8; 1];
    loop {
        let mut candidate = buf.clone().freeze();
        match VlessRequestHeader::decode(&mut candidate) {
            Ok(header) => return header,
            Err(VlessError::Short) => {
                stream
                    .read_exact(&mut byte)
                    .await
                    .expect("read request byte");
                buf.extend_from_slice(&byte);
            }
            Err(err) => panic!("invalid VLESS request: {err}"),
        }
    }
}

/// Echoes bytes until the peer closes.
pub(crate) async fn echo<S: AsyncRead + AsyncWrite + Unpin>(mut stream: S) {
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

fn encode_response(version: u8) -> BytesMut {
    let mut raw = BytesMut::new();
    VlessResponseHeader {
        version,
        addons: Vec::new(),
    }
    .encode(&mut raw)
    .expect("encode response");
    raw
}

pub(crate) struct PlainServer {
    pub(crate) addr: SocketAddr,
    pub(crate) seen: oneshot::Receiver<VlessRequestHeader>,
}

/// Mock VLESS server over plain TCP: checks the header, replies with
/// `response_version`, then echoes.
pub(crate) async fn spawn_plain_server(response_version: u8) -> PlainServer {
    spawn_plain_server_on("127.0.0.1:0", response_version)
        .await
        .expect("bind")
}

/// [`spawn_plain_server`] on `bind`; `None` when the address is unavailable
/// (the caller skips, e.g. a host without IPv6).
pub(crate) async fn spawn_plain_server_on(bind: &str, response_version: u8) -> Option<PlainServer> {
    let listener = TcpListener::bind(bind).await.ok()?;
    let addr = listener.local_addr().expect("local addr");
    let (tx, seen) = oneshot::channel();
    tokio::spawn(async move {
        let (mut tcp, _) = listener.accept().await.expect("accept");
        let header = read_request(&mut tcp).await;
        let _ = tx.send(header);
        tcp.write_all(&encode_response(response_version))
            .await
            .expect("write response");
        echo(tcp).await;
    });
    Some(PlainServer { addr, seen })
}

/// Accepts one connection, reads the request and then stays silent.
async fn spawn_silent_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    tokio::spawn(async move {
        let (mut tcp, _) = listener.accept().await.expect("accept");
        let _ = read_request(&mut tcp).await;
        let mut byte = [0u8; 1];
        let _ = tcp.read(&mut byte).await;
    });
    addr
}

/// TLS acceptor with a fresh self-signed `localhost` certificate and `alpn`.
async fn tls_acceptor(alpn: Vec<Vec<u8>>) -> (TlsAcceptor, CertificateDer<'static>) {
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
    config.alpn_protocols = alpn;
    (TlsAcceptor::from(Arc::new(config)), cert)
}

/// Mock VLESS server over TLS with a fresh self-signed `localhost` certificate.
pub(crate) async fn spawn_tls_server() -> (
    SocketAddr,
    oneshot::Receiver<VlessRequestHeader>,
    CertificateDer<'static>,
) {
    spawn_tls_server_on("127.0.0.1:0").await.expect("bind")
}

/// [`spawn_tls_server`] on `bind`; `None` when the address is unavailable.
pub(crate) async fn spawn_tls_server_on(
    bind: &str,
) -> Option<(
    SocketAddr,
    oneshot::Receiver<VlessRequestHeader>,
    CertificateDer<'static>,
)> {
    let (acceptor, cert) = tls_acceptor(Vec::new()).await;
    let listener = TcpListener::bind(bind).await.ok()?;
    let addr = listener.local_addr().expect("local addr");
    let (tx, seen) = oneshot::channel();
    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        let Ok(mut tls) = acceptor.accept(tcp).await else {
            return;
        };
        let header = read_request(&mut tls).await;
        let _ = tx.send(header);
        tls.write_all(&encode_response(VLESS_VERSION))
            .await
            .expect("write response");
        echo(tls).await;
    });
    Some((addr, seen, cert))
}

/// Mock VLESS UDP server over plain TCP: checks the request header, sends the
/// response header, then echoes every length-prefixed datagram.
pub(crate) async fn spawn_udp_echo_server() -> (SocketAddr, oneshot::Receiver<VlessRequestHeader>) {
    spawn_udp_echo_server_on("127.0.0.1:0").await.expect("bind")
}

/// [`spawn_udp_echo_server`] on `bind`; `None` when the address is
/// unavailable.
pub(crate) async fn spawn_udp_echo_server_on(
    bind: &str,
) -> Option<(SocketAddr, oneshot::Receiver<VlessRequestHeader>)> {
    let listener = TcpListener::bind(bind).await.ok()?;
    let addr = listener.local_addr().expect("local addr");
    let (tx, seen) = oneshot::channel();
    tokio::spawn(async move {
        let (mut tcp, _) = listener.accept().await.expect("accept");
        let header = read_request(&mut tcp).await;
        let _ = tx.send(header);
        tcp.write_all(&encode_response(VLESS_VERSION))
            .await
            .expect("write response");
        loop {
            let mut length = [0u8; 2];
            if tcp.read_exact(&mut length).await.is_err() {
                return;
            }
            let mut payload = vec![0u8; usize::from(u16::from_be_bytes(length))];
            if tcp.read_exact(&mut payload).await.is_err() {
                return;
            }
            if tcp.write_all(&length).await.is_err() {
                return;
            }
            if tcp.write_all(&payload).await.is_err() {
                return;
            }
        }
    });
    Some((addr, seen))
}

/// Mock VLESS UDP server that answers the header with `reply` bytes and
/// closes the connection.
async fn spawn_raw_udp_server(reply: Vec<u8>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    tokio::spawn(async move {
        let (mut tcp, _) = listener.accept().await.expect("accept");
        let _ = read_request(&mut tcp).await;
        tcp.write_all(&encode_response(VLESS_VERSION))
            .await
            .expect("write response");
        let _ = tcp.write_all(&reply).await;
    });
    addr
}

/// Mock VLESS UDP server that announces a frame but sends only part of it.
async fn spawn_broken_udp_server() -> SocketAddr {
    spawn_raw_udp_server(vec![0x00, 0x10, b's', b'h', b'o', b'r', b't']).await
}

fn tls_options() -> TlsClientOptions {
    TlsClientOptions {
        server_name: Some("localhost".to_owned()),
        ..TlsClientOptions::default()
    }
}

pub(crate) async fn echo_roundtrip(stream: &mut crate::outbound::BoxedStream) {
    stream.write_all(b"ping").await.expect("write payload");
    let mut buf = [0u8; 4];
    stream.read_exact(&mut buf).await.expect("read echo");
    assert_eq!(&buf, b"ping");
}

#[tokio::test]
async fn plain_tcp_end_to_end() {
    let server = spawn_plain_server(VLESS_VERSION).await;
    let outbound = VlessOutbound::new(uuid(), None, None, noop());
    let mut stream = outbound
        .connect_to(&endpoint(server.addr), target(domain()))
        .await
        .expect("connect");
    echo_roundtrip(&mut stream).await;

    let header = server.seen.await.expect("server saw request");
    assert_eq!(header.uuid, uuid());
    assert_eq!(header.command, VlessCommand::Tcp);
    assert_eq!(header.port, 443);
    assert_eq!(header.address, domain());
    assert!(header.addons.is_empty());
}

#[tokio::test]
async fn tls_end_to_end() {
    let (addr, seen, cert) = spawn_tls_server().await;
    let outbound = VlessOutbound::new(uuid(), None, Some(tls_options()), noop());
    let mut stream = outbound
        .connect_with_roots(
            &endpoint(addr),
            target(domain()),
            Duration::from_secs(5),
            vec![cert],
        )
        .await
        .expect("TLS connect");
    echo_roundtrip(&mut stream).await;

    assert_eq!(seen.await.expect("server saw request").uuid, uuid());
}

/// Extension bodies of a raw ClientHello record, by extension type.
fn hello_extensions(record: &[u8]) -> Vec<(u16, &[u8])> {
    let mut hello = &record[5..]; // TLS record header
    hello = &hello[4..]; // handshake header
    let mut pos = 2 + 32;
    let sid = usize::from(hello[pos]);
    pos += 1 + sid;
    let ciphers = usize::from(u16::from_be_bytes([hello[pos], hello[pos + 1]]));
    pos += 2 + ciphers;
    let compression = usize::from(hello[pos]);
    pos += 1 + compression;
    let extensions = usize::from(u16::from_be_bytes([hello[pos], hello[pos + 1]]));
    pos += 2;
    let end = pos + extensions;
    let mut found = Vec::new();
    while pos + 4 <= end {
        let typ = u16::from_be_bytes([hello[pos], hello[pos + 1]]);
        let len = usize::from(u16::from_be_bytes([hello[pos + 2], hello[pos + 3]]));
        found.push((typ, &hello[pos + 4..pos + 4 + len]));
        pos += 4 + len;
    }
    found
}

/// Key share groups of a raw ClientHello record.
fn key_share_groups(record: &[u8]) -> Vec<u16> {
    let Some((_, body)) = hello_extensions(record)
        .into_iter()
        .find(|(typ, _)| *typ == 0x33)
    else {
        return Vec::new();
    };
    let mut groups = Vec::new();
    let mut k = 2;
    while k + 4 <= body.len() {
        groups.push(u16::from_be_bytes([body[k], body[k + 1]]));
        let share = usize::from(u16::from_be_bytes([body[k + 2], body[k + 3]]));
        k += 4 + share;
    }
    groups
}

/// Supported groups (elliptic_curves extension) of a raw ClientHello record.
fn supported_groups(record: &[u8]) -> Vec<u16> {
    let Some((_, body)) = hello_extensions(record)
        .into_iter()
        .find(|(typ, _)| *typ == 0x0a)
    else {
        return Vec::new();
    };
    let mut groups = Vec::new();
    let mut pos = 2;
    while pos + 2 <= body.len() {
        groups.push(u16::from_be_bytes([body[pos], body[pos + 1]]));
        pos += 2;
    }
    groups
}

/// The first connection answers the hybrid hello with a fatal alert (as a
/// server that negotiated X25519MLKEM768 would); the retry completes TLS and
/// is classified as the decoy.
#[tokio::test]
async fn reality_retries_without_the_hybrid_share_after_an_alert() {
    use std::sync::Mutex;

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
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let tls_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let tls_addr = tls_listener.local_addr().expect("local addr");
    tokio::spawn(async move {
        loop {
            let (conn, _) = tls_listener.accept().await.expect("tls accept");
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(conn).await else {
                    return;
                };
                // Consume the spider request, then close.
                let mut buf = [0u8; 4096];
                let _ = tls.read(&mut buf).await;
            });
        }
    });

    // Capture proxy: records every ClientHello and rejects a hello carrying
    // the placeholder hybrid share with a fatal illegal_parameter, like Go
    // TLS does when it negotiated X25519MLKEM768. The decision comes from the
    // hello itself, not from a connection counter, so the test has no
    // ordering race.
    let proxy = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = proxy.local_addr().expect("local addr");
    let hellos = Arc::new(Mutex::new(Vec::new()));
    let captured = Arc::clone(&hellos);
    tokio::spawn(async move {
        loop {
            let (mut client, _) = proxy.accept().await.expect("proxy accept");
            let captured = Arc::clone(&captured);
            tokio::spawn(async move {
                let mut hello = Vec::new();
                let mut buf = [0u8; 4096];
                while hello.len() < 5
                    || hello.len() < 5 + usize::from(u16::from_be_bytes([hello[3], hello[4]]))
                {
                    let read = client.read(&mut buf).await.expect("read hello");
                    if read == 0 {
                        return;
                    }
                    hello.extend_from_slice(&buf[..read]);
                }
                let hybrid = key_share_groups(&hello).contains(&0x11ec);
                captured.lock().expect("hellos").push(hello.clone());
                if hybrid {
                    client
                        .write_all(&[21, 3, 3, 0, 2, 2, 0x2f])
                        .await
                        .expect("write alert");
                    return;
                }
                let mut upstream = tokio::net::TcpStream::connect(tls_addr)
                    .await
                    .expect("upstream");
                upstream.write_all(&hello).await.expect("forward hello");
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            });
        }
    });

    let outbound = VlessOutbound::new_with_endpoint_security(
        endpoint(addr),
        uuid(),
        None,
        VlessSecurity::Reality(svwin_transport::reality::RealityClientOptions {
            server_name: "localhost".to_owned(),
            public_key: [0xab; 32],
            short_id: vec![1, 2, 3],
            fingerprint: Some("chrome".to_owned()),
            spider_x: None,
            mldsa65_verify: None,
            max_time: Some(Duration::from_secs(10)),
            reality_timeout: None,
        }),
        noop(),
    );
    let connect = async || {
        outbound
            .connect_with_roots(
                &endpoint(addr),
                target(domain()),
                Duration::from_secs(10),
                vec![cert.clone()],
            )
            .await
            .err()
            .expect("the retry ends on the decoy")
    };
    for attempt in 0..2 {
        let error = connect().await;
        assert!(
            matches!(error, OutboundError::RealityDecoy),
            "attempt {attempt}: unexpected {error:?}"
        );
    }
    // A decoy does not prove that the server accepts the X25519-only shape.
    assert_eq!(
        super::RealityShape::load(&outbound.reality_shape),
        super::RealityShape::Unknown,
        "a failed retry must not be remembered"
    );

    // A remembered shape that fails is forgotten, so the hybrid hello is
    // tried again next time.
    super::RealityShape::X25519Only.store(&outbound.reality_shape);
    let error = connect().await;
    assert!(matches!(error, OutboundError::RealityDecoy));
    assert_eq!(
        super::RealityShape::load(&outbound.reality_shape),
        super::RealityShape::Unknown,
        "a failed remembered shape is reset"
    );

    let hellos = hellos.lock().expect("hellos");
    assert_eq!(hellos.len(), 5, "two attempts with retries plus one forced");
    assert!(
        key_share_groups(&hellos[0]).contains(&0x11ec),
        "the first hello offers the hybrid share"
    );
    assert!(
        !key_share_groups(&hellos[1]).contains(&0x11ec),
        "the retry hello drops the hybrid share"
    );
    assert!(
        key_share_groups(&hellos[2]).contains(&0x11ec),
        "a decoy retry is not remembered"
    );
    assert!(!key_share_groups(&hellos[3]).contains(&0x11ec));
    assert!(
        !key_share_groups(&hellos[4]).contains(&0x11ec),
        "the remembered shape goes straight to X25519"
    );
    // A hello that drops the hybrid share advertises only groups it carries a
    // share for: a server cannot answer with a HelloRetryRequest for a group
    // the fixed X25519 plan would fail to retry.
    for index in [1usize, 3, 4] {
        let shares = key_share_groups(&hellos[index]);
        let groups = supported_groups(&hellos[index]);
        assert!(!groups.is_empty(), "hello {index}: no supported groups");
        for group in &groups {
            assert!(
                shares.contains(group),
                "hello {index} advertises group {group:#06x} without a share: \
                 groups {groups:x?}, shares {shares:x?}"
            );
        }
    }
}

#[tokio::test]
async fn reality_hanging_retry_is_bounded_by_reality_timeout() {
    use std::sync::atomic::AtomicUsize;

    // First hello gets an explicit alert, every later hello is black-holed:
    // the exact shape of the production hang (T274).
    let proxy = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = proxy.local_addr().expect("local addr");
    let connections = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&connections);
    tokio::spawn(async move {
        loop {
            let Ok((mut client, _)) = proxy.accept().await else {
                return;
            };
            let index = counted.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = client.read(&mut buf).await;
                if index == 0 {
                    let _ = client.write_all(&[21, 3, 3, 0, 2, 2, 0x2f]).await;
                } else {
                    tokio::time::sleep(Duration::from_secs(30)).await;
                }
            });
        }
    });

    let outbound = VlessOutbound::new_with_endpoint_security(
        endpoint(addr),
        uuid(),
        None,
        VlessSecurity::Reality(svwin_transport::reality::RealityClientOptions {
            server_name: "localhost".to_owned(),
            public_key: [0xab; 32],
            short_id: vec![1, 2, 3],
            fingerprint: Some("chrome".to_owned()),
            spider_x: None,
            mldsa65_verify: None,
            max_time: None,
            reality_timeout: Some(Duration::from_millis(1200)),
        }),
        noop(),
    );

    // The decoy verifier needs a root even though this server never presents
    // a certificate.
    let root = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
        .expect("generate certificate")
        .cert
        .der()
        .clone();
    let started = std::time::Instant::now();
    let error = outbound
        .connect_with_roots(
            &endpoint(addr),
            target(domain()),
            Duration::from_secs(60),
            vec![root],
        )
        .await
        .err()
        .expect("a black-holed handshake must fail");
    let elapsed = started.elapsed();
    assert!(
        matches!(
            error,
            OutboundError::Tls(svwin_transport::tls::TlsError::Timeout(_))
        ),
        "unexpected: {error:?}"
    );
    assert!(
        elapsed < Duration::from_secs(3),
        "the handshake timeout, not the 60 s connect deadline, must bound this: {elapsed:?}"
    );
    // One alert, then the other-shape retry that is black-holed. The second
    // attempt is the last one, so the timeout is reported; the failover set
    // above this outbound switches servers.
    assert_eq!(connections.load(Ordering::SeqCst), 2);
}

/// A hello the server silently dropped is retried once on a fresh connection,
/// and the whole exchange stays inside the configured handshake budget.
#[tokio::test]
async fn reality_silent_handshake_is_retried_on_a_fresh_connection() {
    use std::sync::atomic::AtomicUsize;

    let proxy = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = proxy.local_addr().expect("local addr");
    let connections = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&connections);
    tokio::spawn(async move {
        loop {
            let Ok((mut client, _)) = proxy.accept().await else {
                return;
            };
            counted.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = client.read(&mut buf).await;
                tokio::time::sleep(Duration::from_secs(30)).await;
            });
        }
    });

    let outbound = VlessOutbound::new_with_endpoint_security(
        endpoint(addr),
        uuid(),
        None,
        VlessSecurity::Reality(svwin_transport::reality::RealityClientOptions {
            server_name: "localhost".to_owned(),
            public_key: [0xab; 32],
            short_id: vec![1, 2, 3],
            fingerprint: Some("chrome".to_owned()),
            spider_x: None,
            mldsa65_verify: None,
            max_time: None,
            reality_timeout: Some(Duration::from_millis(1600)),
        }),
        noop(),
    );
    // The decoy verifier needs a root even though this server never presents
    // a certificate.
    let root = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
        .expect("generate certificate")
        .cert
        .der()
        .clone();
    let started = std::time::Instant::now();
    let error = outbound
        .connect_with_roots(
            &endpoint(addr),
            target(domain()),
            Duration::from_secs(60),
            vec![root],
        )
        .await
        .err()
        .expect("a silent handshake must fail");
    assert!(
        matches!(
            error,
            OutboundError::Tls(svwin_transport::tls::TlsError::Timeout(_))
        ),
        "unexpected: {error:?}"
    );
    assert_eq!(
        connections.load(Ordering::SeqCst),
        2,
        "a silent handshake gets exactly one retry on a fresh connection"
    );
    assert!(
        started.elapsed() < Duration::from_secs(4),
        "the configured handshake budget bounds both attempts: {:?}",
        started.elapsed()
    );
}

/// T450: the first silent handshake attempt is cut after a few round trips
/// (`max(one stagger, 2 x TCP connect)`), not after half the whole budget, so
/// the retry on a fresh connection starts in hundreds of milliseconds.
#[tokio::test]
async fn a_silent_first_handshake_is_cut_after_a_few_round_trips() {
    let proxy = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = proxy.local_addr().expect("local addr");
    // Reports when the client gives up on the first accepted connection.
    let (closed_tx, closed_rx) = oneshot::channel();
    tokio::spawn(async move {
        let mut closed_tx = Some(closed_tx);
        loop {
            let Ok((mut client, _)) = proxy.accept().await else {
                return;
            };
            let tx = closed_tx.take();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = client.read(&mut buf).await;
                loop {
                    match client.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                }
                if let Some(tx) = tx {
                    let _ = tx.send(std::time::Instant::now());
                }
            });
        }
    });

    let outbound = VlessOutbound::new_with_endpoint_security(
        endpoint(addr),
        uuid(),
        None,
        VlessSecurity::Reality(svwin_transport::reality::RealityClientOptions {
            server_name: "localhost".to_owned(),
            public_key: [0xab; 32],
            short_id: vec![1, 2, 3],
            fingerprint: Some("chrome".to_owned()),
            spider_x: None,
            mldsa65_verify: None,
            max_time: None,
            reality_timeout: Some(Duration::from_millis(1600)),
        }),
        noop(),
    );
    let root = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
        .expect("generate certificate")
        .cert
        .der()
        .clone();
    let started = std::time::Instant::now();
    let error = outbound
        .connect_with_roots(
            &endpoint(addr),
            target(domain()),
            Duration::from_secs(60),
            vec![root],
        )
        .await
        .err()
        .expect("a silent handshake must fail");
    assert!(
        matches!(
            error,
            OutboundError::Tls(svwin_transport::tls::TlsError::Timeout(_))
        ),
        "unexpected: {error:?}"
    );
    let first_closed = closed_rx.await.expect("the first connection is reported");
    let first_window = first_closed.duration_since(started);
    assert!(
        first_window < Duration::from_millis(600),
        "the first silent attempt held the request for {first_window:?}"
    );
}

#[tokio::test]
async fn reality_slow_decoy_is_not_dropped_by_the_idle_timeout() {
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
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    tokio::spawn(async move {
        loop {
            let Ok((conn, _)) = listener.accept().await else {
                return;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                // Padding: a working server that answers late, but inside the
                // idle window.
                tokio::time::sleep(Duration::from_millis(100)).await;
                let Ok(mut tls) = acceptor.accept(conn).await else {
                    return;
                };
                let mut buf = [0u8; 4096];
                let _ = tls.read(&mut buf).await;
            });
        }
    });

    let outbound = VlessOutbound::new_with_endpoint_security(
        endpoint(addr),
        uuid(),
        None,
        VlessSecurity::Reality(svwin_transport::reality::RealityClientOptions {
            server_name: "localhost".to_owned(),
            public_key: [0xab; 32],
            short_id: vec![1, 2, 3],
            fingerprint: Some("chrome".to_owned()),
            spider_x: None,
            mldsa65_verify: None,
            max_time: Some(Duration::from_secs(5)),
            reality_timeout: Some(Duration::from_millis(400)),
        }),
        noop(),
    );
    let error = outbound
        .connect_with_roots(
            &endpoint(addr),
            target(domain()),
            Duration::from_secs(5),
            vec![cert],
        )
        .await
        .err()
        .expect("a decoy does not authenticate as REALITY");
    assert!(
        matches!(error, OutboundError::RealityDecoy),
        "a slow working server must be classified, not timed out: {error:?}"
    );
}

#[tokio::test]
async fn untrusted_tls_certificate_is_tls_error() {
    let (addr, _seen, _cert) = spawn_tls_server().await;
    let outbound = VlessOutbound::new(uuid(), None, Some(tls_options()), noop());
    let err = outbound
        .connect_with_roots(
            &endpoint(addr),
            target(domain()),
            Duration::from_secs(5),
            Vec::new(),
        )
        .await
        .err()
        .expect("handshake must fail without trust");
    assert!(matches!(err, OutboundError::Tls(_)), "unexpected: {err:?}");
}

#[tokio::test]
async fn bad_response_version_is_vless_error() {
    let server = spawn_plain_server(1).await;
    let outbound = VlessOutbound::new(uuid(), None, None, noop());
    // Connect succeeds: the response header is validated on the first read,
    // not before relaying.
    let mut stream = outbound
        .connect_to(&endpoint(server.addr), target(domain()))
        .await
        .expect("connect");
    let mut buf = [0u8; 1];
    let err = stream
        .read(&mut buf)
        .await
        .expect_err("response version 1 must be rejected");
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    assert!(
        err.to_string().contains("unsupported VLESS version 1"),
        "unexpected: {err}"
    );
}

#[tokio::test]
async fn client_payload_flows_before_the_server_responds() {
    // Regression: the VLESS response header may arrive only with the first
    // response payload. A server that waits for the request payload before
    // answering must still receive it.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    tokio::spawn(async move {
        let (mut tcp, _) = listener.accept().await.expect("accept");
        let _ = read_request(&mut tcp).await;
        let mut payload = [0u8; 4];
        tcp.read_exact(&mut payload).await.expect("request payload");
        tcp.write_all(&encode_response(VLESS_VERSION))
            .await
            .expect("write response");
        tcp.write_all(b"pong").await.expect("write reply");
    });

    let outbound = VlessOutbound::new(uuid(), None, None, noop());
    let mut stream = outbound
        .connect_to(&endpoint(addr), target(domain()))
        .await
        .expect("connect");
    stream.write_all(b"ping").await.expect("write payload");
    let mut reply = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut reply))
        .await
        .expect("reply must not deadlock")
        .expect("read reply");
    assert_eq!(&reply, b"pong");
}

/// Half-close: `shutdown` must reach the server as EOF while the reply that
/// follows it stays readable. Regression: a flush-only shutdown left the
/// server waiting for an EOF that never came, so the downlink never ended.
#[tokio::test]
async fn shutdown_half_closes_and_the_late_reply_is_read() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let (eof_tx, eof_rx) = oneshot::channel();
    tokio::spawn(async move {
        let (mut tcp, _) = listener.accept().await.expect("accept");
        let _ = read_request(&mut tcp).await;
        let mut payload = Vec::new();
        tcp.read_to_end(&mut payload)
            .await
            .expect("read to half-close");
        eof_tx.send(payload).expect("report EOF");
        tcp.write_all(&encode_response(VLESS_VERSION))
            .await
            .expect("write response");
        tcp.write_all(b"late reply")
            .await
            .expect("write late reply");
    });

    let outbound = VlessOutbound::new(uuid(), None, None, noop());
    let mut stream = outbound
        .connect_to(&endpoint(addr), target(domain()))
        .await
        .expect("connect");
    stream.write_all(b"ping").await.expect("write payload");
    stream.shutdown().await.expect("half-close");
    let payload = tokio::time::timeout(Duration::from_secs(5), eof_rx)
        .await
        .expect("server must see the half-close")
        .expect("payload");
    assert_eq!(&payload, b"ping");
    let mut reply = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut reply))
        .await
        .expect("late reply after the half-close")
        .expect("read late reply");
    assert_eq!(&reply, b"late reply");
}

/// Same contract over TLS: `close_notify` ends the server's read side without
/// tearing down the session, so the late reply still arrives.
#[tokio::test]
async fn tls_shutdown_half_closes_and_the_late_reply_is_read() {
    let (acceptor, cert) = tls_acceptor(Vec::new()).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let (eof_tx, eof_rx) = oneshot::channel();
    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        let Ok(mut tls) = acceptor.accept(tcp).await else {
            return;
        };
        let _ = read_request(&mut tls).await;
        let mut payload = Vec::new();
        tls.read_to_end(&mut payload)
            .await
            .expect("read to half-close");
        eof_tx.send(payload).expect("report EOF");
        tls.write_all(&encode_response(VLESS_VERSION))
            .await
            .expect("write response");
        tls.write_all(b"late reply")
            .await
            .expect("write late reply");
        // A TLS peer must say goodbye explicitly: dropping the stream alone
        // would be an unclean EOF for the reader.
        tls.shutdown().await.expect("server close_notify");
    });

    let outbound = VlessOutbound::new(uuid(), None, Some(tls_options()), noop());
    let mut stream = outbound
        .connect_with_roots(
            &endpoint(addr),
            target(domain()),
            Duration::from_secs(5),
            vec![cert],
        )
        .await
        .expect("TLS connect");
    stream.write_all(b"ping").await.expect("write payload");
    stream.shutdown().await.expect("half-close");
    let payload = tokio::time::timeout(Duration::from_secs(5), eof_rx)
        .await
        .expect("server must see the half-close")
        .expect("payload");
    assert_eq!(&payload, b"ping");
    let mut reply = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut reply))
        .await
        .expect("late reply after the half-close")
        .expect("read late reply");
    assert_eq!(&reply, b"late reply");
}

/// A TLS handshake the peer never answers is cut after the handshake window
/// and retried on a fresh connection; the second connection completes the
/// tunnel.
#[tokio::test]
async fn tls_silent_handshake_is_retried_and_the_second_connection_wins() {
    let (acceptor, cert) = tls_acceptor(Vec::new()).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let served = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&served);
    tokio::spawn(async move {
        // First connection: accepted but never answered (held silent until
        // the end). Second: a real TLS server.
        let (first, _) = listener.accept().await.expect("first accept");
        let (second, _) = listener.accept().await.expect("second accept");
        counted.fetch_add(1, Ordering::SeqCst);
        let Ok(mut tls) = acceptor.accept(second).await else {
            return;
        };
        let _ = read_request(&mut tls).await;
        tls.write_all(&encode_response(VLESS_VERSION))
            .await
            .expect("write response");
        echo(tls).await;
        drop(first);
    });

    let outbound = VlessOutbound::new(uuid(), None, Some(tls_options()), noop());
    let mut stream = outbound
        .connect_with_roots(
            &endpoint(addr),
            target(domain()),
            Duration::from_secs(10),
            vec![cert],
        )
        .await
        .expect("the retried TLS handshake must win");
    echo_roundtrip(&mut stream).await;
    assert_eq!(
        served.load(Ordering::SeqCst),
        1,
        "exactly one TLS server handshake, on the retried connection"
    );
}

#[tokio::test]
async fn connection_refused_is_io_error() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    drop(listener);

    let outbound = VlessOutbound::new(uuid(), None, None, noop());
    let err = outbound
        .connect_to(&endpoint(addr), target(domain()))
        .await
        .err()
        .expect("connect to a closed port must fail");
    assert!(matches!(err, OutboundError::Io(_)), "unexpected: {err:?}");
}

#[tokio::test]
async fn silent_server_does_not_block_connect() {
    let addr = spawn_silent_server().await;
    let outbound = VlessOutbound::new(uuid(), None, None, noop());
    // The response header is read lazily: a server that says nothing must not
    // keep the connect path waiting.
    let mut stream = outbound
        .connect_to_with_timeout(
            &endpoint(addr),
            target(domain()),
            Duration::from_millis(200),
        )
        .await
        .expect("connect must not wait for the response header");
    let mut buf = [0u8; 1];
    let read = tokio::time::timeout(Duration::from_millis(200), stream.read(&mut buf)).await;
    assert!(read.is_err(), "silent server must not produce data");
}

#[tokio::test]
async fn target_domain_and_ipv4_are_forwarded() {
    for address in [
        VlessAddress::Domain("example.com".into()),
        VlessAddress::Ipv4(Ipv4Addr::new(192, 0, 2, 1)),
    ] {
        let server = spawn_plain_server(VLESS_VERSION).await;
        let outbound = VlessOutbound::new(uuid(), None, None, noop());
        let mut stream = outbound
            .connect_to(&endpoint(server.addr), target(address.clone()))
            .await
            .expect("connect");
        echo_roundtrip(&mut stream).await;

        let header = server.seen.await.expect("server saw request");
        assert_eq!(header.address, address);
        assert_eq!(header.port, 443);
    }
}

/// The proxy endpoint and the destination are both IPv6 literals: the TCP
/// dial runs on `::1` and the VLESS header carries the target as addr_type 3.
#[tokio::test]
async fn ipv6_server_and_target_are_forwarded() {
    let Some(server) = spawn_plain_server_on("[::1]:0", VLESS_VERSION).await else {
        return;
    };
    let outbound = VlessOutbound::new(uuid(), None, None, noop());
    let mut stream = outbound
        .connect_to(
            &endpoint(server.addr),
            target(VlessAddress::Ipv6(Ipv6Addr::LOCALHOST)),
        )
        .await
        .expect("connect over ::1");
    echo_roundtrip(&mut stream).await;

    let header = server.seen.await.expect("server saw request");
    assert_eq!(header.address, VlessAddress::Ipv6(Ipv6Addr::LOCALHOST));
    assert_eq!(header.port, 443);
}

/// TLS over an IPv6 server address: the TCP dial is the only v6-specific
/// piece; SNI and certificate verification still use the configured name.
#[tokio::test]
async fn tls_server_over_ipv6_connects() {
    let Some((addr, seen, cert)) = spawn_tls_server_on("[::1]:0").await else {
        return;
    };
    let outbound = VlessOutbound::new(
        uuid(),
        None,
        Some(TlsClientOptions {
            server_name: Some("localhost".to_string()),
            ..TlsClientOptions::default()
        }),
        noop(),
    );
    let mut stream = outbound
        .connect_with_roots(
            &endpoint(addr),
            target(domain()),
            Duration::from_secs(5),
            vec![cert],
        )
        .await
        .expect("TLS connect over ::1");
    echo_roundtrip(&mut stream).await;
    assert_eq!(seen.await.expect("server saw request").uuid, uuid());
}

/// A VLESS UDP session whose proxy connection runs over IPv6.
#[tokio::test]
async fn udp_session_to_an_ipv6_server() {
    let Some((addr, seen)) = spawn_udp_echo_server_on("[::1]:0").await else {
        return;
    };
    let outbound = VlessOutbound::new(uuid(), None, None, noop());
    let mut session = outbound
        .open_udp_to(&endpoint(addr), target(domain()))
        .await
        .expect("udp over ::1");
    session.send(b"ping6").await.expect("send");
    assert_eq!(&session.recv().await.expect("recv")[..], b"ping6");
    assert_eq!(seen.await.expect("server saw request").uuid, uuid());
}

#[test]
fn vision_flow_encodes_protobuf_addons() {
    assert!(flow_addons(None).is_empty());

    let addons = flow_addons(Some(Flow::XtlsRprxVision));
    let mut expected = vec![0x0a, 16];
    expected.extend_from_slice(b"xtls-rprx-vision");
    assert_eq!(addons, &expected[..]);
}

/// VLESS response header (version 0, no addons) followed by a clean FIN.
#[tokio::test]
async fn udp_round_trip_is_length_prefixed() {
    let (addr, seen) = spawn_udp_echo_server().await;
    let outbound = VlessOutbound::new_with_security(uuid(), None, VlessSecurity::None, noop());
    let mut session = outbound
        .open_udp_to(&endpoint(addr), target(domain()))
        .await
        .expect("open udp");

    for payload in [&b"first"[..], &b"second"[..], &b""[..]] {
        session.send(payload).await.expect("send");
        assert_eq!(&session.recv().await.expect("recv")[..], payload);
    }

    let header = seen.await.expect("server saw request");
    assert_eq!(header.command, VlessCommand::Udp);
    assert_eq!(header.address, domain());
    assert_eq!(header.port, 443);
    assert!(header.addons.is_empty());
}

#[tokio::test]
async fn udp_max_datagram_round_trips() {
    let (addr, _seen) = spawn_udp_echo_server().await;
    let outbound = VlessOutbound::new_with_security(uuid(), None, VlessSecurity::None, noop());
    let mut session = outbound
        .open_udp_to(&endpoint(addr), target(domain()))
        .await
        .expect("open udp");
    // The length prefix is a u16: this is its exact upper bound.
    let payload = vec![0x5a; usize::from(u16::MAX)];
    session.send(&payload).await.expect("send");
    assert_eq!(&session.recv().await.expect("recv")[..], &payload[..]);
}

#[tokio::test]
async fn udp_payload_above_the_length_prefix_is_rejected() {
    let (addr, _seen) = spawn_udp_echo_server().await;
    let outbound = VlessOutbound::new_with_security(uuid(), None, VlessSecurity::None, noop());
    let mut session = outbound
        .open_udp_to(&endpoint(addr), target(domain()))
        .await
        .expect("open udp");
    let oversized = vec![0u8; usize::from(u16::MAX) + 1];
    let error = session
        .send(&oversized)
        .await
        .expect_err("payload does not fit the u16 length prefix");
    assert!(
        matches!(error, OutboundError::Io(_)),
        "unexpected: {error:?}"
    );
}

#[tokio::test]
async fn udp_truncated_prefix_is_an_error() {
    let addr = spawn_raw_udp_server(vec![0x00]).await;
    let outbound = VlessOutbound::new_with_security(uuid(), None, VlessSecurity::None, noop());
    let mut session = outbound
        .open_udp_to(&endpoint(addr), target(domain()))
        .await
        .expect("open udp");
    let error = session
        .recv()
        .await
        .expect_err("half a prefix is not a frame");
    assert!(
        matches!(error, OutboundError::Io(_)),
        "unexpected: {error:?}"
    );
}

#[tokio::test]
async fn udp_several_frames_in_one_read_are_delivered_in_order() {
    // Two complete frames arrive in a single TCP segment.
    let addr = spawn_raw_udp_server(vec![0, 3, b'a', b'b', b'c', 0, 2, b'd', b'e']).await;
    let outbound = VlessOutbound::new_with_security(uuid(), None, VlessSecurity::None, noop());
    let mut session = outbound
        .open_udp_to(&endpoint(addr), target(domain()))
        .await
        .expect("open udp");
    assert_eq!(&session.recv().await.expect("first")[..], b"abc");
    assert_eq!(&session.recv().await.expect("second")[..], b"de");
}

/// T189: a batch lands as length-prefixed records in order (empty and
/// near-MTU datagrams included); an oversize member rejects the burst
/// before anything is written, so the session stays usable.
#[tokio::test]
async fn udp_send_batch_round_trips_in_order() {
    let (addr, _seen) = spawn_udp_echo_server().await;
    let outbound = VlessOutbound::new_with_security(uuid(), None, VlessSecurity::None, noop());
    let mut session = outbound
        .open_udp_to(&endpoint(addr), target(domain()))
        .await
        .expect("open udp");

    let batch = vec![
        Bytes::from_static(b"first"),
        Bytes::new(),
        Bytes::from(vec![0x5a; 1400]),
        Bytes::from_static(b"last"),
    ];
    session.send_batch(&batch).await.expect("send_batch");
    for payload in &batch {
        assert_eq!(&session.recv().await.expect("recv")[..], &payload[..]);
    }

    let oversize = vec![
        Bytes::from_static(b"never sent"),
        Bytes::from(vec![0u8; usize::from(u16::MAX) + 1]),
    ];
    session
        .send_batch(&oversize)
        .await
        .expect_err("oversize member must reject the batch");
    session.send(b"alive").await.expect("session still usable");
    assert_eq!(&session.recv().await.expect("recv")[..], b"alive");
}

/// T290: the session splits into halves that send and receive independently;
/// the husk left behind reports a closed stream instead of panicking.
#[tokio::test]
async fn udp_split_halves_send_and_receive_independently() {
    let (addr, _seen) = spawn_udp_echo_server().await;
    let outbound = VlessOutbound::new_with_security(uuid(), None, VlessSecurity::None, noop());
    let mut session = outbound
        .open_udp_to(&endpoint(addr), target(domain()))
        .await
        .expect("open udp");
    let (mut send, mut recv) = session.take_halves().expect("VLESS UDP splits");
    let batch = vec![Bytes::from_static(b"one"), Bytes::from_static(b"two")];
    let writer = async move {
        send.send_batch(&batch).await.expect("send_batch");
        batch
    };
    let reader = async move {
        let mut received = Vec::new();
        for _ in 0..2 {
            received.push(recv.recv().await.expect("recv"));
        }
        received
    };
    // Joined: the write half sends while the read half waits, which is only
    // possible on independent halves.
    let (sent, received) = tokio::join!(writer, reader);
    assert_eq!(sent, received);
    assert!(session.recv().await.is_err(), "the husk has no stream");
    assert!(session.send(b"x").await.is_err());
}

#[tokio::test]
async fn udp_truncated_frame_is_an_error_not_a_panic() {
    let addr = spawn_broken_udp_server().await;
    let outbound = VlessOutbound::new_with_security(uuid(), None, VlessSecurity::None, noop());
    let mut session = outbound
        .open_udp_to(&endpoint(addr), target(domain()))
        .await
        .expect("open udp");
    let error = session.recv().await.expect_err("truncated frame must fail");
    assert!(
        matches!(error, OutboundError::Io(_)),
        "unexpected: {error:?}"
    );
}

/// T266: Vision is a TCP flow; UDP must still work and must not carry the
/// Vision addons (a real Xray server accepts it, as Xray's own client does).
#[tokio::test]
async fn udp_with_vision_flow_sends_no_addons() {
    let (addr, seen) = spawn_udp_echo_server().await;
    let outbound = VlessOutbound::new_with_security(
        uuid(),
        Some(Flow::XtlsRprxVision),
        VlessSecurity::None,
        noop(),
    );
    let mut session = outbound
        .open_udp_to(&endpoint(addr), target(domain()))
        .await
        .expect("a Vision outbound still carries UDP");
    session.send(b"ping").await.expect("send");
    assert_eq!(&session.recv().await.expect("recv")[..], b"ping");
    let header = seen.await.expect("server saw request");
    assert_eq!(header.command, VlessCommand::Udp);
    assert!(
        header.addons.is_empty(),
        "UDP must not carry the Vision addons"
    );
}

#[tokio::test]
async fn vision_clean_eof_after_response_header_is_ok() {
    let (mut server, client) = tokio::io::duplex(64);
    tokio::spawn(async move {
        server.write_all(&[0, 0]).await.expect("write header");
        // Dropping the writer sends FIN without any downlink payload.
    });
    let mut response =
        super::VlessResponse::new(client, Some(super::vision::VisionUnpadder::new(uuid())));
    let mut buf = [0u8; 16];
    let read = response.read(&mut buf).await.expect("clean EOF");
    assert_eq!(read, 0);
}

/// Xray can close right after a `command = 0` block, without sending the next
/// block header: that is the end of the response, not a truncated block.
#[tokio::test]
async fn vision_clean_eof_after_continue_block_is_ok() {
    let id = uuid();
    let (mut server, client) = tokio::io::duplex(64);
    tokio::spawn(async move {
        server.write_all(&[0, 0]).await.expect("write header");
        let mut block = Vec::new();
        block.extend_from_slice(id.as_bytes());
        block.push(0); // command 0: another block would follow
        block.extend_from_slice(&5u16.to_be_bytes());
        block.extend_from_slice(&2u16.to_be_bytes());
        block.extend_from_slice(b"hello");
        block.extend_from_slice(&[0xa5, 0xa5]);
        server.write_all(&block).await.expect("write block");
        // Dropping the writer sends FIN at the block boundary.
    });
    let mut response =
        super::VlessResponse::new(client, Some(super::vision::VisionUnpadder::new(id)));
    let mut out = Vec::new();
    response
        .read_to_end(&mut out)
        .await
        .expect("clean EOF at a block boundary");
    assert_eq!(out, b"hello");
}

/// A partial next block header at EOF is still an error.
#[tokio::test]
async fn vision_partial_next_header_is_an_error() {
    let id = uuid();
    let (mut server, client) = tokio::io::duplex(64);
    tokio::spawn(async move {
        server.write_all(&[0, 0]).await.expect("write header");
        let mut block = Vec::new();
        block.extend_from_slice(id.as_bytes());
        block.push(0);
        block.extend_from_slice(&5u16.to_be_bytes());
        block.extend_from_slice(&2u16.to_be_bytes());
        block.extend_from_slice(b"hello");
        block.extend_from_slice(&[0xa5, 0xa5]);
        block.extend_from_slice(&[0x00, 0x01]); // two bytes of the next header
        server.write_all(&block).await.expect("write block");
    });
    let mut response =
        super::VlessResponse::new(client, Some(super::vision::VisionUnpadder::new(id)));
    let mut out = Vec::new();
    let err = response
        .read_to_end(&mut out)
        .await
        .expect_err("partial header at EOF");
    assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
    assert_eq!(
        out, b"hello",
        "content before the truncated block is delivered"
    );
}

/// A started but incomplete Vision block must stay an error.
#[tokio::test]
async fn vision_truncated_padding_is_an_error() {
    let id = uuid();
    let (mut server, client) = tokio::io::duplex(64);
    tokio::spawn(async move {
        server.write_all(&[0, 0]).await.expect("write header");
        server.write_all(id.as_bytes()).await.expect("write uuid");
        server.write_all(&[0, 0]).await.expect("partial header");
    });
    let mut response =
        super::VlessResponse::new(client, Some(super::vision::VisionUnpadder::new(id)));
    let mut buf = [0u8; 16];
    let err = response
        .read(&mut buf)
        .await
        .expect_err("truncated Vision block");
    assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
}

/// A large Vision write is accepted whole even when the inner writer took
/// only a part of it; the read path must keep draining the rest, otherwise a
/// caller that writes and then reads (the common request/response pattern)
/// waits forever for an echo of bytes still sitting in `pending_write` (T288).
#[tokio::test]
async fn large_vision_write_is_drained_while_reading() {
    let id = uuid();
    let (server, client) = tokio::io::duplex(8 * 1024);
    let echo = tokio::spawn(async move {
        let (mut read, mut write) = tokio::io::split(server);
        write.write_all(&[0, 0]).await.expect("response header");
        tokio::io::copy(&mut read, &mut write).await.expect("echo");
    });
    let mut response =
        super::VlessResponse::new(client, Some(super::vision::VisionUnpadder::new(id)))
            .with_padder(Some(super::vision::VisionPadder::new(id)));
    let payload: Vec<u8> = (0..1024 * 1024).map(|index| (index % 251) as u8).collect();
    response.write_all(&payload).await.expect("write");
    let mut echoed = vec![0u8; payload.len()];
    tokio::time::timeout(Duration::from_secs(5), response.read_exact(&mut echoed))
        .await
        .expect("the read must make progress while pending writes drain")
        .expect("read");
    assert_eq!(echoed, payload);
    echo.abort();
}

/// Inner stream that buffers writes and only hands them to the peer on
/// `poll_flush`, like a TLS stack that queued a record while the socket was
/// full. `poll_write` reports every byte as written, so the VLESS layer must
/// flush before it treats the uplink as drained (T364).
struct FlushOnlyStream {
    staged: Vec<u8>,
    uplink: tokio::io::DuplexStream,
    downlink: tokio::io::DuplexStream,
}

impl AsyncRead for FlushOnlyStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.downlink).poll_read(cx, buf)
    }
}

impl AsyncWrite for FlushOnlyStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        self.staged.extend_from_slice(buf);
        std::task::Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let mut written = 0;
        while written < this.staged.len() {
            match std::pin::Pin::new(&mut this.uplink).poll_write(cx, &this.staged[written..]) {
                std::task::Poll::Ready(Ok(0)) => {
                    return std::task::Poll::Ready(Err(std::io::ErrorKind::WriteZero.into()));
                }
                std::task::Poll::Ready(Ok(count)) => written += count,
                std::task::Poll::Ready(Err(err)) => return std::task::Poll::Ready(Err(err)),
                std::task::Poll::Pending => break,
            }
        }
        this.staged.drain(..written);
        if this.staged.is_empty() {
            std::task::Poll::Ready(Ok(()))
        } else {
            std::task::Poll::Pending
        }
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.poll_flush(cx)
    }
}

/// A write-then-read caller must not wait for an echo of bytes the inner
/// writer accepted but never flushed. `pending_write` is empty here, so only
/// an explicit flush on the drain path can move the tail out (T364).
#[tokio::test]
async fn vision_read_flushes_inner_buffer_before_waiting() {
    let id = uuid();
    let (uplink, mut echo_in) = tokio::io::duplex(64 * 1024);
    let (mut echo_out, downlink) = tokio::io::duplex(64 * 1024);
    let echo = tokio::spawn(async move {
        echo_out.write_all(&[0, 0]).await.expect("response header");
        tokio::io::copy(&mut echo_in, &mut echo_out)
            .await
            .expect("echo");
    });
    let inner = FlushOnlyStream {
        staged: Vec::new(),
        uplink,
        downlink,
    };
    let mut response =
        super::VlessResponse::new(inner, Some(super::vision::VisionUnpadder::new(id)))
            .with_padder(Some(super::vision::VisionPadder::new(id)));
    let payload: Vec<u8> = (0..1024 * 1024).map(|index| (index % 251) as u8).collect();
    response.write_all(&payload).await.expect("write");
    let mut echoed = vec![0u8; payload.len()];
    tokio::time::timeout(Duration::from_secs(5), response.read_exact(&mut echoed))
        .await
        .expect("the read must flush the inner buffer")
        .expect("read");
    assert_eq!(echoed, payload);
    echo.abort();
}

/// Raw-uplink passthrough (the direct-copy mode of T437/T535): after the
/// padding phase the write path hands bytes straight to the inner writer,
/// which may buffer them like TLS. A write-then-read caller must still get its
/// tail out, because the read path flushes the inner writer (T364) even when
/// `pending_write` is empty. The T364 oracle above covers the padded branch;
/// this one covers the raw branch the T535 stall ran in.
#[tokio::test]
async fn raw_passthrough_read_flushes_inner_buffer_before_waiting() {
    let id = uuid();
    let (uplink, mut echo_in) = tokio::io::duplex(64 * 1024);
    let (mut echo_out, downlink) = tokio::io::duplex(64 * 1024);
    let echo = tokio::spawn(async move {
        echo_out.write_all(&[0, 0]).await.expect("response header");
        tokio::io::copy(&mut echo_in, &mut echo_out)
            .await
            .expect("echo");
    });
    let inner = FlushOnlyStream {
        staged: Vec::new(),
        uplink,
        downlink,
    };
    // Drive the padder through its detection window: raw-uplink passthrough.
    let mut padder = super::vision::VisionPadder::new(id);
    let mut scratch = BytesMut::new();
    for _ in 0..9 {
        padder.observe(b"plain traffic");
        padder.encode_into(b"plain traffic", &mut scratch);
        scratch.clear();
    }
    assert!(!padder.is_padding(), "padding phase is over: raw uplink");
    let mut response = super::VlessResponse::new(inner, None).with_padder(Some(padder));
    let payload: Vec<u8> = (0..1024 * 1024).map(|index| (index % 251) as u8).collect();
    response.write_all(&payload).await.expect("write");
    // No explicit flush: the read-only phase must push the staged record out.
    let mut echoed = vec![0u8; payload.len()];
    tokio::time::timeout(Duration::from_secs(5), response.read_exact(&mut echoed))
        .await
        .expect("the read must flush the inner buffer in raw-passthrough mode")
        .expect("read");
    assert_eq!(echoed, payload);
    echo.abort();
}

/// Once the Vision padding phase is over the uplink is a plain byte stream:
/// a write must reach the inner writer directly instead of being copied into
/// `pending_write` first (T380). The old path staged the whole buffer, so a
/// bounded inner writer still answered with the full length and queued the
/// tail; the direct path reports what the inner writer really took.
#[tokio::test]
async fn vision_passthrough_writes_go_straight_to_the_inner_writer() {
    let id = uuid();
    // Drive a padder through its detection window: eight observed non-TLS
    // packets end the padding phase.
    let mut padder = super::vision::VisionPadder::new(id);
    let mut scratch = BytesMut::new();
    for _ in 0..9 {
        padder.observe(b"plain traffic");
        padder.encode_into(b"plain traffic", &mut scratch);
    }
    assert!(!padder.is_padding(), "padding phase is over");

    let inner = GatedWriteStream {
        accepted: 0,
        limit: 1024,
        write_waker: None,
    };
    let mut response = super::VlessResponse::new(inner, None).with_padder(Some(padder));
    let waker = std::task::Waker::noop();
    let mut cx = std::task::Context::from_waker(waker);
    let payload = vec![0x5a; 32 * 1024];
    let written = std::pin::Pin::new(&mut response).poll_write(&mut cx, &payload);
    assert!(
        matches!(written, std::task::Poll::Ready(Ok(n)) if n == 1024),
        "the inner writer's partial write is reported, not swallowed"
    );
    assert!(
        response.pending_write.is_empty(),
        "passthrough bytes are not staged in pending_write"
    );
}

/// Inner stream whose write side accepts a bounded number of bytes and then
/// pends, recording the waker of the last write poll like a socket with one
/// waker slot per direction. The read side never produces data.
struct GatedWriteStream {
    accepted: usize,
    limit: usize,
    write_waker: Option<std::task::Waker>,
}

impl AsyncRead for GatedWriteStream {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        _buf: &mut ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Pending
    }
}

impl AsyncWrite for GatedWriteStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        self.write_waker = Some(cx.waker().clone());
        if self.accepted >= self.limit {
            return std::task::Poll::Pending;
        }
        let take = buf.len().min(self.limit - self.accepted);
        self.accepted += take;
        std::task::Poll::Ready(Ok(take))
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

/// Counts wakeups so two wakers compare distinct.
#[derive(Default)]
struct CountingWake(AtomicUsize);

impl std::task::Wake for CountingWake {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

/// The read path drains queued Vision writes (T288/T289), but on a split
/// stream it must register the waiting writer's waker, not its own: the
/// socket keeps one waker per direction, so the reader's registration would
/// overwrite the writer's and the writer would sleep forever (T316).
#[tokio::test]
async fn read_path_drain_keeps_the_writers_waker() {
    let id = uuid();
    let inner = GatedWriteStream {
        accepted: 0,
        limit: 1024,
        write_waker: None,
    };
    let mut response =
        super::VlessResponse::new(inner, Some(super::vision::VisionUnpadder::new(id)))
            .with_padder(Some(super::vision::VisionPadder::new(id)));

    // The writer fills the inner stream and parks with its waker registered.
    let writer_wake = Arc::new(CountingWake::default());
    let writer_waker = std::task::Waker::from(Arc::clone(&writer_wake));
    let mut writer_cx = std::task::Context::from_waker(&writer_waker);
    let payload = vec![0x5a; 64 * 1024];
    let written = std::pin::Pin::new(&mut response).poll_write(&mut writer_cx, &payload);
    assert!(matches!(written, std::task::Poll::Ready(Ok(n)) if n == payload.len()));
    assert!(
        !response.pending_write.is_empty(),
        "the inner stream is full, the block is queued"
    );

    // The reader runs the opportunistic drain; it must not steal the slot.
    let reader_wake = Arc::new(CountingWake::default());
    let reader_waker = std::task::Waker::from(Arc::clone(&reader_wake));
    let mut reader_cx = std::task::Context::from_waker(&reader_waker);
    let mut buf = [0u8; 64];
    let _ =
        std::pin::Pin::new(&mut response).poll_read(&mut reader_cx, &mut ReadBuf::new(&mut buf));

    // The slot holds the shared broadcast (T562/T588): waking it must reach
    // the parked writer (T316 invariant), not only the reader that drained.
    response
        .inner
        .write_waker
        .as_ref()
        .expect("the write poll recorded a waker")
        .wake_by_ref();
    assert_eq!(
        writer_wake.0.load(Ordering::SeqCst),
        1,
        "the read-path drain lost the writer's wake"
    );
    assert_eq!(
        reader_wake.0.load(Ordering::SeqCst),
        1,
        "the drain's own task must be woken too"
    );
}

/// Writer that accepts at most `budget` bytes per call and pends once,
/// mid-header: exercises the partial-progress and `Pending` paths of the
/// vectored first write (`poll_write_with_header`, T176).
struct LimitedWriter {
    inner: tokio::io::DuplexStream,
    budget: usize,
    pend_at_call: Option<usize>,
    calls: usize,
}

impl LimitedWriter {
    fn gate(&mut self, cx: &mut std::task::Context<'_>) -> bool {
        self.calls += 1;
        if self.pend_at_call == Some(self.calls) {
            cx.waker().wake_by_ref();
            return true;
        }
        false
    }
}

impl AsyncRead for LimitedWriter {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for LimitedWriter {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        if self.gate(cx) {
            return std::task::Poll::Pending;
        }
        let n = buf.len().min(self.budget);
        std::pin::Pin::new(&mut self.inner).poll_write(cx, &buf[..n])
    }

    fn poll_write_vectored(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> std::task::Poll<std::io::Result<usize>> {
        if self.gate(cx) {
            return std::task::Poll::Pending;
        }
        let mut budget = self.budget;
        let mut limited: Vec<std::io::IoSlice<'_>> = Vec::new();
        for b in bufs {
            if budget == 0 {
                break;
            }
            let take = b.len().min(budget);
            limited.push(std::io::IoSlice::new(&b[..take]));
            budget -= take;
        }
        std::pin::Pin::new(&mut self.inner).poll_write_vectored(cx, &limited)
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

#[tokio::test]
async fn first_write_vectored_survives_partial_and_pending() {
    let header = super::encoding::encode_request(
        &Target {
            address: VlessAddress::Domain("example.com".into()),
            port: 443,
        },
        uuid(),
        None,
    )
    .expect("header encodes");
    let payload = b"GET / HTTP/1.1\r\n\r\n";
    let mut expected = header.to_vec();
    expected.extend_from_slice(payload);

    let (mut server, client) = tokio::io::duplex(4096);
    let want_len = expected.len();
    let reader = tokio::spawn(async move {
        let mut buf = vec![0u8; want_len];
        server.read_exact(&mut buf).await.expect("read all");
        buf
    });

    // Pend on the second underlying call (mid-header), then 2 bytes/call.
    let limited = LimitedWriter {
        inner: client,
        budget: 2,
        pend_at_call: Some(2),
        calls: 0,
    };
    let mut response = super::VlessResponse::new(limited, None)
        .with_header(super::encoding::RequestHeader::from_slice(&header));
    response
        .write_all(payload)
        .await
        .expect("first write completes");
    response.flush().await.expect("flush");
    let seen = reader.await.expect("reader task");
    assert_eq!(
        seen, expected,
        "header+payload arrive exactly once, in order"
    );
}

// --- Transport integration: VLESS over WS, gRPC and HTTPUpgrade ---

use svwin_proto::config::{
    GrpcOptions, HttpOptions, HttpUpgradeOptions, JsonValue, TransportKind, WsOptions, XhttpExtra,
    XhttpMode,
};

fn response_header() -> BytesMut {
    let mut response = BytesMut::new();
    VlessResponseHeader {
        version: VLESS_VERSION,
        addons: Vec::new(),
    }
    .encode(&mut response)
    .expect("encode response");
    response
}

/// Mock VLESS echo server over WebSocket: upgrades, reads the request header,
/// answers it and echoes every following payload frame.
async fn ws_vless_echo(listener: TcpListener) -> VlessRequestHeader {
    let stream = crate::transport::tests::accept_ws(&listener)
        .await
        .expect("ws upgrade");
    ws_vless_echo_stream(stream).await
}

/// VLESS echo over an upgraded WebSocket stream.
async fn ws_vless_echo_stream<S>(mut tcp: S) -> VlessRequestHeader
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    use crate::transport::tests::{ws_read, ws_write};
    let mut buf = BytesMut::new();
    let header = loop {
        let mut candidate = buf.clone().freeze();
        match VlessRequestHeader::decode(&mut candidate) {
            Ok(header) => {
                let consumed = buf.len() - candidate.len();
                buf = buf.split_off(consumed);
                break header;
            }
            Err(VlessError::Short) => match ws_read(&mut tcp).await {
                Ok((0x2, payload)) => buf.extend_from_slice(&payload),
                _ => panic!("transport closed before the VLESS header"),
            },
            Err(err) => panic!("invalid VLESS request: {err}"),
        }
    };
    ws_write(&mut tcp, 0x2, &response_header())
        .await
        .expect("write response");
    if !buf.is_empty() {
        ws_write(&mut tcp, 0x2, &buf).await.expect("echo payload");
    }
    while let Ok((0x2, payload)) = ws_read(&mut tcp).await {
        if ws_write(&mut tcp, 0x2, &payload).await.is_err() {
            break;
        }
    }
    header
}

/// Mock VLESS echo server over gRPC.
async fn grpc_vless_echo(listener: TcpListener) -> VlessRequestHeader {
    let (io, _path, _content_type) = crate::transport::tests::accept_grpc(&listener)
        .await
        .expect("grpc accept");
    grpc_vless_echo_on(io).await
}

/// VLESS echo over an accepted gRPC call.
async fn grpc_vless_echo_on(mut io: crate::transport::tests::GrpcServerIo) -> VlessRequestHeader {
    let mut buf = BytesMut::new();
    let header = loop {
        let mut candidate = buf.clone().freeze();
        match VlessRequestHeader::decode(&mut candidate) {
            Ok(header) => {
                let consumed = buf.len() - candidate.len();
                buf = buf.split_off(consumed);
                break header;
            }
            Err(VlessError::Short) => match io.read_message().await {
                Ok(Some(payload)) => buf.extend_from_slice(&payload),
                _ => panic!("transport closed before the VLESS header"),
            },
            Err(err) => panic!("invalid VLESS request: {err}"),
        }
    };
    io.write_message(&response_header())
        .await
        .expect("write response");
    if !buf.is_empty() {
        io.write_message(&buf).await.expect("echo payload");
    }
    while let Ok(Some(payload)) = io.read_message().await {
        if io.write_message(&payload).await.is_err() {
            break;
        }
    }
    let _ = io.finish(0).await;
    header
}

/// Mock VLESS echo server over HTTPUpgrade.
async fn httpupgrade_vless_echo(listener: TcpListener) -> VlessRequestHeader {
    let (mut tcp, _head) = crate::transport::tests::accept_httpupgrade(&listener)
        .await
        .expect("httpupgrade accept");
    let header = read_request(&mut tcp).await;
    tcp.write_all(&response_header())
        .await
        .expect("write response");
    echo(tcp).await;
    header
}

#[tokio::test]
async fn vless_echo_over_websocket() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let server = tokio::spawn(ws_vless_echo(listener));

    let outbound = VlessOutbound::new(uuid(), None, None, noop()).with_transport(
        TransportKind::Ws(WsOptions {
            path: "/ws".to_string(),
            host: Some("edge.example".to_string()),
            subprotocol: None,
        }),
    );
    let mut stream = outbound
        .connect_to(&endpoint(addr), target(domain()))
        .await
        .expect("connect over ws");
    echo_roundtrip(&mut stream).await;
    drop(stream);
    assert_eq!(server.await.expect("server").uuid, uuid());
}

#[tokio::test]
async fn vless_echo_over_grpc() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let server = tokio::spawn(grpc_vless_echo(listener));

    let outbound = VlessOutbound::new(uuid(), None, None, noop()).with_transport(
        TransportKind::Grpc(GrpcOptions {
            service_name: "Svc".to_string(),
        }),
    );
    let mut stream = outbound
        .connect_to(&endpoint(addr), target(domain()))
        .await
        .expect("connect over grpc");
    echo_roundtrip(&mut stream).await;
    drop(stream);
    assert_eq!(server.await.expect("server").uuid, uuid());
}

#[tokio::test]
async fn vless_echo_over_httpupgrade() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let server = tokio::spawn(httpupgrade_vless_echo(listener));

    let outbound = VlessOutbound::new(uuid(), None, None, noop()).with_transport(
        TransportKind::HttpUpgrade(HttpUpgradeOptions {
            host: None,
            path: "/up".to_string(),
        }),
    );
    let mut stream = outbound
        .connect_to(&endpoint(addr), target(domain()))
        .await
        .expect("connect over httpupgrade");
    echo_roundtrip(&mut stream).await;
    drop(stream);
    assert_eq!(server.await.expect("server").uuid, uuid());
}

#[tokio::test]
async fn vless_echo_over_xhttp_stream_one() {
    let addr = crate::transport::xhttp::tests::spawn_h1_vless_echo().await;

    let outbound = VlessOutbound::new(uuid(), None, None, noop()).with_transport(
        TransportKind::Xhttp(HttpOptions {
            host: None,
            path: "/x".to_string(),
            mode: XhttpMode::StreamOne,
            extra: XhttpExtra::default(),
        }),
    );
    let mut stream = outbound
        .connect_to(&endpoint(addr), target(domain()))
        .await
        .expect("connect over xhttp");
    echo_roundtrip(&mut stream).await;
}

#[tokio::test]
async fn xhttp_preconnect_warms_nothing_on_h1_and_keeps_connect_working() {
    let addr = crate::transport::xhttp::tests::spawn_h1_vless_echo().await;
    let ep = endpoint(addr);
    let outbound = VlessOutbound::new_with_endpoint(ep.clone(), uuid(), None, None, noop())
        .with_transport(TransportKind::Xhttp(HttpOptions {
            host: None,
            path: "/x".to_string(),
            mode: XhttpMode::StreamOne,
            extra: XhttpExtra::default(),
        }));
    let host = crate::transport::host_header(None, None, &ep);
    let server = crate::transport::server_identity(&ep);
    let key = format!("{server}|{host}|/x");

    // T238: preconnect dials to discover the version, finds HTTP/1.1,
    // pools nothing and reports Unsupported (the caller falls back to
    // connect); the h1 outcome is remembered so later warms skip dialing.
    let error = outbound
        .preconnect()
        .await
        .expect_err("xhttp preconnect has no ready tunnel");
    assert!(
        matches!(error, OutboundError::Unsupported(_)),
        "unexpected: {error:?}"
    );
    assert!(outbound.xhttp_pool.is_h1_known(&key));
    assert_eq!(outbound.xhttp_pool_stats().connections, 0);
    assert_eq!(outbound.xhttp_pool_stats().warm_connections, 0);

    let mut stream = outbound
        .connect_to(&ep, target(domain()))
        .await
        .expect("connect over xhttp after a warm attempt");
    echo_roundtrip(&mut stream).await;
    assert_eq!(
        outbound.xhttp_pool_stats().connections,
        0,
        "h1 sessions must never enter the h2 pool"
    );
}

/// T365: a server that never answers the SYN (black hole) costs the dial
/// timeout, not the whole session deadline, and is not retried.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn blackholed_dial_is_cut_by_the_dial_timeout() {
    use std::os::fd::AsRawFd;

    // A listener whose accept queue is already full: the kernel drops further
    // SYNs silently (no RST, no SYN-ACK) - a black hole without root.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    // `TcpListener::bind` listens with a large backlog; shrink it so a single
    // queued connection fills the queue.
    assert_eq!(
        unsafe { libc::listen(listener.as_raw_fd(), 0) },
        0,
        "listen"
    );
    listener.set_nonblocking(true).expect("nonblocking");
    let addr = listener.local_addr().expect("addr");
    let _filler = std::net::TcpStream::connect(addr).expect("filler connect");
    // Keep the listener (and the queued filler) alive for the whole test.
    let _listener = TcpListener::from_std(listener).expect("tokio listener");

    let dial_timeout = Duration::from_millis(300);
    let outbound = VlessOutbound::new(uuid(), None, None, noop()).with_dial_timeout(dial_timeout);
    let started = std::time::Instant::now();
    let error = outbound
        .connect_to_with_timeout(&endpoint(addr), target(domain()), Duration::from_secs(5))
        .await
        .err()
        .expect("a black-holed dial must fail");
    let elapsed = started.elapsed();
    assert!(
        matches!(error, OutboundError::Timeout(expired) if expired == dial_timeout),
        "unexpected: {error:?}"
    );
    assert!(
        elapsed >= dial_timeout && elapsed < Duration::from_secs(2),
        "one dial timeout, no retry of the same black hole: {elapsed:?}"
    );
}

/// Counts protected sockets: each raced connect attempt protects its own.
#[derive(Debug)]
struct CountingProtector(Arc<AtomicUsize>);

impl SocketProtector for CountingProtector {
    fn protect(&self, _fd: std::os::fd::RawFd) -> Result<(), ProtectError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

/// A healthy dial opens one socket: the hedge never starts when the first
/// attempt answers inside the delay.
#[tokio::test]
async fn healthy_dial_opens_one_socket() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let calls = Arc::new(AtomicUsize::new(0));
    let protector: SharedProtector = Arc::new(CountingProtector(Arc::clone(&calls)));
    let outbound = VlessOutbound::new(uuid(), None, None, protector);
    let _tcp = outbound.dial(&endpoint(addr)).await.expect("loopback dial");
    assert_eq!(calls.load(Ordering::SeqCst), 1, "no backup on a fast dial");
}

/// A SYN black hole makes the first connect late: a fresh socket is raced
/// after the stagger instead of waiting the kernel RTO on one.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn blackholed_dial_opens_a_backup_socket() {
    use std::os::fd::AsRawFd;

    // A listener whose accept queue is already full: the kernel drops further
    // SYNs silently (no RST, no SYN-ACK) - a black hole without root.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    assert_eq!(
        unsafe { libc::listen(listener.as_raw_fd(), 0) },
        0,
        "listen"
    );
    listener.set_nonblocking(true).expect("nonblocking");
    let addr = listener.local_addr().expect("addr");
    let _filler = std::net::TcpStream::connect(addr).expect("filler connect");
    let _listener = TcpListener::from_std(listener).expect("tokio listener");

    let calls = Arc::new(AtomicUsize::new(0));
    let protector: SharedProtector = Arc::new(CountingProtector(Arc::clone(&calls)));
    let dial_timeout = Duration::from_millis(300);
    let outbound =
        VlessOutbound::new(uuid(), None, None, protector).with_dial_timeout(dial_timeout);
    let started = std::time::Instant::now();
    let error = outbound
        .connect_to_with_timeout(&endpoint(addr), target(domain()), Duration::from_secs(5))
        .await
        .err()
        .expect("a black-holed dial must fail");
    assert!(
        matches!(error, OutboundError::Timeout(expired) if expired == dial_timeout),
        "unexpected: {error:?}"
    );
    assert_eq!(
        calls.load(Ordering::SeqCst),
        2,
        "the staggered backup socket was not opened"
    );
    assert!(
        started.elapsed() >= dial_timeout && started.elapsed() < Duration::from_secs(2),
        "the whole dial stays inside its budget: {:?}",
        started.elapsed()
    );
}

// --- Scheduled connect attempts --------------------------------------

/// Test schedule: 250 ms stagger, 3 s attempt cap, six attempts, 16 s phase.
fn schedule() -> super::AttemptSchedule {
    super::AttemptSchedule {
        stagger: Duration::from_millis(250),
        attempt_cap: Duration::from_millis(3000),
        max_attempts: 6,
        deadline: Duration::from_millis(16000),
    }
}

/// The next attempt starts only after the stagger, and its success wins while
/// the stalled attempt is dropped.
#[tokio::test(start_paused = true)]
async fn scheduled_attempts_start_a_backup_after_the_stagger() {
    let started = Arc::new(AtomicUsize::new(0));
    let attempts = Arc::clone(&started);
    let began = tokio::time::Instant::now();
    let result: Result<u32, ()> = super::scheduled_attempts(
        schedule(),
        || (),
        move || {
            let attempt = attempts.fetch_add(1, Ordering::SeqCst);
            async move {
                if attempt == 0 {
                    std::future::pending().await
                } else {
                    Ok(7)
                }
            }
        },
    )
    .await;
    assert_eq!(result, Ok(7));
    assert_eq!(started.load(Ordering::SeqCst), 2, "exactly one backup");
    assert!(
        began.elapsed() >= Duration::from_millis(250),
        "the backup started before the stagger: {:?}",
        began.elapsed()
    );
}

/// A finished attempt is never backed up.
#[tokio::test(start_paused = true)]
async fn scheduled_attempts_do_not_back_up_a_finished_attempt() {
    let started = Arc::new(AtomicUsize::new(0));
    let attempts = Arc::clone(&started);
    let result: Result<u32, ()> = super::scheduled_attempts(
        schedule(),
        || (),
        move || {
            attempts.fetch_add(1, Ordering::SeqCst);
            async { Ok(3) }
        },
    )
    .await;
    assert_eq!(result, Ok(3));
    assert_eq!(started.load(Ordering::SeqCst), 1);
}

/// An error with nothing else running is reported at once: the schedule does
/// not keep dialing a server that already answered with a real failure.
#[tokio::test(start_paused = true)]
async fn scheduled_attempts_do_not_start_after_an_error() {
    let started = Arc::new(AtomicUsize::new(0));
    let attempts = Arc::clone(&started);
    let result: Result<u32, u32> = super::scheduled_attempts(
        schedule(),
        || 99,
        move || {
            attempts.fetch_add(1, Ordering::SeqCst);
            async { Err(9) }
        },
    )
    .await;
    assert_eq!(result, Err(9));
    assert_eq!(started.load(Ordering::SeqCst), 1);
}

/// When the first attempt fails after the backup started, the backup is still
/// awaited instead of being dropped with the error.
#[tokio::test(start_paused = true)]
async fn scheduled_attempts_keep_the_backup_after_the_first_fails() {
    let started = Arc::new(AtomicUsize::new(0));
    let attempts = Arc::clone(&started);
    let result: Result<u32, u32> = super::scheduled_attempts(
        schedule(),
        || 99,
        move || {
            let attempt = attempts.fetch_add(1, Ordering::SeqCst);
            async move {
                if attempt == 0 {
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    Err(1)
                } else {
                    tokio::time::sleep(Duration::from_millis(500)).await;
                    Ok(2)
                }
            }
        },
    )
    .await;
    assert_eq!(result, Ok(2));
}

/// The last failure is reported when every started attempt failed.
#[tokio::test(start_paused = true)]
async fn scheduled_attempts_report_the_last_error_when_all_fail() {
    let started = Arc::new(AtomicUsize::new(0));
    let attempts = Arc::clone(&started);
    let result: Result<u32, u32> = super::scheduled_attempts(
        schedule(),
        || 99,
        move || {
            let attempt = attempts.fetch_add(1, Ordering::SeqCst) as u32;
            async move {
                tokio::time::sleep(Duration::from_millis(300)).await;
                Err(attempt)
            }
        },
    )
    .await;
    assert_eq!(result, Err(1), "the backup outlived the first attempt");
}

/// A stalled attempt is abandoned at its cap (its socket is closed), while a
/// younger attempt keeps running and can still win.
#[tokio::test(start_paused = true)]
async fn stalled_attempts_are_abandoned_at_their_cap() {
    struct DropGuard(Arc<AtomicUsize>);
    impl Drop for DropGuard {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    let dropped = Arc::new(AtomicUsize::new(0));
    let guards = Arc::clone(&dropped);
    let started = Arc::new(AtomicUsize::new(0));
    let attempts = Arc::clone(&started);
    let short = super::AttemptSchedule {
        stagger: Duration::from_millis(250),
        attempt_cap: Duration::from_millis(300),
        max_attempts: 6,
        deadline: Duration::from_millis(16000),
    };
    let result: Result<u32, ()> = super::scheduled_attempts(
        short,
        || (),
        move || {
            let guard = DropGuard(Arc::clone(&guards));
            let attempt = attempts.fetch_add(1, Ordering::SeqCst);
            async move {
                let _held = guard;
                if attempt < 2 {
                    std::future::pending().await
                } else {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    Ok(5)
                }
            }
        },
    )
    .await;
    assert_eq!(result, Ok(5));
    assert!(
        dropped.load(Ordering::SeqCst) >= 2,
        "both stalled attempts must be dropped at their cap"
    );
}

/// The phase deadline bounds the whole schedule even when attempts are younger
/// than their cap: nothing runs past it and the bound is reported.
#[tokio::test(start_paused = true)]
async fn scheduled_attempts_are_bounded_by_the_deadline() {
    let started = Arc::new(AtomicUsize::new(0));
    let attempts = Arc::clone(&started);
    let short = super::AttemptSchedule {
        stagger: Duration::from_millis(250),
        attempt_cap: Duration::from_millis(3000),
        max_attempts: 6,
        deadline: Duration::from_millis(700),
    };
    let began = tokio::time::Instant::now();
    let result: Result<u32, ()> = super::scheduled_attempts(
        short,
        || (),
        move || {
            attempts.fetch_add(1, Ordering::SeqCst);
            async { std::future::pending().await }
        },
    )
    .await;
    assert_eq!(result, Err(()));
    assert_eq!(
        started.load(Ordering::SeqCst),
        3,
        "starts at 0, 250 and 500 ms; 750 ms is past the deadline"
    );
    assert_eq!(began.elapsed(), Duration::from_millis(700));
}

/// Dropping the scheduled future (the session deadline firing) cancels every
/// attempt: no socket survives the timeout.
#[tokio::test(start_paused = true)]
async fn scheduled_attempts_drop_cancels_every_attempt() {
    struct DropGuard(Arc<AtomicUsize>);
    impl Drop for DropGuard {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    let dropped = Arc::new(AtomicUsize::new(0));
    let guards = Arc::clone(&dropped);
    let result = tokio::time::timeout(
        // Past two staggers: three attempts are running when it fires.
        Duration::from_millis(600),
        super::scheduled_attempts(
            schedule(),
            || (),
            move || {
                let guard = DropGuard(Arc::clone(&guards));
                async move {
                    let _held = guard;
                    std::future::pending::<Result<u32, ()>>().await
                }
            },
        ),
    )
    .await;
    assert!(
        result.is_err(),
        "every attempt stalls: the timeout must fire"
    );
    assert_eq!(
        dropped.load(Ordering::SeqCst),
        3,
        "every started attempt is dropped with the cancelled schedule"
    );
}

#[tokio::test]
async fn silent_websocket_server_times_out() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    tokio::spawn(async move {
        // Accepts the TCP connection, reads the upgrade request, stays silent.
        let (mut tcp, _) = listener.accept().await.expect("accept");
        let mut buf = [0u8; 1024];
        let _ = tcp.read(&mut buf).await;
        tokio::time::sleep(Duration::from_secs(2)).await;
    });

    let outbound = VlessOutbound::new(uuid(), None, None, noop())
        .with_transport(TransportKind::Ws(WsOptions::default()));
    let error = outbound
        .connect_to_with_timeout(
            &endpoint(addr),
            target(domain()),
            Duration::from_millis(200),
        )
        .await
        .err()
        .expect("silent server must time out");
    assert!(
        matches!(error, OutboundError::Timeout(_)),
        "unexpected: {error:?}"
    );
}

#[tokio::test]
async fn dropped_websocket_connection_is_retried_once() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let server = tokio::spawn(async move {
        // A flaky server: the first TCP connection is accepted and dropped
        // before the HTTP upgrade, as the shared ws nodes do under load.
        let (first, _) = listener.accept().await.expect("first accept");
        drop(first);
        // The retried dial gets a working WebSocket + VLESS echo.
        let (tcp, _) = listener.accept().await.expect("second accept");
        let stream = crate::transport::tests::ws_server_handshake(tcp)
            .await
            .expect("ws upgrade");
        ws_vless_echo_stream(stream).await
    });

    let outbound = VlessOutbound::new(uuid(), None, None, noop())
        .with_transport(TransportKind::Ws(WsOptions::default()));
    let mut stream = outbound
        .connect_to(&endpoint(addr), target(domain()))
        .await
        .expect("the dropped first dial must be retried");
    echo_roundtrip(&mut stream).await;
    drop(stream);
    assert_eq!(server.await.expect("server").uuid, uuid());
}

#[tokio::test]
async fn timed_out_websocket_dial_is_retried() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    tokio::spawn(async move {
        // First connection: accepted, then silent past its share of the
        // deadline (the shared nodes do this under load).
        let (first, _) = listener.accept().await.expect("first accept");
        tokio::spawn(async move {
            let _hold = first;
            tokio::time::sleep(Duration::from_secs(5)).await;
        });
        // The retried dial gets a working WebSocket + VLESS echo.
        let (tcp, _) = listener.accept().await.expect("second accept");
        let stream = crate::transport::tests::ws_server_handshake(tcp)
            .await
            .expect("ws upgrade");
        ws_vless_echo_stream(stream).await
    });

    let outbound = VlessOutbound::new(uuid(), None, None, noop())
        .with_transport(TransportKind::Ws(WsOptions::default()));
    let mut stream = outbound
        .connect_to_with_timeout(&endpoint(addr), target(domain()), Duration::from_secs(2))
        .await
        .expect("the timed-out first dial must be retried");
    echo_roundtrip(&mut stream).await;
    drop(stream);
}

#[tokio::test]
async fn vless_echo_over_websocket_over_tls() {
    let (acceptor, cert) = tls_acceptor(vec![b"http/1.1".to_vec()]).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        let tls = acceptor.accept(tcp).await.expect("tls");
        let stream = crate::transport::tests::ws_server_handshake(tls)
            .await
            .expect("ws upgrade");
        ws_vless_echo_stream(stream).await
    });

    let outbound = VlessOutbound::new(
        uuid(),
        None,
        Some(TlsClientOptions {
            server_name: Some("localhost".to_owned()),
            alpn: vec![b"http/1.1".to_vec()],
            ..TlsClientOptions::default()
        }),
        noop(),
    )
    .with_transport(TransportKind::Ws(WsOptions::default()));
    let mut stream = outbound
        .connect_with_roots(
            &endpoint(addr),
            target(domain()),
            Duration::from_secs(5),
            vec![cert],
        )
        .await
        .expect("connect ws over tls");
    echo_roundtrip(&mut stream).await;
    drop(stream);
    assert_eq!(server.await.expect("server").uuid, uuid());
}

#[tokio::test]
async fn vless_echo_over_grpc_over_tls_with_h2_alpn() {
    let (acceptor, cert) = tls_acceptor(vec![b"h2".to_vec()]).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        let tls = acceptor.accept(tcp).await.expect("tls");
        assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
        let (io, path, content_type) = crate::transport::tests::grpc_server_handshake(tls)
            .await
            .expect("grpc accept");
        let header = grpc_vless_echo_on(io).await;
        (header, path, content_type)
    });

    let outbound = VlessOutbound::new(
        uuid(),
        None,
        Some(TlsClientOptions {
            server_name: Some("localhost".to_owned()),
            alpn: vec![b"h2".to_vec()],
            ..TlsClientOptions::default()
        }),
        noop(),
    )
    .with_transport(TransportKind::Grpc(GrpcOptions {
        service_name: "Svc".to_string(),
    }));
    let mut stream = outbound
        .connect_with_roots(
            &endpoint(addr),
            target(domain()),
            Duration::from_secs(5),
            vec![cert],
        )
        .await
        .expect("connect grpc over tls");
    echo_roundtrip(&mut stream).await;
    drop(stream);
    let (header, path, content_type) = server.await.expect("server");
    assert_eq!(header.uuid, uuid());
    assert_eq!(path, "/Svc/Tun");
    assert_eq!(content_type.as_deref(), Some("application/grpc"));
}

#[tokio::test]
async fn grpc_over_tls_with_non_h2_alpn_is_rejected() {
    let (acceptor, cert) = tls_acceptor(vec![b"http/1.1".to_vec()]).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        let tls = acceptor.accept(tcp).await.expect("tls");
        tokio::time::sleep(Duration::from_secs(1)).await;
        drop(tls);
    });

    let outbound = VlessOutbound::new(
        uuid(),
        None,
        Some(TlsClientOptions {
            server_name: Some("localhost".to_owned()),
            alpn: vec![b"http/1.1".to_vec()],
            ..TlsClientOptions::default()
        }),
        noop(),
    )
    .with_transport(TransportKind::Grpc(GrpcOptions::default()));
    let error = outbound
        .connect_with_roots(
            &endpoint(addr),
            target(domain()),
            Duration::from_secs(5),
            vec![cert],
        )
        .await
        .err()
        .expect("gRPC over a non-h2 ALPN must be rejected");
    assert!(
        matches!(error, OutboundError::Unsupported(_)),
        "unexpected: {error:?}"
    );
}

// ---------------------------------------------------------------------------
// Preconnect pool (T191)
// ---------------------------------------------------------------------------

/// Tolerant variant of [`read_request`]: `None` on EOF or garbage instead of
/// a panic, because pooled connections may be closed by the client at any
/// time.
async fn read_request_opt<S: AsyncRead + Unpin>(stream: &mut S) -> Option<VlessRequestHeader> {
    let mut buf = BytesMut::new();
    let mut byte = [0u8; 1];
    loop {
        let mut candidate = buf.clone().freeze();
        match VlessRequestHeader::decode(&mut candidate) {
            Ok(header) => return Some(header),
            Err(VlessError::Short) => {
                stream.read_exact(&mut byte).await.ok()?;
                buf.extend_from_slice(&byte);
            }
            Err(_) => return None,
        }
    }
}

/// Mock VLESS server that serves every accepted connection (the preconnect
/// pool dials in the background, so one accept is not enough). With
/// `idle_timeout`, a connection that sends nothing for that long is closed by
/// the server, as a real middlebox would.
///
/// The returned counter tracks currently open server-side connections.
async fn spawn_pool_server(idle_timeout: Option<Duration>) -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    // Stress waves open hundreds of connections at once; the default backlog
    // (128) overflows while the single accept loop is starved under debug
    // load, the kernel drops SYNs and a 3 s dial attempt times out. Raising
    // the backlog keeps the harness from being the bottleneck.
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd as _;
        // SAFETY: the listener owns the fd; listen only changes its backlog.
        let _ = unsafe { libc::listen(listener.as_raw_fd(), 1024) };
    }
    let addr = listener.local_addr().expect("local addr");
    let open = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&open);
    tokio::spawn(async move {
        loop {
            let Ok((mut tcp, _)) = listener.accept().await else {
                return;
            };
            counter.fetch_add(1, Ordering::SeqCst);
            let open = Arc::clone(&counter);
            tokio::spawn(async move {
                if let Some(idle) = idle_timeout {
                    let mut first = [0u8; 1];
                    match tokio::time::timeout(idle, tcp.peek(&mut first)).await {
                        Ok(Ok(n)) if n > 0 => {}
                        _ => {
                            open.fetch_sub(1, Ordering::SeqCst);
                            return;
                        }
                    }
                }
                if read_request_opt(&mut tcp).await.is_some() {
                    let _ = tcp.write_all(&encode_response(VLESS_VERSION)).await;
                    echo(tcp).await;
                }
                open.fetch_sub(1, Ordering::SeqCst);
            });
        }
    });
    (addr, open)
}

/// Mock server speaking both plain TCP echo and VLESS UDP datagram echo on
/// one endpoint, for the auto-preconnect UDP gate (T211).
async fn spawn_tcp_udp_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    tokio::spawn(async move {
        loop {
            let Ok((mut tcp, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let Some(header) = read_request_opt(&mut tcp).await else {
                    return;
                };
                if tcp
                    .write_all(&encode_response(VLESS_VERSION))
                    .await
                    .is_err()
                {
                    return;
                }
                if header.command == VlessCommand::Udp {
                    loop {
                        let mut length = [0u8; 2];
                        if tcp.read_exact(&mut length).await.is_err() {
                            return;
                        }
                        let mut payload = vec![0u8; usize::from(u16::from_be_bytes(length))];
                        if tcp.read_exact(&mut payload).await.is_err() {
                            return;
                        }
                        if tcp.write_all(&length).await.is_err()
                            || tcp.write_all(&payload).await.is_err()
                        {
                            return;
                        }
                    }
                }
                echo(tcp).await;
            });
        }
    });
    addr
}

fn pooled_outbound(addr: SocketAddr, connections: usize, ttl: Duration) -> VlessOutbound {
    VlessOutbound::new_with_endpoint(endpoint(addr), uuid(), None, None, noop())
        .with_preconnect(PreconnectOptions::new(connections, ttl))
}

async fn pool_roundtrip(outbound: &VlessOutbound, addr: SocketAddr) {
    let mut stream = outbound
        .connect_to(&endpoint(addr), target(domain()))
        .await
        .expect("connect through the pool");
    echo_roundtrip(&mut stream).await;
}

/// Waits until the background refill has `want` tunnels ready.
async fn wait_ready(outbound: &VlessOutbound, want: usize) {
    for _ in 0..400 {
        let stats = outbound.preconnect_stats().expect("preconnect enabled");
        if stats.ready >= want {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!(
        "preconnect pool did not reach {want} ready tunnels: {:?}",
        outbound.preconnect_stats()
    );
}

#[tokio::test]
async fn preconnect_serves_the_next_short_connection_from_the_pool() {
    let (addr, _open) = spawn_pool_server(None).await;
    let outbound = pooled_outbound(addr, 1, Duration::from_secs(30));
    pool_roundtrip(&outbound, addr).await;
    wait_ready(&outbound, 1).await;

    outbound.reset_preconnect_stats();
    pool_roundtrip(&outbound, addr).await;
    let stats = outbound.preconnect_stats().expect("preconnect enabled");
    assert_eq!(stats.hits, 1, "second connection comes from the pool");
    assert_eq!(stats.misses, 0);
    assert_eq!(stats.dial_failures, 0);
}

#[tokio::test]
async fn preconnect_ttl_expires_a_ready_tunnel() {
    let (addr, _open) = spawn_pool_server(None).await;
    let outbound = pooled_outbound(addr, 1, Duration::from_millis(30));
    pool_roundtrip(&outbound, addr).await;
    wait_ready(&outbound, 1).await;
    tokio::time::sleep(Duration::from_millis(80)).await;
    // The janitor may already have pruned the idle tunnel; keep its counter
    // because the reset below clears it.
    let pruned = outbound
        .preconnect_stats()
        .expect("preconnect enabled")
        .expired;

    outbound.reset_preconnect_stats();
    pool_roundtrip(&outbound, addr).await;
    let stats = outbound.preconnect_stats().expect("preconnect enabled");
    assert_eq!(stats.hits, 0, "expired tunnel is not handed out");
    assert_eq!(stats.misses, 1);
    assert!(
        pruned + stats.expired >= 1,
        "expired before: {pruned}, stats: {stats:?}"
    );
}

#[tokio::test]
async fn preconnect_limit_is_respected() {
    let (addr, open) = spawn_pool_server(None).await;
    let outbound = pooled_outbound(addr, 2, Duration::from_secs(30));
    pool_roundtrip(&outbound, addr).await;
    wait_ready(&outbound, 2).await;

    for _ in 0..4 {
        pool_roundtrip(&outbound, addr).await;
        let stats = outbound.preconnect_stats().expect("preconnect enabled");
        assert!(stats.ready <= 2, "stats: {stats:?}");
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        open.load(Ordering::SeqCst) <= 2,
        "at most the pool limit stays open, have {}",
        open.load(Ordering::SeqCst)
    );
}

#[tokio::test]
async fn preconnect_dead_tunnel_falls_back_to_a_fresh_dial() {
    let (addr, _open) = spawn_pool_server(Some(Duration::from_millis(40))).await;
    let outbound = pooled_outbound(addr, 1, Duration::from_secs(30));
    pool_roundtrip(&outbound, addr).await;
    wait_ready(&outbound, 1).await;
    // The server reaps the idle preconnected tunnel.
    tokio::time::sleep(Duration::from_millis(150)).await;

    outbound.reset_preconnect_stats();
    pool_roundtrip(&outbound, addr).await;
    let stats = outbound.preconnect_stats().expect("preconnect enabled");
    assert_eq!(stats.hits, 0, "a dead tunnel is never handed out");
    assert!(stats.dead >= 1, "stats: {stats:?}");
    assert!(stats.misses >= 1, "stats: {stats:?}");
}

#[tokio::test]
async fn preconnect_pool_is_closed_with_the_outbound() {
    let (addr, open) = spawn_pool_server(None).await;
    let outbound = pooled_outbound(addr, 2, Duration::from_secs(30));
    pool_roundtrip(&outbound, addr).await;
    wait_ready(&outbound, 2).await;
    assert!(open.load(Ordering::SeqCst) >= 2);

    drop(outbound);
    for _ in 0..100 {
        if open.load(Ordering::SeqCst) == 0 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!(
        "sockets survive the outbound: {} open",
        open.load(Ordering::SeqCst)
    );
}

#[tokio::test]
async fn preconnect_is_not_used_for_mux_carriers() {
    let (addr, _open) = spawn_pool_server(None).await;
    let outbound = pooled_outbound(addr, 2, Duration::from_secs(30));
    let mut carrier = outbound
        .connect_mux_to(&endpoint(addr))
        .await
        .expect("mux carrier");
    carrier.write_all(b"mux-frame").await.expect("write");
    let stats = outbound.preconnect_stats().expect("preconnect enabled");
    assert_eq!(
        stats.hits + stats.misses + stats.dials,
        0,
        "stats: {stats:?}"
    );
}

#[tokio::test]
async fn preconnect_is_not_used_for_udp_sessions() {
    let (addr, _seen) = spawn_udp_echo_server().await;
    let outbound = pooled_outbound(addr, 2, Duration::from_secs(30));
    let mut session = outbound
        .open_udp_to(&endpoint(addr), target(domain()))
        .await
        .expect("udp session");
    session.send(b"datagram").await.expect("send");
    let stats = outbound.preconnect_stats().expect("preconnect enabled");
    assert_eq!(
        stats.hits + stats.misses + stats.dials,
        0,
        "stats: {stats:?}"
    );
}

#[tokio::test]
async fn preconnect_is_opt_in() {
    let (addr, _open) = spawn_pool_server(None).await;
    let outbound = VlessOutbound::new_with_endpoint(endpoint(addr), uuid(), None, None, noop());
    assert!(outbound.preconnect_stats().is_none());
}

/// T404: a request that finds the pool empty while a background dial is in
/// flight joins that dial instead of opening a second connection. The
/// reserved slot is published only after the request started waiting, so the
/// test proves the wiring (`take_preconnected` waits) and not just timing.
#[tokio::test]
async fn a_request_joins_an_inflight_preconnect_dial() {
    use crate::outbound::preconnect::ReadyTunnel;

    let (addr, _open) = spawn_pool_server(None).await;
    let outbound = auto_outbound(addr, 1, Duration::from_secs(30));
    let pool = outbound.preconnect.clone().expect("auto pool");
    let ep = endpoint(addr);
    assert!(pool.reserve(&ep), "the background dial reserves its slot");

    let request = {
        let outbound = outbound.clone();
        tokio::spawn(async move { pool_roundtrip(&outbound, addr).await })
    };
    for _ in 0..400 {
        if pool.stats().waiters == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    assert_eq!(pool.stats().waiters, 1, "the request is waiting");

    // The dial finishes after the waiter registered: a real tunnel to the
    // mock server is published.
    let tcp = tokio::net::TcpStream::connect((ep.host.as_str(), ep.port))
        .await
        .expect("dial tunnel");
    assert!(pool.publish(ReadyTunnel::new(Box::new(tcp), None, ep)));

    request.await.expect("request task");
    let stats = outbound.preconnect_stats().expect("auto pool");
    assert_eq!(stats.wait_hits, 1, "{stats:?}");
    assert_eq!(stats.hits, 1, "{stats:?}");
    assert_eq!(stats.misses, 0, "no fresh dial was needed: {stats:?}");
    assert_eq!(stats.waiters, 0, "the waiter count is released");
}

/// T450: joining an in-flight dial is a bet that it finishes soon, so it is
/// bounded by one stagger. A stuck refill must not tax the request the whole
/// old one-second budget before it dials its own tunnel.
#[tokio::test(start_paused = true)]
async fn a_request_joins_an_inflight_dial_for_at_most_one_stagger() {
    let (addr, _open) = spawn_pool_server(None).await;
    let outbound = auto_outbound(addr, 1, Duration::from_secs(30));
    let pool = outbound.preconnect.clone().expect("auto pool");
    let ep = endpoint(addr);
    // A refill reserved its slot but never finishes: exactly a dial stuck in
    // a black hole while the pool is empty.
    assert!(pool.reserve(&ep), "the background dial reserves its slot");
    let started = tokio::time::Instant::now();
    pool_roundtrip(&outbound, addr).await;
    let elapsed = started.elapsed();
    assert!(
        elapsed >= super::PRECONNECT_JOIN_MAX,
        "the request must join the in-flight dial first: {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_millis(1000),
        "the join must give up after one stagger, not the old one-second budget: {elapsed:?}"
    );
    pool.cancel();
}

// ---------------------------------------------------------------------------
// Auto preconnect (T211 default)
// ---------------------------------------------------------------------------

fn auto_outbound(addr: SocketAddr, connections: usize, ttl: Duration) -> VlessOutbound {
    VlessOutbound::new_with_endpoint(endpoint(addr), uuid(), None, None, noop())
        .with_preconnect(PreconnectOptions::auto(connections, ttl))
}

#[tokio::test(start_paused = true)]
async fn a_background_dial_is_bounded_by_the_refill_deadline() {
    // A dial that never moves bytes (blackholed TCP connect) must not hold
    // its preconnect slot up to the 60 s request timeout: the refill deadline
    // fires first and the slot goes back to the pool.
    let never = std::future::pending::<Result<(), OutboundError>>();
    let error = super::refill_dial(never).await.expect_err("must time out");
    assert!(
        matches!(error, OutboundError::Timeout(limit) if limit == super::PRECONNECT_DIAL_TIMEOUT)
    );
}

#[tokio::test]
async fn a_fast_background_dial_passes_its_result_through() {
    let result = super::refill_dial(async { Ok::<_, OutboundError>(7) }).await;
    assert_eq!(result.expect("a fast dial passes its result through"), 7);
}

#[tokio::test]
async fn auto_preconnect_refills_after_success_and_serves_hits() {
    let (addr, _open) = spawn_pool_server(None).await;
    let outbound = auto_outbound(addr, 1, Duration::from_secs(30));
    pool_roundtrip(&outbound, addr).await;
    wait_ready(&outbound, 1).await;

    outbound.reset_preconnect_stats();
    pool_roundtrip(&outbound, addr).await;
    let stats = outbound.preconnect_stats().expect("auto pool enabled");
    assert_eq!(stats.hits, 1, "second connection comes from the pool");
    assert_eq!(stats.dial_failures, 0);
}

#[tokio::test]
async fn auto_preconnect_dials_nothing_before_the_first_success() {
    // A dead endpoint: connects fail, and the auto gate must not spawn
    // background dials for a tunnel that was never connected.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    drop(listener);

    let outbound = auto_outbound(addr, 2, Duration::from_secs(30));
    let result = outbound.connect_to(&endpoint(addr), target(domain())).await;
    assert!(result.is_err(), "dead endpoint must fail");
    tokio::time::sleep(Duration::from_millis(100)).await;
    let stats = outbound.preconnect_stats().expect("auto pool enabled");
    assert_eq!(stats.dials, 0, "no background dials: {stats:?}");
    assert_eq!(stats.dial_failures, 0, "stats: {stats:?}");
    assert_eq!(stats.ready, 0);
}

#[tokio::test]
async fn auto_preconnect_pauses_while_a_udp_session_is_active() {
    let addr = spawn_tcp_udp_server().await;
    let outbound = auto_outbound(addr, 2, Duration::from_secs(30));

    let mut session = outbound
        .open_udp_to(&endpoint(addr), target(domain()))
        .await
        .expect("udp session");
    session.send(b"datagram").await.expect("send");
    assert_eq!(session.recv().await.expect("recv"), Bytes::from("datagram"));

    // While UDP is active, a TCP connect dials fresh and refills nothing.
    outbound.reset_preconnect_stats();
    pool_roundtrip(&outbound, addr).await;
    let stats = outbound.preconnect_stats().expect("auto pool enabled");
    assert_eq!(
        stats.hits + stats.misses + stats.dials,
        0,
        "pool untouched under UDP load: {stats:?}"
    );

    // Once the session ends, the next success refills the pool again.
    drop(session);
    pool_roundtrip(&outbound, addr).await;
    wait_ready(&outbound, 2).await;
}

#[tokio::test]
async fn auto_preconnect_expires_and_stays_empty_while_idle() {
    let (addr, _open) = spawn_pool_server(None).await;
    let outbound = auto_outbound(addr, 1, Duration::from_millis(30));
    pool_roundtrip(&outbound, addr).await;
    wait_ready(&outbound, 1).await;

    // Past the TTL the tunnel expires; with no further connections the
    // pool must stay empty instead of refilling in the background.
    tokio::time::sleep(Duration::from_millis(150)).await;
    let stats = outbound.preconnect_stats().expect("auto pool enabled");
    assert_eq!(stats.ready, 0, "idle tunnels are not held: {stats:?}");
    let dials = stats.dials;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let stats = outbound.preconnect_stats().expect("auto pool enabled");
    assert_eq!(stats.dials, dials, "no refill while idle: {stats:?}");
    assert_eq!(stats.ready, 0);
}

#[tokio::test]
async fn auto_preconnect_pool_dies_with_the_outbound_on_server_change() {
    // Rebuilding for another server (the factory path on any settings
    // change) drops the old outbound; its pooled sockets must close and
    // the new outbound starts from an empty pool.
    let (addr1, open1) = spawn_pool_server(None).await;
    let (addr2, _open2) = spawn_pool_server(None).await;

    let first = auto_outbound(addr1, 2, Duration::from_secs(30));
    pool_roundtrip(&first, addr1).await;
    wait_ready(&first, 2).await;
    assert!(open1.load(Ordering::SeqCst) >= 2);

    let second = auto_outbound(addr2, 2, Duration::from_secs(30));
    let fresh = second.preconnect_stats().expect("auto pool enabled");
    assert_eq!(fresh.ready, 0, "new server starts with an empty pool");
    assert_eq!(fresh.dials, 0);

    drop(first);
    for _ in 0..100 {
        if open1.load(Ordering::SeqCst) == 0 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!(
        "sockets survive the server change: {} open",
        open1.load(Ordering::SeqCst)
    );
}

// -- Early dial (T219): one explicit tunnel per connection -------------------

#[tokio::test]
async fn early_tunnel_carries_the_request_header() {
    let server = spawn_plain_server(VLESS_VERSION).await;
    let outbound =
        VlessOutbound::new_with_endpoint(endpoint(server.addr), uuid(), None, None, noop());
    let tunnel = outbound.preconnect().await.expect("early dial");
    let mut stream = outbound
        .connect_preconnected(tunnel, target(domain()))
        .await
        .expect("connect over the early tunnel");
    echo_roundtrip(&mut stream).await;
    let header = server.seen.await.expect("request header");
    assert_eq!(header.address, domain());
    assert_eq!(header.port, 443);
}

#[tokio::test]
async fn early_dead_tunnel_falls_back_to_a_fresh_dial() {
    // The server reaps idle tunnels, as a middlebox would.
    let (addr, _open) = spawn_pool_server(Some(Duration::from_millis(40))).await;
    let outbound = VlessOutbound::new_with_endpoint(endpoint(addr), uuid(), None, None, noop());
    let tunnel = outbound.preconnect().await.expect("early dial");
    tokio::time::sleep(Duration::from_millis(150)).await;
    let mut stream = outbound
        .connect_preconnected(tunnel, target(domain()))
        .await
        .expect("fresh dial replaces the dead tunnel");
    echo_roundtrip(&mut stream).await;
}

/// T307: a ready pooled tunnel is the early dial's cheapest outcome, and
/// using it refills the pool for the next connection.
#[tokio::test]
async fn early_dial_uses_a_ready_pooled_tunnel() {
    let (addr, _open) = spawn_pool_server(None).await;
    let outbound = auto_outbound(addr, 1, Duration::from_secs(30));
    pool_roundtrip(&outbound, addr).await;
    wait_ready(&outbound, 1).await;
    outbound.reset_preconnect_stats();

    let tunnel = outbound.preconnect().await.expect("early dial");
    let mut stream = outbound
        .connect_preconnected(tunnel, target(domain()))
        .await
        .expect("connect over the early tunnel");
    echo_roundtrip(&mut stream).await;

    let stats = outbound.preconnect_stats().expect("auto pool enabled");
    assert_eq!(
        stats.hits, 1,
        "the early dial took the pooled tunnel: {stats:?}"
    );
    assert_eq!(stats.misses, 0, "no fresh dial was needed: {stats:?}");
    // The consumed tunnel is replenished in the background.
    wait_ready(&outbound, 1).await;
}

#[tokio::test]
async fn early_dial_is_unsupported_for_non_tcp_transports() {
    use svwin_proto::config::WsOptions;

    // Port 1 refuses instantly if dialed, so `Unsupported` proves no dial ran.
    let unreachable: SocketAddr = "127.0.0.1:1".parse().expect("addr");
    let outbound =
        VlessOutbound::new_with_endpoint(endpoint(unreachable), uuid(), None, None, noop())
            .with_transport(TransportKind::Ws(WsOptions::default()));
    assert!(matches!(
        outbound.preconnect().await,
        Err(OutboundError::Unsupported(_))
    ));
}

/// T246: while a 0-RTT ticket is cached the speculative early dial stands
/// down instead of paying a full exchange. The ordinary path then replays
/// the ticket, so the ticket is never spent by a preconnect and the request
/// does not wait for a second handshake.
#[tokio::test]
async fn early_dial_yields_to_a_cached_zero_rtt_ticket() {
    use super::encryption::server::{ServerInstance, ServerKey};
    use super::encryption::{ClientInstance, EncryptionConfig, Rtt, XorMode};

    let key = ServerKey::new_mlkem();
    let public = key.public_bytes();
    let server = Arc::new(
        ServerInstance::new(vec![key], XorMode::Native, 60, "100-111-1111").expect("server"),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    {
        let server = Arc::clone(&server);
        tokio::spawn(async move {
            for _ in 0..2 {
                let Ok((tcp, _)) = listener.accept().await else {
                    return;
                };
                let server = Arc::clone(&server);
                tokio::spawn(async move {
                    let Ok(mut stream) = server.handshake(tcp).await else {
                        return;
                    };
                    let _header = read_request(&mut stream).await;
                    if stream
                        .write_all(&encode_response(VLESS_VERSION))
                        .await
                        .is_err()
                    {
                        return;
                    }
                    echo(stream).await;
                });
            }
        });
    }

    let client = Arc::new(
        ClientInstance::new(
            EncryptionConfig::from_parts(vec![public], XorMode::Native, Rtt::Zero, "100-111-1111")
                .expect("client config"),
        )
        .expect("client instance"),
    );
    let outbound = VlessOutbound::new_with_endpoint(endpoint(addr), uuid(), None, None, noop())
        .with_encryption(Arc::clone(&client));

    // First dial is the full exchange and caches the server ticket.
    let mut first = outbound
        .connect(target(domain()))
        .await
        .expect("first dial (full 1-RTT)");
    echo_roundtrip(&mut first).await;
    assert!(client.has_cached_ticket(), "ticket cached");
    assert_eq!(server.zero_rtt_count(), 0);

    // The early dial must not run a full exchange: Unsupported sends the
    // caller to the ordinary path, and the server saw no replay.
    assert!(matches!(
        outbound.preconnect().await,
        Err(OutboundError::Unsupported(_))
    ));
    assert_eq!(server.zero_rtt_count(), 0, "preconnect never replays");

    // The ordinary path replays the ticket.
    let mut second = outbound
        .connect(target(domain()))
        .await
        .expect("second dial (0-RTT)");
    echo_roundtrip(&mut second).await;
    assert_eq!(server.zero_rtt_count(), 1, "ordinary dial replayed");
}

/// Spawns an unlimited-accept VLESS Encryption server (plain TCP, no TLS)
/// for the T257 pool/ticket tests: background refills dial an unknown
/// number of tunnels, so a fixed accept count would deadlock them.
async fn spawn_encryption_server() -> (
    Arc<super::encryption::server::ServerInstance>,
    SocketAddr,
    Vec<u8>,
) {
    use super::encryption::XorMode;
    use super::encryption::server::{ServerInstance, ServerKey};

    let key = ServerKey::new_mlkem();
    let public = key.public_bytes();
    let server = Arc::new(
        ServerInstance::new(vec![key], XorMode::Native, 60, "100-111-1111").expect("server"),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    {
        let server = Arc::clone(&server);
        tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    return;
                };
                let server = Arc::clone(&server);
                tokio::spawn(async move {
                    let Ok(mut stream) = server.handshake(tcp).await else {
                        return;
                    };
                    // Pooled tunnels dialed in the background (the bug this
                    // helper exposes) close without a request header.
                    let _header = read_request_opt(&mut stream).await;
                    if stream
                        .write_all(&encode_response(VLESS_VERSION))
                        .await
                        .is_err()
                    {
                        return;
                    }
                    echo(stream).await;
                });
            }
        });
    }
    (server, addr, public)
}

/// T257: the preconnect *pool* (auto, the production default for plain TCP)
/// must stand down while a 0-RTT ticket is cached, exactly like the early
/// dial (T246). Before the fix the refill dialed full `handshake_full`
/// tunnels in the background after the first success and every later dial
/// took one from the pool, so the ticket was never replayed on TCP (T252:
/// replay 0 before and after restart, while xhttp replayed).
#[tokio::test]
async fn pool_refill_yields_to_a_cached_zero_rtt_ticket() {
    use super::encryption::{ClientInstance, EncryptionConfig, Rtt, XorMode};

    let (server, addr, public) = spawn_encryption_server().await;
    let client = Arc::new(
        ClientInstance::new(
            EncryptionConfig::from_parts(vec![public], XorMode::Native, Rtt::Zero, "100-111-1111")
                .expect("client config"),
        )
        .expect("client instance"),
    );
    let outbound = VlessOutbound::new_with_endpoint(endpoint(addr), uuid(), None, None, noop())
        .with_encryption(Arc::clone(&client))
        .with_preconnect(PreconnectOptions::auto(1, Duration::from_secs(30)));

    // First dial is the full exchange and caches the server ticket.
    let mut first = outbound
        .connect_to(&endpoint(addr), target(domain()))
        .await
        .expect("first dial (full 1-RTT)");
    echo_roundtrip(&mut first).await;
    drop(first);
    assert!(client.has_cached_ticket(), "ticket cached");
    assert_eq!(server.zero_rtt_count(), 0);

    // A refill that ignored the ticket would publish a ready tunnel well
    // within this window on loopback.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let stats = outbound.preconnect_stats().expect("auto pool enabled");
    assert_eq!(
        stats.dials, 0,
        "pool refill stands down while a ticket is cached: {stats:?}"
    );
    assert_eq!(stats.ready, 0, "stats: {stats:?}");
    assert_eq!(stats.hits, 0, "stats: {stats:?}");

    // Early-dial interaction (T246): while the ticket is cached the
    // speculative dial stands down instead of stealing it.
    assert!(matches!(
        outbound.preconnect().await,
        Err(OutboundError::Unsupported(_))
    ));

    // The ordinary dial replays the ticket instead of a pooled tunnel.
    let mut second = outbound
        .connect_to(&endpoint(addr), target(domain()))
        .await
        .expect("second dial (0-RTT)");
    echo_roundtrip(&mut second).await;
    drop(second);
    assert_eq!(server.zero_rtt_count(), 1, "ordinary dial replayed");

    // A ticket is single-use (#43): the replay consumed it, so this dial is a
    // full handshake (or a pooled tunnel), never a second replay.
    let mut third = outbound
        .connect_to(&endpoint(addr), target(domain()))
        .await
        .expect("third dial");
    echo_roundtrip(&mut third).await;
    assert_eq!(
        server.zero_rtt_count(),
        1,
        "the ticket was not replayed twice"
    );
}

/// T257: after a restart the persisted ticket is loaded at construction,
/// so the auto pool must not steal the first dials either — both
/// post-restart dials replay (T252 measured restart replay 0 on TCP).
#[tokio::test]
async fn pool_refill_yields_to_a_persisted_ticket_after_restart() {
    use super::encryption::{ClientInstance, EncryptionConfig, Rtt, XorMode};

    let (server, addr, public) = spawn_encryption_server().await;
    let dir = std::env::temp_dir().join(format!(
        "svwin-t257-pool-restart-{}-{}",
        std::process::id(),
        addr.port()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp dir");
    let path = dir.join("tickets.bin");
    let make_outbound = |public: Vec<u8>| {
        let client = Arc::new(
            ClientInstance::with_ticket_store(
                EncryptionConfig::from_parts(
                    vec![public],
                    XorMode::Native,
                    Rtt::Zero,
                    "100-111-1111",
                )
                .expect("client config"),
                &path,
                Some("127.0.0.1"),
            )
            .expect("persistent client"),
        );
        let outbound = VlessOutbound::new_with_endpoint(endpoint(addr), uuid(), None, None, noop())
            .with_encryption(Arc::clone(&client))
            .with_preconnect(PreconnectOptions::auto(1, Duration::from_secs(30)));
        (client, outbound)
    };

    // First "process": cold full exchange, ticket persisted to disk.
    let (client1, outbound1) = make_outbound(public.clone());
    assert!(!client1.has_cached_ticket());
    let mut first = outbound1
        .connect_to(&endpoint(addr), target(domain()))
        .await
        .expect("first dial (full 1-RTT)");
    echo_roundtrip(&mut first).await;
    drop(first);
    assert!(client1.has_cached_ticket(), "ticket cached");
    assert_eq!(server.zero_rtt_count(), 0);
    drop(outbound1);
    drop(client1);

    // Second "process": ticket adopted from disk at construction.
    let (client2, outbound2) = make_outbound(public);
    assert!(client2.has_cached_ticket(), "ticket loaded after restart");
    let mut second = outbound2
        .connect_to(&endpoint(addr), target(domain()))
        .await
        .expect("post-restart dial (0-RTT)");
    echo_roundtrip(&mut second).await;
    drop(second);
    assert_eq!(server.zero_rtt_count(), 1, "post-restart dial replayed");

    let stats = outbound2.preconnect_stats().expect("auto pool enabled");
    assert_eq!(stats.dials, 0, "no background full dials: {stats:?}");
    assert_eq!(stats.hits, 0, "pool did not intercept: {stats:?}");

    let _ = std::fs::remove_dir_all(&dir);
}

/// T225: a network-change rebind drops pooled physical state but keeps
/// the VLESS Encryption ticket cache, so the first dial on the new path
/// still replays 0-RTT instead of paying the full 1-RTT exchange a
/// restart of this outbound would need (memory-only cache).
#[tokio::test]
async fn rebind_keeps_vless_encryption_zero_rtt_ticket() {
    use super::encryption::server::{ServerInstance, ServerKey};
    use super::encryption::{ClientInstance, EncryptionConfig, Rtt, XorMode};

    let key = ServerKey::new_mlkem();
    let public = key.public_bytes();
    let server = Arc::new(
        ServerInstance::new(vec![key], XorMode::Native, 60, "100-111-1111").expect("server"),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    {
        let server = Arc::clone(&server);
        tokio::spawn(async move {
            for _ in 0..2 {
                let Ok((tcp, _)) = listener.accept().await else {
                    return;
                };
                let server = Arc::clone(&server);
                tokio::spawn(async move {
                    let mut stream = match server.handshake(tcp).await {
                        Ok(stream) => stream,
                        Err(error) => {
                            eprintln!("mock server handshake error: {error}");
                            return;
                        }
                    };
                    let _header = read_request(&mut stream).await;
                    if stream
                        .write_all(&encode_response(VLESS_VERSION))
                        .await
                        .is_err()
                    {
                        return;
                    }
                    echo(stream).await;
                });
            }
        });
    }

    let client = Arc::new(
        ClientInstance::new(
            EncryptionConfig::from_parts(vec![public], XorMode::Native, Rtt::Zero, "100-111-1111")
                .expect("client config"),
        )
        .expect("client instance"),
    );
    let outbound = VlessOutbound::new_with_endpoint(endpoint(addr), uuid(), None, None, noop())
        .with_encryption(Arc::clone(&client));

    let mut first = outbound
        .connect(target(domain()))
        .await
        .expect("first dial (full 1-RTT)");
    first.write_all(b"one").await.expect("write");
    let mut buf = [0u8; 3];
    first.read_exact(&mut buf).await.expect("echo");
    assert_eq!(&buf, b"one");
    drop(first);
    assert_eq!(
        server.zero_rtt_count(),
        0,
        "first dial is the full exchange"
    );

    let stats = outbound.rebind();
    assert!(stats.pools_cleared >= 2, "xhttp pools cleared: {stats:?}");
    // (The ticket cache itself is not dropped: proven by the 0-RTT
    // replay count below, the only observable that matters.)

    let mut second = outbound
        .connect(target(domain()))
        .await
        .expect("dial after rebind");
    second.write_all(b"two").await.expect("write");
    let mut buf = [0u8; 3];
    second.read_exact(&mut buf).await.expect("echo");
    assert_eq!(&buf, b"two");
    assert_eq!(
        server.zero_rtt_count(),
        1,
        "0-RTT replay on the first post-rebind dial"
    );
}

/// Outbound whose cached 0-RTT ticket the server will reject: the first dial
/// caches a ticket, then the server forgets its sessions (a restart). The
/// rejection is answered with noise, which the client reads as an
/// undecodable first record.
async fn setup_rejected_zero_rtt() -> VlessOutbound {
    use super::encryption::server::{ServerInstance, ServerKey};
    use super::encryption::{ClientInstance, EncryptionConfig, Rtt, XorMode};

    let key = ServerKey::new_mlkem();
    let public = key.public_bytes();
    let server = Arc::new(
        ServerInstance::new(vec![key], XorMode::Native, 60, "100-111-1111").expect("server"),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    {
        let server = Arc::clone(&server);
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let server = Arc::clone(&server);
                tokio::spawn(async move {
                    let Ok(mut stream) = server.handshake(tcp).await else {
                        return;
                    };
                    let _header = read_request(&mut stream).await;
                    if stream
                        .write_all(&encode_response(VLESS_VERSION))
                        .await
                        .is_err()
                    {
                        return;
                    }
                    echo(stream).await;
                });
            }
        });
    }

    let client = Arc::new(
        ClientInstance::new(
            EncryptionConfig::from_parts(vec![public], XorMode::Native, Rtt::Zero, "100-111-1111")
                .expect("client config"),
        )
        .expect("client instance"),
    );
    let outbound = VlessOutbound::new_with_endpoint(endpoint(addr), uuid(), None, None, noop())
        .with_encryption(Arc::clone(&client));

    let mut first = outbound
        .connect(target(domain()))
        .await
        .expect("first dial (full 1-RTT)");
    first.write_all(b"one").await.expect("write");
    let mut buf = [0u8; 3];
    first.read_exact(&mut buf).await.expect("echo");
    assert_eq!(&buf, b"one");
    drop(first);
    assert!(client.has_cached_ticket(), "ticket cached after the dial");

    server.forget_tickets();
    outbound
}

/// S4 (a): a typed 0-RTT rejection after request bytes were sent does not
/// prove the request was not processed (the first record could be corrupted
/// instead of the ticket refused), so the default never retries: the error
/// reaches the caller.
#[tokio::test]
async fn rejected_zero_rtt_ticket_surfaces_the_error_by_default() {
    let outbound = setup_rejected_zero_rtt().await;
    let mut second = outbound
        .connect(target(domain()))
        .await
        .expect("replayed dial");
    second.write_all(b"two").await.expect("write");
    let mut buf = [0u8; 3];
    let error = tokio::time::timeout(Duration::from_secs(2), second.read_exact(&mut buf))
        .await
        .expect("rejection must not hang")
        .expect_err("request bytes were sent: no retry without an idempotence promise");
    assert!(
        super::is_zero_rtt_rejection(&error),
        "typed first-record failure: {error}"
    );
}

/// S4 (c)/(d): the caller declared the request idempotent, so a rejected
/// 0-RTT ticket is transparently retried on 1-RTT, and the request reaches
/// the echo server exactly once.
#[tokio::test]
async fn idempotent_request_retries_a_rejected_zero_rtt_ticket() {
    let outbound = setup_rejected_zero_rtt()
        .await
        .with_request_semantics(RequestSemantics::Idempotent);
    let mut second = outbound
        .connect(target(domain()))
        .await
        .expect("retry after a rejected ticket");
    second.write_all(b"two").await.expect("write");
    let mut buf = [0u8; 3];
    second.read_exact(&mut buf).await.expect("echo");
    assert_eq!(&buf, b"two");

    // The request was replayed exactly once: the echo server has nothing
    // more to say, so a duplicated uplink would show up as a second "two".
    let extra = tokio::time::timeout(Duration::from_millis(200), second.read(&mut buf)).await;
    assert!(
        matches!(extra, Err(_) | Ok(Ok(0))),
        "duplicate request reached the server: {extra:?}"
    );
}

/// S4 (a): a typed 0-RTT rejection after request bytes were sent is
/// indistinguishable from a corrupted first record of a request the server
/// already processed, so the default surfaces it instead of retrying. The
/// scripted stream stands in for the corrupted record: the record layer
/// produces the same error in both cases.
#[tokio::test]
async fn zero_rtt_retry_is_refused_after_request_bytes() {
    use super::encryption::ZeroRttRejected;

    let mut steps = std::collections::VecDeque::new();
    steps.push_back(Err(std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        ZeroRttRejected,
    )));
    let inner: BoxedStream = Box::new(ScriptedStream { steps, pos: 0 });
    let session = VlessResponse::new(inner, None)
        .with_header(super::encoding::RequestHeader::from_slice(b"request"));
    let addr = "127.0.0.1:9".parse().expect("addr");
    let outbound = VlessOutbound::new_with_endpoint(endpoint(addr), uuid(), None, None, noop());
    let mut retry = ZeroRttRetry::new(
        outbound,
        endpoint(addr),
        Trust::Platform,
        target(domain()),
        session,
        RequestSemantics::NonIdempotent,
    );

    let mut byte = [0u8; 1];
    let error = tokio::time::timeout(Duration::from_secs(2), retry.read(&mut byte))
        .await
        .expect("rejection must not hang")
        .expect_err("a possibly processed request is not retried by default");
    assert!(
        super::is_zero_rtt_rejection(&error),
        "typed first-record failure: {error}"
    );
    assert!(
        !retry.retried,
        "no 1-RTT redial after an unproven rejection"
    );
}

/// T331 T5: once the 1-RTT redial failed, the wrapper is fused. A repeated
/// poll (allowed by the `AsyncRead` contract) returns the same error instead
/// of panicking on the empty session slot.
#[tokio::test]
async fn zero_rtt_retry_poll_after_redial_error_is_fused() {
    let inner: BoxedStream = Box::new(ScriptedStream {
        steps: std::collections::VecDeque::new(),
        pos: 0,
    });
    let session = VlessResponse::new(inner, None);
    let addr = "127.0.0.1:9".parse().expect("addr");
    let outbound = VlessOutbound::new_with_endpoint(endpoint(addr), uuid(), None, None, noop());
    let mut retry = ZeroRttRetry::new(
        outbound,
        endpoint(addr),
        Trust::Platform,
        target(domain()),
        session,
        RequestSemantics::Idempotent,
    );
    retry.session = None;
    retry.redial = Some(Box::pin(async {
        Err(std::io::Error::other("redial failed"))
    }));

    let mut byte = [0u8; 1];
    let first = retry
        .read(&mut byte)
        .await
        .expect_err("the redial error is returned");
    assert_eq!(first.kind(), std::io::ErrorKind::Other);
    let second = retry
        .read(&mut byte)
        .await
        .expect_err("a fused stream repeats the error instead of panicking");
    assert_eq!(second.kind(), std::io::ErrorKind::Other);
}

/// Past [`super::REPLAY_LIMIT`] the uplink can no longer be replayed, so a
/// rejected 0-RTT ticket must surface its error: retrying anyway would resend
/// a truncated request and silently drop the bytes the caller already wrote.
#[tokio::test]
async fn rejected_zero_rtt_ticket_past_the_replay_limit_surfaces_the_error() {
    use super::encryption::server::{ServerInstance, ServerKey};
    use super::encryption::{ClientInstance, EncryptionConfig, Rtt, XorMode};

    let key = ServerKey::new_mlkem();
    let public = key.public_bytes();
    let server = Arc::new(
        ServerInstance::new(vec![key], XorMode::Native, 60, "100-111-1111").expect("server"),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    {
        let server = Arc::clone(&server);
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let server = Arc::clone(&server);
                tokio::spawn(async move {
                    // Keep the rejection from racing the client's early
                    // uplink: it must finish writing before it reads.
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    let Ok(mut stream) = server.handshake(tcp).await else {
                        return;
                    };
                    let _header = read_request(&mut stream).await;
                    if stream
                        .write_all(&encode_response(VLESS_VERSION))
                        .await
                        .is_err()
                    {
                        return;
                    }
                    echo(stream).await;
                });
            }
        });
    }

    let client = Arc::new(
        ClientInstance::new(
            EncryptionConfig::from_parts(vec![public], XorMode::Native, Rtt::Zero, "100-111-1111")
                .expect("client config"),
        )
        .expect("client instance"),
    );
    let outbound = VlessOutbound::new_with_endpoint(endpoint(addr), uuid(), None, None, noop())
        .with_encryption(Arc::clone(&client));

    let mut first = outbound
        .connect(target(domain()))
        .await
        .expect("first dial (full 1-RTT)");
    first.write_all(b"one").await.expect("write");
    let mut buf = [0u8; 3];
    first.read_exact(&mut buf).await.expect("echo");
    drop(first);
    assert!(client.has_cached_ticket(), "ticket cached after the dial");

    // The server forgot the session (a restart): the replay is rejected.
    // Idempotent on purpose: the truncation rule must block the retry even
    // when the request semantics would allow it.
    server.forget_tickets();
    let outbound = outbound.with_request_semantics(RequestSemantics::Idempotent);
    let mut second = outbound
        .connect(target(domain()))
        .await
        .expect("replayed dial");
    let big = vec![7u8; super::REPLAY_LIMIT + 1024];
    second
        .write_all(&big)
        .await
        .expect("early uplink is accepted by the 0-RTT session");
    let mut buf = [0u8; 64];
    match tokio::time::timeout(Duration::from_secs(2), second.read(&mut buf)).await {
        Ok(Err(error)) => assert!(
            super::is_zero_rtt_rejection(&error),
            "expected the 0-RTT rejection, got: {error}"
        ),
        Ok(Ok(n)) => {
            panic!("truncated retry was treated as a delivered request ({n} response bytes)")
        }
        Err(_) => panic!("read hung: the truncated retry replayed a partial request"),
    }
}

/// T264: a replayed 0-RTT dial must return as soon as the request is queued.
/// The old probe waited a full second for the server's first record whenever
/// the target had nothing to say yet (the common case).
#[tokio::test]
async fn zero_rtt_connect_does_not_wait_for_the_first_server_record() {
    use super::encryption::server::{ServerInstance, ServerKey};
    use super::encryption::{ClientInstance, EncryptionConfig, Rtt, XorMode};

    let key = ServerKey::new_mlkem();
    let public = key.public_bytes();
    let server = Arc::new(
        ServerInstance::new(vec![key], XorMode::Native, 60, "100-111-1111").expect("server"),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    {
        let server = Arc::clone(&server);
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let server = Arc::clone(&server);
                tokio::spawn(async move {
                    let Ok(mut stream) = server.handshake(tcp).await else {
                        return;
                    };
                    let _header = read_request_opt(&mut stream).await;
                    // A target that speaks first: keep the stream open and
                    // never write.
                    let mut sink = [0u8; 1];
                    let _ = stream.read(&mut sink).await;
                });
            }
        });
    }

    let client = Arc::new(
        ClientInstance::new(
            EncryptionConfig::from_parts(vec![public], XorMode::Native, Rtt::Zero, "100-111-1111")
                .expect("client config"),
        )
        .expect("client instance"),
    );
    let outbound = VlessOutbound::new_with_endpoint(endpoint(addr), uuid(), None, None, noop())
        .with_encryption(Arc::clone(&client));

    let first = outbound
        .connect(target(domain()))
        .await
        .expect("first dial (full 1-RTT)");
    assert!(client.has_cached_ticket(), "ticket cached");
    drop(first);

    // The second dial replays the ticket and the server stays silent: the
    // connect future must not wait for a first record (the probe took 1 s).
    let second = tokio::time::timeout(
        Duration::from_millis(500),
        outbound.connect(target(domain())),
    )
    .await;
    assert!(
        second.is_ok(),
        "connect blocked on the first server record of a replayed ticket"
    );
}

/// The M22 fake-TLS mask: fixed prefix each way.
const M22_CLIENT: [u8; 10] = [0x16, 0x03, 0x01, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x45];
const M22_SERVER: [u8; 10] = [0x16, 0x03, 0x03, 0x00, 0x05, 0x02, 0x00, 0x00, 0x01, 0x00];

fn m22_mask() -> FinalMask {
    let fixed = |packet: &[u8]| MaskItem {
        delay_ms: (0, 0),
        kind: MaskItemKind::Bytes(packet.to_vec()),
        save: None,
    };
    FinalMask {
        tcp: vec![TcpMask::HeaderCustom(HeaderCustomMask {
            clients: vec![MaskSequence {
                items: vec![fixed(&M22_CLIENT)],
            }],
            servers: vec![MaskSequence {
                items: vec![fixed(&M22_SERVER)],
            }],
            errors: Vec::new(),
        })],
    }
}

/// `finalmask` runs on the raw socket: the server must see the mask header
/// before the VLESS request, exactly as with Xray.
#[tokio::test]
async fn finalmask_header_runs_before_the_vless_request() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let (tx_mask, seen_mask) = oneshot::channel();
    let (tx_request, seen_request) = oneshot::channel();
    tokio::spawn(async move {
        let (mut tcp, _) = listener.accept().await.expect("accept");
        let mut header = [0u8; M22_CLIENT.len()];
        tcp.read_exact(&mut header).await.expect("mask header");
        let _ = tx_mask.send(header);
        tcp.write_all(&M22_SERVER).await.expect("mask reply");
        let request = read_request(&mut tcp).await;
        let _ = tx_request.send(request);
        tcp.write_all(&encode_response(VLESS_VERSION))
            .await
            .expect("write response");
        echo(tcp).await;
    });

    let outbound = VlessOutbound::new_with_endpoint(endpoint(addr), uuid(), None, None, noop())
        .with_finalmask(m22_mask());
    let mut stream = outbound
        .connect(target(domain()))
        .await
        .expect("connect through the mask");
    assert_eq!(seen_mask.await.expect("mask header"), M22_CLIENT);
    // The VLESS request header is written with the first payload bytes, so
    // the echo must run before the server can report it.
    echo_roundtrip(&mut stream).await;
    let request = seen_request.await.expect("vless request");
    assert_eq!(request.command, VlessCommand::Tcp);
    assert_eq!(request.address, domain());
}

/// Interop with the Xray oracle: a real Xray VLESS inbound carrying the same
/// `header-custom` mask must accept our client. Skipped when the Xray binary
/// is not installed.
#[tokio::test]
async fn xray_server_accepts_the_finalmask_header() {
    use crate::outbound::xray_lab::{
        base_config, echo_roundtrip as xray_echo_roundtrip, free_port, spawn_tcp_echo, start_xray,
        test_payload,
    };

    let echo = spawn_tcp_echo().await;
    let port = free_port().await;
    let config = base_config(serde_json::json!({
        "listen": "127.0.0.1",
        "port": port,
        "protocol": "vless",
        "settings": {
            "clients": [{ "id": uuid().to_string() }],
            "decryption": "none"
        },
        "streamSettings": {
            "network": "tcp",
            "finalmask": {
                "tcp": [{
                    "type": "header-custom",
                    "settings": {
                        "clients": [[{ "type": "hex", "packet": "16030100050000000045" }]],
                        "servers": [[{ "type": "hex", "packet": "16030300050200000100" }]]
                    }
                }]
            }
        }
    }));
    let Some(server) = start_xray("vless-finalmask", port, config).await else {
        eprintln!("skipping: no Xray binary");
        return;
    };
    let outbound =
        VlessOutbound::new_with_endpoint(endpoint(server.addr), uuid(), None, None, noop())
            .with_finalmask(m22_mask());
    let target = Target {
        address: VlessAddress::Ipv4(Ipv4Addr::LOCALHOST),
        port: echo,
    };
    let payload = test_payload(1024 * 1024);
    for attempt in 0..3 {
        let mut stream = outbound
            .connect(target.clone())
            .await
            .unwrap_or_else(|error| panic!("connect {attempt} to the masked Xray server: {error}"));
        xray_echo_roundtrip(&mut stream, &payload).await;
    }

    // Negative control: the same server without the mask must not serve us,
    // so the success above really came from the mask dialog. The VLESS header
    // goes out with the first payload bytes, so the probe has to write.
    let unmasked =
        VlessOutbound::new_with_endpoint(endpoint(server.addr), uuid(), None, None, noop());
    let mut unmasked = match unmasked
        .connect_to_with_timeout(&endpoint(server.addr), target, Duration::from_secs(5))
        .await
    {
        Ok(stream) => stream,
        Err(error) => {
            eprintln!("unmasked client rejected before payload: {error}");
            return;
        }
    };
    let probe = tokio::time::timeout(Duration::from_secs(5), async {
        unmasked.write_all(b"ping").await?;
        let mut buf = [0u8; 4];
        unmasked.read_exact(&mut buf).await
    })
    .await;
    match probe {
        Ok(Ok(_)) => panic!("unmasked client was served by the masked Xray server"),
        Ok(Err(error)) => eprintln!("unmasked client rejected as expected: {error}"),
        Err(_) => eprintln!("unmasked client got no answer (server dropped the dialog)"),
    }
}

/// A read must keep a queued Vision block moving. A large write is accepted
/// past the socket buffer (poll_write queues it), and the peer only echoes
/// after it received the data: if the read path never drains the queue,
/// write-then-read callers deadlock (T289: 1 MiB echo over Vision+TLS).
#[tokio::test]
async fn vision_read_drains_pending_uplink() {
    let id = uuid();
    let (mut server, client) = tokio::io::duplex(64);
    let payload_len = 8192;
    let server_task = tokio::spawn(async move {
        // Wait for the payload before answering: the downlink exists only if
        // the client kept writing while it was waiting for the read.
        let mut received = 0usize;
        let mut chunk = [0u8; 512];
        while received < payload_len {
            let read = server.read(&mut chunk).await.expect("server read");
            assert!(read > 0, "uplink closed before the payload arrived");
            received += read;
        }
        server.write_all(&[0, 0]).await.expect("response header");
        server.write_all(b"hello").await.expect("downlink");
        std::future::pending::<()>().await;
    });
    let mut response =
        super::VlessResponse::new(client, Some(super::vision::VisionUnpadder::new(id)))
            .with_padder(Some(super::vision::VisionPadder::new(id)));
    response
        .write_all(&vec![0x5a; payload_len])
        .await
        .expect("the socket buffer is smaller than the write");
    let mut buf = [0u8; 16];
    let read = tokio::time::timeout(Duration::from_secs(2), response.read(&mut buf))
        .await
        .expect("read must not wait on the queued uplink")
        .expect("read");
    assert_eq!(&buf[..read], b"hello");
    server_task.abort();
}

/// A stream that yields scripted bytes and then one scripted error, so a test
/// can place a response byte before a typed 0-RTT rejection.
struct ScriptedStream {
    steps: std::collections::VecDeque<std::io::Result<Vec<u8>>>,
    pos: usize,
}

impl AsyncRead for ScriptedStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        loop {
            let Some(step) = self.steps.pop_front() else {
                return std::task::Poll::Ready(Ok(()));
            };
            match step {
                Ok(bytes) => {
                    if self.pos == bytes.len() {
                        self.pos = 0;
                        continue;
                    }
                    let take = (bytes.len() - self.pos).min(buf.remaining());
                    buf.put_slice(&bytes[self.pos..self.pos + take]);
                    self.pos += take;
                    if self.pos < bytes.len() {
                        self.steps.push_front(Ok(bytes));
                    } else {
                        self.pos = 0;
                    }
                    return std::task::Poll::Ready(Ok(()));
                }
                Err(err) => return std::task::Poll::Ready(Err(err)),
            }
        }
    }
}

impl AsyncWrite for ScriptedStream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::task::Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

/// An inner error that arrives in the same poll that already handed bytes to
/// the caller is kept for the next poll instead of being turned into an EOF:
/// the scripted stream reports it once and is EOF afterwards, so dropping it
/// loses it forever (the `Transfer` deferred-error rule of the relay).
#[tokio::test]
async fn inner_error_after_delivered_bytes_is_reported_by_the_next_poll() {
    let mut steps = std::collections::VecDeque::new();
    // Response header + payload: the payload is delivered from `buffered`,
    // and the inner stream is polled again in the same poll.
    steps.push_back(Ok(vec![VLESS_VERSION, 0, b'h', b'i']));
    steps.push_back(Err(std::io::Error::new(
        std::io::ErrorKind::ConnectionReset,
        "reset after a burst",
    )));
    let inner: BoxedStream = Box::new(ScriptedStream { steps, pos: 0 });
    let mut response = VlessResponse::new(inner, None);

    let mut buf = [0u8; 16];
    let read = response
        .read(&mut buf)
        .await
        .expect("the burst is delivered");
    assert_eq!(&buf[..read], b"hi");

    let error = response
        .read(&mut buf)
        .await
        .expect_err("the error that followed the burst must not be lost");
    assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset);
}

/// Stream that serves one chunk, reports EOF exactly once, then fails: the
/// deferred EOF has to be kept (and reported by the next poll) instead of
/// being replaced by the later error, which is what polling the inner stream
/// again would do.
struct OneShotEof {
    data: Vec<u8>,
    stage: u8,
}

impl AsyncRead for OneShotEof {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.stage {
            0 => {
                let take = buf.remaining().min(self.data.len());
                buf.put_slice(&self.data[..take]);
                self.data.drain(..take);
                if self.data.is_empty() {
                    self.stage = 1;
                }
                std::task::Poll::Ready(Ok(()))
            }
            1 => {
                self.stage = 2;
                std::task::Poll::Ready(Ok(())) // EOF, reported once
            }
            _ => std::task::Poll::Ready(Err(std::io::Error::other("polled after EOF"))),
        }
    }
}

impl AsyncWrite for OneShotEof {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::task::Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

/// An EOF that arrives in the same poll that handed bytes to the caller is
/// kept for the next poll, exactly like a deferred error: the stream reports
/// it once and a later poll of the inner stream would return the error.
#[tokio::test]
async fn inner_eof_after_delivered_bytes_is_reported_by_the_next_poll() {
    let inner: BoxedStream = Box::new(OneShotEof {
        data: vec![VLESS_VERSION, 0, b'h', b'i'],
        stage: 0,
    });
    let mut response = VlessResponse::new(inner, None);

    let mut buf = [0u8; 16];
    let read = response
        .read(&mut buf)
        .await
        .expect("the burst is delivered");
    assert_eq!(&buf[..read], b"hi");

    // A poll with no room must not consume the deferred outcome.
    let empty = response.read(&mut []).await.expect("empty read");
    assert_eq!(empty, 0);

    let eof = response
        .read(&mut buf)
        .await
        .expect("the deferred EOF must not become the later error");
    assert_eq!(eof, 0, "clean end of stream");
}

/// Once the server answered (one plaintext byte), a later typed 0-RTT
/// rejection must surface instead of redialing: the request may already have
/// been processed. The first answer byte closes the replay buffer.
#[tokio::test]
async fn zero_rtt_retry_is_refused_after_the_first_answer_byte() {
    use super::encryption::ZeroRttRejected;

    let mut steps = std::collections::VecDeque::new();
    // VLESS response header (version, no addons) + one answer byte, then
    // the typed rejection a failed first record produces.
    steps.push_back(Ok(vec![VLESS_VERSION, 0, b'a']));
    steps.push_back(Err(std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        ZeroRttRejected,
    )));
    let inner: BoxedStream = Box::new(ScriptedStream { steps, pos: 0 });
    let session = VlessResponse::new(inner, None);
    let addr = "127.0.0.1:9".parse().expect("addr");
    let outbound = VlessOutbound::new_with_endpoint(endpoint(addr), uuid(), None, None, noop());
    let mut retry = ZeroRttRetry::new(
        outbound,
        endpoint(addr),
        Trust::Platform,
        target(domain()),
        session,
        RequestSemantics::NonIdempotent,
    );

    let mut byte = [0u8; 1];
    tokio::time::timeout(Duration::from_secs(2), retry.read_exact(&mut byte))
        .await
        .expect("first answer byte")
        .expect("read answer");
    assert_eq!(&byte, b"a");

    let error = tokio::time::timeout(Duration::from_secs(2), retry.read(&mut byte))
        .await
        .expect("rejection must not hang")
        .expect_err("rejection surfaces");
    assert!(
        super::is_zero_rtt_rejection(&error),
        "typed rejection: {error}"
    );
    assert!(
        !retry.retried,
        "a request the server answered must never be replayed"
    );
}

/// S4 (b): when the typed rejection arrives before any request byte was sent,
/// nothing could have been executed, so the 1-RTT retry is safe even for a
/// non-idempotent request.
#[tokio::test]
async fn zero_rtt_rejection_before_request_bytes_retries() {
    use super::encryption::ZeroRttRejected;

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let (mut tcp, _) = listener.accept().await.expect("accept");
        let _header = read_request(&mut tcp).await;
        tcp.write_all(&encode_response(VLESS_VERSION))
            .await
            .expect("response header");
        tcp.write_all(b"pong").await.expect("answer");
        echo(tcp).await;
    });

    let mut steps = std::collections::VecDeque::new();
    steps.push_back(Err(std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        ZeroRttRejected,
    )));
    let inner: BoxedStream = Box::new(ScriptedStream { steps, pos: 0 });
    // No VLESS header and no uplink: the rejection is observed while nothing
    // of the request exists, so it cannot have been processed.
    let session = VlessResponse::new(inner, None);
    let outbound = VlessOutbound::new_with_endpoint(endpoint(addr), uuid(), None, None, noop());
    let mut retry = ZeroRttRetry::new(
        outbound,
        endpoint(addr),
        Trust::Platform,
        target(domain()),
        session,
        RequestSemantics::NonIdempotent,
    );

    let mut buf = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(2), retry.read_exact(&mut buf))
        .await
        .expect("the retry must not hang")
        .expect("answer from the retried session");
    assert_eq!(&buf, b"pong");
    assert!(
        retry.retried,
        "the rejection before the request was retried"
    );

    retry.write_all(b"ping").await.expect("write");
    let mut echo = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(2), retry.read_exact(&mut echo))
        .await
        .expect("echo must not hang")
        .expect("echo");
    assert_eq!(&echo, b"ping");
}

/// A split `VlessResponse`: the first read may have to finish the request
/// header. When that write is pending the reader has no registration in
/// either waker slot, so the header completion must wake it explicitly
/// (T322 W5).
#[tokio::test]
async fn read_path_header_pending_keeps_the_reader_waker() {
    use std::sync::atomic::Ordering;

    use crate::test_util::{GatedStream, ParkProbe, wait_until};

    let payload = b"vless response";
    let mut response_bytes = vec![VLESS_VERSION, 0];
    response_bytes.extend_from_slice(payload);
    let gated = GatedStream::new(4, response_bytes);
    let gate = gated.clone();
    let stream = VlessResponse::new(gated, None).with_header(
        super::encoding::RequestHeader::from_slice(b"request header"),
    );
    let (mut read_half, write_half) = tokio::io::split(stream);
    let (write_half, parked) = ParkProbe::new(write_half);

    let writer_gate = gate.clone();
    let writer = tokio::spawn(async move {
        let mut write_half = write_half;
        write_half.write_all(b"x").await.expect("writer");
        writer_gate.writer_done();
    });

    wait_until(
        || parked.load(Ordering::SeqCst),
        "the writer to park in the header",
    )
    .await;
    // The parked writer cannot poll again until the gate opens, so any
    // further write poll belongs to the reader's header attempt.
    let writer_polls = gate.write_polls();
    let reader = tokio::spawn(async move {
        let mut buf = vec![0u8; payload.len()];
        read_half.read_exact(&mut buf).await.expect("reader");
        buf
    });
    wait_until(
        || gate.write_polls() > writer_polls,
        "the reader's header attempt",
    )
    .await;
    gate.open();
    tokio::time::timeout(Duration::from_secs(5), async {
        writer.await.expect("writer task");
        assert_eq!(reader.await.expect("reader task"), payload);
    })
    .await
    .expect("a pending header must not lose the reader's waker");
}

// ---- T366: batched downlink reads ----

/// Read-side shape of the inner stream: call count, largest buffer offered
/// and bytes delivered.
#[derive(Default)]
struct ReadStats {
    calls: AtomicUsize,
    max_want: AtomicUsize,
    bytes: AtomicUsize,
}

/// Inner stream that counts reads before delegating.
struct CountingRead<S> {
    inner: S,
    stats: Arc<ReadStats>,
}

impl<S: AsyncRead + Unpin> AsyncRead for CountingRead<S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.stats.calls.fetch_add(1, Ordering::Relaxed);
        self.stats
            .max_want
            .fetch_max(buf.remaining(), Ordering::Relaxed);
        let before = buf.filled().len();
        let polled = std::pin::Pin::new(&mut self.inner).poll_read(cx, buf);
        if let std::task::Poll::Ready(Ok(())) = &polled {
            self.stats
                .bytes
                .fetch_add(buf.filled().len() - before, Ordering::Relaxed);
        }
        polled
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for CountingRead<S> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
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

/// Frames `payload` as Vision blocks (fixed content chunks, no padding): the
/// wire the server would send for a padded downlink.
fn vision_wire(id: Uuid, payload: &[u8]) -> Vec<u8> {
    let mut wire = Vec::with_capacity(payload.len() + payload.len() / 4096 * 7 + 21);
    let mut rest = payload;
    let mut first = true;
    loop {
        let take = rest.len().min(4096);
        let (content, tail) = rest.split_at(take);
        let last = tail.is_empty();
        if first {
            wire.extend_from_slice(id.as_bytes());
            first = false;
        }
        wire.push(u8::from(last));
        wire.extend_from_slice(&(content.len() as u16).to_be_bytes());
        wire.extend_from_slice(&0u16.to_be_bytes());
        wire.extend_from_slice(content);
        rest = tail;
        if last {
            return wire;
        }
    }
}

/// One downlink of `size` bytes through `VlessResponse`, plain or Vision,
/// fed in odd chunks so block headers and content split across reads.
async fn downlink_roundtrip(size: usize, vision: bool) {
    let id = uuid();
    let payload: Vec<u8> = (0..size).map(|index| (index % 251) as u8).collect();
    let wire = if vision {
        vision_wire(id, &payload)
    } else {
        payload.clone()
    };
    let (mut server, client) = tokio::io::duplex(8 * 1024);
    let writer = tokio::spawn(async move {
        server
            .write_all(&encode_response(VLESS_VERSION))
            .await
            .expect("header");
        for chunk in wire.chunks(333) {
            server.write_all(chunk).await.expect("payload");
        }
    });
    let unpadder = vision.then(|| super::vision::VisionUnpadder::new(id));
    let mut response = VlessResponse::new(client, unpadder);
    let mut out = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), response.read_to_end(&mut out))
        .await
        .expect("read must finish")
        .expect("read");
    assert_eq!(out, payload, "size {size}, vision {vision}");
    writer.await.expect("writer");
}

#[tokio::test]
async fn downlink_payload_is_byte_identical_across_sizes() {
    for size in [1, 512, 1500, 16 * 1024, 1024 * 1024] {
        downlink_roundtrip(size, false).await;
        downlink_roundtrip(size, true).await;
    }
}

/// Oracle for the 512-byte-poll defect: a 1 MiB Vision downlink must cost
/// about `1 MiB / READ_CHUNK` inner reads, each offering a full chunk. With
/// the old stack scratch it was ~2100 reads of 512 bytes.
#[tokio::test]
async fn vision_downlink_reads_are_batched_not_512() {
    let id = uuid();
    let payload: Vec<u8> = (0..1024 * 1024).map(|index| (index % 251) as u8).collect();
    let wire = vision_wire(id, &payload);
    let (mut server, client) = tokio::io::duplex(64 * 1024);
    let writer = tokio::spawn(async move {
        server
            .write_all(&encode_response(VLESS_VERSION))
            .await
            .expect("header");
        server.write_all(&wire).await.expect("payload");
        // Keep the stream open: the reader knows the payload length.
        std::future::pending::<()>().await;
    });
    let stats = Arc::new(ReadStats::default());
    let inner = CountingRead {
        inner: client,
        stats: Arc::clone(&stats),
    };
    let mut response = VlessResponse::new(inner, Some(super::vision::VisionUnpadder::new(id)));
    let mut out = vec![0u8; payload.len()];
    tokio::time::timeout(Duration::from_secs(10), response.read_exact(&mut out))
        .await
        .expect("read must finish")
        .expect("read");
    assert_eq!(out, payload);
    let calls = stats.calls.load(Ordering::Relaxed);
    let max_want = stats.max_want.load(Ordering::Relaxed);
    // The bound leaves room for the response header and short duplex reads,
    // but not for a return to per-512-byte polls.
    assert!(calls <= 128, "downlink took {calls} reads, batching lost");
    assert_eq!(
        max_want,
        super::READ_CHUNK,
        "each read must offer one full chunk"
    );
    writer.abort();
}

/// The batched read path keeps the split waker ownership of T316/T322: a
/// pending read registers the reader's waker on the read side and leaves the
/// parked writer's waker untouched on the write side.
#[tokio::test]
async fn batched_read_path_keeps_split_wakers() {
    use crate::test_util::GatedStream;

    let id = uuid();
    let gated = GatedStream::new(1024, Vec::new());
    let mut response =
        VlessResponse::new(gated.clone(), Some(super::vision::VisionUnpadder::new(id)))
            .with_padder(Some(super::vision::VisionPadder::new(id)));
    let writer_wake = Arc::new(CountingWake::default());
    let writer_waker = std::task::Waker::from(Arc::clone(&writer_wake));
    let mut writer_cx = std::task::Context::from_waker(&writer_waker);
    let payload = vec![0x5a; 64 * 1024];
    let written = std::pin::Pin::new(&mut response).poll_write(&mut writer_cx, &payload);
    assert!(matches!(written, std::task::Poll::Ready(Ok(n)) if n == payload.len()));

    let reader_wake = Arc::new(CountingWake::default());
    let reader_waker = std::task::Waker::from(Arc::clone(&reader_wake));
    let mut reader_cx = std::task::Context::from_waker(&reader_waker);
    let mut buf = [0u8; 64];
    let polled =
        std::pin::Pin::new(&mut response).poll_read(&mut reader_cx, &mut ReadBuf::new(&mut buf));
    assert!(polled.is_pending());
    // The write slot holds the shared broadcast: waking it reaches the writer
    // (T316) and the reader that drains here (T588).
    gated.write_waker().expect("write waker").wake_by_ref();
    assert_eq!(
        writer_wake.0.load(Ordering::SeqCst),
        1,
        "the read path lost the writer's wake"
    );
    assert_eq!(
        reader_wake.0.load(Ordering::SeqCst),
        1,
        "the drain's own task must be woken too"
    );
    assert!(
        gated
            .read_waker()
            .expect("read waker")
            .will_wake(&reader_waker),
        "a pending read must keep the reader's waker"
    );
}

/// Process CPU time (utime+stime) in high resolution, for the A/B below.
fn process_cpu() -> Duration {
    // /proc/pid/stat only has 10 ms clock ticks; clock_gettime is the same
    // utime+stime counter at nanosecond resolution.
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid timespec and the clock id is a constant.
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_PROCESS_CPUTIME_ID, &mut ts) };
    assert_eq!(rc, 0, "clock_gettime");
    Duration::new(ts.tv_sec as u64, ts.tv_nsec as u32)
}

/// Measurement, not an assertion: prints reads/MiB and CPU µs/MiB of a 1 MiB
/// Vision downlink (median of 7). Run in release, before and after the fix in
/// the same session:
/// `cargo test --release -p svwin-core --lib vision_downlink_read_cost -- --ignored --nocapture`
#[tokio::test]
#[ignore = "measurement, run manually in release"]
async fn vision_downlink_read_cost() {
    use std::time::Instant;

    let mib: usize = std::env::var("T366_MIB")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(1);
    let id = uuid();
    let payload: Vec<u8> = (0..mib * 1024 * 1024)
        .map(|index| (index % 251) as u8)
        .collect();
    let wire = vision_wire(id, &payload);
    let mut cpu = Vec::new();
    let mut wall = Vec::new();
    let mut calls = Vec::new();
    for _ in 0..7 {
        let (mut server, client) = tokio::io::duplex(wire.len() + 64 * 1024);
        server
            .write_all(&encode_response(VLESS_VERSION))
            .await
            .expect("header");
        server.write_all(&wire).await.expect("wire");
        let stats = Arc::new(ReadStats::default());
        let inner = CountingRead {
            inner: client,
            stats: Arc::clone(&stats),
        };
        let mut response = VlessResponse::new(inner, Some(super::vision::VisionUnpadder::new(id)));
        let before = process_cpu();
        let started = Instant::now();
        let mut out = vec![0u8; payload.len()];
        response.read_exact(&mut out).await.expect("read");
        let elapsed = started.elapsed();
        let after = process_cpu();
        assert_eq!(out, payload);
        cpu.push(after - before);
        wall.push(elapsed);
        calls.push(stats.calls.load(Ordering::Relaxed));
    }
    cpu.sort();
    wall.sort();
    calls.sort();
    let mib_per_second = mib as f64 / wall[3].as_secs_f64();
    println!(
        "T366 read {mib} MiB: {} calls, CPU median {} µs/MiB (min {}, max {}), wall median {} µs/MiB = {mib_per_second:.0} MiB/s",
        calls[3],
        cpu[3].as_micros(),
        cpu[0].as_micros(),
        cpu[6].as_micros(),
        wall[3].as_micros(),
    );
}

// ---- T369: bulk up/downlink cost of the VLESS adapter ----

/// Write-side shape of the inner stream: call count and bytes accepted.
#[derive(Default)]
struct WriteStats {
    calls: AtomicUsize,
    bytes: AtomicUsize,
}

/// Inner stream that counts writes before delegating.
struct CountingWrite<S> {
    inner: S,
    stats: Arc<WriteStats>,
}

impl<S: AsyncWrite + Unpin> AsyncWrite for CountingWrite<S> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        self.stats.calls.fetch_add(1, Ordering::Relaxed);
        let polled = std::pin::Pin::new(&mut self.inner).poll_write(cx, buf);
        if let std::task::Poll::Ready(Ok(written)) = &polled {
            self.stats.bytes.fetch_add(*written, Ordering::Relaxed);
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

fn env_mib(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(default)
}

/// Uplink cost of the Vision write path: `cargo test --release -p svwin-core
/// --lib vision_uplink_write_cost -- --ignored --nocapture`.
#[tokio::test]
#[ignore = "measurement, run manually in release"]
async fn vision_uplink_write_cost() {
    use std::time::Instant;

    let mib = env_mib("T369_MIB", 64);
    let id = uuid();
    let chunk = vec![0x5Au8; 64 * 1024];
    let mut cpu = Vec::new();
    let mut wall = Vec::new();
    let mut calls = Vec::new();
    for _ in 0..7 {
        let stats = Arc::new(WriteStats::default());
        let inner = CountingWrite {
            inner: tokio::io::sink(),
            stats: Arc::clone(&stats),
        };
        let mut response = VlessResponse::new(inner, Some(super::vision::VisionUnpadder::new(id)))
            .with_header(super::encoding::RequestHeader::from_slice(
                b"request header",
            ))
            .with_padder(Some(super::vision::VisionPadder::new(id)));
        let before = process_cpu();
        let started = Instant::now();
        for _ in 0..mib * 16 {
            response.write_all(&chunk).await.expect("write");
        }
        response.flush().await.expect("flush");
        let elapsed = started.elapsed();
        let after = process_cpu();
        cpu.push(after - before);
        wall.push(elapsed);
        calls.push(stats.calls.load(Ordering::Relaxed));
    }
    cpu.sort();
    wall.sort();
    calls.sort();
    println!(
        "T369 uplink {mib} MiB: {} inner writes, CPU median {} µs/MiB (min {}, max {}), wall median {} µs/MiB",
        calls[3],
        cpu[3].as_micros() / mib as u128,
        cpu[0].as_micros() / mib as u128,
        cpu[6].as_micros() / mib as u128,
        wall[3].as_micros() / mib as u128,
    );
}

/// Downlink cost once Vision is in passthrough: 64 KiB caller reads of a raw
/// stream. `cargo test --release -p svwin-core --lib
/// passthrough_downlink_read_cost -- --ignored --nocapture`.
#[tokio::test]
#[ignore = "measurement, run manually in release"]
async fn passthrough_downlink_read_cost() {
    use std::time::Instant;

    let mib = env_mib("T369_MIB", 64);
    let id = uuid();
    let payload: Vec<u8> = (0..mib * 1024 * 1024)
        .map(|index| (index % 251) as u8)
        .collect();
    // The Vision header block ends the padding phase; the rest is raw.
    let mut wire = vision_wire(id, &payload[..4096]);
    wire.extend_from_slice(&payload[4096..]);
    let mut cpu = Vec::new();
    let mut wall = Vec::new();
    let mut calls = Vec::new();
    for _ in 0..7 {
        let (mut server, client) = tokio::io::duplex(wire.len() + 64 * 1024);
        server
            .write_all(&encode_response(VLESS_VERSION))
            .await
            .expect("header");
        server.write_all(&wire).await.expect("wire");
        let stats = Arc::new(ReadStats::default());
        let inner = CountingRead {
            inner: client,
            stats: Arc::clone(&stats),
        };
        let mut response = VlessResponse::new(inner, Some(super::vision::VisionUnpadder::new(id)));
        let mut out = vec![0u8; 64 * 1024];
        let mut received = 0usize;
        let before = process_cpu();
        let started = Instant::now();
        while received < payload.len() {
            let want = out.len().min(payload.len() - received);
            response.read_exact(&mut out[..want]).await.expect("read");
            assert_eq!(&out[..want], &payload[received..received + want]);
            received += want;
        }
        let elapsed = started.elapsed();
        let after = process_cpu();
        cpu.push(after - before);
        wall.push(elapsed);
        calls.push(stats.calls.load(Ordering::Relaxed));
    }
    cpu.sort();
    wall.sort();
    calls.sort();
    println!(
        "T369 passthrough downlink {mib} MiB: {} inner reads, CPU median {} µs/MiB (min {}, max {}), wall median {} µs/MiB",
        calls[3],
        cpu[3].as_micros() / mib as u128,
        cpu[0].as_micros() / mib as u128,
        cpu[6].as_micros() / mib as u128,
        wall[3].as_micros() / mib as u128,
    );
}

/// T419: `xmux` from `xhttpSettings.extra` reaches the shared h2 pool; a
/// profile without it keeps the pool's own defaults.
#[tokio::test]
async fn xhttp_xmux_limits_configure_the_h2_pool() {
    use std::collections::BTreeMap;

    let outbound = VlessOutbound::new(uuid(), None, None, noop()).with_transport(
        TransportKind::Xhttp(HttpOptions {
            host: None,
            path: "/x".to_string(),
            mode: XhttpMode::PacketUp,
            extra: XhttpExtra::default(),
        }),
    );
    let defaults = outbound.xhttp_pool_limits();
    assert_eq!(defaults.connection_lifetime, None);
    assert_eq!(defaults.request_limit, 0);

    let mut extra = XhttpExtra::default();
    extra.other.insert(
        "xmux".to_string(),
        JsonValue::Object(BTreeMap::from([
            (
                "maxConnections".to_string(),
                JsonValue::Number("2".to_string()),
            ),
            (
                "maxConcurrency".to_string(),
                JsonValue::String("0".to_string()),
            ),
            (
                "hMaxRequestTimes".to_string(),
                JsonValue::String("100-200".to_string()),
            ),
            (
                "hMaxReusableSecs".to_string(),
                JsonValue::String("300-600".to_string()),
            ),
            (
                "hKeepAlivePeriod".to_string(),
                JsonValue::Number("0".to_string()),
            ),
        ])),
    );
    let outbound = VlessOutbound::new(uuid(), None, None, noop()).with_transport(
        TransportKind::Xhttp(HttpOptions {
            host: None,
            path: "/x".to_string(),
            mode: XhttpMode::PacketUp,
            extra,
        }),
    );
    let limits = outbound.xhttp_pool_limits();
    assert_eq!(limits.max_connections, 2);
    assert_eq!(
        limits.max_sessions,
        crate::transport::xhttp::MAX_SESSIONS_PER_CONN,
        "maxConcurrency 0 leaves our fixed bound"
    );
    assert_eq!(limits.request_limit, 200);
    assert_eq!(limits.connection_lifetime, Some(Duration::from_secs(600)));
    assert_eq!(limits.keepalive_interval, Some(Duration::from_secs(45)));
}

// ---- T437: Vision uplink direct-copy (command = 2) ----

/// Minimal inner-TLS 1.3 ServerHello record (cipher TLS_AES_128_GCM_SHA256,
/// supported_versions 1.3): what the Vision padder needs to see before XTLS
/// may end the padding phase with `command = 2`.
fn inner_server_hello() -> Vec<u8> {
    const EXT: [u8; 6] = [0x00, 0x2b, 0x00, 0x02, 0x03, 0x04];
    let body_len = 34 + 1 + 2 + 1 + 2 + EXT.len() + 28;
    let mut hello = vec![
        0x16,
        0x03,
        0x03,
        ((body_len + 4) >> 8) as u8,
        (body_len + 4) as u8,
        0x02,
        0x00,
        0x00,
        body_len as u8,
    ];
    hello.extend_from_slice(&[0u8; 34]);
    hello.push(0);
    hello.extend_from_slice(&0x1301u16.to_be_bytes());
    hello.push(0);
    hello.extend_from_slice(&(EXT.len() as u16).to_be_bytes());
    hello.extend_from_slice(&EXT);
    hello.extend_from_slice(&[0u8; 28]);
    hello
}

/// Inner writer that accepts every byte but holds `poll_flush` until it is
/// released, recording the write order.
struct FlushGate {
    written: Arc<std::sync::Mutex<Vec<u8>>>,
    flushed: Arc<std::sync::atomic::AtomicBool>,
}

impl AsyncWrite for FlushGate {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        self.written.lock().unwrap().extend_from_slice(buf);
        std::task::Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.flushed.load(Ordering::SeqCst) {
            std::task::Poll::Ready(Ok(()))
        } else {
            std::task::Poll::Pending
        }
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

impl AsyncRead for FlushGate {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        _buf: &mut ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Pending
    }
}

/// The direct-copy switch is a barrier (T437): once the `command = 2` block is
/// queued, no payload may enter the inner writer until that block has fully
/// left the outer TLS, because the peer stops decrypting at the command.
#[tokio::test]
async fn uplink_direct_copy_switches_only_after_the_command_block_is_flushed() {
    use svwin_transport::reality::DownlinkSplice;

    let id = uuid();
    let written = Arc::new(std::sync::Mutex::new(Vec::new()));
    let flushed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let gate = FlushGate {
        written: Arc::clone(&written),
        flushed: Arc::clone(&flushed),
    };
    let splice = DownlinkSplice::with_raw_uplink();
    let mut padder = super::vision::VisionPadder::new(id).with_raw_uplink(true);
    padder.observe(&inner_server_hello());
    let mut response = VlessResponse::new(gate, Some(super::vision::VisionUnpadder::new(id)))
        .with_padder(Some(padder))
        .with_splice(Some(Arc::clone(&splice)));

    let waker = std::task::Waker::from(Arc::new(CountingWake::default()));
    let mut cx = std::task::Context::from_waker(&waker);
    let app = [0x17u8, 0x03, 0x03, 0x00, 0x04, 1, 2, 3, 4];
    let polled = std::pin::Pin::new(&mut response).poll_write(&mut cx, &app);
    assert!(matches!(polled, std::task::Poll::Ready(Ok(n)) if n == app.len()));
    assert!(
        !splice.uplink_requested(),
        "the flush is still pending: no raw switch yet"
    );

    // The barrier: "AFTER" must not be encrypted after the command block.
    let polled = std::pin::Pin::new(&mut response).poll_write(&mut cx, b"AFTER");
    assert!(polled.is_pending(), "new writes wait for the flush");
    let log = written.lock().unwrap().clone();
    assert!(
        !log.windows(5).any(|window| window == b"AFTER"),
        "payload leaked through the outer TLS after the direct command"
    );

    // Released flush: the switch settles, then the payload goes through.
    flushed.store(true, Ordering::SeqCst);
    let polled = std::pin::Pin::new(&mut response).poll_write(&mut cx, b"AFTER");
    assert!(matches!(polled, std::task::Poll::Ready(Ok(5))));
    assert!(
        splice.uplink_requested(),
        "raw uplink requested after flush"
    );
    let log = written.lock().unwrap().clone();
    let pos = log
        .windows(16)
        .position(|window| window == id.as_bytes())
        .expect("Vision block with the uuid");
    assert_eq!(
        log[pos + 16],
        2,
        "the block ends the padding with command 2"
    );
    let content = usize::from(u16::from_be_bytes([log[pos + 17], log[pos + 18]]));
    assert_eq!(content, app.len());
    assert_eq!(&log[pos + 21..pos + 21 + content], &app);
    assert!(log.ends_with(b"AFTER"), "raw payload follows the block");
}

/// Without a raw-uplink transport the padder keeps `command = 1` and never
/// asks for the switch: the ordinary path is the fallback.
#[tokio::test]
async fn uplink_direct_copy_falls_back_without_a_raw_transport() {
    use svwin_transport::reality::DownlinkSplice;

    let id = uuid();
    let written = Arc::new(std::sync::Mutex::new(Vec::new()));
    let flushed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let gate = FlushGate {
        written: Arc::clone(&written),
        flushed: Arc::clone(&flushed),
    };
    let splice = DownlinkSplice::new();
    let mut padder = super::vision::VisionPadder::new(id);
    padder.observe(&inner_server_hello());
    let mut response = VlessResponse::new(gate, Some(super::vision::VisionUnpadder::new(id)))
        .with_padder(Some(padder))
        .with_splice(Some(Arc::clone(&splice)));

    let waker = std::task::Waker::from(Arc::new(CountingWake::default()));
    let mut cx = std::task::Context::from_waker(&waker);
    let app = [0x17u8, 0x03, 0x03, 0x00, 0x04, 1, 2, 3, 4];
    let polled = std::pin::Pin::new(&mut response).poll_write(&mut cx, &app);
    assert!(matches!(polled, std::task::Poll::Ready(Ok(n)) if n == app.len()));
    let log = written.lock().unwrap().clone();
    let pos = log
        .windows(16)
        .position(|window| window == id.as_bytes())
        .expect("Vision block with the uuid");
    assert_eq!(log[pos + 16], 1, "ordinary end command without raw uplink");
    assert!(!splice.uplink_requested());
}

// ---- T471: hostile framing fuzz -------------------------------------------
//
// The tests above use streams a real server would send. These feed arbitrary
// bytes: the framing code must never panic, never hang on a finite stream and
// never let its read-ahead buffer grow past the bounds its design states.
// Deterministic seeds keep every failure reproducible.

/// Reproducible xorshift64 generator for the fuzz inputs.
struct Fuzz(u64);

impl Fuzz {
    fn new(seed: u64) -> Self {
        Self(seed.max(1))
    }

    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, bound: usize) -> usize {
        (self.next() as usize) % bound.max(1)
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next() as u8).collect()
    }
}

/// Polls `future` with a no-op waker until it is ready, with a hard cap so a
/// future that never makes progress fails the test instead of hanging it.
fn drive<F: std::future::Future>(future: F) -> F::Output {
    let mut future = std::pin::pin!(future);
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    for _ in 0..1_000_000 {
        if let std::task::Poll::Ready(value) = future.as_mut().poll(&mut cx) {
            return value;
        }
    }
    panic!("the future made no progress in 1M polls");
}

/// A hostile wire: random runs, plausible response headers and, in Vision
/// mode, block headers with wild lengths (0, 65535) followed by short data.
fn hostile_wire(fuzz: &mut Fuzz, vision: bool) -> Vec<u8> {
    let mut wire = Vec::new();
    if fuzz.below(2) == 0 {
        wire.push(VLESS_VERSION);
        wire.push(0);
    }
    if vision && fuzz.below(2) == 0 {
        wire.extend_from_slice(uuid().as_bytes());
    }
    for _ in 0..1 + fuzz.below(6) {
        match fuzz.below(5) {
            0 => wire.extend({
                let n = fuzz.below(64);
                fuzz.bytes(n)
            }),
            1 => {
                let byte = fuzz.next() as u8;
                wire.extend(std::iter::repeat_n(byte, fuzz.below(4096)));
            }
            2 if vision => {
                // A block header with a wild content/padding length, then
                // only part of the announced bytes.
                wire.push(fuzz.next() as u8);
                let content = [0u16, 1, 255, 65535][fuzz.below(4)];
                let padding = [0u16, 1, 255, 65535][fuzz.below(4)];
                wire.extend_from_slice(&content.to_be_bytes());
                wire.extend_from_slice(&padding.to_be_bytes());
                wire.extend({
                    let n = fuzz.below(512);
                    fuzz.bytes(n)
                });
            }
            3 => {
                // A TLS-looking prefix: it decides the padder's phase and the
                // Vision filter's cipher parse.
                wire.extend_from_slice(&[0x16, 0x03, 0x03]);
                wire.extend({
                    let n = fuzz.below(100);
                    fuzz.bytes(n)
                });
            }
            _ => wire.extend({
                let n = fuzz.below(1024);
                fuzz.bytes(n)
            }),
        }
    }
    wire
}

/// Arbitrary downlink bytes through [`VlessResponse`]: no panic, no hang, and
/// the read-ahead buffer stays inside its design bound (one read chunk plus
/// one maximal Vision block and its header).
#[tokio::test]
async fn hostile_downlink_streams_never_panic_or_grow_without_bound() {
    let bound = 2 + usize::from(u16::MAX) + super::READ_CHUNK;
    for vision in [false, true] {
        for seed in 0..100u64 {
            let mut fuzz = Fuzz::new(seed * 2 + u64::from(vision) + 1);
            let wire = hostile_wire(&mut fuzz, vision);
            let (mut server, client) = tokio::io::duplex(128 * 1024);
            server.write_all(&wire).await.expect("hostile wire");
            drop(server);

            let id = uuid();
            let unpadder = vision.then(|| super::vision::VisionUnpadder::new(id));
            let mut response = VlessResponse::new(client, unpadder);
            let mut scratch = vec![0u8; 1 + fuzz.below(2048)];
            let mut delivered = 0usize;
            let outcome = tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    match response.read(&mut scratch).await {
                        Ok(0) | Err(_) => return delivered,
                        Ok(read) => {
                            delivered += read;
                            assert!(
                                response.buffered.len() <= bound,
                                "vision={vision} seed={seed}: read-ahead grew to {}",
                                response.buffered.len()
                            );
                        }
                    }
                }
            })
            .await;
            assert!(
                outcome.is_ok(),
                "vision={vision} seed={seed}: a finite hostile stream must finish"
            );
        }
    }
}

/// Inner writer that accepts a limited prefix per poll and pends periodically
/// (a socket with a full buffer), recording everything it accepted.
struct PartialSink {
    received: Vec<u8>,
    limit: usize,
    polls: usize,
    pend_every: usize,
}

impl AsyncWrite for PartialSink {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let this = &mut *self;
        this.polls += 1;
        if this.pend_every > 0 && this.polls.is_multiple_of(this.pend_every) {
            cx.waker().wake_by_ref();
            return std::task::Poll::Pending;
        }
        let take = buf.len().min(this.limit);
        this.received.extend_from_slice(&buf[..take]);
        std::task::Poll::Ready(Ok(take))
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

/// Arbitrary uplink writes through a Vision padder into a sink that takes
/// random prefixes and pends: what reaches the wire must decode back to
/// exactly the written bytes, with no duplication or loss at the resume
/// points, and the staged block stays bounded.
#[test]
fn hostile_uplink_writes_round_trip_through_partial_sinks() {
    for seed in 0..20u64 {
        let mut fuzz = Fuzz::new(seed * 4 + 3);
        let id = uuid();
        let sink = PartialSink {
            received: Vec::new(),
            limit: 1 + fuzz.below(512),
            polls: 0,
            pend_every: 2 + fuzz.below(5),
        };
        let mut response = VlessResponse::new(sink, Some(super::vision::VisionUnpadder::new(id)))
            .with_padder(Some(super::vision::VisionPadder::new(id)));
        let mut expected = Vec::new();
        for _ in 0..40 {
            let chunk = {
                let n = fuzz.below(8 * 1024);
                fuzz.bytes(n)
            };
            expected.extend_from_slice(&chunk);
            drive(response.write_all(&chunk)).expect("write");
            assert!(
                response.pending_write.len() <= super::MAX_PENDING_WRITE + 8 * 1024 + 64,
                "seed {seed}: staged block grew to {}",
                response.pending_write.len()
            );
        }
        // The adapter accepts bytes into its staged block before the sink takes
        // them: only a completed flush proves the whole payload is on the wire.
        drive(response.flush()).expect("flush");
        let received = std::mem::take(&mut response.inner.received);
        let mut input = BytesMut::from(&received[..]);
        let mut out = Vec::new();
        super::vision::VisionUnpadder::new(id).push_sink(&mut input, &mut out);
        if out != expected {
            let at = out
                .iter()
                .zip(&expected)
                .position(|(a, b)| a != b)
                .unwrap_or_else(|| out.len().min(expected.len()));
            panic!(
                "seed {seed}: uplink bytes changed at {at}: got {:?}, want {:?} ({} vs {} bytes)",
                &out[at.saturating_sub(4)..(at + 8).min(out.len())],
                &expected[at.saturating_sub(4)..(at + 8).min(expected.len())],
                out.len(),
                expected.len(),
            );
        }
        assert!(input.is_empty(), "seed {seed}: unparsed tail on the wire");
    }
}

/// The VLESS UDP writer frames `length | payload` with vectored writes: a
/// sink that takes one byte per call must still receive every byte exactly
/// once, in order, across all partial-progress branches.
#[tokio::test]
async fn udp_datagram_write_survives_one_byte_writes() {
    let mut sink = PartialSink {
        received: Vec::new(),
        limit: 1,
        polls: 0,
        pend_every: 3,
    };
    drive(super::write_datagram(&mut sink, b"hello")).expect("write");
    assert_eq!(sink.received, [0, 5, b'h', b'e', b'l', b'l', b'o']);
    // An empty datagram is still a frame: a zero length prefix.
    sink.received.clear();
    drive(super::write_datagram(&mut sink, b"")).expect("empty write");
    assert_eq!(sink.received, [0, 0]);
}

/// Reader that serves a fixed buffer in small random chunks, like a TCP
/// stream splitting frames at arbitrary boundaries.
struct ChunkedReader {
    data: Vec<u8>,
    pos: usize,
    fuzz: Fuzz,
}

impl AsyncRead for ChunkedReader {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = &mut *self;
        if this.pos == this.data.len() {
            return std::task::Poll::Ready(Ok(()));
        }
        let take = buf
            .remaining()
            .min(1 + this.fuzz.below(17))
            .min(this.data.len() - this.pos);
        buf.put_slice(&this.data[this.pos..this.pos + take]);
        this.pos += take;
        std::task::Poll::Ready(Ok(()))
    }
}

/// Arbitrary byte streams as VLESS UDP frames: every delivered datagram
/// matches an independent length-prefix parse of the same bytes, and the
/// unparsed tail never exceeds one maximal frame plus one read.
#[tokio::test]
async fn hostile_udp_frames_match_a_reference_parse_and_stay_bounded() {
    for seed in 0..50u64 {
        let mut fuzz = Fuzz::new(seed * 8 + 5);
        // Mostly real frames with random lengths, plus raw noise: both the
        // valid and the broken paths are hit.
        let mut data = Vec::new();
        for _ in 0..1 + fuzz.below(8) {
            if fuzz.below(3) == 0 {
                data.extend({
                    let n = fuzz.below(40);
                    fuzz.bytes(n)
                });
            } else {
                let payload = {
                    let n = fuzz.below(300);
                    fuzz.bytes(n)
                };
                data.extend_from_slice(&(payload.len() as u16).to_be_bytes());
                data.extend_from_slice(&payload);
            }
        }
        let mut reader = ChunkedReader {
            data: data.clone(),
            pos: 0,
            fuzz: Fuzz::new(seed + 1),
        };
        let mut buffer = BytesMut::new();
        let mut delivered: Vec<Vec<u8>> = Vec::new();
        loop {
            match super::read_datagram(&mut reader, &mut buffer).await {
                Ok(frame) => delivered.push(frame.to_vec()),
                Err(_) => break,
            }
            assert!(
                buffer.len() <= 2 + usize::from(u16::MAX),
                "seed {seed}: buffer grew to {}",
                buffer.len()
            );
        }
        // Independent reference: the same bytes, parsed with no chunking.
        let mut rest = &data[..];
        let mut expected: Vec<Vec<u8>> = Vec::new();
        while rest.len() >= 2 {
            let length = usize::from(u16::from_be_bytes([rest[0], rest[1]]));
            if rest.len() < 2 + length {
                break;
            }
            expected.push(rest[2..2 + length].to_vec());
            rest = &rest[2 + length..];
        }
        assert_eq!(delivered, expected, "seed {seed}");
    }
}

// ---- T514: stress/soak of the VLESS adapter -------------------------------
//
// The tests above are bounded unit checks. These run long sequences and are
// `#[ignore]`d (counts are environment knobs), so the ordinary suite stays
// fast; run them with `--ignored --test-threads=1`, e.g.
// `SVWIN_STRESS_CONNS=100 SVWIN_STRESS_MIB=10 cargo test -p svwin-core --lib
//  vless_stress -- --ignored --test-threads=1 --nocapture`.

fn env_usize(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(default)
}

fn process_fd_count() -> usize {
    std::fs::read_dir("/proc/self/fd")
        .map(|entries| entries.count())
        .unwrap_or(0)
}

/// One `/proc/self/status` counter (threads, VmRSS in KiB).
fn process_status(field: &str) -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    status
        .lines()
        .find_map(|line| line.strip_prefix(field))
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|value| value.parse().ok())
        .unwrap_or(0)
}

/// Deterministic payload of `len` bytes for a given seed.
fn stress_payload(seed: u64, len: usize) -> Vec<u8> {
    let mut fuzz = Fuzz::new(seed | 1);
    fuzz.bytes(len)
}

/// Many short connections in waves: every wave opens `parallel` sessions,
/// each does one echo, all are closed before the next wave. FD, thread and
/// RSS counters must return to their baseline afterwards (a leaked socket,
/// task or stream shows up as sustained growth).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "soak: SVWIN_STRESS_CONNS waves of SVWIN_STRESS_PARALLEL connections"]
async fn vless_stress_short_connections_do_not_leak() {
    let total = env_usize("SVWIN_STRESS_CONNS", 500);
    let parallel = env_usize("SVWIN_STRESS_PARALLEL", 8).max(1);
    let (addr, open) = spawn_pool_server(None).await;
    let outbound = VlessOutbound::new_with_endpoint(endpoint(addr), uuid(), None, None, noop());

    // Warm every lazy allocation (runtime pools, TLS-less buffers, the
    // server's accept loop) before the baseline is taken.
    for _ in 0..16 {
        pool_roundtrip(&outbound, addr).await;
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    let (fds, threads, rss) = (
        process_fd_count(),
        process_status("Threads:"),
        process_status("VmRSS:"),
    );

    let mut opened = 0usize;
    for wave in 0..total.div_ceil(parallel) {
        let mut tasks = Vec::with_capacity(parallel);
        for index in 0..parallel {
            if opened == total {
                break;
            }
            opened += 1;
            let outbound = outbound.clone();
            let seed = (wave * parallel + index) as u64;
            tasks.push(tokio::spawn(async move {
                let payload = stress_payload(seed, 4096);
                let mut stream = outbound
                    .connect_to(&endpoint(addr), target(domain()))
                    .await
                    .expect("connect");
                stream.write_all(&payload).await.expect("write");
                let mut echoed = vec![0u8; payload.len()];
                stream.read_exact(&mut echoed).await.expect("read echo");
                assert_eq!(echoed, payload, "seed {seed}");
                // Drop without shutdown: an aborted stream must clean up too.
            }));
        }
        for task in tasks {
            task.await.expect("connection task");
        }
    }
    tokio::time::sleep(Duration::from_millis(200)).await;

    let (fds_after, threads_after, rss_after) = (
        process_fd_count(),
        process_status("Threads:"),
        process_status("VmRSS:"),
    );
    let rss_growth_mib = rss_after.saturating_sub(rss) as f64 / 1024.0;
    eprintln!(
        "{opened} connections: fds {fds}->{fds_after} (server sees {}), threads \
         {threads}->{threads_after}, RSS {rss}->{rss_after} KiB (+{rss_growth_mib:.1} MiB)",
        open.load(Ordering::SeqCst)
    );
    assert!(fds_after <= fds + 8, "fd leak: {fds} -> {fds_after}");
    assert!(
        threads_after <= threads + 2,
        "thread leak: {threads} -> {threads_after}"
    );
    assert!(
        rss_growth_mib < 32.0,
        "RSS grew {rss_growth_mib:.1} MiB over {opened} connections"
    );
}

/// Concurrent bulk sessions: `SVWIN_STRESS_CONNS` parallel connections each
/// echo `SVWIN_STRESS_MIB` MiB, and `SVWIN_STRESS_BULK` sessions of
/// `SVWIN_STRESS_BULK_MIB` MiB run alongside them. Every byte must come back
/// in order; any stuck session trips the outer timeout.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "load: many parallel bulk echoes"]
async fn vless_stress_parallel_bulk_sessions() {
    let conns = env_usize("SVWIN_STRESS_CONNS", 100);
    let mib = env_usize("SVWIN_STRESS_MIB", 1);
    let bulk = env_usize("SVWIN_STRESS_BULK", 8);
    let bulk_mib = env_usize("SVWIN_STRESS_BULK_MIB", 10);
    let (addr, _open) = spawn_pool_server(None).await;
    let outbound = VlessOutbound::new_with_endpoint(endpoint(addr), uuid(), None, None, noop());

    let run = |size: usize, seed: u64| {
        let outbound = outbound.clone();
        tokio::spawn(async move {
            let payload = stress_payload(seed, size);
            let stream = outbound
                .connect_to(&endpoint(addr), target(domain()))
                .await
                .expect("connect");
            // The echo answers while we write: the two directions must run
            // concurrently or a full socket buffer deadlocks both.
            let (mut read_half, mut write_half) = tokio::io::split(stream);
            let writer = {
                let payload = payload.clone();
                async move {
                    write_half.write_all(&payload).await.expect("write");
                    write_half.flush().await.expect("flush");
                }
            };
            let reader = async {
                let mut echoed = vec![0u8; payload.len()];
                read_half.read_exact(&mut echoed).await.expect("read echo");
                echoed
            };
            let ((), echoed) = tokio::join!(writer, reader);
            assert_eq!(echoed, payload, "seed {seed}");
        })
    };
    let started = std::time::Instant::now();
    let mut tasks = Vec::new();
    for index in 0..conns {
        tasks.push(run(mib * 1024 * 1024, index as u64 + 1));
    }
    for index in 0..bulk {
        tasks.push(run(bulk_mib * 1024 * 1024, index as u64 + 10_000));
    }
    for task in tasks {
        task.await.expect("session task");
    }
    let total_mib = conns * mib + bulk * bulk_mib;
    eprintln!(
        "{total_mib} MiB in {} sessions: {:?}",
        conns + bulk,
        started.elapsed()
    );
}

/// Vision padder and unpadder over one duplex: a long payload is written in
/// random chunk sizes (padding phase pinned open so every byte is framed),
/// echoed by the peer and read back in random-sized reads. Byte-exact output
/// is the oracle; the bound checks catch a runaway staged buffer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "load: SVWIN_STRESS_MIB through the Vision padder/unpadder"]
async fn vless_stress_vision_bulk_round_trip() {
    let mib = env_usize("SVWIN_STRESS_MIB", 16);
    let total = mib * 1024 * 1024;
    let id = uuid();
    let (mut server, client) = tokio::io::duplex(256 * 1024);
    let echo = tokio::spawn(async move {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        server.write_all(&[0, 0]).await.expect("response header");
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            match server.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(read) => {
                    if server.write_all(&buf[..read]).await.is_err() {
                        return;
                    }
                }
            }
        }
    });
    let mut padder = super::vision::VisionPadder::new(id);
    // An inner TLS ServerHello keeps the padding phase open: the compatibility
    // branch needs `!is_tls12_or_above`, and no complete application record is
    // ever written by this random payload. Every byte is therefore framed.
    padder.observe(&inner_server_hello());
    assert!(padder.is_padding(), "the padding phase must stay open");
    let response = VlessResponse::new(client, Some(super::vision::VisionUnpadder::new(id)))
        .with_padder(Some(padder));

    let payload = stress_payload(0x5140, total);
    let expected = payload.clone();
    let mut write_fuzz = Fuzz::new(0x5140_0101);
    let mut read_fuzz = Fuzz::new(0x5140_0102);
    // Split halves: the reader's opportunistic drain and the writer run as
    // two futures, which is exactly where waker ownership matters (T316).
    let (mut read_half, mut write_half) = tokio::io::split(response);
    let writer_payload = payload;
    let writer = async {
        let mut rest = &writer_payload[..];
        while !rest.is_empty() {
            let take = (1 + write_fuzz.below(12 * 1024)).min(rest.len());
            let (chunk, tail) = rest.split_at(take);
            write_half.write_all(chunk).await.expect("write");
            rest = tail;
        }
        write_half.flush().await.expect("flush");
    };
    let max_buf = 1 + read_fuzz.below(64 * 1024);
    let reader = async {
        let mut got = Vec::with_capacity(expected.len());
        let mut buf = vec![0u8; max_buf];
        while got.len() < expected.len() {
            let want = (1 + read_fuzz.below(buf.len())).min(expected.len() - got.len());
            let read = read_half.read(&mut buf[..want]).await.expect("read");
            assert!(
                read > 0,
                "stream ended after {} of {}",
                got.len(),
                expected.len()
            );
            got.extend_from_slice(&buf[..read]);
        }
        got
    };
    let ((), got) = tokio::join!(writer, reader);
    assert_eq!(got, expected, "Vision bulk round trip changed bytes");
    echo.abort();
}

/// One VLESS UDP association carries thousands of datagrams in order: empty,
/// tiny, near-MTU and the maximal 65535-byte frame, then the session splits
/// into halves that keep sending and receiving independently.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "load: SVWIN_STRESS_UDP datagrams through one VLESS UDP session"]
async fn vless_stress_udp_association() {
    let count = env_usize("SVWIN_STRESS_UDP", 2000);
    let (addr, _seen) = spawn_udp_echo_server().await;
    let outbound = VlessOutbound::new_with_security(uuid(), None, VlessSecurity::None, noop());
    let mut session = outbound
        .open_udp_to(&endpoint(addr), target(domain()))
        .await
        .expect("udp session");
    let mut fuzz = Fuzz::new(0x5140_0055);
    for index in 0..count {
        let len = match index % 5 {
            0 => 0,                                     // empty datagram is a frame
            1 => 1,                                     // prefix-only edge
            2 => 1400,                                  // ordinary MTU
            3 => usize::from(u16::MAX),                 // exact prefix bound
            _ => fuzz.below(usize::from(u16::MAX) + 1), // random size
        };
        let payload = stress_payload(index as u64 + 1, len);
        session.send(&payload).await.expect("send");
        let echoed = session.recv().await.expect("recv");
        assert_eq!(&echoed[..], &payload[..], "datagram {index} (len {len})");
    }

    // Halves: the write half keeps sending while the read half receives.
    let (mut send, mut recv) = session.take_halves().expect("VLESS UDP splits");
    let batch: Vec<Bytes> = (0..64u8)
        .map(|index| Bytes::from(stress_payload(index as u64, index as usize * 97)))
        .collect();
    let expected = batch.clone();
    send.send_batch(&batch).await.expect("send batch");
    for (index, want) in expected.iter().enumerate() {
        let got = recv.recv().await.expect("recv batch");
        assert_eq!(&got[..], &want[..], "split datagram {index}");
    }
}

/// A response header that announces the maximal 255-byte addons field but
/// never delivers it: the adapter reports a truncated header at EOF and its
/// read-ahead stays inside the header bound.
#[tokio::test]
async fn hostile_response_addons_are_bounded() {
    let (mut server, client) = tokio::io::duplex(4096);
    tokio::spawn(async move {
        server
            .write_all(&[VLESS_VERSION, 255])
            .await
            .expect("partial header");
        server.write_all(&[0xaa; 100]).await.expect("addons prefix");
        // Drop: EOF in the middle of the announced addons.
    });
    let mut response = VlessResponse::new(client, None);
    let mut buf = [0u8; 64];
    let error = response
        .read(&mut buf)
        .await
        .expect_err("truncated addons must be an error");
    assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof);
    assert!(
        response.buffered.len() <= 2 + 255,
        "read-ahead grew to {} past the header bound",
        response.buffered.len()
    );

    // The full field is consumed and the payload behind it is delivered.
    let (mut server, client) = tokio::io::duplex(4096);
    tokio::spawn(async move {
        let mut header = vec![VLESS_VERSION, 255];
        header.extend_from_slice(&[0xbb; 255]);
        header.extend_from_slice(b"payload");
        server.write_all(&header).await.expect("full header");
    });
    let mut response = VlessResponse::new(client, None);
    let mut got = [0u8; 7];
    response
        .read_exact(&mut got)
        .await
        .expect("payload after addons");
    assert_eq!(&got, b"payload");
}

/// The read path drains queued Vision writes under the parked writer's waker.
/// Once that drain completes, the inner stream's write registration is gone:
/// the writer must be woken explicitly or it sleeps until an unrelated event
/// (the same rule `EncryptedStream::poll_read` follows).
#[tokio::test]
async fn read_path_drain_wakes_the_parked_writer() {
    let id = uuid();
    let inner = GatedWriteStream {
        accepted: 0,
        limit: 1024,
        write_waker: None,
    };
    let mut response = VlessResponse::new(inner, Some(super::vision::VisionUnpadder::new(id)))
        .with_padder(Some(super::vision::VisionPadder::new(id)));

    let wake = Arc::new(CountingWake::default());
    let writer_waker = std::task::Waker::from(Arc::clone(&wake));
    let mut writer_cx = std::task::Context::from_waker(&writer_waker);
    let chunk = vec![0x5a; 96 * 1024];
    // The first two writes fill `pending_write` past MAX_PENDING_WRITE; the
    // third parks on the gate.
    for _ in 0..2 {
        let polled = std::pin::Pin::new(&mut response).poll_write(&mut writer_cx, &chunk);
        assert!(matches!(polled, std::task::Poll::Ready(Ok(n)) if n == chunk.len()));
    }
    let polled = std::pin::Pin::new(&mut response).poll_write(&mut writer_cx, &chunk);
    assert!(polled.is_pending(), "the writer must be parked");

    // The peer frees buffer space; the reader drains the queue from here.
    response.inner.limit = usize::MAX;
    let reader_waker = std::task::Waker::from(Arc::new(CountingWake::default()));
    let mut reader_cx = std::task::Context::from_waker(&reader_waker);
    let mut buf = [0u8; 64];
    let _ =
        std::pin::Pin::new(&mut response).poll_read(&mut reader_cx, &mut ReadBuf::new(&mut buf));
    assert!(
        response.pending_write.is_empty(),
        "the read path completed the queued writes"
    );
    assert!(
        wake.0.load(Ordering::SeqCst) >= 1,
        "the parked writer was not woken after its queue was drained"
    );
}

// ---- T562: wake/flush stress of VlessResponse -----------------------------
//
// T514 proved that the read path wakes a parked writer once it drained the
// queue, and T552 proved that the read path flushes the inner writer in
// raw-passthrough mode. These tests pressure both guarantees: repeated drains
// (exactly one wake, no spurious second), the direct-copy flush barrier, the
// reverse direction (a writer poll must not steal the reader's registration),
// a seeded two-task interleaving model over a socket with one waker slot per
// direction, full-duplex backpressure, the Vision -> raw switch and aborts.

/// Inner writer that accepts every byte into `written` but only lets a flush
/// through when it is allowed, recording the waker of the pending flush in the
/// single write slot (like a socket whose buffer is full).
struct DirectFlushGate {
    written: Vec<u8>,
    flush_allowed: bool,
    flush_waker: Option<std::task::Waker>,
}

impl DirectFlushGate {
    fn new() -> Self {
        Self {
            written: Vec::new(),
            flush_allowed: false,
            flush_waker: None,
        }
    }
}

impl AsyncRead for DirectFlushGate {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        _buf: &mut ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Pending
    }
}

impl AsyncWrite for DirectFlushGate {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        self.written.extend_from_slice(buf);
        std::task::Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.flush_allowed {
            return std::task::Poll::Ready(Ok(()));
        }
        self.flush_waker = Some(cx.waker().clone());
        std::task::Poll::Pending
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

/// T514 exactness: the read-path drain wakes the parked writer exactly once,
/// and a later read with no uplink work left does not wake it again (the
/// registration is gone, so a second wake would be a spurious wake the writer
/// cannot distinguish from a real one).
#[tokio::test]
async fn read_path_drain_wakes_the_parked_writer_once() {
    let id = uuid();
    let inner = GatedWriteStream {
        accepted: 0,
        limit: 1024,
        write_waker: None,
    };
    let mut response = VlessResponse::new(inner, Some(super::vision::VisionUnpadder::new(id)))
        .with_padder(Some(super::vision::VisionPadder::new(id)));

    let wake = Arc::new(CountingWake::default());
    let writer_waker = std::task::Waker::from(Arc::clone(&wake));
    let mut writer_cx = std::task::Context::from_waker(&writer_waker);
    let chunk = vec![0x5a; 96 * 1024];
    for _ in 0..2 {
        let polled = std::pin::Pin::new(&mut response).poll_write(&mut writer_cx, &chunk);
        assert!(matches!(polled, std::task::Poll::Ready(Ok(n)) if n == chunk.len()));
    }
    let polled = std::pin::Pin::new(&mut response).poll_write(&mut writer_cx, &chunk);
    assert!(polled.is_pending(), "the writer must be parked");

    response.inner.limit = usize::MAX;
    let reader_wake = Arc::new(CountingWake::default());
    let reader_waker = std::task::Waker::from(Arc::clone(&reader_wake));
    let mut reader_cx = std::task::Context::from_waker(&reader_waker);
    let mut buf = [0u8; 64];
    let _ =
        std::pin::Pin::new(&mut response).poll_read(&mut reader_cx, &mut ReadBuf::new(&mut buf));
    assert!(
        response.pending_write.is_empty(),
        "the read path completed the queued writes"
    );
    assert_eq!(
        wake.0.load(Ordering::SeqCst),
        1,
        "the drain must wake the parked writer exactly once"
    );
    assert_eq!(
        reader_wake.0.load(Ordering::SeqCst),
        0,
        "the reader must not be woken by its own drain"
    );

    let _ =
        std::pin::Pin::new(&mut response).poll_read(&mut reader_cx, &mut ReadBuf::new(&mut buf));
    assert_eq!(
        wake.0.load(Ordering::SeqCst),
        1,
        "nothing is queued any more: no second wake"
    );
}

/// T437 + T514 + T552 together: a writer parked on the `command = 2` flush
/// barrier (the read path is the only one that can complete it) must be woken
/// by the drain and the raw-uplink switch must happen exactly once, after the
/// block left the inner TLS.
#[tokio::test]
async fn read_path_drain_wakes_the_writer_parked_on_the_direct_flush() {
    use svwin_transport::reality::DownlinkSplice;

    let id = uuid();
    let inner = DirectFlushGate::new();
    let splice = DownlinkSplice::with_raw_uplink();
    let mut padder = super::vision::VisionPadder::new(id).with_raw_uplink(true);
    padder.observe(&inner_server_hello());
    let mut response = VlessResponse::new(inner, Some(super::vision::VisionUnpadder::new(id)))
        .with_padder(Some(padder))
        .with_splice(Some(Arc::clone(&splice)));

    let wake = Arc::new(CountingWake::default());
    let writer_waker = std::task::Waker::from(Arc::clone(&wake));
    let mut writer_cx = std::task::Context::from_waker(&writer_waker);
    let app = [0x17u8, 0x03, 0x03, 0x00, 0x04, 1, 2, 3, 4];
    let polled = std::pin::Pin::new(&mut response).poll_write(&mut writer_cx, &app);
    assert!(matches!(polled, std::task::Poll::Ready(Ok(n)) if n == app.len()));
    assert!(
        response.uplink_direct_pending,
        "the command = 2 block is queued behind the flush"
    );

    // The barrier: no payload may be encrypted after the command block.
    let polled = std::pin::Pin::new(&mut response).poll_write(&mut writer_cx, b"AFTER");
    assert!(polled.is_pending(), "the writer must park on the flush");
    assert!(response.inner.flush_waker.is_some());

    // The peer frees the socket; the reader drains the flushed block.
    response.inner.flush_allowed = true;
    let reader_wake = Arc::new(CountingWake::default());
    let reader_waker = std::task::Waker::from(Arc::clone(&reader_wake));
    let mut reader_cx = std::task::Context::from_waker(&reader_waker);
    let mut buf = [0u8; 64];
    let _ =
        std::pin::Pin::new(&mut response).poll_read(&mut reader_cx, &mut ReadBuf::new(&mut buf));
    assert_eq!(
        wake.0.load(Ordering::SeqCst),
        1,
        "the writer parked on the barrier was not woken"
    );
    assert!(
        !response.uplink_direct_pending,
        "the barrier settles after the flush"
    );
    assert!(
        splice.uplink_requested(),
        "the raw uplink switch happens only after the block left the TLS"
    );

    // The writer can continue now: the barrier is gone.
    let polled = std::pin::Pin::new(&mut response).poll_write(&mut writer_cx, b"AFTER");
    assert!(matches!(polled, std::task::Poll::Ready(Ok(5))));
    assert!(
        response.inner.written.ends_with(b"AFTER"),
        "the payload after the barrier reached the inner writer"
    );
}

/// The reverse direction: a writer poll must never touch the reader's
/// registration on the read side. The reader stays parked with its own waker,
/// and a later read-side event still wakes it.
#[tokio::test]
async fn writer_poll_keeps_the_readers_waker() {
    use crate::test_util::GatedStream;

    let gated = GatedStream::new(usize::MAX, vec![0, 0, b'p', b'o', b'n', b'g']);
    let mut response = VlessResponse::new(gated.clone(), None);
    let reader_wake = Arc::new(CountingWake::default());
    let reader_waker = std::task::Waker::from(Arc::clone(&reader_wake));
    let mut reader_cx = std::task::Context::from_waker(&reader_waker);
    let mut buf = [0u8; 16];
    let polled =
        std::pin::Pin::new(&mut response).poll_read(&mut reader_cx, &mut ReadBuf::new(&mut buf));
    assert!(polled.is_pending());
    assert!(
        gated
            .read_waker()
            .expect("the reader registered")
            .will_wake(&reader_waker)
    );

    let writer_waker = std::task::Waker::from(Arc::new(CountingWake::default()));
    let mut writer_cx = std::task::Context::from_waker(&writer_waker);
    let polled = std::pin::Pin::new(&mut response).poll_write(&mut writer_cx, b"ping");
    assert!(matches!(polled, std::task::Poll::Ready(Ok(4))));
    assert!(
        gated
            .read_waker()
            .expect("the read waker is kept")
            .will_wake(&reader_waker),
        "the writer path overwrote the reader's waker"
    );

    gated.writer_done();
    assert_eq!(reader_wake.0.load(Ordering::SeqCst), 1);
    let mut buf = [0u8; 16];
    let mut read_buf = ReadBuf::new(&mut buf);
    let _ = std::pin::Pin::new(&mut response).poll_read(&mut reader_cx, &mut read_buf);
    assert_eq!(read_buf.filled(), b"pong");
}

/// No writer is parked, so a pending request-header write from the read path
/// leaves the reader as the only waiter; the gate wakes it and the reader
/// completes header + downlink.
#[tokio::test]
async fn header_pending_without_a_writer_keeps_the_reader_waker() {
    use crate::test_util::GatedStream;

    let gated = GatedStream::new(4, vec![0, 0, b'o', b'k']);
    gated.writer_done();
    let mut response = VlessResponse::new(gated.clone(), None).with_header(
        super::encoding::RequestHeader::from_slice(b"request header"),
    );
    let reader_wake = Arc::new(CountingWake::default());
    let reader_waker = std::task::Waker::from(Arc::clone(&reader_wake));
    let mut reader_cx = std::task::Context::from_waker(&reader_waker);
    let mut buf = [0u8; 8];
    let polled =
        std::pin::Pin::new(&mut response).poll_read(&mut reader_cx, &mut ReadBuf::new(&mut buf));
    assert!(polled.is_pending());
    assert!(response.header_waker.is_some());

    gated.open();
    assert!(
        reader_wake.0.load(Ordering::SeqCst) >= 1,
        "the gate must wake the reader parked on the header"
    );
    let mut buf = [0u8; 8];
    let mut read_buf = ReadBuf::new(&mut buf);
    let _ = std::pin::Pin::new(&mut response).poll_read(&mut reader_cx, &mut read_buf);
    assert_eq!(read_buf.filled(), b"ok");
}

/// Inner stream that never makes progress and records every poll, to prove the
/// adapter does not spin, retry or self-wake on a stalled socket.
#[derive(Default)]
struct NeverReady {
    read_waker: Option<std::task::Waker>,
    write_waker: Option<std::task::Waker>,
    reads: usize,
    writes: usize,
    flushes: usize,
}

impl AsyncRead for NeverReady {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        _buf: &mut ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.reads += 1;
        self.read_waker = Some(cx.waker().clone());
        std::task::Poll::Pending
    }
}

impl AsyncWrite for NeverReady {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        _buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        self.writes += 1;
        self.write_waker = Some(cx.waker().clone());
        std::task::Poll::Pending
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.flushes += 1;
        self.write_waker = Some(cx.waker().clone());
        std::task::Poll::Pending
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.flushes += 1;
        self.write_waker = Some(cx.waker().clone());
        std::task::Poll::Pending
    }
}

/// A stalled stream is polled exactly once per outer poll: no busy loop and no
/// self-wake. The write-slot registration is the broadcast of both waiting
/// tasks (T597), so waking it must reach the writer and the parked reader.
#[tokio::test]
async fn stalled_stream_polls_do_not_spin_or_self_wake() {
    let mut response = VlessResponse::new(NeverReady::default(), None);
    let reader_wake = Arc::new(CountingWake::default());
    let writer_wake = Arc::new(CountingWake::default());
    let reader_waker = std::task::Waker::from(Arc::clone(&reader_wake));
    let writer_waker = std::task::Waker::from(Arc::clone(&writer_wake));
    let mut reader_cx = std::task::Context::from_waker(&reader_waker);
    let mut writer_cx = std::task::Context::from_waker(&writer_waker);

    for _ in 0..100 {
        let mut buf = [0u8; 16];
        let polled = std::pin::Pin::new(&mut response)
            .poll_read(&mut reader_cx, &mut ReadBuf::new(&mut buf));
        assert!(polled.is_pending());
    }
    assert_eq!(
        response.inner.reads, 100,
        "exactly one inner read per outer poll"
    );
    assert!(
        response
            .inner
            .read_waker
            .as_ref()
            .expect("read waker")
            .will_wake(&reader_waker)
    );

    let polled = std::pin::Pin::new(&mut response).poll_write(&mut writer_cx, b"x");
    assert!(polled.is_pending());
    assert_eq!(response.inner.writes, 1);
    let polled = std::pin::Pin::new(&mut response).poll_flush(&mut writer_cx);
    assert!(polled.is_pending());
    assert_eq!(response.inner.flushes, 1);
    assert_eq!(reader_wake.0.load(Ordering::SeqCst), 0, "no self-wake");
    assert_eq!(writer_wake.0.load(Ordering::SeqCst), 0, "no self-wake");
    // The registration carries both tasks: waking it reaches the writer and
    // the reader parked in the read slot, so cancelling one cannot strand the
    // other (T597).
    response
        .inner
        .write_waker
        .as_ref()
        .expect("write waker")
        .wake_by_ref();
    assert_eq!(
        writer_wake.0.load(Ordering::SeqCst),
        1,
        "the writer is woken"
    );
    assert_eq!(
        reader_wake.0.load(Ordering::SeqCst),
        1,
        "the parked reader is woken"
    );
}

// -- seeded two-task interleaving model --------------------------------------

/// Shared state of the model socket. One waker slot per direction, like a
/// socket: the write slot is shared by `poll_write` and `poll_flush`.
struct DuplexState {
    write_budget: usize,
    write_chunk: usize,
    write_waker: Option<std::task::Waker>,
    flush_allowed: bool,
    /// Bytes accepted by writes but not yet flushed: the peer only sees them
    /// after a successful flush (like a TLS record still in the buffer).
    staged: Vec<u8>,
    /// Prefix of the uplink the peer consumes without echoing it (the VLESS
    /// request header is not part of the echoed body).
    echo_skip: usize,
    read_queue: std::collections::VecDeque<u8>,
    read_chunk: usize,
    read_waker: Option<std::task::Waker>,
}

/// Inner stream of the interleaving model: bounded write budget, partial
/// writes/reads, a gated flush that echoes staged bytes into the read queue,
/// and separate read/write waker slots.
#[derive(Clone)]
struct DuplexModel {
    state: Arc<std::sync::Mutex<DuplexState>>,
}

impl DuplexModel {
    fn new(fuzz: &mut Fuzz) -> Self {
        let mut read_queue = std::collections::VecDeque::new();
        read_queue.push_back(VLESS_VERSION);
        read_queue.push_back(0);
        Self {
            state: Arc::new(std::sync::Mutex::new(DuplexState {
                write_budget: fuzz.below(2048),
                write_chunk: 1 + fuzz.below(8 * 1024),
                write_waker: None,
                flush_allowed: false,
                staged: Vec::new(),
                echo_skip: 0,
                read_queue,
                read_chunk: 1 + fuzz.below(4 * 1024),
                read_waker: None,
            })),
        }
    }

    fn grant(&self, budget: usize) {
        let waker = {
            let mut state = self.state.lock().expect("model");
            state.write_budget = if budget == usize::MAX {
                usize::MAX
            } else {
                state.write_budget.saturating_add(budget)
            };
            state.write_waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    /// The peer consumes (and does not echo) this prefix of the uplink.
    fn skip_echo(&self, bytes: usize) {
        self.state.lock().expect("model").echo_skip = bytes;
    }

    /// Returns `false` when the flush was already allowed (nothing changed).
    fn allow_flush(&self) -> bool {
        let waker = {
            let mut state = self.state.lock().expect("model");
            if state.flush_allowed {
                return false;
            }
            state.flush_allowed = true;
            state.write_waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
        true
    }
}

impl AsyncWrite for DuplexModel {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let mut state = self.state.lock().expect("model");
        if state.write_budget == 0 {
            state.write_waker = Some(cx.waker().clone());
            return std::task::Poll::Pending;
        }
        let take = buf.len().min(state.write_budget).min(state.write_chunk);
        state.staged.extend_from_slice(&buf[..take]);
        state.write_budget -= take;
        std::task::Poll::Ready(Ok(take))
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let read_waker = {
            let mut state = self.state.lock().expect("model");
            if !state.flush_allowed {
                state.write_waker = Some(cx.waker().clone());
                return std::task::Poll::Pending;
            }
            // The peer receives everything staged so far, in order.
            let staged = std::mem::take(&mut state.staged);
            let skip = state.echo_skip.min(staged.len());
            state.echo_skip -= skip;
            state.read_queue.extend(staged[skip..].iter().copied());
            state.read_waker.take()
        };
        if let Some(waker) = read_waker {
            waker.wake();
        }
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

impl AsyncRead for DuplexModel {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let mut state = self.state.lock().expect("model");
        if state.read_queue.is_empty() {
            state.read_waker = Some(cx.waker().clone());
            return std::task::Poll::Pending;
        }
        let take = buf
            .remaining()
            .min(state.read_queue.len())
            .min(state.read_chunk);
        for _ in 0..take {
            let byte = state.read_queue.pop_front().expect("checked length");
            buf.put_slice(&[byte]);
        }
        std::task::Poll::Ready(Ok(()))
    }
}

struct ModelWriter {
    payload: Vec<u8>,
    pos: usize,
    flushed: bool,
}

impl ModelWriter {
    fn done(&self) -> bool {
        self.pos == self.payload.len() && self.flushed
    }

    fn poll(
        &mut self,
        half: &mut tokio::io::WriteHalf<VlessResponse<DuplexModel>>,
        cx: &mut std::task::Context<'_>,
    ) {
        if self.pos < self.payload.len() {
            match std::pin::Pin::new(half).poll_write(cx, &self.payload[self.pos..]) {
                std::task::Poll::Ready(Ok(0)) => panic!("the inner writer accepted nothing"),
                std::task::Poll::Ready(Ok(written)) => {
                    self.pos += written;
                    cx.waker().wake_by_ref();
                }
                std::task::Poll::Ready(Err(error)) => panic!("writer: {error}"),
                std::task::Poll::Pending => {}
            }
        } else if !self.flushed {
            match std::pin::Pin::new(half).poll_flush(cx) {
                std::task::Poll::Ready(Ok(())) => {
                    self.flushed = true;
                    cx.waker().wake_by_ref();
                }
                std::task::Poll::Ready(Err(error)) => panic!("flush: {error}"),
                std::task::Poll::Pending => {}
            }
        }
    }

    /// Direct poll of the response (the cancellation model keeps both tasks
    /// and the stream in one place so it can inspect the stream's state).
    fn poll_response(
        &mut self,
        response: &mut VlessResponse<DuplexModel>,
        cx: &mut std::task::Context<'_>,
    ) {
        if self.pos < self.payload.len() {
            match std::pin::Pin::new(&mut *response).poll_write(cx, &self.payload[self.pos..]) {
                std::task::Poll::Ready(Ok(0)) => panic!("the inner writer accepted nothing"),
                std::task::Poll::Ready(Ok(written)) => {
                    self.pos += written;
                    cx.waker().wake_by_ref();
                }
                std::task::Poll::Ready(Err(error)) => panic!("writer: {error}"),
                std::task::Poll::Pending => {}
            }
        } else if !self.flushed {
            match std::pin::Pin::new(&mut *response).poll_flush(cx) {
                std::task::Poll::Ready(Ok(())) => {
                    self.flushed = true;
                    cx.waker().wake_by_ref();
                }
                std::task::Poll::Ready(Err(error)) => panic!("flush: {error}"),
                std::task::Poll::Pending => {}
            }
        }
    }
}

struct ModelReader {
    want: usize,
    got: Vec<u8>,
    eof: bool,
}

impl ModelReader {
    fn done(&self) -> bool {
        self.got.len() >= self.want || self.eof
    }

    fn poll(
        &mut self,
        half: &mut tokio::io::ReadHalf<VlessResponse<DuplexModel>>,
        cx: &mut std::task::Context<'_>,
    ) {
        let want = (self.want - self.got.len()).min(4096);
        let mut buf = vec![0u8; want];
        let mut read_buf = ReadBuf::new(&mut buf);
        match std::pin::Pin::new(half).poll_read(cx, &mut read_buf) {
            std::task::Poll::Ready(Ok(())) => {
                let filled = read_buf.filled();
                if filled.is_empty() {
                    self.eof = true;
                } else {
                    self.got.extend_from_slice(filled);
                    cx.waker().wake_by_ref();
                }
            }
            std::task::Poll::Ready(Err(error)) => panic!("reader: {error}"),
            std::task::Poll::Pending => {}
        }
    }

    /// Direct poll of the response (see [`ModelWriter::poll_response`]).
    fn poll_response(
        &mut self,
        response: &mut VlessResponse<DuplexModel>,
        cx: &mut std::task::Context<'_>,
    ) {
        let want = (self.want - self.got.len()).min(4096);
        let mut buf = vec![0u8; want];
        let mut read_buf = ReadBuf::new(&mut buf);
        match std::pin::Pin::new(&mut *response).poll_read(cx, &mut read_buf) {
            std::task::Poll::Ready(Ok(())) => {
                let filled = read_buf.filled();
                if filled.is_empty() {
                    self.eof = true;
                } else {
                    self.got.extend_from_slice(filled);
                    cx.waker().wake_by_ref();
                }
            }
            std::task::Poll::Ready(Err(error)) => panic!("reader: {error}"),
            std::task::Poll::Pending => {}
        }
    }
}

/// Builds the `VlessResponse` under the interleaving models: seeded Vision
/// padding (or raw passthrough) and an optional lazy request header.
fn model_response(
    fuzz: &mut Fuzz,
    raw: bool,
    with_header: bool,
) -> (DuplexModel, VlessResponse<DuplexModel>) {
    let id = uuid();
    let model = DuplexModel::new(fuzz);
    let padder = {
        let mut padder = super::vision::VisionPadder::new(id);
        if raw {
            // Drive the detection window to its end: the write path is raw
            // passthrough from the first byte (the T552 branch).
            let mut scratch = BytesMut::new();
            for _ in 0..9 {
                padder.observe(b"plain traffic");
                padder.encode_into(b"plain traffic", &mut scratch);
                scratch.clear();
            }
            assert!(!padder.is_padding());
        }
        padder
    };
    let unpadder = (!raw).then(|| super::vision::VisionUnpadder::new(id));
    let mut response = VlessResponse::new(model.clone(), unpadder).with_padder(Some(padder));
    if with_header {
        // The lazy request header shares the write slot with the body: the
        // header-pending path parks the reader while the writer owns it (T322).
        response = response.with_header(super::encoding::RequestHeader::from_slice(
            b"request header",
        ));
        model.skip_echo(b"request header".len());
    }
    (model, response)
}

/// Runs one seeded interleaving of a writer and a reader on the two halves of
/// a `VlessResponse`, with an environment that opens the write budget and the
/// flush gate at seeded moments. A task that returns `Pending` may only be
/// polled again after its waker was called; if the environment has nothing
/// left to grant and a task is still parked, a wake was lost: the test panics
/// with the full state instead of hanging.
fn run_duplex_model(seed: u64, raw: bool, with_header: bool) {
    let mut fuzz = Fuzz::new(seed * 8 + u64::from(raw) * 3 + 1);
    let (model, response) = model_response(&mut fuzz, raw, with_header);
    let (mut read_half, mut write_half) = tokio::io::split(response);

    let payload = stress_payload(seed + 11, 32 * 1024);
    let mut writer = ModelWriter {
        payload: payload.clone(),
        pos: 0,
        flushed: false,
    };
    let mut reader = ModelReader {
        want: payload.len(),
        got: Vec::new(),
        eof: false,
    };

    let writer_wake = Arc::new(CountingWake::default());
    let reader_wake = Arc::new(CountingWake::default());
    let writer_waker = std::task::Waker::from(Arc::clone(&writer_wake));
    let reader_waker = std::task::Waker::from(Arc::clone(&reader_wake));
    let mut writer_cx = std::task::Context::from_waker(&writer_waker);
    let mut reader_cx = std::task::Context::from_waker(&reader_waker);
    let mut writer_seen = 0usize;
    let mut reader_seen = 0usize;
    // A fresh task is runnable.
    writer_wake.0.fetch_add(1, Ordering::SeqCst);
    reader_wake.0.fetch_add(1, Ordering::SeqCst);

    let mut env_steps = 0usize;
    let mut polls = 0usize;
    loop {
        polls += 1;
        assert!(
            polls < 500_000,
            "seed {seed} raw {raw}: no progress in {polls} polls"
        );
        let writer_count = writer_wake.0.load(Ordering::SeqCst);
        let reader_count = reader_wake.0.load(Ordering::SeqCst);
        let writer_runnable = !writer.done() && writer_count > writer_seen;
        let reader_runnable = !reader.done() && reader_count > reader_seen;
        if writer_runnable || reader_runnable {
            if writer_runnable {
                writer_seen = writer_count;
            }
            if reader_runnable {
                reader_seen = reader_count;
            }
            // Seeded order; a task woken by the first poll stays runnable
            // because its count was snapshotted before.
            if fuzz.below(2) == 0 {
                if reader_runnable {
                    reader.poll(&mut read_half, &mut reader_cx);
                }
                if writer_runnable {
                    writer.poll(&mut write_half, &mut writer_cx);
                }
            } else {
                if writer_runnable {
                    writer.poll(&mut write_half, &mut writer_cx);
                }
                if reader_runnable {
                    reader.poll(&mut read_half, &mut reader_cx);
                }
            }
            continue;
        }
        if writer.done() && reader.done() {
            break;
        }
        env_steps += 1;
        assert!(
            env_steps < 10_000,
            "seed {seed} raw {raw}: the environment ran out"
        );
        let action = if env_steps > 40 {
            2u8
        } else {
            fuzz.below(3) as u8
        };
        {
            let state = model.state.lock().expect("model");
            let can_grant = state.write_budget < usize::MAX;
            let can_flush = !state.flush_allowed;
            drop(state);
            assert!(
                can_grant || can_flush,
                "seed {seed} raw {raw}: deadlock: {}",
                {
                    let state = model.state.lock().expect("model");
                    format!(
                        "writer {}/{}, flushed {} · reader {}/{}, eof {} · budget {} flush {} \
                     staged {} queued {} · wakers write {} read {}",
                        writer.pos,
                        writer.payload.len(),
                        writer.flushed,
                        reader.got.len(),
                        reader.want,
                        reader.eof,
                        state.write_budget,
                        state.flush_allowed,
                        state.staged.len(),
                        state.read_queue.len(),
                        state.write_waker.is_some(),
                        state.read_waker.is_some(),
                    )
                }
            );
            if can_grant && (action == 0 || action == 2) {
                model.grant(if action == 2 {
                    usize::MAX
                } else {
                    1 + fuzz.below(8 * 1024)
                });
            }
            if can_flush && (action == 1 || action == 2) {
                model.allow_flush();
            }
        }
    }
    assert_eq!(reader.got, payload, "seed {seed} raw {raw}: bytes changed");
    assert!(
        model.state.lock().expect("model").staged.is_empty(),
        "seed {seed} raw {raw}: unflushed bytes left"
    );
}

/// The seeded interleaving model over 100 seeds: padded/raw-passthrough and
/// with/without the lazy request header.
#[test]
fn seeded_duplex_interleavings_never_lose_a_wake() {
    for seed in 0..100u64 {
        for raw in [false, true] {
            for with_header in [false, true] {
                run_duplex_model(seed, raw, with_header);
            }
        }
    }
}

/// Cancellation variant of the interleaving model (T597).
///
/// The writer is abandoned at `cancel_at` polls (its future is never polled
/// again, but its waker clones stay in the inner slots), then the environment
/// frees the socket completely. The reader must still be able to drain
/// `pending_write` and flush `uplink_dirty`: if it is parked behind the dead
/// writer's registration, that state stays forever and the model reports it
/// instead of hanging.
fn run_cancel_model(seed: u64, raw: bool, with_header: bool, cancel_at: usize) {
    let mut fuzz = Fuzz::new(seed * 13 + u64::from(raw) * 5 + 1);
    let (model, mut response) = model_response(&mut fuzz, raw, with_header);
    let payload = stress_payload(seed + 17, 32 * 1024);
    let mut writer = ModelWriter {
        payload,
        pos: 0,
        flushed: false,
    };
    let mut reader = ModelReader {
        want: 32 * 1024,
        got: Vec::new(),
        eof: false,
    };

    let writer_wake = Arc::new(CountingWake::default());
    let reader_wake = Arc::new(CountingWake::default());
    let writer_waker = std::task::Waker::from(Arc::clone(&writer_wake));
    let reader_waker = std::task::Waker::from(Arc::clone(&reader_wake));
    let mut writer_cx = std::task::Context::from_waker(&writer_waker);
    let mut reader_cx = std::task::Context::from_waker(&reader_waker);
    let mut writer_seen = 0usize;
    let mut reader_seen = 0usize;
    // A fresh task is runnable.
    writer_wake.0.fetch_add(1, Ordering::SeqCst);
    reader_wake.0.fetch_add(1, Ordering::SeqCst);

    let mut writer_cancelled = false;
    let mut polls = 0usize;
    loop {
        polls += 1;
        assert!(
            polls < 200_000,
            "seed {seed} raw {raw} header {with_header} cancel {cancel_at}: no progress"
        );
        let writer_count = writer_wake.0.load(Ordering::SeqCst);
        let reader_count = reader_wake.0.load(Ordering::SeqCst);
        let writer_runnable = !writer_cancelled && !writer.done() && writer_count > writer_seen;
        let reader_runnable = !reader.done() && reader_count > reader_seen;
        if !writer_cancelled && polls >= cancel_at && !writer_runnable && !writer.done() {
            // Cancel a *parked* writer (the T588 §5 scenario): its last poll
            // returned Pending, so it left a registration in the write slot.
            // The environment then frees the socket completely, but the wake
            // can only reach wakers registered in the inner slots.
            writer_cancelled = true;
            model.grant(usize::MAX);
            model.allow_flush();
            // The grant may have woken a task: re-read the wake counts on the
            // next iteration instead of using the pre-grant snapshot.
            continue;
        }
        if writer_runnable || reader_runnable {
            if writer_runnable {
                writer_seen = writer_count;
            }
            if reader_runnable {
                reader_seen = reader_count;
            }
            // Seeded order; a task woken by the first poll stays runnable
            // because its count was snapshotted before.
            if fuzz.below(2) == 0 {
                if reader_runnable {
                    reader.poll_response(&mut response, &mut reader_cx);
                }
                if writer_runnable {
                    writer.poll_response(&mut response, &mut writer_cx);
                }
            } else {
                if writer_runnable {
                    writer.poll_response(&mut response, &mut writer_cx);
                }
                if reader_runnable {
                    reader.poll_response(&mut response, &mut reader_cx);
                }
            }
            continue;
        }
        if writer_cancelled {
            // Quiescent: nothing can run again. Every uplink byte the writer
            // left behind must have been drained and flushed by the reader;
            // otherwise the reader is parked behind a dead registration.
            let state = model.state.lock().expect("model");
            let summary = format!(
                "writer {}/{} flushed {} · reader {}/{} eof {} · write_waker {} \
                 · write_slot {} read_slot {} · budget {} flush {} \
                 staged {} queued {}",
                writer.pos,
                writer.payload.len(),
                writer.flushed,
                reader.got.len(),
                reader.want,
                reader.eof,
                response.write_waker.is_some(),
                state.write_waker.is_some(),
                state.read_waker.is_some(),
                state.write_budget,
                state.flush_allowed,
                state.staged.len(),
                state.read_queue.len(),
            );
            drop(state);
            assert!(
                response.pending_write.is_empty() && !response.uplink_dirty,
                "seed {seed} raw {raw} header {with_header} cancel {cancel_at}: the reader \
                 was left behind the aborted writer's dead registration: pending {} dirty {} \
                 · {summary}",
                response.pending_write.len(),
                response.uplink_dirty,
            );
            break;
        }
        if writer.done() {
            // The writer finished before the seeded cancellation point: there
            // is no parked writer to cancel in this run.
            break;
        }
        // No cancellation yet: the environment grants as in the duplex model.
        let action = if polls > 400 { 2 } else { fuzz.below(3) as u8 };
        let (can_grant, can_flush) = {
            let state = model.state.lock().expect("model");
            (state.write_budget < usize::MAX, !state.flush_allowed)
        };
        assert!(
            can_grant || can_flush,
            "seed {seed} raw {raw}: deadlock before cancellation"
        );
        if can_grant && (action == 0 || action == 2) {
            model.grant(if action == 2 {
                usize::MAX
            } else {
                1 + fuzz.below(8 * 1024)
            });
        }
        if can_flush && (action == 1 || action == 2) {
            model.allow_flush();
        }
    }
}

/// The cancellation model over seeds and cancel points: whoever registers last
/// in the single write slot, abandoning one task must never leave the other
/// parked with uplink work it can no longer finish.
#[test]
fn seeded_writer_cancellation_never_loses_a_reader_wake() {
    for seed in 0..100u64 {
        for raw in [false, true] {
            for with_header in [false, true] {
                for cancel_at in [2, 5, 11, 23, 47, 97] {
                    run_cancel_model(seed, raw, with_header, cancel_at);
                }
            }
        }
    }
}

// -- full-duplex backpressure ------------------------------------------------

/// One full-duplex session through Vision with an 8 KiB inner buffer: the
/// writer sends `total` bytes in seeded chunks while the reader drains the
/// echo concurrently (two tasks). Every byte must return in order and the
/// whole thing must finish: a lost wake or a deadlock trips the timeout.
async fn split_halves_round_trip(total: usize, seed: u64) {
    let id = uuid();
    let (mut server, client) = tokio::io::duplex(8 * 1024);
    let echo = tokio::spawn(async move {
        server.write_all(&[0, 0]).await.expect("response header");
        let mut buf = vec![0u8; 4 * 1024];
        loop {
            match server.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(read) => {
                    if server.write_all(&buf[..read]).await.is_err() {
                        return;
                    }
                }
            }
        }
    });
    let response = VlessResponse::new(client, Some(super::vision::VisionUnpadder::new(id)))
        .with_padder(Some(super::vision::VisionPadder::new(id)));
    let (mut read_half, mut write_half) = tokio::io::split(response);
    let payload = stress_payload(seed, total);
    let expected = payload.clone();
    let reader_expected = expected.clone();
    let mut write_fuzz = Fuzz::new(seed ^ 0x51_7e);
    let mut read_fuzz = Fuzz::new(seed ^ 0x0d_a7);
    let writer = tokio::spawn(async move {
        let mut rest = &payload[..];
        while !rest.is_empty() {
            let take = (1 + write_fuzz.below(64 * 1024)).min(rest.len());
            let (chunk, tail) = rest.split_at(take);
            write_half.write_all(chunk).await.expect("write");
            rest = tail;
        }
        write_half.flush().await.expect("flush");
    });
    let reader = tokio::spawn(async move {
        let mut got = Vec::with_capacity(reader_expected.len());
        let mut buf = vec![0u8; 1 + read_fuzz.below(64 * 1024)];
        while got.len() < reader_expected.len() {
            let want = (1 + read_fuzz.below(buf.len())).min(reader_expected.len() - got.len());
            let read = read_half.read(&mut buf[..want]).await.expect("read");
            assert!(
                read > 0,
                "stream ended after {} of {}",
                got.len(),
                reader_expected.len()
            );
            got.extend_from_slice(&buf[..read]);
        }
        got
    });
    let got = tokio::time::timeout(Duration::from_secs(120), async {
        let (writer, reader) = tokio::join!(writer, reader);
        writer.expect("writer task");
        reader.expect("reader task")
    })
    .await
    .expect("the split-half duplex must not deadlock");
    assert_eq!(got, expected, "seed {seed}");
    echo.abort();
}

#[tokio::test]
async fn split_halves_under_backpressure_preserve_every_byte() {
    split_halves_round_trip(1024 * 1024, 0x5620).await;
}

/// Load: the same round trip at `SVWIN_STRESS_MIB` (16 MiB default) over
/// `SVWIN_STRESS_CONNS` sessions. Run with `--ignored --test-threads=1`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "load: SVWIN_STRESS_MIB (default 16) full-duplex through Vision on an 8 KiB inner buffer"]
async fn vless_stress_duplex_backpressure_16mib() {
    let mib = env_usize("SVWIN_STRESS_MIB", 16);
    let conns = env_usize("SVWIN_STRESS_CONNS", 3).max(1);
    for seed in 0..conns {
        split_halves_round_trip(mib * 1024 * 1024, seed as u64 + 0x5620).await;
    }
}

// -- Vision -> raw switch ----------------------------------------------------

/// The write side crosses the Vision -> raw switch (command = 2 with a raw
/// uplink) and the read side processes the same command block: both directions
/// stay byte exact, the uplink switch is requested only after the block left
/// the TLS and the downlink splice is requested when the unpadder sees it.
#[tokio::test]
async fn vision_to_raw_switch_preserves_both_directions() {
    use svwin_transport::reality::DownlinkSplice;

    let id = uuid();
    // Large inner buffers: this test writes everything before it reads, so the
    // echo must fit in both directions without the reader running.
    let (mut server, client) = tokio::io::duplex(1024 * 1024);
    let echo = tokio::spawn(async move {
        server.write_all(&[0, 0]).await.expect("response header");
        let mut buf = vec![0u8; 8 * 1024];
        loop {
            match server.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(read) => {
                    if server.write_all(&buf[..read]).await.is_err() {
                        return;
                    }
                }
            }
        }
    });
    let splice = DownlinkSplice::with_raw_uplink();
    let mut padder = super::vision::VisionPadder::new(id).with_raw_uplink(true);
    padder.observe(&inner_server_hello());
    let mut response = VlessResponse::new(client, Some(super::vision::VisionUnpadder::new(id)))
        .with_padder(Some(padder))
        .with_splice(Some(Arc::clone(&splice)));

    // A complete inner TLS application record: the padder ends the padding
    // phase with command = 2 (XTLS direct copy) on this write.
    let record = [0x17u8, 0x03, 0x03, 0x00, 0x04, 1, 2, 3, 4];
    let raw_tail: Vec<u8> = (0..64 * 1024).map(|index| (index % 251) as u8).collect();
    let mut expected = record.to_vec();
    expected.extend_from_slice(&raw_tail);

    response.write_all(&record).await.expect("record");
    assert!(
        splice.uplink_requested(),
        "the command block was flushed by the write path"
    );
    response.write_all(&raw_tail).await.expect("raw tail");
    response.flush().await.expect("flush");

    let mut got = vec![0u8; expected.len()];
    tokio::time::timeout(Duration::from_secs(10), response.read_exact(&mut got))
        .await
        .expect("the downlink must cross the raw switch without stalling")
        .expect("read");
    assert_eq!(got, expected);
    assert!(
        splice.requested(),
        "the downlink unpadder saw command = 2 and requested the raw switch"
    );
    echo.abort();
}

// -- abort ------------------------------------------------------------------

/// Aborting the reader must not wedge the writer: the write half keeps its own
/// registration and finishes against a peer that keeps draining.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn aborting_the_reader_does_not_wedge_the_writer() {
    let id = uuid();
    let (mut server, client) = tokio::io::duplex(8 * 1024);
    let sink = tokio::spawn(async move {
        let mut buf = vec![0u8; 4 * 1024];
        loop {
            match server.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(_) => {}
            }
        }
    });
    let stats = Arc::new(ReadStats::default());
    let inner = CountingRead {
        inner: client,
        stats: Arc::clone(&stats),
    };
    let response = VlessResponse::new(inner, Some(super::vision::VisionUnpadder::new(id)))
        .with_padder(Some(super::vision::VisionPadder::new(id)));
    let (mut read_half, mut write_half) = tokio::io::split(response);
    let reader = tokio::spawn(async move {
        let mut buf = [0u8; 64];
        loop {
            if read_half.read(&mut buf).await.unwrap_or(0) == 0 {
                return;
            }
        }
    });
    crate::test_util::wait_until(
        || stats.calls.load(Ordering::Relaxed) > 0,
        "the reader to park",
    )
    .await;
    reader.abort();
    let payload = stress_payload(0x5621, 2 * 1024 * 1024);
    tokio::time::timeout(Duration::from_secs(30), async {
        write_half.write_all(&payload).await.expect("write");
        write_half.flush().await.expect("flush");
        write_half.shutdown().await.expect("shutdown");
    })
    .await
    .expect("the writer must not depend on the aborted reader");
    sink.abort();
}

/// Aborting the writer after `write_all` returned (bytes accepted, tail not
/// flushed) loses nothing: the read path drains and flushes the queued uplink
/// (T288/T289/T552) and the echo comes back complete.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn aborting_the_writer_after_accepted_bytes_loses_nothing() {
    let id = uuid();
    let (mut server, client) = tokio::io::duplex(8 * 1024);
    let echo = tokio::spawn(async move {
        server.write_all(&[0, 0]).await.expect("response header");
        let mut buf = vec![0u8; 4 * 1024];
        loop {
            match server.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(read) => {
                    if server.write_all(&buf[..read]).await.is_err() {
                        return;
                    }
                }
            }
        }
    });
    let response = VlessResponse::new(client, Some(super::vision::VisionUnpadder::new(id)))
        .with_padder(Some(super::vision::VisionPadder::new(id)));
    let (mut read_half, mut write_half) = tokio::io::split(response);
    let payload = stress_payload(0x5622, 32 * 1024);
    let expected = payload.clone();
    let (accepted, accepted_rx) = oneshot::channel();
    let writer = tokio::spawn(async move {
        write_half.write_all(&payload).await.expect("write");
        let _ = accepted.send(());
        // Cancelled here: no flush, no shutdown.
        std::future::pending::<()>().await;
    });
    accepted_rx.await.expect("the writer accepted the bytes");
    writer.abort();

    let mut got = vec![0u8; expected.len()];
    tokio::time::timeout(Duration::from_secs(30), read_half.read_exact(&mut got))
        .await
        .expect("the read path must flush the aborted writer's tail")
        .expect("read");
    assert_eq!(got, expected);
    echo.abort();
}

/// A writer cancelled while parked in the request-header write must not take
/// the reader's only wake with it: both tasks wait on the same single write
/// slot of the inner stream, so whichever registers last must wake both.
#[tokio::test]
async fn aborting_the_writer_parked_in_the_header_does_not_wedge_the_reader() {
    use crate::test_util::GatedStream;

    let gated = GatedStream::new(4, vec![0, 0, b'o', b'k']);
    gated.writer_done();
    let mut response = VlessResponse::new(gated.clone(), None).with_header(
        super::encoding::RequestHeader::from_slice(b"request header"),
    );

    // The reader parks on the header first: it owns `header_waker` and the
    // write slot holds its waker.
    let reader_wake = Arc::new(CountingWake::default());
    let reader_waker = std::task::Waker::from(Arc::clone(&reader_wake));
    let mut reader_cx = std::task::Context::from_waker(&reader_waker);
    let mut buf = [0u8; 8];
    let polled =
        std::pin::Pin::new(&mut response).poll_read(&mut reader_cx, &mut ReadBuf::new(&mut buf));
    assert!(polled.is_pending());

    // The writer parks in the same header write and overwrites the slot.
    let writer_wake = Arc::new(CountingWake::default());
    let writer_waker = std::task::Waker::from(Arc::clone(&writer_wake));
    let mut writer_cx = std::task::Context::from_waker(&writer_waker);
    let polled = std::pin::Pin::new(&mut response).poll_write(&mut writer_cx, b"x");
    assert!(polled.is_pending());

    // The writer task is cancelled here: the clone of its waker inside the
    // inner slot stays but will never be polled again.
    gated.open();
    assert!(
        reader_wake.0.load(Ordering::SeqCst) >= 1,
        "the reader was left behind the aborted writer's dead registration"
    );
    let mut buf = [0u8; 8];
    let mut read_buf = ReadBuf::new(&mut buf);
    let _ = std::pin::Pin::new(&mut response).poll_read(&mut reader_cx, &mut read_buf);
    assert_eq!(read_buf.filled(), b"ok");
}

// ---- T588: the drain path shares the same single write slot -----------------
//
// T562 fixed the request-header write: it registers a broadcast, so a
// cancelled writer cannot strand a reader parked on the same slot. The drain
// path (`drain_uplink_from_read` -> `poll_drain_pending`) still registers the
// parked writer's raw waker: if that writer is cancelled while the reader is
// draining its queue into a full socket, the writable event wakes only the dead
// writer and the reader sleeps forever. These oracles drive exactly that
// interleaving: writer parks on the drain, is abandoned, reader parks behind
// its registration, the socket opens.

/// Inner stream of the drain-cancellation oracle: one write-waker slot that a
/// bounded write side (or a gated flush) parks, and a read side that hands out
/// the response header once and then parks in its own slot.
#[derive(Clone)]
struct DrainGate {
    state: Arc<std::sync::Mutex<DrainGateState>>,
}

struct DrainGateState {
    written: usize,
    limit: usize,
    flush_allowed: bool,
    write_waker: Option<std::task::Waker>,
    read_queue: std::collections::VecDeque<u8>,
    read_waker: Option<std::task::Waker>,
}

impl DrainGate {
    fn new(limit: usize, flush_allowed: bool, response: Vec<u8>) -> Self {
        Self {
            state: Arc::new(std::sync::Mutex::new(DrainGateState {
                written: 0,
                limit,
                flush_allowed,
                write_waker: None,
                read_queue: response.into(),
                read_waker: None,
            })),
        }
    }

    /// The peer frees the socket: writes/flushes are accepted and the parked
    /// waker fires (like tokio's readiness, once per registration).
    fn open(&self) {
        let waker = {
            let mut state = self.state.lock().expect("drain gate");
            state.limit = usize::MAX;
            state.flush_allowed = true;
            state.write_waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    fn write_waker(&self) -> Option<std::task::Waker> {
        self.state.lock().expect("drain gate").write_waker.clone()
    }

    fn read_waker(&self) -> Option<std::task::Waker> {
        self.state.lock().expect("drain gate").read_waker.clone()
    }
}

impl AsyncWrite for DrainGate {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let mut state = self.state.lock().expect("drain gate");
        state.write_waker = Some(cx.waker().clone());
        if state.written >= state.limit {
            return std::task::Poll::Pending;
        }
        let take = buf.len().min(state.limit - state.written);
        state.written += take;
        std::task::Poll::Ready(Ok(take))
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let mut state = self.state.lock().expect("drain gate");
        state.write_waker = Some(cx.waker().clone());
        if state.flush_allowed {
            std::task::Poll::Ready(Ok(()))
        } else {
            std::task::Poll::Pending
        }
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

impl AsyncRead for DrainGate {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let mut state = self.state.lock().expect("drain gate");
        if state.read_queue.is_empty() {
            state.read_waker = Some(cx.waker().clone());
            return std::task::Poll::Pending;
        }
        let take = buf.remaining().min(state.read_queue.len());
        for _ in 0..take {
            let byte = state.read_queue.pop_front().expect("checked length");
            buf.put_slice(&[byte]);
        }
        std::task::Poll::Ready(Ok(()))
    }
}

/// A writer cancelled while parked on the `pending_write` drain must not take
/// the reader's only wake with it: the reader drains under the writer's
/// registration (T316), and when that writer is gone the writable event must
/// still reach the reader.
#[tokio::test]
async fn aborting_the_writer_parked_in_the_drain_does_not_wedge_the_reader() {
    let id = uuid();
    // Bounded write side: parks after 1 KiB; the read side has the response
    // header ready and then parks.
    let inner = DrainGate::new(1024, true, vec![0, 0]);
    let mut response =
        VlessResponse::new(inner.clone(), Some(super::vision::VisionUnpadder::new(id)))
            .with_padder(Some(super::vision::VisionPadder::new(id)));

    let writer_wake = Arc::new(CountingWake::default());
    let writer_waker = std::task::Waker::from(Arc::clone(&writer_wake));
    let mut writer_cx = std::task::Context::from_waker(&writer_waker);
    let chunk = vec![0x5a; 96 * 1024];
    let polled = std::pin::Pin::new(&mut response).poll_write(&mut writer_cx, &chunk);
    assert!(matches!(polled, std::task::Poll::Ready(Ok(n)) if n == chunk.len()));
    let polled = std::pin::Pin::new(&mut response).poll_flush(&mut writer_cx);
    assert!(
        polled.is_pending(),
        "the writer must be parked on the drain"
    );
    assert!(response.write_waker.is_some());
    assert!(
        inner.write_waker().is_some(),
        "the writer owns the write slot"
    );

    // The writer task is cancelled here: the clone of its waker inside the
    // inner slot stays but will never be polled again.
    let reader_wake = Arc::new(CountingWake::default());
    let reader_waker = std::task::Waker::from(Arc::clone(&reader_wake));
    let mut reader_cx = std::task::Context::from_waker(&reader_waker);
    let mut buf = [0u8; 64];
    let polled =
        std::pin::Pin::new(&mut response).poll_read(&mut reader_cx, &mut ReadBuf::new(&mut buf));
    assert!(polled.is_pending(), "the reader must be parked on the wire");
    assert!(
        !response.pending_write.is_empty(),
        "the queue must still hold bytes"
    );

    inner.open();
    assert!(
        reader_wake.0.load(Ordering::SeqCst) >= 1,
        "the reader was left behind the aborted writer's dead drain registration"
    );

    // The woken reader completes the drain on its next poll.
    let mut buf = [0u8; 64];
    let _ =
        std::pin::Pin::new(&mut response).poll_read(&mut reader_cx, &mut ReadBuf::new(&mut buf));
    assert!(
        response.pending_write.is_empty(),
        "the drain must complete after the socket opened"
    );
}

/// Same loss on the flush leg of the drain: the writer is parked on the inner
/// flush of already-written bytes, is cancelled, and the reader drains the
/// flush under the dead registration.
#[tokio::test]
async fn aborting_the_writer_parked_on_the_drain_flush_does_not_wedge_the_reader() {
    let id = uuid();
    // The write side accepts everything; the flush is gated.
    let inner = DrainGate::new(usize::MAX, false, vec![0, 0]);
    let mut response =
        VlessResponse::new(inner.clone(), Some(super::vision::VisionUnpadder::new(id)))
            .with_padder(Some(super::vision::VisionPadder::new(id)));

    let writer_wake = Arc::new(CountingWake::default());
    let writer_waker = std::task::Waker::from(Arc::clone(&writer_wake));
    let mut writer_cx = std::task::Context::from_waker(&writer_waker);
    let chunk = vec![0x5a; 96 * 1024];
    let polled = std::pin::Pin::new(&mut response).poll_write(&mut writer_cx, &chunk);
    assert!(matches!(polled, std::task::Poll::Ready(Ok(n)) if n == chunk.len()));
    let polled = std::pin::Pin::new(&mut response).poll_flush(&mut writer_cx);
    assert!(
        polled.is_pending(),
        "the writer must be parked on the flush"
    );
    assert!(response.uplink_dirty);

    // The writer task is cancelled: its waker stays in the inner slot.
    let reader_wake = Arc::new(CountingWake::default());
    let reader_waker = std::task::Waker::from(Arc::clone(&reader_wake));
    let mut reader_cx = std::task::Context::from_waker(&reader_waker);
    let mut buf = [0u8; 64];
    let polled =
        std::pin::Pin::new(&mut response).poll_read(&mut reader_cx, &mut ReadBuf::new(&mut buf));
    assert!(polled.is_pending(), "the reader must be parked on the wire");

    inner.open();
    assert!(
        reader_wake.0.load(Ordering::SeqCst) >= 1,
        "the reader was left behind the aborted writer's dead flush registration"
    );
    let mut buf = [0u8; 64];
    let _ =
        std::pin::Pin::new(&mut response).poll_read(&mut reader_cx, &mut ReadBuf::new(&mut buf));
    assert!(
        !response.uplink_dirty,
        "the flush must complete after the socket opened"
    );
}

// ---- T597: writer-first registration ---------------------------------------
//
// T588 fixed the ordering "reader drains while the writer is parked": the drain
// registers a broadcast holding both. The reverse ordering was left open: the
// reader is already parked in its read slot when the writer registers its raw
// waker in the single write slot (the final flush of `poll_flush`, a direct
// body write, `poll_shutdown`). Cancelling that writer leaves a dead waker in
// the slot, and the writable event that the reader needs to finish the uplink
// wakes only the dead task. These oracles drive the writer-first ordering.

/// T597: the reader is parked first; the writer then parks in the inner flush
/// of `poll_drain_pending` with a raw registration and is cancelled. The
/// writable event must still reach the reader, which is the only task left that
/// can flush the uplink.
#[tokio::test]
async fn aborting_the_writer_parked_on_the_final_flush_does_not_wedge_the_reader() {
    // The write side accepts everything; the flush is gated.
    let inner = DrainGate::new(usize::MAX, false, vec![0, 0]);
    let mut response = VlessResponse::new(inner.clone(), None);

    // The reader parks first: no uplink work, the response header is consumed,
    // and the read slot holds its waker.
    let reader_wake = Arc::new(CountingWake::default());
    let reader_waker = std::task::Waker::from(Arc::clone(&reader_wake));
    let mut reader_cx = std::task::Context::from_waker(&reader_waker);
    let mut buf = [0u8; 64];
    let polled =
        std::pin::Pin::new(&mut response).poll_read(&mut reader_cx, &mut ReadBuf::new(&mut buf));
    assert!(polled.is_pending());
    assert!(
        inner.read_waker().is_some(),
        "the reader owns the read slot"
    );

    // The writer sends a body byte and parks on the inner flush of the drain
    // with its raw waker (the write slot is the only registration).
    let writer_wake = Arc::new(CountingWake::default());
    let writer_waker = std::task::Waker::from(Arc::clone(&writer_wake));
    let mut writer_cx = std::task::Context::from_waker(&writer_waker);
    let polled = std::pin::Pin::new(&mut response).poll_write(&mut writer_cx, b"x");
    assert!(matches!(polled, std::task::Poll::Ready(Ok(1))));
    let polled = std::pin::Pin::new(&mut response).poll_flush(&mut writer_cx);
    assert!(
        polled.is_pending(),
        "the writer must be parked on the inner flush"
    );
    assert!(response.uplink_dirty);
    assert!(inner.write_waker().is_some());

    // The writer task is cancelled here: the clone of its waker inside the
    // inner slot stays but will never be polled again.
    inner.open();
    assert!(
        reader_wake.0.load(Ordering::SeqCst) >= 1,
        "the reader was left behind the aborted writer's dead flush registration"
    );

    // The woken reader completes the flush on its next poll.
    let mut buf = [0u8; 64];
    let _ =
        std::pin::Pin::new(&mut response).poll_read(&mut reader_cx, &mut ReadBuf::new(&mut buf));
    assert!(
        !response.uplink_dirty,
        "the flush must complete after the socket opened"
    );
}

/// T597: the reader registers first in the write slot (its own raw waker while
/// draining the header's flush), parks in the read slot, and only then the
/// writer registers in the write slot for a direct body write and is
/// cancelled. The writable event must reach the reader, not only the dead
/// writer.
#[tokio::test]
async fn aborting_the_writer_parked_on_a_direct_body_write_does_not_wedge_the_reader() {
    // 14 bytes: exactly the request header below. The reader writes the
    // header, then its flush of those bytes parks (flush gated); the writer's
    // first body byte then finds the socket full.
    let inner = DrainGate::new(b"request header".len(), false, vec![0, 0]);
    let mut response = VlessResponse::new(inner.clone(), None).with_header(
        super::encoding::RequestHeader::from_slice(b"request header"),
    );

    let reader_wake = Arc::new(CountingWake::default());
    let reader_waker = std::task::Waker::from(Arc::clone(&reader_wake));
    let mut reader_cx = std::task::Context::from_waker(&reader_waker);
    let mut buf = [0u8; 64];
    let polled =
        std::pin::Pin::new(&mut response).poll_read(&mut reader_cx, &mut ReadBuf::new(&mut buf));
    assert!(polled.is_pending());
    assert!(response.uplink_dirty, "the header bytes are unflushed");
    assert!(inner.read_waker().is_some(), "the reader parks on the wire");

    // The writer registers last for a direct body write and parks: the
    // socket is full.
    let writer_wake = Arc::new(CountingWake::default());
    let writer_waker = std::task::Waker::from(Arc::clone(&writer_wake));
    let mut writer_cx = std::task::Context::from_waker(&writer_waker);
    let polled = std::pin::Pin::new(&mut response).poll_write(&mut writer_cx, b"x");
    assert!(
        polled.is_pending(),
        "the writer must be parked on the write"
    );

    // The writer task is cancelled here.
    inner.open();
    assert!(
        reader_wake.0.load(Ordering::SeqCst) >= 1,
        "the reader was left behind the aborted writer's dead write registration"
    );

    let mut buf = [0u8; 64];
    let _ =
        std::pin::Pin::new(&mut response).poll_read(&mut reader_cx, &mut ReadBuf::new(&mut buf));
    assert!(
        !response.uplink_dirty,
        "the reader must finish the uplink after the writer is gone"
    );
}
