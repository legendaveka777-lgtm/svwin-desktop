//! Хостовые тесты TLS-клиента: локальный TLS-эхо-сервер на tokio-rustls
//! с самоподписанным сертификатом (rcgen).

use std::net::SocketAddr;
use std::sync::Arc;

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, SupportedProtocolVersion};
use svwin_transport::tls::{
    TlsClientOptions, TlsError, TlsStream, TlsVersion, connect_tls, connect_tls_with_roots,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;

const TLS13_ONLY: &[&SupportedProtocolVersion] = &[&rustls::version::TLS13];
const TLS12_AND_13: &[&SupportedProtocolVersion] =
    &[&rustls::version::TLS13, &rustls::version::TLS12];

fn generate_cert(names: &[&str]) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let names: Vec<String> = names.iter().map(|name| (*name).to_owned()).collect();
    let certified = rcgen::generate_simple_self_signed(names).expect("generate certificate");
    let cert = certified.cert.der().clone();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        certified.signing_key.serialize_der(),
    ));
    (cert, key)
}

/// Self-signed certificate for `127.0.0.1` with an IP SAN (not a DNS name).
fn generate_cert_for_ip() -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let mut params = rcgen::CertificateParams::new(Vec::new()).expect("certificate params");
    params.subject_alt_names.push(rcgen::SanType::IpAddress(
        "127.0.0.1".parse().expect("IPv4 address"),
    ));
    let key = rcgen::KeyPair::generate().expect("generate key");
    let cert = params.self_signed(&key).expect("self-signed certificate");
    (
        cert.der().clone(),
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
    )
}

fn server_config(
    cert: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
    versions: &[&'static SupportedProtocolVersion],
    alpn: &[&[u8]],
) -> ServerConfig {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .expect("valid server versions")
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .expect("valid server certificate");
    config.alpn_protocols = alpn.iter().map(|proto| proto.to_vec()).collect();
    config
}

/// Поднимает TLS-эхо-сервер и возвращает его адрес.
async fn spawn_echo_server(config: ServerConfig) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let acceptor = TlsAcceptor::from(Arc::new(config));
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
                        Ok(n) => {
                            if tls.write_all(&buf[..n]).await.is_err() {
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

fn options(server_name: &str) -> TlsClientOptions {
    TlsClientOptions {
        server_name: Some(server_name.to_owned()),
        ..TlsClientOptions::default()
    }
}

async fn connect(
    addr: SocketAddr,
    opts: &TlsClientOptions,
    roots: Vec<CertificateDer<'static>>,
) -> Result<TlsStream, TlsError> {
    let tcp = TcpStream::connect(addr).await.expect("tcp connect");
    connect_tls_with_roots(tcp, opts, roots).await
}

#[tokio::test]
async fn trusted_root_handshake_and_echo() {
    let (cert, key) = generate_cert(&["localhost"]);
    let addr = spawn_echo_server(server_config(cert.clone(), key, TLS12_AND_13, &[])).await;

    let mut stream = connect(addr, &options("localhost"), vec![cert])
        .await
        .expect("handshake with trusted root");
    stream.write_all(b"ping").await.expect("write");
    let mut buf = [0u8; 4];
    stream.read_exact(&mut buf).await.expect("read echo");
    assert_eq!(&buf, b"ping");
}

#[tokio::test]
async fn second_connection_resumes_the_session() {
    let (cert, key) = generate_cert(&["localhost"]);
    let addr = spawn_echo_server(server_config(cert.clone(), key, TLS13_ONLY, &[])).await;

    let mut first = connect(addr, &options("localhost"), vec![cert.clone()])
        .await
        .expect("first handshake");
    // Echo roundtrip: lets rustls process the post-handshake NewSessionTicket.
    first.write_all(b"ping").await.expect("write");
    let mut buf = [0u8; 4];
    first.read_exact(&mut buf).await.expect("read");
    drop(first);

    let second = connect(addr, &options("localhost"), vec![cert])
        .await
        .expect("second handshake");
    assert_eq!(
        second.get_ref().1.handshake_kind(),
        Some(rustls::HandshakeKind::Resumed),
        "the cached ticket was not used"
    );
}

#[tokio::test]
async fn untrusted_certificate_fails_handshake() {
    let (cert, key) = generate_cert(&["localhost"]);
    let addr = spawn_echo_server(server_config(cert, key, TLS12_AND_13, &[])).await;

    let err = connect(addr, &options("localhost"), Vec::new())
        .await
        .expect_err("handshake must fail without trust");
    assert!(matches!(err, TlsError::Handshake(_)), "unexpected: {err:?}");
}

#[cfg(feature = "danger-insecure-tls")]
#[tokio::test]
async fn allow_insecure_accepts_self_signed() {
    let (cert, key) = generate_cert(&["localhost"]);
    let addr = spawn_echo_server(server_config(cert, key, TLS12_AND_13, &[])).await;

    let tcp = TcpStream::connect(addr).await.expect("tcp connect");
    let mut opts = options("localhost");
    opts.allow_insecure = true;
    let mut stream = connect_tls(tcp, &opts).await.expect("insecure handshake");
    stream.write_all(b"insecure").await.expect("write");
    let mut buf = [0u8; 8];
    stream.read_exact(&mut buf).await.expect("read echo");
    assert_eq!(&buf, b"insecure");
}

#[tokio::test]
async fn wrong_server_name_fails_handshake() {
    let (cert, key) = generate_cert(&["localhost"]);
    let addr = spawn_echo_server(server_config(cert.clone(), key, TLS12_AND_13, &[])).await;

    let err = connect(addr, &options("wrong.example"), vec![cert])
        .await
        .expect_err("certificate name mismatch must fail");
    assert!(matches!(err, TlsError::Handshake(_)), "unexpected: {err:?}");
}

#[tokio::test]
async fn alpn_h2_is_negotiated() {
    let (cert, key) = generate_cert(&["localhost"]);
    let addr = spawn_echo_server(server_config(
        cert.clone(),
        key,
        TLS12_AND_13,
        &[b"h2", b"http/1.1"],
    ))
    .await;

    let mut opts = options("localhost");
    opts.alpn = vec![b"h2".to_vec()];
    let stream = connect(addr, &opts, vec![cert]).await.expect("handshake");
    assert_eq!(stream.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
}

#[tokio::test]
async fn alpn_http11_is_negotiated() {
    let (cert, key) = generate_cert(&["localhost"]);
    let addr = spawn_echo_server(server_config(
        cert.clone(),
        key,
        TLS12_AND_13,
        &[b"h2", b"http/1.1"],
    ))
    .await;

    let mut opts = options("localhost");
    opts.alpn = vec![b"http/1.1".to_vec()];
    let stream = connect(addr, &opts, vec![cert]).await.expect("handshake");
    assert_eq!(
        stream.get_ref().1.alpn_protocol(),
        Some(b"http/1.1".as_slice())
    );
}

#[tokio::test]
async fn missing_server_name_is_invalid() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let tcp = TcpStream::connect(addr).await.expect("tcp connect");

    let opts = TlsClientOptions {
        server_name: None,
        ..TlsClientOptions::default()
    };
    let err = connect_tls_with_roots(tcp, &opts, Vec::new())
        .await
        .expect_err("missing server name must fail");
    assert!(
        matches!(err, TlsError::InvalidServerName(_)),
        "unexpected: {err:?}"
    );
}

#[tokio::test]
async fn empty_server_name_is_invalid() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let tcp = TcpStream::connect(addr).await.expect("tcp connect");

    let err = connect_tls_with_roots(tcp, &options(""), Vec::new())
        .await
        .expect_err("empty server name must fail");
    assert!(
        matches!(err, TlsError::InvalidServerName(_)),
        "unexpected: {err:?}"
    );
}

#[tokio::test]
async fn platform_verifier_rejects_self_signed() {
    let (cert, key) = generate_cert(&["localhost"]);
    let addr = spawn_echo_server(server_config(cert, key, TLS12_AND_13, &[])).await;

    let tcp = TcpStream::connect(addr).await.expect("tcp connect");
    let err = connect_tls(tcp, &options("localhost"))
        .await
        .expect_err("platform verifier must reject self-signed certificate");
    assert!(matches!(err, TlsError::Handshake(_)), "unexpected: {err:?}");
}

#[tokio::test]
async fn ipv4_server_name_handshakes_with_an_ip_san() {
    // An IP is a valid certificate name (IP SAN); no SNI is sent for it.
    let (cert, key) = generate_cert_for_ip();
    let addr = spawn_echo_server(server_config(cert.clone(), key, TLS12_AND_13, &[])).await;

    let mut stream = connect(addr, &options("127.0.0.1"), vec![cert])
        .await
        .expect("handshake with an IP server name");
    stream.write_all(b"ping").await.expect("write");
    let mut buf = [0u8; 4];
    stream.read_exact(&mut buf).await.expect("read echo");
    assert_eq!(&buf, b"ping");
}

#[tokio::test]
async fn ipv6_server_name_is_invalid() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let tcp = TcpStream::connect(addr).await.expect("tcp connect");

    let err = connect_tls_with_roots(tcp, &options("[::1]"), Vec::new())
        .await
        .expect_err("IPv6 server name must fail");
    assert!(
        matches!(err, TlsError::InvalidServerName(_)),
        "unexpected: {err:?}"
    );
}

#[tokio::test]
async fn tls13_is_default() {
    let (cert, key) = generate_cert(&["localhost"]);
    let addr = spawn_echo_server(server_config(cert.clone(), key, TLS13_ONLY, &[])).await;

    let stream = connect(addr, &options("localhost"), vec![cert])
        .await
        .expect("default handshake");
    assert_eq!(
        stream.get_ref().1.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_3)
    );
}

#[tokio::test]
async fn tls12_is_used_only_when_requested() {
    let (cert, key) = generate_cert(&["localhost"]);
    let addr = spawn_echo_server(server_config(cert.clone(), key, TLS12_AND_13, &[])).await;

    let mut opts = options("localhost");
    opts.min_version = TlsVersion::Tls12;
    opts.max_version = TlsVersion::Tls12;
    let stream = connect(addr, &opts, vec![cert]).await.expect("handshake");
    assert_eq!(
        stream.get_ref().1.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_2)
    );
}

#[tokio::test]
async fn tls12_forced_against_tls13_server_is_rejected() {
    let (cert, key) = generate_cert(&["localhost"]);
    let addr = spawn_echo_server(server_config(cert.clone(), key, TLS13_ONLY, &[])).await;

    let mut opts = options("localhost");
    opts.min_version = TlsVersion::Tls12;
    opts.max_version = TlsVersion::Tls12;
    let err = connect(addr, &opts, vec![cert])
        .await
        .expect_err("TLS 1.2 against TLS 1.3-only server must fail");
    assert!(
        matches!(
            err,
            TlsError::UnsupportedVersion(_) | TlsError::Handshake(_)
        ),
        "unexpected: {err:?}"
    );
}

#[tokio::test]
async fn inverted_version_range_is_unsupported() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let tcp = TcpStream::connect(addr).await.expect("tcp connect");

    let mut opts = options("localhost");
    opts.min_version = TlsVersion::Tls13;
    opts.max_version = TlsVersion::Tls12;
    let err = connect_tls_with_roots(tcp, &opts, Vec::new())
        .await
        .expect_err("inverted range must fail");
    assert!(
        matches!(err, TlsError::UnsupportedVersion(_)),
        "unexpected: {err:?}"
    );
}
