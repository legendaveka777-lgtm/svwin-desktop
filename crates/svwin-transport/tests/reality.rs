//! Host tests of the REALITY connector without Xray: a plain TLS 1.3 server
//! stands in for the decoy, so the verifier's `Decoy` classification and the
//! options validation are exercised directly.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, SupportedProtocolVersion};
use svwin_transport::reality::{RealityClientOptions, RealityStream, connect_reality_with_roots};
use svwin_transport::tls::TlsError;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;

const TLS13_ONLY: &[&SupportedProtocolVersion] = &[&rustls::version::TLS13];

fn generate_cert(names: &[&str]) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let names: Vec<String> = names.iter().map(|name| (*name).to_owned()).collect();
    let certified = rcgen::generate_simple_self_signed(names).expect("generate certificate");
    let cert = certified.cert.der().clone();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        certified.signing_key.serialize_der(),
    ));
    (cert, key)
}

/// TLS 1.3 server that only negotiates X25519: the REALITY hello carries a
/// placeholder hybrid share that a real decoy must not try to use.
fn server_config(cert: CertificateDer<'static>, key: PrivateKeyDer<'static>) -> ServerConfig {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519];
    ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(TLS13_ONLY)
        .expect("valid server versions")
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .expect("valid server certificate")
}

async fn spawn_server(config: ServerConfig) -> SocketAddr {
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
                // Answer the spider's single GET so the decoy crawl ends
                // immediately instead of waiting for its timeout.
                let mut request = Vec::new();
                let mut buf = [0u8; 1024];
                while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                    match tls.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => request.extend_from_slice(&buf[..n]),
                    }
                }
                let _ = tls
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
                let _ = tls.shutdown().await;
            });
        }
    });
    addr
}

fn options(server_name: &str) -> RealityClientOptions {
    RealityClientOptions {
        server_name: server_name.to_owned(),
        public_key: [7; 32],
        short_id: Vec::new(),
        fingerprint: Some("chrome".to_owned()),
        spider_x: None,
        mldsa65_verify: None,
        max_time: Some(Duration::from_secs(10)),
        reality_timeout: None,
    }
}

async fn connect(
    addr: SocketAddr,
    opts: &RealityClientOptions,
    roots: Vec<CertificateDer<'static>>,
) -> Result<RealityStream<TcpStream>, TlsError> {
    let tcp = TcpStream::connect(addr).await.expect("tcp connect");
    connect_reality_with_roots(tcp, opts, roots).await
}

#[tokio::test]
async fn plain_tls_server_is_classified_as_decoy() {
    let (cert, key) = generate_cert(&["localhost"]);
    let addr = spawn_server(server_config(cert.clone(), key)).await;

    let err = connect(addr, &options("localhost"), vec![cert])
        .await
        .err()
        .expect("a decoy must not authenticate as REALITY");
    assert!(matches!(err, TlsError::RealityDecoy), "unexpected: {err:?}");
}

#[tokio::test]
async fn untrusted_plain_tls_server_is_not_a_decoy() {
    let (cert, key) = generate_cert(&["localhost"]);
    let addr = spawn_server(server_config(cert, key)).await;

    let err = connect(addr, &options("localhost"), Vec::new())
        .await
        .err()
        .expect("handshake must fail without trust");
    assert!(
        !matches!(err, TlsError::RealityDecoy),
        "an untrusted certificate is not a decoy: {err:?}"
    );
    assert!(matches!(err, TlsError::Reality(_)), "unexpected: {err:?}");
}

#[tokio::test]
async fn ip_server_name_is_accepted() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let tcp = TcpStream::connect(addr).await.expect("tcp connect");

    // An IP endpoint is legal (Xray does the same): validation must pass and
    // the silent peer must fail at the handshake deadline, not with
    // InvalidServerName.
    let mut opts = options("127.0.0.1");
    opts.reality_timeout = Some(Duration::from_millis(300));
    // The decoy verifier needs at least one trust anchor to build, even
    // though a silent peer never presents a certificate.
    let (anchor, _key) = generate_cert(&["127.0.0.1"]);
    let err = connect_reality_with_roots(tcp, &opts, vec![anchor])
        .await
        .err()
        .expect("a silent peer must time out");
    assert!(matches!(err, TlsError::Timeout(_)), "unexpected: {err:?}");
}

#[tokio::test]
async fn overlong_short_id_is_rejected() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let tcp = TcpStream::connect(addr).await.expect("tcp connect");

    let mut opts = options("localhost");
    opts.short_id = vec![0u8; 9];
    let err = connect_reality_with_roots(tcp, &opts, Vec::new())
        .await
        .err()
        .expect("short ids are at most 8 bytes");
    assert!(matches!(err, TlsError::Reality(_)), "unexpected: {err:?}");
}

/// A peer that accepts TCP and never answers must hit the handshake idle
/// deadline, not the (much longer) overall deadline (T274).
#[tokio::test]
async fn silent_peer_hits_the_idle_timeout() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let hold = tokio::spawn(async move {
        let (_tcp, _) = listener.accept().await.expect("accept");
        tokio::time::sleep(Duration::from_secs(30)).await;
    });

    let (cert, _key) = generate_cert(&["localhost"]);
    let mut opts = options("localhost");
    opts.reality_timeout = Some(Duration::from_millis(100));
    opts.max_time = Some(Duration::from_secs(30));
    let started = std::time::Instant::now();
    let err = connect(addr, &opts, vec![cert])
        .await
        .err()
        .expect("a silent peer must time out");
    assert!(
        matches!(err, TlsError::Timeout(value) if value == Duration::from_millis(100)),
        "unexpected: {err:?}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "the idle deadline, not the overall one, must fire: {:?}",
        started.elapsed()
    );
    hold.abort();
}

/// EOF from the peer is an explicit failure: it returns immediately instead
/// of waiting for the idle deadline.
#[tokio::test]
async fn peer_eof_fails_fast() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        drop(tcp);
    });

    let (cert, _key) = generate_cert(&["localhost"]);
    let mut opts = options("localhost");
    opts.reality_timeout = Some(Duration::from_secs(10));
    let started = std::time::Instant::now();
    let err = connect(addr, &opts, vec![cert])
        .await
        .err()
        .expect("EOF must fail the handshake");
    assert!(matches!(err, TlsError::Io(_)), "unexpected: {err:?}");
    assert!(started.elapsed() < Duration::from_secs(5));
}

/// A TCP reset (RST) surfaces as an I/O error immediately.
#[tokio::test]
async fn peer_reset_fails_fast() {
    use std::os::fd::AsRawFd;

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        let linger = libc::linger {
            l_onoff: 1,
            l_linger: 0,
        };
        // SAFETY: `tcp` owns a valid fd for the call and `linger` outlives it.
        unsafe {
            libc::setsockopt(
                tcp.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_LINGER,
                (&linger as *const libc::linger).cast(),
                std::mem::size_of::<libc::linger>() as libc::socklen_t,
            );
        }
        drop(tcp);
    });

    let (cert, _key) = generate_cert(&["localhost"]);
    let mut opts = options("localhost");
    opts.reality_timeout = Some(Duration::from_secs(10));
    let started = std::time::Instant::now();
    let err = connect(addr, &opts, vec![cert])
        .await
        .err()
        .expect("RST must fail the handshake");
    assert!(matches!(err, TlsError::Io(_)), "unexpected: {err:?}");
    assert!(started.elapsed() < Duration::from_secs(5));
}

/// A TLS alert from the server is returned as a handshake error at once.
#[tokio::test]
async fn tls_alert_fails_fast() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    tokio::spawn(async move {
        let (mut tcp, _) = listener.accept().await.expect("accept");
        let mut hello = [0u8; 4096];
        let _ = tcp.read(&mut hello).await;
        // fatal alert: handshake_failure
        tcp.write_all(&[21, 3, 3, 0, 2, 2, 40])
            .await
            .expect("write alert");
    });

    let (cert, _key) = generate_cert(&["localhost"]);
    let mut opts = options("localhost");
    opts.reality_timeout = Some(Duration::from_secs(10));
    let started = std::time::Instant::now();
    let err = connect(addr, &opts, vec![cert])
        .await
        .err()
        .expect("an alert must fail the handshake");
    assert!(
        !matches!(err, TlsError::Timeout(_)),
        "an alert is not a timeout: {err:?}"
    );
    assert!(started.elapsed() < Duration::from_secs(5));
}

/// A working server that answers slowly (padding) but inside the idle window
/// is still classified, not dropped (T274).
#[tokio::test]
async fn slow_decoy_within_the_idle_window_is_not_dropped() {
    let (cert, key) = generate_cert(&["localhost"]);
    let acceptor = TlsAcceptor::from(Arc::new(server_config(cert.clone(), key)));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                // Server-side padding: a slow but working decoy.
                tokio::time::sleep(Duration::from_millis(150)).await;
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut request = Vec::new();
                let mut buf = [0u8; 1024];
                while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                    match tls.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => request.extend_from_slice(&buf[..n]),
                    }
                }
                let _ = tls
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
            });
        }
    });

    let mut opts = options("localhost");
    opts.reality_timeout = Some(Duration::from_millis(600));
    let err = connect(addr, &opts, vec![cert])
        .await
        .err()
        .expect("a decoy must not authenticate as REALITY");
    assert!(matches!(err, TlsError::RealityDecoy), "unexpected: {err:?}");
}
