//! Host tests for the ShadowTLS v3 layer against a local mock shadow server
//! (rustls + rcgen + HMAC).

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use svwin_proto::config::SecretString;
use svwin_proto::vless::VlessAddress;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use uuid::Uuid;

use super::*;
use crate::outbound::vless::{VlessOutbound, VlessSecurity};
use crate::outbound::{NoopProtector, SharedProtector, Target};

const CLIENT_HELLO: u8 = 0x01;
const SERVER_HELLO: u8 = 0x02;

fn noop() -> SharedProtector {
    Arc::new(NoopProtector)
}

fn options(sni: &str, password: &str) -> ShadowTlsOptions {
    ShadowTlsOptions::new(sni, SecretString::new(password))
}

fn endpoint(addr: SocketAddr) -> svwin_proto::config::Endpoint {
    svwin_proto::config::Endpoint {
        host: addr.ip().to_string(),
        port: addr.port(),
    }
}

fn target() -> Target {
    Target {
        address: VlessAddress::Domain("example.com".into()),
        port: 443,
    }
}

fn prefix(server_random: &[u8; 32], suffix: u8) -> [u8; 33] {
    let mut prefix = [0u8; 33];
    prefix[..32].copy_from_slice(server_random);
    prefix[32] = suffix;
    prefix
}

fn state(password: &[u8], server_random: &[u8; 32], suffix: u8) -> HmacSha1 {
    hmac_state(password, &prefix(server_random, suffix)).expect("hmac state")
}

fn self_signed(name: &str) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let certified = rcgen::generate_simple_self_signed(vec![name.to_owned()]).expect("certificate");
    let cert = certified.cert.der().clone();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        certified.signing_key.serialize_der(),
    ));
    (cert, key)
}

/// Streams TLS records out of a socket, keeping partial records buffered
/// across cancellations.
#[derive(Default)]
struct RecordReader {
    buf: Vec<u8>,
}

impl RecordReader {
    async fn next<R: AsyncRead + Unpin>(&mut self, stream: &mut R) -> std::io::Result<Vec<u8>> {
        loop {
            if let Some(total) = record_len(&self.buf) {
                return Ok(self.buf.drain(..total).collect());
            }
            if stream.read_buf(&mut self.buf).await? == 0 {
                return Err(std::io::ErrorKind::UnexpectedEof.into());
            }
        }
    }
}

/// Local TLS 1.3 echo server that plays the camouflage site.
async fn spawn_tls_echo(cert: CertificateDer<'static>, key: PrivateKeyDer<'static>) -> SocketAddr {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .expect("server config");
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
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

/// Local TCP echo server that plays the inner data server.
async fn spawn_echo() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 8192];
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

/// Minimal VLESS server: parses the request header, answers with an empty
/// response header and echoes the payload.
async fn spawn_vless_echo() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let Ok((mut stream, _)) = listener.accept().await else {
            return;
        };
        let mut byte = [0u8; 1];
        stream.read_exact(&mut byte).await.expect("version");
        let mut uuid = [0u8; 16];
        stream.read_exact(&mut uuid).await.expect("uuid");
        stream.read_exact(&mut byte).await.expect("addons length");
        let mut addons = vec![0u8; usize::from(byte[0])];
        stream.read_exact(&mut addons).await.expect("addons");
        stream.read_exact(&mut byte).await.expect("command");
        let mut port = [0u8; 2];
        stream.read_exact(&mut port).await.expect("port");
        stream.read_exact(&mut byte).await.expect("address type");
        // VLESS address types: 1 = IPv4, 2 = domain, 3 = IPv6.
        match byte[0] {
            0x01 => {
                let mut raw = [0u8; 4];
                stream.read_exact(&mut raw).await.expect("ipv4");
            }
            0x02 => {
                stream.read_exact(&mut byte).await.expect("domain length");
                let mut domain = vec![0u8; usize::from(byte[0])];
                stream.read_exact(&mut domain).await.expect("domain");
            }
            0x03 => {
                let mut raw = [0u8; 16];
                stream.read_exact(&mut raw).await.expect("ipv6");
            }
            other => panic!("unexpected address type {other}"),
        }
        // VLESS response header: version 0, no addons.
        stream.write_all(&[0, 0]).await.expect("response header");
        let mut buf = [0u8; 8192];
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
    addr
}

struct MockShadow {
    addr: SocketAddr,
    authenticated: Arc<AtomicBool>,
}

/// Spawns a mock ShadowTLS server: it verifies the ClientHello HMAC, proxies
/// the handshake to the camouflage TLS server, wraps the server flight and
/// relays the data phase to `data_addr`.
async fn spawn_shadow(
    password: &str,
    corrupt_tag: bool,
    handshake: SocketAddr,
    data: SocketAddr,
) -> MockShadow {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let authenticated = Arc::new(AtomicBool::new(false));
    let flag = authenticated.clone();
    let password = password.as_bytes().to_vec();
    tokio::spawn(async move {
        loop {
            let Ok((client, _)) = listener.accept().await else {
                return;
            };
            let password = password.clone();
            let flag = flag.clone();
            tokio::spawn(async move {
                let _ = serve_shadow(client, &password, corrupt_tag, handshake, data, flag).await;
            });
        }
    });
    MockShadow {
        addr,
        authenticated,
    }
}

fn verify_client_hello(frame: &[u8], password: &[u8]) -> bool {
    const HMAC_IDX: usize = 44 + 32 - 4; // 5 header + 39 handshake prefix + 32 sid - 4
    if frame.len() < 44 + 32 || frame[0] != HANDSHAKE || frame[5] != CLIENT_HELLO {
        return false;
    }
    if frame[43] != 32 {
        return false;
    }
    let mut mac = HmacSha1::new_from_slice(password).expect("hmac");
    mac.update(&frame[TLS_HEADER_SIZE..HMAC_IDX]);
    mac.update(&[0u8; HMAC_SIZE]);
    mac.update(&frame[HMAC_IDX + HMAC_SIZE..]);
    let digest = mac.finalize().into_bytes();
    digest[..HMAC_SIZE] == frame[HMAC_IDX..HMAC_IDX + HMAC_SIZE]
}

fn extract_server_random(frame: &[u8]) -> Option<[u8; 32]> {
    if frame.len() < 43 || frame[0] != HANDSHAKE || frame[5] != SERVER_HELLO {
        return None;
    }
    let mut random = [0u8; 32];
    random.copy_from_slice(&frame[11..43]);
    Some(random)
}

async fn serve_shadow(
    client: TcpStream,
    password: &[u8],
    corrupt_tag: bool,
    handshake_addr: SocketAddr,
    data_addr: SocketAddr,
    authenticated: Arc<AtomicBool>,
) -> std::io::Result<()> {
    let (mut c_r, mut c_w) = client.into_split();
    let mut c_reader = RecordReader::default();
    let hello = c_reader.next(&mut c_r).await?;
    let authed = verify_client_hello(&hello, password);

    let mut hs = TcpStream::connect(handshake_addr).await?;
    hs.write_all(&hello).await?;
    let (mut h_r, mut h_w) = hs.into_split();
    let mut h_reader = RecordReader::default();
    let server_hello = h_reader.next(&mut h_r).await?;
    let server_random = extract_server_random(&server_hello)
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "no ServerRandom"))?;
    c_w.write_all(&server_hello).await?;

    if !authed {
        // Transparent relay: the client completes a genuine TLS handshake
        // with the camouflage site and then detects the missing auth itself.
        let _ = tokio::join!(
            async {
                loop {
                    match c_reader.next(&mut c_r).await {
                        Ok(frame) => {
                            if h_w.write_all(&frame).await.is_err() {
                                return;
                            }
                        }
                        Err(_) => return,
                    }
                }
            },
            async {
                loop {
                    match h_reader.next(&mut h_r).await {
                        Ok(frame) => {
                            if c_w.write_all(&frame).await.is_err() {
                                return;
                            }
                        }
                        Err(_) => return,
                    }
                }
            }
        );
        return Ok(());
    }

    let key = kdf(password, &server_random);
    let mut hmac_hs = hmac_state(password, &server_random).map_err(std::io::Error::other)?;
    let mut hmac_c = state(password, &server_random, b'C');
    let mut hmac_s = state(password, &server_random, b'S');

    // Stage 1: relay the handshake, wrapping the server flight and watching
    // for the client's first data-phase frame.
    let mut first_plain: Option<Vec<u8>> = None;
    while first_plain.is_none() {
        tokio::select! {
            frame = c_reader.next(&mut c_r) => {
                let frame = frame?;
                let mut forward = true;
                if frame.first() == Some(&APPLICATION_DATA) && frame.len() > TLS_HEADER_SIZE + HMAC_SIZE {
                    let content = &frame[TLS_HEADER_SIZE..];
                    let mut probe = hmac_c.clone();
                    probe.update(&content[HMAC_SIZE..]);
                    if hmac_tag(&probe) == content[..HMAC_SIZE] {
                        hmac_c.update(&content[HMAC_SIZE..]);
                        hmac_c.update(&content[..HMAC_SIZE]);
                        first_plain = Some(content[HMAC_SIZE..].to_vec());
                        forward = false;
                    }
                }
                if forward {
                    h_w.write_all(&frame).await?;
                }
            }
            frame = h_reader.next(&mut h_r) => {
                let mut frame = frame?;
                if frame.first() == Some(&APPLICATION_DATA) && frame.len() >= TLS_HEADER_SIZE {
                    for (byte, k) in frame[TLS_HEADER_SIZE..].iter_mut().zip(key.iter().cycle()) {
                        *byte ^= k;
                    }
                    hmac_hs.update(&frame[TLS_HEADER_SIZE..]);
                    let mut tag = hmac_tag(&hmac_hs);
                    if corrupt_tag {
                        tag[0] ^= 0xff;
                    }
                    frame.splice(TLS_HEADER_SIZE..TLS_HEADER_SIZE, tag);
                    let len = u16::try_from(frame.len() - TLS_HEADER_SIZE)
                        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "record"))?;
                    frame[3..5].copy_from_slice(&len.to_be_bytes());
                }
                c_w.write_all(&frame).await?;
            }
        }
    }
    authenticated.store(true, Ordering::SeqCst);

    // Stage 2: authenticated data relay.
    let mut data = TcpStream::connect(data_addr).await?;
    if let Some(first) = first_plain {
        data.write_all(&first).await?;
    }
    let (mut d_r, mut d_w) = data.into_split();
    let mut buf = [0u8; 8192];
    loop {
        tokio::select! {
            frame = c_reader.next(&mut c_r) => {
                let frame = frame?;
                if frame.first() != Some(&APPLICATION_DATA) {
                    continue;
                }
                let content = &frame[TLS_HEADER_SIZE..];
                if content.len() < HMAC_SIZE {
                    return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "short frame"));
                }
                let plaintext = &content[HMAC_SIZE..];
                let mut probe = hmac_c.clone();
                probe.update(plaintext);
                let tag = hmac_tag(&probe);
                if tag != content[..HMAC_SIZE] {
                    return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "bad client HMAC"));
                }
                hmac_c.update(plaintext);
                hmac_c.update(&tag);
                d_w.write_all(plaintext).await?;
            }
            read = d_r.read(&mut buf) => {
                let read = read?;
                if read == 0 {
                    return Ok(());
                }
                hmac_s.update(&buf[..read]);
                let tag = hmac_tag(&hmac_s);
                hmac_s.update(&tag);
                let mut record = Vec::with_capacity(TLS_HEADER_SIZE + HMAC_SIZE + read);
                record.extend_from_slice(&[APPLICATION_DATA, 0x03, 0x03]);
                let len = u16::try_from(HMAC_SIZE + read)
                    .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "record"))?;
                record.extend_from_slice(&len.to_be_bytes());
                record.extend_from_slice(&tag);
                record.extend_from_slice(&buf[..read]);
                c_w.write_all(&record).await?;
            }
        }
    }
}

/// Runs the client handshake against the mock server and returns the stream.
async fn handshake(
    shadow: &MockShadow,
    cert: CertificateDer<'static>,
    sni: &str,
    password: &str,
) -> Result<ShadowTlsStream<tokio::net::TcpStream>, ShadowTlsError> {
    let tcp = TcpStream::connect(shadow.addr).await.expect("connect");
    connect_with_roots(tcp, &options(sni, password), vec![cert]).await
}

// ---------------------------------------------------------------- vectors --

#[test]
fn hmac_tag_matches_reference_vector() {
    // hmac.new(b"secret", b"hello", sha1).digest()[:4].hex() == 5112055c
    let mut mac = hmac_state(b"secret", &[]).expect("state");
    mac.update(b"hello");
    assert_eq!(hmac_tag(&mac), [0x51, 0x12, 0x05, 0x5c]);
}

#[test]
fn chained_hmac_matches_reference_vector() {
    // Two updates with a MAC in between, as the data phase does it:
    // state = HMAC(key, prefix || data1); mac = state; state.update(mac);
    // state.update(data2); next = state.
    let mut mac = hmac_state(b"secret", b"prefix").expect("state");
    mac.update(b"one");
    let first = hmac_tag(&mac);
    mac.update(&first);
    mac.update(b"two");
    // python: m = hmac.new(b"secret", b"prefix", sha1); m.update(b"one");
    // t = m.digest()[:4]; m.update(t); m.update(b"two"); m.digest()[:4]
    assert_eq!(hmac_tag(&mac), [0x72, 0xed, 0xdd, 0x50]);
}

#[test]
fn kdf_matches_reference_vector() {
    let server_random: [u8; 32] = core::array::from_fn(|i| i as u8);
    // hashlib.sha256(b"secret" + bytes(range(32))).hexdigest()
    let expected = "ec4896ad884da7eb9ee3535f3cf6aabee49e926c581ee98f1afe14e711bf1fbf";
    let key = kdf(b"secret", &server_random);
    let hex: String = key.iter().map(|byte| format!("{byte:02x}")).collect();
    assert_eq!(hex, expected);
}

#[test]
fn session_id_matches_reference_vector() {
    let mut hello = vec![CLIENT_HELLO, 0, 0, 0, 0x03, 0x03];
    hello.extend_from_slice(&[0x11; 32]); // client random
    hello.push(32);
    hello.extend_from_slice(&[0x22; 32]); // placeholder session id
    hello.extend_from_slice(&[0x13, 0x01]); // one cipher suite
    hello.extend_from_slice(&[1, 0]); // null compression
    hello.extend_from_slice(&[0, 0]); // no extensions
    let len = u32::try_from(hello.len() - 4).expect("len");
    hello[1..4].copy_from_slice(&len.to_be_bytes()[1..]);

    let random = [0x33u8; 28];
    let session_id = sign_session_id(&hello, b"secret", &random).expect("session id");
    assert_eq!(&session_id[..28], &random);
    // python: HMAC-SHA1 over the hello with the tag bytes zeroed.
    assert_eq!(&session_id[28..], &[0x91, 0x50, 0x8e, 0x88]);
}

fn sample_hello() -> Vec<u8> {
    let mut hello = vec![CLIENT_HELLO, 0, 0, 0, 0x03, 0x03];
    hello.extend_from_slice(&[0x11; 32]); // client random
    hello.push(32);
    hello.extend_from_slice(&[0x22; 32]); // placeholder session id
    hello.extend_from_slice(&[0x13, 0x01]); // one cipher suite
    hello.extend_from_slice(&[1, 0]); // null compression
    hello.extend_from_slice(&[0, 0]); // no extensions
    let len = u32::try_from(hello.len() - 4).expect("len");
    hello[1..4].copy_from_slice(&len.to_be_bytes()[1..]);
    hello
}

/// Recomputes the session-id tag the way the server does: the HMAC is taken
/// over the whole hello with the 4 tag bytes zeroed.
fn verify_session_id(hello: &[u8], session_id: &[u8; SESSION_ID_LEN], password: &[u8]) -> bool {
    let mut zeroed = *session_id;
    zeroed[SESSION_ID_LEN - HMAC_SIZE..].fill(0);
    let mut mac = HmacSha1::new_from_slice(password).expect("hmac");
    mac.update(&hello[..SESSION_ID_OFFSET]);
    mac.update(&zeroed);
    mac.update(&hello[SESSION_ID_OFFSET + SESSION_ID_LEN..]);
    let digest = mac.finalize().into_bytes();
    digest[..HMAC_SIZE] == session_id[SESSION_ID_LEN - HMAC_SIZE..]
}

#[test]
fn session_id_verifies_only_with_the_right_password() {
    let hello = sample_hello();
    let random = [0x44; SESSION_ID_LEN - HMAC_SIZE];
    let session_id = sign_session_id(&hello, b"secret", &random).expect("session id");
    assert!(verify_session_id(&hello, &session_id, b"secret"));
    assert!(!verify_session_id(&hello, &session_id, b"wrong"));
}

#[test]
fn options_debug_redacts_password() {
    let debug = format!("{:?}", options("example.com", "hunter2"));
    assert!(!debug.contains("hunter2"), "password leaked: {debug}");
    assert!(debug.contains("[redacted]"));
}

// ------------------------------------------------------------- handshake --

#[tokio::test]
async fn handshake_authenticates_and_relays() {
    let (cert, key) = self_signed("localhost");
    let handshake_addr = spawn_tls_echo(cert.clone(), key).await;
    let data_addr = spawn_echo().await;
    let shadow = spawn_shadow("secret", false, handshake_addr, data_addr).await;

    let mut stream = handshake(&shadow, cert, "localhost", "secret")
        .await
        .expect("handshake");
    stream.write_all(b"ping").await.expect("write");
    let mut buf = [0u8; 4];
    stream.read_exact(&mut buf).await.expect("read");
    assert_eq!(&buf, b"ping");
    assert!(shadow.authenticated.load(Ordering::SeqCst));
}

#[tokio::test]
async fn wrong_password_is_not_authenticated() {
    let (cert, key) = self_signed("localhost");
    let handshake_addr = spawn_tls_echo(cert.clone(), key).await;
    let data_addr = spawn_echo().await;
    // The server knows a different password than the client.
    let shadow = spawn_shadow("other", false, handshake_addr, data_addr).await;

    let err = handshake(&shadow, cert, "localhost", "secret")
        .await
        .expect_err("wrong password must not authenticate");
    assert!(matches!(err, ShadowTlsError::NotAuthenticated), "{err}");
    assert!(!shadow.authenticated.load(Ordering::SeqCst));
}

#[tokio::test]
async fn corrupted_server_hmac_fails_handshake() {
    let (cert, key) = self_signed("localhost");
    let handshake_addr = spawn_tls_echo(cert.clone(), key).await;
    let data_addr = spawn_echo().await;
    let shadow = spawn_shadow("secret", true, handshake_addr, data_addr).await;

    let result = handshake(&shadow, cert, "localhost", "secret").await;
    assert!(result.is_err(), "corrupted HMAC must fail");
}

#[tokio::test]
async fn handshake_times_out() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let tcp = TcpStream::connect(addr).await.expect("connect");
    let err = connect_with_timeout(
        tcp,
        &options("localhost", "secret"),
        Duration::from_millis(100),
    )
    .await
    .expect_err("must time out");
    assert!(matches!(err, ShadowTlsError::Timeout(_)), "{err}");
}

#[tokio::test]
async fn unsupported_version_is_rejected() {
    let (cert, key) = self_signed("localhost");
    let handshake_addr = spawn_tls_echo(cert.clone(), key).await;
    let data_addr = spawn_echo().await;
    let shadow = spawn_shadow("secret", false, handshake_addr, data_addr).await;
    let tcp = TcpStream::connect(shadow.addr).await.expect("connect");
    let mut opts = options("localhost", "secret");
    opts.version = 2;
    let err = connect_with_roots(tcp, &opts, vec![cert])
        .await
        .expect_err("v2 is not supported");
    assert!(
        matches!(err, ShadowTlsError::UnsupportedVersion(2)),
        "{err}"
    );
}

// ------------------------------------------------------------ data phase --

#[tokio::test]
async fn data_phase_echoes_large_payload() {
    let (cert, key) = self_signed("localhost");
    let handshake_addr = spawn_tls_echo(cert.clone(), key).await;
    let data_addr = spawn_echo().await;
    let shadow = spawn_shadow("secret", false, handshake_addr, data_addr).await;

    let mut stream = handshake(&shadow, cert, "localhost", "secret")
        .await
        .expect("handshake");
    // Larger than one TLS record: exercises record framing in both directions.
    let payload: Vec<u8> = (0..40_000u32).map(|i| (i % 251) as u8).collect();
    let writer = payload.clone();
    let write = tokio::spawn(async move {
        stream.write_all(&writer).await.expect("write");
        stream
    });
    let mut stream = write.await.expect("join");
    let mut echoed = vec![0u8; payload.len()];
    stream.read_exact(&mut echoed).await.expect("read");
    assert_eq!(echoed, payload);
}

#[tokio::test]
async fn data_phase_rejects_tampered_record() {
    let (io, mut peer) = tokio::io::duplex(64 * 1024);
    let server_random = [7u8; 32];
    let mut stream = ShadowTlsStream::new(
        io,
        Vec::new(),
        state(b"secret", &server_random, b'C'),
        state(b"secret", &server_random, b'S'),
        None,
    );
    // A well-formed record whose HMAC tag is wrong.
    let mut record = vec![APPLICATION_DATA, 0x03, 0x03, 0x00, 0x09];
    record.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
    record.extend_from_slice(b"hello");
    peer.write_all(&record).await.expect("write");
    let mut buf = [0u8; 16];
    let err = stream.read(&mut buf).await.expect_err("tampered data");
    assert!(err.to_string().contains("authentication failed"), "{err}");
}

#[tokio::test]
async fn data_phase_ignores_residual_handshake_frame() {
    let (io, mut peer) = tokio::io::duplex(64 * 1024);
    let server_random = [9u8; 32];
    let ignore = hmac_state(b"secret", &server_random).expect("state");
    let mut record = vec![APPLICATION_DATA, 0x03, 0x03, 0x00, 0x0a];
    let mut probe = ignore.clone();
    probe.update(b"ticket");
    record.extend_from_slice(&hmac_tag(&probe));
    record.extend_from_slice(b"ticket");
    peer.write_all(&record).await.expect("write");
    // Followed by a genuine data frame.
    let mut read_hmac = state(b"secret", &server_random, b'S');
    read_hmac.update(b"data");
    let tag = hmac_tag(&read_hmac);
    read_hmac.update(&tag);
    let mut data = vec![APPLICATION_DATA, 0x03, 0x03, 0x00, 0x08];
    data.extend_from_slice(&tag);
    data.extend_from_slice(b"data");
    peer.write_all(&data).await.expect("write");

    let mut stream = ShadowTlsStream::new(
        io,
        Vec::new(),
        state(b"secret", &server_random, b'C'),
        state(b"secret", &server_random, b'S'),
        Some(ignore),
    );
    let mut buf = [0u8; 4];
    stream.read_exact(&mut buf).await.expect("read");
    assert_eq!(&buf, b"data");
}

// -------------------------------------------------------- edge cases --

/// Builds a minimal ClientHello-shaped handshake message.
fn hello_with_session_id_len(session_id_len: u8) -> Vec<u8> {
    let mut hello = vec![CLIENT_HELLO, 0, 0, 0, 0x03, 0x03];
    hello.extend_from_slice(&[0x11; 32]); // client random
    hello.push(session_id_len);
    hello.extend_from_slice(&[0x22; SESSION_ID_LEN]); // session id slot
    hello.extend_from_slice(&[0x13, 0x01]); // one cipher suite
    hello.extend_from_slice(&[1, 0]); // null compression
    hello.extend_from_slice(&[0, 0]); // no extensions
    let len = u32::try_from(hello.len() - 4).expect("len");
    hello[1..4].copy_from_slice(&len.to_be_bytes()[1..]);
    hello
}

#[test]
fn session_id_rejects_short_hello() {
    let hello = vec![CLIENT_HELLO, 0, 0, 0, 0x03, 0x03];
    let err = sign_session_id(&hello, b"secret", &[0x33; 28]).expect_err("short hello");
    assert!(matches!(err, ShadowTlsError::Framing(_)), "{err}");
}

#[test]
fn session_id_rejects_unexpected_length_byte() {
    let hello = hello_with_session_id_len(16);
    let err = sign_session_id(&hello, b"secret", &[0x33; 28]).expect_err("session id length");
    assert!(matches!(err, ShadowTlsError::Framing(_)), "{err}");
}

#[test]
fn record_len_handles_partial_and_complete_records() {
    assert_eq!(record_len(&[]), None);
    assert_eq!(record_len(&[APPLICATION_DATA, 0x03, 0x03, 0]), None);
    assert_eq!(record_len(&[APPLICATION_DATA, 0x03, 0x03, 0, 0]), Some(5));
    assert_eq!(record_len(&[APPLICATION_DATA, 0x03, 0x03, 0, 1]), None);
    assert_eq!(
        record_len(&[APPLICATION_DATA, 0x03, 0x03, 0, 1, 0xaa]),
        Some(6)
    );
}

#[test]
fn different_passwords_produce_different_tags() {
    let server_random = [5u8; 32];
    let mut alpha = hmac_state(b"alpha", &server_random).expect("state");
    alpha.update(b"payload");
    let mut beta = hmac_state(b"beta", &server_random).expect("state");
    beta.update(b"payload");
    assert_ne!(hmac_tag(&alpha), hmac_tag(&beta));
}

#[test]
fn server_hello_parser_ignores_non_server_hello_records() {
    let (io, _peer) = tokio::io::duplex(64);
    let mut wrapper = ShadowTlsIo::new(io, SecretString::new("secret"));
    // Short handshake record: no panic, no ServerRandom.
    wrapper
        .parse_server_hello(&[HANDSHAKE, 0x03, 0x03, 0, 1, CLIENT_HELLO])
        .expect("short record");
    assert!(wrapper.server_random.is_none());
    // Full-length record that is not a ServerHello.
    let mut record = vec![HANDSHAKE, 0x03, 0x03, 0, 40];
    record.extend_from_slice(&[CLIENT_HELLO; 40]);
    wrapper.parse_server_hello(&record).expect("client hello");
    assert!(wrapper.server_random.is_none());
}

#[test]
fn into_parts_rejects_unread_handshake_data() {
    let (io, _peer) = tokio::io::duplex(64);
    let mut wrapper = ShadowTlsIo::new(io, SecretString::new("secret"));
    wrapper.read_out.extend_from_slice(b"leftover");
    let err = match wrapper.into_parts() {
        Ok(_) => panic!("unread handshake data must be rejected"),
        Err(err) => err,
    };
    assert!(matches!(err, ShadowTlsError::Framing(_)), "{err}");
}

#[tokio::test]
async fn data_phase_rejects_truncated_record() {
    let server_random = [1u8; 32];
    // Header promises 10 bytes but only 3 are buffered before EOF.
    let wire = vec![APPLICATION_DATA, 0x03, 0x03, 0, 10, 1, 2, 3];
    let mut stream = ShadowTlsStream::new(
        tokio::io::empty(),
        wire,
        state(b"secret", &server_random, b'C'),
        state(b"secret", &server_random, b'S'),
        None,
    );
    let mut buf = [0u8; 8];
    let err = stream.read(&mut buf).await.expect_err("truncated record");
    assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
}

#[tokio::test]
async fn data_phase_rejects_record_without_hmac() {
    let server_random = [2u8; 32];
    let wire = vec![APPLICATION_DATA, 0x03, 0x03, 0, 2, 0xaa, 0xbb];
    let mut stream = ShadowTlsStream::new(
        tokio::io::empty(),
        wire,
        state(b"secret", &server_random, b'C'),
        state(b"secret", &server_random, b'S'),
        None,
    );
    let mut buf = [0u8; 8];
    let err = stream
        .read(&mut buf)
        .await
        .expect_err("record without HMAC");
    assert!(err.to_string().contains("without HMAC"), "{err}");
}

#[tokio::test]
async fn data_phase_rejects_unexpected_handshake_record() {
    let server_random = [3u8; 32];
    let wire = vec![HANDSHAKE, 0x03, 0x03, 0, 1, CLIENT_HELLO];
    let mut stream = ShadowTlsStream::new(
        tokio::io::empty(),
        wire,
        state(b"secret", &server_random, b'C'),
        state(b"secret", &server_random, b'S'),
        None,
    );
    let mut buf = [0u8; 8];
    let err = stream
        .read(&mut buf)
        .await
        .expect_err("handshake in data phase");
    assert!(err.to_string().contains("unexpected handshake"), "{err}");
}

#[tokio::test]
async fn data_phase_alert_ends_stream() {
    let server_random = [4u8; 32];
    let wire = vec![ALERT, 0x03, 0x03, 0, 2, 1, 0];
    let mut stream = ShadowTlsStream::new(
        tokio::io::empty(),
        wire,
        state(b"secret", &server_random, b'C'),
        state(b"secret", &server_random, b'S'),
        None,
    );
    let mut buf = [0u8; 8];
    let n = stream.read(&mut buf).await.expect("close_notify");
    assert_eq!(n, 0);
    let n = stream.read(&mut buf).await.expect("eof");
    assert_eq!(n, 0);
}

#[tokio::test]
async fn data_phase_verifies_chained_records() {
    let server_random = [6u8; 32];
    let mut read_hmac = state(b"secret", &server_random, b'S');
    let mut wire = Vec::new();
    for message in [b"one".as_slice(), b"two".as_slice()] {
        read_hmac.update(message);
        let tag = hmac_tag(&read_hmac);
        read_hmac.update(&tag);
        wire.extend_from_slice(&[APPLICATION_DATA, 0x03, 0x03]);
        let len = u16::try_from(HMAC_SIZE + message.len()).expect("len");
        wire.extend_from_slice(&len.to_be_bytes());
        wire.extend_from_slice(&tag);
        wire.extend_from_slice(message);
    }
    let mut stream = ShadowTlsStream::new(
        tokio::io::empty(),
        wire,
        state(b"secret", &server_random, b'C'),
        state(b"secret", &server_random, b'S'),
        None,
    );
    let mut buf = [0u8; 6];
    stream.read_exact(&mut buf).await.expect("chained read");
    assert_eq!(&buf, b"onetwo");
}

#[tokio::test]
async fn data_phase_write_frames_and_authenticates() {
    let (io, mut peer) = tokio::io::duplex(1024);
    let server_random = [8u8; 32];
    let mut write_hmac = state(b"secret", &server_random, b'C');
    let mut stream = ShadowTlsStream::new(
        io,
        Vec::new(),
        write_hmac.clone(),
        state(b"secret", &server_random, b'S'),
        None,
    );
    stream.write_all(b"hello").await.expect("write");
    let mut reader = RecordReader::default();
    let record = reader.next(&mut peer).await.expect("record");
    assert_eq!(&record[..3], &[APPLICATION_DATA, 0x03, 0x03]);
    assert_eq!(u16::from_be_bytes([record[3], record[4]]), 9);
    write_hmac.update(b"hello");
    assert_eq!(&record[5..9], &hmac_tag(&write_hmac));
    assert_eq!(&record[9..], b"hello");
}

#[tokio::test]
async fn clients_with_different_passwords_are_distinguished() {
    let (cert, key) = self_signed("localhost");
    let handshake_addr = spawn_tls_echo(cert.clone(), key).await;
    let data_addr = spawn_echo().await;
    let shadow = spawn_shadow("secret", false, handshake_addr, data_addr).await;

    let ok = handshake(&shadow, cert.clone(), "localhost", "secret")
        .await
        .expect("matching password");
    drop(ok);
    let err = handshake(&shadow, cert, "localhost", "wrong")
        .await
        .expect_err("wrong password");
    assert!(matches!(err, ShadowTlsError::NotAuthenticated), "{err}");
}

// ------------------------------------------------------------ VLESS over --

#[tokio::test]
async fn vless_echo_through_shadowtls() {
    let (cert, key) = self_signed("localhost");
    let handshake_addr = spawn_tls_echo(cert.clone(), key).await;
    let data_addr = spawn_vless_echo().await;
    let shadow = spawn_shadow("secret", false, handshake_addr, data_addr).await;

    let endpoint = endpoint(shadow.addr);
    let transport = VlessOutbound::new_with_endpoint_security(
        endpoint.clone(),
        Uuid::nil(),
        None,
        VlessSecurity::ShadowTls(options("localhost", "secret")),
        noop(),
    );
    let mut stream = transport
        .connect_with_roots(&endpoint, target(), Duration::from_secs(5), vec![cert])
        .await
        .expect("vless over shadowtls");
    stream.write_all(b"hello vless").await.expect("write");
    let mut buf = [0u8; 11];
    stream.read_exact(&mut buf).await.expect("read");
    assert_eq!(&buf, b"hello vless");
    assert!(shadow.authenticated.load(Ordering::SeqCst));
}
