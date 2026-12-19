//! Host tests for the Shadowsocks outbound against a local mock server.
//!
//! The mock server uses the same `shadowsocks-crypto` primitives as the
//! outbound: these tests check the framing end to end, but they are
//! self-consistent rather than cross-implementation. Golden vectors from
//! shadowsocks-rust are a follow-up.

use std::io::ErrorKind;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aes::cipher::{BlockCipherDecrypt, KeyInit as BlockKeyInit};
use aes::{Aes128, Aes256};
use base64::Engine as _;
use shadowsocks_crypto::CipherKind;
use shadowsocks_crypto::v1::Cipher;
use shadowsocks_crypto::v2::tcp::TcpCipher;
use svwin_proto::config::{Endpoint, SecretString, SsMethod};
use svwin_proto::vless::VlessAddress;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

use super::{
    CipherState, EIH_LEN, ShadowsocksOutbound, Ss2022Method, identity_subkey, user_psk_hash,
};
use crate::outbound::{
    NoopProtector, OutboundError, ProtectError, SharedProtector, SocketProtector, Target,
};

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

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs()
}

fn psk_key(method: Ss2022Method) -> Vec<u8> {
    let len = if matches!(method, Ss2022Method::Aes128Gcm) {
        16
    } else {
        32
    };
    vec![0x42; len]
}

fn psk(method: Ss2022Method) -> SecretString {
    SecretString::new(base64::engine::general_purpose::STANDARD.encode(psk_key(method)))
}

/// Joins raw PSKs into the `iPSK1:...:uPSK` password form.
fn psk_chain(keys: &[&[u8]]) -> SecretString {
    let encoded: Vec<String> = keys
        .iter()
        .map(|key| base64::engine::general_purpose::STANDARD.encode(key))
        .collect();
    SecretString::new(encoded.join(":"))
}

/// Decrypts one EIH block with the AES block cipher of `psk`'s layer.
fn decrypt_eih(kind: CipherKind, psk: &[u8], salt: &[u8], block: &mut [u8; EIH_LEN]) {
    let subkey = identity_subkey(psk, salt);
    match kind.key_len() {
        16 => Aes128::new_from_slice(&subkey[..16])
            .expect("subkey length")
            .decrypt_block(block.into()),
        _ => Aes256::new_from_slice(&subkey[..32])
            .expect("subkey length")
            .decrypt_block(block.into()),
    }
}

pub(crate) fn legacy_key(password: &str, kind: CipherKind) -> Vec<u8> {
    let mut key = vec![0u8; kind.key_len()];
    shadowsocks_crypto::v1::openssl_bytes_to_key(password.as_bytes(), &mut key);
    key
}

fn new_cipher(kind: CipherKind, key: &[u8], salt: &[u8]) -> CipherState {
    if kind.is_aead_2022() {
        CipherState::V2(TcpCipher::new(kind, key, salt))
    } else {
        CipherState::V1(Box::new(Cipher::new(kind, key, salt)))
    }
}

fn seal(cipher: &mut CipherState, plaintext: &[u8], tag: usize) -> Vec<u8> {
    let mut packet = plaintext.to_vec();
    packet.resize(plaintext.len() + tag, 0);
    cipher.encrypt(&mut packet);
    packet
}

async fn read_chunk<S: AsyncRead + Unpin>(
    stream: &mut S,
    cipher: &mut CipherState,
    tag: usize,
) -> Option<Vec<u8>> {
    let mut length = vec![0u8; 2 + tag];
    stream.read_exact(&mut length).await.ok()?;
    if !cipher.decrypt(&mut length) {
        return None;
    }
    let length = usize::from(u16::from_be_bytes([length[0], length[1]]));
    let mut data = vec![0u8; length + tag];
    stream.read_exact(&mut data).await.ok()?;
    if !cipher.decrypt(&mut data) {
        return None;
    }
    data.truncate(length);
    Some(data)
}

/// Reads the AEAD-2022 request header packet and the first data packet.
async fn read_first_2022<S: AsyncRead + Unpin>(
    stream: &mut S,
    cipher: &mut CipherState,
    tag: usize,
) -> Option<Vec<u8>> {
    // The client header has no request salt: TYPE (1) + TIMESTAMP (8) +
    // LENGTH (2).
    let mut header = vec![0u8; 1 + 8 + 2 + tag];
    stream.read_exact(&mut header).await.ok()?;
    if !cipher.decrypt(&mut header) {
        return None;
    }
    let length = usize::from(u16::from_be_bytes([header[9], header[10]]));
    let mut data = vec![0u8; length + tag];
    stream.read_exact(&mut data).await.ok()?;
    if !cipher.decrypt(&mut data) {
        return None;
    }
    data.truncate(length);
    Some(data)
}

fn v2_header(stream_type: u8, timestamp: u64, request_salt: &[u8], length: usize) -> Vec<u8> {
    let mut header = Vec::with_capacity(1 + 8 + request_salt.len() + 2);
    header.push(stream_type);
    header.extend_from_slice(&timestamp.to_be_bytes());
    header.extend_from_slice(request_salt);
    header.extend_from_slice(&(length as u16).to_be_bytes());
    header
}

fn decode_address(bytes: &[u8]) -> Option<(VlessAddress, u16, usize)> {
    let atyp = *bytes.first()?;
    match atyp {
        0x01 => {
            let raw = bytes.get(1..7)?;
            let address = VlessAddress::Ipv4(Ipv4Addr::new(raw[0], raw[1], raw[2], raw[3]));
            let port = u16::from_be_bytes([raw[4], raw[5]]);
            Some((address, port, 7))
        }
        0x04 => {
            let raw = bytes.get(1..19)?;
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&raw[..16]);
            let address = VlessAddress::Ipv6(Ipv6Addr::from(octets));
            let port = u16::from_be_bytes([raw[16], raw[17]]);
            Some((address, port, 19))
        }
        0x03 => {
            let length = usize::from(*bytes.get(1)?);
            let raw = bytes.get(2..2 + length + 2)?;
            let domain = std::str::from_utf8(&raw[..length]).ok()?;
            let port = u16::from_be_bytes([raw[length], raw[length + 1]]);
            Some((VlessAddress::Domain(domain.into()), port, 2 + length + 2))
        }
        _ => None,
    }
}

/// Splits the first plaintext chunk into address and payload, dropping the
/// AEAD-2022 padding.
fn parse_first(first: &[u8], is_2022: bool) -> Option<(VlessAddress, u16, Vec<u8>)> {
    let (address, port, consumed) = decode_address(first)?;
    let rest = &first[consumed..];
    let payload = if is_2022 {
        let padding = usize::from(u16::from_be_bytes([*rest.first()?, *rest.get(1)?]));
        rest.get(2 + padding..)?.to_vec()
    } else {
        rest.to_vec()
    };
    Some((address, port, payload))
}

#[derive(Clone, Copy, Default)]
pub(crate) struct ServerBehaviour {
    wrong_response_salt: bool,
    stale_timestamp: bool,
    wrong_stream_type: bool,
    close_after_response: bool,
    truncate_response: bool,
    oversized_length: bool,
}

pub(crate) struct MockServer {
    pub(crate) addr: SocketAddr,
    pub(crate) seen: oneshot::Receiver<(VlessAddress, u16)>,
}

pub(crate) async fn spawn_server(
    kind: CipherKind,
    key: Vec<u8>,
    behaviour: ServerBehaviour,
) -> MockServer {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let (tx, seen) = oneshot::channel();
    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        serve(tcp, kind, &key, behaviour, tx).await;
    });
    MockServer { addr, seen }
}

async fn serve(
    mut tcp: TcpStream,
    kind: CipherKind,
    key: &[u8],
    behaviour: ServerBehaviour,
    seen: oneshot::Sender<(VlessAddress, u16)>,
) {
    let mut salt = vec![0u8; kind.salt_len()];
    if tcp.read_exact(&mut salt).await.is_err() {
        return;
    }
    serve_with_salt(tcp, kind, key, salt, behaviour, seen).await;
}

/// Serves one request after the salt was already read.
async fn serve_with_salt(
    mut tcp: TcpStream,
    kind: CipherKind,
    key: &[u8],
    salt: Vec<u8>,
    behaviour: ServerBehaviour,
    seen: oneshot::Sender<(VlessAddress, u16)>,
) {
    let tag = kind.tag_len();
    let salt_len = kind.salt_len();
    let mut cipher = new_cipher(kind, key, &salt);
    let first = if kind.is_aead_2022() {
        read_first_2022(&mut tcp, &mut cipher, tag).await
    } else {
        read_chunk(&mut tcp, &mut cipher, tag).await
    };
    let Some(first) = first else {
        // Wrong password/method: the connection is closed, the client read
        // fails.
        return;
    };
    let Some((address, port, _)) = parse_first(&first, kind.is_aead_2022()) else {
        return;
    };
    let _ = seen.send((address, port));

    let mut response_salt = vec![0u8; salt_len];
    shadowsocks_crypto::utils::random_iv_or_salt(&mut response_salt);
    let mut response_cipher = new_cipher(kind, key, &response_salt);
    if tcp.write_all(&response_salt).await.is_err() {
        return;
    }

    let mut first_response = true;
    loop {
        let Some(payload) = read_chunk(&mut tcp, &mut cipher, tag).await else {
            break;
        };

        // AEAD-2022 puts the length of the first response chunk into the
        // header packet; later chunks use the usual length packet.
        let mut length_in_header = false;
        if first_response {
            first_response = false;
            if kind.is_aead_2022() {
                let request_salt = if behaviour.wrong_response_salt {
                    &response_salt
                } else {
                    &salt
                };
                let timestamp = if behaviour.stale_timestamp {
                    now() - 3600
                } else {
                    now()
                };
                let stream_type = if behaviour.wrong_stream_type { 0 } else { 1 };
                let header = v2_header(stream_type, timestamp, request_salt, payload.len());
                let header = seal(&mut response_cipher, &header, tag);
                if tcp.write_all(&header).await.is_err() {
                    return;
                }
                length_in_header = true;
            } else if behaviour.oversized_length {
                // SIP004 reserves the two highest bits of the length.
                let length = seal(&mut response_cipher, &0x4000u16.to_be_bytes(), tag);
                let _ = tcp.write_all(&length).await;
                drain_until_closed(&mut tcp).await;
                return;
            }
        }

        if !length_in_header {
            let length = seal(
                &mut response_cipher,
                &(payload.len() as u16).to_be_bytes(),
                tag,
            );
            if tcp.write_all(&length).await.is_err() {
                return;
            }
        }
        let data = seal(&mut response_cipher, &payload, tag);
        if tcp.write_all(&data).await.is_err() {
            return;
        }

        if behaviour.close_after_response {
            if behaviour.truncate_response {
                // A partial length packet, then EOF.
                let _ = tcp.write_all(&[0u8; 3]).await;
            }
            let _ = tcp.shutdown().await;
            drain_until_closed(&mut tcp).await;
            return;
        }
    }

    // Keep the connection open until the client closes it, so a close cannot
    // reset the connection before the client has read the response.
    let mut byte = [0u8; 1];
    let _ = tcp.read(&mut byte).await;
}

/// Reads and discards input until the peer closes the write side.
async fn drain_until_closed(tcp: &mut TcpStream) {
    let mut sink = [0u8; 256];
    while let Ok(read) = tcp.read(&mut sink).await {
        if read == 0 {
            break;
        }
    }
}

/// A multi-user AEAD-2022 server: one master PSK, user PSKs selected by EIH.
pub(crate) struct MultiUserServer {
    pub(crate) addr: SocketAddr,
    /// Index of the user selected from the identity header; `None` when the
    /// identity is unknown and the connection is dropped.
    pub(crate) user: oneshot::Receiver<Option<usize>>,
    pub(crate) seen: oneshot::Receiver<(VlessAddress, u16)>,
}

pub(crate) async fn spawn_multiuser_server(
    kind: CipherKind,
    master: Vec<u8>,
    users: Vec<Vec<u8>>,
) -> MultiUserServer {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let (user_tx, user) = oneshot::channel();
    let (seen_tx, seen) = oneshot::channel();
    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        serve_multiuser(tcp, kind, &master, &users, user_tx, seen_tx).await;
    });
    MultiUserServer { addr, user, seen }
}

async fn serve_multiuser(
    mut tcp: TcpStream,
    kind: CipherKind,
    master: &[u8],
    users: &[Vec<u8>],
    user: oneshot::Sender<Option<usize>>,
    seen: oneshot::Sender<(VlessAddress, u16)>,
) {
    let mut salt = vec![0u8; kind.salt_len()];
    if tcp.read_exact(&mut salt).await.is_err() {
        return;
    }
    let mut eih = [0u8; EIH_LEN];
    if tcp.read_exact(&mut eih).await.is_err() {
        return;
    }
    decrypt_eih(kind, master, &salt, &mut eih);
    let selected = users.iter().position(|key| user_psk_hash(key) == eih);
    let _ = user.send(selected);
    let Some(index) = selected else {
        // Unknown identity: a real server resets the connection.
        return;
    };
    serve_with_salt(
        tcp,
        kind,
        &users[index],
        salt,
        ServerBehaviour::default(),
        seen,
    )
    .await;
}

async fn connect_2022(
    method: Ss2022Method,
    behaviour: ServerBehaviour,
) -> (MockServer, crate::outbound::BoxedStream) {
    let server = spawn_server(method.cipher_kind(), psk_key(method), behaviour).await;
    let outbound =
        ShadowsocksOutbound::new_2022(endpoint(server.addr), method, psk(method), noop())
            .expect("valid psk");
    let stream = outbound
        .connect_to(&endpoint(server.addr), domain_target())
        .await
        .expect("connect");
    (server, stream)
}

async fn echo_roundtrip(stream: &mut crate::outbound::BoxedStream) {
    stream.write_all(b"ping").await.expect("write");
    let mut buf = [0u8; 4];
    stream.read_exact(&mut buf).await.expect("read echo");
    assert_eq!(&buf, b"ping");
}

/// Asserts that the stream is closed without delivering payload: a clean EOF
/// or a reset are both valid ways for a proxy server to reject a connection.
async fn assert_closed_without_data(stream: &mut crate::outbound::BoxedStream) {
    let mut buf = [0u8; 4];
    match stream.read(&mut buf).await {
        Ok(0) => {}
        Ok(read) => panic!("unexpected {read} bytes after a rejected handshake"),
        Err(error) => assert!(
            matches!(
                error.kind(),
                ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset
            ),
            "unexpected: {error:?}"
        ),
    }
}

#[tokio::test]
async fn aead_2022_aes_128_gcm_echoes_payload() {
    let (server, mut stream) =
        connect_2022(Ss2022Method::Aes128Gcm, ServerBehaviour::default()).await;
    echo_roundtrip(&mut stream).await;
    assert_eq!(
        server.seen.await.expect("server saw request"),
        (VlessAddress::Domain("example.com".into()), 443)
    );
}

#[tokio::test]
async fn aead_2022_chacha20_poly1305_echoes_payload() {
    let (server, mut stream) =
        connect_2022(Ss2022Method::ChaCha20Poly1305, ServerBehaviour::default()).await;
    echo_roundtrip(&mut stream).await;
    assert_eq!(
        server.seen.await.expect("server saw request"),
        (VlessAddress::Domain("example.com".into()), 443)
    );
}

#[tokio::test]
async fn aead_2022_aes_256_gcm_echoes_payload() {
    let (server, mut stream) =
        connect_2022(Ss2022Method::Aes256Gcm, ServerBehaviour::default()).await;
    echo_roundtrip(&mut stream).await;
    assert_eq!(
        server.seen.await.expect("server saw request"),
        (VlessAddress::Domain("example.com".into()), 443)
    );
}

#[test]
fn eih_chain_is_layered_from_relay_to_user() {
    let method = Ss2022Method::Aes128Gcm;
    let kind = method.cipher_kind();
    let relay = vec![0x11u8; 16];
    let server = vec![0x22u8; 16];
    let user = vec![0x33u8; 16];
    let salt = vec![0x44u8; 16];
    let outbound = ShadowsocksOutbound::new_2022(
        endpoint(SocketAddr::from(([127, 0, 0, 1], 8388))),
        method,
        psk_chain(&[&relay, &server, &user]),
        noop(),
    )
    .expect("valid chain");

    let headers = outbound.eih_headers(&salt);
    assert_eq!(headers.len(), 2 * EIH_LEN);

    let mut first = [0u8; EIH_LEN];
    first.copy_from_slice(&headers[..EIH_LEN]);
    decrypt_eih(kind, &relay, &salt, &mut first);
    assert_eq!(first, user_psk_hash(&server));

    let mut second = [0u8; EIH_LEN];
    second.copy_from_slice(&headers[EIH_LEN..]);
    decrypt_eih(kind, &server, &salt, &mut second);
    assert_eq!(second, user_psk_hash(&user));
}

#[test]
fn eih_overhead_is_per_connection_and_small() {
    use std::hint::black_box;
    use std::time::Instant;

    let outbound = ShadowsocksOutbound::new_2022(
        endpoint(SocketAddr::from(([127, 0, 0, 1], 8388))),
        Ss2022Method::Aes128Gcm,
        psk_chain(&[&[0x11u8; 16], &[0x22u8; 16], &[0x33u8; 16]]),
        noop(),
    )
    .expect("valid chain");
    let salt = [0x44u8; 16];
    for _ in 0..1000 {
        black_box(outbound.eih_headers(&salt));
    }
    const ITERATIONS: u32 = 20_000;
    let start = Instant::now();
    for _ in 0..ITERATIONS {
        black_box(outbound.eih_headers(black_box(&salt)));
    }
    let per = start.elapsed() / ITERATIONS;
    println!("EIH (2 layers): {per:?} per connection");
    // Generous bound: EIH runs once per connection, so a regression that
    // derives identity subkeys per chunk would be orders of magnitude above.
    assert!(per < Duration::from_millis(1), "EIH overhead {per:?}");
}

#[tokio::test]
async fn multiuser_eih_selects_each_user_psk() {
    let method = Ss2022Method::Aes128Gcm;
    let master = vec![0x10u8; 16];
    let users = vec![vec![0x21u8; 16], vec![0x22u8; 16], vec![0x23u8; 16]];
    for (index, user) in users.iter().enumerate() {
        let server =
            spawn_multiuser_server(method.cipher_kind(), master.clone(), users.clone()).await;
        let outbound = ShadowsocksOutbound::new_2022(
            endpoint(server.addr),
            method,
            psk_chain(&[&master, user]),
            noop(),
        )
        .expect("valid chain");
        let mut stream = outbound
            .connect_to(&endpoint(server.addr), domain_target())
            .await
            .expect("connect");
        echo_roundtrip(&mut stream).await;
        assert_eq!(server.user.await.expect("user"), Some(index));
        assert_eq!(
            server.seen.await.expect("server saw request"),
            (VlessAddress::Domain("example.com".into()), 443)
        );
    }
}

#[tokio::test]
async fn multiuser_unknown_identity_is_rejected() {
    let method = Ss2022Method::Aes128Gcm;
    let master = vec![0x10u8; 16];
    let users = vec![vec![0x21u8; 16], vec![0x22u8; 16]];
    let server = spawn_multiuser_server(method.cipher_kind(), master.clone(), users).await;
    let stranger = vec![0x99u8; 16];
    let outbound = ShadowsocksOutbound::new_2022(
        endpoint(server.addr),
        method,
        psk_chain(&[&master, &stranger]),
        noop(),
    )
    .expect("valid chain");
    let mut stream = outbound
        .connect_to(&endpoint(server.addr), domain_target())
        .await
        .expect("connect");
    let _ = stream.write_all(b"ping").await;
    assert_closed_without_data(&mut stream).await;
    assert_eq!(server.user.await.expect("user"), None);
}

#[test]
fn psk_chain_is_parsed_from_config() {
    let addr = SocketAddr::from(([127, 0, 0, 1], 8388));
    let chain = psk_chain(&[&[1u8; 16], &[2u8; 16], &[3u8; 16]]);
    ShadowsocksOutbound::from_config(endpoint(addr), SsMethod::Aead2022Aes128Gcm, chain, noop())
        .expect("a multi-PSK chain is a valid config");

    let bad = SecretString::new(format!(
        "{}:{}",
        base64::engine::general_purpose::STANDARD.encode([1u8; 16]),
        "not-base64!"
    ));
    let error =
        ShadowsocksOutbound::from_config(endpoint(addr), SsMethod::Aead2022Aes128Gcm, bad, noop())
            .expect_err("an invalid chain member must be rejected");
    assert!(
        matches!(error, OutboundError::Io(_)),
        "unexpected: {error:?}"
    );

    let mixed = SecretString::new(format!(
        "{}:{}",
        base64::engine::general_purpose::STANDARD.encode([1u8; 16]),
        base64::engine::general_purpose::STANDARD.encode([2u8; 32])
    ));
    let error = ShadowsocksOutbound::from_config(
        endpoint(addr),
        SsMethod::Aead2022Aes128Gcm,
        mixed,
        noop(),
    )
    .expect_err("keys of another length must be rejected");
    assert!(
        matches!(error, OutboundError::Io(_)),
        "unexpected: {error:?}"
    );

    let error = ShadowsocksOutbound::new_2022(
        endpoint(addr),
        Ss2022Method::ChaCha20Poly1305,
        psk_chain(&[&[1u8; 32], &[2u8; 32]]),
        noop(),
    )
    .expect_err("EIH is AES-only");
    assert!(
        matches!(error, OutboundError::Unsupported(_)),
        "unexpected: {error:?}"
    );
}

#[tokio::test]
async fn handshake_places_eih_after_salt_and_pads_within_bounds() {
    let method = Ss2022Method::Aes128Gcm;
    let kind = method.cipher_kind();
    let master = vec![0x51u8; 16];
    let user = vec![0x52u8; 16];
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let outbound =
        ShadowsocksOutbound::new_2022(endpoint(addr), method, psk_chain(&[&master, &user]), noop())
            .expect("outbound");
    let server = endpoint(addr);
    let client = tokio::spawn(async move {
        outbound
            .connect_to(&server, domain_target())
            .await
            .expect("connect")
    });

    let (mut tcp, _) = listener.accept().await.expect("accept");
    let mut salt = vec![0u8; kind.salt_len()];
    tcp.read_exact(&mut salt).await.expect("salt");
    let mut eih = [0u8; EIH_LEN];
    tcp.read_exact(&mut eih).await.expect("eih");
    decrypt_eih(kind, &master, &salt, &mut eih);
    assert_eq!(eih, user_psk_hash(&user));

    let tag = kind.tag_len();
    let mut header = vec![0u8; 1 + 8 + 2 + tag];
    tcp.read_exact(&mut header).await.expect("header");
    let mut cipher = TcpCipher::new(kind, &user, &salt);
    assert!(cipher.decrypt_packet(&mut header));
    assert_eq!(header[0], 0, "client-to-server stream type");
    let length = usize::from(u16::from_be_bytes([header[9], header[10]]));
    let mut chunk = vec![0u8; length + tag];
    tcp.read_exact(&mut chunk).await.expect("chunk");
    assert!(cipher.decrypt_packet(&mut chunk));
    chunk.truncate(length);

    let (address, port, consumed) = decode_address(&chunk).expect("address");
    assert_eq!(address, VlessAddress::Domain("example.com".into()));
    assert_eq!(port, 443);
    let padding = usize::from(u16::from_be_bytes([chunk[consumed], chunk[consumed + 1]]));
    assert!((1..=900).contains(&padding), "padding {padding}");
    assert_eq!(chunk.len(), consumed + 2 + padding);

    drop(tcp);
    let _stream = client.await.expect("client task");
}

#[tokio::test]
async fn legacy_chacha20_ietf_poly1305_echoes_payload() {
    let kind = CipherKind::CHACHA20_POLY1305;
    let server = spawn_server(kind, legacy_key("secret", kind), ServerBehaviour::default()).await;
    let outbound = ShadowsocksOutbound::new(
        endpoint(server.addr),
        SsMethod::ChaCha20Poly1305,
        SecretString::new("secret"),
        noop(),
    )
    .expect("outbound");
    let mut stream = outbound
        .connect_to(&endpoint(server.addr), domain_target())
        .await
        .expect("connect");
    echo_roundtrip(&mut stream).await;
    assert_eq!(
        server.seen.await.expect("server saw request"),
        (VlessAddress::Domain("example.com".into()), 443)
    );
}

#[tokio::test]
async fn legacy_aes_256_gcm_echoes_payload() {
    let kind = CipherKind::AES_256_GCM;
    let server = spawn_server(kind, legacy_key("secret", kind), ServerBehaviour::default()).await;
    let outbound = ShadowsocksOutbound::new(
        endpoint(server.addr),
        SsMethod::Aes256Gcm,
        SecretString::new("secret"),
        noop(),
    )
    .expect("outbound");
    let mut stream = outbound
        .connect_to(&endpoint(server.addr), domain_target())
        .await
        .expect("connect");
    echo_roundtrip(&mut stream).await;
}

#[tokio::test]
async fn ipv4_and_ipv6_targets_are_encoded() {
    for address in [
        VlessAddress::Ipv4(Ipv4Addr::new(192, 0, 2, 1)),
        VlessAddress::Ipv6("2001:db8::1".parse().expect("ipv6")),
    ] {
        let method = Ss2022Method::Aes128Gcm;
        let server = spawn_server(
            method.cipher_kind(),
            psk_key(method),
            ServerBehaviour::default(),
        )
        .await;
        let outbound =
            ShadowsocksOutbound::new_2022(endpoint(server.addr), method, psk(method), noop())
                .expect("valid psk");
        let mut stream = outbound
            .connect_to(&endpoint(server.addr), target(address.clone()))
            .await
            .expect("connect");
        echo_roundtrip(&mut stream).await;
        assert_eq!(
            server.seen.await.expect("server saw request"),
            (address, 443)
        );
    }
}

#[tokio::test]
async fn wrong_password_fails_the_connection() {
    let method = Ss2022Method::Aes128Gcm;
    let mut server_key = psk_key(method);
    server_key[0] ^= 0xff;
    let server = spawn_server(method.cipher_kind(), server_key, ServerBehaviour::default()).await;
    let outbound =
        ShadowsocksOutbound::new_2022(endpoint(server.addr), method, psk(method), noop())
            .expect("valid psk");
    let mut stream = outbound
        .connect_to(&endpoint(server.addr), domain_target())
        .await
        .expect("connect");
    let _ = stream.write_all(b"ping").await;
    assert_closed_without_data(&mut stream).await;
}

#[tokio::test]
async fn wrong_method_fails_the_connection() {
    // The client uses a 32-byte-key cipher, the server a 16-byte-key one, so
    // even the salt length disagrees.
    let server_kind = CipherKind::AES_128_GCM;
    let server = spawn_server(
        server_kind,
        legacy_key("secret", server_kind),
        ServerBehaviour::default(),
    )
    .await;
    let outbound = ShadowsocksOutbound::new(
        endpoint(server.addr),
        SsMethod::ChaCha20Poly1305,
        SecretString::new("secret"),
        noop(),
    )
    .expect("outbound");
    let mut stream = outbound
        .connect_to(&endpoint(server.addr), domain_target())
        .await
        .expect("connect");
    let _ = stream.write_all(b"ping").await;
    assert_closed_without_data(&mut stream).await;
}

#[test]
fn invalid_2022_psk_is_rejected() {
    let addr = SocketAddr::from(([127, 0, 0, 1], 8388));
    let error = ShadowsocksOutbound::new_2022(
        endpoint(addr),
        Ss2022Method::Aes128Gcm,
        SecretString::new("not base64!"),
        noop(),
    )
    .expect_err("non-base64 psk must be rejected");
    assert!(
        matches!(error, OutboundError::Io(_)),
        "unexpected: {error:?}"
    );

    let short = SecretString::new(base64::engine::general_purpose::STANDARD.encode([1u8; 5]));
    let error =
        ShadowsocksOutbound::new_2022(endpoint(addr), Ss2022Method::Aes128Gcm, short, noop())
            .expect_err("a psk of the wrong length must be rejected");
    assert!(
        matches!(error, OutboundError::Io(_)),
        "unexpected: {error:?}"
    );
}

#[tokio::test]
async fn replayed_response_salt_is_rejected() {
    let (server, mut stream) = connect_2022(
        Ss2022Method::Aes128Gcm,
        ServerBehaviour {
            wrong_response_salt: true,
            ..ServerBehaviour::default()
        },
    )
    .await;
    stream.write_all(b"ping").await.expect("write");
    let mut buf = [0u8; 4];
    let error = stream
        .read(&mut buf)
        .await
        .expect_err("a replayed response must be rejected");
    assert_eq!(error.kind(), ErrorKind::InvalidData);
    let _ = server.seen.await;
}

#[tokio::test]
async fn stale_response_timestamp_is_rejected() {
    let (server, mut stream) = connect_2022(
        Ss2022Method::Aes128Gcm,
        ServerBehaviour {
            stale_timestamp: true,
            ..ServerBehaviour::default()
        },
    )
    .await;
    stream.write_all(b"ping").await.expect("write");
    let mut buf = [0u8; 4];
    let error = stream
        .read(&mut buf)
        .await
        .expect_err("an old response timestamp must be rejected");
    assert_eq!(error.kind(), ErrorKind::InvalidData);
    let _ = server.seen.await;
}

#[tokio::test]
async fn connect_times_out_when_the_accept_queue_is_full() {
    let socket = tokio::net::TcpSocket::new_v4().expect("socket");
    socket
        .bind("127.0.0.1:0".parse().expect("addr"))
        .expect("bind");
    let listener = socket.listen(0).expect("listen");
    let addr = listener.local_addr().expect("local addr");
    // A backlog of 0 still completes one handshake; the next SYN waits.
    let _filler = TcpStream::connect(addr).await.expect("filler connect");

    let outbound = ShadowsocksOutbound::new(
        endpoint(addr),
        SsMethod::Aes128Gcm,
        SecretString::new("secret"),
        noop(),
    )
    .expect("outbound");
    let error = outbound
        .connect_to_with_timeout(&endpoint(addr), domain_target(), Duration::from_millis(100))
        .await
        .err()
        .expect("a full accept queue must time out");
    assert!(
        matches!(error, OutboundError::Timeout(_)),
        "unexpected: {error:?}"
    );
    drop(listener);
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
    let method = Ss2022Method::Aes128Gcm;
    let server = spawn_server(
        method.cipher_kind(),
        psk_key(method),
        ServerBehaviour::default(),
    )
    .await;
    let protector = Arc::new(RecordingProtector::default());
    let outbound = ShadowsocksOutbound::new_2022(
        endpoint(server.addr),
        method,
        psk(method),
        protector.clone(),
    )
    .expect("valid psk");
    let stream = outbound
        .connect_to(&endpoint(server.addr), domain_target())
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
    let outbound = ShadowsocksOutbound::new(
        endpoint(SocketAddr::from(([127, 0, 0, 1], 8388))),
        SsMethod::Aes128Gcm,
        SecretString::new("hunter2"),
        noop(),
    )
    .expect("outbound");
    let debug = format!("{outbound:?}");
    assert!(!debug.contains("hunter2"), "secret leaked: {debug}");
    assert!(debug.contains("[redacted]"), "unexpected: {debug}");
}

#[test]
fn psk_chain_is_redacted_in_debug_output() {
    let outbound = ShadowsocksOutbound::new_2022(
        endpoint(SocketAddr::from(([127, 0, 0, 1], 8388))),
        Ss2022Method::Aes128Gcm,
        psk_chain(&[&[0x77u8; 16], &[0x78u8; 16]]),
        noop(),
    )
    .expect("outbound");
    let debug = format!("{outbound:?}");
    assert!(!debug.contains("119, 119"), "raw psk leaked: {debug}");
    assert!(!debug.contains("120, 120"), "raw psk leaked: {debug}");
    assert!(debug.contains("layers: 2"), "unexpected: {debug}");
}

#[test]
fn xchacha_method_is_supported() {
    ShadowsocksOutbound::from_config(
        endpoint(SocketAddr::from(([127, 0, 0, 1], 8388))),
        SsMethod::XChaCha20Poly1305,
        SecretString::new("secret"),
        noop(),
    )
    .expect("xchacha is a legacy AEAD method");
}

#[tokio::test]
async fn clean_server_close_after_response_is_eof() {
    let (server, mut stream) = connect_2022(
        Ss2022Method::Aes128Gcm,
        ServerBehaviour {
            close_after_response: true,
            ..ServerBehaviour::default()
        },
    )
    .await;
    echo_roundtrip(&mut stream).await;

    let mut buf = [0u8; 8];
    assert_eq!(
        stream.read(&mut buf).await.expect("clean EOF"),
        0,
        "a close on a chunk boundary is a clean end of stream"
    );
    let _ = server.seen.await;
}

#[tokio::test]
async fn truncated_packet_is_unexpected_eof() {
    let (server, mut stream) = connect_2022(
        Ss2022Method::Aes128Gcm,
        ServerBehaviour {
            close_after_response: true,
            truncate_response: true,
            ..ServerBehaviour::default()
        },
    )
    .await;
    echo_roundtrip(&mut stream).await;

    let mut buf = [0u8; 8];
    let error = stream
        .read(&mut buf)
        .await
        .expect_err("a partial length packet must be an error");
    assert_eq!(error.kind(), ErrorKind::UnexpectedEof);
    let _ = server.seen.await;
}

#[tokio::test]
async fn error_after_a_short_read_keeps_its_kind() {
    let (server, mut stream) = connect_2022(
        Ss2022Method::Aes128Gcm,
        ServerBehaviour {
            close_after_response: true,
            truncate_response: true,
            ..ServerBehaviour::default()
        },
    )
    .await;
    stream.write_all(b"ping").await.expect("write");
    // Let the truncated length packet and the close reach the socket: the
    // first read must then deliver the echo and hit the error in one poll.
    tokio::time::sleep(Duration::from_millis(500)).await;

    let mut buf = [0u8; 1024];
    let read = stream.read(&mut buf).await.expect("short read");
    assert_eq!(read, 4, "the echo is delivered as a short read");
    // The next call reports the remembered error; its kind is what relay/mux
    // use to tell a clean close (UnexpectedEof) from a real failure.
    let error = stream.read(&mut buf).await.expect_err("truncated packet");
    assert_eq!(
        error.kind(),
        ErrorKind::UnexpectedEof,
        "unexpected: {error:?}"
    );
    let _ = server.seen.await;
}

#[tokio::test]
async fn legacy_oversized_length_is_rejected() {
    let kind = CipherKind::AES_128_GCM;
    let server = spawn_server(
        kind,
        legacy_key("secret", kind),
        ServerBehaviour {
            oversized_length: true,
            ..ServerBehaviour::default()
        },
    )
    .await;
    let outbound = ShadowsocksOutbound::new(
        endpoint(server.addr),
        SsMethod::Aes128Gcm,
        SecretString::new("secret"),
        noop(),
    )
    .expect("outbound");
    let mut stream = outbound
        .connect_to(&endpoint(server.addr), domain_target())
        .await
        .expect("connect");
    stream.write_all(b"ping").await.expect("write");

    let mut buf = [0u8; 4];
    let error = stream
        .read(&mut buf)
        .await
        .expect_err("a length above 0x3FFF must be rejected");
    assert_eq!(error.kind(), ErrorKind::InvalidData);
}

#[tokio::test]
async fn wrong_response_stream_type_is_rejected() {
    let (server, mut stream) = connect_2022(
        Ss2022Method::Aes128Gcm,
        ServerBehaviour {
            wrong_stream_type: true,
            ..ServerBehaviour::default()
        },
    )
    .await;
    stream.write_all(b"ping").await.expect("write");

    let mut buf = [0u8; 4];
    let error = stream
        .read(&mut buf)
        .await
        .expect_err("a client stream type in a response must be rejected");
    assert_eq!(error.kind(), ErrorKind::InvalidData);
    let _ = server.seen.await;
}

#[test]
fn unpadded_2022_psk_is_accepted() {
    let padded = base64::engine::general_purpose::STANDARD.encode([0x42u8; 16]);
    let unpadded = padded.trim_end_matches('=').to_string();
    assert!(unpadded.len() < padded.len(), "the test psk needs padding");
    ShadowsocksOutbound::new_2022(
        endpoint(SocketAddr::from(([127, 0, 0, 1], 8388))),
        Ss2022Method::Aes128Gcm,
        SecretString::new(unpadded),
        noop(),
    )
    .expect("unpadded psk");
}

#[tokio::test]
async fn multi_chunk_payload_is_echoed() {
    let (server, mut stream) =
        connect_2022(Ss2022Method::Aes128Gcm, ServerBehaviour::default()).await;
    // Above the 0xFFFF AEAD-2022 chunk limit, so the writer emits 4 chunks.
    let payload: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
    stream.write_all(&payload).await.expect("write");
    let mut echoed = vec![0u8; payload.len()];
    stream.read_exact(&mut echoed).await.expect("read echo");
    assert_eq!(echoed, payload);
    let _ = server.seen.await;
}

/// The mux carrier is a plain SS stream whose target is `v1.mux.cool:9527`:
/// Xray has no dedicated mux command for Shadowsocks, its inbound dispatcher
/// answers that destination with a mux server.
#[tokio::test]
async fn mux_carrier_targets_v1_mux_cool() {
    use crate::mux::{MuxCarrier, MuxOptions, MuxOutbound};
    use crate::outbound::Outbound;

    let kind = CipherKind::AES_128_GCM;
    let server = spawn_server(kind, legacy_key("secret", kind), ServerBehaviour::default()).await;
    let outbound = ShadowsocksOutbound::new(
        endpoint(server.addr),
        SsMethod::Aes128Gcm,
        SecretString::new("secret"),
        noop(),
    )
    .expect("outbound");
    let mux = MuxOutbound::new(
        Arc::new(outbound) as Arc<dyn MuxCarrier>,
        MuxOptions::default(),
    );
    let mut stream = mux
        .connect(Target {
            address: VlessAddress::Ipv4(Ipv4Addr::LOCALHOST),
            port: 80,
        })
        .await
        .expect("mux stream");
    stream.write_all(b"ping").await.expect("write");
    let (address, port) = server.seen.await.expect("server saw the request");
    assert_eq!(address, VlessAddress::Domain("v1.mux.cool".into()));
    assert_eq!(port, 9527);
}

/// `xudpProxyUDP443: skip` bypasses mux: Shadowsocks has a native UDP relay,
/// so the mux outbound must reach it instead of opening an XUDP connection.
#[tokio::test]
async fn mux_skip_uses_the_native_udp_relay() {
    use crate::mux::{MuxCarrier, MuxOptions, MuxOutbound};
    use crate::outbound::Outbound;
    use svwin_proto::config::Udp443Policy;

    // Nothing listens on this address: the mux (TCP) path cannot connect, so
    // an opened UDP session proves the native relay was used.
    let addr = SocketAddr::from(([127, 0, 0, 1], 9));
    let outbound = ShadowsocksOutbound::new(
        endpoint(addr),
        SsMethod::Aes128Gcm,
        SecretString::new("secret"),
        noop(),
    )
    .expect("outbound");

    let native = MuxCarrier::open_native_udp(&outbound, domain_target()).await;
    assert!(
        native.is_ok(),
        "the carrier has a native UDP relay: {:?}",
        native.err()
    );

    let mux = MuxOutbound::new(
        Arc::new(outbound) as Arc<dyn MuxCarrier>,
        MuxOptions {
            udp443: Udp443Policy::Skip,
            ..MuxOptions::default()
        },
    );
    let session = mux
        .open_udp(Target {
            address: VlessAddress::Ipv4(Ipv4Addr::LOCALHOST),
            port: 443,
        })
        .await;
    assert!(
        session.is_ok(),
        "skip must reach the native relay, not XUDP: {:?}",
        session.err()
    );
}

// ---------------------------------------------------------------------------
// Interop with the real Xray binary
// ---------------------------------------------------------------------------

use serde_json::json;

use crate::outbound::xray_lab::{
    XrayServer, base_config, echo_roundtrip as echo_payload, free_port, spawn_tcp_echo, start_xray,
    test_payload,
};

const XRAY_PASSWORD: &str = "interop-secret";

/// Starts an Xray Shadowsocks inbound (`tcp,udp`) with `method`/`password`.
async fn start_ss_xray(name: &str, method: &str, password: &str) -> Option<(XrayServer, u16)> {
    let port = free_port().await;
    let config = base_config(json!({
        "listen": "127.0.0.1",
        "port": port,
        "protocol": "shadowsocks",
        "settings": { "method": method, "password": password, "network": "tcp,udp" }
    }));
    let server = start_xray(name, port, config).await?;
    let echo = spawn_tcp_echo().await;
    Some((server, echo))
}

fn legacy_outbound(server: &XrayServer, method: SsMethod) -> ShadowsocksOutbound {
    ShadowsocksOutbound::new(
        endpoint(server.addr),
        method,
        SecretString::new(XRAY_PASSWORD),
        noop(),
    )
    .expect("legacy outbound")
}

fn outbound_2022(server: &XrayServer, method: Ss2022Method) -> ShadowsocksOutbound {
    ShadowsocksOutbound::new_2022(endpoint(server.addr), method, psk(method), noop())
        .expect("2022 outbound")
}

async fn xray_tcp_echo(
    name: &str,
    method: &str,
    password: &str,
    outbound: impl FnOnce(&XrayServer) -> ShadowsocksOutbound,
) {
    let Some((server, echo)) = start_ss_xray(name, method, password).await else {
        return;
    };
    let mut stream = outbound(&server)
        .connect_to(
            &endpoint(server.addr),
            Target {
                address: VlessAddress::Ipv4(Ipv4Addr::LOCALHOST),
                port: echo,
            },
        )
        .await
        .expect("connect");
    echo_payload(&mut stream, b"ping").await;
}

#[tokio::test]
async fn xray_tcp_legacy_aes_128_gcm_echo() {
    xray_tcp_echo("ss-legacy-aes128", "aes-128-gcm", XRAY_PASSWORD, |server| {
        legacy_outbound(server, SsMethod::Aes128Gcm)
    })
    .await;
}

#[tokio::test]
async fn xray_tcp_legacy_aes_256_gcm_echo() {
    xray_tcp_echo("ss-legacy-aes256", "aes-256-gcm", XRAY_PASSWORD, |server| {
        legacy_outbound(server, SsMethod::Aes256Gcm)
    })
    .await;
}

#[tokio::test]
async fn xray_tcp_legacy_chacha20_echo() {
    xray_tcp_echo(
        "ss-legacy-chacha",
        "chacha20-ietf-poly1305",
        XRAY_PASSWORD,
        |server| legacy_outbound(server, SsMethod::ChaCha20Poly1305),
    )
    .await;
}

#[tokio::test]
async fn xray_tcp_legacy_xchacha20_echo() {
    xray_tcp_echo(
        "ss-legacy-xchacha",
        "xchacha20-ietf-poly1305",
        XRAY_PASSWORD,
        |server| legacy_outbound(server, SsMethod::XChaCha20Poly1305),
    )
    .await;
}

#[tokio::test]
async fn xray_tcp_2022_aes_128_gcm_echo() {
    xray_tcp_echo(
        "ss-2022-aes128",
        "2022-blake3-aes-128-gcm",
        psk(Ss2022Method::Aes128Gcm).expose(),
        |server| outbound_2022(server, Ss2022Method::Aes128Gcm),
    )
    .await;
}

#[tokio::test]
async fn xray_tcp_2022_aes_256_gcm_echo() {
    xray_tcp_echo(
        "ss-2022-aes256",
        "2022-blake3-aes-256-gcm",
        psk(Ss2022Method::Aes256Gcm).expose(),
        |server| outbound_2022(server, Ss2022Method::Aes256Gcm),
    )
    .await;
}

#[tokio::test]
async fn xray_tcp_2022_chacha20_echo() {
    xray_tcp_echo(
        "ss-2022-chacha",
        "2022-blake3-chacha20-poly1305",
        psk(Ss2022Method::ChaCha20Poly1305).expose(),
        |server| outbound_2022(server, Ss2022Method::ChaCha20Poly1305),
    )
    .await;
}

#[tokio::test]
async fn xray_parallel_100_connections() {
    let method = Ss2022Method::Aes128Gcm;
    let Some((server, echo)) = start_ss_xray(
        "ss-parallel",
        "2022-blake3-aes-128-gcm",
        psk(method).expose(),
    )
    .await
    else {
        return;
    };
    let outbound = outbound_2022(&server, method);
    let mut tasks = tokio::task::JoinSet::new();
    for index in 0..100u8 {
        let outbound = outbound.clone();
        let endpoint = endpoint(server.addr);
        tasks.spawn(async move {
            let target = Target {
                address: VlessAddress::Ipv4(Ipv4Addr::LOCALHOST),
                port: echo,
            };
            let mut stream = outbound
                .connect_to(&endpoint, target)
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
    let method = Ss2022Method::Aes128Gcm;
    let Some((server, echo)) = start_ss_xray(
        "ss-half-close",
        "2022-blake3-aes-128-gcm",
        psk(method).expose(),
    )
    .await
    else {
        return;
    };
    let stream = outbound_2022(&server, method)
        .connect_to(
            &endpoint(server.addr),
            Target {
                address: VlessAddress::Ipv4(Ipv4Addr::LOCALHOST),
                port: echo,
            },
        )
        .await
        .expect("connect");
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
    let method = Ss2022Method::Aes128Gcm;
    let Some((server, echo)) =
        start_ss_xray("ss-10mib", "2022-blake3-aes-128-gcm", psk(method).expose()).await
    else {
        return;
    };
    let stream = outbound_2022(&server, method)
        .connect_to(
            &endpoint(server.addr),
            Target {
                address: VlessAddress::Ipv4(Ipv4Addr::LOCALHOST),
                port: echo,
            },
        )
        .await
        .expect("connect");
    let payload = test_payload(10 * 1024 * 1024);
    let expected = payload.clone();
    let (mut reader, mut writer) = tokio::io::split(stream);
    // T614: the Xray oracle never half-closes the relayed connection. On the
    // client's FIN it tears the whole connection down and cancels the
    // download direction (a delayed-echo counterexample gets `early eof`
    // through plain TCP as well, without any Shadowsocks code in the path;
    // docs/bench/1.5-shadowsocks-flake.md). Read the length-delimited echo
    // before sending FIN so that teardown cannot truncate it; half-close
    // itself is covered by `xray_half_close_keeps_the_response_side_open`.
    let roundtrip = async {
        let write = async { writer.write_all(&payload).await.expect("write payload") };
        let read = async {
            let mut echoed = vec![0u8; expected.len()];
            reader.read_exact(&mut echoed).await.expect("read echo");
            echoed
        };
        let ((), echoed) = tokio::join!(write, read);
        writer.shutdown().await.expect("shutdown after roundtrip");
        echoed
    };
    // Hang guard, not a performance bound: 25 s was the slowest loaded run
    // measured (loadavg ~45), 3.5 s isolated.
    let echoed = tokio::time::timeout(Duration::from_secs(60), roundtrip)
        .await
        .expect("10 MiB roundtrip hung");
    assert_eq!(echoed, expected);
}

async fn xray_udp_echo(
    name: &str,
    method: &str,
    password: &str,
    outbound: impl FnOnce(&XrayServer) -> ShadowsocksOutbound,
) {
    let Some((server, _)) = start_ss_xray(name, method, password).await else {
        return;
    };
    let echo = crate::outbound::xray_lab::spawn_udp_echo().await;
    let mut session = outbound(&server)
        .open_udp_to(
            &endpoint(server.addr),
            Target {
                address: VlessAddress::Ipv4(Ipv4Addr::LOCALHOST),
                port: echo,
            },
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
    // T344: the same SS socket carries several destinations and every reply
    // keeps its real source address.
    assert!(session.multi_destination());
    let second = crate::outbound::xray_lab::spawn_udp_echo().await;
    let second_target = Target {
        address: VlessAddress::Ipv4(Ipv4Addr::LOCALHOST),
        port: second,
    };
    session
        .send_to(&second_target, b"multi")
        .await
        .expect("send multi");
    let (source, reply) = tokio::time::timeout(Duration::from_secs(5), session.recv_from())
        .await
        .expect("multi reply timed out")
        .expect("multi reply");
    assert_eq!(source, second_target);
    assert_eq!(&reply[..], b"multi");
}

#[tokio::test]
async fn xray_udp_legacy_echo() {
    xray_udp_echo("ss-udp-legacy", "aes-128-gcm", XRAY_PASSWORD, |server| {
        legacy_outbound(server, SsMethod::Aes128Gcm)
    })
    .await;
}

#[tokio::test]
async fn xray_udp_2022_aes_128_gcm_echo() {
    xray_udp_echo(
        "ss-udp-2022-aes128",
        "2022-blake3-aes-128-gcm",
        psk(Ss2022Method::Aes128Gcm).expose(),
        |server| outbound_2022(server, Ss2022Method::Aes128Gcm),
    )
    .await;
}

#[tokio::test]
async fn xray_udp_2022_aes_256_gcm_echo() {
    xray_udp_echo(
        "ss-udp-2022-aes256",
        "2022-blake3-aes-256-gcm",
        psk(Ss2022Method::Aes256Gcm).expose(),
        |server| outbound_2022(server, Ss2022Method::Aes256Gcm),
    )
    .await;
}

#[tokio::test]
async fn xray_udp_2022_chacha20_echo() {
    xray_udp_echo(
        "ss-udp-2022-chacha",
        "2022-blake3-chacha20-poly1305",
        psk(Ss2022Method::ChaCha20Poly1305).expose(),
        |server| outbound_2022(server, Ss2022Method::ChaCha20Poly1305),
    )
    .await;
}

const SS_MASTER: [u8; 16] = [0x0a; 16];
const SS_USER1: [u8; 16] = [0x0b; 16];
const SS_USER2: [u8; 16] = [0x0c; 16];
const SS_RELAY: [u8; 16] = [0x0d; 16];

fn encode_psk(key: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(key)
}

/// Starts an Xray AEAD-2022 multi-user inbound (`master` + two users).
async fn start_ss_xray_multiuser_server(name: &str) -> Option<XrayServer> {
    let port = free_port().await;
    let config = base_config(json!({
        "listen": "127.0.0.1",
        "port": port,
        "protocol": "shadowsocks",
        "settings": {
            "method": "2022-blake3-aes-128-gcm",
            "password": encode_psk(&SS_MASTER),
            "network": "tcp,udp",
            "users": [
                { "password": encode_psk(&SS_USER1), "email": "user1@svwin" },
                { "password": encode_psk(&SS_USER2), "email": "user2@svwin" },
            ]
        }
    }));
    start_xray(name, port, config).await
}

async fn start_ss_xray_multiuser(name: &str) -> Option<(XrayServer, u16)> {
    Some((
        start_ss_xray_multiuser_server(name).await?,
        spawn_tcp_echo().await,
    ))
}

/// Waits until the Xray log contains `needle`.
async fn wait_for_log(server: &XrayServer, needle: &str) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !server.log().contains(needle) {
        assert!(
            tokio::time::Instant::now() < deadline,
            "{needle} never appeared in the server log:\n{}",
            server.log()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test]
async fn xray_2022_multiuser_eih_separates_users() {
    let Some((server, echo)) = start_ss_xray_multiuser("ss-2022-multiuser").await else {
        return;
    };
    for (user, email) in [(SS_USER1, "user1@svwin"), (SS_USER2, "user2@svwin")] {
        let outbound = ShadowsocksOutbound::new_2022(
            endpoint(server.addr),
            Ss2022Method::Aes128Gcm,
            psk_chain(&[&SS_MASTER, &user]),
            noop(),
        )
        .expect("chain");
        let mut stream = outbound
            .connect_to(
                &endpoint(server.addr),
                Target {
                    address: VlessAddress::Ipv4(Ipv4Addr::LOCALHOST),
                    port: echo,
                },
            )
            .await
            .expect("connect");
        echo_payload(&mut stream, b"ping").await;
        // The server logs the authenticated user of every connection.
        wait_for_log(&server, email).await;
    }
}

#[tokio::test]
async fn xray_2022_relay_chain_to_multiuser_tcp() {
    let Some(server) = start_ss_xray_multiuser_server("ss-2022-relay-dst").await else {
        return;
    };
    let echo = spawn_tcp_echo().await;
    let relay_port = free_port().await;
    let config = base_config(json!({
        "listen": "127.0.0.1",
        "port": relay_port,
        "protocol": "shadowsocks",
        "settings": {
            "method": "2022-blake3-aes-128-gcm",
            "password": encode_psk(&SS_RELAY),
            "network": "tcp,udp",
            "users": [{
                "password": encode_psk(&SS_MASTER),
                "email": "server@svwin",
                "address": "127.0.0.1",
                "port": server.addr.port()
            }]
        }
    }));
    let Some(relay) = start_xray("ss-2022-relay", relay_port, config).await else {
        return;
    };
    let outbound = ShadowsocksOutbound::new_2022(
        endpoint(relay.addr),
        Ss2022Method::Aes128Gcm,
        psk_chain(&[&SS_RELAY, &SS_MASTER, &SS_USER1]),
        noop(),
    )
    .expect("chain");
    let mut stream = outbound
        .connect_to(
            &endpoint(relay.addr),
            Target {
                address: VlessAddress::Ipv4(Ipv4Addr::LOCALHOST),
                port: echo,
            },
        )
        .await
        .expect("connect");
    echo_payload(&mut stream, b"ping").await;
    wait_for_log(&server, "user1@svwin").await;
}

#[tokio::test]
async fn xray_2022_relay_chain_to_multiuser_udp() {
    let Some(server) = start_ss_xray_multiuser_server("ss-2022-relay-udp-dst").await else {
        return;
    };
    let echo = crate::outbound::xray_lab::spawn_udp_echo().await;
    let relay_port = free_port().await;
    let config = base_config(json!({
        "listen": "127.0.0.1",
        "port": relay_port,
        "protocol": "shadowsocks",
        "settings": {
            "method": "2022-blake3-aes-128-gcm",
            "password": encode_psk(&SS_RELAY),
            "network": "tcp,udp",
            "users": [{
                "password": encode_psk(&SS_MASTER),
                "email": "server@svwin",
                "address": "127.0.0.1",
                "port": server.addr.port()
            }]
        }
    }));
    let Some(relay) = start_xray("ss-2022-relay-udp", relay_port, config).await else {
        return;
    };
    let mut session = ShadowsocksOutbound::new_2022(
        endpoint(relay.addr),
        Ss2022Method::Aes128Gcm,
        psk_chain(&[&SS_RELAY, &SS_MASTER, &SS_USER2]),
        noop(),
    )
    .expect("chain")
    .open_udp_to(
        &endpoint(relay.addr),
        Target {
            address: VlessAddress::Ipv4(Ipv4Addr::LOCALHOST),
            port: echo,
        },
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

#[tokio::test]
async fn xray_2022_multiuser_rejects_unknown_identity() {
    let Some((server, echo)) = start_ss_xray_multiuser("ss-2022-multiuser-bad").await else {
        return;
    };
    let stranger = [0x99u8; 16];
    let outbound = ShadowsocksOutbound::new_2022(
        endpoint(server.addr),
        Ss2022Method::Aes128Gcm,
        psk_chain(&[&SS_MASTER, &stranger]),
        noop(),
    )
    .expect("chain");
    let mut stream = outbound
        .connect_to(
            &endpoint(server.addr),
            Target {
                address: VlessAddress::Ipv4(Ipv4Addr::LOCALHOST),
                port: echo,
            },
        )
        .await
        .expect("connect");
    let _ = stream.write_all(b"ping").await;
    assert_closed_without_data(&mut stream).await;
}

#[tokio::test]
async fn xray_udp_2022_multiuser_echo() {
    let Some((server, _)) = start_ss_xray_multiuser("ss-udp-2022-multiuser").await else {
        return;
    };
    let echo = crate::outbound::xray_lab::spawn_udp_echo().await;
    let mut session = ShadowsocksOutbound::new_2022(
        endpoint(server.addr),
        Ss2022Method::Aes128Gcm,
        psk_chain(&[&SS_MASTER, &SS_USER2]),
        noop(),
    )
    .expect("chain")
    .open_udp_to(
        &endpoint(server.addr),
        Target {
            address: VlessAddress::Ipv4(Ipv4Addr::LOCALHOST),
            port: echo,
        },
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

#[test]
fn replay_window_tracks_the_sliding_bitmap() {
    let mut window = super::ReplayWindow::default();
    assert!(window.check(0));
    window.add(0);
    assert!(!window.check(0), "a replayed id is rejected");
    assert!(window.check(1));
    window.add(1);
    assert!(window.check(70), "an id beyond the window is new");
    window.add(70);
    assert!(!window.check(70), "the newest id is a replay too");
    assert!(!window.check(1), "an id older than 64 is rejected");
    assert!(window.check(69), "a skipped id inside the window is fresh");
    window.add(69);
    assert!(!window.check(69));
    assert!(!window.check(5), "an id older than 64 is rejected");
}

/// Manual bulk measurement through a real Xray Shadowsocks inbound
/// (AEAD-2022 AES-128-GCM, loopback, full-duplex echo of `SIZE` bytes):
///
/// ```text
/// cargo test --release -p svwin-core --lib shadowsocks::tests::measure_bulk -- --ignored --nocapture
/// ```
#[tokio::test]
#[ignore = "manual measurement, not a correctness test"]
async fn measure_bulk_cpu_per_mib() {
    use crate::outbound::measure;

    const SIZE: usize = 32 * 1024 * 1024;
    const RUNS: usize = 7;
    let method = Ss2022Method::Aes128Gcm;
    let psk = psk(method);
    let Some((server, echo)) =
        start_ss_xray("ss-measure", "2022-blake3-aes-128-gcm", psk.expose()).await
    else {
        eprintln!("xray oracle unavailable: shadowsocks measurement skipped");
        return;
    };
    let outbound = outbound_2022(&server, method);
    let payload: Vec<u8> = (0..SIZE).map(|index| (index % 251) as u8).collect();
    let mut cpu = Vec::with_capacity(RUNS);
    for run in 0..RUNS {
        let stream = outbound
            .connect_to(
                &endpoint(server.addr),
                Target {
                    address: VlessAddress::Ipv4(Ipv4Addr::LOCALHOST),
                    port: echo,
                },
            )
            .await
            .expect("connect");
        let (mut reader, mut writer) = tokio::io::split(stream);
        let write_payload = payload.clone();
        let expected = payload.clone();
        let (run_cpu, _) = measure::run("shadowsocks-bulk", run, SIZE as u64, async move {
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
    measure::summary("shadowsocks-bulk", SIZE as u64, cpu);
}
