//! Host tests for the VMess AEAD outbound.
//!
//! The oracle tests run a real Xray VMess inbound and echo through it. They
//! use `SVWIN_XRAY_BIN` or `/opt/happ/bin/core/xray` and are skipped when the
//! binary is not installed; everything else runs everywhere.

use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use serde_json::{Value, json};
use svwin_proto::config::{Endpoint, VmessCipher};
use svwin_proto::vless::VlessAddress;
use svwin_transport::tls::TlsClientOptions;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use uuid::Uuid;

use super::{
    Aead, AuthMode, Cipher, Records, VERSION, VmessOutbound, command_key, fnv1a, kdf, kdf16,
    nonce12, sha256_16,
};
use crate::outbound::{NoopProtector, OutboundError, SharedProtector, Target};

const UUID: &str = "00112233-4455-6677-8899-aabbccddeeff";

fn noop() -> SharedProtector {
    Arc::new(NoopProtector)
}

fn uuid() -> Uuid {
    UUID.parse().expect("test uuid")
}

fn endpoint(addr: SocketAddr) -> Endpoint {
    Endpoint {
        host: addr.ip().to_string(),
        port: addr.port(),
    }
}

fn target(address: VlessAddress, port: u16) -> Target {
    Target { address, port }
}

fn ipv4_target(port: u16) -> Target {
    target(VlessAddress::Ipv4(Ipv4Addr::LOCALHOST), port)
}

use crate::outbound::xray_lab::{TempDir, XrayServer, free_port, start_xray};

fn vmess_config(port: u16, user: &str, security: &str, tls: Option<(&Path, &Path)>) -> Value {
    let mut inbound = json!({
        "listen": "127.0.0.1",
        "port": port,
        "protocol": "vmess",
        "settings": {
            "clients": [{ "id": user, "alterId": 0, "security": security }]
        }
    });
    if let Some((certificate, key)) = tls {
        inbound["streamSettings"] = json!({
            "network": "tcp",
            "security": "tls",
            "tlsSettings": {
                "certificates": [{
                    "certificateFile": certificate.to_string_lossy(),
                    "keyFile": key.to_string_lossy()
                }]
            }
        });
    }
    json!({
        "log": { "loglevel": "debug" },
        "inbounds": [inbound],
        "outbounds": [{
            "protocol": "freedom",
            // Xray blocks private destinations by default for proxy
            // inbounds (SSRF protection); the echo target is loopback.
            "settings": {
                "finalRules": [{
                    "action": "allow",
                    "network": "tcp,udp",
                    "ip": ["geoip:private"]
                }]
            }
        }]
    })
}

/// Starts a real Xray with one VMess inbound. Returns `None` when the oracle
/// binary is not installed.
async fn start_vmess_inbound(
    name: &str,
    port: u16,
    user: &str,
    security: &str,
    tls: Option<(&Path, &Path)>,
) -> Option<XrayServer> {
    let config = vmess_config(port, user, security, tls);
    start_xray(name, port, config).await
}

/// Echo server on 127.0.0.1; returns its port. Also listens on `::1` on the
/// same port when available so a `localhost` target resolves either way.
async fn spawn_echo() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind echo");
    let addr = listener.local_addr().expect("echo addr");
    spawn_echo_acceptor(listener);
    if let Ok(v6) = TcpListener::bind(("::1", addr.port())).await {
        spawn_echo_acceptor(v6);
    }
    addr.port()
}

fn spawn_echo_acceptor(listener: TcpListener) {
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 16384];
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
            });
        }
    });
}

fn outbound(cipher: VmessCipher) -> VmessOutbound {
    VmessOutbound::new(uuid(), cipher, None, noop()).expect("outbound")
}

async fn echo_roundtrip(stream: &mut crate::outbound::BoxedStream, payload: &[u8]) {
    stream.write_all(payload).await.expect("write payload");
    let mut echoed = vec![0u8; payload.len()];
    stream.read_exact(&mut echoed).await.expect("read echo");
    assert_eq!(echoed, payload);
}

fn write_tls_cert(dir: &Path) -> (PathBuf, PathBuf, rustls::pki_types::CertificateDer<'static>) {
    let certified =
        rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).expect("certificate");
    let certificate = certified.cert.der().clone();
    let certificate_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");
    std::fs::write(&certificate_path, certified.cert.pem()).expect("certificate pem");
    std::fs::write(&key_path, certified.signing_key.serialize_pem()).expect("key pem");
    (certificate_path, key_path, certificate)
}

#[tokio::test]
async fn xray_echo_end_to_end_aes_gcm() {
    let port = free_port().await;
    let Some(server) = start_vmess_inbound("aes", port, UUID, "auto", None).await else {
        return;
    };
    let echo = spawn_echo().await;
    let mut stream = outbound(VmessCipher::Aes128Gcm)
        .connect_to(&endpoint(server.addr), ipv4_target(echo))
        .await
        .expect("connect");
    echo_roundtrip(&mut stream, b"ping").await;
}

#[tokio::test]
async fn xray_echo_end_to_end_chacha20_poly1305() {
    let port = free_port().await;
    let Some(server) = start_vmess_inbound("chacha", port, UUID, "auto", None).await else {
        return;
    };
    let echo = spawn_echo().await;
    let mut stream = outbound(VmessCipher::Chacha20Poly1305)
        .connect_to(&endpoint(server.addr), ipv4_target(echo))
        .await
        .expect("connect");
    echo_roundtrip(&mut stream, b"ping").await;
}

#[tokio::test]
async fn xray_domain_target_is_forwarded() {
    let port = free_port().await;
    let Some(server) = start_vmess_inbound("domain", port, UUID, "auto", None).await else {
        return;
    };
    let echo = spawn_echo().await;
    let mut stream = outbound(VmessCipher::Aes128Gcm)
        .connect_to(
            &endpoint(server.addr),
            target(VlessAddress::Domain("localhost".into()), echo),
        )
        .await
        .expect("connect");
    echo_roundtrip(&mut stream, b"domain").await;
}

#[tokio::test]
async fn xray_rejects_wrong_uuid() {
    let port = free_port().await;
    let Some(server) = start_vmess_inbound("wrong-uuid", port, UUID, "auto", None).await else {
        return;
    };
    let echo = spawn_echo().await;
    let other: Uuid = "ffeeddcc-bbaa-9988-7766-554433221100"
        .parse()
        .expect("uuid");
    let outbound =
        VmessOutbound::new(other, VmessCipher::Aes128Gcm, None, noop()).expect("outbound");
    let mut stream = outbound
        .connect_to(&endpoint(server.addr), ipv4_target(echo))
        .await
        .expect("header is written before the server answers");
    stream.write_all(b"ping").await.expect("write");
    let mut buf = [0u8; 4];
    // Xray silently drops failed authentications: no response, or a reset.
    let read = tokio::time::timeout(Duration::from_secs(1), stream.read_exact(&mut buf)).await;
    assert!(
        matches!(read, Err(_) | Ok(Err(_))),
        "unknown user must not be served, got {read:?}"
    );
}

#[tokio::test]
async fn xray_echoes_more_than_64_kib() {
    let port = free_port().await;
    let Some(server) = start_vmess_inbound("large", port, UUID, "auto", None).await else {
        return;
    };
    let echo = spawn_echo().await;
    let stream = outbound(VmessCipher::Aes128Gcm)
        .connect_to(&endpoint(server.addr), ipv4_target(echo))
        .await
        .expect("connect");
    // 128 KiB spans several records (`MAX_RECORD_PAYLOAD` is ~8 KiB).
    let payload: Vec<u8> = (0..128 * 1024).map(|index| (index % 251) as u8).collect();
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
async fn xray_tls_end_to_end() {
    let cert_dir = TempDir::new("tls-cert");
    let (certificate, key, cert_der) = write_tls_cert(cert_dir.path());
    let port = free_port().await;
    let Some(server) =
        start_vmess_inbound("tls", port, UUID, "auto", Some((&certificate, &key))).await
    else {
        return;
    };
    let echo = spawn_echo().await;
    let tls = TlsClientOptions {
        server_name: Some("localhost".to_owned()),
        ..TlsClientOptions::default()
    };
    let outbound =
        VmessOutbound::new(uuid(), VmessCipher::Aes128Gcm, Some(tls), noop()).expect("outbound");
    let mut stream = outbound
        .connect_with_roots(
            &endpoint(server.addr),
            ipv4_target(echo),
            Duration::from_secs(5),
            vec![cert_der],
        )
        .await
        .expect("TLS connect");
    echo_roundtrip(&mut stream, b"tls").await;
}

#[tokio::test]
async fn invalid_response_header_is_rejected() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let (mut tcp, _) = listener.accept().await.expect("accept");
        let mut buf = [0u8; 1024];
        let _ = tcp.read(&mut buf).await;
        // Not an AEAD-sealed response header length.
        tcp.write_all(&[0xab; 18]).await.expect("write garbage");
    });
    let mut stream = outbound(VmessCipher::Aes128Gcm)
        .connect_to(&endpoint(addr), ipv4_target(1))
        .await
        .expect("connect");
    let mut buf = [0u8; 1];
    let error = stream
        .read(&mut buf)
        .await
        .expect_err("garbage response header must be rejected");
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
}

#[tokio::test]
async fn tls_handshake_timeout_is_reported() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        // Hold the connection open without answering the TLS hello.
        tokio::time::sleep(Duration::from_secs(30)).await;
        drop(tcp);
    });
    let tls = TlsClientOptions {
        server_name: Some("localhost".to_owned()),
        ..TlsClientOptions::default()
    };
    let outbound =
        VmessOutbound::new(uuid(), VmessCipher::Aes128Gcm, Some(tls), noop()).expect("outbound");
    let error = outbound
        .connect_to_with_timeout(&endpoint(addr), ipv4_target(1), Duration::from_millis(200))
        .await
        .err()
        .expect("handshake must time out");
    assert!(
        matches!(error, OutboundError::Timeout(_)),
        "unexpected: {error:?}"
    );
}

#[test]
fn cipher_none_falls_back_to_auto() {
    // Xray's config parser maps "none" to AUTO, so the connector must accept
    // it instead of rejecting the outbound.
    VmessOutbound::new(uuid(), VmessCipher::None, None, noop()).expect("none maps to auto");
}

#[test]
fn alter_id_zero_selects_aead() {
    // Regression: the AEAD path stays the default when alterId is absent.
    assert_eq!(outbound(VmessCipher::Aes128Gcm).auth_mode(), AuthMode::Aead);
}

#[test]
fn alter_id_nonzero_selects_legacy() {
    assert_eq!(
        outbound(VmessCipher::Aes128Gcm)
            .with_alter_id(32)
            .auth_mode(),
        AuthMode::Legacy { alter_id: 32 }
    );
}

#[tokio::test]
async fn legacy_alter_id_tcp_fails_before_dialing() {
    // Port 1 would produce an I/O error if the connector dialed it; the typed
    // error proves the legacy path is rejected first.
    let addr: SocketAddr = "127.0.0.1:1".parse().expect("addr");
    let error = outbound(VmessCipher::Aes128Gcm)
        .with_alter_id(32)
        .connect_to(&endpoint(addr), ipv4_target(1))
        .await
        .err()
        .expect("legacy alterId must be rejected");
    assert!(
        matches!(error, OutboundError::VmessLegacyAlterId(32)),
        "unexpected: {error:?}"
    );
}

#[tokio::test]
async fn legacy_alter_id_udp_fails_before_dialing() {
    let addr: SocketAddr = "127.0.0.1:1".parse().expect("addr");
    let error = outbound(VmessCipher::Aes128Gcm)
        .with_alter_id(32)
        .open_udp_to(&endpoint(addr), ipv4_target(1))
        .await
        .err()
        .expect("legacy alterId must be rejected");
    assert!(
        matches!(error, OutboundError::VmessLegacyAlterId(32)),
        "unexpected: {error:?}"
    );
}

#[tokio::test]
async fn legacy_alter_id_mux_fails_before_dialing() {
    let addr: SocketAddr = "127.0.0.1:1".parse().expect("addr");
    let error = outbound(VmessCipher::Aes128Gcm)
        .with_alter_id(32)
        .connect_mux_to(&endpoint(addr))
        .await
        .err()
        .expect("legacy alterId must be rejected");
    assert!(
        matches!(error, OutboundError::VmessLegacyAlterId(32)),
        "unexpected: {error:?}"
    );
}

#[tokio::test]
async fn connection_refused_is_io_error() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    drop(listener);
    let error = outbound(VmessCipher::Aes128Gcm)
        .connect_to(&endpoint(addr), ipv4_target(1))
        .await
        .err()
        .expect("connect to a closed port must fail");
    assert!(
        matches!(error, OutboundError::Io(_)),
        "unexpected: {error:?}"
    );
}

/// Seals a response header the way a server would, with the session keys the
/// request carried.
fn sealed_response_header(
    request_key: &[u8; 16],
    request_iv: &[u8; 16],
    header: [u8; 4],
) -> Vec<u8> {
    let response_key = super::sha256_16(request_key);
    let response_iv = super::sha256_16(request_iv);
    let mut length = (header.len() as u16).to_be_bytes().to_vec();
    let key = super::kdf16(&response_key, &[b"AEAD Resp Header Len Key"]);
    let nonce = super::kdf(&response_iv, &[b"AEAD Resp Header Len IV"]);
    super::Aead::new(super::Cipher::Aes128Gcm, &key)
        .seal(&super::nonce12(&nonce), &[], &mut length)
        .expect("seal length");
    let mut sealed = header.to_vec();
    let key = super::kdf16(&response_key, &[b"AEAD Resp Header Key"]);
    let nonce = super::kdf(&response_iv, &[b"AEAD Resp Header IV"]);
    super::Aead::new(super::Cipher::Aes128Gcm, &key)
        .seal(&super::nonce12(&nonce), &[], &mut sealed)
        .expect("seal header");
    let mut wire = length;
    wire.extend_from_slice(&sealed);
    wire
}

#[tokio::test]
async fn response_header_with_wrong_marker_is_rejected() {
    let request_key = [0x11; 16];
    let request_iv = [0x22; 16];
    let marker = 0x42;
    // Correctly sealed but carrying the wrong response marker.
    let wire = sealed_response_header(&request_key, &request_iv, [marker ^ 0xff, 0, 0, 0]);
    let (mut peer, inner) = tokio::io::duplex(4096);
    peer.write_all(&wire).await.expect("write response");
    let mut stream = super::VmessStream::new(
        inner,
        super::Cipher::Aes128Gcm,
        &request_key,
        &request_iv,
        marker,
    );
    let mut buf = [0u8; 1];
    let error = stream
        .read(&mut buf)
        .await
        .expect_err("wrong response marker must be rejected");
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
}

#[tokio::test]
async fn xray_cipher_none_end_to_end() {
    let port = free_port().await;
    // Xray maps "none" to AUTO on both sides.
    let Some(server) = start_vmess_inbound("none", port, UUID, "none", None).await else {
        return;
    };
    let echo = spawn_echo().await;
    let mut stream = outbound(VmessCipher::None)
        .connect_to(&endpoint(server.addr), ipv4_target(echo))
        .await
        .expect("connect");
    echo_roundtrip(&mut stream, b"none").await;
}

#[tokio::test]
async fn xray_parallel_100_connections() {
    let port = free_port().await;
    let Some(server) = start_vmess_inbound("parallel", port, UUID, "auto", None).await else {
        return;
    };
    let echo = spawn_echo().await;
    let outbound = outbound(VmessCipher::Aes128Gcm);
    let mut tasks = tokio::task::JoinSet::new();
    for index in 0..100u8 {
        let outbound = outbound.clone();
        let addr = server.addr;
        tasks.spawn(async move {
            let mut stream = outbound
                .connect_to(&endpoint(addr), ipv4_target(echo))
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
    let port = free_port().await;
    let Some(server) = start_vmess_inbound("half-close", port, UUID, "auto", None).await else {
        return;
    };
    let echo = spawn_echo().await;
    let stream = outbound(VmessCipher::Aes128Gcm)
        .connect_to(&endpoint(server.addr), ipv4_target(echo))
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
    let port = free_port().await;
    let Some(server) = start_vmess_inbound("10mib", port, UUID, "auto", None).await else {
        return;
    };
    let echo = spawn_echo().await;
    let stream = outbound(VmessCipher::Aes128Gcm)
        .connect_to(&endpoint(server.addr), ipv4_target(echo))
        .await
        .expect("connect");
    let payload: Vec<u8> = (0..10 * 1024 * 1024)
        .map(|index| (index % 251) as u8)
        .collect();
    let expected = payload.clone();
    let (mut reader, mut writer) = tokio::io::split(stream);
    // Progress counters feed the hang-guard message below.
    let written = Arc::new(AtomicUsize::new(0));
    let read_bytes = Arc::new(AtomicUsize::new(0));
    let written_w = written.clone();
    let write = async move {
        let mut sent = 0;
        while sent < payload.len() {
            let n = writer.write(&payload[sent..]).await.expect("write payload");
            sent += n;
            written_w.store(sent, Ordering::Relaxed);
        }
        // `poll_write` may accept plaintext while the last ciphertext batch is
        // still pending; only the next write, a flush or a shutdown pushes it.
        // Flush now: the echo cannot return what Xray never received.
        writer.flush().await.expect("flush payload");
        writer
    };
    let read_bytes_r = read_bytes.clone();
    let read = async {
        let mut echoed = vec![0u8; expected.len()];
        let mut got = 0;
        while got < echoed.len() {
            let n = reader
                .read(&mut echoed[got..])
                .await
                .unwrap_or_else(|error| {
                    panic!("read echo: {error} after {got} of {} bytes", echoed.len())
                });
            assert!(
                n > 0,
                "read echo: EOF after {got} of {} bytes",
                echoed.len()
            );
            got += n;
            read_bytes_r.store(got, Ordering::Relaxed);
        }
        (reader, echoed)
    };
    // Hang guard, not a performance bound: ~3.5 s idle and ~10 s with 8
    // parallel copies at loadavg ~30, so 60 s only catches a real stall.
    let joined = tokio::time::timeout(Duration::from_secs(60), async { tokio::join!(write, read) })
        .await
        .unwrap_or_else(|_| {
            panic!(
                "10 MiB echo stalled for 60 s: written={}, read={}",
                written.load(Ordering::Relaxed),
                read_bytes.load(Ordering::Relaxed)
            )
        });
    let (mut writer, (mut reader, echoed)) = joined;
    assert_eq!(echoed, expected);
    // FIN only now that the whole echo is in: Xray 26.10.31 cancels the whole
    // connection on a client FIN instead of half-closing it (measured in
    // T614/T604), so a FIN during an unfinished download loses its tail. The
    // half-close semantics itself is covered by the test above.
    writer.shutdown().await.expect("shutdown after the echo");
    // The close must end the response side cleanly (EOF), not reset it or
    // hang. 30 s is a hang guard, not a performance bound.
    let mut trailing = [0u8; 1];
    let read = tokio::time::timeout(Duration::from_secs(30), reader.read(&mut trailing))
        .await
        .expect("no EOF after the half-close")
        .expect("read after the half-close");
    assert_eq!(read, 0, "the half-close must end the stream cleanly");
}

#[tokio::test]
async fn xray_udp_echo() {
    let port = free_port().await;
    let Some(server) = start_vmess_inbound("udp", port, UUID, "auto", None).await else {
        return;
    };
    let echo = crate::outbound::xray_lab::spawn_udp_echo().await;
    let mut session = outbound(VmessCipher::Aes128Gcm)
        .open_udp_to(&endpoint(server.addr), ipv4_target(echo))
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
    let port = free_port().await;
    let Some(server) = start_vmess_inbound("udp", port, UUID, "auto", None).await else {
        return;
    };
    let echo = crate::outbound::xray_lab::spawn_udp_echo().await;
    let mut session = outbound(VmessCipher::Aes128Gcm)
        .open_udp_to(&endpoint(server.addr), ipv4_target(echo))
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

/// Manual bulk measurement through a real Xray VMess inbound (loopback,
/// full-duplex echo of `SIZE` bytes):
///
/// ```text
/// cargo test --release -p svwin-core --lib vmess::tests::measure_bulk -- --ignored --nocapture
/// ```
#[tokio::test]
#[ignore = "manual measurement, not a correctness test"]
async fn measure_bulk_cpu_per_mib() {
    use crate::outbound::measure;

    const SIZE: usize = 32 * 1024 * 1024;
    const RUNS: usize = 7;
    let port = free_port().await;
    let Some(server) = start_vmess_inbound("measure", port, UUID, "auto", None).await else {
        eprintln!("xray oracle unavailable: vmess measurement skipped");
        return;
    };
    let echo = spawn_echo().await;
    let outbound = outbound(VmessCipher::Aes128Gcm);
    let payload: Vec<u8> = (0..SIZE).map(|index| (index % 251) as u8).collect();
    let mut cpu = Vec::with_capacity(RUNS);
    for run in 0..RUNS {
        let stream = outbound
            .connect_to(&endpoint(server.addr), ipv4_target(echo))
            .await
            .expect("connect");
        let (mut reader, mut writer) = tokio::io::split(stream);
        let write_payload = payload.clone();
        let expected = payload.clone();
        let (run_cpu, _) = measure::run("vmess-bulk", run, SIZE as u64, async move {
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
    measure::summary("vmess-bulk", SIZE as u64, cpu);
}

// ---------------------------------------------------------------------------
// Local VMess mux server (no Xray): decodes the AEAD request header, answers
// with a response header and pumps records to the mux echo server.
// ---------------------------------------------------------------------------

/// Local VMess mux server for the mux loopback tests. Returns its address and
/// the accept counter (one accept = one physical mux session).
pub(crate) async fn spawn_vmess_mux_server() -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let opens = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&opens);
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            counter.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let _ = serve_vmess_mux(tcp).await;
            });
        }
    });
    (addr, opens)
}

/// Serves one VMess mux connection: validates the request header, writes the
/// response header and shuttles records between the socket and the mux echo
/// server over a plaintext duplex pipe.
async fn serve_vmess_mux(mut tcp: TcpStream) -> io::Result<()> {
    let command_key = command_key(uuid());
    let mut auth = [0u8; 16];
    tcp.read_exact(&mut auth).await?;
    let mut sealed_length = [0u8; 18];
    tcp.read_exact(&mut sealed_length).await?;
    let mut connection_nonce = [0u8; 8];
    tcp.read_exact(&mut connection_nonce).await?;

    let length_key = kdf16(
        &command_key[..],
        &[
            b"VMess Header AEAD Key_Length",
            &auth[..],
            &connection_nonce,
        ],
    );
    let length_nonce = kdf(
        &command_key[..],
        &[
            b"VMess Header AEAD Nonce_Length",
            &auth[..],
            &connection_nonce,
        ],
    );
    let mut sealed = BytesMut::from(&sealed_length[..]);
    Aead::new(Cipher::Aes128Gcm, &length_key).open(
        &nonce12(&length_nonce),
        &auth[..],
        &mut sealed,
    )?;
    assert_eq!(sealed.len(), 2, "request header length");
    let header_len = usize::from(u16::from_be_bytes([sealed[0], sealed[1]]));

    let mut sealed_header = vec![0u8; header_len + 16];
    tcp.read_exact(&mut sealed_header).await?;
    let header_key = kdf16(
        &command_key[..],
        &[b"VMess Header AEAD Key", &auth[..], &connection_nonce],
    );
    let header_nonce = kdf(
        &command_key[..],
        &[b"VMess Header AEAD Nonce", &auth[..], &connection_nonce],
    );
    let mut sealed = BytesMut::from(&sealed_header[..]);
    Aead::new(Cipher::Aes128Gcm, &header_key).open(
        &nonce12(&header_nonce),
        &auth[..],
        &mut sealed,
    )?;
    let plain = &sealed[..];

    assert_eq!(plain[0], VERSION, "VMess version");
    let mut request_iv = [0u8; 16];
    request_iv.copy_from_slice(&plain[1..17]);
    let mut request_key = [0u8; 16];
    request_key.copy_from_slice(&plain[17..33]);
    let response_marker = plain[33];
    let cipher = match plain[35] & 0x0f {
        3 => Cipher::Aes128Gcm,
        4 => Cipher::ChaCha20Poly1305,
        other => panic!("unexpected VMess cipher id {other}"),
    };
    assert_eq!(plain[37], 3, "the mux carrier uses the Mux command");
    let hash_at = plain.len() - 4;
    assert_eq!(
        fnv1a(&plain[..hash_at]),
        u32::from_be_bytes(plain[hash_at..].try_into().expect("fnv1a")),
        "request header checksum"
    );

    // Response header: marker | option | command | command length.
    let response_key = sha256_16(&request_key);
    let response_iv = sha256_16(&request_iv);
    let length_key = kdf16(&response_key, &[b"AEAD Resp Header Len Key"]);
    let length_nonce = kdf(&response_iv, &[b"AEAD Resp Header Len IV"]);
    let mut sealed = BytesMut::from(&4u16.to_be_bytes()[..]);
    Aead::new(Cipher::Aes128Gcm, &length_key).seal(&nonce12(&length_nonce), &[], &mut sealed)?;
    tcp.write_all(&sealed).await?;
    let header_key = kdf16(&response_key, &[b"AEAD Resp Header Key"]);
    let header_nonce = kdf(&response_iv, &[b"AEAD Resp Header IV"]);
    let mut header = BytesMut::from(&[response_marker, 0, 0, 0][..]);
    Aead::new(Cipher::Aes128Gcm, &header_key).seal(&nonce12(&header_nonce), &[], &mut header)?;
    tcp.write_all(&header).await?;
    tcp.flush().await?;

    let (mut read_half, mut write_half) = tokio::io::split(tcp);
    // Server reads with the request keys (the client's write direction) and
    // writes with the response keys; the authenticated length stays keyed
    // from the request material in both directions.
    let mut reader = Records::new(cipher, &request_key, &request_iv, &request_key, &request_iv);
    let mut writer = Records::new(
        cipher,
        &response_key,
        &response_iv,
        &request_key,
        &request_iv,
    );

    let (app, server) = tokio::io::duplex(128 * 1024);
    let echo = tokio::spawn(crate::mux::tests::serve_echo(server));
    let (mut app_read, mut app_write) = tokio::io::split(app);

    let read_task = tokio::spawn(async move {
        loop {
            let mut length = [0u8; 18];
            match read_half.read_exact(&mut length).await {
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => break,
                Err(error) => return Err(error),
            }
            let mut sealed = BytesMut::from(&length[..]);
            let (size, padding) = reader.open_length(&mut sealed)?;
            let mut payload = vec![0u8; size];
            read_half.read_exact(&mut payload).await?;
            let mut sealed = BytesMut::from(&payload[..]);
            reader.open_body(&mut sealed, padding)?;
            if sealed.is_empty() {
                break;
            }
            app_write.write_all(&sealed).await?;
        }
        Ok::<(), io::Error>(())
    });

    let write_task = tokio::spawn(async move {
        let mut buffer = [0u8; 8192];
        loop {
            let read = app_read.read(&mut buffer).await?;
            if read == 0 {
                break;
            }
            let mut sealed = BytesMut::new();
            writer.seal(&buffer[..read], &mut sealed)?;
            write_half.write_all(&sealed).await?;
        }
        Ok::<(), io::Error>(())
    });

    let _ = tokio::join!(read_task, write_task);
    echo.abort();
    Ok(())
}
