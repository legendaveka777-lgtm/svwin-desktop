//! Host tests for the AnyTLS outbound against a local mock server.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use sha2::{Digest, Sha256};
use svwin_proto::config::{Endpoint, SecretString};
use svwin_proto::vless::VlessAddress;
use svwin_transport::tls::TlsClientOptions;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio_rustls::TlsAcceptor;

use super::{AnyTlsOutbound, PaddingScheme};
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

fn password_hash(password: &str) -> [u8; 32] {
    Sha256::digest(password.as_bytes()).into()
}

fn outbound(addr: SocketAddr, password: &str) -> AnyTlsOutbound {
    AnyTlsOutbound::new(
        endpoint(addr),
        SecretString::new(password),
        tls_options(),
        noop(),
    )
}

#[derive(Debug)]
enum Mode {
    Echo,
    UpdateThenEcho,
    Alert(&'static str),
    Truncate,
}

struct Seen {
    settings: String,
    address: VlessAddress,
    port: u16,
    auth_padding: u16,
}

struct MockServer {
    addr: SocketAddr,
    cert: CertificateDer<'static>,
    seen: oneshot::Receiver<Seen>,
    /// `(command, frame size)` for every frame the server parsed.
    frames: Arc<Mutex<Vec<(u8, usize)>>>,
}

fn parse_socks_address(data: &[u8]) -> (VlessAddress, u16) {
    match data[0] {
        0x01 => (
            VlessAddress::Ipv4(Ipv4Addr::new(data[1], data[2], data[3], data[4])),
            u16::from_be_bytes([data[5], data[6]]),
        ),
        0x03 => {
            let len = usize::from(data[1]);
            let domain = String::from_utf8(data[2..2 + len].to_vec()).expect("utf8 domain");
            let port = u16::from_be_bytes([data[2 + len], data[3 + len]]);
            (VlessAddress::Domain(domain.into()), port)
        }
        0x04 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&data[1..17]);
            (
                VlessAddress::Ipv6(std::net::Ipv6Addr::from(octets)),
                u16::from_be_bytes([data[17], data[18]]),
            )
        }
        other => panic!("unexpected ATYP {other}"),
    }
}

fn server_tls_config() -> (Arc<ServerConfig>, CertificateDer<'static>) {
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
    (Arc::new(config), cert)
}

async fn spawn_server(expected: [u8; 32], mode: Mode) -> MockServer {
    let (config, cert) = server_tls_config();
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let acceptor = TlsAcceptor::from(config);
    let (tx, seen) = oneshot::channel();
    let mut tx = Some(tx);
    let frames = Arc::new(Mutex::new(Vec::new()));
    let observed = frames.clone();

    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        let Ok(mut tls) = acceptor.accept(tcp).await else {
            return;
        };
        let mut buf = vec![0u8; 65536];

        // Auth: sha256(password) | padding0 length | padding0.
        let mut auth = Vec::new();
        let mut padding_len = None;
        loop {
            let read = match tls.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(read) => read,
            };
            auth.extend_from_slice(&buf[..read]);
            if auth.len() >= 34 && padding_len.is_none() {
                padding_len = Some(usize::from(u16::from_be_bytes([auth[32], auth[33]])));
            }
            if let Some(padding) = padding_len
                && auth.len() >= 34 + padding
            {
                break;
            }
        }
        if auth[..32] != expected {
            // anytls servers close (or fall back to a decoy); closing is a
            // valid anti-detection answer.
            return;
        }
        let padding = padding_len.unwrap_or(0);
        let mut pending = auth[34 + padding..].to_vec();

        if let Mode::Alert(message) = &mode {
            let mut frame = vec![5u8];
            frame.extend_from_slice(&0u32.to_be_bytes());
            frame.extend_from_slice(&(message.len() as u16).to_be_bytes());
            frame.extend_from_slice(message.as_bytes());
            let _ = tls.write_all(&frame).await;
            let mut sink = [0u8; 64];
            while let Ok(read) = tls.read(&mut sink).await {
                if read == 0 {
                    return;
                }
            }
            return;
        }
        if matches!(mode, Mode::Truncate) {
            let mut frame = vec![2u8];
            frame.extend_from_slice(&1u32.to_be_bytes());
            frame.extend_from_slice(&10u16.to_be_bytes());
            frame.extend_from_slice(b"ab");
            let _ = tls.write_all(&frame).await;
            return;
        }

        let mut settings = String::new();
        let mut address = None;
        loop {
            while pending.len() >= 7 {
                let len = usize::from(u16::from_be_bytes([pending[5], pending[6]]));
                if pending.len() < 7 + len {
                    break;
                }
                let cmd = pending[0];
                let sid = u32::from_be_bytes([pending[1], pending[2], pending[3], pending[4]]);
                let data = pending[7..7 + len].to_vec();
                pending.drain(..7 + len);
                observed.lock().expect("lock").push((cmd, 7 + len));

                match cmd {
                    4 => settings = String::from_utf8_lossy(&data).into_owned(),
                    1 => {
                        if matches!(mode, Mode::UpdateThenEcho) {
                            let scheme = b"stop=1\n1=9-9";
                            let mut update = vec![6u8];
                            update.extend_from_slice(&0u32.to_be_bytes());
                            update.extend_from_slice(&(scheme.len() as u16).to_be_bytes());
                            update.extend_from_slice(scheme);
                            update.extend_from_slice(&[2u8]);
                            update.extend_from_slice(&sid.to_be_bytes());
                            update.extend_from_slice(&5u16.to_be_bytes());
                            update.extend_from_slice(b"ready");
                            tls.write_all(&update).await.expect("send update");
                        }
                    }
                    2 if address.is_none() => {
                        let (parsed, port) = parse_socks_address(&data);
                        address = Some(parsed.clone());
                        if let Some(tx) = tx.take() {
                            let _ = tx.send(Seen {
                                settings: settings.clone(),
                                address: parsed,
                                port,
                                auth_padding: padding as u16,
                            });
                        }
                    }
                    2 => {
                        let mut frame = vec![2u8];
                        frame.extend_from_slice(&sid.to_be_bytes());
                        frame.extend_from_slice(&(data.len() as u16).to_be_bytes());
                        frame.extend_from_slice(&data);
                        if tls.write_all(&frame).await.is_err() {
                            return;
                        }
                    }
                    3 => return,
                    _ => {}
                }
            }
            let read = match tls.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(read) => read,
            };
            pending.extend_from_slice(&buf[..read]);
        }
    });

    MockServer {
        addr,
        cert,
        seen,
        frames,
    }
}

#[tokio::test]
async fn tls_end_to_end_echoes_payload() {
    let server = spawn_server(password_hash("secret"), Mode::Echo).await;
    let outbound = outbound(server.addr, "secret");
    let mut stream = outbound
        .connect_with_roots(
            &endpoint(server.addr),
            domain_target(),
            Duration::from_secs(5),
            vec![server.cert.clone()],
        )
        .await
        .expect("connect");
    stream.write_all(b"ping").await.expect("write");
    let mut echoed = [0u8; 4];
    stream.read_exact(&mut echoed).await.expect("read echo");
    assert_eq!(&echoed, b"ping");

    let seen = server.seen.await.expect("server saw request");
    assert_eq!(seen.address, VlessAddress::Domain("example.com".into()));
    assert_eq!(seen.port, 443);
    assert!(seen.settings.contains("v=2"), "settings: {}", seen.settings);
    assert!(
        seen.settings
            .contains(&format!("padding-md5={}", PaddingScheme::default().md5())),
        "settings: {}",
        seen.settings
    );
}

#[tokio::test]
async fn ipv4_target_is_encoded() {
    let server = spawn_server(password_hash("secret"), Mode::Echo).await;
    let outbound = outbound(server.addr, "secret");
    let target = Target {
        address: VlessAddress::Ipv4(Ipv4Addr::new(192, 0, 2, 1)),
        port: 8443,
    };
    let mut stream = outbound
        .connect_with_roots(
            &endpoint(server.addr),
            target,
            Duration::from_secs(5),
            vec![server.cert.clone()],
        )
        .await
        .expect("connect");
    stream.write_all(b"ping").await.expect("write");
    let mut echoed = [0u8; 4];
    stream.read_exact(&mut echoed).await.expect("read echo");

    let seen = server.seen.await.expect("server saw request");
    assert_eq!(
        seen.address,
        VlessAddress::Ipv4(Ipv4Addr::new(192, 0, 2, 1))
    );
    assert_eq!(seen.port, 8443);
}

#[tokio::test]
async fn wrong_password_yields_no_echo() {
    let server = spawn_server(password_hash("right"), Mode::Echo).await;
    let outbound = outbound(server.addr, "wrong");
    let result = outbound
        .connect_with_roots(
            &endpoint(server.addr),
            domain_target(),
            Duration::from_secs(5),
            vec![server.cert.clone()],
        )
        .await;
    match result {
        Ok(mut stream) => {
            let _ = stream.write_all(b"ping").await;
            let mut echoed = [0u8; 4];
            match stream.read(&mut echoed).await {
                Ok(0) | Err(_) => {}
                Ok(read) => panic!("server echoed {read} bytes for a wrong password"),
            }
        }
        Err(OutboundError::Io(_) | OutboundError::Tls(_)) => {}
        Err(other) => panic!("unexpected error: {other:?}"),
    }
}

/// Groups frame sizes into padded packets: each `cmdWaste` closes a group.
fn padding_groups(frames: &[(u8, usize)]) -> Vec<usize> {
    let mut groups = Vec::new();
    let mut current = 0;
    for (cmd, size) in frames {
        current += size;
        if *cmd == 0 {
            groups.push(current);
            current = 0;
        }
    }
    groups
}

#[tokio::test]
async fn padding_scheme_shapes_packets() {
    let server = spawn_server(password_hash("secret"), Mode::Echo).await;
    let scheme = PaddingScheme::parse(b"stop=8\n0=30-30\n1=200-200\n2=500-500").expect("scheme");
    let outbound = outbound(server.addr, "secret").with_padding_scheme(scheme);
    let mut stream = outbound
        .connect_with_roots(
            &endpoint(server.addr),
            domain_target(),
            Duration::from_secs(5),
            vec![server.cert.clone()],
        )
        .await
        .expect("connect");
    let seen = server.seen.await.expect("server saw request");
    assert_eq!(seen.auth_padding, 30, "padding0 comes from write 0");
    assert_eq!(
        padding_groups(&server.frames.lock().expect("lock")),
        vec![200],
        "packet 1 is exactly 200 plaintext bytes"
    );

    server.frames.lock().expect("lock").clear();
    stream.write_all(&[7u8; 100]).await.expect("write");
    let mut echoed = [0u8; 100];
    stream.read_exact(&mut echoed).await.expect("read echo");
    assert_eq!(
        padding_groups(&server.frames.lock().expect("lock")),
        vec![500],
        "packet 2 first segment is exactly 500 plaintext bytes"
    );
}

#[tokio::test]
async fn server_padding_update_is_applied() {
    let server = spawn_server(password_hash("secret"), Mode::UpdateThenEcho).await;
    let outbound = outbound(server.addr, "secret");
    let mut stream = outbound
        .connect_with_roots(
            &endpoint(server.addr),
            domain_target(),
            Duration::from_secs(5),
            vec![server.cert.clone()],
        )
        .await
        .expect("connect");
    // Reading "ready" also processes the update to stop=1.
    let mut ready = [0u8; 5];
    stream.read_exact(&mut ready).await.expect("ready");
    assert_eq!(&ready, b"ready");
    server.frames.lock().expect("lock").clear();

    stream.write_all(b"x").await.expect("write");
    let mut echoed = [0u8; 1];
    stream.read_exact(&mut echoed).await.expect("read echo");

    let frames = server.frames.lock().expect("lock").clone();
    // stop=1 means packet 2 is not padded: one PSH frame and no waste.
    assert_eq!(frames, vec![(2, 7 + 1)], "unpadded packet expected");
}

#[tokio::test]
async fn server_alert_is_reported_as_error() {
    let server = spawn_server(password_hash("secret"), Mode::Alert("go away")).await;
    let outbound = outbound(server.addr, "secret");
    let mut stream = outbound
        .connect_with_roots(
            &endpoint(server.addr),
            domain_target(),
            Duration::from_secs(5),
            vec![server.cert.clone()],
        )
        .await
        .expect("connect");
    let mut buf = [0u8; 16];
    let error = stream.read(&mut buf).await.expect_err("alert must fail");
    assert!(error.to_string().contains("go away"), "error: {error}");
}

#[tokio::test]
async fn truncated_frame_is_unexpected_eof() {
    let server = spawn_server(password_hash("secret"), Mode::Truncate).await;
    let outbound = outbound(server.addr, "secret");
    let mut stream = outbound
        .connect_with_roots(
            &endpoint(server.addr),
            domain_target(),
            Duration::from_secs(5),
            vec![server.cert.clone()],
        )
        .await
        .expect("connect");
    let mut buf = [0u8; 16];
    let error = stream.read(&mut buf).await.expect_err("truncated frame");
    assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof);
}

#[tokio::test]
async fn silent_server_times_out() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    tokio::spawn(async move {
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
    let server = spawn_server(password_hash("secret"), Mode::Echo).await;
    let protector = Arc::new(RecordingProtector::default());
    let outbound = AnyTlsOutbound::new(
        endpoint(server.addr),
        SecretString::new("secret"),
        tls_options(),
        protector.clone(),
    );
    let stream = outbound
        .connect_with_roots(
            &endpoint(server.addr),
            domain_target(),
            Duration::from_secs(5),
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
    let outbound = AnyTlsOutbound::new(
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
fn frame_header_is_command_stream_and_length_be() {
    let mut frame = Vec::new();
    super::push_frame(&mut frame, super::CMD_PSH, 1, b"ab").expect("encode");
    assert_eq!(frame, [2, 0, 0, 0, 1, 0, 2, b'a', b'b']);
}

#[test]
fn default_scheme_parses_and_pads() {
    let scheme = PaddingScheme::default();
    assert_eq!(scheme.stop(), 8);
    assert_eq!(scheme.padding0_len(), 30);
    assert_eq!(scheme.md5().len(), 32);
    let chunks = scheme.apply_chunks(1, &[0u8; 10]);
    let total: usize = chunks.iter().map(Vec::len).sum();
    assert!((100..=400).contains(&total), "packet 1: {total}");
}

#[test]
fn check_mark_stops_when_payload_is_exhausted() {
    let scheme = PaddingScheme::parse(b"stop=3\n2=100-100,c,200-200").expect("scheme");
    let chunks = scheme.apply_chunks(2, &[0u8; 10]);
    assert_eq!(chunks.len(), 1, "check mark stops the plan");
    assert_eq!(chunks[0].len(), 100);

    let chunks = scheme.apply_chunks(2, &[0u8; 250]);
    assert_eq!(chunks.len(), 2);
    assert_eq!(chunks[0].len(), 100);
    assert_eq!(chunks[1].len(), 200);
}

#[test]
fn scheme_after_stop_is_not_padded() {
    let scheme = PaddingScheme::parse(b"stop=2\n2=100-200").expect("scheme");
    let chunks = scheme.apply_chunks(2, b"payload");
    assert_eq!(chunks, vec![b"payload".to_vec()]);
}

#[test]
fn disabled_scheme_passes_data_through() {
    let scheme = PaddingScheme::disabled();
    let chunks = scheme.apply_chunks(0, b"payload");
    assert_eq!(chunks, vec![b"payload".to_vec()]);
}

#[test]
fn malformed_scheme_is_rejected() {
    assert!(PaddingScheme::parse(b"0=10-20").is_err());
    assert!(PaddingScheme::parse(&[0xff, 0xfe]).is_err());
    let scheme = PaddingScheme::parse(b"stop=1\n0=0-5,abc,10-20").expect("scheme");
    match scheme.plan(0).as_slice() {
        [super::padding::PlanItem::Size(size)] => assert!((10..=20).contains(size)),
        other => panic!("unexpected plan: {other:?}"),
    }
}

/// A padding scheme is server-controlled input (`cmdUpdatePaddingScheme`):
/// hundreds of maximum-size spans must not expand one 16 KiB write into tens
/// of MiB. The cap is `MAX_PADDED_WRITE` plus at most one plan item (a `u16`
/// target plus its frame header).
#[test]
fn hostile_padding_scheme_cannot_amplify_one_write() {
    let mut scheme = String::from("stop=1000000\n0=");
    scheme.push_str(&vec!["65535-65535"; 512].join(","));
    let scheme = PaddingScheme::parse(scheme.as_bytes()).expect("scheme");
    let chunks = scheme.apply_chunks(0, &[0u8; 16 * 1024]);
    let total: usize = chunks.iter().map(Vec::len).sum();
    assert!(
        total <= 64 * 1024 + 65535 + 7,
        "one write expanded to {total} bytes"
    );
}

/// A server that floods `cmdHeartRequest` while the write side is blocked
/// must not grow the queued-writes buffer without bound: at most one heart
/// response is kept (best effort, like the ws pong), the rest are dropped.
#[tokio::test]
async fn heart_request_flood_does_not_grow_the_write_queue() {
    use std::collections::VecDeque;
    use std::task::{Context, Poll, Waker};

    use tokio::io::{AsyncRead as _, ReadBuf};

    use super::{
        AnyTlsStream, CMD_HEART_REQUEST, FIRST_DATA_PACKET, FRAME_HEADER, STREAM_ID, push_frame,
    };
    use crate::waker::WriteWaker;

    /// Serves its preloaded bytes once, then parks; never accepts a write.
    struct Flooded {
        input: Vec<u8>,
        offset: usize,
    }

    impl tokio::io::AsyncRead for Flooded {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            if self.offset < self.input.len() {
                let take = (self.input.len() - self.offset).min(buf.remaining());
                buf.put_slice(&self.input[self.offset..self.offset + take]);
                self.offset += take;
                return Poll::Ready(Ok(()));
            }
            Poll::Pending
        }
    }

    impl tokio::io::AsyncWrite for Flooded {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Poll::Pending
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    let mut input = Vec::new();
    for _ in 0..2048 {
        push_frame(&mut input, CMD_HEART_REQUEST, 0, &[]).expect("heart frame");
    }
    let mut stream = AnyTlsStream {
        inner: Flooded { input, offset: 0 },
        stream_id: STREAM_ID,
        padding: PaddingScheme::disabled(),
        packet: FIRST_DATA_PACKET,
        write_queue: VecDeque::new(),
        write_offset: 0,
        write_waker: WriteWaker::default(),
        shutdown: false,
        scratch: Vec::new(),
        scratch_offset: 0,
        header: [0; FRAME_HEADER],
        header_len: 0,
        frame_cmd: 0,
        frame_stream: 0,
        frame_len: 0,
        frame_payload: Vec::new(),
        decoded: Vec::new(),
        decoded_offset: 0,
        eof: false,
    };
    let mut buf = [0u8; 16];
    let mut read_buf = ReadBuf::new(&mut buf);
    let mut cx = Context::from_waker(Waker::noop());
    let poll = std::pin::Pin::new(&mut stream).poll_read(&mut cx, &mut read_buf);
    assert!(matches!(poll, Poll::Pending), "nothing decodable: {poll:?}");
    assert_eq!(
        stream.write_queue.len(),
        1,
        "a heart flood must not queue more than one heart response"
    );
}

/// A split `AnyTlsStream`: the reader flushes queued control frames while the
/// writer is parked. Flushing under the reader's waker overwrites the writer's
/// only registration on the inner write side, so the writer sleeps forever
/// (T322 W3).
#[tokio::test]
async fn read_path_drain_keeps_the_writers_waker_on_split() {
    use std::collections::VecDeque;
    use std::sync::atomic::Ordering;

    use crate::test_util::{GatedStream, ParkProbe, wait_until};
    use crate::waker::WriteWaker;

    use super::{
        AnyTlsStream, CMD_PSH, CMD_WASTE, FIRST_DATA_PACKET, FRAME_HEADER, STREAM_ID, push_frame,
    };

    let payload = b"anytls response";
    let mut frame = Vec::new();
    push_frame(&mut frame, CMD_PSH, STREAM_ID, payload).expect("response frame");
    let gated = GatedStream::new(1024, frame);
    let gate = gated.clone();
    let stream = AnyTlsStream {
        inner: gated,
        stream_id: STREAM_ID,
        padding: PaddingScheme::default(),
        packet: FIRST_DATA_PACKET,
        write_queue: VecDeque::new(),
        write_offset: 0,
        write_waker: WriteWaker::default(),
        shutdown: false,
        scratch: Vec::new(),
        scratch_offset: 0,
        header: [0; FRAME_HEADER],
        header_len: 0,
        frame_cmd: CMD_WASTE,
        frame_stream: 0,
        frame_len: 0,
        frame_payload: Vec::new(),
        decoded: Vec::new(),
        decoded_offset: 0,
        eof: false,
    };
    let (mut read_half, write_half) = tokio::io::split(stream);
    let (write_half, parked) = ParkProbe::new(write_half);

    let writer_gate = gate.clone();
    let writer = tokio::spawn(async move {
        let mut write_half = write_half;
        write_half
            .write_all(&vec![0x44; 512 * 1024])
            .await
            .expect("writer");
        writer_gate.writer_done();
    });
    // The writer must be parked before the reader polls: only then does the
    // reader's drain overwrite the writer's registration.
    wait_until(
        || {
            parked.load(Ordering::SeqCst)
                && gate.accepted() >= gate.limit()
                && gate.write_waker().is_some()
        },
        "the writer to park",
    )
    .await;
    let reader = tokio::spawn(async move {
        let mut buf = vec![0u8; payload.len()];
        read_half.read_exact(&mut buf).await.expect("reader");
        buf
    });
    wait_until(|| gate.read_waker().is_some(), "the reader to park").await;
    gate.open();
    tokio::time::timeout(Duration::from_secs(5), async {
        writer.await.expect("writer task");
        assert_eq!(reader.await.expect("reader task"), payload);
    })
    .await
    .expect("the read-path drain must keep the writer's waker");
}

/// Manual bulk measurement through the local AnyTLS mock server (loopback,
/// full-duplex echo of `SIZE` bytes):
///
/// ```text
/// cargo test --release -p svwin-core --lib anytls::tests::measure_bulk -- --ignored --nocapture
/// ```
#[tokio::test]
#[ignore = "manual measurement, not a correctness test"]
async fn measure_bulk_cpu_per_mib() {
    use crate::outbound::measure;

    const SIZE: usize = 16 * 1024 * 1024;
    const RUNS: usize = 7;
    let payload: Vec<u8> = (0..SIZE).map(|index| (index % 251) as u8).collect();
    let mut cpu = Vec::with_capacity(RUNS);
    for run in 0..RUNS {
        // The mock server serves one connection, so every run gets a fresh one.
        let server = spawn_server(password_hash("secret"), Mode::Echo).await;
        let outbound = outbound(server.addr, "secret");
        let stream = outbound
            .connect_with_roots(
                &endpoint(server.addr),
                domain_target(),
                Duration::from_secs(5),
                vec![server.cert.clone()],
            )
            .await
            .expect("connect");
        let (mut reader, mut writer) = tokio::io::split(stream);
        let write_payload = payload.clone();
        let expected = payload.clone();
        let (run_cpu, _) = measure::run("anytls-bulk", run, SIZE as u64, async move {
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
    measure::summary("anytls-bulk", SIZE as u64, cpu);
}
