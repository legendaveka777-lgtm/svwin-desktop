//! Loopback tests: the client handshake and record layer against the
//! reference server port in [`super::server`].

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use base64::Engine as _;
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

use super::server::{ServerInstance, ServerKey};
use super::{ClientInstance, EncryptionConfig, EncryptionError, Rtt, XorMode, ZeroRttRejected};

fn mlkem_key() -> (ServerKey, Vec<u8>) {
    let key = ServerKey::new_mlkem();
    let public = key.public_bytes();
    (key, public)
}

fn x25519_key() -> (ServerKey, Vec<u8>) {
    let key = ServerKey::new_x25519();
    let public = key.public_bytes();
    (key, public)
}

fn config(keys: Vec<Vec<u8>>, mode: XorMode, rtt: Rtt, padding: &str) -> EncryptionConfig {
    EncryptionConfig::from_parts(keys, mode, rtt, padding).expect("valid config")
}

struct Harness {
    client: ClientInstance,
    server: Arc<ServerInstance>,
}

impl Harness {
    fn new(keys: Vec<ServerKey>, mode: XorMode, rtt: Rtt) -> Self {
        Self::with_padding(keys, mode, rtt, "100-111-1111")
    }

    fn with_padding(keys: Vec<ServerKey>, mode: XorMode, rtt: Rtt, padding: &str) -> Self {
        let public: Vec<Vec<u8>> = keys.iter().map(ServerKey::public_bytes).collect();
        let server =
            Arc::new(ServerInstance::new(keys, mode, 60, padding).expect("server instance"));
        let client =
            ClientInstance::new(config(public, mode, rtt, padding)).expect("client instance");
        Self { client, server }
    }

    async fn exchange(&self, payload: &[u8]) {
        self.exchange_with(payload, false).await;
    }

    async fn exchange_full(&self, payload: &[u8]) {
        self.exchange_with(payload, true).await;
    }

    async fn exchange_with(&self, payload: &[u8], full: bool) {
        let (client_side, server_side) = duplex(1 << 20);
        let server = Arc::clone(&self.server);
        let expected = payload.len();
        let server_task = tokio::spawn(async move {
            let mut stream = server.handshake(server_side).await?;
            let mut buf = vec![0u8; 16 * 1024];
            let mut echoed = 0usize;
            while echoed < expected {
                let n = stream.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                stream.write_all(&buf[..n]).await?;
                stream.flush().await?;
                echoed += n;
            }
            Ok::<_, EncryptionError>(())
        });

        let mut stream = if full {
            self.client.handshake_full(client_side).await
        } else {
            self.client.handshake(client_side).await
        }
        .expect("handshake");
        stream.write_all(payload).await.expect("write payload");
        stream.flush().await.expect("flush payload");
        let mut echoed = vec![0u8; payload.len()];
        stream.read_exact(&mut echoed).await.expect("read echo");
        assert_eq!(echoed, payload, "echoed payload differs");
        stream.shutdown().await.expect("shutdown");

        tokio::time::timeout(Duration::from_secs(5), server_task)
            .await
            .expect("server task timed out")
            .expect("server task panicked")
            .expect("server exchange failed");
    }
}

#[tokio::test]
async fn one_rtt_all_modes_both_ciphers() {
    let payload: Vec<u8> = (0..20_000u32).map(|i| (i % 251) as u8).collect();
    for mode in [XorMode::Native, XorMode::XorPub, XorMode::Random] {
        for use_aes in [true, false] {
            let (mlkem, mlkem_public) = mlkem_key();
            let (x25519, x25519_public) = x25519_key();
            let server = Arc::new(
                ServerInstance::new(vec![mlkem, x25519], mode, 0, "100-111-1111")
                    .expect("server instance"),
            );
            let client = ClientInstance::new_with_cipher(
                config(
                    vec![mlkem_public, x25519_public],
                    mode,
                    Rtt::One,
                    "100-111-1111",
                ),
                use_aes,
            )
            .expect("client instance");
            let harness = Harness {
                client,
                server: Arc::clone(&server),
            };
            harness.exchange(&payload).await;
            assert_eq!(server.zero_rtt_count(), 0);
        }
    }
}

#[tokio::test]
async fn zero_rtt_reuses_ticket() {
    for mode in [XorMode::Native, XorMode::XorPub, XorMode::Random] {
        let (mlkem, _) = mlkem_key();
        let harness = Harness::new(vec![mlkem], mode, Rtt::Zero);
        assert!(!harness.client.has_cached_ticket());

        harness.exchange(b"first one-rtt dial").await;
        assert!(
            harness.client.has_cached_ticket(),
            "server ticket must be cached"
        );
        assert_eq!(harness.server.zero_rtt_count(), 0);

        // A second dial replays the ticket and skips the PFS exchange.
        let payload: Vec<u8> = (0..9000u32).map(|i| (i % 239) as u8).collect();
        harness.exchange(&payload).await;
        assert_eq!(harness.server.zero_rtt_count(), 1);
    }
}

/// A TLS 1.3 ticket is single-use: after one 0-RTT replay the cache is empty,
/// so a second dial pays the full handshake instead of replaying it again.
#[tokio::test]
async fn zero_rtt_ticket_is_replayed_at_most_once() {
    let (mlkem, _) = mlkem_key();
    let harness = Harness::new(vec![mlkem], XorMode::Native, Rtt::Zero);

    harness.exchange(b"first one-rtt dial").await;
    assert!(harness.client.has_cached_ticket(), "ticket cached");
    assert_eq!(harness.server.zero_rtt_count(), 0);

    harness.exchange(b"second dial replays").await;
    assert_eq!(harness.server.zero_rtt_count(), 1, "one replay");
    assert!(
        !harness.client.has_cached_ticket(),
        "the replayed ticket is consumed, not kept"
    );

    harness.exchange(b"third dial is full").await;
    assert_eq!(
        harness.server.zero_rtt_count(),
        1,
        "the same ticket must never be replayed twice"
    );
    assert!(
        harness.client.has_cached_ticket(),
        "the full handshake caches a fresh ticket"
    );
}

#[tokio::test]
async fn full_handshake_never_replays_the_cached_ticket() {
    let (mlkem, _) = mlkem_key();
    let harness = Harness::new(vec![mlkem], XorMode::Native, Rtt::Zero);
    harness.exchange(b"first one-rtt dial").await;
    assert!(harness.client.has_cached_ticket());
    assert_eq!(harness.server.zero_rtt_count(), 0);

    // Preconnects use the full exchange: the cached ticket stays untouched
    // for the regular 0-RTT path, and the exchange refreshes it.
    harness.exchange_full(b"preconnect dial").await;
    assert_eq!(
        harness.server.zero_rtt_count(),
        0,
        "the full exchange must not replay the ticket"
    );
    assert!(harness.client.has_cached_ticket());

    // The regular path still replays the (refreshed) ticket.
    harness.exchange(b"short connection").await;
    assert_eq!(harness.server.zero_rtt_count(), 1);
}

#[tokio::test]
async fn zero_rtt_ticket_expiry_falls_back_to_one_rtt() {
    let (mlkem, _) = mlkem_key();
    let server = Arc::new(ServerInstance::new(vec![mlkem], XorMode::Native, 1, "").unwrap());
    let keys = vec![server.keys_public()[0].clone()];
    let client = ClientInstance::new(config(keys, XorMode::Native, Rtt::Zero, "")).unwrap();
    let harness = Harness { client, server };
    harness.exchange(b"first").await;
    // Pretend the ticket expired: the next dial must take the full path and
    // still succeed.
    assert!(harness.client.expire_ticket_for_test(), "cached ticket");
    harness.exchange(b"second").await;
    assert_eq!(harness.server.zero_rtt_count(), 0);
}

/// A ticket the server no longer knows (restarted or evicted session) is
/// answered with noise: the first record fails with [`ZeroRttRejected`], the
/// cache is dropped, and the next dial is a full 1-RTT exchange that succeeds.
#[tokio::test]
async fn server_rejected_ticket_is_reported_and_the_next_dial_is_one_rtt() {
    let (mlkem, _) = mlkem_key();
    let harness = Harness::new(vec![mlkem], XorMode::Native, Rtt::Zero);
    harness.exchange(b"seed").await;
    assert!(harness.client.has_cached_ticket(), "ticket cached");
    harness.server.forget_sessions();

    // The 0-RTT hello is accepted locally (the server's answer is noise),
    // so the rejection surfaces on the first record read. Writing first
    // sends the deferred hello.
    let (client_side, server_side) = duplex(1 << 20);
    let server = Arc::clone(&harness.server);
    let task = tokio::spawn(async move { server.handshake(server_side).await });
    let mut stream = harness
        .client
        .handshake(client_side)
        .await
        .expect("0-RTT hello is local");
    stream.write_all(b"request").await.expect("write request");
    stream.flush().await.expect("flush");
    let mut buf = [0u8; 64];
    let error = stream
        .read(&mut buf)
        .await
        .expect_err("the server rejected the ticket");
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData, "{error}");
    assert!(
        error
            .get_ref()
            .is_some_and(|inner| inner.downcast_ref::<ZeroRttRejected>().is_some()),
        "the rejection must be typed for the relay: {error}"
    );
    assert!(task.await.unwrap().is_err(), "server refused the ticket");
    assert!(
        !harness.client.has_cached_ticket(),
        "the rejected ticket is dropped"
    );

    // The next dial pays the full exchange, succeeds and caches a ticket.
    harness.exchange(b"after rejection").await;
    assert_eq!(harness.server.zero_rtt_count(), 0, "no replay accepted");
    assert!(harness.client.has_cached_ticket(), "fresh ticket cached");
}

#[tokio::test]
async fn relay_chain_of_two_keys() {
    let (x25519, _) = x25519_key();
    let (mlkem, _) = mlkem_key();
    let harness = Harness::new(vec![x25519, mlkem], XorMode::Random, Rtt::One);
    let payload: Vec<u8> = (0..40_000u32).map(|i| (i % 253) as u8).collect();
    harness.exchange(&payload).await;
}

#[tokio::test]
async fn empty_write_is_a_no_op() {
    let (mlkem, _) = mlkem_key();
    let harness = Harness::new(vec![mlkem], XorMode::Native, Rtt::One);
    let (client_side, server_side) = duplex(1 << 16);
    let server = Arc::clone(&harness.server);
    let task = tokio::spawn(async move {
        let mut stream = server.handshake(server_side).await?;
        let mut byte = [0u8; 1];
        let n = stream.read(&mut byte).await?;
        Ok::<_, EncryptionError>(n)
    });
    let mut stream = harness.client.handshake(client_side).await.unwrap();
    assert_eq!(stream.write(b"").await.unwrap(), 0);
    stream.write_all(b"x").await.unwrap();
    stream.flush().await.unwrap();
    stream.shutdown().await.unwrap();
    let n = tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(n, 1);
}

/// The first fragment carries the PFS key material, so the serverHello is
/// readable while the configured padding gaps are still pending. Xray sleeps
/// through those gaps before reading, which costs up to 110 ms per dial.
///
/// Both clients here have a non-empty paced tail (a second padding fragment);
/// the only difference is the 100-110 ms gap before it.
#[tokio::test]
async fn handshake_does_not_wait_for_padding_gaps() {
    let (mlkem, public) = mlkem_key();
    // Short first server fragment (1203 bytes) still covers the 1186 bytes the
    // client handshake reads, so the measurement only reflects the client.
    let server = Arc::new(
        ServerInstance::new(vec![mlkem], XorMode::Native, 0, "100-35-35").expect("server instance"),
    );

    async fn handshake_time(server: &Arc<ServerInstance>, client: &ClientInstance) -> Duration {
        let (client_side, server_side) = duplex(1 << 20);
        let server = Arc::clone(server);
        let task = tokio::spawn(async move { server.handshake(server_side).await.map(|_| ()) });
        let start = Instant::now();
        let stream = client.handshake(client_side).await.expect("handshake");
        let elapsed = start.elapsed();
        drop(stream);
        task.abort();
        elapsed
    }

    /// Minimum of three runs, to shrug off scheduler noise on a shared box.
    async fn best_of_three(server: &Arc<ServerInstance>, client: &ClientInstance) -> Duration {
        let mut best = Duration::MAX;
        for _ in 0..3 {
            best = best.min(handshake_time(server, client).await);
        }
        best
    }

    let without_gaps = ClientInstance::new(config(
        vec![public.clone()],
        XorMode::Native,
        Rtt::One,
        "100-35-35.0-0-0.100-1-3333",
    ))
    .expect("client instance");
    let with_gaps = ClientInstance::new(config(
        vec![public],
        XorMode::Native,
        Rtt::One,
        "100-35-35.100-100-110.100-1-3333",
    ))
    .expect("client instance");

    let no_gap = best_of_three(&server, &without_gaps).await;
    let gap = best_of_three(&server, &with_gaps).await;
    eprintln!("handshake without padding gaps: {no_gap:?}; with 100-110 ms gaps: {gap:?}");

    // The oracle is the A/B difference, not absolute time: a shared host can
    // schedule the whole handshake for a hundred milliseconds (measured on an
    // 8-way parallel run), so an absolute bound would assert machine speed.
    // If the handshake waited for the sampled gap (>= 100 ms here) the second
    // run would be at least one gap slower than the first.
    assert!(
        gap <= no_gap + Duration::from_millis(40),
        "handshake waited for the padding gap: {no_gap:?} vs {gap:?}"
    );
}

/// The deferred padding fragments keep their order and gaps and are written
/// ahead of the first record: the reference server only relays after reading
/// them, so the exchange would deadlock if the tail were dropped.
#[tokio::test]
async fn padding_tail_is_written_before_the_first_record() {
    let (mlkem, _) = mlkem_key();
    let harness = Harness::with_padding(
        vec![mlkem],
        XorMode::Native,
        Rtt::One,
        "100-35-35.100-0-110.100-1-1000",
    );
    let payload: Vec<u8> = (0..9000u32).map(|i| (i % 241) as u8).collect();
    harness.exchange(&payload).await;
}

/// A low-order X25519 relay key must fail the handshake instead of producing
/// an all-zero shared secret that anyone can recompute (Go and aws-lc reject
/// it; a bare scalar multiplication — what `x25519-dalek` did before T160 —
/// does not).
#[tokio::test]
async fn zero_x25519_relay_key_is_rejected() {
    let client = ClientInstance::new(config(
        vec![vec![0u8; 32]],
        XorMode::Native,
        Rtt::One,
        "100-35-35",
    ))
    .expect("client instance");
    let (client_side, _server_side) = duplex(1 << 16);
    match client.handshake(client_side).await {
        Err(EncryptionError::Handshake(msg)) => assert!(msg.contains("low-order"), "{msg}"),
        Err(err) => panic!("unexpected error: {err}"),
        Ok(_) => panic!("low-order relay key was accepted"),
    }
}

#[test]
fn parses_xray_encryption_values() {
    let x25519 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([7u8; 32]);
    let config = EncryptionConfig::parse(&format!("mlkem768x25519plus.native.0rtt.{x25519}"))
        .unwrap()
        .unwrap();
    assert_eq!(config.xor_mode(), XorMode::Native);
    assert_eq!(config.rtt(), Rtt::Zero);
    assert_eq!(config.keys().len(), 1);

    let config = EncryptionConfig::parse(&format!(
        "mlkem768x25519plus.random.1rtt.100-111-1111.75-0-111.{x25519}"
    ))
    .unwrap()
    .unwrap();
    assert_eq!(config.xor_mode(), XorMode::Random);
    assert_eq!(config.rtt(), Rtt::One);

    let config =
        EncryptionConfig::parse(&format!("mlkem768x25519plus.xorpub.0rtt.{x25519}.{x25519}"))
            .unwrap()
            .unwrap();
    assert_eq!(config.xor_mode(), XorMode::XorPub);
    assert_eq!(config.keys().len(), 2);

    assert!(EncryptionConfig::parse("").unwrap().is_none());
    assert!(EncryptionConfig::parse("none").unwrap().is_none());
    assert!(EncryptionConfig::parse("aes-128-gcm").is_err());
    assert!(EncryptionConfig::parse("mlkem768x25519plus.bogus.1rtt.KEY").is_err());
    assert!(EncryptionConfig::parse("mlkem768x25519plus.native.2rtt.KEY").is_err());
    assert!(EncryptionConfig::parse("mlkem768x25519plus.native.1rtt").is_err());
    // 40-byte key: neither X25519 nor ML-KEM-768.
    let wrong = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([7u8; 40]);
    assert!(EncryptionConfig::parse(&format!("mlkem768x25519plus.native.1rtt.{wrong}")).is_err());
    // Non-canonical trailing bits: Go's RawURLEncoding accepts these.
    let lenient = "mlkem768x25519plus.native.0rtt.DA7B2WRj7X2zGFwMelbIbcaoUrpLjzoPpmydYW8NvQW";
    assert!(EncryptionConfig::parse(lenient).unwrap().is_some());
}

#[test]
fn parses_mlkem_key_and_padding() {
    let (_, public) = mlkem_key();
    let key = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&public);
    let config = EncryptionConfig::parse(&format!(
        "mlkem768x25519plus.native.1rtt.100-111-1111.75-0-111.{key}"
    ))
    .unwrap()
    .unwrap();
    assert_eq!(config.keys()[0].len(), 1184);
}

#[test]
fn rejects_short_padding_and_wrong_parts() {
    assert!(
        EncryptionConfig::from_parts(vec![vec![0u8; 32]], XorMode::Native, Rtt::One, "10-20-30")
            .is_err()
    );
    assert!(EncryptionConfig::from_parts(Vec::new(), XorMode::Native, Rtt::One, "").is_err());
    assert!(
        EncryptionConfig::from_parts(vec![vec![0u8; 33]], XorMode::Native, Rtt::One, "").is_err()
    );
}

/// TCP server that applies the encryption layer once, reads the VLESS request
/// header, answers with an empty VLESS response header and then echoes the
/// payload. It reports the decrypted request header so tests can prove what
/// the server sees.
async fn spawn_encrypted_echo(
    server: Arc<ServerInstance>,
) -> (
    std::net::SocketAddr,
    tokio::sync::oneshot::Receiver<Vec<u8>>,
    tokio::task::JoinHandle<()>,
) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let address = listener.local_addr().expect("addr");
    let (capture_tx, capture_rx) = tokio::sync::oneshot::channel();
    let mut capture_tx = Some(capture_tx);
    let task = tokio::spawn(async move {
        let Ok((stream, _)) = listener.accept().await else {
            return;
        };
        let Ok(mut stream) = server.handshake(stream).await else {
            return;
        };
        let Ok(header) = read_vless_header(&mut stream).await else {
            return;
        };
        if let Some(tx) = capture_tx.take() {
            let _ = tx.send(header);
        }
        // Response header: version 0, no addons.
        if stream.write_all(&[0u8, 0]).await.is_err() || stream.flush().await.is_err() {
            return;
        }
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            let Ok(n) = stream.read(&mut buf).await else {
                return;
            };
            if n == 0 {
                return;
            }
            if stream.write_all(&buf[..n]).await.is_err() || stream.flush().await.is_err() {
                return;
            }
        }
    });
    (address, capture_rx, task)
}

/// Reads one VLESS request header (TCP, UDP or Mux command).
async fn read_vless_header<S: AsyncReadExt + Unpin>(stream: &mut S) -> std::io::Result<Vec<u8>> {
    let mut header = vec![0u8; 18];
    stream.read_exact(&mut header).await?;
    let addons = usize::from(header[17]);
    if addons > 0 {
        let start = header.len();
        header.resize(start + addons, 0);
        stream.read_exact(&mut header[start..]).await?;
    }
    let mut command = [0u8; 1];
    stream.read_exact(&mut command).await?;
    header.extend_from_slice(&command);
    if command[0] == 3 {
        // Mux carries no destination in the VLESS header.
        return Ok(header);
    }
    let mut port = [0u8; 2];
    stream.read_exact(&mut port).await?;
    header.extend_from_slice(&port);
    let mut kind = [0u8; 1];
    stream.read_exact(&mut kind).await?;
    header.extend_from_slice(&kind);
    let address_len = match kind[0] {
        1 => 4,
        3 => 16,
        2 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            header.push(len[0]);
            usize::from(len[0])
        }
        _ => return Err(std::io::Error::from(std::io::ErrorKind::InvalidData)),
    };
    let start = header.len();
    header.resize(start + address_len, 0);
    stream.read_exact(&mut header[start..]).await?;
    Ok(header)
}

fn outbound_with_encryption(
    address: std::net::SocketAddr,
    server: &Arc<ServerInstance>,
) -> super::super::VlessOutbound {
    use svwin_proto::config::{Endpoint, TransportKind};
    use uuid::Uuid;

    let keys = server.keys_public().to_vec();
    let config = config(keys, XorMode::Native, Rtt::One, "100-111-1111");
    let client = Arc::new(ClientInstance::new(config).expect("client"));
    super::super::VlessOutbound::new_with_endpoint_security(
        Endpoint {
            host: "127.0.0.1".to_owned(),
            port: address.port(),
        },
        Uuid::parse_str("8c26df5d-81d1-40dc-8604-bfe5ac0de1ee").unwrap(),
        None,
        super::super::VlessSecurity::None,
        Arc::new(svwin_transport::protect::NoopProtector),
    )
    .with_transport(TransportKind::Tcp)
    .with_encryption(client)
}

#[tokio::test]
async fn outbound_applies_encryption_before_the_vless_header() {
    use svwin_proto::config::Endpoint;
    use svwin_proto::vless::VlessAddress;

    let (key, _) = x25519_key();
    let server =
        Arc::new(ServerInstance::new(vec![key], XorMode::Native, 0, "100-111-1111").unwrap());
    let (address, capture, _task) = spawn_encrypted_echo(Arc::clone(&server)).await;
    let outbound = outbound_with_encryption(address, &server);

    let mut stream = outbound
        .connect_to(
            &Endpoint {
                host: "127.0.0.1".to_owned(),
                port: address.port(),
            },
            super::super::Target {
                address: VlessAddress::Domain("example.com".into()),
                port: 80,
            },
        )
        .await
        .expect("connect");
    stream.write_all(b"payload").await.expect("write");
    stream.flush().await.expect("flush");
    let mut echoed = [0u8; 7];
    stream.read_exact(&mut echoed).await.expect("read");
    assert_eq!(&echoed, b"payload");

    let first = capture.await.expect("captured");
    assert!(first.len() >= 19, "server saw {first:?}");
    assert_eq!(first[0], 0, "VLESS version is the first decrypted byte");
    assert_eq!(first[18], 1, "TCP command is inside the encrypted stream");
}

#[tokio::test]
async fn udp_is_wrapped_once_on_the_physical_stream() {
    use svwin_proto::config::Endpoint;
    use svwin_proto::vless::VlessAddress;

    let (key, _) = x25519_key();
    let server =
        Arc::new(ServerInstance::new(vec![key], XorMode::Native, 0, "100-111-1111").unwrap());
    let (address, capture, _task) = spawn_encrypted_echo(Arc::clone(&server)).await;
    let outbound = outbound_with_encryption(address, &server);

    let mut session = outbound
        .open_udp_to(
            &Endpoint {
                host: "127.0.0.1".to_owned(),
                port: address.port(),
            },
            super::super::Target {
                address: VlessAddress::Domain("example.com".into()),
                port: 53,
            },
        )
        .await
        .expect("udp");
    session.send(b"dgram").await.expect("send");
    let reply = session.recv().await.expect("recv");
    assert_eq!(&reply[..], b"dgram");

    let first = capture.await.expect("captured");
    assert!(first.len() >= 19, "server saw {first:?}");
    assert_eq!(first[0], 0, "one VLESS header, decrypted exactly once");
    assert_eq!(first[18], 2, "UDP command is not wrapped a second time");
}

#[tokio::test]
async fn mux_carrier_is_encrypted_once_before_the_mux_header() {
    use svwin_proto::config::Endpoint;

    let (key, _) = x25519_key();
    let server =
        Arc::new(ServerInstance::new(vec![key], XorMode::Native, 0, "100-111-1111").unwrap());
    let (address, capture, _task) = spawn_encrypted_echo(Arc::clone(&server)).await;
    let outbound = outbound_with_encryption(address, &server);

    let mut carrier = outbound
        .connect_mux_to(&Endpoint {
            host: "127.0.0.1".to_owned(),
            port: address.port(),
        })
        .await
        .expect("mux carrier");
    carrier.write_all(b"x").await.expect("write");
    carrier.flush().await.expect("flush");

    let first = capture.await.expect("captured");
    assert!(first.len() >= 19, "server saw {first:?}");
    assert_eq!(first[0], 0, "physical mux connection is encrypted once");
    assert_eq!(
        first[18], 3,
        "Mux command follows the single encrypted header"
    );
}

/// A read buffer that can hold several records hands out every record queued
/// in the transport in one `poll_read`: six 8 KiB records arrive as 48 KiB,
/// not as six 8 KiB reads.
#[tokio::test]
async fn queued_records_are_coalesced_into_one_read() {
    let (mlkem, _) = mlkem_key();
    let harness = Harness::new(vec![mlkem], XorMode::Native, Rtt::One);
    let (client_side, server_side) = duplex(1 << 20);
    let server = Arc::clone(&harness.server);
    let payload: Vec<u8> = (0..6 * 8192).map(|i| (i % 251) as u8).collect();
    let sent = payload.clone();
    let task = tokio::spawn(async move {
        let mut stream = server.handshake(server_side).await?;
        stream.write_all(&sent).await?;
        stream.flush().await?;
        // Keep the stream open: the client must return what is queued
        // instead of waiting for a close.
        std::future::pending::<()>().await;
        Ok::<_, EncryptionError>(())
    });
    let mut client = harness.client.handshake(client_side).await.unwrap();
    let mut buf = vec![0u8; 64 * 1024];
    let n = client.read(&mut buf).await.unwrap();
    assert_eq!(
        n,
        6 * 8192,
        "one poll_read must hand out all queued records"
    );
    assert_eq!(&buf[..n], &payload[..]);
    task.abort();
}

/// A caller buffer smaller than one record still gets the record in order:
/// no byte is lost or duplicated at record boundaries.
#[tokio::test]
async fn partial_reads_preserve_record_boundaries() {
    let (mlkem, _) = mlkem_key();
    let harness = Harness::new(vec![mlkem], XorMode::Native, Rtt::One);
    let (client_side, server_side) = duplex(1 << 20);
    let server = Arc::clone(&harness.server);
    // Three records, the last one short: 20 000 bytes is not a multiple of
    // the 8 KiB record size.
    let payload: Vec<u8> = (0..20_000u32).map(|i| (i % 239) as u8).collect();
    let sent = payload.clone();
    let task = tokio::spawn(async move {
        let mut stream = server.handshake(server_side).await?;
        stream.write_all(&sent).await?;
        stream.shutdown().await?;
        Ok::<_, EncryptionError>(())
    });
    let mut client = harness.client.handshake(client_side).await.unwrap();
    let mut got = Vec::new();
    let mut buf = [0u8; 7];
    loop {
        let n = client.read(&mut buf).await.unwrap();
        if n == 0 {
            break;
        }
        got.extend_from_slice(&buf[..n]);
    }
    assert_eq!(got, payload);
    tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

/// Unique ticket-store path per test (tests run in parallel threads).
fn temp_ticket_path(tag: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "svwin-ticket-it-{}-{seq}-{tag}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp dir");
    dir.join("tickets.bin")
}

/// A ticket received before a "restart" (a brand-new `ClientInstance`
/// over the same store file, as a new process would create) is replayed
/// on the first dial of the new instance: the server counts a 0-RTT
/// handshake instead of a fresh 1-RTT exchange.
#[tokio::test]
async fn persisted_ticket_survives_restart() {
    let path = temp_ticket_path("restart");
    let (mlkem, public) = mlkem_key();
    let server =
        Arc::new(ServerInstance::new(vec![mlkem], XorMode::Native, 600, "100-111-1111").unwrap());
    let make_client = |rtt: Rtt, server_id: Option<&str>| {
        ClientInstance::with_ticket_store(
            config(vec![public.clone()], XorMode::Native, rtt, "100-111-1111"),
            &path,
            server_id,
        )
        .expect("persistent client")
    };

    // First process: cold 1-RTT dial, ticket persisted to disk.
    let first = Harness {
        client: make_client(Rtt::Zero, Some("server.local")),
        server: Arc::clone(&server),
    };
    assert!(!first.client.has_cached_ticket());
    first.exchange(b"before restart").await;
    assert!(first.client.has_cached_ticket());
    assert_eq!(server.zero_rtt_count(), 0);
    // Persistence is queued to a worker (T331 T1): wait for the write
    // instead of asserting the file exists instantly.
    let deadline = Instant::now() + Duration::from_secs(5);
    while !path.exists() {
        assert!(
            Instant::now() < deadline,
            "ticket store never written: {path:?}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "store mode {mode:o}");
    }

    // A 1rtt-configured instance must not adopt the persisted ticket.
    let one_rtt = make_client(Rtt::One, Some("server.local"));
    assert!(!one_rtt.has_cached_ticket(), "1rtt never replays");

    // Second process: warm at construction, first dial is 0-RTT.
    let second = Harness {
        client: make_client(Rtt::Zero, Some("server.local")),
        server: Arc::clone(&server),
    };
    assert!(second.client.has_cached_ticket(), "loaded at startup");
    second.exchange(b"after restart").await;
    assert_eq!(server.zero_rtt_count(), 1, "restart dial replays");

    // Same keys, different server label: the entry is bound to
    // server.local, so this instance starts cold (and succeeds via 1-RTT).
    let foreign = Harness {
        client: make_client(Rtt::Zero, Some("other.local")),
        server: Arc::clone(&server),
    };
    assert!(!foreign.client.has_cached_ticket(), "foreign server");
    foreign.exchange(b"foreign label").await;
    assert_eq!(server.zero_rtt_count(), 1, "no replay for foreign label");

    // Different encryption key: no load either.
    let (_, other_public) = mlkem_key();
    let alien = ClientInstance::with_ticket_store(
        config(
            vec![other_public],
            XorMode::Native,
            Rtt::Zero,
            "100-111-1111",
        ),
        &path,
        Some("server.local"),
    )
    .unwrap();
    assert!(!alien.has_cached_ticket(), "foreign key");

    let _ = std::fs::remove_dir_all(path.parent().unwrap());
}

/// A corrupt store file is ignored at startup (cold 1-RTT), and the
/// ticket from that dial rewrites a valid store.
#[tokio::test]
async fn corrupt_store_is_ignored_and_rewritten() {
    let path = temp_ticket_path("corrupt");
    let (mlkem, public) = mlkem_key();
    let server =
        Arc::new(ServerInstance::new(vec![mlkem], XorMode::Native, 600, "100-111-1111").unwrap());
    let make_client = || {
        ClientInstance::with_ticket_store(
            config(
                vec![public.clone()],
                XorMode::Native,
                Rtt::Zero,
                "100-111-1111",
            ),
            &path,
            Some("server.local"),
        )
        .expect("persistent client")
    };
    Harness {
        client: make_client(),
        server: Arc::clone(&server),
    }
    .exchange(b"seed")
    .await;
    let deadline = Instant::now() + Duration::from_secs(5);
    while !path.exists() {
        assert!(
            Instant::now() < deadline,
            "ticket store never written: {path:?}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Flip a byte inside the stored pfs_key.
    let mut bytes = std::fs::read(&path).unwrap();
    bytes[20] ^= 0xFF;
    std::fs::write(&path, &bytes).unwrap();

    let recovered = Harness {
        client: make_client(),
        server: Arc::clone(&server),
    };
    assert!(!recovered.client.has_cached_ticket(), "corrupt ignored");
    recovered.exchange(b"after corruption").await;
    assert_eq!(server.zero_rtt_count(), 0, "fell back to 1-RTT");

    let third = make_client();
    assert!(third.has_cached_ticket(), "store rewritten valid");
    let _ = std::fs::remove_dir_all(path.parent().unwrap());
}

/// An expired persisted entry is not adopted; the dial falls back to
/// a full 1-RTT exchange that still succeeds.
#[tokio::test]
async fn expired_persisted_ticket_is_not_adopted() {
    use super::ticket_store::{StoredTicket, TicketStore, fingerprint, now_unix_secs};

    let path = temp_ticket_path("expired");
    let (mlkem, public) = mlkem_key();
    let server =
        Arc::new(ServerInstance::new(vec![mlkem], XorMode::Native, 600, "100-111-1111").unwrap());
    let fp = fingerprint(
        std::slice::from_ref(&public),
        XorMode::Native,
        Some("server.local"),
    );
    TicketStore::new(path.clone())
        .put(StoredTicket {
            fingerprint: fp,
            expires_unix: now_unix_secs().unwrap() - 1,
            last_used_ms: 0,
            pfs_key: vec![3u8; 64],
            ticket: vec![4u8; 16],
        })
        .unwrap();

    let client = ClientInstance::with_ticket_store(
        config(vec![public], XorMode::Native, Rtt::Zero, "100-111-1111"),
        &path,
        Some("server.local"),
    )
    .unwrap();
    assert!(!client.has_cached_ticket(), "expired entry ignored");
    Harness {
        client,
        server: Arc::clone(&server),
    }
    .exchange(b"expired fallback")
    .await;
    assert_eq!(server.zero_rtt_count(), 0);
    let _ = std::fs::remove_dir_all(path.parent().unwrap());
}

/// A malformed persisted entry (correct MAC, but a `pfs_key` that is not the
/// 64-byte protocol value) must degrade to a cold 1-RTT dial: the 0-RTT replay
/// copies it into a fixed 64-byte key and would panic on it.
#[tokio::test]
async fn malformed_persisted_ticket_key_is_not_adopted() {
    use super::ticket_store::{StoredTicket, TicketStore, fingerprint, now_unix_secs};

    let path = temp_ticket_path("malformed-key");
    let (_, public) = mlkem_key();
    let fp = fingerprint(
        std::slice::from_ref(&public),
        XorMode::Native,
        Some("server.local"),
    );
    TicketStore::new(path.clone())
        .put(StoredTicket {
            fingerprint: fp,
            expires_unix: now_unix_secs().unwrap() + 600,
            last_used_ms: 0,
            pfs_key: vec![3u8; 32],
            ticket: vec![4u8; 16],
        })
        .unwrap();

    let client = ClientInstance::with_ticket_store(
        config(vec![public], XorMode::Native, Rtt::Zero, ""),
        &path,
        Some("server.local"),
    )
    .unwrap();
    assert!(
        !client.has_cached_ticket(),
        "a malformed entry must not be adopted"
    );
    let _ = std::fs::remove_dir_all(path.parent().unwrap());
}

/// A persisted expiry far in the future must be rejected: adding the
/// remaining lifetime to an `Instant` would overflow and panic.
#[tokio::test]
async fn persisted_ticket_with_an_absurd_expiry_is_not_adopted() {
    use super::ticket_store::{StoredTicket, TicketStore, fingerprint};

    let path = temp_ticket_path("absurd-expiry");
    let (_, public) = mlkem_key();
    let fp = fingerprint(
        std::slice::from_ref(&public),
        XorMode::Native,
        Some("server.local"),
    );
    TicketStore::new(path.clone())
        .put(StoredTicket {
            fingerprint: fp,
            expires_unix: u64::MAX,
            last_used_ms: 0,
            pfs_key: vec![3u8; 64],
            ticket: vec![4u8; 16],
        })
        .unwrap();

    let client = ClientInstance::with_ticket_store(
        config(vec![public], XorMode::Native, Rtt::Zero, ""),
        &path,
        Some("server.local"),
    )
    .unwrap();
    assert!(
        !client.has_cached_ticket(),
        "an impossible expiry must not be adopted"
    );
    let _ = std::fs::remove_dir_all(path.parent().unwrap());
}

/// A peer that closes cleanly right after the 16-byte server random (before
/// any record) has rejected the replayed 0-RTT ticket just like an AEAD
/// failure: the error must be the typed rejection and the ticket must be
/// dropped, not a silent EOF that keeps replaying it.
#[tokio::test]
async fn clean_close_after_server_random_is_a_typed_zero_rtt_rejection() {
    let (mlkem, _) = mlkem_key();
    let harness = Harness::new(vec![mlkem], XorMode::Native, Rtt::Zero);
    harness.exchange(b"seed").await;
    assert!(harness.client.has_cached_ticket(), "ticket cached");

    let (client_side, mut server_side) = duplex(1 << 20);
    let task = tokio::spawn(async move {
        let mut hello = [0u8; 32 * 1024];
        let _ = server_side.read(&mut hello).await;
        server_side
            .write_all(&[7u8; 16])
            .await
            .expect("write server random");
        drop(server_side); // clean close exactly between records
    });
    let mut stream = harness
        .client
        .handshake(client_side)
        .await
        .expect("0-RTT hello is local");
    // The 0-RTT hello is deferred: writing first sends it (as the existing
    // rejection test notes), then the peer answers with the server random.
    stream.write_all(b"request").await.expect("write request");
    stream.flush().await.expect("flush");
    let mut buf = [0u8; 32];
    let error = stream
        .read(&mut buf)
        .await
        .expect_err("a clean close before the first record is a rejection");
    assert!(
        error
            .get_ref()
            .is_some_and(|inner| inner.downcast_ref::<ZeroRttRejected>().is_some()),
        "the first-record close must be the typed rejection: {error}"
    );
    assert!(
        !harness.client.has_cached_ticket(),
        "the rejected ticket is dropped"
    );
    task.await.unwrap();
}

/// Invalidating a ticket (the outbound's 0-RTT-failure path) also
/// removes the persisted entry, so a restart does not replay it again.
#[tokio::test]
async fn invalidate_removes_persisted_ticket() {
    let path = temp_ticket_path("invalidate");
    let (mlkem, public) = mlkem_key();
    let server =
        Arc::new(ServerInstance::new(vec![mlkem], XorMode::Native, 600, "100-111-1111").unwrap());
    let client = ClientInstance::with_ticket_store(
        config(
            vec![public.clone()],
            XorMode::Native,
            Rtt::Zero,
            "100-111-1111",
        ),
        &path,
        Some("server.local"),
    )
    .unwrap();
    Harness {
        client: client.clone(),
        server: Arc::clone(&server),
    }
    .exchange(b"seed")
    .await;
    let deadline = Instant::now() + Duration::from_secs(5);
    while !path.exists() {
        assert!(
            Instant::now() < deadline,
            "ticket store never written: {path:?}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(client.invalidate_ticket(), "had a ticket");
    assert!(!client.invalidate_ticket(), "second invalidate is a no-op");

    // The removal is queued to the persist worker (T331 T1): wait until the
    // single-entry store is gone before simulating the restart.
    let deadline = Instant::now() + Duration::from_secs(5);
    while path.exists() {
        assert!(
            Instant::now() < deadline,
            "the invalidated ticket stayed on disk: {path:?}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let restarted = ClientInstance::with_ticket_store(
        config(vec![public], XorMode::Native, Rtt::Zero, "100-111-1111"),
        &path,
        Some("server.local"),
    )
    .unwrap();
    assert!(!restarted.has_cached_ticket(), "disk entry removed too");
    let _ = std::fs::remove_dir_all(path.parent().unwrap());
}

/// EOF exactly between records is a clean zero-length read, not an error.
#[tokio::test]
async fn eof_between_records_is_clean() {
    let (mlkem, _) = mlkem_key();
    let harness = Harness::new(vec![mlkem], XorMode::Native, Rtt::One);
    let (client_side, server_side) = duplex(1 << 16);
    let server = Arc::clone(&harness.server);
    let task = tokio::spawn(async move {
        let mut stream = server.handshake(server_side).await?;
        stream.write_all(b"two records: first").await?;
        stream.write_all(b", second").await?;
        stream.shutdown().await?;
        Ok::<_, EncryptionError>(())
    });
    let mut client = harness.client.handshake(client_side).await.unwrap();
    let mut got = Vec::new();
    let mut buf = [0u8; 64];
    loop {
        let n = client.read(&mut buf).await.unwrap();
        if n == 0 {
            break;
        }
        got.extend_from_slice(&buf[..n]);
    }
    assert_eq!(got, b"two records: first, second");
    task.await.unwrap().unwrap();
}

/// A record cut in the middle (header announcing a body the peer never
/// sends) reports `UnexpectedEof` instead of a silent short read.
#[tokio::test]
async fn truncated_record_is_unexpected_eof() {
    let (mlkem, _) = mlkem_key();
    let harness = Harness::new(vec![mlkem], XorMode::Native, Rtt::One);
    let (client_side, server_side) = duplex(1 << 16);
    let (server, client) = tokio::join!(
        harness.server.handshake(server_side),
        harness.client.handshake(client_side)
    );
    let mut server = server.unwrap();
    let mut client = client.unwrap();

    server.write_all(b"whole").await.unwrap();
    server.flush().await.unwrap();
    let mut buf = [0u8; 16];
    let n = client.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"whole");

    // Raw bytes after the last good record: a valid header announcing a
    // 100-byte body, then only 10 bytes and EOF.
    let mut raw = server.into_inner();
    raw.write_all(&[23, 3, 3, 0, 100]).await.unwrap();
    raw.write_all(&[0u8; 10]).await.unwrap();
    raw.shutdown().await.unwrap();
    drop(raw);

    let err = client.read(&mut buf).await.unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
}

/// T331 T2: the "did this dial replay a ticket" fact must come from the
/// handshake, not from a cache look before it. Two dials race for one
/// single-use ticket; exactly one actually replays it.
#[tokio::test]
async fn concurrent_dials_report_the_actual_ticket_replay() {
    let (mlkem, _) = mlkem_key();
    let harness = Harness::new(vec![mlkem], XorMode::Native, Rtt::Zero);
    harness.exchange(b"seed").await;
    assert!(harness.client.has_cached_ticket(), "ticket cached");

    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    let mut tasks = Vec::new();
    for _ in 0..2 {
        let client = harness.client.clone();
        let server = Arc::clone(&harness.server);
        let barrier = Arc::clone(&barrier);
        tasks.push(tokio::spawn(async move {
            let (client_side, server_side) = duplex(1 << 20);
            let server_task =
                tokio::spawn(async move { server.handshake(server_side).await.map(|_| ()) });
            barrier.wait().await;
            let outcome = client.handshake_tracked(client_side).await;
            server_task.abort();
            outcome.map(|(stream, replayed)| {
                drop(stream);
                replayed
            })
        }));
    }
    let mut replayed = Vec::new();
    for task in tasks {
        replayed.push(task.await.expect("task").expect("handshake"));
    }
    replayed.sort_unstable();
    assert_eq!(
        replayed,
        vec![false, true],
        "exactly one dial replays the single-use ticket"
    );
}

/// T331 T3: a server that closes the connection instead of answering a
/// replayed ticket is a rejection, even when the failure is an I/O error
/// before the 16-byte server random rather than an AEAD failure.
#[tokio::test]
async fn tcp_close_before_the_first_record_is_a_typed_zero_rtt_rejection() {
    let (mlkem, _) = mlkem_key();
    let harness = Harness::new(vec![mlkem], XorMode::Native, Rtt::Zero);
    harness.exchange(b"seed").await;
    assert!(harness.client.has_cached_ticket(), "ticket cached");

    let (client_side, server_side) = duplex(1 << 20);
    // The peer vanishes without a single response byte.
    drop(server_side);
    let mut stream = harness
        .client
        .handshake(client_side)
        .await
        .expect("0-RTT hello is local");
    let mut buf = [0u8; 32];
    let error = stream
        .read(&mut buf)
        .await
        .expect_err("the peer closed before the first record");
    assert!(
        error
            .get_ref()
            .is_some_and(|inner| inner.downcast_ref::<ZeroRttRejected>().is_some()),
        "the first-record I/O failure must be the typed rejection: {error}"
    );
    assert!(
        !harness.client.has_cached_ticket(),
        "the rejected ticket is dropped"
    );
}

/// T331 T4: a late rejection of an old 0-RTT ticket must not clear the
/// fresh ticket a concurrent 1-RTT dial stored meanwhile (memory or disk).
#[tokio::test]
async fn late_zero_rtt_rejection_keeps_a_newer_ticket() {
    use super::ticket_store::{TicketStore, fingerprint};

    let path = temp_ticket_path("generation");
    let (mlkem, public) = mlkem_key();
    let server =
        Arc::new(ServerInstance::new(vec![mlkem], XorMode::Native, 600, "100-111-1111").unwrap());
    let client = ClientInstance::with_ticket_store(
        config(
            vec![public.clone()],
            XorMode::Native,
            Rtt::Zero,
            "100-111-1111",
        ),
        &path,
        Some("server.local"),
    )
    .expect("persistent client");
    let harness = Harness {
        client: client.clone(),
        server: Arc::clone(&server),
    };
    harness.exchange(b"seed").await;
    assert!(client.has_cached_ticket(), "ticket cached");

    // Dial A replays the cached ticket.
    let (a_client, a_server) = duplex(1 << 20);
    let server_a = Arc::clone(&server);
    let task_a = tokio::spawn(async move { server_a.handshake(a_server).await });
    let mut a = client.handshake(a_client).await.expect("0-RTT hello");

    // Dial B completes a full handshake and stores a fresh ticket.
    let (b_client, b_server) = duplex(1 << 20);
    let server_b = Arc::clone(&server);
    let task_b = tokio::spawn(async move { server_b.handshake(b_server).await.map(|_| ()) });
    let b = client
        .handshake_full(b_client)
        .await
        .expect("full handshake");
    drop(b);
    task_b.await.expect("task").expect("server");
    assert!(client.has_cached_ticket(), "fresh ticket stored by B");

    // A's first record fails late: its reset must only target its own entry.
    a.invalidate_ticket_for_test();
    assert!(
        client.has_cached_ticket(),
        "a stale rejection must not clear the newer ticket"
    );
    let fp = fingerprint(&[public], XorMode::Native, Some("server.local"));
    let store = TicketStore::new(path.clone());
    let deadline = Instant::now() + Duration::from_secs(5);
    while store.load(&fp).is_none() {
        assert!(
            Instant::now() < deadline,
            "B's ticket never reached the disk"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    // Give a queued (unconditional) removal time to run: with the
    // ticket-keyed removal it is a no-op, without it the entry is gone.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        store.load(&fp).is_some(),
        "the on-disk entry of the newer ticket survives"
    );
    task_a.abort();
    let _ = std::fs::remove_dir_all(path.parent().unwrap());
}

/// T331 T1: the handshake must not block on the ticket file. The cross-process
/// lock is held here, so an inline fsync would stall the dial; the write is
/// queued to the persist worker instead and lands once the lock is released.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn persistent_handshake_does_not_block_on_a_locked_ticket_file() {
    struct Flock(std::fs::File);
    impl Flock {
        fn acquire(path: &std::path::Path) -> Self {
            use std::os::fd::AsRawFd as _;
            let file = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(false)
                .open(path)
                .expect("lock file");
            // SAFETY: `file` owns the fd for the guard's lifetime.
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
            assert_eq!(rc, 0, "flock");
            Self(file)
        }
    }
    impl Drop for Flock {
        fn drop(&mut self) {
            use std::os::fd::AsRawFd as _;
            // SAFETY: the fd is still owned by `self.0`.
            unsafe { libc::flock(self.0.as_raw_fd(), libc::LOCK_UN) };
        }
    }

    let path = temp_ticket_path("async-io");
    let (mlkem, public) = mlkem_key();
    let server = Arc::new(ServerInstance::new(vec![mlkem], XorMode::Native, 600, "").unwrap());
    let client = ClientInstance::with_ticket_store(
        config(vec![public], XorMode::Native, Rtt::Zero, ""),
        &path,
        Some("server.local"),
    )
    .expect("persistent client");

    // First dial: the fresh ticket is queued for persistence while the lock
    // is held (the old inline `put` blocked inside flock).
    let lock = Flock::acquire(&path.with_file_name("tickets.bin.lock"));
    let harness = Harness {
        client: client.clone(),
        server: Arc::clone(&server),
    };
    let exchange = tokio::spawn(async move { harness.exchange(b"payload").await });
    let result = tokio::time::timeout(Duration::from_secs(5), exchange).await;
    drop(lock);
    result
        .expect("the handshake blocked on the ticket file lock")
        .expect("task");

    // Released lock: the queued ticket reaches the disk.
    let deadline = Instant::now() + Duration::from_secs(5);
    while !path.exists() {
        assert!(Instant::now() < deadline, "queued ticket was never written");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Second dial replays the ticket: taking it also queues the on-disk
    // removal, which must not block either.
    let lock = Flock::acquire(&path.with_file_name("tickets.bin.lock"));
    let harness = Harness {
        client: client.clone(),
        server: Arc::clone(&server),
    };
    let exchange = tokio::spawn(async move { harness.exchange(b"replay").await });
    let result = tokio::time::timeout(Duration::from_secs(5), exchange).await;
    drop(lock);
    result
        .expect("the replay blocked on the ticket file lock")
        .expect("task");
    let deadline = Instant::now() + Duration::from_secs(5);
    while path.exists() {
        assert!(Instant::now() < deadline, "consumed ticket stayed on disk");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let _ = std::fs::remove_dir_all(path.parent().unwrap());
}

// ---- T514: stress/fuzz of the record layer and the ticket cache -----------

/// Deterministic xorshift for the hostile streams.
struct Fuzz514(u64);

impl Fuzz514 {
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

/// After a valid handshake the peer turns hostile: random bytes, plausible
/// TLS record headers with wild lengths, and truncated bodies. The record
/// layer must answer with a typed error or EOF, never a panic or a hang, and
/// its fixed read buffer bounds the memory.
#[tokio::test]
async fn hostile_peer_bytes_after_handshake_never_panic() {
    for seed in 0..20u64 {
        let (mlkem, _) = mlkem_key();
        let harness = Harness::new(vec![mlkem], XorMode::Native, Rtt::One);
        let (client_side, server_side) = duplex(1 << 20);
        let server = Arc::clone(&harness.server);
        let mut fuzz = Fuzz514::new(seed * 7 + 3);
        let task = tokio::spawn(async move {
            let stream = server
                .handshake(server_side)
                .await
                .expect("server handshake");
            let mut raw = stream.into_inner();
            let mut junk = Vec::new();
            for _ in 0..1 + fuzz.below(6) {
                match fuzz.below(4) {
                    0 => junk.extend({
                        let n = fuzz.below(64);
                        fuzz.bytes(n)
                    }),
                    1 => {
                        // TLS-looking header with a wild body length.
                        let len = [0u16, 1, 16, 17, 16640, 65535][fuzz.below(6)];
                        junk.extend_from_slice(&[23, 3, 3, (len >> 8) as u8, len as u8]);
                        junk.extend({
                            let n = fuzz.below(64);
                            fuzz.bytes(n)
                        });
                    }
                    2 => junk.extend(std::iter::repeat_n(fuzz.next() as u8, fuzz.below(1024))),
                    _ => {
                        let n = fuzz.below(100);
                        junk.extend(fuzz.bytes(n));
                    }
                }
            }
            // Write in small pieces with yields, so the parser resumes from
            // Header/Body states across polls instead of seeing the whole
            // hostile stream at once.
            let mut rest = &junk[..];
            while !rest.is_empty() {
                let take = (1 + fuzz.below(61)).min(rest.len());
                let (piece, tail) = rest.split_at(take);
                if tokio::io::AsyncWriteExt::write_all(&mut raw, piece)
                    .await
                    .is_err()
                {
                    break;
                }
                tokio::task::yield_now().await;
                rest = tail;
            }
            drop(raw);
        });
        let mut client = harness
            .client
            .handshake(client_side)
            .await
            .expect("client handshake");
        let outcome = tokio::time::timeout(Duration::from_secs(10), async {
            let mut buf = [0u8; 4096];
            loop {
                match client.read(&mut buf).await {
                    Ok(0) | Err(_) => return,
                    Ok(_) => {}
                }
            }
        })
        .await;
        assert!(outcome.is_ok(), "seed {seed}: hostile peer hung the reader");
        task.await.expect("hostile server task");
    }
}

/// Sixteen dials race for one single-use 0-RTT ticket: exactly one operation
/// wins the cache entry. (`invalidate_ticket` is the public half of the same
/// write-locked take-or-invalidate the replay path uses; a completed full
/// handshake stores a *new* ticket, so counting `replayed` flags over a long
/// race would count distinct tickets instead.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_ticket_is_handed_to_exactly_one_of_many_concurrent_dials() {
    let (mlkem, _) = mlkem_key();
    let harness = Harness::new(vec![mlkem], XorMode::Native, Rtt::Zero);
    harness.exchange(b"seed").await;
    assert!(harness.client.has_cached_ticket(), "ticket cached");

    let barrier = Arc::new(tokio::sync::Barrier::new(16));
    let mut tasks = Vec::new();
    for _ in 0..16 {
        let client = harness.client.clone();
        let barrier = Arc::clone(&barrier);
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            client.invalidate_ticket()
        }));
    }
    let mut taken = 0;
    for task in tasks {
        taken += usize::from(task.await.expect("task"));
    }
    assert_eq!(
        taken, 1,
        "the single-use ticket was handed out {taken} times"
    );
    assert!(
        !harness.client.has_cached_ticket(),
        "the taken ticket is consumed"
    );
}

/// Bulk bidirectional transfer through the record layer with split halves:
/// the writer keeps sending while the reader consumes the echo, so the
/// record layer's read-path drain and its waker bookkeeping run under real
/// backpressure for the whole payload.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "load: SVWIN_STRESS_MIB through the VLESS encryption record layer"]
async fn encrypted_stream_bulk_echo_under_backpressure() {
    let mib = std::env::var("SVWIN_STRESS_MIB")
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(16);
    let (mlkem, _) = mlkem_key();
    let harness = Harness::new(vec![mlkem], XorMode::Native, Rtt::One);
    let (client_side, server_side) = duplex(64 * 1024);
    let server = Arc::clone(&harness.server);
    let task = tokio::spawn(async move {
        let mut stream = server.handshake(server_side).await?;
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            let n = stream.read(&mut buf).await?;
            if n == 0 {
                return Ok::<_, EncryptionError>(());
            }
            stream.write_all(&buf[..n]).await?;
            stream.flush().await?;
        }
    });
    let stream = harness
        .client
        .handshake(client_side)
        .await
        .expect("client handshake");
    let (mut read_half, mut write_half) = tokio::io::split(stream);
    let total = mib * 1024 * 1024;
    let payload = (0..total)
        .map(|index| (index % 251) as u8)
        .collect::<Vec<u8>>();
    let expected = payload.clone();
    let mut write_fuzz = Fuzz514::new(0x5151);
    let mut read_fuzz = Fuzz514::new(0x5152);
    let writer = tokio::spawn(async move {
        let mut rest = &payload[..];
        while !rest.is_empty() {
            let take = (1 + write_fuzz.below(16 * 1024)).min(rest.len());
            let (chunk, tail) = rest.split_at(take);
            tokio::io::AsyncWriteExt::write_all(&mut write_half, chunk)
                .await
                .expect("write");
            rest = tail;
        }
        tokio::io::AsyncWriteExt::flush(&mut write_half)
            .await
            .expect("flush");
    });
    let mut got = Vec::with_capacity(total);
    let mut buf = vec![0u8; 32 * 1024];
    while got.len() < total {
        let want = (1 + read_fuzz.below(buf.len())).min(total - got.len());
        let read = tokio::io::AsyncReadExt::read(&mut read_half, &mut buf[..want])
            .await
            .expect("read");
        assert!(read > 0, "ended after {} of {total}", got.len());
        got.extend_from_slice(&buf[..read]);
    }
    writer.await.expect("writer task");
    assert_eq!(got, expected, "record layer changed bytes");
    task.abort();
}

/// Malformed key material and padding schedules are rejected, never a panic:
/// every length the config can carry is checked at the boundary.
#[test]
fn hostile_encryption_config_material_is_rejected() {
    for len in [0usize, 1, 16, 31, 33, 64, 1183, 1185, 4096, 1 << 20] {
        let result =
            EncryptionConfig::from_parts(vec![vec![7u8; len]], XorMode::Native, Rtt::One, "");
        assert!(result.is_err(), "key of {len} bytes accepted");
    }
    // Two keys where only relay positions matter: still length-checked.
    assert!(
        EncryptionConfig::from_parts(
            vec![vec![1u8; 32], vec![2u8; 33]],
            XorMode::Native,
            Rtt::One,
            ""
        )
        .is_err()
    );
    // Padding schedules with wild numbers never panic (error or accepted).
    for padding in [
        "",
        ".",
        "..",
        "-",
        "100--",
        "0-0-0",
        "18446744073709551616-1-2",
        "100-35-35.-1-0-0",
        "100-35-35.0-0-0.0-0-0",
    ] {
        let _ =
            EncryptionConfig::from_parts(vec![vec![7u8; 32]], XorMode::Native, Rtt::One, padding);
    }
    // The canonical valid shapes still pass.
    let (_, public) = mlkem_key();
    assert!(EncryptionConfig::from_parts(vec![public], XorMode::Native, Rtt::One, "").is_ok());
}
