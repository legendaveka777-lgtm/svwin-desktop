//! Unit tests for the Mux.Cool layer: frame layout, stream life cycle,
//! pooling and XUDP, driven by an in-memory fake mux server.

use std::future::Future;
use std::net::Ipv4Addr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use svwin_proto::config::{MuxConfig, Udp443Policy};
use svwin_proto::vless::VlessAddress;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream};
use tokio::sync::mpsc;
use tokio::task::JoinSet;

use super::writer::encode_frame;
use super::*;

fn tcp_target() -> Target {
    Target {
        address: VlessAddress::Ipv4(Ipv4Addr::LOCALHOST),
        port: 8080,
    }
}

fn udp_target() -> Target {
    Target {
        address: VlessAddress::Ipv4(Ipv4Addr::LOCALHOST),
        port: 5353,
    }
}

fn udp_443_target() -> Target {
    Target {
        address: VlessAddress::Ipv4(Ipv4Addr::LOCALHOST),
        port: 443,
    }
}

type ServerFn = Arc<dyn Fn(DuplexStream) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;

/// Mux carrier backed by an in-memory duplex pipe and a fake server task.
struct TestCarrier {
    opens: Arc<AtomicUsize>,
    capacity: usize,
    server: ServerFn,
}

impl TestCarrier {
    fn new<F, Fut>(server: F) -> Arc<Self>
    where
        F: Fn(DuplexStream) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        Self::with_capacity(256 * 1024, server)
    }

    /// Same, with an explicit physical pipe capacity so a test can make the
    /// wire buffer smaller than the mux receive window.
    fn with_capacity<F, Fut>(capacity: usize, server: F) -> Arc<Self>
    where
        F: Fn(DuplexStream) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        Arc::new(Self {
            opens: Arc::new(AtomicUsize::new(0)),
            capacity,
            server: Arc::new(move |stream| Box::pin(server(stream))),
        })
    }

    fn opens(&self) -> usize {
        self.opens.load(Ordering::SeqCst)
    }
}

impl MuxCarrier for TestCarrier {
    fn open_carrier(
        &self,
    ) -> Pin<Box<dyn Future<Output = Result<BoxedStream, OutboundError>> + Send + '_>> {
        self.opens.fetch_add(1, Ordering::SeqCst);
        let server = Arc::clone(&self.server);
        let capacity = self.capacity;
        Box::pin(async move {
            let (client, server_half) = tokio::io::duplex(capacity);
            tokio::spawn(server(server_half));
            Ok(Box::new(client) as BoxedStream)
        })
    }
}

/// Reads one frame and returns its payload (empty for metadata-only frames).
async fn next_frame<S: AsyncRead + Unpin>(server: &mut S) -> Option<(FrameMeta, Bytes)> {
    let meta = read_meta(server).await.ok()?;
    let payload = if meta.option & OPTION_DATA != 0 {
        read_payload(server).await.ok()?
    } else {
        Bytes::new()
    };
    Some((meta, payload))
}

async fn write_frame<S: AsyncWrite + Unpin>(
    server: &mut S,
    id: u16,
    status: u8,
    target: Option<&FrameTarget>,
    payload: &[u8],
) -> std::io::Result<()> {
    let mut out = BytesMut::new();
    encode_frame(
        &mut out,
        id,
        status,
        if payload.is_empty() { 0 } else { OPTION_DATA },
        target,
        payload,
    )
    .expect("encode frame");
    server.write_all(&out).await
}

/// Echoes every stream payload and acknowledges End frames.
///
/// Generic over the carrier so loopback tests can run it over a decrypted
/// VMess stream or a plain Trojan connection, not only a duplex pipe.
pub(crate) async fn serve_echo<S: AsyncRead + AsyncWrite + Unpin>(mut server: S) {
    while let Some((meta, payload)) = next_frame(&mut server).await {
        match meta.status {
            STATUS_NEW | STATUS_KEEP => {
                if !payload.is_empty()
                    && write_frame(&mut server, meta.session_id, STATUS_KEEP, None, &payload)
                        .await
                        .is_err()
                {
                    return;
                }
            }
            STATUS_END => {
                let _ = write_frame(&mut server, meta.session_id, STATUS_END, None, &[]).await;
            }
            _ => {}
        }
    }
}

#[tokio::test]
async fn new_tcp_frame_matches_xray_layout() {
    let target = FrameTarget {
        address: VlessAddress::Ipv4(Ipv4Addr::LOCALHOST),
        port: 443,
        network: NETWORK_TCP,
        global_id: None,
    };
    let mut out = BytesMut::new();
    encode_frame(&mut out, 1, STATUS_NEW, 0, Some(&target), &[]).expect("encode");
    #[rustfmt::skip]
    let expected: &[u8] = &[
        0, 12,                    // metadata length
        0, 1,                     // session id
        1, 0,                     // New, no option
        1,                        // TCP
        0x01, 0xbb,               // port 443, before the address
        1, 127, 0, 0, 1,           // IPv4
    ];
    assert_eq!(&out[..], expected);
}

#[tokio::test]
async fn data_frame_matches_xray_layout() {
    let mut out = BytesMut::new();
    encode_frame(&mut out, 1, STATUS_KEEP, OPTION_DATA, None, b"hi").expect("encode");
    let expected: &[u8] = &[
        0, 4, // metadata length
        0, 1, // session id
        2, 1, // Keep, Data
        0, 2, b'h', b'i', // payload length and bytes
    ];
    assert_eq!(&out[..], expected);
}

#[tokio::test]
async fn new_udp_frame_appends_the_global_id_after_the_address() {
    let target = FrameTarget {
        address: VlessAddress::Domain("example.com".into()),
        port: 53,
        network: NETWORK_UDP,
        global_id: Some([1, 2, 3, 4, 5, 6, 7, 8]),
    };
    let mut out = BytesMut::new();
    encode_frame(&mut out, 7, STATUS_NEW, OPTION_DATA, Some(&target), b"xy").expect("encode");
    let expected: &[u8] = &[
        0, 28, // metadata length
        0, 7, // session id
        1, 1, // New, Data
        2, // UDP
        0, 53, // port
        2, 11, b'e', b'x', b'a', b'm', b'p', b'l', b'e', b'.', b'c', b'o', b'm', // domain
        1, 2, 3, 4, 5, 6, 7, 8, // global id
        0, 2, b'x', b'y', // payload
    ];
    assert_eq!(&out[..], expected);
}

#[tokio::test]
async fn read_meta_parses_the_header_and_rejects_bad_input() {
    let frame: &[u8] = &[0, 4, 0, 9, 2, 1];
    let mut reader = frame;
    let meta = read_meta(&mut reader).await.expect("valid metadata");
    assert_eq!(meta.session_id, 9);
    assert_eq!(meta.status, STATUS_KEEP);
    assert_eq!(meta.option, OPTION_DATA);

    // More metadata than Xray's 512-byte limit.
    let oversized: &[u8] = &[0x02, 0x01];
    let mut reader = oversized;
    assert!(read_meta(&mut reader).await.is_err());

    // Shorter than the 4-byte session header.
    let short: &[u8] = &[0, 2, 0, 1];
    let mut reader = short;
    assert!(read_meta(&mut reader).await.is_err());

    // Unknown session status.
    let unknown: &[u8] = &[0, 4, 0, 1, 9, 0];
    let mut reader = unknown;
    assert!(read_meta(&mut reader).await.is_err());
}

#[test]
fn parse_frame_handles_partial_boundary_and_hostile_lengths() {
    // Complete data frame: meta_len | meta | data_len | payload.
    let frame: &[u8] = &[0, 4, 0, 9, 2, 1, 0, 3, b'a', b'b', b'c'];
    let parsed = parse_frame(frame).expect("valid frame").expect("complete");
    assert_eq!(parsed.meta.session_id, 9);
    assert_eq!(parsed.meta.status, STATUS_KEEP);
    assert_eq!(parsed.total_len, frame.len());
    assert_eq!(&frame[parsed.payload.expect("payload")], b"abc");

    // Every strict prefix is "need more bytes", never an error or panic.
    for len in 0..frame.len() {
        assert!(
            parse_frame(&frame[..len]).expect("prefix parses").is_none(),
            "prefix of {len} bytes must be incomplete"
        );
    }

    // A payload length claiming the u16 maximum with almost no bytes
    // present waits for more input instead of allocating or failing.
    let hostile: &[u8] = &[0, 4, 0, 9, 2, 1, 0xff, 0xff, b'x'];
    assert!(parse_frame(hostile).expect("hostile parses").is_none());

    // Metadata at exactly the 512-byte limit parses (with and without data).
    let mut max_meta = vec![0u8; 512];
    max_meta[1] = 7; // session 7
    max_meta[2] = STATUS_KEEP;
    max_meta[3] = OPTION_DATA;
    let mut buf = vec![0x02, 0x00];
    buf.extend_from_slice(&max_meta);
    buf.extend_from_slice(&[0, 2, b'h', b'i']);
    let parsed = parse_frame(&buf).expect("512-byte meta").expect("complete");
    assert_eq!(parsed.total_len, buf.len());
    assert_eq!(&buf[parsed.payload.expect("payload")], b"hi");

    // Over the limit, under the session header, and unknown status are
    // rejected from the length/header bytes alone.
    assert!(parse_frame(&[0x02, 0x01]).is_err(), "513-byte metadata");
    assert!(parse_frame(&[0, 3, 0, 1, 2]).is_err(), "3-byte metadata");
    assert!(parse_frame(&[0, 4, 0, 1, 9, 0]).is_err(), "unknown status");

    // End never carries a payload on this path, even with the Data option
    // set: the bytes after it belong to the next frame (legacy behaviour).
    let end: &[u8] = &[0, 4, 0, 3, 3, OPTION_DATA];
    let parsed = parse_frame(end).expect("end").expect("complete");
    assert_eq!(parsed.total_len, 6);
    assert!(parsed.payload.is_none());
}

/// VLESS+Vision: the mux server allows only UDP, so TCP streams bypass the
/// carrier while UDP keeps multiplexing (XUDP is the only UDP on Vision).
#[tokio::test]
async fn tcp_fallback_bypasses_mux_while_udp_stays_multiplexed() {
    struct CountingDirect(Arc<AtomicUsize>);

    impl Outbound for CountingDirect {
        fn connect<'a>(
            &'a self,
            _target: Target,
        ) -> Pin<Box<dyn Future<Output = Result<BoxedStream, OutboundError>> + Send + 'a>> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Box::pin(async {
                let (client, _server) = tokio::io::duplex(1024);
                Ok(Box::new(client) as BoxedStream)
            })
        }
    }

    let carrier = TestCarrier::new(serve_echo);
    let direct = Arc::new(AtomicUsize::new(0));
    let outbound = MuxOutbound::new(
        Arc::clone(&carrier) as Arc<dyn MuxCarrier>,
        MuxOptions::default(),
    )
    .with_tcp_fallback(Arc::new(CountingDirect(Arc::clone(&direct))));

    let stream = outbound.connect(tcp_target()).await.expect("direct stream");
    drop(stream);
    assert_eq!(direct.load(Ordering::SeqCst), 1, "TCP goes direct");
    assert_eq!(carrier.opens(), 0, "TCP must not open a mux carrier");

    let mut udp = outbound.open_udp(udp_target()).await.expect("xudp session");
    udp.send(b"ping").await.expect("send datagram");
    assert_eq!(udp.recv().await.expect("recv datagram"), &b"ping"[..]);
    assert_eq!(carrier.opens(), 1, "UDP still rides the mux pool");
}

#[tokio::test]
async fn stream_round_trip_shares_one_connection() {
    let carrier = TestCarrier::new(serve_echo);
    let outbound = MuxOutbound::new(
        Arc::clone(&carrier) as Arc<dyn MuxCarrier>,
        MuxOptions::default(),
    );

    let mut first = outbound.connect(tcp_target()).await.expect("first stream");
    let mut second = outbound.connect(tcp_target()).await.expect("second stream");
    first.write_all(b"hello").await.expect("write first");
    second.write_all(b"world").await.expect("write second");
    let mut echoed = [0u8; 5];
    first.read_exact(&mut echoed).await.expect("read first");
    assert_eq!(&echoed, b"hello");
    second.read_exact(&mut echoed).await.expect("read second");
    assert_eq!(&echoed, b"world");
    first.shutdown().await.expect("shutdown first");
    second.shutdown().await.expect("shutdown second");
    assert_eq!(carrier.opens(), 1, "both streams share one connection");
}

/// T225: a network-change rebind closes the pooled carrier at once
/// (its streams fail fast instead of hanging on the dead path) and the
/// next flow dials a fresh carrier.
#[tokio::test]
async fn rebind_closes_pooled_carriers_and_redials() {
    let carrier = TestCarrier::new(serve_echo);
    let outbound = MuxOutbound::new(
        Arc::clone(&carrier) as Arc<dyn MuxCarrier>,
        MuxOptions::default(),
    );
    let mut stream = outbound.connect(tcp_target()).await.expect("first stream");
    stream.write_all(b"hello").await.expect("write");
    let mut echoed = [0u8; 5];
    stream.read_exact(&mut echoed).await.expect("echo");
    assert_eq!(&echoed, b"hello");
    assert_eq!(carrier.opens(), 1);

    let stats = outbound.rebind();
    assert_eq!(
        stats.tunnels_dropped, 1,
        "one pooled TCP carrier: {stats:?}"
    );
    assert_eq!(stats.pools_cleared, 2, "tcp + udp pools: {stats:?}");

    // The old stream fails fast instead of blackholing.
    let mut byte = [0u8; 1];
    let read = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut byte)).await;
    assert!(
        matches!(read, Ok(Err(_)) | Ok(Ok(0))),
        "old stream must end promptly after rebind, got {read:?}"
    );
    drop(stream);

    let mut fresh = outbound.connect(tcp_target()).await.expect("fresh stream");
    fresh.write_all(b"world").await.expect("write fresh");
    let mut echoed = [0u8; 5];
    fresh.read_exact(&mut echoed).await.expect("echo fresh");
    assert_eq!(&echoed, b"world");
    assert_eq!(carrier.opens(), 2, "a fresh carrier was dialed");
}

#[tokio::test]
async fn large_write_is_split_into_frames_and_reassembled() {
    let carrier = TestCarrier::new(serve_echo);
    let outbound = MuxOutbound::new(
        Arc::clone(&carrier) as Arc<dyn MuxCarrier>,
        MuxOptions::default(),
    );
    let stream = outbound.connect(tcp_target()).await.expect("stream");
    let payload: Vec<u8> = (0..40 * 1024u32).map(|index| (index % 251) as u8).collect();
    let expected = payload.clone();
    let (mut reader, mut writer_half) = tokio::io::split(stream);
    let writer = tokio::spawn(async move {
        writer_half
            .write_all(&payload)
            .await
            .expect("write payload");
        writer_half.flush().await.expect("flush");
        std::future::pending::<()>().await;
    });
    let mut echoed = vec![0u8; expected.len()];
    reader.read_exact(&mut echoed).await.expect("read echo");
    assert_eq!(echoed, expected);
    writer.abort();
}

#[tokio::test]
async fn read_before_write_sends_new_and_gets_the_server_greeting() {
    let carrier = TestCarrier::new(|mut server| async move {
        let (meta, _) = next_frame(&mut server).await.expect("New frame");
        assert_eq!(meta.status, STATUS_NEW);
        assert_eq!(meta.option & OPTION_DATA, 0);
        write_frame(&mut server, meta.session_id, STATUS_KEEP, None, b"hi")
            .await
            .expect("greeting");
        // Keep the physical connection open.
        std::future::pending::<()>().await;
    });
    let outbound = MuxOutbound::new(carrier as Arc<dyn MuxCarrier>, MuxOptions::default());
    let mut stream = outbound.connect(tcp_target()).await.expect("stream");
    let mut greeting = [0u8; 2];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut greeting))
        .await
        .expect("read must not deadlock before the first write")
        .expect("greeting");
    assert_eq!(&greeting, b"hi");
}

#[tokio::test]
async fn server_end_is_eof_and_writes_fail_afterwards() {
    let carrier = TestCarrier::new(|mut server| async move {
        let (meta, _) = next_frame(&mut server).await.expect("New frame");
        write_frame(&mut server, meta.session_id, STATUS_KEEP, None, b"bye")
            .await
            .expect("data");
        write_frame(&mut server, meta.session_id, STATUS_END, None, &[])
            .await
            .expect("end");
        std::future::pending::<()>().await;
    });
    let outbound = MuxOutbound::new(carrier as Arc<dyn MuxCarrier>, MuxOptions::default());
    let mut stream = outbound.connect(tcp_target()).await.expect("stream");
    stream.write_all(b"go").await.expect("write");
    let mut received = Vec::new();
    stream
        .read_to_end(&mut received)
        .await
        .expect("read to end");
    assert_eq!(received, b"bye");
    assert!(
        stream.write_all(b"more").await.is_err(),
        "a closed stream must reject writes"
    );
}

#[tokio::test]
async fn keep_alive_and_unknown_sessions_do_not_disturb_live_streams() {
    let carrier = TestCarrier::new(|mut server| async move {
        let (meta, _) = next_frame(&mut server).await.expect("New frame");
        // A keepalive and data for a session that was never opened.
        write_frame(&mut server, meta.session_id, STATUS_KEEPALIVE, None, &[])
            .await
            .expect("keepalive");
        write_frame(&mut server, 999, STATUS_KEEP, None, b"junk")
            .await
            .expect("unknown session");
        write_frame(&mut server, meta.session_id, STATUS_KEEP, None, b"ok")
            .await
            .expect("data");
        std::future::pending::<()>().await;
    });
    let outbound = MuxOutbound::new(carrier as Arc<dyn MuxCarrier>, MuxOptions::default());
    let mut stream = outbound.connect(tcp_target()).await.expect("stream");
    stream.write_all(b"go").await.expect("write");
    let mut echoed = [0u8; 2];
    stream.read_exact(&mut echoed).await.expect("read");
    assert_eq!(&echoed, b"ok");
}

#[tokio::test]
async fn concurrency_limits_streams_per_connection() {
    let carrier = TestCarrier::new(|mut server| async move {
        let mut sink = [0u8; 1024];
        while let Ok(read) = server.read(&mut sink).await {
            if read == 0 {
                return;
            }
        }
    });
    let options = MuxOptions {
        concurrency: 2,
        ..MuxOptions::default()
    };
    let outbound = MuxOutbound::new(Arc::clone(&carrier) as Arc<dyn MuxCarrier>, options);
    let mut streams = Vec::new();
    for _ in 0..5 {
        streams.push(outbound.connect(tcp_target()).await.expect("stream"));
    }
    assert_eq!(
        carrier.opens(),
        3,
        "5 streams at 2 per connection = 3 dials"
    );
}

#[tokio::test]
async fn idle_connection_is_closed() {
    let (closed_tx, mut closed_rx) = mpsc::channel(1);
    let carrier = TestCarrier::new(move |mut server| {
        let closed_tx = closed_tx.clone();
        async move {
            let mut sink = [0u8; 256];
            loop {
                match server.read(&mut sink).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
            let _ = closed_tx.send(()).await;
        }
    });
    let options = MuxOptions {
        idle_timeout: Duration::from_millis(50),
        ..MuxOptions::default()
    };
    let outbound = MuxOutbound::new(carrier as Arc<dyn MuxCarrier>, options);
    let stream = outbound.connect(tcp_target()).await.expect("stream");
    drop(stream);
    tokio::time::timeout(Duration::from_secs(5), closed_rx.recv())
        .await
        .expect("the idle connection must close")
        .expect("server saw the close");
}

#[tokio::test]
async fn xudp_round_trip_carries_datagrams() {
    let carrier = TestCarrier::new(|mut server| async move {
        let mut seen_new = false;
        while let Some((meta, payload)) = next_frame(&mut server).await {
            if meta.status == STATUS_NEW {
                seen_new = true;
            } else {
                assert!(seen_new, "Keep before New");
            }
            let target = FrameTarget {
                address: VlessAddress::Ipv4(Ipv4Addr::LOCALHOST),
                port: 5353,
                network: NETWORK_UDP,
                global_id: None,
            };
            write_frame(
                &mut server,
                meta.session_id,
                STATUS_KEEP,
                Some(&target),
                &payload,
            )
            .await
            .expect("echo datagram");
        }
    });
    let outbound = MuxOutbound::new(carrier as Arc<dyn MuxCarrier>, MuxOptions::default());
    let mut udp = outbound.open_udp(udp_target()).await.expect("udp session");
    udp.send(b"one").await.expect("send one");
    assert_eq!(udp.recv().await.expect("recv one"), &b"one"[..]);
    udp.send(b"two").await.expect("send two");
    assert_eq!(udp.recv().await.expect("recv two"), &b"two"[..]);
}

/// T189: `send_batch` must land on the wire byte-identical to single sends:
/// first frame `New` with the target, the rest `Keep`, payloads in order —
/// including an empty datagram and a near-MTU one. An oversize datagram in
/// the batch fails the whole burst before anything is written.
#[tokio::test]
async fn xudp_send_batch_preserves_order_and_framing() {
    use std::sync::Mutex;
    use std::time::Instant;
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen_server = Arc::clone(&seen);
    let carrier = TestCarrier::new(move |mut server| {
        let seen_server = Arc::clone(&seen_server);
        async move {
            while let Some((meta, payload)) = next_frame(&mut server).await {
                seen_server
                    .lock()
                    .expect("seen")
                    .push((meta.status, payload));
            }
        }
    });
    let outbound = MuxOutbound::new(carrier as Arc<dyn MuxCarrier>, MuxOptions::default());
    let mut udp = outbound.open_udp(udp_target()).await.expect("udp session");

    let big = Bytes::from(vec![b'x'; 1400]);
    let batch = vec![
        Bytes::from_static(b"first"),
        Bytes::new(),
        big.clone(),
        Bytes::from_static(b"last"),
    ];
    udp.send_batch(&batch).await.expect("send_batch");
    udp.send_batch(&[]).await.expect("empty batch is a no-op");

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if seen.lock().expect("seen").len() == batch.len() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "server did not receive the burst"
        );
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    {
        let seen = seen.lock().expect("seen");
        assert_eq!(seen[0].0, STATUS_NEW);
        assert!(seen[1..].iter().all(|(status, _)| *status == STATUS_KEEP));
        let payloads: Vec<&Bytes> = seen.iter().map(|(_, payload)| payload).collect();
        assert_eq!(payloads, batch.iter().collect::<Vec<_>>());
    }

    let oversize = vec![Bytes::from_static(b"ok"), Bytes::from(vec![0u8; 65_536])];
    udp.send_batch(&oversize)
        .await
        .expect_err("oversize datagram must fail the batch");
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        seen.lock().expect("seen").len(),
        batch.len(),
        "a rejected batch must not write a partial burst"
    );
}

/// The priority writer is still a mux writer: XUDP datagram boundaries and
/// order survive it (the class only reorders sessions, never frames).
#[tokio::test]
async fn xudp_batch_keeps_framing_under_priority_scheduler() {
    use std::sync::Mutex;
    use std::time::Instant;
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen_server = Arc::clone(&seen);
    let carrier = TestCarrier::new(move |mut server| {
        let seen_server = Arc::clone(&seen_server);
        async move {
            while let Some((meta, payload)) = next_frame(&mut server).await {
                seen_server
                    .lock()
                    .expect("seen")
                    .push((meta.status, payload));
            }
        }
    });
    let outbound = MuxOutbound::new(
        carrier as Arc<dyn MuxCarrier>,
        MuxOptions {
            scheduler: crate::mux::scheduler::MuxScheduler::Priority,
            ..MuxOptions::default()
        },
    );
    let mut udp = outbound.open_udp(udp_target()).await.expect("udp session");
    let batch = vec![
        Bytes::from_static(b"first"),
        Bytes::new(),
        Bytes::from(vec![b'x'; 1400]),
        Bytes::from_static(b"last"),
    ];
    udp.send_batch(&batch).await.expect("send_batch");

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if seen.lock().expect("seen").len() == batch.len() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "server did not receive the burst"
        );
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    let seen = seen.lock().expect("seen");
    assert_eq!(seen[0].0, STATUS_NEW);
    assert!(seen[1..].iter().all(|(status, _)| *status == STATUS_KEEP));
    let payloads: Vec<&Bytes> = seen.iter().map(|(_, payload)| payload).collect();
    assert_eq!(payloads, batch.iter().collect::<Vec<_>>());
}

/// XUDP splits into halves like VLESS UDP (T290): send and receive run
/// independently, the husk reports a split session, and the receive half
/// closes the mux session (one `End`) when it ends.
#[tokio::test]
async fn xudp_split_halves_send_and_receive_independently() {
    use std::sync::Mutex;
    use std::sync::atomic::AtomicUsize;
    let seen = Arc::new(Mutex::new(Vec::new()));
    let ended = Arc::new(AtomicUsize::new(0));
    let seen_server = Arc::clone(&seen);
    let ended_server = Arc::clone(&ended);
    let carrier = TestCarrier::new(move |mut server| {
        let seen_server = Arc::clone(&seen_server);
        let ended_server = Arc::clone(&ended_server);
        async move {
            while let Some((meta, payload)) = next_frame(&mut server).await {
                if meta.status == STATUS_END {
                    ended_server.fetch_add(1, Ordering::SeqCst);
                    continue;
                }
                seen_server.lock().expect("seen").push(payload.clone());
                let target = FrameTarget {
                    address: VlessAddress::Ipv4(Ipv4Addr::LOCALHOST),
                    port: 5353,
                    network: NETWORK_UDP,
                    global_id: None,
                };
                write_frame(
                    &mut server,
                    meta.session_id,
                    STATUS_KEEP,
                    Some(&target),
                    &payload,
                )
                .await
                .expect("echo datagram");
            }
        }
    });
    let outbound = MuxOutbound::new(carrier as Arc<dyn MuxCarrier>, MuxOptions::default());
    let mut udp = outbound.open_udp(udp_target()).await.expect("udp session");
    udp.send(b"warm").await.expect("warm datagram");
    assert_eq!(udp.recv().await.expect("warm echo"), &b"warm"[..]);

    let (mut send, mut recv) = udp.take_halves().expect("XUDP splits");
    assert!(udp.take_halves().is_none(), "halves are taken once");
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
    // Joined: the write half sends while the read half waits for the echoes,
    // which is only possible when both run independently.
    let (sent, received) = tokio::join!(writer, reader);
    assert_eq!(sent, received);
    assert!(udp.send(b"x").await.is_err(), "the husk has no stream");
    assert!(udp.recv().await.is_err(), "the husk has no deliveries");
    // Dropping the receive half unregisters the session and sends one End.
    tokio::time::timeout(Duration::from_secs(5), async {
        while ended.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("the receive half must close the mux session");
    assert_eq!(ended.load(Ordering::SeqCst), 1, "exactly one End");
}

/// Native UDP session that echoes the last datagram, for the `skip` path.
struct EchoUdpSession {
    last: Bytes,
}

impl UdpSession for EchoUdpSession {
    fn send<'a>(
        &'a mut self,
        payload: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<(), OutboundError>> + Send + 'a>> {
        self.last = Bytes::copy_from_slice(payload);
        Box::pin(async { Ok(()) })
    }

    fn recv(&mut self) -> Pin<Box<dyn Future<Output = Result<Bytes, OutboundError>> + Send + '_>> {
        let last = std::mem::take(&mut self.last);
        Box::pin(async move { Ok(last) })
    }
}

/// Carrier whose native UDP path works and whose mux path must not be used.
struct NativeCarrier {
    native_opens: Arc<AtomicUsize>,
}

impl MuxCarrier for NativeCarrier {
    fn open_carrier(
        &self,
    ) -> Pin<Box<dyn Future<Output = Result<BoxedStream, OutboundError>> + Send + '_>> {
        panic!("the mux path must not be used when native UDP is available");
    }

    fn open_native_udp<'a>(&'a self, _target: Target) -> OpenUdpFuture<'a> {
        self.native_opens.fetch_add(1, Ordering::SeqCst);
        Box::pin(async {
            Ok(Box::new(EchoUdpSession { last: Bytes::new() }) as Box<dyn UdpSession>)
        })
    }
}

#[tokio::test]
async fn udp443_reject_blocks_only_port_443() {
    let carrier = TestCarrier::new(serve_echo);
    let outbound = MuxOutbound::new(
        Arc::clone(&carrier) as Arc<dyn MuxCarrier>,
        MuxOptions {
            udp443: Udp443Policy::Reject,
            ..MuxOptions::default()
        },
    );
    let error = outbound
        .open_udp(udp_443_target())
        .await
        .err()
        .expect("UDP/443 must be rejected");
    assert!(matches!(error, OutboundError::Blocked));
    assert_eq!(carrier.opens(), 0, "reject opens no mux connection");

    let mut udp = outbound
        .open_udp(udp_target())
        .await
        .expect("other UDP port");
    udp.send(b"ok").await.expect("send");
    assert_eq!(udp.recv().await.expect("recv"), &b"ok"[..]);
}

#[tokio::test]
async fn udp443_allow_uses_xudp() {
    let carrier = TestCarrier::new(serve_echo);
    let outbound = MuxOutbound::new(
        Arc::clone(&carrier) as Arc<dyn MuxCarrier>,
        MuxOptions {
            udp443: Udp443Policy::Allow,
            ..MuxOptions::default()
        },
    );
    let mut udp = outbound.open_udp(udp_443_target()).await.expect("xudp");
    udp.send(b"quic").await.expect("send");
    assert_eq!(udp.recv().await.expect("recv"), &b"quic"[..]);
    assert_eq!(carrier.opens(), 1);
}

#[tokio::test]
async fn udp443_skip_prefers_native_udp() {
    let native_opens = Arc::new(AtomicUsize::new(0));
    let carrier = Arc::new(NativeCarrier {
        native_opens: Arc::clone(&native_opens),
    });
    let outbound = MuxOutbound::new(
        carrier as Arc<dyn MuxCarrier>,
        MuxOptions {
            udp443: Udp443Policy::Skip,
            ..MuxOptions::default()
        },
    );
    let mut udp = outbound.open_udp(udp_443_target()).await.expect("native");
    udp.send(b"direct").await.expect("send");
    assert_eq!(udp.recv().await.expect("recv"), &b"direct"[..]);
    assert_eq!(native_opens.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn udp443_skip_falls_back_to_xudp_without_native_udp() {
    let carrier = TestCarrier::new(serve_echo);
    let outbound = MuxOutbound::new(
        Arc::clone(&carrier) as Arc<dyn MuxCarrier>,
        MuxOptions {
            udp443: Udp443Policy::Skip,
            ..MuxOptions::default()
        },
    );
    let mut udp = outbound.open_udp(udp_443_target()).await.expect("xudp");
    udp.send(b"fallback").await.expect("send");
    assert_eq!(udp.recv().await.expect("recv"), &b"fallback"[..]);
    assert_eq!(carrier.opens(), 1);
}

#[tokio::test]
async fn mux_options_map_the_config_model() {
    let options = MuxOptions::from_config(&MuxConfig::default());
    assert_eq!(options.concurrency, DEFAULT_CONCURRENCY);
    assert_eq!(options.xudp_concurrency, 0);
    assert_eq!(options.udp443, Udp443Policy::Allow);

    let options = MuxOptions::from_config(&MuxConfig {
        enabled: true,
        concurrency: Some(4),
        xudp_concurrency: Some(16),
        xudp_proxy_udp443: Udp443Policy::Reject,
    });
    assert_eq!(options.concurrency, 4);
    assert_eq!(options.xudp_concurrency, 16);
    assert_eq!(options.udp443, Udp443Policy::Reject);

    let options = MuxOptions::from_config(&MuxConfig {
        enabled: true,
        concurrency: Some(0),
        xudp_concurrency: None,
        ..MuxConfig::default()
    });
    assert_eq!(options.concurrency, DEFAULT_CONCURRENCY);
}

#[tokio::test]
async fn one_hundred_streams_and_a_bulk_transfer_share_a_connection() {
    let carrier = TestCarrier::new(serve_echo);
    let outbound = Arc::new(MuxOutbound::new(
        Arc::clone(&carrier) as Arc<dyn MuxCarrier>,
        MuxOptions {
            concurrency: 128,
            ..MuxOptions::default()
        },
    ));
    let mut tasks = tokio::task::JoinSet::new();
    for index in 0..100u32 {
        let outbound = Arc::clone(&outbound);
        tasks.spawn(async move {
            let mut stream = outbound.connect(tcp_target()).await.expect("stream");
            let payload = format!("stream-{index}").into_bytes();
            stream.write_all(&payload).await.expect("write");
            let mut echoed = vec![0u8; payload.len()];
            stream.read_exact(&mut echoed).await.expect("read");
            assert_eq!(echoed, payload);
        });
    }
    let outbound = Arc::clone(&outbound);
    tasks.spawn(async move {
        let stream = outbound.connect(tcp_target()).await.expect("bulk");
        let payload: Vec<u8> = (0..2 * 1024 * 1024u32).map(|i| (i % 251) as u8).collect();
        let expected = payload.clone();
        let (mut reader, mut writer) = tokio::io::split(stream);
        let sender = tokio::spawn(async move {
            writer.write_all(&payload).await.expect("write bulk");
            std::future::pending::<()>().await;
        });
        let mut received = vec![0u8; expected.len()];
        reader.read_exact(&mut received).await.expect("read bulk");
        if let Some(index) = received.iter().zip(&expected).position(|(a, b)| a != b) {
            let mut shifts = Vec::new();
            for shift in 0..600usize {
                if index + shift + 64 <= received.len()
                    && received[index..index + 64] == expected[index + shift..index + shift + 64]
                {
                    shifts.push(format!("+{shift}"));
                }
                if index >= shift
                    && index + 64 <= received.len()
                    && received[index..index + 64] == expected[index - shift..index - shift + 64]
                {
                    shifts.push(format!("-{shift}"));
                }
            }
            panic!(
                "bulk mismatch at {index}: got {:?} want {:?} shifts {:?}",
                &received[index..index + 8],
                &expected[index..index + 8],
                shifts,
            );
        }
        sender.abort();
    });
    while let Some(result) = tasks.join_next().await {
        result.expect("task");
    }
    assert_eq!(carrier.opens(), 1);
}

#[tokio::test]
async fn two_megabytes_round_trip() {
    let carrier = TestCarrier::new(serve_echo);
    let outbound = MuxOutbound::new(carrier as Arc<dyn MuxCarrier>, MuxOptions::default());
    let stream = outbound.connect(tcp_target()).await.expect("stream");
    let payload: Vec<u8> = (0..2 * 1024 * 1024u32).map(|i| (i % 251) as u8).collect();
    let expected = payload.clone();
    let (mut reader, mut writer) = tokio::io::split(stream);
    let sender = tokio::spawn(async move {
        writer.write_all(&payload).await.expect("write");
        writer.flush().await.expect("flush");
        std::future::pending::<()>().await;
    });
    let mut received = vec![0u8; expected.len()];
    reader.read_exact(&mut received).await.expect("read");
    if let Some(index) = received.iter().zip(&expected).position(|(a, b)| a != b) {
        panic!("mismatch at {index}");
    }
    sender.abort();
}

#[tokio::test]
async fn end_and_keepalive_frames_match_xray_layout() {
    let mut out = BytesMut::new();
    encode_frame(&mut out, 3, STATUS_END, 0, None, &[]).expect("encode");
    let expected: &[u8] = &[
        0, 4, // metadata length
        0, 3, // session id
        3, 0, // End, no option
    ];
    assert_eq!(&out[..], expected);

    // End with the Error option: still metadata only, no payload.
    let mut out = BytesMut::new();
    encode_frame(&mut out, 3, STATUS_END, OPTION_ERROR, None, &[]).expect("encode");
    assert_eq!(&out[..], &[0, 4, 0, 3, 3, 2]);

    let mut out = BytesMut::new();
    encode_frame(&mut out, 0, STATUS_KEEPALIVE, 0, None, &[]).expect("encode");
    assert_eq!(&out[..], &[0, 4, 0, 0, 4, 0]);
}

#[tokio::test]
async fn server_new_frame_is_ignored_and_does_not_disturb_streams() {
    let carrier = TestCarrier::new(|mut server| async move {
        let (meta, _) = next_frame(&mut server).await.expect("client New frame");
        // Reverse mux: the server opens a session towards the client. This
        // client does not implement reverse mux, so the frame is dropped.
        let target = FrameTarget {
            address: VlessAddress::Ipv4(Ipv4Addr::LOCALHOST),
            port: 9,
            network: NETWORK_TCP,
            global_id: None,
        };
        write_frame(&mut server, 7, STATUS_NEW, Some(&target), b"reverse")
            .await
            .expect("server New");
        write_frame(&mut server, meta.session_id, STATUS_KEEP, None, b"ok")
            .await
            .expect("data");
        std::future::pending::<()>().await;
    });
    let outbound = MuxOutbound::new(carrier as Arc<dyn MuxCarrier>, MuxOptions::default());
    let mut stream = outbound.connect(tcp_target()).await.expect("stream");
    stream.write_all(b"go").await.expect("write");
    let mut echoed = [0u8; 2];
    stream.read_exact(&mut echoed).await.expect("read");
    assert_eq!(&echoed, b"ok");
}

#[tokio::test]
async fn truncated_frame_payload_fails_the_stream_with_connection_reset() {
    let carrier = TestCarrier::new(|mut server| async move {
        let (meta, _) = next_frame(&mut server).await.expect("New frame");
        let mut out = BytesMut::new();
        encode_frame(
            &mut out,
            meta.session_id,
            STATUS_KEEP,
            OPTION_DATA,
            None,
            b"12345678",
        )
        .expect("encode");
        // Metadata announces 8 payload bytes, only 3 arrive; closing the
        // physical connection turns the short payload into an error.
        server
            .write_all(&out[..out.len() - 5])
            .await
            .expect("write truncated frame");
    });
    let outbound = MuxOutbound::new(carrier as Arc<dyn MuxCarrier>, MuxOptions::default());
    let mut stream = outbound.connect(tcp_target()).await.expect("stream");
    // The first read also sends the New frame the server waits for.
    let mut buf = [0u8; 8];
    let err = stream
        .read_exact(&mut buf)
        .await
        .expect_err("a truncated payload must fail the stream");
    assert_eq!(err.kind(), std::io::ErrorKind::ConnectionReset);
}

#[tokio::test]
async fn inbound_window_applies_backpressure_and_preserves_order() {
    let (written_tx, mut written_rx) = mpsc::unbounded_channel::<u32>();
    let carrier = TestCarrier::with_capacity(1024, move |mut server| {
        let written_tx = written_tx.clone();
        async move {
            let (meta, _) = next_frame(&mut server).await.expect("New frame");
            for seq in 0..5_000u32 {
                if write_frame(
                    &mut server,
                    meta.session_id,
                    STATUS_KEEP,
                    None,
                    &seq.to_be_bytes(),
                )
                .await
                .is_err()
                {
                    return;
                }
                let _ = written_tx.send(seq);
            }
            std::future::pending::<()>().await;
        }
    });
    // The window is the process-wide queue budget: a small isolated one so the
    // test does not share the 8 MiB of the other tests and the bound is
    // reachable with 5000 tiny frames.
    let budget_limit = 8 * 1024;
    let outbound = MuxOutbound::with_budget(
        carrier as Arc<dyn MuxCarrier>,
        MuxOptions::default(),
        Arc::new(QueueBudget::new(budget_limit)),
    );
    let mut stream = outbound.connect(tcp_target()).await.expect("stream");
    stream.write_all(b"go").await.expect("write");

    // With nobody reading, the charged budget fills: the frame reader stops
    // pulling from the wire and the server blocks after the budget plus the
    // small pipe buffer. Deliveries beyond the 64-slot fast path go to the
    // per-session overflow, which the budget (not the reader) bounds.
    let mut written = 0usize;
    while let Ok(Some(seq)) =
        tokio::time::timeout(Duration::from_millis(200), written_rx.recv()).await
    {
        written = seq as usize + 1;
    }
    assert!(
        written >= INBOUND_QUEUE,
        "the window must hold at least the fast-path depth, wrote {written}"
    );
    assert!(
        written < 5_000,
        "the sender must be blocked by the window, wrote {written}"
    );
    assert!(
        outbound.queue_budget_used() <= budget_limit,
        "queued payload {} over budget {budget_limit}",
        outbound.queue_budget_used()
    );

    // Draining frees window slots and releases the sender; every frame
    // arrives in order.
    for seq in 0..5_000u32 {
        let mut payload = [0u8; 4];
        stream.read_exact(&mut payload).await.expect("read frame");
        assert_eq!(u32::from_be_bytes(payload), seq, "frames stay ordered");
    }
    let mut last = written - 1;
    while last < 4_999 {
        last = tokio::time::timeout(Duration::from_secs(5), written_rx.recv())
            .await
            .expect("the sender resumes after the drain")
            .expect("written channel") as usize;
    }
}

#[tokio::test]
async fn data_frames_stay_ordered_and_end_is_written_last() {
    let (tx, mut rx) = mpsc::unbounded_channel::<Vec<(u8, Bytes)>>();
    let carrier = TestCarrier::new(move |mut server| {
        let tx = tx.clone();
        async move {
            let mut frames = Vec::new();
            while let Some((meta, payload)) = next_frame(&mut server).await {
                frames.push((meta.status, payload));
                if meta.status == STATUS_END {
                    break;
                }
            }
            let _ = tx.send(frames);
            std::future::pending::<()>().await;
        }
    });
    let outbound = MuxOutbound::new(carrier as Arc<dyn MuxCarrier>, MuxOptions::default());
    let mut stream = outbound.connect(tcp_target()).await.expect("stream");
    let first = vec![b'a'; 10_000];
    let second = vec![b'b'; 10];
    let third = vec![b'c'; 700];
    stream.write_all(&first).await.expect("first");
    stream.write_all(&second).await.expect("second");
    stream.write_all(&third).await.expect("third");
    stream.shutdown().await.expect("shutdown");

    let frames = rx.recv().await.expect("frames");
    let data: Vec<u8> = frames
        .iter()
        .filter(|(status, _)| *status != STATUS_END)
        .flat_map(|(_, payload)| payload.iter().copied())
        .collect();
    let mut expected = first;
    expected.extend_from_slice(&second);
    expected.extend_from_slice(&third);
    assert_eq!(data, expected, "payload order of one session");
    assert_eq!(frames[0].0, STATUS_NEW, "first frame opens the session");
    assert!(
        frames[..frames.len() - 1]
            .iter()
            .all(|(status, _)| *status == STATUS_NEW || *status == STATUS_KEEP)
    );
    assert_eq!(frames.last().expect("end").0, STATUS_END, "End is last");
}

#[tokio::test]
async fn half_close_sends_end_but_keeps_reading() {
    let carrier = TestCarrier::new(|mut server| async move {
        let id = loop {
            let Some((meta, _)) = next_frame(&mut server).await else {
                return;
            };
            if meta.status == STATUS_END {
                break meta.session_id;
            }
        };
        // The peer half-closed: its End closed one direction only.
        write_frame(&mut server, id, STATUS_KEEP, None, b"after-end")
            .await
            .expect("data after End");
        std::future::pending::<()>().await;
    });
    let outbound = MuxOutbound::new(carrier as Arc<dyn MuxCarrier>, MuxOptions::default());
    let mut stream = outbound.connect(tcp_target()).await.expect("stream");
    stream.write_all(b"x").await.expect("write");
    stream.shutdown().await.expect("half close");
    let mut received = [0u8; 9];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut received))
        .await
        .expect("read must not deadlock after half close")
        .expect("read after half close");
    assert_eq!(&received, b"after-end");
}

#[tokio::test]
async fn concurrent_streams_keep_per_session_order() {
    let (tx, mut rx) = mpsc::unbounded_channel::<Result<(), String>>();
    let carrier = TestCarrier::new(move |mut server| {
        let tx = tx.clone();
        async move {
            let mut expected = [0u32; 16];
            let mut ended = [false; 16];
            let mut ends = 0;
            let mut outcome = Ok(());
            while let Some((meta, payload)) = next_frame(&mut server).await {
                let id = meta.session_id as usize;
                if id >= expected.len() {
                    outcome = Err(format!("unknown session {id}"));
                    break;
                }
                if meta.status == STATUS_END {
                    ended[id] = true;
                    ends += 1;
                    if ends == 8 {
                        break;
                    }
                    continue;
                }
                if meta.option & OPTION_DATA == 0 {
                    continue;
                }
                if ended[id] {
                    outcome = Err(format!("session {id}: data after End"));
                    break;
                }
                let seq = u32::from_be_bytes(payload[..4].try_into().expect("seq"));
                if seq != expected[id] {
                    outcome = Err(format!("session {id}: {seq} after {}", expected[id]));
                    break;
                }
                expected[id] += 1;
            }
            let _ = tx.send(outcome);
            std::future::pending::<()>().await;
        }
    });
    let outbound = Arc::new(MuxOutbound::new(
        carrier as Arc<dyn MuxCarrier>,
        MuxOptions {
            concurrency: 16,
            ..MuxOptions::default()
        },
    ));
    let mut tasks = JoinSet::new();
    for session in 0..8u32 {
        let outbound = Arc::clone(&outbound);
        tasks.spawn(async move {
            let mut stream = outbound.connect(tcp_target()).await.expect("stream");
            for seq in 0..50u32 {
                let mut frame = Vec::with_capacity(100);
                frame.extend_from_slice(&seq.to_be_bytes());
                frame.resize(100, session as u8);
                stream.write_all(&frame).await.expect("frame");
            }
            stream.shutdown().await.expect("end");
        });
    }
    while let Some(result) = tasks.join_next().await {
        result.expect("stream task");
    }
    assert_eq!(rx.recv().await.expect("server outcome"), Ok(()));
}

#[tokio::test]
async fn session_ids_stay_nonzero_and_unique_across_u16_wrap() {
    let carrier = TestCarrier::new(|mut server| async move {
        let mut sink = [0u8; 1024];
        while let Ok(read) = server.read(&mut sink).await {
            if read == 0 {
                return;
            }
        }
    });
    let outbound = MuxOutbound::new(
        carrier as Arc<dyn MuxCarrier>,
        MuxOptions {
            concurrency: 250,
            ..MuxOptions::default()
        },
    );
    let first = outbound.tcp.open().await.expect("first");
    let worker = {
        let state = outbound.tcp.state.lock().await;
        Arc::clone(&state.workers[0])
    };
    worker.shared.next_id.store(u16::MAX, Ordering::Release);
    let second = outbound.tcp.open().await.expect("second");
    let third = outbound.tcp.open().await.expect("third");
    assert_eq!(first.id, 1);
    assert_eq!(second.id, u16::MAX, "the last id before the wrap");
    assert_eq!(third.id, 2, "0 is skipped and 1 is taken");
}

#[tokio::test]
async fn frame_arriving_byte_by_byte_is_delivered_whole_and_in_order() {
    let carrier = TestCarrier::new(|mut server| async move {
        let (meta, _) = next_frame(&mut server).await.expect("New frame");
        for payload in [&b"hello "[..], b"partial world"] {
            let mut out = BytesMut::new();
            encode_frame(
                &mut out,
                meta.session_id,
                STATUS_KEEP,
                OPTION_DATA,
                None,
                payload,
            )
            .expect("encode");
            // One byte per physical write: every field of the frame is
            // split across reader fills.
            for byte in &out {
                server
                    .write_all(std::slice::from_ref(byte))
                    .await
                    .expect("byte");
                server.flush().await.expect("flush");
            }
        }
        std::future::pending::<()>().await;
    });
    let outbound = MuxOutbound::new(carrier as Arc<dyn MuxCarrier>, MuxOptions::default());
    let mut stream = outbound.connect(tcp_target()).await.expect("stream");
    stream.write_all(b"go").await.expect("write");
    let mut received = [0u8; 19];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut received))
        .await
        .expect("partial frames must complete")
        .expect("read partial frames");
    assert_eq!(&received, b"hello partial world");
}

#[tokio::test]
async fn metadata_of_exactly_512_bytes_is_accepted() {
    let carrier = TestCarrier::new(|mut server| async move {
        let (meta, _) = next_frame(&mut server).await.expect("New frame");
        let mut out = BytesMut::new();
        out.extend_from_slice(&512u16.to_be_bytes());
        out.extend_from_slice(&meta.session_id.to_be_bytes());
        out.extend_from_slice(&[STATUS_KEEP, 0]);
        out.resize(out.len() + 508, 0); // metadata padding to the limit
        server.write_all(&out).await.expect("max metadata");
        write_frame(&mut server, meta.session_id, STATUS_KEEP, None, b"ok")
            .await
            .expect("data after max metadata");
        std::future::pending::<()>().await;
    });
    let outbound = MuxOutbound::new(carrier as Arc<dyn MuxCarrier>, MuxOptions::default());
    let mut stream = outbound.connect(tcp_target()).await.expect("stream");
    stream.write_all(b"go").await.expect("write");
    let mut received = [0u8; 2];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut received))
        .await
        .expect("512-byte metadata must not stall the reader")
        .expect("read after max metadata");
    assert_eq!(&received, b"ok");
}

#[tokio::test]
async fn oversized_metadata_length_fails_the_stream() {
    let carrier = TestCarrier::new(|mut server| async move {
        let _ = next_frame(&mut server).await.expect("New frame");
        // 513 > Xray's 512-byte metadata limit: rejected from the two
        // length bytes alone, without waiting for the claimed block.
        server
            .write_all(&513u16.to_be_bytes())
            .await
            .expect("hostile length");
        std::future::pending::<()>().await;
    });
    let outbound = MuxOutbound::new(carrier as Arc<dyn MuxCarrier>, MuxOptions::default());
    let mut stream = outbound.connect(tcp_target()).await.expect("stream");
    // The read sends the New frame the server waits for (and avoids a
    // read/write race on the hostile close).
    let mut buf = [0u8; 4];
    let err = tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut buf))
        .await
        .expect("hostile length must not hang the reader")
        .expect_err("oversized metadata must fail the stream");
    assert_eq!(err.kind(), std::io::ErrorKind::ConnectionReset);
}

#[tokio::test]
async fn end_with_error_option_fails_after_the_data() {
    let carrier = TestCarrier::new(|mut server| async move {
        let (meta, _) = next_frame(&mut server).await.expect("New frame");
        write_frame(&mut server, meta.session_id, STATUS_KEEP, None, b"bye")
            .await
            .expect("data");
        let mut out = BytesMut::new();
        encode_frame(
            &mut out,
            meta.session_id,
            STATUS_END,
            OPTION_ERROR,
            None,
            &[],
        )
        .expect("encode");
        server.write_all(&out).await.expect("error end");
        std::future::pending::<()>().await;
    });
    let outbound = MuxOutbound::new(carrier as Arc<dyn MuxCarrier>, MuxOptions::default());
    let mut stream = outbound.connect(tcp_target()).await.expect("stream");
    stream.write_all(b"go").await.expect("write");
    let mut received = [0u8; 3];
    stream
        .read_exact(&mut received)
        .await
        .expect("data before End");
    assert_eq!(&received, b"bye");
    let err = stream
        .read_exact(&mut [0u8; 1])
        .await
        .expect_err("End with the Error option must fail the next read");
    assert_eq!(err.kind(), std::io::ErrorKind::ConnectionReset);
}

#[tokio::test]
async fn xudp_datagrams_keep_their_boundaries_back_to_back() {
    let carrier = TestCarrier::new(|mut server| async move {
        let (meta, _) = next_frame(&mut server).await.expect("New frame");
        // Two datagrams in one burst: the reader must not coalesce them.
        write_frame(&mut server, meta.session_id, STATUS_KEEP, None, b"one")
            .await
            .expect("first datagram");
        write_frame(&mut server, meta.session_id, STATUS_KEEP, None, b"two")
            .await
            .expect("second datagram");
        std::future::pending::<()>().await;
    });
    let outbound = MuxOutbound::new(carrier as Arc<dyn MuxCarrier>, MuxOptions::default());
    let mut udp = outbound.open_udp(udp_target()).await.expect("udp session");
    udp.send(b"ping").await.expect("send");
    assert_eq!(udp.recv().await.expect("first datagram"), &b"one"[..]);
    assert_eq!(udp.recv().await.expect("second datagram"), &b"two"[..]);
}

#[tokio::test]
async fn queue_budget_charges_and_frees_permits() {
    let budget = Arc::new(QueueBudget::new(1024));
    let permit = budget.acquire(600).await;
    assert_eq!(budget.used(), 600);
    assert!(
        budget.try_acquire(600).is_none(),
        "over the limit must wait"
    );
    let second = budget.acquire(424).await;
    assert_eq!(budget.used(), 1024);
    drop(permit);
    assert_eq!(budget.used(), 424);
    let third = budget.acquire(600).await;
    assert_eq!(budget.used(), 1024);
    drop(second);
    drop(third);
    assert_eq!(budget.used(), 0);
}

#[tokio::test]
async fn queue_budget_admits_one_oversize_delivery_when_empty() {
    // Progress guarantee: a single delivery larger than the whole budget is
    // admitted while nothing is charged, but a second one waits.
    let budget = Arc::new(QueueBudget::new(64));
    let big = budget.acquire(4096).await;
    assert_eq!(budget.used(), 4096);
    assert!(budget.try_acquire(1).is_none());
    drop(big);
    assert_eq!(budget.used(), 0);
    assert!(budget.try_acquire(1).is_some());
}

#[tokio::test]
async fn queue_budget_acquire_wakes_on_release() {
    let budget = Arc::new(QueueBudget::new(100));
    let held = budget.acquire(100).await;
    let waiter_budget = Arc::clone(&budget);
    let mut waiter = tokio::spawn(async move { waiter_budget.acquire(50).await });
    // Saturate-then-wait is the reader backpressure path: the waiter must
    // stay pending until a permit is released.
    match tokio::time::timeout(Duration::from_millis(50), &mut waiter).await {
        Err(_) => {}
        Ok(result) => panic!("acquire completed while budget was full: {result:?}"),
    }
    drop(held);
    let permit = tokio::time::timeout(Duration::from_secs(5), waiter)
        .await
        .expect("waiter must wake on release")
        .expect("waiter task");
    assert_eq!(permit.bytes(), 50);
    assert_eq!(budget.used(), 50);
}

/// A cancelled `acquire` (its task aborted while parked) must give its waiter
/// slot back: a leaked count makes every later release take the `Notify`
/// waiter-list lock even when nobody is waiting.
#[tokio::test]
async fn a_cancelled_acquire_does_not_leak_the_waiter_count() {
    let budget = Arc::new(QueueBudget::new(100));
    let held = budget.acquire(100).await;
    let waiter_budget = Arc::clone(&budget);
    let waiter = tokio::spawn(async move { waiter_budget.acquire(50).await });
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while budget.waiters.load(Ordering::SeqCst) != 1 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the second acquire never parked"
        );
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    waiter.abort();
    let _ = waiter.await;
    assert_eq!(
        budget.waiters.load(Ordering::SeqCst),
        0,
        "a cancelled acquire leaked its waiter count"
    );
    drop(held);
}

/// Outbound with an isolated tiny budget, so queue-budget tests do not share
/// the process-wide budget with parallel tests.
fn budgeted_outbound<F, Fut>(server: F, budget_bytes: usize, concurrency: u16) -> MuxOutbound
where
    F: Fn(DuplexStream) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    MuxOutbound::with_budget(
        TestCarrier::new(server) as Arc<dyn MuxCarrier>,
        MuxOptions {
            concurrency,
            ..MuxOptions::default()
        },
        Arc::new(QueueBudget::new(budget_bytes)),
    )
}

#[tokio::test]
async fn queue_budget_released_after_echo_reads() {
    let outbound = budgeted_outbound(serve_echo, 64 * 1024, 4);
    let mut stream = outbound.connect(tcp_target()).await.expect("stream");
    stream.write_all(b"hello").await.expect("write");
    let mut read = [0u8; 5];
    stream.read_exact(&mut read).await.expect("echo");
    assert_eq!(&read, b"hello");
    // Delivering the echo charged the budget; consuming it freed the charge.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while outbound.queue_budget_used() != 0 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "budget charge leaked after the read: {}",
            outbound.queue_budget_used()
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    drop(stream);
}

#[tokio::test]
async fn queue_budget_caps_queued_payload_and_frees_on_drop() {
    // The server pushes 8 KiB deliveries unsolicited; the client never
    // reads. The global budget (32 KiB = four deliveries) must cap the
    // queued payload no matter how much the peer sends, and dropping the
    // stream must return every charged byte.
    let carrier = TestCarrier::new(|mut server| async move {
        let mut ids = Vec::new();
        loop {
            let Some((meta, _payload)) = next_frame(&mut server).await else {
                return;
            };
            if (meta.status == STATUS_NEW || meta.status == STATUS_KEEP)
                && !ids.contains(&meta.session_id)
            {
                ids.push(meta.session_id);
            }
            if ids.is_empty() {
                continue;
            }
            let chunk = vec![0x5Au8; RUN_MAX_BYTES];
            for _ in 0..64 {
                for &id in &ids {
                    if write_frame(&mut server, id, STATUS_KEEP, None, &chunk)
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
            }
        }
    });
    let budget_limit = 4 * RUN_MAX_BYTES;
    let outbound = MuxOutbound::with_budget(
        carrier as Arc<dyn MuxCarrier>,
        MuxOptions {
            concurrency: 4,
            ..MuxOptions::default()
        },
        Arc::new(QueueBudget::new(budget_limit)),
    );
    let mut stream = outbound.connect(tcp_target()).await.expect("stream");
    // One write triggers the New frame so the server learns the session id.
    stream.write_all(b"go").await.expect("write");

    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let used = outbound.queue_budget_used();
        assert!(used <= budget_limit, "queued payload {used} over budget");
        if used == budget_limit {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "budget never filled: used={used}"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    drop(stream);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while outbound.queue_budget_used() != 0 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "budget charge leaked after stream drop: {}",
            outbound.queue_budget_used()
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

#[tokio::test]
async fn queue_budget_returns_to_zero_after_many_sessions() {
    // 10k short sessions: every charge must come back when the stream that
    // held it is dropped, or RSS grows without bound over the process life.
    let outbound = budgeted_outbound(serve_echo, 64 * 1024, 8);
    for _ in 0..10_000 {
        let mut udp = outbound.open_udp(udp_target()).await.expect("udp session");
        udp.send(b"ping").await.expect("send");
        // The echo stays queued (unread); dropping the session must free it.
        drop(udp);
    }
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    while outbound.queue_budget_used() != 0 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "budget charge leaked after 10k sessions: {}",
            outbound.queue_budget_used()
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

#[tokio::test]
async fn carrier_loss_delivers_queued_data_then_eof_without_leaking_the_budget() {
    // The peer sends one data frame and drops the physical connection.
    // The stream must get the data, then EOF, promptly - a lost carrier is
    // never an infinite read - and every queued byte must leave the budget.
    let carrier = TestCarrier::new(|mut server| async move {
        let _ = next_frame(&mut server).await; // New
        write_frame(&mut server, 1, STATUS_KEEP, None, b"tail")
            .await
            .expect("tail frame");
        // Dropping `server` closes the carrier.
    });
    let outbound = MuxOutbound::with_budget(
        carrier as Arc<dyn MuxCarrier>,
        MuxOptions::default(),
        Arc::new(QueueBudget::new(64 * 1024)),
    );
    let mut stream = outbound.connect(tcp_target()).await.expect("stream");
    let mut received = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut received))
        .await
        .expect("carrier loss must not hang the read")
        .expect("clean end of stream");
    assert_eq!(
        received, b"tail",
        "data queued before the loss is delivered"
    );
    drop(stream);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while outbound.queue_budget_used() != 0 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "budget charge leaked after carrier loss: {}",
            outbound.queue_budget_used()
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

#[tokio::test]
async fn physical_write_error_fails_the_stream_write() {
    let carrier = TestCarrier::new(|server| async move {
        // The peer disappears before the client writes anything.
        drop(server);
    });
    let outbound = MuxOutbound::new(carrier as Arc<dyn MuxCarrier>, MuxOptions::default());
    let mut stream = outbound.connect(tcp_target()).await.expect("stream");
    let err = tokio::time::timeout(Duration::from_secs(5), stream.write_all(b"go"))
        .await
        .expect("write must not hang")
        .expect_err("write to a dead carrier must fail");
    assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe);
}

/// A dropped stream frees its pool slot synchronously: the old close task
/// unregistered on a scheduler round trip, so an open right after a drop
/// could still find the connection full and dial another carrier.
#[tokio::test]
async fn dropping_a_stream_frees_its_slot_synchronously() {
    let carrier = TestCarrier::new(serve_echo);
    let outbound = MuxOutbound::new(
        Arc::clone(&carrier) as Arc<dyn MuxCarrier>,
        MuxOptions {
            concurrency: 1,
            ..MuxOptions::default()
        },
    );
    let stream = outbound.connect(tcp_target()).await.expect("stream");
    let worker = {
        let state = outbound.tcp.state.lock().await;
        Arc::clone(&state.workers[0])
    };
    assert_eq!(worker.shared.active.get(), 1);
    drop(stream);
    assert_eq!(
        worker.shared.active.get(),
        0,
        "the pool slot must be free when drop returns"
    );
    let again = outbound.connect(tcp_target()).await.expect("reuse");
    assert_eq!(
        carrier.opens(),
        1,
        "the freed slot is reused, not a new dial"
    );
    drop(again);
}

/// Busy traffic keeps the connection alive past the idle timeout even though
/// payload movement no longer pokes the idle timer: only session changes do.
#[tokio::test]
async fn busy_traffic_outlives_the_idle_timeout() {
    let carrier = TestCarrier::new(serve_echo);
    let outbound = MuxOutbound::new(
        carrier as Arc<dyn MuxCarrier>,
        MuxOptions {
            idle_timeout: Duration::from_millis(50),
            ..MuxOptions::default()
        },
    );
    let mut stream = outbound.connect(tcp_target()).await.expect("stream");
    let mut echoed = [0u8; 5];
    let deadline = std::time::Instant::now() + Duration::from_millis(300);
    while std::time::Instant::now() < deadline {
        stream.write_all(b"alive").await.expect("write while busy");
        stream
            .read_exact(&mut echoed)
            .await
            .expect("echo while busy");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    drop(stream);
}

/// A session whose consumer is slow must not stop deliveries of the other
/// sessions on the same physical connection: only the slow session's own queue
/// may fill, the frame reader keeps serving everyone else.
#[tokio::test]
async fn a_backlogged_session_does_not_block_the_others() {
    const FRAMES: u32 = 200;
    let carrier = TestCarrier::with_capacity(4 * 1024 * 1024, |mut server| async move {
        // Learn both session ids from the New frames their first writes send.
        let mut ids = Vec::new();
        while ids.len() < 2 {
            let Some((meta, _payload)) = next_frame(&mut server).await else {
                return;
            };
            if meta.status == STATUS_NEW && !ids.contains(&meta.session_id) {
                ids.push(meta.session_id);
            }
        }
        let (slow, fast) = (ids[0], ids[1]);
        // Far more than the slow session's 64-slot fast path, all of it fits
        // the 4 MiB carrier pipe, so the reader is the only thing that can
        // hold the fast frame back. Every payload carries its sequence number.
        for seq in 0..FRAMES {
            let mut payload = vec![0xAAu8; 8192];
            payload[..4].copy_from_slice(&seq.to_be_bytes());
            if write_frame(&mut server, slow, STATUS_KEEP, None, &payload)
                .await
                .is_err()
            {
                return;
            }
        }
        if write_frame(&mut server, fast, STATUS_KEEP, None, b"fast")
            .await
            .is_err()
        {
            return;
        }
        std::future::pending::<()>().await;
    });
    // Isolated budget: big enough to hold the slow session's backlog (so the
    // reader is not stopped by the memory bound, which is allowed to stop it),
    // small enough to assert that it drains afterwards.
    let outbound = MuxOutbound::with_budget(
        carrier as Arc<dyn MuxCarrier>,
        MuxOptions::default(),
        Arc::new(QueueBudget::new(4 * 1024 * 1024)),
    );
    let mut slow = outbound.connect(tcp_target()).await.expect("slow stream");
    slow.write_all(b"go").await.expect("slow new");
    let mut fast = outbound.connect(tcp_target()).await.expect("fast stream");
    fast.write_all(b"go").await.expect("fast new");
    // `slow` is never read while the fast delivery is awaited: its window
    // fills and the reader must route around it instead of parking on it.
    let mut received = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(5), fast.read_exact(&mut received))
        .await
        .expect("a backlogged session must not stall the reader")
        .expect("fast delivery");
    assert_eq!(&received, b"fast");

    // The overflowed session still gets every byte, in order, afterwards.
    for seq in 0..FRAMES {
        let mut payload = [0u8; 8192];
        slow.read_exact(&mut payload).await.expect("slow delivery");
        assert_eq!(
            u32::from_be_bytes(payload[..4].try_into().expect("seq")),
            seq
        );
    }
    drop(slow);
    drop(fast);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while outbound.queue_budget_used() != 0 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "budget charge leaked after the streams ended: {}",
            outbound.queue_budget_used()
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// Hundreds of streams sharing one carrier under a deliberately tiny global
/// queue budget: every byte echoed through the backpressured reader is
/// delivered exactly once and in order, some sessions overflow on purpose
/// (their reader starts late), nothing hangs and the budget returns to zero.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hundreds_of_streams_under_backpressure_lose_nothing() {
    const STREAMS: u32 = 200;
    const CHUNKS: usize = 8;
    const CHUNK: usize = 4 * 1024;
    let carrier = TestCarrier::new(serve_echo);
    let budget = Arc::new(QueueBudget::new(128 * 1024));
    let outbound = Arc::new(MuxOutbound::with_budget(
        carrier as Arc<dyn MuxCarrier>,
        MuxOptions {
            concurrency: STREAMS as u16,
            max_reuse: u32::MAX,
            ..MuxOptions::default()
        },
        Arc::clone(&budget),
    ));
    let mut tasks = tokio::task::JoinSet::new();
    for index in 0..STREAMS {
        let outbound = Arc::clone(&outbound);
        tasks.spawn(async move {
            let stream = outbound.connect(tcp_target()).await.expect("stream");
            let (mut reader, mut writer) = tokio::io::split(stream);
            let payload: Vec<u8> = (0..CHUNKS * CHUNK)
                .map(|position| ((position * 31 + index as usize) % 251) as u8)
                .collect();
            let expected = payload.clone();
            let write = async move {
                for chunk in payload.chunks(CHUNK) {
                    writer.write_all(chunk).await.expect("write");
                }
                writer.shutdown().await.expect("shutdown");
            };
            let read = async move {
                // A late reader overflows its session queue and must still get
                // every byte in order from the overflow drainer.
                if index % 16 == 0 {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                let mut received = vec![0u8; expected.len()];
                reader.read_exact(&mut received).await.expect("read echo");
                assert_eq!(received, expected, "stream {index}");
            };
            tokio::join!(write, read);
        });
    }
    let all = async {
        while let Some(result) = tasks.join_next().await {
            result.expect("stream task");
        }
    };
    tokio::time::timeout(Duration::from_secs(120), all)
        .await
        .expect("mux stress hung");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while budget.used() != 0 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "budget leaked after every stream ended: {}",
            budget.used()
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// Deliveries queued in the per-session overflows of every pooled connection.
async fn overflow_queued(outbound: &MuxOutbound) -> usize {
    let state = outbound.tcp.state.lock().await;
    let mut queued = 0;
    for worker in &state.workers {
        for shard in &worker.shared.sessions {
            let sessions = lock_sessions(shard);
            for entry in sessions.values() {
                let overflow = entry
                    .sink
                    .overflow
                    .state
                    .lock()
                    .unwrap_or_else(|error| error.into_inner());
                queued += overflow.queued.len();
            }
        }
    }
    queued
}

/// Empty data frames are legal (`Keep` with the data option and a zero length
/// field: an empty UDP datagram, a keep frame) and carry no payload byte, so a
/// budget that charged only payload would never fill: a peer could queue
/// deliveries without bound in the overflow of a session nobody reads. Every
/// delivery costs its envelope whatever its payload, so the budget must charge
/// at least that and stop the reader instead of growing.
#[tokio::test]
async fn empty_data_frames_cannot_bypass_the_queue_budget() {
    let carrier = TestCarrier::new(|mut server| async move {
        let Some((meta, _payload)) = next_frame(&mut server).await else {
            return;
        };
        let id = meta.session_id;
        for _ in 0..200_000u32 {
            let mut out = BytesMut::new();
            encode_frame(&mut out, id, STATUS_KEEP, OPTION_DATA, None, &[]).expect("encode");
            if server.write_all(&out).await.is_err() {
                return;
            }
        }
        std::future::pending::<()>().await;
    });
    let limit = 4096;
    let outbound = MuxOutbound::with_budget(
        carrier as Arc<dyn MuxCarrier>,
        MuxOptions {
            concurrency: 1,
            ..MuxOptions::default()
        },
        Arc::new(QueueBudget::new(limit)),
    );
    let mut stream = outbound.connect(tcp_target()).await.expect("stream");
    stream.write_all(b"go").await.expect("write");

    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let used = outbound.queue_budget_used();
        assert!(used <= limit, "budget overcharged: {used}");
        if used == limit {
            break;
        }
        if tokio::time::Instant::now() >= deadline {
            let overflow = overflow_queued(&outbound).await;
            panic!("zero-length deliveries were never charged: used={used}, overflow={overflow}");
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let overflow = overflow_queued(&outbound).await;
    assert!(
        overflow <= INBOUND_QUEUE,
        "overflow grew to {overflow} deliveries while the budget held {limit} bytes"
    );

    drop(stream);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while outbound.queue_budget_used() != 0 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "budget charge leaked after the stream dropped: {}",
            outbound.queue_budget_used()
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}
