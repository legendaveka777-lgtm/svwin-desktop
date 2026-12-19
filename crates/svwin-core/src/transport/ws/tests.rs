//! Host tests for the WebSocket transport.

use std::time::Duration;

use svwin_proto::config::WsOptions;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use super::{WsError, connect, connect_with_subprotocol};
use crate::transport::tests::{accept_ws, read_request_head, ws_accept_key, ws_read, ws_write};
use crate::transport::{MAX_HTTP_HEAD, read_http_head};

async fn local_listener() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").await.expect("bind")
}

#[tokio::test]
async fn handshake_sends_path_host_and_subprotocol() {
    let listener = local_listener().await;
    let addr = listener.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        let (mut tcp, _) = listener.accept().await.expect("accept");
        let head = read_request_head(&mut tcp).await.expect("request head");
        let key = head.header("sec-websocket-key").expect("key").to_string();
        let response = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n",
            ws_accept_key(&key)
        );
        tcp.write_all(response.as_bytes()).await.expect("response");
        head
    });

    let tcp = TcpStream::connect(addr).await.expect("connect");
    let options = WsOptions {
        path: "chat".to_string(),
        host: Some("front.example".to_string()),
        subprotocol: None,
    };
    let _stream = connect_with_subprotocol(tcp, &options, "front.example", Some("vless"))
        .await
        .expect("upgrade");

    let head = server.await.expect("server");
    assert_eq!(head.path.as_deref(), Some("/chat"));
    assert_eq!(head.header("host"), Some("front.example"));
    assert_eq!(
        head.header("upgrade").map(str::to_ascii_lowercase),
        Some("websocket".into())
    );
    assert_eq!(
        head.header("connection").map(str::to_ascii_lowercase),
        Some("upgrade".into())
    );
    assert_eq!(head.header("sec-websocket-version"), Some("13"));
    assert_eq!(head.header("sec-websocket-protocol"), Some("vless"));
}

#[tokio::test]
async fn binary_frames_echo_both_ways() {
    let listener = local_listener().await;
    let addr = listener.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        let mut tcp = accept_ws(&listener).await.expect("upgrade");
        let (opcode, payload) = ws_read(&mut tcp).await.expect("frame");
        assert_eq!(opcode, 0x2, "client must send binary frames");
        assert_eq!(payload, b"hello");
        ws_write(&mut tcp, 0x2, &payload).await.expect("echo");
    });

    let tcp = TcpStream::connect(addr).await.expect("connect");
    let mut stream = connect(tcp, &WsOptions::default(), "example.com")
        .await
        .expect("upgrade");
    stream.write_all(b"hello").await.expect("write");
    let mut reply = [0u8; 5];
    stream.read_exact(&mut reply).await.expect("read");
    assert_eq!(&reply, b"hello");
    server.await.expect("server");
}

#[tokio::test]
async fn ping_is_answered_with_pong() {
    let listener = local_listener().await;
    let addr = listener.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        let mut tcp = accept_ws(&listener).await.expect("upgrade");
        ws_write(&mut tcp, 0x9, b"keepalive").await.expect("ping");
        let (opcode, payload) = ws_read(&mut tcp).await.expect("pong");
        assert_eq!(opcode, 0xA);
        assert_eq!(payload, b"keepalive");
    });

    let tcp = TcpStream::connect(addr).await.expect("connect");
    let mut stream = connect(tcp, &WsOptions::default(), "example.com")
        .await
        .expect("upgrade");
    let mut buf = [0u8; 1];
    let read = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf))
        .await
        .expect("ping must not deadlock");
    // No data frame followed the ping; the read only drives the pong.
    assert_eq!(read.expect("read"), 0);
    server.await.expect("server");
}

#[tokio::test]
async fn fragmented_frames_are_reassembled() {
    let listener = local_listener().await;
    let addr = listener.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        let mut tcp = accept_ws(&listener).await.expect("upgrade");
        // First fragment: FIN = 0, binary.
        tcp.write_all(&[0x02, 3, b'a', b'b', b'c'])
            .await
            .expect("first");
        // Continuation with FIN = 1.
        tcp.write_all(&[0x80, 2, b'd', b'e']).await.expect("second");
    });

    let tcp = TcpStream::connect(addr).await.expect("connect");
    let mut stream = connect(tcp, &WsOptions::default(), "example.com")
        .await
        .expect("upgrade");
    let mut reply = [0u8; 5];
    stream.read_exact(&mut reply).await.expect("read");
    assert_eq!(&reply, b"abcde");
    server.await.expect("server");
}

#[tokio::test]
async fn wrong_accept_key_is_rejected() {
    let listener = local_listener().await;
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let (mut tcp, _) = listener.accept().await.expect("accept");
        let _head = read_request_head(&mut tcp).await.expect("request head");
        tcp.write_all(
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: bogus\r\n\r\n",
        )
        .await
        .expect("response");
    });

    let tcp = TcpStream::connect(addr).await.expect("connect");
    let error = connect(tcp, &WsOptions::default(), "example.com")
        .await
        .err()
        .expect("bogus accept must be rejected");
    assert!(matches!(error, WsError::Accept), "unexpected: {error:?}");
}

#[tokio::test]
async fn non_101_response_is_a_status_error() {
    let listener = local_listener().await;
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let (mut tcp, _) = listener.accept().await.expect("accept");
        let _head = read_request_head(&mut tcp).await.expect("request head");
        tcp.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
            .await
            .expect("response");
    });

    let tcp = TcpStream::connect(addr).await.expect("connect");
    let error = connect(tcp, &WsOptions::default(), "example.com")
        .await
        .err()
        .expect("403 must be rejected");
    match error {
        WsError::Status(status) => assert_eq!(status, 403),
        other => panic!("unexpected: {other:?}"),
    }
}

#[tokio::test]
async fn masked_server_frame_is_a_protocol_error() {
    let listener = local_listener().await;
    let addr = listener.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        let mut tcp = accept_ws(&listener).await.expect("upgrade");
        // RFC 6455: server-to-client frames must not be masked.
        tcp.write_all(&[0x82, 0x80 | 1, 0, 0, 0, 0, b'x'])
            .await
            .expect("masked frame");
    });

    let tcp = TcpStream::connect(addr).await.expect("connect");
    let mut stream = connect(tcp, &WsOptions::default(), "example.com")
        .await
        .expect("upgrade");
    let mut buf = [0u8; 1];
    let error = stream
        .read(&mut buf)
        .await
        .expect_err("masked frame must fail");
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    server.await.expect("server");
}

#[tokio::test]
async fn truncated_frame_is_unexpected_eof() {
    let listener = local_listener().await;
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let mut tcp = accept_ws(&listener).await.expect("upgrade");
        // Announce five bytes, send two, close.
        tcp.write_all(&[0x82, 5, b'a', b'b'])
            .await
            .expect("partial");
    });

    let tcp = TcpStream::connect(addr).await.expect("connect");
    let mut stream = connect(tcp, &WsOptions::default(), "example.com")
        .await
        .expect("upgrade");
    let mut buf = [0u8; 8];
    let error = stream
        .read(&mut buf)
        .await
        .expect_err("truncated frame must fail");
    assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof);
}

#[tokio::test]
async fn oversized_head_is_rejected() {
    let listener = local_listener().await;
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let (mut tcp, _) = listener.accept().await.expect("accept");
        let _ = read_http_head(&mut tcp, MAX_HTTP_HEAD).await;
        let filler = vec![b'x'; MAX_HTTP_HEAD + 1];
        let _ = tcp.write_all(&filler).await;
    });

    let tcp = TcpStream::connect(addr).await.expect("connect");
    let error = connect(tcp, &WsOptions::default(), "example.com")
        .await
        .err()
        .expect("oversized head must be rejected");
    match error {
        WsError::Io(error) => assert_eq!(error.kind(), std::io::ErrorKind::InvalidData),
        other => panic!("unexpected: {other:?}"),
    }
}

#[tokio::test]
async fn header_injection_in_path_is_rejected() {
    let (client, _server) = tokio::io::duplex(64);
    let options = WsOptions {
        path: "/x\r\nEvil: 1".to_string(),
        ..WsOptions::default()
    };
    let error = connect(client, &options, "example.com")
        .await
        .err()
        .expect("CRLF in the path must be rejected");
    assert!(
        matches!(error, WsError::InvalidOption("path")),
        "unexpected: {error:?}"
    );
}

#[tokio::test]
async fn header_injection_in_host_is_rejected() {
    let (client, _server) = tokio::io::duplex(64);
    let error = connect(client, &WsOptions::default(), "exa mple.com")
        .await
        .err()
        .expect("space in the host must be rejected");
    assert!(
        matches!(error, WsError::InvalidOption("host")),
        "unexpected: {error:?}"
    );
}

#[tokio::test]
async fn close_frame_is_echoed_once() {
    let listener = local_listener().await;
    let addr = listener.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        let mut tcp = accept_ws(&listener).await.expect("upgrade");
        ws_write(&mut tcp, 0x8, &[0x03, 0xE8]).await.expect("close");
        let (opcode, payload) = ws_read(&mut tcp).await.expect("close reply");
        assert_eq!(opcode, 0x8);
        assert_eq!(payload, vec![0x03, 0xE8], "close code must be echoed");
        // The client must not send a second close frame.
        assert!(ws_read(&mut tcp).await.is_err());
    });

    let tcp = TcpStream::connect(addr).await.expect("connect");
    let mut stream = connect(tcp, &WsOptions::default(), "example.com")
        .await
        .expect("upgrade");
    let mut buf = [0u8; 1];
    assert_eq!(stream.read(&mut buf).await.expect("close read"), 0);
    stream.shutdown().await.expect("shutdown");
    stream.shutdown().await.expect("second shutdown");
    server.await.expect("server");
}

/// A ping flood while the write side is blocked must not grow the pong queue:
/// at most one pong is kept, so a hostile server cannot turn 2-byte pings into
/// unbounded memory.
#[tokio::test]
async fn ping_flood_does_not_grow_the_pong_queue() {
    use std::pin::Pin;
    use std::task::{Context, Poll, Waker};

    use bytes::BytesMut;
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    /// Accepts no reads and no writes: the parser consumes `read_buf`, the
    /// pong can never be drained.
    struct NeverIo;

    impl AsyncRead for NeverIo {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Pending
        }
    }

    impl AsyncWrite for NeverIo {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Poll::Pending
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Pending
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Pending
        }
    }

    let mut incoming = BytesMut::new();
    for _ in 0..10_000 {
        // Unmasked server ping with a one-byte payload.
        incoming.extend_from_slice(&[0x89, 0x01, b'a']);
    }
    let mut stream = super::WsStream::new(NeverIo, incoming);
    let mut buf = [0u8; 16];
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    let polled = Pin::new(&mut stream).poll_read(&mut cx, &mut ReadBuf::new(&mut buf));
    assert!(polled.is_pending(), "the inner stream never makes progress");
    assert_eq!(stream.payload_left, 0, "every ping was consumed");
    assert!(
        stream.out.len() <= 2 + 125,
        "pong queue grew to {} bytes",
        stream.out.len()
    );
}

/// Deterministic hostile-frame fuzz: random and malformed server frames must
/// never panic, must keep every internal buffer bounded, and must end in an
/// error or a clean EOF with a bounded number of polls.
#[tokio::test]
async fn hostile_server_frames_never_panic_or_grow_without_bound() {
    use std::pin::Pin;
    use std::task::{Context, Poll, Waker};

    use bytes::BytesMut;
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    /// Serves a fixed corpus in small chunks, then EOF; writes never accept.
    struct Corpus {
        data: Vec<u8>,
        position: usize,
    }

    impl AsyncRead for Corpus {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            let this = self.get_mut();
            let take = (this.data.len() - this.position)
                .min(buf.remaining())
                .min(37);
            buf.put_slice(&this.data[this.position..this.position + take]);
            this.position += take;
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for Corpus {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Poll::Pending
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Pending
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Pending
        }
    }

    fn next(state: &mut u32) -> u32 {
        *state ^= *state << 13;
        *state ^= *state >> 17;
        *state ^= *state << 5;
        *state
    }

    // A corpus mixing plausible data/continuation frames, control frames and
    // lying lengths (a header that announces more than follows).
    let mut state = 0x5EED_0315u32;
    let mut corpus = Vec::new();
    while corpus.len() < 64 * 1024 {
        let opcode = [0x0u8, 0x1, 0x2, 0x8, 0x9, 0xa, 0xf][(next(&mut state) % 7) as usize];
        let length = match next(&mut state) % 6 {
            0 => 0,
            1 => usize::from((next(&mut state) % 200) as u8),
            2 => 125,
            3 => 126,
            4 => 65535,
            _ => 16 * 1024 * 1024 + (next(&mut state) % 2) as usize,
        };
        corpus.push(0x80 | opcode);
        if length < 126 {
            corpus.push(length as u8);
        } else if length <= 65535 {
            corpus.push(126);
            corpus.extend_from_slice(&(length as u16).to_be_bytes());
        } else {
            corpus.push(127);
            corpus.extend_from_slice(&(length as u64).to_be_bytes());
        }
        let actual = length.min(64);
        for _ in 0..actual {
            corpus.push(next(&mut state) as u8);
        }
    }

    let mut stream = super::WsStream::new(
        Corpus {
            data: corpus.clone(),
            position: 0,
        },
        BytesMut::new(),
    );
    let mut out = [0u8; 256];
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    let mut steps = 0;
    loop {
        steps += 1;
        assert!(
            steps <= corpus.len() + 64,
            "the parser made no bounded progress"
        );
        let polled = Pin::new(&mut stream).poll_read(&mut cx, &mut ReadBuf::new(&mut out));
        match polled {
            Poll::Pending => panic!("an in-memory reader must never pend"),
            Poll::Ready(Ok(())) => {
                if steps > 1 && stream.eof && stream.read_buf.is_empty() {
                    break;
                }
            }
            Poll::Ready(Err(_)) => break,
        }
        assert!(
            stream.read_buf.len() <= corpus.len(),
            "read buffer grew to {}",
            stream.read_buf.len()
        );
        assert!(stream.control.len() <= 125, "control buffer grew");
        // One pong plus one close reply at most.
        assert!(
            stream.out.len() <= 2 * (2 + 125),
            "write queue grew to {}",
            stream.out.len()
        );
    }
}

// --- local Xray interop (ignored; needs the local Xray binary) --------------

#[tokio::test]
#[ignore = "requires Xray; run with --ignored"]
async fn xray_ws_interop() {
    use std::sync::Arc;

    use svwin_proto::config::{Endpoint, TransportKind};

    use crate::outbound::NoopProtector;
    use crate::outbound::vless::VlessOutbound;
    use crate::transport::tests::{INTEROP_UUID, XrayLab, vless_echo};

    let lab = XrayLab::start(serde_json::json!({
        "network": "ws",
        "wsSettings": { "path": "/ws" }
    }))
    .await
    .expect("Xray binary not found: set SVWIN_XRAY_BIN or install /opt/happ/bin/core/xray");
    let endpoint = Endpoint {
        host: "127.0.0.1".to_string(),
        port: lab.addr.port(),
    };
    let outbound = VlessOutbound::new_with_endpoint(
        endpoint,
        uuid::Uuid::parse_str(INTEROP_UUID).expect("uuid"),
        None,
        None,
        Arc::new(NoopProtector),
    )
    .with_transport(TransportKind::Ws(WsOptions {
        path: "/ws".to_string(),
        host: None,
        subprotocol: None,
    }));
    // 64 KiB spans many WS frames in both directions: framing, continuation and
    // flow control are all exercised against the real server.
    let payload: Vec<u8> = (0..64 * 1024).map(|index| (index % 251) as u8).collect();
    assert_eq!(vless_echo(&outbound, &lab, &payload).await, payload);
}

// --- throughput bench (ignored) --------------------------------------------

/// Minimal echo server: reads unmasked... masked client frames, echoes the
/// payload in one unmasked frame, with reusable buffers (no per-frame
/// allocation) so the client's framing cost dominates the measurement.
async fn ws_echo_server(listener: TcpListener) {
    let (tcp, _) = listener.accept().await.expect("accept");
    let _ = tcp.set_nodelay(true);
    use crate::transport::tests::ws_server_handshake;
    let mut tcp = ws_server_handshake(tcp).await.expect("handshake");
    let mut header = [0u8; 2];
    let mut payload = vec![0u8; 64 * 1024];
    let mut frame = Vec::with_capacity(64 * 1024 + 10);
    loop {
        if tcp.read_exact(&mut header).await.is_err() {
            return;
        }
        let length = match header[1] & 0x7f {
            126 => {
                let mut raw = [0u8; 2];
                tcp.read_exact(&mut raw).await.expect("length");
                usize::from(u16::from_be_bytes(raw))
            }
            // The bench only sends 64 KiB frames.
            127 => return,
            short => usize::from(short),
        };
        if length > payload.len() {
            return;
        }
        let masked = header[1] & 0x80 != 0;
        let mut mask = [0u8; 4];
        if masked {
            tcp.read_exact(&mut mask).await.expect("mask");
        }
        if tcp.read_exact(&mut payload[..length]).await.is_err() {
            return;
        }
        if masked {
            for (index, byte) in payload[..length].iter_mut().enumerate() {
                *byte ^= mask[index % 4];
            }
        }
        frame.clear();
        frame.push(0x80 | (header[0] & 0x0f));
        if length < 126 {
            frame.push(length as u8);
        } else {
            frame.push(126);
            frame.extend_from_slice(&(length as u16).to_be_bytes());
        }
        frame.extend_from_slice(&payload[..length]);
        if tcp.write_all(&frame).await.is_err() {
            return;
        }
    }
}

#[tokio::test]
#[ignore = "bench: cargo test -p svwin-core --lib ws_bench -- --ignored --nocapture"]
async fn ws_bench() {
    let listener = local_listener().await;
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(ws_echo_server(listener));
    let tcp = TcpStream::connect(addr).await.expect("connect");
    let mut stream = connect(tcp, &WsOptions::default(), "example.com")
        .await
        .expect("upgrade");

    // 1 KiB request/response latency.
    let small = vec![7u8; 1024];
    let mut reply = vec![0u8; small.len()];
    let rounds = 2000;
    let started = std::time::Instant::now();
    for _ in 0..rounds {
        stream.write_all(&small).await.expect("small write");
        stream.read_exact(&mut reply).await.expect("small read");
    }
    let per_round = started.elapsed().as_secs_f64() / rounds as f64;
    println!("WS-BENCH small_1k_us={:.2}", per_round * 1e6);

    // 1 MiB bulk echo in 64 KiB writes.
    let chunk = vec![0x5au8; 64 * 1024];
    let mut reply = vec![0u8; chunk.len()];
    let rounds = 64;
    let started = std::time::Instant::now();
    for _ in 0..rounds {
        stream.write_all(&chunk).await.expect("bulk write");
        stream.read_exact(&mut reply).await.expect("bulk read");
    }
    let seconds = started.elapsed().as_secs_f64();
    println!("WS-BENCH bulk_mib_s={:.1}", (rounds as f64) / seconds);
}

/// A split `WsStream`: the reader flushes the queued data frame while the
/// writer is parked. Flushing under the reader's waker overwrites the writer's
/// only registration on the inner write side, so the writer sleeps forever
/// (T322 W2).
#[tokio::test]
async fn read_path_drain_keeps_the_writers_waker_on_split() {
    use std::sync::atomic::Ordering;

    use bytes::BytesMut;

    use crate::test_util::{GatedStream, ParkProbe, wait_until};

    let payload = b"ws response";
    let mut frame = vec![0x82, payload.len() as u8];
    frame.extend_from_slice(payload);
    let gated = GatedStream::new(1024, frame);
    let gate = gated.clone();
    let stream = super::WsStream::new(gated, BytesMut::new());
    let (mut read_half, write_half) = tokio::io::split(stream);
    let (write_half, parked) = ParkProbe::new(write_half);

    let writer_gate = gate.clone();
    let writer = tokio::spawn(async move {
        let mut write_half = write_half;
        write_half
            .write_all(&vec![0x33; 512 * 1024])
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
