//! Host tests for the gRPC transport.

use std::time::Duration;

use svwin_proto::config::GrpcOptions;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use super::{connect, tun_path};
use crate::transport::tests::{accept_grpc, accept_grpc_with};

async fn local_listener() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").await.expect("bind")
}

#[tokio::test]
async fn request_carries_service_path_and_content_type() {
    let listener = local_listener().await;
    let addr = listener.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        let (io, path, content_type) = accept_grpc(&listener).await.expect("accept");
        io.finish(0).await.expect("finish");
        (path, content_type)
    });

    let tcp = TcpStream::connect(addr).await.expect("connect");
    let options = GrpcOptions {
        service_name: "MyService".to_string(),
    };
    let _stream = connect(tcp, &options, "example.com", false)
        .await
        .expect("connect");

    let (path, content_type) = server.await.expect("server");
    assert_eq!(path, "/MyService/Tun");
    assert_eq!(content_type.as_deref(), Some("application/grpc"));
}

#[tokio::test]
async fn length_prefixed_messages_echo_both_ways() {
    let listener = local_listener().await;
    let addr = listener.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        let (mut io, _path, _content_type) = accept_grpc(&listener).await.expect("accept");
        let message = io.read_message().await.expect("read").expect("one message");
        assert_eq!(&message, b"hello gRPC");
        io.write_message(&message).await.expect("echo");
        io.finish(0).await.expect("finish");
    });

    let tcp = TcpStream::connect(addr).await.expect("connect");
    let mut stream = connect(tcp, &GrpcOptions::default(), "example.com", false)
        .await
        .expect("connect");
    stream.write_all(b"hello gRPC").await.expect("write");
    stream.flush().await.expect("flush");
    let mut reply = [0u8; 10];
    stream.read_exact(&mut reply).await.expect("read");
    assert_eq!(&reply, b"hello gRPC");
    server.await.expect("server");
}

#[tokio::test]
async fn large_payload_is_split_into_messages() {
    let listener = local_listener().await;
    let addr = listener.local_addr().expect("addr");
    let payload: Vec<u8> = (0..100_000).map(|index| (index % 251) as u8).collect();
    let expected = payload.clone();
    let server = tokio::spawn(async move {
        let (mut io, _path, _content_type) = accept_grpc(&listener).await.expect("accept");
        let mut received = Vec::new();
        while received.len() < expected.len() {
            let message = io.read_message().await.expect("read").expect("message");
            received.extend_from_slice(&message);
        }
        assert_eq!(received, expected);
        io.finish(0).await.expect("finish");
    });

    let tcp = TcpStream::connect(addr).await.expect("connect");
    let mut stream = connect(tcp, &GrpcOptions::default(), "example.com", false)
        .await
        .expect("connect");
    stream.write_all(&payload).await.expect("write");
    stream.flush().await.expect("flush");
    server.await.expect("server");
}

#[tokio::test]
async fn non_zero_grpc_status_is_an_error() {
    let listener = local_listener().await;
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let (io, _path, _content_type) = accept_grpc(&listener).await.expect("accept");
        io.finish(14).await.expect("finish");
    });

    let tcp = TcpStream::connect(addr).await.expect("connect");
    let mut stream = connect(tcp, &GrpcOptions::default(), "example.com", false)
        .await
        .expect("connect");
    let mut buf = [0u8; 1];
    let error = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf))
        .await
        .expect("read must not hang")
        .expect_err("UNAVAILABLE must surface as an error");
    assert!(error.to_string().contains("14"), "unexpected: {error}");
}

#[test]
fn hunk_roundtrip_and_multi_hunk_concatenation() {
    let mut encoded = Vec::new();
    super::encode_hunk(b"hello", &mut encoded);
    assert_eq!(super::decode_hunk(&encoded).expect("hunk"), b"hello");

    // MultiHunk is the same field repeated: the byte stream is the
    // concatenation, which the decoder produces.
    let mut multi = Vec::new();
    super::encode_hunk(b"one", &mut multi);
    super::encode_hunk(b"two", &mut multi);
    assert_eq!(super::decode_hunk(&multi).expect("multi"), b"onetwo");

    // Unknown fields are skipped, not rejected.
    let mut with_unknown = vec![0x10, 0x07]; // field 2, varint 7
    with_unknown.extend_from_slice(&encoded);
    assert_eq!(
        super::decode_hunk(&with_unknown).expect("unknown"),
        b"hello"
    );

    assert!(
        super::decode_hunk(&[0x0A, 0x05, b'x']).is_err(),
        "truncated"
    );
    assert!(super::decode_hunk(&[0x78]).is_err(), "bad varint");
}

#[test]
fn tun_path_matches_xray() {
    assert_eq!(tun_path(""), "/GunService/Tun");
    assert_eq!(tun_path("Svc"), "/Svc/Tun");
    assert_eq!(tun_path("/Svc"), "/Svc/Tun");
    assert_eq!(tun_path("with space"), "/with%20space/Tun");
    assert_eq!(tun_path("a/b"), "/a%2Fb/Tun");
}

#[tokio::test]
async fn trailers_only_error_status_is_an_error() {
    let listener = local_listener().await;
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let (_io, _path, _content_type) =
            accept_grpc_with(&listener, &[("grpc-status", "14")], true)
                .await
                .expect("accept");
    });

    let tcp = TcpStream::connect(addr).await.expect("connect");
    let mut stream = connect(tcp, &GrpcOptions::default(), "example.com", false)
        .await
        .expect("headers are awaited lazily");
    let mut buf = [0u8; 1];
    let error = stream
        .read(&mut buf)
        .await
        .expect_err("trailers-only UNAVAILABLE must fail the call");
    assert!(error.to_string().contains("14"), "unexpected: {error}");
}

#[tokio::test]
async fn server_may_withhold_response_headers_until_the_first_message() {
    // Xray's gRPC server sends the response headers only once it has
    // something to say back: the client must be able to write first.
    let listener = local_listener().await;
    let addr = listener.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        let mut connection = h2::server::handshake(tcp).await.expect("h2");
        let (request, mut respond) = connection
            .accept()
            .await
            .expect("request")
            .expect("one request");
        // The connection future must keep being driven for I/O progress.
        tokio::spawn(async move { while connection.accept().await.is_some() {} });
        let mut body = request.into_body();
        let data = body.data().await.expect("data").expect("one frame");
        body.flow_control()
            .release_capacity(data.len())
            .expect("release");
        let response = http::Response::builder()
            .status(200)
            .header("content-type", "application/grpc")
            .body(())
            .expect("response");
        let mut send = respond.send_response(response, false).expect("headers");
        send.send_data(data, false).expect("echo");
        send.send_data(bytes::Bytes::new(), true).expect("end");
    });

    let tcp = TcpStream::connect(addr).await.expect("connect");
    let mut stream = connect(tcp, &GrpcOptions::default(), "example.com", false)
        .await
        .expect("connect must not wait for the response headers");
    stream.write_all(b"x").await.expect("write");
    stream.flush().await.expect("flush");
    let mut reply = [0u8; 1];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut reply))
        .await
        .expect("read must not hang")
        .expect("echo");
    assert_eq!(&reply, b"x");
    server.await.expect("server");
}

/// Xray's gRPC server sends response headers only after it has something to
/// relay: `connect` must not wait for them before the client can write.
#[tokio::test]
async fn response_headers_may_arrive_after_the_first_message() {
    let listener = local_listener().await;
    let addr = listener.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        let mut connection = h2::server::handshake(tcp).await.expect("handshake");
        let (request, mut respond) = connection.accept().await.expect("accept").expect("request");
        tokio::spawn(async move {
            while let Some(result) = connection.accept().await {
                if result.is_err() {
                    return;
                }
            }
        });
        // Read one whole gRPC message before answering: exactly what the
        // VLESS tunnel does (it needs the request header to dial the target).
        let mut body = request.into_body();
        let mut message = Vec::new();
        while message.len() < 5 {
            let data = body.data().await.expect("data").expect("frame");
            message.extend_from_slice(&data);
        }
        let length = u32::from_be_bytes([message[1], message[2], message[3], message[4]]) as usize;
        while message.len() < 5 + length {
            let data = body.data().await.expect("data").expect("frame");
            message.extend_from_slice(&data);
        }
        let response = http::Response::builder()
            .status(200)
            .header("content-type", "application/grpc")
            .body(())
            .expect("response");
        let mut send = respond.send_response(response, false).expect("response");
        send.send_data(bytes::Bytes::from(message), true)
            .expect("echo");
    });

    let tcp = TcpStream::connect(addr).await.expect("connect");
    let mut stream = tokio::time::timeout(
        Duration::from_secs(2),
        connect(tcp, &GrpcOptions::default(), "example.com", false),
    )
    .await
    .expect("connect must not wait for response headers")
    .expect("connect");
    stream.write_all(b"hello").await.expect("write");
    stream.flush().await.expect("flush");
    let mut reply = [0u8; 5];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut reply))
        .await
        .expect("read must not hang")
        .expect("read");
    assert_eq!(&reply, b"hello");
    server.await.expect("server");
}

#[tokio::test]
async fn truncated_message_at_eof_is_an_error() {
    let listener = local_listener().await;
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let (mut io, _path, _content_type) = accept_grpc(&listener).await.expect("accept");
        // Announce ten payload bytes, send one, then end the call cleanly.
        io.write_raw(&[0, 0, 0, 0, 10, b'x']).await.expect("raw");
        io.finish(0).await.expect("finish");
    });

    let tcp = TcpStream::connect(addr).await.expect("connect");
    let mut stream = connect(tcp, &GrpcOptions::default(), "example.com", false)
        .await
        .expect("connect");
    let mut buf = [0u8; 16];
    let error = stream
        .read(&mut buf)
        .await
        .expect_err("a truncated message must not look like a clean EOF");
    assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof);
}

#[tokio::test]
async fn trailers_without_grpc_status_are_an_error() {
    let listener = local_listener().await;
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let (mut io, _path, _content_type) = accept_grpc(&listener).await.expect("accept");
        io.send_trailers(http::HeaderMap::new()).expect("trailers");
    });

    let tcp = TcpStream::connect(addr).await.expect("connect");
    let mut stream = connect(tcp, &GrpcOptions::default(), "example.com", false)
        .await
        .expect("connect");
    let mut buf = [0u8; 16];
    let error = stream
        .read(&mut buf)
        .await
        .expect_err("missing grpc-status must be an error");
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
}

#[tokio::test]
async fn a_pool_reuses_one_h2_connection_for_many_streams() {
    let listener = local_listener().await;
    let addr = listener.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        let mut connection = h2::server::handshake(tcp).await.expect("h2 handshake");
        let mut paths = Vec::new();
        while paths.len() < 2 {
            let Some(request) = connection.accept().await else {
                break;
            };
            let (request, mut respond) = request.expect("request");
            paths.push(request.uri().path().to_string());
            let response = http::Response::builder()
                .status(200)
                .header("content-type", "application/grpc")
                .body(())
                .expect("response");
            drop(respond.send_response(response, false));
        }
        let extra = tokio::time::timeout(Duration::from_millis(300), listener.accept())
            .await
            .is_ok();
        (paths, extra)
    });

    let pool = super::GrpcPool::new();
    let options = GrpcOptions::default();
    let first = pool
        .connect(
            TcpStream::connect(addr).await.expect("tcp"),
            &options,
            "example.com",
            false,
        )
        .await
        .expect("first stream");
    assert_eq!(pool.connections(), 1);
    let second = pool
        .try_stream("example.com", &options, false)
        .expect("second stream on the pooled connection");
    assert_eq!(pool.connections(), 1, "the pool does not dial again");
    drop((first, second));

    let (paths, extra) = server.await.expect("server");
    assert_eq!(paths, vec!["/GunService/Tun".to_string(); 2]);
    assert!(!extra, "a second TCP connection must never be dialed");
}

#[tokio::test]
async fn a_pool_discards_a_connection_the_server_closed() {
    let listener = local_listener().await;
    let addr = listener.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        let mut connection = h2::server::handshake(tcp).await.expect("h2 handshake");
        let _ = connection.accept().await;
        drop(connection);
    });
    let pool = super::GrpcPool::new();
    let options = GrpcOptions::default();
    let stream = pool
        .connect(
            TcpStream::connect(addr).await.expect("tcp"),
            &options,
            "example.com",
            false,
        )
        .await
        .expect("connect");
    drop(stream);
    server.await.expect("server");
    tokio::time::sleep(Duration::from_millis(100)).await;

    assert!(
        pool.try_stream("example.com", &options, false).is_none(),
        "a closed connection is not handed out"
    );
    assert_eq!(pool.connections(), 0, "the dead entry is discarded");
}

#[tokio::test]
async fn clear_closes_idle_pooled_connections() {
    let listener = local_listener().await;
    let addr = listener.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        let mut connection = h2::server::handshake(tcp).await.expect("h2 handshake");
        let _ = connection.accept().await;
        // Hold the connection until the client closes it.
        while let Some(request) = connection.accept().await {
            drop(request);
        }
    });
    let pool = super::GrpcPool::new();
    let options = GrpcOptions::default();
    let stream = pool
        .connect(
            TcpStream::connect(addr).await.expect("tcp"),
            &options,
            "example.com",
            false,
        )
        .await
        .expect("connect");
    drop(stream);
    assert_eq!(pool.clear(), 1);
    assert_eq!(pool.connections(), 0);
    assert!(pool.try_stream("example.com", &options, false).is_none());
    drop(pool);
    let _ = tokio::time::timeout(Duration::from_secs(1), server).await;
}

// --- local Xray interop (ignored; needs the local Xray binary) --------------

#[tokio::test]
#[ignore = "requires Xray; run with --ignored"]
async fn xray_grpc_interop() {
    use std::sync::Arc;

    use svwin_proto::config::{Endpoint, TransportKind};

    use crate::outbound::NoopProtector;
    use crate::outbound::vless::VlessOutbound;
    use crate::transport::tests::{INTEROP_UUID, XrayLab, vless_echo};

    let lab = XrayLab::start(serde_json::json!({
        "network": "grpc",
        "grpcSettings": { "serviceName": "svc" }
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
    .with_transport(TransportKind::Grpc(GrpcOptions {
        service_name: "svc".to_string(),
    }));
    let payload: Vec<u8> = (0..64 * 1024).map(|index| (index % 251) as u8).collect();
    assert_eq!(vless_echo(&outbound, &lab, &payload).await, payload);
}

// --- wrapper throughput bench (ignored) ------------------------------------

/// CPU nanoseconds this process spent running, for µs/MiB.
fn bench_cpu_ns() -> u64 {
    let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
    if unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut usage) } != 0 {
        return 0;
    }
    let ns = |time: libc::timeval| -> u64 {
        (time.tv_sec as u64)
            .saturating_mul(1_000_000_000)
            .saturating_add((time.tv_usec as u64).saturating_mul(1000))
    };
    ns(usage.ru_utime).saturating_add(ns(usage.ru_stime))
}

/// Echoes every gRPC message of one `Tun` call back, framing included.
async fn grpc_echo(mut send: h2::SendStream<bytes::Bytes>, mut body: h2::RecvStream) {
    let mut buffer = bytes::BytesMut::new();
    while let Some(data) = body.data().await {
        let Ok(data) = data else { return };
        if body.flow_control().release_capacity(data.len()).is_err() {
            return;
        }
        buffer.extend_from_slice(&data);
        loop {
            if buffer.len() < 5 {
                break;
            }
            let length = u32::from_be_bytes([buffer[1], buffer[2], buffer[3], buffer[4]]) as usize;
            if buffer.len() < 5 + length {
                break;
            }
            let message = buffer.split_to(5 + length);
            send.reserve_capacity(message.len());
            while send.capacity() == 0 {
                match std::future::poll_fn(|cx| send.poll_capacity(cx)).await {
                    Some(Ok(_)) => {}
                    Some(Err(_)) | None => return,
                }
            }
            if send.send_data(message.freeze(), false).is_err() {
                return;
            }
        }
    }
}

/// 64 KiB writes echoed through one long-lived gRPC call: per-byte cost of
/// the gRPC wrapper (hunk framing, decode copies, h2 flow control).
#[tokio::test]
#[ignore = "bench: cargo test -p svwin-core --lib grpc_wrapper_bench -- --ignored --nocapture"]
async fn grpc_wrapper_bench() {
    let listener = local_listener().await;
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        let _ = tcp.set_nodelay(true);
        let mut connection = h2::server::handshake(tcp).await.expect("h2");
        let (request, mut respond) = connection.accept().await.expect("accept").expect("request");
        tokio::spawn(async move { while connection.accept().await.is_some() {} });
        let response = http::Response::builder()
            .status(200)
            .header("content-type", "application/grpc")
            .body(())
            .expect("response");
        let send = respond.send_response(response, false).expect("headers");
        grpc_echo(send, request.into_body()).await;
    });

    let tcp = TcpStream::connect(addr).await.expect("connect");
    tcp.set_nodelay(true).expect("nodelay");
    let mut stream = connect(tcp, &GrpcOptions::default(), "example.com", false)
        .await
        .expect("connect");
    let chunk = vec![0x5au8; 64 * 1024];
    let mut reply = vec![0u8; chunk.len()];
    let rounds = 512;
    let cpu_start = bench_cpu_ns();
    let started = std::time::Instant::now();
    for _ in 0..rounds {
        stream.write_all(&chunk).await.expect("write");
        stream.flush().await.expect("flush");
        stream.read_exact(&mut reply).await.expect("read");
    }
    let seconds = started.elapsed().as_secs_f64();
    let mib = rounds as f64 * chunk.len() as f64 / (1024.0 * 1024.0);
    let cpu_us_per_mib = (bench_cpu_ns() - cpu_start) as f64 / 1e3 / mib;
    println!(
        "GRPC-BENCH mib_s={:.1} cpu_us_per_mib={cpu_us_per_mib:.1}",
        mib / seconds
    );
}
