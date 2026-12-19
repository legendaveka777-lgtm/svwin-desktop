//! T520: inbound stress and edge cases of the loopback HTTP proxy.
//!
//! Everything is loopback: the proxy dials local origin/echo servers through a
//! direct outbound. The heavy series are `#[ignore]`d so the normal suite
//! stays quick; run them explicitly:
//!
//! `cargo test -p svwin-desktop --test http_proxy_stress -- --ignored --test-threads=1`

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use svwin_core::outbound::{DirectOutbound, NoopProtector, Outbound};
use svwin_desktop::http_proxy::{self, ProxyHandle};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;

fn direct() -> Arc<dyn Outbound> {
    Arc::new(DirectOutbound::new(Arc::new(NoopProtector)))
}

async fn proxy() -> ProxyHandle {
    http_proxy::spawn(direct()).await.expect("proxy")
}

/// TCP echo server: every connection is echoed until EOF.
async fn echo_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("echo");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buffer = [0u8; 8192];
                loop {
                    match socket.read(&mut buffer).await {
                        Ok(0) | Err(_) => return,
                        Ok(read) => {
                            if socket.write_all(&buffer[..read]).await.is_err() {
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

/// TCP echo server bound to IPv6 loopback, or `None` when unavailable.
async fn echo_server_v6() -> Option<SocketAddr> {
    let listener = TcpListener::bind("[::1]:0").await.ok()?;
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buffer = [0u8; 8192];
                loop {
                    match socket.read(&mut buffer).await {
                        Ok(0) | Err(_) => return,
                        Ok(read) => {
                            if socket.write_all(&buffer[..read]).await.is_err() {
                                return;
                            }
                        }
                    }
                }
            });
        }
    });
    Some(addr)
}

/// Origin that records every request head it sees and answers `200` with an
/// empty body. Returns its address and a shared log.
async fn recording_origin() -> (SocketAddr, Arc<std::sync::Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("origin");
    let addr = listener.local_addr().expect("addr");
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let sink = Arc::clone(&log);
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            let sink = Arc::clone(&sink);
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    match socket.read(&mut byte).await {
                        Ok(0) | Err(_) => return,
                        Ok(_) => head.push(byte[0]),
                    }
                }
                sink.lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .push(String::from_utf8_lossy(&head).into_owned());
                let _ = socket
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                    .await;
            });
        }
    });
    (addr, log)
}

/// Sends `head` and reads the whole response head.
async fn exchange(proxy: SocketAddr, head: &str) -> (TcpStream, Vec<u8>) {
    let mut client = TcpStream::connect(proxy).await.expect("client");
    client.write_all(head.as_bytes()).await.expect("write");
    let mut reply = Vec::new();
    let mut byte = [0u8; 1];
    while !reply.ends_with(b"\r\n\r\n") {
        let read = tokio::time::timeout(Duration::from_secs(5), client.read(&mut byte))
            .await
            .expect("reply timeout")
            .expect("reply read");
        if read == 0 {
            break;
        }
        reply.push(byte[0]);
    }
    (client, reply)
}

fn reply_line(reply: &[u8]) -> String {
    String::from_utf8_lossy(reply)
        .lines()
        .next()
        .unwrap_or_default()
        .to_owned()
}

/// CONNECT to `target`, then exchange `payload` through the tunnel.
async fn tunnel_round_trip(proxy: SocketAddr, target: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut client = TcpStream::connect(proxy).await.expect("client");
    let head = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
    client.write_all(head.as_bytes()).await.expect("head");
    let mut reply = [0u8; 39];
    client.read_exact(&mut reply).await.expect("reply");
    assert_eq!(&reply, b"HTTP/1.1 200 Connection Established\r\n\r\n");
    client.write_all(payload).await.expect("payload");
    let mut echoed = vec![0u8; payload.len()];
    client.read_exact(&mut echoed).await.expect("echo");
    echoed
}

// --------------------------------------------------------------- edge cases

#[tokio::test]
async fn connect_authority_edges_are_answered_not_hung() {
    let proxy = proxy().await;
    let echo = echo_server().await;
    let closed = {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("closed");
        listener.local_addr().expect("addr").port()
    };

    // A well-formed authority to a closed port: dial fails, 502.
    let (_client, reply) = exchange(
        proxy.addr,
        &format!("CONNECT 127.0.0.1:{closed} HTTP/1.1\r\n\r\n"),
    )
    .await;
    assert!(reply.starts_with(b"HTTP/1.1 502"), "{}", reply_line(&reply));

    // Missing port, empty host, port overflow: answered, never 200.
    for authority in [
        "127.0.0.1",
        "[::1]",
        ":443",
        "127.0.0.1:65536",
        "127.0.0.1:http",
    ] {
        let (_client, reply) =
            exchange(proxy.addr, &format!("CONNECT {authority} HTTP/1.1\r\n\r\n")).await;
        assert!(
            !reply.starts_with(b"HTTP/1.1 200"),
            "{authority} must not succeed"
        );
    }

    // Port 0 and the max port parse and are left to the dialer.
    for port in [0u16, 65535] {
        let (_client, reply) = exchange(
            proxy.addr,
            &format!("CONNECT 127.0.0.1:{port} HTTP/1.1\r\n\r\n"),
        )
        .await;
        assert!(!reply.starts_with(b"HTTP/1.1 200"), "port {port}");
    }

    // A bracketed IPv6 target works when the host has IPv6 loopback.
    if let Some(echo6) = echo_server_v6().await {
        let echoed = tunnel_round_trip(proxy.addr, echo6, b"v6-through-connect").await;
        assert_eq!(&echoed, b"v6-through-connect");
    }

    // The proxy stays usable for a normal target after all the edges.
    let echoed = tunnel_round_trip(proxy.addr, echo, b"still-alive").await;
    assert_eq!(&echoed, b"still-alive");
}

#[tokio::test]
async fn absolute_form_edges_are_rewritten() {
    let proxy = proxy().await;
    let (origin, log) = recording_origin().await;

    // Query preserved, no path becomes "/", HTTP/1.0 stays 1.0.
    exchange(
        proxy.addr,
        &format!("GET http://{origin}/sub?token=1 HTTP/1.1\r\nHost: {origin}\r\n\r\n"),
    )
    .await;
    exchange(proxy.addr, &format!("GET http://{origin} HTTP/1.0\r\n\r\n")).await;
    // Origin-form is invalid for a proxy: 400, nothing reaches the origin.
    let (_client, reply) = exchange(proxy.addr, "GET /origin-form HTTP/1.1\r\n\r\n").await;
    assert_eq!(reply_line(&reply), "HTTP/1.1 400 Bad Request");

    let seen = log
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .clone();
    assert_eq!(seen.len(), 2, "{seen:?}");
    assert!(
        seen[0].starts_with("GET /sub?token=1 HTTP/1.1\r\n"),
        "{}",
        seen[0]
    );
    assert!(seen[1].starts_with("GET / HTTP/1.0\r\n"), "{}", seen[1]);
}

#[tokio::test]
async fn connect_pipelined_megabyte_is_forwarded() {
    let proxy = proxy().await;
    let echo = echo_server().await;
    let mut client = TcpStream::connect(proxy.addr).await.expect("client");
    let payload: Vec<u8> = (0..1024 * 1024).map(|index| (index % 251) as u8).collect();
    let mut blob = format!("CONNECT {echo} HTTP/1.1\r\n\r\n").into_bytes();
    blob.extend_from_slice(&payload);
    client.write_all(&blob).await.expect("blob");
    let mut reply = [0u8; 39];
    client.read_exact(&mut reply).await.expect("reply");
    let mut echoed = vec![0u8; payload.len()];
    client.read_exact(&mut echoed).await.expect("echo");
    assert_eq!(echoed, payload);
}

#[tokio::test]
async fn upload_half_close_still_gets_the_whole_echo() {
    let proxy = proxy().await;
    let echo = echo_server().await;
    let mut client = TcpStream::connect(proxy.addr).await.expect("client");
    let head = format!("CONNECT {echo} HTTP/1.1\r\n\r\n");
    client.write_all(head.as_bytes()).await.expect("head");
    let mut reply = [0u8; 39];
    client.read_exact(&mut reply).await.expect("reply");
    let payload: Vec<u8> = (0..8 * 1024 * 1024)
        .map(|index| (index % 253) as u8)
        .collect();
    client.write_all(&payload).await.expect("upload");
    client.shutdown().await.expect("half close");
    let mut echoed = vec![0u8; payload.len()];
    client
        .read_exact(&mut echoed)
        .await
        .expect("echo after FIN");
    assert_eq!(echoed, payload);
}

#[tokio::test]
async fn smuggled_framing_is_forwarded_not_interpreted() {
    let proxy = proxy().await;
    let (origin, log) = recording_origin().await;
    // Conflicting framing and a second request in the body: the proxy must
    // relay the bytes unchanged, it never parses bodies.
    let smuggled = format!(
        "POST http://{origin}/x HTTP/1.1\r\nHost: {origin}\r\nContent-Length: 5\r\n\
         Transfer-Encoding: chunked\r\n\r\n0\r\n\r\nGET /sneak HTTP/1.1\r\nHost: {origin}\r\n\r\n"
    );
    let mut client = TcpStream::connect(proxy.addr).await.expect("client");
    client.write_all(smuggled.as_bytes()).await.expect("write");
    let mut reply = Vec::new();
    let mut byte = [0u8; 1];
    while !reply.ends_with(b"\r\n\r\n") {
        if client.read(&mut byte).await.expect("reply") == 0 {
            break;
        }
        reply.push(byte[0]);
    }
    // The origin answers the first head; the leftover bytes are whatever the
    // origin does with them - the proxy itself must not have consumed them.
    let seen = log
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .clone();
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert!(seen[0].contains("Content-Length: 5"), "{}", seen[0]);
    assert!(
        seen[0].contains("Transfer-Encoding: chunked"),
        "{}",
        seen[0]
    );
    assert!(
        !seen[0].contains("/sneak"),
        "the proxy forwarded a second head: {}",
        seen[0]
    );
}

#[tokio::test]
async fn head_limits_are_enforced_over_a_real_socket() {
    let proxy = proxy().await;
    // A head just under the limit is accepted (CONNECT ignores its headers).
    let echo = echo_server().await;
    let padding = "X".repeat(15 * 1024);
    let echoed = tunnel_round_trip_padded(proxy.addr, echo, &padding, b"under-limit").await;
    assert_eq!(&echoed, b"under-limit");

    // Over the limit: answered with 400 instead of a silent drop.
    let mut client = TcpStream::connect(proxy.addr).await.expect("client");
    client
        .write_all(&vec![b'A'; 17 * 1024])
        .await
        .expect("oversized");
    let mut reply = Vec::new();
    let mut byte = [0u8; 1];
    while !reply.ends_with(b"\r\n\r\n") {
        if client.read(&mut byte).await.expect("reply") == 0 {
            break;
        }
        reply.push(byte[0]);
    }
    assert_eq!(reply_line(&reply), "HTTP/1.1 400 Bad Request");
}

async fn tunnel_round_trip_padded(
    proxy: SocketAddr,
    target: SocketAddr,
    padding: &str,
    payload: &[u8],
) -> Vec<u8> {
    let mut client = TcpStream::connect(proxy).await.expect("client");
    let head = format!("CONNECT {target} HTTP/1.1\r\nX-Pad: {padding}\r\n\r\n");
    client.write_all(head.as_bytes()).await.expect("head");
    let mut reply = [0u8; 39];
    client.read_exact(&mut reply).await.expect("reply");
    client.write_all(payload).await.expect("payload");
    let mut echoed = vec![0u8; payload.len()];
    client.read_exact(&mut echoed).await.expect("echo");
    echoed
}

#[tokio::test]
async fn upstream_reset_ends_the_client_stream() {
    let proxy = proxy().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("origin");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let (socket, _) = listener.accept().await.expect("accept");
        #[allow(deprecated)]
        socket
            .set_linger(Some(Duration::ZERO))
            .expect("linger for a reset");
        drop(socket);
    });
    let mut client = TcpStream::connect(proxy.addr).await.expect("client");
    let head = format!("CONNECT {addr} HTTP/1.1\r\n\r\n");
    client.write_all(head.as_bytes()).await.expect("head");
    let mut all = Vec::new();
    let mut buffer = [0u8; 1024];
    let mut ended = false;
    loop {
        match tokio::time::timeout(Duration::from_secs(5), client.read(&mut buffer)).await {
            Ok(Ok(0)) | Ok(Err(_)) => {
                ended = true;
                break;
            }
            Ok(Ok(read)) => all.extend_from_slice(&buffer[..read]),
            Err(_) => break,
        }
    }
    let text = String::from_utf8_lossy(&all);
    // The reset may land before the dial (502) or after the tunnel reply
    // (200); either way the client stream must end instead of hanging.
    assert!(
        text.starts_with("HTTP/1.1 200") || text.starts_with("HTTP/1.1 502"),
        "unexpected reply: {text:?}"
    );
    assert!(
        ended,
        "the client stream must end after an upstream reset: {text:?}"
    );
}

/// A downlink FIN from the origin is a half-close: the uplink stays usable.
#[tokio::test]
async fn upstream_half_close_keeps_the_uplink_open() {
    let proxy = proxy().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("origin");
    let addr = listener.local_addr().expect("addr");
    let received = Arc::new(std::sync::Mutex::new(Vec::new()));
    let sink = Arc::clone(&received);
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("accept");
        socket.write_all(b"banner").await.expect("banner");
        socket.shutdown().await.expect("half close");
        let mut buffer = [0u8; 64];
        loop {
            match socket.read(&mut buffer).await {
                Ok(0) | Err(_) => break,
                Ok(read) => sink
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .extend_from_slice(&buffer[..read]),
            }
        }
    });
    let mut client = TcpStream::connect(proxy.addr).await.expect("client");
    let head = format!("CONNECT {addr} HTTP/1.1\r\n\r\n");
    client.write_all(head.as_bytes()).await.expect("head");
    let mut reply = [0u8; 39];
    client.read_exact(&mut reply).await.expect("reply");
    let mut banner = [0u8; 6];
    client.read_exact(&mut banner).await.expect("banner");
    assert_eq!(&banner, b"banner");
    let mut eof = [0u8; 1];
    assert_eq!(client.read(&mut eof).await.expect("eof"), 0);
    client
        .write_all(b"request-after-fin")
        .await
        .expect("uplink after the downlink FIN");
    client.shutdown().await.expect("half close");
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while received
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .len()
        < "request-after-fin".len()
    {
        assert!(
            std::time::Instant::now() < deadline,
            "the uplink was cut by the downlink FIN"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        &received.lock().unwrap_or_else(|error| error.into_inner())[..],
        b"request-after-fin"
    );
}

/// A plain request body sent after the head is relayed to the origin.
#[tokio::test]
async fn plain_request_body_is_forwarded() {
    let proxy = proxy().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("origin");
    let addr = listener.local_addr().expect("addr");
    let body = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("accept");
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            socket.read_exact(&mut byte).await.expect("head");
            head.push(byte[0]);
        }
        let mut body = [0u8; 5];
        socket.read_exact(&mut body).await.expect("body");
        socket
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n")
            .await
            .expect("reply");
        socket.write_all(&body).await.expect("echo body");
        body
    });
    let mut client = TcpStream::connect(proxy.addr).await.expect("client");
    let head =
        format!("POST http://{addr}/upload HTTP/1.1\r\nHost: {addr}\r\nContent-Length: 5\r\n\r\n");
    client.write_all(head.as_bytes()).await.expect("head");
    tokio::time::sleep(Duration::from_millis(20)).await;
    client.write_all(b"hello").await.expect("body");
    let mut reply = Vec::new();
    let mut byte = [0u8; 1];
    while !reply.ends_with(b"\r\n\r\n") {
        client.read_exact(&mut byte).await.expect("reply");
        reply.push(byte[0]);
    }
    assert_eq!(
        String::from_utf8_lossy(&reply)
            .lines()
            .next()
            .unwrap_or_default(),
        "HTTP/1.1 200 OK"
    );
    let mut echoed = [0u8; 5];
    client.read_exact(&mut echoed).await.expect("echoed body");
    assert_eq!(&echoed, b"hello");
    assert_eq!(&body.await.expect("origin")[..], b"hello");
}

// ------------------------------------------------------------- stress series

/// 500 simultaneous CONNECTs, each echoing a distinct 4 KiB payload.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "stress: run with --ignored"]
async fn stress_500_parallel_connect() {
    let proxy = proxy().await;
    let echo = echo_server().await;
    let addr = proxy.addr;
    let mut clients = JoinSet::new();
    for index in 0..500u32 {
        clients.spawn(async move {
            let payload: Vec<u8> = (0..4096u32)
                .map(|offset| (index.wrapping_mul(31).wrapping_add(offset) % 251) as u8)
                .collect();
            let echoed = tunnel_round_trip(addr, echo, &payload).await;
            assert_eq!(echoed, payload, "client {index} corrupted");
        });
    }
    let mut done = 0;
    while let Some(joined) = clients.join_next().await {
        joined.expect("client");
        done += 1;
    }
    assert_eq!(done, 500);
}

/// 1000 short plain-HTTP requests, 50 at a time, each on its own connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "stress: run with --ignored"]
async fn stress_1000_short_plain_requests() {
    let proxy = proxy().await;
    let (origin, log) = recording_origin().await;
    let addr = proxy.addr;
    let answered = Arc::new(AtomicUsize::new(0));
    for _batch in 0..20 {
        let mut clients = JoinSet::new();
        for _ in 0..50 {
            let answered = Arc::clone(&answered);
            clients.spawn(async move {
                let mut client = TcpStream::connect(addr).await.expect("client");
                let head = format!("GET http://{origin}/one HTTP/1.1\r\nHost: {origin}\r\n\r\n");
                client.write_all(head.as_bytes()).await.expect("write");
                let mut reply = [0u8; 38];
                client.read_exact(&mut reply).await.expect("reply");
                assert_eq!(&reply, b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
                answered.fetch_add(1, Ordering::Relaxed);
            });
        }
        while let Some(joined) = clients.join_next().await {
            joined.expect("client");
        }
    }
    assert_eq!(answered.load(Ordering::Relaxed), 1000);
    assert_eq!(
        log.lock().unwrap_or_else(|error| error.into_inner()).len(),
        1000
    );
}

/// 500 simultaneous plain-HTTP requests through the proxy.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "stress: run with --ignored"]
async fn stress_500_parallel_plain_requests() {
    let proxy = proxy().await;
    let (origin, log) = recording_origin().await;
    let addr = proxy.addr;
    let mut clients = JoinSet::new();
    for _ in 0..500 {
        clients.spawn(async move {
            let mut client = TcpStream::connect(addr).await.expect("client");
            let head = format!("GET http://{origin}/parallel HTTP/1.1\r\nHost: {origin}\r\n\r\n");
            client.write_all(head.as_bytes()).await.expect("write");
            let mut reply = [0u8; 38];
            client.read_exact(&mut reply).await.expect("reply");
            assert_eq!(&reply, b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        });
    }
    while let Some(joined) = clients.join_next().await {
        joined.expect("client");
    }
    assert_eq!(
        log.lock().unwrap_or_else(|error| error.into_inner()).len(),
        500
    );
}

/// Descriptors and tasks do not accumulate over 1000 proxied connections.
/// Run alone (`--test-threads=1`) so no other test owns descriptors.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "stress: run with --ignored --test-threads=1"]
async fn stress_descriptors_return_after_a_thousand_connections() {
    let proxy = proxy().await;
    let echo = echo_server().await;
    let addr = proxy.addr;
    let baseline = std::fs::read_dir("/proc/self/fd").expect("fd").count();
    for batch in 0..10 {
        let mut clients = JoinSet::new();
        for _ in 0..100 {
            clients.spawn(async move {
                tunnel_round_trip(addr, echo, b"ping").await;
            });
        }
        while let Some(joined) = clients.join_next().await {
            joined.expect("client");
        }
        let _ = batch;
    }
    // Give the relay tasks a moment to observe the closes.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let after = std::fs::read_dir("/proc/self/fd").expect("fd").count();
    assert!(
        after <= baseline + 8,
        "descriptors leaked: baseline {baseline}, after {after}"
    );
}
