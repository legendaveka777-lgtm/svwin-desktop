//! Bounded spider for the REALITY decoy path.
//!
//! When the server routes the handshake to its decoy site, Xray behaves like a
//! browser for one short crawl and never sends proxy data over that session
//! (`docs/design/reality.md` §2.4). This module does the minimal version: one
//! `GET` over the negotiated protocol (HTTP/2 when ALPN agreed on `h2`,
//! HTTP/1.1 otherwise), a hard deadline and a capped response that is thrown
//! away.

use std::io;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Chrome's User-Agent, matching the shaped ClientHello version.
const USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) \
     AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36";

const ACCEPT: &str = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8";
const ACCEPT_LANGUAGE: &str = "en-US,en;q=0.9";
const ACCEPT_ENCODING: &str = "gzip, deflate, br";

/// Upper bound on one spider exchange.
pub const SPIDER_TIMEOUT: Duration = Duration::from_secs(3);

/// Upper bound on the discarded decoy response.
pub const SPIDER_MAX_RESPONSE: usize = 64 * 1024;

/// Sends exactly one `GET path` to `host` over the negotiated ALPN protocol
/// and discards up to [`SPIDER_MAX_RESPONSE`] bytes of the response.
///
/// `path` is `spiderX` from the REALITY options (already validated by the
/// connector). The caller ignores the result: the decoy page is not proxy
/// payload, and errors must not replace the `Decoy` classification. The
/// request is bounded by [`SPIDER_TIMEOUT`] and by the connector's `max_time`
/// deadline.
pub async fn spider<S>(
    stream: &mut S,
    host: &str,
    alpn: Option<&[u8]>,
    path: &str,
) -> io::Result<usize>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let exchange = async {
        if alpn == Some(b"h2") {
            spider_h2(stream, host, path).await
        } else {
            spider_http1(stream, host, path).await
        }
    };
    match tokio::time::timeout(SPIDER_TIMEOUT, exchange).await {
        Ok(result) => result,
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "decoy spider timed out",
        )),
    }
}

/// One HTTP/1.1 request. `host` is a validated DNS server name, so it cannot
/// inject headers.
async fn spider_http1<S>(stream: &mut S, host: &str, path: &str) -> io::Result<usize>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let request = format!(
        "GET {path} HTTP/1.1\r\n\
         Host: {host}\r\n\
         User-Agent: {USER_AGENT}\r\n\
         Accept: {ACCEPT}\r\n\
         Accept-Language: {ACCEPT_LANGUAGE}\r\n\
         Accept-Encoding: {ACCEPT_ENCODING}\r\n\
         Connection: close\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).await?;
    stream.flush().await?;
    read_capped(stream).await
}

/// One HTTP/2 request on an already negotiated `h2` session.
async fn spider_h2<S>(stream: &mut S, host: &str, path: &str) -> io::Result<usize>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // The decoy is an untrusted server: cap decoded headers at 16 KiB so a
    // compressed HEADERS block cannot amplify into unbounded memory (same
    // budget as the proxy transports; docs/bench/memory-budgets.md).
    let mut builder = h2::client::Builder::new();
    builder.max_header_list_size(16 * 1024);
    // The decoy is untrusted and its pushed streams are never consumed:
    // disable server push instead of letting it reserve stream state.
    builder.enable_push(false);
    let (mut send_request, connection) = builder
        .handshake::<_, bytes::Bytes>(stream)
        .await
        .map_err(h2_error)?;
    let uri = format!("https://{host}{path}");
    let request = http::Request::builder()
        .method(http::Method::GET)
        .uri(uri)
        .header(http::header::USER_AGENT, USER_AGENT)
        .header(http::header::ACCEPT, ACCEPT)
        .header(http::header::ACCEPT_LANGUAGE, ACCEPT_LANGUAGE)
        .header(http::header::ACCEPT_ENCODING, ACCEPT_ENCODING)
        .body(())
        .map_err(io::Error::other)?;
    let exchange = async move {
        let (response, _) = send_request.send_request(request, true).map_err(h2_error)?;
        let response = response.await.map_err(h2_error)?;
        let mut body = response.into_body();
        let mut total = 0usize;
        while let Some(chunk) = body.data().await {
            let chunk = chunk.map_err(h2_error)?;
            let len = chunk.len();
            // Return the consumed bytes to the flow-control window: h2 does
            // not release capacity when the `Bytes` is dropped, so a body
            // larger than the initial 64 KiB window would otherwise stall.
            body.flow_control()
                .release_capacity(len)
                .map_err(h2_error)?;
            total += len.min(SPIDER_MAX_RESPONSE - total);
            if total >= SPIDER_MAX_RESPONSE {
                break;
            }
        }
        Ok(total)
    };
    // The connection future drives the session; the exchange ends it by
    // dropping the request sender.
    tokio::pin!(connection);
    tokio::select! {
        result = exchange => result,
        _ = &mut connection => Err(io::Error::new(
            io::ErrorKind::ConnectionAborted,
            "decoy h2 connection closed",
        )),
    }
}

/// Reads and discards at most [`SPIDER_MAX_RESPONSE`] bytes.
async fn read_capped<S>(stream: &mut S) -> io::Result<usize>
where
    S: AsyncRead + Unpin,
{
    let mut total = 0usize;
    let mut buf = [0u8; 4096];
    while total < SPIDER_MAX_RESPONSE {
        let want = (SPIDER_MAX_RESPONSE - total).min(buf.len());
        let read = stream.read(&mut buf[..want]).await?;
        if read == 0 {
            break;
        }
        total += read;
    }
    Ok(total)
}

fn h2_error(err: h2::Error) -> io::Error {
    let message = err.to_string();
    match err.into_io() {
        Some(io) => io,
        None => io::Error::other(message),
    }
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    use super::*;

    #[tokio::test]
    async fn sends_one_h2_get_when_alpn_is_h2() {
        let (mut client, server_io) = duplex(4096);
        let server = tokio::spawn(async move {
            let mut connection = h2::server::handshake(server_io).await.expect("h2 server");
            let request = connection
                .accept()
                .await
                .expect("a request")
                .expect("valid request");
            let (request, mut respond) = request;
            let method = request.method().to_string();
            let path = format!(
                "{}{}",
                request.uri().path(),
                request
                    .uri()
                    .query()
                    .map(|query| format!("?{query}"))
                    .unwrap_or_default()
            );
            let authority = request.uri().authority().map(|a| a.to_string());
            // The spider never consumes pushed streams, so the client must
            // advertise ENABLE_PUSH=0: a decoy that tries to push gets an
            // error instead of reserving stream state.
            let pushed = respond
                .push_request(
                    http::Request::builder()
                        .method(http::Method::GET)
                        .uri("/pushed")
                        .body(())
                        .expect("pushed request"),
                )
                .is_ok();
            let response = http::Response::builder()
                .status(200)
                .body(())
                .expect("response");
            let mut send = respond
                .send_response(response, false)
                .expect("send headers");
            send.send_data(Bytes::from_static(b"ok"), true)
                .expect("send body");
            // Keep polling so the response frames reach the client. A reset
            // session makes `accept` yield `Err` forever, so stop there.
            while let Some(result) = connection.accept().await {
                if result.is_err() {
                    break;
                }
            }
            (method, path, authority, pushed)
        });

        let total = spider(&mut client, "decoy.example", Some(b"h2"), "/probe?x=1")
            .await
            .expect("h2 spider");
        assert_eq!(total, 2);
        // Closing the client half lets the server's accept loop finish.
        drop(client);
        let (method, path, authority, pushed) = server.await.expect("server task");
        assert_eq!(method, "GET");
        assert_eq!(path, "/probe?x=1");
        assert_eq!(authority.as_deref(), Some("decoy.example"));
        assert!(!pushed, "the spider must advertise ENABLE_PUSH=0");
    }

    /// A decoy that accepts the request but never answers is bounded by
    /// [`SPIDER_TIMEOUT`]; paused time keeps the test instant.
    #[tokio::test(start_paused = true)]
    async fn times_out_when_the_decoy_does_not_answer() {
        let (mut client, _server) = duplex(1024);
        let started = tokio::time::Instant::now();
        let err = spider(&mut client, "decoy.example", None, "/")
            .await
            .expect_err("no response must time out");
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
        assert_eq!(started.elapsed(), SPIDER_TIMEOUT);
    }

    /// A response body larger than the cap is read up to exactly the cap.
    #[tokio::test]
    async fn h2_body_is_capped() {
        let (mut client, server_io) = duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let mut connection = h2::server::handshake(server_io).await.expect("h2 server");
            let request = connection
                .accept()
                .await
                .expect("a request")
                .expect("valid request");
            let (_, mut respond) = request;
            let response = http::Response::builder()
                .status(200)
                .body(())
                .expect("response");
            let mut send = respond
                .send_response(response, false)
                .expect("send headers");
            // Queue more than the cap, respecting the flow-control window.
            // Polling `accept` drives the connection: it flushes frames and
            // processes the client's window updates.
            let mut remaining = 2 * SPIDER_MAX_RESPONSE;
            while remaining > 0 {
                send.reserve_capacity(remaining.min(16 * 1024));
                let capacity = tokio::select! {
                    capacity = std::future::poll_fn(|cx| send.poll_capacity(cx)) => {
                        match capacity {
                            Some(Ok(capacity)) => capacity,
                            _ => break,
                        }
                    }
                    accepted = connection.accept() => {
                        if accepted.is_none() {
                            break;
                        }
                        continue;
                    }
                };
                let len = capacity.min(remaining);
                if len == 0 {
                    // Zero window: yield so the client can read and send a
                    // window update, and poll the connection to process it.
                    tokio::select! {
                        accepted = connection.accept() => {
                            if accepted.is_none() {
                                break;
                            }
                        }
                        _ = tokio::task::yield_now() => {}
                    }
                    continue;
                }
                if send.send_data(Bytes::from(vec![b'x'; len]), false).is_err() {
                    break;
                }
                remaining -= len;
            }
            // Keep flushing until the client closes the session. A reset
            // session makes `accept` yield `Err` forever, so stop there.
            while let Some(result) = connection.accept().await {
                if result.is_err() {
                    break;
                }
            }
        });

        let total = spider(&mut client, "decoy.example", Some(b"h2"), "/")
            .await
            .expect("h2 spider");
        assert_eq!(total, SPIDER_MAX_RESPONSE);
        // Closing the client half lets the server's connection loop finish.
        drop(client);
        server.await.expect("server task");
    }

    #[tokio::test]
    async fn sends_one_http1_get_without_h2_alpn() {
        let (mut client, mut server) = duplex(1024);
        let task = tokio::spawn(async move {
            let mut request = Vec::new();
            let mut buf = [0u8; 512];
            loop {
                let read = server.read(&mut buf).await.expect("read request");
                request.extend_from_slice(&buf[..read]);
                if request.windows(4).any(|window| window == b"\r\n\r\n") {
                    break;
                }
            }
            // More than the cap, in chunks.
            let chunk = vec![b'x'; 8192];
            for _ in 0..(SPIDER_MAX_RESPONSE / chunk.len() + 2) {
                if server.write_all(&chunk).await.is_err() {
                    break;
                }
            }
            request
        });

        let total = spider(&mut client, "decoy.example", Some(b"http/1.1"), "/")
            .await
            .expect("spider");
        // The spider stopped at the cap; closing the client half unblocks the
        // server's remaining writes.
        drop(client);
        let request = task.await.expect("server task");
        let text = String::from_utf8_lossy(&request);
        assert_eq!(text.matches("GET ").count(), 1, "one request only: {text}");
        assert!(text.starts_with("GET / HTTP/1.1\r\n"), "{text}");
        assert!(text.contains("Host: decoy.example\r\n"), "{text}");
        assert_eq!(total, SPIDER_MAX_RESPONSE);
    }
}
