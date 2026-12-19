//! Host tests for the XHTTP transport against local HTTP/1.1 and h2 servers.

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use svwin_proto::config::{
    HttpOptions, XhttpDataPlacement, XhttpExtra, XhttpMode, XhttpPadding, XhttpPaddingMethod,
    XhttpPaddingPlacement, XhttpUplinkMethod,
};
use svwin_proto::vless::{VLESS_VERSION, VlessError, VlessRequestHeader, VlessResponseHeader};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

use super::{
    Base, ChunkedDecoder, H1, H1PacketUp, H1Pool, H1PoolConfig, H1Reader, H1Up, H2Pool,
    HttpVersion, MAX_BUFFER, MAX_CHUNK_LINE, MAX_INFLIGHT, MAX_PACKET, MAX_SESSIONS_PER_CONN,
    PacketState, PoolConfig, WINDOW, XhttpError, XmuxConfig, connect, connect_h1_pooled,
    connect_with_dialer, connect_with_dialer_key_pooled, encode_chunk, packet_request,
};
use crate::waker::WriteWaker;

// --- h2 echo server ---------------------------------------------------------

/// Knobs of the mock XHTTP server.
#[derive(Clone, Default)]
pub(crate) struct ServerBehavior {
    /// Answer the stream-one POST with 404.
    pub(crate) reject_stream_one: bool,
    /// Never answer the stream-one POST.
    pub(crate) silent_stream_one: bool,
    /// Answer the stream-up POST with 400.
    pub(crate) reject_stream_up: bool,
    /// Status used by `reject_stream_one`/`reject_stream_up` instead of the
    /// defaults (404/400); 0 keeps the defaults.
    pub(crate) reject_status: u16,
    /// Answer packet-up POSTs with 500.
    pub(crate) fail_upload_posts: bool,
    /// Accept packet-up POSTs but never read their body or answer them.
    pub(crate) stall_upload_posts: bool,
    /// Packet-up POSTs wait for a permit before reading their body and
    /// answering (the upload window stays closed until it is given).
    pub(crate) upload_gate: Option<Arc<tokio::sync::Semaphore>>,
    /// Read one body frame of a packet-up POST, then reset the stream.
    pub(crate) abort_upload_posts: bool,
    /// Never send the download response head.
    pub(crate) silent_download: bool,
    /// Bytes of padding written into the stream-up upload response.
    pub(crate) upload_response_padding: usize,
    /// Bytes the download GET streams before it starts forwarding session data.
    pub(crate) download_bytes: usize,
    /// On stream-one, speak VLESS: answer the header, then echo.
    pub(crate) vless: bool,
}

/// One request as seen by the mock server.
#[derive(Debug, Clone)]
pub(crate) struct Recorded {
    pub(crate) method: String,
    pub(crate) path: String,
    pub(crate) authority: Option<String>,
    pub(crate) referer: Option<String>,
    pub(crate) content_type: Option<String>,
    /// Every header, lowercased names, in wire order.
    pub(crate) headers: Vec<(String, String)>,
}

impl Recorded {
    pub(crate) fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }
}

/// Address of the mock server and the requests it recorded.
pub(crate) struct XhttpEchoServer {
    pub(crate) addr: std::net::SocketAddr,
    pub(crate) requests: mpsc::UnboundedReceiver<Recorded>,
    /// Bytes the server has managed to hand to h2 for the download stream.
    pub(crate) downloaded: Arc<std::sync::atomic::AtomicUsize>,
    /// TCP connections accepted so far (h2 connection reuse makes this count
    /// differ from the number of XHTTP sessions).
    pub(crate) accepted: Arc<std::sync::atomic::AtomicUsize>,
    /// Drops every open h2 connection (and future ones while `true`).
    pub(crate) close: tokio::sync::watch::Sender<bool>,
}

/// Starts an h2 XHTTP echo server on localhost.
///
/// It keeps accepting connections: the mode cache is process-wide, so a test
/// opens a second connection to the same server.
pub(crate) async fn spawn_h2_echo(behavior: ServerBehavior) -> XhttpEchoServer {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let (tx, requests) = mpsc::unbounded_channel();
    let downloaded = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counter = downloaded.clone();
    let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let accepts = accepted.clone();
    let (close, close_rx) = tokio::sync::watch::channel(false);
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            // Like production sockets (outbound/mod.rs): no Nagle stalls.
            let _ = tcp.set_nodelay(true);
            accepts.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let records = tx.clone();
            let downloaded = counter.clone();
            let closed = close_rx.clone();
            let behavior = behavior.clone();
            tokio::spawn(async move {
                let _ = serve_h2(tcp, behavior, records, downloaded, closed).await;
            });
        }
    });
    XhttpEchoServer {
        addr,
        requests,
        downloaded,
        accepted,
        close,
    }
}

#[derive(Default)]
struct Sessions {
    map: HashMap<String, Session>,
}

struct Session {
    tx: mpsc::UnboundedSender<Bytes>,
    rx: Option<mpsc::UnboundedReceiver<Bytes>>,
}

fn session_sender(sessions: &Mutex<Sessions>, id: &str) -> mpsc::UnboundedSender<Bytes> {
    let mut sessions = sessions.lock().expect("sessions lock");
    let session = sessions.map.entry(id.to_string()).or_insert_with(|| {
        let (tx, rx) = mpsc::unbounded_channel();
        Session { tx, rx: Some(rx) }
    });
    session.tx.clone()
}

fn take_receiver(sessions: &Mutex<Sessions>, id: &str) -> Option<mpsc::UnboundedReceiver<Bytes>> {
    let mut sessions = sessions.lock().expect("sessions lock");
    let session = sessions.map.entry(id.to_string()).or_insert_with(|| {
        let (tx, rx) = mpsc::unbounded_channel();
        Session { tx, rx: Some(rx) }
    });
    session.rx.take()
}

async fn serve_h2(
    stream: TcpStream,
    behavior: ServerBehavior,
    records: mpsc::UnboundedSender<Recorded>,
    downloaded: Arc<std::sync::atomic::AtomicUsize>,
    mut closed: tokio::sync::watch::Receiver<bool>,
) -> Result<(), h2::Error> {
    let mut connection = h2::server::handshake(stream).await?;
    let sessions = Arc::new(Mutex::new(Sessions::default()));
    loop {
        let request = tokio::select! {
            changed = closed.changed() => {
                if changed.is_err() || *closed.borrow() {
                    return Ok(());
                }
                continue;
            }
            request = connection.accept() => request,
        };
        let Some(request) = request else {
            return Ok(());
        };
        let (request, respond) = request?;
        let sessions = sessions.clone();
        let records = records.clone();
        let downloaded = downloaded.clone();
        let behavior = behavior.clone();
        tokio::spawn(async move {
            let _ = handle_request(request, respond, behavior, sessions, records, downloaded).await;
        });
    }
}

async fn handle_request(
    request: http::Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
    behavior: ServerBehavior,
    sessions: Arc<Mutex<Sessions>>,
    records: mpsc::UnboundedSender<Recorded>,
    downloaded: Arc<std::sync::atomic::AtomicUsize>,
) -> Result<(), h2::Error> {
    let method = request.method().clone();
    let path = request.uri().path().to_string();
    let _ = records.send(Recorded {
        method: method.to_string(),
        path: path.clone(),
        authority: request.uri().authority().map(ToString::to_string),
        referer: header(&request, "referer"),
        content_type: header(&request, "content-type"),
        headers: request
            .headers()
            .iter()
            .map(|(name, value)| {
                (
                    name.as_str().to_ascii_lowercase(),
                    value.to_str().unwrap_or_default().to_string(),
                )
            })
            .collect(),
    });

    let mut segments = path.trim_start_matches('/').split('/');
    let _base = segments.next();
    let session = segments
        .next()
        .filter(|part| !part.is_empty())
        .map(str::to_string);
    let seq = segments
        .next()
        .filter(|part| !part.is_empty())
        .map(str::to_string);

    if method == http::Method::GET
        && let Some(session) = &session
        && seq.is_some()
    {
        // GET uplink (`uplinkHTTPMethod: GET`): the payload travels in
        // `<uplinkDataKey>-<i>` headers, base64url-encoded and chunked.
        use base64::Engine as _;
        let mut encoded = String::new();
        for index in 0.. {
            let Some(chunk) = header(&request, &format!("x-session-token-{index}")) else {
                break;
            };
            encoded.push_str(&chunk);
        }
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(encoded)
            .expect("header payload");
        let _ = session_sender(&sessions, session).send(Bytes::from(payload));
        let response = http::Response::builder()
            .status(200)
            .body(())
            .expect("response");
        let _ = respond.send_response(response, true);
        return Ok(());
    }

    if method == http::Method::GET {
        if behavior.silent_download {
            std::future::pending::<()>().await;
        }
        let id = session.unwrap_or_default();
        let mut receiver = take_receiver(&sessions, &id).expect("download channel");
        let response = http::Response::builder()
            .status(200)
            .header("content-type", "text/event-stream")
            .body(())
            .expect("response");
        let mut send = respond.send_response(response, false)?;
        if behavior.download_bytes > 0 {
            // A slow (or absent) reader: this loop blocks once the h2 flow
            // control window is exhausted instead of buffering without bound.
            let chunk = vec![b'D'; 16 * 1024];
            let mut left = behavior.download_bytes;
            while left > 0 {
                let take = left.min(chunk.len());
                write_data(&mut send, &chunk[..take]).await?;
                downloaded.fetch_add(take, std::sync::atomic::Ordering::Relaxed);
                left -= take;
            }
        }
        while let Some(data) = receiver.recv().await {
            write_data(&mut send, &data).await?;
        }
        return Ok(());
    }

    if method != http::Method::POST {
        return Ok(());
    }
    let mut body = request.into_body();
    let Some(session) = session else {
        // stream-one: one bidirectional POST
        if behavior.silent_stream_one {
            std::future::pending::<()>().await;
        }
        if behavior.reject_stream_one {
            let status = if behavior.reject_status == 0 {
                404
            } else {
                behavior.reject_status
            };
            let response = http::Response::builder()
                .status(status)
                .body(())
                .expect("response");
            let _ = respond.send_response(response, true);
            return Ok(());
        }
        let response = http::Response::builder()
            .status(200)
            .body(())
            .expect("response");
        let mut send = respond.send_response(response, false)?;
        if behavior.vless {
            vless_stream_one(&mut body, &mut send).await?;
        } else {
            echo_body(&mut body, &mut send).await?;
        }
        // End the response cleanly: dropping a SendStream would reset it.
        send.send_data(Bytes::new(), true)?;
        return Ok(());
    };

    if seq.is_some() {
        // packet-up upload
        if let Some(gate) = &behavior.upload_gate {
            // Hold the body unread (and the upload window closed) until the
            // test releases the permit.
            let _permit = gate.acquire().await.expect("upload gate");
        }
        if behavior.stall_upload_posts {
            // Keep the stream open without consuming the body: the client's
            // upload window and its own buffer must stop it from growing.
            std::future::pending::<()>().await;
        }
        if behavior.abort_upload_posts {
            // Consume one frame, then drop the body and the response: h2 sends
            // RST_STREAM, which the client must surface as an upload error.
            let _ = body.data().await;
            return Ok(());
        }
        let mut payload = BytesMut::new();
        while let Some(data) = body.data().await {
            let data = data?;
            body.flow_control().release_capacity(data.len())?;
            payload.extend_from_slice(&data);
        }
        if behavior.fail_upload_posts {
            let response = http::Response::builder()
                .status(500)
                .body(())
                .expect("response");
            let _ = respond.send_response(response, true);
            return Ok(());
        }
        let _ = session_sender(&sessions, &session).send(payload.freeze());
        let response = http::Response::builder()
            .status(200)
            .body(())
            .expect("response");
        let _ = respond.send_response(response, true);
        return Ok(());
    }

    // stream-up upload
    if behavior.reject_stream_up {
        let status = if behavior.reject_status == 0 {
            400
        } else {
            behavior.reject_status
        };
        let response = http::Response::builder()
            .status(status)
            .body(())
            .expect("response");
        let _ = respond.send_response(response, true);
        return Ok(());
    }
    let response = http::Response::builder()
        .status(200)
        .body(())
        .expect("response");
    let mut send = respond.send_response(response, false)?;
    if behavior.upload_response_padding > 0 {
        // Padding in the upload response: unread, it would eat the h2
        // receive window of the whole connection.
        let padding = vec![b'X'; behavior.upload_response_padding];
        write_data(&mut send, &padding).await?;
    }
    let tx = session_sender(&sessions, &session);
    while let Some(data) = body.data().await {
        let data = data?;
        body.flow_control().release_capacity(data.len())?;
        let _ = tx.send(data);
    }
    Ok(())
}

fn header<B>(request: &http::Request<B>, name: &str) -> Option<String> {
    request
        .headers()
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(ToString::to_string)
}

async fn write_data(send: &mut h2::SendStream<Bytes>, data: &[u8]) -> Result<(), h2::Error> {
    let mut offset = 0;
    while offset < data.len() {
        let remaining = data.len() - offset;
        let mut capacity = send.capacity();
        if capacity == 0 {
            send.reserve_capacity(remaining);
            match std::future::poll_fn(|cx| send.poll_capacity(cx)).await {
                Some(Ok(granted)) => capacity = granted,
                Some(Err(error)) => return Err(error),
                None => return Err(h2::Error::from(h2::Reason::INTERNAL_ERROR)),
            }
        }
        let take = capacity.min(remaining);
        send.send_data(Bytes::copy_from_slice(&data[offset..offset + take]), false)?;
        offset += take;
    }
    Ok(())
}

async fn echo_body(
    body: &mut h2::RecvStream,
    send: &mut h2::SendStream<Bytes>,
) -> Result<(), h2::Error> {
    while let Some(data) = body.data().await {
        let data = data?;
        body.flow_control().release_capacity(data.len())?;
        write_data(send, &data).await?;
    }
    Ok(())
}

/// Stream-one server that answers a VLESS request header, then echoes.
async fn vless_stream_one(
    body: &mut h2::RecvStream,
    send: &mut h2::SendStream<Bytes>,
) -> Result<(), h2::Error> {
    let mut buffer = BytesMut::new();
    loop {
        match body.data().await {
            Some(Ok(data)) => {
                body.flow_control().release_capacity(data.len())?;
                buffer.extend_from_slice(&data);
                let mut candidate = buffer.clone().freeze();
                match VlessRequestHeader::decode(&mut candidate) {
                    Ok(_header) => {
                        let consumed = buffer.len() - candidate.len();
                        let rest = buffer.split_off(consumed);
                        let mut response = BytesMut::new();
                        VlessResponseHeader {
                            version: VLESS_VERSION,
                            addons: Vec::new(),
                        }
                        .encode(&mut response)
                        .map_err(|_| h2::Error::from(h2::Reason::INTERNAL_ERROR))?;
                        write_data(send, &response).await?;
                        if !rest.is_empty() {
                            write_data(send, &rest).await?;
                        }
                        break;
                    }
                    Err(VlessError::Short) => {}
                    Err(_) => return Ok(()),
                }
            }
            Some(Err(error)) => return Err(error),
            None => return Ok(()),
        }
    }
    echo_body(body, send).await
}

// --- client helpers ---------------------------------------------------------

fn options(mode: XhttpMode) -> HttpOptions {
    options_at(mode, "/x")
}

/// Options with an explicit path: the mode cache is keyed by host and path, so
/// tests that resolve `auto` use a path of their own.
fn options_at(mode: XhttpMode, path: &str) -> HttpOptions {
    HttpOptions {
        host: Some("edge.example".to_string()),
        path: path.to_string(),
        mode,
        extra: XhttpExtra::default(),
    }
}

async fn connect_h2(
    addr: std::net::SocketAddr,
    options: &HttpOptions,
) -> Result<super::XhttpStream, XhttpError> {
    let tcp = TcpStream::connect(addr).await.expect("connect");
    // Production sockets run with TCP_NODELAY (outbound/mod.rs); without it
    // loopback benches measure Nagle/delayed-ACK stalls, not the wrapper.
    tcp.set_nodelay(true).expect("nodelay");
    connect(tcp, options, "edge.example", HttpVersion::H2, false).await
}

/// Writes `payload` and reads the same number of bytes back.
async fn echo_roundtrip(stream: &mut super::XhttpStream, payload: &[u8]) {
    stream.write_all(payload).await.expect("write");
    stream.flush().await.expect("flush");
    let mut reply = vec![0u8; payload.len()];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut reply))
        .await
        .expect("echo timeout")
        .expect("read echo");
    assert_eq!(reply, payload);
}

// --- tests ------------------------------------------------------------------

#[tokio::test]
async fn packet_up_echoes_through_post_and_get() {
    let server = spawn_h2_echo(ServerBehavior::default()).await;
    let mut stream = connect_h2(server.addr, &options(XhttpMode::PacketUp))
        .await
        .expect("connect packet-up");
    echo_roundtrip(&mut stream, b"hello packet-up").await;
}

#[tokio::test]
async fn packet_up_sends_small_writes_without_flush() {
    // A write smaller than MAX_PACKET must become a POST immediately: the h2
    // stream may not have capacity yet, and the caller may go straight to
    // reading without flushing.
    let server = spawn_h2_echo(ServerBehavior::default()).await;
    let mut stream = connect_h2(server.addr, &options(XhttpMode::PacketUp))
        .await
        .expect("connect packet-up");
    stream.write_all(b"tiny").await.expect("write");
    let mut reply = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut reply))
        .await
        .expect("the POST must be sent without an explicit flush")
        .expect("read echo");
    assert_eq!(&reply, b"tiny");
}

#[tokio::test]
async fn packet_up_get_carries_payload_in_headers() {
    // Xray's `uplinkHTTPMethod: GET` + `uplinkDataPlacement: header` (the
    // sub2 profile): the uplink is a GET whose payload is base64 chunks in
    // `<uplinkDataKey>-<i>` headers, with the obfs padding in `X-Cache`.
    let server = spawn_h2_echo(ServerBehavior::default()).await;
    let extra = XhttpExtra {
        uplink_http_method: XhttpUplinkMethod::Get,
        uplink_data_placement: XhttpDataPlacement::Header,
        uplink_data_key: Some("X-Session-Token".to_string()),
        padding: XhttpPadding {
            obfs_mode: true,
            key: "_dc".to_string(),
            header: "X-Cache".to_string(),
            placement: XhttpPaddingPlacement::QueryInHeader,
            method: XhttpPaddingMethod::Tokenish,
            ..XhttpPadding::default()
        },
        ..XhttpExtra::default()
    };
    let options = HttpOptions {
        host: Some("edge.example".to_string()),
        path: "/x-get-header".to_string(),
        mode: XhttpMode::PacketUp,
        extra,
    };
    let mut stream = connect_h2(server.addr, &options)
        .await
        .expect("connect packet-up GET");
    echo_roundtrip(&mut stream, b"hello header uplink").await;

    let mut requests = server.requests;
    let download = requests.recv().await.expect("download request");
    assert_eq!(download.method, "GET");
    let cache = download.header("x-cache").expect("download padding");
    assert!(cache.contains("_dc="), "padding query missing from {cache}");

    let uplink = requests.recv().await.expect("uplink request");
    assert_eq!(uplink.method, "GET");
    assert!(uplink.path.ends_with("/0"), "seq in path: {}", uplink.path);
    assert_eq!(
        uplink.header("x-session-token-0"),
        Some("aGVsbG8gaGVhZGVyIHVwbGluaw"),
        "payload chunk"
    );
    assert!(uplink.header("content-type").is_none());
    assert!(uplink.header("content-length").is_none());
    let cache = uplink.header("x-cache").expect("uplink padding");
    let padding = cache.split("_dc=").nth(1).expect("padding query");
    assert!(
        (100..=1000).contains(&padding.len()),
        "padding length {}",
        padding.len()
    );
}

#[test]
fn packet_request_carries_uplink_by_placement() {
    use svwin_proto::config::{XhttpPadding, XhttpRange};

    let obfs_padding = XhttpPadding {
        obfs_mode: true,
        key: "_dc".to_string(),
        header: "X-Cache".to_string(),
        placement: XhttpPaddingPlacement::QueryInHeader,
        method: XhttpPaddingMethod::Tokenish,
        bytes: XhttpRange {
            from: 100,
            to: 1000,
        },
    };

    // GET + header: no body, payload in `<key>-<i>`, padding in X-Cache.
    let extra = XhttpExtra {
        uplink_http_method: XhttpUplinkMethod::Get,
        uplink_data_placement: XhttpDataPlacement::Header,
        uplink_data_key: Some("X-Session-Token".to_string()),
        padding: obfs_padding.clone(),
        ..XhttpExtra::default()
    };
    let base = Base::with_server_extra("edge.example", "edge.example", "/x", false, &extra);
    let request = packet_request(&base, "sess", 7, b"hello").expect("request");
    let text = String::from_utf8_lossy(&request).to_string();
    assert!(text.starts_with("GET /x/sess/7 HTTP/1.1\r\n"), "{text}");
    assert!(
        text.contains("\r\nX-Session-Token-0: aGVsbG8\r\n"),
        "{text}"
    );
    let cache = text
        .lines()
        .find_map(|line| line.strip_prefix("X-Cache: "))
        .expect("X-Cache header");
    assert!(
        cache.starts_with("http://edge.example/x/sess/7?_dc="),
        "{cache}"
    );
    assert!(!text.contains("Content-Length"), "{text}");
    assert!(text.ends_with("\r\n\r\n"), "{text}");

    // GET + query: same chunks, but as query parameters of the request.
    let extra = XhttpExtra {
        uplink_http_method: XhttpUplinkMethod::Get,
        uplink_data_placement: XhttpDataPlacement::Query,
        uplink_data_key: Some("X-Session-Token".to_string()),
        padding: obfs_padding.clone(),
        ..XhttpExtra::default()
    };
    let base = Base::with_server_extra("edge.example", "edge.example", "/x", false, &extra);
    let request = packet_request(&base, "sess", 0, b"hello").expect("request");
    let text = String::from_utf8_lossy(&request).to_string();
    assert!(
        text.starts_with("GET /x/sess/0?X-Session-Token-0=aGVsbG8 HTTP/1.1\r\n"),
        "{text}"
    );

    // POST + body: the default, unchanged shape.
    let base = Base::with_server_extra(
        "edge.example",
        "edge.example",
        "/x",
        false,
        &XhttpExtra::default(),
    );
    let request = packet_request(&base, "sess", 0, b"hello").expect("request");
    let text = String::from_utf8_lossy(&request).to_string();
    assert!(text.starts_with("POST /x/sess/0 HTTP/1.1\r\n"), "{text}");
    assert!(text.contains("\r\nContent-Length: 5\r\n"), "{text}");
    assert!(
        text.contains("\r\nReferer: http://edge.example/x/?x_padding="),
        "{text}"
    );
    assert!(text.ends_with("\r\n\r\nhello"), "{text}");
}

#[tokio::test]
async fn stream_up_echoes_through_post_and_get() {
    let server = spawn_h2_echo(ServerBehavior::default()).await;
    let mut stream = connect_h2(server.addr, &options(XhttpMode::StreamUp))
        .await
        .expect("connect stream-up");
    echo_roundtrip(&mut stream, b"hello stream-up").await;
}

#[tokio::test]
async fn stream_one_echoes_bidirectionally() {
    let server = spawn_h2_echo(ServerBehavior::default()).await;
    let mut stream = connect_h2(server.addr, &options(XhttpMode::StreamOne))
        .await
        .expect("connect stream-one");
    echo_roundtrip(&mut stream, b"hello stream-one").await;
}

#[tokio::test]
async fn requests_carry_host_path_session_and_padding() {
    let server = spawn_h2_echo(ServerBehavior::default()).await;
    let mut stream = connect_h2(server.addr, &options(XhttpMode::PacketUp))
        .await
        .expect("connect packet-up");
    stream.write_all(b"data").await.expect("write");
    stream.flush().await.expect("flush");

    let mut requests = server.requests;
    let get = requests.recv().await.expect("GET request");
    assert_eq!(get.method, "GET");
    assert_eq!(get.authority.as_deref(), Some("edge.example"));
    let session = get.path.trim_start_matches("/x/");
    assert!(!session.is_empty(), "session id in path: {}", get.path);
    let referer = get.referer.expect("referer");
    assert!(
        referer.starts_with("http://edge.example/x/?x_padding="),
        "{referer}"
    );
    let padding = referer.split("x_padding=").nth(1).expect("padding");
    assert!(
        (100..=1000).contains(&padding.len()),
        "padding {}",
        padding.len()
    );

    let post = requests.recv().await.expect("POST request");
    assert_eq!(post.method, "POST");
    assert_eq!(post.path, format!("/x/{session}/0"));
    assert_eq!(post.authority.as_deref(), Some("edge.example"));
}

#[tokio::test]
async fn stream_one_sends_grpc_content_type() {
    let server = spawn_h2_echo(ServerBehavior::default()).await;
    let mut stream = connect_h2(server.addr, &options(XhttpMode::StreamOne))
        .await
        .expect("connect stream-one");
    stream.write_all(b"x").await.expect("write");
    let mut requests = server.requests;
    let request = requests.recv().await.expect("request");
    assert_eq!(request.method, "POST");
    assert_eq!(request.path, "/x/");
    assert_eq!(request.content_type.as_deref(), Some("application/grpc"));
}

#[tokio::test]
async fn rejected_upload_post_is_an_error() {
    let server = spawn_h2_echo(ServerBehavior {
        fail_upload_posts: true,
        ..ServerBehavior::default()
    })
    .await;
    let mut stream = connect_h2(server.addr, &options(XhttpMode::PacketUp))
        .await
        .expect("connect packet-up");
    stream.write_all(b"data").await.expect("write");
    let error = stream.flush().await.expect_err("500 upload must fail");
    assert!(error.to_string().contains("500"), "{error}");
}

#[tokio::test]
async fn rejected_stream_one_status_surfaces_on_first_read() {
    let server = spawn_h2_echo(ServerBehavior {
        reject_stream_one: true,
        ..ServerBehavior::default()
    })
    .await;
    let mut stream = connect_h2(server.addr, &options(XhttpMode::StreamOne))
        .await
        .expect("the request is on the wire; the status arrives with the first read");
    let mut buf = [0u8; 1];
    let error = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf))
        .await
        .expect("read must not hang")
        .expect_err("404 must be reported");
    assert!(error.to_string().contains("404"), "{error}");
}

#[tokio::test]
async fn auto_falls_back_to_a_mode_the_server_accepts() {
    let server = spawn_h2_echo(ServerBehavior {
        reject_stream_one: true,
        ..ServerBehavior::default()
    })
    .await;
    let mut stream = connect_h2(server.addr, &options_at(XhttpMode::Auto, "/auto-fallback"))
        .await
        .expect("auto must find stream-up");
    echo_roundtrip(&mut stream, b"auto").await;
}

#[tokio::test]
async fn auto_prefers_stream_one() {
    let server = spawn_h2_echo(ServerBehavior::default()).await;
    let mut stream = connect_h2(server.addr, &options_at(XhttpMode::Auto, "/auto-preferred"))
        .await
        .expect("connect auto");
    let mut requests = server.requests;
    let first = requests.recv().await.expect("first request");
    assert_eq!(first.method, "POST");
    assert_eq!(first.path, "/auto-preferred/");
    echo_roundtrip(&mut stream, b"preferred").await;
}

#[tokio::test]
async fn configured_mode_is_used_without_probing() {
    let server = spawn_h2_echo(ServerBehavior::default()).await;
    let mut stream = connect_h2(server.addr, &options_at(XhttpMode::StreamUp, "/configured"))
        .await
        .expect("connect stream-up");
    let mut requests = server.requests;
    let first = requests.recv().await.expect("first request");
    assert_eq!(
        first.method, "GET",
        "stream-up starts with the download GET, not a stream-one probe"
    );
    echo_roundtrip(&mut stream, b"configured").await;
}

#[tokio::test]
async fn auto_caches_the_resolved_mode_for_the_next_connection() {
    let server = spawn_h2_echo(ServerBehavior {
        reject_stream_one: true,
        ..ServerBehavior::default()
    })
    .await;
    let options = options_at(XhttpMode::Auto, "/auto-cache");
    let mut first = connect_h2(server.addr, &options)
        .await
        .expect("first connection");
    echo_roundtrip(&mut first, b"first").await;
    drop(first);

    let mut requests = server.requests;
    // Everything of the first connection has been recorded by now.
    while requests.try_recv().is_ok() {}
    let mut second = connect_h2(server.addr, &options)
        .await
        .expect("second connection");
    let first = requests
        .recv()
        .await
        .expect("first request of the second connection");
    assert_eq!(
        first.method, "GET",
        "the cached stream-up mode must be reused without probing stream-one again"
    );
    echo_roundtrip(&mut second, b"second").await;
}

#[tokio::test]
async fn auto_falls_back_to_packet_up_on_405() {
    // A server that answers 405 to every mode it does not serve: the
    // fallback chain must treat it as a mode rejection, not a fatal error.
    let server = spawn_h2_echo(ServerBehavior {
        reject_stream_one: true,
        reject_stream_up: true,
        reject_status: 405,
        ..ServerBehavior::default()
    })
    .await;
    let mut stream = connect_h2(server.addr, &options_at(XhttpMode::Auto, "/auto-405"))
        .await
        .expect("405 must move auto on to the next mode");
    echo_roundtrip(&mut stream, b"405 fallback").await;
}

#[tokio::test]
async fn auto_falls_back_to_packet_up_without_a_probe_post() {
    let server = spawn_h2_echo(ServerBehavior {
        reject_stream_one: true,
        reject_stream_up: true,
        ..ServerBehavior::default()
    })
    .await;
    let mut stream = connect_h2(server.addr, &options_at(XhttpMode::Auto, "/auto-packet"))
        .await
        .expect("auto must find packet-up");
    echo_roundtrip(&mut stream, b"packet fallback").await;

    let mut requests = server.requests;
    let mut payload_posts = Vec::new();
    while let Ok(request) = requests.try_recv() {
        if request.method == "POST" {
            let seq = request.path.rsplit('/').next().unwrap_or_default();
            if !seq.is_empty() && seq.chars().all(|c| c.is_ascii_digit()) {
                payload_posts.push(request.path);
            }
        }
    }
    assert_eq!(
        payload_posts.len(),
        1,
        "one data POST and no empty probe POST: {payload_posts:?}"
    );
}

#[tokio::test]
async fn silent_download_head_blocks_the_first_read_not_the_connect() {
    let server = spawn_h2_echo(ServerBehavior {
        silent_download: true,
        ..ServerBehavior::default()
    })
    .await;
    let mut stream = connect_h2(server.addr, &options(XhttpMode::PacketUp))
        .await
        .expect("connect must not wait for the download head");
    let mut buf = [0u8; 8];
    let result = tokio::time::timeout(Duration::from_millis(200), stream.read(&mut buf)).await;
    assert!(
        result.is_err(),
        "a silent download head must block the read"
    );
}

#[tokio::test]
async fn stream_up_drains_upload_response_padding() {
    // Two MiB of padding in the upload response exceed the 1 MiB h2
    // connection window: without a drain the download would stall.
    let server = spawn_h2_echo(ServerBehavior {
        upload_response_padding: 2 * 1024 * 1024,
        ..ServerBehavior::default()
    })
    .await;
    let mut stream = connect_h2(server.addr, &options(XhttpMode::StreamUp))
        .await
        .expect("connect stream-up");
    echo_roundtrip(&mut stream, b"download after padding").await;
}

#[tokio::test]
async fn auto_probe_timeout_falls_back_to_stream_up() {
    // The stream-one probe never answers; the internal probe timeout (not an
    // external one) must move auto on to stream-up.
    let server = spawn_h2_echo(ServerBehavior {
        silent_stream_one: true,
        ..ServerBehavior::default()
    })
    .await;
    let mut stream = connect_h2(server.addr, &options_at(XhttpMode::Auto, "/auto-timeout"))
        .await
        .expect("auto must give up on the silent stream-one probe");
    echo_roundtrip(&mut stream, b"after the probe timeout").await;
}

#[tokio::test]
async fn crlf_injection_in_options_is_rejected() {
    let (client, _server) = tokio::io::duplex(64);
    let bad_host = "bad\r\nhost";
    let error = connect(
        client,
        &options(XhttpMode::StreamOne),
        bad_host,
        HttpVersion::H1,
        false,
    )
    .await
    .err()
    .expect("CRLF in host must be rejected");
    assert!(
        matches!(error, XhttpError::InvalidOption("host")),
        "unexpected: {error:?}"
    );

    let (client, _server) = tokio::io::duplex(64);
    let bad_path = HttpOptions {
        host: Some("edge.example".to_string()),
        path: "/x\r\nInjected: 1".to_string(),
        mode: XhttpMode::StreamOne,
        extra: XhttpExtra::default(),
    };
    let error = connect(client, &bad_path, "edge.example", HttpVersion::H1, false)
        .await
        .err()
        .expect("CRLF in path must be rejected");
    assert!(
        matches!(error, XhttpError::InvalidOption("path")),
        "unexpected: {error:?}"
    );
}

#[tokio::test]
async fn h1_content_length_body_ends_cleanly() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    tokio::spawn(async move {
        let (mut tcp, _) = listener.accept().await.expect("accept");
        let _ = crate::transport::tests::read_request_head(&mut tcp).await;
        tcp.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")
            .await
            .expect("response");
        // Keep-alive: the body is delimited by Content-Length, not by EOF.
        tokio::time::sleep(Duration::from_secs(5)).await;
    });

    let tcp = TcpStream::connect(addr).await.expect("connect");
    let mut stream = connect(
        tcp,
        &options(XhttpMode::StreamOne),
        "edge.example",
        HttpVersion::H1,
        false,
    )
    .await
    .expect("connect h1");
    let mut reply = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut reply))
        .await
        .expect("Content-Length body must end without waiting for EOF")
        .expect("read body");
    assert_eq!(reply, b"hello");
}

#[tokio::test]
async fn h1_slow_reader_does_not_stall() {
    // 8 KiB duplex and a server that only echoes after the whole upload
    // arrived. The caller writes, then reads on the same stream: the read
    // side must keep draining the upload buffer, or both sides block.
    const PAYLOAD: usize = 64 * 1024;
    let (client, mut server) = tokio::io::duplex(8 * 1024);
    tokio::spawn(async move {
        let (_head, leftover) =
            crate::transport::read_http_head(&mut server, crate::transport::MAX_HTTP_HEAD)
                .await
                .expect("request head");
        server
            .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
            .await
            .expect("response");
        let mut decoder = ChunkedDecoder::default();
        let mut wire = leftover;
        let mut payload = BytesMut::new();
        let mut scratch = [0u8; 1024];
        while payload.len() < PAYLOAD {
            let read = server.read(&mut scratch).await.expect("read");
            if read == 0 {
                return;
            }
            wire.extend_from_slice(&scratch[..read]);
            decoder.decode(&mut wire, &mut payload).expect("decode");
        }
        let mut frame = BytesMut::new();
        encode_chunk(&mut frame, &payload.split());
        server.write_all(&frame).await.expect("echo");
    });

    let mut stream = connect(
        client,
        &options(XhttpMode::StreamOne),
        "edge.example",
        HttpVersion::H1,
        false,
    )
    .await
    .expect("connect h1");
    let payload = vec![7u8; PAYLOAD];
    stream.write_all(&payload).await.expect("write");
    let mut reply = vec![0u8; PAYLOAD];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut reply))
        .await
        .expect("the upload must keep moving while reading")
        .expect("read echo");
    assert_eq!(reply, payload);
    tokio::time::timeout(Duration::from_secs(5), stream.flush())
        .await
        .expect("flush must finish")
        .expect("flush");
}

#[tokio::test]
async fn h1_stream_one_echoes() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    tokio::spawn(async move {
        let (mut tcp, _) = listener.accept().await.expect("accept");
        let (head, leftover) =
            crate::transport::read_http_head(&mut tcp, crate::transport::MAX_HTTP_HEAD)
                .await
                .expect("request head");
        assert_eq!(head.method.as_deref(), Some("POST"));
        tcp.write_all(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n",
        )
        .await
        .expect("response");
        // Decode the upload and echo it as chunked data.
        let mut decoder = ChunkedDecoder::default();
        let mut wire = leftover;
        let mut payload = BytesMut::new();
        let mut scratch = [0u8; 1024];
        loop {
            decoder.decode(&mut wire, &mut payload).expect("decode");
            if !payload.is_empty() {
                let mut frame = BytesMut::new();
                encode_chunk(&mut frame, &payload.split());
                tcp.write_all(&frame).await.expect("echo chunk");
            }
            let read = tcp.read(&mut scratch).await.expect("read");
            if read == 0 {
                return;
            }
            wire.extend_from_slice(&scratch[..read]);
        }
    });

    let tcp = TcpStream::connect(addr).await.expect("connect");
    let mut stream = connect(
        tcp,
        &options(XhttpMode::StreamOne),
        "edge.example",
        HttpVersion::H1,
        false,
    )
    .await
    .expect("connect h1 stream-one");
    echo_roundtrip(&mut stream, b"hello h1").await;
}

#[tokio::test]
async fn h1_packet_up_sends_without_flush() {
    // packet-up over HTTP/1.1: the download GET on the first connection, the
    // POSTs on a second one. A small write must be sent immediately, without
    // waiting for MAX_PACKET or an explicit flush.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let (tx, mut rx) = mpsc::unbounded_channel::<Bytes>();
    tokio::spawn(async move {
        let (mut down, _) = listener.accept().await.expect("download connection");
        let head = crate::transport::tests::read_request_head(&mut down)
            .await
            .expect("GET head");
        assert_eq!(head.method.as_deref(), Some("GET"));
        down.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
            .await
            .expect("GET response");
        tokio::spawn(async move {
            while let Some(data) = rx.recv().await {
                let mut frame = BytesMut::new();
                encode_chunk(&mut frame, &data);
                if down.write_all(&frame).await.is_err() {
                    return;
                }
            }
        });
        let (mut up, _) = listener.accept().await.expect("upload connection");
        loop {
            let (head, mut leftover) =
                match crate::transport::read_http_head(&mut up, crate::transport::MAX_HTTP_HEAD)
                    .await
                {
                    Ok(parts) => parts,
                    Err(_) => return,
                };
            assert_eq!(head.method.as_deref(), Some("POST"));
            let length: usize = head
                .header("content-length")
                .expect("Content-Length")
                .parse()
                .expect("length");
            let mut body = vec![0u8; length];
            let carried = leftover.len().min(length);
            body[..carried].copy_from_slice(&leftover.split_to(carried));
            up.read_exact(&mut body[carried..])
                .await
                .expect("POST body");
            tx.send(Bytes::from(body)).expect("forward payload");
            up.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .await
                .expect("POST response");
        }
    });

    let tcp = TcpStream::connect(addr).await.expect("connect");
    let dialer = Arc::new(TcpDialer { addr });
    let mut stream = connect_with_dialer(
        tcp,
        &options(XhttpMode::PacketUp),
        "edge.example",
        HttpVersion::H1,
        false,
        Some(dialer),
    )
    .await
    .expect("connect h1 packet-up");
    stream.write_all(b"tiny").await.expect("write");
    let mut reply = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut reply))
        .await
        .expect("the POST must be sent without an explicit flush")
        .expect("read echo");
    assert_eq!(&reply, b"tiny");
}

#[tokio::test]
async fn h1_rejects_multiplexed_modes() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let tcp = TcpStream::connect(addr).await.expect("connect");
    let error = connect(
        tcp,
        &options(XhttpMode::PacketUp),
        "edge.example",
        HttpVersion::H1,
        false,
    )
    .await
    .err()
    .expect("packet-up over h1 must be rejected");
    assert!(
        matches!(error, XhttpError::UnsupportedH1("packet-up")),
        "unexpected: {error:?}"
    );
}

#[tokio::test]
async fn h1_malformed_response_is_rejected() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    tokio::spawn(async move {
        let (mut tcp, _) = listener.accept().await.expect("accept");
        let _ = crate::transport::tests::read_request_head(&mut tcp).await;
        tcp.write_all(b"this is not HTTP\r\n\r\n")
            .await
            .expect("garbage");
    });
    let tcp = TcpStream::connect(addr).await.expect("connect");
    let mut stream = connect(
        tcp,
        &options(XhttpMode::StreamOne),
        "edge.example",
        HttpVersion::H1,
        false,
    )
    .await
    .expect("the request is on the wire; the garbage head is parsed on read");
    let mut buf = [0u8; 8];
    let error = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf))
        .await
        .expect("read must not hang")
        .expect_err("garbage response must be rejected");
    assert_eq!(
        error.kind(),
        std::io::ErrorKind::InvalidData,
        "unexpected: {error:?}"
    );
}

// --- backpressure, lifecycle and EOF ----------------------------------------

/// A server that never terminates its upload-response head must not grow the
/// buffered head without bound: `H1ResponseReader` (the packet-up POST
/// response and the stream-up upload drain) rejects it at the same
/// `MAX_HTTP_HEAD` limit as every other HTTP head reader.
#[test]
fn h1_upload_response_head_is_bounded() {
    use std::task::{Context, Poll, Waker};

    use super::H1ResponseReader;
    use crate::transport::MAX_HTTP_HEAD;

    /// Endless header line: returns 8 KiB of bytes that are not part of a
    /// CRLFCRLF terminator per read, then parks. `left` bounds how much the
    /// old, unbounded code could buffer before the test observes it.
    struct EndlessHead {
        left: usize,
    }

    impl AsyncRead for EndlessHead {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            const FILL: [u8; 8 * 1024] = [b'a'; 8 * 1024];
            if self.left == 0 {
                return Poll::Pending;
            }
            let take = buf.remaining().min(FILL.len()).min(self.left);
            buf.put_slice(&FILL[..take]);
            self.left -= take;
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for EndlessHead {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    // 256 KiB is far above the 16 KiB head limit and far below a real OOM:
    // the old code buffers all of it (and would keep going), the fixed code
    // stops at the limit.
    let mut reader = H1ResponseReader::new(
        Box::new(EndlessHead { left: 256 * 1024 }) as crate::outbound::BoxedStream
    );
    let mut cx = Context::from_waker(Waker::noop());
    let error = match reader.poll(&mut cx) {
        Poll::Ready(Err(err)) => err,
        Poll::Ready(Ok(())) => panic!("an endless response head cannot be complete"),
        Poll::Pending => panic!(
            "an endless upload-response head must be rejected, but {} bytes were buffered",
            reader.head.len()
        ),
    };
    assert!(
        error.to_string().contains("too large"),
        "unexpected error: {error}"
    );
    assert!(
        reader.head.len() <= MAX_HTTP_HEAD + 8 * 1024,
        "head grew to {} bytes",
        reader.head.len()
    );
}

/// A hostile server must not be able to reserve pushed streams: the client
/// never consumes pushes, so it advertises `SETTINGS_ENABLE_PUSH=0` and the
/// server's `push_request` fails instead of accumulating stream state.
#[tokio::test]
async fn h2_client_disables_server_push() {
    let (client, server_io) = tokio::io::duplex(64 * 1024);
    let server = tokio::spawn(async move {
        let mut connection = h2::server::handshake(server_io).await.expect("h2 server");
        let (_request, mut respond) = connection
            .accept()
            .await
            .expect("request")
            .expect("valid request");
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
            .expect("send response");
        send.send_data(Bytes::from_static(b"ok"), true)
            .expect("send body");
        pushed
    });
    let stream = connect(
        client,
        &options(XhttpMode::StreamOne),
        "edge.example",
        HttpVersion::H2,
        false,
    )
    .await
    .expect("connect h2");
    let pushed = server.await.expect("server task");
    assert!(!pushed, "the client must advertise SETTINGS_ENABLE_PUSH=0");
    drop(stream);
}

/// A chunk-size or trailer line that never ends must not grow the read
/// buffer without bound: the decoder rejects a line past its 4 KiB limit
/// (Go's `net/http` uses the same bound).
#[test]
fn chunked_decoder_bounds_an_endless_line() {
    let mut decoder = ChunkedDecoder::default();
    let mut input = BytesMut::from(&vec![b'a'; MAX_CHUNK_LINE + 1][..]);
    let mut output = BytesMut::new();
    let error = decoder
        .decode(&mut input, &mut output)
        .expect_err("an endless chunk-size line must be rejected");
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);

    // The same bound applies to the trailer section of a finished body.
    let mut decoder = ChunkedDecoder::default();
    let mut input = BytesMut::from(&b"0\r\n"[..]);
    input.extend_from_slice(&vec![b't'; MAX_CHUNK_LINE + 1]);
    let mut output = BytesMut::new();
    let error = decoder
        .decode(&mut input, &mut output)
        .expect_err("an endless trailer line must be rejected");
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
}

/// Writes fixed-size chunks until the writer stalls (Pending) or errors, and
/// returns how many bytes it accepted. `bound` guards against unbounded
/// buffering.
async fn write_until_stalled(stream: &mut super::XhttpStream, chunk: &[u8], bound: usize) -> usize {
    let mut accepted = 0;
    loop {
        let polled = tokio::time::timeout(
            Duration::from_millis(200),
            std::future::poll_fn(|cx| Pin::new(&mut *stream).poll_write(cx, chunk)),
        )
        .await;
        match polled {
            Err(_) => return accepted,
            Ok(Ok(0)) => return accepted,
            Ok(Ok(written)) => {
                accepted += written;
                assert!(
                    accepted <= bound,
                    "writer accepted {accepted} bytes, bound {bound}"
                );
            }
            Ok(Err(error)) => panic!("write failed while the server was stalling: {error}"),
        }
    }
}

#[tokio::test]
async fn h2_packet_up_write_is_bounded_when_the_server_stalls() {
    // The server accepts the POSTs but never reads their bodies nor answers:
    // h2 flow control closes, and the writer must stop at its own buffer cap
    // instead of growing without bound.
    let server = spawn_h2_echo(ServerBehavior {
        stall_upload_posts: true,
        ..ServerBehavior::default()
    })
    .await;
    let mut stream = connect_h2(server.addr, &options(XhttpMode::PacketUp))
        .await
        .expect("connect packet-up");
    let bound = MAX_BUFFER + MAX_INFLIGHT * MAX_PACKET + MAX_PACKET;
    let accepted = write_until_stalled(&mut stream, &[0x5a; 8192], bound).await;
    assert!(
        accepted >= MAX_BUFFER,
        "writer stopped before its buffer cap: {accepted}"
    );
}

/// A split packet-up session: the reader reaps upload responses while the
/// writer is parked at its buffer cap. Reaping under the reader's waker
/// overwrites the writer's registration on the response futures, so the
/// writer sleeps forever (T322 W4).
#[tokio::test]
async fn h2_read_path_drain_keeps_the_writers_waker_on_split() {
    use std::sync::atomic::Ordering;

    use tokio::io::{AsyncRead as _, ReadBuf};

    use crate::test_util::{ParkProbe, wait_until};

    let upload_gate = Arc::new(tokio::sync::Semaphore::new(0));
    let server = spawn_h2_echo(ServerBehavior {
        upload_gate: Some(upload_gate.clone()),
        ..ServerBehavior::default()
    })
    .await;
    let stream = connect_h2(server.addr, &options(XhttpMode::PacketUp))
        .await
        .expect("connect packet-up");
    let (mut read_half, write_half) = tokio::io::split(stream);
    let (write_half, parked) = ParkProbe::new(write_half);

    const TOTAL: usize = 2 * 1024 * 1024;
    let writer = tokio::spawn(async move {
        let mut write_half = write_half;
        write_half
            .write_all(&vec![0x5a; TOTAL])
            .await
            .expect("writer");
    });

    wait_until(|| parked.load(Ordering::SeqCst), "the writer to park").await;

    // The reader half, polled once with a waker of its own: it runs the
    // upload drain and then parks on the empty download.
    let mut reader_cx = std::task::Context::from_waker(std::task::Waker::noop());
    let mut byte = [0u8; 1];
    let polled = Pin::new(&mut read_half).poll_read(&mut reader_cx, &mut ReadBuf::new(&mut byte));
    assert!(polled.is_pending(), "empty download: {polled:?}");

    // Release the held uploads: completed response futures wake whoever was
    // registered on them.
    upload_gate.add_permits(1024);
    tokio::time::timeout(Duration::from_secs(10), writer)
        .await
        .expect("the read-path drain must keep the writer's waker")
        .expect("writer task");

    let mut echoed = 0usize;
    let mut buf = vec![0u8; 64 * 1024];
    while echoed < TOTAL {
        let read = tokio::time::timeout(Duration::from_secs(10), read_half.read(&mut buf))
            .await
            .expect("the echo must arrive")
            .expect("read echo");
        assert!(read > 0, "download ended after {echoed} bytes");
        echoed += read;
    }
}

/// Wraps a write half and records whether its last `poll_flush` parked.
struct FlushProbe<W> {
    inner: W,
    parked: Arc<std::sync::atomic::AtomicBool>,
}

impl<W> FlushProbe<W> {
    fn new(inner: W) -> (Self, Arc<std::sync::atomic::AtomicBool>) {
        let parked = Arc::new(std::sync::atomic::AtomicBool::new(false));
        (
            Self {
                inner,
                parked: Arc::clone(&parked),
            },
            parked,
        )
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for FlushProbe<W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let polled = Pin::new(&mut self.inner).poll_flush(cx);
        self.parked
            .store(polled.is_pending(), std::sync::atomic::Ordering::SeqCst);
        polled
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Wraps a read half and records whether its last `poll_read` parked.
struct ReadProbe<R> {
    inner: R,
    parked: Arc<std::sync::atomic::AtomicBool>,
}

impl<R> ReadProbe<R> {
    fn new(inner: R) -> (Self, Arc<std::sync::atomic::AtomicBool>) {
        let parked = Arc::new(std::sync::atomic::AtomicBool::new(false));
        (
            Self {
                inner,
                parked: Arc::clone(&parked),
            },
            parked,
        )
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for ReadProbe<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let polled = Pin::new(&mut self.inner).poll_read(cx, buf);
        self.parked
            .store(polled.is_pending(), std::sync::atomic::Ordering::SeqCst);
        polled
    }
}

/// A split HTTP/1.1 packet-up stream: the reader drains the upload while the
/// writer is parked in `flush`. Draining under the reader's waker overwrites
/// the only write waker of the upload connection, so the writer sleeps
/// forever (T367; same invariant as T322 W4, which only covered h2).
#[tokio::test]
async fn h1_read_path_drain_keeps_the_writers_waker_on_split() {
    use std::sync::atomic::Ordering;

    use crate::test_util::{GatedStream, wait_until};

    const RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
    // A socket that accepts no upload bytes until opened and then hands out
    // one complete POST response.
    let gated = GatedStream::new(0, RESPONSE.to_vec());
    let gate = gated.clone();
    let base = Base::new("edge.example", "/x", false);
    let (down, _down_peer) = tokio::io::duplex(1024);
    let stream = H1 {
        down: H1Reader::new_pending(Box::new(down)),
        up: H1Up::PacketUp(Box::new(H1PacketUp {
            stream: Some(Box::new(gated)),
            base,
            session: "session".to_string(),
            seq: 0,
            buffer: BytesMut::new(),
            state: PacketState::Idle,
            shutdown: false,
            last_resp_clean: true,
            last_resp_close: false,
        })),
        write_buf: BytesMut::new(),
        write_waker: WriteWaker::default(),
        shutdown: false,
        pool: None,
        pool_key: String::new(),
    };
    let (read_half, write_half) = tokio::io::split(stream);
    let (write_half, flush_parked) = FlushProbe::new(write_half);
    let (mut read_half, read_parked) = ReadProbe::new(read_half);

    let writer = tokio::spawn(async move {
        let mut write_half = write_half;
        write_half.write_all(&[0x5a; 1024]).await.expect("writer");
        write_half.flush().await.expect("flush");
    });
    // Parked in flush: the POST is stuck in the gated socket and the
    // writer's waker holds its only write slot.
    wait_until(
        || flush_parked.load(Ordering::SeqCst),
        "the writer to park in flush",
    )
    .await;

    let reader = tokio::spawn(async move {
        let mut byte = [0u8; 1];
        let _ = read_half.read(&mut byte).await;
    });
    // One read poll runs the upload drain with the reader's context.
    wait_until(|| read_parked.load(Ordering::SeqCst), "the reader to park").await;

    // Let the POST finish: the response is released and the socket accepts
    // bytes again.
    gate.writer_done();
    gate.open();
    tokio::time::timeout(Duration::from_secs(5), writer)
        .await
        .expect("the read-path drain must keep the writer's waker")
        .expect("writer task");
    reader.abort();
}

#[tokio::test]
async fn h2_slow_download_reader_bounds_the_server() {
    // Four windows' worth are queued for the download, but the client does
    // not read: the server may only fill the h2 flow-control window, not
    // buffer the whole stream. Once the client reads, everything arrives.
    const TOTAL: usize = 4 * WINDOW as usize;
    let server = spawn_h2_echo(ServerBehavior {
        download_bytes: TOTAL,
        ..ServerBehavior::default()
    })
    .await;
    let mut stream = connect_h2(server.addr, &options(XhttpMode::PacketUp))
        .await
        .expect("connect packet-up");
    tokio::time::sleep(Duration::from_millis(300)).await;
    let sent = server.downloaded.load(std::sync::atomic::Ordering::Relaxed);
    assert!(sent > 0, "the server must have started streaming");
    assert!(
        sent <= WINDOW as usize + 64 * 1024,
        "server pushed {sent} bytes while nobody was reading"
    );
    assert!(sent < TOTAL, "the whole download must not be buffered");

    let mut received = 0;
    let mut buf = vec![0u8; 64 * 1024];
    while received < TOTAL {
        let read = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf))
            .await
            .expect("the download must make progress once read")
            .expect("read download");
        assert!(read > 0, "download ended after {received} bytes");
        received += read;
    }
    assert_eq!(received, TOTAL);
}

#[tokio::test]
async fn h2_packet_up_upload_reset_is_reported() {
    let server = spawn_h2_echo(ServerBehavior {
        abort_upload_posts: true,
        ..ServerBehavior::default()
    })
    .await;
    let mut stream = connect_h2(server.addr, &options(XhttpMode::PacketUp))
        .await
        .expect("connect packet-up");
    let payload = vec![1u8; 128 * 1024];
    let result = tokio::time::timeout(Duration::from_secs(5), async {
        stream.write_all(&payload).await?;
        stream.flush().await
    })
    .await
    .expect("the reset must not hang the upload");
    result.expect_err("a reset upload stream must surface an error");
}

#[tokio::test]
async fn h2_stream_one_half_close_then_eof_is_stable() {
    let server = spawn_h2_echo(ServerBehavior::default()).await;
    let mut stream = connect_h2(server.addr, &options(XhttpMode::StreamOne))
        .await
        .expect("connect stream-one");
    let payload = b"half-close payload";
    stream.write_all(payload).await.expect("write");
    stream.shutdown().await.expect("half-close");
    let mut reply = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut reply))
        .await
        .expect("half-close must let the response finish")
        .expect("read response");
    assert_eq!(reply, payload);

    // Repeated polls after EOF: no panic, no bytes, no garbage.
    let mut buf = [0xaau8; 32];
    for _ in 0..2 {
        let read = tokio::time::timeout(Duration::from_secs(1), stream.read(&mut buf))
            .await
            .expect("read after EOF must not block")
            .expect("read after EOF");
        assert_eq!(read, 0);
        assert_eq!(buf, [0xaau8; 32], "no data may be produced after EOF");
    }
}

// --- h2 connection pool -----------------------------------------------------

fn pool_config(max_sessions: usize, idle_ttl: Duration) -> PoolConfig {
    PoolConfig {
        max_sessions,
        // Old behaviour by default: no early scale-up, so a warmed
        // connection takes every session up to the hard limit.
        scale_up_sessions: max_sessions,
        idle_ttl,
        // Reaping is driven by the tests themselves through `sweep`.
        reaper_interval: Duration::from_secs(3600),
        ..PoolConfig::default()
    }
}

/// Pool config for the adaptive tests: explicit scale-up/cap/surplus knobs.
fn adaptive_config(
    max_sessions: usize,
    scale_up_sessions: usize,
    max_connections: usize,
    surplus_idle_ttl: Duration,
) -> PoolConfig {
    PoolConfig {
        max_sessions,
        scale_up_sessions,
        max_connections,
        surplus_idle_ttl,
        idle_ttl: Duration::from_secs(60),
        reaper_interval: Duration::from_secs(3600),
        ..PoolConfig::default()
    }
}

/// Waits until the mock server has accepted `count` TCP connections (the
/// accept task runs concurrently with the client).
async fn wait_accepted(server: &XhttpEchoServer, count: usize) {
    for _ in 0..500 {
        if server.accepted.load(std::sync::atomic::Ordering::Relaxed) >= count {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(
        server.accepted.load(std::sync::atomic::Ordering::Relaxed),
        count,
        "the mock server did not accept the expected connections"
    );
}

/// Opens a session on the pool: reuses a connection when one has capacity,
/// otherwise dials and pools a new one. Returns whether it dialed.
async fn pooled_session(
    pool: &H2Pool,
    key: &str,
    addr: std::net::SocketAddr,
    options: &HttpOptions,
) -> (super::XhttpStream, bool) {
    let base = Base::with_server("edge.example", &addr.to_string(), &options.path, false);
    if let Some(lease) = pool.acquire(key) {
        return (
            lease.connect(options, base).await.expect("pooled session"),
            false,
        );
    }
    // Coalesce concurrent first sessions: wait for a dial already in flight
    // or for a released slot at the cap instead of dialing our own.
    if let Some(lease) = pool.acquire_waiting(key, Duration::from_secs(10)).await {
        return (
            lease.connect(options, base).await.expect("waited session"),
            false,
        );
    }
    for _ in 0..4 {
        let Some(reservation) = pool.reserve_dial(key) else {
            if let Some(lease) = pool.acquire_waiting(key, Duration::from_secs(10)).await {
                return (
                    lease.connect(options, base).await.expect("waited session"),
                    false,
                );
            }
            continue;
        };
        let tcp = TcpStream::connect(addr).await.expect("connect");
        // Production sockets run with TCP_NODELAY; without it the bench
        // measures Nagle/delayed-ACK stalls instead of the pool.
        tcp.set_nodelay(true).expect("nodelay");
        let lease = pool
            .handshake_reserved(reservation, tcp)
            .await
            .expect("handshake");
        return (lease.connect(options, base).await.expect("session"), true);
    }
    panic!("pooled_session: pool never offered a slot or a dial");
}

/// Dials and warms one connection the production way: reserve a dial slot,
/// connect, `warm_reserved`. Returns `false` (dialing nothing) when a live
/// connection or the connection cap already covers the key.
async fn warm_connection(
    pool: &H2Pool,
    key: &str,
    addr: std::net::SocketAddr,
) -> Result<bool, XhttpError> {
    if pool.has_live_connection(key) {
        return Ok(false);
    }
    let Some(reservation) = pool.reserve_dial(key) else {
        return Ok(false);
    };
    let tcp = TcpStream::connect(addr).await.expect("connect");
    tcp.set_nodelay(true).expect("nodelay");
    pool.warm_reserved(reservation, tcp).await
}

#[tokio::test]
async fn h2_pool_reuses_one_connection_for_sequential_sessions() {
    let server = spawn_h2_echo(ServerBehavior::default()).await;
    let pool = H2Pool::new(pool_config(8, Duration::from_secs(60)));
    let options = options_at(XhttpMode::StreamOne, "/pool-reuse");
    for _ in 0..3 {
        let (mut stream, dialed) = pooled_session(&pool, "k", server.addr, &options).await;
        assert_eq!(pool.stats().sessions, 1);
        echo_roundtrip(&mut stream, b"pooled").await;
        drop(stream);
        let _ = dialed;
    }
    wait_accepted(&server, 1).await;
    assert_eq!(
        server.accepted.load(std::sync::atomic::Ordering::Relaxed),
        1,
        "three sessions must share one TCP connection"
    );
    assert_eq!(pool.stats().connections, 1);
    assert_eq!(
        pool.stats().sessions,
        0,
        "dropping a session frees its slot"
    );
}

#[tokio::test]
async fn h2_pool_limits_sessions_per_connection() {
    let server = spawn_h2_echo(ServerBehavior::default()).await;
    let pool = H2Pool::new(pool_config(1, Duration::from_secs(60)));
    let tcp = TcpStream::connect(server.addr).await.expect("connect");
    let lease = pool
        .handshake("k".to_string(), tcp)
        .await
        .expect("handshake");
    assert!(
        pool.acquire("k").is_none(),
        "the session limit must not be exceeded"
    );
    drop(lease);
    assert!(
        pool.acquire("k").is_some(),
        "a released slot must be reusable"
    );
    wait_accepted(&server, 1).await;
    assert_eq!(
        server.accepted.load(std::sync::atomic::Ordering::Relaxed),
        1,
        "hitting the limit must not dial while a slot is merely reserved"
    );
}

#[tokio::test]
async fn h2_pool_redials_after_the_connection_closes() {
    let server = spawn_h2_echo(ServerBehavior::default()).await;
    let pool = H2Pool::new(pool_config(8, Duration::from_secs(60)));
    let options = options_at(XhttpMode::StreamOne, "/pool-reconnect");
    let (mut stream, _) = pooled_session(&pool, "k", server.addr, &options).await;
    echo_roundtrip(&mut stream, b"first").await;
    drop(stream);

    server.close.send(true).expect("close connections");
    for _ in 0..200 {
        pool.sweep();
        if pool.stats().connections == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        pool.stats().connections,
        0,
        "the pool must notice the server closed the connection"
    );
    server.close.send(false).expect("allow connections again");

    let (mut stream, dialed) = pooled_session(&pool, "k", server.addr, &options).await;
    assert!(dialed, "a closed connection must not be handed out");
    echo_roundtrip(&mut stream, b"second").await;
    wait_accepted(&server, 2).await;
    assert_eq!(
        server.accepted.load(std::sync::atomic::Ordering::Relaxed),
        2,
        "the second session needs a fresh TCP connection"
    );
}

#[tokio::test]
async fn h2_pool_closes_idle_connections_after_the_ttl() {
    let server = spawn_h2_echo(ServerBehavior::default()).await;
    let ttl = Duration::from_millis(40);
    let pool = H2Pool::new(pool_config(8, ttl));
    let options = options_at(XhttpMode::StreamOne, "/pool-ttl");
    let (mut stream, _) = pooled_session(&pool, "k", server.addr, &options).await;
    echo_roundtrip(&mut stream, b"ttl").await;
    drop(stream);
    assert_eq!(pool.stats().connections, 1);
    tokio::time::sleep(ttl * 2).await;
    pool.sweep();
    assert_eq!(
        pool.stats().connections,
        0,
        "an idle connection past its TTL must be closed"
    );

    let (mut stream, dialed) = pooled_session(&pool, "k", server.addr, &options).await;
    assert!(dialed);
    echo_roundtrip(&mut stream, b"after ttl").await;
    wait_accepted(&server, 2).await;
    assert_eq!(
        server.accepted.load(std::sync::atomic::Ordering::Relaxed),
        2
    );
}

#[tokio::test]
async fn h2_pool_warm_connection_is_used_without_new_dial() {
    let server = spawn_h2_echo(ServerBehavior::default()).await;
    let mut config = pool_config(8, Duration::from_secs(60));
    config.warm_ttl = Duration::from_secs(60);
    let pool = H2Pool::new(config);
    let options = options_at(XhttpMode::StreamOne, "/pool-warm");

    assert!(
        warm_connection(&pool, "k", server.addr)
            .await
            .expect("warm"),
        "the first warm must publish a connection"
    );
    let stats = pool.stats();
    assert_eq!(stats.connections, 1);
    assert_eq!(stats.sessions, 0, "warming opens no session");
    assert_eq!(stats.warm_connections, 1);
    assert_eq!(stats.connection_sessions, [0]);

    // No XHTTP request travelled on the warm connection.
    let mut requests = server.requests;
    assert!(
        requests.try_recv().is_err(),
        "warming must not send a VLESS/XHTTP session"
    );
    drop(requests);

    let (mut stream, dialed) = pooled_session(&pool, "k", server.addr, &options).await;
    assert!(!dialed, "the first session must take the warm connection");
    echo_roundtrip(&mut stream, b"warm").await;
    drop(stream);
    // `server.requests` was moved above, so poll the counter field directly.
    for _ in 0..500 {
        if server.accepted.load(std::sync::atomic::Ordering::Relaxed) >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(
        server.accepted.load(std::sync::atomic::Ordering::Relaxed),
        1,
        "warm + first session share the single handshake"
    );
    assert_eq!(
        pool.stats().warm_connections,
        0,
        "a used connection is no longer merely warm"
    );

    // A second warm while a connection is live creates no spare.
    assert!(
        !warm_connection(&pool, "k", server.addr)
            .await
            .expect("warm"),
        "warming over a live connection must be a no-op"
    );
    assert_eq!(pool.stats().connections, 1);
}

#[tokio::test]
async fn h2_pool_warm_connection_expires_after_the_warm_ttl() {
    let server = spawn_h2_echo(ServerBehavior::default()).await;
    // Long idle TTL: expiry here is the warm TTL alone.
    let mut config = pool_config(8, Duration::from_secs(60));
    config.warm_ttl = Duration::from_millis(40);
    let pool = H2Pool::new(config);
    let options = options_at(XhttpMode::StreamOne, "/pool-warm-ttl");

    assert!(
        warm_connection(&pool, "k", server.addr)
            .await
            .expect("warm")
    );
    assert_eq!(pool.stats().warm_connections, 1);

    tokio::time::sleep(Duration::from_millis(90)).await;
    pool.sweep();
    let stats = pool.stats();
    assert_eq!(
        stats.connections, 0,
        "an unused warm connection must expire"
    );
    assert_eq!(stats.warm_connections, 0);
    assert!(
        pool.acquire("k").is_none(),
        "an expired warm conn is never handed out"
    );

    let (mut stream, dialed) = pooled_session(&pool, "k", server.addr, &options).await;
    assert!(dialed, "after warm expiry the next session dials fresh");
    echo_roundtrip(&mut stream, b"after warm ttl").await;
    wait_accepted(&server, 2).await;
}

#[tokio::test]
async fn h2_pool_warm_handshake_failure_leaves_the_pool_clean() {
    let pool = H2Pool::new(pool_config(8, Duration::from_secs(60)));

    // A stream whose peer is gone: writing the h2 preface fails, so the
    // handshake itself errors (a merely silent peer would only fail
    // later, when the connection driver notices).
    let (client, server_end) = tokio::io::duplex(1024);
    drop(server_end);
    let reservation = pool.reserve_dial("k").expect("dial slot");
    let result = pool.warm_reserved(reservation, client).await;
    assert!(result.is_err(), "a broken stream must fail the handshake");
    let stats = pool.stats();
    assert_eq!(stats.connections, 0);
    assert_eq!(stats.warm_connections, 0);
    assert_eq!(stats.pending_dials, 0, "the dial slot must be released");

    // The pool is not poisoned: warming a healthy server still works.
    let server = spawn_h2_echo(ServerBehavior::default()).await;
    assert!(
        warm_connection(&pool, "k", server.addr)
            .await
            .expect("warm")
    );
    assert_eq!(pool.stats().connections, 1);
}

#[tokio::test]
async fn h2_pool_warm_is_per_key_and_invalidate_closes_it() {
    let server = spawn_h2_echo(ServerBehavior::default()).await;
    let pool = H2Pool::new(pool_config(8, Duration::from_secs(60)));

    assert!(
        warm_connection(&pool, "k1", server.addr)
            .await
            .expect("warm")
    );
    assert!(
        pool.acquire("k2").is_none(),
        "a warm connection for one server must never serve another key"
    );
    assert!(pool.is_h2_known("k1"));

    // Network change (T225): the warm socket dies with the old path…
    assert_eq!(pool.invalidate(), 1);
    assert_eq!(pool.stats().connections, 0);
    assert_eq!(pool.stats().warm_connections, 0);
    assert!(pool.acquire("k1").is_none());
    // …but the ALPN knowledge survives, so the next warm/refill may dial.
    assert!(pool.is_h2_known("k1"), "h2 knowledge survives a rebind");

    assert!(
        warm_connection(&pool, "k1", server.addr)
            .await
            .expect("rewarm"),
        "the pool must re-warm after invalidation"
    );
    let lease = pool.acquire("k1").expect("the rewarmed connection");
    // Even a dial that already happened must not become a second warm
    // connection while one is live.
    let reservation = pool.reserve_dial("k1").expect("dial slot");
    let tcp = TcpStream::connect(server.addr).await.expect("connect");
    assert!(
        !pool.warm_reserved(reservation, tcp).await.expect("warm"),
        "no spare warm connection while one is live"
    );
    drop(lease);
}

#[tokio::test]
async fn h2_pool_runs_parallel_sessions_with_independent_data() {
    let server = spawn_h2_echo(ServerBehavior::default()).await;
    let pool = H2Pool::new(pool_config(8, Duration::from_secs(60)));
    let options = options_at(XhttpMode::StreamOne, "/pool-parallel");
    // Warm the connection so every task finds it.
    let (mut warm, _) = pooled_session(&pool, "k", server.addr, &options).await;
    echo_roundtrip(&mut warm, b"warm").await;
    drop(warm);

    let mut tasks = Vec::new();
    for task in 0..8u8 {
        let pool = pool.clone();
        let addr = server.addr;
        let options = options.clone();
        tasks.push(tokio::spawn(async move {
            let (mut stream, _) = pooled_session(&pool, "k", addr, &options).await;
            // Multi-frame payload: each stream must get back exactly its own
            // bytes, in order, no matter how the connection interleaves them.
            // 64 KiB per stream stays inside the h2 windows, so writing it all
            // before reading cannot deadlock against the echo server.
            let payload: Vec<u8> = (0..64 * 1024)
                .map(|index| (index as u8).wrapping_mul(31).wrapping_add(task))
                .collect();
            echo_roundtrip(&mut stream, &payload).await;
        }));
    }
    for task in tasks {
        task.await.expect("parallel session");
    }
    wait_accepted(&server, 1).await;
    assert_eq!(
        server.accepted.load(std::sync::atomic::Ordering::Relaxed),
        1,
        "all parallel sessions must share the warmed connection"
    );
    assert_eq!(pool.stats().sessions, 0);
}

/// Reserve+dial+handshake one pooled connection, holding its first lease.
async fn dialed_lease(pool: &H2Pool, key: &str, addr: std::net::SocketAddr) -> super::H2Lease {
    let reservation = pool.reserve_dial(key).expect("dial slot under the cap");
    let tcp = TcpStream::connect(addr).await.expect("connect");
    tcp.set_nodelay(true).expect("nodelay");
    pool.handshake_reserved(reservation, tcp)
        .await
        .expect("handshake")
}

#[tokio::test]
async fn h2_pool_balances_sessions_least_loaded_first() {
    let server = spawn_h2_echo(ServerBehavior::default()).await;
    let pool = H2Pool::new(adaptive_config(4, 2, 4, Duration::from_secs(10)));
    let lease_a1 = dialed_lease(&pool, "k", server.addr).await;
    let lease_a2 = pool.acquire("k").expect("second slot under scale-up");
    assert_eq!(pool.stats().connection_sessions, [2]);
    assert!(
        pool.acquire("k").is_none(),
        "at the scale-up threshold the caller dials instead of piling on"
    );
    let lease_b1 = dialed_lease(&pool, "k", server.addr).await;
    assert_eq!(pool.stats().connection_sessions, [2, 1]);
    // Least loaded wins: the next session lands on the younger connection.
    let lease_b2 = pool.acquire("k").expect("slot on the new connection");
    assert_eq!(pool.stats().connection_sessions, [2, 2]);
    // Drain the first connection; new sessions prefer it again (least loaded,
    // oldest on ties) instead of filling the second to the hard limit.
    drop(lease_a2);
    drop(lease_a1);
    let lease_a3 = pool.acquire("k").expect("slot on drained connection");
    assert_eq!(pool.stats().connection_sessions, [1, 2]);
    drop(lease_a3);
    drop(lease_b2);
    drop(lease_b1);
    assert_eq!(pool.stats().sessions, 0);
}

#[tokio::test]
async fn h2_pool_caps_connections_then_uses_the_hard_session_limit() {
    let server = spawn_h2_echo(ServerBehavior::default()).await;
    let pool = H2Pool::new(adaptive_config(2, 1, 2, Duration::from_secs(10)));
    let lease_a = dialed_lease(&pool, "k", server.addr).await;
    assert!(pool.acquire("k").is_none(), "scale-up threshold reached");
    let lease_b = dialed_lease(&pool, "k", server.addr).await;
    assert!(pool.reserve_dial("k").is_none(), "connection cap reached");
    // At the cap the hard limit applies: both connections fill to 2.
    let lease_a2 = pool.acquire("k").expect("hard slot on first connection");
    let lease_b2 = pool.acquire("k").expect("hard slot on second connection");
    assert_eq!(pool.stats().connection_sessions, [2, 2]);
    assert!(pool.acquire("k").is_none(), "hard limit reached everywhere");
    assert!(pool.acquire_hard("k").is_none());
    // A dial that raced the cap must not become a third connection.
    let tcp = TcpStream::connect(server.addr).await.expect("connect");
    let raced = pool.handshake("k".to_string(), tcp).await;
    assert!(
        matches!(
            raced,
            Err(XhttpError::Malformed("h2 pool connection cap reached"))
        ),
        "cap-raced handshake must fail cleanly"
    );
    assert_eq!(pool.stats().connections, 2);
    drop(lease_a2);
    drop(lease_b2);
    drop(lease_a);
    drop(lease_b);
}

#[tokio::test]
async fn h2_pool_closes_surplus_idle_connections_keeping_one_warm() {
    let server = spawn_h2_echo(ServerBehavior::default()).await;
    let pool = H2Pool::new(adaptive_config(4, 1, 4, Duration::from_millis(0)));
    let lease_a = dialed_lease(&pool, "k", server.addr).await;
    let lease_b = dialed_lease(&pool, "k", server.addr).await;
    assert_eq!(pool.stats().connections, 2);
    drop(lease_a);
    drop(lease_b);
    pool.sweep();
    assert_eq!(
        pool.stats().connections,
        1,
        "surplus idle connections close promptly, one stays warm"
    );
    let lease = pool.acquire("k").expect("the warm connection is reusable");
    drop(lease);
}

#[tokio::test]
async fn h2_pool_coalesces_concurrent_first_dials() {
    let server = spawn_h2_echo(ServerBehavior::default()).await;
    let pool = H2Pool::new(adaptive_config(16, 16, 4, Duration::from_secs(10)));
    let options = options_at(XhttpMode::StreamOne, "/pool-storm");
    let mut tasks = Vec::new();
    for _ in 0..64 {
        let pool = pool.clone();
        let options = options.clone();
        let addr = server.addr;
        tasks.push(tokio::spawn(async move {
            let (mut stream, _) = pooled_session(&pool, "storm", addr, &options).await;
            echo_roundtrip(&mut stream, b"storm").await;
        }));
    }
    for task in tasks {
        task.await.expect("storm session");
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    let accepted = server.accepted.load(std::sync::atomic::Ordering::Relaxed);
    assert!(
        accepted <= 4,
        "64 concurrent first sessions must coalesce into at most the connection cap, accepted {accepted}"
    );
    assert_eq!(pool.stats().sessions, 0);
    assert_eq!(pool.stats().pending_dials, 0);
    assert!(pool.stats().connections <= 4);
}

#[tokio::test]
async fn h2_pool_does_not_leak_dial_reservations_or_connections() {
    let server = spawn_h2_echo(ServerBehavior::default()).await;
    let ttl = Duration::from_millis(40);
    let mut config = adaptive_config(4, 4, 4, Duration::from_millis(0));
    config.idle_ttl = ttl;
    let pool = H2Pool::new(config);
    let options = options_at(XhttpMode::StreamOne, "/pool-leak");
    let (mut stream, _) = pooled_session(&pool, "k", server.addr, &options).await;
    echo_roundtrip(&mut stream, b"leak").await;
    drop(stream);
    // A reservation dropped without a handshake (failed dial, h1 outcome)
    // returns its slot.
    let reservation = pool.reserve_dial("k").expect("dial slot");
    assert_eq!(pool.stats().pending_dials, 1);
    drop(reservation);
    assert_eq!(pool.stats().pending_dials, 0);
    tokio::time::sleep(ttl * 3).await;
    pool.sweep();
    assert_eq!(pool.stats().connections, 0);
    assert_eq!(pool.stats().sessions, 0);
    assert_eq!(pool.stats().pending_dials, 0);
    assert!(pool.stats().connection_sessions.is_empty());
}

/// A long series of sessions on one pool leaves no session slot, dial
/// reservation or connection behind: each short session opens and closes its
/// h2 streams on the shared connection.
#[tokio::test]
async fn h2_pool_long_series_does_not_leak() {
    let server = spawn_h2_echo(ServerBehavior::default()).await;
    let pool = H2Pool::new(pool_config(8, Duration::from_secs(60)));
    let options = options_at(XhttpMode::StreamOne, "/pool-series");
    for round in 0..300u16 {
        let (mut stream, _) = pooled_session(&pool, "series", server.addr, &options).await;
        let payload: Vec<u8> = (0..1024)
            .map(|index| (index as u8).wrapping_add(round as u8))
            .collect();
        echo_roundtrip(&mut stream, &payload).await;
        drop(stream);
    }
    let stats = pool.stats();
    assert_eq!(stats.sessions, 0, "session slots leaked");
    assert_eq!(stats.pending_dials, 0, "dial reservations leaked");
    assert!(
        stats.connections <= 8,
        "connections grew to {}",
        stats.connections
    );
}

/// h2 server that GOAWAYs gracefully right after accepting its first
/// request, then keeps serving the in-flight stream until it ends.
async fn spawn_h2_goaway_server() -> (std::net::SocketAddr, Arc<std::sync::atomic::AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counter = accepted.clone();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let _ = tcp.set_nodelay(true);
            counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            tokio::spawn(async move {
                let mut connection = match h2::server::handshake(tcp).await {
                    Ok(connection) => connection,
                    Err(_) => return,
                };
                let sessions = Arc::new(Mutex::new(Sessions::default()));
                let (records, mut _rx) = mpsc::unbounded_channel();
                let downloaded = Arc::new(std::sync::atomic::AtomicUsize::new(0));
                let mut first = true;
                loop {
                    let Some(request) = connection.accept().await else {
                        return;
                    };
                    let Ok((request, respond)) = request else {
                        return;
                    };
                    if first {
                        connection.graceful_shutdown();
                        first = false;
                    }
                    let sessions = sessions.clone();
                    let records = records.clone();
                    let downloaded = downloaded.clone();
                    tokio::spawn(async move {
                        let _ = handle_request(
                            request,
                            respond,
                            ServerBehavior::default(),
                            sessions,
                            records,
                            downloaded,
                        )
                        .await;
                    });
                }
            });
        }
    });
    (addr, accepted)
}

#[tokio::test]
async fn h2_pool_retires_connection_after_goaway_but_inflight_survives() {
    let (addr, accepted) = spawn_h2_goaway_server().await;
    let pool = H2Pool::new(pool_config(16, Duration::from_secs(60)));
    let options = options_at(XhttpMode::StreamOne, "/pool-goaway");
    let (mut first, dialed) = pooled_session(&pool, "k", addr, &options).await;
    assert!(dialed);
    echo_roundtrip(&mut first, b"before-goaway").await;

    // The server's graceful GOAWAY must stop the pool handing this
    // connection to new sessions even though its driver (and stream 1) are
    // still alive.
    let mut retired = false;
    for _ in 0..200 {
        match pool.acquire("k") {
            Some(lease) => drop(lease),
            None => {
                retired = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(retired, "pool kept handing out a GOAWAY'd connection");

    // The in-flight stream is unaffected by GOAWAY: echo still flows on it.
    echo_roundtrip(&mut first, b"still-alive").await;
    // A new session needs a fresh connection.
    let (mut second, dialed) = pooled_session(&pool, "k", addr, &options).await;
    assert!(dialed, "new session after GOAWAY must dial");
    echo_roundtrip(&mut second, b"second").await;
    assert_eq!(accepted.load(std::sync::atomic::Ordering::Relaxed), 2);
    drop(first);
    drop(second);
    assert_eq!(pool.stats().sessions, 0);
}

fn bench_percentile(sorted: &[f64], pct: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let index = ((sorted.len() as f64 - 1.0) * pct).round() as usize;
    sorted[index.min(sorted.len() - 1)]
}

/// Runs `total` pooled echo sessions at `concurrency` and returns
/// (setup_ms, ttfb_ms) samples in ms.
async fn bench_sessions(
    pool: &H2Pool,
    addr: std::net::SocketAddr,
    options: &HttpOptions,
    total: usize,
    concurrency: usize,
) -> (Vec<f64>, Vec<f64>) {
    let semaphore = Arc::new(tokio::sync::Semaphore::new(concurrency));
    let mut tasks = Vec::with_capacity(total);
    for _ in 0..total {
        let pool = pool.clone();
        let semaphore = semaphore.clone();
        let options = options.clone();
        tasks.push(tokio::spawn(async move {
            let _permit = semaphore.acquire().await.expect("permit");
            let started = Instant::now();
            let (mut stream, _) = pooled_session(&pool, "bench", addr, &options).await;
            let setup = started.elapsed().as_secs_f64() * 1e3;
            let payload = [7u8; 4096];
            stream.write_all(&payload).await.expect("bench write");
            stream.flush().await.expect("bench flush");
            let wrote = Instant::now();
            let mut first = [0u8; 4096];
            stream.read_exact(&mut first).await.expect("bench read");
            let ttfb = wrote.elapsed().as_secs_f64() * 1e3;
            assert_eq!(first, payload);
            (setup, ttfb)
        }));
    }
    let mut setups = Vec::with_capacity(total);
    let mut ttfbs = Vec::with_capacity(total);
    for task in tasks {
        let (setup, ttfb) = task.await.expect("bench session");
        setups.push(setup);
        ttfbs.push(ttfb);
    }
    setups.sort_by(|a, b| a.partial_cmp(b).expect("finite"));
    ttfbs.sort_by(|a, b| a.partial_cmp(b).expect("finite"));
    (setups, ttfbs)
}

fn proc_cpu_rss() -> (f64, u64) {
    let stat = std::fs::read_to_string("/proc/self/stat").unwrap_or_default();
    let ticks: f64 = 100.0;
    let fields: Vec<&str> = stat
        .rsplit(')')
        .next()
        .unwrap_or("")
        .split_whitespace()
        .collect();
    let cpu_ms = fields
        .get(11)
        .and_then(|v| v.parse::<f64>().ok())
        .zip(fields.get(12).and_then(|v| v.parse::<f64>().ok()))
        .map(|(u, s)| (u + s) / ticks * 1e3)
        .unwrap_or(0.0);
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let rss_kib = status
        .lines()
        .find(|l| l.starts_with("VmHWM:"))
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    (cpu_ms, rss_kib)
}

/// Throughput of 8 parallel 1 MiB echo streams on one pool.
async fn bench_throughput_mib_s(
    pool: &H2Pool,
    addr: std::net::SocketAddr,
    options: &HttpOptions,
) -> f64 {
    let payload = vec![9u8; 1024 * 1024];
    let started = Instant::now();
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let pool = pool.clone();
        let options = options.clone();
        let payload = payload.clone();
        tasks.push(tokio::spawn(async move {
            let (stream, _) = pooled_session(&pool, "bench-tput", addr, &options).await;
            let (mut rd, mut wr) = tokio::io::split(stream);
            let payload_len = payload.len();
            let writer = tokio::spawn(async move {
                wr.write_all(&payload).await.expect("tput write");
                wr.flush().await.expect("tput flush");
            });
            let mut reply = vec![0u8; payload_len];
            rd.read_exact(&mut reply).await.expect("tput read");
            writer.await.expect("tput writer");
            assert!(reply.iter().all(|byte| *byte == 9));
        }));
    }
    for task in tasks {
        task.await.expect("tput session");
    }
    let secs = started.elapsed().as_secs_f64();
    (8.0 * 1.0) / secs
}

/// Head-of-line probe: one slow-reader stream holds 2 MiB of unread echo
/// while 7 fast streams echo 256 KiB each. A 1 MiB connection window is
/// fully consumed by the slow stream alone, starving the fast seven;
/// a window sized per-stream times sessions is not. Returns ms until the
/// fast seven finish, or -1 on a 10 s timeout.
async fn bench_hol_ms(pool: &H2Pool, addr: std::net::SocketAddr, options: &HttpOptions) -> i64 {
    let payload = vec![5u8; 256 * 1024];
    // Warm one connection and park the slow session on it.
    let (slow_stream, _) = pooled_session(pool, "bench-hol", addr, options).await;
    let (slow_rd, mut slow_wr) = tokio::io::split(slow_stream);
    let slow_payload = vec![6u8; 2 * 1024 * 1024];
    let slow_writer = tokio::spawn(async move {
        let _ = slow_wr.write_all(&slow_payload).await;
        let _ = slow_wr.flush().await;
    });
    // Let the slow stream fill every window before the fast seven start:
    // without this the fast sessions can finish before the slow echo has
    // consumed the connection window, and the probe measures nothing.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let started = Instant::now();
    let mut tasks = Vec::new();
    for _ in 0..7 {
        let pool = pool.clone();
        let options = options.clone();
        let payload = payload.clone();
        tasks.push(tokio::spawn(async move {
            let (stream, _) = pooled_session(&pool, "bench-hol", addr, &options).await;
            let (mut rd, mut wr) = tokio::io::split(stream);
            let len = payload.len();
            let writer = tokio::spawn(async move {
                wr.write_all(&payload).await.expect("hol write");
                wr.flush().await.expect("hol flush");
            });
            let mut reply = vec![0u8; len];
            rd.read_exact(&mut reply).await.expect("hol read");
            writer.await.expect("hol writer");
            assert!(reply.iter().all(|b| *b == 5));
        }));
    }
    let all = async {
        for task in tasks {
            task.await.expect("hol session");
        }
    };
    let done = tokio::time::timeout(Duration::from_secs(10), all).await;
    slow_writer.abort();
    drop(slow_rd);
    match done {
        Ok(()) => started.elapsed().as_millis() as i64,
        Err(_) => -1,
    }
}

#[tokio::test]
#[ignore = "bench: cargo test -p svwin-core --lib h2_pool_bench_matrix -- --ignored --nocapture"]
async fn h2_pool_bench_matrix() {
    let server = spawn_h2_echo(ServerBehavior::default()).await;
    let options = options_at(XhttpMode::StreamOne, "/bench");
    for (label, config) in bench_configs() {
        let pool = H2Pool::new(config);
        // Ping variants only need one concurrency slice; window-isolation
        // variants skip the slow sequential slice (conc=1 is identical for
        // every config: one session at a time on one warm connection).
        let concurrencies: &[usize] = if label.starts_with("ping") {
            &[8]
        } else if matches!(
            label,
            "connwin" | "streamwin" | "hard16" | "tuned8" | "tuned16"
        ) {
            &[8, 64, 256]
        } else {
            &[1, 8, 64, 256]
        };
        for &concurrency in concurrencies {
            let (setups, ttfbs) =
                bench_sessions(&pool, server.addr, &options, 1000, concurrency).await;
            let (cpu_ms, rss_kib) = proc_cpu_rss();
            println!(
                "BENCH {label} conc={concurrency} setup_p50={:.3} setup_p99={:.3} ttfb_p50={:.3} ttfb_p99={:.3} conns={} accepted={} cpu_ms={cpu_ms:.0} rss_kib={rss_kib}",
                bench_percentile(&setups, 0.50),
                bench_percentile(&setups, 0.99),
                bench_percentile(&ttfbs, 0.50),
                bench_percentile(&ttfbs, 0.99),
                pool.stats().connections,
                server.accepted.load(std::sync::atomic::Ordering::Relaxed),
            );
        }
        let mib_s = bench_throughput_mib_s(&pool, server.addr, &options).await;
        let hol_ms = bench_hol_ms(&pool, server.addr, &options).await;
        let (cpu_ms, rss_kib) = proc_cpu_rss();
        println!(
            "BENCH {label} tput8={mib_s:.1}MiB/s hol_ms={hol_ms} conns={} cpu_ms={cpu_ms:.0} rss_kib={rss_kib}",
            pool.stats().connections
        );
    }
}

/// T238 measurements: setup + echo TTFB of the *first* session on a fresh
/// pool (cold: dial inside the request) vs after warming (the handshake
/// already paid at preconnect time). Loopback debug numbers: relative
/// deltas matter, and every warm iteration must dial zero times.
#[tokio::test]
#[ignore = "bench: cargo test -p svwin-core --lib h2_warm_bench -- --ignored --nocapture"]
async fn h2_warm_bench() {
    let server = spawn_h2_echo(ServerBehavior::default()).await;
    let options = options_at(XhttpMode::StreamOne, "/warm-bench");
    let iterations = 100;

    let mut cold_setup: Vec<f64> = Vec::new();
    let mut cold_ttfb: Vec<f64> = Vec::new();
    for _ in 0..iterations {
        let pool = H2Pool::new(pool_config(16, Duration::from_secs(60)));
        let start = Instant::now();
        let (mut stream, dialed) = pooled_session(&pool, "k", server.addr, &options).await;
        cold_setup.push(start.elapsed().as_secs_f64() * 1e3);
        assert!(dialed, "a cold pool must dial");
        let start = Instant::now();
        echo_roundtrip(&mut stream, b"cold").await;
        cold_ttfb.push(start.elapsed().as_secs_f64() * 1e3);
        drop(stream);
    }
    let accepted_cold = server.accepted.load(std::sync::atomic::Ordering::Relaxed);

    let mut warm_dial: Vec<f64> = Vec::new();
    let mut warm_setup: Vec<f64> = Vec::new();
    let mut warm_ttfb: Vec<f64> = Vec::new();
    for _ in 0..iterations {
        let pool = H2Pool::new(pool_config(16, Duration::from_secs(60)));
        let start = Instant::now();
        assert!(
            warm_connection(&pool, "k", server.addr)
                .await
                .expect("warm")
        );
        warm_dial.push(start.elapsed().as_secs_f64() * 1e3);
        let start = Instant::now();
        let (mut stream, dialed) = pooled_session(&pool, "k", server.addr, &options).await;
        warm_setup.push(start.elapsed().as_secs_f64() * 1e3);
        assert!(!dialed, "a warm pool must not dial for the first session");
        let start = Instant::now();
        echo_roundtrip(&mut stream, b"warm").await;
        warm_ttfb.push(start.elapsed().as_secs_f64() * 1e3);
        drop(stream);
    }
    let accepted_warm = server.accepted.load(std::sync::atomic::Ordering::Relaxed);

    for samples in [
        &mut cold_setup,
        &mut cold_ttfb,
        &mut warm_dial,
        &mut warm_setup,
        &mut warm_ttfb,
    ] {
        samples.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    }
    println!(
        "WARM-BENCH cold_setup_p50={:.3}ms cold_ttfb_p50={:.3}ms warm_dial_p50={:.3}ms warm_setup_p50={:.3}ms warm_ttfb_p50={:.3}ms accepted_cold={} accepted_warm={} handshakes_per_first_session_cold=1 handshakes_during_first_request_warm=0",
        bench_percentile(&cold_setup, 0.50),
        bench_percentile(&cold_ttfb, 0.50),
        bench_percentile(&warm_dial, 0.50),
        bench_percentile(&warm_setup, 0.50),
        bench_percentile(&warm_ttfb, 0.50),
        accepted_cold,
        accepted_warm - accepted_cold,
    );
}

fn bench_cfg(
    stream_window: u32,
    connection_window: u32,
    scale_up: usize,
    max_connections: usize,
) -> PoolConfig {
    PoolConfig {
        max_sessions: 16,
        scale_up_sessions: scale_up,
        max_connections,
        stream_window,
        connection_window,
        idle_ttl: Duration::from_secs(60),
        reaper_interval: Duration::from_secs(3600),
        ..PoolConfig::default()
    }
}

fn bench_configs() -> Vec<(&'static str, PoolConfig)> {
    const MIB: u32 = 1024 * 1024;
    vec![
        // Pre-T229 windows/limit, but with dial coalescing (unbounded
        // connections collapse to the cap only via scale_up==hard).
        ("oldwin", bench_cfg(MIB, MIB, 16, 64)),
        ("tuned4", bench_cfg(4 * MIB, 16 * MIB, 8, 4)),
        ("tuned8", bench_cfg(4 * MIB, 16 * MIB, 8, 8)),
        ("tuned16", bench_cfg(4 * MIB, 16 * MIB, 8, 16)),
        ("connwin", bench_cfg(MIB, 16 * MIB, 8, 4)),
        ("streamwin", bench_cfg(4 * MIB, MIB, 8, 4)),
        ("hard16", bench_cfg(4 * MIB, 16 * MIB, 16, 4)),
        (
            "ping1s",
            PoolConfig {
                keepalive_interval: Some(Duration::from_secs(1)),
                ..bench_cfg(4 * MIB, 16 * MIB, 8, 4)
            },
        ),
        (
            "ping30s",
            PoolConfig {
                keepalive_interval: Some(Duration::from_secs(30)),
                ..bench_cfg(4 * MIB, 16 * MIB, 8, 4)
            },
        ),
    ]
}

#[tokio::test]
async fn h1_packet_up_buffer_is_bounded_when_the_upload_stalls() {
    // A duplex peer that never reads: poll_write may only fill MAX_BUFFER,
    // then it must return Pending instead of accepting more.
    let (client, _server) = tokio::io::duplex(8 * 1024);
    let base = Base::new("edge.example", "/x", false);
    let mut packet = H1PacketUp {
        stream: Some(Box::new(client)),
        base,
        session: "session".to_string(),
        seq: 0,
        buffer: BytesMut::new(),
        state: PacketState::Idle,
        shutdown: false,
        last_resp_clean: true,
        last_resp_close: false,
    };
    let chunk = [0x5au8; 8192];
    let mut accepted = 0;
    loop {
        let polled = tokio::time::timeout(
            Duration::from_millis(200),
            std::future::poll_fn(|cx| packet.poll_write(cx, &chunk)),
        )
        .await;
        match polled {
            Err(_) => break,
            Ok(Ok(0)) => break,
            Ok(Ok(written)) => accepted += written,
            Ok(Err(error)) => panic!("write failed while the upload was stalled: {error}"),
        }
        assert!(
            accepted <= MAX_BUFFER + MAX_PACKET,
            "upload buffer grew past its cap: {accepted}"
        );
    }
    assert!(
        accepted >= MAX_BUFFER,
        "the cap must be reached: {accepted}"
    );
}

#[tokio::test]
async fn h1_connection_drop_mid_upload_is_an_error() {
    let (client, mut server) = tokio::io::duplex(8 * 1024);
    tokio::spawn(async move {
        let _head = crate::transport::tests::read_request_head(&mut server)
            .await
            .expect("request head");
        server
            .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
            .await
            .expect("response head");
        let mut scratch = [0u8; 1024];
        let _ = server.read(&mut scratch).await;
        // Dropping the peer in the middle of the upload.
    });

    let mut stream = connect(
        client,
        &options(XhttpMode::StreamOne),
        "edge.example",
        HttpVersion::H1,
        false,
    )
    .await
    .expect("connect h1");
    let payload = vec![9u8; 64 * 1024];
    let result = tokio::time::timeout(Duration::from_secs(5), async {
        stream.write_all(&payload).await?;
        stream.flush().await
    })
    .await
    .expect("a dropped upload connection must not hang");
    result.expect_err("a dropped upload connection must surface an error");
}

#[tokio::test]
async fn h1_half_close_still_reads_the_rest_of_the_response() {
    let (client, mut server) = tokio::io::duplex(8 * 1024);
    tokio::spawn(async move {
        let (_head, leftover) =
            crate::transport::read_http_head(&mut server, crate::transport::MAX_HTTP_HEAD)
                .await
                .expect("request head");
        server
            .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
            .await
            .expect("response head");
        let mut decoder = ChunkedDecoder::default();
        let mut wire = leftover;
        let mut payload = BytesMut::new();
        let mut scratch = [0u8; 1024];
        while !decoder.done() {
            decoder.decode(&mut wire, &mut payload).expect("decode");
            if decoder.done() {
                break;
            }
            let read = server.read(&mut scratch).await.expect("read upload");
            if read == 0 {
                return;
            }
            wire.extend_from_slice(&scratch[..read]);
        }
        assert_eq!(&payload[..], b"hello");
        let mut frame = BytesMut::new();
        encode_chunk(&mut frame, b"tail");
        frame.extend_from_slice(b"0\r\n\r\n");
        server.write_all(&frame).await.expect("tail");
    });

    let mut stream = connect(
        client,
        &options(XhttpMode::StreamOne),
        "edge.example",
        HttpVersion::H1,
        false,
    )
    .await
    .expect("connect h1");
    stream.write_all(b"hello").await.expect("write");
    stream.shutdown().await.expect("half-close");
    let mut reply = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut reply))
        .await
        .expect("the response must keep flowing after half-close")
        .expect("read response");
    assert_eq!(reply, b"tail");
}

#[tokio::test]
async fn h1_read_after_eof_returns_empty_without_touching_the_buffer() {
    let (client, mut server) = tokio::io::duplex(1024);
    tokio::spawn(async move {
        let _head = crate::transport::tests::read_request_head(&mut server)
            .await
            .expect("request head");
        server
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")
            .await
            .expect("response");
        tokio::time::sleep(Duration::from_secs(2)).await;
    });

    let mut stream = connect(
        client,
        &options(XhttpMode::StreamOne),
        "edge.example",
        HttpVersion::H1,
        false,
    )
    .await
    .expect("connect h1");
    let mut body = [0u8; 5];
    stream.read_exact(&mut body).await.expect("body");
    assert_eq!(&body, b"hello");

    let mut buf = [0xaau8; 8];
    for _ in 0..2 {
        let read = tokio::time::timeout(Duration::from_secs(1), stream.read(&mut buf))
            .await
            .expect("read after EOF must not block")
            .expect("read after EOF");
        assert_eq!(read, 0);
        assert_eq!(buf, [0xaau8; 8], "no data may be produced after EOF");
    }
}

// --- h1 connection pool -----------------------------------------------------

/// Mock HTTP/1.1 XHTTP server with keep-alive request loops per connection.
///
/// Unlike the one-shot servers above it serves request after request on the
/// same TCP connection (the behavior a pooling-friendly front end has):
/// download GETs stream a session channel and end it with the chunked
/// terminator, packet POSTs answer `Content-Length: 0`, stream-up/stream-one
/// POSTs echo channel data as it arrives. With `reject_reused_download` a
/// second GET on one connection gets Xray's 400, like its splithttp handler.
struct H1MockServer {
    addr: std::net::SocketAddr,
    accepted: Arc<std::sync::atomic::AtomicUsize>,
    /// While true, connection tasks drop their socket at the next read
    /// (used to break a pooled connection server-side).
    broken: tokio::sync::watch::Sender<bool>,
}

impl H1MockServer {
    fn break_all_conns(&self) {
        self.broken.send_replace(true);
    }

    fn allow_conns_again(&self) {
        self.broken.send_replace(false);
    }
}

async fn spawn_h1_mock(reject_reused_download: bool) -> H1MockServer {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let accepts = accepted.clone();
    let (broken, broken_rx) = tokio::sync::watch::channel(false);
    let sessions = Arc::new(Mutex::new(Sessions::default()));
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            // Like production sockets (outbound/mod.rs): no Nagle stalls.
            let _ = tcp.set_nodelay(true);
            accepts.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let sessions = sessions.clone();
            let broken_rx = broken_rx.clone();
            tokio::spawn(async move {
                serve_h1_mock(tcp, sessions, reject_reused_download, broken_rx).await;
            });
        }
    });
    H1MockServer {
        addr,
        accepted,
        broken,
    }
}

fn close_h1_session(sessions: &Arc<Mutex<Sessions>>, id: &str) {
    sessions.lock().expect("sessions lock").map.remove(id);
}

/// Reads chunked upload data until the terminal chunk or EOF, returning one
/// decoded piece at a time (`None` at the end).
async fn next_chunk_piece(
    tcp: &mut TcpStream,
    wire: &mut BytesMut,
    decoder: &mut ChunkedDecoder,
) -> Option<BytesMut> {
    let mut decoded = BytesMut::new();
    loop {
        decoder.decode(wire, &mut decoded).expect("decode chunk");
        if !decoded.is_empty() {
            return Some(decoded);
        }
        if decoder.done() {
            return None;
        }
        let mut scratch = [0u8; 4096];
        match tcp.read(&mut scratch).await {
            Ok(0) | Err(_) => return None,
            Ok(read) => wire.extend_from_slice(&scratch[..read]),
        }
    }
}

async fn serve_h1_mock(
    mut tcp: TcpStream,
    sessions: Arc<Mutex<Sessions>>,
    reject_reused_download: bool,
    mut broken: tokio::sync::watch::Receiver<bool>,
) {
    let mut carry = BytesMut::new();
    let mut downloads_on_conn = 0usize;
    loop {
        // Read one request head (honoring bytes carried over from the last).
        let head = loop {
            match crate::transport::take_http_head(&mut carry) {
                Ok(Some(head)) => break head,
                Ok(None) => {}
                Err(_) => return,
            }
            if carry.len() >= crate::transport::MAX_HTTP_HEAD {
                return;
            }
            let mut scratch = [0u8; 4096];
            let read = tokio::select! {
                biased;
                result = broken.wait_for(|closed| *closed) => {
                    let _ = result;
                    return;
                }
                read = tcp.read(&mut scratch) => read,
            };
            match read {
                Ok(0) | Err(_) => return,
                Ok(read) => carry.extend_from_slice(&scratch[..read]),
            }
        };
        let method = head.method.clone().unwrap_or_default();
        let path = head.path.clone().unwrap_or_default();
        let mut segments = path
            .trim_start_matches('/')
            .split('/')
            .filter(|p| !p.is_empty());
        let _base = segments.next();
        let session = segments.next().map(str::to_string);
        let seq = segments.next().map(str::to_string);
        let mut wire = std::mem::take(&mut carry);
        if method == "GET" {
            let id = session.unwrap_or_default();
            downloads_on_conn += 1;
            if reject_reused_download && downloads_on_conn > 1 {
                let _ = tcp
                    .write_all(
                        b"HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\nContent-Length: 15\r\n\r\n400 Bad Request",
                    )
                    .await;
                return;
            }
            let Some(mut receiver) = take_receiver(&sessions, &id) else {
                let _ = tcp
                    .write_all(
                        b"HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\nContent-Length: 15\r\n\r\n400 Bad Request",
                    )
                    .await;
                return;
            };
            if tcp
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n")
                .await
                .is_err()
            {
                return;
            }
            while let Some(data) = receiver.recv().await {
                let mut frame = BytesMut::new();
                encode_chunk(&mut frame, &data);
                if tcp.write_all(&frame).await.is_err() {
                    return;
                }
            }
            if tcp.write_all(b"0\r\n\r\n").await.is_err() {
                return;
            }
            continue;
        }
        if method != "POST" {
            return;
        }
        if let (Some(id), Some(_seq)) = (&session, &seq) {
            // packet-up POST: finite body, then the session is done (the
            // mock target answers one packet and closes, like a short
            // request/response exchange through the real thing).
            let length: usize = head
                .header("content-length")
                .expect("packet Content-Length")
                .parse()
                .expect("packet length");
            while wire.len() < length {
                let mut scratch = [0u8; 4096];
                match tcp.read(&mut scratch).await {
                    Ok(0) | Err(_) => return,
                    Ok(read) => wire.extend_from_slice(&scratch[..read]),
                }
            }
            let payload = wire.split_to(length).freeze();
            carry = wire;
            let sender = session_sender(&sessions, id);
            let _ = sender.send(payload);
            drop(sender);
            close_h1_session(&sessions, id);
            if tcp
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .await
                .is_err()
            {
                return;
            }
            continue;
        }
        // Streaming POST: answer at once, then echo/forward until the
        // terminal chunk (or EOF, for stream-up's half-closed upload).
        if tcp
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n")
            .await
            .is_err()
        {
            return;
        }
        let mut decoder = ChunkedDecoder::default();
        match &session {
            None => {
                // stream-one: echo in place.
                while let Some(data) = next_chunk_piece(&mut tcp, &mut wire, &mut decoder).await {
                    let mut frame = BytesMut::new();
                    encode_chunk(&mut frame, &data);
                    if tcp.write_all(&frame).await.is_err() {
                        return;
                    }
                }
                if tcp.write_all(b"0\r\n\r\n").await.is_err() {
                    return;
                }
            }
            Some(id) => {
                // stream-up upload: forward to the session's download.
                let sender = session_sender(&sessions, id);
                while let Some(data) = next_chunk_piece(&mut tcp, &mut wire, &mut decoder).await {
                    let _ = sender.send(data.freeze());
                }
                drop(sender);
                close_h1_session(&sessions, id);
                let _ = tcp.write_all(b"0\r\n\r\n").await;
            }
        }
    }
}

fn h1_pool_config(max_idle: usize, idle_ttl: Duration) -> H1PoolConfig {
    H1PoolConfig {
        max_idle,
        idle_ttl,
        reaper_interval: Duration::from_secs(3600),
    }
}

/// Opens a session the way `VlessOutbound::try_pooled_h1` does: pooled
/// connections first, a fresh dial on a miss or a pooled failure. Returns
/// whether the download connection was freshly dialed.
async fn pooled_h1_session(
    pool: &H1Pool,
    addr: std::net::SocketAddr,
    mode: XhttpMode,
) -> (super::XhttpStream, bool) {
    let path = "/pool-h1";
    let options = options_at(mode, path);
    let base = Base::with_server("edge.example", &addr.to_string(), path, false);
    let key = base.pool_key().to_string();
    let banned = pool.download_banned(&key);
    let (down, up) = match mode {
        XhttpMode::StreamOne => (pool.take(&key, true), None),
        XhttpMode::StreamUp => {
            if banned {
                (None, None)
            } else {
                (pool.take(&key, true), None)
            }
        }
        XhttpMode::PacketUp => {
            let down = if banned { None } else { pool.take(&key, true) };
            let up = pool.take(&key, false);
            (down, up)
        }
        XhttpMode::Auto => (None, None),
    };
    if down.is_some() || up.is_some() {
        let dialer = Arc::new(TcpDialer { addr });
        match connect_h1_pooled(&options, base.clone(), down, up, dialer, pool.clone()).await {
            Ok(stream) => return (stream, false),
            Err(error) => {
                log::debug!("test pooled h1 failed ({error}), dialing fresh");
            }
        }
    }
    let tcp = TcpStream::connect(addr).await.expect("connect");
    let dialer = Arc::new(TcpDialer { addr });
    let stream = connect_with_dialer_key_pooled(
        tcp,
        &options,
        "edge.example",
        &addr.to_string(),
        HttpVersion::H1,
        false,
        Some(dialer),
        Some(pool.clone()),
    )
    .await
    .expect("fresh h1 session");
    (stream, true)
}

async fn h1_read_eof(stream: &mut super::XhttpStream) {
    let mut buf = [0u8; 1];
    let read = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf))
        .await
        .expect("read EOF must not hang")
        .expect("read EOF");
    assert_eq!(read, 0, "expected the response terminator");
}

/// Waits until `pool` holds `idle` connections (pool return happens on drop,
/// which is synchronous, but the mock side may lag a tick behind).
async fn wait_pool_idle(pool: &H1Pool, idle: usize) {
    for _ in 0..200 {
        if pool.stats().idle == idle {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(pool.stats().idle, idle);
}

#[tokio::test]
async fn h1_pool_reuses_connections_for_packet_up() {
    let server = spawn_h1_mock(false).await;
    let pool = H1Pool::new(h1_pool_config(8, Duration::from_secs(60)));
    let (mut stream, dialed) = pooled_h1_session(&pool, server.addr, XhttpMode::PacketUp).await;
    assert!(dialed);
    echo_roundtrip(&mut stream, b"pkt-first").await;
    h1_read_eof(&mut stream).await;
    drop(stream);
    wait_pool_idle(&pool, 2).await;
    wait_accepted_h1(&server, 2).await;

    let (mut stream, dialed) = pooled_h1_session(&pool, server.addr, XhttpMode::PacketUp).await;
    assert!(
        !dialed,
        "second packet-up session must reuse both connections"
    );
    echo_roundtrip(&mut stream, b"pkt-second").await;
    h1_read_eof(&mut stream).await;
    drop(stream);
    assert_eq!(
        server.accepted.load(std::sync::atomic::Ordering::Relaxed),
        2,
        "two sessions share the download and upload connections"
    );
}

async fn wait_accepted_h1(server: &H1MockServer, count: usize) {
    for _ in 0..500 {
        if server.accepted.load(std::sync::atomic::Ordering::Relaxed) >= count {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(
        server.accepted.load(std::sync::atomic::Ordering::Relaxed),
        count
    );
}

#[tokio::test]
async fn h1_pool_reuses_download_for_stream_up() {
    let server = spawn_h1_mock(false).await;
    let pool = H1Pool::new(h1_pool_config(8, Duration::from_secs(60)));
    let (mut stream, dialed) = pooled_h1_session(&pool, server.addr, XhttpMode::StreamUp).await;
    assert!(dialed);
    // The echo must arrive while the upload body is still open.
    echo_roundtrip(&mut stream, b"up-first").await;
    stream.shutdown().await.expect("half-close upload");
    let mut rest = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut rest))
        .await
        .expect("download must end after half-close")
        .expect("read to end");
    assert!(rest.is_empty());
    drop(stream);
    wait_pool_idle(&pool, 1).await;
    wait_accepted_h1(&server, 2).await;

    let (mut stream, dialed) = pooled_h1_session(&pool, server.addr, XhttpMode::StreamUp).await;
    assert!(!dialed, "the download connection must be reused");
    echo_roundtrip(&mut stream, b"up-second").await;
    stream.shutdown().await.expect("half-close upload");
    let mut rest = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut rest))
        .await
        .expect("download must end after half-close")
        .expect("read to end");
    assert!(rest.is_empty());
    drop(stream);
    assert_eq!(
        server.accepted.load(std::sync::atomic::Ordering::Relaxed),
        3,
        "the upload POST still dials (Connection: close), the download is reused"
    );
}

#[tokio::test]
async fn h1_pool_reuses_stream_one_when_the_server_keeps_it_alive() {
    // The mock ignores `Connection: close` and loops requests per
    // connection, so a properly terminated stream-one session is pooled.
    let server = spawn_h1_mock(false).await;
    let pool = H1Pool::new(h1_pool_config(8, Duration::from_secs(60)));
    let (mut stream, dialed) = pooled_h1_session(&pool, server.addr, XhttpMode::StreamOne).await;
    assert!(dialed);
    echo_roundtrip(&mut stream, b"one-first").await;
    stream.shutdown().await.expect("half-close");
    let mut rest = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut rest))
        .await
        .expect("response must end")
        .expect("read to end");
    assert!(rest.is_empty());
    drop(stream);
    wait_pool_idle(&pool, 1).await;

    let (mut stream, dialed) = pooled_h1_session(&pool, server.addr, XhttpMode::StreamOne).await;
    assert!(!dialed);
    echo_roundtrip(&mut stream, b"one-second").await;
    stream.shutdown().await.expect("half-close");
    let mut rest = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut rest)).await;
    drop(stream);
    assert_eq!(
        server.accepted.load(std::sync::atomic::Ordering::Relaxed),
        1,
        "both stream-one sessions share one connection"
    );
}

#[tokio::test]
async fn h1_pool_bans_download_reuse_when_the_server_rejects_it() {
    // Xray's splithttp handler serves one download per connection and
    // answers a reused GET with 400: the pooled attempt must fail over to
    // a fresh dial, ban the key, and never pool a download for it again.
    let server = spawn_h1_mock(true).await;
    let pool = H1Pool::new(h1_pool_config(8, Duration::from_secs(60)));
    let base = Base::with_server("edge.example", &server.addr.to_string(), "/pool-h1", false);
    let (mut stream, dialed) = pooled_h1_session(&pool, server.addr, XhttpMode::StreamUp).await;
    assert!(dialed);
    echo_roundtrip(&mut stream, b"ban-first").await;
    stream.shutdown().await.expect("half-close");
    let mut rest = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut rest)).await;
    drop(stream);
    wait_pool_idle(&pool, 1).await;

    let (mut stream, dialed) = pooled_h1_session(&pool, server.addr, XhttpMode::StreamUp).await;
    assert!(
        dialed,
        "a rejected pooled download must fall back to a fresh dial"
    );
    assert!(pool.download_banned(base.pool_key()));
    echo_roundtrip(&mut stream, b"ban-second").await;
    stream.shutdown().await.expect("half-close");
    let mut rest = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut rest)).await;
    drop(stream);
    assert_eq!(
        pool.stats().idle,
        0,
        "downloads of a banned key must not be pooled again"
    );

    let (mut stream, dialed) = pooled_h1_session(&pool, server.addr, XhttpMode::StreamUp).await;
    assert!(dialed, "a banned key dials fresh without a pooled attempt");
    echo_roundtrip(&mut stream, b"ban-third").await;
    drop(stream);
}

#[tokio::test]
async fn h1_pool_expires_idle_connections_after_the_ttl() {
    let server = spawn_h1_mock(false).await;
    let ttl = Duration::from_millis(40);
    let pool = H1Pool::new(h1_pool_config(8, ttl));
    let (mut stream, _) = pooled_h1_session(&pool, server.addr, XhttpMode::PacketUp).await;
    echo_roundtrip(&mut stream, b"ttl").await;
    h1_read_eof(&mut stream).await;
    drop(stream);
    wait_pool_idle(&pool, 2).await;
    tokio::time::sleep(ttl * 2).await;
    pool.sweep();
    assert_eq!(pool.stats().idle, 0, "idle past the TTL must be closed");

    let (mut stream, dialed) = pooled_h1_session(&pool, server.addr, XhttpMode::PacketUp).await;
    assert!(dialed);
    echo_roundtrip(&mut stream, b"after ttl").await;
    drop(stream);
}

#[tokio::test]
async fn h1_pool_limit_keeps_only_max_idle_connections() {
    let server = spawn_h1_mock(false).await;
    let pool = H1Pool::new(h1_pool_config(1, Duration::from_secs(60)));
    let (mut stream, _) = pooled_h1_session(&pool, server.addr, XhttpMode::PacketUp).await;
    echo_roundtrip(&mut stream, b"limit").await;
    h1_read_eof(&mut stream).await;
    drop(stream);
    wait_pool_idle(&pool, 1).await;
    assert_eq!(
        pool.stats().idle,
        1,
        "a packet-up session ends with two clean connections, the pool keeps one"
    );
}

#[tokio::test]
async fn h1_pool_discards_a_connection_the_server_closed() {
    let server = spawn_h1_mock(false).await;
    let pool = H1Pool::new(h1_pool_config(8, Duration::from_secs(60)));
    let (mut stream, _) = pooled_h1_session(&pool, server.addr, XhttpMode::StreamUp).await;
    echo_roundtrip(&mut stream, b"break-first").await;
    stream.shutdown().await.expect("half-close");
    let mut rest = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut rest)).await;
    drop(stream);
    wait_pool_idle(&pool, 1).await;

    // The server closes the pooled connection: checkout must discard it
    // instead of handing out a dead socket.
    server.break_all_conns();
    tokio::time::sleep(Duration::from_millis(50)).await;
    server.allow_conns_again();
    let (mut stream, dialed) = pooled_h1_session(&pool, server.addr, XhttpMode::StreamUp).await;
    assert!(
        dialed,
        "a server-closed pooled connection must not be handed out"
    );
    echo_roundtrip(&mut stream, b"break-second").await;
    drop(stream);
}

#[tokio::test]
async fn h1_pool_does_not_pool_an_unfinished_session() {
    let server = spawn_h1_mock(false).await;
    let pool = H1Pool::new(h1_pool_config(8, Duration::from_secs(60)));
    let (mut stream, _) = pooled_h1_session(&pool, server.addr, XhttpMode::StreamUp).await;
    echo_roundtrip(&mut stream, b"unfinished").await;
    drop(stream);
    assert_eq!(
        pool.stats().idle,
        0,
        "a download that never terminated must not be pooled"
    );
}

#[tokio::test]
async fn h1_pool_runs_concurrent_stream_up_sessions() {
    let server = spawn_h1_mock(false).await;
    let pool = H1Pool::new(h1_pool_config(8, Duration::from_secs(60)));
    // Warm one download connection into the pool.
    let (mut warm, _) = pooled_h1_session(&pool, server.addr, XhttpMode::StreamUp).await;
    echo_roundtrip(&mut warm, b"warm").await;
    warm.shutdown().await.expect("half-close");
    let mut rest = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), warm.read_to_end(&mut rest)).await;
    drop(warm);
    wait_pool_idle(&pool, 1).await;

    let mut tasks = Vec::new();
    for index in 0..4u8 {
        let pool = pool.clone();
        let addr = server.addr;
        tasks.push(tokio::spawn(async move {
            let (mut stream, _) = pooled_h1_session(&pool, addr, XhttpMode::StreamUp).await;
            let payload = format!("concurrent-{index}");
            echo_roundtrip(&mut stream, payload.as_bytes()).await;
            stream.shutdown().await.expect("half-close");
            let mut rest = Vec::new();
            tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut rest))
                .await
                .expect("download must end")
                .expect("read to end");
            assert!(rest.is_empty());
        }));
    }
    for task in tasks {
        task.await.expect("concurrent session");
    }
    wait_pool_idle(&pool, 4).await;
    assert!(
        server.accepted.load(std::sync::atomic::Ordering::Relaxed) <= 9,
        "concurrent sessions may dial, but the warmed connection is shared"
    );
}

#[tokio::test]
async fn h1_pool_runs_concurrent_packet_up_sessions() {
    // Roles must not cross even when sessions finish interleaved: the pool
    // hands download connections to downloads and upload connections to
    // uploads (some servers refuse a download connection for anything else).
    let server = spawn_h1_mock(false).await;
    let pool = H1Pool::new(h1_pool_config(16, Duration::from_secs(60)));
    let (mut warm, _) = pooled_h1_session(&pool, server.addr, XhttpMode::PacketUp).await;
    echo_roundtrip(&mut warm, b"warm").await;
    h1_read_eof(&mut warm).await;
    drop(warm);
    wait_pool_idle(&pool, 2).await;

    let mut tasks = Vec::new();
    for index in 0..4u8 {
        let pool = pool.clone();
        let addr = server.addr;
        tasks.push(tokio::spawn(async move {
            let (mut stream, _) = pooled_h1_session(&pool, addr, XhttpMode::PacketUp).await;
            let payload = format!("pkt-concurrent-{index}");
            echo_roundtrip(&mut stream, payload.as_bytes()).await;
            h1_read_eof(&mut stream).await;
        }));
    }
    for task in tasks {
        task.await.expect("concurrent packet session");
    }
    wait_pool_idle(&pool, 8).await;
    assert!(
        server.accepted.load(std::sync::atomic::Ordering::Relaxed) <= 8,
        "one warmed pair is shared, the rest dial their own pairs"
    );
}

// --- VLESS over XHTTP -------------------------------------------------------

/// HTTP/1.1 stream-one XHTTP server that speaks VLESS and echoes.
pub(crate) async fn spawn_h1_vless_echo() -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    tokio::spawn(async move {
        let (mut tcp, _) = listener.accept().await.expect("accept");
        let (_head, leftover) =
            crate::transport::read_http_head(&mut tcp, crate::transport::MAX_HTTP_HEAD)
                .await
                .expect("request head");
        tcp.write_all(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n",
        )
        .await
        .expect("response");
        let mut decoder = ChunkedDecoder::default();
        let mut wire = leftover;
        let mut payload = BytesMut::new();
        let mut header_done = false;
        let mut scratch = [0u8; 4096];
        loop {
            decoder.decode(&mut wire, &mut payload).expect("decode");
            if !header_done {
                let mut candidate = payload.clone().freeze();
                match VlessRequestHeader::decode(&mut candidate) {
                    Ok(_header) => {
                        let consumed = payload.len() - candidate.len();
                        let rest = payload.split_off(consumed);
                        // The header bytes were consumed: clear them from the
                        // reusable buffer, or the next decoded tail is echoed
                        // back together with the stale header (the read then
                        // sees request-header bytes interleaved with the echo).
                        payload.clear();
                        let mut response = BytesMut::new();
                        VlessResponseHeader {
                            version: VLESS_VERSION,
                            addons: Vec::new(),
                        }
                        .encode(&mut response)
                        .expect("encode response");
                        write_h1_chunk(&mut tcp, &response).await;
                        header_done = true;
                        if !rest.is_empty() {
                            write_h1_chunk(&mut tcp, &rest).await;
                        }
                    }
                    Err(VlessError::Short) => {}
                    Err(error) => panic!("invalid VLESS request: {error}"),
                }
            } else if !payload.is_empty() {
                write_h1_chunk(&mut tcp, &payload.split()).await;
            }
            let read = tcp.read(&mut scratch).await.expect("read");
            if read == 0 {
                return;
            }
            wire.extend_from_slice(&scratch[..read]);
        }
    });
    addr
}

async fn write_h1_chunk(tcp: &mut TcpStream, data: &[u8]) {
    let mut frame = BytesMut::new();
    encode_chunk(&mut frame, data);
    tcp.write_all(&frame).await.expect("write chunk");
}

// --- Xray interop -----------------------------------------------------------

/// The Xray binary backs the interop tests; `SVWIN_XRAY_BIN` overrides the
/// default oracle path.
fn xray_binary() -> Option<std::path::PathBuf> {
    if let Some(path) = std::env::var_os("SVWIN_XRAY_BIN") {
        return Some(std::path::PathBuf::from(path));
    }
    let path = std::path::PathBuf::from("/opt/happ/bin/core/xray");
    path.is_file().then_some(path)
}

fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind ephemeral port");
    listener.local_addr().expect("local addr").port()
}

async fn wait_port(addr: std::net::SocketAddr) -> bool {
    // 30 s, not 5 s: a loaded machine can delay a Go process's startup for
    // seconds and the bound only guards against a hang (T371).
    for _ in 0..600 {
        if TcpStream::connect(addr).await.is_ok() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    false
}

async fn spawn_echo() -> std::net::SocketAddr {
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind echo");
    let addr = listener.local_addr().expect("echo addr");
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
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

const INTEROP_UUID: &str = "b9d1f4c2-3a5e-4f6b-8c7d-9e0a1b2c3d4e";
const INTEROP_PATH: &str = "/xhttp";

/// Xray servers on ephemeral ports are started one at a time so two labs
/// cannot pick the same port.
static LAB_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// A running Xray XHTTP (plaintext h1/h2c) VLESS inbound and an echo backend.
struct InteropLab {
    dir: std::path::PathBuf,
    addr: std::net::SocketAddr,
    backend: std::net::SocketAddr,
    children: Vec<std::process::Child>,
}

impl InteropLab {
    async fn start(server_mode: &str) -> Option<Self> {
        use std::net::Ipv4Addr;
        use std::process::{Command, Stdio};

        let xray = xray_binary()?;
        let dir = std::env::temp_dir().join(format!(
            "svwin-xhttp-lab-{}-{}",
            std::process::id(),
            free_port()
        ));
        std::fs::create_dir_all(&dir).expect("lab directory");
        let port = free_port();
        let backend = spawn_echo().await;

        let config = serde_json::json!({
            "log": {
                "loglevel": "debug",
                "error": dir.join("server.log"),
                "access": dir.join("access.log"),
            },
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": port,
                "protocol": "vless",
                "settings": {
                    "clients": [{"id": INTEROP_UUID}],
                    "decryption": "none",
                },
                "streamSettings": {
                    "network": "xhttp",
                    "xhttpSettings": {"path": INTEROP_PATH, "mode": server_mode},
                },
            }],
            "outbounds": [{
                "protocol": "freedom",
                "settings": {"finalRules": [{"action": "allow", "ip": ["geoip:private"]}]},
            }],
        });
        std::fs::write(
            dir.join("server.json"),
            serde_json::to_vec_pretty(&config).expect("server json"),
        )
        .expect("write server config");
        let server = Command::new(&xray)
            .arg("run")
            .arg("-c")
            .arg(dir.join("server.json"))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn xray");
        let lab = Self {
            dir,
            addr: std::net::SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
            backend,
            children: vec![server],
        };
        assert!(
            wait_port(lab.addr).await,
            "Xray XHTTP inbound did not start:\n{}",
            lab.server_log()
        );
        Some(lab)
    }

    fn server_log(&self) -> String {
        let error = std::fs::read_to_string(self.dir.join("server.log")).unwrap_or_default();
        let access = std::fs::read_to_string(self.dir.join("access.log")).unwrap_or_default();
        format!("{error}\n--- access ---\n{access}")
    }
}

impl Drop for InteropLab {
    fn drop(&mut self) {
        for child in &mut self.children {
            let _ = child.kill();
            let _ = child.wait();
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Dials extra HTTP/1.1 connections for the modes Xray runs over two.
struct TcpDialer {
    addr: std::net::SocketAddr,
}

impl super::Dialer for TcpDialer {
    fn dial(
        &self,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = std::io::Result<crate::outbound::BoxedStream>>
                + Send
                + '_,
        >,
    > {
        Box::pin(async move {
            let tcp = TcpStream::connect(self.addr).await?;
            Ok(Box::new(tcp) as crate::outbound::BoxedStream)
        })
    }
}

/// Runs a VLESS request for the echo backend through one XHTTP mode and
/// asserts the echo comes back.
async fn vless_echo_over_xhttp(lab: &InteropLab, mode: XhttpMode, version: HttpVersion) {
    use std::net::Ipv4Addr;

    use svwin_proto::vless::{VlessAddress, VlessCommand};

    let tcp = TcpStream::connect(lab.addr).await.expect("connect xray");
    let options = HttpOptions {
        host: Some("127.0.0.1".to_string()),
        path: INTEROP_PATH.to_string(),
        mode,
        extra: XhttpExtra::default(),
    };
    let dialer = Arc::new(TcpDialer { addr: lab.addr });
    let mut stream = tokio::time::timeout(
        Duration::from_secs(10),
        super::connect_with_dialer_key(
            tcp,
            &options,
            "127.0.0.1",
            &lab.addr.to_string(),
            version,
            false,
            Some(dialer),
        ),
    )
    .await
    .unwrap_or_else(|_| {
        panic!(
            "{mode:?}/{version:?}: connect timeout\n{}",
            lab.server_log()
        )
    })
    .unwrap_or_else(|error| {
        panic!(
            "{mode:?}/{version:?}: connect failed: {error}\n{}",
            lab.server_log()
        )
    });

    let mut request = BytesMut::new();
    VlessRequestHeader {
        version: VLESS_VERSION,
        uuid: uuid::Uuid::parse_str(INTEROP_UUID).expect("uuid"),
        addons: Vec::new(),
        command: VlessCommand::Tcp,
        port: lab.backend.port(),
        address: VlessAddress::Ipv4(Ipv4Addr::LOCALHOST),
    }
    .encode(&mut request)
    .expect("encode request header");
    // The payload goes out immediately: Xray's VLESS inbound flushes its
    // response header lazily (with the first downstream data), so a client
    // that waited for the response header before sending anything would
    // deadlock against its own upload.
    let payload = b"xhttp interop payload";
    request.extend_from_slice(payload);
    tokio::time::timeout(Duration::from_secs(10), stream.write_all(&request))
        .await
        .unwrap_or_else(|_| {
            panic!(
                "{mode:?}/{version:?}: write request timeout\n{}",
                lab.server_log()
            )
        })
        .expect("write request");

    // Response header: version, addons length, addons.
    let mut fixed = [0u8; 2];
    tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut fixed))
        .await
        .unwrap_or_else(|_| {
            panic!(
                "{mode:?}/{version:?}: VLESS response timeout\n{}",
                lab.server_log()
            )
        })
        .unwrap_or_else(|error| {
            panic!(
                "{mode:?}/{version:?}: no VLESS response: {error}\n{}",
                lab.server_log()
            )
        });
    assert_eq!(fixed[0], VLESS_VERSION);
    let mut addons = vec![0u8; usize::from(fixed[1])];
    stream.read_exact(&mut addons).await.expect("read addons");

    let mut reply = vec![0u8; payload.len()];
    tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut reply))
        .await
        .unwrap_or_else(|_| panic!("{mode:?}/{version:?}: echo timeout\n{}", lab.server_log()))
        .unwrap_or_else(|error| {
            panic!(
                "{mode:?}/{version:?}: echo failed: {error}\n{}",
                lab.server_log()
            )
        });
    assert_eq!(reply, payload, "{mode:?}/{version:?}");
}

#[tokio::test]
#[ignore = "requires Xray; run with --ignored"]
async fn xhttp_xray_interop_h1_stream_one() {
    let _lab = LAB_LOCK.lock().await;
    let lab = InteropLab::start("auto")
        .await
        .expect("Xray binary not found: set SVWIN_XRAY_BIN or install /opt/happ/bin/core/xray");
    vless_echo_over_xhttp(&lab, XhttpMode::StreamOne, HttpVersion::H1).await;
}

#[tokio::test]
#[ignore = "requires Xray; run with --ignored"]
async fn xhttp_xray_interop_h1_stream_up() {
    let _lab = LAB_LOCK.lock().await;
    let lab = InteropLab::start("auto")
        .await
        .expect("Xray binary not found: set SVWIN_XRAY_BIN or install /opt/happ/bin/core/xray");
    vless_echo_over_xhttp(&lab, XhttpMode::StreamUp, HttpVersion::H1).await;
}

#[tokio::test]
#[ignore = "requires Xray; run with --ignored"]
async fn xhttp_xray_interop_h1_packet_up() {
    let _lab = LAB_LOCK.lock().await;
    let lab = InteropLab::start("auto")
        .await
        .expect("Xray binary not found: set SVWIN_XRAY_BIN or install /opt/happ/bin/core/xray");
    vless_echo_over_xhttp(&lab, XhttpMode::PacketUp, HttpVersion::H1).await;
}

#[tokio::test]
#[ignore = "requires Xray; run with --ignored"]
async fn xhttp_xray_interop_h2_stream_one() {
    let _lab = LAB_LOCK.lock().await;
    let lab = InteropLab::start("auto")
        .await
        .expect("Xray binary not found: set SVWIN_XRAY_BIN or install /opt/happ/bin/core/xray");
    vless_echo_over_xhttp(&lab, XhttpMode::StreamOne, HttpVersion::H2).await;
}

#[tokio::test]
#[ignore = "requires Xray; run with --ignored"]
async fn xhttp_xray_interop_h2_stream_up() {
    let _lab = LAB_LOCK.lock().await;
    let lab = InteropLab::start("auto")
        .await
        .expect("Xray binary not found: set SVWIN_XRAY_BIN or install /opt/happ/bin/core/xray");
    vless_echo_over_xhttp(&lab, XhttpMode::StreamUp, HttpVersion::H2).await;
}

#[tokio::test]
#[ignore = "requires Xray; run with --ignored"]
async fn xhttp_xray_interop_h2_packet_up() {
    let _lab = LAB_LOCK.lock().await;
    let lab = InteropLab::start("auto")
        .await
        .expect("Xray binary not found: set SVWIN_XRAY_BIN or install /opt/happ/bin/core/xray");
    vless_echo_over_xhttp(&lab, XhttpMode::PacketUp, HttpVersion::H2).await;
}

#[tokio::test]
#[ignore = "requires Xray; run with --ignored"]
async fn xhttp_xray_interop_h2_auto_against_packet_up_server() {
    // A packet-up-only inbound answers 400 to stream-one and stream-up: auto
    // must fall through to packet-up (and not send an empty probe POST first).
    let _lab = LAB_LOCK.lock().await;
    let lab = InteropLab::start("packet-up")
        .await
        .expect("Xray binary not found: set SVWIN_XRAY_BIN or install /opt/happ/bin/core/xray");
    vless_echo_over_xhttp(&lab, XhttpMode::Auto, HttpVersion::H2).await;
}

#[tokio::test]
#[ignore = "requires Xray; run with --ignored"]
async fn xhttp_xray_interop_h2_auto_against_stream_up_server() {
    let _lab = LAB_LOCK.lock().await;
    let lab = InteropLab::start("stream-up")
        .await
        .expect("Xray binary not found: set SVWIN_XRAY_BIN or install /opt/happ/bin/core/xray");
    vless_echo_over_xhttp(&lab, XhttpMode::Auto, HttpVersion::H2).await;
}

#[tokio::test]
#[ignore = "requires Xray; run with --ignored"]
async fn xhttp_xray_interop_h1_auto_against_packet_up_server() {
    // HTTP/1.1 auto needs the dialer for the upload connections of the
    // fallback modes.
    let _lab = LAB_LOCK.lock().await;
    let lab = InteropLab::start("packet-up")
        .await
        .expect("Xray binary not found: set SVWIN_XRAY_BIN or install /opt/happ/bin/core/xray");
    vless_echo_over_xhttp(&lab, XhttpMode::Auto, HttpVersion::H1).await;
}

// --- wrapper throughput bench (ignored) ------------------------------------

/// CPU nanoseconds this process spent running (`getrusage(RUSAGE_SELF)`),
/// for µs/MiB: process-wide with µs resolution, so it counts every worker
/// thread of the runtime.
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

/// 1 MiB echo rounds over every h2 mode: the per-byte cost of the H2 wrapper
/// (stream writes, packet-up POSTs, download reads) on loopback.
#[tokio::test]
#[ignore = "bench: cargo test -p svwin-core --lib xhttp_h2_wrapper_bench -- --ignored --nocapture"]
async fn xhttp_h2_wrapper_bench() {
    let server = spawn_h2_echo(ServerBehavior::default()).await;
    let payload = vec![0x5au8; 1024 * 1024];
    let mut reply = vec![0u8; payload.len()];
    for mode in [
        XhttpMode::StreamOne,
        XhttpMode::StreamUp,
        XhttpMode::PacketUp,
    ] {
        let options = options_at(mode, &format!("/bench-h2-{mode:?}"));
        let mut stream = connect_h2(server.addr, &options).await.expect("connect");
        stream.write_all(&payload).await.expect("warm write");
        stream.read_exact(&mut reply).await.expect("warm read");
        let rounds = 512;
        let cpu_start = bench_cpu_ns();
        let started = Instant::now();
        for _ in 0..rounds {
            stream.write_all(&payload).await.expect("write");
            stream.read_exact(&mut reply).await.expect("read");
        }
        let seconds = started.elapsed().as_secs_f64();
        let cpu_us_per_mib = (bench_cpu_ns() - cpu_start) as f64 / 1e3 / rounds as f64;
        println!(
            "XHTTP-H2-BENCH {mode:?} mib_s={:.1} cpu_us_per_mib={cpu_us_per_mib:.1}",
            rounds as f64 / seconds
        );
    }
}

/// 1 MiB echo rounds over the HTTP/1.1 stream-one path: the per-byte cost of
/// the H1 wrapper (chunk encode/decode, copies, scratch buffers).
#[tokio::test]
#[ignore = "bench: cargo test -p svwin-core --lib xhttp_h1_wrapper_bench -- --ignored --nocapture"]
async fn xhttp_h1_wrapper_bench() {
    let (client, mut server) = tokio::io::duplex(64 * 1024);
    tokio::spawn(async move {
        let (_head, leftover) =
            crate::transport::read_http_head(&mut server, crate::transport::MAX_HTTP_HEAD)
                .await
                .expect("request head");
        server
            .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
            .await
            .expect("response");
        let mut decoder = ChunkedDecoder::default();
        let mut wire = leftover;
        let mut payload = BytesMut::new();
        let mut scratch = vec![0u8; 64 * 1024];
        loop {
            decoder.decode(&mut wire, &mut payload).expect("decode");
            if !payload.is_empty() {
                let mut frame = BytesMut::new();
                encode_chunk(&mut frame, &payload.split());
                if server.write_all(&frame).await.is_err() {
                    return;
                }
            }
            match server.read(&mut scratch).await {
                Ok(0) | Err(_) => return,
                Ok(read) => wire.extend_from_slice(&scratch[..read]),
            }
        }
    });
    let mut stream = connect(
        client,
        &options(XhttpMode::StreamOne),
        "edge.example",
        HttpVersion::H1,
        false,
    )
    .await
    .expect("connect h1");
    let payload = vec![0x5au8; 1024 * 1024];
    let mut reply = vec![0u8; payload.len()];
    stream.write_all(&payload).await.expect("warm write");
    stream.read_exact(&mut reply).await.expect("warm read");
    let rounds = 1024;
    let cpu_start = bench_cpu_ns();
    let started = Instant::now();
    for _ in 0..rounds {
        stream.write_all(&payload).await.expect("write");
        stream.read_exact(&mut reply).await.expect("read");
    }
    let seconds = started.elapsed().as_secs_f64();
    let cpu_us_per_mib = (bench_cpu_ns() - cpu_start) as f64 / 1e3 / rounds as f64;
    println!(
        "XHTTP-H1-BENCH mib_s={:.1} cpu_us_per_mib={cpu_us_per_mib:.1}",
        rounds as f64 / seconds
    );
}

/// Pure download throughput of the h2 read path (packet-up GET, no upload):
/// the relay-sized 64 KiB reads over a server that streams a fixed total.
#[tokio::test]
#[ignore = "bench: cargo test -p svwin-core --lib xhttp_h2_download_bench -- --ignored --nocapture"]
async fn xhttp_h2_download_bench() {
    const TOTAL: usize = 256 * 1024 * 1024;
    let server = spawn_h2_echo(ServerBehavior {
        download_bytes: TOTAL,
        ..ServerBehavior::default()
    })
    .await;
    let mut stream = connect_h2(server.addr, &options(XhttpMode::PacketUp))
        .await
        .expect("connect packet-up");
    let mut buf = vec![0u8; crate::relay::RELAY_BUFFER_SIZE];
    for round in 0..3 {
        if round > 0 {
            // Each download GET streams the whole total: a fresh session.
            stream = connect_h2(server.addr, &options(XhttpMode::PacketUp))
                .await
                .expect("reconnect packet-up");
        }
        let cpu_start = bench_cpu_ns();
        let started = Instant::now();
        let mut received = 0;
        while received < TOTAL {
            let read = stream.read(&mut buf).await.expect("read download");
            assert!(read > 0, "download ended after {received} bytes");
            received += read;
        }
        let seconds = started.elapsed().as_secs_f64();
        let mib = TOTAL as f64 / (1024.0 * 1024.0);
        let cpu_us_per_mib = (bench_cpu_ns() - cpu_start) as f64 / 1e3 / mib;
        println!(
            "XHTTP-H2-DOWN-BENCH round={round} mib_s={:.1} cpu_us_per_mib={cpu_us_per_mib:.1}",
            mib / seconds
        );
    }
}

// --- HPACK wire-size bench (T239) -------------------------------------------

/// Counting wrapper: records bytes read from / written to the inner stream.
struct TapStream<S> {
    inner: S,
    read_bytes: Arc<std::sync::atomic::AtomicUsize>,
    written_bytes: Arc<std::sync::atomic::AtomicUsize>,
}

impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for TapStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let out = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let std::task::Poll::Ready(Ok(())) = out {
            self.read_bytes.fetch_add(
                buf.filled().len() - before,
                std::sync::atomic::Ordering::Relaxed,
            );
        }
        out
    }
}

impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for TapStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        data: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let out = Pin::new(&mut self.inner).poll_write(cx, data);
        if let std::task::Poll::Ready(Ok(n)) = out {
            self.written_bytes
                .fetch_add(n, std::sync::atomic::Ordering::Relaxed);
        }
        out
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// One request head as decoded by the bench server.
#[derive(Debug, Clone)]
struct BenchRecord {
    path: String,
    user_agent: Option<String>,
    referer_len: usize,
    content_type: Option<String>,
    accept: Option<String>,
}

/// Spawns a minimal h2 server advertising `server_table` bytes of HPACK
/// dynamic table; answers every stream with the same small head and an empty
/// body. Returns (addr, records).
async fn spawn_bench_h2(server_table: u32) -> (std::net::SocketAddr, Arc<Mutex<Vec<BenchRecord>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let records: Arc<Mutex<Vec<BenchRecord>>> = Arc::new(Mutex::new(Vec::new()));
    let rec = records.clone();
    tokio::spawn(async move {
        let Ok((tcp, _)) = listener.accept().await else {
            return;
        };
        let mut builder = h2::server::Builder::new();
        builder.header_table_size(server_table);
        let mut conn: h2::server::Connection<TcpStream, Bytes> = match builder.handshake(tcp).await
        {
            Ok(c) => c,
            Err(e) => {
                eprintln!("bench server handshake: {e}");
                return;
            }
        };
        while let Some(Ok((request, mut respond))) = conn.accept().await {
            let rec = rec.clone();
            tokio::spawn(async move {
                let headers = request.headers();
                let get = |name: &str| {
                    headers
                        .get(name)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_string)
                };
                rec.lock().expect("records").push(BenchRecord {
                    path: request.uri().path().to_string(),
                    user_agent: get("user-agent"),
                    referer_len: headers.get("referer").map(|v| v.len()).unwrap_or_default(),
                    content_type: get("content-type"),
                    accept: get("accept"),
                });
                let mut body = request.into_body();
                while let Some(Ok(_)) = body.data().await {}
                let resp = http::Response::builder()
                    .status(200)
                    .header("content-type", "application/grpc")
                    .header("cache-control", "no-cache")
                    .body(())
                    .expect("response");
                let _ = respond.send_response(resp, true);
            });
        }
    });
    (addr, records)
}

struct BenchOutcome {
    /// Client->server bytes written per stream (HEADERS + empty DATA end).
    req_bytes: Vec<usize>,
    /// Server->client bytes read per stream (response HEADERS block).
    resp_bytes: Vec<usize>,
    elapsed: Duration,
    /// Mean time from request send to response head, microseconds.
    ttfb_us: f64,
}

/// Runs `n` sequential POST streams on one pooled-style connection; each
/// stream carries `request_h2` headers exactly as production, unless
/// `manual` is set — then a fixed header set without the volatile referer
/// is built by hand (isolates stable-header table hits).
async fn bench_streams(
    addr: std::net::SocketAddr,
    n: usize,
    packet_up: bool,
    manual: bool,
) -> BenchOutcome {
    use super::{BodyKind, H2Settings, handshake_h2_with, request_h2};
    use std::sync::atomic::Ordering;

    let written = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let readb = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let tcp = TcpStream::connect(addr).await.expect("connect bench");
    let tap = TapStream {
        inner: tcp,
        read_bytes: readb.clone(),
        written_bytes: written.clone(),
    };
    let (mut send_request, _guard) = handshake_h2_with(tap, H2Settings::default())
        .await
        .expect("client handshake");
    let base = Base::new("example.com", "/xhttp", true);

    let mut req_bytes = Vec::with_capacity(n);
    let mut resp_bytes = Vec::with_capacity(n);
    let mut ttfb_total = 0u128;
    let start = Instant::now();
    for i in 0..n {
        let suffix = if packet_up {
            format!("session0000000000000000000000000001/{i}")
        } else {
            String::new()
        };
        std::future::poll_fn(|cx| send_request.poll_ready(cx))
            .await
            .expect("poll_ready");
        let w0 = written.load(Ordering::Relaxed);
        let r0 = readb.load(Ordering::Relaxed);
        let t0 = Instant::now();
        let request = if manual {
            let uri: http::Uri = format!("https://example.com/xhttp/{suffix}")
                .parse()
                .expect("uri");
            http::Request::builder()
                .method(http::Method::POST)
                .uri(uri)
                .header("user-agent", super::USER_AGENT)
                .header("accept", "*/*")
                .header("content-type", "application/grpc")
                .body(())
                .expect("manual request")
        } else {
            request_h2(&base, http::Method::POST, &suffix, BodyKind::Grpc).expect("request_h2")
        };
        let (response, mut send) = send_request.send_request(request, false).expect("send");
        send.send_data(Bytes::new(), true).expect("send_data");
        let head = response.await.expect("response head");
        ttfb_total += t0.elapsed().as_micros();
        assert_eq!(head.status(), http::StatusCode::OK);
        let mut body = head.into_body();
        while let Some(Ok(_)) = body.data().await {}
        req_bytes.push(written.load(Ordering::Relaxed) - w0);
        resp_bytes.push(readb.load(Ordering::Relaxed) - r0);
    }
    BenchOutcome {
        req_bytes,
        resp_bytes,
        elapsed: start.elapsed(),
        ttfb_us: ttfb_total as f64 / n as f64,
    }
}

fn bench_stats(label: &str, out: &BenchOutcome, n: usize) {
    let mid = n / 2;
    let avg_tail =
        |v: &[usize]| -> f64 { v[mid..].iter().sum::<usize>() as f64 / (v.len() - mid) as f64 };
    println!(
        "{label}: n={n} elapsed={:.1}ms ({:.0}us/stream) ttfb={:.0}us \
         req[0]={}B req_avg_tail={:.1}B resp[0]={}B resp_avg_tail={:.1}B \
         req_total={}B resp_total={}B",
        out.elapsed.as_secs_f64() * 1e3,
        out.elapsed.as_micros() as f64 / n as f64,
        out.ttfb_us,
        out.req_bytes[0],
        avg_tail(&out.req_bytes),
        out.resp_bytes[0],
        avg_tail(&out.resp_bytes),
        out.req_bytes.iter().sum::<usize>(),
        out.resp_bytes.iter().sum::<usize>(),
    );
}

/// T239 bench: 1000 streams, same headers, server tables 4096 / 0 / 16384,
/// stream-one-style (same path) and packet-up-style (varying seq path).
#[tokio::test]
#[ignore = "bench; run with --ignored hpack_wire_bench --nocapture"]
async fn hpack_wire_bench() {
    for (label, table, packet_up, manual) in [
        ("srv4096 stream-one", 4096u32, false, false),
        ("srv4096 packet-up ", 4096u32, true, false),
        ("srv0    stream-one", 0u32, false, false),
        ("srv16384 stream-one", 16384u32, false, false),
        ("srv4096 manual-stable", 4096u32, false, true),
        ("srv0    manual-stable", 0u32, false, true),
    ] {
        let (addr, records) = spawn_bench_h2(table).await;
        let out = bench_streams(addr, 1000, packet_up, manual).await;
        bench_stats(label, &out, 1000);
        if !manual {
            let recs = records.lock().expect("records");
            let avg_ref =
                recs.iter().map(|r| r.referer_len).sum::<usize>() as f64 / recs.len() as f64;
            println!("{label}: avg referer value len = {avg_ref:.0}B");
        }
        let recs = records.lock().expect("records");
        assert_eq!(recs.len(), 1000, "{label}: server record count");
        assert!(
            recs.iter()
                .all(|r| r.content_type.as_deref() == Some("application/grpc")),
            "{label}: content-type decoded wrong"
        );
        assert!(
            recs.iter().all(|r| r.accept.as_deref() == Some("*/*")),
            "{label}: accept decoded wrong"
        );
        assert!(
            recs.iter()
                .all(|r| r.user_agent.as_deref() == Some(super::USER_AGENT)),
            "{label}: user-agent decoded wrong"
        );
    }
}

fn bench_tail_avg(v: &[usize]) -> f64 {
    let tail = &v[v.len() / 2..];
    tail.iter().sum::<usize>() as f64 / tail.len() as f64
}

/// The client SETTINGS on the wire carry our explicit HPACK decoder budget
/// (id 1) alongside the decoded-header budget (id 6, T204's limit).
#[tokio::test]
async fn hpack_settings_advertise_decoder_budget() {
    use super::{HEADER_TABLE_SIZE, handshake_h2};
    use tokio::io::AsyncReadExt;

    let (client, mut server) = tokio::io::duplex(4096);
    let handshake = tokio::spawn(async move {
        // Park with the connection guard alive: dropping it would abort
        // the connection task before the SETTINGS frame is flushed.
        let _held = handshake_h2(client).await;
        std::future::pending::<()>().await;
    });
    let settings = tokio::time::timeout(Duration::from_secs(5), async {
        let mut preface = [0u8; 24];
        server.read_exact(&mut preface).await.expect("preface");
        assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
        let mut frame = [0u8; 9];
        server.read_exact(&mut frame).await.expect("frame head");
        assert_eq!(frame[3], 4, "first client frame must be SETTINGS");
        let len = u32::from_be_bytes([0, frame[0], frame[1], frame[2]]) as usize;
        let mut payload = vec![0u8; len];
        server.read_exact(&mut payload).await.expect("payload");
        payload
            .as_chunks::<6>()
            .0
            .iter()
            .map(|c| {
                (
                    u16::from_be_bytes([c[0], c[1]]),
                    u32::from_be_bytes([c[2], c[3], c[4], c[5]]),
                )
            })
            .collect::<Vec<_>>()
    })
    .await
    .expect("client settings within timeout");
    handshake.abort();
    assert!(
        settings.contains(&(1, HEADER_TABLE_SIZE)),
        "SETTINGS_HEADER_TABLE_SIZE missing/wrong: {settings:?}"
    );
    assert!(
        settings.contains(&(6, crate::transport::MAX_HEADER_BYTES as u32)),
        "SETTINGS_MAX_HEADER_LIST_SIZE changed: {settings:?}"
    );
}

/// Stable repeated headers are served from the dynamic table: with a
/// 4096-byte server table a stream costs a few dozen wire bytes after
/// warmup, with a zero table every stream re-sends the literals. No
/// randomness is involved (manual header set), so the bound is exact.
#[tokio::test]
async fn hpack_dynamic_table_reuse_saves_wire_bytes() {
    let (addr_on, _) = spawn_bench_h2(4096).await;
    let on = bench_streams(addr_on, 64, false, true).await;
    let (addr_off, _) = spawn_bench_h2(0).await;
    let off = bench_streams(addr_off, 64, false, true).await;

    let on_tail = bench_tail_avg(&on.req_bytes);
    let off_tail = bench_tail_avg(&off.req_bytes);
    assert!(
        on_tail < 64.0,
        "indexed stream should be tiny, got {on_tail:.0}B (first: {}B)",
        on.req_bytes[0]
    );
    assert!(
        on_tail * 2.0 < off_tail,
        "dynamic table should at least halve stable headers: on={on_tail:.0}B off={off_tail:.0}B"
    );
}

/// Production `request_h2` streams (random referer padding) decode
/// correctly at the server with a zero-size table, and the 4096-byte
/// table still saves a clear margin on average despite the padding
/// variance (400 streams, tail means).
#[tokio::test]
async fn hpack_production_headers_correct_and_table_helps() {
    let (addr0, records0) = spawn_bench_h2(0).await;
    let _ = bench_streams(addr0, 24, true, false).await;
    {
        let recs = records0.lock().expect("records");
        assert_eq!(recs.len(), 24);
        for (i, r) in recs.iter().enumerate() {
            assert_eq!(
                r.path,
                format!("/xhttp/session0000000000000000000000000001/{i}")
            );
            assert_eq!(r.user_agent.as_deref(), Some(super::USER_AGENT));
            assert_eq!(r.content_type.as_deref(), Some("application/grpc"));
            assert_eq!(r.accept.as_deref(), Some("*/*"));
            assert!(
                (100..=1000).contains(&(r.referer_len - 37)),
                "referer padding out of range: {}",
                r.referer_len
            );
        }
    }

    let (addr_on, _) = spawn_bench_h2(4096).await;
    let on = bench_tail_avg(&bench_streams(addr_on, 400, false, false).await.req_bytes);
    let (addr_off, _) = spawn_bench_h2(0).await;
    let off = bench_tail_avg(&bench_streams(addr_off, 400, false, false).await.req_bytes);
    assert!(
        on + 40.0 < off,
        "4096B table should save >40B/stream on production headers: on={on:.0}B off={off:.0}B"
    );
}

/// Pool config: the advertised decoder budget defaults to HEADER_TABLE_SIZE
/// and is clamped so a bad value cannot turn decoder memory unbounded.
#[test]
fn hpack_pool_config_clamps_table_size() {
    use super::{HEADER_TABLE_SIZE, MAX_HEADER_TABLE_SIZE};
    assert_eq!(PoolConfig::default().header_table_size, HEADER_TABLE_SIZE);
    let huge = PoolConfig {
        header_table_size: u32::MAX,
        ..PoolConfig::default()
    }
    .normalized();
    assert_eq!(huge.header_table_size, MAX_HEADER_TABLE_SIZE);
    let zero = PoolConfig {
        header_table_size: 0,
        ..PoolConfig::default()
    }
    .normalized();
    assert_eq!(zero.header_table_size, 0);
}

// --- xmux limits (T419) -----------------------------------------------------

/// `xmux` is read from the preserved `extra` fields: ranges take their upper
/// bound (deterministic representative), malformed members are ignored and an
/// empty object gets Xray's JSON-layer defaults.
#[test]
fn xmux_limits_are_read_from_extra() {
    assert_eq!(
        XmuxConfig::from_extra(&XhttpExtra::default()),
        None,
        "a profile without xmux keeps the pool's own defaults"
    );

    let extra = XhttpExtra::from_json(
        &serde_json::json!({
            "xmux": {
                "maxConnections": 2,
                "maxConcurrency": "16-32",
                "cMaxReuseTimes": "4-8",
                "hMaxRequestTimes": "100-200",
                "hMaxReusableSecs": 600,
                "hKeepAlivePeriod": -1
            }
        }),
        "extra",
    )
    .expect("extra");
    let xmux = XmuxConfig::from_extra(&extra).expect("xmux");
    assert_eq!(xmux.max_connections, 2);
    assert_eq!(xmux.max_concurrency, 32, "ranges take their upper bound");
    assert_eq!(xmux.c_max_reuse_times, 8);
    assert_eq!(xmux.h_max_request_times, 200);
    assert_eq!(xmux.h_max_reusable_secs, 600);
    assert_eq!(xmux.h_keep_alive_period, -1);
    assert!(
        extra.other.contains_key("xmux"),
        "the preserved JSON must survive parsing"
    );

    // Xray fills these only when the whole parsed struct is zero.
    let empty = XhttpExtra::from_json(&serde_json::json!({"xmux": {}}), "extra").expect("extra");
    let defaults = XmuxConfig::from_extra(&empty).expect("xmux");
    assert_eq!(defaults.max_connections, 3);
    assert_eq!(defaults.h_max_request_times, 900);
    assert_eq!(defaults.h_max_reusable_secs, 3000);

    // A malformed member is unset, not fatal; with a valid sibling the
    // struct is non-zero, so Xray's all-zero defaults do not kick in.
    let junk = XhttpExtra::from_json(
        &serde_json::json!({"xmux": {"maxConnections": 2, "hKeepAlivePeriod": {}}}),
        "extra",
    )
    .expect("extra");
    assert_eq!(
        XmuxConfig::from_extra(&junk),
        Some(XmuxConfig {
            max_connections: 2,
            ..XmuxConfig::default()
        })
    );
    // Nothing parseable at all is the same as an empty object: defaults.
    let junk = XhttpExtra::from_json(
        &serde_json::json!({"xmux": {"maxConnections": "nope"}}),
        "extra",
    )
    .expect("extra");
    assert_eq!(
        XmuxConfig::from_extra(&junk),
        Some(XmuxConfig {
            max_connections: 3,
            h_max_request_times: 900,
            h_max_reusable_secs: 3000,
            ..XmuxConfig::default()
        })
    );
}

/// xmux values map onto the pool knobs; 0 keeps our fixed bounds and absurd
/// values are clamped.
#[test]
fn xmux_limits_shape_the_pool_config() {
    let xmux = XmuxConfig {
        max_concurrency: 24,
        max_connections: 2,
        c_max_reuse_times: 5,
        h_max_request_times: 200,
        h_max_reusable_secs: 600,
        h_keep_alive_period: 45,
    };
    let config = PoolConfig::default().with_xmux(&xmux);
    assert_eq!(config.max_connections, 2);
    assert_eq!(config.max_sessions, 24);
    assert_eq!(
        config.scale_up_sessions, 24,
        "Xray fills a connection first"
    );
    assert_eq!(config.session_reuse_limit, 5);
    assert_eq!(config.request_limit, 200);
    assert_eq!(config.connection_lifetime, Some(Duration::from_secs(600)));
    assert_eq!(config.keepalive_interval, Some(Duration::from_secs(45)));

    // 0 = unlimited in Xray: our fixed bounds stay.
    let unlimited = PoolConfig::default().with_xmux(&XmuxConfig::default());
    assert_eq!(unlimited.max_sessions, MAX_SESSIONS_PER_CONN);
    assert_eq!(unlimited.max_connections, super::MAX_CONNECTIONS_PER_KEY);
    assert_eq!(unlimited.request_limit, 0);
    assert_eq!(unlimited.connection_lifetime, None);
    assert_eq!(
        unlimited.keepalive_interval,
        Some(Duration::from_secs(45)),
        "hKeepAlivePeriod 0 is Xray's 45 s h2 default"
    );

    let no_ping = PoolConfig::default().with_xmux(&XmuxConfig {
        h_keep_alive_period: -1,
        ..XmuxConfig::default()
    });
    assert_eq!(no_ping.keepalive_interval, None);

    let absurd = PoolConfig::default().with_xmux(&XmuxConfig {
        max_concurrency: u32::MAX,
        max_connections: u32::MAX,
        ..XmuxConfig::default()
    });
    assert_eq!(absurd.max_sessions, super::MAX_SESSIONS_HARD);
    assert_eq!(absurd.max_connections, super::MAX_CONNECTIONS_HARD);
}

#[tokio::test]
async fn h2_pool_c_max_reuse_times_retires_the_connection() {
    let server = spawn_h2_echo(ServerBehavior::default()).await;
    let mut config = pool_config(8, Duration::from_secs(60));
    config.session_reuse_limit = 1;
    let pool = H2Pool::new(config);
    let options = options_at(XhttpMode::StreamOne, "/pool-reuse-limit");
    let (mut first, dialed) = pooled_session(&pool, "k", server.addr, &options).await;
    assert!(dialed);
    echo_roundtrip(&mut first, b"one").await;
    drop(first);
    assert!(
        pool.acquire("k").is_none(),
        "a connection past cMaxReuseTimes must not be handed out"
    );
    pool.sweep();
    assert_eq!(pool.stats().connections, 0);
    let (mut second, dialed) = pooled_session(&pool, "k", server.addr, &options).await;
    assert!(dialed, "the next session needs a fresh connection");
    echo_roundtrip(&mut second, b"two").await;
    wait_accepted(&server, 2).await;
}

#[tokio::test]
async fn h2_pool_request_limit_retires_after_the_budget() {
    let server = spawn_h2_echo(ServerBehavior::default()).await;
    let mut config = pool_config(8, Duration::from_secs(60));
    config.request_limit = 2;
    let pool = H2Pool::new(config);
    let options = options_at(XhttpMode::StreamOne, "/pool-request-limit");
    let (mut first, _) = pooled_session(&pool, "k", server.addr, &options).await;
    echo_roundtrip(&mut first, b"a").await;
    let (mut second, dialed) = pooled_session(&pool, "k", server.addr, &options).await;
    assert!(!dialed, "the second stream-one request fits the budget");
    echo_roundtrip(&mut second, b"b").await;
    drop(first);
    drop(second);
    assert!(
        pool.acquire("k").is_none(),
        "the request budget is spent: no third session"
    );
}

#[tokio::test]
async fn h2_pool_packet_up_posts_count_against_the_request_budget() {
    let server = spawn_h2_echo(ServerBehavior::default()).await;
    let mut config = pool_config(8, Duration::from_secs(60));
    config.request_limit = 3; // the download GET plus two POSTs
    let pool = H2Pool::new(config);
    let options = options_at(XhttpMode::PacketUp, "/pool-packet-budget");
    let (mut stream, _) = pooled_session(&pool, "k", server.addr, &options).await;
    echo_roundtrip(&mut stream, b"p1").await;
    echo_roundtrip(&mut stream, b"p2").await;
    assert!(
        pool.acquire("k").is_none(),
        "GET + two POSTs exhaust hMaxRequestTimes even while the session runs"
    );
    drop(stream);
}

#[tokio::test]
async fn h2_pool_connection_lifetime_retires_it() {
    let server = spawn_h2_echo(ServerBehavior::default()).await;
    let mut config = pool_config(8, Duration::from_secs(60));
    config.connection_lifetime = Some(Duration::from_millis(50));
    let pool = H2Pool::new(config);
    let options = options_at(XhttpMode::StreamOne, "/pool-lifetime");
    let (mut first, _) = pooled_session(&pool, "k", server.addr, &options).await;
    echo_roundtrip(&mut first, b"alive").await;
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(
        pool.acquire("k").is_none(),
        "past hMaxReusableSecs the connection takes no new session"
    );
    // The in-flight session keeps its connection to the end.
    echo_roundtrip(&mut first, b"still").await;
    drop(first);
    pool.sweep();
    assert_eq!(pool.stats().connections, 0);
}

/// T419: what the sub2 `xmux` limits change on a loopback h2 pool, 300
/// stream-one sessions at concurrency 8. Default pool vs the profile's
/// limits (2 connections, 200 requests/connection, 600 s lifetime).
#[tokio::test]
#[ignore = "bench: cargo test -p svwin-core --lib xmux_bench -- --ignored --nocapture"]
async fn xmux_bench() {
    let server = spawn_h2_echo(ServerBehavior::default()).await;
    let options = options_at(XhttpMode::StreamOne, "/xmux-bench");
    let xmux = XmuxConfig {
        max_connections: 2,
        h_max_request_times: 200,
        h_max_reusable_secs: 600,
        ..XmuxConfig::default()
    };
    for (label, config) in [
        ("default", PoolConfig::default()),
        ("xmux-sub2", PoolConfig::default().with_xmux(&xmux)),
    ] {
        let accepted_before = server.accepted.load(std::sync::atomic::Ordering::Relaxed);
        let (cpu_before, _) = proc_cpu_rss();
        let pool = H2Pool::new(config);
        let (setups, ttfbs) = bench_sessions(&pool, server.addr, &options, 300, 8).await;
        let tput8 = bench_throughput_mib_s(&pool, server.addr, &options).await;
        let (cpu_after, rss_kib) = proc_cpu_rss();
        let accepted = server.accepted.load(std::sync::atomic::Ordering::Relaxed) - accepted_before;
        println!(
            "XMUX-BENCH {label} setup_p50={:.3} setup_p95={:.3} setup_p99={:.3} ttfb_p50={:.3} ttfb_p95={:.3} ttfb_p99={:.3} tput8={tput8:.1}MiB/s conns={} accepted={accepted} cpu_ms={:.0} rss_kib={rss_kib}",
            bench_percentile(&setups, 0.50),
            bench_percentile(&setups, 0.95),
            bench_percentile(&setups, 0.99),
            bench_percentile(&ttfbs, 0.50),
            bench_percentile(&ttfbs, 0.95),
            bench_percentile(&ttfbs, 0.99),
            pool.stats().connections,
            cpu_after - cpu_before,
        );
    }
}
