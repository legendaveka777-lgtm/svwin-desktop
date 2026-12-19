//! gRPC transport over HTTP/2 (design §3.12 and §4.6).
//!
//! One h2 stream carries a bidirectional gRPC call:
//!
//! ```text
//! POST /<serviceName>/Tun HTTP/2
//! content-type: application/grpc
//! te: trailers
//!
//! [0x00 | length:u32 BE | message] ...
//! ```
//!
//! The server uses the same length-prefixed framing on the way back and ends
//! the stream with `grpc-status` trailers, which are checked for errors.

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};

use bytes::{Buf, BufMut, Bytes, BytesMut};
use http::{Method, Request, StatusCode};
use svwin_proto::config::GrpcOptions;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::task::JoinHandle;

/// h2 stream and connection windows (design §4.5: raise them above the
/// 64 KiB default so throughput is not flow-control bound).
const WINDOW: u32 = 1024 * 1024;
/// Payload cap of one outgoing gRPC message.
const MAX_WRITE_MESSAGE: usize = 32 * 1024;
/// Largest incoming gRPC message accepted.
const MAX_READ_MESSAGE: usize = 16 * 1024 * 1024;
/// gRPC message header: compressed flag and big-endian length.
const MESSAGE_HEADER: usize = 5;
/// HTTP/2 keepalive PING period and pong deadline (design §4.6).
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);
const KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(10);

/// h2 connections kept per authority by [`GrpcPool`] (T353).
const POOL_CONNECTIONS: usize = 2;
/// Concurrent gRPC streams served by one pooled h2 connection.
const POOL_STREAMS: usize = 16;
/// Idle lifetime of a pooled h2 connection; the janitor closes it after.
const POOL_IDLE_TTL: Duration = Duration::from_secs(60);

/// Errors of the gRPC transport.
#[derive(Debug, thiserror::Error)]
pub enum GrpcError {
    /// Stream failure.
    #[error("gRPC I/O error: {0}")]
    Io(#[from] io::Error),
    /// HTTP/2 protocol failure.
    #[error("HTTP/2 error: {0}")]
    Http2(#[from] h2::Error),
    /// Request construction failed.
    #[error("invalid gRPC request: {0}")]
    Http(#[from] http::Error),
    /// The server answered with a non-200 HTTP status.
    #[error("gRPC server answered HTTP {0}")]
    Status(u16),
    /// The call failed with a non-zero `grpc-status`.
    #[error("gRPC call failed: {0}")]
    Call(String),
}

/// Opens the bidirectional `Tun` call over `stream`.
pub async fn connect<S>(
    stream: S,
    options: &GrpcOptions,
    authority: &str,
    secure: bool,
) -> Result<GrpcStream, GrpcError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (send_request, mut connection) = h2_handshake(stream).await?;
    let keepalive_ping = connection.ping_pong();
    let connection_task = tokio::spawn(async move {
        // The error is visible to every stream handle; dropping it here only
        // releases the task.
        drop(connection.await);
    });
    let keepalive_task = keepalive_ping.map(spawn_keepalive);
    let connection = ConnectionGuard {
        connection: connection_task,
        keepalive: keepalive_task,
    };
    let request = tun_request(options, authority, secure)?;
    let mut send_request = send_request;
    let (response, send) = send_request.send_request(request, false)?;
    // The response headers are awaited lazily: a server may not send them
    // until it has received the first request message (Xray's gRPC server
    // does), and the caller writes the VLESS request before reading.
    Ok(GrpcStream {
        _connection: ConnectionOwner::Private(connection),
        send,
        response: Some(response),
        recv: None,
        write_msg: BytesMut::new(),
        read_buf: BytesMut::new(),
        decoded: BytesMut::new(),
        decoded_offset: 0,
        eof: false,
        shutdown: false,
    })
}

/// Performs the h2 client handshake with the settings every gRPC connection
/// of this transport uses.
async fn h2_handshake<S>(
    stream: S,
) -> Result<
    (
        h2::client::SendRequest<Bytes>,
        h2::client::Connection<S, Bytes>,
    ),
    h2::Error,
>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut builder = h2::client::Builder::new();
    builder.initial_window_size(WINDOW);
    builder.initial_connection_window_size(WINDOW);
    // Decoded-header budget (see transport::MAX_HEADER_BYTES): a peer must
    // not amplify a compressed HEADERS block into unbounded memory.
    builder.max_header_list_size(crate::transport::MAX_HEADER_BYTES as u32);
    builder.handshake(stream).await
}

/// The gRPC `Tun` call request for `authority`.
fn tun_request(
    options: &GrpcOptions,
    authority: &str,
    secure: bool,
) -> Result<Request<()>, GrpcError> {
    let scheme = if secure { "https" } else { "http" };
    let uri = format!("{scheme}://{authority}{}", tun_path(&options.service_name));
    Ok(Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .header("grpc-accept-encoding", "identity")
        .body(())?)
}

/// Keeps an h2 connection alive with periodic PINGs; ends on failure.
fn spawn_keepalive(mut ping: h2::PingPong) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(KEEPALIVE_INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // The first tick completes immediately; skip it.
        interval.tick().await;
        loop {
            interval.tick().await;
            // A failed or unanswered ping means the connection is gone.
            let result =
                tokio::time::timeout(KEEPALIVE_TIMEOUT, ping.ping(h2::Ping::opaque())).await;
            if !matches!(result, Ok(Ok(_))) {
                return;
            }
        }
    })
}

/// Appends `data` as Xray's `Hunk` protobuf message (field 1, bytes).
///
/// One field-1 entry is valid for both services: `Hunk` (optional bytes) and
/// `MultiHunk` (repeated bytes).
pub(crate) fn encode_hunk(data: &[u8], out: &mut impl BufMut) {
    out.put_u8(0x0A);
    encode_varint(data.len() as u64, out);
    out.put_slice(data);
}

/// Length of `value` encoded as a protobuf varint.
fn varint_len(value: u64) -> usize {
    let mut value = value;
    let mut len = 1;
    while value >= 0x80 {
        value >>= 7;
        len += 1;
    }
    len
}

fn encode_varint(mut value: u64, out: &mut impl BufMut) {
    while value >= 0x80 {
        out.put_u8((value as u8) | 0x80);
        value >>= 7;
    }
    out.put_u8(value as u8);
}

/// Reads one protobuf varint, returning the value and the bytes consumed.
fn read_varint(bytes: &[u8]) -> io::Result<(u64, usize)> {
    let mut value = 0u64;
    for (index, byte) in bytes.iter().enumerate() {
        if index == 10 {
            break;
        }
        value |= u64::from(byte & 0x7F) << (7 * index);
        if byte & 0x80 == 0 {
            return Ok((value, index + 1));
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid protobuf varint",
    ))
}

/// Decodes one `Hunk`/`MultiHunk` message, appending its data bytes to `out`.
///
/// Every field-1 entry is concatenated, which is exactly `Hunk` (one entry)
/// and `MultiHunk` (repeated entries) byte stream. Unknown fields are skipped.
pub(crate) fn decode_hunk_into(mut bytes: &[u8], out: &mut BytesMut) -> io::Result<()> {
    while !bytes.is_empty() {
        let (tag, used) = read_varint(bytes)?;
        bytes = &bytes[used..];
        match tag & 7 {
            // Varint field: skip the value.
            0 => {
                let (_, used) = read_varint(bytes)?;
                bytes = &bytes[used..];
            }
            // 64-bit field.
            1 => {
                bytes = bytes.get(8..).ok_or_else(truncated)?;
            }
            // Length-delimited field.
            2 => {
                let (length, used) = read_varint(bytes)?;
                bytes = &bytes[used..];
                let length = usize::try_from(length).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "Hunk field is too large")
                })?;
                let chunk = bytes.get(..length).ok_or_else(truncated)?;
                if tag >> 3 == 1 {
                    out.extend_from_slice(chunk);
                }
                bytes = &bytes[length..];
            }
            // 32-bit field.
            5 => {
                bytes = bytes.get(4..).ok_or_else(truncated)?;
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unsupported protobuf wire type in Hunk",
                ));
            }
        }
    }
    Ok(())
}

/// [`decode_hunk_into`] into a fresh `Vec` (tests and mock servers).
#[cfg(test)]
pub(crate) fn decode_hunk(bytes: &[u8]) -> io::Result<Vec<u8>> {
    let mut out = BytesMut::new();
    decode_hunk_into(bytes, &mut out)?;
    Ok(out.to_vec())
}

fn truncated() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "truncated Hunk message")
}

/// gRPC method path of the `Tun` call.
///
/// Xray's `getServiceName`/`getTunStreamName`: `/<serviceName>/Tun`, with
/// `GunService` as the historical default when the config leaves the name
/// empty.
pub fn tun_path(service_name: &str) -> String {
    let service = service_name.trim_start_matches('/');
    let service = if service.is_empty() {
        "GunService"
    } else {
        service
    };
    format!("/{}/Tun", escape_segment(service))
}

/// Percent-encodes one path segment (RFC 3986 unreserved characters stay).
fn escape_segment(segment: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut escaped = String::with_capacity(segment.len());
    for byte in segment.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                escaped.push(char::from(byte));
            }
            _ => {
                escaped.push('%');
                escaped.push(char::from(HEX[usize::from(byte >> 4)]));
                escaped.push(char::from(HEX[usize::from(byte & 0x0f)]));
            }
        }
    }
    escaped
}

// ----------------------------------------------------------- connection pool

/// Locks a pool mutex, ignoring poisoning: the guarded state stays
/// consistent (a panic cannot leave a half-updated entry behind).
fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// h2 connections shared by the gRPC streams of one outbound (T353).
///
/// Xray multiplexes every proxied stream over a long-lived h2 connection
/// ("gun"). SvWin used to run a fresh TCP + REALITY + h2 handshake for every
/// proxied stream, so each request paid a cold TCP window and a server-side
/// handshake; T328 measured 17.2 vs 43.8 Mbit/s in the steady phase. A stream
/// now reuses a warm connection while one is alive and below
/// [`POOL_STREAMS`], and an idle connection is closed after
/// [`POOL_IDLE_TTL`].
#[derive(Clone)]
pub struct GrpcPool {
    inner: Arc<GrpcPoolInner>,
}

struct GrpcPoolInner {
    state: Mutex<GrpcPoolState>,
    /// The janitor task is started once, on the first pooled connection.
    janitor: AtomicBool,
}

#[derive(Default)]
struct GrpcPoolState {
    entries: HashMap<String, Vec<Arc<SharedConnection>>>,
    closed: bool,
}

/// One h2 connection owned by the pool: the driver and keepalive tasks live
/// as long as the entry does.
struct SharedConnection {
    send_request: h2::client::SendRequest<Bytes>,
    /// gRPC streams currently open on this connection.
    streams: AtomicUsize,
    /// When the last stream ended; an idle entry is reaped after the TTL.
    last_used: Mutex<Instant>,
    driver: JoinHandle<()>,
    keepalive: Option<JoinHandle<()>>,
}

impl SharedConnection {
    /// Whether the idle TTL has passed since the last stream ended.
    fn is_expired(&self, now: Instant) -> bool {
        now.duration_since(*lock(&self.last_used)) >= POOL_IDLE_TTL
    }

    /// Whether one more stream fits below [`POOL_STREAMS`].
    fn has_capacity(&self) -> bool {
        self.streams.load(Ordering::Relaxed) < POOL_STREAMS
    }
}

impl Drop for SharedConnection {
    fn drop(&mut self) {
        self.driver.abort();
        if let Some(keepalive) = &self.keepalive {
            keepalive.abort();
        }
    }
}

/// Keeps one pooled h2 connection open while a stream uses it.
struct PoolLease {
    shared: Arc<SharedConnection>,
}

impl Drop for PoolLease {
    fn drop(&mut self) {
        self.shared.streams.fetch_sub(1, Ordering::Relaxed);
        *lock(&self.shared.last_used) = Instant::now();
    }
}

impl std::fmt::Debug for GrpcPool {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("GrpcPool")
            .field("connections", &self.connections())
            .finish_non_exhaustive()
    }
}

impl Default for GrpcPool {
    fn default() -> Self {
        Self::new()
    }
}

impl GrpcPool {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(GrpcPoolInner {
                state: Mutex::new(GrpcPoolState::default()),
                janitor: AtomicBool::new(false),
            }),
        }
    }

    /// Opens one `Tun` stream on a pooled h2 connection, `None` when no
    /// connection is alive (the caller dials a fresh one).
    pub fn try_stream(
        &self,
        authority: &str,
        options: &GrpcOptions,
        secure: bool,
    ) -> Option<GrpcStream> {
        let request = tun_request(options, authority, secure).ok()?;
        let shared = {
            let mut state = lock(&self.inner.state);
            if state.closed {
                return None;
            }
            let now = Instant::now();
            let list = state.entries.get_mut(authority)?;
            list.retain(|entry| !entry.is_expired(now));
            let best = list
                .iter()
                .filter(|entry| entry.has_capacity())
                .min_by_key(|entry| entry.streams.load(Ordering::Relaxed))?
                .clone();
            best.streams.fetch_add(1, Ordering::Relaxed);
            best
        };
        let mut send_request = shared.send_request.clone();
        match send_request.send_request(request, false) {
            Ok((response, send)) => Some(GrpcStream::shared(shared, send, response)),
            Err(_) => {
                // The peer closed the connection (GOAWAY, reset, driver
                // ended): forget it and let the caller dial.
                shared.streams.fetch_sub(1, Ordering::Relaxed);
                self.discard(authority, &shared);
                None
            }
        }
    }

    /// Turns a freshly dialed stream into a pooled h2 connection when the
    /// pool has room, and opens the first `Tun` stream on it. A connection
    /// that races past the cap stays private to this stream.
    pub async fn connect<S>(
        &self,
        stream: S,
        options: &GrpcOptions,
        authority: &str,
        secure: bool,
    ) -> Result<GrpcStream, GrpcError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let request = tun_request(options, authority, secure)?;
        let (mut send_request, mut connection) = h2_handshake(stream).await?;
        let keepalive_ping = connection.ping_pong();
        let (response, send) = send_request.send_request(request, false)?;
        let driver = tokio::spawn(async move {
            // The error is visible to every stream handle; dropping it here
            // only releases the task.
            drop(connection.await);
        });
        let mut spare = Some((driver, keepalive_ping.map(spawn_keepalive)));
        let shared = {
            let mut state = lock(&self.inner.state);
            if state.closed {
                None
            } else {
                let now = Instant::now();
                let list = state.entries.entry(authority.to_string()).or_default();
                list.retain(|entry| !entry.is_expired(now));
                if list.len() >= POOL_CONNECTIONS {
                    None
                } else {
                    let (driver, keepalive) = spare.take().expect("driver taken once");
                    let shared = Arc::new(SharedConnection {
                        send_request,
                        streams: AtomicUsize::new(1),
                        last_used: Mutex::new(Instant::now()),
                        driver,
                        keepalive,
                    });
                    list.push(shared.clone());
                    Some(shared)
                }
            }
        };
        match shared {
            Some(shared) => {
                self.ensure_janitor();
                Ok(GrpcStream::shared(shared, send, response))
            }
            None => {
                let (driver, keepalive) = spare.expect("driver still owned here");
                Ok(GrpcStream::private(driver, keepalive, send, response))
            }
        }
    }

    /// Drops a connection the peer closed.
    fn discard(&self, authority: &str, shared: &Arc<SharedConnection>) {
        let mut state = lock(&self.inner.state);
        if let Some(list) = state.entries.get_mut(authority) {
            list.retain(|entry| !Arc::ptr_eq(entry, shared));
            if list.is_empty() {
                state.entries.remove(authority);
            }
        }
    }

    /// Whether a usable connection exists for `authority` (tests and
    /// diagnostics).
    pub fn has_connection(&self, authority: &str) -> bool {
        let state = lock(&self.inner.state);
        state.entries.get(authority).is_some_and(|list| {
            let now = Instant::now();
            list.iter()
                .any(|entry| !entry.is_expired(now) && entry.has_capacity())
        })
    }

    /// Number of open pooled connections across all authorities.
    pub fn connections(&self) -> usize {
        lock(&self.inner.state).entries.values().map(Vec::len).sum()
    }

    /// Closes every pooled connection; live streams finish on their own
    /// connection and it is aborted when the last lease ends.
    pub fn clear(&self) -> usize {
        let mut state = lock(&self.inner.state);
        let dropped = state.entries.values().map(Vec::len).sum();
        state.entries.clear();
        dropped
    }

    /// Closes every connection and refuses new pooling (settings or server
    /// change rebuilds the outbound anyway).
    pub fn close(&self) {
        let mut state = lock(&self.inner.state);
        state.closed = true;
        state.entries.clear();
    }

    /// Starts the reaper unless it already runs. It holds a weak reference,
    /// so dropping the pool lets it exit instead of keeping sockets alive.
    fn ensure_janitor(&self) {
        if self.inner.janitor.swap(true, Ordering::AcqRel) {
            return;
        }
        let weak = Arc::downgrade(&self.inner);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(POOL_IDLE_TTL / 4).await;
                let Some(inner) = weak.upgrade() else {
                    return;
                };
                let empty = {
                    let mut state = lock(&inner.state);
                    let now = Instant::now();
                    for list in state.entries.values_mut() {
                        list.retain(|entry| {
                            !entry.is_expired(now) || entry.streams.load(Ordering::Relaxed) > 0
                        });
                    }
                    state.entries.retain(|_, list| !list.is_empty());
                    state.entries.is_empty()
                };
                if empty {
                    inner.janitor.store(false, Ordering::Release);
                    // A connection may have been inserted between the check
                    // and the store: restart the janitor when one is there.
                    if lock(&inner.state).entries.is_empty() {
                        return;
                    }
                    if inner.janitor.swap(true, Ordering::AcqRel) {
                        return;
                    }
                }
            }
        });
    }
}

/// Owns the background h2 tasks of one gRPC connection and aborts them on
/// drop, so the connection cannot outlive the proxied stream.
struct ConnectionGuard {
    connection: tokio::task::JoinHandle<()>,
    keepalive: Option<tokio::task::JoinHandle<()>>,
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.connection.abort();
        if let Some(keepalive) = &self.keepalive {
            keepalive.abort();
        }
    }
}

/// Who owns the h2 connection behind a [`GrpcStream`]: a pooled connection
/// outlives the stream, a private one is aborted with it.
///
/// The values are never read: they are held so their `Drop` runs with the
/// stream (abort the private driver, release the pooled lease).
#[allow(dead_code)]
enum ConnectionOwner {
    Private(ConnectionGuard),
    Shared(PoolLease),
}

/// Duplex stream over one bidirectional gRPC call.
pub struct GrpcStream {
    /// h2 driver and keepalive tasks: owned by the stream for a private
    /// connection, by the pool for a shared one.
    _connection: ConnectionOwner,
    send: h2::SendStream<Bytes>,
    /// Response headers not received yet.
    ///
    /// Xray's gRPC server sends them only after it has something to answer
    /// (the first relayed bytes), so waiting for them in [`connect`] would
    /// deadlock: the client writes the VLESS request only after `connect`
    /// returns. They are resolved on the first read instead, like grpc-go's
    /// `ClientStream`; `recv` takes over once they arrive.
    response: Option<h2::client::ResponseFuture>,
    recv: Option<h2::RecvStream>,
    /// Current framed message not fully written yet.
    write_msg: BytesMut,
    /// Raw gRPC bytes received but not parsed into messages.
    read_buf: BytesMut,
    /// Message payloads ready for the caller.
    decoded: BytesMut,
    decoded_offset: usize,
    eof: bool,
    shutdown: bool,
}

impl GrpcStream {
    /// A stream on a pooled h2 connection: the pool owns the connection.
    fn shared(
        shared: Arc<SharedConnection>,
        send: h2::SendStream<Bytes>,
        response: h2::client::ResponseFuture,
    ) -> Self {
        Self {
            _connection: ConnectionOwner::Shared(PoolLease { shared }),
            send,
            response: Some(response),
            recv: None,
            write_msg: BytesMut::new(),
            read_buf: BytesMut::new(),
            decoded: BytesMut::new(),
            decoded_offset: 0,
            eof: false,
            shutdown: false,
        }
    }

    /// A stream that owns its h2 connection.
    fn private(
        driver: JoinHandle<()>,
        keepalive: Option<JoinHandle<()>>,
        send: h2::SendStream<Bytes>,
        response: h2::client::ResponseFuture,
    ) -> Self {
        Self {
            _connection: ConnectionOwner::Private(ConnectionGuard {
                connection: driver,
                keepalive,
            }),
            send,
            response: Some(response),
            recv: None,
            write_msg: BytesMut::new(),
            read_buf: BytesMut::new(),
            decoded: BytesMut::new(),
            decoded_offset: 0,
            eof: false,
            shutdown: false,
        }
    }

    fn decoded_len(&self) -> usize {
        self.decoded.len() - self.decoded_offset
    }

    /// Resolves the response headers once and surfaces their status,
    /// validating the gRPC call result.
    ///
    /// Called from the read path only: writes must work before the server has
    /// answered (it may wait for the first message to send anything back).
    fn poll_response(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.recv.is_some() {
            return Poll::Ready(Ok(()));
        }
        let Some(response) = self.response.as_mut() else {
            return Poll::Ready(Ok(()));
        };
        match ready!(Pin::new(response).poll(cx)) {
            Ok(response) => {
                self.response = None;
                let status = response.status();
                if status != StatusCode::OK {
                    self.eof = true;
                    return Poll::Ready(Err(io::Error::other(format!(
                        "gRPC server answered HTTP {}",
                        status.as_u16()
                    ))));
                }
                // A trailers-only response carries the call result in the
                // headers.
                if let Some(status) = response.headers().get("grpc-status") {
                    let code = status.to_str().unwrap_or("unknown");
                    if code != "0" {
                        let message = response
                            .headers()
                            .get("grpc-message")
                            .and_then(|value| value.to_str().ok())
                            .unwrap_or("");
                        self.eof = true;
                        return Poll::Ready(Err(io::Error::other(format!(
                            "gRPC status {code}: {message}"
                        ))));
                    }
                }
                self.recv = Some(response.into_body());
                Poll::Ready(Ok(()))
            }
            Err(error) => {
                self.response = None;
                self.eof = true;
                Poll::Ready(Err(io::Error::other(error)))
            }
        }
    }

    /// Splits every complete gRPC message out of `read_buf`.
    fn decode_messages(&mut self) -> io::Result<()> {
        loop {
            if self.read_buf.len() < MESSAGE_HEADER {
                return Ok(());
            }
            if self.read_buf[0] != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "compressed gRPC messages are not supported",
                ));
            }
            let length = u32::from_be_bytes([
                self.read_buf[1],
                self.read_buf[2],
                self.read_buf[3],
                self.read_buf[4],
            ]);
            let length = usize::try_from(length).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "gRPC message is too large")
            })?;
            if length > MAX_READ_MESSAGE {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "gRPC message exceeds the size limit",
                ));
            }
            if self.read_buf.len() < MESSAGE_HEADER + length {
                return Ok(());
            }
            self.read_buf.advance(MESSAGE_HEADER);
            decode_hunk_into(&self.read_buf[..length], &mut self.decoded)?;
            self.read_buf.advance(length);
        }
    }

    /// Pushes the buffered message to h2, respecting flow control. The
    /// message buffer is handed to h2 without a copy: `BytesMut::split_to`
    /// moves the front out as an owned `Bytes`.
    fn poll_send_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.write_msg.is_empty() {
            let remaining = self.write_msg.len();
            let mut capacity = self.send.capacity();
            if capacity == 0 {
                self.send.reserve_capacity(remaining);
                match self.send.poll_capacity(cx) {
                    Poll::Ready(Some(Ok(granted))) => capacity = granted,
                    Poll::Ready(Some(Err(error))) => {
                        return Poll::Ready(Err(io::Error::other(error)));
                    }
                    Poll::Ready(None) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "gRPC stream is closed",
                        )));
                    }
                    Poll::Pending => return Poll::Pending,
                }
            }
            let take = capacity.min(remaining);
            if take == 0 {
                return Poll::Pending;
            }
            let chunk = self.write_msg.split_to(take).freeze();
            if let Err(error) = self.send.send_data(chunk, false) {
                return Poll::Ready(Err(io::Error::other(error)));
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for GrpcStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_response(cx))?;
        loop {
            if this.decoded_len() > 0 {
                let take = this.decoded_len().min(buf.remaining());
                buf.put_slice(&this.decoded[this.decoded_offset..this.decoded_offset + take]);
                this.decoded_offset += take;
                if this.decoded_offset == this.decoded.len() {
                    this.decoded.clear();
                    this.decoded_offset = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }
            ready!(this.poll_response(cx))?;
            let polled = this
                .recv
                .as_mut()
                .expect("response resolved before reading")
                .poll_data(cx);
            match polled {
                Poll::Ready(Some(Ok(data))) => {
                    let length = data.len();
                    let recv = this.recv.as_mut().expect("response resolved");
                    if let Err(error) = recv.flow_control().release_capacity(length) {
                        return Poll::Ready(Err(io::Error::other(error)));
                    }
                    this.read_buf.extend_from_slice(&data);
                    this.decode_messages()?;
                }
                Poll::Ready(Some(Err(error))) => {
                    return Poll::Ready(Err(io::Error::other(error)));
                }
                Poll::Ready(None) => {
                    // DATA is over: the call result is in the trailers. Do
                    // not mark EOF before they are resolved, or a Pending
                    // trailer would turn into a clean EOF on the next read.
                    let trailers = this
                        .recv
                        .as_mut()
                        .expect("response resolved before reading")
                        .poll_trailers(cx);
                    match ready!(trailers) {
                        Ok(Some(trailers)) => {
                            this.eof = true;
                            if !this.read_buf.is_empty() {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "gRPC stream ended mid-message",
                                )));
                            }
                            match trailers.get("grpc-status") {
                                Some(status) => {
                                    let code = status.to_str().unwrap_or("unknown");
                                    if code != "0" {
                                        let message = trailers
                                            .get("grpc-message")
                                            .and_then(|value| value.to_str().ok())
                                            .unwrap_or("");
                                        return Poll::Ready(Err(io::Error::other(format!(
                                            "gRPC status {code}: {message}"
                                        ))));
                                    }
                                    return Poll::Ready(Ok(()));
                                }
                                None => {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        "gRPC trailers without grpc-status",
                                    )));
                                }
                            }
                        }
                        Ok(None) => {
                            this.eof = true;
                            if !this.read_buf.is_empty() {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "gRPC stream ended mid-message",
                                )));
                            }
                            return Poll::Ready(Ok(()));
                        }
                        Err(error) => return Poll::Ready(Err(io::Error::other(error))),
                    }
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for GrpcStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.shutdown {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "gRPC stream is shut down",
            )));
        }
        // Finish the buffered message before accepting new payload.
        match this.poll_send_pending(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Pending => return Poll::Pending,
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let take = buf.len().min(MAX_WRITE_MESSAGE);
        let hunk_len = 1 + varint_len(take as u64) + take;
        this.write_msg.clear();
        this.write_msg.reserve(MESSAGE_HEADER + hunk_len);
        this.write_msg.put_u8(0);
        this.write_msg
            .extend_from_slice(&(hunk_len as u32).to_be_bytes());
        encode_hunk(&buf[..take], &mut this.write_msg);
        match this.poll_send_pending(cx) {
            // The message is buffered; the next write or flush drains it.
            Poll::Ready(Ok(())) | Poll::Pending => Poll::Ready(Ok(take)),
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().poll_send_pending(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.shutdown {
            return Poll::Ready(Ok(()));
        }
        match this.poll_send_pending(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Pending => return Poll::Pending,
        }
        this.shutdown = true;
        match this.send.send_data(Bytes::new(), true) {
            Ok(()) => Poll::Ready(Ok(())),
            Err(error) => Poll::Ready(Err(io::Error::other(error))),
        }
    }
}

#[cfg(test)]
mod tests;
