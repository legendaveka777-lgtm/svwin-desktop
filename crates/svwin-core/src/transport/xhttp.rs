//! XHTTP (SplitHTTP) transport (design §3.12).
//!
//! XHTTP carries one proxied connection as HTTP request/response streams.
//! Over HTTP/2 (the h2 transport of Xray, which it replaced):
//!
//! ```text
//! packet-up:  POST <path>/<session>/<seq>   upload packets
//!              GET  <path>/<session>        download stream
//! stream-up:  POST <path>/<session>         streaming upload
//!              GET  <path>/<session>        download stream
//! stream-one: POST <path>                   bidirectional
//! ```
//!
//! Over HTTP/1.1 only `stream-one` fits through a single connection: the
//! other modes need the download GET and the upload requests to run at the
//! same time, which HTTP/1.1 cannot multiplex.
//!
//! The session id and the sequence number travel in the path (Xray's default
//! placement), the uplink data in the request body, and the downlink in the
//! GET (or stream-one) response body. Requests carry a `Referer` with an
//! `x_padding` query so servers that validate padding accept them.

use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};

use bytes::{Buf, Bytes, BytesMut};
use h2::{RecvStream, SendStream};
use http::{HeaderValue, Method, Request, Response, StatusCode, Uri};
use svwin_proto::config::{
    HttpOptions, JsonValue, XhttpDataPlacement, XhttpExtra, XhttpMode, XhttpPaddingPlacement,
    XhttpRange,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use super::{HttpHead, MAX_HTTP_HEAD, poll_read_buf, read_http_head, take_http_head};
use crate::outbound::BoxedStream;
use crate::waker::WriteWaker;

/// h2 stream window: above the 64 KiB default so one stream can fill a
/// high-bandwidth-delay path (4 MiB at 50 ms RTT ≈ 640 Mbit/s per stream).
const WINDOW: u32 = 4 * 1024 * 1024;
/// h2 connection window shared by every stream of the connection. Sized as
/// `stream_window * scale-up sessions` so a slow reader on one stream (or a
/// full burst of streams) cannot starve the rest of the connection of flow
/// control credit (head-of-line blocking on the connection window).
const CONNECTION_WINDOW: u32 = 16 * 1024 * 1024;
/// HPACK dynamic-table budget advertised to the server in
/// `SETTINGS_HEADER_TABLE_SIZE`: the most a peer may keep in its encoder
/// table for our response heads, and therefore the decoder memory one
/// connection can be made to hold (plus h2's per-entry overhead). 16 KiB
/// matches the decoded-head budget ([`crate::transport::MAX_HEADER_BYTES`])
/// and leaves the RFC 9113 default of 4096 four times behind for peers
/// that honour a larger table; it does not weaken `max_header_list_size`,
/// which still bounds every decoded header block. Note this governs only
/// the *response* direction: our request encoder is capped at 4096 bytes
/// inside the h2 crate (`DEFAULT_MAX_ALLOWED_SIZE`), whatever the server
/// advertises, so requests never use more than that today.
pub(crate) const HEADER_TABLE_SIZE: u32 = 16 * 1024;
/// Hard cap for [`HEADER_TABLE_SIZE`] values coming from pool configs:
/// a misconfigured or hostile value must not turn the decoder table into
/// unbounded per-connection memory.
const MAX_HEADER_TABLE_SIZE: u32 = 64 * 1024;
/// How long an `auto` probe waits for a response before trying the next mode.
const AUTO_PROBE_TIMEOUT: Duration = Duration::from_secs(3);
/// Largest payload of one packet-up POST.
const MAX_PACKET: usize = 64 * 1024;
/// Bytes a packet-up writer buffers before it applies backpressure.
const MAX_BUFFER: usize = 256 * 1024;
/// Packet-up POSTs allowed in flight at once.
const MAX_INFLIGHT: usize = 8;
/// Padding length range Xray's server accepts by default (`xPaddingBytes`).
const PADDING_MIN: u16 = 100;
const PADDING_SPAN: u16 = 901;
/// HTTP/2 keepalive PING period and pong deadline (design §4.5).
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);
const KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(10);
/// VLESS sessions one pooled h2 connection carries at once when `xmux`
/// leaves `maxConcurrency` unlimited (Xray's default is 0 = unlimited; each
/// session opens one to nine streams, so this fixed bound keeps the stream
/// count below a typical peer `MAX_CONCURRENT_STREAMS` of 100-250).
pub(crate) const MAX_SESSIONS_PER_CONN: usize = 16;
/// Hard bound for `xmux.maxConcurrency`: a hostile or absurd config must not
/// turn one outbound into unbounded parallel streams. A session opens at most
/// nine streams (one GET plus [`MAX_INFLIGHT`] POSTs, or GET+POST), so 24
/// sessions stay below the 250 streams a typical Go h2 server admits.
const MAX_SESSIONS_HARD: usize = 24;
/// Hard bound for `xmux.maxConnections`: same reason, for sockets and tasks.
const MAX_CONNECTIONS_HARD: usize = 64;
/// Xray's h2 keepalive period when `xmux.hKeepAlivePeriod` is 0
/// (`common/net.ChromeH2KeepAlivePeriod`).
const XMUX_KEEPALIVE_DEFAULT: Duration = Duration::from_secs(45);
/// Sessions per connection at which the pool prefers opening another
/// connection (while below the connection cap): spreading load earlier
/// isolates slow streams from fast ones and multiplies the connection-level
/// flow-control window. The hard [`MAX_SESSIONS_PER_CONN`] still applies
/// once the connection cap is reached.
pub(crate) const SCALE_UP_SESSIONS: usize = 8;
/// Pooled h2 connections kept per server key at most. Bounds sockets, tasks
/// and flow-control buffers a burst can create; also the point where the
/// hard per-connection session limit takes over from the scale-up threshold.
pub(crate) const MAX_CONNECTIONS_PER_KEY: usize = 16;
/// Idle pooled connections kept per server key beyond the surplus TTL: extra
/// connections a burst opened are closed promptly, one is kept warm.
pub(crate) const MAX_IDLE_CONNECTIONS: usize = 1;
/// How long a surplus idle connection may linger before the sweep closes it.
pub(crate) const SURPLUS_IDLE_TTL: Duration = Duration::from_secs(10);
/// Idle lifetime of a pooled h2 connection before it is closed.
pub(crate) const POOL_IDLE_TTL: Duration = Duration::from_secs(180);
/// How long a preconnected ("warm") h2 connection that has not carried a
/// session yet may sit in the pool (T238): long enough to cover the gap
/// between tunnel establishment and the first user flow, short enough
/// that a server that never uses it does not hold a socket open.
pub(crate) const WARM_TTL: Duration = Duration::from_secs(45);
/// How often the background task looks for idle pooled connections.
const POOL_REAPER_INTERVAL: Duration = Duration::from_secs(30);
/// Idle lifetime of a pooled HTTP/1.1 connection before it is closed.
/// Shorter than the h2 TTL: HTTP/1.1 front ends reap idle keep-alive
/// connections on their own schedule (nginx defaults to 75 s).
pub(crate) const H1_POOL_IDLE_TTL: Duration = Duration::from_secs(60);
/// Idle HTTP/1.1 connections kept per server key.
pub(crate) const H1_POOL_MAX_IDLE: usize = 16;
/// A browser-like user agent, matching Xray's default request headers.
const USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 \
     (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

/// HTTP version an XHTTP exchange runs over, decided by the TLS ALPN.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpVersion {
    /// HTTP/1.1, the only option without an `h2` ALPN.
    H1,
    /// HTTP/2.
    H2,
}

/// Errors of the XHTTP transport.
#[derive(Debug, thiserror::Error)]
pub enum XhttpError {
    /// Stream failure.
    #[error("XHTTP I/O error: {0}")]
    Io(#[from] io::Error),
    /// HTTP/2 protocol failure.
    #[error("XHTTP HTTP/2 error: {0}")]
    Http2(#[from] h2::Error),
    /// Request construction failed.
    #[error("invalid XHTTP request: {0}")]
    Http(#[from] http::Error),
    /// The request URI is malformed.
    #[error("invalid XHTTP request URI: {0}")]
    Uri(#[from] http::uri::InvalidUri),
    /// The server answered with a non-200 status.
    #[error("XHTTP server answered HTTP {0}")]
    Status(u16),
    /// The mode needs a second connection and the caller provided no dialer.
    #[error(
        "XHTTP mode {0:?} needs an extra connection over HTTP/1.1; use stream-one, h2, or a dialer"
    )]
    UnsupportedH1(&'static str),
    /// A configured value would break the HTTP request (CR/LF/space).
    #[error("invalid XHTTP option {0}: must not contain CR, LF, spaces or control characters")]
    InvalidOption(&'static str),
    /// The mode probe did not finish in time.
    #[error("XHTTP mode probe timed out")]
    Timeout,
    /// The protocol state is inconsistent (never user input).
    #[error("XHTTP protocol error: {0}")]
    Malformed(&'static str),
    /// The server response is not valid HTTP framing.
    #[error("malformed XHTTP server response: {0}")]
    BadResponse(&'static str),
}

impl XhttpError {
    /// Whether the shared h2 connection failed (as opposed to the server
    /// rejecting a mode or a single request): a session may retry on a fresh
    /// connection.
    pub(crate) fn is_connection_level(&self) -> bool {
        matches!(self, Self::Io(_) | Self::Http2(_))
    }
}

/// Opens an XHTTP session over an already-connected (and possibly TLS-wrapped)
/// stream. `host` is the `Host`/`:authority` value and `secure` selects the
/// `http`/`https` scheme.
pub async fn connect<S>(
    stream: S,
    options: &HttpOptions,
    host: &str,
    version: HttpVersion,
    secure: bool,
) -> Result<XhttpStream, XhttpError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    connect_with_dialer(stream, options, host, version, secure, None).await
}

/// [`connect`] with a dialer for the extra connection HTTP/1.1 needs when the
/// download and upload streams run at the same time (Xray's h1 behaviour).
pub async fn connect_with_dialer<S>(
    stream: S,
    options: &HttpOptions,
    host: &str,
    version: HttpVersion,
    secure: bool,
    dialer: Option<Arc<dyn Dialer>>,
) -> Result<XhttpStream, XhttpError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    connect_with_dialer_key(stream, options, host, host, version, secure, dialer).await
}

/// [`connect_with_dialer`] with the identity used for the process-wide mode
/// cache (`server`, e.g. `host:port`). It may differ from the `Host` header:
/// behind a CDN or a shared virtual host the same authority serves several
/// machines, and different ports of one host are different servers.
pub async fn connect_with_dialer_key<S>(
    stream: S,
    options: &HttpOptions,
    host: &str,
    server: &str,
    version: HttpVersion,
    secure: bool,
    dialer: Option<Arc<dyn Dialer>>,
) -> Result<XhttpStream, XhttpError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    connect_with_dialer_key_pooled(stream, options, host, server, version, secure, dialer, None)
        .await
}

/// [`connect_with_dialer_key`] with an HTTP/1.1 connection pool: connections
/// a finished h1 session leaves clean are returned to `pool` for the next
/// session (see [`H1Pool`]). HTTP/2 ignores the pool here (its sessions are
/// pooled by the caller through [`H2Pool`]).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn connect_with_dialer_key_pooled<S>(
    stream: S,
    options: &HttpOptions,
    host: &str,
    server: &str,
    version: HttpVersion,
    secure: bool,
    dialer: Option<Arc<dyn Dialer>>,
    pool: Option<H1Pool>,
) -> Result<XhttpStream, XhttpError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    validate_value(host, "host")?;
    validate_value(&options.path, "path")?;
    let extra = &options.extra;
    validate_value(&extra.padding.key, "xPaddingKey")?;
    validate_value(&extra.padding.header, "xPaddingHeader")?;
    if let Some(key) = &extra.uplink_data_key {
        validate_value(key, "uplinkDataKey")?;
    }
    let method = extra.uplink_http_method.name();
    if !method
        .bytes()
        .all(|byte| byte.is_ascii_uppercase() || byte == b'-')
    {
        return Err(XhttpError::InvalidOption("uplinkHTTPMethod"));
    }
    let base = Base::with_server_extra(host, server, &options.path, secure, extra);
    match version {
        HttpVersion::H2 => connect_h2(stream, options, base).await,
        HttpVersion::H1 => connect_h1(stream, options, base, dialer, pool).await,
    }
}

/// The mode a pooled HTTP/1.1 session would run: the configured mode, or the
/// `auto` resolution cached for this server. `None` means no session has
/// completed against this server yet, so there is nothing to pool into.
pub(crate) fn resolved_mode(options: &HttpOptions, base: &Base) -> Option<XhttpMode> {
    match options.mode {
        XhttpMode::Auto => cached_mode(base),
        mode => Some(mode),
    }
}

/// Opens extra connections for HTTP/1.1 modes that need a download GET and an
/// upload request at the same time. HTTP/1.1 cannot multiplex the two on one
/// connection, so Xray dials a second connection for the upload.
pub trait Dialer: Send + Sync {
    /// Dials one more connection to the same XHTTP server, with the same
    /// TLS/REALITY layer as the first connection.
    fn dial(&self) -> Pin<Box<dyn Future<Output = io::Result<BoxedStream>> + Send + '_>>;
}

/// Rejects values that would inject headers or break the request line.
fn validate_value(value: &str, what: &'static str) -> Result<(), XhttpError> {
    if value
        .chars()
        .any(|c| c.is_control() || c == ' ' || c == '\u{7f}')
    {
        return Err(XhttpError::InvalidOption(what));
    }
    Ok(())
}

/// Scheme, authority and path shared by every request of one session.
#[derive(Clone)]
pub(crate) struct Base {
    host: String,
    /// Identity of the server for the mode cache (`host:port` from the
    /// endpoint; equals `host` when the caller has nothing better).
    server: String,
    /// Normalized path without query, always ending in `/` (Xray puts the
    /// session and sequence in the path by default and normalizes for it).
    path: String,
    query: Option<String>,
    secure: bool,
    /// Identity of this server in the HTTP/1.1 connection pool
    /// (`server|host|path` with the normalized path).
    pool_key: String,
    /// Xray's `xhttpSettings.extra`: uplink method/placement and padding.
    extra: XhttpExtra,
}

impl Base {
    #[cfg(test)]
    fn new(host: &str, path: &str, secure: bool) -> Self {
        Self::with_server(host, host, path, secure)
    }

    #[cfg(test)]
    pub(crate) fn with_server(host: &str, server: &str, path: &str, secure: bool) -> Self {
        Self::with_server_extra(host, server, path, secure, &XhttpExtra::default())
    }

    pub(crate) fn with_server_extra(
        host: &str,
        server: &str,
        path: &str,
        secure: bool,
        extra: &XhttpExtra,
    ) -> Self {
        let (path, query) = match path.split_once('?') {
            Some((path, query)) if !query.is_empty() => (path, Some(query.to_string())),
            Some((path, _)) => (path, None),
            None => (path, None),
        };
        let mut normalized = if path.starts_with('/') {
            path.to_string()
        } else {
            format!("/{path}")
        };
        if !normalized.ends_with('/') {
            normalized.push('/');
        }
        // An unbracketed IPv6 literal would break the request URI.
        let host = if host.matches(':').count() > 1 && !host.starts_with('[') {
            format!("[{host}]")
        } else {
            host.to_string()
        };
        let pool_key = format!("{server}|{host}|{normalized}");
        Self {
            host,
            server: server.to_string(),
            path: normalized,
            query,
            secure,
            pool_key,
            extra: extra.clone(),
        }
    }

    pub(crate) fn pool_key(&self) -> &str {
        &self.pool_key
    }

    /// Largest payload of one uplink request: Xray's `scMaxEachPostBytes`
    /// when the server declares one, never above our own `MAX_PACKET`.
    fn max_packet(&self) -> usize {
        self.extra
            .max_each_post
            .map(|range| usize::try_from(range.to).unwrap_or(MAX_PACKET))
            .unwrap_or(MAX_PACKET)
            .clamp(1, MAX_PACKET)
    }

    fn scheme(&self) -> &'static str {
        if self.secure { "https" } else { "http" }
    }

    /// Request target for a suffix appended to the base path.
    fn request_path(&self, suffix: &str) -> String {
        let mut path = self.path.clone();
        path.push_str(suffix);
        if let Some(query) = &self.query {
            path.push('?');
            path.push_str(query);
        }
        path
    }

    /// Target and padding metadata of one request to `suffix`.
    fn request_meta(&self, suffix: &str) -> Result<RequestMeta, XhttpError> {
        let mut path = self.request_path(suffix);
        let mut headers = Vec::new();
        let padding = self.padding(&path)?;
        if let Some(query) = padding.query {
            path.push(if path.contains('?') { '&' } else { '?' });
            path.push_str(&query);
        }
        headers.extend(padding.headers);
        Ok(RequestMeta { path, headers })
    }

    /// Padding of one request whose target is `path`.
    ///
    /// Without obfs mode Xray pads the `Referer` query with `x_padding`
    /// (what every Xray server accepts by default). With obfs mode the
    /// configured placement decides: query of a header value (Xray's
    /// default), a header, the request query, or a cookie.
    fn padding(&self, path: &str) -> Result<Padding, XhttpError> {
        if !self.extra.padding.obfs_mode {
            return Ok(Padding {
                headers: vec![("Referer".to_string(), self.referer()?)],
                query: None,
            });
        }
        let value = self.padding_value()?;
        let key = &self.extra.padding.key;
        let headers = match self.extra.padding.placement {
            XhttpPaddingPlacement::QueryInHeader => {
                let path = path.split('?').next().unwrap_or(path);
                vec![(
                    self.extra.padding.header.clone(),
                    format!("{}://{}{path}?{key}={value}", self.scheme(), self.host),
                )]
            }
            XhttpPaddingPlacement::Header => {
                vec![(self.extra.padding.header.clone(), value)]
            }
            XhttpPaddingPlacement::Cookie => {
                vec![("Cookie".to_string(), format!("{key}={value}"))]
            }
            XhttpPaddingPlacement::Query => {
                return Ok(Padding {
                    headers: Vec::new(),
                    query: Some(format!("{key}={value}")),
                });
            }
        };
        Ok(Padding {
            headers,
            query: None,
        })
    }

    /// Random padding of the configured byte range.
    fn padding_value(&self) -> Result<String, XhttpError> {
        let range = self.extra.padding.bytes;
        let value = u32::from_le_bytes(random_bytes::<4>()?);
        let span = range.to.saturating_sub(range.from).saturating_add(1);
        let length = usize::try_from(range.from + value % span).unwrap_or(0);
        Ok("X".repeat(length))
    }

    /// `Referer` with the `x_padding` query Xray servers validate.
    fn referer(&self) -> Result<String, XhttpError> {
        Ok(format!(
            "{}://{}{}?x_padding={}",
            self.scheme(),
            self.host,
            self.path,
            padding()?
        ))
    }

    /// Header, cookie or query fields carrying one uplink payload.
    ///
    /// Xray base64-encodes the payload (raw URL alphabet) and splits it into
    /// chunks: headers `<key>-<i>`, cookies `<key>_<i>`. The body placement
    /// (Xray's default) hands the payload itself over instead, without a
    /// copy: the caller already owns it as `Bytes`.
    fn uplink_data(&self, data: Bytes) -> Result<UplinkData, XhttpError> {
        let placement = self.extra.uplink_data_placement;
        if matches!(
            placement,
            XhttpDataPlacement::Body | XhttpDataPlacement::Auto
        ) {
            return Ok(UplinkData {
                body: Some(data),
                ..UplinkData::default()
            });
        }
        let key = self
            .extra
            .uplink_data_key
            .clone()
            .unwrap_or_else(|| match placement {
                XhttpDataPlacement::Cookie => "x_data".to_string(),
                _ => "X-Data".to_string(),
            });
        let encoded = data_encoding(&data);
        let (from, to) = match self.extra.uplink_chunk_size {
            Some(range) => (range.from, range.to),
            None => match placement {
                XhttpDataPlacement::Cookie => (2000, 3000),
                _ => (3000, 4000),
            },
        };
        let mut rest = encoded.as_str();
        let mut index = 0usize;
        let mut out = UplinkData::default();
        while !rest.is_empty() {
            let span = to.saturating_sub(from).saturating_add(1).max(1);
            let value = u32::from_le_bytes(random_bytes::<4>()?);
            let take = usize::try_from(from + value % span)
                .unwrap_or(1)
                .clamp(1, rest.len());
            let (chunk, tail) = rest.split_at(take);
            rest = tail;
            match placement {
                XhttpDataPlacement::Header => {
                    out.headers
                        .push((format!("{key}-{index}"), chunk.to_string()));
                }
                XhttpDataPlacement::Cookie => out.cookies.push(format!("{key}_{index}={chunk}")),
                XhttpDataPlacement::Query => out.query.push(format!("{key}-{index}={chunk}")),
                XhttpDataPlacement::Body | XhttpDataPlacement::Auto => unreachable!(),
            }
            index += 1;
        }
        Ok(out)
    }
}

/// Target plus headers added to one request (padding, and for packet-up the
/// uplink payload fields).
struct RequestMeta {
    path: String,
    headers: Vec<(String, String)>,
}

/// Fields to distribute for one padding value.
struct Padding {
    headers: Vec<(String, String)>,
    query: Option<String>,
}

/// Fields carrying one uplink payload.
#[derive(Default)]
struct UplinkData {
    headers: Vec<(String, String)>,
    cookies: Vec<String>,
    query: Vec<String>,
    body: Option<Bytes>,
}

fn data_encoding(data: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data)
}

/// Random bytes from the OS; a failed RNG is an I/O error, never a panic.
fn random_bytes<const N: usize>() -> Result<[u8; N], XhttpError> {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).map_err(io::Error::other)?;
    Ok(bytes)
}

/// Random padding in the range Xray's server accepts by default.
fn padding() -> Result<String, XhttpError> {
    let value = u16::from_le_bytes(random_bytes::<2>()?);
    let length = usize::from(PADDING_MIN + value % PADDING_SPAN);
    Ok("X".repeat(length))
}

/// Random session id, hex-encoded (Xray's default is a UUID string).
fn session_id() -> Result<String, XhttpError> {
    use std::fmt::Write as _;
    let mut id = String::with_capacity(32);
    for byte in random_bytes::<16>()? {
        let _ = write!(id, "{byte:02x}");
    }
    Ok(id)
}

// --- Mode cache -------------------------------------------------------------

/// Modes a server accepted, so an `auto` client probes each server only once
/// per process. Keyed by scheme, authority and path: one XHTTP inbound is one
/// path on one virtual host.
fn mode_cache() -> &'static Mutex<HashMap<String, XhttpMode>> {
    static CACHE: OnceLock<Mutex<HashMap<String, XhttpMode>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn cache_key(base: &Base) -> String {
    format!("{}://{}{}", base.scheme(), base.server, base.path)
}

fn cached_mode(base: &Base) -> Option<XhttpMode> {
    mode_cache().lock().ok()?.get(&cache_key(base)).copied()
}

fn remember_mode(base: &Base, mode: XhttpMode) {
    if let Ok(mut cache) = mode_cache().lock() {
        cache.insert(cache_key(base), mode);
    }
}

fn forget_mode(base: &Base) {
    if let Ok(mut cache) = mode_cache().lock() {
        cache.remove(&cache_key(base));
    }
}

/// Whether the server refused this mode rather than the connection failing.
///
/// Xray answers 400 when its inbound does not serve the requested mode;
/// 403/404/405 are what other deployments return. A probe that timed out also
/// moves on: the next mode may answer.
fn is_mode_rejection(error: &XhttpError) -> bool {
    matches!(
        error,
        XhttpError::Status(400 | 403 | 404 | 405) | XhttpError::Timeout
    )
}

// --- HTTP/2 -----------------------------------------------------------------

async fn connect_h2<S>(
    stream: S,
    options: &HttpOptions,
    base: Base,
) -> Result<XhttpStream, XhttpError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut send_request, connection) = handshake_h2(stream).await?;
    let parts = open_session(&mut send_request, options, &base, None).await?;
    let H2Parts { down, mut up } = parts;
    let upload_drain = spawn_upload_drain(&mut up);
    Ok(XhttpStream {
        inner: Inner::H2(H2 {
            _connection: H2Connection::Owned(connection),
            upload_drain,
            down,
            down_buf: Bytes::new(),
            down_offset: 0,
            down_eof: false,
            up,
        }),
    })
}

/// Flow-control, keepalive and HPACK settings of one h2 connection.
#[derive(Clone, Copy)]
struct H2Settings {
    stream_window: u32,
    connection_window: u32,
    /// PING period; `None` disables the keepalive task.
    keepalive_interval: Option<Duration>,
    keepalive_timeout: Duration,
    /// `SETTINGS_HEADER_TABLE_SIZE` advertised for response decoding.
    header_table_size: u32,
}

impl Default for H2Settings {
    fn default() -> Self {
        Self {
            stream_window: WINDOW,
            connection_window: CONNECTION_WINDOW,
            keepalive_interval: Some(KEEPALIVE_INTERVAL),
            keepalive_timeout: KEEPALIVE_TIMEOUT,
            header_table_size: HEADER_TABLE_SIZE,
        }
    }
}

/// Runs the h2 client handshake and starts the tasks that drive the
/// connection and keep it alive.
async fn handshake_h2<S>(
    stream: S,
) -> Result<(h2::client::SendRequest<Bytes>, ConnectionGuard), XhttpError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    handshake_h2_with(stream, H2Settings::default()).await
}

async fn handshake_h2_with<S>(
    stream: S,
    settings: H2Settings,
) -> Result<(h2::client::SendRequest<Bytes>, ConnectionGuard), XhttpError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut builder = h2::client::Builder::new();
    builder.initial_window_size(settings.stream_window);
    builder.initial_connection_window_size(settings.connection_window);
    // Server push is never consumed: nothing in this client polls pushed
    // streams, so a hostile server could reserve pushed stream ids (and
    // buffer their DATA) without bound. Advertise ENABLE_PUSH=0 (Go's h2
    // client does the same) so a PUSH_PROMISE is a peer protocol error.
    builder.enable_push(false);
    // NOTE: no max_concurrent_streams setting: on a client that only bounds
    // server-initiated (push) streams. Outgoing streams are bounded by the
    // peer's SETTINGS, surfaced via SendRequest::poll_ready, and by the
    // pool's own session limit below it.
    // Decoded-header budget (see transport::MAX_HEADER_BYTES).
    builder.max_header_list_size(crate::transport::MAX_HEADER_BYTES as u32);
    // HPACK decoder budget for response heads (see HEADER_TABLE_SIZE):
    // bounds the dynamic table a server may fill per connection.
    builder.header_table_size(settings.header_table_size);
    let (send_request, mut connection) = builder.handshake(stream).await?;
    // The connection must be driven for any stream to make progress.
    let keepalive_ping = connection.ping_pong();
    let alive = Arc::new(AtomicBool::new(true));
    let connection_task = tokio::spawn(async move {
        if let Err(error) = connection.await {
            log::debug!("XHTTP h2 connection closed: {error}");
        }
    });
    let keepalive_task = match (keepalive_ping, settings.keepalive_interval) {
        (Some(mut ping), Some(interval_dur)) => {
            let alive = alive.clone();
            let timeout_dur = settings.keepalive_timeout;
            Some(tokio::spawn(async move {
                let mut interval = tokio::time::interval(interval_dur);
                interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                interval.tick().await;
                loop {
                    interval.tick().await;
                    let result =
                        tokio::time::timeout(timeout_dur, ping.ping(h2::Ping::opaque())).await;
                    if !matches!(result, Ok(Ok(_))) {
                        // The peer stopped answering: do not hand this
                        // connection to another session, even if the h2 driver
                        // has not noticed the dead socket yet.
                        alive.store(false, Ordering::Release);
                        return;
                    }
                }
            }))
        }
        _ => None,
    };
    Ok((
        send_request,
        ConnectionGuard {
            connection: connection_task,
            keepalive: keepalive_task,
            alive,
        },
    ))
}

/// Opens the streams of one XHTTP session, resolving `auto` first.
async fn open_session(
    send_request: &mut h2::client::SendRequest<Bytes>,
    options: &HttpOptions,
    base: &Base,
    budget: Option<Arc<RequestBudget>>,
) -> Result<H2Parts, XhttpError> {
    if options.mode == XhttpMode::Auto {
        resolve_auto(send_request, base, budget).await
    } else {
        open_mode(send_request, base, options.mode, false, budget).await
    }
}

/// Owns the background h2 tasks of one connection and aborts them on drop.
struct ConnectionGuard {
    connection: tokio::task::JoinHandle<()>,
    keepalive: Option<tokio::task::JoinHandle<()>>,
    /// Cleared when the keepalive PING fails: the socket may be dead before
    /// the h2 driver notices.
    alive: Arc<AtomicBool>,
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.connection.abort();
        if let Some(keepalive) = &self.keepalive {
            keepalive.abort();
        }
    }
}

/// Streams opened for one XHTTP session.
struct H2Parts {
    down: H2Down,
    up: H2Up,
}

/// Download side of an h2 session.
///
/// For a known mode the response head is not awaited at connect time: Xray's
/// dialer returns as soon as the request is on the wire, and the head arrives
/// with the first read. A probe awaits it to decide the mode.
enum H2Down {
    Pending(Pin<Box<h2::client::ResponseFuture>>),
    Ready(RecvStream),
    /// The head was rejected or failed; reads return EOF after the error.
    Failed,
}

enum H2Up {
    /// stream-up and stream-one upload.
    Stream {
        send: SendStream<Bytes>,
        /// Response of the stream-up upload POST, drained by a background
        /// task so padding cannot exhaust the h2 receive window.
        response: Option<UploadResponse>,
        shutdown: bool,
    },
    /// packet-up uploads.
    Packet(Box<PacketUp>),
}

/// Response of a stream-up upload POST: already resolved by a probe, still in
/// flight on the hot path.
enum UploadResponse {
    Pending(h2::client::ResponseFuture),
    Ready(RecvStream),
}

/// Xray's `xhttpSettings.extra.xmux` limits, as far as they shape the h2 pool.
///
/// Xray samples a random value from each range (once per process for
/// `maxConcurrency`/`maxConnections`, once per connection for the reuse
/// budgets). SvWin is deterministic and takes the **upper bound** of every
/// range: every field is a cap, and the upper end maximizes reuse (fewest
/// handshakes). A lower end would only add dials, and no oracle shows extra
/// dials help; the hard bounds below still cap absurd configs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct XmuxConfig {
    /// `maxConcurrency` (0 = unlimited): sessions one connection carries.
    pub(crate) max_concurrency: u32,
    /// `maxConnections` (0 = unlimited): pooled connections per server key.
    pub(crate) max_connections: u32,
    /// `cMaxReuseTimes` (0 = unlimited): sessions one connection may serve.
    pub(crate) c_max_reuse_times: u32,
    /// `hMaxRequestTimes` (0 = unlimited): HTTP requests one connection may
    /// carry (each stream counts, so packet-up POSTs count one by one).
    pub(crate) h_max_request_times: u32,
    /// `hMaxReusableSecs` (0 = unlimited): wall-clock lifetime of a
    /// connection, regardless of load.
    pub(crate) h_max_reusable_secs: u32,
    /// `hKeepAlivePeriod` seconds: 0 = Xray's 45 s h2 default, negative = no
    /// PING keepalive.
    pub(crate) h_keep_alive_period: i64,
}

impl XmuxConfig {
    /// Reads the `xmux` object preserved in [`XhttpExtra::other`].
    ///
    /// `None` when the profile has no `xmux` at all: the pool then keeps its
    /// own tuned defaults instead of Xray's JSON-layer defaults (3
    /// connections, 600-900 requests, 1800-3000 s). An empty `xmux` object
    /// gets exactly those Xray defaults, like Xray's `Build`.
    pub(crate) fn from_extra(extra: &XhttpExtra) -> Option<Self> {
        let Some(JsonValue::Object(xmux)) = extra.other.get("xmux") else {
            return None;
        };
        let range = |key: &str| -> u32 {
            xmux.get(key)
                .map(JsonValue::to_json)
                .and_then(|value| XhttpRange::parse(&value))
                .map(|range| range.to)
                .unwrap_or(0)
        };
        let keepalive = match xmux.get("hKeepAlivePeriod") {
            Some(JsonValue::Number(text)) | Some(JsonValue::String(text)) => {
                text.trim().parse().unwrap_or(0)
            }
            _ => 0,
        };
        let mut config = Self {
            max_concurrency: range("maxConcurrency"),
            max_connections: range("maxConnections"),
            c_max_reuse_times: range("cMaxReuseTimes"),
            h_max_request_times: range("hMaxRequestTimes"),
            h_max_reusable_secs: range("hMaxReusableSecs"),
            h_keep_alive_period: keepalive,
        };
        // Xray fills these only when the whole parsed struct is zero (an
        // absent field and an explicit 0 are the same there).
        if config == Self::default() {
            config.max_connections = 3;
            config.h_max_request_times = 900;
            config.h_max_reusable_secs = 3000;
        }
        Some(config)
    }
}

/// Limits and lifetimes of a shared HTTP/2 connection pool.
#[derive(Clone, Copy, Debug)]
pub(crate) struct PoolConfig {
    /// Hard cap of sessions one connection carries at once.
    pub(crate) max_sessions: usize,
    /// Sessions per connection at which another connection is preferred
    /// (while the connection cap is not reached).
    pub(crate) scale_up_sessions: usize,
    /// Pooled connections per server key at most, counting dials in flight.
    pub(crate) max_connections: usize,
    /// Idle connections kept per key once the surplus TTL passed.
    pub(crate) max_idle_connections: usize,
    /// How long a surplus idle connection may linger before it is closed.
    pub(crate) surplus_idle_ttl: Duration,
    /// How long a connection may stay idle before it is closed.
    pub(crate) idle_ttl: Duration,
    /// How long a never-used warm connection may sit before it is closed.
    /// Applies instead of `idle_ttl` until the first session takes it.
    pub(crate) warm_ttl: Duration,
    /// How often the background task reaps idle connections.
    pub(crate) reaper_interval: Duration,
    /// h2 PING keepalive period per pooled connection (`None` = no PING,
    /// `xmux.hKeepAlivePeriod` negative).
    pub(crate) keepalive_interval: Option<Duration>,
    /// Deadline for one keepalive PING round trip.
    pub(crate) keepalive_timeout: Duration,
    /// Per-stream receive window advertised to the server.
    pub(crate) stream_window: u32,
    /// Connection-level receive window advertised to the server.
    pub(crate) connection_window: u32,
    /// HPACK dynamic table advertised for response decoding, in bytes.
    /// Clamped to [`MAX_HEADER_TABLE_SIZE`] by `normalized`.
    pub(crate) header_table_size: u32,
    /// Sessions one connection may serve in total (`xmux.cMaxReuseTimes`,
    /// 0 = no limit): a spent connection takes no new session.
    pub(crate) session_reuse_limit: usize,
    /// HTTP requests one connection may carry (`xmux.hMaxRequestTimes`,
    /// 0 = no limit).
    pub(crate) request_limit: usize,
    /// Wall-clock lifetime of a connection (`xmux.hMaxReusableSecs`,
    /// `None` = no limit).
    pub(crate) connection_lifetime: Option<Duration>,
}

impl PoolConfig {
    /// Clamps nonsensical values instead of letting the h2 builder or the
    /// pool arithmetic stall or overflow.
    fn normalized(self) -> Self {
        let max_sessions = self.max_sessions.clamp(1, MAX_SESSIONS_HARD);
        let max_connections = self.max_connections.clamp(1, MAX_CONNECTIONS_HARD);
        Self {
            max_sessions,
            scale_up_sessions: self.scale_up_sessions.clamp(1, max_sessions),
            max_connections,
            max_idle_connections: self.max_idle_connections.min(max_connections),
            surplus_idle_ttl: self.surplus_idle_ttl,
            idle_ttl: self.idle_ttl,
            warm_ttl: if self.warm_ttl.is_zero() {
                WARM_TTL
            } else {
                self.warm_ttl
            },
            reaper_interval: if self.reaper_interval.is_zero() {
                POOL_REAPER_INTERVAL
            } else {
                self.reaper_interval
            },
            keepalive_interval: self.keepalive_interval.map(|interval| {
                if interval.is_zero() {
                    KEEPALIVE_INTERVAL
                } else {
                    interval
                }
            }),
            keepalive_timeout: if self.keepalive_timeout.is_zero() {
                KEEPALIVE_TIMEOUT
            } else {
                self.keepalive_timeout
            },
            stream_window: self.stream_window.clamp(16 * 1024, (1 << 31) - 1),
            connection_window: self.connection_window.clamp(16 * 1024, (1 << 31) - 1),
            header_table_size: self.header_table_size.min(MAX_HEADER_TABLE_SIZE),
            session_reuse_limit: self.session_reuse_limit,
            request_limit: self.request_limit,
            connection_lifetime: self.connection_lifetime.filter(|life| !life.is_zero()),
        }
    }

    /// Applies Xray's `xmux` limits on top of the pool's own defaults.
    ///
    /// `maxConcurrency`/`maxConnections` are caps: a value of 0 means Xray
    /// leaves them unlimited, so our own fixed bounds stay in force.
    /// `maxConcurrency`, when set, also becomes the scale-up threshold: Xray
    /// fills one connection to its concurrency before opening another, and
    /// an earlier split would only add handshakes.
    pub(crate) fn with_xmux(mut self, xmux: &XmuxConfig) -> Self {
        if xmux.max_concurrency > 0 {
            self.max_sessions = usize::try_from(xmux.max_concurrency)
                .unwrap_or(MAX_SESSIONS_HARD)
                .clamp(1, MAX_SESSIONS_HARD);
            self.scale_up_sessions = self.max_sessions;
        }
        if xmux.max_connections > 0 {
            self.max_connections = usize::try_from(xmux.max_connections)
                .unwrap_or(MAX_CONNECTIONS_HARD)
                .clamp(1, MAX_CONNECTIONS_HARD);
        }
        self.session_reuse_limit = usize::try_from(xmux.c_max_reuse_times).unwrap_or(0);
        self.request_limit = usize::try_from(xmux.h_max_request_times).unwrap_or(0);
        self.connection_lifetime = (xmux.h_max_reusable_secs > 0)
            .then(|| Duration::from_secs(u64::from(xmux.h_max_reusable_secs)));
        match xmux.h_keep_alive_period {
            0 => self.keepalive_interval = Some(XMUX_KEEPALIVE_DEFAULT),
            period if period < 0 => self.keepalive_interval = None,
            period => self.keepalive_interval = Some(Duration::from_secs(period as u64)),
        }
        self.normalized()
    }

    fn h2_settings(&self) -> H2Settings {
        H2Settings {
            stream_window: self.stream_window,
            connection_window: self.connection_window,
            keepalive_interval: self.keepalive_interval,
            keepalive_timeout: self.keepalive_timeout,
            header_table_size: self.header_table_size,
        }
    }
}

impl Default for PoolConfig {
    fn default() -> Self {
        Self {
            max_sessions: MAX_SESSIONS_PER_CONN,
            scale_up_sessions: SCALE_UP_SESSIONS,
            max_connections: MAX_CONNECTIONS_PER_KEY,
            max_idle_connections: MAX_IDLE_CONNECTIONS,
            surplus_idle_ttl: SURPLUS_IDLE_TTL,
            idle_ttl: POOL_IDLE_TTL,
            warm_ttl: WARM_TTL,
            reaper_interval: POOL_REAPER_INTERVAL,
            keepalive_interval: Some(KEEPALIVE_INTERVAL),
            keepalive_timeout: KEEPALIVE_TIMEOUT,
            stream_window: WINDOW,
            connection_window: CONNECTION_WINDOW,
            header_table_size: HEADER_TABLE_SIZE,
            session_reuse_limit: 0,
            request_limit: 0,
            connection_lifetime: None,
        }
        .normalized()
    }
}

/// Point-in-time counters of a [`H2Pool`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct PoolStats {
    /// Open h2 connections held by the pool.
    pub(crate) connections: usize,
    /// Sessions currently running on them.
    pub(crate) sessions: usize,
    /// Dials in flight under a reservation.
    pub(crate) pending_dials: usize,
    /// Warm connections that have not carried a session yet (T238).
    pub(crate) warm_connections: usize,
    /// Running sessions per connection, in creation order.
    pub(crate) connection_sessions: Vec<usize>,
}

/// HTTP/2 connections shared by the XHTTP sessions of one outbound.
///
/// One TCP/TLS/REALITY connection carries many VLESS sessions, each as its own
/// h2 streams (one for `stream-one`, a download GET plus an upload for
/// `stream-up`, a GET plus bounded POSTs for `packet-up`). A connection is
/// reused while it is alive and below [`PoolConfig::max_sessions`], closed
/// after [`PoolConfig::idle_ttl`] without sessions, and dropped as soon as its
/// h2 driver ends (server GOAWAY, reset, network error): the next session then
/// dials a fresh one.
#[derive(Clone)]
pub(crate) struct H2Pool {
    inner: Arc<PoolInner>,
}

struct PoolInner {
    config: PoolConfig,
    state: Mutex<PoolState>,
    /// The reaping task is started once, on first use inside a runtime.
    reaper: AtomicBool,
    /// Signalled when a dial finishes/fails, a session slot is released or
    /// the sweep frees capacity: wakes [`H2Pool::acquire_waiting`].
    changed: Arc<tokio::sync::Notify>,
}

#[derive(Default)]
struct PoolState {
    entries: HashMap<String, Vec<Arc<H2Entry>>>,
    /// Keys whose server is known to negotiate HTTP/2 (a completed h2
    /// handshake): warming them ahead of the first request is worthwhile.
    /// Survives `invalidate` (network change): the ALPN knowledge stays
    /// valid on the new path, only the sockets die.
    h2_keys: HashSet<String>,
    /// Keys whose server is known to stay on HTTP/1.1: never spend a dial
    /// warming them (the caller dials fresh per session as before).
    h1_keys: HashSet<String>,
    /// Dials in flight per key, under a [`DialReservation`]. Counting them
    /// against the connection cap here is what coalesces a burst of
    /// concurrent first sessions into a bounded number of dials instead of
    /// one dial per session.
    pending: HashMap<String, usize>,
}

impl std::fmt::Debug for H2Pool {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("H2Pool")
            .field("config", &self.inner.config)
            .field("stats", &self.stats())
            .finish()
    }
}

impl Default for H2Pool {
    fn default() -> Self {
        Self::new(PoolConfig::default())
    }
}

impl H2Pool {
    pub(crate) fn new(config: PoolConfig) -> Self {
        Self {
            inner: Arc::new(PoolInner {
                config: config.normalized(),
                state: Mutex::new(PoolState::default()),
                reaper: AtomicBool::new(false),
                changed: Arc::new(tokio::sync::Notify::new()),
            }),
        }
    }

    /// Reserves a session slot on a live connection for `key`, if one has
    /// capacity under the adaptive limit: below the connection cap the
    /// scale-up threshold applies (a fuller connection makes the caller
    /// dial another one instead), at the cap the hard session limit does.
    /// Among connections with room the least loaded wins, so sessions
    /// balance across connections instead of piling onto the first.
    /// `None` means the caller must dial or wait (see
    /// [`Self::acquire_waiting`]).
    pub(crate) fn acquire(&self, key: &str) -> Option<H2Lease> {
        self.acquire_inner(key, false)
    }

    /// Like [`Self::acquire`] but always uses the hard session limit,
    /// regardless of the connection cap (fallback after a dial raced the
    /// cap).
    pub(crate) fn acquire_hard(&self, key: &str) -> Option<H2Lease> {
        self.acquire_inner(key, true)
    }

    fn acquire_inner(&self, key: &str, hard: bool) -> Option<H2Lease> {
        self.start_reaper();
        self.sweep();
        let inner = &self.inner;
        let mut state = inner.state.lock().unwrap_or_else(|p| p.into_inner());
        let pending = state.pending.get(key).copied().unwrap_or(0);
        let list = state.entries.get_mut(key)?;
        list.retain(|entry| entry.is_usable(inner.config.idle_ttl));
        if list.is_empty() {
            return None;
        }
        let limit = if hard || list.len() + pending >= inner.config.max_connections {
            inner.config.max_sessions
        } else {
            inner.config.scale_up_sessions
        };
        // Least loaded first; creation order breaks ties (oldest connection
        // is drained first, which also lets the youngest go idle sooner).
        let mut best: Option<(usize, usize)> = None;
        for (index, entry) in list.iter().enumerate() {
            let sessions = entry.sessions();
            if sessions < limit && best.is_none_or(|(_, loaded)| sessions < loaded) {
                best = Some((index, sessions));
            }
        }
        let (index, _) = best?;
        list[index].try_acquire_with_limit(limit)
    }

    /// Waits until a slot/connection is likely to appear: a dial is in
    /// flight for this key, or the pool is at its connection cap with every
    /// connection full (a release will free a slot). Returns `None`
    /// immediately when neither holds — the caller should dial — and also
    /// when both stop holding (the pending dial failed or turned out to be
    /// HTTP/1.1) or after `timeout`.
    pub(crate) async fn acquire_waiting(&self, key: &str, timeout: Duration) -> Option<H2Lease> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(lease) = self.acquire(key) {
                return Some(lease);
            }
            if !self.wait_worthwhile(key) || Instant::now() >= deadline {
                return None;
            }
            let notified = self.inner.changed.notified();
            tokio::pin!(notified);
            // Register interest before re-checking so no wakeup is lost.
            let _ = notified.as_mut().enable();
            if let Some(lease) = self.acquire(key) {
                return Some(lease);
            }
            if !self.wait_worthwhile(key) {
                return None;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            tokio::select! {
                _ = notified => {}
                () = tokio::time::sleep(remaining) => return self.acquire(key),
            }
        }
    }

    fn wait_worthwhile(&self, key: &str) -> bool {
        let inner = &self.inner;
        let mut state = inner.state.lock().unwrap_or_else(|p| p.into_inner());
        let pending = state.pending.get(key).copied().unwrap_or(0);
        let Some(list) = state.entries.get_mut(key) else {
            return pending > 0;
        };
        list.retain(|entry| entry.is_usable(inner.config.idle_ttl));
        pending > 0 || (!list.is_empty() && list.len() >= inner.config.max_connections)
    }

    /// Reserves one of the `max_connections` dial slots for `key` before
    /// the (slow) TLS/REALITY dial starts. `None` at the cap: the caller
    /// should wait for capacity ([`Self::acquire_waiting`]) instead of
    /// dialing a connection the pool would have to refuse.
    pub(crate) fn reserve_dial(&self, key: &str) -> Option<DialReservation> {
        self.start_reaper();
        let inner = &self.inner;
        let mut state = inner.state.lock().unwrap_or_else(|p| p.into_inner());
        // Demand gate for parallel dials: a second dial may be reserved
        // while one is in flight only when every live connection is already
        // at the scale-up threshold. A cold burst therefore single-flights
        // the first dial (the rest wait in acquire_waiting) instead of
        // stampeding the whole connection cap before demand is proven.
        let mut demand = false;
        let live = state
            .entries
            .get_mut(key)
            .map(|list| {
                list.retain(|entry| entry.is_usable(inner.config.idle_ttl));
                demand = !list.is_empty()
                    && list
                        .iter()
                        .all(|entry| entry.sessions() >= inner.config.scale_up_sessions);
                list.len()
            })
            .unwrap_or(0);
        let pending = state.pending.entry(key.to_string()).or_insert(0);
        if live + *pending >= inner.config.max_connections || (*pending > 0 && !demand) {
            return None;
        }
        *pending += 1;
        Some(DialReservation {
            inner: Arc::clone(&self.inner),
            key: key.to_string(),
            armed: AtomicBool::new(true),
        })
    }

    /// Turns a freshly dialed (TLS/REALITY) stream into a pooled h2
    /// connection and reserves its first session slot. Reserves a dial slot
    /// itself; when the cap was reached meanwhile the stream is dropped
    /// and a hard-limit slot on an existing connection is returned instead
    /// (or an error when every connection is hard-full).
    pub(crate) async fn handshake<S>(&self, key: String, stream: S) -> Result<H2Lease, XhttpError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        match self.reserve_dial(&key) {
            Some(reservation) => self.handshake_reserved(reservation, stream).await,
            None => {
                drop(stream);
                self.acquire_hard(&key)
                    .ok_or(XhttpError::Malformed("h2 pool connection cap reached"))
            }
        }
    }

    /// [`Self::handshake`] under a [`DialReservation`] taken before dialing.
    /// Consumes the reservation: its slot becomes the new connection.
    pub(crate) async fn handshake_reserved<S>(
        &self,
        reservation: DialReservation,
        stream: S,
    ) -> Result<H2Lease, XhttpError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        self.start_reaper();
        let key = reservation.key.clone();
        let (send_request, guard) =
            handshake_h2_with(stream, self.inner.config.h2_settings()).await?;
        let entry = Arc::new(H2Entry {
            send_request: send_request.clone(),
            state: Mutex::new(H2State::new(&self.inner.config, 1, None, None)),
            requests: Arc::new(RequestBudget::new(self.inner.config.request_limit)),
            changed: Arc::clone(&self.inner.changed),
            _guard: guard,
        });
        // Turning the reservation into a live connection is one lock step:
        // pending decrements and the entry appears atomically, so waiters
        // never see a gap in capacity.
        {
            let mut state = self.inner.state.lock().unwrap_or_else(|p| p.into_inner());
            decrement_pending(&mut state, &key);
            state.h2_keys.insert(key.clone());
            state.h1_keys.remove(&key);
            state.entries.entry(key).or_default().push(entry.clone());
        }
        reservation.disarm();
        self.inner.changed.notify_waiters();
        Ok(H2Lease {
            send_request,
            slot: SessionSlot { entry },
        })
    }

    /// Whether `key` is known to negotiate HTTP/2 (a completed h2
    /// handshake proved it): warming such a key ahead of the first
    /// request pays off.
    pub(crate) fn is_h2_known(&self, key: &str) -> bool {
        self.inner
            .state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .h2_keys
            .contains(key)
    }

    /// Whether `key` is known to stay on HTTP/1.1: never warm it.
    pub(crate) fn is_h1_known(&self, key: &str) -> bool {
        self.inner
            .state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .h1_keys
            .contains(key)
    }

    /// Remembers that `key` negotiated HTTP/1.1, so later warm attempts
    /// skip the dial entirely instead of probing the server per flow.
    pub(crate) fn record_h1(&self, key: &str) {
        let mut state = self.inner.state.lock().unwrap_or_else(|p| p.into_inner());
        state.h1_keys.insert(key.to_string());
        state.h2_keys.remove(key);
    }

    /// Whether any usable connection (warm or carrying sessions) is held
    /// for `key` right now. Dead/expired entries are dropped first.
    pub(crate) fn has_live_connection(&self, key: &str) -> bool {
        let inner = &self.inner;
        let mut state = inner.state.lock().unwrap_or_else(|p| p.into_inner());
        match state.entries.get_mut(key) {
            Some(list) => {
                list.retain(|entry| entry.is_usable(inner.config.idle_ttl));
                !list.is_empty()
            }
            None => false,
        }
    }

    /// Preconnects one h2 connection for the reservation's key without
    /// opening a session (T238), under a [`DialReservation`] taken before
    /// dialing: the TCP/TLS(REALITY) dial counted against the connection
    /// cap, and the h2 handshake happens now, ahead of the first request.
    /// The connection waits in the pool until `warm_ttl` passes or a
    /// session takes it. Returns `false` (closing `stream` unused) when a
    /// usable connection already covers the key: warming never creates
    /// a spare.
    /// The connection is published with zero sessions; if a usable
    /// connection appeared while the handshake ran, the fresh one is
    /// closed instead of becoming a second warm spare.
    pub(crate) async fn warm_reserved<S>(
        &self,
        reservation: DialReservation,
        stream: S,
    ) -> Result<bool, XhttpError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        self.start_reaper();
        let key = reservation.key.clone();
        if self.has_live_connection(&key) {
            drop(stream);
            return Ok(false);
        }
        let (send_request, guard) =
            handshake_h2_with(stream, self.inner.config.h2_settings()).await?;
        let now = Instant::now();
        let entry = Arc::new(H2Entry {
            send_request: send_request.clone(),
            state: Mutex::new(H2State::new(
                &self.inner.config,
                0,
                Some(now),
                Some(now + self.inner.config.warm_ttl),
            )),
            requests: Arc::new(RequestBudget::new(self.inner.config.request_limit)),
            changed: Arc::clone(&self.inner.changed),
            _guard: guard,
        });
        let published = {
            let mut state = self.inner.state.lock().unwrap_or_else(|p| p.into_inner());
            decrement_pending(&mut state, &key);
            let idle_ttl = self.inner.config.idle_ttl;
            let list = state.entries.entry(key.clone()).or_default();
            list.retain(|existing| existing.is_usable(idle_ttl));
            if list.is_empty() {
                list.push(entry.clone());
                state.h2_keys.insert(key.clone());
                state.h1_keys.remove(&key);
                true
            } else {
                false
            }
        };
        reservation.disarm();
        self.inner.changed.notify_waiters();
        Ok(published)
    }

    /// Closes connections that are dead or idle longer than the TTL.
    pub(crate) fn sweep(&self) {
        self.inner.sweep();
    }

    /// Network-change invalidation (T225): drops every pooled connection
    /// from the map, so idle entries close immediately (their guard
    /// aborts the connection tasks) and in-flight entries stop being
    /// handed out after their session ends. Returns the pooled count.
    pub(crate) fn invalidate(&self) -> usize {
        let mut state = self.inner.state.lock().unwrap_or_else(|p| p.into_inner());
        let dropped: usize = state.entries.values().map(Vec::len).sum();
        state.entries.clear();
        self.inner.changed.notify_waiters();
        dropped
    }

    pub(crate) fn stats(&self) -> PoolStats {
        self.inner.stats()
    }

    /// The pool limits in force (tests read them back).
    #[cfg(test)]
    pub(crate) fn limits(&self) -> PoolConfig {
        self.inner.config
    }

    /// Starts the reaping task once, if called inside a runtime. Tests build
    /// pools with a long interval and call [`Self::sweep`] themselves.
    fn start_reaper(&self) {
        if self.inner.reaper.swap(true, Ordering::AcqRel) {
            return;
        }
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            self.inner.reaper.store(false, Ordering::Release);
            return;
        };
        let weak = Arc::downgrade(&self.inner);
        handle.spawn(async move {
            loop {
                let Some(inner) = weak.upgrade() else {
                    return;
                };
                let interval = inner.config.reaper_interval;
                drop(inner);
                tokio::time::sleep(interval).await;
                let Some(inner) = weak.upgrade() else {
                    return;
                };
                inner.sweep();
            }
        });
    }
}

impl PoolInner {
    fn sweep(&self) {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let config = &self.config;
        let before: usize = state.entries.values().map(Vec::len).sum();
        state.entries.retain(|_, list| {
            list.retain(|entry| entry.is_usable(config.idle_ttl));
            // Scale down: surplus connections that went idle past the
            // surplus TTL are closed, keeping the warmest
            // `max_idle_connections` (the most recently used).
            let mut idle: Vec<(usize, Instant)> = list
                .iter()
                .enumerate()
                .filter_map(|(index, entry)| entry.idle_since().map(|since| (index, since)))
                .collect();
            if idle.len() > config.max_idle_connections {
                idle.sort_by_key(|&(_, since)| since);
                let surplus: HashSet<usize> = idle
                    .iter()
                    .take(idle.len() - config.max_idle_connections)
                    .filter(|&&(_, since)| since.elapsed() >= config.surplus_idle_ttl)
                    .map(|&(index, _)| index)
                    .collect();
                let mut kept = 0usize;
                list.retain(|_| {
                    let drop_it = surplus.contains(&kept);
                    kept += 1;
                    !drop_it
                });
            }
            !list.is_empty()
        });
        let after: usize = state.entries.values().map(Vec::len).sum();
        drop(state);
        // Wake waiters only when capacity actually freed (a dead/full
        // connection disappeared): an unconditional notify would wake a
        // waiter re-checking inside acquire_waiting into a busy loop.
        if after < before {
            self.changed.notify_waiters();
        }
    }

    fn stats(&self) -> PoolStats {
        let state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let mut stats = PoolStats::default();
        for list in state.entries.values() {
            for entry in list {
                let sessions = entry.sessions();
                stats.connections += 1;
                stats.sessions += sessions;
                if entry.warm_until().is_some() {
                    stats.warm_connections += 1;
                }
                stats.connection_sessions.push(sessions);
            }
        }
        stats.pending_dials = state.pending.values().copied().sum();
        stats
    }
}

fn decrement_pending(state: &mut PoolState, key: &str) {
    if let Some(pending) = state.pending.get_mut(key) {
        *pending = pending.saturating_sub(1);
        if *pending == 0 {
            state.pending.remove(key);
        }
    }
}

/// One in-flight dial slot against [`PoolConfig::max_connections`]. Dropping
/// it without handing it to [`H2Pool::handshake_reserved`] (dial failed, or
/// the connection turned out HTTP/1.1) releases the slot and wakes waiters.
pub(crate) struct DialReservation {
    inner: Arc<PoolInner>,
    key: String,
    armed: AtomicBool,
}

impl DialReservation {
    fn disarm(&self) {
        self.armed.store(false, Ordering::Release);
    }
}

impl Drop for DialReservation {
    fn drop(&mut self) {
        if self.armed.swap(false, Ordering::AcqRel) {
            let mut state = self.inner.state.lock().unwrap_or_else(|p| p.into_inner());
            decrement_pending(&mut state, &self.key);
            drop(state);
            self.inner.changed.notify_waiters();
        }
    }
}

/// HTTP-request budget of one pooled h2 connection
/// (`xmux.hMaxRequestTimes`).
///
/// Every stream opened on the connection counts (download GET, stream-one
/// POST, every packet-up POST) and the budget is shared with the packet-up
/// writer, which opens most of them. Xray moves the next request to a fresh
/// connection once the budget is spent; SvWin stops handing the connection to
/// new sessions at that point and lets the in-flight requests finish, so no
/// request is ever cut mid-stream.
struct RequestBudget {
    /// 0 = unlimited.
    limit: usize,
    used: AtomicUsize,
}

impl RequestBudget {
    fn new(limit: usize) -> Self {
        Self {
            limit,
            used: AtomicUsize::new(0),
        }
    }

    /// Accounts `count` requests (always, even past the limit: in-flight work
    /// is never aborted, it only retires the connection).
    fn take(&self, count: usize) {
        self.used.fetch_add(count, Ordering::Relaxed);
    }

    fn exhausted(&self) -> bool {
        self.limit > 0 && self.used.load(Ordering::Relaxed) >= self.limit
    }
}

struct H2State {
    /// Sessions using the connection right now.
    sessions: usize,
    /// When the session count last dropped to zero.
    idle_since: Option<Instant>,
    /// Deadline of a never-used warm connection (T238); `None` once a
    /// session has taken the connection (the idle TTL governs from then).
    warm_until: Option<Instant>,
    /// Sessions left under `cMaxReuseTimes`; `None` = unlimited.
    uses_left: Option<usize>,
    /// Wall-clock deadline under `hMaxReusableSecs`.
    unreusable_at: Option<Instant>,
}

impl H2State {
    /// State of a fresh connection carrying `sessions` sessions.
    ///
    /// `uses_left` counts the checkouts still allowed *after* those
    /// sessions, so it is `cMaxReuseTimes - sessions` (Xray's `leftUsage`
    /// starts at `cMaxReuseTimes - 1` for the connection-creating request).
    fn new(
        config: &PoolConfig,
        sessions: usize,
        idle_since: Option<Instant>,
        warm_until: Option<Instant>,
    ) -> Self {
        let now = Instant::now();
        Self {
            sessions,
            idle_since,
            warm_until,
            uses_left: (config.session_reuse_limit > 0)
                .then(|| config.session_reuse_limit.saturating_sub(sessions)),
            unreusable_at: config.connection_lifetime.map(|life| now + life),
        }
    }
}

/// One shared h2 connection and the tasks that drive it.
struct H2Entry {
    send_request: h2::client::SendRequest<Bytes>,
    state: Mutex<H2State>,
    /// `hMaxRequestTimes` budget, shared with the session's packet-up POSTs.
    requests: Arc<RequestBudget>,
    changed: Arc<tokio::sync::Notify>,
    /// Aborts the connection and keepalive tasks when the last reference goes.
    _guard: ConnectionGuard,
}

impl H2Entry {
    /// Whether the connection can still carry a session: keepalive has not
    /// failed, its driver has not finished, it does not refuse new streams
    /// (a GOAWAY, graceful or not, makes `poll_ready` fail while in-flight
    /// streams may still be draining on the not-yet-finished driver), and
    /// it has not been idle past the TTL.
    fn is_usable(&self, idle_ttl: Duration) -> bool {
        if !self._guard.alive.load(Ordering::Acquire) || self._guard.connection.is_finished() {
            return false;
        }
        // Pending (peer stream limit) is not death: the session limit keeps
        // us below it in practice, and a transient Pending must not close a
        // healthy connection. Only a hard error retires it here — in-flight
        // sessions keep their own handles and finish or fail on their own.
        let mut probe = self.send_request.clone();
        let waker = std::task::Waker::noop();
        if matches!(
            probe.poll_ready(&mut Context::from_waker(waker)),
            Poll::Ready(Err(_))
        ) {
            return false;
        }
        if self.requests.exhausted() {
            return false;
        }
        let state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        // xmux reuse limits (hMaxReusableSecs, cMaxReuseTimes): a spent
        // connection takes no new session; in-flight ones keep their Arc and
        // finish, and the next sweep drops the entry once they are gone.
        if state
            .unreusable_at
            .is_some_and(|until| Instant::now() >= until)
        {
            return false;
        }
        if state.uses_left == Some(0) {
            return false;
        }
        // A never-used warm connection lives by the warm TTL instead of
        // the idle TTL: it was dialed ahead of demand, so it must not
        // linger once the moment it was warmed for has passed.
        if let Some(until) = state.warm_until {
            return Instant::now() < until;
        }
        match state.idle_since {
            Some(since) => since.elapsed() < idle_ttl,
            None => true,
        }
    }

    fn idle_since(&self) -> Option<Instant> {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .idle_since
    }

    fn warm_until(&self) -> Option<Instant> {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .warm_until
    }

    fn sessions(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .sessions
    }

    fn try_acquire_with_limit(self: &Arc<Self>, limit: usize) -> Option<H2Lease> {
        // Re-checked under the lock: `is_usable` ran before it, and a
        // request or a lease may have spent the budget in between.
        if self.requests.exhausted() {
            return None;
        }
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if state.sessions >= limit {
            return None;
        }
        if state.uses_left == Some(0)
            || state
                .unreusable_at
                .is_some_and(|until| Instant::now() >= until)
        {
            return None;
        }
        state.sessions += 1;
        state.uses_left = state.uses_left.map(|left| left.saturating_sub(1));
        state.idle_since = None;
        // First real use: the connection is proven, the warm TTL no
        // longer applies (the idle TTL takes over after the session).
        state.warm_until = None;
        Some(H2Lease {
            send_request: self.send_request.clone(),
            slot: SessionSlot {
                entry: Arc::clone(self),
            },
        })
    }

    fn release(&self) {
        {
            let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
            state.sessions = state.sessions.saturating_sub(1);
            if state.sessions == 0 {
                state.idle_since = Some(Instant::now());
            }
        }
        self.changed.notify_waiters();
    }
}

/// One reserved session slot on a pooled connection, released on drop.
struct SessionSlot {
    entry: Arc<H2Entry>,
}

impl Drop for SessionSlot {
    fn drop(&mut self) {
        self.entry.release();
    }
}

/// A session slot plus the h2 handle to open its streams on.
pub(crate) struct H2Lease {
    send_request: h2::client::SendRequest<Bytes>,
    slot: SessionSlot,
}

impl H2Lease {
    /// Opens the XHTTP streams of this session on the shared connection.
    pub(crate) async fn connect(
        self,
        options: &HttpOptions,
        base: Base,
    ) -> Result<XhttpStream, XhttpError> {
        let Self {
            mut send_request,
            slot,
        } = self;
        let requests = Arc::clone(&slot.entry.requests);
        let parts = open_session(&mut send_request, options, &base, Some(requests)).await?;
        let H2Parts { down, mut up } = parts;
        let upload_drain = spawn_upload_drain(&mut up);
        Ok(XhttpStream {
            inner: Inner::H2(H2 {
                _connection: H2Connection::Pooled(slot),
                upload_drain,
                down,
                down_buf: Bytes::new(),
                down_offset: 0,
                down_eof: false,
                up,
            }),
        })
    }
}

/// Limits and lifetimes of a shared HTTP/1.1 connection pool.
#[derive(Clone, Copy, Debug)]
pub(crate) struct H1PoolConfig {
    /// Idle connections kept per server key.
    pub(crate) max_idle: usize,
    /// How long a connection may stay idle before it is closed.
    pub(crate) idle_ttl: Duration,
    /// How often the background task reaps idle connections.
    pub(crate) reaper_interval: Duration,
}

impl Default for H1PoolConfig {
    fn default() -> Self {
        Self {
            max_idle: H1_POOL_MAX_IDLE,
            idle_ttl: H1_POOL_IDLE_TTL,
            reaper_interval: POOL_REAPER_INTERVAL,
        }
    }
}

/// Point-in-time counters of an [`H1Pool`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct H1PoolStats {
    /// Idle connections currently held by the pool.
    pub(crate) idle: usize,
    /// Server keys whose download connections must not be reused again
    /// (a pooled download request was rejected by the server).
    pub(crate) banned_downloads: usize,
}

/// Idle HTTP/1.1 connections shared by the XHTTP sessions of one outbound.
///
/// HTTP/1.1 cannot multiplex, so a connection carries exactly one session
/// at a time; the pool reuses it for the *next* session once the previous
/// one left it at a clean request boundary. Which requests may declare
/// keep-alive is dictated by the server (see `h1_head`): download GETs and
/// packet-up POSTs do, streaming POSTs (stream-one, stream-up upload) keep
/// `Connection: close` because Go-based servers do not forward or flush a
/// streaming upload body while it is still open on a reusable connection.
///
/// A connection is returned only when its last exchange ended cleanly
/// (response framing consumed to its terminator/length, no leftover bytes,
/// no `Connection: close` in the response head, no error) — anything else
/// is closed on drop. Checkout re-checks liveness with a non-blocking
/// peek: a connection the server already closed is discarded instead of
/// handed out. Servers that accept only one download request per
/// connection (Xray's splithttp handler answers the second GET with 400)
/// are learned per key: the pooled download head is verified before the
/// session is handed out, a rejection bans download reuse for the key,
/// and the caller retries once on a freshly dialed connection.
#[derive(Clone)]
pub(crate) struct H1Pool {
    inner: Arc<H1PoolInner>,
}

struct H1PoolInner {
    config: H1PoolConfig,
    entries: Mutex<HashMap<String, Vec<PooledH1Conn>>>,
    banned_download: Mutex<HashSet<String>>,
    reaper: AtomicBool,
}

struct PooledH1Conn {
    stream: BoxedStream,
    idle_since: Instant,
    /// The connection last carried a download GET (or stream-one), as
    /// opposed to a packet-up upload POST. Roles are not interchangeable
    /// on every server (a download connection may refuse a second
    /// request of any kind), so checkout matches the role.
    download: bool,
}

impl std::fmt::Debug for H1Pool {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("H1Pool")
            .field("config", &self.inner.config)
            .field("stats", &self.stats())
            .finish()
    }
}

impl Default for H1Pool {
    fn default() -> Self {
        Self::new(H1PoolConfig::default())
    }
}

impl H1Pool {
    pub(crate) fn new(config: H1PoolConfig) -> Self {
        Self {
            inner: Arc::new(H1PoolInner {
                config,
                entries: Mutex::new(HashMap::new()),
                banned_download: Mutex::new(HashSet::new()),
                reaper: AtomicBool::new(false),
            }),
        }
    }

    /// Takes one idle connection for `key` that last carried the wanted
    /// role (`download` GET/stream-one vs packet-up upload POST),
    /// discarding expired or already-closed ones. Connections of the
    /// other role stay pooled for a session that needs them. `None`
    /// means the caller must dial.
    pub(crate) fn take(&self, key: &str, download: bool) -> Option<BoxedStream> {
        self.start_reaper();
        let ttl = self.inner.config.idle_ttl;
        let mut entries = self.inner.entries.lock().unwrap_or_else(|p| p.into_inner());
        let list = entries.get_mut(key)?;
        list.retain(|conn| conn.idle_since.elapsed() < ttl);
        while let Some(index) = list.iter().rposition(|conn| conn.download == download) {
            let mut conn = list.remove(index);
            if h1_conn_alive(&mut conn.stream) {
                return Some(conn.stream);
            }
        }
        None
    }

    /// Returns a connection to the pool if it still has room. Download
    /// connections (`download = true`) are refused for keys whose server
    /// rejected a reused download request.
    pub(crate) fn put(&self, key: &str, stream: BoxedStream, download: bool) {
        if download && self.download_banned(key) {
            return;
        }
        self.start_reaper();
        let ttl = self.inner.config.idle_ttl;
        let max_idle = self.inner.config.max_idle;
        let mut entries = self.inner.entries.lock().unwrap_or_else(|p| p.into_inner());
        let list = entries.entry(key.to_string()).or_default();
        list.retain(|conn| conn.idle_since.elapsed() < ttl);
        if list.len() >= max_idle {
            return;
        }
        list.push(PooledH1Conn {
            stream,
            idle_since: Instant::now(),
            download,
        });
    }

    /// Forbids reusing download connections for `key` from now on.
    pub(crate) fn ban_download(&self, key: &str) {
        self.inner
            .banned_download
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(key.to_string());
    }

    pub(crate) fn download_banned(&self, key: &str) -> bool {
        self.inner
            .banned_download
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .contains(key)
    }

    /// Closes connections idle longer than the TTL.
    #[cfg(test)]
    pub(crate) fn sweep(&self) {
        self.inner.sweep();
    }

    /// Network-change invalidation (T225): drops every idle pooled
    /// connection (closing its socket); the download-ban list is a
    /// server property, not a path property, and is kept. Returns the
    /// dropped count.
    pub(crate) fn invalidate(&self) -> usize {
        let mut entries = self.inner.entries.lock().unwrap_or_else(|p| p.into_inner());
        let dropped: usize = entries.values().map(Vec::len).sum();
        entries.clear();
        dropped
    }

    pub(crate) fn stats(&self) -> H1PoolStats {
        let idle = self
            .inner
            .entries
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .values()
            .map(Vec::len)
            .sum();
        let banned_downloads = self
            .inner
            .banned_download
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .len();
        H1PoolStats {
            idle,
            banned_downloads,
        }
    }

    fn start_reaper(&self) {
        if self.inner.reaper.swap(true, Ordering::AcqRel) {
            return;
        }
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            self.inner.reaper.store(false, Ordering::Release);
            return;
        };
        let weak = Arc::downgrade(&self.inner);
        handle.spawn(async move {
            loop {
                let Some(inner) = weak.upgrade() else {
                    return;
                };
                let interval = inner.config.reaper_interval;
                drop(inner);
                tokio::time::sleep(interval).await;
                let Some(inner) = weak.upgrade() else {
                    return;
                };
                inner.sweep();
            }
        });
    }
}

impl H1PoolInner {
    fn sweep(&self) {
        let ttl = self.config.idle_ttl;
        let mut entries = self.entries.lock().unwrap_or_else(|p| p.into_inner());
        entries.retain(|_, list| {
            list.retain(|conn| conn.idle_since.elapsed() < ttl);
            !list.is_empty()
        });
    }
}

/// Whether an idle pooled connection is still usable: a non-blocking peek
/// must show no data (the server sent nothing between requests), no EOF
/// and no error. Unexpected bytes mean the framing is gone — discard.
fn h1_conn_alive(stream: &mut BoxedStream) -> bool {
    let waker = std::task::Waker::noop();
    let mut cx = Context::from_waker(waker);
    let mut scratch = [0u8; 1];
    let mut buf = ReadBuf::new(&mut scratch);
    match Pin::new(&mut *stream).poll_read(&mut cx, &mut buf) {
        // EOF (nothing read) or unsolicited bytes: the connection is not
        // at a clean request boundary.
        Poll::Ready(Ok(())) => false,
        Poll::Ready(Err(_)) => false,
        Poll::Pending => true,
    }
}

/// A harmless empty stream used to replace a pooled connection on drop.
fn dummy_stream() -> BoxedStream {
    Box::new(tokio::io::empty())
}

/// Drains the upload response of stream-up into the void.
///
/// Xray's server may write padding into it; unread DATA would consume the
/// connection-level h2 receive window and eventually stall the download.
fn spawn_upload_drain(up: &mut H2Up) -> Option<tokio::task::JoinHandle<()>> {
    let H2Up::Stream { response, .. } = up else {
        return None;
    };
    let response = response.take()?;
    Some(tokio::spawn(async move {
        let mut response = match response {
            UploadResponse::Ready(response) => response,
            UploadResponse::Pending(response) => match response.await {
                Ok(response) if response.status() == StatusCode::OK => response.into_body(),
                Ok(response) => {
                    log::debug!("XHTTP upload answered HTTP {}", response.status());
                    return;
                }
                Err(error) => {
                    log::debug!("XHTTP upload response failed: {error}");
                    return;
                }
            },
        };
        loop {
            match response.data().await {
                Some(Ok(data)) => {
                    let length = data.len();
                    if response.flow_control().release_capacity(length).is_err() {
                        return;
                    }
                }
                Some(Err(_)) | None => return,
            }
        }
    }))
}

/// Tries the modes in order and returns the first the server accepts.
///
/// This deliberately differs from Xray's `auto` resolution, which is
/// deterministic: `packet-up`, or `stream-one` when REALITY is used (and
/// `stream-up` with `downloadSettings`). We prefer the mode with the fewest
/// round trips and fall back only when the server rejects a mode; the choice
/// is cached per server, so only the first connection probes.
async fn resolve_auto(
    send_request: &mut h2::client::SendRequest<Bytes>,
    base: &Base,
    budget: Option<Arc<RequestBudget>>,
) -> Result<H2Parts, XhttpError> {
    if let Some(mode) = cached_mode(base) {
        match open_mode(send_request, base, mode, false, budget.clone()).await {
            Ok(parts) => return Ok(parts),
            Err(error) if is_mode_rejection(&error) => {
                log::debug!("cached XHTTP mode {mode:?} rejected ({error}), probing again");
                forget_mode(base);
            }
            Err(error) => return Err(error),
        }
    }
    let mut last = None;
    for mode in [
        XhttpMode::StreamOne,
        XhttpMode::StreamUp,
        XhttpMode::PacketUp,
    ] {
        match open_mode(send_request, base, mode, true, budget.clone()).await {
            Ok(parts) => {
                remember_mode(base, mode);
                return Ok(parts);
            }
            Err(error) if is_mode_rejection(&error) => last = Some(error),
            Err(error) => return Err(error),
        }
    }
    Err(last.unwrap_or(XhttpError::Malformed("no XHTTP mode accepted")))
}

async fn open_mode(
    send_request: &mut h2::client::SendRequest<Bytes>,
    base: &Base,
    mode: XhttpMode,
    probe: bool,
    budget: Option<Arc<RequestBudget>>,
) -> Result<H2Parts, XhttpError> {
    match mode {
        XhttpMode::StreamOne => open_stream_one(send_request, base, probe, budget).await,
        XhttpMode::StreamUp => open_stream_up(send_request, base, probe, budget).await,
        XhttpMode::PacketUp => open_packet_up(send_request, base, probe, budget).await,
        XhttpMode::Auto => Err(XhttpError::Malformed("auto mode was not resolved")),
    }
}

async fn await_head(
    response: h2::client::ResponseFuture,
    probe: bool,
) -> Result<Response<RecvStream>, XhttpError> {
    let response = if probe {
        tokio::time::timeout(AUTO_PROBE_TIMEOUT, response)
            .await
            .map_err(|_| XhttpError::Timeout)?
    } else {
        response.await
    };
    response.map_err(XhttpError::from)
}

fn check_status(response: &Response<RecvStream>) -> Result<(), XhttpError> {
    let status = response.status();
    if status == StatusCode::OK {
        Ok(())
    } else {
        Err(XhttpError::Status(status.as_u16()))
    }
}

async fn open_stream_one(
    send_request: &mut h2::client::SendRequest<Bytes>,
    base: &Base,
    probe: bool,
    budget: Option<Arc<RequestBudget>>,
) -> Result<H2Parts, XhttpError> {
    let request = request_h2(base, Method::POST, "", BodyKind::Grpc)?;
    let (response, send) = send_request.send_request(request, false)?;
    if let Some(budget) = &budget {
        budget.take(1);
    }
    let down = if probe {
        let response = await_head(response, true).await?;
        check_status(&response)?;
        H2Down::Ready(response.into_body())
    } else {
        H2Down::Pending(Box::pin(response))
    };
    Ok(H2Parts {
        down,
        up: H2Up::Stream {
            send,
            response: None,
            shutdown: false,
        },
    })
}

async fn open_stream_up(
    send_request: &mut h2::client::SendRequest<Bytes>,
    base: &Base,
    probe: bool,
    budget: Option<Arc<RequestBudget>>,
) -> Result<H2Parts, XhttpError> {
    let session = session_id()?;
    // Both requests go out before either head is awaited: the server's
    // upload queue can block until a reader consumes it, and waiting for the
    // download head first would add a round trip to the first request.
    let download = request_h2(base, Method::GET, &session, BodyKind::None)?;
    let (download_response, download_send) = send_request.send_request(download, true)?;
    drop(download_send);
    let upload = request_h2(base, Method::POST, &session, BodyKind::Grpc)?;
    let (upload_response, send) = send_request.send_request(upload, false)?;
    if let Some(budget) = &budget {
        budget.take(2);
    }
    if probe {
        let (download, upload) = tokio::try_join!(
            await_head(download_response, true),
            await_head(upload_response, true)
        )?;
        check_status(&download)?;
        check_status(&upload)?;
        Ok(H2Parts {
            down: H2Down::Ready(download.into_body()),
            up: H2Up::Stream {
                send,
                response: Some(UploadResponse::Ready(upload.into_body())),
                shutdown: false,
            },
        })
    } else {
        Ok(H2Parts {
            down: H2Down::Pending(Box::pin(download_response)),
            up: H2Up::Stream {
                send,
                response: Some(UploadResponse::Pending(upload_response)),
                shutdown: false,
            },
        })
    }
}

async fn open_packet_up(
    send_request: &mut h2::client::SendRequest<Bytes>,
    base: &Base,
    probe: bool,
    budget: Option<Arc<RequestBudget>>,
) -> Result<H2Parts, XhttpError> {
    let session = session_id()?;
    let download = request_h2(base, Method::GET, &session, BodyKind::None)?;
    let (download_response, download_send) = send_request.send_request(download, true)?;
    drop(download_send);
    if let Some(budget) = &budget {
        budget.take(1);
    }
    // No empty probe POST: the GET head is the server's answer for the mode,
    // and the first real upload packet reports anything else. Xray does not
    // probe packet-up either.
    let down = if probe {
        let download_response = await_head(download_response, true).await?;
        check_status(&download_response)?;
        H2Down::Ready(download_response.into_body())
    } else {
        H2Down::Pending(Box::pin(download_response))
    };
    Ok(H2Parts {
        down,
        up: H2Up::Packet(Box::new(PacketUp {
            send_request: send_request.clone(),
            requests: budget,
            base: base.clone(),
            session,
            seq: 0,
            pending: VecDeque::new(),
            current: None,
            buffer: BytesMut::new(),
            write_waker: WriteWaker::default(),
            shutdown: false,
        })),
    })
}

/// Whether a request carries an upload body.
#[derive(Clone, Copy, PartialEq, Eq)]
enum BodyKind {
    None,
    Grpc,
}

fn request_h2(
    base: &Base,
    method: Method,
    suffix: &str,
    body: BodyKind,
) -> Result<Request<()>, XhttpError> {
    request_h2_with(base, method, suffix, body, &[], &[])
}

/// [`request_h2`] with extra headers and query parameters (uplink payload
/// fields of a packet-up request).
fn request_h2_with(
    base: &Base,
    method: Method,
    suffix: &str,
    body: BodyKind,
    headers: &[(String, String)],
    query: &[String],
) -> Result<Request<()>, XhttpError> {
    let mut meta = base.request_meta(suffix)?;
    for parameter in query {
        meta.path
            .push(if meta.path.contains('?') { '&' } else { '?' });
        meta.path.push_str(parameter);
    }
    let uri: Uri = format!("{}://{}{}", base.scheme(), base.host, meta.path).parse()?;
    // Padding values are random per request, so they can never be reused from
    // the HPACK dynamic table — but if the encoder inserted them, each ~0.5 KiB
    // entry would evict the stable entries (authority, path, user-agent,
    // content-type) from the 4096-byte table within a few streams. Marking the
    // value sensitive encodes it as a never-indexed literal of identical
    // length and keeps it out of the table entirely; the header on the wire is
    // unchanged.
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header("user-agent", USER_AGENT)
        .header("accept", "*/*");
    for (name, value) in meta.headers.iter().chain(headers) {
        let mut value =
            HeaderValue::from_str(value).map_err(|_| XhttpError::InvalidOption("header value"))?;
        value.set_sensitive(true);
        builder = builder.header(name.as_str(), value);
    }
    if body == BodyKind::Grpc {
        builder = builder.header("content-type", "application/grpc");
    }
    Ok(builder.body(())?)
}

/// h2 duplex stream.
struct H2 {
    _connection: H2Connection,
    /// Drains the stream-up upload response; aborted on drop.
    upload_drain: Option<tokio::task::JoinHandle<()>>,
    down: H2Down,
    down_buf: Bytes,
    down_offset: usize,
    down_eof: bool,
    up: H2Up,
}

/// Who owns the h2 connection behind a session.
// Held only for its `Drop`: one closes the connection, the other releases a
// pooled slot. Neither payload is ever read directly.
#[allow(dead_code)]
enum H2Connection {
    /// The session dialed it: dropping the session closes the connection.
    Owned(ConnectionGuard),
    /// The session runs on a pooled connection: dropping it only releases
    /// the slot, the connection stays for the next session.
    Pooled(SessionSlot),
}

impl Drop for H2 {
    fn drop(&mut self) {
        if let Some(task) = &self.upload_drain {
            task.abort();
        }
    }
}

impl AsyncRead for H2 {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        // Reap finished packet-up POST responses while the caller waits for
        // the download, so upload errors surface and shutdown does not wait.
        // The h2 send side stores one waker per response future: this drain
        // runs under the parked writer's waker, never the reader's, or the
        // writer would lose its registration and never wake (T322 W4).
        if let H2Up::Packet(packet) = &mut this.up
            && packet.has_write_work()
        {
            let writer = packet.write_waker.poll_waker(cx);
            let mut drain_cx = Context::from_waker(&writer);
            if let Poll::Ready(Ok(())) = packet.poll_drain(&mut drain_cx) {
                // The drain finished under the writer's waker: its
                // registration is gone, wake it so it can continue.
                packet.write_waker.wake();
            }
        }
        // Resolve the download response head that was left in flight at
        // connect time (known mode): the first read waits for it, not the
        // connect.
        let resolved = match &mut this.down {
            H2Down::Pending(response) => match response.as_mut().poll(cx) {
                Poll::Ready(Ok(response)) => Some(Ok(response)),
                Poll::Ready(Err(error)) => Some(Err(error)),
                Poll::Pending => return Poll::Pending,
            },
            H2Down::Ready(_) | H2Down::Failed => None,
        };
        match resolved {
            Some(Ok(response)) => {
                if response.status() != StatusCode::OK {
                    this.down = H2Down::Failed;
                    return Poll::Ready(Err(io::Error::other(XhttpError::Status(
                        response.status().as_u16(),
                    ))));
                }
                this.down = H2Down::Ready(response.into_body());
            }
            Some(Err(error)) => {
                this.down = H2Down::Failed;
                return Poll::Ready(Err(io::Error::other(error)));
            }
            None => {}
        }
        let down = match &mut this.down {
            H2Down::Ready(down) => down,
            H2Down::Failed => return Poll::Ready(Ok(())),
            H2Down::Pending(_) => unreachable!("the download response head was resolved above"),
        };
        loop {
            if this.down_offset < this.down_buf.len() {
                let take = (this.down_buf.len() - this.down_offset).min(buf.remaining());
                buf.put_slice(&this.down_buf[this.down_offset..this.down_offset + take]);
                this.down_offset += take;
                if this.down_offset == this.down_buf.len() {
                    this.down_buf = Bytes::new();
                    this.down_offset = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if this.down_eof {
                return Poll::Ready(Ok(()));
            }
            match Pin::new(&mut *down).poll_data(cx) {
                Poll::Ready(Some(Ok(data))) => {
                    let length = data.len();
                    if let Err(error) = down.flow_control().release_capacity(length) {
                        return Poll::Ready(Err(io::Error::other(error)));
                    }
                    this.down_buf = data;
                    this.down_offset = 0;
                }
                Poll::Ready(Some(Err(error))) => {
                    return Poll::Ready(Err(io::Error::other(error)));
                }
                Poll::Ready(None) => {
                    this.down_eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for H2 {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut self.up {
            H2Up::Stream { send, shutdown, .. } => poll_stream_write(send, shutdown, cx, buf),
            H2Up::Packet(packet) => packet.poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.up {
            H2Up::Stream { .. } => Poll::Ready(Ok(())),
            H2Up::Packet(packet) => {
                packet.write_waker.register(cx);
                packet.poll_drain(cx)
            }
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.up {
            H2Up::Stream { send, shutdown, .. } => {
                if *shutdown {
                    return Poll::Ready(Ok(()));
                }
                match send.send_data(Bytes::new(), true) {
                    Ok(()) => {
                        *shutdown = true;
                        Poll::Ready(Ok(()))
                    }
                    Err(error) => Poll::Ready(Err(io::Error::other(error))),
                }
            }
            H2Up::Packet(packet) => {
                packet.write_waker.register(cx);
                ready!(packet.poll_drain(cx))?;
                packet.shutdown = true;
                Poll::Ready(Ok(()))
            }
        }
    }
}

/// Writes into one streaming h2 upload.
fn poll_stream_write(
    send: &mut SendStream<Bytes>,
    shutdown: &mut bool,
    cx: &mut Context<'_>,
    buf: &[u8],
) -> Poll<io::Result<usize>> {
    if *shutdown {
        return Poll::Ready(Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "XHTTP stream is shut down",
        )));
    }
    if buf.is_empty() {
        return Poll::Ready(Ok(0));
    }
    let mut capacity = send.capacity();
    if capacity == 0 {
        send.reserve_capacity(buf.len());
        match send.poll_capacity(cx) {
            Poll::Ready(Some(Ok(granted))) => capacity = granted,
            Poll::Ready(Some(Err(error))) => {
                return Poll::Ready(Err(io::Error::other(error)));
            }
            Poll::Ready(None) => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "XHTTP upload stream closed",
                )));
            }
            Poll::Pending => return Poll::Pending,
        }
    }
    let take = capacity.min(buf.len());
    if let Err(error) = send.send_data(Bytes::copy_from_slice(&buf[..take]), false) {
        return Poll::Ready(Err(io::Error::other(error)));
    }
    Poll::Ready(Ok(take))
}

/// One packet-up POST whose body is still being handed to h2.
struct PacketSend {
    send: SendStream<Bytes>,
    data: Bytes,
    offset: usize,
    response: h2::client::ResponseFuture,
}

/// packet-up upload: every buffered slice becomes its own POST, with a bounded
/// number of requests in flight.
struct PacketUp {
    send_request: h2::client::SendRequest<Bytes>,
    /// `hMaxRequestTimes` budget of the pooled connection (one per POST);
    /// `None` for a session-owned connection.
    requests: Option<Arc<RequestBudget>>,
    base: Base,
    session: String,
    seq: u64,
    pending: VecDeque<h2::client::ResponseFuture>,
    current: Option<PacketSend>,
    buffer: BytesMut,
    /// Waker of the task waiting for write readiness (T322 W4).
    write_waker: WriteWaker,
    shutdown: bool,
}

impl PacketUp {
    /// `true` while the write side still has work the read path may push.
    fn has_write_work(&self) -> bool {
        !self.buffer.is_empty() || self.current.is_some() || !self.pending.is_empty()
    }

    fn poll_write(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        self.write_waker.register(cx);
        if self.shutdown {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "XHTTP stream is shut down",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.buffer.len() >= MAX_BUFFER {
            ready!(self.poll_drain(cx))?;
            if self.buffer.len() >= MAX_BUFFER {
                return Poll::Pending;
            }
        }
        let take = buf.len().min(MAX_BUFFER - self.buffer.len());
        self.buffer.extend_from_slice(&buf[..take]);
        match self.poll_drain(cx) {
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            // The data is buffered even when h2 cannot take it yet.
            Poll::Ready(Ok(())) | Poll::Pending => Poll::Ready(Ok(take)),
        }
    }

    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            // 1. Finish the POST currently being handed to h2. h2 buffers data
            // sent without reserved capacity and flushes it once the peer's
            // window allows; our own MAX_BUFFER bounds that buffering. Waiting
            // for capacity here would leave the POST stranded until the caller
            // polls the stream again.
            if let Some(post) = self.current.as_mut() {
                while post.offset < post.data.len() {
                    let remaining = post.data.len() - post.offset;
                    let chunk = post.data.slice(post.offset..post.offset + remaining);
                    if let Err(error) = post.send.send_data(chunk, false) {
                        return Poll::Ready(Err(io::Error::other(error)));
                    }
                    post.offset += remaining;
                }
                if let Some(mut post) = self.current.take() {
                    if let Err(error) = post.send.send_data(Bytes::new(), true) {
                        return Poll::Ready(Err(io::Error::other(error)));
                    }
                    self.pending.push_back(post.response);
                }
                continue;
            }

            // 2. Reap every finished response, not only the head: h2 streams
            // complete out of order.
            let mut reaped = false;
            let mut index = 0;
            while index < self.pending.len() {
                let completed = {
                    let response = &mut self.pending[index];
                    match Pin::new(response).poll(cx) {
                        Poll::Ready(Ok(response)) => Some(Ok(response.status())),
                        Poll::Ready(Err(error)) => Some(Err(error)),
                        Poll::Pending => None,
                    }
                };
                match completed {
                    Some(Ok(status)) => {
                        self.pending.remove(index);
                        if status != StatusCode::OK {
                            return Poll::Ready(Err(io::Error::other(format!(
                                "XHTTP upload rejected with HTTP {}",
                                status.as_u16()
                            ))));
                        }
                        reaped = true;
                    }
                    Some(Err(error)) => return Poll::Ready(Err(io::Error::other(error))),
                    None => index += 1,
                }
            }

            // 3. Start the next POST from the buffer.
            if self.pending.len() < MAX_INFLIGHT && !self.buffer.is_empty() {
                let length = self.buffer.len().min(self.base.max_packet());
                let data = self.buffer.split_to(length).freeze();
                let suffix = format!("{}/{}", self.session, self.seq);
                self.seq += 1;
                let uplink = self.base.uplink_data(data).map_err(io::Error::other)?;
                let method = self.base.extra.uplink_http_method.name();
                let method = Method::from_bytes(method.as_bytes())
                    .map_err(|_| io::Error::other("invalid XHTTP uplink method"))?;
                let mut headers = uplink.headers;
                if !uplink.cookies.is_empty() {
                    headers.push(("cookie".to_string(), uplink.cookies.join("; ")));
                }
                let request = request_h2_with(
                    &self.base,
                    method,
                    &suffix,
                    BodyKind::None,
                    &headers,
                    &uplink.query,
                )
                .map_err(io::Error::other)?;
                let (response, send) = self
                    .send_request
                    .send_request(request, uplink.body.is_none())
                    .map_err(io::Error::other)?;
                if let Some(requests) = &self.requests {
                    requests.take(1);
                }
                match uplink.body {
                    Some(body) => {
                        self.current = Some(PacketSend {
                            send,
                            data: body,
                            offset: 0,
                            response,
                        });
                    }
                    // No body: the stream is already closed and only the
                    // response remains to be reaped.
                    None => self.pending.push_back(response),
                }
                continue;
            }

            if self.buffer.is_empty() {
                if self.pending.is_empty() {
                    return Poll::Ready(Ok(()));
                }
                // All data is with h2; the in-flight responses are checked
                // (and their wakers registered) above.
                return Poll::Pending;
            }
            if reaped {
                continue;
            }
            // The in-flight cap is reached; the poll above registered the
            // waker on the oldest response.
            return Poll::Pending;
        }
    }
}

// --- HTTP/1.1 ---------------------------------------------------------------

async fn connect_h1<S>(
    stream: S,
    options: &HttpOptions,
    base: Base,
    dialer: Option<Arc<dyn Dialer>>,
    pool: Option<H1Pool>,
) -> Result<XhttpStream, XhttpError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    match options.mode {
        XhttpMode::Auto => connect_h1_auto(stream, &base, dialer, pool).await,
        XhttpMode::StreamOne => connect_h1_stream_one(stream, &base, false, pool).await,
        XhttpMode::StreamUp => {
            let dialer = dialer.ok_or(XhttpError::UnsupportedH1("stream-up"))?;
            connect_h1_stream_up(stream, &base, dialer, false, pool, false).await
        }
        XhttpMode::PacketUp => {
            let dialer = dialer.ok_or(XhttpError::UnsupportedH1("packet-up"))?;
            connect_h1_packet_up(stream, &base, dialer, pool, None, false).await
        }
    }
}

/// Opens a session on connections taken from the pool.
///
/// `down` is the pooled download (or stream-one) connection, `up` an
/// optional pooled packet-up upload connection; anything missing is dialed
/// through `dialer`. A pooled download connection has its response head
/// verified before the session is handed out: servers that serve only one
/// download request per connection (Xray's splithttp handler) reject the
/// reused GET, which bans download reuse for the key — the caller then
/// retries once on freshly dialed connections.
pub(crate) async fn connect_h1_pooled(
    options: &HttpOptions,
    base: Base,
    down: Option<BoxedStream>,
    up: Option<BoxedStream>,
    dialer: Arc<dyn Dialer>,
    pool: H1Pool,
) -> Result<XhttpStream, XhttpError> {
    let missing = || io::Error::other("pooled HTTP/1.1 connection is missing");
    match resolved_mode(options, &base) {
        Some(XhttpMode::StreamOne) => {
            let down = down.ok_or_else(missing)?;
            connect_h1_stream_one(down, &base, false, Some(pool)).await
        }
        Some(XhttpMode::StreamUp) => {
            let down = down.ok_or_else(missing)?;
            connect_h1_stream_up(down, &base, dialer, false, Some(pool), true).await
        }
        Some(XhttpMode::PacketUp) => {
            let (down, verify) = match down {
                Some(down) => (down, true),
                None => (dialer.dial().await?, false),
            };
            connect_h1_packet_up(down, &base, dialer, Some(pool), up, verify).await
        }
        Some(XhttpMode::Auto) | None => {
            Err(io::Error::other("no resolved XHTTP mode for a pooled session").into())
        }
    }
}

/// `auto` over HTTP/1.1: stream-one first (it needs one connection), then the
/// modes that need a second one for the upload. A mode that already worked for
/// this server is reused without probing.
async fn connect_h1_auto<S>(
    stream: S,
    base: &Base,
    dialer: Option<Arc<dyn Dialer>>,
    pool: Option<H1Pool>,
) -> Result<XhttpStream, XhttpError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    match cached_mode(base) {
        Some(XhttpMode::StreamOne) => {
            return connect_h1_stream_one(stream, base, false, pool).await;
        }
        Some(XhttpMode::StreamUp) => {
            let dialer = dialer.ok_or(XhttpError::UnsupportedH1("stream-up"))?;
            return connect_h1_stream_up(stream, base, dialer, false, pool, false).await;
        }
        Some(XhttpMode::PacketUp) => {
            let dialer = dialer.ok_or(XhttpError::UnsupportedH1("packet-up"))?;
            return connect_h1_packet_up(stream, base, dialer, pool, None, false).await;
        }
        Some(XhttpMode::Auto) | None => {}
    }
    match connect_h1_stream_one(stream, base, true, pool.clone()).await {
        Ok(stream) => {
            remember_mode(base, XhttpMode::StreamOne);
            Ok(stream)
        }
        Err(error) if is_mode_rejection(&error) => {
            let Some(dialer) = dialer else {
                return Err(error);
            };
            let down = dialer.dial().await?;
            match connect_h1_stream_up(down, base, dialer.clone(), true, pool.clone(), false).await
            {
                Ok(stream) => {
                    remember_mode(base, XhttpMode::StreamUp);
                    Ok(stream)
                }
                Err(error) if is_mode_rejection(&error) => {
                    let down = dialer.dial().await?;
                    let stream =
                        connect_h1_packet_up(down, base, dialer, pool, None, false).await?;
                    remember_mode(base, XhttpMode::PacketUp);
                    Ok(stream)
                }
                Err(error) => Err(error),
            }
        }
        Err(error) => Err(error),
    }
}

/// One HTTP/1.1 request head, with the padding `Referer` Xray servers require.
///
/// `keep_alive = false` sends `Connection: close`, mirroring Xray's h1
/// client (its transport disables keep-alive): Go's HTTP/1 server, which
/// backs Xray's splithttp handler, only starts writing a response (and, for
/// stream-up, only forwards the upload) while the request body is still
/// open when the connection will not be reused. On a reusable connection
/// it drains the unread body first, so a streaming POST (stream-one,
/// stream-up upload) would deadlock an interactive exchange — verified
/// against Xray 26.10.31 (no response head and no forwarded payload while
/// the upload body stayed open). Those requests therefore keep
/// `Connection: close` and their connections are pooled only if a server
/// ignores it.
///
/// Requests with no open-ended body declare keep-alive instead: download
/// GETs (body empty) and packet-up POSTs (finite `Content-Length` body).
/// Their connections can return to the pool at a clean boundary.
fn h1_head(
    base: &Base,
    method: &str,
    suffix: &str,
    headers: &[(&str, &str)],
    keep_alive: bool,
) -> Result<String, XhttpError> {
    let connection = if keep_alive {
        ""
    } else {
        "Connection: close\r\n"
    };
    let meta = base.request_meta(suffix)?;
    let mut head = format!(
        "{method} {path} HTTP/1.1\r\n\
         Host: {host}\r\n\
         {connection}\
         User-Agent: {user_agent}\r\n\
         Accept: */*\r\n",
        path = meta.path,
        host = base.host,
        user_agent = USER_AGENT,
    );
    for (name, value) in &meta.headers {
        head.push_str(name);
        head.push_str(": ");
        head.push_str(value);
        head.push_str("\r\n");
    }
    for (name, value) in headers {
        head.push_str(name);
        head.push_str(": ");
        head.push_str(value);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    Ok(head)
}

/// How an HTTP/1.1 message body is delimited (RFC 9112 §6).
enum H1Body {
    Chunked(ChunkedDecoder),
    /// Exactly this many bytes remain (`Content-Length`).
    Length(u64),
    /// Until the server closes the connection.
    UntilEof,
}

fn h1_body(head: &HttpHead) -> Result<H1Body, &'static str> {
    if head.header_has_token("transfer-encoding", "chunked") {
        Ok(H1Body::Chunked(ChunkedDecoder::default()))
    } else if let Some(length) = head.header("content-length") {
        length
            .parse::<u64>()
            .map(H1Body::Length)
            .map_err(|_| "invalid Content-Length")
    } else {
        Ok(H1Body::UntilEof)
    }
}

fn ban_download(pool: &Option<H1Pool>, base: &Base) {
    if let Some(pool) = pool {
        pool.ban_download(base.pool_key());
    }
}

/// Reads and checks the download response head of a pooled connection
/// before the session is handed out.
///
/// Some servers serve exactly one download request per connection and
/// answer a reused GET with 400 (Xray's splithttp handler does). Pool
/// return cannot see that from framing alone — the first exchange ended
/// perfectly — so reuse is verified here: any failure bans download reuse
/// for the key and the caller retries on a fresh connection. A working
/// server answers a GET head within one RTT, before any upload exists.
async fn verify_h1_download_head<S>(
    down: &mut S,
    base: &Base,
    pool: &Option<H1Pool>,
) -> Result<(H1Body, BytesMut, bool), XhttpError>
where
    S: AsyncRead + Unpin,
{
    let result =
        tokio::time::timeout(AUTO_PROBE_TIMEOUT, read_http_head(down, MAX_HTTP_HEAD)).await;
    let (head, leftover) = match result {
        Ok(Ok(parts)) => parts,
        Ok(Err(error)) => {
            ban_download(pool, base);
            return Err(XhttpError::from(error));
        }
        Err(_) => {
            ban_download(pool, base);
            return Err(XhttpError::Timeout);
        }
    };
    if head.status != 200 {
        ban_download(pool, base);
        return Err(XhttpError::Status(head.status));
    }
    let resp_close = head.header_has_token("connection", "close");
    match h1_body(&head) {
        Ok(body) => Ok((body, leftover, resp_close)),
        Err(error) => {
            ban_download(pool, base);
            Err(XhttpError::BadResponse(error))
        }
    }
}

/// stream-one: a chunked POST whose response body is the downlink. One
/// connection carries both directions.
async fn connect_h1_stream_one<S>(
    mut stream: S,
    base: &Base,
    probe: bool,
    pool: Option<H1Pool>,
) -> Result<XhttpStream, XhttpError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    // A streaming POST declares `Connection: close` (see `h1_head`); the
    // connection is pooled only if the server kept it alive anyway.
    let head = h1_head(
        base,
        "POST",
        "",
        &[
            ("Content-Type", "application/grpc"),
            ("Transfer-Encoding", "chunked"),
        ],
        false,
    )?;
    stream.write_all(head.as_bytes()).await?;
    stream.flush().await?;
    // A probe must see the status to decide the mode; a known mode returns
    // once the request is on the wire and parses the head on the first read.
    let down = if probe {
        let (response, leftover) = read_http_head(&mut stream, MAX_HTTP_HEAD).await?;
        if response.status != 200 {
            return Err(XhttpError::Status(response.status));
        }
        let resp_close = response.header_has_token("connection", "close");
        let body = h1_body(&response).map_err(XhttpError::BadResponse)?;
        H1Reader::new(Box::new(stream), body, leftover, resp_close)
    } else {
        H1Reader::new_pending(Box::new(stream))
    };
    Ok(XhttpStream {
        inner: Inner::H1(Box::new(H1 {
            down,
            up: H1Up::StreamOne {
                request_done: false,
            },
            write_buf: BytesMut::new(),
            write_waker: WriteWaker::default(),
            shutdown: false,
            pool,
            pool_key: base.pool_key().to_string(),
        })),
    })
}

/// stream-up: the download GET on the given connection, the streaming upload
/// POST on a second one. Both requests are written before either response is
/// awaited; on the hot path neither head is awaited at all.
async fn connect_h1_stream_up<S>(
    mut down: S,
    base: &Base,
    dialer: Arc<dyn Dialer>,
    probe: bool,
    pool: Option<H1Pool>,
    verify_down: bool,
) -> Result<XhttpStream, XhttpError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let session = session_id()?;
    // The GET has no body, so it declares keep-alive (see `h1_head`) and
    // its connection may return to the pool; the upload POST below does not.
    let head = h1_head(base, "GET", &session, &[], true)?;
    down.write_all(head.as_bytes()).await?;
    down.flush().await?;
    // A pooled download connection is verified before anything else is
    // dialed or sent on it; a rejection bans the key and fails the attempt
    // before the caller retries on a fresh connection.
    let verified = if verify_down && !probe {
        Some(verify_h1_download_head(&mut down, base, &pool).await?)
    } else {
        None
    };
    // Dial the upload connection while the download request is in flight.
    let mut up = dialer.dial().await?;
    let head = h1_head(
        base,
        "POST",
        &session,
        &[
            ("Content-Type", "application/grpc"),
            ("Transfer-Encoding", "chunked"),
        ],
        false,
    )?;
    up.write_all(head.as_bytes()).await?;
    up.flush().await?;
    if probe {
        let (down_head, up_head) = tokio::try_join!(
            read_http_head(&mut down, MAX_HTTP_HEAD),
            read_http_head(&mut up, MAX_HTTP_HEAD)
        )?;
        if down_head.0.status != 200 {
            return Err(XhttpError::Status(down_head.0.status));
        }
        if up_head.0.status != 200 {
            return Err(XhttpError::Status(up_head.0.status));
        }
        let resp_close = down_head.0.header_has_token("connection", "close");
        let down_body = h1_body(&down_head.0).map_err(XhttpError::BadResponse)?;
        let up_body = h1_body(&up_head.0).map_err(XhttpError::BadResponse)?;
        let (read_half, write_half) = tokio::io::split(up);
        let drain = tokio::spawn(drain_h1_body(read_half, up_body, up_head.1));
        return Ok(XhttpStream {
            inner: Inner::H1(Box::new(H1 {
                down: H1Reader::new(Box::new(down), down_body, down_head.1, resp_close),
                up: H1Up::StreamUp {
                    stream: write_half,
                    drain,
                },
                write_buf: BytesMut::new(),
                write_waker: WriteWaker::default(),
                shutdown: false,
                pool,
                pool_key: base.pool_key().to_string(),
            })),
        });
    }
    // The upload response (head and padding) is read by a background task,
    // exactly like Xray's upload-only stream: the first request never waits
    // for it.
    let (mut read_half, write_half) = tokio::io::split(up);
    let drain = tokio::spawn(async move {
        match read_http_head(&mut read_half, MAX_HTTP_HEAD).await {
            Ok((head, leftover)) if head.status == 200 => {
                if let Ok(body) = h1_body(&head) {
                    drain_h1_body(read_half, body, leftover).await;
                }
            }
            Ok((head, _)) => log::debug!("XHTTP upload answered HTTP {}", head.status),
            Err(error) => log::debug!("XHTTP upload response failed: {error}"),
        }
    });
    let down = match verified {
        Some((body, leftover, resp_close)) => {
            H1Reader::new(Box::new(down), body, leftover, resp_close)
        }
        None => H1Reader::new_pending(Box::new(down)),
    };
    Ok(XhttpStream {
        inner: Inner::H1(Box::new(H1 {
            down,
            up: H1Up::StreamUp {
                stream: write_half,
                drain,
            },
            write_buf: BytesMut::new(),
            write_waker: WriteWaker::default(),
            shutdown: false,
            pool,
            pool_key: base.pool_key().to_string(),
        })),
    })
}

/// packet-up: the download GET on the given connection, one reused upload
/// connection for sequential POSTs.
async fn connect_h1_packet_up<S>(
    mut down: S,
    base: &Base,
    dialer: Arc<dyn Dialer>,
    pool: Option<H1Pool>,
    up_pooled: Option<BoxedStream>,
    verify_down: bool,
) -> Result<XhttpStream, XhttpError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let session = session_id()?;
    // The GET declares keep-alive (see `h1_head`); packet POSTs below have
    // finite bodies and already reuse their connection the same way.
    let head = h1_head(base, "GET", &session, &[], true)?;
    down.write_all(head.as_bytes()).await?;
    down.flush().await?;
    let verified = if verify_down {
        match verify_h1_download_head(&mut down, base, &pool).await {
            Ok(verified) => Some(verified),
            Err(error) => {
                // The pooled download was rejected (and the key banned by
                // the verification); hand the pooled upload connection
                // back instead of dropping it with the failed attempt.
                if let (Some(up), Some(pool)) = (up_pooled, &pool) {
                    pool.put(base.pool_key(), up, false);
                }
                return Err(error);
            }
        }
    } else {
        None
    };
    let up = match up_pooled {
        Some(up) => up,
        None => dialer.dial().await?,
    };
    Ok(XhttpStream {
        inner: Inner::H1(Box::new(H1 {
            // The GET head is parsed on the first read; Xray does not wait for
            // it before handing the connection to VLESS either. Only a pooled
            // connection has it verified (and consumed) up front.
            down: match verified {
                Some((body, leftover, resp_close)) => {
                    H1Reader::new(Box::new(down), body, leftover, resp_close)
                }
                None => H1Reader::new_pending(Box::new(down)),
            },
            up: H1Up::PacketUp(Box::new(H1PacketUp {
                stream: Some(up),
                base: base.clone(),
                session,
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
            pool,
            pool_key: base.pool_key().to_string(),
        })),
    })
}

/// Reads one HTTP/1.1 response body and owns its connection.
struct H1Reader {
    stream: BoxedStream,
    /// The response head has not been parsed yet: the request is on the wire
    /// and the head is read on the first poll (Xray's hot path).
    head_pending: bool,
    /// Bytes of the pending response head read so far.
    head_buf: BytesMut,
    body: H1Body,
    /// Wire bytes not decoded yet (chunked mode) or the raw body.
    read_buf: BytesMut,
    decoded: BytesMut,
    decoded_offset: usize,
    /// The response head carried `Connection: close`: the server will
    /// close this connection after the body, so it must not be pooled.
    resp_close: bool,
    /// A read failed (bad status, malformed framing, I/O error): the
    /// connection is not at a reusable boundary either.
    errored: bool,
}

impl H1Reader {
    fn new(stream: BoxedStream, body: H1Body, leftover: BytesMut, resp_close: bool) -> Self {
        Self {
            stream,
            head_pending: false,
            head_buf: BytesMut::new(),
            body,
            read_buf: leftover,
            decoded: BytesMut::new(),
            decoded_offset: 0,
            resp_close,
            errored: false,
        }
    }

    /// A reader whose response head is still in flight.
    fn new_pending(stream: BoxedStream) -> Self {
        Self {
            stream,
            head_pending: true,
            head_buf: BytesMut::new(),
            body: H1Body::UntilEof,
            read_buf: BytesMut::new(),
            decoded: BytesMut::new(),
            decoded_offset: 0,
            resp_close: false,
            errored: false,
        }
    }

    /// Whether the response ended at a clean boundary a pooled connection
    /// may be reused from: framing fully consumed (chunked terminator or
    /// exact length), nothing left over, no close promised, no error.
    /// An `UntilEof` body is never clean — the server closed to end it.
    fn is_clean_finished(&self) -> bool {
        !self.errored
            && !self.head_pending
            && !self.resp_close
            && self.read_buf.is_empty()
            && self.head_buf.is_empty()
            && self.decoded_offset >= self.decoded.len()
            && match &self.body {
                H1Body::Chunked(chunked) => chunked.done(),
                H1Body::Length(0) => true,
                _ => false,
            }
    }

    /// Best-effort non-blocking drain at drop time: bytes already received
    /// (including the terminating chunk) are consumed so the connection
    /// can be judged clean without waiting for the network.
    fn try_drain_finished(&mut self) {
        if self.errored || self.resp_close {
            return;
        }
        let waker = std::task::Waker::noop();
        let mut cx = Context::from_waker(waker);
        let mut scratch = [0u8; 8192];
        for _ in 0..64 {
            if self.is_clean_finished() {
                return;
            }
            let mut buf = ReadBuf::new(&mut scratch);
            match self.poll_read_body(&mut cx, &mut buf) {
                Poll::Ready(Ok(())) => {
                    if buf.filled().is_empty() {
                        return;
                    }
                }
                Poll::Ready(Err(_)) | Poll::Pending => return,
            }
        }
    }

    fn poll_read_body(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let result = self.poll_read_body_inner(cx, buf);
        if matches!(result, Poll::Ready(Err(_))) {
            self.errored = true;
        }
        result
    }

    fn poll_read_body_inner(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        while self.head_pending {
            match take_http_head(&mut self.head_buf) {
                Ok(Some(head)) => {
                    if head.status != 200 {
                        // Terminal: later reads see an empty body instead of
                        // re-parsing the rest of the connection as a head.
                        self.head_pending = false;
                        self.body = H1Body::Length(0);
                        return Poll::Ready(Err(io::Error::other(format!(
                            "XHTTP server answered HTTP {}",
                            head.status
                        ))));
                    }
                    self.resp_close = head.header_has_token("connection", "close");
                    self.body = match h1_body(&head) {
                        Ok(body) => body,
                        Err(error) => {
                            self.head_pending = false;
                            self.body = H1Body::Length(0);
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                error,
                            )));
                        }
                    };
                    self.read_buf = std::mem::take(&mut self.head_buf);
                    self.head_pending = false;
                }
                Ok(None) => {
                    if self.head_buf.len() >= MAX_HTTP_HEAD {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "HTTP response head is too large",
                        )));
                    }
                    match poll_read_buf(&mut self.stream, &mut self.head_buf, cx) {
                        Poll::Ready(Ok(0)) => {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "connection closed during HTTP handshake",
                            )));
                        }
                        Poll::Ready(Ok(_)) => {}
                        Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                        Poll::Pending => return Poll::Pending,
                    }
                }
                Err(error) => return Poll::Ready(Err(error)),
            }
        }
        loop {
            match &mut self.body {
                H1Body::Chunked(chunked) => {
                    if chunked.done() {
                        return Poll::Ready(Ok(()));
                    }
                    let delivered = chunked.decode_read(&mut self.read_buf, buf)?;
                    if delivered > 0 || chunked.done() {
                        return Poll::Ready(Ok(()));
                    }
                }
                H1Body::Length(remaining) => {
                    if *remaining == 0 {
                        return Poll::Ready(Ok(()));
                    }
                    if !self.read_buf.is_empty() {
                        let take = self
                            .read_buf
                            .len()
                            .min(buf.remaining())
                            .min(usize::try_from(*remaining).unwrap_or(usize::MAX));
                        buf.put_slice(&self.read_buf[..take]);
                        self.read_buf.advance(take);
                        *remaining -= take as u64;
                        return Poll::Ready(Ok(()));
                    }
                }
                H1Body::UntilEof => {
                    if !self.read_buf.is_empty() {
                        let take = self.read_buf.len().min(buf.remaining());
                        buf.put_slice(&self.read_buf[..take]);
                        self.read_buf.advance(take);
                        return Poll::Ready(Ok(()));
                    }
                    return Pin::new(&mut self.stream).poll_read(cx, buf);
                }
            }
            // Need more wire bytes: read straight into the buffer.
            match poll_read_buf(&mut self.stream, &mut self.read_buf, cx) {
                Poll::Ready(Ok(0)) => {
                    return match &self.body {
                        H1Body::Length(remaining) if *remaining == 0 => Poll::Ready(Ok(())),
                        H1Body::Chunked(chunked) if chunked.done() => Poll::Ready(Ok(())),
                        _ => Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "XHTTP response ended mid-body",
                        ))),
                    };
                }
                Poll::Ready(Ok(_)) => {}
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

/// Reads and discards an HTTP/1.1 body until it ends.
async fn drain_h1_body<R>(mut reader: R, body: H1Body, mut wire: BytesMut)
where
    R: AsyncRead + Unpin,
{
    enum Mode {
        Chunked(ChunkedDecoder),
        Length(u64),
        UntilEof,
    }
    let mut mode = match body {
        H1Body::Chunked(decoder) => Mode::Chunked(decoder),
        H1Body::Length(length) => Mode::Length(length),
        H1Body::UntilEof => Mode::UntilEof,
    };
    let mut decoded = BytesMut::new();
    loop {
        match &mut mode {
            Mode::Chunked(chunked) => {
                if chunked.done() {
                    return;
                }
                if chunked.decode(&mut wire, &mut decoded).is_err() {
                    return;
                }
                decoded.clear();
                if chunked.done() {
                    return;
                }
            }
            Mode::Length(remaining) => {
                if *remaining == 0 {
                    return;
                }
                if !wire.is_empty() {
                    let take = wire
                        .len()
                        .min(usize::try_from(*remaining).unwrap_or(usize::MAX));
                    wire.advance(take);
                    *remaining -= take as u64;
                    continue;
                }
            }
            Mode::UntilEof => wire.clear(),
        }
        match reader.read_buf(&mut wire).await {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
    }
}

/// Writes buffered bytes into an upload sink.
fn write_buf_to<W>(
    write_buf: &mut BytesMut,
    target: &mut W,
    cx: &mut Context<'_>,
) -> Poll<io::Result<()>>
where
    W: AsyncWrite + Unpin + ?Sized,
{
    while !write_buf.is_empty() {
        match Pin::new(&mut *target).poll_write(cx, write_buf) {
            Poll::Ready(Ok(0)) => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "XHTTP upload closed",
                )));
            }
            Poll::Ready(Ok(written)) => write_buf.advance(written),
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Pending => return Poll::Pending,
        }
    }
    Poll::Ready(Ok(()))
}

/// HTTP/1.1 XHTTP stream: a download body plus an upload sink.
struct H1 {
    /// Download side (the only connection in stream-one).
    down: H1Reader,
    up: H1Up,
    /// Chunked upload bytes not written yet (stream-one and stream-up).
    write_buf: BytesMut,
    /// Waker of the task waiting for write readiness (T367, T322 invariant).
    write_waker: WriteWaker,
    shutdown: bool,
    /// Pool finished connections return to, if this session is pooled.
    pool: Option<H1Pool>,
    pool_key: String,
}

enum H1Up {
    /// stream-one: the upload shares the download connection.
    StreamOne { request_done: bool },
    /// stream-up: chunked upload on its own connection, response drained.
    StreamUp {
        stream: tokio::io::WriteHalf<BoxedStream>,
        drain: tokio::task::JoinHandle<()>,
    },
    /// packet-up: separate POSTs on one upload connection.
    PacketUp(Box<H1PacketUp>),
}

impl Drop for H1 {
    fn drop(&mut self) {
        if let H1Up::StreamUp { drain, .. } = &self.up {
            drain.abort();
        }
        let Some(pool) = &self.pool else {
            return;
        };
        // Packet-up upload connection: back to the pool only when no POST
        // is buffered or in flight and its last response ended cleanly.
        // (Stream-up's upload declares `Connection: close`, writes into a
        // split half whose read side a drain task owns, and is half-closed
        // on shutdown — it is never pooled.)
        if let H1Up::PacketUp(packet) = &mut self.up {
            packet.try_finish_at_drop();
            if packet.is_poolable()
                && let Some(stream) = packet.stream.take()
            {
                pool.put(&self.pool_key, stream, false);
            }
        }
        // Stream-one shares the download connection: the request body must
        // have been terminated, or the server would read the next request
        // as leftover upload body. Other modes' GETs have no body.
        let request_done = match &self.up {
            H1Up::StreamOne { request_done } => *request_done,
            _ => true,
        };
        if !request_done {
            return;
        }
        self.down.try_drain_finished();
        if self.down.is_clean_finished() {
            let stream = std::mem::replace(&mut self.down.stream, dummy_stream());
            pool.put(&self.pool_key, stream, true);
        }
    }
}

impl H1 {
    /// `true` while the write side still has work the read path may push.
    fn has_write_work(&self) -> bool {
        match &self.up {
            H1Up::StreamOne { .. } | H1Up::StreamUp { .. } => !self.write_buf.is_empty(),
            H1Up::PacketUp(packet) => packet.has_write_work(),
        }
    }

    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.up {
            H1Up::StreamOne { .. } => write_buf_to(&mut self.write_buf, &mut self.down.stream, cx),
            H1Up::StreamUp { stream, .. } => write_buf_to(&mut self.write_buf, stream, cx),
            H1Up::PacketUp(packet) => packet.poll_drain(cx),
        }
    }
}

impl AsyncRead for H1 {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        // Keep the upload moving while the caller waits for the download:
        // otherwise a peer that answers only after consuming our bytes would
        // deadlock on a full write buffer, and buffered packet-up POSTs would
        // never be written.
        //
        // The inner stream has one waker slot per direction: this drain runs
        // under the parked writer's waker, never the reader's, or a writer
        // parked on the upload connection would lose its registration and
        // never wake under `tokio::io::split` (T367, same invariant as T322).
        if this.has_write_work() {
            let writer = this.write_waker.poll_waker(cx);
            let mut drain_cx = Context::from_waker(&writer);
            if !matches!(this.poll_drain(&mut drain_cx), Poll::Pending) {
                // The drain completed (or failed) under the writer's waker:
                // its inner registration is gone, wake it to continue.
                this.write_waker.wake();
            }
        }
        this.down.poll_read_body(cx, buf)
    }
}

impl AsyncWrite for H1 {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        this.write_waker.register(cx);
        if this.shutdown {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "XHTTP stream is shut down",
            )));
        }
        if let H1Up::PacketUp(packet) = &mut this.up {
            return packet.poll_write(cx, buf);
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        ready!(this.poll_drain(cx))?;
        encode_chunk(&mut this.write_buf, buf);
        // A Pending drain is fine: the frame is buffered and flushed later.
        let _ = this.poll_drain(cx);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.write_waker.register(cx);
        self.poll_drain(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        this.write_waker.register(cx);
        if this.shutdown {
            return Poll::Ready(Ok(()));
        }
        match &mut this.up {
            H1Up::StreamOne { request_done } => {
                ready!(write_buf_to(&mut this.write_buf, &mut this.down.stream, cx))?;
                if !*request_done {
                    // The last chunk ends the request; the response keeps
                    // streaming, so the connection itself stays open.
                    this.write_buf.extend_from_slice(b"0\r\n\r\n");
                    *request_done = true;
                }
                ready!(write_buf_to(&mut this.write_buf, &mut this.down.stream, cx))?;
            }
            H1Up::StreamUp { stream, .. } => {
                ready!(write_buf_to(&mut this.write_buf, stream, cx))?;
                this.write_buf.extend_from_slice(b"0\r\n\r\n");
                ready!(write_buf_to(&mut this.write_buf, stream, cx))?;
                // The server's upload handler ends with the request body.
                ready!(Pin::new(stream).poll_shutdown(cx))?;
            }
            H1Up::PacketUp(packet) => {
                packet.shutdown = true;
                ready!(packet.poll_drain(cx))?;
            }
        }
        this.shutdown = true;
        Poll::Ready(Ok(()))
    }
}

/// packet-up upload over HTTP/1.1: one POST at a time on a dedicated
/// connection, each with a `Content-Length` body, waiting for its 200 before
/// the next (the server's upload queue is bounded, so eager pipelining would
/// not add throughput and would hide errors).
struct H1PacketUp {
    /// The upload connection; `None` only while a response reader owns it.
    stream: Option<BoxedStream>,
    base: Base,
    session: String,
    seq: u64,
    /// Payload bytes waiting to become POSTs.
    buffer: BytesMut,
    state: PacketState,
    shutdown: bool,
    /// The last POST response ended at a framing boundary (not EOF):
    /// the connection may return to the pool once idle.
    last_resp_clean: bool,
    /// The last POST response carried `Connection: close`.
    last_resp_close: bool,
}

enum PacketState {
    Idle,
    Writing { request: BytesMut, offset: usize },
    Reading(H1ResponseReader),
}

impl H1PacketUp {
    /// `true` while the write side still has work the read path may push.
    fn has_write_work(&self) -> bool {
        !self.buffer.is_empty() || !matches!(self.state, PacketState::Idle)
    }

    /// Best-effort non-blocking finish at drop time (see `H1Reader`).
    /// `poll_drain` loops internally until it would block, so one call
    /// with a noop waker is the whole attempt.
    fn try_finish_at_drop(&mut self) {
        let waker = std::task::Waker::noop();
        let mut cx = Context::from_waker(waker);
        if matches!(self.poll_drain(&mut cx), Poll::Ready(Err(_))) {
            self.last_resp_clean = false;
        }
    }

    fn is_poolable(&self) -> bool {
        self.last_resp_clean
            && !self.last_resp_close
            && self.buffer.is_empty()
            && matches!(self.state, PacketState::Idle)
            && self.stream.is_some()
    }

    fn poll_write(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if self.shutdown {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "XHTTP stream is shut down",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.buffer.len() >= MAX_BUFFER {
            ready!(self.poll_drain(cx))?;
            if self.buffer.len() >= MAX_BUFFER {
                return Poll::Pending;
            }
        }
        let take = buf.len().min(MAX_BUFFER - self.buffer.len());
        self.buffer.extend_from_slice(&buf[..take]);
        match self.poll_drain(cx) {
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            // The data is buffered even when the upload cannot take it yet.
            Poll::Ready(Ok(())) | Poll::Pending => Poll::Ready(Ok(take)),
        }
    }

    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            match std::mem::replace(&mut self.state, PacketState::Idle) {
                PacketState::Writing {
                    request,
                    mut offset,
                } => {
                    while offset < request.len() {
                        let Some(stream) = self.stream.as_mut() else {
                            return Poll::Ready(Err(io::Error::other(
                                "XHTTP upload connection is busy",
                            )));
                        };
                        match Pin::new(stream).poll_write(cx, &request[offset..]) {
                            Poll::Ready(Ok(0)) => {
                                self.state = PacketState::Writing { request, offset };
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::WriteZero,
                                    "XHTTP upload closed",
                                )));
                            }
                            Poll::Ready(Ok(written)) => offset += written,
                            Poll::Ready(Err(error)) => {
                                self.state = PacketState::Writing { request, offset };
                                return Poll::Ready(Err(error));
                            }
                            Poll::Pending => {
                                self.state = PacketState::Writing { request, offset };
                                return Poll::Pending;
                            }
                        }
                    }
                    let stream = self
                        .stream
                        .take()
                        .expect("upload connection is present while writing");
                    self.state = PacketState::Reading(H1ResponseReader::new(stream));
                }
                PacketState::Reading(mut reader) => match reader.poll(cx) {
                    Poll::Ready(Ok(())) => {
                        // The connection is good for the next POST.
                        self.last_resp_clean = reader.clean && reader.wire.is_empty();
                        self.last_resp_close = reader.resp_close;
                        self.stream = Some(reader.into_stream());
                        self.state = PacketState::Idle;
                    }
                    Poll::Ready(Err(error)) => {
                        self.last_resp_clean = false;
                        self.state = PacketState::Reading(reader);
                        return Poll::Ready(Err(error));
                    }
                    Poll::Pending => {
                        self.state = PacketState::Reading(reader);
                        return Poll::Pending;
                    }
                },
                PacketState::Idle => {
                    if !self.buffer.is_empty() {
                        let length = self.buffer.len().min(self.base.max_packet());
                        let data = self.buffer.split_to(length).freeze();
                        let request = packet_request(&self.base, &self.session, self.seq, &data)
                            .map_err(io::Error::other)?;
                        self.seq += 1;
                        self.state = PacketState::Writing { request, offset: 0 };
                        continue;
                    }
                    return Poll::Ready(Ok(()));
                }
            }
        }
    }
}

/// One serialized packet-up uplink request: head plus optional body.
///
/// With Xray's default placement the payload is the body of a POST. With
/// `uplinkDataPlacement` header/cookie/query it travels in request metadata
/// as base64 chunks and the body is empty; `uplinkHTTPMethod` decides the
/// method then (the sub2 profile uses GET).
fn packet_request(
    base: &Base,
    session: &str,
    seq: u64,
    data: &[u8],
) -> Result<BytesMut, XhttpError> {
    let mut meta = base.request_meta(&format!("{session}/{seq}"))?;
    let uplink = base.uplink_data(Bytes::copy_from_slice(data))?;
    for query in &uplink.query {
        meta.path
            .push(if meta.path.contains('?') { '&' } else { '?' });
        meta.path.push_str(query);
    }
    let body = uplink.body;
    let mut head = format!(
        "{method} {path} HTTP/1.1\r\n\
         Host: {host}\r\n",
        method = base.extra.uplink_http_method.name(),
        path = meta.path,
        host = base.host,
    );
    if let Some(body) = &body {
        head.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    for (name, value) in meta.headers.iter().chain(uplink.headers.iter()) {
        head.push_str(name);
        head.push_str(": ");
        head.push_str(value);
        head.push_str("\r\n");
    }
    if !uplink.cookies.is_empty() {
        head.push_str("Cookie: ");
        head.push_str(&uplink.cookies.join("; "));
        head.push_str("\r\n");
    }
    head.push_str(&format!("User-Agent: {USER_AGENT}\r\nAccept: */*\r\n\r\n"));
    let body = body.unwrap_or_default();
    let mut request = BytesMut::with_capacity(head.len() + body.len());
    request.extend_from_slice(head.as_bytes());
    request.extend_from_slice(&body);
    Ok(request)
}

/// Reads and discards one HTTP/1.1 response, then hands the connection back.
struct H1ResponseReader {
    stream: BoxedStream,
    head: BytesMut,
    body: Option<H1Body>,
    wire: BytesMut,
    decoded: BytesMut,
    /// The response head carried `Connection: close`.
    resp_close: bool,
    /// The body is delimited by framing (not EOF), so a completed discard
    /// leaves the connection at a reusable boundary.
    clean: bool,
}

impl H1ResponseReader {
    fn new(stream: BoxedStream) -> Self {
        Self {
            stream,
            head: BytesMut::new(),
            body: None,
            wire: BytesMut::new(),
            decoded: BytesMut::new(),
            resp_close: false,
            clean: false,
        }
    }

    fn into_stream(self) -> BoxedStream {
        self.stream
    }

    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            if let Some(body) = &mut self.body {
                ready!(poll_discard_body(
                    &mut self.stream,
                    body,
                    &mut self.wire,
                    &mut self.decoded,
                    cx
                ))?;
                return Poll::Ready(Ok(()));
            }
            match take_http_head(&mut self.head)? {
                Some(head) => {
                    if head.status != 200 {
                        return Poll::Ready(Err(io::Error::other(format!(
                            "XHTTP upload rejected with HTTP {}",
                            head.status
                        ))));
                    }
                    self.resp_close = head.header_has_token("connection", "close");
                    let body = h1_body(&head)
                        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
                    self.clean = !matches!(body, H1Body::UntilEof);
                    self.body = Some(body);
                    self.wire = std::mem::take(&mut self.head);
                }
                None => {
                    // The head is peer-controlled: without this bound a
                    // server that never sends CRLFCRLF grows `head` with
                    // every read (the same 16 KiB budget as every other
                    // HTTP head reader in this crate).
                    if self.head.len() >= MAX_HTTP_HEAD {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "HTTP response head is too large",
                        )));
                    }
                    match poll_read_buf(&mut self.stream, &mut self.head, cx) {
                        Poll::Ready(Ok(0)) => {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "XHTTP upload response ended before its head",
                            )));
                        }
                        Poll::Ready(Ok(_)) => {}
                        Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                        Poll::Pending => return Poll::Pending,
                    }
                }
            }
        }
    }
}

/// Consumes an HTTP/1.1 body without storing it.
fn poll_discard_body<R>(
    stream: &mut R,
    body: &mut H1Body,
    wire: &mut BytesMut,
    decoded: &mut BytesMut,
    cx: &mut Context<'_>,
) -> Poll<io::Result<()>>
where
    R: AsyncRead + Unpin,
{
    loop {
        match body {
            H1Body::Chunked(chunked) => {
                if chunked.done() {
                    return Poll::Ready(Ok(()));
                }
                chunked.decode(wire, decoded)?;
                decoded.clear();
                if chunked.done() {
                    return Poll::Ready(Ok(()));
                }
            }
            H1Body::Length(remaining) => {
                if *remaining == 0 {
                    return Poll::Ready(Ok(()));
                }
                if !wire.is_empty() {
                    let take = wire
                        .len()
                        .min(usize::try_from(*remaining).unwrap_or(usize::MAX));
                    wire.advance(take);
                    *remaining -= take as u64;
                    continue;
                }
            }
            H1Body::UntilEof => wire.clear(),
        }
        match poll_read_buf(stream, wire, cx) {
            Poll::Ready(Ok(0)) => {
                return match body {
                    H1Body::Length(remaining) if *remaining == 0 => Poll::Ready(Ok(())),
                    H1Body::Chunked(chunked) if chunked.done() => Poll::Ready(Ok(())),
                    H1Body::UntilEof => Poll::Ready(Ok(())),
                    _ => Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "XHTTP upload response ended mid-body",
                    ))),
                };
            }
            Poll::Ready(Ok(_)) => {}
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Pending => return Poll::Pending,
        }
    }
}

/// Decodes HTTP/1.1 chunked transfer encoding.
#[derive(Debug, Default)]
struct ChunkedDecoder {
    state: ChunkState,
}

#[derive(Debug, Default)]
enum ChunkState {
    #[default]
    Size,
    Data(usize),
    DataCrlf,
    Trailers,
    Done,
}

impl ChunkedDecoder {
    fn done(&self) -> bool {
        matches!(self.state, ChunkState::Done)
    }

    /// Consumes as much of `input` as possible, appending payload to `output`.
    fn decode(&mut self, input: &mut BytesMut, output: &mut BytesMut) -> io::Result<()> {
        loop {
            match self.state {
                ChunkState::Size => {
                    let Some(position) = find_line(input)? else {
                        return Ok(());
                    };
                    let line = &input[..position];
                    let size_part = line.split(|byte| *byte == b';').next().unwrap_or(line);
                    let size_text = std::str::from_utf8(size_part)
                        .map_err(|_| invalid("chunk size is not ASCII"))?
                        .trim();
                    let size = usize::from_str_radix(size_text, 16)
                        .map_err(|_| invalid("invalid chunk size"))?;
                    input.advance(position + 2);
                    self.state = if size == 0 {
                        ChunkState::Trailers
                    } else {
                        ChunkState::Data(size)
                    };
                }
                ChunkState::Data(remaining) => {
                    if remaining == 0 {
                        self.state = ChunkState::DataCrlf;
                        continue;
                    }
                    if input.is_empty() {
                        return Ok(());
                    }
                    let take = remaining.min(input.len());
                    let chunk = input.split_to(take);
                    output.extend_from_slice(&chunk);
                    self.state = ChunkState::Data(remaining - take);
                }
                ChunkState::DataCrlf => {
                    if input.len() < 2 {
                        return Ok(());
                    }
                    if &input[..2] != b"\r\n" {
                        return Err(invalid("chunk data does not end with CRLF"));
                    }
                    input.advance(2);
                    self.state = ChunkState::Size;
                }
                ChunkState::Trailers => loop {
                    let Some(position) = find_line(input)? else {
                        return Ok(());
                    };
                    let empty = position == 0;
                    input.advance(position + 2);
                    if empty {
                        self.state = ChunkState::Done;
                        return Ok(());
                    }
                },
                ChunkState::Done => return Ok(()),
            }
        }
    }

    /// Like [`Self::decode`] but payload bytes go straight into the caller's
    /// buffer: no intermediate decode buffer and no second copy. Returns the
    /// number of payload bytes written to `buf`.
    fn decode_read(&mut self, input: &mut BytesMut, buf: &mut ReadBuf<'_>) -> io::Result<usize> {
        let mut delivered = 0;
        loop {
            match self.state {
                ChunkState::Size => {
                    let Some(position) = find_line(input)? else {
                        return Ok(delivered);
                    };
                    let line = &input[..position];
                    let size_part = line.split(|byte| *byte == b';').next().unwrap_or(line);
                    let size_text = std::str::from_utf8(size_part)
                        .map_err(|_| invalid("chunk size is not ASCII"))?
                        .trim();
                    let size = usize::from_str_radix(size_text, 16)
                        .map_err(|_| invalid("invalid chunk size"))?;
                    input.advance(position + 2);
                    self.state = if size == 0 {
                        ChunkState::Trailers
                    } else {
                        ChunkState::Data(size)
                    };
                }
                ChunkState::Data(remaining) => {
                    if remaining == 0 {
                        self.state = ChunkState::DataCrlf;
                        continue;
                    }
                    if input.is_empty() || buf.remaining() == 0 {
                        return Ok(delivered);
                    }
                    let take = remaining.min(input.len()).min(buf.remaining());
                    buf.put_slice(&input[..take]);
                    input.advance(take);
                    delivered += take;
                    self.state = ChunkState::Data(remaining - take);
                }
                ChunkState::DataCrlf => {
                    if input.len() < 2 {
                        return Ok(delivered);
                    }
                    if &input[..2] != b"\r\n" {
                        return Err(invalid("chunk data does not end with CRLF"));
                    }
                    input.advance(2);
                    self.state = ChunkState::Size;
                }
                ChunkState::Trailers => loop {
                    let Some(position) = find_line(input)? else {
                        return Ok(delivered);
                    };
                    let empty = position == 0;
                    input.advance(position + 2);
                    if empty {
                        self.state = ChunkState::Done;
                        return Ok(delivered);
                    }
                },
                ChunkState::Done => return Ok(delivered),
            }
        }
    }
}

fn find_crlf(input: &[u8]) -> Option<usize> {
    memchr::memmem::find(input, b"\r\n")
}

/// Longest chunk-size or trailer line accepted, matching Go's `net/http`
/// chunked reader (`maxLineLength`). The line is peer-controlled: without a
/// bound, a server that never sends CRLF grows the read buffer without limit
/// (and every scan is over the whole buffer).
const MAX_CHUNK_LINE: usize = 4096;

/// Position of the CRLF that ends the current line, or `None` while the line
/// is still incomplete. A line longer than [`MAX_CHUNK_LINE`] is an error.
fn find_line(input: &[u8]) -> io::Result<Option<usize>> {
    match find_crlf(input) {
        Some(position) => Ok(Some(position)),
        None if input.len() > MAX_CHUNK_LINE => Err(invalid("HTTP chunk line is too long")),
        None => Ok(None),
    }
}

fn encode_chunk(output: &mut BytesMut, data: &[u8]) {
    // Hex size inline: a per-chunk `format!` would allocate a String on the
    // write path.
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut size = data.len();
    let mut digits = [0u8; 16];
    let mut count = 0;
    loop {
        digits[15 - count] = HEX[size & 0xf];
        count += 1;
        size >>= 4;
        if size == 0 {
            break;
        }
    }
    output.extend_from_slice(&digits[16 - count..]);
    output.extend_from_slice(b"\r\n");
    output.extend_from_slice(data);
    output.extend_from_slice(b"\r\n");
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

// --- Shared stream ----------------------------------------------------------

enum Inner {
    H2(H2),
    H1(Box<H1>),
}

/// Duplex byte stream over one XHTTP session.
pub struct XhttpStream {
    inner: Inner,
}

impl AsyncRead for XhttpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut self.inner {
            Inner::H2(stream) => Pin::new(stream).poll_read(cx, buf),
            Inner::H1(stream) => Pin::new(stream.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for XhttpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut self.inner {
            Inner::H2(stream) => Pin::new(stream).poll_write(cx, buf),
            Inner::H1(stream) => Pin::new(stream.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.inner {
            Inner::H2(stream) => Pin::new(stream).poll_flush(cx),
            Inner::H1(stream) => Pin::new(stream.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.inner {
            Inner::H2(stream) => Pin::new(stream).poll_shutdown(cx),
            Inner::H1(stream) => Pin::new(stream.as_mut()).poll_shutdown(cx),
        }
    }
}

#[cfg(test)]
pub(crate) mod tests;
