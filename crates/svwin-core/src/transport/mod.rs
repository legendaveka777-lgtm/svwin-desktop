//! HTTP-shaped transports between the byte stream and the proxy protocol
//! (design §3.12, §4.4-4.6).
//!
//! Each layer wraps an already-connected (and, when configured, already
//! TLS-wrapped) stream and keeps returning a duplex byte stream, so the VLESS
//! header is written over the outermost layer unchanged:
//!
//! ```text
//! TCP -> TLS/REALITY -> WS | gRPC | HTTPUpgrade | XHTTP -> VLESS
//! ```

pub mod finalmask;
pub mod grpc;
pub mod httpupgrade;
pub mod mkcp;
pub mod ws;
pub mod xhttp;

use std::io;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use bytes::{Buf, BufMut, BytesMut};
use svwin_proto::config::{Endpoint, TransportKind};
use tokio::io::{AsyncRead, AsyncReadExt, ReadBuf};

use crate::outbound::BoxedStream;

/// Largest HTTP response head the transports accept, in bytes.
pub(crate) const MAX_HTTP_HEAD: usize = 16 * 1024;

/// Budget of decoded header bytes per header block (sum of field name and
/// value lengths; the h2 `max_header_list_size` setting additionally charges
/// 32 bytes per field, RFC 9113 §4.2). Matches [`MAX_HTTP_HEAD`]: no header
/// block we accept anywhere may decode to more than 16 KiB.
pub(crate) const MAX_HEADER_BYTES: usize = MAX_HTTP_HEAD;

/// Errors of the transport layers.
#[derive(Debug, thiserror::Error)]
pub enum TransportError {
    /// Socket or stream I/O failure.
    #[error("transport I/O error: {0}")]
    Io(#[from] io::Error),
    /// WebSocket handshake or framing failure.
    #[error("WebSocket transport error: {0}")]
    Ws(#[from] ws::WsError),
    /// gRPC transport failure.
    #[error("gRPC transport error: {0}")]
    Grpc(#[from] grpc::GrpcError),
    /// HTTPUpgrade handshake failure.
    #[error("HTTPUpgrade transport error: {0}")]
    HttpUpgrade(#[from] httpupgrade::HttpUpgradeError),
    /// XHTTP transport failure.
    #[error("XHTTP transport error: {0}")]
    Xhttp(#[from] xhttp::XhttpError),
}

/// Security facts the HTTP-shaped transports need.
pub(crate) struct SecurityInfo<'a> {
    /// TLS SNI, used as the `Host` header when the options do not set one.
    pub server_name: Option<&'a str>,
    /// Whether the stream is TLS/REALITY (selects the `https` scheme).
    pub secure: bool,
    /// ALPN the TLS handshake selected, which usually decides h2 vs HTTP/1.1.
    pub alpn: Option<&'a [u8]>,
    /// REALITY never negotiates an ALPN (`NextProtos` is nil on the server),
    /// but Xray still runs XHTTP over HTTP/2 on it.
    pub force_h2: bool,
}

/// Wraps `stream` in the configured transport layer.
///
/// `dialer` opens the second connection HTTP/1.1 stream-up and packet-up need.
pub(crate) async fn wrap(
    stream: BoxedStream,
    transport: &TransportKind,
    endpoint: &Endpoint,
    security: &SecurityInfo<'_>,
    dialer: Option<Arc<dyn xhttp::Dialer>>,
) -> Result<BoxedStream, TransportError> {
    let server_name = security.server_name;
    let secure = security.secure;
    let alpn = security.alpn;
    match transport {
        TransportKind::Tcp => Ok(stream),
        // mKCP is applied by the outbound before TLS; there is nothing to
        // wrap here.
        TransportKind::Mkcp(_) => Ok(stream),
        TransportKind::Ws(options) => {
            let host = host_header(options.host.as_deref(), server_name, endpoint);
            Ok(Box::new(
                ws::connect_with_subprotocol(
                    stream,
                    options,
                    &host,
                    options.subprotocol.as_deref(),
                )
                .await?,
            ))
        }
        TransportKind::Grpc(options) => {
            let authority = grpc_authority(server_name, endpoint);
            Ok(Box::new(
                grpc::connect(stream, options, &authority, secure).await?,
            ))
        }
        TransportKind::HttpUpgrade(options) => {
            let host = host_header(options.host.as_deref(), server_name, endpoint);
            Ok(Box::new(
                httpupgrade::connect(stream, options, &host).await?,
            ))
        }
        TransportKind::Xhttp(options) => {
            let host = host_header(options.host.as_deref(), server_name, endpoint);
            let version = if security.force_h2 || alpn == Some(b"h2") {
                xhttp::HttpVersion::H2
            } else {
                xhttp::HttpVersion::H1
            };
            // The mode cache is per server: the same virtual host on another
            // port is another machine.
            let server = server_identity(endpoint);
            Ok(Box::new(
                xhttp::connect_with_dialer_key(
                    stream, options, &host, &server, version, secure, dialer,
                )
                .await?,
            ))
        }
    }
}

/// `host:port` identity of an endpoint, IPv6 literals bracketed.
pub(crate) fn server_identity(endpoint: &Endpoint) -> String {
    if endpoint.host.contains(':') {
        format!("[{}]:{}", endpoint.host, endpoint.port)
    } else {
        format!("{}:{}", endpoint.host, endpoint.port)
    }
}

/// Resolves the `Host` header for WS and HTTPUpgrade.
///
/// The configured host wins, then the TLS server name, then the endpoint
/// address. Xray sends the bare address (no port) in the last case, so a
/// non-default port is only visible in the TCP connection itself.
pub(crate) fn host_header(
    configured: Option<&str>,
    server_name: Option<&str>,
    endpoint: &Endpoint,
) -> String {
    let host = configured
        .filter(|host| !host.is_empty())
        .or(server_name.filter(|name| !name.is_empty()))
        .unwrap_or(&endpoint.host);
    // An IPv6 literal is an IP-literal on the wire: bracketed (RFC 7230
    // §5.4, `Host = uri-host`). A bare `::1` is not a valid uri-host and
    // strict servers reject the request; a host that already carries a port
    // (`example.com:8443`) or its own brackets stays untouched because it
    // does not parse as an `Ipv6Addr`.
    if host.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{host}]")
    } else {
        host.to_string()
    }
}

/// gRPC `:authority`: the TLS server name when known, otherwise the endpoint
/// host (IPv6 literals bracketed). No port: it is the virtual host, not the
/// dial target.
pub(crate) fn grpc_authority(server_name: Option<&str>, endpoint: &Endpoint) -> String {
    if let Some(name) = server_name.filter(|name| !name.is_empty()) {
        return name.to_string();
    }
    if endpoint.host.contains(':') {
        format!("[{}]", endpoint.host)
    } else {
        endpoint.host.clone()
    }
}

/// Ensures a path starts with `/` (Xray's `GetNormalizedPath`).
pub(crate) fn normalized_path(path: &str) -> String {
    if path.is_empty() {
        "/".to_string()
    } else if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    }
}

/// A parsed HTTP/1.x request or response head.
pub(crate) struct HttpHead {
    /// Status code; `0` for a request head.
    pub(crate) status: u16,
    /// Request method, `None` for a response head; read by the mock servers.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) method: Option<String>,
    /// Request target, `None` for a response head; read by the mock servers.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) path: Option<String>,
    /// Header fields, names lowercased.
    headers: Vec<(String, String)>,
}

impl HttpHead {
    /// First value of header `name` (case-insensitive).
    pub(crate) fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }

    /// Whether header `name` contains `token` as a comma-separated element.
    pub(crate) fn header_has_token(&self, name: &str, token: &str) -> bool {
        self.headers
            .iter()
            .filter(|(key, _)| key == name)
            .flat_map(|(_, value)| value.split(','))
            .any(|element| element.trim().eq_ignore_ascii_case(token))
    }
}

/// Reads one HTTP response head from `stream`, returning it parsed together
/// with the bytes that arrived after the terminating CRLFCRLF.
pub(crate) async fn read_http_head<S>(
    stream: &mut S,
    limit: usize,
) -> io::Result<(HttpHead, BytesMut)>
where
    S: AsyncRead + Unpin,
{
    let mut buffer = BytesMut::with_capacity(1024);
    loop {
        if let Some(head) = take_http_head(&mut buffer)? {
            return Ok((head, buffer));
        }
        if buffer.len() >= limit {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP response head is too large",
            ));
        }
        let read = stream.read_buf(&mut buffer).await?;
        if read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "connection closed during HTTP handshake",
            ));
        }
    }
}

/// Parses one HTTP head from the front of `buffer` if it is complete,
/// leaving the bytes that follow it in `buffer`.
pub(crate) fn take_http_head(buffer: &mut BytesMut) -> io::Result<Option<HttpHead>> {
    let Some(end) = find_head_end(buffer) else {
        return Ok(None);
    };
    // Parse in place: the head is only borrowed for the duration of the
    // parse, no whole-head copy is made.
    let head = {
        let head = std::str::from_utf8(&buffer[..end])
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "HTTP head is not UTF-8"))?;
        parse_http_head(head)?
    };
    buffer.advance(end + 4);
    Ok(Some(head))
}

/// Position of the CRLFCRLF that ends an HTTP head.
fn find_head_end(buffer: &[u8]) -> Option<usize> {
    memchr::memmem::find(buffer, b"\r\n\r\n")
}

/// Reads into the spare capacity of `buffer`, without a scratch copy or a
/// zero-fill of the window. Returns the number of bytes read (0 = EOF).
pub(crate) fn poll_read_buf<S>(
    stream: &mut S,
    buffer: &mut BytesMut,
    cx: &mut Context<'_>,
) -> Poll<io::Result<usize>>
where
    S: AsyncRead + Unpin,
{
    buffer.reserve(8 * 1024);
    let mut read_buf = ReadBuf::uninit(buffer.spare_capacity_mut());
    let polled = std::pin::Pin::new(stream).poll_read(cx, &mut read_buf);
    let filled = read_buf.filled().len();
    // SAFETY: the inner stream initialized exactly `filled` bytes.
    unsafe { buffer.advance_mut(filled) };
    ready!(polled)?;
    Poll::Ready(Ok(filled))
}

/// Parses a request line or a status line followed by header fields.
fn parse_http_head(head: &str) -> io::Result<HttpHead> {
    let mut lines = head.split("\r\n");
    let start_line = lines
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "empty HTTP head"))?;
    let mut parts = start_line.split_whitespace();
    let first = parts.next().unwrap_or_default();
    let mut status = 0;
    let mut method = None;
    let mut path = None;
    if first.starts_with("HTTP/") {
        // Response: HTTP/1.1 101 Switching Protocols
        status = parts
            .next()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing HTTP status code"))?
            .parse::<u16>()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid HTTP status code"))?;
    } else {
        // Request: GET /path HTTP/1.1
        let target = parts.next().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "missing HTTP request target")
        })?;
        let version = parts
            .next()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing HTTP version"))?;
        if !version.starts_with("HTTP/") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid HTTP start line: {start_line:?}"),
            ));
        }
        method = Some(first.to_string());
        path = Some(target.to_string());
    }
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (name, value) = line.split_once(':').ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid HTTP header line: {line:?}"),
            )
        })?;
        headers.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
    }
    Ok(HttpHead {
        status,
        method,
        path,
        headers,
    })
}

#[cfg(test)]
pub(crate) mod tests;

pub use mkcp::{MkcpConfig, MkcpError, MkcpStream, MkcpTransport};

#[cfg(test)]
mod host_header_tests {
    use svwin_proto::config::Endpoint;

    use super::{grpc_authority, host_header, server_identity};

    fn endpoint(host: &str, port: u16) -> Endpoint {
        Endpoint {
            host: host.to_string(),
            port,
        }
    }

    #[test]
    fn ipv6_literals_are_bracketed_in_http_host_headers() {
        let ep = endpoint("2001:db8::1", 443);
        assert_eq!(host_header(None, None, &ep), "[2001:db8::1]");
        assert_eq!(host_header(None, Some("2001:db8::1"), &ep), "[2001:db8::1]");
        // Already bracketed, or a host carrying a port: unchanged.
        assert_eq!(
            host_header(Some("[2001:db8::1]"), None, &ep),
            "[2001:db8::1]"
        );
        assert_eq!(
            host_header(Some("example.com:8443"), None, &ep),
            "example.com:8443"
        );
        // A domain endpoint stays a plain reg-name.
        let ep = endpoint("proxy.example", 443);
        assert_eq!(host_header(None, Some("cdn.example"), &ep), "cdn.example");
        assert_eq!(host_header(None, None, &ep), "proxy.example");
    }

    #[test]
    fn ipv6_server_identity_is_bracketed() {
        let ep = endpoint("2001:db8::1", 443);
        assert_eq!(server_identity(&ep), "[2001:db8::1]:443");
        assert_eq!(grpc_authority(None, &ep), "[2001:db8::1]");
        assert_eq!(grpc_authority(Some("cdn.example"), &ep), "cdn.example");
        let ep = endpoint("proxy.example", 8443);
        assert_eq!(server_identity(&ep), "proxy.example:8443");
        assert_eq!(grpc_authority(None, &ep), "proxy.example");
    }
}
