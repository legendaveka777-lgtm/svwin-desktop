//! HTTPUpgrade transport (design §3.12, XHTTP baseline).
//!
//! HTTPUpgrade is the WebSocket handshake without the frame layer: a
//! `GET` with `Upgrade: websocket` is answered by `101 Switching Protocols`
//! and the connection becomes a raw byte tunnel. It is Xray's
//! `transport/internet/httpupgrade` dialer; the XHTTP modes (`packet-up`,
//! `stream-up`) build on the same upgrade.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use base64::Engine as _;
use bytes::BytesMut;
use svwin_proto::config::HttpUpgradeOptions;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

use super::{MAX_HTTP_HEAD, normalized_path, read_http_head};

/// Errors of the HTTPUpgrade transport.
#[derive(Debug, thiserror::Error)]
pub enum HttpUpgradeError {
    /// Socket or stream failure.
    #[error("HTTPUpgrade I/O error: {0}")]
    Io(#[from] io::Error),
    /// The server did not answer `101 Switching Protocols`.
    #[error("HTTPUpgrade rejected with HTTP {0}")]
    Status(u16),
    /// The `Upgrade`/`Connection` headers do not switch protocols.
    #[error("HTTPUpgrade response does not switch protocols")]
    NotUpgraded,
    /// A configured value would break the HTTP request (CR/LF/space).
    #[error(
        "invalid HTTPUpgrade option {0}: must not contain CR, LF, spaces or control characters"
    )]
    InvalidOption(&'static str),
}

/// Performs the HTTPUpgrade handshake over `stream`.
pub async fn connect<S>(
    mut stream: S,
    options: &HttpUpgradeOptions,
    host: &str,
) -> Result<HttpUpgradeStream<S>, HttpUpgradeError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    validate_value(&options.path, "path")?;
    validate_value(host, "host")?;
    let mut key = [0u8; 16];
    getrandom::fill(&mut key).map_err(io::Error::other)?;
    let key = base64::engine::general_purpose::STANDARD.encode(key);
    let path = normalized_path(&options.path);
    let request = format!(
        "GET {path} HTTP/1.1\r\n\
         Host: {host}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: {key}\r\n\
         Sec-WebSocket-Version: 13\r\n\
         \r\n"
    );
    stream.write_all(request.as_bytes()).await?;
    stream.flush().await?;

    let (head, leftover) = read_http_head(&mut stream, MAX_HTTP_HEAD).await?;
    if head.status != 101 {
        return Err(HttpUpgradeError::Status(head.status));
    }
    let upgraded = head
        .header("upgrade")
        .is_some_and(|value| value.eq_ignore_ascii_case("websocket"))
        && head.header_has_token("connection", "upgrade");
    if !upgraded {
        return Err(HttpUpgradeError::NotUpgraded);
    }
    Ok(HttpUpgradeStream::new(stream, leftover))
}

/// Rejects values that would inject headers or break the request line.
fn validate_value(value: &str, what: &'static str) -> Result<(), HttpUpgradeError> {
    if value
        .chars()
        .any(|c| c.is_control() || c == ' ' || c == '\u{7f}')
    {
        return Err(HttpUpgradeError::InvalidOption(what));
    }
    Ok(())
}

/// Duplex byte stream after a successful HTTPUpgrade handshake.
pub struct HttpUpgradeStream<S> {
    inner: S,
    /// Bytes that arrived together with the `101` response.
    leftover: BytesMut,
    leftover_offset: usize,
}

impl<S> HttpUpgradeStream<S> {
    fn new(inner: S, leftover: BytesMut) -> Self {
        Self {
            inner,
            leftover,
            leftover_offset: 0,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for HttpUpgradeStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if this.leftover_offset < this.leftover.len() {
            let take = (this.leftover.len() - this.leftover_offset).min(buf.remaining());
            buf.put_slice(&this.leftover[this.leftover_offset..this.leftover_offset + take]);
            this.leftover_offset += take;
            if this.leftover_offset == this.leftover.len() {
                this.leftover.clear();
                this.leftover_offset = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for HttpUpgradeStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests;
