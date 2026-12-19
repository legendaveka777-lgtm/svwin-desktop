//! WebSocket client transport (RFC 6455, design §3.12 and §4.4).
//!
//! The handshake is HTTP/1.1 `Upgrade`; after it the stream carries binary
//! frames. Client frames are masked, server frames must not be, ping frames
//! are answered with pong and a close frame ends the stream. Permessage-deflate
//! is never negotiated: it would change the traffic shape (design §3.12).

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use base64::Engine as _;
use bytes::{Buf, BufMut, BytesMut};
use sha1::{Digest, Sha1};
use svwin_proto::config::WsOptions;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::{MAX_HTTP_HEAD, normalized_path, read_http_head};
use crate::waker::WriteWaker;

/// RFC 6455 accept-key suffix.
const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
/// Largest frame payload accepted from the server.
const MAX_FRAME: usize = 16 * 1024 * 1024;
/// Payload cap of one outgoing frame; keeps the length in the 16-bit branch.
const MAX_WRITE_CHUNK: usize = 32 * 1024;

const OPCODE_CONTINUATION: u8 = 0x0;
const OPCODE_TEXT: u8 = 0x1;
const OPCODE_BINARY: u8 = 0x2;
const OPCODE_CLOSE: u8 = 0x8;
const OPCODE_PING: u8 = 0x9;
const OPCODE_PONG: u8 = 0xA;

/// Errors of the WebSocket transport.
#[derive(Debug, thiserror::Error)]
pub enum WsError {
    /// Socket or stream failure.
    #[error("WebSocket I/O error: {0}")]
    Io(#[from] io::Error),
    /// The server did not answer `101 Switching Protocols`.
    #[error("WebSocket upgrade rejected with HTTP {0}")]
    Status(u16),
    /// A required upgrade header is missing or wrong.
    #[error("WebSocket upgrade response is missing {0}")]
    MissingHeader(&'static str),
    /// `Sec-WebSocket-Accept` does not match the request key.
    #[error("WebSocket accept key mismatch")]
    Accept,
    /// A configured value would break the HTTP request (CR/LF/space).
    #[error("invalid WebSocket option {0}: must not contain CR, LF, spaces or control characters")]
    InvalidOption(&'static str),
}

/// Performs the WebSocket upgrade over `stream`.
pub async fn connect<S>(stream: S, options: &WsOptions, host: &str) -> Result<WsStream<S>, WsError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    connect_with_subprotocol(stream, options, host, None).await
}

/// Performs the WebSocket upgrade, requesting `subprotocol` when set.
pub async fn connect_with_subprotocol<S>(
    mut stream: S,
    options: &WsOptions,
    host: &str,
    subprotocol: Option<&str>,
) -> Result<WsStream<S>, WsError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    validate_value(&options.path, "path")?;
    if let Some(host) = Some(host) {
        validate_value(host, "host")?;
    }
    if let Some(protocol) = subprotocol {
        validate_value(protocol, "subprotocol")?;
    }
    let mut key = [0u8; 16];
    getrandom::fill(&mut key).map_err(io::Error::other)?;
    let key = base64::engine::general_purpose::STANDARD.encode(key);
    let path = normalized_path(&options.path);
    let mut request = format!(
        "GET {path} HTTP/1.1\r\n\
         Host: {host}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: {key}\r\n\
         Sec-WebSocket-Version: 13\r\n"
    );
    if let Some(protocol) = subprotocol {
        request.push_str(&format!("Sec-WebSocket-Protocol: {protocol}\r\n"));
    }
    request.push_str("\r\n");
    tokio::io::AsyncWriteExt::write_all(&mut stream, request.as_bytes()).await?;
    tokio::io::AsyncWriteExt::flush(&mut stream).await?;

    let (head, leftover) = read_http_head(&mut stream, MAX_HTTP_HEAD).await?;
    if head.status != 101 {
        return Err(WsError::Status(head.status));
    }
    if !head
        .header("upgrade")
        .is_some_and(|value| value.eq_ignore_ascii_case("websocket"))
    {
        return Err(WsError::MissingHeader("Upgrade: websocket"));
    }
    if !head.header_has_token("connection", "upgrade") {
        return Err(WsError::MissingHeader("Connection: Upgrade"));
    }
    let expected = accept_key(&key);
    match head.header("sec-websocket-accept") {
        Some(accept) if accept == expected => {}
        _ => return Err(WsError::Accept),
    }

    Ok(WsStream::new(stream, leftover))
}

/// Rejects values that would inject headers or break the request line.
fn validate_value(value: &str, what: &'static str) -> Result<(), WsError> {
    if value
        .chars()
        .any(|c| c.is_control() || c == ' ' || c == '\u{7f}')
    {
        return Err(WsError::InvalidOption(what));
    }
    Ok(())
}

/// `Sec-WebSocket-Accept` value for a request key.
fn accept_key(key: &str) -> String {
    let mut hasher = Sha1::new();
    hasher.update(key.as_bytes());
    hasher.update(WS_GUID.as_bytes());
    base64::engine::general_purpose::STANDARD.encode(hasher.finalize())
}

/// Duplex stream over WebSocket binary frames.
pub struct WsStream<S> {
    inner: S,
    /// Raw bytes read from `inner` that are not parsed yet.
    read_buf: BytesMut,
    /// Opcode of the frame whose payload is being consumed.
    opcode: u8,
    /// Payload bytes of the current frame still on the wire.
    payload_left: usize,
    /// Ping or close payload being assembled.
    control: Vec<u8>,
    /// Queued outgoing frames (pong, close or a buffered data frame).
    out: Vec<u8>,
    out_offset: usize,
    /// Waker of the task waiting for write readiness (T322 W2).
    write_waker: WriteWaker,
    eof: bool,
    shutdown: bool,
    /// A close frame was already sent (shutdown or close reply).
    close_sent: bool,
}

impl<S> WsStream<S> {
    fn new(inner: S, leftover: BytesMut) -> Self {
        Self {
            inner,
            read_buf: leftover,
            opcode: 0,
            payload_left: 0,
            control: Vec::new(),
            out: Vec::new(),
            out_offset: 0,
            write_waker: WriteWaker::default(),
            eof: false,
            shutdown: false,
            close_sent: false,
        }
    }

    /// Queues a masked frame.
    fn queue_frame(&mut self, opcode: u8, payload: &[u8]) -> io::Result<()> {
        let mut mask = [0u8; 4];
        getrandom::fill(&mut mask).map_err(io::Error::other)?;
        self.out.push(0x80 | opcode);
        let len = payload.len();
        if len < 126 {
            self.out.push(0x80 | len as u8);
        } else if len <= usize::from(u16::MAX) {
            self.out.push(0x80 | 126);
            self.out.extend_from_slice(&(len as u16).to_be_bytes());
        } else {
            self.out.push(0x80 | 127);
            self.out.extend_from_slice(&(len as u64).to_be_bytes());
        }
        self.out.extend_from_slice(&mask);
        // Mask four bytes per iteration: RFC 6455 masking is a repeating
        // 4-byte XOR, so the byte loop only pays for the tail.
        let mask_word = u32::from_ne_bytes(mask);
        let (words, tail) = payload.as_chunks::<4>();
        self.out.reserve(payload.len());
        for word in words {
            self.out
                .extend_from_slice(&(u32::from_ne_bytes(*word) ^ mask_word).to_ne_bytes());
        }
        for (index, byte) in tail.iter().enumerate() {
            self.out.push(byte ^ mask[index]);
        }
        Ok(())
    }
}

impl<S: AsyncWrite + Unpin> WsStream<S> {
    /// Writes queued frames to the wire; `Ready(Ok(()))` means the queue is
    /// empty.
    fn poll_drain_out(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.out_offset < self.out.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.out[self.out_offset..]) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "WebSocket stream stopped accepting bytes",
                    )));
                }
                Poll::Ready(Ok(written)) => self.out_offset += written,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.out.clear();
        self.out_offset = 0;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + Unpin> WsStream<S> {
    /// Reads more bytes into `read_buf`; `false` means EOF.
    ///
    /// Reads into the buffer's spare capacity: no zero-fill of the window and
    /// no scratch copy through a stack buffer.
    fn poll_fill(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        self.read_buf.reserve(8 * 1024);
        let mut read_buf = ReadBuf::uninit(self.read_buf.spare_capacity_mut());
        let polled = Pin::new(&mut self.inner).poll_read(cx, &mut read_buf);
        let filled = read_buf.filled().len();
        // SAFETY: the inner stream initialized exactly `filled` bytes.
        unsafe { self.read_buf.advance_mut(filled) };
        ready!(polled)?;
        Poll::Ready(Ok(filled > 0))
    }

    /// Parses one frame header from `read_buf`, if complete.
    fn parse_header(&mut self) -> io::Result<Option<(u8, usize)>> {
        if self.read_buf.len() < 2 {
            return Ok(None);
        }
        let first = self.read_buf[0];
        let second = self.read_buf[1];
        if first & 0x70 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "WebSocket frame uses reserved bits",
            ));
        }
        if second & 0x80 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "server WebSocket frame is masked",
            ));
        }
        let (length, extra) = match second & 0x7f {
            126 => {
                if self.read_buf.len() < 4 {
                    return Ok(None);
                }
                (
                    usize::from(u16::from_be_bytes([self.read_buf[2], self.read_buf[3]])),
                    2,
                )
            }
            127 => {
                if self.read_buf.len() < 10 {
                    return Ok(None);
                }
                let mut raw = [0u8; 8];
                raw.copy_from_slice(&self.read_buf[2..10]);
                let length = usize::try_from(u64::from_be_bytes(raw)).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "WebSocket frame is too large")
                })?;
                (length, 8)
            }
            short => (usize::from(short), 0),
        };
        if length > MAX_FRAME {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "WebSocket frame exceeds the size limit",
            ));
        }
        self.read_buf.advance(2 + extra);
        Ok(Some((first & 0x0f, length)))
    }

    fn finish_frame(&mut self) {
        match self.opcode {
            OPCODE_PING => {
                let ping = std::mem::take(&mut self.control);
                // At most one queued pong: a peer that floods pings while the
                // write side is blocked must not grow `out` without bound.
                // Pongs are best-effort keepalives and a dropped one is not
                // fatal to reading.
                if self.out.is_empty() {
                    let _ = self.queue_frame(OPCODE_PONG, &ping);
                }
            }
            OPCODE_CLOSE => {
                // Echo the close code/reason, as RFC 6455 recommends, and
                // never send a second close frame.
                let payload = std::mem::take(&mut self.control);
                if !self.close_sent {
                    let len = payload.len().min(125);
                    let _ = self.queue_frame(OPCODE_CLOSE, &payload[..len]);
                    self.close_sent = true;
                }
                self.eof = true;
            }
            _ => {}
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for WsStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            // Flush queued control frames (pong, close) while waiting for
            // read readiness. The write side has one waker slot, so this runs
            // under the parked writer's waker: the reader's would overwrite
            // it and the writer would never wake (T322 W2).
            if this.out_offset < this.out.len() {
                let writer = this.write_waker.poll_waker(cx);
                let mut out_cx = Context::from_waker(&writer);
                match this.poll_drain_out(&mut out_cx) {
                    // The queue went out under the writer's waker: its
                    // registration is gone, wake it.
                    Poll::Ready(Ok(())) => this.write_waker.wake(),
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Pending => {}
                }
            }

            if buf.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }

            // Consume the payload of the frame being received straight into
            // the caller's buffer: no intermediate decode buffer.
            if this.payload_left > 0 {
                let take = this.payload_left.min(this.read_buf.len());
                if take > 0 {
                    match this.opcode {
                        OPCODE_CONTINUATION | OPCODE_TEXT | OPCODE_BINARY => {
                            let copied = take.min(buf.remaining());
                            buf.put_slice(&this.read_buf[..copied]);
                            this.read_buf.advance(copied);
                            this.payload_left -= copied;
                            if this.payload_left == 0 {
                                this.finish_frame();
                                return Poll::Ready(Ok(()));
                            }
                            // A frame cut short by EOF is an error, not a
                            // clean end: check the wire once before handing
                            // out the partial payload (the historical
                            // behaviour: truncation never looks like EOF).
                            if this.read_buf.is_empty() {
                                match this.poll_fill(cx) {
                                    Poll::Ready(Ok(true)) | Poll::Pending => {}
                                    Poll::Ready(Ok(false)) => {
                                        return Poll::Ready(Err(io::Error::new(
                                            io::ErrorKind::UnexpectedEof,
                                            "WebSocket stream closed mid-frame",
                                        )));
                                    }
                                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                                }
                            }
                            return Poll::Ready(Ok(()));
                        }
                        OPCODE_PING | OPCODE_CLOSE => {
                            this.control.extend_from_slice(&this.read_buf[..take])
                        }
                        // Unknown opcode: discard the payload like before.
                        _ => {}
                    }
                    this.read_buf.advance(take);
                    this.payload_left -= take;
                    if this.payload_left == 0 {
                        this.finish_frame();
                    }
                    continue;
                }
                match ready!(this.poll_fill(cx))? {
                    true => continue,
                    false => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "WebSocket stream closed mid-frame",
                        )));
                    }
                }
            }

            if this.eof {
                return Poll::Ready(Ok(()));
            }

            // Parse the next frame header.
            match this.parse_header()? {
                Some((opcode, length)) => {
                    this.opcode = opcode;
                    this.payload_left = length;
                    if matches!(opcode, OPCODE_PING | OPCODE_CLOSE) {
                        this.control.clear();
                        if length > 125 {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "WebSocket control payload exceeds 125 bytes",
                            )));
                        }
                    }
                    if length == 0 {
                        this.finish_frame();
                    }
                    continue;
                }
                None => match ready!(this.poll_fill(cx))? {
                    true => continue,
                    false => this.eof = true,
                },
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for WsStream<S> {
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
                "WebSocket stream is shut down",
            )));
        }
        // A buffered frame must reach the wire before a new one is encoded.
        match this.poll_drain_out(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Pending => return Poll::Pending,
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let take = buf.len().min(MAX_WRITE_CHUNK);
        if let Err(error) = this.queue_frame(OPCODE_BINARY, &buf[..take]) {
            return Poll::Ready(Err(error));
        }
        match this.poll_drain_out(cx) {
            Poll::Ready(Ok(())) | Poll::Pending => Poll::Ready(Ok(take)),
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        this.write_waker.register(cx);
        ready!(this.poll_drain_out(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        this.write_waker.register(cx);
        if !this.shutdown {
            ready!(this.poll_drain_out(cx))?;
            if !this.close_sent {
                this.queue_frame(OPCODE_CLOSE, &[])?;
                this.close_sent = true;
                ready!(this.poll_drain_out(cx))?;
            }
            this.shutdown = true;
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests;
