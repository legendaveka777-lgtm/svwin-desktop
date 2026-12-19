//! AnyTLS outbound (design §3.10).
//!
//! Wire format after the TLS handshake (`anytls-go/docs/protocol.md`):
//!
//! ```text
//! sha256(password) padding0-length(u16be) padding0
//! frame: cmd(u8) stream-id(u32be) data-length(u16be) data
//! ```
//!
//! The client opens a session with `cmdSettings`, then `cmdSYN` and a
//! `cmdPSH` carrying the SOCKS5 target address. User bytes travel as
//! `cmdPSH` frames and are padded according to the server-updated padding
//! scheme.
//!
//! One TLS session carries one proxied stream in this MVP. The frame layer
//! still uses real stream ids, so a server sees a normal session; connection
//! reuse and a session pool can be added without changing the wire format.

use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use sha2::{Digest, Sha256};
use svwin_proto::config::{Endpoint, SecretString};
#[cfg(test)]
use svwin_transport::tls::connect_tls_with_roots;
use svwin_transport::tls::{TlsClientOptions, TlsStream, connect_tls};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

mod padding;

pub use padding::PaddingScheme;
#[cfg(test)]
pub(crate) mod tests;

use super::{BoxedStream, DialStrategy, Outbound, OutboundError, SharedProtector, Target};
use crate::waker::WriteWaker;

/// Default deadline for TCP connect, TLS handshake and the AnyTLS request.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// `cmdWaste`: padding bytes, discarded by the peer.
pub(crate) const CMD_WASTE: u8 = 0;
/// `cmdSYN`: open a stream.
const CMD_SYN: u8 = 1;
/// `cmdPSH`: stream payload.
const CMD_PSH: u8 = 2;
/// `cmdFIN`: stream close.
const CMD_FIN: u8 = 3;
/// `cmdSettings`: client settings, mandatory on every new session.
const CMD_SETTINGS: u8 = 4;
/// `cmdAlert`: server-side fatal message.
const CMD_ALERT: u8 = 5;
/// `cmdUpdatePaddingScheme`: server pushes a new padding scheme.
const CMD_UPDATE_PADDING: u8 = 6;
/// `cmdSYNACK`: server reports the stream open result (protocol version 2).
const CMD_SYNACK: u8 = 7;
/// `cmdHeartRequest`: keep-alive request.
const CMD_HEART_REQUEST: u8 = 8;
/// `cmdHeartResponse`: keep-alive answer.
const CMD_HEART_RESPONSE: u8 = 9;
/// `cmdServerSettings`: server protocol information.
const CMD_SERVER_SETTINGS: u8 = 10;

/// Frame header: command, stream id, data length.
pub(crate) const FRAME_HEADER: usize = 7;
/// Maximum data length the frame header can express.
const MAX_FRAME_PAYLOAD: usize = u16::MAX as usize;
/// First and only stream of an MVP session.
const STREAM_ID: u32 = 1;
/// First packet after auth (packet 0) and settings/SYN (packet 1).
const FIRST_DATA_PACKET: u32 = 2;
/// Client metadata sent in `cmdSettings`; must name the real implementation.
const CLIENT_METADATA: &str = "SvWin/0.1.0";
/// Read chunk size for the frame parser: one TLS record's worth, so a bulk
/// read needs a handful of syscalls instead of one per 4 KiB.
const READ_CHUNK: usize = 16 * 1024;

/// Errors of the AnyTLS framing layer.
#[derive(Debug, thiserror::Error)]
pub enum AnyTlsError {
    /// The padding scheme is malformed or lacks `stop`.
    #[error("invalid padding scheme: {0}")]
    PaddingScheme(String),
    /// The peer violated the frame protocol.
    #[error("AnyTLS protocol error: {0}")]
    Protocol(String),
    /// The server sent `cmdAlert`.
    #[error("AnyTLS server alert: {0}")]
    Alert(String),
}

/// AnyTLS outbound connector.
#[derive(Clone, Debug)]
pub struct AnyTlsOutbound {
    /// Proxy server endpoint; `None` for connectors that dial explicitly.
    endpoint: Option<Endpoint>,
    password: SecretString,
    tls: TlsClientOptions,
    padding: PaddingScheme,
    protector: SharedProtector,
    /// Address families kept when dialing the server (`sockopt.domainStrategy`).
    domain_strategy: DialStrategy,
    /// Happy Eyeballs policy for the server dial (`sockopt.happyEyeballs`).
    happy_eyeballs: super::HappyEyeballs,
    /// TCP connect deadline of the server dial (`sockopt.dialTimeout`, T365).
    dial_timeout: Duration,
}

impl AnyTlsOutbound {
    /// Creates a connector bound to `endpoint` with the default padding
    /// scheme.
    pub fn new(
        endpoint: Endpoint,
        password: SecretString,
        tls: TlsClientOptions,
        protector: SharedProtector,
    ) -> Self {
        Self {
            endpoint: Some(endpoint),
            password,
            tls,
            padding: PaddingScheme::default(),
            protector,
            domain_strategy: DialStrategy::AsIs,
            happy_eyeballs: super::HappyEyeballs::Auto,
            dial_timeout: super::DEFAULT_DIAL_TIMEOUT,
        }
    }

    /// Overrides the initial padding scheme (the server may still update it).
    /// Applies `sockopt.domainStrategy` to the server dial.
    pub fn with_domain_strategy(mut self, strategy: DialStrategy) -> Self {
        self.domain_strategy = strategy;
        self
    }

    /// Applies `sockopt.happyEyeballs` to the server dial.
    pub fn with_happy_eyeballs(mut self, happy: super::HappyEyeballs) -> Self {
        self.happy_eyeballs = happy;
        self
    }

    /// Applies the TCP connect deadline of the server dial
    /// (`sockopt.dialTimeout`, T365).
    pub fn with_dial_timeout(mut self, timeout: Duration) -> Self {
        self.dial_timeout = timeout;
        self
    }

    pub fn with_padding_scheme(mut self, padding: PaddingScheme) -> Self {
        self.padding = padding;
        self
    }

    /// Connects to `endpoint` and opens `target`, with the default timeout.
    pub async fn connect_to(
        &self,
        endpoint: &Endpoint,
        target: Target,
    ) -> Result<BoxedStream, OutboundError> {
        self.connect_to_with_timeout(endpoint, target, DEFAULT_CONNECT_TIMEOUT)
            .await
    }

    /// Connects to `endpoint` and opens `target`, bounded by `timeout`.
    pub async fn connect_to_with_timeout(
        &self,
        endpoint: &Endpoint,
        target: Target,
        timeout: Duration,
    ) -> Result<BoxedStream, OutboundError> {
        match tokio::time::timeout(
            timeout,
            self.connect_inner(endpoint, target, Trust::Platform),
        )
        .await
        {
            Ok(result) => result,
            Err(_) => Err(OutboundError::Timeout(timeout)),
        }
    }

    /// Test-only variant of [`Self::connect_to_with_timeout`] with explicit
    /// roots.
    #[cfg(test)]
    pub(crate) async fn connect_with_roots(
        &self,
        endpoint: &Endpoint,
        target: Target,
        timeout: Duration,
        roots: Vec<rustls::pki_types::CertificateDer<'static>>,
    ) -> Result<BoxedStream, OutboundError> {
        match tokio::time::timeout(
            timeout,
            self.connect_inner(endpoint, target, Trust::Roots(roots)),
        )
        .await
        {
            Ok(result) => result,
            Err(_) => Err(OutboundError::Timeout(timeout)),
        }
    }

    async fn connect_inner(
        &self,
        endpoint: &Endpoint,
        target: Target,
        trust: Trust,
    ) -> Result<BoxedStream, OutboundError> {
        // Protection happens before connect: the SYN must leave the tunnel.
        let tcp = super::connect_tcp_with(
            &endpoint.host,
            endpoint.port,
            self.protector.as_ref(),
            self.domain_strategy,
            self.happy_eyeballs,
            self.dial_timeout,
        )
        .await?;
        let tls = match trust {
            Trust::Platform => connect_tls(tcp, &self.tls).await?,
            #[cfg(test)]
            Trust::Roots(roots) => connect_tls_with_roots(tcp, &self.tls, roots).await?,
        };
        let stream = AnyTlsStream::open(tls, &target, &self.password, &self.padding).await?;
        Ok(Box::new(stream))
    }
}

impl Outbound for AnyTlsOutbound {
    fn connect<'a>(
        &'a self,
        target: Target,
    ) -> Pin<Box<dyn Future<Output = Result<BoxedStream, OutboundError>> + Send + 'a>> {
        Box::pin(async move {
            let endpoint = self
                .endpoint
                .as_ref()
                .ok_or(OutboundError::MissingEndpoint)?;
            self.connect_to(endpoint, target).await
        })
    }
}

/// How the TLS handshake trusts the server certificate.
enum Trust {
    /// System/platform root store.
    Platform,
    /// Explicit roots, only used by host tests.
    #[cfg(test)]
    Roots(Vec<rustls::pki_types::CertificateDer<'static>>),
}

/// Framed AnyTLS session over TLS.
pub struct AnyTlsStream<S = TlsStream> {
    inner: S,
    stream_id: u32,
    padding: PaddingScheme,
    /// Next TLS write index for padding.
    packet: u32,
    /// Framed TLS records not yet written, one element per record.
    write_queue: VecDeque<Vec<u8>>,
    write_offset: usize,
    /// Waker of the task waiting for write readiness (T322 W3).
    write_waker: WriteWaker,
    shutdown: bool,
    /// Raw bytes received but not parsed yet.
    scratch: Vec<u8>,
    scratch_offset: usize,
    header: [u8; FRAME_HEADER],
    header_len: usize,
    frame_cmd: u8,
    frame_stream: u32,
    frame_len: usize,
    frame_payload: Vec<u8>,
    decoded: Vec<u8>,
    decoded_offset: usize,
    eof: bool,
}

impl AnyTlsStream<TlsStream> {
    /// Sends auth, settings, `SYN` and the target address, then returns the
    /// framed stream.
    async fn open(
        mut tls: TlsStream,
        target: &Target,
        password: &SecretString,
        padding: &PaddingScheme,
    ) -> Result<Self, OutboundError> {
        let address = super::encode_socks_address(&target.address, target.port)?;

        let padding0 = padding.padding0_len();
        let mut auth = Vec::with_capacity(32 + 2 + usize::from(padding0));
        auth.extend_from_slice(&Sha256::digest(password.expose().as_bytes()));
        auth.extend_from_slice(&padding0.to_be_bytes());
        auth.resize(auth.len() + usize::from(padding0), 0);
        tls.write_all(&auth).await?;
        tls.flush().await?;

        let settings = format!(
            "v=2\nclient={CLIENT_METADATA}\npadding-md5={}",
            padding.md5()
        );
        let mut initial = Vec::with_capacity(FRAME_HEADER * 3 + settings.len() + address.len());
        push_frame(&mut initial, CMD_SETTINGS, 0, settings.as_bytes())?;
        push_frame(&mut initial, CMD_SYN, STREAM_ID, &[])?;
        push_frame(&mut initial, CMD_PSH, STREAM_ID, &address)?;
        for chunk in padding.apply_chunks(1, &initial) {
            tls.write_all(&chunk).await?;
        }
        tls.flush().await?;

        Ok(Self {
            inner: tls,
            stream_id: STREAM_ID,
            padding: padding.clone(),
            packet: FIRST_DATA_PACKET,
            write_queue: VecDeque::new(),
            write_offset: 0,
            write_waker: WriteWaker::default(),
            shutdown: false,
            scratch: Vec::new(),
            scratch_offset: 0,
            header: [0; FRAME_HEADER],
            header_len: 0,
            frame_cmd: CMD_WASTE,
            frame_stream: 0,
            frame_len: 0,
            frame_payload: Vec::new(),
            decoded: Vec::new(),
            decoded_offset: 0,
            eof: false,
        })
    }
}

impl<S> AnyTlsStream<S> {
    /// Queues one frame and applies padding for the current write index.
    fn queue_frame(&mut self, cmd: u8, stream: u32, data: &[u8]) -> Result<(), AnyTlsError> {
        let mut frame = Vec::with_capacity(FRAME_HEADER + data.len());
        push_frame(&mut frame, cmd, stream, data)?;
        let packet = self.packet;
        self.packet = self.packet.saturating_add(1);
        for chunk in self.padding.apply_chunks_owned(packet, frame) {
            self.write_queue.push_back(chunk);
        }
        Ok(())
    }

    fn poll_write_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>
    where
        S: AsyncWrite + Unpin,
    {
        while let Some(front) = self.write_queue.front() {
            while self.write_offset < front.len() {
                match Pin::new(&mut self.inner).poll_write(cx, &front[self.write_offset..]) {
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "TLS stream accepted no bytes",
                        )));
                    }
                    Poll::Ready(Ok(written)) => self.write_offset += written,
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Pending => return Poll::Pending,
                }
            }
            self.write_queue.pop_front();
            self.write_offset = 0;
        }
        Poll::Ready(Ok(()))
    }

    fn decoded_len(&self) -> usize {
        self.decoded.len() - self.decoded_offset
    }

    /// Parses as many complete frames from `scratch` as available.
    fn drain_scratch(&mut self) -> Result<(), AnyTlsError> {
        loop {
            if self.header_len < FRAME_HEADER {
                let available = self.scratch.len() - self.scratch_offset;
                let take = (FRAME_HEADER - self.header_len).min(available);
                if take > 0 {
                    let end = self.scratch_offset + take;
                    let start = self.header_len;
                    self.header[start..start + take]
                        .copy_from_slice(&self.scratch[self.scratch_offset..end]);
                    self.header_len += take;
                    self.scratch_offset = end;
                }
                if self.header_len < FRAME_HEADER {
                    return Ok(());
                }
                self.frame_cmd = self.header[0];
                self.frame_stream = u32::from_be_bytes([
                    self.header[1],
                    self.header[2],
                    self.header[3],
                    self.header[4],
                ]);
                self.frame_len = usize::from(u16::from_be_bytes([self.header[5], self.header[6]]));
                self.frame_payload.clear();
            }

            let available = self.scratch.len() - self.scratch_offset;
            if self.frame_payload.is_empty() && available >= self.frame_len {
                // The whole frame is in `scratch`: dispatch it directly.
                // Copying it through `frame_payload` first would double every
                // payload copy (scratch -> frame_payload -> decoded).
                let start = self.scratch_offset;
                self.scratch_offset += self.frame_len;
                let (cmd, stream, len) = (self.frame_cmd, self.frame_stream, self.frame_len);
                self.header_len = 0;
                // Take the buffer so the frame slice does not borrow `self`
                // while the dispatch mutates the other fields (padding,
                // write queue); it is put back untouched.
                let scratch = std::mem::take(&mut self.scratch);
                let result = self.handle_frame(cmd, stream, &scratch[start..start + len]);
                self.scratch = scratch;
                result?;
                continue;
            }

            let take = (self.frame_len - self.frame_payload.len()).min(available);
            if take > 0 {
                let end = self.scratch_offset + take;
                self.frame_payload
                    .extend_from_slice(&self.scratch[self.scratch_offset..end]);
                self.scratch_offset = end;
            }
            if self.frame_payload.len() < self.frame_len {
                return Ok(());
            }

            let payload = std::mem::take(&mut self.frame_payload);
            self.header_len = 0;
            let result = self.handle_frame(self.frame_cmd, self.frame_stream, &payload);
            self.frame_payload = payload;
            self.frame_payload.clear();
            result?;
        }
    }

    fn handle_frame(&mut self, cmd: u8, stream: u32, data: &[u8]) -> Result<(), AnyTlsError> {
        match cmd {
            CMD_PSH if stream == self.stream_id => self.decoded.extend_from_slice(data),
            CMD_FIN if stream == self.stream_id => self.eof = true,
            CMD_ALERT => {
                return Err(AnyTlsError::Alert(
                    String::from_utf8_lossy(data).trim().to_string(),
                ));
            }
            CMD_UPDATE_PADDING => {
                // A malformed update is ignored: the previous scheme stays in
                // force and the session continues.
                if let Ok(scheme) = PaddingScheme::parse(data) {
                    self.padding = scheme;
                }
            }
            CMD_SYNACK if stream == self.stream_id && !data.is_empty() => {
                return Err(AnyTlsError::Protocol(format!(
                    "server rejected the stream: {}",
                    String::from_utf8_lossy(data).trim()
                )));
            }
            CMD_HEART_REQUEST => {
                // Best effort: the response is flushed with the next write or
                // flush if the socket is not writable right now. At most one
                // heart response is kept queued: a peer that floods heart
                // requests while the write side is blocked must not grow the
                // queue without bound (the same bound as the ws pong).
                if self.write_queue.is_empty() {
                    self.queue_frame(CMD_HEART_RESPONSE, 0, &[])?;
                }
            }
            CMD_SERVER_SETTINGS => {
                // Version information only; v2 features stay optional.
            }
            // Waste, server settings, empty SYNACK and frames of other
            // streams carry nothing this MVP needs.
            _ => {}
        }
        Ok(())
    }

    /// Drops consumed bytes from `scratch`.
    ///
    /// Only compacts when it pays: a fully consumed buffer is cleared, and a
    /// small consumed prefix is left in place (the parser tracks its own
    /// offset) so a bulk transfer does not memmove the buffer on every read.
    fn compact_scratch(&mut self) {
        if self.scratch_offset == 0 {
            return;
        }
        if self.scratch_offset == self.scratch.len() {
            self.scratch.clear();
            self.scratch_offset = 0;
            return;
        }
        if self.scratch_offset >= READ_CHUNK
            || self.scratch.len() - self.scratch_offset < READ_CHUNK
        {
            self.scratch.drain(..self.scratch_offset);
            self.scratch_offset = 0;
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for AnyTlsStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let mut copied = false;
        loop {
            // Control replies queued by the parser must not deadlock the read
            // loop when the socket is writable. The inner stream keeps one
            // waker slot per direction, so the drain runs under the parked
            // writer's waker, never the reader's (T322 W3).
            if !this.write_queue.is_empty() {
                let writer = this.write_waker.poll_waker(cx);
                let mut out_cx = Context::from_waker(&writer);
                match this.poll_write_pending(&mut out_cx) {
                    // The queue went out under the writer's waker: its
                    // registration is gone, wake it.
                    Poll::Ready(Ok(())) => this.write_waker.wake(),
                    Poll::Ready(Err(_)) | Poll::Pending => {}
                }
            }

            if this.decoded_len() > 0 {
                let take = this.decoded_len().min(buf.remaining());
                buf.put_slice(&this.decoded[this.decoded_offset..this.decoded_offset + take]);
                this.decoded_offset += take;
                copied = true;
                if this.decoded_offset == this.decoded.len() {
                    this.decoded.clear();
                    this.decoded_offset = 0;
                }
                if buf.remaining() == 0 {
                    return Poll::Ready(Ok(()));
                }
                // Space is left: keep parsing frames already buffered.
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }

            if let Err(error) = this.drain_scratch() {
                return Poll::Ready(Err(io::Error::other(error)));
            }
            if this.decoded_len() > 0 {
                continue;
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }

            this.compact_scratch();
            let start = this.scratch.len();
            this.scratch.reserve(READ_CHUNK);
            let mut read_buf =
                ReadBuf::uninit(&mut this.scratch.spare_capacity_mut()[..READ_CHUNK]);
            let poll = Pin::new(&mut this.inner).poll_read(cx, &mut read_buf);
            let filled = read_buf.filled().len();
            // SAFETY: the inner read initialised exactly `filled` bytes of
            // the spare capacity it was handed.
            unsafe { this.scratch.set_len(start + filled) };
            match poll {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => {
                    // Nothing new arrived; if a complete frame is waiting it
                    // was already drained above.
                    return if copied {
                        Poll::Ready(Ok(()))
                    } else {
                        Poll::Pending
                    };
                }
            }
            if filled == 0 {
                if this.scratch.is_empty() && this.header_len == 0 {
                    this.eof = true;
                    return Poll::Ready(Ok(()));
                }
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "AnyTLS stream ended in the middle of a frame",
                )));
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for AnyTlsStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.write_waker.register(cx);
        if this.shutdown {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "AnyTLS stream is shut down",
            )));
        }
        if !this.write_queue.is_empty() {
            match this.poll_write_pending(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let take = buf.len().min(MAX_FRAME_PAYLOAD);
        if let Err(error) = this.queue_frame(CMD_PSH, this.stream_id, &buf[..take]) {
            return Poll::Ready(Err(io::Error::other(error)));
        }
        // The frame is buffered; flushing continues on the next write, flush
        // or shutdown.
        let _ = this.poll_write_pending(cx);
        Poll::Ready(Ok(take))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.write_waker.register(cx);
        match this.poll_write_pending(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_flush(cx),
            other => other,
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.write_waker.register(cx);
        if !this.shutdown {
            this.shutdown = true;
            if let Err(error) = this.queue_frame(CMD_FIN, this.stream_id, &[]) {
                return Poll::Ready(Err(io::Error::other(error)));
            }
        }
        match this.poll_write_pending(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_shutdown(cx),
            other => other,
        }
    }
}

/// Appends one frame; `data` longer than the u16 length field is rejected.
fn push_frame(out: &mut Vec<u8>, cmd: u8, stream: u32, data: &[u8]) -> Result<(), AnyTlsError> {
    let len = u16::try_from(data.len()).map_err(|_| {
        AnyTlsError::Protocol(format!("frame payload of {} bytes exceeds u16", data.len()))
    })?;
    out.push(cmd);
    out.extend_from_slice(&stream.to_be_bytes());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(data);
    Ok(())
}
