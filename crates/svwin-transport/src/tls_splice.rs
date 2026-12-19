//! Plain TLS stream with XTLS Vision downlink splice support.
//!
//! `tokio-rustls` owns the socket and reads ahead into rustls' deframer, so
//! after a Vision `command = 2` block the raw inner TLS bytes that follow the
//! outer record may already sit inside rustls and could no longer be
//! recovered. This adapter therefore feeds the outer TLS layer exactly one
//! record at a time (the same discipline as the REALITY stream) and, when the
//! VLESS layer requests it, hands the untouched socket over to raw copy.
//!
//! Only the Vision flow needs this: a plain TLS VLESS connection without
//! Vision never switches the downlink.

use std::io::{self, IoSlice, Read, Write};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use rustls::ClientConnection;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

use crate::reality::DownlinkSplice;
use crate::tls::{PooledTlsBuffer, TlsError, global_tls_buffer_pool};

/// Socket read buffer of the adapter (one read syscall may return several
/// TLS records; the record feed below still hands them to rustls one by one).
const READ_CHUNK: usize = 64 * 1024;

/// How much of the outer TLS record currently being fed to rustls is left.
///
/// Records are fed header first (byte by byte, so a partially fed header is
/// never mistaken for payload), then payload up to the record length. After
/// a Vision direct-copy command the bytes that follow the last outer record
/// are raw inner TLS records; guessing a length from mid-record bytes used
/// to feed them into rustls, losing or corrupting the inner stream.
enum RecordFeed {
    /// Reading the 5-byte record header; `filled` bytes are already in.
    Header { filled: usize, bytes: [u8; 5] },
    /// Reading the record payload; `remaining` bytes are still to feed.
    Body { remaining: usize },
}

impl Default for RecordFeed {
    fn default() -> Self {
        Self::Header {
            filled: 0,
            bytes: [0; 5],
        }
    }
}

/// Bytes that must be delivered before the raw socket once the downlink is
/// spliced: plaintext already decrypted by TLS, and raw bytes already read
/// from the socket into [`SplicedTlsStream::read_buf`].
struct RawDownlink {
    pending: PooledTlsBuffer,
    offset: usize,
}

/// Sync [`Write`] over the async socket for `write_tls`: `Poll::Pending`
/// becomes `WouldBlock`, which rustls reads as "retry this chunk later".
struct PollWriteAdapter<'a, 'c, S> {
    sock: &'a mut S,
    cx: &'a mut Context<'c>,
}

impl<S: AsyncWrite + Unpin> Write for PollWriteAdapter<'_, '_, S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match Pin::new(&mut *self.sock).poll_write(self.cx, buf) {
            Poll::Ready(result) => result,
            Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
        }
    }

    fn write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        match Pin::new(&mut *self.sock).poll_write_vectored(self.cx, bufs) {
            Poll::Ready(result) => result,
            Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match Pin::new(&mut *self.sock).poll_flush(self.cx) {
            Poll::Ready(result) => result,
            Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
        }
    }
}

/// TLS stream produced by a plain rustls handshake, with the Vision splice
/// switch shared with the VLESS layer.
pub struct SplicedTlsStream<S = TcpStream> {
    conn: ClientConnection,
    sock: S,
    /// Socket read buffer from the process-wide TLS buffer pool.
    read_buf: PooledTlsBuffer,
    read_start: usize,
    read_end: usize,
    /// Vision direct-copy switch, shared with the VLESS layer.
    splice: Arc<DownlinkSplice>,
    /// Set when the downlink switched to raw copy.
    raw: Option<RawDownlink>,
    /// Position inside the outer TLS record being handed to rustls.
    feed: RecordFeed,
}

impl<S> SplicedTlsStream<S> {
    pub fn new(sock: S, conn: ClientConnection) -> Self {
        Self {
            conn,
            sock,
            read_buf: global_tls_buffer_pool().acquire(READ_CHUNK),
            read_start: 0,
            read_end: 0,
            splice: DownlinkSplice::new(),
            raw: None,
            feed: RecordFeed::default(),
        }
    }

    /// ALPN protocol negotiated during the handshake, if any.
    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        self.conn.alpn_protocol()
    }

    /// Handle the VLESS layer uses to request the Vision direct-copy switch.
    pub fn downlink_splice(&self) -> Arc<DownlinkSplice> {
        Arc::clone(&self.splice)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> SplicedTlsStream<S> {
    /// Drives the TLS handshake to completion.
    ///
    /// Both directions are driven: when the write side is blocked, the
    /// handshake can still progress by reading the peer's flight.
    pub async fn handshake(&mut self) -> io::Result<()> {
        std::future::poll_fn(|cx| {
            loop {
                match self.poll_flush_tls(cx) {
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Ready(Ok(())) => {}
                    Poll::Pending => {
                        if !self.conn.wants_read() {
                            return Poll::Pending;
                        }
                        match self.poll_read_tls(cx) {
                            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                            Poll::Ready(Ok(())) => continue,
                            Poll::Pending => return Poll::Pending,
                        }
                    }
                }
                if !self.conn.is_handshaking() {
                    return Poll::Ready(Ok(()));
                }
                match self.poll_read_tls(cx) {
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Ready(Ok(())) => {}
                    Poll::Pending => return Poll::Pending,
                }
            }
        })
        .await
    }

    fn poll_flush_tls(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            if !self.conn.wants_write() {
                return Poll::Ready(Ok(()));
            }
            let result = {
                let mut writer = PollWriteAdapter {
                    sock: &mut self.sock,
                    cx: &mut *cx,
                };
                self.conn.write_tls(&mut writer)
            };
            match result {
                Ok(0) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Ok(_) => {}
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => return Poll::Pending,
                Err(err) => return Poll::Ready(Err(err)),
            }
        }
    }

    fn poll_read_tls(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.conn.wants_read() {
            return Poll::Ready(Ok(()));
        }
        if self.read_start == self.read_end {
            let mut buf = ReadBuf::new(&mut self.read_buf);
            ready!(Pin::new(&mut self.sock).poll_read(cx, &mut buf))?;
            let n = buf.filled().len();
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            self.read_start = 0;
            self.read_end = n;
        }
        let available = &self.read_buf[self.read_start..self.read_end];
        if available.is_empty() {
            return Poll::Ready(Ok(()));
        }
        let feed = match &mut self.feed {
            RecordFeed::Header { filled, bytes } => {
                bytes[*filled] = available[0];
                1
            }
            RecordFeed::Body { remaining } => (*remaining).min(available.len()),
        };
        let consumed = self
            .conn
            .read_tls(&mut &available[..feed])
            .map_err(io::Error::other)?;
        self.read_start += consumed;
        match &mut self.feed {
            RecordFeed::Header { filled, bytes } => {
                *filled += consumed;
                if *filled == 5 {
                    let len = usize::from(u16::from_be_bytes([bytes[3], bytes[4]]));
                    self.feed = RecordFeed::Body { remaining: len };
                }
            }
            RecordFeed::Body { remaining } => {
                *remaining -= consumed;
                if *remaining == 0 {
                    self.feed = RecordFeed::default();
                }
            }
        }
        self.conn.process_new_packets().map_err(io::Error::other)?;
        Poll::Ready(Ok(()))
    }

    /// Switches the downlink to raw copy once the VLESS layer requested it.
    ///
    /// Returns whether the stream is in raw mode afterwards. Plaintext that
    /// TLS already decrypted, and raw bytes already read from the socket, are
    /// queued in order before the untouched socket stream.
    fn enter_raw_if_requested(&mut self) -> bool {
        if self.raw.is_some() {
            return true;
        }
        if !self.splice.requested() {
            return false;
        }
        let mut pending = global_tls_buffer_pool().acquire(0);
        let mut scratch = [0u8; 4096];
        loop {
            match self.conn.reader().read(&mut scratch) {
                Ok(0) => break,
                Ok(read) => pending.as_vec_mut().extend_from_slice(&scratch[..read]),
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                Err(_) => break,
            }
        }
        pending
            .as_vec_mut()
            .extend_from_slice(&self.read_buf[self.read_start..self.read_end]);
        self.read_start = 0;
        self.read_end = 0;
        self.raw = Some(RawDownlink { pending, offset: 0 });
        true
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for SplicedTlsStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.enter_raw_if_requested() {
            let raw = this.raw.as_mut().expect("raw mode was just entered");
            if raw.offset < raw.pending.len() {
                let take = buf.remaining().min(raw.pending.len() - raw.offset);
                buf.put_slice(&raw.pending[raw.offset..raw.offset + take]);
                raw.offset += take;
                return Poll::Ready(Ok(()));
            }
            return Pin::new(&mut this.sock).poll_read(cx, buf);
        }
        loop {
            match this.conn.reader().read(buf.initialize_unfilled()) {
                // rustls reports a clean EOF (peer close_notify) as Ok(0).
                Ok(0) => return Poll::Ready(Ok(())),
                Ok(n) => {
                    buf.advance(n);
                    return Poll::Ready(Ok(()));
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
                Err(err) => return Poll::Ready(Err(err)),
            }
            if !this.conn.wants_read() {
                ready!(this.poll_flush_tls(cx))?;
                continue;
            }
            ready!(this.poll_read_tls(cx))?;
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for SplicedTlsStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let n = this.conn.writer().write(buf)?;
        match this.poll_flush_tls(cx) {
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            // Bytes were already consumed: never report Pending after this.
            _ if n > 0 => Poll::Ready(Ok(n)),
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => Poll::Ready(this.conn.writer().write(buf)),
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if bufs.iter().all(|buf| buf.is_empty()) {
            return Poll::Ready(Ok(0));
        }
        let n = this.conn.writer().write_vectored(bufs)?;
        match this.poll_flush_tls(cx) {
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            _ if n > 0 => Poll::Ready(Ok(n)),
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => Poll::Ready(this.conn.writer().write_vectored(bufs)),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().poll_flush_tls(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.conn.send_close_notify();
        ready!(this.poll_flush_tls(cx))?;
        Pin::new(&mut this.sock).poll_shutdown(cx)
    }
}

/// Performs the TLS handshake and returns the splice-capable stream.
///
/// Same configuration, trust and resumption behaviour as the `tokio-rustls`
/// [`connect_tls`](crate::tls::connect_tls) family; only the stream type and
/// the record-at-a-time feed differ.
pub async fn connect_tls_spliced(
    tcp: TcpStream,
    opts: &crate::tls::TlsClientOptions,
    roots: Option<Vec<rustls::pki_types::CertificateDer<'static>>>,
    resume: bool,
) -> Result<SplicedTlsStream<TcpStream>, TlsError> {
    let config = crate::tls::client_config_for(tcp.peer_addr()?, opts, roots, resume)?;
    let server_name = crate::tls::server_name_for(opts)?;
    let conn = ClientConnection::new(config, server_name)
        .map_err(|err| TlsError::Handshake(rustls::Error::General(err.to_string())))?;
    let mut stream = SplicedTlsStream::new(tcp, conn);
    stream
        .handshake()
        .await
        .map_err(crate::tls::map_handshake_error)?;
    Ok(stream)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use rustls::ServerConfig;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    use super::*;
    use crate::tls::TlsClientOptions;

    fn generate_cert(name: &str) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
        let certified = rcgen::generate_simple_self_signed(vec![name.to_owned()])
            .expect("generate certificate");
        (
            certified.cert.der().clone(),
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                certified.signing_key.serialize_der(),
            )),
        )
    }

    fn server_config(
        cert: CertificateDer<'static>,
        key: PrivateKeyDer<'static>,
    ) -> Arc<ServerConfig> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        Arc::new(
            ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .expect("valid server versions")
                .with_no_client_auth()
                .with_single_cert(vec![cert], key)
                .expect("valid server certificate"),
        )
    }

    /// After a splice request the stream delivers the raw bytes the server
    /// writes outside TLS, without losing bytes already read ahead.
    #[tokio::test]
    async fn raw_downlink_after_splice_request() {
        let (cert, key) = generate_cert("localhost");
        let config = server_config(cert.clone(), key);
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local addr");
        let acceptor = TlsAcceptor::from(config);
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.expect("accept");
            let mut tls = acceptor.accept(tcp).await.expect("server handshake");
            tls.write_all(b"hello").await.expect("outer write");
            tls.flush().await.expect("outer flush");
            // Switch the server to raw: the next bytes are inner TLS
            // records sent without the outer layer.
            let (raw, _) = tls.get_mut();
            raw.write_all(b"RAWINNER").await.expect("raw write");
            raw.flush().await.expect("raw flush");
            std::future::pending::<()>().await;
        });
        let tcp = TcpStream::connect(addr).await.expect("connect");
        let opts = TlsClientOptions {
            server_name: Some("localhost".to_owned()),
            ..TlsClientOptions::default()
        };
        let mut client = connect_tls_spliced(tcp, &opts, Some(vec![cert]), false)
            .await
            .expect("client handshake");
        let mut plain = [0u8; 5];
        client.read_exact(&mut plain).await.expect("outer read");
        assert_eq!(&plain, b"hello");
        client.downlink_splice().request();
        let mut raw = [0u8; 8];
        client.read_exact(&mut raw).await.expect("raw read");
        assert_eq!(&raw, b"RAWINNER");
    }
}
