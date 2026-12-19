//! Minimal tokio adapter over `shaped_rustls::ClientConnection`.
//!
//! `tokio-rustls` is tied to upstream rustls types, so the REALITY transport
//! uses this adapter instead (design: `docs/design/reality.md` §2.5).

use std::io::{self, BufRead, Read, Write};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::task::{Context, Poll, Waker, ready};

use shaped_rustls::ClientConnection;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::tls::{PooledTlsBuffer, global_tls_buffer_pool};
use crate::zc_tx::{RustlsWrite, ZcStats, ZcTx};

use super::verifier::HandshakeTranscript;

/// Socket read buffer of the TLS adapter.
///
/// One read syscall can return several TLS records (a record is at most 16
/// KiB); [`RecordFeed`] still feeds rustls exactly one outer record at a time,
/// so record boundaries (and the Vision splice) stay intact while the syscall
/// count per byte drops with the buffer size.
const READ_CHUNK: usize = 64 * 1024;

/// RFC 8446 §4.1.3 magic ServerHello random of a HelloRetryRequest.
const HELLO_RETRY_REQUEST_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

/// What a reassembled server handshake message turned out to be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ServerHelloKind {
    /// A HelloRetryRequest: not the final ServerHello, keep capturing.
    Retry,
    /// The final TLS 1.3 ServerHello.
    Final,
}

/// Validates a ServerHello handshake message (header included) and classifies
/// it as a HelloRetryRequest or the final TLS 1.3 ServerHello.
///
/// The ML-DSA-65 check hashes the raw bytes, so this only decides *which*
/// message to record; the message is stored unchanged. A truncated or
/// malformed message is an error, never a panic or a bogus transcript entry.
fn parse_server_hello(message: &[u8]) -> Result<ServerHelloKind, &'static str> {
    if message.len() < 4 {
        return Err("truncated handshake header");
    }
    if message[0] != 2 {
        return Err("not a ServerHello");
    }
    let length = u32::from_be_bytes([0, message[1], message[2], message[3]]) as usize;
    if message.len() < 4 + length {
        return Err("truncated ServerHello");
    }
    let body = &message[4..4 + length];
    if body.len() < 34 {
        return Err("truncated ServerHello body");
    }
    if body[..2] != [0x03, 0x03] {
        return Err("unexpected legacy version");
    }
    let is_retry = body[2..34] == HELLO_RETRY_REQUEST_RANDOM;
    let mut pos = 34;
    let session_id_len = usize::from(*body.get(pos).ok_or("missing session id length")?);
    pos += 1;
    if body.len() < pos + session_id_len + 3 {
        return Err("truncated ServerHello");
    }
    pos += session_id_len + 2 + 1; // session id, cipher suite, compression
    if body.len() < pos + 2 {
        return Err("missing extensions length");
    }
    let extensions_len = usize::from(u16::from_be_bytes([body[pos], body[pos + 1]]));
    pos += 2;
    if body.len() != pos + extensions_len {
        return Err("extensions length mismatch");
    }
    let extensions = &body[pos..];
    let mut supported_versions = false;
    let mut key_share = None;
    let mut offset = 0;
    while offset < extensions.len() {
        if extensions.len() < offset + 4 {
            return Err("truncated extension header");
        }
        let typ = u16::from_be_bytes([extensions[offset], extensions[offset + 1]]);
        let len = usize::from(u16::from_be_bytes([
            extensions[offset + 2],
            extensions[offset + 3],
        ]));
        let payload = extensions
            .get(offset + 4..offset + 4 + len)
            .ok_or("truncated extension")?;
        match typ {
            0x002b => {
                if payload != [0x03, 0x04] {
                    return Err("ServerHello is not TLS 1.3");
                }
                supported_versions = true;
            }
            0x0033 => key_share = Some(payload),
            _ => {}
        }
        offset += 4 + len;
    }
    if !supported_versions {
        return Err("missing supported_versions");
    }
    if is_retry {
        // A HelloRetryRequest's key share is just the selected group.
        if let Some(payload) = key_share
            && payload.len() != 2
        {
            return Err("malformed HelloRetryRequest key share");
        }
        return Ok(ServerHelloKind::Retry);
    }
    let key_share = key_share.ok_or("missing key share")?;
    if key_share.len() < 4 {
        return Err("malformed key share");
    }
    // A ServerHello carries exactly one KeyShareEntry (RFC 8446 §4.2.8):
    // group(u16) | key_exchange length(u16) | key_exchange. There is no list
    // length here (that is the ClientHello shape); reading the group as one
    // rejected every real ServerHello and left the ML-DSA-65 transcript
    // without its ServerHello half.
    let share_len = usize::from(u16::from_be_bytes([key_share[2], key_share[3]]));
    if key_share.len() != 4 + share_len {
        return Err("key share length mismatch");
    }
    Ok(ServerHelloKind::Final)
}

/// Cross-layer switch for the XTLS Vision direct-copy mode.
///
/// The Vision unpadder (in `svwin-core`) sees the `command = 2` padding block
/// and requests the downlink switch; the TLS stream owns the socket and
/// performs it on its next read. Xray does the same: after that command the
/// server writes the inner TLS records raw, without the outer TLS layer.
///
/// The same handle carries the uplink half of the switch: the Vision padder
/// sends `command = 2` on the uplink and requests the raw uplink once that
/// block has left the outer TLS. Only a transport that owns its socket below
/// the outer TLS can do it ([`Self::with_raw_uplink`]); the plain-TLS adapter
/// keeps the downlink-only default, so the padder never asks for a raw uplink
/// it cannot get.
#[derive(Debug, Default)]
pub struct DownlinkSplice {
    requested: AtomicBool,
    /// The downlink is still inside the Vision padding phase: a command
    /// block that requests the raw switch may still arrive. While set, the
    /// TLS adapter returns after each delivered plaintext chunk instead of
    /// reading ahead into the next outer record, so the VLESS layer gets to
    /// process the command before more bytes of the stream are consumed
    /// (the record after the command is already raw; feeding it into the
    /// outer TLS parser fails to decrypt it, T425).
    watching: AtomicBool,
    /// The VLESS layer queued the uplink `command = 2` block and wants the
    /// transport to switch its uplink writer to raw copy.
    uplink_requested: AtomicBool,
    /// This transport can carry a raw uplink: it owns the socket below the
    /// outer TLS (`RealityStream`). Static for the connection, not a
    /// per-client decision.
    uplink_capable: bool,
}

impl DownlinkSplice {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Handle of a transport that owns its socket below the outer TLS and can
    /// therefore switch the uplink to raw copy on a Vision `command = 2`.
    pub fn with_raw_uplink() -> Arc<Self> {
        Arc::new(Self {
            uplink_capable: true,
            ..Self::default()
        })
    }

    /// Asks the TLS stream to stop decrypting the downlink.
    pub fn request(&self) {
        self.requested.store(true, Ordering::Release);
    }

    /// Whether a raw downlink switch was requested.
    pub fn requested(&self) -> bool {
        self.requested.load(Ordering::Acquire)
    }

    /// Marks the downlink as still inside the Vision padding phase.
    pub fn watch(&self) {
        self.watching.store(true, Ordering::Release);
    }

    /// The padding phase is over: full read-ahead is safe again.
    pub fn unwatch(&self) {
        self.watching.store(false, Ordering::Release);
    }

    /// Whether the TLS layer must yield after each delivered plaintext
    /// chunk because a Vision command may still be pending.
    pub fn watching(&self) -> bool {
        self.watching.load(Ordering::Acquire)
    }

    /// Whether this transport can switch its uplink to raw copy at all.
    pub fn raw_uplink_supported(&self) -> bool {
        self.uplink_capable
    }

    /// Asks the transport to switch the uplink writer to raw copy.
    ///
    /// Called only after the `command = 2` block was fully flushed through
    /// the outer TLS: the peer stops decrypting at that point, and TCP order
    /// is the only thing keeping the inner TLS stream intact.
    pub fn request_uplink(&self) {
        self.uplink_requested.store(true, Ordering::Release);
    }

    /// Whether the uplink raw switch was requested.
    pub fn uplink_requested(&self) -> bool {
        self.uplink_requested.load(Ordering::Acquire)
    }
}

/// How much of the outer TLS record currently being fed to rustls is left.
///
/// Records are fed header first (byte by byte, so a partially fed header is
/// never mistaken for payload), then payload up to the record length.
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
/// from the socket into [`RealityStream::read_buf`].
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

    fn write_vectored(&mut self, bufs: &[io::IoSlice<'_>]) -> io::Result<usize> {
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

/// Remembers the waker of the task waiting for write readiness (T367).
///
/// The socket under this adapter keeps one waker slot per direction. The
/// read path sometimes has to push TLS bytes out (a handshake that cannot
/// read before it has written); polling the socket with the reader's waker
/// would overwrite a parked writer's registration, and under
/// `tokio::io::split` the writer would never wake again. Same invariant as
/// the T322 fixes in `svwin-core`.
#[derive(Default)]
struct WriteWaker {
    waker: Option<Waker>,
}

impl WriteWaker {
    /// Records the waker of the current write poll.
    fn register(&mut self, cx: &Context<'_>) {
        match &self.waker {
            Some(waker) if waker.will_wake(cx.waker()) => {}
            _ => self.waker = Some(cx.waker().clone()),
        }
    }

    /// The waker to poll write-side work with: the waiting writer's when one
    /// is parked, the caller's otherwise.
    fn poll_waker(&self, cx: &Context<'_>) -> Waker {
        self.waker.clone().unwrap_or_else(|| cx.waker().clone())
    }

    /// Wakes a parked writer after the read path finished its write work.
    fn wake(&mut self) {
        if let Some(waker) = self.waker.take() {
            waker.wake();
        }
    }
}

/// TLS stream produced by a REALITY handshake.
pub struct RealityStream<S = tokio::net::TcpStream> {
    conn: ClientConnection,
    /// Zero-copy TX adapter (T294). Declared before `sock` so its `Drop`
    /// settles completions while the socket is still open.
    zc_tx: Option<ZcTx>,
    sock: S,
    /// Waker of the task waiting for write readiness (T367).
    write_waker: WriteWaker,
    /// Socket read buffer from the process-wide TLS buffer pool: returned
    /// on drop and reused by the next connection instead of a fresh 64 KiB
    /// allocation per connection (T221).
    read_buf: PooledTlsBuffer,
    read_start: usize,
    read_end: usize,
    /// Vision direct-copy switch, shared with the VLESS layer.
    splice: Arc<DownlinkSplice>,
    /// Set when the downlink switched to raw copy.
    raw: Option<RawDownlink>,
    /// Set when the uplink switched to raw copy: after the Vision
    /// `command = 2` block left the outer TLS, writes bypass rustls.
    uplink_raw: bool,
    /// Position inside the outer TLS record being handed to rustls.
    feed: RecordFeed,
    /// Captures the raw ServerHello for the ML-DSA-65 certificate check.
    server_hello: Option<ServerHelloCapture>,
    /// Monotonic count of socket bytes read or written by this stream. The
    /// handshake idle deadline resets while it grows (T274).
    progress: Arc<AtomicU64>,
}

/// Upper bound on the handshake bytes [`ServerHelloCapture`] reassembles.
///
/// A ServerHello is one small message, and rustls itself refuses handshake
/// messages above this bound (its deframer caps handshake buffering at
/// 64 KiB). Without the cap a hostile peer could claim the 16 MiB maximum of
/// the 3-byte handshake length and make the capture hold all of it before the
/// message is complete.
const MAX_CAPTURED_HANDSHAKE: usize = 0xffff;

/// Reassembles the first handshake message from the server's TLS records.
struct ServerHelloCapture {
    transcript: HandshakeTranscript,
    /// Unparsed TLS record bytes.
    records: Vec<u8>,
    /// Reassembled handshake bytes (a message may span records).
    handshake: Vec<u8>,
    done: bool,
}

impl ServerHelloCapture {
    /// Stops capturing without recording anything: the peer sent something a
    /// ServerHello cannot be, so there is no transcript to keep.
    fn abandon(&mut self) {
        self.done = true;
        self.records.clear();
        self.handshake.clear();
    }

    fn feed(&mut self, bytes: &[u8]) {
        if self.done {
            return;
        }
        self.records.extend_from_slice(bytes);
        let mut offset = 0;
        while self.records.len() >= offset + 5 {
            let length = usize::from(u16::from_be_bytes([
                self.records[offset + 3],
                self.records[offset + 4],
            ]));
            if self.records.len() < offset + 5 + length {
                break;
            }
            // Only handshake records carry the ServerHello; change_cipher_spec
            // and alerts are skipped.
            if self.records[offset] == 22 {
                self.handshake
                    .extend_from_slice(&self.records[offset + 5..offset + 5 + length]);
            }
            offset += 5 + length;
        }
        self.records.drain(..offset);
        if self.handshake.len() >= 4 {
            let length =
                u32::from_be_bytes([0, self.handshake[1], self.handshake[2], self.handshake[3]])
                    as usize;
            if length > MAX_CAPTURED_HANDSHAKE {
                self.abandon();
                return;
            }
            if self.handshake.len() >= 4 + length {
                let message = &self.handshake[..4 + length];
                // A HelloRetryRequest is a ServerHello with the RFC 8446
                // magic random; the ML-DSA-65 check hashes the final
                // ServerHello and the retried ClientHello, so keep capturing.
                match parse_server_hello(message) {
                    Ok(ServerHelloKind::Retry) => {}
                    Ok(ServerHelloKind::Final) => {
                        self.transcript.set_server_hello(message);
                        self.done = true;
                    }
                    // A malformed message is dropped: no bogus transcript.
                    Err(_) => self.done = true,
                }
                self.records.clear();
                self.handshake.clear();
            }
        }
    }
}

impl<S> RealityStream<S> {
    pub fn new(sock: S, conn: ClientConnection) -> Self {
        Self {
            conn,
            zc_tx: None,
            sock,
            write_waker: WriteWaker::default(),
            read_buf: global_tls_buffer_pool().acquire(READ_CHUNK),
            read_start: 0,
            read_end: 0,
            splice: DownlinkSplice::with_raw_uplink(),
            raw: None,
            uplink_raw: false,
            feed: RecordFeed::default(),
            server_hello: None,
            progress: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Shared counter of socket bytes moved by this stream.
    ///
    /// A caller that bounds the handshake by an *idle* deadline reads it to
    /// tell a stalled peer from a slow but working one: any read or write
    /// advances it.
    pub(crate) fn progress(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.progress)
    }

    /// Captures the ServerHello into `transcript` for the ML-DSA-65 check.
    pub fn with_transcript(mut self, transcript: HandshakeTranscript) -> Self {
        self.server_hello = Some(ServerHelloCapture {
            transcript,
            records: Vec::new(),
            handshake: Vec::new(),
            done: false,
        });
        self
    }

    /// ALPN protocol negotiated during the handshake, if any.
    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        self.conn.alpn_protocol()
    }

    /// Consumes the stream, returning the underlying socket and the TLS
    /// connection state.
    ///
    /// Callers that only need the TLS handshake (for example a layer that
    /// takes the byte stream over afterwards) use this after [`Self::handshake`].
    pub fn into_parts(self) -> (S, ClientConnection) {
        (self.sock, self.conn)
    }

    /// Handle the VLESS layer uses to request the Vision direct-copy switch.
    pub fn downlink_splice(&self) -> Arc<DownlinkSplice> {
        Arc::clone(&self.splice)
    }
}

#[cfg(target_os = "linux")]
impl RealityStream<tokio::net::TcpStream> {
    /// Enables zero-copy TX on this stream when the kernel and socket support
    /// it (`SO_ZEROCOPY` probe, T294).
    ///
    /// A rejected probe leaves the ordinary copy path in place; the
    /// connection is never failed by it. Called after the TLS handshake so
    /// the small handshake writes keep the plain path.
    ///
    /// Off unless explicitly enabled: see
    /// [`crate::zc_tx::ZC_TX_DEFAULT`] for the measurements behind it.
    #[must_use]
    pub fn with_zc_tx(mut self) -> Self {
        if crate::zc_tx::zc_tx_enabled() {
            self = self.with_zc_tx_forced();
        }
        self
    }

    /// [`Self::with_zc_tx`] without the static default gate, for benches
    /// that measure the adapter itself (`zc_tx_bench --zc on`).
    #[doc(hidden)]
    #[must_use]
    pub fn with_zc_tx_forced(mut self) -> Self {
        use std::os::fd::AsRawFd as _;
        self.zc_tx = ZcTx::probe(self.sock.as_raw_fd());
        self
    }
}

#[cfg(target_os = "linux")]
impl<S> RealityStream<S> {
    /// Zero-copy TX counters, when the adapter is active on this stream.
    #[must_use]
    pub fn zc_tx_stats(&self) -> Option<ZcStats> {
        self.zc_tx.as_ref().map(ZcTx::stats)
    }

    /// Zero-copy buffers the kernel still references, when the adapter is
    /// active. Test observability: completions arrive asynchronously, so a
    /// test must wait for this to reach zero before asserting on leaks.
    #[cfg(test)]
    fn zc_tx_in_flight(&self) -> Option<usize> {
        self.zc_tx.as_ref().map(ZcTx::in_flight)
    }
}

/// Lets the zero-copy adapter drive rustls' ciphertext buffer.
impl RustlsWrite for ClientConnection {
    fn wants_write(&self) -> bool {
        // Explicit `Deref` to `ConnectionCommon`: `self.wants_write()` would
        // resolve to this trait method and recurse.
        std::ops::Deref::deref(self).wants_write()
    }

    fn write_tls(&mut self, writer: &mut dyn Write) -> io::Result<usize> {
        std::ops::DerefMut::deref_mut(self).write_tls(writer)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> RealityStream<S> {
    /// Drives the TLS handshake to completion.
    ///
    /// Both directions are driven: when the write side is blocked (small
    /// socket buffer, peer not reading yet) the handshake can still progress
    /// by reading the peer's flight, which in turn unblocks the peer's writes.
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
        // With a probed zero-copy adapter (T294), rustls' ciphertext is
        // gathered into 64 KiB chunks owned by the adapter and handed to the
        // kernel with MSG_ZEROCOPY; completions release the buffers. The
        // adapter falls back to the ordinary write path per chunk when the
        // kernel refuses, so this branch is always safe once probed.
        #[cfg(target_os = "linux")]
        if self.zc_tx.is_some() {
            let Self {
                zc_tx,
                sock,
                conn,
                progress,
                ..
            } = self;
            let zc_tx = zc_tx.as_mut().expect("checked above");
            return zc_tx.poll_flush_rustls(sock, cx, conn, progress);
        }
        // Stream ciphertext chunks straight from rustls to the socket (the
        // same adapter shape `tokio-rustls` uses) instead of copying each
        // record into a per-connection `pending_out` Vec first: one copy
        // and its growth allocations per write disappear (T221). Partial
        // writes are safe: rustls consumes only the byte count the adapter
        // reports via `write`/`write_vectored`, and a `WouldBlock` error
        // leaves the chunk unconsumed for the next poll.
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
                Ok(written) => {
                    self.progress.fetch_add(written as u64, Ordering::Relaxed);
                }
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
            self.progress.fetch_add(n as u64, Ordering::Relaxed);
            self.read_start = 0;
            self.read_end = n;
        }
        // Feed exactly one outer TLS record at a time, tracking its boundary
        // ourselves: `read_tls` may consume fewer bytes than offered (its
        // internal buffer starts at 4 KiB), and the remainder of a record must
        // never be re-interpreted as a new record header. After a Vision
        // direct-copy command the bytes that follow the last outer record are
        // raw inner TLS records; guessing a length from mid-record bytes used
        // to feed them into rustls, losing or corrupting the inner stream.
        let available = &self.read_buf[self.read_start..self.read_end];
        if available.is_empty() {
            return Poll::Ready(Ok(()));
        }
        // Feed exactly one outer TLS record at a time, tracking its boundary
        // ourselves: `read_tls` may consume fewer bytes than offered (its
        // internal buffer starts at 4 KiB), and the remainder of a record
        // must never be re-interpreted as a new record header. After a Vision
        // direct-copy command the bytes that follow the last outer record
        // are raw inner TLS records; guessing a length from mid-record bytes
        // used to feed them into rustls, losing or corrupting the inner
        // stream.
        let feed = match &mut self.feed {
            RecordFeed::Header { filled, bytes } => {
                // Feed as much of the header as is already buffered: it is
                // copied into `bytes` anyway, and one call per byte made five
                // deframer/`process_new_packets` passes per record (T369).
                let take = (5 - *filled).min(available.len());
                bytes[*filled..*filled + take].copy_from_slice(&available[..take]);
                take
            }
            RecordFeed::Body { remaining } => (*remaining).min(available.len()),
        };
        let consumed = self
            .conn
            .read_tls(&mut &available[..feed])
            .map_err(io::Error::other)?;
        // The capture sees exactly the bytes rustls consumed, never the raw
        // inner TLS records after a Vision direct-copy switch.
        if let Some(capture) = self.server_hello.as_mut() {
            capture.feed(&available[..consumed]);
        }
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
        // Only switch at an outer TLS record boundary. The Vision command
        // that requests the switch arrives in the plaintext of one record,
        // but the stream may already be partially through feeding the next
        // one: the bytes after the last fully fed record are the raw
        // inner-TLS ones, the remainder of the current record is still outer
        // ciphertext. Switching mid-record handed that ciphertext to the
        // inner TLS stream as if it were raw, which surfaced as an OpenSSL
        // "record layer failure" on the inner handshake (T425).
        if !matches!(self.feed, RecordFeed::Header { filled: 0, .. }) {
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

    /// Switches the uplink to raw copy once the VLESS layer requested it.
    ///
    /// Returns whether the uplink is raw afterwards. The switch is a barrier:
    /// everything rustls still holds must reach the socket first, because the
    /// peer stops decrypting at the `command = 2` block and only TCP ordering
    /// keeps the inner TLS stream intact. Once requested, no new plaintext is
    /// accepted into rustls: it would be sent after the raw bytes started.
    fn poll_switch_uplink_raw(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        if self.uplink_raw {
            return Poll::Ready(Ok(true));
        }
        if !self.splice.uplink_requested() {
            return Poll::Ready(Ok(false));
        }
        ready!(self.poll_flush_tls(cx))?;
        self.uplink_raw = true;
        Poll::Ready(Ok(true))
    }
}

impl<S: AsyncRead + Unpin> RealityStream<S> {
    /// Delivers the raw downlink once the switch happened: plaintext queued
    /// before it first, then the untouched socket stream.
    fn poll_read_raw(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let raw = self.raw.as_mut().expect("raw mode was just entered");
        if raw.offset < raw.pending.len() {
            let take = buf.remaining().min(raw.pending.len() - raw.offset);
            buf.put_slice(&raw.pending[raw.offset..raw.offset + take]);
            raw.offset += take;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.sock).poll_read(cx, buf)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for RealityStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.enter_raw_if_requested() {
            return this.poll_read_raw(cx, buf);
        }
        // Read once: the flag only ever clears (the VLESS layer drops it when
        // the Vision padding phase ends), so a stale `true` just costs one
        // extra yield, never a correctness problem.
        let watching = this.splice.watching();
        let mut delivered = false;
        loop {
            // Fill the caller's whole buffer, not one TLS record: `Reader`
            // exposes its plaintext without copying (`fill_buf`), so several
            // decrypted records can be appended per poll instead of waking
            // the relay once per 16 KiB record. `read` would also zero the
            // caller's buffer first (`initialize_unfilled`), i.e. a memset of
            // the full 64 KiB relay buffer per record.
            let mut reader = this.conn.reader();
            match reader.fill_buf() {
                // rustls reports a clean EOF (peer close_notify) as Ok(0).
                Ok([]) => return Poll::Ready(Ok(())),
                Ok(chunk) => {
                    let take = chunk.len().min(buf.remaining());
                    if take == 0 {
                        return Poll::Ready(Ok(()));
                    }
                    // Copy out of the plaintext chunk, then consume it: the
                    // borrow of the chunk ends before `consume`.
                    buf.put_slice(&chunk[..take]);
                    reader.consume(take);
                    delivered = true;
                    if buf.remaining() == 0 {
                        return Poll::Ready(Ok(()));
                    }
                    if watching {
                        // A Vision command may sit in the plaintext just
                        // delivered: let the VLESS layer process it before
                        // any further outer record is fed (T425).
                        return Poll::Ready(Ok(()));
                    }
                    continue;
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
                Err(err) => {
                    // Never report an error after bytes were delivered: the
                    // caller must see them first (std `Read` contract).
                    return if delivered {
                        Poll::Ready(Ok(()))
                    } else {
                        Poll::Ready(Err(err))
                    };
                }
            }
            if !this.conn.wants_read() {
                // No plaintext pending and the peer has not closed: only a
                // handshake that still wants to write can be in this state.
                //
                // The socket keeps one waker slot per direction. Push the
                // TLS bytes under the parked writer's waker, never the
                // reader's, or a writer parked on the socket loses its
                // registration under `tokio::io::split` (T367).
                if this.uplink_raw {
                    // The outer TLS is abandoned after the uplink switch:
                    // never write into it again, and it can deliver nothing
                    // new (a clean close was reported as EOF above).
                    return Poll::Ready(Ok(()));
                }
                let writer = this.write_waker.poll_waker(cx);
                let mut write_cx = Context::from_waker(&writer);
                match this.poll_flush_tls(&mut write_cx) {
                    Poll::Ready(Err(err)) => {
                        return if delivered {
                            Poll::Ready(Ok(()))
                        } else {
                            Poll::Ready(Err(err))
                        };
                    }
                    Poll::Ready(Ok(())) => {
                        // The flush completed under the writer's waker: its
                        // registration is gone, wake it so it can continue.
                        this.write_waker.wake();
                        continue;
                    }
                    Poll::Pending if delivered => return Poll::Ready(Ok(())),
                    Poll::Pending => return Poll::Pending,
                }
            }
            // A direct-copy request can arrive while an outer record is
            // partially fed: the Vision command sat in the plaintext of an
            // earlier record. Finish feeding the current record first (the
            // switch is only correct at a record boundary), then hand the
            // queued plaintext and the raw stream to the caller.
            if this.enter_raw_if_requested() {
                return this.poll_read_raw(cx, buf);
            }
            match this.poll_read_tls(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(err)) => {
                    return if delivered {
                        Poll::Ready(Ok(()))
                    } else {
                        Poll::Ready(Err(err))
                    };
                }
                Poll::Pending if delivered => return Poll::Ready(Ok(())),
                Poll::Pending => return Poll::Pending,
            }
            // Do not touch the write path here: polling it with this task's
            // waker would overwrite the waker the writer registered on the
            // socket's write readiness, and a full-duplex transfer would
            // deadlock (both sides waiting with nobody to wake the writer).
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for RealityStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.write_waker.register(cx);
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        match this.poll_switch_uplink_raw(cx) {
            Poll::Ready(Ok(true)) => return Pin::new(&mut this.sock).poll_write(cx, buf),
            Poll::Ready(Ok(false)) => {}
            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            Poll::Pending => return Poll::Pending,
        }
        // Accept plaintext into rustls first. Whatever `n` we return here is
        // consumed from the caller's buffer, so we must never report Pending
        // after a successful write: the AsyncWrite contract would make the
        // caller resend bytes rustls already owns (duplication).
        let n = this.conn.writer().write(buf)?;
        match this.poll_flush_tls(cx) {
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            // Bytes were already consumed: never report Pending after this.
            _ if n > 0 => Poll::Ready(Ok(n)),
            // Nothing consumed and the socket is not writable: safe to wait.
            Poll::Pending => Poll::Pending,
            // Nothing consumed but rustls' buffer was drained: retry once.
            Poll::Ready(Ok(())) => Poll::Ready(this.conn.writer().write(buf)),
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.write_waker.register(cx);
        if bufs.iter().all(|buf| buf.is_empty()) {
            return Poll::Ready(Ok(0));
        }
        match this.poll_switch_uplink_raw(cx) {
            Poll::Ready(Ok(true)) => {
                return Pin::new(&mut this.sock).poll_write_vectored(cx, bufs);
            }
            Poll::Ready(Ok(false)) => {}
            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            Poll::Pending => return Poll::Pending,
        }
        // One call buffers the whole chain (header + payload) in rustls, so
        // the following flush emits their records together instead of one
        // flush per slice.
        let n = this.conn.writer().write_vectored(bufs)?;
        match this.poll_flush_tls(cx) {
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            _ if n > 0 => Poll::Ready(Ok(n)),
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => Poll::Ready(this.conn.writer().write_vectored(bufs)),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.write_waker.register(cx);
        match this.poll_switch_uplink_raw(cx) {
            Poll::Ready(Ok(true)) => return Pin::new(&mut this.sock).poll_flush(cx),
            Poll::Ready(Ok(false)) => {}
            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            Poll::Pending => return Poll::Pending,
        }
        this.poll_flush_tls(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.write_waker.register(cx);
        match this.poll_switch_uplink_raw(cx) {
            Poll::Ready(Ok(true)) => {
                // The outer TLS is abandoned: a close_notify would reach the
                // peer's raw reader as a bogus inner record, so it is not
                // sent (Xray suppresses it too).
                ready!(Pin::new(&mut this.sock).poll_flush(cx))?;
                return Pin::new(&mut this.sock).poll_shutdown(cx);
            }
            Poll::Ready(Ok(false)) => {}
            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            Poll::Pending => return Poll::Pending,
        }
        this.conn.send_close_notify();
        ready!(this.poll_flush_tls(cx))?;
        Pin::new(&mut this.sock).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use shaped_rustls::client::danger::{
        HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
    };
    use shaped_rustls::crypto::CryptoProvider;
    use shaped_rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
    use shaped_rustls::{
        ClientConfig, DigitallySignedStruct, ServerConfig, ServerConnection, SignatureScheme,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

    use super::*;

    #[derive(Debug)]
    struct AcceptAny {
        provider: Arc<CryptoProvider>,
    }

    impl ServerCertVerifier for AcceptAny {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, shaped_rustls::Error> {
            Ok(ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, shaped_rustls::Error> {
            shaped_rustls::crypto::verify_tls12_signature(
                message,
                cert,
                dss,
                &self.provider.signature_verification_algorithms,
            )
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, shaped_rustls::Error> {
            shaped_rustls::crypto::verify_tls13_signature(
                message,
                cert,
                dss,
                &self.provider.signature_verification_algorithms,
            )
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.provider
                .signature_verification_algorithms
                .supported_schemes()
        }
    }

    const TEST_CERT: &str = "-----BEGIN CERTIFICATE-----
MIIBcjCCARigAwIBAgIUe4NmUALri2qf+9ysOFmBT/ILB9IwCgYIKoZIzj0EAwIw
FDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI2MTIxMTExMTY0N1oXDTM2MTIwODEx
MTY0N1owFDESMBAGA1UEAwwJbG9jYWxob3N0MFkwEwYHKoZIzj0CAQYIKoZIzj0D
AQcDQgAErcSGsa//fOLEu6eL2KZnZg0GBLC44D53434jhJosqfOw6PS39uBYn24Y
v9lTRrN9hDkU0d6g7iGykCb2Gecyc6NIMEYwHQYDVR0OBBYEFHEFpszj/USI8PlQ
nThkBMHmy2D0MA8GA1UdEwEB/wQFMAMBAf8wFAYDVR0RBA0wC4IJbG9jYWxob3N0
MAoGCCqGSM49BAMCA0gAMEUCIG3LGv3IaAZjhI1WrmJxBSVQvYVZm8YI2bx3wVR0
bwzbAiEAgEXxj7LvXl4ae2L1qay+KbGHWeWjN7Lznc02y/RIEaw=
-----END CERTIFICATE-----";

    const TEST_KEY: &str = "-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgcoIw+AvpoAoLq088
k8O/bIhJHPwc66RDXS56+kHllMmhRANCAAStxIaxr/984sS7p4vYpmdmDQYEsLjg
PnfjfiOEmiyp87Do9Lf24Fifbhi/2VNGs32EORTR3qDuIbKQJvYZ5zJz
-----END PRIVATE KEY-----";

    fn cert_pem_der(pem: &str) -> Vec<u8> {
        use shaped_rustls::pki_types::pem::PemObject;
        CertificateDer::from_pem_slice(pem.as_bytes())
            .expect("certificate PEM")
            .to_vec()
    }

    fn key_pem_der(pem: &str) -> Vec<u8> {
        use shaped_rustls::pki_types::pem::PemObject;
        PrivateKeyDer::from_pem_slice(pem.as_bytes())
            .expect("private key PEM")
            .secret_der()
            .to_vec()
    }

    async fn server_loop<I: AsyncRead + AsyncWrite + Unpin>(
        io: I,
        config: Arc<ServerConfig>,
    ) -> Vec<u8> {
        server_loop_after(io, config, std::time::Duration::ZERO).await
    }

    /// [`server_loop`] that stops reading for `delay` once the TLS handshake
    /// completes: a test that needs socket backpressure on the client can
    /// make the peer stall deterministically instead of hoping the scheduler
    /// fills the buffer.
    async fn server_loop_after<I: AsyncRead + AsyncWrite + Unpin>(
        mut io: I,
        config: Arc<ServerConfig>,
        delay: std::time::Duration,
    ) -> Vec<u8> {
        let Ok(mut conn) = ServerConnection::new(config) else {
            return Vec::new();
        };
        let mut received = Vec::new();
        let mut pending = Vec::new();
        let mut buf = [0u8; 4096];
        let mut stalled = delay.is_zero();
        loop {
            if !stalled && !conn.is_handshaking() {
                stalled = true;
                tokio::time::sleep(delay).await;
            }
            while conn.wants_write() {
                let mut out = Vec::new();
                if conn.write_tls(&mut out).is_err() {
                    return received;
                }
                if io.write_all(&out).await.is_err() {
                    return received;
                }
            }
            loop {
                match conn.reader().read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => received.extend_from_slice(&buf[..n]),
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                    Err(_) => return received,
                }
            }
            if !conn.wants_read() {
                return received;
            }
            if pending.is_empty() {
                match io.read(&mut buf).await {
                    Ok(0) => return received,
                    Ok(n) => pending.extend_from_slice(&buf[..n]),
                    Err(_) => return received,
                }
            }
            match conn.read_tls(&mut &pending[..]) {
                Ok(0) | Err(_) => return received,
                Ok(consumed) => {
                    pending.drain(..consumed);
                    if conn.process_new_packets().is_err() {
                        return received;
                    }
                }
            }
        }
    }

    /// Regression for the raw-downlink switch: a big outer record followed by
    /// raw inner-TLS bytes must not be fed into the outer TLS parser.
    ///
    /// `read_tls` has a 4 KiB deframer buffer at a record boundary, so a
    /// record larger than that is consumed in pieces. Guessing the next feed
    /// from mid-record bytes swallowed the raw bytes that follow the last
    /// outer record (seen as lost or undecryptable inner records).
    #[tokio::test]
    async fn raw_downlink_bytes_are_not_swallowed_by_the_tls_parser() {
        let provider = Arc::new(shaped_rustls::crypto::aws_lc_rs::default_provider());
        let cert = CertificateDer::from(cert_pem_der(TEST_CERT));
        let key = PrivateKeyDer::Pkcs8(key_pem_der(TEST_KEY).into());
        let Ok(mut server_config) = ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&shaped_rustls::version::TLS13])
            .expect("server versions")
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
        else {
            return;
        };
        server_config.send_tls13_tickets = 0;
        let mut client_config = ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&shaped_rustls::version::TLS13])
            .expect("client versions")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAny { provider }))
            .with_no_client_auth();
        client_config.resumption = shaped_rustls::client::Resumption::disabled();

        let (client_io, mut server_io) = tokio::io::duplex(64 * 1024);
        let Ok(mut server) = ServerConnection::new(Arc::new(server_config)) else {
            return;
        };
        let Ok(conn) = ClientConnection::new(
            Arc::new(client_config),
            ServerName::try_from("localhost").expect("server name"),
        ) else {
            return;
        };
        let mut client = RealityStream::new(client_io, conn);

        const MARKER: &[u8] = b"RAW-DOWNLINK-MARKER-0123456789";
        let server_task = tokio::spawn(async move {
            let mut chunk = [0u8; 4096];
            loop {
                while server.wants_write() {
                    let mut out = Vec::new();
                    server.write_tls(&mut out).expect("server write tls");
                    server_io.write_all(&out).await.expect("server write");
                }
                if !server.is_handshaking() {
                    break;
                }
                let read = server_io.read(&mut chunk).await.expect("server read");
                if read == 0 {
                    return;
                }
                let mut slice = &chunk[..read];
                while !slice.is_empty() {
                    server.read_tls(&mut slice).expect("server read tls");
                    server.process_new_packets().expect("server process");
                }
            }
            // A small record first: after it is processed rustls shrinks its
            // deframer buffer back to 4 KiB, so the next (big) record is fed
            // in pieces.
            server.writer().write_all(b"x").expect("server plaintext");
            // One outer record bigger than that 4 KiB buffer, then bytes
            // that belong to the raw copy.
            server
                .writer()
                .write_all(&[0xABu8; 8192])
                .expect("server plaintext");
            let mut out = Vec::new();
            while server.wants_write() {
                server.write_tls(&mut out).expect("server write tls");
            }
            // One write, so the raw marker lands in the same socket read as
            // the tail of the record: the parser must not see it.
            out.extend_from_slice(MARKER);
            server_io.write_all(&out).await.expect("server write");
            // Keep the stream open until the client drops it.
            while server_io.read(&mut chunk).await.unwrap_or(0) > 0 {}
        });

        client.handshake().await.expect("client handshake");
        let mut first = [0u8; 1];
        client.read_exact(&mut first).await.expect("first byte");
        assert_eq!(first, [b'x']);
        let mut plaintext = Vec::new();
        while plaintext.len() < 8192 {
            let mut buf = [0u8; 8192];
            let read = client.read(&mut buf).await.expect("client read");
            assert!(read > 0, "eof before the record was delivered");
            plaintext.extend_from_slice(&buf[..read]);
        }
        assert_eq!(plaintext, vec![0xABu8; 8192]);

        // The VLESS layer saw the Vision direct-copy command: from now on the
        // downlink is raw and the marker must come through untouched.
        client.downlink_splice().request();
        let mut raw = [0u8; 64];
        let read = tokio::time::timeout(std::time::Duration::from_secs(5), client.read(&mut raw))
            .await
            .expect("raw marker was swallowed by the TLS parser")
            .expect("raw read");
        assert_eq!(&raw[..read], MARKER);

        drop(client);
        let _ = server_task.await;
    }

    /// Regression for the raw switch at a record boundary (T425): the Vision
    /// direct-copy request may arrive while the outer record that follows the
    /// command is only partially fed. The bytes after the last fully fed
    /// record are still outer ciphertext; switching there delivered them to
    /// the inner stream as if they were raw, which broke the inner TLS
    /// handshake ("record layer failure").
    #[tokio::test]
    async fn raw_switch_waits_for_the_outer_record_boundary() {
        let provider = Arc::new(shaped_rustls::crypto::aws_lc_rs::default_provider());
        let cert = CertificateDer::from(cert_pem_der(TEST_CERT));
        let key = PrivateKeyDer::Pkcs8(key_pem_der(TEST_KEY).into());
        let Ok(mut server_config) = ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&shaped_rustls::version::TLS13])
            .expect("server versions")
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
        else {
            return;
        };
        server_config.send_tls13_tickets = 0;
        let mut client_config = ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&shaped_rustls::version::TLS13])
            .expect("client versions")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAny { provider }))
            .with_no_client_auth();
        client_config.resumption = shaped_rustls::client::Resumption::disabled();

        let (client_io, mut server_io) = tokio::io::duplex(64 * 1024);
        let Ok(mut server) = ServerConnection::new(Arc::new(server_config)) else {
            return;
        };
        let Ok(conn) = ClientConnection::new(
            Arc::new(client_config),
            ServerName::try_from("localhost").expect("server name"),
        ) else {
            return;
        };
        let mut client = RealityStream::new(client_io, conn);

        const MARKER: &[u8] = b"RAW-DOWNLINK-MARKER-0123456789";
        const BIG: usize = 8192;
        /// Bytes of the big record's outer record written before the pause:
        /// enough to finish the small record and start feeding the big one.
        const FIRST_PART: usize = 2000;
        let server_task = tokio::spawn(async move {
            let mut chunk = [0u8; 4096];
            loop {
                while server.wants_write() {
                    let mut out = Vec::new();
                    server.write_tls(&mut out).expect("server write tls");
                    server_io.write_all(&out).await.expect("server write");
                }
                if !server.is_handshaking() {
                    break;
                }
                let read = server_io.read(&mut chunk).await.expect("server read");
                if read == 0 {
                    return;
                }
                let mut slice = &chunk[..read];
                while !slice.is_empty() {
                    server.read_tls(&mut slice).expect("server read tls");
                    server.process_new_packets().expect("server process");
                }
            }
            // A small record, then one big record: after the small one is
            // processed rustls' deframer shrinks to 4 KiB, so the big record
            // is fed in pieces.
            server.writer().write_all(&[b'A'; 60]).expect("plaintext");
            server
                .writer()
                .write_all(&[0xABu8; BIG])
                .expect("plaintext");
            let mut out = Vec::new();
            while server.wants_write() {
                server.write_tls(&mut out).expect("server write tls");
            }
            // Half of the big record only: the client delivers the small
            // record's plaintext and then parks mid-record.
            server_io
                .write_all(&out[..FIRST_PART])
                .await
                .expect("server write");
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            let mut rest = out[FIRST_PART..].to_vec();
            rest.extend_from_slice(MARKER);
            server_io.write_all(&rest).await.expect("server write");
            // Keep the stream open until the client drops it.
            while server_io.read(&mut chunk).await.unwrap_or(0) > 0 {}
        });

        client.handshake().await.expect("client handshake");
        // 100 bytes of room: exactly the 60 plaintext bytes are delivered,
        // then the read parks while the big outer record is half fed.
        let mut first = [0u8; 100];
        let read = tokio::time::timeout(std::time::Duration::from_secs(5), client.read(&mut first))
            .await
            .expect("first read timed out")
            .expect("first read");
        assert_eq!(read, 60, "only the small record's plaintext");
        assert_eq!(&first[..read], &[b'A'; 60]);

        // The VLESS layer saw the direct-copy command while the next outer
        // record was partially fed.
        client.downlink_splice().request();

        let mut collected = Vec::new();
        while collected.len() < BIG + MARKER.len() {
            let mut buf = [0u8; 9000];
            let read =
                tokio::time::timeout(std::time::Duration::from_secs(5), client.read(&mut buf))
                    .await
                    .expect("raw read timed out")
                    .expect("raw read");
            assert!(read > 0, "eof before the raw marker");
            collected.extend_from_slice(&buf[..read]);
        }
        assert_eq!(&collected[..BIG], &[0xABu8; BIG][..], "record plaintext");
        assert_eq!(&collected[BIG..], MARKER, "raw tail untouched");

        drop(client);
        let _ = server_task.await;
    }

    /// While the Vision padding phase is running, the TLS adapter must not
    /// read ahead into the bytes after the last outer record: the next record
    /// may already be raw (T425). Without the watch the raw tail is fed to the
    /// outer parser and the connection dies with a decrypt error before the
    /// VLESS layer can process the direct-copy command.
    #[tokio::test]
    async fn vision_watch_stops_read_ahead_before_the_raw_tail() {
        let provider = Arc::new(shaped_rustls::crypto::aws_lc_rs::default_provider());
        let cert = CertificateDer::from(cert_pem_der(TEST_CERT));
        let key = PrivateKeyDer::Pkcs8(key_pem_der(TEST_KEY).into());
        let Ok(mut server_config) = ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&shaped_rustls::version::TLS13])
            .expect("server versions")
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
        else {
            return;
        };
        server_config.send_tls13_tickets = 0;
        let mut client_config = ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&shaped_rustls::version::TLS13])
            .expect("client versions")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAny { provider }))
            .with_no_client_auth();
        client_config.resumption = shaped_rustls::client::Resumption::disabled();

        let (client_io, mut server_io) = tokio::io::duplex(64 * 1024);
        let Ok(mut server) = ServerConnection::new(Arc::new(server_config)) else {
            return;
        };
        let Ok(conn) = ClientConnection::new(
            Arc::new(client_config),
            ServerName::try_from("localhost").expect("server name"),
        ) else {
            return;
        };
        let mut client = RealityStream::new(client_io, conn);

        const MARKER: &[u8] = b"RAW-DOWNLINK-MARKER-0123456789";
        let server_task = tokio::spawn(async move {
            let mut chunk = [0u8; 4096];
            loop {
                while server.wants_write() {
                    let mut out = Vec::new();
                    server.write_tls(&mut out).expect("server write tls");
                    server_io.write_all(&out).await.expect("server write");
                }
                if !server.is_handshaking() {
                    break;
                }
                let read = server_io.read(&mut chunk).await.expect("server read");
                if read == 0 {
                    return;
                }
                let mut slice = &chunk[..read];
                while !slice.is_empty() {
                    server.read_tls(&mut slice).expect("server read tls");
                    server.process_new_packets().expect("server process");
                }
            }
            // One wrapped record, then the raw tail that follows the switch.
            server.writer().write_all(b"x").expect("plaintext");
            let mut out = Vec::new();
            while server.wants_write() {
                server.write_tls(&mut out).expect("server write tls");
            }
            out.extend_from_slice(MARKER);
            server_io.write_all(&out).await.expect("server write");
            // Keep the stream open until the client drops it.
            while server_io.read(&mut chunk).await.unwrap_or(0) > 0 {}
        });

        client.handshake().await.expect("client handshake");
        // The VLESS layer is still in the Vision padding phase: a command
        // block may follow in the already buffered plaintext.
        client.downlink_splice().watch();
        // 64 bytes of room: without the watch the adapter would keep feeding
        // the raw tail as if it were another outer record.
        let mut buf = [0u8; 64];
        let read = tokio::time::timeout(std::time::Duration::from_secs(5), client.read(&mut buf))
            .await
            .expect("first read timed out")
            .expect("first read");
        assert_eq!(&buf[..read], b"x");

        // The command was processed: switch to raw and read the tail.
        client.downlink_splice().request();
        let read = tokio::time::timeout(std::time::Duration::from_secs(5), client.read(&mut buf))
            .await
            .expect("raw read timed out")
            .expect("raw read");
        assert_eq!(&buf[..read], MARKER);

        drop(client);
        let _ = server_task.await;
    }

    /// (T369): the adapter used to return after the first 16 KiB record, so a
    /// 64 KiB relay read cost four poll cycles and four memsets of the buffer.
    #[tokio::test]
    async fn poll_read_fills_the_buffer_from_several_records() {
        let provider = Arc::new(shaped_rustls::crypto::aws_lc_rs::default_provider());
        let cert = CertificateDer::from(cert_pem_der(TEST_CERT));
        let key = PrivateKeyDer::Pkcs8(key_pem_der(TEST_KEY).into());
        let Ok(mut server_config) = ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&shaped_rustls::version::TLS13])
            .expect("server versions")
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
        else {
            return;
        };
        server_config.send_tls13_tickets = 0;
        let mut client_config = ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&shaped_rustls::version::TLS13])
            .expect("client versions")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAny { provider }))
            .with_no_client_auth();
        client_config.resumption = shaped_rustls::client::Resumption::disabled();

        let (client_io, mut server_io) = tokio::io::duplex(256 * 1024);
        let Ok(mut server) = ServerConnection::new(Arc::new(server_config)) else {
            return;
        };
        let Ok(conn) = ClientConnection::new(
            Arc::new(client_config),
            ServerName::try_from("localhost").expect("server name"),
        ) else {
            return;
        };
        let mut client = RealityStream::new(client_io, conn);

        let server_task = tokio::spawn(async move {
            let mut chunk = [0u8; 4096];
            loop {
                while server.wants_write() {
                    let mut out = Vec::new();
                    server.write_tls(&mut out).expect("server write tls");
                    server_io.write_all(&out).await.expect("server write");
                }
                if !server.is_handshaking() {
                    break;
                }
                let read = server_io.read(&mut chunk).await.expect("server read");
                if read == 0 {
                    return;
                }
                let mut slice = &chunk[..read];
                while !slice.is_empty() {
                    server.read_tls(&mut slice).expect("server read tls");
                    server.process_new_packets().expect("server process");
                }
            }
            // Four full records, more than the adapter's 64 KiB socket read.
            server
                .writer()
                .write_all(&[0xA5u8; 64 * 1024])
                .expect("server plaintext");
            while server.wants_write() {
                let mut out = Vec::new();
                server.write_tls(&mut out).expect("server write tls");
                server_io.write_all(&out).await.expect("server write");
            }
            // Keep the stream open until the client drops it.
            while server_io.read(&mut chunk).await.unwrap_or(0) > 0 {}
        });

        client.handshake().await.expect("client handshake");
        let mut buf = [0u8; 64 * 1024];
        let read = tokio::time::timeout(std::time::Duration::from_secs(5), client.read(&mut buf))
            .await
            .expect("fill read timed out")
            .expect("client read");
        assert!(
            read > 16 * 1024,
            "one poll delivered {read} bytes, i.e. a single record"
        );
        assert_eq!(&buf[..read], &[0xA5u8; 64 * 1024][..read]);
        drop(client);
        let _ = server_task.await;
    }

    /// Zero-copy TX over a real TCP socket delivers exactly the same bytes as
    /// the copy path, and its counters agree (T294).
    #[tokio::test]
    async fn zero_copy_tx_delivers_the_same_bytes() {
        let provider = Arc::new(shaped_rustls::crypto::aws_lc_rs::default_provider());
        let cert = CertificateDer::from(cert_pem_der(TEST_CERT));
        let key = PrivateKeyDer::Pkcs8(key_pem_der(TEST_KEY).into());
        let Ok(mut server_config) = ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&shaped_rustls::version::TLS13])
            .expect("server versions")
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
        else {
            return;
        };
        server_config.send_tls13_tickets = 0;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = tokio::spawn(async move {
            let (io, _) = listener.accept().await.expect("accept");
            // Stall the peer after the handshake: the socket buffer then
            // fills for sure, so the gathered zero-copy send path is taken
            // deterministically instead of depending on scheduling.
            server_loop_after(
                io,
                Arc::new(server_config),
                std::time::Duration::from_millis(100),
            )
            .await
        });

        let mut client_config = ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&shaped_rustls::version::TLS13])
            .expect("client versions")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAny { provider }))
            .with_no_client_auth();
        client_config.resumption = shaped_rustls::client::Resumption::disabled();
        let Ok(conn) = ClientConnection::new(
            Arc::new(client_config),
            ServerName::try_from("localhost").expect("server name"),
        ) else {
            return;
        };
        let io = tokio::net::TcpStream::connect(addr).await.expect("connect");
        // A small send buffer forces backpressure, which is what switches the
        // adapter from streaming to gathered zero-copy sends.
        let small: libc::c_int = 16 * 1024;
        // SAFETY: live TCP socket fd, valid int option value.
        unsafe {
            libc::setsockopt(
                std::os::fd::AsRawFd::as_raw_fd(&io),
                libc::SOL_SOCKET,
                libc::SO_SNDBUF,
                (&small as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
        // The adapter itself is under test: bypass the static opt-in gate.
        let mut client = RealityStream::new(io, conn).with_zc_tx_forced();
        client.handshake().await.expect("client handshake");

        // Several gathered chunks' worth, so the zero-copy path is taken.
        let payload: Vec<u8> = (0..600_000u32).map(|i| (i % 251) as u8).collect();
        client.write_all(&payload).await.expect("client write");
        client.flush().await.expect("client flush");
        client.shutdown().await.expect("client shutdown");

        let received = server.await.expect("server task");
        assert_eq!(received, payload, "byte equivalence");

        // Completions arrive asynchronously after the data was handed over;
        // a flush drains them. Wait until every buffer is released before
        // sampling the counters, otherwise the check races the kernel.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while client.zc_tx_in_flight().unwrap_or(0) != 0 && std::time::Instant::now() < deadline {
            client.flush().await.expect("flush");
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
        assert_eq!(
            client.zc_tx_in_flight(),
            Some(0),
            "every zero-copy send completed"
        );
        let stats = client.zc_tx_stats().expect("SO_ZEROCOPY on loopback TCP");
        assert!(stats.zc_sends > 0, "no zero-copy send: {stats:?}");
        assert_eq!(stats.abandoned, 0);
    }

    /// Backpressure regression: with a tiny duplex buffer the socket reports
    /// Pending mid-write. `poll_write` must only return Pending when it has
    /// consumed nothing, otherwise `write_all` resends the same bytes and the
    /// peer receives duplicated data.
    #[tokio::test]
    async fn backpressure_does_not_duplicate_bytes() {
        let provider = Arc::new(shaped_rustls::crypto::aws_lc_rs::default_provider());
        let cert = CertificateDer::from(cert_pem_der(TEST_CERT));
        let key = PrivateKeyDer::Pkcs8(key_pem_der(TEST_KEY).into());
        let Ok(mut server_config) = ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&shaped_rustls::version::TLS13])
            .expect("server versions")
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
        else {
            return;
        };
        // The test server driver only reads after the handshake; keep it from
        // blocking on post-handshake NewSessionTicket writes.
        server_config.send_tls13_tickets = 0;

        let (client_io, server_io) = tokio::io::duplex(64);
        let server = tokio::spawn(server_loop(server_io, Arc::new(server_config)));

        let mut client_config = ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&shaped_rustls::version::TLS13])
            .expect("client versions")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAny { provider }))
            .with_no_client_auth();
        client_config.resumption = shaped_rustls::client::Resumption::disabled();
        let Ok(conn) = ClientConnection::new(
            Arc::new(client_config),
            ServerName::try_from("localhost").expect("server name"),
        ) else {
            return;
        };
        let mut client = RealityStream::new(client_io, conn);
        client.handshake().await.expect("client handshake");

        // Much larger than both the duplex buffer and rustls' send buffer.
        let payload: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
        client.write_all(&payload).await.expect("client write");
        client.flush().await.expect("client flush");
        client.shutdown().await.expect("client shutdown");

        let received = server.await.expect("server task");
        assert_eq!(received.len(), payload.len(), "byte count");
        assert_eq!(received, payload, "no duplicated or reordered bytes");
    }

    fn tls_record(handshake: &[u8]) -> Vec<u8> {
        let mut record = vec![22, 0x03, 0x03];
        record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        record.extend_from_slice(handshake);
        record
    }

    fn supported_versions_extension() -> Vec<u8> {
        vec![0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]
    }

    /// `key_share` of a ServerHello: exactly one `KeyShareEntry`
    /// (group | length | key), no list length (RFC 8446 §4.2.8).
    fn key_share_extension(group: u16, share: &[u8]) -> Vec<u8> {
        let mut payload = Vec::new();
        payload.extend_from_slice(&group.to_be_bytes());
        payload.extend_from_slice(&(share.len() as u16).to_be_bytes());
        payload.extend_from_slice(share);
        let mut extension = vec![0x00, 0x33];
        extension.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        extension.extend_from_slice(&payload);
        extension
    }

    /// `key_share` in the ClientHello shape (list length before the entry):
    /// a ServerHello parser must not accept it.
    fn client_hello_key_share_extension(group: u16, share: &[u8]) -> Vec<u8> {
        let mut entry = Vec::new();
        entry.extend_from_slice(&group.to_be_bytes());
        entry.extend_from_slice(&(share.len() as u16).to_be_bytes());
        entry.extend_from_slice(share);
        let mut payload = Vec::new();
        payload.extend_from_slice(&(entry.len() as u16).to_be_bytes());
        payload.extend_from_slice(&entry);
        let mut extension = vec![0x00, 0x33];
        extension.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        extension.extend_from_slice(&payload);
        extension
    }

    fn retry_key_share_extension(group: u16) -> Vec<u8> {
        let [high, low] = group.to_be_bytes();
        vec![0x00, 0x33, 0x00, 0x02, high, low]
    }

    fn server_hello_message(random: [u8; 32], extensions: &[u8]) -> Vec<u8> {
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&random);
        body.push(0); // legacy session id echo
        body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
        body.push(0); // compression
        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(extensions);
        let mut message = vec![2];
        message.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        message.extend_from_slice(&body);
        message
    }

    fn final_server_hello() -> Vec<u8> {
        let mut extensions = supported_versions_extension();
        extensions.extend_from_slice(&key_share_extension(0x001d, &[0x22; 32]));
        server_hello_message([0x11; 32], &extensions)
    }

    fn new_capture() -> (ServerHelloCapture, HandshakeTranscript) {
        let transcript = HandshakeTranscript::new();
        (
            ServerHelloCapture {
                transcript: transcript.clone(),
                records: Vec::new(),
                handshake: Vec::new(),
                done: false,
            },
            transcript,
        )
    }

    #[test]
    fn valid_tls13_server_hello_is_captured() {
        let message = final_server_hello();
        assert_eq!(parse_server_hello(&message), Ok(ServerHelloKind::Final));
        let (mut capture, transcript) = new_capture();
        capture.feed(&tls_record(&message));
        assert!(capture.done);
        assert_eq!(
            transcript.server_hello().as_deref(),
            Some(message.as_slice())
        );
    }

    #[test]
    fn server_hello_key_share_is_one_entry_not_a_client_list() {
        // Regression: the parser used to read the ServerHello key_share as a
        // ClientHello-style list (leading list length), so the group id
        // (0x001d) was taken as the list length and every real ServerHello
        // was rejected. The ML-DSA-65 transcript then never got its
        // ServerHello half and `mldsa65Verify` failed end to end.
        let mut extensions = supported_versions_extension();
        extensions.extend_from_slice(&key_share_extension(0x001d, &[0x22; 32]));
        let message = server_hello_message([0x11; 32], &extensions);
        assert_eq!(parse_server_hello(&message), Ok(ServerHelloKind::Final));

        // The ClientHello shape (list length + entry) is not a ServerHello.
        let mut client_shaped = supported_versions_extension();
        client_shaped.extend_from_slice(&client_hello_key_share_extension(0x001d, &[0x22; 32]));
        let message = server_hello_message([0x11; 32], &client_shaped);
        assert!(parse_server_hello(&message).is_err());

        // An entry whose declared key length does not match its bytes is
        // malformed, never accepted.
        let mut truncated = supported_versions_extension();
        truncated.extend_from_slice(&[0x00, 0x33, 0x00, 0x05, 0x00, 0x1d, 0x00, 0x20, 0x01]);
        let message = server_hello_message([0x11; 32], &truncated);
        assert!(parse_server_hello(&message).is_err());
    }

    #[test]
    fn hello_retry_request_is_skipped_and_the_final_server_hello_is_captured() {
        let mut retry_extensions = supported_versions_extension();
        retry_extensions.extend_from_slice(&retry_key_share_extension(0x001d));
        let retry = server_hello_message(HELLO_RETRY_REQUEST_RANDOM, &retry_extensions);
        assert_eq!(parse_server_hello(&retry), Ok(ServerHelloKind::Retry));

        let (mut capture, transcript) = new_capture();
        capture.feed(&tls_record(&retry));
        assert!(!capture.done, "a retry is not the final ServerHello");
        assert_eq!(transcript.server_hello(), None);

        let final_message = final_server_hello();
        capture.feed(&tls_record(&final_message));
        assert!(capture.done);
        assert_eq!(
            transcript.server_hello().as_deref(),
            Some(final_message.as_slice()),
            "the second attempt's ServerHello is the one recorded"
        );
    }

    #[test]
    fn truncated_and_malformed_server_hellos_are_errors_without_panics() {
        let valid = final_server_hello();

        // Handshake header claims more bytes than the message carries.
        let truncated = &valid[..valid.len() - 5];
        assert!(parse_server_hello(truncated).is_err());
        // An incomplete record is buffered, not recorded and not a panic.
        let (mut capture, transcript) = new_capture();
        capture.feed(&tls_record(truncated));
        assert!(!capture.done);
        assert_eq!(transcript.server_hello(), None);

        // A complete record whose declared length matches the truncated body.
        let mut corrupt = valid[..20].to_vec();
        let body_len = (corrupt.len() - 4) as u32;
        corrupt[1..4].copy_from_slice(&body_len.to_be_bytes()[1..]);
        assert!(parse_server_hello(&corrupt).is_err());
        let (mut capture, transcript) = new_capture();
        capture.feed(&tls_record(&corrupt));
        assert!(capture.done, "a malformed message stops the capture");
        assert_eq!(transcript.server_hello(), None, "no bogus transcript");

        // An extension that declares more bytes than it carries.
        let mut extensions = supported_versions_extension();
        extensions.extend_from_slice(&[0x00, 0x33, 0x00, 0x05, 0x00]);
        let bad_extensions = server_hello_message([0x11; 32], &extensions);
        assert!(parse_server_hello(&bad_extensions).is_err());

        // Not a ServerHello at all.
        let mut wrong_type = valid.clone();
        wrong_type[0] = 11; // Certificate
        assert!(parse_server_hello(&wrong_type).is_err());
    }

    /// The 64 KiB capture bound must not cut a legitimate ServerHello: a
    /// server may carry big (unknown) extensions, and only the impossible
    /// 16 MiB claim is abandoned. 32 KiB is captured whole.
    #[test]
    fn a_large_server_hello_extension_is_captured_whole() {
        let mut extensions = supported_versions_extension();
        let big = vec![0xA5u8; 32 * 1024];
        extensions.extend_from_slice(&[0xde, 0xad]);
        extensions.extend_from_slice(&(big.len() as u16).to_be_bytes());
        extensions.extend_from_slice(&big);
        extensions.extend_from_slice(&key_share_extension(0x001d, &[0x22; 32]));
        let message = server_hello_message([0x11; 32], &extensions);
        assert_eq!(parse_server_hello(&message), Ok(ServerHelloKind::Final));
        let (mut capture, transcript) = new_capture();
        capture.feed(&tls_record(&message));
        assert!(capture.done);
        assert_eq!(
            transcript.server_hello().as_deref(),
            Some(message.as_slice()),
            "a legitimate large extension is captured whole"
        );
    }

    /// A hostile peer can claim the 16 MiB maximum of the handshake length
    /// field. The capture must stop at its bound instead of holding megabytes
    /// per connection until the message is complete.
    #[test]
    fn a_hostile_handshake_length_is_not_buffered() {
        let (mut capture, transcript) = new_capture();
        // One 16 KiB record: handshake header claims the maximum body, the
        // rest is filler. A ServerHello cannot be that large.
        let mut handshake = vec![2, 0xff, 0xff, 0xff];
        handshake.resize(16 * 1024, 0xAA);
        let record = tls_record(&handshake);
        capture.feed(&record);
        assert!(capture.done, "an impossible length stops the capture");
        assert!(capture.handshake.is_empty(), "nothing was buffered");
        assert!(capture.records.is_empty());
        assert_eq!(transcript.server_hello(), None);
        // Further records are ignored, never accumulated.
        for _ in 0..4 {
            capture.feed(&record);
            assert!(capture.handshake.len() <= MAX_CAPTURED_HANDSHAKE);
        }
    }

    /// The capture decides only which message is recorded; duplicate and
    /// unknown extensions are rustls' business. The parser must tolerate
    /// them and still reject lying lengths.
    #[test]
    fn duplicate_and_unknown_server_hello_extensions_are_tolerated() {
        let mut extensions = supported_versions_extension();
        extensions.extend_from_slice(&supported_versions_extension());
        extensions.extend_from_slice(&[0xde, 0xad, 0x00, 0x03, 1, 2, 3]);
        extensions.extend_from_slice(&key_share_extension(0x001d, &[0x22; 32]));
        let message = server_hello_message([0x11; 32], &extensions);
        assert_eq!(parse_server_hello(&message), Ok(ServerHelloKind::Final));

        // An extension length far beyond the record is an error, never an
        // over-read.
        let mut bad = supported_versions_extension();
        bad.extend_from_slice(&[0x00, 0x33, 0xff, 0xff]);
        let message = server_hello_message([0x11; 32], &bad);
        assert!(parse_server_hello(&message).is_err());
    }

    /// A real TLS 1.3 handshake selects X25519 and derives the shared secret:
    /// the ServerHello key share is accepted and the handshake completes.
    #[tokio::test]
    async fn tls13_handshake_selects_the_x25519_shared_secret() {
        let mut provider = shaped_rustls::crypto::aws_lc_rs::default_provider();
        provider.kx_groups = vec![shaped_rustls::crypto::aws_lc_rs::kx_group::X25519];
        let provider = Arc::new(provider);
        let cert = CertificateDer::from(cert_pem_der(TEST_CERT));
        let key = PrivateKeyDer::Pkcs8(key_pem_der(TEST_KEY).into());
        let mut server_config = ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&shaped_rustls::version::TLS13])
            .expect("server versions")
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .expect("server certificate");
        server_config.send_tls13_tickets = 0;

        let (client_io, server_io) = tokio::io::duplex(16 * 1024);
        let server = tokio::spawn(server_loop(server_io, Arc::new(server_config)));
        let mut client_config = ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&shaped_rustls::version::TLS13])
            .expect("client versions")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAny { provider }))
            .with_no_client_auth();
        client_config.resumption = shaped_rustls::client::Resumption::disabled();
        let conn = ClientConnection::new(
            Arc::new(client_config),
            ServerName::try_from("localhost").expect("server name"),
        )
        .expect("client connection");
        let mut client = RealityStream::new(client_io, conn);
        client.handshake().await.expect("client handshake");

        assert_eq!(
            client
                .conn
                .negotiated_key_exchange_group()
                .map(|group| group.name()),
            Some(shaped_rustls::NamedGroup::X25519)
        );
        assert_eq!(
            client.conn.protocol_version(),
            Some(shaped_rustls::ProtocolVersion::TLSv1_3)
        );
        client.shutdown().await.expect("shutdown");
        let _ = server.await;
    }

    /// Uplink direct copy (T437): after the VLESS layer requests the switch,
    /// the adapter must first push every queued TLS record to the socket and
    /// only then write raw. The peer reads TLS until the payload is complete,
    /// then reads the raw tail: order and bytes must be exact, and no outer
    /// close_notify may follow the switch.
    #[tokio::test]
    async fn uplink_raw_switch_keeps_tls_bytes_before_raw() {
        let (client_config, server_config) = bench_configs();
        // Small socket: the TLS records cannot all leave in one write, so the
        // switch is requested while ciphertext is still queued.
        let (client_io, server_io) = tokio::io::duplex(1024);
        let Ok(mut server) = ServerConnection::new(server_config) else {
            return;
        };
        let Ok(conn) = ClientConnection::new(
            client_config,
            ServerName::try_from("localhost").expect("server name"),
        ) else {
            return;
        };
        let mut client = RealityStream::new(client_io, conn);

        const MARKER: &[u8] = b"RAW-UPLINK-MARKER";
        let payload: Vec<u8> = (0..8 * 1024).map(|index| (index % 251) as u8).collect();
        let expected = payload.clone();
        let expected_len = expected.len();

        // The server reads one byte at a time for its whole life: rustls
        // buffers whatever it is offered, and the byte after the last
        // ciphertext one is already raw.
        let server_task = tokio::spawn(async move {
            let mut server_io = server_io;
            let mut byte = [0u8; 1];
            let step = |server: &mut ServerConnection, byte: &[u8]| {
                let mut slice = byte;
                server.read_tls(&mut slice).expect("server read tls");
                server.process_new_packets().expect("server process");
            };
            loop {
                while server.wants_write() {
                    let mut out = Vec::new();
                    server.write_tls(&mut out).expect("server write tls");
                    server_io.write_all(&out).await.expect("server write");
                }
                if !server.is_handshaking() {
                    break;
                }
                let read = server_io.read(&mut byte).await.expect("server read");
                assert_eq!(read, 1, "socket ended in the handshake");
                step(&mut server, &byte);
            }
            let mut plain = Vec::new();
            while plain.len() < expected_len {
                let read = server_io.read(&mut byte).await.expect("server read");
                assert_eq!(read, 1, "socket ended before the payload was complete");
                step(&mut server, &byte);
                let mut buf = [0u8; 4096];
                loop {
                    match server.reader().read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => plain.extend_from_slice(&buf[..n]),
                        Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                        Err(err) => panic!("server plaintext: {err}"),
                    }
                }
            }
            let mut raw = Vec::new();
            server_io.read_to_end(&mut raw).await.expect("raw tail");
            (plain, raw)
        });

        client.handshake().await.expect("client handshake");
        let client_task = tokio::spawn(async move {
            client.write_all(&payload).await.expect("tls payload");
            client.downlink_splice().request_uplink();
            client.write_all(MARKER).await.expect("raw marker");
            client.flush().await.expect("flush");
            client.shutdown().await.expect("shutdown");
        });

        let (plain, raw) = server_task.await.expect("server task");
        assert_eq!(plain, expected, "the TLS payload arrives whole and first");
        assert_eq!(raw, MARKER, "raw tail exactly, no outer close_notify");
        client_task.await.expect("client task");
    }

    // ---- T392 write-unit benchmark (ignored): how the size of one write to
    // the TLS stream sets TCP segment size and CPU per MiB. Run:
    // cargo test --release -p svwin-transport --lib write_unit_sets_segment_size -- --ignored --nocapture

    /// `utime + stime` of this process, in clock ticks.
    fn bench_cpu_ticks() -> libc::clock_t {
        // SAFETY: tms is a plain out-parameter, _SC_CLK_TCK is a valid name.
        unsafe {
            let mut tms: libc::tms = std::mem::zeroed();
            libc::times(&mut tms);
            tms.tms_utime + tms.tms_stime
        }
    }

    /// `data_segs_out` and `bytes_acked` of a live socket.
    fn tcp_info(fd: std::os::fd::RawFd) -> (u32, u64) {
        // SAFETY: tcp_info is a plain-old-data struct the kernel fills; fd is
        // a live TCP socket owned by the caller.
        unsafe {
            let mut info: libc::tcp_info = std::mem::zeroed();
            let mut len = std::mem::size_of::<libc::tcp_info>() as libc::socklen_t;
            let rc = libc::getsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_INFO,
                (&mut info as *mut libc::tcp_info).cast(),
                &mut len,
            );
            assert_eq!(rc, 0, "TCP_INFO");
            (info.tcpi_data_segs_out, info.tcpi_bytes_acked)
        }
    }

    /// Writes `total` bytes through a real TLS session over loopback TCP in
    /// units of `unit` bytes and prints CPU per MiB and average segment size.
    ///
    /// This isolates the kernel cost T380 attributed the remaining upload gap
    /// to: with a 64 KiB write over loopback (MSS 65483) every write becomes
    /// one full segment plus a ~40-byte remainder, and every remainder costs a
    /// whole skb allocation, transmit and loopback receive.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore = "benchmark: write unit vs TCP segment size"]
    async fn write_unit_sets_segment_size() {
        use std::os::fd::AsRawFd as _;

        let mib: usize = std::env::var("T392_MIB")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(256);
        let (client_config, server_config) = bench_configs();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = tokio::spawn(async move {
            let (io, _) = listener.accept().await.expect("accept");
            server_loop(io, server_config).await;
        });
        let tcp = tokio::net::TcpStream::connect(addr).await.expect("connect");
        // Small send buffer: a real tunnel's queue is shallow (the relay
        // writes one buffer per poll), not a 4 MiB bulk queue.
        let small: libc::c_int = 128 * 1024;
        // SAFETY: live TCP socket fd, valid int option value.
        unsafe {
            libc::setsockopt(
                tcp.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_SNDBUF,
                (&small as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
        let fd = tcp.as_raw_fd();
        let conn = ClientConnection::new(client_config, ServerName::try_from("localhost").unwrap())
            .expect("client connection");
        let mut client = RealityStream::new(tcp, conn);
        client.handshake().await.expect("handshake");

        let total = mib * 1024 * 1024;
        for unit in [64 * 1024, 128 * 1024, 256 * 1024, 512 * 1024] {
            let payload = vec![0xA5u8; unit];
            let (segs_before, acked_before) = tcp_info(fd);
            let ticks_before = bench_cpu_ticks();
            let started = std::time::Instant::now();
            let mut written = 0;
            while written < total {
                client.write_all(&payload).await.expect("write");
                written += unit;
            }
            client.flush().await.expect("flush");
            let elapsed = started.elapsed();
            let ticks = bench_cpu_ticks() - ticks_before;
            // Let the last bytes reach the peer before reading the counter.
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            let (segs_after, acked_after) = tcp_info(fd);
            let hz = 100u64; // USER_HZ on this host
            let cpu_us = ticks as u64 * 1_000_000 / hz;
            let segs = u32::wrapping_sub(segs_after, segs_before) as u64;
            let bytes = acked_after.saturating_sub(acked_before);
            println!(
                "unit {unit:>7}: CPU {} µs/MiB, {:.0} MiB/s, {segs} segments for {bytes} bytes = {:.0} B/segment",
                cpu_us / mib as u64,
                mib as f64 / elapsed.as_secs_f64(),
                bytes as f64 / segs.max(1) as f64,
            );
        }
        client.shutdown().await.expect("shutdown");
        drop(client);
        let _ = server.await;
    }

    // ---- T221 buffer benchmark (ignored): 1000 short connections, a
    // 100 MiB transfer and RSS while holding 1000 streams. Run:
    // cargo test --release -p svwin-transport --lib tls_buffer_bench -- --ignored --nocapture

    fn bench_cpu_time() -> std::time::Duration {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: CLOCK_PROCESS_CPUTIME_ID with a valid timespec pointer.
        unsafe { libc::clock_gettime(libc::CLOCK_PROCESS_CPUTIME_ID, &mut ts) };
        std::time::Duration::new(ts.tv_sec as u64, ts.tv_nsec as u32)
    }

    fn bench_rss_kib() -> u64 {
        match std::fs::read_to_string("/proc/self/status") {
            Ok(status) => status
                .lines()
                .find(|line| line.starts_with("VmRSS:"))
                .and_then(|line| line.split_whitespace().nth(1))
                .and_then(|value| value.parse().ok())
                .unwrap_or(0),
            Err(_) => 0,
        }
    }

    fn bench_configs() -> (Arc<shaped_rustls::ClientConfig>, Arc<ServerConfig>) {
        let provider = Arc::new(shaped_rustls::crypto::aws_lc_rs::default_provider());
        let cert = CertificateDer::from(cert_pem_der(TEST_CERT));
        let key = PrivateKeyDer::Pkcs8(key_pem_der(TEST_KEY).into());
        let mut server_config = ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&shaped_rustls::version::TLS13])
            .expect("server versions")
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .expect("server certificate");
        server_config.send_tls13_tickets = 0;
        let mut client_config = ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&shaped_rustls::version::TLS13])
            .expect("client versions")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAny { provider }))
            .with_no_client_auth();
        client_config.resumption = shaped_rustls::client::Resumption::disabled();
        (Arc::new(client_config), Arc::new(server_config))
    }

    /// Sink server: counts bytes and a wrapping checksum instead of storing.
    async fn bench_sink_server(mut io: DuplexStream, config: Arc<ServerConfig>) -> (u64, u64) {
        let Ok(mut conn) = ServerConnection::new(config) else {
            return (0, 0);
        };
        let (mut total, mut checksum) = (0u64, 0u64);
        let mut pending: Vec<u8> = Vec::new();
        let mut buf = [0u8; 16384];
        loop {
            while conn.wants_write() {
                let mut out = Vec::new();
                if conn.write_tls(&mut out).is_err() {
                    return (total, checksum);
                }
                if io.write_all(&out).await.is_err() {
                    return (total, checksum);
                }
            }
            loop {
                match conn.reader().read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        total += n as u64;
                        for byte in &buf[..n] {
                            checksum = checksum.wrapping_mul(257).wrapping_add(u64::from(*byte));
                        }
                    }
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                    Err(_) => return (total, checksum),
                }
            }
            if !conn.wants_read() {
                return (total, checksum);
            }
            if pending.is_empty() {
                match io.read(&mut buf).await {
                    Ok(0) => return (total, checksum),
                    Ok(n) => pending.extend_from_slice(&buf[..n]),
                    Err(_) => return (total, checksum),
                }
            }
            match conn.read_tls(&mut &pending[..]) {
                Ok(0) | Err(_) => return (total, checksum),
                Ok(consumed) => {
                    pending.drain(..consumed);
                    if conn.process_new_packets().is_err() {
                        return (total, checksum);
                    }
                }
            }
        }
    }

    async fn bench_client(
        client_config: &Arc<ClientConfig>,
        io: DuplexStream,
    ) -> RealityStream<DuplexStream> {
        let conn = ClientConnection::new(
            Arc::clone(client_config),
            ServerName::try_from("localhost").expect("server name"),
        )
        .expect("client connection");
        RealityStream::new(io, conn)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore = "benchmark: T221 TLS buffers, see header comment"]
    async fn tls_buffer_bench() {
        use std::time::Instant;

        let (client_config, server_config) = bench_configs();

        // Phase A: 1000 sequential short connections, 1 KiB each.
        let (wall, cpu, rss_before, bytes) = {
            let rss_before = bench_rss_kib();
            let cpu_start = bench_cpu_time();
            let started = Instant::now();
            let mut bytes = 0u64;
            for _ in 0..1000 {
                let (client_io, server_io) = tokio::io::duplex(64 * 1024);
                let server = tokio::spawn(bench_sink_server(server_io, Arc::clone(&server_config)));
                let mut client = bench_client(&client_config, client_io).await;
                client.handshake().await.expect("handshake");
                client.write_all(&[0x5Au8; 1024]).await.expect("write");
                client.flush().await.expect("flush");
                client.shutdown().await.expect("shutdown");
                let (received, _) = server.await.expect("server");
                assert_eq!(received, 1024);
                bytes += received;
            }
            (
                started.elapsed(),
                bench_cpu_time() - cpu_start,
                rss_before,
                bytes,
            )
        };
        println!(
            "T221 short-conns: n=1000 bytes={bytes} wall={:?} cpu={:?} cpu/conn={:?} rss_before={}KiB rss_after={}KiB",
            wall,
            cpu,
            cpu / 1000,
            rss_before,
            bench_rss_kib()
        );
        println!(
            "T221 pool-after-short: {:?}",
            crate::tls::global_tls_buffer_pool().stats()
        );

        // Phase B: 100 MiB in one connection.
        let total_bytes: u64 = 100 * 1024 * 1024;
        let (wall, cpu, received, checksum) = {
            let (client_io, server_io) = tokio::io::duplex(1024 * 1024);
            let server = tokio::spawn(bench_sink_server(server_io, Arc::clone(&server_config)));
            let mut client = bench_client(&client_config, client_io).await;
            client.handshake().await.expect("handshake");
            let cpu_start = bench_cpu_time();
            let started = Instant::now();
            let chunk = [0xABu8; 64 * 1024];
            let mut sent = 0u64;
            while sent < total_bytes {
                client.write_all(&chunk).await.expect("write");
                sent += chunk.len() as u64;
            }
            client.flush().await.expect("flush");
            let wall = started.elapsed();
            let cpu = bench_cpu_time() - cpu_start;
            client.shutdown().await.expect("shutdown");
            let (received, checksum) = server.await.expect("server");
            (wall, cpu, received, checksum)
        };
        assert_eq!(received, total_bytes);
        let mut expected = 0u64;
        for _ in 0..total_bytes {
            expected = expected.wrapping_mul(257).wrapping_add(0xAB);
        }
        assert_eq!(checksum, expected, "payload corrupted");
        println!(
            "T221 bulk: bytes={received} wall={:?} cpu={:?} throughput={:.1} MiB/s cpu_per_MiB={:?}",
            wall,
            cpu,
            received as f64 / wall.as_secs_f64() / 1048576.0,
            cpu / 100,
        );

        // Phase C: RSS while holding 1000 streams (handshake not driven,
        // so the delta is the streams' own buffers plus ClientConnection).
        let rss_before = bench_rss_kib();
        let mut held = Vec::with_capacity(1000);
        for _ in 0..1000 {
            let (client_io, _server_io) = tokio::io::duplex(64 * 1024);
            held.push(bench_client(&client_config, client_io).await);
        }
        // Touch every read buffer so its pages count toward RSS (an
        // untouched allocation is not resident yet).
        for stream in &mut held {
            stream.read_buf.fill(0xAA);
        }
        let rss_held = bench_rss_kib();
        drop(held);
        println!(
            "T221 held-1000: rss_before={}KiB rss_held={}KiB delta={}KiB rss_after_drop={}KiB",
            rss_before,
            rss_held,
            rss_held.saturating_sub(rss_before),
            bench_rss_kib()
        );
        println!(
            "T221 pool: {:?}",
            crate::tls::global_tls_buffer_pool().stats()
        );
    }

    /// EOF boundary: a peer that drops the socket mid-stream (no
    /// close_notify) surfaces as UnexpectedEof, never as fabricated data.
    #[tokio::test]
    async fn peer_eof_without_close_notify_is_unexpected_eof() {
        let provider = Arc::new(shaped_rustls::crypto::aws_lc_rs::default_provider());
        let cert = CertificateDer::from(cert_pem_der(TEST_CERT));
        let key = PrivateKeyDer::Pkcs8(key_pem_der(TEST_KEY).into());
        let mut server_config = ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&shaped_rustls::version::TLS13])
            .expect("server versions")
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .expect("server certificate");
        server_config.send_tls13_tickets = 0;
        let mut client_config = ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&shaped_rustls::version::TLS13])
            .expect("client versions")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAny { provider }))
            .with_no_client_auth();
        client_config.resumption = shaped_rustls::client::Resumption::disabled();

        let (client_io, mut server_io) = tokio::io::duplex(64 * 1024);
        let server_config = Arc::new(server_config);
        let server_task = tokio::spawn(async move {
            let Ok(mut server) = ServerConnection::new(server_config) else {
                return;
            };
            let mut buf = [0u8; 4096];
            loop {
                while server.wants_write() {
                    let mut out = Vec::new();
                    server.write_tls(&mut out).expect("server write tls");
                    server_io.write_all(&out).await.expect("server write");
                }
                if !server.is_handshaking() {
                    break;
                }
                let read = server_io.read(&mut buf).await.expect("server read");
                if read == 0 {
                    return;
                }
                let mut slice = &buf[..read];
                while !slice.is_empty() {
                    server.read_tls(&mut slice).expect("server read tls");
                    server.process_new_packets().expect("server process");
                }
            }
            // Drop `server_io` here: abrupt EOF, no close_notify.
        });
        let conn = ClientConnection::new(
            Arc::new(client_config),
            ServerName::try_from("localhost").expect("server name"),
        )
        .expect("client connection");
        let mut client = RealityStream::new(client_io, conn);
        client.handshake().await.expect("client handshake");
        let err = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            client.read(&mut [0u8; 16]),
        )
        .await
        .expect("read must not hang on peer EOF")
        .expect_err("peer EOF without close_notify must error");
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
        let _ = server_task.await;
    }

    /// A split `RealityStream`: the read path has to flush TLS bytes (a
    /// handshake cannot read before it has written) while the writer is
    /// parked. Flushing under the reader's waker overwrites the writer's only
    /// registration on the socket, so the writer sleeps forever (T367).
    #[tokio::test]
    async fn read_path_flush_keeps_the_writers_waker_on_split() {
        use std::sync::atomic::{AtomicBool, Ordering};

        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, split};

        /// Wraps a half and records whether its last poll parked.
        struct Probe<T> {
            inner: T,
            parked: Arc<AtomicBool>,
        }

        impl<T> Probe<T> {
            fn new(inner: T) -> (Self, Arc<AtomicBool>) {
                let parked = Arc::new(AtomicBool::new(false));
                (
                    Self {
                        inner,
                        parked: Arc::clone(&parked),
                    },
                    parked,
                )
            }
        }

        impl<T: AsyncWrite + Unpin> AsyncWrite for Probe<T> {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                Pin::new(&mut self.inner).poll_write(cx, buf)
            }

            fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                let polled = Pin::new(&mut self.inner).poll_flush(cx);
                self.parked.store(polled.is_pending(), Ordering::SeqCst);
                polled
            }

            fn poll_shutdown(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.inner).poll_shutdown(cx)
            }
        }

        impl<T: AsyncRead + Unpin> AsyncRead for Probe<T> {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                let polled = Pin::new(&mut self.inner).poll_read(cx, buf);
                self.parked.store(polled.is_pending(), Ordering::SeqCst);
                polled
            }
        }

        async fn wait_for(mut condition: impl FnMut() -> bool, what: &str) {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            while !condition() {
                assert!(
                    std::time::Instant::now() < deadline,
                    "timed out waiting for {what}"
                );
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
        }

        let provider = Arc::new(shaped_rustls::crypto::aws_lc_rs::default_provider());
        let client_config = ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&shaped_rustls::version::TLS13])
            .expect("client versions")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAny { provider }))
            .with_no_client_auth();
        // A tiny socket buffer: the ClientHello cannot leave in one write.
        let (sock, mut peer) = tokio::io::duplex(64);
        let conn = ClientConnection::new(
            Arc::new(client_config),
            ServerName::try_from("localhost").expect("server name"),
        )
        .expect("client connection");
        let stream = RealityStream::new(sock, conn);
        let (read_half, write_half) = split(stream);
        let (write_half, flush_parked) = Probe::new(write_half);
        let (mut read_half, read_parked) = Probe::new(read_half);

        let writer = tokio::spawn(async move {
            let mut write_half = write_half;
            write_half.write_all(b"x").await.expect("writer");
            write_half.flush().await.expect("flush");
        });
        wait_for(|| flush_parked.load(Ordering::SeqCst), "the writer to park").await;

        let reader = tokio::spawn(async move {
            let mut byte = [0u8; 1];
            let _ = read_half.read(&mut byte).await;
        });
        wait_for(|| read_parked.load(Ordering::SeqCst), "the reader to park").await;

        // Free the socket's write side: only the parked writer may be woken.
        let drain = tokio::spawn(async move {
            let mut scratch = [0u8; 1024];
            while peer.read(&mut scratch).await.unwrap_or(0) > 0 {}
        });
        tokio::time::timeout(std::time::Duration::from_secs(5), writer)
            .await
            .expect("the read-path flush must keep the writer's waker")
            .expect("writer task");
        reader.abort();
        drain.abort();
    }

    /// Deterministic xorshift for the hostile-stream corpus.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }

        fn below(&mut self, bound: usize) -> usize {
            (self.next() % bound.max(1) as u64) as usize
        }
    }

    /// One hostile server byte stream: garbage records with lying lengths,
    /// truncated/oversized ServerHellos, alerts, empty records, and a
    /// valid-shaped ServerHello followed by garbage.
    fn hostile_server_bytes(round: usize, rng: &mut Rng) -> Vec<u8> {
        let mut out = Vec::new();
        if round.is_multiple_of(3) {
            // A well-formed ServerHello first: the client parses it and then
            // has to reject whatever follows.
            out.extend_from_slice(&tls_record(&final_server_hello()));
        }
        let records = 1 + rng.below(6);
        for _ in 0..records {
            match rng.below(6) {
                // Ordinary record with a matching length.
                0 | 1 => {
                    let typ = [20u8, 21, 22, 23][rng.below(4)];
                    let len = rng.below(512);
                    out.extend_from_slice(&[typ, 3, 3]);
                    out.extend_from_slice(&(len as u16).to_be_bytes());
                    for _ in 0..len {
                        out.push(rng.next() as u8);
                    }
                }
                // Header claims far more bytes than follow: the adapter
                // buffers a partial record and must stop at EOF.
                2 => {
                    out.extend_from_slice(&[22, 3, 3, 0xff, 0xff]);
                    for _ in 0..rng.below(128) {
                        out.push(rng.next() as u8);
                    }
                }
                // Handshake record whose 3-byte message length is absurd.
                3 => {
                    let mut body = vec![2, 0xff, 0xff, 0xff];
                    body.resize(64 + rng.below(2048), rng.next() as u8);
                    out.extend_from_slice(&tls_record(&body));
                }
                // Alert record.
                4 => {
                    let description = rng.next() as u8;
                    out.extend_from_slice(&[21, 3, 3, 0, 2, 2, description]);
                }
                // Empty records and change_cipher_spec spam.
                _ => {
                    for _ in 0..rng.below(8) {
                        let typ = [20u8, 22][rng.below(2)];
                        out.extend_from_slice(&[typ, 3, 3, 0, 0]);
                    }
                }
            }
        }
        out
    }

    /// Hostile server bytes (truncated, oversized, lying lengths, alerts,
    /// garbage) must fail the handshake with an error - never hang, panic or
    /// accumulate unboundedly - with and without the handshake capture.
    #[tokio::test]
    async fn hostile_server_bytes_fail_without_hanging_or_panicking() {
        let (client_config, _server_config) = bench_configs();
        let name = ServerName::try_from("localhost").expect("server name");
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
        for round in 0..48usize {
            let bytes = hostile_server_bytes(round, &mut rng);
            let bytes_len = bytes.len();
            let (client_io, mut server_io) = tokio::io::duplex(64 * 1024);
            let conn = ClientConnection::new(Arc::clone(&client_config), name.clone())
                .expect("client connection");
            let mut client = RealityStream::new(client_io, conn);
            if round % 2 == 0 {
                client = client.with_transcript(HandshakeTranscript::new());
            }
            let server = tokio::spawn(async move {
                let _ = server_io.write_all(&bytes).await;
                let _ = server_io.shutdown().await;
            });
            let result =
                tokio::time::timeout(std::time::Duration::from_secs(5), client.handshake())
                    .await
                    .unwrap_or_else(|_| panic!("round {round}: handshake hung on hostile bytes"));
            assert!(
                result.is_err(),
                "round {round}: garbage must not authenticate ({bytes_len} bytes)"
            );
            let _ = server.await;
        }
    }
}
