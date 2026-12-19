//! io_uring multishot receive with provided buffers for relay sockets
//! (Linux only, `io-uring` feature).
//!
//! The epoll relay path pays one `read` syscall per chunk plus one
//! `epoll_wait` per wakeup for every direction. On a socket this module
//! replaces the read side with a single armed `recv` multishot request on a
//! provided-buffer ring (LWN "io_uring: multishot recv",
//! `io_uring_provided_buffers(7)`):
//!
//! - the request is armed once; the kernel keeps it pending and posts one
//!   completion per received chunk, selecting a buffer from our ring at
//!   completion time instead of the application handing it a buffer per
//!   `recv`;
//! - the ring fd is registered with the tokio reactor only to sleep until
//!   completions arrive, so a chunk costs no syscall at all.
//!
//! [`UringTcp`] is the drop-in `AsyncRead`/`AsyncWrite` adapter over a
//! [`tokio::net::TcpStream`]: reads go through the ring while writes keep using
//! the socket directly. It is runtime-gated by [`UringMode`]
//! (`SVWIN_IO_URING`, default off) exactly like the TUN path in
//! [`crate::uring`], and falls back to plain tokio reads on any ring failure -
//! data already received by the ring is delivered first.

use std::collections::VecDeque;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::pin::Pin;
use std::task::{Context, Poll};

use io_uring::{IoUring, opcode, types};
use tokio::io::unix::AsyncFd;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

use crate::uring::{BufRing, UringMode, probe, ring_ready};

/// Provided buffer group id of a relay ring.
const BUF_GROUP: u16 = 0;
/// SQ/CQ entries of one relay ring: one multishot request plus cancels.
const RING_ENTRIES: u32 = 16;
/// Size of one provided buffer. Matches the relay's copy buffer
/// (`svwin_core::relay::RELAY_BUFFER_SIZE`), so one completion can satisfy a
/// full relay read.
pub const SLOT_SIZE: usize = 64 * 1024;
/// Provided buffers posted per ring. One is being delivered while the next
/// fills; more would only pin memory per connection.
pub const BUFFERS: u16 = 2;

/// User data tag of the multishot receive request.
const RX_TAG: u64 = 0;
/// User data tag of a cancelling request.
const CANCEL_TAG: u64 = 1 << 62;

/// Counters of one socket receive ring.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SocketUringStats {
    /// `io_uring_enter` calls.
    pub enters: u64,
    /// Multishot requests submitted (initial arm + re-arms after termination).
    pub submits: u64,
    /// Data completions reaped.
    pub completions: u64,
    /// Bytes received by the ring.
    pub bytes: u64,
    /// `-ENOBUFS` completions (provided buffers ran out).
    pub no_buffers: u64,
    /// Reads served by the plain tokio path.
    pub plain_reads: u64,
    /// Switches to the plain path after a ring failure.
    pub fallbacks: u64,
}

/// One received chunk sitting in a provided buffer.
#[derive(Debug, Clone, Copy)]
struct Ready {
    bid: u16,
    len: u32,
    /// Bytes already copied to a caller (a short caller buffer leaves the
    /// rest here for the next poll).
    offset: u32,
}

/// Multishot `recv` over one socket fd, with a provided-buffer ring.
pub struct MultishotRecv {
    ring: IoUring,
    ready_fd: AsyncFd<OwnedFd>,
    fd: RawFd,
    /// Provided buffers; `bufs[bid]` is the memory of buffer id `bid`.
    bufs: Vec<Box<[u8]>>,
    buf_ring: BufRing,
    /// Buffers pushed to the provided ring and not yet selected.
    in_ring: usize,
    /// The multishot request is in flight (it may still be terminated by a
    /// completion without `IORING_CQE_F_MORE`).
    armed: bool,
    /// SQEs queued but not submitted.
    unsubmitted: usize,
    /// Test-only: the next `submit` calls fail without touching the ring.
    #[cfg(test)]
    fail_submits: u32,
    /// Chunks received but not delivered to a caller yet.
    packets: VecDeque<Ready>,
    /// The peer half closed (or the socket ended): reads return EOF.
    eof: bool,
    closing: bool,
    fatal: Option<io::Error>,
    /// The last error came from the ring machinery (submit, unsupported
    /// opcode), so the caller can fall back to plain reads; a socket error is
    /// terminal instead.
    recoverable: bool,
    stats: SocketUringStats,
}

impl MultishotRecv {
    /// Creates a ring over `fd` and arms the first multishot receive.
    ///
    /// The caller keeps the descriptor open and must not read from it
    /// concurrently while this ring is alive. Must be called from a tokio
    /// runtime context (the ring fd is registered with the reactor).
    ///
    /// # Errors
    ///
    /// Ring creation, buffer-ring registration or the first submission.
    pub fn new(fd: RawFd) -> io::Result<Self> {
        let ring = IoUring::new(RING_ENTRIES)?;
        let ready_fd = ring_ready(&ring)?;
        let mut bufs: Vec<Box<[u8]>> = (0..BUFFERS)
            .map(|_| vec![0u8; SLOT_SIZE].into_boxed_slice())
            .collect();
        let mut buf_ring = BufRing::new(BUFFERS)?;
        for (bid, buf) in bufs.iter_mut().enumerate() {
            buf_ring.push(buf.as_mut_ptr() as u64, buf.len() as u32, bid as u16);
        }
        let mut this = Self {
            ring,
            ready_fd,
            fd,
            bufs,
            buf_ring,
            in_ring: BUFFERS as usize,
            armed: false,
            unsubmitted: 0,
            #[cfg(test)]
            fail_submits: 0,
            packets: VecDeque::new(),
            eof: false,
            closing: false,
            fatal: None,
            recoverable: false,
            stats: SocketUringStats::default(),
        };
        // SAFETY: `buf_ring` memory lives as long as this ring and is
        // unregistered in `Drop` before it is freed.
        unsafe {
            this.ring.submitter().register_buf_ring_with_flags(
                this.buf_ring.addr(),
                BUFFERS,
                BUF_GROUP,
                0,
            )?;
        }
        this.arm()?;
        this.submit()?;
        Ok(this)
    }

    /// Counters of this ring.
    pub fn stats(&self) -> SocketUringStats {
        self.stats
    }

    /// Queues one multishot receive request.
    fn arm(&mut self) -> io::Result<()> {
        let entry = opcode::RecvMulti::new(types::Fd(self.fd), BUF_GROUP)
            .build()
            .user_data(RX_TAG);
        // SAFETY: the request only references the socket fd (open for the
        // ring's lifetime) and the registered buffer ring (alive until every
        // request is reaped).
        unsafe {
            self.ring
                .submission()
                .push(&entry)
                .map_err(|_| io::Error::other("submission queue full"))?;
        }
        self.armed = true;
        self.unsubmitted += 1;
        self.stats.submits += 1;
        Ok(())
    }

    /// Submits queued SQEs.
    fn submit(&mut self) -> io::Result<()> {
        while self.unsubmitted > 0 {
            #[cfg(test)]
            if self.fail_submits > 0 {
                self.fail_submits -= 1;
                return Err(io::Error::other("injected submit failure"));
            }
            // The kernel may take fewer SQEs than queued (see
            // `crate::uring::RxRing`): keep the remainder counted.
            let submitted = self.ring.submit()?;
            self.stats.enters += 1;
            self.unsubmitted -= submitted.min(self.unsubmitted);
            if submitted == 0 {
                break;
            }
        }
        Ok(())
    }

    /// Recycles one provided buffer.
    fn recycle(&mut self, bid: u16) {
        let buffer = &mut self.bufs[bid as usize];
        self.buf_ring
            .push(buffer.as_mut_ptr() as u64, buffer.len() as u32, bid);
        self.in_ring += 1;
    }

    /// Drains every posted completion.
    fn reap(&mut self) {
        while let Some(cqe) = self.ring.completion().next() {
            let tag = cqe.user_data();
            let result = cqe.result();
            let flags = cqe.flags();
            if tag == CANCEL_TAG {
                continue;
            }
            let more = io_uring::cqueue::more(flags);
            if !more {
                self.armed = false;
            }
            if result >= 0 {
                if result == 0 {
                    // Stream EOF: the kernel consumed no buffer.
                    self.eof = true;
                } else if let Some(bid) = io_uring::cqueue::buffer_select(flags) {
                    self.in_ring = self.in_ring.saturating_sub(1);
                    self.packets.push_back(Ready {
                        bid,
                        len: result as u32,
                        offset: 0,
                    });
                    self.stats.completions += 1;
                    self.stats.bytes += result as u64;
                } else {
                    self.fatal = Some(io::Error::other("recv completion without a buffer id"));
                    self.recoverable = true;
                }
            } else if result == -libc::ENOBUFS {
                // No buffer was selected: the request ended, the ring is dry.
                self.stats.no_buffers += 1;
            } else if result == -libc::ECANCELED {
                // A buffer selected before the cancel comes back in the CQE.
                // Its selection was never counted (`in_ring` drops when a
                // completion reports the id), so re-posting it keeps the
                // posted count unchanged.
                if let Some(bid) = io_uring::cqueue::buffer_select(flags) {
                    let buffer = &mut self.bufs[bid as usize];
                    self.buf_ring
                        .push(buffer.as_mut_ptr() as u64, buffer.len() as u32, bid);
                }
            } else {
                let error = io::Error::from_raw_os_error(-result);
                self.recoverable = matches!(
                    -result,
                    libc::EINVAL
                        | libc::ENOSYS
                        | libc::EOPNOTSUPP
                        | libc::ENOTSOCK
                        | libc::EBADF
                        | libc::EAGAIN
                        | libc::EPERM
                );
                self.fatal = Some(io::Error::new(
                    error.kind(),
                    format!("recv multishot completion {result}"),
                ));
            }
        }
    }

    /// Polls one received chunk into `buf`; an empty filled buffer is EOF.
    fn poll_recv(&mut self, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            self.reap();
            if let Some(packet) = self.packets.front_mut() {
                let src = &self.bufs[packet.bid as usize];
                let start = packet.offset as usize;
                let len = (packet.len as usize - start).min(buf.remaining());
                buf.put_slice(&src[start..start + len]);
                packet.offset += len as u32;
                let (bid, done) = (packet.bid, packet.offset == packet.len);
                if done {
                    self.packets.pop_front();
                    self.recycle(bid);
                }
                return Poll::Ready(Ok(()));
            }
            if let Some(error) = self.fatal.take() {
                self.fatal = Some(io::Error::new(error.kind(), error.to_string()));
                return Poll::Ready(Err(error));
            }
            if self.eof {
                return Poll::Ready(Ok(()));
            }
            if self.closing {
                return Poll::Ready(Err(io::Error::other("io_uring receive closed")));
            }
            if !self.armed
                && self.in_ring > 0
                && let Err(error) = self.arm()
            {
                self.recoverable = true;
                return Poll::Ready(Err(error));
            }
            if self.unsubmitted > 0
                && let Err(error) = self.submit()
            {
                self.recoverable = true;
                return Poll::Ready(Err(error));
            }
            if !self.armed && self.in_ring == 0 {
                // Nothing can make progress: no request in flight and no
                // buffer to feed one.
                self.recoverable = true;
                return Poll::Ready(Err(io::Error::other(
                    "io_uring receive has no request in flight",
                )));
            }
            // Wait for completions. Clear before draining: the next loop
            // iteration reaps, so a completion posted between drain and clear
            // is not lost.
            let ready = Pin::new(&mut self.ready_fd);
            let mut guard = match ready.poll_read_ready(cx) {
                Poll::Ready(Ok(guard)) => guard,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            };
            guard.clear_ready();
        }
    }

    /// Cancels the armed request, reaps it and unregisters the buffer ring.
    ///
    /// Returns the chunks the kernel had already received but that were never
    /// delivered to a caller: a fallback must hand them out before it reads
    /// the socket directly, or those bytes would be lost.
    fn shutdown(&mut self) -> Vec<Vec<u8>> {
        self.closing = true;
        if self.armed {
            let entry = opcode::AsyncCancel2::new(types::CancelBuilder::user_data(RX_TAG).all())
                .build()
                .user_data(CANCEL_TAG);
            // SAFETY: the cancel request references no user memory.
            let pushed = unsafe { self.ring.submission().push(&entry).is_ok() };
            if pushed {
                let _ = self.submit();
                let mut spins = 0;
                while self.armed && spins < 1024 {
                    spins += 1;
                    if self.ring.submit_and_wait(1).is_err() {
                        break;
                    }
                    self.reap();
                }
            }
        }
        // Drain whatever completed meanwhile so no CQE stays unread.
        self.reap();
        while self.ring.completion().next().is_some() {}
        let mut pending = Vec::with_capacity(self.packets.len());
        while let Some(packet) = self.packets.pop_front() {
            let start = packet.offset as usize;
            pending.push(self.bufs[packet.bid as usize][start..packet.len as usize].to_vec());
        }
        if self.armed {
            // Wedged: requests may still reference the buffer ring and the
            // provided buffers. Leaking is the only safe option (the path is
            // already degraded and the memory is bounded). The chunks reaped
            // above are still returned.
            self.buf_ring.leak();
            std::mem::forget(std::mem::take(&mut self.bufs));
            return pending;
        }
        // SAFETY: no request is armed any more, so the kernel does not touch
        // the buffer ring; it is still mapped and registered.
        let _ = self.ring.submitter().unregister_buf_ring(BUF_GROUP);
        pending
    }
}

impl Drop for MultishotRecv {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}

/// `AsyncRead`/`AsyncWrite` adapter over a [`TcpStream`] whose read side runs
/// on a multishot receive ring when the runtime probe and
/// [`SVWIN_IO_URING`](crate::uring::ENV) allow it.
///
/// Writes (and the shutdown that delivers the FIN) always use the socket
/// directly. Any ring failure switches this adapter to plain tokio reads for
/// the rest of its life; the data the ring already received is delivered
/// first.
pub struct UringTcp<'a> {
    tcp: &'a mut TcpStream,
    recv: Option<MultishotRecv>,
    /// The ring is wanted for this adapter (env gate or [`UringTcp::forced`]).
    wanted: bool,
    /// The ring was attempted (successfully or not): never retry.
    attempted: bool,
    /// Chunks the ring received before it failed; delivered before the plain
    /// path so no byte is lost or reordered.
    pending: VecDeque<Vec<u8>>,
    eof: bool,
    stats: SocketUringStats,
}

impl<'a> UringTcp<'a> {
    /// Wraps `tcp`; the ring is created lazily on the first read when
    /// [`SVWIN_IO_URING`](crate::uring::ENV) enables it.
    pub fn new(tcp: &'a mut TcpStream) -> Self {
        Self {
            tcp,
            recv: None,
            wanted: UringMode::from_env().wants_ring(),
            attempted: false,
            pending: VecDeque::new(),
            eof: false,
            stats: SocketUringStats::default(),
        }
    }

    /// Wraps `tcp` and attempts the ring regardless of the environment (the
    /// kernel probe still decides): for tests and benches.
    pub fn forced(tcp: &'a mut TcpStream) -> Self {
        Self {
            wanted: true,
            ..Self::new(tcp)
        }
    }

    /// Counters of this adapter (ring plus plain-path reads).
    pub fn stats(&self) -> SocketUringStats {
        let mut stats = self.stats;
        if let Some(recv) = &self.recv {
            let ring = recv.stats();
            stats.enters += ring.enters;
            stats.submits += ring.submits;
            stats.completions += ring.completions;
            stats.bytes += ring.bytes;
            stats.no_buffers += ring.no_buffers;
        }
        stats
    }

    /// The live ring, for fault injection in tests.
    #[cfg(test)]
    fn ring_mut(&mut self) -> Option<&mut MultishotRecv> {
        self.recv.as_mut()
    }

    /// Drops the ring (cancelling its request) and falls back to plain reads.
    ///
    /// Every chunk the ring already received is queued for delivery first.
    fn fall_back(&mut self) {
        if let Some(mut recv) = self.recv.take() {
            let ring = recv.stats();
            self.stats.enters += ring.enters;
            self.stats.submits += ring.submits;
            self.stats.completions += ring.completions;
            self.stats.bytes += ring.bytes;
            self.stats.no_buffers += ring.no_buffers;
            self.stats.fallbacks += 1;
            self.pending.extend(recv.shutdown());
        }
        self.attempted = true;
    }
}

impl AsyncRead for UringTcp<'_> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if this.eof {
                return Poll::Ready(Ok(()));
            }
            let mut degraded = false;
            if let Some(recv) = this.recv.as_mut() {
                match recv.poll_recv(cx, buf) {
                    Poll::Ready(Ok(())) => {
                        if buf.filled().is_empty() {
                            this.eof = true;
                        }
                        return Poll::Ready(Ok(()));
                    }
                    Poll::Ready(Err(error)) => {
                        if !recv.recoverable {
                            return Poll::Ready(Err(error));
                        }
                        log::debug!("io_uring relay receive degraded to tokio: {error}");
                        degraded = true;
                    }
                    Poll::Pending => return Poll::Pending,
                }
            }
            if degraded {
                this.fall_back();
            }
            if let Some(chunk) = this.pending.front_mut() {
                let len = chunk.len().min(buf.remaining());
                buf.put_slice(&chunk[..len]);
                if len == chunk.len() {
                    this.pending.pop_front();
                } else {
                    chunk.drain(..len);
                }
                return Poll::Ready(Ok(()));
            }
            if !this.attempted {
                this.attempted = true;
                if this.wanted && probe().available() {
                    match MultishotRecv::new(this.tcp.as_raw_fd()) {
                        Ok(recv) => {
                            this.recv = Some(recv);
                            continue;
                        }
                        Err(error) => {
                            log::debug!("io_uring relay receive unavailable: {error}");
                            this.stats.fallbacks += 1;
                        }
                    }
                }
            }
            let polled = Pin::new(&mut *this.tcp).poll_read(cx, buf);
            if matches!(polled, Poll::Ready(Ok(()))) {
                this.stats.plain_reads += 1;
            }
            return polled;
        }
    }
}

impl AsyncWrite for UringTcp<'_> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.get_mut().tcp).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.get_mut().tcp).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.get_mut().tcp).poll_shutdown(cx)
    }
}

// Miri has no shims for io_uring or sockets: these are real-kernel tests.
#[cfg(all(test, not(miri)))]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, UnixStream};

    /// Polls one chunk out of a raw ring into `buf`.
    async fn read_ring(recv: &mut MultishotRecv, buf: &mut [u8]) -> io::Result<usize> {
        std::future::poll_fn(|cx| {
            let mut out = ReadBuf::new(buf);
            match recv.poll_recv(cx, &mut out) {
                Poll::Ready(Ok(())) => Poll::Ready(Ok(out.filled().len())),
                Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
                Poll::Pending => Poll::Pending,
            }
        })
        .await
    }

    #[tokio::test]
    async fn multishot_reads_data_then_eof() {
        if !probe().available() {
            return;
        }
        let (a, mut b) = UnixStream::pair().expect("pair");
        let mut recv = MultishotRecv::new(a.as_raw_fd()).expect("ring");
        b.write_all(b"hello ").await.expect("write");
        b.write_all(b"world").await.expect("write");
        let mut got = Vec::new();
        let mut buf = [0u8; 64];
        while got.len() < 11 {
            let n = read_ring(&mut recv, &mut buf).await.expect("ring read");
            assert!(n > 0, "unexpected EOF before the payload");
            got.extend_from_slice(&buf[..n]);
        }
        assert_eq!(got, b"hello world");
        b.shutdown().await.expect("half close");
        assert_eq!(read_ring(&mut recv, &mut buf).await.expect("eof"), 0);
        // Every provided buffer is either posted or waiting for delivery.
        assert_eq!(recv.in_ring + recv.packets.len(), BUFFERS as usize);
    }

    #[tokio::test]
    async fn multishot_recycles_buffers_over_a_large_transfer() {
        if !probe().available() {
            return;
        }
        let (a, mut b) = UnixStream::pair().expect("pair");
        let mut recv = MultishotRecv::new(a.as_raw_fd()).expect("ring");
        let total = 4 * 1024 * 1024usize;
        let writer = tokio::spawn(async move {
            let chunk = vec![0xABu8; 16 * 1024];
            for _ in 0..total / chunk.len() {
                b.write_all(&chunk).await.expect("write");
            }
            b.shutdown().await.expect("half close");
        });
        let mut sum = 0usize;
        let mut all = true;
        let mut buf = [0u8; 4096];
        loop {
            let n = read_ring(&mut recv, &mut buf).await.expect("ring read");
            if n == 0 {
                break;
            }
            sum += n;
            all &= buf[..n].iter().all(|byte| *byte == 0xAB);
        }
        writer.await.expect("writer");
        assert_eq!(sum, total, "no bytes lost");
        assert!(all, "no bytes corrupted");
        // Nothing is stuck: all buffers are back in the provided ring.
        assert_eq!(recv.in_ring, BUFFERS as usize);
        assert!(recv.packets.is_empty());
        assert!(!recv.armed, "the multishot ended at EOF");
    }

    #[tokio::test]
    async fn tcp_adapter_matches_plain_reads_and_half_close() {
        if !probe().available() {
            return;
        }
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let mut client = tokio::spawn(async move { tokio::net::TcpStream::connect(addr).await })
            .await
            .expect("join")
            .expect("connect");
        let (mut server, _) = listener.accept().await.expect("accept");

        let payload: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
        let expected = payload.clone();
        let writer = tokio::spawn(async move {
            client.write_all(&payload).await.expect("write");
            client.shutdown().await.expect("half close");
            client
        });
        let mut adapter = UringTcp::forced(&mut server);
        let mut got = Vec::new();
        adapter.read_to_end(&mut got).await.expect("adapter read");
        let mut client = writer.await.expect("writer");
        assert_eq!(got, expected, "the ring must not lose or reorder bytes");
        let stats = adapter.stats();
        assert!(stats.completions > 0, "reads went through the ring");
        assert_eq!(stats.fallbacks, 0, "the ring stayed up: {stats:?}");

        // The write half still works after the read side hit EOF.
        adapter.write_all(b"reply").await.expect("adapter write");
        adapter.flush().await.expect("flush");
        adapter.shutdown().await.expect("shutdown");
        let mut reply = Vec::new();
        client.read_to_end(&mut reply).await.expect("client read");
        assert_eq!(reply, b"reply");
    }

    #[tokio::test]
    async fn tcp_adapter_short_caller_buffer_keeps_the_rest() {
        if !probe().available() {
            return;
        }
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let mut client = tokio::spawn(async move { tokio::net::TcpStream::connect(addr).await })
            .await
            .expect("join")
            .expect("connect");
        let (mut server, _) = listener.accept().await.expect("accept");
        let payload = vec![0x5Au8; 10_000];
        let expected = payload.clone();
        let writer = tokio::spawn(async move {
            client.write_all(&payload).await.expect("write");
            client.shutdown().await.expect("half close");
        });
        let mut adapter = UringTcp::forced(&mut server);
        let mut got = Vec::new();
        let mut buf = [0u8; 7];
        loop {
            let n = adapter.read(&mut buf).await.expect("adapter read");
            if n == 0 {
                break;
            }
            got.extend_from_slice(&buf[..n]);
        }
        writer.await.expect("writer");
        assert_eq!(got, expected, "a short caller buffer must not drop bytes");
    }

    #[tokio::test]
    async fn tcp_adapter_falls_back_on_submit_error_and_keeps_data() {
        if !probe().available() {
            return;
        }
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let mut client = tokio::spawn(async move { tokio::net::TcpStream::connect(addr).await })
            .await
            .expect("join")
            .expect("connect");
        let (mut server, _) = listener.accept().await.expect("accept");

        let mut adapter = UringTcp::forced(&mut server);
        client.write_all(b"first").await.expect("write");
        let mut buf = [0u8; 128];
        let n = adapter.read(&mut buf).await.expect("ring read");
        assert_eq!(&buf[..n], b"first");
        adapter.ring_mut().expect("ring").fail_submits = 1;

        // Enough data to run the two provided buffers dry: the ring has to
        // re-arm, its submission fails, and the adapter must continue on the
        // plain path without losing a byte.
        let big: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
        let expected = big.clone();
        let writer = tokio::spawn(async move {
            client.write_all(&big).await.expect("write");
            client.shutdown().await.expect("half close");
        });
        let mut got = Vec::new();
        adapter
            .read_to_end(&mut got)
            .await
            .expect("read after fallback");
        writer.await.expect("writer");
        assert_eq!(got, expected, "the fallback must not lose bytes");
        let stats = adapter.stats();
        assert!(stats.fallbacks >= 1, "fell back: {stats:?}");
        assert!(stats.plain_reads > 0, "plain reads served: {stats:?}");
    }

    #[tokio::test]
    async fn shutdown_cancels_and_recycles_buffers() {
        if !probe().available() {
            return;
        }
        let (a, mut b) = UnixStream::pair().expect("pair");
        let mut recv = MultishotRecv::new(a.as_raw_fd()).expect("ring");
        b.write_all(b"payload").await.expect("write");
        let mut buf = [0u8; 64];
        let n = read_ring(&mut recv, &mut buf).await.expect("read");
        assert_eq!(&buf[..n], b"payload");
        assert!(recv.shutdown().is_empty());
        assert!(!recv.armed, "the request was cancelled");
        assert!(recv.packets.is_empty());
        assert_eq!(recv.in_ring, BUFFERS as usize, "every buffer is back");
    }

    #[tokio::test]
    async fn non_socket_fd_is_a_recoverable_failure() {
        if !probe().available() {
            return;
        }
        use std::os::fd::FromRawFd;
        let mut fds = [0i32; 2];
        // SAFETY: `fds` has room for two descriptors.
        assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
        // SAFETY: fresh descriptors owned here.
        let (pipe_read, _pipe_write) =
            unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
        let mut recv = MultishotRecv::new(pipe_read.as_raw_fd()).expect("ring");
        let mut buf = [0u8; 16];
        read_ring(&mut recv, &mut buf)
            .await
            .expect_err("recv on a pipe must fail");
        assert!(
            recv.recoverable,
            "an unsupported fd is a ring failure, not a socket error"
        );
    }

    #[tokio::test]
    async fn tcp_adapter_reports_a_reset() {
        if !probe().available() {
            return;
        }
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let client = tokio::spawn(async move { tokio::net::TcpStream::connect(addr).await })
            .await
            .expect("join")
            .expect("connect");
        let (mut server, _) = listener.accept().await.expect("accept");
        // SO_LINGER(0) turns close into a RST (tokio's set_linger is
        // deprecated for blocking the drop).
        let linger = libc::linger {
            l_onoff: 1,
            l_linger: 0,
        };
        // SAFETY: `linger` is a valid `struct linger` and `client` an open socket.
        let rc = unsafe {
            libc::setsockopt(
                client.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_LINGER,
                &linger as *const libc::linger as *const libc::c_void,
                std::mem::size_of::<libc::linger>() as libc::socklen_t,
            )
        };
        assert_eq!(rc, 0, "SO_LINGER: {}", io::Error::last_os_error());
        drop(client);
        let mut adapter = UringTcp::forced(&mut server);
        let mut buf = [0u8; 64];
        let mut outcome = Ok(0);
        for _ in 0..16 {
            outcome = adapter.read(&mut buf).await;
            if outcome.as_ref().is_err() || outcome.as_ref().is_ok_and(|n| *n == 0) {
                break;
            }
        }
        assert!(
            outcome.is_err(),
            "a reset must surface as an error, got {outcome:?}"
        );
    }
}
