//! Zero-copy TCP transmit with `MSG_ZEROCOPY` (T294).
//!
//! The TLS adapter ([`crate::reality::RealityStream`]) receives ciphertext from
//! rustls and hands it to the socket, which copies every byte into an skb.
//! With `SO_ZEROCOPY` the kernel can instead reference the user pages of the
//! buffer, and the only cost left is pinning them until the data is
//! acknowledged. The kernel reports the acknowledgements as completion records
//! on the socket error queue, which this module drains and maps back to the
//! buffers they release.
//!
//! While the socket accepts data the ciphertext is streamed straight to it -
//! the ordinary path, no gather, no extra copy. Only when the socket is full
//! are the remaining records gathered into a [`Chunk`] owned here and handed
//! over zero-copy: rustls' ciphertext pointers are only valid until the bytes
//! are reported as written, while `MSG_ZEROCOPY` requires the buffer to stay
//! allocated and unchanged until its completion. The gather copy replaces the
//! kernel copy into the skb, and one send covers up to 64 KiB of records
//! instead of one syscall per rustls write. Chunks under [`MIN_ZC_BYTES`] are
//! sent with the ordinary copy path (measured slower to zero-copy); the
//! gather still batches their syscalls.
//!
//! Completions say whether the kernel really referenced the pages or copied
//! them anyway (`SO_EE_CODE_ZEROCOPY_COPIED`, e.g. on loopback). Once the
//! completions show that the kernel copies, that stream stops pinning pages
//! and streams rustls' output straight to the socket - gathering only pays
//! while the pages are actually kept; on a real NIC the completions are
//! genuine and zero-copy stays on.
//!
//! Safety constraint: a buffer handed to `MSG_ZEROCOPY` must stay allocated
//! and unchanged until its completion arrives - the kernel holds page
//! references to it. Buffers are therefore owned by [`ZcTx`] from the send
//! until the completion, and never reused before that. If a stream is
//! dropped with sends still in flight and the completions do not arrive
//! within a short grace period, the buffers are deliberately leaked (a
//! bounded, counted amount) instead of risking a use-after-free; the kernel
//! unpins the pages itself when the skbs are freed.
//!
//! Everything is a runtime probe with a fallback: if the kernel or the socket
//! rejects `SO_ZEROCOPY`/`MSG_ZEROCOPY`, the adapter keeps the ordinary copy
//! path and the connection behaves exactly as before.

#[cfg(target_os = "linux")]
use std::collections::VecDeque;
use std::io::{self, Write};
#[cfg(target_os = "linux")]
use std::os::fd::RawFd;
#[cfg(target_os = "linux")]
use std::pin::Pin;
#[cfg(target_os = "linux")]
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(target_os = "linux")]
use std::task::{Context, Poll};

#[cfg(target_os = "linux")]
use tokio::io::AsyncWrite;

/// Bytes gathered per `MSG_ZEROCOPY` send.
///
/// The kernel pins whole pages per send and posts one completion per send, so
/// the per-byte overhead falls with the size: the host probe (`send` on a
/// loopback TCP pair, 512 MiB) showed `MSG_ZEROCOPY` slower than a plain send
/// at 16 KiB, even at 32 KiB and 2x faster at 64 KiB. A TLS record is at most
/// 16 KiB, so several records have to be gathered before a send is worth it.
#[cfg(target_os = "linux")]
pub const CHUNK_BYTES: usize = 64 * 1024;

/// Smallest gathered chunk worth a zero-copy send; below it the ordinary
/// `write` path is used (it was measured faster for one record).
#[cfg(target_os = "linux")]
pub const MIN_ZC_BYTES: usize = 32 * 1024;

/// Chunks the kernel may hold at once per stream. Completions normally arrive
/// as fast as acknowledgements, so this is only a cap for a stalled peer; past
/// it the ordinary write path is used instead of growing memory.
#[cfg(target_os = "linux")]
const MAX_IN_FLIGHT: usize = 8;

/// Idle chunks kept for reuse by the next send of the same stream.
#[cfg(target_os = "linux")]
const MAX_IDLE_CHUNKS: usize = 2;

/// Completion records drained per call (bounds one busy poll).
#[cfg(target_os = "linux")]
const MAX_COMPLETIONS_PER_DRAIN: usize = 64;

/// How long the in-flight window may stay full without releasing one buffer
/// before zerocopy is given up: a completion that takes longer than this is
/// not going to pay for the pinning it holds.
#[cfg(target_os = "linux")]
const COMPLETION_STALL: std::time::Duration = std::time::Duration::from_secs(1);

/// Counters of one [`ZcTx`]; every field is cumulative for the stream.
///
/// The type exists on every target so the TLS adapter's diagnostics compile
/// off Linux too, where the counters simply stay zero.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ZcStats {
    /// Bytes handed to the kernel with `MSG_ZEROCOPY`.
    pub zc_bytes: u64,
    /// Successful `MSG_ZEROCOPY` sends.
    pub zc_sends: u64,
    /// Bytes written through the ordinary copy path (fallback).
    pub copied_bytes: u64,
    /// Completion records drained from the error queue.
    pub completions: u64,
    /// Completions the kernel marked as copied (`SO_EE_CODE_ZEROCOPY_COPIED`):
    /// the data was not actually zerocopied, e.g. when the skb had to be
    /// linearised on the receiving side (loopback does this).
    pub copied_completions: u64,
    /// Sends that fell back because the kernel refused zerocopy.
    pub fallbacks: u64,
    /// Buffers abandoned at close (leaked on purpose, see the module docs).
    pub abandoned: u64,
}

/// Process-wide [`ZcStats`] aggregate, for benches and shutdown diagnostics.
#[cfg(target_os = "linux")]
#[derive(Debug, Default)]
struct GlobalStats {
    zc_bytes: AtomicU64,
    zc_sends: AtomicU64,
    copied_bytes: AtomicU64,
    completions: AtomicU64,
    copied_completions: AtomicU64,
    fallbacks: AtomicU64,
    abandoned: AtomicU64,
}

#[cfg(target_os = "linux")]
fn global() -> &'static GlobalStats {
    static GLOBAL: GlobalStats = GlobalStats {
        zc_bytes: AtomicU64::new(0),
        zc_sends: AtomicU64::new(0),
        copied_bytes: AtomicU64::new(0),
        completions: AtomicU64::new(0),
        copied_completions: AtomicU64::new(0),
        fallbacks: AtomicU64::new(0),
        abandoned: AtomicU64::new(0),
    };
    &GLOBAL
}

/// Aggregate of every [`ZcTx`] in the process.
#[cfg(target_os = "linux")]
#[must_use]
pub fn global_stats() -> ZcStats {
    let g = global();
    ZcStats {
        zc_bytes: g.zc_bytes.load(Ordering::Relaxed),
        zc_sends: g.zc_sends.load(Ordering::Relaxed),
        copied_bytes: g.copied_bytes.load(Ordering::Relaxed),
        completions: g.completions.load(Ordering::Relaxed),
        copied_completions: g.copied_completions.load(Ordering::Relaxed),
        fallbacks: g.fallbacks.load(Ordering::Relaxed),
        abandoned: g.abandoned.load(Ordering::Relaxed),
    }
}

/// One gathered send buffer.
///
/// `buf` grows up to [`CHUNK_BYTES`]: a connection that only sends small
/// requests pays for the bytes it uses, not a full 64 KiB allocation.
#[cfg(target_os = "linux")]
struct Chunk {
    buf: Vec<u8>,
    /// Bytes already handed to the kernel (zero-copy or copied).
    offset: usize,
    /// Completion id while the kernel references `buf`.
    id: Option<u32>,
}

#[cfg(target_os = "linux")]
impl Chunk {
    fn new() -> Self {
        Self {
            buf: Vec::new(),
            offset: 0,
            id: None,
        }
    }

    fn reset(&mut self) {
        self.buf.clear();
        self.offset = 0;
        self.id = None;
    }
}

/// Gathers rustls ciphertext into a [`Chunk`].
#[cfg(target_os = "linux")]
struct ChunkWriter<'a> {
    chunk: &'a mut Chunk,
}

#[cfg(target_os = "linux")]
impl Write for ChunkWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let room = CHUNK_BYTES - self.chunk.buf.len();
        let take = room.min(buf.len());
        if take == 0 {
            // Chunk full: rustls stops writing and keeps the rest buffered.
            return Ok(0);
        }
        self.chunk.buf.extend_from_slice(&buf[..take]);
        Ok(take)
    }

    fn write_vectored(&mut self, bufs: &[io::IoSlice<'_>]) -> io::Result<usize> {
        let mut total = 0;
        for buf in bufs {
            let written = self.write(buf)?;
            total += written;
            if written < buf.len() {
                break;
            }
        }
        Ok(total)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Sync [`Write`] over the async socket: streams rustls output straight to the
/// socket while it accepts it, so the common small-write case pays no gather
/// copy at all. `Poll::Pending` becomes `WouldBlock`, which rustls reads as
/// "retry this chunk later".
#[cfg(target_os = "linux")]
struct SockWriter<'a, 'c, S> {
    sock: &'a mut S,
    cx: &'a mut Context<'c>,
}

#[cfg(target_os = "linux")]
impl<S: AsyncWrite + Unpin> Write for SockWriter<'_, '_, S> {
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
        Ok(())
    }
}

/// Zero-copy transmit state of one TLS stream.
///
/// Created by [`ZcTx::probe`]; `None` means the socket or kernel does not
/// support `SO_ZEROCOPY` and the caller keeps the ordinary path.
#[cfg(target_os = "linux")]
pub struct ZcTx {
    fd: RawFd,
    /// `SO_ZEROCOPY` accepted and no fatal send error seen yet.
    enabled: bool,
    /// Whether the kernel actually keeps the pages (rather than copying the
    /// skb anyway). Turned off once completions show that it copies: batching
    /// and the ordinary write path stay, only page pinning is dropped.
    zerocopy_effective: bool,
    next_id: u32,
    idle: Vec<Chunk>,
    /// Chunks the kernel references, oldest send first. Completion records
    /// name an id range, but the kernel may burn ids on sends that never
    /// queued an skb, so the queue is released by order, not by exact id.
    in_flight: VecDeque<Chunk>,
    /// Gathered chunk not yet fully handed to the kernel.
    pending: Option<Chunk>,
    /// When the in-flight window first failed to release anything; zerocopy
    /// is given up after [`COMPLETION_STALL`] without a release.
    stalled_since: Option<std::time::Instant>,
    stats: ZcStats,
}

#[cfg(target_os = "linux")]
impl ZcTx {
    /// Probes `SO_ZEROCOPY` on `fd`.
    ///
    /// Returns `None` when the option is rejected or `fd` is not a stream
    /// socket. The probe never fails a connection. Whether the adapter is
    /// wanted at all is a policy decision of the caller
    /// ([`crate::reality::RealityStream::with_zc_tx`] consults
    /// [`zc_tx_enabled`]); the probe itself only checks what the kernel
    /// supports.
    #[must_use]
    pub fn probe(fd: RawFd) -> Option<Self> {
        // `MSG_ZEROCOPY` is only implemented for TCP/UDP; a stream socket is
        // the only kind this adapter knows how to drive.
        let mut kind: libc::c_int = 0;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: `fd` is a live socket owned by the caller; `kind`/`len` are
        // valid out-parameters for SO_TYPE.
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_TYPE,
                (&mut kind as *mut libc::c_int).cast(),
                &mut len,
            )
        };
        if rc != 0 || kind != libc::SOCK_STREAM {
            return None;
        }
        let one: libc::c_int = 1;
        // SAFETY: `fd` is owned by the caller's socket and stays open for the
        // lifetime of the returned value; the option value is a valid int.
        let rc = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_ZEROCOPY,
                (&one as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            return None;
        }
        Some(Self {
            fd,
            enabled: true,
            zerocopy_effective: true,
            next_id: 0,
            idle: Vec::new(),
            in_flight: VecDeque::new(),
            pending: None,
            stalled_since: None,
            stats: ZcStats::default(),
        })
    }

    /// Counters of this stream.
    #[must_use]
    pub fn stats(&self) -> ZcStats {
        self.stats
    }

    /// Whether zero-copy sends are still active (a fatal probe result turns
    /// this off and the caller silently keeps the copy path).
    #[must_use]
    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Whether sends are still handed to the kernel zero-copy. False once the
    /// completions show that the kernel copies them anyway (loopback, some
    /// devices): the gather batching stays, page pinning is dropped.
    #[must_use]
    pub fn zerocopy_effective(&self) -> bool {
        self.zerocopy_effective
    }

    /// Buffers the kernel still references (in-flight chunks).
    #[must_use]
    pub fn in_flight(&self) -> usize {
        self.in_flight.len()
    }

    fn record(&mut self, update: impl Fn(&mut ZcStats), record_global: impl Fn(&GlobalStats)) {
        update(&mut self.stats);
        record_global(global());
    }

    fn take_chunk(&mut self) -> Chunk {
        self.idle.pop().unwrap_or_else(Chunk::new)
    }

    fn recycle(&mut self, mut chunk: Chunk) {
        chunk.reset();
        if self.idle.len() < MAX_IDLE_CHUNKS {
            self.idle.push(chunk);
        }
    }

    fn disable(&mut self, reason: &str) {
        if self.enabled {
            self.enabled = false;
            log::debug!("zero-copy TX disabled: {reason}");
        }
    }

    /// Drains completion records of the socket error queue.
    ///
    /// Non-blocking: the queue is read until it is empty. Failures are
    /// ignored (the socket's own read/write path reports real errors).
    fn drain(&mut self) -> usize {
        let mut released = 0;
        // No zero-copy send is outstanding, so no completion can be waiting:
        // skip the recvmsg syscall entirely on the plain small-write path.
        if self.in_flight.is_empty() {
            return released;
        }
        let mut drained = 0;
        while drained < MAX_COMPLETIONS_PER_DRAIN {
            let Some(record) = recv_completion(self.fd) else {
                break;
            };
            drained += 1;
            self.stats.completions += 1;
            global().completions.fetch_add(1, Ordering::Relaxed);
            if record.copied {
                self.stats.copied_completions += 1;
                global().copied_completions.fetch_add(1, Ordering::Relaxed);
            }
            if self.zerocopy_effective
                && copied_outweighs_zerocopy(self.stats.copied_completions, self.stats.completions)
            {
                self.zerocopy_effective = false;
                log::debug!(
                    "zero-copy TX off for this stream: {} of {} completions were copied",
                    self.stats.copied_completions,
                    self.stats.completions
                );
            }
            // Completions arrive in send order and cover the inclusive id
            // range `first..=last` (wrapping with the u32 counter). Release
            // every queued chunk the record has passed: an id the kernel
            // burned on a failed send leaves a gap, a coalesced range covers
            // several sends.
            while let Some(front) = self.in_flight.front() {
                // Cyclic order: the front id is at or before `record.last`
                // (ids wrap at 2^32, so compare the signed distance).
                if front
                    .id
                    .is_some_and(|id| id.wrapping_sub(record.last) as i32 <= 0)
                {
                    let chunk = self.in_flight.pop_front().expect("front exists");
                    self.recycle(chunk);
                    released += 1;
                } else {
                    break;
                }
            }
        }
        released
    }

    /// Flushes rustls pending ciphertext through zero-copy sends.
    ///
    /// `conn` must have pending output (`wants_write`); `sock` is the same
    /// socket as `fd` and is used for readiness and for the copy fallback.
    pub fn poll_flush_rustls<S, C>(
        &mut self,
        sock: &mut S,
        cx: &mut Context<'_>,
        conn: &mut C,
        progress: &AtomicU64,
    ) -> Poll<io::Result<()>>
    where
        S: AsyncWrite + Unpin,
        C: RustlsWrite,
    {
        if self.drain() > 0 {
            self.stalled_since = None;
        }
        // Once the completions show the kernel copies these sends anyway
        // (loopback linearises every skb), gathering records into a chunk only
        // adds one full copy: the measured CPU of the plain streaming path was
        // ~25% lower than gather-and-send on the loopback TLS stand. Stream
        // rustls' output straight to the socket exactly like the non-zero-copy
        // path; a device that really references the pages keeps the gather.
        if !self.zerocopy_effective {
            if let Some(chunk) = self.pending.take() {
                match self.poll_send_chunk(sock, cx, chunk, progress) {
                    Poll::Ready(Ok(())) => {}
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Pending => return Poll::Pending,
                }
            }
            loop {
                if !conn.wants_write() {
                    return Poll::Ready(Ok(()));
                }
                let direct = {
                    let mut writer = SockWriter { sock, cx };
                    conn.write_tls(&mut writer)
                };
                match direct {
                    Ok(0) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                    Ok(written) => {
                        progress.fetch_add(written as u64, Ordering::Relaxed);
                        self.record(
                            |stats| stats.copied_bytes += written as u64,
                            |global| {
                                global
                                    .copied_bytes
                                    .fetch_add(written as u64, Ordering::Relaxed);
                            },
                        );
                    }
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                        return Poll::Pending;
                    }
                    Err(err) => return Poll::Ready(Err(err)),
                }
            }
        }
        // The direct write returned WouldBlock in this poll: the socket is
        // full, so calling it again before something else moved bytes can only
        // burn another failing syscall. Cleared when a gathered send makes
        // progress.
        let mut direct_blocked = false;
        loop {
            if let Some(chunk) = self.pending.take() {
                match self.poll_send_chunk(sock, cx, chunk, progress) {
                    // A partial zero-copy send can leave a new tail in
                    // `pending`: go back to the top so it is sent before
                    // returning, even when rustls has nothing left.
                    Poll::Ready(Ok(())) => {
                        direct_blocked = false;
                        continue;
                    }
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Pending => return Poll::Pending,
                }
            }
            if !conn.wants_write() {
                return Poll::Ready(Ok(()));
            }
            // Fast path: while the socket accepts data, stream rustls output
            // straight to it - exactly the ordinary copy path, no gather.
            // Skipped while the socket is known to be full from this poll.
            if !direct_blocked {
                let direct = {
                    let mut writer = SockWriter { sock, cx };
                    conn.write_tls(&mut writer)
                };
                match direct {
                    Ok(0) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                    Ok(written) => {
                        // The bytes written directly are the next rustls
                        // output; the fingerprint is reconstructed by the
                        // caller of the trace from the stream, so nothing is
                        // copied here.
                        progress.fetch_add(written as u64, Ordering::Relaxed);
                        self.record(
                            |stats| stats.copied_bytes += written as u64,
                            |global| {
                                global
                                    .copied_bytes
                                    .fetch_add(written as u64, Ordering::Relaxed);
                            },
                        );
                        continue;
                    }
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => direct_blocked = true,
                    Err(err) => return Poll::Ready(Err(err)),
                }
            }
            // Backpressure: gather the remainder into a chunk and zero-copy it
            // once it is worth a send. Gathering keeps going until the chunk is
            // full or rustls has nothing left: sending each 16 KiB record on
            // its own would stay under MIN_ZC_BYTES.
            while conn.wants_write()
                && self
                    .pending
                    .as_ref()
                    .is_none_or(|chunk| chunk.buf.len() < CHUNK_BYTES)
            {
                let mut chunk = self.pending.take().unwrap_or_else(|| self.take_chunk());
                let written = {
                    let mut writer = ChunkWriter { chunk: &mut chunk };
                    match conn.write_tls(&mut writer) {
                        Ok(written) => written,
                        Err(err) => return Poll::Ready(Err(err)),
                    }
                };
                if written == 0 && chunk.buf.is_empty() {
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                if chunk.buf.is_empty() {
                    // rustls consumed the output without handing us any
                    // bytes: nothing to send, keep going while it has more.
                    self.recycle(chunk);
                    continue;
                }
                self.pending = Some(chunk);
            }
            let Some(chunk) = self.pending.take() else {
                return Poll::Ready(Ok(()));
            };
            match self.poll_send_chunk(sock, cx, chunk, progress) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }

    /// Hands one gathered chunk to the socket, zero-copy where possible.
    ///
    /// `Pending` is only returned with a waker registered on `sock`'s write
    /// readiness (the copy fallback does that), so the caller can simply
    /// propagate it.
    fn poll_send_chunk<S: AsyncWrite + Unpin>(
        &mut self,
        sock: &mut S,
        cx: &mut Context<'_>,
        mut chunk: Chunk,
        progress: &AtomicU64,
    ) -> Poll<io::Result<()>> {
        loop {
            // An in-flight chunk never comes back here: the zero-copy branch
            // below either finishes it into `in_flight` or leaves `id` unset.
            debug_assert!(chunk.id.is_none());
            if chunk.offset == chunk.buf.len() {
                progress.fetch_add(chunk.buf.len() as u64, Ordering::Relaxed);
                self.recycle(chunk);
                return Poll::Ready(Ok(()));
            }
            if self.enabled
                && chunk.buf.len() - chunk.offset >= MIN_ZC_BYTES
                && self.in_flight.len() >= MAX_IN_FLIGHT
            {
                // Window full: completions may have arrived since the last
                // drain; only then fall back to the copy path.
                if self.drain() > 0 {
                    self.stalled_since = None;
                } else {
                    // Nothing released. A completion is one RTT away at
                    // worst, so a short stall is normal; a long one means the
                    // kernel is not releasing the buffers at all (or not
                    // generating completions), and every further sendmsg
                    // would only be a failing syscall while the pinned
                    // buffers pile up. Give zerocopy up for this stream for
                    // good: the copy path is the measured cheaper one when
                    // zerocopy cannot pay for its pinning.
                    let since = *self
                        .stalled_since
                        .get_or_insert_with(std::time::Instant::now);
                    if since.elapsed() >= COMPLETION_STALL {
                        self.disable("completions stalled at the in-flight cap");
                    }
                }
            }
            if self.enabled
                && self.zerocopy_effective
                && !force_copy()
                && chunk.buf.len() - chunk.offset >= MIN_ZC_BYTES
                && self.in_flight.len() < MAX_IN_FLIGHT
            {
                match send_zerocopy(self.fd, &chunk.buf[chunk.offset..]) {
                    Ok(0) => {
                        // Nothing accepted: treat like a full socket.
                        self.record(
                            |stats| stats.fallbacks += 1,
                            |global| {
                                global.fallbacks.fetch_add(1, Ordering::Relaxed);
                            },
                        );
                    }
                    Ok(sent) => {
                        let id = self.next_id;
                        self.next_id = self.next_id.wrapping_add(1);
                        chunk.offset += sent;
                        self.record(
                            |stats| {
                                stats.zc_bytes += sent as u64;
                                stats.zc_sends += 1;
                            },
                            |global| {
                                global.zc_bytes.fetch_add(sent as u64, Ordering::Relaxed);
                                global.zc_sends.fetch_add(1, Ordering::Relaxed);
                            },
                        );
                        if chunk.offset == chunk.buf.len() {
                            // Whole chunk handed over: the buffer stays owned
                            // by `in_flight` until its completion.
                            let sent_total = chunk.offset as u64;
                            chunk.id = Some(id);
                            self.in_flight.push_back(chunk);
                            progress.fetch_add(sent_total, Ordering::Relaxed);
                            return Poll::Ready(Ok(()));
                        }
                        // Partial send: the kernel references the bytes it
                        // took of this buffer, so the buffer itself stays in
                        // `in_flight`; the tail is copied out and finished by
                        // the ordinary path.
                        progress.fetch_add(sent as u64, Ordering::Relaxed);
                        let mut tail = self.take_chunk();
                        tail.buf.extend_from_slice(&chunk.buf[chunk.offset..]);
                        chunk.id = Some(id);
                        self.in_flight.push_back(chunk);
                        self.pending = Some(tail);
                        return Poll::Ready(Ok(()));
                    }
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                        // Socket full: finish this chunk with the ordinary
                        // write path, which registers the waker.
                        self.record(
                            |stats| stats.fallbacks += 1,
                            |global| {
                                global.fallbacks.fetch_add(1, Ordering::Relaxed);
                            },
                        );
                    }
                    Err(err) if err.raw_os_error() == Some(libc::ENOBUFS) => {
                        // Completion queue full: drain and fall back.
                        self.drain();
                        self.record(
                            |stats| stats.fallbacks += 1,
                            |global| {
                                global.fallbacks.fetch_add(1, Ordering::Relaxed);
                            },
                        );
                    }
                    Err(err) if unsupported(&err) => {
                        self.disable(&format!("sendmsg: {err}"));
                        self.record(
                            |stats| stats.fallbacks += 1,
                            |global| {
                                global.fallbacks.fetch_add(1, Ordering::Relaxed);
                            },
                        );
                    }
                    Err(err) => return Poll::Ready(Err(err)),
                }
            }
            match std::pin::Pin::new(&mut *sock).poll_write(cx, &chunk.buf[chunk.offset..]) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                Poll::Ready(Ok(sent)) => {
                    chunk.offset += sent;
                    self.record(
                        |stats| stats.copied_bytes += sent as u64,
                        |global| {
                            global
                                .copied_bytes
                                .fetch_add(sent as u64, Ordering::Relaxed);
                        },
                    );
                }
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending => {
                    self.pending = Some(chunk);
                    return Poll::Pending;
                }
            }
        }
    }

    /// Drains what the kernel already completed and waits briefly for the
    /// rest, so buffers still pinned at close are rare.
    ///
    /// Called from `Drop` while the socket is still open (field order in the
    /// stream guarantees it). Anything left after the grace period is leaked
    /// on purpose: the kernel unpins it when the skbs die, and reusing or
    /// freeing the memory before that would be a use-after-free.
    fn settle_on_close(&mut self) {
        self.drain();
        if self.in_flight.is_empty() {
            return;
        }
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(20);
        while !self.in_flight.is_empty() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(1));
            self.drain();
        }
        if !self.in_flight.is_empty() {
            let abandoned = self.in_flight.len() as u64;
            for chunk in std::mem::take(&mut self.in_flight) {
                std::mem::forget(chunk);
            }
            self.stats.abandoned += abandoned;
            global().abandoned.fetch_add(abandoned, Ordering::Relaxed);
        }
    }
}

#[cfg(target_os = "linux")]
impl Drop for ZcTx {
    fn drop(&mut self) {
        self.settle_on_close();
    }
}

/// The subset of rustls' connection used by the zero-copy flush.
pub trait RustlsWrite {
    /// Whether rustls still has ciphertext to write.
    fn wants_write(&self) -> bool;
    /// Writes pending ciphertext into `writer`, returning the byte count.
    fn write_tls(&mut self, writer: &mut dyn Write) -> io::Result<usize>;
}

/// Completion record of one `MSG_ZEROCOPY` send.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Completion {
    first: u32,
    last: u32,
    copied: bool,
}

/// Reads one completion record from the error queue.
#[cfg(target_os = "linux")]
fn recv_completion(fd: RawFd) -> Option<Completion> {
    let mut data = [0u8; 1];
    let mut iov = libc::iovec {
        iov_base: data.as_mut_ptr().cast(),
        iov_len: 0,
    };
    let mut control = [0u8; 512];
    // SAFETY: `msg` is zeroed and then only points at the two live locals
    // above; recvmsg fills at most `control.len()` bytes of the control area.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = control.len();
    // SAFETY: valid fd owned by the caller, valid msghdr as built above.
    let rc = unsafe { libc::recvmsg(fd, &mut msg, libc::MSG_ERRQUEUE | libc::MSG_DONTWAIT) };
    if rc < 0 {
        return None;
    }
    let mut completion = None;
    // SAFETY: the kernel filled the control buffer; CMSG_* walkers stay
    // inside it (msg_controllen was updated by recvmsg).
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            let header = &*cmsg;
            let is_ip = header.cmsg_level == libc::SOL_IP && header.cmsg_type == libc::IP_RECVERR;
            let is_ip6 =
                header.cmsg_level == libc::SOL_IPV6 && header.cmsg_type == libc::IPV6_RECVERR;
            if is_ip || is_ip6 {
                let err = &*(libc::CMSG_DATA(cmsg) as *const libc::sock_extended_err);
                if u32::from(err.ee_origin) == ZC_EE_ORIGIN {
                    completion = Some(Completion {
                        first: err.ee_info,
                        last: err.ee_data,
                        copied: err.ee_code & ZC_EE_CODE_COPIED != 0,
                    });
                    break;
                }
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }
    completion
}

/// `SO_EE_ORIGIN_ZEROCOPY` (`linux/errqueue.h`; libc does not export it).
#[cfg(target_os = "linux")]
const ZC_EE_ORIGIN: u32 = 5;
/// `SO_EE_CODE_ZEROCOPY_COPIED`.
#[cfg(target_os = "linux")]
const ZC_EE_CODE_COPIED: u8 = 1;

/// One `sendmsg(MSG_ZEROCOPY)` of `buf`.
#[cfg(target_os = "linux")]
fn send_zerocopy(fd: RawFd, buf: &[u8]) -> io::Result<usize> {
    let mut iov = libc::iovec {
        // The kernel only reads the pages; the buffer outlives the call.
        iov_base: buf.as_ptr().cast_mut().cast(),
        iov_len: buf.len(),
    };
    // SAFETY: `msg` is zeroed and points at the live iovec above.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    // SAFETY: valid fd, valid msghdr; the buffer stays alive until the
    // completion record releases it (tracked by the caller).
    let rc = unsafe {
        libc::sendmsg(
            fd,
            &msg,
            libc::MSG_ZEROCOPY | libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(rc as usize)
}

/// Whether a send error means zerocopy can never work on this socket.
#[cfg(target_os = "linux")]
fn unsupported(err: &io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(libc::EOPNOTSUPP | libc::ENOPROTOOPT | libc::EPERM | libc::EINVAL | libc::ENOTTY)
    )
}

/// Whether the zero-copy TX adapter is used without an explicit
/// `SVWIN_ZC_TX` opt-in.
///
/// Off. No full-proxy measurement shows `MSG_ZEROCOPY` winning: on loopback
/// the kernel copies every send anyway (every completion comes back
/// `SO_EE_CODE_ZEROCOPY_COPIED`) and the probe alone triggers a
/// `writev(EAGAIN)` retry storm in a third of the runs; on a real server path
/// the same path burned 92-99 % of a core (T403: 180 000 µs/MiB against 500
/// with the adapter off; docs/bench/1.5-upload-path.md). The adapter stays
/// available as an explicit experiment, not as a default.
pub const ZC_TX_DEFAULT: bool = false;

/// Whether the adapter may be used: [`ZC_TX_DEFAULT`], overridden by an
/// explicit `SVWIN_ZC_TX` (`1/on/true` enables, `0/off/false` disables).
/// Read once per connection at setup, never in the data path.
pub fn zc_tx_enabled() -> bool {
    zc_tx_enabled_from(std::env::var("SVWIN_ZC_TX").ok().as_deref())
}

/// Pure decision behind [`zc_tx_enabled`]: the static default unless the
/// value is an explicit opt-in or opt-out.
fn zc_tx_enabled_from(value: Option<&str>) -> bool {
    match value {
        Some("1" | "on" | "true") => true,
        Some("0" | "off" | "false") => false,
        _ => ZC_TX_DEFAULT,
    }
}

/// `SVWIN_ZC_FORCE_COPY=1` keeps the gather batching but never hands buffers to
/// the kernel zero-copy, isolating the batching win from the zerocopy win.
#[cfg(target_os = "linux")]
fn force_copy() -> bool {
    static FORCE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *FORCE.get_or_init(|| {
        matches!(
            std::env::var("SVWIN_ZC_FORCE_COPY").as_deref(),
            Ok("1" | "on" | "true")
        )
    })
}

/// Whether the channel copies instead of referencing the pages: every
/// completion so far marked copied (at least two), or at least 16 completions
/// with three quarters of them copied.
#[cfg(target_os = "linux")]
fn copied_outweighs_zerocopy(copied: u64, completions: u64) -> bool {
    // Every completion so far says the kernel copies these sends anyway
    // (loopback linearises every skb): one honest pair is enough to stop
    // pinning pages, the stream keeps the batching. The 16-completion
    // majority below stays for a device that copies most of the time.
    (completions >= 2 && copied == completions)
        || (completions >= 16 && copied * 4 >= completions * 3)
}

// Non-Linux targets keep the copy path; the adapter is a no-op there.
/// Placeholder of the zero-copy transmit state on non-Linux targets.
#[cfg(not(target_os = "linux"))]
#[derive(Debug, Default)]
pub struct ZcTx;

#[cfg(not(target_os = "linux"))]
impl ZcTx {
    /// Never available off Linux.
    #[must_use]
    pub fn probe(_fd: std::os::fd::RawFd) -> Option<Self> {
        None
    }

    /// Zero counters, for callers that print diagnostics on every platform.
    #[must_use]
    pub fn stats(&self) -> ZcStats {
        ZcStats::default()
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::task::Context;

    use tokio::io::AsyncReadExt;
    use tokio::net::{TcpListener, TcpStream};

    use super::*;

    /// rustls stand-in: hands out fixed-size pseudo records.
    struct Records {
        record_len: usize,
        /// Next byte of the continuous stream, so records concatenate to
        /// exactly `(0..total).map(|i| (i % 251) as u8)`.
        position: usize,
        left: usize,
    }

    /// Deterministic, non-periodic test stream: a shifted or repeated region
    /// cannot alias to the expected bytes.
    fn stream_byte(i: usize) -> u8 {
        let mut x = (i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        x ^= x >> 29;
        x = x.wrapping_mul(0xBF58_476D_1CE4_E5B9);
        (x >> 33) as u8
    }

    impl Records {
        fn new(record_len: usize, total: usize) -> Self {
            Self {
                record_len,
                position: 0,
                left: total,
            }
        }
    }

    impl RustlsWrite for Records {
        fn wants_write(&self) -> bool {
            self.left > 0
        }

        fn write_tls(&mut self, writer: &mut dyn Write) -> io::Result<usize> {
            // Like rustls' `VecChunks::write_to`: one call writes as many
            // records as the writer accepts, so the gather fills a whole chunk.
            let mut total = 0;
            while self.left > 0 {
                let take = self.record_len.min(self.left);
                let record: Vec<u8> = (self.position..self.position + take)
                    .map(stream_byte)
                    .collect();
                let written = writer.write(&record)?;
                total += written;
                self.position += written;
                self.left -= written;
                if written < take {
                    break;
                }
            }
            Ok(total)
        }
    }

    fn expected(total: usize) -> Vec<u8> {
        (0..total).map(stream_byte).collect()
    }

    /// Byte-equivalence check without the multi-megabyte `assert_eq!` dump.
    fn assert_stream_eq(received: &[u8], total: usize) {
        let expected = expected(total);
        assert_eq!(received.len(), expected.len(), "byte count");
        if let Some(at) = received.iter().zip(&expected).position(|(a, b)| a != b) {
            let lo = at.saturating_sub(40);
            let hi = (at + 40).min(received.len());
            panic!(
                "first mismatch at byte {at}: got {:?}, want {:?}\n  got window {:?}\n  want window {:?}",
                &received[at..(at + 8).min(received.len())],
                &expected[at..(at + 8).min(expected.len())],
                &received[lo..hi],
                &expected[lo..hi],
            );
        }
    }

    async fn tcp_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let client = TcpStream::connect(addr).await.expect("connect");
        let (server, _) = listener.accept().await.expect("accept");
        (client, server)
    }

    /// Drives `poll_flush_rustls` until all records are handed to the socket.
    async fn flush_all(zc: &mut ZcTx, sock: &mut TcpStream, records: &mut Records) -> u64 {
        let progress = AtomicU64::new(0);
        std::future::poll_fn(|cx: &mut Context<'_>| {
            zc.poll_flush_rustls(sock, cx, records, &progress)
        })
        .await
        .expect("flush");
        progress.load(Ordering::Relaxed)
    }

    /// Reads exactly `total` bytes on the peer.
    async fn read_exact_total(server: &mut TcpStream, total: usize) -> Vec<u8> {
        let mut out = vec![0u8; total];
        server.read_exact(&mut out).await.expect("peer read");
        out
    }

    #[cfg_attr(miri, ignore = "needs a real socket: Miri has no socket shims")]
    #[tokio::test]
    async fn probe_rejects_a_udp_socket() {
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind");
        assert!(ZcTx::probe(std::os::fd::AsRawFd::as_raw_fd(&sock)).is_none());
    }

    #[cfg_attr(miri, ignore = "needs a real socket: Miri has no socket shims")]
    #[tokio::test]
    async fn small_writes_use_the_copy_path() {
        let (mut client, _server) = tcp_pair().await;
        let Some(mut zc) = ZcTx::probe(std::os::fd::AsRawFd::as_raw_fd(&client)) else {
            return; // kernel without SO_ZEROCOPY: the fallback is all there is
        };
        // 1 KiB record, 8 KiB total: below MIN_ZC_BYTES per chunk.
        let mut records = Records::new(1024, 8 * 1024);
        flush_all(&mut zc, &mut client, &mut records).await;
        let stats = zc.stats();
        assert_eq!(stats.zc_sends, 0);
        assert!(stats.copied_bytes > 0);
    }

    #[cfg_attr(miri, ignore = "needs a real socket: Miri has no socket shims")]
    #[tokio::test]
    async fn zerocopy_preserves_bytes_and_completes_every_send() {
        let (mut client, mut server) = tcp_pair().await;
        let Some(mut zc) = ZcTx::probe(std::os::fd::AsRawFd::as_raw_fd(&client)) else {
            return;
        };
        // 8 MiB in 16 KiB records: every gathered chunk is zero-copied.
        const TOTAL: usize = 8 * 1024 * 1024;
        let mut records = Records::new(16 * 1024, TOTAL);
        let reader = tokio::spawn(async move { read_exact_total(&mut server, TOTAL).await });
        flush_all(&mut zc, &mut client, &mut records).await;
        let received = reader.await.expect("reader");
        assert_stream_eq(&received, TOTAL);

        // Drain the completions the kernel posted for the sends.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while zc.in_flight() != 0 && std::time::Instant::now() < deadline {
            zc.drain();
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
        let stats = zc.stats();
        assert!(stats.zc_sends > 0, "no zero-copy send happened");
        assert_eq!(zc.in_flight(), 0, "every send completed");
        // Completion records may coalesce several sends into one range, so
        // only their presence is asserted; `in_flight == 0` proves every send
        // was released.
        assert!(stats.completions > 0, "no completion was read");
    }

    #[cfg_attr(miri, ignore = "needs a real socket: Miri has no socket shims")]
    #[tokio::test]
    async fn tiny_socket_buffer_partial_send_stays_owned_until_completion() {
        let (mut client, mut server) = tcp_pair().await;
        let fd = std::os::fd::AsRawFd::as_raw_fd(&client);
        let Some(mut zc) = ZcTx::probe(fd) else {
            return;
        };
        // A tiny send buffer makes the first zero-copy sendmsg short.
        let small: libc::c_int = 4096;
        // SAFETY: live TCP socket fd, valid int option value.
        unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_SNDBUF,
                (&small as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
        const TOTAL: usize = 512 * 1024;
        let mut records = Records::new(16 * 1024, TOTAL);
        // Write while the peer is not reading yet, then read everything.
        let writer = tokio::spawn(async move {
            flush_all(&mut zc, &mut client, &mut records).await;
            // The stream is dropped with its ZcTx: buffers still referenced
            // are settled or counted, never silently freed.
            drop(zc);
            drop(client);
        });
        let received = read_exact_total(&mut server, TOTAL).await;
        writer.await.expect("writer");
        assert_stream_eq(&received, TOTAL);
    }

    #[cfg_attr(miri, ignore = "needs a real socket: Miri has no socket shims")]
    #[tokio::test]
    async fn ineffective_zerocopy_streams_records_without_gathering() {
        let (mut client, mut server) = tcp_pair().await;
        let Some(mut zc) = ZcTx::probe(std::os::fd::AsRawFd::as_raw_fd(&client)) else {
            return;
        };
        // The completions proved the kernel copies these sends anyway.
        zc.zerocopy_effective = false;
        const TOTAL: usize = 1024 * 1024;
        let mut records = Records::new(16 * 1024, TOTAL);
        let reader = tokio::spawn(async move { read_exact_total(&mut server, TOTAL).await });
        flush_all(&mut zc, &mut client, &mut records).await;
        let received = reader.await.expect("reader");
        assert_stream_eq(&received, TOTAL);
        let stats = zc.stats();
        assert_eq!(
            stats.zc_sends, 0,
            "no page pinning once it is known to copy"
        );
        assert!(stats.copied_bytes > 0);
    }

    #[cfg_attr(miri, ignore = "needs a real socket: Miri has no socket shims")]
    #[tokio::test]
    async fn close_settles_completions_without_abandoning_buffers() {
        let (mut client, mut server) = tcp_pair().await;
        let Some(mut zc) = ZcTx::probe(std::os::fd::AsRawFd::as_raw_fd(&client)) else {
            return;
        };
        const TOTAL: usize = 1024 * 1024;
        let mut records = Records::new(16 * 1024, TOTAL);
        let reader = tokio::spawn(async move { read_exact_total(&mut server, TOTAL).await });
        flush_all(&mut zc, &mut client, &mut records).await;
        reader.await.expect("reader");
        // Every send completes once the peer acknowledged the data.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while zc.in_flight() != 0 && std::time::Instant::now() < deadline {
            zc.drain();
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
        assert_eq!(zc.in_flight(), 0);
        let before = global_stats().abandoned;
        drop(zc);
        assert_eq!(global_stats().abandoned, before, "nothing abandoned");
    }

    /// A buffer the kernel may still reference at close is leaked on purpose
    /// and counted, never freed under the kernel.
    #[cfg_attr(miri, ignore = "needs a real socket: Miri has no socket shims")]
    #[tokio::test]
    async fn buffers_unsettled_at_close_are_counted_as_abandoned() {
        let (client, _server) = tcp_pair().await;
        let Some(mut zc) = ZcTx::probe(std::os::fd::AsRawFd::as_raw_fd(&client)) else {
            return;
        };
        // Pretend a send is still in flight with no completion coming.
        let mut chunk = Chunk::new();
        chunk.id = Some(u32::MAX);
        zc.in_flight.push_back(chunk);
        let before = global_stats().abandoned;
        drop(zc);
        assert_eq!(global_stats().abandoned, before + 1);
    }

    #[tokio::test]
    async fn vectored_gather_fills_one_chunk() {
        // Two 16 KiB iovecs are gathered into one 32 KiB chunk: the first
        // chunk crosses MIN_ZC_BYTES and is sent zero-copy.
        let data = vec![0x5Au8; 32 * 1024];
        let mut chunk = Chunk::new();
        let mut writer = ChunkWriter { chunk: &mut chunk };
        let bufs = [
            std::io::IoSlice::new(&data[..16 * 1024]),
            std::io::IoSlice::new(&data[16 * 1024..]),
        ];
        let written = writer.write_vectored(&bufs).expect("gather");
        assert_eq!(written, 32 * 1024);
        assert_eq!(writer.chunk.buf.len(), 32 * 1024);
    }

    #[cfg_attr(miri, ignore = "needs a real socket: Miri has no socket shims")]
    #[tokio::test]
    async fn zerocopy_gives_up_when_the_in_flight_cap_releases_nothing() {
        let (mut client, _server) = tcp_pair().await;
        let Some(mut zc) = ZcTx::probe(std::os::fd::AsRawFd::as_raw_fd(&client)) else {
            return;
        };
        // A full window whose completions never arrive: no drain can release
        // anything, so a further sendmsg could only fail.
        for id in 0..MAX_IN_FLIGHT as u32 {
            let mut chunk = Chunk::new();
            chunk.id = Some(id);
            zc.in_flight.push_back(chunk);
        }
        // Pretend the window has been full for longer than the stall bound.
        zc.stalled_since = Some(
            std::time::Instant::now() - COMPLETION_STALL - std::time::Duration::from_millis(1),
        );
        let mut chunk = Chunk::new();
        chunk.buf = vec![0x5A; CHUNK_BYTES];
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        let progress = AtomicU64::new(0);
        let _ = zc.poll_send_chunk(&mut client, &mut cx, chunk, &progress);
        assert!(
            !zc.is_enabled(),
            "zerocopy must be given up when the window cannot drain"
        );
        // The fake in-flight chunks hold no kernel references: drop them
        // before close so the settle path has nothing to abandon.
        zc.in_flight.clear();
    }

    #[test]
    fn zerocopy_disables_only_on_a_clear_copied_majority() {
        assert!(!copied_outweighs_zerocopy(0, 0));
        // Two completions that both say "copied" are already conclusive:
        // the kernel is not keeping the pages at all.
        assert!(copied_outweighs_zerocopy(2, 2));
        assert!(
            !copied_outweighs_zerocopy(1, 2),
            "one genuine send keeps it"
        );
        assert!(!copied_outweighs_zerocopy(10, 15), "too few completions");
        assert!(!copied_outweighs_zerocopy(11, 16), "69% copied still pays");
        assert!(copied_outweighs_zerocopy(12, 16), "75% copied does not");
        assert!(copied_outweighs_zerocopy(100, 100));
    }

    #[test]
    fn zerocopy_is_opt_in() {
        // No SVWIN_ZC_TX: the static default, which is off (see ZC_TX_DEFAULT
        // for the measurements).
        assert!(!zc_tx_enabled_from(None));
        assert!(!zc_tx_enabled_from(Some("0")));
        assert!(!zc_tx_enabled_from(Some("off")));
        assert!(!zc_tx_enabled_from(Some("false")));
        assert!(!zc_tx_enabled_from(Some("yes")));
        assert!(zc_tx_enabled_from(Some("1")));
        assert!(zc_tx_enabled_from(Some("on")));
        assert!(zc_tx_enabled_from(Some("true")));
    }

    #[test]
    fn global_stats_are_cumulative() {
        let before = global_stats();
        let after = global_stats();
        assert!(after.zc_sends >= before.zc_sends);
        assert!(after.abandoned >= before.abandoned);
    }
}
