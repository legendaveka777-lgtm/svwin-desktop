//! Relay socket on the data plane v2 reactor.
//!
//! [`Dp2Tcp`] wraps one `TcpStream`: receives run as a single multishot `recv`
//! over the reactor's stream buffer pool (the request is armed once and the
//! kernel keeps posting completions, selecting a provided buffer per chunk),
//! sends are batched `send` requests over fixed TX slots. The socket shares
//! the worker's ring with the TUN queue and every other relay socket.
//!
//! Same contract as [`crate::uring_socket::UringTcp`]: writes and the FIN go
//! through the socket directly, any ring failure switches this adapter to the
//! plain tokio path for the rest of its life, and chunks the ring already
//! received are delivered first.

use std::collections::VecDeque;
use std::io;
use std::os::fd::AsRawFd;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use io_uring::{opcode, squeue, types};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

use super::buffer::{OwnedBuf, ProvidedBuf};
use super::reactor::{
    FileSlot, GROUP_STREAM, OpId, OpKind, Reactor, TAG_STREAM_RX, TAG_TX, user_data,
};

/// TX slots of one relay socket.
const TX_SLOTS: usize = 16;
/// Staged sends submitted at this size.
const TX_BATCH: usize = 8;
/// Bounded drain of the ring on fallback or drop.
const DRAIN_SPINS: usize = 4096;
/// Bytes served on the plain path before the ring is attempted.
///
/// A short connection (SOCKS handshake, one request) lives below this and
/// never pays the per-connection ring setup (registered file, armed
/// multishot), which T338 measured to be a loss for short connections. A
/// bulk transfer crosses it after a few reads and gets the ring for the
/// bytes that matter.
const RING_AFTER: usize = 64 * 1024;

/// One TX slot.
struct TxSlot {
    buf: Vec<u8>,
    /// An owned buffer for this send: when set it is the payload (the
    /// staging `buf` is unused) and it goes back to its owner on completion.
    owned: Option<OwnedBuf>,
    len: usize,
    /// Bytes the kernel accepted so far (a short send resubmits the rest).
    sent: usize,
    request: bool,
}

impl TxSlot {
    /// The bytes of the request that are left to send.
    fn payload(&self) -> &[u8] {
        match &self.owned {
            Some(owned) => &owned[self.sent..],
            None => &self.buf[self.sent..self.len],
        }
    }
}

/// Counters of one relay socket adapter.
///
/// The copy counters are the point: `read_bytes`/`written_bytes` were copied
/// between the provided buffers and the caller, `owned_*` were not.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Dp2TcpStats {
    /// Bytes delivered to `AsyncRead` callers (copied out of provided buffers).
    pub read_bytes: u64,
    /// Bytes accepted from `AsyncWrite` callers (copied into TX slots).
    pub written_bytes: u64,
    /// Bytes handed out as owned buffers (no copy).
    pub owned_read_bytes: u64,
    /// Bytes accepted as owned buffers for sending (no copy).
    pub owned_write_bytes: u64,
    /// Owned buffers handed to readers.
    pub owned_reads: u64,
    /// Owned buffers accepted by writers.
    pub owned_writes: u64,
}

/// Receive side state.
struct Rx {
    op: OpId,
    /// The multishot request ended (EOF, error or no buffers): re-arm when
    /// the pool has space again.
    terminated: bool,
}

/// Send side state.
struct Tx {
    op: OpId,
    slots: Vec<TxSlot>,
    free: Vec<u16>,
    queue: VecDeque<u16>,
    inflight: usize,
    staged: Vec<squeue::Entry>,
}

/// Relay socket on the shared reactor.
pub struct Dp2Tcp<'a> {
    reactor: Arc<Reactor>,
    tcp: &'a mut TcpStream,
    file: Option<FileSlot>,
    rx: Option<Rx>,
    tx: Option<Tx>,
    /// Chunks the ring received before a fallback; delivered first.
    pending: VecDeque<Vec<u8>>,
    /// Partially delivered chunk: `(buffer, len, offset)`.
    leftover: Option<(ProvidedBuf, u32, u32)>,
    eof: bool,
    /// Switched to the plain tokio path.
    plain: bool,
    /// The ring was attempted (successfully or not): never retry.
    attempted: bool,
    /// Bytes served on the plain path so far (decides [`RING_AFTER`]).
    plain_bytes: usize,
    /// Adapter counters (copies vs owned transfers).
    stats: Dp2TcpStats,
}

/// A no-op context, for synchronous drains.
fn noop_context() -> Context<'static> {
    Context::from_waker(Waker::noop())
}

impl<'a> Dp2Tcp<'a> {
    /// Wraps `tcp`; the ring is attempted on the first read.
    pub fn new(reactor: Arc<Reactor>, tcp: &'a mut TcpStream) -> Self {
        Self {
            reactor,
            tcp,
            file: None,
            rx: None,
            tx: None,
            pending: VecDeque::new(),
            leftover: None,
            eof: false,
            plain: false,
            attempted: false,
            plain_bytes: 0,
            stats: Dp2TcpStats::default(),
        }
    }

    /// Counters of this adapter (copies vs owned transfers).
    pub fn stats(&self) -> Dp2TcpStats {
        self.stats
    }

    /// Whether this adapter already runs on the plain tokio path.
    pub fn degraded(&self) -> bool {
        self.plain
    }

    /// Sets the socket up on the ring: registered file, receive op and send
    /// op.
    fn setup(&mut self) -> io::Result<()> {
        let file = self.reactor.register_file(self.tcp.as_raw_fd())?;
        let rx_op = self.reactor.alloc_op(OpKind::StreamRx);
        let tx_op = self.reactor.alloc_op(OpKind::StreamTx);
        self.file = Some(file);
        self.rx = Some(Rx {
            op: rx_op,
            terminated: false,
        });
        self.tx = Some(Tx {
            op: tx_op,
            slots: (0..TX_SLOTS)
                .map(|_| TxSlot {
                    buf: Vec::new(),
                    owned: None,
                    len: 0,
                    sent: 0,
                    request: false,
                })
                .collect(),
            free: (0..TX_SLOTS as u16).rev().collect(),
            queue: VecDeque::new(),
            inflight: 0,
            staged: Vec::new(),
        });
        Ok(())
    }

    /// Arms the multishot receive when the pool can feed it.
    fn arm_rx(&mut self, cx: &mut Context<'_>) {
        let Some(rx) = &mut self.rx else {
            return;
        };
        if self.reactor.armed(rx.op) {
            return;
        }
        if self.reactor.stream_pool().available() == 0 {
            // No buffer to select: the multishot would end with ENOBUFS at
            // once. Wait for a return instead.
            if self.reactor.stream_pool().poll_space(cx).is_pending() {
                return;
            }
        }
        let Some(file) = self.file.as_ref().map(FileSlot::index) else {
            return;
        };
        let entry = opcode::RecvMulti::new(types::Fd(file as i32), GROUP_STREAM)
            .build()
            .flags(squeue::Flags::FIXED_FILE)
            .user_data(user_data(rx.op, TAG_STREAM_RX, 0));
        let mut entries = vec![entry];
        self.reactor.note_armed(rx.op);
        rx.terminated = false;
        if self.reactor.submit(&mut entries).is_err() {
            // The op was counted armed but nothing reached the kernel.
            self.reactor.note_disarmed(rx.op);
            rx.terminated = true;
            self.fall_back_to_plain(io::Error::other("receive submit failed"));
        }
    }

    /// Delivers one chunk into `buf`; returns whether bytes were written.
    fn deliver(&mut self, buf: &mut ReadBuf<'_>) -> bool {
        if let Some((chunk, len, offset)) = self.leftover.as_mut() {
            let take = (*len - *offset).min(buf.remaining() as u32) as usize;
            buf.put_slice(&chunk[*offset as usize..*offset as usize + take]);
            *offset += take as u32;
            if *offset == *len {
                self.leftover = None;
            }
            self.stats.read_bytes += take as u64;
            return take > 0;
        }
        false
    }

    /// Switches this adapter to the plain path, keeping received bytes.
    fn fall_back_to_plain(&mut self, cause: io::Error) {
        if self.plain {
            return;
        }
        log::debug!("data plane v2 relay receive degraded to tokio: {cause}");
        if let Some((chunk, len, offset)) = self.leftover.take() {
            self.pending
                .push_back(chunk[offset as usize..len as usize].to_vec());
        }
        if let Some(rx) = &self.rx {
            let op = rx.op;
            self.reactor.cancel_rx(op);
            let mut cx = noop_context();
            let mut spins = 0;
            while (self.reactor.inflight(op) > 0 || self.reactor.armed(op)) && spins < DRAIN_SPINS {
                spins += 1;
                match self.reactor.poll_rx(op, &mut cx) {
                    Poll::Ready(Ok(Some((buffer, len)))) => {
                        self.pending.push_back(buffer[..len as usize].to_vec());
                    }
                    Poll::Ready(_) => {}
                    Poll::Pending => std::thread::yield_now(),
                }
            }
            self.reactor.deferred_free(op);
            self.rx = None;
        }
        if let Some(tx) = &self.tx {
            let op = tx.op;
            let mut cx = noop_context();
            let mut spins = 0;
            while self.tx.as_ref().is_some_and(|tx| tx.inflight > 0) && spins < DRAIN_SPINS {
                spins += 1;
                match self.poll_tx(&mut cx) {
                    Poll::Ready(_) => {}
                    Poll::Pending => std::thread::yield_now(),
                }
            }
            self.reactor.deferred_free(op);
            self.tx = None;
        }
        self.plain = true;
    }

    /// Receives completed sends and returns their slots.
    ///
    /// A short send re-queues the remainder (and submits it); an `-EAGAIN`
    /// keeps the slot and retries once the socket is writable again.
    fn poll_tx(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // A send accepted earlier (or a short-send remainder) must be in the
        // kernel before waiting for completions.
        self.submit_tx(true);
        let Some(tx) = &self.tx else {
            return Poll::Ready(Ok(()));
        };
        let op = tx.op;
        let (slot, result) = match self.reactor.poll_tx(op, cx) {
            Poll::Ready(Ok(done)) => done,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Pending => return Poll::Pending,
        };
        let file = self.file.as_ref().map(FileSlot::index);
        let mut eagain = false;
        {
            let tx = self.tx.as_mut().expect("checked");
            let state = &mut tx.slots[slot as usize];
            if result >= 0 {
                state.sent += result as usize;
            }
            let retry = (result >= 0 && state.sent < state.len) || result == -libc::EAGAIN;
            if retry {
                if let Some(file) = file {
                    eagain = result == -libc::EAGAIN;
                    let (ptr, len) = {
                        let payload = state.payload();
                        (payload.as_ptr(), payload.len())
                    };
                    let entry = opcode::Send::new(types::Fd(file as i32), ptr, len as u32)
                        .build()
                        .flags(squeue::Flags::FIXED_FILE)
                        .user_data(user_data(op, TAG_TX, slot));
                    tx.staged.push(entry);
                }
            } else {
                tx.inflight = tx.inflight.saturating_sub(1);
                state.request = false;
                state.sent = 0;
                // The send is done with the bytes: an owned buffer returns to
                // its pool here, which may wake a waiting reader.
                state.owned = None;
                tx.queue.retain(|&queued| queued != slot);
                tx.free.push(slot);
            }
        }
        if eagain {
            // The socket buffer is full: wait for it to drain; the retry is
            // submitted at the top of the next poll.
            match self.tcp.poll_write_ready(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.submit_tx(true);
        if result < 0 && result != -libc::EAGAIN {
            return Poll::Ready(Err(io::Error::from_raw_os_error(-result)));
        }
        Poll::Ready(Ok(()))
    }

    /// Submits staged sends (always when `force`).
    fn submit_tx(&mut self, force: bool) {
        let Some(tx) = &mut self.tx else {
            return;
        };
        if tx.staged.is_empty() || (!force && tx.staged.len() < TX_BATCH) {
            return;
        }
        let mut entries = std::mem::take(&mut tx.staged);
        if self.reactor.submit(&mut entries).is_err() {
            // Unsubmitted sends: their slots never reached the kernel.
            let left = entries.len();
            for _ in 0..left {
                if let Some(slot) = tx.queue.pop_back() {
                    tx.slots[slot as usize].request = false;
                    // The request never reached the kernel: an owned buffer
                    // goes back to its owner instead of waiting for a
                    // completion that cannot arrive.
                    tx.slots[slot as usize].owned = None;
                    tx.free.push(slot);
                }
                tx.inflight = tx.inflight.saturating_sub(1);
            }
        }
    }

    /// Makes sure the ring is set up, for the owned path that has no plain
    /// form.
    ///
    /// The owned API skips the lazy start ([`RING_AFTER`]): a caller that asks
    /// for buffer ownership wants the ring, and a short connection that uses
    /// it pays the setup by its own choice. A failure degrades the adapter to
    /// the plain path as usual, and the owned call reports `Unsupported` so
    /// the caller switches to [`AsyncRead`]/[`AsyncWrite`].
    fn ensure_ring(&mut self) -> io::Result<()> {
        if self.plain {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "owned I/O needs the ring; use AsyncRead/AsyncWrite",
            ));
        }
        if self.attempted {
            return Ok(());
        }
        self.attempted = true;
        match self.setup() {
            Ok(()) => Ok(()),
            Err(error) => {
                log::debug!("data plane v2 relay ring unavailable: {error}");
                self.plain = true;
                Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    format!("owned I/O needs the ring: {error}"),
                ))
            }
        }
    }

    /// Receives into an owned buffer instead of the caller's [`ReadBuf`].
    ///
    /// `Ok(Some(buf))` is the kernel-filled provided buffer itself: no copy.
    /// The caller owns it until dropped, may keep it across awaits, split it
    /// into views and hand it to [`Dp2Tcp::write_owned`]. `Ok(None)` is EOF.
    ///
    /// Chunks received before a fallback are delivered first (as heap-owned
    /// buffers); after a fallback the call returns
    /// [`io::ErrorKind::Unsupported`] and the caller continues with
    /// [`AsyncRead`] - the plain path has no ownership to hand out.
    pub fn poll_read_owned(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Option<OwnedBuf>>> {
        loop {
            if let Some(chunk) = self.pending.pop_front() {
                return Poll::Ready(Ok(Some(OwnedBuf::from_vec(chunk))));
            }
            if let Some((chunk, len, offset)) = self.leftover.take() {
                let mut owned = chunk.into_owned();
                owned.advance(offset as usize);
                owned.truncate(len as usize - offset as usize);
                return Poll::Ready(Ok(Some(owned)));
            }
            if self.eof {
                return Poll::Ready(Ok(None));
            }
            if let Err(error) = self.ensure_ring() {
                return Poll::Ready(Err(error));
            }
            let Some(op) = self.rx.as_ref().map(|rx| rx.op) else {
                self.plain = true;
                continue;
            };
            self.arm_rx(cx);
            match self.reactor.poll_rx(op, cx) {
                Poll::Ready(Ok(Some((buffer, _len)))) => {
                    self.stats.owned_reads += 1;
                    self.stats.owned_read_bytes += buffer.len() as u64;
                    return Poll::Ready(Ok(Some(buffer.into_owned())));
                }
                Poll::Ready(Ok(None)) => {
                    self.eof = true;
                    return Poll::Ready(Ok(None));
                }
                Poll::Ready(Err(error)) => {
                    self.fall_back_to_plain(error);
                    continue;
                }
                Poll::Pending => {
                    // No live request: only a returned buffer can move this
                    // task (see the `AsyncRead` path). Owned TX slots hold
                    // provided buffers, so process their completions first:
                    // otherwise a parked reader could wait for a buffer that
                    // only its own unprocessed send completions will return.
                    if !self.reactor.armed(op) && self.reactor.inflight(op) == 0 {
                        self.release_tx_completions(cx);
                        match self.reactor.stream_pool().poll_space(cx) {
                            Poll::Ready(()) => continue,
                            Poll::Pending => {}
                        }
                    }
                    return Poll::Pending;
                }
            }
        }
    }

    /// Sends an owned buffer without copying it into a staging slot.
    ///
    /// `Ok(n)` means a send request owns `buf` now: the bytes are read straight
    /// from it and it returns to its owner (or pool) when the kernel completes
    /// the send. `Err((WouldBlock, buf))` means every TX slot is busy - retry
    /// after a flush or another write; other errors are real failures. After a
    /// fallback the error is [`io::ErrorKind::Unsupported`] and the caller
    /// writes through [`AsyncWrite`] instead - the bytes are returned intact.
    pub fn write_owned(&mut self, buf: OwnedBuf) -> Result<usize, (io::Error, OwnedBuf)> {
        if buf.is_empty() {
            return Ok(0);
        }
        if let Err(error) = self.ensure_ring() {
            return Err((error, buf));
        }
        let Some(file) = self.file.as_ref().map(FileSlot::index) else {
            return Err((io::Error::from(io::ErrorKind::BrokenPipe), buf));
        };
        let len = buf.len();
        let tx = self.tx.as_mut().expect("ring set up");
        let Some(slot) = tx.free.pop() else {
            return Err((io::Error::from(io::ErrorKind::WouldBlock), buf));
        };
        let state = &mut tx.slots[slot as usize];
        state.buf.clear();
        state.owned = Some(buf);
        state.len = len;
        state.sent = 0;
        state.request = true;
        let ptr = state.payload().as_ptr();
        let entry = opcode::Send::new(types::Fd(file as i32), ptr, len as u32)
            .build()
            .flags(squeue::Flags::FIXED_FILE)
            .user_data(user_data(tx.op, TAG_TX, slot));
        tx.queue.push_back(slot);
        tx.inflight += 1;
        tx.staged.push(entry);
        self.stats.owned_writes += 1;
        self.stats.owned_write_bytes += len as u64;
        self.submit_tx(false);
        Ok(len)
    }

    /// Processes completed sends without parking, bounded by the TX slots.
    ///
    /// Used by the owned reader before it waits on the pool: a completed send
    /// returns its owned provided buffer only when its completion is handled,
    /// and that buffer may be the wake source the reader is about to wait on.
    fn release_tx_completions(&mut self, cx: &mut Context<'_>) {
        for _ in 0..TX_SLOTS {
            if self.tx.as_ref().is_none_or(|tx| tx.inflight == 0) {
                return;
            }
            match self.poll_tx(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(error)) => {
                    self.fall_back_to_plain(error);
                    return;
                }
                Poll::Pending => return,
            }
        }
    }

    /// Waits (bounded) for the sends already accepted by the caller.
    fn drain_tx(&mut self) {
        let Some(tx) = &self.tx else {
            return;
        };
        let op = tx.op;
        let mut cx = noop_context();
        let mut spins = 0;
        while self.tx.as_ref().is_some_and(|tx| tx.inflight > 0) && spins < DRAIN_SPINS {
            spins += 1;
            match self.poll_tx(&mut cx) {
                Poll::Ready(_) => {}
                Poll::Pending => std::thread::yield_now(),
            }
        }
        self.reactor.deferred_free(op);
        self.tx = None;
    }
}

impl AsyncRead for Dp2Tcp<'_> {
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
            if let Some(chunk) = this.pending.front_mut() {
                let take = chunk.len().min(buf.remaining());
                buf.put_slice(&chunk[..take]);
                if take == chunk.len() {
                    this.pending.pop_front();
                } else {
                    chunk.drain(..take);
                }
                return Poll::Ready(Ok(()));
            }
            if !this.attempted && this.plain_bytes >= RING_AFTER {
                this.attempted = true;
                if let Err(error) = this.setup() {
                    log::debug!("data plane v2 relay ring unavailable: {error}");
                    this.plain = true;
                }
            }
            if !this.attempted {
                // Short connection: stay on the plain path until it proves
                // that it moves enough bytes to amortize the ring.
                let filled = buf.filled().len();
                let polled = Pin::new(&mut *this.tcp).poll_read(cx, buf);
                if matches!(polled, Poll::Ready(Ok(()))) {
                    this.plain_bytes += buf.filled().len() - filled;
                }
                return polled;
            }
            if this.plain {
                return Pin::new(&mut *this.tcp).poll_read(cx, buf);
            }
            if this.deliver(buf) {
                return Poll::Ready(Ok(()));
            }
            this.arm_rx(cx);
            let Some(rx) = &this.rx else {
                this.plain = true;
                continue;
            };
            match this.reactor.poll_rx(rx.op, cx) {
                Poll::Ready(Ok(Some((buffer, len)))) => {
                    this.leftover = Some((buffer, len, 0));
                    continue;
                }
                Poll::Ready(Ok(None)) => {
                    this.eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Err(error)) => {
                    this.fall_back_to_plain(error);
                    continue;
                }
                Poll::Pending => {
                    // No live request: only a returned buffer can move this
                    // task. `poll_space` checks and registers under one lock,
                    // so a buffer returned just now is seen (and armed)
                    // instead of leaving this task parked with no wake
                    // source: a waiter registered after the return would
                    // never be woken for it.
                    if !this.reactor.armed(rx.op) && this.reactor.inflight(rx.op) == 0 {
                        match this.reactor.stream_pool().poll_space(cx) {
                            Poll::Ready(()) => continue,
                            Poll::Pending => {}
                        }
                    }
                    return Poll::Pending;
                }
            }
        }
    }
}

impl AsyncWrite for Dp2Tcp<'_> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if this.plain || this.tx.is_none() {
            return Pin::new(&mut *this.tcp).poll_write(cx, buf);
        }
        loop {
            let Some(file) = this.file.as_ref().map(FileSlot::index) else {
                return Pin::new(&mut *this.tcp).poll_write(cx, buf);
            };
            let free = this.tx.as_mut().and_then(|tx| tx.free.pop());
            let Some(slot) = free else {
                match this.poll_tx(cx) {
                    Poll::Ready(Ok(())) => continue,
                    Poll::Ready(Err(error)) => {
                        this.fall_back_to_plain(error);
                        continue;
                    }
                    Poll::Pending => return Poll::Pending,
                }
            };
            let tx = this.tx.as_mut().expect("checked");
            let entry = {
                let state = &mut tx.slots[slot as usize];
                state.buf.clear();
                state.buf.extend_from_slice(buf);
                state.owned = None;
                state.len = buf.len();
                state.request = true;
                opcode::Send::new(types::Fd(file as i32), state.buf.as_ptr(), state.len as u32)
                    .build()
                    .flags(squeue::Flags::FIXED_FILE)
                    .user_data(user_data(tx.op, TAG_TX, slot))
            };
            tx.queue.push_back(slot);
            tx.inflight += 1;
            tx.staged.push(entry);
            this.stats.written_bytes += buf.len() as u64;
            this.submit_tx(false);
            return Poll::Ready(Ok(buf.len()));
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            this.submit_tx(true);
            if this.plain {
                return Pin::new(&mut *this.tcp).poll_flush(cx);
            }
            if this.tx.as_ref().is_none_or(|tx| tx.inflight == 0) {
                return Poll::Ready(Ok(()));
            }
            match this.poll_tx(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(error)) => {
                    this.fall_back_to_plain(error);
                    continue;
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        // Send everything accepted before the FIN, then close our write half.
        match AsyncWrite::poll_flush(Pin::new(&mut *this), cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Pending => return Poll::Pending,
        }
        Pin::new(&mut *this.tcp).poll_shutdown(cx)
    }
}

impl Drop for Dp2Tcp<'_> {
    fn drop(&mut self) {
        self.drain_tx();
        if let Some(rx) = self.rx.take() {
            let op = rx.op;
            self.reactor.cancel_rx(op);
            self.reactor.deferred_free(op);
        }
        self.file = None;
    }
}

#[cfg(all(test, not(miri)))]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    /// One loopback pair: (accepted server end, connected client end).
    async fn pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let connect = tokio::spawn(async move { TcpStream::connect(addr).await });
        let (server, _) = listener.accept().await.expect("accept");
        let client = connect.await.expect("join").expect("connect");
        (server, client)
    }

    fn pattern(len: usize) -> Vec<u8> {
        (0..len as u32).map(|i| (i % 251) as u8).collect()
    }

    /// A reactor whose stream pool is small enough to reason about.
    async fn small_stream_reactor(stream_buffers: u16) -> Arc<Reactor> {
        let reactor = Reactor::new(super::super::reactor::Config {
            entries: 64,
            tun_slot: 2048,
            tun_buffers: 8,
            stream_slot: 4096,
            stream_buffers,
            ..Default::default()
        })
        .expect("reactor");
        reactor.start_driver();
        reactor
    }

    /// A `Pending` read must never leave an available buffer unused when the
    /// op has no request that could use it.
    ///
    /// The cancellation of the armed multishot ends the request while two
    /// buffers sit in the ring. The poll that reaps the cancellation used to
    /// register a pool waiter *after* checking the request state: a buffer
    /// returned in that window would never wake it, so the task slept with
    /// buffers available and nothing armed. `poll_space` checks and registers
    /// under the pool lock, so the same poll re-arms instead.
    #[tokio::test]
    async fn a_pending_read_rearms_when_a_buffer_is_available() {
        if !crate::uring::probe().available() {
            return;
        }
        let reactor = small_stream_reactor(2).await;
        let (mut server, _client) = pair().await;
        let mut adapter = Dp2Tcp::new(Arc::clone(&reactor), &mut server);
        // Enter the ring path directly instead of moving 64 KiB first.
        adapter.attempted = true;
        adapter.setup().expect("setup");
        let op = adapter.rx.as_ref().expect("rx").op;

        let mut cx = noop_context();
        let mut buf = [0u8; 64];
        // First poll arms the multishot.
        let mut read = ReadBuf::new(&mut buf);
        assert!(
            Pin::new(&mut adapter)
                .poll_read(&mut cx, &mut read)
                .is_pending()
        );
        assert!(reactor.armed(op), "the receive was not armed");

        // Cancel it: the completion ends the request but returns no buffer.
        let cancelled = reactor.stats().cancelled;
        reactor.cancel_rx(op);
        let mut spins = 0;
        while reactor.stats().cancelled == cancelled && spins < 10_000 {
            spins += 1;
            let mut read = ReadBuf::new(&mut buf);
            let _ = Pin::new(&mut adapter).poll_read(&mut cx, &mut read);
        }
        assert!(
            reactor.stats().cancelled > cancelled,
            "the cancellation never completed"
        );

        // The poll that reaped the cancellation is the one under test: two
        // buffers are available, so it must have left a request armed.
        let stats = reactor.stream_pool().stats();
        assert!(
            reactor.armed(op) || reactor.inflight(op) > 0 || stats.posted == 0,
            "parked with {} buffers available and no request",
            stats.posted
        );

        drop(adapter);
        reactor.shutdown();
    }

    #[tokio::test]
    async fn adapter_moves_bytes_both_ways_and_keeps_half_close() {
        if !crate::uring::probe().available() {
            return;
        }
        let reactor = super::super::test_util::reactor().await;
        let (mut server, mut client) = pair().await;

        let payload = pattern(1 << 20);
        let expected = payload.clone();
        let sender = tokio::spawn(async move {
            client.write_all(&payload).await.expect("client write");
            client.shutdown().await.expect("client half close");
            client
        });

        let mut adapter = Dp2Tcp::new(Arc::clone(&reactor), &mut server);
        let mut got = Vec::new();
        adapter.read_to_end(&mut got).await.expect("adapter read");
        assert_eq!(got, expected, "no byte lost or reordered");
        assert!(!adapter.degraded(), "the ring stayed up");

        // The write half still works after the read side saw EOF.
        let reply = pattern(300_000);
        adapter.write_all(&reply).await.expect("adapter write");
        adapter.flush().await.expect("flush");
        adapter.shutdown().await.expect("shutdown");
        let mut client = sender.await.expect("sender");
        let mut echoed = Vec::new();
        client.read_to_end(&mut echoed).await.expect("client read");
        assert_eq!(echoed, reply);

        drop(adapter);
        let stats = reactor.stream_pool().stats();
        assert_eq!(
            stats.posted, stats.entries,
            "every provided buffer is back after the adapter ended: {stats:?}"
        );
        assert_eq!(stats.handed_out, 0);
        reactor.shutdown();
    }

    #[tokio::test]
    async fn a_submit_failure_switches_to_the_plain_path_without_losing_data() {
        if !crate::uring::probe().available() {
            return;
        }
        let reactor = super::super::test_util::reactor().await;
        let (mut server, mut client) = pair().await;
        reactor.fail_next_submits(1);

        let payload = pattern(200_000);
        let expected = payload.clone();
        let sender = tokio::spawn(async move {
            client.write_all(&payload).await.expect("client write");
            client.shutdown().await.expect("half close");
        });
        let mut adapter = Dp2Tcp::new(Arc::clone(&reactor), &mut server);
        let mut got = Vec::new();
        adapter.read_to_end(&mut got).await.expect("fallback read");
        sender.await.expect("sender");
        assert_eq!(got, expected, "the fallback must not lose bytes");
        assert!(adapter.degraded(), "one failed submit degrades the adapter");
        drop(adapter);
        reactor.shutdown();
    }

    #[tokio::test]
    async fn dropping_an_armed_adapter_returns_every_buffer() {
        if !crate::uring::probe().available() {
            return;
        }
        let reactor = super::super::test_util::reactor().await;
        let (mut server, mut client) = pair().await;
        let payload = pattern(200_000);
        client.write_all(&payload).await.expect("write");
        {
            let mut adapter = Dp2Tcp::new(Arc::clone(&reactor), &mut server);
            let mut buf = [0u8; 512];
            let n = adapter.read(&mut buf).await.expect("first read");
            assert_eq!(n, 512);
            // Dropped with the receive request armed and completions queued.
        }
        // The reactor reaps the cancellation and frees the buffers.
        for _ in 0..1000 {
            let stats = reactor.stream_pool().stats();
            if stats.posted == stats.entries {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
        let stats = reactor.stream_pool().stats();
        assert_eq!(
            stats.posted, stats.entries,
            "every provided buffer returned after drop: {stats:?}"
        );
        assert_eq!(stats.handed_out, 0);
        drop(client);
        reactor.shutdown();
    }

    #[tokio::test]
    async fn many_connections_share_one_ring() {
        if !crate::uring::probe().available() {
            return;
        }
        let reactor = super::super::test_util::reactor().await;
        let mut tasks = Vec::new();
        for round in 0..8u8 {
            let reactor = Arc::clone(&reactor);
            tasks.push(tokio::spawn(async move {
                let (mut server, mut client) = pair().await;
                let payload: Vec<u8> = (0..64 * 1024u32)
                    .map(|i| (i as u8).wrapping_add(round))
                    .collect();
                let expected = payload.clone();
                let sender = tokio::spawn(async move {
                    client.write_all(&payload).await.expect("write");
                    client.shutdown().await.expect("half close");
                });
                let mut adapter = Dp2Tcp::new(reactor, &mut server);
                let mut got = Vec::new();
                adapter.read_to_end(&mut got).await.expect("read");
                sender.await.expect("sender");
                assert_eq!(got, expected, "round {round}");
                assert!(!adapter.degraded(), "round {round} stayed on the ring");
            }));
        }
        for task in tasks {
            task.await.expect("task");
        }
        reactor.shutdown();
    }

    /// Owned reads hand out the provided buffer itself; dropping the last
    /// view returns it to the pool once. No byte is copied.
    #[tokio::test]
    async fn owned_reads_hand_out_pool_buffers_and_recycle_them() {
        if !crate::uring::probe().available() {
            return;
        }
        let reactor = super::super::test_util::reactor().await;
        let (mut server, mut client) = pair().await;
        let payload = pattern(200_000);
        let expected = payload.clone();
        let writer = tokio::spawn(async move {
            client.write_all(&payload).await.expect("write");
            client.shutdown().await.expect("half close");
        });
        let mut adapter = Dp2Tcp::new(Arc::clone(&reactor), &mut server);
        let mut got = Vec::new();
        loop {
            match std::future::poll_fn(|cx| adapter.poll_read_owned(cx)).await {
                Ok(Some(buffer)) => {
                    assert!(buffer.bid().is_some(), "owned read came from the pool");
                    got.extend_from_slice(&buffer);
                }
                Ok(None) => break,
                Err(error) => panic!("owned read: {error}"),
            }
        }
        writer.await.expect("writer");
        assert_eq!(got, expected, "no byte lost or reordered");
        let stats = adapter.stats();
        assert_eq!(
            stats.read_bytes, 0,
            "the owned path never copies: {stats:?}"
        );
        assert!(stats.owned_reads > 0, "{stats:?}");
        assert_eq!(stats.owned_read_bytes, got.len() as u64, "{stats:?}");
        drop(adapter);
        for _ in 0..1000 {
            let stats = reactor.stream_pool().stats();
            if stats.posted == stats.entries {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
        let stats = reactor.stream_pool().stats();
        assert_eq!(stats.posted, stats.entries, "buffers back: {stats:?}");
        assert_eq!(stats.handed_out, 0);
        reactor.shutdown();
    }

    /// An owned buffer outlives the adapter that handed it out: the pool slot
    /// returns only when the consumer drops the last view.
    #[tokio::test]
    async fn an_owned_buffer_outlives_the_adapter() {
        if !crate::uring::probe().available() {
            return;
        }
        let reactor = super::super::test_util::reactor().await;
        let (mut server, mut client) = pair().await;
        client.write_all(b"kept").await.expect("write");
        let buffer = {
            let mut adapter = Dp2Tcp::new(Arc::clone(&reactor), &mut server);
            std::future::poll_fn(|cx| adapter.poll_read_owned(cx))
                .await
                .expect("read")
                .expect("data")
        };
        assert_eq!(&buffer[..], b"kept");
        // The adapter is gone; the buffer still owns one pool slot.
        for _ in 0..1000 {
            let stats = reactor.stream_pool().stats();
            if stats.handed_out == 1 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
        assert_eq!(reactor.stream_pool().stats().handed_out, 1);
        let view = buffer.slice(1..3);
        drop(buffer);
        assert_eq!(
            reactor.stream_pool().stats().handed_out,
            1,
            "a view still owns the slot"
        );
        assert_eq!(&view[..], b"ep");
        drop(view);
        assert_eq!(reactor.stream_pool().stats().handed_out, 0);
        reactor.shutdown();
    }

    /// Owned writes send a pool buffer straight from the pool memory: the
    /// bytes reach the peer intact and the slot returns after the send.
    #[tokio::test]
    async fn owned_writes_send_pool_buffers_without_a_copy() {
        if !crate::uring::probe().available() {
            return;
        }
        let reactor = super::super::test_util::reactor().await;
        let (mut source, mut feeder) = pair().await;
        let (mut sink, mut receiver) = pair().await;
        let payload = pattern(150_000);
        let expected = payload.clone();
        feeder.write_all(&payload).await.expect("feed");
        feeder.shutdown().await.expect("half close");

        let mut reader = Dp2Tcp::new(Arc::clone(&reactor), &mut source);
        let mut writer = Dp2Tcp::new(Arc::clone(&reactor), &mut sink);
        let consumer = tokio::spawn(async move {
            let mut got = Vec::new();
            receiver.read_to_end(&mut got).await.expect("receive");
            got
        });
        let mut moved = 0;
        loop {
            let buffer = match std::future::poll_fn(|cx| reader.poll_read_owned(cx)).await {
                Ok(Some(buffer)) => buffer,
                Ok(None) => break,
                Err(error) => panic!("owned read: {error}"),
            };
            moved += buffer.len();
            let mut buffer = buffer;
            loop {
                match writer.write_owned(buffer) {
                    Ok(_) => break,
                    Err((error, back)) if error.kind() == io::ErrorKind::WouldBlock => {
                        buffer = back;
                        writer.flush().await.expect("flush");
                    }
                    Err((error, _)) => panic!("owned write: {error}"),
                }
            }
            writer.flush().await.expect("flush");
        }
        assert_eq!(moved, expected.len());
        writer.shutdown().await.expect("shutdown");
        let got = consumer.await.expect("consumer");
        assert_eq!(got, expected, "owned send moved the bytes intact");
        let stats = writer.stats();
        assert_eq!(stats.written_bytes, 0, "no staging copy: {stats:?}");
        assert!(stats.owned_writes > 0, "{stats:?}");
        drop(reader);
        drop(writer);
        for _ in 0..1000 {
            let stats = reactor.stream_pool().stats();
            if stats.posted == stats.entries {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
        let stats = reactor.stream_pool().stats();
        assert_eq!(stats.posted, stats.entries, "buffers back: {stats:?}");
        assert_eq!(stats.handed_out, 0);
        reactor.shutdown();
    }

    /// The owned API has no plain form: a degraded adapter refuses it and
    /// returns the buffer, so the caller can switch to AsyncWrite.
    #[tokio::test]
    async fn the_owned_api_refuses_a_degraded_adapter() {
        let reactor = super::super::test_util::reactor().await;
        let (mut server, _client) = pair().await;
        let mut adapter = Dp2Tcp::new(Arc::clone(&reactor), &mut server);
        adapter.plain = true;
        let error = std::future::poll_fn(|cx| adapter.poll_read_owned(cx))
            .await
            .expect_err("owned read on the plain path");
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
        let buffer = OwnedBuf::from_vec(vec![1, 2, 3]);
        let (error, back) = adapter.write_owned(buffer).expect_err("owned write");
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
        assert_eq!(&back[..], [1, 2, 3], "the bytes are returned intact");
        reactor.shutdown();
    }

    /// Adapter-level A/B of the bridge: the same loopback bytes pumped with
    /// AsyncRead/AsyncWrite (two copies each way) and with the owned API
    /// (no copy). Run explicitly:
    /// `cargo test -p svwin-transport --features io-uring --lib owned_bridge_bench -- --ignored --nocapture`
    #[tokio::test(flavor = "current_thread")]
    #[ignore = "benchmark: run with --ignored --nocapture"]
    async fn owned_bridge_bench() {
        if !crate::uring::probe().available() {
            return;
        }
        let total = if cfg!(debug_assertions) {
            64 << 20
        } else {
            512 << 20
        };
        let mut copied = Vec::new();
        let mut owned = Vec::new();
        for _ in 0..3 {
            copied.push(pump(false, total).await);
            owned.push(pump(true, total).await);
        }
        let median = |rows: &mut Vec<(f64, f64)>| {
            rows.sort_by(|a, b| a.0.partial_cmp(&b.0).expect("finite"));
            rows[rows.len() / 2]
        };
        let (copy_speed, copy_cpu) = median(&mut copied);
        let (owned_speed, owned_cpu) = median(&mut owned);
        println!(
            "owned bridge: copy {copy_speed:.1} MiB/s {copy_cpu:.1} us/MiB | \
             owned {owned_speed:.1} MiB/s {owned_cpu:.1} us/MiB | \
             speed x{:.3} cpu x{:.3}",
            owned_speed / copy_speed,
            owned_cpu / copy_cpu
        );
    }

    /// Process CPU time in seconds (user + system).
    fn cpu_seconds() -> f64 {
        // SAFETY: `usage` is a valid writable `rusage`.
        let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
        // SAFETY: as above.
        let rc = unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut usage) };
        assert_eq!(rc, 0);
        usage.ru_utime.tv_sec as f64
            + usage.ru_utime.tv_usec as f64 / 1e6
            + usage.ru_stime.tv_sec as f64
            + usage.ru_stime.tv_usec as f64 / 1e6
    }

    /// Pumps `total` bytes from a feeder socket to a drain socket through two
    /// `Dp2Tcp` adapters; returns `(MiB/s, CPU us/MiB)`.
    async fn pump(owned: bool, total: usize) -> (f64, f64) {
        let reactor = Reactor::new(super::super::reactor::Config {
            entries: 128,
            stream_slot: 64 * 1024,
            stream_buffers: 64,
            ..Default::default()
        })
        .expect("reactor");
        reactor.start_driver();
        if std::env::var("SVWIN_DP2_WATCHDOG").is_ok_and(|v| v == "1") {
            super::super::start_watchdog(Arc::clone(&reactor));
        }
        let (mut read_end, mut feed) = pair().await;
        let (mut write_end, mut drain) = pair().await;
        let feeder = tokio::spawn(async move {
            let chunk = vec![0x5Au8; 64 * 1024];
            let mut sent = 0;
            while sent < total {
                let take = chunk.len().min(total - sent);
                feed.write_all(&chunk[..take]).await.expect("feed");
                sent += take;
            }
            feed.shutdown().await.expect("half close");
        });
        let drainer = tokio::spawn(async move {
            let mut got = 0usize;
            let mut buf = vec![0u8; 64 * 1024];
            while got < total {
                match drain.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => got += n,
                }
            }
            got
        });
        let mut reader = Dp2Tcp::new(Arc::clone(&reactor), &mut read_end);
        let mut writer = Dp2Tcp::new(Arc::clone(&reactor), &mut write_end);
        let cpu = cpu_seconds();
        let started = std::time::Instant::now();
        if owned {
            let mut moved = 0;
            while moved < total {
                let Some(mut buffer) = std::future::poll_fn(|cx| reader.poll_read_owned(cx))
                    .await
                    .expect("owned read")
                else {
                    break;
                };
                moved += buffer.len();
                while !buffer.is_empty() {
                    match writer.write_owned(buffer) {
                        Ok(_) => break,
                        Err((error, back)) if error.kind() == io::ErrorKind::WouldBlock => {
                            buffer = back;
                            writer.flush().await.expect("flush");
                        }
                        Err((error, _)) => panic!("owned write: {error}"),
                    }
                }
            }
        } else {
            let mut buf = vec![0u8; 64 * 1024];
            let mut moved = 0;
            while moved < total {
                let n = reader.read(&mut buf).await.expect("read");
                if n == 0 {
                    break;
                }
                moved += n;
                writer.write_all(&buf[..n]).await.expect("write");
            }
        }
        // The last staged sends are below the submit batch: flush before the
        // drainer is waited for, or it would wait for bytes still in the SQ.
        writer.flush().await.expect("flush");
        let elapsed = started.elapsed();
        let cpu = cpu_seconds() - cpu;
        feeder.await.expect("feeder");
        assert_eq!(drainer.await.expect("drainer"), total);
        let mib = total as f64 / (1024.0 * 1024.0);
        let row = (mib / elapsed.as_secs_f64(), cpu * 1e6 / mib);
        drop(reader);
        drop(writer);
        reactor.shutdown();
        row
    }
}

#[cfg(all(test, not(miri)))]
mod stress {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    /// Many concurrent bidirectional flows on one reactor, both ends of each
    /// pair on the ring: the shape that a per-connection ring could not serve.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn concurrent_bidirectional_flows_complete() {
        if !crate::uring::probe().available() {
            return;
        }
        let reactor = super::super::test_util::reactor().await;
        let mut tasks = Vec::new();
        for round in 0..24u32 {
            let reactor = Arc::clone(&reactor);
            tasks.push(tokio::spawn(async move {
                let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
                let addr = listener.local_addr().expect("addr");
                let accept =
                    tokio::spawn(async move { listener.accept().await.expect("accept").0 });
                let mut client = TcpStream::connect(addr).await.expect("connect");
                let mut server = accept.await.expect("accept task");
                let payload: Vec<u8> = (0..512 * 1024u32)
                    .map(|i| ((i.wrapping_mul(7).wrapping_add(round)) % 251) as u8)
                    .collect();
                let expected = payload.clone();
                let up_reactor = Arc::clone(&reactor);
                let (_, read) = tokio::join!(
                    async {
                        let mut c = Dp2Tcp::new(up_reactor, &mut client);
                        c.write_all(&payload).await.expect("write");
                        c.shutdown().await.expect("half close");
                    },
                    async {
                        let mut s = Dp2Tcp::new(reactor, &mut server);
                        let mut got = Vec::new();
                        s.read_to_end(&mut got).await.expect("read");
                        got
                    }
                );
                assert_eq!(read, expected, "round {round}");
            }));
        }
        for task in tasks {
            task.await.expect("flow");
        }
        reactor.shutdown();
    }
}
