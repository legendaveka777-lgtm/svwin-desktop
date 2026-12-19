//! TUN queue on the data plane v2 reactor.
//!
//! [`Dp2Tun`] is the `io_uring` device of one TUN queue: receives run as
//! batched `read` requests with provided-buffer selection over the reactor's
//! TUN pool, sends as batched `write` requests over fixed TX slots. Both share
//! the worker's single ring ([`super::reactor::Reactor`]) with every relay
//! socket, so one `io_uring_enter` covers a whole stack batch instead of one
//! syscall per packet.
//!
//! It implements the same `AsyncRead`/`AsyncWrite` packet contract as the
//! epoll device ([`crate::tun::TunPacketDevice`]) and the T292 ring, and falls
//! back to the epoll device when the ring fails: already received packets are
//! delivered first, and the descriptor continues on the plain path.

use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use io_uring::{opcode, squeue, types};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::reactor::{FileSlot, GROUP_TUN, OpId, OpKind, Reactor, TAG_TUN_RX, TAG_TX, user_data};
use crate::tun::{RawTunFd, TunPacketDevice};

/// Reads kept armed per TUN queue (bounded by the pool size).
const RX_TARGET: usize = 32;
/// Staged re-arms submitted once this many are queued.
const RX_BATCH: usize = 16;
/// TX slots owned by one TUN queue.
const TX_SLOTS: usize = 64;
/// Queued sends after which the TX side submits.
const TX_BATCH: usize = 32;
/// Free TX slots left after which the TX side submits to make room.
const TX_LOW_WATER: usize = 8;
/// Bounded drain of a ring during a fallback or drop.
const DRAIN_SPINS: usize = 4096;

/// One TX slot: the packet bytes live here until the kernel is done with them.
struct TxSlot {
    buf: Vec<u8>,
    len: usize,
    /// Bytes the kernel accepted so far (a short write resubmits the rest).
    sent: usize,
    /// A request for this slot is in the SQ or in the kernel.
    request: bool,
}

/// Receive side state.
struct Rx {
    op: OpId,
    /// Re-arms staged but not submitted yet.
    staged: usize,
    /// Current read window: halved when the kernel reports no provided
    /// buffer, grown back one per delivered packet (T292's adaptation).
    target: usize,
}

/// How the receive side obtains its buffers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RxMode {
    /// Provided-buffer ring: the kernel picks a posted buffer per read (the
    /// stack read path).
    Provided,
    /// Direct reads into one caller buffer that outlives the device: the
    /// GSO splitter reads a whole super-packet with no intermediate copy.
    Stable,
}

/// Send side state.
struct Tx {
    op: OpId,
    slots: Vec<TxSlot>,
    free: Vec<u16>,
    /// Busy slots in submission order.
    queue: VecDeque<u16>,
    /// Requests handed to the kernel and not completed.
    inflight: usize,
    /// Entries staged for submission.
    staged: Vec<squeue::Entry>,
    /// First asynchronous send error, reported on the next call.
    error: Option<io::Error>,
}

/// TUN queue on the shared reactor.
pub struct Dp2Tun {
    reactor: Arc<Reactor>,
    fd: RawTunFd,
    mtu: usize,
    headroom: usize,
    /// Largest packet accepted by one read/write (the provided-buffer slot:
    /// one MTU packet, or a full GSO packet under the GSO device).
    max_packet: usize,
    file: Option<FileSlot>,
    /// Write readiness of the TUN descriptor, for send retries after
    /// `-EAGAIN`.
    ready: Option<tokio::io::unix::AsyncFd<std::os::fd::OwnedFd>>,
    rx: Option<Rx>,
    tx: Option<Tx>,
    /// How receives get their buffers (fixed at construction).
    mode: RxMode,
    /// A direct read is in flight into the caller's buffer.
    raw_inflight: bool,
    /// Address and length of that in-flight read's destination (kept to save
    /// the bytes it may complete with after a cancellation).
    raw_ptr: usize,
    raw_len: usize,
    /// Staged receive entries.
    staged_rx: Vec<squeue::Entry>,
    /// Received packets held back by a fallback (delivered first).
    pending_rx: VecDeque<Vec<u8>>,
    /// The epoll device after a runtime fallback.
    fallback: Option<TunPacketDevice>,
    /// Why the fast path was left, for logs and tests.
    degrade_reason: Option<String>,
}

/// A no-op context, for synchronous drains.
fn noop_context() -> Context<'static> {
    Context::from_waker(Waker::noop())
}

impl std::fmt::Debug for Dp2Tun {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Dp2Tun")
            .field("mtu", &self.mtu)
            .field("headroom", &self.headroom)
            .field("degraded", &self.fallback.is_some())
            .field("degrade_reason", &self.degrade_reason)
            .finish_non_exhaustive()
    }
}

impl Dp2Tun {
    /// Creates the TUN queue on `reactor`.
    ///
    /// `slot` is the provided-buffer slot size (a full packet plus headroom);
    /// it must fit the reactor's TUN pool slot, otherwise
    /// [`io::ErrorKind::InvalidInput`] is returned and the caller keeps the
    /// current path.
    pub fn new(
        reactor: Arc<Reactor>,
        fd: RawTunFd,
        slot: usize,
        mtu: usize,
        headroom: usize,
    ) -> io::Result<Self> {
        Self::with_mode(reactor, fd, slot, mtu, headroom, RxMode::Provided)
    }

    /// Creates the TUN queue for a caller that reads into one long-lived
    /// buffer (the GSO splitter): receives are direct reads into that buffer
    /// instead of provided-buffer selections, so a GSO super-packet is not
    /// copied out of the ring first.
    ///
    /// The buffer passed to [`Dp2Tun::poll_read_stable`] must stay allocated
    /// until this device is dropped; `GsoDevice` guarantees that with its own
    /// read buffer.
    pub fn new_stable(
        reactor: Arc<Reactor>,
        fd: RawTunFd,
        slot: usize,
        mtu: usize,
        headroom: usize,
    ) -> io::Result<Self> {
        Self::with_mode(reactor, fd, slot, mtu, headroom, RxMode::Stable)
    }

    fn with_mode(
        reactor: Arc<Reactor>,
        fd: RawTunFd,
        slot: usize,
        mtu: usize,
        headroom: usize,
        mode: RxMode,
    ) -> io::Result<Self> {
        if slot > reactor.tun_pool().slot() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "TUN slot {slot} exceeds the reactor pool slot {}",
                    reactor.tun_pool().slot()
                ),
            ));
        }
        let file = reactor.register_file(fd.as_raw_fd())?;
        let ready = crate::uring::fd_ready(fd.as_raw_fd()).ok();
        let rx_op = reactor.alloc_op(OpKind::TunRx);
        let tx_op = reactor.alloc_op(OpKind::TunTx);
        let mut this = Self {
            reactor,
            fd,
            mtu,
            headroom,
            max_packet: slot,
            file: Some(file),
            ready,
            rx: Some(Rx {
                op: rx_op,
                staged: 0,
                target: RX_TARGET,
            }),
            tx: Some(Tx {
                op: tx_op,
                slots: (0..TX_SLOTS)
                    .map(|_| TxSlot {
                        buf: Vec::with_capacity(slot),
                        len: 0,
                        sent: 0,
                        request: false,
                    })
                    .collect(),
                free: (0..TX_SLOTS as u16).rev().collect(),
                queue: VecDeque::new(),
                inflight: 0,
                staged: Vec::new(),
                error: None,
            }),
            mode,
            raw_inflight: false,
            raw_ptr: 0,
            raw_len: 0,
            staged_rx: Vec::new(),
            pending_rx: VecDeque::new(),
            fallback: None,
            degrade_reason: None,
        };
        if mode == RxMode::Provided {
            this.arm();
            this.submit_rx(true);
        }
        Ok(this)
    }

    /// Why the fast path was left, if it was.
    pub fn degrade_reason(&self) -> Option<&str> {
        self.degrade_reason.as_deref()
    }

    /// Whether this queue already runs on the epoll path.
    pub fn degraded(&self) -> bool {
        self.fallback.is_some()
    }

    /// Pairs posted buffers with read requests up to the target window.
    fn arm(&mut self) {
        let (Some(rx), Some(file)) = (&mut self.rx, &self.file) else {
            return;
        };
        let pool = self.reactor.tun_pool();
        let armed = self.reactor.inflight(rx.op);
        // Conservative: a posted buffer may be taken by another TUN queue of
        // the same pool between the check and the completion; -ENOBUFS is
        // handled where it is reaped.
        while armed + rx.staged < rx.target && pool.available() > armed + rx.staged {
            let entry = opcode::Read::new(types::Fd(file.index() as i32), std::ptr::null_mut(), 0)
                .buf_group(GROUP_TUN)
                .build()
                .flags(squeue::Flags::BUFFER_SELECT | squeue::Flags::FIXED_FILE)
                .user_data(user_data(rx.op, TAG_TUN_RX, 0));
            rx.staged += 1;
            self.reactor.note_submitted(rx.op, 1);
            self.staged_rx.push(entry);
        }
    }

    /// Submits staged receive entries (always when `force`).
    fn submit_rx(&mut self, force: bool) {
        if self.staged_rx.is_empty() || (!force && self.staged_rx.len() < RX_BATCH) {
            return;
        }
        let mut entries = std::mem::take(&mut self.staged_rx);
        let staged = entries.len();
        if let Some(rx) = &mut self.rx {
            rx.staged = rx.staged.saturating_sub(staged);
        }
        let Some(op) = self.rx.as_ref().map(|rx| rx.op) else {
            return;
        };
        if let Err(error) = self.reactor.submit(&mut entries) {
            // Entries left over never reached the kernel.
            let left = entries.len();
            self.reactor.note_unsubmitted(op, left);
            if let Some(rx) = &mut self.rx {
                rx.staged += left;
            }
            log::warn!("data plane v2 TUN submit failed: {error}");
            self.degrade_reason = Some(format!("submit: {error}"));
        }
    }

    /// Delivers one packet of the fallback queue.
    fn deliver_pending(&mut self, buf: &mut ReadBuf<'_>) -> bool {
        let Some(packet) = self.pending_rx.pop_front() else {
            return false;
        };
        let len = packet.len().min(buf.remaining());
        buf.put_slice(&packet[..len]);
        true
    }

    /// Cancels and drains both ring sides, then rebuilds the epoll device on
    /// a duplicate of the descriptor.
    fn switch_to_fallback(&mut self, cause: io::Error) -> io::Result<()> {
        log::warn!("data plane v2 TUN degraded to epoll: {cause}");
        self.degrade_reason = Some(cause.to_string());
        self.shutdown_rx();
        self.drain_tx();
        let dup = RawTunFd::duplicate_fd(self.fd.as_raw_fd())?;
        self.fallback = Some(TunPacketDevice::new(dup, self.mtu, self.headroom)?);
        Ok(())
    }

    /// Cancels and drains the receive side, keeping the bytes it received.
    fn shutdown_rx(&mut self) {
        let Some(rx) = &self.rx else {
            return;
        };
        let op = rx.op;
        self.staged_rx.clear();
        let mut cx = noop_context();
        let mut spins = 0;
        if self.mode == RxMode::Stable {
            self.reactor.cancel_raw_rx(op);
            while self.reactor.inflight(op) > 0 && spins < DRAIN_SPINS {
                spins += 1;
                match self.reactor.poll_raw_rx(op, &mut cx) {
                    Poll::Ready(Ok(result)) => {
                        self.raw_inflight = false;
                        self.keep_raw_bytes(result);
                    }
                    Poll::Ready(Err(_)) | Poll::Pending => std::thread::yield_now(),
                }
            }
            if self.reactor.inflight(op) > 0 {
                log::warn!(
                    "data plane v2 TUN stable read wedged: {} requests still in flight",
                    self.reactor.inflight(op)
                );
            }
            self.reactor.deferred_free(op);
            self.rx = None;
            return;
        }
        self.reactor.cancel_rx(op);
        while (self.reactor.inflight(op) > 0 || self.reactor.armed(op)) && spins < DRAIN_SPINS {
            spins += 1;
            match self.reactor.poll_rx(op, &mut cx) {
                Poll::Ready(Ok(Some((buffer, len)))) => {
                    self.pending_rx.push_back(buffer[..len as usize].to_vec());
                }
                Poll::Ready(_) => {}
                Poll::Pending => std::thread::yield_now(),
            }
        }
        if self.reactor.inflight(op) > 0 || self.reactor.armed(op) {
            log::warn!(
                "data plane v2 TUN receive ring wedged: {} requests still in flight",
                self.reactor.inflight(op)
            );
        }
        self.reactor.deferred_free(op);
        self.rx = None;
    }

    /// Saves the bytes a completed direct read delivered into the caller's
    /// buffer before a cancellation drained it.
    ///
    /// # Safety
    ///
    /// `raw_ptr`/`raw_len` describe the buffer of the last submitted read,
    /// which the caller keeps alive until this device is dropped (the
    /// [`Dp2Tun::poll_read_stable`] contract); this only runs while draining
    /// that request in `shutdown_rx`, before the device is gone.
    fn keep_raw_bytes(&mut self, result: i32) {
        if result <= 0 || self.raw_ptr == 0 {
            return;
        }
        let len = (result as usize).min(self.raw_len);
        // SAFETY: see above; the kernel wrote `len` bytes into the buffer.
        let bytes = unsafe { std::slice::from_raw_parts(self.raw_ptr as *const u8, len) };
        self.pending_rx.push_back(bytes.to_vec());
    }

    /// One direct receive into `buf`, for callers whose buffer outlives this
    /// device.
    ///
    /// The same `buf` must be passed on every call until a read completes: an
    /// in-flight request keeps writing into it.
    pub fn poll_read_stable(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.mode != RxMode::Stable {
            return Poll::Ready(Err(io::Error::other(
                "stable read on a provided-buffer device",
            )));
        }
        if self.deliver_pending(buf) {
            // Bytes saved from a ring that was drained during a fallback.
            return Poll::Ready(Ok(()));
        }
        loop {
            if let Some(device) = &mut self.fallback {
                return Pin::new(device).poll_read(cx, buf);
            }
            let Some(op) = self.rx.as_ref().map(|rx| rx.op) else {
                return Poll::Ready(Ok(()));
            };
            match self.reactor.poll_raw_rx(op, cx) {
                Poll::Ready(Ok(result)) => {
                    self.raw_inflight = false;
                    if result < 0 {
                        let error = io::Error::from_raw_os_error(-result);
                        match self.switch_to_fallback(error) {
                            Ok(()) => continue,
                            Err(switch) => return Poll::Ready(Err(switch)),
                        }
                    }
                    let n = (result as usize).min(buf.remaining());
                    // SAFETY: the kernel initialized `n` bytes of the buffer
                    // it was given - the same `buf` (see the contract above).
                    unsafe { buf.assume_init(n) };
                    buf.advance(n);
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Err(error)) => match self.switch_to_fallback(error) {
                    Ok(()) => continue,
                    Err(switch) => return Poll::Ready(Err(switch)),
                },
                Poll::Pending => {}
            }
            if !self.raw_inflight {
                let Some(file) = self.file.as_ref().map(FileSlot::index) else {
                    return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
                };
                // SAFETY: the slice is only handed to the kernel as a write
                // destination and its initialized prefix is declared with
                // `assume_init` after the completion reports how much the
                // kernel wrote; the uninitialized tail is never read.
                let dst = unsafe { buf.unfilled_mut() };
                let len = dst.len();
                if len == 0 {
                    return Poll::Ready(Ok(()));
                }
                let entry =
                    opcode::Read::new(types::Fd(file as i32), dst.as_mut_ptr().cast(), len as u32)
                        .build()
                        .flags(squeue::Flags::FIXED_FILE)
                        .user_data(user_data(op, super::reactor::TAG_RAW_RX, 0));
                self.raw_ptr = dst.as_mut_ptr() as usize;
                self.raw_len = len;
                self.raw_inflight = true;
                self.reactor.note_submitted(op, 1);
                let mut entries = vec![entry];
                if let Err(error) = self.reactor.submit(&mut entries) {
                    let left = entries.len();
                    self.reactor.note_unsubmitted(op, left);
                    if left > 0 {
                        self.raw_inflight = false;
                    }
                    log::warn!("data plane v2 TUN stable read submit failed: {error}");
                    self.degrade_reason = Some(format!("submit: {error}"));
                }
            }
            match self.reactor.poll_raw_rx(op, cx) {
                Poll::Ready(Ok(result)) => {
                    self.raw_inflight = false;
                    if result < 0 {
                        let error = io::Error::from_raw_os_error(-result);
                        match self.switch_to_fallback(error) {
                            Ok(()) => continue,
                            Err(switch) => return Poll::Ready(Err(switch)),
                        }
                    }
                    let n = (result as usize).min(buf.remaining());
                    // SAFETY: as above.
                    unsafe { buf.assume_init(n) };
                    buf.advance(n);
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Err(error)) => match self.switch_to_fallback(error) {
                    Ok(()) => continue,
                    Err(switch) => return Poll::Ready(Err(switch)),
                },
                Poll::Pending => return Poll::Pending,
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
        if self.tx.as_ref().is_some_and(|tx| tx.inflight > 0) {
            log::warn!("data plane v2 TUN send ring wedged; buffers stay with the ring");
        }
        self.reactor.deferred_free(op);
        self.tx = None;
    }

    /// Receives completed sends and returns their slots to the free list.
    ///
    /// A short write or `-EAGAIN` re-queues the remainder and submits it (the
    /// TUN fd's readiness bounds the retry).
    fn poll_tx(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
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
                    let entry = opcode::Write::new(
                        types::Fd(file as i32),
                        // SAFETY: the slot buffer is not reallocated while the
                        // slot is busy.
                        unsafe { state.buf.as_ptr().add(state.sent) },
                        (state.len - state.sent) as u32,
                    )
                    .build()
                    .flags(squeue::Flags::FIXED_FILE)
                    .user_data(user_data(op, TAG_TX, slot));
                    tx.staged.push(entry);
                }
            } else {
                tx.inflight = tx.inflight.saturating_sub(1);
                state.request = false;
                state.sent = 0;
                tx.queue.retain(|&queued| queued != slot);
                tx.free.push(slot);
            }
        }
        if eagain && let Some(ready) = &self.ready {
            match ready.poll_write_ready(cx) {
                Poll::Ready(Ok(_guard)) => {}
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.submit_tx(true);
        if result < 0 && result != -libc::EAGAIN {
            let error = io::Error::from_raw_os_error(-result);
            if let Some(tx) = &mut self.tx {
                tx.error = Some(io::Error::new(error.kind(), error.to_string()));
            }
        }
        Poll::Ready(Ok(()))
    }

    /// Submits staged sends (always when `force`, else at the batch size or
    /// when the free list runs low).
    fn submit_tx(&mut self, force: bool) {
        let Some(tx) = &mut self.tx else {
            return;
        };
        if tx.staged.is_empty() {
            return;
        }
        if !force && tx.staged.len() < TX_BATCH && tx.free.len() > TX_LOW_WATER {
            return;
        }
        let mut entries = std::mem::take(&mut tx.staged);
        if let Err(error) = self.reactor.submit(&mut entries) {
            // Unsubmitted entries: their slots never reached the kernel, so
            // they are returned to the free list.
            let left = entries.len();
            for _ in 0..left {
                if let Some(slot) = tx.queue.pop_back() {
                    tx.slots[slot as usize].request = false;
                    tx.free.push(slot);
                }
                tx.inflight = tx.inflight.saturating_sub(1);
            }
            tx.error = Some(io::Error::new(error.kind(), format!("tx submit: {error}")));
        }
    }
}

impl AsyncRead for Dp2Tun {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.mode == RxMode::Stable {
            return Poll::Ready(Err(io::Error::other(
                "stable read mode: use Dp2Tun::poll_read_stable",
            )));
        }
        loop {
            if this.deliver_pending(buf) {
                return Poll::Ready(Ok(()));
            }
            if let Some(device) = &mut this.fallback {
                return Pin::new(device).poll_read(cx, buf);
            }
            let Some(op) = this.rx.as_ref().map(|rx| rx.op) else {
                return Poll::Ready(Ok(()));
            };
            this.arm();
            match this.reactor.poll_rx(op, cx) {
                Poll::Ready(Ok(Some((buffer, len)))) => {
                    let take = (len as usize).min(buf.remaining());
                    buf.put_slice(&buffer[..take]);
                    drop(buffer);
                    if let Some(rx) = &mut this.rx {
                        if this.reactor.take_no_buffer(rx.op) {
                            rx.target = (rx.target / 2).max(4);
                        } else {
                            rx.target = (rx.target + 1).min(RX_TARGET);
                        }
                    }
                    // Batch the re-arm: only submit when the window needs
                    // refilling or before going to sleep.
                    this.submit_rx(false);
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Ok(None)) => {
                    this.submit_rx(false);
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Err(error)) => {
                    this.submit_rx(true);
                    match this.switch_to_fallback(error) {
                        Ok(()) => continue,
                        Err(switch) => return Poll::Ready(Err(switch)),
                    }
                }
                Poll::Pending => {
                    // Nothing is queued for delivery: the staged reads must
                    // reach the kernel before the waker can ever fire.
                    this.submit_rx(true);
                    if this.reactor.inflight(op) == 0 {
                        // No read in flight (the pool ran dry): wake up when
                        // a buffer comes back instead of waiting forever.
                        let _ = this.reactor.tun_pool().poll_space(cx);
                    }
                    return Poll::Pending;
                }
            }
        }
    }
}

impl AsyncWrite for Dp2Tun {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if buf.len() > this.max_packet {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "packet exceeds the TUN slot",
            )));
        }
        loop {
            if let Some(device) = &mut this.fallback {
                return Pin::new(device).poll_write(cx, buf);
            }
            let Some(file) = this.file.as_ref().map(FileSlot::index) else {
                return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
            };
            let error = this.tx.as_mut().and_then(|tx| tx.error.take());
            if let Some(error) = error {
                return Poll::Ready(Err(error));
            }
            let free = this.tx.as_mut().and_then(|tx| tx.free.pop());
            let Some(slot) = free else {
                // Every slot is in flight: reap one completion.
                match this.poll_tx(cx) {
                    Poll::Ready(Ok(())) => continue,
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Pending => return Poll::Pending,
                }
            };
            let tx = this.tx.as_mut().expect("checked");
            let entry = {
                let state = &mut tx.slots[slot as usize];
                state.buf.clear();
                state.buf.extend_from_slice(buf);
                state.len = buf.len();
                state.request = true;
                opcode::Write::new(types::Fd(file as i32), state.buf.as_ptr(), state.len as u32)
                    .build()
                    .flags(squeue::Flags::FIXED_FILE)
                    .user_data(user_data(tx.op, TAG_TX, slot))
            };
            tx.queue.push_back(slot);
            tx.inflight += 1;
            tx.staged.push(entry);
            this.submit_tx(false);
            return Poll::Ready(Ok(buf.len()));
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            this.submit_tx(true);
            if let Some(device) = &mut this.fallback {
                return Pin::new(device).poll_flush(cx);
            }
            if this.tx.as_ref().is_none_or(|tx| tx.inflight == 0) {
                return Poll::Ready(Ok(()));
            }
            match this.poll_tx(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // The descriptor is owned by this device and closed on Drop; the TUN
        // interface itself belongs to the caller.
        Poll::Ready(Ok(()))
    }
}

impl Drop for Dp2Tun {
    fn drop(&mut self) {
        // Wait for the sends the caller already accepted: their bytes must
        // reach the kernel before the descriptor goes away.
        self.drain_tx();
        self.shutdown_rx();
        self.file = None;
    }
}

impl Dp2Tun {
    /// Takes ownership of `buf` for one send: the bytes go to the kernel from
    /// the caller's allocation, with no staging copy.
    ///
    /// `WouldBlock` means every TX slot is busy: retry after a completion.
    pub fn write_owned(&mut self, buf: Vec<u8>) -> Result<usize, (io::Error, Vec<u8>)> {
        if self.fallback.is_some() {
            return Err((io::Error::from(io::ErrorKind::Unsupported), buf));
        }
        let Some(file) = self.file.as_ref().map(FileSlot::index) else {
            return Err((io::Error::from(io::ErrorKind::BrokenPipe), buf));
        };
        if buf.len() > self.max_packet {
            return Err((
                io::Error::new(io::ErrorKind::InvalidInput, "packet exceeds the TUN slot"),
                buf,
            ));
        }
        let len = buf.len();
        {
            let Some(tx) = self.tx.as_mut() else {
                return Err((io::Error::from(io::ErrorKind::Unsupported), buf));
            };
            if let Some(error) = tx.error.take() {
                return Err((error, buf));
            }
            let Some(slot) = tx.free.pop() else {
                return Err((io::Error::from(io::ErrorKind::WouldBlock), buf));
            };
            let state = &mut tx.slots[slot as usize];
            // The owned buffer replaces the slot's staging buffer; the slot
            // keeps it for later copy writes once the request completed.
            state.buf = buf;
            state.len = len;
            state.sent = 0;
            state.request = true;
            let entry = opcode::Write::new(types::Fd(file as i32), state.buf.as_ptr(), len as u32)
                .build()
                .flags(squeue::Flags::FIXED_FILE)
                .user_data(user_data(tx.op, TAG_TX, slot));
            tx.queue.push_back(slot);
            tx.inflight += 1;
            tx.staged.push(entry);
        }
        self.submit_tx(false);
        Ok(len)
    }
}

impl crate::gso::StableRead for Dp2Tun {
    fn poll_read_stable(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.get_mut().poll_read_stable(cx, buf)
    }
}

impl crate::gso::OwnedWrite for Dp2Tun {
    const OWNED_WRITES: bool = true;

    fn try_write_owned(&mut self, buf: Vec<u8>) -> Result<usize, (io::Error, Vec<u8>)> {
        self.write_owned(buf)
    }
}

#[cfg(all(test, not(miri)))]
mod tests {
    use super::*;
    use std::os::fd::FromRawFd;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// A datagram socketpair stands in for the TUN: one read is one packet.
    fn packet_pair() -> (RawTunFd, std::os::fd::OwnedFd) {
        let mut fds = [0i32; 2];
        // SAFETY: room for two descriptors, filled on success.
        assert_eq!(
            unsafe {
                libc::socketpair(
                    libc::AF_UNIX,
                    libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
                    0,
                    fds.as_mut_ptr(),
                )
            },
            0
        );
        // SAFETY: fresh descriptors.
        unsafe {
            (
                RawTunFd::from_owned(std::os::fd::OwnedFd::from_raw_fd(fds[0])),
                std::os::fd::OwnedFd::from_raw_fd(fds[1]),
            )
        }
    }

    async fn write_peer(peer: &std::os::fd::OwnedFd, data: &[u8]) {
        use std::os::fd::AsRawFd;
        let written = unsafe { libc::write(peer.as_raw_fd(), data.as_ptr().cast(), data.len()) };
        assert_eq!(written, data.len() as isize);
    }

    #[tokio::test]
    async fn packets_flow_both_ways_through_the_reactor() {
        if !crate::uring::probe().available() {
            return;
        }
        let reactor = super::super::test_util::reactor().await;
        let (fd, peer) = packet_pair();
        let mut tun = Dp2Tun::new(Arc::clone(&reactor), fd, 1500, 1400, 64).expect("tun");

        write_peer(&peer, b"first packet").await;
        write_peer(&peer, b"second").await;
        let mut buf = [0u8; 2048];
        assert_eq!(tun.read(&mut buf).await.expect("read"), 12);
        assert_eq!(&buf[..12], b"first packet");
        assert_eq!(tun.read(&mut buf).await.expect("read"), 6);
        assert_eq!(&buf[..6], b"second");

        tun.write_all(b"outbound").await.expect("write");
        tun.flush().await.expect("flush");
        use std::os::fd::AsRawFd;
        let mut got = [0u8; 64];
        let n = unsafe { libc::read(peer.as_raw_fd(), got.as_mut_ptr().cast(), got.len()) };
        assert_eq!(n, 8);
        assert_eq!(&got[..8], b"outbound");

        drop(tun);
        let stats = reactor.tun_pool().stats();
        assert_eq!(stats.posted, stats.entries, "buffers returned: {stats:?}");
        reactor.shutdown();
    }

    #[tokio::test]
    async fn dropping_with_armed_reads_returns_every_buffer() {
        if !crate::uring::probe().available() {
            return;
        }
        let reactor = super::super::test_util::reactor().await;
        let (fd, peer) = packet_pair();
        let tun = Dp2Tun::new(Arc::clone(&reactor), fd, 1500, 1400, 64).expect("tun");
        // Reads are armed at construction; drop without any traffic.
        drop(tun);
        for _ in 0..1000 {
            let stats = reactor.tun_pool().stats();
            if stats.posted == stats.entries {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
        let stats = reactor.tun_pool().stats();
        assert_eq!(stats.posted, stats.entries, "buffers returned: {stats:?}");
        assert_eq!(stats.handed_out, 0);
        drop(peer);
        reactor.shutdown();
    }

    #[tokio::test]
    async fn stable_reads_into_one_long_lived_buffer() {
        if !crate::uring::probe().available() {
            return;
        }
        let reactor = super::super::test_util::reactor().await;
        let (fd, peer) = packet_pair();
        // Declared before the device: dropped after it, so the buffer the
        // kernel may write into outlives the device (the stable contract).
        let mut storage = vec![0u8; 2048];
        let mut tun = Dp2Tun::new_stable(Arc::clone(&reactor), fd, 1500, 1400, 64).expect("tun");

        write_peer(&peer, b"first packet").await;
        let mut buf = ReadBuf::new(&mut storage);
        std::future::poll_fn(|cx| tun.poll_read_stable(cx, &mut buf))
            .await
            .expect("stable read");
        assert_eq!(buf.filled(), b"first packet");

        write_peer(&peer, b"second").await;
        let mut buf = ReadBuf::new(&mut storage);
        std::future::poll_fn(|cx| tun.poll_read_stable(cx, &mut buf))
            .await
            .expect("stable read");
        assert_eq!(buf.filled(), b"second");

        // The plain AsyncRead contract cannot promise the buffer lifetime,
        // so it is refused in this mode instead of risking a write into
        // freed memory.
        let mut buf = ReadBuf::new(&mut storage);
        let polled = std::future::poll_fn(|cx| Pin::new(&mut tun).poll_read(cx, &mut buf)).await;
        assert!(polled.is_err(), "stable mode accepted a plain read");

        drop(tun);
        reactor.shutdown();
    }

    #[tokio::test]
    async fn owned_writes_take_the_caller_buffer() {
        if !crate::uring::probe().available() {
            return;
        }
        let reactor = super::super::test_util::reactor().await;
        let (fd, peer) = packet_pair();
        let mut tun = Dp2Tun::new(Arc::clone(&reactor), fd, 1500, 1400, 64).expect("tun");

        let payload = vec![0x5Au8; 1000];
        let taken = tun.write_owned(payload.clone()).expect("owned write");
        assert_eq!(taken, payload.len());
        tun.flush().await.expect("flush");

        use std::os::fd::AsRawFd;
        let mut got = [0u8; 2048];
        let n = unsafe { libc::read(peer.as_raw_fd(), got.as_mut_ptr().cast(), got.len()) };
        assert_eq!(n, payload.len() as isize);
        assert_eq!(&got[..n as usize], &payload[..]);

        drop(tun);
        reactor.shutdown();
    }

    #[tokio::test]
    async fn a_submit_failure_does_not_lose_packets() {
        if !crate::uring::probe().available() {
            return;
        }
        let reactor = super::super::test_util::reactor().await;
        let (fd, peer) = packet_pair();
        let mut tun = Dp2Tun::new(Arc::clone(&reactor), fd, 1500, 1400, 64).expect("tun");
        // The first read submission fails; the adapter retries and still
        // delivers everything.
        reactor.fail_next_submits(1);
        write_peer(&peer, b"still here").await;
        let mut buf = [0u8; 2048];
        let read =
            tokio::time::timeout(std::time::Duration::from_secs(2), tun.read(&mut buf)).await;
        let n = read.expect("no stall after a failed submit").expect("read");
        assert_eq!(&buf[..n], b"still here");
        drop(tun);
        reactor.shutdown();
    }
}
