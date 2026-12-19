//! One io_uring reactor shared by the TUN queue and every relay socket of a
//! worker.
//!
//! The reactor owns exactly one ring. Producers (the TUN adapter, every relay
//! adapter) stage submission-queue entries locally and hand them over in
//! batches ([`Reactor::submit`]): one lock, one `io_uring_enter` per batch
//! instead of one syscall per packet. Completion processing happens in the
//! drive task ([`Reactor::start_driver`]): it reaps every CQE, routes it to the
//! owning [`Op`], recycles provided buffers and wakes the adapter's waker
//! after all locks are released.
//!
//! # Op table
//!
//! Every adapter owns a few long-lived [`OpId`]s (one for its receive side,
//! one for its send side). A completion is tagged with the op it belongs to
//! (`user_data = op_id | tag << 32 | sub << 40`), so one ring serves any number
//! of streams without per-connection setup beyond the op slot and the
//! registered file.
//!
//! # Failure model
//!
//! A ring-level failure ([`Reactor::failed`]) stops the driver and wakes every
//! op with an error; adapters then fall back to their tokio/epoll path. A
//! per-adapter error only affects that adapter.

use std::collections::VecDeque;
use std::io;
use std::os::fd::{OwnedFd, RawFd};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};

use io_uring::{IoUring, cqueue, opcode, squeue, types};
use tokio::io::unix::AsyncFd;

use super::buffer::Pool;
use crate::uring::ring_ready;

/// Buffer group of the TUN pool.
pub const GROUP_TUN: u16 = 0;
/// Buffer group of the relay-socket pool.
pub const GROUP_STREAM: u16 = 1;

/// Registered file slots of one reactor: the TUN plus every live relay
/// socket of the worker.
const FILE_SLOTS: u32 = 1024;

/// Tag of a TUN receive completion (buffer group [`GROUP_TUN`]).
pub(crate) const TAG_TUN_RX: u8 = 0;
/// Tag of a relay-socket receive completion (buffer group [`GROUP_STREAM`]).
pub(crate) const TAG_STREAM_RX: u8 = 4;
/// Tag of a send completion (`sub` is the adapter's TX slot).
pub(crate) const TAG_TX: u8 = 1;
/// Tag of a cancelling request (never routed to an op).
pub(crate) const TAG_CANCEL: u8 = 2;
/// Tag of a zero-copy send notification (`sub` is the TX slot).
pub(crate) const TAG_NOTIFY: u8 = 3;
/// Tag of a direct receive into a caller buffer that outlives the device
/// (no provided buffer selected).
pub(crate) const TAG_RAW_RX: u8 = 5;

/// Encodes one request tag.
pub(crate) fn user_data(op: OpId, tag: u8, sub: u16) -> u64 {
    u64::from(op.0) | (u64::from(tag) << 32) | (u64::from(sub) << 40)
}

/// Splits a completion tag back into its parts.
fn decode(data: u64) -> (u32, u8, u16) {
    (
        data as u32,
        ((data >> 32) & 0xff) as u8,
        ((data >> 40) & 0xffff) as u16,
    )
}

/// Which provided-buffer pool an op draws from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PoolKind {
    /// TUN packets.
    Tun,
    /// Relay-socket chunks.
    Stream,
}

/// Role of an op, for diagnostics only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpKind {
    /// Receive side of a TUN queue.
    TunRx,
    /// Send side of a TUN queue.
    TunTx,
    /// Receive side of a relay socket.
    StreamRx,
    /// Send side of a relay socket.
    StreamTx,
}

impl OpKind {
    fn pool(self) -> PoolKind {
        match self {
            Self::TunRx | Self::TunTx => PoolKind::Tun,
            Self::StreamRx | Self::StreamTx => PoolKind::Stream,
        }
    }
}

/// Slot of the op table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OpId(u32);

impl OpId {
    /// Raw slot index (for tags).
    pub fn index(self) -> u32 {
        self.0
    }
}

/// One completion delivered to an op.
#[derive(Debug)]
struct Event {
    op: u32,
    tag: u8,
    sub: u16,
    result: i32,
    flags: u32,
}

/// State of one op in the table.
struct Op {
    pool: PoolKind,
    /// Adapter waiting on this op.
    waker: Option<Waker>,
    /// Completed receives not yet taken by the adapter.
    rx: VecDeque<(super::buffer::ProvidedBuf, u32)>,
    /// Completed sends `(slot, bytes)` not yet taken by the adapter.
    tx: VecDeque<(u16, i32)>,
    /// Completed direct receives (raw result) not yet taken by the adapter.
    raw_rx: VecDeque<i32>,
    /// First terminal error; taken by the adapter.
    error: Option<io::Error>,
    /// The peer ended the stream (multishot recv returned EOF).
    eof: bool,
    /// The last receive ended for lack of provided buffers.
    no_buffer: bool,
    /// A multishot receive is live.
    armed: bool,
    /// One-shot requests submitted and not completed yet.
    inflight: usize,
}

impl Op {
    fn new(kind: OpKind) -> Self {
        Self {
            pool: kind.pool(),
            waker: None,
            rx: VecDeque::new(),
            tx: VecDeque::new(),
            raw_rx: VecDeque::new(),
            error: None,
            eof: false,
            no_buffer: false,
            armed: false,
            inflight: 0,
        }
    }
}

/// Op table with a free list; ids are handed out once and reused only after
/// the op was fully drained.
#[derive(Default)]
struct Ops {
    slots: Vec<Option<Op>>,
    free: Vec<u32>,
}

impl Ops {
    fn alloc(&mut self, kind: OpKind) -> OpId {
        if let Some(index) = self.free.pop() {
            self.slots[index as usize] = Some(Op::new(kind));
            return OpId(index);
        }
        self.slots.push(Some(Op::new(kind)));
        OpId((self.slots.len() - 1) as u32)
    }

    fn get(&self, id: OpId) -> Option<&Op> {
        self.slots.get(id.0 as usize)?.as_ref()
    }

    fn get_mut(&mut self, id: OpId) -> Option<&mut Op> {
        self.slots.get_mut(id.0 as usize)?.as_mut()
    }

    /// Frees an op that has no live request; buffers still queued in it are
    /// recycled by dropping them.
    fn free(&mut self, id: OpId) -> Option<Op> {
        let op = self.slots.get_mut(id.0 as usize)?.take()?;
        debug_assert!(op.inflight == 0 && !op.armed, "op freed with live requests");
        self.free.push(id.0);
        Some(op)
    }
}

/// Registered-file table: stable slots for the TUN and the relay sockets.
#[derive(Default)]
struct FileTable {
    slots: Vec<Option<RawFd>>,
    free: Vec<u32>,
}

impl FileTable {
    fn insert(&mut self, fd: RawFd) -> u32 {
        if let Some(index) = self.free.pop() {
            self.slots[index as usize] = Some(fd);
            return index;
        }
        self.slots.push(Some(fd));
        (self.slots.len() - 1) as u32
    }

    fn remove(&mut self, index: u32) -> Option<RawFd> {
        let fd = self.slots.get_mut(index as usize)?.take()?;
        self.free.push(index);
        Some(fd)
    }
}

/// Counters of one reactor.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReactorStats {
    /// `io_uring_enter` calls made by [`Reactor::submit`].
    pub enters: u64,
    /// Requests handed to the kernel.
    pub submitted: u64,
    /// Completions reaped.
    pub completed: u64,
    /// Receive completions that delivered bytes.
    pub rx_completions: u64,
    /// Bytes delivered by receive completions.
    pub rx_bytes: u64,
    /// Send completions.
    pub tx_completions: u64,
    /// Bytes accepted by send completions.
    pub tx_bytes: u64,
    /// `-ENOBUFS` completions (provided buffers ran out).
    pub eno_bufs: u64,
    /// `-EAGAIN` completions.
    pub eagain: u64,
    /// Cancelled requests that completed with `-ECANCELED`.
    pub cancelled: u64,
    /// Completions whose op was already gone (must stay zero).
    pub stale: u64,
}

/// Shared counters.
#[derive(Default)]
struct Stats {
    enters: AtomicU64,
    submitted: AtomicU64,
    completed: AtomicU64,
    rx_completions: AtomicU64,
    rx_bytes: AtomicU64,
    tx_completions: AtomicU64,
    tx_bytes: AtomicU64,
    eno_bufs: AtomicU64,
    eagain: AtomicU64,
    cancelled: AtomicU64,
    stale: AtomicU64,
}

impl Stats {
    fn snapshot(&self) -> ReactorStats {
        ReactorStats {
            enters: self.enters.load(Ordering::Relaxed),
            submitted: self.submitted.load(Ordering::Relaxed),
            completed: self.completed.load(Ordering::Relaxed),
            rx_completions: self.rx_completions.load(Ordering::Relaxed),
            rx_bytes: self.rx_bytes.load(Ordering::Relaxed),
            tx_completions: self.tx_completions.load(Ordering::Relaxed),
            tx_bytes: self.tx_bytes.load(Ordering::Relaxed),
            eno_bufs: self.eno_bufs.load(Ordering::Relaxed),
            eagain: self.eagain.load(Ordering::Relaxed),
            cancelled: self.cancelled.load(Ordering::Relaxed),
            stale: self.stale.load(Ordering::Relaxed),
        }
    }
}

/// Static configuration of one reactor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Config {
    /// SQ/CQ entries (rounded up to a power of two by the kernel).
    pub entries: u32,
    /// Ask for `IORING_SETUP_SQPOLL` (the probe falls back when refused).
    pub sqpoll: bool,
    /// Bytes of one TUN-pool slot.
    pub tun_slot: usize,
    /// Provided buffers of the TUN pool (power of two).
    pub tun_buffers: u16,
    /// Bytes of one stream-pool slot.
    pub stream_slot: usize,
    /// Provided buffers of the stream pool (power of two).
    pub stream_buffers: u16,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            entries: 512,
            sqpoll: false,
            // A plain-MTU TUN packet plus headroom; a GSO TUN needs a much
            // larger slot and keeps the old path in this slice.
            tun_slot: 2 * 1024,
            tun_buffers: 256,
            stream_slot: 64 * 1024,
            stream_buffers: 128,
        }
    }
}

/// One io_uring reactor.
pub struct Reactor {
    ring: Mutex<IoUring>,
    ready: AsyncFd<OwnedFd>,
    ops: Mutex<Ops>,
    /// Ops whose owner is gone but that still have completions to reap.
    graveyard: Mutex<Vec<OpId>>,
    files: Mutex<FileTable>,
    tun: Arc<Pool>,
    stream: Arc<Pool>,
    stats: Stats,
    stopped: AtomicBool,
    failed: AtomicBool,
    #[cfg(test)]
    fail_submits: AtomicU64,
}

// SAFETY: every field is either a lock-protected value, an atomic, or an
// `AsyncFd` (Send+Sync); the ring's shared memory is only accessed under the
// ring mutex, and the op-table entries under the ops mutex.
unsafe impl Send for Reactor {}
// SAFETY: as above; `&Reactor` only exposes `&self` methods that lock.
unsafe impl Sync for Reactor {}

impl Reactor {
    /// Creates a ring, the two provided-buffer pools and the registered-file
    /// table.
    ///
    /// Must be called from a tokio runtime context (the ring fd is registered
    /// with the reactor).
    pub fn new(config: Config) -> io::Result<Arc<Self>> {
        let ring = build_ring(config)?;
        let ready = ring_ready(&ring)?;
        let tun = Pool::new(config.tun_buffers, config.tun_slot)?;
        let stream = Pool::new(config.stream_buffers, config.stream_slot)?;
        {
            let submitter = ring.submitter();
            // SAFETY: the buffer rings live in the pools, which this reactor
            // owns and which outlive the ring registration (they are
            // unregistered on drop).
            unsafe {
                submitter.register_buf_ring_with_flags(tun.addr(), tun.entries(), GROUP_TUN, 0)?;
                submitter.register_buf_ring_with_flags(
                    stream.addr(),
                    stream.entries(),
                    GROUP_STREAM,
                    0,
                )?;
            }
            submitter.register_files_sparse(FILE_SLOTS)?;
        }
        Ok(Arc::new(Self {
            ring: Mutex::new(ring),
            ready,
            ops: Mutex::new(Ops::default()),
            graveyard: Mutex::new(Vec::new()),
            files: Mutex::new(FileTable::default()),
            tun,
            stream,
            stats: Stats::default(),
            stopped: AtomicBool::new(false),
            failed: AtomicBool::new(false),
            #[cfg(test)]
            fail_submits: AtomicU64::new(0),
        }))
    }

    /// Spawns the drive task on the current tokio runtime.
    ///
    /// The task lives until the ring fails or [`Reactor::shutdown`] is called;
    /// it holds an `Arc` of the reactor, so the reactor memory stays while it
    /// runs (which is the point: the ring must outlive every adapter).
    pub fn start_driver(self: &Arc<Self>) {
        let reactor = Arc::clone(self);
        tokio::spawn(async move { reactor.drive().await });
    }

    /// Counters of the ring and the pools.
    pub fn stats(&self) -> ReactorStats {
        self.stats.snapshot()
    }

    /// Provided-buffer pool of the TUN.
    pub fn tun_pool(&self) -> &Arc<Pool> {
        &self.tun
    }

    /// Provided-buffer pool of the relay sockets.
    pub fn stream_pool(&self) -> &Arc<Pool> {
        &self.stream
    }

    /// Whether the ring failed (the driver stopped).
    pub fn failed(&self) -> bool {
        self.failed.load(Ordering::Acquire)
    }

    /// Stops the driver and wakes every waiting op with an error.
    ///
    /// Adapters fall back on their next poll. Idempotent.
    pub fn shutdown(&self) {
        if self.stopped.swap(true, Ordering::AcqRel) {
            return;
        }
        {
            let mut ops = self.lock_ops();
            for slot in ops.slots.iter_mut().flatten() {
                if slot.error.is_none() {
                    slot.error = Some(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "data plane reactor shut down",
                    ));
                }
                if let Some(waker) = slot.waker.take() {
                    waker.wake();
                }
            }
        }
        // Wake the driver out of its readiness wait with a NOP completion.
        let mut entries = vec![opcode::Nop::new().build().user_data(u64::MAX)];
        let _ = self.submit(&mut entries);
    }

    /// Test-only: makes the next `count` submissions fail.
    #[cfg(test)]
    pub fn fail_next_submits(&self, count: u64) {
        self.fail_submits.store(count, Ordering::Relaxed);
    }

    fn lock_ring(&self) -> MutexGuard<'_, IoUring> {
        self.ring.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn lock_ops(&self) -> MutexGuard<'_, Ops> {
        self.ops.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn lock_files(&self) -> MutexGuard<'_, FileTable> {
        self.files.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Pushes staged entries into the submission queue and submits them with
    /// one `io_uring_enter`.
    ///
    /// On success `entries` is empty. On error it keeps exactly the entries
    /// that were *not* handed to the kernel, so the caller can account for
    /// the requests it already counted as submitted.
    ///
    /// # Safety contract
    ///
    /// The caller guarantees that every buffer referenced by the entries
    /// stays alive until the matching completion was reaped (the adapters own
    /// their TX slots and the pools own the provided buffers).
    pub fn submit(&self, entries: &mut Vec<squeue::Entry>) -> io::Result<()> {
        if entries.is_empty() {
            return Ok(());
        }
        if self.failed() {
            return Err(io::Error::other("data plane reactor failed"));
        }
        #[cfg(test)]
        if self
            .fail_submits
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |left| {
                left.checked_sub(1)
            })
            .is_ok()
        {
            return Err(io::Error::other("injected submit failure"));
        }
        let mut ring = self.lock_ring();
        let mut pushed = 0usize;
        while pushed < entries.len() {
            {
                let mut sq = ring.submission();
                let space = sq.capacity() - sq.len();
                if space > 0 {
                    let chunk = (entries.len() - pushed).min(space);
                    // SAFETY: the caller keeps every referenced buffer alive
                    // until its completion is reaped (documented contract).
                    unsafe { sq.push_multiple(&entries[pushed..pushed + chunk]) }
                        .expect("space was checked");
                    pushed += chunk;
                }
            }
            // Publish the tail and wake the kernel; this also drains the SQ
            // the kernel already consumed, making room for the rest.
            if let Err(error) = ring.submit() {
                // The SQEs are already in the ring. Submitting them later
                // (by the next caller) would reference buffers the caller is
                // about to roll back, so a ring that cannot submit is dead:
                // nothing is ever submitted again and every adapter falls
                // back to its plain path.
                drop(ring);
                self.fail(io::Error::new(error.kind(), format!("submit: {error}")));
                return Err(error);
            }
            self.stats.enters.fetch_add(1, Ordering::Relaxed);
        }
        entries.clear();
        self.stats
            .submitted
            .fetch_add(pushed as u64, Ordering::Relaxed);
        Ok(())
    }

    /// Allocates one op slot.
    pub fn alloc_op(&self, kind: OpKind) -> OpId {
        self.lock_ops().alloc(kind)
    }

    /// Records `count` one-shot requests as submitted (call before
    /// [`Reactor::submit`]: a completion may arrive immediately after).
    pub fn note_submitted(&self, id: OpId, count: usize) {
        if let Some(op) = self.lock_ops().get_mut(id) {
            op.inflight += count;
        }
    }

    /// Rolls back [`Reactor::note_submitted`] for entries that never reached
    /// the kernel.
    pub fn note_unsubmitted(&self, id: OpId, count: usize) {
        if let Some(op) = self.lock_ops().get_mut(id) {
            op.inflight = op.inflight.saturating_sub(count);
        }
        if count > 0 {
            // The op was woken for requests that will never complete.
            self.wake(id);
        }
    }

    /// Records that a multishot receive is now armed.
    pub fn note_armed(&self, id: OpId) {
        if let Some(op) = self.lock_ops().get_mut(id) {
            op.armed = true;
        }
    }

    /// Rolls back [`Reactor::note_armed`] when the request never reached the
    /// kernel.
    pub fn note_disarmed(&self, id: OpId) {
        if let Some(op) = self.lock_ops().get_mut(id) {
            op.armed = false;
        }
    }

    /// Whether a multishot receive is live.
    pub fn armed(&self, id: OpId) -> bool {
        self.lock_ops().get(id).is_some_and(|op| op.armed)
    }

    /// One-shot requests of `id` still in flight.
    pub fn inflight(&self, id: OpId) -> usize {
        self.lock_ops().get(id).map_or(0, |op| op.inflight)
    }

    /// Registers `fd` in a stable file slot.
    ///
    /// The caller keeps the descriptor open while the slot lives; in-flight
    /// requests hold their own kernel reference, so the slot may be released
    /// once no new request will use it.
    pub fn register_file(self: &Arc<Self>, fd: RawFd) -> io::Result<FileSlot> {
        let ring = self.lock_ring();
        let mut files = self.lock_files();
        let index = files.insert(fd);
        if let Err(error) = ring.submitter().register_files_update(index, &[fd]) {
            files.remove(index);
            return Err(error);
        }
        drop(files);
        drop(ring);
        Ok(FileSlot {
            reactor: Arc::clone(self),
            index,
        })
    }

    fn unregister_file(&self, index: u32) {
        let ring = self.lock_ring();
        let mut files = self.lock_files();
        if files.remove(index).is_some() {
            // SAFETY: `index` was registered by `register_file` and no request
            // is submitted for it after the slot's owner dropped it.
            let _ = ring.submitter().register_files_update(index, &[-1]);
        }
    }

    /// Polls one completed receive of `id`.
    ///
    /// Returns `Ok(Some((buffer, len)))` for data, `Ok(None)` at EOF, an error
    /// once and then EOF, and `Pending` (registering the waker) when nothing
    /// completed yet.
    pub fn poll_rx(
        &self,
        id: OpId,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<Option<(super::buffer::ProvidedBuf, u32)>>> {
        // A poller that runs right after a completion must not wait for the
        // drive task to be scheduled: reap inline first. The drive task stays
        // as the reaper of last resort.
        self.reap();
        let mut ops = self.lock_ops();
        let Some(op) = ops.get_mut(id) else {
            return Poll::Ready(Err(io::Error::other("polled a freed op")));
        };
        if let Some((buffer, len)) = op.rx.pop_front() {
            return Poll::Ready(Ok(Some((buffer, len))));
        }
        if let Some(error) = op.error.take() {
            return Poll::Ready(Err(error));
        }
        if op.eof {
            return Poll::Ready(Ok(None));
        }
        op.waker = Some(cx.waker().clone());
        Poll::Pending
    }

    /// Polls one completed send of `id`: `(slot, result)`.
    pub fn poll_tx(&self, id: OpId, cx: &mut Context<'_>) -> Poll<io::Result<(u16, i32)>> {
        let mut ops = self.lock_ops();
        let Some(op) = ops.get_mut(id) else {
            return Poll::Ready(Err(io::Error::other("polled a freed op")));
        };
        if let Some((slot, result)) = op.tx.pop_front() {
            return Poll::Ready(Ok((slot, result)));
        }
        if let Some(error) = op.error.take() {
            return Poll::Ready(Err(error));
        }
        op.waker = Some(cx.waker().clone());
        Poll::Pending
    }

    /// Polls one completed direct receive of `id` (raw result: bytes read or
    /// a negative errno).
    pub fn poll_raw_rx(&self, id: OpId, cx: &mut Context<'_>) -> Poll<io::Result<i32>> {
        self.reap();
        let mut ops = self.lock_ops();
        let Some(op) = ops.get_mut(id) else {
            return Poll::Ready(Err(io::Error::other("polled a freed op")));
        };
        if let Some(result) = op.raw_rx.pop_front() {
            return Poll::Ready(Ok(result));
        }
        if let Some(error) = op.error.take() {
            return Poll::Ready(Err(error));
        }
        op.waker = Some(cx.waker().clone());
        Poll::Pending
    }

    /// Takes the "last receive ran out of provided buffers" mark of an op.
    pub fn take_no_buffer(&self, id: OpId) -> bool {
        self.lock_ops()
            .get_mut(id)
            .is_some_and(|op| std::mem::take(&mut op.no_buffer))
    }

    /// Human-readable snapshot of the ring and op table, for stall diagnosis.
    ///
    /// Never contains payload bytes: op ids, counters and states only.
    pub fn debug_dump(&self) -> String {
        use std::fmt::Write as _;
        let mut out = String::new();
        let _ = writeln!(out, "reactor stats: {:?}", self.stats());
        let _ = writeln!(
            out,
            "pools: tun {:?} stream {:?}",
            self.tun.stats(),
            self.stream.stats()
        );
        {
            let ops = self.lock_ops();
            let live: Vec<(usize, &Op)> = ops
                .slots
                .iter()
                .enumerate()
                .filter_map(|(index, slot)| slot.as_ref().map(|op| (index, op)))
                .collect();
            let _ = writeln!(out, "ops: {} live", live.len());
            for (index, op) in live {
                let _ = writeln!(
                    out,
                    "  op {index}: pool {:?} armed={} inflight={} rx={} tx={} eof={} no_buffer={} waker={} error={:?}",
                    op.pool,
                    op.armed,
                    op.inflight,
                    op.rx.len(),
                    op.tx.len(),
                    op.eof,
                    op.no_buffer,
                    op.waker.is_some(),
                    op.error.as_ref().map(|error| error.kind()),
                );
            }
        }
        {
            let mut ring = self.lock_ring();
            let _ = writeln!(out, "sq: {} pending", ring.submission().len());
        }
        out
    }

    fn wake(&self, id: OpId) {
        let waker = self.lock_ops().get_mut(id).and_then(|op| op.waker.take());
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    /// Releases an op slot; the caller guarantees nothing is in flight.
    pub fn free_op(&self, id: OpId) {
        drop(self.lock_ops().free(id));
    }

    /// Hands an op back whose owner is gone: it is freed once every request
    /// completed and every buffer it held was returned.
    pub fn deferred_free(&self, id: OpId) {
        self.graveyard
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(id);
        self.try_reap_graveyard();
    }

    /// Frees graveyard ops that drained; keeps the rest.
    fn try_reap_graveyard(&self) {
        let mut graveyard = self
            .graveyard
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if graveyard.is_empty() {
            return;
        }
        let mut ops = self.lock_ops();
        let mut keep = Vec::with_capacity(graveyard.len());
        for id in graveyard.drain(..) {
            // No request can reference the op any more once nothing is armed
            // and nothing is in flight; queued receive buffers are recycled
            // by dropping them (their consumer is gone with the adapter).
            let drained = ops.get(id).is_none_or(|op| op.inflight == 0 && !op.armed);
            if drained {
                drop(ops.free(id));
            } else {
                keep.push(id);
            }
        }
        *graveyard = keep;
    }

    /// Cancels every live request tagged with `id`'s receive tag and submits
    /// the cancellation.
    pub fn cancel_rx(&self, id: OpId) {
        let mut entries = Vec::new();
        self.cancel_rx_into(id, &mut entries);
        let _ = self.submit(&mut entries);
    }

    /// Queues the cancellation of `id`'s receive requests into `entries`.
    pub fn cancel_rx_into(&self, id: OpId, entries: &mut Vec<squeue::Entry>) {
        let tag = match self.lock_ops().get(id).map(|op| op.pool) {
            Some(PoolKind::Tun) => TAG_TUN_RX,
            _ => TAG_STREAM_RX,
        };
        let entry =
            opcode::AsyncCancel2::new(types::CancelBuilder::user_data(user_data(id, tag, 0)).all())
                .build()
                // The cancel's own completion belongs to no op: the reactor
                // sentinel keeps it out of the op table (and the stale counter).
                .user_data(u64::MAX);
        entries.push(entry);
    }

    /// Queues the cancellation of `id`'s direct receive requests into
    /// `entries`.
    pub fn cancel_raw_rx_into(&self, id: OpId, entries: &mut Vec<squeue::Entry>) {
        let entry = opcode::AsyncCancel2::new(
            types::CancelBuilder::user_data(user_data(id, TAG_RAW_RX, 0)).all(),
        )
        .build()
        // The cancel's own completion belongs to no op (see `cancel_rx_into`).
        .user_data(u64::MAX);
        entries.push(entry);
    }

    /// Cancels every live direct receive of `id` and submits the cancellation.
    pub fn cancel_raw_rx(&self, id: OpId) {
        let mut entries = Vec::new();
        self.cancel_raw_rx_into(id, &mut entries);
        let _ = self.submit(&mut entries);
    }

    /// Reaps every posted completion and wakes the affected ops.
    ///
    /// Returns how many completions were processed.
    fn reap(&self) -> usize {
        let mut events: Vec<Event> = Vec::new();
        {
            let mut ring = self.lock_ring();
            while let Some(cqe) = ring.completion().next() {
                let (op, tag, sub) = decode(cqe.user_data());
                if op == u32::MAX {
                    // Reactor-internal wakeup (shutdown NOP).
                    continue;
                }
                events.push(Event {
                    op,
                    tag,
                    sub,
                    result: cqe.result(),
                    flags: cqe.flags(),
                });
            }
        }
        if events.is_empty() {
            return 0;
        }
        let count = events.len();
        let mut wakers: Vec<Waker> = Vec::new();
        {
            let mut ops = self.lock_ops();
            for event in events.drain(..) {
                Self::apply(
                    &mut ops,
                    &self.tun,
                    &self.stream,
                    &self.stats,
                    event,
                    &mut wakers,
                );
            }
        }
        for waker in wakers {
            waker.wake();
        }
        self.stats
            .completed
            .fetch_add(count as u64, Ordering::Relaxed);
        self.try_reap_graveyard();
        count
    }

    /// Applies one completion to the op table.
    fn apply(
        ops: &mut Ops,
        tun: &Arc<Pool>,
        stream: &Arc<Pool>,
        stats: &Stats,
        event: Event,
        wakers: &mut Vec<Waker>,
    ) {
        let pool = if event.tag == TAG_TUN_RX { tun } else { stream };
        let Some(op) = ops
            .slots
            .get_mut(event.op as usize)
            .and_then(Option::as_mut)
        else {
            stats.stale.fetch_add(1, Ordering::Relaxed);
            // A stale receive still holds a provided buffer: return it
            // rather than leaking it out of the pool forever.
            if matches!(event.tag, TAG_TUN_RX | TAG_STREAM_RX)
                && let Some(bid) = cqueue::buffer_select(event.flags)
            {
                pool.recycle_batch(&[bid]);
            }
            return;
        };
        let mut wake = false;
        match event.tag {
            TAG_TUN_RX | TAG_STREAM_RX => {
                wake = true;
                let more = cqueue::more(event.flags);
                if event.result >= 0 {
                    if let Some(bid) = cqueue::buffer_select(event.flags) {
                        if event.result == 0 {
                            // EOF: the kernel selected a buffer but wrote
                            // nothing into it.
                            pool.recycle_batch(&[bid]);
                            op.eof = true;
                        } else {
                            let len = event.result as u32;
                            op.rx.push_back((pool.selected(bid, len), len));
                            stats.rx_completions.fetch_add(1, Ordering::Relaxed);
                            stats.rx_bytes.fetch_add(u64::from(len), Ordering::Relaxed);
                        }
                    } else if event.result == 0 {
                        op.eof = true;
                    }
                    if !more {
                        op.armed = false;
                    }
                    op.inflight = op.inflight.saturating_sub(1);
                } else if event.result == -libc::ENOBUFS {
                    op.armed = false;
                    op.no_buffer = true;
                    op.inflight = op.inflight.saturating_sub(1);
                    stats.eno_bufs.fetch_add(1, Ordering::Relaxed);
                } else if event.result == -libc::ECANCELED {
                    if let Some(bid) = cqueue::buffer_select(event.flags) {
                        pool.recycle_batch(&[bid]);
                    }
                    op.armed = false;
                    op.inflight = op.inflight.saturating_sub(1);
                    stats.cancelled.fetch_add(1, Ordering::Relaxed);
                } else if event.result == -libc::EAGAIN {
                    op.armed = false;
                    op.inflight = op.inflight.saturating_sub(1);
                    stats.eagain.fetch_add(1, Ordering::Relaxed);
                } else {
                    let error = io::Error::from_raw_os_error(-event.result);
                    op.error.get_or_insert(error);
                    op.armed = false;
                    op.inflight = op.inflight.saturating_sub(1);
                }
            }
            TAG_TX => {
                wake = true;
                if event.result >= 0 {
                    stats.tx_completions.fetch_add(1, Ordering::Relaxed);
                    stats
                        .tx_bytes
                        .fetch_add(event.result as u64, Ordering::Relaxed);
                } else {
                    op.error
                        .get_or_insert(io::Error::from_raw_os_error(-event.result));
                }
                op.tx.push_back((event.sub, event.result));
            }
            TAG_NOTIFY => {
                wake = true;
                op.tx.push_back((event.sub, event.result));
            }
            TAG_RAW_RX => {
                wake = true;
                op.inflight = op.inflight.saturating_sub(1);
                if event.result > 0 {
                    stats.rx_completions.fetch_add(1, Ordering::Relaxed);
                    stats
                        .rx_bytes
                        .fetch_add(event.result as u64, Ordering::Relaxed);
                }
                op.raw_rx.push_back(event.result);
            }
            TAG_CANCEL => {}
            _ => {}
        }
        if wake {
            wakers.extend(op.waker.take());
        }
    }

    /// Drive task: reaps completions and waits for the next ring readiness.
    async fn drive(self: Arc<Self>) {
        loop {
            if self.stopped.load(Ordering::Acquire) || self.failed() {
                return;
            }
            // Clear before reaping (see the module docs and the T292 ring):
            // a completion posted after the clear re-arms the edge.
            let mut guard = match self.ready.readable().await {
                Ok(guard) => guard,
                Err(error) => {
                    self.fail(error);
                    return;
                }
            };
            guard.clear_ready();
            let reaped = self.reap();
            if reaped == 0 {
                continue;
            }
        }
    }

    fn fail(&self, error: io::Error) {
        if self.failed.swap(true, Ordering::AcqRel) {
            return;
        }
        log::warn!("data plane v2 reactor failed: {error}");
        {
            let mut ops = self.lock_ops();
            for slot in ops.slots.iter_mut().flatten() {
                if slot.error.is_none() {
                    slot.error = Some(io::Error::new(error.kind(), error.to_string()));
                }
                if let Some(waker) = slot.waker.take() {
                    waker.wake();
                }
            }
        }
    }
}

impl Drop for Reactor {
    fn drop(&mut self) {
        self.stopped.store(true, Ordering::Release);
        // The ring is closed after this; unregister the provided rings first
        // while the registration is still valid.
        let ring = self.ring.get_mut().unwrap_or_else(PoisonError::into_inner);
        let _ = ring.submitter().unregister_buf_ring(GROUP_TUN);
        let _ = ring.submitter().unregister_buf_ring(GROUP_STREAM);
        let _ = ring.submitter().unregister_files();
    }
}

/// Builds the ring, retrying without the optional flags the kernel refuses.
///
/// `SINGLE_ISSUER`/`COOP_TASKRUN` are deliberately not used: the slice shares
/// one ring between several tokio tasks (TUN reader/writer, relay pumps, the
/// drive task), which may run on different threads, and a single-issuer ring
/// answers a second submitter with `EEXIST`. The per-worker ring of the end
/// state (one thread owns the ring) can enable them.
fn build_ring(config: Config) -> io::Result<IoUring> {
    let entries = config.entries;
    if config.sqpoll {
        let mut builder = IoUring::builder();
        builder.setup_sqpoll(2000);
        match builder.build(entries) {
            Ok(ring) => return Ok(ring),
            Err(error) => {
                log::warn!("io_uring SQPOLL refused ({error}); submitting normally");
            }
        }
    }
    IoUring::new(entries)
}

/// A registered file slot; unregisters on drop.
pub struct FileSlot {
    reactor: Arc<Reactor>,
    index: u32,
}

impl FileSlot {
    /// Index to pass to `types::Fd` with [`squeue::Flags::FIXED_FILE`].
    pub fn index(&self) -> u32 {
        self.index
    }

    /// The descriptor behind the slot.
    pub fn raw_fd(&self) -> RawFd {
        self.reactor
            .lock_files()
            .slots
            .get(self.index as usize)
            .copied()
            .flatten()
            .unwrap_or(-1)
    }
}

impl std::fmt::Debug for FileSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileSlot")
            .field("index", &self.index)
            .finish()
    }
}

impl Drop for FileSlot {
    fn drop(&mut self) {
        self.reactor.unregister_file(self.index);
    }
}

/// The process-wide reactor, or `None` when data plane v2 is off/unavailable.
///
/// Created lazily on first use from `SVWIN_DATAPLANE_V2` and the kernel probe;
/// a failure here keeps the whole current path (never a half-enabled plane).
pub fn global_reactor() -> Option<Arc<Reactor>> {
    static GLOBAL: std::sync::OnceLock<Option<Arc<Reactor>>> = std::sync::OnceLock::new();
    GLOBAL
        .get_or_init(|| {
            if !super::Mode::from_env().enabled() {
                return None;
            }
            if !crate::uring::probe().available() {
                log::warn!(
                    "data plane v2 requested but io_uring is unavailable: {}; keeping the current path",
                    crate::uring::probe()
                        .reason()
                        .unwrap_or("unknown reason")
                );
                return None;
            }
            if tokio::runtime::Handle::try_current().is_err() {
                log::warn!("data plane v2 needs a tokio runtime context; keeping the current path");
                return None;
            }
            match Reactor::new(Config::from_env()) {
                Ok(reactor) => {
                    reactor.start_driver();
                    if std::env::var("SVWIN_DP2_WATCHDOG").is_ok_and(|v| v == "1") {
                        super::start_watchdog(Arc::clone(&reactor));
                    }
                    log::info!(
                        "data plane v2: one io_uring reactor ({} entries, tun {}x{}, stream {}x{})",
                        Config::from_env().entries,
                        reactor.tun.entries(),
                        reactor.tun.slot(),
                        reactor.stream.entries(),
                        reactor.stream.slot(),
                    );
                    Some(reactor)
                }
                Err(error) => {
                    log::warn!("data plane v2 unavailable ({error}); keeping the current path");
                    None
                }
            }
        })
        .clone()
}

impl Config {
    /// Configuration from the environment, defaults otherwise.
    pub fn from_env() -> Self {
        fn var<T: std::str::FromStr>(name: &str) -> Option<T> {
            std::env::var(name)
                .ok()
                .and_then(|value| value.parse().ok())
        }
        let default = Self::default();
        Self {
            entries: var("SVWIN_DP2_ENTRIES").unwrap_or(default.entries),
            sqpoll: std::env::var("SVWIN_DP2_SQPOLL")
                .is_ok_and(|value| matches!(value.trim(), "1" | "on" | "true")),
            tun_slot: var("SVWIN_DP2_TUN_SLOT").unwrap_or(default.tun_slot),
            tun_buffers: var("SVWIN_DP2_TUN_BUFFERS").unwrap_or(default.tun_buffers),
            stream_slot: var("SVWIN_DP2_STREAM_SLOT").unwrap_or(default.stream_slot),
            stream_buffers: var("SVWIN_DP2_STREAM_BUFFERS").unwrap_or(default.stream_buffers),
        }
    }
}

#[cfg(all(test, not(miri)))]
mod tests {
    use super::*;
    use std::os::fd::{AsRawFd, FromRawFd};

    fn pipe() -> (OwnedFd, OwnedFd) {
        let mut fds = [0i32; 2];
        // SAFETY: room for two descriptors, filled on success.
        assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
        // SAFETY: fresh descriptors.
        unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) }
    }

    async fn reactor() -> Arc<Reactor> {
        let reactor = Reactor::new(Config {
            entries: 32,
            tun_slot: 1024,
            tun_buffers: 8,
            stream_slot: 1024,
            stream_buffers: 8,
            ..Config::default()
        })
        .expect("reactor");
        reactor.start_driver();
        reactor
    }

    #[tokio::test]
    async fn provided_read_delivers_a_completion() {
        if !crate::uring::probe().available() {
            return;
        }
        let reactor = reactor().await;
        let (read_end, write_end) = pipe();
        let file = reactor.register_file(read_end.as_raw_fd()).expect("file");
        let op = reactor.alloc_op(OpKind::TunRx);

        let mut entries = vec![
            opcode::Read::new(types::Fd(file.index() as i32), std::ptr::null_mut(), 0)
                .buf_group(GROUP_TUN)
                .build()
                .flags(squeue::Flags::BUFFER_SELECT | squeue::Flags::FIXED_FILE)
                .user_data(user_data(op, TAG_TUN_RX, 0)),
        ];
        reactor.note_submitted(op, 1);
        reactor.submit(&mut entries).expect("submit");

        // SAFETY: the pipe write end is a valid descriptor here.
        let written = unsafe { libc::write(write_end.as_raw_fd(), b"hello".as_ptr().cast(), 5) };
        assert_eq!(written, 5);

        let (buffer, len) = std::future::poll_fn(|cx| match reactor.poll_rx(op, cx) {
            Poll::Ready(Ok(Some((buffer, len)))) => Poll::Ready((buffer, len)),
            Poll::Ready(other) => panic!("unexpected {other:?}"),
            Poll::Pending => Poll::Pending,
        })
        .await;
        assert_eq!(len, 5);
        assert_eq!(&buffer[..5], b"hello");
        drop(buffer);

        reactor.cancel_rx(op);
        reactor.free_op(op);
        drop(file);
        reactor.shutdown();
    }

    #[tokio::test]
    async fn multishot_recv_reports_eof_and_recycles_buffers() {
        if !crate::uring::probe().available() {
            return;
        }
        use tokio::io::AsyncWriteExt as _;
        let reactor = reactor().await;
        let (a, mut b) = tokio::net::UnixStream::pair().expect("pair");
        let file = reactor.register_file(a.as_raw_fd()).expect("file");
        let op = reactor.alloc_op(OpKind::StreamRx);
        let mut entries = vec![
            opcode::RecvMulti::new(types::Fd(file.index() as i32), GROUP_STREAM)
                .build()
                .flags(squeue::Flags::FIXED_FILE)
                .user_data(user_data(op, TAG_STREAM_RX, 0)),
        ];
        reactor.note_armed(op);
        reactor.submit(&mut entries).expect("submit");

        b.write_all(b"payload").await.expect("write");
        let mut got = Vec::new();
        while got.len() < 7 {
            let (buffer, len) = std::future::poll_fn(|cx| match reactor.poll_rx(op, cx) {
                Poll::Ready(Ok(Some(item))) => Poll::Ready(item),
                Poll::Ready(other) => panic!("unexpected {other:?}"),
                Poll::Pending => Poll::Pending,
            })
            .await;
            got.extend_from_slice(&buffer[..len as usize]);
            drop(buffer);
        }
        assert_eq!(got, b"payload");

        b.shutdown().await.expect("half close");
        let eof = std::future::poll_fn(|cx| match reactor.poll_rx(op, cx) {
            Poll::Ready(Ok(None)) => Poll::Ready(true),
            Poll::Ready(other) => panic!("unexpected {other:?}"),
            Poll::Pending => Poll::Pending,
        })
        .await;
        assert!(eof);

        reactor.cancel_rx(op);
        reactor.free_op(op);
        drop(file);
        reactor.shutdown();
    }

    #[tokio::test]
    async fn registered_file_slots_are_reused_after_drop() {
        if !crate::uring::probe().available() {
            return;
        }
        let reactor = reactor().await;
        let (a, _b) = pipe();
        let first = reactor.register_file(a.as_raw_fd()).expect("file");
        let index = first.index();
        drop(first);
        let second = reactor.register_file(a.as_raw_fd()).expect("file");
        assert_eq!(second.index(), index, "the freed slot is reused");
        drop(second);
        reactor.shutdown();
    }
}
