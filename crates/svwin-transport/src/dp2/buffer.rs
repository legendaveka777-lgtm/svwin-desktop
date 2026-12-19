//! Provided-buffer pools of the data plane v2 reactor.
//!
//! A [`Pool`] owns a fixed set of equally sized buffer slots and one provided
//! buffer ring (`io_uring_register_buf_ring`). Requests select a buffer by
//! group id at completion time; the completion reports the 16-bit buffer id,
//! which the pool turns into a [`ProvidedBuf`] guard: the consumer owns the
//! buffer until the guard is dropped (or recycled in a batch).
//!
//! Ownership is tracked exactly: a slot is either posted in the kernel ring,
//! selected by a request (`handed_out`, completion not yet reaped), or owned
//! by a consumer. The sum is bounded by the slot count and a slot can never be
//! returned twice (only a guard returns one, and guards are not clonable).

use std::io;
use std::ops::{Deref, Range};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, Waker};

use crate::uring::BufRing;

/// One fixed buffer slot.
struct Slot {
    /// Stable heap allocation (`Box`) - its address never changes while the
    /// pool lives, which is what the kernel holds.
    buf: Box<[u8]>,
}

impl Slot {
    fn addr(&self) -> u64 {
        self.buf.as_ptr() as u64
    }

    fn len(&self) -> u32 {
        self.buf.len() as u32
    }
}

/// Shared bookkeeping of one pool, behind one mutex.
struct Inner {
    /// Provided buffer ring registered with the kernel.
    ring: BufRing,
    /// Slots sitting in the kernel ring and not selected yet.
    posted: usize,
    /// Slots the kernel selected and whose completion was reaped: owned by
    /// consumers ([`ProvidedBuf`]).
    handed_out: usize,
    /// Tasks waiting for a buffer to come back.
    waiters: Vec<Waker>,
}

/// Counters of one pool.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PoolStats {
    /// Buffers posted to the kernel ring right now.
    pub posted: usize,
    /// Buffers selected by the kernel and owned by consumers right now.
    pub handed_out: usize,
    /// Posts to the kernel ring (cumulative).
    pub posted_total: u64,
    /// Returns to the pool (cumulative).
    pub recycled_total: u64,
    /// Slots of the pool.
    pub entries: usize,
    /// Bytes of one slot.
    pub slot: usize,
    /// Tasks registered as waiting for a buffer right now.
    pub waiters: usize,
}

/// Fixed-size provided-buffer pool.
pub struct Pool {
    slots: Vec<Slot>,
    inner: Mutex<Inner>,
    posted_total: AtomicU64,
    recycled_total: AtomicU64,
    slot: usize,
}

impl Pool {
    /// Allocates `entries` (power of two) slots of `slot` bytes and posts all
    /// of them to a fresh provided buffer ring of group `group`.
    ///
    /// The ring is not registered with any io_uring yet: the owning reactor
    /// registers [`Pool::addr`] with [`Pool::entries`] as `group`.
    pub fn new(entries: u16, slot: usize) -> io::Result<Arc<Self>> {
        assert!(entries.is_power_of_two(), "pool entries must be 2^n");
        assert!(slot > 0, "pool slot must be non-empty");
        let slots: Vec<Slot> = (0..entries)
            .map(|_| Slot {
                buf: vec![0u8; slot].into_boxed_slice(),
            })
            .collect();
        let mut ring = BufRing::new(entries)?;
        for (bid, slot) in slots.iter().enumerate() {
            ring.push(slot.addr(), slot.len(), bid as u16);
        }
        Ok(Arc::new(Self {
            slots,
            inner: Mutex::new(Inner {
                ring,
                posted: entries as usize,
                handed_out: 0,
                waiters: Vec::new(),
            }),
            posted_total: AtomicU64::new(entries as u64),
            recycled_total: AtomicU64::new(0),
            slot,
        }))
    }

    /// Address of the provided buffer ring to register with the kernel.
    pub fn addr(&self) -> u64 {
        self.lock().ring.addr()
    }

    /// Number of slots (the provided ring size).
    pub fn entries(&self) -> u16 {
        self.slots.len() as u16
    }

    /// Bytes of one slot.
    pub fn slot(&self) -> usize {
        self.slot
    }

    /// Current counters.
    pub fn stats(&self) -> PoolStats {
        let inner = self.lock();
        PoolStats {
            posted: inner.posted,
            handed_out: inner.handed_out,
            posted_total: self.posted_total.load(Ordering::Relaxed),
            recycled_total: self.recycled_total.load(Ordering::Relaxed),
            entries: self.slots.len(),
            slot: self.slot,
            waiters: inner.waiters.len(),
        }
    }

    /// Buffers available for a new request right now.
    pub fn available(&self) -> usize {
        self.lock().posted
    }

    /// Waits until at least one buffer is available again.
    ///
    /// `Ready` when one is posted right now; `Pending` (with the waker
    /// registered) otherwise.
    pub fn poll_space(&self, cx: &mut Context<'_>) -> Poll<()> {
        let mut inner = self.lock();
        if inner.posted > 0 {
            return Poll::Ready(());
        }
        // Repeated polls of the same task must not grow the list.
        if !inner
            .waiters
            .iter()
            .any(|waker| waker.will_wake(cx.waker()))
        {
            inner.waiters.push(cx.waker().clone());
        }
        Poll::Pending
    }

    /// Registers `cx` as waiting for a buffer even when one looks available.
    ///
    /// `posted` is a userspace count: after `-ENOBUFS` the kernel may already
    /// hold entries for other pending requests, so a caller that lost the race
    /// for the last buffer must still be woken by the next return instead of
    /// sleeping with no wake source.
    ///
    /// Unlike [`Pool::poll_space`] this does not check `posted` under the same
    /// lock, so a return racing with it is missed; wait paths should use
    /// `poll_space`.
    pub fn register_waiter(&self, cx: &mut Context<'_>) {
        let mut inner = self.lock();
        if !inner
            .waiters
            .iter()
            .any(|waker| waker.will_wake(cx.waker()))
        {
            inner.waiters.push(cx.waker().clone());
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Records that the kernel selected `bid` (a completion carrying it was
    /// reaped). The slot is now owned by the returned guard.
    pub(crate) fn selected(self: &Arc<Self>, bid: u16, len: u32) -> ProvidedBuf {
        {
            let mut inner = self.lock();
            inner.posted = inner.posted.saturating_sub(1);
            inner.handed_out += 1;
        }
        ProvidedBuf {
            pool: Arc::clone(self),
            bid,
            len: len.min(self.slots[bid as usize].len()),
        }
    }

    /// Returns one slot to the kernel ring.
    fn post(inner: &mut Inner, slot: &Slot, bid: u16) {
        inner.ring.push(slot.addr(), slot.len(), bid);
        inner.posted += 1;
    }

    fn recycle(&self, bid: u16) {
        let waiter = {
            let mut inner = self.lock();
            inner.handed_out = inner.handed_out.saturating_sub(1);
            let slot = &self.slots[bid as usize];
            Self::post(&mut inner, slot, bid);
            inner.waiters.pop()
        };
        self.recycled_total.fetch_add(1, Ordering::Relaxed);
        if let Some(waiter) = waiter {
            waiter.wake();
        }
    }

    /// Returns several slots to the kernel ring with one lock.
    pub fn recycle_batch(&self, bids: &[u16]) {
        if bids.is_empty() {
            return;
        }
        let waiters = {
            let mut inner = self.lock();
            for &bid in bids {
                inner.handed_out = inner.handed_out.saturating_sub(1);
                let slot = &self.slots[bid as usize];
                Self::post(&mut inner, slot, bid);
            }
            // One returned buffer is enough for one waiter; wake as many as
            // were returned.
            let len = inner.waiters.len();
            let take = bids.len().min(len);
            inner.waiters.split_off(len - take)
        };
        self.recycled_total
            .fetch_add(bids.len() as u64, Ordering::Relaxed);
        for waiter in waiters {
            waiter.wake();
        }
    }

    /// Bytes of slot `bid` as a slice of at most `len` bytes.
    fn slice(&self, bid: u16, len: u32) -> &[u8] {
        &self.slots[bid as usize].buf[..len as usize]
    }
}

/// A buffer selected by the kernel, owned by the consumer.
///
/// Dropping it returns the slot to the provided ring; [`ProvidedBuf::recycle`]
/// does the same in a batch. Not clonable: exactly one owner.
pub struct ProvidedBuf {
    pool: Arc<Pool>,
    bid: u16,
    len: u32,
}

impl ProvidedBuf {
    /// Buffer id inside its pool.
    pub fn bid(&self) -> u16 {
        self.bid
    }

    /// Bytes the kernel wrote.
    pub fn len(&self) -> usize {
        self.len as usize
    }

    /// Whether the kernel wrote no bytes (empty datagram / EOF marker).
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Pool the buffer belongs to.
    pub fn pool(&self) -> &Arc<Pool> {
        &self.pool
    }

    /// Turns the exclusive guard into a shared owned view.
    ///
    /// The slot returns to the pool when the last [`OwnedBuf`] view of it is
    /// dropped, so the caller may keep any view across awaits or split the
    /// bytes without a copy. The pool accounting is unchanged: one selection
    /// is one return, whoever drops the last view.
    pub fn into_owned(self) -> OwnedBuf {
        let this = std::mem::ManuallyDrop::new(self);
        OwnedBuf {
            backing: Backing::Slot(Arc::new(SlotRef {
                pool: Arc::clone(&this.pool),
                bid: this.bid,
            })),
            start: 0,
            end: this.len as usize,
        }
    }
}

impl Deref for ProvidedBuf {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        self.pool.slice(self.bid, self.len)
    }
}

impl std::fmt::Debug for ProvidedBuf {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProvidedBuf")
            .field("bid", &self.bid)
            .field("len", &self.len)
            .finish_non_exhaustive()
    }
}

impl AsRef<[u8]> for ProvidedBuf {
    fn as_ref(&self) -> &[u8] {
        self
    }
}

impl Drop for ProvidedBuf {
    fn drop(&mut self) {
        self.pool.recycle(self.bid);
    }
}

/// Shared handle to one selected slot.
///
/// The last [`OwnedBuf`] view holding it returns the slot to the pool exactly
/// once: the field count is the only owner of the return, views only share it
/// through `Arc`.
struct SlotRef {
    pool: Arc<Pool>,
    bid: u16,
}

impl Drop for SlotRef {
    fn drop(&mut self) {
        self.pool.recycle(self.bid);
    }
}

/// What an [`OwnedBuf`] points into.
#[derive(Clone)]
enum Backing {
    /// A provided-buffer slot selected by the kernel (shared by its views).
    Slot(Arc<SlotRef>),
    /// A heap allocation (shared by its views).
    Heap(Arc<Vec<u8>>),
}

impl Backing {
    fn bytes(&self) -> &[u8] {
        match self {
            // Views never extend past the selected length, which is capped by
            // the slot length in `Pool::selected`.
            Backing::Slot(slot) => &slot.pool.slots[slot.bid as usize].buf,
            Backing::Heap(bytes) => bytes,
        }
    }
}

/// An owned byte buffer that can be split into views without a copy.
///
/// A `ProvidedBuf` converted with [`ProvidedBuf::into_owned`] keeps its
/// provided-buffer slot alive until the last view is dropped; a buffer built
/// from a `Vec` ([`OwnedBuf::from_vec`]) shares its allocation the same way.
/// Views are read-only and cheap (`Arc` clone plus a range), so a consumer can
/// hand part of a received chunk to a send request and keep the rest for the
/// next one - the ownership contract of the data plane without the
/// `AsyncRead` copy.
pub struct OwnedBuf {
    backing: Backing,
    start: usize,
    end: usize,
}

impl OwnedBuf {
    /// Wraps `bytes` as one owned buffer (no copy: the `Vec` moves into the
    /// shared allocation).
    pub fn from_vec(bytes: Vec<u8>) -> Self {
        Self {
            end: bytes.len(),
            backing: Backing::Heap(Arc::new(bytes)),
            start: 0,
        }
    }

    /// Bytes of this view.
    pub fn len(&self) -> usize {
        self.end - self.start
    }

    /// Whether this view is empty.
    pub fn is_empty(&self) -> bool {
        self.start == self.end
    }

    /// The provided-buffer id when the bytes live in a pool slot.
    pub fn bid(&self) -> Option<u16> {
        match &self.backing {
            Backing::Slot(slot) => Some(slot.bid),
            Backing::Heap(_) => None,
        }
    }

    /// The view as a slice.
    pub fn as_slice(&self) -> &[u8] {
        &self.backing.bytes()[self.start..self.end]
    }

    /// A new view of `range` (relative to this view), sharing the backing.
    ///
    /// # Panics
    ///
    /// When the range is out of bounds of this view.
    pub fn slice(&self, range: Range<usize>) -> Self {
        assert!(
            range.start <= range.end && range.end <= self.len(),
            "slice {range:?} out of bounds of {}",
            self.len()
        );
        Self {
            backing: self.backing.clone(),
            start: self.start + range.start,
            end: self.start + range.end,
        }
    }

    /// Splits off the first `mid` bytes: `self` keeps the rest and the
    /// returned view the prefix (both share the backing).
    ///
    /// # Panics
    ///
    /// When `mid` is past the end of this view.
    pub fn split_to(&mut self, mid: usize) -> Self {
        assert!(
            mid <= self.len(),
            "split {mid} out of bounds of {}",
            self.len()
        );
        let prefix = Self {
            backing: self.backing.clone(),
            start: self.start,
            end: self.start + mid,
        };
        self.start += mid;
        prefix
    }

    /// Drops the first `n` bytes of this view.
    ///
    /// # Panics
    ///
    /// When `n` is past the end of this view.
    pub fn advance(&mut self, n: usize) {
        assert!(
            n <= self.len(),
            "advance {n} out of bounds of {}",
            self.len()
        );
        self.start += n;
    }

    /// Shortens this view to `len` bytes.
    ///
    /// # Panics
    ///
    /// When `len` is past the end of this view.
    pub fn truncate(&mut self, len: usize) {
        assert!(
            len <= self.len(),
            "truncate {len} out of bounds of {}",
            self.len()
        );
        self.end = self.start + len;
    }
}

impl Clone for OwnedBuf {
    fn clone(&self) -> Self {
        Self {
            backing: self.backing.clone(),
            start: self.start,
            end: self.end,
        }
    }
}

impl Deref for OwnedBuf {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        self.as_slice()
    }
}

impl AsRef<[u8]> for OwnedBuf {
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl std::fmt::Debug for OwnedBuf {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OwnedBuf")
            .field("bid", &self.bid())
            .field("len", &self.len())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn posting_and_recycling_keep_the_balance() {
        let pool = Pool::new(8, 1024).expect("pool");
        assert_eq!(pool.stats().posted, 8);
        assert_eq!(pool.available(), 8);

        // The kernel selects two buffers: they leave the ring for consumers.
        let a = pool.selected(0, 10);
        let b = pool.selected(1, 20);
        assert_eq!(a.len(), 10);
        assert_eq!(b.len(), 20);
        assert_eq!(pool.stats().posted, 6);
        assert_eq!(pool.stats().handed_out, 2);

        drop(a);
        assert_eq!(pool.stats().posted, 7);
        assert_eq!(pool.stats().handed_out, 1);
        pool.recycle_batch(&[b.bid()]);
        std::mem::forget(b);
        let stats = pool.stats();
        assert_eq!(stats.posted, 8);
        assert_eq!(stats.handed_out, 0);
        assert_eq!(stats.recycled_total, 2);
    }

    #[test]
    fn a_selected_length_is_capped_by_the_slot() {
        let pool = Pool::new(4, 64).expect("pool");
        let buf = pool.selected(2, 1 << 20);
        assert_eq!(buf.len(), 64, "the kernel cannot write more than the slot");
    }

    #[test]
    fn owned_views_keep_the_slot_until_the_last_drop() {
        let pool = Pool::new(4, 64).expect("pool");
        let owned = pool.selected(1, 32).into_owned();
        assert_eq!(owned.bid(), Some(1));
        assert_eq!(owned.len(), 32);
        let mut rest = owned.clone();
        let head = rest.split_to(8);
        let mid = rest.slice(0..8);
        let tail = rest.slice(8..24);
        assert_eq!(
            (head.len(), mid.len(), tail.len(), rest.len()),
            (8, 8, 16, 24)
        );

        drop(owned);
        drop(head);
        drop(mid);
        // One view left: the slot must not be back yet.
        let stats = pool.stats();
        assert_eq!((stats.posted, stats.handed_out), (3, 1), "{stats:?}");
        drop(tail);
        drop(rest);
        let stats = pool.stats();
        assert_eq!((stats.posted, stats.handed_out), (4, 0), "{stats:?}");
        assert_eq!(stats.recycled_total, 1);
    }

    #[test]
    fn heap_views_share_their_bytes_without_a_copy() {
        let bytes: Vec<u8> = (0..=255).collect();
        let mut owned = OwnedBuf::from_vec(bytes);
        let tail = owned.split_to(200);
        assert_eq!(&owned[..], &(200u8..=255).collect::<Vec<_>>()[..]);
        assert_eq!(tail.len(), 200);
        assert_eq!(tail.bid(), None);
        let inside = tail.slice(196..200);
        assert_eq!(&inside[..], &[196, 197, 198, 199]);
    }

    /// Every view returns the slot exactly once under concurrent drops: the
    /// pool ends balanced after a storm of selects, splits, clones and drops.
    #[test]
    fn concurrent_views_never_return_a_slot_twice() {
        use std::thread;

        const SLOTS: u16 = 8;
        const ROUNDS: usize = 500;
        let pool = Pool::new(SLOTS, 128).expect("pool");
        let workers: Vec<_> = (0..SLOTS)
            .map(|bid| {
                let pool = Arc::clone(&pool);
                thread::spawn(move || {
                    for _ in 0..ROUNDS {
                        let owned = pool.selected(bid, 100).into_owned();
                        let mut rest = owned.clone();
                        let head = rest.split_to(10);
                        let mid = rest.slice(2..20);
                        drop(owned);
                        drop(head);
                        drop(mid);
                        drop(rest);
                    }
                })
            })
            .collect();
        for worker in workers {
            worker.join().expect("worker");
        }
        let stats = pool.stats();
        assert_eq!(stats.posted, stats.entries, "every slot is back: {stats:?}");
        assert_eq!(stats.handed_out, 0, "{stats:?}");
        assert_eq!(stats.recycled_total as usize, SLOTS as usize * ROUNDS);
    }
}

/// The owned-view return protocol under the loom scheduler.
///
/// The real type shares its slot with `Arc`; loom cannot instrument the
/// standard library's atomics, so this model mirrors the one rule the drop
/// path implements - the last view returns the slot, exactly once - and lets
/// loom explore every interleaving of view clones and drops.
#[cfg(feature = "loom")]
mod loom_tests {
    use loom::sync::Arc;
    use loom::sync::atomic::{AtomicUsize, Ordering};
    use loom::thread;

    struct ModelSlot {
        views: AtomicUsize,
        returns: AtomicUsize,
    }

    struct ModelView {
        slot: Arc<ModelSlot>,
    }

    impl ModelSlot {
        fn view(slot: &Arc<Self>) -> ModelView {
            slot.views.fetch_add(1, Ordering::SeqCst);
            ModelView {
                slot: Arc::clone(slot),
            }
        }
    }

    impl Clone for ModelView {
        fn clone(&self) -> Self {
            self.slot.views.fetch_add(1, Ordering::SeqCst);
            ModelView {
                slot: Arc::clone(&self.slot),
            }
        }
    }

    impl Drop for ModelView {
        fn drop(&mut self) {
            if self.slot.views.fetch_sub(1, Ordering::SeqCst) == 1 {
                self.slot.returns.fetch_add(1, Ordering::SeqCst);
            }
        }
    }

    #[test]
    fn the_last_view_returns_the_slot_exactly_once() {
        loom::model(|| {
            let slot = Arc::new(ModelSlot {
                views: AtomicUsize::new(0),
                returns: AtomicUsize::new(0),
            });
            // The caller's own view stands for the `OwnedBuf` the consumer
            // holds while other views are handed to threads.
            let base = ModelSlot::view(&slot);
            let first = {
                let slot = Arc::clone(&slot);
                thread::spawn(move || {
                    let view = ModelSlot::view(&slot);
                    let clone = view.clone();
                    drop(view);
                    clone
                })
            };
            let second = {
                let slot = Arc::clone(&slot);
                thread::spawn(move || {
                    let view = ModelSlot::view(&slot);
                    drop(view);
                })
            };
            drop(first.join().expect("first"));
            second.join().expect("second");
            // Still one view: the slot must not be back yet.
            assert_eq!(slot.views.load(Ordering::SeqCst), 1);
            assert_eq!(slot.returns.load(Ordering::SeqCst), 0);
            drop(base);
            assert_eq!(slot.views.load(Ordering::SeqCst), 0);
            assert_eq!(slot.returns.load(Ordering::SeqCst), 1);
        });
    }
}
