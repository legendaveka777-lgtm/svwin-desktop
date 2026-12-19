//! Packet buffers and the pool that recycles them.
//!
//! A [`PacketBuf`] wraps a `BytesMut` with a fixed layout: [`PacketPool::headroom`]
//! bytes in front for protocol headers, then up to [`PacketPool::mtu`] bytes of
//! payload. The underlying allocation is never resized after the buffer is
//! created: [`PacketBuf::resize`] only moves the payload boundary inside the
//! already-initialized capacity. When a `PacketBuf` is dropped it returns to its
//! pool, so callers never have to remember to give it back.
//!
//! The pool keeps free buffers in a `Mutex<Vec<BytesMut>>`. The critical
//! section is a single `pop`/`push`, the `Vec` is created with capacity
//! `max_buffers` so pushing never allocates, and the pool is touched once per
//! packet (not per byte). Design §2.5 picks `crossbeam::ArrayQueue`; we
//! deliberately use `Mutex<Vec>` instead to avoid the extra dependency, and the
//! short critical section makes the lock acceptable for the data plane.

use std::error::Error;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use bytes::{Bytes, BytesMut};

/// Error returned when a payload does not fit into a [`PacketBuf`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PayloadTooLarge {
    /// Requested payload length.
    pub len: usize,
    /// Maximum payload length of the buffer.
    pub mtu: usize,
}

impl fmt::Display for PayloadTooLarge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "payload of {} bytes exceeds MTU {}", self.len, self.mtu)
    }
}

impl Error for PayloadTooLarge {}

/// Counters maintained by a [`PacketPool`].
///
/// All counters are monotonic except [`PoolStats::in_use`], which tracks the
/// number of buffers currently checked out.
#[derive(Debug, Default)]
pub struct PoolStats {
    allocated: AtomicU64,
    reused: AtomicU64,
    in_use: AtomicU64,
}

impl PoolStats {
    /// Buffers allocated on the heap since the pool was created.
    pub fn allocated(&self) -> u64 {
        self.allocated.load(Ordering::Relaxed)
    }

    /// Acquisitions served from the free list instead of the heap.
    pub fn reused(&self) -> u64 {
        self.reused.load(Ordering::Relaxed)
    }

    /// Buffers currently checked out of the pool.
    pub fn in_use(&self) -> u64 {
        self.in_use.load(Ordering::Relaxed)
    }
}

struct PoolInner {
    free: Mutex<Vec<BytesMut>>,
    max_buffers: usize,
    mtu: usize,
    headroom: usize,
    stats: PoolStats,
}

/// A pool of fixed-size packet buffers.
///
/// Cloning the handle is cheap (`Arc`); every clone refers to the same pool.
#[derive(Clone)]
pub struct PacketPool {
    inner: Arc<PoolInner>,
}

impl fmt::Debug for PacketPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PacketPool")
            .field("max_buffers", &self.inner.max_buffers)
            .field("mtu", &self.inner.mtu)
            .field("headroom", &self.inner.headroom)
            .field("in_use", &self.inner.stats.in_use())
            .finish()
    }
}

impl PacketPool {
    /// Creates a pool that keeps at most `max_buffers` buffers, each with
    /// `headroom` bytes reserved in front of an `mtu`-byte payload area.
    ///
    /// Nothing is allocated up front; buffers are created on demand.
    pub fn new(max_buffers: usize, mtu: usize, headroom: usize) -> Self {
        Self {
            inner: Arc::new(PoolInner {
                free: Mutex::new(Vec::with_capacity(max_buffers)),
                max_buffers,
                mtu,
                headroom,
                stats: PoolStats::default(),
            }),
        }
    }

    /// Takes a buffer with a payload of `len` bytes.
    ///
    /// Returns `None` when `len` exceeds the MTU or when `max_buffers`
    /// buffers are already checked out.
    pub fn acquire(&self, len: usize) -> Option<PacketBuf> {
        if len > self.inner.mtu {
            return None;
        }

        // The free list and `in_use` are updated together under one lock, so
        // the `max_buffers` bound cannot be raced. Only the heap allocation
        // below happens outside of it.
        let pooled = {
            let mut free = self.lock_free();
            match free.pop() {
                Some(mem) => {
                    self.inner.stats.reused.fetch_add(1, Ordering::Relaxed);
                    self.inner.stats.in_use.fetch_add(1, Ordering::Relaxed);
                    Some(mem)
                }
                None => {
                    if !self.reserve_slot_locked() {
                        return None;
                    }
                    None
                }
            }
        };

        let mem = match pooled {
            Some(mem) => mem,
            None => {
                self.inner.stats.allocated.fetch_add(1, Ordering::Relaxed);
                self.alloc_buffer()
            }
        };

        Some(PacketBuf {
            mem,
            payload_len: len,
            pool: self.clone(),
            recycle: true,
        })
    }

    /// Counters of this pool.
    pub fn stats(&self) -> &PoolStats {
        &self.inner.stats
    }

    /// Maximum payload length of a buffer.
    pub fn mtu(&self) -> usize {
        self.inner.mtu
    }

    /// Bytes reserved in front of the payload.
    pub fn headroom(&self) -> usize {
        self.inner.headroom
    }

    /// Upper bound on checked-out buffers.
    pub fn max_buffers(&self) -> usize {
        self.inner.max_buffers
    }

    fn lock_free(&self) -> MutexGuard<'_, Vec<BytesMut>> {
        // A panic while holding the lock cannot leave the Vec in a broken
        // state (pop/push are atomic from the Vec's point of view), so a
        // poisoned lock is still safe to use.
        self.inner
            .free
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Reserves one in-flight slot.
    ///
    /// The caller must hold the free-list lock: together with [`Drop`] that
    /// makes the check and the increment one atomic step, so `in_use` can
    /// never exceed `max_buffers`.
    fn reserve_slot_locked(&self) -> bool {
        if self.inner.stats.in_use.load(Ordering::Relaxed) as usize >= self.inner.max_buffers {
            false
        } else {
            self.inner.stats.in_use.fetch_add(1, Ordering::Relaxed);
            true
        }
    }

    fn alloc_buffer(&self) -> BytesMut {
        let mut mem = BytesMut::with_capacity(self.inner.mtu + self.inner.headroom);
        // Invariant: pooled buffers always have `len == capacity`, with every
        // byte initialized. Reads and writes then never grow the allocation,
        // and `PacketBuf::resize` only moves `payload_len`.
        let capacity = mem.capacity();
        mem.resize(capacity, 0);
        mem
    }
}

/// A packet buffer borrowed from a [`PacketPool`].
///
/// Layout: `headroom` bytes (see [`PacketBuf::headroom`]), then the payload
/// (`payload_len` bytes), then unused tail space up to the MTU.
pub struct PacketBuf {
    mem: BytesMut,
    payload_len: usize,
    pool: PacketPool,
    recycle: bool,
}

impl fmt::Debug for PacketBuf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PacketBuf")
            .field("payload_len", &self.payload_len)
            .field("mtu", &self.pool.mtu())
            .field("headroom", &self.pool.headroom())
            .finish()
    }
}

impl PacketBuf {
    /// Header space in front of the payload.
    pub fn headroom(&self) -> &[u8] {
        let end = self.pool.headroom().min(self.mem.len());
        &self.mem[..end]
    }

    /// Mutable header space in front of the payload.
    pub fn headroom_mut(&mut self) -> &mut [u8] {
        let end = self.pool.headroom().min(self.mem.len());
        &mut self.mem[..end]
    }

    /// Current payload.
    pub fn payload(&self) -> &[u8] {
        &self.mem[self.payload_range()]
    }

    /// Mutable current payload.
    pub fn payload_mut(&mut self) -> &mut [u8] {
        let range = self.payload_range();
        &mut self.mem[range]
    }

    /// Unused payload space, capped by the MTU.
    pub fn tail_mut(&mut self) -> &mut [u8] {
        let start = self.pool.headroom() + self.payload_len;
        let end = self.pool.headroom() + self.pool.mtu();
        &mut self.mem[start..end]
    }

    /// Current payload length.
    pub fn payload_len(&self) -> usize {
        self.payload_len
    }

    /// Payload length that fits into this buffer.
    pub fn payload_capacity(&self) -> usize {
        self.pool.mtu()
    }

    /// Drops the payload, keeping the allocation.
    pub fn clear(&mut self) {
        self.payload_len = 0;
    }

    /// Changes the payload length without touching the allocation.
    ///
    /// # Errors
    ///
    /// Returns [`PayloadTooLarge`] when `new_len` exceeds the MTU.
    pub fn resize(&mut self, new_len: usize) -> Result<(), PayloadTooLarge> {
        if new_len > self.pool.mtu() {
            return Err(PayloadTooLarge {
                len: new_len,
                mtu: self.pool.mtu(),
            });
        }
        self.payload_len = new_len;
        Ok(())
    }

    /// Converts the payload into `Bytes` and detaches it from the pool.
    ///
    /// Intended for rare control paths (DNS, logging); the buffer is not
    /// recycled afterwards.
    pub fn freeze(mut self) -> Bytes {
        self.recycle = false;
        let mut mem = std::mem::take(&mut self.mem);
        let headroom = self.pool.headroom();
        if headroom < mem.len() {
            let _ = mem.split_to(headroom);
            mem.truncate(self.payload_len);
            mem.freeze()
        } else {
            Bytes::new()
        }
    }

    fn payload_range(&self) -> std::ops::Range<usize> {
        let start = self.pool.headroom();
        start..start + self.payload_len
    }
}

impl Drop for PacketBuf {
    fn drop(&mut self) {
        let mem = if self.recycle {
            Some(std::mem::take(&mut self.mem))
        } else {
            None
        };
        // Mirror of `acquire`: `in_use` and the free list change together
        // under one lock, otherwise a concurrent acquire could reserve a slot
        // based on a stale `in_use` value.
        let mut free = self.pool.lock_free();
        self.pool.inner.stats.in_use.fetch_sub(1, Ordering::Relaxed);
        if let Some(mem) = mem
            && free.len() < self.pool.inner.max_buffers
        {
            free.push(mem);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pool(max_buffers: usize) -> PacketPool {
        PacketPool::new(max_buffers, 1500, 64)
    }

    #[test]
    fn acquire_sets_payload_len_and_layout() {
        let pool = pool(4);
        let mut buf = pool.acquire(128).expect("in capacity");
        assert_eq!(buf.payload_len(), 128);
        assert_eq!(buf.payload().len(), 128);
        assert_eq!(buf.headroom().len(), 64);
        assert_eq!(buf.tail_mut().len(), 1500 - 128);
        assert_eq!(buf.payload_capacity(), 1500);
        assert_eq!(pool.stats().in_use(), 1);
    }

    #[test]
    fn acquire_rejects_payload_above_mtu() {
        let pool = pool(1);
        assert!(pool.acquire(1501).is_none());
        assert_eq!(pool.stats().in_use(), 0);
        assert_eq!(pool.stats().allocated(), 0);

        let mut max = pool.acquire(1500).expect("exactly MTU fits");
        assert_eq!(max.payload_len(), 1500);
        assert_eq!(max.tail_mut().len(), 0);
    }

    #[test]
    fn dropped_buffer_is_reused() {
        let pool = pool(4);
        let first = pool.acquire(64).expect("in capacity");
        let payload_ptr = first.payload().as_ptr();
        drop(first);

        assert_eq!(pool.stats().in_use(), 0);
        let second = pool.acquire(64).expect("in capacity");
        assert_eq!(second.payload().as_ptr(), payload_ptr);
        assert_eq!(pool.stats().allocated(), 1);
        assert_eq!(pool.stats().reused(), 1);
    }

    #[test]
    fn stats_track_allocated_reused_in_use() {
        let pool = pool(4);
        let a = pool.acquire(1).expect("in capacity");
        let b = pool.acquire(1).expect("in capacity");
        assert_eq!(pool.stats().in_use(), 2);
        assert_eq!(pool.stats().allocated(), 2);
        assert_eq!(pool.stats().reused(), 0);

        drop(a);
        assert_eq!(pool.stats().in_use(), 1);
        let c = pool.acquire(1).expect("in capacity");
        assert_eq!(pool.stats().reused(), 1);
        assert_eq!(pool.stats().allocated(), 2);

        drop(b);
        drop(c);
        assert_eq!(pool.stats().in_use(), 0);
    }

    #[test]
    fn drop_after_pool_handle_is_gone_does_not_panic() {
        let buf = {
            let pool = pool(2);
            pool.acquire(16).expect("in capacity")
        };
        drop(buf);
    }

    #[test]
    fn resize_preserves_capacity_layout() {
        let pool = pool(2);
        let mut buf = pool.acquire(0).expect("in capacity");
        let tail_start = buf.tail_mut().as_ptr();

        buf.resize(256).expect("fits");
        assert_eq!(buf.payload().len(), 256);
        assert_eq!(buf.headroom().len(), 64);
        assert_eq!(buf.tail_mut().len(), 1500 - 256);
        assert_eq!(buf.tail_mut().as_ptr(), tail_start.wrapping_add(256));

        buf.clear();
        assert_eq!(buf.payload().len(), 0);
        assert_eq!(buf.tail_mut().as_ptr(), tail_start);
        assert!(buf.resize(1501).is_err());
    }

    #[test]
    fn pool_exhaustion_and_recovery() {
        let pool = pool(2);
        let a = pool.acquire(1).expect("in capacity");
        let b = pool.acquire(1).expect("in capacity");
        assert!(pool.acquire(1).is_none());

        drop(a);
        let c = pool.acquire(1).expect("in capacity");
        assert_eq!(pool.stats().reused(), 1);
        assert_eq!(pool.stats().in_use(), 2);

        drop(b);
        assert_eq!(pool.stats().in_use(), 1);
        drop(c);
        assert_eq!(pool.stats().in_use(), 0);
    }

    #[test]
    fn concurrent_acquire_drop_keeps_max_bound_and_counters() {
        use std::sync::atomic::AtomicUsize;

        const MAX: usize = 2;
        const THREADS: usize = 8;
        const ITERS: usize = 2_000;

        let pool = PacketPool::new(MAX, 256, 32);
        let held = Arc::new(AtomicUsize::new(0));

        let workers: Vec<_> = (0..THREADS)
            .map(|_| {
                let pool = pool.clone();
                let held = Arc::clone(&held);
                std::thread::spawn(move || {
                    for _ in 0..ITERS {
                        let buf = loop {
                            if let Some(buf) = pool.acquire(64) {
                                break buf;
                            }
                            std::hint::spin_loop();
                        };
                        // `in_use` is exact at this point: the bounds check in
                        // acquire and this read are both against the counter.
                        assert!(pool.stats().in_use() <= MAX as u64);
                        let now = held.fetch_add(1, Ordering::SeqCst) + 1;
                        assert!(now <= MAX, "issued {now} buffers, max is {MAX}");
                        std::hint::spin_loop();
                        held.fetch_sub(1, Ordering::SeqCst);
                        drop(buf);
                    }
                })
            })
            .collect();

        for worker in workers {
            worker.join().expect("worker panicked");
        }

        assert_eq!(held.load(Ordering::SeqCst), 0);
        assert_eq!(pool.stats().in_use(), 0);
        assert_eq!(
            pool.stats().allocated() + pool.stats().reused(),
            (THREADS * ITERS) as u64
        );
    }

    #[test]
    fn freeze_returns_payload_and_consumes_buffer() {
        let pool = pool(2);
        let mut buf = pool.acquire(4).expect("in capacity");
        buf.payload_mut().copy_from_slice(b"ping");

        let frozen = buf.freeze();
        assert_eq!(&frozen[..], b"ping");
        assert_eq!(pool.stats().in_use(), 0);

        let _next = pool.acquire(1).expect("in capacity");
        assert_eq!(pool.stats().allocated(), 2);
        assert_eq!(pool.stats().reused(), 0);
    }

    #[test]
    fn headroom_and_payload_are_disjoint() {
        let pool = pool(1);
        let mut buf = pool.acquire(8).expect("in capacity");
        buf.headroom_mut().fill(0xAA);
        buf.payload_mut().fill(0xBB);

        assert!(buf.headroom().iter().all(|&b| b == 0xAA));
        assert!(buf.payload().iter().all(|&b| b == 0xBB));
    }
}
