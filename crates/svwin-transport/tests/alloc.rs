//! Checks the data-plane hot path is allocation-free.
//!
//! A counting global allocator observes every allocation in this test binary;
//! after the pool is warmed up, acquiring, resizing and dropping buffers must
//! not allocate.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use svwin_transport::buffer::{PacketBuf, PacketPool};

struct CountingAllocator;

static ALLOCATIONS: AtomicUsize = AtomicUsize::new(0);
static MEASURING: AtomicBool = AtomicBool::new(false);

fn note_allocation() {
    if MEASURING.load(Ordering::Relaxed) {
        ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
    }
}

// SAFETY: every method forwards to `System`, which upholds the `GlobalAlloc`
// contract; the counter is a side effect that does not touch the allocation.
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        note_allocation();
        // SAFETY: forwarded from the caller.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: forwarded from the caller.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        note_allocation();
        // SAFETY: forwarded from the caller.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        note_allocation();
        // SAFETY: forwarded from the caller.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL: CountingAllocator = CountingAllocator;

#[test]
fn acquire_and_drop_do_not_allocate_after_warmup() {
    let pool = PacketPool::new(8, 1500, 64);

    // Warm-up: hold the whole batch at once, then return it, so the free
    // list really contains `max_buffers` buffers before measurement starts.
    let warm: [PacketBuf; 8] =
        std::array::from_fn(|_| pool.acquire(128).expect("pool has capacity"));
    drop(warm);

    MEASURING.store(true, Ordering::SeqCst);
    for _ in 0..10_000 {
        let mut batch: [PacketBuf; 8] =
            std::array::from_fn(|_| pool.acquire(128).expect("pool is warm"));
        for buf in &mut batch {
            buf.resize(64).expect("fits into MTU");
        }
        drop(batch);
    }
    MEASURING.store(false, Ordering::SeqCst);

    assert_eq!(ALLOCATIONS.load(Ordering::SeqCst), 0);
}
