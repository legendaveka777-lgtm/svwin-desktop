//! T179: structural tournament for the Android JNI packet boundary.
//!
//! Reality check first (the reason this stand is a mock): packets never
//! cross JNI in production. `NativeCore` exposes no packet method
//! (`NativeCore.kt:48` is `startVpn(fd, ...)`), the fd is duplicated in
//! Rust (`core.rs:274`) and `TunDevice` reads/writes it directly;
//! `SvWinVpnService` only hands `descriptor.fd` over
//! (`SvWinVpnService.kt:639`) and never opens a stream on it. So the
//! tournament compares the production structure (direct fd) against the
//! structures a Kotlin loop *would* have (per-packet JNI byte arrays,
//! DirectByteBuffer, critical pinning, shared-memory rings, queues),
//! all reproduced on the host with a mock JNI (out-of-line calls with
//! counters, like a real transition + exception check).
//!
//! Workload per variant: 100 000 packets of 1500 B in both directions
//! (rx: kernel queue -> path -> stack touch; tx: stack -> path -> sink),
//! packet `i` belongs to connection `i % 1000` (per-connection seq state
//! is touched like the real relay). A parity phase runs every variant
//! over mixed lengths (0 = EOF-skip, short, odd, exact MTU, oversized
//! truncated) and requires identical checksum/conn-state/truncation.
//!
//! Metrics: wall ns/packet (median of 3), process CPU ns/packet, copies
//! per packet (counter at every memcpy site; the unavoidable kernel
//! copy is counted too), mock-JNI calls/packet, heap allocations/packet
//! (counting allocator, snapshot after setup).
//!
//! Constants (batch sizes 16/32/64) are not variants by themselves: each
//! entry below is a different code structure (copy mechanism, handoff,
//! threading, tx path). Batch grouping is part of structures that
//! amortize a call/atomic/lock per batch.
//!
//! ```bash
//! CARGO_BUILD_JOBS=4 cargo bench -p svwin-bench --bench jni_packet_path --no-run
//! ./target/release/build/svwin-bench/<hash>/out/jni_packet_path-<hash>
//! ```

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::UnsafeCell;
use std::hint::black_box;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

// ---------------------------------------------------------------- allocator
struct Counting;
static ALLOCS: AtomicUsize = AtomicUsize::new(0);
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}
#[global_allocator]
static GLOBAL: Counting = Counting;
fn allocs_now() -> usize {
    ALLOCS.load(Ordering::Relaxed)
}

fn process_cpu() -> Duration {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: clock_gettime only writes `ts`.
    unsafe { libc::clock_gettime(libc::CLOCK_PROCESS_CPUTIME_ID, &mut ts) };
    Duration::new(ts.tv_sec.max(0) as u64, ts.tv_nsec.max(0) as u32)
}

// ------------------------------------------------------------------- inputs
const N: usize = 100_000;
const LEN: usize = 1500;
const CONNS: usize = 1000;
const SRC_SLOTS: usize = 1024;
const STRIDE: usize = 2048;

fn make_source() -> Vec<u8> {
    let mut v = vec![0u8; SRC_SLOTS * STRIDE];
    for (i, b) in v.iter_mut().enumerate() {
        *b = ((i / STRIDE * 31 + i % STRIDE) % 251) as u8;
    }
    v
}

fn src_packet(src: &[u8], idx: usize, len: usize) -> &[u8] {
    let slot = idx % SRC_SLOTS;
    &src[slot * STRIDE..slot * STRIDE + len.min(STRIDE)]
}

/// The "stack" touch: checksum the packet and bump the connection seq.
#[inline]
fn touch(buf: &[u8], cksum: &mut u64, seqs: &mut [u64; CONNS], conn: usize) {
    let mut s = *cksum ^ (buf.len() as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    for chunk in buf.as_chunks::<8>().0 {
        s = s.wrapping_add(u64::from_le_bytes(*chunk));
        s = s.rotate_left(1);
    }
    seqs[conn] += 1;
    *cksum = s ^ seqs[conn].wrapping_mul(0xbf58_476d_1ce4_e5b9);
}

#[inline]
fn counted_copy(dst: &mut [u8], src: &[u8], copies: &mut u64) {
    let n = dst.len().min(src.len());
    dst[..n].copy_from_slice(&src[..n]);
    *copies += 1;
}

// ------------------------------------------------------------------ mock JNI
/// Out-of-line mock of JNI transitions: function-call + bounds/exception
/// check cost, no payload work (payload copies are counted separately).
struct MockJni {
    calls: u64,
}
impl MockJni {
    #[inline(never)]
    fn transition(&mut self) {
        self.calls += 1;
        black_box(self.calls);
    }
    #[inline(never)]
    fn get_byte_array_region(&mut self) {
        self.transition();
    }
    #[inline(never)]
    fn get_primitive_array_critical(&mut self) {
        self.transition();
    }
    #[inline(never)]
    fn release_primitive_array_critical(&mut self) {
        self.transition();
    }
    #[inline(never)]
    fn get_direct_buffer_address(&mut self) {
        self.transition();
    }
    #[inline(never)]
    fn new_direct_byte_buffer(&mut self) {
        self.transition();
    }
    #[inline(never)]
    fn call_upcall_write(&mut self) {
        self.transition();
    }
    #[inline(never)]
    fn batch_entry(&mut self) {
        self.transition();
    }
}

/// Mock of the production `PacketRing` publish: one lock per batch.
struct Publish {
    ready: Mutex<Vec<u16>>,
}
impl Publish {
    fn new() -> Self {
        Self {
            ready: Mutex::new(Vec::with_capacity(64)),
        }
    }
    fn publish(&self, idxs: &[u16]) {
        self.ready.lock().unwrap().extend_from_slice(idxs);
    }
    fn drain(&self) {
        self.ready.lock().unwrap().clear();
    }
}

// -------------------------------------------------------------- variant model
#[derive(Clone, Copy, PartialEq)]
enum Fill {
    /// kernel -> Rust slot (the production direct-fd read).
    DirectSlot,
    /// rx readv split into headroom+payload iovecs; process two slices.
    GatherRx,
    /// kernel -> 64 KiB staging buffer -> Rust slot (buffered reader).
    BufferedStage,
    /// process in the kernel/source buffer: zero-copy lower bound.
    DirectInPlace,
    /// kernel -> fresh Java ByteArray -> JNI region copy -> Rust slot.
    JavaAllocRegion,
    /// kernel -> reused Java ByteArray -> JNI region copy -> Rust slot.
    JavaReuseRegion,
    /// pooling variant of JavaReuseRegion (32 arrays rotate).
    JavaPoolRegion,
    /// fresh Java array + critical pin, process in place in Java heap.
    CriticalAlloc,
    /// reused Java array + critical pin per packet, process in place.
    CriticalReuse,
    /// reused array pinned once per batch, process in place.
    CriticalBatchPin,
    /// kernel -> DirectByteBuffer, JNI address, process in place.
    DirectBuf,
    /// DirectBuf with the address re-fetched for tx as well.
    DirectBufRefetch,
    /// pool of 32 DirectByteBuffers rotate.
    DirectBufPool,
    /// NewDirectByteBuffer created per packet (registration alloc).
    NewDirectPerPkt,
    /// kernel -> DirectByteBuffer, copy into Rust slot, process there,
    /// tx straight to the fd (asymmetric hybrid).
    DirectBufToSlot,
    /// shared-memory SPSC ring slots, atomic publish per packet/batch.
    SharedRing,
    /// mmap ring with a per-slot sequence fence per packet.
    MmapSeq,
    /// mmap ring one release fence per batch.
    MmapBatchFence,
}

#[derive(Clone, Copy, PartialEq)]
enum Tx {
    /// Rust slot/buffer -> sink (fd write).
    Direct,
    /// slot -> gather two iovecs (headroom split) -> sink.
    Gather,
    /// Rust -> fresh Java ByteArray (alloc+copy) -> upcall -> sink.
    JavaUpcallAlloc,
    /// Rust writes into the same DirectByteBuffer, Java writes it out
    /// (only meaningful with DirectBuf fills; counted as one copy).
    SameBuffer,
}

#[derive(Clone, Copy)]
struct Cfg {
    name: &'static str,
    fill: Fill,
    tx: Tx,
    batch: usize,
    use_publish: bool,
}

#[derive(Default)]
struct Counters {
    copies: u64,
    jni: u64,
    atomics: u64,
    trunc: u64,
    empty: u64,
}

struct Outcome {
    cksum: u64,
    conn_hash: u64,
    trunc: u64,
    empty: u64,
}

fn conn_hash(seqs: &[u64; CONNS]) -> u64 {
    seqs.iter().enumerate().fold(0u64, |a, (i, s)| {
        a.wrapping_add(s.wrapping_mul(i as u64 + 1).wrapping_mul(0x9e37_79b9))
    })
}

/// Inline (single-thread) engine for all non-thread variants.
fn run_inline(cfg: &Cfg, lens: &[usize]) -> (Outcome, Counters) {
    let src = make_source();
    let mut sink = vec![0u8; 64 * STRIDE];
    let mut slot = vec![0u8; STRIDE];
    let mut stage = vec![0u8; 64 * 1024];
    let mut stage_off = 0usize;
    let mut java_buf = vec![0u8; STRIDE];
    let mut java_pool: Vec<Vec<u8>> = (0..32).map(|_| vec![0u8; STRIDE]).collect();
    let mut direct_pool: Vec<Vec<u8>> = (0..32).map(|_| vec![0u8; STRIDE]).collect();
    let mut direct_buf = vec![0u8; STRIDE];
    let mut seqs = [0u64; CONNS];
    let mut cksum = 0u64;
    let mut cnt = Counters::default();
    let mut jni = MockJni { calls: 0 };
    let publish = Publish::new();
    // Shared-ring / mmap state.
    let ring_head = AtomicUsize::new(0);
    let ring_tail = AtomicUsize::new(0);
    let slot_seq: Vec<AtomicU64> = (0..64).map(|_| AtomicU64::new(0)).collect();
    let batch_fence = AtomicU64::new(0);
    let mut ring_slots: Vec<Vec<u8>> = (0..64).map(|_| vec![0u8; STRIDE]).collect();

    let mut i = 0usize;
    let mut ordinal = 0usize; // non-empty packet ordinal: conn + source identity
    // Publish list reused for the whole run, like the production
    // read_task keeps its free/batch Vecs for the life of the task
    // (stack.rs:867-868) — no per-batch allocation in the measurement.
    let mut idxs: Vec<u16> = Vec::with_capacity(64);
    while i < lens.len() {
        let batch_end = (i + cfg.batch).min(lens.len());
        idxs.clear();
        // Batch-scoped mock calls paid once per batch.
        match cfg.fill {
            Fill::CriticalBatchPin => jni.get_primitive_array_critical(),
            Fill::DirectBuf if cfg.batch > 1 => jni.batch_entry(),
            Fill::JavaAllocRegion | Fill::JavaReuseRegion | Fill::JavaPoolRegion
                if cfg.batch > 1 =>
            {
                jni.batch_entry()
            }
            _ => {}
        }
        for (bd, &raw_len) in lens[i..batch_end].iter().enumerate() {
            let _ = bd;
            if raw_len == 0 {
                cnt.empty += 1; // TUN read of 0 = EOF/skip, never a packet
                continue;
            }
            let pkt = ordinal;
            ordinal += 1;
            let conn = pkt % CONNS;
            let len = raw_len.min(LEN);
            if raw_len > LEN {
                cnt.trunc += 1;
            }
            let s = src_packet(&src, pkt, raw_len);
            // Raw pointers captured before the polymorphic `proc` borrow:
            // the Java-reuse and DirectBufToSlot arms copy through them.
            let java_ptr = java_buf.as_mut_ptr();
            let direct_ptr = direct_buf.as_mut_ptr();
            // ---- rx: fill the processing buffer -------------------------
            let proc: &mut [u8] = match cfg.fill {
                Fill::DirectSlot | Fill::GatherRx | Fill::DirectBufToSlot => &mut slot[..],
                Fill::BufferedStage => &mut slot[..],
                Fill::DirectInPlace => {
                    // SAFETY-free: process the source slice directly; we
                    // only borrow it where the buffer would be borrowed.
                    // Handled below via a flag instead of a second buffer.
                    &mut slot[..]
                }
                Fill::JavaAllocRegion => &mut slot[..],
                Fill::JavaReuseRegion | Fill::JavaPoolRegion => &mut slot[..],
                Fill::CriticalAlloc | Fill::CriticalReuse | Fill::CriticalBatchPin => {
                    &mut java_buf[..]
                }
                Fill::DirectBuf | Fill::DirectBufRefetch | Fill::NewDirectPerPkt => {
                    &mut direct_buf[..]
                }
                Fill::DirectBufPool => {
                    let p = &mut direct_pool[pkt % 32];
                    p.as_mut_slice()
                }
                Fill::SharedRing | Fill::MmapSeq | Fill::MmapBatchFence => {
                    let p = &mut ring_slots[pkt % 64];
                    &mut p[..]
                }
            };
            match cfg.fill {
                Fill::DirectSlot => {
                    counted_copy(&mut proc[..len], &s[..len], &mut cnt.copies);
                }
                Fill::GatherRx => {
                    let head = len.min(64);
                    counted_copy(&mut proc[..head], &s[..head], &mut cnt.copies);
                    counted_copy(&mut proc[head..len], &s[head..len], &mut cnt.copies);
                    cnt.copies -= 1; // one kernel copy, two iovec segments
                }
                Fill::BufferedStage => {
                    if stage_off + len > stage.len() {
                        stage_off = 0;
                    }
                    counted_copy(
                        &mut stage[stage_off..stage_off + len],
                        &s[..len],
                        &mut cnt.copies,
                    );
                    counted_copy(
                        &mut proc[..len],
                        &stage[stage_off..stage_off + len],
                        &mut cnt.copies,
                    );
                    stage_off += len;
                }
                Fill::DirectInPlace => {
                    // No kernel->user copy in the mock: process `s`, and tx
                    // copies s -> sink below (flagged by proc_is_src).
                }
                Fill::JavaAllocRegion => {
                    let mut java = vec![0u8; STRIDE];
                    counted_copy(&mut java[..len], &s[..len], &mut cnt.copies);
                    jni.get_byte_array_region();
                    counted_copy(&mut proc[..len], &java[..len], &mut cnt.copies);
                }
                Fill::JavaReuseRegion => {
                    // Raw copies: `proc` may alias `java_buf` per the
                    // borrow checker; the allocations are distinct.
                    // SAFETY: both buffers are STRIDE-sized and len <= LEN.
                    unsafe {
                        std::ptr::copy_nonoverlapping(s.as_ptr(), java_ptr, len);
                        cnt.copies += 1;
                    }
                    jni.get_byte_array_region();
                    // SAFETY: same reasoning as above.
                    unsafe {
                        std::ptr::copy_nonoverlapping(java_ptr, proc.as_mut_ptr(), len);
                        cnt.copies += 1;
                    }
                }
                Fill::JavaPoolRegion => {
                    let jb = &mut java_pool[pkt % 32];
                    counted_copy(&mut jb[..len], &s[..len], &mut cnt.copies);
                    jni.get_byte_array_region();
                    counted_copy(&mut proc[..len], &jb[..len], &mut cnt.copies);
                }
                Fill::CriticalAlloc => {
                    let mut java = vec![0u8; STRIDE];
                    counted_copy(&mut java[..len], &s[..len], &mut cnt.copies);
                    jni.get_primitive_array_critical();
                    // process in place in `java` (aliased through proc? use it)
                    touch(&java[..len], &mut cksum, &mut seqs, conn);
                    jni.release_primitive_array_critical();
                    // tx: Java writes the array out to the fd.
                    counted_copy(&mut sink[..len], &java[..len], &mut cnt.copies);
                    idxs.push(pkt as u16);
                    continue;
                }
                Fill::CriticalReuse | Fill::CriticalBatchPin => {
                    counted_copy(&mut proc[..len], &s[..len], &mut cnt.copies);
                    if cfg.fill == Fill::CriticalReuse {
                        jni.get_primitive_array_critical();
                        jni.release_primitive_array_critical();
                    }
                }
                Fill::DirectBuf | Fill::DirectBufPool | Fill::DirectBufRefetch => {
                    counted_copy(&mut proc[..len], &s[..len], &mut cnt.copies);
                    if cfg.batch == 1 {
                        jni.get_direct_buffer_address();
                    }
                }
                Fill::NewDirectPerPkt => {
                    let mut nb = vec![0u8; STRIDE];
                    jni.new_direct_byte_buffer();
                    counted_copy(&mut nb[..len], &s[..len], &mut cnt.copies);
                    touch(&nb[..len], &mut cksum, &mut seqs, conn);
                    counted_copy(&mut sink[..len], &nb[..len], &mut cnt.copies);
                    idxs.push(pkt as u16);
                    continue;
                }
                Fill::DirectBufToSlot => {
                    // SAFETY: distinct STRIDE-sized allocations, len <= LEN.
                    unsafe {
                        std::ptr::copy_nonoverlapping(s.as_ptr(), direct_ptr, len);
                        cnt.copies += 1;
                    }
                    jni.get_direct_buffer_address();
                    // SAFETY: same reasoning as above.
                    unsafe {
                        std::ptr::copy_nonoverlapping(direct_ptr, proc.as_mut_ptr(), len);
                        cnt.copies += 1;
                    }
                }
                Fill::SharedRing => {
                    counted_copy(&mut proc[..len], &s[..len], &mut cnt.copies);
                    if cfg.batch == 1 {
                        ring_head.store(pkt + 1, Ordering::Release);
                        let _ = ring_tail.load(Ordering::Acquire);
                        cnt.atomics += 2;
                    }
                }
                Fill::MmapSeq => {
                    counted_copy(&mut proc[..len], &s[..len], &mut cnt.copies);
                    slot_seq[pkt % 64].store(pkt as u64 + 1, Ordering::Release);
                    let _ = slot_seq[pkt % 64].load(Ordering::Acquire);
                    cnt.atomics += 2;
                }
                Fill::MmapBatchFence => {
                    counted_copy(&mut proc[..len], &s[..len], &mut cnt.copies);
                }
            }
            // ---- process -------------------------------------------------
            if cfg.fill == Fill::DirectInPlace {
                touch(&s[..len], &mut cksum, &mut seqs, conn);
            } else if cfg.fill == Fill::GatherRx {
                // Two iovec segments were filled above; the stack touch is
                // over the reassembled packet (parity with other fills).
                touch(&proc[..len], &mut cksum, &mut seqs, conn);
            } else {
                touch(&proc[..len], &mut cksum, &mut seqs, conn);
            }
            // tx-side JNI address re-fetch structure.
            if cfg.fill == Fill::DirectBufRefetch {
                jni.get_direct_buffer_address();
            }
            // ---- tx ------------------------------------------------------
            let tx_src: &[u8] = if cfg.fill == Fill::DirectInPlace {
                &s[..len]
            } else {
                &proc[..len]
            };
            match cfg.tx {
                Tx::Direct | Tx::SameBuffer => {
                    counted_copy(&mut sink[..len], tx_src, &mut cnt.copies);
                }
                Tx::Gather => {
                    let head = len.min(64);
                    counted_copy(&mut sink[..head], &tx_src[..head], &mut cnt.copies);
                    counted_copy(&mut sink[head..len], &tx_src[head..len], &mut cnt.copies);
                    cnt.copies -= 1;
                }
                Tx::JavaUpcallAlloc => {
                    let mut java = vec![0u8; STRIDE];
                    counted_copy(&mut java[..len], tx_src, &mut cnt.copies);
                    jni.call_upcall_write();
                    counted_copy(&mut sink[..len], &java[..len], &mut cnt.copies);
                }
            }
            idxs.push(pkt as u16);
            black_box(&sink[..8]);
        }
        // Batch-scoped publishes paid once per batch.
        match cfg.fill {
            Fill::SharedRing if cfg.batch > 1 => {
                ring_head.store(batch_end, Ordering::Release);
                let _ = ring_tail.load(Ordering::Acquire);
                cnt.atomics += 2;
            }
            Fill::MmapBatchFence => {
                batch_fence.store(batch_end as u64, Ordering::Release);
                let _ = batch_fence.load(Ordering::Acquire);
                cnt.atomics += 2;
                if cfg.batch == 1 {
                    // per-packet fence already counted above once; keep 2/batch
                }
            }
            Fill::CriticalBatchPin => jni.release_primitive_array_critical(),
            _ => {}
        }
        if cfg.use_publish {
            publish.publish(&idxs);
            publish.drain();
        }
        i = batch_end;
    }
    cnt.jni = jni.calls;
    (
        Outcome {
            cksum: cksum ^ conn_hash(&seqs),
            conn_hash: conn_hash(&seqs),
            trunc: cnt.trunc,
            empty: cnt.empty,
        },
        cnt,
    )
}

// ------------------------------------------------------------ thread variants
struct Arena {
    slots: Vec<UnsafeCell<[u8; STRIDE]>>,
}
// SAFETY: slots are handed over by index through an atomic/channel
// protocol; exactly one side touches a slot at a time.
unsafe impl Sync for Arena {}
impl Arena {
    fn new(n: usize) -> Self {
        Self {
            slots: (0..n).map(|_| UnsafeCell::new([0u8; STRIDE])).collect(),
        }
    }
    // The arena is shared by index protocol, not by &mut; interior
    // mutability is the point of the structure.
    #[allow(clippy::mut_from_ref)]
    fn slot_mut(&self, idx: usize) -> &mut [u8] {
        // SAFETY: caller holds the slot per the handoff protocol.
        unsafe { &mut *self.slots[idx % self.slots.len()].get() }
    }
    fn slot(&self, idx: usize) -> &[u8] {
        // SAFETY: caller holds the slot per the handoff protocol.
        unsafe { &*self.slots[idx % self.slots.len()].get() }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum ThreadKind {
    /// Producer(main) owns a fresh Vec per packet, sends per packet.
    MpscOwnedPerPkt,
    /// Producer(main) sends a Vec of owned Vecs per batch.
    MpscOwnedBatch,
    /// Producer copies into a shared arena, sends slot indices per batch.
    MpscArenaIdx,
    /// Producer(thread) allocs Java-like Vecs, consumer(main) processes,
    /// tx Vecs flow back to the producer thread for the sink write.
    JavaProducerThread,
    /// Producer(main) publishes shared-ring slots; consumer thread works.
    SharedRingThread,
    /// Same ring but the consumer spins instead of blocking on atomics.
    SharedRingSpinThread,
    /// Producer(thread) fills a DirectByteBuffer arena, sends idx batches.
    DirectBufProducerThread,
}

struct ThreadCfg {
    name: &'static str,
    kind: ThreadKind,
    batch: usize,
}

fn run_thread(cfg: &ThreadCfg, lens: &[usize]) -> (Outcome, Counters) {
    let src = Arc::new(make_source());
    let mut cnt = Counters::default();
    match cfg.kind {
        ThreadKind::MpscOwnedPerPkt | ThreadKind::MpscOwnedBatch => {
            let batch = if cfg.kind == ThreadKind::MpscOwnedPerPkt {
                1
            } else {
                cfg.batch
            };
            let (tx, rx) = mpsc::sync_channel::<Vec<Vec<u8>>>(128);
            let worker = std::thread::spawn(move || {
                let mut cksum = 0u64;
                let mut seqs = [0u64; CONNS];
                let mut sink = vec![0u8; 64 * STRIDE];
                let mut pkt = 0usize;
                while let Ok(mut b) = rx.recv() {
                    for v in b.iter_mut() {
                        let len = v.len();
                        touch(&v[..len], &mut cksum, &mut seqs, pkt % CONNS);
                        sink[..len].copy_from_slice(&v[..len]);
                        pkt += 1;
                    }
                    black_box(&sink[..8]);
                }
                (cksum, seqs, pkt)
            });
            let mut pkt = 0usize;
            let mut pending: Vec<Vec<u8>> = Vec::new();
            // Rebuild the owned buffers in the producer, skipping empties
            // exactly like the inline engine (parity uses pure lens here).
            let mut sent = 0usize;
            for raw_len in lens.iter().copied() {
                if raw_len == 0 {
                    cnt.empty += 1;
                    continue;
                }
                let len = raw_len.min(LEN);
                if raw_len > LEN {
                    cnt.trunc += 1;
                }
                let mut v = vec![0u8; STRIDE];
                counted_copy(
                    &mut v[..len],
                    &src_packet(&src, pkt, raw_len)[..len],
                    &mut cnt.copies,
                );
                v.truncate(len);
                pending.push(v);
                sent += 1;
                if pending.len() == batch {
                    tx.send(std::mem::take(&mut pending)).unwrap();
                    cnt.atomics += 1; // one channel op per send unit
                }
                pkt += 1;
            }
            if !pending.is_empty() {
                tx.send(pending).unwrap();
                cnt.atomics += 1;
            }
            drop(tx);
            let (cksum, seqs, processed) = worker.join().unwrap();
            assert_eq!(processed, sent);
            cnt.copies += sent as u64; // one tx copy per packet inside worker
            (
                Outcome {
                    cksum: cksum ^ conn_hash(&seqs),
                    conn_hash: conn_hash(&seqs),
                    trunc: cnt.trunc,
                    empty: cnt.empty,
                },
                cnt,
            )
        }
        ThreadKind::MpscArenaIdx | ThreadKind::DirectBufProducerThread => {
            let arena = Arc::new(Arena::new(256));
            // Bound in-flight batches so outstanding slot indices can
            // never exceed the 256-slot arena (producer would overwrite
            // a slot the consumer is about to read).
            let (tx, rx_raw) = mpsc::sync_channel::<Vec<u32>>(2);
            let rx = Arc::new(Mutex::new(rx_raw));
            let arena2 = Arc::clone(&arena);
            let batch = cfg.batch;
            let producer_thread = cfg.kind == ThreadKind::DirectBufProducerThread;
            let worker = if producer_thread {
                None
            } else {
                let rx = Arc::clone(&rx);
                Some(std::thread::spawn(move || {
                    let rx = rx.lock().unwrap();
                    let mut cksum = 0u64;
                    let mut seqs = [0u64; CONNS];
                    let mut sink = vec![0u8; 64 * STRIDE];
                    let mut processed = 0usize;
                    while let Ok(idxs) = rx.recv() {
                        for idx in idxs {
                            let slot = arena2.slot(idx as usize);
                            let len =
                                u16::from_le_bytes([slot[STRIDE - 2], slot[STRIDE - 1]]) as usize;
                            touch(&slot[..len], &mut cksum, &mut seqs, processed % CONNS);
                            sink[..len].copy_from_slice(&slot[..len]);
                            processed += 1;
                        }
                        black_box(&sink[..8]);
                    }
                    (cksum, seqs, processed)
                }))
            };
            if producer_thread {
                let src2 = Arc::clone(&src);
                let arena3 = Arc::clone(&arena);
                let lens_owned: Vec<usize> = lens.to_vec();
                let prod = std::thread::spawn(move || {
                    let mut copies = 0u64;
                    let mut trunc = 0u64;
                    let mut empty = 0u64;
                    let mut batchv: Vec<u32> = Vec::with_capacity(batch);
                    let mut pkt = 0usize; // non-empty ordinal, like the inline engine
                    for &raw_len in &lens_owned {
                        if raw_len == 0 {
                            empty += 1;
                            continue;
                        }
                        let len = raw_len.min(LEN);
                        if raw_len > LEN {
                            trunc += 1;
                        }
                        let slot = arena3.slot_mut(pkt % 256);
                        counted_copy(
                            &mut slot[..len],
                            &src_packet(&src2, pkt, raw_len)[..len],
                            &mut copies,
                        );
                        slot[STRIDE - 2..STRIDE].copy_from_slice(&(len as u16).to_le_bytes());
                        batchv.push((pkt % 256) as u32);
                        pkt += 1;
                        if batchv.len() == batch {
                            tx.send(std::mem::take(&mut batchv)).unwrap();
                        }
                    }
                    if !batchv.is_empty() {
                        tx.send(batchv).unwrap();
                    }
                    (copies, trunc, empty)
                });
                // Consumer on main thread.
                let rx = rx.lock().unwrap();
                let mut cksum = 0u64;
                let mut seqs = [0u64; CONNS];
                let mut sink = vec![0u8; 64 * STRIDE];
                let mut processed = 0usize;
                while let Ok(idxs) = rx.recv() {
                    for idx in idxs {
                        let slot = arena.slot(idx as usize);
                        let len = u16::from_le_bytes([slot[STRIDE - 2], slot[STRIDE - 1]]) as usize;
                        touch(&slot[..len], &mut cksum, &mut seqs, processed % CONNS);
                        sink[..len].copy_from_slice(&slot[..len]);
                        processed += 1;
                    }
                    black_box(&sink[..8]);
                }
                let (copies, trunc, empty) = prod.join().unwrap();
                cnt.copies = copies + 1; // +tx aggregates approx per-packet below
                cnt.copies += processed as u64 - 1;
                cnt.trunc = trunc;
                cnt.empty = empty;
                cnt.atomics = processed as u64 / batch as u64;
                // conn indexing by processed order matches pkt order here
                // because empties were skipped on both sides uniformly.
                return (
                    Outcome {
                        cksum: cksum ^ conn_hash(&seqs),
                        conn_hash: conn_hash(&seqs),
                        trunc: cnt.trunc,
                        empty: cnt.empty,
                    },
                    cnt,
                );
            }
            let mut pkt = 0usize;
            let mut batchv: Vec<u32> = Vec::with_capacity(batch);
            for &raw_len in lens {
                if raw_len == 0 {
                    cnt.empty += 1;
                    continue;
                }
                let len = raw_len.min(LEN);
                if raw_len > LEN {
                    cnt.trunc += 1;
                }
                let slot = arena.slot_mut(pkt % 256);
                counted_copy(
                    &mut slot[..len],
                    &src_packet(&src, pkt, raw_len)[..len],
                    &mut cnt.copies,
                );
                slot[STRIDE - 2..STRIDE].copy_from_slice(&(len as u16).to_le_bytes());
                batchv.push((pkt % 256) as u32);
                if batchv.len() == batch {
                    tx.send(std::mem::take(&mut batchv)).unwrap();
                    cnt.atomics += 1;
                }
                pkt += 1;
            }
            if !batchv.is_empty() {
                tx.send(batchv).unwrap();
                cnt.atomics += 1;
            }
            drop(tx);
            let (cksum, seqs, processed) = worker.unwrap().join().unwrap();
            assert_eq!(processed, pkt);
            cnt.copies += pkt as u64; // worker tx copies
            (
                Outcome {
                    cksum: cksum ^ conn_hash(&seqs),
                    conn_hash: conn_hash(&seqs),
                    trunc: cnt.trunc,
                    empty: cnt.empty,
                },
                cnt,
            )
        }
        ThreadKind::JavaProducerThread => {
            let (tx, rx) = mpsc::sync_channel::<Vec<u8>>(128);
            let (tx2, rx2) = mpsc::sync_channel::<Vec<u8>>(128);
            let src2 = Arc::clone(&src);
            let lens_owned: Vec<usize> = lens.to_vec();
            let prod = std::thread::spawn(move || {
                let mut copies = 0u64;
                let mut trunc = 0u64;
                let mut empty = 0u64;
                let mut sink = vec![0u8; 64 * STRIDE];
                let mut jni_calls = 0u64;
                let mut pkt = 0usize;
                for &raw_len in &lens_owned {
                    if raw_len == 0 {
                        empty += 1;
                        continue;
                    }
                    let len = raw_len.min(LEN);
                    if raw_len > LEN {
                        trunc += 1;
                    }
                    let mut java = vec![0u8; STRIDE];
                    counted_copy(
                        &mut java[..len],
                        &src_packet(&src2, pkt, raw_len)[..len],
                        &mut copies,
                    );
                    jni_calls += 1; // region copy on the Rust side per packet
                    java.truncate(len);
                    tx.send(java).unwrap();
                    // tx returns on rx2: fresh Java array written by app.
                    let back = rx2.recv().unwrap();
                    counted_copy(&mut sink[..back.len()], &back, &mut copies);
                    pkt += 1;
                }
                (copies, trunc, empty, jni_calls, pkt)
            });
            let mut cksum = 0u64;
            let mut seqs = [0u64; CONNS];
            let mut processed = 0usize;
            while let Ok(v) = rx.recv() {
                let len = v.len();
                touch(&v[..len], &mut cksum, &mut seqs, processed % CONNS);
                // tx: copy into a fresh array back to the Java producer.
                let mut back = vec![0u8; STRIDE];
                counted_copy(&mut back[..len], &v[..len], &mut cnt.copies);
                back.truncate(len);
                tx2.send(back).unwrap();
                processed += 1;
            }
            drop(tx2);
            let (pcopies, trunc, empty, jni_calls, ppkt) = prod.join().unwrap();
            assert_eq!(processed, ppkt);
            cnt.copies += pcopies;
            cnt.jni = jni_calls;
            cnt.trunc = trunc;
            cnt.empty = empty;
            (
                Outcome {
                    cksum: cksum ^ conn_hash(&seqs),
                    conn_hash: conn_hash(&seqs),
                    trunc: cnt.trunc,
                    empty: cnt.empty,
                },
                cnt,
            )
        }
        ThreadKind::SharedRingThread | ThreadKind::SharedRingSpinThread => {
            let arena = Arc::new(Arena::new(256));
            let head = Arc::new(AtomicUsize::new(0));
            let tail = Arc::new(AtomicUsize::new(0));
            let done = Arc::new(AtomicUsize::new(0));
            let spin = cfg.kind == ThreadKind::SharedRingSpinThread;
            let total: usize = lens.iter().filter(|&&l| l > 0).count();
            let arena2 = Arc::clone(&arena);
            let head2 = Arc::clone(&head);
            let tail2 = Arc::clone(&tail);
            let done2 = Arc::clone(&done);
            let worker = std::thread::spawn(move || {
                let mut cksum = 0u64;
                let mut seqs = [0u64; CONNS];
                let mut sink = vec![0u8; 64 * STRIDE];
                let mut processed = 0usize;
                while processed < total {
                    let h = head2.load(Ordering::Acquire);
                    let t = tail2.load(Ordering::Relaxed);
                    if h > t {
                        let slot = arena2.slot(t % 256);
                        let len = u16::from_le_bytes([slot[STRIDE - 2], slot[STRIDE - 1]]) as usize;
                        touch(&slot[..len], &mut cksum, &mut seqs, processed % CONNS);
                        sink[..len].copy_from_slice(&slot[..len]);
                        processed += 1;
                        tail2.store(processed, Ordering::Release);
                    } else if spin {
                        std::hint::spin_loop();
                    } else {
                        std::thread::yield_now();
                    }
                }
                black_box(&sink[..8]);
                done2.store(1, Ordering::Release);
                (cksum, seqs)
            });
            let mut pkt = 0usize;
            let mut in_batch = 0usize;
            for &raw_len in lens {
                if raw_len == 0 {
                    cnt.empty += 1;
                    continue;
                }
                let len = raw_len.min(LEN);
                if raw_len > LEN {
                    cnt.trunc += 1;
                }
                // Backpressure: at most 256 packets in flight (arena size).
                while pkt - tail.load(Ordering::Acquire) >= 256 {
                    std::thread::yield_now();
                }
                let slot = arena.slot_mut(pkt % 256);
                counted_copy(
                    &mut slot[..len],
                    &src_packet(&src, pkt, raw_len)[..len],
                    &mut cnt.copies,
                );
                slot[STRIDE - 2..STRIDE].copy_from_slice(&(len as u16).to_le_bytes());
                pkt += 1;
                in_batch += 1;
                if in_batch == cfg.batch || pkt == total {
                    head.store(pkt, Ordering::Release);
                    cnt.atomics += 2;
                    in_batch = 0;
                }
            }
            let (cksum, seqs) = worker.join().unwrap();
            assert_eq!(done.load(Ordering::Relaxed), 1);
            cnt.copies += total as u64; // worker tx copies
            (
                Outcome {
                    cksum: cksum ^ conn_hash(&seqs),
                    conn_hash: conn_hash(&seqs),
                    trunc: cnt.trunc,
                    empty: cnt.empty,
                },
                cnt,
            )
        }
    }
}

// --------------------------------------------------------------------- tables
fn inline_cfgs() -> Vec<Cfg> {
    use Fill::*;
    use Tx::*;
    let direct = |name: &'static str, batch: usize| Cfg {
        name,
        fill: DirectSlot,
        tx: Direct,
        batch,
        use_publish: true,
    };
    vec![
        Cfg {
            name: "direct_fd_per_packet_handoff",
            fill: DirectSlot,
            tx: Direct,
            batch: 1,
            use_publish: true,
        },
        direct("direct_fd_batch16_publish", 16),
        direct("direct_fd_batch32_publish", 32),
        direct("direct_fd_batch64_publish", 64),
        Cfg {
            name: "direct_fd_gather_rx_iovec",
            fill: GatherRx,
            tx: Direct,
            batch: 64,
            use_publish: true,
        },
        Cfg {
            name: "direct_fd_writev_gather_tx",
            fill: DirectSlot,
            tx: Gather,
            batch: 64,
            use_publish: true,
        },
        Cfg {
            name: "direct_fd_buffered_stage64k",
            fill: BufferedStage,
            tx: Direct,
            batch: 64,
            use_publish: true,
        },
        Cfg {
            name: "direct_fd_inplace_registered_bounds",
            fill: DirectInPlace,
            tx: Direct,
            batch: 64,
            use_publish: true,
        },
        Cfg {
            name: "java_alloc_region_per_packet",
            fill: JavaAllocRegion,
            tx: JavaUpcallAlloc,
            batch: 1,
            use_publish: false,
        },
        Cfg {
            name: "java_reuse_region_per_packet",
            fill: JavaReuseRegion,
            tx: JavaUpcallAlloc,
            batch: 1,
            use_publish: false,
        },
        Cfg {
            name: "java_pool32_region_per_packet",
            fill: JavaPoolRegion,
            tx: JavaUpcallAlloc,
            batch: 1,
            use_publish: false,
        },
        Cfg {
            name: "java_alloc_region_batch16_jni",
            fill: JavaAllocRegion,
            tx: JavaUpcallAlloc,
            batch: 16,
            use_publish: false,
        },
        Cfg {
            name: "java_reuse_region_batch64_jni",
            fill: JavaReuseRegion,
            tx: JavaUpcallAlloc,
            batch: 64,
            use_publish: false,
        },
        Cfg {
            name: "java_alloc_critical_per_packet",
            fill: CriticalAlloc,
            tx: Direct,
            batch: 1,
            use_publish: false,
        },
        Cfg {
            name: "java_reuse_critical_per_packet",
            fill: CriticalReuse,
            tx: Direct,
            batch: 1,
            use_publish: false,
        },
        Cfg {
            name: "java_reuse_critical_batch32_pin",
            fill: CriticalBatchPin,
            tx: Direct,
            batch: 32,
            use_publish: false,
        },
        Cfg {
            name: "directbuf_single_per_packet",
            fill: DirectBuf,
            tx: SameBuffer,
            batch: 1,
            use_publish: false,
        },
        Cfg {
            name: "directbuf_single_refetch_addr",
            fill: DirectBufRefetch,
            tx: SameBuffer,
            batch: 1,
            use_publish: false,
        },
        Cfg {
            name: "directbuf_pool32_per_packet",
            fill: DirectBufPool,
            tx: SameBuffer,
            batch: 1,
            use_publish: false,
        },
        Cfg {
            name: "directbuf_batch16_one_jni",
            fill: DirectBuf,
            tx: SameBuffer,
            batch: 16,
            use_publish: false,
        },
        Cfg {
            name: "directbuf_batch32_one_jni",
            fill: DirectBuf,
            tx: SameBuffer,
            batch: 32,
            use_publish: false,
        },
        Cfg {
            name: "directbuf_batch64_one_jni",
            fill: DirectBuf,
            tx: SameBuffer,
            batch: 64,
            use_publish: false,
        },
        Cfg {
            name: "new_directbuf_per_packet",
            fill: NewDirectPerPkt,
            tx: Direct,
            batch: 1,
            use_publish: false,
        },
        Cfg {
            name: "directbuf_upcall_tx_per_packet",
            fill: DirectBuf,
            tx: JavaUpcallAlloc,
            batch: 1,
            use_publish: false,
        },
        Cfg {
            name: "shm_ring_per_packet_fence",
            fill: SharedRing,
            tx: Direct,
            batch: 1,
            use_publish: false,
        },
        Cfg {
            name: "shm_ring_batch16_publish",
            fill: SharedRing,
            tx: Direct,
            batch: 16,
            use_publish: false,
        },
        Cfg {
            name: "shm_ring_batch32_publish",
            fill: SharedRing,
            tx: Direct,
            batch: 32,
            use_publish: false,
        },
        Cfg {
            name: "shm_ring_batch64_publish",
            fill: SharedRing,
            tx: Direct,
            batch: 64,
            use_publish: false,
        },
        Cfg {
            name: "mmap_ring_slot_seq_per_packet",
            fill: MmapSeq,
            tx: Direct,
            batch: 1,
            use_publish: false,
        },
        Cfg {
            name: "mmap_ring_batch32_fence",
            fill: MmapBatchFence,
            tx: Direct,
            batch: 32,
            use_publish: false,
        },
        Cfg {
            name: "hybrid_rx_direct_tx_java_upcall",
            fill: DirectSlot,
            tx: JavaUpcallAlloc,
            batch: 64,
            use_publish: true,
        },
        Cfg {
            name: "hybrid_rx_directbuf_tx_direct_fd",
            fill: DirectBufToSlot,
            tx: Direct,
            batch: 64,
            use_publish: true,
        },
    ]
}

fn thread_cfgs() -> Vec<ThreadCfg> {
    vec![
        ThreadCfg {
            name: "thread_mpsc_owned_vec_per_packet",
            kind: ThreadKind::MpscOwnedPerPkt,
            batch: 1,
        },
        ThreadCfg {
            name: "thread_mpsc_owned_batch32",
            kind: ThreadKind::MpscOwnedBatch,
            batch: 32,
        },
        ThreadCfg {
            name: "thread_mpsc_arena_idx_batch32",
            kind: ThreadKind::MpscArenaIdx,
            batch: 32,
        },
        ThreadCfg {
            name: "thread_java_producer_mpsc_roundtrip",
            kind: ThreadKind::JavaProducerThread,
            batch: 1,
        },
        ThreadCfg {
            name: "thread_shm_ring_consumer_batch1",
            kind: ThreadKind::SharedRingThread,
            batch: 1,
        },
        ThreadCfg {
            name: "thread_shm_ring_consumer_batch32",
            kind: ThreadKind::SharedRingThread,
            batch: 32,
        },
        ThreadCfg {
            name: "thread_shm_ring_spin_consumer_batch64",
            kind: ThreadKind::SharedRingSpinThread,
            batch: 64,
        },
        ThreadCfg {
            name: "thread_directbuf_producer_batch64",
            kind: ThreadKind::DirectBufProducerThread,
            batch: 64,
        },
    ]
}

struct Row {
    name: String,
    ns: f64,
    cpu_ns: f64,
    copies: f64,
    jni: f64,
    allocs: f64,
    cksum: u64,
}

fn main() {
    // ---- parity phase: mixed lengths, short reads, truncation, empties
    let cycle = [0usize, 40, 1499, 1500, 2000, 512, 1, 1500, 64, 1024];
    let parity_lens: Vec<usize> = (0..1000).map(|i| cycle[i % cycle.len()]).collect();
    let reference = {
        let cfg = inline_cfgs()[3]; // direct_fd_batch64_publish
        run_inline(&cfg, &parity_lens).0
    };
    for cfg in inline_cfgs() {
        let (out, _) = run_inline(&cfg, &parity_lens);
        assert_eq!(
            (out.cksum, out.conn_hash, out.trunc, out.empty),
            (
                reference.cksum,
                reference.conn_hash,
                reference.trunc,
                reference.empty
            ),
            "parity failed for {}",
            cfg.name
        );
    }
    for cfg in thread_cfgs() {
        let (out, _) = run_thread(&cfg, &parity_lens);
        assert_eq!(
            (out.cksum, out.conn_hash, out.trunc, out.empty),
            (
                reference.cksum,
                reference.conn_hash,
                reference.trunc,
                reference.empty
            ),
            "parity failed for {}",
            cfg.name
        );
    }
    println!(
        "parity: all 40 variants identical on mixed lengths (trunc={}, empty={})",
        reference.trunc, reference.empty
    );

    // ---- timing phase: 100_000 x 1500 B, both directions, median of 3
    let lens = vec![LEN; N];
    let mut rows: Vec<Row> = Vec::new();
    let mut run_and_measure = |name: &str, f: &mut dyn FnMut(&[usize]) -> (Outcome, Counters)| {
        // warmup (also warms allocator arenas)
        let _ = f(&lens[..10_000]);
        let mut walls = Vec::new();
        let mut cpu = 0f64;
        let mut last: Option<(Outcome, Counters)> = None;
        let mut allocs_per = 0f64;
        for _ in 0..3 {
            let a0 = allocs_now();
            let t0 = Instant::now();
            let c0 = process_cpu();
            let r = f(&lens);
            let wall = t0.elapsed();
            let cpu_d = process_cpu() - c0;
            let a1 = allocs_now();
            walls.push(wall.as_nanos() as f64 / N as f64);
            cpu = cpu_d.as_nanos() as f64 / N as f64;
            allocs_per = (a1 - a0) as f64 / N as f64;
            last = Some(r);
            black_box(wall);
        }
        walls.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let (out, cnt) = last.unwrap();
        rows.push(Row {
            name: name.to_string(),
            ns: walls[1],
            cpu_ns: cpu,
            copies: cnt.copies as f64 / N as f64,
            jni: cnt.jni as f64 / N as f64,
            allocs: allocs_per,
            cksum: out.cksum,
        });
    };
    for cfg in inline_cfgs() {
        run_and_measure(cfg.name, &mut |l: &[usize]| run_inline(&cfg, l));
    }
    for cfg in thread_cfgs() {
        let cfg = ThreadCfg {
            name: cfg.name,
            kind: cfg.kind,
            batch: cfg.batch,
        };
        run_and_measure(cfg.name, &mut |l: &[usize]| run_thread(&cfg, l));
    }
    assert_eq!(rows.len(), 40, "tournament must have 40 variants");
    let ref_ck = rows[3].cksum;
    for r in &rows {
        assert_eq!(r.cksum, ref_ck, "timing checksum mismatch for {}", r.name);
    }

    println!("\n| # | variant | ns/pkt | cpu ns/pkt | copies/pkt | jni/pkt | allocs/pkt |");
    println!("|---|---|---:|---:|---:|---:|---:|");
    for (i, r) in rows.iter().enumerate() {
        println!(
            "| {} | `{}` | {:.1} | {:.1} | {:.2} | {:.3} | {:.3} |",
            i + 1,
            r.name,
            r.ns,
            r.cpu_ns,
            r.copies,
            r.jni,
            r.allocs
        );
    }
    let mut sorted: Vec<&Row> = rows.iter().collect();
    sorted.sort_by(|a, b| a.ns.partial_cmp(&b.ns).unwrap());
    println!("\nTop-10 (sorted by ns/pkt):");
    for (i, r) in sorted.iter().take(10).enumerate() {
        println!(
            "{}. `{}` — {:.1} ns/pkt (cpu {:.1}, copies {:.2}, jni {:.3}, allocs {:.3})",
            i + 1,
            r.name,
            r.ns,
            r.cpu_ns,
            r.copies,
            r.jni,
            r.allocs
        );
    }
    let slowest = sorted.last().unwrap();
    let fastest = sorted.first().unwrap();
    println!(
        "\nspread: fastest `{}` {:.1} ns/pkt vs slowest `{}` {:.1} ns/pkt ({:.2}x)",
        fastest.name,
        fastest.ns,
        slowest.name,
        slowest.ns,
        slowest.ns / fastest.ns
    );
}
