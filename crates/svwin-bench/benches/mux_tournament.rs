//! Mux writer tournament: 40 structural implementations of
//! [`MuxWriter`](svwin_core::mux::writer::MuxWriter).
//!
//! Every variant serializes frames of many sessions onto one physical write
//! half, but they differ in structure: direct writes under a lock, a writer
//! task with a channel, per-session queues with a ready set, lock-free queues,
//! vectored writes, priority lanes, leader election, sharded encoders.
//!
//! Two workloads are run per variant (both on an in-memory duplex carrier):
//!
//! * `small`: 100 sessions x 10 000 frames of 32..128 B - queueing and wakeup
//!   bound, the case the mux writer is on the hot path for;
//! * `bulk`: 10 sessions x 1 MiB in 8 KiB frames - copy and write bound.
//!
//! The server side parses the real wire format, so a variant that reorders
//! frames of one session or drops an `End` is reported as failed instead of
//! ranking high. Every frame is sequence-numbered.
//!
//! Reported per variant and workload: frames/s, GiB/s, p50/p99 submit-to-
//! written latency, process CPU, allocations (global counting allocator),
//! pending polls per frame (how often a submission had to wait - the
//! contention proxy) and the measured queue delay.
//!
//! Run: `cargo bench --bench mux_tournament`. Environment:
//! `SVWIN_MUX_TOURNAMENT_QUICK=1` (short run), `SVWIN_MUX_TOURNAMENT_ONLY=T07,T13`
//! (subset), `SVWIN_MUX_TOURNAMENT_REPEAT=n` (best of n, default 1).

// The variants spell out `fn ... -> impl Future` like the trait; the async
// sugar would hide the future type each variant returns.
#![allow(clippy::manual_async_fn)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::VecDeque;
use std::future::Future;
use std::hint::black_box;
use std::io::{self, IoSlice};
use std::net::Ipv4Addr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicPtr, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use bytes::{BufMut, Bytes, BytesMut};
use crossbeam_queue::{ArrayQueue, SegQueue};
use svwin_core::mux::writer::{
    FrameTarget, MuxWriter, NETWORK_TCP, OPTION_DATA, OutFrame, STATUS_END, STATUS_KEEPALIVE,
};
use svwin_proto::vless::VlessAddress;
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader, DuplexStream, WriteHalf};
use tokio::runtime::Runtime;
use tokio::sync::{Mutex, Notify, mpsc, oneshot};
use tokio::task::{JoinHandle, JoinSet};

// ---------------------------------------------------------------------------
// Counting allocator
// ---------------------------------------------------------------------------

static ALLOCS: AtomicU64 = AtomicU64::new(0);
static ALLOC_BYTES: AtomicU64 = AtomicU64::new(0);
static MEASURING: AtomicBool = AtomicBool::new(false);

struct CountingAlloc;

unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if MEASURING.load(Ordering::Relaxed) {
            ALLOCS.fetch_add(1, Ordering::Relaxed);
            ALLOC_BYTES.fetch_add(layout.size() as u64, Ordering::Relaxed);
        }
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if MEASURING.load(Ordering::Relaxed) {
            ALLOCS.fetch_add(1, Ordering::Relaxed);
            ALLOC_BYTES.fetch_add(new_size as u64, Ordering::Relaxed);
        }
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL: CountingAlloc = CountingAlloc;

// ---------------------------------------------------------------------------
// Harness types
// ---------------------------------------------------------------------------

type Half = WriteHalf<DuplexStream>;

/// One workload configuration.
#[derive(Clone, Copy)]
struct Config {
    small_sessions: usize,
    small_frames: usize,
    small_min: usize,
    small_max: usize,
    bulk_sessions: usize,
    bulk_bytes: usize,
    bulk_frame: usize,
    pipe: usize,
    repeat: usize,
}

impl Config {
    fn from_env() -> Self {
        let quick = std::env::var_os("SVWIN_MUX_TOURNAMENT_QUICK").is_some();
        let repeat = std::env::var("SVWIN_MUX_TOURNAMENT_REPEAT")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(1);
        Self {
            small_sessions: if quick { 20 } else { 100 },
            small_frames: if quick { 1000 } else { 10_000 },
            small_min: 32,
            small_max: 128,
            bulk_sessions: if quick { 4 } else { 10 },
            bulk_bytes: if quick { 256 * 1024 } else { 1024 * 1024 },
            bulk_frame: 8 * 1024,
            pipe: 1024 * 1024,
            repeat,
        }
    }
}

#[derive(Default, Clone)]
struct Metrics {
    frames: u64,
    wire_bytes: u64,
    elapsed: Duration,
    latencies_ns: Vec<u32>,
    cpu_ns: u64,
    allocs: u64,
    alloc_bytes: u64,
    pending_polls: u64,
    queue_delay_ns: u64,
}

impl Metrics {
    fn frames_per_sec(&self) -> f64 {
        self.frames as f64 / self.elapsed.as_secs_f64()
    }

    fn gib_per_sec(&self) -> f64 {
        self.wire_bytes as f64 / (1024.0 * 1024.0 * 1024.0) / self.elapsed.as_secs_f64()
    }

    fn percentile(&mut self, p: usize) -> Duration {
        self.latencies_ns.sort_unstable();
        let index = (self.latencies_ns.len() - 1) * p / 100;
        Duration::from_nanos(u64::from(self.latencies_ns[index]))
    }

    fn avg_queue_us(&self) -> f64 {
        if self.frames == 0 {
            return 0.0;
        }
        self.queue_delay_ns as f64 / self.frames as f64 / 1e3
    }
}

struct VariantResult {
    small: Metrics,
    bulk: Metrics,
}

/// Ranked row: id, name, small f/s, small GiB/s, p50, p99, bulk GiB/s, allocs, CPU.
type Row = (String, String, f64, f64, f64, f64, f64, u64, u64);

struct Variant {
    id: &'static str,
    name: &'static str,
    desc: &'static str,
    run: for<'a> fn(&'a Config) -> Pin<Box<dyn Future<Output = VariantResult> + Send + 'a>>,
}

/// Builds the variant table; every entry runs the generic harness with the
/// variant's own writer type and constructor.
macro_rules! variant {
    ($fn_name:ident, $id:literal, $name:literal, $desc:literal, $ty:ty, |$half:ident| $make:expr) => {{
        fn $fn_name<'a>(
            cfg: &'a Config,
        ) -> Pin<Box<dyn Future<Output = VariantResult> + Send + 'a>> {
            Box::pin(run_variant::<$ty, _>(cfg, |$half: Half| $make))
        }
        Variant {
            id: $id,
            name: $name,
            desc: $desc,
            run: $fn_name,
        }
    }};
}

// ---------------------------------------------------------------------------
// Frame encoding (the wire format the production mux writes)
// ---------------------------------------------------------------------------

fn encode_meta(out: &mut BytesMut, frame: &OutFrame) {
    out.put_u16(frame.session);
    out.put_u8(frame.status);
    out.put_u8(frame.option);
    if let Some(target) = &frame.target {
        out.put_u8(target.network);
        out.put_u16(target.port);
        match &target.address {
            VlessAddress::Ipv4(addr) => {
                out.put_u8(1);
                out.put_slice(&addr.octets());
            }
            VlessAddress::Ipv6(addr) => {
                out.put_u8(3);
                out.put_slice(&addr.octets());
            }
            VlessAddress::Domain(domain) => {
                out.put_u8(2);
                out.put_u8(domain.len() as u8);
                out.put_slice(domain.as_bytes());
            }
        }
        if let Some(global_id) = target.global_id {
            out.put_slice(&global_id);
        }
    }
}

/// Full frame into one buffer: `meta_len | meta | [data_len | data]`.
fn encode_frame(out: &mut BytesMut, frame: &OutFrame) {
    let len_at = out.len();
    out.put_u16(0);
    let meta_at = out.len();
    encode_meta(out, frame);
    let meta_len = (out.len() - meta_at) as u16;
    out[len_at..meta_at].copy_from_slice(&meta_len.to_be_bytes());
    if frame.option & OPTION_DATA != 0 {
        out.put_u16(frame.payload.len() as u16);
        out.put_slice(&frame.payload);
    }
}

/// Full frame into a fixed slice, for the inline small-frame path.
fn encode_frame_into(out: &mut [u8], frame: &OutFrame) -> usize {
    out[0..2].copy_from_slice(&0u16.to_be_bytes());
    let meta_at = 2;
    let mut at = 2;
    out[at..at + 2].copy_from_slice(&frame.session.to_be_bytes());
    at += 2;
    out[at] = frame.status;
    at += 1;
    out[at] = frame.option;
    at += 1;
    if let Some(target) = &frame.target {
        out[at] = target.network;
        at += 1;
        out[at..at + 2].copy_from_slice(&target.port.to_be_bytes());
        at += 2;
        match &target.address {
            VlessAddress::Ipv4(addr) => {
                out[at] = 1;
                at += 1;
                out[at..at + 4].copy_from_slice(&addr.octets());
                at += 4;
            }
            VlessAddress::Ipv6(addr) => {
                out[at] = 3;
                at += 1;
                out[at..at + 16].copy_from_slice(&addr.octets());
                at += 16;
            }
            VlessAddress::Domain(domain) => {
                out[at] = 2;
                out[at + 1] = domain.len() as u8;
                at += 2;
                out[at..at + domain.len()].copy_from_slice(domain.as_bytes());
                at += domain.len();
            }
        }
        if let Some(global_id) = target.global_id {
            out[at..at + 8].copy_from_slice(&global_id);
            at += 8;
        }
    }
    let meta_len = (at - meta_at) as u16;
    out[0..2].copy_from_slice(&meta_len.to_be_bytes());
    if frame.option & OPTION_DATA != 0 {
        out[at..at + 2].copy_from_slice(&(frame.payload.len() as u16).to_be_bytes());
        at += 2;
        out[at..at + frame.payload.len()].copy_from_slice(&frame.payload);
        at += frame.payload.len();
    }
    at
}

/// Header only: `meta_len | meta | [data_len]`; the payload follows separately.
fn encode_header(out: &mut BytesMut, frame: &OutFrame) {
    let len_at = out.len();
    out.put_u16(0);
    let meta_at = out.len();
    encode_meta(out, frame);
    let meta_len = (out.len() - meta_at) as u16;
    out[len_at..meta_at].copy_from_slice(&meta_len.to_be_bytes());
    if frame.option & OPTION_DATA != 0 {
        out.put_u16(frame.payload.len() as u16);
    }
}

// ---------------------------------------------------------------------------
// In-memory mux server: parses the wire format and verifies per-session order
// ---------------------------------------------------------------------------

struct ServerStats {
    frames: u64,
    bytes: u64,
}

/// Reads frames until EOF. Data payloads start with `seq:u32 LE | id:u16 LE`;
/// per session the sequence must be exactly `0, 1, 2, ...`, and no data may
/// follow the session's `End`.
async fn serve(stream: DuplexStream, sessions: usize) -> io::Result<ServerStats> {
    let mut reader = BufReader::with_capacity(64 * 1024, stream);
    let mut expected = vec![0u32; sessions + 2];
    let mut ended = vec![false; sessions + 2];
    let mut frames = 0u64;
    let mut bytes = 0u64;
    loop {
        let meta_len = match reader.read_u16().await {
            Ok(len) => usize::from(len),
            Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => break,
            Err(err) => return Err(err),
        };
        let mut meta = [0u8; 512];
        reader.read_exact(&mut meta[..meta_len]).await?;
        bytes += 2 + meta_len as u64;
        let id = u16::from_be_bytes([meta[0], meta[1]]) as usize;
        let status = meta[2];
        let option = meta[3];
        if status != STATUS_END {
            // Skip target metadata (network, port, addr type, addr, global id).
            if meta_len > 4 {
                let mut at = 4;
                at += 1; // network
                at += 2; // port
                let len = match meta[at] {
                    1 => 4,
                    3 => 16,
                    2 => {
                        let len = meta[at + 1] as usize;
                        at += 1;
                        len
                    }
                    other => panic!("bad address type {other}"),
                };
                at += 1 + len;
                let _ = at;
            }
        }
        frames += 1;
        if option & OPTION_DATA != 0 {
            let len = usize::from(reader.read_u16().await?);
            let mut payload = vec![0u8; len];
            reader.read_exact(&mut payload).await?;
            bytes += 2 + len as u64;
            if id >= expected.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unknown session",
                ));
            }
            if ended[id] {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "data after End"));
            }
            let seq = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
            let sid = u16::from_le_bytes([payload[4], payload[5]]);
            if sid as usize != id {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "payload session mismatch",
                ));
            }
            if seq != expected[id] {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("session {id}: frame {seq} after {}", expected[id]),
                ));
            }
            expected[id] += 1;
        } else if status == STATUS_END {
            ended[id] = true;
        }
    }
    Ok(ServerStats { frames, bytes })
}

fn tcp_target() -> FrameTarget {
    FrameTarget {
        address: VlessAddress::Ipv4(Ipv4Addr::LOCALHOST),
        port: 8080,
        network: NETWORK_TCP,
        global_id: None,
    }
}

// ---------------------------------------------------------------------------
// Measurement helpers
// ---------------------------------------------------------------------------

/// CPU time of the process in nanoseconds, summed over all threads.
fn proc_cpu_ns() -> u64 {
    let mut total = 0u64;
    let Ok(entries) = std::fs::read_dir("/proc/self/task") else {
        return 0;
    };
    for entry in entries.flatten() {
        let path = entry.path().join("schedstat");
        if let Ok(stat) = std::fs::read_to_string(path)
            && let Some(first) = stat.split_whitespace().next()
            && let Ok(value) = first.parse::<u64>()
        {
            total += value;
        }
    }
    total
}

/// Deterministic payload: `seq | id | filler`, sized between min and max.
fn payload(session: u16, seq: u32, size: usize) -> Bytes {
    let mut data = BytesMut::with_capacity(size);
    data.put_u32_le(seq);
    data.put_u16_le(session);
    data.resize(size, (seq as u8).wrapping_mul(31).wrapping_add(7));
    data.freeze()
}

/// Frames a session sends before `End`: New with the target, then data.
fn session_frame(id: u16, seq: u32, size: usize, first: bool) -> OutFrame {
    if first {
        let mut frame = OutFrame::new(id, tcp_target());
        frame.option = OPTION_DATA;
        frame.payload = payload(id, seq, size);
        frame
    } else {
        OutFrame::data(id, payload(id, seq, size))
    }
}

// ---------------------------------------------------------------------------
// Generic scenario runner
// ---------------------------------------------------------------------------

const LATENCY_SAMPLE: u32 = 8;

/// Awaits one submission and counts how often it had to wait.
async fn write_counted<W: MuxWriter>(
    writer: &W,
    frames: &[OutFrame],
    pending: &AtomicU64,
) -> io::Result<()> {
    let future = writer.write(frames);
    tokio::pin!(future);
    std::future::poll_fn(|cx| {
        let result = future.as_mut().poll(cx);
        if result.is_pending() {
            pending.fetch_add(1, Ordering::Relaxed);
        }
        result
    })
    .await
}

async fn run_scenario<W, F>(
    cfg: &Config,
    make: &F,
    sessions: usize,
    frames_per_session: usize,
    min: usize,
    max: usize,
) -> Metrics
where
    W: MuxWriter + 'static,
    F: Fn(Half) -> W,
{
    let (client, server) = tokio::io::duplex(cfg.pipe);
    let (client_read, client_write) = tokio::io::split(client);
    drop(client_read);
    // Drain the physical stream on the server side and verify the wire order.
    let server_task = tokio::spawn(serve(server, sessions));

    let writer = Arc::new(make(client_write));
    let pending = Arc::new(AtomicU64::new(0));
    let queue_delay = Arc::new(AtomicU64::new(0));

    ALLOCS.store(0, Ordering::Relaxed);
    ALLOC_BYTES.store(0, Ordering::Relaxed);
    let cpu_start = proc_cpu_ns();
    let started = Instant::now();
    MEASURING.store(true, Ordering::Relaxed);

    let mut tasks = JoinSet::new();
    for session in 0..sessions {
        let writer = Arc::clone(&writer);
        let pending = Arc::clone(&pending);
        let queue_delay = Arc::clone(&queue_delay);
        let id = (session + 1) as u16;
        tasks.spawn(async move {
            let mut latencies =
                Vec::with_capacity(frames_per_session / LATENCY_SAMPLE as usize + 1);
            let mut batch: Vec<OutFrame> = Vec::with_capacity(4);
            // Vary the frame size deterministically between min and max.
            let span = max - min + 1;
            for seq in 0..frames_per_session as u32 {
                let size = min + ((session * 131 + seq as usize * 17) % span);
                batch.push(session_frame(id, seq, size, seq == 0));
                let at = Instant::now();
                write_counted(&*writer, &batch, &pending)
                    .await
                    .expect("mux write");
                let elapsed = at.elapsed();
                queue_delay.fetch_add(elapsed.as_nanos() as u64, Ordering::Relaxed);
                if seq % LATENCY_SAMPLE == 0 {
                    latencies.push(u32::try_from(elapsed.as_nanos()).unwrap_or(u32::MAX));
                }
                batch.clear();
            }
            writer.write(&[OutFrame::end(id)]).await.expect("end");
            latencies
        });
    }
    let mut latencies = Vec::new();
    while let Some(result) = tasks.join_next().await {
        latencies.extend(result.expect("producer task"));
    }

    let elapsed = started.elapsed();
    MEASURING.store(false, Ordering::Relaxed);
    let cpu = proc_cpu_ns() - cpu_start;
    let allocs = ALLOCS.load(Ordering::Relaxed);
    let alloc_bytes = ALLOC_BYTES.load(Ordering::Relaxed);
    let pending_polls = pending.load(Ordering::Relaxed);

    writer.close().await;
    let stats = server_task.await.expect("server task").expect("wire order");

    let expected_frames = (sessions * (frames_per_session + 1)) as u64;
    assert_eq!(stats.frames, expected_frames, "frame count");

    Metrics {
        frames: stats.frames,
        wire_bytes: stats.bytes,
        elapsed,
        latencies_ns: latencies,
        cpu_ns: cpu,
        allocs,
        alloc_bytes,
        pending_polls,
        queue_delay_ns: queue_delay.load(Ordering::Relaxed),
    }
}

async fn run_variant<W, F>(cfg: &Config, make: F) -> VariantResult
where
    W: MuxWriter + 'static,
    F: Fn(Half) -> W,
{
    let mut small = Metrics::default();
    let mut bulk = Metrics::default();
    for _ in 0..cfg.repeat {
        let run = run_scenario(
            cfg,
            &make,
            cfg.small_sessions,
            cfg.small_frames,
            cfg.small_min,
            cfg.small_max,
        )
        .await;
        if small.frames == 0 || run.frames_per_sec() >= small.frames_per_sec() {
            small = run;
        }
        let run = run_scenario(
            cfg,
            &make,
            cfg.bulk_sessions,
            cfg.bulk_bytes / cfg.bulk_frame,
            cfg.bulk_frame,
            cfg.bulk_frame,
        )
        .await;
        if bulk.frames == 0 || run.gib_per_sec() >= bulk.gib_per_sec() {
            bulk = run;
        }
    }
    VariantResult { small, bulk }
}

// ---------------------------------------------------------------------------
// Variant implementations
//
// Every variant is a separate type with its own scheduling structure; the id
// and one-line description are what the report table shows.
// ---------------------------------------------------------------------------

/// Encodes frames into a reused scratch buffer and writes them.
struct Phys {
    half: Half,
    scratch: BytesMut,
}

impl Phys {
    fn new(half: Half) -> Self {
        Self {
            half,
            scratch: BytesMut::with_capacity(64 * 1024),
        }
    }

    async fn write_frames(&mut self, frames: &[OutFrame], flush: bool) -> io::Result<()> {
        let Phys { half, scratch } = self;
        scratch.clear();
        for frame in frames {
            encode_frame(scratch, frame);
        }
        half.write_all(scratch).await?;
        if flush { half.flush().await } else { Ok(()) }
    }
}

// --- T01: one tokio Mutex around the write half (the production shape) ------

struct T01Mutex {
    phys: Mutex<Phys>,
}

impl T01Mutex {
    fn new(half: Half) -> Self {
        Self {
            phys: Mutex::new(Phys::new(half)),
        }
    }
}

impl MuxWriter for T01Mutex {
    fn write(&self, frames: &[OutFrame]) -> impl Future<Output = io::Result<()>> + Send {
        async move {
            let mut phys = self.phys.lock().await;
            phys.write_frames(frames, true).await
        }
    }

    fn flush(&self) -> impl Future<Output = io::Result<()>> + Send {
        async move { self.phys.lock().await.half.flush().await }
    }

    fn close(&self) -> impl Future<Output = ()> + Send {
        async move {
            let mut phys = self.phys.lock().await;
            let _ = phys.half.shutdown().await;
        }
    }
}

// --- T02: same lock, flush deferred to the explicit flush --------------------

struct T02MutexNoFlush {
    phys: Mutex<Phys>,
}

impl T02MutexNoFlush {
    fn new(half: Half) -> Self {
        Self {
            phys: Mutex::new(Phys::new(half)),
        }
    }
}

impl MuxWriter for T02MutexNoFlush {
    fn write(&self, frames: &[OutFrame]) -> impl Future<Output = io::Result<()>> + Send {
        async move {
            let mut phys = self.phys.lock().await;
            phys.write_frames(frames, false).await
        }
    }

    fn flush(&self) -> impl Future<Output = io::Result<()>> + Send {
        async move { self.phys.lock().await.half.flush().await }
    }

    fn close(&self) -> impl Future<Output = ()> + Send {
        async move {
            let mut phys = self.phys.lock().await;
            let _ = phys.half.shutdown().await;
        }
    }
}

// --- T03: fair semaphore as the lock, mutex only guards the half -------------

struct T03Semaphore {
    permit: tokio::sync::Semaphore,
    phys: Mutex<Phys>,
}

impl T03Semaphore {
    fn new(half: Half) -> Self {
        Self {
            permit: tokio::sync::Semaphore::new(1),
            phys: Mutex::new(Phys::new(half)),
        }
    }
}

impl MuxWriter for T03Semaphore {
    fn write(&self, frames: &[OutFrame]) -> impl Future<Output = io::Result<()>> + Send {
        async move {
            let _permit = self.permit.acquire().await.expect("semaphore");
            let mut phys = self.phys.lock().await;
            phys.write_frames(frames, true).await
        }
    }

    fn flush(&self) -> impl Future<Output = io::Result<()>> + Send {
        async move {
            let _permit = self.permit.acquire().await.expect("semaphore");
            self.phys.lock().await.half.flush().await
        }
    }

    fn close(&self) -> impl Future<Output = ()> + Send {
        async move {
            let _permit = self.permit.acquire().await.expect("semaphore");
            let mut phys = self.phys.lock().await;
            let _ = phys.half.shutdown().await;
        }
    }
}

// --- T04: atomic spinlock, holder writes directly ---------------------------

struct T04Spin {
    locked: AtomicBool,
    phys: std::cell::UnsafeCell<Phys>,
}

// Safety: the cell is only accessed by the holder of `locked`, which grants
// exclusive access; no reference outlives the critical section.
unsafe impl Send for T04Spin {}
unsafe impl Sync for T04Spin {}

impl T04Spin {
    fn new(half: Half) -> Self {
        Self {
            locked: AtomicBool::new(false),
            phys: std::cell::UnsafeCell::new(Phys::new(half)),
        }
    }

    async fn lock(&self) {
        loop {
            if !self.locked.swap(true, Ordering::Acquire) {
                return;
            }
            tokio::task::yield_now().await;
        }
    }

    fn unlock(&self) {
        self.locked.store(false, Ordering::Release);
    }

    /// # Safety
    /// The caller must hold the spinlock; the `UnsafeCell` is the only
    /// reference while the lock is held, so the `&mut` is exclusive.
    #[allow(clippy::mut_from_ref)]
    unsafe fn phys(&self) -> &mut Phys {
        unsafe { &mut *self.phys.get() }
    }
}

impl MuxWriter for T04Spin {
    fn write(&self, frames: &[OutFrame]) -> impl Future<Output = io::Result<()>> + Send {
        async move {
            self.lock().await;
            let result = unsafe { self.phys() }.write_frames(frames, true).await;
            self.unlock();
            result
        }
    }

    fn flush(&self) -> impl Future<Output = io::Result<()>> + Send {
        async move {
            self.lock().await;
            let result = unsafe { self.phys() }.half.flush().await;
            self.unlock();
            result
        }
    }

    fn close(&self) -> impl Future<Output = ()> + Send {
        async move {
            self.lock().await;
            let _ = unsafe { self.phys() }.half.shutdown().await;
            self.unlock();
        }
    }
}

// --- T05: FIFO ticket lock, waiters park on a Notify ------------------------

struct T05Ticket {
    next: AtomicUsize,
    serving: AtomicUsize,
    notify: Notify,
    phys: std::cell::UnsafeCell<Phys>,
}

// Safety: as T04Spin; `serving` hands the cell to exactly one ticket holder.
unsafe impl Send for T05Ticket {}
unsafe impl Sync for T05Ticket {}

impl T05Ticket {
    fn new(half: Half) -> Self {
        Self {
            next: AtomicUsize::new(0),
            serving: AtomicUsize::new(0),
            notify: Notify::new(),
            phys: std::cell::UnsafeCell::new(Phys::new(half)),
        }
    }

    async fn lock(&self) -> usize {
        let ticket = self.next.fetch_add(1, Ordering::AcqRel);
        loop {
            if self.serving.load(Ordering::Acquire) == ticket {
                return ticket;
            }
            let notified = self.notify.notified();
            if self.serving.load(Ordering::Acquire) == ticket {
                return ticket;
            }
            notified.await;
        }
    }

    fn unlock(&self) {
        self.serving.fetch_add(1, Ordering::Release);
        self.notify.notify_waiters();
    }

    /// # Safety
    /// The caller must hold the ticket lock; the `UnsafeCell` is the only
    /// reference while the lock is held, so the `&mut` is exclusive.
    #[allow(clippy::mut_from_ref)]
    unsafe fn phys(&self) -> &mut Phys {
        unsafe { &mut *self.phys.get() }
    }
}

impl MuxWriter for T05Ticket {
    fn write(&self, frames: &[OutFrame]) -> impl Future<Output = io::Result<()>> + Send {
        async move {
            let _ticket = self.lock().await;
            let result = unsafe { self.phys() }.write_frames(frames, true).await;
            self.unlock();
            result
        }
    }

    fn flush(&self) -> impl Future<Output = io::Result<()>> + Send {
        async move {
            let _ticket = self.lock().await;
            let result = unsafe { self.phys() }.half.flush().await;
            self.unlock();
            result
        }
    }

    fn close(&self) -> impl Future<Output = ()> + Send {
        async move {
            let _ticket = self.lock().await;
            let _ = unsafe { self.phys() }.half.shutdown().await;
            self.unlock();
        }
    }
}

// --- T06: carousel - try the lock, otherwise hand the frame to a drainer ----

struct T06Carousel {
    phys: Arc<Mutex<Phys>>,
    overflow: Arc<Mutex<VecDeque<OverflowJob>>>,
    notify: Arc<Notify>,
    drainer: JoinHandle<()>,
}

struct OverflowJob {
    frames: Vec<OutFrame>,
    done: oneshot::Sender<io::Result<()>>,
}

impl T06Carousel {
    fn new(half: Half) -> Self {
        let phys = Arc::new(Mutex::new(Phys::new(half)));
        let overflow: Arc<Mutex<VecDeque<OverflowJob>>> = Arc::new(Mutex::new(VecDeque::new()));
        let notify = Arc::new(Notify::new());
        let drainer = tokio::spawn({
            let phys = Arc::clone(&phys);
            let overflow = Arc::clone(&overflow);
            let notify = Arc::clone(&notify);
            async move {
                loop {
                    notify.notified().await;
                    loop {
                        let jobs: Vec<OverflowJob> = {
                            let mut queue = overflow.lock().await;
                            if queue.is_empty() {
                                break;
                            }
                            queue.drain(..).collect()
                        };
                        let mut writer = phys.lock().await;
                        for job in jobs {
                            let result = writer.write_frames(&job.frames, true).await;
                            let failed = result.is_err();
                            let _ = job.done.send(result);
                            if failed {
                                return;
                            }
                        }
                    }
                }
            }
        });
        Self {
            phys,
            overflow,
            notify,
            drainer,
        }
    }
}

impl Drop for T06Carousel {
    fn drop(&mut self) {
        self.drainer.abort();
    }
}

impl MuxWriter for T06Carousel {
    fn write(&self, frames: &[OutFrame]) -> impl Future<Output = io::Result<()>> + Send {
        async move {
            match self.phys.try_lock() {
                Ok(mut writer) => writer.write_frames(frames, true).await,
                Err(_) => {
                    let (tx, rx) = oneshot::channel();
                    self.overflow.lock().await.push_back(OverflowJob {
                        frames: frames.to_vec(),
                        done: tx,
                    });
                    self.notify.notify_one();
                    rx.await.unwrap_or_else(|_| Err(closed_error()))
                }
            }
        }
    }

    fn flush(&self) -> impl Future<Output = io::Result<()>> + Send {
        async move {
            let mut writer = self.phys.lock().await;
            writer.half.flush().await
        }
    }

    fn close(&self) -> impl Future<Output = ()> + Send {
        async move {
            self.drainer.abort();
            let mut writer = self.phys.lock().await;
            let _ = writer.half.shutdown().await;
        }
    }
}

fn closed_error() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "mux writer closed")
}

// --- T15: producers encode the whole batch, writer only writes -----------

enum EncodedCmd {
    Bytes(Bytes, oneshot::Sender<io::Result<()>>),
    Flush(oneshot::Sender<io::Result<()>>),
    Close(oneshot::Sender<()>),
}

/// Runs a writer task over pre-encoded buffers.
fn spawn_encoded_writer(half: Half, mut rx: mpsc::Receiver<EncodedCmd>) {
    tokio::spawn(async move {
        let mut half = half;
        loop {
            let Some(cmd) = rx.recv().await else { break };
            match cmd {
                EncodedCmd::Bytes(bytes, done) => {
                    let result = async {
                        half.write_all(&bytes).await?;
                        half.flush().await
                    }
                    .await;
                    let failed = result.is_err();
                    let _ = done.send(result);
                    if failed {
                        break;
                    }
                }
                EncodedCmd::Flush(done) => {
                    let _ = done.send(half.flush().await);
                }
                EncodedCmd::Close(done) => {
                    let _ = half.shutdown().await;
                    let _ = done.send(());
                    break;
                }
            }
        }
    });
}

struct T15EncodeAtSubmit {
    tx: mpsc::Sender<EncodedCmd>,
}

impl T15EncodeAtSubmit {
    fn new(half: Half) -> Self {
        let (tx, rx) = mpsc::channel(64);
        spawn_encoded_writer(half, rx);
        Self { tx }
    }
}

impl MuxWriter for T15EncodeAtSubmit {
    fn write(&self, frames: &[OutFrame]) -> impl Future<Output = io::Result<()>> + Send {
        async move {
            let mut buf = BytesMut::with_capacity(16 * 1024);
            for frame in frames {
                encode_frame(&mut buf, frame);
            }
            let (done, rx) = oneshot::channel();
            self.tx
                .send(EncodedCmd::Bytes(buf.freeze(), done))
                .await
                .map_err(|_| closed_error())?;
            rx.await.unwrap_or_else(|_| Err(closed_error()))
        }
    }

    fn flush(&self) -> impl Future<Output = io::Result<()>> + Send {
        async move {
            let (done, rx) = oneshot::channel();
            self.tx
                .send(EncodedCmd::Flush(done))
                .await
                .map_err(|_| closed_error())?;
            rx.await.unwrap_or_else(|_| Err(closed_error()))
        }
    }

    fn close(&self) -> impl Future<Output = ()> + Send {
        async move {
            let (done, rx) = oneshot::channel();
            if self.tx.send(EncodedCmd::Close(done)).await.is_ok() {
                let _ = rx.await;
            }
        }
    }
}

// --- T16: header precomputed at submit, header and payload written apart --

struct HeaderJob {
    header: Bytes,
    payload: Option<Bytes>,
    done: oneshot::Sender<io::Result<()>>,
}

enum HeaderCmd {
    Frame(HeaderJob),
    Flush(oneshot::Sender<io::Result<()>>),
    Close(oneshot::Sender<()>),
}

struct T16PrecomputedHeader {
    tx: mpsc::Sender<HeaderCmd>,
}

impl T16PrecomputedHeader {
    fn new(half: Half) -> Self {
        let (tx, mut rx) = mpsc::channel(64);
        tokio::spawn(async move {
            let mut half = half;
            loop {
                let Some(cmd) = rx.recv().await else { break };
                match cmd {
                    HeaderCmd::Frame(job) => {
                        let result = async {
                            half.write_all(&job.header).await?;
                            if let Some(payload) = &job.payload {
                                half.write_all(payload).await?;
                            }
                            half.flush().await
                        }
                        .await;
                        let failed = result.is_err();
                        let _ = job.done.send(result);
                        if failed {
                            break;
                        }
                    }
                    HeaderCmd::Flush(done) => {
                        let _ = done.send(half.flush().await);
                    }
                    HeaderCmd::Close(done) => {
                        let _ = half.shutdown().await;
                        let _ = done.send(());
                        break;
                    }
                }
            }
        });
        Self { tx }
    }
}

impl MuxWriter for T16PrecomputedHeader {
    fn write(&self, frames: &[OutFrame]) -> impl Future<Output = io::Result<()>> + Send {
        async move {
            let mut header = BytesMut::with_capacity(64);
            for frame in frames {
                header.clear();
                encode_header(&mut header, frame);
                let (done, rx) = oneshot::channel();
                self.tx
                    .send(HeaderCmd::Frame(HeaderJob {
                        header: header.clone().freeze(),
                        payload: (frame.option & OPTION_DATA != 0).then(|| frame.payload.clone()),
                        done,
                    }))
                    .await
                    .map_err(|_| closed_error())?;
                rx.await.unwrap_or_else(|_| Err(closed_error()))?;
            }
            Ok(())
        }
    }

    fn flush(&self) -> impl Future<Output = io::Result<()>> + Send {
        async move {
            let (done, rx) = oneshot::channel();
            self.tx
                .send(HeaderCmd::Flush(done))
                .await
                .map_err(|_| closed_error())?;
            rx.await.unwrap_or_else(|_| Err(closed_error()))
        }
    }

    fn close(&self) -> impl Future<Output = ()> + Send {
        async move {
            let (done, rx) = oneshot::channel();
            if self.tx.send(HeaderCmd::Close(done)).await.is_ok() {
                let _ = rx.await;
            }
        }
    }
}

// --- T17: one Bytes per frame, writer writes each buffer separately -------

enum BuffersCmd {
    Frames(Vec<Bytes>, oneshot::Sender<io::Result<()>>),
    Flush(oneshot::Sender<io::Result<()>>),
    Close(oneshot::Sender<()>),
}

struct T17PerFrameBuffers {
    tx: mpsc::Sender<BuffersCmd>,
}

impl T17PerFrameBuffers {
    fn new(half: Half) -> Self {
        let (tx, mut rx) = mpsc::channel(64);
        tokio::spawn(async move {
            let mut half = half;
            loop {
                let Some(cmd) = rx.recv().await else { break };
                match cmd {
                    BuffersCmd::Frames(frames, done) => {
                        let result = async {
                            for frame in &frames {
                                half.write_all(frame).await?;
                            }
                            half.flush().await
                        }
                        .await;
                        let failed = result.is_err();
                        let _ = done.send(result);
                        if failed {
                            break;
                        }
                    }
                    BuffersCmd::Flush(done) => {
                        let _ = done.send(half.flush().await);
                    }
                    BuffersCmd::Close(done) => {
                        let _ = half.shutdown().await;
                        let _ = done.send(());
                        break;
                    }
                }
            }
        });
        Self { tx }
    }
}

impl MuxWriter for T17PerFrameBuffers {
    fn write(&self, frames: &[OutFrame]) -> impl Future<Output = io::Result<()>> + Send {
        async move {
            let mut buffers = Vec::with_capacity(frames.len());
            for frame in frames {
                let mut buf = BytesMut::with_capacity(frame.wire_len());
                encode_frame(&mut buf, frame);
                buffers.push(buf.freeze());
            }
            let (done, rx) = oneshot::channel();
            self.tx
                .send(BuffersCmd::Frames(buffers, done))
                .await
                .map_err(|_| closed_error())?;
            rx.await.unwrap_or_else(|_| Err(closed_error()))
        }
    }

    fn flush(&self) -> impl Future<Output = io::Result<()>> + Send {
        async move {
            let (done, rx) = oneshot::channel();
            self.tx
                .send(BuffersCmd::Flush(done))
                .await
                .map_err(|_| closed_error())?;
            rx.await.unwrap_or_else(|_| Err(closed_error()))
        }
    }

    fn close(&self) -> impl Future<Output = ()> + Send {
        async move {
            let (done, rx) = oneshot::channel();
            if self.tx.send(BuffersCmd::Close(done)).await.is_ok() {
                let _ = rx.await;
            }
        }
    }
}

// --- T18: two-stage pipeline - encoder task, then writer task -------------

enum StageCmd {
    Frames(Job),
    Flush(oneshot::Sender<io::Result<()>>),
    Close(oneshot::Sender<()>),
}

struct EncodedBatch {
    bytes: Bytes,
    dones: Vec<oneshot::Sender<io::Result<()>>>,
    flushes: Vec<oneshot::Sender<io::Result<()>>>,
    close: Option<oneshot::Sender<()>>,
}

struct T18Pipeline {
    tx: mpsc::Sender<StageCmd>,
}

impl T18Pipeline {
    fn new(half: Half) -> Self {
        let (tx, mut rx) = mpsc::channel(64);
        let (encoded_tx, mut encoded_rx) = mpsc::channel::<EncodedBatch>(8);
        // Stage 1: encode batches.
        tokio::spawn(async move {
            let mut scratch = BytesMut::with_capacity(64 * 1024);
            loop {
                let Some(first) = rx.recv().await else { break };
                let mut batch = EncodedBatch {
                    bytes: Bytes::new(),
                    dones: Vec::new(),
                    flushes: Vec::new(),
                    close: None,
                };
                let mut frames: Vec<OutFrame> = Vec::new();
                let push =
                    |cmd: StageCmd, frames: &mut Vec<OutFrame>, batch: &mut EncodedBatch| match cmd
                    {
                        StageCmd::Frames(job) => {
                            frames.extend(job.frames);
                            batch.dones.push(job.done);
                        }
                        StageCmd::Flush(done) => batch.flushes.push(done),
                        StageCmd::Close(done) => batch.close = Some(done),
                    };
                push(first, &mut frames, &mut batch);
                while frames.len() < 128 {
                    match rx.try_recv() {
                        Ok(cmd) => push(cmd, &mut frames, &mut batch),
                        Err(_) => break,
                    }
                }
                encode_frames(&mut scratch, &frames);
                batch.bytes = scratch.split().freeze();
                let closing = batch.close.is_some();
                if encoded_tx.send(batch).await.is_err() {
                    break;
                }
                if closing {
                    break;
                }
            }
        });
        // Stage 2: write encoded batches.
        tokio::spawn(async move {
            let mut half = half;
            while let Some(batch) = encoded_rx.recv().await {
                let result = async {
                    half.write_all(&batch.bytes).await?;
                    half.flush().await
                }
                .await;
                complete(batch.dones, &result);
                for done in batch.flushes {
                    let _ = done.send(
                        result
                            .as_ref()
                            .map(|_| ())
                            .map_err(|err| io::Error::new(err.kind(), err.to_string())),
                    );
                }
                if let Some(done) = batch.close {
                    let _ = half.shutdown().await;
                    let _ = done.send(());
                    break;
                }
                if result.is_err() {
                    break;
                }
            }
        });
        Self { tx }
    }
}

impl MuxWriter for T18Pipeline {
    fn write(&self, frames: &[OutFrame]) -> impl Future<Output = io::Result<()>> + Send {
        async move {
            let (done, rx) = oneshot::channel();
            self.tx
                .send(StageCmd::Frames(Job {
                    frames: frames.to_vec(),
                    done,
                }))
                .await
                .map_err(|_| closed_error())?;
            rx.await.unwrap_or_else(|_| Err(closed_error()))
        }
    }

    fn flush(&self) -> impl Future<Output = io::Result<()>> + Send {
        async move {
            let (done, rx) = oneshot::channel();
            self.tx
                .send(StageCmd::Flush(done))
                .await
                .map_err(|_| closed_error())?;
            rx.await.unwrap_or_else(|_| Err(closed_error()))
        }
    }

    fn close(&self) -> impl Future<Output = ()> + Send {
        async move {
            let (done, rx) = oneshot::channel();
            if self.tx.send(StageCmd::Close(done)).await.is_ok() {
                let _ = rx.await;
            }
        }
    }
}

// --- T19: double buffer pool - encoder refills while the writer drains ----

enum PoolCmd {
    Frames(Job),
    Flush(oneshot::Sender<io::Result<()>>),
    Close(oneshot::Sender<()>),
}

struct Filled {
    bytes: Bytes,
    dones: Vec<oneshot::Sender<io::Result<()>>>,
    flushes: Vec<oneshot::Sender<io::Result<()>>>,
    close: Option<oneshot::Sender<()>>,
}

struct T19DoubleBuffer {
    tx: mpsc::Sender<PoolCmd>,
}

impl T19DoubleBuffer {
    fn new(half: Half) -> Self {
        let (tx, mut rx) = mpsc::channel(64);
        let (filled_tx, mut filled_rx) = mpsc::channel::<Filled>(2);
        let (empty_tx, mut empty_rx) = mpsc::channel::<BytesMut>(2);
        // Two buffers live in the pool; the encoder always owns one.
        let _ = empty_tx.try_send(BytesMut::with_capacity(32 * 1024));
        let _ = empty_tx.try_send(BytesMut::with_capacity(32 * 1024));
        tokio::spawn(async move {
            let mut buffer = BytesMut::with_capacity(32 * 1024);
            loop {
                let Some(first) = rx.recv().await else { break };
                let mut batch = Filled {
                    bytes: Bytes::new(),
                    dones: Vec::new(),
                    flushes: Vec::new(),
                    close: None,
                };
                let mut frames: Vec<OutFrame> = Vec::new();
                let push = |cmd: PoolCmd, frames: &mut Vec<OutFrame>, batch: &mut Filled| match cmd
                {
                    PoolCmd::Frames(job) => {
                        frames.extend(job.frames);
                        batch.dones.push(job.done);
                    }
                    PoolCmd::Flush(done) => batch.flushes.push(done),
                    PoolCmd::Close(done) => batch.close = Some(done),
                };
                push(first, &mut frames, &mut batch);
                while frames.len() < 128 {
                    match rx.try_recv() {
                        Ok(cmd) => push(cmd, &mut frames, &mut batch),
                        Err(_) => break,
                    }
                }
                encode_frames(&mut buffer, &frames);
                batch.bytes = buffer.split().freeze();
                let closing = batch.close.is_some();
                if filled_tx.send(batch).await.is_err() {
                    break;
                }
                if closing {
                    break;
                }
                // Take a returned buffer before encoding the next batch.
                match empty_rx.recv().await {
                    Some(empty) => buffer = empty,
                    None => break,
                }
            }
        });
        tokio::spawn(async move {
            let mut half = half;
            while let Some(batch) = filled_rx.recv().await {
                let result = async {
                    half.write_all(&batch.bytes).await?;
                    half.flush().await
                }
                .await;
                complete(batch.dones, &result);
                for done in batch.flushes {
                    let _ = done.send(
                        result
                            .as_ref()
                            .map(|_| ())
                            .map_err(|err| io::Error::new(err.kind(), err.to_string())),
                    );
                }
                if let Some(done) = batch.close {
                    let _ = half.shutdown().await;
                    let _ = done.send(());
                    break;
                }
                if result.is_err() {
                    break;
                }
                let mut recycled = BytesMut::from(&batch.bytes[..]);
                recycled.clear();
                let _ = empty_tx.try_send(recycled);
            }
        });
        Self { tx }
    }
}

impl MuxWriter for T19DoubleBuffer {
    fn write(&self, frames: &[OutFrame]) -> impl Future<Output = io::Result<()>> + Send {
        async move {
            let (done, rx) = oneshot::channel();
            self.tx
                .send(PoolCmd::Frames(Job {
                    frames: frames.to_vec(),
                    done,
                }))
                .await
                .map_err(|_| closed_error())?;
            rx.await.unwrap_or_else(|_| Err(closed_error()))
        }
    }

    fn flush(&self) -> impl Future<Output = io::Result<()>> + Send {
        async move {
            let (done, rx) = oneshot::channel();
            self.tx
                .send(PoolCmd::Flush(done))
                .await
                .map_err(|_| closed_error())?;
            rx.await.unwrap_or_else(|_| Err(closed_error()))
        }
    }

    fn close(&self) -> impl Future<Output = ()> + Send {
        async move {
            let (done, rx) = oneshot::channel();
            if self.tx.send(PoolCmd::Close(done)).await.is_ok() {
                let _ = rx.await;
            }
        }
    }
}

// --- T20: writer task hands frames to a BufWriter, the io layer batches ---

struct T20BufWriter {
    tx: mpsc::Sender<Cmd>,
}

impl T20BufWriter {
    fn new(half: Half) -> Self {
        let (tx, mut rx) = mpsc::channel(64);
        tokio::spawn(async move {
            let mut half = tokio::io::BufWriter::with_capacity(8 * 1024, half);
            let mut scratch = BytesMut::with_capacity(16 * 1024);
            loop {
                let Some(first) = rx.recv().await else { break };
                let mut drained = Drained::new();
                drained.push(first);
                while drained.frames.len() < 128 {
                    match rx.try_recv() {
                        Ok(cmd) => drained.push(cmd),
                        Err(_) => break,
                    }
                }
                let mut result = Ok(());
                for frame in &drained.frames {
                    encode_frames(&mut scratch, std::slice::from_ref(frame));
                    if let Err(err) = half.write_all(&scratch).await {
                        result = Err(err);
                        break;
                    }
                }
                if result.is_ok() {
                    result = half.flush().await;
                }
                complete(drained.dones, &result);
                if result.is_err() {
                    break;
                }
                for done in drained.flushes {
                    let _ = done.send(Ok(()));
                }
                if let Some(done) = drained.close {
                    let _ = half.shutdown().await;
                    let _ = done.send(());
                    break;
                }
            }
        });
        Self { tx }
    }
}

impl MuxWriter for T20BufWriter {
    fn write(&self, frames: &[OutFrame]) -> impl Future<Output = io::Result<()>> + Send {
        async move { send_job(&self.tx, frames).await }
    }

    fn flush(&self) -> impl Future<Output = io::Result<()>> + Send {
        async move {
            let (done, rx) = oneshot::channel();
            self.tx
                .send(Cmd::Flush(done))
                .await
                .map_err(|_| closed_error())?;
            rx.await.unwrap_or_else(|_| Err(closed_error()))
        }
    }

    fn close(&self) -> impl Future<Output = ()> + Send {
        async move {
            let (done, rx) = oneshot::channel();
            if self.tx.send(Cmd::Close(done)).await.is_ok() {
                let _ = rx.await;
            }
        }
    }
}

// --- T21: writer waits a short deadline to fill a batch -------------------

struct T21Deadline {
    tx: mpsc::Sender<Cmd>,
}

impl T21Deadline {
    fn new(half: Half) -> Self {
        let (tx, mut rx) = mpsc::channel(256);
        tokio::spawn(async move {
            let mut half = half;
            let mut scratch = BytesMut::with_capacity(64 * 1024);
            loop {
                let Some(first) = rx.recv().await else { break };
                let mut drained = Drained::new();
                drained.push(first);
                while drained.frames.len() < 256 {
                    match tokio::time::timeout(Duration::from_micros(50), rx.recv()).await {
                        Ok(Some(cmd)) => drained.push(cmd),
                        _ => break,
                    }
                }
                if drained.finish(&mut half, &mut scratch, true).await {
                    break;
                }
            }
        });
        Self { tx }
    }
}

impl MuxWriter for T21Deadline {
    fn write(&self, frames: &[OutFrame]) -> impl Future<Output = io::Result<()>> + Send {
        async move { send_job(&self.tx, frames).await }
    }

    fn flush(&self) -> impl Future<Output = io::Result<()>> + Send {
        async move {
            let (done, rx) = oneshot::channel();
            self.tx
                .send(Cmd::Flush(done))
                .await
                .map_err(|_| closed_error())?;
            rx.await.unwrap_or_else(|_| Err(closed_error()))
        }
    }

    fn close(&self) -> impl Future<Output = ()> + Send {
        async move {
            let (done, rx) = oneshot::channel();
            if self.tx.send(Cmd::Close(done)).await.is_ok() {
                let _ = rx.await;
            }
        }
    }
}

// --- T22: writer yields once so producers can fill the queue -------------

struct T22YieldBatch {
    tx: mpsc::Sender<Cmd>,
}

impl T22YieldBatch {
    fn new(half: Half) -> Self {
        let (tx, mut rx) = mpsc::channel(256);
        tokio::spawn(async move {
            let mut half = half;
            let mut scratch = BytesMut::with_capacity(64 * 1024);
            loop {
                let Some(first) = rx.recv().await else { break };
                let mut drained = Drained::new();
                drained.push(first);
                tokio::task::yield_now().await;
                while drained.frames.len() < 256 {
                    match rx.try_recv() {
                        Ok(cmd) => drained.push(cmd),
                        Err(_) => break,
                    }
                }
                if drained.finish(&mut half, &mut scratch, true).await {
                    break;
                }
            }
        });
        Self { tx }
    }
}

impl MuxWriter for T22YieldBatch {
    fn write(&self, frames: &[OutFrame]) -> impl Future<Output = io::Result<()>> + Send {
        async move { send_job(&self.tx, frames).await }
    }

    fn flush(&self) -> impl Future<Output = io::Result<()>> + Send {
        async move {
            let (done, rx) = oneshot::channel();
            self.tx
                .send(Cmd::Flush(done))
                .await
                .map_err(|_| closed_error())?;
            rx.await.unwrap_or_else(|_| Err(closed_error()))
        }
    }

    fn close(&self) -> impl Future<Output = ()> + Send {
        async move {
            let (done, rx) = oneshot::channel();
            if self.tx.send(Cmd::Close(done)).await.is_ok() {
                let _ = rx.await;
            }
        }
    }
}

// --- T23: completion by a written sequence number and Notify -------------

#[derive(Default)]
struct SeqState {
    next: AtomicU64,
    written: AtomicU64,
    failed: AtomicBool,
    notify: Notify,
}

struct SeqJob {
    frames: Vec<OutFrame>,
    seq: u64,
}

#[derive(Default)]
struct SeqDrained {
    frames: Vec<OutFrame>,
    max_seq: u64,
    flushes: Vec<oneshot::Sender<io::Result<()>>>,
    close: Option<oneshot::Sender<()>>,
}

impl SeqDrained {
    fn push(&mut self, cmd: SeqCmd) {
        match cmd {
            SeqCmd::Frames(job) => {
                self.max_seq = self.max_seq.max(job.seq);
                self.frames.extend(job.frames);
            }
            SeqCmd::Flush(done) => self.flushes.push(done),
            SeqCmd::Close(done) => self.close = Some(done),
        }
    }
}

enum SeqCmd {
    Frames(SeqJob),
    Flush(oneshot::Sender<io::Result<()>>),
    Close(oneshot::Sender<()>),
}

/// Waits until `seq` was written; wakes on every completed batch.
async fn wait_seq(state: &SeqState, seq: u64) -> io::Result<()> {
    loop {
        if state.written.load(Ordering::Acquire) > seq {
            return Ok(());
        }
        if state.failed.load(Ordering::Acquire) {
            return Err(closed_error());
        }
        let notified = state.notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if state.written.load(Ordering::Acquire) > seq {
            return Ok(());
        }
        if state.failed.load(Ordering::Acquire) {
            return Err(closed_error());
        }
        notified.await;
    }
}

struct T23NotifyCompletion {
    // The admission lock makes enqueue order equal sequence order, so the
    // written watermark cannot complete a frame that is still queued.
    tx: Mutex<mpsc::Sender<SeqCmd>>,
    state: Arc<SeqState>,
}

impl T23NotifyCompletion {
    fn new(half: Half) -> Self {
        let state = Arc::new(SeqState::default());
        let (tx, mut rx) = mpsc::channel(64);
        tokio::spawn({
            let state = Arc::clone(&state);
            async move {
                let mut half = half;
                let mut scratch = BytesMut::with_capacity(64 * 1024);
                loop {
                    let Some(first) = rx.recv().await else { break };
                    let mut drained = SeqDrained::default();
                    drained.push(first);
                    while drained.frames.len() < 256 {
                        match rx.try_recv() {
                            Ok(cmd) => drained.push(cmd),
                            Err(_) => break,
                        }
                    }
                    let SeqDrained {
                        frames,
                        max_seq,
                        flushes,
                        close,
                    } = drained;
                    let mut result = Ok(());
                    if !frames.is_empty() {
                        encode_frames(&mut scratch, &frames);
                        result = half.write_all(&scratch).await;
                        if result.is_ok() {
                            result = half.flush().await;
                        }
                    }
                    match &result {
                        Ok(()) => {
                            state.written.store(max_seq + 1, Ordering::Release);
                        }
                        Err(_) => state.failed.store(true, Ordering::Release),
                    }
                    state.notify.notify_waiters();
                    if result.is_err() {
                        break;
                    }
                    for done in flushes {
                        let _ = done.send(Ok(()));
                    }
                    if let Some(done) = close {
                        let _ = half.shutdown().await;
                        let _ = done.send(());
                        break;
                    }
                }
            }
        });
        Self {
            tx: Mutex::new(tx),
            state,
        }
    }
}

impl MuxWriter for T23NotifyCompletion {
    fn write(&self, frames: &[OutFrame]) -> impl Future<Output = io::Result<()>> + Send {
        async move {
            let seq;
            {
                let tx = self.tx.lock().await;
                seq = self.state.next.fetch_add(1, Ordering::AcqRel);
                tx.send(SeqCmd::Frames(SeqJob {
                    frames: frames.to_vec(),
                    seq,
                }))
                .await
                .map_err(|_| closed_error())?;
            }
            wait_seq(&self.state, seq).await
        }
    }

    fn flush(&self) -> impl Future<Output = io::Result<()>> + Send {
        async move {
            let (done, rx) = oneshot::channel();
            self.tx
                .lock()
                .await
                .send(SeqCmd::Flush(done))
                .await
                .map_err(|_| closed_error())?;
            rx.await.unwrap_or_else(|_| Err(closed_error()))
        }
    }

    fn close(&self) -> impl Future<Output = ()> + Send {
        async move {
            let (done, rx) = oneshot::channel();
            if self.tx.lock().await.send(SeqCmd::Close(done)).await.is_ok() {
                let _ = rx.await;
            }
        }
    }
}

// --- T24: completion by a watch channel of the written sequence ----------

struct T24WatchCompletion {
    tx: Mutex<mpsc::Sender<SeqCmd>>,
    written: tokio::sync::watch::Sender<u64>,
    next: AtomicU64,
}

impl T24WatchCompletion {
    fn new(half: Half) -> Self {
        let (written, _) = tokio::sync::watch::channel(0u64);
        let (tx, mut rx) = mpsc::channel(64);
        tokio::spawn({
            let written = written.clone();
            async move {
                let mut half = half;
                let mut scratch = BytesMut::with_capacity(64 * 1024);
                loop {
                    let Some(first) = rx.recv().await else { break };
                    let mut drained = SeqDrained::default();
                    drained.push(first);
                    while drained.frames.len() < 256 {
                        match rx.try_recv() {
                            Ok(cmd) => drained.push(cmd),
                            Err(_) => break,
                        }
                    }
                    let SeqDrained {
                        frames,
                        max_seq,
                        flushes,
                        close,
                    } = drained;
                    let mut result = Ok(());
                    if !frames.is_empty() {
                        encode_frames(&mut scratch, &frames);
                        result = half.write_all(&scratch).await;
                        if result.is_ok() {
                            result = half.flush().await;
                        }
                    }
                    let _ = written.send(match &result {
                        Ok(()) => max_seq + 1,
                        Err(_) => u64::MAX,
                    });
                    if result.is_err() {
                        break;
                    }
                    for done in flushes {
                        let _ = done.send(Ok(()));
                    }
                    if let Some(done) = close {
                        let _ = half.shutdown().await;
                        let _ = done.send(());
                        break;
                    }
                }
            }
        });
        Self {
            tx: Mutex::new(tx),
            written,
            next: AtomicU64::new(0),
        }
    }
}

impl MuxWriter for T24WatchCompletion {
    fn write(&self, frames: &[OutFrame]) -> impl Future<Output = io::Result<()>> + Send {
        async move {
            let mut rx = self.written.subscribe();
            let seq;
            {
                let tx = self.tx.lock().await;
                seq = self.next.fetch_add(1, Ordering::AcqRel);
                tx.send(SeqCmd::Frames(SeqJob {
                    frames: frames.to_vec(),
                    seq,
                }))
                .await
                .map_err(|_| closed_error())?;
            }
            loop {
                let value = *rx.borrow_and_update();
                if value > seq {
                    return Ok(());
                }
                if value == u64::MAX {
                    return Err(closed_error());
                }
                rx.changed().await.map_err(|_| closed_error())?;
            }
        }
    }

    fn flush(&self) -> impl Future<Output = io::Result<()>> + Send {
        async move {
            let (done, rx) = oneshot::channel();
            self.tx
                .lock()
                .await
                .send(SeqCmd::Flush(done))
                .await
                .map_err(|_| closed_error())?;
            rx.await.unwrap_or_else(|_| Err(closed_error()))
        }
    }

    fn close(&self) -> impl Future<Output = ()> + Send {
        async move {
            let (done, rx) = oneshot::channel();
            if self.tx.lock().await.send(SeqCmd::Close(done)).await.is_ok() {
                let _ = rx.await;
            }
        }
    }
}

// --- T25: control lane with priority, End waits for the session's data ----

type PendingMap = Arc<Mutex<std::collections::HashMap<u16, usize>>>;

struct T25Priority {
    data: mpsc::Sender<Cmd>,
    control: mpsc::Sender<Cmd>,
    pending: PendingMap,
}

impl T25Priority {
    fn new(half: Half) -> Self {
        let (data_tx, mut data_rx) = mpsc::channel(256);
        let (control_tx, mut control_rx) = mpsc::channel(64);
        let pending: PendingMap = Arc::new(Mutex::new(std::collections::HashMap::new()));
        tokio::spawn({
            let pending = Arc::clone(&pending);
            async move {
                let mut half = half;
                let mut scratch = BytesMut::with_capacity(64 * 1024);
                let mut held: Vec<(OutFrame, oneshot::Sender<io::Result<()>>)> = Vec::new();
                let mut control_budget = 8;
                loop {
                    let mut drained = Drained::new();
                    let mut from_control = false;
                    tokio::select! {
                        biased;
                        cmd = control_rx.recv(), if control_budget > 0 => {
                            let Some(cmd) = cmd else { break };
                            from_control = true;
                            control_budget -= 1;
                            drained.push(cmd);
                        }
                        cmd = data_rx.recv() => {
                            let Some(cmd) = cmd else { break };
                            drained.push(cmd);
                        }
                    }
                    if from_control {
                        // An End whose session still has queued data waits.
                        let mut keep = Vec::new();
                        let mut dones = std::mem::take(&mut drained.dones);
                        for frame in drained.frames.drain(..) {
                            let waiting = frame.status == STATUS_END
                                && pending.lock().await.contains_key(&frame.session);
                            if waiting {
                                held.push((frame, dones.remove(0)));
                            } else {
                                keep.push(frame);
                            }
                        }
                        drained.frames = keep;
                        drained.dones = dones;
                    } else {
                        // Data went through: release held control frames.
                        let mut map = pending.lock().await;
                        for frame in &drained.frames {
                            if let Some(count) = map.get_mut(&frame.session) {
                                *count = count.saturating_sub(1);
                                if *count == 0 {
                                    map.remove(&frame.session);
                                }
                            }
                        }
                        drop(map);
                        let mut still = Vec::new();
                        for (frame, done) in held.drain(..) {
                            if pending.lock().await.contains_key(&frame.session) {
                                still.push((frame, done));
                            } else {
                                drained.frames.push(frame);
                                drained.dones.push(done);
                            }
                        }
                        held = still;
                        control_budget = 8;
                    }
                    if drained.finish(&mut half, &mut scratch, true).await {
                        break;
                    }
                }
            }
        });
        Self {
            data: data_tx,
            control: control_tx,
            pending,
        }
    }
}

impl MuxWriter for T25Priority {
    fn write(&self, frames: &[OutFrame]) -> impl Future<Output = io::Result<()>> + Send {
        async move {
            let mut data: Vec<OutFrame> = Vec::new();
            let mut control: Vec<OutFrame> = Vec::new();
            for frame in frames {
                match frame.status {
                    STATUS_END | STATUS_KEEPALIVE => control.push(frame.clone()),
                    _ => data.push(frame.clone()),
                }
            }
            if !data.is_empty() {
                let session = data[0].session;
                *self.pending.lock().await.entry(session).or_insert(0) += data.len();
                let (done, rx) = oneshot::channel();
                self.data
                    .send(Cmd::Frames(Job { frames: data, done }))
                    .await
                    .map_err(|_| closed_error())?;
                rx.await.unwrap_or_else(|_| Err(closed_error()))?;
            }
            if !control.is_empty() {
                let (done, rx) = oneshot::channel();
                self.control
                    .send(Cmd::Frames(Job {
                        frames: control,
                        done,
                    }))
                    .await
                    .map_err(|_| closed_error())?;
                rx.await.unwrap_or_else(|_| Err(closed_error()))?;
            }
            Ok(())
        }
    }

    fn flush(&self) -> impl Future<Output = io::Result<()>> + Send {
        async move {
            let (done, rx) = oneshot::channel();
            self.control
                .send(Cmd::Flush(done))
                .await
                .map_err(|_| closed_error())?;
            rx.await.unwrap_or_else(|_| Err(closed_error()))
        }
    }

    fn close(&self) -> impl Future<Output = ()> + Send {
        async move {
            let (done, rx) = oneshot::channel();
            if self.control.send(Cmd::Close(done)).await.is_ok() {
                let _ = rx.await;
            }
        }
    }
}

// --- T26: two lanes, strict alternation between control and data --------

struct T26TwoLane {
    data: mpsc::Sender<Cmd>,
    control: mpsc::Sender<Cmd>,
}

impl T26TwoLane {
    fn new(half: Half) -> Self {
        let (data_tx, mut data_rx) = mpsc::channel(256);
        let (control_tx, mut control_rx) = mpsc::channel(64);
        tokio::spawn(async move {
            let mut half = half;
            let mut scratch = BytesMut::with_capacity(64 * 1024);
            let mut control_turn = true;
            loop {
                let mut drained = Drained::new();
                let limit = if control_turn { 8 } else { 64 };
                if control_turn {
                    tokio::select! {
                        cmd = control_rx.recv() => {
                            let Some(cmd) = cmd else { break };
                            drained.push(cmd);
                            while drained.frames.len() < limit {
                                match control_rx.try_recv() {
                                    Ok(cmd) => drained.push(cmd),
                                    Err(_) => break,
                                }
                            }
                        }
                        cmd = data_rx.recv() => {
                            let Some(cmd) = cmd else { break };
                            drained.push(cmd);
                            while drained.frames.len() < 64 {
                                match data_rx.try_recv() {
                                    Ok(cmd) => drained.push(cmd),
                                    Err(_) => break,
                                }
                            }
                        }
                    }
                } else {
                    tokio::select! {
                        cmd = data_rx.recv() => {
                            let Some(cmd) = cmd else { break };
                            drained.push(cmd);
                            while drained.frames.len() < limit {
                                match data_rx.try_recv() {
                                    Ok(cmd) => drained.push(cmd),
                                    Err(_) => break,
                                }
                            }
                        }
                        cmd = control_rx.recv() => {
                            let Some(cmd) = cmd else { break };
                            drained.push(cmd);
                            while drained.frames.len() < 8 {
                                match control_rx.try_recv() {
                                    Ok(cmd) => drained.push(cmd),
                                    Err(_) => break,
                                }
                            }
                        }
                    }
                }
                control_turn = !control_turn;
                if drained.finish(&mut half, &mut scratch, true).await {
                    break;
                }
            }
        });
        Self {
            data: data_tx,
            control: control_tx,
        }
    }

    async fn submit(tx: &mpsc::Sender<Cmd>, frames: &[OutFrame]) -> io::Result<()> {
        let (done, rx) = oneshot::channel();
        tx.send(Cmd::Frames(Job {
            frames: frames.to_vec(),
            done,
        }))
        .await
        .map_err(|_| closed_error())?;
        rx.await.unwrap_or_else(|_| Err(closed_error()))
    }
}

impl MuxWriter for T26TwoLane {
    fn write(&self, frames: &[OutFrame]) -> impl Future<Output = io::Result<()>> + Send {
        async move {
            let mut data: Vec<OutFrame> = Vec::new();
            let mut control: Vec<OutFrame> = Vec::new();
            for frame in frames {
                match frame.status {
                    STATUS_END | STATUS_KEEPALIVE => control.push(frame.clone()),
                    _ => data.push(frame.clone()),
                }
            }
            if !data.is_empty() {
                Self::submit(&self.data, &data).await?;
            }
            if !control.is_empty() {
                Self::submit(&self.control, &control).await?;
            }
            Ok(())
        }
    }

    fn flush(&self) -> impl Future<Output = io::Result<()>> + Send {
        async move {
            let (done, rx) = oneshot::channel();
            self.control
                .send(Cmd::Flush(done))
                .await
                .map_err(|_| closed_error())?;
            rx.await.unwrap_or_else(|_| Err(closed_error()))
        }
    }

    fn close(&self) -> impl Future<Output = ()> + Send {
        async move {
            let (done, rx) = oneshot::channel();
            if self.control.send(Cmd::Close(done)).await.is_ok() {
                let _ = rx.await;
            }
        }
    }
}

struct Job {
    frames: Vec<OutFrame>,
    done: oneshot::Sender<io::Result<()>>,
}

enum Cmd {
    Frames(Job),
    Flush(oneshot::Sender<io::Result<()>>),
    Close(oneshot::Sender<()>),
}

/// Submits frames and waits for the writer task to finish them.
async fn send_job(tx: &mpsc::Sender<Cmd>, frames: &[OutFrame]) -> io::Result<()> {
    let (done, rx) = oneshot::channel();
    tx.send(Cmd::Frames(Job {
        frames: frames.to_vec(),
        done,
    }))
    .await
    .map_err(|_| closed_error())?;
    rx.await.unwrap_or_else(|_| Err(closed_error()))
}

fn encode_frames(out: &mut BytesMut, frames: &[OutFrame]) {
    out.clear();
    for frame in frames {
        encode_frame(out, frame);
    }
}

/// Hands one shared result to many waiters (an `io::Error` is not `Clone`).
fn complete(dones: Vec<oneshot::Sender<io::Result<()>>>, result: &io::Result<()>) {
    match result {
        Ok(()) => {
            for done in dones {
                let _ = done.send(Ok(()));
            }
        }
        Err(err) => {
            let kind = err.kind();
            let message = err.to_string();
            for done in dones {
                let _ = done.send(Err(io::Error::new(kind, message.clone())));
            }
        }
    }
}

/// Writes a drained batch of jobs as one physical write and completes them.
async fn write_jobs(half: &mut Half, scratch: &mut BytesMut, jobs: Vec<Job>) -> io::Result<()> {
    let mut frames = Vec::new();
    let mut dones = Vec::new();
    for job in jobs {
        frames.extend(job.frames);
        dones.push(job.done);
    }
    encode_frames(scratch, &frames);
    let result = async {
        half.write_all(scratch).await?;
        half.flush().await
    }
    .await;
    complete(dones, &result);
    result
}

/// Encodes `frames` as separate headers and payloads and writes them vectored.
async fn writev_frames(
    half: &mut Half,
    headers: &mut BytesMut,
    frames: &[OutFrame],
) -> io::Result<()> {
    headers.clear();
    let mut spans = Vec::with_capacity(frames.len());
    let mut payloads = Vec::with_capacity(frames.len());
    let mut has_payload = Vec::with_capacity(frames.len());
    for frame in frames {
        let start = headers.len();
        encode_header(headers, frame);
        spans.push((start, headers.len()));
        let data = frame.option & OPTION_DATA != 0;
        has_payload.push(data);
        payloads.push(if data {
            frame.payload.clone()
        } else {
            Bytes::new()
        });
    }
    let mut slices = Vec::with_capacity(frames.len() * 2);
    for index in 0..frames.len() {
        let (start, end) = spans[index];
        slices.push(IoSlice::new(&headers[start..end]));
        if has_payload[index] {
            slices.push(IoSlice::new(&payloads[index]));
        }
    }
    write_all_vectored(half, &mut slices).await
}

/// Drains commands collected by a writer task into frames, flush and close.
struct Drained {
    frames: Vec<OutFrame>,
    dones: Vec<oneshot::Sender<io::Result<()>>>,
    flushes: Vec<oneshot::Sender<io::Result<()>>>,
    close: Option<oneshot::Sender<()>>,
}

impl Drained {
    fn new() -> Self {
        Self {
            frames: Vec::new(),
            dones: Vec::new(),
            flushes: Vec::new(),
            close: None,
        }
    }

    fn push(&mut self, cmd: Cmd) {
        match cmd {
            Cmd::Frames(job) => {
                self.frames.extend(job.frames);
                self.dones.push(job.done);
            }
            Cmd::Flush(done) => self.flushes.push(done),
            Cmd::Close(done) => self.close = Some(done),
        }
    }

    /// Writes the collected frames, then serves flush/close. Returns whether
    /// the writer task should stop.
    async fn finish(self, half: &mut Half, scratch: &mut BytesMut, flush_frames: bool) -> bool {
        if !self.frames.is_empty() {
            encode_frames(scratch, &self.frames);
            let mut result = half.write_all(scratch).await;
            if result.is_ok() && flush_frames {
                result = half.flush().await;
            }
            complete(self.dones, &result);
            if result.is_err() {
                return true;
            }
        }
        if !self.flushes.is_empty() {
            let result = half.flush().await;
            for done in self.flushes {
                let _ = done.send(
                    result
                        .as_ref()
                        .map(|_| ())
                        .map_err(|err| io::Error::new(err.kind(), err.to_string())),
                );
            }
        }
        if let Some(done) = self.close {
            let _ = half.shutdown().await;
            let _ = done.send(());
            return true;
        }
        false
    }
}

// --- T07: rendezvous channel, one frame at a time, write+flush each --------

struct T07Serial {
    tx: mpsc::Sender<Cmd>,
}

impl T07Serial {
    fn new(half: Half) -> Self {
        let (tx, mut rx) = mpsc::channel(1);
        tokio::spawn(async move {
            let mut half = half;
            let mut scratch = BytesMut::with_capacity(16 * 1024);
            loop {
                let Some(cmd) = rx.recv().await else { break };
                let mut drained = Drained::new();
                drained.push(cmd);
                if drained.finish(&mut half, &mut scratch, true).await {
                    break;
                }
            }
        });
        Self { tx }
    }
}

impl MuxWriter for T07Serial {
    fn write(&self, frames: &[OutFrame]) -> impl Future<Output = io::Result<()>> + Send {
        async move { send_job(&self.tx, frames).await }
    }

    fn flush(&self) -> impl Future<Output = io::Result<()>> + Send {
        async move {
            let (done, rx) = oneshot::channel();
            self.tx
                .send(Cmd::Flush(done))
                .await
                .map_err(|_| closed_error())?;
            rx.await.unwrap_or_else(|_| Err(closed_error()))
        }
    }

    fn close(&self) -> impl Future<Output = ()> + Send {
        async move {
            let (done, rx) = oneshot::channel();
            if self.tx.send(Cmd::Close(done)).await.is_ok() {
                let _ = rx.await;
            }
        }
    }
}

// --- T08: bounded channel, drain everything queued into one write ---------

struct T08DrainAll {
    tx: mpsc::Sender<Cmd>,
}

impl T08DrainAll {
    fn new(half: Half) -> Self {
        let (tx, mut rx) = mpsc::channel(64);
        tokio::spawn(async move {
            let mut half = half;
            let mut scratch = BytesMut::with_capacity(64 * 1024);
            loop {
                let Some(first) = rx.recv().await else { break };
                let mut drained = Drained::new();
                drained.push(first);
                while drained.frames.len() < 512 {
                    match rx.try_recv() {
                        Ok(cmd) => drained.push(cmd),
                        Err(_) => break,
                    }
                }
                if drained.finish(&mut half, &mut scratch, true).await {
                    break;
                }
            }
        });
        Self { tx }
    }
}

impl MuxWriter for T08DrainAll {
    fn write(&self, frames: &[OutFrame]) -> impl Future<Output = io::Result<()>> + Send {
        async move { send_job(&self.tx, frames).await }
    }

    fn flush(&self) -> impl Future<Output = io::Result<()>> + Send {
        async move {
            let (done, rx) = oneshot::channel();
            self.tx
                .send(Cmd::Flush(done))
                .await
                .map_err(|_| closed_error())?;
            rx.await.unwrap_or_else(|_| Err(closed_error()))
        }
    }

    fn close(&self) -> impl Future<Output = ()> + Send {
        async move {
            let (done, rx) = oneshot::channel();
            if self.tx.send(Cmd::Close(done)).await.is_ok() {
                let _ = rx.await;
            }
        }
    }
}

// --- T09: larger channel, recv_many picks up to 64 commands per wake -------

struct T09RecvMany {
    tx: mpsc::Sender<Cmd>,
}

impl T09RecvMany {
    fn new(half: Half) -> Self {
        let (tx, mut rx) = mpsc::channel(256);
        tokio::spawn(async move {
            let mut half = half;
            let mut scratch = BytesMut::with_capacity(64 * 1024);
            let mut cmds = Vec::with_capacity(64);
            loop {
                cmds.clear();
                if rx.recv_many(&mut cmds, 64).await == 0 {
                    break;
                }
                let mut drained = Drained::new();
                for cmd in cmds.drain(..) {
                    drained.push(cmd);
                }
                if drained.finish(&mut half, &mut scratch, true).await {
                    break;
                }
            }
        });
        Self { tx }
    }
}

impl MuxWriter for T09RecvMany {
    fn write(&self, frames: &[OutFrame]) -> impl Future<Output = io::Result<()>> + Send {
        async move { send_job(&self.tx, frames).await }
    }

    fn flush(&self) -> impl Future<Output = io::Result<()>> + Send {
        async move {
            let (done, rx) = oneshot::channel();
            self.tx
                .send(Cmd::Flush(done))
                .await
                .map_err(|_| closed_error())?;
            rx.await.unwrap_or_else(|_| Err(closed_error()))
        }
    }

    fn close(&self) -> impl Future<Output = ()> + Send {
        async move {
            let (done, rx) = oneshot::channel();
            if self.tx.send(Cmd::Close(done)).await.is_ok() {
                let _ = rx.await;
            }
        }
    }
}

// --- T10: unbounded channel, drain everything ------------------------------

struct T10Unbounded {
    tx: mpsc::UnboundedSender<Cmd>,
}

impl T10Unbounded {
    fn new(half: Half) -> Self {
        let (tx, mut rx) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            let mut half = half;
            let mut scratch = BytesMut::with_capacity(64 * 1024);
            loop {
                let Some(first) = rx.recv().await else { break };
                let mut drained = Drained::new();
                drained.push(first);
                while drained.frames.len() < 512 {
                    match rx.try_recv() {
                        Ok(cmd) => drained.push(cmd),
                        Err(_) => break,
                    }
                }
                if drained.finish(&mut half, &mut scratch, true).await {
                    break;
                }
            }
        });
        Self { tx }
    }
}

impl MuxWriter for T10Unbounded {
    fn write(&self, frames: &[OutFrame]) -> impl Future<Output = io::Result<()>> + Send {
        async move {
            let (done, rx) = oneshot::channel();
            self.tx
                .send(Cmd::Frames(Job {
                    frames: frames.to_vec(),
                    done,
                }))
                .map_err(|_| closed_error())?;
            rx.await.unwrap_or_else(|_| Err(closed_error()))
        }
    }

    fn flush(&self) -> impl Future<Output = io::Result<()>> + Send {
        async move {
            let (done, rx) = oneshot::channel();
            self.tx.send(Cmd::Flush(done)).map_err(|_| closed_error())?;
            rx.await.unwrap_or_else(|_| Err(closed_error()))
        }
    }

    fn close(&self) -> impl Future<Output = ()> + Send {
        async move {
            let (done, rx) = oneshot::channel();
            if self.tx.send(Cmd::Close(done)).is_ok() {
                let _ = rx.await;
            }
        }
    }
}

// --- T11: cooperative batching by a byte budget ---------------------------

struct T11ByteBudget {
    tx: mpsc::Sender<Cmd>,
}

impl T11ByteBudget {
    fn new(half: Half) -> Self {
        let (tx, mut rx) = mpsc::channel(256);
        tokio::spawn(async move {
            let mut half = half;
            let mut scratch = BytesMut::with_capacity(64 * 1024);
            loop {
                let Some(first) = rx.recv().await else { break };
                let mut drained = Drained::new();
                drained.push(first);
                let mut budget: usize = drained.frames.iter().map(OutFrame::wire_len).sum();
                while budget < 64 * 1024 {
                    match rx.try_recv() {
                        Ok(cmd) => {
                            let before = drained.frames.len();
                            drained.push(cmd);
                            budget += drained.frames[before..]
                                .iter()
                                .map(OutFrame::wire_len)
                                .sum::<usize>();
                        }
                        Err(_) => break,
                    }
                }
                if drained.finish(&mut half, &mut scratch, true).await {
                    break;
                }
            }
        });
        Self { tx }
    }
}

impl MuxWriter for T11ByteBudget {
    fn write(&self, frames: &[OutFrame]) -> impl Future<Output = io::Result<()>> + Send {
        async move { send_job(&self.tx, frames).await }
    }

    fn flush(&self) -> impl Future<Output = io::Result<()>> + Send {
        async move {
            let (done, rx) = oneshot::channel();
            self.tx
                .send(Cmd::Flush(done))
                .await
                .map_err(|_| closed_error())?;
            rx.await.unwrap_or_else(|_| Err(closed_error()))
        }
    }

    fn close(&self) -> impl Future<Output = ()> + Send {
        async move {
            let (done, rx) = oneshot::channel();
            if self.tx.send(Cmd::Close(done)).await.is_ok() {
                let _ = rx.await;
            }
        }
    }
}

// --- T12: cooperative batching by a frame-count budget --------------------

struct T12FrameBudget {
    tx: mpsc::Sender<Cmd>,
}

impl T12FrameBudget {
    fn new(half: Half) -> Self {
        let (tx, mut rx) = mpsc::channel(256);
        tokio::spawn(async move {
            let mut half = half;
            let mut scratch = BytesMut::with_capacity(64 * 1024);
            loop {
                let Some(first) = rx.recv().await else { break };
                let mut drained = Drained::new();
                drained.push(first);
                while drained.frames.len() < 32 {
                    match rx.try_recv() {
                        Ok(cmd) => drained.push(cmd),
                        Err(_) => break,
                    }
                }
                if drained.finish(&mut half, &mut scratch, true).await {
                    break;
                }
            }
        });
        Self { tx }
    }
}

impl MuxWriter for T12FrameBudget {
    fn write(&self, frames: &[OutFrame]) -> impl Future<Output = io::Result<()>> + Send {
        async move { send_job(&self.tx, frames).await }
    }

    fn flush(&self) -> impl Future<Output = io::Result<()>> + Send {
        async move {
            let (done, rx) = oneshot::channel();
            self.tx
                .send(Cmd::Flush(done))
                .await
                .map_err(|_| closed_error())?;
            rx.await.unwrap_or_else(|_| Err(closed_error()))
        }
    }

    fn close(&self) -> impl Future<Output = ()> + Send {
        async move {
            let (done, rx) = oneshot::channel();
            if self.tx.send(Cmd::Close(done)).await.is_ok() {
                let _ = rx.await;
            }
        }
    }
}

// --- T13: vectored write, headers and payloads kept separate ---------------

/// Writes every iovec completely, advancing on partial writes.
async fn write_all_vectored(half: &mut Half, mut slices: &mut [IoSlice<'_>]) -> io::Result<()> {
    while !slices.is_empty() {
        let written = half.write_vectored(slices).await?;
        if written == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "vectored write made no progress",
            ));
        }
        IoSlice::advance_slices(&mut slices, written);
    }
    Ok(())
}

struct T13Writev {
    tx: mpsc::Sender<Cmd>,
}

impl T13Writev {
    fn new(half: Half) -> Self {
        let (tx, mut rx) = mpsc::channel(64);
        tokio::spawn(async move {
            let mut half = half;
            let mut headers = BytesMut::with_capacity(16 * 1024);
            loop {
                let Some(first) = rx.recv().await else { break };
                let mut drained = Drained::new();
                drained.push(first);
                while drained.frames.len() < 32 {
                    match rx.try_recv() {
                        Ok(cmd) => drained.push(cmd),
                        Err(_) => break,
                    }
                }
                headers.clear();
                let mut spans: Vec<(usize, usize)> = Vec::with_capacity(drained.frames.len());
                let mut payloads: Vec<Bytes> = Vec::with_capacity(drained.frames.len());
                let mut has_payload: Vec<bool> = Vec::with_capacity(drained.frames.len());
                for frame in &drained.frames {
                    let start = headers.len();
                    encode_header(&mut headers, frame);
                    spans.push((start, headers.len()));
                    let data = frame.option & OPTION_DATA != 0;
                    has_payload.push(data);
                    payloads.push(if data {
                        frame.payload.clone()
                    } else {
                        Bytes::new()
                    });
                }
                let mut order: Vec<(usize, bool)> = Vec::with_capacity(spans.len() * 2);
                for (index, has) in has_payload.iter().enumerate() {
                    order.push((index, true));
                    if *has {
                        order.push((index, false));
                    }
                }
                let mut slices: Vec<IoSlice<'_>> = Vec::with_capacity(order.len());
                for (index, header) in order {
                    if header {
                        let (start, end) = spans[index];
                        slices.push(IoSlice::new(&headers[start..end]));
                    } else {
                        slices.push(IoSlice::new(&payloads[index]));
                    }
                }
                let mut result = write_all_vectored(&mut half, &mut slices).await;
                if result.is_ok() {
                    result = half.flush().await;
                }
                complete(drained.dones, &result);
                if result.is_err() {
                    break;
                }
                for done in drained.flushes {
                    let _ = done.send(Ok(()));
                }
                if let Some(done) = drained.close {
                    let _ = half.shutdown().await;
                    let _ = done.send(());
                    break;
                }
            }
        });
        Self { tx }
    }
}

impl MuxWriter for T13Writev {
    fn write(&self, frames: &[OutFrame]) -> impl Future<Output = io::Result<()>> + Send {
        async move { send_job(&self.tx, frames).await }
    }

    fn flush(&self) -> impl Future<Output = io::Result<()>> + Send {
        async move {
            let (done, rx) = oneshot::channel();
            self.tx
                .send(Cmd::Flush(done))
                .await
                .map_err(|_| closed_error())?;
            rx.await.unwrap_or_else(|_| Err(closed_error()))
        }
    }

    fn close(&self) -> impl Future<Output = ()> + Send {
        async move {
            let (done, rx) = oneshot::channel();
            if self.tx.send(Cmd::Close(done)).await.is_ok() {
                let _ = rx.await;
            }
        }
    }
}

// --- T14: vectored write without a flush per batch ------------------------

struct T14WritevNoFlush {
    tx: mpsc::Sender<Cmd>,
}

impl T14WritevNoFlush {
    fn new(half: Half) -> Self {
        let (tx, mut rx) = mpsc::channel(64);
        tokio::spawn(async move {
            let mut half = half;
            let mut headers = BytesMut::with_capacity(16 * 1024);
            loop {
                let Some(first) = rx.recv().await else { break };
                let mut drained = Drained::new();
                drained.push(first);
                while drained.frames.len() < 32 {
                    match rx.try_recv() {
                        Ok(cmd) => drained.push(cmd),
                        Err(_) => break,
                    }
                }
                headers.clear();
                let mut spans: Vec<(usize, usize)> = Vec::with_capacity(drained.frames.len());
                let mut payloads: Vec<Bytes> = Vec::with_capacity(drained.frames.len());
                let mut has_payload: Vec<bool> = Vec::with_capacity(drained.frames.len());
                for frame in &drained.frames {
                    let start = headers.len();
                    encode_header(&mut headers, frame);
                    spans.push((start, headers.len()));
                    let data = frame.option & OPTION_DATA != 0;
                    has_payload.push(data);
                    payloads.push(if data {
                        frame.payload.clone()
                    } else {
                        Bytes::new()
                    });
                }
                let mut order: Vec<(usize, bool)> = Vec::with_capacity(spans.len() * 2);
                for (index, has) in has_payload.iter().enumerate() {
                    order.push((index, true));
                    if *has {
                        order.push((index, false));
                    }
                }
                let mut slices: Vec<IoSlice<'_>> = Vec::with_capacity(order.len());
                for (index, header) in order {
                    if header {
                        let (start, end) = spans[index];
                        slices.push(IoSlice::new(&headers[start..end]));
                    } else {
                        slices.push(IoSlice::new(&payloads[index]));
                    }
                }
                let result = write_all_vectored(&mut half, &mut slices).await;
                complete(drained.dones, &result);
                if result.is_err() {
                    break;
                }
                if !drained.flushes.is_empty() {
                    let result = half.flush().await;
                    for done in drained.flushes {
                        let _ = done.send(
                            result
                                .as_ref()
                                .map(|_| ())
                                .map_err(|err| io::Error::new(err.kind(), err.to_string())),
                        );
                    }
                }
                if let Some(done) = drained.close {
                    let _ = half.shutdown().await;
                    let _ = done.send(());
                    break;
                }
            }
        });
        Self { tx }
    }
}

impl MuxWriter for T14WritevNoFlush {
    fn write(&self, frames: &[OutFrame]) -> impl Future<Output = io::Result<()>> + Send {
        async move { send_job(&self.tx, frames).await }
    }

    fn flush(&self) -> impl Future<Output = io::Result<()>> + Send {
        async move {
            let (done, rx) = oneshot::channel();
            self.tx
                .send(Cmd::Flush(done))
                .await
                .map_err(|_| closed_error())?;
            rx.await.unwrap_or_else(|_| Err(closed_error()))
        }
    }

    fn close(&self) -> impl Future<Output = ()> + Send {
        async move {
            let (done, rx) = oneshot::channel();
            if self.tx.send(Cmd::Close(done)).await.is_ok() {
                let _ = rx.await;
            }
        }
    }
}

// --- T27: per-session queues and a round-robin ready map -----------------

#[derive(Default)]
struct SessionMap {
    queues: std::collections::HashMap<u16, VecDeque<Job>>,
    ready: VecDeque<u16>,
    flushes: VecDeque<oneshot::Sender<io::Result<()>>>,
    close: Option<oneshot::Sender<()>>,
}

struct T27SessionReadyMap {
    shared: Arc<Mutex<SessionMap>>,
    notify: Arc<Notify>,
}

impl T27SessionReadyMap {
    fn new(half: Half) -> Self {
        let shared = Arc::new(Mutex::new(SessionMap::default()));
        let notify = Arc::new(Notify::new());
        tokio::spawn({
            let shared = Arc::clone(&shared);
            let notify = Arc::clone(&notify);
            async move {
                let mut half = half;
                let mut scratch = BytesMut::with_capacity(64 * 1024);
                loop {
                    notify.notified().await;
                    loop {
                        let (jobs, flushes, close) = {
                            let mut map = shared.lock().await;
                            if let Some(id) = map.ready.pop_front() {
                                let queue = map.queues.get_mut(&id).expect("ready session");
                                let mut jobs = Vec::new();
                                while jobs.len() < 8 {
                                    match queue.pop_front() {
                                        Some(job) => jobs.push(job),
                                        None => break,
                                    }
                                }
                                if queue.is_empty() {
                                    map.queues.remove(&id);
                                } else {
                                    map.ready.push_back(id);
                                }
                                (jobs, Vec::new(), None)
                            } else {
                                (
                                    Vec::new(),
                                    map.flushes.drain(..).collect(),
                                    map.close.take(),
                                )
                            }
                        };
                        let idle = jobs.is_empty() && flushes.is_empty() && close.is_none();
                        if !jobs.is_empty() {
                            let mut frames = Vec::new();
                            let mut dones = Vec::new();
                            for job in jobs {
                                frames.extend(job.frames);
                                dones.push(job.done);
                            }
                            encode_frames(&mut scratch, &frames);
                            let result = async {
                                half.write_all(&scratch).await?;
                                half.flush().await
                            }
                            .await;
                            complete(dones, &result);
                            if result.is_err() {
                                return;
                            }
                        }
                        for done in flushes {
                            let _ = done.send(Ok(()));
                        }
                        if let Some(done) = close {
                            let _ = half.shutdown().await;
                            let _ = done.send(());
                            return;
                        }
                        if idle {
                            break;
                        }
                    }
                }
            }
        });
        Self { shared, notify }
    }
}

impl MuxWriter for T27SessionReadyMap {
    fn write(&self, frames: &[OutFrame]) -> impl Future<Output = io::Result<()>> + Send {
        async move {
            let (done, rx) = oneshot::channel();
            let id = frames[0].session;
            {
                let mut map = self.shared.lock().await;
                let entry = map.queues.entry(id).or_default();
                let was_empty = entry.is_empty();
                entry.push_back(Job {
                    frames: frames.to_vec(),
                    done,
                });
                if was_empty {
                    map.ready.push_back(id);
                }
            }
            self.notify.notify_one();
            rx.await.unwrap_or_else(|_| Err(closed_error()))
        }
    }

    fn flush(&self) -> impl Future<Output = io::Result<()>> + Send {
        async move {
            let (done, rx) = oneshot::channel();
            self.shared.lock().await.flushes.push_back(done);
            self.notify.notify_one();
            rx.await.unwrap_or_else(|_| Err(closed_error()))
        }
    }

    fn close(&self) -> impl Future<Output = ()> + Send {
        async move {
            let (done, rx) = oneshot::channel();
            self.shared.lock().await.close = Some(done);
            self.notify.notify_one();
            let _ = rx.await;
        }
    }
}

// --- T28: per-session queues in a slab, ready set as an atomic bitmap -----

const SLOTS: usize = 128;

struct Control {
    flushes: VecDeque<oneshot::Sender<io::Result<()>>>,
    close: Option<oneshot::Sender<()>>,
}

struct T28SessionBitmap {
    slots: Arc<Vec<Mutex<VecDeque<Job>>>>,
    ready: Arc<[AtomicU64; 2]>,
    control: Arc<Mutex<Control>>,
    notify: Arc<Notify>,
}

impl T28SessionBitmap {
    fn new(half: Half) -> Self {
        let slots: Arc<Vec<Mutex<VecDeque<Job>>>> =
            Arc::new((0..SLOTS).map(|_| Mutex::new(VecDeque::new())).collect());
        let ready: Arc<[AtomicU64; 2]> = Arc::new([AtomicU64::new(0), AtomicU64::new(0)]);
        let control = Arc::new(Mutex::new(Control {
            flushes: VecDeque::new(),
            close: None,
        }));
        let notify = Arc::new(Notify::new());
        tokio::spawn({
            let slots = Arc::clone(&slots);
            let ready = Arc::clone(&ready);
            let control = Arc::clone(&control);
            let notify = Arc::clone(&notify);
            async move {
                let mut half = half;
                let mut scratch = BytesMut::with_capacity(64 * 1024);
                loop {
                    notify.notified().await;
                    loop {
                        let mut found = None;
                        'words: for word in 0..2 {
                            let mut bits = ready[word].load(Ordering::Acquire);
                            while bits != 0 {
                                let index = word * 64 + bits.trailing_zeros() as usize;
                                let mask = 1u64 << (index % 64);
                                if ready[word]
                                    .compare_exchange(
                                        bits,
                                        bits & !mask,
                                        Ordering::AcqRel,
                                        Ordering::Acquire,
                                    )
                                    .is_ok()
                                {
                                    found = Some(index);
                                    break 'words;
                                }
                                bits = ready[word].load(Ordering::Acquire);
                            }
                        }
                        let Some(index) = found else {
                            let mut control = control.lock().await;
                            let flushes: Vec<_> = control.flushes.drain(..).collect();
                            let close = control.close.take();
                            drop(control);
                            for done in flushes {
                                let _ = done.send(Ok(()));
                            }
                            if let Some(done) = close {
                                let _ = half.shutdown().await;
                                let _ = done.send(());
                                return;
                            }
                            break;
                        };
                        let mut queue = slots[index].lock().await;
                        let mut jobs = Vec::new();
                        while jobs.len() < 8 {
                            match queue.pop_front() {
                                Some(job) => jobs.push(job),
                                None => break,
                            }
                        }
                        if !queue.is_empty() {
                            ready[index / 64].fetch_or(1 << (index % 64), Ordering::Release);
                        }
                        drop(queue);
                        let mut frames = Vec::new();
                        let mut dones = Vec::new();
                        for job in jobs {
                            frames.extend(job.frames);
                            dones.push(job.done);
                        }
                        encode_frames(&mut scratch, &frames);
                        let result = async {
                            half.write_all(&scratch).await?;
                            half.flush().await
                        }
                        .await;
                        complete(dones, &result);
                        if result.is_err() {
                            return;
                        }
                    }
                }
            }
        });
        Self {
            slots,
            ready,
            control,
            notify,
        }
    }
}

impl MuxWriter for T28SessionBitmap {
    fn write(&self, frames: &[OutFrame]) -> impl Future<Output = io::Result<()>> + Send {
        async move {
            let (done, rx) = oneshot::channel();
            let index = frames[0].session as usize - 1;
            let mut queue = self.slots[index].lock().await;
            let was_empty = queue.is_empty();
            queue.push_back(Job {
                frames: frames.to_vec(),
                done,
            });
            drop(queue);
            if was_empty {
                self.ready[index / 64].fetch_or(1 << (index % 64), Ordering::Release);
                self.notify.notify_one();
            }
            rx.await.unwrap_or_else(|_| Err(closed_error()))
        }
    }

    fn flush(&self) -> impl Future<Output = io::Result<()>> + Send {
        async move {
            let (done, rx) = oneshot::channel();
            self.control.lock().await.flushes.push_back(done);
            self.notify.notify_one();
            rx.await.unwrap_or_else(|_| Err(closed_error()))
        }
    }

    fn close(&self) -> impl Future<Output = ()> + Send {
        async move {
            let (done, rx) = oneshot::channel();
            self.control.lock().await.close = Some(done);
            self.notify.notify_one();
            let _ = rx.await;
        }
    }
}

// --- T29: deficit round robin with a byte quantum per session -------------

struct DrrState {
    queues: Vec<VecDeque<Job>>,
    ready: VecDeque<usize>,
    deficits: Vec<i64>,
    flushes: VecDeque<oneshot::Sender<io::Result<()>>>,
    close: Option<oneshot::Sender<()>>,
}

struct T29DeficitRoundRobin {
    shared: Arc<Mutex<DrrState>>,
    notify: Arc<Notify>,
}

impl T29DeficitRoundRobin {
    fn new(half: Half) -> Self {
        let shared = Arc::new(Mutex::new(DrrState {
            queues: (0..SLOTS).map(|_| VecDeque::new()).collect(),
            ready: VecDeque::new(),
            deficits: vec![0; SLOTS],
            flushes: VecDeque::new(),
            close: None,
        }));
        let notify = Arc::new(Notify::new());
        tokio::spawn({
            let shared = Arc::clone(&shared);
            let notify = Arc::clone(&notify);
            async move {
                let mut half = half;
                let mut scratch = BytesMut::with_capacity(64 * 1024);
                const QUANTUM: i64 = 16 * 1024;
                loop {
                    notify.notified().await;
                    loop {
                        let (jobs, flushes, close) = {
                            let mut state = shared.lock().await;
                            match state.ready.pop_front() {
                                Some(index) => {
                                    let mut jobs = Vec::new();
                                    state.deficits[index] += QUANTUM;
                                    while state.deficits[index] > 0 {
                                        let Some(job) = state.queues[index].pop_front() else {
                                            break;
                                        };
                                        let bytes: i64 =
                                            job.frames.iter().map(|f| f.wire_len() as i64).sum();
                                        state.deficits[index] -= bytes.max(1);
                                        jobs.push(job);
                                        if jobs.len() >= 8 {
                                            break;
                                        }
                                    }
                                    if state.queues[index].is_empty() {
                                        state.deficits[index] = 0;
                                    } else {
                                        state.ready.push_back(index);
                                    }
                                    (jobs, Vec::new(), None)
                                }
                                None => {
                                    let flushes = state.flushes.drain(..).collect();
                                    let close = state.close.take();
                                    (Vec::new(), flushes, close)
                                }
                            }
                        };
                        let idle = jobs.is_empty() && flushes.is_empty() && close.is_none();
                        if !jobs.is_empty() {
                            let mut frames = Vec::new();
                            let mut dones = Vec::new();
                            for job in jobs {
                                frames.extend(job.frames);
                                dones.push(job.done);
                            }
                            encode_frames(&mut scratch, &frames);
                            let result = async {
                                half.write_all(&scratch).await?;
                                half.flush().await
                            }
                            .await;
                            complete(dones, &result);
                            if result.is_err() {
                                return;
                            }
                        }
                        for done in flushes {
                            let _ = done.send(Ok(()));
                        }
                        if let Some(done) = close {
                            let _ = half.shutdown().await;
                            let _ = done.send(());
                            return;
                        }
                        if idle {
                            break;
                        }
                    }
                }
            }
        });
        Self { shared, notify }
    }
}

impl MuxWriter for T29DeficitRoundRobin {
    fn write(&self, frames: &[OutFrame]) -> impl Future<Output = io::Result<()>> + Send {
        async move {
            let (done, rx) = oneshot::channel();
            let index = frames[0].session as usize - 1;
            {
                let mut state = self.shared.lock().await;
                let was_empty = state.queues[index].is_empty();
                state.queues[index].push_back(Job {
                    frames: frames.to_vec(),
                    done,
                });
                if was_empty {
                    state.ready.push_back(index);
                }
            }
            self.notify.notify_one();
            rx.await.unwrap_or_else(|_| Err(closed_error()))
        }
    }

    fn flush(&self) -> impl Future<Output = io::Result<()>> + Send {
        async move {
            let (done, rx) = oneshot::channel();
            self.shared.lock().await.flushes.push_back(done);
            self.notify.notify_one();
            rx.await.unwrap_or_else(|_| Err(closed_error()))
        }
    }

    fn close(&self) -> impl Future<Output = ()> + Send {
        async move {
            let (done, rx) = oneshot::channel();
            self.shared.lock().await.close = Some(done);
            self.notify.notify_one();
            let _ = rx.await;
        }
    }
}

// --- T30: no ready set - one permit per job, writer scans for work -------

struct T30SemaphoreScan {
    slots: Arc<Vec<Mutex<VecDeque<Job>>>>,
    permits: Arc<tokio::sync::Semaphore>,
    close: Arc<Mutex<Option<oneshot::Sender<()>>>>,
}

impl T30SemaphoreScan {
    fn new(half: Half) -> Self {
        let slots: Arc<Vec<Mutex<VecDeque<Job>>>> =
            Arc::new((0..SLOTS).map(|_| Mutex::new(VecDeque::new())).collect());
        let permits = Arc::new(tokio::sync::Semaphore::new(0));
        let cursor = Arc::new(AtomicUsize::new(0));
        let close: Arc<Mutex<Option<oneshot::Sender<()>>>> = Arc::new(Mutex::new(None));
        tokio::spawn({
            let slots = Arc::clone(&slots);
            let permits = Arc::clone(&permits);
            let cursor = Arc::clone(&cursor);
            let close = Arc::clone(&close);
            async move {
                let mut half = half;
                let mut scratch = BytesMut::with_capacity(64 * 1024);
                loop {
                    let permit = permits.acquire().await.expect("permit");
                    permit.forget();
                    if let Some(done) = close.lock().await.take() {
                        let _ = half.shutdown().await;
                        let _ = done.send(());
                        return;
                    }
                    // Scan from the cursor for the first non-empty session.
                    let mut jobs = Vec::new();
                    for step in 0..SLOTS {
                        let index = (cursor.load(Ordering::Relaxed) + step) % SLOTS;
                        let mut queue = slots[index].lock().await;
                        if queue.is_empty() {
                            continue;
                        }
                        while jobs.len() < 8 {
                            match queue.pop_front() {
                                Some(job) => jobs.push(job),
                                None => break,
                            }
                        }
                        cursor.store((index + 1) % SLOTS, Ordering::Relaxed);
                        break;
                    }
                    if jobs.is_empty() {
                        continue;
                    }
                    let mut frames = Vec::new();
                    let mut dones = Vec::new();
                    for job in jobs {
                        frames.extend(job.frames);
                        dones.push(job.done);
                    }
                    encode_frames(&mut scratch, &frames);
                    let result = async {
                        half.write_all(&scratch).await?;
                        half.flush().await
                    }
                    .await;
                    complete(dones, &result);
                    if result.is_err() {
                        return;
                    }
                }
            }
        });
        Self {
            slots,
            permits,
            close,
        }
    }
}

impl MuxWriter for T30SemaphoreScan {
    fn write(&self, frames: &[OutFrame]) -> impl Future<Output = io::Result<()>> + Send {
        async move {
            let (done, rx) = oneshot::channel();
            let index = frames[0].session as usize - 1;
            self.slots[index].lock().await.push_back(Job {
                frames: frames.to_vec(),
                done,
            });
            self.permits.add_permits(1);
            rx.await.unwrap_or_else(|_| Err(closed_error()))
        }
    }

    fn flush(&self) -> impl Future<Output = io::Result<()>> + Send {
        async move {
            // Every batch is flushed before it completes; nothing to do.
            Ok(())
        }
    }

    fn close(&self) -> impl Future<Output = ()> + Send {
        async move {
            let (done, rx) = oneshot::channel();
            *self.close.lock().await = Some(done);
            self.permits.add_permits(1);
            let _ = rx.await;
        }
    }
}

// --- T31: lock-free MPMC SegQueue plus Notify ---------------------------

struct T31SegQueue {
    queue: Arc<SegQueue<Job>>,
    notify: Arc<Notify>,
    control: Arc<Mutex<Control>>,
}

impl T31SegQueue {
    fn new(half: Half) -> Self {
        let queue = Arc::new(SegQueue::new());
        let notify = Arc::new(Notify::new());
        let control = Arc::new(Mutex::new(Control {
            flushes: VecDeque::new(),
            close: None,
        }));
        tokio::spawn({
            let queue = Arc::clone(&queue);
            let notify = Arc::clone(&notify);
            let control = Arc::clone(&control);
            async move {
                let mut half = half;
                let mut scratch = BytesMut::with_capacity(64 * 1024);
                loop {
                    notify.notified().await;
                    loop {
                        let mut jobs = Vec::new();
                        while jobs.len() < 64 {
                            match queue.pop() {
                                Some(job) => jobs.push(job),
                                None => break,
                            }
                        }
                        if !jobs.is_empty() {
                            if write_jobs(&mut half, &mut scratch, jobs).await.is_err() {
                                return;
                            }
                            continue;
                        }
                        let (flushes, close) = {
                            let mut control = control.lock().await;
                            let flushes: Vec<_> = control.flushes.drain(..).collect();
                            (flushes, control.close.take())
                        };
                        for done in flushes {
                            let _ = done.send(Ok(()));
                        }
                        if let Some(done) = close {
                            let _ = half.shutdown().await;
                            let _ = done.send(());
                            return;
                        }
                        break;
                    }
                }
            }
        });
        Self {
            queue,
            notify,
            control,
        }
    }
}

impl MuxWriter for T31SegQueue {
    fn write(&self, frames: &[OutFrame]) -> impl Future<Output = io::Result<()>> + Send {
        async move {
            let (done, rx) = oneshot::channel();
            self.queue.push(Job {
                frames: frames.to_vec(),
                done,
            });
            self.notify.notify_one();
            rx.await.unwrap_or_else(|_| Err(closed_error()))
        }
    }

    fn flush(&self) -> impl Future<Output = io::Result<()>> + Send {
        async move {
            let (done, rx) = oneshot::channel();
            self.control.lock().await.flushes.push_back(done);
            self.notify.notify_one();
            rx.await.unwrap_or_else(|_| Err(closed_error()))
        }
    }

    fn close(&self) -> impl Future<Output = ()> + Send {
        async move {
            let (done, rx) = oneshot::channel();
            self.control.lock().await.close = Some(done);
            self.notify.notify_one();
            let _ = rx.await;
        }
    }
}

// --- T32: bounded ArrayQueue, producers yield while it is full -----------

struct T32ArrayQueue {
    queue: Arc<ArrayQueue<Job>>,
    notify: Arc<Notify>,
    control: Arc<Mutex<Control>>,
}

impl T32ArrayQueue {
    fn new(half: Half) -> Self {
        let queue = Arc::new(ArrayQueue::new(1024));
        let notify = Arc::new(Notify::new());
        let control = Arc::new(Mutex::new(Control {
            flushes: VecDeque::new(),
            close: None,
        }));
        tokio::spawn({
            let queue = Arc::clone(&queue);
            let notify = Arc::clone(&notify);
            let control = Arc::clone(&control);
            async move {
                let mut half = half;
                let mut scratch = BytesMut::with_capacity(64 * 1024);
                loop {
                    notify.notified().await;
                    loop {
                        let mut jobs = Vec::new();
                        while jobs.len() < 64 {
                            match queue.pop() {
                                Some(job) => jobs.push(job),
                                None => break,
                            }
                        }
                        if !jobs.is_empty() {
                            if write_jobs(&mut half, &mut scratch, jobs).await.is_err() {
                                return;
                            }
                            continue;
                        }
                        let (flushes, close) = {
                            let mut control = control.lock().await;
                            let flushes: Vec<_> = control.flushes.drain(..).collect();
                            (flushes, control.close.take())
                        };
                        for done in flushes {
                            let _ = done.send(Ok(()));
                        }
                        if let Some(done) = close {
                            let _ = half.shutdown().await;
                            let _ = done.send(());
                            return;
                        }
                        break;
                    }
                }
            }
        });
        Self {
            queue,
            notify,
            control,
        }
    }
}

impl MuxWriter for T32ArrayQueue {
    fn write(&self, frames: &[OutFrame]) -> impl Future<Output = io::Result<()>> + Send {
        async move {
            let (done, rx) = oneshot::channel();
            let mut job = Some(Job {
                frames: frames.to_vec(),
                done,
            });
            while let Err(returned) = self.queue.push(job.take().expect("job")) {
                job = Some(returned);
                self.notify.notify_one();
                tokio::task::yield_now().await;
            }
            self.notify.notify_one();
            rx.await.unwrap_or_else(|_| Err(closed_error()))
        }
    }

    fn flush(&self) -> impl Future<Output = io::Result<()>> + Send {
        async move {
            let (done, rx) = oneshot::channel();
            self.control.lock().await.flushes.push_back(done);
            self.notify.notify_one();
            rx.await.unwrap_or_else(|_| Err(closed_error()))
        }
    }

    fn close(&self) -> impl Future<Output = ()> + Send {
        async move {
            let (done, rx) = oneshot::channel();
            self.control.lock().await.close = Some(done);
            self.notify.notify_one();
            let _ = rx.await;
        }
    }
}

// --- T33: SegQueue drained by byte budget, written vectored --------------

struct T33SegQueueWritev {
    queue: Arc<SegQueue<Job>>,
    notify: Arc<Notify>,
    control: Arc<Mutex<Control>>,
}

impl T33SegQueueWritev {
    fn new(half: Half) -> Self {
        let queue: Arc<SegQueue<Job>> = Arc::new(SegQueue::new());
        let notify = Arc::new(Notify::new());
        let control = Arc::new(Mutex::new(Control {
            flushes: VecDeque::new(),
            close: None,
        }));
        tokio::spawn({
            let queue = Arc::clone(&queue);
            let notify = Arc::clone(&notify);
            let control = Arc::clone(&control);
            async move {
                let mut half = half;
                let mut headers = BytesMut::with_capacity(16 * 1024);
                loop {
                    notify.notified().await;
                    loop {
                        let mut jobs = Vec::new();
                        let mut budget = 0usize;
                        while budget < 64 * 1024 {
                            match queue.pop() {
                                Some(job) => {
                                    budget +=
                                        job.frames.iter().map(OutFrame::wire_len).sum::<usize>();
                                    jobs.push(job);
                                }
                                None => break,
                            }
                        }
                        if !jobs.is_empty() {
                            let mut frames = Vec::new();
                            let mut dones = Vec::new();
                            for job in jobs {
                                frames.extend(job.frames);
                                dones.push(job.done);
                            }
                            let result = writev_frames(&mut half, &mut headers, &frames).await;
                            complete(dones, &result);
                            if result.is_err() {
                                return;
                            }
                            if result.is_ok() && half.flush().await.is_err() {
                                return;
                            }
                            continue;
                        }
                        let (flushes, close) = {
                            let mut control = control.lock().await;
                            let flushes: Vec<_> = control.flushes.drain(..).collect();
                            (flushes, control.close.take())
                        };
                        for done in flushes {
                            let _ = done.send(Ok(()));
                        }
                        if let Some(done) = close {
                            let _ = half.shutdown().await;
                            let _ = done.send(());
                            return;
                        }
                        break;
                    }
                }
            }
        });
        Self {
            queue,
            notify,
            control,
        }
    }
}

impl MuxWriter for T33SegQueueWritev {
    fn write(&self, frames: &[OutFrame]) -> impl Future<Output = io::Result<()>> + Send {
        async move {
            let (done, rx) = oneshot::channel();
            self.queue.push(Job {
                frames: frames.to_vec(),
                done,
            });
            self.notify.notify_one();
            rx.await.unwrap_or_else(|_| Err(closed_error()))
        }
    }

    fn flush(&self) -> impl Future<Output = io::Result<()>> + Send {
        async move {
            let (done, rx) = oneshot::channel();
            self.control.lock().await.flushes.push_back(done);
            self.notify.notify_one();
            rx.await.unwrap_or_else(|_| Err(closed_error()))
        }
    }

    fn close(&self) -> impl Future<Output = ()> + Send {
        async move {
            let (done, rx) = oneshot::channel();
            self.control.lock().await.close = Some(done);
            self.notify.notify_one();
            let _ = rx.await;
        }
    }
}

// --- T34: Treiber stack, writer reverses each drain back to FIFO ---------

struct Node {
    job: Job,
    next: *mut Node,
}

// Safety: a node is filled by its producer before the release CAS publishes
// it, and only the single consumer reads and frees it after the acquire pop.
unsafe impl Send for Node {}

struct T34Treiber {
    head: Arc<AtomicPtr<Node>>,
    notify: Arc<Notify>,
    control: Arc<Mutex<Control>>,
}

impl T34Treiber {
    fn new(half: Half) -> Self {
        let head = Arc::new(AtomicPtr::new(std::ptr::null_mut()));
        let notify = Arc::new(Notify::new());
        let control = Arc::new(Mutex::new(Control {
            flushes: VecDeque::new(),
            close: None,
        }));
        tokio::spawn({
            let head = Arc::clone(&head);
            let notify = Arc::clone(&notify);
            let control = Arc::clone(&control);
            async move {
                let mut half = half;
                let mut scratch = BytesMut::with_capacity(64 * 1024);
                loop {
                    notify.notified().await;
                    loop {
                        let mut jobs = Vec::new();
                        while jobs.len() < 64 {
                            let node: *mut Node = head.load(Ordering::Acquire);
                            if node.is_null() {
                                break;
                            }
                            let next = unsafe { (*node).next };
                            if head
                                .compare_exchange(node, next, Ordering::AcqRel, Ordering::Acquire)
                                .is_ok()
                            {
                                let boxed = unsafe { Box::from_raw(node) };
                                let Node { job, .. } = *boxed;
                                jobs.push(job);
                            }
                        }
                        if !jobs.is_empty() {
                            jobs.reverse();
                            if write_jobs(&mut half, &mut scratch, jobs).await.is_err() {
                                return;
                            }
                            continue;
                        }
                        let (flushes, close) = {
                            let mut control = control.lock().await;
                            let flushes: Vec<_> = control.flushes.drain(..).collect();
                            (flushes, control.close.take())
                        };
                        for done in flushes {
                            let _ = done.send(Ok(()));
                        }
                        if let Some(done) = close {
                            let _ = half.shutdown().await;
                            let _ = done.send(());
                            return;
                        }
                        break;
                    }
                }
            }
        });
        Self {
            head,
            notify,
            control,
        }
    }
}

impl MuxWriter for T34Treiber {
    fn write(&self, frames: &[OutFrame]) -> impl Future<Output = io::Result<()>> + Send {
        async move {
            let (done, rx) = oneshot::channel();
            let node = Box::into_raw(Box::new(Node {
                job: Job {
                    frames: frames.to_vec(),
                    done,
                },
                next: std::ptr::null_mut(),
            }));
            loop {
                let head = self.head.load(Ordering::Acquire);
                unsafe { (*node).next = head };
                if self
                    .head
                    .compare_exchange(head, node, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    break;
                }
            }
            self.notify.notify_one();
            rx.await.unwrap_or_else(|_| Err(closed_error()))
        }
    }

    fn flush(&self) -> impl Future<Output = io::Result<()>> + Send {
        async move {
            let (done, rx) = oneshot::channel();
            self.control.lock().await.flushes.push_back(done);
            self.notify.notify_one();
            rx.await.unwrap_or_else(|_| Err(closed_error()))
        }
    }

    fn close(&self) -> impl Future<Output = ()> + Send {
        async move {
            let (done, rx) = oneshot::channel();
            self.control.lock().await.close = Some(done);
            self.notify.notify_one();
            let _ = rx.await;
        }
    }
}

// --- T35: std Mutex held only around the queue, write outside the lock ---

struct T35StdMutex {
    queue: Arc<std::sync::Mutex<VecDeque<Job>>>,
    notify: Arc<Notify>,
    control: Arc<Mutex<Control>>,
}

impl T35StdMutex {
    fn new(half: Half) -> Self {
        let queue = Arc::new(std::sync::Mutex::new(VecDeque::new()));
        let notify = Arc::new(Notify::new());
        let control = Arc::new(Mutex::new(Control {
            flushes: VecDeque::new(),
            close: None,
        }));
        tokio::spawn({
            let queue = Arc::clone(&queue);
            let notify = Arc::clone(&notify);
            let control = Arc::clone(&control);
            async move {
                let mut half = half;
                let mut scratch = BytesMut::with_capacity(64 * 1024);
                loop {
                    notify.notified().await;
                    loop {
                        let jobs: Vec<Job> = {
                            let mut queue = queue.lock().expect("queue");
                            let len = queue.len().min(64);
                            queue.drain(..len).collect()
                        };
                        if !jobs.is_empty() {
                            if write_jobs(&mut half, &mut scratch, jobs).await.is_err() {
                                return;
                            }
                            continue;
                        }
                        let (flushes, close) = {
                            let mut control = control.lock().await;
                            let flushes: Vec<_> = control.flushes.drain(..).collect();
                            (flushes, control.close.take())
                        };
                        for done in flushes {
                            let _ = done.send(Ok(()));
                        }
                        if let Some(done) = close {
                            let _ = half.shutdown().await;
                            let _ = done.send(());
                            return;
                        }
                        break;
                    }
                }
            }
        });
        Self {
            queue,
            notify,
            control,
        }
    }
}

impl MuxWriter for T35StdMutex {
    fn write(&self, frames: &[OutFrame]) -> impl Future<Output = io::Result<()>> + Send {
        async move {
            let (done, rx) = oneshot::channel();
            self.queue.lock().expect("queue").push_back(Job {
                frames: frames.to_vec(),
                done,
            });
            self.notify.notify_one();
            rx.await.unwrap_or_else(|_| Err(closed_error()))
        }
    }

    fn flush(&self) -> impl Future<Output = io::Result<()>> + Send {
        async move {
            let (done, rx) = oneshot::channel();
            self.control.lock().await.flushes.push_back(done);
            self.notify.notify_one();
            rx.await.unwrap_or_else(|_| Err(closed_error()))
        }
    }

    fn close(&self) -> impl Future<Output = ()> + Send {
        async move {
            let (done, rx) = oneshot::channel();
            self.control.lock().await.close = Some(done);
            self.notify.notify_one();
            let _ = rx.await;
        }
    }
}

// --- T36: close signalled on a watch channel, writer selects on it ------

struct T36WatchClose {
    tx: mpsc::Sender<Cmd>,
    close: tokio::sync::watch::Sender<bool>,
}

impl T36WatchClose {
    fn new(half: Half) -> Self {
        let (tx, mut rx) = mpsc::channel(64);
        let (close, mut close_rx) = tokio::sync::watch::channel(false);
        tokio::spawn(async move {
            let mut half = half;
            let mut scratch = BytesMut::with_capacity(64 * 1024);
            loop {
                let mut drained = Drained::new();
                tokio::select! {
                    cmd = rx.recv() => {
                        let Some(cmd) = cmd else { break };
                        drained.push(cmd);
                        while drained.frames.len() < 256 {
                            match rx.try_recv() {
                                Ok(cmd) => drained.push(cmd),
                                Err(_) => break,
                            }
                        }
                    }
                    _ = close_rx.changed() => {
                        if *close_rx.borrow() {
                            let _ = half.shutdown().await;
                            return;
                        }
                        continue;
                    }
                }
                if drained.finish(&mut half, &mut scratch, true).await {
                    break;
                }
            }
        });
        Self { tx, close }
    }
}

impl MuxWriter for T36WatchClose {
    fn write(&self, frames: &[OutFrame]) -> impl Future<Output = io::Result<()>> + Send {
        async move { send_job(&self.tx, frames).await }
    }

    fn flush(&self) -> impl Future<Output = io::Result<()>> + Send {
        async move {
            let (done, rx) = oneshot::channel();
            self.tx
                .send(Cmd::Flush(done))
                .await
                .map_err(|_| closed_error())?;
            rx.await.unwrap_or_else(|_| Err(closed_error()))
        }
    }

    fn close(&self) -> impl Future<Output = ()> + Send {
        async move {
            let _ = self.close.send(true);
            // Drain the writer task's shutdown so the half is really closed.
            while !self.tx.is_closed() {
                tokio::task::yield_now().await;
            }
        }
    }
}

// --- T37: small frames encoded inline on the stack, no BytesMut ----------

const INLINE: usize = 192;

enum FrameBytes {
    Inline([u8; INLINE], usize),
    Heap(Bytes),
}

impl FrameBytes {
    fn as_slice(&self) -> &[u8] {
        match self {
            FrameBytes::Inline(buf, len) => &buf[..*len],
            FrameBytes::Heap(bytes) => bytes,
        }
    }
}

enum InlineCmd {
    Frames(Vec<FrameBytes>, oneshot::Sender<io::Result<()>>),
    Flush(oneshot::Sender<io::Result<()>>),
    Close(oneshot::Sender<()>),
}

struct T37InlineFrames {
    tx: mpsc::Sender<InlineCmd>,
}

impl T37InlineFrames {
    fn new(half: Half) -> Self {
        let (tx, mut rx) = mpsc::channel(64);
        tokio::spawn(async move {
            let mut half = half;
            loop {
                let Some(cmd) = rx.recv().await else { break };
                match cmd {
                    InlineCmd::Frames(frames, done) => {
                        let result = async {
                            for frame in &frames {
                                half.write_all(frame.as_slice()).await?;
                            }
                            half.flush().await
                        }
                        .await;
                        let failed = result.is_err();
                        let _ = done.send(result);
                        if failed {
                            break;
                        }
                    }
                    InlineCmd::Flush(done) => {
                        let _ = done.send(half.flush().await);
                    }
                    InlineCmd::Close(done) => {
                        let _ = half.shutdown().await;
                        let _ = done.send(());
                        break;
                    }
                }
            }
        });
        Self { tx }
    }
}

impl MuxWriter for T37InlineFrames {
    fn write(&self, frames: &[OutFrame]) -> impl Future<Output = io::Result<()>> + Send {
        async move {
            let mut encoded = Vec::with_capacity(frames.len());
            for frame in frames {
                let len = frame.wire_len();
                if len <= INLINE {
                    let mut buf = [0u8; INLINE];
                    encode_frame_into(&mut buf, frame);
                    encoded.push(FrameBytes::Inline(buf, len));
                } else {
                    let mut buf = BytesMut::with_capacity(len);
                    encode_frame(&mut buf, frame);
                    encoded.push(FrameBytes::Heap(buf.freeze()));
                }
            }
            let (done, rx) = oneshot::channel();
            self.tx
                .send(InlineCmd::Frames(encoded, done))
                .await
                .map_err(|_| closed_error())?;
            rx.await.unwrap_or_else(|_| Err(closed_error()))
        }
    }

    fn flush(&self) -> impl Future<Output = io::Result<()>> + Send {
        async move {
            let (done, rx) = oneshot::channel();
            self.tx
                .send(InlineCmd::Flush(done))
                .await
                .map_err(|_| closed_error())?;
            rx.await.unwrap_or_else(|_| Err(closed_error()))
        }
    }

    fn close(&self) -> impl Future<Output = ()> + Send {
        async move {
            let (done, rx) = oneshot::channel();
            if self.tx.send(InlineCmd::Close(done)).await.is_ok() {
                let _ = rx.await;
            }
        }
    }
}

// --- T38: leader election among producers, the leader drains and writes ---

struct T38LeaderDrainer {
    queue: Arc<Mutex<VecDeque<Job>>>,
    phys: Arc<Mutex<Phys>>,
}

impl T38LeaderDrainer {
    fn new(half: Half) -> Self {
        Self {
            queue: Arc::new(Mutex::new(VecDeque::new())),
            phys: Arc::new(Mutex::new(Phys::new(half))),
        }
    }
}

impl MuxWriter for T38LeaderDrainer {
    fn write(&self, frames: &[OutFrame]) -> impl Future<Output = io::Result<()>> + Send {
        async move {
            let (done, rx) = oneshot::channel();
            self.queue.lock().await.push_back(Job {
                frames: frames.to_vec(),
                done,
            });
            // Whoever gets the queue first becomes the drainer for this round.
            if let Ok(mut queue) = self.queue.try_lock() {
                let len = queue.len().min(64);
                let jobs: Vec<Job> = queue.drain(..len).collect();
                drop(queue);
                let mut phys = self.phys.lock().await;
                for job in jobs {
                    let result = phys.write_frames(&job.frames, true).await;
                    let failed = result.is_err();
                    let _ = job.done.send(result);
                    if failed {
                        return Err(closed_error());
                    }
                }
            }
            rx.await.unwrap_or_else(|_| Err(closed_error()))
        }
    }

    fn flush(&self) -> impl Future<Output = io::Result<()>> + Send {
        async move { self.phys.lock().await.half.flush().await }
    }

    fn close(&self) -> impl Future<Output = ()> + Send {
        async move {
            let mut phys = self.phys.lock().await;
            let _ = phys.half.shutdown().await;
        }
    }
}

// --- T39: four encoder shards feed one physical writer -------------------

struct T39Sharded {
    shards: [mpsc::Sender<StageCmd>; 4],
}

impl T39Sharded {
    fn new(half: Half) -> Self {
        let (encoded_tx, mut encoded_rx) = mpsc::channel::<EncodedBatch>(8);
        let mut senders = Vec::with_capacity(4);
        for _ in 0..4 {
            let (tx, mut rx) = mpsc::channel::<StageCmd>(32);
            let encoded_tx = encoded_tx.clone();
            tokio::spawn(async move {
                let mut scratch = BytesMut::with_capacity(16 * 1024);
                while let Some(first) = rx.recv().await {
                    let mut batch = EncodedBatch {
                        bytes: Bytes::new(),
                        dones: Vec::new(),
                        flushes: Vec::new(),
                        close: None,
                    };
                    let mut frames = Vec::new();
                    let push =
                        |cmd: StageCmd, frames: &mut Vec<OutFrame>, batch: &mut EncodedBatch| {
                            match cmd {
                                StageCmd::Frames(job) => {
                                    frames.extend(job.frames);
                                    batch.dones.push(job.done);
                                }
                                StageCmd::Flush(done) => batch.flushes.push(done),
                                StageCmd::Close(done) => batch.close = Some(done),
                            }
                        };
                    push(first, &mut frames, &mut batch);
                    while frames.len() < 32 {
                        match rx.try_recv() {
                            Ok(cmd) => push(cmd, &mut frames, &mut batch),
                            Err(_) => break,
                        }
                    }
                    encode_frames(&mut scratch, &frames);
                    batch.bytes = scratch.split().freeze();
                    let closing = batch.close.is_some();
                    if encoded_tx.send(batch).await.is_err() || closing {
                        break;
                    }
                }
            });
            senders.push(tx);
        }
        let shards: [mpsc::Sender<StageCmd>; 4] = senders.try_into().expect("four shards");
        tokio::spawn(async move {
            let mut half = half;
            while let Some(batch) = encoded_rx.recv().await {
                let result = async {
                    half.write_all(&batch.bytes).await?;
                    half.flush().await
                }
                .await;
                complete(batch.dones, &result);
                for done in batch.flushes {
                    let _ = done.send(
                        result
                            .as_ref()
                            .map(|_| ())
                            .map_err(|err| io::Error::new(err.kind(), err.to_string())),
                    );
                }
                if let Some(done) = batch.close {
                    let _ = half.shutdown().await;
                    let _ = done.send(());
                    break;
                }
                if result.is_err() {
                    break;
                }
            }
        });
        Self { shards }
    }
}

impl MuxWriter for T39Sharded {
    fn write(&self, frames: &[OutFrame]) -> impl Future<Output = io::Result<()>> + Send {
        async move {
            let shard = frames[0].session as usize % 4;
            let (done, rx) = oneshot::channel();
            self.shards[shard]
                .send(StageCmd::Frames(Job {
                    frames: frames.to_vec(),
                    done,
                }))
                .await
                .map_err(|_| closed_error())?;
            rx.await.unwrap_or_else(|_| Err(closed_error()))
        }
    }

    fn flush(&self) -> impl Future<Output = io::Result<()>> + Send {
        async move {
            let (done, rx) = oneshot::channel();
            self.shards[0]
                .send(StageCmd::Flush(done))
                .await
                .map_err(|_| closed_error())?;
            rx.await.unwrap_or_else(|_| Err(closed_error()))
        }
    }

    fn close(&self) -> impl Future<Output = ()> + Send {
        async move {
            let (done, rx) = oneshot::channel();
            if self.shards[0].send(StageCmd::Close(done)).await.is_ok() {
                let _ = rx.await;
            }
        }
    }
}

// --- T40: sticky sessions - drain one session up to a byte budget --------

struct StickyState {
    queues: Vec<VecDeque<Job>>,
    ready: VecDeque<usize>,
    flushes: VecDeque<oneshot::Sender<io::Result<()>>>,
    close: Option<oneshot::Sender<()>>,
}

struct T40SessionSticky {
    shared: Arc<Mutex<StickyState>>,
    notify: Arc<Notify>,
}

impl T40SessionSticky {
    fn new(half: Half) -> Self {
        let shared = Arc::new(Mutex::new(StickyState {
            queues: (0..SLOTS).map(|_| VecDeque::new()).collect(),
            ready: VecDeque::new(),
            flushes: VecDeque::new(),
            close: None,
        }));
        let notify = Arc::new(Notify::new());
        tokio::spawn({
            let shared = Arc::clone(&shared);
            let notify = Arc::clone(&notify);
            async move {
                let mut half = half;
                let mut scratch = BytesMut::with_capacity(64 * 1024);
                loop {
                    notify.notified().await;
                    loop {
                        let (jobs, flushes, close) = {
                            let mut state = shared.lock().await;
                            match state.ready.pop_front() {
                                Some(index) => {
                                    let mut jobs = Vec::new();
                                    let mut bytes = 0usize;
                                    while bytes < 32 * 1024 && jobs.len() < 64 {
                                        match state.queues[index].pop_front() {
                                            Some(job) => {
                                                bytes += job
                                                    .frames
                                                    .iter()
                                                    .map(OutFrame::wire_len)
                                                    .sum::<usize>();
                                                jobs.push(job);
                                            }
                                            None => break,
                                        }
                                    }
                                    if state.queues[index].is_empty() {
                                        state.queues[index] = VecDeque::new();
                                    } else {
                                        state.ready.push_back(index);
                                    }
                                    (jobs, Vec::new(), None)
                                }
                                None => {
                                    let flushes = state.flushes.drain(..).collect();
                                    let close = state.close.take();
                                    (Vec::new(), flushes, close)
                                }
                            }
                        };
                        let idle = jobs.is_empty() && flushes.is_empty() && close.is_none();
                        if !jobs.is_empty()
                            && write_jobs(&mut half, &mut scratch, jobs).await.is_err()
                        {
                            return;
                        }
                        for done in flushes {
                            let _ = done.send(Ok(()));
                        }
                        if let Some(done) = close {
                            let _ = half.shutdown().await;
                            let _ = done.send(());
                            return;
                        }
                        if idle {
                            break;
                        }
                    }
                }
            }
        });
        Self { shared, notify }
    }
}

impl MuxWriter for T40SessionSticky {
    fn write(&self, frames: &[OutFrame]) -> impl Future<Output = io::Result<()>> + Send {
        async move {
            let (done, rx) = oneshot::channel();
            let index = frames[0].session as usize - 1;
            {
                let mut state = self.shared.lock().await;
                let was_empty = state.queues[index].is_empty();
                state.queues[index].push_back(Job {
                    frames: frames.to_vec(),
                    done,
                });
                if was_empty {
                    state.ready.push_back(index);
                }
            }
            self.notify.notify_one();
            rx.await.unwrap_or_else(|_| Err(closed_error()))
        }
    }

    fn flush(&self) -> impl Future<Output = io::Result<()>> + Send {
        async move {
            let (done, rx) = oneshot::channel();
            self.shared.lock().await.flushes.push_back(done);
            self.notify.notify_one();
            rx.await.unwrap_or_else(|_| Err(closed_error()))
        }
    }

    fn close(&self) -> impl Future<Output = ()> + Send {
        async move {
            let (done, rx) = oneshot::channel();
            self.shared.lock().await.close = Some(done);
            self.notify.notify_one();
            let _ = rx.await;
        }
    }
}

// ---------------------------------------------------------------------------
// Variant table and report
// ---------------------------------------------------------------------------

fn variants() -> Vec<Variant> {
    vec![
        variant!(
            run_t01,
            "T01",
            "mutex-tokio",
            "one tokio Mutex around the write half, encode+write+flush per call",
            T01Mutex,
            |half| T01Mutex::new(half)
        ),
        variant!(
            run_t02,
            "T02",
            "mutex-noflush",
            "same lock, flush deferred to the explicit flush",
            T02MutexNoFlush,
            |half| T02MutexNoFlush::new(half)
        ),
        variant!(
            run_t03,
            "T03",
            "semaphore-fair",
            "fair semaphore as the lock, mutex only around the half",
            T03Semaphore,
            |half| T03Semaphore::new(half)
        ),
        variant!(
            run_t04,
            "T04",
            "spinlock",
            "atomic spinlock with yield, holder writes directly",
            T04Spin,
            |half| T04Spin::new(half)
        ),
        variant!(
            run_t05,
            "T05",
            "ticket-lock",
            "FIFO ticket lock, waiters park on Notify",
            T05Ticket,
            |half| T05Ticket::new(half)
        ),
        variant!(
            run_t06,
            "T06",
            "carousel-trylock",
            "try the lock, else enqueue to a drainer task",
            T06Carousel,
            |half| T06Carousel::new(half)
        ),
        variant!(
            run_t07,
            "T07",
            "mpsc1-serial",
            "rendezvous channel, writer task handles one frame at a time",
            T07Serial,
            |half| T07Serial::new(half)
        ),
        variant!(
            run_t08,
            "T08",
            "mpsc64-drain-all",
            "bounded channel, drain everything queued into one write",
            T08DrainAll,
            |half| T08DrainAll::new(half)
        ),
        variant!(
            run_t09,
            "T09",
            "mpsc256-recv-many",
            "256-slot channel, recv_many picks up to 64 commands per wake",
            T09RecvMany,
            |half| T09RecvMany::new(half)
        ),
        variant!(
            run_t10,
            "T10",
            "unbounded-drain",
            "unbounded channel, writer drains everything",
            T10Unbounded,
            |half| T10Unbounded::new(half)
        ),
        variant!(
            run_t11,
            "T11",
            "byte-budget",
            "cooperative batching by a 64 KiB byte budget",
            T11ByteBudget,
            |half| T11ByteBudget::new(half)
        ),
        variant!(
            run_t12,
            "T12",
            "frame-budget",
            "cooperative batching by a 32-frame budget",
            T12FrameBudget,
            |half| T12FrameBudget::new(half)
        ),
        variant!(
            run_t13,
            "T13",
            "writev",
            "vectored write of separate headers and payloads, flush per batch",
            T13Writev,
            |half| T13Writev::new(half)
        ),
        variant!(
            run_t14,
            "T14",
            "writev-noflush",
            "vectored write, flush deferred to the explicit flush",
            T14WritevNoFlush,
            |half| T14WritevNoFlush::new(half)
        ),
        variant!(
            run_t15,
            "T15",
            "encode-at-submit",
            "producers encode whole batches, writer only writes",
            T15EncodeAtSubmit,
            |half| T15EncodeAtSubmit::new(half)
        ),
        variant!(
            run_t16,
            "T16",
            "header-precomputed",
            "header precomputed at submit, header and payload written apart",
            T16PrecomputedHeader,
            |half| T16PrecomputedHeader::new(half)
        ),
        variant!(
            run_t17,
            "T17",
            "per-frame-buffers",
            "one Bytes per frame, writer writes each buffer separately",
            T17PerFrameBuffers,
            |half| T17PerFrameBuffers::new(half)
        ),
        variant!(
            run_t18,
            "T18",
            "two-stage-pipeline",
            "encoder task and writer task connected by a second channel",
            T18Pipeline,
            |half| T18Pipeline::new(half)
        ),
        variant!(
            run_t19,
            "T19",
            "double-buffer-pool",
            "encoder refills one buffer while the writer drains the other",
            T19DoubleBuffer,
            |half| T19DoubleBuffer::new(half)
        ),
        variant!(
            run_t20,
            "T20",
            "bufwriter",
            "writer task feeds a BufWriter, the io layer batches",
            T20BufWriter,
            |half| T20BufWriter::new(half)
        ),
        variant!(
            run_t21,
            "T21",
            "deadline-batch",
            "writer waits 50 us to fill a batch",
            T21Deadline,
            |half| T21Deadline::new(half)
        ),
        variant!(
            run_t22,
            "T22",
            "yield-batch",
            "writer yields once so producers fill the queue",
            T22YieldBatch,
            |half| T22YieldBatch::new(half)
        ),
        variant!(
            run_t23,
            "T23",
            "notify-completion",
            "completion by written sequence + Notify, admission lock",
            T23NotifyCompletion,
            |half| T23NotifyCompletion::new(half)
        ),
        variant!(
            run_t24,
            "T24",
            "watch-completion",
            "completion by a watch channel of the written sequence",
            T24WatchCompletion,
            |half| T24WatchCompletion::new(half)
        ),
        variant!(
            run_t25,
            "T25",
            "priority-control",
            "control lane first, End held until its session's data is written",
            T25Priority,
            |half| T25Priority::new(half)
        ),
        variant!(
            run_t26,
            "T26",
            "two-lane-roundrobin",
            "control and data lanes, strict alternation",
            T26TwoLane,
            |half| T26TwoLane::new(half)
        ),
        variant!(
            run_t27,
            "T27",
            "session-ready-map",
            "per-session queues plus a round-robin ready map",
            T27SessionReadyMap,
            |half| T27SessionReadyMap::new(half)
        ),
        variant!(
            run_t28,
            "T28",
            "session-bitmap",
            "per-session queues, ready set as a 128-bit atomic bitmap",
            T28SessionBitmap,
            |half| T28SessionBitmap::new(half)
        ),
        variant!(
            run_t29,
            "T29",
            "deficit-round-robin",
            "per-session queues, byte-quantum deficit round robin",
            T29DeficitRoundRobin,
            |half| T29DeficitRoundRobin::new(half)
        ),
        variant!(
            run_t30,
            "T30",
            "semaphore-scan",
            "no ready set: one permit per job, writer scans sessions",
            T30SemaphoreScan,
            |half| T30SemaphoreScan::new(half)
        ),
        variant!(
            run_t31,
            "T31",
            "crossbeam-segqueue",
            "lock-free MPMC SegQueue plus Notify",
            T31SegQueue,
            |half| T31SegQueue::new(half)
        ),
        variant!(
            run_t32,
            "T32",
            "crossbeam-arrayqueue",
            "bounded ArrayQueue, producers yield while full",
            T32ArrayQueue,
            |half| T32ArrayQueue::new(half)
        ),
        variant!(
            run_t33,
            "T33",
            "segqueue-writev-budget",
            "SegQueue drained by byte budget, written vectored",
            T33SegQueueWritev,
            |half| T33SegQueueWritev::new(half)
        ),
        variant!(
            run_t34,
            "T34",
            "treiber-stack-reverse",
            "Treiber stack, each drain reversed back to FIFO",
            T34Treiber,
            |half| T34Treiber::new(half)
        ),
        variant!(
            run_t35,
            "T35",
            "stdmutex-short",
            "std Mutex held only around the queue, write outside",
            T35StdMutex,
            |half| T35StdMutex::new(half)
        ),
        variant!(
            run_t36,
            "T36",
            "watch-close",
            "close signalled on a watch channel the writer selects on",
            T36WatchClose,
            |half| T36WatchClose::new(half)
        ),
        variant!(
            run_t37,
            "T37",
            "inline-small-frames",
            "small frames encoded inline on the stack, no BytesMut",
            T37InlineFrames,
            |half| T37InlineFrames::new(half)
        ),
        variant!(
            run_t38,
            "T38",
            "leader-drainer",
            "a producer that wins try_lock drains and writes for the round",
            T38LeaderDrainer,
            |half| T38LeaderDrainer::new(half)
        ),
        variant!(
            run_t39,
            "T39",
            "sharded-encoders",
            "four encoder shards feed one physical writer",
            T39Sharded,
            |half| T39Sharded::new(half)
        ),
        variant!(
            run_t40,
            "T40",
            "session-sticky",
            "per-session queues drained stickily up to a byte budget",
            T40SessionSticky,
            |half| T40SessionSticky::new(half)
        ),
    ]
}

fn print_metrics(id: &str, workload: &str, m: &mut Metrics) {
    let p50 = m.percentile(50).as_secs_f64() * 1e6;
    let p99 = m.percentile(99).as_secs_f64() * 1e6;
    let seconds = m.elapsed.as_secs_f64();
    let wait = if m.frames == 0 {
        0.0
    } else {
        m.pending_polls as f64 / m.frames as f64
    };
    println!(
        "{id:<4} {workload:<5} {:>9.0} f/s  {:>7.3} GiB/s  p50 {:>8.2} us  p99 {:>9.2} us  cpu {:>6.1}%  alloc {:>8} ({:>8.1} KiB)  wait {wait:>5.2}/f  q {:>8.2} us",
        m.frames_per_sec(),
        m.gib_per_sec(),
        p50,
        p99,
        m.cpu_ns as f64 / 1e9 / seconds * 100.0,
        m.allocs,
        m.alloc_bytes as f64 / 1024.0,
        m.avg_queue_us(),
    );
}

fn main() {
    let cfg = Config::from_env();
    let only: Option<Vec<String>> = std::env::var("SVWIN_MUX_TOURNAMENT_ONLY")
        .ok()
        .map(|value| {
            value
                .split(',')
                .map(|part| part.trim().to_string())
                .collect()
        });
    let runtime = Runtime::new().expect("runtime");
    let mut rows: Vec<Row> = Vec::new();
    println!(
        "config: {} sessions x {} frames ({}..{} B), bulk {} x {} KiB, pipe {} KiB",
        cfg.small_sessions,
        cfg.small_frames,
        cfg.small_min,
        cfg.small_max,
        cfg.bulk_sessions,
        cfg.bulk_bytes / 1024,
        cfg.pipe / 1024
    );
    for variant in variants() {
        if let Some(only) = &only
            && !only.iter().any(|id| id == variant.id)
        {
            continue;
        }
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            runtime.block_on((variant.run)(&cfg))
        }));
        println!("{} {} - {}", variant.id, variant.name, variant.desc);
        match outcome {
            Ok(mut result) => {
                print_metrics(variant.id, "small", &mut result.small);
                print_metrics(variant.id, "bulk", &mut result.bulk);
                rows.push((
                    variant.id.to_string(),
                    variant.name.to_string(),
                    result.small.frames_per_sec(),
                    result.small.gib_per_sec(),
                    result.small.percentile(50).as_secs_f64() * 1e6,
                    result.small.percentile(99).as_secs_f64() * 1e6,
                    result.bulk.gib_per_sec(),
                    result.small.allocs,
                    result.small.cpu_ns,
                ));
            }
            Err(_) => println!(
                "{:<4} {:<28} FAILED (wire order or panic)",
                variant.id, variant.name
            ),
        }
    }
    rows.sort_by(|a, b| b.2.total_cmp(&a.2));
    println!(
        "\n| rank | id | variant | small f/s | small GiB/s | p50 us | p99 us | bulk GiB/s | allocs | cpu s |"
    );
    println!("|---:|---|---|---:|---:|---:|---:|---:|---:|---:|");
    for (rank, row) in rows.iter().enumerate() {
        println!(
            "| {} | {} | {} | {:.0} | {:.3} | {:.2} | {:.2} | {:.3} | {} | {:.2} |",
            rank + 1,
            row.0,
            row.1,
            row.2,
            row.3,
            row.4,
            row.5,
            row.6,
            row.7,
            row.8 as f64 / 1e9,
        );
    }
    black_box(&rows);
}
