//! Mux.Cool reader benchmark: frame decoding + per-session dispatch.
//!
//! The server side floods pre-assigned session ids (`1..=N`, allocated
//! sequentially by the pool) with Keep/Data frames over a duplex carrier;
//! the client side is the production [`MuxOutbound`] reader. Consumers
//! verify per-session sequence order and fill bytes and sample one-way
//! frame latency from a timestamp the server stamps into each batch.
//! Reported: frames/s, GiB/s on the wire, p50/p99 latency, process CPU
//! and allocations from a counting allocator. The server builds batches
//! in a reused buffer, so its allocation rate is ~0 and the counter is
//! dominated by the reader/consumer path - the same harness before and
//! after a reader change.
//!
//! Workloads (the mux tournament's reader counterparts):
//! * `small`: 100 sessions x 10 000 frames of 32..128 B payload;
//! * `bulk`: 10 sessions x 1 MiB in 8 KiB frames.
//!
//! Run: `cargo bench --bench mux_reader -- --test`
//! * `SVWIN_MUX_READER_QUICK=1` - 1 000 frames/session, 256 KiB bulk;
//! * `SVWIN_MUX_READER_REPEAT=n` - best of n measured runs (default 1);
//! * `SVWIN_MUX_READER_PIPE=bytes` - duplex capacity (default 1 MiB).

use std::alloc::{GlobalAlloc, Layout, System};
use std::future::Future;
use std::hint::black_box;
use std::net::Ipv4Addr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::{BufMut, BytesMut};
use criterion::{Criterion, criterion_group, criterion_main};
use svwin_core::mux::{MuxCarrier, MuxOptions, MuxOutbound};
use svwin_core::outbound::{BoxedStream, Outbound, OutboundError, Target};
use svwin_proto::vless::VlessAddress;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::runtime::Runtime;
use tokio::sync::{Barrier, Mutex};
use tokio::task::JoinSet;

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

const STATUS_KEEP: u8 = 0x02;
const OPTION_DATA: u8 = 0x01;
/// Payload header: seq:u32 | stamp_ns:u64 | total_len:u16.
const HEADER: usize = 14;

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Small,
    Bulk,
}

#[derive(Clone, Copy)]
struct Config {
    mode: Mode,
    sessions: usize,
    frames_per_session: usize,
    pipe: usize,
}

impl Config {
    fn small(quick: bool) -> Self {
        Self {
            mode: Mode::Small,
            sessions: 100,
            frames_per_session: if quick { 1_000 } else { 10_000 },
            pipe: pipe_bytes(),
        }
    }
    fn bulk(quick: bool) -> Self {
        Self {
            mode: Mode::Bulk,
            sessions: 10,
            // 1 MiB per session in 8 KiB frames (128), 256 KiB when quick.
            frames_per_session: if quick { 32 } else { 128 },
            pipe: pipe_bytes(),
        }
    }
    fn frame_len(&self, session: usize, seq: u32) -> usize {
        match self.mode {
            Mode::Small => 32 + ((seq as usize * 31 + session * 17) % 97),
            Mode::Bulk => 8 * 1024,
        }
    }
    fn frames(&self) -> u64 {
        self.sessions as u64 * self.frames_per_session as u64
    }
    fn wire_bytes(&self) -> u64 {
        let mut total = 0u64;
        for session in 0..self.sessions {
            for seq in 0..self.frames_per_session as u32 {
                total += (2 + 4 + 2 + self.frame_len(session, seq)) as u64;
            }
        }
        total
    }
}

fn pipe_bytes() -> usize {
    std::env::var("SVWIN_MUX_READER_PIPE")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1024 * 1024)
}

fn proc_cpu_ns() -> Option<u64> {
    let mut total = 0u64;
    for entry in std::fs::read_dir("/proc/self/task").ok()? {
        let path = entry.ok()?.path().join("schedstat");
        let stat = std::fs::read_to_string(path).ok()?;
        total += stat.split_whitespace().next()?.parse::<u64>().ok()?;
    }
    Some(total)
}

/// Carrier that hands out the one pre-made client half.
struct OnceCarrier {
    stream: Arc<Mutex<Option<BoxedStream>>>,
}

impl MuxCarrier for OnceCarrier {
    fn open_carrier(
        &self,
    ) -> Pin<Box<dyn Future<Output = Result<BoxedStream, OutboundError>> + Send + '_>> {
        let stream = self.stream.clone();
        Box::pin(async move {
            let stream = stream
                .lock()
                .await
                .take()
                .expect("reader bench opens one carrier");
            Ok(stream)
        })
    }
}

fn tcp_target() -> Target {
    Target {
        address: VlessAddress::Ipv4(Ipv4Addr::LOCALHOST),
        port: 8080,
    }
}

fn fill_byte(session: usize, seq: u32) -> u8 {
    (seq as u8) ^ (session as u8).wrapping_mul(31)
}

/// Server: writes frames round-robin over sessions in reused batches.
async fn serve(mut server: DuplexStream, cfg: Config, start: Instant, barrier: Arc<Barrier>) {
    barrier.wait().await;
    let batch_frames = if cfg.mode == Mode::Small { 512 } else { 16 };
    let mut scratch = BytesMut::with_capacity(256 * 1024);
    let mut frame_index = 0u64; // global round-robin counter
    let total = cfg.frames();
    while frame_index < total {
        let stamp = start.elapsed().as_nanos() as u64;
        scratch.clear();
        for _ in 0..batch_frames {
            if frame_index >= total {
                break;
            }
            let seq = (frame_index / cfg.sessions as u64) as u32;
            let session = (frame_index % cfg.sessions as u64) as usize;
            let len = cfg.frame_len(session, seq);
            let id = (session + 1) as u16;
            scratch.put_u16(4);
            scratch.put_u16(id);
            scratch.put_u8(STATUS_KEEP);
            scratch.put_u8(OPTION_DATA);
            scratch.put_u16(len as u16);
            scratch.put_u32(seq);
            scratch.put_u64(stamp);
            scratch.put_u16(len as u16);
            let fill = fill_byte(session, seq);
            let body = len - HEADER;
            // BytesMut spare-capacity append in two fast chunks per frame.
            let old = scratch.len();
            scratch.resize(old + body, fill);
            frame_index += 1;
        }
        if server.write_all(&scratch).await.is_err() {
            return;
        }
    }
}

/// One consumer: reads its stream as sequence-numbered frames.
async fn consume(
    mut stream: BoxedStream,
    cfg: Config,
    session: usize,
    start: Instant,
    barrier: Arc<Barrier>,
) -> Vec<u64> {
    barrier.wait().await;
    let mut samples = Vec::with_capacity(cfg.frames_per_session);
    let mut header = [0u8; HEADER];
    let mut body = vec![0u8; 8 * 1024];
    for expected_seq in 0..cfg.frames_per_session as u32 {
        stream.read_exact(&mut header).await.expect("frame header");
        let seq = u32::from_be_bytes(header[0..4].try_into().unwrap());
        let stamp = u64::from_be_bytes(header[4..12].try_into().unwrap());
        let len = usize::from(u16::from_be_bytes([header[12], header[13]]));
        assert_eq!(seq, expected_seq, "session {session}: order");
        assert_eq!(len, cfg.frame_len(session, seq), "session {session}: len");
        let rest = &mut body[..len - HEADER];
        stream.read_exact(rest).await.expect("frame body");
        let fill = fill_byte(session, seq);
        assert!(
            rest.iter().all(|&b| b == fill),
            "session {session} seq {seq}: fill"
        );
        samples.push(start.elapsed().as_nanos() as u64 - stamp);
    }
    black_box(&body);
    samples
}

struct Outcome {
    elapsed: Duration,
    cpu_ns: Option<u64>,
    allocs: u64,
    alloc_bytes: u64,
    samples: Vec<u64>,
}

async fn run_once(cfg: Config) -> Outcome {
    let (client, server) = tokio::io::duplex(cfg.pipe);
    let carrier = Arc::new(OnceCarrier {
        stream: Arc::new(Mutex::new(Some(Box::new(client) as BoxedStream))),
    });
    let outbound = MuxOutbound::new(
        carrier as Arc<dyn MuxCarrier>,
        MuxOptions {
            concurrency: cfg.sessions as u16,
            ..MuxOptions::default()
        },
    );
    // Sequential opens allocate session ids 1..=sessions in order.
    let mut streams = Vec::with_capacity(cfg.sessions);
    for _ in 0..cfg.sessions {
        streams.push(outbound.connect(tcp_target()).await.expect("mux stream"));
    }

    let start = Instant::now();
    let barrier = Arc::new(Barrier::new(cfg.sessions + 2));
    ALLOCS.store(0, Ordering::Relaxed);
    ALLOC_BYTES.store(0, Ordering::Relaxed);
    MEASURING.store(true, Ordering::Relaxed);
    let cpu_start = proc_cpu_ns();

    let server_barrier = Arc::clone(&barrier);
    let server_task = tokio::spawn(serve(server, cfg, start, server_barrier));
    let mut tasks = JoinSet::new();
    for (session, stream) in streams.into_iter().enumerate() {
        let barrier = Arc::clone(&barrier);
        tasks.spawn(consume(stream, cfg, session, start, barrier));
    }
    barrier.wait().await;
    let mut samples = Vec::with_capacity(cfg.frames_per_session * cfg.sessions);
    while let Some(result) = tasks.join_next().await {
        samples.extend(result.expect("consumer task"));
    }
    server_task.await.expect("server task");
    let elapsed = start.elapsed();
    let cpu = proc_cpu_ns().zip(cpu_start).map(|(end, begin)| end - begin);
    MEASURING.store(false, Ordering::Relaxed);
    Outcome {
        elapsed,
        cpu_ns: cpu,
        allocs: ALLOCS.load(Ordering::Relaxed),
        alloc_bytes: ALLOC_BYTES.load(Ordering::Relaxed),
        samples,
    }
}

fn percentile(samples: &[u64], p: usize) -> f64 {
    if samples.is_empty() {
        return 0.0;
    }
    let index = (samples.len() - 1) * p / 100;
    samples[index] as f64 / 1e3
}

fn bench_config(name: &str, cfg: Config) {
    let runtime = Runtime::new().expect("runtime");
    // Warm-up (unmeasured): reach steady state on allocator and pools.
    let mut warm = cfg;
    warm.frames_per_session = 100;
    runtime.block_on(run_once(warm));

    let repeat: usize = std::env::var("SVWIN_MUX_READER_REPEAT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1)
        .max(1);
    let mut best: Option<(f64, Outcome)> = None;
    for _ in 0..repeat {
        let outcome = runtime.block_on(run_once(cfg));
        let fps = cfg.frames() as f64 / outcome.elapsed.as_secs_f64();
        println!(
            "mux-reader[{name}] run: {fps:.0} frames/s in {:.3} s, allocs {}",
            outcome.elapsed.as_secs_f64(),
            outcome.allocs,
        );
        if best.as_ref().is_none_or(|(b, _)| fps > *b) {
            best = Some((fps, outcome));
        }
    }
    let (fps, mut outcome) = best.expect("at least one run");
    outcome.samples.sort_unstable();
    let secs = outcome.elapsed.as_secs_f64();
    let gib = cfg.wire_bytes() as f64 / 1073741824.0 / secs;
    let p50 = percentile(&outcome.samples, 50);
    let p99 = percentile(&outcome.samples, 99);
    assert_eq!(
        outcome.samples.len() as u64,
        cfg.frames(),
        "every frame delivered exactly once"
    );
    println!(
        "mux-reader[{name}]: {:.0} frames/s, {gib:.3} GiB/s, {} frames x {} sessions, {:.3} s",
        fps,
        cfg.frames(),
        cfg.sessions,
        secs,
    );
    match outcome.cpu_ns {
        Some(cpu) => println!(
            "mux-reader[{name}]: p50 {p50:.1} us, p99 {p99:.1} us; cpu {:.3} s ({:.1}%), {:.0} ns/frame",
            cpu as f64 / 1e9,
            cpu as f64 / 1e9 / secs * 100.0,
            cpu as f64 / cfg.frames() as f64,
        ),
        None => println!("mux-reader[{name}]: p50 {p50:.1} us, p99 {p99:.1} us"),
    }
    println!(
        "mux-reader[{name}]: allocs {} ({:.2}/frame), alloc_bytes {} ({:.1} B/frame)",
        outcome.allocs,
        outcome.allocs as f64 / cfg.frames() as f64,
        outcome.alloc_bytes,
        outcome.alloc_bytes as f64 / cfg.frames() as f64,
    );
}

fn bench_mux_reader(_c: &mut Criterion) {
    let quick = std::env::var_os("SVWIN_MUX_READER_QUICK").is_some();
    bench_config("small", Config::small(quick));
    bench_config("bulk", Config::bulk(quick));
}

criterion_group!(benches, bench_mux_reader);
criterion_main!(benches);
