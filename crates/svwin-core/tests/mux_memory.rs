//! Memory and throughput of the mux layer under many streams.
//!
//! Opens `N` mux streams over one physical connection, echoes traffic on all
//! of them and reports RSS from `/proc/self/statm` plus aggregate throughput.
//! A counting allocator records heap traffic so a change can be attributed to
//! allocations instead of to noise.
//!
//! The measurement runs alone on purpose: RSS is process-wide and parallel
//! tests would pollute it. Run the two points with
//! `SVWIN_MUX_N=256 cargo test -p svwin-core --test mux_memory -- --ignored --nocapture`
//! and the same with `SVWIN_MUX_N=1024`.

use std::alloc::{GlobalAlloc, Layout, System};
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use bytes::Bytes;
use svwin_core::mux::{MuxCarrier, MuxOptions, MuxOutbound};
use svwin_core::outbound::{BoxedStream, Outbound, OutboundError, Target};
use svwin_proto::vless::VlessAddress;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::sync::Barrier;
use tokio::task::JoinSet;

const PAYLOAD: usize = 4 * 1024;
const ROUNDS: usize = 16;
const STATUS_KEEP: u8 = 0x02;
const OPTION_DATA: u8 = 0x01;

// ---------------------------------------------------------------------------
// Counting allocator
// ---------------------------------------------------------------------------

struct Counting;

static ALLOCS: AtomicUsize = AtomicUsize::new(0);
static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        let live = LIVE.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
        PEAK.fetch_max(live, Ordering::Relaxed);
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size(), Ordering::Relaxed);
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        LIVE.fetch_sub(layout.size(), Ordering::Relaxed);
        let live = LIVE.fetch_add(new_size, Ordering::Relaxed) + new_size;
        PEAK.fetch_max(live, Ordering::Relaxed);
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

#[derive(Debug, Clone, Copy)]
struct Memory {
    allocs: usize,
    live: usize,
    peak: usize,
    rss: usize,
}

fn memory() -> Memory {
    Memory {
        allocs: ALLOCS.load(Ordering::Relaxed),
        live: LIVE.load(Ordering::Relaxed),
        peak: PEAK.load(Ordering::Relaxed),
        rss: rss(),
    }
}

/// Resident set size in bytes, or 0 where `/proc` is unavailable.
fn rss() -> usize {
    let Ok(statm) = std::fs::read_to_string("/proc/self/statm") else {
        return 0;
    };
    let pages: usize = statm
        .split_whitespace()
        .nth(1)
        .and_then(|field| field.parse().ok())
        .unwrap_or(0);
    pages * 4096
}

// ---------------------------------------------------------------------------
// In-memory mux server
// ---------------------------------------------------------------------------

type ServerFn = Arc<
    dyn Fn(DuplexStream) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>
        + Send
        + Sync,
>;

struct TestCarrier {
    server: ServerFn,
}

impl TestCarrier {
    fn new<F, Fut>(server: F) -> Arc<Self>
    where
        F: Fn(DuplexStream) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = ()> + Send + 'static,
    {
        Arc::new(Self {
            server: Arc::new(move |stream| Box::pin(server(stream))),
        })
    }
}

impl MuxCarrier for TestCarrier {
    fn open_carrier(
        &self,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<BoxedStream, OutboundError>> + Send + '_>,
    > {
        let server = Arc::clone(&self.server);
        Box::pin(async move {
            let (client, server_half) = tokio::io::duplex(256 * 1024);
            tokio::spawn(server(server_half));
            Ok(Box::new(client) as BoxedStream)
        })
    }
}

/// Reads one frame: `meta_len:u16 | meta | [data_len:u16 | data]`.
async fn read_frame(server: &mut DuplexStream) -> Option<(u16, u8, u8, Bytes)> {
    let meta_len = usize::from(server.read_u16().await.ok()?);
    let mut meta = vec![0u8; meta_len];
    server.read_exact(&mut meta).await.ok()?;
    if meta.len() < 4 {
        return None;
    }
    let id = u16::from_be_bytes([meta[0], meta[1]]);
    let status = meta[2];
    let option = meta[3];
    let payload = if option & OPTION_DATA != 0 {
        let len = usize::from(server.read_u16().await.ok()?);
        let mut data = vec![0u8; len];
        server.read_exact(&mut data).await.ok()?;
        Bytes::from(data)
    } else {
        Bytes::new()
    };
    Some((id, status, option, payload))
}

/// Writes one data frame back to the client.
async fn write_data(server: &mut DuplexStream, id: u16, payload: &[u8]) -> std::io::Result<()> {
    let mut out = Vec::with_capacity(8 + payload.len());
    out.extend_from_slice(&4u16.to_be_bytes()); // meta_len
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&[STATUS_KEEP, OPTION_DATA]);
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    server.write_all(&out).await
}

/// Generic frame reader over either duplex half (see `read_frame`).
async fn read_frame_from<S: AsyncReadExt + Unpin>(server: &mut S) -> Option<(u16, u8, u8, Bytes)> {
    let meta_len = usize::from(server.read_u16().await.ok()?);
    let mut meta = vec![0u8; meta_len];
    server.read_exact(&mut meta).await.ok()?;
    if meta.len() < 4 {
        return None;
    }
    let id = u16::from_be_bytes([meta[0], meta[1]]);
    let status = meta[2];
    let option = meta[3];
    let payload = if option & OPTION_DATA != 0 {
        let len = usize::from(server.read_u16().await.ok()?);
        let mut data = vec![0u8; len];
        server.read_exact(&mut data).await.ok()?;
        Bytes::from(data)
    } else {
        Bytes::new()
    };
    Some((id, status, option, payload))
}

/// Writes one data frame through any writer (see `write_data`).
async fn write_data_to<S: AsyncWriteExt + Unpin>(
    server: &mut S,
    id: u16,
    payload: &[u8],
) -> std::io::Result<()> {
    let mut out = Vec::with_capacity(8 + payload.len());
    out.extend_from_slice(&4u16.to_be_bytes());
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&[STATUS_KEEP, OPTION_DATA]);
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    server.write_all(&out).await
}

/// Unsolicited-push server for the saturation bench: every session the
/// client opens gets a pusher task writing `SVWIN_MUX_PUSH` 8 KiB frames
/// (default 256 = 2 MiB attempted per session) whether or not the client
/// ever reads. Under the old per-session bound that fills
/// `64 × 8 KiB` per session; under the global queue budget the client
/// readers stall at the budget and the pushers park on the pipe.
async fn serve_push(stream: DuplexStream) {
    let (mut rd, wr) = tokio::io::split(stream);
    let wr = Arc::new(tokio::sync::Mutex::new(wr));
    // Pushers start only once every session is registered (SVWIN_MUX_N, the
    // same value the client opens): otherwise the first session's pusher
    // floods its per-session channel while the client is still opening the
    // rest, and the reader parks there before the global budget ever fills.
    let target = env_usize("SVWIN_MUX_N", 1000);
    let rounds = env_usize("SVWIN_MUX_PUSH", 256);
    let mut ids = Vec::new();
    let mut started = false;
    while let Some((id, status, _, _payload)) = read_frame_from(&mut rd).await {
        if (status == 0x01 || status == STATUS_KEEP) && !ids.contains(&id) {
            ids.push(id);
        }
        if !started && ids.len() >= target {
            started = true;
            for &id in &ids {
                let wr = Arc::clone(&wr);
                tokio::spawn(async move {
                    let chunk = vec![0x5Au8; 8192];
                    for _ in 0..rounds {
                        let mut half = wr.lock().await;
                        if write_data_to(&mut *half, id, &chunk).await.is_err() {
                            return;
                        }
                    }
                });
            }
        }
    }
}

/// Echoes every stream payload and acknowledges End frames.
async fn serve_echo(mut server: DuplexStream) {
    while let Some((id, status, _, payload)) = read_frame(&mut server).await {
        if (status == STATUS_KEEP || status == 0x01)
            && !payload.is_empty()
            && write_data(&mut server, id, &payload).await.is_err()
        {
            return;
        }
    }
}

fn tcp_target() -> Target {
    Target {
        address: VlessAddress::Ipv4(Ipv4Addr::LOCALHOST),
        port: 8080,
    }
}

// ---------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------

fn env_usize(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(default)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "memory measurement; run with SVWIN_MUX_N=<streams> -- --ignored --nocapture"]
async fn mux_memory_and_throughput() {
    let n = env_usize("SVWIN_MUX_N", 256);
    let rounds = env_usize("SVWIN_MUX_ROUNDS", ROUNDS);

    let carrier = TestCarrier::new(serve_echo);
    let outbound = Arc::new(MuxOutbound::new(
        carrier as Arc<dyn MuxCarrier>,
        MuxOptions {
            concurrency: n as u16,
            ..MuxOptions::default()
        },
    ));

    let baseline = memory();
    let opened_barrier = Arc::new(Barrier::new(n + 1));
    let start_barrier = Arc::new(Barrier::new(n + 1));
    // Shared, not cloned per task: a 4 KiB copy per stream would dominate the
    // "all streams open" RSS reading and hide the mux state itself.
    let payload = Arc::new(vec![0xABu8; PAYLOAD]);
    let mut tasks = JoinSet::new();

    for _ in 0..n {
        let outbound = Arc::clone(&outbound);
        let opened = Arc::clone(&opened_barrier);
        let start = Arc::clone(&start_barrier);
        let payload = Arc::clone(&payload);
        tasks.spawn(async move {
            let stream = outbound.connect(tcp_target()).await.expect("stream");
            let (mut reader, mut writer) = tokio::io::split(stream);
            opened.wait().await;
            start.wait().await;
            let mut echoed = vec![0u8; payload.len()];
            for _ in 0..rounds {
                writer.write_all(&payload).await.expect("write");
                writer.flush().await.expect("flush");
                reader.read_exact(&mut echoed).await.expect("read");
                assert_eq!(echoed, payload[..]);
            }
        });
    }

    opened_barrier.wait().await;
    let opened = memory();

    let started = Instant::now();
    start_barrier.wait().await;
    while let Some(result) = tasks.join_next().await {
        result.expect("stream task");
    }
    let elapsed = started.elapsed();
    let finished = memory();

    let bytes = (n * rounds * PAYLOAD * 2) as f64; // written and echoed
    let mbit = bytes * 8.0 / elapsed.as_secs_f64() / 1_000_000.0;
    println!(
        "N={n} rounds={rounds} payload={PAYLOAD} elapsed={:?} throughput={mbit:.1} Mbit/s",
        elapsed
    );
    println!(
        "RSS: baseline {} KiB, open {} KiB (+{} KiB), after traffic {} KiB; heap live {} KiB, peak {} KiB, allocs {}",
        baseline.rss / 1024,
        opened.rss / 1024,
        (opened.rss.saturating_sub(baseline.rss)) / 1024,
        finished.rss / 1024,
        finished.live / 1024,
        finished.peak / 1024,
        finished.allocs - baseline.allocs,
    );
}

/// Saturation bench for the global mux queue budget: N sessions whose peer
/// pushes data the client never reads. Reports RSS at the saturated steady
/// state, the charged budget bytes, p99 latency of 8 KiB reads on the first
/// stream while saturated, and RSS after every stream is dropped.
///
/// Run alone (RSS is process-wide), e.g.:
/// `SVWIN_MUX_N=1000 cargo test -p svwin-core --test mux_memory mux_memory_saturated_queues -- --ignored --nocapture`
/// The pre-budget behaviour is reproduced with
/// `SVWIN_MUX_QUEUE_BUDGET_BYTES=536870912 SVWIN_MUX_PUSH=64` (huge global
/// budget; the old per-session 64-delivery cap is then the only bound).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "saturation measurement; run alone with SVWIN_MUX_N=<streams>"]
async fn mux_memory_saturated_queues() {
    let n = env_usize("SVWIN_MUX_N", 1000);
    let carrier = TestCarrier::new(serve_push);
    let outbound = Arc::new(MuxOutbound::new(
        carrier as Arc<dyn MuxCarrier>,
        MuxOptions {
            concurrency: n as u16,
            max_reuse: u32::MAX,
            ..MuxOptions::default()
        },
    ));
    let limit = outbound.queue_budget_limit();

    let baseline = memory();
    let mut streams = Vec::new();
    for _ in 0..n {
        let mut stream = outbound.connect(tcp_target()).await.expect("stream");
        // Triggers the New frame so the server starts pushing to this id.
        stream.write_all(b"go").await.expect("write");
        streams.push(stream);
    }
    let opened = memory();

    // Poll until the charged bytes stop moving (readers parked on the
    // budget, or every per-session channel full in the huge-budget run).
    let deadline = Instant::now() + std::time::Duration::from_secs(120);
    let mut stable = 0u32;
    let mut last_used = usize::MAX;
    let used = loop {
        let used = outbound.queue_budget_used();
        if used == last_used {
            stable += 1;
            if stable >= 30 {
                break used;
            }
        } else {
            stable = 0;
            last_used = used;
        }
        assert!(
            Instant::now() < deadline,
            "queues never settled: used={used} limit={limit}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    };
    let saturated = memory();

    // p99 of 8 KiB reads on the first stream while the others stay saturated.
    let (mut reader, writer) = tokio::io::split(streams.remove(0));
    let mut samples = Vec::new();
    let mut buf = vec![0u8; 8192];
    for _ in 0..200 {
        let started = Instant::now();
        match tokio::time::timeout(
            std::time::Duration::from_secs(10),
            reader.read_exact(&mut buf),
        )
        .await
        {
            Ok(Ok(_)) => samples.push(started.elapsed()),
            other => {
                println!("p99 sampling stopped: {other:?}");
                break;
            }
        }
    }
    samples.sort();
    let p99 = samples
        .get((samples.len() as f64 * 0.99) as usize)
        .copied()
        .unwrap_or_default();
    let p50 = samples.get(samples.len() / 2).copied().unwrap_or_default();

    drop(reader);
    // Both halves must go: a live writer half keeps the whole MuxStream
    // (and its queued, budget-charged deliveries) alive.
    drop(writer);
    drop(streams);
    let deadline = Instant::now() + std::time::Duration::from_secs(30);
    while outbound.queue_budget_used() != 0 {
        assert!(
            Instant::now() < deadline,
            "budget never freed after drop: {}",
            outbound.queue_budget_used()
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    drop(outbound);
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    let finished = memory();

    println!(
        "SATURATED N={n} limit={} KiB used={} KiB ({} B/session avg)",
        limit / 1024,
        used / 1024,
        used / n.max(1),
    );
    println!(
        "RSS KiB: baseline {}, open {} (+{}), saturated {} (+{} over baseline), after drop+1s {} ({:+} over baseline)",
        baseline.rss / 1024,
        opened.rss / 1024,
        opened.rss.saturating_sub(baseline.rss) / 1024,
        saturated.rss / 1024,
        saturated.rss.saturating_sub(baseline.rss) / 1024,
        finished.rss / 1024,
        (finished.rss as i64 - baseline.rss as i64) / 1024,
    );
    println!(
        "heap live KiB: saturated {}, peak {}, after drop {}; read latency under saturation: p50 {:?}, p99 {:?} ({} samples)",
        saturated.live / 1024,
        saturated.peak / 1024,
        finished.live / 1024,
        p50,
        p99,
        samples.len(),
    );
}
