//! Priority bench for the mux writer: FIFO vs DRR vs RFC 9218-style classes.
//!
//! One mux connection carries many streams over an in-memory duplex carrier
//! with an echo server paced to a link rate (without the pacer everything
//! drains before a backlog exists and head-of-line blocking is invisible).
//!
//! * `mixed`: 16 bulk uploaders (8 KiB frames, [`HEAVY_BYTES`] in total) and
//!   4 interactive request/response streams ([`LIGHT_MSG`] byte messages).
//!   The metric is the *write* latency of the interactive streams: the time
//!   `write_all` waits in the mux writer, i.e. exactly the queueing the
//!   scheduler controls. Bulk throughput and the Jain index over the bulk
//!   streams show what the interactive preference costs.
//! * `pageload`: 16 bulk uploaders and 4 "browsers"; every browser request
//!   opens a fresh mux stream, writes a request, reads the echo and closes,
//!   like a page load's many short connections. The metric is the whole
//!   request latency (open + write + response), the user-visible number.
//!
//! Run: `cargo bench -p svwin-bench --bench mux_priority`
//! * `SVWIN_MUX_PRIO_MODE=mixed,pageload` - scenarios;
//! * `SVWIN_MUX_PRIO_REPEAT=5` - runs per configuration (median [min-max]);
//! * `SVWIN_MUX_PRIO_RATE=125` - server read rate in MiB/s (0 = unpaced);
//! * `SVWIN_MUX_PRIO_HEAVY=16` - bulk streams;
//! * `SVWIN_MUX_PRIO_LIGHT=4` - interactive streams / browsers;
//! * `SVWIN_MUX_PRIO_REQUESTS=64` - page requests per browser.

use std::collections::HashMap;
use std::hint::black_box;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use svwin_core::mux::scheduler::MuxScheduler;
use svwin_core::mux::{MuxCarrier, MuxOptions, MuxOutbound};
use svwin_core::outbound::{BoxedStream, Outbound, OutboundError, Target};
use svwin_proto::vless::VlessAddress;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::runtime::Runtime;
use tokio::sync::Barrier;
use tokio::task::JoinSet;

/// Bytes every bulk uploader moves in one run (divided by the stream count).
const HEAVY_BYTES: usize = 16 * 1024 * 1024;
/// One mux stream frame, matching the writer's `STREAM_CHUNK`.
const FRAME_BYTES: usize = 8 * 1024;
/// Interactive message size in `mixed`.
const LIGHT_MSG: usize = 256;
/// Interactive bytes per stream in `mixed`.
const LIGHT_BYTES: usize = 64 * 1024;
/// Request and response size of one page-load request.
const PAGE_MSG: usize = 1024;
/// TCP port of the bulk streams; every other port is interactive.
const HEAVY_PORT: u16 = 9001;
const LIGHT_PORT: u16 = 9000;
/// Physical buffer between client and server.
const DUPLEX_BYTES: usize = 64 * 1024;

const STATUS_NEW: u8 = 0x01;
const STATUS_KEEP: u8 = 0x02;
const OPTION_DATA: u8 = 0x01;

// ---------------------------------------------------------------------------
// Carrier with an echo / sink server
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
            let (client, server_half) = tokio::io::duplex(DUPLEX_BYTES);
            tokio::spawn(server(server_half));
            Ok(Box::new(client) as BoxedStream)
        })
    }
}

/// Paces server reads to a link rate.
struct Pacer {
    /// Nanoseconds of service owed to the wire.
    debt_ns: f64,
    rate: f64,
}

impl Pacer {
    fn new(rate: f64) -> Self {
        Self { debt_ns: 0.0, rate }
    }

    /// Accounts `bytes` of wire and sleeps when at least a millisecond of
    /// service is owed (tokio timers have millisecond granularity).
    async fn consume(&mut self, bytes: usize) {
        if self.rate <= 0.0 {
            return;
        }
        self.debt_ns += bytes as f64 / self.rate * 1e9;
        if self.debt_ns >= 1_000_000.0 {
            let wait = Duration::from_nanos(self.debt_ns as u64);
            self.debt_ns = 0.0;
            tokio::time::sleep(wait).await;
        }
    }
}

/// Reads one frame: `meta_len:u16 | meta | [data_len:u16 | data]`.
/// The destination port of a frame that carries a target (`New`) is returned
/// so the server can tell the heavy streams from the light ones.
async fn read_frame(server: &mut DuplexStream) -> Option<(u16, u8, Option<u16>, Bytes)> {
    let meta_len = usize::from(server.read_u16().await.ok()?);
    let mut meta = vec![0u8; meta_len];
    server.read_exact(&mut meta).await.ok()?;
    if meta.len() < 4 {
        return None;
    }
    let id = u16::from_be_bytes([meta[0], meta[1]]);
    let status = meta[2];
    let option = meta[3];
    // meta: session:u16 | status | option | [network | port:u16 | addr...]
    let port = (meta.len() >= 7).then(|| u16::from_be_bytes([meta[5], meta[6]]));
    let payload = if option & OPTION_DATA != 0 {
        let len = usize::from(server.read_u16().await.ok()?);
        let mut data = vec![0u8; len];
        server.read_exact(&mut data).await.ok()?;
        Bytes::from(data)
    } else {
        Bytes::new()
    };
    Some((id, status, port, payload))
}

async fn write_data(server: &mut DuplexStream, id: u16, payload: &[u8]) -> std::io::Result<()> {
    let mut out = Vec::with_capacity(8 + payload.len());
    out.extend_from_slice(&4u16.to_be_bytes());
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&[STATUS_KEEP, OPTION_DATA]);
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    server.write_all(&out).await
}

/// Echoes interactive streams, sinks the bulk one (target port [`HEAVY_PORT`]).
async fn serve(mut server: DuplexStream, rate: f64) {
    let mut heavy: HashMap<u16, bool> = HashMap::new();
    let mut pacer = Pacer::new(rate);
    while let Some((id, status, port, payload)) = read_frame(&mut server).await {
        pacer.consume(payload.len() + 8).await;
        if status == STATUS_NEW {
            heavy.insert(id, port == Some(HEAVY_PORT));
        }
        if payload.is_empty() {
            continue;
        }
        if heavy.get(&id).copied().unwrap_or(false) {
            continue; // sink: the bulk upload is discarded
        }
        if write_data(&mut server, id, &payload).await.is_err() {
            return;
        }
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn tcp_target(port: u16) -> Target {
    Target {
        address: VlessAddress::Ipv4(Ipv4Addr::LOCALHOST),
        port,
    }
}

fn env_usize(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(default)
}

fn percentile(samples: &mut [Duration], p: usize) -> Duration {
    if samples.is_empty() {
        return Duration::ZERO;
    }
    samples.sort_unstable();
    samples[(samples.len() - 1) * p / 100]
}

fn jain(counts: &[u64]) -> f64 {
    let sum: f64 = counts.iter().map(|&c| c as f64).sum();
    let squares: f64 = counts.iter().map(|&c| (c as f64) * (c as f64)).sum();
    if squares == 0.0 {
        return f64::NAN;
    }
    sum * sum / (counts.len() as f64 * squares)
}

fn median(values: &mut Vec<f64>) -> f64 {
    values.retain(|v| v.is_finite());
    if values.is_empty() {
        return f64::NAN;
    }
    values.sort_by(|a, b| a.partial_cmp(b).expect("finite"));
    values[values.len() / 2]
}

fn fmt(value: f64, digits: usize) -> String {
    if value.is_finite() {
        format!("{value:.digits$}")
    } else {
        "n/a".to_owned()
    }
}

/// `median [min-max]` of one metric over the runs.
fn spread(values: &mut Vec<f64>, scale: f64, unit: &str, digits: usize) -> String {
    values.retain(|v| v.is_finite());
    if values.is_empty() {
        return "n/a".to_owned();
    }
    values.sort_by(|a, b| a.partial_cmp(b).expect("finite"));
    let min = values[0] * scale;
    let max = values[values.len() - 1] * scale;
    let median = values[values.len() / 2] * scale;
    format!("{median:.digits$} [{min:.digits$}-{max:.digits$}] {unit}")
}

fn outbound(
    carrier: Arc<TestCarrier>,
    n: usize,
    scheduler: MuxScheduler,
    quantum: Option<usize>,
) -> Arc<MuxOutbound> {
    Arc::new(MuxOutbound::new(
        carrier as Arc<dyn MuxCarrier>,
        MuxOptions {
            // Headroom: short-lived page requests open and close streams while
            // the bulk ones stay open; a full pool would dial a second
            // connection and split the measurement.
            concurrency: u16::try_from(n + 16).expect("streams fit u16"),
            scheduler,
            scheduler_quantum: quantum,
            ..MuxOptions::default()
        },
    ))
}

// ---------------------------------------------------------------------------
// Mixed workload: 16 bulk uploaders + interactive request/response streams
// ---------------------------------------------------------------------------

struct MixedRun {
    /// Time each interactive `write_all` spent in the mux writer.
    write: Vec<Duration>,
    jain_bulk: Vec<f64>,
    /// Time each bulk stream needed for its whole quota.
    heavy_finish: Vec<Duration>,
    light_bytes: u64,
    heavy_bytes: u64,
    elapsed: Duration,
}

enum StreamEnd {
    Heavy(Duration),
    Light { write: Vec<Duration>, bytes: u64 },
}

async fn run_mixed(
    scheduler: MuxScheduler,
    heavy_count: usize,
    light_count: usize,
    quantum: Option<usize>,
    rate: f64,
) -> MixedRun {
    let n = heavy_count + light_count;
    let carrier = TestCarrier::new(move |server| serve(server, rate));
    let outbound = outbound(carrier, n, scheduler, quantum);
    let delivered: Arc<Vec<AtomicU64>> =
        Arc::new((0..heavy_count).map(|_| AtomicU64::new(0)).collect());
    let barrier = Arc::new(Barrier::new(n + 1));
    let mut tasks = JoinSet::new();

    let heavy_bytes = HEAVY_BYTES / heavy_count;
    for index in 0..heavy_count {
        let outbound = Arc::clone(&outbound);
        let barrier = Arc::clone(&barrier);
        let delivered = Arc::clone(&delivered);
        tasks.spawn(async move {
            let mut stream = outbound
                .connect(tcp_target(HEAVY_PORT))
                .await
                .expect("heavy mux stream");
            let chunk = vec![0xA5u8; 4 * FRAME_BYTES];
            barrier.wait().await;
            let started = Instant::now();
            let mut sent = 0;
            while sent < heavy_bytes {
                stream.write_all(&chunk).await.expect("heavy write");
                sent += chunk.len();
                delivered[index].fetch_add(chunk.len() as u64, Ordering::Relaxed);
            }
            let _ = stream.shutdown().await;
            StreamEnd::Heavy(started.elapsed())
        });
    }

    for _ in 0..light_count {
        let outbound = Arc::clone(&outbound);
        let barrier = Arc::clone(&barrier);
        tasks.spawn(async move {
            let mut stream = outbound
                .connect(tcp_target(LIGHT_PORT))
                .await
                .expect("light mux stream");
            let request = vec![0x5Au8; LIGHT_MSG];
            let mut response = vec![0u8; LIGHT_MSG];
            barrier.wait().await;
            let mut write = Vec::new();
            let mut moved = 0;
            while moved < LIGHT_BYTES {
                let started = Instant::now();
                stream.write_all(&request).await.expect("light write");
                write.push(started.elapsed());
                stream.read_exact(&mut response).await.expect("light read");
                moved += LIGHT_MSG;
            }
            let _ = stream.shutdown().await;
            StreamEnd::Light {
                write,
                bytes: moved as u64,
            }
        });
    }

    barrier.wait().await;

    let total_heavy = (heavy_bytes * heavy_count) as u64;
    let per_heavy = heavy_bytes as u64;
    let sampler = {
        let delivered = Arc::clone(&delivered);
        tokio::spawn(async move {
            let mut samples = Vec::new();
            let mut previous = vec![0u64; heavy_count];
            loop {
                // 4 ms: at ~60 MiB/s that is ~250 KiB, several 32 KiB bulk
                // jobs per window, so the index measures the split between
                // streams and not the granularity of one completion.
                tokio::time::sleep(Duration::from_millis(4)).await;
                let counts: Vec<u64> = delivered
                    .iter()
                    .map(|counter| counter.load(Ordering::Relaxed))
                    .collect();
                if counts.iter().sum::<u64>() >= total_heavy {
                    break;
                }
                // A window where a bulk stream already finished would score
                // the scheduler for the finishing order, not for fairness.
                if counts.iter().any(|&count| count >= per_heavy) {
                    break;
                }
                let deltas: Vec<u64> = counts
                    .iter()
                    .zip(&previous)
                    .map(|(now, before)| now - before)
                    .collect();
                previous = counts;
                if deltas.iter().sum::<u64>() == 0 {
                    continue;
                }
                samples.push(jain(&deltas));
            }
            samples
        })
    };

    let started = Instant::now();
    let mut run = MixedRun {
        write: Vec::new(),
        jain_bulk: Vec::new(),
        heavy_finish: Vec::new(),
        light_bytes: 0,
        heavy_bytes: total_heavy,
        elapsed: Duration::ZERO,
    };
    while let Some(result) = tasks.join_next().await {
        match result.expect("stream task") {
            StreamEnd::Heavy(elapsed) => run.heavy_finish.push(elapsed),
            StreamEnd::Light { write, bytes } => {
                run.write.extend(write);
                run.light_bytes += bytes;
            }
        }
    }
    run.elapsed = started.elapsed();
    run.jain_bulk = sampler.await.expect("sampler");
    run
}

// ---------------------------------------------------------------------------
// Page-load workload: short-lived request streams under bulk load
// ---------------------------------------------------------------------------

struct PageRun {
    /// Whole request latency: open + write + response.
    request: Vec<Duration>,
    heavy_bytes: u64,
    elapsed: Duration,
}

async fn run_pageload(
    scheduler: MuxScheduler,
    heavy_count: usize,
    browsers: usize,
    requests: usize,
    quantum: Option<usize>,
    rate: f64,
) -> PageRun {
    let n = heavy_count + browsers;
    let carrier = TestCarrier::new(move |server| serve(server, rate));
    let outbound = outbound(carrier, n, scheduler, quantum);
    let barrier = Arc::new(Barrier::new(n + 1));
    let mut tasks = JoinSet::new();

    let heavy_bytes = HEAVY_BYTES / heavy_count;
    for _ in 0..heavy_count {
        let outbound = Arc::clone(&outbound);
        let barrier = Arc::clone(&barrier);
        tasks.spawn(async move {
            let mut stream = outbound
                .connect(tcp_target(HEAVY_PORT))
                .await
                .expect("heavy mux stream");
            let chunk = vec![0xA5u8; 4 * FRAME_BYTES];
            barrier.wait().await;
            let mut sent = 0;
            while sent < heavy_bytes {
                stream.write_all(&chunk).await.expect("heavy write");
                sent += chunk.len();
            }
            let _ = stream.shutdown().await;
            Vec::new()
        });
    }

    for _ in 0..browsers {
        let outbound = Arc::clone(&outbound);
        let barrier = Arc::clone(&barrier);
        tasks.spawn(async move {
            let request = vec![0x33u8; PAGE_MSG];
            let mut response = vec![0u8; PAGE_MSG];
            barrier.wait().await;
            let mut latencies = Vec::with_capacity(requests);
            for _ in 0..requests {
                let started = Instant::now();
                let mut stream = outbound
                    .connect(tcp_target(LIGHT_PORT))
                    .await
                    .expect("page mux stream");
                stream.write_all(&request).await.expect("page write");
                stream.read_exact(&mut response).await.expect("page read");
                latencies.push(started.elapsed());
                let _ = stream.shutdown().await;
                drop(stream);
            }
            latencies
        });
    }

    barrier.wait().await;
    let started = Instant::now();
    let mut run = PageRun {
        request: Vec::new(),
        heavy_bytes: (heavy_bytes * heavy_count) as u64,
        elapsed: Duration::ZERO,
    };
    while let Some(result) = tasks.join_next().await {
        run.request.extend(result.expect("stream task"));
    }
    run.elapsed = started.elapsed();
    run
}

// ---------------------------------------------------------------------------
// Report
// ---------------------------------------------------------------------------

fn main() {
    let runtime = Runtime::new().expect("runtime");
    let modes: Vec<String> = std::env::var("SVWIN_MUX_PRIO_MODE")
        .map(|value| {
            value
                .split(',')
                .map(|part| part.trim().to_owned())
                .collect()
        })
        .unwrap_or_else(|_| vec!["mixed".into(), "pageload".into()]);
    let repeat = env_usize("SVWIN_MUX_PRIO_REPEAT", 5).max(1);
    let heavy_count = env_usize("SVWIN_MUX_PRIO_HEAVY", 16).max(1);
    let light_count = env_usize("SVWIN_MUX_PRIO_LIGHT", 4).max(1);
    let requests = env_usize("SVWIN_MUX_PRIO_REQUESTS", 64).max(1);
    let rate = env_usize("SVWIN_MUX_PRIO_RATE", 125) as f64 * 1024.0 * 1024.0;
    let schedulers = [
        ("fifo", MuxScheduler::Fifo),
        ("drr", MuxScheduler::Drr),
        ("priority", MuxScheduler::Priority),
    ];

    for mode in &modes {
        match mode.as_str() {
            "mixed" => {
                println!(
                    "# mixed: {heavy_count} heavy ({:.0} MiB total) + {light_count} light ({} KiB RTT each), server {:.0} MiB/s\n",
                    HEAVY_BYTES as f64 / (1024.0 * 1024.0),
                    LIGHT_BYTES / 1024,
                    rate / (1024.0 * 1024.0)
                );
                println!(
                    "| scheduler | write p50 | p95 | p99 | light MiB/s | bulk MiB/s | bulk finish | Jain bulk |"
                );
                println!("|---|---:|---:|---:|---:|---:|---:|---:|");
                for (name, scheduler) in schedulers {
                    let mut p50 = Vec::new();
                    let mut p95 = Vec::new();
                    let mut p99 = Vec::new();
                    let mut jains = Vec::new();
                    let mut finishes = Vec::new();
                    let mut light_bytes = 0u64;
                    let mut heavy_bytes = 0u64;
                    let mut elapsed = Duration::ZERO;
                    for _ in 0..repeat {
                        let mut run = runtime.block_on(run_mixed(
                            scheduler,
                            heavy_count,
                            light_count,
                            None,
                            rate,
                        ));
                        p50.push(percentile(&mut run.write, 50).as_secs_f64() * 1e6);
                        p95.push(percentile(&mut run.write, 95).as_secs_f64() * 1e6);
                        p99.push(percentile(&mut run.write, 99).as_secs_f64() * 1e6);
                        jains.push(median(&mut run.jain_bulk));
                        finishes.extend(
                            run.heavy_finish
                                .iter()
                                .map(|finish| finish.as_secs_f64() * 1e3),
                        );
                        light_bytes += run.light_bytes;
                        heavy_bytes += run.heavy_bytes;
                        elapsed += run.elapsed;
                    }
                    let light_mibs = light_bytes as f64 / elapsed.as_secs_f64() / (1024.0 * 1024.0);
                    let heavy_mibs = heavy_bytes as f64 / elapsed.as_secs_f64() / (1024.0 * 1024.0);
                    println!(
                        "| {name} | {} | {} | {} | {light_mibs:.2} | {heavy_mibs:.2} | {} | {} |",
                        spread(&mut p50, 1.0, "µs", 1),
                        spread(&mut p95, 1.0, "µs", 1),
                        spread(&mut p99, 1.0, "µs", 1),
                        spread(&mut finishes, 1.0, "ms", 1),
                        fmt(median(&mut jains), 4),
                    );
                }
                println!();
            }
            "pageload" => {
                println!(
                    "# pageload: {heavy_count} heavy + {light_count} browsers x {requests} short requests (fresh stream each), server {:.0} MiB/s\n",
                    rate / (1024.0 * 1024.0)
                );
                println!("| scheduler | request p50 | p95 | p99 | bulk MiB/s |");
                println!("|---|---:|---:|---:|---:|");
                for (name, scheduler) in schedulers {
                    let mut p50 = Vec::new();
                    let mut p95 = Vec::new();
                    let mut p99 = Vec::new();
                    let mut heavy_bytes = 0u64;
                    let mut elapsed = Duration::ZERO;
                    for _ in 0..repeat {
                        let mut run = runtime.block_on(run_pageload(
                            scheduler,
                            heavy_count,
                            light_count,
                            requests,
                            None,
                            rate,
                        ));
                        p50.push(percentile(&mut run.request, 50).as_secs_f64() * 1e3);
                        p95.push(percentile(&mut run.request, 95).as_secs_f64() * 1e3);
                        p99.push(percentile(&mut run.request, 99).as_secs_f64() * 1e3);
                        heavy_bytes += run.heavy_bytes;
                        elapsed += run.elapsed;
                    }
                    let heavy_mibs = heavy_bytes as f64 / elapsed.as_secs_f64() / (1024.0 * 1024.0);
                    println!(
                        "| {name} | {} | {} | {} | {heavy_mibs:.2} |",
                        spread(&mut p50, 1.0, "ms", 2),
                        spread(&mut p95, 1.0, "ms", 2),
                        spread(&mut p99, 1.0, "ms", 2),
                    );
                }
                println!();
            }
            other => eprintln!("unknown mode: {other}"),
        }
    }
    black_box(());
}
