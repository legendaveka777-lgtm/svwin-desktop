//! Fairness bench for the mux writer: FIFO vs DRR under mixed and equal load.
//!
//! One mux connection carries `N` streams over an in-memory duplex carrier
//! with an echo server. The server reads at a configurable link rate, so
//! queues actually build (on an unpaced in-memory duplex every write drains
//! before a backlog exists and head-of-line blocking is invisible).
//!
//! * `mixed`: one heavy stream uploads 8 MiB in 8 KiB frames while the other
//!   `N-1` streams do small request/response round trips (16 KiB each, 256 B
//!   messages). The metric is the *write* latency of the light streams: the
//!   time `write_all` waits in the mux writer, i.e. exactly the queueing the
//!   scheduler controls, without the echo server in the number. RTT is shown
//!   for context. The Jain index is computed over the per-window delivered
//!   bytes of the light flows: they have equal demand and equal message
//!   size, which is where the index is applicable (the heavy flow is
//!   excluded, its demand is 512x larger).
//! * `equal`: every stream moves the same 256 KiB; the Jain index of
//!   delivered bytes sampled while the backlog exists is the control: with
//!   equal demand even FIFO is expected to look fair.
//!
//! The heavy stream uploads (not downloads) on purpose: the scheduler sits on
//! the write path of the mux client, so an upload is what it arbitrates. The
//! echo server is a plain task, not a mux endpoint.
//!
//! Run: `cargo bench --bench mux_fair`
//! * `SVWIN_MUX_FAIR_NS=8,32,128` - stream counts;
//! * `SVWIN_MUX_FAIR_REPEAT=5` - runs per configuration; the table shows
//!   median [min-max] across runs, not a pooled sample;
//! * `SVWIN_MUX_FAIR_MODE=mixed,equal` - scenarios;
//! * `SVWIN_MUX_FAIR_QUANTUM=0,8192,2048,1024` - DRR quantum variants
//!   (0 = adaptive);
//! * `SVWIN_MUX_FAIR_RATE=125` - server read rate in MiB/s (0 = unpaced).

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

/// Bytes the heavy stream uploads in `mixed`.
const HEAVY_BYTES: usize = 8 * 1024 * 1024;
/// One mux stream frame, matching the writer's `STREAM_CHUNK`.
const FRAME_BYTES: usize = 8 * 1024;
/// Light payload per message.
const LIGHT_MSG: usize = 256;
/// Total bytes each light stream moves in `mixed`.
const LIGHT_BYTES: usize = 16 * 1024;
/// Bytes per stream in `equal`.
const EQUAL_BYTES: usize = 256 * 1024;
/// Payload per message in `equal`.
const EQUAL_MSG: usize = 512;
/// TCP port of the heavy stream; anything else is a light stream.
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
/// so the server can tell the heavy stream from the light ones.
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

/// Echoes light streams, sinks the heavy one (target port [`HEAVY_PORT`]).
async fn serve_mixed(mut server: DuplexStream, rate: f64) {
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

fn env_list(name: &str, default: &[usize]) -> Vec<usize> {
    match std::env::var(name) {
        Ok(value) => value
            .split(',')
            .filter_map(|part| part.trim().parse().ok())
            .collect(),
        Err(_) => default.to_vec(),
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

/// `median [min-max]` of one metric over the runs: the interval is the
/// run-to-run spread, not a confidence interval of a pooled sample.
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

// ---------------------------------------------------------------------------
// Mixed workload
// ---------------------------------------------------------------------------

struct MixedRun {
    /// Time each light `write_all` spent in the mux writer.
    write: Vec<Duration>,
    /// Full light request/response round trip, for context.
    rtt: Vec<Duration>,
    jain: Vec<f64>,
    light_bytes: u64,
    elapsed: Duration,
}

enum StreamEnd {
    Heavy(Duration),
    Light {
        write: Vec<Duration>,
        rtt: Vec<Duration>,
        bytes: u64,
    },
}

async fn run_mixed(
    scheduler: MuxScheduler,
    n: usize,
    heavy_count: usize,
    quantum: Option<usize>,
    rate: f64,
) -> MixedRun {
    let heavy_count = heavy_count.clamp(1, n);
    let carrier = TestCarrier::new(move |server| serve_mixed(server, rate));
    let outbound = Arc::new(MuxOutbound::new(
        carrier as Arc<dyn MuxCarrier>,
        MuxOptions {
            concurrency: u16::try_from(n).expect("streams fit u16"),
            scheduler,
            scheduler_quantum: quantum,
            ..MuxOptions::default()
        },
    ));
    // Indices 0..heavy_count are heavy uploaders; the rest are light.
    let delivered: Arc<Vec<AtomicU64>> = Arc::new((0..n).map(|_| AtomicU64::new(0)).collect());
    let barrier = Arc::new(Barrier::new(n + 1));
    let mut tasks = JoinSet::new();

    // Heavy uploaders.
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

    // Light request/response streams.
    for index in heavy_count..n {
        let outbound = Arc::clone(&outbound);
        let barrier = Arc::clone(&barrier);
        let delivered = Arc::clone(&delivered);
        tasks.spawn(async move {
            let mut stream = outbound
                .connect(tcp_target(LIGHT_PORT))
                .await
                .expect("light mux stream");
            let request = vec![0x5Au8; LIGHT_MSG];
            let mut response = vec![0u8; LIGHT_MSG];
            barrier.wait().await;
            let mut write = Vec::with_capacity(LIGHT_BYTES / LIGHT_MSG);
            let mut rtt = Vec::with_capacity(LIGHT_BYTES / LIGHT_MSG);
            let mut moved = 0;
            while moved < LIGHT_BYTES {
                let started = Instant::now();
                stream.write_all(&request).await.expect("light write");
                write.push(started.elapsed());
                stream.read_exact(&mut response).await.expect("light read");
                rtt.push(started.elapsed());
                moved += LIGHT_MSG;
                delivered[index].fetch_add(LIGHT_MSG as u64, Ordering::Relaxed);
            }
            let _ = stream.shutdown().await;
            StreamEnd::Light {
                write,
                rtt,
                bytes: moved as u64,
            }
        });
    }

    barrier.wait().await;

    // Sampler: Jain over the service rates of the light flows (equal demand,
    // equal message size, so the index is applicable; the heavy flow is
    // excluded because its demand is 512x larger).
    let heavy_bytes_total = heavy_bytes * heavy_count;
    let sampler = {
        let delivered = Arc::clone(&delivered);
        tokio::spawn(async move {
            let mut samples = Vec::new();
            let mut previous = vec![0u64; n];
            loop {
                tokio::time::sleep(Duration::from_micros(200)).await;
                let heavy: u64 = delivered[..heavy_count]
                    .iter()
                    .map(|counter| counter.load(Ordering::Relaxed))
                    .sum();
                if heavy == 0 {
                    continue;
                }
                if heavy >= heavy_bytes_total as u64 {
                    break;
                }
                let counts: Vec<u64> = delivered
                    .iter()
                    .map(|counter| counter.load(Ordering::Relaxed))
                    .collect();
                let deltas: Vec<u64> = counts
                    .iter()
                    .zip(&previous)
                    .map(|(now, before)| now - before)
                    .collect();
                previous = counts;
                let light: Vec<u64> = deltas[heavy_count..].to_vec();
                if light.iter().sum::<u64>() == 0 {
                    continue;
                }
                samples.push(jain(&light));
            }
            samples
        })
    };

    let started = Instant::now();
    let mut run = MixedRun {
        write: Vec::new(),
        rtt: Vec::new(),
        jain: Vec::new(),
        light_bytes: 0,
        elapsed: Duration::ZERO,
    };
    while let Some(result) = tasks.join_next().await {
        match result.expect("stream task") {
            StreamEnd::Heavy(elapsed) => {
                black_box(elapsed);
            }
            StreamEnd::Light { write, rtt, bytes } => {
                run.write.extend(write);
                run.rtt.extend(rtt);
                run.light_bytes += bytes;
            }
        }
    }
    run.elapsed = started.elapsed();
    run.jain = sampler.await.expect("sampler");
    run
}

// ---------------------------------------------------------------------------
// Equal workload
// ---------------------------------------------------------------------------

async fn run_equal(scheduler: MuxScheduler, n: usize, rate: f64) -> Vec<f64> {
    let carrier = TestCarrier::new(move |mut server: DuplexStream| async move {
        let mut pacer = Pacer::new(rate);
        while let Some((id, _status, _port, payload)) = read_frame(&mut server).await {
            pacer.consume(payload.len() + 8).await;
            if !payload.is_empty() && write_data(&mut server, id, &payload).await.is_err() {
                return;
            }
        }
    });
    let outbound = Arc::new(MuxOutbound::new(
        carrier as Arc<dyn MuxCarrier>,
        MuxOptions {
            concurrency: u16::try_from(n).expect("streams fit u16"),
            scheduler,
            ..MuxOptions::default()
        },
    ));
    let delivered: Arc<Vec<AtomicU64>> = Arc::new((0..n).map(|_| AtomicU64::new(0)).collect());
    let barrier = Arc::new(Barrier::new(n + 1));
    let mut tasks = JoinSet::new();
    for index in 0..n {
        let outbound = Arc::clone(&outbound);
        let barrier = Arc::clone(&barrier);
        let delivered = Arc::clone(&delivered);
        tasks.spawn(async move {
            let mut stream = outbound
                .connect(tcp_target(LIGHT_PORT))
                .await
                .expect("mux stream");
            let request = vec![0x33u8; EQUAL_MSG];
            let mut response = vec![0u8; EQUAL_MSG];
            barrier.wait().await;
            let mut moved = 0;
            while moved < EQUAL_BYTES {
                stream.write_all(&request).await.expect("write");
                stream.read_exact(&mut response).await.expect("read");
                moved += EQUAL_MSG;
                delivered[index].fetch_add(EQUAL_MSG as u64, Ordering::Relaxed);
            }
            let _ = stream.shutdown().await;
        });
    }
    barrier.wait().await;
    let sampler = {
        let delivered = Arc::clone(&delivered);
        tokio::spawn(async move {
            let mut samples = Vec::new();
            loop {
                tokio::time::sleep(Duration::from_millis(1)).await;
                let counts: Vec<u64> = delivered
                    .iter()
                    .map(|counter| counter.load(Ordering::Relaxed))
                    .collect();
                let total: u64 = counts.iter().sum();
                if total == 0 {
                    continue;
                }
                if counts.iter().all(|&c| c >= EQUAL_BYTES as u64) {
                    break;
                }
                samples.push(jain(&counts));
            }
            samples
        })
    };
    while tasks.join_next().await.is_some() {}
    sampler.await.expect("sampler")
}

// ---------------------------------------------------------------------------
// Report
// ---------------------------------------------------------------------------

fn main() {
    let runtime = Runtime::new().expect("runtime");
    let ns = env_list("SVWIN_MUX_FAIR_NS", &[8, 32, 128]);
    let repeat = env_usize("SVWIN_MUX_FAIR_REPEAT", 5).max(1);
    let modes: Vec<String> = std::env::var("SVWIN_MUX_FAIR_MODE")
        .map(|value| {
            value
                .split(',')
                .map(|part| part.trim().to_owned())
                .collect()
        })
        .unwrap_or_else(|_| vec!["mixed".into(), "equal".into()]);
    let schedulers = [("fifo", MuxScheduler::Fifo), ("drr", MuxScheduler::Drr)];
    let rate = env_usize("SVWIN_MUX_FAIR_RATE", 125) as f64 * 1024.0 * 1024.0;
    let quanta = env_list("SVWIN_MUX_FAIR_QUANTUM", &[0, 8192, 2048, 1024]);

    for mode in &modes {
        match mode.as_str() {
            "mixed" => {
                println!(
                    "# mixed: 1 heavy (8 MiB upload) + N-1 light (16 KiB RTT each), server {:.0} MiB/s\n",
                    rate / (1024.0 * 1024.0)
                );
                println!(
                    "| streams | heavy | scheduler | write p50 | p95 | p99 | RTT p99 | light MiB/s | Jain |"
                );
                println!("|---:|---:|---|---:|---:|---:|---:|---:|---:|");
                let heavies = env_list("SVWIN_MUX_FAIR_HEAVY", &[1]);
                for &n in &ns {
                    for &heavy_count in &heavies {
                        if heavy_count >= n {
                            continue;
                        }
                        for (name, scheduler) in schedulers {
                            let variants: Vec<Option<usize>> = if scheduler == MuxScheduler::Drr {
                                quanta.iter().map(|&q| (q > 0).then_some(q)).collect()
                            } else {
                                vec![None]
                            };
                            for quantum in variants {
                                let label = match quantum {
                                    Some(q) => format!("{name} q={q}"),
                                    None if scheduler == MuxScheduler::Drr => {
                                        format!("{name} q=auto")
                                    }
                                    None => name.to_owned(),
                                };
                                let mut p50 = Vec::new();
                                let mut p95 = Vec::new();
                                let mut p99 = Vec::new();
                                let mut rtt99 = Vec::new();
                                let mut jains = Vec::new();
                                let mut light_bytes = 0u64;
                                let mut elapsed = Duration::ZERO;
                                for _ in 0..repeat {
                                    let mut run = runtime.block_on(run_mixed(
                                        scheduler,
                                        n,
                                        heavy_count,
                                        quantum,
                                        rate,
                                    ));
                                    p50.push(percentile(&mut run.write, 50).as_secs_f64() * 1e6);
                                    p95.push(percentile(&mut run.write, 95).as_secs_f64() * 1e6);
                                    p99.push(percentile(&mut run.write, 99).as_secs_f64() * 1e6);
                                    rtt99.push(percentile(&mut run.rtt, 99).as_secs_f64() * 1e6);
                                    jains.push(median(&mut run.jain));
                                    light_bytes += run.light_bytes;
                                    elapsed += run.elapsed;
                                }
                                let light_mibs =
                                    light_bytes as f64 / elapsed.as_secs_f64() / (1024.0 * 1024.0);
                                println!(
                                    "| {n} | {heavy_count} | {label} | {} | {} | {} | {} | {:.2} | {} |",
                                    spread(&mut p50, 1.0, "µs", 1),
                                    spread(&mut p95, 1.0, "µs", 1),
                                    spread(&mut p99, 1.0, "µs", 1),
                                    spread(&mut rtt99, 1.0, "µs", 1),
                                    light_mibs,
                                    fmt(median(&mut jains), 4),
                                );
                            }
                        }
                    }
                }
                println!();
            }
            "equal" => {
                println!("# equal: every stream moves 256 KiB\n");
                println!("| streams | scheduler | Jain (median) | Jain (p05) |");
                println!("|---:|---|---:|---:|");
                for &n in &ns {
                    for (name, scheduler) in schedulers {
                        let mut jains = Vec::new();
                        for _ in 0..repeat {
                            jains.extend(runtime.block_on(run_equal(scheduler, n, rate)));
                        }
                        let p05 = {
                            let mut sorted: Vec<f64> =
                                jains.iter().copied().filter(|v| v.is_finite()).collect();
                            sorted.sort_by(|a, b| a.partial_cmp(b).expect("finite"));
                            sorted.get(sorted.len() / 20).copied().unwrap_or(f64::NAN)
                        };
                        println!(
                            "| {n} | {name} | {} | {} |",
                            fmt(median(&mut jains), 4),
                            fmt(p05, 4)
                        );
                    }
                }
                println!();
            }
            other => eprintln!("unknown mode: {other}"),
        }
    }
}
