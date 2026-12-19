//! Mux.Cool benchmark: N logical streams over one physical carrier.
//!
//! Opens `N` mux streams through [`MuxOutbound`] on an in-memory duplex
//! carrier, echoes every frame on the server side and measures aggregate and
//! per-stream throughput, p50/p99 frame roundtrip latency and CPU per frame.
//! `N` is fixed at 1/64/512 by default (`SVWIN_MUX_NS` overrides it, e.g.
//! `SVWIN_MUX_NS=8,128`).
//!
//! The carrier is a `tokio::io::duplex` pair, so the numbers exclude sockets
//! and syscalls but include the real mux framing, pool bookkeeping and the
//! echo server task. Every stream moves 64 KiB in 8 KiB frames (the mux
//! `STREAM_CHUNK`) and reads the echo back.
//!
//! Run: `cargo bench --bench mux -- --test` (or just `cargo bench --bench mux`).

use std::hint::black_box;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use std::time::{Duration, Instant};

use bytes::Bytes;
use criterion::{Criterion, criterion_group, criterion_main};
use svwin_core::mux::{MuxCarrier, MuxOptions, MuxOutbound};
use svwin_core::outbound::{BoxedStream, Outbound, OutboundError, Target};
use svwin_proto::vless::VlessAddress;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::runtime::Runtime;
use tokio::sync::Barrier;
use tokio::task::JoinSet;

/// One mux stream moves this many bytes per round.
const STREAM_BYTES: usize = 64 * 1024;
/// Frame payload; matches the mux `STREAM_CHUNK`, so one write is one frame.
const FRAME_BYTES: usize = 8 * 1024;
const FRAMES: usize = STREAM_BYTES / FRAME_BYTES;
/// Payload moved per configuration (one direction); the number of rounds is
/// derived from it so every N sees the same total work and frame count.
const TARGET_BYTES: usize = 32 * 1024 * 1024;

const STATUS_KEEP: u8 = 0x02;
const STATUS_NEW: u8 = 0x01;
const OPTION_DATA: u8 = 0x01;

// ---------------------------------------------------------------------------
// In-memory mux echo server
// ---------------------------------------------------------------------------

type ServerFn = Arc<
    dyn Fn(DuplexStream) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>
        + Send
        + Sync,
>;

struct TestCarrier {
    server: ServerFn,
    opens: Arc<AtomicUsize>,
}

impl TestCarrier {
    fn new<F, Fut>(server: F) -> Arc<Self>
    where
        F: Fn(DuplexStream) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = ()> + Send + 'static,
    {
        Arc::new(Self {
            server: Arc::new(move |stream| Box::pin(server(stream))),
            opens: Arc::new(AtomicUsize::new(0)),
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
        self.opens
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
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

/// Echoes every stream payload, ignores End/KeepAlive frames.
async fn serve_echo(mut server: DuplexStream) {
    while let Some((id, status, _, payload)) = read_frame(&mut server).await {
        if (status == STATUS_KEEP || status == STATUS_NEW)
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

/// CPU time of the whole process in nanoseconds, summed over all threads from
/// `/proc/self/task/*/schedstat` (first field, no HZ quantization).
fn proc_cpu_ns() -> Option<u64> {
    let mut total = 0u64;
    for entry in std::fs::read_dir("/proc/self/task").ok()? {
        let path = entry.ok()?.path().join("schedstat");
        let stat = std::fs::read_to_string(path).ok()?;
        total += stat.split_whitespace().next()?.parse::<u64>().ok()?;
    }
    Some(total)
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

fn percentile(samples: &[Duration], p: usize) -> Duration {
    let index = (samples.len() - 1) * p / 100;
    samples[index]
}

/// Opens `n` streams and moves `rounds * STREAM_BYTES` through each one,
/// reading the echo back. Returns per-frame roundtrip samples.
async fn run_rounds(
    outbound: &Arc<MuxOutbound>,
    n: usize,
    rounds: usize,
    payload: &Arc<Vec<u8>>,
    measure: bool,
) -> Vec<Duration> {
    let opened = Arc::new(Barrier::new(n + 1));
    let start = Arc::new(Barrier::new(n + 1));
    let mut tasks = JoinSet::new();

    for _ in 0..n {
        let outbound = Arc::clone(outbound);
        let opened = Arc::clone(&opened);
        let start = Arc::clone(&start);
        let payload = Arc::clone(payload);
        tasks.spawn(async move {
            let stream = outbound.connect(tcp_target()).await.expect("mux stream");
            let (mut reader, mut writer) = tokio::io::split(stream);
            let mut echoed = vec![0u8; payload.len()];
            opened.wait().await;
            start.wait().await;
            let mut samples = Vec::with_capacity(rounds * FRAMES);
            for _ in 0..rounds {
                for _ in 0..FRAMES {
                    let frame_start = Instant::now();
                    writer.write_all(&payload).await.expect("frame write");
                    writer.flush().await.expect("frame flush");
                    reader.read_exact(&mut echoed).await.expect("frame read");
                    if measure {
                        samples.push(frame_start.elapsed());
                    }
                }
            }
            black_box(echoed);
            samples
        });
    }

    opened.wait().await;
    start.wait().await;
    let mut samples = Vec::with_capacity(n * rounds * FRAMES);
    while let Some(result) = tasks.join_next().await {
        samples.extend(result.expect("stream task"));
    }
    samples
}

fn bench_mux(_c: &mut Criterion) {
    let runtime = Runtime::new().expect("runtime");
    let ns = env_list("SVWIN_MUX_NS", &[1, 64, 512]);
    let payload = Arc::new(vec![0xABu8; FRAME_BYTES]);

    for n in ns {
        let carrier = TestCarrier::new(serve_echo);
        let opens = Arc::clone(&carrier.opens);
        let outbound = Arc::new(MuxOutbound::new(
            carrier as Arc<dyn MuxCarrier>,
            MuxOptions {
                concurrency: u16::try_from(n).expect("streams fit u16"),
                ..MuxOptions::default()
            },
        ));

        // Same total work for every N: 32 MiB one-way per configuration.
        let rounds = (TARGET_BYTES / (n * STREAM_BYTES)).max(1);

        runtime.block_on(async {
            // Warm up streams, allocator and the carrier; not measured.
            run_rounds(&outbound, n, rounds.min(2), &payload, false).await;

            let cpu_start = proc_cpu_ns();
            let started = Instant::now();
            let mut samples = run_rounds(&outbound, n, rounds, &payload, true).await;
            let elapsed = started.elapsed();
            let cpu = proc_cpu_ns().zip(cpu_start).map(|(end, start)| end - start);

            let frames = n * rounds * FRAMES;
            // Both directions: written payload plus the echoed copy.
            let bytes = (n * rounds * STREAM_BYTES * 2) as f64;
            let mib = bytes / (1024.0 * 1024.0);
            let seconds = elapsed.as_secs_f64();
            samples.sort_unstable();
            println!(
                "mux[N={n}]: {rounds} rounds x {FRAMES} frames/stream, {frames} frames x {FRAME_BYTES} B, {mib:.1} MiB (write+echo) in {seconds:.3} s"
            );
            println!(
                "mux[N={n}]: {:.1} MiB/s total, {:.1} MiB/s per stream, {:.0} frames/s",
                mib / seconds,
                mib / seconds / n as f64,
                frames as f64 / seconds
            );
            let p50 = percentile(&samples, 50).as_secs_f64() * 1e3;
            let p99 = percentile(&samples, 99).as_secs_f64() * 1e3;
            match cpu {
                Some(cpu) => println!(
                    "mux[N={n}]: p50 {p50:.3} ms, p99 {p99:.3} ms per frame; cpu {:.3} s ({:.1}%), {:.1} us/frame",
                    cpu as f64 / 1e9,
                    cpu as f64 / 1e9 / seconds * 100.0,
                    cpu as f64 / 1e3 / frames as f64
                ),
                None => println!("mux[N={n}]: p50 {p50:.3} ms, p99 {p99:.3} ms per frame"),
            }
            println!(
                "mux[N={n}]: physical carriers opened {}",
                opens.load(std::sync::atomic::Ordering::Relaxed)
            );
        });
    }
}

criterion_group!(benches, bench_mux);
criterion_main!(benches);
