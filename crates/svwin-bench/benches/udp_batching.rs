//! XUDP datagram-path bench (T189): one-at-a-time `send` vs `send_batch`.
//!
//! Drives the real [`MuxOutbound`] (XUDP) over an in-memory duplex carrier
//! whose client side counts physical `poll_write`/`poll_flush` calls — the
//! syscall proxy on a real TCP/TLS carrier (one encoded batch = one
//! `write_all`). The server side is a frame sink that verifies every
//! datagram's embedded size field.
//!
//! Payloads cycle 64/128/256/512 B. Scenarios: 1 flow and 1000 flows
//! (round-robin), 100k datagrams each by default (`SVWIN_UDP_DATAGRAMS`,
//! `SVWIN_UDP_FLOWS` override). Latency is send-completion time per chunk
//! (1 datagram in `single`, 32 in `batch`); per-datagram = chunk / size.
//!
//! Run: `cargo bench -p svwin-bench --bench udp_batching -- [single|batch|both]`

use std::io;
use std::net::Ipv4Addr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use svwin_core::mux::{MuxCarrier, MuxOptions, MuxOutbound};
use svwin_core::outbound::{BoxedStream, Outbound, OutboundError, Target, UdpSession};
use svwin_proto::vless::VlessAddress;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, DuplexStream, ReadBuf};

const SIZES: [usize; 4] = [64, 128, 256, 512];
const BATCH: usize = 32;
const OPTION_DATA: u8 = 0x01;

#[derive(Default)]
struct WireCounters {
    writes: AtomicU64,
    flushes: AtomicU64,
    bytes: AtomicU64,
}

/// Physical stream wrapper counting every write/flush handed to the carrier.
struct CountingStream {
    inner: DuplexStream,
    counters: Arc<WireCounters>,
}

impl AsyncRead for CountingStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for CountingStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        self.counters.writes.fetch_add(1, Ordering::Relaxed);
        self.counters
            .bytes
            .fetch_add(buf.len() as u64, Ordering::Relaxed);
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        self.counters.flushes.fetch_add(1, Ordering::Relaxed);
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

struct Sink {
    datagrams: AtomicU64,
    bytes: AtomicU64,
    mismatches: AtomicU64,
}

impl Sink {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            datagrams: AtomicU64::new(0),
            bytes: AtomicU64::new(0),
            mismatches: AtomicU64::new(0),
        })
    }
}

struct SinkCarrier {
    sink: Arc<Sink>,
    counters: Arc<WireCounters>,
}

impl MuxCarrier for SinkCarrier {
    fn open_carrier(
        &self,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<BoxedStream, OutboundError>> + Send + '_>>
    {
        let sink = Arc::clone(&self.sink);
        let counters = Arc::clone(&self.counters);
        Box::pin(async move {
            let (client, server) = tokio::io::duplex(1024 * 1024);
            tokio::spawn(async move { sink_run(server, sink).await });
            Ok(Box::new(CountingStream {
                inner: client,
                counters,
            }) as BoxedStream)
        })
    }
}

/// Frame sink: `meta_len:u16 | meta | [data_len:u16 | data]` per frame.
async fn sink_run(mut server: DuplexStream, sink: Arc<Sink>) {
    loop {
        let Ok(meta_len) = server.read_u16().await else {
            return;
        };
        let mut meta = vec![0u8; usize::from(meta_len)];
        if server.read_exact(&mut meta).await.is_err() || meta.len() < 4 {
            return;
        }
        if meta[3] & OPTION_DATA == 0 {
            continue;
        }
        let Ok(len) = server.read_u16().await else {
            return;
        };
        let mut data = vec![0u8; usize::from(len)];
        if server.read_exact(&mut data).await.is_err() {
            return;
        }
        sink.datagrams.fetch_add(1, Ordering::Relaxed);
        sink.bytes.fetch_add(data.len() as u64, Ordering::Relaxed);
        // Payload: [seq:u32][size:u32][fill...]; size must match the frame.
        let declared = u32::from_be_bytes([data[4], data[5], data[6], data[7]]) as usize;
        if declared + 8 != data.len() {
            sink.mismatches.fetch_add(1, Ordering::Relaxed);
        }
    }
}

fn payload(seq: u32) -> Bytes {
    let size = SIZES[seq as usize % SIZES.len()];
    let mut buf = vec![(seq & 0xff) as u8; size];
    buf[0..4].copy_from_slice(&seq.to_be_bytes());
    buf[4..8].copy_from_slice(&((size - 8) as u32).to_be_bytes());
    Bytes::from(buf)
}

fn cpu_seconds() -> f64 {
    // SAFETY: clock_gettime with a valid timespec pointer.
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    unsafe { libc::clock_gettime(libc::CLOCK_PROCESS_CPUTIME_ID, &mut ts) };
    ts.tv_sec as f64 + ts.tv_nsec as f64 * 1e-9
}

fn percentile(mut samples: Vec<Duration>, q: f64) -> Duration {
    if samples.is_empty() {
        return Duration::ZERO;
    }
    samples.sort();
    let idx = ((samples.len() - 1) as f64 * q).round() as usize;
    samples[idx.min(samples.len() - 1)]
}

struct Scenario {
    name: String,
    flows: usize,
    datagrams: usize,
}

async fn run_scenario(scenario: &Scenario, mode: &str) {
    let sink = Sink::new();
    let counters = Arc::new(WireCounters::default());
    let carrier = Arc::new(SinkCarrier {
        sink: Arc::clone(&sink),
        counters: Arc::clone(&counters),
    });
    let options = MuxOptions {
        concurrency: 1024,
        xudp_concurrency: 1024,
        max_reuse: u32::MAX,
        ..MuxOptions::default()
    };
    let outbound = MuxOutbound::new(carrier, options);
    let target = Target {
        address: VlessAddress::Ipv4(Ipv4Addr::new(203, 0, 113, 7)),
        port: 5353,
    };
    let mut sessions: Vec<Box<dyn UdpSession>> = Vec::with_capacity(scenario.flows);
    for _ in 0..scenario.flows {
        sessions.push(outbound.open_udp(target.clone()).await.expect("open udp"));
    }

    let total = scenario.datagrams;
    let mut chunk_latencies: Vec<Duration> = Vec::with_capacity(total / BATCH + 1);
    let cpu0 = cpu_seconds();
    let started = Instant::now();
    let mut seq = 0u32;
    while seq < total as u32 {
        let flow = (seq as usize) % scenario.flows;
        if mode == "batch" {
            let n = BATCH.min(total - seq as usize);
            let batch: Vec<Bytes> = (0..n)
                .map(|i| payload(seq.wrapping_add(i as u32)))
                .collect();
            let t0 = Instant::now();
            sessions[flow].send_batch(&batch).await.expect("send_batch");
            chunk_latencies.push(t0.elapsed());
            seq += n as u32;
        } else {
            let t0 = Instant::now();
            sessions[flow].send(&payload(seq)).await.expect("send");
            chunk_latencies.push(t0.elapsed());
            seq += 1;
        }
    }
    // Let the sink drain the tail before reading counters.
    while sink.datagrams.load(Ordering::Relaxed) < total as u64 {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    let wall = started.elapsed();
    let cpu = cpu_seconds() - cpu0;
    let writes = counters.writes.load(Ordering::Relaxed);
    let flushes = counters.flushes.load(Ordering::Relaxed);
    let n = total as f64;
    println!(
        "[{}] mode={mode} flows={} datagrams={total} wall={wall:?} \
         datagrams/s={:.0} cpu={cpu:.3}s cpu/datagram={:.0}ns \
         writes/datagram={:.3} flushes/datagram={:.3} wire_bytes={} \
         chunk_p50={:?} chunk_p99={:?} payload_bytes={} sink_mismatch={}",
        scenario.name,
        scenario.flows,
        n / wall.as_secs_f64(),
        cpu * 1e9 / n,
        writes as f64 / n,
        flushes as f64 / n,
        counters.bytes.load(Ordering::Relaxed),
        percentile(chunk_latencies.clone(), 0.50),
        percentile(chunk_latencies, 0.99),
        sink.bytes.load(Ordering::Relaxed),
        sink.mismatches.load(Ordering::Relaxed),
    );
    drop(sessions);
}

fn main() {
    let mode = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "both".to_string());
    let datagrams: usize = std::env::var("SVWIN_UDP_DATAGRAMS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(100_000);
    let flows: Vec<usize> = std::env::var("SVWIN_UDP_FLOWS")
        .ok()
        .map(|v| v.split(',').filter_map(|s| s.parse().ok()).collect())
        .unwrap_or_else(|| vec![1, 1000]);

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async move {
        for &flow_count in &flows {
            let scenario = Scenario {
                name: format!("flows{flow_count}"),
                flows: flow_count,
                datagrams,
            };
            if mode != "batch" {
                run_scenario(&scenario, "single").await;
            }
            if mode != "single" {
                run_scenario(&scenario, "batch").await;
            }
        }
    });
}
