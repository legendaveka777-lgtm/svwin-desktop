//! Батч-стенд пути «устройство <-> userspace-стек».
//!
//! Гоняет UDP-пакеты раундами по [`BATCH`] штук через `NetStack` на
//! in-memory устройстве и печатает pps, CPU на пакет, throughput и p50/p99
//! задержки раунда. В отличие от `stack.rs` (criterion, медиана одного
//! раунда из 32 пакетов) здесь важны распределение и цена одного пакета,
//! поэтому стенд считает перцентили по всем раундам и процессорное время
//! (`CLOCK_PROCESS_CPUTIME_ID`), а не только wall-clock.
//!
//! Запуск:
//! `cargo bench -p svwin-bench --bench stack_batching`

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use svwin_transport::stack::{NetStack, StackConfig, StackHandle, UdpMeta};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::runtime::Runtime;
use tokio::sync::mpsc;

/// Packets per round.
const BATCH: usize = 32;
/// Rounds measured (after [`WARMUP`] warmup rounds).
const ROUNDS: usize = 4000;
const WARMUP: usize = 200;
/// UDP payload of each packet.
const PAYLOAD: usize = 512;
/// A stalled stack must fail the bench instead of hanging it.
const RECV_TIMEOUT: Duration = Duration::from_secs(5);
/// Steady mode: run this many seconds instead of the fixed round burst.
/// Set by `scripts/bench/steady.sh`; `0` keeps the historical behaviour.
const STEADY_SECONDS_ENV: &str = "STACK_BATCH_SECONDS";
/// Steady mode: file receiving the monotonic packet counter (the harness
/// samples it once per second).
const STEADY_COUNTER_ENV: &str = "STEADY_COUNTER";

/// In-memory packet device: one read = one complete IP packet.
struct BenchDevice {
    incoming: mpsc::UnboundedReceiver<Bytes>,
    outgoing: mpsc::UnboundedSender<Bytes>,
}

impl AsyncRead for BenchDevice {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.incoming.poll_recv(cx) {
            Poll::Ready(Some(packet)) => {
                if packet.len() > buf.remaining() {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "packet larger than read buffer",
                    )));
                }
                buf.put_slice(&packet);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(None) => Poll::Ready(Ok(())),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for BenchDevice {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.outgoing
            .send(Bytes::copy_from_slice(buf))
            .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?;
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// One IPv4/UDP packet from `10.0.0.99:5555` to the stack `10.0.0.2:53`.
fn udp_packet() -> Bytes {
    let src = [10, 0, 0, 99];
    let dst = [10, 0, 0, 2];
    let total = 20 + 8 + PAYLOAD;
    let mut packet = vec![0u8; total];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    packet[8] = 64;
    packet[9] = 17; // UDP
    packet[12..16].copy_from_slice(&src);
    packet[16..20].copy_from_slice(&dst);
    let checksum = ip_checksum(&packet[..20]);
    packet[10..12].copy_from_slice(&checksum.to_be_bytes());
    packet[20..22].copy_from_slice(&5555u16.to_be_bytes());
    packet[22..24].copy_from_slice(&53u16.to_be_bytes());
    packet[24..26].copy_from_slice(&((8 + PAYLOAD) as u16).to_be_bytes());
    // UDP checksum 0 means "not computed", which is valid for IPv4.
    packet[28..].fill(0x42);
    Bytes::from(packet)
}

fn ip_checksum(header: &[u8]) -> u16 {
    let mut sum = 0u32;
    for chunk in header.chunks(2) {
        let word = if chunk.len() == 2 {
            u16::from_be_bytes([chunk[0], chunk[1]])
        } else {
            u16::from(chunk[0]) << 8
        };
        sum += u32::from(word);
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Process CPU time, or `None` when the clock is unavailable.
fn cpu_time() -> Option<Duration> {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `clock_gettime` writes one `timespec` and the pointer is valid.
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_PROCESS_CPUTIME_ID, &mut ts) };
    if rc != 0 {
        return None;
    }
    Some(Duration::new(ts.tv_sec as u64, ts.tv_nsec as u32))
}

fn percentile(sorted: &[Duration], p: f64) -> Duration {
    if sorted.is_empty() {
        return Duration::ZERO;
    }
    let index = ((sorted.len() - 1) as f64 * p).round() as usize;
    sorted[index.min(sorted.len() - 1)]
}

struct Harness {
    handle: StackHandle,
    udp_rx: mpsc::Receiver<(UdpMeta, Bytes)>,
    in_tx: mpsc::UnboundedSender<Bytes>,
    out_rx: mpsc::UnboundedReceiver<Bytes>,
}

impl Harness {
    fn new() -> Self {
        let (in_tx, incoming) = mpsc::unbounded_channel();
        let (outgoing, out_rx) = mpsc::unbounded_channel();
        let mut config = StackConfig::default();
        // Ring/batch sweep (T347): SVWIN_BENCH_BATCH / _RX_RING / _TX_RING.
        for (env, slot) in [
            ("SVWIN_BENCH_BATCH", &mut config.batch),
            ("SVWIN_BENCH_RX_RING", &mut config.rx_ring_slots),
            ("SVWIN_BENCH_TX_RING", &mut config.tx_ring_slots),
        ] {
            if let Ok(value) = std::env::var(env)
                && let Ok(value) = value.parse::<usize>()
            {
                *slot = value;
            }
        }
        println!(
            "stack_batching config: batch={} rx_ring={} tx_ring={}",
            config.batch, config.rx_ring_slots, config.tx_ring_slots
        );
        let handle = NetStack::spawn(BenchDevice { incoming, outgoing }, config);
        let udp_rx = handle.udp_incoming().expect("udp queue");
        Self {
            handle,
            udp_rx,
            in_tx,
            out_rx,
        }
    }

    /// Pushes one batch in and drains one batch out (плюс ответы UDP).
    async fn round(&mut self, packet: &Bytes) {
        for _ in 0..BATCH {
            self.in_tx.send(packet.clone()).expect("send to stack");
        }
        for _ in 0..BATCH {
            let (meta, payload) = tokio::time::timeout(RECV_TIMEOUT, self.udp_rx.recv())
                .await
                .expect("timed out waiting for the stack")
                .expect("stack udp");
            self.handle
                .udp_send(
                    UdpMeta {
                        src: meta.dst,
                        dst: meta.src,
                    },
                    payload,
                )
                .await
                .expect("udp reply");
        }
        for _ in 0..BATCH {
            tokio::time::timeout(RECV_TIMEOUT, self.out_rx.recv())
                .await
                .expect("timed out waiting for the device")
                .expect("device tx");
        }
    }
}

fn main() {
    let steady_seconds = std::env::var(STEADY_SECONDS_ENV)
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(0);
    let runtime = Runtime::new().expect("runtime");
    let mut harness = runtime.block_on(async { Harness::new() });
    let packet = udp_packet();
    if steady_seconds > 0 {
        steady(&runtime, &mut harness, &packet, steady_seconds);
        drop(harness.handle);
        return;
    }
    let moved = BATCH * 2; // one packet in, one packet out
    let bytes = (packet.len() * moved) as u64;

    runtime.block_on(async {
        for _ in 0..WARMUP {
            harness.round(&packet).await;
        }
    });

    let mut latencies = Vec::with_capacity(ROUNDS);
    let wall = Instant::now();
    let cpu = cpu_time();
    runtime.block_on(async {
        for _ in 0..ROUNDS {
            let start = Instant::now();
            harness.round(&packet).await;
            latencies.push(start.elapsed());
        }
    });
    let wall = wall.elapsed();
    let cpu = cpu.map(|start| cpu_time().map_or(Duration::ZERO, |end| end - start));

    let packets = (ROUNDS * moved) as f64;
    let pps = packets / wall.as_secs_f64();
    let mbit = (bytes * ROUNDS as u64) as f64 * 8.0 / wall.as_secs_f64() / 1e6;
    latencies.sort_unstable();
    let per_packet = |total: Duration| total.as_secs_f64() * 1e9 / packets;

    println!("stack_batching: batch={BATCH} payload={PAYLOAD} rounds={ROUNDS} warmup={WARMUP}");
    println!(
        "wall: total={:.3} ms pps={:.0} throughput={:.1} Mbit/s",
        wall.as_secs_f64() * 1e3,
        pps,
        mbit
    );
    if let Some(cpu) = cpu {
        println!(
            "cpu: total={:.3} ms ns/packet={:.1} cpu/wall={:.2}",
            cpu.as_secs_f64() * 1e3,
            per_packet(cpu),
            cpu.as_secs_f64() / wall.as_secs_f64()
        );
    }
    println!(
        "round latency: p50={:.1} us p99={:.1} us max={:.1} us",
        percentile(&latencies, 0.50).as_secs_f64() * 1e6,
        percentile(&latencies, 0.99).as_secs_f64() * 1e6,
        percentile(&latencies, 1.0).as_secs_f64() * 1e6
    );
    println!(
        "per packet wall: {:.1} ns ({} pkt per round)",
        per_packet(wall),
        moved
    );

    let stats = harness.handle.stats();
    println!(
        "stats: rx={} tx={} rx_dropped={} udp_dropped={}",
        stats.rx_packets, stats.tx_packets, stats.rx_dropped, stats.udp_dropped
    );
    drop(harness.handle);
}

/// Steady mode for `scripts/bench/steady.sh`: runs rounds for `seconds` and
/// prints one `SEC` line per second with rounds, packets, process CPU and the
/// round-latency p50/p99 of that second. The monotonic packet counter is
/// written to `$STEADY_COUNTER` every 100 ms so the harness can compute the
/// per-second throughput from outside the process.
fn steady(runtime: &Runtime, harness: &mut Harness, packet: &Bytes, seconds: u64) {
    let moved = (BATCH * 2) as u64;
    let packets = Arc::new(AtomicU64::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let writer = std::env::var(STEADY_COUNTER_ENV).ok().map(|path| {
        let packets = Arc::clone(&packets);
        let stop = Arc::clone(&stop);
        std::thread::spawn(move || {
            let tmp = format!("{path}.tmp");
            while !stop.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(100));
                let value = packets.load(Ordering::Relaxed).to_string();
                // The harness reads the file while we write: rename is atomic.
                let _ = std::fs::write(&tmp, value);
                let _ = std::fs::rename(&tmp, &path);
            }
        })
    });

    runtime.block_on(async {
        for _ in 0..WARMUP {
            harness.round(packet).await;
        }
    });

    let slots = seconds as usize + 1;
    let mut latencies: Vec<Vec<Duration>> = vec![Vec::new(); slots];
    let mut all_latencies: Vec<Duration> = Vec::new();
    let mut cpu_per_second = vec![Duration::ZERO; slots];
    let started = Instant::now();
    let mut previous_cpu = cpu_time().unwrap_or(Duration::ZERO);
    let mut boundary = 1u64;
    while started.elapsed() < Duration::from_secs(seconds) {
        let round = Instant::now();
        runtime.block_on(harness.round(packet));
        packets.fetch_add(moved, Ordering::Relaxed);
        let elapsed = started.elapsed();
        let second = (elapsed.as_secs() as usize).min(slots - 1);
        let took = round.elapsed();
        latencies[second].push(took);
        all_latencies.push(took);
        if elapsed.as_secs() >= boundary {
            if let Some(now) = cpu_time() {
                let index = (boundary - 1) as usize;
                cpu_per_second[index] = now.saturating_sub(previous_cpu);
                previous_cpu = now;
            }
            boundary += 1;
        }
    }
    stop.store(true, Ordering::Relaxed);
    if let Some(writer) = writer {
        let _ = writer.join();
    }

    println!("steady: seconds={seconds} batch={BATCH} payload={PAYLOAD} warmup={WARMUP}");
    for second in 0..seconds as usize {
        let mut window = std::mem::take(&mut latencies[second]);
        window.sort_unstable();
        let rounds = window.len();
        println!(
            "SEC {second} rounds={rounds} packets={} cpu_ns={} p50_us={:.1} p99_us={:.1}",
            rounds as u64 * moved,
            cpu_per_second[second].as_nanos(),
            percentile(&window, 0.50).as_secs_f64() * 1e6,
            percentile(&window, 0.99).as_secs_f64() * 1e6,
        );
    }
    // Event-level tail over every round of the block: the report compares its
    // p99 with the p99 of the 1-second windows above (T334).
    let tail = svwin_bench::tail::hist_line_us("round_latency", &mut all_latencies);
    if !tail.is_empty() {
        println!("{tail}");
    }
}
