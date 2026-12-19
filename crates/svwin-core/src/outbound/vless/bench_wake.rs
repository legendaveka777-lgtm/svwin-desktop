//! Ignored benchmarks for the write-wake broadcast (T618).
//!
//! Not part of the correctness suite: run with `--ignored --nocapture`,
//! ideally pinned to one CPU on a quiet host. The registration bench is
//! synchronous (no runtime): it measures the real `VlessResponse` adapter over
//! a mock inner stream, with and without a parked reader, so the difference is
//! exactly the broadcast cost T597 added.

use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Wake, Waker};
use std::time::Instant;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::VlessResponse;
use crate::outbound::measure;

#[derive(Default)]
struct CountingWake(AtomicUsize);

impl Wake for CountingWake {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
    fn wake_by_ref(self: &Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

fn waker(counter: &Arc<CountingWake>) -> Waker {
    Waker::from(Arc::clone(counter))
}

fn uuid() -> uuid::Uuid {
    uuid::Uuid::from_bytes([0x42; 16])
}

/// Mock inner stream: writes are accepted (or pended after `write_limit`),
/// flushes are accepted (or pended when `flush_pending`), reads always park.
/// It records the waker it was handed when it pends, like a real socket.
struct SinkStream {
    write_limit: usize,
    writes: usize,
    flush_pending: bool,
    stored_write: Option<Waker>,
    stored_read: Option<Waker>,
}

impl SinkStream {
    fn accepting() -> Self {
        Self {
            write_limit: usize::MAX,
            writes: 0,
            flush_pending: false,
            stored_write: None,
            stored_read: None,
        }
    }
    fn pended_after(limit: usize) -> Self {
        Self {
            write_limit: limit,
            ..Self::accepting()
        }
    }
}

impl AsyncWrite for SinkStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        self.writes += 1;
        if self.writes > self.write_limit {
            self.stored_write = Some(cx.waker().clone());
            return Poll::Pending;
        }
        Poll::Ready(Ok(buf.len()))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        if self.flush_pending {
            self.stored_write = Some(cx.waker().clone());
            return Poll::Pending;
        }
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for SinkStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        _buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        self.stored_read = Some(cx.waker().clone());
        Poll::Pending
    }
}

fn env_usize(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(default)
}

/// ns per successful 64 KiB write through `VlessResponse`, reader parked or
/// not. The delta between the two rows is the per-write broadcast cost. Rounds
/// interleave both variants so CPU-frequency drift cancels in the delta.
#[test]
#[ignore = "bench: write-wake registration cost"]
fn bench_write_wake_registration() {
    const ROUNDS: usize = 7;
    const ITERS: usize = 30_000;
    let buf = vec![0x5a; 64 * 1024];

    fn paired(
        label: &str,
        rounds: usize,
        iters: usize,
        mut setup: impl FnMut(bool) -> VlessResponse<SinkStream>,
        mut op: impl FnMut(&mut VlessResponse<SinkStream>, &mut Context<'_>),
    ) {
        let writer_wake = Arc::new(CountingWake::default());
        let writer_waker = waker(&writer_wake);
        let mut writer_cx = Context::from_waker(&writer_waker);
        let reader_wake = Arc::new(CountingWake::default());
        let reader_waker = waker(&reader_wake);
        let mut reader_cx = Context::from_waker(&reader_waker);
        let mut deltas = Vec::with_capacity(rounds);
        let mut base = Vec::with_capacity(rounds);
        let mut parked = Vec::with_capacity(rounds);
        for _ in 0..rounds {
            let mut costs = [0f64; 2];
            for parked in [false, true] {
                let mut response = setup(parked);
                if parked {
                    let mut scratch = [0u8; 16];
                    let mut read_buf = ReadBuf::new(&mut scratch);
                    assert!(
                        Pin::new(&mut response)
                            .poll_read(&mut reader_cx, &mut read_buf)
                            .is_pending()
                    );
                }
                let cpu = measure::process_cpu();
                for _ in 0..iters {
                    op(&mut response, &mut writer_cx);
                }
                let cpu = measure::process_cpu() - cpu;
                costs[usize::from(parked)] = cpu.as_nanos() as f64 / iters as f64;
            }
            base.push(costs[0]);
            parked.push(costs[1]);
            deltas.push(costs[1] - costs[0]);
        }
        let median = |values: &mut Vec<f64>| {
            values.sort_by(|a, b| a.partial_cmp(b).expect("finite"));
            values[values.len() / 2]
        };
        let (base, parked) = (median(&mut base), median(&mut parked));
        let (delta, min_delta) = (median(&mut deltas), deltas[0]);
        println!(
            "REG {label} base_ns={base:.2} parked_ns={parked:.2} median_delta_ns={delta:.2} min_delta_ns={min_delta:.2}"
        );
    }

    paired(
        "write",
        ROUNDS,
        ITERS,
        |_parked| VlessResponse::new(SinkStream::accepting(), None),
        |response, cx| {
            let polled = Pin::new(response).poll_write(cx, &buf);
            assert!(matches!(polled, Poll::Ready(Ok(n)) if n == buf.len()));
        },
    );
    paired(
        "flush",
        ROUNDS,
        ITERS,
        |_parked| VlessResponse::new(SinkStream::accepting(), None),
        |response, cx| {
            let polled = Pin::new(response).poll_flush(cx);
            assert!(matches!(polled, Poll::Ready(Ok(()))));
        },
    );
    // Header path: the header is pending in the inner writer and the reader
    // parked on it; every write poll rebuilds the broadcast.
    paired(
        "header_pending",
        ROUNDS,
        ITERS,
        |_parked| {
            VlessResponse::new(SinkStream::pended_after(0), None).with_header(
                super::encoding::RequestHeader::from_slice(b"request header"),
            )
        },
        |response, cx| {
            let polled = Pin::new(response).poll_write(cx, &buf);
            assert!(polled.is_pending());
        },
    );
}

/// Wake accounting of the broadcast: one readiness event reaches each parked
/// task exactly once; a second event without re-registration reaches nobody;
/// a new registration re-arms exactly one wake.
#[test]
#[ignore = "bench: write-wake wake counts"]
fn bench_write_wake_counts() {
    let buf = vec![0x5a; 64 * 1024];
    let mut response = VlessResponse::new(SinkStream::pended_after(0), None);
    let writer_wake = Arc::new(CountingWake::default());
    let writer_waker = waker(&writer_wake);
    let mut writer_cx = Context::from_waker(&writer_waker);
    let reader_wake = Arc::new(CountingWake::default());
    let reader_waker = waker(&reader_wake);
    let mut reader_cx = Context::from_waker(&reader_waker);
    let mut scratch = [0u8; 16];
    let mut read_buf = ReadBuf::new(&mut scratch);

    // Park the reader in the inner read slot.
    assert!(
        Pin::new(&mut response)
            .poll_read(&mut reader_cx, &mut read_buf)
            .is_pending()
    );
    // Writer registers in the write slot and pends.
    assert!(
        Pin::new(&mut response)
            .poll_write(&mut writer_cx, &buf)
            .is_pending()
    );
    let registered = response
        .inner
        .stored_write
        .as_ref()
        .expect("write waker registered")
        .clone();
    assert_eq!(
        (
            writer_wake.0.load(Ordering::SeqCst),
            reader_wake.0.load(Ordering::SeqCst)
        ),
        (0, 0)
    );
    registered.wake_by_ref();
    let after_one = (
        writer_wake.0.load(Ordering::SeqCst),
        reader_wake.0.load(Ordering::SeqCst),
    );
    // Five more readiness events before anyone re-registers: the slots are
    // empty, so an idle event must not wake anybody again.
    for _ in 0..5 {
        registered.wake_by_ref();
    }
    let after_idle = (
        writer_wake.0.load(Ordering::SeqCst),
        reader_wake.0.load(Ordering::SeqCst),
    );
    println!("COUNT one_event writer_reader={after_one:?} after_6_events={after_idle:?}");
    assert_eq!(after_one, (1, 1), "one event must wake both parked tasks");
    assert_eq!(after_idle, (1, 1), "idle events must not wake anybody");

    // Re-register: exactly one more wake per task.
    assert!(
        Pin::new(&mut response)
            .poll_write(&mut writer_cx, &buf)
            .is_pending()
    );
    let registered = response
        .inner
        .stored_write
        .as_ref()
        .expect("write waker re-registered")
        .clone();
    registered.wake_by_ref();
    let after_two = (
        writer_wake.0.load(Ordering::SeqCst),
        reader_wake.0.load(Ordering::SeqCst),
    );
    println!("COUNT two_registrations writer_reader={after_two:?}");
    assert_eq!(after_two, (2, 2));
}

/// Cost of one writer-cancellation cycle: the reader is parked in the inner
/// read slot, the writer registers in the single write slot and is abandoned
/// (its future is never polled again, its waker clones stay), then the
/// registered waker fires. On the current code the reader must be woken
/// exactly once per cycle; on the pre-T597 code the registration is the raw
/// writer waker, so the reader is never woken (`wakes=0`) - that is the defect
/// the abort oracles prove, measured here as a contrast, not a cost.
#[test]
#[ignore = "bench: cancellation cycle cost and wake count"]
fn bench_abort_churn() {
    const ROUNDS: usize = 7;
    const ITERS: usize = 20_000;
    let buf = vec![0x5a; 64 * 1024];
    let mut samples = Vec::with_capacity(ROUNDS);
    let mut last_wakes = 0usize;
    for _ in 0..ROUNDS {
        let reader_wake = Arc::new(CountingWake::default());
        let reader_waker = waker(&reader_wake);
        let mut reader_cx = Context::from_waker(&reader_waker);
        let writer_wake = Arc::new(CountingWake::default());
        let writer_waker = waker(&writer_wake);
        let mut writer_cx = Context::from_waker(&writer_waker);
        let mut wakes = 0usize;
        let cpu = measure::process_cpu();
        for _ in 0..ITERS {
            let mut response = VlessResponse::new(SinkStream::pended_after(0), None);
            let mut scratch = [0u8; 16];
            let mut read_buf = ReadBuf::new(&mut scratch);
            assert!(
                Pin::new(&mut response)
                    .poll_read(&mut reader_cx, &mut read_buf)
                    .is_pending()
            );
            assert!(
                Pin::new(&mut response)
                    .poll_write(&mut writer_cx, &buf)
                    .is_pending()
            );
            let registered = response
                .inner
                .stored_write
                .take()
                .expect("write waker registered");
            // The writer task is cancelled here: its future is dropped, the
            // registration it left in the slot is all the reader has.
            registered.wake_by_ref();
            wakes += reader_wake.0.swap(0, Ordering::SeqCst);
        }
        let cpu = measure::process_cpu() - cpu;
        last_wakes = wakes;
        samples.push(cpu.as_nanos() as f64 / ITERS as f64);
    }
    samples.sort_by(|a, b| a.partial_cmp(b).expect("finite"));
    println!(
        "ABORT ns_per_cycle={:.1} reader_wakes={last_wakes}/{ITERS} rounds={ROUNDS}",
        samples[ROUNDS / 2]
    );
}

/// One full-duplex Vision echo session of `mib` MiB over an 8 KiB duplex.
async fn session(mib: usize, seed: u64) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn next(state: &mut u64) -> u64 {
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        *state
    }

    let total = mib * 1024 * 1024;
    let id = uuid();
    let (mut server, client) = tokio::io::duplex(8 * 1024);
    let echo = tokio::spawn(async move {
        server.write_all(&[0, 0]).await.expect("response header");
        let mut buf = vec![0u8; 4 * 1024];
        loop {
            match server.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(read) => {
                    if server.write_all(&buf[..read]).await.is_err() {
                        return;
                    }
                }
            }
        }
    });
    let response = VlessResponse::new(client, Some(super::vision::VisionUnpadder::new(id)))
        .with_padder(Some(super::vision::VisionPadder::new(id)));
    let (mut read_half, mut write_half) = tokio::io::split(response);
    let payload: Vec<u8> = (0..total).map(|index| (index % 251) as u8).collect();
    let writer = tokio::spawn(async move {
        let mut state = seed | 1;
        let mut rest = &payload[..];
        while !rest.is_empty() {
            let take = (1 + (next(&mut state) as usize % (64 * 1024))).min(rest.len());
            let (chunk, tail) = rest.split_at(take);
            write_half.write_all(chunk).await.expect("write");
            rest = tail;
        }
        write_half.flush().await.expect("flush");
    });
    let reader = tokio::spawn(async move {
        let mut state = seed.wrapping_mul(0x9e37_79b9) | 1;
        let mut got = 0usize;
        let mut buf = vec![0u8; 64 * 1024];
        while got < total {
            let want = (1 + (next(&mut state) as usize % buf.len())).min(total - got);
            let read = read_half.read(&mut buf[..want]).await.expect("read");
            assert!(read > 0, "stream ended after {got} of {total}");
            got += read;
        }
    });
    let (writer, reader) = tokio::join!(writer, reader);
    writer.expect("writer task");
    reader.expect("reader task");
    echo.abort();
}

/// Loopback throughput/CPU of `VlessResponse` full-duplex sessions.
///
/// `SVWIN_BENCH_MIB` (16), `SVWIN_BENCH_CONNS` (1), `SVWIN_BENCH_RUNS` (7),
/// `SVWIN_BENCH_WORKERS` (min(conns, 8)).
#[test]
#[ignore = "bench: loopback VlessResponse throughput"]
fn bench_loopback_throughput() {
    let mib = env_usize("SVWIN_BENCH_MIB", 16);
    let conns = env_usize("SVWIN_BENCH_CONNS", 1).max(1);
    let runs = env_usize("SVWIN_BENCH_RUNS", 7).max(1);
    let workers = env_usize("SVWIN_BENCH_WORKERS", conns.min(8)).max(1);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .enable_all()
        .build()
        .expect("runtime");
    let bytes = (mib * conns) as u64 * 1024 * 1024;
    let mut cpu = Vec::with_capacity(runs);
    for run in 0..runs {
        let (run_cpu, _) = runtime.block_on(measure::run("vless-loopback", run, bytes, async {
            let mut tasks = Vec::with_capacity(conns);
            for seed in 0..conns {
                tasks.push(tokio::spawn(session(mib, seed as u64 + 0x6180)));
            }
            for task in tasks {
                task.await.expect("session");
            }
        }));
        cpu.push(run_cpu);
    }
    measure::summary("vless-loopback", bytes, cpu);
}

/// Round-trip latency of small ping-pong exchanges through `VlessResponse`
/// (write then read on one task, echo peer): the wake mechanism sits on every
/// round trip. `SVWIN_BENCH_ROUNDS` (1000), `SVWIN_BENCH_CONNS` (1).
#[test]
#[ignore = "bench: ping-pong latency"]
fn bench_pingpong_latency() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let rounds = env_usize("SVWIN_BENCH_ROUNDS", 1000);
    let conns = env_usize("SVWIN_BENCH_CONNS", 1).max(1);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(conns.clamp(1, 8))
        .enable_all()
        .build()
        .expect("runtime");
    let samples = runtime.block_on(async move {
        let mut tasks = Vec::with_capacity(conns);
        for _ in 0..conns {
            tasks.push(tokio::spawn(async move {
                let id = uuid();
                let (mut server, client) = tokio::io::duplex(64 * 1024);
                let echo = tokio::spawn(async move {
                    server.write_all(&[0, 0]).await.expect("response header");
                    let mut buf = [0u8; 4096];
                    loop {
                        match server.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(read) => {
                                if server.write_all(&buf[..read]).await.is_err() {
                                    return;
                                }
                            }
                        }
                    }
                });
                let mut response =
                    VlessResponse::new(client, Some(super::vision::VisionUnpadder::new(id)))
                        .with_padder(Some(super::vision::VisionPadder::new(id)));
                let mut latencies = Vec::with_capacity(rounds);
                let payload = [0x5au8; 4096];
                let mut echoed = [0u8; 4096];
                for _ in 0..rounds {
                    let start = Instant::now();
                    response.write_all(&payload).await.expect("write");
                    response.read_exact(&mut echoed).await.expect("read");
                    latencies.push(start.elapsed());
                }
                echo.abort();
                latencies
            }));
        }
        let mut all = Vec::new();
        for task in tasks {
            all.extend(task.await.expect("task"));
        }
        all
    });
    let mut sorted = samples;
    sorted.sort_unstable();
    let pct = |p: f64| {
        let index = ((sorted.len() as f64 - 1.0) * p).round() as usize;
        sorted[index].as_nanos() as f64 / 1000.0
    };
    println!(
        "LAT pingpong conns={conns} rounds={rounds} n={} p50_us={:.1} p95_us={:.1} p99_us={:.1}",
        sorted.len(),
        pct(0.50),
        pct(0.95),
        pct(0.99)
    );
}
