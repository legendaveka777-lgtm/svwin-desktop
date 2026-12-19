//! Tokio runtime tuning stand (T186): how many worker threads the tunnel
//! runtime actually needs, and whether ML-KEM/X25519 crypto belongs on
//! `spawn_blocking`.
//!
//! Scenarios per worker count (fresh runtime each):
//!
//! - `seq1000`: 1000 sequential VLESS-Encryption dials (in-memory duplex,
//!   production `ClientInstance`/`ServerInstance`), per-dial percentiles;
//! - `storm10k`: 10 000 dials from 128 concurrent tasks (inline crypto or
//!   whole-dial `spawn_blocking`), per-dial percentiles;
//! - `relay100mib`: 100 MiB through one encrypted stream, and 4 x 25 MiB
//!   streams in parallel.
//!
//! Every scenario also runs a 1 ms probe task and reports the longest gap
//! between its wakeups (scheduler starvation), process CPU time
//! (`getrusage`) and voluntary+nonvoluntary context switches
//! (`/proc/self/status`).
//!
//! ```bash
//! cargo run --release -p svwin-bench --example runtime_tuning
//! cargo run --release -p svwin-bench --example runtime_tuning -- --conns 1000 --storm 10000 --mib 100
//! cargo run --release -p svwin-bench --example runtime_tuning -- --workers 4 --event-interval 16
//! ```

use std::hint::black_box;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use svwin_bench::vless_encryption::Loopback;
use svwin_core::outbound::vless::encryption::Rtt;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::runtime::{Builder, Runtime};

const PROBE_MS: u64 = 1;
const STORM_TASKS: usize = 128;
const CHUNK: usize = 64 * 1024;

struct Args {
    workers: Vec<usize>,
    event_interval: u32,
    conns: usize,
    storm: usize,
    mib: usize,
    sessions: usize,
}

fn parse_args() -> Args {
    let mut args = Args {
        workers: vec![1, 2, 4, 0],
        event_interval: 0,
        conns: 1000,
        storm: 10_000,
        mib: 100,
        sessions: 3,
    };
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        let mut value = |name: &str| -> String {
            arg.strip_prefix(&format!("{name}="))
                .map_or_else(|| it.next().expect("flag value"), str::to_owned)
        };
        match arg.split('=').next().unwrap() {
            "--workers" => {
                args.workers = value("--workers")
                    .split(',')
                    .map(|w| w.trim().parse().expect("--workers entry"))
                    .collect();
            }
            "--event-interval" => {
                args.event_interval = value("--event-interval").parse().expect("--event-interval")
            }
            "--conns" => args.conns = value("--conns").parse().expect("--conns"),
            "--storm" => args.storm = value("--storm").parse().expect("--storm"),
            "--mib" => args.mib = value("--mib").parse().expect("--mib"),
            "--sessions" => args.sessions = value("--sessions").parse().expect("--sessions"),
            other => panic!("unknown flag {other}"),
        }
    }
    args
}

fn runtime(workers: usize, event_interval: u32) -> Runtime {
    let mut builder = Builder::new_multi_thread();
    if workers > 0 {
        builder.worker_threads(workers);
    }
    if event_interval > 0 {
        builder.event_interval(event_interval);
    }
    builder
        .enable_io()
        .enable_time()
        .thread_name("svwin-bench-runtime")
        .thread_keep_alive(Duration::from_secs(60))
        .max_blocking_threads(8)
        .build()
        .expect("runtime")
}

fn cores() -> usize {
    std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get)
}

fn cpu_time() -> Duration {
    // SAFETY: getrusage writes into the provided rusage struct.
    let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
    // SAFETY: getrusage writes into the provided rusage struct.
    let rc = unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut usage) };
    assert_eq!(rc, 0);
    let micros = |tv: &libc::timeval| (tv.tv_sec as u64) * 1_000_000 + tv.tv_usec as u64;
    Duration::from_micros(micros(&usage.ru_utime) + micros(&usage.ru_stime))
}

fn ctxt_switches() -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").expect("status");
    status
        .lines()
        .filter_map(|line| {
            let (key, rest) = line.split_once(':')?;
            (key == "voluntary_ctxt_switches" || key == "nonvoluntary_ctxt_switches")
                .then(|| rest.trim().parse::<u64>().unwrap_or(0))
        })
        .sum()
}

fn thread_count() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .expect("status")
        .lines()
        .find_map(|line| {
            line.strip_prefix("Threads:")
                .and_then(|rest| rest.trim().parse().ok())
        })
        .unwrap_or(0)
}

fn percentile(sorted: &[u64], p: f64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn to_us(ns: u64) -> f64 {
    ns as f64 / 1000.0
}

struct Probe {
    stop: Arc<AtomicBool>,
    ticks: Arc<AtomicU64>,
    handle: tokio::task::JoinHandle<Duration>,
}

fn start_probe(rt: &Runtime) -> Probe {
    let stop = Arc::new(AtomicBool::new(false));
    let ticks = Arc::new(AtomicU64::new(0));
    let (stop2, ticks2) = (Arc::clone(&stop), Arc::clone(&ticks));
    let handle = rt.spawn(async move {
        let mut max = Duration::ZERO;
        while !stop2.load(Ordering::Relaxed) {
            let started = Instant::now();
            tokio::time::sleep(Duration::from_millis(PROBE_MS)).await;
            max = max.max(started.elapsed());
            ticks2.fetch_add(1, Ordering::Relaxed);
        }
        max
    });
    Probe {
        stop,
        ticks,
        handle,
    }
}

impl Probe {
    fn finish(self, rt: &Runtime) -> (Duration, u64) {
        self.stop.store(true, Ordering::Relaxed);
        let max = rt.block_on(self.handle).expect("probe");
        (max, self.ticks.load(Ordering::Relaxed))
    }
}

struct Row {
    label: String,
    n: usize,
    wall_ms: f64,
    p50_us: f64,
    p95_us: f64,
    p99_us: f64,
    cpu_us_per_op: f64,
    ctx_per_op: f64,
    probe_gap_ms: f64,
    probe_ticks: u64,
}

fn report(row: &Row) {
    println!(
        "| {} | {} | {:.1} | {:.1} | {:.1} | {:.1} | {:.1} | {:.1} | {:.1} | {} |",
        row.label,
        row.n,
        row.wall_ms,
        row.p50_us,
        row.p95_us,
        row.p99_us,
        row.cpu_us_per_op,
        row.ctx_per_op,
        row.probe_gap_ms,
        row.probe_ticks,
    );
}

fn stats(
    label: &str,
    lat_ns: &mut [u64],
    wall: Duration,
    cpu: Duration,
    ctx: u64,
    probe: &(Duration, u64),
) -> Row {
    lat_ns.sort_unstable();
    let n = lat_ns.len().max(1);
    Row {
        label: label.to_owned(),
        n: lat_ns.len(),
        wall_ms: wall.as_secs_f64() * 1e3,
        p50_us: to_us(percentile(lat_ns, 0.50)),
        p95_us: to_us(percentile(lat_ns, 0.95)),
        p99_us: to_us(percentile(lat_ns, 0.99)),
        cpu_us_per_op: cpu.as_secs_f64() * 1e6 / n as f64,
        ctx_per_op: ctx as f64 / n as f64,
        probe_gap_ms: probe.0.as_secs_f64() * 1e3,
        probe_ticks: probe.1,
    }
}

/// 1000 sequential dials; returns per-dial latencies.
async fn seq_dials(lb: &Loopback, conns: usize) -> Vec<u64> {
    let mut lat = Vec::with_capacity(conns);
    for _ in 0..conns {
        let started = Instant::now();
        let (client, server) = lb.connect().await;
        black_box((client, server));
        lat.push(started.elapsed().as_nanos() as u64);
    }
    lat
}

/// 10k dials from concurrent tasks; `blocking` runs each dial on the
/// blocking pool (the dedicated-crypto-pool proxy).
async fn storm(lb: Arc<Loopback>, total: usize, blocking: bool) -> Vec<u64> {
    let handle = tokio::runtime::Handle::current();
    let per_task = total.div_ceil(STORM_TASKS);
    let mut tasks = Vec::with_capacity(STORM_TASKS);
    for _ in 0..STORM_TASKS {
        let lb = Arc::clone(&lb);
        let handle = handle.clone();
        tasks.push(tokio::spawn(async move {
            let mut lat = Vec::with_capacity(per_task);
            for _ in 0..per_task {
                let started = Instant::now();
                if blocking {
                    let lb2 = Arc::clone(&lb);
                    let h = handle.clone();
                    tokio::task::spawn_blocking(move || {
                        h.block_on(async move { black_box(lb2.connect_inline().await) })
                    })
                    .await
                    .expect("blocking dial");
                } else {
                    let (client, server) = lb.connect().await;
                    black_box((client, server));
                }
                lat.push(started.elapsed().as_nanos() as u64);
            }
            lat
        }));
    }
    let mut all = Vec::with_capacity(total);
    for task in tasks {
        all.extend(task.await.expect("storm task"));
    }
    all.truncate(total);
    all
}

/// `bytes` through one encrypted duplex pair; returns elapsed wall time.
async fn relay_one(lb: &Loopback, bytes: usize) -> Duration {
    let (mut client, mut server) = lb.connect().await;
    let reader = tokio::spawn(async move {
        let mut buf = vec![0u8; CHUNK];
        let mut received = 0usize;
        while received < bytes {
            let n = server.read(&mut buf).await.expect("relay read");
            assert!(n > 0, "eof at {received}/{bytes}");
            received += n;
        }
        received
    });
    let started = Instant::now();
    let payload = vec![0x5au8; CHUNK];
    let mut sent = 0usize;
    while sent < bytes {
        let n = (bytes - sent).min(CHUNK);
        client.write_all(&payload[..n]).await.expect("relay write");
        sent += n;
    }
    client.flush().await.expect("relay flush");
    let wall = started.elapsed();
    assert_eq!(reader.await.expect("reader"), bytes);
    wall
}

async fn relay_parallel(lb: Arc<Loopback>, streams: usize, mib: usize) -> Duration {
    let per = mib * 1024 * 1024 / streams;
    let started = Instant::now();
    let mut tasks = Vec::new();
    for _ in 0..streams {
        let lb = Arc::clone(&lb);
        tasks.push(tokio::spawn(async move { relay_one(&lb, per).await }));
    }
    for task in tasks {
        task.await.expect("relay stream");
    }
    started.elapsed()
}

fn measure<F: FnOnce(&Runtime) -> R, R>(rt: &Runtime, f: F) -> (R, Duration, u64) {
    let (cpu0, ctx0) = (cpu_time(), ctxt_switches());
    let out = f(rt);
    (out, cpu_time() - cpu0, ctxt_switches() - ctx0)
}

fn main() {
    let args = parse_args();
    let lb = Arc::new(Loopback::new(Rtt::One));
    println!(
        "cores={} threads_now={}; event_interval={} conns={} storm={} mib={} sessions={}",
        cores(),
        thread_count(),
        args.event_interval,
        args.conns,
        args.storm,
        args.mib,
        args.sessions
    );
    println!(
        "| config | n | wall ms | p50 µs | p95 µs | p99 µs | CPU µs/op | ctx/op | probe gap ms | probe ticks |"
    );
    println!("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|");

    for &workers in &args.workers {
        let effective = if workers == 0 { cores() } else { workers };
        let rt = runtime(workers, args.event_interval);
        let _ = rt.block_on(async { black_box(lb.zero_rtt_count()) });

        // seq1000 x sessions (median of session p50/p95/p99/wall)
        let mut sess: Vec<Row> = Vec::new();
        for _ in 0..args.sessions {
            let probe = start_probe(&rt);
            let (lat, cpu, ctx) = measure(&rt, |rt| {
                let started = Instant::now();
                let lat = rt.block_on(seq_dials(&lb, args.conns));
                (lat, started.elapsed())
            });
            let probe_out = probe.finish(&rt);
            let (mut lat, wall) = (lat.0, lat.1);
            sess.push(stats(
                &format!("seq workers={effective}"),
                &mut lat,
                wall,
                cpu,
                ctx,
                &probe_out,
            ));
        }
        let med = |get: &dyn Fn(&Row) -> f64| {
            let mut v: Vec<f64> = sess.iter().map(get).collect();
            v.sort_by(|a, b| a.partial_cmp(b).expect("not nan"));
            v[v.len() / 2]
        };
        let row = Row {
            label: format!("seq workers={effective}"),
            n: args.conns,
            wall_ms: med(&|r| r.wall_ms),
            p50_us: med(&|r| r.p50_us),
            p95_us: med(&|r| r.p95_us),
            p99_us: med(&|r| r.p99_us),
            cpu_us_per_op: med(&|r| r.cpu_us_per_op),
            ctx_per_op: med(&|r| r.ctx_per_op),
            probe_gap_ms: sess.iter().map(|r| r.probe_gap_ms).fold(0f64, f64::max),
            probe_ticks: sess.iter().map(|r| r.probe_ticks).sum(),
        };
        report(&row);

        // storm10k inline + blocking
        for blocking in [false, true] {
            let probe = start_probe(&rt);
            let lb2 = Arc::clone(&lb);
            let (mut lat, cpu, ctx) = measure(&rt, |rt| {
                let started = Instant::now();
                let lat = rt.block_on(storm(Arc::clone(&lb2), args.storm, blocking));
                (lat, started.elapsed())
            });
            let probe_out = probe.finish(&rt);
            let mode = if blocking { "blocking" } else { "inline" };
            report(&stats(
                &format!("storm-{mode} workers={effective}"),
                &mut lat.0,
                lat.1,
                cpu,
                ctx,
                &probe_out,
            ));
        }

        // relay 100 MiB: single stream, then 4 parallel streams
        if args.mib > 0 {
            let probe = start_probe(&rt);
            let lb2 = Arc::clone(&lb);
            let (wall, cpu, ctx) = measure(&rt, |rt| {
                rt.block_on(relay_one(&lb2, args.mib * 1024 * 1024))
            });
            let probe_out = probe.finish(&rt);
            let mib_s = args.mib as f64 / wall.as_secs_f64();
            println!(
                "| relay1 workers={effective} | {} | {:.1} | {:.0} MiB/s | | | | {:.1} | {:.1} | {:.1} | {} |",
                args.mib * 1024 * 1024,
                wall.as_secs_f64() * 1e3,
                mib_s,
                cpu.as_secs_f64() * 1e6 / (args.mib as f64),
                ctx as f64 / args.mib as f64,
                probe_out.0.as_secs_f64() * 1e3,
                probe_out.1,
            );

            let probe = start_probe(&rt);
            let lb2 = Arc::clone(&lb);
            let (wall, cpu, ctx) = measure(&rt, |rt| rt.block_on(relay_parallel(lb2, 4, args.mib)));
            let probe_out = probe.finish(&rt);
            let mib_s = args.mib as f64 / wall.as_secs_f64();
            println!(
                "| relay4x workers={effective} | {} | {:.1} | {:.0} MiB/s | | | | {:.1} | {:.1} | {:.1} | {} |",
                args.mib * 1024 * 1024,
                wall.as_secs_f64() * 1e3,
                mib_s,
                cpu.as_secs_f64() * 1e6 / (args.mib as f64),
                ctx as f64 / args.mib as f64,
                probe_out.0.as_secs_f64() * 1e3,
                probe_out.1,
            );
        }
        println!(
            "<!-- threads after workers={effective}: {} -->",
            thread_count()
        );
        drop(rt);
    }
}
