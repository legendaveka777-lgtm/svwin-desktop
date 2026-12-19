//! The VLESS Encryption handshake must not starve tokio workers.
//!
//! ML-KEM-768 and X25519 are CPU-bound and synchronous. This test runs 1000
//! dials on a 4-worker runtime two ways - inline in async tasks and inside
//! `spawn_blocking` - while a 1 ms probe task records the longest interval
//! between its wakeups. Inline crypto holds a worker for the whole batch slice
//! (or the whole 250-dial chain when the futures never yield), so the probe
//! waits; the blocking pool leaves the workers free.
//!
//! `#[ignore]` because it is a measurement, not a correctness gate:
//!
//! ```bash
//! cargo test -p svwin-bench --test vless_encryption_workers -- --ignored --nocapture
//! ```

use std::hint::black_box;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use svwin_bench::vless_encryption::Loopback;
use svwin_core::outbound::vless::encryption::Rtt;
use tokio::runtime::{Builder, Runtime};

const TASKS: usize = 4;
const PER_TASK: usize = 250;

fn runtime() -> Runtime {
    Builder::new_multi_thread()
        .worker_threads(TASKS)
        .enable_all()
        .build()
        .expect("4-worker runtime")
}

/// Receives `stop` and returns the longest gap between 1 ms wakeups.
async fn probe(stop: Arc<AtomicBool>, ticks: Arc<AtomicU64>) -> Duration {
    let mut max = Duration::ZERO;
    while !stop.load(Ordering::Relaxed) {
        let started = Instant::now();
        tokio::time::sleep(Duration::from_millis(1)).await;
        max = max.max(started.elapsed());
        ticks.fetch_add(1, Ordering::Relaxed);
    }
    max
}

struct Measurement {
    wall: Duration,
    max_gap: Duration,
    ticks: u64,
    dials: u64,
}

fn run(rt: &Runtime, loopback: Arc<Loopback>, blocking: bool) -> Measurement {
    let stop = Arc::new(AtomicBool::new(false));
    let ticks = Arc::new(AtomicU64::new(0));
    let dials = Arc::new(AtomicU64::new(0));
    let probe_task = rt.spawn(probe(Arc::clone(&stop), Arc::clone(&ticks)));

    let started = Instant::now();
    let mut chains = Vec::with_capacity(TASKS);
    for _ in 0..TASKS {
        let loopback = Arc::clone(&loopback);
        let dials = Arc::clone(&dials);
        chains.push(rt.spawn(async move {
            let handle = tokio::runtime::Handle::current();
            for _ in 0..PER_TASK {
                if blocking {
                    let loopback = Arc::clone(&loopback);
                    let handle = handle.clone();
                    tokio::task::spawn_blocking(move || {
                        handle.block_on(async { black_box(loopback.connect_inline().await) })
                    })
                    .await
                    .expect("blocking task");
                } else {
                    black_box(loopback.connect().await);
                }
                dials.fetch_add(1, Ordering::Relaxed);
            }
        }));
    }
    rt.block_on(async {
        for chain in chains {
            chain.await.expect("chain");
        }
    });
    let wall = started.elapsed();
    stop.store(true, Ordering::Relaxed);
    let max_gap = rt.block_on(probe_task).expect("probe");

    Measurement {
        wall,
        max_gap,
        ticks: ticks.load(Ordering::Relaxed),
        dials: dials.load(Ordering::Relaxed),
    }
}

fn ms(duration: Duration) -> f64 {
    duration.as_secs_f64() * 1e3
}

#[test]
#[ignore = "measurement: run with --ignored --nocapture"]
fn handshake_1000_on_4_workers_does_not_starve_the_runtime() {
    let rt = runtime();
    let loopback = Arc::new(Loopback::new(Rtt::One));

    let inline = run(&rt, Arc::clone(&loopback), false);
    let blocking = run(&rt, Arc::clone(&loopback), true);

    println!("| mode | dials | wall ms | max probe gap ms | probe ticks |");
    println!("|---|---:|---:|---:|---:|");
    for (name, measurement) in [("inline", &inline), ("spawn_blocking", &blocking)] {
        println!(
            "| {name} | {} | {:.1} | {:.1} | {} |",
            measurement.dials,
            ms(measurement.wall),
            ms(measurement.max_gap),
            measurement.ticks,
        );
    }

    assert_eq!(inline.dials, 1000);
    assert_eq!(blocking.dials, 1000);
    // Inline crypto holds the workers: the probe misses its 1 ms deadline for
    // tens of milliseconds. With `spawn_blocking` the workers stay free.
    assert!(
        inline.max_gap > blocking.max_gap * 2,
        "expected inline handshakes to starve the 4-worker runtime more than spawn_blocking: \
         inline {:.1} ms, blocking {:.1} ms",
        ms(inline.max_gap),
        ms(blocking.max_gap)
    );
}
