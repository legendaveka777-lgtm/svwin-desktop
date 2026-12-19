//! T338: relay copy path with and without the io_uring multishot receive.
//!
//! Two loopback TCP pairs stand in for the relay's two sides: a writer feeds
//! the first socket, the relay copies between the pair ends, a drainer reads
//! the second socket. The io_uring variant wraps the read side of one relay
//! socket in [`UringTcp`] (provided buffers + one armed multishot `recv`),
//! exactly as `relay_to` does for a plain outbound.
//!
//! Scenarios:
//! - **throughput**: one long stream, MiB/s, process CPU, RSS;
//! - **short**: many connect/request/echo/close round-trips, conn/s and
//!   p50/p99 per connection (ring setup is paid per connection there).
//!
//! ```bash
//! cargo run --release -p svwin-core --features io-uring --example relay_uring_bench
//! cargo run --release -p svwin-core --features io-uring --example relay_uring_bench -- --mib 256 --short 2000
//! ```

use std::time::{Duration, Instant};

use svwin_core::relay::{StreamPolicy, copy_relay_without_slot};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[cfg(target_os = "linux")]
fn cpu_seconds() -> f64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_PROCESS_CPUTIME_ID, &mut ts) };
    assert_eq!(rc, 0, "clock_gettime failed");
    ts.tv_sec as f64 + ts.tv_nsec as f64 / 1e9
}

#[cfg(not(target_os = "linux"))]
fn cpu_seconds() -> f64 {
    0.0
}

fn rss_kib() -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            return rest
                .trim()
                .trim_end_matches(" kB")
                .trim()
                .parse()
                .unwrap_or(0);
        }
    }
    0
}

/// A listener on a fresh loopback port, retried while the previous
/// connections' TIME_WAIT ports are still taken.
async fn listener() -> TcpListener {
    for _ in 0..1000 {
        match TcpListener::bind("127.0.0.1:0").await {
            Ok(listener) => return listener,
            Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            Err(error) => panic!("bind: {error}"),
        }
    }
    panic!("bind: no ephemeral port after 1000 tries");
}

/// One connected TCP pair on `listener`: (accepted end, connecting end).
async fn pair_on(listener: &TcpListener) -> (TcpStream, TcpStream) {
    let addr = listener.local_addr().expect("addr");
    let connect = tokio::spawn(async move { TcpStream::connect(addr).await });
    let (accepted, _) = listener.accept().await.expect("accept");
    let connected = connect.await.expect("join").expect("connect");
    (accepted, connected)
}

/// One connected TCP pair: the two ends.
async fn pair() -> (TcpStream, TcpStream) {
    let listener = listener().await;
    pair_on(&listener).await
}

fn percentile(sorted: &[Duration], p: f64) -> Duration {
    if sorted.is_empty() {
        return Duration::ZERO;
    }
    let index = ((sorted.len() - 1) as f64 * p).round() as usize;
    sorted[index]
}

struct Throughput {
    mib_s: f64,
    cpu_s: f64,
    rss_kib: u64,
}

async fn throughput(uring: bool, total: usize) -> Throughput {
    let (mut relay_a, mut source) = pair().await;
    let (mut relay_b, mut sink) = pair().await;
    let before_rss = rss_kib();
    let cpu_before = cpu_seconds();
    let started = Instant::now();
    let drain = tokio::spawn(async move {
        let mut got = 0usize;
        let mut buf = vec![0u8; 256 * 1024];
        while got < total {
            let n = sink.read(&mut buf).await.expect("sink read");
            assert!(n > 0, "sink saw EOF early");
            got += n;
        }
        got
    });
    let feed = tokio::spawn(async move {
        let chunk = vec![0xA5u8; 64 * 1024];
        let mut sent = 0usize;
        while sent < total {
            let n = chunk.len().min(total - sent);
            source.write_all(&chunk[..n]).await.expect("source write");
            sent += n;
        }
        source.shutdown().await.expect("source half close");
    });
    let relay = tokio::spawn(async move {
        if uring {
            // Wrap the side the one-way stream is read from, so the ring
            // actually carries the data (the other direction only waits).
            let mut wrapped = svwin_transport::uring_socket::UringTcp::forced(&mut relay_a);
            let result =
                copy_relay_without_slot(&mut wrapped, &mut relay_b, StreamPolicy::default()).await;
            eprintln!("throughput uring stats: {:?}", wrapped.stats());
            result
        } else {
            copy_relay_without_slot(&mut relay_a, &mut relay_b, StreamPolicy::default()).await
        }
    });
    let drained = drain.await.expect("drain join");
    assert_eq!(drained, total);
    feed.await.expect("feed join");
    relay.await.expect("relay join").expect("relay");
    let elapsed = started.elapsed();
    let cpu_s = cpu_seconds() - cpu_before;
    Throughput {
        mib_s: total as f64 / (1024.0 * 1024.0) / elapsed.as_secs_f64(),
        cpu_s,
        rss_kib: rss_kib().saturating_sub(before_rss),
    }
}

/// One short connection: client sends a request, the echo answers, both close;
/// the relay runs until both directions ended.
async fn short_once(uring: bool, listener_a: &TcpListener, listener_b: &TcpListener) -> Duration {
    let (mut relay_a, mut client) = pair_on(listener_a).await;
    let (mut relay_b, mut server) = pair_on(listener_b).await;
    let started = Instant::now();
    let echo = tokio::spawn(async move {
        let mut buf = [0u8; 256];
        let n = server.read(&mut buf).await.expect("server read");
        assert!(n > 0);
        server.write_all(&buf[..n]).await.expect("server write");
        server.shutdown().await.expect("server half close");
        let mut rest = Vec::new();
        let _ = server.read_to_end(&mut rest).await;
    });
    let client_task = tokio::spawn(async move {
        client
            .write_all(b"ping-request-0123456789")
            .await
            .expect("client write");
        client.shutdown().await.expect("client half close");
        let mut reply = Vec::new();
        client.read_to_end(&mut reply).await.expect("client read");
        assert_eq!(reply, b"ping-request-0123456789");
    });
    if uring {
        let mut wrapped = svwin_transport::uring_socket::UringTcp::forced(&mut relay_b);
        copy_relay_without_slot(&mut relay_a, &mut wrapped, StreamPolicy::default())
            .await
            .expect("relay");
    } else {
        copy_relay_without_slot(&mut relay_a, &mut relay_b, StreamPolicy::default())
            .await
            .expect("relay");
    }
    client_task.await.expect("client join");
    echo.await.expect("echo join");
    started.elapsed()
}

async fn short(uring: bool, count: usize) -> (f64, Duration, Duration, Duration, Duration) {
    let listener_a = listener().await;
    let listener_b = listener().await;
    let mut samples = Vec::with_capacity(count);
    let started = Instant::now();
    for _ in 0..count {
        samples.push(short_once(uring, &listener_a, &listener_b).await);
    }
    let elapsed = started.elapsed();
    let conns = count as f64 / elapsed.as_secs_f64();
    samples.sort_unstable();
    let mean = samples.iter().sum::<Duration>() / count as u32;
    (
        conns,
        percentile(&samples, 0.5),
        percentile(&samples, 0.99),
        mean,
        *samples.last().expect("samples"),
    )
}

#[tokio::main]
async fn main() {
    let mut mib = 512usize;
    let mut short_count = 1000usize;
    let mut reps = 5usize;
    let mut modes = vec![false, true];
    let mut do_throughput = true;
    let mut do_short = true;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--mib" => mib = args.next().expect("mib").parse().expect("mib"),
            "--short" => short_count = args.next().expect("short").parse().expect("short"),
            "--reps" => reps = args.next().expect("reps").parse().expect("reps"),
            "--mode" => {
                modes = match args.next().expect("mode").as_str() {
                    "plain" => vec![false],
                    "uring" => vec![true],
                    "both" => vec![false, true],
                    other => panic!("unknown mode {other}"),
                }
            }
            "--skip-throughput" => do_throughput = false,
            "--skip-short" => do_short = false,
            other => panic!("unknown argument {other}"),
        }
    }
    let total = mib * 1024 * 1024;
    if !svwin_transport::uring::probe().available() {
        println!(
            "io_uring unavailable: {:?}",
            svwin_transport::uring::probe().reason()
        );
        return;
    }
    for mode in modes {
        let name = if mode { "uring" } else { "plain" };
        if do_throughput {
            let mut throughputs = Vec::with_capacity(reps);
            for _ in 0..reps {
                throughputs.push(throughput(mode, total).await);
            }
            let mut mib_s: Vec<f64> = throughputs.iter().map(|t| t.mib_s).collect();
            let mut cpu: Vec<f64> = throughputs.iter().map(|t| t.cpu_s).collect();
            let median = |values: &mut Vec<f64>| {
                values.sort_by(|a, b| a.partial_cmp(b).expect("finite"));
                values[values.len() / 2]
            };
            let (mib_median, cpu_median) = (median(&mut mib_s), median(&mut cpu));
            let rss = throughputs.iter().map(|t| t.rss_kib).max().unwrap_or(0);
            println!(
                "throughput {name}: {mib_median:.1} MiB/s (median of {reps}), cpu {cpu_median:.3} s, rss +{rss} KiB"
            );
        }
        if do_short {
            let mut conns = Vec::with_capacity(reps);
            let mut p50 = Vec::with_capacity(reps);
            let mut p99 = Vec::with_capacity(reps);
            let mut mean = Vec::with_capacity(reps);
            let mut max = Vec::with_capacity(reps);
            for _ in 0..reps {
                let (c, m, t, avg, top) = short(mode, short_count).await;
                conns.push(c);
                p50.push(m);
                p99.push(t);
                mean.push(avg);
                max.push(top);
            }
            conns.sort_by(|a, b| a.partial_cmp(b).expect("finite"));
            p50.sort_unstable();
            p99.sort_unstable();
            mean.sort_unstable();
            max.sort_unstable();
            println!(
                "short {name}: {:.0} conn/s, p50 {:?}, p99 {:?}, mean {:?}, max {:?} ({} conns x {reps})",
                conns[conns.len() / 2],
                p50[p50.len() / 2],
                p99[p99.len() / 2],
                mean[mean.len() / 2],
                max[max.len() / 2],
                short_count
            );
        }
    }
}
