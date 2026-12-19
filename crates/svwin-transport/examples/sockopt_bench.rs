//! Loopback measurement harness for `svwin_transport::sockopts` (T215).
//!
//! Modes:
//! - `short`     — 1000 sequential connect + 8-byte echo round-trips.
//! - `bulk`      — 100 MiB over one connection, 64 KiB writes (relay chunk),
//!   discard-reading sink; reports TCP_INFO retransmits at the end.
//! - `saturated` — 32 MiB into a sink throttled to ~64 KiB per 3 ms; samples
//!   the unsent queue (`SIOCOUTQ`) every 1 ms, so the kernel-side queueing
//!   delay under saturation is visible directly.
//!
//! Flags: `--tune|--no-tune` (default `--no-tune`), `--lowat BYTES`
//! (overrides the production `TCP_NOTSENT_LOWAT` for a sweep),
//! `--style relay|wait` for `saturated` (`wait` awaits `writable()` before
//! each chunk — not what the relay does, used to show the condition under
//! which `TCP_NOTSENT_LOWAT` can act at all).
//!
//! Run: `cargo run --release -p svwin-transport --example sockopt_bench -- <mode> --tune`

use std::os::fd::AsRawFd;
use std::time::{Duration, Instant};

use svwin_transport::sockopts::{TcpTuneOptions, tune_tcp_socket_with};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};

const CHUNK: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Style {
    Relay,
    Wait,
}

struct Args {
    mode: String,
    tune: bool,
    lowat: Option<u32>,
    style: Style,
}

fn parse_args() -> Args {
    let raw: Vec<String> = std::env::args().skip(1).collect();
    let mut args = Args {
        mode: String::new(),
        tune: false,
        lowat: None,
        style: Style::Relay,
    };
    let mut i = 0;
    while i < raw.len() {
        match raw[i].as_str() {
            "--tune" => args.tune = true,
            "--no-tune" => args.tune = false,
            "--lowat" => {
                i += 1;
                args.lowat = raw.get(i).and_then(|v| v.parse().ok());
            }
            "--style" => {
                i += 1;
                if raw.get(i).map(String::as_str) == Some("wait") {
                    args.style = Style::Wait;
                }
            }
            other if !other.starts_with("--") && args.mode.is_empty() => {
                args.mode = other.to_owned();
            }
            _ => {}
        }
        i += 1;
    }
    args
}

fn options(args: &Args) -> TcpTuneOptions {
    let mut opts = TcpTuneOptions::default();
    if let Some(lowat) = args.lowat {
        opts.notsent_lowat_bytes = lowat;
    }
    opts
}

/// Connects the way production does (pre-connect tuning optionally), then
/// nodelay — mirroring `connect_address` in svwin-core.
async fn dial(addr: std::net::SocketAddr, args: &Args) -> TcpStream {
    let socket = if addr.is_ipv4() {
        TcpSocket::new_v4().expect("socket v4")
    } else {
        TcpSocket::new_v6().expect("socket v6")
    };
    if args.tune {
        tune_tcp_socket_with(socket.as_raw_fd(), &options(args));
    }
    let stream = socket.connect(addr).await.expect("connect");
    stream.set_nodelay(true).expect("nodelay");
    stream
}

fn percentile(sorted: &[Duration], pct: f64) -> Duration {
    if sorted.is_empty() {
        return Duration::ZERO;
    }
    let idx = ((pct / 100.0) * sorted.len() as f64).ceil() as usize;
    sorted[idx.saturating_sub(1).min(sorted.len() - 1)]
}

fn cpu_seconds() -> f64 {
    // SAFETY: plain getrusage into a zeroed struct.
    let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut usage) };
    if rc != 0 {
        return f64::NAN;
    }
    let user = usage.ru_utime.tv_sec as f64 + usage.ru_utime.tv_usec as f64 * 1e-6;
    let sys = usage.ru_stime.tv_sec as f64 + usage.ru_stime.tv_usec as f64 * 1e-6;
    user + sys
}

fn total_retrans(fd: std::os::fd::RawFd) -> u32 {
    let mut info: libc::tcp_info = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of_val(&info) as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_INFO,
            (&raw mut info).cast::<libc::c_void>(),
            &mut len,
        )
    };
    if rc != 0 {
        return u32::MAX;
    }
    info.tcpi_total_retrans
}

fn unsent_bytes(fd: std::os::fd::RawFd) -> i32 {
    let mut value: libc::c_int = 0;
    // SIOCOUTQ (TIOCOUTQ): bytes sent but not yet acknowledged/queued out.
    let rc = unsafe { libc::ioctl(fd, libc::TIOCOUTQ, &raw mut value) }; // TIOCOUTQ == SIOCOUTQ
    if rc != 0 {
        return -1;
    }
    value
}

async fn short(args: &Args) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let _ = stream.set_nodelay(true);
                let mut buf = [0u8; 8];
                loop {
                    match stream.read_exact(&mut buf).await {
                        Ok(_) => {
                            if stream.write_all(&buf).await.is_err() {
                                return;
                            }
                        }
                        Err(_) => return,
                    }
                }
            });
        }
    });

    let mut rtts = Vec::with_capacity(1000);
    for _ in 0..1000 {
        let started = Instant::now();
        let mut stream = dial(addr, args).await;
        stream.write_all(&[1u8; 8]).await.expect("write");
        let mut buf = [0u8; 8];
        stream.read_exact(&mut buf).await.expect("read");
        rtts.push(started.elapsed());
    }
    rtts.sort();
    let p50 = percentile(&rtts, 50.0);
    let p99 = percentile(&rtts, 99.0);
    let mean = rtts.iter().sum::<Duration>() / rtts.len() as u32;
    println!(
        "mode=short tune={} lowat={} n={} p50_us={:.1} p99_us={:.1} mean_us={:.1} cpu_s={:.3}",
        args.tune,
        args.lowat.unwrap_or(if args.tune { 32768 } else { 0 }),
        rtts.len(),
        p50.as_secs_f64() * 1e6,
        p99.as_secs_f64() * 1e6,
        mean.as_secs_f64() * 1e6,
        cpu_seconds(),
    );
}

async fn bulk(args: &Args, total_mib: usize, saturated: bool) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let (done_tx, done_rx) = tokio::sync::oneshot::channel::<u64>();
    tokio::spawn(async move {
        let Ok((mut stream, _)) = listener.accept().await else {
            let _ = done_tx.send(0);
            return;
        };
        let _ = stream.set_nodelay(true);
        let mut buf = vec![0u8; CHUNK];
        let mut got: u64 = 0;
        loop {
            match stream.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    got += n as u64;
                    if saturated {
                        tokio::time::sleep(Duration::from_millis(3)).await;
                    }
                }
            }
        }
        let _ = done_tx.send(got);
    });

    let mut stream = dial(addr, args).await;
    let fd = stream.as_raw_fd();
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let samples: std::sync::Arc<std::sync::Mutex<Vec<i32>>> =
        std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let sampler = if saturated {
        let stop = std::sync::Arc::clone(&stop);
        let samples = std::sync::Arc::clone(&samples);
        Some(tokio::spawn(async move {
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                let q = unsent_bytes(fd);
                if q >= 0 {
                    samples.lock().expect("samples").push(q);
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        }))
    } else {
        None
    };

    let total = total_mib * 1024 * 1024;
    let chunk = vec![0xABu8; CHUNK];
    let started = Instant::now();
    let mut sent = 0usize;
    while sent < total {
        if args.style == Style::Wait {
            stream.writable().await.expect("writable");
        }
        stream.write_all(&chunk).await.expect("write");
        sent += CHUNK;
    }
    let retrans = total_retrans(fd);
    let elapsed = started.elapsed();
    drop(stream);
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    if let Some(sampler) = sampler {
        let _ = sampler.await;
    }
    let got = done_rx.await.unwrap_or(0);

    let mib_s = total as f64 / elapsed.as_secs_f64() / 1_048_576.0;
    let mut line = format!(
        "mode={} tune={} style={:?} lowat={} mib={} elapsed_ms={:.1} mib_s={:.1} retrans={} got={} cpu_s={:.3}",
        if saturated { "saturated" } else { "bulk" },
        args.tune,
        args.style,
        args.lowat.unwrap_or(if args.tune { 32768 } else { 0 }),
        total_mib,
        elapsed.as_secs_f64() * 1e3,
        mib_s,
        retrans,
        got,
        cpu_seconds(),
    );
    if saturated {
        let mut q = samples.lock().expect("samples").clone();
        q.sort_unstable();
        if !q.is_empty() {
            let mean = q.iter().map(|v| *v as i64).sum::<i64>() as f64 / q.len() as f64;
            line.push_str(&format!(
                " queue_mean_kib={:.0} queue_p50_kib={} queue_p99_kib={} queue_max_kib={}",
                mean / 1024.0,
                percentile(
                    &q.iter()
                        .map(|v| Duration::from_millis((*v).max(0) as u64))
                        .collect::<Vec<_>>(),
                    50.0
                )
                .as_millis()
                    / 1024,
                percentile(
                    &q.iter()
                        .map(|v| Duration::from_millis((*v).max(0) as u64))
                        .collect::<Vec<_>>(),
                    99.0
                )
                .as_millis()
                    / 1024,
                q.last().copied().unwrap_or(0) / 1024,
            ));
        }
    }
    println!("{line}");
}

#[tokio::main(flavor = "multi_thread")]
async fn main() {
    let args = parse_args();
    match args.mode.as_str() {
        "short" => short(&args).await,
        "bulk" => bulk(&args, 100, false).await,
        "saturated" => bulk(&args, 32, true).await,
        other => {
            eprintln!(
                "usage: sockopt_bench <short|bulk|saturated> [--tune|--no-tune] [--lowat N] [--style relay|wait]; got {other:?}"
            );
            std::process::exit(2);
        }
    }
}
