//! Benchmarks of the desktop data plane.
//!
//! [`socks_bench`] measures the full desktop path - SOCKS5 handshake, relay
//! and outbound - against a local echo backend, and reports Mbit/s, p95
//! round-trip of one relay chunk, CPU per Mbit and peak RSS.
//! [`run_xray_harness`] delegates the SvWin-vs-Xray comparison to the
//! repository harness, which starts one Xray REALITY server and alternates
//! transfers between the SvWin client and an Xray client on the same host.

use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::time::Instant;

use svwin_core::router::Router;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::socks5::{Socks5Options, bind, serve};

/// Size of one transfer chunk.
pub const CHUNK: usize = 64 * 1024;

/// Result of one measured run.
#[derive(Debug, Clone, PartialEq)]
pub struct BenchRun {
    /// Wall time of the transfer, in seconds.
    pub seconds: f64,
    /// Payload throughput in Mbit/s (one direction; the echo doubles bytes on
    /// the wire).
    pub mbit: f64,
    /// 95th percentile of one chunk round trip, in milliseconds.
    pub p95_ms: f64,
    /// Process CPU seconds per Mbit of payload.
    pub cpu_per_mbit: f64,
}

/// Report of the local SOCKS5 bench.
#[derive(Debug, Clone, PartialEq)]
pub struct BenchReport {
    /// Payload of one run, in bytes.
    pub payload: usize,
    /// Measured runs.
    pub runs: Vec<BenchRun>,
    /// Peak resident set size, in KiB.
    pub rss_kib: u64,
}

impl BenchReport {
    /// Markdown table for the terminal and the task report.
    pub fn to_markdown(&self) -> String {
        let mut text = String::from(
            "| run | Mbit/s | p95 chunk RTT (ms) | CPU s/Mbit |\n|---:|---:|---:|---:|\n",
        );
        for (index, run) in self.runs.iter().enumerate() {
            text.push_str(&format!(
                "| {} | {:.1} | {:.2} | {:.4} |\n",
                index + 1,
                run.mbit,
                run.p95_ms,
                run.cpu_per_mbit
            ));
        }
        text.push_str(&format!(
            "\npayload {} MiB per run, peak RSS {:.1} MiB\n",
            self.payload / (1024 * 1024),
            self.rss_kib as f64 / 1024.0
        ));
        text
    }
}

/// Runs `runs` transfers of `payload` bytes through a SOCKS5 server backed by
/// `router`, against a local echo backend.
///
/// # Errors
///
/// I/O errors of the local listener, the echo server or the relay.
pub async fn socks_bench(
    router: Arc<Router>,
    payload: usize,
    runs: usize,
    options: Socks5Options,
) -> io::Result<BenchReport> {
    let echo = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let echo_addr = echo.local_addr()?;
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = echo.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let _ = socket.set_nodelay(true);
                let mut buffer = vec![0u8; CHUNK];
                loop {
                    match socket.read(&mut buffer).await {
                        Ok(0) | Err(_) => return,
                        Ok(read) => {
                            if socket.write_all(&buffer[..read]).await.is_err() {
                                return;
                            }
                        }
                    }
                }
            });
        }
    });

    let options = Socks5Options {
        listen: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        ..options
    };
    let listener = bind(&options).await.map_err(io::Error::other)?;
    let proxy_addr = listener.local_addr()?;
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let server = tokio::spawn(async move {
        let _ = serve(listener, router, options, shutdown_rx).await;
    });

    let payload = payload.max(CHUNK);
    let mut measured = Vec::with_capacity(runs);
    for _ in 0..runs {
        let cpu_start = process_cpu_seconds();
        let started = Instant::now();
        let mut stream = socks_connect(proxy_addr, echo_addr).await?;
        let chunk = vec![0x5Au8; CHUNK];
        let mut echoed = vec![0u8; CHUNK];
        let mut remaining = payload;
        let mut latencies = Vec::with_capacity(payload.div_ceil(CHUNK));
        while remaining > 0 {
            let take = CHUNK.min(remaining);
            let chunk_started = Instant::now();
            stream.write_all(&chunk[..take]).await?;
            stream.read_exact(&mut echoed[..take]).await?;
            latencies.push(chunk_started.elapsed().as_secs_f64() * 1000.0);
            remaining -= take;
        }
        let seconds = started.elapsed().as_secs_f64();
        let cpu = process_cpu_seconds() - cpu_start;
        let mbit = (payload as f64 * 8.0) / seconds / 1_000_000.0;
        latencies.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        let p95 = latencies
            .get(((latencies.len().saturating_sub(1)) as f64 * 0.95).round() as usize)
            .copied()
            .unwrap_or(0.0);
        measured.push(BenchRun {
            seconds,
            mbit,
            p95_ms: p95,
            cpu_per_mbit: if mbit > 0.0 {
                cpu / (payload as f64 * 8.0 / 1_000_000.0)
            } else {
                0.0
            },
        });
    }

    let _ = shutdown_tx.send(true);
    let _ = server.await;
    Ok(BenchReport {
        payload,
        runs: measured,
        rss_kib: peak_rss_kib(),
    })
}

/// Opens a SOCKS5 CONNECT tunnel through `proxy` to `target`.
async fn socks_connect(proxy: SocketAddr, target: SocketAddr) -> io::Result<TcpStream> {
    let mut stream = TcpStream::connect(proxy).await?;
    stream.set_nodelay(true)?;
    stream.write_all(&[5, 1, 0]).await?;
    let mut method = [0u8; 2];
    stream.read_exact(&mut method).await?;
    if method != [5, 0] {
        return Err(io::Error::other("SOCKS5 method negotiation failed"));
    }
    let mut request = vec![5, 1, 0];
    match target {
        SocketAddr::V4(addr) => {
            request.push(1);
            request.extend_from_slice(&addr.ip().octets());
        }
        SocketAddr::V6(addr) => {
            request.push(4);
            request.extend_from_slice(&addr.ip().octets());
        }
    }
    request.extend_from_slice(&target.port().to_be_bytes());
    stream.write_all(&request).await?;
    let mut reply = [0u8; 10];
    stream.read_exact(&mut reply).await?;
    if reply[1] != 0 {
        return Err(io::Error::other(format!(
            "SOCKS5 CONNECT refused with code {}",
            reply[1]
        )));
    }
    Ok(stream)
}

/// `utime + stime` of this process, in seconds (Linux; 0 elsewhere).
pub fn process_cpu_seconds() -> f64 {
    #[cfg(target_os = "linux")]
    {
        let stat = std::fs::read_to_string("/proc/self/stat").unwrap_or_default();
        let Some(after) = stat.rsplit_once(')').map(|(_, rest)| rest) else {
            return 0.0;
        };
        let fields: Vec<&str> = after.split_whitespace().collect();
        let ticks = |index: usize| {
            fields
                .get(index)
                .and_then(|value| value.parse::<u64>().ok())
                .unwrap_or(0)
        };
        // After the comm field, fields[0] is state: utime is field 14 (index
        // 11), stime field 15 (index 12).
        let total = ticks(11) + ticks(12);
        let hz = clock_ticks();
        total as f64 / hz as f64
    }
    #[cfg(not(target_os = "linux"))]
    {
        0.0
    }
}

#[cfg(target_os = "linux")]
fn clock_ticks() -> u64 {
    static HZ: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *HZ.get_or_init(|| {
        std::process::Command::new("getconf")
            .arg("CLK_TCK")
            .output()
            .ok()
            .and_then(|out| String::from_utf8(out.stdout).ok())
            .and_then(|text| text.trim().parse().ok())
            .unwrap_or(100)
    })
}

/// Peak resident set size of this process, in KiB (Linux; 0 elsewhere).
pub fn peak_rss_kib() -> u64 {
    #[cfg(target_os = "linux")]
    {
        let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
        for line in status.lines() {
            if let Some(value) = line.strip_prefix("VmHWM:") {
                return value
                    .trim()
                    .trim_end_matches("kB")
                    .trim()
                    .parse()
                    .unwrap_or(0);
            }
        }
        0
    }
    #[cfg(not(target_os = "linux"))]
    {
        0
    }
}

/// Runs `scripts/bench/xray-vs-svwin.sh` from `repo`.
///
/// The harness prints its own report and writes `dist/bench-vs-xray-*/`.
///
/// # Errors
///
/// When the script is missing or exits unsuccessfully.
pub fn run_xray_harness(repo: &Path, sizes: &str, runs: usize) -> io::Result<()> {
    let script = repo.join("scripts/bench/xray-vs-svwin.sh");
    if !script.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "{} not found: pass --repo <svwin checkout>",
                script.display()
            ),
        ));
    }
    let status = Command::new("bash")
        .arg(&script)
        .env("BENCH_SIZES", sizes)
        .env("BENCH_RUNS", runs.to_string())
        .status()?;
    if !status.success() {
        return Err(io::Error::other(format!(
            "Xray harness exited with {status}"
        )));
    }
    Ok(())
}
