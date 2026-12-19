//! Host bench: SvWin vs Xray-core vs sing-box vs mihomo, all as
//! VLESS+REALITY+Vision clients against one Xray REALITY server on loopback.
//!
//! `scripts/bench/world-clients.sh` builds the release binaries and runs this
//! example. One process is the orchestrator: it starts the Xray server, its
//! TLS decoy and a TCP echo backend, keeps every proxy client alive behind a
//! local SOCKS5 front end and alternates measured transfers between them, so
//! host-load drift hits all variants equally.
//!
//! Environment (all optional):
//!   BENCH_SIZES     payload sizes in MiB, default `10 100 1000`
//!   BENCH_RUNS      measured runs per size/direction, default 3
//!   BENCH_VARIANTS  `svwin`, `svwin2`, `xray`, `xrayrust`, `singbox`, `mihomo`;
//!                   default `xray svwin`
//!   BENCH_DIRECTIONS `upload` and/or `download`; default both
//!   BENCH_CONNS     short connections per latency session, default 1000
//!   BENCH_OUT       directory for `results.md`, `results.csv` and logs
//!   BENCH_CHUNK     generator chunk in KiB, default 64
//!   BENCH_DEBUG     inherit client stderr/stdout instead of discarding it
//!   SVWIN_XRAY_BIN  Xray binary, default `/opt/happ/bin/core/xray`
//!   SVWIN_DESKTOP_BIN  SvWin client, default `target/release/svwin-desktop`
//!   SVWIN_DESKTOP_BIN2 second SvWin client (`svwin2`), for an A/B in one window
//!   SVWIN_SINGBOX_BIN  sing-box binary, default the pinned dist path
//!   SVWIN_MIHOMO_BIN   mihomo binary, default the pinned dist path

use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::runtime::Runtime;

const SNI: &str = "decoy.local";
const SHORT_ID_HEX: &str = "0123456789abcdef";
const UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind ephemeral port");
    listener.local_addr().expect("local addr").port()
}

async fn wait_port(port: u16, what: &str) {
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    for _ in 0..200 {
        if TcpStream::connect(addr).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("{what} did not start on port {port}");
}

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

/// `utime + stime` of `pid`, in clock ticks.
fn proc_cpu_ticks(pid: u32) -> u64 {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
    let Some(after) = stat.rsplit_once(')').map(|(_, rest)| rest) else {
        return 0;
    };
    let fields: Vec<&str> = after.split_whitespace().collect();
    // fields[0] is state (field 3); utime is field 14 -> index 11, stime 12.
    let utime = fields
        .get(11)
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    let stime = fields
        .get(12)
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    utime + stime
}

/// `(VmRSS, VmHWM)` of `pid`, in KiB.
fn proc_rss(pid: u32) -> (u64, u64) {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
    let mut rss = 0;
    let mut hwm = 0;
    for line in status.lines() {
        if let Some(value) = line.strip_prefix("VmRSS:") {
            rss = value
                .trim()
                .trim_end_matches("kB")
                .trim()
                .parse()
                .unwrap_or(0);
        } else if let Some(value) = line.strip_prefix("VmHWM:") {
            hwm = value
                .trim()
                .trim_end_matches("kB")
                .trim()
                .parse()
                .unwrap_or(0);
        }
    }
    (rss, hwm)
}

/// One thread's CPU snapshot from `/proc/<pid>/task/<tid>`: CPU ticks
/// (utime+stime), the CPU it last ran on, and its migration count.
#[derive(Clone, Copy)]
struct ThreadSnap {
    tid: u32,
    ticks: u64,
    last_cpu: u32,
    migrations: u64,
}

/// Per-thread snapshots of `pid`, for attributing a CPU mode to a thread.
fn proc_threads(pid: u32) -> Vec<ThreadSnap> {
    let mut threads = Vec::new();
    let Ok(entries) = std::fs::read_dir(format!("/proc/{pid}/task")) else {
        return threads;
    };
    for entry in entries.flatten() {
        let Ok(tid) = entry.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        let stat =
            std::fs::read_to_string(format!("/proc/{pid}/task/{tid}/stat")).unwrap_or_default();
        let Some(after) = stat.rsplit_once(')').map(|(_, rest)| rest) else {
            continue;
        };
        let fields: Vec<&str> = after.split_whitespace().collect();
        // fields[0] is state (field 3): utime field 14 -> index 11,
        // stime 15 -> 12, processor 39 -> 36.
        let utime = fields
            .get(11)
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0);
        let stime = fields
            .get(12)
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0);
        let last_cpu = fields
            .get(36)
            .and_then(|v| v.parse::<u32>().ok())
            .unwrap_or(0);
        let sched =
            std::fs::read_to_string(format!("/proc/{pid}/task/{tid}/sched")).unwrap_or_default();
        let migrations = sched
            .lines()
            .find_map(|line| line.strip_prefix("nr_migrations"))
            .and_then(|rest| rest.split(':').nth(1))
            .and_then(|value| value.trim().parse::<u64>().ok())
            .unwrap_or(0);
        threads.push(ThreadSnap {
            tid,
            ticks: utime + stime,
            last_cpu,
            migrations,
        });
    }
    threads
}

/// One line of per-thread attribution for a finished run (`BENCH_THREADS=1`):
/// every thread that consumed CPU, with its ticks, last CPU and migrations.
fn report_threads(
    label: &str,
    before: &[ThreadSnap],
    after: &[ThreadSnap],
    mbit: f64,
    us_per_mbit: f64,
) {
    let mut parts = Vec::new();
    let mut migrations = 0u64;
    for now in after {
        let then = before
            .iter()
            .find(|thread| thread.tid == now.tid)
            .copied()
            .unwrap_or(ThreadSnap {
                ticks: 0,
                migrations: 0,
                ..*now
            });
        let ticks = now.ticks.saturating_sub(then.ticks);
        let moved = now.migrations.saturating_sub(then.migrations);
        migrations += moved;
        if ticks > 0 {
            parts.push(format!(
                "{}:{}cpu{}m{}",
                now.tid, ticks, now.last_cpu, moved
            ));
        }
    }
    eprintln!(
        "THREADS {label}: {mbit:.0} Mbit/s {us_per_mbit:.1} us/Mbit mig={migrations} [{}]",
        parts.join(" ")
    );
}

/// TCP segments of `pid`'s sockets whose peer is `peer_port`, from `ss -tinp`.
///
/// Returns `(data_segs_out, data_segs_in)`: segments that carried payload,
/// i.e. the packet rate the proxy actually pushed through the tunnel. Only the
/// tunnel socket is counted; the local SOCKS socket of the client is filtered
/// out by its ephemeral peer port.
fn socket_segs(pid: u32, peer_port: u16) -> (u64, u64) {
    let output = Command::new("ss").arg("-tinp").output();
    let Ok(output) = output else {
        return (0, 0);
    };
    let text = String::from_utf8_lossy(&output.stdout);
    let needle = format!("pid={pid},");
    let mut out = 0u64;
    let mut inp = 0u64;
    let mut owned = false;
    for line in text.lines() {
        if line.chars().next().is_some_and(|c| !c.is_whitespace()) {
            let fields: Vec<&str> = line.split_whitespace().collect();
            // Only the live tunnel socket: sockets of earlier transfers still
            // linger in FIN_WAIT/TIME_WAIT with the same peer and pid, and
            // summing them makes the before/after delta underflow.
            let established = fields.first() == Some(&"ESTAB");
            let peer_is_tunnel = fields
                .get(4)
                .is_some_and(|peer| peer.ends_with(&format!(":{peer_port}")));
            owned = established
                && peer_is_tunnel
                && (line.contains(&needle) || line.contains(&format!("pid={pid})")));
            continue;
        }
        if !owned {
            continue;
        }
        for token in line.split_whitespace() {
            if let Some(value) = token.strip_prefix("data_segs_out:") {
                out += value.parse::<u64>().unwrap_or(0);
            } else if let Some(value) = token.strip_prefix("data_segs_in:") {
                inp += value.parse::<u64>().unwrap_or(0);
            }
        }
    }
    (out, inp)
}

/// Selected `ss -tinm` fields of `pid`'s tunnel socket to `peer_port`:
/// queue depth, segment size, window and retransmit counters. Empty when the
/// socket is gone or `ss` fails.
fn socket_detail(pid: u32, peer_port: u16) -> String {
    let Ok(output) = Command::new("ss").arg("-tinmp").output() else {
        return String::new();
    };
    let text = String::from_utf8_lossy(&output.stdout);
    let needle = format!("pid={pid},");
    let mut owned = false;
    for line in text.lines() {
        if line.chars().next().is_some_and(|c| !c.is_whitespace()) {
            let fields: Vec<&str> = line.split_whitespace().collect();
            owned = fields.first() == Some(&"ESTAB")
                && fields
                    .get(4)
                    .is_some_and(|peer| peer.ends_with(&format!(":{peer_port}")))
                && (line.contains(&needle) || line.contains(&format!("pid={pid})")));
            continue;
        }
        if !owned {
            continue;
        }
        let mut picked = Vec::new();
        for token in line.split_whitespace() {
            let keep = [
                "notsent:",
                "mss:",
                "cwnd:",
                "snd_wnd:",
                "rwnd_limited:",
                "retrans:",
                "busy:",
                "app_limited",
                "pacing_rate",
                "delivery_rate",
                "unacked:",
                "lost:",
                "sacked:",
                "skmem:",
            ]
            .iter()
            .any(|prefix| token.starts_with(prefix));
            if keep {
                picked.push(token);
            }
        }
        return picked.join(" ");
    }
    String::new()
}

/// Aggregates of the tunnel socket sampled while a transfer runs.
///
/// The per-run end-of-transfer `ss` snapshot says nothing about what the
/// queue did during the run; this samples it every [`SAMPLE_INTERVAL`] from a
/// side thread and keeps the few counters that separate the CPU modes:
/// queue depth (`notsent`, `skmem w`), window/cwnd, retransmits and segments.
#[derive(Default)]
struct SocketSamples {
    samples: usize,
    notsent_sum: u64,
    notsent_max: u64,
    skmem_w_max: u64,
    snd_wnd_min: u64,
    snd_wnd_max: u64,
    cwnd_sum: u64,
    rwnd_limited_max: u64,
    retrans: u64,
    lost: u64,
    bytes_retrans: u64,
    data_segs_out: u64,
}

/// Interval of the mid-transfer socket sampling (bench diagnostics only).
const SAMPLE_INTERVAL: Duration = Duration::from_millis(25);

/// Parses the `ss -tinm` info line of the tunnel socket into the counters of
/// [`SocketSamples`]; `None` when the line has no tunnel socket fields yet.
fn absorb_socket_line(line: &str, samples: &mut SocketSamples) {
    let mut seen = false;
    for token in line.split_whitespace() {
        if let Some(value) = token.strip_prefix("notsent:") {
            if let Ok(value) = value.parse::<u64>() {
                samples.notsent_sum += value;
                samples.notsent_max = samples.notsent_max.max(value);
                seen = true;
            }
        } else if let Some(value) = token.strip_prefix("snd_wnd:") {
            if let Ok(value) = value.parse::<u64>() {
                samples.snd_wnd_min = if samples.snd_wnd_min == 0 {
                    value
                } else {
                    samples.snd_wnd_min.min(value)
                };
                samples.snd_wnd_max = samples.snd_wnd_max.max(value);
            }
        } else if let Some(value) = token.strip_prefix("cwnd:") {
            if let Ok(value) = value.parse::<u64>() {
                samples.cwnd_sum += value;
            }
        } else if let Some(value) = token.strip_prefix("rwnd_limited:") {
            if let Some(ms) = value.split("ms").next().and_then(|v| v.parse::<u64>().ok()) {
                samples.rwnd_limited_max = samples.rwnd_limited_max.max(ms);
            }
        } else if let Some(value) = token.strip_prefix("retrans:") {
            if let Some(total) = value.split('/').nth(1).and_then(|v| v.parse::<u64>().ok()) {
                samples.retrans = samples.retrans.max(total);
            }
        } else if let Some(value) = token.strip_prefix("lost:") {
            if let Ok(value) = value.parse::<u64>() {
                samples.lost = samples.lost.max(value);
            }
        } else if let Some(value) = token.strip_prefix("bytes_retrans:") {
            if let Ok(value) = value.parse::<u64>() {
                samples.bytes_retrans = samples.bytes_retrans.max(value);
            }
        } else if let Some(value) = token.strip_prefix("data_segs_out:") {
            if let Ok(value) = value.parse::<u64>() {
                samples.data_segs_out = samples.data_segs_out.max(value);
            }
        } else if let Some(value) = token.strip_prefix("skmem:(") {
            for field in value.trim_end_matches(')').split(',') {
                if let Some(w) = field.strip_prefix('w')
                    && let Ok(w) = w.parse::<u64>()
                {
                    samples.skmem_w_max = samples.skmem_w_max.max(w);
                }
            }
        }
    }
    if seen {
        samples.samples += 1;
    }
}

/// Samples the tunnel socket of `pid` to `peer_port` every [`SAMPLE_INTERVAL`]
/// until `stop` is set. Run on a side thread; `ss` costs a few ms and the
/// transfer window is a second, so the perturbation stays a fraction of a
/// percent of one core on the orchestrator CPUs.
fn sample_socket_until(
    pid: u32,
    peer_port: u16,
    stop: &std::sync::atomic::AtomicBool,
) -> SocketSamples {
    use std::sync::atomic::Ordering;
    let mut samples = SocketSamples::default();
    while !stop.load(Ordering::Relaxed) {
        let Ok(output) = Command::new("ss").arg("-tinmp").output() else {
            break;
        };
        let text = String::from_utf8_lossy(&output.stdout);
        let needle = format!("pid={pid},");
        let mut owned = false;
        for line in text.lines() {
            if line.chars().next().is_some_and(|c| !c.is_whitespace()) {
                let fields: Vec<&str> = line.split_whitespace().collect();
                owned = fields.first() == Some(&"ESTAB")
                    && fields
                        .get(4)
                        .is_some_and(|peer| peer.ends_with(&format!(":{peer_port}")))
                    && (line.contains(&needle) || line.contains(&format!("pid={pid})")));
                continue;
            }
            if owned {
                absorb_socket_line(line, &mut samples);
                break;
            }
        }
        std::thread::sleep(SAMPLE_INTERVAL);
    }
    samples
}

fn loadavg() -> String {
    std::fs::read_to_string("/proc/loadavg")
        .unwrap_or_default()
        .split_whitespace()
        .take(3)
        .collect::<Vec<_>>()
        .join(" ")
}

fn stats(values: &[f64]) -> (f64, f64, f64) {
    let mut sorted = values.to_vec();
    sorted.sort_by(|a, b| a.partial_cmp(b).expect("finite"));
    let median = sorted[sorted.len() / 2];
    (median, sorted[0], sorted[sorted.len() - 1])
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return f64::NAN;
    }
    let rank = ((sorted.len() - 1) as f64 * p).round() as usize;
    sorted[rank]
}

// ---------------------------------------------------------------------------
// SOCKS5 front end
// ---------------------------------------------------------------------------

/// Opens one CONNECT tunnel through the local SOCKS5 listener to `target`.
async fn socks_connect(proxy_port: u16, target: SocketAddr) -> io::Result<TcpStream> {
    let mut socket = TcpStream::connect((Ipv4Addr::LOCALHOST, proxy_port)).await?;
    socket.set_nodelay(true)?;
    socks_handshake(&mut socket, target).await?;
    Ok(socket)
}

/// SOCKS5 greeting, CONNECT request and reply on an open TCP socket.
async fn socks_handshake(socket: &mut TcpStream, target: SocketAddr) -> io::Result<()> {
    socket.write_all(&[0x05, 0x01, 0x00]).await?;
    let mut greeting = [0u8; 2];
    socket.read_exact(&mut greeting).await?;
    if greeting != [0x05, 0x00] {
        return Err(io::Error::other(format!(
            "SOCKS5 greeting rejected: {greeting:?}"
        )));
    }
    match target {
        SocketAddr::V4(address) => {
            let mut request = vec![0x05, 0x01, 0x00, 0x01];
            request.extend_from_slice(&address.ip().octets());
            request.extend_from_slice(&address.port().to_be_bytes());
            socket.write_all(&request).await?;
        }
        SocketAddr::V6(address) => {
            let mut request = vec![0x05, 0x01, 0x00, 0x04];
            request.extend_from_slice(&address.ip().octets());
            request.extend_from_slice(&address.port().to_be_bytes());
            socket.write_all(&request).await?;
        }
    }
    let mut head = [0u8; 4];
    socket.read_exact(&mut head).await?;
    if head[0] != 0x05 || head[1] != 0x00 {
        return Err(io::Error::other(format!("SOCKS5 connect failed: {head:?}")));
    }
    let address_len = match head[3] {
        0x01 => 4,
        0x04 => 16,
        0x03 => {
            let mut len = [0u8; 1];
            socket.read_exact(&mut len).await?;
            usize::from(len[0])
        }
        other => return Err(io::Error::other(format!("SOCKS5 reply ATYP {other}"))),
    };
    let mut rest = vec![0u8; address_len + 2];
    socket.read_exact(&mut rest).await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Echo backend (runs in the orchestrator process)
// ---------------------------------------------------------------------------

/// Command loop on one connection:
/// - `U`: 8-byte length, receive and discard, answer with the length;
/// - `D`: 8-byte length, send that many bytes;
/// - `P`: 8-byte length + payload, echoed back (also used to absorb the
///   tunnel handshake before a measured transfer);
/// - `Q`: close.
async fn serve_echo(mut socket: TcpStream) -> io::Result<()> {
    socket.set_nodelay(true)?;
    loop {
        let mut command = [0u8; 1];
        if socket.read_exact(&mut command).await.is_err() {
            return Ok(());
        }
        match command[0] {
            b'U' => {
                let mut length = [0u8; 8];
                socket.read_exact(&mut length).await?;
                let mut remaining = u64::from_be_bytes(length);
                let mut buffer = vec![0u8; 64 * 1024];
                while remaining > 0 {
                    let take = buffer.len().min(remaining as usize);
                    let read = socket.read(&mut buffer[..take]).await?;
                    if read == 0 {
                        return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
                    }
                    remaining -= read as u64;
                }
                socket.write_all(&length).await?;
            }
            b'D' => {
                let mut length = [0u8; 8];
                socket.read_exact(&mut length).await?;
                let mut remaining = u64::from_be_bytes(length);
                let chunk = vec![0x5Au8; 64 * 1024];
                while remaining > 0 {
                    let take = chunk.len().min(remaining as usize);
                    socket.write_all(&chunk[..take]).await?;
                    remaining -= take as u64;
                }
            }
            b'P' => {
                let mut length = [0u8; 8];
                socket.read_exact(&mut length).await?;
                let mut payload = vec![0u8; u64::from_be_bytes(length) as usize];
                socket.read_exact(&mut payload).await?;
                socket.write_all(&payload).await?;
            }
            b'Q' => return Ok(()),
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("unknown echo command {other}"),
                ));
            }
        }
    }
}

fn spawn_echo() -> u16 {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        // The echo backend shares the orchestrator's cores, never the proxy's:
        // pin this thread before its runtime threads exist so they inherit the
        // narrowed mask (widening later would need CAP_SYS_NICE).
        if std::thread::available_parallelism().map_or(0, |n| n.get()) >= 8 {
            let _ = set_affinity(0, ORCHESTRATOR_CPUS);
        }
        let runtime = Runtime::new().expect("echo runtime");
        runtime.block_on(async move {
            let listener = TcpListener::bind(("127.0.0.1", 0))
                .await
                .expect("bind echo");
            tx.send(listener.local_addr().expect("echo addr").port())
                .expect("send echo port");
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let _ = serve_echo(socket).await;
                });
            }
        });
    });
    rx.recv().expect("echo port")
}

// ---------------------------------------------------------------------------
// Variants and client binaries
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Variant {
    Svwin,
    Svwin2,
    /// The same SvWin client with `SVWIN_DATAPLANE_V2=1`: data plane v2.
    SvwinDp2,
    Xray,
    XrayRust,
    SingBox,
    Mihomo,
}

impl Variant {
    fn name(self) -> &'static str {
        match self {
            Variant::Svwin => "SvWin",
            Variant::Svwin2 => "SvWin2",
            Variant::SvwinDp2 => "SvWin-dp2",
            Variant::Xray => "Xray",
            Variant::XrayRust => "xray-rust",
            Variant::SingBox => "sing-box",
            Variant::Mihomo => "mihomo",
        }
    }

    fn parse(name: &str) -> Self {
        match name {
            "svwin" => Variant::Svwin,
            "svwin2" => Variant::Svwin2,
            "svwin-dp2" => Variant::SvwinDp2,
            "xray" => Variant::Xray,
            "xrayrust" | "xray-rust" => Variant::XrayRust,
            "singbox" => Variant::SingBox,
            "mihomo" => Variant::Mihomo,
            other => panic!("unknown variant {other}"),
        }
    }
}

struct Bins {
    xray: PathBuf,
    xray_rust: PathBuf,
    desktop: PathBuf,
    desktop2: PathBuf,
    singbox: PathBuf,
    mihomo: PathBuf,
}

impl Bins {
    fn from_env() -> Self {
        Bins {
            xray: env_path("SVWIN_XRAY_BIN", "/opt/happ/bin/core/xray"),
            xray_rust: env_path(
                "SVWIN_XRAY_RUST_BIN",
                "dist/upstream/xray-rust/target/release/xray-rust",
            ),
            desktop: env_path("SVWIN_DESKTOP_BIN", "target/release/svwin-desktop"),
            desktop2: env_path("SVWIN_DESKTOP_BIN2", "target/release/svwin-desktop"),
            singbox: env_path(
                "SVWIN_SINGBOX_BIN",
                "dist/world-bench/bin/sing-box-1.14.9-linux-amd64/sing-box",
            ),
            mihomo: env_path(
                "SVWIN_MIHOMO_BIN",
                "dist/world-bench/bin/mihomo-linux-amd64-v1.19.35",
            ),
        }
    }

    fn path(&self, variant: Variant) -> &Path {
        match variant {
            Variant::Svwin => &self.desktop,
            Variant::Svwin2 => &self.desktop2,
            Variant::SvwinDp2 => &self.desktop,
            Variant::Xray => &self.xray,
            Variant::XrayRust => &self.xray_rust,
            Variant::SingBox => &self.singbox,
            Variant::Mihomo => &self.mihomo,
        }
    }

    fn version(&self, variant: Variant) -> String {
        let (path, args): (&Path, &[&str]) = match variant {
            Variant::Svwin | Variant::SvwinDp2 => (&self.desktop, &["--version"]),
            Variant::Svwin2 => (&self.desktop2, &["--version"]),
            Variant::Xray => (&self.xray, &["version"]),
            Variant::XrayRust => (&self.xray_rust, &[]),
            Variant::SingBox => (&self.singbox, &["version"]),
            Variant::Mihomo => (&self.mihomo, &["-v"]),
        };
        program_version(path, args)
    }
}

fn env_path(name: &str, default: &str) -> PathBuf {
    std::env::var_os(name)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(default))
}

fn program_version(program: &Path, args: &[&str]) -> String {
    match Command::new(program).args(args).output() {
        Ok(out) => String::from_utf8_lossy(&out.stdout)
            .lines()
            .next()
            .unwrap_or("unknown")
            .trim()
            .to_string(),
        Err(_) => format!("missing ({})", program.display()),
    }
}

// ---------------------------------------------------------------------------
// Lab: Xray server, decoy, all proxy clients
// ---------------------------------------------------------------------------

struct Lab {
    dir: PathBuf,
    reality_port: u16,
    echo_port: u16,
    public_key: String,
    proxy_cpus: String,
    children: Vec<Child>,
}

fn field<'a>(text: &'a str, prefix: &str) -> &'a str {
    text.lines()
        .find_map(|line| line.strip_prefix(prefix))
        .map(str::trim)
        .unwrap_or_else(|| panic!("xray x25519 output has no {prefix:?} line"))
}

fn write_private(path: PathBuf, contents: impl AsRef<[u8]>) {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::write(&path, contents).expect("write private file");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
        .expect("restrict private file");
}

/// `taskset -c <cpus> <program> <args…>`, or the bare program when `cpus` is
/// empty. Returns the `Command` so callers add stdio and spawn.
fn pinned(cpus: &str, program: impl AsRef<std::ffi::OsStr>) -> Command {
    if cpus.is_empty() {
        Command::new(program)
    } else {
        let mut command = Command::new("taskset");
        command.arg("-c").arg(cpus).arg(program);
        command
    }
}

/// CPUs of the orchestrator process (payload generator and echo backend).
///
/// The proxy clients, the Xray server and the decoy get their own sets; these
/// are the two physical cores of 0-5 whose SMT siblings the proxy does not
/// use (proxy 2-5, server 8-9, decoy 10).
const ORCHESTRATOR_CPUS: &[usize] = &[0, 1, 6, 7];

/// Narrows the affinity of `pid` (`0` = the calling thread) to `cpus`.
///
/// Only ever *narrows*: without `CAP_SYS_NICE` a process cannot widen its own
/// mask, so the orchestrator is pinned only after its children were spawned
/// from an unrestricted parent. Returns whether the kernel accepted it.
fn set_affinity(pid: libc::pid_t, cpus: &[usize]) -> bool {
    // SAFETY: `cpu_set_t` is plain data and CPU_ZERO/CPU_SET stay inside it.
    unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        libc::CPU_ZERO(&mut set);
        for cpu in cpus {
            libc::CPU_SET(*cpu, &mut set);
        }
        libc::sched_setaffinity(pid, std::mem::size_of::<libc::cpu_set_t>(), &set) == 0
    }
}

/// Narrows every thread of this process (the orchestrator pin).
///
/// `taskset -pc` only pins the main thread; the tokio workers already exist
/// and would keep the full mask, so one by one is the honest way.
fn pin_self_threads(cpus: &[usize]) {
    let Ok(entries) = std::fs::read_dir("/proc/self/task") else {
        return;
    };
    for entry in entries.flatten() {
        if let Ok(tid) = entry.file_name().to_string_lossy().parse::<libc::pid_t>() {
            set_affinity(tid, cpus);
        }
    }
}

/// `Cpus_allowed_list` of `pid` from `/proc`, for verifying a pin took effect.
fn affinity_list(pid: u32) -> String {
    std::fs::read_to_string(format!("/proc/{pid}/status"))
        .unwrap_or_default()
        .lines()
        .find_map(|line| line.strip_prefix("Cpus_allowed_list:"))
        .map(|value| value.trim().to_string())
        .unwrap_or_default()
}

/// Expands a kernel CPU list (`2-5`, `0-1,6-7`) into sorted CPU numbers, so a
/// requested `taskset` mask can be compared with what the child really got.
fn parse_cpu_list(text: &str) -> Vec<usize> {
    let mut cpus = Vec::new();
    for part in text.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        match part.split_once('-') {
            Some((low, high)) => {
                if let (Ok(low), Ok(high)) = (low.parse::<usize>(), high.parse::<usize>()) {
                    cpus.extend(low..=high);
                }
            }
            None => {
                if let Ok(cpu) = part.parse::<usize>() {
                    cpus.push(cpu);
                }
            }
        }
    }
    cpus.sort_unstable();
    cpus
}

/// Client stderr is discarded unless BENCH_DEBUG is set: then it is inherited
/// so a rejected config or a failed handshake is visible on the terminal.
fn client_stdio() -> Stdio {
    if std::env::var_os("BENCH_DEBUG").is_some() {
        Stdio::inherit()
    } else {
        Stdio::null()
    }
}

impl Lab {
    async fn start(xray: &Path) -> Self {
        let dir = std::env::temp_dir().join(format!("svwin-world-bench-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("lab dir");

        let cpus = std::thread::available_parallelism().map_or(0, |n| n.get()) >= 8;
        let (server_cpus, decoy_cpus, proxy_cpus) = if cpus {
            ("8-9", "10", "2-5")
        } else {
            ("", "", "")
        };
        let proxy_cpus =
            std::env::var("BENCH_PROXY_CPUS").unwrap_or_else(|_| proxy_cpus.to_string());

        let output = Command::new(xray)
            .arg("x25519")
            .output()
            .expect("xray x25519");
        let text = String::from_utf8_lossy(&output.stdout).to_string();
        let private_key = field(&text, "PrivateKey:").to_string();
        let public_key = field(&text, "Password (PublicKey):").to_string();

        // Decoy TLS certificate (REALITY target for unauthenticated clients).
        let ca_key = rcgen::KeyPair::generate().expect("CA key");
        let mut ca_params = rcgen::CertificateParams::new(Vec::new()).expect("CA params");
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "SvWin Bench CA");
        ca_params.self_signed(&ca_key).expect("CA cert");
        let issuer = rcgen::Issuer::new(ca_params, ca_key);
        let leaf_key = rcgen::KeyPair::generate().expect("leaf key");
        let mut leaf_params =
            rcgen::CertificateParams::new(vec![SNI.to_string()]).expect("leaf params");
        leaf_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, SNI);
        leaf_params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        let leaf_cert = leaf_params
            .signed_by(&leaf_key, &issuer)
            .expect("leaf cert");
        std::fs::write(dir.join("decoy.crt"), leaf_cert.pem()).expect("write decoy cert");
        write_private(dir.join("decoy.key"), leaf_key.serialize_pem());

        let echo_port = spawn_echo();
        let reality_port = free_port();
        let decoy_port = free_port();

        let decoy_config = json!({
            "log": {"loglevel": "warning"},
            "inbounds": [{
                "listen": "127.0.0.1", "port": decoy_port, "protocol": "socks",
                "settings": {"auth": "noauth", "udp": false},
                "streamSettings": {
                    "network": "raw", "security": "tls",
                    "tlsSettings": {
                        "alpn": ["h2", "http/1.1"],
                        "certificates": [{
                            "certificateFile": dir.join("decoy.crt"),
                            "keyFile": dir.join("decoy.key"),
                        }],
                    },
                },
            }],
            "outbounds": [{
                "protocol": "freedom",
                "settings": {"finalRules": [{"action": "allow", "ip": ["0.0.0.0/0", "::/0"]}]},
            }],
        });
        write_private(
            dir.join("decoy.json"),
            serde_json::to_vec_pretty(&decoy_config).expect("decoy json"),
        );

        let server_config = json!({
            "log": {"loglevel": "warning", "error": dir.join("server.log"), "access": "none"},
            "inbounds": [{
                "listen": "127.0.0.1", "port": reality_port, "protocol": "vless",
                "settings": {
                    "clients": [{"id": UUID, "flow": "xtls-rprx-vision"}],
                    "decryption": "none",
                },
                "streamSettings": {
                    "network": "raw", "security": "reality",
                    "realitySettings": {
                        "show": true,
                        "target": format!("127.0.0.1:{decoy_port}"),
                        "xver": 0,
                        "serverNames": [SNI],
                        "privateKey": private_key,
                        "shortIds": [SHORT_ID_HEX],
                        "maxTimeDiff": 60_000_000_000u64,
                    },
                },
            }],
            "outbounds": [{
                "protocol": "freedom",
                "settings": {"finalRules": [{"action": "allow", "ip": ["0.0.0.0/0", "::/0"]}]},
            }],
        });
        write_private(
            dir.join("server.json"),
            serde_json::to_vec_pretty(&server_config).expect("server json"),
        );

        let decoy = pinned(decoy_cpus, xray)
            .env("GODEBUG", "tlsmlkem=0")
            .arg("run")
            .arg("-c")
            .arg(dir.join("decoy.json"))
            .stdout(Stdio::null())
            .stderr(client_stdio())
            .spawn()
            .expect("spawn decoy");
        let server = pinned(server_cpus, xray)
            .arg("run")
            .arg("-c")
            .arg(dir.join("server.json"))
            .stdout(Stdio::null())
            .stderr(client_stdio())
            .spawn()
            .expect("spawn server");

        wait_port(reality_port, "Xray REALITY server").await;
        wait_port(decoy_port, "Xray decoy").await;

        Lab {
            dir,
            reality_port,
            echo_port,
            public_key,
            proxy_cpus,
            children: vec![decoy, server],
        }
    }

    /// Spawns one client behind a local SOCKS5 listener and returns it.
    fn client(&mut self, variant: Variant, bins: &Bins) -> Proxy {
        let port = free_port();
        let bin = bins.path(variant);
        let mut command = pinned(&self.proxy_cpus, bin);
        match variant {
            // xray-rust reads the same Xray JSON, so both engines get a
            // byte-identical client config; only the launch arguments differ.
            Variant::Xray | Variant::XrayRust => {
                let config = json!({
                    "log": {"loglevel": "warning"},
                    "inbounds": [{
                        "listen": "127.0.0.1", "port": port, "protocol": "socks",
                        "settings": {"auth": "noauth", "udp": false},
                    }],
                    "outbounds": [{
                        "protocol": "vless",
                        "settings": {"vnext": [{
                            "address": "127.0.0.1", "port": self.reality_port,
                            "users": [{"id": UUID, "encryption": "none", "flow": "xtls-rprx-vision"}],
                        }]},
                        "streamSettings": {
                            "network": "tcp", "security": "reality",
                            "realitySettings": {
                                "serverName": SNI, "fingerprint": "chrome",
                                "publicKey": self.public_key, "shortId": SHORT_ID_HEX,
                                "spiderX": "/",
                            },
                        },
                    }],
                });
                let path = self
                    .dir
                    .join(format!("{}-client-{port}.json", variant.name()));
                write_private(
                    path.clone(),
                    serde_json::to_vec_pretty(&config).expect("client json"),
                );
                match variant {
                    Variant::Xray => command.arg("run").arg("-c").arg(path),
                    Variant::XrayRust => command.arg("run").arg("-config").arg(path),
                    _ => unreachable!(),
                };
            }
            Variant::Svwin | Variant::Svwin2 | Variant::SvwinDp2 => {
                if variant == Variant::SvwinDp2 {
                    command.env("SVWIN_DATAPLANE_V2", "1");
                }
                let url = format!(
                    "vless://{UUID}@127.0.0.1:{}?encryption=none&flow=xtls-rprx-vision\
                     &security=reality&sni={SNI}&fp=chrome&pbk={}&sid={SHORT_ID_HEX}&type=tcp#bench",
                    self.reality_port, self.public_key
                );
                command
                    .arg("--log-level")
                    .arg("warn")
                    .arg("run")
                    .arg("--config")
                    .arg(url)
                    .arg("--socks")
                    .arg(format!("127.0.0.1:{port}"))
                    .arg("--no-health");
            }
            Variant::SingBox => {
                let config = json!({
                    "log": {"level": "warn"},
                    "inbounds": [{
                        "type": "socks", "listen": "127.0.0.1", "listen_port": port,
                    }],
                    "outbounds": [{
                        "type": "vless",
                        "server": "127.0.0.1", "server_port": self.reality_port,
                        "uuid": UUID, "flow": "xtls-rprx-vision",
                        "tls": {
                            "enabled": true, "server_name": SNI,
                            "utls": {"enabled": true, "fingerprint": "chrome"},
                            "reality": {
                                "enabled": true,
                                "public_key": self.public_key,
                                "short_id": SHORT_ID_HEX,
                            },
                        },
                    }],
                });
                let path = self.dir.join(format!("singbox-{port}.json"));
                write_private(
                    path.clone(),
                    serde_json::to_vec_pretty(&config).expect("sing-box json"),
                );
                command.arg("run").arg("-c").arg(path);
            }
            Variant::Mihomo => {
                let config = format!(
                    "log-level: warning\n\
                     bind-address: 127.0.0.1\n\
                     socks-port: {port}\n\
                     mode: rule\n\
                     proxies:\n\
                     \x20 - name: bench\n\
                     \x20   type: vless\n\
                     \x20   server: 127.0.0.1\n\
                     \x20   port: {}\n\
                     \x20   uuid: {UUID}\n\
                     \x20   udp: false\n\
                     \x20   tls: true\n\
                     \x20   skip-cert-verify: true\n\
                     \x20   flow: xtls-rprx-vision\n\
                     \x20   servername: {SNI}\n\
                     \x20   client-fingerprint: chrome\n\
                     \x20   reality-opts:\n\
                     \x20     public-key: {}\n\
                     \x20     short-id: {SHORT_ID_HEX}\n\
                     \x20     support-x25519mlkem768: true\n\
                     rules:\n\
                     \x20 - MATCH,bench\n",
                    self.reality_port, self.public_key
                );
                let path = self.dir.join(format!("mihomo-{port}.yaml"));
                write_private(path.clone(), config);
                command
                    .arg("-f")
                    .arg(path)
                    .arg("-d")
                    .arg(self.dir.join(format!("mihomo-data-{port}")));
            }
        }
        let child = command
            .stdout(client_stdio())
            .stderr(client_stdio())
            .spawn()
            .unwrap_or_else(|err| panic!("spawn {}: {err}", variant.name()));
        Proxy { child, port }
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        for child in &mut self.children {
            let _ = child.kill();
            let _ = child.wait();
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

struct Proxy {
    child: Child,
    port: u16,
}

impl Proxy {
    fn pid(&self) -> u32 {
        self.child.id()
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

// ---------------------------------------------------------------------------
// Measurements
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum Direction {
    Upload,
    Download,
}

impl Direction {
    fn name(self) -> &'static str {
        match self {
            Direction::Upload => "upload",
            Direction::Download => "download",
        }
    }

    fn parse(name: &str) -> Self {
        match name {
            "upload" | "up" => Direction::Upload,
            "download" | "down" => Direction::Download,
            other => panic!("unknown direction {other}"),
        }
    }
}

#[derive(Clone, Copy)]
struct Sample {
    mbit: f64,
    cpu_pct: f64,
    us_per_mbit: f64,
    pps: f64,
    rss_kb: u64,
    rss_peak_kb: u64,
}

#[derive(Clone, Copy)]
struct ShortConnection {
    /// TCP connect + SOCKS handshake + tunnel establishment + echo.
    total_us: f64,
    /// `total_us` minus the steady-state echo RTT on the same socket.
    setup_us: f64,
    /// TCP connect to the local SOCKS listener.
    connect_us: f64,
    /// SOCKS5 greeting, CONNECT request and reply.
    socks_us: f64,
    /// CONNECT request sent to the first echo byte: tunnel handshake + echo.
    tunnel_us: f64,
}

/// One round trip through the tunnel: opens the proxy connection (SOCKS,
/// REALITY handshake included) and pings once, so the measured transfer below
/// does not pay for the handshake.
async fn open_tunnel(port: u16, target_port: u16) -> io::Result<TcpStream> {
    let mut socket =
        socks_connect(port, SocketAddr::from((Ipv4Addr::LOCALHOST, target_port))).await?;
    socket.write_all(b"P").await?;
    socket.write_all(&8u64.to_be_bytes()).await?;
    socket.write_all(&[0u8; 8]).await?;
    let mut echo = [0u8; 8];
    socket.read_exact(&mut echo).await?;
    Ok(socket)
}

async fn transfer(
    socket: &mut TcpStream,
    direction: Direction,
    bytes: usize,
    chunk: usize,
) -> io::Result<()> {
    match direction {
        Direction::Upload => {
            socket.write_all(b"U").await?;
            socket.write_all(&(bytes as u64).to_be_bytes()).await?;
            let payload = vec![0xA5u8; chunk];
            let mut sent = 0;
            while sent < bytes {
                let take = chunk.min(bytes - sent);
                socket.write_all(&payload[..take]).await?;
                sent += take;
            }
            let mut ack = [0u8; 8];
            socket.read_exact(&mut ack).await?;
        }
        Direction::Download => {
            let command_sent = Instant::now();
            socket.write_all(b"D").await?;
            socket.write_all(&(bytes as u64).to_be_bytes()).await?;
            let debug = std::env::var_os("BENCH_DEBUG").is_some();
            let mut first = true;
            let mut last = Instant::now();
            let mut buffer = vec![0u8; chunk];
            let mut received = 0;
            while received < bytes {
                let take = chunk.min(bytes - received);
                let read = socket.read(&mut buffer[..take]).await?;
                if debug {
                    let now = Instant::now();
                    if first {
                        eprintln!(
                            "debug: first byte after {:.1} ms",
                            command_sent.elapsed().as_secs_f64() * 1e3
                        );
                        first = false;
                    } else if now - last > Duration::from_millis(5) {
                        eprintln!(
                            "debug: read gap {:.1} ms after {} bytes",
                            (now - last).as_secs_f64() * 1e3,
                            received
                        );
                    }
                    last = now;
                }
                if read == 0 {
                    return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
                }
                if buffer[..read].iter().any(|byte| *byte != 0x5A) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "download payload corrupted",
                    ));
                }
                received += read;
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn measure_transfer(
    pid: u32,
    port: u16,
    target_port: u16,
    server_port: u16,
    direction: Direction,
    bytes: usize,
    chunk: usize,
) -> io::Result<Sample> {
    let mut socket = open_tunnel(port, target_port).await?;
    let (rss_kb, _) = proc_rss(pid);
    let cpu_before = proc_cpu_ticks(pid);
    let threads_before = proc_threads(pid);
    let segs_before = socket_segs(pid, server_port);
    let diagnostic = std::env::var_os("BENCH_THREADS").is_some();
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let sampler = diagnostic.then(|| {
        let stop = std::sync::Arc::clone(&stop);
        std::thread::spawn(move || sample_socket_until(pid, server_port, &stop))
    });
    let started = Instant::now();
    transfer(&mut socket, direction, bytes, chunk).await?;
    let elapsed = started.elapsed();
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let samples = sampler.and_then(|handle| handle.join().ok());
    let cpu_after = proc_cpu_ticks(pid);
    let threads_after = proc_threads(pid);
    let (segs_out, segs_in) = socket_segs(pid, server_port);
    let detail = if std::env::var_os("BENCH_THREADS").is_some() {
        socket_detail(pid, server_port)
    } else {
        String::new()
    };
    let (_, rss_peak_kb) = proc_rss(pid);
    drop(socket);

    let seconds = elapsed.as_secs_f64();
    let mbit = (bytes as f64 * 8.0) / seconds / 1e6;
    let cpu_seconds = (cpu_after - cpu_before) as f64 / clock_ticks() as f64;
    let cpu_pct = cpu_seconds / seconds * 100.0;
    // CPU time per payload Mbit: seconds of CPU per (Mbit/s) is µs/Mbit.
    let us_per_mbit = cpu_pct * 1e4 / mbit;
    if std::env::var_os("BENCH_THREADS").is_some() {
        report_threads(
            &format!("pid={pid} {} {}MiB", direction.name(), bytes >> 20),
            &threads_before,
            &threads_after,
            mbit,
            us_per_mbit,
        );
        eprintln!("SOCKET pid={pid}: {detail}");
        if let Some(samples) = &samples {
            let n = samples.samples.max(1) as u64;
            eprintln!(
                "QUEUE pid={pid}: samples={} notsent avg={} max={} skmem_w_max={} snd_wnd={}..{} cwnd avg={} rwnd_limited_max={}ms retrans={} lost={} bytes_retrans={} data_segs_out={}",
                samples.samples,
                samples.notsent_sum / n,
                samples.notsent_max,
                samples.skmem_w_max,
                samples.snd_wnd_min,
                samples.snd_wnd_max,
                samples.cwnd_sum / n,
                samples.rwnd_limited_max,
                samples.retrans,
                samples.lost,
                samples.bytes_retrans,
                samples.data_segs_out,
            );
        }
    }
    let segs = match direction {
        Direction::Upload => segs_out - segs_before.0,
        Direction::Download => segs_in - segs_before.1,
    };
    Ok(Sample {
        mbit,
        cpu_pct,
        us_per_mbit,
        pps: segs as f64 / seconds,
        rss_kb,
        rss_peak_kb,
    })
}

/// `streams` concurrent transfers on one proxy: aggregate throughput and the
/// process CPU over the whole window (CPU is process-wide, so the streams'
/// cost sums naturally). `pps` is not attributable per socket here and stays
/// 0; per-socket data-segment counters need a live socket each.
#[allow(clippy::too_many_arguments)]
async fn measure_parallel(
    pid: u32,
    port: u16,
    target_port: u16,
    server_port: u16,
    direction: Direction,
    bytes: usize,
    chunk: usize,
    streams: usize,
) -> io::Result<Sample> {
    let (rss_kb, _) = proc_rss(pid);
    let cpu_before = proc_cpu_ticks(pid);
    let started = Instant::now();
    let mut tasks = tokio::task::JoinSet::new();
    for _ in 0..streams {
        tasks.spawn(async move {
            measure_transfer(pid, port, target_port, server_port, direction, bytes, chunk).await
        });
    }
    let mut payload = 0usize;
    let mut peak = 0u64;
    while let Some(joined) = tasks.join_next().await {
        let sample = joined.map_err(io::Error::other)??;
        payload += bytes;
        peak = peak.max(sample.rss_peak_kb);
    }
    let elapsed = started.elapsed();
    let cpu_after = proc_cpu_ticks(pid);
    let seconds = elapsed.as_secs_f64();
    let mbit = (payload as f64 * 8.0) / seconds / 1e6;
    let cpu_seconds = (cpu_after - cpu_before) as f64 / clock_ticks() as f64;
    let cpu_pct = cpu_seconds / seconds * 100.0;
    let us_per_mbit = cpu_pct * 1e4 / mbit;
    Ok(Sample {
        mbit,
        cpu_pct,
        us_per_mbit,
        pps: 0.0,
        rss_kb,
        rss_peak_kb: peak,
    })
}

/// One short-lived connection: full setup plus the first echo, then the
/// steady-state echo RTT on the same socket to split setup from RTT.
async fn short_connection(port: u16, target_port: u16) -> io::Result<ShortConnection> {
    let started = Instant::now();
    let mut socket = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await?;
    socket.set_nodelay(true)?;
    let connect_us = started.elapsed().as_secs_f64() * 1e6;
    let socks_started = Instant::now();
    socks_handshake(
        &mut socket,
        SocketAddr::from((Ipv4Addr::LOCALHOST, target_port)),
    )
    .await?;
    let socks_us = socks_started.elapsed().as_secs_f64() * 1e6;
    let tunnel_started = Instant::now();
    socket.write_all(b"P").await?;
    socket.write_all(&8u64.to_be_bytes()).await?;
    socket.write_all(&[0u8; 8]).await?;
    let mut echo = [0u8; 8];
    socket.read_exact(&mut echo).await?;
    let tunnel_us = tunnel_started.elapsed().as_secs_f64() * 1e6;
    let total_us = started.elapsed().as_secs_f64() * 1e6;

    let rtt_started = Instant::now();
    socket.write_all(b"P").await?;
    socket.write_all(&8u64.to_be_bytes()).await?;
    socket.write_all(&[0u8; 8]).await?;
    socket.read_exact(&mut echo).await?;
    let rtt_us = rtt_started.elapsed().as_secs_f64() * 1e6;
    Ok(ShortConnection {
        total_us,
        setup_us: (total_us - rtt_us).max(0.0),
        connect_us,
        socks_us,
        tunnel_us,
    })
}

/// Holds `count` SOCKS tunnels open without sending payload and reports the
/// proxy's `(VmRSS, VmHWM)` while they are held. Mirrors the xray-rust
/// benchmark's `many-idle-flows` scenario.
async fn measure_idle_flows(
    pid: u32,
    port: u16,
    target_port: u16,
    count: usize,
) -> io::Result<(u64, u64)> {
    let target = SocketAddr::from((Ipv4Addr::LOCALHOST, target_port));
    let mut sockets = Vec::with_capacity(count);
    for _ in 0..count {
        sockets.push(socks_connect(port, target).await?);
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    let sample = proc_rss(pid);
    drop(sockets);
    Ok(sample)
}

async fn measure_short_connections(
    port: u16,
    target_port: u16,
    count: usize,
) -> io::Result<Vec<ShortConnection>> {
    let mut connections = Vec::with_capacity(count);
    for _ in 0..count {
        connections.push(short_connection(port, target_port).await?);
    }
    Ok(connections)
}

/// One HTTPS request through the SOCKS5 listener with curl: `(seconds,
/// Mbit/s)` of the download, or `None` when it did not return HTTP 200.
fn external_request(port: u16, url: &str) -> Option<(f64, f64)> {
    let output = Command::new("curl")
        .arg("--socks5-hostname")
        .arg(format!("127.0.0.1:{port}"))
        .args(["-sS", "--max-time", "20", "-o", "/dev/null", "-w"])
        .arg("%{http_code} %{time_total} %{speed_download}")
        .arg(url)
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&output.stdout);
    let mut parts = text.split_whitespace();
    let code = parts.next()?;
    let seconds: f64 = parts.next()?.parse().ok()?;
    let bytes_per_second: f64 = parts.next()?.parse().ok()?;
    (code == "200").then_some((seconds, bytes_per_second * 8.0 / 1e6))
}

/// Median p50/p95/p99 of the total time and median p50 of the setup part
/// over three sessions of `count` short connections.
struct Latency {
    p50: f64,
    p95: f64,
    p99: f64,
    setup: f64,
    setup_p99: f64,
}

/// One short-connection session, one row of `latency.csv`.
struct LatencySession {
    variant: Variant,
    session: usize,
    p50: f64,
    p95: f64,
    p99: f64,
    setup_p50: f64,
    setup_p99: f64,
    /// p99 of the connect, SOCKS and tunnel phases.
    phase_p99: [f64; 3],
}

// ---------------------------------------------------------------------------
// Orchestration and report
// ---------------------------------------------------------------------------

struct BenchArgs {
    sizes_mib: Vec<usize>,
    runs: usize,
    variants: Vec<Variant>,
    directions: Vec<Direction>,
    connections: usize,
    idle_flows: usize,
    out: Option<PathBuf>,
    chunk: usize,
    /// Concurrent tunnels per measured transfer (BENCH_STREAMS): >1 measures
    /// the proxy's aggregate throughput across cores instead of one stream.
    streams: usize,
    bins: Bins,
}

fn env_list(name: &str, default: &str) -> Vec<String> {
    std::env::var(name)
        .unwrap_or_else(|_| default.to_string())
        .split_whitespace()
        .map(str::to_string)
        .collect()
}

impl BenchArgs {
    fn from_env() -> Self {
        BenchArgs {
            sizes_mib: env_list("BENCH_SIZES", "10 100 1000")
                .iter()
                .map(|value| value.parse().expect("MiB size"))
                .collect(),
            runs: std::env::var("BENCH_RUNS")
                .ok()
                .and_then(|value| value.parse().ok())
                .unwrap_or(3),
            variants: env_list("BENCH_VARIANTS", "xray svwin")
                .iter()
                .map(|name| Variant::parse(name))
                .collect(),
            directions: env_list("BENCH_DIRECTIONS", "upload download")
                .iter()
                .map(|name| Direction::parse(name))
                .collect(),
            connections: std::env::var("BENCH_CONNS")
                .ok()
                .and_then(|value| value.parse().ok())
                .unwrap_or(1000),
            idle_flows: std::env::var("BENCH_IDLE_FLOWS")
                .ok()
                .and_then(|value| value.parse().ok())
                .unwrap_or(1000),
            out: std::env::var_os("BENCH_OUT").map(PathBuf::from),
            chunk: std::env::var("BENCH_CHUNK")
                .ok()
                .and_then(|value| value.parse::<usize>().ok())
                .unwrap_or(64)
                * 1024,
            streams: std::env::var("BENCH_STREAMS")
                .ok()
                .and_then(|value| value.parse::<usize>().ok())
                .unwrap_or(1)
                .max(1),
            bins: Bins::from_env(),
        }
    }
}

type TransferRow = (Variant, usize, Direction, Sample);

fn transfer_values(
    rows: &[TransferRow],
    variant: Variant,
    size: usize,
    direction: Direction,
) -> Vec<&Sample> {
    rows.iter()
        .filter(|(v, s, d, _)| *v == variant && *s == size && *d == direction)
        .map(|(_, _, _, sample)| sample)
        .collect()
}

fn table_header(report: &mut String, prefix: &[&str], variants: &[Variant], suffix: &[&str]) {
    report.push('|');
    for title in prefix {
        report.push_str(&format!(" {title} |"));
    }
    for variant in variants {
        report.push_str(&format!(" {} |", variant.name()));
    }
    for title in suffix {
        report.push_str(&format!(" {title} |"));
    }
    report.push('\n');
    report.push('|');
    for _ in prefix {
        report.push_str("---|");
    }
    for _ in variants {
        report.push_str("---:|");
    }
    for _ in suffix {
        report.push_str("---|");
    }
    report.push('\n');
}

async fn run_bench(args: BenchArgs) {
    let started = Instant::now();
    let load_start = loadavg();
    let parallelism = std::thread::available_parallelism().map_or(0, |n| n.get());
    let mut lab = Lab::start(&args.bins.xray).await;

    let mut proxies: Vec<(Variant, Proxy)> = Vec::new();
    for variant in &args.variants {
        let proxy = lab.client(*variant, &args.bins);
        wait_port(proxy.port, variant.name()).await;
        // The child is taskset'd: verify the pin really applied once it runs
        // (a parent mask that is too narrow used to defeat it silently).
        if !lab.proxy_cpus.is_empty() {
            let allowed = affinity_list(proxy.pid());
            if parse_cpu_list(&allowed) != parse_cpu_list(&lab.proxy_cpus) {
                eprintln!(
                    "pin miss for {}: requested {}, allowed {allowed}",
                    variant.name(),
                    lab.proxy_cpus
                );
            }
        }
        proxies.push((*variant, proxy));
    }
    // Keep the generator and echo backend off the proxy/server cores. This
    // must happen *after* the clients are spawned: a child inherits the
    // parent mask and cannot widen it back without CAP_SYS_NICE, so pinning
    // the orchestrator first silently defeated every child pin.
    if parallelism >= 8 {
        pin_self_threads(ORCHESTRATOR_CPUS);
    }

    if let Some(out) = &args.out {
        std::fs::create_dir_all(out).expect("out dir");
        let mut pids = String::new();
        for (variant, proxy) in &proxies {
            let pid = proxy.pid();
            let threads: Vec<String> = std::fs::read_dir(format!("/proc/{pid}/task"))
                .map(|entries| {
                    entries
                        .filter_map(|entry| entry.ok())
                        .map(|entry| entry.file_name().to_string_lossy().into_owned())
                        .collect()
                })
                .unwrap_or_default();
            pids.push_str(&format!(
                "{} pid={pid} tids={}\n",
                variant.name(),
                threads.join(",")
            ));
        }
        std::fs::write(out.join("pids.txt"), pids).expect("write pids");
    }

    // Warm up every proxy: page cache, allocator, TLS session caches.
    for (_, proxy) in &proxies {
        let _ = measure_transfer(
            proxy.pid(),
            proxy.port,
            lab.echo_port,
            lab.reality_port,
            Direction::Upload,
            2 << 20,
            args.chunk,
        )
        .await;
        let _ = measure_transfer(
            proxy.pid(),
            proxy.port,
            lab.echo_port,
            lab.reality_port,
            Direction::Download,
            2 << 20,
            args.chunk,
        )
        .await;
        let _ = measure_short_connections(proxy.port, lab.echo_port, 50).await;
    }

    let mut rows: Vec<TransferRow> = Vec::new();
    for size in &args.sizes_mib {
        let bytes = size << 20;
        for direction in &args.directions {
            for run in 0..args.runs {
                // Rotate the order every run so no variant always runs first
                // or always pays for the host-load tail of a round.
                let mut order: Vec<usize> = (0..proxies.len()).collect();
                let rotation = run % order.len();
                order.rotate_left(rotation);
                for index in order {
                    let (variant, proxy) = &proxies[index];
                    let measured = if args.streams == 1 {
                        measure_transfer(
                            proxy.pid(),
                            proxy.port,
                            lab.echo_port,
                            lab.reality_port,
                            *direction,
                            bytes,
                            args.chunk,
                        )
                        .await
                    } else {
                        measure_parallel(
                            proxy.pid(),
                            proxy.port,
                            lab.echo_port,
                            lab.reality_port,
                            *direction,
                            bytes,
                            args.chunk,
                            args.streams,
                        )
                        .await
                    };
                    match measured {
                        Ok(sample) => rows.push((*variant, *size, *direction, sample)),
                        Err(err) => eprintln!(
                            "{} {} MiB {}: {err}",
                            variant.name(),
                            size,
                            direction.name()
                        ),
                    }
                }
            }
        }
    }

    let mut latency: Vec<(Variant, Latency)> = Vec::new();
    let mut latency_sessions: Vec<LatencySession> = Vec::new();
    for (variant, proxy) in &proxies {
        let mut p50s = Vec::new();
        let mut p95s = Vec::new();
        let mut p99s = Vec::new();
        let mut setups = Vec::new();
        let mut setup_tails = Vec::new();
        for session in 0..3 {
            let Ok(connections) =
                measure_short_connections(proxy.port, lab.echo_port, args.connections).await
            else {
                continue;
            };
            // An empty session (BENCH_CONNS=0) has no percentiles: pushing NaN
            // into the medians below would panic in `stats`.
            if connections.is_empty() {
                continue;
            };
            let mut totals: Vec<f64> = connections.iter().map(|c| c.total_us).collect();
            totals.sort_by(|a, b| a.partial_cmp(b).expect("finite"));
            let p50 = percentile(&totals, 0.50);
            let p95 = percentile(&totals, 0.95);
            let p99 = percentile(&totals, 0.99);
            p50s.push(p50);
            p95s.push(p95);
            p99s.push(p99);
            let mut setup: Vec<f64> = connections.iter().map(|c| c.setup_us).collect();
            setup.sort_by(|a, b| a.partial_cmp(b).expect("finite"));
            let setup_p50 = percentile(&setup, 0.50);
            let setup_p99 = percentile(&setup, 0.99);
            setups.push(setup_p50);
            setup_tails.push(setup_p99);
            let mut phases: Vec<(f64, f64, f64)> = connections
                .iter()
                .map(|c| (c.connect_us, c.socks_us, c.tunnel_us))
                .collect();
            let mut phase_p99 = [0.0f64; 3];
            for (index, slot) in phase_p99.iter_mut().enumerate() {
                phases.sort_by(|a, b| {
                    let (x, y) = if index == 0 {
                        (a.0, b.0)
                    } else if index == 1 {
                        (a.1, b.1)
                    } else {
                        (a.2, b.2)
                    };
                    x.partial_cmp(&y).expect("finite")
                });
                let values: Vec<f64> = phases
                    .iter()
                    .map(|p| {
                        if index == 0 {
                            p.0
                        } else if index == 1 {
                            p.1
                        } else {
                            p.2
                        }
                    })
                    .collect();
                *slot = percentile(&values, 0.99);
            }
            if std::env::var_os("BENCH_DEBUG").is_some() {
                let slow: Vec<(usize, f64)> = connections
                    .iter()
                    .enumerate()
                    .filter(|(_, c)| c.total_us > 2000.0)
                    .map(|(index, c)| (index, c.total_us))
                    .collect();
                eprintln!(
                    "{} session {session}: {} connections > 2 ms: {:?}",
                    variant.name(),
                    slow.len(),
                    &slow[..slow.len().min(20)]
                );
            }
            latency_sessions.push(LatencySession {
                variant: *variant,
                session,
                p50,
                p95,
                p99,
                setup_p50,
                setup_p99,
                phase_p99,
            });
        }
        if !p50s.is_empty() {
            latency.push((
                *variant,
                Latency {
                    p50: stats(&p50s).0,
                    p95: stats(&p95s).0,
                    p99: stats(&p99s).0,
                    setup: stats(&setups).0,
                    setup_p99: stats(&setup_tails).0,
                },
            ));
        }
    }

    // many-idle-flows: a fresh process per engine, as in the source harness,
    // so held-flow memory is not inflated by the earlier transfers.
    let mut idle_flows: Vec<(Variant, u64, u64, u64, u64)> = Vec::new();
    if args.idle_flows > 0 {
        // Fresh idle-flow processes are spawned after the orchestrator pin:
        // they inherit its mask, cannot move to the proxy CPUs, and this
        // phase measures RSS only, so they run unpinned.
        lab.proxy_cpus.clear();
        for variant in &args.variants {
            let proxy = lab.client(*variant, &args.bins);
            wait_port(proxy.port, variant.name()).await;
            tokio::time::sleep(Duration::from_millis(300)).await;
            let (idle, idle_hwm) = proc_rss(proxy.pid());
            match measure_idle_flows(proxy.pid(), proxy.port, lab.echo_port, args.idle_flows).await
            {
                Ok((rss, hwm)) => idle_flows.push((*variant, idle, idle_hwm, rss, hwm)),
                Err(err) => eprintln!("{} idle flows: {err}", variant.name()),
            }
            drop(proxy);
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
    }

    let mut external: Vec<(Variant, f64, f64)> = Vec::new();
    if let Ok(url) = std::env::var("BENCH_HTTPS_TARGET") {
        for (variant, proxy) in &proxies {
            let mut seconds = Vec::new();
            let mut mbits = Vec::new();
            for _ in 0..3 {
                if let Some((time, mbit)) = external_request(proxy.port, &url) {
                    seconds.push(time);
                    mbits.push(mbit);
                }
            }
            if !seconds.is_empty() {
                external.push((*variant, stats(&seconds).0, stats(&mbits).0));
            }
        }
    }

    let load_end = loadavg();
    let mut report = String::new();
    let cpu_model = std::fs::read_to_string("/proc/cpuinfo")
        .unwrap_or_default()
        .lines()
        .find_map(|line| line.strip_prefix("model name"))
        .map(|value| value.trim_start_matches([' ', ':', '\t']).to_string())
        .unwrap_or_else(|| "unknown".to_string());
    report.push_str("# Client head-to-head (host)\n\n");
    report.push_str(&format!("- Date: {}\n", iso_now()));
    report.push_str(&format!("- CPU: {cpu_model} ({parallelism} threads)\n"));
    report.push_str(&format!(
        "- Load average: start `{load_start}`, end `{load_end}`\n"
    ));
    let streams_note = if args.streams > 1 {
        format!(
            ", {} concurrent streams per transfer (aggregate; pps not attributed)",
            args.streams
        )
    } else {
        String::new()
    };
    let idle_note = format!(", idle flows: {}", args.idle_flows);
    report.push_str(&format!(
        "- Sizes: {:?} MiB, runs: {}, chunk: {} KiB, short connections: {} × 3 per variant{streams_note}{idle_note}\n",
        args.sizes_mib,
        args.runs,
        args.chunk / 1024,
        args.connections,
    ));
    for variant in &args.variants {
        report.push_str(&format!(
            "- {}: {}\n",
            variant.name(),
            args.bins.version(*variant)
        ));
    }
    report.push_str(&format!(
        "- Wall clock: {:.1} s\n\n",
        started.elapsed().as_secs_f64()
    ));

    report.push_str("## Throughput, Mbit/s (median [min-max])\n\n");
    table_header(
        &mut report,
        &["Size MiB", "Dir"],
        &args.variants,
        &["Fastest"],
    );
    for size in &args.sizes_mib {
        for direction in [Direction::Upload, Direction::Download] {
            report.push_str(&format!("| {size} | {} |", direction.name()));
            let mut medians: Vec<(Variant, f64)> = Vec::new();
            for variant in &args.variants {
                let values: Vec<f64> = transfer_values(&rows, *variant, *size, direction)
                    .iter()
                    .map(|sample| sample.mbit)
                    .collect();
                if values.is_empty() {
                    report.push_str(" — |");
                } else {
                    let (median, min, max) = stats(&values);
                    medians.push((*variant, median));
                    report.push_str(&format!(" {median:.0} [{min:.0}-{max:.0}] |"));
                }
            }
            let fastest = medians
                .iter()
                .max_by(|a, b| a.1.partial_cmp(&b.1).expect("finite"))
                .map(|(variant, _)| variant.name())
                .unwrap_or("—");
            report.push_str(&format!(" {fastest} |\n"));
        }
    }

    report.push_str("\n## CPU, % of one core / µs per Mbit (median)\n\n");
    table_header(&mut report, &["Size MiB", "Dir"], &args.variants, &[]);
    for size in &args.sizes_mib {
        for direction in [Direction::Upload, Direction::Download] {
            report.push_str(&format!("| {size} | {} |", direction.name()));
            for variant in &args.variants {
                let values = transfer_values(&rows, *variant, *size, direction);
                if values.is_empty() {
                    report.push_str(" — |");
                } else {
                    let cpu = stats(&values.iter().map(|s| s.cpu_pct).collect::<Vec<_>>()).0;
                    let per_mbit =
                        stats(&values.iter().map(|s| s.us_per_mbit).collect::<Vec<_>>()).0;
                    report.push_str(&format!(" {cpu:.0}% / {per_mbit:.1} |"));
                }
            }
            report.push('\n');
        }
    }

    report.push_str("\n## TCP segments per second on the tunnel socket (median)\n\n");
    table_header(&mut report, &["Size MiB", "Dir"], &args.variants, &[]);
    for size in &args.sizes_mib {
        for direction in [Direction::Upload, Direction::Download] {
            report.push_str(&format!("| {size} | {} |", direction.name()));
            for variant in &args.variants {
                let values = transfer_values(&rows, *variant, *size, direction);
                if values.is_empty() {
                    report.push_str(" — |");
                } else {
                    let pps = stats(&values.iter().map(|s| s.pps).collect::<Vec<_>>()).0;
                    report.push_str(&format!(" {pps:.0} |"));
                }
            }
            report.push('\n');
        }
    }

    report.push_str("\n## Memory, KiB (VmRSS before transfer → VmHWM peak, max over runs)\n\n");
    report.push_str("| Variant | VmRSS | VmHWM |\n|---|---:|---:|\n");
    for variant in &args.variants {
        let values: Vec<&Sample> = rows
            .iter()
            .filter(|(v, _, _, _)| v == variant)
            .map(|(_, _, _, sample)| sample)
            .collect();
        if values.is_empty() {
            report.push_str(&format!("| {} | — | — |\n", variant.name()));
        } else {
            let rss = values.iter().map(|s| s.rss_kb).max().unwrap_or(0);
            let peak = values.iter().map(|s| s.rss_peak_kb).max().unwrap_or(0);
            report.push_str(&format!("| {} | {rss} | {peak} |\n", variant.name()));
        }
    }

    if !idle_flows.is_empty() {
        report.push_str(&format!(
            "\n## Idle memory, KiB (fresh process; {} SOCKS flows held)\n\n",
            args.idle_flows
        ));
        report.push_str("| Variant | idle VmRSS | idle VmHWM | flows VmRSS | flows VmHWM |\n|---|---:|---:|---:|---:|\n");
        for (variant, idle, idle_hwm, flows_rss, flows_hwm) in &idle_flows {
            report.push_str(&format!(
                "| {} | {idle} | {idle_hwm} | {flows_rss} | {flows_hwm} |\n",
                variant.name()
            ));
        }
    }

    report.push_str(&format!(
        "\n## Short connections, {} per session × 3, µs (median p50/p95/p99 of the total, median setup p50)\n\n",
        args.connections
    ));
    report.push_str(
        "| Variant | p50 | p95 | p99 | setup p50 | setup p99 |\n|---|---:|---:|---:|---:|---:|\n",
    );
    for (variant, latency) in &latency {
        report.push_str(&format!(
            "| {} | {:.0} | {:.0} | {:.0} | {:.0} | {:.0} |\n",
            variant.name(),
            latency.p50,
            latency.p95,
            latency.p99,
            latency.setup,
            latency.setup_p99
        ));
    }
    report.push_str(
        "\n`setup` = total minus the steady-state echo RTT on the same socket: TCP connect + SOCKS + tunnel handshake.\n",
    );

    if !external.is_empty() {
        report.push_str(&format!(
            "\n## External HTTPS through the tunnel ({}, 3 requests, median)\n\n",
            std::env::var("BENCH_HTTPS_TARGET").unwrap_or_default()
        ));
        report.push_str("| Variant | time, s |\n|---|---:|\n");
        for (variant, seconds, _) in &external {
            report.push_str(&format!("| {} | {seconds:.3} |\n", variant.name()));
        }
    }

    println!("{report}");
    if let Some(out) = &args.out {
        std::fs::create_dir_all(out).expect("out dir");
        std::fs::write(out.join("results.md"), &report).expect("write results");
        let mut csv = String::from(
            "variant,size_mib,direction,mbit,cpu_pct,us_per_mbit,pps,rss_kb,rss_peak_kb\n",
        );
        for (variant, size, direction, sample) in &rows {
            csv.push_str(&format!(
                "{},{size},{},{:.3},{:.3},{:.3},{:.1},{},{}\n",
                variant.name(),
                direction.name(),
                sample.mbit,
                sample.cpu_pct,
                sample.us_per_mbit,
                sample.pps,
                sample.rss_kb,
                sample.rss_peak_kb
            ));
        }
        std::fs::write(out.join("results.csv"), csv).expect("write csv");
        let mut latency_csv = String::from(
            "variant,session,p50_us,p95_us,p99_us,setup_p50_us,setup_p99_us,\
             connect_p99_us,socks_p99_us,tunnel_p99_us\n",
        );
        for row in &latency_sessions {
            latency_csv.push_str(&format!(
                "{},{},{:.1},{:.1},{:.1},{:.1},{:.1},{:.1},{:.1},{:.1}\n",
                row.variant.name(),
                row.session,
                row.p50,
                row.p95,
                row.p99,
                row.setup_p50,
                row.setup_p99,
                row.phase_p99[0],
                row.phase_p99[1],
                row.phase_p99[2]
            ));
        }
        std::fs::write(out.join("latency.csv"), latency_csv).expect("write latency csv");
        println!("results: {}", out.join("results.md").display());
    }
}

fn iso_now() -> String {
    Command::new("date")
        .arg("-Is")
        .output()
        .ok()
        .map(|out| String::from_utf8_lossy(&out.stdout).trim().to_string())
        .unwrap_or_default()
}

fn main() {
    let runtime = Runtime::new().expect("runtime");
    runtime.block_on(run_bench(BenchArgs::from_env()));
}
