//! T192 bench: first dial after a client *process* restart, cold vs
//! warm 0-RTT ticket cache. Results feed `docs/bench/ticket-persistence.md`.
//!
//! ```text
//! orchestrator (this binary, no mode arg)
//!   ├─ server  <pubkey>            reference ServerInstance over TCP loopback,
//!   │                              one process for the whole run: its session
//!   │                              map (ticket → pfs_key) survives the client
//!   │                              restarts, like a real server would.
//!   └─ client  <addr> <pubkey> <tickets.bin> <label>   (one OS process per dial)
//! ```
//!
//! A *cold* client process has no ticket file: the pre-T192 behaviour
//! after every restart (full 1-RTT). A *warm* client process is a new
//! process whose ticket file was seeded by an earlier dial: the T192
//! contribution. Each measured process constructs a fresh
//! `ClientInstance` with persistence, handshakes over loopback TCP,
//! sends one 16-byte request and reads the first echo byte.
//!
//! Measured per dial, from just before `ClientInstance` construction
//! (ticket-file load included) to the first echo byte: client thread
//! CPU (`CLOCK_THREAD_CPUTIME_ID`; the server runs in another process
//! so it cannot pollute it), wall time, and wire bytes counted on the
//! client socket — total, plus the subset moved by `handshake()`
//! itself (a 0-RTT handshake defers its hello to the first record, so
//! its handshake-call counters are zero by construction).
//!
//! Padding is the no-gap 35-byte block (`NO_GAP_PADDING`): the default
//! schedule's 0–111 ms sleeps would swamp the handshake difference.
//!
//! ```bash
//! cargo run --release -p svwin-bench --example ticket_persistence
//! ```

use std::io::{BufRead as _, BufReader, Write as _};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::Instant;

use svwin_bench::vless_encryption::{CpuClock, NO_GAP_PADDING};
use svwin_core::outbound::vless::encryption::server::{ServerInstance, ServerKey};
use svwin_core::outbound::vless::encryption::{ClientInstance, EncryptionConfig, Rtt, XorMode};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};

const PAYLOAD: &[u8] = b"0123456789abcdef";
const RUNS: usize = 9;
const TICKET_SECONDS: u32 = 600;
/// One 16-byte request and its echo travel as one record each:
/// 5-byte header + 16 payload + 16 tag. Identical in both variants,
/// so the tx/rx difference is pure handshake.
const RECORD_LEN: u64 = 5 + 16 + 16;
const SERVER_ID: &str = "127.0.0.1";

#[derive(Default)]
struct Counters {
    tx: AtomicU64,
    rx: AtomicU64,
}

impl Counters {
    fn snapshot(&self) -> (u64, u64) {
        (
            self.tx.load(Ordering::Relaxed),
            self.rx.load(Ordering::Relaxed),
        )
    }
}

/// Client socket wrapper counting every byte in both directions.
struct Counted {
    inner: TcpStream,
    counters: Arc<Counters>,
}

impl AsyncRead for Counted {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let poll = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = poll {
            let n = (buf.filled().len() - before) as u64;
            self.counters.rx.fetch_add(n, Ordering::Relaxed);
        }
        poll
    }
}

impl AsyncWrite for Counted {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let poll = Pin::new(&mut self.inner).poll_write(cx, data);
        if let Poll::Ready(Ok(n)) = poll {
            self.counters.tx.fetch_add(n as u64, Ordering::Relaxed);
        }
        poll
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

fn server(pubkey_path: &Path) {
    let key = ServerKey::new_mlkem();
    std::fs::write(pubkey_path, key.public_bytes()).expect("write pubkey");
    let server = Arc::new(
        ServerInstance::new(vec![key], XorMode::Native, TICKET_SECONDS, NO_GAP_PADDING)
            .expect("server config"),
    );
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        println!("PORT {port}");
        std::io::stdout().flush().expect("flush");
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                continue;
            };
            let server = Arc::clone(&server);
            tokio::spawn(async move {
                let Ok(mut stream) = server.handshake(stream).await else {
                    return;
                };
                let mut buf = [0u8; 64];
                loop {
                    let Ok(n) = stream.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    if stream.write_all(&buf[..n]).await.is_err() {
                        return;
                    }
                    let _ = stream.flush().await;
                }
            });
        }
    });
}

struct ClientResult {
    cpu_us: u128,
    wall_us: u128,
    hs_tx: u64,
    hs_rx: u64,
    tx: u64,
    rx: u64,
    first_read: usize,
}

fn client(addr: &str, pubkey_path: &Path, ticket_path: &Path) -> ClientResult {
    let public = std::fs::read(pubkey_path).expect("pubkey");
    let config =
        EncryptionConfig::from_parts(vec![public], XorMode::Native, Rtt::Zero, NO_GAP_PADDING)
            .expect("client config");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let counters = Arc::new(Counters::default());
    let socket_counters = Arc::clone(&counters);
    runtime.block_on(async move {
        let stream = TcpStream::connect(addr).await.expect("connect");
        let io = Counted {
            inner: stream,
            counters: socket_counters,
        };
        // Measurement window: construction (ticket load) through the
        // first echo byte. TCP connect and config parsing are outside.
        let cpu = CpuClock::start();
        let wall = Instant::now();
        let client = ClientInstance::with_ticket_store(config, ticket_path, Some(SERVER_ID))
            .expect("client instance");
        let mut stream = client.handshake(io).await.expect("client handshake");
        let (hs_tx, hs_rx) = counters.snapshot();
        stream.write_all(PAYLOAD).await.expect("write request");
        stream.flush().await.expect("flush request");
        let mut buf = [0u8; 64];
        let first_read = stream.read(&mut buf).await.expect("read echo");
        assert_eq!(&buf[..first_read], PAYLOAD, "echo mismatch");
        let (tx, rx) = counters.snapshot();
        ClientResult {
            cpu_us: cpu.elapsed().as_micros(),
            wall_us: wall.elapsed().as_micros(),
            hs_tx,
            hs_rx,
            tx,
            rx,
            first_read,
        }
    })
}

fn parse_result(line: &str) -> ClientResult {
    let field = |name: &str| -> u128 {
        line.split_whitespace()
            .find_map(|kv| kv.strip_prefix(name))
            .and_then(|v| v.parse().ok())
            .unwrap_or_else(|| panic!("RESULT line missing {name}: {line}"))
    };
    ClientResult {
        cpu_us: field("cpu_us="),
        wall_us: field("wall_us="),
        hs_tx: field("hs_tx=") as u64,
        hs_rx: field("hs_rx=") as u64,
        tx: field("tx=") as u64,
        rx: field("rx=") as u64,
        first_read: field("first_read=") as usize,
    }
}

fn run_client(exe: &Path, addr: &str, pubkey: &Path, tickets: &Path, label: &str) -> ClientResult {
    let output = Command::new(exe)
        .args(["client", addr])
        .arg(pubkey)
        .arg(tickets)
        .arg(label)
        .output()
        .expect("spawn client");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let line = stdout
        .lines()
        .find(|l| l.starts_with("RESULT"))
        .unwrap_or_else(|| {
            panic!(
                "client {label} produced no RESULT (status {:?}): stdout={stdout} stderr={}",
                output.status,
                String::from_utf8_lossy(&output.stderr)
            )
        });
    parse_result(line)
}

fn median_u128(values: &[u128]) -> u128 {
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    sorted[sorted.len() / 2]
}

fn median_u64(values: &[u64]) -> u64 {
    median_u128(&values.iter().map(|v| u128::from(*v)).collect::<Vec<_>>()) as u64
}

fn collect(results: &[ClientResult]) -> (u128, u128, u64, u64, u64, u64) {
    let pick = |f: &dyn Fn(&ClientResult) -> u128| -> Vec<u128> { results.iter().map(f).collect() };
    (
        median_u128(&pick(&|r| r.cpu_us)),
        median_u128(&pick(&|r| r.wall_us)),
        median_u64(&results.iter().map(|r| r.hs_tx).collect::<Vec<_>>()),
        median_u64(&results.iter().map(|r| r.hs_rx).collect::<Vec<_>>()),
        median_u64(&results.iter().map(|r| r.tx).collect::<Vec<_>>()),
        median_u64(&results.iter().map(|r| r.rx).collect::<Vec<_>>()),
    )
}

fn orchestrate() {
    let dir = PathBuf::from("dist/ticket-bench");
    std::fs::create_dir_all(&dir).expect("bench dir");
    let pubkey = dir.join("pubkey.bin");
    let tickets = dir.join("tickets.bin");
    let exe = std::env::current_exe().expect("current exe");

    let mut child = Command::new(&exe)
        .args(["server"])
        .arg(&pubkey)
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn server");
    let mut lines = BufReader::new(child.stdout.take().expect("server stdout")).lines();
    let port_line = lines
        .next()
        .expect("server PORT line")
        .expect("server PORT");
    let port = port_line
        .strip_prefix("PORT ")
        .expect("PORT line")
        .to_owned();
    let addr = format!("127.0.0.1:{port}");

    // Interleave cold/warm so host-load drift hits both equally. The
    // cold run of round i reseeds the ticket file the warm run of the
    // same round then replays (a new process each time).
    let mut cold = Vec::with_capacity(RUNS);
    let mut warm = Vec::with_capacity(RUNS);
    for i in 0..RUNS {
        let _ = std::fs::remove_file(&tickets);
        let c = run_client(&exe, &addr, &pubkey, &tickets, "cold");
        assert!(tickets.exists(), "cold dial must persist its ticket");
        let w = run_client(&exe, &addr, &pubkey, &tickets, "warm");
        cold.push(c);
        warm.push(w);
        eprintln!("round {i}: cold done, warm done");
    }
    let _ = child.kill();
    let _ = child.wait();

    let (c_cpu, c_wall, c_hs_tx, c_hs_rx, c_tx, c_rx) = collect(&cold);
    let (w_cpu, w_wall, w_hs_tx, w_hs_rx, w_tx, w_rx) = collect(&warm);
    for (label, results) in [("cold", &cold), ("warm", &warm)] {
        for r in results {
            println!(
                "SAMPLE variant={label} cpu_us={} wall_us={} hs_tx={} hs_rx={} tx={} rx={} first_read={}",
                r.cpu_us, r.wall_us, r.hs_tx, r.hs_rx, r.tx, r.rx, r.first_read
            );
        }
    }
    println!(
        "MEDIAN variant=cold cpu_us={c_cpu} wall_us={c_wall} hs_tx={c_hs_tx} hs_rx={c_hs_rx} tx={c_tx} rx={c_rx}"
    );
    println!(
        "MEDIAN variant=warm cpu_us={w_cpu} wall_us={w_wall} hs_tx={w_hs_tx} hs_rx={w_hs_rx} tx={w_tx} rx={w_rx}"
    );
    println!(
        "SAVING cpu_us={} wall_us={} tx_bytes={} rx_bytes={} record_len={RECORD_LEN}",
        c_cpu.saturating_sub(w_cpu),
        c_wall.saturating_sub(w_wall),
        c_tx.saturating_sub(w_tx),
        c_rx.saturating_sub(w_rx),
    );
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("server") => server(Path::new(&args[2])),
        Some("client") => {
            let r = client(&args[2], Path::new(&args[3]), Path::new(&args[4]));
            println!(
                "RESULT label={} cpu_us={} wall_us={} hs_tx={} hs_rx={} tx={} rx={} first_read={}",
                args[5], r.cpu_us, r.wall_us, r.hs_tx, r.hs_rx, r.tx, r.rx, r.first_read
            );
        }
        _ => orchestrate(),
    }
}
