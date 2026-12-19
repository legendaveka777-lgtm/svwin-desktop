//! Allocator tournament stand (T185): one process per measurement, so the
//! allocator state (arenas, fragmentation) starts clean.
//!
//! Modes:
//! - `churn` — synthetic packet-path churn: many small/medium allocations
//!   from several threads, a bounded live set, then drop-all (the RSS left
//!   after the drop is the fragmentation/retention metric).
//! - `stack --packets N` — real `NetStack` UDP round-trip on an in-memory
//!   device (same shape as `svwin-bench/benches/stack.rs`).
//! - `socks --mib N --runs R` — 100 MiB loopback through the production
//!   SOCKS5 server with a Direct outbound (`svwin_desktop::bench`).
//! - `short --connections N` — N sequential short SOCKS5 connections
//!   (connect → greeting → CONNECT → 1 KiB echo → close); `--concurrent K`
//!   overlaps them. Prints setup/total p50/p99 and RSS after all closed.
//! - `idle --secs S` — startup + sleep; startup time is measured outside
//!   (`idle --secs 0` in a loop), RSS is printed here.
//!
//! The allocator under test is selected by the `allocator-*` features of
//! this package (the same flags the production binaries use; jemalloc is
//! the package default, `--no-default-features` builds the system variant).
//! More than one feature is a compile error. Example (T185 tournament):
//!
//! ```bash
//! cargo build --release -p svwin-desktop --example alloc_bench   # jemalloc (default)
//! cargo build --release -p svwin-desktop --example alloc_bench --no-default-features  # system
//! cargo build --release -p svwin-desktop --example alloc_bench --no-default-features --features allocator-mimalloc
//! ```

#[cfg(all(feature = "allocator-mimalloc", feature = "allocator-jemalloc"))]
compile_error!("enable at most one allocator-* feature");
#[cfg(all(feature = "allocator-mimalloc", feature = "allocator-snmalloc"))]
compile_error!("enable at most one allocator-* feature");
#[cfg(all(feature = "allocator-jemalloc", feature = "allocator-snmalloc"))]
compile_error!("enable at most one allocator-* feature");

#[cfg(all(feature = "allocator-mimalloc", not(debug_assertions)))]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[cfg(all(feature = "allocator-jemalloc", not(debug_assertions)))]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[cfg(all(feature = "allocator-snmalloc", not(debug_assertions)))]
#[global_allocator]
static GLOBAL: snmalloc_rs::SnMalloc = snmalloc_rs::SnMalloc;

/// Which allocator this build actually runs (release + feature), for logs.
fn allocator_name() -> &'static str {
    if cfg!(debug_assertions) {
        "system(debug)"
    } else if cfg!(feature = "allocator-mimalloc") {
        "mimalloc"
    } else if cfg!(feature = "allocator-jemalloc") {
        "jemalloc"
    } else if cfg!(feature = "allocator-snmalloc") {
        "snmalloc"
    } else {
        "system"
    }
}

use std::collections::VecDeque;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use svwin_core::outbound::NoopProtector;
use svwin_core::router::Router;
use svwin_desktop::bench::{peak_rss_kib, process_cpu_seconds, socks_bench};
use svwin_desktop::socks5::{Socks5Options, bind, serve};
use svwin_proto::config::OutboundConfig;
use svwin_transport::stack::{NetStack, StackConfig, UdpMeta};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

fn arg<'a>(args: &'a [String], name: &str, default: &'a str) -> &'a str {
    args.iter()
        .position(|arg| arg == name)
        .and_then(|index| args.get(index + 1))
        .map_or(default, String::as_str)
}

fn rss_kib() -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    for line in status.lines() {
        if let Some(value) = line.strip_prefix("VmRSS:") {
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

fn percentile(mut values: Vec<f64>, pct: f64) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    values.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let index = ((values.len() - 1) as f64 * pct).round() as usize;
    values[index.min(values.len() - 1)]
}

fn report(mode: &str, started: Instant, cpu_start: f64, extra: &str) {
    println!(
        "RESULT alloc={} mode={} wall_s={:.3} cpu_s={:.3} rss_kib={} hwm_kib={} {}",
        allocator_name(),
        mode,
        started.elapsed().as_secs_f64(),
        process_cpu_seconds() - cpu_start,
        rss_kib(),
        peak_rss_kib(),
        extra
    );
}

// ---------------------------------------------------------------- churn

struct XorShift(u64);

impl XorShift {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
}

/// One size from the packet-path mix: mostly small headers/records, some
/// 8 KiB record buffers, a few relay chunks. Deliberately not
/// power-of-two only, so size classes and splitting are exercised. The
/// large relay buffers of the production path live in pools, so they are
/// a small tail here, not the mean.
fn pick_size(rng: &mut XorShift) -> usize {
    let r = rng.next() % 100;
    let v = rng.next();
    if r < 70 {
        32 + (v % 481) as usize
    } else if r < 90 {
        512 + (v % 7681) as usize
    } else if r < 98 {
        8192 + (v % 57345) as usize
    } else {
        65536 + (v % 196609) as usize
    }
}

// The uninit_vec allow covers the bench-only `set_len` below: both
// endpoint bytes are written before anything reads them, and `u8` has
// no drop glue, so no uninitialized value is ever observed.
#[allow(clippy::uninit_vec)]
fn churn(ops_per_thread: usize, threads: usize, keep: usize) {
    let started = Instant::now();
    let cpu_start = process_cpu_seconds();
    let rss_start = rss_kib();
    let mut handles = Vec::new();
    for worker in 0..threads {
        handles.push(std::thread::spawn(move || {
            let mut rng = XorShift(0x9E37_79B9_7F4A_7C15 ^ ((worker as u64 + 1) * 0x2545_F491));
            let mut live: VecDeque<Vec<u8>> = VecDeque::with_capacity(keep + 1);
            let mut batches: Vec<f64> = Vec::new();
            let mut touched: u64 = 0;
            let mut batch_start = Instant::now();
            for op in 0..ops_per_thread {
                let size = pick_size(&mut rng);
                // Bench only: capacity-length buffer, endpoints written
                // before any read, so the run measures allocation, not
                // memset/page-zeroing of the whole buffer.
                let mut buf = Vec::with_capacity(size);
                // SAFETY: capacity >= size; only the two written endpoint
                // bytes are read afterwards (into `touched` below).
                unsafe {
                    buf.set_len(size);
                    *buf.get_unchecked_mut(0) = 0xA5;
                    *buf.get_unchecked_mut(size - 1) = 0x5A;
                }
                touched += buf[0] as u64 + buf[size - 1] as u64;
                live.push_back(buf);
                if live.len() > keep {
                    drop(live.pop_front());
                }
                if (op + 1) % 1000 == 0 {
                    batches.push(batch_start.elapsed().as_secs_f64() * 1e6);
                    batch_start = Instant::now();
                }
            }
            drop(live);
            (touched, batches)
        }));
    }
    let mut all_batches = Vec::new();
    let mut touched = 0u64;
    for handle in handles {
        let (seen, batches) = handle.join().expect("churn worker");
        touched = touched.wrapping_add(seen);
        all_batches.extend(batches);
    }
    // Let freed arenas settle the way a long-lived daemon would sit idle.
    std::thread::sleep(Duration::from_millis(200));
    let p99 = percentile(all_batches.clone(), 0.99);
    let p50 = percentile(all_batches, 0.50);
    report(
        "churn",
        started,
        cpu_start,
        &format!(
            "ops={} threads={} keep/thread={} rss_start_kib={} batch_p50_us={:.1} batch_p99_us={:.1} touched={}",
            ops_per_thread * threads,
            threads,
            keep,
            rss_start,
            p50,
            p99,
            touched
        ),
    );
}

// ---------------------------------------------------------------- stack

struct BenchDevice {
    incoming: mpsc::Receiver<Bytes>,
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

const STACK_PAYLOAD: usize = 512;

fn udp_packet() -> Bytes {
    let src = [10, 0, 0, 99];
    let dst = [10, 0, 0, 2];
    let total = 20 + 8 + STACK_PAYLOAD;
    let mut packet = vec![0u8; total];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    packet[8] = 64;
    packet[9] = 17;
    packet[12..16].copy_from_slice(&src);
    packet[16..20].copy_from_slice(&dst);
    let mut sum = 0u32;
    for chunk in packet[..20].chunks(2) {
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
    packet[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    packet[20..22].copy_from_slice(&5555u16.to_be_bytes());
    packet[22..24].copy_from_slice(&53u16.to_be_bytes());
    packet[24..26].copy_from_slice(&((8 + STACK_PAYLOAD) as u16).to_be_bytes());
    packet[28..].fill(0x42);
    Bytes::from(packet)
}

async fn stack(packets: usize) {
    let started = Instant::now();
    let cpu_start = process_cpu_seconds();
    let rss_start = rss_kib();
    let (in_tx, incoming) = mpsc::channel(4096);
    let (outgoing, mut out_rx) = mpsc::unbounded_channel::<Bytes>();
    let handle = NetStack::spawn(BenchDevice { incoming, outgoing }, StackConfig::default());
    let mut udp_rx = handle.udp_incoming().expect("udp queue");
    let packet = udp_packet();
    // Same batch as benches/stack.rs: the stack UDP socket queue drops
    // datagrams past a few dozen in flight, which would hang the drain.
    const BATCH: usize = 32;
    let mut batches: Vec<f64> = Vec::new();
    let mut done = 0usize;
    while done < packets {
        let batch_start = Instant::now();
        let take = BATCH.min(packets - done);
        for _ in 0..take {
            in_tx.send(packet.clone()).await.expect("send to stack");
        }
        for _ in 0..take {
            let (meta, payload) = udp_rx.recv().await.expect("stack udp");
            handle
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
        for _ in 0..take {
            out_rx.recv().await.expect("device tx");
        }
        batches.push(batch_start.elapsed().as_secs_f64() * 1e6);
        done += take;
    }
    drop(handle);
    let p99 = percentile(batches.clone(), 0.99);
    let p50 = percentile(batches, 0.50);
    report(
        "stack",
        started,
        cpu_start,
        &format!(
            "packets={} payload={} rss_start_kib={} batch_p50_us={:.1} batch_p99_us={:.1}",
            packets, STACK_PAYLOAD, rss_start, p50, p99
        ),
    );
}

// ---------------------------------------------------------------- socks

async fn direct_router() -> Arc<Router> {
    Arc::new(
        Router::new(
            &[OutboundConfig::Direct],
            &Default::default(),
            Arc::new(NoopProtector),
        )
        .expect("direct router"),
    )
}

async fn socks(mib: usize, runs: usize) {
    let started = Instant::now();
    let cpu_start = process_cpu_seconds();
    let router = direct_router().await;
    let bench = socks_bench(router, mib * 1024 * 1024, runs, Socks5Options::default())
        .await
        .expect("socks bench");
    print!("{}", bench.to_markdown());
    report(
        "socks",
        started,
        cpu_start,
        &format!("payload_mib={mib} runs={runs}"),
    );
}

// ---------------------------------------------------------------- short

async fn spawn_echo() -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("echo bind");
    let addr = listener.local_addr().expect("echo addr");
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buffer = vec![0u8; 64 * 1024];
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
    addr
}

async fn socks_connect(proxy: SocketAddr, target: SocketAddr) -> io::Result<(TcpStream, Duration)> {
    let start = Instant::now();
    let mut stream = TcpStream::connect(proxy).await?;
    stream.set_nodelay(true)?;
    stream.write_all(&[5, 1, 0]).await?;
    let mut method = [0u8; 2];
    stream.read_exact(&mut method).await?;
    if method != [5, 0] {
        return Err(io::Error::other("SOCKS5 method negotiation failed"));
    }
    let mut request = vec![5, 1, 0, 1];
    let SocketAddr::V4(ipv4) = target else {
        return Err(io::Error::other("alloc_bench drives IPv4 only"));
    };
    request.extend_from_slice(&ipv4.ip().octets());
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
    Ok((stream, start.elapsed()))
}

async fn short_once(proxy: SocketAddr, target: SocketAddr) -> io::Result<(f64, f64)> {
    let start = Instant::now();
    let (mut stream, setup) = socks_connect(proxy, target).await?;
    let payload = vec![0x5Au8; 1024];
    stream.write_all(&payload).await?;
    let mut echoed = vec![0u8; payload.len()];
    stream.read_exact(&mut echoed).await?;
    if echoed != payload {
        return Err(io::Error::other("echo mismatch"));
    }
    Ok((
        setup.as_secs_f64() * 1e6,
        start.elapsed().as_secs_f64() * 1e6,
    ))
}

async fn short(connections: usize, concurrent: usize) {
    let started = Instant::now();
    let cpu_start = process_cpu_seconds();
    let rss_start = rss_kib();
    let echo_addr = spawn_echo().await;
    let router = direct_router().await;
    let options = Socks5Options {
        listen: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        ..Socks5Options::default()
    };
    let listener = bind(&options).await.expect("socks bind");
    let proxy_addr = listener.local_addr().expect("socks addr");
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let server = tokio::spawn(async move {
        let _ = serve(listener, router, options, shutdown_rx).await;
    });

    let mut setups = Vec::with_capacity(connections);
    let mut totals = Vec::with_capacity(connections);
    if concurrent <= 1 {
        for _ in 0..connections {
            let (setup, total) = short_once(proxy_addr, echo_addr)
                .await
                .expect("short connection");
            setups.push(setup);
            totals.push(total);
        }
    } else {
        let mut set = tokio::task::JoinSet::new();
        let mut spawned = 0usize;
        let mut finished = 0usize;
        while finished < connections {
            while spawned < connections && set.len() < concurrent {
                set.spawn(short_once(proxy_addr, echo_addr));
                spawned += 1;
            }
            let Ok((setup, total)) = set.join_next().await.expect("join").expect("short") else {
                panic!("short connection failed");
            };
            setups.push(setup);
            totals.push(total);
            finished += 1;
        }
    }
    let _ = shutdown_tx.send(true);
    let _ = server.await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    report(
        "short",
        started,
        cpu_start,
        &format!(
            "connections={} concurrent={} rss_start_kib={} setup_p50_us={:.1} setup_p99_us={:.1} total_p50_us={:.1} total_p99_us={:.1}",
            connections,
            concurrent,
            rss_start,
            percentile(setups.clone(), 0.50),
            percentile(setups, 0.99),
            percentile(totals.clone(), 0.50),
            percentile(totals, 0.99)
        ),
    );
}

// ---------------------------------------------------------------- idle

fn idle(secs: u64) {
    println!(
        "RESULT alloc={} mode=idle ready rss_kib={}",
        allocator_name(),
        rss_kib()
    );
    std::thread::sleep(Duration::from_secs(secs));
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mode = args.first().map_or("churn", String::as_str);
    let parse = |name: &str, default: usize| arg(&args, name, "").parse().unwrap_or(default);
    match mode {
        "churn" => {
            let threads = parse(
                "--threads",
                std::thread::available_parallelism().map_or(4, |n| n.get()),
            );
            churn(parse("--ops", 1_000_000), threads, parse("--keep", 2048));
        }
        "idle" => idle(parse("--secs", 2) as u64),
        "stack" | "socks" | "short" => {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .expect("runtime");
            runtime.block_on(async move {
                match mode {
                    "stack" => stack(parse("--packets", 1_000_000)).await,
                    "socks" => socks(parse("--mib", 100), parse("--runs", 3)).await,
                    _ => short(parse("--connections", 1000), parse("--concurrent", 1)).await,
                }
            });
        }
        other => panic!("unknown mode {other}: churn|stack|socks|short|idle"),
    }
}
