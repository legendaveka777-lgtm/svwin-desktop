//! SOCKS5 UDP ASSOCIATE relay bench (T242).
//!
//! Drives the real SOCKS5 server ([`svwin_desktop::socks5::serve`]) over
//! loopback with a real UDP echo backend and the direct outbound:
//!
//! - round trip: 32 datagrams in flight, per-datagram p50/p99, datagrams/s,
//!   process CPU per datagram and heap allocations per datagram;
//! - uplink: a burst to a sink that never replies, so the allocation count
//!   covers the SOCKS relay alone (receive pool + session queues + batched
//!   sends) without the reply path of the outbound session. The pool columns
//!   show how many payload buffers were reused vs freshly allocated.
//!
//! Payloads cycle through 64/128/256/512 B (`SVWIN_SOCKS_UDP_DATAGRAMS`
//! overrides the measured count). Run:
//! `cargo bench -p svwin-bench --bench socks_udp`

use std::alloc::{GlobalAlloc, Layout, System};
use std::hint::black_box;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use svwin_core::outbound::direct::DirectOutbound;
use svwin_core::outbound::{Outbound, SharedProtector, Target};
use svwin_core::router::{OutboundSet, Router};
use svwin_core::routing::RoutingTable;
use svwin_desktop::socks5::{
    Socks5Options, Socks5Stats, bind, encode_udp_header, parse_udp_datagram, serve,
};
use svwin_proto::vless::VlessAddress;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

const SIZES: [usize; 4] = [64, 128, 256, 512];
/// Datagrams kept in flight during the round-trip phase.
const WINDOW: usize = 32;
/// Datagrams sent before a measured phase.
const WARMUP: usize = 2_000;
/// How long a reply may take before the rest of the window is declared lost.
const REPLY_TIMEOUT: Duration = Duration::from_millis(20);

// -- Allocation counting -----------------------------------------------------

struct Counting;

static ALLOCATIONS: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

fn allocations() -> usize {
    ALLOCATIONS.load(Ordering::Relaxed)
}

/// Process CPU time in seconds (Linux; 0 elsewhere).
fn cpu_seconds() -> f64 {
    #[cfg(target_os = "linux")]
    {
        let mut time = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: `time` points to a valid timespec for the duration of the call.
        if unsafe { libc::clock_gettime(libc::CLOCK_PROCESS_CPUTIME_ID, &mut time) } == 0 {
            return time.tv_sec as f64 + time.tv_nsec as f64 / 1e9;
        }
        0.0
    }
    #[cfg(not(target_os = "linux"))]
    {
        0.0
    }
}

fn percentile(mut values: Vec<Duration>, quantile: f64) -> Duration {
    if values.is_empty() {
        return Duration::ZERO;
    }
    values.sort_unstable();
    let index = ((values.len() - 1) as f64 * quantile).round() as usize;
    values[index]
}

// -- Server and client -------------------------------------------------------

/// Starts the SOCKS5 server on loopback with the direct outbound.
async fn start_socks(
    stats: Arc<Socks5Stats>,
) -> (
    SocketAddr,
    tokio::sync::watch::Sender<bool>,
    tokio::task::JoinHandle<()>,
) {
    let protector: SharedProtector = Arc::new(svwin_core::outbound::NoopProtector);
    let mut set = OutboundSet::default();
    set.insert(
        "direct",
        Arc::new(DirectOutbound::new(protector)) as Arc<dyn Outbound>,
    )
    .expect("insert");
    let router = Arc::new(Router::from_parts(
        set,
        RoutingTable::new(Vec::new(), "direct", None),
    ));
    let options = Socks5Options {
        listen: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        stats: Some(stats),
        ..Socks5Options::default()
    };
    let listener = bind(&options).await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let server = tokio::spawn(async move {
        let _ = serve(listener, router, options, shutdown_rx).await;
    });
    (addr, shutdown_tx, server)
}

/// Opens a UDP ASSOCIATE: returns the TCP control connection, the UDP client
/// socket and the relay address from the reply.
async fn associate(proxy: SocketAddr) -> (TcpStream, UdpSocket, SocketAddr) {
    let mut control = TcpStream::connect(proxy).await.expect("control");
    control.write_all(&[5, 1, 0]).await.expect("greeting");
    let mut method = [0u8; 2];
    control.read_exact(&mut method).await.expect("method");
    assert_eq!(method, [5, 0]);
    control
        .write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
        .expect("associate");
    let mut head = [0u8; 4];
    control.read_exact(&mut head).await.expect("reply head");
    assert_eq!(head[1], 0, "UDP ASSOCIATE refused");
    assert_eq!(head[3], 0x01, "the bench relay is IPv4");
    let mut rest = [0u8; 6];
    control.read_exact(&mut rest).await.expect("relay address");
    let relay = SocketAddr::from((
        [rest[0], rest[1], rest[2], rest[3]],
        u16::from_be_bytes([rest[4], rest[5]]),
    ));
    let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("udp client");
    (control, client, relay)
}

/// UDP echo backend.
async fn spawn_echo() -> SocketAddr {
    let backend = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("echo");
    let addr = backend.local_addr().expect("addr");
    tokio::spawn(async move {
        let mut buffer = [0u8; 2048];
        while let Ok((length, from)) = backend.recv_from(&mut buffer).await {
            let _ = backend.send_to(&buffer[..length], from).await;
        }
    });
    addr
}

/// UDP sink that never replies: the uplink allocation phase.
async fn spawn_sink() -> SocketAddr {
    let sink = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("sink");
    let addr = sink.local_addr().expect("addr");
    tokio::spawn(async move {
        let mut buffer = [0u8; 2048];
        while sink.recv_from(&mut buffer).await.is_ok() {}
    });
    addr
}

fn target(port: u16) -> Target {
    Target {
        address: VlessAddress::Ipv4(Ipv4Addr::LOCALHOST),
        port,
    }
}

/// One client datagram: SOCKS5 UDP header plus `size` payload bytes.
fn datagram(port: u16, size: usize) -> Vec<u8> {
    let mut datagram = encode_udp_header(&target(port));
    datagram.resize(datagram.len() + size, 0xA5);
    datagram
}

// -- Measurements ------------------------------------------------------------

/// Round-trip result of one payload size.
struct RoundTrip {
    datagrams_per_second: f64,
    p50: Duration,
    p99: Duration,
    cpu_ns: f64,
    allocations: f64,
    lost: u64,
}

/// Sends `count` datagrams in windows of [`WINDOW`] and times every reply
/// against its send instant. The first four payload bytes carry the sequence
/// number, so replies are matched even after a loss; a window that stalls is
/// abandoned and its stall time is subtracted from the throughput wall time.
async fn round_trip(
    client: &UdpSocket,
    relay: SocketAddr,
    backend: SocketAddr,
    size: usize,
    count: usize,
) -> RoundTrip {
    let header = encode_udp_header(&target(backend.port()));
    let mut datagram = vec![0u8; header.len() + size];
    datagram[..header.len()].copy_from_slice(&header);
    datagram[header.len() + 4..].fill(0xA5);
    let mut recv = vec![0u8; size + 64];

    // Warm up: pools, sessions and the echo path.
    for _ in 0..WARMUP {
        client.send_to(&datagram, relay).await.expect("warmup send");
        client.recv_from(&mut recv).await.expect("warmup reply");
    }

    let mut slots: Vec<Option<(u32, Instant)>> = vec![None; WINDOW];
    let mut latencies = Vec::with_capacity(count);
    let mut lost = 0u64;
    let mut stalled = Duration::ZERO;
    let alloc0 = allocations();
    let cpu0 = cpu_seconds();
    let started = Instant::now();
    let mut seq = 0u32;
    while (seq as usize) < count {
        let window = WINDOW.min(count - seq as usize);
        let first = seq;
        for _ in 0..window {
            datagram[header.len()..header.len() + 4].copy_from_slice(&seq.to_be_bytes());
            let now = Instant::now();
            client.send_to(&datagram, relay).await.expect("send");
            slots[seq as usize % WINDOW] = Some((seq, now));
            seq += 1;
        }
        let mut received = 0;
        while received < window {
            match tokio::time::timeout(REPLY_TIMEOUT, client.recv_from(&mut recv)).await {
                Ok(Ok((length, _))) => {
                    black_box(&recv[..length]);
                    if let Ok((_, payload)) = parse_udp_datagram(&recv[..length])
                        && payload.len() >= 4
                    {
                        let reply =
                            u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
                        let slot = &mut slots[reply as usize % WINDOW];
                        if let Some((stored, at)) = *slot
                            && stored == reply
                        {
                            latencies.push(at.elapsed());
                            *slot = None;
                            received += 1;
                        }
                    }
                }
                _ => {
                    lost += (window - received) as u64;
                    stalled += REPLY_TIMEOUT;
                    break;
                }
            }
        }
        // Whatever did not come back is stale: a late reply must not match
        // the next window's sequence numbers.
        for stale in first..first + window as u32 {
            slots[stale as usize % WINDOW] = None;
        }
    }
    let wall = started.elapsed().saturating_sub(stalled);
    let cpu = cpu_seconds() - cpu0;
    RoundTrip {
        datagrams_per_second: count as f64 / wall.as_secs_f64(),
        p50: percentile(latencies.clone(), 0.50),
        p99: percentile(latencies, 0.99),
        cpu_ns: cpu * 1e9 / count as f64,
        allocations: (allocations() - alloc0) as f64 / count as f64,
        lost,
    }
}

/// Uplink-only result: allocations per datagram, pool reuse and misses.
struct Uplink {
    allocations: f64,
    reused: u64,
    missed: u64,
}

/// Uplink allocations: the sink never replies, so the outbound session never
/// allocates a reply and the count covers the SOCKS relay alone.
async fn uplink_allocations(
    client: &UdpSocket,
    relay: SocketAddr,
    sink: SocketAddr,
    size: usize,
    count: usize,
    stats: &Socks5Stats,
) -> Uplink {
    let datagram = datagram(sink.port(), size);
    for _ in 0..WARMUP {
        client.send_to(&datagram, relay).await.expect("warmup send");
    }
    tokio::time::sleep(Duration::from_millis(100)).await;

    let alloc0 = allocations();
    let reused0 = stats.udp_pool_reused.load(Ordering::Relaxed);
    let missed0 = stats.udp_pool_missed.load(Ordering::Relaxed);
    for _ in 0..count {
        client.send_to(&datagram, relay).await.expect("send");
    }
    // Let the sessions drain the queues and recycle their buffers.
    tokio::time::sleep(Duration::from_millis(200)).await;
    Uplink {
        allocations: (allocations() - alloc0) as f64 / count as f64,
        reused: stats.udp_pool_reused.load(Ordering::Relaxed) - reused0,
        missed: stats.udp_pool_missed.load(Ordering::Relaxed) - missed0,
    }
}

fn main() {
    let count: usize = std::env::var("SVWIN_SOCKS_UDP_DATAGRAMS")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(20_000);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async move {
        let stats = Arc::new(Socks5Stats::default());
        let (proxy, shutdown_tx, server) = start_socks(Arc::clone(&stats)).await;
        let echo = spawn_echo().await;
        let sink = spawn_sink().await;
        let (_control, client, relay) = associate(proxy).await;

        println!(
            "| payload B | datagrams/s | p50 | p99 | CPU ns/dgram | allocs/dgram (rtt) | allocs/dgram (uplink) | pool reused/missed | lost |"
        );
        println!("|---:|---:|---:|---:|---:|---:|---:|---:|---:|");
        for size in SIZES {
            let trip = round_trip(&client, relay, echo, size, count).await;
            let uplink = uplink_allocations(&client, relay, sink, size, count, &stats).await;
            println!(
                "| {size} | {:.0} | {:?} | {:?} | {:.0} | {:.3} | {:.3} | {}/{} | {} |",
                trip.datagrams_per_second,
                trip.p50,
                trip.p99,
                trip.cpu_ns,
                trip.allocations,
                uplink.allocations,
                uplink.reused,
                uplink.missed,
                trip.lost
            );
        }

        let _ = shutdown_tx.send(true);
        let _ = server.await;
    });
}
