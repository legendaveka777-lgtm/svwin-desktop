//! Idle wakeup measurement for the netstack loop (T226).
//!
//! Spawns a real [`NetStack`] over an in-memory packet device and measures,
//! over a quiet window: `poll_rounds` delta (stack-loop iterations == timer
//! expiries that reached the loop), voluntary/involuntary context switches
//! from `/proc/self/status`, and process CPU ticks from `/proc/self/stat`.
//!
//! Modes:
//! - `empty <secs>` — stack with no sockets at all.
//! - `udp <secs>` — one bound UDP socket (one sent datagram), then silence:
//!   the maintenance/reap timer is the periodic wakeup under test.
//! - `echo <n>` — UDP roundtrip through the stack (peer packet in, datagram
//!   to `udp_incoming`, answer back out to the peer device), sequential;
//!   prints p50/p99 latency and guards the active-path latency.
//!
//! Run: `cargo run --release -p svwin-transport --example idle_wakeups -- udp 60`

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use svwin_transport::stack::{NetStack, StackConfig, UdpMeta};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::mpsc;

const STACK_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
const REMOTE_IP: Ipv4Addr = Ipv4Addr::new(8, 8, 8, 8);

// ---------------------------------------------------------------------------
// In-memory packet device (same shape as tests/stack.rs)
// ---------------------------------------------------------------------------

struct PacketDevice {
    rx: mpsc::UnboundedReceiver<Bytes>,
    tx: mpsc::UnboundedSender<Bytes>,
}

impl AsyncRead for PacketDevice {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(packet)) => {
                if packet.len() > buf.remaining() {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "packet does not fit into the read buffer",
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

impl AsyncWrite for PacketDevice {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        self.tx
            .send(Bytes::copy_from_slice(buf))
            .map_err(|_| std::io::Error::from(std::io::ErrorKind::BrokenPipe))?;
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

fn packet_device() -> (PacketDevice, PacketDevice) {
    let (to_stack_tx, to_stack_rx) = mpsc::unbounded_channel();
    let (from_stack_tx, from_stack_rx) = mpsc::unbounded_channel();
    (
        PacketDevice {
            rx: to_stack_rx,
            tx: from_stack_tx,
        },
        PacketDevice {
            rx: from_stack_rx,
            tx: to_stack_tx,
        },
    )
}

// ---------------------------------------------------------------------------
// Process counters
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Default)]
struct ProcCounters {
    voluntary: u64,
    involuntary: u64,
    cpu_ticks: u64,
}

fn proc_counters() -> ProcCounters {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let grab = |key: &str| -> u64 {
        status
            .lines()
            .find(|line| line.starts_with(key))
            .and_then(|line| line[key.len()..].split_whitespace().next())
            .and_then(|value| value.parse().ok())
            .unwrap_or(0)
    };
    let stat = std::fs::read_to_string("/proc/self/stat").unwrap_or_default();
    // utime/stime are fields 14/15; comm (field 2) may contain spaces, so
    // index relative to the final ')': fields[0] there is state (field 3),
    // hence utime is index 11 and stime index 12.
    let cpu_ticks = stat
        .rsplit(')')
        .next()
        .and_then(|tail| {
            let fields: Vec<&str> = tail.split_whitespace().collect();
            let utime: u64 = fields.get(11)?.parse().ok()?;
            let stime: u64 = fields.get(12)?.parse().ok()?;
            Some(utime + stime)
        })
        .unwrap_or(0);
    ProcCounters {
        voluntary: grab("voluntary_ctxt_switches:"),
        involuntary: grab("nonvoluntary_ctxt_switches:"),
        cpu_ticks,
    }
}

// ---------------------------------------------------------------------------
// IPv4/UDP crafting for the echo mode
// ---------------------------------------------------------------------------

fn checksum(bytes: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let (chunks, remainder) = bytes.as_chunks::<2>();
    for chunk in chunks {
        sum += u32::from(u16::from_be_bytes(*chunk));
    }
    if let [byte] = remainder {
        sum += u32::from(*byte) << 8;
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn udp_packet(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = 8 + payload.len();
    let mut udp = Vec::with_capacity(udp_len);
    udp.extend_from_slice(&src_port.to_be_bytes());
    udp.extend_from_slice(&dst_port.to_be_bytes());
    udp.extend_from_slice(&(udp_len as u16).to_be_bytes());
    udp.extend_from_slice(&[0, 0]);
    udp.extend_from_slice(payload);
    let mut pseudo = Vec::with_capacity(12 + udp_len);
    pseudo.extend_from_slice(&src_ip.octets());
    pseudo.extend_from_slice(&dst_ip.octets());
    pseudo.push(0);
    pseudo.push(17);
    pseudo.extend_from_slice(&(udp_len as u16).to_be_bytes());
    pseudo.extend_from_slice(&udp);
    let sum = checksum(&pseudo);
    udp[6..8].copy_from_slice(&sum.to_be_bytes());

    let total = 20 + udp_len;
    let mut packet = Vec::with_capacity(total);
    packet.push(0x45);
    packet.push(0);
    packet.extend_from_slice(&(total as u16).to_be_bytes());
    packet.extend_from_slice(&[0, 0, 0, 0]);
    packet.push(64);
    packet.push(17);
    packet.extend_from_slice(&[0, 0]);
    packet.extend_from_slice(&src_ip.octets());
    packet.extend_from_slice(&dst_ip.octets());
    let sum = checksum(&packet);
    packet[10..12].copy_from_slice(&sum.to_be_bytes());
    packet.extend_from_slice(&udp);
    packet
}

fn percentile(mut samples: Vec<Duration>, pct: f64) -> Duration {
    samples.sort();
    let index = ((samples.len() as f64 * pct).ceil() as usize).saturating_sub(1);
    samples[index.min(samples.len() - 1)]
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mode = args.get(1).map(String::as_str).unwrap_or("udp");
    let amount: u64 = args.get(2).and_then(|v| v.parse().ok()).unwrap_or(60);

    let (stack_device, mut peer) = packet_device();
    let handle = NetStack::spawn(stack_device, StackConfig::default());
    let mut udp_in = handle.udp_incoming().expect("udp queue available once");
    let stats = handle.stats_handle();

    if mode == "echo" {
        let n = amount.max(1) as usize;
        let mut samples = Vec::with_capacity(n);
        let mut buf = vec![0u8; 65536];
        // Warm up (first datagram binds the socket, routes settle).
        for _ in 0..10 {
            run_echo(&mut peer, &handle, &mut udp_in, &mut buf).await;
        }
        for _ in 0..n {
            let started = Instant::now();
            run_echo(&mut peer, &handle, &mut udp_in, &mut buf).await;
            samples.push(started.elapsed());
        }
        println!(
            "echo n={} p50={:?} p99={:?} max={:?}",
            n,
            percentile(samples.clone(), 0.50),
            percentile(samples.clone(), 0.99),
            samples.iter().max().copied().unwrap_or_default()
        );
        handle.shutdown().await.expect("shutdown");
        return;
    }

    // Idle modes: drain whatever the stack sends so its writer never stalls.
    let drain = tokio::spawn(async move {
        let mut buf = vec![0u8; 65536];
        loop {
            match peer.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
    });

    if mode == "udp" {
        // One datagram out of the stack binds a UDP socket for its source
        // port; that socket then sits idle for the whole window.
        let meta = UdpMeta {
            src: SocketAddr::new(IpAddr::V4(STACK_IP), 53_001),
            dst: SocketAddr::new(IpAddr::V4(REMOTE_IP), 53),
        };
        handle
            .udp_send(meta, Bytes::from_static(b"query"))
            .await
            .expect("udp send");
    }
    tokio::time::sleep(Duration::from_millis(200)).await;

    let before_stats = stats.snapshot();
    let before = proc_counters();
    let wall = Instant::now();
    tokio::time::sleep(Duration::from_secs(amount)).await;
    let elapsed = wall.elapsed();
    let after_stats = stats.snapshot();
    let after = proc_counters();

    let poll_rounds = after_stats.poll_rounds - before_stats.poll_rounds;
    let voluntary = after.voluntary - before.voluntary;
    let involuntary = after.involuntary - before.involuntary;
    let cpu_ticks = after.cpu_ticks - before.cpu_ticks;
    println!("mode={mode} window={:.3}s", elapsed.as_secs_f64());
    println!(
        "udp_sockets={} tcp_active={}",
        after_stats.udp_sockets, after_stats.tcp_active
    );
    println!(
        "poll_rounds={} ({:.3}/s)",
        poll_rounds,
        poll_rounds as f64 / elapsed.as_secs_f64()
    );
    println!(
        "ctx_switches voluntary={} involuntary={} ({:.3}/s total)",
        voluntary,
        involuntary,
        (voluntary + involuntary) as f64 / elapsed.as_secs_f64()
    );
    // USER_HZ is 100 on Linux x86_64/arm64 in practice.
    println!(
        "cpu_ticks={} approx_cpu={:.4}% (1 tick = 10ms)",
        cpu_ticks,
        cpu_ticks as f64 * 10.0 / elapsed.as_millis() as f64
    );

    handle.shutdown().await.expect("shutdown");
    drain.abort();
}

async fn run_echo(
    peer: &mut PacketDevice,
    handle: &svwin_transport::stack::StackHandle,
    udp_in: &mut mpsc::Receiver<(UdpMeta, Bytes)>,
    buf: &mut [u8],
) {
    // Same direction as tests/stack.rs::udp_roundtrip: an app packet
    // (src = stack IP) arriving from the device, answered back to it.
    let packet = udp_packet(STACK_IP, 40_000, REMOTE_IP, 5353, b"ping");
    peer.write_all(&packet).await.expect("peer write");
    let (meta, payload) = match tokio::time::timeout(Duration::from_secs(5), udp_in.recv()).await {
        Ok(Some(pair)) => pair,
        other => panic!(
            "echo delivery failed: {other:?}; stats={:?}",
            handle.stats()
        ),
    };
    assert_eq!(&payload[..], b"ping");
    let reply = UdpMeta {
        src: meta.dst,
        dst: meta.src,
    };
    handle.udp_send(reply, payload).await.expect("udp reply");
    let read = tokio::time::timeout(Duration::from_secs(5), peer.read(buf))
        .await
        .expect("echo packet timed out")
        .expect("peer read");
    assert!(read > 28, "reply packet too short: {read}");
}
