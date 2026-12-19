//! Phone data-plane bench: in-memory packet device -> `NetStack` -> relay ->
//! `DirectOutbound` -> loopback TCP server, with a synthetic TCP peer inside
//! the tunnel.
//!
//! Intended for `aarch64-linux-android` (push to `/data/local/tmp` and run);
//! it also runs on the host. Measures Mbit/s and process CPU (utime+stime) for
//! the download direction.
//!
//! Environment: `MB` (payload per run, default 20), `RUNS` (default 3).

use std::hint::black_box;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use svwin_core::outbound::DirectOutbound;
use svwin_core::outbound::Target;
use svwin_core::relay::relay_tcp_to;
use svwin_proto::vless::VlessAddress;
use svwin_transport::protect::NoopProtector;
use svwin_transport::stack::{NetStack, StackConfig, StackHandle, TcpIncoming};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpListener;
use tokio::runtime::Runtime;
use tokio::sync::mpsc;
use tokio::time::timeout;

const STACK_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
const APP_PORT: u16 = 40_000;
const TIMEOUT: Duration = Duration::from_secs(30);

const TCP_FIN: u8 = 0x01;
const TCP_SYN: u8 = 0x02;
const TCP_ACK: u8 = 0x10;

fn checksum(bytes: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let (chunks, remainder) = bytes.as_chunks::<2>();
    for chunk in chunks {
        sum += u32::from(u16::from_be_bytes(*chunk));
    }
    if let [last] = remainder {
        sum += u32::from(*last) << 8;
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn l4_checksum(src: Ipv4Addr, dst: Ipv4Addr, protocol: u8, segment: &[u8]) -> u16 {
    let mut pseudo = Vec::with_capacity(12 + segment.len());
    pseudo.extend_from_slice(&src.octets());
    pseudo.extend_from_slice(&dst.octets());
    pseudo.push(0);
    pseudo.push(protocol);
    pseudo.extend_from_slice(&(segment.len() as u16).to_be_bytes());
    pseudo.extend_from_slice(segment);
    checksum(&pseudo)
}

fn ipv4_packet(src: Ipv4Addr, dst: Ipv4Addr, protocol: u8, payload: &[u8]) -> Vec<u8> {
    let total = 20 + payload.len();
    let mut packet = vec![0u8; total];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    packet[4..6].copy_from_slice(&1u16.to_be_bytes());
    packet[8] = 64;
    packet[9] = protocol;
    packet[12..16].copy_from_slice(&src.octets());
    packet[16..20].copy_from_slice(&dst.octets());
    let header = checksum(&packet[..20]);
    packet[10..12].copy_from_slice(&header.to_be_bytes());
    packet[20..].copy_from_slice(payload);
    packet
}

fn tcp_packet(
    src: SocketAddr,
    dst: SocketAddr,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    payload: &[u8],
) -> Vec<u8> {
    let (IpAddr::V4(src_ip), IpAddr::V4(dst_ip)) = (src.ip(), dst.ip()) else {
        panic!("bench uses IPv4 only");
    };
    let mut segment = vec![0u8; 20];
    segment[0..2].copy_from_slice(&src.port().to_be_bytes());
    segment[2..4].copy_from_slice(&dst.port().to_be_bytes());
    segment[4..8].copy_from_slice(&seq.to_be_bytes());
    segment[8..12].copy_from_slice(&ack.to_be_bytes());
    segment[12] = 5 << 4;
    segment[13] = flags;
    segment[14..16].copy_from_slice(&window.to_be_bytes());
    segment.extend_from_slice(payload);
    let csum = l4_checksum(src_ip, dst_ip, 6, &segment);
    segment[16..18].copy_from_slice(&csum.to_be_bytes());
    ipv4_packet(src_ip, dst_ip, 6, &segment)
}

struct Parsed {
    protocol: u8,
    payload: Vec<u8>,
}

fn parse(packet: &[u8]) -> Parsed {
    let ihl = usize::from(packet[0] & 0x0f) * 4;
    let total = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    Parsed {
        protocol: packet[9],
        payload: packet[ihl..total].to_vec(),
    }
}

struct TcpFields {
    seq: u32,
    flags: u8,
    payload: Vec<u8>,
}

fn tcp_fields(segment: &[u8]) -> TcpFields {
    let header = usize::from(segment[12] >> 4) * 4;
    TcpFields {
        seq: u32::from_be_bytes([segment[4], segment[5], segment[6], segment[7]]),
        flags: segment[13],
        payload: segment[header..].to_vec(),
    }
}

struct BenchDevice {
    incoming: mpsc::UnboundedReceiver<Bytes>,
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

fn packet_device() -> (BenchDevice, BenchDevice) {
    let (to_stack_tx, to_stack_rx) = mpsc::unbounded_channel();
    let (from_stack_tx, from_stack_rx) = mpsc::unbounded_channel();
    (
        BenchDevice {
            incoming: to_stack_rx,
            outgoing: from_stack_tx,
        },
        BenchDevice {
            incoming: from_stack_rx,
            outgoing: to_stack_tx,
        },
    )
}

struct Harness {
    device: BenchDevice,
    handle: StackHandle,
    tcp: mpsc::Receiver<TcpIncoming>,
}

impl Harness {
    fn new() -> Self {
        let (stack_device, test_device) = packet_device();
        let handle = NetStack::spawn(stack_device, StackConfig::default());
        let tcp = handle.tcp_incoming().expect("TCP accept queue");
        Self {
            device: test_device,
            handle,
            tcp,
        }
    }

    async fn send(&mut self, packet: &[u8]) {
        self.device.write_all(packet).await.expect("device write");
    }

    async fn recv(&mut self) -> Vec<u8> {
        let mut buffer = vec![0u8; 2048];
        let len = timeout(TIMEOUT, self.device.read(&mut buffer))
            .await
            .expect("timed out waiting for a packet")
            .expect("device read");
        buffer.truncate(len);
        buffer
    }

    async fn shutdown(self) {
        timeout(TIMEOUT, self.handle.shutdown())
            .await
            .expect("shutdown timed out")
            .expect("shutdown failed");
    }
}

struct TcpPeer {
    src: SocketAddr,
    dst: SocketAddr,
    seq: u32,
    ack: u32,
}

impl TcpPeer {
    fn new(dst_port: u16) -> Self {
        Self {
            src: SocketAddr::new(IpAddr::V4(STACK_IP), APP_PORT),
            dst: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), dst_port),
            seq: 1000,
            ack: 0,
        }
    }

    fn packet(&self, flags: u8, payload: &[u8]) -> Vec<u8> {
        tcp_packet(
            self.src, self.dst, self.seq, self.ack, flags, 65535, payload,
        )
    }

    fn syn(&mut self) -> Vec<u8> {
        let packet = self.packet(TCP_SYN, &[]);
        self.seq = self.seq.wrapping_add(1);
        packet
    }

    fn ack(&self) -> Vec<u8> {
        self.packet(TCP_ACK, &[])
    }

    /// Consumes a segment from the stack and returns its payload length.
    fn absorb(&mut self, packet: &[u8]) -> usize {
        let segment = parse(packet).payload;
        let fields = tcp_fields(&segment);
        self.ack = fields
            .seq
            .wrapping_add(fields.payload.len() as u32)
            .wrapping_add(u32::from(fields.flags & TCP_SYN != 0))
            .wrapping_add(u32::from(fields.flags & TCP_FIN != 0));
        fields.payload.len()
    }
}

async fn handshake(harness: &mut Harness, peer: &mut TcpPeer) -> TcpIncoming {
    harness.send(&peer.syn()).await;
    loop {
        let packet = harness.recv().await;
        if parse(&packet).protocol != 6 {
            continue;
        }
        let segment = parse(&packet).payload;
        if tcp_fields(&segment).flags & (TCP_SYN | TCP_ACK) == TCP_SYN | TCP_ACK {
            peer.absorb(&packet);
            break;
        }
    }
    harness.send(&peer.ack()).await;
    timeout(TIMEOUT, harness.tcp.recv())
        .await
        .expect("accept timed out")
        .expect("accept queue closed")
}

fn proc_cpu_ticks() -> u64 {
    let stat = std::fs::read_to_string("/proc/self/stat").expect("proc stat");
    // Field 14 and 15 (1-based) after the comm field, which may contain spaces.
    let after = stat.rsplit_once(')').expect("comm").1;
    let fields: Vec<&str> = after.split_whitespace().collect();
    // fields[0] is state (field 3); utime is field 14 -> index 11, stime -> 12.
    fields[11].parse::<u64>().expect("utime") + fields[12].parse::<u64>().expect("stime")
}

const HZ: u64 = 100;

/// One run: returns (Mbit/s, CPU percent of one core).
async fn run_once(payload: usize) -> (f64, f64) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("server bind");
    let server_port = listener.local_addr().expect("addr").port();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("accept");
        let chunk = vec![0x5Au8; 64 * 1024];
        let mut sent = 0;
        while sent < payload {
            let end = (sent + chunk.len()).min(payload);
            socket
                .write_all(&chunk[..end - sent])
                .await
                .expect("server write");
            sent = end;
        }
        socket.shutdown().await.ok();
    });

    let mut harness = Harness::new();
    let mut peer = TcpPeer::new(443);
    let incoming = handshake(&mut harness, &mut peer).await;
    let target = Target {
        address: VlessAddress::Ipv4(Ipv4Addr::LOCALHOST),
        port: server_port,
    };
    let outbound = DirectOutbound::new(Arc::new(NoopProtector));
    let relay = tokio::spawn(async move { relay_tcp_to(incoming, target, &outbound).await });

    let cpu_start = proc_cpu_ticks();
    let started = Instant::now();
    let mut received = 0usize;
    while received < payload {
        let packet = harness.recv().await;
        if parse(&packet).protocol != 6 {
            continue;
        }
        let segment = parse(&packet).payload;
        let fields = tcp_fields(&segment);
        if !fields.payload.is_empty() {
            received += fields.payload.len();
        }
        peer.absorb(&packet);
        if !fields.payload.is_empty() || fields.flags & TCP_FIN != 0 {
            harness.send(&peer.ack()).await;
        }
        black_box(&fields.payload);
    }
    let elapsed = started.elapsed();
    let cpu_ticks = proc_cpu_ticks() - cpu_start;

    // Half-close from the peer so `copy_bidirectional` sees EOF on the
    // tunnel side and the relay can finish.
    let fin = peer.packet(TCP_FIN | TCP_ACK, &[]);
    harness.send(&fin).await;
    let relayed = timeout(TIMEOUT, relay).await.expect("relay timeout");
    let _ = relayed.expect("relay join");
    timeout(TIMEOUT, server)
        .await
        .expect("server timeout")
        .expect("server join");
    harness.shutdown().await;

    let mbit = (payload as f64 * 8.0) / elapsed.as_secs_f64() / 1e6;
    let cpu = (cpu_ticks as f64 / HZ as f64) / elapsed.as_secs_f64() * 100.0;
    (mbit, cpu)
}

fn median(values: &mut [f64]) -> f64 {
    values.sort_by(|a, b| a.partial_cmp(b).expect("finite"));
    values[values.len() / 2]
}

fn main() {
    let mb: usize = std::env::var("MB")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(20);
    let runs: usize = std::env::var("RUNS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(3);
    let payload = mb * 1024 * 1024;

    let runtime = Runtime::new().expect("runtime");
    // Warmup: page cache, JIT-less but allocator and kernel paths warm up.
    let _ = runtime.block_on(run_once(2 * 1024 * 1024));

    let mut mbits = Vec::new();
    let mut cpus = Vec::new();
    for run in 0..runs {
        let (mbit, cpu) = runtime.block_on(run_once(payload));
        println!("run {run}: {mbit:.1} Mbit/s  CPU {cpu:.0}%");
        mbits.push(mbit);
        cpus.push(cpu);
    }
    println!(
        "median: {:.1} Mbit/s  CPU {:.0}%  ({} MiB x {})",
        median(&mut mbits),
        median(&mut cpus),
        mb,
        runs
    );
}
