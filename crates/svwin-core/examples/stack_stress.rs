//! Capacity stress of the userspace netstack: N concurrent TCP connections
//! terminated by [`NetStack`], each relayed to a local echo server, with UDP
//! load mixed in.
//!
//! The tunnel side is an in-memory packet device (the same wire format as
//! `svwin-transport/tests/stack.rs`): one TCP peer connection is handshaken at
//! a time, but every connection stays open, so the measured state is N
//! simultaneous connections. Each accepted stream is relayed to a loopback TCP
//! echo (`--relay-buf` per direction, 64 KiB mirrors
//! `svwin_core::relay::RELAY_BUFFER_SIZE`), and one UDP echo datagram is sent
//! every `--udp-every` connections.
//!
//! Per step it prints: setup wall time, RSS/high-water, process CPU %, TCP
//! accept/drop counters, handshake+echo latency p50/p95/p99, UDP ok/lost, open
//! fds, and RSS after closing everything. Steps run in sequence
//! (`--steps 1000,2000,5000,10000`).
//!
//! Usage:
//!   cargo run -p svwin-core --example stack_stress --release -- \
//!       --steps 1000,2000,5000,10000 --adaptive
//!
//! Flags: `--steps`, `--socket-buf` (default 128 KiB), `--above` (2000),
//! `--low-buf` (16 KiB), `--no-adaptive`, `--relay-buf` (64 KiB),
//! `--udp-every` (100), `--out` (dist/stack-stress.csv).

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use svwin_transport::stack::{
    BufferAdaptation, NetStack, StackConfig, StackHandle, TcpAbortHandle, TcpIncoming,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream as EchoStream};
use tokio::runtime::Runtime;
use tokio::sync::mpsc;
use tokio::time::timeout;

const STACK_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
const PEER_IP: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);
const APP_PORT: u16 = 443;
const UDP_PORT: u16 = 53;
const TIMEOUT: Duration = Duration::from_secs(30);

const TCP_FIN: u8 = 0x01;
const TCP_SYN: u8 = 0x02;
const TCP_ACK: u8 = 0x10;

// ---------------------------------------------------------------------------
// Arguments
// ---------------------------------------------------------------------------

struct Args {
    steps: Vec<usize>,
    socket_buf: usize,
    adaptive: bool,
    above: usize,
    low_buf: usize,
    relay_buf: usize,
    udp_every: usize,
    out: PathBuf,
}

impl Args {
    fn parse() -> Self {
        let argv: Vec<String> = std::env::args().skip(1).collect();
        let flag = |name: &str| -> Option<String> {
            argv.iter()
                .position(|arg| arg == name)
                .and_then(|index| argv.get(index + 1))
                .cloned()
        };
        let steps = flag("--steps")
            .map(|value| {
                value
                    .split(',')
                    .filter_map(|part| part.trim().parse::<usize>().ok())
                    .collect::<Vec<_>>()
            })
            .filter(|steps| !steps.is_empty())
            .unwrap_or_else(|| vec![1000, 2000, 5000, 10000]);
        Self {
            steps,
            socket_buf: flag("--socket-buf")
                .and_then(|v| v.parse().ok())
                .unwrap_or(128 * 1024),
            adaptive: !argv.iter().any(|arg| arg == "--no-adaptive"),
            above: flag("--above").and_then(|v| v.parse().ok()).unwrap_or(2000),
            low_buf: flag("--low-buf")
                .and_then(|v| v.parse().ok())
                .unwrap_or(16 * 1024),
            relay_buf: flag("--relay-buf")
                .and_then(|v| v.parse().ok())
                .unwrap_or(64 * 1024),
            udp_every: flag("--udp-every")
                .and_then(|v| v.parse().ok())
                .unwrap_or(100),
            out: flag("--out")
                .unwrap_or_else(|| "dist/stack-stress.csv".to_string())
                .into(),
        }
    }
}

// ---------------------------------------------------------------------------
// Process metrics
// ---------------------------------------------------------------------------

fn clock_ticks() -> u64 {
    static HZ: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *HZ.get_or_init(|| {
        String::from_utf8_lossy(
            &std::process::Command::new("getconf")
                .arg("CLK_TCK")
                .output()
                .expect("getconf CLK_TCK")
                .stdout,
        )
        .trim()
        .parse()
        .unwrap_or(100)
    })
}

fn cpu_ticks() -> u64 {
    let stat = std::fs::read_to_string("/proc/self/stat").unwrap_or_default();
    let Some(after) = stat.rsplit_once(')').map(|(_, rest)| rest) else {
        return 0;
    };
    let fields: Vec<&str> = after.split_whitespace().collect();
    fields
        .get(11)
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0)
        + fields
            .get(12)
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0)
}

fn rss_kb() -> (u64, u64) {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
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

fn fd_count() -> u64 {
    std::fs::read_dir("/proc/self/fd")
        .map(|entries| entries.filter_map(Result::ok).count() as u64)
        .unwrap_or(0)
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return f64::NAN;
    }
    sorted[(((sorted.len() - 1) as f64) * p).round() as usize]
}

// ---------------------------------------------------------------------------
// Packet construction and parsing
// ---------------------------------------------------------------------------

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
    payload: &[u8],
) -> Vec<u8> {
    let mut segment = vec![0u8; 20];
    segment[0..2].copy_from_slice(&src.port().to_be_bytes());
    segment[2..4].copy_from_slice(&dst.port().to_be_bytes());
    segment[4..8].copy_from_slice(&seq.to_be_bytes());
    segment[8..12].copy_from_slice(&ack.to_be_bytes());
    segment[12] = 5 << 4;
    segment[13] = flags;
    segment[14..16].copy_from_slice(&65535u16.to_be_bytes());
    segment.extend_from_slice(payload);
    let (IpAddr::V4(src_ip), IpAddr::V4(dst_ip)) = (src.ip(), dst.ip()) else {
        panic!("stress harness uses IPv4 only");
    };
    let csum = l4_checksum(src_ip, dst_ip, 6, &segment);
    segment[16..18].copy_from_slice(&csum.to_be_bytes());
    ipv4_packet(src_ip, dst_ip, 6, &segment)
}

fn udp_packet(src: SocketAddr, dst: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut segment = vec![0u8; 8];
    segment[0..2].copy_from_slice(&src.port().to_be_bytes());
    segment[2..4].copy_from_slice(&dst.port().to_be_bytes());
    segment[4..6].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    segment.extend_from_slice(payload);
    let (IpAddr::V4(src_ip), IpAddr::V4(dst_ip)) = (src.ip(), dst.ip()) else {
        panic!("stress harness uses IPv4 only");
    };
    let csum = l4_checksum(src_ip, dst_ip, 17, &segment);
    segment[6..8].copy_from_slice(&csum.to_be_bytes());
    ipv4_packet(src_ip, dst_ip, 17, &segment)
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
    flags: u8,
    payload: Vec<u8>,
    seq: u32,
}

fn tcp_fields(segment: &[u8]) -> TcpFields {
    let header = usize::from(segment[12] >> 4) * 4;
    TcpFields {
        flags: segment[13],
        payload: segment[header..].to_vec(),
        seq: u32::from_be_bytes([segment[4], segment[5], segment[6], segment[7]]),
    }
}

fn udp_fields(segment: &[u8]) -> (u16, Vec<u8>) {
    let src = u16::from_be_bytes([segment[0], segment[1]]);
    (src, segment[8..].to_vec())
}

// ---------------------------------------------------------------------------
// In-memory packet device and harness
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
    ) -> Poll<io::Result<()>> {
        match self.rx.poll_recv(cx) {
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

impl AsyncWrite for PacketDevice {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.tx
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

struct Harness {
    device: PacketDevice,
    handle: StackHandle,
    tcp: mpsc::Receiver<TcpIncoming>,
}

impl Harness {
    fn new(config: StackConfig) -> Self {
        let (stack_device, test_device) = packet_device();
        let handle = NetStack::spawn(stack_device, config);
        let tcp = handle.tcp_incoming().expect("TCP accept queue");
        let mut udp_in = handle.udp_incoming().expect("UDP queue");
        let sender = handle.udp_sender();
        tokio::spawn(async move {
            while let Some((meta, payload)) = udp_in.recv().await {
                let reply = svwin_transport::stack::UdpMeta {
                    src: meta.dst,
                    dst: meta.src,
                };
                if sender.send(reply, payload).await.is_err() {
                    break;
                }
            }
        });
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
            .expect("device read failed");
        buffer.truncate(len);
        buffer
    }

    fn drain(&mut self) {
        while self.device.rx.try_recv().is_ok() {}
    }

    async fn shutdown(self) {
        timeout(TIMEOUT, self.handle.shutdown())
            .await
            .expect("shutdown timed out")
            .expect("shutdown failed");
    }
}

struct Peer {
    src: SocketAddr,
    dst: SocketAddr,
    seq: u32,
    ack: u32,
}

impl Peer {
    fn new(source_port: u16) -> Self {
        Self {
            src: SocketAddr::new(IpAddr::V4(STACK_IP), source_port),
            dst: SocketAddr::new(IpAddr::V4(PEER_IP), APP_PORT),
            seq: 1000,
            ack: 0,
        }
    }

    fn packet(&self, flags: u8, payload: &[u8]) -> Vec<u8> {
        tcp_packet(self.src, self.dst, self.seq, self.ack, flags, payload)
    }

    fn syn(&mut self) -> Vec<u8> {
        let packet = self.packet(TCP_SYN, &[]);
        self.seq = self.seq.wrapping_add(1);
        packet
    }

    fn ack(&self) -> Vec<u8> {
        self.packet(TCP_ACK, &[])
    }

    fn data(&mut self, payload: &[u8]) -> Vec<u8> {
        let packet = self.packet(TCP_ACK, payload);
        self.seq = self.seq.wrapping_add(payload.len() as u32);
        packet
    }

    fn absorb(&mut self, packet: &[u8]) {
        let parsed = parse(packet);
        let fields = tcp_fields(&parsed.payload);
        self.ack = fields
            .seq
            .wrapping_add(fields.payload.len() as u32)
            .wrapping_add(u32::from(fields.flags & TCP_SYN != 0))
            .wrapping_add(u32::from(fields.flags & TCP_FIN != 0));
    }
}

/// Completes one TCP handshake and returns the accepted stream.
async fn handshake(harness: &mut Harness, peer: &mut Peer) -> TcpIncoming {
    harness.send(&peer.syn()).await;
    loop {
        let packet = harness.recv().await;
        let parsed = parse(&packet);
        if parsed.protocol != 6 {
            continue;
        }
        let fields = tcp_fields(&parsed.payload);
        if fields.flags & (TCP_SYN | TCP_ACK) == TCP_SYN | TCP_ACK {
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

/// Waits for `len` bytes of echoed payload from the stack.
async fn recv_echo(harness: &mut Harness, peer: &mut Peer, len: usize) -> Vec<u8> {
    loop {
        let packet = harness.recv().await;
        let parsed = parse(&packet);
        if parsed.protocol != 6 {
            continue;
        }
        let fields = tcp_fields(&parsed.payload);
        peer.absorb(&packet);
        if fields.payload.len() == len {
            harness.send(&peer.ack()).await;
            return fields.payload;
        }
    }
}

/// One UDP echo datagram; `false` when the reply did not come back.
async fn udp_roundtrip(harness: &mut Harness, source_port: u16) -> bool {
    let payload = b"svwin-stress-udp";
    harness
        .send(&udp_packet(
            SocketAddr::new(IpAddr::V4(STACK_IP), source_port),
            SocketAddr::new(IpAddr::V4(STACK_IP), UDP_PORT),
            payload,
        ))
        .await;
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        let Ok(packet) = timeout(deadline - Instant::now(), harness.recv()).await else {
            return false;
        };
        let parsed = parse(&packet);
        if parsed.protocol != 17 {
            continue;
        }
        let (port, data) = udp_fields(&parsed.payload);
        if port == UDP_PORT && data == payload {
            return true;
        }
    }
    false
}

/// Aborts every accepted stream and waits until the stack released them.
async fn close_all(harness: &mut Harness, aborts: &[TcpAbortHandle]) {
    for abort in aborts {
        abort.abort().await;
    }
    let deadline = Instant::now() + TIMEOUT;
    loop {
        let active = harness.handle.stats().tcp_active;
        if active == 0 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "connections did not close: {active} active"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    harness.drain();
}

// ---------------------------------------------------------------------------
// Echo backend
// ---------------------------------------------------------------------------

fn spawn_echo() -> u16 {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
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
                    let (mut read, mut write) = socket.into_split();
                    let _ = tokio::io::copy(&mut read, &mut write).await;
                });
            }
        });
    });
    rx.recv().expect("echo port")
}

// ---------------------------------------------------------------------------
// One step
// ---------------------------------------------------------------------------

struct Row {
    conns: usize,
    setup_s: f64,
    rss_kb: u64,
    hwm_kb: u64,
    cpu_pct: f64,
    accepted: u64,
    dropped: u64,
    p50: f64,
    p95: f64,
    p99: f64,
    udp_ok: u64,
    udp_lost: u64,
    fds: u64,
    rss_closed_kb: u64,
    active_after: u64,
}

async fn run_step(conns: usize, args: &Args, echo_port: u16) -> Row {
    let config = StackConfig {
        max_tcp_sockets: conns + 256,
        tcp_listen_backlog: 16,
        tcp_accept_queue: 256,
        tcp_socket_buf: args.socket_buf,
        adaptive_buffers: args.adaptive.then_some(BufferAdaptation {
            above_conns: args.above,
            socket_buf: args.low_buf,
        }),
        ..StackConfig::default()
    };
    let mut harness = Harness::new(config);
    let hz = clock_ticks();
    let ticks_before = cpu_ticks();
    let started = Instant::now();

    let mut aborts: Vec<TcpAbortHandle> = Vec::with_capacity(conns);
    let mut latencies = Vec::with_capacity(conns);
    let mut udp_ok = 0u64;
    let mut udp_lost = 0u64;
    let payload = [0x5Au8; 256];
    for index in 0..conns {
        let source_port = 10_000u16.wrapping_add(index as u16);
        let mut peer = Peer::new(source_port);
        let connection_started = Instant::now();
        let incoming = handshake(&mut harness, &mut peer).await;
        let mut stream = incoming.stream;
        aborts.push(stream.abort_handle());
        let relay_buf = args.relay_buf;
        tokio::spawn(async move {
            let Ok(mut echo) = EchoStream::connect(("127.0.0.1", echo_port)).await else {
                return;
            };
            if let Err(err) = relay(&mut stream, &mut echo, relay_buf).await
                && !matches!(
                    err.kind(),
                    io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
                )
            {
                eprintln!("relay error: {err}");
            }
        });
        harness.send(&peer.data(&payload)).await;
        let echoed = recv_echo(&mut harness, &mut peer, payload.len()).await;
        assert_eq!(echoed, payload, "echo payload mismatch");
        latencies.push(connection_started.elapsed().as_secs_f64() * 1e3);
        if args.udp_every > 0 && (index + 1) % args.udp_every == 0 {
            if udp_roundtrip(&mut harness, 40_000u16.wrapping_add(index as u16)).await {
                udp_ok += 1;
            } else {
                udp_lost += 1;
            }
        }
    }
    let setup = started.elapsed();
    let ticks = cpu_ticks();
    let cpu_pct = (ticks - ticks_before) as f64 / hz as f64 / setup.as_secs_f64() * 100.0;
    let (rss, hwm) = rss_kb();
    let stats = harness.handle.stats();
    let fds = fd_count();
    latencies.sort_by(|a, b| a.partial_cmp(b).expect("finite"));
    let p50 = percentile(&latencies, 0.5);
    let p95 = percentile(&latencies, 0.95);
    let p99 = percentile(&latencies, 0.99);

    close_all(&mut harness, &aborts).await;
    let active_after = harness.handle.stats().tcp_active;
    // The socket pool returns buffers after its idle timeout.
    tokio::time::sleep(Duration::from_millis(1300)).await;
    let (rss_closed_kb, _) = rss_kb();
    harness.shutdown().await;
    Row {
        conns,
        setup_s: setup.as_secs_f64(),
        rss_kb: rss,
        hwm_kb: hwm,
        cpu_pct,
        accepted: stats.tcp_accepted,
        dropped: stats.tcp_dropped + stats.tcp_syn_dropped,
        p50,
        p95,
        p99,
        udp_ok,
        udp_lost,
        fds,
        rss_closed_kb,
        active_after,
    }
}

async fn relay<A, B>(a: &mut A, b: &mut B, size: usize) -> io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    tokio::io::copy_bidirectional_with_sizes(a, b, size, size).await
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

fn main() {
    let args = Args::parse();
    if let Some(parent) = args.out.parent() {
        std::fs::create_dir_all(parent).expect("create output dir");
    }
    let echo_port = spawn_echo();
    let runtime = Runtime::new().expect("runtime");
    runtime.block_on(async {
        use std::io::Write as _;
        let mut csv = std::fs::File::create(&args.out).expect("create csv");
        csv.write_all(
            b"conns,setup_s,rss_kb,hwm_kb,cpu_pct,accepted,dropped,p50_ms,p95_ms,p99_ms,udp_ok,udp_lost,fds,rss_closed_kb,active_after\n",
        )
        .expect("csv header");
        println!(
            "stack_stress: steps={:?} adaptive={} above={} low_buf={} socket_buf={} relay_buf={}",
            args.steps, args.adaptive, args.above, args.low_buf, args.socket_buf, args.relay_buf
        );
        for &conns in &args.steps {
            let row = run_step(conns, &args, echo_port).await;
            let line = format!(
                "{},{:.2},{},{},{:.1},{},{},{:.2},{:.2},{:.2},{},{},{},{},{}\n",
                row.conns,
                row.setup_s,
                row.rss_kb,
                row.hwm_kb,
                row.cpu_pct,
                row.accepted,
                row.dropped,
                row.p50,
                row.p95,
                row.p99,
                row.udp_ok,
                row.udp_lost,
                row.fds,
                row.rss_closed_kb,
                row.active_after,
            );
            csv.write_all(line.as_bytes()).expect("csv row");
            csv.flush().expect("csv flush");
            print!("{line}");
            std::io::stdout().flush().expect("stdout flush");
            assert_eq!(row.active_after, 0, "leaked connections after close");
        }
    });
}
