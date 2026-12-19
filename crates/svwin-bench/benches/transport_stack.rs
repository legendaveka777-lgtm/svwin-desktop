//! Микробенчмарки горячего пути userspace-стека: TCP roundtrip через
//! in-memory TUN, accept+relay до echo и UDP roundtrip.
//!
//! Пакетное устройство сохраняет границы IP-пакетов (как TUN): один read -
//! один пакет. Пир внутри туннеля говорит сырыми TCP-сегментами, поэтому в
//! замер входит весь путь smoltcp: handshake, приём/отдача данных, ACK-и и
//! окна. Для relay-бенча принятый `TcpStream` соединяется через
//! `copy_bidirectional` с echo-дуплексом - это тот же примитив, что в
//! `svwin_core::relay`.

use std::hint::black_box;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use svwin_core::relay::{SessionStats, copy_relay, serve_dns_tcp};
use svwin_transport::dns::{DnsConfig, DnsResolver};
use svwin_transport::protect::NoopProtector;
use svwin_transport::stack::{NetStack, StackConfig, StackHandle, TcpIncoming, TcpStream, UdpMeta};
use tokio::io::{
    AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf, copy_bidirectional,
    duplex,
};
use tokio::net::{TcpListener, TcpStream as IoStream};
use tokio::runtime::Runtime;
use tokio::sync::mpsc;
use tokio::time::timeout;

const STACK_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
const APP_PORT: u16 = 40_000;
const TIMEOUT: Duration = Duration::from_secs(10);
/// Максимальный TCP payload сегмента, который шлёт пир (MTU 1500 - заголовки).
const MSS: usize = 1300;
/// Сколько байт пир шлёт без паузы: стек успевает разгрузить smoltcp-буфер.
const BATCH: usize = 8 * 1024;
/// Итерации разогрева перед замером baseline (не входят в числа).
const BASELINE_WARMUP: usize = 10;
/// Фиксированное число итераций baseline: без sleep-ов и без подстройки под время.
const BASELINE_ITERATIONS: usize = 200;
/// Разогрев timed-прогона relay (не входит в числа).
const THROUGHPUT_WARMUP: Duration = Duration::from_secs(10);
/// Окно замера timed-прогона relay.
const THROUGHPUT_MEASURE: Duration = Duration::from_secs(30);

const TCP_FIN: u8 = 0x01;
const TCP_SYN: u8 = 0x02;
const TCP_ACK: u8 = 0x10;

// ---------------------------------------------------------------------------
// Пакеты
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
    segment[14..16].copy_from_slice(&65535u16.to_be_bytes());
    segment.extend_from_slice(payload);
    let csum = l4_checksum(src_ip, dst_ip, 6, &segment);
    segment[16..18].copy_from_slice(&csum.to_be_bytes());
    ipv4_packet(src_ip, dst_ip, 6, &segment)
}

fn udp_packet(src: SocketAddr, dst: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let (IpAddr::V4(src_ip), IpAddr::V4(dst_ip)) = (src.ip(), dst.ip()) else {
        panic!("bench uses IPv4 only");
    };
    let length = 8 + payload.len();
    let mut segment = vec![0u8; 8];
    segment[0..2].copy_from_slice(&src.port().to_be_bytes());
    segment[2..4].copy_from_slice(&dst.port().to_be_bytes());
    segment[4..6].copy_from_slice(&(length as u16).to_be_bytes());
    segment.extend_from_slice(payload);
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
}

fn tcp_fields(segment: &[u8]) -> TcpFields {
    let header = usize::from(segment[12] >> 4) * 4;
    TcpFields {
        flags: segment[13],
        payload: segment[header..].to_vec(),
    }
}

// ---------------------------------------------------------------------------
// In-memory TUN
// ---------------------------------------------------------------------------

/// In-memory packet device: один read - один целый IP-пакет.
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

    fn try_recv(&mut self) -> Option<Vec<u8>> {
        self.device
            .incoming
            .try_recv()
            .ok()
            .map(|packet| packet.to_vec())
    }

    async fn shutdown(self) {
        timeout(TIMEOUT, self.handle.shutdown())
            .await
            .expect("shutdown timed out")
            .expect("shutdown failed");
    }
}

// ---------------------------------------------------------------------------
// TCP-пир внутри туннеля
// ---------------------------------------------------------------------------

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
        let segment = parse(packet).payload;
        let header = usize::from(segment[12] >> 4) * 4;
        let seq = u32::from_be_bytes([segment[4], segment[5], segment[6], segment[7]]);
        let flags = segment[13];
        let payload = segment.len() - header;
        self.ack = seq
            .wrapping_add(payload as u32)
            .wrapping_add(u32::from(flags & TCP_SYN != 0))
            .wrapping_add(u32::from(flags & TCP_FIN != 0));
    }
}

async fn handshake(harness: &mut Harness, peer: &mut TcpPeer) -> TcpIncoming {
    harness.send(&peer.syn()).await;
    let synack = loop {
        let packet = harness.recv().await;
        if parse(&packet).protocol != 6 {
            continue;
        }
        let fields = tcp_fields(&parse(&packet).payload);
        if fields.flags & (TCP_SYN | TCP_ACK) == TCP_SYN | TCP_ACK {
            break packet;
        }
    };
    peer.absorb(&synack);
    harness.send(&peer.ack()).await;
    timeout(TIMEOUT, harness.tcp.recv())
        .await
        .expect("accept timed out")
        .expect("accept queue closed")
}

fn setup_tcp(runtime: &Runtime, port: u16) -> (Harness, TcpPeer, TcpStream) {
    runtime.block_on(async {
        let mut harness = Harness::new();
        let mut peer = TcpPeer::new(port);
        let incoming = handshake(&mut harness, &mut peer).await;
        (harness, peer, incoming.stream)
    })
}

/// Забирает всё, что стек уже отправил, и учитывает ACK-и (окно/подтверждения).
async fn drain_acks(harness: &mut Harness, peer: &mut TcpPeer) {
    while let Some(packet) = harness.try_recv() {
        if parse(&packet).protocol == 6 {
            peer.absorb(&packet);
        }
    }
}

/// Полный TCP roundtrip: пир шлёт `payload`, приложение читает его из
/// `TcpStream`, пишет обратно, пир получает и подтверждает.
async fn tcp_roundtrip(
    harness: &mut Harness,
    peer: &mut TcpPeer,
    stream: &mut TcpStream,
    payload: &[u8],
) {
    // Пир -> приложение, батчами: читаем ровно отправленное, чтобы
    // smoltcp-буфер не переполнился и окно не закрылось.
    let mut offset = 0;
    while offset < payload.len() {
        let end = (offset + BATCH).min(payload.len());
        for chunk in payload[offset..end].chunks(MSS) {
            harness.send(&peer.data(chunk)).await;
        }
        let mut received = vec![0u8; end - offset];
        timeout(TIMEOUT, stream.read_exact(&mut received))
            .await
            .expect("stream read timed out")
            .expect("stream read");
        black_box(&received);
        offset = end;
        drain_acks(harness, peer).await;
    }

    // Приложение -> пир: пишем батч и вычитываем эхо из устройства,
    // подтверждая каждый сегмент.
    let mut echoed = 0;
    let mut sent = 0;
    while sent < payload.len() {
        let end = (sent + BATCH).min(payload.len());
        stream
            .write_all(&payload[sent..end])
            .await
            .expect("stream write");
        sent = end;
        while echoed < sent {
            let packet = harness.recv().await;
            if parse(&packet).protocol != 6 {
                continue;
            }
            let fields = tcp_fields(&parse(&packet).payload);
            peer.absorb(&packet);
            if !fields.payload.is_empty() {
                echoed += fields.payload.len();
                harness.send(&peer.ack()).await;
            }
        }
    }
    black_box(echoed);
}

fn bench_tcp_roundtrip(c: &mut Criterion) {
    let runtime = Runtime::new().expect("runtime");
    let payload_1k = vec![0xA5u8; 1024];
    let payload_64k = vec![0x5Au8; 64 * 1024];
    let (mut harness, mut peer, mut stream) = setup_tcp(&runtime, 443);
    let mut group = c.benchmark_group("transport_stack_tcp_roundtrip");
    group.sample_size(20);

    group.throughput(Throughput::Bytes(payload_1k.len() as u64));
    group.bench_function("1k", |b| {
        b.iter(|| {
            runtime.block_on(tcp_roundtrip(
                &mut harness,
                &mut peer,
                &mut stream,
                black_box(&payload_1k),
            ))
        })
    });

    group.throughput(Throughput::Bytes(payload_64k.len() as u64));
    group.bench_function("64k", |b| {
        b.iter(|| {
            runtime.block_on(tcp_roundtrip(
                &mut harness,
                &mut peer,
                &mut stream,
                black_box(&payload_64k),
            ))
        })
    });
    group.finish();
    runtime.block_on(harness.shutdown());
}

// ---------------------------------------------------------------------------
// accept + relay до echo
// ---------------------------------------------------------------------------

async fn echo(mut side: DuplexStream) {
    let mut buffer = vec![0u8; 16 * 1024];
    loop {
        match side.read(&mut buffer).await {
            Ok(0) | Err(_) => break,
            Ok(read) => {
                if side.write_all(&buffer[..read]).await.is_err() {
                    break;
                }
            }
        }
    }
}

/// Гонит `payload` через принятый TCP-поток в relay (`copy_bidirectional`) и
/// echo обратно, подтверждая принятые сегменты. Возвращает число отправленных
/// пиром data-сегментов (единица «пакета» в отчёте baseline).
async fn relay_echo_roundtrip(harness: &mut Harness, peer: &mut TcpPeer, payload: &[u8]) -> usize {
    let mut packets = 0;
    let mut echoed = 0;
    let mut sent = 0;
    while sent < payload.len() {
        let end = (sent + BATCH).min(payload.len());
        for chunk in payload[sent..end].chunks(MSS) {
            harness.send(&peer.data(chunk)).await;
            packets += 1;
        }
        sent = end;
        while echoed < sent {
            let packet = harness.recv().await;
            if parse(&packet).protocol != 6 {
                continue;
            }
            let fields = tcp_fields(&parse(&packet).payload);
            peer.absorb(&packet);
            if !fields.payload.is_empty() {
                echoed += fields.payload.len();
                harness.send(&peer.ack()).await;
            }
        }
    }
    black_box(echoed);
    packets
}

fn bench_relay_echo(c: &mut Criterion) {
    let runtime = Runtime::new().expect("runtime");
    let payload = vec![0x3Cu8; 64 * 1024];
    let (mut harness, mut peer, stream) = setup_tcp(&runtime, 8443);
    let (relay_side, echo_side) = duplex(64 * 1024);
    let echo_task = runtime.spawn(echo(echo_side));
    let relay_task = runtime.spawn(async move {
        let mut stream = stream;
        let mut relay_side = relay_side;
        copy_bidirectional(&mut stream, &mut relay_side).await
    });

    let mut group = c.benchmark_group("transport_stack_relay_echo");
    group.sample_size(20);
    group.throughput(Throughput::Bytes(payload.len() as u64));
    group.bench_function("64k", |b| {
        b.iter(|| runtime.block_on(relay_echo_roundtrip(&mut harness, &mut peer, &payload)))
    });
    group.finish();
    relay_task.abort();
    echo_task.abort();
    runtime.block_on(harness.shutdown());
}

/// Детерминированный baseline: фиксированное число 64 KiB roundtrip-ов через
/// stack + relay + echo, затем MiB/s, pps и p50/p99 латентности в stdout.
///
/// Не регистрирует criterion-бенчмарк: его задача - напечатать числа один раз.
/// Запуск: `cargo bench --bench transport_stack -- relay_baseline`.
fn bench_relay_baseline(_c: &mut Criterion) {
    let runtime = Runtime::new().expect("runtime");
    let payload = vec![0x3Cu8; 64 * 1024];
    let (mut harness, mut peer, stream) = setup_tcp(&runtime, 8443);
    let (relay_side, echo_side) = duplex(64 * 1024);
    let echo_task = runtime.spawn(echo(echo_side));
    let relay_task = runtime.spawn(async move {
        let mut stream = stream;
        let mut relay_side = relay_side;
        copy_bidirectional(&mut stream, &mut relay_side).await
    });

    runtime.block_on(async {
        for _ in 0..BASELINE_WARMUP {
            relay_echo_roundtrip(&mut harness, &mut peer, &payload).await;
        }
        let mut samples = Vec::with_capacity(BASELINE_ITERATIONS);
        let mut packets = 0usize;
        let total_start = Instant::now();
        for _ in 0..BASELINE_ITERATIONS {
            let start = Instant::now();
            packets += relay_echo_roundtrip(&mut harness, &mut peer, &payload).await;
            samples.push(start.elapsed());
        }
        let total = total_start.elapsed();

        let bytes = payload.len() * BASELINE_ITERATIONS;
        let mib = bytes as f64 / (1024.0 * 1024.0);
        let seconds = total.as_secs_f64();
        samples.sort_unstable();
        let percentile = |p: usize| {
            let index = (samples.len() - 1) * p / 100;
            samples[index]
        };
        println!("relay_baseline: {BASELINE_ITERATIONS} x 64 KiB = {mib:.1} MiB in {seconds:.3} s");
        println!(
            "relay_baseline: {:.1} MiB/s, {:.0} packets/s ({} data segments)",
            mib / seconds,
            packets as f64 / seconds,
            packets
        );
        println!(
            "relay_baseline: p50 {:.3} ms, p99 {:.3} ms per 64 KiB roundtrip",
            percentile(50).as_secs_f64() * 1e3,
            percentile(99).as_secs_f64() * 1e3
        );
    });
    relay_task.abort();
    echo_task.abort();
    runtime.block_on(harness.shutdown());
}

/// Поле `field` из `/proc/self/status` в КиБ (например `VmHWM`).
fn proc_status_kib(field: &str) -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = status.lines().find(|line| line.starts_with(field))?;
    line.split_whitespace().nth(1)?.parse().ok()
}

/// CPU-время процесса в наносекундах из `/proc/self/schedstat`
/// (первое поле - время на CPU, без привязки к HZ).
fn proc_cpu_ns() -> Option<u64> {
    let schedstat = std::fs::read_to_string("/proc/self/schedstat").ok()?;
    schedstat.split_whitespace().next()?.parse().ok()
}

/// Каким циклом гонять relay в timed-прогоне.
#[derive(Clone, Copy)]
enum RelayMode {
    /// `svwin_core::relay::copy_relay` - цикл duplex, изменённый в T119.
    Svwin,
    /// `tokio::io::copy_bidirectional` - baseline T303 для сравнения.
    Tokio,
    /// T171: два направления в отдельных задачах на split-половинах.
    Split,
    /// T171: два направления как два future в одной задаче (`join!`).
    Join,
}

impl RelayMode {
    fn from_env() -> Self {
        match std::env::var("SVWIN_RELAY_MODE").as_deref() {
            Ok("tokio") => Self::Tokio,
            Ok("split") => Self::Split,
            Ok("join") => Self::Join,
            _ => Self::Svwin,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Svwin => "svwin",
            Self::Tokio => "tokio",
            Self::Split => "split",
            Self::Join => "join",
        }
    }
}

/// T171: то же, что `copy_relay`, но направления - два async-future в одной
/// задаче; потоки остаются во владении вызывающего.
async fn copy_relay_join<A, B>(a: &mut A, b: &mut B) -> io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    let (a_read, a_write) = tokio::io::split(a);
    let (b_read, b_write) = tokio::io::split(b);
    let up = split_pump(b_read, a_write);
    let down = split_pump(a_read, b_write);
    let (up, down) = tokio::join!(up, down);
    Ok((up?, down?))
}

/// T171: одно направление в собственной задаче; источник и приёмник -
/// split-половины, поэтому `TcpStream` и echo идут параллельно на двух ядрах.
async fn split_pump<R, W>(mut source: R, mut sink: W) -> io::Result<u64>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0; 64 * 1024];
    let mut total = 0;
    loop {
        let n = source.read(&mut buf).await?;
        if n == 0 {
            sink.flush().await?;
            sink.shutdown().await?;
            return Ok(total);
        }
        sink.write_all(&buf[..n]).await?;
        sink.flush().await?;
        total += n as u64;
    }
}

async fn copy_relay_split<A, B>(a: A, b: B) -> io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    B: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (a_read, a_write) = tokio::io::split(a);
    let (b_read, b_write) = tokio::io::split(b);
    let up = tokio::spawn(split_pump(b_read, a_write));
    let down = tokio::spawn(split_pump(a_read, b_write));
    let (up, down) = tokio::join!(up, down);
    Ok((up??, down??))
}

/// Timed-прогон relay: 10 с разогрева, 30 с замера, затем MiB/s, pps,
/// p50/p99 латентности roundtrip-а, CPU-время на пакет и RSS в stdout.
///
/// Режим задаётся `SVWIN_RELAY_MODE` (`svwin` по умолчанию, `tokio` - baseline
/// T303). Запуск:
/// `cargo bench --bench transport_stack -- relay_throughput`.
fn bench_relay_throughput(_c: &mut Criterion) {
    let runtime = Runtime::new().expect("runtime");
    let mode = RelayMode::from_env();
    let payload = vec![0x3Cu8; 64 * 1024];
    let (mut harness, mut peer, stream) = setup_tcp(&runtime, 8443);
    let (relay_side, echo_side) = duplex(64 * 1024);
    let echo_task = runtime.spawn(echo(echo_side));
    let relay_task = runtime.spawn(async move {
        match mode {
            RelayMode::Split => copy_relay_split(stream, relay_side).await.map(|_| ()),
            RelayMode::Join => {
                let mut stream = stream;
                let mut relay_side = relay_side;
                copy_relay_join(&mut stream, &mut relay_side)
                    .await
                    .map(|_| ())
            }
            RelayMode::Svwin => {
                let mut stream = stream;
                let mut relay_side = relay_side;
                copy_relay(&mut stream, &mut relay_side).await.map(|_| ())
            }
            RelayMode::Tokio => {
                let mut stream = stream;
                let mut relay_side = relay_side;
                copy_bidirectional(&mut stream, &mut relay_side)
                    .await
                    .map(|_| ())
            }
        }
    });

    runtime.block_on(async {
        let warmup_start = Instant::now();
        while warmup_start.elapsed() < THROUGHPUT_WARMUP {
            relay_echo_roundtrip(&mut harness, &mut peer, &payload).await;
        }

        let cpu_start = proc_cpu_ns();
        let mut samples = Vec::new();
        let mut packets = 0usize;
        let measure_start = Instant::now();
        while measure_start.elapsed() < THROUGHPUT_MEASURE {
            let start = Instant::now();
            packets += relay_echo_roundtrip(&mut harness, &mut peer, &payload).await;
            samples.push(start.elapsed());
        }
        let total = measure_start.elapsed();
        let cpu = proc_cpu_ns().zip(cpu_start).map(|(end, start)| end - start);

        let iterations = samples.len();
        let bytes = payload.len() * iterations;
        let mib = bytes as f64 / (1024.0 * 1024.0);
        let seconds = total.as_secs_f64();
        samples.sort_unstable();
        let percentile = |p: usize| {
            let index = (samples.len() - 1) * p / 100;
            samples[index]
        };
        println!(
            "relay_throughput[{}]: {iterations} x 64 KiB = {mib:.1} MiB in {seconds:.3} s",
            mode.name()
        );
        println!(
            "relay_throughput[{}]: {:.1} MiB/s, {:.0} packets/s ({} data segments)",
            mode.name(),
            mib / seconds,
            packets as f64 / seconds,
            packets
        );
        println!(
            "relay_throughput[{}]: p50 {:.3} ms, p99 {:.3} ms per 64 KiB roundtrip",
            mode.name(),
            percentile(50).as_secs_f64() * 1e3,
            percentile(99).as_secs_f64() * 1e3
        );
        if let Some(cpu) = cpu {
            let cpu_s = cpu as f64 / 1e9;
            let us_per_packet = cpu as f64 / 1e3 / packets as f64;
            println!(
                "relay_throughput[{}]: cpu {cpu_s:.3} s ({:.1}%, {us_per_packet:.3} us/packet), rss peak {} MiB, rss end {} MiB",
                mode.name(),
                cpu_s / seconds * 100.0,
                proc_status_kib("VmHWM").unwrap_or(0) / 1024,
                proc_status_kib("VmRSS").unwrap_or(0) / 1024
            );
        }
    });
    relay_task.abort();
    echo_task.abort();
    runtime.block_on(harness.shutdown());
}

// ---------------------------------------------------------------------------
// UDP roundtrip
// ---------------------------------------------------------------------------

fn bench_udp_roundtrip(c: &mut Criterion) {
    let runtime = Runtime::new().expect("runtime");
    let (handle, in_tx, mut udp_rx, mut out_rx) = runtime.block_on(async {
        let (in_tx, incoming) = mpsc::unbounded_channel();
        let (outgoing, out_rx) = mpsc::unbounded_channel::<Bytes>();
        let handle = NetStack::spawn(BenchDevice { incoming, outgoing }, StackConfig::default());
        let udp_rx = handle.udp_incoming().expect("UDP queue");
        (handle, in_tx, udp_rx, out_rx)
    });
    let app = SocketAddr::new(IpAddr::V4(STACK_IP), APP_PORT);
    let remote = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 5353);
    let payload = vec![0x42u8; 1024];
    let packet = udp_packet(app, remote, &payload);

    let mut group = c.benchmark_group("transport_stack_udp_roundtrip");
    group.sample_size(30);
    group.throughput(Throughput::Bytes(payload.len() as u64));
    group.bench_function("1k", |b| {
        b.iter(|| {
            runtime.block_on(async {
                in_tx
                    .send(Bytes::from(packet.clone()))
                    .expect("send to stack");
                let (meta, received) = udp_rx.recv().await.expect("stack UDP");
                handle
                    .udp_send(
                        UdpMeta {
                            src: meta.dst,
                            dst: meta.src,
                        },
                        received,
                    )
                    .await
                    .expect("UDP reply");
                out_rx.recv().await.expect("device TX");
            })
        })
    });
    group.finish();
    drop(handle);
}

// ---------------------------------------------------------------------------
// DNS over TCP: tunnel vs direct socket
// ---------------------------------------------------------------------------

/// Raw A query for `name` with transaction id `id`.
fn dns_query(name: &str, id: u16) -> Vec<u8> {
    let mut message = Vec::new();
    message.extend_from_slice(&id.to_be_bytes());
    message.extend_from_slice(&0x0100u16.to_be_bytes()); // recursion desired
    message.extend_from_slice(&1u16.to_be_bytes()); // one question
    message.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    for label in name.split('.') {
        message.push(u8::try_from(label.len()).expect("label fits"));
        message.extend_from_slice(label.as_bytes());
    }
    message.push(0);
    message.extend_from_slice(&1u16.to_be_bytes()); // A
    message.extend_from_slice(&1u16.to_be_bytes()); // IN
    message
}

/// 2-byte length prefix + message (RFC 7766 framing).
fn frame(message: &[u8]) -> Vec<u8> {
    let mut framed = u16::try_from(message.len())
        .expect("message fits")
        .to_be_bytes()
        .to_vec();
    framed.extend_from_slice(message);
    framed
}

/// A response to `query` with one A answer (127.0.0.1).
fn dns_answer(query: &[u8]) -> Vec<u8> {
    let mut reply = Vec::new();
    reply.extend_from_slice(&query[..2]);
    reply.extend_from_slice(&0x8180u16.to_be_bytes());
    reply.extend_from_slice(&1u16.to_be_bytes());
    reply.extend_from_slice(&1u16.to_be_bytes());
    reply.extend_from_slice(&[0, 0, 0, 0]);
    reply.extend_from_slice(&query[12..]);
    reply.extend_from_slice(&[0xc0, 0x0c]);
    reply.extend_from_slice(&1u16.to_be_bytes());
    reply.extend_from_slice(&1u16.to_be_bytes());
    reply.extend_from_slice(&10u32.to_be_bytes());
    reply.extend_from_slice(&4u16.to_be_bytes());
    reply.extend_from_slice(&[127, 0, 0, 1]);
    reply
}

/// Reads one framed DNS reply from the tunnel, acknowledging every segment.
async fn read_dns_reply(harness: &mut Harness, peer: &mut TcpPeer) -> Vec<u8> {
    let mut buffer = Vec::new();
    loop {
        if buffer.len() >= 2 {
            let length = usize::from(u16::from_be_bytes([buffer[0], buffer[1]]));
            if buffer.len() >= 2 + length {
                return buffer[2..2 + length].to_vec();
            }
        }
        let packet = harness.recv().await;
        if parse(&packet).protocol != 6 {
            continue;
        }
        let fields = tcp_fields(&parse(&packet).payload);
        peer.absorb(&packet);
        if fields.payload.is_empty() {
            continue;
        }
        harness.send(&peer.ack()).await;
        buffer.extend_from_slice(&fields.payload);
    }
}

/// TCP DNS server on loopback: answers every framed query with one A record.
async fn tcp_dns_server(listener: TcpListener) {
    while let Ok((mut stream, _)) = listener.accept().await {
        tokio::spawn(async move {
            loop {
                let mut length = [0u8; 2];
                if stream.read_exact(&mut length).await.is_err() {
                    return;
                }
                let mut query = vec![0u8; usize::from(u16::from_be_bytes(length))];
                if stream.read_exact(&mut query).await.is_err() {
                    return;
                }
                if stream.write_all(&frame(&dns_answer(&query))).await.is_err() {
                    return;
                }
            }
        });
    }
}

fn bench_dns_tcp(c: &mut Criterion) {
    let runtime = Runtime::new().expect("runtime");
    let mut hosts = std::collections::HashMap::new();
    hosts.insert(
        "bench.example".to_string(),
        vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
    );
    let resolver = Arc::new(DnsResolver::new(
        DnsConfig {
            hosts,
            ..DnsConfig::default()
        },
        Arc::new(NoopProtector),
    ));
    let stats = Arc::new(SessionStats::default());

    // Tunnel path: DNS-over-TCP framed query through the userspace stack into
    // the relay's DNS handler.
    let (mut harness, mut peer, stream) = setup_tcp(&runtime, 53);
    let handler = runtime.spawn({
        let resolver = Arc::clone(&resolver);
        let stats = Arc::clone(&stats);
        async move {
            let mut stream = stream;
            serve_dns_tcp(&mut stream, &resolver, &stats).await;
        }
    });
    let query = frame(&dns_query("bench.example", 1));

    // Direct path: the same framed query over a plain loopback socket.
    let direct_addr = runtime.block_on(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("address");
        tokio::spawn(tcp_dns_server(listener));
        address
    });
    let mut direct = runtime
        .block_on(IoStream::connect(direct_addr))
        .expect("connect");

    let mut group = c.benchmark_group("dns_tcp_roundtrip");
    group.sample_size(30);
    group.bench_function("through_tunnel", |b| {
        b.iter(|| {
            runtime.block_on(async {
                for chunk in query.chunks(MSS) {
                    harness.send(&peer.data(chunk)).await;
                }
                black_box(read_dns_reply(&mut harness, &mut peer).await);
            })
        })
    });
    group.bench_function("direct_socket", |b| {
        b.iter(|| {
            runtime.block_on(async {
                direct.write_all(&query).await.expect("write query");
                let mut length = [0u8; 2];
                direct.read_exact(&mut length).await.expect("read length");
                let mut reply = vec![0u8; usize::from(u16::from_be_bytes(length))];
                direct.read_exact(&mut reply).await.expect("read reply");
                black_box(reply);
            })
        })
    });
    group.finish();
    handler.abort();
    runtime.block_on(harness.shutdown());
}

criterion_group!(
    benches,
    bench_relay_baseline,
    bench_relay_throughput,
    bench_tcp_roundtrip,
    bench_relay_echo,
    bench_udp_roundtrip,
    bench_dns_tcp
);
criterion_main!(benches);
