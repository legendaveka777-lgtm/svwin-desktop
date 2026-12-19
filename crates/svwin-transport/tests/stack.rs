//! Host tests of the smoltcp data plane over an in-memory packet device.
//!
//! The device preserves packet boundaries (like a TUN): every read returns one
//! IP packet and every write sends one. It is built from two mpsc channels.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixDatagram;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use svwin_transport::stack::{
    Ipv4Cidr, Ipv6Cidr, NetStack, StackConfig, StackHandle, StackStats, TcpIncoming, TcpStream,
    UdpMeta,
};
use svwin_transport::tun::TunPacketDevice;
use tokio::io::unix::AsyncFd;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::mpsc;
use tokio::time::timeout;

const STACK_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
const STACK_IP6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2);
const REMOTE_IP6: Ipv6Addr = Ipv6Addr::new(0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1);
const APP_PORT: u16 = 40_000;
const TIMEOUT: Duration = Duration::from_secs(5);

const TCP_FIN: u8 = 0x01;
const TCP_SYN: u8 = 0x02;
const TCP_RST: u8 = 0x04;
const TCP_ACK: u8 = 0x10;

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

/// Pseudo-header checksum of an IPv6 upper-layer segment (RFC 8200 §8.1).
fn l4_checksum_v6(src: Ipv6Addr, dst: Ipv6Addr, protocol: u8, segment: &[u8]) -> u16 {
    let mut pseudo = Vec::with_capacity(40 + segment.len());
    pseudo.extend_from_slice(&src.octets());
    pseudo.extend_from_slice(&dst.octets());
    pseudo.extend_from_slice(&(segment.len() as u32).to_be_bytes());
    pseudo.extend_from_slice(&[0, 0, 0, protocol]);
    pseudo.extend_from_slice(segment);
    checksum(&pseudo)
}

fn ipv6_packet(src: Ipv6Addr, dst: Ipv6Addr, next_header: u8, payload: &[u8]) -> Vec<u8> {
    let mut packet = vec![0u8; 40 + payload.len()];
    packet[0] = 0x60;
    packet[4..6].copy_from_slice(&(payload.len() as u16).to_be_bytes());
    packet[6] = next_header;
    packet[7] = 64;
    packet[8..24].copy_from_slice(&src.octets());
    packet[24..40].copy_from_slice(&dst.octets());
    packet[40..].copy_from_slice(payload);
    packet
}

fn l4_checksum_for(src: IpAddr, dst: IpAddr, protocol: u8, segment: &[u8]) -> u16 {
    match (src, dst) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => l4_checksum(src, dst, protocol, segment),
        (IpAddr::V6(src), IpAddr::V6(dst)) => l4_checksum_v6(src, dst, protocol, segment),
        _ => panic!("mixed address families"),
    }
}

fn ip_packet(src: IpAddr, dst: IpAddr, protocol: u8, payload: &[u8]) -> Vec<u8> {
    match (src, dst) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => ipv4_packet(src, dst, protocol, payload),
        (IpAddr::V6(src), IpAddr::V6(dst)) => ipv6_packet(src, dst, protocol, payload),
        _ => panic!("mixed address families"),
    }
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
    let csum = l4_checksum_for(src.ip(), dst.ip(), 6, &segment);
    segment[16..18].copy_from_slice(&csum.to_be_bytes());
    ip_packet(src.ip(), dst.ip(), 6, &segment)
}

fn udp_packet(src: SocketAddr, dst: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let length = 8 + payload.len();
    let mut segment = vec![0u8; 8];
    segment[0..2].copy_from_slice(&src.port().to_be_bytes());
    segment[2..4].copy_from_slice(&dst.port().to_be_bytes());
    segment[4..6].copy_from_slice(&(length as u16).to_be_bytes());
    segment.extend_from_slice(payload);
    let csum = l4_checksum_for(src.ip(), dst.ip(), 17, &segment);
    segment[6..8].copy_from_slice(&csum.to_be_bytes());
    ip_packet(src.ip(), dst.ip(), 17, &segment)
}

/// Splits a complete IPv4 packet into `mtu`-sized fragments (RFC 791).
///
/// The offset of every fragment is a multiple of eight and the last one
/// carries the remainder; the header checksum is recomputed per fragment.
fn fragment_ipv4(packet: &[u8], mtu: usize) -> Vec<Vec<u8>> {
    assert_eq!(packet[0] >> 4, 4, "IPv4 packet expected");
    let header_len = usize::from(packet[0] & 0x0f) * 4;
    let payload = &packet[header_len..];
    let per_fragment = (mtu - header_len) & !7;
    assert!(per_fragment > 0, "MTU too small for a fragment");
    let mut fragments = Vec::new();
    let mut offset = 0;
    while offset < payload.len() {
        let len = (payload.len() - offset).min(per_fragment);
        let last = offset + len == payload.len();
        let mut fragment = Vec::with_capacity(header_len + len);
        fragment.extend_from_slice(&packet[..header_len]);
        fragment.extend_from_slice(&payload[offset..offset + len]);
        fragment[2..4].copy_from_slice(&((header_len + len) as u16).to_be_bytes());
        let mut flags_offset = (offset / 8) as u16;
        if !last {
            flags_offset |= 0x2000; // MF
        }
        fragment[6..8].copy_from_slice(&flags_offset.to_be_bytes());
        fragment[10..12].fill(0);
        let header_checksum = checksum(&fragment[..header_len]);
        fragment[10..12].copy_from_slice(&header_checksum.to_be_bytes());
        fragments.push(fragment);
        offset += len;
    }
    fragments
}

/// Splits a complete IPv6 packet into fragments carrying a fragment header
/// (RFC 8200 §4.5).
fn fragment_ipv6(packet: &[u8], mtu: usize) -> Vec<Vec<u8>> {
    assert_eq!(packet[0] >> 4, 6, "IPv6 packet expected");
    let next_header = packet[6];
    let identification: u32 = 0x1234_5678;
    let payload = &packet[40..];
    let per_fragment = (mtu - 40 - 8) & !7;
    assert!(per_fragment > 0, "MTU too small for a fragment");
    let mut fragments = Vec::new();
    let mut offset = 0;
    while offset < payload.len() {
        let len = (payload.len() - offset).min(per_fragment);
        let last = offset + len == payload.len();
        let mut fragment = Vec::with_capacity(40 + 8 + len);
        fragment.extend_from_slice(&packet[..40]);
        fragment[4..6].copy_from_slice(&((8 + len) as u16).to_be_bytes());
        fragment[6] = 44; // fragment header
        // Next header, reserved, offset/M flag, identification. The offset
        // field holds the byte offset (a multiple of 8) in its top 13 bits.
        fragment.extend_from_slice(&[next_header, 0]);
        let mut offset_flags = offset as u16;
        if !last {
            offset_flags |= 1; // M flag
        }
        fragment.extend_from_slice(&offset_flags.to_be_bytes());
        fragment.extend_from_slice(&identification.to_be_bytes());
        fragment.extend_from_slice(&payload[offset..offset + len]);
        fragments.push(fragment);
        offset += len;
    }
    fragments
}

struct Parsed {
    src: IpAddr,
    dst: IpAddr,
    protocol: u8,
    payload: Vec<u8>,
}

fn parse(packet: &[u8]) -> Parsed {
    match packet[0] >> 4 {
        4 => {
            let ihl = usize::from(packet[0] & 0x0f) * 4;
            let total = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
            assert_eq!(total, packet.len(), "total length matches frame");
            assert_eq!(checksum(&packet[..ihl]), 0, "IPv4 header checksum");
            Parsed {
                src: IpAddr::V4(Ipv4Addr::new(
                    packet[12], packet[13], packet[14], packet[15],
                )),
                dst: IpAddr::V4(Ipv4Addr::new(
                    packet[16], packet[17], packet[18], packet[19],
                )),
                protocol: packet[9],
                payload: packet[ihl..total].to_vec(),
            }
        }
        6 => {
            assert!(packet.len() >= 40, "short IPv6 header");
            let payload_len = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
            assert_eq!(
                40 + payload_len,
                packet.len(),
                "IPv6 payload length matches frame"
            );
            // The stack emits no extension headers in these tests.
            Parsed {
                src: IpAddr::V6(Ipv6Addr::from(
                    <[u8; 16]>::try_from(&packet[8..24]).expect("source address"),
                )),
                dst: IpAddr::V6(Ipv6Addr::from(
                    <[u8; 16]>::try_from(&packet[24..40]).expect("destination address"),
                )),
                protocol: packet[6],
                payload: packet[40..].to_vec(),
            }
        }
        version => panic!("unexpected IP version {version}"),
    }
}

/// MSS option of a TCP segment, if present.
fn tcp_mss(segment: &[u8]) -> Option<u16> {
    assert!(segment.len() >= 20, "short TCP segment");
    let header = usize::from(segment[12] >> 4) * 4;
    let mut index = 20;
    while index < header {
        match segment[index] {
            0 => break,      // end of options
            1 => index += 1, // NOP
            2 if index + 4 <= header => {
                return Some(u16::from_be_bytes([segment[index + 2], segment[index + 3]]));
            }
            _ => {
                let len = usize::from(*segment.get(index + 1)?);
                if len < 2 {
                    return None;
                }
                index += len;
            }
        }
    }
    None
}

struct TcpFields {
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: Vec<u8>,
}

fn tcp_fields(segment: &[u8]) -> TcpFields {
    assert!(segment.len() >= 20, "short TCP segment");
    let header = usize::from(segment[12] >> 4) * 4;
    TcpFields {
        src_port: u16::from_be_bytes([segment[0], segment[1]]),
        dst_port: u16::from_be_bytes([segment[2], segment[3]]),
        seq: u32::from_be_bytes([segment[4], segment[5], segment[6], segment[7]]),
        ack: u32::from_be_bytes([segment[8], segment[9], segment[10], segment[11]]),
        flags: segment[13],
        payload: segment[header..].to_vec(),
    }
}

struct UdpFields {
    src_port: u16,
    dst_port: u16,
    payload: Vec<u8>,
}

fn udp_fields(datagram: &[u8]) -> UdpFields {
    assert!(datagram.len() >= 8, "short UDP datagram");
    UdpFields {
        src_port: u16::from_be_bytes([datagram[0], datagram[1]]),
        dst_port: u16::from_be_bytes([datagram[2], datagram[3]]),
        payload: datagram[8..].to_vec(),
    }
}

/// In-memory packet device: packet boundaries survive a roundtrip.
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

/// Device whose write side never completes, to exercise TX backpressure.
struct StallWriteDevice {
    rx: mpsc::UnboundedReceiver<Bytes>,
    writes: Arc<AtomicU64>,
}

impl AsyncRead for StallWriteDevice {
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

impl AsyncWrite for StallWriteDevice {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.writes.fetch_add(1, Ordering::SeqCst);
        Poll::Pending
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

fn stalling_device() -> (StallWriteDevice, PacketDevice, Arc<AtomicU64>) {
    let (to_stack_tx, to_stack_rx) = mpsc::unbounded_channel();
    let (_from_stack_tx, from_stack_rx) = mpsc::unbounded_channel();
    let writes = Arc::new(AtomicU64::new(0));
    (
        StallWriteDevice {
            rx: to_stack_rx,
            writes: Arc::clone(&writes),
        },
        PacketDevice {
            rx: from_stack_rx,
            tx: to_stack_tx,
        },
        writes,
    )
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
// Harness
// ---------------------------------------------------------------------------

struct Harness {
    device: PacketDevice,
    handle: StackHandle,
    tcp: mpsc::Receiver<TcpIncoming>,
    udp: mpsc::Receiver<(UdpMeta, Bytes)>,
}

impl Harness {
    fn new() -> Self {
        Self::with_config(StackConfig::default())
    }

    fn with_config(config: StackConfig) -> Self {
        let (stack_device, test_device) = packet_device();
        let handle = NetStack::spawn(stack_device, config);
        let tcp = handle.tcp_incoming().expect("TCP queue is available once");
        let udp = handle.udp_incoming().expect("UDP queue is available once");
        Self {
            device: test_device,
            handle,
            tcp,
            udp,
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

    async fn recv_until(&mut self, mut predicate: impl FnMut(&[u8]) -> bool) -> Vec<u8> {
        timeout(TIMEOUT, async {
            loop {
                let packet = self.recv().await;
                if predicate(&packet) {
                    return packet;
                }
            }
        })
        .await
        .expect("timed out waiting for a matching packet")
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

    /// Uses `port` as the peer's source port, so several peers can target the
    /// same destination port as independent connections.
    fn with_source_port(mut self, port: u16) -> Self {
        self.src.set_port(port);
        self
    }

    fn new_v6(dst_port: u16) -> Self {
        Self {
            src: SocketAddr::new(IpAddr::V6(STACK_IP6), APP_PORT),
            dst: SocketAddr::new(IpAddr::V6(REMOTE_IP6), dst_port),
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

    fn fin(&mut self) -> Vec<u8> {
        let packet = self.packet(TCP_FIN | TCP_ACK, &[]);
        self.seq = self.seq.wrapping_add(1);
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

async fn handshake(harness: &mut Harness, peer: &mut TcpPeer) -> TcpIncoming {
    harness.send(&peer.syn()).await;
    let synack = harness
        .recv_until(|packet| {
            let parsed = parse(packet);
            parsed.protocol == 6 && {
                let fields = tcp_fields(&parsed.payload);
                fields.dst_port == peer.src.port()
                    && fields.src_port == peer.dst.port()
                    && fields.flags & (TCP_SYN | TCP_ACK) == TCP_SYN | TCP_ACK
            }
        })
        .await;
    peer.absorb(&synack);
    harness.send(&peer.ack()).await;
    timeout(TIMEOUT, harness.tcp.recv())
        .await
        .expect("accept timed out")
        .expect("accept queue closed")
}

async fn read_exact(stream: &mut TcpStream, len: usize) -> Vec<u8> {
    let mut buffer = vec![0u8; len];
    timeout(TIMEOUT, stream.read_exact(&mut buffer))
        .await
        .expect("stream read timed out")
        .expect("stream read failed");
    buffer
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn default_config_matches_design() {
    let config = StackConfig::default();
    assert_eq!(config.mtu, 1500);
    assert_eq!(config.ipv4, Ipv4Cidr::new(Ipv4Addr::new(10, 0, 0, 2), 24));
    assert_eq!(config.gateway, Ipv4Addr::new(10, 0, 0, 1));
    assert_eq!(config.ipv6, Ipv6Cidr::new(STACK_IP6, 64));
    assert_eq!(
        config.gateway_v6,
        Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1)
    );
    assert!(config.dns.is_empty());
    assert!(config.ipv4.contains(Ipv4Addr::new(10, 0, 0, 7)));
    assert!(!config.ipv4.contains(Ipv4Addr::new(10, 0, 1, 1)));
    assert!(
        config
            .ipv6
            .contains(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 7))
    );
    assert!(!config.ipv6.contains(REMOTE_IP6));
    assert_eq!(Ipv4Cidr::new(Ipv4Addr::new(1, 2, 3, 4), 99).prefix(), 32);
    assert_eq!(Ipv6Cidr::new(REMOTE_IP6, 200).prefix(), 128);
}

#[tokio::test]
async fn tcp_syn_creates_stream() {
    let mut harness = Harness::new();
    let mut peer = TcpPeer::new(443);
    let _stream = handshake(&mut harness, &mut peer).await;
    harness.shutdown().await;
}

/// A burst of parallel SYNs to one port is served even when the configured
/// listen backlog is smaller than the burst: the backlog bounds idle
/// listeners, not a queued batch (the desktop divides it over TUN shards
/// while the RX batch stays whole).
#[tokio::test]
async fn syn_burst_is_not_capped_by_the_listen_backlog() {
    let config = StackConfig {
        tcp_listen_backlog: 2,
        tcp_accept_queue: 32,
        ..StackConfig::default()
    };
    let mut harness = Harness::with_config(config);
    let mut peers: Vec<TcpPeer> = (0..8)
        .map(|index| TcpPeer::new(443).with_source_port(30_000 + index))
        .collect();
    for peer in &mut peers {
        harness.send(&peer.syn()).await;
    }
    // Collect every SYN-ACK first: matching one peer at a time would throw
    // the others away and their handshakes would never complete.
    let mut synacks: Vec<(u16, Vec<u8>)> = Vec::new();
    while synacks.len() < peers.len() {
        let packet = harness.recv().await;
        let parsed = parse(&packet);
        if parsed.protocol != 6 {
            continue;
        }
        let fields = tcp_fields(&parsed.payload);
        if fields.flags & (TCP_SYN | TCP_ACK) == TCP_SYN | TCP_ACK
            && peers.iter().any(|peer| peer.src.port() == fields.dst_port)
            && !synacks.iter().any(|(port, _)| *port == fields.dst_port)
        {
            synacks.push((fields.dst_port, packet));
        }
    }
    for peer in &mut peers {
        let position = synacks
            .iter()
            .position(|(port, _)| *port == peer.src.port())
            .expect("syn-ack per peer");
        let (_, packet) = synacks.remove(position);
        peer.absorb(&packet);
    }
    for peer in &mut peers {
        harness.send(&peer.ack()).await;
    }
    for _ in 0..peers.len() {
        timeout(TIMEOUT, harness.tcp.recv())
            .await
            .expect("accept timed out")
            .expect("accept queue closed");
    }
    assert_eq!(
        harness.handle.stats().tcp_syn_dropped,
        0,
        "a queued SYN was reset by the backlog cap"
    );
    harness.shutdown().await;
}

#[tokio::test]
async fn accepted_tcp_carries_original_destination() {
    let mut harness = Harness::new();
    let mut peer = TcpPeer::new(8443);
    let incoming = handshake(&mut harness, &mut peer).await;
    assert_eq!(incoming.meta.original_dst, peer.dst);
    harness.shutdown().await;
}

#[tokio::test]
async fn tcp_client_data_is_readable_from_stream() {
    let mut harness = Harness::new();
    let mut peer = TcpPeer::new(443);
    let mut incoming = handshake(&mut harness, &mut peer).await;

    harness.send(&peer.data(b"hello tunnel")).await;
    let data = read_exact(&mut incoming.stream, b"hello tunnel".len()).await;
    assert_eq!(data, b"hello tunnel");
    harness.shutdown().await;
}

#[tokio::test]
async fn tcp_stream_write_emits_packet() {
    let mut harness = Harness::new();
    let mut peer = TcpPeer::new(443);
    let mut incoming = handshake(&mut harness, &mut peer).await;

    incoming
        .stream
        .write_all(b"world")
        .await
        .expect("stream write");
    let packet = harness
        .recv_until(|packet| {
            let parsed = parse(packet);
            parsed.protocol == 6 && !tcp_fields(&parsed.payload).payload.is_empty()
        })
        .await;
    let parsed = parse(&packet);
    assert_eq!(parsed.src, peer.dst.ip());
    assert_eq!(parsed.dst, peer.src.ip());
    let fields = tcp_fields(&parsed.payload);
    assert_eq!(fields.src_port, peer.dst.port());
    assert_eq!(fields.dst_port, peer.src.port());
    assert_eq!(fields.payload, b"world");
    harness.shutdown().await;
}

/// Nagle would hold a second small segment while the first one is
/// unacknowledged (RFC 896). The proxied sockets disable it, so the second
/// segment must leave without waiting for the peer's ACK.
#[tokio::test]
async fn tcp_stream_small_writes_are_not_held_by_nagle() {
    let mut harness = Harness::new();
    let mut peer = TcpPeer::new(443);
    let mut incoming = handshake(&mut harness, &mut peer).await;

    incoming.stream.write_all(b"a").await.expect("first write");
    let first = harness
        .recv_until(|packet| {
            let parsed = parse(packet);
            parsed.protocol == 6 && !tcp_fields(&parsed.payload).payload.is_empty()
        })
        .await;
    // Deliberately no ACK: the first segment stays in flight.
    peer.absorb(&first);

    incoming.stream.write_all(b"b").await.expect("second write");
    let started = Instant::now();
    let second = timeout(Duration::from_millis(500), async {
        harness
            .recv_until(|packet| {
                let parsed = parse(packet);
                parsed.protocol == 6 && tcp_fields(&parsed.payload).payload == b"b"
            })
            .await
    })
    .await
    .expect("second small segment must not wait for the ACK of the first");
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_millis(100),
        "Nagle held the second segment for {elapsed:?}"
    );
    let parsed = parse(&second);
    assert_eq!(tcp_fields(&parsed.payload).payload, b"b");

    peer.absorb(&second);
    harness.send(&peer.ack()).await;
    harness.shutdown().await;
}

// --- IPv6 ---------------------------------------------------------------

#[tokio::test]
async fn tcp_syn_over_ipv6_creates_stream() {
    let mut harness = Harness::new();
    let mut peer = TcpPeer::new_v6(443);
    let incoming = handshake(&mut harness, &mut peer).await;
    assert!(incoming.meta.original_dst.is_ipv6());
    assert_eq!(incoming.meta.original_dst, peer.dst);
    harness.shutdown().await;
}

#[tokio::test]
async fn tcp_data_over_ipv6_roundtrip() {
    let mut harness = Harness::new();
    let mut peer = TcpPeer::new_v6(443);
    let mut incoming = handshake(&mut harness, &mut peer).await;

    harness.send(&peer.data(b"v6 in")).await;
    let data = read_exact(&mut incoming.stream, b"v6 in".len()).await;
    assert_eq!(data, b"v6 in");

    incoming
        .stream
        .write_all(b"v6 out")
        .await
        .expect("stream write");
    let packet = harness
        .recv_until(|packet| {
            let parsed = parse(packet);
            parsed.protocol == 6 && !tcp_fields(&parsed.payload).payload.is_empty()
        })
        .await;
    let parsed = parse(&packet);
    assert_eq!(
        parsed.src,
        peer.dst.ip(),
        "reply source is the original dst"
    );
    assert_eq!(parsed.dst, peer.src.ip());
    let fields = tcp_fields(&parsed.payload);
    assert_eq!(fields.src_port, peer.dst.port());
    assert_eq!(fields.dst_port, peer.src.port());
    assert_eq!(fields.payload, b"v6 out");
    harness.shutdown().await;
}

#[tokio::test]
async fn udp_dns_over_ipv6() {
    let mut harness = Harness::new();
    let app = SocketAddr::new(IpAddr::V6(STACK_IP6), APP_PORT);
    let dns = SocketAddr::new(IpAddr::V6(REMOTE_IP6), 53);

    harness.send(&udp_packet(app, dns, b"query")).await;
    let (meta, payload) = timeout(TIMEOUT, harness.udp.recv())
        .await
        .expect("UDP receive timed out")
        .expect("UDP queue closed");
    assert_eq!(meta.src, app);
    assert_eq!(meta.dst, dns);
    assert_eq!(&payload[..], b"query");

    harness
        .handle
        .udp_send(
            UdpMeta {
                src: meta.dst,
                dst: meta.src,
            },
            Bytes::from_static(b"answer"),
        )
        .await
        .expect("udp send");

    let reply = harness
        .recv_until(|packet| parse(packet).protocol == 17)
        .await;
    let parsed = parse(&reply);
    assert_eq!(parsed.src, dns.ip());
    assert_eq!(parsed.dst, app.ip());
    let fields = udp_fields(&parsed.payload);
    assert_eq!(fields.src_port, 53);
    assert_eq!(fields.dst_port, APP_PORT);
    assert_eq!(fields.payload, b"answer");
    harness.shutdown().await;
}

#[tokio::test]
async fn mixed_ipv4_and_ipv6_connections() {
    let mut harness = Harness::new();
    let mut peer4 = TcpPeer::new(443);
    let mut peer6 = TcpPeer::new_v6(8443);
    let mut incoming4 = handshake(&mut harness, &mut peer4).await;
    let mut incoming6 = handshake(&mut harness, &mut peer6).await;
    assert!(incoming4.meta.original_dst.is_ipv4());
    assert!(incoming6.meta.original_dst.is_ipv6());

    harness.send(&peer4.data(b"four")).await;
    harness.send(&peer6.data(b"six")).await;
    assert_eq!(read_exact(&mut incoming4.stream, 4).await, b"four");
    assert_eq!(read_exact(&mut incoming6.stream, 3).await, b"six");
    harness.shutdown().await;
}

#[tokio::test]
async fn ipv6_syn_ack_mss_fits_the_mtu() {
    let config = StackConfig {
        mtu: 1280,
        ..StackConfig::default()
    };
    let mut harness = Harness::with_config(config);
    let mut peer = TcpPeer::new_v6(443);
    harness.send(&peer.syn()).await;
    let synack = harness
        .recv_until(|packet| {
            let parsed = parse(packet);
            parsed.protocol == 6 && {
                let fields = tcp_fields(&parsed.payload);
                fields.flags & (TCP_SYN | TCP_ACK) == TCP_SYN | TCP_ACK
            }
        })
        .await;
    let parsed = parse(&synack);
    let mss = tcp_mss(&parsed.payload).expect("SYN-ACK carries an MSS option");
    // MTU - IPv6 header (40) - TCP header (20).
    assert_eq!(usize::from(mss), 1280 - 40 - 20);
    harness.shutdown().await;
}

#[tokio::test]
async fn ipv6_traffic_is_counted_in_stats() {
    let mut harness = Harness::new();
    let mut peer = TcpPeer::new_v6(443);
    let mut incoming = handshake(&mut harness, &mut peer).await;
    harness.send(&peer.data(b"stats")).await;
    assert_eq!(read_exact(&mut incoming.stream, 5).await, b"stats");

    let stats = harness.handle.stats();
    assert!(stats.rx_packets >= 3, "SYN, ACK and data: {stats:?}");
    assert!(stats.tx_packets >= 1, "at least the SYN-ACK: {stats:?}");
    assert!(stats.tx_bytes > 0, "IPv6 bytes left the stack: {stats:?}");
    assert_eq!(stats.tcp_accepted, 1);
    assert_eq!(stats.tcp_active, 1);
    harness.shutdown().await;
}

#[tokio::test]
async fn invalid_ipv6_packets_do_not_kill_the_stack() {
    let mut harness = Harness::new();
    // Truncated IPv6 header.
    harness.send(&[0x60, 0x00, 0x00]).await;
    // IPv6 header claiming more payload than the frame carries.
    let mut bogus = vec![0u8; 40];
    bogus[0] = 0x60;
    bogus[4..6].copy_from_slice(&9999u16.to_be_bytes());
    bogus[6] = 6;
    harness.send(&bogus).await;
    // Extension header chain whose length runs past the frame.
    let mut ext = vec![0u8; 48];
    ext[0] = 0x60;
    ext[4..6].copy_from_slice(&8u16.to_be_bytes());
    ext[6] = 60; // destination options
    ext[40] = 6; // next: TCP
    ext[41] = 255; // 2048-byte extension header, past the frame
    harness.send(&ext).await;

    // A valid IPv6 handshake still succeeds afterwards.
    let mut peer = TcpPeer::new_v6(443);
    let _stream = handshake(&mut harness, &mut peer).await;
    harness.shutdown().await;
}

#[tokio::test]
async fn ipv6_syn_with_bad_checksum_is_dropped() {
    let mut harness = Harness::new();
    let mut peer = TcpPeer::new_v6(443);
    let mut syn = peer.syn();
    let last = syn.len() - 1;
    syn[last] ^= 0xff;

    harness.send(&syn).await;
    let mut buffer = vec![0u8; 2048];
    assert!(
        timeout(Duration::from_millis(200), harness.device.read(&mut buffer))
            .await
            .is_err(),
        "a bad IPv6 checksum must not produce a reply"
    );

    // The stack is still alive for a valid connection.
    let mut peer = TcpPeer::new_v6(443);
    let _stream = handshake(&mut harness, &mut peer).await;
    harness.shutdown().await;
}

#[tokio::test]
async fn simultaneous_syns_to_one_port_are_not_reset() {
    // smoltcp has no listen backlog: one listening socket accepts one
    // connection and resets every further SYN to the same port. A client
    // opening parallel connections (Speedtest, a browser) must still get all
    // its handshakes answered.
    const PARALLEL: u16 = 8;
    let mut harness = Harness::new();
    let mut peers: Vec<TcpPeer> = (0..PARALLEL)
        .map(|i| TcpPeer::new(443).with_source_port(APP_PORT + i))
        .collect();

    // All SYNs enter the stack before any handshake completes.
    for peer in &mut peers {
        harness.send(&peer.syn()).await;
    }

    let mut synacks = 0;
    let mut resets = 0;
    while synacks < peers.len() && resets == 0 {
        let packet = harness.recv().await;
        let parsed = parse(&packet);
        if parsed.protocol != 6 {
            continue;
        }
        let fields = tcp_fields(&parsed.payload);
        if fields.flags & TCP_RST != 0 {
            resets += 1;
            continue;
        }
        if fields.flags & (TCP_SYN | TCP_ACK) == TCP_SYN | TCP_ACK {
            synacks += 1;
            let peer = peers
                .iter_mut()
                .find(|peer| peer.src.port() == fields.dst_port)
                .expect("SYN-ACK for a known peer");
            peer.absorb(&packet);
        }
    }
    assert_eq!(resets, 0, "parallel SYNs must not be answered with RST");

    for peer in &peers {
        harness.send(&peer.ack()).await;
    }
    for _ in 0..peers.len() {
        timeout(TIMEOUT, harness.tcp.recv())
            .await
            .expect("accept timed out")
            .expect("accept queue closed");
    }
    assert_eq!(harness.handle.stats().tcp_syn_dropped, 0);
    harness.shutdown().await;
}

#[tokio::test]
async fn tcp_fin_closes_stream() {
    let mut harness = Harness::new();
    let mut peer = TcpPeer::new(443);
    let mut incoming = handshake(&mut harness, &mut peer).await;

    harness.send(&peer.fin()).await;
    let mut buffer = [0u8; 8];
    let read = timeout(TIMEOUT, incoming.stream.read(&mut buffer))
        .await
        .expect("EOF timed out")
        .expect("stream read failed");
    assert_eq!(read, 0, "FIN must surface as EOF");
    harness.shutdown().await;
}

/// The app half-closes: its FIN leaves the stack while the read side stays
/// open, so the peer's late reply still reaches the stream and the peer's FIN
/// still ends it with EOF.
#[tokio::test]
async fn half_close_keeps_receiving_until_the_peer_fin() {
    let mut harness = Harness::new();
    let mut peer = TcpPeer::new(443);
    let mut incoming = handshake(&mut harness, &mut peer).await;

    incoming.stream.shutdown().await.expect("app half-close");
    let fin = harness
        .recv_until(|packet| {
            let parsed = parse(packet);
            parsed.protocol == 6 && tcp_fields(&parsed.payload).flags & TCP_FIN != 0
        })
        .await;
    let fin_fields = tcp_fields(&parse(&fin).payload);
    assert_eq!(fin_fields.dst_port, peer.src.port());
    // Acknowledge the FIN like a real peer: the ACK number covers it.
    peer.ack = fin_fields.seq.wrapping_add(1);

    harness.send(&peer.data(b"late reply")).await;
    let data = read_exact(&mut incoming.stream, b"late reply".len()).await;
    assert_eq!(data, b"late reply");

    harness.send(&peer.fin()).await;
    let mut buffer = [0u8; 8];
    let read = timeout(TIMEOUT, incoming.stream.read(&mut buffer))
        .await
        .expect("EOF timed out")
        .expect("stream read failed");
    assert_eq!(read, 0, "the peer FIN surfaces as EOF after the half-close");
    harness.shutdown().await;
}

#[tokio::test]
async fn abort_with_pending_data_releases_the_socket() {
    let mut harness = Harness::new();
    let mut peer = TcpPeer::new(443);
    let mut incoming = handshake(&mut harness, &mut peer).await;

    // The peer never reads or acknowledges, so the smoltcp send buffer fills
    // after 64 KiB and the rest stays in the connection's `pending` queue -
    // the state that used to resurrect `abort` on every poll.
    let data = vec![0u8; 1024 * 1024];
    incoming
        .stream
        .write_all(&data)
        .await
        .expect("stream write");
    tokio::time::sleep(Duration::from_millis(50)).await;
    incoming.stream.abort().await;

    // Exactly one RST leaves the stack; a repeated abort would send more.
    let mut rsts = 0;
    while let Ok(packet) = timeout(Duration::from_millis(300), harness.recv()).await {
        let parsed = parse(&packet);
        if parsed.protocol == 6 && tcp_fields(&parsed.payload).flags & TCP_RST != 0 {
            rsts += 1;
        }
    }
    assert_eq!(rsts, 1, "the RST must be sent exactly once");

    // The connection and its socket slot were released.
    timeout(TIMEOUT, async {
        loop {
            if harness.handle.stats().tcp_active == 0 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("aborted connection was not released");
    harness.shutdown().await;
}

/// A one-shot client that writes its request and half-closes in one burst:
/// the listener is already in CloseWait when `accept_tcp` promotes it, and
/// the buffered request plus the EOF must still reach the stream.
#[tokio::test]
async fn data_and_fin_in_one_burst_are_not_lost() {
    let mut harness = Harness::new();
    let mut peer = TcpPeer::new(443);
    harness.send(&peer.syn()).await;
    let synack = harness
        .recv_until(|packet| {
            let parsed = parse(packet);
            parsed.protocol == 6 && {
                let fields = tcp_fields(&parsed.payload);
                fields.flags & (TCP_SYN | TCP_ACK) == TCP_SYN | TCP_ACK
            }
        })
        .await;
    peer.absorb(&synack);
    let payload = b"one-shot request";
    // ACK the handshake, carry the payload and close in the same segment.
    let burst = peer.packet(TCP_FIN | TCP_ACK, payload);
    harness.send(&burst).await;

    let mut incoming = timeout(TIMEOUT, harness.tcp.recv())
        .await
        .expect("accept timed out")
        .expect("accept queue closed");
    let data = read_exact(&mut incoming.stream, payload.len()).await;
    assert_eq!(data, payload);
    let mut buffer = [0u8; 4];
    let read = timeout(TIMEOUT, incoming.stream.read(&mut buffer))
        .await
        .expect("EOF timed out")
        .expect("stream read failed");
    assert_eq!(read, 0, "the FIN of the same burst ends the stream");
    harness.shutdown().await;
}

#[tokio::test]
async fn dropping_stream_sends_fin() {
    let mut harness = Harness::new();
    let mut peer = TcpPeer::new(443);
    let stream = handshake(&mut harness, &mut peer).await;
    drop(stream);

    let packet = harness
        .recv_until(|packet| {
            let parsed = parse(packet);
            parsed.protocol == 6 && tcp_fields(&parsed.payload).flags & TCP_FIN != 0
        })
        .await;
    let parsed = parse(&packet);
    let fields = tcp_fields(&parsed.payload);
    assert_eq!(fields.src_port, peer.dst.port());
    assert_eq!(fields.dst_port, peer.src.port());
    assert_eq!(
        fields.ack, peer.seq,
        "FIN acknowledges everything the peer sent"
    );
    harness.shutdown().await;
}

#[tokio::test]
async fn udp_roundtrip() {
    let mut harness = Harness::new();
    let app = SocketAddr::new(IpAddr::V4(STACK_IP), APP_PORT);
    let remote = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 5353);

    harness.send(&udp_packet(app, remote, b"ping")).await;
    let (meta, payload) = timeout(TIMEOUT, harness.udp.recv())
        .await
        .expect("UDP receive timed out")
        .expect("UDP queue closed");
    assert_eq!(meta.src, app);
    assert_eq!(meta.dst, remote);
    assert_eq!(&payload[..], b"ping");

    harness
        .handle
        .udp_send(
            UdpMeta {
                src: meta.dst,
                dst: meta.src,
            },
            Bytes::from_static(b"pong"),
        )
        .await
        .expect("udp send");

    let reply = harness
        .recv_until(|packet| parse(packet).protocol == 17)
        .await;
    let parsed = parse(&reply);
    assert_eq!(parsed.src, IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)));
    assert_eq!(parsed.dst, IpAddr::V4(STACK_IP));
    let fields = udp_fields(&parsed.payload);
    assert_eq!(fields.src_port, 5353);
    assert_eq!(fields.dst_port, APP_PORT);
    assert_eq!(fields.payload, b"pong");
    harness.shutdown().await;
}

#[tokio::test]
async fn tiny_batch_and_rings_still_roundtrip() {
    // T347: batch/ring sizes are config, not constants. The smallest legal
    // values (batch 1 forces a handover per packet; 4-slot rings force
    // backpressure almost immediately) must deliver a full roundtrip.
    let config = StackConfig {
        batch: 1,
        rx_ring_slots: 4,
        tx_ring_slots: 4,
        ..StackConfig::default()
    };
    let mut harness = Harness::with_config(config);
    let app = SocketAddr::new(IpAddr::V4(STACK_IP), APP_PORT);
    let remote = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 5353);

    harness.send(&udp_packet(app, remote, b"ping")).await;
    let (meta, payload) = timeout(TIMEOUT, harness.udp.recv())
        .await
        .expect("UDP receive timed out")
        .expect("UDP queue closed");
    assert_eq!(&payload[..], b"ping");

    harness
        .handle
        .udp_send(
            UdpMeta {
                src: meta.dst,
                dst: meta.src,
            },
            Bytes::from_static(b"pong"),
        )
        .await
        .expect("udp send");
    let reply = harness
        .recv_until(|packet| parse(packet).protocol == 17)
        .await;
    assert_eq!(udp_fields(&parse(&reply).payload).payload, b"pong");
    harness.shutdown().await;
}

#[tokio::test]
async fn idle_udp_socket_is_released() {
    // The idle timer runs on the stack's millisecond clock; a short timeout
    // proves it still fires (and that the clock does not stall the reap).
    let config = StackConfig {
        udp_socket_idle: Duration::from_millis(50),
        ..StackConfig::default()
    };
    let mut harness = Harness::with_config(config);
    let app = SocketAddr::new(IpAddr::V4(STACK_IP), APP_PORT);
    let remote = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 5353);

    harness.send(&udp_packet(app, remote, b"ping")).await;
    let _ = timeout(TIMEOUT, harness.udp.recv())
        .await
        .expect("UDP receive timed out")
        .expect("UDP queue closed");
    assert!(
        harness.handle.stats().udp_sockets >= 1,
        "the UDP socket was not bound"
    );

    timeout(TIMEOUT, async {
        while harness.handle.stats().udp_sockets != 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("idle UDP socket was not released");
    harness.shutdown().await;
}

#[tokio::test]
async fn idle_udp_socket_does_not_wake_the_loop_every_second() {
    // T226: with the default 60 s UDP idle timeout, a bound-but-idle UDP
    // socket must not wake the stack loop periodically. Maintenance is
    // deadline-driven (the socket's idle expiry), so a quiet 2.5 s
    // window sees at most the settle rounds — before, the 1 s
    // maintenance tick alone produced ~2 rounds in this window.
    let mut harness = Harness::new(); // default udp_socket_idle = 60 s
    let app = SocketAddr::new(IpAddr::V4(STACK_IP), APP_PORT);
    let remote = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 5353);

    harness.send(&udp_packet(app, remote, b"ping")).await;
    let _ = timeout(TIMEOUT, harness.udp.recv())
        .await
        .expect("UDP receive timed out")
        .expect("UDP queue closed");
    assert_eq!(harness.handle.stats().udp_sockets, 1);
    tokio::time::sleep(Duration::from_millis(200)).await;

    let before = harness.handle.stats().poll_rounds;
    tokio::time::sleep(Duration::from_millis(2_500)).await;
    let rounds = harness.handle.stats().poll_rounds - before;
    assert!(
        rounds <= 1,
        "idle stack loop ran {rounds} poll rounds in 2.5 s with one idle UDP socket"
    );
    harness.shutdown().await;
}

#[tokio::test]
async fn batched_arrival_matches_per_packet_arrival() {
    let count = 24;

    async fn run(harness: &mut Harness, paced: bool, count: u32) -> Vec<u32> {
        let app = SocketAddr::new(IpAddr::V4(STACK_IP), APP_PORT);
        let remote = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 5360);
        let mut received = Vec::with_capacity(count as usize);
        for sequence in 0..count {
            harness
                .send(&udp_packet(app, remote, &sequence.to_be_bytes()))
                .await;
            if paced {
                // Let the reader take this one packet before the next exists:
                // this is the old one-packet-per-wakeup shape.
                tokio::task::yield_now().await;
                let (_, payload) = timeout(TIMEOUT, harness.udp.recv())
                    .await
                    .expect("UDP receive timed out")
                    .expect("UDP queue closed");
                received.push(u32::from_be_bytes(
                    payload[..4].try_into().expect("4 bytes"),
                ));
            }
        }
        if !paced {
            for _ in 0..count {
                let (_, payload) = timeout(TIMEOUT, harness.udp.recv())
                    .await
                    .expect("UDP receive timed out")
                    .expect("UDP queue closed");
                received.push(u32::from_be_bytes(
                    payload[..4].try_into().expect("4 bytes"),
                ));
            }
        }
        received
    }

    // A burst is read as batches; the same packets delivered one per wakeup
    // must produce the same ordered output.
    let mut batched = Harness::new();
    let burst = run(&mut batched, false, count).await;
    let stats = batched.handle.stats();
    assert_eq!(stats.rx_packets, u64::from(count));
    assert_eq!(stats.rx_dropped, 0);
    assert_eq!(burst, (0..count).collect::<Vec<_>>());
    batched.shutdown().await;

    let mut paced = Harness::new();
    let single = run(&mut paced, true, count).await;
    assert_eq!(single, burst);
    paced.shutdown().await;
}

#[tokio::test]
async fn mtu_sized_udp_datagram_is_delivered_whole() {
    let mut harness = Harness::new();
    let app = SocketAddr::new(IpAddr::V4(STACK_IP), APP_PORT);
    let remote = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 5361);

    // Exactly the 1500-byte MTU: 20 bytes IPv4 + 8 bytes UDP + payload.
    let payload = vec![0xA5u8; 1500 - 20 - 8];
    harness.send(&udp_packet(app, remote, &payload)).await;
    let (_, received) = timeout(TIMEOUT, harness.udp.recv())
        .await
        .expect("UDP receive timed out")
        .expect("UDP queue closed");
    assert_eq!(received.len(), payload.len(), "full-MTU datagram is whole");
    assert!(received.iter().all(|byte| *byte == 0xA5));

    // The ring slot adds the vnet headroom over the MTU; a packet using it
    // must not be truncated either (the device contract caps at the slot).
    let jumbo = vec![0x5Au8; 1500 + 64 - 20 - 8];
    harness.send(&udp_packet(app, remote, &jumbo)).await;
    let (_, received) = timeout(TIMEOUT, harness.udp.recv())
        .await
        .expect("UDP receive timed out")
        .expect("UDP queue closed");
    assert_eq!(received.len(), jumbo.len(), "slot has MTU headroom");
    harness.shutdown().await;
}

/// A 3000-byte UDP datagram fragmented over a 1500-byte MTU must arrive
/// whole: the netstack reassembles the pieces before the UDP socket sees
/// them (T251).
#[tokio::test]
async fn fragmented_udp_datagram_is_reassembled_ipv4() {
    let mut harness = Harness::new();
    let app = SocketAddr::new(IpAddr::V4(STACK_IP), APP_PORT);
    let remote = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 5362);
    let payload: Vec<u8> = (0..3000).map(|index| (index % 251) as u8).collect();
    let datagram = udp_packet(app, remote, &payload);
    let fragments = fragment_ipv4(&datagram, 1500);
    assert_eq!(
        fragments.len(),
        3,
        "3000 bytes fit in three 1500-byte pieces"
    );
    for fragment in fragments {
        harness.send(&fragment).await;
    }
    let (meta, received) = timeout(TIMEOUT, harness.udp.recv())
        .await
        .expect("UDP receive timed out")
        .expect("UDP queue closed");
    assert_eq!(meta.src, app);
    assert_eq!(meta.dst, remote);
    assert_eq!(&received[..], &payload[..], "the datagram arrived whole");
    harness.shutdown().await;
}

/// Same over IPv6 with a fragment header: the header is consumed during
/// reassembly and the upper-layer datagram is delivered intact.
#[tokio::test]
async fn fragmented_udp_datagram_is_reassembled_ipv6() {
    let mut harness = Harness::new();
    let app = SocketAddr::new(IpAddr::V6(STACK_IP6), APP_PORT);
    let remote = SocketAddr::new(IpAddr::V6(REMOTE_IP6), 5363);
    let payload: Vec<u8> = (0..3000).map(|index| (index % 249) as u8).collect();
    let datagram = udp_packet(app, remote, &payload);
    let fragments = fragment_ipv6(&datagram, 1500);
    assert_eq!(
        fragments.len(),
        3,
        "3000 bytes fit in three 1500-byte pieces"
    );
    for fragment in fragments {
        harness.send(&fragment).await;
    }
    let (meta, received) = timeout(TIMEOUT, harness.udp.recv())
        .await
        .expect("UDP receive timed out")
        .expect("UDP queue closed");
    assert_eq!(meta.src, app);
    assert_eq!(meta.dst, remote);
    assert_eq!(&received[..], &payload[..], "the datagram arrived whole");
    harness.shutdown().await;
}

#[tokio::test]
async fn udp_backpressure_counts_drops() {
    let mut harness = Harness::new();
    let app = SocketAddr::new(IpAddr::V4(STACK_IP), APP_PORT);
    let remote = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 5354);

    // The UDP consumer is never drained, so the bounded queue fills up.
    for i in 0..2000u32 {
        let payload = i.to_be_bytes();
        harness.send(&udp_packet(app, remote, &payload)).await;
    }

    let stats = timeout(TIMEOUT, async {
        loop {
            let stats = harness.handle.stats();
            if stats.udp_dropped > 0 {
                return stats;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("no UDP drops observed");
    assert!(stats.udp_received > 0);
    harness.shutdown().await;
}

#[tokio::test]
async fn shutdown_stops_loop() {
    let (stack_device, _test_device) = packet_device();
    let handle = NetStack::spawn(stack_device, StackConfig::default());
    let mut tcp = handle.tcp_incoming().expect("TCP queue");
    timeout(TIMEOUT, handle.shutdown())
        .await
        .expect("shutdown timed out")
        .expect("shutdown failed");
    assert!(
        tcp.recv().await.is_none(),
        "accept queue closes on shutdown"
    );
}

/// A device read error is fatal: no packet can arrive any more, so the stack
/// must stop (and close its queues) instead of parking forever on an empty
/// ring while the handle still reports a running tunnel. Before the fix the
/// accept queue stayed open until an external shutdown.
#[tokio::test]
async fn a_device_read_error_stops_the_stack() {
    /// Read side fails immediately; the write side accepts everything.
    struct BrokenReader;

    impl AsyncRead for BrokenReader {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)))
        }
    }

    impl AsyncWrite for BrokenReader {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    let handle = NetStack::spawn(BrokenReader, StackConfig::default());
    let mut tcp = handle.tcp_incoming().expect("TCP queue");
    let closed = timeout(TIMEOUT, tcp.recv())
        .await
        .expect("the stack kept running after a device read error");
    assert!(closed.is_none(), "the accept queue closes with the stack");
    let error = handle
        .shutdown()
        .await
        .expect_err("the device error must surface from shutdown");
    assert!(
        matches!(error, svwin_transport::stack::StackError::Device(_)),
        "{error:?}"
    );
}

#[tokio::test]
async fn dropping_handle_stops_stack() {
    let (stack_device, _test_device) = packet_device();
    let handle = NetStack::spawn(stack_device, StackConfig::default());
    let mut tcp = handle.tcp_incoming().expect("TCP queue");
    drop(handle);
    let closed = timeout(TIMEOUT, tcp.recv())
        .await
        .expect("stack kept running after the handle was dropped");
    assert!(closed.is_none(), "accept queue closes when the stack stops");
}

#[tokio::test]
async fn malformed_packets_do_not_kill_the_stack() {
    let mut harness = Harness::new();
    // Truncated IPv4 header and a well-formed-looking packet with a bogus
    // length: smoltcp must drop them without stopping the loop.
    harness.send(&[0x45, 0x00, 0x00]).await;
    let mut bogus = vec![0u8; 20];
    bogus[0] = 0x45;
    bogus[2..4].copy_from_slice(&9999u16.to_be_bytes());
    bogus[9] = 6;
    harness.send(&bogus).await;

    let mut peer = TcpPeer::new(443);
    let _stream = handshake(&mut harness, &mut peer).await;
    harness.shutdown().await;
}

#[tokio::test]
async fn stalled_writer_does_not_busy_loop() {
    let (stack_device, mut test_device, _writes) = stalling_device();
    let handle = NetStack::spawn(stack_device, StackConfig::default());
    let app = SocketAddr::new(IpAddr::V4(STACK_IP), APP_PORT);
    let remote = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 5355);

    // Enough replies to fill the bounded TX ring (512 slots) while the device
    // write is stuck. The smoltcp UDP socket buffer only drains a few packets
    // per poll, so most commands are refused once it is full.
    for _ in 0..20_000 {
        if timeout(
            TIMEOUT,
            handle.udp_send(
                UdpMeta {
                    src: remote,
                    dst: app,
                },
                Bytes::from_static(b"x"),
            ),
        )
        .await
        .is_err()
        {
            break;
        }
    }
    tokio::time::sleep(Duration::from_millis(100)).await;

    let saturated = handle.stats();
    assert!(
        saturated.udp_sent > 400,
        "TX ring was not saturated: {saturated:?}"
    );
    let before = saturated.poll_rounds;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let after = handle.stats().poll_rounds;
    assert!(
        after - before < 20,
        "idle loop spun {} times in 100 ms",
        after - before
    );

    timeout(TIMEOUT, handle.shutdown())
        .await
        .expect("shutdown timed out with a stalled writer")
        .expect("shutdown failed");
    // The test device must not be needed for shutdown to finish.
    let _ = &mut test_device;
}

#[tokio::test]
async fn shutdown_with_stalled_writer_completes() {
    let (stack_device, mut test_device, writes) = stalling_device();
    let handle = NetStack::spawn(stack_device, StackConfig::default());

    // A SYN makes smoltcp answer with a SYN-ACK, which the writer starts
    // writing into the stalled device.
    let mut peer = TcpPeer::new(443);
    test_device
        .write_all(&peer.syn())
        .await
        .expect("device write");
    let started = timeout(TIMEOUT, async {
        while writes.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    started.expect("writer never started");

    timeout(TIMEOUT, handle.shutdown())
        .await
        .expect("shutdown timed out with a stalled writer")
        .expect("shutdown failed");
}

#[tokio::test]
async fn idle_loop_wakes_on_packet() {
    let mut harness = Harness::new();
    // Let the loop go to sleep on its (possibly absent) timer first.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut peer = TcpPeer::new(8443);
    let _stream = handshake(&mut harness, &mut peer).await;
    harness.shutdown().await;
}

// ---------------------------------------------------------------------------
// Real TUN packet device over a packet-preserving socketpair
// ---------------------------------------------------------------------------

async fn peer_send(peer: &AsyncFd<UnixDatagram>, data: &[u8]) {
    loop {
        let mut guard = peer.writable().await.expect("peer writable");
        match guard.try_io(|socket| socket.get_ref().send(data)) {
            Ok(result) => {
                result.expect("peer send");
                return;
            }
            Err(_would_block) => continue,
        }
    }
}

async fn peer_recv(peer: &AsyncFd<UnixDatagram>, buf: &mut [u8]) -> usize {
    loop {
        let mut guard = peer.readable().await.expect("peer readable");
        match guard.try_io(|socket| socket.get_ref().recv(buf)) {
            Ok(result) => return result.expect("peer recv"),
            Err(_would_block) => continue,
        }
    }
}

/// The stack must work over the real packet device: a raw IPv4/TCP SYN gets a
/// SYN-ACK back out of the "TUN" and produces a `TcpStream`; data written to
/// the stream is emitted as one packet.
#[tokio::test]
async fn tun_packet_device_drives_stack() {
    let (device_end, peer) = UnixDatagram::pair().expect("socketpair");
    peer.set_nonblocking(true).expect("nonblocking peer");
    let fd: OwnedFd = device_end.into();
    let device = TunPacketDevice::from_owned(fd, 1500, 64).expect("register TUN");

    let handle = NetStack::spawn(device, StackConfig::default());
    let mut tcp = handle.tcp_incoming().expect("TCP queue");
    // SAFETY: `peer` is an owned socket kept alive inside the `AsyncFd` for
    // its whole lifetime; nothing closes it behind its back.
    let peer = unsafe { AsyncFd::register(peer) }.expect("register peer");

    let mut client = TcpPeer::new(443);
    peer_send(&peer, &client.syn()).await;

    let mut buf = vec![0u8; 2048];
    let len = timeout(TIMEOUT, peer_recv(&peer, &mut buf))
        .await
        .expect("SYN-ACK timed out");
    let synack = buf[..len].to_vec();
    let parsed = parse(&synack);
    assert_eq!(parsed.protocol, 6);
    let fields = tcp_fields(&parsed.payload);
    assert_eq!(fields.dst_port, APP_PORT);
    assert_eq!(fields.src_port, client.dst.port());
    assert_eq!(fields.flags & (TCP_SYN | TCP_ACK), TCP_SYN | TCP_ACK);
    client.absorb(&synack);

    peer_send(&peer, &client.ack()).await;
    let mut stream = timeout(TIMEOUT, tcp.recv())
        .await
        .expect("accept timed out")
        .expect("accept queue closed");

    stream
        .stream
        .write_all(b"from stack")
        .await
        .expect("stream write");
    let len = timeout(TIMEOUT, peer_recv(&peer, &mut buf))
        .await
        .expect("stream data timed out");
    let parsed = parse(&buf[..len]);
    assert_eq!(tcp_fields(&parsed.payload).payload, b"from stack");

    timeout(TIMEOUT, handle.shutdown())
        .await
        .expect("shutdown timed out")
        .expect("shutdown failed");
}

#[tokio::test]
async fn timer_wait_does_not_block_new_connections() {
    let mut harness = Harness::new();
    let mut first = TcpPeer::new(443);
    let stream = handshake(&mut harness, &mut first).await;
    // Peer FIN + dropped stream leave the first socket in a timed state
    // (LAST-ACK/TIME-WAIT) while the loop must keep serving the second port.
    harness.send(&first.fin()).await;
    drop(stream);

    let mut second = TcpPeer::new(8443);
    let _stream = handshake(&mut harness, &mut second).await;
    harness.shutdown().await;
}

#[tokio::test]
async fn released_budget_wakes_the_stack_without_new_packets() {
    // Room for exactly one 16 KiB chunk: after queueing it the stack stops
    // draining the smoltcp buffer and has nothing to poll for.
    let config = StackConfig {
        stream_budget: 16 * 1024,
        ..StackConfig::default()
    };
    let mut harness = Harness::with_config(config);
    let mut peer = TcpPeer::new(APP_PORT);
    let mut stream = handshake(&mut harness, &mut peer).await.stream;

    // 32 KiB fit into the 64 KiB smoltcp receive buffer, but only one chunk
    // fits into the budget.
    let payload = [0x5a; 1024];
    for _ in 0..32 {
        harness.send(&peer.data(&payload)).await;
    }

    let first = read_exact(&mut stream, 16 * 1024).await;
    assert!(first.iter().all(|&byte| byte == 0x5a));
    // The peer sends nothing else: this chunk can only arrive because
    // releasing the first one returned its permits and woke the stack.
    let second = read_exact(&mut stream, 16 * 1024).await;
    assert!(second.iter().all(|&byte| byte == 0x5a));

    harness.shutdown().await;
}

/// Polls the live counters until `predicate` holds.
async fn wait_for(harness: &Harness, predicate: impl Fn(StackStats) -> bool) -> StackStats {
    timeout(TIMEOUT, async {
        loop {
            let stats = harness.handle.stats();
            if predicate(stats) {
                return stats;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("condition timed out")
}

#[tokio::test]
async fn idle_listeners_are_released() {
    let mut harness = Harness::new();
    let mut streams = Vec::new();
    for index in 0..32u16 {
        let mut peer = TcpPeer::new(1000 + index).with_source_port(APP_PORT + index);
        streams.push(handshake(&mut harness, &mut peer).await);
    }
    // One `Listen` socket per contacted port used to stay forever; each costs
    // 256 KiB of socket buffers, i.e. 8 MiB for these 32 ports.
    let stats = wait_for(&harness, |stats| stats.tcp_listeners == 0).await;
    assert_eq!(stats.tcp_active, 32);

    // The listener is recreated on demand for the next SYN of a port.
    let mut again = TcpPeer::new(1000).with_source_port(APP_PORT + 100);
    let _stream = handshake(&mut harness, &mut again).await;
    drop(streams);
    harness.shutdown().await;
}

#[tokio::test]
async fn idle_udp_sockets_are_released_and_recreated() {
    let config = StackConfig {
        udp_socket_idle: Duration::from_millis(100),
        ..StackConfig::default()
    };
    let mut harness = Harness::with_config(config);
    let app = SocketAddr::new(IpAddr::V4(STACK_IP), APP_PORT);
    let remote = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 5353);

    harness.send(&udp_packet(app, remote, b"ping")).await;
    let (meta, _) = timeout(TIMEOUT, harness.udp.recv())
        .await
        .expect("UDP receive timed out")
        .expect("UDP queue closed");
    assert_eq!(meta.dst, remote);
    // The socket for the remote port is released once it is idle...
    wait_for(&harness, |stats| stats.udp_sockets == 0).await;

    // ...and recreated on demand for the next datagram.
    harness.send(&udp_packet(app, remote, b"pong")).await;
    let (_, payload) = timeout(TIMEOUT, harness.udp.recv())
        .await
        .expect("UDP receive timed out")
        .expect("UDP queue closed");
    assert_eq!(&payload[..], b"pong");
    harness.shutdown().await;
}

// ---------------------------------------------------------------------------
// Egress fragmentation (T319): a UDP reply larger than the TUN MTU
// ---------------------------------------------------------------------------

/// Reads the IPv4 fragments of one datagram and reassembles the IP payload.
///
/// Every fragment is checked: it fits the 1500-byte MTU of the harness, its
/// header checksum is valid, DF is cleared (we are the source), the offset is
/// 8-byte aligned and the identification is the same for all pieces.
/// Returns `(identification, reassembled payload, fragment count)`.
async fn recv_reassembled_ipv4(harness: &mut Harness) -> (u16, Vec<u8>, usize) {
    let mut data = Vec::new();
    let mut end = 0;
    let mut identification = None;
    let mut fragments = 0;
    loop {
        let packet = harness.recv().await;
        assert_eq!(packet[0] >> 4, 4, "IPv4 fragment expected");
        assert!(packet.len() <= 1500, "fragment exceeds the MTU");
        let header_len = usize::from(packet[0] & 0x0f) * 4;
        let total = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
        assert_eq!(total, packet.len(), "total length matches the frame");
        assert_eq!(checksum(&packet[..header_len]), 0, "header checksum");
        let id = u16::from_be_bytes([packet[4], packet[5]]);
        assert_eq!(*identification.get_or_insert(id), id, "one identification");
        let flags_offset = u16::from_be_bytes([packet[6], packet[7]]);
        let offset = usize::from(flags_offset & 0x1fff) * 8;
        let more = flags_offset & 0x2000 != 0;
        // A whole datagram keeps DF (path MTU discovery); once it is split,
        // every fragment must clear it (RFC 791).
        if more || offset > 0 || fragments > 0 {
            assert_eq!(flags_offset & 0x4000, 0, "DF is cleared on fragments");
        }
        let payload = &packet[header_len..];
        if more {
            assert_eq!(payload.len() % 8, 0, "non-last fragment is aligned");
        }
        if data.len() < offset + payload.len() {
            data.resize(offset + payload.len(), 0);
        }
        data[offset..offset + payload.len()].copy_from_slice(payload);
        end = end.max(offset + payload.len());
        fragments += 1;
        if !more {
            break;
        }
    }
    data.truncate(end);
    (identification.unwrap(), data, fragments)
}

/// Same for IPv6: the fragment header is checked (next header UDP, one
/// identification, 8-byte aligned offsets, M flag on all but the last) and the
/// reassembled UDP datagram is returned.
async fn recv_reassembled_ipv6(harness: &mut Harness) -> (u32, Vec<u8>, usize) {
    let mut data = Vec::new();
    let mut end = 0;
    let mut identification = None;
    let mut fragments = 0;
    loop {
        let packet = harness.recv().await;
        assert_eq!(packet[0] >> 4, 6, "IPv6 fragment expected");
        assert!(packet.len() <= 1500, "fragment exceeds the MTU");
        let payload_len = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
        assert_eq!(40 + payload_len, packet.len(), "payload length matches");
        if packet[6] == 17 {
            // The datagram fits the MTU: one plain UDP packet, no fragment
            // header.
            assert_eq!(fragments, 0, "a whole datagram is a single packet");
            return (0, packet[40..].to_vec(), 1);
        }
        assert_eq!(packet[6], 44, "fragment header");
        assert_eq!(packet[40], 17, "fragment carries UDP");
        let id = u32::from_be_bytes(packet[44..48].try_into().expect("identification"));
        assert_eq!(*identification.get_or_insert(id), id, "one identification");
        let flags_offset = u16::from_be_bytes([packet[42], packet[43]]);
        let offset = usize::from(flags_offset & 0xfff8);
        assert_eq!(offset % 8, 0, "offset in 8-byte units");
        let more = flags_offset & 1 != 0;
        let payload = &packet[48..];
        if more {
            assert_eq!(payload.len() % 8, 0, "non-last fragment is aligned");
        }
        if data.len() < offset + payload.len() {
            data.resize(offset + payload.len(), 0);
        }
        data[offset..offset + payload.len()].copy_from_slice(payload);
        end = end.max(offset + payload.len());
        fragments += 1;
        if !more {
            break;
        }
    }
    data.truncate(end);
    (identification.unwrap(), data, fragments)
}

/// Opens a UDP port with one small inbound datagram and returns the reply
/// metadata (src/dst swapped).
async fn udp_peer(harness: &mut Harness, app: SocketAddr, remote: SocketAddr) -> UdpMeta {
    harness.send(&udp_packet(app, remote, b"ping")).await;
    let (meta, _) = timeout(TIMEOUT, harness.udp.recv())
        .await
        .expect("UDP receive timed out")
        .expect("UDP queue closed");
    UdpMeta {
        src: meta.dst,
        dst: meta.src,
    }
}

fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|index| (index % 251) as u8).collect()
}

/// A 3000-byte IPv4 UDP reply over a 1500-byte MTU leaves as fragments with
/// correct headers and reassembles to the same datagram (T319).
#[tokio::test]
async fn oversized_udp_reply_is_fragmented_ipv4() {
    let mut harness = Harness::new();
    let app = SocketAddr::new(IpAddr::V4(STACK_IP), APP_PORT);
    let remote = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 5364);
    let reply = udp_peer(&mut harness, app, remote).await;
    let payload = pattern(3000);
    harness
        .handle
        .udp_send(reply, Bytes::from(payload.clone()))
        .await
        .expect("udp send");

    let (_, segment, fragments) = recv_reassembled_ipv4(&mut harness).await;
    assert!(fragments > 1, "3000 bytes do not fit one 1500-byte MTU");
    let fields = udp_fields(&segment);
    assert_eq!(fields.src_port, remote.port());
    assert_eq!(fields.dst_port, APP_PORT);
    assert_eq!(fields.payload, payload);
    assert_eq!(
        l4_checksum(Ipv4Addr::new(8, 8, 8, 8), STACK_IP, 17, &segment),
        0,
        "UDP checksum over the reassembled datagram"
    );
    harness.shutdown().await;
}

/// The same over IPv6, which smoltcp cannot fragment on its own: our egress
/// fragmenter must set the fragment header, keep one identification and the
/// UDP checksum of the whole datagram valid after reassembly.
#[tokio::test]
async fn oversized_udp_reply_is_fragmented_ipv6() {
    let mut harness = Harness::new();
    let app = SocketAddr::new(IpAddr::V6(STACK_IP6), APP_PORT);
    let remote = SocketAddr::new(IpAddr::V6(REMOTE_IP6), 5365);
    let reply = udp_peer(&mut harness, app, remote).await;
    let payload = pattern(2000);
    harness
        .handle
        .udp_send(reply, Bytes::from(payload.clone()))
        .await
        .expect("udp send");

    let (_, segment, fragments) = recv_reassembled_ipv6(&mut harness).await;
    assert!(fragments > 1, "2000 bytes do not fit one 1500-byte MTU");
    let fields = udp_fields(&segment);
    assert_eq!(fields.src_port, remote.port());
    assert_eq!(fields.dst_port, APP_PORT);
    assert_eq!(fields.payload, payload);
    assert_eq!(
        l4_checksum_v6(REMOTE_IP6, STACK_IP6, 17, &segment),
        0,
        "UDP checksum over the reassembled datagram"
    );
    harness.shutdown().await;
}

/// Exactly the MTU is one packet; one byte more is two fragments (IPv4 and
/// IPv6).
#[tokio::test]
async fn udp_reply_at_the_mtu_boundary() {
    let mut harness = Harness::new();
    let app4 = SocketAddr::new(IpAddr::V4(STACK_IP), APP_PORT);
    let remote4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 5366);
    let reply4 = udp_peer(&mut harness, app4, remote4).await;
    for (len, expected) in [(1500 - 28, 1), (1500 - 27, 2)] {
        harness
            .handle
            .udp_send(reply4, Bytes::from(pattern(len)))
            .await
            .expect("udp send");
        let (_, segment, fragments) = recv_reassembled_ipv4(&mut harness).await;
        assert_eq!(fragments, expected, "IPv4 payload {len}");
        assert_eq!(udp_fields(&segment).payload, pattern(len));
    }

    let app6 = SocketAddr::new(IpAddr::V6(STACK_IP6), APP_PORT);
    let remote6 = SocketAddr::new(IpAddr::V6(REMOTE_IP6), 5367);
    let reply6 = udp_peer(&mut harness, app6, remote6).await;
    for (len, expected) in [(1500 - 48, 1), (1500 - 47, 2)] {
        harness
            .handle
            .udp_send(reply6, Bytes::from(pattern(len)))
            .await
            .expect("udp send");
        let (_, segment, fragments) = recv_reassembled_ipv6(&mut harness).await;
        assert_eq!(fragments, expected, "IPv6 payload {len}");
        assert_eq!(udp_fields(&segment).payload, pattern(len));
    }
    harness.shutdown().await;
}

/// The largest IPv4 UDP payload (65507) leaves as 45 fragments of the full
/// 65535-byte datagram, through the egress ring.
#[tokio::test]
async fn maximum_udp_reply_is_fragmented_ipv4() {
    let mut harness = Harness::new();
    let app = SocketAddr::new(IpAddr::V4(STACK_IP), APP_PORT);
    let remote = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 5368);
    let reply = udp_peer(&mut harness, app, remote).await;
    let payload = pattern(65507);
    harness
        .handle
        .udp_send(reply, Bytes::from(payload.clone()))
        .await
        .expect("udp send");

    let (_, segment, fragments) = recv_reassembled_ipv4(&mut harness).await;
    assert_eq!(fragments, (65515usize).div_ceil(1480));
    assert_eq!(udp_fields(&segment).payload, payload);
    assert_eq!(
        l4_checksum(Ipv4Addr::new(8, 8, 8, 8), STACK_IP, 17, &segment),
        0
    );
    harness.shutdown().await;
}
