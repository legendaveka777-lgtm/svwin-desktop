//! End-to-end tests of the TCP relay.
//!
//! A packet-framed in-memory device stands in for the TUN descriptor: the test
//! crafts raw IPv4/TCP packets as the app inside the tunnel, the userspace
//! stack terminates them, the relay connects the accepted flow through an
//! outbound and pumps bytes back into the same device.

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use svwin_core::outbound::{
    BoxedStream, BuiltOutbound, DirectOutbound, NoopProtector, OpenUdpFuture, Outbound,
    OutboundError, Target, UdpSession,
};
use svwin_core::relay::{
    RelayError, RelayStats, SessionStats, UdpRelayOptions, relay_tcp, run_session,
    run_session_with_udp_options,
};
use svwin_core::router::{OutboundSet, Router};
use svwin_core::routing::{DomainRule, Network, RoutingTable, Rule};
use svwin_proto::vless::VlessAddress;
use svwin_transport::dns::{DnsConfig, DnsResolver, Upstream};
use svwin_transport::stack::{NetStack, ShutdownHandle, StackConfig, StackHandle, TcpIncoming};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{Notify, mpsc};
use tokio::time::timeout;

const STACK_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
const APP_PORT: u16 = 40_000;
const TIMEOUT: Duration = Duration::from_secs(5);

fn direct() -> DirectOutbound {
    DirectOutbound::new(Arc::new(NoopProtector))
}

const TCP_FIN: u8 = 0x01;
const TCP_RST: u8 = 0x04;
const TCP_SYN: u8 = 0x02;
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

fn tcp_packet(
    src: SocketAddr,
    dst: SocketAddr,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let (IpAddr::V4(src_ip), IpAddr::V4(dst_ip)) = (src.ip(), dst.ip()) else {
        panic!("tests use IPv4 only");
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

struct Parsed {
    protocol: u8,
    payload: Vec<u8>,
}

fn parse(packet: &[u8]) -> Parsed {
    assert_eq!(packet[0] >> 4, 4, "expected IPv4");
    let ihl = usize::from(packet[0] & 0x0f) * 4;
    let total = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    assert_eq!(total, packet.len(), "total length matches frame");
    assert_eq!(checksum(&packet[..ihl]), 0, "IPv4 header checksum");
    Parsed {
        protocol: packet[9],
        payload: packet[ihl..total].to_vec(),
    }
}

struct TcpFields {
    src_port: u16,
    dst_port: u16,
    seq: u32,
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
        flags: segment[13],
        payload: segment[header..].to_vec(),
    }
}

fn tcp_payload(packet: &[u8]) -> Vec<u8> {
    let parsed = parse(packet);
    if parsed.protocol != 6 {
        return Vec::new();
    }
    tcp_fields(&parsed.payload).payload
}

fn tcp_flags(packet: &[u8]) -> u8 {
    let parsed = parse(packet);
    if parsed.protocol != 6 {
        return 0;
    }
    tcp_fields(&parsed.payload).flags
}

// ---------------------------------------------------------------------------
// In-memory packet device (TUN semantics: one packet per read/write)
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

fn start_stack() -> (PacketDevice, StackHandle, mpsc::Receiver<TcpIncoming>) {
    let (stack_device, test_device) = packet_device();
    let stack = NetStack::spawn(stack_device, StackConfig::default());
    let tcp = stack.tcp_incoming().expect("TCP accept queue");
    (test_device, stack, tcp)
}

fn start_session_stack() -> (PacketDevice, StackHandle) {
    let (stack_device, test_device) = packet_device();
    let stack = NetStack::spawn(stack_device, StackConfig::default());
    (test_device, stack)
}

async fn send_packet(device: &mut PacketDevice, packet: &[u8]) {
    device.write_all(packet).await.expect("device write");
}

async fn recv_packet(device: &mut PacketDevice) -> Vec<u8> {
    let mut buffer = vec![0u8; 2048];
    let len = timeout(TIMEOUT, device.read(&mut buffer))
        .await
        .expect("timed out waiting for a packet")
        .expect("device read failed");
    buffer.truncate(len);
    buffer
}

async fn recv_until(
    device: &mut PacketDevice,
    mut predicate: impl FnMut(&[u8]) -> bool,
) -> Vec<u8> {
    timeout(TIMEOUT, async {
        loop {
            let packet = recv_packet(device).await;
            if predicate(&packet) {
                return packet;
            }
        }
    })
    .await
    .expect("timed out waiting for a matching packet")
}

async fn shutdown_stack(stack: StackHandle) {
    timeout(TIMEOUT, stack.shutdown())
        .await
        .expect("shutdown timed out")
        .expect("shutdown failed");
}

// ---------------------------------------------------------------------------
// TCP peer inside the tunnel
// ---------------------------------------------------------------------------

struct TcpPeer {
    src: SocketAddr,
    dst: SocketAddr,
    seq: u32,
    ack: u32,
}

impl TcpPeer {
    fn new(dst: SocketAddr) -> Self {
        Self::with_src(APP_PORT, dst)
    }

    fn with_src(src_port: u16, dst: SocketAddr) -> Self {
        Self {
            src: SocketAddr::new(IpAddr::V4(STACK_IP), src_port),
            dst,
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

fn is_synack(packet: &[u8], peer: &TcpPeer) -> bool {
    let parsed = parse(packet);
    if parsed.protocol != 6 {
        return false;
    }
    let fields = tcp_fields(&parsed.payload);
    fields.dst_port == peer.src.port()
        && fields.src_port == peer.dst.port()
        && fields.flags & (TCP_SYN | TCP_ACK) == TCP_SYN | TCP_ACK
}

async fn syn_handshake(device: &mut PacketDevice, peer: &mut TcpPeer) {
    send_packet(device, &peer.syn()).await;
    let synack = recv_until(device, |packet| is_synack(packet, peer)).await;
    peer.absorb(&synack);
    send_packet(device, &peer.ack()).await;
}

async fn accept(
    device: &mut PacketDevice,
    peer: &mut TcpPeer,
    tcp: &mut mpsc::Receiver<TcpIncoming>,
) -> TcpIncoming {
    syn_handshake(device, peer).await;
    timeout(TIMEOUT, tcp.recv())
        .await
        .expect("accept timed out")
        .expect("accept queue closed")
}

/// Sends `payload` in MSS-sized chunks and collects the echoed bytes,
/// acknowledging everything the stack sends back.
async fn echo_payload(device: &mut PacketDevice, peer: &mut TcpPeer, payload: &[u8]) -> Vec<u8> {
    let mut received = Vec::with_capacity(payload.len());
    let mut sent = 0;
    for chunk in payload.chunks(1000) {
        send_packet(device, &peer.data(chunk)).await;
        sent += chunk.len();
        while received.len() < sent {
            let packet = recv_until(device, |packet| {
                let parsed = parse(packet);
                parsed.protocol == 6 && !tcp_fields(&parsed.payload).payload.is_empty()
            })
            .await;
            peer.absorb(&packet);
            send_packet(device, &peer.ack()).await;
            received.extend_from_slice(&tcp_payload(&packet));
        }
    }
    received
}

// ---------------------------------------------------------------------------
// Servers and fake outbounds
// ---------------------------------------------------------------------------

async fn spawn_echo_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buffer = [0u8; 8192];
                loop {
                    match stream.read(&mut buffer).await {
                        Ok(0) | Err(_) => return,
                        Ok(read) => {
                            if stream.write_all(&buffer[..read]).await.is_err() {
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

/// Reads the request until EOF (half-close), then replies and closes.
async fn spawn_half_close_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let mut request = Vec::new();
        stream
            .read_to_end(&mut request)
            .await
            .expect("read request");
        stream.write_all(b"after-eof").await.expect("write reply");
        stream.shutdown().await.expect("shutdown");
    });
    addr
}

/// Outbound that records how many connects started and then blocks.
#[derive(Default)]
struct GateOutbound {
    started: AtomicUsize,
    gate: Notify,
}

impl Outbound for GateOutbound {
    fn connect<'a>(
        &'a self,
        _target: Target,
    ) -> Pin<Box<dyn Future<Output = Result<BoxedStream, OutboundError>> + Send + 'a>> {
        Box::pin(async move {
            self.started.fetch_add(1, Ordering::SeqCst);
            self.gate.notified().await;
            Err(OutboundError::Blocked)
        })
    }
}

/// Outbound that rejects the first connection and then dials directly.
#[derive(Default)]
struct FlakyOutbound {
    calls: AtomicUsize,
}

impl Outbound for FlakyOutbound {
    fn connect<'a>(
        &'a self,
        target: Target,
    ) -> Pin<Box<dyn Future<Output = Result<BoxedStream, OutboundError>> + Send + 'a>> {
        Box::pin(async move {
            if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
                return Err(OutboundError::Blocked);
            }
            direct().connect(target).await
        })
    }
}

// ---------------------------------------------------------------------------
// relay_tcp tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn relay_echoes_both_directions() {
    let server = spawn_echo_server().await;
    let (mut device, stack, mut tcp) = start_stack();
    let mut peer = TcpPeer::new(server);
    let incoming = accept(&mut device, &mut peer, &mut tcp).await;
    assert_eq!(incoming.meta.original_dst, server);

    let outbound: Arc<dyn Outbound> = Arc::new(direct());
    let relay = tokio::spawn({
        let outbound = Arc::clone(&outbound);
        async move { relay_tcp(incoming, outbound.as_ref()).await }
    });

    send_packet(&mut device, &peer.data(b"ping")).await;
    let echoed = recv_until(&mut device, |packet| tcp_payload(packet) == b"ping").await;
    peer.absorb(&echoed);
    send_packet(&mut device, &peer.ack()).await;
    send_packet(&mut device, &peer.fin()).await;
    recv_until(&mut device, |packet| tcp_flags(packet) & TCP_FIN != 0).await;

    let stats = timeout(TIMEOUT, relay)
        .await
        .expect("relay timed out")
        .expect("relay task panicked")
        .expect("relay failed");
    assert_eq!(
        stats,
        RelayStats {
            client_to_outbound: 4,
            outbound_to_client: 4,
        }
    );
    shutdown_stack(stack).await;
}

#[tokio::test]
async fn relay_half_close_allows_late_reply() {
    let server = spawn_half_close_server().await;
    let (mut device, stack, mut tcp) = start_stack();
    let mut peer = TcpPeer::new(server);
    let incoming = accept(&mut device, &mut peer, &mut tcp).await;

    let outbound: Arc<dyn Outbound> = Arc::new(direct());
    let relay = tokio::spawn({
        let outbound = Arc::clone(&outbound);
        async move { relay_tcp(incoming, outbound.as_ref()).await }
    });

    send_packet(&mut device, &peer.data(b"request")).await;
    // Half-close: the server must still be able to answer after seeing EOF.
    send_packet(&mut device, &peer.fin()).await;
    let reply = recv_until(&mut device, |packet| tcp_payload(packet) == b"after-eof").await;
    peer.absorb(&reply);
    recv_until(&mut device, |packet| tcp_flags(packet) & TCP_FIN != 0).await;

    let stats = timeout(TIMEOUT, relay)
        .await
        .expect("relay timed out")
        .expect("relay task panicked")
        .expect("relay failed");
    assert_eq!(
        stats,
        RelayStats {
            client_to_outbound: 7,
            outbound_to_client: 9,
        }
    );
    shutdown_stack(stack).await;
}

#[tokio::test]
async fn relay_bytes_are_counted_after_roundtrip() {
    let server = spawn_echo_server().await;
    let (mut device, stack, mut tcp) = start_stack();
    let mut peer = TcpPeer::new(server);
    let incoming = accept(&mut device, &mut peer, &mut tcp).await;

    let outbound: Arc<dyn Outbound> = Arc::new(direct());
    let relay = tokio::spawn({
        let outbound = Arc::clone(&outbound);
        async move { relay_tcp(incoming, outbound.as_ref()).await }
    });

    let payload: Vec<u8> = (0..4096).map(|index| (index % 251) as u8).collect();
    let echoed = echo_payload(&mut device, &mut peer, &payload).await;
    assert_eq!(echoed, payload);

    send_packet(&mut device, &peer.fin()).await;
    recv_until(&mut device, |packet| tcp_flags(packet) & TCP_FIN != 0).await;

    let stats = timeout(TIMEOUT, relay)
        .await
        .expect("relay timed out")
        .expect("relay task panicked")
        .expect("relay failed");
    assert_eq!(stats.client_to_outbound, payload.len() as u64);
    assert_eq!(stats.outbound_to_client, payload.len() as u64);
    shutdown_stack(stack).await;
}

#[tokio::test]
async fn relay_preserves_a_large_payload() {
    let server = spawn_echo_server().await;
    let (mut device, stack, mut tcp) = start_stack();
    let mut peer = TcpPeer::new(server);
    let incoming = accept(&mut device, &mut peer, &mut tcp).await;

    let outbound: Arc<dyn Outbound> = Arc::new(direct());
    let relay = tokio::spawn({
        let outbound = Arc::clone(&outbound);
        async move { relay_tcp(incoming, outbound.as_ref()).await }
    });

    // Several relay buffers in each direction, so the copy has to refill and
    // flush many times instead of fitting into one buffer.
    let payload: Vec<u8> = (0..256 * 1024).map(|index| (index % 251) as u8).collect();
    let echoed = echo_payload(&mut device, &mut peer, &payload).await;
    assert_eq!(echoed, payload);

    send_packet(&mut device, &peer.fin()).await;
    recv_until(&mut device, |packet| tcp_flags(packet) & TCP_FIN != 0).await;

    let stats = timeout(TIMEOUT, relay)
        .await
        .expect("relay timed out")
        .expect("relay task panicked")
        .expect("relay failed");
    assert_eq!(stats.client_to_outbound, payload.len() as u64);
    assert_eq!(stats.outbound_to_client, payload.len() as u64);
    shutdown_stack(stack).await;
}

#[tokio::test]
async fn outbound_error_closes_tunnel_stream() {
    let (mut device, stack, mut tcp) = start_stack();
    let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 443);
    let mut peer = TcpPeer::new(dst);
    let incoming = accept(&mut device, &mut peer, &mut tcp).await;

    let error = relay_tcp(incoming, &BuiltOutbound::Block)
        .await
        .expect_err("a blocking outbound must fail the relay");
    assert!(
        matches!(error, RelayError::Outbound(_)),
        "unexpected: {error:?}"
    );

    // Design §3.3 item 4: an error aborts the tunnel-side stream with a RST,
    // so the app sees the failure immediately instead of a half-closed FIN.
    let packet = recv_until(&mut device, |packet| tcp_flags(packet) & TCP_RST != 0).await;
    let parsed = parse(&packet);
    assert_eq!(tcp_fields(&parsed.payload).dst_port, peer.src.port());
    shutdown_stack(stack).await;
}

// ---------------------------------------------------------------------------
// run_session tests
// ---------------------------------------------------------------------------

/// Router with one outbound and no rules.
fn single_router(outbound: Arc<dyn Outbound>) -> Arc<Router> {
    let mut set = OutboundSet::default();
    set.insert("direct", outbound).expect("insert outbound");
    Arc::new(Router::from_parts(
        set,
        RoutingTable::new(Vec::new(), "direct", None),
    ))
}

#[tokio::test]
async fn run_session_relays_through_stack() {
    let server = spawn_echo_server().await;
    let (mut device, stack) = start_session_stack();
    let shutdown = stack.shutdown_handle().expect("running stack");
    let session = tokio::spawn(run_session(
        stack,
        single_router(Arc::new(direct())),
        8,
        None,
        Arc::new(SessionStats::default()),
    ));

    let mut peer = TcpPeer::new(server);
    syn_handshake(&mut device, &mut peer).await;
    let echoed = echo_payload(&mut device, &mut peer, b"through the stack").await;
    assert_eq!(echoed, b"through the stack");

    send_packet(&mut device, &peer.fin()).await;
    recv_until(&mut device, |packet| tcp_flags(packet) & TCP_FIN != 0).await;
    shutdown.shutdown();
    timeout(TIMEOUT, session)
        .await
        .expect("session timed out")
        .expect("session task panicked")
        .expect("session failed");
}

/// Outbound stream that never ends on its own: the peer side stays open
/// after the app half closed, so the relay can only drain it until the
/// stream policy deadline.
struct StuckStream;

impl AsyncRead for StuckStream {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}

impl AsyncWrite for StuckStream {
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

/// Outbound that hands out [`StuckStream`]s and counts connects.
#[derive(Default)]
struct StuckOutbound {
    started: AtomicUsize,
}

impl Outbound for StuckOutbound {
    fn connect<'a>(
        &'a self,
        _target: Target,
    ) -> Pin<Box<dyn Future<Output = Result<BoxedStream, OutboundError>> + Send + 'a>> {
        self.started.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Ok(Box::new(StuckStream) as BoxedStream) })
    }
}

#[tokio::test]
async fn half_closed_relay_releases_its_slot() {
    let (mut device, stack) = start_session_stack();
    let shutdown = stack.shutdown_handle().expect("running stack");
    let outbound = Arc::new(StuckOutbound::default());
    let session = tokio::spawn(run_session(
        stack,
        single_router(outbound.clone()),
        1,
        None,
        Arc::new(SessionStats::default()),
    ));

    let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 3)), 443);
    let mut first = TcpPeer::with_src(41_001, dst);
    syn_handshake(&mut device, &mut first).await;
    timeout(TIMEOUT, async {
        while outbound.started.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("first relay never started");

    // The app half closes; the outbound side stays open, so the relay can
    // only drain it until the stream policy deadline (downlinkOnly = 1 s).
    send_packet(&mut device, &first.fin()).await;

    let mut second = TcpPeer::with_src(41_002, dst);
    syn_handshake(&mut device, &mut second).await;
    // Without releasing the slot at the half close this would wait for the
    // whole drain.
    timeout(Duration::from_millis(300), async {
        while outbound.started.load(Ordering::SeqCst) < 2 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("half-closed relay kept its connection slot");

    shutdown.shutdown();
    timeout(TIMEOUT, session)
        .await
        .expect("session timed out")
        .expect("session task panicked")
        .expect("session failed");
}

#[tokio::test]
async fn run_session_limits_concurrency() {
    let (mut device, stack) = start_session_stack();
    let shutdown = stack.shutdown_handle().expect("running stack");
    let outbound = Arc::new(GateOutbound::default());
    let session = tokio::spawn(run_session(
        stack,
        single_router(outbound.clone()),
        1,
        None,
        Arc::new(SessionStats::default()),
    ));

    let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)), 443);
    let mut first = TcpPeer::with_src(40_001, dst);
    syn_handshake(&mut device, &mut first).await;
    // Wait until the first connection is accepted and its relay holds the
    // only permit; the listener is re-armed only after promotion.
    timeout(TIMEOUT, async {
        while outbound.started.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("first relay never started");

    let mut second = TcpPeer::with_src(40_002, dst);
    syn_handshake(&mut device, &mut second).await;

    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        outbound.started.load(Ordering::SeqCst),
        1,
        "max_conns must cap parallel relays"
    );

    shutdown.shutdown();
    timeout(TIMEOUT, session)
        .await
        .expect("session timed out")
        .expect("session task panicked")
        .expect("session failed");
}

#[tokio::test]
async fn stack_shutdown_ends_session() {
    let (_device, stack) = start_session_stack();
    let shutdown = stack.shutdown_handle().expect("running stack");
    let session = tokio::spawn(run_session(
        stack,
        single_router(Arc::new(direct())),
        4,
        None,
        Arc::new(SessionStats::default()),
    ));

    shutdown.shutdown();
    timeout(TIMEOUT, session)
        .await
        .expect("session timed out")
        .expect("session task panicked")
        .expect("session failed");
}

#[tokio::test]
async fn run_session_keeps_serving_after_outbound_error() {
    let server = spawn_echo_server().await;
    let (mut device, stack) = start_session_stack();
    let shutdown = stack.shutdown_handle().expect("running stack");
    let session = tokio::spawn(run_session(
        stack,
        single_router(Arc::new(FlakyOutbound::default())),
        4,
        None,
        Arc::new(SessionStats::default()),
    ));

    // First connection fails in the outbound; the app side gets a RST.
    let mut first = TcpPeer::with_src(40_101, server);
    syn_handshake(&mut device, &mut first).await;
    recv_until(&mut device, |packet| tcp_flags(packet) & TCP_RST != 0).await;

    // The session keeps serving: the next connection is relayed normally.
    let mut second = TcpPeer::with_src(40_102, server);
    syn_handshake(&mut device, &mut second).await;
    let echoed = echo_payload(&mut device, &mut second, b"still alive").await;
    assert_eq!(echoed, b"still alive");

    send_packet(&mut device, &second.fin()).await;
    recv_until(&mut device, |packet| tcp_flags(packet) & TCP_FIN != 0).await;
    shutdown.shutdown();
    timeout(TIMEOUT, session)
        .await
        .expect("session timed out")
        .expect("session task panicked")
        .expect("session failed");
}

#[tokio::test]
async fn run_session_routes_connections_to_different_outbounds() {
    let echo = spawn_echo_server().await;
    // A bound-but-never-accepting listener keeps the blocked port reserved.
    let blocked = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind blocked");
    let blocked_addr = blocked.local_addr().expect("blocked addr");

    let (mut device, stack) = start_session_stack();
    let shutdown = stack.shutdown_handle().expect("running stack");
    let stats = stack.stats_handle();
    let mut set = OutboundSet::default();
    set.insert("direct", Arc::new(direct()))
        .expect("insert direct");
    set.insert("block", Arc::new(BuiltOutbound::Block))
        .expect("insert block");
    let rules = vec![Rule {
        domain: Vec::new(),
        ip: Vec::new(),
        geo_domain: Vec::new(),
        geo_ip: Vec::new(),
        protocol: Vec::new(),
        port: Some(blocked_addr.port()..=blocked_addr.port()),
        network: None,
        app_uid: None,
        outbound_tag: "block".to_string(),
    }];
    let router = Arc::new(Router::from_parts(
        set,
        RoutingTable::new(rules, "direct", None),
    ));
    let session = tokio::spawn(run_session(
        stack,
        router,
        4,
        None,
        Arc::new(SessionStats::default()),
    ));

    // The echo port matches no rule: the connection is relayed directly.
    let mut direct_peer = TcpPeer::with_src(40_301, echo);
    syn_handshake(&mut device, &mut direct_peer).await;
    let echoed = echo_payload(&mut device, &mut direct_peer, b"routed direct").await;
    assert_eq!(echoed, b"routed direct");
    send_packet(&mut device, &direct_peer.fin()).await;
    recv_until(&mut device, |packet| tcp_flags(packet) & TCP_FIN != 0).await;

    // The blocked port matches the rule: the outbound refuses and the app
    // sees a FIN instead of a relayed stream.
    let mut blocked_peer = TcpPeer::with_src(40_302, blocked_addr);
    syn_handshake(&mut device, &mut blocked_peer).await;
    recv_until(&mut device, |packet| tcp_flags(packet) & TCP_FIN != 0).await;

    shutdown.shutdown();
    timeout(TIMEOUT, session)
        .await
        .expect("session timed out")
        .expect("session task panicked")
        .expect("session failed");
    let snapshot = stats.snapshot();
    assert!(snapshot.rx_bytes > 0, "stack saw no inbound bytes");
    assert!(snapshot.tx_bytes > 0, "stack saw no outbound bytes");
    drop(blocked);
}

#[tokio::test]
async fn run_session_sniffs_http_host_for_routing() {
    let echo = spawn_echo_server().await;
    let (mut device, stack) = start_session_stack();
    let shutdown = stack.shutdown_handle().expect("running stack");
    let mut set = OutboundSet::default();
    set.insert("direct", Arc::new(direct()))
        .expect("insert direct");
    set.insert("block", Arc::new(BuiltOutbound::Block))
        .expect("insert block");
    let rules = vec![Rule {
        domain: vec![DomainRule::Suffix("example.com".to_string())],
        ip: Vec::new(),
        geo_domain: Vec::new(),
        geo_ip: Vec::new(),
        protocol: Vec::new(),
        port: None,
        network: Some(Network::Tcp),
        app_uid: None,
        outbound_tag: "block".to_string(),
    }];
    let router = Arc::new(Router::from_parts(
        set,
        RoutingTable::new(rules, "direct", None),
    ));
    let session = tokio::spawn(run_session(
        stack,
        router,
        4,
        None,
        Arc::new(SessionStats::default()),
    ));

    // The Host header names a blocked domain, so the connection must be
    // closed even though the dialed address is the echo server.
    let mut blocked = TcpPeer::with_src(40_401, echo);
    syn_handshake(&mut device, &mut blocked).await;
    send_packet(
        &mut device,
        &blocked.data(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"),
    )
    .await;
    recv_until(&mut device, |packet| {
        tcp_flags(packet) & (TCP_RST | TCP_FIN) != 0
    })
    .await;

    // A different host is relayed unchanged: sniffing must replay the bytes
    // it consumed.
    let mut allowed = TcpPeer::with_src(40_402, echo);
    syn_handshake(&mut device, &mut allowed).await;
    let request = b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";
    let echoed = echo_payload(&mut device, &mut allowed, request).await;
    assert_eq!(echoed, request);
    send_packet(&mut device, &allowed.fin()).await;
    recv_until(&mut device, |packet| {
        tcp_flags(packet) & (TCP_RST | TCP_FIN) != 0
    })
    .await;

    shutdown.shutdown();
    timeout(TIMEOUT, session)
        .await
        .expect("session timed out")
        .expect("session task panicked")
        .expect("session failed");
}

// ---------------------------------------------------------------------------
// DNS interception tests
// ---------------------------------------------------------------------------

const DNS_SERVER: Ipv4Addr = Ipv4Addr::new(10, 111, 222, 2);
const DNS_CLIENT_PORT: u16 = 55_555;

/// Raw A query for `name` with transaction id `id`.
fn dns_query(name: &str, id: u16) -> Vec<u8> {
    dns_query_type(name, id, 1)
}

/// Raw query for `name`/`record_type` with transaction id `id`.
fn dns_query_type(name: &str, id: u16, record_type: u16) -> Vec<u8> {
    let mut message = Vec::new();
    message.extend_from_slice(&id.to_be_bytes());
    message.extend_from_slice(&0x0100u16.to_be_bytes()); // recursion desired
    message.extend_from_slice(&1u16.to_be_bytes()); // one question
    message.extend_from_slice(&[0, 0, 0, 0, 0, 0]); // no answers/authority/additional
    for label in name.split('.') {
        message.push(u8::try_from(label.len()).expect("label fits"));
        message.extend_from_slice(label.as_bytes());
    }
    message.push(0);
    message.extend_from_slice(&record_type.to_be_bytes());
    message.extend_from_slice(&1u16.to_be_bytes()); // IN
    message
}

/// A response to `query` with one A answer.
fn dns_answer(query: &[u8], address: [u8; 4]) -> Vec<u8> {
    dns_answer_rdata(query, 1, &address)
}

/// A response to `query` with one AAAA answer.
fn dns_answer_aaaa(query: &[u8], address: [u8; 16]) -> Vec<u8> {
    dns_answer_rdata(query, 28, &address)
}

/// A response to `query` with one IN answer of `record_type` carrying `rdata`.
fn dns_answer_rdata(query: &[u8], record_type: u16, rdata: &[u8]) -> Vec<u8> {
    let mut reply = Vec::new();
    reply.extend_from_slice(&query[..2]); // same id
    reply.extend_from_slice(&0x8180u16.to_be_bytes()); // response, RD, RA, NOERROR
    reply.extend_from_slice(&1u16.to_be_bytes()); // question
    reply.extend_from_slice(&1u16.to_be_bytes()); // answer
    reply.extend_from_slice(&[0, 0, 0, 0]); // authority/additional
    reply.extend_from_slice(&query[12..]); // question section
    reply.extend_from_slice(&[0xc0, 0x0c]); // pointer to the question name
    reply.extend_from_slice(&record_type.to_be_bytes());
    reply.extend_from_slice(&1u16.to_be_bytes()); // IN
    reply.extend_from_slice(&60u32.to_be_bytes()); // TTL
    reply.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    reply.extend_from_slice(rdata);
    reply
}

/// A response to `query` with `count` A answers: past the 512-byte UDP limit.
fn dns_big_answer(query: &[u8], count: u8) -> Vec<u8> {
    let mut reply = Vec::new();
    reply.extend_from_slice(&query[..2]);
    reply.extend_from_slice(&0x8180u16.to_be_bytes());
    reply.extend_from_slice(&1u16.to_be_bytes());
    reply.extend_from_slice(&u16::from(count).to_be_bytes());
    reply.extend_from_slice(&[0, 0, 0, 0]);
    reply.extend_from_slice(&query[12..]);
    for index in 0..count {
        reply.extend_from_slice(&[0xc0, 0x0c]);
        reply.extend_from_slice(&1u16.to_be_bytes());
        reply.extend_from_slice(&1u16.to_be_bytes());
        reply.extend_from_slice(&60u32.to_be_bytes());
        reply.extend_from_slice(&4u16.to_be_bytes());
        reply.extend_from_slice(&[10, 0, 0, index]);
    }
    reply
}

fn dns_rcode(message: &[u8]) -> u8 {
    message[3] & 0x0f
}

fn dns_answer_count(message: &[u8]) -> u16 {
    u16::from_be_bytes([message[6], message[7]])
}

/// Sends `payload` as TCP data segments from the peer inside the tunnel.
async fn send_tcp(device: &mut PacketDevice, peer: &mut TcpPeer, payload: &[u8]) {
    for chunk in payload.chunks(1000) {
        send_packet(device, &peer.data(chunk)).await;
    }
}

/// Reads one length-prefixed DNS message from the tunnel TCP stream,
/// acknowledging every segment; `buffer` keeps the bytes of a partial frame
/// between calls.
async fn recv_dns_tcp(
    device: &mut PacketDevice,
    peer: &mut TcpPeer,
    buffer: &mut Vec<u8>,
) -> Vec<u8> {
    loop {
        if buffer.len() >= 2 {
            let length = usize::from(u16::from_be_bytes([buffer[0], buffer[1]]));
            if buffer.len() >= 2 + length {
                let message = buffer[2..2 + length].to_vec();
                buffer.drain(..2 + length);
                return message;
            }
        }
        let packet = recv_until(device, |packet| {
            let parsed = parse(packet);
            parsed.protocol == 6 && !tcp_fields(&parsed.payload).payload.is_empty()
        })
        .await;
        peer.absorb(&packet);
        send_packet(device, &peer.ack()).await;
        buffer.extend_from_slice(&tcp_payload(&packet));
    }
}

/// Outbound that ignores the target and dials `address`: tests redirect a
/// tunnel destination (a DNS server or a DoT host) to a local server.
struct RedirectOutbound {
    address: SocketAddr,
}

impl Outbound for RedirectOutbound {
    fn connect<'a>(
        &'a self,
        _target: Target,
    ) -> Pin<Box<dyn Future<Output = Result<BoxedStream, OutboundError>> + Send + 'a>> {
        Box::pin(async move {
            let stream = tokio::net::TcpStream::connect(self.address).await?;
            Ok(Box::new(stream) as BoxedStream)
        })
    }
}

/// TCP DNS server answering every framed query with one A record.
async fn spawn_tcp_dns_server(address: [u8; 4]) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("address");
    tokio::spawn(async move {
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
                    let reply = dns_answer(&query, address);
                    let Ok(length) = u16::try_from(reply.len()) else {
                        return;
                    };
                    if stream.write_all(&length.to_be_bytes()).await.is_err()
                        || stream.write_all(&reply).await.is_err()
                    {
                        return;
                    }
                }
            });
        }
    });
    addr
}

/// One IPv4/UDP packet with a valid checksum.
fn udp_packet(src: SocketAddr, dst: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let (IpAddr::V4(src_ip), IpAddr::V4(dst_ip)) = (src.ip(), dst.ip()) else {
        panic!("tests use IPv4 only");
    };
    let length = 8 + payload.len();
    let mut segment = Vec::with_capacity(length);
    segment.extend_from_slice(&src.port().to_be_bytes());
    segment.extend_from_slice(&dst.port().to_be_bytes());
    segment.extend_from_slice(&(length as u16).to_be_bytes());
    segment.extend_from_slice(&[0, 0]);
    segment.extend_from_slice(payload);
    let mut checksum = l4_checksum(src_ip, dst_ip, 17, &segment);
    if checksum == 0 {
        // A computed zero is transmitted as all ones (RFC 768).
        checksum = 0xffff;
    }
    segment[6..8].copy_from_slice(&checksum.to_be_bytes());
    ipv4_packet(src_ip, dst_ip, 17, &segment)
}

struct UdpFields {
    src_port: u16,
    dst_port: u16,
    payload: Vec<u8>,
}

fn udp_fields(segment: &[u8]) -> UdpFields {
    assert!(segment.len() >= 8, "short UDP datagram");
    UdpFields {
        src_port: u16::from_be_bytes([segment[0], segment[1]]),
        dst_port: u16::from_be_bytes([segment[2], segment[3]]),
        payload: segment[8..].to_vec(),
    }
}

async fn send_udp(device: &mut PacketDevice, dst_port: u16, payload: &[u8]) {
    send_udp_from(
        device,
        SocketAddr::new(IpAddr::V4(STACK_IP), DNS_CLIENT_PORT),
        SocketAddr::new(IpAddr::V4(DNS_SERVER), dst_port),
        payload,
    )
    .await;
}

async fn send_udp_from(
    device: &mut PacketDevice,
    src: SocketAddr,
    dst: SocketAddr,
    payload: &[u8],
) {
    let packet = udp_packet(src, dst, payload);
    send_packet(device, &packet).await;
}

/// Waits for the UDP reply whose source port is `src_port`.
async fn recv_udp(device: &mut PacketDevice, src_port: u16) -> UdpFields {
    let packet = recv_until(device, |packet| {
        let parsed = parse(packet);
        parsed.protocol == 17
            && u16::from_be_bytes([parsed.payload[0], parsed.payload[1]]) == src_port
    })
    .await;
    udp_fields(&parse(&packet).payload)
}

/// Waits for the DNS reply (UDP from port 53) and returns it.
async fn recv_dns_reply(device: &mut PacketDevice) -> DnsReply {
    let packet = recv_until(device, |packet| {
        let parsed = parse(packet);
        parsed.protocol == 17 && u16::from_be_bytes([parsed.payload[0], parsed.payload[1]]) == 53
    })
    .await;
    let fields = udp_fields(&parse(&packet).payload);
    DnsReply {
        src_ip: Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]),
        dst_ip: Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]),
        src_port: fields.src_port,
        dst_port: fields.dst_port,
        payload: fields.payload,
    }
}

struct DnsReply {
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    payload: Vec<u8>,
}

struct MockDnsUpstream {
    addr: SocketAddr,
    queries: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for MockDnsUpstream {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Spawns a UDP DNS server on localhost. `responder` returns `None` to stay
/// silent.
async fn mock_dns_upstream<F>(responder: F) -> MockDnsUpstream
where
    F: Fn(&[u8]) -> Option<Vec<u8>> + Send + Sync + 'static,
{
    mock_dns_upstream_delayed(|_| Duration::ZERO, responder).await
}

/// Like [`mock_dns_upstream`], but every query is answered after `delay(query)`
/// in its own task, so a slow answer does not hold back later queries.
async fn mock_dns_upstream_delayed<F, D>(delay: D, responder: F) -> MockDnsUpstream
where
    F: Fn(&[u8]) -> Option<Vec<u8>> + Send + Sync + 'static,
    D: Fn(&[u8]) -> Duration + Send + Sync + 'static,
{
    let socket = Arc::new(
        UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind DNS upstream"),
    );
    let addr = socket.local_addr().expect("DNS upstream address");
    let queries = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&queries);
    let responder = Arc::new(responder);
    let delay = Arc::new(delay);
    let task = tokio::spawn(async move {
        let mut buffer = vec![0u8; 2048];
        loop {
            let Ok((len, peer)) = socket.recv_from(&mut buffer).await else {
                break;
            };
            counter.fetch_add(1, Ordering::Relaxed);
            let request = buffer[..len].to_vec();
            let socket = Arc::clone(&socket);
            let responder = Arc::clone(&responder);
            let wait = delay(&request);
            tokio::spawn(async move {
                if !wait.is_zero() {
                    tokio::time::sleep(wait).await;
                }
                if let Some(reply) = responder(&request) {
                    let _ = socket.send_to(&reply, peer).await;
                }
            });
        }
    });
    MockDnsUpstream {
        addr,
        queries,
        task,
    }
}

fn dns_resolver(upstream: SocketAddr) -> Arc<DnsResolver> {
    Arc::new(DnsResolver::new(
        DnsConfig {
            upstreams: vec![Upstream::plain(upstream)],
            ..DnsConfig::default()
        },
        Arc::new(NoopProtector),
    ))
}

struct DnsSession {
    device: PacketDevice,
    shutdown: ShutdownHandle,
    stats: Arc<SessionStats>,
    task: tokio::task::JoinHandle<Result<(), RelayError>>,
}

fn start_dns_session(dns: Option<Arc<DnsResolver>>) -> DnsSession {
    start_session_with_router(single_router(Arc::new(direct())), dns)
}

fn start_session_with_router(router: Arc<Router>, dns: Option<Arc<DnsResolver>>) -> DnsSession {
    let (device, stack) = start_session_stack();
    let shutdown = stack.shutdown_handle().expect("running stack");
    let stats = Arc::new(SessionStats::default());
    let task = tokio::spawn(run_session(stack, router, 4, dns, Arc::clone(&stats)));
    DnsSession {
        device,
        shutdown,
        stats,
        task,
    }
}

impl DnsSession {
    async fn stop(self) {
        self.shutdown.shutdown();
        timeout(TIMEOUT, self.task)
            .await
            .expect("session timed out")
            .expect("session task panicked")
            .expect("session failed");
    }
}

async fn wait_for(mut predicate: impl FnMut() -> bool) {
    timeout(TIMEOUT, async {
        while !predicate() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("condition was not reached in time");
}

#[tokio::test]
async fn dns_query_is_answered_through_the_tunnel() {
    let upstream = mock_dns_upstream(|query| Some(dns_answer(query, [1, 2, 3, 4]))).await;
    let mut session = start_dns_session(Some(dns_resolver(upstream.addr)));

    let query = dns_query("example.com", 7);
    send_udp(&mut session.device, 53, &query).await;
    let reply = recv_dns_reply(&mut session.device).await;

    assert_eq!(reply.src_port, 53);
    assert_eq!(reply.dst_port, DNS_CLIENT_PORT);
    assert_eq!(
        reply.src_ip, DNS_SERVER,
        "reply comes from the queried server"
    );
    assert_eq!(reply.dst_ip, STACK_IP, "reply goes back to the client");
    assert_eq!(&reply.payload[..2], &7u16.to_be_bytes());
    assert_eq!(dns_rcode(&reply.payload), 0);
    assert_eq!(dns_answer_count(&reply.payload), 1);
    assert_eq!(&reply.payload[reply.payload.len() - 4..], &[1, 2, 3, 4]);
    let stats = session.stats.snapshot();
    assert_eq!(stats.dns_queries, 1);
    assert_eq!(stats.dns_answered, 1);
    assert_eq!(stats.dns_failed, 0);
    session.stop().await;
}

#[tokio::test]
async fn dns_cache_hit_skips_the_upstream() {
    let upstream = mock_dns_upstream(|query| Some(dns_answer(query, [5, 6, 7, 8]))).await;
    let mut session = start_dns_session(Some(dns_resolver(upstream.addr)));

    for id in [1, 2] {
        send_udp(&mut session.device, 53, &dns_query("example.com", id)).await;
        let reply = recv_dns_reply(&mut session.device).await;
        assert_eq!(&reply.payload[..2], &id.to_be_bytes());
        assert_eq!(dns_answer_count(&reply.payload), 1);
    }

    assert_eq!(
        upstream.queries.load(Ordering::Relaxed),
        1,
        "the second query must be served from the cache"
    );
    assert_eq!(session.stats.snapshot().dns_answered, 2);
    session.stop().await;
}

#[tokio::test]
async fn dns_upstream_error_returns_servfail() {
    // A bound-then-closed UDP port answers with ICMP unreachable.
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
    let dead = socket.local_addr().expect("address");
    drop(socket);
    let mut session = start_dns_session(Some(dns_resolver(dead)));

    send_udp(&mut session.device, 53, &dns_query("example.com", 3)).await;
    let reply = recv_dns_reply(&mut session.device).await;
    assert_eq!(&reply.payload[..2], &3u16.to_be_bytes());
    assert_eq!(dns_rcode(&reply.payload), 2, "upstream failure is SERVFAIL");
    let stats = session.stats.snapshot();
    assert_eq!(stats.dns_queries, 1);
    assert_eq!(stats.dns_failed, 1);
    assert_eq!(stats.dns_answered, 0);
    session.stop().await;
}

#[tokio::test]
async fn non_dns_udp_is_dropped_and_counted() {
    let mut session =
        start_udp_session(Arc::new(TcpOnlyOutbound), None, UdpRelayOptions::default());
    send_udp(&mut session.device, 443, b"quic").await;
    wait_for(|| session.stats.snapshot().udp_dropped == 1).await;

    let stats = session.stats.snapshot();
    assert_eq!(stats.udp_dropped, 1);
    assert_eq!(stats.udp_sessions, 0);
    assert_eq!(stats.dns_queries, 0);

    // Nothing is sent back for a dropped datagram.
    let mut buffer = vec![0u8; 2048];
    assert!(
        timeout(Duration::from_millis(200), session.device.read(&mut buffer))
            .await
            .is_err(),
        "dropped UDP must not be answered"
    );
    session.stop().await;
}

// ---------------------------------------------------------------------------
// DNS over TCP and DoT tests
// ---------------------------------------------------------------------------

const DOT_SERVER: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 1);

/// Opens a TCP connection to `dst` through the tunnel.
async fn tcp_connect(device: &mut PacketDevice, peer: &mut TcpPeer) {
    syn_handshake(device, peer).await;
}

#[tokio::test]
async fn dns_tcp_a_query_is_answered_through_the_tunnel() {
    let upstream = mock_dns_upstream(|query| Some(dns_answer(query, [1, 2, 3, 4]))).await;
    let mut session = start_dns_session(Some(dns_resolver(upstream.addr)));

    let mut peer = TcpPeer::new(SocketAddr::new(IpAddr::V4(DNS_SERVER), 53));
    tcp_connect(&mut session.device, &mut peer).await;

    let query = dns_query("example.com", 7);
    let mut framed = Vec::new();
    framed.extend_from_slice(&u16::try_from(query.len()).unwrap().to_be_bytes());
    framed.extend_from_slice(&query);
    send_tcp(&mut session.device, &mut peer, &framed).await;

    let mut buffer = Vec::new();
    let reply = recv_dns_tcp(&mut session.device, &mut peer, &mut buffer).await;
    assert_eq!(&reply[..2], &query[..2], "transaction id is echoed");
    assert_eq!(dns_rcode(&reply), 0);
    assert_eq!(dns_answer_count(&reply), 1);
    let stats = session.stats.snapshot();
    assert_eq!(stats.dns_queries, 1);
    assert_eq!(stats.dns_answered, 1);
    assert_eq!(stats.dns_failed, 0);
    assert_eq!(stats.dns_tcp_fallback, 0);
    session.stop().await;
}

#[tokio::test]
async fn dns_tcp_aaaa_query_is_answered_through_the_tunnel() {
    let upstream = mock_dns_upstream(|query| {
        Some(dns_answer_aaaa(
            query,
            [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        ))
    })
    .await;
    let mut session = start_dns_session(Some(dns_resolver(upstream.addr)));

    let mut peer = TcpPeer::new(SocketAddr::new(IpAddr::V4(DNS_SERVER), 53));
    tcp_connect(&mut session.device, &mut peer).await;

    let query = dns_query_type("example.com", 8, 28); // AAAA
    let mut framed = Vec::new();
    framed.extend_from_slice(&u16::try_from(query.len()).unwrap().to_be_bytes());
    framed.extend_from_slice(&query);
    send_tcp(&mut session.device, &mut peer, &framed).await;

    let mut buffer = Vec::new();
    let reply = recv_dns_tcp(&mut session.device, &mut peer, &mut buffer).await;
    assert_eq!(dns_rcode(&reply), 0);
    assert_eq!(dns_answer_count(&reply), 1);
    assert_eq!(session.stats.snapshot().dns_answered, 1);
    session.stop().await;
}

#[tokio::test]
async fn dns_tcp_large_answer_is_not_truncated() {
    let upstream = mock_dns_upstream(|query| Some(dns_big_answer(query, 40))).await;
    let mut session = start_dns_session(Some(dns_resolver(upstream.addr)));

    let mut peer = TcpPeer::new(SocketAddr::new(IpAddr::V4(DNS_SERVER), 53));
    tcp_connect(&mut session.device, &mut peer).await;

    // No EDNS0: over UDP this answer would be cut at 512 bytes with TC=1.
    let query = dns_query("big.example", 9);
    let mut framed = Vec::new();
    framed.extend_from_slice(&u16::try_from(query.len()).unwrap().to_be_bytes());
    framed.extend_from_slice(&query);
    send_tcp(&mut session.device, &mut peer, &framed).await;

    let mut buffer = Vec::new();
    let reply = recv_dns_tcp(&mut session.device, &mut peer, &mut buffer).await;
    assert!(
        reply.len() > 512,
        "TCP carries the whole answer: {}",
        reply.len()
    );
    assert_eq!(reply[2] & 0x02, 0, "TC bit must be clear over TCP");
    assert_eq!(dns_answer_count(&reply), 40);
    session.stop().await;
}

#[tokio::test]
async fn dns_tcp_connection_carries_several_queries() {
    let upstream = mock_dns_upstream(|query| Some(dns_answer(query, [5, 5, 5, 5]))).await;
    let mut session = start_dns_session(Some(dns_resolver(upstream.addr)));

    let mut peer = TcpPeer::new(SocketAddr::new(IpAddr::V4(DNS_SERVER), 53));
    tcp_connect(&mut session.device, &mut peer).await;
    let mut buffer = Vec::new();
    // Both queries in one TCP write: RFC 7766 allows pipelining, and the
    // handler must keep the second message that arrived with the first.
    let mut pipelined = Vec::new();
    for id in [1u16, 2] {
        let query = dns_query("repeat.example", id);
        pipelined.extend_from_slice(&u16::try_from(query.len()).unwrap().to_be_bytes());
        pipelined.extend_from_slice(&query);
    }
    send_tcp(&mut session.device, &mut peer, &pipelined).await;
    for id in [1u16, 2] {
        let reply = recv_dns_tcp(&mut session.device, &mut peer, &mut buffer).await;
        assert_eq!(&reply[..2], &id.to_be_bytes(), "answers keep their order");
        assert_eq!(dns_answer_count(&reply), 1);
    }
    let stats = session.stats.snapshot();
    assert_eq!(stats.dns_queries, 2);
    assert_eq!(stats.dns_answered, 2);
    session.stop().await;
}

#[tokio::test]
async fn dns_tcp_falls_back_to_the_queried_server() {
    // A bound-then-closed UDP port answers with ICMP unreachable, so the
    // resolver replies SERVFAIL and the connection must fall back.
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
    let dead = socket.local_addr().expect("address");
    drop(socket);
    // The queried server (10.111.222.2:53) is not reachable from the test
    // host, so the fallback path is redirected to a local TCP DNS server.
    let server = spawn_tcp_dns_server([9, 8, 7, 6]).await;
    let mut session = start_session_with_router(
        single_router(Arc::new(RedirectOutbound { address: server })),
        Some(dns_resolver(dead)),
    );

    let mut peer = TcpPeer::new(SocketAddr::new(IpAddr::V4(DNS_SERVER), 53));
    tcp_connect(&mut session.device, &mut peer).await;

    let query = dns_query("private.example", 11);
    let mut framed = Vec::new();
    framed.extend_from_slice(&u16::try_from(query.len()).unwrap().to_be_bytes());
    framed.extend_from_slice(&query);
    send_tcp(&mut session.device, &mut peer, &framed).await;

    let mut buffer = Vec::new();
    let reply = recv_dns_tcp(&mut session.device, &mut peer, &mut buffer).await;
    assert_eq!(dns_rcode(&reply), 0);
    assert_eq!(dns_answer_count(&reply), 1);
    assert_eq!(
        &reply[reply.len() - 4..],
        &[9, 8, 7, 6],
        "the queried server answered after the fallback"
    );
    assert_eq!(session.stats.snapshot().dns_tcp_fallback, 1);
    session.stop().await;
}

#[tokio::test]
async fn dns_tcp_partial_length_and_body_are_reassembled() {
    let upstream = mock_dns_upstream(|query| Some(dns_answer(query, [4, 4, 4, 4]))).await;
    let mut session = start_dns_session(Some(dns_resolver(upstream.addr)));

    let mut peer = TcpPeer::new(SocketAddr::new(IpAddr::V4(DNS_SERVER), 53));
    tcp_connect(&mut session.device, &mut peer).await;

    let query = dns_query("partial.example", 13);
    let mut framed = Vec::new();
    framed.extend_from_slice(&u16::try_from(query.len()).unwrap().to_be_bytes());
    framed.extend_from_slice(&query);
    // One byte of the length, then the second length byte with the start of
    // the body, then the rest: the handler must reassemble across reads.
    for chunk in [&framed[..1], &framed[1..7], &framed[7..]] {
        send_packet(&mut session.device, &peer.data(chunk)).await;
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let mut buffer = Vec::new();
    let reply = recv_dns_tcp(&mut session.device, &mut peer, &mut buffer).await;
    assert_eq!(&reply[..2], &13u16.to_be_bytes());
    assert_eq!(dns_answer_count(&reply), 1);
    assert_eq!(session.stats.snapshot().dns_answered, 1);
    session.stop().await;
}

#[tokio::test]
async fn dns_tcp_peer_close_mid_frame_falls_back_without_panic() {
    // The peer announces a message and closes before the body arrives: the
    // handler must give up cleanly (no panic) and hand the connection over.
    let echo = spawn_echo_server().await;
    let dead = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9);
    let mut session = start_session_with_router(
        single_router(Arc::new(RedirectOutbound { address: echo })),
        Some(dns_resolver(dead)),
    );

    let mut peer = TcpPeer::new(SocketAddr::new(IpAddr::V4(DNS_SERVER), 53));
    tcp_connect(&mut session.device, &mut peer).await;

    let query = dns_query("closed.example", 14);
    let mut framed = Vec::new();
    framed.extend_from_slice(&u16::try_from(query.len()).unwrap().to_be_bytes());
    framed.extend_from_slice(&query[..query.len() / 2]);
    // The query and the FIN arrive in one burst: the socket is already in
    // CloseWait when the application accepts it, and it must still be handed
    // over instead of hanging in the listener.
    send_packet(&mut session.device, &peer.data(&framed)).await;
    send_packet(&mut session.device, &peer.fin()).await;

    // The handler cannot complete the frame: it gives the connection back to
    // the relay instead of panicking or answering half a query.
    let deadline = tokio::time::Instant::now() + TIMEOUT;
    while session.stats.snapshot().dns_tcp_fallback == 0 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "a mid-frame close must be handed to the relay"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(session.stats.snapshot().dns_tcp_fallback, 1);
    session.stop().await;
}

#[tokio::test]
async fn dns_tcp_non_dns_frame_is_replayed_to_the_relay() {
    // A frame whose payload is not a DNS message: the handler gives up and the
    // original bytes must reach the outbound unchanged.
    let echo = spawn_echo_server().await;
    let dead = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9);
    let mut session = start_session_with_router(
        single_router(Arc::new(RedirectOutbound { address: echo })),
        Some(dns_resolver(dead)),
    );

    let mut peer = TcpPeer::new(SocketAddr::new(IpAddr::V4(DNS_SERVER), 53));
    tcp_connect(&mut session.device, &mut peer).await;

    let garbage = [0u8, 5, b'h', b'e', b'l', b'l', b'o'];
    let echoed = echo_payload(&mut session.device, &mut peer, &garbage).await;
    assert_eq!(echoed, garbage, "fallback replays the consumed bytes");
    assert_eq!(session.stats.snapshot().dns_tcp_fallback, 1);
    session.stop().await;
}

/// Bridges a duplex stream to the raw TCP peer inside the tunnel, so a real/// TLS client can run over the in-memory stack.
async fn tunnel_bridge(device: &mut PacketDevice, peer: &mut TcpPeer, mut app: DuplexStream) {
    let mut buffer = [0u8; 4096];
    loop {
        tokio::select! {
            read = app.read(&mut buffer) => match read {
                Ok(0) | Err(_) => return,
                Ok(read) => {
                    for chunk in buffer[..read].chunks(1000) {
                        send_packet(device, &peer.data(chunk)).await;
                    }
                }
            },
            packet = recv_packet(device) => {
                let parsed = parse(&packet);
                if parsed.protocol != 6 {
                    continue;
                }
                let fields = tcp_fields(&parsed.payload);
                peer.absorb(&packet);
                if !fields.payload.is_empty() {
                    send_packet(device, &peer.ack()).await;
                    if app.write_all(&fields.payload).await.is_err() {
                        return;
                    }
                }
                if fields.flags & (TCP_FIN | TCP_RST) != 0 {
                    return;
                }
            }
        }
    }
}

struct TlsDnsServer {
    address: SocketAddr,
    certificate: rustls::pki_types::CertificateDer<'static>,
}

/// TLS server on localhost that terminates DoT, reads one framed DNS query
/// and answers it with one A record.
async fn spawn_tls_dns_server() -> TlsDnsServer {
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

    let certified =
        rcgen::generate_simple_self_signed(vec!["dot.test".to_string()]).expect("certificate");
    let certificate = certified.cert.der().clone();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        certified.signing_key.serialize_der(),
    ));
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("protocol versions")
    .with_no_client_auth()
    .with_single_cert(vec![certificate.clone()], key)
    .expect("server config");
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    tokio::spawn(async move {
        let Ok((stream, _)) = listener.accept().await else {
            return;
        };
        let Ok(mut stream) = acceptor.accept(stream).await else {
            return;
        };
        let mut length = [0u8; 2];
        if stream.read_exact(&mut length).await.is_err() {
            return;
        }
        let mut query = vec![0u8; usize::from(u16::from_be_bytes(length))];
        if stream.read_exact(&mut query).await.is_err() {
            return;
        }
        let reply = dns_answer(&query, [7, 7, 7, 7]);
        let Ok(length) = u16::try_from(reply.len()) else {
            return;
        };
        let _ = stream.write_all(&length.to_be_bytes()).await;
        let _ = stream.write_all(&reply).await;
        let _ = stream.shutdown().await;
    });
    TlsDnsServer {
        address,
        certificate,
    }
}

/// A DoT client over `app`: TLS handshake with SNI `dot.test`, then one framed
/// DNS query and its framed answer.
async fn dot_client(
    app: DuplexStream,
    certificate: rustls::pki_types::CertificateDer<'static>,
) -> std::io::Result<Vec<u8>> {
    use rustls::pki_types::ServerName;

    let mut roots = rustls::RootCertStore::empty();
    roots.add(certificate).expect("trust the test certificate");
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("protocol versions")
    .with_root_certificates(roots)
    .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let mut stream = connector
        .connect(ServerName::try_from("dot.test").expect("server name"), app)
        .await?;
    let query = dns_query("dot.example", 21);
    stream
        .write_all(&u16::try_from(query.len()).unwrap().to_be_bytes())
        .await?;
    stream.write_all(&query).await?;
    stream.flush().await?;
    let mut length = [0u8; 2];
    stream.read_exact(&mut length).await?;
    let mut reply = vec![0u8; usize::from(u16::from_be_bytes(length))];
    stream.read_exact(&mut reply).await?;
    Ok(reply)
}

#[tokio::test]
async fn dot_handshake_is_recognized_by_sni_and_proxied() {
    let server = spawn_tls_dns_server().await;
    let (mut device, stack) = start_session_stack();
    let shutdown = stack.shutdown_handle().expect("running stack");
    let mut set = OutboundSet::default();
    set.insert("direct", Arc::new(direct()))
        .expect("insert direct");
    set.insert(
        "dot",
        Arc::new(RedirectOutbound {
            address: server.address,
        }),
    )
    .expect("insert dot");
    // The destination IP is localhost, which matches no rule: only the SNI
    // sniffed from the TLS ClientHello selects the DoT outbound.
    let rules = vec![Rule {
        domain: vec![DomainRule::Suffix("dot.test".into())],
        ip: Vec::new(),
        geo_domain: Vec::new(),
        geo_ip: Vec::new(),
        protocol: Vec::new(),
        port: None,
        network: None,
        app_uid: None,
        outbound_tag: "dot".to_string(),
    }];
    let router = Arc::new(Router::from_parts(
        set,
        RoutingTable::new(rules, "direct", None),
    ));
    let stats = Arc::new(SessionStats::default());
    let session = tokio::spawn(run_session(stack, router, 4, None, Arc::clone(&stats)));

    let mut peer = TcpPeer::new(SocketAddr::new(IpAddr::V4(DOT_SERVER), 853));
    tcp_connect(&mut device, &mut peer).await;

    let (app, bridge_app) = tokio::io::duplex(64 * 1024);
    let bridge = tunnel_bridge(&mut device, &mut peer, bridge_app);
    let client = dot_client(app, server.certificate);
    let ((), reply) = tokio::join!(bridge, client);
    let reply = reply.expect("TLS handshake and DNS exchange over DoT");
    assert_eq!(dns_rcode(&reply), 0);
    assert_eq!(dns_answer_count(&reply), 1);
    assert_eq!(stats.snapshot().dns_dot_connections, 1);

    shutdown.shutdown();
    timeout(TIMEOUT, session)
        .await
        .expect("session timed out")
        .expect("session task panicked")
        .expect("session failed");
}

// ---------------------------------------------------------------------------
// UDP relay tests
// ---------------------------------------------------------------------------

struct UdpSessionHarness {
    device: PacketDevice,
    shutdown: ShutdownHandle,
    stats: Arc<SessionStats>,
    task: tokio::task::JoinHandle<Result<(), RelayError>>,
}

fn start_udp_session(
    outbound: Arc<dyn Outbound>,
    dns: Option<Arc<DnsResolver>>,
    options: UdpRelayOptions,
) -> UdpSessionHarness {
    start_udp_session_with_router(single_router(outbound), dns, options)
}

fn start_udp_session_with_router(
    router: Arc<Router>,
    dns: Option<Arc<DnsResolver>>,
    options: UdpRelayOptions,
) -> UdpSessionHarness {
    let (device, stack) = start_session_stack();
    let shutdown = stack.shutdown_handle().expect("running stack");
    let stats = Arc::new(SessionStats::default());
    let task = tokio::spawn(run_session_with_udp_options(
        stack,
        router,
        4,
        dns,
        Arc::clone(&stats),
        options,
    ));
    UdpSessionHarness {
        device,
        shutdown,
        stats,
        task,
    }
}

impl UdpSessionHarness {
    async fn stop(self) {
        self.shutdown.shutdown();
        timeout(TIMEOUT, self.task)
            .await
            .expect("session timed out")
            .expect("session task panicked")
            .expect("session failed");
    }
}

/// Outbound without UDP support: keeps the default `open_udp`.
struct TcpOnlyOutbound;

impl Outbound for TcpOnlyOutbound {
    fn connect<'a>(
        &'a self,
        _target: Target,
    ) -> Pin<Box<dyn Future<Output = Result<BoxedStream, OutboundError>> + Send + 'a>> {
        Box::pin(async { Err(OutboundError::Unsupported("tcp only".to_string())) })
    }
}

/// UDP session that never answers, optionally hangs on send, and records its
/// drop.
struct DropFlagUdpSession {
    dropped: Arc<AtomicBool>,
    hang_send: bool,
}

impl UdpSession for DropFlagUdpSession {
    fn send<'a>(
        &'a mut self,
        _payload: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<(), OutboundError>> + Send + 'a>> {
        let hang = self.hang_send;
        Box::pin(async move {
            if hang {
                std::future::pending::<()>().await;
            }
            Ok(())
        })
    }

    fn recv(&mut self) -> Pin<Box<dyn Future<Output = Result<Bytes, OutboundError>> + Send + '_>> {
        Box::pin(std::future::pending())
    }
}

impl Drop for DropFlagUdpSession {
    fn drop(&mut self) {
        self.dropped.store(true, Ordering::SeqCst);
    }
}

struct DropFlagOutbound {
    dropped: Arc<AtomicBool>,
    hang_send: bool,
}

impl Outbound for DropFlagOutbound {
    fn connect<'a>(
        &'a self,
        _target: Target,
    ) -> Pin<Box<dyn Future<Output = Result<BoxedStream, OutboundError>> + Send + 'a>> {
        Box::pin(async { Err(OutboundError::Blocked) })
    }

    fn open_udp<'a>(&'a self, _target: Target) -> OpenUdpFuture<'a> {
        let dropped = Arc::clone(&self.dropped);
        let hang_send = self.hang_send;
        Box::pin(async move {
            let session: Box<dyn UdpSession> = Box::new(DropFlagUdpSession { dropped, hang_send });
            Ok(session)
        })
    }
}

/// UDP echo server on localhost.
async fn spawn_udp_echo_server() -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
    let addr = socket.local_addr().expect("local addr");
    tokio::spawn(async move {
        let mut buffer = [0u8; 2048];
        loop {
            let Ok((read, peer)) = socket.recv_from(&mut buffer).await else {
                return;
            };
            if socket.send_to(&buffer[..read], peer).await.is_err() {
                return;
            }
        }
    });
    addr
}

fn client(port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(STACK_IP), port)
}

fn local(port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
}

#[tokio::test]
async fn udp_is_relayed_through_a_direct_outbound() {
    let echo = spawn_udp_echo_server().await;
    let mut session = start_udp_session(Arc::new(direct()), None, UdpRelayOptions::default());
    let src = client(41_000);
    let dst = local(echo.port());

    send_udp_from(&mut session.device, src, dst, b"hello udp").await;
    let reply = recv_udp(&mut session.device, dst.port()).await;
    assert_eq!(reply.payload, b"hello udp");
    assert_eq!(reply.src_port, dst.port());
    assert_eq!(reply.dst_port, src.port());

    wait_for(|| session.stats.snapshot().udp_bytes == 18).await;
    let stats = session.stats.snapshot();
    assert_eq!(stats.udp_sessions, 1);
    assert_eq!(stats.udp_dropped, 0);
    session.stop().await;
}

#[tokio::test]
async fn udp_nat_reuses_one_session_per_destination() {
    let echo = spawn_udp_echo_server().await;
    let mut session = start_udp_session(Arc::new(direct()), None, UdpRelayOptions::default());
    let src = client(41_001);
    let dst = local(echo.port());

    for payload in [&b"one"[..], &b"two"[..], &b"three"[..]] {
        send_udp_from(&mut session.device, src, dst, payload).await;
        assert_eq!(
            recv_udp(&mut session.device, dst.port()).await.payload,
            payload
        );
    }

    // 3 + 3 + 5 bytes in each direction.
    wait_for(|| session.stats.snapshot().udp_bytes == 22).await;
    assert_eq!(
        session.stats.snapshot().udp_sessions,
        1,
        "one NAT entry serves every datagram of one destination"
    );
    session.stop().await;
}

#[tokio::test]
async fn udp_session_expires_after_idle_timeout() {
    let echo = spawn_udp_echo_server().await;
    let options = UdpRelayOptions {
        idle_timeout: Duration::from_millis(100),
        max_sessions: 64,
    };
    let mut session = start_udp_session(Arc::new(direct()), None, options);
    let src = client(41_002);
    let dst = local(echo.port());

    send_udp_from(&mut session.device, src, dst, b"first").await;
    assert_eq!(
        recv_udp(&mut session.device, dst.port()).await.payload,
        b"first"
    );
    wait_for(|| session.stats.snapshot().udp_sessions == 1).await;

    // Longer than the idle timeout: the next datagram must open a new session.
    tokio::time::sleep(Duration::from_millis(400)).await;
    send_udp_from(&mut session.device, src, dst, b"second").await;
    wait_for(|| session.stats.snapshot().udp_sessions == 2).await;
    assert_eq!(
        recv_udp(&mut session.device, dst.port()).await.payload,
        b"second"
    );
    session.stop().await;
}

#[tokio::test]
async fn udp_session_limit_evicts_the_least_recently_used() {
    let echo_a = spawn_udp_echo_server().await;
    let echo_b = spawn_udp_echo_server().await;
    let options = UdpRelayOptions {
        idle_timeout: Duration::from_secs(30),
        max_sessions: 1,
    };
    let mut session = start_udp_session(Arc::new(direct()), None, options);
    let src = client(41_003);
    let first = local(echo_a.port());
    let second = local(echo_b.port());

    send_udp_from(&mut session.device, src, first, b"first").await;
    assert_eq!(
        recv_udp(&mut session.device, first.port()).await.payload,
        b"first"
    );

    // The table is full: the new destination evicts the old entry instead of
    // being refused (design §4.4).
    send_udp_from(&mut session.device, src, second, b"second").await;
    assert_eq!(
        recv_udp(&mut session.device, second.port()).await.payload,
        b"second"
    );

    // Coming back to the first destination opens a third session.
    send_udp_from(&mut session.device, src, first, b"third").await;
    assert_eq!(
        recv_udp(&mut session.device, first.port()).await.payload,
        b"third"
    );
    wait_for(|| session.stats.snapshot().udp_sessions == 3).await;
    assert_eq!(session.stats.snapshot().udp_dropped, 0);
    session.stop().await;
}

#[tokio::test]
async fn dns_port_bypasses_the_udp_nat() {
    let upstream = mock_dns_upstream(|query| Some(dns_answer(query, [7, 7, 7, 7]))).await;
    let mut session = start_udp_session(
        Arc::new(direct()),
        Some(dns_resolver(upstream.addr)),
        UdpRelayOptions::default(),
    );

    send_udp(&mut session.device, 53, &dns_query("example.com", 31)).await;
    let reply = recv_dns_reply(&mut session.device).await;
    assert_eq!(dns_rcode(&reply.payload), 0);
    wait_for(|| session.stats.snapshot().dns_answered == 1).await;
    assert_eq!(
        session.stats.snapshot().udp_sessions,
        0,
        "DNS must not create a NAT entry"
    );
    session.stop().await;
}

#[tokio::test]
async fn shutdown_closes_udp_sessions() {
    let dropped = Arc::new(AtomicBool::new(false));
    let outbound = Arc::new(DropFlagOutbound {
        dropped: Arc::clone(&dropped),
        hang_send: false,
    });
    let mut session = start_udp_session(outbound, None, UdpRelayOptions::default());

    send_udp_from(&mut session.device, client(41_004), local(9), b"datagram").await;
    wait_for(|| session.stats.snapshot().udp_sessions == 1).await;
    session.stop().await;
    assert!(
        dropped.load(Ordering::SeqCst),
        "stopping the session must drop the UDP session"
    );
}

#[tokio::test]
async fn hung_send_is_closed_by_the_idle_deadline() {
    let dropped = Arc::new(AtomicBool::new(false));
    let outbound = Arc::new(DropFlagOutbound {
        dropped: Arc::clone(&dropped),
        hang_send: true,
    });
    let options = UdpRelayOptions {
        idle_timeout: Duration::from_millis(100),
        max_sessions: 64,
    };
    let mut session = start_udp_session(outbound, None, options);
    let src = client(41_006);
    let dst = local(9);

    send_udp_from(&mut session.device, src, dst, b"stuck").await;
    // The send never completes; the idle deadline must close the session and
    // count the datagram as dropped.
    wait_for(|| session.stats.snapshot().udp_dropped == 1).await;
    wait_for(|| dropped.load(Ordering::SeqCst)).await;

    // The NAT entry is gone: the next datagram opens a fresh session instead
    // of queueing into the dead one.
    send_udp_from(&mut session.device, src, dst, b"again").await;
    wait_for(|| session.stats.snapshot().udp_sessions == 2).await;
    session.stop().await;
}

#[tokio::test]
async fn malformed_udp_packets_do_not_stop_the_session() {
    let echo = spawn_udp_echo_server().await;
    let mut session = start_udp_session(Arc::new(direct()), None, UdpRelayOptions::default());
    let src = client(41_005);
    let dst = local(echo.port());

    // Truncated UDP header.
    let truncated = ipv4_packet(STACK_IP, Ipv4Addr::LOCALHOST, 17, &[0x00, 0x01, 0x00]);
    send_packet(&mut session.device, &truncated).await;

    // Valid shape, corrupted checksum.
    let mut corrupted = udp_packet(src, dst, b"corrupted");
    let last = corrupted.len() - 1;
    corrupted[last] ^= 0xff;
    send_packet(&mut session.device, &corrupted).await;

    // The relay still works afterwards.
    send_udp_from(&mut session.device, src, dst, b"still alive").await;
    assert_eq!(
        recv_udp(&mut session.device, dst.port()).await.payload,
        b"still alive"
    );
    session.stop().await;
}

#[tokio::test]
async fn tcp_relay_keeps_working_during_dns_traffic() {
    let server = spawn_echo_server().await;
    let upstream = mock_dns_upstream(|query| Some(dns_answer(query, [9, 9, 9, 9]))).await;
    let (mut device, stack) = start_session_stack();
    let shutdown = stack.shutdown_handle().expect("running stack");
    let stats = Arc::new(SessionStats::default());
    let session = tokio::spawn(run_session(
        stack,
        single_router(Arc::new(direct())),
        4,
        Some(dns_resolver(upstream.addr)),
        Arc::clone(&stats),
    ));

    // DNS traffic is in flight while the TCP handshake and echo run.
    send_udp(&mut device, 53, &dns_query("example.com", 11)).await;
    let mut peer = TcpPeer::new(server);
    syn_handshake(&mut device, &mut peer).await;
    let echoed = echo_payload(&mut device, &mut peer, b"dns and tcp together").await;
    assert_eq!(echoed, b"dns and tcp together");

    wait_for(|| stats.snapshot().dns_answered == 1).await;
    assert_eq!(upstream.queries.load(Ordering::Relaxed), 1);

    send_packet(&mut device, &peer.fin()).await;
    recv_until(&mut device, |packet| tcp_flags(packet) & TCP_FIN != 0).await;
    shutdown.shutdown();
    timeout(TIMEOUT, session)
        .await
        .expect("session timed out")
        .expect("session task panicked")
        .expect("session failed");
}

#[tokio::test]
async fn malformed_dns_packet_does_not_stop_the_session() {
    let upstream = mock_dns_upstream(|query| Some(dns_answer(query, [4, 4, 4, 4]))).await;
    let mut session = start_dns_session(Some(dns_resolver(upstream.addr)));

    send_udp(&mut session.device, 53, b"definitely not dns").await;
    let mut buffer = vec![0u8; 2048];
    assert!(
        timeout(Duration::from_millis(200), session.device.read(&mut buffer))
            .await
            .is_err(),
        "a malformed query gets no reply"
    );

    // The session is still alive and answers a valid query.
    send_udp(&mut session.device, 53, &dns_query("example.com", 12)).await;
    let reply = recv_dns_reply(&mut session.device).await;
    assert_eq!(dns_rcode(&reply.payload), 0);
    let stats = session.stats.snapshot();
    assert_eq!(stats.dns_queries, 2);
    assert_eq!(stats.dns_failed, 1);
    assert_eq!(stats.dns_answered, 1);
    session.stop().await;
}

#[tokio::test]
async fn dns_without_resolver_is_counted_as_failed() {
    let mut session = start_dns_session(None);
    send_udp(&mut session.device, 53, &dns_query("example.com", 1)).await;
    wait_for(|| session.stats.snapshot().dns_failed == 1).await;

    let stats = session.stats.snapshot();
    assert_eq!(stats.dns_queries, 1);
    assert_eq!(stats.dns_failed, 1);
    assert_eq!(stats.dns_answered, 0);
    session.stop().await;
}

#[tokio::test]
async fn shutdown_stops_an_inflight_dns_query() {
    // The upstream never answers: without cancellation the queries would sit
    // in the resolver for the 5 s upstream timeout.
    let upstream = mock_dns_upstream(|_| None).await;
    let mut session = start_dns_session(Some(dns_resolver(upstream.addr)));
    send_udp(&mut session.device, 53, &dns_query("slow.example.com", 1)).await;
    send_udp(&mut session.device, 53, &dns_query("slower.example.com", 2)).await;
    tokio::time::sleep(Duration::from_millis(50)).await;

    let started = std::time::Instant::now();
    session.stop().await;
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "shutdown waited for the DNS upstream: {:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn slow_dns_upstream_does_not_serialize_later_queries() {
    // The first query sleeps for 2 s in the upstream; a sequential pipeline
    // would not even send the second one before that.
    let upstream = mock_dns_upstream_delayed(
        |query| {
            if u16::from_be_bytes([query[0], query[1]]) == 1 {
                Duration::from_secs(2)
            } else {
                Duration::from_millis(20)
            }
        },
        |query| Some(dns_answer(query, [6, 6, 6, 6])),
    )
    .await;
    let mut session = start_dns_session(Some(dns_resolver(upstream.addr)));

    let started = std::time::Instant::now();
    send_udp(&mut session.device, 53, &dns_query("slow.example.com", 1)).await;
    send_udp(&mut session.device, 53, &dns_query("fast.example.com", 2)).await;

    let reply = recv_dns_reply(&mut session.device).await;
    assert_eq!(
        &reply.payload[..2],
        &2u16.to_be_bytes(),
        "the fast query must be answered while the slow one is in flight"
    );
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "fast query waited for the slow upstream: {:?}",
        started.elapsed()
    );
    session.stop().await;
}

#[tokio::test]
async fn dns_replies_are_routed_to_the_right_client() {
    let upstream = mock_dns_upstream(|query| Some(dns_answer(query, [8, 8, 8, 8]))).await;
    let mut session = start_dns_session(Some(dns_resolver(upstream.addr)));

    let clients = [(55_001u16, 21u16), (55_002, 22)];
    for (port, id) in clients {
        let packet = udp_packet(
            SocketAddr::new(IpAddr::V4(STACK_IP), port),
            SocketAddr::new(IpAddr::V4(DNS_SERVER), 53),
            &dns_query("example.com", id),
        );
        send_packet(&mut session.device, &packet).await;
    }

    let mut destinations = HashMap::new();
    for _ in 0..2 {
        let reply = recv_dns_reply(&mut session.device).await;
        let id = u16::from_be_bytes([reply.payload[0], reply.payload[1]]);
        destinations.insert(id, reply.dst_port);
    }
    for (port, id) in clients {
        assert_eq!(
            destinations.get(&id),
            Some(&port),
            "reply {id} went elsewhere"
        );
    }
    session.stop().await;
}

// ---------------------------------------------------------------------------
// fake-IP integration
// ---------------------------------------------------------------------------

fn fake_dns_resolver() -> Arc<DnsResolver> {
    Arc::new(DnsResolver::new(
        DnsConfig {
            fake_ip: true,
            ..DnsConfig::default()
        },
        Arc::new(NoopProtector),
    ))
}

/// Asks the session's DNS for `name` and returns the fake IPv4 it was given.
async fn fake_ipv4_for(device: &mut PacketDevice, name: &str) -> Ipv4Addr {
    send_udp(device, 53, &dns_query(name, 7)).await;
    let reply = recv_dns_reply(device).await;
    assert_eq!(dns_rcode(&reply.payload), 0, "fake-IP answer is NOERROR");
    assert_eq!(dns_answer_count(&reply.payload), 1);
    let tail = &reply.payload[reply.payload.len() - 4..];
    Ipv4Addr::new(tail[0], tail[1], tail[2], tail[3])
}

/// Outbound that records the target it was asked for and then fails (TCP) or
/// stays silent (UDP); the test only inspects the target.
#[derive(Default)]
struct RecordingOutbound {
    target: std::sync::Mutex<Option<Target>>,
    seen: Notify,
}

impl RecordingOutbound {
    fn take(&self) -> Option<Target> {
        self.target.lock().expect("recorder lock").take()
    }

    async fn wait(&self) -> Target {
        timeout(TIMEOUT, async {
            loop {
                if let Some(target) = self.take() {
                    return target;
                }
                self.seen.notified().await;
            }
        })
        .await
        .expect("outbound was never called")
    }
}

impl Outbound for RecordingOutbound {
    fn connect<'a>(
        &'a self,
        target: Target,
    ) -> Pin<Box<dyn Future<Output = Result<BoxedStream, OutboundError>> + Send + 'a>> {
        Box::pin(async move {
            *self.target.lock().expect("recorder lock") = Some(target);
            self.seen.notify_one();
            Err(OutboundError::Blocked)
        })
    }

    fn open_udp<'a>(&'a self, target: Target) -> OpenUdpFuture<'a> {
        Box::pin(async move {
            *self.target.lock().expect("recorder lock") = Some(target);
            self.seen.notify_one();
            Ok(Box::new(SilentUdpSession) as Box<dyn UdpSession>)
        })
    }
}

struct SilentUdpSession;

impl UdpSession for SilentUdpSession {
    fn send<'a>(
        &'a mut self,
        _payload: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<(), OutboundError>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }

    fn recv(&mut self) -> Pin<Box<dyn Future<Output = Result<Bytes, OutboundError>> + Send + '_>> {
        Box::pin(std::future::pending())
    }
}

#[tokio::test]
async fn fake_ip_tcp_flow_is_routed_by_domain() {
    let dns = fake_dns_resolver();
    let proxy = Arc::new(RecordingOutbound::default());
    let fallback = Arc::new(RecordingOutbound::default());
    let mut set = OutboundSet::default();
    set.insert("fallback", fallback.clone())
        .expect("insert fallback");
    set.insert("proxy", proxy.clone()).expect("insert proxy");
    let rules = vec![Rule {
        domain: vec![DomainRule::Suffix("example.com".into())],
        ip: Vec::new(),
        geo_domain: Vec::new(),
        geo_ip: Vec::new(),
        protocol: Vec::new(),
        port: None,
        network: None,
        app_uid: None,
        outbound_tag: "proxy".to_string(),
    }];
    let router = Arc::new(Router::from_parts(
        set,
        RoutingTable::new(rules, "fallback", None),
    ));
    let mut session = start_session_with_router(router, Some(Arc::clone(&dns)));

    let fake = fake_ipv4_for(&mut session.device, "example.com").await;
    let mut peer = TcpPeer::new(SocketAddr::new(IpAddr::V4(fake), 443));
    syn_handshake(&mut session.device, &mut peer).await;

    let target = proxy.wait().await;
    assert_eq!(
        target.address,
        VlessAddress::Domain("example.com".into()),
        "the outbound gets the domain, not the fake address"
    );
    assert_eq!(target.port, 443);
    assert!(
        fallback.take().is_none(),
        "the domain rule must select the proxy outbound"
    );
    session.stop().await;
}

#[tokio::test]
async fn fake_ip_udp_flow_uses_domain_target() {
    let dns = fake_dns_resolver();
    let recorder = Arc::new(RecordingOutbound::default());
    let mut session = start_udp_session(
        recorder.clone(),
        Some(Arc::clone(&dns)),
        UdpRelayOptions::default(),
    );

    let fake = fake_ipv4_for(&mut session.device, "quic.example.com").await;
    send_udp_from(
        &mut session.device,
        SocketAddr::new(IpAddr::V4(STACK_IP), DNS_CLIENT_PORT),
        SocketAddr::new(IpAddr::V4(fake), 443),
        b"quic",
    )
    .await;

    let target = recorder.wait().await;
    assert_eq!(
        target.address,
        VlessAddress::Domain("quic.example.com".into())
    );
    assert_eq!(target.port, 443);
    session.stop().await;
}

#[tokio::test]
async fn expired_fake_ip_is_rejected_instead_of_dialed() {
    let dns = Arc::new(DnsResolver::new(
        DnsConfig {
            fake_ip: true,
            fake_ip_config: svwin_transport::dns::FakeIpConfig {
                ttl: Duration::from_millis(100),
                ..Default::default()
            },
            ..DnsConfig::default()
        },
        Arc::new(NoopProtector),
    ));
    let recorder = Arc::new(RecordingOutbound::default());
    let mut session =
        start_session_with_router(single_router(recorder.clone()), Some(Arc::clone(&dns)));

    let fake = fake_ipv4_for(&mut session.device, "example.com").await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let mut peer = TcpPeer::new(SocketAddr::new(IpAddr::V4(fake), 80));
    syn_handshake(&mut session.device, &mut peer).await;
    recv_until(&mut session.device, |packet| {
        tcp_flags(packet) & TCP_RST != 0
    })
    .await;
    assert!(
        recorder.take().is_none(),
        "an expired fake address must never be dialed"
    );
    session.stop().await;
}

#[tokio::test]
async fn sniffed_http_host_routes_the_connection() {
    let echo = spawn_echo_server().await;
    let (mut device, stack) = start_session_stack();
    let shutdown = stack.shutdown_handle().expect("running stack");
    let mut set = OutboundSet::default();
    set.insert("direct", Arc::new(direct()))
        .expect("insert direct");
    set.insert("block", Arc::new(BuiltOutbound::Block))
        .expect("insert block");
    let rules = vec![Rule {
        domain: vec![DomainRule::Suffix("sniffed.example".into())],
        ip: Vec::new(),
        geo_domain: Vec::new(),
        geo_ip: Vec::new(),
        protocol: Vec::new(),
        port: None,
        network: None,
        app_uid: None,
        outbound_tag: "block".to_string(),
    }];
    let router = Arc::new(Router::from_parts(
        set,
        RoutingTable::new(rules, "direct", None),
    ));
    let session = tokio::spawn(run_session(
        stack,
        router,
        4,
        None,
        Arc::new(SessionStats::default()),
    ));

    // The destination IP matches no rule; the HTTP Host header is sniffed
    // from the first bytes and routed to the blocking outbound.
    let mut peer = TcpPeer::with_src(40_401, echo);
    syn_handshake(&mut device, &mut peer).await;
    send_packet(
        &mut device,
        &peer.data(b"GET / HTTP/1.1\r\nHost: sniffed.example\r\n\r\n"),
    )
    .await;
    let packet = recv_until(&mut device, |packet| {
        let parsed = parse(packet);
        if parsed.protocol != 6 {
            return false;
        }
        let fields = tcp_fields(&parsed.payload);
        tcp_flags(packet) & (TCP_FIN | TCP_RST) != 0 || !fields.payload.is_empty()
    })
    .await;
    assert!(
        tcp_flags(&packet) & (TCP_FIN | TCP_RST) != 0,
        "the sniffed domain must not reach the echo server"
    );

    shutdown.shutdown();
    timeout(TIMEOUT, session)
        .await
        .expect("session timed out")
        .expect("session task panicked")
        .expect("session failed");
}

#[tokio::test]
async fn sniffed_http2_authority_routes_the_connection() {
    let echo = spawn_echo_server().await;
    let (mut device, stack) = start_session_stack();
    let shutdown = stack.shutdown_handle().expect("running stack");
    let mut set = OutboundSet::default();
    set.insert("direct", Arc::new(direct()))
        .expect("insert direct");
    set.insert("block", Arc::new(BuiltOutbound::Block))
        .expect("insert block");
    let rules = vec![Rule {
        domain: vec![DomainRule::Suffix("sniffed.example".into())],
        ip: Vec::new(),
        geo_domain: Vec::new(),
        geo_ip: Vec::new(),
        protocol: Vec::new(),
        port: None,
        network: None,
        app_uid: None,
        outbound_tag: "block".to_string(),
    }];
    let router = Arc::new(Router::from_parts(
        set,
        RoutingTable::new(rules, "direct", None),
    ));
    let session = tokio::spawn(run_session(
        stack,
        router,
        4,
        None,
        Arc::new(SessionStats::default()),
    ));

    // h2c with prior knowledge: preface, SETTINGS and a HEADERS block whose
    // HPACK literal carries :authority = sniffed.example.
    let mut request = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    request.extend_from_slice(&[0, 0, 0, 4, 0, 0, 0, 0, 0]); // empty SETTINGS
    let authority = b"sniffed.example";
    let mut block = vec![0x41, authority.len() as u8];
    block.extend_from_slice(authority);
    request.extend_from_slice(&(block.len() as u32).to_be_bytes()[1..]);
    request.extend_from_slice(&[1, 0x4, 0, 0, 0, 1]); // HEADERS, END_HEADERS, stream 1
    request.extend_from_slice(&block);

    let mut peer = TcpPeer::with_src(40_402, echo);
    syn_handshake(&mut device, &mut peer).await;
    send_packet(&mut device, &peer.data(&request)).await;
    let packet = recv_until(&mut device, |packet| {
        let parsed = parse(packet);
        if parsed.protocol != 6 {
            return false;
        }
        let fields = tcp_fields(&parsed.payload);
        tcp_flags(packet) & (TCP_FIN | TCP_RST) != 0 || !fields.payload.is_empty()
    })
    .await;
    assert!(
        tcp_flags(&packet) & (TCP_FIN | TCP_RST) != 0,
        "the sniffed :authority must not reach the echo server"
    );

    shutdown.shutdown();
    timeout(TIMEOUT, session)
        .await
        .expect("session timed out")
        .expect("session task panicked")
        .expect("session failed");
}

#[tokio::test]
async fn bittorrent_handshake_is_replayed_to_the_outbound() {
    let echo = spawn_echo_server().await;
    let (mut device, stack) = start_session_stack();
    let shutdown = stack.shutdown_handle().expect("running stack");
    let mut set = OutboundSet::default();
    set.insert("direct", Arc::new(direct()))
        .expect("insert direct");
    let router = Arc::new(Router::from_parts(
        set,
        RoutingTable::new(Vec::new(), "direct", None),
    ));
    let session = tokio::spawn(run_session(
        stack,
        router,
        4,
        None,
        Arc::new(SessionStats::default()),
    ));

    // The BEP 3 handshake has no domain: it is sniffed, routed by IP and the
    // consumed bytes are replayed to the outbound unchanged.
    let mut handshake = vec![19];
    handshake.extend_from_slice(b"BitTorrent protocol");
    handshake.extend_from_slice(&[0u8; 8]);
    handshake.extend_from_slice(&[3u8; 20]); // info hash
    handshake.extend_from_slice(&[b'p'; 20]); // peer id

    let mut peer = TcpPeer::with_src(40_403, echo);
    syn_handshake(&mut device, &mut peer).await;
    send_packet(&mut device, &peer.data(&handshake)).await;
    let mut echoed = Vec::new();
    while echoed.len() < handshake.len() {
        let packet = recv_packet(&mut device).await;
        echoed.extend_from_slice(&tcp_payload(&packet));
    }
    assert_eq!(echoed, handshake);

    shutdown.shutdown();
    timeout(TIMEOUT, session)
        .await
        .expect("session timed out")
        .expect("session task panicked")
        .expect("session failed");
}

/// A real QUIC Initial for `server_name`, generated by quinn.
async fn quic_initial(server_name: &str) -> Vec<u8> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519];
    quic_initials_with(server_name, provider, 1).await.remove(0)
}

/// Captures up to `count` Initial datagrams; the default post-quantum key
/// share makes the ClientHello span two of them.
async fn quic_initials(server_name: &str, count: usize) -> Vec<Vec<u8>> {
    quic_initials_with(
        server_name,
        rustls::crypto::aws_lc_rs::default_provider(),
        count,
    )
    .await
}

async fn quic_initials_with(
    server_name: &str,
    provider: rustls::crypto::CryptoProvider,
    count: usize,
) -> Vec<Vec<u8>> {
    let tls = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .expect("protocol versions")
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    let quic = quinn::crypto::rustls::QuicClientConfig::try_from(tls).expect("QUIC config");
    let mut endpoint =
        quinn::Endpoint::client("0.0.0.0:0".parse().expect("bind address")).expect("endpoint");
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic)));
    let server = UdpSocket::bind("127.0.0.1:0").await.expect("server socket");
    let address = server.local_addr().expect("server address");
    let _connecting = endpoint.connect(address, server_name).expect("connect");
    let mut datagrams = Vec::new();
    while datagrams.len() < count {
        let mut datagram = vec![0u8; 4096];
        let received = timeout(TIMEOUT, server.recv_from(&mut datagram)).await;
        match received {
            Ok(Ok((length, _))) => {
                datagram.truncate(length);
                datagrams.push(datagram);
            }
            _ => break,
        }
    }
    datagrams
}

#[tokio::test]
async fn sniffed_quic_initial_routes_udp_by_domain() {
    let outbound = Arc::new(RecordingOutbound::default());
    let mut set = OutboundSet::default();
    set.insert("sniff", Arc::clone(&outbound) as Arc<dyn Outbound>)
        .expect("insert sniff");
    let rules = vec![Rule {
        domain: vec![DomainRule::Suffix("sniff.example.com".into())],
        ip: Vec::new(),
        geo_domain: Vec::new(),
        geo_ip: Vec::new(),
        protocol: Vec::new(),
        port: None,
        network: None,
        app_uid: None,
        outbound_tag: "sniff".to_string(),
    }];
    let router = Arc::new(Router::from_parts(
        set,
        RoutingTable::new(rules, "sniff", None),
    ));
    let mut session = start_udp_session_with_router(router, None, UdpRelayOptions::default());

    let initial = quic_initial("sniff.example.com").await;
    let src = client(41_100);
    let dst = local(443);
    send_udp_from(&mut session.device, src, dst, &initial).await;

    let target = outbound.wait().await;
    assert_eq!(
        target.address,
        VlessAddress::Domain("sniff.example.com".into()),
        "the sniffed QUIC SNI replaces the destination"
    );
    assert_eq!(target.port, 443);

    session.stop().await;
}

#[tokio::test]
async fn sniffed_quic_initial_split_across_datagrams_routes_udp_by_domain() {
    let outbound = Arc::new(RecordingOutbound::default());
    let mut set = OutboundSet::default();
    set.insert("sniff", Arc::clone(&outbound) as Arc<dyn Outbound>)
        .expect("insert sniff");
    let rules = vec![Rule {
        domain: vec![DomainRule::Suffix("split.example.com".into())],
        ip: Vec::new(),
        geo_domain: Vec::new(),
        geo_ip: Vec::new(),
        protocol: Vec::new(),
        port: None,
        network: None,
        app_uid: None,
        outbound_tag: "sniff".to_string(),
    }];
    let router = Arc::new(Router::from_parts(
        set,
        RoutingTable::new(rules, "sniff", None),
    ));
    let mut session = start_udp_session_with_router(router, None, UdpRelayOptions::default());

    // The post-quantum ClientHello spans two Initial datagrams: the first one
    // alone names no domain, so the flow is held until the second arrives.
    let datagrams = quic_initials("split.example.com", 2).await;
    assert!(datagrams.len() >= 2, "expected a split ClientHello");
    let src = client(41_101);
    let dst = local(443);
    for datagram in &datagrams {
        send_udp_from(&mut session.device, src, dst, datagram).await;
    }

    let target = outbound.wait().await;
    assert_eq!(
        target.address,
        VlessAddress::Domain("split.example.com".into()),
        "the reassembled QUIC SNI replaces the destination"
    );
    // Both held datagrams reached the session, in order and unchanged.
    let total: u64 = datagrams.iter().map(|datagram| datagram.len() as u64).sum();
    wait_for(|| session.stats.snapshot().udp_bytes == total).await;
    assert_eq!(session.stats.snapshot().udp_sessions, 1);
    session.stop().await;
}

#[tokio::test]
async fn incomplete_quic_initial_is_replayed_after_the_sniffing_deadline() {
    let echo = spawn_udp_echo_server().await;
    let mut session = start_udp_session(Arc::new(direct()), None, UdpRelayOptions::default());
    let datagrams = quic_initials("late.example.com", 2).await;
    let src = client(41_102);
    let dst = local(echo.port());

    // Only the first Initial: the hello never completes, so the flow is
    // routed by address once the 200 ms sniffing deadline expires - and the
    // held datagram is delivered, not lost.
    let started = tokio::time::Instant::now();
    send_udp_from(&mut session.device, src, dst, &datagrams[0]).await;
    let reply = recv_udp(&mut session.device, dst.port()).await;
    let elapsed = started.elapsed();
    assert_eq!(reply.payload, datagrams[0]);
    assert!(
        elapsed >= Duration::from_millis(150),
        "held until the sniffing deadline, took {elapsed:?}"
    );
    assert!(elapsed < TIMEOUT, "not held much longer, took {elapsed:?}");
    session.stop().await;
}

/// Latency of the first datagram of a flow, from injection to the outbound
/// opening the session. Ignored: numbers are for `cargo test -- --ignored`.
#[tokio::test]
#[ignore = "latency measurement: run with --ignored --nocapture"]
async fn measure_udp_first_packet_latency() {
    const ITERATIONS: usize = 30;
    let outbound = Arc::new(RecordingOutbound::default());
    let mut session = start_udp_session(
        Arc::clone(&outbound) as Arc<dyn Outbound>,
        None,
        UdpRelayOptions::default(),
    );
    let dst = local(443);
    let complete = quic_initial("latency.example.com").await;
    let split = quic_initials("latency.example.com", 2).await;
    let cases: Vec<(&str, Vec<Vec<u8>>)> = vec![
        ("quic-incomplete", vec![split[0].clone()]),
        ("plain-udp", vec![b"not a quic packet".to_vec()]),
        ("quic-complete", vec![complete]),
        ("quic-split", split.clone()),
    ];
    let mut base_port = 43_000u16;
    for (name, datagrams) in cases {
        let mut samples = Vec::with_capacity(ITERATIONS);
        for _ in 0..ITERATIONS {
            let src = client(base_port);
            base_port += 1;
            let started = tokio::time::Instant::now();
            for datagram in &datagrams {
                send_udp_from(&mut session.device, src, dst, datagram).await;
            }
            let _target = outbound.wait().await;
            samples.push(started.elapsed());
        }
        samples.sort();
        let p50 = samples[samples.len() / 2];
        let p95 = samples[samples.len() * 95 / 100];
        println!("{name}: p50={p50:?} p95={p95:?} n={ITERATIONS}");
    }
    session.stop().await;
}
