//! Flow-hashed stack sharding for multi-queue TUN (PoC, T230).
//!
//! One [`NetStack`](crate::stack::NetStack) is one poll loop over one smoltcp
//! interface: on a many-core host it serialises the whole data plane into one
//! thread. A multi-queue TUN (`IFF_MULTI_QUEUE`) exports one file descriptor
//! per queue, and the kernel already spreads flows over the queues by their
//! 5-tuple hash, so running one stack per queue shards the work without a
//! shared connection table: a connection lives in exactly one queue/stack.
//!
//! [`ShardedStacks`] spawns those stacks and merges their accept and datagram
//! queues, tagging every item with the shard it came from so a reply
//! ([`ShardedStacks::udp_sender`]) can go back through the same stack.
//! [`FlowKey`]/[`flow_hash`] are the userspace side of the same idea, used to
//! verify the kernel's distribution and by a single-queue fallback; a
//! [`FlowPins`] table keeps an established flow on its shard (a live
//! connection must never migrate), and its seed is fixed for that reason.
//!
//! Limits: IPv4 fragments and IPv6 fragment headers are hashed by address
//! pair plus the IP identification field, so every piece of one datagram lands
//! on one shard and unrelated datagrams between the same two addresses do not
//! collide; ICMP has no ports and is hashed by address pair. Extension headers
//! are walked; a fragment header marks the packet fragmented, so its ports are
//! ignored. Reassembly happens per shard in the stack ([`crate::fragment`]).

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, PoisonError};

// Under the `loom` feature the pin table's lock is loom's, so its test can explore
// thread interleavings; production and ordinary tests keep `std::sync`.
#[cfg(feature = "loom")]
use loom::sync::Mutex;
#[cfg(not(feature = "loom"))]
use std::sync::Mutex;

use bytes::Bytes;
use tokio::sync::mpsc;

use crate::stack::{
    NetStack, StackConfig, StackError, StackHandle, StackStats, StackStatsHandle, TcpIncoming,
    UdpMeta, UdpSender,
};

/// Merged accept queue depth: one slot per shard keeps the forwarders from
/// blocking while the consumer is between reads.
const MERGED_QUEUE: usize = 64;
/// Per-shard queue depth of the userspace dispatcher.
const DISPATCH_QUEUE: usize = 256;
/// Index of the TCP shard in a protocol-sharded pair (see [`proto_shard`]).
pub const PROTO_SHARD_TCP: usize = 0;
/// Index of the UDP shard in a protocol-sharded pair (see [`proto_shard`]).
pub const PROTO_SHARD_UDP: usize = 1;

/// One connection or datagram flow as seen on the wire.
///
/// Ports are zero for protocols without them (ICMP) and for fragments;
/// [`flow_hash`] canonicalises the endpoint order so both directions of a
/// connection hash to the same shard.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FlowKey {
    /// Source address.
    pub src: IpAddr,
    /// Destination address.
    pub dst: IpAddr,
    /// Source port (0 when the protocol has none or it is unknown).
    pub src_port: u16,
    /// Destination port (0 when the protocol has none or it is unknown).
    pub dst_port: u16,
    /// IP protocol number (6 TCP, 17 UDP, 1 ICMP, ...).
    pub proto: u8,
    /// Identification of a fragmented datagram (`None` for whole packets).
    ///
    /// Only the first fragment carries the L4 ports, so fragments are hashed
    /// without them; the identification keeps every piece of one datagram on
    /// one shard and separates unrelated datagrams between the same pair of
    /// addresses. Reassembly itself happens per shard in the stack
    /// (`svwin_transport::fragment`).
    pub fragment_id: Option<u32>,
}

/// One end of a flow: address plus port.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Endpoint {
    addr: IpAddr,
    port: u16,
}

impl FlowKey {
    /// The two endpoints in a direction-independent order.
    fn endpoints(&self) -> (Endpoint, Endpoint) {
        let a = Endpoint {
            addr: self.src,
            port: self.src_port,
        };
        let b = Endpoint {
            addr: self.dst,
            port: self.dst_port,
        };
        if a <= b { (a, b) } else { (b, a) }
    }

    /// Direction-independent hash input: the same bytes for a request and its
    /// reply.
    fn hash_into(&self, hasher: &mut Fnv) {
        let (a, b) = self.endpoints();
        a.hash_into(hasher);
        b.hash_into(hasher);
        hasher.write(&[self.proto]);
        // Whole packets and fragments of one datagram must stay apart: the
        // fragment identification is part of the flow when it exists.
        match self.fragment_id {
            Some(id) => {
                hasher.write(&[1]);
                hasher.write(&id.to_be_bytes());
            }
            None => hasher.write(&[0]),
        }
    }
}

impl Endpoint {
    fn hash_into(&self, hasher: &mut Fnv) {
        match self.addr {
            IpAddr::V4(ip) => hasher.write(&ip.octets()),
            IpAddr::V6(ip) => hasher.write(&ip.octets()),
        }
        hasher.write(&self.port.to_be_bytes());
    }
}

/// FNV-1a over the canonical flow bytes; seeded so the PoC can show that a
/// seed change only affects flows that are not pinned yet.
struct Fnv(u64);

impl Fnv {
    fn new(seed: u64) -> Self {
        Self(0xcbf2_9ce4_8422_2325 ^ seed)
    }

    fn write(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.0 ^= u64::from(byte);
            self.0 = self.0.wrapping_mul(0x0000_0100_0000_01b3);
        }
    }

    /// splitmix64 finaliser: FNV's low bits are weak, the shard index is taken
    /// from the high bits after this.
    fn finish(self) -> u64 {
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

/// Stable, seeded, direction-independent hash of a flow.
///
/// The same 5-tuple in either direction returns the same value, so a stack
/// that answers a connection hashes it back to the shard that owns it.
pub fn flow_hash(key: &FlowKey, seed: u64) -> u64 {
    let mut hasher = Fnv::new(seed);
    key.hash_into(&mut hasher);
    hasher.finish()
}

/// Shard index of a hash, uniform over `shards` (multiply-shift on the high
/// 64 bits; `shards` must be non-zero).
pub fn shard_of(hash: u64, shards: usize) -> usize {
    debug_assert!(shards > 0);
    if shards <= 1 {
        return 0;
    }
    ((u128::from(hash) * shards as u128) >> 64) as usize
}

/// Parses the flow of one complete IP packet.
///
/// Returns `None` for a truncated or non-IP packet. Fragments are reduced to
/// the address pair so every fragment of one datagram hashes alike.
pub fn packet_flow(packet: &[u8]) -> Option<FlowKey> {
    match packet.first()? >> 4 {
        4 => ipv4_flow(packet),
        6 => ipv6_flow(packet),
        _ => None,
    }
}

fn l4_ports(protocol: u8, payload: &[u8]) -> Option<(u16, u16)> {
    if payload.len() < 4 {
        return None;
    }
    match protocol {
        6 | 17 => Some((
            u16::from_be_bytes([payload[0], payload[1]]),
            u16::from_be_bytes([payload[2], payload[3]]),
        )),
        _ => None,
    }
}

fn ipv4_flow(packet: &[u8]) -> Option<FlowKey> {
    if packet.len() < 20 || packet[0] >> 4 != 4 {
        return None;
    }
    let ihl = usize::from(packet[0] & 0x0f) * 4;
    if ihl < 20 || packet.len() < ihl {
        return None;
    }
    let total = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if total != 0 && total < ihl {
        return None;
    }
    let end = if total == 0 {
        packet.len()
    } else {
        total.min(packet.len())
    };
    let proto = packet[9];
    let src = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    let dst = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
    let fragment = u16::from_be_bytes([packet[6], packet[7]]);
    // Offset or MF: every fragment of the datagram, including the first, is
    // hashed without ports so the pieces cannot land on different shards.
    let fragmented = fragment & 0x3fff != 0;
    let ports = if fragmented {
        None
    } else {
        l4_ports(proto, &packet[ihl..end])
    };
    Some(FlowKey {
        src: IpAddr::V4(src),
        dst: IpAddr::V4(dst),
        src_port: ports.map_or(0, |(src, _)| src),
        dst_port: ports.map_or(0, |(_, dst)| dst),
        proto,
        fragment_id: fragmented.then(|| u32::from(u16::from_be_bytes([packet[4], packet[5]]))),
    })
}

fn ipv6_flow(packet: &[u8]) -> Option<FlowKey> {
    if packet.len() < 40 || packet[0] >> 4 != 6 {
        return None;
    }
    let payload_len = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
    let end = if payload_len == 0 {
        packet.len()
    } else {
        packet.len().min(40 + payload_len)
    };
    let src = Ipv6Addr::from(<[u8; 16]>::try_from(&packet[8..24]).ok()?);
    let dst = Ipv6Addr::from(<[u8; 16]>::try_from(&packet[24..40]).ok()?);
    let mut next = packet[6];
    let mut offset = 40;
    let mut fragmented = false;
    let mut fragment_id = None;
    while matches!(next, 0 | 43 | 44 | 60) {
        match next {
            44 => {
                if offset + 8 > end {
                    return None;
                }
                let fragment = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]);
                // Non-zero offset or the M flag: treat all pieces as
                // fragments, the first one included. The identification is
                // what keeps the pieces of one datagram together.
                if fragment & 0xfff9 != 0 {
                    fragmented = true;
                    fragment_id = Some(u32::from_be_bytes([
                        packet[offset + 4],
                        packet[offset + 5],
                        packet[offset + 6],
                        packet[offset + 7],
                    ]));
                }
                next = packet[offset];
                offset += 8;
            }
            _ => {
                if offset + 2 > end {
                    return None;
                }
                let header_len = (usize::from(packet[offset + 1]) + 1) * 8;
                next = packet[offset];
                offset = offset.checked_add(header_len)?;
                if offset > end {
                    return None;
                }
            }
        }
    }
    let ports = if fragmented {
        None
    } else {
        l4_ports(next, &packet[offset..end])
    };
    Some(FlowKey {
        src: IpAddr::V6(src),
        dst: IpAddr::V6(dst),
        src_port: ports.map_or(0, |(src, _)| src),
        dst_port: ports.map_or(0, |(_, dst)| dst),
        proto: next,
        fragment_id,
    })
}

/// IP protocol of one packet and the offset of its upper-layer header.
///
/// Walks IPv6 extension headers the same way [`packet_flow`] does (hop-by-hop,
/// routing, fragment, destination options), so the protocol and offset are
/// recovered for every fragment of a datagram: an IPv4 packet carries the
/// protocol in every fragment, an IPv6 fragment header carries the
/// upper-layer protocol in every fragment. AH (51) is not walked, matching
/// the stack's own `l4_info`; such packets report protocol 51 (no ports).
fn ip_proto_and_offset(packet: &[u8]) -> Option<(u8, usize)> {
    match packet.first()? >> 4 {
        4 => {
            if packet.len() < 20 || packet[0] >> 4 != 4 {
                return None;
            }
            let ihl = usize::from(packet[0] & 0x0f) * 4;
            if ihl < 20 || packet.len() < ihl {
                return None;
            }
            Some((packet[9], ihl))
        }
        6 => {
            if packet.len() < 40 || packet[0] >> 4 != 6 {
                return None;
            }
            let payload_len = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
            let end = if payload_len == 0 {
                packet.len()
            } else {
                packet.len().min(40 + payload_len)
            };
            let mut next = packet[6];
            let mut offset = 40usize;
            while matches!(next, 0 | 43 | 44 | 60) {
                if matches!(next, 44) {
                    if offset + 8 > end {
                        return None;
                    }
                    next = packet[offset];
                    offset += 8;
                } else {
                    if offset + 2 > end {
                        return None;
                    }
                    let header_len = (usize::from(packet[offset + 1]) + 1) * 8;
                    next = packet[offset];
                    offset = offset.checked_add(header_len)?;
                    if offset > end {
                        return None;
                    }
                }
            }
            Some((next, offset))
        }
        _ => None,
    }
}

/// Upper-layer IP protocol of a complete packet (`6` TCP, `17` UDP, `1`
/// ICMP, `58` ICMPv6, …), recovered through IPv6 extension and fragment
/// headers. `None` for a truncated or non-IP packet.
pub fn packet_proto(packet: &[u8]) -> Option<u8> {
    ip_proto_and_offset(packet).map(|(proto, _)| proto)
}

/// Shard of a packet under protocol sharding (PoC, T250): TCP to
/// [`PROTO_SHARD_TCP`], UDP to [`PROTO_SHARD_UDP`].
///
/// Everything else lands on the TCP shard, which acts as the control shard:
/// ICMP/ICMPv6 echo requests are delivered there (the stack owns no ICMP
/// socket, so smoltcp drops them exactly as a single combined stack does —
/// parity, not a new behaviour), and unknown or malformed packets are
/// dropped there by smoltcp rather than poisoning the UDP shard. ICMP
/// *errors* quote the
/// offending packet, so they are routed by the quoted protocol instead: a
/// destination-unreachable quoting UDP reaches the stack that owns the UDP
/// socket (and vice versa for TCP). Quoted headers that fail to parse fall
/// back to the control shard.
///
/// The mapping is stateless and a flow's protocol never changes, so no pin
/// table is needed and a connection cannot migrate between shards.
pub fn proto_shard(packet: &[u8]) -> usize {
    let Some((proto, offset)) = ip_proto_and_offset(packet) else {
        return PROTO_SHARD_TCP;
    };
    match proto {
        6 => PROTO_SHARD_TCP,
        17 => PROTO_SHARD_UDP,
        1 | 58 => icmp_error_shard(packet, offset, proto),
        _ => PROTO_SHARD_TCP,
    }
}

/// Routes an ICMP/ICMPv6 packet by the protocol quoted in an error message;
/// echo and other informational types go to the control shard.
fn icmp_error_shard(packet: &[u8], offset: usize, proto: u8) -> usize {
    let payload = &packet[offset..];
    let Some(&icmp_type) = payload.first() else {
        return PROTO_SHARD_TCP;
    };
    let is_error = if proto == 1 {
        // Destination unreachable, source quench, redirect, time exceeded,
        // parameter problem: an 8-byte header followed by the quoted packet.
        matches!(icmp_type, 3 | 4 | 5 | 11 | 12)
    } else {
        // ICMPv6 errors are types 1-4; echo is 128/129 and stays on control.
        matches!(icmp_type, 1..=4)
    };
    if !is_error || payload.len() <= 8 {
        return PROTO_SHARD_TCP;
    }
    match packet_proto(&payload[8..]) {
        Some(17) => PROTO_SHARD_UDP,
        _ => PROTO_SHARD_TCP,
    }
}

/// Flow-to-shard pins.
///
/// A flow's shard is a pure function of its key, the shard count and the
/// table's seed: the table caches that assignment and bounds its memory with
/// LRU eviction. Because the seed is fixed for the table's lifetime, eviction
/// can never migrate a flow - recomputing an evicted key yields the same
/// shard. (A mutable seed would break exactly that: after eviction the flow
/// would follow the new seed to another stack, which answers with a RST. Hash
/// flooding is instead countered by choosing the seed randomly at startup.)
///
/// The multi-queue TUN path does not need pins at all, since the kernel
/// assigns each queue before userspace sees the packet.
#[derive(Debug)]
pub struct FlowPins {
    shards: usize,
    capacity: usize,
    seed: u64,
    state: Mutex<PinState>,
}

#[derive(Debug, Default)]
struct PinState {
    pins: HashMap<FlowKey, Pinned>,
    clock: u64,
    evicted: u64,
}

#[derive(Debug, Clone, Copy)]
struct Pinned {
    shard: usize,
    last_used: u64,
}

impl FlowPins {
    /// Creates a table for `shards` stacks (at least one), holding at most
    /// `capacity` pins.
    pub fn new(shards: usize, seed: u64, capacity: usize) -> Self {
        Self {
            shards: shards.max(1),
            capacity: capacity.max(1),
            seed,
            state: Mutex::new(PinState::default()),
        }
    }

    /// Number of shards this table maps to.
    pub fn shards(&self) -> usize {
        self.shards
    }

    /// Hash seed of this table (fixed at construction).
    pub fn seed(&self) -> u64 {
        self.seed
    }

    /// Shard of `flow`, pinning it on first use.
    pub fn shard_for(&self, flow: FlowKey) -> usize {
        if self.shards == 1 {
            return 0;
        }
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.clock += 1;
        let clock = state.clock;
        if let Some(pinned) = state.pins.get_mut(&flow) {
            pinned.last_used = clock;
            return pinned.shard;
        }
        let shard = shard_of(flow_hash(&flow, self.seed), self.shards);
        if state.pins.len() >= self.capacity {
            // Least recently used goes; an established connection can be
            // evicted only when the table overflows, see the type docs.
            if let Some((&victim, _)) = state.pins.iter().min_by_key(|(_, pinned)| pinned.last_used)
            {
                state.pins.remove(&victim);
                state.evicted += 1;
            }
        }
        state.pins.insert(
            flow,
            Pinned {
                shard,
                last_used: clock,
            },
        );
        shard
    }

    /// Pins currently held.
    pub fn len(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pins
            .len()
    }

    /// Whether the table holds no pin.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Pins dropped because the table was full (cumulative).
    pub fn evicted(&self) -> u64 {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .evicted
    }
}

/// N stacks over N packet devices, with their consumer queues merged and
/// tagged by shard.
///
/// In the multi-queue TUN path the devices are the queue descriptors: the
/// kernel hashes flows onto queues, each stack owns one queue, and no
/// userspace dispatch or shared state exists between them. The merged queues
/// are for one consumer (the relay session) that wants to serve all shards;
/// every item carries the shard index so a UDP reply can be sent back through
/// the stack that owns the socket.
pub struct ShardedStacks {
    stacks: Vec<StackHandle>,
    tcp_incoming: Mutex<Option<mpsc::Receiver<(usize, TcpIncoming)>>>,
    udp_incoming: Mutex<Option<mpsc::Receiver<(usize, UdpMeta, Bytes)>>>,
    stats: Vec<StackStatsHandle>,
}

impl ShardedStacks {
    /// Spawns one stack per device, all with the same configuration.
    ///
    /// # Errors
    ///
    /// [`StackError::Config`] when `devices` is empty.
    pub fn spawn<D>(devices: Vec<D>, config: StackConfig) -> Result<Self, StackError>
    where
        D: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        if devices.is_empty() {
            return Err(StackError::Config("sharded stacks need a device"));
        }
        let (tcp_tx, tcp_rx) = mpsc::channel(MERGED_QUEUE);
        let (udp_tx, udp_rx) = mpsc::channel(MERGED_QUEUE);
        let mut stacks = Vec::with_capacity(devices.len());
        let mut stats = Vec::with_capacity(devices.len());
        for (shard, device) in devices.into_iter().enumerate() {
            let stack = NetStack::spawn(device, config.clone());
            stats.push(stack.stats_handle());
            let mut tcp = stack
                .tcp_incoming()
                .ok_or(StackError::Config("TCP accept queue already taken"))?;
            let mut udp = stack
                .udp_incoming()
                .ok_or(StackError::Config("UDP datagram queue already taken"))?;
            let tcp_out = tcp_tx.clone();
            tokio::spawn(async move {
                while let Some(connection) = tcp.recv().await {
                    if tcp_out.send((shard, connection)).await.is_err() {
                        break;
                    }
                }
            });
            let udp_out = udp_tx.clone();
            tokio::spawn(async move {
                while let Some(datagram) = udp.recv().await {
                    if udp_out.send((shard, datagram.0, datagram.1)).await.is_err() {
                        break;
                    }
                }
            });
            stacks.push(stack);
        }
        drop(tcp_tx);
        drop(udp_tx);
        Ok(Self {
            stacks,
            tcp_incoming: Mutex::new(Some(tcp_rx)),
            udp_incoming: Mutex::new(Some(udp_rx)),
            stats,
        })
    }

    /// Number of shards (stacks).
    pub fn shards(&self) -> usize {
        self.stacks.len()
    }

    /// Takes the merged TCP accept queue, tagged with the shard.
    pub fn tcp_incoming(&self) -> Option<mpsc::Receiver<(usize, TcpIncoming)>> {
        self.tcp_incoming
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }

    /// Takes the merged UDP datagram queue, tagged with the shard.
    pub fn udp_incoming(&self) -> Option<mpsc::Receiver<(usize, UdpMeta, Bytes)>> {
        self.udp_incoming
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }

    /// Sender for UDP replies on one shard; `None` for an out-of-range index.
    pub fn udp_sender(&self, shard: usize) -> Option<UdpSender> {
        self.stacks.get(shard).map(StackHandle::udp_sender)
    }

    /// Aggregated counters of every shard.
    pub fn stats(&self) -> StackStats {
        self.stats.iter().map(StackStatsHandle::snapshot).fold(
            StackStats::default(),
            |mut total, shard| {
                total.rx_packets += shard.rx_packets;
                total.rx_bytes += shard.rx_bytes;
                total.tx_packets += shard.tx_packets;
                total.tx_bytes += shard.tx_bytes;
                total.rx_dropped += shard.rx_dropped;
                total.udp_dropped += shard.udp_dropped;
                total.udp_received += shard.udp_received;
                total.udp_sent += shard.udp_sent;
                total.tcp_accepted += shard.tcp_accepted;
                total.tcp_active += shard.tcp_active;
                total.tcp_dropped += shard.tcp_dropped;
                total.tcp_syn_dropped += shard.tcp_syn_dropped;
                total.tcp_data_dropped += shard.tcp_data_dropped;
                total.tcp_listeners += shard.tcp_listeners;
                total.udp_sockets += shard.udp_sockets;
                total.poll_rounds += shard.poll_rounds;
                total
            },
        )
    }

    /// Per-shard counters, in shard order.
    pub fn shard_stats(&self) -> Vec<StackStats> {
        self.stats.iter().map(StackStatsHandle::snapshot).collect()
    }

    /// Shuts every stack down and joins it.
    ///
    /// # Errors
    ///
    /// The first shutdown error; the remaining stacks are still stopped.
    pub async fn shutdown(self) -> Result<(), StackError> {
        let mut first = None;
        for stack in self.stacks {
            if let Err(error) = stack.shutdown().await
                && first.is_none()
            {
                first = Some(error);
            }
        }
        match first {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }
}

impl std::fmt::Debug for ShardedStacks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShardedStacks")
            .field("shards", &self.stacks.len())
            .finish_non_exhaustive()
    }
}

/// Userspace flow dispatcher for a single-queue TUN.
///
/// With `IFF_MULTI_QUEUE` the kernel hashes flows onto queues and no userspace
/// dispatch exists. A single-queue device (older kernels, or a TUN that must
/// stay one descriptor) can still use several stacks if one reader task
/// hashes each packet to a shard: [`Dispatcher::spawn`] splits the device into
/// one [`PacketChannelDevice`] per shard and muxes the shards' writes back to
/// the single descriptor. [`FlowPins`] keeps a flow on its shard for as long
/// as the dispatcher lives.
///
/// The reader is one task, so the hash and the copy stay serialised; only the
/// stack work is sharded. That is the trade against the kernel path.
pub struct Dispatcher {
    devices: Vec<PacketChannelDevice>,
    pins: Arc<FlowPins>,
}

impl Dispatcher {
    /// Splits `input` into `shards` packet devices, pinning flows with
    /// [`FlowPins`] (`capacity` entries, `seed` initial hash seed).
    pub fn spawn<D>(input: D, shards: usize, seed: u64, capacity: usize) -> Self
    where
        D: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let shards = shards.max(1);
        let pins = Arc::new(FlowPins::new(shards, seed, capacity));
        let (mut reader, mut writer) = tokio::io::split(input);
        let (mux_tx, mut mux_rx) = mpsc::channel::<Bytes>(DISPATCH_QUEUE);
        let mut devices = Vec::with_capacity(shards);
        let mut inbound = Vec::with_capacity(shards);
        for _ in 0..shards {
            let (device, input_tx, mut output_rx) = packet_channel(DISPATCH_QUEUE);
            devices.push(device);
            inbound.push(input_tx);
            let mux_tx = mux_tx.clone();
            tokio::spawn(async move {
                while let Some(packet) = output_rx.recv().await {
                    if mux_tx.send(packet).await.is_err() {
                        break;
                    }
                }
            });
        }
        drop(mux_tx);
        let pin_table = Arc::clone(&pins);
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65536];
            loop {
                let len = match tokio::io::AsyncReadExt::read(&mut reader, &mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(len) => len,
                };
                let shard = packet_flow(&buf[..len]).map_or(0, |flow| pin_table.shard_for(flow));
                if inbound[shard]
                    .send(Bytes::copy_from_slice(&buf[..len]))
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });
        tokio::spawn(async move {
            while let Some(packet) = mux_rx.recv().await {
                if tokio::io::AsyncWriteExt::write_all(&mut writer, &packet)
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });
        Self { devices, pins }
    }

    /// The per-shard devices, to hand to [`ShardedStacks::spawn`].
    pub fn devices(self) -> Vec<PacketChannelDevice> {
        self.devices
    }

    /// The pin table, e.g. for its counters. The seed is fixed when the
    /// dispatcher is created: changing it later would let an evicted flow
    /// migrate to another shard.
    pub fn pins(&self) -> Arc<FlowPins> {
        Arc::clone(&self.pins)
    }
}

/// Packets routed by [`ProtoDispatcher`], by upper-layer protocol.
///
/// `other` counts everything that is neither TCP nor UDP (ICMP, ICMPv6,
/// unknown protocols, malformed packets) and lands on the control shard;
/// ICMP errors quoting UDP are counted under `udp` because they route to the
/// UDP shard.
#[derive(Debug, Default)]
pub struct ProtoCounters {
    /// Packets with IP protocol 6, routed to [`PROTO_SHARD_TCP`].
    pub tcp: AtomicU64,
    /// Packets with IP protocol 17 (plus ICMP errors quoting UDP), routed to
    /// [`PROTO_SHARD_UDP`].
    pub udp: AtomicU64,
    /// Everything else, routed to the control shard ([`PROTO_SHARD_TCP`]).
    pub other: AtomicU64,
}

/// Protocol dispatcher for a single-queue device (PoC, T250).
///
/// The single-reader counterpart of [`Dispatcher`]: instead of hashing the
/// 5-tuple (and pinning flows in a lock-protected table), the reader reads
/// only the IP protocol — [`proto_shard`] — and forwards the packet to the
/// TCP or UDP shard device. The work per packet is a header byte load (plus
/// an IPv6 extension-header walk when present) and the `Bytes` copy into the
/// shard channel; replies from both shards are muxed back to the one device.
///
/// Shard order is fixed: `devices()[PROTO_SHARD_TCP]` owns TCP and
/// `devices()[PROTO_SHARD_UDP]` owns UDP. Each shard holds the same address
/// and MTU as a single combined stack would; the consumer must take TCP
/// streams from the merged queue regardless of tag (only the TCP shard ever
/// accepts) and send UDP replies via `udp_sender(shard)` as returned by
/// [`ShardedStacks::udp_sender`].
pub struct ProtoDispatcher {
    devices: Vec<PacketChannelDevice>,
    counters: Arc<ProtoCounters>,
}

impl ProtoDispatcher {
    /// Splits `input` into the TCP and UDP shard devices (see the type docs).
    pub fn spawn<D>(input: D) -> Self
    where
        D: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let counters = Arc::new(ProtoCounters::default());
        let (mut reader, mut writer) = tokio::io::split(input);
        let (mux_tx, mut mux_rx) = mpsc::channel::<Bytes>(DISPATCH_QUEUE);
        let mut devices = Vec::with_capacity(2);
        let mut inbound = Vec::with_capacity(2);
        for _ in 0..2 {
            let (device, input_tx, mut output_rx) = packet_channel(DISPATCH_QUEUE);
            devices.push(device);
            inbound.push(input_tx);
            let mux_tx = mux_tx.clone();
            tokio::spawn(async move {
                while let Some(packet) = output_rx.recv().await {
                    if mux_tx.send(packet).await.is_err() {
                        break;
                    }
                }
            });
        }
        drop(mux_tx);
        let routed = Arc::clone(&counters);
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65536];
            loop {
                let len = match tokio::io::AsyncReadExt::read(&mut reader, &mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(len) => len,
                };
                let packet = &buf[..len];
                let shard = proto_shard(packet);
                match packet_proto(packet) {
                    Some(6) => routed.tcp.fetch_add(1, Ordering::Relaxed),
                    Some(17) => routed.udp.fetch_add(1, Ordering::Relaxed),
                    // ICMP errors quoting UDP route to the UDP shard and are
                    // counted there; the rest is control traffic.
                    _ if shard == PROTO_SHARD_UDP => routed.udp.fetch_add(1, Ordering::Relaxed),
                    _ => routed.other.fetch_add(1, Ordering::Relaxed),
                };
                if inbound[shard]
                    .send(Bytes::copy_from_slice(packet))
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });
        tokio::spawn(async move {
            while let Some(packet) = mux_rx.recv().await {
                if tokio::io::AsyncWriteExt::write_all(&mut writer, &packet)
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });
        Self { devices, counters }
    }

    /// The per-shard devices, TCP first, to hand to [`ShardedStacks::spawn`].
    pub fn devices(self) -> Vec<PacketChannelDevice> {
        self.devices
    }

    /// Live routing counters, e.g. to verify a run sent nothing to the wrong
    /// shard.
    pub fn counters(&self) -> Arc<ProtoCounters> {
        Arc::clone(&self.counters)
    }
}

impl std::fmt::Debug for ProtoDispatcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProtoDispatcher")
            .field("shards", &self.devices.len())
            .finish_non_exhaustive()
    }
}

/// Loopback helper for tests and the PoC bench: a packet device whose peer
/// end is an ordinary async duplex.
///
/// The stack side reads packets written by the peer and writes packets the
/// peer can read back, preserving one-read-one-packet framing.
pub fn packet_channel(
    capacity: usize,
) -> (
    PacketChannelDevice,
    mpsc::Sender<Bytes>,
    mpsc::UnboundedReceiver<Bytes>,
) {
    let (in_tx, in_rx) = mpsc::channel(capacity);
    let (out_tx, out_rx) = mpsc::unbounded_channel();
    (
        PacketChannelDevice {
            incoming: in_rx,
            outgoing: out_tx,
        },
        in_tx,
        out_rx,
    )
}

/// One end of [`packet_channel`], the stack's device.
pub struct PacketChannelDevice {
    incoming: mpsc::Receiver<Bytes>,
    outgoing: mpsc::UnboundedSender<Bytes>,
}

impl tokio::io::AsyncRead for PacketChannelDevice {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        match self.incoming.poll_recv(cx) {
            std::task::Poll::Ready(Some(packet)) => {
                if packet.len() > buf.remaining() {
                    return std::task::Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "packet larger than the read buffer",
                    )));
                }
                buf.put_slice(&packet);
                std::task::Poll::Ready(Ok(()))
            }
            std::task::Poll::Ready(None) => std::task::Poll::Ready(Ok(())),
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }
}

impl tokio::io::AsyncWrite for PacketChannelDevice {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        self.outgoing
            .send(Bytes::copy_from_slice(buf))
            .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?;
        std::task::Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;

    /// IPv4/UDP packet with a valid IP header checksum; a zero UDP checksum
    /// is valid for IPv4.
    fn udp4_packet(
        src: [u8; 4],
        dst: [u8; 4],
        src_port: u16,
        dst_port: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let total = 20 + 8 + payload.len();
        let mut packet = vec![0u8; total];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        packet[8] = 64;
        packet[9] = 17;
        packet[12..16].copy_from_slice(&src);
        packet[16..20].copy_from_slice(&dst);
        let checksum = ip_checksum(&packet[..20]);
        packet[10..12].copy_from_slice(&checksum.to_be_bytes());
        packet[20..22].copy_from_slice(&src_port.to_be_bytes());
        packet[22..24].copy_from_slice(&dst_port.to_be_bytes());
        packet[24..26].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        packet[28..].copy_from_slice(payload);
        packet
    }

    fn ip_checksum(header: &[u8]) -> u16 {
        let mut sum = 0u32;
        for chunk in header.chunks(2) {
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
        !(sum as u16)
    }

    /// IPv4/TCP SYN packet with valid IP and TCP checksums.
    fn tcp4_syn_packet(src: [u8; 4], dst: [u8; 4], src_port: u16, dst_port: u16) -> Vec<u8> {
        let total = 20 + 20;
        let mut packet = vec![0u8; total];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        packet[8] = 64;
        packet[9] = 6;
        packet[12..16].copy_from_slice(&src);
        packet[16..20].copy_from_slice(&dst);
        let checksum = ip_checksum(&packet[..20]);
        packet[10..12].copy_from_slice(&checksum.to_be_bytes());
        packet[20..22].copy_from_slice(&src_port.to_be_bytes());
        packet[22..24].copy_from_slice(&dst_port.to_be_bytes());
        packet[24..28].copy_from_slice(&1000u32.to_be_bytes());
        packet[32] = 0x50;
        packet[33] = 0x02;
        packet[34..36].copy_from_slice(&8192u16.to_be_bytes());
        let mut pseudo = Vec::with_capacity(12 + 20);
        pseudo.extend_from_slice(&src);
        pseudo.extend_from_slice(&dst);
        pseudo.extend_from_slice(&[0, 6]);
        pseudo.extend_from_slice(&20u16.to_be_bytes());
        pseudo.extend_from_slice(&packet[20..]);
        let tcp_checksum = ip_checksum(&pseudo);
        packet[36..38].copy_from_slice(&tcp_checksum.to_be_bytes());
        packet
    }

    /// IPv4/ICMP packet: `rest` is what follows the ICMP type/code/checksum
    /// (the echo identifier/sequence, or an error's quoted packet).
    fn icmp4_packet(src: [u8; 4], dst: [u8; 4], icmp_type: u8, rest: &[u8]) -> Vec<u8> {
        // `rest` follows the ICMP type/code/checksum and includes the
        // 4-byte rest-of-header (echo id/seq, or an error's unused field).
        let total = 20 + 4 + rest.len();
        let mut packet = vec![0u8; total];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        packet[8] = 64;
        packet[9] = 1;
        packet[12..16].copy_from_slice(&src);
        packet[16..20].copy_from_slice(&dst);
        let checksum = ip_checksum(&packet[..20]);
        packet[10..12].copy_from_slice(&checksum.to_be_bytes());
        packet[20] = icmp_type;
        packet[24..].copy_from_slice(rest);
        let icmp_checksum = ip_checksum(&packet[20..]);
        packet[22..24].copy_from_slice(&icmp_checksum.to_be_bytes());
        packet
    }

    /// Minimal IPv6 packet: `chain` is everything after the 40-byte header.
    fn ipv6_packet(next: u8, chain: &[u8]) -> Vec<u8> {
        let mut packet = vec![0u8; 40 + chain.len()];
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&(chain.len() as u16).to_be_bytes());
        packet[6] = next;
        packet[7] = 64;
        packet[8..24].copy_from_slice(&Ipv6Addr::LOCALHOST.octets());
        packet[24..40].copy_from_slice(&Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1).octets());
        packet[40..].copy_from_slice(chain);
        packet
    }

    fn tcp4_flow(src_port: u16, dst_port: u16) -> FlowKey {
        FlowKey {
            src: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            dst: IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
            src_port,
            dst_port,
            proto: 6,
            fragment_id: None,
        }
    }

    #[test]
    fn packet_flow_parses_ipv4_udp() {
        let packet = udp4_packet([10, 0, 0, 1], [10, 0, 0, 2], 5353, 53, b"dns");
        let flow = packet_flow(&packet).expect("flow");
        assert_eq!(flow.src, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        assert_eq!(flow.dst, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)));
        assert_eq!((flow.src_port, flow.dst_port), (5353, 53));
        assert_eq!(flow.proto, 17);
    }

    #[test]
    fn packet_flow_parses_ipv6_udp() {
        let mut packet = vec![0u8; 40 + 8 + 3];
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&(8u16 + 3).to_be_bytes());
        packet[6] = 17;
        packet[7] = 64;
        packet[8..24].copy_from_slice(&Ipv6Addr::LOCALHOST.octets());
        packet[24..40].copy_from_slice(&Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1).octets());
        packet[40..42].copy_from_slice(&1234u16.to_be_bytes());
        packet[42..44].copy_from_slice(&53u16.to_be_bytes());
        packet[44..46].copy_from_slice(&11u16.to_be_bytes());
        let flow = packet_flow(&packet).expect("flow");
        assert_eq!(flow.src_port, 1234);
        assert_eq!(flow.dst_port, 53);
        assert_eq!(flow.proto, 17);
    }

    #[test]
    fn truncated_and_non_ip_packets_have_no_flow() {
        assert!(packet_flow(&[]).is_none());
        assert!(packet_flow(&[0x45; 8]).is_none());
        assert!(packet_flow(&[0x00; 40]).is_none());
        let mut packet = udp4_packet([10, 0, 0, 1], [10, 0, 0, 2], 1, 2, b"x");
        packet.truncate(24);
        assert!(
            packet_flow(&packet).is_some(),
            "truncated L4 is still a flow"
        );
    }

    #[test]
    fn fragments_of_one_datagram_hash_together() {
        let mut first = udp4_packet([10, 0, 0, 1], [10, 0, 0, 2], 1111, 2222, b"payload");
        first[4..6].copy_from_slice(&4242u16.to_be_bytes());
        // MF set: the first fragment carries ports, but must hash like the rest.
        first[6] |= 0x20;
        let mut later = first.clone();
        // Offset 1 (8 bytes), MF cleared.
        later[6] = 0;
        later[7] = 1;
        let a = packet_flow(&first).expect("first fragment");
        let b = packet_flow(&later).expect("later fragment");
        assert_eq!((a.src_port, a.dst_port), (0, 0));
        assert_eq!((b.src_port, b.dst_port), (0, 0));
        assert_eq!(a.fragment_id, Some(4242));
        assert_eq!(flow_hash(&a, 7), flow_hash(&b, 7));
        // Another datagram between the same addresses must not share the shard
        // by accident of the address pair.
        let mut other = first.clone();
        other[4..6].copy_from_slice(&4243u16.to_be_bytes());
        let c = packet_flow(&other).expect("other datagram");
        assert_ne!(flow_hash(&a, 7), flow_hash(&c, 7));
    }

    #[test]
    fn hash_is_direction_independent() {
        let forward = tcp4_flow(40000, 443);
        let reverse = FlowKey {
            src: forward.dst,
            dst: forward.src,
            src_port: forward.dst_port,
            dst_port: forward.src_port,
            proto: forward.proto,
            fragment_id: forward.fragment_id,
        };
        assert_eq!(flow_hash(&forward, 0x1234), flow_hash(&reverse, 0x1234));
    }

    #[test]
    fn hash_is_stable_across_runs() {
        // A fixed value: the shard assignment of a flow must not change when
        // the hash is recompiled or a seed is not set.
        assert_eq!(flow_hash(&tcp4_flow(40000, 443), 0), 0xcafe_6fe2_0a20_84fd);
    }

    #[test]
    fn hash_changes_with_the_seed() {
        let flow = tcp4_flow(40000, 443);
        assert_ne!(flow_hash(&flow, 1), flow_hash(&flow, 2));
    }

    #[test]
    fn ports_and_protocol_change_the_hash() {
        let base = tcp4_flow(40000, 443);
        let other_port = tcp4_flow(40001, 443);
        let other_proto = FlowKey { proto: 17, ..base };
        assert_ne!(flow_hash(&base, 0), flow_hash(&other_port, 0));
        assert_ne!(flow_hash(&base, 0), flow_hash(&other_proto, 0));
    }

    #[test]
    fn shard_of_stays_in_range() {
        for hash in [0u64, 1, u64::MAX, 0x8000_0000_0000_0000] {
            for shards in 1..=8 {
                assert!(shard_of(hash, shards) < shards);
            }
        }
    }

    #[test]
    fn distribution_over_10k_flows_is_even() {
        let shards = 4;
        let mut counts = [0usize; 4];
        for i in 0..10_000u32 {
            let flow = FlowKey {
                src: IpAddr::V4(Ipv4Addr::new(10, 0, (i >> 8) as u8, (i & 0xff) as u8)),
                dst: IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
                src_port: 1024 + (i % 60_000) as u16,
                dst_port: 443,
                proto: 6,
                fragment_id: None,
            };
            counts[shard_of(flow_hash(&flow, 0), shards)] += 1;
        }
        for (shard, &count) in counts.iter().enumerate() {
            assert!(
                (2200..=2800).contains(&count),
                "shard {shard} got {count} of 10000: {counts:?}"
            );
        }
    }

    #[test]
    fn eviction_does_not_migrate_a_flow() {
        // Capacity 2: A, B, A, C evicts B (LRU). The seed is fixed, so
        // recomputing B after its eviction gives the same shard: the pin is
        // a cache of a pure function, not the only record of the assignment.
        let pins = FlowPins::new(4, 7, 2);
        let first = tcp4_flow(1, 1);
        let second = tcp4_flow(2, 2);
        let third = tcp4_flow(3, 3);
        let second_shard = pins.shard_for(second);
        pins.shard_for(first);
        pins.shard_for(second);
        pins.shard_for(first);
        pins.shard_for(third);
        assert_eq!(pins.len(), 2);
        assert_eq!(pins.evicted(), 1);
        assert_eq!(
            pins.shard_for(second),
            second_shard,
            "an evicted flow must not migrate"
        );
    }

    #[test]
    fn pins_are_bounded_and_evict_least_recently_used() {
        let pins = FlowPins::new(4, 0, 2);
        let first = tcp4_flow(1, 1);
        let second = tcp4_flow(2, 2);
        let third = tcp4_flow(3, 3);
        pins.shard_for(first);
        pins.shard_for(second);
        // Touch the first so the second is the LRU entry.
        pins.shard_for(first);
        pins.shard_for(third);
        assert_eq!(pins.len(), 2);
        assert_eq!(pins.evicted(), 1);
    }

    #[test]
    fn one_shard_needs_no_pins() {
        let pins = FlowPins::new(1, 0, 16);
        assert_eq!(pins.shard_for(tcp4_flow(1, 2)), 0);
        assert!(pins.is_empty());
    }

    #[tokio::test]
    async fn sharded_stacks_deliver_udp_by_shard() {
        let (device0, in0, mut out0) = packet_channel(64);
        let (device1, _in1, _out1) = packet_channel(64);
        let sharded =
            ShardedStacks::spawn(vec![device0, device1], StackConfig::default()).expect("spawn");
        assert_eq!(sharded.shards(), 2);
        let mut udp = sharded.udp_incoming().expect("udp queue");
        in0.send(Bytes::from(udp4_packet(
            [10, 0, 0, 99],
            [10, 0, 0, 2],
            5555,
            53,
            b"hi",
        )))
        .await
        .expect("inject");
        let (shard, meta, payload) =
            tokio::time::timeout(std::time::Duration::from_secs(5), udp.recv())
                .await
                .expect("stack answered")
                .expect("queue open");
        assert_eq!(shard, 0);
        assert_eq!(meta.src, SocketAddr::from(([10, 0, 0, 99], 5555)));
        assert_eq!(payload, Bytes::from_static(b"hi"));
        let sender = sharded.udp_sender(0).expect("shard 0");
        sender
            .send(
                UdpMeta {
                    src: meta.dst,
                    dst: meta.src,
                },
                Bytes::from_static(b"reply"),
            )
            .await
            .expect("send reply");
        let reply = tokio::time::timeout(std::time::Duration::from_secs(5), out0.recv())
            .await
            .expect("reply written")
            .expect("device open");
        assert_eq!(&reply[28..], b"reply");
        assert!(sharded.udp_sender(2).is_none());
        let stats = sharded.stats();
        assert_eq!(stats.udp_received, 1);
        assert_eq!(stats.udp_sent, 1);
        sharded.shutdown().await.expect("shutdown");
    }

    #[tokio::test]
    async fn one_shard_is_the_fallback() {
        let (device, input, _output) = packet_channel(64);
        let sharded = ShardedStacks::spawn(vec![device], StackConfig::default()).expect("spawn");
        assert_eq!(sharded.shards(), 1);
        let mut udp = sharded.udp_incoming().expect("udp queue");
        input
            .send(Bytes::from(udp4_packet(
                [10, 0, 0, 99],
                [10, 0, 0, 2],
                7,
                9,
                b"z",
            )))
            .await
            .expect("inject");
        let (shard, _, _) = udp.recv().await.expect("datagram");
        assert_eq!(shard, 0);
        sharded.shutdown().await.expect("shutdown");
    }

    #[tokio::test]
    async fn empty_device_list_is_rejected() {
        let devices: Vec<PacketChannelDevice> = Vec::new();
        let error = ShardedStacks::spawn(devices, StackConfig::default()).expect_err("no devices");
        assert!(matches!(error, StackError::Config(_)));
    }

    #[tokio::test]
    async fn shard_ordering_is_preserved_per_flow() {
        let (device, input, _output) = packet_channel(256);
        let sharded = ShardedStacks::spawn(vec![device], StackConfig::default()).expect("spawn");
        let mut udp = sharded.udp_incoming().expect("udp queue");
        let count = 64u16;
        // The smoltcp UDP socket queues 32 packets; send in chunks so the
        // burst never overflows it, and check order across chunk boundaries.
        for chunk in (0..count).collect::<Vec<_>>().chunks(16) {
            for &i in chunk {
                let payload = i.to_be_bytes();
                input
                    .send(Bytes::from(udp4_packet(
                        [10, 0, 0, 99],
                        [10, 0, 0, 2],
                        1234,
                        4321,
                        &payload,
                    )))
                    .await
                    .expect("inject");
            }
            for &i in chunk {
                let (_, _, payload) = udp.recv().await.expect("datagram");
                assert_eq!(
                    payload,
                    Bytes::copy_from_slice(&i.to_be_bytes()),
                    "out of order"
                );
            }
        }
        sharded.shutdown().await.expect("shutdown");
    }

    #[tokio::test]
    async fn dispatcher_keeps_a_flow_on_one_shard_in_order() {
        let (host, host_in, _host_out) = packet_channel(64);
        let dispatcher = Dispatcher::spawn(host, 4, 1, 1024);
        let sharded =
            ShardedStacks::spawn(dispatcher.devices(), StackConfig::default()).expect("spawn");
        let mut udp = sharded.udp_incoming().expect("udp queue");
        let flow_packet = |payload: u8| {
            Bytes::from(udp4_packet(
                [10, 0, 0, 99],
                [10, 0, 0, 2],
                40000,
                53,
                &[payload],
            ))
        };
        host_in.send(flow_packet(0)).await.expect("inject");
        let (shard, _, payload) =
            tokio::time::timeout(std::time::Duration::from_secs(5), udp.recv())
                .await
                .expect("stack answered")
                .expect("queue open");
        assert_eq!(payload, Bytes::from_static(&[0]));

        // Every later packet of the flow stays on the same shard and keeps
        // its order.
        for i in 1..8u8 {
            host_in.send(flow_packet(i)).await.expect("inject");
            let (got, _, payload) =
                tokio::time::timeout(std::time::Duration::from_secs(5), udp.recv())
                    .await
                    .expect("stack answered")
                    .expect("queue open");
            assert_eq!(got, shard, "a pinned flow migrated");
            assert_eq!(payload, Bytes::from(vec![i]), "out of order");
        }
        sharded.shutdown().await.expect("shutdown");
    }

    #[test]
    fn packet_proto_parses_ipv4_tcp_udp_and_icmp() {
        let udp = udp4_packet([10, 0, 0, 1], [10, 0, 0, 2], 5353, 53, b"dns");
        assert_eq!(packet_proto(&udp), Some(17));
        assert_eq!(proto_shard(&udp), PROTO_SHARD_UDP);
        let mut tcp = udp.clone();
        tcp[9] = 6;
        assert_eq!(packet_proto(&tcp), Some(6));
        assert_eq!(proto_shard(&tcp), PROTO_SHARD_TCP);
    }

    #[test]
    fn ipv4_fragments_keep_their_protocol_and_shard() {
        // Every fragment carries the protocol byte, so all pieces of one
        // datagram route to the same shard without port parsing.
        let mut first = udp4_packet([10, 0, 0, 1], [10, 0, 0, 2], 1111, 2222, b"payload");
        first[6] |= 0x20;
        let mut later = first.clone();
        later[6] = 0;
        later[7] = 1;
        for fragment in [&first, &later] {
            assert_eq!(packet_proto(fragment), Some(17));
            assert_eq!(proto_shard(fragment), PROTO_SHARD_UDP);
        }
    }

    #[test]
    fn ipv6_proto_walks_extension_and_fragment_headers() {
        // Hop-by-hop (next = UDP) followed by a UDP header.
        let mut chain = vec![17u8, 0, 0, 0, 0, 0, 0, 0];
        chain.extend_from_slice(&1234u16.to_be_bytes());
        chain.extend_from_slice(&53u16.to_be_bytes());
        let packet = ipv6_packet(0, &chain);
        assert_eq!(packet_proto(&packet), Some(17));
        assert_eq!(proto_shard(&packet), PROTO_SHARD_UDP);

        // Fragment header (next = UDP): first fragment carries the UDP
        // header, later fragments do not; the header's next-header field is
        // present in both and keeps them on one shard.
        let mut first_chain = vec![17u8, 0, 0x00, 0x01, 1, 2, 3, 4];
        first_chain.extend_from_slice(&1234u16.to_be_bytes());
        first_chain.extend_from_slice(&53u16.to_be_bytes());
        let first = ipv6_packet(44, &first_chain);
        let later = ipv6_packet(44, &[17u8, 0, 0x00, 0x08, 1, 2, 3, 4, 0xaa, 0xbb]);
        for fragment in [&first, &later] {
            assert_eq!(packet_proto(fragment), Some(17));
            assert_eq!(proto_shard(fragment), PROTO_SHARD_UDP);
        }
    }

    #[test]
    fn icmp_errors_route_by_the_quoted_protocol() {
        let quoted_udp = udp4_packet([10, 0, 0, 2], [10, 0, 0, 1], 53, 40000, b"dns-answer");
        let mut rest = vec![0u8; 4];
        rest.extend_from_slice(&quoted_udp);
        let error = icmp4_packet([10, 0, 0, 2], [10, 0, 0, 1], 3, &rest);
        assert_eq!(packet_proto(&error), Some(1));
        assert_eq!(
            proto_shard(&error),
            PROTO_SHARD_UDP,
            "port unreachable for UDP"
        );

        let mut quoted_tcp = vec![0u8; 20];
        quoted_tcp[0] = 0x45;
        quoted_tcp[9] = 6;
        let mut rest = vec![0u8; 4];
        rest.extend_from_slice(&quoted_tcp);
        let error = icmp4_packet([10, 0, 0, 2], [10, 0, 0, 1], 3, &rest);
        assert_eq!(proto_shard(&error), PROTO_SHARD_TCP, "unreachable for TCP");

        // Echo is not an error: it stays on the control shard even when its
        // payload happens to look like a UDP header.
        let echo = icmp4_packet([10, 0, 0, 1], [10, 0, 0, 2], 8, &quoted_udp);
        assert_eq!(proto_shard(&echo), PROTO_SHARD_TCP);
    }

    #[test]
    fn icmpv6_errors_route_by_the_quoted_protocol() {
        let mut quoted = vec![0u8; 40];
        quoted[0] = 0x60;
        quoted[6] = 17;
        let mut chain = vec![1u8, 0, 0, 0, 0, 0, 0, 0];
        chain.extend_from_slice(&quoted);
        let error = ipv6_packet(58, &chain);
        assert_eq!(packet_proto(&error), Some(58));
        assert_eq!(proto_shard(&error), PROTO_SHARD_UDP);

        // Echo request (128) stays on the control shard.
        let mut chain = vec![128u8, 0, 0, 0];
        chain.extend_from_slice(&1u16.to_be_bytes());
        chain.extend_from_slice(&1u16.to_be_bytes());
        let echo = ipv6_packet(58, &chain);
        assert_eq!(proto_shard(&echo), PROTO_SHARD_TCP);
    }

    #[test]
    fn proto_shard_defaults_to_the_control_shard() {
        assert_eq!(proto_shard(&[]), PROTO_SHARD_TCP);
        assert_eq!(proto_shard(&[0x45; 8]), PROTO_SHARD_TCP);
        let mut unknown = udp4_packet([10, 0, 0, 1], [10, 0, 0, 2], 1, 2, b"x");
        unknown[9] = 47; // GRE: neither TCP nor UDP.
        assert_eq!(packet_proto(&unknown), Some(47));
        assert_eq!(proto_shard(&unknown), PROTO_SHARD_TCP);
        // Truncated ICMP error with no quoted packet.
        let truncated = icmp4_packet([10, 0, 0, 2], [10, 0, 0, 1], 3, &[0, 0, 0, 0]);
        assert_eq!(proto_shard(&truncated), PROTO_SHARD_TCP);
    }

    #[tokio::test]
    async fn proto_dispatcher_routes_udp_tcp_and_icmp_to_their_shards() {
        let (host, host_in, mut host_out) = packet_channel(64);
        let dispatcher = ProtoDispatcher::spawn(host);
        let counters = dispatcher.counters();
        let sharded =
            ShardedStacks::spawn(dispatcher.devices(), StackConfig::default()).expect("spawn");
        assert_eq!(sharded.shards(), 2);
        let mut udp = sharded.udp_incoming().expect("udp queue");

        // UDP (here: a DNS-shaped datagram to port 53) reaches the UDP shard.
        host_in
            .send(Bytes::from(udp4_packet(
                [10, 0, 0, 99],
                [10, 0, 0, 2],
                40000,
                53,
                b"dns",
            )))
            .await
            .expect("inject udp");
        let (shard, _, payload) =
            tokio::time::timeout(std::time::Duration::from_secs(5), udp.recv())
                .await
                .expect("udp stack answered")
                .expect("queue open");
        assert_eq!(shard, PROTO_SHARD_UDP);
        assert_eq!(payload, Bytes::from_static(b"dns"));

        // ICMP echo lands on the control shard. The stack owns no ICMP
        // socket, so smoltcp drops it there exactly as a single combined
        // stack would (parity): no reply, but the packet must arrive on
        // shard 0 and nowhere else.
        let echo_rest = [0x12u8, 0x34, 0x00, 0x01];
        host_in
            .send(Bytes::from(icmp4_packet(
                [10, 0, 0, 99],
                [10, 0, 0, 2],
                8,
                &echo_rest,
            )))
            .await
            .expect("inject icmp echo");
        let no_reply =
            tokio::time::timeout(std::time::Duration::from_millis(300), host_out.recv()).await;
        assert!(
            no_reply.is_err(),
            "stack must not answer ICMP echo: {no_reply:?}"
        );
        let arrived = sharded.shard_stats()[PROTO_SHARD_TCP].rx_packets;
        assert_eq!(arrived, 1, "echo request reached the control shard");

        // A TCP SYN is answered with SYN-ACK, which only the shard holding
        // the listener (the TCP shard) can produce; routed to the UDP shard
        // it would have drawn a RST instead.
        host_in
            .send(Bytes::from(tcp4_syn_packet(
                [10, 0, 0, 99],
                [10, 0, 0, 2],
                40001,
                80,
            )))
            .await
            .expect("inject syn");
        let syn_ack = tokio::time::timeout(std::time::Duration::from_secs(5), host_out.recv())
            .await
            .expect("syn-ack written")
            .expect("device open");
        assert_eq!(syn_ack[9], 6);
        assert_eq!(syn_ack[20 + 13] & 0x12, 0x12, "SYN+ACK flags");

        let per_shard = sharded.shard_stats();
        assert_eq!(
            per_shard[PROTO_SHARD_UDP].rx_packets, 1,
            "only the UDP packet"
        );
        assert_eq!(per_shard[PROTO_SHARD_UDP].tcp_accepted, 0);
        assert!(
            per_shard[PROTO_SHARD_TCP].rx_packets >= 2,
            "ICMP echo and SYN on the TCP shard: {per_shard:?}"
        );
        assert_eq!(counters.udp.load(Ordering::Relaxed), 1);
        assert_eq!(counters.tcp.load(Ordering::Relaxed), 1);
        assert_eq!(counters.other.load(Ordering::Relaxed), 1);
        sharded.shutdown().await.expect("shutdown");
    }

    #[tokio::test]
    async fn dispatcher_spreads_distinct_flows() {
        let (host, host_in, _host_out) = packet_channel(64);
        let dispatcher = Dispatcher::spawn(host, 4, 0, 4096);
        let sharded =
            ShardedStacks::spawn(dispatcher.devices(), StackConfig::default()).expect("spawn");
        let mut udp = sharded.udp_incoming().expect("udp queue");
        let mut shards = std::collections::HashSet::new();
        for port in 0..64u16 {
            let packet = udp4_packet([10, 0, 0, 99], [10, 0, 0, 2], 20000 + port, 53, b"x");
            host_in.send(Bytes::from(packet)).await.expect("inject");
            let (shard, _, _) = tokio::time::timeout(std::time::Duration::from_secs(5), udp.recv())
                .await
                .expect("stack answered")
                .expect("queue open");
            shards.insert(shard);
        }
        assert!(
            shards.len() >= 2,
            "64 flows landed on {shards:?}, the hash does not spread"
        );
        sharded.shutdown().await.expect("shutdown");
    }
}

/// Loom model of the pin table.
///
/// The table is one mutex around a map, so the interesting interleavings are
/// "two threads pin overlapping flows while the table is at capacity". The
/// properties checked are the ones the type promises: a flow never changes
/// shard (the mapping is pure, eviction only drops the cache entry), the
/// table never exceeds its capacity, and no interleaving deadlocks.
#[cfg(feature = "loom")]
mod loom_tests {
    use std::net::{IpAddr, Ipv4Addr};

    use loom::sync::Arc;
    use loom::thread;

    use super::{FlowKey, FlowPins};

    fn flow(src_port: u16) -> FlowKey {
        FlowKey {
            src: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            dst: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            src_port,
            dst_port: 443,
            proto: 6,
            fragment_id: None,
        }
    }

    #[test]
    fn pins_stay_stable_and_bounded_under_two_threads() {
        loom::model(|| {
            // Capacity 1 forces eviction on every other pin, the worst case
            // for a "recompute after eviction" mistake.
            let pins = Arc::new(FlowPins::new(2, 7, 1));
            let a = Arc::clone(&pins);
            let first = thread::spawn(move || [a.shard_for(flow(1)), a.shard_for(flow(2))]);
            let b = Arc::clone(&pins);
            let second = thread::spawn(move || [b.shard_for(flow(2)), b.shard_for(flow(1))]);
            let first = first.join().expect("first thread");
            let second = second.join().expect("second thread");

            // Pure mapping: every observation of a flow agrees, pinned or
            // evicted in between.
            assert_eq!(first[0], second[1], "flow 1 migrated");
            assert_eq!(first[1], second[0], "flow 2 migrated");
            assert_eq!(pins.len(), 1, "capacity 1 holds one pin");
            assert_eq!(pins.shard_for(flow(1)), first[0]);
            assert_eq!(pins.shard_for(flow(2)), first[1]);
        });
    }
}
