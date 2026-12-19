//! Userspace network stack: smoltcp over a packet-framed async device.
//!
//! [`NetStack::spawn`] connects an async packet device (the TUN descriptor in
//! production, an in-memory duplex in tests) to a smoltcp [`Interface`]. The
//! stack terminates TCP connections coming from the device and exposes them as
//! [`TcpIncoming`] values (the accepted [`TcpStream`] plus the original
//! destination the peer connected to); UDP datagrams are exposed as
//! `(UdpMeta, Bytes)` pairs and can be sent back through the same stack.
//!
//! Device contract: every read returns exactly one complete IP packet and
//! every write sends exactly one packet (TUN semantics). A byte stream must be
//! wrapped into packet framing by the caller; the stack never splits a packet
//! across reads because a TUN read with a short buffer would discard the rest
//! of the datagram.
//!
//! Threading: one task owns the smoltcp `Interface`, the socket set and all
//! per-port sockets. A reader task and a writer task move packets between the
//! device and two fixed-slot packet rings ([`PacketRing`]). A ring hands over
//! a whole batch per mutex acquisition and wakeup, so the steady state has no
//! per-packet allocation and no channel operation; the slot count bounds the
//! memory and the reader blocks when the ring is full. Backpressure: when the
//! writer ring has no free slot, smoltcp cannot transmit and TCP windows
//! shrink; a full consumer queue drops packets and counts them.
//!
//! # Measurement contours
//!
//! Three control loops carry the same words ("RTT", "rate", "BDP") and must
//! not share a metric. Each one regulates its own quantity and is measured at
//! its own boundary:
//!
//! | Contour | Regulates | Measured here |
//! |---|---|---|
//! | TUN device <-> stack ([`PacketRing`]) | packet admission: how many packets may wait in each direction | ring occupancy / free slots. A full ring blocks the reader and `StackDevice::tx_saturated` leaves the packet in smoltcp; there is no RTT in this loop and none is estimated. |
//! | stack <-> relay/outbound ([`TcpStream`] + stream budget) | the application window: how many bytes may wait downstream | bytes handed to the stream queues per second, and the residence of a queued chunk (time from handoff until its budget permit is released, [`ResidenceProbe`]). That residence is the time until space frees downstream - the quantity the window has to cover. |
//! | outbound <-> server (`svwin_core::outbound::quic_pacing`, kernel TCP) | pacing rate and congestion window of the physical path | the transport's real ACK RTT, loss and ECN. This is the only contour where "path RTT" is a fact; it lives in the outbound crates, not here. |
//!
//! The stack used to feed the local write-completion time into a BBR
//! estimator and call the result a path RTT (audit T308/S1). The estimator
//! below is now the downstream-window model of the second row, and the write
//! path shapes bursts at the device's measured drain rate ([`WriteShaper`])
//! instead of running gains designed for an ACK clock.

#![deny(unsafe_code)]

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::hash::{BuildHasherDefault, Hasher};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, Waker};

use bytes::{Bytes, BytesMut};
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Checksum, Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::{Socket as SmolSocket, tcp, udp};
use smoltcp::time::{Duration as SmolDuration, Instant as SmolInstant};
use smoltcp::wire::{
    HardwareAddress, IpAddress, IpCidr, IpEndpoint, IpListenEndpoint, Ipv4Cidr as SmolIpv4Cidr,
    Ipv6Cidr as SmolIpv6Cidr,
};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, mpsc, watch};
use tokio::task::JoinHandle;

use crate::pacing::{PacingConfig, TokenBucket};

use crate::fragment::{Assembled, FragmentBuffer};

/// Default packets moved between a device task and the stack per handover
/// ([`StackConfig::batch`]).
///
/// One batch is one mutex acquisition each way and one wakeup, so the steady
/// state has no per-packet channel send, waker registration or allocation.
///
/// Batch sizing (M/G/1 bulk queue, `docs/bench/memory-budgets.md`): the
/// latency-optimal batch is `b* ≈ √(2a/s)` with `a` the fixed handover cost
/// (≈1.6 µs) and `s` the per-packet cost (≈0.4 µs), i.e. `b* ≈ 3`. The
/// data plane runs at `ρ → 1` (saturated by design), where the optimum
/// shifts to throughput: amortising the handover over 64 packets costs at
/// most `(64−1)·s ≈ 25 µs` of intra-batch queueing — negligible against a
/// network RTT — and measured throughput is what the bench in
/// `docs/bench/stack-batching.md` optimises. 64 is the throughput-mode
/// value, not a latency-mode one; do not lower it for latency without
/// re-measuring in the throughput regime.
const RX_BATCH: usize = 64;
/// Fixed slots of the device -> stack ring.
///
/// Little's law (`L = λ·W`): the ring is the absorber for one scheduler
/// hiccup. At a design ingress of ~200k small packets/s, 256 slots cover
/// `W = L/λ ≈ 1.3 ms` of scheduling delay; at 50k/s, ~5 ms. A deeper burst
/// blocks the reader instead of growing memory. For a jumbo MTU the slot
/// grows to `mtu + 64`, so the burst memory is
/// `RX_RING_SLOTS * max(2 KiB, mtu + 64)` (512 KiB at the minimum slot).
/// Slots are allocated on demand and the free list is returned to the
/// allocator after one idle second ([`RING_IDLE_TRIM`]): an idle stack
/// holds no packet memory, the count is the cap, not a reservation.
const RX_RING_SLOTS: usize = 256;
/// Fixed slots of the stack -> device ring.
///
/// Same Little derivation as [`RX_RING_SLOTS`], doubled: the TUN writer is
/// the slower side (one `write` per batch), so the TX ring absorbs its
/// hiccups; 512 slots × 2 KiB = 1 MiB at the minimum slot size.
const TX_RING_SLOTS: usize = 512;
/// Minimum slot size of a packet ring (the design's 2 KiB per packet).
const RING_SLOT_BYTES: usize = 2 * 1024;
/// Consecutive immediate polls (smoltcp `poll_at == now`) before backing off.
const MAX_IMMEDIATE_POLLS: u32 = 1024;
/// Backoff once the immediate-poll budget is exhausted.
const IDLE_BACKOFF: std::time::Duration = std::time::Duration::from_millis(10);
/// Accepted TCP streams waiting for the consumer.
///
/// Little's law again: a listen backlog for a burst of parallel connects
/// (browsers open dozens at once); 128 pending accepts cover a full
/// browser burst while the consumer task is descheduled for a few ms.
const TCP_ACCEPT_QUEUE: usize = 128;
/// Datagrams waiting for the UDP consumer.
///
/// Count-bounded queue of MTU-sized datagrams: `256 × MTU` ≈ 360 KiB at a
/// 1400-byte TUN MTU (2.4 MiB at a 9.6 KiB jumbo MTU, which no current
/// device configures). The depth absorbs consumer hiccups at
/// `W = L/λ` (256 datagrams at 50k pkt/s ≈ 5 ms).
const UDP_IN_QUEUE: usize = 256;
/// UDP datagrams the consumer may hand back to the stack. Same bound and
/// derivation as [`UDP_IN_QUEUE`] (the consumer-facing direction).
const UDP_CMD_QUEUE: usize = 256;
/// Per-connection data chunks queued for the TCP stream.
///
/// The stack drains the smoltcp receive buffer into this queue; the queue must
/// be deep enough to hold the whole 64 KiB socket buffer, otherwise the buffer
/// stays half-full, the advertised window stays small and the peer stalls
/// (measured on the emulator: 26 Mbit/s with 16 slots, 149-170 Mbit/s with
/// 128). The bytes actually queued are bounded by `TCP_STREAM_BUDGET`.
const TCP_DATA_QUEUE: usize = 128;
/// Byte budget shared by every stack -> TCP stream queue of one stack.
///
/// Slot counts alone bound nothing: a slot holds up to [`TCP_CHUNK`] bytes, so
/// 128 slots would allow 8 MiB per connection. The budget caps the sum over
/// all connections at 32 MiB; when it is exhausted the stack stops draining
/// the smoltcp buffer, which closes the TCP window (backpressure) instead of
/// growing memory. The design target is RSS <= 100 MB at 100 connections.
const TCP_STREAM_BUDGET: usize = 32 * 1024 * 1024;
/// Accounting unit of `TCP_STREAM_BUDGET` (a chunk rounds up to it).
const TCP_STREAM_UNIT: usize = 1024;
/// Per-connection commands queued from the TCP stream to the stack.
const TCP_CMD_QUEUE: usize = 16;
/// Outbound chunks queued per connection before the stream stops accepting.
const TCP_PENDING_LIMIT: usize = 16;
/// Size of one chunk copied out of a smoltcp TCP socket.
///
/// The relay consumes a chunk in 8 KiB reads, so this is not a read size but
/// the unit of the stack -> stream queue: larger chunks mean fewer queue
/// operations and fewer window stalls (measured on the emulator: 8 KiB chunks
/// with 128 slots 61 Mbit/s, 64 KiB chunks 149-170 Mbit/s).
const TCP_CHUNK: usize = 64 * 1024;
/// smoltcp TCP socket buffer size (design §3.2 started at 64 KiB).
///
/// Measured on the phone (T83) with the local data-plane bench (in-memory
/// device, real stack and relay, no network): 64 KiB 300 Mbit/s, 128 KiB
/// 537 Mbit/s, 256 KiB 1039 Mbit/s, 1 MiB 1084 Mbit/s. Each socket costs two
/// buffers, so 128 KiB is 256 KiB per connection (25 MiB at 100 connections,
/// within the design RSS target); 256 KiB would double that for a gain that
/// only shows when the process is not already CPU-bound.
const TCP_SOCKET_BUF: usize = 128 * 1024;
/// Smallest smoltcp TCP socket buffer per direction under window autotuning.
///
/// Measured on the local stand without RTT emulation (`stack_path`, 0 ms RTT,
/// 0% loss, 10 Gbit/s link, 4 MiB per direction, T315): 64 KiB already reaches
/// the throughput plateau (about 6-6.5 Gbit/s up and down); 128, 256 and
/// 512 KiB stay inside the stand's run-to-run spread. The floor is therefore
/// the first measured size on the plateau, not a BDP: a smaller window cannot
/// keep even this local pipeline busy, and a larger one has no measured gain.
///
/// A T424 re-check on a busier host still saw 32 KiB at -20..25% and
/// 96-128 KiB about 6-10% above 64 KiB for one flow (up 3.2/5.0/5.8/6.3/6.7
/// Gbit/s at 16/32/48/64/96 KiB, down 2.8/4.1/4.8/5.1/5.5). The floor stays at
/// 64 KiB as the memory/throughput tradeoff: the next power of two doubles
/// 1000 connections from 128 to 256 MiB of windows.
pub(crate) const TCP_SOCKET_BUF_MIN: usize = 64 * 1024;
/// Largest smoltcp TCP socket buffer per direction under window autotuning.
///
/// One step above the measured plateau for headroom: the stand's consumer is
/// a trivial reader, while production adds relay work before the bytes leave
/// the stream queue. The curve is flat above 128 KiB, so more is unmeasured
/// memory, not measured throughput.
const TCP_SOCKET_BUF_MAX: usize = 128 * 1024;
/// Bytes autotuning may hand out as TCP socket buffers (both directions, all
/// sockets) *on top of the floor*. The floor is [`TCP_SOCKET_BUF_MIN`], so the
/// live total is at most this budget plus `2 * MIN` per socket (32 MiB +
/// 128 MiB with 1024 sockets). The budget rarely binds now that the ceiling
/// is 128 KiB; it is the hard stop for a configuration that raises `max`.
/// See [`BufferAutotune::growth_budget`].
const TCP_SOCKET_BUF_GROWTH_BUDGET: usize = 32 * 1024 * 1024;
/// Window over which the downstream drain rate is measured.
const PATH_RATE_WINDOW: std::time::Duration = std::time::Duration::from_millis(250);
/// Completed connections kept as evidence when sizing new sockets.
const CONN_SAMPLES: usize = 64;
/// A completed connection is *short* when it lived less than this...
const CONN_SHORT_LIFE: std::time::Duration = std::time::Duration::from_millis(50);
/// ...and moved fewer bytes than this through the socket (both directions).
/// A short connection can never fill a window larger than its own volume,
/// however fast the path around it is.
const CONN_SHORT_BYTES: u64 = 64 * 1024;
/// Completed-connection samples older than this stop describing the current
/// workload: after an idle gap the next connections start uncapped.
const CONN_SAMPLE_FRESH: std::time::Duration = std::time::Duration::from_secs(10);
/// Shortest busy span a rate sample is taken from. A shorter burst says
/// nothing about the path (the handshake and the tail of a transfer would
/// otherwise dilute the average).
const PATH_RATE_MIN_SPAN: std::time::Duration = std::time::Duration::from_millis(50);
/// Keepalive interval of proxied TCP connections (the idle timeout is
/// [`TCP_IDLE_TIMEOUT_SECS`]): probes detect a dead tunnel peer and keep the
/// mapping of an idle-but-open connection alive.
const TCP_KEEP_ALIVE_SECS: u64 = 60;
/// Socket buffers kept for reuse after a connection closes.
///
/// Every TCP socket owns two `TCP_SOCKET_BUF` buffers (256 KiB). Recycling the
/// whole socket instead of dropping it turns the per-connection allocation
/// into a one-time cost during a burst: 1000 open/close cycles measured 2000
/// large allocations before the pool. The pool is capped in bytes and drained
/// after [`TCP_SOCKET_POOL_IDLE`] without reuse, so idle RSS returns to the
/// baseline instead of staying at the peak.
const TCP_SOCKET_POOL_BYTES: usize = 4 * 1024 * 1024;
/// Idle time after which pooled socket buffers are returned to the OS.
const TCP_SOCKET_POOL_IDLE: std::time::Duration = std::time::Duration::from_secs(1);
/// Compact the socket set once a burst left more slots than this behind.
const SOCKET_COMPACT_ABOVE: usize = 32;
/// ... and at most this many sockets are still live.
const SOCKET_COMPACT_KEEP: usize = 8;
/// TCP idle timeout (design §3.2: 600 s).
const TCP_IDLE_TIMEOUT_SECS: u64 = 600;
/// UDP socket receive queue depth (inside smoltcp, per bound socket).
///
/// One poll round of the stack drains a socket; 32 packets cover one
/// `RX_BATCH`-scale burst per socket without letting a single chatty peer
/// (DNS answers are 1 packet; QUIC/media flows are paced by their senders)
/// monopolise the socket memory: `32 × MTU` per socket worst case, and
/// `MAX_UDP_SOCKETS` caps the sum.
const UDP_RX_PACKETS: usize = 32;
/// UDP socket transmit queue depth. Same derivation as
/// [`UDP_RX_PACKETS`] for the send direction.
const UDP_TX_PACKETS: usize = 32;
/// Bytes one UDP queue must hold at least, whatever the MTU: one maximum
/// datagram. A datagram is bounded by the IP length field, not by the TUN
/// MTU (the kernel and our fragment reassembly both deliver larger ones),
/// so `32 × MTU` at a 576-byte MTU would silently cap the largest datagrams.
const UDP_QUEUE_BYTES: usize = 65535;
/// Upper bound on simultaneously open TCP sockets (listeners + connections).
const MAX_TCP_SOCKETS: usize = 1024;
/// Listening sockets kept per tunnel port when no SYN is queued, i.e. the
/// idle listen pool.
///
/// smoltcp has no listen backlog: one listening socket accepts exactly one
/// connection, and every further SYN to the same port while it is busy is
/// answered with a RST (`smoltcp::socket::tcp::Socket` docs). The pool is sized
/// on demand from the SYNs queued in one poll round and refilled after every
/// accept, so a burst of parallel connects (Speedtest, browsers) is never
/// reset; idle listeners above the first are released again. A queued SYN is
/// never refused because of this number: see [`listener_cap`].
const TCP_LISTEN_BACKLOG: usize = 64;
/// Upper bound on simultaneously bound UDP ports.
const MAX_UDP_SOCKETS: usize = 1024;
/// Idle time after which a UDP socket is released (see
/// [`StackConfig::udp_socket_idle`]).
const UDP_SOCKET_IDLE: std::time::Duration = std::time::Duration::from_secs(60);
/// How late idle-UDP reaping may be when it rides a wakeup scheduled for
/// something else (`timers::plan_wakeup_ms`): one extra second of pinned
/// UDP buffers is the price of not waking for the reap alone. The reap
/// itself is deadline-driven (earliest `last_used + udp_socket_idle`),
/// not periodic — see `StackLoop::maintain`.
const MAINTENANCE_SLACK: std::time::Duration = std::time::Duration::from_secs(1);
/// Same slack for draining the pooled TCP socket buffers: trimming a
/// second late only delays returning memory to the OS.
const SOCKET_POOL_SLACK: std::time::Duration = std::time::Duration::from_secs(1);

const IPV4_MIN_HEADER: usize = 20;
const IPV6_MIN_HEADER: usize = 40;
const UDP_HEADER: usize = 8;
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;
const IPPROTO_FRAGMENT: u8 = 44;
const TCP_FLAG_SYN: u8 = 0x02;
const TCP_FLAG_ACK: u8 = 0x10;

/// Hasher for the stack's small integer keys (ports, connection ids).
///
/// The std default is SipHash; on a 16-bit port it costs more than the table
/// lookup it protects and shows up in the packet-path profile. Keys are
/// bounded integers chosen by the stack (a port is at most 65535), never
/// attacker-grown strings, so a single multiply-xor mix is enough.
#[derive(Default)]
struct KeyHasher(u64);

impl Hasher for KeyHasher {
    fn write(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.0 = (self.0 ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3);
        }
    }

    fn write_u16(&mut self, value: u16) {
        self.0 = u64::from(value).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    }

    fn write_u64(&mut self, value: u64) {
        self.0 = value.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    }

    fn finish(&self) -> u64 {
        self.0
    }
}

/// `HashMap` keyed by ports or connection ids with [`KeyHasher`].
type KeyMap<K, V> = HashMap<K, V, BuildHasherDefault<KeyHasher>>;

/// A compact IPv4 CIDR block.
///
/// `prefix` is clamped to `32`; the address is not masked, matching
/// `smoltcp`/`ipnet` conventions where the host part is kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ipv4Cidr {
    addr: Ipv4Addr,
    prefix: u8,
}

impl Ipv4Cidr {
    /// Creates a CIDR block. Prefix lengths above 32 are clamped to 32.
    pub const fn new(addr: Ipv4Addr, prefix: u8) -> Self {
        Self {
            addr,
            prefix: if prefix > 32 { 32 } else { prefix },
        }
    }

    /// Network address (host bits may be set, see type docs).
    pub const fn addr(&self) -> Ipv4Addr {
        self.addr
    }

    /// Prefix length, 0..=32.
    pub const fn prefix(&self) -> u8 {
        self.prefix
    }

    /// Whether `ip` falls into this block.
    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        let mask = if self.prefix == 0 {
            0
        } else {
            u32::MAX << (32 - u32::from(self.prefix))
        };
        u32::from(self.addr) & mask == u32::from(ip) & mask
    }

    fn to_smoltcp(self) -> IpCidr {
        IpCidr::Ipv4(SmolIpv4Cidr::new(self.addr, self.prefix))
    }
}

impl Default for Ipv4Cidr {
    fn default() -> Self {
        Self::new(Ipv4Addr::new(10, 0, 0, 2), 24)
    }
}

impl fmt::Display for Ipv4Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

/// A compact IPv6 CIDR block.
///
/// `prefix` is clamped to `128`; the address is not masked, matching
/// `smoltcp`/`ipnet` conventions where the host part is kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ipv6Cidr {
    addr: Ipv6Addr,
    prefix: u8,
}

impl Ipv6Cidr {
    /// Creates a CIDR block. Prefix lengths above 128 are clamped to 128.
    pub const fn new(addr: Ipv6Addr, prefix: u8) -> Self {
        Self {
            addr,
            prefix: if prefix > 128 { 128 } else { prefix },
        }
    }

    /// Network address (host bits may be set, see type docs).
    pub const fn addr(&self) -> Ipv6Addr {
        self.addr
    }

    /// Prefix length, 0..=128.
    pub const fn prefix(&self) -> u8 {
        self.prefix
    }

    /// Whether `ip` falls into this block.
    pub fn contains(&self, ip: Ipv6Addr) -> bool {
        let mask = if self.prefix == 0 {
            0
        } else {
            u128::MAX << (128 - u32::from(self.prefix))
        };
        u128::from(self.addr) & mask == u128::from(ip) & mask
    }

    fn to_smoltcp(self) -> IpCidr {
        IpCidr::Ipv6(SmolIpv6Cidr::new(self.addr, self.prefix))
    }
}

impl Default for Ipv6Cidr {
    fn default() -> Self {
        Self::new(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2), 64)
    }
}

impl fmt::Display for Ipv6Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

/// Static configuration of one [`NetStack`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StackConfig {
    /// IP MTU of the device.
    pub mtu: usize,
    /// IPv4 address assigned to the stack inside the tunnel.
    pub ipv4: Ipv4Cidr,
    /// IPv6 address assigned to the stack inside the tunnel.
    pub ipv6: Ipv6Cidr,
    /// Default IPv4 gateway advertised to the stack.
    pub gateway: Ipv4Addr,
    /// Default IPv6 gateway advertised to the stack.
    pub gateway_v6: Ipv6Addr,
    /// DNS servers carried in the config for diagnostics. DNS interception
    /// itself runs in the tunnel session (`svwin-core::relay`), which owns the
    /// resolver; the stack does not answer DNS.
    pub dns: Vec<IpAddr>,
    /// Byte budget of the stack -> TCP stream queues (see
    /// `TCP_STREAM_BUDGET`). Tests shrink it to exercise backpressure.
    pub stream_budget: usize,
    /// Upper bound on simultaneously open TCP sockets (listeners +
    /// connections); see `MAX_TCP_SOCKETS`.
    pub max_tcp_sockets: usize,
    /// Listening sockets kept per tunnel port; see `TCP_LISTEN_BACKLOG`.
    pub tcp_listen_backlog: usize,
    /// Accepted TCP streams waiting for the consumer; see `TCP_ACCEPT_QUEUE`.
    pub tcp_accept_queue: usize,
    /// smoltcp TCP socket buffer size per direction when autotuning is off;
    /// see `TCP_SOCKET_BUF`. [`BufferAutotune`] derives its own bounds.
    pub tcp_socket_buf: usize,
    /// Downstream-aware growth of new sockets' buffers; `None` keeps
    /// [`Self::tcp_socket_buf`] for every connection.
    pub tcp_buffer_autotune: Option<BufferAutotune>,
    /// Shrinks new sockets' buffers once many connections are open (capacity
    /// under load at the cost of throughput per connection). `None` keeps
    /// [`Self::tcp_socket_buf`] for every connection.
    pub adaptive_buffers: Option<BufferAdaptation>,
    /// How long a UDP socket with no traffic in either direction is kept
    /// before it is released. One socket exists per remote port the tunnel
    /// talks to, and each holds packet buffers, so a port used once must not
    /// pin them forever. Tests shorten it.
    pub udp_socket_idle: std::time::Duration,
    /// Burst shaping of the stack -> device write path (see [`WriteShaper`]).
    /// [`PacingConfig::default`] is `auto`; `off` writes as fast as the device
    /// accepts. The rate follows the measured device drain, there is no
    /// congestion state on this contour.
    pub pacing: PacingConfig,
    /// Packets per device <-> stack handover in each direction (the reader
    /// batch, the writer batch and the smoltcp front/out queues share this
    /// ceiling). See [`RX_BATCH`] for the sizing derivation; the regime's
    /// `batch` (32 on a phone, 64 on a desktop) lands here. Values below 1
    /// are treated as 1.
    pub batch: usize,
    /// Fixed slots of the device -> stack packet ring; see
    /// [`RX_RING_SLOTS`]. Values below 1 are treated as 1.
    pub rx_ring_slots: usize,
    /// Fixed slots of the stack -> device packet ring; see
    /// [`TX_RING_SLOTS`]. Values below 1 are treated as 1.
    pub tx_ring_slots: usize,
}

/// Buffer adaptation for high connection counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BufferAdaptation {
    /// Once more than this many TCP connections are live, new sockets use
    /// [`Self::socket_buf`] per direction instead of `StackConfig::tcp_socket_buf`.
    pub above_conns: usize,
    /// Buffer size per direction under the threshold.
    pub socket_buf: usize,
}

/// Downstream-aware buffer sizing for new TCP sockets.
///
/// This contour is the application window between the app (inside the TUN)
/// and the stack: the stack's TCP buffer is what the app may fill before the
/// relay/outbound side consumed it. It is not the bandwidth-delay product of
/// the tunnel path - the network path lives behind the outbound, and its RTT
/// is measured there (QUIC ACKs, kernel TCP), never here.
///
/// The quantity the window has to cover is the time until space frees
/// downstream. The stack measures it at the boundary where it happens: a
/// stream chunk holds a permit of the stream budget until the relay has read
/// it, so the permit's lifetime is that time ([`ResidenceProbe`]). With the
/// measured drain rate `rate` (bytes handed to the stream queues per second)
/// and residence `R`, one outstanding window is `rate * R` bytes; two cover
/// bursts and scheduling. The next sockets get
///
/// ```text
/// B = clamp(2 * rate * R,
///           TCP_SOCKET_BUF_MIN,
///           min(max, growth_budget / (2 * live)))
/// ```
///
/// per direction. The floor and the ceiling come from the measured local
/// curve (64/128/256/512 KiB without RTT emulation, see
/// [`TCP_SOCKET_BUF_MIN`]), not from a path BDP; `live` sockets share the
/// memory budget. No handshake RTT enters the model: a SYN round trip measures
/// the local stack, not the downstream drain, and queueing downstream only
/// inflates it.
///
/// The estimate is capped by what completed connections actually moved: when
/// the recent ones were short-lived and small ([`CONN_SHORT_LIFE`],
/// [`CONN_SHORT_BYTES`]), a new connection cannot fill a window beyond the
/// floor, whatever the drain rate of the previous phase was. A live
/// connection that already moved more than a short one ever does lifts the
/// cap, so a bulk transfer is never sized from a stale short history.
///
/// Only new sockets can grow: smoltcp buffers are fixed at socket creation, so
/// a connection keeps the window it was opened with and the estimate converges
/// over the first connections of a path. Idle stacks hold no sockets at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BufferAutotune {
    /// Largest buffer per direction.
    pub max: usize,
    /// Total bytes of both direction buffers over all TCP sockets that may be
    /// granted *beyond the floor*: a socket whose target does not fit still
    /// gets [`TCP_SOCKET_BUF_MIN`], because buffers cannot be resized and a
    /// smaller window would strangle the connection. Hence the live
    /// socket-buffer total is at most
    /// `growth_budget + 2 * TCP_SOCKET_BUF_MIN * max_tcp_sockets`, not
    /// `growth_budget` itself.
    pub growth_budget: usize,
}

impl Default for BufferAutotune {
    fn default() -> Self {
        Self {
            max: TCP_SOCKET_BUF_MAX,
            growth_budget: TCP_SOCKET_BUF_GROWTH_BUDGET,
        }
    }
}

impl Default for StackConfig {
    fn default() -> Self {
        Self {
            mtu: 1500,
            ipv4: Ipv4Cidr::default(),
            ipv6: Ipv6Cidr::default(),
            gateway: Ipv4Addr::new(10, 0, 0, 1),
            gateway_v6: Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1),
            dns: Vec::new(),
            stream_budget: TCP_STREAM_BUDGET,
            max_tcp_sockets: MAX_TCP_SOCKETS,
            tcp_listen_backlog: TCP_LISTEN_BACKLOG,
            tcp_accept_queue: TCP_ACCEPT_QUEUE,
            tcp_socket_buf: TCP_SOCKET_BUF,
            tcp_buffer_autotune: Some(BufferAutotune::default()),
            adaptive_buffers: None,
            udp_socket_idle: UDP_SOCKET_IDLE,
            pacing: PacingConfig::default(),
            batch: RX_BATCH,
            rx_ring_slots: RX_RING_SLOTS,
            tx_ring_slots: TX_RING_SLOTS,
        }
    }
}

/// Errors of the stack lifecycle.
#[derive(Debug, Error)]
pub enum StackError {
    /// The device failed.
    #[error("device I/O: {0}")]
    Device(#[from] io::Error),
    /// The configuration cannot be applied.
    #[error("invalid stack configuration: {0}")]
    Config(&'static str),
    /// The stack or one of its channels is already closed.
    #[error("stack is shut down")]
    Closed,
    /// A stack task failed to join.
    #[error("stack task failed: {0}")]
    Task(String),
}

/// Metadata of one UDP datagram.
///
/// For a datagram received from the tunnel `src` is the sender inside the
/// tunnel and `dst` is the address the sender targeted. A reply passes the
/// same pair with `src` and `dst` swapped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpMeta {
    /// Source address of the datagram.
    pub src: SocketAddr,
    /// Destination address of the datagram.
    pub dst: SocketAddr,
}

/// Point-in-time counters of a [`NetStack`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StackStats {
    /// Packets read from the device and queued for smoltcp.
    pub rx_packets: u64,
    /// Bytes read from the device and queued for smoltcp.
    pub rx_bytes: u64,
    /// Packets written to the device.
    pub tx_packets: u64,
    /// Bytes written to the device.
    pub tx_bytes: u64,
    /// Packets dropped because the device -> netstack ring was full.
    ///
    /// The ring applies backpressure by stopping the reader, so this counter
    /// stays at zero for packets queued in the ring; drops by the kernel's
    /// TUN queue are not visible to the stack.
    pub rx_dropped: u64,
    /// UDP datagrams dropped because the consumer queue was full.
    pub udp_dropped: u64,
    /// UDP datagrams queued for the consumer.
    pub udp_received: u64,
    /// UDP datagrams accepted from the consumer for transmission.
    pub udp_sent: u64,
    /// TCP connections handed to the accept queue.
    pub tcp_accepted: u64,
    /// TCP connections currently open (accepted and not yet closed).
    pub tcp_active: u64,
    /// TCP connections refused (accept queue or socket limit).
    pub tcp_dropped: u64,
    /// SYNs that found no free listening socket (backlog cap or socket
    /// limit reached); smoltcp answers those with a RST.
    pub tcp_syn_dropped: u64,
    /// TCP payload chunks dropped because the stream queue was full
    /// (should stay zero: the queue is checked before reading the socket).
    pub tcp_data_dropped: u64,
    /// Listening TCP sockets currently open.
    pub tcp_listeners: u64,
    /// Bound UDP sockets currently open.
    pub udp_sockets: u64,
    /// Netstack loop iterations; a diagnostic for busy-loop regressions.
    pub poll_rounds: u64,
}

impl StackStats {
    /// Adds the counters of another stack (or shard) into this one.
    ///
    /// Byte and packet counters add up; gauges (`tcp_active`, listening and
    /// bound sockets) add up too, because they count distinct sockets held by
    /// different stacks.
    pub fn merge(&mut self, other: Self) {
        self.rx_packets += other.rx_packets;
        self.rx_bytes += other.rx_bytes;
        self.tx_packets += other.tx_packets;
        self.tx_bytes += other.tx_bytes;
        self.rx_dropped += other.rx_dropped;
        self.udp_dropped += other.udp_dropped;
        self.udp_received += other.udp_received;
        self.udp_sent += other.udp_sent;
        self.tcp_accepted += other.tcp_accepted;
        self.tcp_active += other.tcp_active;
        self.tcp_dropped += other.tcp_dropped;
        self.tcp_syn_dropped += other.tcp_syn_dropped;
        self.tcp_data_dropped += other.tcp_data_dropped;
        self.tcp_listeners += other.tcp_listeners;
        self.udp_sockets += other.udp_sockets;
        self.poll_rounds += other.poll_rounds;
    }
}

#[derive(Debug, Default)]
struct StatsInner {
    rx_packets: AtomicU64,
    rx_bytes: AtomicU64,
    tx_packets: AtomicU64,
    tx_bytes: AtomicU64,
    rx_dropped: AtomicU64,
    udp_dropped: AtomicU64,
    udp_received: AtomicU64,
    udp_sent: AtomicU64,
    tcp_accepted: AtomicU64,
    tcp_active: AtomicU64,
    tcp_dropped: AtomicU64,
    tcp_syn_dropped: AtomicU64,
    tcp_data_dropped: AtomicU64,
    tcp_listeners: AtomicU64,
    udp_sockets: AtomicU64,
    poll_rounds: AtomicU64,
}

impl StatsInner {
    fn snapshot(&self) -> StackStats {
        StackStats {
            rx_packets: self.rx_packets.load(Ordering::Relaxed),
            rx_bytes: self.rx_bytes.load(Ordering::Relaxed),
            tx_packets: self.tx_packets.load(Ordering::Relaxed),
            tx_bytes: self.tx_bytes.load(Ordering::Relaxed),
            rx_dropped: self.rx_dropped.load(Ordering::Relaxed),
            udp_dropped: self.udp_dropped.load(Ordering::Relaxed),
            udp_received: self.udp_received.load(Ordering::Relaxed),
            udp_sent: self.udp_sent.load(Ordering::Relaxed),
            tcp_accepted: self.tcp_accepted.load(Ordering::Relaxed),
            tcp_active: self.tcp_active.load(Ordering::Relaxed),
            tcp_dropped: self.tcp_dropped.load(Ordering::Relaxed),
            tcp_syn_dropped: self.tcp_syn_dropped.load(Ordering::Relaxed),
            tcp_data_dropped: self.tcp_data_dropped.load(Ordering::Relaxed),
            tcp_listeners: self.tcp_listeners.load(Ordering::Relaxed),
            udp_sockets: self.udp_sockets.load(Ordering::Relaxed),
            poll_rounds: self.poll_rounds.load(Ordering::Relaxed),
        }
    }

    fn inc(counter: &AtomicU64, by: u64) {
        counter.fetch_add(by, Ordering::Relaxed);
    }

    fn dec(counter: &AtomicU64, by: u64) {
        // Saturating: a gauge must never wrap around on a bookkeeping bug.
        let mut current = counter.load(Ordering::Relaxed);
        loop {
            let next = current.saturating_sub(by);
            match counter.compare_exchange_weak(current, next, Ordering::Relaxed, Ordering::Relaxed)
            {
                Ok(_) => return,
                Err(observed) => current = observed,
            }
        }
    }
}

/// Metadata of one accepted TCP connection.
///
/// The userspace stack terminates TCP for every destination address the peer
/// targeted (`any_ip`), so the original destination is only known from the
/// smoltcp socket local endpoint captured at accept time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpMeta {
    /// Address and port the peer inside the tunnel connected to.
    pub original_dst: SocketAddr,
}

/// One accepted TCP connection and its original-destination metadata.
pub struct TcpIncoming {
    /// Byte stream of the accepted connection.
    pub stream: TcpStream,
    /// Metadata captured when the connection was accepted.
    pub meta: TcpMeta,
}

impl fmt::Debug for TcpIncoming {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TcpIncoming")
            .field("meta", &self.meta)
            .finish_non_exhaustive()
    }
}

/// A clonable handle that requests shutdown of a running [`NetStack`].
#[derive(Debug, Clone)]
pub struct ShutdownHandle {
    shutdown: watch::Sender<bool>,
}

impl ShutdownHandle {
    /// Requests the stack to stop. Idempotent.
    pub fn shutdown(&self) {
        let _ = self.shutdown.send(true);
    }
}

/// A clonable view of the live counters of a running [`NetStack`].
///
/// Unlike [`StackHandle`] it does not own the stack: it can be kept after the
/// handle is moved into a session task, which is what the JNI statistics need.
#[derive(Debug, Clone)]
pub struct StackStatsHandle {
    stats: Arc<StatsInner>,
}

impl StackStatsHandle {
    /// Current counters.
    pub fn snapshot(&self) -> StackStats {
        self.stats.snapshot()
    }
}

/// Clonable sender of UDP datagrams back into the tunnel.
///
/// [`StackHandle`] is not clonable, but a datagram-processing task (DNS
/// interception) must be able to answer while the session keeps the handle for
/// accept and shutdown. This sender owns a clone of the outgoing queue.
#[derive(Debug, Clone)]
pub struct UdpSender {
    tx: mpsc::Sender<UdpCommand>,
}

impl UdpSender {
    /// Queues one UDP datagram for transmission back into the tunnel.
    ///
    /// # Errors
    ///
    /// Fails with [`StackError::Closed`] after the stack has shut down.
    pub async fn send(&self, meta: UdpMeta, payload: impl Into<Bytes>) -> Result<(), StackError> {
        self.tx
            .send(UdpCommand {
                meta,
                payload: payload.into(),
            })
            .await
            .map_err(|_| StackError::Closed)
    }
}

/// Handle to a running [`NetStack`].
///
/// Dropping the handle stops the stack: the shutdown channel closes and the
/// loop exits. [`StackHandle::shutdown`] waits for the loop to finish.
pub struct StackHandle {
    tcp_incoming: Mutex<Option<mpsc::Receiver<TcpIncoming>>>,
    udp_incoming: Mutex<Option<mpsc::Receiver<(UdpMeta, Bytes)>>>,
    udp_outgoing: mpsc::Sender<UdpCommand>,
    shutdown: Option<watch::Sender<bool>>,
    join: Option<JoinHandle<Result<(), StackError>>>,
    stats: Arc<StatsInner>,
}

impl Drop for StackHandle {
    fn drop(&mut self) {
        if let Some(shutdown) = &self.shutdown {
            let _ = shutdown.send(true);
        }
    }
}

impl StackHandle {
    /// Takes the TCP accept queue. Returns `None` when it was taken before.
    pub fn tcp_incoming(&self) -> Option<mpsc::Receiver<TcpIncoming>> {
        self.tcp_incoming
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }

    /// Takes the UDP datagram queue. Returns `None` when it was taken before.
    pub fn udp_incoming(&self) -> Option<mpsc::Receiver<(UdpMeta, Bytes)>> {
        self.udp_incoming
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }

    /// Returns a handle that can request shutdown of the stack from another
    /// task. `None` once the stack has been shut down.
    pub fn shutdown_handle(&self) -> Option<ShutdownHandle> {
        self.shutdown.as_ref().map(|shutdown| ShutdownHandle {
            shutdown: shutdown.clone(),
        })
    }

    /// Subscribes to the stack shutdown signal.
    ///
    /// The receiver resolves immediately when the stack is already stopping.
    pub fn shutdown_signal(&self) -> watch::Receiver<bool> {
        match &self.shutdown {
            Some(shutdown) => shutdown.subscribe(),
            None => watch::channel(true).1,
        }
    }

    /// Queues one UDP datagram for transmission back into the tunnel.
    ///
    /// # Errors
    ///
    /// Fails with [`StackError::Closed`] after the stack has shut down.
    pub async fn udp_send(
        &self,
        meta: UdpMeta,
        payload: impl Into<Bytes>,
    ) -> Result<(), StackError> {
        self.udp_sender().send(meta, payload).await
    }

    /// Returns a clonable sender for UDP datagrams into the tunnel, so a
    /// separate task can answer datagrams while this handle stays with the
    /// session loop.
    pub fn udp_sender(&self) -> UdpSender {
        UdpSender {
            tx: self.udp_outgoing.clone(),
        }
    }

    /// Current counters.
    pub fn stats(&self) -> StackStats {
        self.stats.snapshot()
    }

    /// Returns a clonable handle to the live counters.
    pub fn stats_handle(&self) -> StackStatsHandle {
        StackStatsHandle {
            stats: Arc::clone(&self.stats),
        }
    }

    /// Stops the stack and waits for all of its tasks.
    ///
    /// # Errors
    ///
    /// Returns the first device/task error observed while stopping.
    pub async fn shutdown(mut self) -> Result<(), StackError> {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(true);
        }
        let Some(join) = self.join.take() else {
            return Ok(());
        };
        match join.await {
            Ok(result) => result,
            Err(err) => Err(StackError::Task(err.to_string())),
        }
    }
}

/// Entry point of the userspace netstack.
pub struct NetStack;

impl NetStack {
    /// Starts the stack over `device`.
    ///
    /// Must be called from within a tokio runtime; the stack runs as tasks on
    /// the current runtime. The returned handle owns the lifecycle: dropping
    /// it stops the stack.
    pub fn spawn<D>(device: D, config: StackConfig) -> StackHandle
    where
        D: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        // Capability query before the device is split: a GSO device may
        // deliver a whole super-packet in one read.
        let rx_ceiling = device_rx_ceiling(&device);
        let checksum_rx = device_delivers_complete_checksums(&device);
        let (device_read, device_write) = tokio::io::split(device);
        let (tcp_tx, tcp_rx) = mpsc::channel::<TcpIncoming>(config.tcp_accept_queue.max(1));
        let (udp_in_tx, udp_in_rx) = mpsc::channel::<(UdpMeta, Bytes)>(UDP_IN_QUEUE);
        let (udp_cmd_tx, udp_cmd_rx) = mpsc::channel::<UdpCommand>(UDP_CMD_QUEUE);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let stats = Arc::new(StatsInner::default());
        let wake = Arc::new(Notify::new());
        let budget = Arc::new(Semaphore::new(
            config.stream_budget.max(TCP_STREAM_UNIT) / TCP_STREAM_UNIT,
        ));

        let mtu = config.mtu.max(576);
        // Slot size covers a full-MTU packet with the vnet headroom, so a read
        // never truncates one. Slots are allocated on demand and returned
        // after one idle second: steady state only changes hands (no per
        // packet allocation), an idle stack holds none, and the configured
        // counts cap a burst.
        let slot_size = mtu.saturating_add(64).max(RING_SLOT_BYTES);
        // A GSO device may deliver a whole super-packet in one read; the
        // receive ring slot has to hold it or the packet is truncated. The
        // send ring only ever carries single MTU packets (the GSO coalescing
        // happens behind it, in the device writer).
        let rx_slot_size = rx_ceiling.unwrap_or(slot_size).max(slot_size);
        let batch = config.batch.max(1);
        let rx = Arc::new(PacketRing::new(config.rx_ring_slots.max(1), rx_slot_size));
        let tx = Arc::new(PacketRing::new(config.tx_ring_slots.max(1), slot_size));
        let reader = tokio::spawn(read_task(
            device_read,
            Arc::clone(&rx),
            Arc::clone(&stats),
            shutdown_rx.clone(),
            batch,
            shutdown_tx.clone(),
        ));
        let writer = tokio::spawn(write_task(
            device_write,
            Arc::clone(&tx),
            Arc::clone(&stats),
            shutdown_rx.clone(),
            config.pacing.with_mtu(mtu),
            batch,
        ));

        let loop_shutdown = shutdown_tx.clone();
        let residence = Arc::new(ResidenceProbe::default());
        let window = WindowEstimator::new(
            std::time::Instant::now(),
            config.tcp_socket_buf,
            Arc::clone(&residence),
        );
        let stack = StackLoop {
            config,
            device: StackDevice::new(Arc::clone(&rx), Arc::clone(&tx), mtu, batch, checksum_rx),
            rx,
            sockets: SocketSet::new(Vec::new()),
            iface: None,
            tcp_accept: tcp_tx,
            udp_in: udp_in_tx,
            udp_cmd: udp_cmd_rx,
            shutdown: shutdown_rx,
            shutdown_tx: loop_shutdown,
            wake,
            stats: Arc::clone(&stats),
            listeners: KeyMap::default(),
            udp_sockets: KeyMap::default(),
            conns: ConnSlab::new(),
            socket_pool: SocketPool::new(TCP_SOCKET_POOL_BYTES),
            socket_high: 0,
            budget,
            residence,
            window,
            long_live: 0,
            granted: 0,
            next_frag_ident: random_seed() as u32,
            immediate_polls: 0,
            now_ms: 0,
            next_maintenance_ms: u64::MAX,
            start: std::time::Instant::now(),
            timer: None,
        };
        let join = tokio::spawn(async move {
            let result = stack.run().await;
            let reader_result = match reader.await {
                Ok(result) => result,
                Err(err) => Err(StackError::Task(err.to_string())),
            };
            let writer_result = match writer.await {
                Ok(result) => result,
                Err(err) => Err(StackError::Task(err.to_string())),
            };
            result.and(reader_result).and(writer_result)
        });

        StackHandle {
            tcp_incoming: Mutex::new(Some(tcp_rx)),
            udp_incoming: Mutex::new(Some(udp_in_rx)),
            udp_outgoing: udp_cmd_tx,
            shutdown: Some(shutdown_tx),
            join: Some(join),
            stats,
        }
    }
}

// ---------------------------------------------------------------------------
// Device tasks
// ---------------------------------------------------------------------------

/// Largest packet the device may deliver in one read, when the device is one
/// of ours that batches whole super-packets (GSO).
///
/// One type query at startup, never on the packet path: the receive ring's
/// slot size is fixed for the life of the stack.
fn device_rx_ceiling<D: 'static>(device: &D) -> Option<usize> {
    use std::any::Any;
    let any = device as &dyn Any;
    any.downcast_ref::<crate::tun::TunDevice>()?
        .largest_packet()
}

/// Whether the device in front of the stack delivers IP packets whose
/// checksums are already complete.
///
/// A TUN is fed by the local kernel network stack, which is the only
/// producer: a plain TUN completes every `CHECKSUM_PARTIAL` before handing
/// the packet to userspace, and a vnet/GSO TUN's partial checksums are
/// completed by the GSO splitter before smoltcp sees a segment. Verifying
/// them again in smoltcp is a second full pass over every received byte
/// that can only rediscover what the kernel already guaranteed.
///
/// Every other device (in-memory test links, packet channels, the shard
/// dispatchers) keeps smoltcp's verification: its producer is arbitrary
/// code, not the kernel, so the assumption would not hold.
fn device_delivers_complete_checksums<D: 'static>(device: &D) -> bool {
    use std::any::Any;
    (device as &dyn Any).is::<crate::tun::TunDevice>()
}

/// Reads one packet from the device into `buf`.
///
/// The device fills the buffer in place: one read is one complete IP packet
/// (TUN semantics), so a slot is never split across packets.
async fn read_packet<R>(reader: &mut R, buf: &mut BytesMut) -> io::Result<usize>
where
    R: AsyncRead + Unpin,
{
    loop {
        let mut read = ReadBuf::new(&mut buf[..]);
        match std::future::poll_fn(|cx| Pin::new(&mut *reader).poll_read(cx, &mut read)).await {
            Ok(()) => {
                let len = read.filled().len();
                if len == 0 {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
                return Ok(len);
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
}

/// Polls [`read_packet`] once: `None` when the device has nothing ready now.
///
/// The reader fills the rest of a batch with whatever the device already
/// queued and publishes it before it awaits the next packet, so the batch
/// never waits for more packets to accumulate: the first packet's latency is
/// the same as with a per-packet reader.
struct TryRead<'a, R> {
    reader: &'a mut R,
    buf: &'a mut BytesMut,
}

impl<R: AsyncRead + Unpin> std::future::Future for TryRead<'_, R> {
    type Output = Option<io::Result<usize>>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let mut read = ReadBuf::new(&mut this.buf[..]);
        match Pin::new(&mut *this.reader).poll_read(cx, &mut read) {
            Poll::Ready(Ok(())) => {
                let len = read.filled().len();
                Poll::Ready(Some(if len == 0 {
                    Err(io::ErrorKind::UnexpectedEof.into())
                } else {
                    Ok(len)
                }))
            }
            Poll::Ready(Err(err)) => Poll::Ready(Some(Err(err))),
            Poll::Pending => Poll::Ready(None),
        }
    }
}

/// Device reader task: moves packets from the device into the RX ring.
///
/// A device read error is fatal - no packet can arrive any more - so the
/// stack is shut down instead of parking forever on an empty ring while the
/// handle still reports a running tunnel. The error itself is returned and
/// surfaces from [`StackHandle::shutdown`].
async fn read_task<R>(
    reader: R,
    packets: Arc<PacketRing>,
    stats: Arc<StatsInner>,
    shutdown: watch::Receiver<bool>,
    max_batch: usize,
    shutdown_tx: watch::Sender<bool>,
) -> Result<(), StackError>
where
    R: AsyncRead + Unpin,
{
    let result = read_packets(reader, packets, stats, shutdown, max_batch).await;
    if result.is_err() {
        let _ = shutdown_tx.send(true);
    }
    result
}

async fn read_packets<R>(
    mut reader: R,
    packets: Arc<PacketRing>,
    stats: Arc<StatsInner>,
    mut shutdown: watch::Receiver<bool>,
    max_batch: usize,
) -> Result<(), StackError>
where
    R: AsyncRead + Unpin,
{
    // Buffers taken from the ring, and the batch being filled. Both keep their
    // capacity for the life of the task, so a batch costs no allocation.
    let mut free = Vec::with_capacity(max_batch);
    let mut batch = Vec::with_capacity(max_batch);
    loop {
        // One buffer is enough to block on the device; the rest of the batch
        // is taken after the first packet arrives, so an idle reader holds
        // nothing while it waits.
        if free.is_empty() {
            packets.take_free_into(&mut free, 1);
        }
        if free.is_empty() {
            // The stack has not returned buffers yet: wait instead of reading
            // a packet we would have to drop (backpressure at the ring).
            tokio::select! {
                biased;
                _ = shutdown.changed() => return Ok(()),
                _ = packets.wait_space() => {}
            }
            continue;
        }

        // At least one packet: block for it (one waker registration), then
        // take everything else the device already has without waiting.
        let mut buf = free.pop().expect("checked above");
        let len = tokio::select! {
            biased;
            _ = shutdown.changed() => return Ok(()),
            result = read_packet(&mut reader, &mut buf) => result?,
        };
        batch.push(Packet { buf, len });
        packets.take_free_into(&mut free, max_batch);
        while batch.len() < max_batch {
            let Some(mut buf) = free.pop() else {
                break;
            };
            match (TryRead {
                reader: &mut reader,
                buf: &mut buf,
            })
            .await
            {
                Some(Ok(len)) => batch.push(Packet { buf, len }),
                Some(Err(err)) if err.kind() == io::ErrorKind::Interrupted => free.push(buf),
                Some(Err(err)) => return Err(err.into()),
                None => {
                    // No packet ready: give the buffer back and publish. The
                    // next read blocks, so the batch is not delayed by this.
                    free.push(buf);
                    break;
                }
            }
        }
        StatsInner::inc(&stats.rx_packets, batch.len() as u64);
        let bytes = batch.iter().map(|packet| packet.len as u64).sum();
        StatsInner::inc(&stats.rx_bytes, bytes);
        // One wakeup for the whole batch.
        packets.publish(&mut batch);
        // Do not keep buffers checked out while blocked on the next read.
        packets.recycle_buffers(&mut free);
    }
}

async fn write_task<W>(
    mut writer: W,
    packets: Arc<PacketRing>,
    stats: Arc<StatsInner>,
    mut shutdown: watch::Receiver<bool>,
    pacing: PacingConfig,
    max_batch: usize,
) -> Result<(), StackError>
where
    W: AsyncWrite + Unpin,
{
    let mut batch = Vec::with_capacity(max_batch);
    // Disabled pacing costs one `Option` check per batch; enabled pacing
    // spends its waits here, before the device write, never after it.
    let mut shaper = pacing
        .is_enabled()
        .then(|| WriteShaper::new(pacing, std::time::Instant::now()));
    loop {
        packets.take_into_vec(&mut batch, max_batch);
        if batch.is_empty() {
            tokio::select! {
                biased;
                _ = shutdown.changed() => return Ok(()),
                _ = packets.wait_packets() => {}
            }
            continue;
        }
        let count = batch.len() as u64;
        let bytes: u64 = batch.iter().map(|packet| packet.len as u64).sum();
        // One shutdown check per batch; a stuck write is still cancelled (it
        // is not cancel-safe, but the data plane is being torn down).
        tokio::select! {
            biased;
            _ = shutdown.changed() => return Ok(()),
            result = write_batch(&mut writer, &batch, shaper.as_mut()) => result?,
        }
        StatsInner::inc(&stats.tx_packets, count);
        StatsInner::inc(&stats.tx_bytes, bytes);
        packets.recycle(&mut batch);
    }
}

/// Writes one batch, one `write_all` per packet, burst-shaped when a
/// [`WriteShaper`] is given.
///
/// On the plain TUN path framing is one packet per write (concatenating a
/// batch would reach the device as one malformed datagram), so batching
/// removes the per-packet ring reservation and shutdown check, not the
/// syscall. On the GSO path ([`crate::gso::GsoDevice`]) the per-packet
/// writes only stage into per-flow groups — TCP and UDP alike — and the
/// flush below emits one descriptor write per coalesced group, so a batch
/// of interleaved flows costs one syscall per flow instead of per packet.
///
/// The shaper is not a congestion controller: it spaces writes at the rate
/// the device was measured to drain them (see [`WriteShaper`]). Plain UDP
/// datagrams are not shaped: they have no ACK clock and the device queue is
/// already their backpressure (see [`is_udp`]).
async fn write_batch<W>(
    writer: &mut W,
    batch: &[Packet],
    mut shaper: Option<&mut WriteShaper>,
) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    // One clock read for the whole batch: the bucket only has to be
    // re-evaluated when it asks for a wait (then a fresh read is taken,
    // because a stale timestamp would never refill it), and a batch lasts
    // tens of microseconds. The drain rate is sampled per batch too: the
    // per-packet reads measured the clock as much as the device.
    let batch_start = shaper.as_ref().map(|_| std::time::Instant::now());
    let mut now = batch_start;
    // Time the shaper itself made this batch wait: it is not device service
    // time and is subtracted from the batch's measured span.
    let mut slept = std::time::Duration::ZERO;
    for packet in batch {
        let shaped = shaper.is_some() && !is_udp(packet.as_ref());
        if shaped && let Some(shaper) = shaper.as_deref_mut() {
            loop {
                let at = now.unwrap_or_else(std::time::Instant::now);
                match shaper.on_send(packet.len, at) {
                    None => break,
                    // The outer select in `write_task` cancels this sleep on
                    // shutdown; the write path is torn down with the stack.
                    Some(wait) => {
                        let before = std::time::Instant::now();
                        tokio::time::sleep(wait).await;
                        let after = std::time::Instant::now();
                        slept += after.saturating_duration_since(before);
                        // The bucket refills with real time: a stale timestamp
                        // would never admit the packet.
                        now = Some(after);
                    }
                }
            }
        }
        writer.write_all(packet.as_ref()).await?;
    }
    // A GSO device coalesces the writes of one round into one descriptor
    // write per flow group on flush; on the plain path the flush is a no-op.
    // The per-packet staging above cannot see the descriptor write, so the
    // flush feeds one sample over the whole batch when it took real time.
    let bytes: usize = batch.iter().map(|packet| packet.len).sum();
    let started = std::time::Instant::now();
    writer.flush().await?;
    if let Some(shaper) = shaper {
        shaper.on_flushed(
            std::time::Instant::now().saturating_duration_since(started),
            bytes,
        );
        // One drain sample over the batch's write phase (the flush below is
        // sampled separately). The shaper's own sleeps are subtracted: they
        // are not device service time, and without them a throttled batch
        // would read as a slow device and keep the throttle.
        if let Some(started) = batch_start {
            shaper.on_written(started.elapsed().saturating_sub(slept), bytes);
        }
    }
    Ok(())
}

/// Burst shaper of the TUN write path.
///
/// The only clock between the stack and the TUN device is the completion of
/// the previous write: there is no ACK, no loss, no ECN and no path RTT to
/// estimate in this contour. The BBR state machine (Startup/Drain/ProbeBw/
/// ProbeRtt, gain cycling, min-RTT probing) models a remote ACK-clocked path;
/// running it here only relabels a local syscall latency as "RTT" and applies
/// gains that regulate nothing (audit T308/S1). What the device can use is a
/// burst cap at the rate it actually drains: a token bucket whose rate is an
/// EWMA of `bytes / write service time` (on the GSO path the descriptor write
/// of a flush is one sample over the whole batch). After convergence the
/// bucket never limits below the device and only re-spaces a 64-packet batch;
/// the TX ring and the blocking write are the backpressure.
#[derive(Debug)]
struct WriteShaper {
    bucket: TokenBucket,
    config: PacingConfig,
    /// Rate estimate, bytes per second.
    rate: f64,
    /// Packets admitted to the bucket.
    packets: u64,
    /// Times the bucket asked the caller to wait.
    waits: u64,
}

/// Weight of one write sample in the shaper's rate EWMA.
const WRITE_RATE_WEIGHT: f64 = 0.25;
/// Smallest service time a rate sample is taken from: below it the clock
/// resolution, not the device, is what is measured.
const WRITE_RATE_MIN_SERVICE: std::time::Duration = std::time::Duration::from_micros(1);

impl WriteShaper {
    fn new(config: PacingConfig, now: std::time::Instant) -> Self {
        let rate = config.initial_rate as f64;
        Self {
            bucket: TokenBucket::new(config.initial_rate, config.mtu, now),
            config,
            rate,
            packets: 0,
            waits: 0,
        }
    }

    /// Schedules `len` bytes: `None` sends now, `Some(wait)` sleeps and retries.
    fn on_send(&mut self, len: usize, now: std::time::Instant) -> Option<std::time::Duration> {
        if !self.config.is_enabled() {
            return None;
        }
        let wait = self.bucket.delay(len, now);
        if wait.is_zero() {
            if self.bucket.try_consume(len, now) {
                self.packets += 1;
            }
            None
        } else {
            self.waits += 1;
            Some(wait)
        }
    }

    /// Feeds one completed write phase: `service` is the time the device took,
    /// not counting the shaper's own waits before it (one sample per batch,
    /// see [`write_batch`]).
    fn on_written(&mut self, service: std::time::Duration, len: usize) {
        self.sample(service, len);
    }

    /// Feeds the descriptor write of a GSO flush, which the per-packet
    /// staging did not include. A no-op flush (plain TUN path) is below the
    /// minimum service time and is ignored.
    fn on_flushed(&mut self, service: std::time::Duration, bytes: usize) {
        if bytes == 0 || service < WRITE_RATE_MIN_SERVICE {
            return;
        }
        self.sample(service, bytes);
    }

    /// Folds one `bytes / service` observation into the rate estimate.
    fn sample(&mut self, service: std::time::Duration, bytes: usize) {
        let service = service.max(WRITE_RATE_MIN_SERVICE);
        let instant = bytes as f64 / service.as_secs_f64();
        self.rate += (instant - self.rate) * WRITE_RATE_WEIGHT;
        let rate = self
            .rate
            .clamp(self.config.min_rate as f64, self.config.max_rate as f64);
        self.bucket.set_rate(rate as u64, std::time::Instant::now());
    }
}

/// Whether `packet` is plainly a UDP datagram (IPv4 or IPv6, only the
/// fragment header walked).
///
/// Used to keep the write shaper off datagrams: a UDP datagram has no ACK
/// clock and its only feedback would be the local device write, so shaping
/// it delays replies without measuring anything. A packet that cannot be
/// classified is not UDP: the conservative answer keeps whatever behaviour
/// the caller had.
fn is_udp(packet: &[u8]) -> bool {
    match packet.first().map(|byte| byte >> 4) {
        Some(4) => packet.get(9) == Some(&IPPROTO_UDP),
        Some(6) => match packet.get(6) {
            Some(&IPPROTO_UDP) => true,
            // Fragmented egress datagram: the fragment header names UDP.
            Some(&IPPROTO_FRAGMENT) => packet.get(IPV6_MIN_HEADER) == Some(&IPPROTO_UDP),
            _ => false,
        },
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// smoltcp device adapter
// ---------------------------------------------------------------------------

/// One IP packet in flight between a device task and the stack.
///
/// `buf` is one fixed-size slot of a [`PacketRing`]; only `len` bytes of it
/// belong to the packet. The allocation is created once and changes hands
/// without reallocation - the allocator was the top entry of the phone
/// profile of the data plane.
struct Packet {
    buf: BytesMut,
    len: usize,
}

impl Packet {
    fn as_ref(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

impl std::ops::Deref for Packet {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        self.as_ref()
    }
}

/// Fixed-slot ring of packet buffers between a producer and a consumer task.
///
/// Every slot is allocated once (`slots * slot_size` bytes). Packets are
/// published and taken in batches, so one mutex acquisition and one wakeup
/// cover up to [`RX_BATCH`] packets instead of one `mpsc` send per packet.
/// A buffer is always in exactly one place - the free list, the ready queue,
/// or with the consumer - so memory is bounded by `slots * slot_size` no
/// matter how long the consumer lags, and an empty free list is the
/// backpressure signal.
struct PacketRing {
    inner: Mutex<RingInner>,
    /// Signalled when packets are published.
    packets: Notify,
    /// Signalled when buffers come back to the free list.
    space: Notify,
    /// Size of one slot (payload + headroom).
    slot_size: usize,
    /// Stack clock (ms), stored once per loop round: `recycle` timestamps the
    /// free list without reading a clock per batch.
    clock_ms: AtomicU64,
}

struct RingInner {
    free: Vec<BytesMut>,
    ready: VecDeque<Packet>,
    /// Buffers alive: free + ready + held by the reader/stack. Never above
    /// `slots`; slot buffers are allocated on demand, not up front.
    allocated: usize,
    /// Hard cap on `allocated` (the configured ring depth).
    slots: usize,
    /// Stack clock of the last return to the free list; the free list is
    /// dropped once it sat unused for [`RING_IDLE_TRIM`].
    idle_since_ms: Option<u64>,
    /// This ring's slots in the process memory ledger: one permit per ring,
    /// replaced when the allocated count changes, so the sums over rings are
    /// exact without a per-buffer charge.
    ledger: Option<crate::memory::MemoryPermit>,
}

/// Idle time after which a packet ring hands its free buffers back to the
/// allocator. During a burst buffers circulate and are reused; after it the
/// ring should not keep the peak.
const RING_IDLE_TRIM: std::time::Duration = std::time::Duration::from_secs(1);

impl PacketRing {
    fn new(slots: usize, slot_size: usize) -> Self {
        Self {
            // Only the slots that carry traffic are ever allocated: an idle
            // stack holds no packet memory, a busy one grows to `slots`.
            inner: Mutex::new(RingInner {
                free: Vec::with_capacity(slots),
                ready: VecDeque::with_capacity(slots),
                allocated: 0,
                slots,
                idle_since_ms: None,
                ledger: None,
            }),
            packets: Notify::new(),
            space: Notify::new(),
            slot_size,
            clock_ms: AtomicU64::new(0),
        }
    }

    /// Publishes the stack clock for the idle bookkeeping (one store per
    /// loop round, no clock read in the ring).
    fn set_clock(&self, now_ms: u64) {
        self.clock_ms.store(now_ms, Ordering::Relaxed);
    }

    /// Points the ledger at the ring's allocated bytes (caller holds the lock,
    /// after `allocated` changed). Replacing the permit releases the old
    /// amount; every ring holds its own permit, so the owner's total is the
    /// sum over rings.
    fn report_locked(inner: &mut RingInner, slot_size: usize) {
        let owner = crate::memory::ledger().must_owner("stack-rings");
        inner.ledger = Some(owner.charge(inner.allocated * slot_size));
    }

    /// Moves free buffers into `out` until it holds `max` (one lock).
    ///
    /// A missing buffer is allocated on demand while the ring holds fewer
    /// than `slots` buffers in total; at the cap the caller waits for
    /// recycled ones (backpressure, as before).
    fn take_free_into(&self, out: &mut Vec<BytesMut>, max: usize) {
        let slot_size = self.slot_size;
        let fresh;
        {
            let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            let wanted = max.saturating_sub(out.len());
            let from_free = wanted.min(inner.free.len());
            out.extend(inner.free.drain(..from_free));
            fresh = wanted
                .saturating_sub(from_free)
                .min(inner.slots.saturating_sub(inner.allocated));
            inner.allocated += fresh;
            if wanted > 0 {
                inner.idle_since_ms = None;
            }
            if fresh > 0 {
                Self::report_locked(&mut inner, slot_size);
            }
        }
        // Allocate outside the lock: zeroing a slot is a page's worth of work.
        for _ in 0..fresh {
            let mut buffer = BytesMut::with_capacity(slot_size);
            buffer.resize(slot_size, 0);
            out.push(buffer);
        }
    }

    /// Publishes a batch to the consumer (one lock, one wakeup).
    fn publish(&self, batch: &mut Vec<Packet>) {
        if batch.is_empty() {
            return;
        }
        {
            let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            inner.ready.extend(batch.drain(..));
        }
        self.packets.notify_one();
    }

    /// Moves ready packets into the stack's front queue up to `max` in total.
    fn take_into(&self, out: &mut VecDeque<Packet>, max: usize) {
        let count = {
            let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            let count = max.saturating_sub(out.len()).min(inner.ready.len());
            out.extend(inner.ready.drain(..count));
            count
        };
        if count > 0 {
            self.space.notify_one();
        }
    }

    /// Moves ready packets into the writer's batch up to `max` in total.
    fn take_into_vec(&self, out: &mut Vec<Packet>, max: usize) {
        let count = {
            let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            let count = max.saturating_sub(out.len()).min(inner.ready.len());
            out.extend(inner.ready.drain(..count));
            count
        };
        if count > 0 {
            self.space.notify_one();
        }
    }

    /// Recycles the buffers of written packets (one lock, one wakeup).
    fn recycle(&self, packets: &mut Vec<Packet>) {
        if packets.is_empty() {
            return;
        }
        let now = self.clock_ms.load(Ordering::Relaxed);
        {
            let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            inner
                .free
                .extend(packets.drain(..).map(|packet| packet.buf));
            inner.idle_since_ms.get_or_insert(now);
        }
        self.space.notify_one();
    }

    /// Returns consumed RX buffers to the free list (one lock, one wakeup).
    fn recycle_buffers(&self, buffers: &mut Vec<BytesMut>) {
        if buffers.is_empty() {
            return;
        }
        let now = self.clock_ms.load(Ordering::Relaxed);
        {
            let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            inner.free.append(buffers);
            inner.idle_since_ms.get_or_insert(now);
        }
        self.space.notify_one();
    }

    /// Stack-clock deadline at which the free list is dropped, if it holds
    /// anything and is idle.
    fn idle_deadline_ms(&self) -> Option<u64> {
        let inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if inner.free.is_empty() {
            return None;
        }
        inner
            .idle_since_ms
            .map(|since| since.saturating_add(RING_IDLE_TRIM.as_millis() as u64))
    }

    /// Whether the free list sat unused for [`RING_IDLE_TRIM`]: its buffers
    /// may be handed back to the allocator instead of pinning the burst's
    /// peak for the life of the stack.
    fn is_idle(&self, now_ms: u64) -> bool {
        let inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        !inner.free.is_empty()
            && inner.idle_since_ms.is_some_and(|since| {
                now_ms.saturating_sub(since) >= RING_IDLE_TRIM.as_millis() as u64
            })
    }

    /// Drops the free list (the caller checked [`Self::is_idle`] and released
    /// its caches into the ring first).
    fn release_free(&self) {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let dropped = inner.free.len();
        inner.free.clear();
        inner.allocated -= dropped;
        inner.idle_since_ms = None;
        if dropped > 0 {
            Self::report_locked(&mut inner, self.slot_size);
        }
    }

    /// Resolves once a batch is published (the permit is stored if it already
    /// happened, so a publish between a check and this await is not lost).
    async fn wait_packets(&self) {
        self.packets.notified().await;
    }

    /// Resolves once buffers are back on the free list.
    async fn wait_space(&self) {
        self.space.notified().await;
    }

    #[cfg(test)]
    fn slot_size(&self) -> usize {
        self.slot_size
    }

    #[cfg(test)]
    fn allocated(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .allocated
    }

    #[cfg(test)]
    fn free_len(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .free
            .len()
    }

    #[cfg(test)]
    fn ready_len(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .ready
            .len()
    }
}

/// One recycled socket together with the buffer size it was created with.
struct PooledSocket {
    size: usize,
    socket: tcp::Socket<'static>,
    /// The socket's two buffers in the process memory ledger.
    _memory: crate::memory::MemoryPermit,
}

/// Recycles whole TCP sockets (and with them their two socket buffers).
///
/// A socket that left the [`SocketSet`] is reset by `listen()` on reuse, so
/// only the allocations are kept. The pool is bounded in bytes and drains
/// after an idle period: reuse wins during a burst, idle memory wins after it.
struct SocketPool {
    free: Vec<PooledSocket>,
    /// Bytes held by `free` (two buffers per socket).
    free_bytes: usize,
    max_bytes: usize,
    /// Stack clock (milliseconds) of the last return to the pool; the pool is
    /// dropped once it sat unused for [`TCP_SOCKET_POOL_IDLE`]. The stack
    /// passes its per-round clock in, so a return costs no clock read.
    idle_since_ms: Option<u64>,
}

impl SocketPool {
    fn new(max_bytes: usize) -> Self {
        Self {
            free: Vec::new(),
            free_bytes: 0,
            max_bytes,
            idle_since_ms: None,
        }
    }

    /// One socket with `size`-byte buffers, reused when a socket of exactly
    /// that size is pooled.
    ///
    /// Sockets of another size are dropped: smoltcp buffers cannot be resized,
    /// and mixing sizes would silently defeat the adaptation.
    fn acquire(&mut self, size: usize) -> tcp::Socket<'static> {
        self.idle_since_ms = None;
        while let Some(entry) = self.free.pop() {
            self.free_bytes -= entry.size * 2;
            if entry.size == size {
                return entry.socket;
            }
        }
        tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; size]),
            tcp::SocketBuffer::new(vec![0u8; size]),
        )
    }

    /// Takes a closed socket back; drops it when the pool is full.
    ///
    /// `now_ms` is the stack clock, read once per loop round, never here.
    fn release(&mut self, mut socket: tcp::Socket<'static>, now_ms: u64) {
        socket.abort();
        let size = socket.recv_capacity();
        let bytes = self.free_bytes.saturating_add(size * 2);
        if bytes > self.max_bytes {
            return;
        }
        self.free.push(PooledSocket {
            size,
            socket,
            _memory: crate::memory::ledger().charge("tcp-socket-pool", size * 2),
        });
        self.free_bytes = bytes;
        self.idle_since_ms.get_or_insert(now_ms);
    }

    /// Stack-clock deadline at which the pool drains, if it holds anything.
    fn idle_deadline_ms(&self) -> Option<u64> {
        self.idle_since_ms
            .map(|since| since.saturating_add(TCP_SOCKET_POOL_IDLE.as_millis() as u64))
    }

    /// Drops every pooled socket once it sat unused for [`TCP_SOCKET_POOL_IDLE`].
    fn trim_if_idle(&mut self, now_ms: u64) {
        if self.idle_since_ms.is_some_and(|since| {
            std::time::Duration::from_millis(now_ms.saturating_sub(since)) >= TCP_SOCKET_POOL_IDLE
        }) {
            self.free.clear();
            self.free_bytes = 0;
            self.idle_since_ms = None;
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.free.len()
    }
}

/// smoltcp device backed by the two packet rings.
///
/// `front` holds received packets for the next `poll`; outgoing packets
/// accumulate in `out` and leave as one batch per poll (or as soon as the
/// batch is full). `tx_free` and `rx_retired` are the local caches that make
/// the ring handovers batched: outgoing buffers are taken a batch at a time,
/// consumed RX buffers go back a batch at a time.
struct StackDevice {
    front: VecDeque<Packet>,
    /// Reassembled packets that did not come from the RX ring: their buffers
    /// are ordinary allocations and must not be recycled into it.
    assembled: VecDeque<Packet>,
    /// Reused staging queue between the RX ring and `front`: `fill_front`
    /// runs every poll round and must not allocate one per round.
    incoming: VecDeque<Packet>,
    fragments: FragmentBuffer,
    rx: Arc<PacketRing>,
    tx: Arc<PacketRing>,
    out: Vec<Packet>,
    tx_free: Vec<BytesMut>,
    rx_retired: Vec<BytesMut>,
    mtu: usize,
    batch: usize,
    /// The device guarantees complete checksums on receive (a TUN, see
    /// [`device_delivers_complete_checksums`]): smoltcp skips verifying them.
    checksum_rx: bool,
}

impl StackDevice {
    fn new(
        rx: Arc<PacketRing>,
        tx: Arc<PacketRing>,
        mtu: usize,
        batch: usize,
        checksum_rx: bool,
    ) -> Self {
        Self {
            front: VecDeque::new(),
            assembled: VecDeque::new(),
            incoming: VecDeque::new(),
            fragments: FragmentBuffer::default(),
            rx,
            tx,
            out: Vec::with_capacity(batch),
            tx_free: Vec::with_capacity(batch),
            rx_retired: Vec::with_capacity(batch),
            mtu,
            batch,
            checksum_rx,
        }
    }

    /// Queues one reassembled packet for the next poll.
    fn push_assembled(&mut self, packet: Vec<u8>) {
        self.assembled.push_back(Packet {
            len: packet.len(),
            buf: BytesMut::from(&packet[..]),
        });
    }

    /// Ensures at least one outgoing buffer is cached (one ring lock per batch).
    fn refill_tx(&mut self) {
        if self.tx_free.is_empty() {
            self.tx.take_free_into(&mut self.tx_free, self.batch);
        }
    }

    /// Hands the accumulated outgoing packets to the writer (one wakeup).
    fn flush_tx(&mut self) {
        self.tx.publish(&mut self.out);
    }

    /// Returns the batched RX buffers to their ring: the cache exists to
    /// amortise a burst, not to pin memory while the stack is idle.
    fn release_rx_cache(&mut self) {
        self.rx.recycle_buffers(&mut self.rx_retired);
    }

    /// Returns the cached egress buffers to their ring (idle only).
    fn release_tx_cache(&mut self) {
        self.tx.recycle_buffers(&mut self.tx_free);
    }

    /// Ensures at least `needed` egress buffers are cached, pulling more
    /// from the ring when the cache runs short.
    ///
    /// The cache is refilled only when it is empty, so its remaining length
    /// says nothing about the ring behind it: a three-fragment datagram must
    /// not be refused just because two buffers happen to be cached. Returns
    /// false only when the ring itself cannot supply the slots - then the
    /// whole datagram is refused, never a part of it.
    fn ensure_tx_slots(&mut self, needed: usize) -> bool {
        while self.tx_free.len() < needed {
            let before = self.tx_free.len();
            self.tx
                .take_free_into(&mut self.tx_free, needed.max(self.batch));
            if self.tx_free.len() == before {
                return false;
            }
        }
        true
    }

    /// Queues one already-built IP packet on the egress path.
    ///
    /// Returns false when no ring slot is free (or the packet does not fit
    /// one), leaving the egress ring untouched for that packet.
    fn push_raw(&mut self, packet: &[u8]) -> bool {
        self.refill_tx();
        let Some(mut buffer) = self.tx_free.pop() else {
            return false;
        };
        if packet.len() > buffer.len() {
            self.tx_free.push(buffer);
            return false;
        }
        buffer[..packet.len()].copy_from_slice(packet);
        self.out.push(Packet {
            buf: buffer,
            len: packet.len(),
        });
        if self.out.len() >= self.batch {
            self.flush_tx();
        }
        true
    }

    /// Returns the RX buffers consumed by the last poll (one wakeup).
    fn flush_rx(&mut self) {
        self.rx.recycle_buffers(&mut self.rx_retired);
    }

    /// True when no outgoing packet can be built: every TX slot is in flight
    /// to the writer. smoltcp must then leave the packet in `front` (the TCP
    /// backpressure of the design) instead of spinning on `transmit`.
    fn tx_saturated(&mut self) -> bool {
        self.flush_tx();
        self.refill_tx();
        self.tx_free.is_empty()
    }
}

impl Device for StackDevice {
    type RxToken<'a> = DeviceRxToken<'a>;
    type TxToken<'a> = DeviceTxToken<'a>;

    fn receive(
        &mut self,
        _timestamp: SmolInstant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        if self.front.is_empty() && self.assembled.is_empty() {
            return None;
        }
        // Without a free TX slot smoltcp must not dequeue the packet: leaving
        // it in `front` is the TCP backpressure described in §1.3.
        self.refill_tx();
        if self.tx_free.is_empty() {
            return None;
        }
        // A reassembled packet's buffer is not a ring slot: it is dropped after
        // use instead of being recycled into the RX ring.
        let (packet, retired) = match self.assembled.pop_front() {
            Some(packet) => (packet, None),
            None => (self.front.pop_front()?, Some(&mut self.rx_retired)),
        };
        Some((
            DeviceRxToken {
                packet: Some(packet),
                retired,
            },
            DeviceTxToken {
                free: &mut self.tx_free,
                out: &mut self.out,
                ring: &self.tx,
                mtu: self.mtu,
                batch: self.batch,
            },
        ))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        if self.out.len() >= self.batch {
            self.flush_tx();
        }
        self.refill_tx();
        if self.tx_free.is_empty() {
            return None;
        }
        Some(DeviceTxToken {
            free: &mut self.tx_free,
            out: &mut self.out,
            ring: &self.tx,
            mtu: self.mtu,
            batch: self.batch,
        })
    }

    #[allow(clippy::field_reassign_with_default)] // non_exhaustive struct
    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        if self.checksum_rx {
            // Verified on receive by the device ([`Self::checksum_rx`]); still
            // computed on send, because the TUN peer is the kernel stack and
            // it verifies what we write.
            caps.checksum.tcp = Checksum::Tx;
            caps.checksum.udp = Checksum::Tx;
        }
        caps
    }
}

struct DeviceRxToken<'a> {
    /// `None` once consumed; the buffer goes back to the ring either way.
    packet: Option<Packet>,
    /// Ring slots of the RX ring; `None` for a reassembled packet, whose
    /// buffer is not a ring slot.
    retired: Option<&'a mut Vec<BytesMut>>,
}

impl RxToken for DeviceRxToken<'_> {
    fn consume<R, F>(mut self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        let packet = self.packet.take().expect("rx token is consumed once");
        let result = f(packet.as_ref());
        if let Some(retired) = self.retired.take() {
            retired.push(packet.buf);
        }
        result
    }
}

impl Drop for DeviceRxToken<'_> {
    fn drop(&mut self) {
        if let Some(packet) = self.packet.take()
            && let Some(retired) = self.retired.take()
        {
            retired.push(packet.buf);
        }
    }
}

struct DeviceTxToken<'a> {
    free: &'a mut Vec<BytesMut>,
    out: &'a mut Vec<Packet>,
    ring: &'a PacketRing,
    mtu: usize,
    batch: usize,
}

impl TxToken for DeviceTxToken<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let len = len.min(self.mtu);
        let mut buffer = self.free.pop().expect("transmit() reserved a buffer");
        let result = f(&mut buffer[..len]);
        self.out.push(Packet { buf: buffer, len });
        if self.out.len() >= self.batch {
            self.ring.publish(self.out);
        }
        result
    }
}

// ---------------------------------------------------------------------------
// Lazy bounded queues
// ---------------------------------------------------------------------------

/// Error of a non-blocking push.
#[derive(Debug)]
enum TryPush<T> {
    /// No free slot; the item is handed back.
    Full(T),
    /// The receiver is gone; the item is handed back.
    Closed(T),
}

/// Error of a non-blocking pop.
#[derive(Debug, PartialEq, Eq)]
enum TryPop {
    /// The queue is empty but senders still exist.
    Empty,
    /// The queue is empty and every sender is gone.
    Disconnected,
}

/// State shared by the endpoints of one lazy bounded queue.
struct QueueShared<T> {
    inner: Mutex<QueueInner<T>>,
}

struct QueueInner<T> {
    /// Queued items. Grows with the queue's occupancy and is trimmed back
    /// once a burst is over, so an idle queue holds no memory: the slot count
    /// is a cap, not a reservation.
    slots: VecDeque<T>,
    /// Cap on `slots.len()`.
    capacity: usize,
    /// Live senders; the queue reports "disconnected" when it reaches zero.
    senders: usize,
    /// Whether the receiver is still alive: a push to a dropped receiver
    /// fails instead of growing the queue.
    receiver: bool,
    /// Waker of a receiver parked on an empty queue.
    reader: Option<Waker>,
    /// Waker of a sender parked on a full queue.
    writer: Option<Waker>,
}

impl<T> QueueShared<T> {
    fn new(capacity: usize) -> Self {
        Self {
            inner: Mutex::new(QueueInner {
                slots: VecDeque::new(),
                capacity: capacity.max(1),
                senders: 0,
                receiver: true,
                reader: None,
                writer: None,
            }),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, QueueInner<T>> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Sending half of a lazy bounded queue.
struct QueueSender<T> {
    shared: Arc<QueueShared<T>>,
}

impl<T> fmt::Debug for QueueSender<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let inner = self.shared.lock();
        f.debug_struct("QueueSender")
            .field("queued", &inner.slots.len())
            .field("capacity", &inner.capacity)
            .finish()
    }
}

impl<T> Clone for QueueSender<T> {
    fn clone(&self) -> Self {
        self.shared.lock().senders += 1;
        Self {
            shared: Arc::clone(&self.shared),
        }
    }
}

impl<T> Drop for QueueSender<T> {
    fn drop(&mut self) {
        let reader = {
            let mut inner = self.shared.lock();
            inner.senders -= 1;
            if inner.senders == 0 {
                inner.reader.take()
            } else {
                None
            }
        };
        if let Some(waker) = reader {
            waker.wake();
        }
    }
}

impl<T> QueueSender<T> {
    /// Pushes without waiting.
    fn try_send(&self, item: T) -> Result<(), TryPush<T>> {
        let (result, reader) = {
            let mut inner = self.shared.lock();
            if !inner.receiver {
                (Err(TryPush::Closed(item)), None)
            } else if inner.slots.len() >= inner.capacity {
                (Err(TryPush::Full(item)), None)
            } else {
                inner.slots.push_back(item);
                (Ok(()), inner.reader.take())
            }
        };
        if let Some(waker) = reader {
            waker.wake();
        }
        result
    }

    /// Pushes without waiting; on a full queue registers `cx` for a free
    /// slot in the same critical section (a pop can never slip between the
    /// failed push and the registration).
    fn try_send_or_register(&self, cx: &mut Context<'_>, item: T) -> Result<(), TryPush<T>> {
        let (result, reader) = {
            let mut inner = self.shared.lock();
            if !inner.receiver {
                (Err(TryPush::Closed(item)), None)
            } else if inner.slots.len() >= inner.capacity {
                inner.writer = Some(cx.waker().clone());
                (Err(TryPush::Full(item)), None)
            } else {
                inner.slots.push_back(item);
                (Ok(()), inner.reader.take())
            }
        };
        if let Some(waker) = reader {
            waker.wake();
        }
        result
    }

    /// Pushes, waiting for a free slot.
    async fn send(&self, item: T) -> Result<(), T> {
        let mut item = Some(item);
        std::future::poll_fn(|cx| {
            let command = item.take().expect("polled after completion");
            match self.try_send_or_register(cx, command) {
                Ok(()) => Poll::Ready(Ok(())),
                Err(TryPush::Full(back)) => {
                    item = Some(back);
                    Poll::Pending
                }
                Err(TryPush::Closed(back)) => Poll::Ready(Err(back)),
            }
        })
        .await
    }

    /// Free slots right now.
    fn capacity(&self) -> usize {
        let inner = self.shared.lock();
        inner.capacity.saturating_sub(inner.slots.len())
    }

    /// Whether the receiver was dropped.
    fn is_closed(&self) -> bool {
        !self.shared.lock().receiver
    }
}

/// Receiving half of a lazy bounded queue.
struct QueueReceiver<T> {
    shared: Arc<QueueShared<T>>,
}

impl<T> Drop for QueueReceiver<T> {
    fn drop(&mut self) {
        let writer = {
            let mut inner = self.shared.lock();
            inner.receiver = false;
            inner.writer.take()
        };
        if let Some(waker) = writer {
            waker.wake();
        }
    }
}

impl<T> QueueReceiver<T> {
    /// Pops without waiting.
    fn try_recv(&self) -> Result<T, TryPop> {
        let (result, writer) = {
            let mut inner = self.shared.lock();
            let result = match inner.slots.pop_front() {
                Some(item) => {
                    // A burst's storage is not kept for the rest of the
                    // connection's life; the small steady-state capacity is
                    // kept to avoid a reallocation per chunk.
                    if inner.slots.is_empty() && inner.slots.capacity() > 8 {
                        inner.slots.shrink_to_fit();
                    }
                    Ok(item)
                }
                None if inner.senders == 0 => Err(TryPop::Disconnected),
                None => Err(TryPop::Empty),
            };
            (result, inner.writer.take())
        };
        if let Some(waker) = writer {
            waker.wake();
        }
        result
    }

    /// Pops, waiting for an item (or the end of the stream).
    fn poll_recv(&self, cx: &mut Context<'_>) -> Poll<Option<T>> {
        let (result, writer) = {
            let mut inner = self.shared.lock();
            let result = match inner.slots.pop_front() {
                Some(item) => {
                    if inner.slots.is_empty() && inner.slots.capacity() > 8 {
                        inner.slots.shrink_to_fit();
                    }
                    Poll::Ready(Some(item))
                }
                None if inner.senders == 0 => Poll::Ready(None),
                None => {
                    inner.reader = Some(cx.waker().clone());
                    Poll::Pending
                }
            };
            (result, inner.writer.take())
        };
        if let Some(waker) = writer {
            waker.wake();
        }
        result
    }
}

/// Creates a bounded queue whose slots are allocated only as items are
/// queued (see [`QueueInner::slots`]).
fn lazy_queue<T>(capacity: usize) -> (QueueSender<T>, QueueReceiver<T>) {
    let shared = Arc::new(QueueShared::new(capacity));
    shared.lock().senders = 1;
    (
        QueueSender {
            shared: Arc::clone(&shared),
        },
        QueueReceiver { shared },
    )
}

// ---------------------------------------------------------------------------
// TCP stream exposed to consumers
// ---------------------------------------------------------------------------

enum TcpCommand {
    Send(Bytes),
    Close,
    Abort,
}

/// One chunk queued from the stack to a [`TcpStream`].
///
/// The permit holds the chunk's share of `TCP_STREAM_BUDGET`. It is an RAII
/// guard: whichever path drops the chunk (consumed, kept as leftover, stream
/// closed) returns the bytes to the budget exactly once.
struct StreamChunk {
    data: Bytes,
    _permit: BudgetPermit,
}

/// Share of `TCP_STREAM_BUDGET` held by one queued chunk.
///
/// Releasing it wakes the stack: when the budget was exhausted `service_tcp`
/// stopped draining the smoltcp buffer, the TCP window closed and no further
/// packet is coming to wake the loop, so the wake-up must come from here.
struct BudgetPermit {
    _permit: OwnedSemaphorePermit,
    /// The chunk's bytes in the process-wide memory ledger.
    _memory: crate::memory::MemoryPermit,
    wake: Arc<Notify>,
    /// When the chunk was handed to the stream queue.
    queued_at: std::time::Instant,
    /// Records how long the downstream space was held.
    residence: Arc<ResidenceProbe>,
}

impl Drop for BudgetPermit {
    fn drop(&mut self) {
        self.residence.record(self.queued_at.elapsed());
        self.wake.notify_one();
    }
}

/// Result of one stack -> stream drain step.
enum Drain {
    /// The chunk was queued; keep draining.
    Continue,
    /// Nothing was queued (budget or queue exhausted); the data stays in
    /// smoltcp and is retried after the next wake-up.
    Stop,
}

/// One accepted TCP connection inside the tunnel.
///
/// Reads yield bytes the peer sent, writes are delivered to the peer. Dropping
/// the stream closes the connection gracefully (FIN); [`AsyncWrite::poll_shutdown`]
/// does the same without dropping it, and [`TcpStream::abort`] sends a RST
/// instead.
pub struct TcpStream {
    tx: QueueSender<TcpCommand>,
    rx: QueueReceiver<StreamChunk>,
    leftover: Option<StreamChunk>,
    /// Bytes handed back by [`TcpStream::unread`]; served before `leftover`.
    pushback: Bytes,
    /// Data accepted from `poll_write` but not yet queued for the stack.
    ///
    /// The command queue can be full when a write is polled; the next poll
    /// must deliver this command instead of a fresh copy of the buffer.
    pending: Option<(TcpCommand, usize)>,
    wake: Arc<Notify>,
    closed: bool,
}

/// Handle that can abort a [`TcpStream`] from another task.
///
/// The relay splits the stream for its two pump directions and keeps this
/// handle to reset the connection when a deadline expires.
#[derive(Debug, Clone)]
pub struct TcpAbortHandle {
    tx: QueueSender<TcpCommand>,
    wake: Arc<Notify>,
}

impl TcpAbortHandle {
    /// Sends the abort command; the peer inside the tunnel receives a RST.
    pub async fn abort(&self) {
        let _ = self.tx.send(TcpCommand::Abort).await;
        // The stack may be parked in its select with no packet pending; the
        // command alone would sit in the queue until unrelated traffic wakes
        // the loop.
        self.wake.notify_one();
    }
}

impl TcpStream {
    /// Aborts the connection: the peer inside the tunnel receives a TCP RST
    /// instead of the graceful FIN of a plain drop or
    /// [`AsyncWrite::poll_shutdown`].
    ///
    /// The relay uses it when a connection fails, so the app sees the error
    /// immediately instead of a half-closed stream (design §3.3 item 4).
    pub async fn abort(&mut self) {
        let _ = self.tx.send(TcpCommand::Abort).await;
        self.wake.notify_one();
        self.closed = true;
    }

    /// Handle that aborts this connection from another task.
    pub fn abort_handle(&self) -> TcpAbortHandle {
        TcpAbortHandle {
            tx: self.tx.clone(),
            wake: Arc::clone(&self.wake),
        }
    }

    /// Pushes bytes back into the read side: the next reads return `data`
    /// before anything the peer sends later.
    ///
    /// The relay sniffs the first bytes of a connection (TLS SNI, HTTP host)
    /// and must replay them to the outbound unchanged.
    pub fn unread(&mut self, data: Bytes) {
        if data.is_empty() {
            return;
        }
        let mut combined = BytesMut::with_capacity(data.len() + self.pushback.len());
        combined.extend_from_slice(&data);
        combined.extend_from_slice(&self.pushback);
        self.pushback = combined.freeze();
    }

    /// Delivers a command accepted by an earlier `poll_write`.
    fn poll_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Some((command, len)) = self.pending.take() else {
            return Poll::Ready(Ok(()));
        };
        match self.tx.try_send_or_register(cx, command) {
            Ok(()) => {
                self.wake.notify_one();
                Poll::Ready(Ok(()))
            }
            Err(TryPush::Full(command)) => {
                self.pending = Some((command, len));
                Poll::Pending
            }
            Err(TryPush::Closed(_)) => Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe))),
        }
    }

    /// Queues one command on the bounded command channel.
    ///
    /// A full queue keeps the command in `pending` and registers this task on
    /// the queue's writer waker; `service_tcp` wakes it after it drained a
    /// command, and the next poll delivers the stored command.
    fn poll_command(
        &mut self,
        cx: &mut Context<'_>,
        command: TcpCommand,
        len: usize,
    ) -> Poll<io::Result<usize>> {
        // A command accepted by an earlier poll goes first: the caller's
        // retry buffer is the same bytes by contract, but the stored command
        // is what the peer must receive exactly once.
        if self.pending.is_some() {
            return match self.poll_pending(cx) {
                Poll::Ready(Ok(())) => Poll::Ready(Ok(len)),
                Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
                Poll::Pending => Poll::Pending,
            };
        }
        match self.tx.try_send_or_register(cx, command) {
            Ok(()) => {
                self.wake.notify_one();
                Poll::Ready(Ok(len))
            }
            Err(TryPush::Full(command)) => {
                self.pending = Some((command, len));
                Poll::Pending
            }
            Err(TryPush::Closed(_)) => Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe))),
        }
    }
}

impl AsyncRead for TcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if !this.pushback.is_empty() {
            let n = this.pushback.len().min(buf.remaining());
            buf.put_slice(&this.pushback[..n]);
            let _ = this.pushback.split_to(n);
            return Poll::Ready(Ok(()));
        }
        if let Some(chunk) = this.leftover.take() {
            let n = chunk.data.len().min(buf.remaining());
            buf.put_slice(&chunk.data[..n]);
            if n < chunk.data.len() {
                this.leftover = Some(StreamChunk {
                    data: chunk.data.slice(n..),
                    _permit: chunk._permit,
                });
            }
            return Poll::Ready(Ok(()));
        }
        match this.rx.poll_recv(cx) {
            Poll::Ready(Some(chunk)) => {
                let n = chunk.data.len().min(buf.remaining());
                buf.put_slice(&chunk.data[..n]);
                if n < chunk.data.len() {
                    this.leftover = Some(StreamChunk {
                        data: chunk.data.slice(n..),
                        _permit: chunk._permit,
                    });
                    // Taking the chunk out of the queue freed its slot even
                    // though the leftover still holds the permit: the stack
                    // can refill from smoltcp (when the budget allows) and
                    // the writer may retry its command. Without this wake
                    // both wait for an unrelated packet or timer.
                    this.wake.notify_one();
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(None) => Poll::Ready(Ok(())),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for TcpStream {
    /// Nothing is buffered when this returns `Pending`: the caller retries
    /// with the same buffer (the `AsyncWrite` contract) and it is sent once.
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        this.poll_command(cx, TcpCommand::Send(Bytes::copy_from_slice(buf)), buf.len())
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.closed {
            return Poll::Ready(Ok(()));
        }
        // A command accepted by an earlier poll_write must reach the stack
        // before the FIN, otherwise the peer would see a truncated stream.
        match this.poll_pending(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            Poll::Pending => return Poll::Pending,
        }
        // Commands accepted by earlier poll_writes are already in the
        // channel, ahead of the FIN in FIFO order.
        match this.poll_command(cx, TcpCommand::Close, 0) {
            Poll::Ready(Ok(_)) => {
                this.closed = true;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl Drop for TcpStream {
    fn drop(&mut self) {
        self.wake.notify_one();
    }
}

// ---------------------------------------------------------------------------
// The stack loop
// ---------------------------------------------------------------------------

struct UdpCommand {
    meta: UdpMeta,
    payload: Bytes,
}

struct TcpConn {
    handle: SocketHandle,
    cmd_rx: QueueReceiver<TcpCommand>,
    to_stream: Option<QueueSender<StreamChunk>>,
    pending: VecDeque<Bytes>,
    close_requested: bool,
    abort: bool,
    /// The socket was aborted and its RST still has to be dispatched before
    /// it can be removed from the set.
    aborted: bool,
    /// When the connection was accepted: its lifetime at removal is the
    /// evidence the window estimator uses to tell short connections from
    /// long ones.
    opened: std::time::Instant,
    /// Bytes moved through the socket in both directions so far.
    moved: u64,
    /// `moved` passed [`CONN_SHORT_BYTES`]: this connection is not short, and
    /// new sockets should not be capped while it is alive.
    long: bool,
}

/// Slab of live TCP connections.
///
/// Ids are positions in a dense `Vec`: insertion pushes, removal moves the
/// last connection into the freed position (`swap_remove`). Iteration, length
/// and memory are O(active), never O(high-water): a burst of 1024 short
/// connections followed by one long-lived stream costs one entry, not 1024
/// empty slots scanned on every poll round. Ids are only valid until the next
/// removal; a batch of removals must run from the highest id down so
/// `swap_remove` never shifts an id still queued.
struct ConnSlab {
    slots: Vec<TcpConn>,
}

impl ConnSlab {
    fn new() -> Self {
        Self { slots: Vec::new() }
    }

    fn insert(&mut self, conn: TcpConn) -> usize {
        self.slots.push(conn);
        self.slots.len() - 1
    }

    fn remove(&mut self, id: usize) -> Option<TcpConn> {
        if id >= self.slots.len() {
            return None;
        }
        let conn = self.slots.swap_remove(id);
        if self.slots.is_empty() {
            // Nothing to keep: give the storage back (RSS after a burst).
            self.slots.shrink_to_fit();
        }
        Some(conn)
    }

    fn len(&self) -> usize {
        self.slots.len()
    }

    fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    fn iter_mut(&mut self) -> impl Iterator<Item = (usize, &mut TcpConn)> {
        self.slots.iter_mut().enumerate()
    }
}

/// Time from a stream handoff until its downstream space is free again.
///
/// The stream budget is the memory the relay/outbound side may hold; a chunk
/// holds its permit until the consumer has read it (or dropped it), so the
/// permit's lifetime is exactly "time until space frees downstream". It is
/// recorded by [`BudgetPermit::drop`] and read by [`WindowEstimator`], which
/// runs on the stack loop - different tasks, hence atomics.
#[derive(Debug, Default)]
struct ResidenceProbe {
    /// Longest completed residence since the last [`Self::take`], in ns.
    max_ns: AtomicU64,
    /// Completed residences since the last [`Self::take`].
    samples: AtomicU64,
}

impl ResidenceProbe {
    /// Records one completed residence.
    fn record(&self, waited: std::time::Duration) {
        let ns = u64::try_from(waited.as_nanos()).unwrap_or(u64::MAX);
        self.max_ns.fetch_max(ns, Ordering::Relaxed);
        self.samples.fetch_add(1, Ordering::Relaxed);
    }

    /// Longest residence since the last take; `None` if none completed.
    fn take(&self) -> Option<std::time::Duration> {
        let samples = self.samples.swap(0, Ordering::Relaxed);
        let ns = self.max_ns.swap(0, Ordering::Relaxed);
        (samples > 0).then(|| std::time::Duration::from_nanos(ns))
    }
}

/// Window estimate for new TCP sockets, per stack.
///
/// This is the app<->stack contour, not a path: the window has to cover the
/// time until the downstream (relay/outbound) frees the space a byte takes,
/// measured as the residence of stream chunks ([`ResidenceProbe`]), times the
/// rate at which bytes are handed downstream. It is deliberately not a
/// bandwidth-delay product of the tunnel path: no packet goes from the stack
/// to a server and back inside this loop, and a SYN round trip measures the
/// local stack, not the downstream drain.
///
/// A window-limited connection measures exactly its own window, so the next
/// socket converges by doubling like any window-limited probe; the rate
/// follows the peak with a slow decay so a slow connection does not drag the
/// estimate down. Only new sockets can use the result: smoltcp buffers are
/// fixed at socket creation.
#[derive(Debug)]
struct WindowEstimator {
    /// Bytes handed downstream since the last rate window.
    bytes: u64,
    /// First and last round of the window that moved bytes: the rate is
    /// bytes over the busy span, not over the whole window, so handshake and
    /// tail idle time do not dilute it.
    busy_first: Option<std::time::Instant>,
    busy_last: std::time::Instant,
    /// Peak-following drain rate, bytes per second.
    rate: u64,
    rate_at: std::time::Instant,
    /// Decaying maximum of the measured downstream residence.
    residence: std::time::Duration,
    /// Shared with the stream chunks this estimator is measuring.
    probe: Arc<ResidenceProbe>,
    /// Buffer size per direction handed to sockets created now.
    target: usize,
    /// Ring of recently completed connections, newest at `conn_next`.
    conn: [ConnSample; CONN_SAMPLES],
    conn_next: usize,
    conn_len: usize,
    /// When the newest completed-connection sample was taken.
    conn_at: Option<std::time::Instant>,
    /// Window a short-lived connection can use, from the ring. `None` means
    /// the recent mix gives no reason to cap.
    conn_cap: Option<usize>,
}

/// One completed connection: how much it moved and whether it was short.
#[derive(Clone, Copy, Default, Debug)]
struct ConnSample {
    /// Bytes moved through the socket in both directions.
    bytes: u32,
    /// Lived less than [`CONN_SHORT_LIFE`] and moved less than
    /// [`CONN_SHORT_BYTES`].
    short: bool,
}

impl WindowEstimator {
    fn new(now: std::time::Instant, initial: usize, probe: Arc<ResidenceProbe>) -> Self {
        Self {
            bytes: 0,
            busy_first: None,
            busy_last: now,
            rate: 0,
            rate_at: now,
            residence: std::time::Duration::ZERO,
            probe,
            // No measurement yet: the model is `2 * rate * residence`, which
            // is zero before the first window, so the socket starts at the
            // measured floor. Starting at `initial` (the configured maximum)
            // spent the whole growth budget on sockets that never moved a
            // byte (1000 idle-but-open connections held 141.7 MiB of TCP
            // buffers, T424). `tick` grows the target only on evidence.
            target: TCP_SOCKET_BUF_MIN.min(initial),
            conn: [ConnSample::default(); CONN_SAMPLES],
            conn_next: 0,
            conn_len: 0,
            conn_at: None,
            conn_cap: None,
        }
    }

    fn target(&self) -> usize {
        self.target
    }

    /// Records one completed connection and re-evaluates the short cap.
    ///
    /// The volume is what a connection actually moved, so a window larger
    /// than it could never be filled by a connection like this one; the
    /// lifetime separates a genuinely short connection from a long one that
    /// merely started slowly. A few long connections among many short ones
    /// do not flip the median.
    fn observe_closed(&mut self, now: std::time::Instant, life: std::time::Duration, bytes: u64) {
        self.conn_at = Some(now);
        self.conn[self.conn_next] = ConnSample {
            bytes: bytes.min(u64::from(u32::MAX)) as u32,
            short: life < CONN_SHORT_LIFE && bytes < CONN_SHORT_BYTES,
        };
        self.conn_next = (self.conn_next + 1) % CONN_SAMPLES;
        self.conn_len = (self.conn_len + 1).min(CONN_SAMPLES);
        self.conn_cap = self.short_cap();
    }

    /// Median-based cap of the ring: `Some` when at least half of the samples
    /// are short connections and there are enough of them to be evidence.
    fn short_cap(&self) -> Option<usize> {
        if self.conn_len < CONN_SAMPLES / 4 {
            return None;
        }
        let shorts = self.conn[..self.conn_len]
            .iter()
            .filter(|sample| sample.short)
            .count();
        if shorts * 2 < self.conn_len {
            return None;
        }
        let mut volumes = [0u32; CONN_SAMPLES];
        for (slot, sample) in volumes.iter_mut().zip(&self.conn[..self.conn_len]) {
            *slot = sample.bytes;
        }
        let used = &mut volumes[..self.conn_len];
        used.sort_unstable();
        let median = used[used.len() / 2] as usize;
        // Two medians: the same burst-and-scheduling factor the target uses.
        // Never below the measured floor, and rounded down so pooled buffers
        // keep an exact size match.
        let cap = median.saturating_mul(2).max(TCP_SOCKET_BUF_MIN);
        Some(prev_power_of_two(cap))
    }

    /// Largest window a socket opened now can use, given the recent mix and
    /// the live connections.
    ///
    /// A live connection that already moved more than a short one ever does
    /// lifts the cap: the short history may simply be older than the bulk
    /// transfer that is running now, and a small window would strangle it.
    fn connection_cap(&self, now: std::time::Instant, long_live: usize) -> usize {
        if long_live > 0 {
            return usize::MAX;
        }
        match self.conn_at {
            Some(at) if now.saturating_duration_since(at) <= CONN_SAMPLE_FRESH => {
                self.conn_cap.unwrap_or(usize::MAX)
            }
            _ => usize::MAX,
        }
    }

    /// Feeds the bytes drained by the busiest connection of a poll round.
    ///
    /// Per connection, not the aggregate: every socket gets its own buffer, so
    /// the estimate is the window of one connection and parallel connections
    /// do not shrink each other's share.
    fn observe_bytes(&mut self, now: std::time::Instant, bytes: usize) {
        if bytes == 0 {
            return;
        }
        self.bytes = self.bytes.saturating_add(bytes as u64);
        self.busy_first.get_or_insert(now);
        self.busy_last = now;
    }

    /// Recomputes the target once per rate window.
    ///
    /// `live` is the number of TCP sockets in the set: they share the memory
    /// budget, so the ceiling is `growth_budget / (2 * live)`.
    fn tick(&mut self, now: std::time::Instant, config: Option<BufferAutotune>, live: usize) {
        let elapsed = now.saturating_duration_since(self.rate_at);
        if elapsed < PATH_RATE_WINDOW {
            return;
        }
        let moved = std::mem::take(&mut self.bytes);
        let span = match self.busy_first.take() {
            Some(first) => self.busy_last.saturating_duration_since(first),
            None => std::time::Duration::ZERO,
        };
        self.rate_at = now;
        // The residence is a decaying maximum: a chunk that waited once must
        // not pin the window forever, and halving per window forgets a stall
        // in a few seconds.
        self.residence /= 2;
        if let Some(sample) = self.probe.take() {
            self.residence = self.residence.max(sample);
        }
        // Peak-following with a slow decay: a window-limited connection must
        // not pull the rate (and with it the window) down to its own window.
        self.rate = self.rate - self.rate / 8;
        if span >= PATH_RATE_MIN_SPAN {
            let instant = u64::try_from(u128::from(moved) * 1_000_000_000 / span.as_nanos())
                .unwrap_or(u64::MAX);
            self.rate = self.rate.max(instant);
        }
        let Some(config) = config else {
            // `socket_buf_size` ignores the estimate when autotuning is off.
            return;
        };
        if moved == 0 || self.rate == 0 {
            self.target = TCP_SOCKET_BUF_MIN.min(config.max);
            return;
        }
        if self.residence.is_zero() {
            // No completed chunk yet: there is no measurement to resize on.
            return;
        }
        // Two residences at the drain rate: one covers the downstream
        // service time, the second bursts and scheduling.
        let wanted = u128::from(self.rate)
            .saturating_mul(self.residence.as_nanos())
            .saturating_mul(2)
            / 1_000_000_000;
        let live = live.max(1) as u128;
        let memory = u128::from(config.growth_budget as u64) / (2 * live);
        // Powers of two keep the socket pool useful: buffers cannot be
        // resized, so a pool hit needs an exact size match. The ceiling is
        // rounded down, never up: exceeding the memory budget is the one
        // error the bound exists to prevent.
        let high = prev_power_of_two((u128::from(config.max as u64)).min(memory).max(1) as usize);
        let low = TCP_SOCKET_BUF_MIN.min(high);
        let capped = wanted.clamp(low as u128, high as u128) as usize;
        // Round up for convergence, but never past the ceiling.
        self.target = capped.next_power_of_two().min(high).max(low);
    }
}

struct StackLoop {
    config: StackConfig,
    device: StackDevice,
    rx: Arc<PacketRing>,
    sockets: SocketSet<'static>,
    iface: Option<Interface>,
    tcp_accept: mpsc::Sender<TcpIncoming>,
    udp_in: mpsc::Sender<(UdpMeta, Bytes)>,
    udp_cmd: mpsc::Receiver<UdpCommand>,
    shutdown: watch::Receiver<bool>,
    shutdown_tx: watch::Sender<bool>,
    wake: Arc<Notify>,
    stats: Arc<StatsInner>,
    listeners: KeyMap<u16, Vec<SocketHandle>>,
    udp_sockets: KeyMap<u16, UdpSocketEntry>,
    conns: ConnSlab,
    /// Reused TCP sockets; see [`SocketPool`].
    socket_pool: SocketPool,
    /// High-water mark of sockets held in the set, for compaction.
    socket_high: usize,
    /// Global byte budget of the stack -> stream queues.
    budget: Arc<Semaphore>,
    /// Downstream residence of stream chunks, shared with their permits.
    residence: Arc<ResidenceProbe>,
    /// Window estimate that sizes new sockets' buffers.
    window: WindowEstimator,
    /// Live connections that already moved more than a short one ever does.
    long_live: usize,
    /// Bytes of both direction buffers of every TCP socket in the set; the
    /// autotune budget is enforced against it.
    granted: usize,
    /// Identification of the next fragment we build: the low 16 bits for
    /// IPv4 (RFC 791), the whole value for IPv6 (RFC 8200 §4.5). Wrapping is
    /// fine: the receiver keys on (src, dst, id) and datagrams with the same
    /// key do not overlap within the reassembly timeout.
    next_frag_ident: u32,
    immediate_polls: u32,
    /// Milliseconds since `start`, refreshed once per loop iteration. The
    /// UDP idle timer and the socket pool use this instead of reading the
    /// clock per packet; 1 ms is finer than their smallest interval (10 ms).
    now_ms: u64,
    /// When idle sockets are reaped next, in [`Self::now_ms`] units.
    next_maintenance_ms: u64,
    start: std::time::Instant,
    /// The loop's single wait timer, reused across rounds (`wait_timer`).
    timer: Option<Pin<Box<tokio::time::Sleep>>>,
}

/// One bound UDP port with the time it was last used.
struct UdpSocketEntry {
    handle: SocketHandle,
    /// Stack clock of the last datagram, in milliseconds.
    last_used_ms: u64,
}

/// Applies the stack's TCP policy to a fresh socket.
///
/// - No Nagle and no delayed ACK: proxy traffic is interactive and every
///   extra round trip (or 10 ms ACK timer) shows up in request latency. The
///   peer's window updates also arrive one RTT earlier.
/// - Keepalive: an idle-but-open connection probes the peer instead of
///   waiting for the 600 s idle timeout; a dead tunnel peer is detected and
///   the mapping stays alive.
/// - No congestion control (smoltcp's default, kept deliberately): see the
///   comment in the body.
fn configure_tcp_socket(socket: &mut tcp::Socket<'_>) {
    socket.set_timeout(Some(SmolDuration::from_secs(TCP_IDLE_TIMEOUT_SECS)));
    socket.set_nagle_enabled(false);
    socket.set_ack_delay(None);
    socket.set_keep_alive(Some(SmolDuration::from_secs(TCP_KEEP_ALIVE_SECS)));
    // Congestion control stays off: the window is sized for the local
    // downstream contour and bounded by the buffer budget, while smoltcp's
    // Reno starts at two MSS and its slow start costs several round trips on
    // every short proxy connection (measured: 9 vs 34 Mbit/s over a 10 ms path).
    socket.set_congestion_control(tcp::CongestionControl::None);
}

/// Listening sockets one port may keep.
///
/// The configured backlog is the idle pool: listeners not backed by a queued
/// SYN are trimmed at the end of the round. A SYN that is already queued,
/// however, needs its listener before smoltcp polls the interface - a missing
/// one is answered with RST. One RX batch is the most that can arrive between
/// two `ensure_sockets` calls, so the effective cap is never below the queued
/// count. (The desktop divides the backlog over TUN shards; the batch is not
/// divided, so without this a 4-shard stack would reset most of a 64-SYN
/// burst.)
fn listener_cap(configured: usize, queued: usize) -> usize {
    configured.max(queued)
}

/// Largest power of two that is `<= value` (0 for 0).
///
/// Buffer sizes are powers of two so that the socket pool can recycle an
/// exact size; a ceiling that is not one has to be rounded down, never up.
fn prev_power_of_two(value: usize) -> usize {
    if value == 0 {
        return 0;
    }
    1 << (usize::BITS - 1 - value.leading_zeros())
}

/// Cuts a window target down to what the memory budget still allows.
///
/// The growth budget covers the autotuned part of both direction buffers of
/// every TCP socket in the set. A socket that does not fit is halved until it
/// does - buffers cannot be resized, so only exact sizes recycle through the
/// socket pool, and halving keeps the pool useful where a partial size would
/// not. The floor is never denied: the budget bounds growth, and a connection
/// without a window would not work at all, so the total is bounded by
/// `growth_budget + 2 * floor * sockets`.
fn budgeted_buffer(target: usize, granted: usize, growth_budget: usize, floor: usize) -> usize {
    let floor = floor.min(target);
    let mut size = target;
    while size > floor && granted.saturating_add(2 * size) > growth_budget {
        size /= 2;
    }
    if granted.saturating_add(2 * size) > growth_budget {
        floor
    } else {
        size
    }
}

impl StackLoop {
    async fn run(mut self) -> Result<(), StackError> {
        self.init()?;
        loop {
            StatsInner::inc(&self.stats.poll_rounds, 1);
            // One clock read per round: smoltcp timers, the UDP idle timer and
            // the socket pool all share it instead of each reading the clock.
            let now = self.tick();
            self.socket_pool.trim_if_idle(self.now_ms);
            self.rx.set_clock(self.now_ms);
            self.device.tx.set_clock(self.now_ms);
            // Idle rings hand their buffers back: the device's batched
            // caches first, then the ring's free list.
            if self.rx.is_idle(self.now_ms) {
                self.device.release_rx_cache();
                self.rx.release_free();
            }
            if self.device.tx.is_idle(self.now_ms) {
                self.device.release_tx_cache();
                self.device.tx.release_free();
            }
            self.maintain();
            self.fill_front();
            self.ensure_sockets();
            self.poll_interface(now);
            self.accept_tcp();
            self.service_tcp();
            self.service_udp();
            self.service_udp_commands();

            // smoltcp still has packets to consume from the device.
            if !self.device.front.is_empty() || !self.device.assembled.is_empty() {
                if self.device.tx_saturated() {
                    // Cannot transmit: wait for the writer to return slots.
                    // Sleeping on a zero delay would spin at 100% CPU.
                    let mut udp_command = None;
                    tokio::select! {
                        biased;
                        _ = self.shutdown.changed() => break,
                        _ = self.device.tx.wait_space() => {}
                        command = self.udp_cmd.recv() => udp_command = Some(command),
                    }
                    match udp_command {
                        Some(Some(command)) => {
                            self.tick();
                            self.send_udp(command)
                        }
                        Some(None) => break,
                        None => {}
                    }
                } else {
                    tokio::task::yield_now().await;
                }
                continue;
            }

            // The delay is only needed when the loop is about to wait; in
            // the busy path above it would scan every smoltcp socket for
            // nothing.
            let delay = self.poll_delay(now);

            // `poll_at` may ask for an immediate poll. Never feed that into
            // `sleep(0)`: with no TX slot that is a busy loop (design
            // §7.4 forbids a 1000 Hz idle poll). Wait for real progress.
            if matches!(delay, Some(delay) if delay.is_zero()) {
                self.immediate_polls = self.immediate_polls.saturating_add(1);
                if self.device.tx_saturated() {
                    let mut udp_command = None;
                    tokio::select! {
                        biased;
                        _ = self.shutdown.changed() => break,
                        _ = self.device.tx.wait_space() => {}
                        command = self.udp_cmd.recv() => udp_command = Some(command),
                    }
                    match udp_command {
                        Some(Some(command)) => {
                            self.tick();
                            self.send_udp(command)
                        }
                        Some(None) => break,
                        None => {}
                    }
                } else if self.immediate_polls <= MAX_IMMEDIATE_POLLS {
                    tokio::task::yield_now().await;
                } else {
                    self.immediate_polls = 0;
                    tokio::select! {
                        biased;
                        _ = self.shutdown.changed() => break,
                        _ = self.rx.wait_packets() => {}
                        _ = self.wake.notified() => {}
                        _ = tokio::time::sleep(IDLE_BACKOFF) => {}
                    }
                }
                continue;
            }
            self.immediate_polls = 0;

            let mut shutdown = false;
            let mut udp_command = None;
            // One planned wakeup for every timer the loop owns (T226):
            // smoltcp's poll timer is exact; the socket-pool drain and
            // the idle-UDP reap are coalescible and ride along on a
            // wakeup that is happening anyway when one falls inside
            // their slack window. In idle this is what keeps a bound
            // UDP socket from causing a wakeup every second: the reap
            // deadline is its idle expiry, not a periodic tick.
            let wait = crate::timers::plan_wakeup_ms(
                self.now_ms,
                delay.map(|d| self.now_ms.saturating_add(d.as_millis() as u64)),
                &[
                    (
                        self.socket_pool.idle_deadline_ms().unwrap_or(u64::MAX),
                        SOCKET_POOL_SLACK.as_millis() as u64,
                    ),
                    (
                        self.rx.idle_deadline_ms().unwrap_or(u64::MAX),
                        SOCKET_POOL_SLACK.as_millis() as u64,
                    ),
                    (
                        self.device.tx.idle_deadline_ms().unwrap_or(u64::MAX),
                        SOCKET_POOL_SLACK.as_millis() as u64,
                    ),
                    (
                        self.maintenance_deadline_ms(),
                        MAINTENANCE_SLACK.as_millis() as u64,
                    ),
                ],
            );
            // Reuse one timer across rounds: a fresh `sleep` per round
            // registers and deregisters an entry in the time driver (a heap
            // insert/remove under its lock) on every wait, while the loop
            // waits on one deadline at a time. `reset` re-arms a completed
            // timer and keeps the registration.
            if let Some(delay) = wait {
                let deadline = tokio::time::Instant::now() + delay;
                match self.timer.as_mut() {
                    Some(timer) => timer.as_mut().reset(deadline),
                    None => self.timer = Some(Box::pin(tokio::time::sleep_until(deadline))),
                }
            }
            let timer = wait.and(self.timer.as_mut());
            tokio::select! {
                biased;
                _ = self.shutdown.changed() => shutdown = true,
                _ = self.rx.wait_packets() => {}
                command = self.udp_cmd.recv() => udp_command = Some(command),
                _ = self.wake.notified() => {}
                _ = async {
                    match timer {
                        Some(timer) => timer.as_mut().await,
                        None => std::future::pending().await,
                    }
                } => {}
            }
            if shutdown {
                break;
            }
            match udp_command {
                Some(Some(command)) => {
                    self.tick();
                    self.send_udp(command)
                }
                Some(None) => break,
                None => {}
            }
        }
        let _ = self.shutdown_tx.send(true);
        Ok(())
    }

    fn init(&mut self) -> Result<(), StackError> {
        let now = self.tick();
        let mut config = IfaceConfig::new(HardwareAddress::Ip);
        config.random_seed = random_seed();
        let mut iface = Interface::new(config, &mut self.device, now);
        iface.set_any_ip(true);
        let mut addr_added = false;
        iface.update_ip_addrs(|addrs| {
            addr_added = addrs.push(self.config.ipv4.to_smoltcp()).is_ok()
                && addrs.push(self.config.ipv6.to_smoltcp()).is_ok();
        });
        if !addr_added {
            return Err(StackError::Config("no room for the interface address"));
        }
        iface
            .routes_mut()
            .add_default_ipv4_route(self.config.gateway)
            .map_err(|_| StackError::Config("no room for the default route"))?;
        iface
            .routes_mut()
            .add_default_ipv6_route(self.config.gateway_v6)
            .map_err(|_| StackError::Config("no room for the default IPv6 route"))?;
        self.iface = Some(iface);
        Ok(())
    }

    /// Reads the clock once and caches it for every millisecond user.
    ///
    /// The stack loop calls this once per round; `poll_interface`,
    /// `poll_delay`, the UDP idle timer and the socket pool all use the
    /// returned value. Millisecond resolution is enough for the TCP timers
    /// (seconds) and for the idle timers (>= 10 ms), and one `clock_gettime`
    /// per round is noise next to the batch it processes.
    fn tick(&mut self) -> SmolInstant {
        let micros = self.start.elapsed().as_micros();
        let micros = i64::try_from(micros).unwrap_or(i64::MAX);
        self.now_ms = u64::try_from(micros / 1000).unwrap_or(u64::MAX);
        SmolInstant::from_micros(micros)
    }

    fn poll_delay(&mut self, now: SmolInstant) -> Option<std::time::Duration> {
        let iface = self.iface.as_mut()?;
        iface
            .poll_delay(now, &self.sockets)
            .map(|delay| std::time::Duration::from_micros(delay.total_micros()))
    }

    fn poll_interface(&mut self, now: SmolInstant) {
        if let Some(iface) = self.iface.as_mut() {
            let _ = iface.poll(now, &mut self.device, &mut self.sockets);
        }
        // Hand the batch over after the poll: one wakeup for the writer and
        // one lock for the consumed RX buffers, not one per packet. Packets
        // smoltcp produced late in the poll are picked up by the next poll,
        // so a partial batch must not wait in `out`.
        self.device.flush_tx();
        self.device.flush_rx();
    }

    fn fill_front(&mut self) {
        if self.device.front.len() + self.device.assembled.len() >= self.config.batch.max(1) {
            return;
        }
        // One ring lock for the whole batch, into a queue reused across
        // rounds (this runs every poll round; a fresh `VecDeque` would be one
        // heap allocation per round).
        let mut raw = std::mem::take(&mut self.device.incoming);
        self.rx.take_into(&mut raw, self.config.batch.max(1));
        if raw.is_empty() {
            self.device.incoming = raw;
            return;
        }
        // Fragments are held until their datagram is complete: the stack must
        // see whole packets, both for smoltcp and for the port classification
        // in `ensure_sockets` (T251). Reassembled packets do not come from the
        // ring, so their buffers are not recycled into it.
        let now = std::time::Instant::now();
        let mut retired = Vec::new();
        for packet in raw.drain(..) {
            match self.device.fragments.push(packet.as_ref(), now) {
                Assembled::Pass => self.device.front.push_back(packet),
                Assembled::Buffered | Assembled::Dropped => retired.push(packet.buf),
                Assembled::Complete(datagram) => {
                    retired.push(packet.buf);
                    self.device.push_assembled(datagram);
                }
            }
        }
        self.rx.recycle_buffers(&mut retired);
        self.device.incoming = raw;
    }

    /// Creates TCP listeners for ports seen in queued packets.
    ///
    /// Every queued SYN needs a free listening socket before smoltcp polls the
    /// interface: a SYN without one is answered with a RST. The count per port
    /// is therefore taken from the batch, not from a fixed pool size.
    fn ensure_sockets(&mut self) {
        // At most a couple of ports per batch and `Vec` beats a SipHash map
        // for a handful of 16-bit keys. The packet queues are scanned first:
        // binding sockets mutates `self`, so the scan cannot hold a borrow.
        let mut udp_ports: Vec<u16> = Vec::new();
        for packet in self.device.front.iter().chain(self.device.assembled.iter()) {
            if let Some(info) = l4_info(packet)
                && info.protocol == IPPROTO_UDP
                && !udp_ports.contains(&info.dst_port)
            {
                udp_ports.push(info.dst_port);
            }
        }
        for port in udp_ports {
            self.ensure_udp_socket(port);
        }
        for (port, queued) in queued_syn_counts(&self.device.front, &self.device.assembled) {
            let free = self.free_listener_count(port);
            for _ in free..queued {
                if !self.ensure_tcp_listener(port, queued) {
                    break;
                }
            }
        }
    }

    fn tcp_socket_count(&self) -> usize {
        let listeners: usize = self.listeners.values().map(Vec::len).sum();
        listeners.saturating_add(self.conns.len())
    }

    /// Listening sockets of `port` that have not accepted a connection yet.
    fn free_listener_count(&self, port: u16) -> usize {
        self.listeners.get(&port).map_or(0, |handles| {
            handles
                .iter()
                .filter(|&&handle| {
                    self.sockets.get::<tcp::Socket>(handle).state() == tcp::State::Listen
                })
                .count()
        })
    }

    /// Buffer size per direction for a socket opened right now.
    ///
    /// The downstream window estimate (when enabled) sizes for the measured
    /// drain and residence; with adaptive buffers enabled and many connections
    /// already live, new sockets are capped at the smaller size: connection
    /// capacity grows at the cost of per-connection throughput. Existing
    /// sockets keep their buffers (smoltcp buffers cannot be resized).
    fn socket_buf_size(&self) -> usize {
        let mut size = match self.config.tcp_buffer_autotune {
            Some(autotune) => {
                // A connection that will only move what recent ones moved
                // cannot use a window larger than that, however fast the
                // path is: cap by the completed-connection evidence.
                let target = self.window.target().min(
                    self.window
                        .connection_cap(std::time::Instant::now(), self.long_live),
                );
                budgeted_buffer(
                    target,
                    self.granted,
                    autotune.growth_budget,
                    TCP_SOCKET_BUF_MIN.min(autotune.max),
                )
            }
            None => self.config.tcp_socket_buf,
        };
        if let Some(adaptive) = self.config.adaptive_buffers
            && self.conns.len() > adaptive.above_conns
        {
            size = size.min(adaptive.socket_buf);
        }
        size
    }

    /// Adds one listening socket for `port`; `false` when a limit was hit.
    ///
    /// `queued` is the number of SYNs for `port` waiting in front of the
    /// interface: the configured backlog bounds the idle pool, not a burst
    /// that arrived in one RX batch (see [`listener_cap`]).
    fn ensure_tcp_listener(&mut self, port: u16, queued: usize) -> bool {
        if port == 0 {
            return false;
        }
        if self.listeners.get(&port).map_or(0, Vec::len)
            >= listener_cap(self.config.tcp_listen_backlog, queued)
        {
            StatsInner::inc(&self.stats.tcp_syn_dropped, 1);
            return false;
        }
        if self.tcp_socket_count() >= self.config.max_tcp_sockets {
            StatsInner::inc(&self.stats.tcp_dropped, 1);
            return false;
        }
        let size = self.socket_buf_size();
        let mut socket = self.socket_pool.acquire(size);
        configure_tcp_socket(&mut socket);
        if socket
            .listen(IpListenEndpoint { addr: None, port })
            .is_err()
        {
            StatsInner::inc(&self.stats.tcp_dropped, 1);
            return false;
        }
        let handle = self.sockets.add(socket);
        self.granted = self.granted.saturating_add(2 * size);
        self.listeners.entry(port).or_default().push(handle);
        self.socket_high = self.socket_high.max(self.socket_count());
        StatsInner::inc(&self.stats.tcp_listeners, 1);
        true
    }

    /// Sockets currently held by the set (listeners, connections, UDP).
    fn socket_count(&self) -> usize {
        self.tcp_socket_count() + self.udp_sockets.len()
    }

    /// Rebuilds the socket set once a burst left a large empty storage behind.
    ///
    /// `SocketSet` is a `Vec` of slots that never shrinks: 512 closed
    /// connections left one 0.75 MiB allocation alive. Re-adding the few
    /// surviving sockets into a fresh set releases it. Handles only live in
    /// `listeners`, `udp_sockets` and `conns`, and `conns` is empty here.
    fn compact_sockets(&mut self) {
        if self.socket_high <= SOCKET_COMPACT_ABOVE
            || !self.conns.is_empty()
            || self.socket_count() > SOCKET_COMPACT_KEEP
        {
            return;
        }
        let mut fresh = SocketSet::new(Vec::new());
        for handles in self.listeners.values_mut() {
            for handle in handles.iter_mut() {
                *handle = fresh.add(self.sockets.remove(*handle));
            }
        }
        for entry in self.udp_sockets.values_mut() {
            entry.handle = fresh.add(self.sockets.remove(entry.handle));
        }
        self.sockets = fresh;
        self.socket_high = self.socket_count();
    }

    /// Removes one listening socket from the pool of `port`, keeping the
    /// socket itself (it was promoted into a connection).
    fn detach_listener(&mut self, port: u16, handle: SocketHandle) {
        let mut detached = false;
        let empty = match self.listeners.get_mut(&port) {
            Some(handles) => {
                let before = handles.len();
                handles.retain(|&candidate| candidate != handle);
                detached = handles.len() != before;
                handles.is_empty()
            }
            None => false,
        };
        if detached {
            StatsInner::dec(&self.stats.tcp_listeners, 1);
        }
        if empty {
            self.listeners.remove(&port);
        }
    }

    /// Removes one listening socket from the pool of `port` and from the
    /// socket set.
    fn remove_listener(&mut self, port: u16, handle: SocketHandle) {
        self.detach_listener(port, handle);
        self.release_socket(handle);
    }

    /// Removes a socket from the set; TCP sockets go back to the pool.
    fn release_socket(&mut self, handle: SocketHandle) {
        if let SmolSocket::Tcp(socket) = self.sockets.remove(handle) {
            self.granted = self.granted.saturating_sub(2 * socket.recv_capacity());
            self.socket_pool.release(socket, self.now_ms);
        }
    }

    fn ensure_udp_socket(&mut self, port: u16) {
        if self.udp_sockets.contains_key(&port) || port == 0 {
            return;
        }
        if self.udp_sockets.len() >= MAX_UDP_SOCKETS {
            StatsInner::inc(&self.stats.udp_dropped, 1);
            return;
        }
        let queue = self
            .device
            .mtu
            .saturating_mul(UDP_RX_PACKETS)
            .max(UDP_QUEUE_BYTES);
        let mut socket = udp::Socket::new(
            udp::PacketBuffer::new(
                vec![udp::PacketMetadata::EMPTY; UDP_RX_PACKETS],
                vec![0u8; queue],
            ),
            udp::PacketBuffer::new(
                vec![udp::PacketMetadata::EMPTY; UDP_TX_PACKETS],
                vec![0u8; queue],
            ),
        );
        if socket.bind(IpListenEndpoint { addr: None, port }).is_err() {
            StatsInner::inc(&self.stats.udp_dropped, 1);
            return;
        }
        let handle = self.sockets.add(socket);
        self.udp_sockets.insert(
            port,
            UdpSocketEntry {
                handle,
                last_used_ms: self.now_ms,
            },
        );
        StatsInner::inc(&self.stats.udp_sockets, 1);
        self.socket_high = self.socket_high.max(self.socket_count());
        // The new socket's idle expiry joins the maintenance deadline;
        // uses of existing sockets only ever push their own expiry out,
        // which the cached (earlier) deadline absorbs with one extra
        // reap pass that recomputes it — never a missed reap.
        let expiry = self
            .now_ms
            .saturating_add(self.config.udp_socket_idle.as_millis() as u64);
        self.next_maintenance_ms = self.next_maintenance_ms.min(expiry);
    }

    /// Reaps idle sockets when the earliest idle expiry is due.
    ///
    /// Deadline-driven since T226: before, maintenance ran on a periodic
    /// tick capped at 1 s, so a single bound-but-idle UDP socket woke
    /// the loop every second for the whole `udp_socket_idle` window.
    /// Now the loop sleeps until the earliest expiry and `maintain`
    /// recomputes the next one from the survivors after each reap pass.
    fn maintain(&mut self) {
        if self.udp_sockets.is_empty() {
            self.next_maintenance_ms = u64::MAX;
            return;
        }
        if self.now_ms < self.next_maintenance_ms {
            return;
        }
        self.reap_idle_sockets();
        self.next_maintenance_ms = self.earliest_udp_expiry_ms();
    }

    /// Earliest stack-clock instant at which a bound UDP socket has been
    /// idle for `udp_socket_idle`; `u64::MAX` when none are bound.
    fn earliest_udp_expiry_ms(&self) -> u64 {
        let idle_ms = self.config.udp_socket_idle.as_millis() as u64;
        self.udp_sockets
            .values()
            .map(|entry| entry.last_used_ms.saturating_add(idle_ms))
            .min()
            .unwrap_or(u64::MAX)
    }

    /// Maintenance deadline for the wakeup planner; `u64::MAX` (absent)
    /// when no UDP socket is bound.
    fn maintenance_deadline_ms(&self) -> u64 {
        if self.udp_sockets.is_empty() {
            u64::MAX
        } else {
            self.next_maintenance_ms
        }
    }

    /// Releases UDP sockets that carried nothing for
    /// [`StackConfig::udp_socket_idle`] and have no datagram waiting.
    ///
    /// A socket is bound per remote port and holds packet buffers; without
    /// this a port used once would keep them for the life of the stack.
    fn reap_idle_sockets(&mut self) {
        let idle = self.config.udp_socket_idle;
        let now_ms = self.now_ms;
        let mut dead = Vec::new();
        for (&port, entry) in &self.udp_sockets {
            if std::time::Duration::from_millis(now_ms.saturating_sub(entry.last_used_ms)) < idle {
                continue;
            }
            if self.sockets.get::<udp::Socket>(entry.handle).can_recv() {
                // Drain it first: a pending datagram is not idleness.
                continue;
            }
            dead.push(port);
        }
        for port in dead {
            if let Some(entry) = self.udp_sockets.remove(&port) {
                let _ = self.sockets.remove(entry.handle);
                StatsInner::dec(&self.stats.udp_sockets, 1);
            }
        }
    }

    /// Promotes established listener sockets into connections and refills the
    /// listeners for their ports.
    fn accept_tcp(&mut self) {
        let mut established = Vec::new();
        let mut closed = Vec::new();
        for (&port, handles) in &self.listeners {
            for &handle in handles {
                match self.sockets.get::<tcp::Socket>(handle).state() {
                    // CloseWait is an established connection whose peer already
                    // sent its FIN (a one-shot client writes its query and half
                    // closes in the same burst): it still has buffered data and
                    // an EOF to deliver, so it must reach the application.
                    tcp::State::Established | tcp::State::CloseWait => {
                        established.push((port, handle));
                    }
                    tcp::State::Closed => closed.push((port, handle)),
                    _ => {}
                }
            }
        }
        for (port, handle) in established {
            self.promote(port, handle);
        }
        for (port, handle) in closed {
            self.remove_listener(port, handle);
        }
        self.trim_listeners();
    }

    /// Releases every listener that is idle and not needed by a queued SYN.
    ///
    /// A listening socket costs two full TCP buffers (256 KiB) and only
    /// protects a handshake that smoltcp is about to perform: `ensure_sockets`
    /// creates one for every SYN sitting in front of the interface, so a
    /// listener still in `Listen` after the round protects nothing. Keeping
    /// one per port (the old policy) pinned that memory for every port ever
    /// contacted - a port scan is enough to exhaust the process.
    fn trim_listeners(&mut self) {
        // Ports with a SYN queued for the next poll: under TX backpressure
        // the packet stays queued for several rounds and its listener must
        // survive them, otherwise it would be recreated (256 KiB zeroed) every
        // round. Both queues are scanned, exactly like `ensure_sockets`: a
        // SYN reassembled from fragments lives in `assembled`, and trimming
        // its listener here would RST the handshake it was created for.
        let waiting = queued_syn_ports(&self.device.front, &self.device.assembled);
        let mut spare = Vec::new();
        for (&port, handles) in &self.listeners {
            if waiting.contains(&port) {
                continue;
            }
            for &handle in handles {
                if self.sockets.get::<tcp::Socket>(handle).state() == tcp::State::Listen {
                    spare.push((port, handle));
                }
            }
        }
        for (port, handle) in spare {
            self.remove_listener(port, handle);
        }
    }

    fn promote(&mut self, port: u16, handle: SocketHandle) {
        let original_dst = self
            .sockets
            .get::<tcp::Socket>(handle)
            .local_endpoint()
            .map(socket_addr);
        let Some(original_dst) = original_dst else {
            self.sockets.get_mut::<tcp::Socket>(handle).abort();
            self.remove_listener(port, handle);
            StatsInner::inc(&self.stats.tcp_dropped, 1);
            return;
        };
        let (data_tx, data_rx) = lazy_queue::<StreamChunk>(TCP_DATA_QUEUE);
        let (cmd_tx, cmd_rx) = lazy_queue::<TcpCommand>(TCP_CMD_QUEUE);
        let stream = TcpStream {
            tx: cmd_tx,
            rx: data_rx,
            leftover: None,
            pushback: Bytes::new(),
            pending: None,
            wake: Arc::clone(&self.wake),
            closed: false,
        };
        let incoming = TcpIncoming {
            stream,
            meta: TcpMeta { original_dst },
        };
        if self.tcp_accept.try_send(incoming).is_ok() {
            self.conns.insert(TcpConn {
                handle,
                cmd_rx,
                to_stream: Some(data_tx),
                pending: VecDeque::new(),
                close_requested: false,
                abort: false,
                aborted: false,
                opened: std::time::Instant::now(),
                moved: 0,
                long: false,
            });
            StatsInner::inc(&self.stats.tcp_accepted, 1);
            StatsInner::inc(&self.stats.tcp_active, 1);
            self.detach_listener(port, handle);
        } else {
            self.sockets.get_mut::<tcp::Socket>(handle).abort();
            self.remove_listener(port, handle);
            StatsInner::inc(&self.stats.tcp_dropped, 1);
        }
    }

    fn service_tcp(&mut self) {
        let budget = Arc::clone(&self.budget);
        let wake = Arc::clone(&self.wake);
        let residence = Arc::clone(&self.residence);
        // Resolved once per round: the ledger lookup is a hash of the owner
        // name and the chunk path runs it per 64 KiB otherwise.
        let stream_owner = crate::memory::ledger().must_owner("tcp-stream");
        let mut remove = Vec::new();
        let mut moved = 0usize;
        let mut busiest = 0usize;
        for (id, conn) in self.conns.iter_mut() {
            let mut conn_moved = 0usize;
            // An aborted socket was polled by `poll_interface` before this
            // pass; smoltcp transmits the RST from the CLOSED state and clears
            // the remote endpoint afterwards. Keep the socket until then (TX
            // backpressure may delay the packet), and release the connection
            // as soon as the RST is gone. This check must come first: sending
            // on the closed socket would fail and set `abort` again, keeping
            // the connection (and the RST branch) alive forever.
            if conn.aborted {
                if self
                    .sockets
                    .get_mut::<tcp::Socket>(conn.handle)
                    .remote_endpoint()
                    .is_none()
                {
                    remove.push(id);
                }
                continue;
            }
            while conn.pending.len() < TCP_PENDING_LIMIT {
                match conn.cmd_rx.try_recv() {
                    Ok(TcpCommand::Send(data)) => conn.pending.push_back(data),
                    Ok(TcpCommand::Close) => conn.close_requested = true,
                    Ok(TcpCommand::Abort) => conn.abort = true,
                    Err(TryPop::Empty) => break,
                    Err(TryPop::Disconnected) => {
                        conn.close_requested = true;
                        break;
                    }
                }
            }
            if conn.to_stream.as_ref().is_some_and(QueueSender::is_closed) {
                conn.to_stream = None;
            }

            let socket = self.sockets.get_mut::<tcp::Socket>(conn.handle);

            while let Some(front) = conn.pending.front() {
                match socket.send_slice(front) {
                    Ok(0) => break,
                    Ok(sent) => {
                        moved += sent;
                        conn_moved += sent;
                        let complete = sent == front.len();
                        if complete {
                            conn.pending.pop_front();
                        } else if let Some(front) = conn.pending.pop_front() {
                            conn.pending.push_front(front.slice(sent..));
                        }
                    }
                    Err(_) => {
                        conn.abort = true;
                        break;
                    }
                }
            }

            if let Some(tx) = conn.to_stream.as_ref() {
                // Free slots are only taken: read the counter once per
                // connection round instead of locking the queue per chunk.
                let mut capacity = tx.capacity();
                while capacity > 0 && socket.can_recv() {
                    // `recv` hands the contiguous receive slice over instead of
                    // copying into a temporary: one copy per chunk, none when
                    // the budget or the queue is exhausted.
                    let outcome = socket.recv(|data| {
                        // Never ask for more than the budget can hold: a chunk
                        // larger than the free budget would be refused forever.
                        let available = budget.available_permits().saturating_mul(TCP_STREAM_UNIT);
                        let len = data.len().min(TCP_CHUNK).min(available);
                        if len == 0 {
                            // Budget exhausted: keep the data in smoltcp so
                            // the TCP window closes instead of memory growing.
                            return (0, Drain::Stop);
                        }
                        let units =
                            u32::try_from(len.div_ceil(TCP_STREAM_UNIT)).unwrap_or(u32::MAX);
                        let Ok(permit) = Arc::clone(&budget).try_acquire_many_owned(units) else {
                            return (0, Drain::Stop);
                        };
                        let chunk = StreamChunk {
                            data: Bytes::copy_from_slice(&data[..len]),
                            _permit: BudgetPermit {
                                _permit: permit,
                                _memory: stream_owner.charge(len),
                                wake: Arc::clone(&wake),
                                queued_at: std::time::Instant::now(),
                                residence: Arc::clone(&residence),
                            },
                        };
                        match tx.try_send(chunk) {
                            Ok(()) => {
                                capacity -= 1;
                                moved += len;
                                conn_moved += len;
                                (len, Drain::Continue)
                            }
                            Err(_) => (0, Drain::Stop),
                        }
                    });
                    match outcome {
                        Ok(Drain::Continue) => {}
                        Ok(Drain::Stop) => break,
                        Err(_) => break,
                    }
                }
            }

            if !socket.may_recv() && !socket.can_recv() {
                conn.to_stream = None;
            }
            busiest = busiest.max(conn_moved);
            conn.moved += conn_moved as u64;
            if !conn.long && conn.moved > CONN_SHORT_BYTES {
                conn.long = true;
                self.long_live += 1;
            }

            if conn.abort {
                conn.abort = false;
                // Queued bytes can no longer be delivered.
                conn.pending.clear();
                // A socket that is already closed (or in TIME-WAIT) has no
                // peer left to reset: free it now. Otherwise keep it in the
                // set for one more poll so smoltcp can transmit the RST.
                if matches!(socket.state(), tcp::State::Closed | tcp::State::TimeWait) {
                    remove.push(id);
                } else {
                    socket.abort();
                    conn.aborted = true;
                }
                continue;
            }
            if conn.close_requested && conn.pending.is_empty() {
                socket.close();
                conn.close_requested = false;
            }
            if matches!(socket.state(), tcp::State::Closed | tcp::State::TimeWait) {
                remove.push(id);
            }
        }
        // Dense ids shift on removal: take the highest first so a queued id
        // still names the connection it was collected for.
        remove.sort_unstable_by(|a, b| b.cmp(a));
        let now = std::time::Instant::now();
        for id in remove {
            if let Some(conn) = self.conns.remove(id) {
                if conn.long {
                    self.long_live = self.long_live.saturating_sub(1);
                }
                self.window
                    .observe_closed(now, conn.opened.elapsed(), conn.moved);
                self.release_socket(conn.handle);
                StatsInner::dec(&self.stats.tcp_active, 1);
            }
        }
        if moved > 0 {
            self.window.observe_bytes(now, busiest);
            self.window.tick(
                now,
                self.config.tcp_buffer_autotune,
                self.tcp_socket_count(),
            );
        }
        self.compact_sockets();
    }

    fn service_udp(&mut self) {
        let now_ms = self.now_ms;
        for entry in self.udp_sockets.values_mut() {
            let socket = self.sockets.get_mut::<udp::Socket>(entry.handle);
            let local_port = socket.endpoint().port;
            let local_ipv4 = self.config.ipv4.addr();
            let local_ipv6 = self.config.ipv6.addr();
            while let Ok((payload, meta)) = socket.recv() {
                entry.last_used_ms = now_ms;
                let data = Bytes::copy_from_slice(payload);
                let src = socket_addr(meta.endpoint);
                let dst = match meta.local_address {
                    Some(addr) => SocketAddr::new(std_ip(addr), local_port),
                    // Without a captured local address, fall back to the
                    // interface address of the datagram's own family.
                    None => SocketAddr::new(
                        match meta.endpoint.addr {
                            IpAddress::Ipv4(_) => IpAddr::V4(local_ipv4),
                            IpAddress::Ipv6(_) => IpAddr::V6(local_ipv6),
                        },
                        local_port,
                    ),
                };
                match self.udp_in.try_send((UdpMeta { src, dst }, data)) {
                    Ok(()) => StatsInner::inc(&self.stats.udp_received, 1),
                    Err(_) => StatsInner::inc(&self.stats.udp_dropped, 1),
                }
            }
        }
    }

    fn service_udp_commands(&mut self) {
        while let Ok(command) = self.udp_cmd.try_recv() {
            self.send_udp(command);
        }
    }

    fn send_udp(&mut self, command: UdpCommand) {
        let port = command.meta.src.port();
        self.ensure_udp_socket(port);
        let Some(handle) = self.udp_sockets.get(&port).map(|entry| entry.handle) else {
            StatsInner::inc(&self.stats.udp_dropped, 1);
            return;
        };
        let Some(local_ip) = smol_ip(command.meta.src.ip()) else {
            StatsInner::inc(&self.stats.udp_dropped, 1);
            return;
        };
        let Some(remote_ip) = smol_ip(command.meta.dst.ip()) else {
            StatsInner::inc(&self.stats.udp_dropped, 1);
            return;
        };

        // The 16-bit length fields bound one datagram; anything larger
        // would be emitted truncated (or not at all) by the stack below.
        let max_payload = match (local_ip, remote_ip) {
            (IpAddress::Ipv4(_), IpAddress::Ipv4(_)) => 65535 - IPV4_MIN_HEADER - UDP_HEADER,
            _ => 65535 - UDP_HEADER,
        };
        if command.payload.len() > max_payload {
            StatsInner::inc(&self.stats.udp_dropped, 1);
            return;
        }

        // smoltcp drops a packet larger than the MTU (IPv4 without the
        // fragmentation feature, IPv6 always: it has no source
        // fragmentation), which was T312 region 2. Fragment on our egress
        // path instead, for both families.
        let oversized = match (local_ip, remote_ip) {
            (IpAddress::Ipv4(_), IpAddress::Ipv4(_)) => {
                IPV4_MIN_HEADER + UDP_HEADER + command.payload.len() > self.device.mtu
            }
            (IpAddress::Ipv6(_), IpAddress::Ipv6(_)) => {
                IPV6_MIN_HEADER + UDP_HEADER + command.payload.len() > self.device.mtu
            }
            _ => false,
        };
        if oversized {
            let sent = match (local_ip, remote_ip) {
                (IpAddress::Ipv4(src), IpAddress::Ipv4(dst)) => self.emit_udp4(src, dst, &command),
                (IpAddress::Ipv6(src), IpAddress::Ipv6(dst)) => self.emit_udp6(src, dst, &command),
                _ => unreachable!("oversized only matches same-family pairs"),
            };
            if sent {
                if let Some(entry) = self.udp_sockets.get_mut(&port) {
                    entry.last_used_ms = self.now_ms;
                }
                StatsInner::inc(&self.stats.udp_sent, 1);
            } else {
                StatsInner::inc(&self.stats.udp_dropped, 1);
            }
            return;
        }

        let socket = self.sockets.get_mut::<udp::Socket>(handle);
        let mut meta = udp::UdpMetadata::from(IpEndpoint::new(remote_ip, command.meta.dst.port()));
        meta.local_address = Some(local_ip);
        match socket.send_slice(&command.payload, meta) {
            Ok(()) => {
                if let Some(entry) = self.udp_sockets.get_mut(&port) {
                    entry.last_used_ms = self.now_ms;
                }
                StatsInner::inc(&self.stats.udp_sent, 1);
            }
            Err(_) => StatsInner::inc(&self.stats.udp_dropped, 1),
        }
    }

    /// Emits one oversized IPv4 UDP datagram as fragments directly on the
    /// egress ring.
    ///
    /// Returns false when the whole datagram could not be queued: a partial
    /// datagram is useless to the receiver, so it is refused before the
    /// first fragment when the ring cannot hold all of them.
    fn emit_udp4(&mut self, src: Ipv4Addr, dst: Ipv4Addr, command: &UdpCommand) -> bool {
        let udp_len = UDP_HEADER + command.payload.len();
        let fragment_payload = (self.device.mtu - IPV4_MIN_HEADER - UDP_HEADER) & !7;
        if !self
            .device
            .ensure_tx_slots(udp_len.div_ceil(fragment_payload))
        {
            return false;
        }
        let identification = self.next_frag_ident as u16;
        self.next_frag_ident = self.next_frag_ident.wrapping_add(1);
        let result = crate::fragment::fragment_udp4(
            src,
            dst,
            command.meta.src.port(),
            command.meta.dst.port(),
            &command.payload,
            identification,
            self.device.mtu,
            |packet| self.device.push_raw(packet),
        );
        // Fragments leave now: this path runs after the round's poll and
        // nothing else would flush them before the loop may sleep.
        self.device.flush_tx();
        result.is_ok()
    }

    /// [`Self::emit_udp4`] over IPv6 (smoltcp has no IPv6 source
    /// fragmentation at all).
    fn emit_udp6(&mut self, src: Ipv6Addr, dst: Ipv6Addr, command: &UdpCommand) -> bool {
        let udp_len = UDP_HEADER + command.payload.len();
        let fragment_payload = (self.device.mtu - IPV6_MIN_HEADER - 8) & !7;
        if !self
            .device
            .ensure_tx_slots(udp_len.div_ceil(fragment_payload))
        {
            return false;
        }
        let identification = self.next_frag_ident;
        self.next_frag_ident = self.next_frag_ident.wrapping_add(1);
        let result = crate::fragment::fragment_udp6(
            src,
            dst,
            command.meta.src.port(),
            command.meta.dst.port(),
            &command.payload,
            identification,
            self.device.mtu,
            |packet| self.device.push_raw(packet),
        );
        self.device.flush_tx();
        result.is_ok()
    }
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

struct L4Info {
    protocol: u8,
    dst_port: u16,
    tcp_flags: u8,
}

impl L4Info {
    fn is_tcp_syn(&self) -> bool {
        self.tcp_flags & TCP_FLAG_SYN != 0 && self.tcp_flags & TCP_FLAG_ACK == 0
    }
}

/// TCP SYN counts per destination port across both RX queues.
///
/// `ensure_sockets` and `trim_listeners` must agree on which queued SYNs are
/// still waiting: a listener trimmed while its SYN is queued is a handshake
/// answered with RST (and churn of 256 KiB sockets under TX backpressure).
fn queued_syn_counts(front: &VecDeque<Packet>, assembled: &VecDeque<Packet>) -> Vec<(u16, usize)> {
    let mut syns: Vec<(u16, usize)> = Vec::new();
    for packet in front.iter().chain(assembled.iter()) {
        let Some(info) = l4_info(packet) else {
            continue;
        };
        if info.protocol != IPPROTO_TCP || !info.is_tcp_syn() {
            continue;
        }
        if let Some(entry) = syns.iter_mut().find(|(port, _)| *port == info.dst_port) {
            entry.1 += 1;
        } else {
            syns.push((info.dst_port, 1));
        }
    }
    syns
}

/// Ports with at least one queued SYN, from both RX queues.
fn queued_syn_ports(front: &VecDeque<Packet>, assembled: &VecDeque<Packet>) -> Vec<u16> {
    queued_syn_counts(front, assembled)
        .into_iter()
        .map(|(port, _)| port)
        .collect()
}

/// Parses the IP header enough to classify the payload port.
fn l4_info(packet: &[u8]) -> Option<L4Info> {
    match packet.first()? >> 4 {
        4 => l4_info_ipv4(packet),
        6 => l4_info_ipv6(packet),
        _ => None,
    }
}

/// Parses the IPv4 header enough to classify the payload port.
fn l4_info_ipv4(packet: &[u8]) -> Option<L4Info> {
    if packet.len() < IPV4_MIN_HEADER || packet[0] >> 4 != 4 {
        return None;
    }
    let ihl = usize::from(packet[0] & 0x0f) * 4;
    if ihl < IPV4_MIN_HEADER || packet.len() < ihl + 4 {
        return None;
    }
    let fragment = u16::from_be_bytes([packet[6], packet[7]]);
    if fragment & 0x3fff != 0 {
        // Fragments are reassembled in front of the stack
        // (`crate::fragment`), so l4_info only sees complete packets.
        return None;
    }
    let protocol = packet[9];
    let dst_port = u16::from_be_bytes([packet[ihl + 2], packet[ihl + 3]]);
    let tcp_flags = if protocol == IPPROTO_TCP && packet.len() > ihl + 13 {
        packet[ihl + 13]
    } else {
        0
    };
    Some(L4Info {
        protocol,
        dst_port,
        tcp_flags,
    })
}

/// Parses the IPv6 header enough to classify the payload port.
///
/// Hop-by-hop, routing and destination option headers are walked; a fragment
/// header is only followed for the first fragment (offset 0) because higher
/// fragments carry no L4 header. Anything truncated or inconsistent is
/// rejected instead of indexed past the end.
fn l4_info_ipv6(packet: &[u8]) -> Option<L4Info> {
    if packet.len() < IPV6_MIN_HEADER || packet[0] >> 4 != 6 {
        return None;
    }
    let payload_len = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
    if payload_len == 0 || packet.len() < IPV6_MIN_HEADER.checked_add(payload_len)? {
        // Jumbograms (payload length 0) and truncated frames are not handled.
        return None;
    }
    let mut next_header = packet[6];
    let mut offset = IPV6_MIN_HEADER;
    // Extension headers are 8-octet units excluding the first 8 octets.
    while matches!(next_header, 0 | 43 | 60) {
        if packet.len() < offset.checked_add(8)? {
            return None;
        }
        let header_len = (usize::from(packet[offset + 1]) + 1) * 8;
        next_header = packet[offset];
        offset = offset.checked_add(header_len)?;
        if offset > packet.len() {
            return None;
        }
    }
    if next_header == 44 {
        // Fragment header: only the first fragment carries the L4 header.
        if packet.len() < offset.checked_add(8)? {
            return None;
        }
        let fragment = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]);
        if fragment & 0xfff8 != 0 {
            return None;
        }
        next_header = packet[offset];
        offset += 8;
    }
    if packet.len() < offset.checked_add(4)? {
        return None;
    }
    let protocol = next_header;
    let dst_port = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]);
    let tcp_flags = if protocol == IPPROTO_TCP && packet.len() > offset + 13 {
        packet[offset + 13]
    } else {
        0
    };
    Some(L4Info {
        protocol,
        dst_port,
        tcp_flags,
    })
}

fn socket_addr(endpoint: IpEndpoint) -> SocketAddr {
    SocketAddr::new(std_ip(endpoint.addr), endpoint.port)
}

fn std_ip(addr: IpAddress) -> IpAddr {
    match addr {
        IpAddress::Ipv4(addr) => IpAddr::V4(addr),
        IpAddress::Ipv6(addr) => IpAddr::V6(addr),
    }
}

fn smol_ip(addr: IpAddr) -> Option<IpAddress> {
    match addr {
        IpAddr::V4(addr) => Some(IpAddress::Ipv4(addr)),
        IpAddr::V6(addr) => Some(IpAddress::Ipv6(addr)),
    }
}

fn random_seed() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_nanos() as u64)
        ^ u64::from(std::process::id())
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::Arc;
    use std::time::Instant;

    use bytes::BytesMut;
    use smoltcp::iface::SocketHandle;
    use smoltcp::socket::tcp;
    use smoltcp::time::Duration as SmolDuration;
    use tokio::sync::Notify;

    use super::{
        BudgetPermit, BufferAutotune, CONN_SAMPLE_FRESH, CONN_SAMPLES, ConnSlab, PATH_RATE_WINDOW,
        Packet, PacketRing, RING_SLOT_BYTES, ResidenceProbe, SocketPool, StackDevice,
        TCP_IDLE_TIMEOUT_SECS, TCP_KEEP_ALIVE_SECS, TCP_SOCKET_BUF, TCP_SOCKET_BUF_MAX,
        TCP_SOCKET_BUF_MIN, TCP_SOCKET_POOL_IDLE, TcpConn, TryPop, TryPush, WindowEstimator,
        budgeted_buffer, configure_tcp_socket, lazy_queue, queued_syn_counts, queued_syn_ports,
    };

    #[test]
    fn lazy_queue_is_lazy_bounded_and_fifo() {
        let (tx, rx) = lazy_queue::<u32>(2);
        // The cap is a bound, not a reservation: an idle queue holds no slots.
        assert_eq!(tx.shared.lock().slots.capacity(), 0);
        assert_eq!(tx.capacity(), 2);
        assert!(tx.try_send(1).is_ok());
        assert!(tx.try_send(2).is_ok());
        assert!(matches!(tx.try_send(3), Err(TryPush::Full(3))));
        assert_eq!(tx.capacity(), 0);
        assert_eq!(rx.try_recv(), Ok(1));
        assert_eq!(rx.try_recv(), Ok(2));
        assert_eq!(rx.try_recv(), Err(TryPop::Empty));
        assert_eq!(tx.capacity(), 2);
    }

    #[test]
    fn lazy_queue_reports_disconnect_after_the_last_sender() {
        let (tx, rx) = lazy_queue::<u32>(1);
        let second = tx.clone();
        drop(tx);
        assert_eq!(rx.try_recv(), Err(TryPop::Empty), "a sender is still alive");
        drop(second);
        assert_eq!(rx.try_recv(), Err(TryPop::Disconnected));
    }

    #[tokio::test]
    async fn lazy_queue_wakes_a_waiting_receiver() {
        use tokio::time::{Duration, timeout};

        let (tx, rx) = lazy_queue::<u32>(1);
        let receiver =
            tokio::spawn(async move { std::future::poll_fn(|cx| rx.poll_recv(cx)).await });
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert!(tx.try_send(7).is_ok());
        assert_eq!(
            timeout(Duration::from_secs(1), receiver)
                .await
                .expect("receiver was not woken")
                .expect("receiver task"),
            Some(7)
        );
    }

    #[tokio::test]
    async fn lazy_queue_wakes_a_waiting_sender() {
        use tokio::time::{Duration, timeout};

        let (tx, rx) = lazy_queue::<u32>(1);
        assert!(tx.try_send(1).is_ok());
        let sender = tokio::spawn(async move { tx.send(2).await });
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert_eq!(rx.try_recv(), Ok(1));
        timeout(Duration::from_secs(1), sender)
            .await
            .expect("sender was not woken")
            .expect("sender task")
            .expect("send");
        assert_eq!(rx.try_recv(), Ok(2));
    }

    #[tokio::test]
    async fn lazy_queue_send_fails_when_the_receiver_is_gone() {
        let (tx, rx) = lazy_queue::<u32>(1);
        drop(rx);
        assert_eq!(tx.send(1).await, Err(1));
    }

    #[test]
    fn ring_allocates_on_demand_and_trims_when_idle() {
        let ring = PacketRing::new(4, 64);
        // Nothing is allocated before the first packet.
        assert_eq!(ring.allocated(), 0);
        let mut free = Vec::new();
        ring.take_free_into(&mut free, 2);
        assert_eq!(free.len(), 2);
        assert_eq!(ring.allocated(), 2);

        // Two buffers back on the free list: kept while the ring is busy,
        // dropped after RING_IDLE_TRIM without traffic.
        ring.set_clock(10_000);
        let mut packets: Vec<Packet> = free.drain(..).map(|buf| Packet { buf, len: 0 }).collect();
        ring.recycle(&mut packets);
        assert_eq!(ring.free_len(), 2);
        assert!(!ring.is_idle(10_500), "not idle long enough");
        assert!(ring.is_idle(11_001));
        ring.release_free();
        assert_eq!(ring.free_len(), 0, "idle free list returned");
        assert_eq!(ring.allocated(), 0);

        // The ring still works after the trim and stays capped by its slots.
        let mut again = Vec::new();
        ring.take_free_into(&mut again, 8);
        assert_eq!(again.len(), 4);
        assert_eq!(ring.allocated(), 4);
        let mut over = Vec::new();
        ring.take_free_into(&mut over, 1);
        assert!(over.is_empty(), "cap is the configured slot count");
    }

    #[test]
    fn ring_reuses_slots_without_allocation() {
        let ring = PacketRing::new(4, 64);
        assert_eq!(ring.slot_size(), 64);
        let mut free = Vec::new();
        ring.take_free_into(&mut free, 4);
        assert_eq!(free.len(), 4);
        let pointer = free[0].as_ptr();

        // All slots are out of the ring: nothing to hand out (backpressure).
        assert_eq!(ring.free_len(), 0);
        let mut again = Vec::new();
        ring.take_free_into(&mut again, 4);
        assert_eq!(again.len(), 0);

        // Publish one packet, take it, return it: the same allocation is back.
        let mut batch = vec![Packet {
            buf: free.remove(0),
            len: 7,
        }];
        ring.publish(&mut batch);
        assert_eq!(ring.ready_len(), 1);
        let mut taken = VecDeque::new();
        ring.take_into(&mut taken, 64);
        assert_eq!(taken.len(), 1);
        let mut packets: Vec<Packet> = taken.drain(..).collect();
        ring.recycle(&mut packets);
        assert_eq!(ring.free_len(), 1);
        let mut reused = Vec::new();
        ring.take_free_into(&mut reused, 4);
        assert_eq!(reused.len(), 1);
        assert_eq!(reused[0].as_ptr(), pointer);
    }

    #[test]
    fn ring_preserves_packet_order() {
        let ring = PacketRing::new(8, 16);
        let mut free = Vec::new();
        ring.take_free_into(&mut free, 8);
        let mut batch: Vec<Packet> = free
            .drain(..)
            .enumerate()
            .map(|(sequence, buf)| Packet { buf, len: sequence })
            .collect();
        ring.publish(&mut batch);
        let mut out = VecDeque::new();
        ring.take_into(&mut out, 8);
        let lengths: Vec<usize> = out.iter().map(|packet| packet.len).collect();
        assert_eq!(lengths, (0..8).collect::<Vec<_>>());
    }

    /// A TUN delivers complete checksums (the kernel is its only producer),
    /// so smoltcp must not verify them again; any other device keeps the
    /// verification. The capability is static, decided once at spawn.
    #[test]
    fn tun_receive_skips_checksum_verification() {
        use smoltcp::phy::Device as _;

        let device = |checksum_rx| {
            StackDevice::new(
                Arc::new(PacketRing::new(1, 64)),
                Arc::new(PacketRing::new(1, 64)),
                1500,
                4,
                checksum_rx,
            )
        };
        let caps = device(true).capabilities();
        assert!(!caps.checksum.tcp.rx(), "TUN receive is verified already");
        assert!(caps.checksum.tcp.tx(), "egress checksum is still computed");
        assert!(!caps.checksum.udp.rx());
        assert!(caps.checksum.udp.tx());
        let caps = device(false).capabilities();
        assert!(caps.checksum.tcp.rx());
        assert!(caps.checksum.tcp.tx());
        assert!(caps.checksum.udp.rx());
        assert!(caps.checksum.udp.tx());
    }

    /// The egress slot check looks through the local cache into the ring
    /// (T358): a cache with one buffer left does not mean the ring is out.
    /// The 3000-byte UDP reply (three fragments) used to be refused whenever
    /// the cache happened to hold one or two buffers, though the ring was
    /// nearly empty.
    #[test]
    fn egress_slot_check_refills_the_cache_from_the_ring() {
        let rx = Arc::new(PacketRing::new(4, 64));
        let tx = Arc::new(PacketRing::new(8, 64));
        let mut device = StackDevice::new(rx, tx, 1500, 4, false);
        // The first check caches one batch; the ring keeps the other four.
        assert!(device.ensure_tx_slots(4));
        for _ in 0..3 {
            assert!(device.push_raw(&[0u8; 32]));
        }
        assert_eq!(device.tx_free.len(), 1, "the cache is nearly empty");
        // A three-fragment datagram still fits: the ring supplies the rest.
        assert!(device.ensure_tx_slots(3));
        for _ in 0..3 {
            assert!(device.push_raw(&[0u8; 32]));
        }
        // Drain ring and cache: only then is the datagram refused.
        let mut out = Vec::new();
        device.tx.take_free_into(&mut out, 64);
        device.tx_free.clear();
        assert!(!device.ensure_tx_slots(1));
    }

    #[test]
    fn full_ring_is_backpressure_until_buffers_come_back() {
        let ring = PacketRing::new(4, 32);
        let mut free = Vec::new();
        ring.take_free_into(&mut free, 4);
        assert_eq!(free.len(), 4, "all slots handed out");

        let mut batch: Vec<Packet> = free.drain(..).map(|buf| Packet { buf, len: 1 }).collect();
        ring.publish(&mut batch);
        assert_eq!(ring.ready_len(), 4);

        let mut taken = VecDeque::new();
        ring.take_into(&mut taken, 2);
        assert_eq!(taken.len(), 2);
        let mut packets: Vec<Packet> = taken.drain(..).collect();
        ring.recycle(&mut packets);

        let mut refilled = Vec::new();
        ring.take_free_into(&mut refilled, 4);
        assert_eq!(refilled.len(), 2, "only the recycled slots come back");
        assert_eq!(ring.ready_len(), 2, "the rest is still queued");
    }

    #[tokio::test]
    async fn ring_wakes_the_consumer_once_a_batch_is_published() {
        use std::time::Duration;

        let ring = Arc::new(PacketRing::new(2, 16));
        let producer = Arc::clone(&ring);
        let publishing = tokio::spawn(async move {
            let mut free = Vec::new();
            producer.take_free_into(&mut free, 2);
            let mut batch: Vec<Packet> = free.drain(..).map(|buf| Packet { buf, len: 1 }).collect();
            producer.publish(&mut batch);
        });

        // Whichever runs first, the publish must not be lost: `Notify` stores
        // the permit until this wait observes it.
        tokio::time::timeout(Duration::from_secs(1), ring.wait_packets())
            .await
            .expect("a published batch did not wake the stack");
        publishing.await.expect("producer task");
        assert_eq!(ring.ready_len(), 2);
    }

    #[test]
    fn ring_handover_is_capped_by_batch_size() {
        let ring = PacketRing::new(8, 8);
        let mut free = Vec::new();
        ring.take_free_into(&mut free, 8);
        let mut batch: Vec<Packet> = free.drain(..).map(|buf| Packet { buf, len: 1 }).collect();
        ring.publish(&mut batch);
        let mut out = VecDeque::new();
        ring.take_into(&mut out, 3);
        assert_eq!(out.len(), 3);
        ring.take_into(&mut out, 3);
        assert_eq!(out.len(), 3, "the stack's front queue stays bounded");
        assert_eq!(ring.ready_len(), 5);
    }

    #[test]
    fn ring_slot_covers_a_full_mtu_packet() {
        // `spawn` uses `max(2 KiB, mtu + 64)`; the 1500-byte design MTU must
        // never truncate a packet into a 2 KiB slot.
        let slot = RING_SLOT_BYTES.max(1500 + 64);
        let ring = PacketRing::new(2, slot);
        assert_eq!(ring.slot_size(), RING_SLOT_BYTES);
        let mut free = Vec::new();
        ring.take_free_into(&mut free, 1);
        assert_eq!(free[0].len(), RING_SLOT_BYTES);
    }

    #[test]
    fn socket_pool_reuses_released_sockets() {
        let mut pool = SocketPool::new(4 * 1024 * 1024);
        let socket = pool.acquire(TCP_SOCKET_BUF);
        assert_eq!(pool.len(), 0);
        pool.release(socket, 0);
        assert_eq!(pool.len(), 1);
        let _reused = pool.acquire(TCP_SOCKET_BUF);
        assert_eq!(pool.len(), 0);
    }

    #[test]
    fn socket_pool_is_bounded_in_bytes() {
        let max = 2 * 1024 * 1024;
        let mut pool = SocketPool::new(max);
        let sockets: Vec<_> = (0..16).map(|_| pool.acquire(TCP_SOCKET_BUF)).collect();
        for socket in sockets {
            pool.release(socket, 0);
        }
        assert_eq!(pool.len(), max / (2 * TCP_SOCKET_BUF));
    }

    #[test]
    fn socket_pool_drains_when_idle() {
        let mut pool = SocketPool::new(4 * 1024 * 1024);
        let socket = pool.acquire(TCP_SOCKET_BUF);
        pool.release(socket, 0);
        let idle_ms = TCP_SOCKET_POOL_IDLE.as_millis() as u64;
        assert_eq!(pool.idle_deadline_ms(), Some(idle_ms));
        pool.trim_if_idle(idle_ms - 1);
        assert_eq!(pool.len(), 1, "not idle long enough");
        pool.trim_if_idle(idle_ms * 2);
        assert_eq!(pool.len(), 0);
        assert!(pool.idle_deadline_ms().is_none());
    }

    #[test]
    fn socket_pool_acquire_restarts_the_idle_timer() {
        let mut pool = SocketPool::new(4 * 1024 * 1024);
        let socket = pool.acquire(TCP_SOCKET_BUF);
        let idle_ms = TCP_SOCKET_POOL_IDLE.as_millis() as u64;
        pool.release(socket, idle_ms);
        // The next acquire takes the socket out, so the deadline must be gone:
        // a long-lived connection must not have its pooled siblings trimmed.
        let socket = pool.acquire(TCP_SOCKET_BUF);
        assert!(pool.idle_deadline_ms().is_none());
        pool.release(socket, idle_ms * 2);
        assert_eq!(pool.idle_deadline_ms(), Some(idle_ms * 3));
    }

    #[test]
    fn socket_pool_drops_sockets_of_another_size() {
        let mut pool = SocketPool::new(4 * 1024 * 1024);
        let small = TCP_SOCKET_BUF;
        let big = TCP_SOCKET_BUF * 2;
        let socket = pool.acquire(small);
        pool.release(socket, 0);
        assert_eq!(pool.len(), 1);
        // A socket of another size cannot reuse the buffers: it must be
        // dropped, not returned twice or handed out with the wrong capacity.
        let socket = pool.acquire(big);
        assert_eq!(socket.recv_capacity(), big);
        assert_eq!(pool.len(), 0);
        assert_eq!(pool.idle_since_ms, None);
    }

    fn test_conn() -> TcpConn {
        let (_tx, rx) = lazy_queue(1);
        TcpConn {
            handle: SocketHandle::default(),
            cmd_rx: rx,
            to_stream: None,
            pending: VecDeque::new(),
            close_requested: false,
            abort: false,
            aborted: false,
            opened: std::time::Instant::now(),
            moved: 0,
            long: false,
        }
    }

    #[test]
    fn partial_read_wakes_the_stack() {
        use std::pin::Pin;
        use std::task::{Context, Poll, Waker};

        use bytes::Bytes;
        use tokio::io::{AsyncRead as _, ReadBuf};
        use tokio::sync::Semaphore;

        use super::{BudgetPermit, StreamChunk, TcpStream};

        let budget = Arc::new(Semaphore::new(4));
        let (tx, _cmd_rx) = lazy_queue(1);
        let (data_tx, data_rx) = lazy_queue::<StreamChunk>(1);
        let wake = Arc::new(Notify::new());
        let mut stream = TcpStream {
            tx,
            rx: data_rx,
            leftover: None,
            pushback: Bytes::new(),
            pending: None,
            wake: Arc::clone(&wake),
            closed: false,
        };
        let permit = Arc::clone(&budget)
            .try_acquire_many_owned(1)
            .expect("budget");
        assert!(
            data_tx
                .try_send(StreamChunk {
                    data: Bytes::from_static(b"0123456789"),
                    _permit: BudgetPermit {
                        _permit: permit,
                        _memory: crate::memory::ledger().charge("tcp-stream", 10),
                        wake: Arc::clone(&wake),
                        queued_at: std::time::Instant::now(),
                        residence: Arc::new(ResidenceProbe::default()),
                    },
                })
                .is_ok(),
            "queue"
        );
        let mut storage = [0u8; 4];
        let mut buf = ReadBuf::new(&mut storage);
        let mut cx = Context::from_waker(Waker::noop());
        assert!(matches!(
            Pin::new(&mut stream).poll_read(&mut cx, &mut buf),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(buf.filled(), b"0123");
        assert!(stream.leftover.is_some(), "the rest is kept");
        // The queue slot is free even though the leftover holds the permit:
        // the stack must be woken to refill from smoltcp.
        assert!(
            Box::pin(wake.notified()).as_mut().poll(&mut cx).is_ready(),
            "the stack was not woken"
        );
    }

    /// A writer parked on a full command queue is woken when the stack drains
    /// the queue.
    ///
    /// The T418 design waited with a one-shot `reserve` future and dropped it
    /// on `Pending`: the waker registration died with the future, so a real
    /// task never woke again (a 2 MiB download through the stack stalled
    /// forever, T424). The noop-waker test it replaced could not see that - it
    /// re-polled by hand. This one waits like a task does.
    #[tokio::test]
    async fn a_full_command_queue_wakes_the_writer_task() {
        use bytes::Bytes;
        use tokio::io::AsyncWriteExt;
        use tokio::time::{Duration, timeout};

        use super::{StreamChunk, TcpCommand, TcpStream};

        let (tx, cmd_rx) = lazy_queue::<TcpCommand>(1);
        let (_data_tx, data_rx) = lazy_queue::<StreamChunk>(1);
        let wake = Arc::new(Notify::new());
        let mut stream = TcpStream {
            tx,
            rx: data_rx,
            leftover: None,
            pushback: Bytes::new(),
            pending: None,
            wake,
            closed: false,
        };
        // Fill the single slot directly.
        assert!(stream.tx.try_send(TcpCommand::Close).is_ok());
        let writer = tokio::spawn(async move { stream.write_all(b"payload").await });
        // Let the writer park on the full queue, then drain it as the stack
        // does; the pop itself must wake the writer.
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(matches!(cmd_rx.try_recv(), Ok(TcpCommand::Close)));
        timeout(Duration::from_secs(2), writer)
            .await
            .expect("the writer was not woken")
            .expect("writer task")
            .expect("write");
        assert!(
            matches!(cmd_rx.try_recv(), Ok(TcpCommand::Send(data)) if data == Bytes::from_static(b"payload"))
        );
    }

    #[test]
    fn conn_slab_reuses_slots_and_releases_storage() {
        let mut slab = ConnSlab::new();
        let first = slab.insert(test_conn());
        let second = slab.insert(test_conn());
        assert_eq!(slab.len(), 2);
        assert_ne!(first, second);

        assert!(slab.remove(first).is_some());
        assert_eq!(slab.len(), 1);
        // The surviving connection moves into the freed position: the slab
        // keeps no hole at all.
        assert_eq!(slab.slots.len(), 1);
        assert_eq!(slab.iter_mut().count(), 1);

        assert!(slab.remove(0).is_some());
        assert_eq!(slab.len(), 0);
        // Empty slab gives its storage back.
        assert!(slab.slots.is_empty());
    }

    #[test]
    fn conn_slab_iterates_live_connections_not_the_burst_high_water() {
        // A burst of short connections followed by one long-lived stream used
        // to leave 1023 empty slots behind: every `service_tcp` poll round
        // then scanned all of them.
        let mut slab = ConnSlab::new();
        let mut ids: Vec<usize> = (0..1024).map(|_| slab.insert(test_conn())).collect();
        // `service_tcp` removes a batch from the highest id down.
        ids.sort_unstable_by(|a, b| b.cmp(a));
        for id in ids.drain(..1023) {
            assert!(slab.remove(id).is_some());
        }
        assert_eq!(slab.len(), 1);
        assert_eq!(slab.iter_mut().count(), 1);
        assert_eq!(
            slab.slots.len(),
            1,
            "empty slots of the burst are still scanned"
        );
        assert!(slab.remove(0).is_some());
    }

    fn tagged_conn(tag: u8) -> TcpConn {
        let mut conn = test_conn();
        conn.pending.push_back(bytes::Bytes::from(vec![tag]));
        conn
    }

    #[test]
    fn conn_slab_batch_removal_keeps_the_untouched_connections() {
        let mut slab = ConnSlab::new();
        for tag in 0..8 {
            slab.insert(tagged_conn(tag));
        }
        // `service_tcp` collects ids while iterating and removes them after;
        // it removes the highest first so `swap_remove` never shifts an id
        // that is still queued.
        let mut remove = vec![2usize, 5, 0, 7];
        remove.sort_unstable_by(|a, b| b.cmp(a));
        for id in remove {
            assert!(slab.remove(id).is_some());
        }
        let mut left: Vec<u8> = slab
            .iter_mut()
            .map(|(_, conn)| conn.pending[0][0])
            .collect();
        left.sort_unstable();
        assert_eq!(left, [1, 3, 4, 6]);
    }

    /// Minimal IPv4 + TCP SYN: enough for `l4_info` to classify it.
    fn tcp_syn_packet(dst_port: u16) -> Packet {
        let mut bytes = [0u8; 40];
        bytes[0] = 0x45;
        bytes[2..4].copy_from_slice(&40u16.to_be_bytes());
        bytes[8] = 64;
        bytes[9] = 6;
        bytes[12..16].copy_from_slice(&[10, 0, 0, 1]);
        bytes[16..20].copy_from_slice(&[10, 0, 0, 2]);
        bytes[20..22].copy_from_slice(&1234u16.to_be_bytes());
        bytes[22..24].copy_from_slice(&dst_port.to_be_bytes());
        bytes[32] = 5 << 4;
        bytes[33] = 0x02; // SYN, no ACK
        Packet {
            buf: BytesMut::from(&bytes[..]),
            len: bytes.len(),
        }
    }

    #[test]
    fn listener_cap_covers_one_rx_batch() {
        // The idle pool is the configured backlog...
        assert_eq!(super::listener_cap(64, 3), 64);
        // ...but a queued burst is served whatever the configuration says:
        // the desktop divides the backlog over shards while the batch stays.
        assert_eq!(super::listener_cap(16, 64), 64);
        assert_eq!(super::listener_cap(2, 8), 8);
    }

    #[test]
    fn queued_syn_ports_sees_reassembled_packets() {
        let mut assembled = VecDeque::new();
        assembled.push_back(tcp_syn_packet(443));
        // A SYN reassembled from fragments is only in `assembled`; a scan
        // that misses it trims the listener the handshake needs.
        assert_eq!(queued_syn_ports(&VecDeque::new(), &assembled), vec![443]);

        let mut front = VecDeque::new();
        front.push_back(tcp_syn_packet(443));
        assembled.push_back(tcp_syn_packet(8443));
        assert_eq!(queued_syn_ports(&front, &assembled), vec![443, 8443]);
        assert_eq!(
            queued_syn_counts(&front, &assembled),
            vec![(443, 2), (8443, 1)]
        );
    }

    #[test]
    fn packet_exposes_only_its_length() {
        let mut buf = BytesMut::with_capacity(8);
        buf.resize(8, 0xAA);
        let packet = Packet { buf, len: 3 };
        assert_eq!(packet.as_ref(), &[0xAA; 3]);
        assert_eq!(&*packet, &[0xAA; 3]);
    }

    use std::io;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    use tokio::io::AsyncWrite;
    use tokio::sync::watch;

    use super::{
        IPPROTO_FRAGMENT, IPPROTO_TCP, IPPROTO_UDP, PacingConfig, StatsInner, WriteShaper, is_udp,
        write_batch, write_task,
    };

    /// Async writer that charges a fixed service time per packet.
    struct SlowWriter {
        service: std::time::Duration,
        stamps: Vec<std::time::Instant>,
    }

    impl AsyncWrite for SlowWriter {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.stamps.push(std::time::Instant::now());
            std::thread::sleep(self.service);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// Async writer that accepts everything immediately.
    struct FastWriter;

    impl AsyncWrite for FastWriter {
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

    fn packet_batch(count: usize, len: usize) -> Vec<Packet> {
        (0..count)
            .map(|_| {
                let mut buf = BytesMut::with_capacity(len);
                buf.resize(len, 0);
                Packet { buf, len }
            })
            .collect()
    }

    #[tokio::test]
    async fn pacing_spaces_writes_on_a_slow_device() {
        let mut writer = SlowWriter {
            service: std::time::Duration::from_millis(1),
            stamps: Vec::new(),
        };
        // A whole write batch: enough packets that the rate EWMA cannot hide
        // the device rate.
        let batch = packet_batch(32, 1000);
        let config = PacingConfig::enabled()
            .with_mtu(1000)
            .with_initial_rate(300_000);
        let mut shaper = WriteShaper::new(config, std::time::Instant::now());
        write_batch(&mut writer, &batch, Some(&mut shaper))
            .await
            .expect("write");
        assert_eq!(writer.stamps.len(), 32);
        assert!(shaper.waits > 0, "{shaper:?}");
    }

    #[tokio::test]
    async fn pacing_skips_udp_datagrams() {
        // A minimal IPv4 header: version/IHL, protocol. The shaper only needs
        // the protocol to classify, not a valid checksum.
        fn ipv4(protocol: u8, len: usize) -> Packet {
            let mut buf = BytesMut::zeroed(len);
            buf[0] = 0x45;
            buf[9] = protocol;
            Packet { buf, len }
        }

        let udp = ipv4(IPPROTO_UDP, 1000);
        let tcp = ipv4(IPPROTO_TCP, 1000);
        assert!(is_udp(udp.as_ref()));
        assert!(!is_udp(tcp.as_ref()));
        let mut v6 = BytesMut::zeroed(40);
        v6[0] = 0x60;
        v6[6] = IPPROTO_UDP;
        assert!(is_udp(&v6));
        v6[6] = IPPROTO_TCP;
        assert!(!is_udp(&v6));
        // A fragment of a UDP datagram: the fragment header names UDP.
        let mut v6_fragment = BytesMut::zeroed(48);
        v6_fragment[0] = 0x60;
        v6_fragment[6] = IPPROTO_FRAGMENT;
        v6_fragment[40] = IPPROTO_UDP;
        assert!(is_udp(&v6_fragment));
        v6_fragment[40] = IPPROTO_TCP;
        assert!(!is_udp(&v6_fragment));
        // A whole write batch of TCP segments behind one datagram: enough
        // that the rate EWMA cannot hide the device rate.
        let mut batch = vec![udp, tcp];
        batch.extend(packet_batch(31, 1000));

        let mut writer = SlowWriter {
            service: std::time::Duration::from_millis(1),
            stamps: Vec::new(),
        };
        let config = PacingConfig::enabled()
            .with_mtu(1000)
            .with_initial_rate(300_000);
        let mut shaper = WriteShaper::new(config, std::time::Instant::now());
        write_batch(&mut writer, &batch, Some(&mut shaper))
            .await
            .expect("write");
        // Every packet is written; only the TCP ones are shaped.
        assert_eq!(writer.stamps.len(), 33);
        assert_eq!(shaper.packets, 32, "{shaper:?}");
        assert!(shaper.waits > 0, "{shaper:?}");
    }

    #[tokio::test]
    async fn pacing_off_never_waits() {
        let mut writer = SlowWriter {
            service: std::time::Duration::from_millis(1),
            stamps: Vec::new(),
        };
        let batch = packet_batch(32, 1000);
        let config = PacingConfig::disabled()
            .with_mtu(1000)
            .with_initial_rate(300_000);
        let mut shaper = WriteShaper::new(config, std::time::Instant::now());
        write_batch(&mut writer, &batch, Some(&mut shaper))
            .await
            .expect("write");
        assert_eq!(writer.stamps.len(), 32);
        assert_eq!(shaper.waits, 0, "{shaper:?}");
    }

    #[tokio::test]
    async fn pacing_does_not_delay_a_fast_device() {
        let mut writer = FastWriter;
        let batch = packet_batch(2, 1000);
        let config = PacingConfig::enabled()
            .with_mtu(1000)
            .with_initial_rate(1_000_000);
        let mut shaper = WriteShaper::new(config, std::time::Instant::now());
        write_batch(&mut writer, &batch, Some(&mut shaper))
            .await
            .expect("write");
        assert_eq!(shaper.waits, 0);
        assert_eq!(shaper.packets, 2);
    }

    #[tokio::test]
    async fn shutdown_interrupts_a_pacing_wait() {
        let ring = Arc::new(PacketRing::new(4, 2048));
        let mut free = Vec::new();
        ring.take_free_into(&mut free, 4);
        let mut batch: Vec<Packet> = free
            .drain(..)
            .map(|buf| Packet { buf, len: 1500 })
            .collect();
        ring.publish(&mut batch);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let config = PacingConfig::enabled().with_mtu(1500).with_initial_rate(1);
        let task = tokio::spawn(write_task(
            FastWriter,
            ring,
            Arc::new(StatsInner::default()),
            shutdown_rx,
            config,
            64,
        ));
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        shutdown_tx.send(true).expect("shutdown");
        tokio::time::timeout(std::time::Duration::from_secs(1), task)
            .await
            .expect("writer did not stop while pacing")
            .expect("join")
            .expect("write task");
    }

    #[test]
    fn fresh_socket_gets_the_stack_tcp_policy() {
        let mut socket = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; 1024]),
            tcp::SocketBuffer::new(vec![0; 1024]),
        );
        configure_tcp_socket(&mut socket);
        assert_eq!(socket.ack_delay(), None, "delayed ACK must be off");
        assert!(!socket.nagle_enabled(), "Nagle must be off");
        assert_eq!(
            socket.keep_alive(),
            Some(SmolDuration::from_secs(TCP_KEEP_ALIVE_SECS))
        );
        assert_eq!(socket.congestion_control(), tcp::CongestionControl::None);
        assert_eq!(
            socket.timeout(),
            Some(SmolDuration::from_secs(TCP_IDLE_TIMEOUT_SECS))
        );
    }

    /// Feeds one rate window of `rate` bytes/s and records one downstream
    /// residence, then ticks the estimator.
    fn feed_window(
        window: &mut WindowEstimator,
        probe: &ResidenceProbe,
        now: &mut Instant,
        rate: u64,
        residence: std::time::Duration,
        config: Option<BufferAutotune>,
        live: usize,
    ) {
        let moved = (u128::from(rate) * PATH_RATE_WINDOW.as_nanos() / 1_000_000_000) as usize;
        // Spread over the window, as a real transfer would.
        for step in 1..=10 {
            window.observe_bytes(*now + PATH_RATE_WINDOW * step / 10, moved / 10);
        }
        if !residence.is_zero() {
            probe.record(residence);
        }
        *now += PATH_RATE_WINDOW;
        window.tick(*now, config, live);
    }

    fn probe_and_window(initial: usize) -> (Arc<ResidenceProbe>, WindowEstimator, Instant) {
        let now = Instant::now();
        let probe = Arc::new(ResidenceProbe::default());
        let window = WindowEstimator::new(now, initial, Arc::clone(&probe));
        (probe, window, now)
    }

    #[test]
    fn default_batch_and_ring_sizes_are_the_measured_ones() {
        // T347: the defaults are the values the benches actually measured
        // (docs/bench/tun-buffer-sizing.md); the GSO shrink lives in the
        // desktop TUN configuration, not here, so Android/plain keep these.
        let config = super::StackConfig::default();
        assert_eq!(config.batch, super::RX_BATCH);
        assert_eq!(config.batch, 64);
        assert_eq!(config.rx_ring_slots, super::RX_RING_SLOTS);
        assert_eq!(config.tx_ring_slots, super::TX_RING_SLOTS);
    }

    #[test]
    fn window_starts_at_the_floor_without_evidence() {
        // The model is 2*rate*residence: with no measurement the target is
        // the measured floor, not the configured ceiling (T424: 1000 open
        // connections without traffic held the whole growth budget).
        let (_probe, window, _now) = probe_and_window(TCP_SOCKET_BUF);
        assert_eq!(window.target(), TCP_SOCKET_BUF_MIN);
    }

    #[test]
    fn window_follows_downstream_residence() {
        let config = Some(BufferAutotune {
            max: 2 * 1024 * 1024,
            growth_budget: 64 * 1024 * 1024,
        });
        let rate = 20 * 1024 * 1024;
        let (probe, mut window, mut now) = probe_and_window(TCP_SOCKET_BUF);
        feed_window(
            &mut window,
            &probe,
            &mut now,
            rate,
            std::time::Duration::from_millis(1),
            config,
            1,
        );
        let short = window.target();
        // A longer downstream residence needs a larger window to cover it.
        feed_window(
            &mut window,
            &probe,
            &mut now,
            rate,
            std::time::Duration::from_millis(16),
            config,
            1,
        );
        assert!(
            window.target() > short,
            "residence did not grow the window: {short} -> {}",
            window.target()
        );
    }

    #[test]
    fn window_is_clamped_to_the_measured_curve() {
        let config = Some(BufferAutotune::default());
        // A huge rate and residence cannot exceed the ceiling.
        let (probe, mut window, mut now) = probe_and_window(TCP_SOCKET_BUF);
        feed_window(
            &mut window,
            &probe,
            &mut now,
            10 * 1024 * 1024 * 1024,
            std::time::Duration::from_secs(10),
            config,
            1,
        );
        assert_eq!(window.target(), TCP_SOCKET_BUF_MAX);
        // A trickle cannot go below the floor.
        let (probe, mut window, mut now) = probe_and_window(TCP_SOCKET_BUF);
        feed_window(
            &mut window,
            &probe,
            &mut now,
            1024,
            std::time::Duration::from_micros(1),
            config,
            1,
        );
        assert_eq!(window.target(), TCP_SOCKET_BUF_MIN);
    }

    #[test]
    fn window_is_capped_by_the_memory_budget_share() {
        let config = Some(BufferAutotune {
            max: 2 * 1024 * 1024,
            growth_budget: 1024 * 1024,
        });
        let (probe, mut window, mut now) = probe_and_window(TCP_SOCKET_BUF);
        // 1 MiB over 64 sockets = 8 KiB per direction.
        feed_window(
            &mut window,
            &probe,
            &mut now,
            1024 * 1024 * 1024,
            std::time::Duration::from_secs(1),
            config,
            64,
        );
        assert_eq!(window.target(), 8 * 1024);
    }

    #[test]
    fn window_keeps_its_target_without_a_residence_sample() {
        let config = Some(BufferAutotune::default());
        let (probe, mut window, mut now) = probe_and_window(TCP_SOCKET_BUF);
        feed_window(
            &mut window,
            &probe,
            &mut now,
            100 * 1024 * 1024,
            std::time::Duration::ZERO,
            config,
            1,
        );
        // No completed residence: no evidence to grow on, so the socket keeps
        // the measured floor it started with.
        assert_eq!(window.target(), TCP_SOCKET_BUF_MIN);
    }

    #[test]
    fn window_is_inert_when_autotuning_is_off() {
        let (probe, mut window, mut now) = probe_and_window(TCP_SOCKET_BUF);
        feed_window(
            &mut window,
            &probe,
            &mut now,
            100 * 1024 * 1024,
            std::time::Duration::from_millis(10),
            None,
            1,
        );
        assert_eq!(window.target(), TCP_SOCKET_BUF_MIN);
    }

    #[test]
    fn window_shrinks_to_the_floor_when_nothing_drains() {
        let config = Some(BufferAutotune::default());
        let (probe, mut window, mut now) = probe_and_window(TCP_SOCKET_BUF);
        feed_window(
            &mut window,
            &probe,
            &mut now,
            100 * 1024 * 1024,
            std::time::Duration::from_millis(1),
            config,
            1,
        );
        assert_eq!(window.target(), TCP_SOCKET_BUF);
        // Downstream stopped consuming: no bytes handed over for a window.
        // The window is not evidence for growth, it is backpressure.
        now += PATH_RATE_WINDOW;
        window.tick(now, config, 1);
        assert_eq!(window.target(), TCP_SOCKET_BUF_MIN);
    }

    #[test]
    fn short_connections_cap_the_autotuned_window() {
        let config = Some(BufferAutotune::default());
        let (probe, mut window, mut now) = probe_and_window(TCP_SOCKET_BUF);
        // A fast path with a long downstream residence pins the target at the
        // ceiling, exactly what the bulk phase leaves behind.
        feed_window(
            &mut window,
            &probe,
            &mut now,
            10 * 1024 * 1024 * 1024,
            std::time::Duration::from_secs(10),
            config,
            1,
        );
        assert_eq!(window.target(), TCP_SOCKET_BUF_MAX);
        assert_eq!(window.connection_cap(now, 0), usize::MAX, "no history yet");
        // Short connections moved 1 KiB each: a window beyond the floor
        // cannot be filled by the next one, whatever the estimate says.
        for _ in 0..CONN_SAMPLES {
            window.observe_closed(now, std::time::Duration::from_millis(1), 1024);
        }
        assert_eq!(window.connection_cap(now, 0), TCP_SOCKET_BUF_MIN);
        // A live connection that moved like a bulk transfer lifts the cap.
        assert_eq!(window.connection_cap(now, 1), usize::MAX);
        // Stale samples stop describing the workload.
        let later = now + CONN_SAMPLE_FRESH + std::time::Duration::from_secs(1);
        assert_eq!(window.connection_cap(later, 0), usize::MAX);
    }

    #[test]
    fn a_few_long_connections_do_not_flip_the_short_median() {
        let (_, mut window, now) = probe_and_window(TCP_SOCKET_BUF);
        for _ in 0..CONN_SAMPLES {
            window.observe_closed(now, std::time::Duration::from_millis(1), 1024);
        }
        // A bulk phase ends with a handful of long completions; the ring must
        // still read as short-dominated.
        for _ in 0..CONN_SAMPLES / 4 {
            window.observe_closed(now, std::time::Duration::from_secs(1), 64 * 1024 * 1024);
        }
        assert_eq!(window.connection_cap(now, 0), TCP_SOCKET_BUF_MIN);
        // Enough long completions flip the median: no more cap.
        for _ in 0..CONN_SAMPLES / 2 + 1 {
            window.observe_closed(now, std::time::Duration::from_secs(1), 64 * 1024 * 1024);
        }
        assert_eq!(window.connection_cap(now, 0), usize::MAX);
    }

    #[test]
    fn bulk_connections_keep_the_window_uncapped() {
        let (_, mut window, now) = probe_and_window(TCP_SOCKET_BUF);
        for _ in 0..CONN_SAMPLES {
            window.observe_closed(now, std::time::Duration::from_secs(1), 32 * 1024 * 1024);
        }
        assert_eq!(window.connection_cap(now, 0), usize::MAX);
    }

    #[test]
    fn residence_probe_takes_the_max_and_resets() {
        let probe = ResidenceProbe::default();
        assert_eq!(probe.take(), None);
        probe.record(std::time::Duration::from_millis(1));
        probe.record(std::time::Duration::from_millis(3));
        assert_eq!(probe.take(), Some(std::time::Duration::from_millis(3)));
        assert_eq!(probe.take(), None, "a take drains the window");
    }

    #[tokio::test]
    async fn budget_permit_records_its_lifetime() {
        use tokio::sync::Semaphore;

        let budget = Arc::new(Semaphore::new(1));
        let probe = Arc::new(ResidenceProbe::default());
        let permit = Arc::clone(&budget)
            .try_acquire_many_owned(1)
            .expect("budget");
        let held = BudgetPermit {
            _permit: permit,
            _memory: crate::memory::ledger().charge("tcp-stream", 1),
            wake: Arc::new(Notify::new()),
            queued_at: std::time::Instant::now() - std::time::Duration::from_millis(5),
            residence: Arc::clone(&probe),
        };
        drop(held);
        let waited = probe.take().expect("residence recorded");
        assert!(waited >= std::time::Duration::from_millis(5), "{waited:?}");
        assert_eq!(budget.available_permits(), 1, "the space is free again");
    }

    #[test]
    fn buffer_budget_halves_instead_of_dropping_to_the_floor() {
        let growth_budget = 32 * 1024 * 1024;
        let big = 2 * 1024 * 1024;
        // Room left: the target is granted.
        assert_eq!(
            budgeted_buffer(big, 0, growth_budget, TCP_SOCKET_BUF_MIN),
            big
        );
        // The last socket that fits is still granted...
        let fits = growth_budget - 2 * big;
        assert_eq!(
            budgeted_buffer(big, fits, growth_budget, TCP_SOCKET_BUF_MIN),
            big
        );
        // ...one byte more and it halves, then keeps halving.
        assert_eq!(
            budgeted_buffer(big, fits + 1, growth_budget, TCP_SOCKET_BUF_MIN),
            big / 2
        );
        let half = growth_budget - big;
        assert_eq!(
            budgeted_buffer(big, half + 1, growth_budget, TCP_SOCKET_BUF_MIN),
            big / 4
        );
        // An exhausted budget never denies the minimum window.
        assert_eq!(
            budgeted_buffer(big, 64 * 1024 * 1024, growth_budget, TCP_SOCKET_BUF_MIN),
            TCP_SOCKET_BUF_MIN
        );
    }

    #[test]
    fn socket_buffer_total_is_bounded_by_growth_budget_plus_floors() {
        // The documented bound: the growth budget is spent by sockets at the
        // 2 MiB target (32 MiB for both directions), every other socket gets
        // the measured 64 KiB floor. 159 MiB, not 32 MiB.
        let growth_budget = 32 * 1024 * 1024;
        let big = 2 * 1024 * 1024;
        let mut granted = 0usize;
        for _ in 0..1024 {
            granted += 2 * budgeted_buffer(big, granted, growth_budget, TCP_SOCKET_BUF_MIN);
        }
        assert_eq!(granted, 32 * 1024 * 1024 + 1016 * 2 * TCP_SOCKET_BUF_MIN);
        assert!(granted <= growth_budget + 2 * TCP_SOCKET_BUF_MIN * 1024);
    }

    #[test]
    fn regime_memory_budget_covers_the_socket_bound() {
        // `RegimeParams::memory_budget` must be the real worst case of the
        // stack it configures, not the growth budget alone (T321 P1): run the
        // same granting loop the stack runs, with the regime's config.
        use crate::regime::{DeviceClass, Regime};
        for device in DeviceClass::ALL {
            let params = Regime::baseline(device).params();
            let mut config = crate::stack::StackConfig::default();
            params.apply_to_stack(&mut config);
            let autotune = config.tcp_buffer_autotune.expect("regime sets autotune");
            let floor = TCP_SOCKET_BUF_MIN.min(autotune.max);
            let mut granted = 0usize;
            for _ in 0..config.max_tcp_sockets {
                granted +=
                    2 * budgeted_buffer(autotune.max, granted, autotune.growth_budget, floor);
            }
            assert!(
                granted + config.stream_budget <= params.memory_budget(),
                "{device:?}: sockets {granted} + streams {} exceed budget {}",
                config.stream_budget,
                params.memory_budget()
            );
        }
    }
}
