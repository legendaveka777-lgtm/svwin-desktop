//! WireGuard as an L3 tunnel.
//!
//! WireGuard is not a proxy protocol: it has no `connect(host:port)`. It takes
//! whole IP packets, encrypts them into UDP datagrams and returns IP packets
//! from the peer. The tunnel therefore exposes packet-level operations
//! ([`WireGuardTunnel::encapsulate`], [`WireGuardTunnel::decapsulate`]) instead
//! of a byte stream; the router decides which IP packets go into it.
//!
//! The Noise handshake, session keys, replay window and the WireGuard timers
//! live in [`gotatun`] (the Mullvad fork of boringtun, MPL-2.0). This module
//! owns the UDP socket, cryptokey routing by `allowed_ips` in both directions,
//! the MTU checks and the translation between the crate's packet types and
//! plain byte vectors. [`WireGuardTunnel::update_timers`] drives the crate
//! timers and reports what the caller has to do (send a datagram, expect a
//! rekey, ...); [`WireGuardTunnel::next_timeout`] is a scheduling hint for
//! when to call it again. It never returns a zero timeout for idle state: a
//! caller that sleeps on it cannot busy-loop.
//!
//! The socket is protected with `VpnService.protect()` through
//! [`SharedProtector`] right after it is created, exactly like DNS upstream
//! sockets: otherwise WireGuard's own UDP traffic would loop back into the TUN.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::BytesMut;
use gotatun::noise::errors::WireGuardError;
use gotatun::noise::index_table::IndexTable;
use gotatun::noise::rate_limiter::RateLimiter;
use gotatun::noise::{Tunn, TunnResult};
use gotatun::packet::{Packet, WgKind};
use gotatun::x25519::{PublicKey, StaticSecret};
use thiserror::Error;
use tokio::net::UdpSocket;
use zeroize::Zeroizing;

use crate::protect::{ProtectError, SharedProtector};

/// A CIDR block, as used by WireGuard `allowed_ips`.
pub type IpNet = ip_network::IpNetwork;

/// Conservative default MTU for a 1500-byte path.
///
/// 1500 minus an IPv6 outer header (40), UDP (8) and WireGuard's 32-byte data
/// overhead leaves 1420; the same value is safe behind IPv4.
pub const DEFAULT_MTU: u16 = 1420;

/// Handshake rate limit of one peer, matching the crate's own device defaults.
const HANDSHAKE_RATE_LIMIT: u64 = 100;

/// Local session indices kept per peer for inbound routing.
///
/// gotatun keeps at most 8 sessions in its ring, so older indices cannot
/// receive data anymore.
const MAX_TRACKED_INDICES: usize = 8;

/// Smallest delay `next_timeout` may report for work that is already due.
///
/// Returning zero there would spin: `update_timers` can legitimately produce
/// nothing for a few more milliseconds (handshake retry jitter).
const MIN_POLL: Duration = Duration::from_millis(10);

// Scheduling hints mirroring the WireGuard timers that gotatun keeps
// internally (whitepaper §6.5). They are only used by `next_timeout`, never to
// drive the protocol itself.
const REKEY_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_JITTER: Duration = Duration::from_millis(333);
const REKEY_AFTER_TIME: Duration = Duration::from_secs(120);
const KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(10);
const REJECT_AFTER_TIME: Duration = Duration::from_secs(180);

/// A 32-byte secret (private or preshared key).
///
/// `Debug` never prints the bytes, and the memory is zeroed when the value is
/// dropped.
#[derive(Clone)]
pub struct SecretBytes(Zeroizing<[u8; 32]>);

impl SecretBytes {
    /// Wraps raw key bytes.
    pub fn new(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Borrows the key material.
    pub fn expose(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretBytes([redacted])")
    }
}

/// One WireGuard peer.
#[derive(Clone, Debug)]
pub struct WgPeer {
    /// Peer static public key.
    pub public_key: [u8; 32],
    /// Optional preshared key for an extra symmetric layer.
    pub preshared_key: Option<SecretBytes>,
    /// UDP address of the peer.
    pub endpoint: SocketAddr,
    /// Which IPs are routed to and accepted from this peer; empty means none.
    pub allowed_ips: Vec<IpNet>,
    /// Persistent keepalive interval in seconds; 0 disables it.
    pub keepalive: u16,
}

/// Configuration of a WireGuard L3 tunnel.
#[derive(Clone, Debug)]
pub struct WireGuardConfig {
    /// Local static private key.
    pub private_key: SecretBytes,
    /// Peers; at least one is required.
    pub peers: Vec<WgPeer>,
    /// IP MTU of the tunnel (payload packets above it are rejected).
    pub mtu: u16,
}

impl WireGuardConfig {
    /// Creates a configuration.
    pub fn new(private_key: SecretBytes, peers: Vec<WgPeer>, mtu: u16) -> Self {
        Self {
            private_key,
            peers,
            mtu,
        }
    }
}

/// Errors of the WireGuard tunnel.
#[derive(Debug, Error)]
pub enum WgError {
    /// No peer was configured.
    #[error("WireGuard needs at least one peer")]
    NoPeers,
    /// The MTU is zero.
    #[error("WireGuard MTU must be positive")]
    ZeroMtu,
    /// The IP packet does not fit into the tunnel MTU.
    #[error("IP packet of {len} bytes exceeds WireGuard MTU {mtu}")]
    PacketTooLarge {
        /// Packet length.
        len: usize,
        /// Configured MTU.
        mtu: u16,
    },
    /// No peer's `allowed_ips` covers the destination.
    #[error("no WireGuard peer routes {0}")]
    NoRoute(IpAddr),
    /// The input is not a well-formed IP packet.
    #[error("malformed IP packet")]
    MalformedIpPacket,
    /// The input is not a well-formed WireGuard datagram.
    #[error("malformed WireGuard datagram")]
    MalformedDatagram,
    /// The datagram belongs to no session this tunnel knows about.
    #[error("WireGuard datagram belongs to no known session")]
    UnknownSession,
    /// The WireGuard protocol state rejected the packet.
    #[error("WireGuard protocol error: {0:?}")]
    Protocol(WireGuardError),
    /// Peer index is out of range.
    #[error("peer index {0} is out of range")]
    InvalidPeer(usize),
    /// The UDP socket could not be protected from the tunnel.
    #[error("socket protection failed: {0}")]
    Protect(#[from] ProtectError),
    /// UDP socket error.
    #[error("UDP socket error: {0}")]
    Io(#[from] std::io::Error),
}

/// Work item produced by [`WireGuardTunnel::update_timers`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TimerAction {
    /// Send `datagram` to the endpoint of peer `peer`.
    Send {
        /// Peer index.
        peer: usize,
        /// UDP payload.
        datagram: Vec<u8>,
    },
    /// A handshake retry was sent because no session exists yet.
    HandshakeRetry {
        /// Peer index.
        peer: usize,
    },
    /// A new handshake was sent because the current session is old.
    Rekey {
        /// Peer index.
        peer: usize,
    },
    /// A keepalive data packet was sent.
    Keepalive {
        /// Peer index.
        peer: usize,
    },
    /// The session expired; traffic must trigger a new handshake.
    Expired {
        /// Peer index.
        peer: usize,
    },
}

struct PeerState {
    tunn: Tunn,
    endpoint: SocketAddr,
    allowed_ips: Vec<IpNet>,
    keepalive: u16,
    /// Earliest time the handshake should be retried, for `next_timeout`.
    ///
    /// Independent of the session state: an intermediate `update_timers` call
    /// must not cancel a retry of an in-flight rekey.
    handshake_retry_at: Option<Instant>,
    /// Last successfully decrypted inbound packet (data or keepalive).
    last_rx: Option<Instant>,
    /// Last datagram we emitted (data, keepalive or handshake).
    last_tx: Option<Instant>,
}

/// A WireGuard L3 tunnel over one protected UDP socket.
pub struct WireGuardTunnel {
    socket: UdpSocket,
    /// Whether the socket is IPv6 (then IPv4 endpoints are sent mapped).
    socket_is_v6: bool,
    peers: Vec<PeerState>,
    mtu: u16,
    /// Datagrams generated while processing input, drained by `update_timers`.
    pending: VecDeque<(usize, Vec<u8>)>,
    /// Local session indices of our handshakes, for inbound peer routing.
    index_to_peer: HashMap<u32, usize>,
    /// Latest handshake-init index per peer, awaiting a response.
    ///
    /// Retries allocate a fresh index every 5 s; only the newest one can be
    /// answered (gotatun tracks a single handshake state), so it replaces the
    /// previous entry instead of growing a ring.
    handshake_index: Vec<Option<u32>>,
    /// Per-peer ring of established session indices, mirroring gotatun's
    /// session ring.
    peer_indices: Vec<VecDeque<u32>>,
    /// Inbound packets dropped by the `allowed_ips`/MTU checks.
    inbound_dropped: u64,
    /// Something happened that needs `update_timers` soon.
    wake: bool,
    last_now: Instant,
}

impl fmt::Debug for WireGuardTunnel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WireGuardTunnel")
            .field("local_addr", &self.socket.local_addr().ok())
            .field("peers", &self.peers.len())
            .field("mtu", &self.mtu)
            .field("inbound_dropped", &self.inbound_dropped)
            .finish()
    }
}

impl WireGuardTunnel {
    /// Creates the UDP socket, protects it and initialises one Noise state per
    /// peer.
    ///
    /// # Errors
    ///
    /// [`WgError::NoPeers`], [`WgError::ZeroMtu`], [`WgError::Protect`] or
    /// [`WgError::Io`] when the socket cannot be created.
    pub async fn new(config: WireGuardConfig, protector: SharedProtector) -> Result<Self, WgError> {
        if config.peers.is_empty() {
            return Err(WgError::NoPeers);
        }
        if config.mtu == 0 {
            return Err(WgError::ZeroMtu);
        }

        // One socket for all peers: IPv6 if any endpoint needs it (Linux and
        // Android sockets are dual-stack by default, IPv4 endpoints are then
        // sent as v4-mapped v6 addresses), IPv4 otherwise.
        let bind = if config.peers.iter().any(|peer| peer.endpoint.is_ipv6()) {
            SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
        } else {
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
        };
        let socket = UdpSocket::bind(bind).await?;
        protector.protect(socket.as_raw_fd())?;
        let socket_is_v6 = socket.local_addr()?.is_ipv6();

        let private = StaticSecret::from(*config.private_key.expose());
        let own_public = PublicKey::from(&private);
        let index_table = IndexTable::from_os_rng();
        let mut peers = Vec::with_capacity(config.peers.len());
        for peer in config.peers {
            let rate_limiter = Arc::new(RateLimiter::new(&own_public, HANDSHAKE_RATE_LIMIT));
            let tunn = Tunn::new(
                private.clone(),
                PublicKey::from(peer.public_key),
                peer.preshared_key.as_ref().map(|key| *key.expose()),
                (peer.keepalive > 0).then_some(peer.keepalive),
                index_table.clone(),
                rate_limiter,
            );
            peers.push(PeerState {
                tunn,
                endpoint: peer.endpoint,
                allowed_ips: peer.allowed_ips,
                keepalive: peer.keepalive,
                handshake_retry_at: None,
                last_rx: None,
                last_tx: None,
            });
        }

        let peer_indices = vec![VecDeque::new(); peers.len()];
        Ok(Self {
            socket,
            socket_is_v6,
            peers,
            mtu: config.mtu,
            pending: VecDeque::new(),
            index_to_peer: HashMap::new(),
            handshake_index: vec![None; peer_indices.len()],
            peer_indices,
            inbound_dropped: 0,
            wake: false,
            last_now: Instant::now(),
        })
    }

    /// Local UDP address of the tunnel.
    ///
    /// # Errors
    ///
    /// [`WgError::Io`] when the socket has no address.
    pub fn local_addr(&self) -> Result<SocketAddr, WgError> {
        Ok(self.socket.local_addr()?)
    }

    /// Endpoint of peer `peer`.
    ///
    /// # Errors
    ///
    /// [`WgError::InvalidPeer`] when the index is out of range.
    pub fn peer_endpoint(&self, peer: usize) -> Result<SocketAddr, WgError> {
        self.peers
            .get(peer)
            .map(|state| state.endpoint)
            .ok_or(WgError::InvalidPeer(peer))
    }

    /// MTU of the tunnel.
    pub fn mtu(&self) -> u16 {
        self.mtu
    }

    /// Inbound packets dropped so far (source outside `allowed_ips`, bad IP
    /// header or larger than the MTU).
    pub fn inbound_dropped(&self) -> u64 {
        self.inbound_dropped
    }

    /// Sends a datagram to the endpoint of peer `peer`.
    ///
    /// # Errors
    ///
    /// [`WgError::InvalidPeer`] or [`WgError::Io`].
    pub async fn send_to(&self, peer: usize, datagram: &[u8]) -> Result<(), WgError> {
        let endpoint = udp_target(self.peer_endpoint(peer)?, self.socket_is_v6);
        self.socket.send_to(datagram, endpoint).await?;
        Ok(())
    }

    /// Receives one UDP datagram.
    ///
    /// # Errors
    ///
    /// [`WgError::Io`].
    pub async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr), WgError> {
        let (len, addr) = self.socket.recv_from(buf).await?;
        Ok((len, addr))
    }

    /// Encrypts one IP packet for the peer that routes its destination.
    ///
    /// Returns `Some(datagram)` when there is something to send. Returns
    /// `None` when no session exists yet: a handshake is triggered and its
    /// datagram is queued for [`Self::update_timers`], which the caller must
    /// poll. The IP packet itself is dropped in that case (WireGuard runs over
    /// UDP; the upper layer retransmits).
    ///
    /// # Errors
    ///
    /// [`WgError::PacketTooLarge`], [`WgError::MalformedIpPacket`] or
    /// [`WgError::NoRoute`].
    pub fn encapsulate(&mut self, ip_packet: &[u8]) -> Result<Option<Vec<u8>>, WgError> {
        if ip_packet.len() > usize::from(self.mtu) {
            return Err(WgError::PacketTooLarge {
                len: ip_packet.len(),
                mtu: self.mtu,
            });
        }
        let destination = destination(ip_packet)?;
        let peer = self
            .peer_for(destination)
            .ok_or(WgError::NoRoute(destination))?;

        let now = Instant::now();
        let packet = Packet::from_bytes(BytesMut::from(ip_packet));
        let (datagram, handshake) = {
            let state = &mut self.peers[peer];
            match state.tunn.encapsulate_with_session(packet) {
                Ok(data) => (Some(data.into_bytes().to_vec()), None),
                Err(_) => (
                    None,
                    state
                        .tunn
                        .format_handshake_initiation(false)
                        .map(|init| (init.sender_idx.get(), init.into_bytes().to_vec())),
                ),
            }
        };
        if let Some((index, bytes)) = handshake {
            self.record_handshake_index(peer, index);
            self.pending.push_back((peer, bytes));
            self.peers[peer].handshake_retry_at = Some(now + REKEY_TIMEOUT + MAX_JITTER);
            self.wake = true;
        } else if datagram.is_some() {
            self.peers[peer].last_tx = Some(now);
            self.wake = true;
        }
        Ok(datagram)
    }

    /// Decrypts one UDP datagram from any peer.
    ///
    /// Returns `Some(ip_packet)` when the datagram carried data (keepalives are
    /// filtered out and yield `None`). Handshake responses and keepalives that
    /// have to go back on the wire are queued for [`Self::update_timers`].
    ///
    /// Inbound cryptokey routing is enforced: a decrypted packet is accepted
    /// only if its source address is covered by the `allowed_ips` of the peer
    /// that decrypted it.
    ///
    /// # Errors
    ///
    /// [`WgError::MalformedDatagram`] for non-WireGuard input,
    /// [`WgError::UnknownSession`] for a well-formed datagram of an unknown
    /// session, or [`WgError::Protocol`] when no peer accepts a handshake.
    pub fn decapsulate(&mut self, udp_payload: &[u8]) -> Result<Option<Vec<u8>>, WgError> {
        if udp_payload.is_empty() {
            return Err(WgError::MalformedDatagram);
        }
        let kind = parse_datagram(udp_payload)?;
        let receiver = match &kind {
            WgKind::HandshakeInit(_) => None,
            WgKind::HandshakeResp(packet) => Some(packet.receiver_idx.get()),
            WgKind::CookieReply(packet) => Some(packet.receiver_idx.get()),
            WgKind::Data(packet) => Some(packet.header.receiver_idx.get()),
        };
        if let Some(index) = receiver {
            let peer = self
                .index_to_peer
                .get(&index)
                .copied()
                .ok_or(WgError::UnknownSession)?;
            let is_response = matches!(&kind, WgKind::HandshakeResp(_));
            let is_handshake = is_response || matches!(&kind, WgKind::HandshakeInit(_));
            let result = self.handle_datagram(peer, kind);
            if result.is_ok() {
                if is_response {
                    // The initiator index is now a live session index: keep it
                    // routable for the whole session lifetime instead of
                    // letting the next retry replace it.
                    self.promote_handshake_index(peer);
                }
                if is_handshake {
                    // An accepted handshake supersedes any pending retry.
                    self.peers[peer].handshake_retry_at = None;
                }
            }
            return result;
        }

        // A handshake initiation carries no receiver index, so it can only be
        // matched by trying the peers. Stop at the first one that accepts it.
        let mut packet = Some(kind);
        let mut last_error = None;
        for peer in 0..self.peers.len() {
            let kind = match packet.take() {
                Some(kind) => kind,
                None => parse_datagram(udp_payload)?,
            };
            match self.handle_datagram(peer, kind) {
                Ok(outcome) => {
                    // An accepted handshake init supersedes any pending retry.
                    self.peers[peer].handshake_retry_at = None;
                    return Ok(outcome);
                }
                Err(error) => last_error = Some(error),
            }
        }
        Err(last_error.unwrap_or(WgError::MalformedDatagram))
    }

    /// Runs the WireGuard timers (handshake retry, rekey, keepalive) and
    /// returns queued and newly generated datagrams plus what they mean.
    ///
    /// `now` is the caller's clock and is used only for
    /// [`Self::next_timeout`]; the protocol timers themselves run inside the
    /// crate.
    pub fn update_timers(&mut self, now: Instant) -> Vec<TimerAction> {
        self.last_now = now;
        self.wake = false;
        let mut actions = Vec::new();
        while let Some((peer, datagram)) = self.pending.pop_front() {
            actions.push(TimerAction::Send { peer, datagram });
        }

        let mut new_handshakes = Vec::new();
        let mut new_sessions = Vec::new();
        let mut expired = Vec::new();
        for (index, state) in self.peers.iter_mut().enumerate() {
            let had_session = state.tunn.stats().0.is_some();
            match state.tunn.update_timers() {
                Ok(Some(kind)) => {
                    let handshake = matches!(&kind, WgKind::HandshakeInit(_));
                    let keepalive = matches!(&kind, WgKind::Data(packet) if packet.is_keepalive());
                    match &kind {
                        WgKind::HandshakeInit(packet) => {
                            new_handshakes.push((index, packet.sender_idx.get()));
                        }
                        WgKind::HandshakeResp(packet) => {
                            new_sessions.push((index, packet.sender_idx.get()));
                        }
                        _ => {}
                    }
                    actions.push(TimerAction::Send {
                        peer: index,
                        datagram: datagram_bytes(kind),
                    });
                    state.last_tx = Some(now);
                    if handshake {
                        state.handshake_retry_at = Some(now + REKEY_TIMEOUT + MAX_JITTER);
                        actions.push(if had_session {
                            TimerAction::Rekey { peer: index }
                        } else {
                            TimerAction::HandshakeRetry { peer: index }
                        });
                    } else if keepalive {
                        actions.push(TimerAction::Keepalive { peer: index });
                    }
                }
                Ok(None) => {}
                Err(_) => {
                    state.handshake_retry_at = None;
                    actions.push(TimerAction::Expired { peer: index });
                    expired.push(index);
                }
            }
        }
        for (peer, index) in new_handshakes {
            self.record_handshake_index(peer, index);
        }
        for (peer, index) in new_sessions {
            self.record_session_index(peer, index);
        }
        for peer in expired {
            self.clear_indices(peer);
        }
        actions
    }

    /// Hint for when [`Self::update_timers`] should be called next.
    ///
    /// `None` means there is no timer-driven work to do: the caller should
    /// wait for an external event (a new outbound packet or an inbound
    /// datagram). A zero duration is returned only when something is already
    /// queued, never for idle state, so sleeping on this value cannot
    /// busy-loop.
    pub fn next_timeout(&self) -> Option<Duration> {
        if self.wake || !self.pending.is_empty() {
            return Some(Duration::ZERO);
        }
        let mut next: Option<Duration> = None;
        let mut consider = |candidate: Duration| {
            next = Some(next.map_or(candidate, |current: Duration| current.min(candidate)));
        };
        for state in &self.peers {
            // A handshake in flight (initial or rekey) has an explicit retry
            // deadline that survives intermediate update_timers calls.
            if let Some(deadline) = state.handshake_retry_at {
                let remaining = deadline.saturating_duration_since(self.last_now);
                consider(remaining.max(MIN_POLL));
            }
            let (since_handshake, _, _, _, _) = state.tunn.stats();
            if let Some(since) = since_handshake {
                let rekey = REKEY_AFTER_TIME.saturating_sub(since);
                if !rekey.is_zero() {
                    consider(rekey);
                } else {
                    // Rekey is due. Even if update_timers produced nothing
                    // yet, keep waking up: at REJECT_AFTER_TIME the session
                    // must stop being used. Never return `None` while a
                    // session exists, or silence would leave a stale session
                    // in service.
                    let reject = REJECT_AFTER_TIME.saturating_sub(since);
                    consider(reject.max(MIN_POLL));
                }
                if state.keepalive > 0 {
                    consider(Duration::from_secs(u64::from(state.keepalive)));
                }
                // A received packet after our last send makes the crate
                // answer with an empty keepalive after KEEPALIVE_TIMEOUT.
                if let Some(received) = state.last_rx {
                    let answered = state.last_tx.is_some_and(|sent| sent >= received);
                    if !answered {
                        let elapsed = self.last_now.saturating_duration_since(received);
                        let keepalive = KEEPALIVE_TIMEOUT.saturating_sub(elapsed);
                        if !keepalive.is_zero() {
                            consider(keepalive);
                        }
                    }
                }
            } else if state.keepalive > 0 {
                // Persistent keepalive also runs before a session exists and
                // then triggers the handshake.
                consider(Duration::from_secs(u64::from(state.keepalive)));
            }
        }
        next
    }

    /// Feeds one datagram to one peer's Noise state.
    fn handle_datagram(&mut self, peer: usize, kind: WgKind) -> Result<Option<Vec<u8>>, WgError> {
        let result = self.peers[peer].tunn.handle_incoming_packet(kind);
        match result {
            TunnResult::WriteToTunnel(packet) => {
                if packet.is_empty() {
                    self.peers[peer].last_rx = Some(Instant::now());
                    return Ok(None);
                }
                // The MTU applies to the IP packet as declared by its header,
                // not to the decrypted buffer (which may carry padding).
                let length = match ip_packet_len(&packet) {
                    Ok(length) => length,
                    Err(_) => {
                        self.inbound_dropped += 1;
                        return Ok(None);
                    }
                };
                if length > usize::from(self.mtu) {
                    self.inbound_dropped += 1;
                    return Ok(None);
                }
                let source = match source(&packet) {
                    Ok(source) => source,
                    Err(_) => {
                        self.inbound_dropped += 1;
                        return Ok(None);
                    }
                };
                if !self.peers[peer]
                    .allowed_ips
                    .iter()
                    .any(|net| net.contains(source))
                {
                    self.inbound_dropped += 1;
                    return Ok(None);
                }
                self.peers[peer].last_rx = Some(Instant::now());
                Ok(Some(packet[..length].to_vec()))
            }
            TunnResult::WriteToNetwork(kind) => {
                self.queue_network(peer, kind);
                Ok(None)
            }
            TunnResult::Done => Ok(None),
            TunnResult::Err(error) => Err(WgError::Protocol(error)),
        }
    }

    /// Queues a datagram for the next `update_timers` call and remembers the
    /// local session index it introduces.
    fn queue_network(&mut self, peer: usize, kind: WgKind) {
        match &kind {
            WgKind::HandshakeInit(packet) => {
                self.record_handshake_index(peer, packet.sender_idx.get());
            }
            WgKind::HandshakeResp(packet) => {
                self.record_session_index(peer, packet.sender_idx.get());
            }
            _ => {}
        }
        self.pending.push_back((peer, datagram_bytes(kind)));
        self.wake = true;
    }

    /// Remembers the newest handshake-init index of a peer.
    ///
    /// Retries allocate a new index every few seconds; the previous one can no
    /// longer be answered, so it is replaced instead of accumulated. Session
    /// indices live in [`Self::peer_indices`] and are never evicted by this.
    fn record_handshake_index(&mut self, peer: usize, index: u32) {
        if let Some(old) = self.handshake_index[peer].replace(index)
            && old != index
            && !self.peer_indices[peer].contains(&old)
        {
            self.index_to_peer.remove(&old);
        }
        self.index_to_peer.insert(index, peer);
    }

    /// Moves the pending handshake index of a peer into its session ring.
    fn promote_handshake_index(&mut self, peer: usize) {
        if let Some(index) = self.handshake_index[peer].take() {
            self.record_session_index(peer, index);
        }
    }

    /// Remembers an established session index of a peer.
    fn record_session_index(&mut self, peer: usize, index: u32) {
        self.index_to_peer.insert(index, peer);
        if self.peer_indices[peer].contains(&index) {
            return;
        }
        let tracked = &mut self.peer_indices[peer];
        tracked.push_back(index);
        while tracked.len() > MAX_TRACKED_INDICES {
            if let Some(old) = tracked.pop_front() {
                self.index_to_peer.remove(&old);
            }
        }
    }

    fn clear_indices(&mut self, peer: usize) {
        if let Some(index) = self.handshake_index[peer].take() {
            self.index_to_peer.remove(&index);
        }
        let tracked = &mut self.peer_indices[peer];
        while let Some(old) = tracked.pop_front() {
            self.index_to_peer.remove(&old);
        }
    }

    fn peer_for(&self, ip: IpAddr) -> Option<usize> {
        self.peers
            .iter()
            .position(|state| state.allowed_ips.iter().any(|net| net.contains(ip)))
    }
}

/// Target address for `send_to`: IPv4 endpoints go out as v4-mapped IPv6
/// addresses when the socket is IPv6.
fn udp_target(endpoint: SocketAddr, socket_is_v6: bool) -> SocketAddr {
    match (endpoint, socket_is_v6) {
        (SocketAddr::V4(v4), true) => {
            SocketAddr::V6(SocketAddrV6::new(v4.ip().to_ipv6_mapped(), v4.port(), 0, 0))
        }
        (endpoint, _) => endpoint,
    }
}

/// Parses the destination address out of an IPv4/IPv6 packet.
fn destination(packet: &[u8]) -> Result<IpAddr, WgError> {
    ip_packet_len(packet)?;
    match packet.first().map(|byte| byte >> 4) {
        Some(4) => {
            let octets: [u8; 4] = packet[16..20]
                .try_into()
                .map_err(|_| WgError::MalformedIpPacket)?;
            Ok(IpAddr::V4(Ipv4Addr::from(octets)))
        }
        Some(6) => {
            let octets: [u8; 16] = packet[24..40]
                .try_into()
                .map_err(|_| WgError::MalformedIpPacket)?;
            Ok(IpAddr::V6(Ipv6Addr::from(octets)))
        }
        _ => Err(WgError::MalformedIpPacket),
    }
}

/// Length of the IP packet as declared by its header, checked against the
/// buffer.
///
/// Trailing bytes (WireGuard padding) are not part of the packet and are
/// excluded.
fn ip_packet_len(packet: &[u8]) -> Result<usize, WgError> {
    match packet.first().map(|byte| byte >> 4) {
        Some(4) => {
            if packet.len() < 20 {
                return Err(WgError::MalformedIpPacket);
            }
            let header_len = usize::from(packet[0] & 0x0f) * 4;
            if header_len < 20 || packet.len() < header_len {
                return Err(WgError::MalformedIpPacket);
            }
            let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
            if total_len < header_len || total_len > packet.len() {
                return Err(WgError::MalformedIpPacket);
            }
            Ok(total_len)
        }
        Some(6) => {
            if packet.len() < 40 {
                return Err(WgError::MalformedIpPacket);
            }
            let payload_len = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
            if payload_len == 0 {
                // No payload, or a jumbogram (which cannot occur on a TUN
                // with a normal MTU). Anything after the header is padding and
                // must not reach the TUN.
                return Ok(40);
            }
            let total = 40 + payload_len;
            if total > packet.len() {
                return Err(WgError::MalformedIpPacket);
            }
            Ok(total)
        }
        _ => Err(WgError::MalformedIpPacket),
    }
}

/// Parses the source address out of a decrypted IPv4/IPv6 packet.
fn source(packet: &[u8]) -> Result<IpAddr, WgError> {
    match packet.first().map(|byte| byte >> 4) {
        Some(4) if packet.len() >= 20 => {
            let octets: [u8; 4] = packet[12..16]
                .try_into()
                .map_err(|_| WgError::MalformedIpPacket)?;
            Ok(IpAddr::V4(Ipv4Addr::from(octets)))
        }
        Some(6) if packet.len() >= 40 => {
            let octets: [u8; 16] = packet[8..24]
                .try_into()
                .map_err(|_| WgError::MalformedIpPacket)?;
            Ok(IpAddr::V6(Ipv6Addr::from(octets)))
        }
        _ => Err(WgError::MalformedIpPacket),
    }
}

fn parse_datagram(bytes: &[u8]) -> Result<WgKind, WgError> {
    Packet::from_bytes(BytesMut::from(bytes))
        .try_into_wg()
        .map_err(|_| WgError::MalformedDatagram)
}

fn datagram_bytes(kind: WgKind) -> Vec<u8> {
    let packet: Packet<[u8]> = kind.into();
    packet.to_vec()
}

#[cfg(test)]
mod tests {
    use std::os::fd::RawFd;
    use std::sync::Mutex;

    use mock_instant::thread_local::MockClock;

    use super::*;
    use crate::protect::{NoopProtector, SocketProtector};

    const CLIENT_SECRET: [u8; 32] = [1; 32];
    const SERVER_SECRET: [u8; 32] = [2; 32];

    #[derive(Debug, Default)]
    struct RecordingProtector {
        fds: Mutex<Vec<RawFd>>,
    }

    impl SocketProtector for RecordingProtector {
        fn protect(&self, fd: RawFd) -> Result<(), ProtectError> {
            self.fds.lock().expect("protector lock").push(fd);
            Ok(())
        }
    }

    fn public_key(secret: [u8; 32]) -> [u8; 32] {
        PublicKey::from(&StaticSecret::from(secret)).to_bytes()
    }

    fn config(
        private: [u8; 32],
        peer_public: [u8; 32],
        allowed: &str,
        keepalive: u16,
        mtu: u16,
    ) -> WireGuardConfig {
        WireGuardConfig {
            private_key: SecretBytes::new(private),
            peers: vec![WgPeer {
                public_key: peer_public,
                preshared_key: None,
                endpoint: "127.0.0.1:51820".parse().expect("endpoint"),
                allowed_ips: vec![allowed.parse().expect("cidr")],
                keepalive,
            }],
            mtu,
        }
    }

    async fn tunnel(
        private: [u8; 32],
        peer_public: [u8; 32],
        allowed: &str,
        keepalive: u16,
        mtu: u16,
    ) -> WireGuardTunnel {
        WireGuardTunnel::new(
            config(private, peer_public, allowed, keepalive, mtu),
            Arc::new(NoopProtector),
        )
        .await
        .expect("tunnel")
    }

    pub(super) async fn pair(keepalive: u16) -> (WireGuardTunnel, WireGuardTunnel) {
        pair_with(keepalive, "0.0.0.0/0", "0.0.0.0/0", 1420, 1420).await
    }

    async fn pair_with(
        keepalive: u16,
        client_allowed: &str,
        server_allowed: &str,
        client_mtu: u16,
        server_mtu: u16,
    ) -> (WireGuardTunnel, WireGuardTunnel) {
        MockClock::set_time(Duration::ZERO);
        let client = tunnel(
            CLIENT_SECRET,
            public_key(SERVER_SECRET),
            client_allowed,
            keepalive,
            client_mtu,
        )
        .await;
        let server = tunnel(
            SERVER_SECRET,
            public_key(CLIENT_SECRET),
            server_allowed,
            0,
            server_mtu,
        )
        .await;
        (client, server)
    }

    pub(super) fn ipv4_packet(source: [u8; 4], destination: [u8; 4], payload: &[u8]) -> Vec<u8> {
        let total = 20 + payload.len();
        let mut packet = vec![0u8; 20];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&u16::try_from(total).expect("fits").to_be_bytes());
        packet[8] = 64;
        packet[9] = 17;
        packet[12..16].copy_from_slice(&source);
        packet[16..20].copy_from_slice(&destination);
        packet.extend_from_slice(payload);
        packet
    }

    pub(super) fn drain(tunnel: &mut WireGuardTunnel) -> Vec<TimerAction> {
        tunnel.update_timers(Instant::now())
    }

    pub(super) fn sent(actions: &[TimerAction]) -> Vec<Vec<u8>> {
        actions
            .iter()
            .filter_map(|action| match action {
                TimerAction::Send { datagram, .. } => Some(datagram.clone()),
                _ => None,
            })
            .collect()
    }

    /// Runs the handshake between two tunnels, exchanging datagrams in memory.
    pub(super) fn establish(client: &mut WireGuardTunnel, server: &mut WireGuardTunnel) {
        let probe = ipv4_packet([10, 0, 0, 2], [10, 0, 0, 1], b"probe");
        assert!(client.encapsulate(&probe).expect("probe").is_none());

        for datagram in sent(&drain(client)) {
            server
                .decapsulate(&datagram)
                .expect("server handshake init");
        }
        for datagram in sent(&drain(server)) {
            client
                .decapsulate(&datagram)
                .expect("client handshake response");
        }
        for datagram in sent(&drain(client)) {
            server.decapsulate(&datagram).expect("server keepalive");
        }
    }

    #[tokio::test]
    async fn handshake_then_ip_packet_roundtrip() {
        let (mut client, mut server) = pair(0).await;
        establish(&mut client, &mut server);

        let packet = ipv4_packet([10, 0, 0, 2], [10, 0, 0, 1], b"hello wireguard");
        let sealed = client
            .encapsulate(&packet)
            .expect("encapsulate")
            .expect("session is ready");
        let opened = server
            .decapsulate(&sealed)
            .expect("decapsulate")
            .expect("ip packet");
        assert_eq!(opened, packet);
    }

    #[tokio::test]
    async fn reply_traffic_roundtrip() {
        let (mut client, mut server) = pair(0).await;
        establish(&mut client, &mut server);

        let request = ipv4_packet([10, 0, 0, 2], [10, 0, 0, 1], b"ping");
        let sealed = client
            .encapsulate(&request)
            .expect("encapsulate")
            .expect("session is ready");
        assert_eq!(
            server.decapsulate(&sealed).expect("decapsulate"),
            Some(request)
        );

        let reply = ipv4_packet([10, 0, 0, 1], [10, 0, 0, 2], b"pong");
        let sealed = server
            .encapsulate(&reply)
            .expect("encapsulate reply")
            .expect("session is ready");
        assert_eq!(
            client.decapsulate(&sealed).expect("decapsulate"),
            Some(reply)
        );
    }

    #[tokio::test]
    async fn keepalive_timer_emits_empty_data_packet() {
        let (mut client, mut server) = pair(1).await;
        establish(&mut client, &mut server);

        MockClock::advance(Duration::from_secs(1));
        let actions = drain(&mut client);
        assert!(
            actions
                .iter()
                .any(|action| matches!(action, TimerAction::Keepalive { .. })),
            "expected keepalive, got {actions:?}"
        );
        let datagrams = sent(&actions);
        assert!(!datagrams.is_empty());
        for datagram in datagrams {
            assert_eq!(
                server
                    .decapsulate(&datagram)
                    .expect("keepalive decapsulates"),
                None,
                "keepalive carries no IP packet"
            );
        }
        assert!(
            client.next_timeout().expect("timeout") <= Duration::from_secs(1),
            "keepalive must bound the next timeout"
        );
    }

    #[tokio::test]
    async fn rekey_after_rekey_after_time() {
        let (mut client, mut server) = pair(0).await;
        establish(&mut client, &mut server);

        MockClock::advance(Duration::from_secs(1));
        let packet = ipv4_packet([10, 0, 0, 2], [10, 0, 0, 1], b"data");
        let sealed = client
            .encapsulate(&packet)
            .expect("encapsulate")
            .expect("session is ready");
        server.decapsulate(&sealed).expect("decapsulate");

        MockClock::advance(Duration::from_secs(121));
        let actions = drain(&mut client);
        assert!(
            actions
                .iter()
                .any(|action| matches!(action, TimerAction::Rekey { .. })),
            "expected rekey, got {actions:?}"
        );
        assert!(
            actions
                .iter()
                .any(|action| matches!(action, TimerAction::Send { .. }))
        );
    }

    #[tokio::test]
    async fn rekey_in_flight_schedules_retry_and_reject() {
        let (mut client, mut server) = pair(0).await;
        establish(&mut client, &mut server);

        MockClock::advance(Duration::from_secs(1));
        let packet = ipv4_packet([10, 0, 0, 2], [10, 0, 0, 1], b"data");
        let sealed = client
            .encapsulate(&packet)
            .expect("encapsulate")
            .expect("session is ready");
        server.decapsulate(&sealed).expect("decapsulate");

        MockClock::advance(Duration::from_secs(121));
        let actions = drain(&mut client);
        assert!(
            actions
                .iter()
                .any(|action| matches!(action, TimerAction::Rekey { .. })),
            "expected rekey, got {actions:?}"
        );

        let timeout = client
            .next_timeout()
            .expect("rekey in flight must stay scheduled");
        assert!(
            timeout <= REKEY_TIMEOUT + MAX_JITTER,
            "handshake retry must be planned, got {timeout:?}"
        );

        // The retry itself is driven by update_timers.
        MockClock::advance(Duration::from_secs(6));
        let actions = drain(&mut client);
        assert!(
            actions
                .iter()
                .any(|action| matches!(action, TimerAction::Send { .. })),
            "expected a handshake retry, got {actions:?}"
        );

        // Past REJECT_AFTER_TIME the session is no longer usable, but the
        // caller still has to wake up so it can be torn down.
        MockClock::advance(Duration::from_secs(60));
        assert!(
            client.next_timeout().is_some(),
            "a live session must never produce an empty schedule"
        );
        let actions = drain(&mut client);
        assert!(
            actions
                .iter()
                .any(|action| matches!(action, TimerAction::Send { .. })),
            "expected a handshake retry, got {actions:?}"
        );
        assert!(client.next_timeout().is_some());
    }

    #[tokio::test]
    async fn retry_deadline_survives_intermediate_updates() {
        let (mut client, mut server) = pair(0).await;
        establish(&mut client, &mut server);

        MockClock::advance(Duration::from_secs(1));
        let packet = ipv4_packet([10, 0, 0, 2], [10, 0, 0, 1], b"data");
        let sealed = client
            .encapsulate(&packet)
            .expect("encapsulate")
            .expect("session is ready");
        server.decapsulate(&sealed).expect("decapsulate");

        MockClock::advance(Duration::from_secs(121));
        drain(&mut client); // starts the rekey handshake

        // Interim traffic on the still-live session must not cancel the retry
        // deadline of the rekey handshake.
        let interim = ipv4_packet([10, 0, 0, 2], [10, 0, 0, 1], b"interim");
        assert!(client.encapsulate(&interim).expect("encapsulate").is_some());
        assert_eq!(
            client.next_timeout(),
            Some(Duration::ZERO),
            "queued work wakes the caller immediately"
        );
        let actions = drain(&mut client);
        assert!(
            !actions
                .iter()
                .any(|action| matches!(action, TimerAction::Send { .. })),
            "no handshake retry is due yet: {actions:?}"
        );

        let timeout = client
            .next_timeout()
            .expect("retry must still be scheduled");
        assert!(
            timeout <= REKEY_TIMEOUT + MAX_JITTER,
            "retry deadline was lost, got {timeout:?}"
        );
    }

    #[tokio::test]
    async fn handshake_retries_do_not_evict_live_session_index() {
        let (mut client, mut server) = pair(0).await;
        establish(&mut client, &mut server);

        MockClock::advance(Duration::from_secs(1));
        let packet = ipv4_packet([10, 0, 0, 2], [10, 0, 0, 1], b"data");
        let sealed = client
            .encapsulate(&packet)
            .expect("encapsulate")
            .expect("session is ready");
        server.decapsulate(&sealed).expect("decapsulate");

        MockClock::advance(Duration::from_secs(121));
        drain(&mut client); // starts the rekey handshake
        // Each retry allocates a fresh init index; ten of them must not push
        // the live session index out of the routing table.
        for _ in 0..10 {
            MockClock::advance(Duration::from_millis(5400));
            drain(&mut client);
        }

        let reply = ipv4_packet([10, 0, 0, 1], [10, 0, 0, 2], b"reply");
        let sealed = server
            .encapsulate(&reply)
            .expect("encapsulate reply")
            .expect("server session is ready");
        assert_eq!(
            client.decapsulate(&sealed).expect("session index retained"),
            Some(reply)
        );
    }

    #[tokio::test]
    async fn handshake_with_wrong_key_does_not_establish_session() {
        MockClock::set_time(Duration::ZERO);
        let mut client = tunnel(CLIENT_SECRET, public_key([3; 32]), "0.0.0.0/0", 0, 1420).await;
        let mut server = tunnel(
            SERVER_SECRET,
            public_key(CLIENT_SECRET),
            "0.0.0.0/0",
            0,
            1420,
        )
        .await;

        let probe = ipv4_packet([10, 0, 0, 2], [10, 0, 0, 1], b"x");
        assert!(client.encapsulate(&probe).expect("probe").is_none());
        let init = sent(&drain(&mut client))
            .into_iter()
            .next()
            .expect("handshake init");
        let result = server.decapsulate(&init);
        assert!(
            result.is_err(),
            "wrong key must not establish a session: {result:?}"
        );
    }

    #[tokio::test]
    async fn inbound_packet_outside_allowed_ips_is_dropped() {
        let (mut client, mut server) = pair_with(0, "0.0.0.0/0", "10.0.0.0/24", 1420, 1420).await;
        establish(&mut client, &mut server);

        let spoofed = ipv4_packet([192, 168, 1, 1], [10, 0, 0, 1], b"spoofed source");
        let sealed = client
            .encapsulate(&spoofed)
            .expect("encapsulate")
            .expect("session is ready");
        assert_eq!(server.decapsulate(&sealed).expect("decapsulate"), None);
        assert_eq!(server.inbound_dropped(), 1);

        let legit = ipv4_packet([10, 0, 0, 2], [10, 0, 0, 1], b"legit");
        let sealed = client
            .encapsulate(&legit)
            .expect("encapsulate")
            .expect("session is ready");
        assert_eq!(
            server.decapsulate(&sealed).expect("decapsulate"),
            Some(legit)
        );
    }

    #[tokio::test]
    async fn oversized_decrypted_packet_is_dropped() {
        let (mut client, mut server) = pair_with(0, "0.0.0.0/0", "0.0.0.0/0", 1420, 64).await;
        establish(&mut client, &mut server);

        let packet = ipv4_packet([10, 0, 0, 2], [10, 0, 0, 1], &[0u8; 60]);
        let sealed = client
            .encapsulate(&packet)
            .expect("encapsulate")
            .expect("session is ready");
        assert_eq!(server.decapsulate(&sealed).expect("decapsulate"), None);
        assert_eq!(server.inbound_dropped(), 1);
    }

    #[tokio::test]
    async fn idle_tunnel_has_no_timeout() {
        let (client, _server) = pair(0).await;
        assert_eq!(
            client.next_timeout(),
            None,
            "idle tunnel must not ask to be polled"
        );
    }

    #[tokio::test]
    async fn established_session_has_a_real_timeout() {
        let (mut client, mut server) = pair(0).await;
        establish(&mut client, &mut server);

        let timeout = client.next_timeout().expect("session has timers");
        assert!(!timeout.is_zero(), "established session must not spin");
        assert!(
            timeout <= REKEY_AFTER_TIME,
            "rekey bounds the timeout, got {timeout:?}"
        );
    }

    #[tokio::test]
    async fn expired_session_does_not_keep_returning_zero() {
        let (mut client, mut server) = pair(0).await;
        establish(&mut client, &mut server);

        MockClock::advance(Duration::from_secs(600));
        let actions = drain(&mut client);
        assert!(
            actions
                .iter()
                .any(|action| matches!(action, TimerAction::Expired { .. })),
            "expected expiry, got {actions:?}"
        );
        assert_eq!(
            client.next_timeout(),
            None,
            "an expired session must not schedule an endless poll"
        );
    }

    #[tokio::test]
    async fn packet_above_mtu_is_rejected() {
        let mut tunnel = tunnel(CLIENT_SECRET, public_key(SERVER_SECRET), "0.0.0.0/0", 0, 64).await;

        let packet = ipv4_packet([10, 0, 0, 2], [10, 0, 0, 1], &[0u8; 60]);
        let error = tunnel.encapsulate(&packet).expect_err("packet too large");
        assert!(matches!(
            error,
            WgError::PacketTooLarge { len: 80, mtu: 64 }
        ));
    }

    #[tokio::test]
    async fn malformed_ipv4_header_is_rejected() {
        let mut tunnel = tunnel(
            CLIENT_SECRET,
            public_key(SERVER_SECRET),
            "0.0.0.0/0",
            0,
            1420,
        )
        .await;

        let mut packet = ipv4_packet([10, 0, 0, 2], [10, 0, 0, 1], b"x");
        packet[0] = 0x44; // IHL = 4 words: shorter than the fixed header
        let error = tunnel.encapsulate(&packet).expect_err("bad IHL");
        assert!(matches!(error, WgError::MalformedIpPacket));

        let mut packet = ipv4_packet([10, 0, 0, 2], [10, 0, 0, 1], b"x");
        packet[2..4].copy_from_slice(&100u16.to_be_bytes()); // total length > buffer
        let error = tunnel.encapsulate(&packet).expect_err("bad length");
        assert!(matches!(error, WgError::MalformedIpPacket));
    }

    #[tokio::test]
    async fn socket_is_protected_on_creation() {
        let protector = Arc::new(RecordingProtector::default());
        let tunnel = WireGuardTunnel::new(
            config(
                CLIENT_SECRET,
                public_key(SERVER_SECRET),
                "0.0.0.0/0",
                0,
                1420,
            ),
            protector.clone(),
        )
        .await
        .expect("tunnel");

        let fds = protector.fds.lock().expect("protector lock");
        assert_eq!(fds.len(), 1, "one socket, one protect call");
        assert_eq!(*fds.first().expect("fd"), tunnel.socket.as_raw_fd());
    }

    #[tokio::test]
    async fn packet_outside_allowed_ips_has_no_route() {
        let mut tunnel = tunnel(
            CLIENT_SECRET,
            public_key(SERVER_SECRET),
            "10.0.0.0/24",
            0,
            1420,
        )
        .await;

        let packet = ipv4_packet([10, 0, 0, 2], [192, 168, 1, 1], b"x");
        let error = tunnel.encapsulate(&packet).expect_err("no route");
        assert!(matches!(
            error,
            WgError::NoRoute(ip) if ip == IpAddr::from([192, 168, 1, 1])
        ));
    }

    #[tokio::test]
    async fn malformed_datagram_is_rejected() {
        let mut tunnel = tunnel(
            CLIENT_SECRET,
            public_key(SERVER_SECRET),
            "0.0.0.0/0",
            0,
            1420,
        )
        .await;

        let error = tunnel
            .decapsulate(b"not a wireguard packet")
            .expect_err("malformed");
        assert!(matches!(error, WgError::MalformedDatagram));
    }

    #[tokio::test]
    async fn empty_peer_list_is_rejected() {
        let error = WireGuardTunnel::new(
            WireGuardConfig::new(SecretBytes::new(CLIENT_SECRET), Vec::new(), 1420),
            Arc::new(NoopProtector),
        )
        .await
        .expect_err("no peers");
        assert!(matches!(error, WgError::NoPeers));
    }

    #[tokio::test]
    async fn zero_mtu_is_rejected() {
        let error = WireGuardTunnel::new(
            config(CLIENT_SECRET, public_key(SERVER_SECRET), "0.0.0.0/0", 0, 0),
            Arc::new(NoopProtector),
        )
        .await
        .expect_err("zero mtu");
        assert!(matches!(error, WgError::ZeroMtu));
    }

    #[test]
    fn ipv4_endpoint_is_mapped_for_v6_socket() {
        let v4: SocketAddr = "192.0.2.1:1234".parse().expect("addr");
        assert_eq!(udp_target(v4, false), v4);
        match udp_target(v4, true) {
            SocketAddr::V6(v6) => {
                assert_eq!(v6.port(), 1234);
                assert_eq!(v6.ip().to_ipv4_mapped(), Some(Ipv4Addr::new(192, 0, 2, 1)));
            }
            other => panic!("expected a mapped IPv6 address, got {other:?}"),
        }
    }

    #[test]
    fn ip_packet_len_ignores_trailing_padding() {
        let mut packet = ipv4_packet([10, 0, 0, 2], [10, 0, 0, 1], b"abcd");
        packet.extend_from_slice(&[0u8; 12]);
        assert_eq!(ip_packet_len(&packet).expect("declared length"), 24);
    }

    #[test]
    fn ipv6_empty_payload_length_excludes_padding() {
        let mut packet = vec![0u8; 40];
        packet[0] = 0x60;
        packet[6] = 59; // no next header
        packet[7] = 64;
        packet[8..24].fill(0xfd);
        packet[24..40].fill(0xfe);
        assert_eq!(ip_packet_len(&packet).expect("declared length"), 40);

        packet.extend_from_slice(&[0u8; 16]);
        assert_eq!(ip_packet_len(&packet).expect("declared length"), 40);
    }

    #[test]
    fn secret_bytes_debug_is_redacted() {
        let secret = SecretBytes::new([0xAB; 32]);
        let text = format!("{secret:?}");
        assert_eq!(text, "SecretBytes([redacted])");
        assert!(!text.contains("171"));
    }
}

/// T503 stress oracles: long packet runs, rekey churn and hostile datagrams.
#[cfg(test)]
mod stress_tests {
    use mock_instant::thread_local::MockClock;

    use super::tests::{drain, establish, ipv4_packet, pair, sent};
    use super::*;

    /// 5 000 in-order IPv4 packets each way: every one must decrypt to the
    /// exact bytes that were sealed (replay window, counter handling and the
    /// index table under sustained traffic).
    #[tokio::test]
    #[ignore = "stress oracle: run manually"]
    async fn stress_many_packets_roundtrip_in_order() {
        let (mut client, mut server) = pair(0).await;
        establish(&mut client, &mut server);
        for index in 0..5_000u32 {
            let payload = index.to_be_bytes();
            let packet = ipv4_packet(
                [10, 0, (index >> 8) as u8, index as u8],
                [10, 0, 0, 1],
                &payload,
            );
            let sealed = client
                .encapsulate(&packet)
                .expect("encapsulate")
                .expect("session is ready");
            let opened = server
                .decapsulate(&sealed)
                .expect("decapsulate")
                .expect("ip packet");
            assert_eq!(opened, packet, "packet {index} corrupted");
        }
        for index in 0..5_000u32 {
            let packet = ipv4_packet([10, 0, 0, 1], [10, 0, 0, 2], &index.to_be_bytes());
            let sealed = server
                .encapsulate(&packet)
                .expect("encapsulate")
                .expect("session is ready");
            let opened = client
                .decapsulate(&sealed)
                .expect("decapsulate")
                .expect("ip packet");
            assert_eq!(opened, packet, "reply {index} corrupted");
        }
    }

    /// A handshake that never completes: every 5.4 s retry allocates a fresh
    /// init index. The routing table must stay bounded (the retry replaces
    /// the previous index instead of accumulating), and the live session
    /// index of an earlier handshake must stay routable.
    #[tokio::test]
    #[ignore = "stress oracle: run manually"]
    async fn stress_handshake_retries_keep_the_index_table_bounded() {
        let (mut client, mut server) = pair(0).await;
        establish(&mut client, &mut server);
        // Data on the live session first, so a session index exists.
        MockClock::advance(Duration::from_secs(1));
        let packet = ipv4_packet([10, 0, 0, 2], [10, 0, 0, 1], b"live");
        let sealed = client
            .encapsulate(&packet)
            .expect("encapsulate")
            .expect("session is ready");
        server.decapsulate(&sealed).expect("decapsulate");

        MockClock::advance(Duration::from_secs(121));
        drain(&mut client);
        for retry in 0..200 {
            MockClock::advance(Duration::from_millis(5_400));
            drain(&mut client);
            assert!(
                client.index_to_peer.len() <= client.peers.len() * (MAX_TRACKED_INDICES + 1) + 1,
                "routing table grew to {} entries",
                client.index_to_peer.len()
            );
            if retry == 3 {
                // Within the session lifetime (~121 s + 16 s) the live
                // session index must still be routable.
                let reply = ipv4_packet([10, 0, 0, 1], [10, 0, 0, 2], b"mid");
                let sealed = server
                    .encapsulate(&reply)
                    .expect("encapsulate reply")
                    .expect("server session is ready");
                assert_eq!(
                    client
                        .decapsulate(&sealed)
                        .expect("session index retained mid-retries"),
                    Some(reply)
                );
            }
        }
        // Far past the session lifetime the session expired on purpose and
        // its indices were cleared: nothing may be left routable.
        let reply = ipv4_packet([10, 0, 0, 1], [10, 0, 0, 2], b"reply");
        let sealed = server
            .encapsulate(&reply)
            .expect("encapsulate reply")
            .expect("server session is ready");
        let result = client.decapsulate(&sealed);
        assert!(matches!(result, Err(WgError::UnknownSession)), "{result:?}");
    }

    /// Repeated rekeys with real handshake exchanges in between: after every
    /// round the tunnel must still deliver data in both directions.
    #[tokio::test]
    #[ignore = "stress oracle: run manually"]
    async fn stress_rekey_churn_keeps_the_data_path() {
        let (mut client, mut server) = pair(0).await;
        establish(&mut client, &mut server);
        for round in 0..20u32 {
            MockClock::advance(Duration::from_secs(121));
            // The client starts a rekey on its next timer tick.
            let actions = drain(&mut client);
            for datagram in sent(&actions) {
                let _ = server.decapsulate(&datagram);
            }
            let actions = drain(&mut server);
            for datagram in sent(&actions) {
                let _ = client.decapsulate(&datagram);
            }
            let actions = drain(&mut client);
            for datagram in sent(&actions) {
                let _ = server.decapsulate(&datagram);
            }
            let packet = ipv4_packet([10, 0, 0, 2], [10, 0, 0, 1], &round.to_be_bytes());
            let sealed = client
                .encapsulate(&packet)
                .expect("encapsulate")
                .expect("session is ready after rekey");
            assert_eq!(
                server.decapsulate(&sealed).expect("decapsulate"),
                Some(packet),
                "round {round}: data path lost after rekey"
            );
        }
    }

    /// Arbitrary datagrams and arbitrary "IP packets" must produce typed
    /// errors, never a panic (bounds, header lengths, family parsing).
    #[tokio::test]
    #[ignore = "stress oracle: run manually"]
    async fn stress_hostile_input_never_panics() {
        let (mut client, _server) = pair(0).await;
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 32) as u8
        };
        for len in 0..=256usize {
            for _ in 0..16 {
                let datagram: Vec<u8> = (0..len).map(|_| next()).collect();
                let _ = client.decapsulate(&datagram);
                let mut packet = datagram;
                if let Some(first) = packet.first_mut() {
                    // Bias to the supported versions so the parsers are
                    // reached instead of rejected at the nibble.
                    if next() % 2 == 0 {
                        *first = 0x40 | (*first & 0x0f);
                    } else {
                        *first = 0x60 | (*first & 0x0f);
                    }
                }
                let _ = client.encapsulate(&packet);
            }
        }
    }
}
