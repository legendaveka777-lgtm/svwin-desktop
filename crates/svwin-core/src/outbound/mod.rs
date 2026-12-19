//! Outbound connectors (design §1.4).
//!
//! An outbound turns a [`Target`] (the address the user wants to reach) into a
//! duplex byte stream after talking to a proxy server.

pub mod anytls;
pub mod direct;
pub mod factory;
pub mod hysteria2;
#[cfg(test)]
pub(crate) mod measure;
pub mod naive;
pub mod preconnect;
pub(crate) mod quic_pacing;
pub mod quic_rebind;
pub(crate) mod quic_replay;
pub(crate) mod quic_session;
pub(crate) mod quic_tuning;
pub mod shadowsocks;
pub mod shadowtls;
pub mod trojan;
pub mod tuic;
pub mod vless;
pub mod vmess;

#[cfg(test)]
pub(crate) mod xray_lab;

pub use anytls::AnyTlsOutbound;
pub use direct::DirectOutbound;
pub use factory::{BuiltOutbound, OutboundFactory};
pub use hysteria2::{
    BrutalConfig, BrutalError, FingerprintError, Hysteria2Config, Hysteria2Error,
    Hysteria2Outbound, PortHopError, PortHopping, QuicFingerprint, Salamander,
};
pub use naive::NaiveOutbound;
pub use shadowsocks::{ShadowsocksOutbound, Ss2022Method};
pub use shadowtls::{ShadowTlsError, ShadowTlsOptions, ShadowTlsStream};
pub use svwin_transport::protect::{NoopProtector, ProtectError, SharedProtector, SocketProtector};
use svwin_transport::sockopts::tune_tcp_socket;
pub use trojan::TrojanOutbound;
pub use tuic::{TuicConfig, TuicError, TuicOutbound};

use std::future::Future;
use std::net::SocketAddr;
use std::os::fd::AsRawFd;
use std::pin::Pin;
use std::task::Poll;
use std::time::Duration;

use bytes::Bytes;
use svwin_proto::vless::VlessAddress;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpSocket, TcpStream, lookup_host};

/// Largest UDP payload relayed through one session (`u16::MAX` fits the VLESS
/// length prefix, and a UDP datagram cannot exceed 65507 bytes anyway).
pub(crate) const MAX_UDP_PAYLOAD: usize = 65_535;

/// Destination of a proxied connection.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Target {
    /// Address the proxy server should connect to.
    pub address: VlessAddress,
    /// Destination port.
    pub port: u16,
}

/// Marker for a byte duplex stream that can be moved across tasks.
///
/// The [`Any`](std::any::Any) supertrait lets the relay ask a boxed stream
/// whether it is a plain OS TCP socket (the direct outbound wraps its socket
/// in `direct::PlainTcpStream`) so the Linux splice path can take it over;
/// every wrapped or encrypted stream simply does not downcast and keeps the
/// copy path.
pub trait ProxyStream: AsyncRead + AsyncWrite + Send + Unpin + std::any::Any {
    /// `self` as [`Any`](std::any::Any), for downcasting boxed streams.
    fn as_any(&self) -> &dyn std::any::Any;

    /// `self` as mutable [`Any`](std::any::Any), for taking over a boxed
    /// stream's socket (the io_uring relay fast path).
    fn as_any_mut(&mut self) -> &mut dyn std::any::Any;
}

impl<T: AsyncRead + AsyncWrite + Send + Unpin + std::any::Any> ProxyStream for T {
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }

    fn as_any_mut(&mut self) -> &mut dyn std::any::Any {
        self
    }
}

/// Type-erased stream returned by an [`Outbound`].
pub type BoxedStream = Box<dyn ProxyStream>;

/// Errors of the outbound layer.
#[derive(Debug, thiserror::Error)]
pub enum OutboundError {
    /// TCP, DNS or stream I/O failure.
    #[error("outbound I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// The outbound socket could not be excluded from the VPN tunnel.
    #[error("outbound socket protection failed: {0}")]
    Protect(#[from] ProtectError),
    /// TLS handshake or configuration failure.
    #[error("outbound TLS error: {0}")]
    Tls(#[from] svwin_transport::tls::TlsError),
    /// The REALITY server routed the connection to its decoy site instead of
    /// authenticating it; no proxy data was sent.
    #[error("REALITY handshake reached the decoy site")]
    RealityDecoy,
    /// Malformed or rejected VLESS header.
    #[error("outbound VLESS error: {0}")]
    Vless(#[from] svwin_proto::vless::VlessError),
    /// VLESS Encryption handshake or record failure.
    #[error("outbound VLESS encryption error: {0}")]
    VlessEncryption(#[from] vless::encryption::EncryptionError),
    /// QUIC, auth or stream failure of a Hysteria2 outbound.
    #[error("outbound Hysteria2 error: {0}")]
    Hysteria2(#[from] hysteria2::Hysteria2Error),
    /// QUIC, auth, stream or datagram failure of a TUIC outbound.
    #[error("outbound TUIC error: {0}")]
    Tuic(#[from] tuic::TuicError),
    /// Framing, padding or session failure of an AnyTLS outbound.
    #[error("outbound AnyTLS error: {0}")]
    AnyTls(#[from] anytls::AnyTlsError),
    /// HTTP/2 CONNECT or padding failure of a naive outbound.
    #[error("outbound naive error: {0}")]
    Naive(#[from] naive::NaiveError),
    /// ShadowTLS handshake or data authentication failure.
    #[error("outbound ShadowTLS error: {0}")]
    ShadowTls(#[from] shadowtls::ShadowTlsError),
    /// WS, gRPC or HTTPUpgrade transport failure.
    #[error("outbound transport error: {0}")]
    Transport(#[from] crate::transport::TransportError),
    /// `streamSettings.finalmask` header dialog failure.
    #[error("outbound finalmask error: {0}")]
    Mask(#[from] crate::transport::finalmask::MaskError),
    /// The connect + handshake deadline expired.
    #[error("outbound connection timed out after {0:?}")]
    Timeout(std::time::Duration),
    /// The configuration routes this connection to a blocking outbound.
    #[error("connection blocked by outbound configuration")]
    Blocked,
    /// mKCP transport failure.
    #[error("outbound mKCP error: {0}")]
    Mkcp(#[from] crate::transport::mkcp::MkcpError),
    /// Mux.Cool framing, pooling or session failure.
    #[error("outbound Mux.Cool error: {0}")]
    Mux(#[from] crate::mux::MuxError),
    /// The outbound kind is known but not implemented yet.
    #[error("unsupported outbound: {0}")]
    Unsupported(String),
    /// VMess legacy `alterId` authentication (MD5 + AES-CFB) is not
    /// implemented; the configuration is accepted, connecting is not.
    #[error("unsupported VMess legacy alterId authentication (alterId = {0}); use alterId = 0")]
    VmessLegacyAlterId(u32),
    /// The connector was built without a proxy server endpoint to dial.
    #[error("outbound is not bound to a server endpoint")]
    MissingEndpoint,
}

impl OutboundError {
    /// Whether a fresh dial may succeed where this one failed: socket and
    /// handshake failures of a connection that carried no caller bytes.
    ///
    /// Configuration, protection and authentication errors are final: a
    /// decoy session or an untrusted certificate is a `Tls` error and must
    /// not be retried. A TLS transport I/O error is different - the peer
    /// closed or reset the connection mid-handshake (overloaded free servers
    /// do this constantly), so one fresh dial may well succeed (T289). A
    /// timeout is not retried because the connect deadline is already spent.
    pub fn is_transient(&self) -> bool {
        match self {
            Self::Io(_) | Self::Transport(_) | Self::VlessEncryption(_) | Self::Mkcp(_) => true,
            Self::Tls(err) => err.is_transient(),
            _ => false,
        }
    }
}

/// A datagram session opened by [`Outbound::open_udp`].
///
/// One session is bound to one NAT entry: the remote address is fixed when the
/// session opens, so [`UdpSession::recv`] returns only the payload. The relay
/// knows the peer from the NAT key and rewrites the address of every reply.
///
/// The methods return boxed futures instead of being `async fn` so the trait
/// stays object-safe: the relay holds sessions as `dyn UdpSession`.
pub trait UdpSession: Send {
    /// Sends one datagram to the session's target.
    fn send<'a>(
        &'a mut self,
        payload: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<(), OutboundError>> + Send + 'a>>;

    /// Sends a burst of datagrams in arrival order.
    ///
    /// The default implementation sends them one by one; transports that
    /// frame datagrams onto a shared stream (XUDP, VLESS/Trojan/VMess UDP)
    /// override it to put the whole burst on the wire with one write and one
    /// flush instead of one round trip per datagram. On error the session is
    /// unusable and the caller counts the whole burst as undelivered, so an
    /// implementation may stop at the first failing datagram.
    fn send_batch<'a>(
        &'a mut self,
        payloads: &'a [Bytes],
    ) -> Pin<Box<dyn Future<Output = Result<(), OutboundError>> + Send + 'a>> {
        Box::pin(async move {
            for payload in payloads {
                self.send(payload).await?;
            }
            Ok(())
        })
    }

    /// Takes independent send and receive halves when the transport frames
    /// datagrams on a duplex stream (VLESS UDP is one TCP stream both ways).
    ///
    /// A relay that runs the halves in separate tasks keeps reading replies
    /// while a send is blocked on a full socket buffer; in one task a blocked
    /// write delays every reply behind it (T290). The default keeps the
    /// session joined: a datagram socket has nothing to split.
    fn take_halves(&mut self) -> Option<(Box<dyn UdpSend>, Box<dyn UdpRecv>)> {
        None
    }

    /// Receives one datagram from the session's target.
    fn recv(&mut self) -> Pin<Box<dyn Future<Output = Result<Bytes, OutboundError>> + Send + '_>>;

    /// Whether one session carries datagrams to many destinations over one
    /// upstream mapping (endpoint-independent mapping, RFC 4787 §4.1): the
    /// transport keeps one server-side datagram socket per association and
    /// stamps every packet with its own address, so `send_to` and `recv_from`
    /// work. Transports that bind a flow to one destination keep the default
    /// `false` and the relay falls back to one session per destination.
    fn multi_destination(&self) -> bool {
        false
    }

    /// Sends one datagram to `target` over a session whose mapping does not
    /// depend on the destination. Only valid when [`Self::multi_destination`]
    /// is true; the default reports `Unsupported`.
    fn send_to<'a>(
        &'a mut self,
        target: &'a Target,
        payload: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<(), OutboundError>> + Send + 'a>> {
        let _ = (target, payload);
        Box::pin(async {
            Err(OutboundError::Unsupported(
                "multi-destination udp".to_string(),
            ))
        })
    }

    /// Receives one datagram and the address it came from. Only valid when
    /// [`Self::multi_destination`] is true; the default reports
    /// `Unsupported`.
    #[allow(clippy::type_complexity)]
    fn recv_from(
        &mut self,
    ) -> Pin<Box<dyn Future<Output = Result<(Target, Bytes), OutboundError>> + Send + '_>> {
        Box::pin(async {
            Err(OutboundError::Unsupported(
                "multi-destination udp".to_string(),
            ))
        })
    }
}

/// Send half of a [`UdpSession`] taken by [`UdpSession::take_halves`].
pub trait UdpSend: Send {
    /// Sends a burst of datagrams in arrival order.
    fn send_batch<'a>(
        &'a mut self,
        payloads: &'a [Bytes],
    ) -> Pin<Box<dyn Future<Output = Result<(), OutboundError>> + Send + 'a>>;
}

/// Receive half of a [`UdpSession`] taken by [`UdpSession::take_halves`].
pub trait UdpRecv: Send {
    /// Receives one datagram from the session's target.
    fn recv(&mut self) -> Pin<Box<dyn Future<Output = Result<Bytes, OutboundError>> + Send + '_>>;
}

/// Boxed future returned by [`Outbound::open_udp`].
pub type OpenUdpFuture<'a> =
    Pin<Box<dyn Future<Output = Result<Box<dyn UdpSession>, OutboundError>> + Send + 'a>>;

/// What one [`Outbound::rebind`] call did to the physical layer (T225).
///
/// Counts are exact for the mechanism named: pooled tunnels dropped
/// synchronously, pools whose idle entries were cleared, QUIC sockets that
/// were reopened under a live endpoint (connection migration) and QUIC
/// sockets whose reopen failed (the old socket is kept in that case).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RebindStats {
    /// Idle pooled tunnels (preconnect pool) dropped synchronously.
    pub tunnels_dropped: usize,
    /// Connection pools cleared (preconnect, XHTTP h1/h2, mux pools).
    pub pools_cleared: usize,
    /// Live QUIC sockets reopened under their endpoint: the QUIC
    /// connection and its streams survive (RFC 9000 §9 migration).
    pub quic_sockets_rebound: usize,
    /// Live QUIC sockets that could not be reopened; the old socket stays
    /// and the connection dies with the old path, like a full restart.
    pub quic_rebind_failures: usize,
}

impl RebindStats {
    /// Adds `other` into `self` (fan-out over several outbounds).
    pub fn absorb(&mut self, other: Self) {
        self.tunnels_dropped += other.tunnels_dropped;
        self.pools_cleared += other.pools_cleared;
        self.quic_sockets_rebound += other.quic_sockets_rebound;
        self.quic_rebind_failures += other.quic_rebind_failures;
    }
}

/// A connector that opens proxied streams.
///
/// Endpoint-scoped dialing lives on the concrete connector
/// ([`vless::VlessOutbound::connect_to`]) because [`Target`] describes only the
/// destination, not the proxy server.
///
/// The methods return boxed futures instead of being `async fn` so the trait
/// stays object-safe: the relay holds outbounds as `dyn Outbound`.
pub trait Outbound: Send + Sync {
    /// Opens a stream to the proxy and negotiates `target`.
    fn connect<'a>(
        &'a self,
        target: Target,
    ) -> Pin<Box<dyn Future<Output = Result<BoxedStream, OutboundError>> + Send + 'a>>;

    /// Opens a datagram session to `target`.
    ///
    /// Outbounds that cannot carry UDP keep this default implementation and
    /// fail with [`OutboundError::Unsupported`]; the relay counts the datagram
    /// as dropped instead of tearing the session down.
    fn open_udp<'a>(&'a self, _target: Target) -> OpenUdpFuture<'a> {
        Box::pin(async { Err(OutboundError::Unsupported("udp".to_string())) })
    }

    /// Whether [`Self::open_udp`] sessions carry datagrams to many
    /// destinations over one upstream mapping (endpoint-independent
    /// mapping): the relay then keeps one session per client association
    /// instead of one per destination. The default is the conservative
    /// per-destination behaviour, which every transport can serve.
    fn udp_endpoint_independent(&self) -> bool {
        false
    }

    /// Establishes a physical tunnel to the proxy server without sending a
    /// protocol request header (T219 early dial): TCP, TLS/REALITY and any
    /// encryption handshake complete, but the destination is not known yet,
    /// so no header follows. The tunnel is handed to
    /// [`Self::connect_preconnected`] of the same outbound exactly once;
    /// dropping it closes the connection unused.
    ///
    /// [`OutboundError::Unsupported`] means no tunnel was made and the caller
    /// must fall back to [`Self::connect`]; any other error is a failed dial.
    /// The default implementation makes no tunnel.
    fn preconnect<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<preconnect::ReadyTunnel, OutboundError>> + Send + 'a>>
    {
        Box::pin(async { Err(OutboundError::Unsupported("preconnect".to_string())) })
    }

    /// Turns a tunnel from [`Self::preconnect`] into a stream to `target` by
    /// sending the protocol request header. The tunnel must come from the
    /// same outbound instance that dialed it.
    ///
    /// The default implementation closes the tunnel and fails with
    /// [`OutboundError::Unsupported`].
    fn connect_preconnected<'a>(
        &'a self,
        tunnel: preconnect::ReadyTunnel,
        _target: Target,
    ) -> Pin<Box<dyn Future<Output = Result<BoxedStream, OutboundError>> + Send + 'a>> {
        Box::pin(async move {
            drop(tunnel);
            Err(OutboundError::Unsupported(
                "connect_preconnected".to_string(),
            ))
        })
    }

    /// Fast path for a physical network change (Wi-Fi <-> LTE, T225): the
    /// device IP changed under a still-running tunnel.
    ///
    /// Implementations drop or reopen *idle* physical state so the next
    /// flow dials on the new path at once, without waiting for a dead
    /// pooled socket to fail by timeout: pooled tunnels are closed, mux
    /// and HTTP pools are cleared, and live QUIC endpoints get a fresh
    /// UDP socket under the same endpoint (connection migration, streams
    /// survive). Credentials, TLS session caches and VLESS-Encryption
    /// tickets are deliberately kept, so the next TCP dial still pays at
    /// most a resumed TLS handshake / 0-RTT encryption replay.
    ///
    /// Established plain-TCP flows cannot migrate (the protocol has no
    /// such concept); they fail on their next I/O error and the stack
    /// session survives for new flows, which is the point: no TUN or
    /// stack restart. The default implementation does nothing, which is
    /// correct for outbounds that dial a fresh socket per flow and pool
    /// nothing.
    fn rebind(&self) -> RebindStats {
        RebindStats::default()
    }
}

/// Encodes `address` and `port` in the SOCKS5 address format (`ATYP`,
/// address, big-endian port) shared by Shadowsocks and Trojan.
pub(crate) fn encode_socks_address(
    address: &VlessAddress,
    port: u16,
) -> Result<Vec<u8>, OutboundError> {
    let mut encoded = Vec::with_capacity(1 + 16 + 2);
    match address {
        VlessAddress::Ipv4(ip) => {
            encoded.push(0x01);
            encoded.extend_from_slice(&ip.octets());
        }
        VlessAddress::Ipv6(ip) => {
            encoded.push(0x04);
            encoded.extend_from_slice(&ip.octets());
        }
        VlessAddress::Domain(domain) => {
            let length = u8::try_from(domain.len()).map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "target domain is longer than 255 bytes",
                )
            })?;
            encoded.push(0x03);
            encoded.push(length);
            encoded.extend_from_slice(domain.as_bytes());
        }
    }
    encoded.extend_from_slice(&port.to_be_bytes());
    Ok(encoded)
}

/// Decodes one SOCKS5 address (`ATYP`, address, big-endian port) from the
/// start of `bytes`, returning the target and how many bytes it used.
///
/// Shared by the datagram transports whose reply framing carries a SOCKS5
/// address (Shadowsocks).
pub(crate) fn decode_socks_address(bytes: &[u8]) -> Option<(Target, usize)> {
    let atyp = *bytes.first()?;
    let (address, offset) = match atyp {
        0x01 => {
            let octets: [u8; 4] = bytes.get(1..5)?.try_into().ok()?;
            (VlessAddress::Ipv4(octets.into()), 5)
        }
        0x04 => {
            let octets: [u8; 16] = bytes.get(1..17)?.try_into().ok()?;
            (VlessAddress::Ipv6(octets.into()), 17)
        }
        0x03 => {
            let length = usize::from(*bytes.get(1)?);
            let name = bytes.get(2..2 + length)?;
            let name = std::str::from_utf8(name).ok()?;
            (VlessAddress::Domain(name.into()), 2 + length)
        }
        _ => return None,
    };
    let port = u16::from_be_bytes(bytes.get(offset..offset + 2)?.try_into().ok()?);
    Some((Target { address, port }, offset + 2))
}

/// Address-family choice when dialing a host name (Xray
/// `sockopt.domainStrategy`).
///
/// The outbound-level `sockopt.domainStrategy` decides how the *server*
/// address of a proxy is resolved; the direct outbound applies it to the
/// target. `AsIs` keeps the system resolver's answer untouched.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DialStrategy {
    /// Whatever the system resolver returns (Xray `AsIs`).
    #[default]
    AsIs,
    /// Both families (Xray `UseIP`).
    UseIp,
    /// IPv4 only (Xray `UseIPv4`).
    UseIpv4,
    /// IPv6 only (Xray `UseIPv6`).
    UseIpv6,
}

impl DialStrategy {
    /// Xray names, case-insensitively; unknown values fall back to `AsIs`.
    pub fn from_config(value: Option<&str>) -> Self {
        match value.map(str::trim).map(str::to_ascii_lowercase).as_deref() {
            Some("useip") => Self::UseIp,
            Some("useipv4") => Self::UseIpv4,
            Some("useipv6") => Self::UseIpv6,
            _ => Self::AsIs,
        }
    }

    /// Drops the address families this strategy disables.
    pub fn filter(self, addresses: Vec<SocketAddr>) -> Vec<SocketAddr> {
        match self {
            Self::AsIs | Self::UseIp => addresses,
            Self::UseIpv4 => addresses.into_iter().filter(SocketAddr::is_ipv4).collect(),
            Self::UseIpv6 => addresses.into_iter().filter(SocketAddr::is_ipv6).collect(),
        }
    }
}

/// Happy Eyeballs policy for dialing a host name with several addresses
/// (RFC 8305): parallel attempts instead of waiting out a broken first
/// address (typically an IPv6 path that silently drops SYNs).
///
/// Configured per outbound as `sockopt.happyEyeballs` (`happy_eyeballs` in
/// the snake-case spelling); `off` restores the deterministic resolver
/// order, which tests and reproducible setups rely on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HappyEyeballs {
    /// RFC 8305 default: first address immediately, the next one after
    /// [`HAPPY_EYEBALLS_DELAY`], families interleaved so the second family
    /// is tried early. Engages only with more than one address.
    #[default]
    Auto,
    /// Force the race: every attempt (up to the concurrency cap) starts
    /// immediately, still in interleaved order. Costs extra SYNs on paths
    /// where the first address would have answered anyway.
    On,
    /// Never race: addresses are tried sequentially in resolver order.
    Off,
}

impl HappyEyeballs {
    /// Config names (`auto`, `on`, `off`), case-insensitive; anything else
    /// (including unset) falls back to [`Self::Auto`], mirroring
    /// [`DialStrategy::from_config`]'s tolerant parsing.
    pub fn from_config(value: Option<&str>) -> Self {
        match value.map(str::trim).map(str::to_ascii_lowercase).as_deref() {
            Some("on") => Self::On,
            Some("off") => Self::Off,
            _ => Self::Auto,
        }
    }

    /// Config-file spelling (`auto`, `on`, `off`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::On => "on",
            Self::Off => "off",
        }
    }

    /// Delay before the next staggered attempt starts; `On` starts at once.
    pub(crate) fn delay(self) -> Duration {
        match self {
            Self::Auto => HAPPY_EYEBALLS_DELAY,
            Self::On => Duration::ZERO,
            Self::Off => HAPPY_EYEBALLS_DELAY,
        }
    }

    /// Whether several addresses are raced instead of dialed sequentially.
    pub(crate) fn races(self, addresses: usize) -> bool {
        self != Self::Off && addresses > 1
    }
}

/// Delay before the next address of a race is tried (RFC 8305 §5 recommends
/// 250 ms; Xray uses the same default).
const HAPPY_EYEBALLS_DELAY: Duration = Duration::from_millis(250);

/// Default TCP connect deadline of one server address (T365).
///
/// Xray caps the TCP dial at 16 s. Without a bound the kernel keeps
/// retransmitting the SYN of a silent server for minutes (initial RTO,
/// doubling), so the whole session deadline (`DEFAULT_CONNECT_TIMEOUT`, 60 s)
/// is spent on one dead server before the failover plan can move on. The bound
/// covers only establishing the TCP connection: TLS/REALITY handshake and data
/// keep their own deadlines, so a slow but live server is not cut.
pub(crate) const DEFAULT_DIAL_TIMEOUT: Duration = Duration::from_secs(16);

/// Addresses tried at once. RFC 8305 allows a small number; Xray defaults to
/// four.
pub(crate) const HAPPY_EYEBALLS_MAX_CONCURRENT: usize = 4;

/// Opens a TCP connection to `host:port`, protecting every socket before it
/// connects.
///
/// Protection must happen before `connect`: the SYN itself has to leave the
/// tunnel, otherwise it is routed back into our own TUN and the connection
/// loops.
///
/// Resolved addresses are tried in parallel (Happy Eyeballs, RFC 8305): the
/// first one starts immediately, every [`HAPPY_EYEBALLS_DELAY`] another one is
/// started, and the first success wins. A sequential dial stalls for seconds
/// when the first address is IPv6 and the network has a broken IPv6 path -
/// common on mobile - before IPv4 is even tried. Families are interleaved so
/// the second family is present early regardless of resolver order.
/// Opens a TCP connection to `host:port`, keeping only the address families
/// `strategy` allows (Xray `sockopt.domainStrategy`) and applying the
/// `happy` race policy.
pub(crate) async fn connect_tcp_with(
    host: &str,
    port: u16,
    protector: &dyn SocketProtector,
    strategy: DialStrategy,
    happy: HappyEyeballs,
    dial_timeout: Duration,
) -> Result<TcpStream, OutboundError> {
    use crate::stage::{Stage, StageTrace};
    // An IP literal needs no resolver: skipping `lookup_host` avoids a
    // blocking-pool round trip (getaddrinfo) per connection. Xray applies
    // `sockopt.domainStrategy` only to domain destinations
    // (`transport/internet/dialer.go`: `dest.Address.Family().IsDomain()`),
    // so a literal is dialed as given: `UseIPv6` must not drop an IPv4
    // literal (and the reverse) into a `NotFound` error.
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        StageTrace::mark_current(Stage::Dns);
        let addresses = vec![SocketAddr::new(ip, port)];
        let stream = connect_resolved(
            host,
            port,
            addresses,
            protector,
            strategy,
            happy,
            dial_timeout,
        )
        .await?;
        StageTrace::mark_current(Stage::Tcp);
        return Ok(stream);
    }
    let addresses: Vec<SocketAddr> = lookup_host((host, port)).await?.collect();
    StageTrace::mark_current(Stage::Dns);
    let addresses = strategy.filter(addresses);
    let stream = connect_resolved(
        host,
        port,
        addresses,
        protector,
        strategy,
        happy,
        dial_timeout,
    )
    .await?;
    StageTrace::mark_current(Stage::Tcp);
    Ok(stream)
}

/// Connects to the first working address of an already resolved, filtered
/// list: sequentially for [`HappyEyeballs::Off`], raced otherwise. Every
/// attempt protects its own socket before connecting (see
/// [`connect_address`]), so the race never leaks an unprotected SYN, and
/// dropping a losing attempt closes its socket.
async fn connect_resolved(
    host: &str,
    port: u16,
    addresses: Vec<SocketAddr>,
    protector: &dyn SocketProtector,
    strategy: DialStrategy,
    happy: HappyEyeballs,
    dial_timeout: Duration,
) -> Result<TcpStream, OutboundError> {
    match addresses.len() {
        0 => Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("{host}:{port} resolved to no address allowed by {strategy:?}"),
        )
        .into()),
        1 => connect_address(addresses[0], protector, dial_timeout).await,
        _ if !happy.races(addresses.len()) => {
            sequential_attempts(addresses.len(), |index| {
                let address = addresses[index];
                async move { connect_address(address, protector, dial_timeout).await }
            })
            .await
        }
        _ => {
            let addresses = interleave_families(addresses);
            // The engine is generic over the attempt so the racing semantics
            // can be tested without a real blackholed network.
            race_attempts(
                addresses.len(),
                happy.delay(),
                HAPPY_EYEBALLS_MAX_CONCURRENT,
                |index| {
                    let address = addresses[index];
                    async move { connect_address(address, protector, dial_timeout).await }
                },
            )
            .await
        }
    }
}

/// Connects one address with nodelay, protecting the socket first.
///
/// The connect itself is bounded by `dial_timeout` (T365): a silent server
/// leaves the SYN unanswered and the kernel retries for minutes, which must
/// not consume the session deadline. The timeout covers only the TCP
/// handshake; everything layered on the connected socket keeps its own
/// deadlines.
async fn connect_address(
    address: SocketAddr,
    protector: &dyn SocketProtector,
    dial_timeout: Duration,
) -> Result<TcpStream, OutboundError> {
    let socket = if address.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    protector.protect(socket.as_raw_fd())?;
    // Bound kernel queueing and fail dead connections fast (T215); both
    // before connect so the SYN retransmits inherit the same timeouts.
    tune_tcp_socket(socket.as_raw_fd());
    let stream = bounded(dial_timeout, socket.connect(address)).await?;
    // Small proxy headers must not wait for Nagle/delayed ACK (design §4.1).
    stream.set_nodelay(true)?;
    Ok(stream)
}

/// Awaits `attempt`, failing with [`OutboundError::Timeout`] after `timeout`.
///
/// Dropping the connect future closes its socket, which cancels the pending
/// SYN. The timeout error is deliberately not an I/O error: it is final for
/// this server, so the failover plan moves to the next one instead of
/// retrying the same black hole.
async fn bounded<T>(
    timeout: Duration,
    attempt: impl Future<Output = std::io::Result<T>>,
) -> Result<T, OutboundError> {
    match tokio::time::timeout(timeout, attempt).await {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(error)) => Err(error.into()),
        Err(_) => Err(OutboundError::Timeout(timeout)),
    }
}

/// Alternates address families while keeping the resolver's preferred family
/// first: `[6a, 6b, 4a]` becomes `[6a, 4a, 6b]`, so the other family is tried
/// after one fallback delay instead of after every address of the first.
pub(crate) fn interleave_families(addresses: Vec<SocketAddr>) -> Vec<SocketAddr> {
    let prefer_v4 = addresses[0].is_ipv4();
    let mut v4: Vec<SocketAddr> = Vec::new();
    let mut v6: Vec<SocketAddr> = Vec::new();
    for address in addresses {
        if address.is_ipv4() {
            v4.push(address);
        } else {
            v6.push(address);
        }
    }
    let (mut first, mut second) = if prefer_v4 { (v4, v6) } else { (v6, v4) };
    first.reverse();
    second.reverse();
    let mut ordered = Vec::with_capacity(first.len() + second.len());
    loop {
        let mut pushed = false;
        if let Some(address) = first.pop() {
            ordered.push(address);
            pushed = true;
        }
        if let Some(address) = second.pop() {
            ordered.push(address);
            pushed = true;
        }
        if !pushed {
            return ordered;
        }
    }
}

/// Tries `attempts` futures one after another in index order and returns
/// the first success; when every attempt fails the last error is reported.
/// This is the deterministic [`HappyEyeballs::Off`] path.
pub(crate) async fn sequential_attempts<T, E, F, Fut>(attempts: usize, start: F) -> Result<T, E>
where
    F: Fn(usize) -> Fut,
    Fut: Future<Output = Result<T, E>> + Send,
{
    let mut last_error = None;
    for index in 0..attempts {
        match start(index).await {
            Ok(value) => return Ok(value),
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error.expect("sequential_attempts called with no attempts"))
}

/// Races `attempts` futures: attempt 0 starts immediately, another one starts
/// every `delay` (at most `max_concurrent`; a zero delay starts the whole
/// window at once), the first `Ok` wins and the rest are dropped (which
/// closes their sockets). A failure that leaves nothing running starts the
/// next attempt immediately instead of waiting out the delay, so a fast
/// refusal (RST) does not add `delay` per address. When every attempt fails
/// the last error is reported.
pub(crate) async fn race_attempts<T, E, F, Fut>(
    attempts: usize,
    delay: Duration,
    max_concurrent: usize,
    start: F,
) -> Result<T, E>
where
    F: Fn(usize) -> Fut,
    Fut: Future<Output = Result<T, E>> + Send,
{
    type Attempt<'a, T, E> = Pin<Box<dyn Future<Output = Result<T, E>> + Send + 'a>>;
    // A race with zero attempts would have no attempt to start and no error
    // to report; treating it as one keeps the caller's index valid and turns a
    // bookkeeping bug into a normal attempt instead of a panic.
    let attempts = attempts.max(1);
    let max_concurrent = max_concurrent.max(1);
    let mut running: Vec<(usize, Attempt<'_, T, E>)> = Vec::new();
    let mut next = 0usize;
    let mut last_error = None;
    let timer = tokio::time::sleep(delay);
    tokio::pin!(timer);
    std::future::poll_fn(|cx| {
        loop {
            // Start the first attempt at once and the next ones when the timer
            // fires (or immediately for a zero delay).
            let mut timer_ready = timer.as_mut().poll(cx).is_ready();
            while next < attempts
                && running.len() < max_concurrent
                && (running.is_empty() || timer_ready || delay.is_zero())
            {
                running.push((next, Box::pin(start(next))));
                next += 1;
                timer_ready = false;
                timer.as_mut().reset(tokio::time::Instant::now() + delay);
            }
            let mut index = running.len();
            let mut failed = false;
            while index > 0 {
                index -= 1;
                match running[index].1.as_mut().poll(cx) {
                    Poll::Ready(Ok(value)) => return Poll::Ready(Ok(value)),
                    Poll::Ready(Err(error)) => {
                        // Dropping the failed attempt closes its socket.
                        drop(running.swap_remove(index));
                        last_error = Some(error);
                        failed = true;
                    }
                    Poll::Pending => {}
                }
            }
            if running.is_empty() {
                if next >= attempts {
                    return Poll::Ready(Err(last_error.take().expect("at least one attempt ran")));
                }
                if failed {
                    // Nothing is in flight: start the next attempt now instead
                    // of idling until the timer the executor is waiting on.
                    continue;
                }
            }
            return Poll::Pending;
        }
    })
    .await
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::time::{Duration, Instant};

    use super::{
        DialStrategy, HappyEyeballs, connect_resolved, interleave_families, race_attempts,
        sequential_attempts,
    };

    fn addr(text: &str) -> SocketAddr {
        text.parse().expect("address")
    }

    #[test]
    fn dial_strategy_parses_xray_names_and_filters_families() {
        assert_eq!(DialStrategy::from_config(None), DialStrategy::AsIs);
        assert_eq!(DialStrategy::from_config(Some("AsIs")), DialStrategy::AsIs);
        assert_eq!(
            DialStrategy::from_config(Some("useip")),
            DialStrategy::UseIp
        );
        assert_eq!(
            DialStrategy::from_config(Some("UseIPv4")),
            DialStrategy::UseIpv4
        );
        assert_eq!(
            DialStrategy::from_config(Some("UseIPv6")),
            DialStrategy::UseIpv6
        );
        assert_eq!(
            DialStrategy::from_config(Some("unknown")),
            DialStrategy::AsIs
        );

        let both = vec![addr("[2001:db8::1]:443"), addr("192.0.2.1:443")];
        assert_eq!(DialStrategy::AsIs.filter(both.clone()), both);
        assert_eq!(DialStrategy::UseIp.filter(both.clone()), both);
        assert_eq!(
            DialStrategy::UseIpv4.filter(both.clone()),
            vec![addr("192.0.2.1:443")]
        );
        assert_eq!(
            DialStrategy::UseIpv6.filter(both),
            vec![addr("[2001:db8::1]:443")]
        );
    }

    #[test]
    fn families_interleave_with_the_preferred_one_first() {
        let ordered = interleave_families(vec![
            addr("[2001:db8::1]:443"),
            addr("[2001:db8::2]:443"),
            addr("192.0.2.1:443"),
        ]);
        assert_eq!(
            ordered,
            vec![
                addr("[2001:db8::1]:443"),
                addr("192.0.2.1:443"),
                addr("[2001:db8::2]:443"),
            ]
        );
        let ordered = interleave_families(vec![
            addr("192.0.2.1:443"),
            addr("[2001:db8::1]:443"),
            addr("192.0.2.2:443"),
        ]);
        assert_eq!(
            ordered,
            vec![
                addr("192.0.2.1:443"),
                addr("[2001:db8::1]:443"),
                addr("192.0.2.2:443"),
            ]
        );
    }

    /// The point of Happy Eyeballs: the first address never answers, the
    /// second one is only started after the fallback delay and still wins.
    #[tokio::test]
    async fn a_stalled_attempt_does_not_block_the_next_one() {
        let started = Instant::now();
        let result: Result<u32, ()> =
            race_attempts(3, Duration::from_millis(50), 4, |index| async move {
                match index {
                    0 => std::future::pending::<Result<u32, ()>>().await,
                    1 => Ok(11),
                    _ => Ok(22),
                }
            })
            .await;
        assert_eq!(result, Ok(11));
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "the race must not wait for the stalled address"
        );
    }

    #[tokio::test]
    async fn all_failures_return_the_last_error() {
        let result: Result<u32, u32> =
            race_attempts(3, Duration::from_millis(1), 4, |index| async move {
                Err(index as u32)
            })
            .await;
        assert_eq!(result, Err(2));
    }

    /// T365: a SYN into a black hole never answers, so the connect future must
    /// be cut at the dial deadline with a final (non-retryable) timeout.
    #[tokio::test(start_paused = true)]
    async fn dial_timeout_bounds_a_hanging_connect() {
        let started = tokio::time::Instant::now();
        let timeout = Duration::from_secs(16);
        let error = super::bounded::<()>(timeout, std::future::pending())
            .await
            .expect_err("a hanging connect must time out");
        assert!(
            matches!(error, crate::outbound::OutboundError::Timeout(expired) if expired == timeout),
            "unexpected: {error:?}"
        );
        assert_eq!(started.elapsed(), timeout);
    }

    /// T365: a slow but live server (TCP established after 12 s) stays under
    /// the 16 s dial bound and is not cut; the handshake deadline is separate.
    #[tokio::test(start_paused = true)]
    async fn dial_timeout_keeps_a_slow_but_live_connect() {
        let slow = async {
            tokio::time::sleep(Duration::from_secs(12)).await;
            Ok(42u32)
        };
        let value = super::bounded(Duration::from_secs(16), slow)
            .await
            .expect("a 12 s connect fits the 16 s dial bound");
        assert_eq!(value, 42);
    }

    /// A real connect error (refused, unreachable) keeps its I/O class so the
    /// existing transient-retry logic still sees it.
    #[tokio::test(start_paused = true)]
    async fn dial_timeout_does_not_relabel_connect_errors() {
        let refused = async { Err(std::io::Error::from(std::io::ErrorKind::ConnectionRefused)) };
        let error = super::bounded::<()>(Duration::from_secs(16), refused)
            .await
            .expect_err("refused");
        assert!(
            matches!(error, crate::outbound::OutboundError::Io(_)),
            "unexpected: {error:?}"
        );
    }

    /// T189: the default `send_batch` is a plain in-order loop over `send`
    /// (transports with a shared stream override it with one write).
    #[tokio::test]
    async fn default_send_batch_sends_in_order() {
        use std::sync::{Arc, Mutex};

        use bytes::Bytes;

        use crate::outbound::{OutboundError, UdpSession};

        struct Recorder {
            sent: Arc<Mutex<Vec<Bytes>>>,
        }
        impl UdpSession for Recorder {
            fn send<'a>(
                &'a mut self,
                payload: &'a [u8],
            ) -> std::pin::Pin<
                Box<dyn std::future::Future<Output = Result<(), OutboundError>> + Send + 'a>,
            > {
                self.sent
                    .lock()
                    .expect("sent")
                    .push(Bytes::copy_from_slice(payload));
                Box::pin(async { Ok(()) })
            }
            fn recv(
                &mut self,
            ) -> std::pin::Pin<
                Box<dyn std::future::Future<Output = Result<Bytes, OutboundError>> + Send + '_>,
            > {
                Box::pin(std::future::pending())
            }
        }

        let sent = Arc::new(Mutex::new(Vec::new()));
        let mut session = Recorder {
            sent: Arc::clone(&sent),
        };
        let batch = vec![
            Bytes::from_static(b"a"),
            Bytes::new(),
            Bytes::from_static(b"ccc"),
        ];
        session.send_batch(&batch).await.expect("send_batch");
        session.send_batch(&[]).await.expect("empty batch");
        assert_eq!(*sent.lock().expect("sent"), batch);
    }

    #[tokio::test]
    async fn zero_attempts_behaves_like_one() {
        let result: Result<u32, ()> =
            race_attempts(0, Duration::from_millis(1), 4, |_| async { Ok(7) }).await;
        assert_eq!(result, Ok(7));
    }

    #[tokio::test]
    async fn at_most_max_concurrent_attempts_run() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        let active = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let active_in = Arc::clone(&active);
        let peak_in = Arc::clone(&peak);
        let result: Result<u32, ()> =
            race_attempts(10, Duration::from_millis(1), 2, move |_index| {
                let active = Arc::clone(&active_in);
                let peak = Arc::clone(&peak_in);
                async move {
                    let now = active.fetch_add(1, Ordering::SeqCst) + 1;
                    peak.fetch_max(now, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    active.fetch_sub(1, Ordering::SeqCst);
                    Ok(7)
                }
            })
            .await;
        assert_eq!(result, Ok(7));
        assert!(peak.load(Ordering::SeqCst) <= 2);
    }

    #[test]
    fn happy_eyeballs_parses_config_names() {
        assert_eq!(HappyEyeballs::from_config(None), HappyEyeballs::Auto);
        assert_eq!(
            HappyEyeballs::from_config(Some("auto")),
            HappyEyeballs::Auto
        );
        assert_eq!(
            HappyEyeballs::from_config(Some("AUTO")),
            HappyEyeballs::Auto
        );
        assert_eq!(HappyEyeballs::from_config(Some(" on ")), HappyEyeballs::On);
        assert_eq!(HappyEyeballs::from_config(Some("off")), HappyEyeballs::Off);
        assert_eq!(
            HappyEyeballs::from_config(Some("nonsense")),
            HappyEyeballs::Auto
        );
        assert_eq!(HappyEyeballs::Auto.as_str(), "auto");
        assert_eq!(HappyEyeballs::On.as_str(), "on");
        assert_eq!(HappyEyeballs::Off.as_str(), "off");
        assert!(!HappyEyeballs::Off.races(3));
        assert!(!HappyEyeballs::Auto.races(1));
        assert!(HappyEyeballs::Auto.races(2));
        assert!(HappyEyeballs::On.races(2));
    }

    /// Guard counted on drop: proves a losing attempt future (and with it
    /// the socket it holds) is actually cancelled, not left hanging.
    struct DropGuard(std::sync::Arc<std::sync::atomic::AtomicUsize>);
    impl Drop for DropGuard {
        fn drop(&mut self) {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    #[tokio::test]
    async fn winning_attempt_cancels_the_losers() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let dropped = std::sync::Arc::new(AtomicUsize::new(0));
        let guard = std::sync::Arc::clone(&dropped);
        let result: Result<u32, ()> =
            race_attempts(2, Duration::from_millis(10), 4, move |index| {
                let guard = std::sync::Arc::clone(&guard);
                async move {
                    if index == 0 {
                        let _held = DropGuard(guard);
                        std::future::pending::<Result<u32, ()>>().await
                    } else {
                        Ok(5)
                    }
                }
            })
            .await;
        assert_eq!(result, Ok(5));
        assert_eq!(
            dropped.load(Ordering::SeqCst),
            1,
            "the stalled loser must be dropped when the winner returns"
        );
    }

    #[tokio::test]
    async fn timeout_cancels_every_running_attempt() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let dropped = std::sync::Arc::new(AtomicUsize::new(0));
        let started = std::sync::Arc::clone(&dropped);
        let result = tokio::time::timeout(
            Duration::from_millis(40),
            race_attempts(3, Duration::from_millis(1), 4, move |_index| {
                let started = std::sync::Arc::clone(&started);
                async move {
                    let _held = DropGuard(started);
                    std::future::pending::<Result<u32, ()>>().await
                }
            }),
        )
        .await;
        assert!(result.is_err(), "all attempts stall: the timeout must fire");
        assert_eq!(
            dropped.load(Ordering::SeqCst),
            3,
            "every started attempt is dropped with the timed-out race"
        );
    }

    #[tokio::test]
    async fn on_mode_starts_attempts_without_the_stagger() {
        let started = Instant::now();
        let result: Result<u32, ()> =
            race_attempts(2, HappyEyeballs::On.delay(), 4, |index| async move {
                match index {
                    0 => std::future::pending::<Result<u32, ()>>().await,
                    _ => Ok(3),
                }
            })
            .await;
        assert_eq!(result, Ok(3));
        assert!(
            started.elapsed() < Duration::from_millis(200),
            "On must not wait out the 250 ms stagger: {:?}",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn sequential_attempts_stop_at_the_first_success() {
        let result: Result<u32, u32> = sequential_attempts(3, |index| async move {
            match index {
                0 => Err(10),
                1 => Ok(11),
                _ => Ok(12),
            }
        })
        .await;
        assert_eq!(result, Ok(11));
        let result: Result<u32, u32> =
            sequential_attempts(3, |index| async move { Err(index as u32) }).await;
        assert_eq!(result, Err(2));
    }

    /// The measurement: an IPv6 address that silently drops SYNs (attempt 0
    /// never answers, like a kerned retransmit wait) ahead of a working
    /// IPv4. Sequential dialing reaches IPv4 only at the outer connect
    /// timeout; the race reaches it after the 250 ms stagger.
    #[tokio::test]
    async fn blackholed_first_address_races_in_250ms_sequential_times_out() {
        let sequential_deadline = Duration::from_millis(1200);
        let started = Instant::now();
        let sequential: Result<u32, ()> = tokio::time::timeout(
            sequential_deadline,
            sequential_attempts(2, |index| async move {
                match index {
                    0 => std::future::pending::<Result<u32, ()>>().await,
                    _ => Ok(1),
                }
            }),
        )
        .await
        .unwrap_or(Err(()));
        let sequential_elapsed = started.elapsed();
        assert!(
            sequential.is_err() && sequential_elapsed >= sequential_deadline,
            "sequential: {sequential:?} after {sequential_elapsed:?}"
        );

        let started = Instant::now();
        let raced: Result<u32, ()> = race_attempts(
            2,
            HappyEyeballs::Auto.delay(),
            super::HAPPY_EYEBALLS_MAX_CONCURRENT,
            |index| async move {
                match index {
                    0 => std::future::pending::<Result<u32, ()>>().await,
                    _ => Ok(1),
                }
            },
        )
        .await;
        let raced_elapsed = started.elapsed();
        eprintln!(
            "T212 blackhole: sequential=timeout@{sequential_elapsed:?} raced={raced_elapsed:?}"
        );
        assert_eq!(raced, Ok(1));
        assert!(
            raced_elapsed >= Duration::from_millis(200) && raced_elapsed < Duration::from_secs(1),
            "the race must win at the ~250 ms stagger, got {raced_elapsed:?}"
        );
        assert!(raced_elapsed * 4 < sequential_elapsed);
    }

    /// Counts protected sockets; each raced/sequential attempt must protect
    /// its own socket before connecting.
    #[derive(Debug, Default)]
    struct CountingProtector {
        calls: std::sync::atomic::AtomicUsize,
    }
    impl super::SocketProtector for CountingProtector {
        fn protect(&self, _fd: std::os::fd::RawFd) -> Result<(), super::ProtectError> {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }
    }

    async fn closed_port() -> SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        drop(listener);
        addr
    }

    async fn listening(addr: &str) -> Option<tokio::net::TcpListener> {
        tokio::net::TcpListener::bind(addr).await.ok()
    }

    #[tokio::test]
    async fn resolved_ipv4_only_and_ipv6_only() {
        let protector = CountingProtector::default();
        let v4 = listening("127.0.0.1:0").await.expect("ipv4 listener");
        let addr = v4.local_addr().expect("addr");
        let stream = connect_resolved(
            "127.0.0.1",
            addr.port(),
            vec![addr],
            &protector,
            DialStrategy::AsIs,
            HappyEyeballs::Auto,
            Duration::from_secs(16),
        )
        .await
        .expect("ipv4 only connects");
        assert!(stream.peer_addr().expect("peer").is_ipv4());

        // IPv6 loopback may not exist on every host; skip silently there.
        if let Some(v6) = listening("[::1]:0").await {
            let addr = v6.local_addr().expect("addr");
            let stream = connect_resolved(
                "::1",
                addr.port(),
                vec![addr],
                &protector,
                DialStrategy::AsIs,
                HappyEyeballs::Off,
                Duration::from_secs(16),
            )
            .await
            .expect("ipv6 only connects");
            assert!(stream.peer_addr().expect("peer").is_ipv6());
        }
    }

    /// Dual-stack dialing: the first address is IPv6 and dead, the IPv4 one
    /// is alive. Every policy must reach the working family (the race does it
    /// after the 250 ms stagger, sequential after the immediate refusal), and
    /// both orders must work - the family that works is not assumed to be the
    /// one the resolver listed first.
    #[tokio::test]
    async fn dual_stack_falls_back_to_the_other_family() {
        use std::sync::atomic::Ordering;
        let v4_listener = listening("127.0.0.1:0").await.expect("ipv4 listener");
        let v4 = v4_listener.local_addr().expect("addr");
        let Some(v6_listener) = listening("[::1]:0").await else {
            return;
        };
        let dead_v6 = v6_listener.local_addr().expect("addr");
        // Dropped, not blackholed: connecting gets an immediate RST, so the
        // test measures the family fallback, not a kernel retransmit wait.
        drop(v6_listener);
        for happy in [HappyEyeballs::Auto, HappyEyeballs::On, HappyEyeballs::Off] {
            let protector = CountingProtector::default();
            let stream = connect_resolved(
                "dual.example",
                v4.port(),
                vec![dead_v6, v4],
                &protector,
                DialStrategy::AsIs,
                happy,
                Duration::from_secs(5),
            )
            .await
            .expect("the working family must be reached");
            assert_eq!(stream.peer_addr().expect("peer"), v4, "{happy:?}");
            assert_eq!(protector.calls.load(Ordering::SeqCst), 2, "{happy:?}");
        }

        // Reverse order: IPv6 first and alive, IPv4 second and dead.
        let Some(v6_listener) = listening("[::1]:0").await else {
            return;
        };
        let v6 = v6_listener.local_addr().expect("addr");
        let dead_v4 = closed_port().await;
        let stream = connect_resolved(
            "dual.example",
            v6.port(),
            vec![v6, dead_v4],
            &CountingProtector::default(),
            DialStrategy::AsIs,
            HappyEyeballs::Auto,
            Duration::from_secs(5),
        )
        .await
        .expect("ipv6 must connect");
        assert!(stream.peer_addr().expect("peer").is_ipv6());
    }

    /// Xray applies `sockopt.domainStrategy` only to domain destinations
    /// (`transport/internet/dialer.go`: `dest.Address.Family().IsDomain()`);
    /// an IP literal is dialed as given. Filtering the literal turned a
    /// valid IPv4 address into `NotFound` under `UseIPv6` (and the reverse).
    #[tokio::test]
    async fn a_literal_address_is_not_filtered_by_the_domain_strategy() {
        let protector = CountingProtector::default();
        let v4 = listening("127.0.0.1:0").await.expect("ipv4 listener");
        let addr = v4.local_addr().expect("addr");
        let stream = super::connect_tcp_with(
            "127.0.0.1",
            addr.port(),
            &protector,
            DialStrategy::UseIpv6,
            HappyEyeballs::Auto,
            Duration::from_secs(5),
        )
        .await
        .expect("an IPv4 literal is dialed even under UseIPv6");
        assert_eq!(stream.peer_addr().expect("peer"), addr);

        if let Some(v6) = listening("[::1]:0").await {
            let addr = v6.local_addr().expect("addr");
            let stream = super::connect_tcp_with(
                "::1",
                addr.port(),
                &protector,
                DialStrategy::UseIpv4,
                HappyEyeballs::Auto,
                Duration::from_secs(5),
            )
            .await
            .expect("an IPv6 literal is dialed even under UseIPv4");
            assert_eq!(stream.peer_addr().expect("peer"), addr);
        }
    }

    #[tokio::test]
    async fn resolved_race_off_and_all_fail() {
        use std::sync::atomic::Ordering;
        let good_listener = listening("127.0.0.1:0").await.expect("listener");
        let good = good_listener.local_addr().expect("addr");
        let dead = closed_port().await;

        for happy in [HappyEyeballs::Auto, HappyEyeballs::On, HappyEyeballs::Off] {
            let protector = CountingProtector::default();
            let stream = connect_resolved(
                "127.0.0.1",
                good.port(),
                vec![dead, good],
                &protector,
                DialStrategy::AsIs,
                happy,
                Duration::from_secs(16),
            )
            .await
            .expect("second address works");
            assert_eq!(stream.peer_addr().expect("peer"), good, "{happy:?}");
            assert_eq!(protector.calls.load(Ordering::SeqCst), 2, "{happy:?}");
        }

        // Off is deterministic: first success wins, later addresses are
        // never dialed (exactly one protected socket).
        let protector = CountingProtector::default();
        let _stream = connect_resolved(
            "127.0.0.1",
            good.port(),
            vec![good, dead],
            &protector,
            DialStrategy::AsIs,
            HappyEyeballs::Off,
            Duration::from_secs(16),
        )
        .await
        .expect("first address works");
        assert_eq!(protector.calls.load(Ordering::SeqCst), 1);

        for happy in [HappyEyeballs::Auto, HappyEyeballs::Off] {
            let protector = CountingProtector::default();
            let dead2 = closed_port().await;
            let error = connect_resolved(
                "127.0.0.1",
                dead.port(),
                vec![dead, dead2],
                &protector,
                DialStrategy::AsIs,
                happy,
                Duration::from_secs(16),
            )
            .await
            .expect_err("every address refused");
            assert!(
                matches!(error, super::OutboundError::Io(_)),
                "{happy:?}: {error:?}"
            );
        }
    }

    #[test]
    fn socks_address_round_trips() {
        use svwin_proto::vless::VlessAddress;

        let targets = [
            super::Target {
                address: VlessAddress::Ipv4([192, 0, 2, 7].into()),
                port: 53,
            },
            super::Target {
                address: VlessAddress::Ipv6("2001:db8::7".parse().expect("ipv6")),
                port: 443,
            },
            super::Target {
                address: VlessAddress::Domain("example.com".into()),
                port: 8443,
            },
        ];
        for target in targets {
            let encoded =
                super::encode_socks_address(&target.address, target.port).expect("encode");
            let (decoded, used) = super::decode_socks_address(&encoded).expect("decode");
            assert_eq!(decoded, target);
            assert_eq!(used, encoded.len());
        }
        assert!(super::decode_socks_address(&[]).is_none());
        assert!(super::decode_socks_address(&[0x09, 0, 0]).is_none());
        assert!(super::decode_socks_address(&[0x01, 1, 2]).is_none());
    }
}
