//! Local SOCKS5 server: TCP CONNECT and UDP ASSOCIATE.
//!
//! The server is the desktop data plane. Every accepted flow is turned into a
//! [`FlowMeta`] and routed by the same [`Router`] the Android tunnel uses, so
//! routing rules, direct/block outbounds and proxy protocols behave exactly as
//! on the phone. SOCKS5 itself adds no protocol knowledge: it only translates
//! the SOCKS address form into [`Target`].
//!
//! - CONNECT relays a TCP stream through `Outbound::connect`;
//! - the tunnel to the default outbound is dialed at `accept`, in parallel
//!   with the SOCKS5 greeting/request (T219 early dial): the client-side
//!   handshake overlaps the server-side TCP/TLS/REALITY/encryption setup, so
//!   a slow client costs no extra server round trip. The tunnel carries no
//!   protocol header until the CONNECT target is known; a routing mismatch,
//!   a non-CONNECT command or a failed client handshake cancels it unused;
//! - UDP ASSOCIATE keeps one upstream datagram channel per client when the
//!   outbound supports endpoint-independent mapping (TUIC, Hysteria2,
//!   Shadowsocks: one session carries every destination, replies keep their
//!   source address) and falls back to one session per destination
//!   (`Outbound::open_udp`) otherwise; replies are rewritten into SOCKS5 UDP
//!   headers either way;
//! - BIND and authentication methods other than "no auth" are refused.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::{BufMut, Bytes, BytesMut};
use svwin_core::outbound::preconnect::ReadyTunnel;
use svwin_core::outbound::vless::RequestSemantics;
use svwin_core::outbound::{BoxedStream, Outbound, OutboundError, Target, UdpRecv, UdpSend};
use svwin_core::relay::UdpActivity;
use svwin_core::router::Router;
use svwin_core::routing::{FlowMeta, Network};
use svwin_core::sniff::{SniffingConfig, sniff_stream};
use svwin_proto::vless::VlessAddress;
use svwin_transport::dns::DnsResolver;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch};
use tokio::task::JoinSet;

/// SOCKS version this server speaks.
pub const SOCKS_VERSION: u8 = 5;

/// No-authentication method.
const METHOD_NO_AUTH: u8 = 0x00;
/// "No acceptable methods" reply.
const METHOD_NONE: u8 = 0xFF;
/// Reserved byte.
const RSV: u8 = 0x00;
/// TCP CONNECT command.
const CMD_CONNECT: u8 = 0x01;
/// Success reply code.
const REPLY_SUCCESS: u8 = 0x00;
/// UDP fragment field value meaning "standalone datagram".
const FRAG_NONE: u8 = 0x00;
/// Largest SOCKS5 UDP datagram read from or written to a client.
const MAX_UDP_DATAGRAM: usize = 65_535;
/// Datagrams drained from the relay socket per wakeup (T189 burst).
const UDP_RX_BURST: usize = 64;
/// Datagrams handed to one `send_batch` at most.
const UDP_BATCH_MAX: usize = 32;
/// Bytes handed to one `send_batch` at most.
const UDP_BATCH_BYTES: usize = 256 * 1024;
/// Largest buffer kept in the association pool; bigger ones are dropped so
/// the pool cannot pin megabytes per association.
const UDP_POOL_MAX_BUFFER: usize = 8 * 1024;

/// Hint shown in SOCKS5 mode: applications use the proxy only when they are
/// configured to.
///
/// The GUI shows it on the connect screen and the CLI logs it on startup: a
/// SOCKS5 server does not capture traffic by itself, unlike the TUN mode.
pub const APP_PROXY_HINT: &str =
    "в SOCKS-режиме приложения используют прокси, только если настроены на него";

/// [`APP_PROXY_HINT`] with the listen address.
pub fn app_proxy_hint(addr: SocketAddr) -> String {
    format!("{APP_PROXY_HINT}: SOCKS5 {addr}")
}

/// SOCKS5 commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Command {
    /// TCP CONNECT.
    Connect,
    /// TCP BIND (not supported).
    Bind,
    /// UDP ASSOCIATE.
    UdpAssociate,
}

/// One parsed SOCKS5 request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    /// Requested command.
    pub command: Command,
    /// Destination address and port.
    pub target: Target,
}

/// Errors of the SOCKS5 layer.
#[derive(Debug, Error)]
pub enum Socks5Error {
    /// Socket I/O failed.
    #[error("socks5 I/O: {0}")]
    Io(#[from] std::io::Error),
    /// The peer sent something that is not SOCKS5.
    #[error("socks5 protocol error: {0}")]
    Protocol(&'static str),
    /// The peer asked for a command this server does not implement; answered
    /// with reply code 0x07.
    #[error("socks5 command not supported: {0:#04x}")]
    UnsupportedCommand(u8),
    /// The peer asked for an address type this server does not implement;
    /// answered with reply code 0x08.
    #[error("socks5 address type not supported: {0:#04x}")]
    UnsupportedAddressType(u8),
    /// The listener could not be bound.
    #[error("cannot bind {addr}: {source}")]
    Bind {
        /// Requested address.
        addr: SocketAddr,
        /// Underlying error.
        #[source]
        source: std::io::Error,
    },
}

/// Live counters of the SOCKS5 server, shared with a GUI or a monitor.
#[derive(Debug, Default)]
pub struct Socks5Stats {
    /// Bytes relayed from clients to the tunnel.
    pub up_bytes: AtomicU64,
    /// Bytes relayed from the tunnel to clients.
    pub down_bytes: AtomicU64,
    /// TCP connections accepted since the server started.
    pub total_connections: AtomicU64,
    /// TCP connections currently open.
    pub active_connections: AtomicU64,
    /// Early dials started at `accept` (T219).
    pub early_dial_started: AtomicU64,
    /// Early tunnels consumed by a CONNECT of the outbound that dialed them.
    pub early_dial_used: AtomicU64,
    /// Early dials that failed and were reported as the CONNECT failure.
    pub early_dial_failed: AtomicU64,
    /// Early dials canceled unused (client handshake failed, non-CONNECT
    /// command, or routing sent the flow to a different outbound).
    pub early_dial_discarded: AtomicU64,
    /// CONNECT success replies written before the tunnel was ready (T354).
    pub lazy_replies: AtomicU64,
    /// Tunnels that failed after a lazy success reply: the client stream was
    /// closed instead of receiving a SOCKS error.
    pub lazy_reply_failed: AtomicU64,
    /// UDP associations opened since the server started.
    pub udp_associations: AtomicU64,
    /// UDP associations currently open.
    pub udp_active_associations: AtomicU64,
    /// Outbound UDP sessions opened.
    pub udp_sessions: AtomicU64,
    /// Outbound UDP sessions that failed to open.
    pub udp_sessions_failed: AtomicU64,
    /// Successful batched sends (T189): `udp_datagrams_up / udp_batches`
    /// is the average batch size.
    pub udp_batches: AtomicU64,
    /// UDP datagrams relayed from clients to the tunnel.
    pub udp_datagrams_up: AtomicU64,
    /// UDP datagrams relayed from the tunnel to clients.
    pub udp_datagrams_down: AtomicU64,
    /// UDP datagrams dropped (bad header, fragmented, queue or limit full).
    pub udp_datagrams_dropped: AtomicU64,
    /// Payload buffers taken from the association pool.
    pub udp_pool_reused: AtomicU64,
    /// Payload buffers allocated because the pool was empty.
    pub udp_pool_missed: AtomicU64,
    /// Payload buffers returned to the pool after a send.
    pub udp_buffers_returned: AtomicU64,
    /// Payload buffers the transport still shares, so they were dropped
    /// instead of being pooled.
    pub udp_buffers_shared: AtomicU64,
}

impl Socks5Stats {
    /// Adds one accepted connection.
    fn connection_opened(&self) {
        self.total_connections.fetch_add(1, Ordering::Relaxed);
        self.active_connections.fetch_add(1, Ordering::Relaxed);
    }

    /// Marks one connection closed.
    fn connection_closed(&self) {
        self.active_connections.fetch_sub(1, Ordering::Relaxed);
    }

    /// Adds relayed bytes.
    fn add(&self, up: u64, down: u64) {
        self.up_bytes.fetch_add(up, Ordering::Relaxed);
        self.down_bytes.fetch_add(down, Ordering::Relaxed);
    }

    /// Counts one started early dial.
    fn early_dial_started(&self) {
        self.early_dial_started.fetch_add(1, Ordering::Relaxed);
    }

    /// Counts one early tunnel handed to a CONNECT.
    fn early_dial_used(&self) {
        self.early_dial_used.fetch_add(1, Ordering::Relaxed);
    }

    /// Counts one failed early dial reported at CONNECT.
    fn early_dial_failed(&self) {
        self.early_dial_failed.fetch_add(1, Ordering::Relaxed);
    }

    /// Counts one early dial canceled unused.
    fn early_dial_discarded(&self) {
        self.early_dial_discarded.fetch_add(1, Ordering::Relaxed);
    }

    /// Counts one success reply written before the tunnel was ready.
    fn lazy_replied(&self) {
        self.lazy_replies.fetch_add(1, Ordering::Relaxed);
    }

    /// Counts one tunnel that failed after a lazy success reply.
    fn lazy_reply_failed(&self) {
        self.lazy_reply_failed.fetch_add(1, Ordering::Relaxed);
    }

    /// Counts one opened UDP association.
    fn udp_association_opened(&self) {
        self.udp_associations.fetch_add(1, Ordering::Relaxed);
        self.udp_active_associations.fetch_add(1, Ordering::Relaxed);
    }

    /// Counts one closed UDP association.
    fn udp_association_closed(&self) {
        self.udp_active_associations.fetch_sub(1, Ordering::Relaxed);
    }

    /// Counts one opened outbound UDP session.
    fn udp_session_opened(&self) {
        self.udp_sessions.fetch_add(1, Ordering::Relaxed);
    }

    /// Counts one outbound UDP session that could not be opened.
    fn udp_session_failed(&self) {
        self.udp_sessions_failed.fetch_add(1, Ordering::Relaxed);
    }

    /// Counts one successful batched send.
    fn udp_batch_sent(&self) {
        self.udp_batches.fetch_add(1, Ordering::Relaxed);
    }

    /// Counts one datagram relayed to the tunnel.
    fn udp_datagram_up(&self) {
        self.udp_datagrams_up.fetch_add(1, Ordering::Relaxed);
    }

    /// Counts one datagram relayed to the client.
    fn udp_datagram_down(&self) {
        self.udp_datagrams_down.fetch_add(1, Ordering::Relaxed);
    }

    /// Counts one dropped datagram.
    fn udp_datagram_dropped(&self) {
        self.udp_datagrams_dropped.fetch_add(1, Ordering::Relaxed);
    }
}

/// Upstream mapping behaviour of a UDP ASSOCIATE (RFC 4787 §4.1, §5).
///
/// The mapping is how one client datagram socket is represented upstream: one
/// flow per destination (endpoint-dependent, what every transport can serve)
/// or one flow per client association (endpoint-independent, the NAT
/// behaviour games and P2P expect). Filtering decides which replies are
/// forwarded to the client.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UdpMappingMode {
    /// One upstream flow per destination: the historical behaviour.
    EndpointDependent,
    /// Endpoint-independent mapping when the outbound supports it, and only
    /// replies from destinations the client has sent to (address-restricted
    /// filtering, RFC 4787 §5). The safe default.
    #[default]
    AddressRestricted,
    /// Endpoint-independent mapping and replies from any address (endpoint-
    /// independent filtering: a full-cone NAT). Needed for inbound P2P
    /// connections; opt in explicitly.
    FullCone,
}

impl UdpMappingMode {
    /// Whether this mode asks for endpoint-independent mapping.
    fn endpoint_independent(self) -> bool {
        !matches!(self, Self::EndpointDependent)
    }

    /// Whether replies are filtered by the destinations the client contacted.
    fn is_restricted(self) -> bool {
        matches!(self, Self::AddressRestricted)
    }
}

impl std::str::FromStr for UdpMappingMode {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "endpoint-dependent" | "endpoint_dependent" | "edm" => Ok(Self::EndpointDependent),
            "address-restricted" | "address_restricted" | "restricted" | "auto" => {
                Ok(Self::AddressRestricted)
            }
            "full-cone" | "full_cone" | "fullcone" => Ok(Self::FullCone),
            other => Err(format!(
                "unknown UDP mapping mode {other:?} (endpoint-dependent|address-restricted|full-cone)"
            )),
        }
    }
}

/// Tunables of the SOCKS5 server.
#[derive(Debug, Clone)]
pub struct Socks5Options {
    /// Address the TCP listener binds.
    pub listen: SocketAddr,
    /// Try `SO_REUSEPORT` and one accept queue per runtime worker (T340).
    ///
    /// With several listener sockets the kernel hashes every new connection
    /// to one of them at SYN time, so the accept loops never compete for the
    /// same queue. Where the option is unavailable (non-Linux) or refused,
    /// [`bind_sharded`] falls back to one ordinary listener.
    pub reuse_port: bool,
    /// Listener sockets to bind when [`Self::reuse_port`] is set; one per
    /// runtime worker in the daemon. Always at least one.
    pub listeners: usize,
    /// How long a shutdown drains queued connections and waits for in-flight
    /// ones before aborting them (T340).
    ///
    /// Closing a `SO_REUSEPORT` listener resets the connections still in its
    /// accept queue (LWN 1.12), so shutdown accepts what is queued first;
    /// this is also the window established relays get to finish.
    pub drain_timeout: Duration,
    /// Simultaneous TCP connections.
    pub max_connections: usize,
    /// Deadline for the client greeting and request of one connection.
    ///
    /// Covers only the SOCKS5 handshake, never the relay that follows: a
    /// client that connects and stalls would otherwise hold a connection
    /// slot (and its early dial) forever, and enough of them would starve
    /// the listener. Zero disables the deadline.
    pub handshake_timeout: Duration,
    /// Idle timeout of one UDP NAT entry.
    pub udp_idle: Duration,
    /// Upper bound on UDP NAT entries per association.
    pub udp_max_sessions: usize,
    /// Simultaneous UDP ASSOCIATE control connections.
    pub udp_max_associations: usize,
    /// Datagrams queued per UDP session before new ones are dropped.
    ///
    /// Sized for a burst: a QUIC handshake or a game lobby update sends tens
    /// of datagrams back to back. With 64, a 100-datagram burst lost 37 %
    /// (T280, real server); 256 holds it. Buffers are sized to the datagram,
    /// so the memory cost follows real traffic, not the limit.
    pub udp_queue: usize,
    /// How UDP ASSOCIATE maps destinations upstream (T344).
    ///
    /// The default is address-restricted: one upstream channel per client
    /// when the selected outbound advertises
    /// [`Outbound::udp_endpoint_independent`](svwin_core::outbound::Outbound::udp_endpoint_independent),
    /// one flow per destination otherwise. Every mode falls back per
    /// destination for transports that cannot share a mapping, so enabling
    /// one never breaks a protocol.
    pub udp_mapping: UdpMappingMode,
    /// Optional live counters.
    pub stats: Option<Arc<Socks5Stats>>,
    /// Dial the default outbound's tunnel at `accept`, in parallel with the
    /// SOCKS5 handshake (T219). Disable for routing-heavy configurations
    /// where most flows leave the default route: every such connection then
    /// pays one canceled dial. Outbounds without an early tunnel report
    /// `Unsupported` and nothing is dialed.
    pub early_dial: bool,
    /// Reply to a valid CONNECT before the outbound tunnel is ready (T354).
    ///
    /// The success reply is written as soon as the request is parsed and
    /// routed, then the dial continues in the background while the client may
    /// already send data (Xray behaves this way). A dial that fails after the
    /// reply cannot be reported in SOCKS anymore: the client stream is closed
    /// instead, and the failure is counted in
    /// [`Socks5Stats::lazy_reply_failed`]. A dial that has already failed on
    /// the first poll still gets the ordinary error reply, and validation
    /// errors (bad request, BIND, unsupported address) are unchanged.
    pub lazy_reply: bool,
    /// What a client's payload promises about being sent again after a
    /// failed 0-RTT attempt (T317).
    ///
    /// CONNECT carries an opaque TCP stream, so the SOCKS5 server cannot tell
    /// a GET from a POST. The default [`RequestSemantics::NonIdempotent`]
    /// never replays request bytes that already reached the tunnel; set
    /// [`RequestSemantics::Idempotent`] only when every client of this
    /// listener sends requests a repeat cannot duplicate.
    pub request_semantics: RequestSemantics,
    /// Resolver used for the `IPIfNonMatch`/`IPOnDemand` second pass of TCP
    /// CONNECT (T320).
    ///
    /// `None` keeps the historical behaviour: a domain flow is matched by its
    /// name only and never resolved. When set, it must be built from the
    /// subscription's DNS servers (never a provider/system resolver chosen
    /// behind the user's back), so TTLs and the no-leak policy of the TUN path
    /// apply here too.
    pub dns: Option<Arc<DnsResolver>>,
}

impl Default for Socks5Options {
    fn default() -> Self {
        Self {
            listen: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1080),
            reuse_port: false,
            listeners: 1,
            drain_timeout: Duration::from_millis(250),
            max_connections: 512,
            handshake_timeout: Duration::from_secs(30),
            udp_idle: Duration::from_secs(60),
            udp_max_sessions: 1024,
            udp_max_associations: 256,
            udp_queue: 256,
            udp_mapping: UdpMappingMode::default(),
            stats: None,
            early_dial: true,
            lazy_reply: false,
            request_semantics: RequestSemantics::NonIdempotent,
            dns: None,
        }
    }
}

/// Backlog of the listener sockets (tokio's own default for
/// [`TcpListener::bind`]; the kernel caps it at `somaxconn`).
const LISTEN_BACKLOG: i32 = 1024;

/// Binds the SOCKS5 listener.
///
/// # Errors
///
/// [`Socks5Error::Bind`] when the address is unavailable.
pub async fn bind(options: &Socks5Options) -> Result<TcpListener, Socks5Error> {
    TcpListener::bind(options.listen)
        .await
        .map_err(|source| Socks5Error::Bind {
            addr: options.listen,
            source,
        })
}

/// Binds the SOCKS5 listener set: `options.listeners` sockets on the same
/// address with `SO_REUSEADDR` + `SO_REUSEPORT` when [`Socks5Options::reuse_port`]
/// is set and the platform supports it, one ordinary listener otherwise.
///
/// Every returned socket is a separate kernel accept queue; pass them to
/// [`serve_sharded`]. A port of 0 is resolved once: the first socket picks the
/// ephemeral port and the rest bind to it, so the whole set shares one port.
///
/// # Errors
///
/// [`Socks5Error::Bind`] when even the first socket cannot be bound. A refused
/// `SO_REUSEPORT` (or a failed extra bind) is not an error: the set shrinks to
/// the sockets that did bind, at least one.
pub async fn bind_sharded(options: &Socks5Options) -> Result<Vec<TcpListener>, Socks5Error> {
    let count = shard_count(options.reuse_port, options.listeners);
    let addr = options.listen;
    let std_listeners =
        bind_std_sharded(addr, count).map_err(|source| Socks5Error::Bind { addr, source })?;
    std_listeners
        .into_iter()
        .map(|listener| {
            listener.set_nonblocking(true)?;
            TcpListener::from_std(listener)
        })
        .collect::<Result<Vec<_>, std::io::Error>>()
        .map_err(|source| Socks5Error::Bind { addr, source })
}

/// Listener count for a sharding request: the platform decides whether
/// `SO_REUSEPORT` can be used at all.
fn shard_count(reuse_port: bool, listeners: usize) -> usize {
    if reuse_port && reuse_port_supported() {
        listeners.max(1)
    } else {
        1
    }
}

/// Whether this build can create several `SO_REUSEPORT` listeners.
///
/// Linux (the desktop daemon) supports it since 3.9. Android is Linux too but
/// the phone runs the TUN data plane, not this SOCKS server; every other
/// platform falls back to one listener (`SO_REUSEPORT` means "last bind wins"
/// on macOS, which is not sharding).
fn reuse_port_supported() -> bool {
    cfg!(target_os = "linux")
}

/// Binds `count` sockets on `addr`; the first one decides the port when
/// `addr` has port 0.
fn bind_std_sharded(addr: SocketAddr, count: usize) -> std::io::Result<Vec<std::net::TcpListener>> {
    let sharded = count > 1;
    bind_sharded_with(addr, count, |addr| bind_std(addr, sharded))
}

/// Testable core of [`bind_std_sharded`]: the first bind must succeed, extra
/// ones may fail (the kernel refusing `SO_REUSEPORT` shows up as
/// `EADDRINUSE` on the second bind) and the set keeps what bound.
fn bind_sharded_with<F>(
    addr: SocketAddr,
    count: usize,
    mut bind_one: F,
) -> std::io::Result<Vec<std::net::TcpListener>>
where
    F: FnMut(SocketAddr) -> std::io::Result<std::net::TcpListener>,
{
    let count = count.max(1);
    let first = bind_one(addr)?;
    if count == 1 {
        return Ok(vec![first]);
    }
    // Port 0: every socket would otherwise pick its own ephemeral port.
    let addr = if addr.port() == 0 {
        SocketAddr::new(addr.ip(), first.local_addr()?.port())
    } else {
        addr
    };
    let mut listeners = Vec::with_capacity(count);
    listeners.push(first);
    for _ in 1..count {
        match bind_one(addr) {
            Ok(listener) => listeners.push(listener),
            Err(error) => {
                log::warn!(
                    "SO_REUSEPORT: {addr} keeps {} listener(s), sharding stopped: {error}",
                    listeners.len()
                );
                break;
            }
        }
    }
    Ok(listeners)
}

/// One listener socket. With `reuse` it is created with `SO_REUSEADDR` and
/// `SO_REUSEPORT` before `bind` (the options only work pre-bind).
#[cfg(target_os = "linux")]
fn bind_std(addr: SocketAddr, reuse: bool) -> std::io::Result<std::net::TcpListener> {
    use socket2::{Domain, Protocol, Socket, Type};

    if !reuse {
        return std::net::TcpListener::bind(addr);
    }
    let socket = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    socket.set_reuse_address(true)?;
    // Refused on kernels before 3.9 and in some containers; the second bind
    // then fails with EADDRINUSE and `bind_sharded_with` keeps one socket.
    if let Err(error) = socket.set_reuse_port(true) {
        log::warn!("SO_REUSEPORT refused, falling back to one listener: {error}");
    }
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    socket.listen(LISTEN_BACKLOG)?;
    Ok(socket.into())
}

/// Non-Linux fallback: an ordinary listener, sharding is not attempted.
#[cfg(not(target_os = "linux"))]
fn bind_std(addr: SocketAddr, _reuse: bool) -> std::io::Result<std::net::TcpListener> {
    std::net::TcpListener::bind(addr)
}

/// Serves connections on one listener until `shutdown` flips to `true`.
///
/// # Errors
///
/// Only listener-level failures: per-connection errors are logged and do not
/// stop the server.
pub async fn serve(
    listener: TcpListener,
    router: Arc<Router>,
    options: Socks5Options,
    shutdown: watch::Receiver<bool>,
) -> Result<(), Socks5Error> {
    serve_sharded(vec![listener], router, options, shutdown).await
}

/// Serves connections on a listener set from [`bind_sharded`], one accept
/// loop per socket.
///
/// Each loop owns exactly one kernel accept queue: `SO_REUSEPORT` hashes a
/// connection to one socket at SYN time, so accepts run in parallel instead
/// of competing on one listener. The connection and UDP-association limits
/// are shared across the loops.
///
/// Shutdown stops every loop, drains what the kernel already queued (closing a
/// reuseport listener resets its queued connections, LWN 1.12), gives
/// in-flight connections [`Socks5Options::drain_timeout`] to finish and aborts
/// the rest.
///
/// # Errors
///
/// The first listener-level failure of any loop; the remaining loops are
/// stopped and drained too.
pub async fn serve_sharded(
    listeners: Vec<TcpListener>,
    router: Arc<Router>,
    options: Socks5Options,
    shutdown: watch::Receiver<bool>,
) -> Result<(), Socks5Error> {
    if listeners.is_empty() {
        return Ok(());
    }
    let limit = Arc::new(Semaphore::new(options.max_connections.max(1)));
    // UDP associations are bounded separately from TCP connections: one
    // association holds a control connection and a relay socket for as long
    // as the client keeps it open.
    let udp_limit = Arc::new(Semaphore::new(options.udp_max_associations.max(1)));
    // One internal stop channel: the caller's shutdown or a fatal accept
    // error of any loop stops all of them.
    let (stop_tx, stop_rx) = watch::channel(*shutdown.borrow());
    let forward = tokio::spawn(forward_shutdown(shutdown, stop_tx.clone()));
    let context = Arc::new(ShardContext {
        router,
        options,
        limit,
        udp_limit,
    });
    let mut loops = JoinSet::new();
    for (index, listener) in listeners.into_iter().enumerate() {
        loops.spawn(accept_loop(
            index,
            listener,
            stop_rx.clone(),
            stop_tx.clone(),
            Arc::clone(&context),
        ));
    }
    let mut first_error = None;
    while let Some(joined) = loops.join_next().await {
        match joined {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                first_error.get_or_insert(error);
            }
            Err(error) => log::warn!("socks5 accept loop ended abnormally: {error}"),
        }
    }
    forward.abort();
    match first_error {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

/// Mirrors the caller's shutdown watch into the internal stop channel.
///
/// Also exits when every accept loop is gone (`closed`), so an aborted
/// [`serve_sharded`] does not leave this task parked forever.
async fn forward_shutdown(mut shutdown: watch::Receiver<bool>, stop: watch::Sender<bool>) {
    loop {
        if *shutdown.borrow() {
            let _ = stop.send(true);
            return;
        }
        tokio::select! {
            _ = stop.closed() => return,
            changed = shutdown.changed() => {
                if changed.is_err() {
                    let _ = stop.send(true);
                    return;
                }
            }
        }
    }
}

/// What every accept loop of one server shares.
struct ShardContext {
    /// Router handed to each connection.
    router: Arc<Router>,
    /// Per-connection tunables.
    options: Socks5Options,
    /// TCP connection limit, shared across the loops.
    limit: Arc<Semaphore>,
    /// UDP association limit, shared across the loops.
    udp_limit: Arc<Semaphore>,
}

/// Accepts on one socket of the set until stopped, then drains and joins its
/// connections.
async fn accept_loop(
    index: usize,
    listener: TcpListener,
    mut stop: watch::Receiver<bool>,
    stop_tx: watch::Sender<bool>,
    context: Arc<ShardContext>,
) -> Result<(), Socks5Error> {
    let mut tasks = JoinSet::new();
    while !*stop.borrow() {
        tokio::select! {
            changed = stop.changed() => {
                if changed.is_err() || *stop.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                let (stream, peer) = match accepted {
                    Ok(accepted) => accepted,
                    Err(error) if accept_error_is_transient(&error) => {
                        log::warn!("socks5 listener {index} accept: {error}");
                        tokio::time::sleep(ACCEPT_RETRY_DELAY).await;
                        continue;
                    }
                    Err(error) => {
                        let _ = stop_tx.send(true);
                        return Err(Socks5Error::Io(error));
                    }
                };
                // Waiting for a slot must stay interruptible: with every
                // permit held by a long-lived relay, a blocking acquire would
                // keep shutdown from ever reaching the drain below.
                let permit = tokio::select! {
                    permit = Arc::clone(&context.limit).acquire_owned() => match permit {
                        Ok(permit) => permit,
                        Err(_) => break,
                    },
                    _ = stop.changed() => break,
                };
                spawn_connection(&mut tasks, stream, peer, &context, permit);
            }
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
        }
    }
    let deadline = Instant::now() + context.options.drain_timeout;
    drain_queue(index, &listener, &mut tasks, &context, deadline).await;
    drop(listener);
    // In-flight connections share the same deadline; then they are aborted.
    if !tasks.is_empty() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let _ = tokio::time::timeout(remaining, async {
            while tasks.join_next().await.is_some() {}
        })
        .await;
    }
    tasks.shutdown().await;
    Ok(())
}

/// Accepts the connections the kernel has already hashed to this socket,
/// serving them, until the queue stays empty for 50 ms or the deadline
/// expires.
///
/// Dropping a `SO_REUSEPORT` listener with connections still queued resets
/// them even though the other listeners could have served them (LWN 1.12);
/// accepting first leaves the queue empty at close. The 50 ms quiet window
/// covers connections still completing their handshake.
async fn drain_queue(
    index: usize,
    listener: &TcpListener,
    tasks: &mut JoinSet<()>,
    context: &ShardContext,
    deadline: Instant,
) {
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return;
        }
        match tokio::time::timeout(remaining.min(Duration::from_millis(50)), listener.accept())
            .await
        {
            Ok(Ok((stream, peer))) => {
                let Ok(permit) = Arc::clone(&context.limit).try_acquire_owned() else {
                    log::warn!(
                        "socks5: connection limit reached while draining listener {index}, \
                         dropping a queued connection"
                    );
                    continue;
                };
                spawn_connection(tasks, stream, peer, context, permit);
            }
            Ok(Err(error)) => {
                log::debug!("socks5 listener {index} drained with error: {error}");
                return;
            }
            Err(_) => return,
        }
    }
}

/// Backoff after a transient `accept` error: the listener is still usable,
/// but retrying in a hot loop while descriptors or memory are exhausted only
/// burns CPU until the resource is freed.
const ACCEPT_RETRY_DELAY: Duration = Duration::from_millis(50);

/// Whether an `accept` error leaves the listener usable.
///
/// A connection can be reset before it is accepted (`ECONNABORTED`,
/// `ECONNRESET`, `EPROTO`), and descriptor or buffer exhaustion (`EMFILE`,
/// `ENFILE`, `ENOBUFS`, `ENOMEM`) is temporary: none of these is a reason to
/// stop the whole server. Everything else (`EBADF`, `EINVAL`, ...) is a
/// listener failure.
pub(crate) fn accept_error_is_transient(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::Interrupted
            | std::io::ErrorKind::WouldBlock
            | std::io::ErrorKind::OutOfMemory
    ) || matches!(
        error.raw_os_error(),
        Some(libc::EMFILE | libc::ENFILE | libc::ENOBUFS | libc::ENOMEM | libc::EPROTO)
    )
}

/// Spawns the per-connection task of one accepted stream.
fn spawn_connection(
    tasks: &mut JoinSet<()>,
    stream: TcpStream,
    peer: SocketAddr,
    context: &ShardContext,
    permit: OwnedSemaphorePermit,
) {
    let _ = stream.set_nodelay(true);
    let trace = svwin_core::stage::StageTrace::new();
    if let Some(stats) = &context.options.stats {
        stats.connection_opened();
    }
    let router = Arc::clone(&context.router);
    let options = context.options.clone();
    let udp_limit = Arc::clone(&context.udp_limit);
    // Moved into the task: when the task is aborted at shutdown the future is
    // dropped with its captures, and the guard returns the slot then too.
    let closed = ConnectionClosed(context.options.stats.clone());
    tasks.spawn(async move {
        let _closed = closed;
        let handled = match trace {
            Some(trace) => {
                let current = Arc::clone(&trace);
                svwin_core::stage::StageTrace::scope(
                    trace,
                    handle_connection(
                        stream,
                        peer,
                        router,
                        options.clone(),
                        permit,
                        udp_limit,
                        Some(current),
                    ),
                )
                .await
            }
            None => {
                handle_connection(
                    stream,
                    peer,
                    router,
                    options.clone(),
                    permit,
                    udp_limit,
                    None,
                )
                .await
            }
        };
        if let Err(error) = handled {
            log::debug!("socks5 connection from {peer} ended: {error}");
        }
    });
}

/// Returns one connection slot to the live counters when the task ends.
///
/// A completed relay and an aborted one (drain deadline at shutdown) both
/// drop this guard, so `active_connections` never stays above zero after the
/// server stopped.
struct ConnectionClosed(Option<Arc<Socks5Stats>>);

impl Drop for ConnectionClosed {
    fn drop(&mut self) {
        if let Some(stats) = &self.0 {
            stats.connection_closed();
        }
    }
}

/// Handles one accepted TCP connection.
async fn handle_connection(
    mut stream: TcpStream,
    peer: SocketAddr,
    router: Arc<Router>,
    options: Socks5Options,
    permit: tokio::sync::OwnedSemaphorePermit,
    udp_limit: Arc<tokio::sync::Semaphore>,
    trace: Option<Arc<svwin_core::stage::StageTrace>>,
) -> Result<(), Socks5Error> {
    // The tunnel to the default outbound starts dialing now, in parallel with
    // the client handshake below; only the protocol header waits for the
    // CONNECT target.
    let early = EarlyDial::spawn(&router, &options, trace.clone());
    let handshake = async {
        let mut reader = negotiate(&mut stream).await?;
        read_request_with_rest(&mut stream, &mut reader).await
    };
    let handshake = if options.handshake_timeout.is_zero() {
        handshake.await
    } else {
        match tokio::time::timeout(options.handshake_timeout, handshake).await {
            Ok(result) => result,
            Err(_) => Err(Socks5Error::Io(std::io::ErrorKind::TimedOut.into())),
        }
    };
    let (request, rest) = match handshake {
        Ok(request) => request,
        Err(error) => {
            discard_early(early, options.stats.as_deref());
            match error {
                // A well-formed header naming something this server does not
                // implement is answered in SOCKS, like BIND below: clients
                // wait for the reply, not for a close (RFC 1928 §6).
                Socks5Error::UnsupportedCommand(_) => {
                    write_reply(&mut stream, 0x07, unsupported_bind()).await?;
                }
                Socks5Error::UnsupportedAddressType(_) => {
                    write_reply(&mut stream, 0x08, unsupported_bind()).await?;
                }
                error => return Err(error),
            }
            return Ok(());
        }
    };
    svwin_core::stage::StageTrace::mark_current(svwin_core::stage::Stage::Socks);
    match request.command {
        Command::Connect => {
            connect(
                stream,
                &router,
                request.target,
                rest,
                options.stats.as_deref(),
                permit,
                early,
                options.request_semantics,
                options.dns.as_deref(),
                options.lazy_reply,
                trace,
            )
            .await
        }
        Command::UdpAssociate => {
            discard_early(early, options.stats.as_deref());
            let association = match udp_limit.try_acquire_owned() {
                Ok(association) => association,
                Err(_) => {
                    // Association limit reached: no relay socket is made, so
                    // the client must not start sending datagrams.
                    write_reply(&mut stream, 0x01, unsupported_bind()).await?;
                    return Ok(());
                }
            };
            udp_associate(stream, peer, router, options, association).await
        }
        Command::Bind => {
            discard_early(early, options.stats.as_deref());
            write_reply(&mut stream, 0x07, unsupported_bind()).await?;
            Ok(())
        }
    }
}

/// One early dial: a tunnel being established to the default outbound while
/// the SOCKS5 handshake is read.
///
/// Exactly one dial runs per connection, and only a CONNECT routed to the
/// same outbound consumes it; every other outcome cancels the task, which
/// drops the in-flight socket (or the finished tunnel in the channel). If
/// the connection task itself is aborted (server shutdown), the dial task is
/// detached with the receiver gone: it ends when its dial ends (bounded by
/// the outbound's connect timeout) and closes the tunnel unused.
struct EarlyDial {
    task: tokio::task::JoinHandle<()>,
    result: oneshot::Receiver<Result<ReadyTunnel, OutboundError>>,
    /// The outbound dialing, for the routing identity check at CONNECT.
    outbound: Arc<dyn Outbound>,
}

impl EarlyDial {
    /// Starts the dial unless disabled or the router has no default outbound.
    fn spawn(
        router: &Router,
        options: &Socks5Options,
        trace: Option<Arc<svwin_core::stage::StageTrace>>,
    ) -> Option<Self> {
        if !options.early_dial {
            return None;
        }
        let outbound = router.outbound(router.default_tag())?;
        if let Some(stats) = &options.stats {
            stats.early_dial_started();
        }
        let (tx, result) = oneshot::channel();
        let dialer = Arc::clone(&outbound);
        let task = tokio::spawn(async move {
            let tunnel = match trace {
                Some(trace) => {
                    svwin_core::stage::StageTrace::scope(trace, dialer.preconnect()).await
                }
                None => dialer.preconnect().await,
            };
            let _ = tx.send(tunnel);
        });
        Some(Self {
            task,
            result,
            outbound,
        })
    }

    /// Aborts the dial task; a finished tunnel waits in the channel and is
    /// closed when the receiver drops with `self`.
    fn cancel(self) {
        self.task.abort();
    }
}

/// Cancels an unused early dial and counts the discard.
fn discard_early(early: Option<EarlyDial>, stats: Option<&Socks5Stats>) {
    if let Some(early) = early {
        early.cancel();
        if let Some(stats) = stats {
            stats.early_dial_discarded();
        }
    }
}

/// Buffered reader of the SOCKS5 handshake.
///
/// One read per stage instead of one per field: the greeting is `2 + n` bytes
/// and the request at most 262. Bytes that arrived together with a stage but
/// belong to the next one stay buffered, so pipelined clients keep working.
struct Handshake {
    buffered: BytesMut,
}

impl Handshake {
    fn new() -> Self {
        Self {
            buffered: BytesMut::with_capacity(2 + 255),
        }
    }

    /// Ensures at least `need` bytes are buffered.
    async fn fill<S>(&mut self, stream: &mut S, need: usize) -> Result<(), Socks5Error>
    where
        S: AsyncRead + Unpin,
    {
        while self.buffered.len() < need {
            if stream.read_buf(&mut self.buffered).await? == 0 {
                return Err(Socks5Error::Io(std::io::ErrorKind::UnexpectedEof.into()));
            }
        }
        Ok(())
    }

    /// Removes and returns the first `count` bytes.
    fn take(&mut self, count: usize) -> BytesMut {
        self.buffered.split_to(count)
    }
}

/// Performs the method negotiation (only "no auth" is offered) and returns the
/// buffered reader for the request.
async fn negotiate<S>(stream: &mut S) -> Result<Handshake, Socks5Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut reader = Handshake::new();
    reader.fill(stream, 2).await?;
    if reader.buffered[0] != SOCKS_VERSION {
        return Err(Socks5Error::Protocol("unsupported SOCKS version"));
    }
    let methods = reader.buffered[1] as usize;
    reader.fill(stream, 2 + methods).await?;
    if !reader.buffered[2..2 + methods].contains(&METHOD_NO_AUTH) {
        stream.write_all(&[SOCKS_VERSION, METHOD_NONE]).await?;
        return Err(Socks5Error::Protocol("client accepts no supported method"));
    }
    stream.write_all(&[SOCKS_VERSION, METHOD_NO_AUTH]).await?;
    reader.take(2 + methods);
    Ok(reader)
}

/// Reads one request from the stream.
pub async fn read_request<S>(stream: &mut S) -> Result<Request, Socks5Error>
where
    S: AsyncRead + Unpin,
{
    let mut reader = Handshake::new();
    read_request_from(stream, &mut reader).await
}

/// Reads one request, consuming bytes already buffered by [`negotiate`].
async fn read_request_from<S>(
    stream: &mut S,
    reader: &mut Handshake,
) -> Result<Request, Socks5Error>
where
    S: AsyncRead + Unpin,
{
    reader.fill(stream, 4).await?;
    if reader.buffered[0] != SOCKS_VERSION || reader.buffered[2] != RSV {
        return Err(Socks5Error::Protocol("malformed request header"));
    }
    let command = match reader.buffered[1] {
        0x01 => Command::Connect,
        0x02 => Command::Bind,
        0x03 => Command::UdpAssociate,
        other => return Err(Socks5Error::UnsupportedCommand(other)),
    };
    let atyp = reader.buffered[3];
    let need = match atyp {
        0x01 => 4 + 4 + 2,
        0x04 => 4 + 16 + 2,
        0x03 => {
            reader.fill(stream, 5).await?;
            4 + 1 + reader.buffered[4] as usize + 2
        }
        other => return Err(Socks5Error::UnsupportedAddressType(other)),
    };
    reader.fill(stream, need).await?;
    let raw = reader.take(need);
    let (address, rest) = read_address(&raw[4..], atyp)?;
    let port = u16::from_be_bytes([rest[0], rest[1]]);
    Ok(Request {
        command,
        target: Target { address, port },
    })
}

/// [`read_request_from`] that also returns the bytes read past the request.
///
/// A client may pipeline its first payload right behind the CONNECT request;
/// those bytes were already consumed from the socket by the handshake reads,
/// so they must be handed to the relay instead of being dropped with the
/// handshake buffer.
async fn read_request_with_rest<S>(
    stream: &mut S,
    reader: &mut Handshake,
) -> Result<(Request, Bytes), Socks5Error>
where
    S: AsyncRead + Unpin,
{
    let request = read_request_from(stream, reader).await?;
    Ok((request, reader.buffered.split().freeze()))
}

/// Reads an address in SOCKS5 form (`ATYP` already consumed), returning it and
/// the bytes that follow.
fn read_address(raw: &[u8], atyp: u8) -> Result<(VlessAddress, &[u8]), Socks5Error> {
    let short = || Socks5Error::Protocol("truncated request");
    match atyp {
        0x01 => {
            let octets: [u8; 4] = raw.get(..4).ok_or_else(short)?.try_into().expect("length");
            Ok((VlessAddress::Ipv4(Ipv4Addr::from(octets)), &raw[4..]))
        }
        0x04 => {
            let octets: [u8; 16] = raw.get(..16).ok_or_else(short)?.try_into().expect("length");
            Ok((VlessAddress::Ipv6(Ipv6Addr::from(octets)), &raw[16..]))
        }
        0x03 => {
            let length = *raw.first().ok_or_else(short)? as usize;
            let name = raw.get(1..1 + length).ok_or_else(short)?;
            let name = std::str::from_utf8(name)
                .map_err(|_| Socks5Error::Protocol("domain is not UTF-8"))?;
            Ok((VlessAddress::Domain(name.into()), &raw[1 + length..]))
        }
        _ => Err(Socks5Error::Protocol("unknown address type")),
    }
}

/// Opens the remote stream for one CONNECT, consuming the early tunnel when
/// routing kept the flow on the outbound that dialed it.
///
/// A failed early dial is the connection's one dial: it is reported, not
/// retried. `Unsupported` means no tunnel was made (or none could be used),
/// so the sequential `connect` runs exactly as before early dial existed. A
/// routing mismatch cancels the early dial unused — the server sees one
/// extra, immediately closed handshake for that flow.
async fn connect_via(
    outbound: Arc<dyn Outbound>,
    target: Target,
    early: Option<EarlyDial>,
    stats: Option<&Socks5Stats>,
) -> Result<BoxedStream, OutboundError> {
    let Some(early) = early else {
        return outbound.connect(target).await;
    };
    if !Arc::ptr_eq(&early.outbound, &outbound) {
        discard_early(Some(early), stats);
        return outbound.connect(target).await;
    }
    // The JoinHandle drops here: the task detachedly publishes its result
    // into the channel this future awaits.
    let EarlyDial { result, .. } = early;
    match result.await {
        Ok(Ok(tunnel)) => {
            if let Some(stats) = stats {
                stats.early_dial_used();
            }
            match outbound.connect_preconnected(tunnel, target.clone()).await {
                Ok(stream) => Ok(stream),
                Err(OutboundError::Unsupported(_)) => outbound.connect(target).await,
                Err(error) => Err(error),
            }
        }
        Ok(Err(OutboundError::Unsupported(_))) => outbound.connect(target).await,
        Ok(Err(error)) => {
            if let Some(stats) = stats {
                stats.early_dial_failed();
            }
            Err(error)
        }
        // The dial task vanished without a result (panic/abort): keep the
        // pre-early-dial behavior and dial sequentially.
        Err(_) => outbound.connect(target).await,
    }
}

/// Routes a flow, resolving its domain first when the strategy needs an
/// address and no rule matched the name (`IPIfNonMatch` second pass).
///
/// Uses the subscription's resolver, never the system one directly: the
/// resolver owns the upstream list, TTLs and cache of the TUN path, so the
/// SOCKS path cannot leak queries to a different server.
async fn select_outbound(
    router: &Router,
    dns: Option<&DnsResolver>,
    flow: &FlowMeta,
) -> Arc<dyn Outbound> {
    if router.needs_resolution(flow)
        && let (Some(dns), Some(domain)) = (dns, flow.domain.as_deref())
        && let Some(ip) = dns.lookup_routing(domain).await.first().copied()
    {
        return router.select_with_ip(flow, Some(ip));
    }
    router.select(flow)
}

/// Relays one CONNECT stream.
// Each parameter is a distinct piece of the caller's request context (early
// tunnel, stats, request semantics, resolver, stage trace); bundling them
// would only move the same fields into a struct built at a single call site.
#[allow(clippy::too_many_arguments)]
async fn connect(
    mut client: TcpStream,
    router: &Router,
    target: Target,
    initial: Bytes,
    stats: Option<&Socks5Stats>,
    permit: tokio::sync::OwnedSemaphorePermit,
    early: Option<EarlyDial>,
    semantics: RequestSemantics,
    dns: Option<&DnsResolver>,
    lazy_reply: bool,
    trace: Option<Arc<svwin_core::stage::StageTrace>>,
) -> Result<(), Socks5Error> {
    // Protocol rules need the first bytes before routing. Sniff only when the
    // table actually matches on protocol: every other configuration keeps the
    // zero-copy, no-extra-read handshake path. Whatever is read is replayed to
    // the outbound below, so no client byte is lost.
    //
    // Payload pipelined behind the request came out of the handshake buffer,
    // not the socket: it is the head of the stream, so it is sniffed in place
    // instead of being read around (a second read would block on a client that
    // already sent everything).
    let (sniffed, prefix) = if router.uses_protocol() {
        if initial.is_empty() {
            sniff_stream(&mut client, &SniffingConfig::default()).await
        } else {
            let sniffed = match svwin_core::sniff::sniff_tcp(&initial, &SniffingConfig::default()) {
                svwin_core::sniff::SniffOutcome::Found(found) => Some(found),
                _ => None,
            };
            (sniffed, initial)
        }
    } else {
        (None, initial)
    };
    let mut flow = flow_for(&target, Network::Tcp);
    flow.protocol = sniffed
        .as_ref()
        .map(|found| found.protocol.name().to_owned());
    let outbound = select_outbound(router, dns, &flow).await;
    let retry_outbound = Arc::clone(&outbound);
    let retry_target = target.clone();
    // Poll the dial once before deciding how to answer: a failure already
    // known here (blocked route, refused early dial) keeps the ordinary SOCKS
    // error reply; only a dial genuinely in flight gets the lazy success.
    let dial = connect_via(outbound, target, early, stats);
    let mut dial = std::pin::pin!(dial);
    let first = if lazy_reply {
        std::future::poll_fn(|cx| match dial.as_mut().poll(cx) {
            std::task::Poll::Ready(result) => std::task::Poll::Ready(Some(result)),
            std::task::Poll::Pending => std::task::Poll::Ready(None),
        })
        .await
    } else {
        Some(dial.as_mut().await)
    };
    let mut replied = false;
    let connected = match first {
        Some(result) => result,
        None => {
            write_reply(
                &mut client,
                REPLY_SUCCESS,
                SocketAddr::from(([0, 0, 0, 0], 0)),
            )
            .await?;
            svwin_core::stage::StageTrace::mark_current(svwin_core::stage::Stage::Reply);
            replied = true;
            if let Some(stats) = stats {
                stats.lazy_replied();
            }
            dial.as_mut().await
        }
    };
    match connected {
        Ok(mut remote) => {
            svwin_core::stage::StageTrace::mark_current(svwin_core::stage::Stage::Tunnel);
            if !replied {
                write_reply(
                    &mut client,
                    REPLY_SUCCESS,
                    SocketAddr::from(([0, 0, 0, 0], 0)),
                )
                .await?;
                svwin_core::stage::StageTrace::mark_current(svwin_core::stage::Stage::Reply);
            }
            if !prefix.is_empty() {
                remote.write_all(&prefix).await?;
            }
            // The relay below consumes the client stream; keep the
            // correlation key for the stage record first.
            let trace_tag = trace.is_some().then(|| conn_tag(&client));
            let policy = svwin_core::relay::StreamPolicy::default();
            // Both ends plain OS sockets (this client plus a direct outbound)
            // take the Linux splice path: no userspace copy. Live byte
            // counters then land at the end of the connection instead of per
            // chunk; the wrapped/encrypted outbounds keep the counted copy.
            let (up, down) = if prefix.is_empty() && svwin_core::relay::is_spliceable(&*remote) {
                let remote_tcp =
                    svwin_core::relay::plain_tcp_stream(&*remote).expect("spliceable checked");
                let (up, down) =
                    svwin_core::relay::splice_relay(&client, remote_tcp, policy, Some(permit))
                        .await?;
                if let Some(stats) = stats {
                    stats.add(up, down);
                }
                (up, down)
            } else {
                relay_with_replay(
                    client,
                    remote,
                    retry_outbound,
                    retry_target,
                    stats,
                    permit,
                    policy,
                    semantics,
                    &prefix,
                )
                .await?
            };
            if let Some(trace) = &trace {
                trace.emit(trace_tag.as_deref().unwrap_or("setup"));
            }
            log::debug!("connect relayed {up} up / {down} down");
            Ok(())
        }
        Err(error) => {
            if replied {
                // The success reply is already on the wire, so the only
                // signal left is closing the stream; the failure is counted
                // and logged instead of being reported in SOCKS.
                if let Some(stats) = stats {
                    stats.lazy_reply_failed();
                }
                if let Some(trace) = &trace {
                    trace.emit(&conn_tag(&client));
                }
                log::debug!("connect failed after the lazy reply: {error}");
                let _ = client.shutdown().await;
                return Ok(());
            }
            write_reply(
                &mut client,
                reply_code(&error),
                SocketAddr::from(([0, 0, 0, 0], 0)),
            )
            .await?;
            if let Some(trace) = &trace {
                trace.emit(&conn_tag(&client));
            }
            log::debug!("connect failed: {error}");
            Ok(())
        }
    }
}

/// Correlation key of a stage record: the client's ephemeral port, which the
/// driver of a measurement also sees as its own local port.
fn conn_tag(client: &TcpStream) -> String {
    match client.peer_addr() {
        Ok(addr) => format!("setup:{}", addr.port()),
        Err(_) => "setup".to_string(),
    }
}

/// Largest uplink prefix kept for a replay after an early tunnel failure.
///
/// A CONNECT request (header plus first payload) fits easily; a longer upload
/// disables the replay instead of pinning memory.
const REPLAY_LIMIT: usize = 16 * 1024;

/// Copies one CONNECT after the success reply, replaying the request once
/// when the tunnel died because a replayed 0-RTT ticket was rejected and the
/// request's [`RequestSemantics`] allow it.
///
/// A rejection does not prove the request was not processed: the first record
/// of an accepted session looks the same when it is corrupted. Request bytes
/// already handed to the tunnel are therefore replayed only for an explicitly
/// idempotent request; with nothing sent yet nothing could have run and the
/// replay is safe. The ticket cache is cleared by the rejection, so the fresh
/// dial is a full 1-RTT handshake.
#[allow(clippy::too_many_arguments)]
async fn relay_with_replay(
    client: TcpStream,
    remote: BoxedStream,
    outbound: Arc<dyn Outbound>,
    target: Target,
    stats: Option<&Socks5Stats>,
    permit: tokio::sync::OwnedSemaphorePermit,
    policy: svwin_core::relay::StreamPolicy,
    semantics: RequestSemantics,
    initial: &[u8],
) -> Result<(u64, u64), Socks5Error> {
    let mut client = CountedStream {
        inner: client,
        stats,
    };
    let mut replay = ReplayBuffer::new(semantics);
    // Payload pipelined behind the request (or read by sniffing) went to the
    // tunnel before the relay started: it is the head of the request stream
    // and the client will never send it again, so a replay must resend it.
    replay.record(initial, false);
    let seen_down = Arc::new(AtomicBool::new(false));
    let mut down = DownlinkSeen {
        inner: remote,
        seen: Arc::clone(&seen_down),
    };
    // The client side of the copy is a real socket: data plane v2 takes it
    // over when the reactor is enabled, otherwise the plain path runs.
    #[cfg(target_os = "linux")]
    let first = if let Some(reactor) = svwin_transport::dp2::global_reactor() {
        let mut wrapped = svwin_transport::dp2::Dp2Tcp::new(reactor, &mut client.inner);
        svwin_core::relay::copy_relay_with_policy(
            &mut RecordingStream {
                inner: &mut wrapped,
                replay: &mut replay,
                seen_down: &seen_down,
            },
            &mut down,
            policy,
            permit,
        )
        .await
    } else {
        svwin_core::relay::copy_relay_with_policy(
            &mut RecordingStream {
                inner: &mut client,
                replay: &mut replay,
                seen_down: &seen_down,
            },
            &mut down,
            policy,
            permit,
        )
        .await
    };
    #[cfg(not(target_os = "linux"))]
    let first = svwin_core::relay::copy_relay_with_policy(
        &mut RecordingStream {
            inner: &mut client,
            replay: &mut replay,
            seen_down: &seen_down,
        },
        &mut down,
        policy,
        permit,
    )
    .await;
    match first {
        Ok(bytes) => Ok(bytes),
        Err(error) if replay.retryable(&error, seen_down.load(Ordering::Relaxed)) => {
            log::debug!("connect: 0-RTT ticket rejected, replaying the request on a fresh tunnel");
            let mut remote = outbound
                .connect(target)
                .await
                .map_err(|error| std::io::Error::other(error.to_string()))?;
            remote.write_all(replay.bytes()).await?;
            Ok(
                svwin_core::relay::copy_relay_without_slot(&mut client, &mut remote, policy)
                    .await?,
            )
        }
        Err(error) => Err(error.into()),
    }
}

/// Uplink bytes recorded until the first downlink byte.
///
/// Stops (and frees) at [`REPLAY_LIMIT`] or as soon as the server answered:
/// after a response the request cannot be replayed safely. It also carries the
/// request's [`RequestSemantics`], since that is what decides whether a
/// recorded request may be sent again.
struct ReplayBuffer {
    bytes: BytesMut,
    stopped: bool,
    semantics: RequestSemantics,
}

impl ReplayBuffer {
    fn new(semantics: RequestSemantics) -> Self {
        Self {
            bytes: BytesMut::new(),
            stopped: false,
            semantics,
        }
    }

    fn record(&mut self, data: &[u8], seen_down: bool) {
        if self.stopped {
            return;
        }
        if seen_down || self.bytes.len() + data.len() > REPLAY_LIMIT {
            self.stop();
            return;
        }
        self.bytes.extend_from_slice(data);
    }

    fn stop(&mut self) {
        self.stopped = true;
        self.bytes.clear();
    }

    /// Whether the recorded request may be replayed after `error`.
    ///
    /// A typed 0-RTT rejection is not proof that the request was not
    /// processed (a corrupted first record of an accepted session produces
    /// the same error), so it only opens the retry: the request itself must
    /// also allow it. With nothing recorded nothing could have run;
    /// otherwise only [`RequestSemantics::Idempotent`] may replay. The whole
    /// request must still be buffered and the server must not have answered.
    fn retryable(&self, error: &std::io::Error, seen_down: bool) -> bool {
        !self.stopped
            && !seen_down
            && (self.semantics == RequestSemantics::Idempotent || !self.request_sent())
            && error.get_ref().is_some_and(|inner| {
                inner
                    .downcast_ref::<svwin_core::outbound::vless::encryption::ZeroRttRejected>()
                    .is_some()
            })
    }

    /// Whether any request byte was already handed to the tunnel.
    fn request_sent(&self) -> bool {
        !self.bytes.is_empty()
    }

    fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

/// Tunnel-side wrapper that records uplink reads for a possible replay.
struct RecordingStream<'a, S> {
    inner: &'a mut S,
    replay: &'a mut ReplayBuffer,
    seen_down: &'a AtomicBool,
}

impl<S: AsyncRead + Unpin> AsyncRead for RecordingStream<'_, S> {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let polled = std::pin::Pin::new(&mut *this.inner).poll_read(cx, buf);
        if let std::task::Poll::Ready(Ok(())) = &polled {
            this.replay.record(
                &buf.filled()[before..],
                this.seen_down.load(Ordering::Relaxed),
            );
        }
        polled
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for RecordingStream<'_, S> {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut *self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut *self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut *self.get_mut().inner).poll_shutdown(cx)
    }
}

/// Tunnel-side wrapper that reports the first downlink byte.
struct DownlinkSeen<S> {
    inner: S,
    seen: Arc<AtomicBool>,
}

impl<S: AsyncRead + Unpin> AsyncRead for DownlinkSeen<S> {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let polled = std::pin::Pin::new(&mut this.inner).poll_read(cx, buf);
        if let std::task::Poll::Ready(Ok(())) = &polled
            && buf.filled().len() > before
        {
            this.seen.store(true, Ordering::Relaxed);
        }
        polled
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for DownlinkSeen<S> {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// Client-side stream wrapper that feeds live traffic counters.
///
/// `copy_relay` reads the client for uplink and writes it for downlink, so one
/// wrapper around the client counts both directions exactly once.
struct CountedStream<'a> {
    inner: TcpStream,
    stats: Option<&'a Socks5Stats>,
}

impl tokio::io::AsyncRead for CountedStream<'_> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let result = std::pin::Pin::new(&mut self.inner).poll_read(cx, buf);
        if let std::task::Poll::Ready(Ok(())) = &result
            && let Some(stats) = self.stats
        {
            stats.add((buf.filled().len() - before) as u64, 0);
        }
        result
    }
}

impl tokio::io::AsyncWrite for CountedStream<'_> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let result = std::pin::Pin::new(&mut self.inner).poll_write(cx, buf);
        if let std::task::Poll::Ready(Ok(written)) = &result
            && let Some(stats) = self.stats
        {
            stats.add(0, *written as u64);
        }
        result
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Relays UDP datagrams for one UDP ASSOCIATE control connection (RFC 1928 §7).
///
/// The association lives exactly as long as the TCP control connection. The
/// client sends SOCKS5-headed datagrams to the relay socket returned in the
/// reply and receives SOCKS5-headed replies. Each destination gets one
/// outbound datagram session ([`Outbound::open_udp`]): datagrams are batched
/// before hitting the tunnel (T189) and their buffers are recycled through a
/// per-association pool, so the steady state allocates nothing per datagram.
async fn udp_associate(
    mut control: TcpStream,
    peer: SocketAddr,
    router: Arc<Router>,
    options: Socks5Options,
    _association: tokio::sync::OwnedSemaphorePermit,
) -> Result<(), Socks5Error> {
    // The relay socket follows the address the client reached the server on:
    // a client of a LAN listener cannot reach a 127.0.0.1 relay, and a client
    // on ::1 cannot reach an IPv4 one.
    let bind = udp_relay_bind(control.local_addr()?, peer);
    let socket = Arc::new(UdpSocket::bind(bind).await?);
    let relay_addr = socket.local_addr()?;
    write_reply(&mut control, REPLY_SUCCESS, relay_addr).await?;
    if let Some(stats) = &options.stats {
        stats.udp_association_opened();
    }
    // Dropped with the task even when shutdown aborts the association, so the
    // live counter returns to zero like the connection counter.
    let closed = UdpAssociationClosed(options.stats.clone());
    let result = udp_relay(control, socket, peer, router, &options).await;
    drop(closed);
    result
}

/// Returns one UDP association slot to the live counters when it ends.
struct UdpAssociationClosed(Option<Arc<Socks5Stats>>);

impl Drop for UdpAssociationClosed {
    fn drop(&mut self) {
        if let Some(stats) = &self.0 {
            stats.udp_association_closed();
        }
    }
}

/// Relay address for the UDP association of a control connection.
///
/// The client must be able to send datagrams to it, so it lives on the very
/// address the TCP control connection arrived on (a LAN client cannot reach
/// the loopback). An unspecified local address - never the case for an
/// accepted TCP socket, but kept for callers that pass one - falls back to the
/// loopback of the peer's family.
fn udp_relay_bind(control_local: SocketAddr, peer: SocketAddr) -> SocketAddr {
    let local = control_local.ip().to_canonical();
    let ip = if local.is_unspecified() {
        match peer.ip().to_canonical() {
            IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::LOCALHOST),
        }
    } else {
        local
    };
    SocketAddr::new(ip, 0)
}

/// Receives and dispatches client datagrams until the control connection
/// closes.
async fn udp_relay(
    mut control: TcpStream,
    socket: Arc<UdpSocket>,
    peer: SocketAddr,
    router: Arc<Router>,
    options: &Socks5Options,
) -> Result<(), Socks5Error> {
    let (pool_tx, mut pool_rx) =
        mpsc::channel::<BytesMut>(options.udp_queue.max(1) + UDP_BATCH_MAX);
    let client = Arc::new(Mutex::new(peer));
    let mut sessions: HashMap<UdpKey, UdpEntry> = HashMap::new();
    // Endpoint-independent upstream channels, one per selected outbound
    // (keyed by its address: the relay never holds a second handle to it).
    let mut channels: HashMap<usize, mpsc::Sender<(Target, Bytes)>> = HashMap::new();
    let mut cache: Option<(Target, mpsc::Sender<Bytes>)> = None;
    let client_ip = peer.ip().to_canonical();
    let mut buffer = vec![0u8; MAX_UDP_DATAGRAM];
    let mut control_buffer = [0u8; 64];
    loop {
        tokio::select! {
            // RFC 1928 §7: the association terminates when the TCP control
            // connection terminates. Reading also drains any bytes the client
            // sends on it; they carry no meaning.
            read = control.read(&mut control_buffer) => match read {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            },
            received = socket.recv_from(&mut buffer) => {
                let (first, from) = received?;
                let mut ingress = UdpIngress {
                    sessions: &mut sessions,
                    channels: &mut channels,
                    cache: &mut cache,
                    pool_rx: &mut pool_rx,
                    pool_tx: &pool_tx,
                    socket: &socket,
                    client: &client,
                    router: &router,
                    options,
                };
                if from.ip().to_canonical() == client_ip {
                    ingress.datagram(&buffer[..first], from);
                }
                // Drain the burst the socket already holds: one select
                // re-entry and one waker registration per batch instead of
                // per datagram (T189).
                for _ in 1..UDP_RX_BURST {
                    match socket.try_recv_from(&mut buffer) {
                        Ok((length, from)) => {
                            if from.ip().to_canonical() == client_ip {
                                ingress.datagram(&buffer[..length], from);
                            }
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                        Err(error) => return Err(error.into()),
                    }
                }
            }
        }
    }
    Ok(())
}

/// Identity of one outbound UDP session.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum UdpKey {
    /// IP destination: looking it up needs no allocation.
    Ip(SocketAddr),
    /// Domain destination.
    Domain(Box<str>, u16),
}

impl UdpKey {
    fn of(target: &Target) -> Self {
        match &target.address {
            VlessAddress::Ipv4(ip) => Self::Ip(SocketAddr::new(IpAddr::V4(*ip), target.port)),
            VlessAddress::Ipv6(ip) => Self::Ip(SocketAddr::new(IpAddr::V6(*ip), target.port)),
            VlessAddress::Domain(name) => Self::Domain(name.clone(), target.port),
        }
    }
}

/// One entry of an association's session table.
struct UdpEntry {
    sender: mpsc::Sender<Bytes>,
}

/// Datagram ingress state of one UDP association.
struct UdpIngress<'a> {
    sessions: &'a mut HashMap<UdpKey, UdpEntry>,
    /// Endpoint-independent channels, one per outbound.
    channels: &'a mut HashMap<usize, mpsc::Sender<(Target, Bytes)>>,
    /// Last destination used: trains of datagrams to one peer skip the map
    /// lookup (and the key allocation of a domain destination).
    cache: &'a mut Option<(Target, mpsc::Sender<Bytes>)>,
    pool_rx: &'a mut mpsc::Receiver<BytesMut>,
    pool_tx: &'a mpsc::Sender<BytesMut>,
    socket: &'a Arc<UdpSocket>,
    client: &'a Arc<Mutex<SocketAddr>>,
    router: &'a Router,
    options: &'a Socks5Options,
}

impl UdpIngress<'_> {
    /// Parses one client datagram and queues its payload. Malformed,
    /// fragmented and overflowing datagrams are silently dropped: UDP has no
    /// error channel and RFC 1928 makes a non-zero FRAG unsupported.
    fn datagram(&mut self, datagram: &[u8], from: SocketAddr) {
        let stats = self.options.stats.as_deref();
        let Ok((target, payload)) = parse_udp_datagram(datagram) else {
            if let Some(stats) = stats {
                stats.udp_datagram_dropped();
            }
            return;
        };
        // The client address is learned from every datagram, not the TCP
        // connection: SOCKS5 clients routinely send UDP from another port.
        *self
            .client
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = from;
        let outbound = self.router.select(&flow_for(&target, Network::Udp));
        if self.options.udp_mapping.endpoint_independent() && outbound.udp_endpoint_independent() {
            self.channel(target, outbound, payload);
        } else if let Some(sender) = self.session(&target) {
            self.forward(sender, payload);
        }
    }

    /// One pooled payload buffer sized to the datagram.
    ///
    /// Size follows the datagram, not the theoretical maximum: a pool full of
    /// 64 KiB buffers costs megabytes per association while games send
    /// hundreds of bytes.
    fn payload_buffer(&mut self, length: usize) -> BytesMut {
        let stats = self.options.stats.as_deref();
        match self.pool_rx.try_recv() {
            Ok(mut buffer) => {
                if let Some(stats) = stats {
                    stats.udp_pool_reused.fetch_add(1, Ordering::Relaxed);
                }
                buffer.clear();
                buffer
            }
            Err(_) => {
                if let Some(stats) = stats {
                    stats.udp_pool_missed.fetch_add(1, Ordering::Relaxed);
                }
                BytesMut::with_capacity(length.next_power_of_two().clamp(256, MAX_UDP_DATAGRAM))
            }
        }
    }

    /// Queues one payload on a per-destination session.
    fn forward(&mut self, sender: mpsc::Sender<Bytes>, payload: &[u8]) {
        let stats = self.options.stats.as_deref();
        let mut buffer = self.payload_buffer(payload.len());
        buffer.extend_from_slice(payload);
        let payload = buffer.freeze();
        let length = payload.len() as u64;
        match sender.try_send(payload) {
            Ok(()) => {
                if let Some(stats) = stats {
                    stats.udp_datagram_up();
                    stats.add(length, 0);
                }
            }
            Err(error) => {
                recycle(error.into_inner(), self.pool_tx, stats);
                if let Some(stats) = stats {
                    stats.udp_datagram_dropped();
                }
            }
        }
    }

    /// Queues one payload on the endpoint-independent channel of `outbound`,
    /// opening the channel (one upstream session for the whole association)
    /// when absent.
    fn channel(&mut self, target: Target, outbound: Arc<dyn Outbound>, payload: &[u8]) {
        let stats = self.options.stats.as_deref();
        let key = Arc::as_ptr(&outbound).cast::<()>() as usize;
        let existing = self
            .channels
            .get(&key)
            .filter(|sender| !sender.is_closed())
            .cloned();
        let sender = match existing {
            Some(sender) => sender,
            None => {
                // Channels count against the same per-association budget as
                // per-destination sessions; a finished one is reclaimed first.
                if self.sessions.len() + self.channels.len() >= self.options.udp_max_sessions.max(1)
                {
                    let dead = self
                        .channels
                        .iter()
                        .find(|(_, sender)| sender.is_closed())
                        .map(|(key, _)| *key);
                    match dead {
                        Some(dead) => {
                            self.channels.remove(&dead);
                        }
                        None => {
                            if let Some(stats) = stats {
                                stats.udp_datagram_dropped();
                            }
                            return;
                        }
                    }
                }
                let (sender, inbox) = mpsc::channel(self.options.udp_queue.max(1));
                spawn_udp_channel(UdpChannelContext {
                    outbound,
                    first: target.clone(),
                    inbox,
                    socket: Arc::clone(self.socket),
                    client: Arc::clone(self.client),
                    idle: self.options.udp_idle,
                    restricted: self.options.udp_mapping.is_restricted(),
                    max_destinations: self.options.udp_max_sessions.max(1),
                    stats: self.options.stats.clone(),
                    pool: self.pool_tx.clone(),
                });
                self.channels.insert(key, sender.clone());
                sender
            }
        };
        let mut buffer = self.payload_buffer(payload.len());
        buffer.extend_from_slice(payload);
        let payload = buffer.freeze();
        let length = payload.len() as u64;
        match sender.try_send((target, payload)) {
            Ok(()) => {
                if let Some(stats) = stats {
                    stats.udp_datagram_up();
                    stats.add(length, 0);
                }
            }
            Err(error) => {
                let (_, payload) = match error {
                    mpsc::error::TrySendError::Full((_, payload))
                    | mpsc::error::TrySendError::Closed((_, payload)) => ((), payload),
                };
                recycle(payload, self.pool_tx, stats);
                if let Some(stats) = stats {
                    stats.udp_datagram_dropped();
                }
            }
        }
    }

    /// Session for `target`, opening one when absent. `None` when the
    /// association's session table is full and holds no finished session:
    /// the datagram is dropped.
    fn session(&mut self, target: &Target) -> Option<mpsc::Sender<Bytes>> {
        if let Some((cached, sender)) = self.cache.as_ref()
            && cached == target
            && !sender.is_closed()
        {
            return Some(sender.clone());
        }
        let key = UdpKey::of(target);
        if let Some(entry) = self.sessions.get(&key)
            && !entry.sender.is_closed()
        {
            *self.cache = Some((target.clone(), entry.sender.clone()));
            return Some(entry.sender.clone());
        }
        if self.sessions.len() >= self.options.udp_max_sessions.max(1) {
            // Reclaim a session whose pump already ended; never evict a live
            // one, its mapping may still be in use.
            let dead = self
                .sessions
                .iter()
                .find(|(_, entry)| entry.sender.is_closed())
                .map(|(key, _)| key.clone());
            match dead {
                Some(dead) => {
                    self.sessions.remove(&dead);
                }
                None => {
                    if let Some(stats) = self.options.stats.as_deref() {
                        stats.udp_datagram_dropped();
                    }
                    return None;
                }
            }
        }
        let (sender, inbox) = mpsc::channel(self.options.udp_queue.max(1));
        spawn_udp_session(UdpSessionContext {
            outbound: self.router.select(&flow_for(target, Network::Udp)),
            target: target.clone(),
            inbox,
            socket: Arc::clone(self.socket),
            client: Arc::clone(self.client),
            idle: self.options.udp_idle,
            stats: self.options.stats.clone(),
            pool: self.pool_tx.clone(),
        });
        self.sessions.insert(
            key,
            UdpEntry {
                sender: sender.clone(),
            },
        );
        *self.cache = Some((target.clone(), sender.clone()));
        Some(sender)
    }
}

/// Everything one outbound UDP session needs.
struct UdpSessionContext {
    outbound: Arc<dyn Outbound>,
    target: Target,
    inbox: mpsc::Receiver<Bytes>,
    socket: Arc<UdpSocket>,
    client: Arc<Mutex<SocketAddr>>,
    idle: Duration,
    stats: Option<Arc<Socks5Stats>>,
    pool: mpsc::Sender<BytesMut>,
}

/// Runs one outbound UDP session until it fails or goes idle.
fn spawn_udp_session(context: UdpSessionContext) {
    tokio::spawn(async move {
        let UdpSessionContext {
            outbound,
            target,
            mut inbox,
            socket,
            client,
            idle,
            stats,
            pool,
        } = context;
        let mut deadline = tokio::time::Instant::now() + idle;
        let mut session =
            match tokio::time::timeout_at(deadline, outbound.open_udp(target.clone())).await {
                Ok(Ok(session)) => session,
                Ok(Err(error)) => {
                    log::debug!("udp session to {target:?} not opened: {error}");
                    if let Some(stats) = &stats {
                        stats.udp_session_failed();
                    }
                    drain_inbox(&mut inbox, &pool, stats.as_deref());
                    return;
                }
                Err(_) => {
                    if let Some(stats) = &stats {
                        stats.udp_session_failed();
                    }
                    drain_inbox(&mut inbox, &pool, stats.as_deref());
                    return;
                }
            };
        if let Some(stats) = &stats {
            stats.udp_session_opened();
        }
        let header = encode_udp_header(&target);
        // A transport that frames datagrams on one duplex stream (VLESS UDP)
        // is split so a blocked write cannot hold replies hostage (T290).
        if let Some((send, recv)) = session.take_halves() {
            split_udp_session(send, recv, inbox, socket, client, header, idle, stats, pool).await;
            return;
        }
        // One reply buffer per session: the header is constant and the
        // payload is copied in front of it, no allocation per reply. It starts
        // small (most replies are MTU-sized) and grows once for a jumbo one.
        let mut reply = BytesMut::with_capacity(header.len() + 2048);
        let mut batch: Vec<Bytes> = Vec::with_capacity(UDP_BATCH_MAX);
        loop {
            if !batch.is_empty() {
                // Top the batch up with whatever is already queued: the first
                // datagram's latency is unchanged, the rest ride along in one
                // transport write (T189).
                let mut bytes: usize = batch.iter().map(Bytes::len).sum();
                while batch.len() < UDP_BATCH_MAX && bytes < UDP_BATCH_BYTES {
                    match inbox.try_recv() {
                        Ok(payload) => {
                            bytes += payload.len();
                            batch.push(payload);
                        }
                        Err(_) => break,
                    }
                }
                match tokio::time::timeout_at(deadline, session.send_batch(&batch)).await {
                    Ok(Ok(())) => {
                        if let Some(stats) = &stats {
                            stats.udp_batch_sent();
                        }
                        for payload in batch.drain(..) {
                            recycle(payload, &pool, stats.as_deref());
                        }
                        deadline = tokio::time::Instant::now() + idle;
                    }
                    Ok(Err(error)) => {
                        log::debug!("udp session to {target:?} failed: {error}");
                        for payload in batch.drain(..) {
                            recycle(payload, &pool, stats.as_deref());
                        }
                        break;
                    }
                    Err(_) => {
                        for payload in batch.drain(..) {
                            recycle(payload, &pool, stats.as_deref());
                        }
                        break;
                    }
                }
                continue;
            }
            tokio::select! {
                payload = inbox.recv() => match payload {
                    Some(payload) => {
                        batch.push(payload);
                        deadline = tokio::time::Instant::now() + idle;
                    }
                    None => break,
                },
                received = session.recv() => {
                    let Ok(payload) = received else { break };
                    reply.clear();
                    reply.extend_from_slice(&header);
                    reply.extend_from_slice(&payload);
                    let addr = *client
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if socket.send_to(&reply, addr).await.is_err() {
                        break;
                    }
                    if let Some(stats) = &stats {
                        stats.udp_datagram_down();
                        stats.add(0, payload.len() as u64);
                    }
                    deadline = tokio::time::Instant::now() + idle;
                }
                () = tokio::time::sleep_until(deadline) => break,
            }
        }
        // Whatever is still queued is undeliverable; give its buffers back.
        drain_inbox(&mut inbox, &pool, stats.as_deref());
    });
}

/// Everything one endpoint-independent upstream channel needs.
struct UdpChannelContext {
    outbound: Arc<dyn Outbound>,
    /// Destination of the datagram that opened the channel; the session's
    /// seed, since the transport API needs a target to open one.
    first: Target,
    inbox: mpsc::Receiver<(Target, Bytes)>,
    socket: Arc<UdpSocket>,
    client: Arc<Mutex<SocketAddr>>,
    idle: Duration,
    /// Address-restricted filtering (RFC 4787 §5): forward only replies from
    /// destinations the client has contacted.
    restricted: bool,
    /// Upper bound on remembered destinations (and so on filter memory).
    max_destinations: usize,
    stats: Option<Arc<Socks5Stats>>,
    pool: mpsc::Sender<BytesMut>,
}

/// What wakes the channel loop.
enum ChannelWake {
    /// A datagram from the client to send upstream.
    Command(Target, Bytes),
    /// A datagram from upstream and the address it came from.
    Reply(Target, Bytes),
    /// Nothing moved for `idle`.
    Idle,
    /// The inbox is gone or the session failed.
    Closed,
}

/// Runs one endpoint-independent upstream channel: every destination of an
/// association shares one outbound session, and replies are forwarded to the
/// client with their real source address.
///
/// One task owns both directions because the multi-destination session API
/// (`send_to`/`recv_from`) borrows the session mutably: sends are short
/// datagram writes (QUIC datagram or UDP send), so a send in flight does not
/// hold replies for long. Transports that frame datagrams on a duplex stream
/// keep the per-destination path with its split halves (T290).
fn spawn_udp_channel(context: UdpChannelContext) {
    tokio::spawn(async move {
        let UdpChannelContext {
            outbound,
            first,
            mut inbox,
            socket,
            client,
            idle,
            restricted,
            max_destinations,
            stats,
            pool,
        } = context;
        let mut deadline = tokio::time::Instant::now() + idle;
        let mut session =
            match tokio::time::timeout_at(deadline, outbound.open_udp(first.clone())).await {
                Ok(Ok(session)) => session,
                Ok(Err(error)) => {
                    log::debug!("udp channel to {first:?} not opened: {error}");
                    if let Some(stats) = &stats {
                        stats.udp_session_failed();
                    }
                    drain_channel(&mut inbox, &pool, stats.as_deref());
                    return;
                }
                Err(_) => {
                    if let Some(stats) = &stats {
                        stats.udp_session_failed();
                    }
                    drain_channel(&mut inbox, &pool, stats.as_deref());
                    return;
                }
            };
        if let Some(stats) = &stats {
            stats.udp_session_opened();
        }
        if !session.multi_destination() {
            // The outbound advertised an endpoint-independent mapping but the
            // session is per-destination: never send a datagram to a wrong
            // peer. Drop the queued ones; the relay falls back on the next
            // datagram for this outbound only after the channel closes.
            log::debug!("udp channel to {first:?} is not multi-destination");
            drain_channel(&mut inbox, &pool, stats.as_deref());
            return;
        }
        let mut allowed: HashSet<Target> = HashSet::new();
        // A domain is resolved by the proxy server, so its replies arrive from
        // an address the relay never saw. Without local resolution the best
        // match is the port the client sent to; documented in the bench report.
        let mut domain_ports: HashSet<u16> = HashSet::new();
        let mut reply = BytesMut::with_capacity(4 + 16 + 2 + 2048);
        loop {
            let wake = tokio::select! {
                command = inbox.recv() => match command {
                    Some((target, payload)) => ChannelWake::Command(target, payload),
                    None => ChannelWake::Closed,
                },
                received = session.recv_from() => match received {
                    Ok((source, payload)) => ChannelWake::Reply(source, payload),
                    Err(error) => {
                        log::debug!("udp channel failed: {error}");
                        ChannelWake::Closed
                    }
                },
                () = tokio::time::sleep_until(deadline) => ChannelWake::Idle,
            };
            match wake {
                ChannelWake::Command(target, payload) => {
                    if restricted
                        && !admit_destination(
                            &mut allowed,
                            &mut domain_ports,
                            &target,
                            max_destinations,
                        )
                    {
                        recycle(payload, &pool, stats.as_deref());
                        if let Some(stats) = &stats {
                            stats.udp_datagram_dropped();
                        }
                        continue;
                    }
                    match session.send_to(&target, &payload).await {
                        Ok(()) => {
                            recycle(payload, &pool, stats.as_deref());
                            deadline = tokio::time::Instant::now() + idle;
                        }
                        Err(error) => {
                            log::debug!("udp channel send failed: {error}");
                            recycle(payload, &pool, stats.as_deref());
                            break;
                        }
                    }
                }
                ChannelWake::Reply(source, payload) => {
                    if restricted && !reply_allowed(&allowed, &domain_ports, &source) {
                        if let Some(stats) = &stats {
                            stats.udp_datagram_dropped();
                        }
                        continue;
                    }
                    reply.clear();
                    write_udp_header(&mut reply, &source);
                    reply.extend_from_slice(&payload);
                    let addr = *client
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if socket.send_to(&reply, addr).await.is_err() {
                        break;
                    }
                    if let Some(stats) = &stats {
                        stats.udp_datagram_down();
                        stats.add(0, payload.len() as u64);
                    }
                    deadline = tokio::time::Instant::now() + idle;
                }
                ChannelWake::Idle | ChannelWake::Closed => break,
            }
        }
        drain_channel(&mut inbox, &pool, stats.as_deref());
    });
}

/// Records one outgoing destination of an address-restricted association.
///
/// Returns `false` when the destination table is full: the datagram is
/// dropped instead of being sent without a filter entry (its reply would be
/// dropped anyway).
fn admit_destination(
    allowed: &mut HashSet<Target>,
    domain_ports: &mut HashSet<u16>,
    target: &Target,
    max: usize,
) -> bool {
    if allowed.contains(target) {
        return true;
    }
    if allowed.len() + domain_ports.len() >= max {
        return false;
    }
    match &target.address {
        VlessAddress::Domain(_) => {
            domain_ports.insert(target.port);
        }
        VlessAddress::Ipv4(_) | VlessAddress::Ipv6(_) => {
            allowed.insert(target.clone());
        }
    }
    true
}

/// Whether a reply passes address-restricted filtering.
fn reply_allowed(allowed: &HashSet<Target>, domain_ports: &HashSet<u16>, source: &Target) -> bool {
    allowed.contains(source) || domain_ports.contains(&source.port)
}

/// Drops the queued datagrams of a finished channel, recycling their buffers.
fn drain_channel(
    inbox: &mut mpsc::Receiver<(Target, Bytes)>,
    pool: &mpsc::Sender<BytesMut>,
    stats: Option<&Socks5Stats>,
) {
    while let Ok((_, payload)) = inbox.try_recv() {
        recycle(payload, pool, stats);
    }
}

/// Runs a split session: sends and replies in separate tasks, so a send
/// blocked on a full tunnel socket cannot delay replies (T290).
///
/// Both halves share one idle deadline (T324, U2): a touch from either
/// direction moves it, so a stream that only sends or only receives is not
/// closed by the idle other half; only a session with no traffic in either
/// direction expires.
#[allow(clippy::too_many_arguments)]
async fn split_udp_session(
    mut send: Box<dyn UdpSend>,
    mut recv: Box<dyn UdpRecv>,
    mut inbox: mpsc::Receiver<Bytes>,
    socket: Arc<UdpSocket>,
    client: Arc<Mutex<SocketAddr>>,
    header: Vec<u8>,
    idle: Duration,
    stats: Option<Arc<Socks5Stats>>,
    pool: mpsc::Sender<BytesMut>,
) {
    // Each half stops the other: a dead stream ends the session.
    let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);
    let stop_tx = Arc::new(stop_tx);
    let activity = Arc::new(UdpActivity::new(idle));
    let mut reply_stop = stop_rx.clone();
    let reply_stop_tx = Arc::clone(&stop_tx);
    let reply_stats = stats.clone();
    let reply_activity = Arc::clone(&activity);
    let replies = tokio::spawn(async move {
        // One reply buffer per session: the header is constant and the
        // payload is copied in front of it, no allocation per reply.
        let mut reply = BytesMut::with_capacity(header.len() + 2048);
        loop {
            tokio::select! {
                _ = reply_stop.changed() => break,
                () = reply_activity.expired() => break,
                received = recv.recv() => {
                    let Ok(payload) = received else { break };
                    reply.clear();
                    reply.extend_from_slice(&header);
                    reply.extend_from_slice(&payload);
                    let addr = *client
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if socket.send_to(&reply, addr).await.is_err() {
                        break;
                    }
                    if let Some(stats) = &reply_stats {
                        stats.udp_datagram_down();
                        stats.add(0, payload.len() as u64);
                    }
                    reply_activity.touch();
                }
            }
        }
        let _ = reply_stop_tx.send(true);
    });
    let mut batch: Vec<Bytes> = Vec::with_capacity(UDP_BATCH_MAX);
    loop {
        if !batch.is_empty() {
            // Top the batch up with whatever is already queued: the first
            // datagram's latency is unchanged, the rest ride along in one
            // transport write (T189).
            let mut bytes: usize = batch.iter().map(Bytes::len).sum();
            while batch.len() < UDP_BATCH_MAX && bytes < UDP_BATCH_BYTES {
                match inbox.try_recv() {
                    Ok(payload) => {
                        bytes += payload.len();
                        batch.push(payload);
                    }
                    Err(_) => break,
                }
            }
            let sent = tokio::select! {
                _ = stop_rx.changed() => None,
                () = activity.expired() => None,
                sent = send.send_batch(&batch) => Some(sent),
            };
            match sent {
                Some(Ok(())) => {
                    for payload in batch.drain(..) {
                        recycle(payload, &pool, stats.as_deref());
                    }
                    if let Some(stats) = &stats {
                        stats.udp_batch_sent();
                    }
                    activity.touch();
                }
                Some(Err(error)) => {
                    log::debug!("udp session send failed: {error}");
                    for payload in batch.drain(..) {
                        recycle(payload, &pool, stats.as_deref());
                    }
                    break;
                }
                None => {
                    for payload in batch.drain(..) {
                        recycle(payload, &pool, stats.as_deref());
                    }
                    break;
                }
            }
            continue;
        }
        tokio::select! {
            _ = stop_rx.changed() => break,
            () = activity.expired() => break,
            payload = inbox.recv() => match payload {
                Some(payload) => {
                    batch.push(payload);
                    activity.touch();
                }
                None => break,
            },
        }
    }
    let _ = stop_tx.send(true);
    let _ = replies.await;
    drain_inbox(&mut inbox, &pool, stats.as_deref());
}

/// Returns a sent payload buffer to the association pool. A buffer still
/// shared with the transport is dropped instead: it comes back on its own
/// when the last reference dies.
fn recycle(payload: Bytes, pool: &mpsc::Sender<BytesMut>, stats: Option<&Socks5Stats>) {
    match payload.try_into_mut() {
        // A jumbo buffer is not worth keeping: the pool would pin megabytes.
        Ok(mut buffer) if buffer.capacity() <= UDP_POOL_MAX_BUFFER => {
            buffer.clear();
            if pool.try_send(buffer).is_ok()
                && let Some(stats) = stats
            {
                stats.udp_buffers_returned.fetch_add(1, Ordering::Relaxed);
            }
        }
        Ok(_) | Err(_) => {
            if let Some(stats) = stats {
                stats.udp_buffers_shared.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

/// Drops the queued datagrams of a finished session, recycling their buffers.
fn drain_inbox(
    inbox: &mut mpsc::Receiver<Bytes>,
    pool: &mpsc::Sender<BytesMut>,
    stats: Option<&Socks5Stats>,
) {
    while let Ok(payload) = inbox.try_recv() {
        recycle(payload, pool, stats);
    }
}

/// Writes one SOCKS5 reply.
async fn write_reply<S>(stream: &mut S, code: u8, bind: SocketAddr) -> Result<(), Socks5Error>
where
    S: AsyncWrite + Unpin,
{
    stream.write_all(&encode_reply(code, bind)).await?;
    stream.flush().await?;
    Ok(())
}

/// Encodes a SOCKS5 reply with `code` and `bind`.
pub fn encode_reply(code: u8, bind: SocketAddr) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + 16 + 2);
    out.push(SOCKS_VERSION);
    out.push(code);
    out.push(RSV);
    match bind.ip() {
        IpAddr::V4(ip) => {
            out.push(0x01);
            out.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            out.push(0x04);
            out.extend_from_slice(&ip.octets());
        }
    }
    out.extend_from_slice(&bind.port().to_be_bytes());
    out
}

/// Opens a TCP tunnel to `target` through the SOCKS5 proxy at `proxy`.
///
/// This is the health monitor's SOCKS-mode probe path: user traffic goes
/// through the local server, so the probe must too.
///
/// # Errors
///
/// [`Socks5Error::Io`] when the proxy or the target is unreachable,
/// [`Socks5Error::Protocol`] when the proxy rejects the method or the request.
pub async fn open_tunnel(proxy: SocketAddr, target: &Target) -> Result<TcpStream, Socks5Error> {
    let mut stream = TcpStream::connect(proxy).await?;
    stream
        .write_all(&[SOCKS_VERSION, 1, METHOD_NO_AUTH])
        .await?;
    stream.flush().await?;
    let mut method = [0u8; 2];
    stream.read_exact(&mut method).await?;
    if method != [SOCKS_VERSION, METHOD_NO_AUTH] {
        return Err(Socks5Error::Protocol("proxy accepted no supported method"));
    }

    let mut request = vec![SOCKS_VERSION, CMD_CONNECT, RSV];
    encode_address(&mut request, &target.address);
    request.extend_from_slice(&target.port.to_be_bytes());
    stream.write_all(&request).await?;
    stream.flush().await?;

    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await?;
    if head[0] != SOCKS_VERSION || head[1] != REPLY_SUCCESS {
        return Err(Socks5Error::Protocol("proxy refused CONNECT"));
    }
    match head[3] {
        0x01 => {
            let mut rest = [0u8; 4 + 2];
            stream.read_exact(&mut rest).await?;
        }
        0x04 => {
            let mut rest = [0u8; 16 + 2];
            stream.read_exact(&mut rest).await?;
        }
        0x03 => {
            let mut length = [0u8; 1];
            stream.read_exact(&mut length).await?;
            let mut rest = vec![0u8; length[0] as usize + 2];
            stream.read_exact(&mut rest).await?;
        }
        _ => {
            return Err(Socks5Error::Protocol(
                "proxy replied with an unknown address type",
            ));
        }
    }
    Ok(stream)
}

/// Encodes one address in SOCKS5 form (`ATYP` + address).
fn encode_address(out: &mut impl BufMut, address: &VlessAddress) {
    match address {
        VlessAddress::Ipv4(ip) => {
            out.put_u8(0x01);
            out.put_slice(&ip.octets());
        }
        VlessAddress::Ipv6(ip) => {
            out.put_u8(0x04);
            out.put_slice(&ip.octets());
        }
        VlessAddress::Domain(name) => {
            out.put_u8(0x03);
            out.put_u8(u8::try_from(name.len()).unwrap_or(u8::MAX));
            out.put_slice(name.as_bytes());
        }
    }
}

/// SOCKS5 UDP request/reply header for `target`.
pub fn encode_udp_header(target: &Target) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + 16 + 2);
    write_udp_header(&mut out, target);
    out
}

/// Appends one SOCKS5 UDP request/reply header for `target` to `out`.
pub fn write_udp_header(out: &mut impl BufMut, target: &Target) {
    out.put_u8(RSV);
    out.put_u8(RSV);
    out.put_u8(FRAG_NONE);
    encode_address(out, &target.address);
    out.put_u16(target.port);
}

/// Splits one SOCKS5 UDP datagram into its target and payload.
///
/// # Errors
///
/// [`Socks5Error::Protocol`] for a truncated header, a non-zero fragment or an
/// unknown address type.
pub fn parse_udp_datagram(datagram: &[u8]) -> Result<(Target, &[u8]), Socks5Error> {
    if datagram.len() < 4 {
        return Err(Socks5Error::Protocol("truncated UDP header"));
    }
    if datagram[2] != FRAG_NONE {
        return Err(Socks5Error::Protocol(
            "fragmented UDP datagrams are not supported",
        ));
    }
    let atyp = datagram[3];
    let mut offset = 4;
    let address = match atyp {
        0x01 => {
            let octets = datagram
                .get(offset..offset + 4)
                .ok_or(Socks5Error::Protocol("truncated IPv4 address"))?;
            offset += 4;
            let mut ip = [0u8; 4];
            ip.copy_from_slice(octets);
            VlessAddress::Ipv4(Ipv4Addr::from(ip))
        }
        0x04 => {
            let octets = datagram
                .get(offset..offset + 16)
                .ok_or(Socks5Error::Protocol("truncated IPv6 address"))?;
            offset += 16;
            let mut ip = [0u8; 16];
            ip.copy_from_slice(octets);
            VlessAddress::Ipv6(Ipv6Addr::from(ip))
        }
        0x03 => {
            let length = *datagram
                .get(offset)
                .ok_or(Socks5Error::Protocol("truncated domain length"))?
                as usize;
            offset += 1;
            let name = datagram
                .get(offset..offset + length)
                .ok_or(Socks5Error::Protocol("truncated domain"))?;
            offset += length;
            let name = std::str::from_utf8(name)
                .map_err(|_| Socks5Error::Protocol("domain is not UTF-8"))?;
            VlessAddress::Domain(name.into())
        }
        _ => return Err(Socks5Error::Protocol("unknown address type")),
    };
    let port = datagram
        .get(offset..offset + 2)
        .ok_or(Socks5Error::Protocol("truncated port"))?;
    offset += 2;
    Ok((
        Target {
            address,
            port: u16::from_be_bytes([port[0], port[1]]),
        },
        &datagram[offset..],
    ))
}

/// Routing metadata of one SOCKS5 target.
pub fn flow_for(target: &Target, network: Network) -> FlowMeta {
    let (domain, dst_ip) = match &target.address {
        VlessAddress::Domain(name) => (Some(name.to_string()), None),
        VlessAddress::Ipv4(ip) => (None, Some(IpAddr::V4(*ip))),
        VlessAddress::Ipv6(ip) => (None, Some(IpAddr::V6(*ip))),
    };
    FlowMeta {
        domain,
        dst_ip,
        dst_port: target.port,
        network,
        app_uid: None,
        protocol: None,
    }
}

/// SOCKS5 reply code for an outbound failure.
fn reply_code(error: &OutboundError) -> u8 {
    match error {
        OutboundError::Blocked => 0x02,
        OutboundError::Timeout(_) => 0x04,
        OutboundError::Io(io) => match io.kind() {
            std::io::ErrorKind::ConnectionRefused => 0x05,
            std::io::ErrorKind::NetworkUnreachable => 0x03,
            std::io::ErrorKind::HostUnreachable => 0x04,
            _ => 0x01,
        },
        _ => 0x01,
    }
}

/// Bind address reported when BIND is refused.
fn unsupported_bind() -> SocketAddr {
    SocketAddr::from(([0, 0, 0, 0], 0))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicBool, AtomicUsize};

    use svwin_core::outbound::SharedProtector;
    use svwin_core::outbound::UdpSession;
    use svwin_core::outbound::direct::DirectOutbound;
    use svwin_core::outbound::vless::VlessOutbound;
    use svwin_core::router::{OutboundSet, Router};
    use svwin_core::routing::{DomainRule, DomainStrategy, IpRule, RoutingTable, Rule};
    use svwin_proto::config::Endpoint;
    use svwin_proto::vless::{
        VLESS_VERSION, VlessCommand, VlessError, VlessRequestHeader, VlessResponseHeader,
    };
    use tokio::net::TcpListener;
    use tokio::sync::Notify;
    use uuid::Uuid;

    fn direct_router() -> Arc<Router> {
        let protector: SharedProtector = Arc::new(svwin_core::outbound::NoopProtector);
        let mut set = OutboundSet::default();
        set.insert(
            "direct",
            Arc::new(DirectOutbound::new(protector)) as Arc<dyn svwin_core::outbound::Outbound>,
        )
        .expect("insert");
        Arc::new(Router::from_parts(
            set,
            RoutingTable::new(Vec::new(), "direct", None),
        ))
    }

    #[tokio::test]
    async fn negotiate_keeps_pipelined_request_bytes() {
        let (mut client, mut server) = tokio::io::duplex(64);
        // Greeting and request in one segment: the request parser must see the
        // bytes the greeting read already consumed from the socket.
        client
            .write_all(&[5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1, 0, 80])
            .await
            .expect("pipeline");
        let mut reader = negotiate(&mut server).await.expect("negotiate");
        let mut method = [0u8; 2];
        client.read_exact(&mut method).await.expect("method");
        assert_eq!(method, [5, 0]);
        let request = read_request_from(&mut server, &mut reader)
            .await
            .expect("request");
        assert_eq!(request.command, Command::Connect);
        assert_eq!(request.target.port, 80);
        assert_eq!(
            request.target.address,
            VlessAddress::Ipv4(Ipv4Addr::LOCALHOST)
        );
    }

    #[tokio::test]
    async fn pipelined_payload_after_the_request_is_returned() {
        // Greeting, request and the first payload in one segment: the payload
        // is read with the handshake and must come back for the relay.
        let (mut client, mut server) = tokio::io::duplex(64);
        client
            .write_all(&[
                5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1, 0, 80, b'p', b'i', b'n', b'g',
            ])
            .await
            .expect("pipeline");
        let mut reader = negotiate(&mut server).await.expect("negotiate");
        let (request, rest) = read_request_with_rest(&mut server, &mut reader)
            .await
            .expect("request");
        assert_eq!(request.command, Command::Connect);
        assert_eq!(&rest[..], b"ping");
    }

    #[tokio::test]
    async fn reads_a_request_split_across_segments() {
        let (mut client, mut server) = tokio::io::duplex(64);
        tokio::spawn(async move {
            for byte in [
                5u8, 1, 0, 5, 1, 0, 3, 11, b'e', b'x', b'a', b'm', b'p', b'l', b'e', b'.', b'c',
                b'o', b'm', 1, 187,
            ] {
                client.write_all(&[byte]).await.expect("byte");
                tokio::task::yield_now().await;
            }
        });
        let mut reader = negotiate(&mut server).await.expect("negotiate");
        let request = read_request_from(&mut server, &mut reader)
            .await
            .expect("request");
        assert_eq!(request.target.port, 443);
        assert_eq!(
            request.target.address,
            VlessAddress::Domain("example.com".into())
        );
    }

    #[test]
    fn encodes_ipv4_reply() {
        let reply = encode_reply(0, "127.0.0.1:1080".parse().expect("addr"));
        assert_eq!(&reply[..4], &[5, 0, 0, 1]);
        assert_eq!(&reply[4..8], &[127, 0, 0, 1]);
        assert_eq!(&reply[8..10], &1080u16.to_be_bytes());
    }

    #[test]
    fn pooled_payload_buffers_are_reclaimable() {
        let mut buffer = BytesMut::with_capacity(MAX_UDP_DATAGRAM);
        buffer.extend_from_slice(b"payload");
        let frozen = buffer.freeze();
        let mut back = frozen
            .try_into_mut()
            .expect("a unique payload is reclaimable");
        assert_eq!(&back[..], b"payload");
        back.clear();
        assert!(
            back.capacity() >= MAX_UDP_DATAGRAM - 7,
            "the allocation survives the round trip: {}",
            back.capacity()
        );
    }

    #[test]
    fn round_trips_udp_headers() {
        for target in [
            Target {
                address: VlessAddress::Ipv4(Ipv4Addr::new(1, 2, 3, 4)),
                port: 53,
            },
            Target {
                address: VlessAddress::Ipv6(Ipv6Addr::LOCALHOST),
                port: 443,
            },
            Target {
                address: VlessAddress::Domain("example.com".into()),
                port: 80,
            },
        ] {
            let mut datagram = encode_udp_header(&target);
            datagram.extend_from_slice(b"payload");
            let (parsed, payload) = parse_udp_datagram(&datagram).expect("parse");
            assert_eq!(parsed, target);
            assert_eq!(payload, b"payload");
        }
    }

    /// A 255-byte domain - the longest SOCKS5 can carry - round-trips.
    #[test]
    fn udp_header_round_trips_a_max_length_domain() {
        let target = Target {
            address: VlessAddress::Domain("a".repeat(255).into()),
            port: 53,
        };
        let mut datagram = encode_udp_header(&target);
        datagram.extend_from_slice(b"payload");
        let (parsed, payload) = parse_udp_datagram(&datagram).expect("parse");
        assert_eq!(parsed, target);
        assert_eq!(payload, b"payload");
    }

    /// Every proper prefix of a valid datagram header is a typed error, never
    /// a panic or a wrong target.
    #[test]
    fn truncated_udp_headers_are_rejected() {
        for target in [
            Target {
                address: VlessAddress::Ipv4(Ipv4Addr::LOCALHOST),
                port: 1,
            },
            Target {
                address: VlessAddress::Ipv6(Ipv6Addr::LOCALHOST),
                port: 2,
            },
            Target {
                address: VlessAddress::Domain("example.com".into()),
                port: 3,
            },
        ] {
            let datagram = encode_udp_header(&target);
            for cut in 0..datagram.len() {
                assert!(
                    parse_udp_datagram(&datagram[..cut]).is_err(),
                    "cut {cut} of {target:?}"
                );
            }
            assert!(parse_udp_datagram(&datagram).is_ok());
        }
    }

    /// The longest domain a SOCKS5 request can carry is read back exactly,
    /// and pipelined payload is kept.
    #[tokio::test]
    async fn reads_a_max_size_domain_request() {
        let (mut client, mut server) = tokio::io::duplex(1024);
        let name = "a".repeat(255);
        let mut request = vec![5, 1, 0, 3, 255];
        request.extend_from_slice(name.as_bytes());
        request.extend_from_slice(&443u16.to_be_bytes());
        request.extend_from_slice(b"tail");
        let writer = tokio::spawn(async move {
            client.write_all(&[5, 1, 0]).await.expect("greeting");
            client.write_all(&request).await.expect("request");
            // Keep the client open so the server's method reply lands.
            std::future::pending::<()>().await;
        });
        let mut reader = negotiate(&mut server).await.expect("negotiate");
        let (parsed, rest) = read_request_with_rest(&mut server, &mut reader)
            .await
            .expect("request");
        assert_eq!(parsed.target.address, VlessAddress::Domain(name.into()));
        assert_eq!(parsed.target.port, 443);
        assert_eq!(&rest[..], b"tail");
        writer.abort();
    }

    /// The reply of `open_tunnel` may carry a domain bind address; it is read
    /// and the tunnel continues with the following bytes.
    #[tokio::test]
    async fn open_tunnel_parses_a_domain_reply() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("proxy");
        let proxy = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let mut greeting = [0u8; 3];
            socket.read_exact(&mut greeting).await.expect("greeting");
            socket.write_all(&[5, 0]).await.expect("method");
            let mut request = [0u8; 10];
            socket.read_exact(&mut request).await.expect("request");
            // Success with a domain bind address.
            socket
                .write_all(&[5, 0, 0, 3, 3, b'w', b'e', b'b', 0, 80])
                .await
                .expect("reply");
            socket.write_all(b"data").await.expect("data");
        });
        let target = Target {
            address: VlessAddress::Ipv4(Ipv4Addr::LOCALHOST),
            port: 80,
        };
        let mut tunnel = open_tunnel(proxy, &target).await.expect("tunnel");
        let mut data = [0u8; 4];
        tunnel.read_exact(&mut data).await.expect("data");
        assert_eq!(&data, b"data");
    }

    #[test]
    fn rejects_fragmented_udp() {
        let mut datagram = encode_udp_header(&Target {
            address: VlessAddress::Ipv4(Ipv4Addr::LOCALHOST),
            port: 1,
        });
        datagram[2] = 1;
        assert!(matches!(
            parse_udp_datagram(&datagram),
            Err(Socks5Error::Protocol(_))
        ));
    }

    #[tokio::test]
    async fn connect_relays_tcp() {
        let echo = TcpListener::bind("127.0.0.1:0").await.expect("echo");
        let echo_addr = echo.local_addr().expect("addr");
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = echo.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let mut buffer = [0u8; 64];
                    loop {
                        match socket.read(&mut buffer).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => {
                                if socket.write_all(&buffer[..n]).await.is_err() {
                                    return;
                                }
                            }
                        }
                    }
                });
            }
        });

        let router = direct_router();
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("socks");
        let socks_addr = listener.local_addr().expect("addr");
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let options = Socks5Options::default();
        let server = tokio::spawn(async move {
            let _ = serve(listener, router, options, shutdown_rx).await;
        });

        let mut client = TcpStream::connect(socks_addr).await.expect("connect socks");
        client.write_all(&[5, 1, 0]).await.expect("greeting");
        let mut reply = [0u8; 2];
        client.read_exact(&mut reply).await.expect("method");
        assert_eq!(reply, [5, 0]);

        let mut request = vec![5, 1, 0, 1];
        request.extend_from_slice(&[127, 0, 0, 1]);
        request.extend_from_slice(&echo_addr.port().to_be_bytes());
        client.write_all(&request).await.expect("request");
        let mut head = [0u8; 10];
        client.read_exact(&mut head).await.expect("reply");
        assert_eq!(head[1], 0, "CONNECT must succeed");

        client.write_all(b"hello socks").await.expect("write");
        let mut echoed = [0u8; 11];
        client.read_exact(&mut echoed).await.expect("read");
        assert_eq!(&echoed, b"hello socks");

        shutdown_tx.send(true).expect("shutdown");
        let _ = server.await;
    }

    /// A client that half-closes after its request still gets the response:
    /// the uplink FIN must be forwarded without tearing down the downlink.
    #[tokio::test]
    async fn a_half_closed_client_still_reads_the_reply() {
        let echo = spawn_test_echo().await;
        let (addr, shutdown_tx, server) =
            start_socks(direct_router(), Socks5Options::default()).await;

        let mut client = TcpStream::connect(addr).await.expect("connect socks");
        client.write_all(&[5, 1, 0]).await.expect("greeting");
        let mut method = [0u8; 2];
        client.read_exact(&mut method).await.expect("method");
        client
            .write_all(&connect_ipv4_request(echo.port()))
            .await
            .expect("request");
        let mut head = [0u8; 10];
        client.read_exact(&mut head).await.expect("reply");
        assert_eq!(head[1], 0, "CONNECT must succeed");

        client.write_all(b"ping").await.expect("write");
        client.shutdown().await.expect("half close");
        let mut echoed = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(2), client.read_exact(&mut echoed))
            .await
            .expect("the downlink must survive the uplink FIN")
            .expect("read");
        assert_eq!(&echoed, b"ping");
        let mut end = [0u8; 1];
        assert_eq!(client.read(&mut end).await.expect("eof"), 0);

        shutdown_tx.send(true).expect("shutdown");
        let _ = server.await;
    }

    #[tokio::test]
    async fn open_tunnel_relays_through_the_server() {
        let echo = TcpListener::bind("127.0.0.1:0").await.expect("echo");
        let echo_addr = echo.local_addr().expect("addr");
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = echo.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let mut buffer = [0u8; 64];
                    loop {
                        match socket.read(&mut buffer).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => {
                                if socket.write_all(&buffer[..n]).await.is_err() {
                                    return;
                                }
                            }
                        }
                    }
                });
            }
        });

        let router = direct_router();
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("socks");
        let socks_addr = listener.local_addr().expect("addr");
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let server = tokio::spawn(async move {
            let _ = serve(listener, router, Socks5Options::default(), shutdown_rx).await;
        });

        let target = Target {
            address: VlessAddress::Ipv4(Ipv4Addr::LOCALHOST),
            port: echo_addr.port(),
        };
        let mut tunnel = open_tunnel(socks_addr, &target).await.expect("tunnel");
        let payload = b"through socks";
        tunnel.write_all(payload).await.expect("write");
        let mut echoed = vec![0u8; payload.len()];
        tunnel.read_exact(&mut echoed).await.expect("read");
        assert_eq!(echoed, payload);

        shutdown_tx.send(true).expect("shutdown");
        let _ = server.await;
    }

    #[tokio::test]
    async fn open_tunnel_reports_a_refused_connect() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("proxy");
        let proxy = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            let mut greeting = [0u8; 3];
            let _ = socket.read_exact(&mut greeting).await;
            let _ = socket.write_all(&[5, 0]).await;
            let mut request = [0u8; 10];
            let _ = socket.read_exact(&mut request).await;
            let _ = socket.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await;
        });
        let target = Target {
            address: VlessAddress::Ipv4(Ipv4Addr::LOCALHOST),
            port: 80,
        };
        let error = open_tunnel(proxy, &target)
            .await
            .expect_err("proxy refused");
        assert!(matches!(error, Socks5Error::Protocol(_)), "{error:?}");
    }

    #[tokio::test]
    async fn udp_associate_relays_datagrams() {
        // UDP echo backend.
        let backend = UdpSocket::bind("127.0.0.1:0").await.expect("backend");
        let backend_addr = backend.local_addr().expect("addr");
        tokio::spawn(async move {
            let mut buffer = [0u8; 2048];
            while let Ok((n, from)) = backend.recv_from(&mut buffer).await {
                let _ = backend.send_to(&buffer[..n], from).await;
            }
        });

        let router = direct_router();
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("socks");
        let socks_addr = listener.local_addr().expect("addr");
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let server = tokio::spawn(async move {
            let _ = serve(listener, router, Socks5Options::default(), shutdown_rx).await;
        });

        let mut control = TcpStream::connect(socks_addr).await.expect("control");
        control.write_all(&[5, 1, 0]).await.expect("greeting");
        let mut method = [0u8; 2];
        control.read_exact(&mut method).await.expect("method");
        // UDP ASSOCIATE, 0.0.0.0:0.
        control
            .write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
            .await
            .expect("associate");
        let mut reply = [0u8; 10];
        control.read_exact(&mut reply).await.expect("reply");
        assert_eq!(reply[1], 0, "UDP ASSOCIATE must succeed");
        let relay = SocketAddr::from((
            [reply[4], reply[5], reply[6], reply[7]],
            u16::from_be_bytes([reply[8], reply[9]]),
        ));

        let client = UdpSocket::bind("127.0.0.1:0").await.expect("udp client");
        let mut datagram = encode_udp_header(&Target {
            address: VlessAddress::Ipv4(Ipv4Addr::LOCALHOST),
            port: backend_addr.port(),
        });
        datagram.extend_from_slice(b"ping");
        client
            .send_to(&datagram, relay)
            .await
            .expect("send datagram");

        let mut buffer = [0u8; 2048];
        let received = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buffer))
            .await
            .expect("reply timeout")
            .expect("reply");
        let (target, payload) = parse_udp_datagram(&buffer[..received.0]).expect("parse reply");
        assert_eq!(target.port, backend_addr.port());
        assert_eq!(payload, b"ping");

        shutdown_tx.send(true).expect("shutdown");
        let _ = server.await;
    }

    // -- Early dial (T219) ----------------------------------------------------

    /// How a fake outbound's early dial behaves.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum FakeMode {
        /// Dials the echo backend after `delay`.
        Ready,
        /// Reports `Unsupported` without dialing.
        Unsupported,
        /// Fails the dial with connection-refused.
        Fail,
        /// Fails the dial with connection-refused after `delay`.
        SlowFail,
        /// Rejects the connection like a blackhole route.
        Blocked,
        /// Never finishes (stands in for a slow server handshake).
        Pending,
    }

    /// Loud drop marker: counts early-dial futures dropped before completion.
    struct CancelGuard {
        cancelled: Arc<AtomicUsize>,
        completed: Arc<AtomicBool>,
    }

    impl Drop for CancelGuard {
        fn drop(&mut self) {
            if !self.completed.load(Ordering::Relaxed) {
                self.cancelled.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Fake outbound dialing a real echo backend, recording every path the
    /// SOCKS5 server takes: preconnect, sequential connect, tunnel reuse.
    struct FakeOutbound {
        echo: SocketAddr,
        delay: Duration,
        mode: FakeMode,
        targets: Arc<std::sync::Mutex<Vec<Target>>>,
        preconnects: Arc<AtomicUsize>,
        connects: Arc<AtomicUsize>,
        used_tunnels: Arc<AtomicUsize>,
        cancelled: Arc<AtomicUsize>,
    }

    impl FakeOutbound {
        fn new(echo: SocketAddr, delay: Duration, mode: FakeMode) -> Arc<Self> {
            Arc::new(Self {
                echo,
                delay,
                mode,
                targets: Arc::new(std::sync::Mutex::new(Vec::new())),
                preconnects: Arc::new(AtomicUsize::new(0)),
                connects: Arc::new(AtomicUsize::new(0)),
                used_tunnels: Arc::new(AtomicUsize::new(0)),
                cancelled: Arc::new(AtomicUsize::new(0)),
            })
        }

        fn record(&self, target: Target) {
            self.targets
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(target);
        }
    }

    impl Outbound for FakeOutbound {
        fn connect<'a>(
            &'a self,
            target: Target,
        ) -> Pin<Box<dyn Future<Output = Result<BoxedStream, OutboundError>> + Send + 'a>> {
            Box::pin(async move {
                self.connects.fetch_add(1, Ordering::Relaxed);
                self.record(target);
                match self.mode {
                    FakeMode::Blocked => return Err(OutboundError::Blocked),
                    FakeMode::SlowFail => {
                        tokio::time::sleep(self.delay).await;
                        return Err(OutboundError::Io(
                            std::io::ErrorKind::ConnectionRefused.into(),
                        ));
                    }
                    _ => {}
                }
                let stream = TcpStream::connect(self.echo).await?;
                Ok(Box::new(stream) as BoxedStream)
            })
        }

        fn preconnect<'a>(
            &'a self,
        ) -> Pin<Box<dyn Future<Output = Result<ReadyTunnel, OutboundError>> + Send + 'a>> {
            Box::pin(async move {
                self.preconnects.fetch_add(1, Ordering::Relaxed);
                let completed = Arc::new(AtomicBool::new(false));
                let _guard = CancelGuard {
                    cancelled: Arc::clone(&self.cancelled),
                    completed: Arc::clone(&completed),
                };
                match self.mode {
                    FakeMode::Unsupported => {
                        return Err(OutboundError::Unsupported("preconnect".to_string()));
                    }
                    FakeMode::Fail => {
                        return Err(OutboundError::Io(
                            std::io::ErrorKind::ConnectionRefused.into(),
                        ));
                    }
                    FakeMode::Blocked => {
                        return Err(OutboundError::Unsupported("preconnect".to_string()));
                    }
                    FakeMode::SlowFail => {
                        tokio::time::sleep(self.delay).await;
                        return Err(OutboundError::Io(
                            std::io::ErrorKind::ConnectionRefused.into(),
                        ));
                    }
                    FakeMode::Pending => {
                        tokio::time::sleep(Duration::from_secs(60)).await;
                        unreachable!("pending dial finishes");
                    }
                    FakeMode::Ready => {}
                }
                tokio::time::sleep(self.delay).await;
                let stream = TcpStream::connect(self.echo).await?;
                completed.store(true, Ordering::Relaxed);
                Ok(ReadyTunnel::new(
                    Box::new(stream),
                    None,
                    svwin_proto::config::Endpoint {
                        host: self.echo.ip().to_string(),
                        port: self.echo.port(),
                    },
                ))
            })
        }

        fn connect_preconnected<'a>(
            &'a self,
            tunnel: ReadyTunnel,
            target: Target,
        ) -> Pin<Box<dyn Future<Output = Result<BoxedStream, OutboundError>> + Send + 'a>> {
            Box::pin(async move {
                self.used_tunnels.fetch_add(1, Ordering::Relaxed);
                self.record(target);
                let (stream, _) = tunnel.into_parts();
                Ok(stream)
            })
        }
    }

    async fn spawn_test_echo() -> SocketAddr {
        let echo = TcpListener::bind("127.0.0.1:0").await.expect("echo");
        let echo_addr = echo.local_addr().expect("addr");
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = echo.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let mut buffer = [0u8; 64];
                    loop {
                        match socket.read(&mut buffer).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => {
                                if socket.write_all(&buffer[..n]).await.is_err() {
                                    return;
                                }
                            }
                        }
                    }
                });
            }
        });
        echo_addr
    }

    /// One fake as the default (and only) route.
    fn fake_router(fake: Arc<FakeOutbound>) -> Arc<Router> {
        let mut set = OutboundSet::default();
        set.insert("fake", fake as Arc<dyn Outbound>)
            .expect("insert");
        Arc::new(Router::from_parts(
            set,
            RoutingTable::new(Vec::new(), "fake", None),
        ))
    }

    async fn start_socks(
        router: Arc<Router>,
        options: Socks5Options,
    ) -> (SocketAddr, watch::Sender<bool>, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("socks");
        start_socks_listener(listener, router, options)
    }

    /// Serves SOCKS5 on an already bound listener.
    fn start_socks_listener(
        listener: TcpListener,
        router: Arc<Router>,
        options: Socks5Options,
    ) -> (SocketAddr, watch::Sender<bool>, tokio::task::JoinHandle<()>) {
        let addr = listener.local_addr().expect("addr");
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let server = tokio::spawn(async move {
            let _ = serve(listener, router, options, shutdown_rx).await;
        });
        (addr, shutdown_tx, server)
    }

    fn test_options(stats: Arc<Socks5Stats>) -> Socks5Options {
        Socks5Options {
            stats: Some(stats),
            ..Socks5Options::default()
        }
    }

    fn connect_ipv4_request(port: u16) -> Vec<u8> {
        let mut request = vec![5, 1, 0, 1];
        request.extend_from_slice(&[127, 0, 0, 1]);
        request.extend_from_slice(&port.to_be_bytes());
        request
    }

    /// One CONNECT + echo round trip; returns the request→reply elapsed time.
    async fn socks_echo(
        proxy: SocketAddr,
        request: &[u8],
        greeting_delay: Duration,
        request_delay: Duration,
    ) -> Duration {
        use std::time::Instant;

        let mut client = TcpStream::connect(proxy).await.expect("connect socks");
        if !greeting_delay.is_zero() {
            tokio::time::sleep(greeting_delay).await;
        }
        client.write_all(&[5, 1, 0]).await.expect("greeting");
        let mut method = [0u8; 2];
        client.read_exact(&mut method).await.expect("method");
        assert_eq!(method, [5, 0]);
        if !request_delay.is_zero() {
            tokio::time::sleep(request_delay).await;
        }
        let started = Instant::now();
        client.write_all(request).await.expect("request");
        let mut head = [0u8; 10];
        client.read_exact(&mut head).await.expect("reply");
        let setup = started.elapsed();
        assert_eq!(head[1], 0, "CONNECT must succeed");
        client.write_all(b"ping").await.expect("write");
        let mut echoed = [0u8; 4];
        client.read_exact(&mut echoed).await.expect("read");
        assert_eq!(&echoed, b"ping");
        setup
    }

    /// SOCKS5 greeting + one request; returns the client and the reply head.
    async fn socks_request(proxy: SocketAddr, request: &[u8]) -> (TcpStream, [u8; 10]) {
        let mut client = TcpStream::connect(proxy).await.expect("connect socks");
        client.write_all(&[5, 1, 0]).await.expect("greeting");
        let mut method = [0u8; 2];
        client.read_exact(&mut method).await.expect("method");
        assert_eq!(method, [5, 0]);
        client.write_all(request).await.expect("request");
        let mut head = [0u8; 10];
        client.read_exact(&mut head).await.expect("reply");
        (client, head)
    }

    /// Polls `condition` until it holds or the deadline passes.
    async fn wait_until(description: &str, mut condition: impl FnMut() -> bool) {
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        while !condition() {
            assert!(
                std::time::Instant::now() < deadline,
                "timed out waiting for {description}"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    fn stats_snapshot(stats: &Socks5Stats) -> (u64, u64, u64, u64) {
        (
            stats.early_dial_started.load(Ordering::Relaxed),
            stats.early_dial_used.load(Ordering::Relaxed),
            stats.early_dial_failed.load(Ordering::Relaxed),
            stats.early_dial_discarded.load(Ordering::Relaxed),
        )
    }

    #[tokio::test]
    async fn early_dial_overlaps_a_slow_client_request() {
        let echo = spawn_test_echo().await;
        // The server handshake takes 150 ms; the client waits 200 ms between
        // the method reply and its CONNECT request. Sequentially the reply
        // would land ~350 ms after the greeting; overlapped, the tunnel is
        // already ready when the request arrives.
        let fake = FakeOutbound::new(echo, Duration::from_millis(150), FakeMode::Ready);
        let stats = Arc::new(Socks5Stats::default());
        let (addr, shutdown_tx, server) =
            start_socks(fake_router(fake.clone()), test_options(stats.clone())).await;

        let setup = socks_echo(
            addr,
            &connect_ipv4_request(echo.port()),
            Duration::ZERO,
            Duration::from_millis(200),
        )
        .await;
        assert!(
            setup < Duration::from_millis(100),
            "request→reply must not pay the 150 ms dial again: {setup:?}"
        );
        assert_eq!(fake.preconnects.load(Ordering::Relaxed), 1);
        assert_eq!(fake.connects.load(Ordering::Relaxed), 0);
        assert_eq!(fake.used_tunnels.load(Ordering::Relaxed), 1);
        assert_eq!(fake.cancelled.load(Ordering::Relaxed), 0);
        let targets = fake.targets.lock().expect("targets").clone();
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].port, echo.port());
        assert_eq!(stats_snapshot(&stats), (1, 1, 0, 0));

        shutdown_tx.send(true).expect("shutdown");
        let _ = server.await;
    }

    #[tokio::test]
    async fn early_dial_survives_a_slow_greeting() {
        let echo = spawn_test_echo().await;
        let fake = FakeOutbound::new(echo, Duration::from_millis(20), FakeMode::Ready);
        let stats = Arc::new(Socks5Stats::default());
        let (addr, shutdown_tx, server) =
            start_socks(fake_router(fake.clone()), test_options(stats.clone())).await;

        // The client connects and waits 250 ms before even greeting: the
        // tunnel finishes long before the request and stays usable.
        socks_echo(
            addr,
            &connect_ipv4_request(echo.port()),
            Duration::from_millis(250),
            Duration::ZERO,
        )
        .await;
        assert_eq!(fake.preconnects.load(Ordering::Relaxed), 1);
        assert_eq!(fake.used_tunnels.load(Ordering::Relaxed), 1);
        assert_eq!(stats_snapshot(&stats), (1, 1, 0, 0));

        shutdown_tx.send(true).expect("shutdown");
        let _ = server.await;
    }

    #[tokio::test]
    async fn early_dial_falls_back_when_unsupported() {
        let echo = spawn_test_echo().await;
        let fake = FakeOutbound::new(echo, Duration::ZERO, FakeMode::Unsupported);
        let stats = Arc::new(Socks5Stats::default());
        let (addr, shutdown_tx, server) =
            start_socks(fake_router(fake.clone()), test_options(stats.clone())).await;

        socks_echo(
            addr,
            &connect_ipv4_request(echo.port()),
            Duration::ZERO,
            Duration::ZERO,
        )
        .await;
        assert_eq!(fake.preconnects.load(Ordering::Relaxed), 1);
        assert_eq!(fake.connects.load(Ordering::Relaxed), 1, "sequential dial");
        assert_eq!(fake.used_tunnels.load(Ordering::Relaxed), 0);
        assert_eq!(stats_snapshot(&stats), (1, 0, 0, 0));

        shutdown_tx.send(true).expect("shutdown");
        let _ = server.await;
    }

    #[tokio::test]
    async fn early_dial_failure_is_reported_without_a_redial() {
        let echo = spawn_test_echo().await;
        let fake = FakeOutbound::new(echo, Duration::ZERO, FakeMode::Fail);
        let stats = Arc::new(Socks5Stats::default());
        let (addr, shutdown_tx, server) =
            start_socks(fake_router(fake.clone()), test_options(stats.clone())).await;

        let mut client = TcpStream::connect(addr).await.expect("connect socks");
        client.write_all(&[5, 1, 0]).await.expect("greeting");
        let mut method = [0u8; 2];
        client.read_exact(&mut method).await.expect("method");
        client
            .write_all(&connect_ipv4_request(echo.port()))
            .await
            .expect("request");
        let mut head = [0u8; 10];
        client.read_exact(&mut head).await.expect("reply");
        assert_eq!(head[1], 0x05, "connection-refused must map to reply code 5");
        assert_eq!(fake.preconnects.load(Ordering::Relaxed), 1);
        assert_eq!(
            fake.connects.load(Ordering::Relaxed),
            0,
            "the failed early dial is the one dial of this connection"
        );
        assert_eq!(stats_snapshot(&stats), (1, 0, 1, 0));

        shutdown_tx.send(true).expect("shutdown");
        let _ = server.await;
    }

    #[tokio::test]
    async fn early_dial_is_canceled_when_the_client_is_not_socks5() {
        let echo = spawn_test_echo().await;
        let fake = FakeOutbound::new(echo, Duration::ZERO, FakeMode::Pending);
        let stats = Arc::new(Socks5Stats::default());
        let (addr, shutdown_tx, server) =
            start_socks(fake_router(fake.clone()), test_options(stats.clone())).await;

        // Wrong SOCKS version in the greeting: negotiation fails and the
        // in-flight early dial must be aborted, not left running.
        let mut client = TcpStream::connect(addr).await.expect("connect socks");
        // Wait until the dial is actually in flight, then send garbage: the
        // abort must drop the running future, not a never-started task.
        let preconnects = Arc::clone(&fake.preconnects);
        wait_until("early dial in flight", move || {
            preconnects.load(Ordering::Relaxed) >= 1
        })
        .await;
        client.write_all(&[4, 1, 0]).await.expect("garbage");
        drop(client);
        let cancelled = Arc::clone(&fake.cancelled);
        wait_until("early dial canceled", move || {
            cancelled.load(Ordering::Relaxed) >= 1
        })
        .await;
        let stats_ref = Arc::clone(&stats);
        wait_until("discard counted", move || {
            stats_ref.early_dial_discarded.load(Ordering::Relaxed) >= 1
        })
        .await;
        assert_eq!(fake.connects.load(Ordering::Relaxed), 0);
        assert_eq!(fake.used_tunnels.load(Ordering::Relaxed), 0);

        shutdown_tx.send(true).expect("shutdown");
        let _ = server.await;
    }

    #[tokio::test]
    async fn early_dial_is_canceled_on_udp_associate() {
        let echo = spawn_test_echo().await;
        // A slow dial: the UDP request arrives long before it would finish.
        let fake = FakeOutbound::new(echo, Duration::from_secs(5), FakeMode::Ready);
        let stats = Arc::new(Socks5Stats::default());
        let (addr, shutdown_tx, server) =
            start_socks(fake_router(fake.clone()), test_options(stats.clone())).await;

        let mut control = TcpStream::connect(addr).await.expect("control");
        control.write_all(&[5, 1, 0]).await.expect("greeting");
        let mut method = [0u8; 2];
        control.read_exact(&mut method).await.expect("method");
        control
            .write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
            .await
            .expect("associate");
        let mut reply = [0u8; 10];
        control.read_exact(&mut reply).await.expect("reply");
        assert_eq!(reply[1], 0, "UDP ASSOCIATE must succeed");
        let cancelled = Arc::clone(&fake.cancelled);
        wait_until("early dial canceled", move || {
            cancelled.load(Ordering::Relaxed) >= 1
        })
        .await;
        assert_eq!(fake.used_tunnels.load(Ordering::Relaxed), 0);
        assert_eq!(stats.early_dial_discarded.load(Ordering::Relaxed), 1);

        shutdown_tx.send(true).expect("shutdown");
        let _ = server.await;
    }

    #[tokio::test]
    async fn early_dial_is_discarded_on_a_route_mismatch() {
        let echo = spawn_test_echo().await;
        let default_fake = FakeOutbound::new(echo, Duration::from_millis(50), FakeMode::Ready);
        let other_fake = FakeOutbound::new(echo, Duration::ZERO, FakeMode::Unsupported);
        let mut set = OutboundSet::default();
        set.insert("fake", default_fake.clone() as Arc<dyn Outbound>)
            .expect("insert default");
        set.insert("other", other_fake.clone() as Arc<dyn Outbound>)
            .expect("insert other");
        let rule = Rule {
            domain: vec![DomainRule::Exact("other.example".to_string())],
            ip: Vec::new(),
            geo_domain: Vec::new(),
            geo_ip: Vec::new(),
            protocol: Vec::new(),
            port: None,
            network: None,
            app_uid: None,
            outbound_tag: "other".to_string(),
        };
        let router = Arc::new(Router::from_parts(
            set,
            RoutingTable::new(vec![rule], "fake", None),
        ));
        let stats = Arc::new(Socks5Stats::default());
        let (addr, shutdown_tx, server) = start_socks(router, test_options(stats.clone())).await;

        let mut request = vec![5, 1, 0, 3, 13];
        request.extend_from_slice(b"other.example");
        request.extend_from_slice(&echo.port().to_be_bytes());
        socks_echo(addr, &request, Duration::ZERO, Duration::ZERO).await;

        assert_eq!(default_fake.preconnects.load(Ordering::Relaxed), 1);
        assert_eq!(
            default_fake.used_tunnels.load(Ordering::Relaxed),
            0,
            "the default outbound's tunnel must not carry a flow routed elsewhere"
        );
        assert_eq!(other_fake.connects.load(Ordering::Relaxed), 1);
        assert_eq!(stats_snapshot(&stats), (1, 0, 0, 1));

        shutdown_tx.send(true).expect("shutdown");
        let _ = server.await;
    }

    #[tokio::test]
    async fn early_dial_disabled_never_preconnects() {
        let echo = spawn_test_echo().await;
        let fake = FakeOutbound::new(echo, Duration::ZERO, FakeMode::Ready);
        let stats = Arc::new(Socks5Stats::default());
        let options = Socks5Options {
            early_dial: false,
            ..test_options(stats.clone())
        };
        let (addr, shutdown_tx, server) = start_socks(fake_router(fake.clone()), options).await;

        socks_echo(
            addr,
            &connect_ipv4_request(echo.port()),
            Duration::ZERO,
            Duration::ZERO,
        )
        .await;
        assert_eq!(fake.preconnects.load(Ordering::Relaxed), 0);
        assert_eq!(fake.connects.load(Ordering::Relaxed), 1);
        assert_eq!(stats_snapshot(&stats), (0, 0, 0, 0));

        shutdown_tx.send(true).expect("shutdown");
        let _ = server.await;
    }

    // -- Lazy CONNECT reply (T354) ------------------------------------------

    #[tokio::test]
    async fn lazy_reply_precedes_a_slow_dial() {
        let echo = spawn_test_echo().await;
        let fake = FakeOutbound::new(echo, Duration::from_millis(150), FakeMode::Ready);
        let stats = Arc::new(Socks5Stats::default());
        let options = Socks5Options {
            lazy_reply: true,
            ..test_options(stats.clone())
        };
        let (addr, shutdown_tx, server) = start_socks(fake_router(fake.clone()), options).await;

        let mut client = TcpStream::connect(addr).await.expect("connect socks");
        client.write_all(&[5, 1, 0]).await.expect("greeting");
        let mut method = [0u8; 2];
        client.read_exact(&mut method).await.expect("method");
        let started = std::time::Instant::now();
        client
            .write_all(&connect_ipv4_request(echo.port()))
            .await
            .expect("request");
        let mut head = [0u8; 10];
        tokio::time::timeout(Duration::from_millis(100), client.read_exact(&mut head))
            .await
            .expect("the reply must not wait for the 150 ms dial")
            .expect("reply");
        let setup = started.elapsed();
        assert_eq!(head[1], 0, "CONNECT must succeed");
        assert!(
            setup < Duration::from_millis(100),
            "lazy setup paid the dial: {setup:?}"
        );

        // Data sent right after the reply is queued and relayed once the
        // tunnel is up.
        client.write_all(b"ping").await.expect("write");
        let mut echoed = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(3), client.read_exact(&mut echoed))
            .await
            .expect("the echo must answer after the dial")
            .expect("read");
        assert_eq!(&echoed, b"ping");
        assert_eq!(fake.preconnects.load(Ordering::Relaxed), 1);
        assert_eq!(fake.used_tunnels.load(Ordering::Relaxed), 1);
        assert_eq!(stats.lazy_replies.load(Ordering::Relaxed), 1);
        assert_eq!(stats.lazy_reply_failed.load(Ordering::Relaxed), 0);

        shutdown_tx.send(true).expect("shutdown");
        let _ = server.await;
    }

    #[tokio::test]
    async fn lazy_reply_closes_the_client_when_the_dial_fails() {
        let echo = spawn_test_echo().await;
        let fake = FakeOutbound::new(echo, Duration::from_millis(100), FakeMode::SlowFail);
        let stats = Arc::new(Socks5Stats::default());
        let options = Socks5Options {
            lazy_reply: true,
            ..test_options(stats.clone())
        };
        let (addr, shutdown_tx, server) = start_socks(fake_router(fake.clone()), options).await;

        let mut client = TcpStream::connect(addr).await.expect("connect socks");
        client.write_all(&[5, 1, 0]).await.expect("greeting");
        let mut method = [0u8; 2];
        client.read_exact(&mut method).await.expect("method");
        client
            .write_all(&connect_ipv4_request(echo.port()))
            .await
            .expect("request");
        let mut head = [0u8; 10];
        tokio::time::timeout(Duration::from_millis(50), client.read_exact(&mut head))
            .await
            .expect("the success reply is written before the dial fails")
            .expect("reply");
        assert_eq!(head[1], 0, "the reply is optimistic");

        // The failed dial can no longer be reported in SOCKS: the stream is
        // closed instead of hanging.
        let mut buffer = [0u8; 8];
        match tokio::time::timeout(Duration::from_secs(2), client.read(&mut buffer)).await {
            Ok(Ok(0)) | Ok(Err(_)) => {}
            Ok(Ok(read)) => panic!("unexpected {read} bytes after the failed dial"),
            Err(_) => panic!("the client must not hang after the failed dial"),
        }
        assert_eq!(stats.lazy_replies.load(Ordering::Relaxed), 1);
        assert_eq!(stats.lazy_reply_failed.load(Ordering::Relaxed), 1);

        // The listener keeps serving the next client.
        let mut next = TcpStream::connect(addr).await.expect("next client");
        next.write_all(&[5, 1, 0]).await.expect("greeting");
        let mut method = [0u8; 2];
        tokio::time::timeout(Duration::from_secs(2), next.read_exact(&mut method))
            .await
            .expect("the server must stay responsive")
            .expect("method");
        assert_eq!(method, [5, 0]);

        shutdown_tx.send(true).expect("shutdown");
        let _ = server.await;
    }

    #[tokio::test]
    async fn lazy_reply_keeps_the_error_reply_for_an_immediate_failure() {
        let echo = spawn_test_echo().await;
        let fake = FakeOutbound::new(echo, Duration::ZERO, FakeMode::Blocked);
        let stats = Arc::new(Socks5Stats::default());
        let options = Socks5Options {
            lazy_reply: true,
            early_dial: false,
            ..test_options(stats.clone())
        };
        let (addr, shutdown_tx, server) = start_socks(fake_router(fake.clone()), options).await;

        let (_client, head) = socks_request(addr, &connect_ipv4_request(echo.port())).await;
        assert_eq!(head[1], 0x02, "a blocked route keeps its SOCKS error reply");
        assert_eq!(stats.lazy_replies.load(Ordering::Relaxed), 0);
        assert_eq!(stats.lazy_reply_failed.load(Ordering::Relaxed), 0);

        shutdown_tx.send(true).expect("shutdown");
        let _ = server.await;
    }

    #[tokio::test]
    async fn lazy_reply_keeps_the_early_tunnel() {
        let echo = spawn_test_echo().await;
        // A dial that cannot finish before the first poll: the reply is
        // lazy, yet the tunnel started at accept is the one consumed.
        let fake = FakeOutbound::new(echo, Duration::from_millis(20), FakeMode::Ready);
        let stats = Arc::new(Socks5Stats::default());
        let options = Socks5Options {
            lazy_reply: true,
            ..test_options(stats.clone())
        };
        let (addr, shutdown_tx, server) = start_socks(fake_router(fake.clone()), options).await;

        let setup = socks_echo(
            addr,
            &connect_ipv4_request(echo.port()),
            Duration::ZERO,
            Duration::ZERO,
        )
        .await;
        assert!(
            setup < Duration::from_millis(100),
            "lazy setup waited for the tunnel: {setup:?}"
        );
        assert_eq!(fake.preconnects.load(Ordering::Relaxed), 1);
        assert_eq!(fake.connects.load(Ordering::Relaxed), 0, "no second dial");
        assert_eq!(fake.used_tunnels.load(Ordering::Relaxed), 1);
        assert_eq!(stats.early_dial_used.load(Ordering::Relaxed), 1);
        assert_eq!(stats.lazy_replies.load(Ordering::Relaxed), 1);

        shutdown_tx.send(true).expect("shutdown");
        let _ = server.await;
    }

    #[tokio::test]
    async fn lazy_reply_leaves_bind_and_udp_associate_alone() {
        let echo = spawn_test_echo().await;
        let fake = FakeOutbound::new(echo, Duration::ZERO, FakeMode::Ready);
        let stats = Arc::new(Socks5Stats::default());
        let options = Socks5Options {
            lazy_reply: true,
            ..test_options(stats.clone())
        };
        let (addr, shutdown_tx, server) = start_socks(fake_router(fake.clone()), options).await;

        // BIND is still refused with its own reply, never a lazy success.
        let (_client, head) = socks_request(addr, &[5, 2, 0, 1, 127, 0, 0, 1, 0, 0]).await;
        assert_eq!(head[1], 0x07, "BIND must stay unsupported");

        // UDP ASSOCIATE still answers with its relay address.
        let (_control, head) = socks_request(addr, &[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await;
        assert_eq!(head[1], 0x00, "UDP ASSOCIATE must succeed");
        assert_eq!(
            stats.lazy_replies.load(Ordering::Relaxed),
            0,
            "only CONNECT replies lazily"
        );

        shutdown_tx.send(true).expect("shutdown");
        let _ = server.await;
    }

    #[tokio::test]
    async fn aborted_clients_cancel_every_early_dial() {
        let echo = spawn_test_echo().await;
        let fake = FakeOutbound::new(echo, Duration::ZERO, FakeMode::Pending);
        let stats = Arc::new(Socks5Stats::default());
        let (addr, shutdown_tx, server) =
            start_socks(fake_router(fake.clone()), test_options(stats.clone())).await;

        // Twenty clients that connect and vanish mid-greeting: no dial may
        // outlive its client, and the server must stay responsive afterwards.
        for _ in 0..20 {
            let mut client = TcpStream::connect(addr).await.expect("connect socks");
            client.write_all(&[9]).await.expect("garbage");
            drop(client);
        }
        let cancelled = Arc::clone(&fake.cancelled);
        wait_until("all early dials canceled", move || {
            cancelled.load(Ordering::Relaxed) >= 20
        })
        .await;
        assert_eq!(stats.early_dial_started.load(Ordering::Relaxed), 20);
        assert_eq!(fake.connects.load(Ordering::Relaxed), 0);

        shutdown_tx.send(true).expect("shutdown");
        let _ = server.await;
    }

    // -- UDP ASSOCIATE (T242) ------------------------------------------------

    /// UDP echo backend bound to `bind`, or `None` when the address family is
    /// unavailable on this host.
    async fn spawn_udp_echo(bind: &str) -> Option<SocketAddr> {
        let backend = UdpSocket::bind(bind).await.ok()?;
        let addr = backend.local_addr().expect("addr");
        tokio::spawn(async move {
            let mut buffer = [0u8; 2048];
            while let Ok((length, from)) = backend.recv_from(&mut buffer).await {
                let _ = backend.send_to(&buffer[..length], from).await;
            }
        });
        Some(addr)
    }

    /// Opens a UDP ASSOCIATE through `proxy`: control connection, client UDP
    /// socket and the relay address from the reply.
    async fn open_udp_association(proxy: SocketAddr) -> (TcpStream, UdpSocket, SocketAddr) {
        let mut control = TcpStream::connect(proxy).await.expect("control");
        control.write_all(&[5, 1, 0]).await.expect("greeting");
        let mut method = [0u8; 2];
        control.read_exact(&mut method).await.expect("method");
        assert_eq!(method, [5, 0]);
        control
            .write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
            .await
            .expect("associate");
        let mut head = [0u8; 4];
        control.read_exact(&mut head).await.expect("reply head");
        assert_eq!(head[0], SOCKS_VERSION);
        assert_eq!(head[1], REPLY_SUCCESS, "UDP ASSOCIATE must succeed");
        let relay = match head[3] {
            0x01 => {
                let mut rest = [0u8; 6];
                control.read_exact(&mut rest).await.expect("ipv4 relay");
                SocketAddr::from((
                    [rest[0], rest[1], rest[2], rest[3]],
                    u16::from_be_bytes([rest[4], rest[5]]),
                ))
            }
            0x04 => {
                let mut rest = [0u8; 18];
                control.read_exact(&mut rest).await.expect("ipv6 relay");
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&rest[..16]);
                SocketAddr::from((
                    Ipv6Addr::from(octets),
                    u16::from_be_bytes([rest[16], rest[17]]),
                ))
            }
            other => panic!("unexpected relay address type {other}"),
        };
        let client = UdpSocket::bind((relay.ip(), 0)).await.expect("udp client");
        (control, client, relay)
    }

    /// Sends one SOCKS5 UDP datagram and waits for its reply.
    async fn udp_round_trip(
        client: &UdpSocket,
        relay: SocketAddr,
        target: &Target,
        payload: &[u8],
    ) -> (Target, Vec<u8>) {
        let mut datagram = encode_udp_header(target);
        datagram.extend_from_slice(payload);
        client
            .send_to(&datagram, relay)
            .await
            .expect("send datagram");
        let mut buffer = [0u8; 2048];
        let (length, from) =
            tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buffer))
                .await
                .expect("reply timeout")
                .expect("reply");
        assert_eq!(from, relay);
        let (target, payload) = parse_udp_datagram(&buffer[..length]).expect("parse reply");
        (target, payload.to_vec())
    }

    fn local_target(port: u16, ipv6: bool) -> Target {
        Target {
            address: if ipv6 {
                VlessAddress::Ipv6(Ipv6Addr::LOCALHOST)
            } else {
                VlessAddress::Ipv4(Ipv4Addr::LOCALHOST)
            },
            port,
        }
    }

    /// Reads one VLESS request header, one byte at a time so the payload that
    /// follows it stays in the socket.
    async fn read_vless_request(stream: &mut TcpStream) -> VlessRequestHeader {
        let mut buffer = BytesMut::new();
        let mut byte = [0u8; 1];
        loop {
            let mut candidate = buffer.clone().freeze();
            match VlessRequestHeader::decode(&mut candidate) {
                Ok(header) => return header,
                Err(VlessError::Short) => {
                    stream.read_exact(&mut byte).await.expect("request byte");
                    buffer.extend_from_slice(&byte);
                }
                Err(error) => panic!("invalid VLESS request: {error}"),
            }
        }
    }

    /// Mock VLESS UDP server: accepts one connection, checks the UDP request
    /// header and echoes every length-prefixed datagram.
    async fn spawn_mock_vless_udp() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("vless");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let header = read_vless_request(&mut stream).await;
            assert_eq!(header.command, VlessCommand::Udp);
            let mut response = BytesMut::new();
            VlessResponseHeader {
                version: VLESS_VERSION,
                addons: Vec::new(),
            }
            .encode(&mut response)
            .expect("response header");
            stream.write_all(&response).await.expect("response");
            loop {
                let mut length = [0u8; 2];
                if stream.read_exact(&mut length).await.is_err() {
                    return;
                }
                let mut payload = vec![0u8; usize::from(u16::from_be_bytes(length))];
                if stream.read_exact(&mut payload).await.is_err() {
                    return;
                }
                if stream.write_all(&length).await.is_err()
                    || stream.write_all(&payload).await.is_err()
                {
                    return;
                }
            }
        });
        addr
    }

    /// Router sending everything to a real VLESS outbound bound to `server`.
    fn vless_router(server: SocketAddr) -> Arc<Router> {
        let protector: SharedProtector = Arc::new(svwin_core::outbound::NoopProtector);
        let outbound = VlessOutbound::new_with_endpoint(
            Endpoint {
                host: server.ip().to_string(),
                port: server.port(),
            },
            Uuid::from_u128(0x242),
            None,
            None,
            protector,
        );
        let mut set = OutboundSet::default();
        set.insert("vless", Arc::new(outbound) as Arc<dyn Outbound>)
            .expect("insert");
        Arc::new(Router::from_parts(
            set,
            RoutingTable::new(Vec::new(), "vless", None),
        ))
    }

    #[tokio::test]
    async fn udp_associate_relays_ipv6_datagrams() {
        let Some(backend) = spawn_udp_echo("[::1]:0").await else {
            return; // no IPv6 loopback on this host
        };
        let Ok(listener) = TcpListener::bind("[::1]:0").await else {
            return;
        };
        let (proxy, shutdown_tx, server) =
            start_socks_listener(listener, direct_router(), Socks5Options::default());
        let (_control, client, relay) = open_udp_association(proxy).await;
        assert!(
            relay.is_ipv6(),
            "an IPv6 client gets an IPv6 relay: {relay}"
        );
        let target = local_target(backend.port(), true);
        let (reply_target, payload) = udp_round_trip(&client, relay, &target, b"v6").await;
        assert_eq!(reply_target, target);
        assert_eq!(payload, b"v6");
        shutdown_tx.send(true).expect("shutdown");
        let _ = server.await;
    }

    #[tokio::test]
    async fn udp_associate_relays_through_a_vless_udp_session() {
        let vless = spawn_mock_vless_udp().await;
        let options = Socks5Options {
            // The mock accepts one VLESS connection; the early dial of the
            // control connection would be a discarded second one.
            early_dial: false,
            ..Socks5Options::default()
        };
        let (proxy, shutdown_tx, server) = start_socks(vless_router(vless), options).await;
        let (_control, client, relay) = open_udp_association(proxy).await;
        let target = Target {
            address: VlessAddress::Domain("udp.example".into()),
            port: 5353,
        };
        let (reply_target, payload) = udp_round_trip(&client, relay, &target, b"vless udp").await;
        assert_eq!(reply_target, target);
        assert_eq!(payload, b"vless udp");
        shutdown_tx.send(true).expect("shutdown");
        let _ = server.await;
    }

    #[tokio::test]
    async fn udp_associate_drops_fragmented_datagrams() {
        let backend = spawn_udp_echo("127.0.0.1:0").await.expect("ipv4");
        let stats = Arc::new(Socks5Stats::default());
        let (proxy, shutdown_tx, server) =
            start_socks(direct_router(), test_options(stats.clone())).await;
        let (_control, client, relay) = open_udp_association(proxy).await;
        let target = local_target(backend.port(), false);
        let mut fragmented = encode_udp_header(&target);
        fragmented[2] = 1; // FRAG != 0: RFC 1928 leaves it to the implementation.
        fragmented.extend_from_slice(b"fragment");
        client
            .send_to(&fragmented, relay)
            .await
            .expect("send fragmented");
        let mut buffer = [0u8; 2048];
        let reply =
            tokio::time::timeout(Duration::from_millis(300), client.recv_from(&mut buffer)).await;
        assert!(reply.is_err(), "a fragmented datagram must be dropped");
        assert_eq!(stats.udp_datagrams_dropped.load(Ordering::Relaxed), 1);
        // A standalone datagram to the same place still works.
        let (_, payload) = udp_round_trip(&client, relay, &target, b"whole").await;
        assert_eq!(payload, b"whole");
        shutdown_tx.send(true).expect("shutdown");
        let _ = server.await;
    }

    #[tokio::test]
    async fn udp_associate_ends_with_the_control_connection() {
        let backend = spawn_udp_echo("127.0.0.1:0").await.expect("ipv4");
        let stats = Arc::new(Socks5Stats::default());
        let (proxy, shutdown_tx, server) =
            start_socks(direct_router(), test_options(stats.clone())).await;
        let (control, client, relay) = open_udp_association(proxy).await;
        let target = local_target(backend.port(), false);
        let (_, payload) = udp_round_trip(&client, relay, &target, b"alive").await;
        assert_eq!(payload, b"alive");
        assert_eq!(stats.udp_active_associations.load(Ordering::Relaxed), 1);
        drop(control);
        let stats_ref = Arc::clone(&stats);
        wait_until("association closed", move || {
            stats_ref.udp_active_associations.load(Ordering::Relaxed) == 0
        })
        .await;

        let mut datagram = encode_udp_header(&target);
        datagram.extend_from_slice(b"after");
        client.send_to(&datagram, relay).await.expect("send");
        let mut buffer = [0u8; 2048];
        let reply =
            tokio::time::timeout(Duration::from_millis(300), client.recv_from(&mut buffer)).await;
        assert!(
            reply.is_err(),
            "the relay is gone with the control connection"
        );
        shutdown_tx.send(true).expect("shutdown");
        let _ = server.await;
    }

    #[tokio::test]
    async fn udp_associate_refuses_past_the_association_limit() {
        let options = Socks5Options {
            udp_max_associations: 1,
            ..Socks5Options::default()
        };
        let (proxy, shutdown_tx, server) = start_socks(direct_router(), options).await;
        let (_first, _client, _relay) = open_udp_association(proxy).await;

        let mut second = TcpStream::connect(proxy).await.expect("second");
        second.write_all(&[5, 1, 0]).await.expect("greeting");
        let mut method = [0u8; 2];
        second.read_exact(&mut method).await.expect("method");
        second
            .write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
            .await
            .expect("associate");
        let mut head = [0u8; 4];
        second.read_exact(&mut head).await.expect("reply");
        assert_ne!(
            head[1], REPLY_SUCCESS,
            "the second association must be refused"
        );
        let mut rest = [0u8; 6];
        second.read_exact(&mut rest).await.expect("addr");
        shutdown_tx.send(true).expect("shutdown");
        let _ = server.await;
    }

    #[tokio::test]
    async fn udp_associate_drops_datagrams_past_the_session_limit() {
        let first = spawn_udp_echo("127.0.0.1:0").await.expect("ipv4");
        let second = spawn_udp_echo("127.0.0.1:0").await.expect("ipv4");
        let stats = Arc::new(Socks5Stats::default());
        let options = Socks5Options {
            udp_max_sessions: 1,
            ..test_options(stats.clone())
        };
        let (proxy, shutdown_tx, server) = start_socks(direct_router(), options).await;
        let (_control, client, relay) = open_udp_association(proxy).await;
        let first_target = local_target(first.port(), false);
        let _ = udp_round_trip(&client, relay, &first_target, b"first").await;

        // The table is full with a live session: a second destination is
        // dropped instead of evicting it.
        let second_target = local_target(second.port(), false);
        let mut datagram = encode_udp_header(&second_target);
        datagram.extend_from_slice(b"second");
        client.send_to(&datagram, relay).await.expect("send");
        let stats_ref = Arc::clone(&stats);
        wait_until("datagram dropped", move || {
            stats_ref.udp_datagrams_dropped.load(Ordering::Relaxed) >= 1
        })
        .await;
        let mut buffer = [0u8; 2048];
        let reply =
            tokio::time::timeout(Duration::from_millis(300), client.recv_from(&mut buffer)).await;
        assert!(
            reply.is_err(),
            "no session exists for the second destination"
        );
        shutdown_tx.send(true).expect("shutdown");
        let _ = server.await;
    }

    #[tokio::test]
    async fn udp_associate_counts_unsupported_outbound_sessions() {
        let echo = spawn_test_echo().await;
        let fake = FakeOutbound::new(echo, Duration::ZERO, FakeMode::Unsupported);
        let stats = Arc::new(Socks5Stats::default());
        let (proxy, shutdown_tx, server) =
            start_socks(fake_router(fake), test_options(stats.clone())).await;
        let (_control, client, relay) = open_udp_association(proxy).await;
        let target = local_target(9, false);
        let mut datagram = encode_udp_header(&target);
        datagram.extend_from_slice(b"no carrier");
        client.send_to(&datagram, relay).await.expect("send");
        let stats_ref = Arc::clone(&stats);
        wait_until("failed session counted", move || {
            stats_ref.udp_sessions_failed.load(Ordering::Relaxed) >= 1
        })
        .await;
        shutdown_tx.send(true).expect("shutdown");
        let _ = server.await;
    }

    /// Outbound whose UDP session records every batch size and echoes.
    struct RecordingUdpOutbound {
        batches: Arc<std::sync::Mutex<Vec<usize>>>,
        open_delay: Duration,
    }

    impl Outbound for RecordingUdpOutbound {
        fn connect<'a>(
            &'a self,
            _target: Target,
        ) -> Pin<Box<dyn Future<Output = Result<BoxedStream, OutboundError>> + Send + 'a>> {
            Box::pin(async { unreachable!("recording outbound carries only UDP") })
        }

        fn open_udp<'a>(&'a self, _target: Target) -> svwin_core::outbound::OpenUdpFuture<'a> {
            Box::pin(async move {
                tokio::time::sleep(self.open_delay).await;
                Ok(Box::new(RecordingUdpSession {
                    batches: Arc::clone(&self.batches),
                    echoes: VecDeque::new(),
                    wake: Arc::new(Notify::new()),
                }) as Box<dyn UdpSession>)
            })
        }
    }

    struct RecordingUdpSession {
        batches: Arc<std::sync::Mutex<Vec<usize>>>,
        echoes: VecDeque<Bytes>,
        wake: Arc<Notify>,
    }

    impl RecordingUdpSession {
        fn record(&mut self, payloads: impl IntoIterator<Item = Bytes>) {
            let mut count = 0;
            for payload in payloads {
                self.echoes.push_back(payload);
                count += 1;
            }
            if count > 0 {
                self.batches
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .push(count);
                self.wake.notify_waiters();
            }
        }
    }

    impl UdpSession for RecordingUdpSession {
        fn send<'a>(
            &'a mut self,
            payload: &'a [u8],
        ) -> Pin<Box<dyn Future<Output = Result<(), OutboundError>> + Send + 'a>> {
            Box::pin(async move {
                self.record([Bytes::copy_from_slice(payload)]);
                Ok(())
            })
        }

        fn send_batch<'a>(
            &'a mut self,
            payloads: &'a [Bytes],
        ) -> Pin<Box<dyn Future<Output = Result<(), OutboundError>> + Send + 'a>> {
            Box::pin(async move {
                self.record(payloads.iter().cloned());
                Ok(())
            })
        }

        fn recv(
            &mut self,
        ) -> Pin<Box<dyn Future<Output = Result<Bytes, OutboundError>> + Send + '_>> {
            Box::pin(async move {
                loop {
                    if let Some(payload) = self.echoes.pop_front() {
                        return Ok(payload);
                    }
                    self.wake.notified().await;
                }
            })
        }
    }

    #[tokio::test]
    async fn udp_associate_batches_a_burst_into_one_send() {
        let batches = Arc::new(std::sync::Mutex::new(Vec::new()));
        let outbound = Arc::new(RecordingUdpOutbound {
            batches: Arc::clone(&batches),
            // Slow open: the whole burst is queued before the pump starts.
            open_delay: Duration::from_millis(200),
        });
        let mut set = OutboundSet::default();
        set.insert("record", outbound as Arc<dyn Outbound>)
            .expect("insert");
        let router = Arc::new(Router::from_parts(
            set,
            RoutingTable::new(Vec::new(), "record", None),
        ));
        let (proxy, shutdown_tx, server) = start_socks(router, Socks5Options::default()).await;
        let (_control, client, relay) = open_udp_association(proxy).await;
        let target = local_target(9, false);
        for _ in 0..32 {
            let mut datagram = encode_udp_header(&target);
            datagram.extend_from_slice(b"burst");
            client.send_to(&datagram, relay).await.expect("send");
        }
        let batches_ref = Arc::clone(&batches);
        wait_until("the burst is batched", move || {
            batches_ref
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .iter()
                .sum::<usize>()
                >= 32
        })
        .await;
        let recorded = batches
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone();
        assert_eq!(
            recorded.first(),
            Some(&32),
            "one burst must be one send_batch: {recorded:?}"
        );
        shutdown_tx.send(true).expect("shutdown");
        let _ = server.await;
    }

    /// Session whose send blocks until released while a reply is ready.
    struct SplitUdpSession {
        send_started: Arc<Notify>,
        release: Arc<Notify>,
        sent: bool,
    }

    impl UdpSession for SplitUdpSession {
        fn send<'a>(
            &'a mut self,
            _payload: &'a [u8],
        ) -> Pin<Box<dyn Future<Output = Result<(), OutboundError>> + Send + 'a>> {
            Box::pin(async move {
                self.send_started.notify_one();
                self.release.notified().await;
                Ok(())
            })
        }

        fn recv(
            &mut self,
        ) -> Pin<Box<dyn Future<Output = Result<Bytes, OutboundError>> + Send + '_>> {
            Box::pin(async move {
                if !self.sent {
                    self.sent = true;
                    return Ok(Bytes::from_static(b"while-send-blocked"));
                }
                std::future::pending().await
            })
        }

        fn take_halves(&mut self) -> Option<(Box<dyn UdpSend>, Box<dyn UdpRecv>)> {
            Some((
                Box::new(BlockedSend {
                    started: Arc::clone(&self.send_started),
                    release: Arc::clone(&self.release),
                }),
                Box::new(OneReply { sent: false }),
            ))
        }
    }

    struct BlockedSend {
        started: Arc<Notify>,
        release: Arc<Notify>,
    }

    impl UdpSend for BlockedSend {
        fn send_batch<'a>(
            &'a mut self,
            _payloads: &'a [Bytes],
        ) -> Pin<Box<dyn Future<Output = Result<(), OutboundError>> + Send + 'a>> {
            Box::pin(async move {
                self.started.notify_one();
                self.release.notified().await;
                Ok(())
            })
        }
    }

    struct OneReply {
        sent: bool,
    }

    impl UdpRecv for OneReply {
        fn recv(
            &mut self,
        ) -> Pin<Box<dyn Future<Output = Result<Bytes, OutboundError>> + Send + '_>> {
            Box::pin(async move {
                if !self.sent {
                    self.sent = true;
                    return Ok(Bytes::from_static(b"while-send-blocked"));
                }
                std::future::pending().await
            })
        }
    }

    struct SplitUdpOutbound {
        send_started: Arc<Notify>,
        release: Arc<Notify>,
    }

    impl Outbound for SplitUdpOutbound {
        fn connect<'a>(
            &'a self,
            _target: Target,
        ) -> Pin<Box<dyn Future<Output = Result<BoxedStream, OutboundError>> + Send + 'a>> {
            Box::pin(async { unreachable!("split outbound carries only UDP") })
        }

        fn open_udp<'a>(&'a self, _target: Target) -> svwin_core::outbound::OpenUdpFuture<'a> {
            let send_started = Arc::clone(&self.send_started);
            let release = Arc::clone(&self.release);
            Box::pin(async move {
                Ok(Box::new(SplitUdpSession {
                    send_started,
                    release,
                    sent: false,
                }) as Box<dyn UdpSession>)
            })
        }
    }

    /// T290: a send blocked on a full tunnel socket must not hold replies.
    #[tokio::test]
    async fn udp_reply_is_delivered_while_a_send_blocks() {
        let send_started = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let outbound = Arc::new(SplitUdpOutbound {
            send_started: Arc::clone(&send_started),
            release: Arc::clone(&release),
        });
        let mut set = OutboundSet::default();
        set.insert("split", outbound as Arc<dyn Outbound>)
            .expect("insert");
        let router = Arc::new(Router::from_parts(
            set,
            RoutingTable::new(Vec::new(), "split", None),
        ));
        // A short idle deadline: without the split the blocked send would time
        // the session out before the reply is ever read.
        let options = Socks5Options {
            udp_idle: Duration::from_millis(500),
            ..Socks5Options::default()
        };
        let (proxy, shutdown_tx, server) = start_socks(router, options).await;
        let (_control, client, relay) = open_udp_association(proxy).await;
        let target = local_target(9, false);
        let mut datagram = encode_udp_header(&target);
        datagram.extend_from_slice(b"ping");
        client.send_to(&datagram, relay).await.expect("send");
        tokio::time::timeout(Duration::from_secs(2), send_started.notified())
            .await
            .expect("the send is in flight");
        let mut buffer = [0u8; 256];
        let (length, _) =
            tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buffer))
                .await
                .expect("reply while the send is blocked")
                .expect("recv");
        let (_, payload) = parse_udp_datagram(&buffer[..length]).expect("parse reply");
        assert_eq!(payload, b"while-send-blocked");
        release.notify_one();
        shutdown_tx.send(true).expect("shutdown");
        let _ = server.await;
    }

    /// T324: split session driven by the test. The send half records
    /// datagrams; the receive half only returns replies fed by the test.
    struct PacedSplitOutbound {
        opened: Arc<AtomicUsize>,
        sent: Arc<std::sync::Mutex<usize>>,
        replies: std::sync::Mutex<Option<mpsc::UnboundedReceiver<Bytes>>>,
    }

    impl Outbound for PacedSplitOutbound {
        fn connect<'a>(
            &'a self,
            _target: Target,
        ) -> Pin<Box<dyn Future<Output = Result<BoxedStream, OutboundError>> + Send + 'a>> {
            Box::pin(async { unreachable!("paced outbound carries only UDP") })
        }

        fn open_udp<'a>(&'a self, _target: Target) -> svwin_core::outbound::OpenUdpFuture<'a> {
            self.opened.fetch_add(1, Ordering::Relaxed);
            let replies = self
                .replies
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take();
            let sent = Arc::clone(&self.sent);
            Box::pin(async move {
                Ok(Box::new(PacedSplitSession { replies, sent }) as Box<dyn UdpSession>)
            })
        }
    }

    struct PacedSplitSession {
        replies: Option<mpsc::UnboundedReceiver<Bytes>>,
        sent: Arc<std::sync::Mutex<usize>>,
    }

    impl UdpSession for PacedSplitSession {
        fn send<'a>(
            &'a mut self,
            _payload: &'a [u8],
        ) -> Pin<Box<dyn Future<Output = Result<(), OutboundError>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }

        fn recv(
            &mut self,
        ) -> Pin<Box<dyn Future<Output = Result<Bytes, OutboundError>> + Send + '_>> {
            Box::pin(std::future::pending())
        }

        fn take_halves(&mut self) -> Option<(Box<dyn UdpSend>, Box<dyn UdpRecv>)> {
            let replies = self.replies.take()?;
            Some((
                Box::new(PacedUdpSend {
                    sent: Arc::clone(&self.sent),
                }),
                Box::new(PacedUdpRecv { replies }),
            ))
        }
    }

    struct PacedUdpSend {
        sent: Arc<std::sync::Mutex<usize>>,
    }

    impl UdpSend for PacedUdpSend {
        fn send_batch<'a>(
            &'a mut self,
            payloads: &'a [Bytes],
        ) -> Pin<Box<dyn Future<Output = Result<(), OutboundError>> + Send + 'a>> {
            Box::pin(async move {
                *self
                    .sent
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) += payloads.len();
                Ok(())
            })
        }
    }

    struct PacedUdpRecv {
        replies: mpsc::UnboundedReceiver<Bytes>,
    }

    impl UdpRecv for PacedUdpRecv {
        fn recv(
            &mut self,
        ) -> Pin<Box<dyn Future<Output = Result<Bytes, OutboundError>> + Send + '_>> {
            Box::pin(async move { self.replies.recv().await.ok_or(OutboundError::Blocked) })
        }
    }

    fn paced_router(
        opened: Arc<AtomicUsize>,
        sent: Arc<std::sync::Mutex<usize>>,
        replies: mpsc::UnboundedReceiver<Bytes>,
    ) -> Arc<Router> {
        let mut set = OutboundSet::default();
        set.insert(
            "paced",
            Arc::new(PacedSplitOutbound {
                opened,
                sent,
                replies: std::sync::Mutex::new(Some(replies)),
            }) as Arc<dyn Outbound>,
        )
        .expect("insert");
        Arc::new(Router::from_parts(
            set,
            RoutingTable::new(Vec::new(), "paced", None),
        ))
    }

    /// T324 (U2): a session with downlink traffic only must survive past
    /// `udp_idle`; the idle uplink half used to stop it after one window.
    #[tokio::test]
    async fn split_udp_downlink_only_survives_the_idle_window() {
        let opened = Arc::new(AtomicUsize::new(0));
        let sent = Arc::new(std::sync::Mutex::new(0));
        let (reply_tx, reply_rx) = mpsc::unbounded_channel();
        let router = paced_router(Arc::clone(&opened), Arc::clone(&sent), reply_rx);
        let options = Socks5Options {
            udp_idle: Duration::from_secs(1),
            ..Socks5Options::default()
        };
        let (proxy, shutdown_tx, server) = start_socks(router, options).await;
        let (_control, client, relay) = open_udp_association(proxy).await;
        let target = local_target(9, false);
        let mut datagram = encode_udp_header(&target);
        datagram.extend_from_slice(b"open");
        client
            .send_to(&datagram, relay)
            .await
            .expect("open session");
        wait_until("the session is open", || {
            opened.load(Ordering::Relaxed) == 1
        })
        .await;

        let started = tokio::time::Instant::now();
        let mut received = 0;
        while started.elapsed() < Duration::from_millis(2200) {
            tokio::time::sleep(Duration::from_millis(100)).await;
            reply_tx
                .send(Bytes::from_static(b"reply"))
                .expect("the reply half must still be alive");
            let mut buffer = [0u8; 256];
            let (length, _) =
                tokio::time::timeout(Duration::from_secs(1), client.recv_from(&mut buffer))
                    .await
                    .expect("downlink-only session must survive the idle window")
                    .expect("recv reply");
            let (_, payload) = parse_udp_datagram(&buffer[..length]).expect("parse reply");
            assert_eq!(payload, b"reply");
            received += 1;
        }
        assert!(received >= 15, "only {received} replies got through");
        assert_eq!(
            opened.load(Ordering::Relaxed),
            1,
            "the session must not be reopened"
        );
        eprintln!(
            "T324 U2 downlink-only: {received} replies over 2.2 s, {} session(s)",
            opened.load(Ordering::Relaxed)
        );

        // Both directions quiet: the one shared deadline closes it.
        let mut buffer = [0u8; 64];
        let quiet =
            tokio::time::timeout(Duration::from_secs(3), client.recv_from(&mut buffer)).await;
        assert!(quiet.is_err(), "an idle session must close");
        drop(reply_tx);
        shutdown_tx.send(true).expect("shutdown");
        let _ = server.await;
    }

    /// T324 (U2): a session with uplink traffic only must survive past
    /// `udp_idle`; the idle reply half used to stop it after one window.
    #[tokio::test]
    async fn split_udp_uplink_only_survives_the_idle_window() {
        let opened = Arc::new(AtomicUsize::new(0));
        let sent = Arc::new(std::sync::Mutex::new(0));
        let (_reply_tx, reply_rx) = mpsc::unbounded_channel();
        let router = paced_router(Arc::clone(&opened), Arc::clone(&sent), reply_rx);
        let options = Socks5Options {
            udp_idle: Duration::from_secs(1),
            ..Socks5Options::default()
        };
        let (proxy, shutdown_tx, server) = start_socks(router, options).await;
        let (_control, client, relay) = open_udp_association(proxy).await;
        let target = local_target(9, false);

        let started = tokio::time::Instant::now();
        while started.elapsed() < Duration::from_millis(2200) {
            let mut datagram = encode_udp_header(&target);
            datagram.extend_from_slice(b"up");
            client.send_to(&datagram, relay).await.expect("send");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let recorded = *sent
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert!(recorded >= 15, "only {recorded} datagrams were sent");
        assert_eq!(
            opened.load(Ordering::Relaxed),
            1,
            "the idle reply half must not reopen the session every window"
        );
        eprintln!(
            "T324 U2 uplink-only: {recorded} datagrams over 2.2 s, {} session(s)",
            opened.load(Ordering::Relaxed)
        );
        shutdown_tx.send(true).expect("shutdown");
        let _ = server.await;
    }

    #[tokio::test]
    async fn udp_associate_holds_a_burst_past_the_old_queue() {
        // A burst bigger than the old 64-datagram queue: with 64, a third of
        // these would be dropped while the session opens (T280 measured
        // 37 % loss on a 100-datagram burst against a real server).
        let batches = Arc::new(std::sync::Mutex::new(Vec::new()));
        let outbound = Arc::new(RecordingUdpOutbound {
            batches: Arc::clone(&batches),
            // Slow open: the whole burst is queued before the pump starts.
            open_delay: Duration::from_millis(200),
        });
        let mut set = OutboundSet::default();
        set.insert("record", outbound as Arc<dyn Outbound>)
            .expect("insert");
        let router = Arc::new(Router::from_parts(
            set,
            RoutingTable::new(Vec::new(), "record", None),
        ));
        let (proxy, shutdown_tx, server) = start_socks(router, Socks5Options::default()).await;
        let (_control, client, relay) = open_udp_association(proxy).await;
        let target = local_target(9, false);
        for _ in 0..128 {
            let mut datagram = encode_udp_header(&target);
            datagram.extend_from_slice(b"burst");
            client.send_to(&datagram, relay).await.expect("send");
        }
        let batches_ref = Arc::clone(&batches);
        wait_until("the whole burst is delivered", move || {
            batches_ref
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .iter()
                .sum::<usize>()
                >= 128
        })
        .await;
        shutdown_tx.send(true).expect("shutdown");
        let _ = server.await;
    }

    /// What the first dial does; later dials always reach the echo backend.
    #[derive(Clone, Copy)]
    enum FirstTunnel {
        /// The 0-RTT ticket is rejected before any request byte is sent.
        RejectBeforeWrite,
        /// One request is written to the echo, then the first read reports
        /// the rejection a lost first response record would.
        RejectAfterWrite,
    }

    /// First dial: a replayed 0-RTT ticket rejected by the server; later
    /// dials behave like a healthy tunnel to the echo backend.
    struct RejectOnceOutbound {
        echo: SocketAddr,
        attempts: Arc<AtomicUsize>,
        first: FirstTunnel,
    }

    impl RejectOnceOutbound {
        fn new(echo: SocketAddr, first: FirstTunnel) -> Arc<Self> {
            Arc::new(Self {
                echo,
                attempts: Arc::new(AtomicUsize::new(0)),
                first,
            })
        }
    }

    impl Outbound for RejectOnceOutbound {
        fn connect<'a>(
            &'a self,
            _target: Target,
        ) -> Pin<Box<dyn Future<Output = Result<BoxedStream, OutboundError>> + Send + 'a>> {
            Box::pin(async move {
                if self.attempts.fetch_add(1, Ordering::Relaxed) == 0 {
                    return match self.first {
                        FirstTunnel::RejectBeforeWrite => {
                            Ok(Box::new(RejectedZeroRtt) as BoxedStream)
                        }
                        FirstTunnel::RejectAfterWrite => {
                            let stream = TcpStream::connect(self.echo).await?;
                            Ok(Box::new(RejectAfterWrite::new(stream)) as BoxedStream)
                        }
                    };
                }
                let stream = TcpStream::connect(self.echo).await?;
                Ok(Box::new(stream) as BoxedStream)
            })
        }
    }

    /// First read fails exactly like a server that rejected the 0-RTT ticket
    /// (it answered noise instead of a record); writes are discarded.
    struct RejectedZeroRtt;

    impl AsyncRead for RejectedZeroRtt {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            _buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                svwin_core::outbound::vless::encryption::ZeroRttRejected,
            )))
        }
    }

    impl AsyncWrite for RejectedZeroRtt {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::task::Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(
            self: Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    /// Forwards writes to the echo, then reports the 0-RTT rejection on the
    /// first read: what a client sees when the request reached the server but
    /// the first response record did not authenticate.
    struct RejectAfterWrite {
        inner: TcpStream,
        wrote: bool,
        read_waker: Option<std::task::Waker>,
    }

    impl RejectAfterWrite {
        fn new(inner: TcpStream) -> Self {
            Self {
                inner,
                wrote: false,
                read_waker: None,
            }
        }
    }

    impl AsyncRead for RejectAfterWrite {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            _buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            let this = self.get_mut();
            if this.wrote {
                return std::task::Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    svwin_core::outbound::vless::encryption::ZeroRttRejected,
                )));
            }
            this.read_waker = Some(cx.waker().clone());
            std::task::Poll::Pending
        }
    }

    impl AsyncWrite for RejectAfterWrite {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            let this = self.get_mut();
            let polled = Pin::new(&mut this.inner).poll_write(cx, buf);
            if let std::task::Poll::Ready(Ok(written)) = polled
                && written > 0
            {
                this.wrote = true;
                if let Some(waker) = this.read_waker.take() {
                    waker.wake();
                }
            }
            polled
        }

        fn poll_flush(
            self: Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_flush(cx)
        }

        fn poll_shutdown(
            self: Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
        }
    }

    /// Echo backend that also keeps every byte it received across
    /// connections: a replayed request doubles the record.
    async fn spawn_counting_echo() -> (SocketAddr, Arc<std::sync::Mutex<Vec<u8>>>) {
        let echo = TcpListener::bind("127.0.0.1:0").await.expect("echo");
        let addr = echo.local_addr().expect("addr");
        let received = Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink = Arc::clone(&received);
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = echo.accept().await else {
                    return;
                };
                let sink = Arc::clone(&sink);
                tokio::spawn(async move {
                    let mut buffer = [0u8; 64];
                    loop {
                        match socket.read(&mut buffer).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => {
                                sink.lock()
                                    .unwrap_or_else(|error| error.into_inner())
                                    .extend_from_slice(&buffer[..n]);
                                if socket.write_all(&buffer[..n]).await.is_err() {
                                    return;
                                }
                            }
                        }
                    }
                });
            }
        });
        (addr, received)
    }

    fn received_bytes(received: &std::sync::Mutex<Vec<u8>>) -> Vec<u8> {
        received
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
    }

    /// One fake as the default (and only) route.
    fn one_route(outbound: Arc<RejectOnceOutbound>) -> Arc<Router> {
        let mut set = OutboundSet::default();
        set.insert("fake", outbound as Arc<dyn Outbound>)
            .expect("insert");
        Arc::new(Router::from_parts(
            set,
            RoutingTable::new(Vec::new(), "fake", None),
        ))
    }

    /// Handshake and CONNECT to `port`; the client is returned once the
    /// success reply landed.
    async fn connect_client(proxy: SocketAddr, port: u16) -> TcpStream {
        let mut client = TcpStream::connect(proxy).await.expect("connect socks");
        client.write_all(&[5, 1, 0]).await.expect("greeting");
        let mut method = [0u8; 2];
        client.read_exact(&mut method).await.expect("method");
        client
            .write_all(&connect_ipv4_request(port))
            .await
            .expect("request");
        let mut head = [0u8; 10];
        client.read_exact(&mut head).await.expect("reply");
        assert_eq!(head[1], 0, "CONNECT must succeed");
        client
    }

    #[test]
    fn replay_follows_request_semantics() {
        let rejected = || {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                svwin_core::outbound::vless::encryption::ZeroRttRejected,
            )
        };
        let mut replay = ReplayBuffer::new(RequestSemantics::NonIdempotent);
        assert!(
            replay.retryable(&rejected(), false),
            "nothing sent: the request cannot have run"
        );
        replay.record(b"POST /", false);
        assert!(
            !replay.retryable(&rejected(), false),
            "sent and non-idempotent: no replay"
        );
        assert!(
            !replay.retryable(&std::io::Error::other("boom"), false),
            "only a 0-RTT rejection opens the retry"
        );

        let mut idempotent = ReplayBuffer::new(RequestSemantics::Idempotent);
        idempotent.record(b"GET /", false);
        assert!(
            idempotent.retryable(&rejected(), false),
            "sent but explicitly idempotent: replay"
        );
        assert!(
            !idempotent.retryable(&rejected(), true),
            "an answered request is never replayed"
        );
        idempotent.stop();
        assert!(
            !idempotent.retryable(&rejected(), false),
            "a stopped record cannot be replayed"
        );
    }

    #[tokio::test]
    async fn rejected_zero_rtt_before_the_request_retries() {
        let (echo, received) = spawn_counting_echo().await;
        let outbound = RejectOnceOutbound::new(echo, FirstTunnel::RejectBeforeWrite);
        let (addr, shutdown_tx, server) = start_socks(
            one_route(Arc::clone(&outbound)),
            test_options(Arc::new(Socks5Stats::default())),
        )
        .await;
        let mut client = connect_client(addr, echo.port()).await;

        // Nothing was sent, so the failure cannot have executed anything:
        // the tunnel is redialed before the client writes.
        wait_until("the request is retried", || {
            outbound.attempts.load(Ordering::Relaxed) == 2
        })
        .await;
        client.write_all(b"GET /").await.expect("write");
        let mut echoed = [0u8; 5];
        tokio::time::timeout(Duration::from_secs(5), client.read_exact(&mut echoed))
            .await
            .expect("a retried tunnel must answer")
            .expect("read echo");
        assert_eq!(&echoed, b"GET /");
        wait_until("the echo receives the request once", || {
            received_bytes(&received).len() == 5
        })
        .await;
        assert_eq!(received_bytes(&received), b"GET /");
        assert_eq!(outbound.attempts.load(Ordering::Relaxed), 2);

        shutdown_tx.send(true).expect("shutdown");
        let _ = server.await;
    }

    #[tokio::test]
    async fn sent_post_is_not_replayed_after_a_zero_rtt_rejection() {
        let (echo, received) = spawn_counting_echo().await;
        let outbound = RejectOnceOutbound::new(echo, FirstTunnel::RejectAfterWrite);
        let (addr, shutdown_tx, server) = start_socks(
            one_route(Arc::clone(&outbound)),
            test_options(Arc::new(Socks5Stats::default())),
        )
        .await;
        let mut client = connect_client(addr, echo.port()).await;

        let post = b"POST /upload HTTP/1.1\r\n\r\nbody";
        client.write_all(post).await.expect("post");
        // The tunnel fails after the POST was written: the client gets a
        // closed stream, never a replayed POST.
        let mut buffer = [0u8; 16];
        match tokio::time::timeout(Duration::from_secs(5), client.read(&mut buffer)).await {
            Ok(Ok(0)) | Ok(Err(_)) => {}
            Ok(Ok(read)) => panic!("unexpected reply of {read} bytes after the failed tunnel"),
            Err(_) => panic!("the client must not hang after the failed tunnel"),
        }
        assert_eq!(
            outbound.attempts.load(Ordering::Relaxed),
            1,
            "a sent POST must not be replayed"
        );
        wait_until("the echo receives the POST once", || {
            received_bytes(&received).len() == post.len()
        })
        .await;
        assert_eq!(received_bytes(&received), post);

        shutdown_tx.send(true).expect("shutdown");
        let _ = server.await;
    }

    #[tokio::test]
    async fn idempotent_semantics_replays_a_sent_request() {
        let (echo, received) = spawn_counting_echo().await;
        let outbound = RejectOnceOutbound::new(echo, FirstTunnel::RejectAfterWrite);
        let options = Socks5Options {
            request_semantics: RequestSemantics::Idempotent,
            ..test_options(Arc::new(Socks5Stats::default()))
        };
        let (addr, shutdown_tx, server) =
            start_socks(one_route(Arc::clone(&outbound)), options).await;
        let mut client = connect_client(addr, echo.port()).await;

        // POST, but the listener was declared idempotent: the replay is
        // allowed and the fresh tunnel answers it.
        let post = b"POST /idempotent HTTP/1.1\r\n\r\nbody";
        client.write_all(post).await.expect("post");
        let mut echoed = vec![0u8; post.len()];
        tokio::time::timeout(Duration::from_secs(5), client.read_exact(&mut echoed))
            .await
            .expect("the replayed request must be answered")
            .expect("read echo");
        assert_eq!(echoed, post);
        assert_eq!(outbound.attempts.load(Ordering::Relaxed), 2);
        wait_until("the echo receives both deliveries", || {
            received_bytes(&received).len() == 2 * post.len()
        })
        .await;
        let mut both = post.to_vec();
        both.extend_from_slice(post);
        assert_eq!(received_bytes(&received), both);

        shutdown_tx.send(true).expect("shutdown");
        let _ = server.await;
    }

    #[tokio::test]
    async fn lazy_reply_keeps_the_zero_rtt_replay() {
        let (echo, received) = spawn_counting_echo().await;
        let outbound = RejectOnceOutbound::new(echo, FirstTunnel::RejectAfterWrite);
        let options = Socks5Options {
            request_semantics: RequestSemantics::Idempotent,
            lazy_reply: true,
            ..test_options(Arc::new(Socks5Stats::default()))
        };
        let (addr, shutdown_tx, server) =
            start_socks(one_route(Arc::clone(&outbound)), options).await;
        let mut client = connect_client(addr, echo.port()).await;

        // The reply is already on the wire when the first tunnel rejects the
        // request; the replay still recovers it on a fresh tunnel.
        let post = b"POST /lazy-idempotent HTTP/1.1\r\n\r\nbody";
        client.write_all(post).await.expect("post");
        let mut echoed = vec![0u8; post.len()];
        tokio::time::timeout(Duration::from_secs(5), client.read_exact(&mut echoed))
            .await
            .expect("the replayed request must be answered")
            .expect("read echo");
        assert_eq!(echoed, post);
        assert_eq!(outbound.attempts.load(Ordering::Relaxed), 2);
        wait_until("the echo receives both deliveries", || {
            received_bytes(&received).len() == 2 * post.len()
        })
        .await;

        shutdown_tx.send(true).expect("shutdown");
        let _ = server.await;
    }

    /// A payload pipelined behind the CONNECT request is the head of the
    /// tunnel stream. A 0-RTT replay must resend it with the rest of the
    /// request: it was written to the first tunnel and the client will never
    /// send it again.
    #[tokio::test]
    async fn a_pipelined_prefix_survives_the_zero_rtt_replay() {
        let (echo, received) = spawn_counting_echo().await;
        let outbound = RejectOnceOutbound::new(echo, FirstTunnel::RejectBeforeWrite);
        let options = Socks5Options {
            request_semantics: RequestSemantics::Idempotent,
            early_dial: false,
            ..test_options(Arc::new(Socks5Stats::default()))
        };
        let (addr, shutdown_tx, server) =
            start_socks(one_route(Arc::clone(&outbound)), options).await;

        let payload = b"GET /pipelined HTTP/1.0\r\n\r\n";
        let mut client = TcpStream::connect(addr).await.expect("connect socks");
        let mut blob = vec![5, 1, 0];
        blob.extend_from_slice(&connect_ipv4_request(echo.port()));
        blob.extend_from_slice(payload);
        client.write_all(&blob).await.expect("pipeline");

        let mut method = [0u8; 2];
        client.read_exact(&mut method).await.expect("method");
        assert_eq!(method, [5, 0]);
        let mut head = [0u8; 10];
        client.read_exact(&mut head).await.expect("reply");
        assert_eq!(head[1], 0, "CONNECT must succeed");

        // The echo answers the replayed request: the client sees it back.
        let mut echoed = vec![0u8; payload.len()];
        tokio::time::timeout(Duration::from_secs(5), client.read_exact(&mut echoed))
            .await
            .expect("the pipelined prefix must survive the replay")
            .expect("read echo");
        assert_eq!(echoed, payload);
        assert_eq!(outbound.attempts.load(Ordering::Relaxed), 2);
        wait_until("the echo receives the request once", || {
            received_bytes(&received) == payload
        })
        .await;

        shutdown_tx.send(true).expect("shutdown");
        let _ = server.await;
    }

    /// BitTorrent BEP 3 handshake: protocol name, reserved bytes, info hash.
    const BT_HANDSHAKE: &[u8] =
        b"\x13BitTorrent protocol\x00\x00\x00\x00\x00\x00\x00\x00\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x11\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22\x22";

    fn connect_domain_request(name: &str, port: u16) -> Vec<u8> {
        let mut request = vec![5, 1, 0, 3, name.len() as u8];
        request.extend_from_slice(name.as_bytes());
        request.extend_from_slice(&port.to_be_bytes());
        request
    }

    /// One CONNECT with an optional payload; returns the reply code and the
    /// payload echoed by the outbound (empty for a non-success reply).
    async fn socks_payload_probe(
        proxy: SocketAddr,
        request: &[u8],
        payload: &[u8],
    ) -> (u8, Vec<u8>) {
        let mut client = TcpStream::connect(proxy).await.expect("connect socks");
        client.write_all(&[5, 1, 0]).await.expect("greeting");
        let mut method = [0u8; 2];
        client.read_exact(&mut method).await.expect("method");
        client.write_all(request).await.expect("request");
        if !payload.is_empty() {
            client.write_all(payload).await.expect("payload");
        }
        let mut head = [0u8; 10];
        client.read_exact(&mut head).await.expect("reply");
        if head[1] != 0 {
            return (head[1], Vec::new());
        }
        let mut echoed = vec![0u8; payload.len()];
        if !payload.is_empty() {
            tokio::time::timeout(Duration::from_secs(5), client.read_exact(&mut echoed))
                .await
                .expect("the replayed prefix must be answered")
                .expect("read echo");
        }
        (head[1], echoed)
    }

    /// Protocol-only rule: the handshake is sniffed before routing, and a
    /// flow without a protocol is not caught by the rule.
    #[tokio::test]
    async fn protocol_rule_blocks_a_bittorrent_handshake() {
        let echo = spawn_test_echo().await;
        let fake = FakeOutbound::new(echo, Duration::ZERO, FakeMode::Ready);
        let mut set = OutboundSet::default();
        set.insert("fake", fake.clone() as Arc<dyn Outbound>)
            .expect("insert fake");
        set.insert(
            "block",
            Arc::new(svwin_core::outbound::BuiltOutbound::Block),
        )
        .expect("insert block");
        let rule = Rule {
            domain: Vec::new(),
            ip: Vec::new(),
            geo_domain: Vec::new(),
            geo_ip: Vec::new(),
            protocol: vec!["bittorrent".to_string()],
            port: None,
            network: None,
            app_uid: None,
            outbound_tag: "block".to_string(),
        };
        let router = Arc::new(Router::from_parts(
            set,
            RoutingTable::new(vec![rule], "fake", None),
        ));
        let (addr, shutdown_tx, server) =
            start_socks(router, test_options(Arc::new(Socks5Stats::default()))).await;

        // A plain TCP flow to the same target is not a BitTorrent handshake:
        // the protocol rule must not become a catch-all.
        let (code, _) =
            socks_payload_probe(addr, &connect_ipv4_request(echo.port()), b"plain request").await;
        assert_eq!(code, 0, "the rule must not match an unsniffed protocol");

        let (code, echoed) =
            socks_payload_probe(addr, &connect_ipv4_request(echo.port()), BT_HANDSHAKE).await;
        assert_eq!(code, 0x02, "BitTorrent is blocked by the protocol rule");
        assert!(echoed.is_empty());

        shutdown_tx.send(true).expect("shutdown");
        let _ = server.await;
    }

    /// The bytes read while sniffing are replayed to the outbound unchanged.
    #[tokio::test]
    async fn protocol_sniffing_replays_the_prefix() {
        let echo = spawn_test_echo().await;
        let fake = FakeOutbound::new(echo, Duration::ZERO, FakeMode::Ready);
        let mut set = OutboundSet::default();
        set.insert("fake", fake.clone() as Arc<dyn Outbound>)
            .expect("insert fake");
        let rule = Rule {
            domain: Vec::new(),
            ip: Vec::new(),
            geo_domain: Vec::new(),
            geo_ip: Vec::new(),
            protocol: vec!["bittorrent".to_string()],
            port: None,
            network: None,
            app_uid: None,
            outbound_tag: "fake".to_string(),
        };
        let router = Arc::new(Router::from_parts(
            set,
            RoutingTable::new(vec![rule], "fake", None),
        ));
        let (addr, shutdown_tx, server) =
            start_socks(router, test_options(Arc::new(Socks5Stats::default()))).await;

        let (code, echoed) =
            socks_payload_probe(addr, &connect_ipv4_request(echo.port()), BT_HANDSHAKE).await;
        assert_eq!(code, 0);
        assert_eq!(echoed, BT_HANDSHAKE);

        shutdown_tx.send(true).expect("shutdown");
        let _ = server.await;
    }

    /// A minimal UDP DNS server answering every A question with `answer`.
    async fn spawn_test_dns(answer: Ipv4Addr) -> (SocketAddr, Arc<AtomicU64>) {
        let socket = UdpSocket::bind("127.0.0.1:0").await.expect("dns");
        let addr = socket.local_addr().expect("addr");
        let queries = Arc::new(AtomicU64::new(0));
        let count = Arc::clone(&queries);
        tokio::spawn(async move {
            let mut buffer = [0u8; 1500];
            loop {
                let Ok((length, peer)) = socket.recv_from(&mut buffer).await else {
                    return;
                };
                count.fetch_add(1, Ordering::Relaxed);
                // End of the question: qname labels, qtype, qclass.
                let mut offset = 12;
                while offset < length && buffer[offset] != 0 {
                    offset += 1 + buffer[offset] as usize;
                }
                offset += 1 + 4;
                if offset > length {
                    continue;
                }
                let qtype = u16::from_be_bytes([buffer[offset - 4], buffer[offset - 3]]);
                let mut reply = Vec::new();
                reply.extend_from_slice(&buffer[..2]);
                reply.extend_from_slice(&[0x81, 0x80]);
                reply.extend_from_slice(&[0, 1]);
                if qtype == 1 {
                    reply.extend_from_slice(&[0, 1, 0, 0, 0, 0]);
                } else {
                    reply.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
                }
                reply.extend_from_slice(&buffer[12..offset]);
                if qtype == 1 {
                    reply.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
                    reply.extend_from_slice(&answer.octets());
                }
                let _ = socket.send_to(&reply, peer).await;
            }
        });
        (addr, queries)
    }

    /// The subscription resolver drives the IPIfNonMatch second pass: an IP
    /// rule that cannot match the domain matches the resolved address.
    #[tokio::test]
    async fn ip_if_non_match_resolves_through_the_subscription_resolver() {
        let echo = spawn_test_echo().await;
        let fake = FakeOutbound::new(echo, Duration::ZERO, FakeMode::Ready);
        let (dns_addr, queries) = spawn_test_dns(Ipv4Addr::new(10, 9, 9, 9)).await;
        let resolver = Arc::new(svwin_transport::dns::DnsResolver::new(
            svwin_transport::dns::DnsConfig {
                upstreams: vec![svwin_transport::dns::Upstream::plain(dns_addr)],
                query_strategy: svwin_transport::dns::QueryStrategy::UseIp,
                persist_cache: false,
                ..svwin_transport::dns::DnsConfig::default()
            },
            Arc::new(svwin_core::outbound::NoopProtector),
        ));
        let mut set = OutboundSet::default();
        set.insert("fake", fake.clone() as Arc<dyn Outbound>)
            .expect("insert fake");
        set.insert(
            "block",
            Arc::new(svwin_core::outbound::BuiltOutbound::Block),
        )
        .expect("insert block");
        let rule = Rule {
            domain: Vec::new(),
            ip: vec![IpRule {
                cidr: "10.9.9.9/32".parse().expect("cidr"),
                port: None,
            }],
            geo_domain: Vec::new(),
            geo_ip: Vec::new(),
            protocol: Vec::new(),
            port: None,
            network: None,
            app_uid: None,
            outbound_tag: "block".to_string(),
        };
        let router = Arc::new(Router::from_parts_with_strategy(
            set,
            RoutingTable::new(vec![rule], "fake", None),
            DomainStrategy::IpIfNonMatch,
        ));
        let options = Socks5Options {
            dns: Some(resolver),
            ..test_options(Arc::new(Socks5Stats::default()))
        };
        let (addr, shutdown_tx, server) = start_socks(router, options).await;

        let (code, _) = socks_payload_probe(
            addr,
            &connect_domain_request("probe.test", echo.port()),
            b"",
        )
        .await;
        assert_eq!(code, 0x02, "the resolved address hits the IP rule");
        assert!(
            queries.load(Ordering::Relaxed) >= 1,
            "the resolver was used"
        );

        shutdown_tx.send(true).expect("shutdown");
        let _ = server.await;
    }

    /// Without a resolver the second pass has no address and keeps the
    /// default route (the historical behaviour the resolver fixes).
    #[tokio::test]
    async fn ip_if_non_match_without_resolver_keeps_the_default_route() {
        let echo = spawn_test_echo().await;
        let fake = FakeOutbound::new(echo, Duration::ZERO, FakeMode::Ready);
        let mut set = OutboundSet::default();
        set.insert("fake", fake.clone() as Arc<dyn Outbound>)
            .expect("insert fake");
        set.insert(
            "block",
            Arc::new(svwin_core::outbound::BuiltOutbound::Block),
        )
        .expect("insert block");
        let rule = Rule {
            domain: Vec::new(),
            ip: vec![IpRule {
                cidr: "10.9.9.9/32".parse().expect("cidr"),
                port: None,
            }],
            geo_domain: Vec::new(),
            geo_ip: Vec::new(),
            protocol: Vec::new(),
            port: None,
            network: None,
            app_uid: None,
            outbound_tag: "block".to_string(),
        };
        let router = Arc::new(Router::from_parts_with_strategy(
            set,
            RoutingTable::new(vec![rule], "fake", None),
            DomainStrategy::IpIfNonMatch,
        ));
        let (addr, shutdown_tx, server) =
            start_socks(router, test_options(Arc::new(Socks5Stats::default()))).await;

        let (code, _) = socks_payload_probe(
            addr,
            &connect_domain_request("probe.test", echo.port()),
            b"",
        )
        .await;
        assert_eq!(code, 0, "no resolver: the domain never gets an address");

        shutdown_tx.send(true).expect("shutdown");
        let _ = server.await;
    }

    // -- SO_REUSEPORT listener sharding (T340) --------------------------------

    #[test]
    fn shard_count_follows_the_platform_capability() {
        assert_eq!(shard_count(false, 8), 1, "sharding off: one listener");
        assert_eq!(shard_count(true, 0), 1, "never zero listeners");
        let expected = if reuse_port_supported() { 8 } else { 1 };
        assert_eq!(shard_count(true, 8), expected);
    }

    #[test]
    fn sharded_bind_resolves_port_zero_once_and_keeps_partial_sets() {
        let mut seen = Vec::new();
        let bound = bind_sharded_with("127.0.0.1:0".parse().expect("addr"), 4, |addr| {
            seen.push(addr.port());
            if seen.len() > 2 {
                return Err(std::io::Error::from(std::io::ErrorKind::AddrInUse));
            }
            // A fresh port each time: this test checks the *addresses* the
            // binder asks for, not that they share a port.
            std::net::TcpListener::bind("127.0.0.1:0")
        })
        .expect("first binds");
        assert_eq!(bound.len(), 2, "a failed extra bind keeps what bound");
        let port = bound[0].local_addr().expect("addr").port();
        assert_ne!(port, 0);
        assert_eq!(seen, vec![0, port, port], "port 0 is resolved once");
    }

    #[test]
    fn sharded_bind_propagates_a_first_bind_failure() {
        let error = bind_sharded_with("127.0.0.1:0".parse().expect("addr"), 4, |_| {
            Err(std::io::Error::from(std::io::ErrorKind::AddrInUse))
        })
        .expect_err("nothing bound");
        assert_eq!(error.kind(), std::io::ErrorKind::AddrInUse);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn reuseport_listeners_share_one_port() {
        let options = Socks5Options {
            listen: "127.0.0.1:0".parse().expect("addr"),
            reuse_port: true,
            listeners: 4,
            ..Socks5Options::default()
        };
        let listeners = bind_sharded(&options).await.expect("bind");
        assert_eq!(listeners.len(), 4);
        let addr = listeners[0].local_addr().expect("addr");
        for listener in &listeners {
            assert_eq!(listener.local_addr().expect("addr"), addr);
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn sharded_serve_accepts_every_parallel_client() {
        let echo = spawn_test_echo().await;
        let options = Socks5Options {
            listen: "127.0.0.1:0".parse().expect("addr"),
            reuse_port: true,
            listeners: 4,
            max_connections: 1024,
            drain_timeout: Duration::from_secs(1),
            ..Socks5Options::default()
        };
        let listeners = bind_sharded(&options).await.expect("bind");
        let addr = listeners[0].local_addr().expect("addr");
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let server = tokio::spawn(async move {
            serve_sharded(listeners, direct_router(), options, shutdown_rx).await
        });
        let mut clients = JoinSet::new();
        let request = connect_ipv4_request(echo.port());
        for _ in 0..64 {
            let request = request.clone();
            clients.spawn(async move {
                socks_echo(addr, &request, Duration::ZERO, Duration::ZERO).await
            });
        }
        let mut done = 0;
        while let Some(joined) = clients.join_next().await {
            joined.expect("client");
            done += 1;
        }
        assert_eq!(done, 64, "every parallel client was accepted and served");
        shutdown_tx.send(true).expect("shutdown");
        server.await.expect("join").expect("serve");
    }

    #[tokio::test]
    async fn shutdown_drains_an_established_relay() {
        // Echo backend that reads the request but answers only when told:
        // the relay is guaranteed to still be in flight after shutdown.
        let echo = TcpListener::bind("127.0.0.1:0").await.expect("echo");
        let echo_addr = echo.local_addr().expect("addr");
        let release = Arc::new(Notify::new());
        let echo_release = Arc::clone(&release);
        tokio::spawn(async move {
            let (mut socket, _) = echo.accept().await.expect("accept");
            let mut buffer = [0u8; 4];
            socket.read_exact(&mut buffer).await.expect("read");
            echo_release.notified().await;
            socket.write_all(&buffer).await.expect("write");
        });
        let options = Socks5Options {
            drain_timeout: Duration::from_secs(5),
            ..Socks5Options::default()
        };
        let (addr, shutdown_tx, server) = start_socks(direct_router(), options).await;

        let target = Target {
            address: VlessAddress::Ipv4(Ipv4Addr::LOCALHOST),
            port: echo_addr.port(),
        };
        let mut client = open_tunnel(addr, &target).await.expect("tunnel");
        client.write_all(b"ping").await.expect("send");
        shutdown_tx.send(true).expect("shutdown");
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            !server.is_finished(),
            "the server waits for the in-flight relay instead of aborting it"
        );
        release.notify_one();
        let mut echoed = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(2), client.read_exact(&mut echoed))
            .await
            .expect("the relay survives shutdown")
            .expect("read");
        assert_eq!(&echoed, b"ping");
        drop(client);
        tokio::time::timeout(Duration::from_secs(3), server)
            .await
            .expect("drained")
            .expect("join");
    }

    // -- Inbound robustness --

    #[test]
    fn accept_errors_are_classified() {
        use std::io::{Error, ErrorKind};

        assert!(accept_error_is_transient(&Error::from(
            ErrorKind::ConnectionAborted
        )));
        assert!(accept_error_is_transient(&Error::from(
            ErrorKind::Interrupted
        )));
        assert!(accept_error_is_transient(&Error::from_raw_os_error(
            libc::EMFILE
        )));
        assert!(accept_error_is_transient(&Error::from_raw_os_error(
            libc::ENFILE
        )));
        assert!(accept_error_is_transient(&Error::from_raw_os_error(
            libc::ECONNABORTED
        )));
        assert!(!accept_error_is_transient(&Error::from_raw_os_error(
            libc::EBADF
        )));
        assert!(!accept_error_is_transient(&Error::from(
            ErrorKind::InvalidInput
        )));
    }

    #[test]
    fn udp_relay_binds_the_control_local_address() {
        let relay = |local: &str, peer: &str| {
            udp_relay_bind(local.parse().expect("local"), peer.parse().expect("peer"))
        };
        // A LAN client must be able to reach the relay: same IP as the TCP
        // control connection, never the loopback.
        assert_eq!(
            relay("192.168.1.10:1080", "192.168.1.5:40000"),
            "192.168.1.10:0".parse().expect("relay")
        );
        // A dual-stack listener sees the client as v4-mapped: the relay is
        // the plain v4 address the client can actually reach.
        assert_eq!(
            relay("[::ffff:127.0.0.1]:1080", "127.0.0.1:40000"),
            "127.0.0.1:0".parse().expect("relay")
        );
        // Unspecified local address: loopback of the peer's family.
        assert_eq!(
            relay("0.0.0.0:1080", "[::1]:40000"),
            "[::1]:0".parse().expect("relay")
        );
    }

    /// A client that connects and never completes the greeting must not hold
    /// a connection slot forever: with the limit of one, the next client is
    /// served only because the stalled handshake times out.
    #[tokio::test]
    async fn a_stalled_handshake_releases_its_slot() {
        let echo = spawn_test_echo().await;
        let options = Socks5Options {
            max_connections: 1,
            handshake_timeout: Duration::from_millis(150),
            ..Socks5Options::default()
        };
        let (addr, shutdown_tx, server) = start_socks(direct_router(), options).await;

        let _stalled = TcpStream::connect(addr).await.expect("stalled client");
        tokio::time::sleep(Duration::from_millis(30)).await;
        tokio::time::timeout(
            Duration::from_secs(3),
            socks_echo(
                addr,
                &connect_ipv4_request(echo.port()),
                Duration::ZERO,
                Duration::ZERO,
            ),
        )
        .await
        .expect("the stalled handshake must release the only slot");

        shutdown_tx.send(true).expect("shutdown");
        let _ = server.await;
    }

    /// A connection burst past `max_connections` is queued (backpressure),
    /// served, and every slot is returned: no permit leaks.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_connection_burst_beyond_the_limit_all_completes() {
        let echo = spawn_test_echo().await;
        let stats = Arc::new(Socks5Stats::default());
        let options = Socks5Options {
            max_connections: 8,
            ..test_options(stats.clone())
        };
        let (addr, shutdown_tx, server) = start_socks(direct_router(), options).await;

        let request = connect_ipv4_request(echo.port());
        let mut clients = JoinSet::new();
        for _ in 0..128 {
            let request = request.clone();
            clients.spawn(async move {
                socks_echo(addr, &request, Duration::ZERO, Duration::ZERO).await
            });
        }
        while let Some(joined) = clients.join_next().await {
            joined.expect("client");
        }
        assert_eq!(stats.total_connections.load(Ordering::Relaxed), 128);
        wait_until("every connection slot returned", || {
            stats.active_connections.load(Ordering::Relaxed) == 0
        })
        .await;

        shutdown_tx.send(true).expect("shutdown");
        let _ = server.await;
    }

    /// RFC 1928 §6: a request naming an unimplemented command or address type
    /// is answered with 0x07/0x08, not with a silent close.
    #[tokio::test]
    async fn unsupported_requests_get_socks_error_replies() {
        let (addr, shutdown_tx, server) =
            start_socks(direct_router(), Socks5Options::default()).await;

        let (_client, head) = socks_request(addr, &[5, 0x04, 0, 1, 127, 0, 0, 1, 0, 80]).await;
        assert_eq!(head[1], 0x07, "unknown command: command not supported");
        let (_client, head) = socks_request(addr, &[5, 1, 0, 0x05, 127, 0, 0, 1, 0, 80]).await;
        assert_eq!(head[1], 0x08, "unknown ATYP: address type not supported");

        shutdown_tx.send(true).expect("shutdown");
        let _ = server.await;
    }

    /// Shutdown must not wait for a long-lived relay: when the connection
    /// limit is full, the accept loop waits for a slot, and that wait has to
    /// stay interruptible - otherwise `serve` never returns.
    #[tokio::test]
    async fn shutdown_is_not_held_by_a_full_connection_limit() {
        let echo = spawn_test_echo().await;
        let options = Socks5Options {
            max_connections: 1,
            drain_timeout: Duration::from_millis(100),
            ..Socks5Options::default()
        };
        let (addr, shutdown_tx, server) = start_socks(direct_router(), options).await;

        // The only slot: an established relay that does not end on its own.
        let mut first = TcpStream::connect(addr).await.expect("first");
        first.write_all(&[5, 1, 0]).await.expect("greeting");
        let mut method = [0u8; 2];
        first.read_exact(&mut method).await.expect("method");
        first
            .write_all(&connect_ipv4_request(echo.port()))
            .await
            .expect("request");
        let mut head = [0u8; 10];
        first.read_exact(&mut head).await.expect("reply");
        assert_eq!(head[1], 0, "CONNECT must succeed");
        first.write_all(b"ping").await.expect("write");
        let mut echoed = [0u8; 4];
        first.read_exact(&mut echoed).await.expect("echo");

        // A second client fills the accept queue so the loop is waiting for a
        // slot when the shutdown arrives.
        let second = TcpStream::connect(addr).await.expect("second");
        tokio::time::sleep(Duration::from_millis(100)).await;
        shutdown_tx.send(true).expect("shutdown");
        tokio::time::timeout(Duration::from_secs(3), server)
            .await
            .expect("shutdown must not wait for the relay to end")
            .expect("join");
        drop(first);
        drop(second);
    }

    /// UDP association slots are returned on abort too, not only on a clean
    /// control-connection close.
    #[tokio::test]
    async fn shutdown_returns_the_udp_association_slots() {
        let stats = Arc::new(Socks5Stats::default());
        let options = Socks5Options {
            drain_timeout: Duration::from_millis(100),
            ..test_options(Arc::clone(&stats))
        };
        let (addr, shutdown_tx, server) = start_socks(direct_router(), options).await;
        let (_control, _client, _relay) = open_udp_association(addr).await;
        assert_eq!(stats.udp_active_associations.load(Ordering::Relaxed), 1);

        shutdown_tx.send(true).expect("shutdown");
        tokio::time::timeout(Duration::from_secs(3), server)
            .await
            .expect("the server stops")
            .expect("join");
        assert_eq!(
            stats.udp_active_associations.load(Ordering::Relaxed),
            0,
            "an aborted association must release its slot"
        );
    }

    /// A stopped server must not leave `active_connections` above zero: the
    /// relay aborted by the drain deadline still returns its slot.
    #[tokio::test]
    async fn shutdown_returns_the_connection_slots() {
        let echo = spawn_test_echo().await;
        let stats = Arc::new(Socks5Stats::default());
        let options = Socks5Options {
            max_connections: 1,
            drain_timeout: Duration::from_millis(100),
            ..test_options(Arc::clone(&stats))
        };
        let (addr, shutdown_tx, server) = start_socks(direct_router(), options).await;

        let mut client = TcpStream::connect(addr).await.expect("client");
        client.write_all(&[5, 1, 0]).await.expect("greeting");
        let mut method = [0u8; 2];
        client.read_exact(&mut method).await.expect("method");
        client
            .write_all(&connect_ipv4_request(echo.port()))
            .await
            .expect("request");
        let mut head = [0u8; 10];
        client.read_exact(&mut head).await.expect("reply");
        assert_eq!(head[1], 0, "CONNECT must succeed");
        let stats_ref = Arc::clone(&stats);
        wait_until("the connection is counted", || {
            stats_ref.active_connections.load(Ordering::Relaxed) == 1
        })
        .await;

        shutdown_tx.send(true).expect("shutdown");
        tokio::time::timeout(Duration::from_secs(3), server)
            .await
            .expect("the server stops")
            .expect("join");
        assert_eq!(
            stats.active_connections.load(Ordering::Relaxed),
            0,
            "an aborted relay must release its slot"
        );
        drop(client);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_second_server_binds_while_the_first_serves() {
        let echo = spawn_test_echo().await;
        let options = Socks5Options {
            listen: "127.0.0.1:0".parse().expect("addr"),
            reuse_port: true,
            listeners: 2,
            drain_timeout: Duration::from_millis(100),
            ..Socks5Options::default()
        };
        let first = bind_sharded(&options).await.expect("first");
        let addr = first[0].local_addr().expect("addr");
        let (first_tx, first_rx) = watch::channel(false);
        let first_server = tokio::spawn(serve_sharded(
            first,
            direct_router(),
            options.clone(),
            first_rx,
        ));

        // The replacement binds the same port while the old one still runs:
        // no blackout window between the two servers.
        let second_options = Socks5Options {
            listen: addr,
            ..options
        };
        let second = bind_sharded(&second_options).await.expect("second");
        assert_eq!(second.len(), 2);
        let (second_tx, second_rx) = watch::channel(false);
        let second_server = tokio::spawn(serve_sharded(
            second,
            direct_router(),
            second_options,
            second_rx,
        ));
        for _ in 0..8 {
            socks_echo(
                addr,
                &connect_ipv4_request(echo.port()),
                Duration::ZERO,
                Duration::ZERO,
            )
            .await;
        }
        first_tx.send(true).expect("stop first");
        first_server.await.expect("join").expect("first serve");
        for _ in 0..8 {
            socks_echo(
                addr,
                &connect_ipv4_request(echo.port()),
                Duration::ZERO,
                Duration::ZERO,
            )
            .await;
        }
        second_tx.send(true).expect("stop second");
        second_server.await.expect("join").expect("second serve");
    }

    // -- Full-cone UDP mapping (T344) ---------------------------------------

    /// One upstream datagram as seen by [`MultiUdpOutbound`].
    #[derive(Debug, Clone, PartialEq, Eq)]
    struct SentDatagram {
        target: Target,
        payload: Vec<u8>,
    }

    /// Mock outbound whose UDP session maps many destinations to one channel:
    /// it echoes every datagram from the destination it was sent to, or from
    /// a fixed unexpected address; `multi = false` stands in for a transport
    /// with a per-destination mapping.
    struct MultiUdpOutbound {
        opens: Arc<AtomicUsize>,
        sent: Arc<std::sync::Mutex<Vec<SentDatagram>>>,
        unexpected: Option<Target>,
        multi: bool,
        /// Sessions alive right now.
        alive: Arc<AtomicUsize>,
    }

    impl MultiUdpOutbound {
        fn new(unexpected: Option<Target>) -> Arc<Self> {
            Arc::new(Self {
                opens: Arc::new(AtomicUsize::new(0)),
                sent: Arc::new(std::sync::Mutex::new(Vec::new())),
                unexpected,
                multi: true,
                alive: Arc::new(AtomicUsize::new(0)),
            })
        }

        fn per_destination() -> Arc<Self> {
            Arc::new(Self {
                opens: Arc::new(AtomicUsize::new(0)),
                sent: Arc::new(std::sync::Mutex::new(Vec::new())),
                unexpected: None,
                multi: false,
                alive: Arc::new(AtomicUsize::new(0)),
            })
        }
    }

    struct MultiUdpSession {
        target: Target,
        replies: mpsc::Receiver<(Target, Bytes)>,
        replies_tx: mpsc::Sender<(Target, Bytes)>,
        sent: Arc<std::sync::Mutex<Vec<SentDatagram>>>,
        unexpected: Option<Target>,
        multi: bool,
        alive: Arc<AtomicUsize>,
    }

    impl Drop for MultiUdpSession {
        fn drop(&mut self) {
            self.alive.fetch_sub(1, Ordering::Relaxed);
        }
    }

    impl UdpSession for MultiUdpSession {
        fn send<'a>(
            &'a mut self,
            payload: &'a [u8],
        ) -> Pin<Box<dyn Future<Output = Result<(), OutboundError>> + Send + 'a>> {
            Box::pin(async move {
                let target = self.target.clone();
                self.send_to(&target, payload).await
            })
        }

        fn recv(
            &mut self,
        ) -> Pin<Box<dyn Future<Output = Result<Bytes, OutboundError>> + Send + '_>> {
            Box::pin(async move {
                let (_, payload) = self.recv_from().await?;
                Ok(payload)
            })
        }

        fn multi_destination(&self) -> bool {
            self.multi
        }

        fn send_to<'a>(
            &'a mut self,
            target: &'a Target,
            payload: &'a [u8],
        ) -> Pin<Box<dyn Future<Output = Result<(), OutboundError>> + Send + 'a>> {
            Box::pin(async move {
                self.sent
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .push(SentDatagram {
                        target: target.clone(),
                        payload: payload.to_vec(),
                    });
                let source = self.unexpected.clone().unwrap_or_else(|| target.clone());
                let _ = self
                    .replies_tx
                    .send((source, Bytes::copy_from_slice(payload)))
                    .await;
                Ok(())
            })
        }

        fn recv_from(
            &mut self,
        ) -> Pin<Box<dyn Future<Output = Result<(Target, Bytes), OutboundError>> + Send + '_>>
        {
            Box::pin(async move {
                self.replies.recv().await.ok_or_else(|| {
                    OutboundError::Io(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "mock udp session closed",
                    ))
                })
            })
        }
    }

    impl Outbound for MultiUdpOutbound {
        fn connect<'a>(
            &'a self,
            _target: Target,
        ) -> Pin<Box<dyn Future<Output = Result<BoxedStream, OutboundError>> + Send + 'a>> {
            Box::pin(async { Err(OutboundError::Unsupported("tcp".to_string())) })
        }

        fn open_udp<'a>(&'a self, target: Target) -> svwin_core::outbound::OpenUdpFuture<'a> {
            Box::pin(async move {
                self.opens.fetch_add(1, Ordering::Relaxed);
                self.alive.fetch_add(1, Ordering::Relaxed);
                let (replies_tx, replies) = mpsc::channel(64);
                let session: Box<dyn UdpSession> = Box::new(MultiUdpSession {
                    target,
                    replies,
                    replies_tx,
                    sent: Arc::clone(&self.sent),
                    unexpected: self.unexpected.clone(),
                    multi: self.multi,
                    alive: Arc::clone(&self.alive),
                });
                Ok(session)
            })
        }

        fn udp_endpoint_independent(&self) -> bool {
            self.multi
        }
    }

    fn multi_router(outbound: Arc<MultiUdpOutbound>) -> Arc<Router> {
        let mut set = OutboundSet::default();
        set.insert("multi", outbound as Arc<dyn Outbound>)
            .expect("insert");
        Arc::new(Router::from_parts(
            set,
            RoutingTable::new(Vec::new(), "multi", None),
        ))
    }

    #[tokio::test]
    async fn udp_endpoint_independent_two_destinations_share_one_channel() {
        let outbound = MultiUdpOutbound::new(None);
        let (proxy, shutdown_tx, server) =
            start_socks(multi_router(outbound.clone()), Socks5Options::default()).await;
        let (_control, client, relay) = open_udp_association(proxy).await;

        let first = local_target(10_001, false);
        let second = local_target(10_002, false);
        let (reply, payload) = udp_round_trip(&client, relay, &first, b"one").await;
        assert_eq!((reply, payload), (first.clone(), b"one".to_vec()));
        let (reply, payload) = udp_round_trip(&client, relay, &second, b"two").await;
        assert_eq!((reply, payload), (second.clone(), b"two".to_vec()));

        assert_eq!(
            outbound.opens.load(Ordering::Relaxed),
            1,
            "both destinations come from one upstream channel"
        );
        let sent = outbound
            .sent
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone();
        assert_eq!(sent.len(), 2);
        assert_eq!(sent[0].target, first);
        assert_eq!(sent[1].target, second);

        shutdown_tx.send(true).expect("shutdown");
        let _ = server.await;
    }

    #[tokio::test]
    async fn udp_address_restricted_drops_replies_from_unexpected_addresses() {
        let stranger = local_target(10_009, false);
        let outbound = MultiUdpOutbound::new(Some(stranger));
        let stats = Arc::new(Socks5Stats::default());
        let (proxy, shutdown_tx, server) =
            start_socks(multi_router(outbound.clone()), test_options(stats.clone())).await;
        let (_control, client, relay) = open_udp_association(proxy).await;

        let target = local_target(10_003, false);
        let mut datagram = encode_udp_header(&target);
        datagram.extend_from_slice(b"hi");
        client
            .send_to(&datagram, relay)
            .await
            .expect("send datagram");
        let mut buffer = [0u8; 2048];
        let reply =
            tokio::time::timeout(Duration::from_millis(300), client.recv_from(&mut buffer)).await;
        assert!(
            reply.is_err(),
            "a reply from an address the client never contacted must be filtered"
        );
        wait_until("filtered reply counted", || {
            stats.udp_datagrams_dropped.load(Ordering::Relaxed) >= 1
        })
        .await;

        shutdown_tx.send(true).expect("shutdown");
        let _ = server.await;
    }

    #[tokio::test]
    async fn udp_full_cone_accepts_replies_from_any_address() {
        let stranger = local_target(10_019, false);
        let outbound = MultiUdpOutbound::new(Some(stranger.clone()));
        let options = Socks5Options {
            udp_mapping: UdpMappingMode::FullCone,
            ..Socks5Options::default()
        };
        let (proxy, shutdown_tx, server) = start_socks(multi_router(outbound), options).await;
        let (_control, client, relay) = open_udp_association(proxy).await;

        let target = local_target(10_004, false);
        let (reply, payload) = udp_round_trip(&client, relay, &target, b"hello").await;
        assert_eq!(
            (reply, payload),
            (stranger, b"hello".to_vec()),
            "full cone forwards a reply from an address the client never contacted"
        );

        shutdown_tx.send(true).expect("shutdown");
        let _ = server.await;
    }

    #[tokio::test]
    async fn udp_endpoint_dependent_mode_opens_one_session_per_destination() {
        let outbound = MultiUdpOutbound::new(None);
        let options = Socks5Options {
            udp_mapping: UdpMappingMode::EndpointDependent,
            ..Socks5Options::default()
        };
        let (proxy, shutdown_tx, server) =
            start_socks(multi_router(outbound.clone()), options).await;
        let (_control, client, relay) = open_udp_association(proxy).await;

        let first = local_target(10_005, false);
        let second = local_target(10_006, false);
        let _ = udp_round_trip(&client, relay, &first, b"one").await;
        let _ = udp_round_trip(&client, relay, &second, b"two").await;
        assert_eq!(
            outbound.opens.load(Ordering::Relaxed),
            2,
            "endpoint-dependent mode keeps one upstream flow per destination"
        );

        shutdown_tx.send(true).expect("shutdown");
        let _ = server.await;
    }

    #[tokio::test]
    async fn udp_endpoint_independent_falls_back_for_per_destination_outbounds() {
        let outbound = MultiUdpOutbound::per_destination();
        let (proxy, shutdown_tx, server) =
            start_socks(multi_router(outbound.clone()), Socks5Options::default()).await;
        let (_control, client, relay) = open_udp_association(proxy).await;

        let first = local_target(10_007, false);
        let second = local_target(10_008, false);
        let (reply, payload) = udp_round_trip(&client, relay, &first, b"one").await;
        assert_eq!((reply, payload), (first, b"one".to_vec()));
        let (reply, payload) = udp_round_trip(&client, relay, &second, b"two").await;
        assert_eq!((reply, payload), (second, b"two".to_vec()));
        assert_eq!(
            outbound.opens.load(Ordering::Relaxed),
            2,
            "a transport without endpoint-independent mapping keeps per-destination sessions"
        );

        shutdown_tx.send(true).expect("shutdown");
        let _ = server.await;
    }

    #[tokio::test]
    async fn udp_many_associations_each_get_their_own_channel() {
        let outbound = MultiUdpOutbound::new(None);
        let router = multi_router(outbound.clone());
        let (proxy, shutdown_tx, server) = start_socks(router, Socks5Options::default()).await;

        let mut tasks = Vec::new();
        for index in 0..8u16 {
            tasks.push(tokio::spawn(async move {
                let (_control, client, relay) = open_udp_association(proxy).await;
                let target = local_target(20_000 + index, false);
                let (reply, payload) = udp_round_trip(&client, relay, &target, b"x").await;
                assert_eq!((reply, payload), (target, b"x".to_vec()));
                // Keep the association (and its channel) alive until the end.
                tokio::time::sleep(Duration::from_millis(50)).await;
            }));
        }
        for task in tasks {
            task.await.expect("association");
        }
        assert_eq!(
            outbound.opens.load(Ordering::Relaxed),
            8,
            "one channel per association, never shared across clients"
        );

        shutdown_tx.send(true).expect("shutdown");
        let _ = server.await;
    }

    #[tokio::test]
    async fn udp_channel_expires_after_idle_and_reopens() {
        let outbound = MultiUdpOutbound::new(None);
        let options = Socks5Options {
            udp_idle: Duration::from_millis(100),
            ..Socks5Options::default()
        };
        let (proxy, shutdown_tx, server) =
            start_socks(multi_router(outbound.clone()), options).await;
        let (_control, client, relay) = open_udp_association(proxy).await;

        let target = local_target(10_010, false);
        let _ = udp_round_trip(&client, relay, &target, b"first").await;
        let alive = Arc::clone(&outbound.alive);
        wait_until("channel idled out", move || {
            alive.load(Ordering::Relaxed) == 0
        })
        .await;
        let _ = udp_round_trip(&client, relay, &target, b"second").await;
        assert_eq!(
            outbound.opens.load(Ordering::Relaxed),
            2,
            "an idled channel is reopened by the next datagram"
        );

        shutdown_tx.send(true).expect("shutdown");
        let _ = server.await;
    }

    #[tokio::test]
    async fn udp_channel_ends_with_the_control_connection() {
        let outbound = MultiUdpOutbound::new(None);
        let (proxy, shutdown_tx, server) =
            start_socks(multi_router(outbound.clone()), Socks5Options::default()).await;
        let (control, client, relay) = open_udp_association(proxy).await;
        let target = local_target(10_011, false);
        let _ = udp_round_trip(&client, relay, &target, b"alive").await;

        drop(control);
        let alive = Arc::clone(&outbound.alive);
        wait_until("channel closed with the association", move || {
            alive.load(Ordering::Relaxed) == 0
        })
        .await;

        shutdown_tx.send(true).expect("shutdown");
        let _ = server.await;
    }

    #[test]
    fn parses_udp_mapping_modes() {
        use std::str::FromStr;
        assert_eq!(
            UdpMappingMode::from_str("endpoint-dependent").expect("edm"),
            UdpMappingMode::EndpointDependent
        );
        assert_eq!(
            UdpMappingMode::from_str("address-restricted").expect("restricted"),
            UdpMappingMode::AddressRestricted
        );
        assert_eq!(
            UdpMappingMode::from_str("full-cone").expect("full cone"),
            UdpMappingMode::FullCone
        );
        assert!(UdpMappingMode::from_str("nonsense").is_err());
    }
}
