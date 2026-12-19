//! Hysteria2 outbound over QUIC (design §3.6, §4.3).
//!
//! Wire format follows the Hysteria 2 protocol specification
//! (<https://v2.hysteria.network/docs/developers/Protocol/>):
//!
//! 1. QUIC (RFC 9000) with TLS 1.3 and ALPN `h3`.
//! 2. Auth: one HTTP/3 request `POST /auth` with `Hysteria-Auth`,
//!    `Hysteria-CC-RX` and `Hysteria-Padding` headers; success is status 233
//!    (`HyOK`). Anything else is an authentication failure.
//! 3. TCP: one bidirectional stream per connection carrying
//!    `TCPRequest { 0x401, address, padding }`; the server answers with
//!    `TCPResponse { status, message, padding }` and the rest of the stream is
//!    the proxied byte flow.
//!
//! 4. UDP: `UDPMessage` frames in QUIC datagrams, one session id per UDP
//!    socket, fragmented when a datagram does not fit the path MTU.
//!
//! Optional Salamander obfuscation wraps every QUIC datagram
//! ([`obfs::Salamander`], [`obfs::ObfsUdpSocket`]).
//!
//! 0-RTT: a process-wide TLS session cache, persisted to disk (T249), lets a
//! later connection — even after a restart — resume the previous handshake,
//! and the auth request is sent as early data. Only auth travels in 0-RTT
//! (it is idempotent); when the server rejects early data the request is
//! re-sent over 1-RTT before any TCP/UDP relay starts.
//!
//! Optional QUIC-level features from the reference client:
//!
//! - transport-parameter fingerprints (`fingerprint: chrome|firefox|none`),
//!   see [`QuicFingerprint`];
//! - Brutal congestion control with a fixed rate, see [`BrutalConfig`];
//! - UDP port hopping on connection attempts, see [`PortHopping`].
//!
//! `docs/parity-quic.md` records every deliberate divergence from the
//! reference implementation.

mod brutal;
mod fingerprint;
mod h3;
mod obfs;
mod port_hop;
#[cfg(test)]
mod tests;

pub use brutal::{BrutalConfig, BrutalError};
pub use fingerprint::{FingerprintError, QuicFingerprint};
pub use obfs::{ObfsError, ObfsUdpSocket, Salamander};
pub use port_hop::{DEFAULT_HOP_INTERVAL, PortHopError, PortHopping};

use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use quinn::{
    Connection, Endpoint as QuicEndpoint, IdleTimeout, SendStream, TransportConfig, VarInt,
    ZeroRttAccepted,
};
use rustls::ClientConfig;
#[cfg(test)]
use rustls::pki_types::CertificateDer;
use rustls::pki_types::ServerName;
use svwin_proto::config::{Congestion, Endpoint, SecretString};
use svwin_proto::vless::VlessAddress;
use svwin_transport::protect::{ProtectError, SharedProtector};
use svwin_transport::tls::TlsClientOptions;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::RebindStats;
use super::quic_rebind::{LiveSocketRegistry, RebindableUdpSocket};
use super::quic_replay::OneTimeTokens;
use super::quic_session::{SessionCache, hysteria2_session_cache, no_client_auth};
use super::quic_tuning;
use super::{BoxedStream, Outbound, OutboundError, Target, UdpSession};
pub use h3::H3Error;

/// ALPN required by Hysteria2 (it masquerades as HTTP/3).
pub const ALPN_H3: &[u8] = b"h3";

/// Default deadline for QUIC connect, auth and the TCP stream request.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// `TCPRequest` frame type (Hysteria2 protocol spec, "Proxy Requests").
const TCP_REQUEST_ID: u64 = 0x401;

/// Server limit for the address string (`MaxAddressLength` in hysteria).
const MAX_ADDRESS_LEN: usize = 2048;
/// Server limit for a TCP response message (`MaxMessageLength`).
const MAX_MESSAGE_LEN: u64 = 2048;
/// Server limit for request/response padding (`MaxPaddingLength`).
const MAX_PADDING_LEN: u64 = 4096;

/// Stream receive window, matching hysteria's `defaultStreamReceiveWindow`.
const STREAM_RECEIVE_WINDOW: u32 = 8 * 1024 * 1024;
/// Connection receive window, matching hysteria's `defaultConnReceiveWindow`.
const CONNECTION_RECEIVE_WINDOW: u32 = 20 * 1024 * 1024;
/// QUIC idle timeout, matching hysteria's `defaultMaxIdleTimeout`.
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
/// QUIC keep-alive, matching hysteria's `defaultKeepAlivePeriod`.
const KEEP_ALIVE: Duration = Duration::from_secs(10);

/// `TCPRequest` padding range `[MIN, MAX)`, matching hysteria's
/// `tcpRequestPadding`.
const TCP_REQUEST_PADDING: (usize, usize) = (64, 512);
/// Auth request padding range `[MIN, MAX)`, matching hysteria's
/// `authRequestPadding`.
const AUTH_PADDING: (usize, usize) = (256, 2048);

/// Pending fragmented UDP messages kept per session before the table is
/// cleared.
const MAX_PENDING_FRAGMENTS: usize = 64;

/// UDPMessage header: session id (4) + packet id (2) + fragment id (1) +
/// fragment count (1).
const UDP_HEADER_LEN: usize = 8;

/// Largest UDP payload the reference relays (`MaxUDPSize` in hysteria; both
/// its client and server size their buffers with it).
const MAX_UDP_SIZE: usize = 4096;

/// UDP session ids are unique per connection; a process-wide counter is enough
/// because every session owns its connection.
static NEXT_SESSION_ID: AtomicU32 = AtomicU32::new(1);

/// Auth status meaning "authenticated" (`StatusAuthOK`).
const STATUS_AUTH_OK: u16 = 233;
/// Plain `200 OK`, accepted for servers that answer like a normal web server.
const STATUS_OK: u16 = 200;

/// Hysteria2 connection settings.
#[derive(Clone, Debug)]
pub struct Hysteria2Config {
    /// Proxy server address.
    pub endpoint: Endpoint,
    /// Authentication password.
    pub auth: SecretString,
    /// Optional Salamander obfuscator (`obfs: salamander`).
    pub obfs: Option<Salamander>,
    /// TLS parameters; ALPN is always forced to `h3`.
    pub tls: TlsClientOptions,
    /// Advertised receive rate in bytes/s (`Hysteria-CC-RX`); 0 = unknown.
    pub max_rx_bps: u64,
    /// QUIC congestion controller (hysteria defaults to BBR).
    pub congestion: Congestion,
    /// QUIC transport-parameter profile to imitate.
    pub fingerprint: QuicFingerprint,
    /// Brutal congestion control; overrides `congestion` when usable.
    pub brutal: Option<BrutalConfig>,
    /// UDP port hopping; overrides `endpoint.port` when set.
    pub port_hopping: Option<PortHopping>,
}

/// Errors of the Hysteria2 outbound.
#[derive(Debug, Error)]
pub enum Hysteria2Error {
    /// TCP/UDP socket or stream I/O failure.
    #[error("hysteria2 I/O error: {0}")]
    Io(#[from] io::Error),
    /// The QUIC socket could not be excluded from the VPN tunnel.
    #[error("hysteria2 socket protection failed: {0}")]
    Protect(#[from] ProtectError),
    /// The QUIC connection failed after the handshake started.
    #[error("hysteria2 QUIC connection failed: {0}")]
    Connection(#[from] quinn::ConnectionError),
    /// The QUIC handshake could not even be started.
    #[error("hysteria2 QUIC connect failed: {0}")]
    Connect(#[from] quinn::ConnectError),
    /// TLS configuration or certificate error.
    #[error("hysteria2 TLS error: {0}")]
    Tls(#[from] rustls::Error),
    /// rustls could not build a QUIC-compatible configuration.
    #[error("hysteria2 QUIC TLS configuration failed: {0}")]
    QuicConfig(String),
    /// The configured server name cannot be used for SNI.
    #[error("invalid hysteria2 server name: {0}")]
    InvalidServerName(String),
    /// The server rejected the credentials.
    #[error("hysteria2 authentication failed with status {status}")]
    Auth {
        /// HTTP status returned by the server (normally 403).
        status: u16,
    },
    /// The server sent something the protocol does not allow.
    #[error("hysteria2 protocol error: {0}")]
    Protocol(String),
    /// The server refused the TCP request.
    #[error("hysteria2 TCP request failed: {0}")]
    Tcp(String),
    /// The server answered `Hysteria-UDP: false`, so it cannot relay UDP.
    #[error("hysteria2 server does not support UDP relay")]
    UdpDisabled,
    /// The HTTP/3 auth exchange failed.
    #[error("hysteria2 HTTP/3 error: {0}")]
    H3(#[from] H3Error),
    /// The Salamander codec failed.
    #[error("hysteria2 obfs error: {0}")]
    Obfs(#[from] ObfsError),
    /// A QUIC datagram could not be sent.
    #[error("hysteria2 datagram error: {0}")]
    Datagram(#[from] quinn::SendDatagramError),
    /// The system random number generator failed.
    #[error("hysteria2 random generation failed: {0}")]
    Random(#[from] getrandom::Error),
}

/// Hysteria2 outbound connector.
#[derive(Clone, Debug)]
pub struct Hysteria2Outbound {
    endpoint: Option<Endpoint>,
    auth: SecretString,
    obfs: Option<Salamander>,
    tls: TlsClientOptions,
    max_rx_bps: u64,
    congestion: Congestion,
    fingerprint: QuicFingerprint,
    brutal: Option<BrutalConfig>,
    /// Use the BBR-like controller from [`super::quic_pacing`] instead of the
    /// configured [`Congestion`] (Brutal still wins when usable). On by
    /// default.
    bbr_lite: bool,
    port_hopping: Option<PortHopping>,
    protector: SharedProtector,
    sessions: Arc<SessionCache>,
    /// One-time tokens of the auth requests this connector has sent: a
    /// byte-identical request is never sent twice (0-RTT replay guard).
    auth_tokens: Arc<OneTimeTokens>,
    /// Live connection sockets, reopened in place on a network change
    /// (T225 connection migration).
    live_sockets: Arc<LiveSocketRegistry>,
}

impl Hysteria2Outbound {
    /// Creates a connector from parsed settings, bound to its server.
    pub fn from_config(config: Hysteria2Config, protector: SharedProtector) -> Self {
        Self {
            endpoint: Some(config.endpoint),
            auth: config.auth,
            obfs: config.obfs,
            tls: config.tls,
            max_rx_bps: config.max_rx_bps,
            congestion: config.congestion,
            fingerprint: config.fingerprint,
            brutal: config.brutal,
            bbr_lite: true,
            port_hopping: config.port_hopping,
            protector,
            sessions: hysteria2_session_cache(),
            auth_tokens: auth_tokens(),
            live_sockets: Arc::new(LiveSocketRegistry::new()),
        }
    }

    /// Creates a connector that is not bound to a server endpoint.
    ///
    /// Congestion control defaults to BBR, the hysteria default
    /// ([`Self::with_congestion`] overrides it).
    pub fn new(
        auth: SecretString,
        obfs: Option<Salamander>,
        tls: TlsClientOptions,
        max_rx_bps: u64,
        protector: SharedProtector,
    ) -> Self {
        Self {
            endpoint: None,
            auth,
            obfs,
            tls,
            max_rx_bps,
            congestion: Congestion::Bbr,
            fingerprint: QuicFingerprint::None,
            brutal: None,
            bbr_lite: true,
            port_hopping: None,
            protector,
            sessions: hysteria2_session_cache(),
            auth_tokens: auth_tokens(),
            live_sockets: Arc::new(LiveSocketRegistry::new()),
        }
    }

    /// Sets the QUIC congestion controller.
    #[must_use]
    pub fn with_congestion(mut self, congestion: Congestion) -> Self {
        self.congestion = congestion;
        self
    }

    /// Sets the QUIC transport-parameter fingerprint.
    #[must_use]
    pub fn with_fingerprint(mut self, fingerprint: QuicFingerprint) -> Self {
        self.fingerprint = fingerprint;
        self
    }

    /// Enables Brutal congestion control (overrides [`Self::with_congestion`]
    /// when the rate is non-zero). **Aggressive**: see [`BrutalConfig`].
    #[must_use]
    pub fn with_brutal(mut self, brutal: BrutalConfig) -> Self {
        self.brutal = Some(brutal);
        self
    }

    /// Uses the BBR-like controller ([`super::quic_pacing`]) instead of the
    /// configured [`Congestion`]. On by default; Brutal still wins.
    #[must_use]
    pub fn with_bbr_lite(mut self, enabled: bool) -> Self {
        self.bbr_lite = enabled;
        self
    }

    /// Enables UDP port hopping.
    #[must_use]
    pub fn with_port_hopping(mut self, hopping: PortHopping) -> Self {
        self.port_hopping = Some(hopping);
        self
    }

    /// Test-only: uses a private session cache instead of the process-wide
    /// one, so 0-RTT tests do not share tickets across tests.
    #[cfg(test)]
    pub(crate) fn with_session_cache(mut self, sessions: Arc<SessionCache>) -> Self {
        self.sessions = sessions;
        self
    }

    /// Connects to `endpoint` and opens `target`, with the default timeout.
    pub async fn connect_to(
        &self,
        endpoint: &Endpoint,
        target: Target,
    ) -> Result<BoxedStream, OutboundError> {
        self.connect_to_with_timeout(endpoint, target, DEFAULT_CONNECT_TIMEOUT)
            .await
    }

    /// Connects to `endpoint` and opens `target`, bounded by `timeout`.
    pub async fn connect_to_with_timeout(
        &self,
        endpoint: &Endpoint,
        target: Target,
        timeout: Duration,
    ) -> Result<BoxedStream, OutboundError> {
        self.connect_with(endpoint, target, timeout, Trust::Platform)
            .await
    }

    /// Opens a UDP relay session to `endpoint`, with the default timeout.
    pub async fn open_udp_to(
        &self,
        endpoint: &Endpoint,
        target: Target,
    ) -> Result<Box<dyn UdpSession>, OutboundError> {
        self.open_udp_with_timeout(endpoint, target, DEFAULT_CONNECT_TIMEOUT)
            .await
    }

    /// Opens a UDP relay session to `endpoint`, bounded by `timeout`.
    pub async fn open_udp_with_timeout(
        &self,
        endpoint: &Endpoint,
        target: Target,
        timeout: Duration,
    ) -> Result<Box<dyn UdpSession>, OutboundError> {
        match tokio::time::timeout(
            timeout,
            self.open_udp_inner(endpoint, target, Trust::Platform),
        )
        .await
        {
            Ok(result) => result,
            Err(_) => {
                self.on_connect_failure();
                Err(OutboundError::Timeout(timeout))
            }
        }
    }

    /// Test-only variant with explicit roots instead of the platform store.
    #[cfg(test)]
    pub(crate) async fn connect_with_roots(
        &self,
        endpoint: &Endpoint,
        target: Target,
        timeout: Duration,
        roots: Vec<CertificateDer<'static>>,
    ) -> Result<BoxedStream, OutboundError> {
        self.connect_with(endpoint, target, timeout, Trust::Roots(roots))
            .await
    }

    /// Test-only variant with explicit roots instead of the platform store.
    #[cfg(test)]
    pub(crate) async fn open_udp_with_roots(
        &self,
        endpoint: &Endpoint,
        target: Target,
        timeout: Duration,
        roots: Vec<CertificateDer<'static>>,
    ) -> Result<Box<dyn UdpSession>, OutboundError> {
        match tokio::time::timeout(
            timeout,
            self.open_udp_inner(endpoint, target, Trust::Roots(roots)),
        )
        .await
        {
            Ok(result) => result,
            Err(_) => Err(OutboundError::Timeout(timeout)),
        }
    }

    async fn connect_with(
        &self,
        endpoint: &Endpoint,
        target: Target,
        timeout: Duration,
        trust: Trust,
    ) -> Result<BoxedStream, OutboundError> {
        match tokio::time::timeout(timeout, self.connect_inner(endpoint, target, trust)).await {
            Ok(result) => result,
            Err(_) => {
                self.on_connect_failure();
                Err(OutboundError::Timeout(timeout))
            }
        }
    }

    async fn connect_inner(
        &self,
        endpoint: &Endpoint,
        target: Target,
        trust: Trust,
    ) -> Result<BoxedStream, OutboundError> {
        let (connection, quic_endpoint, early) = self.open_connection(endpoint, trust).await?;
        self.authenticate(&connection, early).await?;
        self.open_tcp(&connection, quic_endpoint, target)
            .await
            .map_err(Into::into)
    }

    async fn open_udp_inner(
        &self,
        endpoint: &Endpoint,
        target: Target,
        trust: Trust,
    ) -> Result<Box<dyn UdpSession>, OutboundError> {
        let (connection, quic_endpoint, early) = self.open_connection(endpoint, trust).await?;
        let auth = self.authenticate(&connection, early).await?;
        if !auth.udp {
            return Err(Hysteria2Error::UdpDisabled.into());
        }
        Ok(Box::new(Hysteria2UdpSession {
            connection,
            _endpoint: quic_endpoint,
            session_id: NEXT_SESSION_ID.fetch_add(1, Ordering::Relaxed),
            packet_id: 0,
            target_address: format_address(&target),
            address_buf: String::new(),
            fragments: std::collections::HashMap::new(),
        }))
    }

    /// Establishes the QUIC connection with TLS 1.3 and ALPN `h3`.
    ///
    /// When a cached session ticket allows it, the connection is returned
    /// before the handshake completes together with the [`ZeroRttAccepted`]
    /// future, so the auth request can travel as 0-RTT data. Without a
    /// ticket (or when the server has no early-data support) this is a plain
    /// 1-RTT connect and the third element is `None`.
    async fn open_connection(
        &self,
        endpoint: &Endpoint,
        trust: Trust,
    ) -> Result<(Connection, QuicEndpoint, Option<ZeroRttAccepted>), Hysteria2Error> {
        let mut address = tokio::net::lookup_host((endpoint.host.as_str(), endpoint.port))
            .await?
            .next()
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!(
                        "{}:{} resolved to no addresses",
                        endpoint.host, endpoint.port
                    ),
                )
            })?;
        if let Some(hopping) = &self.port_hopping {
            address.set_port(hopping.current(Instant::now()));
        }
        let bind = if address.is_ipv4() {
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
        } else {
            SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
        };
        // The QUIC socket must leave the tunnel, or its packets loop back
        // into our own TUN. It is wrapped rebindable (T225): a network
        // change swaps the inner socket under the live endpoint, so the
        // QUIC connection migrates instead of dying with the old IP.
        let rebindable = Arc::new(RebindableUdpSocket::bind_new(bind, self.protector.clone())?);
        let socket_for_registry = rebindable.clone();

        let crypto = self.client_config(trust)?;
        let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(crypto)
            .map_err(|error| Hysteria2Error::QuicConfig(error.to_string()))?;
        let mut client_config = quinn::ClientConfig::new(Arc::new(quic_crypto));
        client_config.transport_config(Arc::new(self.transport_config()?));

        let endpoint_socket: Arc<dyn quinn::AsyncUdpSocket> = match &self.obfs {
            Some(obfs) => Arc::new(ObfsUdpSocket::new_rebindable(rebindable, obfs.clone())),
            None => rebindable.clone(),
        };
        let quic_endpoint = QuicEndpoint::new_with_abstract_socket(
            self.endpoint_config(),
            None,
            endpoint_socket.clone(),
            Arc::new(quinn::TokioRuntime),
        )?;
        let server_name = server_name(endpoint, &self.tls)?;
        let connecting = match quic_endpoint.connect_with(client_config, address, &server_name) {
            Ok(connecting) => connecting,
            Err(error) => {
                self.on_connect_failure();
                return Err(error.into());
            }
        };
        let (connection, early) = match connecting.into_0rtt() {
            Ok((connection, accepted)) => (connection, Some(accepted)),
            Err(connecting) => match connecting.await {
                Ok(connection) => (connection, None),
                Err(error) => {
                    self.on_connect_failure();
                    return Err(error.into());
                }
            },
        };
        // Register only once the connection exists: a registry entry is
        // pruned as soon as its endpoint has no open connections, so a failed
        // or finished dial never pins its socket (and receive buffers).
        self.live_sockets
            .register(&socket_for_registry, quic_endpoint.clone(), endpoint_socket);
        Ok((connection, quic_endpoint, early))
    }

    /// Advances the port hop cursor after a failed connection attempt.
    fn on_connect_failure(&self) {
        if let Some(hopping) = &self.port_hopping {
            hopping.on_failure(Instant::now());
        }
    }

    /// QUIC transport parameters matching the hysteria reference
    /// (8 MB stream / 20 MB connection receive windows, 30 s idle timeout,
    /// 10 s keep-alive), plus the datagram space UDP relay needs (design §4.3)
    /// and the optional browser fingerprint / Brutal controller.
    ///
    /// [`quic_tuning`] applies the shared GSO/pacing/MTU tuning first; the
    /// fingerprint is applied last because its Initial packet size is part of
    /// the disguise and must win over the generic MTU.
    fn transport_config(&self) -> Result<TransportConfig, Hysteria2Error> {
        let mut transport = TransportConfig::default();
        let mut quic_endpoint = quinn::EndpointConfig::default();
        quic_tuning::apply_transport(&mut transport, self.obfs_overhead());
        let idle = IdleTimeout::try_from(IDLE_TIMEOUT)
            .map_err(|error| Hysteria2Error::Protocol(error.to_string()))?;
        transport.max_idle_timeout(Some(idle));
        transport.keep_alive_interval(Some(KEEP_ALIVE));
        transport.stream_receive_window(VarInt::from_u32(STREAM_RECEIVE_WINDOW));
        transport.receive_window(VarInt::from_u32(CONNECTION_RECEIVE_WINDOW));
        transport.datagram_receive_buffer_size(Some(1024 * 1024));
        transport.datagram_send_buffer_size(1024 * 1024);
        self.fingerprint.apply(&mut transport, &mut quic_endpoint);
        transport.congestion_controller_factory(self.congestion_factory());
        Ok(transport)
    }

    /// Endpoint parameters, which carry `max_udp_payload_size` and the
    /// QUIC-bit grease flag into the handshake.
    fn endpoint_config(&self) -> quinn::EndpointConfig {
        let mut endpoint = quinn::EndpointConfig::default();
        quic_tuning::apply_endpoint(&mut endpoint, self.obfs_overhead());
        self.fingerprint.apply_endpoint(&mut endpoint);
        endpoint
    }

    /// Bytes salamander adds to every datagram, which the QUIC payload has to
    /// leave free on the path MTU.
    fn obfs_overhead(&self) -> u16 {
        if self.obfs.is_some() {
            obfs::SALT_LEN as u16
        } else {
            0
        }
    }

    /// Congestion controller: Brutal when configured and usable, otherwise
    /// the BBR-like controller of [`super::quic_pacing`] (on by default), or
    /// the configured BBR/Cubic/NewReno when bbr-lite is turned off.
    fn congestion_factory(&self) -> Arc<dyn quinn::congestion::ControllerFactory + Send + Sync> {
        if let Some(brutal) = &self.brutal {
            if brutal.is_usable() {
                log::warn!(
                    "hysteria2: Brutal at {} Mbps is {}",
                    brutal.rate_mbps(),
                    BrutalConfig::AGGRESSIVE
                );
                return Arc::new(brutal.clone());
            }
            log::warn!("hysteria2: Brutal rate is zero, falling back to bbr-lite");
        }
        if self.bbr_lite {
            return Arc::new(super::quic_pacing::BbrLiteConfig::new(
                svwin_transport::pacing::PacingConfig::default(),
            ));
        }
        match self.congestion {
            Congestion::Cubic => Arc::new(quinn::congestion::CubicConfig::default()),
            Congestion::NewReno => Arc::new(quinn::congestion::NewRenoConfig::default()),
            Congestion::Bbr => Arc::new(quinn::congestion::BbrConfig::default()),
        }
    }

    /// rustls client configuration for QUIC; ALPN is always `h3`.
    fn client_config(&self, trust: Trust) -> Result<ClientConfig, Hysteria2Error> {
        use rustls::client::danger::ServerCertVerifier;
        let provider = crypto_provider();
        let builder = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])?;
        let verifier: Arc<dyn ServerCertVerifier> = match trust {
            Trust::Platform => platform_verifier()?,
            #[cfg(test)]
            Trust::Roots(roots) => {
                super::quic_session::root_verifier(&roots).map_err(Hysteria2Error::Protocol)?
            }
        };
        let mut config = builder
            .dangerous()
            .with_custom_certificate_verifier(verifier.clone())
            .with_no_client_auth();
        config.alpn_protocols = vec![ALPN_H3.to_vec()];
        let creds = no_client_auth();
        config.client_auth_cert_resolver = Arc::clone(&creds);
        // Register the exact verifier/creds allocations with the session
        // cache: a ticket reconstructed from disk after a restart carries
        // Weak pointers to them, which is what rustls' identity check
        // compares (T249).
        self.sessions.register_verifier(&verifier);
        self.sessions.register_creds(&creds);
        self.sessions.register_persist_alpn(&config.alpn_protocols);
        // 0-RTT: rustls only offers early data when asked, and the shared
        // cache is what lets a later connection resume the ticket this one
        // receives.
        config.enable_early_data = true;
        config.resumption = rustls::client::Resumption::store(self.sessions.clone());
        Ok(config)
    }

    /// Performs the auth exchange, using the 0-RTT stream when the server
    /// accepted early data and retrying over 1-RTT when it did not.
    ///
    /// Only the auth request is sent early: it is idempotent and a replay
    /// grants nothing a replayed password would not. The TCP request and the
    /// relayed bytes always wait for the auth response.
    async fn authenticate(
        &self,
        connection: &Connection,
        early: Option<ZeroRttAccepted>,
    ) -> Result<AuthInfo, Hysteria2Error> {
        if let Some(accepted) = early {
            let (result, accepted) = tokio::join!(self.authenticate_once(connection), accepted);
            if accepted {
                return result;
            }
            // Early data was rejected: the stream carries no server state,
            // so the auth request is simply sent again over 1-RTT.
        }
        self.authenticate_once(connection).await
    }

    /// Builds one `/auth` request with fresh random padding.
    fn auth_request(&self) -> Result<Vec<u8>, Hysteria2Error> {
        self.auth_request_with_padding(&random_padding(AUTH_PADDING)?)
    }

    /// Builds one `/auth` request with the given padding (tests pin it).
    fn auth_request_with_padding(&self, padding: &str) -> Result<Vec<u8>, Hysteria2Error> {
        let cc_rx = self.max_rx_bps.to_string();
        Ok(h3::encode_headers(&[
            (":method", "POST"),
            (":scheme", "https"),
            (":path", "/auth"),
            (":authority", "hysteria"),
            ("hysteria-auth", self.auth.expose()),
            ("hysteria-cc-rx", cc_rx.as_str()),
            ("hysteria-padding", padding),
        ])?)
    }

    /// Marks an auth request as used. The 0-RTT request is a one-time token:
    /// if the same bytes were ever sent twice (a retry that reused the early
    /// flight instead of rebuilding it), the second send is refused.
    fn authorize(&self, request: &[u8]) -> Result<(), Hysteria2Error> {
        if self.auth_tokens.consume(request) {
            Ok(())
        } else {
            Err(Hysteria2Error::Protocol(
                "replayed hysteria2 auth request".into(),
            ))
        }
    }

    /// One auth exchange on a fresh bidi stream, plus the best-effort
    /// HTTP/3 SETTINGS control stream.
    async fn authenticate_once(&self, connection: &Connection) -> Result<AuthInfo, Hysteria2Error> {
        // Best effort SETTINGS on the control stream: servers ignore a
        // missing control stream until they need QPACK state, but sending it
        // keeps us closer to a real HTTP/3 client.
        if let Ok(mut control) = connection.open_uni().await {
            let settings = h3::settings_stream()?;
            if tokio::io::AsyncWriteExt::write_all(&mut control, &settings)
                .await
                .is_ok()
            {
                let _ = control.finish();
            }
        }

        let (mut send, mut recv) = connection.open_bi().await?;
        let request = self.auth_request()?;
        self.authorize(&request)?;
        tokio::io::AsyncWriteExt::write_all(&mut send, &request).await?;
        send.finish().map_err(io::Error::from)?;

        let headers = h3::read_headers(&mut recv).await?;
        let status = headers
            .iter()
            .find(|(name, _)| name == ":status")
            .and_then(|(_, value)| value.parse::<u16>().ok())
            .ok_or_else(|| Hysteria2Error::Protocol("auth response has no :status".into()))?;
        if status != STATUS_AUTH_OK && status != STATUS_OK {
            return Err(Hysteria2Error::Auth { status });
        }
        let udp = headers
            .iter()
            .find(|(name, _)| name == "hysteria-udp")
            .is_some_and(|(_, value)| value.eq_ignore_ascii_case("true"));
        Ok(AuthInfo { udp })
    }

    /// Opens one bidirectional stream, sends `TCPRequest`, reads
    /// `TCPResponse` and returns the proxied duplex.
    async fn open_tcp(
        &self,
        connection: &Connection,
        quic_endpoint: QuicEndpoint,
        target: Target,
    ) -> Result<BoxedStream, Hysteria2Error> {
        let (mut send, mut recv) = connection.open_bi().await?;
        tokio::io::AsyncWriteExt::write_all(&mut send, &encode_tcp_request(&target)?).await?;

        let mut status = [0u8; 1];
        tokio::io::AsyncReadExt::read_exact(&mut recv, &mut status).await?;
        let message_len = h3::read_varint(&mut recv).await?;
        if message_len > MAX_MESSAGE_LEN {
            return Err(Hysteria2Error::Protocol(format!(
                "TCP response message too long: {message_len}"
            )));
        }
        let mut message = vec![0u8; message_len as usize];
        tokio::io::AsyncReadExt::read_exact(&mut recv, &mut message).await?;
        let padding_len = h3::read_varint(&mut recv).await?;
        if padding_len > MAX_PADDING_LEN {
            return Err(Hysteria2Error::Protocol(format!(
                "TCP response padding too long: {padding_len}"
            )));
        }
        skip(&mut recv, padding_len).await?;
        if status[0] != 0 {
            return Err(Hysteria2Error::Tcp(
                String::from_utf8_lossy(&message).into_owned(),
            ));
        }

        Ok(Box::new(Hysteria2Stream {
            send,
            recv,
            _connection: connection.clone(),
            _endpoint: quic_endpoint,
        }))
    }
}

impl Outbound for Hysteria2Outbound {
    fn connect<'a>(
        &'a self,
        target: Target,
    ) -> Pin<Box<dyn Future<Output = Result<BoxedStream, OutboundError>> + Send + 'a>> {
        Box::pin(async move {
            let endpoint = self
                .endpoint
                .as_ref()
                .ok_or(OutboundError::MissingEndpoint)?;
            self.connect_to(endpoint, target).await
        })
    }

    fn open_udp<'a>(&'a self, target: Target) -> super::OpenUdpFuture<'a> {
        Box::pin(async move {
            let endpoint = self
                .endpoint
                .as_ref()
                .ok_or(OutboundError::MissingEndpoint)?;
            self.open_udp_to(endpoint, target).await
        })
    }

    fn udp_endpoint_independent(&self) -> bool {
        // One session id is one server-side UDP socket and every message
        // carries its own destination: a full-cone mapping.
        true
    }

    fn rebind(&self) -> RebindStats {
        // Live QUIC connections migrate onto a fresh socket (T225);
        // finished ones are pruned by the registry.
        let (rebound, failures) = self.live_sockets.rebind_all();
        RebindStats {
            quic_sockets_rebound: rebound,
            quic_rebind_failures: failures,
            ..Default::default()
        }
    }
}

/// Capabilities the server reported in the auth response.
#[derive(Debug, Clone, Copy)]
struct AuthInfo {
    /// `Hysteria-UDP: true`: the server can relay UDP.
    udp: bool,
}

/// How TLS trusts the server certificate.
enum Trust {
    /// System/platform root store.
    Platform,
    /// Explicit roots, only used by host tests.
    #[cfg(test)]
    Roots(Vec<CertificateDer<'static>>),
}

/// Process-wide rustls provider (aws-lc-rs, ADR-0002).
fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    static PROVIDER: OnceLock<Arc<rustls::crypto::CryptoProvider>> = OnceLock::new();
    Arc::clone(PROVIDER.get_or_init(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider())))
}

/// Platform certificate verifier, cached across connections.
///
/// Only success is cached: loading the platform certificate store can fail
/// transiently (e.g. before the Android verifier is initialized) and a
/// permanent failure cache would break every later connection.
fn platform_verifier() -> Result<Arc<rustls_platform_verifier::Verifier>, Hysteria2Error> {
    static VERIFIER: OnceLock<Arc<rustls_platform_verifier::Verifier>> = OnceLock::new();
    if let Some(verifier) = VERIFIER.get() {
        return Ok(Arc::clone(verifier));
    }
    let verifier = Arc::new(
        rustls_platform_verifier::Verifier::new(crypto_provider()).map_err(|error| {
            Hysteria2Error::Protocol(format!(
                "platform certificate verifier unavailable: {error}"
            ))
        })?,
    );
    Ok(Arc::clone(VERIFIER.get_or_init(|| verifier)))
}

/// SNI and certificate name: the configured one, or the endpoint host.
///
/// An IP endpoint uses the IP as the certificate name (IP SAN); rustls sends
/// no SNI for an IP, so no domain is invented.
fn server_name(endpoint: &Endpoint, tls: &TlsClientOptions) -> Result<String, Hysteria2Error> {
    let name = tls
        .server_name
        .clone()
        .filter(|name| !name.trim().is_empty())
        .unwrap_or_else(|| endpoint.host.clone());
    ServerName::try_from(name.clone())
        .map_err(|error| Hysteria2Error::InvalidServerName(format!("{name}: {error}")))?;
    Ok(name)
}

/// One-time tokens of auth requests: a request stays remembered for ten
/// minutes (far longer than a 0-RTT retry) and 256 entries cover the
/// connections one connector makes in that window.
fn auth_tokens() -> Arc<OneTimeTokens> {
    Arc::new(OneTimeTokens::new(Duration::from_secs(600), 256))
}

/// Random padding string of a length drawn from `[range.0, range.1)`,
/// using hysteria's alphanumeric alphabet.
fn random_padding(range: (usize, usize)) -> Result<String, Hysteria2Error> {
    const CHARS: &[u8; 62] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let mut length = [0u8; 2];
    getrandom::fill(&mut length)?;
    let span = range.1 - range.0;
    let len = range.0 + usize::from(u16::from_le_bytes(length)) % span;
    let mut raw = vec![0u8; len];
    getrandom::fill(&mut raw)?;
    Ok(raw
        .into_iter()
        .map(|byte| char::from(CHARS[usize::from(byte) % CHARS.len()]))
        .collect())
}

/// Formats the target as Hysteria's `host:port` address string.
fn format_address(target: &Target) -> String {
    let mut address = String::with_capacity(24);
    format_address_into(target, &mut address);
    address
}

/// Appends Hysteria's `host:port` address string (IPv6 in brackets) to `out`.
fn format_address_into(target: &Target, out: &mut String) {
    use std::fmt::Write as _;
    let _ = match &target.address {
        VlessAddress::Domain(domain) => write!(out, "{domain}:{}", target.port),
        VlessAddress::Ipv4(ip) => write!(out, "{ip}:{}", target.port),
        VlessAddress::Ipv6(ip) => write!(out, "[{ip}]:{}", target.port),
    };
}

/// Encodes the `TCPRequest` message:
/// `0x401 | address length | address | padding length | padding`.
fn encode_tcp_request(target: &Target) -> Result<Vec<u8>, Hysteria2Error> {
    let address = format_address(target);
    if address.len() > MAX_ADDRESS_LEN {
        return Err(Hysteria2Error::Protocol(format!(
            "address too long: {} bytes",
            address.len()
        )));
    }
    let padding = random_padding(TCP_REQUEST_PADDING)?;
    let mut out = Vec::with_capacity(address.len() + padding.len() + 8);
    h3::write_varint(TCP_REQUEST_ID, &mut out)?;
    h3::write_varint(address.len() as u64, &mut out)?;
    out.extend_from_slice(address.as_bytes());
    h3::write_varint(padding.len() as u64, &mut out)?;
    out.extend_from_slice(padding.as_bytes());
    Ok(out)
}

/// Discards exactly `len` bytes from `recv`.
async fn skip(recv: &mut quinn::RecvStream, mut len: u64) -> Result<(), Hysteria2Error> {
    let mut buf = [0u8; 256];
    while len > 0 {
        let chunk = len.min(buf.len() as u64) as usize;
        tokio::io::AsyncReadExt::read_exact(recv, &mut buf[..chunk]).await?;
        len -= chunk as u64;
    }
    Ok(())
}

/// One decoded Hysteria2 `UDPMessage`:
/// `session id | packet id | fragment id | fragment count | address | payload`.
#[derive(Debug)]
struct UdpMessage<'a> {
    session_id: u32,
    packet_id: u16,
    fragment_id: u8,
    fragment_count: u8,
    /// Source address string (`host:port`) as sent by the server.
    address: &'a str,
    /// Offset of the payload inside the received datagram, so an
    /// unfragmented payload can be handed out as a slice of the original
    /// `Bytes` instead of being copied.
    payload_offset: usize,
}

/// Parses Hysteria's `host:port` address string into a target.
///
/// IP forms (`1.2.3.4:53`, `[::1]:53`) go through [`SocketAddr`]; anything
/// else is a domain name resolved by the proxy server.
fn parse_address(address: &str) -> Option<Target> {
    if let Ok(socket) = address.parse::<SocketAddr>() {
        return Some(Target {
            address: match socket.ip() {
                IpAddr::V4(ip) => VlessAddress::Ipv4(ip),
                IpAddr::V6(ip) => VlessAddress::Ipv6(ip),
            },
            port: socket.port(),
        });
    }
    let (host, port) = address.rsplit_once(':')?;
    let port = port.parse::<u16>().ok()?;
    if host.is_empty() {
        return None;
    }
    Some(Target {
        address: VlessAddress::Domain(host.into()),
        port,
    })
}

/// Encodes one `UDPMessage`.
fn encode_udp_message(
    session_id: u32,
    packet_id: u16,
    fragment_id: u8,
    fragment_count: u8,
    address: &str,
    payload: &[u8],
) -> Result<Vec<u8>, Hysteria2Error> {
    let mut out = Vec::with_capacity(
        UDP_HEADER_LEN + h3::varint_len(address.len() as u64) + address.len() + payload.len(),
    );
    out.extend_from_slice(&session_id.to_be_bytes());
    out.extend_from_slice(&packet_id.to_be_bytes());
    out.push(fragment_id);
    out.push(fragment_count);
    h3::write_varint(address.len() as u64, &mut out)?;
    out.extend_from_slice(address.as_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// Decodes one `UDPMessage`, returning its address string and payload.
fn decode_udp_message(data: &[u8]) -> Result<UdpMessage<'_>, Hysteria2Error> {
    let header = data.get(..UDP_HEADER_LEN).ok_or_else(|| {
        Hysteria2Error::Protocol(format!("truncated UDP message: {} bytes", data.len()))
    })?;
    let session_id = u32::from_be_bytes([header[0], header[1], header[2], header[3]]);
    let packet_id = u16::from_be_bytes([header[4], header[5]]);
    let fragment_id = header[6];
    let fragment_count = header[7];
    let mut pos = UDP_HEADER_LEN;
    let address_len = h3::decode_varint(data, &mut pos)?;
    if address_len == 0 || address_len > MAX_ADDRESS_LEN as u64 {
        return Err(Hysteria2Error::Protocol(format!(
            "invalid UDP address length: {address_len}"
        )));
    }
    let address_len = usize::try_from(address_len)
        .map_err(|_| Hysteria2Error::Protocol("UDP address length overflow".into()))?;
    let payload_start = pos
        .checked_add(address_len)
        .ok_or_else(|| Hysteria2Error::Protocol("UDP address length overflow".into()))?;
    if payload_start > data.len() {
        return Err(Hysteria2Error::Protocol("truncated UDP address".into()));
    }
    let address = std::str::from_utf8(&data[pos..payload_start])
        .map_err(|_| Hysteria2Error::Protocol("UDP address is not UTF-8".into()))?;
    Ok(UdpMessage {
        session_id,
        packet_id,
        fragment_id,
        fragment_count,
        address,
        payload_offset: payload_start,
    })
}

/// Reassembles one fragmented UDP packet.
struct UdpFragments {
    total: u8,
    received: u8,
    parts: Vec<Option<Bytes>>,
    /// Source address carried by the first fragment.
    address: Option<Target>,
}

impl UdpFragments {
    fn new(total: u8) -> Self {
        Self {
            total,
            received: 0,
            parts: vec![None; usize::from(total)],
            address: None,
        }
    }

    /// Stores one fragment; returns the payload when every fragment arrived.
    fn push(&mut self, id: u8, payload: Bytes) -> Option<Bytes> {
        let slot = self.parts.get_mut(usize::from(id))?;
        if slot.is_some() {
            return None;
        }
        *slot = Some(payload);
        self.received = self.received.saturating_add(1);
        if self.received != self.total {
            return None;
        }
        let mut joined = Vec::new();
        for part in &mut self.parts {
            joined.extend_from_slice(part.take()?.as_ref());
        }
        Some(Bytes::from(joined))
    }
}

/// UDP relay session over one Hysteria2 connection.
///
/// One session id maps to one server-side UDP socket; the server stamps
/// replies with the same id, so a session only accepts its own datagrams.
pub struct Hysteria2UdpSession {
    connection: Connection,
    _endpoint: QuicEndpoint,
    session_id: u32,
    packet_id: u16,
    /// `host:port` of the session target, formatted once instead of per
    /// datagram.
    target_address: String,
    /// Reused address string of `send_to`.
    address_buf: String,
    fragments: std::collections::HashMap<u16, UdpFragments>,
}

/// Encodes `payload` as one or more `UDPMessage` fragments that fit the
/// connection's datagram size and sends them.
fn send_datagrams(
    connection: &Connection,
    session_id: u32,
    packet_id: &mut u16,
    address: &str,
    payload: &[u8],
) -> Result<(), Hysteria2Error> {
    if payload.len() > MAX_UDP_SIZE {
        return Err(Hysteria2Error::Protocol(format!(
            "UDP payload too large: {} bytes (maximum {MAX_UDP_SIZE})",
            payload.len()
        )));
    }
    let max = connection
        .max_datagram_size()
        .ok_or_else(|| Hysteria2Error::Protocol("server does not accept QUIC datagrams".into()))?;
    let header = UDP_HEADER_LEN + h3::varint_len(address.len() as u64) + address.len();
    let budget = max.saturating_sub(header).max(1);
    let total = payload.len().div_ceil(budget).max(1);
    let total = u8::try_from(total)
        .map_err(|_| Hysteria2Error::Protocol("UDP packet needs too many fragments".into()))?;
    let id = *packet_id;
    *packet_id = id.wrapping_add(1);

    let mut offset = 0;
    for fragment_id in 0..total {
        let end = (offset + budget).min(payload.len());
        let chunk = payload.get(offset..end).unwrap_or_default();
        let encoded = encode_udp_message(session_id, id, fragment_id, total, address, chunk)?;
        connection.send_datagram(Bytes::from(encoded))?;
        offset = end;
    }
    Ok(())
}

impl Hysteria2UdpSession {
    /// Feeds one decoded message into the fragment table; returns the
    /// reassembled payload with the source address of its first fragment.
    fn accept(
        &mut self,
        message: UdpMessage<'_>,
        data: &Bytes,
    ) -> Result<Option<(Option<Target>, Bytes)>, Hysteria2Error> {
        let address = parse_address(message.address);
        if message.fragment_count <= 1 {
            if message.fragment_id != 0 {
                return Err(Hysteria2Error::Protocol(format!(
                    "unfragmented UDP message with fragment id {}",
                    message.fragment_id
                )));
            }
            return Ok(Some((address, data.slice(message.payload_offset..))));
        }
        if message.fragment_id >= message.fragment_count {
            return Err(Hysteria2Error::Protocol(format!(
                "UDP fragment {} of {}",
                message.fragment_id, message.fragment_count
            )));
        }
        if self.fragments.len() >= MAX_PENDING_FRAGMENTS
            && !self.fragments.contains_key(&message.packet_id)
        {
            self.fragments.clear();
        }
        let entry = self
            .fragments
            .entry(message.packet_id)
            .or_insert_with(|| UdpFragments::new(message.fragment_count));
        if entry.total != message.fragment_count {
            return Err(Hysteria2Error::Protocol(
                "UDP fragment count changed".into(),
            ));
        }
        if message.fragment_id == 0 {
            entry.address = address;
        }
        let assembled = entry.push(message.fragment_id, data.slice(message.payload_offset..));
        let Some(payload) = assembled else {
            return Ok(None);
        };
        let address = self
            .fragments
            .remove(&message.packet_id)
            .and_then(|entry| entry.address);
        Ok(Some((address, payload)))
    }

    /// Reads one complete relayed payload and its source address (`None`
    /// when the server sent an address that does not parse).
    async fn next_payload(&mut self) -> Result<(Option<Target>, Bytes), OutboundError> {
        loop {
            let data = self
                .connection
                .read_datagram()
                .await
                .map_err(Hysteria2Error::from)?;
            let message = decode_udp_message(&data)?;
            if message.session_id != self.session_id {
                continue;
            }
            if let Some(done) = self.accept(message, &data)? {
                return Ok(done);
            }
        }
    }
}

impl UdpSession for Hysteria2UdpSession {
    fn send<'a>(
        &'a mut self,
        payload: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<(), OutboundError>> + Send + 'a>> {
        Box::pin(async move {
            send_datagrams(
                &self.connection,
                self.session_id,
                &mut self.packet_id,
                &self.target_address,
                payload,
            )?;
            Ok(())
        })
    }

    /// One boxed future for the whole burst instead of one per datagram (the
    /// default implementation re-enters `send`, boxing each datagram), and
    /// no re-borrow of the session state between them.
    fn send_batch<'a>(
        &'a mut self,
        payloads: &'a [Bytes],
    ) -> Pin<Box<dyn Future<Output = Result<(), OutboundError>> + Send + 'a>> {
        Box::pin(async move {
            for payload in payloads {
                send_datagrams(
                    &self.connection,
                    self.session_id,
                    &mut self.packet_id,
                    &self.target_address,
                    payload,
                )?;
            }
            Ok(())
        })
    }

    fn recv(&mut self) -> Pin<Box<dyn Future<Output = Result<Bytes, OutboundError>> + Send + '_>> {
        Box::pin(async move {
            let (_, payload) = self.next_payload().await?;
            Ok(payload)
        })
    }

    fn multi_destination(&self) -> bool {
        true
    }

    fn send_to<'a>(
        &'a mut self,
        target: &'a Target,
        payload: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<(), OutboundError>> + Send + 'a>> {
        Box::pin(async move {
            let mut address = std::mem::take(&mut self.address_buf);
            address.clear();
            format_address_into(target, &mut address);
            let result = send_datagrams(
                &self.connection,
                self.session_id,
                &mut self.packet_id,
                &address,
                payload,
            );
            self.address_buf = address;
            result?;
            Ok(())
        })
    }

    fn recv_from(
        &mut self,
    ) -> Pin<Box<dyn Future<Output = Result<(Target, Bytes), OutboundError>> + Send + '_>> {
        Box::pin(async move {
            loop {
                let (address, payload) = self.next_payload().await?;
                let Some(target) = address else {
                    log::debug!("hysteria2 udp reply with unparsable address dropped");
                    continue;
                };
                return Ok((target, payload));
            }
        })
    }
}

/// Duplex byte stream over one QUIC bidirectional stream.
///
/// Holds the connection and endpoint handles so the QUIC state outlives the
/// stream object even if the connector is dropped.
pub struct Hysteria2Stream {
    send: SendStream,
    recv: quinn::RecvStream,
    _connection: Connection,
    _endpoint: QuicEndpoint,
}

impl AsyncRead for Hysteria2Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for Hysteria2Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        tokio::io::AsyncWrite::poll_write(Pin::new(&mut self.send), cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        tokio::io::AsyncWrite::poll_flush(Pin::new(&mut self.send), cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        tokio::io::AsyncWrite::poll_shutdown(Pin::new(&mut self.send), cx)
    }
}
