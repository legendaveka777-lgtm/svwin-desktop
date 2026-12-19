//! TUIC v5 outbound over QUIC (design §3.7, §4.3).
//!
//! Wire format follows the TUIC protocol specification
//! (<https://github.com/tuic-protocol/tuic/blob/master/SPEC.md>):
//!
//! 1. QUIC (RFC 9000) with TLS 1.3; ALPN `h3` by default.
//! 2. Auth: a unidirectional stream carries
//!    `Authenticate { version 5, uuid[16], token[32] }`. The token is the
//!    RFC 5705 TLS exporter with `label = uuid bytes` and
//!    `context = password bytes`.
//! 3. TCP: one bidirectional stream per connection carrying
//!    `Connect { version 5, address }`; the rest of the stream is the proxied
//!    byte flow (the server never sends a response header).
//! 4. UDP: `Packet` commands either in QUIC datagrams (`native`) or on
//!    unidirectional streams (`quic`), with a 16-bit associate id that syncs
//!    one server-side UDP socket per session.
//!
//! Each call opens its own QUIC connection: connection reuse across streams
//! is a throughput optimisation that needs a shared session owner, not a
//! protocol requirement.
//!
//! `Heartbeat` datagrams are sent every 10 s while a relay object lives, and a
//! QUIC PING keep-alive runs in parallel.
//!
//! 0-RTT: a process-wide TLS session cache, persisted to disk (T249),
//! resumes the previous handshake (`DialEarly` in the reference), including
//! after a restart. TUIC auth cannot travel as early data: its token is a
//! TLS exporter that only exists once the handshake completes, so the
//! connection is established with 0-RTT keys but auth runs on 1-RTT.
//!
//! Not implemented yet: shared connections across streams.
//! `docs/parity-quic.md` records every deliberate divergence from the
//! reference implementation.

#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use quinn::{
    Connection, Endpoint as QuicEndpoint, IdleTimeout, RecvStream, SendStream, TransportConfig,
    VarInt, ZeroRttAccepted,
};
use rustls::ClientConfig;
#[cfg(test)]
use rustls::pki_types::CertificateDer;
use rustls::pki_types::ServerName;
use svwin_proto::config::{Congestion, Endpoint, SecretString, UdpRelayMode};
use svwin_proto::vless::VlessAddress;
use svwin_transport::protect::{ProtectError, SharedProtector};
use svwin_transport::tls::TlsClientOptions;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::task::JoinHandle;
use uuid::Uuid;

use super::RebindStats;
use super::quic_rebind::{LiveSocketRegistry, RebindableUdpSocket};
use super::quic_replay::OneTimeTokens;
use super::quic_session::{SessionCache, no_client_auth, tuic_session_cache};
use super::quic_tuning;
use super::{BoxedStream, OpenUdpFuture, Outbound, OutboundError, Target, UdpSession};

/// Default ALPN when the TLS options do not name one: TUIC masquerades as
/// HTTP/3 (mihomo uses `h3` as its default too).
pub const ALPN_H3: &[u8] = b"h3";

/// Default deadline for QUIC connect, auth and the stream request.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// QUIC idle timeout (quic-go default, used by the TUIC reference).
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
/// QUIC keep-alive. The TUIC reference relies on its 10 s application
/// heartbeat instead; a QUIC PING is sent as well so a server that ignores
/// heartbeat datagrams still does not drop an idle relay.
const KEEP_ALIVE: Duration = Duration::from_secs(10);
/// Stream receive window (quic-go default maximum).
const STREAM_RECEIVE_WINDOW: u32 = 6 * 1024 * 1024;
/// Connection receive window (quic-go default maximum).
const CONNECTION_RECEIVE_WINDOW: u32 = 15 * 1024 * 1024;
/// Uni streams allowed from the server. UDP relay mode `quic` uses one
/// unidirectional stream per packet; the reference sets `1 << 60` because
/// quic-go allocates stream state lazily. quinn preallocates every allowed
/// stream when the connection starts, so the same value would loop forever:
/// 1024 covers a UDP relay burst while keeping the allocation bounded
/// (documented in `docs/parity-quic.md`).
const MAX_INCOMING_UNI_STREAMS: u64 = 1024;
/// Application heartbeat interval, matching the TUIC reference default.
fn heartbeat_interval() -> Duration {
    if cfg!(test) {
        // Keep the heartbeat test fast; production uses the reference value.
        Duration::from_millis(100)
    } else {
        Duration::from_secs(10)
    }
}

/// TUIC protocol version.
const VERSION: u8 = 5;

const CMD_AUTHENTICATE: u8 = 0x00;
const CMD_CONNECT: u8 = 0x01;
const CMD_PACKET: u8 = 0x02;
const CMD_DISSOCIATE: u8 = 0x03;
const CMD_HEARTBEAT: u8 = 0x04;

/// QUIC application error code the auth failure closes with (spec §Error
/// Handling leaves the code implementation-defined; we and the mock use 1).
const AUTH_FAILED_CODE: u32 = 1;

/// `version` + `command` + `uuid[16]` + `token[32]`.
const AUTHENTICATE_LEN: usize = 2 + 16 + 32;
/// `version` + `command` + assoc[2] + packet[2] + frag_total[1] + frag_id[1]
/// + size[2].
const PACKET_HEADER_LEN: usize = 2 + 2 + 2 + 1 + 1 + 2;
/// Upper bound for one `Packet` command: a UDP payload is at most 65535
/// bytes, plus the header and an address.
const MAX_PACKET_LEN: usize = 65_535 + 512;
/// Pending fragmented packets kept per session before the table is dropped.
const MAX_PENDING_FRAGMENTS: usize = 64;

/// Address type tags of the TUIC `Address` field.
const ADDR_NONE: u8 = 0xff;
const ADDR_DOMAIN: u8 = 0x00;
const ADDR_IPV4: u8 = 0x01;
const ADDR_IPV6: u8 = 0x02;

/// Associate ids are unique per QUIC connection; a process-wide counter is
/// enough because every session owns its connection.
static NEXT_ASSOC_ID: AtomicU16 = AtomicU16::new(1);

/// TUIC connection settings.
#[derive(Clone, Debug)]
pub struct TuicConfig {
    /// Proxy server address.
    pub endpoint: Endpoint,
    /// Client UUID, also the exporter label.
    pub uuid: Uuid,
    /// Client password, also the exporter context.
    pub password: SecretString,
    /// QUIC congestion control.
    pub congestion: Congestion,
    /// UDP relay mode (`native` datagrams or `quic` streams).
    pub udp_relay_mode: UdpRelayMode,
    /// TLS parameters; ALPN defaults to `h3`.
    pub tls: TlsClientOptions,
}

/// Errors of the TUIC outbound.
#[derive(Debug, Error)]
pub enum TuicError {
    /// Socket or stream I/O failure.
    #[error("tuic I/O error: {0}")]
    Io(#[from] io::Error),
    /// The QUIC socket could not be excluded from the VPN tunnel.
    #[error("tuic socket protection failed: {0}")]
    Protect(#[from] ProtectError),
    /// The QUIC connection failed after the handshake started.
    #[error("tuic QUIC connection failed: {0}")]
    Connection(#[from] quinn::ConnectionError),
    /// The QUIC handshake could not even be started.
    #[error("tuic QUIC connect failed: {0}")]
    Connect(#[from] quinn::ConnectError),
    /// TLS configuration or certificate error.
    #[error("tuic TLS error: {0}")]
    Tls(#[from] rustls::Error),
    /// rustls could not build a QUIC-compatible configuration.
    #[error("tuic QUIC TLS configuration failed: {0}")]
    QuicConfig(String),
    /// The configured server name cannot be used for SNI.
    #[error("invalid tuic server name: {0}")]
    InvalidServerName(String),
    /// The TLS exporter is unavailable on this connection.
    #[error("tuic TLS exporter failed: {0}")]
    Exporter(String),
    /// The server rejected the credentials.
    #[error("tuic authentication failed")]
    Auth,
    /// The server sent something the protocol does not allow.
    #[error("tuic protocol error: {0}")]
    Protocol(String),
    /// A QUIC datagram could not be sent.
    #[error("tuic datagram error: {0}")]
    Datagram(#[from] quinn::SendDatagramError),
}

/// TUIC outbound connector.
#[derive(Clone, Debug)]
pub struct TuicOutbound {
    endpoint: Option<Endpoint>,
    uuid: Uuid,
    password: SecretString,
    congestion: Congestion,
    udp_relay_mode: UdpRelayMode,
    tls: TlsClientOptions,
    /// Use the BBR-like controller of [`super::quic_pacing`] instead of the
    /// configured [`Congestion`]. On by default.
    bbr_lite: bool,
    protector: SharedProtector,
    sessions: Arc<SessionCache>,
    /// One-time tokens of the exporter auth tokens this connector has sent:
    /// the same token is never authenticated twice.
    auth_tokens: Arc<OneTimeTokens>,
    /// Live connection sockets, reopened in place on a network change
    /// (T225 connection migration).
    live_sockets: Arc<LiveSocketRegistry>,
}

impl TuicOutbound {
    /// Creates a connector from parsed settings, bound to its server.
    pub fn from_config(config: TuicConfig, protector: SharedProtector) -> Self {
        Self {
            endpoint: Some(config.endpoint),
            uuid: config.uuid,
            password: config.password,
            congestion: config.congestion,
            udp_relay_mode: config.udp_relay_mode,
            tls: config.tls,
            bbr_lite: true,
            protector,
            sessions: tuic_session_cache(),
            auth_tokens: auth_tokens(),
            live_sockets: Arc::new(LiveSocketRegistry::new()),
        }
    }

    /// Creates a connector that is not bound to a server endpoint.
    pub fn new(
        uuid: Uuid,
        password: SecretString,
        congestion: Congestion,
        udp_relay_mode: UdpRelayMode,
        tls: TlsClientOptions,
        protector: SharedProtector,
    ) -> Self {
        Self {
            endpoint: None,
            uuid,
            password,
            congestion,
            udp_relay_mode,
            tls,
            bbr_lite: true,
            protector,
            sessions: tuic_session_cache(),
            auth_tokens: auth_tokens(),
            live_sockets: Arc::new(LiveSocketRegistry::new()),
        }
    }

    /// Test-only: uses a private session cache instead of the process-wide
    /// one, so 0-RTT tests do not share tickets across tests.
    #[cfg(test)]
    pub(crate) fn with_session_cache(mut self, sessions: Arc<SessionCache>) -> Self {
        self.sessions = sessions;
        self
    }

    /// Uses the BBR-like controller ([`super::quic_pacing`]) instead of the
    /// configured [`Congestion`]. On by default.
    #[must_use]
    pub fn with_bbr_lite(mut self, enabled: bool) -> Self {
        self.bbr_lite = enabled;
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
            Err(_) => Err(OutboundError::Timeout(timeout)),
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
            Err(_) => Err(OutboundError::Timeout(timeout)),
        }
    }

    async fn connect_inner(
        &self,
        endpoint: &Endpoint,
        target: Target,
        trust: Trust,
    ) -> Result<BoxedStream, OutboundError> {
        let (connection, quic_endpoint, early) = self.open_connection(endpoint, trust).await?;
        if let Err(error) = self.authenticate(&connection, early).await {
            return Err(auth_error(&connection, error).into());
        }
        match self.open_tcp(&connection, quic_endpoint, target).await {
            Ok(stream) => Ok(stream),
            Err(error) => Err(auth_error(&connection, error).into()),
        }
    }

    async fn open_udp_inner(
        &self,
        endpoint: &Endpoint,
        target: Target,
        trust: Trust,
    ) -> Result<Box<dyn UdpSession>, OutboundError> {
        let (connection, quic_endpoint, early) = self.open_connection(endpoint, trust).await?;
        if let Err(error) = self.authenticate(&connection, early).await {
            return Err(auth_error(&connection, error).into());
        }
        let assoc_id = NEXT_ASSOC_ID.fetch_add(1, Ordering::Relaxed);
        let heartbeat = spawn_heartbeat(&connection);
        Ok(Box::new(TuicUdpSession {
            connection,
            _endpoint: quic_endpoint,
            assoc_id,
            packet_id: 0,
            target,
            mode: self.udp_relay_mode,
            fragments: HashMap::new(),
            heartbeat,
        }))
    }

    /// Establishes the QUIC connection with TLS 1.3 and the configured ALPN.
    ///
    /// A cached session ticket turns this into a 0-RTT connect: the
    /// connection is returned before the handshake completes together with
    /// the [`ZeroRttAccepted`] future. TUIC cannot put auth in 0-RTT (its
    /// token is a TLS exporter that only exists after the handshake), but
    /// resumption skips the certificate flight and the auth stream is opened
    /// as soon as the handshake finishes.
    async fn open_connection(
        &self,
        endpoint: &Endpoint,
        trust: Trust,
    ) -> Result<(Connection, QuicEndpoint, Option<ZeroRttAccepted>), TuicError> {
        let address = tokio::net::lookup_host((endpoint.host.as_str(), endpoint.port))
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
            .map_err(|error| TuicError::QuicConfig(error.to_string()))?;
        let mut client_config = quinn::ClientConfig::new(Arc::new(quic_crypto));
        client_config.transport_config(Arc::new(self.transport_config()?));

        let endpoint_socket: Arc<dyn quinn::AsyncUdpSocket> = rebindable.clone();
        let quic_endpoint = QuicEndpoint::new_with_abstract_socket(
            self.endpoint_config(),
            None,
            endpoint_socket.clone(),
            Arc::new(quinn::TokioRuntime),
        )?;
        let server_name = server_name(endpoint, &self.tls)?;
        let connecting = quic_endpoint.connect_with(client_config, address, &server_name)?;
        let (connection, early) = match connecting.into_0rtt() {
            Ok((connection, accepted)) => (connection, Some(accepted)),
            Err(connecting) => (connecting.await?, None),
        };
        // Register only once the connection exists: a registry entry is
        // pruned as soon as its endpoint has no open connections, so a failed
        // or finished dial never pins its socket (and receive buffers).
        self.live_sockets
            .register(&socket_for_registry, quic_endpoint.clone(), endpoint_socket);
        Ok((connection, quic_endpoint, early))
    }

    /// QUIC transport parameters: idle timeout, keepalive, receive windows,
    /// datagram space and the configured congestion controller (design §4.3),
    /// plus the shared GSO/pacing/MTU tuning ([`quic_tuning`]).
    fn transport_config(&self) -> Result<TransportConfig, TuicError> {
        let mut transport = TransportConfig::default();
        quic_tuning::apply_transport(&mut transport, 0);
        let idle = IdleTimeout::try_from(IDLE_TIMEOUT)
            .map_err(|error| TuicError::Protocol(error.to_string()))?;
        transport.max_idle_timeout(Some(idle));
        transport.keep_alive_interval(Some(KEEP_ALIVE));
        transport.stream_receive_window(VarInt::from_u32(STREAM_RECEIVE_WINDOW));
        transport.receive_window(VarInt::from_u32(CONNECTION_RECEIVE_WINDOW));
        transport.max_concurrent_uni_streams(
            VarInt::from_u64(MAX_INCOMING_UNI_STREAMS).expect("stream limit fits a QUIC varint"),
        );
        transport.datagram_receive_buffer_size(Some(1024 * 1024));
        transport.datagram_send_buffer_size(1024 * 1024);
        transport.congestion_controller_factory(self.congestion_factory());
        Ok(transport)
    }

    /// Congestion controller: the BBR-like controller of
    /// [`super::quic_pacing`] by default, else the configured [`Congestion`].
    fn congestion_factory(&self) -> Arc<dyn quinn::congestion::ControllerFactory + Send + Sync> {
        if self.bbr_lite {
            Arc::new(super::quic_pacing::BbrLiteConfig::new(
                svwin_transport::pacing::PacingConfig::default(),
            ))
        } else {
            match self.congestion {
                Congestion::Cubic => Arc::new(quinn::congestion::CubicConfig::default()),
                Congestion::NewReno => Arc::new(quinn::congestion::NewRenoConfig::default()),
                Congestion::Bbr => Arc::new(quinn::congestion::BbrConfig::default()),
            }
        }
    }

    /// Endpoint parameters carrying the tuned `max_udp_payload_size`.
    fn endpoint_config(&self) -> quinn::EndpointConfig {
        let mut endpoint = quinn::EndpointConfig::default();
        quic_tuning::apply_endpoint(&mut endpoint, 0);
        endpoint
    }

    /// rustls client configuration for QUIC; ALPN defaults to `h3`.
    fn client_config(&self, trust: Trust) -> Result<ClientConfig, TuicError> {
        use rustls::client::danger::ServerCertVerifier;
        let provider = crypto_provider();
        let builder = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])?;
        let verifier: Arc<dyn ServerCertVerifier> = match trust {
            Trust::Platform => platform_verifier()?,
            #[cfg(test)]
            Trust::Roots(roots) => {
                super::quic_session::root_verifier(&roots).map_err(TuicError::Protocol)?
            }
        };
        let mut config = builder
            .dangerous()
            .with_custom_certificate_verifier(verifier.clone())
            .with_no_client_auth();
        config.alpn_protocols = if self.tls.alpn.is_empty() {
            vec![ALPN_H3.to_vec()]
        } else {
            self.tls.alpn.clone()
        };
        let creds = no_client_auth();
        config.client_auth_cert_resolver = Arc::clone(&creds);
        // Register the exact verifier/creds allocations and the ALPN list
        // with the session cache: tickets reconstructed from disk after a
        // restart are bound to all three (T249).
        self.sessions.register_verifier(&verifier);
        self.sessions.register_creds(&creds);
        self.sessions.register_persist_alpn(&config.alpn_protocols);
        // 0-RTT: offer early data when a cached ticket allows it, and share
        // the single-use tickets across connections.
        config.enable_early_data = true;
        config.resumption = rustls::client::Resumption::store(self.sessions.clone());
        Ok(config)
    }

    /// Marks an exporter auth token as used. Every handshake exports a fresh
    /// token, so seeing one twice means it was replayed; a replay is never
    /// sent.
    fn authorize(&self, token: &[u8; 32]) -> Result<(), TuicError> {
        if self.auth_tokens.consume(token) {
            Ok(())
        } else {
            Err(TuicError::Protocol("replayed tuic auth token".into()))
        }
    }

    /// Sends the `Authenticate` command on a unidirectional stream.
    ///
    /// The token is a TLS exporter, so it only exists once the handshake is
    /// complete: with 0-RTT we wait for the handshake result first (accepted
    /// or rejected, the connection is usable either way) and then send auth
    /// over 1-RTT. No application data is replayed.
    async fn authenticate(
        &self,
        connection: &Connection,
        early: Option<ZeroRttAccepted>,
    ) -> Result<(), TuicError> {
        if let Some(accepted) = early {
            let _accepted = accepted.await;
        }
        let mut token = [0u8; 32];
        connection
            .export_keying_material(
                &mut token,
                self.uuid.as_bytes(),
                self.password.expose().as_bytes(),
            )
            .map_err(|error| TuicError::Exporter(format!("{error:?}")))?;
        self.authorize(&token)?;

        let request = authenticate_request(self.uuid, &token);
        let mut send = connection.open_uni().await?;
        tokio::io::AsyncWriteExt::write_all(&mut send, &request).await?;
        send.finish().map_err(io::Error::from)?;
        Ok(())
    }

    /// Opens one bidirectional stream, sends `Connect` and returns the
    /// proxied duplex. The server never answers the command itself.
    async fn open_tcp(
        &self,
        connection: &Connection,
        quic_endpoint: QuicEndpoint,
        target: Target,
    ) -> Result<BoxedStream, TuicError> {
        let mut request = Vec::with_capacity(2 + 1 + 1 + 16 + 2);
        request.push(VERSION);
        request.push(CMD_CONNECT);
        encode_address(&target, &mut request)?;

        let (mut send, recv) = connection.open_bi().await?;
        tokio::io::AsyncWriteExt::write_all(&mut send, &request).await?;
        let heartbeat = spawn_heartbeat(connection);
        Ok(Box::new(TuicStream {
            send,
            recv,
            heartbeat,
            _connection: connection.clone(),
            _endpoint: quic_endpoint,
        }))
    }
}

/// Sends the TUIC `Heartbeat` command datagram every
/// [`heartbeat_interval`] until the relay object is dropped or the
/// connection stops accepting datagrams.
fn spawn_heartbeat(connection: &Connection) -> JoinHandle<()> {
    let connection = connection.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(heartbeat_interval()).await;
            if connection
                .send_datagram(Bytes::from_static(&[VERSION, CMD_HEARTBEAT]))
                .is_err()
            {
                return;
            }
        }
    })
}

impl Outbound for TuicOutbound {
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

    fn open_udp<'a>(&'a self, target: Target) -> OpenUdpFuture<'a> {
        Box::pin(async move {
            let endpoint = self
                .endpoint
                .as_ref()
                .ok_or(OutboundError::MissingEndpoint)?;
            self.open_udp_to(endpoint, target).await
        })
    }

    fn udp_endpoint_independent(&self) -> bool {
        // One `assoc_id` per session is one server-side UDP socket, and every
        // packet carries its own destination: a full-cone mapping.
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

/// One-time tokens of exporter auth tokens: ten minutes and 256 entries
/// cover the connections one connector makes while a replay could matter.
fn auth_tokens() -> Arc<OneTimeTokens> {
    Arc::new(OneTimeTokens::new(Duration::from_secs(600), 256))
}

/// Maps a transport error caused by the server's auth rejection to
/// [`TuicError::Auth`].
fn auth_error(connection: &Connection, error: TuicError) -> TuicError {
    if let Some(quinn::ConnectionError::ApplicationClosed(close)) = connection.close_reason()
        && close.error_code == quinn::VarInt::from_u32(AUTH_FAILED_CODE)
    {
        return TuicError::Auth;
    }
    error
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
/// transiently and a permanent failure cache would break every later
/// connection.
fn platform_verifier() -> Result<Arc<rustls_platform_verifier::Verifier>, TuicError> {
    static VERIFIER: OnceLock<Arc<rustls_platform_verifier::Verifier>> = OnceLock::new();
    if let Some(verifier) = VERIFIER.get() {
        return Ok(Arc::clone(verifier));
    }
    let verifier = Arc::new(
        rustls_platform_verifier::Verifier::new(crypto_provider()).map_err(|error| {
            TuicError::Protocol(format!(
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
fn server_name(endpoint: &Endpoint, tls: &TlsClientOptions) -> Result<String, TuicError> {
    let name = tls
        .server_name
        .clone()
        .filter(|name| !name.trim().is_empty())
        .unwrap_or_else(|| endpoint.host.clone());
    ServerName::try_from(name.clone())
        .map_err(|error| TuicError::InvalidServerName(format!("{name}: {error}")))?;
    Ok(name)
}

/// Builds the `Authenticate` command: `version | command | uuid | token`.
fn authenticate_request(uuid: Uuid, token: &[u8; 32]) -> Vec<u8> {
    let mut request = Vec::with_capacity(AUTHENTICATE_LEN);
    request.push(VERSION);
    request.push(CMD_AUTHENTICATE);
    request.extend_from_slice(uuid.as_bytes());
    request.extend_from_slice(token);
    request
}

/// Encodes the TUIC `Address` field: type, address, big-endian port.
fn encode_address(target: &Target, out: &mut Vec<u8>) -> Result<(), TuicError> {
    match &target.address {
        VlessAddress::Domain(domain) => {
            let length = u8::try_from(domain.len()).map_err(|_| {
                TuicError::Protocol(format!("domain name too long: {} bytes", domain.len()))
            })?;
            out.push(ADDR_DOMAIN);
            out.push(length);
            out.extend_from_slice(domain.as_bytes());
        }
        VlessAddress::Ipv4(ip) => {
            out.push(ADDR_IPV4);
            out.extend_from_slice(&ip.octets());
        }
        VlessAddress::Ipv6(ip) => {
            out.push(ADDR_IPV6);
            out.extend_from_slice(&ip.octets());
        }
    }
    out.extend_from_slice(&target.port.to_be_bytes());
    Ok(())
}

/// Length of the encoded `Address` field without encoding it.
fn address_len(target: &Target) -> usize {
    let base = match &target.address {
        VlessAddress::Domain(domain) => 2 + domain.len(),
        VlessAddress::Ipv4(_) => 1 + 4,
        VlessAddress::Ipv6(_) => 1 + 16,
    };
    base + 2
}

/// Decodes one `Address` field, returning the address and consumed length.
fn decode_address(data: &[u8]) -> Result<(Option<(VlessAddress, u16)>, usize), TuicError> {
    let Some((&kind, rest)) = data.split_first() else {
        return Err(TuicError::Protocol("truncated address type".into()));
    };
    if kind == ADDR_NONE {
        return Ok((None, 1));
    }
    let (host, length) = match kind {
        ADDR_DOMAIN => {
            let Some((&length, rest)) = rest.split_first() else {
                return Err(TuicError::Protocol("truncated domain length".into()));
            };
            let length = usize::from(length);
            let Some(domain) = rest.get(..length) else {
                return Err(TuicError::Protocol("truncated domain name".into()));
            };
            let domain = std::str::from_utf8(domain)
                .map_err(|_| TuicError::Protocol("domain name is not UTF-8".into()))?;
            (VlessAddress::Domain(domain.into()), 1 + length)
        }
        ADDR_IPV4 => {
            let Some(octets) = rest.get(..4) else {
                return Err(TuicError::Protocol("truncated IPv4 address".into()));
            };
            let mut raw = [0u8; 4];
            raw.copy_from_slice(octets);
            (VlessAddress::Ipv4(raw.into()), 4)
        }
        ADDR_IPV6 => {
            let Some(octets) = rest.get(..16) else {
                return Err(TuicError::Protocol("truncated IPv6 address".into()));
            };
            let mut raw = [0u8; 16];
            raw.copy_from_slice(octets);
            (VlessAddress::Ipv6(raw.into()), 16)
        }
        other => {
            return Err(TuicError::Protocol(format!(
                "unknown address type {other:#x}"
            )));
        }
    };
    let Some(port) = data.get(1 + length..1 + length + 2) else {
        return Err(TuicError::Protocol("truncated address port".into()));
    };
    let port = u16::from_be_bytes([port[0], port[1]]);
    Ok((Some((host, port)), 1 + length + 2))
}

/// One decoded `Packet` command.
#[derive(Debug)]
struct Packet {
    assoc_id: u16,
    packet_id: u16,
    fragment_total: u8,
    fragment_id: u8,
    address: Option<(VlessAddress, u16)>,
    /// Offset of the payload inside the received datagram, so an
    /// unfragmented payload can be handed out as a slice of the original
    /// `Bytes` instead of being copied.
    payload_offset: usize,
}

/// Decodes a `Packet` command (datagram or unidirectional stream payload).
fn decode_packet(data: &[u8]) -> Result<Packet, TuicError> {
    let Some((&version, rest)) = data.split_first() else {
        return Err(TuicError::Protocol("empty packet".into()));
    };
    if version != VERSION {
        return Err(TuicError::Protocol(format!("unknown version {version}")));
    }
    let Some((&command, rest)) = rest.split_first() else {
        return Err(TuicError::Protocol("missing command".into()));
    };
    if command == CMD_HEARTBEAT {
        return Err(TuicError::Protocol("heartbeat is not a packet".into()));
    }
    if command != CMD_PACKET {
        return Err(TuicError::Protocol(format!(
            "unexpected command {command} in packet"
        )));
    }
    let Some(header) = rest.get(..8) else {
        return Err(TuicError::Protocol("truncated packet header".into()));
    };
    let assoc_id = u16::from_be_bytes([header[0], header[1]]);
    let packet_id = u16::from_be_bytes([header[2], header[3]]);
    let fragment_total = header[4];
    let fragment_id = header[5];
    let size = usize::from(u16::from_be_bytes([header[6], header[7]]));
    let (address, address_len) = decode_address(&rest[8..])?;
    let payload_start = 8 + address_len;
    let payload_end = payload_start + size;
    if rest.len() != payload_end {
        return Err(TuicError::Protocol(format!(
            "packet length mismatch: header says {payload_end}, datagram has {}",
            rest.len()
        )));
    }
    if rest.get(payload_start..payload_end).is_none() {
        return Err(TuicError::Protocol("truncated packet payload".into()));
    }
    Ok(Packet {
        assoc_id,
        packet_id,
        fragment_total,
        fragment_id,
        address,
        payload_offset: 2 + payload_start,
    })
}

/// Encodes one `Packet` command.
fn encode_packet(
    assoc_id: u16,
    packet_id: u16,
    fragment_total: u8,
    fragment_id: u8,
    address: Option<&Target>,
    payload: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), TuicError> {
    let size = u16::try_from(payload.len())
        .map_err(|_| TuicError::Protocol("packet payload exceeds u16".into()))?;
    out.push(VERSION);
    out.push(CMD_PACKET);
    out.extend_from_slice(&assoc_id.to_be_bytes());
    out.extend_from_slice(&packet_id.to_be_bytes());
    out.push(fragment_total);
    out.push(fragment_id);
    out.extend_from_slice(&size.to_be_bytes());
    match address {
        Some(target) => encode_address(target, out)?,
        None => out.push(ADDR_NONE),
    }
    out.extend_from_slice(payload);
    Ok(())
}

/// Reassembles one fragmented UDP packet.
struct Fragments {
    total: u8,
    received: u8,
    parts: Vec<Option<Bytes>>,
    /// Source address carried by the first fragment.
    address: Option<(VlessAddress, u16)>,
}

impl Fragments {
    fn new(total: u8) -> Self {
        Self {
            total,
            received: 0,
            parts: vec![None; usize::from(total)],
            address: None,
        }
    }

    /// Stores one fragment; returns the reassembled payload when complete.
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

/// UDP relay session over one TUIC connection.
///
/// One session maps to one server-side UDP socket through `assoc_id`; replies
/// from any destination arrive on the same association.
pub struct TuicUdpSession {
    connection: Connection,
    _endpoint: QuicEndpoint,
    assoc_id: u16,
    packet_id: u16,
    target: Target,
    mode: UdpRelayMode,
    fragments: HashMap<u16, Fragments>,
    heartbeat: JoinHandle<()>,
}

/// Reassembled UDP payload and the source address of its first fragment.
type UdpPayload = (Option<(VlessAddress, u16)>, Bytes);

/// Encodes `payload` as one or more `Packet` commands that fit a QUIC
/// datagram and sends them.
fn send_datagrams(
    connection: &Connection,
    assoc_id: u16,
    packet_id: &mut u16,
    target: &Target,
    payload: &[u8],
) -> Result<(), TuicError> {
    let max = connection
        .max_datagram_size()
        .ok_or_else(|| TuicError::Protocol("server does not accept QUIC datagrams".into()))?;
    let budget = max
        .saturating_sub(PACKET_HEADER_LEN + address_len(target))
        .max(1);
    let total = payload.len().div_ceil(budget).max(1);
    let total = u8::try_from(total)
        .map_err(|_| TuicError::Protocol("UDP packet needs too many fragments".into()))?;
    let id = *packet_id;
    *packet_id = id.wrapping_add(1);

    let mut offset = 0;
    for fragment_id in 0..total {
        let end = (offset + budget).min(payload.len());
        let chunk = payload.get(offset..end).unwrap_or_default();
        let mut encoded = Vec::with_capacity(PACKET_HEADER_LEN + address_len(target) + chunk.len());
        encode_packet(
            assoc_id,
            id,
            total,
            fragment_id,
            (fragment_id == 0).then_some(target),
            chunk,
            &mut encoded,
        )?;
        connection.send_datagram(Bytes::from(encoded))?;
        offset = end;
    }
    Ok(())
}

impl TuicUdpSession {
    /// Sends one `Packet` per fragment on its own unidirectional stream.
    async fn send_streams(
        connection: &Connection,
        assoc_id: u16,
        packet_id: &mut u16,
        target: &Target,
        payload: &[u8],
    ) -> Result<(), TuicError> {
        let id = *packet_id;
        *packet_id = id.wrapping_add(1);
        let mut encoded =
            Vec::with_capacity(PACKET_HEADER_LEN + address_len(target) + payload.len());
        encode_packet(assoc_id, id, 1, 0, Some(target), payload, &mut encoded)?;
        let mut send = connection.open_uni().await?;
        tokio::io::AsyncWriteExt::write_all(&mut send, &encoded).await?;
        send.finish().map_err(io::Error::from)?;
        Ok(())
    }

    /// Feeds one decoded packet into the fragment table; returns the
    /// reassembled payload with the source address of its first fragment.
    fn accept(&mut self, packet: Packet, data: &Bytes) -> Result<Option<UdpPayload>, TuicError> {
        if packet.assoc_id != self.assoc_id {
            return Ok(None);
        }
        if packet.fragment_total <= 1 {
            if packet.fragment_id != 0 {
                return Err(TuicError::Protocol(format!(
                    "unfragmented packet with fragment id {}",
                    packet.fragment_id
                )));
            }
            return Ok(Some((packet.address, data.slice(packet.payload_offset..))));
        }
        if packet.fragment_id >= packet.fragment_total {
            return Err(TuicError::Protocol(format!(
                "fragment {} of {}",
                packet.fragment_id, packet.fragment_total
            )));
        }
        // The spec puts the address on the first fragment only; later ones
        // carry the `None` address type.
        match (packet.fragment_id, &packet.address) {
            (0, None) => {
                return Err(TuicError::Protocol("first fragment without address".into()));
            }
            (id, Some(_)) if id != 0 => {
                return Err(TuicError::Protocol(
                    "non-first fragment with address".into(),
                ));
            }
            _ => {}
        }
        if self.fragments.len() >= MAX_PENDING_FRAGMENTS
            && !self.fragments.contains_key(&packet.packet_id)
        {
            self.fragments.clear();
        }
        let entry = self
            .fragments
            .entry(packet.packet_id)
            .or_insert_with(|| Fragments::new(packet.fragment_total));
        if entry.total != packet.fragment_total {
            return Err(TuicError::Protocol("fragment total changed".into()));
        }
        if packet.fragment_id == 0 {
            entry.address = packet.address;
        }
        let assembled = entry.push(packet.fragment_id, data.slice(packet.payload_offset..));
        if let Some(payload) = assembled {
            let address = self
                .fragments
                .remove(&packet.packet_id)
                .and_then(|entry| entry.address);
            return Ok(Some((address, payload)));
        }
        Ok(None)
    }

    /// Reads one complete relayed payload and its source address (`None`
    /// when the server omitted it).
    async fn next_payload(
        &mut self,
    ) -> Result<(Option<(VlessAddress, u16)>, Bytes), OutboundError> {
        loop {
            let data = match self.mode {
                UdpRelayMode::Native => self
                    .connection
                    .read_datagram()
                    .await
                    .map_err(TuicError::from)?,
                UdpRelayMode::Quic => {
                    let mut recv = self
                        .connection
                        .accept_uni()
                        .await
                        .map_err(TuicError::from)?;
                    Bytes::from(
                        recv.read_to_end(MAX_PACKET_LEN)
                            .await
                            .map_err(|error| io::Error::other(error.to_string()))?,
                    )
                }
            };
            match decode_packet(&data) {
                Ok(packet) => {
                    if let Some(done) = self.accept(packet, &data)? {
                        return Ok(done);
                    }
                }
                // Heartbeats and other commands share the datagram space.
                Err(TuicError::Protocol(_)) if data.get(1) == Some(&CMD_HEARTBEAT) => {}
                Err(error) => return Err(error.into()),
            }
        }
    }
}

impl UdpSession for TuicUdpSession {
    fn send<'a>(
        &'a mut self,
        payload: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<(), OutboundError>> + Send + 'a>> {
        Box::pin(async move {
            match self.mode {
                UdpRelayMode::Native => send_datagrams(
                    &self.connection,
                    self.assoc_id,
                    &mut self.packet_id,
                    &self.target,
                    payload,
                )?,
                UdpRelayMode::Quic => {
                    Self::send_streams(
                        &self.connection,
                        self.assoc_id,
                        &mut self.packet_id,
                        &self.target,
                        payload,
                    )
                    .await?
                }
            }
            Ok(())
        })
    }

    /// One boxed future for the whole burst instead of one per datagram (the
    /// default implementation re-enters `send`, boxing each datagram).
    fn send_batch<'a>(
        &'a mut self,
        payloads: &'a [Bytes],
    ) -> Pin<Box<dyn Future<Output = Result<(), OutboundError>> + Send + 'a>> {
        Box::pin(async move {
            for payload in payloads {
                match self.mode {
                    UdpRelayMode::Native => send_datagrams(
                        &self.connection,
                        self.assoc_id,
                        &mut self.packet_id,
                        &self.target,
                        payload,
                    )?,
                    UdpRelayMode::Quic => {
                        Self::send_streams(
                            &self.connection,
                            self.assoc_id,
                            &mut self.packet_id,
                            &self.target,
                            payload,
                        )
                        .await?
                    }
                }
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
            match self.mode {
                UdpRelayMode::Native => send_datagrams(
                    &self.connection,
                    self.assoc_id,
                    &mut self.packet_id,
                    target,
                    payload,
                )?,
                UdpRelayMode::Quic => {
                    Self::send_streams(
                        &self.connection,
                        self.assoc_id,
                        &mut self.packet_id,
                        target,
                        payload,
                    )
                    .await?
                }
            }
            Ok(())
        })
    }

    fn recv_from(
        &mut self,
    ) -> Pin<Box<dyn Future<Output = Result<(Target, Bytes), OutboundError>> + Send + '_>> {
        Box::pin(async move {
            loop {
                let (address, payload) = self.next_payload().await?;
                let Some((host, port)) = address else {
                    // A reply without a source cannot be attributed; drop it
                    // instead of guessing the destination.
                    log::debug!("tuic udp reply without address dropped");
                    continue;
                };
                return Ok((
                    Target {
                        address: host,
                        port,
                    },
                    payload,
                ));
            }
        })
    }
}

impl Drop for TuicUdpSession {
    /// Best-effort `Dissociate` so the server can release the UDP socket of
    /// this association even if the connection outlives the session.
    fn drop(&mut self) {
        self.heartbeat.abort();
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let connection = self.connection.clone();
        let assoc_id = self.assoc_id;
        runtime.spawn(async move {
            let Ok(mut send) = connection.open_uni().await else {
                return;
            };
            let mut command = [VERSION, CMD_DISSOCIATE, 0, 0];
            command[2..].copy_from_slice(&assoc_id.to_be_bytes());
            if tokio::io::AsyncWriteExt::write_all(&mut send, &command)
                .await
                .is_ok()
            {
                let _ = send.finish();
            }
        });
    }
}

/// Duplex byte stream over one QUIC bidirectional stream.
///
/// Holds the connection and endpoint handles so the QUIC state outlives the
/// stream object even if the connector is dropped.
pub struct TuicStream {
    send: SendStream,
    recv: RecvStream,
    heartbeat: JoinHandle<()>,
    _connection: Connection,
    _endpoint: QuicEndpoint,
}

impl Drop for TuicStream {
    fn drop(&mut self) {
        self.heartbeat.abort();
    }
}

impl AsyncRead for TuicStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match Pin::new(&mut self.recv).poll_read(cx, buf) {
            Poll::Ready(Err(error)) => Poll::Ready(Err(self.map_auth_error(error))),
            other => other,
        }
    }
}

impl TuicStream {
    /// Turns a peer close caused by a rejected auth into a clear permission
    /// error instead of a generic connection loss.
    fn map_auth_error(&self, error: io::Error) -> io::Error {
        if let Some(quinn::ConnectionError::ApplicationClosed(close)) =
            self._connection.close_reason()
            && close.error_code == quinn::VarInt::from_u32(AUTH_FAILED_CODE)
        {
            return io::Error::new(
                io::ErrorKind::PermissionDenied,
                "tuic authentication failed",
            );
        }
        error
    }
}

impl AsyncWrite for TuicStream {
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
