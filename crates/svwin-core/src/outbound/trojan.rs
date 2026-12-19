//! Trojan outbound (design §3.4).
//!
//! Wire format after the TLS handshake (or directly on TCP when the config
//! uses `security: none`):
//!
//! ```text
//! hex(SHA224(password)) CRLF cmd:u8 addr CRLF payload
//! ```
//!
//! `cmd` is `1` (CONNECT) or `3` (UDP ASSOCIATE); `addr` is the SOCKS5 address
//! format. UDP datagrams are framed as `addr | length:u16 | CRLF | payload` in
//! both directions. The password is only ever hashed; neither the password nor
//! its hash is logged.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::time::Duration;

use bytes::{Buf, Bytes, BytesMut};
use sha2::{Digest, Sha224};
use svwin_proto::config::{Endpoint, SecretString};
use svwin_proto::vless::VlessAddress;
#[cfg(test)]
use svwin_transport::tls::connect_tls_with_roots;
use svwin_transport::tls::{TlsClientOptions, connect_tls};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::{
    BoxedStream, DialStrategy, OpenUdpFuture, Outbound, OutboundError, SharedProtector, Target,
    UdpSession,
};

/// Default deadline for TCP connect, TLS handshake and the Trojan request.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Trojan `CONNECT` command.
const CMD_CONNECT: u8 = 0x01;

/// Trojan `UDP ASSOCIATE` command.
const CMD_UDP: u8 = 0x03;

/// Largest UDP payload the Xray Trojan reader accepts.
const MAX_UDP_PACKET: usize = 8192;

const HEX: &[u8; 16] = b"0123456789abcdef";

/// Trojan outbound connector.
#[derive(Clone, Debug)]
pub struct TrojanOutbound {
    /// Proxy server endpoint; `None` for connectors that dial explicitly.
    endpoint: Option<Endpoint>,
    password: SecretString,
    /// TLS layer; `None` speaks Trojan over plain TCP (`security: none`).
    tls: Option<TlsClientOptions>,
    protector: SharedProtector,
    /// Address families kept when dialing the server (`sockopt.domainStrategy`).
    domain_strategy: DialStrategy,
    /// Happy Eyeballs policy for the server dial (`sockopt.happyEyeballs`).
    happy_eyeballs: super::HappyEyeballs,
    /// TCP connect deadline of the server dial (`sockopt.dialTimeout`, T365).
    dial_timeout: Duration,
}

impl TrojanOutbound {
    /// Creates a connector bound to `endpoint` that wraps the connection in
    /// TLS.
    pub fn new(
        endpoint: Endpoint,
        password: SecretString,
        tls: TlsClientOptions,
        protector: SharedProtector,
    ) -> Self {
        Self::with_optional_tls(endpoint, password, Some(tls), protector)
    }

    /// Creates a connector bound to `endpoint` that speaks Trojan over plain
    /// TCP, without a TLS layer (`streamSettings.security: none`).
    pub fn new_plain(
        endpoint: Endpoint,
        password: SecretString,
        protector: SharedProtector,
    ) -> Self {
        Self::with_optional_tls(endpoint, password, None, protector)
    }

    fn with_optional_tls(
        endpoint: Endpoint,
        password: SecretString,
        tls: Option<TlsClientOptions>,
        protector: SharedProtector,
    ) -> Self {
        Self {
            endpoint: Some(endpoint),
            password,
            tls,
            protector,
            domain_strategy: DialStrategy::AsIs,
            happy_eyeballs: super::HappyEyeballs::Auto,
            dial_timeout: super::DEFAULT_DIAL_TIMEOUT,
        }
    }

    /// Connects to `endpoint` and asks it to open `target`, with the default
    /// timeout.
    /// Applies `sockopt.domainStrategy` to the server dial.
    pub fn with_domain_strategy(mut self, strategy: DialStrategy) -> Self {
        self.domain_strategy = strategy;
        self
    }

    /// Applies `sockopt.happyEyeballs` to the server dial.
    pub fn with_happy_eyeballs(mut self, happy: super::HappyEyeballs) -> Self {
        self.happy_eyeballs = happy;
        self
    }

    /// Applies the TCP connect deadline of the server dial
    /// (`sockopt.dialTimeout`, T365).
    pub fn with_dial_timeout(mut self, timeout: Duration) -> Self {
        self.dial_timeout = timeout;
        self
    }

    pub async fn connect_to(
        &self,
        endpoint: &Endpoint,
        target: Target,
    ) -> Result<BoxedStream, OutboundError> {
        self.connect_to_with_timeout(endpoint, target, DEFAULT_CONNECT_TIMEOUT)
            .await
    }

    /// Connects to `endpoint` and asks it to open `target`, bounded by
    /// `timeout`.
    pub async fn connect_to_with_timeout(
        &self,
        endpoint: &Endpoint,
        target: Target,
        timeout: Duration,
    ) -> Result<BoxedStream, OutboundError> {
        match tokio::time::timeout(
            timeout,
            self.connect_inner(endpoint, target, Trust::Platform, CMD_CONNECT),
        )
        .await
        {
            Ok(result) => result,
            Err(_) => Err(OutboundError::Timeout(timeout)),
        }
    }

    /// Test-only variant of [`Self::connect_to_with_timeout`] with explicit
    /// roots.
    #[cfg(test)]
    pub(crate) async fn connect_with_roots(
        &self,
        endpoint: &Endpoint,
        target: Target,
        timeout: Duration,
        roots: Vec<rustls::pki_types::CertificateDer<'static>>,
    ) -> Result<BoxedStream, OutboundError> {
        match tokio::time::timeout(
            timeout,
            self.connect_inner(endpoint, target, Trust::Roots(roots), CMD_CONNECT),
        )
        .await
        {
            Ok(result) => result,
            Err(_) => Err(OutboundError::Timeout(timeout)),
        }
    }

    /// Opens a UDP session to `target` through `endpoint`, with the default
    /// timeout.
    pub async fn open_udp_to(
        &self,
        endpoint: &Endpoint,
        target: Target,
    ) -> Result<Box<dyn UdpSession>, OutboundError> {
        self.open_udp_to_with_timeout(endpoint, target, DEFAULT_CONNECT_TIMEOUT)
            .await
    }

    /// Opens a UDP session to `target`, bounded by `timeout`.
    pub async fn open_udp_to_with_timeout(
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

    /// Test-only variant of [`Self::open_udp_to_with_timeout`] with explicit
    /// roots.
    #[cfg(test)]
    pub(crate) async fn open_udp_with_roots(
        &self,
        endpoint: &Endpoint,
        target: Target,
        timeout: Duration,
        roots: Vec<rustls::pki_types::CertificateDer<'static>>,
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

    async fn open_udp_inner(
        &self,
        endpoint: &Endpoint,
        target: Target,
        trust: Trust,
    ) -> Result<Box<dyn UdpSession>, OutboundError> {
        let address = super::encode_socks_address(&target.address, target.port)?;
        let stream = self.connect_inner(endpoint, target, trust, CMD_UDP).await?;
        Ok(Box::new(TrojanUdpSession {
            // The reply framing is a sequence of tiny reads (address, length,
            // CRLF, payload): one buffered reader turns them into one socket
            // read per datagram instead of one per field.
            stream: tokio::io::BufReader::new(stream),
            target: address,
            received: BytesMut::new(),
        }))
    }

    async fn connect_inner(
        &self,
        endpoint: &Endpoint,
        target: Target,
        trust: Trust,
        command: u8,
    ) -> Result<BoxedStream, OutboundError> {
        // The proxy socket is protected before it connects: the SYN must
        // leave the tunnel, not loop back into our own TUN.
        let tcp = super::connect_tcp_with(
            &endpoint.host,
            endpoint.port,
            self.protector.as_ref(),
            self.domain_strategy,
            self.happy_eyeballs,
            self.dial_timeout,
        )
        .await?;
        let mut stream: BoxedStream = match (&self.tls, trust) {
            (Some(tls), Trust::Platform) => Box::new(connect_tls(tcp, tls).await?),
            #[cfg(test)]
            (Some(tls), Trust::Roots(roots)) => {
                Box::new(connect_tls_with_roots(tcp, tls, roots).await?)
            }
            (None, _) => Box::new(tcp),
        };
        stream
            .write_all(&self.request_header(&target, command)?)
            .await?;
        stream.flush().await?;
        Ok(Box::new(stream))
    }

    /// Opens a Mux.Cool carrier to `endpoint`.
    ///
    /// Trojan has no mux command: Xray's mux client asks the proxy for a
    /// CONNECT to [`crate::mux::MUX_COOL_ADDRESS`] and the inbound dispatcher
    /// answers it with a mux server.
    pub async fn connect_mux_to(&self, endpoint: &Endpoint) -> Result<BoxedStream, OutboundError> {
        match tokio::time::timeout(
            DEFAULT_CONNECT_TIMEOUT,
            self.connect_mux_inner(endpoint, Trust::Platform),
        )
        .await
        {
            Ok(result) => result,
            Err(_) => Err(OutboundError::Timeout(DEFAULT_CONNECT_TIMEOUT)),
        }
    }

    /// Test-only variant of [`Self::connect_mux_to`] with explicit roots.
    #[cfg(test)]
    pub(crate) async fn connect_mux_with_roots(
        &self,
        endpoint: &Endpoint,
        timeout: Duration,
        roots: Vec<rustls::pki_types::CertificateDer<'static>>,
    ) -> Result<BoxedStream, OutboundError> {
        match tokio::time::timeout(
            timeout,
            self.connect_mux_inner(endpoint, Trust::Roots(roots)),
        )
        .await
        {
            Ok(result) => result,
            Err(_) => Err(OutboundError::Timeout(timeout)),
        }
    }

    async fn connect_mux_inner(
        &self,
        endpoint: &Endpoint,
        trust: Trust,
    ) -> Result<BoxedStream, OutboundError> {
        let target = Target {
            address: VlessAddress::Domain(crate::mux::MUX_COOL_ADDRESS.into()),
            port: crate::mux::MUX_COOL_PORT,
        };
        self.connect_inner(endpoint, target, trust, CMD_CONNECT)
            .await
    }

    /// Encodes `hex(SHA224(password)) CRLF cmd addr CRLF`.
    fn request_header(&self, target: &Target, command: u8) -> Result<Vec<u8>, OutboundError> {
        let digest = Sha224::digest(self.password.expose().as_bytes());
        let address = super::encode_socks_address(&target.address, target.port)?;

        let mut header = Vec::with_capacity(2 * digest.len() + 2 + 1 + address.len() + 2);
        for byte in digest {
            header.push(HEX[usize::from(byte >> 4)]);
            header.push(HEX[usize::from(byte & 0x0f)]);
        }
        header.extend_from_slice(b"\r\n");
        header.push(command);
        header.extend_from_slice(&address);
        header.extend_from_slice(b"\r\n");
        Ok(header)
    }
}

impl Outbound for TrojanOutbound {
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
}

impl crate::mux::MuxCarrier for TrojanOutbound {
    fn open_carrier(
        &self,
    ) -> Pin<Box<dyn Future<Output = Result<BoxedStream, OutboundError>> + Send + '_>> {
        Box::pin(async move {
            let endpoint = self
                .endpoint
                .as_ref()
                .ok_or(OutboundError::MissingEndpoint)?;
            self.connect_mux_to(endpoint).await
        })
    }

    fn open_native_udp<'a>(&'a self, target: Target) -> OpenUdpFuture<'a> {
        self.open_udp(target)
    }
}

/// Trojan UDP stream: the proxy connection after a `cmd = UDP` request header.
///
/// Every datagram is framed as `addr | length:u16 BE | CRLF | payload` in both
/// directions (Xray `PacketReader`/`PacketWriter`). One session is bound to one
/// target, so the address of an outgoing datagram is fixed; the address of an
/// incoming one names the remote sender and is dropped.
struct TrojanUdpSession {
    stream: tokio::io::BufReader<BoxedStream>,
    /// Encoded target address prepended to every outgoing datagram.
    target: Vec<u8>,
    /// Bytes of an incomplete reply frame.
    ///
    /// Held by the session, not by the `recv` future: the relay polls `recv`
    /// inside `select!` and drops the losing future, and a frame read halfway
    /// must survive that cancellation instead of being parsed again from its
    /// middle.
    received: BytesMut,
}

impl UdpSession for TrojanUdpSession {
    fn send<'a>(
        &'a mut self,
        payload: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<(), OutboundError>> + Send + 'a>> {
        Box::pin(async move {
            let length = u16::try_from(payload.len()).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "UDP payload exceeds 65535 bytes",
                )
            })?;
            let mut packet = BytesMut::with_capacity(self.target.len() + 2 + 2 + payload.len());
            packet.extend_from_slice(&self.target);
            packet.extend_from_slice(&length.to_be_bytes());
            packet.extend_from_slice(b"\r\n");
            packet.extend_from_slice(payload);
            self.stream.write_all(&packet).await?;
            self.stream.flush().await?;
            Ok(())
        })
    }

    /// All datagrams of the burst into one buffer, one write and one flush.
    fn send_batch<'a>(
        &'a mut self,
        payloads: &'a [Bytes],
    ) -> Pin<Box<dyn Future<Output = Result<(), OutboundError>> + Send + 'a>> {
        Box::pin(async move {
            if payloads.is_empty() {
                return Ok(());
            }
            let overhead = self.target.len() + 2 + 2;
            let total: usize = payloads.iter().map(|p| overhead + p.len()).sum();
            let mut packet = BytesMut::with_capacity(total);
            for payload in payloads {
                let length = u16::try_from(payload.len()).map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "UDP payload exceeds 65535 bytes",
                    )
                })?;
                packet.extend_from_slice(&self.target);
                packet.extend_from_slice(&length.to_be_bytes());
                packet.extend_from_slice(b"\r\n");
                packet.extend_from_slice(payload);
            }
            self.stream.write_all(&packet).await?;
            self.stream.flush().await?;
            Ok(())
        })
    }

    fn recv(&mut self) -> Pin<Box<dyn Future<Output = Result<Bytes, OutboundError>> + Send + '_>> {
        Box::pin(async move {
            loop {
                if let Some((total, payload)) = reply_frame(&self.received)? {
                    self.received.advance(payload);
                    return Ok(self.received.split_to(total - payload).freeze());
                }
                // Appending into `self.received` is cancel-safe: a pending
                // read stores nothing outside the session, and a completed
                // one has already landed in the buffer before it can be
                // dropped.
                if self.stream.read_buf(&mut self.received).await? == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "Trojan UDP stream closed mid-packet",
                    )
                    .into());
                }
            }
        })
    }
}

/// Parses one Trojan UDP reply frame at the front of `buf`.
///
/// Returns the total frame length and the payload offset once the whole
/// frame is buffered; `None` while it is still incomplete. The address of a
/// reply names its remote sender and is skipped, as before.
fn reply_frame(buf: &[u8]) -> Result<Option<(usize, usize)>, OutboundError> {
    let Some(&atyp) = buf.first() else {
        return Ok(None);
    };
    let address = match atyp {
        0x01 => 1 + 4 + 2,
        0x04 => 1 + 16 + 2,
        0x03 => {
            let Some(&length) = buf.get(1) else {
                return Ok(None);
            };
            1 + 1 + usize::from(length) + 2
        }
        _ => return Err(protocol_error().into()),
    };
    let Some(length) = buf.get(address..address + 2) else {
        return Ok(None);
    };
    let length = usize::from(u16::from_be_bytes([length[0], length[1]]));
    let Some(crlf) = buf.get(address + 2..address + 4) else {
        return Ok(None);
    };
    if crlf != b"\r\n" {
        return Err(protocol_error().into());
    }
    if length > MAX_UDP_PACKET {
        return Err(
            io::Error::new(io::ErrorKind::InvalidData, "oversize Trojan UDP payload").into(),
        );
    }
    let total = address + 4 + length;
    if buf.len() < total {
        return Ok(None);
    }
    Ok(Some((total, address + 4)))
}

fn protocol_error() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid Trojan UDP packet")
}

/// How the TLS handshake trusts the server certificate.
enum Trust {
    /// System/platform root store.
    Platform,
    /// Explicit roots, only used by host tests.
    #[cfg(test)]
    Roots(Vec<rustls::pki_types::CertificateDer<'static>>),
}

#[cfg(test)]
pub(crate) mod tests;
