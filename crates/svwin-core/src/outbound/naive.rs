//! naive outbound: HTTP/2 `CONNECT` over TLS (design §3.11).
//!
//! The client opens one h2 stream per proxied connection:
//!
//! ```text
//! CONNECT host:port
//! proxy-authorization: Basic base64(user:password)
//! padding: <random non-indexable value>
//! padding-type-request: 1
//! ```
//!
//! When the proxy answers `padding-type-reply: 1`, both directions wrap the
//! first eight DATA payloads in the naive padding framing
//! (`naiveproxy/src/net/tools/naive/naive_padding_framer.h`):
//!
//! ```text
//! uint16 payload-size (big endian) | uint8 padding-size | payload | zero padding
//! ```
//!
//! Payload after the eighth frame is passed through unframed. This is the
//! `h2` + `rustls` implementation from the design; it is not a Chromium TLS
//! fingerprint.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use base64::Engine as _;
use bytes::Bytes;
use http::{Method, Request, StatusCode};
use svwin_proto::config::{Endpoint, SecretString};
#[cfg(test)]
use svwin_transport::tls::connect_tls_with_roots;
use svwin_transport::tls::{TlsClientOptions, connect_tls};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

#[cfg(test)]
pub(crate) mod tests;

use super::{BoxedStream, DialStrategy, Outbound, OutboundError, SharedProtector, Target};

/// Default deadline for TCP connect, TLS/h2 handshake and the CONNECT reply.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Number of DATA payloads that use the padding framing in each direction.
const PADDING_FRAMES: u8 = 8;
/// Padding frame header: payload size (u16) and padding size (u8).
const PADDING_HEADER: usize = 3;
/// Per-write payload cap; well below the u16 frame limit.
const MAX_WRITE_CHUNK: usize = 16 * 1024;
/// h2 receive window for the proxied stream (design §4.5: raise it above the
/// 64 KiB default so throughput is not flow-control bound).
const STREAM_WINDOW: u32 = 1024 * 1024;

/// Errors of the naive outbound.
#[derive(Debug, thiserror::Error)]
pub enum NaiveError {
    /// HTTP/2 transport failure.
    #[error("HTTP/2 error: {0}")]
    Http2(#[from] h2::Error),
    /// Malformed CONNECT request or response.
    #[error("invalid CONNECT exchange: {0}")]
    Response(String),
    /// The proxy rejected the credentials.
    #[error("proxy authentication failed with HTTP {0}")]
    Auth(u16),
    /// The proxy answered with a non-200 status.
    #[error("proxy refused CONNECT with HTTP {0}")]
    Refused(u16),
    /// Request construction failed.
    #[error("invalid HTTP request: {0}")]
    Http(#[from] http::Error),
}

/// naive outbound connector.
#[derive(Clone, Debug)]
pub struct NaiveOutbound {
    /// Proxy server endpoint; `None` for connectors that dial explicitly.
    endpoint: Option<Endpoint>,
    username: SecretString,
    password: SecretString,
    tls: TlsClientOptions,
    protector: SharedProtector,
    /// Address families kept when dialing the server (`sockopt.domainStrategy`).
    domain_strategy: DialStrategy,
    /// Happy Eyeballs policy for the server dial (`sockopt.happyEyeballs`).
    happy_eyeballs: super::HappyEyeballs,
    /// TCP connect deadline of the server dial (`sockopt.dialTimeout`, T365).
    dial_timeout: Duration,
}

impl NaiveOutbound {
    /// Creates a connector bound to `endpoint`.
    pub fn new(
        endpoint: Endpoint,
        username: SecretString,
        password: SecretString,
        tls: TlsClientOptions,
        protector: SharedProtector,
    ) -> Self {
        Self {
            endpoint: Some(endpoint),
            username,
            password,
            tls,
            protector,
            domain_strategy: DialStrategy::AsIs,
            happy_eyeballs: super::HappyEyeballs::Auto,
            dial_timeout: super::DEFAULT_DIAL_TIMEOUT,
        }
    }

    /// Connects to `endpoint` and opens `target`, with the default timeout.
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

    /// Connects to `endpoint` and opens `target`, bounded by `timeout`.
    pub async fn connect_to_with_timeout(
        &self,
        endpoint: &Endpoint,
        target: Target,
        timeout: Duration,
    ) -> Result<BoxedStream, OutboundError> {
        match tokio::time::timeout(
            timeout,
            self.connect_inner(endpoint, target, Trust::Platform),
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
            self.connect_inner(endpoint, target, Trust::Roots(roots)),
        )
        .await
        {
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
        // Protection happens before connect: the SYN must leave the tunnel.
        let tcp = super::connect_tcp_with(
            &endpoint.host,
            endpoint.port,
            self.protector.as_ref(),
            self.domain_strategy,
            self.happy_eyeballs,
            self.dial_timeout,
        )
        .await?;
        let mut tls_options = self.tls.clone();
        // naive is HTTP/2 by definition; a stray ALPN list would let the
        // server pick something this stream cannot speak.
        tls_options.alpn = vec![b"h2".to_vec()];
        let tcp = match trust {
            Trust::Platform => connect_tls(tcp, &tls_options).await?,
            #[cfg(test)]
            Trust::Roots(roots) => connect_tls_with_roots(tcp, &tls_options, roots).await?,
        };

        let mut h2_builder = h2::client::Builder::new();
        h2_builder.initial_window_size(STREAM_WINDOW);
        h2_builder.initial_connection_window_size(STREAM_WINDOW);
        // Decoded-header budget (see transport::MAX_HEADER_BYTES).
        h2_builder.max_header_list_size(crate::transport::MAX_HEADER_BYTES as u32);
        let (mut send_request, connection) =
            h2_builder.handshake(tcp).await.map_err(NaiveError::Http2)?;
        // The connection must be driven for any stream to make progress.
        tokio::spawn(async move {
            // The error is already visible to every stream handle; dropping it
            // here only avoids a detached task holding resources.
            drop(connection.await);
        });

        let credentials = base64::engine::general_purpose::STANDARD.encode(format!(
            "{}:{}",
            self.username.expose(),
            self.password.expose()
        ));
        let request = Request::builder()
            .method(Method::CONNECT)
            .uri(authority(&target))
            .header("proxy-authorization", format!("Basic {credentials}"))
            .header("padding", padding_header_value())
            .header("padding-type-request", "1")
            .body(())
            .map_err(NaiveError::Http)?;

        let (response, send) = send_request
            .send_request(request, false)
            .map_err(NaiveError::Http2)?;
        let response = response.await.map_err(NaiveError::Http2)?;
        let status = response.status();
        if status == StatusCode::PROXY_AUTHENTICATION_REQUIRED {
            return Err(NaiveError::Auth(status.as_u16()).into());
        }
        if status != StatusCode::OK {
            return Err(NaiveError::Refused(status.as_u16()).into());
        }
        let padding = match response.headers().get("padding-type-reply") {
            Some(value) if value.as_bytes() == b"1" => true,
            Some(_) => false,
            // Backward compatibility with servers that only echo `padding`.
            None => response.headers().contains_key("padding"),
        };
        let recv = response.into_body();
        Ok(Box::new(NaiveStream {
            send,
            recv,
            framer: PaddingFramer::new(padding),
            write_pending: Vec::new(),
            write_offset: 0,
            decoded: Vec::new(),
            decoded_offset: 0,
            eof: false,
            shutdown: false,
        }))
    }
}

impl Outbound for NaiveOutbound {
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
}

/// How the TLS handshake trusts the server certificate.
enum Trust {
    /// System/platform root store.
    Platform,
    /// Explicit roots, only used by host tests.
    #[cfg(test)]
    Roots(Vec<rustls::pki_types::CertificateDer<'static>>),
}

/// `host:port` in authority form; IPv6 literals are bracketed.
fn authority(target: &Target) -> String {
    match &target.address {
        svwin_proto::vless::VlessAddress::Ipv4(ip) => format!("{ip}:{}", target.port),
        svwin_proto::vless::VlessAddress::Ipv6(ip) => format!("[{ip}]:{}", target.port),
        svwin_proto::vless::VlessAddress::Domain(domain) => format!("{domain}:{}", target.port),
    }
}

/// Random printable value for the `padding` header.
fn padding_header_value() -> String {
    let len = 16 + usize::from(random_u8() % 17);
    let mut value = String::with_capacity(len);
    for _ in 0..len {
        // Visible ASCII keeps the value a valid HTTP header field value.
        value.push(char::from(0x21 + random_u8() % 0x5e));
    }
    value
}

fn random_u8() -> u8 {
    let mut raw = [0u8; 1];
    if getrandom::fill(&mut raw).is_err() {
        return 0;
    }
    raw[0]
}

/// Direction-aware naive padding framer.
#[derive(Debug)]
struct PaddingFramer {
    enabled: bool,
    read_frames: u8,
    write_frames: u8,
    header: [u8; PADDING_HEADER],
    header_len: usize,
    payload_left: usize,
    padding_left: usize,
    in_padding: bool,
}

impl PaddingFramer {
    fn new(enabled: bool) -> Self {
        Self {
            enabled,
            read_frames: 0,
            write_frames: 0,
            header: [0; PADDING_HEADER],
            header_len: 0,
            payload_left: 0,
            padding_left: 0,
            in_padding: false,
        }
    }

    /// Decodes framed bytes into `out`; after the eighth frame the input is
    /// passed through.
    fn decode(&mut self, mut input: &[u8], out: &mut Vec<u8>) {
        if !self.enabled || self.read_frames >= PADDING_FRAMES {
            out.extend_from_slice(input);
            return;
        }
        while !input.is_empty() {
            if self.header_len < PADDING_HEADER {
                let take = (PADDING_HEADER - self.header_len).min(input.len());
                let end = self.header_len + take;
                self.header[self.header_len..end].copy_from_slice(&input[..take]);
                self.header_len = end;
                input = &input[take..];
                if self.header_len < PADDING_HEADER {
                    return;
                }
                self.payload_left =
                    usize::from(u16::from_be_bytes([self.header[0], self.header[1]]));
                self.padding_left = usize::from(self.header[2]);
                self.in_padding = self.payload_left == 0;
            }
            if !self.in_padding {
                let take = self.payload_left.min(input.len());
                out.extend_from_slice(&input[..take]);
                self.payload_left -= take;
                input = &input[take..];
                if self.payload_left == 0 {
                    self.in_padding = true;
                }
                continue;
            }
            let take = self.padding_left.min(input.len());
            self.padding_left -= take;
            input = &input[take..];
            if self.padding_left == 0 {
                self.read_frames = self.read_frames.saturating_add(1);
                self.header_len = 0;
                if self.read_frames >= PADDING_FRAMES {
                    out.extend_from_slice(input);
                    return;
                }
            }
        }
    }

    /// Encodes up to one frame of `payload` into `out` and returns the number
    /// of payload bytes consumed.
    fn encode(&mut self, payload: &[u8], out: &mut Vec<u8>) -> usize {
        if !self.enabled || self.write_frames >= PADDING_FRAMES {
            out.extend_from_slice(payload);
            return payload.len();
        }
        let take = payload.len().min(usize::from(u16::MAX));
        let padding = random_u8();
        out.extend_from_slice(&(take as u16).to_be_bytes());
        out.push(padding);
        out.extend_from_slice(&payload[..take]);
        out.resize(out.len() + usize::from(padding), 0);
        self.write_frames = self.write_frames.saturating_add(1);
        take
    }
}

/// Duplex proxy stream over one h2 CONNECT stream.
pub struct NaiveStream {
    send: h2::SendStream<Bytes>,
    recv: h2::RecvStream,
    framer: PaddingFramer,
    write_pending: Vec<u8>,
    write_offset: usize,
    decoded: Vec<u8>,
    decoded_offset: usize,
    eof: bool,
    shutdown: bool,
}

impl NaiveStream {
    fn poll_send_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.write_offset < self.write_pending.len() {
            let remaining = self.write_pending.len() - self.write_offset;
            let mut capacity = self.send.capacity();
            if capacity == 0 {
                self.send.reserve_capacity(remaining);
                match self.send.poll_capacity(cx) {
                    Poll::Ready(Some(Ok(granted))) => capacity = granted,
                    Poll::Ready(Some(Err(error))) => {
                        return Poll::Ready(Err(io::Error::other(error)));
                    }
                    Poll::Ready(None) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "h2 stream is closed",
                        )));
                    }
                    Poll::Pending => return Poll::Pending,
                }
            }
            let take = capacity.min(remaining);
            if take == 0 {
                return Poll::Pending;
            }
            let chunk = Bytes::copy_from_slice(
                &self.write_pending[self.write_offset..self.write_offset + take],
            );
            if let Err(error) = self.send.send_data(chunk, false) {
                return Poll::Ready(Err(io::Error::other(error)));
            }
            self.write_offset += take;
        }
        self.write_pending.clear();
        self.write_offset = 0;
        Poll::Ready(Ok(()))
    }

    fn decoded_len(&self) -> usize {
        self.decoded.len() - self.decoded_offset
    }
}

impl AsyncRead for NaiveStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.decoded_len() > 0 {
                let take = this.decoded_len().min(buf.remaining());
                buf.put_slice(&this.decoded[this.decoded_offset..this.decoded_offset + take]);
                this.decoded_offset += take;
                if this.decoded_offset == this.decoded.len() {
                    this.decoded.clear();
                    this.decoded_offset = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }
            match this.recv.poll_data(cx) {
                Poll::Ready(Some(Ok(data))) => {
                    let len = data.len();
                    if let Err(error) = this.recv.flow_control().release_capacity(len) {
                        return Poll::Ready(Err(io::Error::other(error)));
                    }
                    this.framer.decode(&data, &mut this.decoded);
                }
                Poll::Ready(Some(Err(error))) => {
                    return Poll::Ready(Err(io::Error::other(error)));
                }
                Poll::Ready(None) => {
                    this.eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for NaiveStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.shutdown {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "naive stream is shut down",
            )));
        }
        if !this.write_pending.is_empty() {
            match this.poll_send_pending(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let chunk = &buf[..buf.len().min(MAX_WRITE_CHUNK)];
        let consumed = this.framer.encode(chunk, &mut this.write_pending);
        match this.poll_send_pending(cx) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(consumed)),
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            // The frame is buffered; the next write or flush drains it.
            Poll::Pending => Poll::Ready(Ok(consumed)),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.poll_send_pending(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.shutdown {
            return Poll::Ready(Ok(()));
        }
        match this.poll_send_pending(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Pending => return Poll::Pending,
        }
        this.shutdown = true;
        match this.send.send_data(Bytes::new(), true) {
            Ok(()) => Poll::Ready(Ok(())),
            Err(error) => Poll::Ready(Err(io::Error::other(error))),
        }
    }
}
