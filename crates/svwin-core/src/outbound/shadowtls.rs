//! ShadowTLS v3 transport layer (design §3.9).
//!
//! ShadowTLS makes a connection look like a plain TLS 1.3 session with a real
//! website while carrying another protocol inside the TLS application-data
//! records:
//!
//! 1. The client sends a normal ClientHello for the camouflage SNI, with its
//!    32-byte `legacy_session_id` replaced by `28 random bytes || HMAC tag`.
//!    The tag is the first 4 bytes of `HMAC-SHA1(password, ClientHello)` where
//!    the 4 tag bytes are zero while hashing.
//! 2. The ShadowTLS server forwards the handshake to the real site and
//!    authenticates the tag. On success it wraps every application-data
//!    record of the server flight: `XOR SHA256(password || ServerRandom)`
//!    plus a 4-byte `HMAC-SHA1` prefix that is chained over the wrapped data.
//! 3. Once the client's TLS handshake completes, both sides drop TLS
//!    encryption and keep only the record framing. Every record payload is
//!    `4-byte HMAC || plaintext`, with separate chained HMAC states for the
//!    client (`ServerRandom || "C"`) and the server (`ServerRandom || "S"`).
//!
//! The outer TLS handshake is genuine: the client completes it with the
//! camouflage site through the ShadowTLS server and verifies its certificate.
//! Only after that does the byte stream switch to the inner protocol.
//!
//! The session id is signed inside rustls's ClientHello finalizer hook: the
//! tag must be part of the ClientHello that rustls hashes into the handshake
//! transcript, otherwise the Finished keys diverge from the server's.
//!
//! Reference: `ihciah/shadow-tls` `docs/protocol-v3-en.md` and `src/util.rs`
//! (HMAC-SHA1, not SHA-256 as the design sketch guessed).
//!
//! The password is fed into HMAC states and never logged; [`ShadowTlsOptions`]
//! redacts it in `Debug`.

use std::fmt;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use shaped_rustls::client::{
    ClientHelloCustomizer, ClientHelloPlan, FinalizesClientHello, WebPkiServerVerifier,
};
use shaped_rustls::pki_types::{CertificateDer, ServerName};
use shaped_rustls::{ClientConfig, ClientConnection, RootCertStore};
use svwin_proto::config::SecretString;
use svwin_transport::reality::RealityStream;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

#[cfg(test)]
mod tests;

type HmacSha1 = Hmac<Sha1>;

/// Default deadline for the ShadowTLS handshake.
pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

const TLS_HEADER_SIZE: usize = 5;
const HMAC_SIZE: usize = 4;
const SESSION_ID_LEN: usize = 32;
const SERVER_RANDOM_LEN: usize = 32;
const MAX_RECORD_PAYLOAD: usize = 16 * 1024;
/// Offset of `legacy_session_id` inside a ClientHello handshake message:
/// type(1) + length(3) + legacy version(2) + random(32) + session id length(1).
const SESSION_ID_OFFSET: usize = 39;

const HANDSHAKE: u8 = 0x16;
const APPLICATION_DATA: u8 = 0x17;
const ALERT: u8 = 0x15;

/// ShadowTLS v3 settings.
#[derive(Clone)]
pub struct ShadowTlsOptions {
    /// Camouflage SNI of the outer TLS handshake. Must be a DNS name.
    pub sni: String,
    /// Pre-shared password, also the HMAC key.
    pub password: SecretString,
    /// Protocol version; only 3 is implemented.
    pub version: u8,
}

impl ShadowTlsOptions {
    /// Creates v3 options.
    pub fn new(sni: impl Into<String>, password: SecretString) -> Self {
        Self {
            sni: sni.into(),
            password,
            version: 3,
        }
    }
}

impl fmt::Debug for ShadowTlsOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The password is the HMAC key: it must never reach a log.
        f.debug_struct("ShadowTlsOptions")
            .field("sni", &self.sni)
            .field("password", &"[redacted]")
            .field("version", &self.version)
            .finish()
    }
}

/// Errors of the ShadowTLS layer.
#[derive(Debug, thiserror::Error)]
pub enum ShadowTlsError {
    /// Socket or stream I/O failure.
    #[error("ShadowTLS I/O error: {0}")]
    Io(#[from] io::Error),
    /// Outer TLS handshake or configuration failure.
    #[error("ShadowTLS TLS error: {0}")]
    Tls(String),
    /// The camouflage SNI is not a usable DNS name.
    #[error("ShadowTLS requires a DNS server name, got {0:?}")]
    InvalidServerName(String),
    /// Only version 3 is implemented.
    #[error("unsupported ShadowTLS version {0}; only v3 is implemented")]
    UnsupportedVersion(u8),
    /// The server never proved knowledge of the password: every wrapped
    /// handshake record failed authentication.
    #[error("ShadowTLS server did not authenticate (wrong password or hijacked traffic)")]
    NotAuthenticated,
    /// Malformed record framing or an unexpected TLS record.
    #[error("ShadowTLS protocol framing error: {0}")]
    Framing(&'static str),
    /// A data-phase record failed HMAC verification (tampering, reordering
    /// or splicing).
    #[error("ShadowTLS data authentication failed")]
    BadHmac,
    /// The handshake deadline expired.
    #[error("ShadowTLS handshake timed out after {0:?}")]
    Timeout(Duration),
    /// The HMAC key was rejected (never happens for HMAC, but the API returns
    /// a result).
    #[error("ShadowTLS invalid HMAC key length")]
    HmacKey,
}

fn hmac_state(password: &[u8], prefix: &[u8]) -> Result<HmacSha1, ShadowTlsError> {
    let mut mac = HmacSha1::new_from_slice(password).map_err(|_| ShadowTlsError::HmacKey)?;
    mac.update(prefix);
    Ok(mac)
}

/// First 4 bytes of the MAC of the current (cloned) state.
fn hmac_tag(state: &HmacSha1) -> [u8; HMAC_SIZE] {
    let clone = state.clone();
    let digest = clone.finalize().into_bytes();
    let mut tag = [0u8; HMAC_SIZE];
    tag.copy_from_slice(&digest[..HMAC_SIZE]);
    tag
}

/// `SHA256(password || ServerRandom)`: XOR key of the wrapped handshake
/// application data.
fn kdf(password: &[u8], server_random: &[u8; SERVER_RANDOM_LEN]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(password);
    hasher.update(server_random);
    hasher.finalize().into()
}

/// Builds the 32-byte ShadowTLS session id for a ClientHello: 28 random bytes
/// followed by the 4-byte HMAC tag of the whole handshake message, hashed with
/// the tag bytes zeroed.
fn sign_session_id(
    hello: &[u8],
    password: &[u8],
    random: &[u8; SESSION_ID_LEN - HMAC_SIZE],
) -> Result<[u8; SESSION_ID_LEN], ShadowTlsError> {
    if hello.len() < SESSION_ID_OFFSET + SESSION_ID_LEN
        || hello.get(SESSION_ID_OFFSET - 1) != Some(&(SESSION_ID_LEN as u8))
    {
        return Err(ShadowTlsError::Framing("unexpected ClientHello shape"));
    }
    let mut session_id = [0u8; SESSION_ID_LEN];
    session_id[..SESSION_ID_LEN - HMAC_SIZE].copy_from_slice(random);

    let mut mac = hmac_state(password, &[])?;
    mac.update(&hello[..SESSION_ID_OFFSET]);
    mac.update(&session_id);
    mac.update(&hello[SESSION_ID_OFFSET + SESSION_ID_LEN..]);
    let digest = mac.finalize().into_bytes();
    session_id[SESSION_ID_LEN - HMAC_SIZE..].copy_from_slice(&digest[..HMAC_SIZE]);
    Ok(session_id)
}

fn random_session_id_prefix() -> Result<[u8; SESSION_ID_LEN - HMAC_SIZE], ShadowTlsError> {
    let mut random = [0u8; SESSION_ID_LEN - HMAC_SIZE];
    getrandom::fill(&mut random).map_err(io::Error::other)?;
    Ok(random)
}

/// Total length of the TLS record at the front of `buf`, if it is complete.
fn record_len(buf: &[u8]) -> Option<usize> {
    let header = buf.get(..TLS_HEADER_SIZE)?;
    let len = usize::from(u16::from_be_bytes([header[3], header[4]]));
    (buf.len() >= TLS_HEADER_SIZE + len).then_some(TLS_HEADER_SIZE + len)
}

/// Signs the ClientHello in place: the session id becomes
/// `28 random bytes || HMAC tag`, and the tag is part of the hello rustls
/// hashes into the transcript.
struct ShadowTlsFinalizer {
    password: SecretString,
}

impl fmt::Debug for ShadowTlsFinalizer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ShadowTlsFinalizer")
    }
}

impl FinalizesClientHello for ShadowTlsFinalizer {
    fn finalize_client_hello(&self, bytes: &mut Vec<u8>) -> Result<(), shaped_rustls::Error> {
        let random = random_session_id_prefix()
            .map_err(|err| shaped_rustls::Error::General(err.to_string()))?;
        let session_id = sign_session_id(bytes, self.password.expose().as_bytes(), &random)
            .map_err(|err| shaped_rustls::Error::General(err.to_string()))?;
        let target = bytes
            .get_mut(SESSION_ID_OFFSET..SESSION_ID_OFFSET + SESSION_ID_LEN)
            .ok_or_else(|| shaped_rustls::Error::General("ShadowTLS: short ClientHello".into()))?;
        target.copy_from_slice(&session_id);
        Ok(())
    }
}

/// Attaches the ShadowTLS finalizer to the default rustls ClientHello.
struct ShadowTlsCustomizer {
    password: SecretString,
}

impl fmt::Debug for ShadowTlsCustomizer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ShadowTlsCustomizer")
    }
}

impl ClientHelloCustomizer for ShadowTlsCustomizer {
    fn build_client_hello_plan(
        &self,
        _context: shaped_rustls::client::ClientHelloContext<'_>,
    ) -> Result<Option<ClientHelloPlan>, shaped_rustls::Error> {
        Ok(Some(ClientHelloPlan::new().with_finalizer(Arc::new(
            ShadowTlsFinalizer {
                password: self.password.clone(),
            },
        ))))
    }
}

/// Client TLS configuration of the ShadowTLS handshake: TLS 1.3 only (v3
/// rejects TLS 1.2), no ALPN (the camouflage site sees a plain HTTPS client).
///
/// Without explicit `roots` the bundled Mozilla root store is used, like
/// REALITY: the platform verifier is built on stock rustls types and cannot be
/// used with the shaped fork.
fn client_config(
    roots: Option<Vec<CertificateDer<'static>>>,
    password: &SecretString,
) -> Result<ClientConfig, ShadowTlsError> {
    let provider = Arc::new(shaped_rustls::crypto::aws_lc_rs::default_provider());
    let mut store = RootCertStore::empty();
    match roots {
        Some(roots) => {
            for cert in roots {
                store
                    .add(cert)
                    .map_err(|err| ShadowTlsError::Tls(err.to_string()))?;
            }
        }
        None => store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
    }
    let verifier = WebPkiServerVerifier::builder_with_provider(Arc::new(store), provider.clone())
        .build()
        .map_err(|err| ShadowTlsError::Tls(err.to_string()))?;
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&shaped_rustls::version::TLS13])
        .map_err(|err| ShadowTlsError::Tls(err.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    config.resumption = shaped_rustls::client::Resumption::disabled();
    config.client_hello_customizer = Some(Arc::new(ShadowTlsCustomizer {
        password: password.clone(),
    }));
    Ok(config)
}

fn server_name(sni: &str) -> Result<ServerName<'static>, ShadowTlsError> {
    let name = ServerName::try_from(sni.to_owned())
        .map_err(|_| ShadowTlsError::InvalidServerName(sni.to_owned()))?;
    if matches!(name, ServerName::IpAddress(_)) {
        return Err(ShadowTlsError::InvalidServerName(sni.to_owned()));
    }
    Ok(name)
}

/// Performs the ShadowTLS v3 handshake over `stream` and returns the stream in
/// the data phase.
///
/// The certificate of the camouflage site is verified against the bundled
/// Mozilla root store.
pub async fn connect<S>(
    stream: S,
    options: &ShadowTlsOptions,
) -> Result<ShadowTlsStream<S>, ShadowTlsError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    connect_inner(stream, options, None).await
}

/// [`connect`] bounded by `timeout`.
pub async fn connect_with_timeout<S>(
    stream: S,
    options: &ShadowTlsOptions,
    timeout: Duration,
) -> Result<ShadowTlsStream<S>, ShadowTlsError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    match tokio::time::timeout(timeout, connect(stream, options)).await {
        Ok(result) => result,
        Err(_) => Err(ShadowTlsError::Timeout(timeout)),
    }
}

/// [`connect`] trusting `roots` instead of the bundled store (tests and
/// private servers).
pub async fn connect_with_roots<S>(
    stream: S,
    options: &ShadowTlsOptions,
    roots: impl IntoIterator<Item = CertificateDer<'static>>,
) -> Result<ShadowTlsStream<S>, ShadowTlsError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    connect_inner(stream, options, Some(roots.into_iter().collect())).await
}

async fn connect_inner<S>(
    stream: S,
    options: &ShadowTlsOptions,
    roots: Option<Vec<CertificateDer<'static>>>,
) -> Result<ShadowTlsStream<S>, ShadowTlsError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if options.version != 3 {
        return Err(ShadowTlsError::UnsupportedVersion(options.version));
    }
    let name = server_name(&options.sni)?;
    let config = client_config(roots, &options.password)?;
    let conn = ClientConnection::new(Arc::new(config), name)
        .map_err(|err| ShadowTlsError::Tls(err.to_string()))?;
    let io = ShadowTlsIo::new(stream, options.password.clone());
    let mut driver = RealityStream::new(io, conn);
    driver.handshake().await?;
    let (io, connection) = driver.into_parts();
    drop(connection);

    let parts = io.into_parts()?;
    if !parts.authorized {
        return Err(ShadowTlsError::NotAuthenticated);
    }
    let server_random = parts
        .server_random
        .ok_or(ShadowTlsError::Framing("missing ServerRandom"))?;
    let password = options.password.expose().as_bytes();
    let mut prefix = [0u8; SERVER_RANDOM_LEN + 1];
    prefix[..SERVER_RANDOM_LEN].copy_from_slice(&server_random);
    prefix[SERVER_RANDOM_LEN] = b'C';
    let write_hmac = hmac_state(password, &prefix)?;
    prefix[SERVER_RANDOM_LEN] = b'S';
    let read_hmac = hmac_state(password, &prefix)?;
    Ok(ShadowTlsStream::new(
        parts.inner,
        parts.leftover,
        write_hmac,
        read_hmac,
        parts.unwrap_hmac,
    ))
}

/// State of the handshake wrapper after the outer TLS handshake ended.
struct ShadowTlsParts<S> {
    inner: S,
    /// Raw bytes already read from `inner` and not consumed yet.
    leftover: Vec<u8>,
    server_random: Option<[u8; SERVER_RANDOM_LEN]>,
    /// Chained HMAC state over the wrapped server flight (residual handshake
    /// records in the data phase).
    unwrap_hmac: Option<HmacSha1>,
    authorized: bool,
}

/// Read wrapper between the socket and rustls during the ShadowTLS handshake.
///
/// It learns `ServerRandom` from ServerHello and unwraps the server's wrapped
/// application data. Writes pass through unchanged.
struct ShadowTlsIo<S> {
    inner: S,
    password: SecretString,
    read_raw: Vec<u8>,
    read_out: Vec<u8>,
    read_eof: bool,
    server_random: Option<[u8; SERVER_RANDOM_LEN]>,
    unwrap_hmac: Option<HmacSha1>,
    xor_key: Option<[u8; 32]>,
    authorized: bool,
}

impl<S> ShadowTlsIo<S> {
    fn new(inner: S, password: SecretString) -> Self {
        Self {
            inner,
            password,
            read_raw: Vec::new(),
            read_out: Vec::new(),
            read_eof: false,
            server_random: None,
            unwrap_hmac: None,
            xor_key: None,
            authorized: false,
        }
    }

    /// Splits the wrapper after the TLS handshake.
    fn into_parts(self) -> Result<ShadowTlsParts<S>, ShadowTlsError> {
        if !self.read_out.is_empty() {
            // rustls always drains whole records; unread unwrapped handshake
            // bytes here would be misinterpreted as data-phase records.
            return Err(ShadowTlsError::Framing("unread handshake data"));
        }
        Ok(ShadowTlsParts {
            inner: self.inner,
            leftover: self.read_raw,
            server_random: self.server_random,
            unwrap_hmac: self.unwrap_hmac,
            authorized: self.authorized,
        })
    }
}

impl<S: AsyncRead + Unpin> ShadowTlsIo<S> {
    /// Reads until at least one complete TLS record is buffered.
    fn poll_fill(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            if record_len(&self.read_raw).is_some() {
                return Poll::Ready(Ok(()));
            }
            let mut chunk = [0u8; 8 * 1024];
            let mut buf = ReadBuf::new(&mut chunk);
            ready!(Pin::new(&mut self.inner).poll_read(cx, &mut buf))?;
            let filled = buf.filled();
            if filled.is_empty() {
                self.read_eof = true;
                return Poll::Ready(if self.read_raw.is_empty() {
                    Ok(())
                } else {
                    Err(io::ErrorKind::UnexpectedEof.into())
                });
            }
            self.read_raw.extend_from_slice(filled);
        }
    }

    /// Moves one complete record from `read_raw` to `read_out`, unwrapping it
    /// when it belongs to the ShadowTLS handshake.
    fn process_record(&mut self) -> Result<(), ShadowTlsError> {
        let total =
            record_len(&self.read_raw).ok_or(ShadowTlsError::Framing("incomplete TLS record"))?;
        let mut record: Vec<u8> = self.read_raw.drain(..total).collect();
        match record.first().copied() {
            Some(HANDSHAKE) if self.server_random.is_none() => self.parse_server_hello(&record)?,
            Some(APPLICATION_DATA) => self.unwrap_application_data(&mut record)?,
            _ => {}
        }
        self.read_out.extend_from_slice(&record);
        Ok(())
    }

    /// Extracts `ServerRandom` from ServerHello.
    fn parse_server_hello(&mut self, record: &[u8]) -> Result<(), ShadowTlsError> {
        let payload = record
            .get(TLS_HEADER_SIZE..)
            .ok_or(ShadowTlsError::Framing("short handshake record"))?;
        if payload.first() != Some(&0x02) || payload.len() < 39 {
            return Ok(());
        }
        // type(1) + length(3) + version(2) then random(32).
        let mut server_random = [0u8; SERVER_RANDOM_LEN];
        server_random.copy_from_slice(&payload[6..38]);
        self.server_random = Some(server_random);
        self.unwrap_hmac = Some(hmac_state(
            self.password.expose().as_bytes(),
            &server_random,
        )?);
        self.xor_key = Some(kdf(self.password.expose().as_bytes(), &server_random));
        Ok(())
    }

    /// Verifies and unwraps one server application-data record of the
    /// handshake phase.
    fn unwrap_application_data(&mut self, record: &mut Vec<u8>) -> Result<(), ShadowTlsError> {
        let Some(hmac) = self.unwrap_hmac.as_mut() else {
            return Ok(());
        };
        let Some(payload) = record.get(TLS_HEADER_SIZE..) else {
            return Ok(());
        };
        if payload.len() <= HMAC_SIZE {
            return Ok(());
        }
        hmac.update(&payload[HMAC_SIZE..]);
        let tag = hmac_tag(hmac);
        if tag != payload[..HMAC_SIZE] {
            return Ok(());
        }
        let Some(key) = self.xor_key.as_ref() else {
            return Ok(());
        };
        for (byte, key) in record[TLS_HEADER_SIZE + HMAC_SIZE..]
            .iter_mut()
            .zip(key.iter().cycle())
        {
            *byte ^= key;
        }
        record.drain(TLS_HEADER_SIZE..TLS_HEADER_SIZE + HMAC_SIZE);
        let new_len = record.len() - TLS_HEADER_SIZE;
        let new_len = u16::try_from(new_len)
            .map_err(|_| ShadowTlsError::Framing("application data too long"))?;
        record[3..5].copy_from_slice(&new_len.to_be_bytes());
        self.authorized = true;
        Ok(())
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for ShadowTlsIo<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if !this.read_out.is_empty() {
                let len = buf.remaining().min(this.read_out.len());
                buf.put_slice(&this.read_out[..len]);
                this.read_out.drain(..len);
                return Poll::Ready(Ok(()));
            }
            if this.read_eof {
                return Poll::Ready(Ok(()));
            }
            ready!(this.poll_fill(cx))?;
            this.process_record().map_err(io::Error::other)?;
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ShadowTlsIo<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// ShadowTLS stream in the data phase: TLS record framing with chained HMAC
/// authentication, no TLS encryption.
pub struct ShadowTlsStream<S> {
    inner: S,
    /// Chained HMAC of the client-to-server stream (`ServerRandom || "C"`).
    write_hmac: HmacSha1,
    /// Chained HMAC of the server-to-client stream (`ServerRandom || "S"`).
    read_hmac: HmacSha1,
    /// Chained HMAC of the residual handshake flight
    /// (`ServerRandom || ""`); disabled after the first record it rejects.
    ignore_hmac: Option<HmacSha1>,
    read_raw: Vec<u8>,
    read_plain: Vec<u8>,
    pending: Vec<u8>,
    pending_offset: usize,
    read_eof: bool,
}

impl<S> ShadowTlsStream<S> {
    fn new(
        inner: S,
        leftover: Vec<u8>,
        write_hmac: HmacSha1,
        read_hmac: HmacSha1,
        ignore_hmac: Option<HmacSha1>,
    ) -> Self {
        Self {
            inner,
            write_hmac,
            read_hmac,
            ignore_hmac,
            read_raw: leftover,
            read_plain: Vec::new(),
            pending: Vec::new(),
            pending_offset: 0,
            read_eof: false,
        }
    }
}

impl<S: AsyncRead + Unpin> ShadowTlsStream<S> {
    fn poll_fill(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            if record_len(&self.read_raw).is_some() {
                return Poll::Ready(Ok(()));
            }
            let mut chunk = [0u8; 8 * 1024];
            let mut buf = ReadBuf::new(&mut chunk);
            ready!(Pin::new(&mut self.inner).poll_read(cx, &mut buf))?;
            let filled = buf.filled();
            if filled.is_empty() {
                self.read_eof = true;
                return Poll::Ready(if self.read_raw.is_empty() {
                    Ok(())
                } else {
                    Err(io::ErrorKind::UnexpectedEof.into())
                });
            }
            self.read_raw.extend_from_slice(filled);
        }
    }

    /// Verifies one data-phase record and appends its plaintext to
    /// `read_plain`.
    fn process_record(&mut self) -> Result<(), ShadowTlsError> {
        let total =
            record_len(&self.read_raw).ok_or(ShadowTlsError::Framing("incomplete data record"))?;
        let record: Vec<u8> = self.read_raw.drain(..total).collect();
        match record.first().copied() {
            Some(APPLICATION_DATA) => {
                let content = record
                    .get(TLS_HEADER_SIZE..)
                    .ok_or(ShadowTlsError::Framing("short data record"))?;
                if content.len() < HMAC_SIZE {
                    return Err(ShadowTlsError::Framing("data record without HMAC"));
                }
                if let Some(ignore) = self.ignore_hmac.as_mut() {
                    ignore.update(&content[HMAC_SIZE..]);
                    let tag = hmac_tag(ignore);
                    if tag == content[..HMAC_SIZE] {
                        // Residual TLS handshake frame from the camouflage site.
                        return Ok(());
                    }
                    self.ignore_hmac = None;
                }
                self.read_hmac.update(&content[HMAC_SIZE..]);
                let tag = hmac_tag(&self.read_hmac);
                self.read_hmac.update(&tag);
                if tag != content[..HMAC_SIZE] {
                    return Err(ShadowTlsError::BadHmac);
                }
                self.read_plain.extend_from_slice(&content[HMAC_SIZE..]);
                Ok(())
            }
            // A close_notify (or any alert) ends the stream.
            Some(ALERT) => {
                self.read_eof = true;
                Ok(())
            }
            Some(other) => Err(ShadowTlsError::Framing(match other {
                HANDSHAKE => "unexpected handshake record in the data phase",
                _ => "unexpected record type in the data phase",
            })),
            None => Err(ShadowTlsError::Framing("empty record")),
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for ShadowTlsStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if !this.read_plain.is_empty() {
                let len = buf.remaining().min(this.read_plain.len());
                buf.put_slice(&this.read_plain[..len]);
                this.read_plain.drain(..len);
                return Poll::Ready(Ok(()));
            }
            if this.read_eof {
                return Poll::Ready(Ok(()));
            }
            ready!(this.poll_fill(cx))?;
            this.process_record().map_err(io::Error::other)?;
        }
    }
}

impl<S: AsyncWrite + Unpin> ShadowTlsStream<S> {
    fn poll_flush_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.pending_offset < self.pending.len() {
            let rest = &self.pending[self.pending_offset..];
            match Pin::new(&mut self.inner).poll_write(cx, rest) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                Poll::Ready(Ok(written)) => self.pending_offset += written,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.pending.clear();
        self.pending_offset = 0;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ShadowTlsStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(this.poll_flush_pending(cx))?;
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let len = buf.len().min(MAX_RECORD_PAYLOAD);
        let plaintext = &buf[..len];
        this.write_hmac.update(plaintext);
        let tag = hmac_tag(&this.write_hmac);
        this.write_hmac.update(&tag);
        let record_len = u16::try_from(HMAC_SIZE + len).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "ShadowTLS: record too long")
        })?;
        this.pending
            .extend_from_slice(&[APPLICATION_DATA, 0x03, 0x03]);
        this.pending.extend_from_slice(&record_len.to_be_bytes());
        this.pending.extend_from_slice(&tag);
        this.pending.extend_from_slice(plaintext);
        // The record is queued: accept the bytes even if flushing is not
        // complete yet.
        match this.poll_flush_pending(cx) {
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            _ => Poll::Ready(Ok(len)),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_flush_pending(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_flush_pending(cx))?;
        // Best-effort close_notify so the peer sees a clean TLS shutdown.
        this.pending
            .extend_from_slice(&[ALERT, 0x03, 0x03, 0x00, 0x02, 0x01, 0x00]);
        let _ = this.poll_flush_pending(cx);
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

impl<S: fmt::Debug> fmt::Debug for ShadowTlsStream<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShadowTlsStream")
            .field("inner", &self.inner)
            .finish_non_exhaustive()
    }
}
