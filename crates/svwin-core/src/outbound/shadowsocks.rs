//! Shadowsocks outbound over TCP and UDP (design §3.3).
//!
//! # Crate choice
//!
//! Stream cryptography comes from `shadowsocks-crypto` (MIT), the crypto crate
//! of shadowsocks-rust, instead of the full `shadowsocks` proxy crate. It
//! exposes exactly the primitives this outbound needs
//! ([`shadowsocks_crypto::v1::Cipher`] for SIP004 AEAD,
//! [`shadowsocks_crypto::v2::tcp::TcpCipher`] for SIP022 and the AEAD-2022 UDP
//! ciphers) without pulling in the proxy runtime, DNS stack or TUN code. The
//! AEAD framing is implemented here because the outbound layer needs it as a
//! plain `AsyncRead`/`AsyncWrite` stream.
//!
//! # Scope
//!
//! TCP and native UDP datagrams. Legacy UDP packets are
//! `salt | AEAD(address | payload)`; AEAD-2022 packets follow SIP022 (session
//! and packet ids, header replay window, timestamp check).
//!
//! SS2022 salts are freshly random per connection and the response header must
//! echo the request salt inside the 30 second timestamp window, which is the
//! client-side replay check. A server-side replay cache is not needed by a
//! client outbound.
//!
//! # Multi-user and relay (EIH)
//!
//! A SS2022 password may be a `:`-separated PSK chain
//! `iPSK1:...:iPSKn:uPSK` (SIP022 extension "Extensible Identity Headers",
//! as implemented by Xray's `shadowsocks_2022` and shadowsocks-rust). Every
//! identity layer encrypts the next layer's BLAKE3 PSK hash into a 16-byte
//! block after the salt; a multi-user server or a relay decrypts its layer,
//! looks the hash up and either selects the user PSK or forwards the rest.
//! The session itself is always encrypted with the final (user) PSK.

use std::fmt;
use std::future::Future;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::fd::AsRawFd;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit as BlockKeyInit};
use aes::{Aes128, Aes256};
use base64::Engine as _;
use bytes::{BufMut, Bytes, BytesMut};
use shadowsocks_crypto::CipherKind;
use shadowsocks_crypto::v1::Cipher;
use shadowsocks_crypto::v2::tcp::TcpCipher;
use shadowsocks_crypto::v2::udp::{AesGcmCipher, ChaCha20Poly1305Cipher};
use svwin_proto::config::{Endpoint, SecretString, SsMethod};
use svwin_proto::vless::VlessAddress;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{UdpSocket, lookup_host};
use zeroize::Zeroizing;

use super::{
    BoxedStream, MAX_UDP_PAYLOAD, OpenUdpFuture, Outbound, OutboundError, SharedProtector, Target,
    UdpSession,
};

/// Default deadline for TCP connect and the first Shadowsocks packet.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Maximum AEAD payload of the legacy SIP004 framing (`0x3FFF`).
const MAX_PAYLOAD_AEAD: usize = 0x3FFF;

/// Maximum AEAD-2022 payload (`u16::MAX`).
const MAX_PAYLOAD_2022: usize = 0xFFFF;

/// Bytes read from the socket per read call, and the largest plaintext
/// sealed before one write of the pending buffer.
///
/// Both match the relay's 64 KiB transfer buffer: one read can hold several
/// AEAD chunks and one write hands the whole relay chunk to the socket in a
/// single syscall instead of one per chunk.
const READ_CHUNK: usize = 64 * 1024;
const WRITE_BATCH: usize = 64 * 1024;

/// Allowed clock skew of an AEAD-2022 header timestamp, in seconds.
const TIMESTAMP_MAX_DIFF: u64 = 30;

/// Longest AEAD-2022 request padding (SIP022, Xray uses 900).
const PADDING_2022_MAX: usize = 900;

/// BLAKE3 key-derivation context of an AEAD-2022 identity subkey (EIH).
const EIH_CONTEXT: &str = "shadowsocks 2022 identity subkey";

/// Length of one encrypted identity header (one AES block).
const EIH_LEN: usize = 16;

/// AEAD-2022 cipher selection (SIP022).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ss2022Method {
    /// `2022-blake3-aes-128-gcm`.
    Aes128Gcm,
    /// `2022-blake3-aes-256-gcm`.
    Aes256Gcm,
    /// `2022-blake3-chacha20-poly1305`.
    ChaCha20Poly1305,
}

impl Ss2022Method {
    fn cipher_kind(self) -> CipherKind {
        match self {
            Self::Aes128Gcm => CipherKind::AEAD2022_BLAKE3_AES_128_GCM,
            Self::Aes256Gcm => CipherKind::AEAD2022_BLAKE3_AES_256_GCM,
            Self::ChaCha20Poly1305 => CipherKind::AEAD2022_BLAKE3_CHACHA20_POLY1305,
        }
    }
}

/// Shadowsocks outbound connector.
#[derive(Clone, Debug)]
pub struct ShadowsocksOutbound {
    /// Proxy server endpoint; `None` for connectors that dial explicitly.
    endpoint: Option<Endpoint>,
    kind: CipherKind,
    password: SecretString,
    /// AEAD-2022 PSK chain, outermost identity first and the user PSK last;
    /// empty for legacy AEAD.
    psks: PskChain,
    protector: SharedProtector,
    /// Happy Eyeballs policy for the server dial. The Shadowsocks config
    /// variant carries no `sockopt`, so this is set programmatically.
    happy_eyeballs: super::HappyEyeballs,
}

/// AEAD-2022 PSK chain, wiped on drop and redacted in `Debug` output.
#[derive(Clone, Default)]
struct PskChain(Vec<Zeroizing<Vec<u8>>>);

impl PskChain {
    fn keys(&self) -> &[Zeroizing<Vec<u8>>] {
        &self.0
    }

    fn len(&self) -> usize {
        self.0.len()
    }
}

impl fmt::Debug for PskChain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PskChain")
            .field("layers", &self.0.len())
            .finish()
    }
}

impl ShadowsocksOutbound {
    /// Creates a legacy AEAD connector bound to `endpoint`.
    ///
    /// `password` is the Shadowsocks password; the master key is derived with
    /// OpenSSL's `EVP_BytesToKey` on every connection.
    pub fn new(
        endpoint: Endpoint,
        method: SsMethod,
        password: SecretString,
        protector: SharedProtector,
    ) -> Result<Self, OutboundError> {
        let kind = legacy_cipher(method).ok_or_else(|| {
            OutboundError::Unsupported(format!("shadowsocks method {}", method_name(method)))
        })?;
        Ok(Self {
            endpoint: Some(endpoint),
            kind,
            password,
            psks: PskChain::default(),
            protector,
            happy_eyeballs: super::HappyEyeballs::Auto,
        })
    }

    /// Applies the Happy Eyeballs policy to the server dial.
    pub fn with_happy_eyeballs(mut self, happy: super::HappyEyeballs) -> Self {
        self.happy_eyeballs = happy;
        self
    }

    /// Creates an AEAD-2022 connector bound to `endpoint`.
    ///
    /// `psk` is the base64 pre-shared key from the server configuration or a
    /// `:`-separated chain `iPSK1:...:iPSKn:uPSK` for a multi-user server or a
    /// relay (EIH). Every key is validated against the cipher key length here
    /// and decoded again for each connection.
    pub fn new_2022(
        endpoint: Endpoint,
        method: Ss2022Method,
        psk: SecretString,
        protector: SharedProtector,
    ) -> Result<Self, OutboundError> {
        let kind = method.cipher_kind();
        let psks = decode_psk_list(&psk, kind)?;
        if psks.len() > 1 && matches!(kind, CipherKind::AEAD2022_BLAKE3_CHACHA20_POLY1305) {
            // EIH is AES-block based: Xray and shadowsocks-rust reject a PSK
            // chain for the ChaCha method as well.
            return Err(OutboundError::Unsupported(
                "shadowsocks 2022 EIH is only defined for AES methods".to_string(),
            ));
        }
        Ok(Self {
            endpoint: Some(endpoint),
            kind,
            password: psk,
            psks,
            protector,
            happy_eyeballs: super::HappyEyeballs::Auto,
        })
    }

    /// Builds a connector from the parsed configuration.
    ///
    /// AEAD-2022 methods reuse `password` as the base64 PSK.
    pub fn from_config(
        endpoint: Endpoint,
        method: SsMethod,
        password: SecretString,
        protector: SharedProtector,
    ) -> Result<Self, OutboundError> {
        match method {
            SsMethod::Aead2022Aes128Gcm => {
                Self::new_2022(endpoint, Ss2022Method::Aes128Gcm, password, protector)
            }
            SsMethod::Aead2022Aes256Gcm => {
                Self::new_2022(endpoint, Ss2022Method::Aes256Gcm, password, protector)
            }
            SsMethod::Aead2022ChaCha20Poly1305 => Self::new_2022(
                endpoint,
                Ss2022Method::ChaCha20Poly1305,
                password,
                protector,
            ),
            _ => Self::new(endpoint, method, password, protector),
        }
    }

    /// Connects to `endpoint` and asks it to open `target`, with the default
    /// timeout.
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
        match tokio::time::timeout(timeout, self.connect_inner(endpoint, target)).await {
            Ok(result) => result,
            Err(_) => Err(OutboundError::Timeout(timeout)),
        }
    }

    async fn connect_inner(
        &self,
        endpoint: &Endpoint,
        target: Target,
    ) -> Result<BoxedStream, OutboundError> {
        // Protect before connect: the SYN must leave the tunnel (design §1.4).
        let tcp = super::connect_tcp_with(
            &endpoint.host,
            endpoint.port,
            self.protector.as_ref(),
            super::DialStrategy::AsIs,
            self.happy_eyeballs,
            super::DEFAULT_DIAL_TIMEOUT,
        )
        .await?;
        let key = self.derive_key()?;
        let address = super::encode_socks_address(&target.address, target.port)?;

        let mut salt = vec![0u8; self.kind.salt_len()];
        shadowsocks_crypto::utils::random_iv_or_salt(&mut salt);
        let cipher = if self.kind.is_aead_2022() {
            CipherState::V2(TcpCipher::new(self.kind, &key, &salt))
        } else {
            CipherState::V1(Box::new(Cipher::new(self.kind, &key, &salt)))
        };
        let eih = self.eih_headers(&salt);
        let mut stream = ShadowsocksStream::new(tcp, self.kind, key, salt, cipher);
        stream.send_handshake(&address, &eih).await?;
        Ok(Box::new(stream))
    }

    /// Opens a native UDP session to `target` through `endpoint`.
    pub async fn open_udp_to(
        &self,
        endpoint: &Endpoint,
        target: Target,
    ) -> Result<Box<dyn UdpSession>, OutboundError> {
        self.open_udp_to_with_timeout(endpoint, target, DEFAULT_CONNECT_TIMEOUT)
            .await
    }

    /// Opens a native UDP session to `target`, bounded by `timeout`.
    pub async fn open_udp_to_with_timeout(
        &self,
        endpoint: &Endpoint,
        target: Target,
        timeout: Duration,
    ) -> Result<Box<dyn UdpSession>, OutboundError> {
        match tokio::time::timeout(timeout, self.open_udp_inner(endpoint, target)).await {
            Ok(result) => result,
            Err(_) => Err(OutboundError::Timeout(timeout)),
        }
    }

    async fn open_udp_inner(
        &self,
        endpoint: &Endpoint,
        target: Target,
    ) -> Result<Box<dyn UdpSession>, OutboundError> {
        let address = lookup_host((endpoint.host.as_str(), endpoint.port))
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
        let bind: std::net::SocketAddr = if address.is_ipv4() {
            (Ipv4Addr::UNSPECIFIED, 0).into()
        } else {
            (Ipv6Addr::UNSPECIFIED, 0).into()
        };
        let socket = UdpSocket::bind(bind).await?;
        // Protect before connect: the datagram must leave the tunnel.
        self.protector.protect(socket.as_raw_fd())?;
        socket.connect(address).await?;
        let target = super::encode_socks_address(&target.address, target.port)?;
        let codec = if self.kind.is_aead_2022() {
            UdpCodec::new_2022(self.kind, self.psks.keys())?
        } else {
            UdpCodec::new_legacy(self.kind, self.derive_key()?)
        };
        Ok(Box::new(ShadowsocksUdpSession {
            socket,
            target,
            codec,
            // Reused receive scratch (ciphertext of a max datagram + overhead).
            buffer: vec![0u8; MAX_UDP_PAYLOAD + 128],
        }))
    }

    /// Derives the master key: `EVP_BytesToKey` for legacy AEAD, the final
    /// (user) PSK of the chain for AEAD-2022. The key is wiped when it is
    /// dropped.
    fn derive_key(&self) -> Result<Zeroizing<Vec<u8>>, OutboundError> {
        let mut key = Zeroizing::new(vec![0u8; self.kind.key_len()]);
        if self.kind.is_aead_2022() {
            let psk = self.psks.keys().last().ok_or_else(invalid_psk)?;
            key.copy_from_slice(psk);
        } else {
            shadowsocks_crypto::v1::openssl_bytes_to_key(
                self.password.expose().as_bytes(),
                &mut key[..],
            );
        }
        Ok(key)
    }

    /// Encrypts one identity header per key of the chain except the last.
    ///
    /// `EIH_i = AES(derive_key("shadowsocks 2022 identity subkey", psk_i || salt),
    /// BLAKE3(psk_{i+1})[..16])` (SIP022 EIH extension). Empty for a single PSK.
    fn eih_headers(&self, salt: &[u8]) -> Vec<u8> {
        if self.psks.len() < 2 {
            return Vec::new();
        }
        let mut out = Vec::with_capacity((self.psks.len() - 1) * EIH_LEN);
        for pair in self.psks.keys().windows(2) {
            out.extend_from_slice(&encrypt_identity_header(
                &pair[0],
                &pair[1],
                salt,
                self.kind.key_len(),
            ));
        }
        out
    }
}

impl Outbound for ShadowsocksOutbound {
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
        // One connected socket to the server carries every destination: the
        // server's NAT decides the external mapping.
        true
    }
}

/// Mux over Shadowsocks: Xray has no dedicated mux command for SS, so the
/// physical connection is a plain SS stream to `v1.mux.cool:9527`; the SS
/// server's inbound dispatcher answers that destination with a mux server
/// (the same path as Trojan).
impl crate::mux::MuxCarrier for ShadowsocksOutbound {
    fn open_carrier(
        &self,
    ) -> Pin<Box<dyn Future<Output = Result<BoxedStream, OutboundError>> + Send + '_>> {
        Box::pin(async move {
            let endpoint = self
                .endpoint
                .as_ref()
                .ok_or(OutboundError::MissingEndpoint)?;
            let target = Target {
                address: VlessAddress::Domain(crate::mux::MUX_COOL_ADDRESS.into()),
                port: crate::mux::MUX_COOL_PORT,
            };
            self.connect_to(endpoint, target).await
        })
    }

    fn open_native_udp<'a>(&'a self, target: Target) -> OpenUdpFuture<'a> {
        self.open_udp(target)
    }
}

fn method_name(method: SsMethod) -> &'static str {
    match method {
        SsMethod::Aes128Gcm => "aes-128-gcm",
        SsMethod::Aes256Gcm => "aes-256-gcm",
        SsMethod::ChaCha20Poly1305 => "chacha20-ietf-poly1305",
        SsMethod::XChaCha20Poly1305 => "xchacha20-ietf-poly1305",
        SsMethod::Aead2022Aes128Gcm => "2022-blake3-aes-128-gcm",
        SsMethod::Aead2022Aes256Gcm => "2022-blake3-aes-256-gcm",
        SsMethod::Aead2022ChaCha20Poly1305 => "2022-blake3-chacha20-poly1305",
    }
}

fn legacy_cipher(method: SsMethod) -> Option<CipherKind> {
    match method {
        SsMethod::Aes128Gcm => Some(CipherKind::AES_128_GCM),
        SsMethod::Aes256Gcm => Some(CipherKind::AES_256_GCM),
        SsMethod::ChaCha20Poly1305 => Some(CipherKind::CHACHA20_POLY1305),
        // Needs the `v1-aead-extra` crypto features, which are not enabled.
        SsMethod::XChaCha20Poly1305 => Some(CipherKind::XCHACHA20_POLY1305),
        // AEAD-2022 is built by `from_config` before reaching this function.
        SsMethod::Aead2022Aes128Gcm
        | SsMethod::Aead2022Aes256Gcm
        | SsMethod::Aead2022ChaCha20Poly1305 => None,
    }
}

/// Base64 engine that accepts both padded and unpadded PSKs.
const PSK_BASE64: base64::engine::GeneralPurpose = base64::engine::GeneralPurpose::new(
    &base64::alphabet::STANDARD,
    base64::engine::GeneralPurposeConfig::new()
        .with_decode_padding_mode(base64::engine::DecodePaddingMode::Indifferent),
);

fn decode_psk(psk: &SecretString, kind: CipherKind) -> Result<Zeroizing<Vec<u8>>, OutboundError> {
    let decoded = PSK_BASE64.decode(psk.expose()).map_err(|_| invalid_psk())?;
    if decoded.len() != kind.key_len() {
        return Err(invalid_psk());
    }
    Ok(Zeroizing::new(decoded))
}

/// Decodes a `:`-separated AEAD-2022 PSK chain (`iPSK1:...:uPSK`).
fn decode_psk_list(psk: &SecretString, kind: CipherKind) -> Result<PskChain, OutboundError> {
    if !kind.is_aead_2022() {
        return Ok(PskChain(vec![decode_psk(psk, kind)?]));
    }
    let keys = psk
        .expose()
        .split(':')
        .map(|part| {
            let decoded = PSK_BASE64.decode(part).map_err(|_| invalid_psk())?;
            if decoded.len() != kind.key_len() {
                return Err(invalid_psk());
            }
            Ok(Zeroizing::new(decoded))
        })
        .collect::<Result<Vec<_>, OutboundError>>()?;
    Ok(PskChain(keys))
}

fn invalid_psk() -> OutboundError {
    OutboundError::Io(io::Error::new(
        io::ErrorKind::InvalidInput,
        "shadowsocks 2022 psk must be base64 of the cipher key length",
    ))
}

/// Identity subkey of one EIH layer: BLAKE3 in key-derivation mode over
/// `psk || salt` (SIP022 EIH extension).
fn identity_subkey(psk: &[u8], salt: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut hasher = blake3::Hasher::new_derive_key(EIH_CONTEXT);
    hasher.update(psk);
    hasher.update(salt);
    let mut subkey = Zeroizing::new([0u8; 32]);
    hasher.finalize_xof().fill(&mut subkey[..]);
    subkey
}

/// First 16 bytes of the BLAKE3 hash of a PSK: the plaintext of an EIH layer.
fn user_psk_hash(psk: &[u8]) -> [u8; EIH_LEN] {
    let hash = blake3::hash(psk);
    let mut out = [0u8; EIH_LEN];
    out.copy_from_slice(&hash.as_bytes()[..EIH_LEN]);
    out
}

/// Encrypts one identity header with the AES block cipher of `psk`'s layer.
fn encrypt_identity_header(
    psk: &[u8],
    next_psk: &[u8],
    salt: &[u8],
    key_len: usize,
) -> [u8; EIH_LEN] {
    let subkey = identity_subkey(psk, salt);
    let mut block = user_psk_hash(next_psk);
    match key_len {
        16 => Aes128::new_from_slice(&subkey[..16])
            .expect("identity subkey length")
            .encrypt_block((&mut block).into()),
        _ => Aes256::new_from_slice(&subkey[..32])
            .expect("identity subkey length")
            .encrypt_block((&mut block).into()),
    }
    block
}

/// One direction of a Shadowsocks AEAD cipher.
enum CipherState {
    /// Legacy AEAD (SIP004), nonce counter included. Boxed: the cipher is a
    /// union of every supported AEAD and dwarfs the AEAD-2022 one.
    V1(Box<Cipher>),
    /// AEAD-2022 (SIP022), nonce counter included.
    V2(TcpCipher),
}

impl CipherState {
    fn encrypt(&mut self, packet: &mut [u8]) {
        match self {
            Self::V1(cipher) => cipher.encrypt_packet(packet),
            Self::V2(cipher) => cipher.encrypt_packet(packet),
        }
    }

    fn decrypt(&mut self, packet: &mut [u8]) -> bool {
        match self {
            Self::V1(cipher) => cipher.decrypt_packet(packet),
            Self::V2(cipher) => cipher.decrypt_packet(packet),
        }
    }
}

/// Decryption state of the server-to-client direction.
enum ReadState {
    /// Waiting for the response salt.
    Salt,
    /// AEAD-2022 only: waiting for the response header packet.
    Header,
    /// Waiting for a length packet.
    Length,
    /// Waiting for a data packet of the given plaintext length.
    Data(usize),
}

/// Encrypted Shadowsocks stream.
pub struct ShadowsocksStream<S> {
    inner: S,
    kind: CipherKind,
    /// Master key, kept to initialise the response cipher after its salt and
    /// wiped on drop.
    key: Zeroizing<Vec<u8>>,
    /// Salt sent to the server; an AEAD-2022 response must echo it.
    sent_salt: Vec<u8>,
    write_cipher: CipherState,
    /// AEAD-2022: the next chunk is the first one and carries the header
    /// packet (type, timestamp, length).
    write_first: bool,
    pending: BytesMut,
    pending_pos: usize,
    read_cipher: Option<CipherState>,
    read_state: ReadState,
    read_raw: BytesMut,
    read_plain: BytesMut,
    read_pos: usize,
    /// A read error was swallowed after a short read; the next call reports
    /// it instead of parsing the half-consumed record stream. Kind and
    /// message are kept because relay/mux tell a clean close
    /// (`UnexpectedEof`) from a real failure by the kind.
    failed: Option<(io::ErrorKind, String)>,
}

impl<S> ShadowsocksStream<S> {
    fn new(
        inner: S,
        kind: CipherKind,
        key: Zeroizing<Vec<u8>>,
        salt: Vec<u8>,
        write_cipher: CipherState,
    ) -> Self {
        Self {
            inner,
            kind,
            key,
            sent_salt: salt,
            write_cipher,
            write_first: true,
            pending: BytesMut::new(),
            pending_pos: 0,
            read_cipher: None,
            read_state: ReadState::Salt,
            read_raw: BytesMut::new(),
            read_plain: BytesMut::new(),
            read_pos: 0,
            failed: None,
        }
    }
}

impl<S: AsyncWrite + Unpin> ShadowsocksStream<S> {
    /// Sends the salt, the EIH layers and the first chunk that carries the
    /// target address.
    async fn send_handshake(&mut self, address: &[u8], eih: &[u8]) -> io::Result<()> {
        let mut plaintext = address.to_vec();
        if self.kind.is_aead_2022() {
            // SIP022 §3.1.4: a request without payload must carry padding,
            // otherwise the server rejects it. Xray picks 1..=900 zeros.
            let mut random = [0u8; 2];
            getrandom::fill(&mut random)
                .map_err(|error| io::Error::other(format!("random source failed: {error}")))?;
            let padding = usize::from(u16::from_be_bytes(random)) % PADDING_2022_MAX + 1;
            plaintext.extend_from_slice(&(padding as u16).to_be_bytes());
            plaintext.resize(plaintext.len() + padding, 0);
        }
        let mut out = BytesMut::new();
        out.extend_from_slice(&self.sent_salt);
        // EIH sits between salt and the AEAD chunks (SIP022 EIH extension).
        out.extend_from_slice(eih);
        self.encode_chunk(&mut out, &plaintext)?;
        self.inner.write_all(&out).await?;
        self.inner.flush().await
    }

    /// Appends one length packet and one data packet to `out`.
    fn encode_chunk(&mut self, out: &mut BytesMut, data: &[u8]) -> io::Result<()> {
        let length = u16::try_from(data.len()).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "shadowsocks chunk too long")
        })?;
        let tag = self.kind.tag_len();

        if self.kind.is_aead_2022() && self.write_first {
            // AEAD(TYPE | TIMESTAMP | LENGTH) (SIP022 TCP request header).
            // The first data packet is not preceded by a length packet: its
            // length is inside the header.
            let mut header = [0u8; 1 + 8 + 2];
            header[0] = 0; // client to server
            header[1..9].copy_from_slice(&now_timestamp()?.to_be_bytes());
            header[9..11].copy_from_slice(&length.to_be_bytes());
            let start = out.len();
            out.extend_from_slice(&header);
            out.resize(start + header.len() + tag, 0);
            self.write_cipher.encrypt(&mut out[start..]);
            self.write_first = false;

            let start = out.len();
            out.extend_from_slice(data);
            out.resize(start + data.len() + tag, 0);
            self.write_cipher.encrypt(&mut out[start..]);
            return Ok(());
        }

        // AEAD(LENGTH)
        let start = out.len();
        out.extend_from_slice(&length.to_be_bytes());
        out.resize(start + 2 + tag, 0);
        self.write_cipher.encrypt(&mut out[start..]);

        // AEAD(DATA)
        let start = out.len();
        out.extend_from_slice(data);
        out.resize(start + data.len() + tag, 0);
        self.write_cipher.encrypt(&mut out[start..]);
        Ok(())
    }
}

impl<S: AsyncRead + Unpin> ShadowsocksStream<S> {
    fn poll_read_decrypted(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let mut copied = false;
        // Once a chunk was copied into `buf`, a would-block or a late error
        // becomes a short read; a swallowed error is remembered in `failed`
        // and reported by the next call.
        macro_rules! bail {
            ($error:expr) => {{
                let error = $error;
                self.failed = Some((error.kind(), error.to_string()));
                return if copied {
                    Poll::Ready(Ok(()))
                } else {
                    Poll::Ready(Err(error))
                };
            }};
        }
        macro_rules! attempt {
            ($result:expr) => {
                match $result {
                    Ok(value) => value,
                    Err(error) => bail!(error),
                }
            };
        }
        macro_rules! fill {
            ($needed:expr) => {
                match poll_fill(cx, &mut self.inner, &mut self.read_raw, $needed) {
                    Poll::Ready(Ok(fill)) => fill,
                    Poll::Ready(Err(error)) => bail!(error),
                    Poll::Pending => {
                        if copied {
                            return Poll::Ready(Ok(()));
                        }
                        return Poll::Pending;
                    }
                }
            };
        }
        loop {
            // Hand out everything already decrypted before asking for more:
            // one poll fills the whole caller buffer from several chunks.
            if self.read_pos < self.read_plain.len() {
                let available = &self.read_plain[self.read_pos..];
                let take = available.len().min(buf.remaining());
                buf.put_slice(&available[..take]);
                self.read_pos += take;
                copied = true;
                if self.read_pos == self.read_plain.len() {
                    self.read_plain.clear();
                    self.read_pos = 0;
                }
                if buf.remaining() == 0 {
                    return Poll::Ready(Ok(()));
                }
                continue;
            }
            if let Some((kind, message)) = &self.failed {
                return if copied {
                    Poll::Ready(Ok(()))
                } else {
                    Poll::Ready(Err(io::Error::new(*kind, message.clone())))
                };
            }

            match self.read_state {
                ReadState::Salt => {
                    let salt_len = self.kind.salt_len();
                    if matches!(fill!(salt_len), Fill::Eof) {
                        // Closed before the response started: clean EOF.
                        return Poll::Ready(Ok(()));
                    }
                    let salt = self.read_raw.split_to(salt_len);
                    let cipher = if self.kind.is_aead_2022() {
                        CipherState::V2(TcpCipher::new(self.kind, &self.key, &salt))
                    } else {
                        CipherState::V1(Box::new(Cipher::new(self.kind, &self.key, &salt)))
                    };
                    self.read_cipher = Some(cipher);
                    self.read_state = if self.kind.is_aead_2022() {
                        ReadState::Header
                    } else {
                        ReadState::Length
                    };
                }
                ReadState::Header => {
                    let tag = self.kind.tag_len();
                    let needed = 1 + 8 + self.kind.key_len() + 2 + tag;
                    if matches!(fill!(needed), Fill::Eof) {
                        // The salt was already read: this is a truncated header.
                        bail!(unexpected_eof());
                    }
                    let mut packet = self.read_raw.split_to(needed);
                    let cipher = match self.read_cipher.as_mut() {
                        Some(cipher) => cipher,
                        None => bail!(io::Error::other("shadowsocks cipher is not initialised")),
                    };
                    if !cipher.decrypt(&mut packet) {
                        bail!(decrypt_error());
                    }
                    let plain = &packet[..needed - tag];
                    attempt!(validate_header(plain, self.kind.key_len(), &self.sent_salt));
                    let length = u16::from_be_bytes([
                        plain[9 + self.kind.key_len()],
                        plain[10 + self.kind.key_len()],
                    ]);
                    // A zero initial payload carries no data chunk; the next
                    // bytes are already a regular length packet (this happens
                    // when the server closes before sending any payload).
                    self.read_state = if length == 0 {
                        ReadState::Length
                    } else {
                        ReadState::Data(usize::from(length))
                    };
                }
                ReadState::Length => {
                    let tag = self.kind.tag_len();
                    if matches!(fill!(2 + tag), Fill::Eof) {
                        // Closed on a chunk boundary: clean end of stream.
                        return Poll::Ready(Ok(()));
                    }
                    let mut packet = self.read_raw.split_to(2 + tag);
                    let cipher = match self.read_cipher.as_mut() {
                        Some(cipher) => cipher,
                        None => bail!(io::Error::other("shadowsocks cipher is not initialised")),
                    };
                    if !cipher.decrypt(&mut packet) {
                        bail!(decrypt_error());
                    }
                    let length = u16::from_be_bytes([packet[0], packet[1]]);
                    if !self.kind.is_aead_2022() && usize::from(length) > MAX_PAYLOAD_AEAD {
                        // SIP004 requires the two highest bits of the length
                        // to be zero.
                        bail!(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "shadowsocks length exceeds the AEAD limit",
                        ));
                    }
                    self.read_state = ReadState::Data(usize::from(length));
                }
                ReadState::Data(length) => {
                    let tag = self.kind.tag_len();
                    if matches!(fill!(length + tag), Fill::Eof) {
                        // The length was read: this is a truncated data packet.
                        bail!(unexpected_eof());
                    }
                    let mut packet = self.read_raw.split_to(length + tag);
                    let cipher = match self.read_cipher.as_mut() {
                        Some(cipher) => cipher,
                        None => bail!(io::Error::other("shadowsocks cipher is not initialised")),
                    };
                    if !cipher.decrypt(&mut packet) {
                        bail!(decrypt_error());
                    }
                    packet.truncate(length);
                    self.read_plain = packet;
                    self.read_pos = 0;
                    self.read_state = ReadState::Length;
                }
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for ShadowsocksStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.get_mut().poll_read_decrypted(cx, buf)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for ShadowsocksStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(this.poll_drain(cx))?;
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let max = if this.kind.is_aead_2022() {
            MAX_PAYLOAD_2022
        } else {
            MAX_PAYLOAD_AEAD
        };
        // `poll_drain` above emptied `pending`: encode into its capacity
        // instead of building a throwaway packet and copying it over, and
        // encode a whole relay chunk before the one socket write (T397).
        this.pending.clear();
        this.pending.reserve(WRITE_BATCH + 2 * (max + 32));
        let mut pending = std::mem::take(&mut this.pending);
        let mut accepted = 0;
        let mut encoded = Ok(());
        while accepted < buf.len() && pending.len() < WRITE_BATCH {
            let take = (buf.len() - accepted).min(max);
            encoded = this.encode_chunk(&mut pending, &buf[accepted..accepted + take]);
            if encoded.is_err() {
                break;
            }
            accepted += take;
        }
        this.pending = pending;
        if let Err(error) = encoded {
            // Never let a half-encoded chunk be drained by a later call.
            this.pending.clear();
            this.pending_pos = 0;
            return Poll::Ready(Err(error));
        }
        // Accept the plaintext even if the socket only took part of the
        // ciphertext: `poll_flush` drains the rest.
        match this.poll_drain(cx) {
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            _ => Poll::Ready(Ok(accepted)),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_drain(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_drain(cx))?;
        ready!(Pin::new(&mut this.inner).poll_flush(cx))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

impl<S> ShadowsocksStream<S> {
    /// Writes out all buffered ciphertext.
    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>
    where
        S: AsyncWrite + Unpin,
    {
        while self.pending_pos < self.pending.len() {
            let written = ready!(
                Pin::new(&mut self.inner).poll_write(cx, &self.pending[self.pending_pos..])
            )?;
            if written == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.pending_pos += written;
        }
        self.pending.clear();
        self.pending_pos = 0;
        Poll::Ready(Ok(()))
    }
}

/// Outcome of [`poll_fill`].
enum Fill {
    /// `raw` holds the requested bytes.
    Filled,
    /// The peer closed the stream before any byte of the requested packet was
    /// buffered.
    Eof,
}

/// Reads from `stream` until `raw` holds at least `needed` bytes.
///
/// A close on a packet boundary is reported as [`Fill::Eof`] so the caller can
/// turn it into a clean end of stream; a close inside a packet is an error.
fn poll_fill<S: AsyncRead + Unpin>(
    cx: &mut Context<'_>,
    stream: &mut S,
    raw: &mut BytesMut,
    needed: usize,
) -> Poll<io::Result<Fill>> {
    while raw.len() < needed {
        // Read straight into the uninitialised tail of `raw`: a zeroed
        // scratch plus `extend_from_slice` would memset and copy every read.
        raw.reserve(READ_CHUNK);
        let spare = raw.spare_capacity_mut();
        let len = spare.len().min(READ_CHUNK);
        let mut buf = ReadBuf::uninit(&mut spare[..len]);
        let polled = Pin::new(&mut *stream).poll_read(cx, &mut buf);
        let filled = buf.filled().len();
        // SAFETY: `poll_read` initialised exactly `filled` bytes of the
        // spare capacity it was handed.
        unsafe { raw.advance_mut(filled) };
        match polled {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {}
        }
        if filled == 0 {
            return if raw.is_empty() {
                Poll::Ready(Ok(Fill::Eof))
            } else {
                Poll::Ready(Err(unexpected_eof()))
            };
        }
    }
    Poll::Ready(Ok(Fill::Filled))
}

fn unexpected_eof() -> io::Error {
    io::Error::new(
        io::ErrorKind::UnexpectedEof,
        "shadowsocks stream closed mid-packet",
    )
}

/// Validates the AEAD-2022 response header: server type, timestamp window and
/// the echoed request salt (replay check).
fn validate_header(plain: &[u8], key_len: usize, sent_salt: &[u8]) -> io::Result<()> {
    if plain[0] != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "shadowsocks 2022 response is not from a server",
        ));
    }
    let mut timestamp = [0u8; 8];
    timestamp.copy_from_slice(&plain[1..9]);
    let timestamp = u64::from_be_bytes(timestamp);
    let now = now_timestamp()?;
    if now.abs_diff(timestamp) > TIMESTAMP_MAX_DIFF {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "shadowsocks 2022 response timestamp is outside the allowed window",
        ));
    }
    if &plain[9..9 + key_len] != sent_salt {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "shadowsocks 2022 response does not echo the request salt",
        ));
    }
    Ok(())
}

fn now_timestamp() -> io::Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .map_err(|error| {
            io::Error::other(format!("system clock is before the unix epoch: {error}"))
        })
}

fn decrypt_error() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "shadowsocks decryption failed")
}

// ---------------------------------------------------------------------------
// Native UDP
// ---------------------------------------------------------------------------

/// One Shadowsocks UDP session: a connected socket plus the packet codec.
struct ShadowsocksUdpSession {
    socket: UdpSocket,
    /// Encoded SOCKS5 target address, prepended to every request packet.
    target: Vec<u8>,
    codec: UdpCodec,
    buffer: Vec<u8>,
}

impl UdpSession for ShadowsocksUdpSession {
    fn send<'a>(
        &'a mut self,
        payload: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<(), OutboundError>> + Send + 'a>> {
        Box::pin(async move {
            let packet = self.codec.encode(&self.target, payload)?;
            self.socket.send(&packet).await?;
            Ok(())
        })
    }

    fn recv(&mut self) -> Pin<Box<dyn Future<Output = Result<Bytes, OutboundError>> + Send + '_>> {
        Box::pin(async move {
            let read = self.socket.recv(&mut self.buffer).await?;
            let (_, payload) = self.codec.decode(&self.buffer[..read])?;
            Ok(Bytes::from(payload))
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
            let address = super::encode_socks_address(&target.address, target.port)?;
            let packet = self.codec.encode(&address, payload)?;
            self.socket.send(&packet).await?;
            Ok(())
        })
    }

    fn recv_from(
        &mut self,
    ) -> Pin<Box<dyn Future<Output = Result<(Target, Bytes), OutboundError>> + Send + '_>> {
        Box::pin(async move {
            loop {
                let read = self.socket.recv(&mut self.buffer).await?;
                let (address, payload) = self.codec.decode(&self.buffer[..read])?;
                let Some((target, _)) = super::decode_socks_address(&address) else {
                    log::debug!("shadowsocks udp reply with unparsable address dropped");
                    continue;
                };
                return Ok((target, Bytes::from(payload)));
            }
        })
    }
}

/// Packet codec of a Shadowsocks UDP session.
enum UdpCodec {
    /// SIP004: `salt | AEAD(address | payload)` with a fresh salt per packet.
    Legacy {
        kind: CipherKind,
        key: Zeroizing<Vec<u8>>,
    },
    /// SIP022: session and packet ids, header replay window.
    V2(Box<Ss2022Udp>),
}

impl UdpCodec {
    fn new_legacy(kind: CipherKind, key: Zeroizing<Vec<u8>>) -> Self {
        Self::Legacy { kind, key }
    }

    /// AEAD-2022 codec; `psks` is the EIH chain, outermost identity first and
    /// the user PSK last.
    fn new_2022(kind: CipherKind, psks: &[Zeroizing<Vec<u8>>]) -> io::Result<Self> {
        Ok(Self::V2(Box::new(Ss2022Udp::new(kind, psks)?)))
    }

    /// Encodes one request datagram carrying `target` and `payload`.
    fn encode(&mut self, target: &[u8], payload: &[u8]) -> io::Result<Vec<u8>> {
        match self {
            Self::Legacy { kind, key } => {
                let mut salt = vec![0u8; kind.salt_len()];
                random_bytes(&mut salt)?;
                let mut cipher = Cipher::new(*kind, key, &salt);
                let mut packet =
                    Vec::with_capacity(salt.len() + target.len() + payload.len() + kind.tag_len());
                packet.extend_from_slice(&salt);
                packet.extend_from_slice(target);
                packet.extend_from_slice(payload);
                let start = salt.len();
                packet.resize(start + target.len() + payload.len() + kind.tag_len(), 0);
                cipher.encrypt_packet(&mut packet[start..]);
                Ok(packet)
            }
            Self::V2(session) => session.encode(target, payload),
        }
    }

    /// Decodes one response datagram and returns its SOCKS5 address field
    /// followed by the payload.
    fn decode(&mut self, packet: &[u8]) -> io::Result<(Vec<u8>, Vec<u8>)> {
        match self {
            Self::Legacy { kind, key } => {
                if packet.len() < kind.salt_len() + kind.tag_len() {
                    return Err(decrypt_error());
                }
                let (salt, body) = packet.split_at(kind.salt_len());
                let mut cipher = Cipher::new(*kind, key, salt);
                let mut body = body.to_vec();
                if !cipher.decrypt_packet(&mut body) {
                    return Err(decrypt_error());
                }
                body.truncate(body.len() - kind.tag_len());
                let address = socks_address_len(&body).ok_or_else(decrypt_error)?;
                Ok((body[..address].to_vec(), body[address..].to_vec()))
            }
            Self::V2(session) => session.decode(packet),
        }
    }
}

fn random_bytes(buffer: &mut [u8]) -> io::Result<()> {
    getrandom::fill(buffer)
        .map_err(|error| io::Error::other(format!("shadowsocks random source failed: {error}")))
}

/// Length of a SOCKS5 address at the start of `bytes`.
fn socks_address_len(bytes: &[u8]) -> Option<usize> {
    match *bytes.first()? {
        0x01 => Some(1 + 4 + 2),
        0x04 => Some(1 + 16 + 2),
        0x03 => {
            let length = usize::from(*bytes.get(1)?);
            Some(1 + 1 + length + 2)
        }
        _ => None,
    }
}

/// Client state of the AEAD-2022 UDP packet format (SIP022 §3.2).
struct Ss2022Udp {
    kind: CipherKind,
    /// Final (user) PSK: encrypts the separate header of responses and keys the
    /// request body.
    psk: Zeroizing<Vec<u8>>,
    client_session: u64,
    next_packet: u64,
    /// AES modes encrypt the 16-byte packet header with the raw PSK.
    header: Option<HeaderCipher>,
    /// AES modes derive the request body key from the client session id.
    request_body: Option<AesGcmCipher>,
    /// ChaCha mode uses the PSK directly with a 24-byte nonce.
    chacha: Option<ChaCha20Poly1305Cipher>,
    /// EIH layers: one AES block cipher per identity PSK (outermost first).
    eih_blocks: Vec<HeaderCipher>,
    /// Plaintext of every EIH layer: the next layer's PSK hash.
    eih_hashes: Vec<[u8; EIH_LEN]>,
    /// Server sessions seen on this socket, with their replay windows.
    servers: Vec<ServerSession>,
}

impl Ss2022Udp {
    fn new(kind: CipherKind, psks: &[Zeroizing<Vec<u8>>]) -> io::Result<Self> {
        let mut session_bytes = [0u8; 8];
        random_bytes(&mut session_bytes)?;
        let session = u64::from_be_bytes(session_bytes);
        let chacha = matches!(kind, CipherKind::AEAD2022_BLAKE3_CHACHA20_POLY1305);
        let psk = psks.last().ok_or_else(decrypt_error)?.clone();
        let identity = &psks[..psks.len() - 1];
        if chacha && !identity.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "shadowsocks 2022 EIH is only defined for AES methods",
            ));
        }
        Ok(Self {
            kind,
            client_session: session,
            next_packet: 0,
            header: (!chacha).then(|| HeaderCipher::new(kind, &psk)),
            request_body: (!chacha).then(|| AesGcmCipher::new(kind, &psk, session)),
            chacha: chacha.then(|| ChaCha20Poly1305Cipher::new(&psk)),
            eih_blocks: identity
                .iter()
                .map(|identity_psk| HeaderCipher::new(kind, identity_psk))
                .collect(),
            eih_hashes: psks
                .windows(2)
                .map(|pair| user_psk_hash(&pair[1]))
                .collect(),
            psk,
            servers: Vec::new(),
        })
    }

    fn encode(&mut self, target: &[u8], payload: &[u8]) -> io::Result<Vec<u8>> {
        let packet_id = self.next_packet;
        self.next_packet = self.next_packet.checked_add(1).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "shadowsocks packet counter exhausted",
            )
        })?;
        let timestamp = now_timestamp()?;
        let tag = self.kind.tag_len();
        let padding = 0u16;

        if let (Some(header), Some(body)) = (self.header.as_ref(), self.request_body.as_ref()) {
            // AES: encrypted 16-byte separate header, optional EIH layers, then
            // AEAD(header | address | payload).
            let mut raw = [0u8; 16];
            raw[..8].copy_from_slice(&self.client_session.to_be_bytes());
            raw[8..].copy_from_slice(&packet_id.to_be_bytes());
            let mut packet = Vec::with_capacity(
                (1 + self.eih_blocks.len()) * EIH_LEN + 11 + target.len() + payload.len() + tag,
            );
            if let Some(first) = self.eih_blocks.first() {
                // The separate header is encrypted with the outermost iPSK;
                // every EIH layer carries hash(next PSK) XOR packet header
                // (SIP022 EIH extension, UDP).
                let mut encrypted = raw;
                first.encrypt(&mut encrypted);
                packet.extend_from_slice(&encrypted);
                for (block, hash) in self.eih_blocks.iter().zip(&self.eih_hashes) {
                    let mut plain = [0u8; EIH_LEN];
                    for index in 0..EIH_LEN {
                        plain[index] = hash[index] ^ raw[index];
                    }
                    block.encrypt(&mut plain);
                    packet.extend_from_slice(&plain);
                }
            } else {
                let mut encrypted = raw;
                header.encrypt(&mut encrypted);
                packet.extend_from_slice(&encrypted);
            }

            let mut plain = Vec::with_capacity(11 + target.len() + payload.len() + tag);
            plain.push(0); // client to server
            plain.extend_from_slice(&timestamp.to_be_bytes());
            plain.extend_from_slice(&padding.to_be_bytes());
            plain.extend_from_slice(target);
            plain.extend_from_slice(payload);
            plain.resize(plain.len() + tag, 0);
            body.encrypt_packet(&raw[4..16], &mut plain);
            packet.extend_from_slice(&plain);
            return Ok(packet);
        }

        // ChaCha: nonce | AEAD(session | packet | header | address | payload).
        let chacha = self.chacha.as_ref().ok_or_else(decrypt_error)?;
        let mut nonce = [0u8; 24];
        random_bytes(&mut nonce)?;
        let mut plain = Vec::with_capacity(27 + target.len() + payload.len() + tag);
        plain.extend_from_slice(&self.client_session.to_be_bytes());
        plain.extend_from_slice(&packet_id.to_be_bytes());
        plain.push(0); // client to server
        plain.extend_from_slice(&timestamp.to_be_bytes());
        plain.extend_from_slice(&padding.to_be_bytes());
        plain.extend_from_slice(target);
        plain.extend_from_slice(payload);
        plain.resize(plain.len() + tag, 0);
        chacha.encrypt_packet(&nonce, &mut plain);
        let mut packet = Vec::with_capacity(nonce.len() + plain.len());
        packet.extend_from_slice(&nonce);
        packet.extend_from_slice(&plain);
        Ok(packet)
    }

    fn decode(&mut self, packet: &[u8]) -> io::Result<(Vec<u8>, Vec<u8>)> {
        let tag = self.kind.tag_len();
        let now = Instant::now();
        let (session_id, packet_id, plain) = if let Some(header) = self.header.as_ref() {
            if packet.len() < 16 + tag {
                return Err(decrypt_error());
            }
            let mut raw = [0u8; 16];
            raw.copy_from_slice(&packet[..16]);
            header.decrypt(&mut raw);
            let session_id = u64::from_be_bytes(raw[..8].try_into().expect("8 bytes"));
            let packet_id = u64::from_be_bytes(raw[8..].try_into().expect("8 bytes"));
            let mut body = packet[16..].to_vec();
            let cipher = self.server_cipher(session_id, now)?;
            if !cipher.decrypt_packet(&raw[4..16], &mut body) {
                return Err(decrypt_error());
            }
            body.truncate(body.len() - tag);
            (session_id, packet_id, body)
        } else {
            let chacha = self.chacha.as_ref().ok_or_else(decrypt_error)?;
            if packet.len() < 24 + 16 + tag {
                return Err(decrypt_error());
            }
            let (nonce, body) = packet.split_at(24);
            let mut body = body.to_vec();
            if !chacha.decrypt_packet(nonce, &mut body) {
                return Err(decrypt_error());
            }
            body.truncate(body.len() - tag);
            let session_id = u64::from_be_bytes(body[..8].try_into().expect("8 bytes"));
            let packet_id = u64::from_be_bytes(body[8..16].try_into().expect("8 bytes"));
            body.drain(..16);
            (session_id, packet_id, body)
        };

        // type | timestamp | client session | padding length | padding | address | payload
        if plain.len() < 1 + 8 + 8 + 2 {
            return Err(decrypt_error());
        }
        if plain[0] != 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "shadowsocks 2022 response is not from a server",
            ));
        }
        let mut timestamp = [0u8; 8];
        timestamp.copy_from_slice(&plain[1..9]);
        let timestamp = u64::from_be_bytes(timestamp);
        if now_timestamp()?.abs_diff(timestamp) > TIMESTAMP_MAX_DIFF {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "shadowsocks 2022 response timestamp is outside the allowed window",
            ));
        }
        let mut client_session = [0u8; 8];
        client_session.copy_from_slice(&plain[9..17]);
        if u64::from_be_bytes(client_session) != self.client_session {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "shadowsocks 2022 response has a foreign client session",
            ));
        }
        let mut offset = 17;
        let padding = usize::from(u16::from_be_bytes([plain[offset], plain[offset + 1]]));
        offset += 2 + padding;
        let address = socks_address_len(plain.get(offset..).ok_or_else(decrypt_error)?)
            .ok_or_else(decrypt_error)?;
        let address_start = offset;
        offset += address;
        if offset > plain.len() {
            return Err(decrypt_error());
        }
        self.server_accept(session_id, packet_id, now)?;
        Ok((
            plain[address_start..offset].to_vec(),
            plain[offset..].to_vec(),
        ))
    }

    /// Body cipher of a server session, created on first use.
    fn server_cipher(&mut self, session_id: u64, now: Instant) -> io::Result<&mut AesGcmCipher> {
        let exists = self
            .servers
            .iter()
            .any(|session| session.id == session_id && session.cipher.is_some());
        if !exists {
            let kind = self.kind;
            let cipher = AesGcmCipher::new(kind, &self.psk, session_id);
            self.server_state(session_id, now)?.cipher = Some(cipher);
        }
        Ok(self
            .servers
            .iter_mut()
            .find(|session| session.id == session_id)
            .and_then(|session| session.cipher.as_mut())
            .expect("cipher was just created"))
    }

    fn server_state(&mut self, session_id: u64, now: Instant) -> io::Result<&mut ServerSession> {
        if let Some(index) = self
            .servers
            .iter()
            .position(|session| session.id == session_id)
        {
            return Ok(&mut self.servers[index]);
        }
        // SIP022 §3.2.4: a new server session is rejected while the previous
        // one is less than a minute old.
        if self
            .servers
            .iter()
            .any(|session| now.duration_since(session.last_seen) < Duration::from_secs(60))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "shadowsocks 2022 server session changed too quickly",
            ));
        }
        self.servers
            .retain(|session| now.duration_since(session.last_seen) < Duration::from_secs(60));
        self.servers.push(ServerSession {
            id: session_id,
            cipher: None,
            window: ReplayWindow::default(),
            last_seen: now,
        });
        Ok(self.servers.last_mut().expect("just pushed"))
    }

    fn server_accept(&mut self, session_id: u64, packet_id: u64, now: Instant) -> io::Result<()> {
        let state = self.server_state(session_id, now)?;
        if !state.window.check(packet_id) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "replayed shadowsocks 2022 packet",
            ));
        }
        state.window.add(packet_id);
        state.last_seen = now;
        Ok(())
    }
}

/// AES block cipher that encrypts the AEAD-2022 UDP packet header.
enum HeaderCipher {
    Aes128(Aes128),
    Aes256(Aes256),
}

impl HeaderCipher {
    fn new(kind: CipherKind, psk: &[u8]) -> Self {
        match kind.key_len() {
            16 => Self::Aes128(Aes128::new_from_slice(psk).expect("psk length")),
            _ => Self::Aes256(Aes256::new_from_slice(psk).expect("psk length")),
        }
    }

    fn encrypt(&self, block: &mut [u8; 16]) {
        match self {
            Self::Aes128(cipher) => cipher.encrypt_block(block.into()),
            Self::Aes256(cipher) => cipher.encrypt_block(block.into()),
        }
    }

    fn decrypt(&self, block: &mut [u8; 16]) {
        match self {
            Self::Aes128(cipher) => cipher.decrypt_block(block.into()),
            Self::Aes256(cipher) => cipher.decrypt_block(block.into()),
        }
    }
}

/// One server session of the AEAD-2022 UDP client.
struct ServerSession {
    id: u64,
    cipher: Option<AesGcmCipher>,
    window: ReplayWindow,
    last_seen: Instant,
}

/// Sliding replay window over increasing packet ids (SIP022 §3.2.3).
#[derive(Default)]
struct ReplayWindow {
    highest: u64,
    seen: u64,
}

impl ReplayWindow {
    /// Whether `id` is new; `false` means a replay or too old.
    fn check(&self, id: u64) -> bool {
        if id > self.highest {
            return true;
        }
        let age = self.highest - id;
        age < 64 && self.seen & (1 << age) == 0
    }

    fn add(&mut self, id: u64) {
        if id > self.highest {
            let shift = id - self.highest;
            self.seen = if shift >= 64 { 0 } else { self.seen << shift };
            self.highest = id;
        }
        self.seen |= 1 << (self.highest - id);
    }
}

#[cfg(test)]
pub(crate) mod tests;
