//! VMess AEAD outbound over TCP or TLS (design §3.2, §4.2).
//!
//! Supported: AEAD authentication, selected by `alterId = 0` (design §2.5).
//!
//! Not supported: the legacy MD5/AES-CFB authentication selected by
//! `alterId > 0`. The configuration is accepted and carried by
//! [`VmessOutbound`] (a profile with a legacy `alterId` loads normally), but
//! connecting fails with [`OutboundError::VmessLegacyAlterId`] before any
//! socket is dialed. Neither the legacy request header, response header nor
//! record framing is implemented, so this client cannot talk to a legacy
//! VMess server yet.
//!
//! Wire format (v2fly/XTLS VMess AEAD):
//!
//! ```text
//! request:  auth_id:16 | AEAD(len:u16):18 | connection_nonce:8 | AEAD(header)
//! header:   version:u8 | req_iv:16 | req_key:16 | response_marker:u8 |
//!           options:u8 | padding_len<<4|cipher:u8 | 0 | cmd:u8 |
//!           port:u16 BE | addr_type:u8 | addr | padding | fnv1a:u32 BE
//! response: AEAD(header_len:u16):18 | AEAD(header)
//! records:  AEAD(len:u16):18 | AEAD(payload) | padding
//! ```
//!
//! Keys come from the user UUID: `command_key = MD5(uuid || magic)`; header
//! AEAD is always AES-128-GCM, the body uses AES-128-GCM or
//! ChaCha20-Poly1305. The response direction derives its key and IV as
//! `SHA-256` of the request ones, while the authenticated record length of
//! both directions is keyed from the request body key (a VMess quirk).

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aes::Aes128;
use aes::cipher::{BlockCipherEncrypt, KeyInit as BlockKeyInit};
use aes_gcm::Aes128Gcm;
use aes_gcm::aead::{AeadInOut, Buffer};
use bytes::{BufMut, Bytes, BytesMut};
use chacha20poly1305::ChaCha20Poly1305;
use md5::Md5;
use sha2::{Digest, Sha256};
use sha3::Shake128;
use sha3::digest::{ExtendableOutput, Update, XofReader};
use svwin_proto::config::{Endpoint, VmessCipher as ConfigVmessCipher};
use svwin_proto::vless::VlessAddress;
#[cfg(test)]
use svwin_transport::tls::connect_tls_with_roots;
use svwin_transport::tls::{TlsClientOptions, connect_tls};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::{
    BoxedStream, DialStrategy, OpenUdpFuture, Outbound, OutboundError, SharedProtector, Target,
    UdpSession,
};

/// Default deadline for TCP connect, TLS handshake and the request header.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// VMess protocol version of the request header.
const VERSION: u8 = 1;

/// Magic suffix mixed with the user UUID to build the command key.
const CMD_KEY_MAGIC: &[u8] = b"c48619fe-8f02-49e0-b9e9-edf763e17e21";

/// Root of every VMess AEAD KDF path.
const KDF_ROOT: &[u8] = b"VMess AEAD KDF";

/// Request options: chunk stream, chunk masking, global padding and
/// authenticated length (the AEAD mode of `alterId = 0`).
const REQUEST_OPTIONS: u8 = 0x01 | 0x04 | 0x08 | 0x10;

/// TCP command.
const COMMAND_TCP: u8 = 1;

/// UDP command: one sealed record per datagram in both directions.
const COMMAND_UDP: u8 = 2;

/// Mux command: the connection carries Mux.Cool frames instead of one
/// target; the request header has no address, as in Xray's
/// `EncodeRequestHeader`.
const COMMAND_MUX: u8 = 3;

/// Address types of the VMess request header.
const ADDR_IPV4: u8 = 1;
const ADDR_DOMAIN: u8 = 2;
const ADDR_IPV6: u8 = 3;

/// Upper bound of the per-record padding (`mask % 64`).
const MAX_PADDING: usize = 64;

/// Bytes read from the socket per read call, and the largest plaintext
/// sealed before one write of the pending buffer.
///
/// Both match the relay's 64 KiB transfer buffer: one read can hold several
/// VMess records and one write hands the whole relay chunk to the socket in
/// a single syscall instead of one per ~8 KiB record.
const READ_CHUNK: usize = 64 * 1024;
const WRITE_BATCH: usize = 64 * 1024;

/// Maximum plaintext of one record: the `u16` length also covers the AEAD tag,
/// the authenticated length field and the padding.
const MAX_RECORD_PAYLOAD: usize = 8192 - 16 - 18 - MAX_PADDING;

/// VMess body cipher.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Cipher {
    Aes128Gcm,
    ChaCha20Poly1305,
}
impl Cipher {
    fn from_config(cipher: ConfigVmessCipher) -> Result<Self, OutboundError> {
        match cipher {
            // `auto` and `none` both mean "let the client choose": Xray's
            // config parser maps every unknown security, including none, to
            // AUTO, which resolves to AES-128-GCM when AES-GCM is available.
            ConfigVmessCipher::Auto | ConfigVmessCipher::None | ConfigVmessCipher::Aes128Gcm => {
                Ok(Self::Aes128Gcm)
            }
            ConfigVmessCipher::Chacha20Poly1305 => Ok(Self::ChaCha20Poly1305),
        }
    }

    /// Cipher id of the request header.
    fn wire(self) -> u8 {
        match self {
            Self::Aes128Gcm => 3,
            Self::ChaCha20Poly1305 => 4,
        }
    }
}

/// Authentication mode selected by `alterId`.
///
/// Only [`AuthMode::Aead`] (`alterId = 0`) is implemented. A non-zero
/// `alterId` selects the legacy MD5/AES-CFB authentication, which is accepted
/// at configuration time but rejected when connecting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AuthMode {
    Aead,
    Legacy { alter_id: u32 },
}

impl AuthMode {
    fn from_alter_id(alter_id: u32) -> Self {
        if alter_id == 0 {
            Self::Aead
        } else {
            Self::Legacy { alter_id }
        }
    }

    fn ensure_supported(self) -> Result<(), OutboundError> {
        match self {
            Self::Aead => Ok(()),
            Self::Legacy { alter_id } => Err(OutboundError::VmessLegacyAlterId(alter_id)),
        }
    }
}

/// One AEAD instance with the VMess key derivation applied.
enum Aead {
    Aes(Box<Aes128Gcm>),
    ChaCha(Box<ChaCha20Poly1305>),
}

type Nonce12 = aes_gcm::aead::Nonce<Aes128Gcm>;

impl Aead {
    fn new(cipher: Cipher, key: &[u8; 16]) -> Self {
        match cipher {
            Cipher::Aes128Gcm => Self::Aes(Box::new(Aes128Gcm::new(key.into()))),
            Cipher::ChaCha20Poly1305 => {
                // VMess derives the 32-byte ChaCha key as
                // `MD5(key) || MD5(MD5(key))`.
                let first = Md5::digest(key);
                let second = Md5::digest(first);
                let mut derived = Zeroizing::new([0u8; 32]);
                derived[..16].copy_from_slice(&first);
                derived[16..].copy_from_slice(&second);
                Self::ChaCha(Box::new(ChaCha20Poly1305::new((&*derived).into())))
            }
        }
    }

    fn seal(&self, nonce: &[u8; 12], aad: &[u8], buffer: &mut impl Buffer) -> io::Result<()> {
        let nonce: &Nonce12 = nonce.into();
        let result = match self {
            Self::Aes(cipher) => cipher.encrypt_in_place(nonce, aad, buffer),
            Self::ChaCha(cipher) => cipher.encrypt_in_place(nonce, aad, buffer),
        };
        result.map_err(|_| aead_error())
    }

    fn open(&self, nonce: &[u8; 12], aad: &[u8], buffer: &mut impl Buffer) -> io::Result<()> {
        let nonce: &Nonce12 = nonce.into();
        let result = match self {
            Self::Aes(cipher) => cipher.decrypt_in_place(nonce, aad, buffer),
            Self::ChaCha(cipher) => cipher.decrypt_in_place(nonce, aad, buffer),
        };
        result.map_err(|_| aead_error())
    }
}

/// VMess AEAD KDF: a chain of HMAC-SHA256 where each path element keys the
/// next hash function.
fn nested_hmac(path: &[&[u8]], data: &[u8]) -> [u8; 32] {
    let Some((key, prefix)) = path.split_last() else {
        let digest = Sha256::digest(data);
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        return out;
    };
    let mut block = [0u8; 64];
    if key.len() > block.len() {
        block[..32].copy_from_slice(&nested_hmac(prefix, key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Vec::with_capacity(block.len() + data.len());
    inner.extend(block.iter().map(|byte| byte ^ 0x36));
    inner.extend_from_slice(data);
    let hash = nested_hmac(prefix, &inner);
    let mut outer = Vec::with_capacity(block.len() + hash.len());
    outer.extend(block.iter().map(|byte| byte ^ 0x5c));
    outer.extend_from_slice(&hash);
    nested_hmac(prefix, &outer)
}

fn kdf(key: &[u8], path: &[&[u8]]) -> Zeroizing<[u8; 32]> {
    let mut full = Vec::with_capacity(path.len() + 1);
    full.push(KDF_ROOT);
    full.extend_from_slice(path);
    Zeroizing::new(nested_hmac(&full, key))
}

fn kdf16(key: &[u8], path: &[&[u8]]) -> Zeroizing<[u8; 16]> {
    let full = kdf(key, path);
    let mut out = Zeroizing::new([0u8; 16]);
    out.copy_from_slice(&full[..16]);
    out
}

fn nonce12(bytes: &[u8; 32]) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&bytes[..12]);
    nonce
}

fn sha256_16(input: &[u8; 16]) -> [u8; 16] {
    let digest = Sha256::digest(input);
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

/// Command key of a user: `MD5(uuid || magic)`.
fn command_key(uuid: Uuid) -> Zeroizing<[u8; 16]> {
    let mut material = Zeroizing::new(Vec::with_capacity(16 + CMD_KEY_MAGIC.len()));
    material.extend_from_slice(uuid.as_bytes());
    material.extend_from_slice(CMD_KEY_MAGIC);
    let digest = Md5::digest(&material);
    let mut key = Zeroizing::new([0u8; 16]);
    key.copy_from_slice(&digest);
    key
}

/// Auth ID: AES-128-ECB of `timestamp | random | crc32`.
fn auth_id(command_key: &[u8; 16], timestamp: u64, random: [u8; 4]) -> Zeroizing<[u8; 16]> {
    let key = kdf16(command_key, &[b"AES Auth ID Encryption"]);
    let mut block = Zeroizing::new([0u8; 16]);
    block[..8].copy_from_slice(&timestamp.to_be_bytes());
    block[8..12].copy_from_slice(&random);
    let crc = crc32fast::hash(&block[..12]);
    block[12..].copy_from_slice(&crc.to_be_bytes());
    let cipher = Aes128::new((&*key).into());
    cipher.encrypt_block((&mut *block).into());
    block
}

/// Compares two byte strings without an early exit.
fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0u8;
    for (left, right) in left.iter().zip(right) {
        difference |= left ^ right;
    }
    difference == 0
}

fn fnv1a(bytes: &[u8]) -> u32 {
    let mut hash = 0x811c_9dc5u32;
    for &byte in bytes {
        hash = (hash ^ u32::from(byte)).wrapping_mul(0x0100_0193);
    }
    hash
}

fn random<const N: usize>() -> io::Result<[u8; N]> {
    let mut out = [0u8; N];
    getrandom::fill(&mut out)
        .map_err(|error| io::Error::other(format!("VMess random source failed: {error}")))?;
    Ok(out)
}

fn unix_timestamp() -> io::Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .map_err(|error| {
            io::Error::other(format!("system clock is before the unix epoch: {error}"))
        })
}

fn encode_address(address: &VlessAddress, out: &mut Vec<u8>) -> io::Result<()> {
    match address {
        VlessAddress::Ipv4(ip) => {
            out.push(ADDR_IPV4);
            out.extend_from_slice(&ip.octets());
        }
        VlessAddress::Ipv6(ip) => {
            out.push(ADDR_IPV6);
            out.extend_from_slice(&ip.octets());
        }
        VlessAddress::Domain(domain) => {
            let length = u8::try_from(domain.len()).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "target domain is longer than 255 bytes",
                )
            })?;
            if length == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "target domain is empty",
                ));
            }
            out.push(ADDR_DOMAIN);
            out.push(length);
            out.extend_from_slice(domain.as_bytes());
        }
    }
    Ok(())
}

/// Built request header and the session keys it carries.
struct RequestHeader {
    wire: Zeroizing<Vec<u8>>,
    request_key: Zeroizing<[u8; 16]>,
    request_iv: Zeroizing<[u8; 16]>,
    response_marker: u8,
}

fn build_request(
    command_key: &[u8; 16],
    cipher: Cipher,
    command: u8,
    target: Option<(&VlessAddress, u16)>,
    timestamp: u64,
) -> io::Result<RequestHeader> {
    let request_iv = random::<16>()?;
    let request_key = random::<16>()?;
    let response_marker = random::<1>()?[0];
    let auth_random = random::<4>()?;
    let connection_nonce = random::<8>()?;
    let padding_len = usize::from(random::<1>()?[0] % 16);
    let padding = random::<15>()?;

    let mut plain = Zeroizing::new(Vec::with_capacity(64));
    plain.push(VERSION);
    plain.extend_from_slice(&request_iv);
    plain.extend_from_slice(&request_key);
    plain.push(response_marker);
    plain.push(REQUEST_OPTIONS);
    plain.push((u8::try_from(padding_len).map_err(|_| record_error())? << 4) | cipher.wire());
    plain.push(0);
    plain.push(command);
    // Xray omits address and port for the Mux command: the mux connection has
    // no destination of its own.
    if let Some((address, port)) = target {
        plain.extend_from_slice(&port.to_be_bytes());
        encode_address(address, &mut plain)?;
    }
    plain.extend_from_slice(&padding[..padding_len]);
    let hash = fnv1a(&plain);
    plain.extend_from_slice(&hash.to_be_bytes());

    let auth = auth_id(command_key, timestamp, auth_random);

    let length_key = kdf16(
        command_key,
        &[
            b"VMess Header AEAD Key_Length",
            &auth[..],
            &connection_nonce,
        ],
    );
    let length_nonce = kdf(
        command_key,
        &[
            b"VMess Header AEAD Nonce_Length",
            &auth[..],
            &connection_nonce,
        ],
    );
    let length_cipher = Aead::new(Cipher::Aes128Gcm, &length_key);
    let length = u16::try_from(plain.len()).map_err(|_| record_error())?;
    let mut sealed_length = Zeroizing::new(length.to_be_bytes().to_vec());
    length_cipher.seal(&nonce12(&length_nonce), &auth[..], &mut *sealed_length)?;

    let header_key = kdf16(
        command_key,
        &[b"VMess Header AEAD Key", &auth[..], &connection_nonce],
    );
    let header_nonce = kdf(
        command_key,
        &[b"VMess Header AEAD Nonce", &auth[..], &connection_nonce],
    );
    let header_cipher = Aead::new(Cipher::Aes128Gcm, &header_key);
    let mut sealed_header = plain;
    header_cipher.seal(&nonce12(&header_nonce), &auth[..], &mut *sealed_header)?;

    let mut wire = Zeroizing::new(Vec::with_capacity(
        auth.len() + sealed_length.len() + connection_nonce.len() + sealed_header.len(),
    ));
    wire.extend_from_slice(&auth[..]);
    wire.extend_from_slice(&sealed_length);
    wire.extend_from_slice(&connection_nonce);
    wire.extend_from_slice(&sealed_header);

    Ok(RequestHeader {
        wire,
        request_key: Zeroizing::new(request_key),
        request_iv: Zeroizing::new(request_iv),
        response_marker,
    })
}

/// One AEAD direction with its record counter.
struct Counter {
    cipher: Aead,
    iv: [u8; 12],
    next: Option<u16>,
}
impl Counter {
    fn new(cipher: Cipher, key: &[u8; 16], iv: &[u8; 16]) -> Self {
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&iv[..12]);
        Self {
            cipher: Aead::new(cipher, key),
            iv: nonce,
            next: Some(0),
        }
    }

    fn nonce(&mut self) -> io::Result<[u8; 12]> {
        let next = self.next.ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "VMess record counter exhausted")
        })?;
        self.next = next.checked_add(1);
        let mut nonce = self.iv;
        nonce[..2].copy_from_slice(&next.to_be_bytes());
        Ok(nonce)
    }

    fn seal(&mut self, buffer: &mut impl Buffer) -> io::Result<()> {
        let nonce = self.nonce()?;
        self.cipher.seal(&nonce, &[], buffer)
    }

    fn open(&mut self, buffer: &mut impl Buffer) -> io::Result<()> {
        let nonce = self.nonce()?;
        self.cipher.open(&nonce, &[], buffer)
    }
}

/// Record framing of one direction: authenticated length, AEAD payload and
/// SHAKE128-masked padding.
struct Records {
    body: Counter,
    length: Counter,
    mask: sha3::Shake128Reader,
}

impl Records {
    /// `length_key`/`length_iv` key the authenticated length; VMess uses the
    /// request body key and IV for both directions.
    fn new(
        cipher: Cipher,
        key: &[u8; 16],
        iv: &[u8; 16],
        length_key: &[u8; 16],
        length_iv: &[u8; 16],
    ) -> Self {
        let auth_length_key = kdf16(length_key, &[b"auth_len"]);
        let mut shake = Shake128::default();
        shake.update(iv);
        Self {
            body: Counter::new(cipher, key, iv),
            length: Counter::new(cipher, &auth_length_key, length_iv),
            mask: shake.finalize_xof(),
        }
    }

    fn next_mask(&mut self) -> u16 {
        let mut bytes = [0u8; 2];
        self.mask.read(&mut bytes);
        u16::from_be_bytes(bytes)
    }

    fn next_padding(&mut self) -> usize {
        usize::from(self.next_mask() % (MAX_PADDING as u16))
    }

    /// Appends one sealed record to `out`.
    ///
    /// Each field is sealed in place on a `BytesMut` view of `out`
    /// (`split_off`/`unsplit`), so the payload is never copied into a
    /// temporary buffer. The tag space is kept as spare capacity: the AEAD
    /// appends the tag without reallocating, which `unsplit` requires.
    fn seal(&mut self, payload: &[u8], out: &mut BytesMut) -> io::Result<()> {
        let padding = self.next_padding();
        let size = u16::try_from(payload.len() + 16 + padding).map_err(|_| record_error())?;

        let start = out.len();
        out.extend_from_slice(&(size - 16).to_be_bytes());
        out.resize(start + 18, 0);
        let mut length = out.split_off(start);
        length.truncate(2);
        self.length.seal(&mut length)?;
        out.unsplit(length);

        let start = out.len();
        out.extend_from_slice(payload);
        out.resize(start + payload.len() + 16, 0);
        let mut body = out.split_off(start);
        body.truncate(payload.len());
        self.body.seal(&mut body)?;
        out.unsplit(body);

        let start = out.len();
        out.resize(start + padding, 0);
        getrandom::fill(&mut out[start..])
            .map_err(|error| io::Error::other(format!("VMess random source failed: {error}")))?;
        Ok(())
    }

    /// Opens a sealed length field and returns `(record size, padding)`.
    fn open_length(&mut self, bytes: &mut BytesMut) -> io::Result<(usize, usize)> {
        let padding = self.next_padding();
        if bytes.len() != 18 {
            return Err(record_error());
        }
        self.length.open(bytes)?;
        if bytes.len() != 2 {
            return Err(record_error());
        }
        let size = usize::from(u16::from_be_bytes([bytes[0], bytes[1]])) + 16;
        if size < 16 + padding || size > usize::from(u16::MAX) {
            return Err(record_error());
        }
        Ok((size, padding))
    }

    /// Opens a sealed payload in place; `bytes` shrinks to the plaintext.
    /// The trailing padding is not authenticated, so it is removed first.
    fn open_body(&mut self, bytes: &mut BytesMut, padding: usize) -> io::Result<()> {
        if bytes.len() < padding {
            return Err(record_error());
        }
        bytes.truncate(bytes.len() - padding);
        self.body.open(bytes)
    }
}

/// Progress of a read that needs a fixed number of bytes.
enum Fill {
    /// The buffer holds the requested bytes.
    Filled,
    /// The peer closed on a packet boundary.
    Eof,
}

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

/// Decryption state of the server-to-client direction.
enum ReadState {
    /// Waiting for the AEAD response header length.
    ResponseHeaderLength,
    /// Waiting for the AEAD response header of the given plaintext size.
    ResponseHeader(usize),
    /// Waiting for a record length.
    Length,
    /// Waiting for a record payload.
    Payload { size: usize, padding: usize },
}

/// Encrypted VMess stream.
pub struct VmessStream<S> {
    inner: S,
    response_key: [u8; 16],
    response_iv: [u8; 16],
    response_marker: u8,
    response: Records,
    write: Records,
    pending: BytesMut,
    pending_pos: usize,
    read_raw: BytesMut,
    read_plain: BytesMut,
    read_pos: usize,
    state: ReadState,
    failed: bool,
    /// Coalesce several records into one caller buffer (stream mode). UDP
    /// sessions turn it off: there one record is one datagram, so a read
    /// must never return bytes of two records.
    coalesce: bool,
}

impl<S> VmessStream<S> {
    fn new(
        inner: S,
        cipher: Cipher,
        request_key: &[u8; 16],
        request_iv: &[u8; 16],
        response_marker: u8,
    ) -> Self {
        let response_key = sha256_16(request_key);
        let response_iv = sha256_16(request_iv);
        Self {
            inner,
            response_key,
            response_iv,
            response_marker,
            response: Records::new(cipher, &response_key, &response_iv, request_key, request_iv),
            write: Records::new(cipher, request_key, request_iv, request_key, request_iv),
            pending: BytesMut::new(),
            pending_pos: 0,
            read_raw: BytesMut::new(),
            read_plain: BytesMut::new(),
            read_pos: 0,
            state: ReadState::ResponseHeaderLength,
            failed: false,
            coalesce: true,
        }
    }

    /// Keeps one record per read: required when every record is one
    /// datagram (VMess UDP), so coalescing would merge datagrams.
    fn one_record_per_read(mut self) -> Self {
        self.coalesce = false;
        self
    }
}

impl<S: AsyncRead + Unpin> VmessStream<S> {
    fn poll_read_decrypted(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.poll_read_inner(cx, buf) {
            Poll::Ready(Err(error)) => {
                self.failed = true;
                Poll::Ready(Err(error))
            }
            other => other,
        }
    }

    fn poll_read_inner(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let mut copied = false;
        // Returns from the function: once a record was copied into `buf`, a
        // would-block or a late error becomes a short read, and the error (if
        // any) resurfaces on the next call through `failed`.
        macro_rules! bail {
            ($error:expr) => {{
                let error = $error;
                self.failed = true;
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
            // one poll fills the whole caller buffer from several records.
            if self.read_pos < self.read_plain.len() {
                let available = &self.read_plain[self.read_pos..];
                let take = available.len().min(buf.remaining());
                buf.put_slice(&available[..take]);
                self.read_pos += take;
                copied = true;
                if self.read_pos == self.read_plain.len() {
                    self.read_plain.clear();
                    self.read_pos = 0;
                    // A UDP session's record is one whole datagram: never
                    // merge it with the next one.
                    if !self.coalesce {
                        return Poll::Ready(Ok(()));
                    }
                }
                if buf.remaining() == 0 {
                    return Poll::Ready(Ok(()));
                }
                continue;
            }
            if self.failed {
                return if copied {
                    Poll::Ready(Ok(()))
                } else {
                    Poll::Ready(Err(stream_failed()))
                };
            }
            match self.state {
                ReadState::ResponseHeaderLength => {
                    // A close before any response byte is a clean EOF.
                    if matches!(fill!(18), Fill::Eof) {
                        return Poll::Ready(Ok(()));
                    }
                    // Decrypt the split-off view in place: `BytesMut` is an
                    // AEAD buffer, so no temporary `Vec` is needed.
                    let mut packet = self.read_raw.split_to(18);
                    let key = kdf16(&self.response_key, &[b"AEAD Resp Header Len Key"]);
                    let nonce = kdf(&self.response_iv, &[b"AEAD Resp Header Len IV"]);
                    attempt!(Aead::new(Cipher::Aes128Gcm, &key).open(
                        &nonce12(&nonce),
                        &[],
                        &mut packet
                    ));
                    if packet.len() != 2 {
                        bail!(record_error());
                    }
                    let size = usize::from(u16::from_be_bytes([packet[0], packet[1]]));
                    if !(4..=259).contains(&size) {
                        bail!(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "VMess response header length is out of range",
                        ));
                    }
                    self.state = ReadState::ResponseHeader(size);
                }
                ReadState::ResponseHeader(size) => {
                    if matches!(fill!(size + 16), Fill::Eof) {
                        bail!(unexpected_eof());
                    }
                    let mut packet = self.read_raw.split_to(size + 16);
                    let key = kdf16(&self.response_key, &[b"AEAD Resp Header Key"]);
                    let nonce = kdf(&self.response_iv, &[b"AEAD Resp Header IV"]);
                    attempt!(Aead::new(Cipher::Aes128Gcm, &key).open(
                        &nonce12(&nonce),
                        &[],
                        &mut packet
                    ));
                    if packet.len() < 2 {
                        bail!(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "VMess response header is truncated",
                        ));
                    }
                    // The marker is a session token: compare it in constant
                    // time. Xray accepts any option byte and an optional
                    // response command; unknown commands are ignored.
                    if !constant_time_eq(&packet[..1], &[self.response_marker]) {
                        bail!(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "VMess response header does not match the request",
                        ));
                    }
                    if packet[2] != 0 {
                        let data_len = usize::from(packet[3]);
                        if packet.len() < 4 + data_len {
                            bail!(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "VMess response command is truncated",
                            ));
                        }
                    }
                    self.state = ReadState::Length;
                }
                ReadState::Length => {
                    // A close on a record boundary is a clean end of stream.
                    if matches!(fill!(18), Fill::Eof) {
                        return Poll::Ready(Ok(()));
                    }
                    let mut packet = self.read_raw.split_to(18);
                    let (size, padding) = attempt!(self.response.open_length(&mut packet));
                    self.state = ReadState::Payload { size, padding };
                }
                ReadState::Payload { size, padding } => {
                    if matches!(fill!(size), Fill::Eof) {
                        bail!(unexpected_eof());
                    }
                    let mut packet = self.read_raw.split_to(size);
                    attempt!(self.response.open_body(&mut packet, padding));
                    if packet.is_empty() {
                        // Termination record.
                        return Poll::Ready(Ok(()));
                    }
                    self.read_plain = packet;
                    self.read_pos = 0;
                    self.state = ReadState::Length;
                }
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for VmessStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.get_mut().poll_read_decrypted(cx, buf)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for VmessStream<S> {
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
        // Seal as many records as fit one batch and drain them with a single
        // socket write: the relay writes 64 KiB at a time and one syscall per
        // ~8 KiB record dominated the send cost (T397).
        this.pending.clear();
        this.pending.reserve(WRITE_BATCH + 8192);
        let mut accepted = 0;
        while accepted < buf.len() && this.pending.len() < WRITE_BATCH {
            let take = (buf.len() - accepted).min(MAX_RECORD_PAYLOAD);
            if let Err(error) = this
                .write
                .seal(&buf[accepted..accepted + take], &mut this.pending)
            {
                // Never let half-sealed records be drained by a later call.
                this.pending.clear();
                this.pending_pos = 0;
                return Poll::Ready(Err(error));
            }
            accepted += take;
        }
        this.pending_pos = 0;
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

impl<S> VmessStream<S> {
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

/// VMess AEAD outbound connector.
#[derive(Clone, Debug)]
pub struct VmessOutbound {
    uuid: Uuid,
    cipher: Cipher,
    /// `alterId` from the configuration: `0` selects AEAD, anything else the
    /// unimplemented legacy authentication.
    alter_id: u32,
    tls: Option<TlsClientOptions>,
    /// Proxy server endpoint, set by the factory so [`Outbound::connect`] can
    /// dial without an extra argument.
    endpoint: Option<Endpoint>,
    /// Excludes the proxy connection from the VPN tunnel.
    protector: SharedProtector,
    /// Address families kept when dialing the server (`sockopt.domainStrategy`).
    domain_strategy: DialStrategy,
    /// Happy Eyeballs policy for the server dial (`sockopt.happyEyeballs`).
    happy_eyeballs: super::HappyEyeballs,
    /// TCP connect deadline of the server dial (`sockopt.dialTimeout`, T365).
    dial_timeout: Duration,
}

impl VmessOutbound {
    /// Creates a connector that is not bound to a server endpoint.
    pub fn new(
        uuid: Uuid,
        cipher: ConfigVmessCipher,
        tls: Option<TlsClientOptions>,
        protector: SharedProtector,
    ) -> Result<Self, OutboundError> {
        Ok(Self {
            uuid,
            cipher: Cipher::from_config(cipher)?,
            alter_id: 0,
            tls,
            endpoint: None,
            protector,
            domain_strategy: DialStrategy::AsIs,
            happy_eyeballs: super::HappyEyeballs::Auto,
            dial_timeout: super::DEFAULT_DIAL_TIMEOUT,
        })
    }

    /// Creates a connector bound to `endpoint`.
    pub fn new_with_endpoint(
        endpoint: Endpoint,
        uuid: Uuid,
        cipher: ConfigVmessCipher,
        tls: Option<TlsClientOptions>,
        protector: SharedProtector,
    ) -> Result<Self, OutboundError> {
        Ok(Self {
            uuid,
            cipher: Cipher::from_config(cipher)?,
            alter_id: 0,
            tls,
            endpoint: Some(endpoint),
            protector,
            domain_strategy: DialStrategy::AsIs,
            happy_eyeballs: super::HappyEyeballs::Auto,
            dial_timeout: super::DEFAULT_DIAL_TIMEOUT,
        })
    }

    /// Sets `alterId` from the configuration. `0` keeps AEAD; a non-zero value
    /// selects the legacy authentication, which [`Outbound::connect`] rejects
    /// with [`OutboundError::VmessLegacyAlterId`].
    pub fn with_alter_id(mut self, alter_id: u32) -> Self {
        self.alter_id = alter_id;
        self
    }

    /// Authentication mode selected by the configured `alterId`.
    pub(crate) fn auth_mode(&self) -> AuthMode {
        AuthMode::from_alter_id(self.alter_id)
    }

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
        self.connect_with(endpoint, target, timeout, Trust::Platform)
            .await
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
        self.connect_with(endpoint, target, timeout, Trust::Roots(roots))
            .await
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
        self.auth_mode().ensure_supported()?;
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
        match &self.tls {
            Some(options) => {
                let tls = match trust {
                    Trust::Platform => connect_tls(tcp, options).await?,
                    #[cfg(test)]
                    Trust::Roots(roots) => connect_tls_with_roots(tcp, options, roots).await?,
                };
                self.negotiate(tls, Some(target), COMMAND_TCP, true).await
            }
            None => self.negotiate(tcp, Some(target), COMMAND_TCP, true).await,
        }
    }

    /// Opens a Mux.Cool carrier to `endpoint`: a VMess request with
    /// `cmd = Mux`, which has no destination of its own.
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

    async fn connect_mux_inner(
        &self,
        endpoint: &Endpoint,
        trust: Trust,
    ) -> Result<BoxedStream, OutboundError> {
        self.auth_mode().ensure_supported()?;
        let tcp = super::connect_tcp_with(
            &endpoint.host,
            endpoint.port,
            self.protector.as_ref(),
            self.domain_strategy,
            self.happy_eyeballs,
            self.dial_timeout,
        )
        .await?;
        match &self.tls {
            Some(options) => {
                let tls = match trust {
                    Trust::Platform => connect_tls(tcp, options).await?,
                    #[cfg(test)]
                    Trust::Roots(roots) => connect_tls_with_roots(tcp, options, roots).await?,
                };
                self.negotiate(tls, None, COMMAND_MUX, true).await
            }
            None => self.negotiate(tcp, None, COMMAND_MUX, true).await,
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
        self.auth_mode().ensure_supported()?;
        let tcp = super::connect_tcp_with(
            &endpoint.host,
            endpoint.port,
            self.protector.as_ref(),
            self.domain_strategy,
            self.happy_eyeballs,
            self.dial_timeout,
        )
        .await?;
        let stream = match &self.tls {
            Some(options) => {
                let tls = connect_tls(tcp, options).await?;
                self.negotiate(tls, Some(target), COMMAND_UDP, false)
                    .await?
            }
            None => {
                self.negotiate(tcp, Some(target), COMMAND_UDP, false)
                    .await?
            }
        };
        Ok(Box::new(VmessUdpSession { stream }))
    }

    /// Sends one VMess request header and wraps the stream into the record
    /// codec. The response header is validated on the first read.
    async fn negotiate<S>(
        &self,
        mut stream: S,
        target: Option<Target>,
        command: u8,
        coalesce: bool,
    ) -> Result<BoxedStream, OutboundError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let command_key = command_key(self.uuid);
        let header = build_request(
            &command_key,
            self.cipher,
            command,
            target.as_ref().map(|target| (&target.address, target.port)),
            unix_timestamp()?,
        )?;
        stream.write_all(&header.wire).await?;
        stream.flush().await?;
        let stream = VmessStream::new(
            stream,
            self.cipher,
            &header.request_key,
            &header.request_iv,
            header.response_marker,
        );
        // UDP records are datagrams: keep them one per read.
        let stream = if coalesce {
            stream
        } else {
            stream.one_record_per_read()
        };
        Ok(Box::new(stream))
    }
}

impl Outbound for VmessOutbound {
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

impl crate::mux::MuxCarrier for VmessOutbound {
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

/// VMess UDP session: every datagram is exactly one sealed record in each
/// direction (Xray `TransferTypePacket`).
struct VmessUdpSession {
    stream: BoxedStream,
}

impl UdpSession for VmessUdpSession {
    fn send<'a>(
        &'a mut self,
        payload: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<(), OutboundError>> + Send + 'a>> {
        Box::pin(async move {
            if payload.len() > MAX_RECORD_PAYLOAD {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "VMess UDP payload exceeds one record",
                )
                .into());
            }
            self.stream.write_all(payload).await?;
            self.stream.flush().await?;
            Ok(())
        })
    }

    // No `send_batch` override (T189 measured why): concatenating sealed
    // records into one write loses datagram boundaries — the peer's record
    // reader and our own `recv` both deliver coalesced records as one
    // datagram. The default per-datagram loop keeps the 1:1 record mapping
    // VMess UDP semantics rely on.

    fn recv(&mut self) -> Pin<Box<dyn Future<Output = Result<Bytes, OutboundError>> + Send + '_>> {
        Box::pin(async move {
            // One read returns bytes from one record only, and a record never
            // exceeds `MAX_RECORD_PAYLOAD`: allocate exactly that and read
            // into the uninitialized capacity, then hand it out without a
            // copy (`freeze`).
            let mut buffer = BytesMut::with_capacity(MAX_RECORD_PAYLOAD);
            let read = self.stream.read_buf(&mut buffer).await?;
            if read == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "VMess UDP stream closed",
                )
                .into());
            }
            Ok(buffer.freeze())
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

fn aead_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "VMess AEAD authentication failed",
    )
}

fn record_error() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid VMess record")
}

fn unexpected_eof() -> io::Error {
    io::Error::new(
        io::ErrorKind::UnexpectedEof,
        "VMess stream closed mid-packet",
    )
}

fn stream_failed() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "VMess stream failed")
}

#[cfg(test)]
pub(crate) mod tests;

#[cfg(test)]
mod fuzz;
