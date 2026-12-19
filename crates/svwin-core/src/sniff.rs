//! Protocol sniffing for domain-based routing (Xray-compatible).
//!
//! A flow that was not resolved through fake-IP DNS carries no domain name:
//! the tunnel only sees the destination address the application connected to.
//! Sniffing recovers the name from the first bytes of the connection, exactly
//! like Xray's inbound sniffing with `destOverride: ["http", "tls", "quic"]`:
//!
//! - HTTP/1: the request line must start with a known method and the `Host`
//!   header is the domain;
//! - HTTP/2: the client preface `PRI * HTTP/2.0` is followed by the first
//!   HEADERS frame, whose HPACK block carries `:authority` (or `host`);
//! - TLS: the ClientHello of the first record is parsed and its SNI extension
//!   is the domain (also used inside QUIC Initial packets);
//! - QUIC: the Initial packet is decrypted with the version's initial salt
//!   (RFC 9001 §5.2), its CRYPTO frames are reassembled and the TLS
//!   ClientHello inside is parsed;
//! - BitTorrent: the BEP 3 handshake `\x13BitTorrent protocol` names the
//!   protocol and carries the 20-byte info hash (protocol rules, no domain);
//! - fake-DNS: the reverse mapping of a synthetic address, handled by the DNS
//!   resolver and never by this module.
//!
//! Only the first [`MAX_SNIFF_BYTES`] of a TCP stream are inspected, for at
//! most [`SNIFF_DEADLINE`] once the peer has sent anything, and at most
//! [`SNIFF_FIRST_BYTE_DEADLINE`] while it stays silent: a protocol that waits
//! for the server to speak first must not pay more than Xray's cache
//! deadline. Whatever was read is replayed to the outbound through
//! [`PrefixedStream`], so sniffing never loses bytes.
//!
//! QUIC carries the ClientHello in Initial packets that may span several UDP
//! datagrams (a post-quantum key share does not fit in one): [`QuicSniffer`]
//! accumulates their CRYPTO stream, and the UDP relay holds the datagrams of a
//! flow until the hello is complete, the [`MAX_SNIFF_BYTES`] cap is reached or
//! [`SNIFF_DEADLINE`] expires - Xray's 32 KiB / 200 ms sniffing budget. Held
//! datagrams are replayed in order when the flow is routed, so sniffing never
//! loses bytes.

use std::net::IpAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use aes::Aes128;
use aes::cipher::{BlockCipherEncrypt, KeyInit as BlockKeyInit};
use aes_gcm::Aes128Gcm;
use aes_gcm::aead::AeadInOut;
use bytes::{Buf, BufMut, Bytes, BytesMut};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::borrow::Cow;
use svwin_transport::stack::TcpStream;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::time::Instant;

/// Upper bound of bytes cached from one TCP stream while sniffing.
pub const MAX_SNIFF_BYTES: usize = 32_767;
/// Deadline of one sniffing attempt (Xray caches for 200 ms).
pub const SNIFF_DEADLINE: Duration = Duration::from_millis(200);
/// How long a silent peer may keep the sniff waiting for its first byte.
///
/// Every protocol this sniffer recognizes starts with client bytes, sent
/// right after the TCP handshake; a peer that has said nothing by then is
/// server-speaks-first (SSH banner, MySQL greeting, SMTP greeting) and the
/// sniff cannot succeed no matter how long it waits. Once the first bytes
/// arrive, the full [`SNIFF_DEADLINE`] still applies to the rest of a
/// fragmented hello (T332/D4).
pub const SNIFF_FIRST_BYTE_DEADLINE: Duration = Duration::from_millis(50);

/// Protocols whose sniffed domain can replace the destination.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SniffProtocol {
    Http,
    Http2,
    Tls,
    Quic,
    BitTorrent,
    FakeDns,
}

impl SniffProtocol {
    /// Protocol name as Xray reports it (`content.Protocol`).
    pub fn name(self) -> &'static str {
        match self {
            Self::Http => "http1",
            Self::Http2 => "http2",
            Self::Tls => "tls",
            Self::Quic => "quic",
            Self::BitTorrent => "bittorrent",
            Self::FakeDns => "fakedns",
        }
    }

    /// Name as written in `destOverride`: Xray's `http` covers `http1`/`http2`
    /// by prefix, so the HTTP entry is not spelled `http1`.
    fn config_name(self) -> &'static str {
        match self {
            Self::Http => "http",
            other => other.name(),
        }
    }
}

/// Inbound sniffing settings (Xray `sniffing`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SniffingConfig {
    pub enabled: bool,
    /// Protocols allowed to override the destination (`destOverride`).
    pub dest_override: Vec<SniffProtocol>,
}

impl Default for SniffingConfig {
    /// Happ's inbound: sniffing on, HTTP/TLS/QUIC/fake-DNS overriding.
    fn default() -> Self {
        Self {
            enabled: true,
            dest_override: vec![
                SniffProtocol::Http,
                SniffProtocol::Tls,
                SniffProtocol::Quic,
                SniffProtocol::FakeDns,
            ],
        }
    }
}

impl SniffingConfig {
    /// Whether a result of `protocol` may override the destination.
    ///
    /// Xray compares the configured name and the sniffed protocol by prefix
    /// in both directions, so `destOverride: ["http"]` also allows `http2`.
    pub fn overrides(&self, protocol: SniffProtocol) -> bool {
        self.enabled
            && self.dest_override.iter().any(|configured| {
                let configured = configured.config_name();
                let result = protocol.name();
                configured.starts_with(result) || result.starts_with(configured)
            })
    }

    /// Sniffing with nothing to override: every attempt is skipped.
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            dest_override: Vec::new(),
        }
    }
}

/// One successful sniff.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sniffed {
    pub protocol: SniffProtocol,
    /// Domain carried by the protocol; empty for protocol-only results
    /// (BitTorrent has no name).
    pub domain: String,
    /// BitTorrent info hash from the BEP 3 handshake, `None` otherwise.
    pub info_hash: Option<[u8; 20]>,
}

impl Sniffed {
    /// The domain, when the protocol carried one.
    pub fn domain(&self) -> Option<&str> {
        (!self.domain.is_empty()).then_some(self.domain.as_str())
    }
}

/// Result of inspecting the bytes seen so far.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SniffOutcome {
    /// A protocol matched and produced a domain.
    Found(Sniffed),
    /// The data may still become a known protocol: read more.
    NeedMoreData,
    /// No supported protocol matches these bytes.
    Unknown,
}

/// Inspects the first bytes of a TCP stream (HTTP/2 and HTTP/1 then TLS, then
/// BitTorrent, Xray order).
pub fn sniff_tcp(data: &[u8], config: &SniffingConfig) -> SniffOutcome {
    if !config.enabled {
        return SniffOutcome::Unknown;
    }
    let mut need_more = false;
    // `destOverride: ["http"]` covers both HTTP versions (prefix match, as
    // in Xray), so h2c is sniffed by default too.
    if config.overrides(SniffProtocol::Http2) {
        // The h2 preface starts with `PRI`, which is no HTTP/1 method: check
        // it first so a cleartext h2 connection is not read as a long wait.
        match sniff_http2(data) {
            SniffOutcome::Found(found) => return SniffOutcome::Found(found),
            SniffOutcome::NeedMoreData => need_more = true,
            SniffOutcome::Unknown => {}
        }
    }
    if config.overrides(SniffProtocol::Http) {
        match sniff_http(data) {
            SniffOutcome::Found(found) => return SniffOutcome::Found(found),
            SniffOutcome::NeedMoreData => need_more = true,
            SniffOutcome::Unknown => {}
        }
    }
    if config.overrides(SniffProtocol::Tls) {
        match sniff_tls(data) {
            SniffOutcome::Found(found) => return SniffOutcome::Found(found),
            SniffOutcome::NeedMoreData => need_more = true,
            SniffOutcome::Unknown => {}
        }
    }
    // BitTorrent never names a destination, so it cannot override one; like
    // Xray it is sniffed whenever sniffing is on, for protocol rules.
    match sniff_bittorrent(data) {
        SniffOutcome::Found(found) => return SniffOutcome::Found(found),
        SniffOutcome::NeedMoreData => need_more = true,
        SniffOutcome::Unknown => {}
    }
    if need_more {
        SniffOutcome::NeedMoreData
    } else {
        SniffOutcome::Unknown
    }
}

/// Inspects one UDP datagram (QUIC Initial).
pub fn sniff_udp(data: &[u8], config: &SniffingConfig) -> SniffOutcome {
    if !config.overrides(SniffProtocol::Quic) {
        return SniffOutcome::Unknown;
    }
    if data.is_empty() {
        return SniffOutcome::NeedMoreData;
    }
    QuicSniffer::new().feed(data)
}

/// Unified sniffing entry point: a complete prefix plus hints (the sniffing
/// configuration) yields the protocol and domain when recognized.
pub type SniffHints = SniffingConfig;

pub fn sniff(prefix: &[u8], hints: &SniffHints) -> Option<Sniffed> {
    match sniff_tcp(prefix, hints) {
        SniffOutcome::Found(found) => Some(found),
        _ => None,
    }
}

/// Reads from `stream` until a protocol is recognized, the byte cap is hit or
/// the deadline expires; returns the sniffed domain (if any) and every byte
/// consumed, to be replayed with [`PrefixedStream`].
pub async fn sniff_stream<S: AsyncRead + Unpin>(
    stream: &mut S,
    config: &SniffingConfig,
) -> (Option<Sniffed>, Bytes) {
    let mut buffer = Vec::new();
    if !config.enabled {
        return (None, Bytes::new());
    }
    let started = Instant::now();
    let deadline = started + SNIFF_DEADLINE;
    let first_byte = started + SNIFF_FIRST_BYTE_DEADLINE;
    loop {
        match sniff_tcp(&buffer, config) {
            SniffOutcome::Found(found) => return (Some(found), Bytes::from(buffer)),
            SniffOutcome::Unknown => return (None, Bytes::from(buffer)),
            SniffOutcome::NeedMoreData => {}
        }
        if buffer.len() >= MAX_SNIFF_BYTES {
            return (None, Bytes::from(buffer));
        }
        // A peer that has sent nothing is server-speaks-first: give it one
        // short window instead of the full hello budget. Once any byte
        // arrived, the partial hello may still complete within the full
        // deadline.
        let limit = if buffer.is_empty() {
            first_byte.min(deadline)
        } else {
            deadline
        };
        let remaining = limit.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return (None, Bytes::from(buffer));
        }
        // Read at most up to the sniffing cap: `Vec`'s spare capacity can be
        // twice its length, and an unconstrained `read_buf` would then hold
        // (and replay) up to twice the documented window.
        let room = MAX_SNIFF_BYTES - buffer.len();
        let mut room = (&mut buffer).limit(room);
        let read = tokio::time::timeout(remaining, stream.read_buf(&mut room)).await;
        match read {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return (None, Bytes::from(buffer)),
            Ok(Ok(_)) => {}
        }
    }
}

/// A stream whose first bytes were already read while sniffing.
///
/// Reads serve `prefix` first and then the underlying stream; writes go
/// straight through, so the relay sees one duplex stream and the outbound
/// receives the sniffed bytes unchanged.
pub struct PrefixedStream<S = TcpStream> {
    prefix: Bytes,
    inner: S,
}

impl<S> PrefixedStream<S> {
    pub fn new(prefix: Bytes, inner: S) -> Self {
        Self { prefix, inner }
    }
}

impl PrefixedStream<TcpStream> {
    /// Aborts the connection with a RST, like [`TcpStream::abort`].
    pub async fn abort(&mut self) {
        self.inner.abort().await;
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if !self.prefix.is_empty() {
            let count = self.prefix.len().min(buf.remaining());
            buf.put_slice(&self.prefix[..count]);
            self.prefix.advance(count);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

// ---------------------------------------------------------------------------
// HTTP/1
// ---------------------------------------------------------------------------

/// Methods Xray accepts, lowercase.
const HTTP_METHODS: [&[u8]; 7] = [
    b"get", b"post", b"head", b"put", b"delete", b"options", b"connect",
];

fn sniff_http(data: &[u8]) -> SniffOutcome {
    if data.is_empty() {
        return SniffOutcome::NeedMoreData;
    }
    // Cheap first-byte dispatch before walking the method table.
    match data[0] {
        b'g' | b'G' | b'p' | b'P' | b'h' | b'H' | b'd' | b'D' | b'o' | b'O' | b'c' | b'C' => {}
        _ => return SniffOutcome::Unknown,
    }
    // Compare the method prefix in place: only the first bytes matter, and a
    // lowercased copy of the whole buffer would be rebuilt on every read.
    let mut matches_method = false;
    for method in HTTP_METHODS {
        if data.len() >= method.len() && data[..method.len()].eq_ignore_ascii_case(method) {
            matches_method = true;
            break;
        }
        if data.len() < method.len() && method[..data.len()].eq_ignore_ascii_case(data) {
            return SniffOutcome::NeedMoreData;
        }
    }
    if !matches_method {
        return SniffOutcome::Unknown;
    }
    // Single pass over the bytes: skip the request line, then inspect each
    // complete header line. A line is only inspected once a following '\n'
    // proves it complete; the trailing (unterminated) tail is ignored.
    // (A memchr-based line scan was measured no faster here: HTTP heads are
    // short, and the per-call SIMD setup costs more than the byte loop.)
    let mut i = 0;
    // Skip request line.
    while i < data.len() && data[i] != b'\n' {
        i += 1;
    }
    if i >= data.len() {
        return SniffOutcome::NeedMoreData;
    }
    i += 1; // past '\n'
    let mut line_start = i;
    while i < data.len() {
        if data[i] == b'\n' {
            let mut line = &data[line_start..i];
            if let Some(rest) = line.strip_suffix(b"\r") {
                line = rest;
            }
            if line.is_empty() {
                return SniffOutcome::Unknown;
            }
            if let Some(colon) = line.iter().position(|&b| b == b':') {
                let (name, value) = line.split_at(colon);
                if name.eq_ignore_ascii_case(b"host") {
                    let value = value[1..].trim_ascii();
                    let value = std::str::from_utf8(value).unwrap_or("");
                    if let Some(host) = host_from_authority(value) {
                        return SniffOutcome::Found(Sniffed {
                            protocol: SniffProtocol::Http,
                            domain: host,
                            info_hash: None,
                        });
                    } else {
                        return SniffOutcome::Unknown;
                    }
                }
            }
            line_start = i + 1;
        }
        i += 1;
    }
    SniffOutcome::NeedMoreData
}

/// Domain of a `Host`/`:authority` value: lowercased, port and IPv6 brackets
/// stripped; `None` for an empty value or an IP literal.
fn host_from_authority(value: &str) -> Option<String> {
    let value = value.trim();
    let host = match value.strip_prefix('[') {
        // Bracketed IPv6 literal, with or without a port.
        Some(rest) => rest.split(']').next().unwrap_or(rest),
        None => match value.rsplit_once(':') {
            // Only a numeric port may follow the host. Anything else after a
            // colon is an unbracketed IPv6 literal or malformed, never a
            // domain: splitting at the first colon would turn
            // `2001:db8::1` into the bogus name `2001`.
            Some((host, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => {
                host
            }
            _ => value,
        },
    };
    let host = host.to_ascii_lowercase();
    // ':' never appears in a DNS name: an IPv6 literal (with or without a
    // `%zone`) that survived the split is an address, not a name to route by.
    if host.is_empty() || host.contains(':') || host.parse::<IpAddr>().is_ok() {
        return None;
    }
    Some(host)
}

// ---------------------------------------------------------------------------
// HTTP/2
// ---------------------------------------------------------------------------

/// Client connection preface of HTTP/2 (RFC 9113 §3.4).
const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

const H2_FRAME_HEADERS: u8 = 0x1;
const H2_FRAME_CONTINUATION: u8 = 0x9;
const H2_FLAG_END_HEADERS: u8 = 0x4;
const H2_FLAG_PADDED: u8 = 0x8;
const H2_FLAG_PRIORITY: u8 = 0x20;

/// Sniffs the HTTP/2 preface and the first HEADERS block for `:authority`.
///
/// h2 over TLS is already named by the TLS sniffer (the ClientHello comes
/// first); this catches h2c with prior knowledge and h2 inside a decrypted
/// stream. Frames before HEADERS (SETTINGS, WINDOW_UPDATE, ...) are skipped,
/// a header block split across CONTINUATION frames is reassembled, and only
/// the first block is decoded - enough for request pseudo-headers.
fn sniff_http2(data: &[u8]) -> SniffOutcome {
    let common = data.len().min(H2_PREFACE.len());
    if data[..common] != H2_PREFACE[..common] {
        return SniffOutcome::Unknown;
    }
    if data.len() < H2_PREFACE.len() {
        return SniffOutcome::NeedMoreData;
    }
    let mut position = H2_PREFACE.len();
    let mut block = Vec::new();
    let mut stream = None;
    loop {
        let Some(header) = data.get(position..position + 9) else {
            return SniffOutcome::NeedMoreData;
        };
        let length =
            usize::from(header[0]) << 16 | usize::from(header[1]) << 8 | usize::from(header[2]);
        let kind = header[3];
        let flags = header[4];
        let id = u32::from_be_bytes([header[5] & 0x7f, header[6], header[7], header[8]]);
        if length > MAX_SNIFF_BYTES {
            return SniffOutcome::Unknown;
        }
        let Some(payload) = data.get(position + 9..position + 9 + length) else {
            return SniffOutcome::NeedMoreData;
        };
        position += 9 + length;
        match kind {
            H2_FRAME_HEADERS => {
                // One header block at a time, on a client stream.
                if stream.is_some() || id == 0 {
                    return SniffOutcome::Unknown;
                }
                let Some(fragment) = h2_headers_fragment(payload, flags) else {
                    return SniffOutcome::Unknown;
                };
                block.extend_from_slice(fragment);
                stream = Some(id);
            }
            H2_FRAME_CONTINUATION => {
                if stream != Some(id) {
                    return SniffOutcome::Unknown;
                }
                block.extend_from_slice(payload);
            }
            _ if stream.is_some() => {
                // Nothing may interleave a header block and its continuation.
                return SniffOutcome::Unknown;
            }
            _ => continue,
        }
        if block.len() > MAX_SNIFF_BYTES {
            return SniffOutcome::Unknown;
        }
        let end = flags & H2_FLAG_END_HEADERS != 0;
        match hpack_authority(&block) {
            Hpack::Found(domain) => {
                return SniffOutcome::Found(Sniffed {
                    protocol: SniffProtocol::Http2,
                    domain,
                    info_hash: None,
                });
            }
            // The block may continue in a CONTINUATION frame.
            Hpack::NoAuthority | Hpack::Truncated if !end => {}
            Hpack::NoAuthority | Hpack::Truncated | Hpack::Invalid => {
                return SniffOutcome::Unknown;
            }
        }
    }
}

/// Header block fragment of a HEADERS payload (padding and priority removed).
fn h2_headers_fragment(payload: &[u8], flags: u8) -> Option<&[u8]> {
    let mut start = 0;
    let mut end = payload.len();
    if flags & H2_FLAG_PADDED != 0 {
        let padding = usize::from(*payload.first()?);
        start += 1;
        end = end.checked_sub(padding)?;
    }
    if flags & H2_FLAG_PRIORITY != 0 {
        start += 5;
    }
    if start > end {
        return None;
    }
    payload.get(start..end)
}

// ---------------------------------------------------------------------------
// HPACK (the subset needed for the first request header block)
// ---------------------------------------------------------------------------

/// Result of decoding one HPACK block for a domain.
enum Hpack {
    Found(String),
    NoAuthority,
    /// The block ended inside an integer or a string.
    Truncated,
    Invalid,
}

/// HPACK static table names (RFC 7541 Appendix A), index 1..=61.
///
/// Only names are kept: the sniffer looks for `:authority` and `host`, whose
/// static values are empty anyway.
const HPACK_STATIC_NAMES: [&str; 61] = [
    ":authority",
    ":method",
    ":method",
    ":path",
    ":path",
    ":scheme",
    ":scheme",
    ":status",
    ":status",
    ":status",
    ":status",
    ":status",
    ":status",
    ":status",
    "accept-charset",
    "accept-encoding",
    "accept-language",
    "accept-ranges",
    "accept",
    "access-control-allow-origin",
    "age",
    "allow",
    "authorization",
    "cache-control",
    "content-disposition",
    "content-encoding",
    "content-language",
    "content-length",
    "content-location",
    "content-range",
    "content-type",
    "cookie",
    "date",
    "etag",
    "expect",
    "expires",
    "from",
    "host",
    "if-match",
    "if-modified-since",
    "if-none-match",
    "if-range",
    "if-unmodified-since",
    "last-modified",
    "link",
    "location",
    "max-forwards",
    "proxy-authenticate",
    "proxy-authorization",
    "range",
    "referer",
    "refresh",
    "retry-after",
    "server",
    "set-cookie",
    "strict-transport-security",
    "transfer-encoding",
    "user-agent",
    "vary",
    "via",
    "www-authenticate",
];

fn hpack_static(index: u64) -> Option<&'static str> {
    let index = usize::try_from(index).ok()?.checked_sub(1)?;
    HPACK_STATIC_NAMES.get(index).copied()
}

/// Dynamic table of one header block (newest entry first).
struct HpackTable {
    entries: Vec<(String, String)>,
    size: usize,
    capacity: usize,
}

impl HpackTable {
    /// HPACK's default table size; a block may shrink it, never grow past it.
    const MAX_CAPACITY: usize = 4096;

    fn new() -> Self {
        Self {
            entries: Vec::new(),
            size: 0,
            capacity: Self::MAX_CAPACITY,
        }
    }

    fn get(&self, index: u64) -> Option<(&str, &str)> {
        if let Some(name) = hpack_static(index) {
            return Some((name, ""));
        }
        let index = usize::try_from(index).ok()?.checked_sub(62)?;
        self.entries
            .get(index)
            .map(|(name, value)| (name.as_str(), value.as_str()))
    }

    fn insert(&mut self, name: String, value: String) {
        self.size += name.len() + value.len() + 32;
        self.entries.insert(0, (name, value));
        self.evict();
    }

    fn resize(&mut self, capacity: u64) {
        self.capacity = usize::try_from(capacity)
            .unwrap_or(usize::MAX)
            .min(Self::MAX_CAPACITY);
        self.evict();
    }

    fn evict(&mut self) {
        while self.size > self.capacity {
            let Some((name, value)) = self.entries.pop() else {
                break;
            };
            self.size -= name.len() + value.len() + 32;
        }
    }
}

/// Decoded-header budget of the sniffing HPACK decoder: at most this many
/// fields are decoded from one block. Encoded size is already capped by
/// [`MAX_SNIFF_BYTES`], but indexed references are ~1 byte on the wire and a
/// field after decoding, and Huffman strings expand when decoded; the
/// budget keeps the work and allocation of this best-effort decode bounded
/// independently of those ratios (docs/bench/memory-budgets.md).
const MAX_SNIFF_HPACK_FIELDS: usize = 256;

/// Decodes a block until `:authority`/`host` is found.
fn hpack_authority(block: &[u8]) -> Hpack {
    let mut position = 0;
    let mut table = HpackTable::new();
    let mut fields = 0usize;
    while position < block.len() {
        fields += 1;
        if fields > MAX_SNIFF_HPACK_FIELDS {
            return Hpack::Invalid;
        }
        let byte = block[position];
        let found = if byte & 0x80 != 0 {
            // Indexed header field.
            let index = match hpack_int(block, &mut position, 7) {
                Ok(index) => index,
                Err(error) => return error,
            };
            let Some((name, value)) = table.get(index) else {
                return Hpack::Invalid;
            };
            authority_domain(name, value)
        } else if byte & 0x40 != 0 {
            // Literal with incremental indexing: added to the dynamic table.
            let index = match hpack_int(block, &mut position, 6) {
                Ok(index) => index,
                Err(error) => return error,
            };
            let name = match hpack_name(block, &mut position, &table, index) {
                Ok(name) => name,
                Err(error) => return error,
            };
            let value = match hpack_string(block, &mut position) {
                Ok(value) => value,
                Err(error) => return error,
            };
            let found = authority_domain(name.as_ref(), &value);
            if found.is_none() {
                table.insert(name.into_owned(), value);
            }
            found
        } else if byte & 0x20 != 0 {
            // Dynamic table size update.
            match hpack_int(block, &mut position, 5) {
                Ok(size) => table.resize(size),
                Err(error) => return error,
            }
            None
        } else {
            // Literal without indexing / never indexed.
            let index = match hpack_int(block, &mut position, 4) {
                Ok(index) => index,
                Err(error) => return error,
            };
            let name = match hpack_name(block, &mut position, &table, index) {
                Ok(name) => name,
                Err(error) => return error,
            };
            let value = match hpack_string(block, &mut position) {
                Ok(value) => value,
                Err(error) => return error,
            };
            authority_domain(name.as_ref(), &value)
        };
        if let Some(domain) = found {
            return Hpack::Found(domain);
        }
    }
    Hpack::NoAuthority
}

/// Header name of a literal: from the index when non-zero, else a string.
fn hpack_name(
    block: &[u8],
    position: &mut usize,
    table: &HpackTable,
    index: u64,
) -> Result<Cow<'static, str>, Hpack> {
    if index == 0 {
        return hpack_string(block, position).map(Cow::Owned);
    }
    if let Some(name) = hpack_static(index) {
        return Ok(Cow::Borrowed(name));
    }
    table
        .get(index)
        .map(|(name, _)| Cow::Owned(name.to_string()))
        .ok_or(Hpack::Invalid)
}

/// HPACK prefixed integer (RFC 7541 §5.1).
fn hpack_int(bytes: &[u8], position: &mut usize, prefix_bits: u8) -> Result<u64, Hpack> {
    let first = *bytes.get(*position).ok_or(Hpack::Truncated)?;
    *position += 1;
    let max = (1u64 << prefix_bits) - 1;
    let mut value = u64::from(first) & max;
    if value < max {
        return Ok(value);
    }
    let mut shift = 0u32;
    loop {
        let byte = *bytes.get(*position).ok_or(Hpack::Truncated)?;
        *position += 1;
        let chunk = u64::from(byte & 0x7f);
        if shift >= 63 || chunk > (u64::MAX >> shift) {
            return Err(Hpack::Invalid);
        }
        value = value.checked_add(chunk << shift).ok_or(Hpack::Invalid)?;
        if byte & 0x80 == 0 {
            return Ok(value);
        }
        shift += 7;
    }
}

/// HPACK string literal, Huffman-coded or raw (RFC 7541 §5.2).
fn hpack_string(bytes: &[u8], position: &mut usize) -> Result<String, Hpack> {
    let first = *bytes.get(*position).ok_or(Hpack::Truncated)?;
    let huffman = first & 0x80 != 0;
    let length = hpack_int(bytes, position, 7)?;
    let length = usize::try_from(length).map_err(|_| Hpack::Invalid)?;
    let end = position.checked_add(length).ok_or(Hpack::Invalid)?;
    let raw = bytes.get(*position..end).ok_or(Hpack::Truncated)?;
    *position = end;
    if !huffman {
        return std::str::from_utf8(raw)
            .map(str::to_string)
            .map_err(|_| Hpack::Invalid);
    }
    let mut decoded = Vec::new();
    httlib_huffman::decode(raw, &mut decoded, httlib_huffman::DecoderSpeed::FiveBits)
        .map_err(|_| Hpack::Invalid)?;
    // Huffman expansion is bounded by the raw length (shortest codes are
    // 5 bits), but state the cap explicitly: one sniffed string never
    // decodes to more than the sniff window.
    if decoded.len() > MAX_SNIFF_BYTES {
        return Err(Hpack::Invalid);
    }
    String::from_utf8(decoded).map_err(|_| Hpack::Invalid)
}

/// Domain of a header pair, when it names the flow.
fn authority_domain(name: &str, value: &str) -> Option<String> {
    if !(name == ":authority" || name.eq_ignore_ascii_case("host")) {
        return None;
    }
    host_from_authority(value)
}

// ---------------------------------------------------------------------------
// BitTorrent
// ---------------------------------------------------------------------------

/// BEP 3 handshake: 1-byte length, the protocol string, 8 reserved bytes,
/// 20-byte info hash and 20-byte peer id.
const BITTORRENT_PROTOCOL: &[u8] = b"BitTorrent protocol";
const BITTORRENT_HANDSHAKE: usize = 1 + BITTORRENT_PROTOCOL.len() + 8 + 20 + 20;
const BITTORRENT_INFO_HASH: std::ops::Range<usize> = 28..48;

fn sniff_bittorrent(data: &[u8]) -> SniffOutcome {
    let Some(&first) = data.first() else {
        return SniffOutcome::NeedMoreData;
    };
    if first != 19 {
        return SniffOutcome::Unknown;
    }
    let common = data.len().min(1 + BITTORRENT_PROTOCOL.len());
    if data[1..common] != BITTORRENT_PROTOCOL[..common - 1] {
        return SniffOutcome::Unknown;
    }
    if data.len() < BITTORRENT_HANDSHAKE {
        return SniffOutcome::NeedMoreData;
    }
    let mut info_hash = [0u8; 20];
    info_hash.copy_from_slice(&data[BITTORRENT_INFO_HASH]);
    SniffOutcome::Found(Sniffed {
        protocol: SniffProtocol::BitTorrent,
        domain: String::new(),
        info_hash: Some(info_hash),
    })
}

// ---------------------------------------------------------------------------
// TLS ClientHello
// ---------------------------------------------------------------------------

/// What parsing a ClientHello can tell.
enum Hello {
    Found(String),
    NoSni,
    Truncated,
    Invalid,
}

fn sniff_tls(data: &[u8]) -> SniffOutcome {
    if data.len() < 5 {
        return SniffOutcome::NeedMoreData;
    }
    if data[0] != 0x16 || data[1] != 0x03 {
        return SniffOutcome::Unknown;
    }
    let length = usize::from(u16::from_be_bytes([data[3], data[4]]));
    if data.len() < 5 + length {
        return SniffOutcome::NeedMoreData;
    }
    match parse_client_hello(&data[5..5 + length]) {
        Hello::Found(domain) => SniffOutcome::Found(Sniffed {
            protocol: SniffProtocol::Tls,
            domain,
            info_hash: None,
        }),
        // The record is complete and only its payload is parsed: a hello that
        // is still truncated inside it can never be completed by more stream
        // bytes (a hello continued in a later record is not reassembled).
        // Waiting would just burn the sniffing deadline.
        Hello::Truncated => SniffOutcome::Unknown,
        Hello::NoSni | Hello::Invalid => SniffOutcome::Unknown,
    }
}

/// Bounds-checked cursor: `None` means the input was truncated.
struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn take(&mut self, count: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(count)?;
        let slice = self.data.get(self.pos..end)?;
        self.pos = end;
        Some(slice)
    }

    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|slice| slice[0])
    }

    fn u16(&mut self) -> Option<u16> {
        self.take(2)
            .map(|slice| u16::from_be_bytes([slice[0], slice[1]]))
    }

    fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }
}

fn parse_client_hello(data: &[u8]) -> Hello {
    // The handshake message declares its own length. Inside the declared
    // bytes a cursor failure is malformed input, never "need more": without
    // this, a complete record carrying a hostile hello stayed in
    // NeedMoreData forever (the parse can only get the same bytes).
    let Some(header) = data.get(..4) else {
        return Hello::Truncated;
    };
    // Only a ClientHello can name a flow: a hostile declared length must not
    // keep another handshake type waiting for bytes it does not need.
    if header[0] != 1 {
        return Hello::Invalid;
    }
    let declared =
        usize::from(header[1]) << 16 | usize::from(header[2]) << 8 | usize::from(header[3]);
    let Some(message) = data.get(..4 + declared) else {
        return Hello::Truncated;
    };
    parse_client_hello_inner(message).unwrap_or(Hello::Invalid)
}

fn parse_client_hello_inner(data: &[u8]) -> Option<Hello> {
    let mut cursor = Cursor::new(data);
    let handshake_type = cursor.u8()?;
    if handshake_type != 1 {
        return Some(Hello::Invalid);
    }
    let _length = cursor.take(3)?;
    let version = cursor.take(2)?;
    if version[0] != 3 {
        return Some(Hello::Invalid);
    }
    let _random = cursor.take(32)?;
    let session_id_len = cursor.u8()?;
    let _session_id = cursor.take(usize::from(session_id_len))?;
    let cipher_suites_len = cursor.u16()?;
    let _cipher_suites = cursor.take(usize::from(cipher_suites_len))?;
    let compression_len = cursor.u8()?;
    let _compression = cursor.take(usize::from(compression_len))?;
    if cursor.remaining() == 0 {
        return Some(Hello::NoSni);
    }
    let extensions_len = cursor.u16()?;
    let mut extensions = Cursor::new(cursor.take(usize::from(extensions_len))?);
    while extensions.remaining() > 0 {
        let kind = extensions.u16()?;
        let length = usize::from(extensions.u16()?);
        let body = extensions.take(length)?;
        if kind != 0x0000 {
            continue;
        }
        // server_name extension: a list of (type, name) entries.
        let mut sni = Cursor::new(body);
        let _list_len = sni.u16()?;
        while sni.remaining() > 0 {
            let name_type = sni.u8()?;
            let name_len = usize::from(sni.u16()?);
            let name = sni.take(name_len)?;
            if name_type != 0 {
                continue;
            }
            let name = std::str::from_utf8(name).ok()?;
            if name.is_empty() {
                return Some(Hello::Invalid);
            }
            return Some(Hello::Found(name.to_string()));
        }
        return Some(Hello::NoSni);
    }
    Some(Hello::NoSni)
}

// ---------------------------------------------------------------------------
// QUIC Initial
// ---------------------------------------------------------------------------

/// Initial salts and key labels of the QUIC versions Xray understands.
struct QuicSpec {
    initial_type: u8,
    salt: &'static [u8],
    label: &'static str,
}

const QUIC_V1: QuicSpec = QuicSpec {
    initial_type: 0b00,
    salt: &[
        0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c,
        0xad, 0xcc, 0xbb, 0x7f, 0x0a,
    ],
    label: "quic",
};

const QUIC_V2: QuicSpec = QuicSpec {
    initial_type: 0b01,
    salt: &[
        0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d,
        0xcb, 0xf9, 0xbd, 0x2e, 0xd9,
    ],
    label: "quicv2",
};

const QUIC_DRAFT29: QuicSpec = QuicSpec {
    initial_type: 0b00,
    salt: &[
        0xaf, 0xbf, 0xec, 0x28, 0x99, 0x93, 0xd2, 0x4c, 0x9e, 0x97, 0x86, 0xf1, 0x9c, 0x61, 0x11,
        0xe0, 0x43, 0x90, 0xa8, 0x99,
    ],
    label: "quic",
};

fn quic_spec(version: u32) -> Option<&'static QuicSpec> {
    match version {
        0x0000_0001 => Some(&QUIC_V1),
        0x6b33_43cf => Some(&QUIC_V2),
        0xff00_001d => Some(&QUIC_DRAFT29),
        _ => None,
    }
}

/// Reassembles the ClientHello of QUIC Initial packets across datagrams.
///
/// Every Initial packet carries CRYPTO frames at an offset of one TLS stream:
/// a ClientHello larger than one datagram arrives as several Initials, and a
/// retransmission repeats the same offsets. The sniffer keeps the stream up to
/// [`MAX_SNIFF_BYTES`] and tracks the contiguous prefix, so a reordered frame
/// (a gap) reads as "need more data" instead of a malformed hello.
#[derive(Debug, Default)]
pub struct QuicSniffer {
    /// CRYPTO stream bytes; holes are zero-filled until the frame arrives.
    crypto: Vec<u8>,
    /// Which CRYPTO stream bytes arrived, one bit per byte.
    ///
    /// A sorted range list would be re-sorted and re-merged on every frame,
    /// and the peer chooses the frame count: a 1200-byte Initial carries
    /// hundreds of three-byte CRYPTO frames, so the old cost was quadratic in
    /// the number of frames. The bitset makes one frame cost its byte count
    /// and the contiguous prefix advance amortized O(1) per byte; the whole
    /// window is 32 KiB = 4 KiB of words, allocated on the first frame.
    received: Vec<u64>,
    /// Length of the prefix of `crypto` with no holes.
    contiguous: usize,
    /// Whether a supported Initial packet was parsed at all.
    saw_initial: bool,
}

impl QuicSniffer {
    pub fn new() -> Self {
        Self::default()
    }

    /// Feeds one UDP datagram; returns as soon as the ClientHello is complete.
    pub fn feed(&mut self, datagram: &[u8]) -> SniffOutcome {
        let mut offset = 0;
        while offset < datagram.len() {
            let mut rest = &datagram[offset..];
            // Zero padding between coalesced packets.
            while rest.first() == Some(&0) {
                rest = &rest[1..];
                offset += 1;
            }
            if rest.is_empty() {
                break;
            }
            match parse_quic_packet(rest) {
                QuicPacket::NotQuic => {
                    // Not an Initial: only a retransmission can still complete
                    // the hello, so keep the flow waiting if it has CRYPTO.
                    return self.decision();
                }
                // A truncated tail: the datagram ended inside a packet.
                QuicPacket::NeedMoreData => break,
                QuicPacket::Parsed(parsed) => {
                    offset += parsed.total;
                    if let Some(frames) = parsed.crypto {
                        self.saw_initial = true;
                        if !self.absorb(frames) {
                            // Beyond the sniffing budget: stop, never grow.
                            return SniffOutcome::Unknown;
                        }
                        match self.check() {
                            // Coalesced packets of this datagram may still
                            // carry the rest of the CRYPTO stream.
                            SniffOutcome::NeedMoreData if offset < datagram.len() => {}
                            outcome => return outcome,
                        }
                    }
                }
            }
        }
        self.decision()
    }

    /// Merges CRYPTO frame payloads into the stream; `false` past the cap.
    fn absorb(&mut self, frames: Vec<(usize, Vec<u8>)>) -> bool {
        for (at, bytes) in frames {
            // The CRYPTO offset comes from the peer: never let it size an
            // allocation beyond the sniff cap (checked, not wrapping).
            let Some(end) = at.checked_add(bytes.len()) else {
                return false;
            };
            if end > MAX_SNIFF_BYTES {
                return false;
            }
            if end > self.crypto.len() {
                self.crypto.resize(end, 0);
            }
            self.crypto[at..end].copy_from_slice(&bytes);
            self.mark(at, end);
        }
        true
    }

    /// Records `[start, end)` as received and extends the contiguous prefix.
    fn mark(&mut self, start: usize, end: usize) {
        if start >= end {
            return;
        }
        if self.received.is_empty() {
            self.received.resize(MAX_SNIFF_BYTES.div_ceil(64), 0);
        }
        let mut at = start;
        while at < end {
            let bit = at % 64;
            let take = (64 - bit).min(end - at);
            let mask = if take == 64 {
                u64::MAX
            } else {
                ((1u64 << take) - 1) << bit
            };
            self.received[at / 64] |= mask;
            at += take;
        }
        while self.contiguous < MAX_SNIFF_BYTES
            && self.received[self.contiguous / 64] & (1u64 << (self.contiguous % 64)) != 0
        {
            self.contiguous += 1;
        }
    }

    /// What the contiguous CRYPTO prefix says so far.
    fn check(&self) -> SniffOutcome {
        match parse_client_hello(&self.crypto[..self.contiguous]) {
            Hello::Found(domain) => SniffOutcome::Found(Sniffed {
                protocol: SniffProtocol::Quic,
                domain,
                info_hash: None,
            }),
            Hello::Truncated => SniffOutcome::NeedMoreData,
            Hello::NoSni | Hello::Invalid => SniffOutcome::Unknown,
        }
    }

    /// Outcome after a datagram that did not complete the hello.
    fn decision(&self) -> SniffOutcome {
        if self.saw_initial && !self.crypto.is_empty() {
            SniffOutcome::NeedMoreData
        } else {
            SniffOutcome::Unknown
        }
    }
}

/// Result of parsing one QUIC packet of a datagram.
enum QuicPacket {
    Parsed(ParsedQuic),
    NeedMoreData,
    NotQuic,
}

struct ParsedQuic {
    /// Total size of the packet, header included.
    total: usize,
    /// CRYPTO frame payloads as `(offset, bytes)`.
    crypto: Option<Vec<(usize, Vec<u8>)>>,
}

fn parse_quic_packet(data: &[u8]) -> QuicPacket {
    let mut cursor = Cursor::new(data);
    let Some(type_byte) = cursor.u8() else {
        return QuicPacket::NeedMoreData;
    };
    if type_byte & 0x80 == 0 || type_byte & 0x40 == 0 {
        return QuicPacket::NotQuic;
    }
    let Some(version) = cursor.take(4) else {
        return QuicPacket::NeedMoreData;
    };
    let version = u32::from_be_bytes([version[0], version[1], version[2], version[3]]);
    let Some(spec) = quic_spec(version) else {
        return QuicPacket::NotQuic;
    };
    let Some(dcid_len) = cursor.u8() else {
        return QuicPacket::NeedMoreData;
    };
    let Some(dcid) = cursor.take(usize::from(dcid_len)) else {
        return QuicPacket::NeedMoreData;
    };
    let Some(scid_len) = cursor.u8() else {
        return QuicPacket::NeedMoreData;
    };
    if cursor.take(usize::from(scid_len)).is_none() {
        return QuicPacket::NeedMoreData;
    }
    let initial = (type_byte & 0x30) >> 4 == spec.initial_type;
    if initial {
        let Some((token_len, used)) = read_varint(&data[cursor.pos..]) else {
            return QuicPacket::NeedMoreData;
        };
        cursor.pos += used;
        if cursor
            .take(usize::try_from(token_len).unwrap_or(usize::MAX))
            .is_none()
        {
            return QuicPacket::NeedMoreData;
        }
    }
    let Some((packet_len, used)) = read_varint(&data[cursor.pos..]) else {
        return QuicPacket::NeedMoreData;
    };
    cursor.pos += used;
    let Ok(packet_len) = usize::try_from(packet_len) else {
        return QuicPacket::NeedMoreData;
    };
    if packet_len < 4 {
        return QuicPacket::NotQuic;
    }
    let header_len = cursor.pos;
    let total = header_len + packet_len;
    if data.len() < total {
        return QuicPacket::NeedMoreData;
    }
    if !initial {
        return QuicPacket::Parsed(ParsedQuic {
            total,
            crypto: None,
        });
    }
    if data.len() < header_len + 4 + 16 {
        return QuicPacket::NotQuic;
    }

    // RFC 9001 §5.2: initial_secret = HKDF-Extract(initial_salt, dcid),
    // client_initial_secret = HKDF-Expand-Label(initial_secret, "client in", 32).
    let initial_secret = hkdf_extract(spec.salt, dcid);
    let client_secret = hkdf_expand_label(&initial_secret, "client in", 32);
    let key = hkdf_expand_label(&client_secret, &format!("{} key", spec.label), 16);
    let iv = hkdf_expand_label(&client_secret, &format!("{} iv", spec.label), 12);
    let hp = hkdf_expand_label(&client_secret, &format!("{} hp", spec.label), 16);

    let mut mask = [0u8; 16];
    mask.copy_from_slice(&data[header_len + 4..header_len + 4 + 16]);
    let mut hp_key = [0u8; 16];
    hp_key.copy_from_slice(&hp);
    let block = Aes128::new((&hp_key).into());
    block.encrypt_block((&mut mask).into());

    // The packet number starts at `header_len` and is protected too.
    let mut first = [0u8; 1];
    first[0] = data[0] ^ (mask[0] & 0x0f);
    let pn_len = usize::from(first[0] & 0x03) + 1;
    let mut header = data[..header_len + pn_len].to_vec();
    header[0] ^= mask[0] & 0x0f;
    for index in 0..pn_len {
        header[header_len + index] ^= mask[index + 1];
    }
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&iv);
    for index in 0..pn_len {
        nonce[12 - pn_len + index] ^= header[header_len + index];
    }
    let aad = &header;
    // The packet number is part of the AAD above, not of the ciphertext.
    let mut payload = BytesMut::from(&data[header_len + pn_len..total]);
    let mut key16 = [0u8; 16];
    key16.copy_from_slice(&key);
    let cipher = Aes128Gcm::new((&key16).into());
    type Nonce12 = aes_gcm::aead::Nonce<Aes128Gcm>;
    let nonce: &Nonce12 = (&nonce).into();
    if cipher.decrypt_in_place(nonce, aad, &mut payload).is_err() {
        return QuicPacket::NotQuic;
    }
    let mut frames = &payload[..];
    let mut crypto = Vec::new();
    while !frames.is_empty() {
        let Some((frame_type, used)) = read_varint(frames) else {
            return QuicPacket::NotQuic;
        };
        frames = &frames[used..];
        match frame_type {
            0x00 | 0x01 => {}
            0x02 | 0x03 => {
                // Largest acknowledged, ACK delay, range count, first range.
                let mut ack_ranges = 0;
                for field in 0..4 {
                    let Some((value, used)) = read_varint(frames) else {
                        return QuicPacket::NotQuic;
                    };
                    frames = &frames[used..];
                    if field == 2 {
                        ack_ranges = value;
                    }
                }
                for _ in 0..ack_ranges {
                    // Gap and ACK range length of each extra range.
                    for _ in 0..2 {
                        let Some((_, used)) = read_varint(frames) else {
                            return QuicPacket::NotQuic;
                        };
                        frames = &frames[used..];
                    }
                }
                if frame_type == 0x03 {
                    // ECN counts follow the ranges.
                    for _ in 0..3 {
                        let Some((_, used)) = read_varint(frames) else {
                            return QuicPacket::NotQuic;
                        };
                        frames = &frames[used..];
                    }
                }
            }
            0x06 => {
                let Some((crypto_offset, used)) = read_varint(frames) else {
                    return QuicPacket::NotQuic;
                };
                frames = &frames[used..];
                let Some((length, used)) = read_varint(frames) else {
                    return QuicPacket::NotQuic;
                };
                frames = &frames[used..];
                let Ok(length) = usize::try_from(length) else {
                    return QuicPacket::NotQuic;
                };
                let Ok(crypto_offset) = usize::try_from(crypto_offset) else {
                    return QuicPacket::NotQuic;
                };
                if frames.len() < length {
                    return QuicPacket::NotQuic;
                }
                crypto.push((crypto_offset, frames[..length].to_vec()));
                frames = &frames[length..];
            }
            0x1c => {
                for _ in 0..2 {
                    let Some((_, used)) = read_varint(frames) else {
                        return QuicPacket::NotQuic;
                    };
                    frames = &frames[used..];
                }
                let Some((length, used)) = read_varint(frames) else {
                    return QuicPacket::NotQuic;
                };
                frames = &frames[used..];
                let Ok(length) = usize::try_from(length) else {
                    return QuicPacket::NotQuic;
                };
                if frames.len() < length {
                    return QuicPacket::NotQuic;
                }
                frames = &frames[length..];
            }
            // Only the frames above are allowed in an Initial packet.
            _ => return QuicPacket::NotQuic,
        }
    }
    QuicPacket::Parsed(ParsedQuic {
        total,
        crypto: Some(crypto),
    })
}

/// QUIC variable-length integer: the top two bits give the length.
fn read_varint(data: &[u8]) -> Option<(u64, usize)> {
    let first = *data.first()?;
    let length = 1usize << (first >> 6);
    if data.len() < length {
        return None;
    }
    let mut value = u64::from(first & 0x3f);
    for &byte in &data[1..length] {
        value = (value << 8) | u64::from(byte);
    }
    Some((value, length))
}

type HmacSha256 = Hmac<Sha256>;

fn hkdf_extract(salt: &[u8], input: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(salt).expect("HMAC accepts any key length");
    mac.update(input);
    mac.finalize().into_bytes().into()
}

fn hkdf_expand(secret: &[u8], info: &[u8], length: usize) -> Vec<u8> {
    let mut output = Vec::with_capacity(length);
    let mut previous: Vec<u8> = Vec::new();
    let mut counter = 1u8;
    while output.len() < length {
        let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC accepts any key length");
        mac.update(&previous);
        mac.update(info);
        mac.update(&[counter]);
        previous = mac.finalize().into_bytes().to_vec();
        output.extend_from_slice(&previous);
        counter = counter.wrapping_add(1);
    }
    output.truncate(length);
    output
}

/// TLS 1.3 HKDF-Expand-Label with an empty context.
fn hkdf_expand_label(secret: &[u8], label: &str, length: usize) -> Vec<u8> {
    let mut info = Vec::with_capacity(4 + 6 + label.len());
    info.extend_from_slice(&(length as u16).to_be_bytes());
    info.push(u8::try_from(6 + label.len()).expect("label fits"));
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label.as_bytes());
    info.push(0);
    hkdf_expand(secret, &info, length)
}

#[cfg(test)]
mod tests;

// Kani bounded-model-checking proofs (run with `cargo kani`).
//
// Compiled only when Kani sets `cfg(kani)`, so the normal build and tests are
// unaffected. `sniff_http` is the untrusted-input HTTP/1 sniff: these harnesses
// aim to prove panic-freedom and the invariants of a successful sniff for every
// byte sequence up to a bound.
//
// Measured (Kani 0.68, this 12-thread machine): MAX = 8 does not finish within
// 5 minutes of CBMC time, so this stays a pilot artifact - CI runs the property
// tests in `sniff/tests.rs` instead. Kani's nightly also cannot build the
// workspace as locked (`zerocopy 0.8.66` needs `allocator_api`); pinning
// `zerocopy` to 0.8.27 locally makes it compile. See `docs/bench/kani-pilot.md`.
#[cfg(kani)]
mod kani_proofs {
    use super::*;

    /// Maximum number of sniffed bytes explored by the harnesses.
    const MAX: usize = 8;

    fn symbolic_data(len: usize) -> [u8; MAX] {
        let mut data = [0u8; MAX];
        for byte in &mut data[..len] {
            *byte = kani::any();
        }
        data
    }

    fn symbolic_len() -> usize {
        let len: usize = kani::any();
        kani::assume(len <= MAX);
        len
    }

    /// For every input up to `MAX` bytes: no panic (indexing, slicing,
    /// `unwrap`, overflow), and a `Found` outcome carries a plausible domain.
    #[kani::proof]
    #[kani::unwind(10)]
    fn http_sniff_never_panics() {
        let len = symbolic_len();
        let data = symbolic_data(len);
        let data = &data[..len];

        match sniff_http(data) {
            SniffOutcome::Found(found) => {
                assert_eq!(found.protocol, SniffProtocol::Http);
                assert!(found.info_hash.is_none());
                let domain = found.domain.as_str();
                assert!(!domain.is_empty());
                assert!(!domain.bytes().any(|byte| byte.is_ascii_uppercase()));
                assert!(
                    data.windows(domain.len())
                        .any(|window| window.eq_ignore_ascii_case(domain.as_bytes()))
                );
            }
            SniffOutcome::NeedMoreData | SniffOutcome::Unknown => {}
        }
    }

    /// A `Found` outcome is only possible once a complete header line with a
    /// `Host:` field has been seen: the input must contain a newline after the
    /// request line and the host value must be non-empty.
    #[kani::proof]
    #[kani::unwind(10)]
    fn http_sniff_found_implies_complete_host_line() {
        let len = symbolic_len();
        let data = symbolic_data(len);
        let data = &data[..len];

        if let SniffOutcome::Found(found) = sniff_http(data) {
            assert!(data.contains(&b'\n'));
            assert!(found.domain.len() <= data.len());
        }
    }
}
