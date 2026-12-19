//! Minimal HTTP/3 framing for the Hysteria2 authentication exchange.
//!
//! Hysteria2 clients send one HTTP/3 request (`POST /auth`) and read one
//! response. Full HTTP/3 (QPACK dynamic tables, server push, ...) is out of
//! scope: this module writes static-table/literal field lines and understands
//! the same subset on responses, plus Huffman-coded strings (the HPACK table
//! from RFC 7541 Appendix B, reused by QPACK). A response that uses an
//! unsupported feature is rejected with [`H3Error::Unsupported`] instead of
//! being mis-parsed.
//!
//! Wire references: RFC 9114 (HTTP/3), RFC 9204 (QPACK), RFC 9000 §16
//! (variable-length integers).

use std::io;

use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt};

/// Unidirectional stream type of the HTTP/3 control stream.
pub const STREAM_TYPE_CONTROL: u64 = 0x00;
/// HTTP/3 DATA frame.
pub const FRAME_DATA: u64 = 0x00;
/// HTTP/3 HEADERS frame.
pub const FRAME_HEADERS: u64 = 0x01;
/// HTTP/3 SETTINGS frame.
pub const FRAME_SETTINGS: u64 = 0x04;

/// SETTINGS identifier `SETTINGS_QPACK_MAX_TABLE_CAPACITY`.
const SETTING_QPACK_MAX_TABLE_CAPACITY: u64 = 0x01;
/// SETTINGS identifier `SETTINGS_H3_DATAGRAM`.
const SETTING_H3_DATAGRAM: u64 = 0x33;

/// Upper bound for one HTTP/3 frame payload (network input).
const MAX_FRAME_SIZE: u64 = 64 * 1024;
/// Upper bound for frames skipped before the HEADERS frame.
const MAX_FRAMES: usize = 16;

// Decoded-header budget, shared in value with the h2 transports
// (`crate::transport::MAX_HEADER_BYTES` plus the 128-field cap below, which
// the h2 crate derives from its byte accounting); mirrored here
// because this module must not depend on the transport layer. The frame cap
// above bounds the *encoded* input, not the decoded output: one indexed
// static reference is 1-2 bytes on the wire and up to ~80 bytes decoded, so
// a 64 KiB HEADERS frame could otherwise decode to tens of MiB of fields.
const MAX_HEADER_FIELDS: usize = 128;
/// Decoded bytes budget: sum of field name and value lengths.
const MAX_HEADER_BYTES: usize = 16 * 1024;

/// Errors of the minimal HTTP/3 layer.
#[derive(Debug, Error)]
pub enum H3Error {
    /// Transport failure while reading frames.
    #[error("HTTP/3 I/O error: {0}")]
    Io(#[from] io::Error),
    /// A frame or integer ended before its declared length.
    #[error("truncated HTTP/3 frame")]
    Truncated,
    /// A QUIC variable-length integer overflowed while decoding.
    #[error("HTTP/3 integer overflow")]
    Overflow,
    /// The peer used a feature this minimal client does not implement.
    #[error("unsupported HTTP/3 feature: {0}")]
    Unsupported(&'static str),
    /// A QPACK static-table reference outside the implemented subset.
    #[error("unknown QPACK static table index {0}")]
    UnknownStaticIndex(u64),
    /// A header name or value is not valid UTF-8.
    #[error("invalid UTF-8 in HTTP/3 header")]
    Utf8(#[from] std::str::Utf8Error),
    /// A Huffman-coded string is malformed.
    #[error("invalid HPACK Huffman string")]
    Huffman,
    /// A frame exceeds `MAX_FRAME_SIZE`.
    #[error("HTTP/3 frame too large: {0} bytes")]
    FrameTooLarge(u64),
    /// Decoded header fields exceed the field-count or byte budget
    /// (`MAX_HEADER_FIELDS`/`MAX_HEADER_BYTES`).
    #[error(
        "HTTP/3 headers over budget: {fields} fields, {bytes} decoded bytes \
         (limits: {MAX_HEADER_FIELDS} fields, {MAX_HEADER_BYTES} bytes)"
    )]
    HeadersTooLarge { fields: usize, bytes: usize },
    /// No HEADERS frame arrived within `MAX_FRAMES` frames.
    #[error("too many HTTP/3 frames before HEADERS")]
    TooManyFrames,
    /// A value cannot be encoded as a QUIC variable-length integer.
    #[error("QUIC varint {0} does not fit in 62 bits")]
    VarIntTooLarge(u64),
}

/// QPACK static table, RFC 9204 Appendix A (99 entries, index 0..=98).
const STATIC_TABLE: [(&str, &str); 99] = [
    (":authority", ""),
    (":path", "/"),
    ("age", "0"),
    ("content-disposition", ""),
    ("content-length", "0"),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("referer", ""),
    ("set-cookie", ""),
    (":method", "CONNECT"),
    (":method", "DELETE"),
    (":method", "GET"),
    (":method", "HEAD"),
    (":method", "OPTIONS"),
    (":method", "POST"),
    (":method", "PUT"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "103"),
    (":status", "200"),
    (":status", "304"),
    (":status", "404"),
    (":status", "503"),
    ("accept", "*/*"),
    ("accept", "application/dns-message"),
    ("accept-encoding", "gzip, deflate, br"),
    ("accept-ranges", "bytes"),
    ("access-control-allow-headers", "cache-control"),
    ("access-control-allow-headers", "content-type"),
    ("access-control-allow-origin", "*"),
    ("cache-control", "max-age=0"),
    ("cache-control", "max-age=2592000"),
    ("cache-control", "max-age=604800"),
    ("cache-control", "no-cache"),
    ("cache-control", "no-store"),
    ("cache-control", "public, max-age=31536000"),
    ("content-encoding", "br"),
    ("content-encoding", "gzip"),
    ("content-type", "application/dns-message"),
    ("content-type", "application/javascript"),
    ("content-type", "application/json"),
    ("content-type", "application/x-www-form-urlencoded"),
    ("content-type", "image/gif"),
    ("content-type", "image/jpeg"),
    ("content-type", "image/png"),
    ("content-type", "text/css"),
    ("content-type", "text/html; charset=utf-8"),
    ("content-type", "text/plain"),
    ("content-type", "text/plain;charset=utf-8"),
    ("range", "bytes=0-"),
    ("strict-transport-security", "max-age=31536000"),
    (
        "strict-transport-security",
        "max-age=31536000; includesubdomains",
    ),
    (
        "strict-transport-security",
        "max-age=31536000; includesubdomains; preload",
    ),
    ("vary", "accept-encoding"),
    ("vary", "origin"),
    ("x-content-type-options", "nosniff"),
    ("x-xss-protection", "1; mode=block"),
    (":status", "100"),
    (":status", "204"),
    (":status", "206"),
    (":status", "302"),
    (":status", "400"),
    (":status", "403"),
    (":status", "421"),
    (":status", "425"),
    (":status", "500"),
    ("accept-language", ""),
    ("access-control-allow-credentials", "FALSE"),
    ("access-control-allow-credentials", "TRUE"),
    ("access-control-allow-headers", "*"),
    ("access-control-allow-methods", "get"),
    ("access-control-allow-methods", "get, post, options"),
    ("access-control-allow-methods", "options"),
    ("access-control-expose-headers", "content-length"),
    ("access-control-request-headers", "content-type"),
    ("access-control-request-method", "get"),
    ("access-control-request-method", "post"),
    ("alt-svc", "clear"),
    ("authorization", ""),
    (
        "content-security-policy",
        "script-src 'none'; object-src 'none'; base-uri 'none'",
    ),
    ("early-data", "1"),
    ("expect-ct", ""),
    ("forwarded", ""),
    ("if-range", ""),
    ("origin", ""),
    ("purpose", "prefetch"),
    ("server", ""),
    ("timing-allow-origin", "*"),
    ("upgrade-insecure-requests", "1"),
    ("user-agent", ""),
    ("x-forwarded-for", ""),
    ("x-frame-options", "deny"),
    ("x-frame-options", "sameorigin"),
];

fn static_entry(index: u64) -> Option<(&'static str, &'static str)> {
    usize::try_from(index)
        .ok()
        .and_then(|index| STATIC_TABLE.get(index))
        .copied()
}

/// Encodes a QUIC variable-length integer (RFC 9000 §16).
pub fn write_varint(value: u64, out: &mut Vec<u8>) -> Result<(), H3Error> {
    if value < 1 << 6 {
        out.push(value as u8);
    } else if value < 1 << 14 {
        out.extend_from_slice(&(value as u16 | 0x4000).to_be_bytes());
    } else if value < 1 << 30 {
        out.extend_from_slice(&(value as u32 | 0x8000_0000).to_be_bytes());
    } else if value < 1 << 62 {
        out.extend_from_slice(&(value | 0xc000_0000_0000_0000).to_be_bytes());
    } else {
        return Err(H3Error::VarIntTooLarge(value));
    }
    Ok(())
}

/// Length of the QUIC variable-length integer encoding of `value`.
pub fn varint_len(value: u64) -> usize {
    if value < 1 << 6 {
        1
    } else if value < 1 << 14 {
        2
    } else if value < 1 << 30 {
        4
    } else {
        8
    }
}

/// Decodes one QUIC variable-length integer from a buffer, advancing `pos`.
///
/// The synchronous counterpart of [`read_varint`], used for framing that is
/// already fully buffered (QUIC datagrams).
pub fn decode_varint(bytes: &[u8], pos: &mut usize) -> Result<u64, H3Error> {
    let first = *bytes.get(*pos).ok_or(H3Error::Truncated)?;
    let len = 1usize << (first >> 6);
    let end = pos.checked_add(len).ok_or(H3Error::Overflow)?;
    if end > bytes.len() {
        return Err(H3Error::Truncated);
    }
    let mut value = u64::from(first & 0x3f);
    for &byte in &bytes[*pos + 1..end] {
        value = (value << 8) | u64::from(byte);
    }
    *pos = end;
    Ok(value)
}

/// Reads one QUIC variable-length integer.
pub async fn read_varint<R: AsyncRead + Unpin>(reader: &mut R) -> Result<u64, H3Error> {
    let mut first = [0u8; 1];
    reader.read_exact(&mut first).await?;
    let len = 1usize << (first[0] >> 6);
    let mut value = u64::from(first[0] & 0x3f);
    for _ in 1..len {
        let mut byte = [0u8; 1];
        reader.read_exact(&mut byte).await?;
        value = (value << 8) | u64::from(byte[0]);
    }
    Ok(value)
}

/// Encodes a prefixed integer (RFC 9204 §4.1.1).
fn encode_int(value: u64, prefix_bits: u8, first: u8, out: &mut Vec<u8>) {
    let max = (1u64 << prefix_bits) - 1;
    if value < max {
        out.push(first | value as u8);
        return;
    }
    out.push(first | max as u8);
    let mut rest = value - max;
    while rest >= 128 {
        out.push((rest as u8 & 0x7f) | 0x80);
        rest >>= 7;
    }
    out.push(rest as u8);
}

/// Decodes a prefixed integer, advancing `pos`.
fn decode_int(bytes: &[u8], pos: &mut usize, prefix_bits: u8) -> Result<u64, H3Error> {
    let first = *bytes.get(*pos).ok_or(H3Error::Truncated)?;
    *pos += 1;
    let max = (1u64 << prefix_bits) - 1;
    let mut value = u64::from(first) & max;
    if value < max {
        return Ok(value);
    }
    let mut shift = 0u32;
    loop {
        let byte = *bytes.get(*pos).ok_or(H3Error::Truncated)?;
        *pos += 1;
        let chunk = u64::from(byte & 0x7f);
        if shift >= 64 || chunk > (u64::MAX >> shift) {
            return Err(H3Error::Overflow);
        }
        value = value.checked_add(chunk << shift).ok_or(H3Error::Overflow)?;
        if byte & 0x80 == 0 {
            return Ok(value);
        }
        shift += 7;
        if shift > 63 {
            return Err(H3Error::Overflow);
        }
    }
}

/// Encodes a QPACK string without Huffman compression.
fn encode_string(value: &str, out: &mut Vec<u8>) {
    encode_int(value.len() as u64, 7, 0x00, out);
    out.extend_from_slice(value.as_bytes());
}

/// Decodes a QPACK string with a `prefix_bits`-wide length prefix.
///
/// Huffman coding is the HPACK table (RFC 7541 Appendix B), which QPACK
/// reuses (RFC 9204 §4.1.2).
fn decode_string(bytes: &[u8], pos: &mut usize, prefix_bits: u8) -> Result<String, H3Error> {
    let first = *bytes.get(*pos).ok_or(H3Error::Truncated)?;
    let huffman = prefix_bits < 8 && u32::from(first) & (1u32 << prefix_bits) != 0;
    let len = decode_int(bytes, pos, prefix_bits)? as usize;
    let end = pos.checked_add(len).ok_or(H3Error::Overflow)?;
    let raw = bytes.get(*pos..end).ok_or(H3Error::Truncated)?;
    *pos = end;
    if !huffman {
        return Ok(std::str::from_utf8(raw)?.to_string());
    }
    let mut decoded = Vec::new();
    httlib_huffman::decode(raw, &mut decoded, httlib_huffman::DecoderSpeed::FiveBits)
        .map_err(|_| H3Error::Huffman)?;
    Ok(std::str::from_utf8(&decoded)?.to_string())
}

fn encode_field(name: &str, value: &str, out: &mut Vec<u8>) {
    if let Some(index) = STATIC_TABLE
        .iter()
        .position(|(entry_name, entry_value)| *entry_name == name && *entry_value == value)
    {
        // Indexed field line, static table: 1 T index(6+).
        encode_int(index as u64, 6, 0x80 | 0x40, out);
        return;
    }
    if let Some(index) = STATIC_TABLE
        .iter()
        .position(|(entry_name, _)| *entry_name == name)
    {
        // Literal field line with static name reference: 01 N T index(4+).
        encode_int(index as u64, 4, 0x40 | 0x10, out);
        encode_string(value, out);
        return;
    }
    // Literal field line with literal name: 001 N H name_len(3+).
    encode_int(name.len() as u64, 3, 0x20, out);
    out.extend_from_slice(name.as_bytes());
    encode_string(value, out);
}

/// Encodes one HEADERS frame carrying `headers`.
pub fn encode_headers(headers: &[(&str, &str)]) -> Result<Vec<u8>, H3Error> {
    let mut section = Vec::new();
    // Required Insert Count = 0, Delta Base = 0: no dynamic table references.
    section.push(0x00);
    section.push(0x00);
    for (name, value) in headers {
        encode_field(name, value, &mut section);
    }
    let mut frame = Vec::with_capacity(section.len() + 8);
    write_varint(FRAME_HEADERS, &mut frame)?;
    write_varint(section.len() as u64, &mut frame)?;
    frame.extend_from_slice(&section);
    Ok(frame)
}

/// Decodes one QPACK field section into header name/value pairs.
pub fn decode_headers(bytes: &[u8]) -> Result<Vec<(String, String)>, H3Error> {
    let mut pos = 0usize;
    let required_insert_count = decode_int(bytes, &mut pos, 8)?;
    if required_insert_count != 0 {
        return Err(H3Error::Unsupported("QPACK dynamic table"));
    }
    let _delta_base = decode_int(bytes, &mut pos, 7)?;
    let mut headers = Vec::new();
    let mut decoded_bytes = 0usize;
    // Charges one decoded field against the header budget. Called before
    // every push so the output can never grow past the limits, however the
    // input is compressed (indexed references, Huffman strings).
    macro_rules! push_field {
        ($name:expr, $value:expr) => {{
            let name = $name;
            let value = $value;
            decoded_bytes += name.len() + value.len();
            if headers.len() >= MAX_HEADER_FIELDS || decoded_bytes > MAX_HEADER_BYTES {
                return Err(H3Error::HeadersTooLarge {
                    fields: headers.len() + 1,
                    bytes: decoded_bytes,
                });
            }
            headers.push((name, value));
        }};
    }
    while pos < bytes.len() {
        let first = bytes[pos];
        if first & 0x80 != 0 {
            // Indexed field line: 1 T index(6+).
            let is_static = first & 0x40 != 0;
            let index = decode_int(bytes, &mut pos, 6)?;
            if !is_static {
                return Err(H3Error::Unsupported("QPACK dynamic index"));
            }
            let (name, value) = static_entry(index).ok_or(H3Error::UnknownStaticIndex(index))?;
            push_field!(name.to_string(), value.to_string());
        } else if first & 0x40 != 0 {
            // Literal field line with name reference: 01 N T index(4+).
            let is_static = first & 0x10 != 0;
            let index = decode_int(bytes, &mut pos, 4)?;
            if !is_static {
                return Err(H3Error::Unsupported("QPACK dynamic name reference"));
            }
            let (name, _) = static_entry(index).ok_or(H3Error::UnknownStaticIndex(index))?;
            let value = decode_string(bytes, &mut pos, 7)?;
            push_field!(name.to_string(), value);
        } else if first & 0x20 != 0 {
            // Literal field line with literal name: 001 N H name_len(3+).
            let name = decode_string(bytes, &mut pos, 3)?;
            let value = decode_string(bytes, &mut pos, 7)?;
            push_field!(name, value);
        } else {
            // 0001 post-base index / 0000 post-base name reference.
            return Err(H3Error::Unsupported("QPACK post-base reference"));
        }
    }
    Ok(headers)
}

/// Encodes the payload of the control stream: stream type + SETTINGS.
///
/// We advertise no QPACK dynamic table and HTTP/3 datagrams (Hysteria2
/// carries UDP in QUIC datagrams).
pub fn settings_stream() -> Result<Vec<u8>, H3Error> {
    let mut settings = Vec::new();
    write_varint(SETTING_QPACK_MAX_TABLE_CAPACITY, &mut settings)?;
    write_varint(0, &mut settings)?;
    write_varint(SETTING_H3_DATAGRAM, &mut settings)?;
    write_varint(1, &mut settings)?;

    let mut out = Vec::with_capacity(settings.len() + 8);
    write_varint(STREAM_TYPE_CONTROL, &mut out)?;
    write_varint(FRAME_SETTINGS, &mut out)?;
    write_varint(settings.len() as u64, &mut out)?;
    out.extend_from_slice(&settings);
    Ok(out)
}

/// Reads frames until a HEADERS frame arrives and decodes it.
///
/// Unknown and DATA frames are skipped as RFC 9114 requires.
pub async fn read_headers<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Vec<(String, String)>, H3Error> {
    for _ in 0..MAX_FRAMES {
        let frame_type = read_varint(reader).await?;
        let len = read_varint(reader).await?;
        if len > MAX_FRAME_SIZE {
            return Err(H3Error::FrameTooLarge(len));
        }
        let mut payload = vec![0u8; len as usize];
        reader.read_exact(&mut payload).await?;
        match frame_type {
            FRAME_HEADERS => return decode_headers(&payload),
            // DATA and unknown extension frames carry nothing we need.
            FRAME_DATA | FRAME_SETTINGS => {}
            _ => {}
        }
    }
    Err(H3Error::TooManyFrames)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_matches_rfc9000_examples() {
        // RFC 9000 Appendix A.1.
        let cases: &[(u64, &[u8])] = &[
            (
                151_288_809_941_952_652,
                &[0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c],
            ),
            (494_878_333, &[0x9d, 0x7f, 0x3e, 0x7d]),
            (15_293, &[0x7b, 0xbd]),
            (37, &[0x25]),
        ];
        for (value, expected) in cases {
            let mut out = Vec::new();
            write_varint(*value, &mut out).expect("encode");
            assert_eq!(&out, expected);
        }
    }

    #[tokio::test]
    async fn varint_roundtrip() {
        for value in [0, 1, 63, 64, 16_383, 16_384, 1_073_741_823, 1_073_741_824] {
            let mut out = Vec::new();
            write_varint(value, &mut out).expect("encode");
            assert_eq!(
                read_varint(&mut out.as_slice()).await.expect("decode"),
                value
            );
        }
    }

    #[test]
    fn sync_varint_matches_async_decoder() {
        for value in [0, 1, 63, 64, 16_383, 16_384, 1_073_741_823, 1_073_741_824] {
            let mut out = Vec::new();
            write_varint(value, &mut out).expect("encode");
            assert_eq!(varint_len(value), out.len());
            let mut pos = 0;
            assert_eq!(decode_varint(&out, &mut pos).expect("decode"), value);
            assert_eq!(pos, out.len());
        }
        let mut pos = 0;
        assert!(matches!(
            decode_varint(&[0x40], &mut pos),
            Err(H3Error::Truncated)
        ));
    }

    #[test]
    fn request_headers_encode_expected_static_references() {
        let frame = encode_headers(&[
            (":method", "POST"),
            (":path", "/auth"),
            ("hysteria-auth", "secret"),
        ])
        .expect("encode");
        // HEADERS frame type 0x01, then the field section.
        assert_eq!(frame[0], 0x01);
        let section = &frame[2..];
        // Prefix 00, then :method POST is indexed static entry 20 (0xc0|20).
        assert_eq!(section[0], 0x00);
        assert_eq!(section[1], 0x00);
        assert_eq!(section[2], 0xd4);
        // :path /auth is a literal with static name reference to entry 1.
        assert_eq!(section[3], 0x51);
        assert_eq!(section[4], 0x05);
        assert_eq!(&section[5..10], b"/auth");
        // hysteria-auth is a literal name: 0x20, name length 13 (3-bit prefix).
        assert_eq!(section[10], 0x20 | 0x07);
        assert_eq!(section[11], 13 - 7);
        assert_eq!(&section[12..25], b"hysteria-auth");
        assert_eq!(section[25], 6);
        assert_eq!(&section[26..], b"secret");
    }

    #[test]
    fn response_with_status_name_reference_decodes() {
        // :status 233 as literal with static name reference to entry 24.
        let mut section = vec![0x00, 0x00];
        encode_int(24, 4, 0x40 | 0x10, &mut section);
        encode_string("233", &mut section);
        let headers = decode_headers(&section).expect("decode");
        assert_eq!(headers, vec![(":status".to_string(), "233".to_string())]);
    }

    #[test]
    fn huffman_coded_status_decodes() {
        // :status 233 as literal with static name reference, value Huffman-coded
        // with the HPACK table.
        // HPACK Huffman for "233" (verified against the RFC 7541 decoder
        // table; the httlib-huffman encoder is not reliable for this input).
        let encoded = [0x13, 0x2c, 0xff];
        let mut section = vec![0x00, 0x00];
        encode_int(24, 4, 0x40 | 0x10, &mut section);
        encode_int(encoded.len() as u64, 7, 0x80, &mut section);
        section.extend_from_slice(&encoded);
        let headers = decode_headers(&section).expect("decode");
        assert_eq!(headers, vec![(":status".to_string(), "233".to_string())]);
    }

    #[test]
    fn truncated_field_section_is_error() {
        // Literal with static name reference 1, but the value string is missing.
        let err = decode_headers(&[0x00, 0x00, 0x51]).expect_err("truncated");
        assert!(matches!(err, H3Error::Truncated), "{err:?}");
    }

    #[test]
    fn static_table_matches_rfc9204_appendix_a() {
        assert_eq!(static_entry(0), Some((":authority", "")));
        assert_eq!(static_entry(4), Some(("content-length", "0")));
        assert_eq!(static_entry(6), Some(("date", "")));
        assert_eq!(static_entry(23), Some((":scheme", "https")));
        assert_eq!(static_entry(92), Some(("server", "")));
        assert_eq!(static_entry(98), Some(("x-frame-options", "sameorigin")));
        assert_eq!(static_entry(99), None);
    }

    /// Field section shaped like a hysteria auth response: `:status 233`,
    /// `hysteria-udp: true`, `hysteria-cc-rx: auto`, a Huffman `date`,
    /// `content-length: 0` as an indexed static reference and
    /// `server: hysteria` (static name reference 92). Bytes are hand-assembled
    /// per RFC 9204, not produced by this module's encoder.
    #[test]
    fn real_server_auth_response_fixture_decodes() {
        let section = hex_bytes(concat!(
            "0000",
            "5f0983132cff",
            "270568797374657269612d756470834d9697",
            "270768797374657269612d63632d7278831da93f",
            "5696c361be940854be52282009c5000b8005c0014c5a37ff",
            "c4",
            "5f4d869fd2125b0c3f",
        ));
        let headers = decode_headers(&section).expect("decode fixture");
        let get = |name: &str| {
            headers
                .iter()
                .find(|(entry, _)| entry == name)
                .map(|(_, value)| value.as_str())
        };
        assert_eq!(get(":status"), Some("233"));
        assert_eq!(get("hysteria-udp"), Some("true"));
        assert_eq!(get("hysteria-cc-rx"), Some("auto"));
        assert_eq!(get("content-length"), Some("0"));
        assert_eq!(get("server"), Some("hysteria"));
        assert!(get("date").is_some_and(|date| date.ends_with("GMT")));
    }

    fn hex_bytes(input: &str) -> Vec<u8> {
        input
            .as_bytes()
            .chunks(2)
            .map(|pair| {
                let text = std::str::from_utf8(pair).expect("hex is ASCII");
                u8::from_str_radix(text, 16).expect("hex digit")
            })
            .collect()
    }

    #[tokio::test]
    async fn headers_frame_is_read_from_stream() {
        let frame = encode_headers(&[(":status", "200")]).expect("encode");
        let mut input = Vec::new();
        // A DATA frame before HEADERS is skipped.
        write_varint(FRAME_DATA, &mut input).expect("type");
        write_varint(2, &mut input).expect("len");
        input.extend_from_slice(b"hi");
        input.extend_from_slice(&frame);
        let headers = read_headers(&mut input.as_slice()).await.expect("read");
        assert_eq!(headers, vec![(":status".to_string(), "200".to_string())]);
    }

    /// Splits a HEADERS frame into its field section.
    fn headers_section(frame: &[u8]) -> &[u8] {
        let mut pos = 0;
        assert_eq!(
            decode_varint(frame, &mut pos).expect("frame type"),
            FRAME_HEADERS
        );
        let len = decode_varint(frame, &mut pos).expect("frame length");
        assert_eq!(frame.len(), pos + len as usize);
        &frame[pos..]
    }

    #[test]
    fn headers_encode_decode_roundtrip() {
        let headers = [
            (":method", "POST"),
            (":path", "/auth"),
            (":authority", "hysteria"),
            ("hysteria-auth", "correct horse battery staple"),
            ("hysteria-cc-rx", "1000000"),
            ("hysteria-padding", "0123456789"),
            ("x-custom-header", "value"),
        ];
        let frame = encode_headers(&headers).expect("encode");
        let decoded = decode_headers(headers_section(&frame)).expect("decode");
        let expected: Vec<(String, String)> = headers
            .iter()
            .map(|(name, value)| ((*name).to_string(), (*value).to_string()))
            .collect();
        assert_eq!(decoded, expected);
    }

    #[test]
    fn dynamic_table_references_are_unsupported() {
        // Non-zero Required Insert Count.
        assert!(matches!(
            decode_headers(&[0x01, 0x00]),
            Err(H3Error::Unsupported(_))
        ));
        // Indexed field line pointing at the dynamic table (T = 0).
        assert!(matches!(
            decode_headers(&[0x00, 0x00, 0x80]),
            Err(H3Error::Unsupported(_))
        ));
        // Literal name reference into the dynamic table (T = 0).
        assert!(matches!(
            decode_headers(&[0x00, 0x00, 0x40]),
            Err(H3Error::Unsupported(_))
        ));
        // Post-base index / post-base name reference.
        assert!(matches!(
            decode_headers(&[0x00, 0x00, 0x10]),
            Err(H3Error::Unsupported(_))
        ));
    }

    #[test]
    fn unknown_static_index_is_rejected() {
        // Indexed field line, static table, index 99 (past the table end):
        // 6-bit prefix 63 plus continuation 36.
        assert!(matches!(
            decode_headers(&[0x00, 0x00, 0xff, 0x24]),
            Err(H3Error::UnknownStaticIndex(99))
        ));
    }

    #[tokio::test]
    async fn oversized_frame_is_rejected_before_reading_payload() {
        let mut input = Vec::new();
        write_varint(FRAME_HEADERS, &mut input).expect("type");
        write_varint(MAX_FRAME_SIZE + 1, &mut input).expect("len");
        assert!(matches!(
            read_headers(&mut input.as_slice()).await,
            Err(H3Error::FrameTooLarge(len)) if len == MAX_FRAME_SIZE + 1
        ));
    }

    #[test]
    fn indexed_reference_amplification_hits_field_budget() {
        // Amplification: one indexed static reference is 1-2 bytes on the
        // wire and a full field after decoding. Repeating a long static
        // entry blows the 64 KiB frame cap by orders of magnitude before
        // the field budget stops it.
        let mut section = vec![0x00, 0x00];
        for _ in 0..4096 {
            // Indexed field line, static table. Index 85 is the longest
            // static value (content-security-policy, 78 decoded bytes).
            encode_int(85, 6, 0x80 | 0x40, &mut section);
        }
        assert!(
            section.len() < MAX_FRAME_SIZE as usize,
            "fixture must fit under the frame cap, got {}",
            section.len()
        );
        let err = decode_headers(&section).expect_err("amplified block must be rejected");
        assert!(
            matches!(
                err,
                H3Error::HeadersTooLarge { fields, .. } if fields == MAX_HEADER_FIELDS + 1
            ),
            "{err:?}"
        );
    }

    #[test]
    fn long_literal_values_hit_byte_budget() {
        // Few fields, but each value is 1 KiB: the byte budget must stop the
        // block well before the field budget would.
        let mut section = vec![0x00, 0x00];
        for _ in 0..64 {
            // Literal field line with static name reference 0 (:authority).
            encode_int(0, 4, 0x40 | 0x10, &mut section);
            encode_string(&"a".repeat(1024), &mut section);
        }
        let err = decode_headers(&section).expect_err("oversized block must be rejected");
        assert!(
            matches!(
                err,
                H3Error::HeadersTooLarge { fields, bytes }
                    if fields <= MAX_HEADER_FIELDS && bytes > MAX_HEADER_BYTES
            ),
            "{err:?}"
        );
    }

    #[test]
    fn headers_within_budget_decode() {
        // Boundary just under both limits still decodes.
        let mut section = vec![0x00, 0x00];
        for _ in 0..MAX_HEADER_FIELDS {
            encode_int(25, 6, 0x80 | 0x40, &mut section); // :status 200
        }
        let headers = decode_headers(&section).expect("decode at the field limit");
        assert_eq!(headers.len(), MAX_HEADER_FIELDS);
    }

    #[tokio::test]
    async fn too_many_frames_before_headers_is_an_error() {
        let mut input = Vec::new();
        for _ in 0..MAX_FRAMES {
            write_varint(FRAME_DATA, &mut input).expect("type");
            write_varint(0, &mut input).expect("len");
        }
        assert!(matches!(
            read_headers(&mut input.as_slice()).await,
            Err(H3Error::TooManyFrames)
        ));
    }
}
