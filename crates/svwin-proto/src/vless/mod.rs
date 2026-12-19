//! VLESS header codec (design §3.1).
//!
//! VLESS has no encryption of its own: it relies on TLS/REALITY and carries a
//! single request header, after which the connection is a transparent byte
//! stream. The response header carries the server version and optional addons.
//!
//! Wire format:
//!
//! ```text
//! request:  version:u8 | uuid:[u8;16] | addons_len:u8 | addons | cmd:u8 |
//!           port:u16 BE | addr_type:u8 | addr
//! response: version:u8 | addons_len:u8 | addons
//!
//! cmd:       1 = TCP, 2 = UDP, 3 = Mux
//! addr_type: 1 = IPv4 (4 B), 2 = domain (u8 len + UTF-8), 3 = IPv6 (16 B)
//! ```

// UDP payload framing for `VlessCommand::Udp` (`length:u16 BE | payload` in
// both directions) lives in the outbound's `VlessUdpSession` in `svwin-core`,
// not in this header codec.

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

use bytes::{Buf, BufMut, Bytes, BytesMut};
use uuid::Uuid;

/// Protocol version written by Xray in request and response headers.
pub const VLESS_VERSION: u8 = 0;

const ADDR_TYPE_IPV4: u8 = 1;
const ADDR_TYPE_DOMAIN: u8 = 2;
const ADDR_TYPE_IPV6: u8 = 3;

/// Placeholder for a credential in `Debug` output.
struct Redacted;

impl fmt::Debug for Redacted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

/// Errors produced by VLESS header encoding and decoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum VlessError {
    /// The buffer ends before the header is complete.
    #[error("unexpected end of VLESS header")]
    Short,
    /// The version byte is not [`VLESS_VERSION`].
    #[error("unsupported VLESS version {0} (expected {VLESS_VERSION})")]
    UnsupportedVersion(u8),
    /// The address type byte is not IPv4, domain or IPv6.
    #[error("unsupported VLESS address type {0}")]
    UnsupportedAddressType(u8),
    /// The command byte is not TCP, UDP or Mux.
    #[error("unsupported VLESS command {0}")]
    UnsupportedCommand(u8),
    /// The domain is empty, longer than 255 bytes, or not valid UTF-8.
    #[error("invalid VLESS domain address")]
    BadDomain,
    /// Addons do not fit into the `u8` length prefix.
    #[error("VLESS addons exceed 255 bytes")]
    AddonsTooLong,
}

/// VLESS request command (`cmd` byte).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum VlessCommand {
    /// Proxied TCP stream.
    Tcp = 1,
    /// Proxied UDP.
    Udp = 2,
    /// Mux.Cool multiplexing.
    Mux = 3,
}

impl VlessCommand {
    /// Decodes the `cmd` byte.
    pub fn from_u8(value: u8) -> Result<Self, VlessError> {
        match value {
            1 => Ok(Self::Tcp),
            2 => Ok(Self::Udp),
            3 => Ok(Self::Mux),
            other => Err(VlessError::UnsupportedCommand(other)),
        }
    }

    /// Returns the wire byte.
    pub fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Destination address of a VLESS request.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum VlessAddress {
    /// IPv4 address (`addr_type = 1`).
    Ipv4(Ipv4Addr),
    /// IPv6 address (`addr_type = 3`).
    Ipv6(Ipv6Addr),
    /// Domain name (`addr_type = 2`), at most 255 UTF-8 bytes.
    Domain(Box<str>),
}

impl VlessAddress {
    fn validate(&self) -> Result<(), VlessError> {
        match self {
            Self::Domain(domain) => {
                if domain.is_empty() || domain.len() > usize::from(u8::MAX) {
                    return Err(VlessError::BadDomain);
                }
                Ok(())
            }
            Self::Ipv4(_) | Self::Ipv6(_) => Ok(()),
        }
    }

    fn encoded_len(&self) -> usize {
        match self {
            Self::Ipv4(_) => 1 + 4,
            Self::Ipv6(_) => 1 + 16,
            Self::Domain(domain) => 1 + 1 + domain.len(),
        }
    }

    fn encode(&self, out: &mut BytesMut) -> Result<(), VlessError> {
        self.validate()?;
        match self {
            Self::Ipv4(address) => {
                out.put_u8(ADDR_TYPE_IPV4);
                out.put_slice(&address.octets());
            }
            Self::Ipv6(address) => {
                out.put_u8(ADDR_TYPE_IPV6);
                out.put_slice(&address.octets());
            }
            Self::Domain(domain) => {
                let len = u8::try_from(domain.len()).map_err(|_| VlessError::BadDomain)?;
                out.put_u8(ADDR_TYPE_DOMAIN);
                out.put_u8(len);
                out.put_slice(domain.as_bytes());
            }
        }
        Ok(())
    }

    fn decode(input: &mut Bytes) -> Result<Self, VlessError> {
        match read_u8(input)? {
            ADDR_TYPE_IPV4 => {
                if input.len() < 4 {
                    return Err(VlessError::Short);
                }
                let mut octets = [0u8; 4];
                octets.copy_from_slice(&input[..4]);
                input.advance(4);
                Ok(Self::Ipv4(Ipv4Addr::from(octets)))
            }
            ADDR_TYPE_IPV6 => {
                if input.len() < 16 {
                    return Err(VlessError::Short);
                }
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&input[..16]);
                input.advance(16);
                Ok(Self::Ipv6(Ipv6Addr::from(octets)))
            }
            ADDR_TYPE_DOMAIN => {
                let len = usize::from(read_u8(input)?);
                if len == 0 {
                    return Err(VlessError::BadDomain);
                }
                if input.len() < len {
                    return Err(VlessError::Short);
                }
                let domain =
                    std::str::from_utf8(&input[..len]).map_err(|_| VlessError::BadDomain)?;
                let domain: Box<str> = domain.into();
                input.advance(len);
                Ok(Self::Domain(domain))
            }
            other => Err(VlessError::UnsupportedAddressType(other)),
        }
    }
}

/// VLESS request header.
#[derive(Clone, PartialEq, Eq)]
pub struct VlessRequestHeader {
    /// Protocol version, `0` for VLESS.
    pub version: u8,
    /// User id.
    pub uuid: Uuid,
    /// Opaque addons payload (protobuf; carries `flow`).
    pub addons: Vec<u8>,
    /// What the proxy should do with the payload.
    pub command: VlessCommand,
    /// Destination port.
    pub port: u16,
    /// Destination address.
    pub address: VlessAddress,
}

impl fmt::Debug for VlessRequestHeader {
    /// The user id is a subscription credential and never appears in `Debug`
    /// (docs/design/security.md SEC-PRIV-10).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VlessRequestHeader")
            .field("version", &self.version)
            .field("uuid", &Redacted)
            .field("addons", &self.addons)
            .field("command", &self.command)
            .field("port", &self.port)
            .field("address", &self.address)
            .finish()
    }
}

impl VlessRequestHeader {
    /// Encodes the header into `out`.
    ///
    /// Fails if addons exceed the `u8` length prefix, or if the destination
    /// domain is empty or longer than 255 bytes; in that case nothing is
    /// written.
    pub fn encode(&self, out: &mut BytesMut) -> Result<(), VlessError> {
        let addons_len = u8::try_from(self.addons.len()).map_err(|_| VlessError::AddonsTooLong)?;
        self.address.validate()?;
        out.reserve(1 + 16 + 1 + self.addons.len() + 1 + 2 + self.address.encoded_len());
        out.put_u8(self.version);
        out.put_slice(self.uuid.as_bytes());
        out.put_u8(addons_len);
        out.put_slice(&self.addons);
        out.put_u8(self.command.as_u8());
        out.put_u16(self.port);
        self.address.encode(out)
    }

    /// Decodes one header from `input`.
    ///
    /// On success the header is consumed from `input`; on error `input` is
    /// left untouched.
    pub fn decode(input: &mut Bytes) -> Result<Self, VlessError> {
        let mut cursor = input.clone();
        let header = Self::read(&mut cursor)?;
        let consumed = input.len() - cursor.len();
        input.advance(consumed);
        Ok(header)
    }

    fn read(input: &mut Bytes) -> Result<Self, VlessError> {
        let version = read_u8(input)?;
        if version != VLESS_VERSION {
            return Err(VlessError::UnsupportedVersion(version));
        }
        let uuid = read_uuid(input)?;
        let addons_len = usize::from(read_u8(input)?);
        let addons = read_bytes(input, addons_len)?.to_vec();
        let command = VlessCommand::from_u8(read_u8(input)?)?;
        let port = read_u16(input)?;
        let address = VlessAddress::decode(input)?;
        Ok(Self {
            version,
            uuid,
            addons,
            command,
            port,
            address,
        })
    }
}

/// VLESS request header for the Mux.Cool command.
///
/// Xray omits the destination address and port when `cmd = Mux`
/// (`proxy/vless/encoding/encoding.go`): every stream is addressed inside the
/// mux frames.
#[derive(Clone, PartialEq, Eq)]
pub struct VlessMuxRequestHeader {
    /// Protocol version, `0` for VLESS.
    pub version: u8,
    /// User id.
    pub uuid: Uuid,
    /// Opaque addons payload (protobuf; carries `flow`).
    pub addons: Vec<u8>,
}

impl fmt::Debug for VlessMuxRequestHeader {
    /// The user id is a subscription credential and never appears in `Debug`
    /// (docs/design/security.md SEC-PRIV-10).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VlessMuxRequestHeader")
            .field("version", &self.version)
            .field("uuid", &Redacted)
            .field("addons", &self.addons)
            .finish()
    }
}

impl VlessMuxRequestHeader {
    /// Encodes the header into `out`.
    ///
    /// Fails if addons exceed the `u8` length prefix; nothing is written then.
    pub fn encode(&self, out: &mut BytesMut) -> Result<(), VlessError> {
        let addons_len = u8::try_from(self.addons.len()).map_err(|_| VlessError::AddonsTooLong)?;
        out.reserve(1 + 16 + 1 + self.addons.len() + 1);
        out.put_u8(self.version);
        out.put_slice(self.uuid.as_bytes());
        out.put_u8(addons_len);
        out.put_slice(&self.addons);
        out.put_u8(VlessCommand::Mux.as_u8());
        Ok(())
    }
}

/// VLESS response header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VlessResponseHeader {
    /// Protocol version, `0` for VLESS.
    pub version: u8,
    /// Opaque addons payload.
    pub addons: Vec<u8>,
}

impl VlessResponseHeader {
    /// Encodes the header into `out`.
    ///
    /// Fails if addons exceed the `u8` length prefix; nothing is written then.
    pub fn encode(&self, out: &mut BytesMut) -> Result<(), VlessError> {
        let addons_len = u8::try_from(self.addons.len()).map_err(|_| VlessError::AddonsTooLong)?;
        out.reserve(1 + 1 + self.addons.len());
        out.put_u8(self.version);
        out.put_u8(addons_len);
        out.put_slice(&self.addons);
        Ok(())
    }

    /// Decodes one header from `input`.
    ///
    /// On success the header is consumed from `input`; on error `input` is
    /// left untouched.
    pub fn decode(input: &mut Bytes) -> Result<Self, VlessError> {
        let mut cursor = input.clone();
        let header = Self::read(&mut cursor)?;
        let consumed = input.len() - cursor.len();
        input.advance(consumed);
        Ok(header)
    }

    fn read(input: &mut Bytes) -> Result<Self, VlessError> {
        let version = read_u8(input)?;
        if version != VLESS_VERSION {
            return Err(VlessError::UnsupportedVersion(version));
        }
        let addons_len = usize::from(read_u8(input)?);
        let addons = read_bytes(input, addons_len)?.to_vec();
        Ok(Self { version, addons })
    }
}

fn read_bytes(input: &mut Bytes, len: usize) -> Result<Bytes, VlessError> {
    if input.len() < len {
        return Err(VlessError::Short);
    }
    Ok(input.split_to(len))
}

fn read_u8(input: &mut Bytes) -> Result<u8, VlessError> {
    let byte = input.first().copied().ok_or(VlessError::Short)?;
    input.advance(1);
    Ok(byte)
}

fn read_u16(input: &mut Bytes) -> Result<u16, VlessError> {
    if input.len() < 2 {
        return Err(VlessError::Short);
    }
    let value = u16::from_be_bytes([input[0], input[1]]);
    input.advance(2);
    Ok(value)
}

fn read_uuid(input: &mut Bytes) -> Result<Uuid, VlessError> {
    if input.len() < 16 {
        return Err(VlessError::Short);
    }
    let mut octets = [0u8; 16];
    octets.copy_from_slice(&input[..16]);
    input.advance(16);
    Ok(Uuid::from_bytes(octets))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn uuid() -> Uuid {
        Uuid::from_bytes([
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ])
    }

    fn request(address: VlessAddress, command: VlessCommand) -> VlessRequestHeader {
        VlessRequestHeader {
            version: VLESS_VERSION,
            uuid: uuid(),
            addons: Vec::new(),
            command,
            port: 443,
            address,
        }
    }

    fn encode(header: &VlessRequestHeader) -> BytesMut {
        let mut out = BytesMut::new();
        header.encode(&mut out).expect("header encodes");
        out
    }

    fn round_trip(header: &VlessRequestHeader) {
        let mut bytes = encode(header).freeze();
        let decoded = VlessRequestHeader::decode(&mut bytes).expect("header decodes");
        assert_eq!(&decoded, header);
        assert!(bytes.is_empty(), "decoder must consume exactly the header");
    }

    fn raw_mut(addons: &[u8], command: u8, port: u16, address: &[u8]) -> BytesMut {
        let mut out = BytesMut::new();
        out.put_u8(VLESS_VERSION);
        out.put_slice(uuid().as_bytes());
        out.put_u8(u8::try_from(addons.len()).expect("test addons fit"));
        out.put_slice(addons);
        out.put_u8(command);
        out.put_u16(port);
        out.put_slice(address);
        out
    }

    fn raw(addons: &[u8], command: u8, port: u16, address: &[u8]) -> Bytes {
        raw_mut(addons, command, port, address).freeze()
    }

    #[test]
    fn debug_never_prints_the_user_id() {
        let header = request(
            VlessAddress::Domain("example.com".into()),
            VlessCommand::Tcp,
        );
        let debug = format!("{header:?}");
        assert!(!debug.contains("00112233"), "{debug}");
        assert!(debug.contains("[redacted]"), "{debug}");

        let mux = VlessMuxRequestHeader {
            version: VLESS_VERSION,
            uuid: uuid(),
            addons: Vec::new(),
        };
        let debug = format!("{mux:?}");
        assert!(!debug.contains("00112233"), "{debug}");
        assert!(debug.contains("[redacted]"), "{debug}");
    }

    #[test]
    fn golden_tcp_domain_header() {
        let header = request(
            VlessAddress::Domain("example.com".into()),
            VlessCommand::Tcp,
        );
        let encoded = encode(&header);
        let expected: &[u8] = &[
            0x00, // version
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff, // uuid
            0x00, // addons length
            0x01, // TCP
            0x01, 0xbb, // port 443
            0x02, 0x0b, // domain, 11 bytes
            b'e', b'x', b'a', b'm', b'p', b'l', b'e', b'.', b'c', b'o', b'm',
        ];
        assert_eq!(&encoded[..], expected);
    }

    #[test]
    fn golden_tcp_ipv4_header() {
        let header = request(
            VlessAddress::Ipv4(Ipv4Addr::new(192, 0, 2, 1)),
            VlessCommand::Tcp,
        );
        let encoded = encode(&header);
        let expected: &[u8] = &[
            0x00, // version
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff, // uuid
            0x00, // addons length
            0x01, // TCP
            0x01, 0xbb, // port 443
            0x01, // IPv4
            192, 0, 2, 1,
        ];
        assert_eq!(&encoded[..], expected);
    }

    #[test]
    fn golden_tcp_ipv6_header() {
        let address = "2001:db8::1".parse().expect("valid IPv6");
        let header = request(VlessAddress::Ipv6(address), VlessCommand::Tcp);
        let encoded = encode(&header);
        let expected: &[u8] = &[
            0x00, // version
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff, // uuid
            0x00, // addons length
            0x01, // TCP
            0x01, 0xbb, // port 443
            0x03, // IPv6
            0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x01,
        ];
        assert_eq!(&encoded[..], expected);
    }

    #[test]
    fn golden_mux_header_carries_no_destination() {
        let header = VlessMuxRequestHeader {
            version: VLESS_VERSION,
            uuid: uuid(),
            addons: Vec::new(),
        };
        let mut out = BytesMut::new();
        header.encode(&mut out).expect("mux header encodes");
        let expected: &[u8] = &[
            0x00, // version
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff, // uuid
            0x00, // addons length
            0x03, // Mux: no port, no address
        ];
        assert_eq!(&out[..], expected);
    }

    #[test]
    fn golden_response_header() {
        let header = VlessResponseHeader {
            version: VLESS_VERSION,
            addons: vec![0xaa, 0xbb],
        };
        let mut out = BytesMut::new();
        header.encode(&mut out).expect("response encodes");
        assert_eq!(&out[..], &[0x00, 0x02, 0xaa, 0xbb]);
    }

    #[test]
    fn round_trip_tcp_domain() {
        round_trip(&request(
            VlessAddress::Domain("example.com".into()),
            VlessCommand::Tcp,
        ));
    }

    #[test]
    fn round_trip_ipv4() {
        round_trip(&request(
            VlessAddress::Ipv4(Ipv4Addr::new(192, 0, 2, 1)),
            VlessCommand::Tcp,
        ));
    }

    #[test]
    fn round_trip_ipv6() {
        let address = "2001:db8::1".parse().expect("valid IPv6");
        round_trip(&request(VlessAddress::Ipv6(address), VlessCommand::Tcp));
    }

    #[test]
    fn round_trip_udp_command() {
        round_trip(&request(
            VlessAddress::Domain("dns.example".into()),
            VlessCommand::Udp,
        ));
    }

    #[test]
    fn round_trip_mux_command() {
        round_trip(&request(
            VlessAddress::Ipv4(Ipv4Addr::LOCALHOST),
            VlessCommand::Mux,
        ));
    }

    #[test]
    fn decode_short_buffers() {
        let full = encode(&request(
            VlessAddress::Domain("example.com".into()),
            VlessCommand::Tcp,
        ));
        for len in 0..full.len() {
            let mut truncated = Bytes::copy_from_slice(&full[..len]);
            assert_eq!(
                VlessRequestHeader::decode(&mut truncated),
                Err(VlessError::Short),
                "truncated at {len} bytes"
            );
        }
    }

    #[test]
    fn decode_short_ipv4_buffer() {
        let full = encode(&request(
            VlessAddress::Ipv4(Ipv4Addr::new(192, 0, 2, 1)),
            VlessCommand::Tcp,
        ));
        for len in 0..full.len() {
            let mut truncated = Bytes::copy_from_slice(&full[..len]);
            assert_eq!(
                VlessRequestHeader::decode(&mut truncated),
                Err(VlessError::Short),
                "truncated at {len} bytes"
            );
        }
    }

    #[test]
    fn decode_short_ipv6_buffer() {
        let address = "2001:db8::1".parse().expect("valid IPv6");
        let full = encode(&request(VlessAddress::Ipv6(address), VlessCommand::Tcp));
        for len in 0..full.len() {
            let mut truncated = Bytes::copy_from_slice(&full[..len]);
            assert_eq!(
                VlessRequestHeader::decode(&mut truncated),
                Err(VlessError::Short),
                "truncated at {len} bytes"
            );
        }
    }

    #[test]
    fn decode_unknown_address_type() {
        let mut bytes = raw(&[], 1, 443, &[0x04, 0, 0, 0, 0]);
        assert_eq!(
            VlessRequestHeader::decode(&mut bytes),
            Err(VlessError::UnsupportedAddressType(4))
        );
    }

    #[test]
    fn decode_empty_domain_is_rejected() {
        let mut bytes = raw(&[], 1, 443, &[0x02, 0x00]);
        assert_eq!(
            VlessRequestHeader::decode(&mut bytes),
            Err(VlessError::BadDomain)
        );
    }

    #[test]
    fn encode_empty_domain_is_rejected() {
        let header = request(VlessAddress::Domain("".into()), VlessCommand::Tcp);
        let mut out = BytesMut::new();
        assert_eq!(header.encode(&mut out), Err(VlessError::BadDomain));
        assert!(
            out.is_empty(),
            "failed encode must not write partial header"
        );
    }

    #[test]
    fn decode_non_utf8_domain_is_rejected() {
        let mut bytes = raw(&[], 1, 443, &[0x02, 0x02, 0xff, 0xfe]);
        assert_eq!(
            VlessRequestHeader::decode(&mut bytes),
            Err(VlessError::BadDomain)
        );
    }

    #[test]
    fn round_trip_domain_255() {
        let domain = "a".repeat(255);
        round_trip(&request(
            VlessAddress::Domain(domain.into()),
            VlessCommand::Tcp,
        ));
    }

    #[test]
    fn encode_domain_256_is_rejected() {
        let header = request(
            VlessAddress::Domain("a".repeat(256).into()),
            VlessCommand::Tcp,
        );
        let mut out = BytesMut::new();
        assert_eq!(header.encode(&mut out), Err(VlessError::BadDomain));
        assert!(
            out.is_empty(),
            "failed encode must not write partial header"
        );
    }

    #[test]
    fn round_trip_addons() {
        for len in [0usize, 1, 3, 255] {
            let mut header = request(VlessAddress::Ipv4(Ipv4Addr::LOCALHOST), VlessCommand::Tcp);
            header.addons = vec![0x5a; len];
            round_trip(&header);
        }
    }

    #[test]
    fn encode_addons_256_is_rejected() {
        let mut header = request(VlessAddress::Ipv4(Ipv4Addr::LOCALHOST), VlessCommand::Tcp);
        header.addons = vec![0; 256];
        let mut out = BytesMut::new();
        assert_eq!(header.encode(&mut out), Err(VlessError::AddonsTooLong));
        assert!(
            out.is_empty(),
            "failed encode must not write partial header"
        );
    }

    #[test]
    fn decode_unknown_command() {
        let mut bytes = raw(&[], 0x04, 443, &[0x01, 127, 0, 0, 1]);
        assert_eq!(
            VlessRequestHeader::decode(&mut bytes),
            Err(VlessError::UnsupportedCommand(4))
        );
    }

    #[test]
    fn decode_version_must_be_zero() {
        let mut raw = raw_mut(&[], 1, 443, &[0x01, 127, 0, 0, 1]);
        raw[0] = 1;
        let mut bytes = raw.freeze();
        assert_eq!(
            VlessRequestHeader::decode(&mut bytes),
            Err(VlessError::UnsupportedVersion(1))
        );
    }

    #[test]
    fn failed_decode_does_not_consume_input() {
        let original = raw(&[], 1, 443, &[0x09]);
        let mut bytes = original.clone();
        assert!(VlessRequestHeader::decode(&mut bytes).is_err());
        assert_eq!(bytes, original);
    }

    #[test]
    fn decode_leaves_payload_after_header() {
        let header = request(
            VlessAddress::Domain("example.com".into()),
            VlessCommand::Tcp,
        );
        let mut wire = encode(&header);
        wire.put_slice(b"payload");
        let mut bytes = wire.freeze();
        assert_eq!(
            VlessRequestHeader::decode(&mut bytes).expect("header decodes"),
            header
        );
        assert_eq!(&bytes[..], b"payload");
    }

    #[test]
    fn response_round_trip() {
        for addons in [Vec::new(), vec![0x01, 0x02], vec![0xaa; 255]] {
            let header = VlessResponseHeader {
                version: VLESS_VERSION,
                addons,
            };
            let mut out = BytesMut::new();
            header.encode(&mut out).expect("response encodes");
            let mut bytes = out.freeze();
            assert_eq!(
                VlessResponseHeader::decode(&mut bytes).expect("response decodes"),
                header
            );
            assert!(bytes.is_empty());
        }
    }

    #[test]
    fn response_rejects_other_version() {
        let header = VlessResponseHeader {
            version: 1,
            addons: Vec::new(),
        };
        let mut out = BytesMut::new();
        header.encode(&mut out).expect("response encodes");
        let mut bytes = out.freeze();
        assert_eq!(
            VlessResponseHeader::decode(&mut bytes),
            Err(VlessError::UnsupportedVersion(1))
        );
    }

    #[test]
    fn response_short_buffer() {
        let mut bytes = Bytes::from_static(&[0x00]);
        assert_eq!(
            VlessResponseHeader::decode(&mut bytes),
            Err(VlessError::Short)
        );
    }

    #[test]
    fn response_addons_256_is_rejected() {
        let header = VlessResponseHeader {
            version: VLESS_VERSION,
            addons: vec![0; 256],
        };
        let mut out = BytesMut::new();
        assert_eq!(header.encode(&mut out), Err(VlessError::AddonsTooLong));
        assert!(out.is_empty());
    }

    /// Deterministic byte fuzz of both decoders: arbitrary input either
    /// decodes (and the decoded header re-encodes to exactly the consumed
    /// prefix) or fails without consuming anything. Never panics.
    #[test]
    fn arbitrary_bytes_never_panic_and_round_trip() {
        let mut state = 0x5EED_1234_ABCD_0001u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for _ in 0..10_000 {
            let len = (next() % 80) as usize;
            let mut bytes = BytesMut::with_capacity(len);
            for _ in 0..len {
                bytes.put_u8(next() as u8);
            }
            let original = bytes.freeze();

            let mut input = original.clone();
            match VlessRequestHeader::decode(&mut input) {
                Ok(header) => {
                    let consumed = original.len() - input.len();
                    let mut reencoded = BytesMut::new();
                    header
                        .encode(&mut reencoded)
                        .expect("decoded header re-encodes");
                    assert_eq!(&reencoded[..], &original[..consumed]);
                }
                Err(_) => assert_eq!(input, original, "failed decode must not consume"),
            }

            let mut input = original.clone();
            match VlessResponseHeader::decode(&mut input) {
                Ok(header) => {
                    let consumed = original.len() - input.len();
                    let mut reencoded = BytesMut::new();
                    header
                        .encode(&mut reencoded)
                        .expect("decoded header re-encodes");
                    assert_eq!(&reencoded[..], &original[..consumed]);
                }
                Err(_) => assert_eq!(input, original, "failed decode must not consume"),
            }
        }
    }
}
