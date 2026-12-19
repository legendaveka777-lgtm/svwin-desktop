//! Fast VLESS request/response header codec for the outbound hot path (T176).
//!
//! This is the structural tournament winner (see
//! `docs/bench/vless-encoding-tournament.md`): one heap allocation per
//! header, written in place into `BytesMut` spare capacity through a raw
//! cursor, with the `(version | uuid | addons_len | addons)` prefix cached
//! per outbound (it depends only on `uuid` + `flow`, never on the target).
//! The wire format is unchanged and byte-identical to
//! `svwin_proto::vless` (asserted by the cross-decode tests below).
//!
//! Response parsing is zero-copy: [`decode_response`] borrows the addons
//! slice out of the caller's buffer and reports how many bytes it consumed.

use bytes::{BufMut, Bytes, BytesMut};
use svwin_proto::config::Flow;
use svwin_proto::vless::{VLESS_VERSION, VlessAddress, VlessCommand, VlessError};
use uuid::Uuid;

use super::Target;

/// Protobuf `addons` for the Vision flow: `Addons { string flow = 1; }`
/// (field 1, wire type 2, length 16). [`flow_addons`] used to build this in a
/// fresh `Vec` on every connection; it is a compile-time constant.
pub const VISION_ADDONS: &[u8] = b"\x0a\x10xtls-rprx-vision";

/// Addons payload for `flow` without allocating.
#[inline]
pub fn flow_addons(flow: Option<Flow>) -> &'static [u8] {
    match flow {
        Some(Flow::XtlsRprxVision) => VISION_ADDONS,
        None => &[],
    }
}

/// Largest possible request header this codec emits: prefix with Vision
/// addons (36) + cmd (1) + port (2) + domain type/len (2) + 255.
const MAX_HEADER: usize = 36 + 1 + 2 + 2 + 255;

/// Precomputed `version | uuid | addons_len | addons` prefix.
///
/// Built once per outbound (uuid/flow never change afterwards) and copied
/// into the header buffer with one `copy_nonoverlapping`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequestPrefix {
    buf: [u8; 36],
    len: u8,
}

impl RequestPrefix {
    /// Prefix for `uuid` + `flow` addons (TCP/Mux policy).
    pub fn new(uuid: Uuid, flow: Option<Flow>) -> Self {
        Self::with_addons(uuid, flow_addons(flow))
    }

    /// Prefix with no addons (the UDP policy: Xray rejects Vision+UDP and the
    /// old code always sent empty addons on the UDP path).
    pub fn without_addons(uuid: Uuid) -> Self {
        Self::with_addons(uuid, &[])
    }

    fn with_addons(uuid: Uuid, addons: &[u8]) -> Self {
        debug_assert!(addons.len() <= 18, "only the two known addon sets occur");
        let mut buf = [0u8; 36];
        buf[0] = VLESS_VERSION;
        buf[1..17].copy_from_slice(uuid.as_bytes());
        buf[17] = addons.len() as u8;
        buf[18..18 + addons.len()].copy_from_slice(addons);
        Self {
            buf,
            len: 18 + addons.len() as u8,
        }
    }

    /// Prefix bytes.
    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        &self.buf[..usize::from(self.len)]
    }
}

/// Encoded address length (type byte + payload), validating domains.
///
/// Returns `BadDomain` before anything is allocated or written, matching the
/// proto codec's "failed encode writes nothing" contract.
#[inline]
fn address_encoded_len(address: &VlessAddress) -> Result<usize, VlessError> {
    match address {
        VlessAddress::Ipv4(_) => Ok(1 + 4),
        VlessAddress::Ipv6(_) => Ok(1 + 16),
        VlessAddress::Domain(domain) => {
            if domain.is_empty() || domain.len() > 255 {
                return Err(VlessError::BadDomain);
            }
            Ok(2 + domain.len())
        }
    }
}

/// Encodes a TCP request header for `target`.
///
/// One allocation, no `Vec` addons, no per-byte `BufMut` dispatch.
pub fn encode_request(
    target: &Target,
    uuid: Uuid,
    flow: Option<Flow>,
) -> Result<Bytes, VlessError> {
    encode_request_with_command(target, uuid, flow, VlessCommand::Tcp)
}

/// Encodes a request header with an explicit command.
///
/// UDP always carries empty addons (see [`RequestPrefix::without_addons`]);
/// TCP and Mux carry the flow addons.
pub fn encode_request_with_command(
    target: &Target,
    uuid: Uuid,
    flow: Option<Flow>,
    command: VlessCommand,
) -> Result<Bytes, VlessError> {
    let prefix = if command == VlessCommand::Udp {
        RequestPrefix::without_addons(uuid)
    } else {
        RequestPrefix::new(uuid, flow)
    };
    encode_with_prefix(&prefix, target, command)
}

/// Encodes with a cached prefix: the per-connection winner path.
#[inline]
pub fn encode_with_prefix(
    prefix: &RequestPrefix,
    target: &Target,
    command: VlessCommand,
) -> Result<Bytes, VlessError> {
    encode_parts(prefix, command, target.port, &target.address)
}

/// [`encode_with_prefix`] over primitive parts (no `Target` construction).
#[inline]
pub fn encode_parts(
    prefix: &RequestPrefix,
    command: VlessCommand,
    port: u16,
    address: &VlessAddress,
) -> Result<Bytes, VlessError> {
    let addr_len = address_encoded_len(address)?;
    let total = prefix.as_slice().len() + 1 + 2 + addr_len;
    debug_assert!(total <= MAX_HEADER);
    let mut out = BytesMut::with_capacity(total);
    // SAFETY: `spare` holds at least `total` uninitialised bytes (fresh
    // capacity, len 0). Every byte below `total` is written before
    // `advance_mut` exposes it, and the writes stay inside `spare`.
    unsafe {
        let base = out.spare_capacity_mut().as_mut_ptr().cast::<u8>();
        let pfx = prefix.as_slice();
        std::ptr::copy_nonoverlapping(pfx.as_ptr(), base, pfx.len());
        let mut cur = base.add(pfx.len());
        *cur = command.as_u8();
        cur = cur.add(1);
        let port = port.to_be_bytes();
        std::ptr::copy_nonoverlapping(port.as_ptr(), cur, 2);
        cur = cur.add(2);
        match address {
            VlessAddress::Ipv4(addr) => {
                *cur = 1;
                let octets = addr.octets();
                std::ptr::copy_nonoverlapping(octets.as_ptr(), cur.add(1), 4);
            }
            VlessAddress::Ipv6(addr) => {
                *cur = 3;
                let octets = addr.octets();
                std::ptr::copy_nonoverlapping(octets.as_ptr(), cur.add(1), 16);
            }
            VlessAddress::Domain(domain) => {
                *cur = 2;
                *cur.add(1) = domain.len() as u8;
                std::ptr::copy_nonoverlapping(domain.as_ptr(), cur.add(2), domain.len());
            }
        }
        out.advance_mut(total);
    }
    Ok(out.freeze())
}

/// Largest request header this codec emits, as an inline buffer.
pub const MAX_REQUEST_HEADER: usize = MAX_HEADER;

/// A request header encoded into a fixed inline buffer.
///
/// [`encode_parts`] hands the same bytes out as a heap `Bytes`; the stream
/// adapter keeps this inline form instead, so a connection's request header
/// costs no allocation at all. `pos` advances as the inner writer accepts the
/// bytes, exactly like `Bytes::advance`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequestHeader {
    buf: [u8; MAX_HEADER],
    len: u16,
    pos: u16,
}

impl RequestHeader {
    /// Empty header (nothing to send).
    pub const fn empty() -> Self {
        Self {
            buf: [0; MAX_HEADER],
            len: 0,
            pos: 0,
        }
    }

    /// Copies `bytes` into the inline buffer (tests, arbitrary headers).
    pub fn from_slice(bytes: &[u8]) -> Self {
        assert!(
            bytes.len() <= MAX_HEADER,
            "request header exceeds its inline buffer"
        );
        let mut header = Self::empty();
        header.buf[..bytes.len()].copy_from_slice(bytes);
        header.len = bytes.len() as u16;
        header
    }

    /// Unwritten bytes.
    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        &self.buf[usize::from(self.pos)..usize::from(self.len)]
    }

    /// Whether every byte was accepted by the writer.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.pos == self.len
    }

    /// Unwritten length.
    #[inline]
    pub fn len(&self) -> usize {
        usize::from(self.len - self.pos)
    }

    /// Marks `n` more bytes as accepted.
    #[inline]
    pub fn advance(&mut self, n: usize) {
        self.pos += n as u16;
        debug_assert!(self.pos <= self.len);
    }

    /// Drops the whole header.
    #[inline]
    pub fn clear(&mut self) {
        self.pos = 0;
        self.len = 0;
    }

    /// Writes `prefix`, the command and the destination into the buffer.
    fn encode(
        &mut self,
        prefix: &RequestPrefix,
        command: VlessCommand,
        port: u16,
        address: &VlessAddress,
    ) -> Result<(), VlessError> {
        let addr_len = address_encoded_len(address)?;
        let pfx = prefix.as_slice();
        let total = pfx.len() + 1 + 2 + addr_len;
        debug_assert!(total <= MAX_HEADER);
        // SAFETY: every byte below `total` is written before `len` exposes it,
        // and the writes stay inside `buf`.
        unsafe {
            let base = self.buf.as_mut_ptr();
            std::ptr::copy_nonoverlapping(pfx.as_ptr(), base, pfx.len());
            let mut cur = base.add(pfx.len());
            *cur = command.as_u8();
            cur = cur.add(1);
            let p = port.to_be_bytes();
            std::ptr::copy_nonoverlapping(p.as_ptr(), cur, 2);
            cur = cur.add(2);
            match address {
                VlessAddress::Ipv4(addr) => {
                    *cur = 1;
                    let octets = addr.octets();
                    std::ptr::copy_nonoverlapping(octets.as_ptr(), cur.add(1), 4);
                }
                VlessAddress::Ipv6(addr) => {
                    *cur = 3;
                    let octets = addr.octets();
                    std::ptr::copy_nonoverlapping(octets.as_ptr(), cur.add(1), 16);
                }
                VlessAddress::Domain(domain) => {
                    *cur = 2;
                    *cur.add(1) = domain.len() as u8;
                    std::ptr::copy_nonoverlapping(domain.as_ptr(), cur.add(2), domain.len());
                }
            }
        }
        self.pos = 0;
        self.len = total as u16;
        Ok(())
    }
}

/// [`encode_with_prefix`] into the inline header buffer: the per-connection
/// TCP path, with no heap allocation.
#[inline]
pub fn encode_with_prefix_inline(
    prefix: &RequestPrefix,
    target: &Target,
    command: VlessCommand,
) -> Result<RequestHeader, VlessError> {
    let mut header = RequestHeader::empty();
    header.encode(prefix, command, target.port, &target.address)?;
    Ok(header)
}

/// [`encode_mux_with_prefix`] into the inline header buffer.
pub fn encode_mux_inline(prefix: &RequestPrefix) -> RequestHeader {
    let mut header = RequestHeader::empty();
    let pfx = prefix.as_slice();
    // SAFETY: capacity covers prefix + command; the bytes are written before
    // `len` exposes them.
    unsafe {
        let base = header.buf.as_mut_ptr();
        std::ptr::copy_nonoverlapping(pfx.as_ptr(), base, pfx.len());
        *base.add(pfx.len()) = VlessCommand::Mux.as_u8();
    }
    header.len = (pfx.len() + 1) as u16;
    header
}

/// Encodes a Mux.Cool request header (`cmd = Mux`, no port/address).
pub fn encode_mux_request(uuid: Uuid, flow: Option<Flow>) -> Bytes {
    encode_mux_with_prefix(&RequestPrefix::new(uuid, flow))
}

/// Mux header from a cached prefix.
pub fn encode_mux_with_prefix(prefix: &RequestPrefix) -> Bytes {
    let pfx = prefix.as_slice();
    let mut out = BytesMut::with_capacity(pfx.len() + 1);
    // SAFETY: as in `encode_with_prefix`; capacity covers prefix + cmd.
    unsafe {
        let base = out.spare_capacity_mut().as_mut_ptr().cast::<u8>();
        std::ptr::copy_nonoverlapping(pfx.as_ptr(), base, pfx.len());
        *base.add(pfx.len()) = VlessCommand::Mux.as_u8();
        out.advance_mut(pfx.len() + 1);
    }
    out.freeze()
}

/// A parsed VLESS response header borrowing from the input buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResponseHeader<'a> {
    /// Protocol version (validated to be [`VLESS_VERSION`]).
    pub version: u8,
    /// Addons payload (zero-copy slice of the input).
    pub addons: &'a [u8],
}

impl ResponseHeader<'_> {
    /// Bytes consumed from the input (`2 + addons.len()`).
    #[inline]
    pub fn consumed(&self) -> usize {
        2 + self.addons.len()
    }
}

/// Parses a response header (`version:u8 | addons_len:u8 | addons`) with no
/// allocation and no `Bytes` cursor churn.
///
/// `Err(Short)` means "need more bytes" (including a payload that has not
/// fully arrived); `Err(UnsupportedVersion)` is final. The version is
/// checked as soon as one byte is available, matching the old inline parser
/// in `VlessResponse::poll_read`.
pub fn decode_response(input: &[u8]) -> Result<ResponseHeader<'_>, VlessError> {
    let Some(&version) = input.first() else {
        return Err(VlessError::Short);
    };
    if version != VLESS_VERSION {
        return Err(VlessError::UnsupportedVersion(version));
    }
    let Some(&addons_len) = input.get(1) else {
        return Err(VlessError::Short);
    };
    let end = 2 + usize::from(addons_len);
    if input.len() < end {
        return Err(VlessError::Short);
    }
    Ok(ResponseHeader {
        version,
        addons: &input[2..end],
    })
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use bytes::BytesMut;
    use svwin_proto::vless::{VlessAddress, VlessRequestHeader};

    use super::*;

    fn uuid() -> Uuid {
        Uuid::from_bytes([
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ])
    }

    fn target(address: VlessAddress) -> Target {
        Target { address, port: 443 }
    }

    /// The proto codec must decode our bytes to the same header (wire parity).
    fn assert_proto_parity(bytes: &Bytes, command: VlessCommand, addons: &[u8]) {
        let mut input = bytes.clone();
        let decoded = VlessRequestHeader::decode(&mut input).expect("proto decodes");
        assert_eq!(decoded.command, command);
        assert_eq!(decoded.addons, addons);
        assert_eq!(decoded.uuid, uuid());
        assert!(input.is_empty());
    }

    #[test]
    fn golden_ipv4_tcp_no_flow() {
        for bytes in [
            encode_request(
                &target(VlessAddress::Ipv4(Ipv4Addr::new(192, 0, 2, 1))),
                uuid(),
                None,
            )
            .unwrap(),
            encode_with_prefix(
                &RequestPrefix::new(uuid(), None),
                &target(VlessAddress::Ipv4(Ipv4Addr::new(192, 0, 2, 1))),
                VlessCommand::Tcp,
            )
            .unwrap(),
        ] {
            let expected: &[u8] = &[
                0x00, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc,
                0xdd, 0xee, 0xff, 0x00, 0x01, 0x01, 0xbb, 0x01, 192, 0, 2, 1,
            ];
            assert_eq!(&bytes[..], expected);
            let mut wire = bytes;
            let decoded = VlessRequestHeader::decode(&mut wire).unwrap();
            assert_eq!(
                decoded.address,
                VlessAddress::Ipv4(Ipv4Addr::new(192, 0, 2, 1))
            );
        }
    }

    #[test]
    fn golden_ipv6_tcp_vision() {
        let address = "2001:db8::1".parse::<Ipv6Addr>().unwrap();
        let bytes = encode_request(
            &target(VlessAddress::Ipv6(address)),
            uuid(),
            Some(Flow::XtlsRprxVision),
        )
        .unwrap();
        let mut expected: Vec<u8> = vec![0x00];
        expected.extend_from_slice(uuid().as_bytes());
        expected.push(18);
        expected.extend_from_slice(VISION_ADDONS);
        expected.extend_from_slice(&[0x01, 0x01, 0xbb, 0x03]);
        expected.extend_from_slice(&address.octets());
        assert_eq!(&bytes[..], &expected[..]);
        assert_proto_parity(&bytes, VlessCommand::Tcp, VISION_ADDONS);
    }

    #[test]
    fn golden_domain_udp_empty_addons_even_with_vision_flow() {
        let bytes = encode_request_with_command(
            &target(VlessAddress::Domain("example.com".into())),
            uuid(),
            Some(Flow::XtlsRprxVision),
            VlessCommand::Udp,
        )
        .unwrap();
        let mut expected: Vec<u8> = vec![0x00];
        expected.extend_from_slice(uuid().as_bytes());
        expected.extend_from_slice(&[0x00, 0x02, 0x01, 0xbb, 0x02, 11]);
        expected.extend_from_slice(b"example.com");
        assert_eq!(&bytes[..], &expected[..]);
        assert_proto_parity(&bytes, VlessCommand::Udp, &[]);
    }

    #[test]
    fn domain_255_round_trips_and_256_is_rejected_without_alloc() {
        let domain255 = "a".repeat(255);
        let bytes = encode_request(
            &target(VlessAddress::Domain(domain255.into())),
            uuid(),
            None,
        )
        .unwrap();
        assert_eq!(bytes.len(), 18 + 3 + 2 + 255);
        assert_proto_parity(&bytes, VlessCommand::Tcp, &[]);

        let bad = encode_request(
            &target(VlessAddress::Domain("a".repeat(256).into())),
            uuid(),
            None,
        );
        assert_eq!(bad, Err(VlessError::BadDomain));
        let empty = encode_request(&target(VlessAddress::Domain("".into())), uuid(), None);
        assert_eq!(empty, Err(VlessError::BadDomain));
    }

    #[test]
    fn mux_header_carries_flow_addons_and_no_destination() {
        let bytes = encode_mux_request(uuid(), Some(Flow::XtlsRprxVision));
        let mut expected: Vec<u8> = vec![0x00];
        expected.extend_from_slice(uuid().as_bytes());
        expected.push(18);
        expected.extend_from_slice(VISION_ADDONS);
        expected.push(0x03);
        assert_eq!(&bytes[..], &expected[..]);

        let plain = encode_mux_with_prefix(&RequestPrefix::new(uuid(), None));
        assert_eq!(plain.len(), 19);
        assert_eq!(plain[18], 0x03);
    }

    #[test]
    fn flow_addons_are_static() {
        assert!(flow_addons(None).is_empty());
        assert_eq!(
            flow_addons(Some(Flow::XtlsRprxVision)),
            b"\x0a\x10xtls-rprx-vision"
        );
        assert_eq!(VISION_ADDONS.len(), 18);
    }

    #[test]
    fn decode_response_zero_copy_and_consumed() {
        let wire = [0x00u8, 0x03, 0xaa, 0xbb, 0xcc, b'X', b'Y'];
        let header = decode_response(&wire).unwrap();
        assert_eq!(header.version, VLESS_VERSION);
        assert_eq!(header.addons, &[0xaa, 0xbb, 0xcc]);
        assert_eq!(header.consumed(), 5);
        // Zero-copy: the addons slice points into the input.
        assert_eq!(header.addons.as_ptr(), wire[2..].as_ptr());
        assert_eq!(&wire[header.consumed()..], b"XY");
    }

    #[test]
    fn decode_response_short_and_bad_version() {
        assert_eq!(decode_response(&[]), Err(VlessError::Short));
        assert_eq!(decode_response(&[0x00]), Err(VlessError::Short));
        assert_eq!(decode_response(&[0x00, 0x02, 0xaa]), Err(VlessError::Short));
        assert_eq!(
            decode_response(&[0x01]),
            Err(VlessError::UnsupportedVersion(1))
        );
        assert_eq!(
            decode_response(&[0x01, 0x00]),
            Err(VlessError::UnsupportedVersion(1))
        );
        let empty = decode_response(&[0x00, 0x00]).unwrap();
        assert!(empty.addons.is_empty() && empty.consumed() == 2);
    }

    /// The inline header (no heap allocation) must be byte-identical to the
    /// `Bytes` codec for every shape, and its cursor semantics must match
    /// `Bytes::advance`/`clear`.
    #[test]
    fn inline_header_matches_the_bytes_codec() {
        let cases: Vec<(VlessAddress, Option<Flow>, VlessCommand)> = vec![
            (
                VlessAddress::Ipv4(Ipv4Addr::LOCALHOST),
                None,
                VlessCommand::Tcp,
            ),
            (
                VlessAddress::Ipv6("::1".parse().unwrap()),
                Some(Flow::XtlsRprxVision),
                VlessCommand::Tcp,
            ),
            (VlessAddress::Domain("a.b".into()), None, VlessCommand::Udp),
            (
                VlessAddress::Domain("example.com".into()),
                Some(Flow::XtlsRprxVision),
                VlessCommand::Udp,
            ),
            (
                VlessAddress::Domain("a".repeat(255).into()),
                None,
                VlessCommand::Tcp,
            ),
        ];
        for (address, flow, command) in cases {
            let prefix = if command == VlessCommand::Udp {
                RequestPrefix::without_addons(uuid())
            } else {
                RequestPrefix::new(uuid(), flow)
            };
            let target = target(address);
            let bytes = encode_with_prefix(&prefix, &target, command).unwrap();
            let mut inline = encode_with_prefix_inline(&prefix, &target, command).unwrap();
            assert_eq!(inline.as_slice(), &bytes[..]);
            let total = inline.len();
            inline.advance(5);
            assert_eq!(inline.as_slice(), &bytes[5..]);
            assert_eq!(inline.len(), total - 5);
            inline.advance(total - 5);
            assert!(inline.is_empty());
            inline.clear();
            assert_eq!(inline.len(), 0);
        }

        let prefix = RequestPrefix::new(uuid(), Some(Flow::XtlsRprxVision));
        assert_eq!(
            encode_mux_inline(&prefix).as_slice(),
            &encode_mux_with_prefix(&prefix)[..]
        );

        // A bad domain is rejected before anything is written.
        let bad = encode_with_prefix_inline(
            &RequestPrefix::new(uuid(), None),
            &target(VlessAddress::Domain(String::new().into())),
            VlessCommand::Tcp,
        );
        assert_eq!(bad, Err(VlessError::BadDomain));
    }

    #[test]
    fn encodes_match_proto_codec_for_all_shapes() {
        let cases: Vec<(VlessAddress, Option<Flow>, VlessCommand)> = vec![
            (
                VlessAddress::Ipv4(Ipv4Addr::LOCALHOST),
                None,
                VlessCommand::Tcp,
            ),
            (
                VlessAddress::Ipv6("::1".parse().unwrap()),
                Some(Flow::XtlsRprxVision),
                VlessCommand::Tcp,
            ),
            (VlessAddress::Domain("a.b".into()), None, VlessCommand::Udp),
            (
                VlessAddress::Domain("example.com".into()),
                Some(Flow::XtlsRprxVision),
                VlessCommand::Udp,
            ),
        ];
        for (address, flow, command) in cases {
            let ours = encode_request_with_command(&target(address.clone()), uuid(), flow, command)
                .unwrap();
            let mut theirs = BytesMut::new();
            let addons = if command == VlessCommand::Udp {
                Vec::new()
            } else {
                flow_addons(flow).to_vec()
            };
            VlessRequestHeader {
                version: VLESS_VERSION,
                uuid: uuid(),
                addons,
                command,
                port: 443,
                address,
            }
            .encode(&mut theirs)
            .unwrap();
            assert_eq!(&ours[..], &theirs[..]);
        }
    }
}
