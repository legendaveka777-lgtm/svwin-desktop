//! Minimal VLESS request/response framing (Xray VLESS, plain, no encryption).
//!
//! Request: `version(1) uuid(16) addon_len(1) command(1) port(2) addr_type(1) addr payload`.
//! Response: `version(1) addon_len(1) payload`.

pub const CMD_TCP: u8 = 1;
pub const ADDR_IPV4: u8 = 1;
pub const ADDR_DOMAIN: u8 = 2;
pub const ADDR_IPV6: u8 = 3;

#[derive(Debug, thiserror::Error)]
pub enum VlessError {
    #[error("VLESS response is truncated")]
    Truncated,
    #[error("VLESS response has unsupported version {0}")]
    UnsupportedVersion(u8),
    #[error("target domain is longer than 255 bytes")]
    HostTooLong,
}

pub fn encode_request(
    uuid: &[u8; 16],
    target_host: &str,
    target_port: u16,
    payload: &[u8],
) -> Result<Vec<u8>, VlessError> {
    let mut out = Vec::with_capacity(1 + 16 + 1 + 1 + 2 + 1 + target_host.len() + payload.len());
    out.push(0); // version
    out.extend_from_slice(uuid);
    out.push(0); // addon length
    out.push(CMD_TCP);
    out.extend_from_slice(&target_port.to_be_bytes());
    if let Ok(ipv4) = target_host.parse::<std::net::Ipv4Addr>() {
        out.push(ADDR_IPV4);
        out.extend_from_slice(&ipv4.octets());
    } else if let Ok(ipv6) = target_host.parse::<std::net::Ipv6Addr>() {
        out.push(ADDR_IPV6);
        out.extend_from_slice(&ipv6.octets());
    } else {
        let len = u8::try_from(target_host.len()).map_err(|_| VlessError::HostTooLong)?;
        out.push(ADDR_DOMAIN);
        out.push(len);
        out.extend_from_slice(target_host.as_bytes());
    }
    out.extend_from_slice(payload);
    Ok(out)
}

/// Strips the two-byte VLESS response header and returns the payload.
pub fn decode_response(bytes: &[u8]) -> Result<&[u8], VlessError> {
    if bytes.len() < 2 {
        return Err(VlessError::Truncated);
    }
    if bytes[0] != 0 {
        return Err(VlessError::UnsupportedVersion(bytes[0]));
    }
    let addon_len = usize::from(bytes[1]);
    let start = 2 + addon_len;
    bytes.get(start..).ok_or(VlessError::Truncated)
}
