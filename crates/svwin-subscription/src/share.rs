//! Plain-text share links: `vless://`, `vmess://`, `trojan://`, `ss://`.
//!
//! Parsing is pure and total: every function returns a typed error instead of
//! panicking. Schemes this crate does not model are kept as
//! [`ShareLink::Unknown`] rather than rejected, because a subscription may
//! legitimately list protocols that are only supported later.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::decode_base64;

/// Percent-decoded query parameters of a share link, keyed by parameter name.
///
/// The map is passed through to `svwin-proto` unchanged; when a key repeats,
/// the last occurrence wins.
pub type ShareParams = BTreeMap<String, String>;

/// `vless://uuid@host:port?query#name`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VlessLink {
    /// Fragment (`#...`), percent-decoded.
    pub name: Option<String>,
    pub host: String,
    pub port: u16,
    pub uuid: String,
    /// `type`, `security`, `sni`, `pbk`, `sid`, `flow`, `path`, ...
    pub params: ShareParams,
}

/// `vmess://base64(json)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmessLink {
    /// `ps` from the JSON payload.
    pub name: Option<String>,
    /// `add`.
    pub host: String,
    /// `port` (string or number in the payload).
    pub port: u16,
    /// `id`.
    pub uuid: String,
    /// `aid`, `0` when absent.
    pub alter_id: u32,
    /// `scy` (cipher), when present.
    pub cipher: Option<String>,
    /// Transport/TLS fields: `net`, `type`, `host`, `path`, `tls`, `sni`, ...
    pub params: ShareParams,
}

/// `trojan://password@host:port?query#name`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrojanLink {
    /// Fragment (`#...`), percent-decoded.
    pub name: Option<String>,
    pub host: String,
    pub port: u16,
    pub password: String,
    pub params: ShareParams,
}

/// `ss://` in SIP002 (`base64(method:password)@host:port`) or legacy
/// (`base64(method:password@host:port)`) form.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SsLink {
    /// Fragment (`#...`), percent-decoded.
    pub name: Option<String>,
    pub host: String,
    pub port: u16,
    pub method: String,
    pub password: String,
    /// Query parameters (`plugin`, ...).
    pub params: ShareParams,
}

/// One parsed share link.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ShareLink {
    Vless(VlessLink),
    Vmess(VmessLink),
    Trojan(TrojanLink),
    Shadowsocks(SsLink),
    /// A well-formed `scheme://...` line for a scheme we do not model yet.
    Unknown {
        /// Scheme in lowercase, e.g. `hysteria2`.
        scheme: String,
        /// The whole line, trimmed and untouched.
        raw: String,
    },
}

impl ShareLink {
    /// Display name carried by the link, if any.
    pub fn name(&self) -> Option<&str> {
        match self {
            Self::Vless(link) => link.name.as_deref(),
            Self::Vmess(link) => link.name.as_deref(),
            Self::Trojan(link) => link.name.as_deref(),
            Self::Shadowsocks(link) => link.name.as_deref(),
            Self::Unknown { .. } => None,
        }
    }

    /// Serializes the link back to its share-link form.
    ///
    /// Parsing the result yields an equal value: names, userinfo and query
    /// parameters are percent-encoded, IPv6 hosts are bracketed again, and
    /// `vmess`/`ss` payloads are base64-encoded. Unknown schemes keep their
    /// original line.
    pub fn to_link(&self) -> String {
        match self {
            Self::Vless(link) => format!(
                "vless://{}@{}:{}{}{}",
                percent_encode(&link.uuid),
                host_for_link(&link.host),
                link.port,
                query_suffix(&link.params),
                fragment_suffix(link.name.as_deref()),
            ),
            Self::Trojan(link) => format!(
                "trojan://{}@{}:{}{}{}",
                percent_encode(&link.password),
                host_for_link(&link.host),
                link.port,
                query_suffix(&link.params),
                fragment_suffix(link.name.as_deref()),
            ),
            Self::Shadowsocks(link) => {
                let userinfo =
                    base64_encode(format!("{}:{}", link.method, link.password).as_bytes());
                let query = query_suffix(&link.params);
                let separator = if query.is_empty() { "" } else { "/" };
                format!(
                    "ss://{userinfo}@{}:{}{separator}{query}{}",
                    host_for_link(&link.host),
                    link.port,
                    fragment_suffix(link.name.as_deref()),
                )
            }
            Self::Vmess(link) => {
                let mut object = Map::new();
                object.insert("v".to_owned(), Value::String("2".to_owned()));
                if let Some(name) = &link.name {
                    object.insert("ps".to_owned(), Value::String(name.clone()));
                }
                object.insert("add".to_owned(), Value::String(link.host.clone()));
                object.insert("port".to_owned(), Value::String(link.port.to_string()));
                object.insert("id".to_owned(), Value::String(link.uuid.clone()));
                object.insert("aid".to_owned(), Value::String(link.alter_id.to_string()));
                if let Some(cipher) = &link.cipher {
                    object.insert("scy".to_owned(), Value::String(cipher.clone()));
                }
                for (key, value) in &link.params {
                    object.insert(key.clone(), Value::String(value.clone()));
                }
                let json = serde_json::to_vec(&Value::Object(object))
                    .expect("vmess link object is always serializable");
                format!("vmess://{}", base64_encode(&json))
            }
            Self::Unknown { raw, .. } => raw.clone(),
        }
    }
}

/// Brackets IPv6 hosts for the authority section.
fn host_for_link(host: &str) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_owned()
    }
}

fn query_suffix(params: &ShareParams) -> String {
    if params.is_empty() {
        return String::new();
    }
    let query: Vec<String> = params
        .iter()
        .map(|(key, value)| format!("{}={}", percent_encode(key), percent_encode(value)))
        .collect();
    format!("?{}", query.join("&"))
}

fn fragment_suffix(name: Option<&str>) -> String {
    name.map(|name| format!("#{}", percent_encode(name)))
        .unwrap_or_default()
}

fn base64_encode(bytes: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// Percent-encodes everything except RFC 3986 unreserved characters.
///
/// `+` is encoded too, so the value survives both query decoding (where `+`
/// means space) and fragment/userinfo decoding (where it is literal).
fn percent_encode(input: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(input.len());
    for &byte in input.as_bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(char::from(byte));
            }
            _ => {
                let _ = write!(out, "%{byte:02X}");
            }
        }
    }
    out
}

/// Everything that can go wrong while parsing one share link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShareError {
    /// The line is empty or whitespace only.
    Empty,
    /// No `scheme://` prefix.
    MissingScheme,
    /// No uuid/password before `@`.
    MissingUserInfo,
    /// No `:port` after the host.
    MissingPort,
    /// Empty host or unbalanced IPv6 brackets.
    ///
    /// Carries no text: the host position of a broken link is arbitrary input
    /// and may hold a credential pasted in the wrong place.
    InvalidHost,
    /// Port is not a number in `1..=65535`.
    ///
    /// Carries no text: the port position of a broken link is arbitrary input
    /// and may hold a credential pasted in the wrong place.
    InvalidPort,
    /// `ss://` payload could not be decoded or lacks `method:password`.
    InvalidShadowsocks { reason: String },
    /// `vmess://` payload is not base64 JSON or misses required fields.
    InvalidVmess { reason: String },
}

impl fmt::Display for ShareError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("share link is empty"),
            Self::MissingScheme => f.write_str("share link has no `scheme://` prefix"),
            Self::MissingUserInfo => f.write_str("share link has no uuid/password before `@`"),
            Self::MissingPort => f.write_str("share link has no port after the host"),
            Self::InvalidHost => f.write_str("invalid host (empty or unbalanced IPv6 brackets)"),
            Self::InvalidPort => f.write_str("invalid port (expected a number in 1..=65535)"),
            Self::InvalidShadowsocks { reason } => {
                write!(f, "invalid shadowsocks link: {reason}")
            }
            Self::InvalidVmess { reason } => write!(f, "invalid vmess link: {reason}"),
        }
    }
}

impl std::error::Error for ShareError {}

/// Parses one share link line.
///
/// Leading/trailing whitespace is ignored. An unknown scheme is not an error:
/// it comes back as [`ShareLink::Unknown`].
pub fn parse_share_line(line: &str) -> Result<ShareLink, ShareError> {
    let line = line.trim();
    if line.is_empty() {
        return Err(ShareError::Empty);
    }
    let (scheme, rest) = line.split_once("://").ok_or(ShareError::MissingScheme)?;
    if scheme.is_empty() {
        return Err(ShareError::MissingScheme);
    }
    match scheme.to_ascii_lowercase().as_str() {
        "vless" => parse_vless(rest).map(ShareLink::Vless),
        "vmess" => parse_vmess(rest).map(ShareLink::Vmess),
        "trojan" => parse_trojan(rest).map(ShareLink::Trojan),
        "ss" => parse_ss(rest).map(ShareLink::Shadowsocks),
        _ => Ok(ShareLink::Unknown {
            scheme: scheme.to_ascii_lowercase(),
            raw: line.to_owned(),
        }),
    }
}

/// Parses a newline-separated list of share links.
///
/// Blank lines and lines starting with `#` are skipped; every other line
/// yields one entry, so a broken line does not hide its neighbours.
pub fn parse_share_list(text: &str) -> Vec<Result<ShareLink, ShareError>> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(parse_share_line)
        .collect()
}

fn parse_vless(rest: &str) -> Result<VlessLink, ShareError> {
    let (body, name) = split_fragment(rest);
    let (authority, query) = split_query(body);
    let Authority {
        userinfo,
        host,
        port,
    } = parse_authority(authority)?;
    let uuid = decode_userinfo(userinfo)?;
    Ok(VlessLink {
        name,
        host,
        port,
        uuid,
        params: parse_query(query),
    })
}

fn parse_trojan(rest: &str) -> Result<TrojanLink, ShareError> {
    let (body, name) = split_fragment(rest);
    let (authority, query) = split_query(body);
    let Authority {
        userinfo,
        host,
        port,
    } = parse_authority(authority)?;
    let password = decode_userinfo(userinfo)?;
    Ok(TrojanLink {
        name,
        host,
        port,
        password,
        params: parse_query(query),
    })
}

fn parse_ss(rest: &str) -> Result<SsLink, ShareError> {
    let (body, name) = split_fragment(rest);
    // SIP002: userinfo@host:port[/][?query]; legacy: base64(method:password@host:port).
    if body.contains('@') {
        let (authority, query) = split_query(body);
        let authority = authority.strip_suffix('/').unwrap_or(authority);
        let (userinfo, host_port) =
            authority
                .rsplit_once('@')
                .ok_or_else(|| ShareError::InvalidShadowsocks {
                    reason: "missing `@` separator".to_owned(),
                })?;
        let (method, password) = parse_ss_userinfo(userinfo)?;
        let (host, port) = split_host_port(host_port)?;
        return Ok(SsLink {
            name,
            host,
            port: parse_port(port)?,
            method,
            password,
            params: parse_query(query),
        });
    }
    let (body, query) = split_query(body);
    let decoded = decode_base64(body.trim()).ok_or_else(|| ShareError::InvalidShadowsocks {
        reason: "payload is not valid base64".to_owned(),
    })?;
    let decoded = String::from_utf8(decoded).map_err(|_| ShareError::InvalidShadowsocks {
        reason: "payload is not UTF-8".to_owned(),
    })?;
    let (userinfo, host_port) =
        decoded
            .rsplit_once('@')
            .ok_or_else(|| ShareError::InvalidShadowsocks {
                reason: "missing `@` separator".to_owned(),
            })?;
    let (method, password) = parse_ss_userinfo(userinfo)?;
    let (host, port) = split_host_port(host_port)?;
    Ok(SsLink {
        name,
        host,
        port: parse_port(port)?,
        method,
        password,
        params: parse_query(query),
    })
}

/// `userinfo` is either `base64(method:password)` or plain
/// `method:password` (often percent-encoded).
fn parse_ss_userinfo(userinfo: &str) -> Result<(String, String), ShareError> {
    if let Some(decoded) = decode_base64(userinfo)
        && let Ok(text) = String::from_utf8(decoded)
        && let Some((method, password)) = text.split_once(':')
        && !method.is_empty()
    {
        return Ok((method.to_owned(), password.to_owned()));
    }
    let plain = percent_decode(userinfo, false);
    if let Some((method, password)) = plain.split_once(':')
        && !method.is_empty()
    {
        return Ok((method.to_owned(), password.to_owned()));
    }
    Err(ShareError::InvalidShadowsocks {
        reason: "userinfo is neither base64(method:password) nor method:password".to_owned(),
    })
}

fn parse_vmess(rest: &str) -> Result<VmessLink, ShareError> {
    let (body, fragment) = split_fragment(rest);
    let decoded = decode_base64(body.trim()).ok_or_else(|| ShareError::InvalidVmess {
        reason: "payload is not valid base64".to_owned(),
    })?;
    let value: Value =
        serde_json::from_slice(&decoded).map_err(|error| ShareError::InvalidVmess {
            reason: format!("payload is not JSON: {error}"),
        })?;
    let object: &Map<String, Value> =
        value.as_object().ok_or_else(|| ShareError::InvalidVmess {
            reason: "payload is not a JSON object".to_owned(),
        })?;

    let host = required_str(object, "add")?;
    let uuid = required_str(object, "id")?;
    let port = object
        .get("port")
        .and_then(json_number)
        .and_then(|port| u16::try_from(port).ok())
        .filter(|port| *port != 0)
        .ok_or_else(|| ShareError::InvalidVmess {
            reason: "missing or invalid `port`".to_owned(),
        })?;
    let alter_id = object
        .get("aid")
        .and_then(json_number)
        .and_then(|aid| u32::try_from(aid).ok())
        .unwrap_or_default();
    let name = object
        .get("ps")
        .and_then(Value::as_str)
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
        .or(fragment);
    let cipher = object
        .get("scy")
        .and_then(Value::as_str)
        .filter(|cipher| !cipher.is_empty())
        .map(str::to_owned);
    let mut params = ShareParams::new();
    for key in ["net", "type", "host", "path", "tls", "sni", "alpn", "fp"] {
        if let Some(param) = object
            .get(key)
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
        {
            params.insert(key.to_owned(), param.to_owned());
        }
    }
    Ok(VmessLink {
        name,
        host,
        port,
        uuid,
        alter_id,
        cipher,
        params,
    })
}

fn required_str(object: &Map<String, Value>, key: &str) -> Result<String, ShareError> {
    object
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| ShareError::InvalidVmess {
            reason: format!("missing `{key}`"),
        })
}

/// JSON numbers may be strings in vmess payloads (`"port": "443"`).
fn json_number(value: &Value) -> Option<u64> {
    match value {
        Value::Number(number) => number.as_u64(),
        Value::String(text) => text.trim().parse().ok(),
        _ => None,
    }
}

struct Authority {
    userinfo: Option<String>,
    host: String,
    port: u16,
}

fn parse_authority(authority: &str) -> Result<Authority, ShareError> {
    let (userinfo, host_port) = match authority.rsplit_once('@') {
        Some((userinfo, host_port)) => (Some(userinfo.to_owned()), host_port),
        None => (None, authority),
    };
    let (host, port) = split_host_port(host_port)?;
    Ok(Authority {
        userinfo,
        host,
        port: parse_port(port)?,
    })
}

/// Splits `host:port` or `[ipv6]:port`; IPv6 brackets are stripped.
fn split_host_port(host_port: &str) -> Result<(String, &str), ShareError> {
    let (host, port) = if let Some(rest) = host_port.strip_prefix('[') {
        let (host, after) = rest.split_once(']').ok_or(ShareError::InvalidHost)?;
        let port = after.strip_prefix(':').ok_or(ShareError::MissingPort)?;
        (host, port)
    } else {
        host_port.rsplit_once(':').ok_or(ShareError::MissingPort)?
    };
    if host.is_empty() {
        return Err(ShareError::InvalidHost);
    }
    Ok((host.to_owned(), port))
}

fn parse_port(value: &str) -> Result<u16, ShareError> {
    let port: u16 = value.parse().map_err(|_| ShareError::InvalidPort)?;
    if port == 0 {
        return Err(ShareError::InvalidPort);
    }
    Ok(port)
}

fn decode_userinfo(userinfo: Option<String>) -> Result<String, ShareError> {
    userinfo
        .filter(|userinfo| !userinfo.is_empty())
        .map(|userinfo| percent_decode(&userinfo, false))
        .filter(|decoded| !decoded.is_empty())
        .ok_or(ShareError::MissingUserInfo)
}

/// Splits off `#fragment` and percent-decodes it into a name.
fn split_fragment(input: &str) -> (&str, Option<String>) {
    let (body, fragment) = match input.split_once('#') {
        Some((body, fragment)) => (body, Some(fragment)),
        None => (input, None),
    };
    let name = fragment
        .map(|fragment| percent_decode(fragment, false))
        .filter(|name| !name.is_empty());
    (body, name)
}

fn split_query(input: &str) -> (&str, &str) {
    input
        .split_once('?')
        .map_or((input, ""), |(body, query)| (body, query))
}

fn parse_query(query: &str) -> ShareParams {
    let mut params = ShareParams::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        let key = percent_decode(key, true);
        if key.is_empty() {
            continue;
        }
        params.insert(key, percent_decode(value, true));
    }
    params
}

/// Decodes `%XX` escapes; invalid escapes are kept verbatim so one odd name
/// does not discard an otherwise usable link.
///
/// `plus_as_space` follows form encoding: true for query strings, false for
/// fragments and userinfo.
pub(crate) fn percent_decode(input: &str, plus_as_space: bool) -> String {
    let bytes = input.as_bytes();
    // Fast path: no escape and no form-encoded space, nothing to decode.
    if !bytes.contains(&b'%') && !(plus_as_space && bytes.contains(&b'+')) {
        return input.to_owned();
    }
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while let Some(&byte) = bytes.get(index) {
        match byte {
            b'%' => {
                let high = bytes.get(index + 1).copied().and_then(hex_value);
                let low = bytes.get(index + 2).copied().and_then(hex_value);
                match (high, low) {
                    (Some(high), Some(low)) => {
                        decoded.push(high << 4 | low);
                        index += 3;
                    }
                    _ => {
                        decoded.push(byte);
                        index += 1;
                    }
                }
            }
            b'+' if plus_as_space => {
                decoded.push(b' ');
                index += 1;
            }
            _ => {
                decoded.push(byte);
                index += 1;
            }
        }
    }
    // Valid UTF-8 (the common case) reuses the decoded buffer; only invalid
    // bytes go through the lossy copy.
    match String::from_utf8(decoded) {
        Ok(text) => text,
        Err(error) => String::from_utf8_lossy(error.as_bytes()).into_owned(),
    }
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::percent_decode;

    #[test]
    fn percent_decode_without_escapes_is_unchanged() {
        assert_eq!(percent_decode("plain-name_1.~", false), "plain-name_1.~");
        assert_eq!(percent_decode("a+b", false), "a+b");
        assert_eq!(percent_decode("a+b", true), "a b");
    }

    #[test]
    fn percent_decode_decodes_and_keeps_invalid_escapes() {
        assert_eq!(percent_decode("%41%2f", false), "A/");
        assert_eq!(percent_decode("100%25", false), "100%");
        assert_eq!(percent_decode("%zz%", false), "%zz%");
    }

    #[test]
    fn percent_decode_is_lossy_only_for_invalid_utf8() {
        assert_eq!(percent_decode("%FF", false), "\u{fffd}");
        assert_eq!(percent_decode("%D0%BF", false), "п");
    }
}
