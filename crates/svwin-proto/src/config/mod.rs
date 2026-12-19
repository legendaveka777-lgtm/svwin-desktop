//! Configuration model and the two-stage Xray-JSON parser.
//!
//! Stage 1 turns every `outbounds[i]` entry into a tolerant [`raw::RawOutbound`];
//! stage 2 interprets `settings` and `streamSettings` according to `protocol`
//! and produces the typed [`Config`]. See `docs/design/protocols.md` §2.

pub mod raw;
mod to_json;
mod vless_encryption;

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::net::IpAddr;
use std::time::Duration;

use base64::Engine as _;
use serde_json::{Map, Value};
use uuid::Uuid;

use raw::{
    RawFinalMask, RawKcpSettings, RawMux, RawOutbound, RawOutboundHead, RawPreconnect,
    RawRealitySettings, RawShadowTlsSettings, RawSockopt, RawStreamSettings, RawTlsSettings,
};

pub use vless_encryption::{
    MLKEM768_ENCAP_KEY_LEN, Rtt, VLESS_ENCRYPTION_PREFIX, VlessEncryption, VlessEncryptionError,
    X25519_KEY_LEN, XorMode,
};

/// The only `api_version` this parser understands. Major versions are
/// breaking, there are no minor ones (design §2.5).
pub const SUPPORTED_API_VERSION: u32 = 1;

/// Everything that can go wrong while parsing or validating a config.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// Malformed JSON or a value of the wrong JSON type at `path`.
    ///
    /// [`JsonError`] keeps the error kind, the expected type and (for syntax
    /// errors) the line/column, but never repeats the offending value.
    #[error("invalid JSON at {path}: {source}")]
    Json {
        path: String,
        #[source]
        source: JsonError,
    },
    /// `api_version` is absent; `contracts/jni.md` requires it.
    #[error("api_version is missing")]
    MissingApiVersion,
    /// `api_version` is a major version this build does not know.
    #[error("unsupported api_version {0}")]
    UnsupportedApiVersion(u64),
    /// A protocol we do not implement. Never ignored: traffic would silently
    /// go the wrong way (design §2.5).
    #[error("unknown protocol {protocol:?} for outbound {tag:?}")]
    UnknownProtocol { tag: String, protocol: String },
    /// Two outbounds share a non-empty tag.
    #[error("duplicate outbound tag {0:?}")]
    DuplicateTag(String),
    /// A field is present but invalid.
    #[error("{path}: {message}")]
    InvalidField { path: String, message: String },
    /// Fields are individually valid but incompatible with each other.
    #[error("{path}: {message}")]
    Incompatible { path: String, message: String },
}

/// A serde error whose text no longer carries the value that failed to
/// deserialize.
///
/// serde quotes the offending value (`invalid type: string "SECRET",
/// expected u16`). In a config document that value is arbitrary content and
/// may be a secret pasted into the wrong field, so it must not reach error
/// text, `Debug` or the diagnostics buffer. The error kind, the expected type
/// and the line/column of syntax errors are kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsonError {
    message: String,
}

impl JsonError {
    /// Sanitizes a serde error: data errors lose the offending value, syntax
    /// errors (which quote positions, never input) stay verbatim.
    fn new(error: serde_json::Error) -> Self {
        let message = error.to_string();
        let message = if error.is_data() {
            sanitize_data_error(&message)
        } else {
            message
        };
        Self { message }
    }
}

impl fmt::Display for JsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for JsonError {}

/// Drops the offending value from a serde data error while keeping its kind
/// and the expected type: `invalid type: string "SECRET", expected u16`
/// becomes `invalid type: string, expected u16`.
///
/// The value is everything before the last `, expected `: serde renders the
/// value first and the expected type last, so even a value that itself
/// contains `, expected ` is dropped whole.
fn sanitize_data_error(message: &str) -> String {
    for prefix in ["invalid type: ", "invalid value: "] {
        if let Some(rest) = message.strip_prefix(prefix) {
            let kind = rest.split([' ', ',']).next().unwrap_or("value");
            return match rest.rsplit_once(", expected ") {
                Some((_, expected)) => format!("{prefix}{kind}, expected {expected}"),
                None => format!("{prefix}{kind}"),
            };
        }
    }
    // `unknown variant `SECRET`, expected one of ...`: the variant name is
    // the offending value.
    if let Some(rest) = message.strip_prefix("unknown variant `")
        && let Some((_, expected)) = rest.rsplit_once("`, expected ")
    {
        return format!("unknown variant `…`, expected {expected}");
    }
    message.to_owned()
}

/// A secret string that never appears in `Debug` output (design §2.6).
///
/// TODO: replace with `secrecy::SecretString` + `zeroize` when the secret
/// handling crate is added; the MVP keeps the dependency set minimal.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretString(String);

impl SecretString {
    /// Wraps a secret.
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// Returns the secret. Callers must not log the result.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

/// A proxy endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    pub host: String,
    pub port: u16,
}

/// Transport layer (`streamSettings.network`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum TransportKind {
    #[default]
    Tcp,
    Ws(WsOptions),
    Grpc(GrpcOptions),
    /// HTTPUpgrade: the WebSocket upgrade without the frame layer.
    HttpUpgrade(HttpUpgradeOptions),
    /// XHTTP (SplitHTTP): HTTP-shaped request/response streams (design §3.12).
    Xhttp(HttpOptions),
    /// mKCP: KCP ARQ over UDP with optional header obfuscation and AEAD
    /// (design §3.12, §4.7).
    Mkcp(MkcpOptions),
}

/// `wsSettings`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WsOptions {
    pub path: String,
    pub host: Option<String>,
    /// `Sec-WebSocket-Protocol` value (Xray uses it for early data).
    pub subprotocol: Option<String>,
}

impl Default for WsOptions {
    fn default() -> Self {
        Self {
            path: "/".to_string(),
            host: None,
            subprotocol: None,
        }
    }
}

/// `grpcSettings`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GrpcOptions {
    pub service_name: String,
}

/// `httpupgradeSettings` (HTTPUpgrade is the WebSocket upgrade without frames).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpUpgradeOptions {
    pub host: Option<String>,
    pub path: String,
}

impl Default for HttpUpgradeOptions {
    fn default() -> Self {
        Self {
            host: None,
            path: "/".to_string(),
        }
    }
}

/// `xhttpSettings` (XHTTP / SplitHTTP, design §3.12).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpOptions {
    pub host: Option<String>,
    pub path: String,
    pub mode: XhttpMode,
    /// `xhttpSettings.extra`: Xray's tuning blob (uplink method and data
    /// placement, padding, `xmux`, ...).
    pub extra: XhttpExtra,
}

impl Default for HttpOptions {
    fn default() -> Self {
        Self {
            host: None,
            path: "/".to_string(),
            mode: XhttpMode::Auto,
            extra: XhttpExtra::default(),
        }
    }
}

/// A half-open integer range from Xray's JSON (`"100-1000"` or `500`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XhttpRange {
    pub from: u32,
    pub to: u32,
}

impl XhttpRange {
    /// Parses Xray's range spelling: `"from-to"` or a plain integer.
    pub fn parse(value: &Value) -> Option<Self> {
        match value {
            Value::Number(number) => {
                let n = u32::try_from(number.as_u64()?).ok()?;
                Some(Self { from: n, to: n })
            }
            Value::String(text) => {
                let (from, to) = text.split_once('-')?;
                let from: u32 = from.trim().parse().ok()?;
                let to: u32 = to.trim().parse().ok()?;
                Some(Self {
                    from: from.min(to),
                    to: from.max(to),
                })
            }
            _ => None,
        }
    }

    /// Xray's spelling of the range (`"from-to"`, or the number when equal).
    pub fn to_xray_json(self) -> Value {
        if self.from == self.to {
            Value::from(self.from)
        } else {
            Value::String(format!("{}-{}", self.from, self.to))
        }
    }
}

/// Uplink HTTP method (`xhttpSettings.extra.uplinkHTTPMethod`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum XhttpUplinkMethod {
    /// The default: a request with the payload in its body.
    #[default]
    Post,
    /// Xray's header/cookie/query mode: the payload travels in request
    /// metadata and the request normally has no body.
    Get,
    /// Any other method Xray accepts verbatim (it only validates `GET`).
    Other(String),
}

impl XhttpUplinkMethod {
    pub fn parse(value: &str) -> Self {
        match value.to_ascii_uppercase().as_str() {
            "POST" => Self::Post,
            "GET" => Self::Get,
            other => Self::Other(other.to_string()),
        }
    }

    pub fn name(&self) -> &str {
        match self {
            Self::Post => "POST",
            Self::Get => "GET",
            Self::Other(other) => other,
        }
    }
}

/// Where a packet-up payload travels (`extra.uplinkDataPlacement`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum XhttpDataPlacement {
    /// Xray's default: the server accepts any placement and the client
    /// sends the payload in the body.
    #[default]
    Auto,
    Body,
    Header,
    Cookie,
    /// SvWin extension: chunked payload in query parameters. Xray's server
    /// does not read it; kept because some front ends forward query params
    /// where headers are stripped.
    Query,
}

impl XhttpDataPlacement {
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "auto" => Some(Self::Auto),
            "body" => Some(Self::Body),
            "header" => Some(Self::Header),
            "cookie" => Some(Self::Cookie),
            "query" => Some(Self::Query),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Body => "body",
            Self::Header => "header",
            Self::Cookie => "cookie",
            Self::Query => "query",
        }
    }
}

/// Where the XHTTP padding goes (`extra.xPaddingPlacement`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum XhttpPaddingPlacement {
    /// Padding in the query of a header value (Xray's default).
    #[default]
    QueryInHeader,
    Header,
    Query,
    Cookie,
}

impl XhttpPaddingPlacement {
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "queryInHeader" => Some(Self::QueryInHeader),
            "header" => Some(Self::Header),
            "query" => Some(Self::Query),
            "cookie" => Some(Self::Cookie),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::QueryInHeader => "queryInHeader",
            Self::Header => "header",
            Self::Query => "query",
            Self::Cookie => "cookie",
        }
    }
}

/// How the padding value is generated (`extra.xPaddingMethod`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum XhttpPaddingMethod {
    /// `XXXX...`, one HPACK byte per character (Xray's default).
    #[default]
    RepeatX,
    /// Random base62 tuned to the same HPACK-Huffman length (Xray).
    Tokenish,
}

impl XhttpPaddingMethod {
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "repeat-x" => Some(Self::RepeatX),
            "tokenish" => Some(Self::Tokenish),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::RepeatX => "repeat-x",
            Self::Tokenish => "tokenish",
        }
    }
}

/// Padding knobs (`extra.xPadding*`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XhttpPadding {
    /// `xPaddingBytes`: raw length for `repeat-x`, HPACK-Huffman length for
    /// `tokenish` (default 100-1000, which Xray's server accepts).
    pub bytes: XhttpRange,
    /// `xPaddingObfsMode`: when false, Xray ignores the fields below and
    /// pads the `Referer` query instead.
    pub obfs_mode: bool,
    /// `xPaddingKey`: query/cookie parameter name (default `x_padding`).
    pub key: String,
    /// `xPaddingHeader`: header carrying the padding (default `X-Padding`).
    pub header: String,
    pub placement: XhttpPaddingPlacement,
    pub method: XhttpPaddingMethod,
}

impl Default for XhttpPadding {
    fn default() -> Self {
        Self {
            bytes: XhttpRange {
                from: 100,
                to: 1000,
            },
            obfs_mode: false,
            key: "x_padding".to_string(),
            header: "X-Padding".to_string(),
            placement: XhttpPaddingPlacement::QueryInHeader,
            method: XhttpPaddingMethod::RepeatX,
        }
    }
}

/// `xhttpSettings.extra`: Xray's XHTTP tuning blob.
///
/// Only the fields the transport acts on are typed; everything else
/// (`xmux`, `sc*` limits, `h2Params`, ...) is preserved verbatim in
/// [`Self::other`] so a config round-trips without losing it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct XhttpExtra {
    pub uplink_http_method: XhttpUplinkMethod,
    pub uplink_data_placement: XhttpDataPlacement,
    /// `uplinkDataKey`: header/cookie/query name prefix of the payload.
    pub uplink_data_key: Option<String>,
    /// `uplinkChunkSize`: one payload chunk.
    pub uplink_chunk_size: Option<XhttpRange>,
    /// `scMaxEachPostBytes`: the largest one uplink request payload; the
    /// transport never puts more than this into one request.
    pub max_each_post: Option<XhttpRange>,
    pub padding: XhttpPadding,
    /// Fields this build does not interpret, preserved for round-trip.
    pub other: BTreeMap<String, JsonValue>,
}

impl XhttpExtra {
    /// Whether anything differs from the default (POST body, Referer
    /// padding), i.e. whether `to_json` has to emit an `extra` object.
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    /// Parses `xhttpSettings.extra`.
    ///
    /// Known fields are typed; every other field (Xray's `xmux`, `sc*`
    /// limits, `headers`, ...) is preserved verbatim in [`Self::other`].
    pub fn from_json(value: &Value, path: &str) -> Result<Self, ConfigError> {
        let object = value
            .as_object()
            .ok_or_else(|| invalid(path, "expected an object"))?;
        let mut extra = Self::default();
        for (key, value) in object {
            let field = || format!("{path}.{key}");
            match key.as_str() {
                "uplinkHTTPMethod" => {
                    let text = value
                        .as_str()
                        .ok_or_else(|| invalid(field(), "expected a string"))?;
                    extra.uplink_http_method = XhttpUplinkMethod::parse(text);
                }
                "uplinkDataPlacement" => {
                    let text = value
                        .as_str()
                        .ok_or_else(|| invalid(field(), "expected a string"))?;
                    extra.uplink_data_placement =
                        XhttpDataPlacement::parse(text).ok_or_else(|| {
                            invalid(field(), format!("unsupported placement {text:?}"))
                        })?;
                }
                "uplinkDataKey" => {
                    extra.uplink_data_key = Some(
                        value
                            .as_str()
                            .ok_or_else(|| invalid(field(), "expected a string"))?
                            .to_string(),
                    );
                }
                "uplinkChunkSize" => {
                    extra.uplink_chunk_size =
                        Some(XhttpRange::parse(value).ok_or_else(|| {
                            invalid(field(), "expected an integer or \"from-to\"")
                        })?);
                }
                "scMaxEachPostBytes" => {
                    extra.max_each_post =
                        Some(XhttpRange::parse(value).ok_or_else(|| {
                            invalid(field(), "expected an integer or \"from-to\"")
                        })?);
                }
                "xPaddingBytes" => {
                    let range = XhttpRange::parse(value)
                        .ok_or_else(|| invalid(field(), "expected an integer or \"from-to\""))?;
                    if range.from == 0 || range.to == 0 {
                        return Err(invalid(field(), "padding cannot be disabled"));
                    }
                    extra.padding.bytes = range;
                }
                "xPaddingObfsMode" => {
                    extra.padding.obfs_mode = value
                        .as_bool()
                        .ok_or_else(|| invalid(field(), "expected a boolean"))?;
                }
                "xPaddingKey" => {
                    extra.padding.key = value
                        .as_str()
                        .ok_or_else(|| invalid(field(), "expected a string"))?
                        .to_string();
                }
                "xPaddingHeader" => {
                    extra.padding.header = value
                        .as_str()
                        .ok_or_else(|| invalid(field(), "expected a string"))?
                        .to_string();
                }
                "xPaddingPlacement" => {
                    let text = value
                        .as_str()
                        .ok_or_else(|| invalid(field(), "expected a string"))?;
                    extra.padding.placement =
                        XhttpPaddingPlacement::parse(text).ok_or_else(|| {
                            invalid(field(), format!("unsupported placement {text:?}"))
                        })?;
                }
                "xPaddingMethod" => {
                    let text = value
                        .as_str()
                        .ok_or_else(|| invalid(field(), "expected a string"))?;
                    extra.padding.method = XhttpPaddingMethod::parse(text)
                        .ok_or_else(|| invalid(field(), format!("unsupported method {text:?}")))?;
                }
                _ => {
                    extra.other.insert(key.clone(), JsonValue::from_json(value));
                }
            }
        }
        Ok(extra)
    }
}

/// A JSON value preserved from an untyped config field.
///
/// Numbers keep their source text so the value stays comparable (`f64` is
/// not `Eq`) and re-serializes exactly as written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Number(String),
    String(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

impl JsonValue {
    pub fn from_json(value: &Value) -> Self {
        match value {
            Value::Null => Self::Null,
            Value::Bool(value) => Self::Bool(*value),
            Value::Number(number) => Self::Number(number.to_string()),
            Value::String(text) => Self::String(text.clone()),
            Value::Array(items) => Self::Array(items.iter().map(Self::from_json).collect()),
            Value::Object(object) => Self::Object(
                object
                    .iter()
                    .map(|(key, value)| (key.clone(), Self::from_json(value)))
                    .collect(),
            ),
        }
    }

    pub fn to_json(&self) -> Value {
        match self {
            Self::Null => Value::Null,
            Self::Bool(value) => Value::Bool(*value),
            Self::Number(text) => serde_json::from_str(text).unwrap_or(Value::Null),
            Self::String(text) => Value::String(text.clone()),
            Self::Array(items) => Value::Array(items.iter().map(Self::to_json).collect()),
            Self::Object(object) => Value::Object(
                object
                    .iter()
                    .map(|(key, value)| (key.clone(), value.to_json()))
                    .collect(),
            ),
        }
    }
}

/// How XHTTP carries the proxied bytes (`xhttpSettings.mode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum XhttpMode {
    /// Let the client pick a mode the server accepts.
    #[default]
    Auto,
    /// Upload as separate POST packets, download over one GET stream.
    PacketUp,
    /// Upload over one streaming POST, download over one GET stream.
    StreamUp,
    /// One bidirectional POST stream.
    StreamOne,
}

impl XhttpMode {
    /// Parses Xray's mode name; `None` for an unknown one.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "auto" => Some(Self::Auto),
            "packet-up" => Some(Self::PacketUp),
            "stream-up" => Some(Self::StreamUp),
            "stream-one" => Some(Self::StreamOne),
            _ => None,
        }
    }

    /// Xray's name of the mode.
    pub fn name(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::PacketUp => "packet-up",
            Self::StreamUp => "stream-up",
            Self::StreamOne => "stream-one",
        }
    }
}

/// Header obfuscation of mKCP packets (`kcpSettings.header.type`).
///
/// The names are Xray's; only [`MkcpHeader::None`] and [`MkcpHeader::Srtp`] are
/// implemented by the transport, the rest are parsed and rejected explicitly
/// when a connection is built.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum MkcpHeader {
    #[default]
    None,
    Srtp,
    Utp,
    WechatVideo,
    Dtls,
    Wireguard,
    Dns,
}

impl MkcpHeader {
    /// Xray's name of the header type.
    pub fn name(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Srtp => "srtp",
            Self::Utp => "utp",
            Self::WechatVideo => "wechat-video",
            Self::Dtls => "dtls",
            Self::Wireguard => "wireguard",
            Self::Dns => "dns",
        }
    }

    /// Parses Xray's header name; `None` for an unknown one.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "none" => Some(Self::None),
            "srtp" => Some(Self::Srtp),
            "utp" => Some(Self::Utp),
            "wechat-video" => Some(Self::WechatVideo),
            "dtls" => Some(Self::Dtls),
            "wireguard" => Some(Self::Wireguard),
            "dns" => Some(Self::Dns),
            _ => None,
        }
    }
}

/// `streamSettings.kcpSettings` (mKCP, design §4.7).
///
/// `seed` is Xray's shared secret: with a seed the packets are protected with
/// AES-128-GCM derived from it. Buffer sizes are in megabytes, capacities in
/// megabytes per second.
///
/// `header` and `seed` are the legacy Xray fields: Xray 26.10.31 still parses
/// them but applies the masks from `streamSettings.finalmask.udp`
/// (`mkcp-legacy`) instead. They are kept here so existing subscriptions keep
/// working.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MkcpOptions {
    pub mtu: u16,
    pub tti: u32,
    pub uplink_capacity: u32,
    pub downlink_capacity: u32,
    pub congestion: bool,
    pub read_buffer_size: u32,
    pub write_buffer_size: u32,
    pub header: MkcpHeader,
    pub seed: Option<SecretString>,
}

impl Default for MkcpOptions {
    fn default() -> Self {
        Self {
            mtu: 1350,
            // Xray-core `NewConfig` defaults (transport/internet/kcp/config.go).
            tti: 50,
            uplink_capacity: 5,
            downlink_capacity: 20,
            congestion: false,
            read_buffer_size: 2,
            write_buffer_size: 2,
            header: MkcpHeader::None,
            seed: None,
        }
    }
}

/// `streamSettings.finalmask`: the last camouflage stage around the raw
/// stream, applied below TLS/REALITY (Xray wraps the socket, not the TLS
/// session).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FinalMask {
    /// TCP mask chain, in Xray's order: the first entry is the outermost
    /// layer.
    pub tcp: Vec<TcpMask>,
}

impl FinalMask {
    /// Whether nothing has to be applied.
    pub fn is_empty(&self) -> bool {
        self.tcp.is_empty()
    }
}

/// One TCP camouflage layer (`finalmask.tcp[]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TcpMask {
    /// A scripted client/server header dialog (`header-custom`).
    HeaderCustom(HeaderCustomMask),
    /// Outgoing TCP fragmentation (`fragment`). It only shapes the DPI
    /// view of the stream, so it is accepted and parsed but not applied.
    Fragment,
}

/// `header-custom` settings: alternating client and server sequences.
///
/// The client writes `clients[0]`, reads `servers[0]`, writes `clients[1]`,
/// ... Once the client sequences are exhausted, the remaining server
/// sequences are read. The server side mirrors it and answers a mismatch
/// with `errors[i]`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HeaderCustomMask {
    pub clients: Vec<MaskSequence>,
    pub servers: Vec<MaskSequence>,
    /// Server-side rejection sequences. Kept for round-tripping; a client
    /// never sends them.
    pub errors: Vec<MaskSequence>,
}

/// A sequence of header items sent (or expected) as one dialog step.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MaskSequence {
    pub items: Vec<MaskItem>,
}

/// One item of a [`MaskSequence`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaskItem {
    /// Delay before this item is written, in milliseconds (inclusive range;
    /// `(0, 0)` merges it with the previous item into one write).
    pub delay_ms: (u32, u32),
    pub kind: MaskItemKind,
    /// Variable that receives the bytes of this item (`capture`).
    pub save: Option<String>,
}

/// Payload of a [`MaskItem`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MaskItemKind {
    /// Fixed bytes (`packet`).
    Bytes(Vec<u8>),
    /// Random bytes (`rand`/`randRange`), matched by length only.
    Random { len: u32, min: u8, max: u8 },
    /// Bytes captured earlier under the `reuse` variable.
    Reuse(String),
}

/// Security layer (`streamSettings.security`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum SecurityKind {
    #[default]
    None,
    Tls(TlsOptions),
    /// REALITY TLS over TCP, XHTTP or gRPC (design §2.4 V6).
    Reality(RealityOptions),
    /// ShadowTLS v3: a TLS-like camouflage layer over TCP (design §3.9).
    ShadowTls(ShadowTlsOptions),
}

/// `shadowtlsSettings` (ShadowTLS v3, design §3.9).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShadowTlsOptions {
    /// Camouflage SNI of the outer ClientHello; defaults to a domain
    /// endpoint.
    pub server_name: Option<String>,
    pub password: SecretString,
    /// Protocol version; only 3 is implemented.
    pub version: u8,
}

/// `tlsSettings`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TlsOptions {
    pub server_name: Option<String>,
    /// ALPN protocol ids as raw bytes.
    pub alpn: Vec<Vec<u8>>,
    /// Compatibility escape hatch; the UI must show a red warning (V15).
    pub allow_insecure: bool,
    /// 1.3 by default, 1.2 only when explicitly requested.
    pub min_version: TlsVersion,
    /// uTLS fingerprint name (chrome/firefox/...), kept as-is for now.
    pub fingerprint: Option<String>,
}

/// TLS protocol version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TlsVersion {
    Tls12,
    #[default]
    Tls13,
}

/// Length of an ML-DSA-65 public key (FIPS 204).
pub const MLDSA65_PUBLIC_KEY_LEN: usize = 1952;

/// `realitySettings`.
#[derive(Clone, PartialEq, Eq)]
pub struct RealityOptions {
    /// ML-DSA-65 public key of the server (`mldsa65Verify`, 1952 bytes).
    pub mldsa65_verify: Option<Vec<u8>>,
    pub server_name: Option<String>,
    /// Decoded 32-byte X25519 public key.
    pub public_key: [u8; 32],
    /// Decoded `shortId` (at most 8 bytes).
    pub short_id: Vec<u8>,
    pub fingerprint: Option<String>,
    pub spider_x: Option<String>,
    /// Idle deadline of the REALITY handshake (SvWin extension, T274);
    /// `None` uses the transport default.
    pub reality_timeout: Option<Duration>,
}

impl fmt::Debug for RealityOptions {
    /// Key material (`public_key`, `short_id`, `mldsa65_verify`) is never
    /// printed: a config dump must not carry keys or identifiers
    /// (docs/design/security.md SEC-PRIV-10).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RealityOptions")
            .field(
                "mldsa65_verify",
                &self.mldsa65_verify.as_ref().map(|_| Redacted),
            )
            .field("server_name", &self.server_name)
            .field("public_key", &Redacted)
            .field("short_id", &Redacted)
            .field("fingerprint", &self.fingerprint)
            .field("spider_x", &self.spider_x)
            .field("reality_timeout", &self.reality_timeout)
            .finish()
    }
}

/// Xray's `mux.xudpProxyUDP443`: the fate of QUIC (UDP/443) when mux is on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Udp443Policy {
    /// Carry UDP/443 through the XUDP pool. This is the SvWin default so QUIC
    /// applications keep working; Xray itself defaults to [`Self::Reject`].
    #[default]
    Allow,
    /// Drop UDP/443: the session never opens, so the QUIC client falls back
    /// to TCP (Xray's default).
    Reject,
    /// Bypass mux: use the protocol's native UDP relay when it has one.
    Skip,
}

/// `mux`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MuxConfig {
    pub enabled: bool,
    /// Streams multiplexed over one physical connection.
    pub concurrency: Option<u16>,
    /// Streams of the separate UDP (XUDP) pool; `None` or `0` reuses
    /// `concurrency`, as in Xray's classic `mux` config.
    pub xudp_concurrency: Option<u16>,
    /// Routing of QUIC (UDP/443) while mux is enabled.
    pub xudp_proxy_udp443: Udp443Policy,
}

/// `preconnect`: keep fully established tunnels ready for short-lived TCP
/// streams (SvWin extension, T191; on by default since T211).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PreconnectConfig {
    pub mode: PreconnectMode,
    /// Ready tunnels to keep; `None` uses the runtime default (2).
    pub connections: Option<u16>,
    /// Idle lifetime in seconds; `None` uses the runtime default (30).
    pub ttl_seconds: Option<u32>,
}

impl PreconnectConfig {
    /// Whether this setting asks for a pool at all (`On` or `Auto`).
    pub fn enabled(&self) -> bool {
        self.mode.is_enabled()
    }
}

/// Tri-state for the preconnect pool: `"preconnect": "auto"|"on"|"off"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PreconnectMode {
    /// Default: pool plain TCP VLESS outbounds, but only refill in the
    /// background after a successful connection and never while a UDP
    /// session is active; pooled tunnels expire after the TTL and are not
    /// refilled while idle. Mux carriers never use the pool.
    #[default]
    Auto,
    /// Always keep the pool filled (explicit opt-in, pre-T211 behaviour).
    On,
    /// Never pool: every connection dials fresh (resource/mobile saving).
    Off,
}

impl PreconnectMode {
    /// Parses `"auto"`, `"on"` or `"off"` (case-insensitive).
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "auto" => Some(Self::Auto),
            "on" => Some(Self::On),
            "off" => Some(Self::Off),
            _ => None,
        }
    }

    /// Canonical spelling used in JSON output.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::On => "on",
            Self::Off => "off",
        }
    }

    /// Whether a pool may be built for this mode.
    pub fn is_enabled(&self) -> bool {
        matches!(self, Self::Auto | Self::On)
    }
}

/// `sockopt`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SockOpt {
    pub mark: Option<u32>,
    pub tcp_no_delay: Option<bool>,
    pub tcp_fast_open: Option<bool>,
    pub domain_strategy: Option<String>,
    /// Happy Eyeballs policy for dialing the server (`auto`/`on`/`off`);
    /// `None` uses the runtime default (`auto`).
    pub happy_eyeballs: Option<String>,
    /// TCP connect deadline of the server dial (SvWin extension, T365);
    /// `None` uses the runtime default (16 s).
    pub dial_timeout: Option<Duration>,
}

/// Fields shared by every outbound that carries a transport and security layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundBase {
    pub tag: String,
    pub endpoint: Endpoint,
    pub transport: TransportKind,
    pub security: SecurityKind,
    /// Last camouflage stage around the raw stream (`streamSettings.finalmask`).
    pub finalmask: FinalMask,
    pub mux: MuxConfig,
    pub preconnect: PreconnectConfig,
    pub sockopt: SockOpt,
}

/// VLESS `flow`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flow {
    XtlsRprxVision,
}

/// VMess user cipher (`security`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum VmessCipher {
    #[default]
    Auto,
    Aes128Gcm,
    Chacha20Poly1305,
    None,
}

impl VmessCipher {
    fn parse(value: &str) -> Option<Self> {
        match value {
            "auto" => Some(Self::Auto),
            "aes-128-gcm" => Some(Self::Aes128Gcm),
            "chacha20-poly1305" => Some(Self::Chacha20Poly1305),
            "none" => Some(Self::None),
            _ => None,
        }
    }
}

/// Shadowsocks cipher. Legacy stream ciphers are intentionally absent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SsMethod {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
    XChaCha20Poly1305,
    /// SIP022 `2022-blake3-aes-128-gcm`.
    Aead2022Aes128Gcm,
    /// SIP022 `2022-blake3-aes-256-gcm`.
    Aead2022Aes256Gcm,
    /// SIP022 `2022-blake3-chacha20-poly1305`.
    Aead2022ChaCha20Poly1305,
}

impl SsMethod {
    fn parse(value: &str) -> Option<Self> {
        match value {
            "aes-128-gcm" => Some(Self::Aes128Gcm),
            "aes-256-gcm" => Some(Self::Aes256Gcm),
            "chacha20-poly1305" | "chacha20-ietf-poly1305" => Some(Self::ChaCha20Poly1305),
            "xchacha20-poly1305" | "xchacha20-ietf-poly1305" => Some(Self::XChaCha20Poly1305),
            "2022-blake3-aes-128-gcm" => Some(Self::Aead2022Aes128Gcm),
            "2022-blake3-aes-256-gcm" => Some(Self::Aead2022Aes256Gcm),
            "2022-blake3-chacha20-poly1305" => Some(Self::Aead2022ChaCha20Poly1305),
            _ => None,
        }
    }
}

/// Shadowsocks SIP003 plugin (`name;options`).
#[derive(Clone, PartialEq, Eq)]
pub struct SsPlugin {
    pub name: String,
    pub options: Option<String>,
}

impl fmt::Debug for SsPlugin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // SIP003 options are free-form and may carry credentials (for example
        // kcptun's `key=`), so only their presence is printed.
        f.debug_struct("SsPlugin")
            .field("name", &self.name)
            .field("options", &self.options.as_ref().map(|_| Redacted))
            .finish()
    }
}

/// QUIC congestion control algorithm (design §4.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Congestion {
    #[default]
    Cubic,
    NewReno,
    Bbr,
}

/// Pacing policy of the send paths (root `pacing` key).
///
/// `auto` lets the runtime decide from the path's RTT and loss, with a
/// circuit breaker on a clean path; `on` and `off` force the decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PacingMode {
    /// Pace when the path benefits (default).
    #[default]
    Auto,
    /// Always pace.
    On,
    /// Never pace.
    Off,
}

impl PacingMode {
    /// Parses the config spelling (`auto`, `on`, `off`); anything else is
    /// `None`.
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "auto" => Some(Self::Auto),
            "on" => Some(Self::On),
            "off" => Some(Self::Off),
            _ => None,
        }
    }

    /// Config spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::On => "on",
            Self::Off => "off",
        }
    }
}

/// Device resource class requested by the embedder (root `device_class` key).
///
/// `auto` lets the core detect it: Android is always [`Self::Phone`], other
/// systems are classified from RAM and CPU count. `phone`/`desktop` pin the
/// class, which is useful for tests and for an embedder that already knows
/// the device. The class selects the memory/socket budget of the TUN stack
/// (`svwin_transport::regime::RegimeParams`), so a phone must not inherit the
/// desktop defaults.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DeviceClassHint {
    /// Detect from the OS and the machine limits (default).
    #[default]
    Auto,
    /// Small-resource class: 2–4 GB, few cores.
    Phone,
    /// Desktop class: more memory and cores.
    Desktop,
}

impl DeviceClassHint {
    /// Parses the config spelling (`auto`, `phone`, `desktop`); anything else
    /// is `None`.
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "auto" => Some(Self::Auto),
            "phone" => Some(Self::Phone),
            "desktop" => Some(Self::Desktop),
            _ => None,
        }
    }

    /// Config spelling.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Phone => "phone",
            Self::Desktop => "desktop",
        }
    }
}

/// UDP relay mode of a TUIC session (design §3.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UdpRelayMode {
    /// `Packet` commands travel in QUIC datagrams.
    #[default]
    Native,
    /// `Packet` commands travel on QUIC unidirectional streams.
    Quic,
}

/// One WireGuard peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WgPeer {
    pub public_key: String,
    pub endpoint: Option<String>,
    pub allowed_ips: Vec<String>,
    pub keep_alive: Option<u16>,
}

/// A parsed outbound.
#[derive(Clone, PartialEq)]
pub enum OutboundConfig {
    Vless {
        base: OutboundBase,
        uuid: Uuid,
        flow: Option<Flow>,
        encryption: Option<VlessEncryption>,
    },
    Vmess {
        base: OutboundBase,
        uuid: Uuid,
        alter_id: u32,
        cipher: VmessCipher,
    },
    Shadowsocks {
        tag: String,
        endpoint: Endpoint,
        method: SsMethod,
        password: SecretString,
        plugin: Option<SsPlugin>,
        udp: bool,
        mux: MuxConfig,
    },
    Trojan {
        base: OutboundBase,
        password: SecretString,
    },
    /// AnyTLS over TLS (design §3.10).
    AnyTls {
        base: OutboundBase,
        password: SecretString,
    },
    /// naive: HTTP/2 CONNECT over TLS (design §3.11).
    Naive {
        base: OutboundBase,
        username: SecretString,
        password: SecretString,
    },
    /// TUIC v5 over QUIC (design §3.7).
    Tuic {
        tag: String,
        endpoint: Endpoint,
        uuid: Uuid,
        password: SecretString,
        congestion: Congestion,
        udp_relay_mode: UdpRelayMode,
        tls: TlsOptions,
    },
    WireGuard {
        tag: String,
        private_key: SecretString,
        peers: Vec<WgPeer>,
        mtu: u16,
    },
    Direct,
    Block,
}

/// Placeholder for a credential in `Debug` output (design §2.6).
struct Redacted;

impl fmt::Debug for Redacted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

impl fmt::Debug for OutboundConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Vless {
                base,
                uuid: _,
                flow,
                encryption,
            } => f
                .debug_struct("Vless")
                .field("base", base)
                .field("uuid", &Redacted)
                .field("flow", flow)
                .field("encryption", encryption)
                .finish(),
            Self::Vmess {
                base,
                uuid: _,
                alter_id,
                cipher,
            } => f
                .debug_struct("Vmess")
                .field("base", base)
                .field("uuid", &Redacted)
                .field("alter_id", alter_id)
                .field("cipher", cipher)
                .finish(),
            Self::Shadowsocks {
                tag,
                endpoint,
                method,
                password,
                plugin,
                udp,
                mux,
            } => f
                .debug_struct("Shadowsocks")
                .field("tag", tag)
                .field("endpoint", endpoint)
                .field("method", method)
                .field("password", password)
                .field("plugin", plugin)
                .field("udp", udp)
                .field("mux", mux)
                .finish(),
            Self::Trojan { base, password } => f
                .debug_struct("Trojan")
                .field("base", base)
                .field("password", password)
                .finish(),
            Self::AnyTls { base, password } => f
                .debug_struct("AnyTls")
                .field("base", base)
                .field("password", password)
                .finish(),
            Self::Naive {
                base,
                username,
                password,
            } => f
                .debug_struct("Naive")
                .field("base", base)
                .field("username", username)
                .field("password", password)
                .finish(),
            Self::Tuic {
                tag,
                endpoint,
                uuid: _,
                password,
                congestion,
                udp_relay_mode,
                tls,
            } => f
                .debug_struct("Tuic")
                .field("tag", tag)
                .field("endpoint", endpoint)
                .field("uuid", &Redacted)
                .field("password", password)
                .field("congestion", congestion)
                .field("udp_relay_mode", udp_relay_mode)
                .field("tls", tls)
                .finish(),
            Self::WireGuard {
                tag,
                private_key,
                peers,
                mtu,
            } => f
                .debug_struct("WireGuard")
                .field("tag", tag)
                .field("private_key", private_key)
                .field("peers", peers)
                .field("mtu", mtu)
                .finish(),
            Self::Direct => f.write_str("Direct"),
            Self::Block => f.write_str("Block"),
        }
    }
}

impl OutboundConfig {
    /// Routing tag of this outbound.
    ///
    /// `freedom`/`blackhole` have no tag field in the MVP model, so they are
    /// known by the canonical names `direct` and `block`; the other protocols
    /// keep the tag from their JSON (possibly empty).
    pub fn tag(&self) -> &str {
        match self {
            Self::Vless { base, .. }
            | Self::Vmess { base, .. }
            | Self::Trojan { base, .. }
            | Self::AnyTls { base, .. }
            | Self::Naive { base, .. } => &base.tag,
            Self::Shadowsocks { tag, .. }
            | Self::WireGuard { tag, .. }
            | Self::Tuic { tag, .. } => tag,
            Self::Direct => "direct",
            Self::Block => "block",
        }
    }

    /// VLESS outbound encryption; `None` for other protocols and for VLESS
    /// without encryption (`"encryption":"none"`).
    pub fn encryption(&self) -> Option<&VlessEncryption> {
        match self {
            Self::Vless { encryption, .. } => encryption.as_ref(),
            _ => None,
        }
    }
}

/// One entry of `routing.rules`.
///
/// Only the matchers the MVP routing engine understands are modeled:
/// `domain`, `ip`, `port`, `network` and the destination `outboundTag`.
/// Unsupported Xray matchers (`source`, `balancerTag`, `inboundTag`, ...) are
/// reported as parser warnings and ignored.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RoutingRuleConfig {
    /// Domain matchers, possibly prefixed (`domain:`, `full:`, `keyword:`).
    pub domain: Vec<String>,
    /// IP matchers: CIDR or a plain address.
    pub ip: Vec<String>,
    /// Ports as written in JSON: `80`, `80,443` or `1000-2000`.
    pub port: Option<String>,
    /// `tcp`, `udp` or `tcp,udp`.
    pub network: Option<String>,
    /// Sniffed application protocols (`protocol` in Xray). The core does not
    /// match them yet, so a rule carrying them is never applied (see
    /// `svwin_core::router`); they are kept so the decision is explicit
    /// instead of the rule silently becoming a catch-all.
    pub protocol: Vec<String>,
    /// Tag of the outbound that receives matching flows.
    pub outbound_tag: String,
}

/// Routing settings: ordered rules plus the domain resolution strategy.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct RoutingConfig {
    pub rules: Vec<RoutingRuleConfig>,
    pub domain_strategy: Option<String>,
}

/// Paths of the v2ray `geoip.dat`/`geosite.dat` files.
///
/// Both are optional: a rule using `geoip:`/`geosite:` without the matching
/// file simply never matches. Paths are local file names resolved by the
/// embedder (on Android: files copied out of the APK assets).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GeoConfig {
    pub geoip: Option<String>,
    pub geosite: Option<String>,
}

impl GeoConfig {
    /// Whether neither file is configured.
    pub fn is_empty(&self) -> bool {
        self.geoip.is_none() && self.geosite.is_none()
    }
}

/// One `dns.servers` entry.
///
/// Xray also accepts a bare string; the parser turns that into an entry with
/// only `address` set. The policy fields mirror Xray's server object:
/// `domains`, `expectedIPs`, `unexpectedIPs` and `skipFallback`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DnsServerConfig {
    /// `address`: bare IP, `udp://ip[:port]` or `https://host/path`.
    pub address: String,
    /// Names this server is preferred for.
    pub domains: Vec<String>,
    /// When non-empty, an address answer must contain one of these networks.
    pub expected_ips: Vec<String>,
    /// Address answers inside these networks are rejected.
    pub unexpected_ips: Vec<String>,
    /// Never use this server as a fallback for unmatched names.
    pub skip_fallback: bool,
}

impl From<String> for DnsServerConfig {
    fn from(address: String) -> Self {
        Self {
            address,
            ..Self::default()
        }
    }
}

/// DNS settings.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DnsConfig {
    /// Upstream servers with their per-server policy.
    pub servers: Vec<DnsServerConfig>,
    /// Xray `queryStrategy`: `UseIP`, `UseIPv4`, `UseIPv6` or `UseSys`.
    pub query_strategy: Option<String>,
    /// Xray `enableParallelQuery`: race all eligible servers.
    pub parallel_query: bool,
    /// Xray `serveStale`: answer from an expired cache entry while refreshing.
    pub serve_stale: bool,
    /// Xray `serveExpiredTTL`: stale window in seconds, zero means no limit.
    pub serve_expired_ttl: u32,
}

/// Client identity sent to the server.
#[derive(Clone, PartialEq, Eq)]
pub struct IdentityConfig {
    pub hwid: String,
    /// `auto`, `custom` or `preset`; kept as a string until the identity crate
    /// is wired into the model.
    pub mode: String,
}

impl fmt::Debug for IdentityConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdentityConfig")
            .field("hwid", &Redacted)
            .field("mode", &self.mode)
            .finish()
    }
}

impl Default for IdentityConfig {
    fn default() -> Self {
        Self {
            hwid: "1".to_string(),
            mode: "custom".to_string(),
        }
    }
}

/// The internal configuration model (§2.3).
#[derive(Debug, Clone, PartialEq)]
pub struct Config {
    pub api_version: u32,
    pub outbounds: Vec<OutboundConfig>,
    pub routing: RoutingConfig,
    /// GeoIP/GeoSite data files for `geoip:`/`geosite:` routing rules.
    pub geo: GeoConfig,
    pub dns: DnsConfig,
    pub identity: IdentityConfig,
    /// Whether the tunnel announces IPv6 to apps: the TUN keeps its IPv6
    /// address and `::/0` route, and DNS answers carry AAAA records. When
    /// `false` the tunnel is honestly IPv4-only: `::/0` is still routed into
    /// the TUN (no leak), but no IPv6 address is assigned and AAAA answers are
    /// suppressed, so apps fall back to IPv4 immediately instead of waiting
    /// on an IPv6 path the outbound may not have. Defaults to `true` when the
    /// document does not say.
    pub ipv6: bool,
    /// Pacing policy of the send paths. Defaults to
    /// [`PacingMode::Auto`].
    pub pacing: PacingMode,
    /// TUN MTU requested by the embedder, in bytes.
    ///
    /// The platform owns the interface MTU (Android's `VpnService` sets it
    /// from the link MTU and the transport overhead, 1280..=1500); the core
    /// must size its stack, rings, MSS and pacing quantum from the same
    /// value instead of assuming Ethernet's 1500. Defaults to
    /// [`DEFAULT_MTU`] when the document does not say. Valid range
    /// `576..=65535`.
    pub mtu: u16,
    /// Device resource class the embedder asks for. Defaults to
    /// [`DeviceClassHint::Auto`], which detects [`DeviceClassHint::Phone`] on
    /// Android.
    pub device_class: DeviceClassHint,
}

/// TUN MTU assumed when the configuration does not carry one.
pub const DEFAULT_MTU: u16 = 1500;

/// Result of a successful parse: the config plus non-fatal diagnostics.
#[derive(Debug, Clone, PartialEq)]
pub struct ParsedConfig {
    pub config: Config,
    pub warnings: Vec<String>,
}

/// Parses `config-v1` JSON into the internal model.
///
/// Two stages: tolerant [`RawOutbound`], then a typed interpretation driven by
/// `protocol`. Errors always carry a JSON path.
pub fn parse_config(json: &str) -> Result<ParsedConfig, ConfigError> {
    let root: Value = serde_json::from_str(json).map_err(|source| ConfigError::Json {
        path: "$".to_string(),
        source: JsonError::new(source),
    })?;
    let root = as_object(&root, "$")?;
    let mut warnings = Vec::new();

    let api_version = match root.get("api_version").filter(|v| !v.is_null()) {
        None => return Err(ConfigError::MissingApiVersion),
        Some(value) => value
            .as_u64()
            .ok_or_else(|| invalid("api_version", "expected a non-negative integer"))?,
    };
    if api_version != u64::from(SUPPORTED_API_VERSION) {
        return Err(ConfigError::UnsupportedApiVersion(api_version));
    }

    let mut outbounds = Vec::new();
    let mut seen_tags = HashSet::new();
    if let Some(value) = root.get("outbounds").filter(|v| !v.is_null()) {
        let items = value
            .as_array()
            .ok_or_else(|| invalid("outbounds", "expected an array"))?;
        for (index, item) in items.iter().enumerate() {
            let path = format!("outbounds[{index}]");
            let raw = raw_outbound(item, &path)?;
            if let Some(tag) = raw.tag.as_deref().filter(|tag| !tag.is_empty())
                && !seen_tags.insert(tag.to_string())
            {
                return Err(ConfigError::DuplicateTag(tag.to_string()));
            }
            outbounds.push(parse_outbound(&raw, &path, &mut warnings)?);
        }
    }

    let routing = parse_routing(root.get("routing"), &mut warnings)?;
    let geo = parse_geo(root.get("geo"), &mut warnings)?;
    let dns = parse_dns(root.get("dns"), &mut warnings)?;
    let identity = parse_identity(root.get("identity"), &mut warnings)?;
    let ipv6 = optional_bool(root, "$", "ipv6")?.unwrap_or(true);
    let mtu = match optional_u16(root, "$", "mtu")? {
        None => DEFAULT_MTU,
        Some(mtu) if mtu >= 576 => mtu,
        Some(mtu) => {
            return Err(invalid(
                "$.mtu",
                format!("MTU must be in 576..=65535, got {mtu}"),
            ));
        }
    };
    let pacing = match optional_str(root, "$", "pacing")? {
        None => PacingMode::Auto,
        Some(value) => match PacingMode::parse(&value) {
            Some(mode) => mode,
            None => {
                warnings.push(format!(
                    "$.pacing: unknown pacing {value:?}, expected auto|on|off; using auto"
                ));
                PacingMode::Auto
            }
        },
    };
    let device_class = match optional_str(root, "$", "device_class")? {
        None => DeviceClassHint::Auto,
        Some(value) => match DeviceClassHint::parse(&value) {
            Some(hint) => hint,
            None => {
                warnings.push(format!(
                    "$.device_class: unknown device class {value:?}, \
                     expected auto|phone|desktop; using auto"
                ));
                DeviceClassHint::Auto
            }
        },
    };

    Ok(ParsedConfig {
        config: Config {
            api_version: SUPPORTED_API_VERSION,
            outbounds,
            routing,
            geo,
            dns,
            identity,
            ipv6,
            pacing,
            mtu,
            device_class,
        },
        warnings,
    })
}

/// Parses one Xray outbound JSON value into the typed model.
///
/// This is stage 2 of [`parse_config`] for a single outbound: `protocol`
/// selects how `settings` and `streamSettings` are interpreted. Errors carry a
/// JSON path rooted at `$`; non-fatal diagnostics are dropped.
pub fn parse_outbound_value(value: &Value) -> Result<OutboundConfig, ConfigError> {
    let raw = raw_outbound(value, "$")?;
    parse_outbound(&raw, "$", &mut Vec::new())
}

/// Stage 1 for one outbound entry: tolerant deserialization with a JSON path.
///
/// Only the typed head is owned; `settings` and `streamSettings` stay
/// borrowed from the source document, so stage 1 copies no subtrees.
fn raw_outbound<'a>(value: &'a Value, path: &str) -> Result<RawOutbound<'a>, ConfigError> {
    let head: RawOutboundHead =
        serde_path_to_error::deserialize(value).map_err(|error| ConfigError::Json {
            path: join_serde_path(path, error.path()),
            source: JsonError::new(error.into_inner()),
        })?;
    let settings = match value.get("settings") {
        Some(settings) => settings,
        None => empty_object_ref(),
    };
    let stream_settings = match value.get("streamSettings") {
        Some(stream) => stream,
        None => empty_object_ref(),
    };
    Ok(RawOutbound {
        tag: head.tag,
        protocol: head.protocol,
        settings,
        stream_settings,
        mux: head.mux,
        preconnect: head.preconnect,
        sockopt: head.sockopt,
    })
}

/// Shared empty JSON object for an absent `settings`/`streamSettings`.
fn empty_object_ref() -> &'static Value {
    static EMPTY: std::sync::OnceLock<Value> = std::sync::OnceLock::new();
    EMPTY.get_or_init(|| Value::Object(Map::new()))
}

/// Prepends the stage-1 `base` path to the field path reported by
/// `serde_path_to_error`.
///
/// The crate renders the root as `.` and nested fields without a leading dot
/// (`vnext[0].users[0].id`); this joins them onto our JSON-pointer-ish paths
/// (`$`, `outbounds[0]`).
fn join_serde_path(base: &str, path: &serde_path_to_error::Path) -> String {
    let suffix = path.to_string();
    if suffix == "." {
        return base.to_string();
    }
    if suffix.starts_with('[') {
        return format!("{base}{suffix}");
    }
    if base == "$" {
        format!("$.{suffix}")
    } else {
        format!("{base}.{suffix}")
    }
}

/// Shared transport/security/mux/sockopt state of one outbound.
struct OutboundParts {
    tag: String,
    transport: TransportKind,
    security: SecurityKind,
    finalmask: FinalMask,
    mux: MuxConfig,
    preconnect: PreconnectConfig,
    sockopt: SockOpt,
}

impl OutboundParts {
    fn into_base(self, endpoint: Endpoint) -> OutboundBase {
        OutboundBase {
            tag: self.tag,
            endpoint,
            transport: self.transport,
            security: self.security,
            finalmask: self.finalmask,
            mux: self.mux,
            preconnect: self.preconnect,
            sockopt: self.sockopt,
        }
    }
}

fn parse_outbound(
    raw: &RawOutbound,
    path: &str,
    warnings: &mut Vec<String>,
) -> Result<OutboundConfig, ConfigError> {
    let tag = raw.tag.clone().unwrap_or_default();
    match raw.protocol.as_str() {
        "vless" => {
            let parts = parse_outbound_parts(raw, path, tag, warnings)?;
            parse_vless(raw, path, parts, warnings)
        }
        "vmess" => {
            let parts = parse_outbound_parts(raw, path, tag, warnings)?;
            parse_vmess(raw, path, parts, warnings)
        }
        "trojan" => {
            let parts = parse_outbound_parts(raw, path, tag, warnings)?;
            parse_trojan(raw, path, parts, warnings)
        }
        "anytls" => {
            let parts = parse_outbound_parts(raw, path, tag, warnings)?;
            parse_anytls(raw, path, parts, warnings)
        }
        "naive" => {
            let parts = parse_outbound_parts(raw, path, tag, warnings)?;
            parse_naive(raw, path, parts, warnings)
        }
        "shadowsocks" => parse_shadowsocks(raw, path, tag, warnings),
        "tuic" => parse_tuic(raw, path, tag, warnings),
        "wireguard" => parse_wireguard(raw, path, tag, warnings),
        "freedom" => Ok(OutboundConfig::Direct),
        "blackhole" => Ok(OutboundConfig::Block),
        other => Err(ConfigError::UnknownProtocol {
            tag,
            protocol: other.to_string(),
        }),
    }
}

fn parse_outbound_parts(
    raw: &RawOutbound,
    path: &str,
    tag: String,
    warnings: &mut Vec<String>,
) -> Result<OutboundParts, ConfigError> {
    let (transport, security, finalmask, sockopt) = parse_stream_settings(raw, path, warnings)?;
    let preconnect = parse_preconnect(raw.preconnect.as_ref(), path)?;
    if preconnect.mode == PreconnectMode::On && !matches!(transport, TransportKind::Tcp) {
        warnings.push(format!(
            "{path}.preconnect: only plain TCP streams use the pool"
        ));
    }
    Ok(OutboundParts {
        tag,
        transport,
        security,
        finalmask,
        mux: parse_mux(raw.mux.as_ref(), path)?,
        preconnect,
        sockopt,
    })
}

fn parse_stream_settings(
    raw: &RawOutbound,
    path: &str,
    warnings: &mut Vec<String>,
) -> Result<(TransportKind, SecurityKind, FinalMask, SockOpt), ConfigError> {
    let stream_path = format!("{path}.streamSettings");
    let stream: RawStreamSettings = if raw.stream_settings.is_null() {
        RawStreamSettings::default()
    } else {
        serde_path_to_error::deserialize(raw.stream_settings).map_err(|error| {
            ConfigError::Json {
                path: join_serde_path(&stream_path, error.path()),
                source: JsonError::new(error.into_inner()),
            }
        })?
    };
    if let Some(object) = raw.stream_settings.as_object() {
        warn_unknown_fields(
            object,
            &stream_path,
            &[
                "network",
                "security",
                "tlsSettings",
                "realitySettings",
                "shadowtlsSettings",
                "wsSettings",
                "grpcSettings",
                "httpSettings",
                "httpupgradeSettings",
                "xhttpSettings",
                "kcpSettings",
                "finalmask",
                "sockopt",
            ],
            warnings,
        );
    }

    let transport = match stream.network.as_deref().unwrap_or("tcp") {
        "tcp" => TransportKind::Tcp,
        "ws" => {
            let ws = stream.ws_settings.unwrap_or_default();
            let headers = ws.headers.unwrap_or_default();
            TransportKind::Ws(WsOptions {
                path: ws.path.unwrap_or_else(|| "/".to_string()),
                // Xray's priority is host > headers.Host (the header is a
                // deprecated alias it only folds in when host is empty).
                host: ws.host.or(headers.host),
                subprotocol: headers.subprotocol,
            })
        }
        "grpc" => {
            let grpc = stream.grpc_settings.unwrap_or_default();
            // TODO V9: reject an empty serviceName once the rule is in scope.
            TransportKind::Grpc(GrpcOptions {
                service_name: grpc.service_name.unwrap_or_default(),
            })
        }
        // HTTPUpgrade is the WebSocket upgrade without frames.
        "httpupgrade" => {
            let http = stream
                .httpupgrade_settings
                .or(stream.http_settings)
                .unwrap_or_default();
            TransportKind::HttpUpgrade(HttpUpgradeOptions {
                host: http.host,
                path: http.path.unwrap_or_else(|| "/".to_string()),
            })
        }
        // Xray removed the old h2 transport in favour of XHTTP stream-one
        // over h2/h1 (transport/internet/http was deleted).
        "http" | "h2" => {
            let http = stream.http_settings.unwrap_or_default();
            TransportKind::Xhttp(HttpOptions {
                host: http.host,
                path: http.path.unwrap_or_else(|| "/".to_string()),
                mode: XhttpMode::StreamOne,
                extra: XhttpExtra::default(),
            })
        }
        "xhttp" => {
            let xhttp = stream.xhttp_settings.unwrap_or_default();
            // V10: `xhttpSettings.mode` is limited to the three negotiated
            // modes. `stream-one` is still produced by the legacy `http`/`h2`
            // network mapping below and stays a valid [`XhttpMode`].
            let mode = match xhttp.mode.as_deref() {
                None | Some("") | Some("auto") => XhttpMode::Auto,
                Some("packet-up") => XhttpMode::PacketUp,
                Some("stream-up") => XhttpMode::StreamUp,
                Some(mode) => {
                    return Err(invalid(
                        format!("{stream_path}.xhttpSettings.mode"),
                        format!(
                            "unsupported XHTTP mode {mode:?} \
                                 (expected auto, packet-up or stream-up)"
                        ),
                    ));
                }
            };
            let extra = match &xhttp.extra {
                Some(value) => {
                    XhttpExtra::from_json(value, &format!("{stream_path}.xhttpSettings.extra"))?
                }
                None => XhttpExtra::default(),
            };
            // Xray rejects these combinations outright; we keep the config
            // usable and only apply them where the transport supports them.
            if mode != XhttpMode::PacketUp {
                if extra.uplink_http_method == XhttpUplinkMethod::Get {
                    warnings.push(format!(
                        "{stream_path}.xhttpSettings.extra.uplinkHTTPMethod: \
                         GET is only used in packet-up mode"
                    ));
                }
                if matches!(
                    extra.uplink_data_placement,
                    XhttpDataPlacement::Header
                        | XhttpDataPlacement::Cookie
                        | XhttpDataPlacement::Query
                ) {
                    warnings.push(format!(
                        "{stream_path}.xhttpSettings.extra.uplinkDataPlacement: \
                         only used in packet-up mode"
                    ));
                }
            }
            TransportKind::Xhttp(HttpOptions {
                host: xhttp.host,
                path: xhttp.path.unwrap_or_else(|| "/".to_string()),
                mode,
                extra,
            })
        }
        "mkcp" | "kcp" => TransportKind::Mkcp(parse_mkcp_settings(
            stream.kcp_settings.unwrap_or_default(),
            &format!("{stream_path}.kcpSettings"),
        )?),
        other => {
            return Err(invalid(
                format!("{stream_path}.network"),
                format!("unsupported transport {other:?}"),
            ));
        }
    };

    let security = match stream.security.as_deref().unwrap_or("none") {
        "none" => SecurityKind::None,
        "tls" => SecurityKind::Tls(parse_tls_settings(
            stream.tls_settings.unwrap_or_default(),
            &format!("{stream_path}.tlsSettings"),
            warnings,
        )?),
        "reality" => SecurityKind::Reality(parse_reality_settings(
            stream.reality_settings,
            &format!("{stream_path}.realitySettings"),
        )?),
        "shadowtls" => SecurityKind::ShadowTls(parse_shadowtls_settings(
            stream.shadowtls_settings.unwrap_or_default(),
            &format!("{stream_path}.shadowtlsSettings"),
        )?),
        other => {
            return Err(invalid(
                format!("{stream_path}.security"),
                format!("unsupported security {other:?}"),
            ));
        }
    };

    let finalmask = parse_finalmask(
        stream.finalmask,
        &format!("{stream_path}.finalmask"),
        warnings,
    )?;
    let sockopt = merge_sockopt(raw.sockopt.as_ref(), stream.sockopt.as_ref());
    Ok((transport, security, finalmask, sockopt))
}

/// Parses `streamSettings.finalmask`.
///
/// TCP `header-custom` is the only mask that changes the wire bytes we send;
/// `fragment` is a client-side DPI trick, so it is accepted and skipped.
/// UDP masks stay with the mKCP transport (its legacy `kcpSettings` fields).
fn parse_finalmask(
    raw: Option<RawFinalMask>,
    path: &str,
    warnings: &mut Vec<String>,
) -> Result<FinalMask, ConfigError> {
    let Some(raw) = raw else {
        return Ok(FinalMask::default());
    };
    let mut tcp = Vec::with_capacity(raw.tcp.len());
    for (index, entry) in raw.tcp.into_iter().enumerate() {
        let entry_path = format!("{path}.tcp[{index}]");
        match entry.kind.as_deref().unwrap_or("") {
            "header-custom" => tcp.push(TcpMask::HeaderCustom(parse_header_custom(
                entry.settings,
                &format!("{entry_path}.settings"),
            )?)),
            "fragment" => {
                warnings.push(format!(
                    "{entry_path}: finalmask fragment is accepted but not applied"
                ));
                tcp.push(TcpMask::Fragment);
            }
            other => {
                return Err(invalid(
                    format!("{entry_path}.type"),
                    format!("unsupported finalmask TCP type {other:?}"),
                ));
            }
        }
    }
    if !raw.udp.is_empty() {
        warnings.push(format!(
            "{path}.udp: UDP masks are not applied to stream transports"
        ));
    }
    Ok(FinalMask { tcp })
}

fn parse_header_custom(settings: Value, path: &str) -> Result<HeaderCustomMask, ConfigError> {
    let object = match &settings {
        Value::Null => return Ok(HeaderCustomMask::default()),
        Value::Object(object) => object,
        _ => {
            return Err(invalid(path, "header-custom settings must be an object"));
        }
    };
    Ok(HeaderCustomMask {
        clients: parse_mask_sequences(object.get("clients"), &format!("{path}.clients"))?,
        servers: parse_mask_sequences(object.get("servers"), &format!("{path}.servers"))?,
        errors: parse_mask_sequences(object.get("errors"), &format!("{path}.errors"))?,
    })
}

fn parse_mask_sequences(
    value: Option<&Value>,
    path: &str,
) -> Result<Vec<MaskSequence>, ConfigError> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    if value.is_null() {
        return Ok(Vec::new());
    }
    let Some(sequences) = value.as_array() else {
        return Err(invalid(path, "expected an array of sequences"));
    };
    sequences
        .iter()
        .enumerate()
        .map(|(index, sequence)| {
            let sequence_path = format!("{path}[{index}]");
            let Some(items) = sequence.as_array() else {
                return Err(invalid(&sequence_path, "expected an array of header items"));
            };
            let items = items
                .iter()
                .enumerate()
                .map(|(item_index, item)| {
                    parse_mask_item(item, &format!("{sequence_path}[{item_index}]"))
                })
                .collect::<Result<Vec<_>, _>>()?;
            Ok(MaskSequence { items })
        })
        .collect()
}

fn parse_mask_item(value: &Value, path: &str) -> Result<MaskItem, ConfigError> {
    let Some(object) = value.as_object() else {
        return Err(invalid(path, "expected a header item object"));
    };
    let delay_ms = parse_u32_range(object.get("delay"), path, "delay", (0, 0))?;
    let rand = match object.get("rand") {
        None | Some(Value::Null) => 0,
        Some(value) => value
            .as_u64()
            .and_then(|value| u32::try_from(value).ok())
            .ok_or_else(|| {
                invalid(
                    format!("{path}.rand"),
                    "rand must be a non-negative integer",
                )
            })?,
    };
    let reuse = object
        .get("reuse")
        .and_then(Value::as_str)
        .filter(|name| !name.is_empty());
    let packet = object.get("packet").filter(|value| !value.is_null());
    if object.contains_key("transform") {
        return Err(invalid(
            format!("{path}.transform"),
            "finalmask transform expressions are not supported",
        ));
    }
    let kinds =
        usize::from(rand > 0) + usize::from(packet.is_some()) + usize::from(reuse.is_some());
    if kinds > 1 {
        return Err(invalid(
            path,
            "exactly one of packet, rand or reuse must be set",
        ));
    }
    let save = object
        .get("capture")
        .and_then(Value::as_str)
        .filter(|name| !name.is_empty())
        .map(str::to_string);
    for (field, name) in [("capture", save.as_deref()), ("reuse", reuse)] {
        if let Some(name) = name
            && !is_mask_var_name(name)
        {
            return Err(invalid(
                format!("{path}.{field}"),
                format!("invalid variable name {name:?}: expected [A-Za-z_][A-Za-z0-9_]*"),
            ));
        }
    }
    if kinds == 0 && save.is_some() {
        return Err(invalid(
            path,
            "capture requires one of packet, rand or reuse",
        ));
    }
    let kind = if rand > 0 {
        let (min, max) = parse_u8_range(object.get("randRange"), path, "randRange")?;
        MaskItemKind::Random {
            len: rand,
            min,
            max,
        }
    } else if let Some(packet) = packet {
        let packet_type = object.get("type").and_then(Value::as_str).unwrap_or("");
        MaskItemKind::Bytes(parse_mask_packet(packet, packet_type, path)?)
    } else if let Some(reuse) = reuse {
        MaskItemKind::Reuse(reuse.to_string())
    } else {
        MaskItemKind::Bytes(Vec::new())
    };
    Ok(MaskItem {
        delay_ms,
        kind,
        save,
    })
}

/// Xray's `customVarNamePattern`: variables are referenced by name later.
fn is_mask_var_name(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(first) if first.is_ascii_alphabetic() || first == '_' => {}
        _ => return false,
    }
    chars.all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
}

fn parse_mask_packet(value: &Value, kind: &str, path: &str) -> Result<Vec<u8>, ConfigError> {
    match kind {
        "" | "array" => {
            let Some(items) = value.as_array() else {
                return Err(invalid(
                    format!("{path}.packet"),
                    "array packet must be an array of bytes",
                ));
            };
            items
                .iter()
                .map(|item| {
                    item.as_u64()
                        .and_then(|byte| u8::try_from(byte).ok())
                        .ok_or_else(|| {
                            invalid(format!("{path}.packet"), "packet bytes must be in 0..=255")
                        })
                })
                .collect()
        }
        "str" => value
            .as_str()
            .map(|text| text.as_bytes().to_vec())
            .ok_or_else(|| invalid(format!("{path}.packet"), "str packet must be a string")),
        "hex" => {
            let text = value
                .as_str()
                .ok_or_else(|| invalid(format!("{path}.packet"), "hex packet must be a string"))?;
            decode_hex(text).ok_or_else(|| {
                invalid(
                    format!("{path}.packet"),
                    "hex packet must contain an even number of hex digits",
                )
            })
        }
        "base64" => {
            let text = value.as_str().ok_or_else(|| {
                invalid(format!("{path}.packet"), "base64 packet must be a string")
            })?;
            base64::engine::general_purpose::STANDARD
                .decode(text)
                .map_err(|error| {
                    invalid(
                        format!("{path}.packet"),
                        format!("invalid base64 packet: {error}"),
                    )
                })
        }
        other => Err(invalid(
            format!("{path}.type"),
            format!("unsupported finalmask packet type {other:?}"),
        )),
    }
}

/// Parses Xray's `Int32Range` (`7` or `"1-4"`) as an unsigned millisecond
/// range, ordered and clamped at zero.
fn parse_u32_range(
    value: Option<&Value>,
    path: &str,
    field: &str,
    default: (u32, u32),
) -> Result<(u32, u32), ConfigError> {
    let Some(value) = value else {
        return Ok(default);
    };
    let (left, right) = match value {
        Value::Number(number) => {
            let number = number.as_i64().ok_or_else(|| {
                invalid(
                    format!("{path}.{field}"),
                    "expected an integer or \"from-to\"",
                )
            })?;
            (number, number)
        }
        Value::String(text) => parse_i64_range(text).ok_or_else(|| {
            invalid(
                format!("{path}.{field}"),
                "expected an integer or \"from-to\"",
            )
        })?,
        _ => {
            return Err(invalid(
                format!("{path}.{field}"),
                "expected an integer or \"from-to\"",
            ));
        }
    };
    let (low, high) = if left <= right {
        (left, right)
    } else {
        (right, left)
    };
    Ok((
        u32::try_from(low.max(0)).unwrap_or(u32::MAX),
        u32::try_from(high.max(0)).unwrap_or(u32::MAX),
    ))
}

fn parse_u8_range(value: Option<&Value>, path: &str, field: &str) -> Result<(u8, u8), ConfigError> {
    let (min, max) = parse_u32_range(value, path, field, (0, 255))?;
    if max > 255 {
        return Err(invalid(
            format!("{path}.{field}"),
            "randRange must be within 0..=255",
        ));
    }
    Ok((min as u8, max as u8))
}

/// Parses `"1-2"`, `"-1-2"` or a plain integer into a signed range.
fn parse_i64_range(text: &str) -> Option<(i64, i64)> {
    if let Ok(value) = text.parse::<i64>() {
        return Some((value, value));
    }
    if text.is_empty() {
        return Some((0, 0));
    }
    let (left, right) = if let Some(rest) = text.strip_prefix('-') {
        let (first, second) = rest.split_once('-')?;
        (format!("-{first}"), second.to_string())
    } else {
        let (first, second) = text.split_once('-')?;
        (first.to_string(), second.to_string())
    };
    Some((left.parse().ok()?, right.parse().ok()?))
}

/// Parses `kcpSettings`; absent fields keep Xray's defaults.
fn parse_mkcp_settings(raw: RawKcpSettings, path: &str) -> Result<MkcpOptions, ConfigError> {
    let defaults = MkcpOptions::default();
    let mtu = match raw.mtu {
        None => defaults.mtu,
        Some(value) => u16::try_from(value)
            .ok()
            .filter(|mtu| *mtu >= 50)
            .ok_or_else(|| invalid(format!("{path}.mtu"), "MTU must be in 50..=65535"))?,
    };
    let tti = raw.tti.unwrap_or(defaults.tti);
    if !(10..=5000).contains(&tti) {
        return Err(invalid(
            format!("{path}.tti"),
            "tti must be in 10..=5000 milliseconds",
        ));
    }
    let header = match raw.header.and_then(|header| header.kind) {
        None => MkcpHeader::None,
        Some(name) => MkcpHeader::parse(&name).ok_or_else(|| {
            invalid(
                format!("{path}.header.type"),
                format!("unsupported mKCP header {name:?}"),
            )
        })?,
    };
    Ok(MkcpOptions {
        mtu,
        tti,
        uplink_capacity: raw.uplink_capacity.unwrap_or(defaults.uplink_capacity),
        downlink_capacity: raw.downlink_capacity.unwrap_or(defaults.downlink_capacity),
        congestion: raw.congestion.unwrap_or(defaults.congestion),
        read_buffer_size: kcp_buffer_size(
            raw.read_buffer_size,
            defaults.read_buffer_size,
            path,
            "readBufferSize",
        )?,
        write_buffer_size: kcp_buffer_size(
            raw.write_buffer_size,
            defaults.write_buffer_size,
            path,
            "writeBufferSize",
        )?,
        header,
        seed: raw.seed.map(SecretString::new),
    })
}

/// Largest accepted mKCP read/write buffer, in MiB.
///
/// The transport turns the value into a segment queue and clamps that queue to
/// a few thousand entries, so anything beyond 1 GiB only reserves memory that
/// can never be used.
const MAX_KCP_BUFFER_MIB: u32 = 1024;

/// Validates one mKCP buffer size (MiB): zero disables the queue and huge
/// values pin memory, so both are rejected at parse time.
fn kcp_buffer_size(
    value: Option<u32>,
    default: u32,
    path: &str,
    field: &str,
) -> Result<u32, ConfigError> {
    let value = value.unwrap_or(default);
    if !(1..=MAX_KCP_BUFFER_MIB).contains(&value) {
        return Err(invalid(
            format!("{path}.{field}"),
            format!("buffer size must be in 1..={MAX_KCP_BUFFER_MIB} MiB"),
        ));
    }
    Ok(value)
}

fn parse_tls_settings(
    raw: RawTlsSettings,
    path: &str,
    warnings: &mut Vec<String>,
) -> Result<TlsOptions, ConfigError> {
    let min_version = match raw.min_version.as_deref() {
        None | Some("1.3") => TlsVersion::Tls13,
        Some("1.2") => TlsVersion::Tls12,
        Some(other) => {
            return Err(invalid(
                format!("{path}.minVersion"),
                format!("unsupported TLS version {other:?}; only 1.2 and 1.3 are accepted"),
            ));
        }
    };
    if raw.allow_insecure {
        // V15: allowed, but the UI must show a red warning.
        warnings.push(format!(
            "{path}.allowInsecure: TLS certificate verification is disabled"
        ));
    }
    Ok(TlsOptions {
        server_name: raw.server_name,
        alpn: raw.alpn.into_iter().map(String::into_bytes).collect(),
        allow_insecure: raw.allow_insecure,
        min_version,
        fingerprint: raw.fingerprint,
    })
}

fn parse_reality_settings(
    raw: Option<RawRealitySettings>,
    path: &str,
) -> Result<RealityOptions, ConfigError> {
    let raw =
        raw.ok_or_else(|| invalid(path, "realitySettings is required when security=reality"))?;

    let key = raw
        .public_key
        .ok_or_else(|| invalid(format!("{path}.publicKey"), "missing X25519 public key"))?;
    let decoded = decode_base64url(&key).map_err(|_| {
        invalid(
            format!("{path}.publicKey"),
            "expected a base64url-encoded X25519 key",
        )
    })?;
    let public_key: [u8; 32] = decoded.try_into().map_err(|decoded: Vec<u8>| {
        invalid(
            format!("{path}.publicKey"),
            format!(
                "expected 32-byte X25519 key (base64url), got {} bytes",
                decoded.len()
            ),
        )
    })?;

    let short_id = match raw.short_id {
        None => Vec::new(),
        Some(value) if value.is_empty() => Vec::new(),
        Some(value) => decode_hex(&value)
            .ok_or_else(|| invalid(format!("{path}.shortId"), "expected a hex string"))?,
    };
    if short_id.len() > 8 {
        return Err(invalid(
            format!("{path}.shortId"),
            format!(
                "expected at most 8 bytes (16 hex chars), got {} bytes",
                short_id.len()
            ),
        ));
    }

    let mldsa65_verify = match raw.mldsa65_verify {
        None => None,
        Some(value) => {
            let decoded = decode_base64url(&value).map_err(|_| {
                invalid(
                    format!("{path}.mldsa65Verify"),
                    "expected a base64url-encoded ML-DSA-65 public key",
                )
            })?;
            if decoded.len() != MLDSA65_PUBLIC_KEY_LEN {
                return Err(invalid(
                    format!("{path}.mldsa65Verify"),
                    format!(
                        "expected a {MLDSA65_PUBLIC_KEY_LEN}-byte ML-DSA-65 public key, got {} bytes",
                        decoded.len()
                    ),
                ));
            }
            Some(decoded)
        }
    };

    Ok(RealityOptions {
        server_name: raw.server_name,
        public_key,
        short_id,
        fingerprint: raw.fingerprint,
        spider_x: raw.spider_x,
        mldsa65_verify,
        reality_timeout: match raw.reality_timeout {
            None => None,
            Some(0) => {
                return Err(invalid(
                    format!("{path}.realityTimeout"),
                    "realityTimeout must be positive".to_string(),
                ));
            }
            Some(seconds) => Some(Duration::from_secs(seconds)),
        },
    })
}

/// Parses `shadowtlsSettings`; absent fields keep the v3 defaults.
fn parse_shadowtls_settings(
    raw: RawShadowTlsSettings,
    path: &str,
) -> Result<ShadowTlsOptions, ConfigError> {
    let password = raw.password.unwrap_or_default();
    if password.is_empty() {
        return Err(invalid(
            format!("{path}.password"),
            "password must not be empty",
        ));
    }
    let version = raw.version.unwrap_or(3);
    if version != 3 {
        return Err(invalid(
            format!("{path}.version"),
            format!("unsupported ShadowTLS version {version}; only v3 is implemented"),
        ));
    }
    Ok(ShadowTlsOptions {
        server_name: raw.server_name,
        password: SecretString::new(password),
        version,
    })
}

fn parse_mux(raw: Option<&RawMux>, path: &str) -> Result<MuxConfig, ConfigError> {
    let raw = raw.cloned().unwrap_or_default();
    // `concurrency` is the number of streams per connection: zero would stall
    // the mux pool. `xudpConcurrency` keeps Xray's meaning of 0 = use
    // `concurrency`, so only the main field is range-checked this way.
    if let Some(concurrency) = raw.concurrency.filter(|value| *value == 0) {
        return Err(invalid(
            format!("{path}.mux.concurrency"),
            format!("concurrency must be in 1..=65535, got {concurrency}"),
        ));
    }
    let xudp_proxy_udp443 = match raw.xudp_proxy_udp443.as_deref() {
        // SvWin keeps QUIC working by default; Xray treats an absent value as
        // "reject".
        None | Some("") | Some("allow") => Udp443Policy::Allow,
        Some("reject") => Udp443Policy::Reject,
        Some("skip") => Udp443Policy::Skip,
        Some(other) => {
            return Err(invalid(
                format!("{path}.mux.xudpProxyUDP443"),
                format!("unknown xudpProxyUDP443 {other:?}; expected reject, allow or skip"),
            ));
        }
    };
    Ok(MuxConfig {
        enabled: raw.enabled.unwrap_or(false),
        concurrency: raw.concurrency,
        xudp_concurrency: raw.xudp_concurrency,
        xudp_proxy_udp443,
    })
}

fn parse_preconnect_mode(value: &str, field: &str) -> Result<PreconnectMode, ConfigError> {
    PreconnectMode::parse(value).ok_or_else(|| {
        invalid(
            field.to_string(),
            format!("unknown preconnect mode {value:?}; expected auto, on or off"),
        )
    })
}

fn parse_preconnect(
    raw: Option<&RawPreconnect>,
    path: &str,
) -> Result<PreconnectConfig, ConfigError> {
    let Some(raw) = raw else {
        return Ok(PreconnectConfig::default());
    };
    let (mode_text, mode_field, enabled, connections, ttl_seconds) = match raw {
        RawPreconnect::Text(text) => (
            Some(text.as_str()),
            format!("{path}.preconnect"),
            None,
            None,
            None,
        ),
        RawPreconnect::Object(object) => (
            object.mode.as_deref(),
            format!("{path}.preconnect.mode"),
            object.enabled,
            object.connections,
            object.ttl_seconds,
        ),
    };
    if connections == Some(0) {
        return Err(invalid(
            format!("{path}.preconnect.connections"),
            "connections must be at least 1".to_string(),
        ));
    }
    if ttl_seconds == Some(0) {
        return Err(invalid(
            format!("{path}.preconnect.ttlSeconds"),
            "ttlSeconds must be positive".to_string(),
        ));
    }
    // No mode specified (absent field, or object with only sizing) is the
    // default `auto`. The legacy boolean still maps true->on, false->off;
    // an explicit tri-state spelling wins when both are present.
    let mode = if let Some(text) = mode_text {
        parse_preconnect_mode(text, &mode_field)?
    } else {
        match enabled {
            Some(true) => PreconnectMode::On,
            Some(false) => PreconnectMode::Off,
            None => PreconnectMode::Auto,
        }
    };
    Ok(PreconnectConfig {
        mode,
        connections,
        ttl_seconds,
    })
}

fn merge_sockopt(outbound: Option<&RawSockopt>, stream: Option<&RawSockopt>) -> SockOpt {
    let mut merged = SockOpt::default();
    for source in [outbound, stream].into_iter().flatten() {
        merged.mark = source.mark.or(merged.mark);
        merged.tcp_no_delay = source.tcp_no_delay.or(merged.tcp_no_delay);
        merged.tcp_fast_open = source.tcp_fast_open.or(merged.tcp_fast_open);
        merged.domain_strategy = source.domain_strategy.clone().or(merged.domain_strategy);
        merged.happy_eyeballs = source.happy_eyeballs.clone().or(merged.happy_eyeballs);
        merged.dial_timeout = source
            .dial_timeout
            .filter(|seconds| *seconds > 0)
            .map(Duration::from_secs)
            .or(merged.dial_timeout);
    }
    merged
}

fn parse_vless(
    raw: &RawOutbound,
    path: &str,
    parts: OutboundParts,
    warnings: &mut Vec<String>,
) -> Result<OutboundConfig, ConfigError> {
    let settings_path = format!("{path}.settings");
    let settings = as_object(raw.settings, &settings_path)?;
    warn_unknown_fields(settings, &settings_path, &["vnext"], warnings);

    let server = first_array_item(settings, "vnext", &settings_path, warnings)?;
    let server_path = format!("{settings_path}.vnext[0]");
    let server = as_object(server, &server_path)?;
    let endpoint = parse_endpoint(server, &server_path)?;

    let user = first_array_item(server, "users", &server_path, warnings)?;
    let user_path = format!("{server_path}.users[0]");
    let user = as_object(user, &user_path)?;

    let id = required_str(user, &user_path, "id")?;
    let uuid =
        Uuid::parse_str(&id).map_err(|_| invalid(format!("{user_path}.id"), "expected a UUID"))?;

    let flow = match optional_str(user, &user_path, "flow")?.as_deref() {
        None | Some("") | Some("none") => None,
        Some("xtls-rprx-vision") => Some(Flow::XtlsRprxVision),
        Some(other) => {
            return Err(invalid(
                format!("{user_path}.flow"),
                format!("unsupported flow {other:?}"),
            ));
        }
    };

    let encryption = match optional_str(user, &user_path, "encryption")? {
        None => None,
        // `parse` accepts "none" and "" as no encryption, so a present but
        // blank value is not an error even though Xray rejects it.
        Some(value) => VlessEncryption::parse(&value)
            .map_err(|error| invalid(format!("{user_path}.encryption"), error.to_string()))?,
    };

    let mut base = parts.into_base(endpoint);
    validate_stream(&mut base, &format!("{path}.streamSettings"), warnings)?;

    // V5: Vision requires TCP and TLS/REALITY.
    if flow == Some(Flow::XtlsRprxVision)
        && (!matches!(&base.transport, TransportKind::Tcp)
            || !matches!(
                &base.security,
                SecurityKind::Tls(_) | SecurityKind::Reality(_)
            ))
    {
        return Err(ConfigError::Incompatible {
            path: format!("{user_path}.flow"),
            message: "xtls-rprx-vision requires network=tcp and security=tls|reality".to_string(),
        });
    }

    Ok(OutboundConfig::Vless {
        base,
        uuid,
        flow,
        encryption,
    })
}

fn parse_vmess(
    raw: &RawOutbound,
    path: &str,
    parts: OutboundParts,
    warnings: &mut Vec<String>,
) -> Result<OutboundConfig, ConfigError> {
    let settings_path = format!("{path}.settings");
    let settings = as_object(raw.settings, &settings_path)?;
    warn_unknown_fields(settings, &settings_path, &["vnext"], warnings);

    let server = first_array_item(settings, "vnext", &settings_path, warnings)?;
    let server_path = format!("{settings_path}.vnext[0]");
    let server = as_object(server, &server_path)?;
    let endpoint = parse_endpoint(server, &server_path)?;

    let user = first_array_item(server, "users", &server_path, warnings)?;
    let user_path = format!("{server_path}.users[0]");
    let user = as_object(user, &user_path)?;

    let id = required_str(user, &user_path, "id")?;
    let uuid =
        Uuid::parse_str(&id).map_err(|_| invalid(format!("{user_path}.id"), "expected a UUID"))?;
    // `alterId` is ignored in AEAD mode (design §2.5).
    let alter_id = optional_u32(user, &user_path, "alterId")?.unwrap_or(0);
    if alter_id > 0 {
        warnings.push(format!(
            "{user_path}.alterId: {alter_id} is ignored in AEAD mode"
        ));
    }
    let cipher = match optional_str(user, &user_path, "security")? {
        None => VmessCipher::Auto,
        Some(value) => VmessCipher::parse(&value).ok_or_else(|| {
            invalid(
                format!("{user_path}.security"),
                format!("unsupported cipher {value:?}"),
            )
        })?,
    };

    let mut base = parts.into_base(endpoint);
    validate_stream(&mut base, &format!("{path}.streamSettings"), warnings)?;
    Ok(OutboundConfig::Vmess {
        base,
        uuid,
        alter_id,
        cipher,
    })
}

fn parse_trojan(
    raw: &RawOutbound,
    path: &str,
    parts: OutboundParts,
    warnings: &mut Vec<String>,
) -> Result<OutboundConfig, ConfigError> {
    let settings_path = format!("{path}.settings");
    let settings = as_object(raw.settings, &settings_path)?;
    warn_unknown_fields(settings, &settings_path, &["servers"], warnings);

    let server = first_array_item(settings, "servers", &settings_path, warnings)?;
    let server_path = format!("{settings_path}.servers[0]");
    let server = as_object(server, &server_path)?;
    let endpoint = parse_endpoint(server, &server_path)?;
    let password = required_str(server, &server_path, "password")?;

    let mut base = parts.into_base(endpoint);
    validate_stream(&mut base, &format!("{path}.streamSettings"), warnings)?;
    Ok(OutboundConfig::Trojan {
        base,
        password: SecretString::new(password),
    })
}

fn parse_anytls(
    raw: &RawOutbound,
    path: &str,
    parts: OutboundParts,
    warnings: &mut Vec<String>,
) -> Result<OutboundConfig, ConfigError> {
    let settings_path = format!("{path}.settings");
    let settings = as_object(raw.settings, &settings_path)?;
    warn_unknown_fields(settings, &settings_path, &["servers"], warnings);

    let server = first_array_item(settings, "servers", &settings_path, warnings)?;
    let server_path = format!("{settings_path}.servers[0]");
    let server = as_object(server, &server_path)?;
    let endpoint = parse_endpoint(server, &server_path)?;
    let password = required_str(server, &server_path, "password")?;
    if password.is_empty() {
        return Err(invalid(
            format!("{server_path}.password"),
            "password must not be empty",
        ));
    }

    let mut base = parts.into_base(endpoint);
    validate_stream(&mut base, &format!("{path}.streamSettings"), warnings)?;
    require_tls(&base, &format!("{path}.streamSettings.security"), "anytls")?;
    if !matches!(base.transport, TransportKind::Tcp) {
        return Err(ConfigError::Incompatible {
            path: format!("{path}.streamSettings.network"),
            message: "anytls runs over TLS on TCP".to_string(),
        });
    }
    Ok(OutboundConfig::AnyTls {
        base,
        password: SecretString::new(password),
    })
}

fn parse_naive(
    raw: &RawOutbound,
    path: &str,
    parts: OutboundParts,
    warnings: &mut Vec<String>,
) -> Result<OutboundConfig, ConfigError> {
    let settings_path = format!("{path}.settings");
    let settings = as_object(raw.settings, &settings_path)?;
    warn_unknown_fields(settings, &settings_path, &["servers"], warnings);

    let server = first_array_item(settings, "servers", &settings_path, warnings)?;
    let server_path = format!("{settings_path}.servers[0]");
    let server = as_object(server, &server_path)?;
    let endpoint = parse_endpoint(server, &server_path)?;
    let username = required_str(server, &server_path, "username")?;
    let password = required_str(server, &server_path, "password")?;
    if password.is_empty() {
        return Err(invalid(
            format!("{server_path}.password"),
            "password must not be empty",
        ));
    }

    let mut base = parts.into_base(endpoint);
    validate_stream(&mut base, &format!("{path}.streamSettings"), warnings)?;
    require_tls(&base, &format!("{path}.streamSettings.security"), "naive")?;
    if !matches!(base.transport, TransportKind::Tcp) {
        return Err(ConfigError::Incompatible {
            path: format!("{path}.streamSettings.network"),
            message: "naive runs over h2 on TLS over TCP".to_string(),
        });
    }
    Ok(OutboundConfig::Naive {
        base,
        username: SecretString::new(username),
        password: SecretString::new(password),
    })
}

/// Parses a TUIC v5 outbound (design §3.7).
///
/// TUIC carries its own QUIC transport, so `streamSettings.network` must stay
/// `tcp`; only the TLS block is meaningful and is required (the QUIC handshake
/// is TLS 1.3). The subscription converters emit exactly this shape for Clash
/// `type: tuic` proxies. Design V13 forbids `streamSettings` for QUIC
/// protocols, but Xray-JSON has nowhere else to carry TLS options
/// (`serverName`, ALPN, `allowInsecure`), so the TLS block is accepted and
/// validated instead of rejected; `network` is still restricted to `tcp`.
fn parse_tuic(
    raw: &RawOutbound,
    path: &str,
    tag: String,
    warnings: &mut Vec<String>,
) -> Result<OutboundConfig, ConfigError> {
    let parts = parse_outbound_parts(raw, path, tag, warnings)?;
    let settings_path = format!("{path}.settings");
    let settings = as_object(raw.settings, &settings_path)?;
    warn_unknown_fields(
        settings,
        &settings_path,
        &[
            "address",
            "port",
            "uuid",
            "password",
            "congestion_control",
            "udp_relay_mode",
        ],
        warnings,
    );

    let endpoint = parse_endpoint(settings, &settings_path)?;
    let uuid_text = required_str(settings, &settings_path, "uuid")?;
    let uuid = Uuid::parse_str(&uuid_text)
        .map_err(|_| invalid(format!("{settings_path}.uuid"), "expected a UUID"))?;
    let password = required_str(settings, &settings_path, "password")?;
    if password.is_empty() {
        return Err(invalid(
            format!("{settings_path}.password"),
            "password must not be empty",
        ));
    }

    let congestion = match optional_str(settings, &settings_path, "congestion_control")?.as_deref()
    {
        None | Some("") | Some("cubic") => Congestion::Cubic,
        Some("new_reno") => Congestion::NewReno,
        Some("bbr") => Congestion::Bbr,
        Some(other) => {
            return Err(invalid(
                format!("{settings_path}.congestion_control"),
                format!("unsupported congestion control {other:?}"),
            ));
        }
    };
    let udp_relay_mode = match optional_str(settings, &settings_path, "udp_relay_mode")?.as_deref()
    {
        None | Some("") | Some("native") => UdpRelayMode::Native,
        Some("quic") => UdpRelayMode::Quic,
        Some(other) => {
            return Err(invalid(
                format!("{settings_path}.udp_relay_mode"),
                format!("unsupported UDP relay mode {other:?}"),
            ));
        }
    };

    let mut base = parts.into_base(endpoint.clone());
    // V7 and friends: an IP endpoint without serverName is accepted with a
    // warning; the IP is used as the certificate name.
    validate_stream(&mut base, &format!("{path}.streamSettings"), warnings)?;
    if !matches!(base.transport, TransportKind::Tcp) {
        return Err(ConfigError::Incompatible {
            path: format!("{path}.streamSettings.network"),
            message: "tuic runs on its own QUIC transport".to_string(),
        });
    }
    // V14: QUIC multiplexes streams itself, so Xray-style mux is ignored.
    if base.mux.enabled {
        warnings.push(format!(
            "{path}.mux: ignored for tuic (QUIC multiplexes streams)"
        ));
    }
    if base.sockopt != SockOpt::default() {
        warnings.push(format!(
            "{path}: sockopt is not applied to the tuic transport yet"
        ));
    }
    let SecurityKind::Tls(tls) = base.security else {
        return Err(ConfigError::Incompatible {
            path: format!("{path}.streamSettings.security"),
            message: "tuic requires TLS".to_string(),
        });
    };

    Ok(OutboundConfig::Tuic {
        tag: base.tag,
        endpoint,
        uuid,
        password: SecretString::new(password),
        congestion,
        udp_relay_mode,
        tls,
    })
}

/// Rejects protocols that only work inside TLS when the stream has no TLS.
fn require_tls(base: &OutboundBase, path: &str, protocol: &str) -> Result<(), ConfigError> {
    if matches!(base.security, SecurityKind::Tls(_)) {
        Ok(())
    } else {
        Err(ConfigError::Incompatible {
            path: path.to_string(),
            message: format!("{protocol} requires TLS"),
        })
    }
}

fn parse_shadowsocks(
    raw: &RawOutbound,
    path: &str,
    tag: String,
    warnings: &mut Vec<String>,
) -> Result<OutboundConfig, ConfigError> {
    warn_stream_ignored(raw, path, "shadowsocks", warnings);

    let settings_path = format!("{path}.settings");
    let settings = as_object(raw.settings, &settings_path)?;
    warn_unknown_fields(settings, &settings_path, &["servers"], warnings);

    let server = first_array_item(settings, "servers", &settings_path, warnings)?;
    let server_path = format!("{settings_path}.servers[0]");
    let server = as_object(server, &server_path)?;
    let endpoint = parse_endpoint(server, &server_path)?;

    let method_name = required_str(server, &server_path, "method")?;
    let method = SsMethod::parse(&method_name).ok_or_else(|| {
        invalid(
            format!("{server_path}.method"),
            format!("unsupported cipher {method_name:?}"),
        )
    })?;
    let password = required_str(server, &server_path, "password")?;
    if password.is_empty() {
        return Err(invalid(
            format!("{server_path}.password"),
            "password must not be empty",
        ));
    }
    let plugin =
        optional_str(server, &server_path, "plugin")?.map(|value| match value.split_once(';') {
            Some((name, options)) => SsPlugin {
                name: name.to_string(),
                options: Some(options.to_string()),
            },
            None => SsPlugin {
                name: value,
                options: None,
            },
        });
    // Xray's `uot` is the closest UDP switch in the MVP; default is false.
    let udp = optional_bool(server, &server_path, "uot")?.unwrap_or(false);

    Ok(OutboundConfig::Shadowsocks {
        tag,
        endpoint,
        method,
        password: SecretString::new(password),
        plugin,
        udp,
        mux: parse_mux(raw.mux.as_ref(), path)?,
    })
}

fn parse_wireguard(
    raw: &RawOutbound,
    path: &str,
    tag: String,
    warnings: &mut Vec<String>,
) -> Result<OutboundConfig, ConfigError> {
    warn_stream_ignored(raw, path, "wireguard", warnings);

    let settings_path = format!("{path}.settings");
    let settings = as_object(raw.settings, &settings_path)?;
    warn_unknown_fields(
        settings,
        &settings_path,
        &[
            "secretKey",
            "address",
            "peers",
            "mtu",
            "workers",
            "reserved",
            "domainStrategy",
        ],
        warnings,
    );

    // V12: WireGuard keys are 32-byte base64 values.
    let private_key = required_str(settings, &settings_path, "secretKey")?;
    validate_wg_key(&private_key, &format!("{settings_path}.secretKey"))?;
    let private_key = SecretString::new(private_key);
    let mtu = match optional_u64(settings, &settings_path, "mtu")? {
        None => 1420,
        Some(value) => u16::try_from(value)
            .map_err(|_| invalid(format!("{settings_path}.mtu"), "MTU must fit into u16"))?,
    };
    let peers = match settings.get("peers").filter(|value| !value.is_null()) {
        None => Vec::new(),
        Some(Value::Array(items)) => {
            let mut peers = Vec::with_capacity(items.len());
            for (index, item) in items.iter().enumerate() {
                let peer_path = format!("{settings_path}.peers[{index}]");
                let peer = as_object(item, &peer_path)?;
                let public_key = required_str(peer, &peer_path, "publicKey")?;
                validate_wg_key(&public_key, &format!("{peer_path}.publicKey"))?;
                let endpoint = optional_str(peer, &peer_path, "endpoint")?
                    .filter(|endpoint| !endpoint.trim().is_empty())
                    .ok_or_else(|| {
                        invalid(format!("{peer_path}.endpoint"), "endpoint is required")
                    })?;
                peers.push(WgPeer {
                    public_key,
                    endpoint: Some(endpoint),
                    allowed_ips: string_array(peer, &peer_path, "allowedIPs")?,
                    keep_alive: optional_u16(peer, &peer_path, "keepAlive")?,
                });
            }
            peers
        }
        Some(_) => {
            return Err(invalid(
                format!("{settings_path}.peers"),
                "expected an array",
            ));
        }
    };
    if peers.is_empty() {
        return Err(invalid(
            format!("{settings_path}.peers"),
            "at least one peer is required",
        ));
    }

    Ok(OutboundConfig::WireGuard {
        tag,
        private_key,
        peers,
        mtu,
    })
}

/// Checks that need the whole outbound in view (V6-V10).
///
/// TODO validation rules not in scope yet: V14 (mux compatibility; TUIC
/// currently downgrades it to a warning). V11 is partially covered by the
/// Shadowsocks cipher/password checks. V13 (Hysteria2/TUIC forbid
/// `streamSettings`) is deliberately relaxed for TUIC: TLS options can only
/// live there, see [`parse_tuic`].
fn validate_stream(
    base: &mut OutboundBase,
    stream_path: &str,
    warnings: &mut Vec<String>,
) -> Result<(), ConfigError> {
    // V8: WS paths are absolute and Host falls back to the endpoint host.
    if let TransportKind::Ws(ws) = &mut base.transport {
        if ws.path.is_empty() || !ws.path.starts_with('/') {
            return Err(ConfigError::InvalidField {
                path: format!("{stream_path}.wsSettings.path"),
                message: "path must start with '/'".to_string(),
            });
        }
        if ws.host.is_none() {
            ws.host = Some(base.endpoint.host.clone());
        }
    }

    // V9: gRPC needs a service name to address the h2 path.
    if let TransportKind::Grpc(grpc) = &base.transport
        && grpc.service_name.is_empty()
    {
        return Err(ConfigError::InvalidField {
            path: format!("{stream_path}.grpcSettings.serviceName"),
            message: "serviceName must not be empty".to_string(),
        });
    }

    // mKCP is a UDP transport with its own encryption: TLS/REALITY on top of it
    // would be a second, unsupported layer.
    if matches!(&base.transport, TransportKind::Mkcp(_))
        && !matches!(base.security, SecurityKind::None)
    {
        return Err(ConfigError::Incompatible {
            path: format!("{stream_path}.security"),
            message: "mKCP carries its own encryption; security must be none".to_string(),
        });
    }

    // V6: REALITY is a TLS layer over a TCP-based stream. Xray allows it on
    // RAW (TCP), XHTTP and gRPC only (infra/conf/transport_internet.go); WS
    // and HTTPUpgrade negotiate their own HTTP version inside the TLS session
    // and are rejected instead of failing at the first request.
    if matches!(&base.security, SecurityKind::Reality(_))
        && !matches!(
            &base.transport,
            TransportKind::Tcp | TransportKind::Xhttp(_) | TransportKind::Grpc(_)
        )
    {
        return Err(ConfigError::Incompatible {
            path: format!("{stream_path}.network"),
            message: "REALITY only supports TCP, XHTTP and gRPC".to_string(),
        });
    }

    // ShadowTLS v3 is a TLS-like layer over TCP and needs a camouflage SNI.
    if let SecurityKind::ShadowTls(shadow) = &base.security {
        if !matches!(&base.transport, TransportKind::Tcp) {
            return Err(ConfigError::Incompatible {
                path: format!("{stream_path}.network"),
                message: "ShadowTLS v3 runs over TCP".to_string(),
            });
        }
        let endpoint_is_ip = base.endpoint.host.parse::<IpAddr>().is_ok();
        if shadow
            .server_name
            .as_deref()
            .map(str::is_empty)
            .unwrap_or(true)
            && endpoint_is_ip
        {
            return Err(ConfigError::InvalidField {
                path: format!("{stream_path}.shadowtlsSettings.serverName"),
                message: "ShadowTLS needs a camouflage SNI: serverName or a domain endpoint"
                    .to_string(),
            });
        }
    }

    if let SecurityKind::Tls(tls) = &base.security {
        // V7: serverName, or a domain endpoint to fall back to. An IP
        // endpoint without serverName is accepted: the IP becomes the
        // certificate name (rustls sends no SNI for it), which works for
        // servers with an IP SAN but is weaker than a real name.
        let endpoint_is_ip = base.endpoint.host.parse::<IpAddr>().is_ok();
        if tls
            .server_name
            .as_deref()
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .is_none()
            && endpoint_is_ip
        {
            warnings.push(format!(
                "{stream_path}.tlsSettings.serverName: empty for IP endpoint {}: the IP is used as the certificate name and no SNI is sent",
                base.endpoint.host
            ));
        }
        // V7: gRPC needs an explicit h2 ALPN list; WS/HTTPUpgrade default to
        // HTTP/1.1 in the factory.
        if matches!(&base.transport, TransportKind::Grpc(_)) && tls.alpn.is_empty() {
            return Err(ConfigError::InvalidField {
                path: format!("{stream_path}.tlsSettings.alpn"),
                message: "ALPN must not be empty for h2/grpc".to_string(),
            });
        }
    }
    Ok(())
}

fn parse_routing(
    value: Option<&Value>,
    warnings: &mut Vec<String>,
) -> Result<RoutingConfig, ConfigError> {
    let Some(value) = value.filter(|value| !value.is_null()) else {
        return Ok(RoutingConfig::default());
    };
    let object = as_object(value, "routing")?;
    warn_unknown_fields(
        object,
        "routing",
        &["rules", "domainStrategy", "domainMatcher", "balancers"],
        warnings,
    );
    let rules = match object.get("rules").filter(|value| !value.is_null()) {
        None => Vec::new(),
        Some(Value::Array(items)) => {
            let mut rules = Vec::with_capacity(items.len());
            for (index, item) in items.iter().enumerate() {
                if let Some(rule) = parse_routing_rule(item, index, warnings)? {
                    rules.push(rule);
                }
            }
            rules
        }
        Some(_) => return Err(invalid("routing.rules", "expected an array")),
    };
    let domain_strategy = optional_str(object, "routing", "domainStrategy")?;
    Ok(RoutingConfig {
        rules,
        domain_strategy,
    })
}

/// Parses the optional `geo` object: local paths of `geoip.dat`/`geosite.dat`.
fn parse_geo(value: Option<&Value>, warnings: &mut Vec<String>) -> Result<GeoConfig, ConfigError> {
    let Some(value) = value.filter(|value| !value.is_null()) else {
        return Ok(GeoConfig::default());
    };
    let object = as_object(value, "geo")?;
    warn_unknown_fields(object, "geo", &["geoip", "geosite"], warnings);
    let non_empty = |field: &str| -> Result<Option<String>, ConfigError> {
        Ok(optional_str(object, "geo", field)?.filter(|path| !path.trim().is_empty()))
    };
    Ok(GeoConfig {
        geoip: non_empty("geoip")?,
        geosite: non_empty("geosite")?,
    })
}

/// Parses one `routing.rules[i]` entry.
///
/// Rules without an `outboundTag` (balancer-only rules) cannot be routed by
/// the MVP and are dropped with a warning.
fn parse_routing_rule(
    value: &Value,
    index: usize,
    warnings: &mut Vec<String>,
) -> Result<Option<RoutingRuleConfig>, ConfigError> {
    let path = format!("routing.rules[{index}]");
    let object = as_object(value, &path)?;
    warn_unknown_fields(
        object,
        &path,
        &[
            "type",
            "domain",
            "ip",
            "port",
            "network",
            "protocol",
            "ruleTag",
            "outboundTag",
        ],
        warnings,
    );
    let outbound_tag = optional_str(object, &path, "outboundTag")?.unwrap_or_default();
    if outbound_tag.is_empty() {
        warnings.push(format!(
            "{path}: rule without outboundTag ignored (balancers are not supported)"
        ));
        return Ok(None);
    }
    let port = match object.get("port").filter(|value| !value.is_null()) {
        None => None,
        Some(Value::String(value)) => Some(value.clone()),
        Some(Value::Number(value)) => Some(value.to_string()),
        Some(_) => {
            return Err(invalid(
                format!("{path}.port"),
                "expected a string or integer",
            ));
        }
    };
    // Xray's NetworkList accepts one string ("tcp,udp") or an array of names.
    let network = match object.get("network").filter(|value| !value.is_null()) {
        None => None,
        Some(Value::String(value)) => Some(value.clone()),
        Some(Value::Array(items)) => {
            let mut names = Vec::with_capacity(items.len());
            for (index, item) in items.iter().enumerate() {
                let name = item.as_str().ok_or_else(|| {
                    invalid(format!("{path}.network[{index}]"), "expected a string")
                })?;
                names.push(name);
            }
            Some(names.join(","))
        }
        Some(_) => {
            return Err(invalid(
                format!("{path}.network"),
                "expected a string or an array of strings",
            ));
        }
    };
    Ok(Some(RoutingRuleConfig {
        domain: xray_string_list(object, &path, "domain")?,
        ip: xray_string_list(object, &path, "ip")?,
        port,
        network,
        protocol: string_list(object.get("protocol"), &path, "protocol", warnings),
        outbound_tag,
    }))
}

/// Reads an Xray `StringList` field: one string or an array of strings.
///
/// Unlike [`string_list`] a wrong element type is an error, like Xray's own
/// unmarshaler; this is used for matchers (`domain`, `ip`) where a dropped
/// entry would silently widen the rule.
fn xray_string_list(
    object: &Map<String, Value>,
    path: &str,
    key: &str,
) -> Result<Vec<String>, ConfigError> {
    match object.get(key).filter(|value| !value.is_null()) {
        None => Ok(Vec::new()),
        Some(Value::String(value)) => Ok(vec![value.clone()]),
        Some(Value::Array(items)) => items
            .iter()
            .enumerate()
            .map(|(index, item)| {
                item.as_str()
                    .map(str::to_string)
                    .ok_or_else(|| invalid(format!("{path}.{key}[{index}]"), "expected a string"))
            })
            .collect(),
        Some(_) => Err(invalid(
            format!("{path}.{key}"),
            "expected a string or an array of strings",
        )),
    }
}

fn parse_dns(value: Option<&Value>, warnings: &mut Vec<String>) -> Result<DnsConfig, ConfigError> {
    let Some(value) = value.filter(|value| !value.is_null()) else {
        return Ok(DnsConfig::default());
    };
    let object = as_object(value, "dns")?;
    warn_unknown_fields(
        object,
        "dns",
        &[
            "servers",
            "hosts",
            "queryStrategy",
            "tag",
            "disableFallback",
            "disableFallbackIfMatch",
            "enableParallelQuery",
            "serveStale",
            "serveExpiredTTL",
        ],
        warnings,
    );
    let mut servers = Vec::new();
    match object.get("servers").filter(|value| !value.is_null()) {
        None => {}
        Some(Value::Array(items)) => {
            for (index, item) in items.iter().enumerate() {
                let path = format!("dns.servers[{index}]");
                match item {
                    Value::String(address) => servers.push(DnsServerConfig::from(address.clone())),
                    Value::Object(entry) => {
                        let Some(Value::String(address)) = entry.get("address") else {
                            warnings.push(format!("{path}: unsupported server entry ignored"));
                            continue;
                        };
                        servers.push(DnsServerConfig {
                            address: address.clone(),
                            domains: string_list(entry.get("domains"), &path, "domains", warnings),
                            expected_ips: string_list(
                                entry.get("expectedIPs"),
                                &path,
                                "expectedIPs",
                                warnings,
                            ),
                            unexpected_ips: string_list(
                                entry.get("unexpectedIPs"),
                                &path,
                                "unexpectedIPs",
                                warnings,
                            ),
                            skip_fallback: optional_bool(entry, &path, "skipFallback")?
                                .unwrap_or(false),
                        });
                    }
                    _ => warnings.push(format!("{path}: unsupported server entry ignored")),
                }
            }
        }
        Some(_) => return Err(invalid("dns.servers", "expected an array")),
    }
    let query_strategy = optional_str(object, "dns", "queryStrategy")?;
    Ok(DnsConfig {
        servers,
        query_strategy,
        parallel_query: optional_bool(object, "dns", "enableParallelQuery")?.unwrap_or(false),
        serve_stale: optional_bool(object, "dns", "serveStale")?.unwrap_or(false),
        serve_expired_ttl: optional_u32(object, "dns", "serveExpiredTTL")?.unwrap_or(0),
    })
}

/// Reads a string or a list of strings (Xray `StringList`), warning about
/// wrong element types instead of failing the whole config.
fn string_list(
    value: Option<&Value>,
    path: &str,
    field: &str,
    warnings: &mut Vec<String>,
) -> Vec<String> {
    match value.filter(|value| !value.is_null()) {
        None => Vec::new(),
        Some(Value::String(text)) => vec![text.clone()],
        Some(Value::Array(items)) => items
            .iter()
            .enumerate()
            .filter_map(|(index, item)| match item {
                Value::String(text) => Some(text.clone()),
                _ => {
                    warnings.push(format!("{path}.{field}[{index}]: expected a string"));
                    None
                }
            })
            .collect(),
        Some(_) => {
            warnings.push(format!("{path}.{field}: expected a string or an array"));
            Vec::new()
        }
    }
}

fn parse_identity(
    value: Option<&Value>,
    warnings: &mut Vec<String>,
) -> Result<IdentityConfig, ConfigError> {
    let Some(value) = value.filter(|value| !value.is_null()) else {
        return Ok(IdentityConfig::default());
    };
    let object = as_object(value, "identity")?;
    warn_unknown_fields(object, "identity", &["hwid", "mode"], warnings);
    Ok(IdentityConfig {
        hwid: optional_str(object, "identity", "hwid")?.unwrap_or_else(|| "1".to_string()),
        mode: optional_str(object, "identity", "mode")?.unwrap_or_else(|| "custom".to_string()),
    })
}

/// Warns when a protocol without a modeled transport carries `streamSettings`.
fn warn_stream_ignored(raw: &RawOutbound, path: &str, protocol: &str, warnings: &mut Vec<String>) {
    if raw
        .stream_settings
        .as_object()
        .is_some_and(|object| !object.is_empty())
    {
        warnings.push(format!(
            "{path}.streamSettings: ignored for {protocol} (not modeled in MVP)"
        ));
    }
}

fn parse_endpoint(object: &Map<String, Value>, path: &str) -> Result<Endpoint, ConfigError> {
    // V3: host is not empty and the port is in 1..=65535.
    let host = required_str(object, path, "address")?;
    if host.is_empty() {
        return Err(invalid(format!("{path}.address"), "host must not be empty"));
    }
    let port = match object.get("port") {
        Some(Value::Number(number)) => number
            .as_u64()
            .and_then(|port| u16::try_from(port).ok())
            .ok_or_else(|| {
                invalid(
                    format!("{path}.port"),
                    "port must be an integer in 1..=65535",
                )
            })?,
        Some(_) => return Err(invalid(format!("{path}.port"), "expected an integer")),
        None => return Err(invalid(format!("{path}.port"), "missing port")),
    };
    if port == 0 {
        return Err(invalid(format!("{path}.port"), "port must not be 0"));
    }
    Ok(Endpoint { host, port })
}

fn as_object<'a>(value: &'a Value, path: &str) -> Result<&'a Map<String, Value>, ConfigError> {
    value
        .as_object()
        .ok_or_else(|| invalid(path, "expected a JSON object"))
}

fn first_array_item<'a>(
    object: &'a Map<String, Value>,
    key: &str,
    path: &str,
    warnings: &mut Vec<String>,
) -> Result<&'a Value, ConfigError> {
    let items = object
        .get(key)
        .and_then(Value::as_array)
        .ok_or_else(|| invalid(format!("{path}.{key}"), "expected an array"))?;
    if items.len() > 1 {
        warnings.push(format!(
            "{path}.{key}: only the first of {} entries is used",
            items.len()
        ));
    }
    items
        .first()
        .ok_or_else(|| invalid(format!("{path}.{key}"), "expected at least one entry"))
}

fn optional_str(
    object: &Map<String, Value>,
    path: &str,
    key: &str,
) -> Result<Option<String>, ConfigError> {
    match object.get(key).filter(|value| !value.is_null()) {
        None => Ok(None),
        Some(Value::String(value)) => Ok(Some(value.clone())),
        Some(_) => Err(invalid(format!("{path}.{key}"), "expected a string")),
    }
}

fn required_str(object: &Map<String, Value>, path: &str, key: &str) -> Result<String, ConfigError> {
    optional_str(object, path, key)?
        .ok_or_else(|| invalid(format!("{path}.{key}"), "missing required field"))
}

fn optional_bool(
    object: &Map<String, Value>,
    path: &str,
    key: &str,
) -> Result<Option<bool>, ConfigError> {
    match object.get(key).filter(|value| !value.is_null()) {
        None => Ok(None),
        Some(Value::Bool(value)) => Ok(Some(*value)),
        Some(_) => Err(invalid(format!("{path}.{key}"), "expected a boolean")),
    }
}

fn optional_u64(
    object: &Map<String, Value>,
    path: &str,
    key: &str,
) -> Result<Option<u64>, ConfigError> {
    match object.get(key).filter(|value| !value.is_null()) {
        None => Ok(None),
        Some(Value::Number(number)) => number.as_u64().map(Some).ok_or_else(|| {
            invalid(
                format!("{path}.{key}"),
                format!("expected a non-negative integer, got {number}"),
            )
        }),
        // An arbitrary JSON value is not echoed: a string in the wrong field
        // can be a credential (same contract as `JsonError`, T557/T566).
        Some(_) => Err(invalid(
            format!("{path}.{key}"),
            "expected a non-negative integer",
        )),
    }
}

fn optional_u16(
    object: &Map<String, Value>,
    path: &str,
    key: &str,
) -> Result<Option<u16>, ConfigError> {
    optional_u64(object, path, key)?
        .map(|value| {
            u16::try_from(value).map_err(|_| {
                invalid(
                    format!("{path}.{key}"),
                    format!("value must fit into u16, got {value}"),
                )
            })
        })
        .transpose()
}

fn optional_u32(
    object: &Map<String, Value>,
    path: &str,
    key: &str,
) -> Result<Option<u32>, ConfigError> {
    optional_u64(object, path, key)?
        .map(|value| {
            u32::try_from(value)
                .map_err(|_| invalid(format!("{path}.{key}"), "value must fit into u32"))
        })
        .transpose()
}

fn string_array(
    object: &Map<String, Value>,
    path: &str,
    key: &str,
) -> Result<Vec<String>, ConfigError> {
    match object.get(key).filter(|value| !value.is_null()) {
        None => Ok(Vec::new()),
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| {
                item.as_str()
                    .map(str::to_string)
                    .ok_or_else(|| invalid(format!("{path}.{key}"), "expected an array of strings"))
            })
            .collect(),
        Some(_) => Err(invalid(
            format!("{path}.{key}"),
            "expected an array of strings",
        )),
    }
}

fn warn_unknown_fields(
    object: &Map<String, Value>,
    path: &str,
    known: &[&str],
    warnings: &mut Vec<String>,
) {
    for key in object.keys() {
        if !known.contains(&key.as_str()) {
            warnings.push(format!("{path}.{key}: unknown field ignored"));
        }
    }
}

/// V12: a WireGuard key is exactly 32 bytes of base64 (standard or URL-safe,
/// padded or not, as subscriptions emit both spellings).
fn validate_wg_key(value: &str, path: &str) -> Result<(), ConfigError> {
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
    let decoded = STANDARD
        .decode(value)
        .or_else(|_| STANDARD_NO_PAD.decode(value))
        .or_else(|_| URL_SAFE.decode(value))
        .or_else(|_| URL_SAFE_NO_PAD.decode(value))
        .map_err(|_| invalid(path, "expected a base64-encoded 32-byte key"))?;
    if decoded.len() != 32 {
        return Err(invalid(
            path,
            format!("expected a 32-byte key, got {} bytes", decoded.len()),
        ));
    }
    Ok(())
}

fn decode_base64url(value: &str) -> Result<Vec<u8>, base64::DecodeError> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(value)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(value))
}

fn decode_hex(value: &str) -> Option<Vec<u8>> {
    if !value.len().is_multiple_of(2) {
        return None;
    }
    value
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let high = (pair[0] as char).to_digit(16)?;
            let low = (pair[1] as char).to_digit(16)?;
            u8::try_from(high * 16 + low).ok()
        })
        .collect()
}

fn invalid(path: impl Into<String>, message: impl Into<String>) -> ConfigError {
    ConfigError::InvalidField {
        path: path.into(),
        message: message.into(),
    }
}
