//! Stage 1 of the two-stage parser: tolerant serde views of the Xray outbound
//! JSON.
//!
//! Nothing here rejects unknown fields: Xray adds fields more often than we can
//! follow, and the design (§2.2) requires unknown fields to be tolerated and
//! reported as diagnostics instead. Semantic interpretation happens in
//! [`super::parse_config`].

use serde::Deserialize;
use serde_json::Value;

fn empty_object() -> Value {
    Value::Object(serde_json::Map::new())
}

/// One entry of the top-level `outbounds` array.
///
/// `settings` and `streamSettings` are borrowed from the source document:
/// stage 2 reads them in place instead of copying the subtrees into this
/// struct. [`RawOutboundHead`] is the typed part serde fills.
#[derive(Debug)]
pub struct RawOutbound<'a> {
    /// Outbound tag. Xray treats a missing tag as an empty string.
    pub tag: Option<String>,
    /// `vless`, `vmess`, `trojan`, `shadowsocks`, `wireguard`, `freedom`, ...
    pub protocol: String,
    /// Protocol-specific settings; interpreted after `protocol` is known.
    pub settings: &'a Value,
    /// Transport/security settings, shared by most protocols.
    pub stream_settings: &'a Value,
    /// Multiplexing settings.
    pub mux: Option<RawMux>,
    /// Preconnected tunnel pool (SvWin extension, T191).
    pub preconnect: Option<RawPreconnect>,
    /// Socket options at the outbound level (`streamSettings.sockopt` wins).
    pub sockopt: Option<RawSockopt>,
}

/// The owned half of stage 1: everything except `settings`/`streamSettings`,
/// which the caller borrows from the source JSON.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawOutboundHead {
    /// Outbound tag. Xray treats a missing tag as an empty string.
    #[serde(default)]
    pub tag: Option<String>,
    /// `vless`, `vmess`, `trojan`, `shadowsocks`, `wireguard`, `freedom`, ...
    pub protocol: String,
    /// Multiplexing settings.
    #[serde(default)]
    pub mux: Option<RawMux>,
    /// Preconnected tunnel pool (SvWin extension, T191).
    #[serde(default)]
    pub preconnect: Option<RawPreconnect>,
    /// Socket options at the outbound level (`streamSettings.sockopt` wins).
    #[serde(default)]
    pub sockopt: Option<RawSockopt>,
}

/// The subset of `streamSettings` the MVP understands.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct RawStreamSettings {
    #[serde(default)]
    pub network: Option<String>,
    #[serde(default)]
    pub security: Option<String>,
    #[serde(default, rename = "tlsSettings")]
    pub tls_settings: Option<RawTlsSettings>,
    #[serde(default, rename = "realitySettings")]
    pub reality_settings: Option<RawRealitySettings>,
    #[serde(default, rename = "shadowtlsSettings")]
    pub shadowtls_settings: Option<RawShadowTlsSettings>,
    #[serde(default, rename = "wsSettings")]
    pub ws_settings: Option<RawWsSettings>,
    #[serde(default, rename = "grpcSettings")]
    pub grpc_settings: Option<RawGrpcSettings>,
    #[serde(default, rename = "httpSettings")]
    pub http_settings: Option<RawHttpSettings>,
    #[serde(default, rename = "httpupgradeSettings")]
    pub httpupgrade_settings: Option<RawHttpSettings>,
    #[serde(default, rename = "xhttpSettings")]
    pub xhttp_settings: Option<RawXhttpSettings>,
    #[serde(default, rename = "kcpSettings")]
    pub kcp_settings: Option<RawKcpSettings>,
    #[serde(default)]
    pub finalmask: Option<RawFinalMask>,
    #[serde(default)]
    pub sockopt: Option<RawSockopt>,
}

/// `streamSettings.finalmask`: extra camouflage layers around the raw stream.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct RawFinalMask {
    #[serde(default)]
    pub tcp: Vec<RawMaskEntry>,
    #[serde(default)]
    pub udp: Vec<RawMaskEntry>,
}

/// One entry of a `finalmask.tcp`/`finalmask.udp` array.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct RawMaskEntry {
    #[serde(rename = "type", default)]
    pub kind: Option<String>,
    #[serde(default = "empty_object")]
    pub settings: Value,
}

/// `streamSettings.tlsSettings`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawTlsSettings {
    #[serde(default)]
    pub server_name: Option<String>,
    #[serde(default)]
    pub alpn: Vec<String>,
    #[serde(default)]
    pub allow_insecure: bool,
    #[serde(default)]
    pub min_version: Option<String>,
    #[serde(default)]
    pub fingerprint: Option<String>,
}

/// `streamSettings.realitySettings`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawRealitySettings {
    #[serde(default)]
    pub server_name: Option<String>,
    #[serde(default)]
    pub public_key: Option<String>,
    #[serde(default)]
    pub short_id: Option<String>,
    #[serde(default)]
    pub fingerprint: Option<String>,
    #[serde(default)]
    pub spider_x: Option<String>,
    /// ML-DSA-65 public key for the extra certificate check (base64url).
    #[serde(default)]
    pub mldsa65_verify: Option<String>,
    /// Idle deadline of the REALITY handshake, in seconds (SvWin extension,
    /// T274). Xray ignores unknown realitySettings fields, so a provider
    /// document that carries it still parses.
    #[serde(default)]
    pub reality_timeout: Option<u64>,
}

/// `streamSettings.shadowtlsSettings` (ShadowTLS v3, design §3.9).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawShadowTlsSettings {
    /// Camouflage SNI sent in the ClientHello.
    #[serde(default)]
    pub server_name: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    /// Protocol version; only 3 is implemented.
    #[serde(default)]
    pub version: Option<u8>,
}

/// `streamSettings.wsSettings`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawWsSettings {
    /// `host`, the Xray field next to `headers.Host` (both are in the wild).
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub headers: Option<RawWsHeaders>,
}

/// `streamSettings.wsSettings.headers`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct RawWsHeaders {
    /// The HTTP header is literally `Host`, not `host`.
    #[serde(default, rename = "Host")]
    pub host: Option<String>,
    /// `Sec-WebSocket-Protocol` (used by Xray for early data).
    #[serde(default, rename = "Sec-WebSocket-Protocol")]
    pub subprotocol: Option<String>,
}

/// `streamSettings.grpcSettings`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawGrpcSettings {
    #[serde(default)]
    pub service_name: Option<String>,
    #[serde(default)]
    pub multi_mode: Option<bool>,
}

/// `streamSettings.httpSettings` (the h2 transport).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawHttpSettings {
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
}

/// `streamSettings.xhttpSettings`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawXhttpSettings {
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub host: Option<String>,
    /// Xray's tuning blob (`uplinkHTTPMethod`, padding, `xmux`, ...),
    /// interpreted by [`super::parse_xhttp_extra`].
    #[serde(default)]
    pub extra: Option<Value>,
}

/// `streamSettings.kcpSettings`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawKcpSettings {
    #[serde(default)]
    pub mtu: Option<u32>,
    #[serde(default)]
    pub tti: Option<u32>,
    #[serde(default)]
    pub uplink_capacity: Option<u32>,
    #[serde(default)]
    pub downlink_capacity: Option<u32>,
    #[serde(default)]
    pub congestion: Option<bool>,
    #[serde(default)]
    pub read_buffer_size: Option<u32>,
    #[serde(default)]
    pub write_buffer_size: Option<u32>,
    #[serde(default)]
    pub header: Option<RawKcpHeader>,
    #[serde(default)]
    pub seed: Option<String>,
}

/// `streamSettings.kcpSettings.header`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct RawKcpHeader {
    #[serde(default, rename = "type")]
    pub kind: Option<String>,
}

/// Outbound-level `mux`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawMux {
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub concurrency: Option<u16>,
    /// Streams of the separate XUDP pool; `None` or `0` means
    /// [`Self::concurrency`].
    #[serde(default)]
    pub xudp_concurrency: Option<u16>,
    /// What to do with UDP/443 (QUIC): `reject`, `allow` or `skip`.
    #[serde(default, rename = "xudpProxyUDP443")]
    pub xudp_proxy_udp443: Option<String>,
}

/// Outbound-level `preconnect`: a pool of fully established tunnels kept for
/// short-lived TCP streams (SvWin extension, T191; tri-state since T211).
///
/// Accepted forms: `"auto"|"on"|"off"`, or an object with `mode`
/// (`"auto"|"on"|"off"`), the legacy `enabled` boolean, and/or sizing.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum RawPreconnect {
    /// `"preconnect": "auto"` shorthand.
    Text(String),
    /// `"preconnect": {"mode": "on", "connections": 2, "ttlSeconds": 30}`.
    Object(RawPreconnectObject),
}

/// Object form of outbound-level `preconnect`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawPreconnectObject {
    /// Tri-state spelling; wins over the legacy `enabled` when both appear.
    #[serde(default)]
    pub mode: Option<String>,
    /// Legacy boolean (T191): `true` maps to `on`, `false` to `off`.
    #[serde(default)]
    pub enabled: Option<bool>,
    /// Ready tunnels to keep (2-4 by default, clamped at runtime).
    #[serde(default)]
    pub connections: Option<u16>,
    /// Idle lifetime of a ready tunnel in seconds.
    #[serde(default)]
    pub ttl_seconds: Option<u32>,
}

/// `sockopt`, accepted both at the outbound level and inside `streamSettings`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawSockopt {
    #[serde(default)]
    pub mark: Option<u32>,
    #[serde(default)]
    pub tcp_no_delay: Option<bool>,
    #[serde(default)]
    pub tcp_fast_open: Option<bool>,
    #[serde(default)]
    pub domain_strategy: Option<String>,
    /// Happy Eyeballs policy (`auto`/`on`/`off`); the snake-case spelling
    /// `happy_eyeballs` is accepted as an alias.
    #[serde(default, alias = "happy_eyeballs")]
    pub happy_eyeballs: Option<String>,
    /// TCP connect deadline of the server dial, in seconds (SvWin extension,
    /// T365). `None` or `0` uses the runtime default; the snake-case spelling
    /// `dial_timeout` is accepted as an alias.
    #[serde(default, alias = "dial_timeout")]
    pub dial_timeout: Option<u64>,
}
