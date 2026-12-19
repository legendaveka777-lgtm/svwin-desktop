//! Conversion of subscription entries into the typed outbound model.
//!
//! Share links are expanded into the Xray-JSON outbound shape and then parsed
//! by `svwin-proto`, so links and raw JSON entries end up in the same typed
//! [`OutboundConfig`](svwin_proto::config::OutboundConfig).

use serde_json::{Map, Value};
use svwin_proto::config::{ConfigError, OutboundConfig, parse_outbound_value};

use crate::SubscriptionItem;
use crate::share::{ShareLink, ShareParams, SsLink, TrojanLink, VlessLink};

/// Everything that can go wrong while converting a subscription entry.
#[derive(Debug, thiserror::Error)]
pub enum ConvertError {
    /// The share link's scheme has no outbound mapping yet.
    #[error("unsupported share scheme {0:?}")]
    UnsupportedScheme(String),
    /// The expanded outbound JSON is not a valid config.
    #[error("invalid outbound config: {0}")]
    Config(#[source] ConfigError),
}

/// Converts one parsed share link into an outbound.
///
/// `vless`, `trojan` and `ss` are expanded into Xray-JSON and parsed by
/// `svwin-proto`; `vmess` and unknown schemes are not mapped yet and yield
/// [`ConvertError::UnsupportedScheme`].
pub fn share_to_outbound(link: &ShareLink) -> Result<OutboundConfig, ConvertError> {
    let value = match link {
        ShareLink::Vless(link) => vless_value(link),
        ShareLink::Trojan(link) => trojan_value(link),
        ShareLink::Shadowsocks(link) => shadowsocks_value(link),
        ShareLink::Vmess(_) => return Err(ConvertError::UnsupportedScheme("vmess".to_owned())),
        ShareLink::Unknown { scheme, .. } => {
            return Err(ConvertError::UnsupportedScheme(scheme.clone()));
        }
    };
    parse_outbound_value(&value).map_err(ConvertError::Config)
}

/// Converts one subscription entry: the share link when present, otherwise the
/// raw JSON outbound.
pub fn item_to_outbound(item: &SubscriptionItem) -> Result<OutboundConfig, ConvertError> {
    match &item.link {
        Some(link) => share_to_outbound(link),
        None => parse_outbound_value(&item.raw).map_err(ConvertError::Config),
    }
}

fn vless_value(link: &VlessLink) -> Value {
    let mut user = Map::new();
    user.insert("id".to_owned(), text(&link.uuid));
    if let Some(flow) = param(&link.params, "flow") {
        user.insert("flow".to_owned(), text(flow));
    }
    if let Some(encryption) = param(&link.params, "encryption") {
        user.insert("encryption".to_owned(), text(encryption));
    }
    let server = object([
        ("address", text(&link.host)),
        ("port", Value::from(link.port)),
        ("users", Value::Array(vec![Value::Object(user)])),
    ]);
    object([
        ("protocol", text("vless")),
        ("settings", object([("vnext", Value::Array(vec![server]))])),
        ("streamSettings", stream_settings(&link.params)),
    ])
}

fn trojan_value(link: &TrojanLink) -> Value {
    let server = object([
        ("address", text(&link.host)),
        ("port", Value::from(link.port)),
        ("password", text(&link.password)),
    ]);
    object([
        ("protocol", text("trojan")),
        (
            "settings",
            object([("servers", Value::Array(vec![server]))]),
        ),
        ("streamSettings", stream_settings(&link.params)),
    ])
}

fn shadowsocks_value(link: &SsLink) -> Value {
    let server = object([
        ("address", text(&link.host)),
        ("port", Value::from(link.port)),
        ("method", text(&link.method)),
        ("password", text(&link.password)),
    ]);
    object([
        ("protocol", text("shadowsocks")),
        (
            "settings",
            object([("servers", Value::Array(vec![server]))]),
        ),
    ])
}

/// `streamSettings` shared by the stream protocols.
///
/// Share links spell the transport as `type` (Xray config uses `network`);
/// `security` selects the TLS/REALITY block, and `ws`/`grpc` add their own
/// settings.
fn stream_settings(params: &ShareParams) -> Value {
    let network = param(params, "type").or_else(|| param(params, "network"));
    let mut stream = Map::new();
    if let Some(network) = network {
        stream.insert("network".to_owned(), text(network));
    }
    match param(params, "security") {
        Some("tls") => {
            stream.insert("security".to_owned(), text("tls"));
            stream.insert("tlsSettings".to_owned(), tls_settings(params));
        }
        Some("reality") => {
            stream.insert("security".to_owned(), text("reality"));
            stream.insert("realitySettings".to_owned(), reality_settings(params));
        }
        Some(other) => {
            stream.insert("security".to_owned(), text(other));
        }
        None => {}
    }
    // `fm` is the share-link spelling of `streamSettings.finalmask` (Xray
    // FinalMask). Malformed JSON is ignored like before this mapping existed:
    // a bad mask must not drop an otherwise usable server.
    if let Some(finalmask) = param(params, "fm")
        && let Ok(value @ Value::Object(_)) = serde_json::from_str::<Value>(finalmask)
    {
        stream.insert("finalmask".to_owned(), value);
    }
    match network {
        Some("ws") => {
            stream.insert("wsSettings".to_owned(), ws_settings(params));
        }
        Some("grpc") => {
            stream.insert("grpcSettings".to_owned(), grpc_settings(params));
        }
        Some("xhttp") => {
            stream.insert("xhttpSettings".to_owned(), xhttp_settings(params));
        }
        _ => {}
    }
    Value::Object(stream)
}

fn tls_settings(params: &ShareParams) -> Value {
    let mut settings = Map::new();
    if let Some(server_name) = param(params, "sni") {
        settings.insert("serverName".to_owned(), text(server_name));
    }
    if let Some(fingerprint) = param(params, "fp") {
        settings.insert("fingerprint".to_owned(), text(fingerprint));
    }
    if let Some(alpn) = param(params, "alpn") {
        let protocols: Vec<Value> = alpn
            .split(',')
            .map(str::trim)
            .filter(|protocol| !protocol.is_empty())
            .map(text)
            .collect();
        if !protocols.is_empty() {
            settings.insert("alpn".to_owned(), Value::Array(protocols));
        }
    }
    Value::Object(settings)
}

fn reality_settings(params: &ShareParams) -> Value {
    let mut settings = Map::new();
    if let Some(server_name) = param(params, "sni") {
        settings.insert("serverName".to_owned(), text(server_name));
    }
    if let Some(public_key) = param(params, "pbk") {
        settings.insert("publicKey".to_owned(), text(public_key));
    }
    if let Some(short_id) = param(params, "sid") {
        settings.insert("shortId".to_owned(), text(short_id));
    }
    if let Some(fingerprint) = param(params, "fp") {
        settings.insert("fingerprint".to_owned(), text(fingerprint));
    }
    Value::Object(settings)
}

fn ws_settings(params: &ShareParams) -> Value {
    let mut settings = Map::new();
    if let Some(path) = param(params, "path") {
        settings.insert("path".to_owned(), text(path));
    }
    if let Some(host) = param(params, "host") {
        settings.insert("headers".to_owned(), object([("Host", text(host))]));
    }
    Value::Object(settings)
}

fn grpc_settings(params: &ShareParams) -> Value {
    let mut settings = Map::new();
    if let Some(service_name) = param(params, "serviceName") {
        settings.insert("serviceName".to_owned(), text(service_name));
    }
    Value::Object(settings)
}

/// XHTTP settings of a share link: `path`, `host`, `mode` and `extra`.
///
/// `extra` is Xray's JSON blob with `xmux`, padding, uplink method and data
/// placement; it is copied verbatim (only a JSON object is accepted, a
/// malformed value is ignored like Xray's own link parsers do) and
/// interpreted by [`svwin_proto::config`].
fn xhttp_settings(params: &ShareParams) -> Value {
    let mut settings = Map::new();
    if let Some(path) = param(params, "path") {
        settings.insert("path".to_owned(), text(path));
    }
    if let Some(host) = param(params, "host") {
        settings.insert("host".to_owned(), text(host));
    }
    if let Some(mode) = param(params, "mode") {
        settings.insert("mode".to_owned(), text(mode));
    }
    if let Some(extra) = param(params, "extra")
        && let Ok(value @ Value::Object(_)) = serde_json::from_str::<Value>(extra)
    {
        settings.insert("extra".to_owned(), value);
    }
    Value::Object(settings)
}

/// First non-empty value of `key`.
fn param<'a>(params: &'a ShareParams, key: &str) -> Option<&'a str> {
    params
        .get(key)
        .map(String::as_str)
        .filter(|value| !value.is_empty())
}

fn text(value: &str) -> Value {
    Value::String(value.to_owned())
}

fn object<const N: usize>(entries: [(&str, Value); N]) -> Value {
    Value::Object(
        entries
            .into_iter()
            .map(|(key, value)| (key.to_owned(), value))
            .collect(),
    )
}
