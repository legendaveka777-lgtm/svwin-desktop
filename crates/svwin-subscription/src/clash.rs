//! Clash/Mihomo YAML subscriptions.
//!
//! A Clash subscription is a YAML document whose `proxies:` sequence lists
//! servers, one mapping per proxy with a `type`, `server`, `port` and
//! type-specific fields. Every entry is converted to the Xray-JSON outbound
//! shape used by the rest of the crate, so `svwin-proto` parses it like any
//! other JSON entry.
//!
//! Field names follow the reference implementations: mihomo's
//! `adapter/parser.go` plus its per-outbound option structs, subconverter's
//! `explodeClash` (`src/parser/subparser.cpp`) and Hiddify's clash2singbox
//! based parser. Unknown fields are ignored on purpose: Clash.Meta adds
//! fields faster than any client can follow.
//!
//! YAML is parsed by `saphyr`, which is pure Rust and enforces an alias
//! expansion budget, so a "billion laughs" document fails to load instead of
//! exhausting memory. The loader itself is iterative, but the resulting tree
//! is dropped recursively, so [`MAX_YAML_DEPTH`] bounds the tree before
//! anything recurses over it, and an over-deep document is dropped
//! iteratively. Entries that are not usable are dropped with a warning; one
//! broken proxy never hides its neighbours.
//!
//! Duplicate mapping keys are rejected (YAML requires unique keys; silently
//! keeping the last value could change the server a user connects to).

use saphyr::{Scalar, Yaml, YamlLoader};
use saphyr_parser::{BufferedInput, Event, Parser, SpannedEventReceiver};
use serde_json::{Map, Value};

use crate::SubscriptionItem;

/// Maximum nesting depth of a YAML document.
///
/// Real Clash configs stay in single digits; the limit exists because block
/// nesting is unbounded in the parser and both conversion and `Drop` of the
/// tree are recursive.
const MAX_YAML_DEPTH: usize = 64;

/// Result of looking at a body as Clash YAML.
pub(crate) enum ClashOutcome {
    /// The body is not a Clash config (plain text, share list, JSON, ...).
    NotClash,
    /// A Clash config with its converted proxies and non-fatal diagnostics.
    Parsed(ClashItems),
    /// The body looks like Clash YAML but does not parse.
    Invalid,
    /// The YAML nests deeper than [`MAX_YAML_DEPTH`].
    TooDeep,
}

/// Converted proxies plus warnings about entries that were dropped.
pub(crate) struct ClashItems {
    pub items: Vec<SubscriptionItem>,
    pub warnings: Vec<String>,
}

/// Parses `text` as a Clash/Mihomo YAML config.
pub(crate) fn parse_clash(text: &str) -> ClashOutcome {
    // Cheap guard before handing a multi-megabyte base64 blob to the YAML
    // parser: a Clash config always names its proxy section.
    if !text.contains("proxies") && !text.contains("Proxy") {
        return ClashOutcome::NotClash;
    }
    let documents = match load_documents(text) {
        DocumentLoad::Loaded(documents) => documents,
        DocumentLoad::Invalid => {
            return if looks_like_clash(text) {
                ClashOutcome::Invalid
            } else {
                ClashOutcome::NotClash
            };
        }
        DocumentLoad::TooDeep => return ClashOutcome::TooDeep,
    };
    // Alias expansion can still make the tree deeper than the event stream:
    // reject over-deep documents and dispose of them without recursion.
    if documents
        .iter()
        .any(|document| !depth_within_limit(document))
    {
        drop_documents_iteratively(documents);
        return ClashOutcome::TooDeep;
    }
    let Some(section) = documents.iter().find_map(proxy_section) else {
        return ClashOutcome::NotClash;
    };
    let proxies = match section {
        Yaml::Sequence(proxies) => proxies,
        // `proxies:` with no value is an empty proxy list, not an error.
        Yaml::Value(Scalar::Null) => {
            return ClashOutcome::Parsed(ClashItems {
                items: Vec::new(),
                warnings: Vec::new(),
            });
        }
        _ => return ClashOutcome::Invalid,
    };

    let mut items = Vec::new();
    let mut warnings = Vec::new();
    for (index, proxy) in proxies.iter().enumerate() {
        match proxy_to_item(proxy) {
            Ok(item) => items.push(item),
            Err(reason) => warnings.push(format!("proxies[{index}]: {reason}")),
        }
    }
    ClashOutcome::Parsed(ClashItems { items, warnings })
}

/// The value of the top-level `proxies:` (or legacy `Proxy:`) section.
fn proxy_section<'a>(document: &'a Yaml<'a>) -> Option<&'a Yaml<'a>> {
    document
        .as_mapping_get("proxies")
        .or_else(|| document.as_mapping_get("Proxy"))
}

/// Outcome of reading all YAML documents from a body.
enum DocumentLoad<'a> {
    Loaded(Vec<Yaml<'a>>),
    Invalid,
    TooDeep,
}

/// Parses the YAML event stream instead of calling `Yaml::load_from_str`.
///
/// The parser's convenience driver recurses once per nesting level
/// (`load_node` → `load_sequence` → `load_node`), so a deeply nested document
/// overflows the stack before a tree exists. Pulling events keeps depth
/// bounded while the loader builds the tree iteratively.
fn load_documents(text: &str) -> DocumentLoad<'_> {
    let mut parser = Parser::new(BufferedInput::new(text.chars()));
    let mut loader = YamlLoader::<Yaml>::default();
    let mut depth = 0_usize;
    while let Some(event) = parser.next_event() {
        let (event, span) = match event {
            Ok(event) => event,
            Err(_) => return DocumentLoad::Invalid,
        };
        match event {
            Event::SequenceStart(..) | Event::MappingStart(..) => {
                depth += 1;
                if depth > MAX_YAML_DEPTH {
                    return DocumentLoad::TooDeep;
                }
            }
            Event::SequenceEnd | Event::MappingEnd => depth = depth.saturating_sub(1),
            _ => {}
        }
        loader.on_event(event, span);
    }
    if loader.error().is_some() {
        return DocumentLoad::Invalid;
    }
    DocumentLoad::Loaded(loader.into_documents())
}

/// Whether every node of `root` sits at most [`MAX_YAML_DEPTH`] levels deep.
///
/// Iterative on purpose: the input may be a 100k-deep tree and this must not
/// consume stack proportional to it.
fn depth_within_limit(root: &Yaml<'_>) -> bool {
    let mut stack = vec![(root, 1_usize)];
    while let Some((node, depth)) = stack.pop() {
        if depth > MAX_YAML_DEPTH {
            return false;
        }
        match node {
            Yaml::Sequence(sequence) => {
                stack.extend(sequence.iter().map(|child| (child, depth + 1)));
            }
            Yaml::Mapping(mapping) => {
                for (key, value) in mapping {
                    stack.push((key, depth + 1));
                    stack.push((value, depth + 1));
                }
            }
            Yaml::Tagged(_, inner) => stack.push((inner, depth + 1)),
            _ => {}
        }
    }
    true
}

/// Drops a YAML forest without recursing.
///
/// `Yaml`'s derived `Drop` is recursive, so dropping an over-deep document
/// normally would overflow the stack. Children are moved onto a work list and
/// every node is dropped after its children are gone.
fn drop_documents_iteratively(documents: Vec<Yaml<'_>>) {
    let mut stack = documents;
    while let Some(node) = stack.pop() {
        match node {
            Yaml::Sequence(sequence) => stack.extend(sequence),
            Yaml::Mapping(mapping) => {
                for (key, value) in mapping {
                    stack.push(key);
                    stack.push(value);
                }
            }
            Yaml::Tagged(_, inner) => stack.push(*inner),
            _ => {}
        }
    }
}

/// Whether a document that failed to parse was meant to be Clash.
///
/// Only used to tell "malformed Clash" from "not YAML at all": most plain
/// text is valid YAML, but only a config with a proxy section is Clash.
fn looks_like_clash(text: &str) -> bool {
    text.lines().map(str::trim).any(|line| {
        line.starts_with("proxies:")
            || line.starts_with("Proxy:")
            || line.starts_with("proxy-groups:")
    })
}

fn proxy_to_item(proxy: &Yaml<'_>) -> Result<SubscriptionItem, String> {
    let value = yaml_to_json(proxy).ok_or_else(|| "entry is not plain YAML data".to_owned())?;
    let Value::Object(fields) = value else {
        return Err("entry is not a mapping".to_owned());
    };
    let kind = text_field(&fields, "type").ok_or_else(|| "missing `type`".to_owned())?;
    let name = text_field(&fields, "name");
    let mut outbound = match kind.as_str() {
        "ss" => shadowsocks_outbound(&fields)?,
        "vmess" => vmess_outbound(&fields)?,
        "vless" => vless_outbound(&fields)?,
        "trojan" => trojan_outbound(&fields)?,
        "hysteria2" => hysteria2_outbound(&fields)?,
        "tuic" => tuic_outbound(&fields)?,
        "wireguard" => wireguard_outbound(&fields)?,
        other => return Err(format!("unsupported proxy type {other:?}")),
    };
    if let (Some(name), Value::Object(object)) = (&name, &mut outbound) {
        object.insert("tag".to_owned(), Value::String(name.clone()));
    }
    Ok(SubscriptionItem {
        name,
        raw: outbound,
        link: None,
    })
}

fn shadowsocks_outbound(fields: &Map<String, Value>) -> Result<Value, String> {
    let (address, port) = server_and_port(fields)?;
    let method = required_text(fields, "cipher")?;
    let password = required_text(fields, "password")?;
    let mut server = Map::new();
    server.insert("address".to_owned(), Value::String(address));
    server.insert("port".to_owned(), Value::from(port));
    server.insert("method".to_owned(), Value::String(method));
    server.insert("password".to_owned(), Value::String(password));
    if let Some(plugin) = shadowsocks_plugin(fields) {
        server.insert("plugin".to_owned(), Value::String(plugin));
    }
    Ok(object([
        ("protocol", text("shadowsocks")),
        (
            "settings",
            object([("servers", Value::Array(vec![Value::Object(server)]))]),
        ),
    ]))
}

/// Clash SIP003 plugin (`plugin` + `plugin-opts`) as `name;key=value;...`.
fn shadowsocks_plugin(fields: &Map<String, Value>) -> Option<String> {
    let name = text_field(fields, "plugin")?;
    let name = match name.as_str() {
        "obfs" => "obfs-local".to_owned(),
        other => other.to_owned(),
    };
    let mut options = Vec::new();
    if let Some(opts) = object_field(fields, "plugin-opts") {
        if name == "v2ray-plugin" {
            let mode = text_field(opts, "mode").unwrap_or_else(|| "websocket".to_owned());
            options.push(format!("mode={mode}"));
            if let Some(host) = text_field(opts, "host") {
                options.push(format!("host={host}"));
            }
            if let Some(path) = text_field(opts, "path") {
                options.push(format!("path={path}"));
            }
            if bool_field(opts, "tls") {
                options.push("tls".to_owned());
            }
        } else {
            if let Some(mode) = text_field(opts, "mode") {
                options.push(format!("obfs={mode}"));
            }
            if let Some(host) = text_field(opts, "host") {
                options.push(format!("obfs-host={host}"));
            }
        }
    }
    if options.is_empty() {
        Some(name)
    } else {
        Some(format!("{name};{}", options.join(";")))
    }
}

fn vmess_outbound(fields: &Map<String, Value>) -> Result<Value, String> {
    let (address, port) = server_and_port(fields)?;
    let uuid = required_text(fields, "uuid")?;
    let alter_id = integer_field(fields, "alterId").unwrap_or(0);
    let cipher = text_field(fields, "cipher").unwrap_or_else(|| "auto".to_owned());
    let user = object([
        ("id", Value::String(uuid)),
        ("alterId", Value::from(alter_id)),
        ("security", Value::String(cipher)),
    ]);
    let server = object([
        ("address", Value::String(address)),
        ("port", Value::from(port)),
        ("users", Value::Array(vec![user])),
    ]);
    Ok(object([
        ("protocol", text("vmess")),
        ("settings", object([("vnext", Value::Array(vec![server]))])),
        (
            "streamSettings",
            stream_settings(fields, stream_security(fields), &["servername", "sni"]),
        ),
    ]))
}

fn vless_outbound(fields: &Map<String, Value>) -> Result<Value, String> {
    let (address, port) = server_and_port(fields)?;
    let uuid = required_text(fields, "uuid")?;
    let encryption = text_field(fields, "encryption").unwrap_or_else(|| "none".to_owned());
    let mut user = Map::new();
    user.insert("id".to_owned(), Value::String(uuid));
    user.insert("encryption".to_owned(), Value::String(encryption));
    if let Some(flow) = text_field(fields, "flow") {
        user.insert("flow".to_owned(), Value::String(flow));
    }
    let server = object([
        ("address", Value::String(address)),
        ("port", Value::from(port)),
        ("users", Value::Array(vec![Value::Object(user)])),
    ]);
    Ok(object([
        ("protocol", text("vless")),
        ("settings", object([("vnext", Value::Array(vec![server]))])),
        (
            "streamSettings",
            stream_settings(fields, stream_security(fields), &["servername", "sni"]),
        ),
    ]))
}

fn trojan_outbound(fields: &Map<String, Value>) -> Result<Value, String> {
    let (address, port) = server_and_port(fields)?;
    let password = required_text(fields, "password")?;
    let server = object([
        ("address", Value::String(address)),
        ("port", Value::from(port)),
        ("password", Value::String(password)),
    ]);
    Ok(object([
        ("protocol", text("trojan")),
        (
            "settings",
            object([("servers", Value::Array(vec![server]))]),
        ),
        (
            "streamSettings",
            stream_settings(fields, Security::Tls, &["sni", "servername"]),
        ),
    ]))
}

fn hysteria2_outbound(fields: &Map<String, Value>) -> Result<Value, String> {
    let (address, port) = server_and_port(fields)?;
    let password = text_field(fields, "password")
        .or_else(|| text_field(fields, "auth"))
        .ok_or_else(|| "missing `password`".to_owned())?;
    let mut settings = Map::new();
    settings.insert("address".to_owned(), Value::String(address));
    settings.insert("port".to_owned(), Value::from(port));
    settings.insert("password".to_owned(), Value::String(password));
    if let Some(obfs) = text_field(fields, "obfs") {
        settings.insert("obfs".to_owned(), Value::String(obfs));
        if let Some(obfs_password) = text_field(fields, "obfs-password") {
            settings.insert("obfs-password".to_owned(), Value::String(obfs_password));
        }
    }
    if let Some(up) = fields.get("up") {
        settings.insert("up".to_owned(), up.clone());
    }
    if let Some(down) = fields.get("down") {
        settings.insert("down".to_owned(), down.clone());
    }
    Ok(object([
        ("protocol", text("hysteria2")),
        ("settings", Value::Object(settings)),
        (
            "streamSettings",
            stream_settings(fields, Security::Tls, &["sni", "servername"]),
        ),
    ]))
}

fn tuic_outbound(fields: &Map<String, Value>) -> Result<Value, String> {
    let (address, port) = server_and_port(fields)?;
    let uuid = required_text(fields, "uuid")?;
    let password = required_text(fields, "password")?;
    let mut settings = Map::new();
    settings.insert("address".to_owned(), Value::String(address));
    settings.insert("port".to_owned(), Value::from(port));
    settings.insert("uuid".to_owned(), Value::String(uuid));
    settings.insert("password".to_owned(), Value::String(password));
    if let Some(congestion) = text_field(fields, "congestion-controller") {
        settings.insert("congestion_control".to_owned(), Value::String(congestion));
    }
    if let Some(mode) = text_field(fields, "udp-relay-mode") {
        settings.insert("udp_relay_mode".to_owned(), Value::String(mode));
    }
    Ok(object([
        ("protocol", text("tuic")),
        ("settings", Value::Object(settings)),
        (
            "streamSettings",
            stream_settings(fields, Security::Tls, &["sni", "servername"]),
        ),
    ]))
}

fn wireguard_outbound(fields: &Map<String, Value>) -> Result<Value, String> {
    let (address, port) = server_and_port(fields)?;
    let private_key = required_text(fields, "private-key")?;
    let public_key = required_text(fields, "public-key")?;
    let endpoint = if address.contains(':') {
        format!("[{address}]:{port}")
    } else {
        format!("{address}:{port}")
    };
    let peer = object([
        ("publicKey", Value::String(public_key)),
        ("endpoint", Value::String(endpoint)),
        (
            "allowedIPs",
            Value::Array(vec![text("0.0.0.0/0"), text("::/0")]),
        ),
    ]);
    let mut settings = Map::new();
    settings.insert("secretKey".to_owned(), Value::String(private_key));
    settings.insert("peers".to_owned(), Value::Array(vec![peer]));
    if let Some(mtu) = integer_field(fields, "mtu") {
        settings.insert("mtu".to_owned(), Value::from(mtu));
    }
    let mut local = Vec::new();
    for key in ["ip", "ipv6"] {
        if let Some(value) = text_field(fields, key) {
            local.push(Value::String(value));
        }
    }
    if !local.is_empty() {
        settings.insert("address".to_owned(), Value::Array(local));
    }
    Ok(object([
        ("protocol", text("wireguard")),
        ("settings", Value::Object(settings)),
    ]))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Security {
    None,
    Tls,
    Reality,
}

/// TLS when the proxy says so, or when REALITY options are present.
fn stream_security(fields: &Map<String, Value>) -> Security {
    if bool_field(fields, "tls") || reality_public_key(fields).is_some() {
        Security::Tls
    } else {
        Security::None
    }
}

/// `streamSettings` shared by the stream protocols.
fn stream_settings(
    fields: &Map<String, Value>,
    security: Security,
    server_name_keys: &[&str],
) -> Value {
    let network = text_field(fields, "network").unwrap_or_else(|| "tcp".to_owned());
    let mut stream = Map::new();
    if network != "tcp" {
        stream.insert("network".to_owned(), Value::String(network.clone()));
    }
    let security = match security {
        Security::Tls if reality_public_key(fields).is_some() => Security::Reality,
        other => other,
    };
    match security {
        Security::Tls => {
            stream.insert("security".to_owned(), text("tls"));
            stream.insert(
                "tlsSettings".to_owned(),
                tls_settings(fields, server_name_keys),
            );
        }
        Security::Reality => {
            stream.insert("security".to_owned(), text("reality"));
            stream.insert(
                "realitySettings".to_owned(),
                reality_settings(fields, server_name_keys),
            );
        }
        Security::None => {}
    }
    match network.as_str() {
        "ws" => {
            stream.insert("wsSettings".to_owned(), ws_settings(fields));
        }
        "grpc" => {
            stream.insert("grpcSettings".to_owned(), grpc_settings(fields));
        }
        "h2" | "http" => {
            stream.insert("httpSettings".to_owned(), http_settings(fields));
        }
        "xhttp" => {
            stream.insert("xhttpSettings".to_owned(), xhttp_settings(fields));
        }
        _ => {}
    }
    Value::Object(stream)
}

fn reality_public_key(fields: &Map<String, Value>) -> Option<String> {
    object_field(fields, "reality-opts").and_then(|opts| text_field(opts, "public-key"))
}

fn tls_settings(fields: &Map<String, Value>, server_name_keys: &[&str]) -> Value {
    let mut settings = Map::new();
    if let Some(server_name) = first_text(fields, server_name_keys) {
        settings.insert("serverName".to_owned(), Value::String(server_name));
    }
    let alpn = string_list(fields, "alpn");
    if !alpn.is_empty() {
        settings.insert(
            "alpn".to_owned(),
            Value::Array(alpn.into_iter().map(Value::String).collect()),
        );
    }
    if bool_field(fields, "skip-cert-verify") {
        settings.insert("allowInsecure".to_owned(), Value::Bool(true));
    }
    if let Some(fingerprint) = text_field(fields, "client-fingerprint") {
        settings.insert("fingerprint".to_owned(), Value::String(fingerprint));
    }
    Value::Object(settings)
}

fn reality_settings(fields: &Map<String, Value>, server_name_keys: &[&str]) -> Value {
    let mut settings = Map::new();
    if let Some(server_name) = first_text(fields, server_name_keys) {
        settings.insert("serverName".to_owned(), Value::String(server_name));
    }
    if let Some(opts) = object_field(fields, "reality-opts") {
        if let Some(public_key) = text_field(opts, "public-key") {
            settings.insert("publicKey".to_owned(), Value::String(public_key));
        }
        if let Some(short_id) = text_field(opts, "short-id") {
            settings.insert("shortId".to_owned(), Value::String(short_id));
        }
    }
    if let Some(fingerprint) = text_field(fields, "client-fingerprint") {
        settings.insert("fingerprint".to_owned(), Value::String(fingerprint));
    }
    Value::Object(settings)
}

fn ws_settings(fields: &Map<String, Value>) -> Value {
    let mut settings = Map::new();
    if let Some(opts) = object_field(fields, "ws-opts") {
        if let Some(path) = text_field(opts, "path") {
            settings.insert("path".to_owned(), Value::String(path));
        }
        let host = object_field(opts, "headers").and_then(|headers| {
            text_field(headers, "Host").or_else(|| text_field(headers, "host"))
        });
        if let Some(host) = host {
            settings.insert(
                "headers".to_owned(),
                object([("Host", Value::String(host))]),
            );
        }
    }
    Value::Object(settings)
}

fn grpc_settings(fields: &Map<String, Value>) -> Value {
    let mut settings = Map::new();
    if let Some(service_name) =
        object_field(fields, "grpc-opts").and_then(|opts| text_field(opts, "grpc-service-name"))
    {
        settings.insert("serviceName".to_owned(), Value::String(service_name));
    }
    Value::Object(settings)
}

/// XHTTP (`xhttp-opts`): `path`, `headers.Host` and `mode` when the proxy
/// provider spells them out. Other Xray knobs (`xmux`, padding) keep their
/// defaults instead of failing the conversion.
fn xhttp_settings(fields: &Map<String, Value>) -> Value {
    let mut settings = Map::new();
    if let Some(opts) = object_field(fields, "xhttp-opts") {
        if let Some(path) = text_field(opts, "path") {
            settings.insert("path".to_owned(), Value::String(path));
        }
        let host = object_field(opts, "headers").and_then(|headers| {
            text_field(headers, "Host").or_else(|| text_field(headers, "host"))
        });
        if let Some(host) = host {
            settings.insert("host".to_owned(), Value::String(host));
        }
        if let Some(mode) = text_field(opts, "mode") {
            settings.insert("mode".to_owned(), Value::String(mode));
        }
    }
    Value::Object(settings)
}

fn http_settings(fields: &Map<String, Value>) -> Value {
    let mut settings = Map::new();
    let opts = object_field(fields, "h2-opts").or_else(|| object_field(fields, "http-opts"));
    if let Some(opts) = opts {
        if let Some(host) = string_list(opts, "host").into_iter().next() {
            settings.insert("host".to_owned(), Value::String(host));
        }
        if let Some(path) =
            text_field(opts, "path").or_else(|| string_list(opts, "path").into_iter().next())
        {
            settings.insert("path".to_owned(), Value::String(path));
        }
    }
    Value::Object(settings)
}

fn server_and_port(fields: &Map<String, Value>) -> Result<(String, u16), String> {
    let server = required_text(fields, "server")?;
    let server = unbracket(&server).to_owned();
    let port = port_field(fields, "port")?;
    Ok((server, port))
}

/// Strips one pair of IPv6 brackets: `[::1]` -> `::1`.
fn unbracket(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(host)
}

fn port_field(fields: &Map<String, Value>, key: &str) -> Result<u16, String> {
    let value = fields.get(key).ok_or_else(|| format!("missing `{key}`"))?;
    let number = match value {
        Value::Number(number) => number.as_u64(),
        Value::String(text) => text.trim().parse::<u64>().ok(),
        _ => None,
    };
    match number
        .and_then(|port| u16::try_from(port).ok())
        .filter(|port| *port != 0)
    {
        Some(port) => Ok(port),
        None => Err(format!("invalid `{key}`")),
    }
}

fn required_text(fields: &Map<String, Value>, key: &str) -> Result<String, String> {
    text_field(fields, key).ok_or_else(|| format!("missing `{key}`"))
}

fn text_field(fields: &Map<String, Value>, key: &str) -> Option<String> {
    fields
        .get(key)
        .and_then(scalar_text)
        .filter(|text| !text.is_empty())
}

fn first_text(fields: &Map<String, Value>, keys: &[&str]) -> Option<String> {
    keys.iter().find_map(|key| text_field(fields, key))
}

fn scalar_text(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => Some(text.clone()),
        Value::Number(number) => Some(number.to_string()),
        Value::Bool(flag) => Some(flag.to_string()),
        _ => None,
    }
}

fn bool_field(fields: &Map<String, Value>, key: &str) -> bool {
    match fields.get(key) {
        Some(Value::Bool(flag)) => *flag,
        Some(Value::String(text)) => text.eq_ignore_ascii_case("true"),
        _ => false,
    }
}

fn integer_field(fields: &Map<String, Value>, key: &str) -> Option<u64> {
    match fields.get(key)? {
        Value::Number(number) => number.as_u64(),
        Value::String(text) => text.trim().parse().ok(),
        _ => None,
    }
}

fn string_list(fields: &Map<String, Value>, key: &str) -> Vec<String> {
    match fields.get(key) {
        Some(Value::Array(items)) => items.iter().filter_map(scalar_text).collect(),
        Some(value) => scalar_text(value).into_iter().collect(),
        None => Vec::new(),
    }
}

fn object_field<'a>(fields: &'a Map<String, Value>, key: &str) -> Option<&'a Map<String, Value>> {
    fields.get(key).and_then(Value::as_object)
}

/// Converts a saphyr node into a JSON value.
///
/// YAML allows non-string mapping keys and non-finite floats; neither fits
/// JSON, so such a document yields `None` and the proxy is dropped.
fn yaml_to_json(node: &Yaml<'_>) -> Option<Value> {
    match node {
        Yaml::Value(scalar) => scalar_to_json(scalar),
        Yaml::Representation(text, _, _) => Some(Value::String(text.to_string())),
        Yaml::Sequence(sequence) => sequence
            .iter()
            .map(yaml_to_json)
            .collect::<Option<Vec<_>>>()
            .map(Value::Array),
        Yaml::Mapping(mapping) => {
            let mut object = Map::new();
            let mut merges = Vec::new();
            for (key, value) in mapping {
                // YAML merge key: `<<: *common` (also a sequence of mappings).
                if key.as_str() == Some("<<") {
                    merges.push(value);
                    continue;
                }
                let key = key.as_str()?;
                object.insert(key.to_owned(), yaml_to_json(value)?);
            }
            for merge in merges {
                merge_into(&mut object, merge)?;
            }
            Some(Value::Object(object))
        }
        Yaml::Tagged(_, inner) => yaml_to_json(inner),
        Yaml::Alias(_) | Yaml::BadValue => None,
    }
}

/// Merges a `<<` value into `object`; keys already present win.
///
/// A merge value is a mapping or a sequence of mappings; within a sequence
/// earlier mappings take precedence, as the YAML merge-key spec requires.
fn merge_into(object: &mut Map<String, Value>, node: &Yaml<'_>) -> Option<()> {
    match node {
        Yaml::Sequence(sequence) => {
            for item in sequence {
                merge_into(object, item)?;
            }
        }
        Yaml::Tagged(_, inner) => merge_into(object, inner)?,
        other => {
            let Value::Object(merged) = yaml_to_json(other)? else {
                return Some(());
            };
            for (key, value) in merged {
                object.entry(key).or_insert(value);
            }
        }
    }
    Some(())
}

fn scalar_to_json(scalar: &Scalar<'_>) -> Option<Value> {
    match scalar {
        Scalar::Null => Some(Value::Null),
        Scalar::Boolean(flag) => Some(Value::Bool(*flag)),
        Scalar::Integer(number) => Some(Value::from(*number)),
        Scalar::FloatingPoint(number) => serde_json::Number::from_f64(number.0).map(Value::Number),
        Scalar::String(text) => Some(Value::String(text.to_string())),
    }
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
