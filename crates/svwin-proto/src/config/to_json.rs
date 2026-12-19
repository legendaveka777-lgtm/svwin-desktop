//! Inverse of the Xray-JSON parser: typed outbounds back to `outbounds[i]`.
//!
//! [`OutboundConfig::to_xray_json`] renders the normalized Xray shape that
//! [`parse_outbound_value`](super::parse_outbound_value) reads back into an
//! equal value. Share-link subscriptions use it to fill `raw` on the JNI
//! boundary (`contracts/jni.md`, subscription-v1), and the UI can send the
//! selected server back to the tunnel.

use std::fmt::Write as _;

use base64::Engine as _;
use serde_json::{Map, Value};

use super::{
    Config, Congestion, DnsConfig, DnsServerConfig, FinalMask, Flow, GrpcOptions, HttpOptions,
    HttpUpgradeOptions, MaskItem, MaskItemKind, MaskSequence, MkcpOptions, MuxConfig, OutboundBase,
    OutboundConfig, PreconnectConfig, PreconnectMode, RealityOptions, RoutingRuleConfig,
    SecurityKind, ShadowTlsOptions, SockOpt, SsMethod, SsPlugin, TcpMask, TlsOptions, TlsVersion,
    TransportKind, Udp443Policy, UdpRelayMode, VlessEncryption, VmessCipher, WgPeer, WsOptions,
    XhttpDataPlacement, XhttpExtra, XhttpMode, XhttpPadding, XhttpPaddingMethod,
    XhttpPaddingPlacement, XhttpUplinkMethod,
};

impl Config {
    /// Renders the whole config back as `config-v1` Xray-JSON.
    ///
    /// The result parses through [`parse_config`](super::parse_config) into an
    /// equal value: every field of the internal model is written in the shape
    /// the parser reads. Sections that are at their defaults are omitted, just
    /// like an absent field in the input document.
    pub fn to_json(&self) -> Value {
        let mut root = Map::new();
        root.insert("api_version".to_owned(), Value::from(self.api_version));
        root.insert(
            "outbounds".to_owned(),
            Value::Array(
                self.outbounds
                    .iter()
                    .map(OutboundConfig::to_xray_json)
                    .collect(),
            ),
        );

        if !self.routing.rules.is_empty() || self.routing.domain_strategy.is_some() {
            let mut routing = Map::new();
            if let Some(strategy) = &self.routing.domain_strategy {
                routing.insert("domainStrategy".to_owned(), text(strategy));
            }
            if !self.routing.rules.is_empty() {
                routing.insert(
                    "rules".to_owned(),
                    Value::Array(self.routing.rules.iter().map(routing_rule).collect()),
                );
            }
            root.insert("routing".to_owned(), Value::Object(routing));
        }

        if !self.geo.is_empty() {
            let mut geo = Map::new();
            if let Some(path) = &self.geo.geoip {
                geo.insert("geoip".to_owned(), text(path));
            }
            if let Some(path) = &self.geo.geosite {
                geo.insert("geosite".to_owned(), text(path));
            }
            root.insert("geo".to_owned(), Value::Object(geo));
        }

        if let Some(dns) = dns_value(&self.dns) {
            root.insert("dns".to_owned(), dns);
        }

        root.insert(
            "identity".to_owned(),
            object([
                ("hwid", text(&self.identity.hwid)),
                ("mode", text(&self.identity.mode)),
            ]),
        );
        root.insert("ipv6".to_owned(), Value::Bool(self.ipv6));
        if self.pacing != super::PacingMode::Auto {
            root.insert("pacing".to_owned(), text(self.pacing.as_str()));
        }
        if self.device_class != super::DeviceClassHint::Auto {
            root.insert("device_class".to_owned(), text(self.device_class.as_str()));
        }
        if self.mtu != super::DEFAULT_MTU {
            root.insert("mtu".to_owned(), Value::from(self.mtu));
        }
        Value::Object(root)
    }
}

fn routing_rule(rule: &RoutingRuleConfig) -> Value {
    let mut object = Map::new();
    if !rule.domain.is_empty() {
        object.insert(
            "domain".to_owned(),
            Value::Array(rule.domain.iter().map(|item| text(item)).collect()),
        );
    }
    if !rule.ip.is_empty() {
        object.insert(
            "ip".to_owned(),
            Value::Array(rule.ip.iter().map(|item| text(item)).collect()),
        );
    }
    if let Some(port) = &rule.port {
        object.insert("port".to_owned(), text(port));
    }
    if let Some(network) = &rule.network {
        object.insert("network".to_owned(), text(network));
    }
    if !rule.protocol.is_empty() {
        object.insert(
            "protocol".to_owned(),
            Value::Array(rule.protocol.iter().map(|item| text(item)).collect()),
        );
    }
    object.insert("outboundTag".to_owned(), text(&rule.outbound_tag));
    Value::Object(object)
}

fn dns_value(dns: &DnsConfig) -> Option<Value> {
    if dns.servers.is_empty()
        && dns.query_strategy.is_none()
        && !dns.parallel_query
        && !dns.serve_stale
        && dns.serve_expired_ttl == 0
    {
        return None;
    }
    let mut object = Map::new();
    if !dns.servers.is_empty() {
        object.insert(
            "servers".to_owned(),
            Value::Array(dns.servers.iter().map(dns_server).collect()),
        );
    }
    if let Some(strategy) = &dns.query_strategy {
        object.insert("queryStrategy".to_owned(), text(strategy));
    }
    if dns.parallel_query {
        object.insert("enableParallelQuery".to_owned(), Value::Bool(true));
    }
    if dns.serve_stale {
        object.insert("serveStale".to_owned(), Value::Bool(true));
    }
    if dns.serve_expired_ttl != 0 {
        object.insert(
            "serveExpiredTTL".to_owned(),
            Value::from(dns.serve_expired_ttl),
        );
    }
    Some(Value::Object(object))
}

fn dns_server(server: &DnsServerConfig) -> Value {
    if server.domains.is_empty()
        && server.expected_ips.is_empty()
        && server.unexpected_ips.is_empty()
        && !server.skip_fallback
    {
        return text(&server.address);
    }
    let mut object = Map::new();
    object.insert("address".to_owned(), text(&server.address));
    for (key, items) in [
        ("domains", &server.domains),
        ("expectedIPs", &server.expected_ips),
        ("unexpectedIPs", &server.unexpected_ips),
    ] {
        if !items.is_empty() {
            object.insert(
                key.to_owned(),
                Value::Array(items.iter().map(|item| text(item)).collect()),
            );
        }
    }
    if server.skip_fallback {
        object.insert("skipFallback".to_owned(), Value::Bool(true));
    }
    Value::Object(object)
}

impl OutboundConfig {
    /// Renders this outbound as Xray-JSON.
    ///
    /// The result parses back to an equal value through
    /// [`parse_outbound_value`](super::parse_outbound_value) for every
    /// outbound the parser can produce. ALPN ids that are not valid UTF-8
    /// cannot be represented in Xray-JSON and are omitted; the parser only
    /// produces UTF-8 ids, so parsed outbounds always round-trip.
    pub fn to_xray_json(&self) -> Value {
        match self {
            Self::Vless {
                base,
                uuid,
                flow,
                encryption,
            } => {
                let mut user = Map::new();
                user.insert("id".to_owned(), text(&uuid.to_string()));
                if let Some(flow) = flow {
                    user.insert("flow".to_owned(), text(flow_name(*flow)));
                }
                user.insert("encryption".to_owned(), text(&encryption_name(encryption)));
                let settings = object([(
                    "vnext",
                    Value::Array(vec![vnext(&base.endpoint, Value::Object(user))]),
                )]);
                with_base("vless", &base.tag, settings, base)
            }
            Self::Vmess {
                base,
                uuid,
                alter_id,
                cipher,
            } => {
                let mut user = Map::new();
                user.insert("id".to_owned(), text(&uuid.to_string()));
                user.insert("alterId".to_owned(), Value::from(*alter_id));
                user.insert("security".to_owned(), text(vmess_cipher_name(*cipher)));
                let settings = object([(
                    "vnext",
                    Value::Array(vec![vnext(&base.endpoint, Value::Object(user))]),
                )]);
                with_base("vmess", &base.tag, settings, base)
            }
            Self::Trojan { base, password } => {
                let server = object([
                    ("address", text(&base.endpoint.host)),
                    ("port", Value::from(base.endpoint.port)),
                    ("password", text(password.expose())),
                ]);
                let settings = object([("servers", Value::Array(vec![server]))]);
                with_base("trojan", &base.tag, settings, base)
            }
            Self::AnyTls { base, password } => {
                let server = object([
                    ("address", text(&base.endpoint.host)),
                    ("port", Value::from(base.endpoint.port)),
                    ("password", text(password.expose())),
                ]);
                let settings = object([("servers", Value::Array(vec![server]))]);
                with_base("anytls", &base.tag, settings, base)
            }
            Self::Naive {
                base,
                username,
                password,
            } => {
                let server = object([
                    ("address", text(&base.endpoint.host)),
                    ("port", Value::from(base.endpoint.port)),
                    ("username", text(username.expose())),
                    ("password", text(password.expose())),
                ]);
                let settings = object([("servers", Value::Array(vec![server]))]);
                with_base("naive", &base.tag, settings, base)
            }
            Self::Tuic {
                tag,
                endpoint,
                uuid,
                password,
                congestion,
                udp_relay_mode,
                tls,
            } => {
                let mut settings = Map::new();
                settings.insert("address".to_owned(), text(&endpoint.host));
                settings.insert("port".to_owned(), Value::from(endpoint.port));
                settings.insert("uuid".to_owned(), text(&uuid.to_string()));
                settings.insert("password".to_owned(), text(password.expose()));
                settings.insert(
                    "congestion_control".to_owned(),
                    text(congestion_name(*congestion)),
                );
                settings.insert(
                    "udp_relay_mode".to_owned(),
                    text(udp_relay_mode_name(*udp_relay_mode)),
                );
                let mut outbound = Map::new();
                if !tag.is_empty() {
                    outbound.insert("tag".to_owned(), text(tag));
                }
                outbound.insert("protocol".to_owned(), text("tuic"));
                outbound.insert("settings".to_owned(), Value::Object(settings));
                outbound.insert(
                    "streamSettings".to_owned(),
                    object([
                        ("network", text("tcp")),
                        ("security", text("tls")),
                        ("tlsSettings", tls_settings(tls)),
                    ]),
                );
                Value::Object(outbound)
            }
            Self::Shadowsocks {
                tag,
                endpoint,
                method,
                password,
                plugin,
                udp,
                mux,
            } => {
                let mut server = Map::new();
                server.insert("address".to_owned(), text(&endpoint.host));
                server.insert("port".to_owned(), Value::from(endpoint.port));
                server.insert("method".to_owned(), text(ss_method_name(*method)));
                server.insert("password".to_owned(), text(password.expose()));
                if let Some(plugin) = plugin {
                    server.insert("plugin".to_owned(), text(&plugin_value(plugin)));
                }
                if *udp {
                    server.insert("uot".to_owned(), Value::Bool(true));
                }
                let settings = object([("servers", Value::Array(vec![Value::Object(server)]))]);
                let mut outbound = plain_outbound("shadowsocks", tag, settings);
                if let Some(mux) = mux_value(mux)
                    && let Value::Object(fields) = &mut outbound
                {
                    fields.insert("mux".to_owned(), mux);
                }
                outbound
            }
            Self::WireGuard {
                tag,
                private_key,
                peers,
                mtu,
            } => {
                let mut settings = Map::new();
                settings.insert("secretKey".to_owned(), text(private_key.expose()));
                settings.insert("mtu".to_owned(), Value::from(*mtu));
                settings.insert(
                    "peers".to_owned(),
                    Value::Array(peers.iter().map(peer_value).collect()),
                );
                plain_outbound("wireguard", tag, Value::Object(settings))
            }
            Self::Direct => object([("protocol", text("freedom"))]),
            Self::Block => object([("protocol", text("blackhole"))]),
        }
    }
}

/// Outbound with a transport/security layer.
fn with_base(protocol: &str, tag: &str, settings: Value, base: &OutboundBase) -> Value {
    let mut outbound = Map::new();
    if !tag.is_empty() {
        outbound.insert("tag".to_owned(), text(tag));
    }
    outbound.insert("protocol".to_owned(), text(protocol));
    outbound.insert("settings".to_owned(), settings);
    outbound.insert("streamSettings".to_owned(), stream_settings(base));
    if let Some(mux) = mux_value(&base.mux) {
        outbound.insert("mux".to_owned(), mux);
    }
    if let Some(preconnect) = preconnect_value(&base.preconnect) {
        outbound.insert("preconnect".to_owned(), preconnect);
    }
    if let Some(sockopt) = sockopt_value(&base.sockopt) {
        outbound.insert("sockopt".to_owned(), sockopt);
    }
    Value::Object(outbound)
}

/// Outbound without a transport/security layer.
fn plain_outbound(protocol: &str, tag: &str, settings: Value) -> Value {
    let mut outbound = Map::new();
    if !tag.is_empty() {
        outbound.insert("tag".to_owned(), text(tag));
    }
    outbound.insert("protocol".to_owned(), text(protocol));
    outbound.insert("settings".to_owned(), settings);
    Value::Object(outbound)
}

/// One `settings.vnext[0]` entry.
fn vnext(endpoint: &super::Endpoint, user: Value) -> Value {
    object([
        ("address", text(&endpoint.host)),
        ("port", Value::from(endpoint.port)),
        ("users", Value::Array(vec![user])),
    ])
}

fn stream_settings(base: &OutboundBase) -> Value {
    let mut stream = Map::new();
    let network = match &base.transport {
        TransportKind::Tcp => "tcp",
        TransportKind::Ws(_) => "ws",
        TransportKind::Grpc(_) => "grpc",
        TransportKind::HttpUpgrade(_) => "httpupgrade",
        // `stream-one` is Xray's old h2 transport: render it back as `http`
        // so it round-trips through the parser (V10 limits `xhttpSettings.mode`
        // to auto, packet-up and stream-up).
        TransportKind::Xhttp(http) if http.mode == XhttpMode::StreamOne => "http",
        TransportKind::Xhttp(_) => "xhttp",
        TransportKind::Mkcp(_) => "mkcp",
    };
    stream.insert("network".to_owned(), text(network));

    match &base.security {
        SecurityKind::None => {}
        SecurityKind::Tls(tls) => {
            stream.insert("security".to_owned(), text("tls"));
            stream.insert("tlsSettings".to_owned(), tls_settings(tls));
        }
        SecurityKind::Reality(reality) => {
            stream.insert("security".to_owned(), text("reality"));
            stream.insert("realitySettings".to_owned(), reality_settings(reality));
        }
        SecurityKind::ShadowTls(shadow) => {
            stream.insert("security".to_owned(), text("shadowtls"));
            stream.insert("shadowtlsSettings".to_owned(), shadowtls_settings(shadow));
        }
    }

    if let Some(finalmask) = finalmask_value(&base.finalmask) {
        stream.insert("finalmask".to_owned(), finalmask);
    }

    match &base.transport {
        TransportKind::Ws(ws) => {
            stream.insert("wsSettings".to_owned(), ws_settings(ws));
        }
        TransportKind::Grpc(grpc) => {
            stream.insert("grpcSettings".to_owned(), grpc_settings(grpc));
        }
        TransportKind::HttpUpgrade(http) => {
            if let Some(settings) = http_settings(http) {
                stream.insert("httpupgradeSettings".to_owned(), settings);
            }
        }
        TransportKind::Xhttp(http) if http.mode == XhttpMode::StreamOne => {
            if http.host.is_some() || http.path != "/" {
                let mut settings = Map::new();
                if let Some(host) = &http.host {
                    settings.insert("host".to_owned(), text(host));
                }
                if http.path != "/" {
                    settings.insert("path".to_owned(), text(&http.path));
                }
                stream.insert("httpSettings".to_owned(), Value::Object(settings));
            }
        }
        TransportKind::Xhttp(http) => {
            if let Some(settings) = xhttp_settings(http) {
                stream.insert("xhttpSettings".to_owned(), settings);
            }
        }
        TransportKind::Mkcp(mkcp) => {
            stream.insert("kcpSettings".to_owned(), mkcp_settings(mkcp));
        }
        TransportKind::Tcp => {}
    }
    Value::Object(stream)
}

/// `streamSettings.finalmask`, omitted when no mask is configured.
fn finalmask_value(mask: &FinalMask) -> Option<Value> {
    if mask.tcp.is_empty() {
        return None;
    }
    let tcp: Vec<Value> = mask.tcp.iter().map(tcp_mask_value).collect();
    let mut object = Map::new();
    object.insert("tcp".to_owned(), Value::Array(tcp));
    Some(Value::Object(object))
}

fn tcp_mask_value(mask: &TcpMask) -> Value {
    match mask {
        TcpMask::Fragment => object([("type", text("fragment"))]),
        TcpMask::HeaderCustom(custom) => {
            let mut settings = Map::new();
            if !custom.clients.is_empty() {
                settings.insert("clients".to_owned(), sequences_value(&custom.clients));
            }
            if !custom.servers.is_empty() {
                settings.insert("servers".to_owned(), sequences_value(&custom.servers));
            }
            if !custom.errors.is_empty() {
                settings.insert("errors".to_owned(), sequences_value(&custom.errors));
            }
            object([
                ("type", text("header-custom")),
                ("settings", Value::Object(settings)),
            ])
        }
    }
}

fn sequences_value(sequences: &[MaskSequence]) -> Value {
    Value::Array(
        sequences
            .iter()
            .map(|sequence| Value::Array(sequence.items.iter().map(mask_item_value).collect()))
            .collect(),
    )
}

fn mask_item_value(item: &MaskItem) -> Value {
    let mut object = Map::new();
    if item.delay_ms != (0, 0) {
        object.insert("delay".to_owned(), range_value(item.delay_ms));
    }
    match &item.kind {
        MaskItemKind::Bytes(bytes) => {
            object.insert("type".to_owned(), text("hex"));
            object.insert("packet".to_owned(), text(&hex(bytes)));
        }
        MaskItemKind::Random { len, min, max } => {
            object.insert("rand".to_owned(), Value::from(*len));
            if (*min, *max) != (0, 255) {
                object.insert("randRange".to_owned(), text(&format!("{min}-{max}")));
            }
        }
        MaskItemKind::Reuse(var) => {
            object.insert("reuse".to_owned(), text(var));
        }
    }
    if let Some(save) = &item.save {
        object.insert("capture".to_owned(), text(save));
    }
    Value::Object(object)
}

/// Xray's `Int32Range` shape: a plain integer when both ends are equal,
/// `"from-to"` otherwise.
fn range_value((from, to): (u32, u32)) -> Value {
    if from == to {
        Value::from(from)
    } else {
        text(&format!("{from}-{to}"))
    }
}

fn mkcp_settings(mkcp: &MkcpOptions) -> Value {
    let mut settings = Map::new();
    settings.insert("mtu".to_owned(), Value::from(mkcp.mtu));
    settings.insert("tti".to_owned(), Value::from(mkcp.tti));
    settings.insert(
        "uplinkCapacity".to_owned(),
        Value::from(mkcp.uplink_capacity),
    );
    settings.insert(
        "downlinkCapacity".to_owned(),
        Value::from(mkcp.downlink_capacity),
    );
    settings.insert("congestion".to_owned(), Value::Bool(mkcp.congestion));
    settings.insert(
        "readBufferSize".to_owned(),
        Value::from(mkcp.read_buffer_size),
    );
    settings.insert(
        "writeBufferSize".to_owned(),
        Value::from(mkcp.write_buffer_size),
    );
    settings.insert(
        "header".to_owned(),
        object([("type", text(mkcp.header.name()))]),
    );
    if let Some(seed) = &mkcp.seed {
        settings.insert("seed".to_owned(), text(seed.expose()));
    }
    Value::Object(settings)
}

fn tls_settings(tls: &TlsOptions) -> Value {
    let mut settings = Map::new();
    if let Some(server_name) = &tls.server_name {
        settings.insert("serverName".to_owned(), text(server_name));
    }
    if !tls.alpn.is_empty() {
        // Xray ALPN is a list of strings; non-UTF-8 ids cannot be represented
        // and are omitted (see `to_xray_json`).
        let protocols: Vec<Value> = tls
            .alpn
            .iter()
            .filter_map(|protocol| std::str::from_utf8(protocol).ok())
            .map(|protocol| Value::String(protocol.to_owned()))
            .collect();
        if !protocols.is_empty() {
            settings.insert("alpn".to_owned(), Value::Array(protocols));
        }
    }
    if tls.allow_insecure {
        settings.insert("allowInsecure".to_owned(), Value::Bool(true));
    }
    if tls.min_version == TlsVersion::Tls12 {
        settings.insert("minVersion".to_owned(), text("1.2"));
    }
    if let Some(fingerprint) = &tls.fingerprint {
        settings.insert("fingerprint".to_owned(), text(fingerprint));
    }
    Value::Object(settings)
}

fn shadowtls_settings(shadow: &ShadowTlsOptions) -> Value {
    let mut settings = Map::new();
    if let Some(server_name) = &shadow.server_name {
        settings.insert("serverName".to_owned(), text(server_name));
    }
    settings.insert("password".to_owned(), text(shadow.password.expose()));
    settings.insert("version".to_owned(), Value::from(shadow.version));
    Value::Object(settings)
}

fn reality_settings(reality: &RealityOptions) -> Value {
    let mut settings = Map::new();
    if let Some(server_name) = &reality.server_name {
        settings.insert("serverName".to_owned(), text(server_name));
    }
    settings.insert(
        "publicKey".to_owned(),
        text(&base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(reality.public_key)),
    );
    if !reality.short_id.is_empty() {
        settings.insert("shortId".to_owned(), text(&hex(&reality.short_id)));
    }
    if let Some(fingerprint) = &reality.fingerprint {
        settings.insert("fingerprint".to_owned(), text(fingerprint));
    }
    if let Some(spider_x) = &reality.spider_x {
        settings.insert("spiderX".to_owned(), text(spider_x));
    }
    if let Some(mldsa65_verify) = &reality.mldsa65_verify {
        settings.insert(
            "mldsa65Verify".to_owned(),
            text(&base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(mldsa65_verify)),
        );
    }
    if let Some(reality_timeout) = reality.reality_timeout {
        settings.insert(
            "realityTimeout".to_owned(),
            Value::from(reality_timeout.as_secs()),
        );
    }
    Value::Object(settings)
}

fn ws_settings(ws: &WsOptions) -> Value {
    let mut settings = Map::new();
    settings.insert("path".to_owned(), text(&ws.path));
    let mut headers = Map::new();
    if let Some(host) = &ws.host {
        headers.insert("Host".to_owned(), text(host));
    }
    if let Some(subprotocol) = &ws.subprotocol {
        headers.insert("Sec-WebSocket-Protocol".to_owned(), text(subprotocol));
    }
    if !headers.is_empty() {
        settings.insert("headers".to_owned(), Value::Object(headers));
    }
    Value::Object(settings)
}

fn grpc_settings(grpc: &GrpcOptions) -> Value {
    object([("serviceName", text(&grpc.service_name))])
}

/// `httpupgradeSettings`; omitted when they are the parser defaults.
fn http_settings(http: &HttpUpgradeOptions) -> Option<Value> {
    if http.host.is_none() && http.path == "/" {
        return None;
    }
    let mut settings = Map::new();
    if let Some(host) = &http.host {
        settings.insert("host".to_owned(), text(host));
    }
    settings.insert("path".to_owned(), text(&http.path));
    Some(Value::Object(settings))
}

/// `xhttpSettings`; omitted when they are the parser defaults.
fn xhttp_settings(http: &HttpOptions) -> Option<Value> {
    let extra = xhttp_extra_value(&http.extra);
    if http.host.is_none() && http.path == "/" && http.mode == XhttpMode::Auto && extra.is_none() {
        return None;
    }
    let mut settings = Map::new();
    if http.mode != XhttpMode::Auto {
        settings.insert("mode".to_owned(), text(http.mode.name()));
    }
    if let Some(host) = &http.host {
        settings.insert("host".to_owned(), text(host));
    }
    if http.path != "/" {
        settings.insert("path".to_owned(), text(&http.path));
    }
    if let Some(extra) = extra {
        settings.insert("extra".to_owned(), extra);
    }
    Some(Value::Object(settings))
}

/// `xhttpSettings.extra`, in Xray's flat shape; `None` when default.
fn xhttp_extra_value(extra: &XhttpExtra) -> Option<Value> {
    if extra.is_default() {
        return None;
    }
    let mut object = Map::new();
    if extra.uplink_http_method != XhttpUplinkMethod::Post {
        object.insert(
            "uplinkHTTPMethod".to_owned(),
            text(extra.uplink_http_method.name()),
        );
    }
    if extra.uplink_data_placement != XhttpDataPlacement::Auto {
        object.insert(
            "uplinkDataPlacement".to_owned(),
            text(extra.uplink_data_placement.name()),
        );
    }
    if let Some(key) = &extra.uplink_data_key {
        object.insert("uplinkDataKey".to_owned(), text(key));
    }
    if let Some(range) = extra.uplink_chunk_size {
        object.insert("uplinkChunkSize".to_owned(), range.to_xray_json());
    }
    if let Some(range) = extra.max_each_post {
        object.insert("scMaxEachPostBytes".to_owned(), range.to_xray_json());
    }
    let padding = &extra.padding;
    let default = XhttpPadding::default();
    if padding.bytes != default.bytes {
        object.insert("xPaddingBytes".to_owned(), padding.bytes.to_xray_json());
    }
    if padding.obfs_mode {
        object.insert("xPaddingObfsMode".to_owned(), Value::Bool(true));
    }
    if padding.key != default.key {
        object.insert("xPaddingKey".to_owned(), text(&padding.key));
    }
    if padding.header != default.header {
        object.insert("xPaddingHeader".to_owned(), text(&padding.header));
    }
    if padding.placement != XhttpPaddingPlacement::QueryInHeader {
        object.insert(
            "xPaddingPlacement".to_owned(),
            text(padding.placement.name()),
        );
    }
    if padding.method != XhttpPaddingMethod::RepeatX {
        object.insert("xPaddingMethod".to_owned(), text(padding.method.name()));
    }
    for (key, value) in &extra.other {
        object.insert(key.clone(), value.to_json());
    }
    if object.is_empty() {
        None
    } else {
        Some(Value::Object(object))
    }
}

fn mux_value(mux: &MuxConfig) -> Option<Value> {
    if !mux.enabled
        && mux.concurrency.is_none()
        && mux.xudp_concurrency.is_none()
        && mux.xudp_proxy_udp443 == Udp443Policy::Allow
    {
        return None;
    }
    let mut object = Map::new();
    object.insert("enabled".to_owned(), Value::Bool(mux.enabled));
    if let Some(concurrency) = mux.concurrency {
        object.insert("concurrency".to_owned(), Value::from(concurrency));
    }
    if let Some(concurrency) = mux.xudp_concurrency {
        object.insert("xudpConcurrency".to_owned(), Value::from(concurrency));
    }
    if mux.xudp_proxy_udp443 != Udp443Policy::Allow {
        let policy = match mux.xudp_proxy_udp443 {
            Udp443Policy::Allow => "allow",
            Udp443Policy::Reject => "reject",
            Udp443Policy::Skip => "skip",
        };
        object.insert("xudpProxyUDP443".to_owned(), Value::from(policy));
    }
    Some(Value::Object(object))
}

fn preconnect_value(preconnect: &PreconnectConfig) -> Option<Value> {
    if preconnect.mode == PreconnectMode::Auto
        && preconnect.connections.is_none()
        && preconnect.ttl_seconds.is_none()
    {
        return None;
    }
    let mut object = Map::new();
    object.insert(
        "mode".to_owned(),
        Value::String(preconnect.mode.as_str().to_owned()),
    );
    // Legacy boolean, kept so older builds still read the pool on/off.
    object.insert("enabled".to_owned(), Value::Bool(preconnect.enabled()));
    if let Some(connections) = preconnect.connections {
        object.insert("connections".to_owned(), Value::from(connections));
    }
    if let Some(ttl) = preconnect.ttl_seconds {
        object.insert("ttlSeconds".to_owned(), Value::from(ttl));
    }
    Some(Value::Object(object))
}

fn sockopt_value(sockopt: &SockOpt) -> Option<Value> {
    let mut object = Map::new();
    if let Some(mark) = sockopt.mark {
        object.insert("mark".to_owned(), Value::from(mark));
    }
    if let Some(tcp_no_delay) = sockopt.tcp_no_delay {
        object.insert("tcpNoDelay".to_owned(), Value::Bool(tcp_no_delay));
    }
    if let Some(tcp_fast_open) = sockopt.tcp_fast_open {
        object.insert("tcpFastOpen".to_owned(), Value::Bool(tcp_fast_open));
    }
    if let Some(domain_strategy) = &sockopt.domain_strategy {
        object.insert("domainStrategy".to_owned(), text(domain_strategy));
    }
    if let Some(happy_eyeballs) = &sockopt.happy_eyeballs {
        object.insert("happyEyeballs".to_owned(), text(happy_eyeballs));
    }
    if let Some(dial_timeout) = sockopt.dial_timeout.filter(|timeout| !timeout.is_zero()) {
        object.insert(
            "dialTimeout".to_owned(),
            Value::from(dial_timeout.as_secs()),
        );
    }
    if object.is_empty() {
        None
    } else {
        Some(Value::Object(object))
    }
}

fn peer_value(peer: &WgPeer) -> Value {
    let mut object = Map::new();
    object.insert("publicKey".to_owned(), text(&peer.public_key));
    if let Some(endpoint) = &peer.endpoint {
        object.insert("endpoint".to_owned(), text(endpoint));
    }
    object.insert(
        "allowedIPs".to_owned(),
        Value::Array(peer.allowed_ips.iter().map(|ip| text(ip)).collect()),
    );
    if let Some(keep_alive) = peer.keep_alive {
        object.insert("keepAlive".to_owned(), Value::from(keep_alive));
    }
    Value::Object(object)
}

fn plugin_value(plugin: &SsPlugin) -> String {
    match &plugin.options {
        Some(options) => format!("{};{options}", plugin.name),
        None => plugin.name.clone(),
    }
}

fn flow_name(flow: Flow) -> &'static str {
    match flow {
        Flow::XtlsRprxVision => "xtls-rprx-vision",
    }
}

fn encryption_name(encryption: &Option<VlessEncryption>) -> String {
    match encryption {
        Some(encryption) => encryption.to_string(),
        None => "none".to_owned(),
    }
}

fn congestion_name(congestion: Congestion) -> &'static str {
    match congestion {
        Congestion::Cubic => "cubic",
        Congestion::NewReno => "new_reno",
        Congestion::Bbr => "bbr",
    }
}

fn udp_relay_mode_name(mode: UdpRelayMode) -> &'static str {
    match mode {
        UdpRelayMode::Native => "native",
        UdpRelayMode::Quic => "quic",
    }
}

fn vmess_cipher_name(cipher: VmessCipher) -> &'static str {
    match cipher {
        VmessCipher::Auto => "auto",
        VmessCipher::Aes128Gcm => "aes-128-gcm",
        VmessCipher::Chacha20Poly1305 => "chacha20-poly1305",
        VmessCipher::None => "none",
    }
}

fn ss_method_name(method: SsMethod) -> &'static str {
    match method {
        SsMethod::Aes128Gcm => "aes-128-gcm",
        SsMethod::Aes256Gcm => "aes-256-gcm",
        SsMethod::ChaCha20Poly1305 => "chacha20-poly1305",
        SsMethod::XChaCha20Poly1305 => "xchacha20-poly1305",
        SsMethod::Aead2022Aes128Gcm => "2022-blake3-aes-128-gcm",
        SsMethod::Aead2022Aes256Gcm => "2022-blake3-aes-256-gcm",
        SsMethod::Aead2022ChaCha20Poly1305 => "2022-blake3-chacha20-poly1305",
    }
}

fn hex(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        // Writing into a String is infallible; the result is still not
        // unwrapped because production code must not panic.
        let _ = write!(text, "{byte:02x}");
    }
    text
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
