//! Integration tests for the configuration model and the two-stage parser.

use std::time::Duration;

use svwin_proto::config::{
    ConfigError, Congestion, DeviceClassHint, Flow, HttpOptions, HttpUpgradeOptions, MaskItemKind,
    MkcpHeader, MkcpOptions, OutboundConfig, PacingMode, ParsedConfig, PreconnectConfig,
    PreconnectMode, Rtt, SecretString, SecurityKind, SsMethod, TcpMask, TlsVersion, TransportKind,
    Udp443Policy, UdpRelayMode, VlessEncryption, VmessCipher, WsOptions, XhttpDataPlacement,
    XhttpExtra, XhttpMode, XhttpPaddingMethod, XhttpPaddingPlacement, XhttpRange,
    XhttpUplinkMethod, XorMode, parse_config, parse_outbound_value,
};

const UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";
const REALITY_KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
/// 31 bytes: an X25519 key one byte too short.
const REALITY_KEY_31: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHg";

fn fixture(name: &str) -> String {
    let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("read {path}: {error}"))
}

fn parse_fixture(name: &str) -> ParsedConfig {
    parse_config(&fixture(name)).unwrap_or_else(|error| panic!("parse {name}: {error}"))
}

fn parse_err(json: &str) -> ConfigError {
    match parse_config(json) {
        Ok(parsed) => panic!("expected an error, got {parsed:?}"),
        Err(error) => error,
    }
}

fn config_with(protocol: &str, settings: &str, stream: &str) -> String {
    format!(
        r#"{{"api_version":1,"outbounds":[{{"tag":"proxy","protocol":"{protocol}","settings":{settings},"streamSettings":{stream}}}]}}"#
    )
}

fn vless_settings(flow: Option<&str>, address: &str, port: u16) -> String {
    let flow = flow
        .map(|flow| format!(r#","flow":"{flow}""#))
        .unwrap_or_default();
    format!(
        r#"{{"vnext":[{{"address":"{address}","port":{port},"users":[{{"id":"{UUID}"{flow}}}]}}]}}"#
    )
}

fn vless_config(flow: Option<&str>, stream: &str) -> String {
    config_with("vless", &vless_settings(flow, "example.com", 443), stream)
}

fn wireguard_config(peer_fields: &str) -> String {
    format!(
        r#"{{"api_version":1,"outbounds":[{{"tag":"wg","protocol":"wireguard","settings":{{"secretKey":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=","peers":[{{"publicKey":"Hx4dHBsaGRgXFhUUExIREA8ODQwLCgkIBwYFBAMCAQA=","endpoint":"1.2.3.4:51820"{peer_fields}}}]}}}}]}}"#
    )
}

fn assert_invalid(error: ConfigError, expected_path: &str) {
    match error {
        ConfigError::InvalidField { path, .. } => assert_eq!(path, expected_path),
        other => panic!("expected InvalidField at {expected_path}, got {other:?}"),
    }
}

/// Every rejected value must be traceable: the error names the field and
/// repeats the offending value. Serde stage errors are covered too.
fn assert_invalid_mentions(error: ConfigError, expected_path: &str, expected_value: &str) {
    let (path, message) = match error {
        ConfigError::InvalidField { path, message } => (path, message),
        ConfigError::Json { path, source } => (path, source.to_string()),
        other => panic!("expected a field error at {expected_path}, got {other:?}"),
    };
    assert_eq!(path, expected_path);
    assert!(
        message.contains(expected_value),
        "message {message:?} should mention {expected_value:?}"
    );
}

#[test]
fn ipv6_tunnel_defaults_on_and_can_be_turned_off() {
    let base = vless_config(None, "{}");
    let default = parse_config(&base).expect("valid config");
    assert!(default.config.ipv6, "an absent ipv6 keeps the IPv6 tunnel");

    let explicit = base.replacen('{', r#"{"ipv6":true,"#, 1);
    assert!(parse_config(&explicit).expect("valid config").config.ipv6);

    let off = base.replacen('{', r#"{"ipv6":false,"#, 1);
    assert!(!parse_config(&off).expect("valid config").config.ipv6);

    let invalid = base.replacen('{', r#"{"ipv6":"no","#, 1);
    assert_invalid(parse_err(&invalid), "$.ipv6");
}

#[test]
fn mtu_defaults_to_1500_and_parses_the_embedder_value() {
    let base = vless_config(None, "{}");
    let default = parse_config(&base).expect("valid config");
    assert_eq!(default.config.mtu, 1500, "an absent mtu keeps 1500");
    assert!(
        default.config.to_json().get("mtu").is_none(),
        "1500 is the default and is omitted"
    );

    let small = base.replacen('{', r#"{"mtu":1280,"#, 1);
    let parsed = parse_config(&small).expect("valid config");
    assert_eq!(parsed.config.mtu, 1280);
    assert_eq!(
        parsed.config.to_json().get("mtu").and_then(|v| v.as_u64()),
        Some(1280),
        "a non-default mtu round-trips"
    );

    for invalid in [r#""1500""#, "0", "575", "65536", "-1"] {
        let json = base.replacen('{', &format!(r#"{{"mtu":{invalid},"#), 1);
        assert_invalid(parse_err(&json), "$.mtu");
    }
}

#[test]
fn pacing_defaults_to_auto_and_round_trips() {
    let base = vless_config(None, "{}");
    let default = parse_config(&base).expect("valid config");
    assert_eq!(default.config.pacing, PacingMode::Auto);
    assert!(
        default.config.to_json().get("pacing").is_none(),
        "auto is the default and is omitted"
    );

    for (value, expected) in [
        ("auto", PacingMode::Auto),
        ("on", PacingMode::On),
        ("off", PacingMode::Off),
    ] {
        let json = base.replacen('{', &format!(r#"{{"pacing":"{value}","#), 1);
        let parsed = parse_config(&json).expect("valid config");
        assert_eq!(parsed.config.pacing, expected);
        assert_eq!(
            parsed
                .config
                .to_json()
                .get("pacing")
                .and_then(serde_json::Value::as_str),
            (expected != PacingMode::Auto).then_some(value)
        );
    }

    let invalid = base.replacen('{', r#"{"pacing":"sometimes","#, 1);
    let parsed = parse_config(&invalid).expect("an unknown pacing is tolerated");
    assert_eq!(parsed.config.pacing, PacingMode::Auto);
    assert!(
        parsed
            .warnings
            .iter()
            .any(|warning| warning.contains("pacing"))
    );
}

#[test]
fn device_class_defaults_to_auto_and_round_trips() {
    let base = vless_config(None, "{}");
    let default = parse_config(&base).expect("valid config");
    assert_eq!(default.config.device_class, DeviceClassHint::Auto);
    assert!(
        default.config.to_json().get("device_class").is_none(),
        "auto is the default and is omitted"
    );

    for (value, expected) in [
        ("auto", DeviceClassHint::Auto),
        ("phone", DeviceClassHint::Phone),
        ("desktop", DeviceClassHint::Desktop),
    ] {
        let json = base.replacen('{', &format!(r#"{{"device_class":"{value}","#), 1);
        let parsed = parse_config(&json).expect("valid config");
        assert_eq!(parsed.config.device_class, expected);
        assert_eq!(
            parsed
                .config
                .to_json()
                .get("device_class")
                .and_then(serde_json::Value::as_str),
            (expected != DeviceClassHint::Auto).then_some(value)
        );
    }

    let invalid = base.replacen('{', r#"{"device_class":"tablet","#, 1);
    let parsed = parse_config(&invalid).expect("an unknown device class is tolerated");
    assert_eq!(parsed.config.device_class, DeviceClassHint::Auto);
    assert!(
        parsed
            .warnings
            .iter()
            .any(|warning| warning.contains("device_class"))
    );

    let wrong_type = base.replacen('{', r#"{"device_class":1,"#, 1);
    assert_invalid(parse_err(&wrong_type), "$.device_class");
}

#[test]
fn geo_file_paths_are_optional() {
    let base = vless_config(None, "{}");
    let with_geo = base.replacen(
        '{',
        r#"{"geo":{"geoip":"/data/geoip.dat","geosite":"/data/geosite.dat"},"#,
        1,
    );
    let config = parse_config(&with_geo).expect("valid config").config;
    assert_eq!(config.geo.geoip.as_deref(), Some("/data/geoip.dat"));
    assert_eq!(config.geo.geosite.as_deref(), Some("/data/geosite.dat"));

    assert!(
        parse_config(&base)
            .expect("valid config")
            .config
            .geo
            .is_empty()
    );

    let blank = base.replacen('{', r#"{"geo":{"geoip":"  "},"#, 1);
    assert!(
        parse_config(&blank)
            .expect("valid config")
            .config
            .geo
            .is_empty(),
        "blank paths mean no file"
    );

    let invalid = base.replacen('{', r#"{"geo":{"geoip":1},"#, 1);
    assert_invalid(parse_err(&invalid), "geo.geoip");
}

#[test]
fn vless_reality_vision_fixture() {
    let parsed = parse_fixture("vless-reality-vision.json");
    assert_eq!(parsed.config.api_version, 1);
    match &parsed.config.outbounds[0] {
        OutboundConfig::Vless {
            base,
            uuid,
            flow,
            encryption,
        } => {
            assert_eq!(base.tag, "proxy");
            assert_eq!(base.endpoint.host, "reality.example.com");
            assert_eq!(base.endpoint.port, 443);
            assert_eq!(base.transport, TransportKind::Tcp);
            assert_eq!(uuid.to_string(), UUID);
            assert_eq!(*flow, Some(Flow::XtlsRprxVision));
            assert_eq!(*encryption, None);
            match &base.security {
                SecurityKind::Reality(reality) => {
                    assert_eq!(reality.server_name.as_deref(), Some("www.example.com"));
                    assert_eq!(
                        reality.public_key,
                        std::array::from_fn::<u8, 32, _>(|index| index as u8)
                    );
                    assert_eq!(
                        reality.short_id,
                        vec![0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef]
                    );
                    assert_eq!(reality.fingerprint.as_deref(), Some("chrome"));
                }
                other => panic!("expected REALITY, got {other:?}"),
            }
        }
        other => panic!("expected VLESS, got {other:?}"),
    }
}

#[test]
fn shadowsocks_fixture() {
    let parsed = parse_fixture("shadowsocks.json");
    match &parsed.config.outbounds[0] {
        OutboundConfig::Shadowsocks {
            tag,
            endpoint,
            method,
            password,
            plugin,
            udp,
            mux,
        } => {
            assert_eq!(tag, "ss");
            assert_eq!(endpoint.host, "ss.example.com");
            assert_eq!(endpoint.port, 8388);
            assert_eq!(*method, SsMethod::Aes256Gcm);
            assert_eq!(password.expose(), "s3cr3t");
            assert_eq!(format!("{password:?}"), "[redacted]");
            assert!(plugin.is_none());
            // Default: UDP relay off.
            assert!(!udp);
            // Default: mux off.
            assert!(!mux.enabled);
        }
        other => panic!("expected Shadowsocks, got {other:?}"),
    }
}

#[test]
fn trojan_ws_tls_fixture() {
    let parsed = parse_fixture("trojan-ws-tls.json");
    match &parsed.config.outbounds[0] {
        OutboundConfig::Trojan { base, password } => {
            assert_eq!(password.expose(), "passw0rd");
            assert_eq!(
                base.transport,
                TransportKind::Ws(WsOptions {
                    path: "/ws".to_string(),
                    host: Some("trojan.example.com".to_string()),
                    subprotocol: None,
                })
            );
            match &base.security {
                SecurityKind::Tls(tls) => {
                    assert_eq!(tls.server_name.as_deref(), Some("trojan.example.com"));
                    assert_eq!(tls.alpn, vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
                    // Default: TLS 1.3.
                    assert_eq!(tls.min_version, TlsVersion::Tls13);
                    assert!(!tls.allow_insecure);
                }
                other => panic!("expected TLS, got {other:?}"),
            }
            // Default: mux off.
            assert!(!base.mux.enabled);
        }
        other => panic!("expected Trojan, got {other:?}"),
    }
}

/// Xray accepts the ws `Host` both as `wsSettings.host` and as
/// `wsSettings.headers.Host`; configs in the wild use either.
#[test]
fn websocket_host_is_read_from_both_spellings() {
    let ws = |settings: &str| {
        let json = vless_config(None, settings);
        let parsed = parse_config(&json).expect("valid ws config");
        let OutboundConfig::Vless { base, .. } = &parsed.config.outbounds[0] else {
            panic!("expected a VLESS outbound");
        };
        match &base.transport {
            TransportKind::Ws(options) => options.clone(),
            other => panic!("expected ws, got {other:?}"),
        }
    };

    assert_eq!(
        ws(r#"{"network":"ws","wsSettings":{"path":"/ws","host":"top.example"}}"#).host,
        Some("top.example".to_string()),
        "the top-level host field must not be ignored"
    );
    assert_eq!(
        ws(r#"{"network":"ws","wsSettings":{"path":"/ws","headers":{"Host":"header.example"}}}"#)
            .host,
        Some("header.example".to_string())
    );
    // Both present: the top-level field wins, as in Xray (the header is a
    // deprecated alias folded in only when host is empty).
    assert_eq!(
        ws(r#"{"network":"ws","wsSettings":{"path":"/ws","host":"top.example","headers":{"Host":"header.example"}}}"#)
            .host,
        Some("top.example".to_string())
    );
}

#[test]
fn trojan_security_none_is_accepted() {
    let json = config_with(
        "trojan",
        r#"{"servers":[{"address":"127.0.0.1","port":8080,"password":"passw0rd"}]}"#,
        r#"{"network":"tcp","security":"none"}"#,
    );
    let parsed = parse_config(&json).expect("plain Trojan config");
    match &parsed.config.outbounds[0] {
        OutboundConfig::Trojan { base, password } => {
            assert_eq!(password.expose(), "passw0rd");
            assert_eq!(base.transport, TransportKind::Tcp);
            assert_eq!(base.security, SecurityKind::None);
        }
        other => panic!("expected Trojan, got {other:?}"),
    }
}

#[test]
fn config_v1_fixture() {
    let parsed = parse_fixture("config-v1.json");
    assert_eq!(parsed.config.api_version, 1);
    assert_eq!(parsed.config.dns.servers.len(), 1);
    assert_eq!(parsed.config.dns.servers[0].address, "1.1.1.1");
    assert!(parsed.config.routing.rules.is_empty());
    assert_eq!(parsed.config.identity.hwid, "1");
    assert_eq!(parsed.config.identity.mode, "preset");
    assert!(parsed.warnings.is_empty(), "{:?}", parsed.warnings);
    match &parsed.config.outbounds[0] {
        OutboundConfig::Vless { flow, .. } => assert_eq!(*flow, None),
        other => panic!("expected VLESS, got {other:?}"),
    }
}

#[test]
fn unknown_protocol_fixture() {
    match parse_err(&fixture("invalid-unknown-protocol.json")) {
        ConfigError::UnknownProtocol { tag, protocol } => {
            assert_eq!(tag, "mystery");
            assert_eq!(protocol, "hysteria3");
        }
        other => panic!("expected UnknownProtocol, got {other:?}"),
    }
}

#[test]
fn missing_api_version_is_rejected() {
    assert!(matches!(
        parse_err(r#"{"outbounds":[]}"#),
        ConfigError::MissingApiVersion
    ));
}

#[test]
fn unsupported_api_version_is_rejected() {
    assert!(matches!(
        parse_err(r#"{"api_version":2}"#),
        ConfigError::UnsupportedApiVersion(2)
    ));
}

#[test]
fn duplicate_tags_are_rejected() {
    let json = r#"{"api_version":1,"outbounds":[
        {"tag":"dup","protocol":"freedom","settings":{}},
        {"tag":"dup","protocol":"blackhole","settings":{}}
    ]}"#;
    assert!(matches!(
        parse_err(json),
        ConfigError::DuplicateTag(tag) if tag == "dup"
    ));
}

#[test]
fn malformed_json_reports_the_root_path() {
    match parse_err("{") {
        ConfigError::Json { path, .. } => assert_eq!(path, "$"),
        other => panic!("expected Json, got {other:?}"),
    }
}

#[test]
fn endpoint_port_must_not_be_zero() {
    let json = config_with("vless", &vless_settings(None, "example.com", 0), "{}");
    assert_invalid(parse_err(&json), "outbounds[0].settings.vnext[0].port");
}

#[test]
fn endpoint_port_out_of_range_is_rejected() {
    for port in ["-1", "65536", "4294967296"] {
        let settings = format!(
            r#"{{"vnext":[{{"address":"example.com","port":{port},"users":[{{"id":"{UUID}"}}]}}]}}"#
        );
        let json = config_with("vless", &settings, "{}");
        assert_invalid(parse_err(&json), "outbounds[0].settings.vnext[0].port");
    }
}

#[test]
fn endpoint_port_boundaries_are_accepted() {
    for port in [1u16, 65535] {
        let json = config_with("vless", &vless_settings(None, "example.com", port), "{}");
        let parsed = parse_config(&json).unwrap_or_else(|error| panic!("port {port}: {error}"));
        match &parsed.config.outbounds[0] {
            OutboundConfig::Vless { base, .. } => assert_eq!(base.endpoint.port, port),
            other => panic!("expected VLESS, got {other:?}"),
        }
    }
}

#[test]
fn endpoint_host_must_not_be_empty() {
    let json = config_with("vless", &vless_settings(None, "", 443), "{}");
    assert_invalid(parse_err(&json), "outbounds[0].settings.vnext[0].address");
}

#[test]
fn vless_uuid_must_be_valid() {
    let settings =
        r#"{"vnext":[{"address":"example.com","port":443,"users":[{"id":"not-a-uuid"}]}]}"#;
    let json = config_with("vless", settings, "{}");
    assert_invalid(
        parse_err(&json),
        "outbounds[0].settings.vnext[0].users[0].id",
    );
}

#[test]
fn vless_flow_must_be_known() {
    let json = vless_config(Some("xtls-rprx-direct"), "{}");
    assert_invalid(
        parse_err(&json),
        "outbounds[0].settings.vnext[0].users[0].flow",
    );
}

fn vless_encryption_of(settings: &str) -> (String, Option<VlessEncryption>) {
    let json = config_with("vless", settings, "{}");
    let parsed = parse_config(&json).expect("parse vless encryption");
    let OutboundConfig::Vless { encryption, .. } = &parsed.config.outbounds[0] else {
        panic!("expected a VLESS outbound");
    };
    (json, encryption.clone())
}

fn vless_settings_with_encryption(encryption: &str) -> String {
    format!(
        r#"{{"vnext":[{{"address":"example.com","port":443,"users":[{{"id":"{UUID}","encryption":"{encryption}"}}]}}]}}"#
    )
}

#[test]
fn vless_encryption_string_is_parsed_and_round_trips() {
    use base64::Engine as _;
    let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let x25519 = engine.encode([7u8; 32]);
    let mlkem = engine.encode(vec![9u8; 1184]);
    let encryption =
        format!("mlkem768x25519plus.xorpub.0rtt.100-111-1111.75-0-111.{x25519}.{mlkem}");

    let settings = vless_settings_with_encryption(&encryption);
    let (json, parsed) = vless_encryption_of(&settings);
    let parsed = parsed.expect("encryption should be present");
    assert_eq!(parsed.mode, XorMode::XorPub);
    assert_eq!(parsed.xor_mode(), 1);
    assert_eq!(parsed.rtt(), Rtt::ZeroRtt);
    assert_eq!(parsed.rtt().seconds(), 1);
    assert_eq!(parsed.padding.as_deref(), Some("100-111-1111.75-0-111"));
    assert_eq!(parsed.keys.len(), 2);
    assert_eq!(parsed.keys[0], vec![7u8; 32]);
    assert_eq!(parsed.keys[1].len(), 1184);

    let config = parse_config(&json).expect("parse vless encryption");
    let out = config.config.outbounds[0].to_xray_json();
    assert_eq!(
        out["settings"]["vnext"][0]["users"][0]["encryption"].as_str(),
        Some(encryption.as_str()),
        "the raw string is written back unchanged"
    );
    assert_eq!(
        parse_outbound_value(&out).expect("round trip"),
        config.config.outbounds[0]
    );
}

#[test]
fn vless_encryption_none_means_no_encryption() {
    for value in ["none", ""] {
        let (json, encryption) = vless_encryption_of(&vless_settings_with_encryption(value));
        assert_eq!(encryption, None, "{value:?} should disable encryption");
        let out = parse_config(&json)
            .expect("parse vless encryption")
            .config
            .outbounds[0]
            .to_xray_json();
        assert_eq!(
            out["settings"]["vnext"][0]["users"][0]["encryption"].as_str(),
            Some("none")
        );
    }
}

#[test]
fn vless_encryption_rejects_a_bad_key() {
    use base64::Engine as _;
    let short = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([1u8; 31]);
    let json = config_with(
        "vless",
        &vless_settings_with_encryption(&format!("mlkem768x25519plus.native.0rtt.{short}")),
        "{}",
    );
    assert_invalid_mentions(
        parse_err(&json),
        "outbounds[0].settings.vnext[0].users[0].encryption",
        "got 31 bytes",
    );
}

#[test]
fn vision_requires_tcp_and_tls() {
    // No TLS at all.
    match parse_err(&vless_config(Some("xtls-rprx-vision"), "{}")) {
        ConfigError::Incompatible { path, .. } => {
            assert_eq!(path, "outbounds[0].settings.vnext[0].users[0].flow");
        }
        other => panic!("expected Incompatible, got {other:?}"),
    }

    // TLS but over WebSocket.
    let stream = r#"{"network":"ws","security":"tls","tlsSettings":{"serverName":"example.com","alpn":["h2"]}}"#;
    assert!(matches!(
        parse_err(&vless_config(Some("xtls-rprx-vision"), stream)),
        ConfigError::Incompatible { .. }
    ));
}

#[test]
fn reality_over_xhttp_and_grpc_is_accepted() {
    for network in ["xhttp", "grpc"] {
        let transport = match network {
            "xhttp" => {
                r#","xhttpSettings":{"path":"/down","host":"cdn.example.com","mode":"auto"}"#
            }
            _ => r#","grpcSettings":{"serviceName":"svc"}"#,
        };
        let stream = format!(
            r#"{{"network":"{network}","security":"reality","realitySettings":{{"serverName":"www.example.com","publicKey":"{REALITY_KEY}","shortId":"0123","fingerprint":"firefox","spiderX":"/"}}{transport}}}"#
        );
        let parsed = parse_config(&vless_config(None, &stream)).expect("parse");
        match &parsed.config.outbounds[0] {
            OutboundConfig::Vless { base, .. } => {
                match (network, &base.transport) {
                    ("xhttp", TransportKind::Xhttp(options)) => {
                        assert_eq!(options.path, "/down");
                        assert_eq!(options.host.as_deref(), Some("cdn.example.com"));
                        assert_eq!(options.mode, XhttpMode::Auto);
                    }
                    ("grpc", TransportKind::Grpc(options)) => {
                        assert_eq!(options.service_name, "svc");
                    }
                    other => panic!("expected {network}, got {other:?}"),
                }
                match &base.security {
                    SecurityKind::Reality(reality) => {
                        assert_eq!(reality.server_name.as_deref(), Some("www.example.com"));
                        assert_eq!(reality.short_id, vec![0x01, 0x23]);
                        assert_eq!(reality.fingerprint.as_deref(), Some("firefox"));
                        assert_eq!(reality.spider_x.as_deref(), Some("/"));
                    }
                    other => panic!("expected REALITY, got {other:?}"),
                }
            }
            other => panic!("expected VLESS, got {other:?}"),
        }
    }
}

#[test]
fn reality_rejects_streams_xray_does_not_support() {
    for (network, transport) in [
        ("ws", r#","wsSettings":{"path":"/"}"#),
        ("httpupgrade", ""),
        ("mkcp", ""),
    ] {
        let stream = format!(
            r#"{{"network":"{network}","security":"reality","realitySettings":{{"publicKey":"{REALITY_KEY}","shortId":"01"}}{transport}}}"#
        );
        let error = parse_err(&vless_config(None, &stream));
        assert!(
            matches!(error, ConfigError::Incompatible { .. }),
            "{network}: expected Incompatible, got {error:?}"
        );
    }
    // QUIC is not a VLESS transport for Xray at all.
    let stream = format!(
        r#"{{"network":"quic","security":"reality","realitySettings":{{"publicKey":"{REALITY_KEY}"}}}}"#
    );
    assert_invalid(
        parse_err(&vless_config(None, &stream)),
        "outbounds[0].streamSettings.network",
    );
}

#[test]
fn reality_mldsa65_verify_must_be_a_1952_byte_key() {
    let stream = format!(
        r#"{{"network":"tcp","security":"reality","realitySettings":{{"publicKey":"{REALITY_KEY}","shortId":"01","mldsa65Verify":"AQID"}}}}"#
    );
    let json = vless_config(None, &stream);
    assert_invalid(
        parse_err(&json),
        "outbounds[0].streamSettings.realitySettings.mldsa65Verify",
    );
}

#[test]
fn reality_timeout_is_parsed_and_must_be_positive() {
    let stream = format!(
        r#"{{"network":"tcp","security":"reality","realitySettings":{{"serverName":"www.example.com","publicKey":"{REALITY_KEY}","realityTimeout":10}}}}"#
    );
    let parsed = parse_config(&vless_config(None, &stream)).expect("realityTimeout parses");
    let OutboundConfig::Vless { base, .. } = &parsed.config.outbounds[0] else {
        panic!("expected vless");
    };
    let SecurityKind::Reality(reality) = &base.security else {
        panic!("expected reality");
    };
    assert_eq!(
        reality.reality_timeout,
        Some(std::time::Duration::from_secs(10))
    );

    let zero = stream.replace(r#""realityTimeout":10"#, r#""realityTimeout":0"#);
    assert_invalid(
        parse_err(&vless_config(None, &zero)),
        "outbounds[0].streamSettings.realitySettings.realityTimeout",
    );
}

#[test]
fn vless_shadowtls_parses() {
    let stream = r#"{"network":"tcp","security":"shadowtls","shadowtlsSettings":{"serverName":"www.example.com","password":"secret","version":3}}"#;
    let parsed = parse_config(&vless_config(None, stream)).expect("parse");
    match &parsed.config.outbounds[0] {
        OutboundConfig::Vless { base, .. } => match &base.security {
            SecurityKind::ShadowTls(shadow) => {
                assert_eq!(shadow.server_name.as_deref(), Some("www.example.com"));
                assert_eq!(shadow.password.expose(), "secret");
                assert_eq!(shadow.version, 3);
            }
            other => panic!("expected shadowtls security, got {other:?}"),
        },
        other => panic!("expected vless outbound, got {other:?}"),
    }
}

#[test]
fn shadowtls_defaults_to_v3() {
    let stream =
        r#"{"network":"tcp","security":"shadowtls","shadowtlsSettings":{"password":"secret"}}"#;
    let parsed = parse_config(&vless_config(None, stream)).expect("parse");
    let OutboundConfig::Vless { base, .. } = &parsed.config.outbounds[0] else {
        panic!("expected vless");
    };
    let SecurityKind::ShadowTls(shadow) = &base.security else {
        panic!("expected shadowtls");
    };
    assert_eq!(shadow.version, 3);
    assert_eq!(shadow.server_name, None);
}

#[test]
fn shadowtls_rejects_unsupported_version() {
    let stream = r#"{"network":"tcp","security":"shadowtls","shadowtlsSettings":{"serverName":"example.com","password":"secret","version":2}}"#;
    assert_invalid(
        parse_err(&vless_config(None, stream)),
        "outbounds[0].streamSettings.shadowtlsSettings.version",
    );
}

#[test]
fn shadowtls_requires_password() {
    let stream = r#"{"network":"tcp","security":"shadowtls","shadowtlsSettings":{"serverName":"example.com"}}"#;
    assert_invalid(
        parse_err(&vless_config(None, stream)),
        "outbounds[0].streamSettings.shadowtlsSettings.password",
    );
}

#[test]
fn shadowtls_requires_tcp() {
    let stream = r#"{"network":"ws","security":"shadowtls","shadowtlsSettings":{"serverName":"example.com","password":"secret"}}"#;
    match parse_err(&vless_config(None, stream)) {
        ConfigError::Incompatible { path, .. } => {
            assert_eq!(path, "outbounds[0].streamSettings.network");
        }
        other => panic!("expected Incompatible, got {other:?}"),
    }
}

#[test]
fn shadowtls_requires_sni_for_ip_endpoint() {
    let settings = vless_settings(None, "127.0.0.1", 443);
    let stream =
        r#"{"network":"tcp","security":"shadowtls","shadowtlsSettings":{"password":"secret"}}"#;
    let json = config_with("vless", &settings, stream);
    assert_invalid(
        parse_err(&json),
        "outbounds[0].streamSettings.shadowtlsSettings.serverName",
    );
}

#[test]
fn reality_public_key_must_be_32_bytes() {
    let stream = format!(
        r#"{{"network":"tcp","security":"reality","realitySettings":{{"publicKey":"{REALITY_KEY_31}"}}}}"#
    );
    let json = vless_config(None, &stream);
    assert_invalid(
        parse_err(&json),
        "outbounds[0].streamSettings.realitySettings.publicKey",
    );
}

#[test]
fn reality_short_id_is_at_most_8_bytes() {
    let stream = format!(
        r#"{{"network":"tcp","security":"reality","realitySettings":{{"publicKey":"{REALITY_KEY}","shortId":"0123456789abcdef01"}}}}"#
    );
    let json = vless_config(None, &stream);
    match parse_err(&json) {
        ConfigError::InvalidField { path, message } => {
            assert_eq!(path, "outbounds[0].streamSettings.realitySettings.shortId");
            assert!(message.contains("at most 8 bytes"), "{message}");
        }
        other => panic!("expected InvalidField, got {other:?}"),
    }
}

#[test]
fn reality_short_id_must_be_hex() {
    let stream = format!(
        r#"{{"network":"tcp","security":"reality","realitySettings":{{"publicKey":"{REALITY_KEY}","shortId":"zz"}}}}"#
    );
    let json = vless_config(None, &stream);
    assert_invalid(
        parse_err(&json),
        "outbounds[0].streamSettings.realitySettings.shortId",
    );
}

#[test]
fn tls_ip_endpoint_without_server_name_is_accepted_with_a_warning() {
    let settings = vless_settings(None, "127.0.0.1", 443);
    let stream = r#"{"network":"tcp","security":"tls","tlsSettings":{}}"#;
    let json = config_with("vless", &settings, stream);
    let parsed = parse_config(&json).expect("an IP endpoint is a valid certificate name");
    assert!(
        parsed
            .warnings
            .iter()
            .any(|warning| warning.contains("serverName") && warning.contains("127.0.0.1")),
        "{:?}",
        parsed.warnings
    );
}

#[test]
fn grpc_tls_requires_alpn() {
    let stream = r#"{"network":"grpc","security":"tls","grpcSettings":{"serviceName":"svc"},"tlsSettings":{"serverName":"example.com"}}"#;
    let json = vless_config(None, stream);
    assert_invalid(
        parse_err(&json),
        "outbounds[0].streamSettings.tlsSettings.alpn",
    );
}

#[test]
fn allow_insecure_parses_but_warns() {
    let stream = r#"{"network":"tcp","security":"tls","tlsSettings":{"serverName":"example.com","allowInsecure":true}}"#;
    let parsed = parse_config(&vless_config(None, stream)).expect("valid config");
    match &parsed.config.outbounds[0] {
        OutboundConfig::Vless { base, .. } => match &base.security {
            SecurityKind::Tls(tls) => assert!(tls.allow_insecure),
            other => panic!("expected TLS, got {other:?}"),
        },
        other => panic!("expected VLESS, got {other:?}"),
    }
    assert!(
        parsed
            .warnings
            .iter()
            .any(|warning| warning.contains("allowInsecure")),
        "{:?}",
        parsed.warnings
    );
}

#[test]
fn tls_min_version_defaults_to_1_3_and_accepts_explicit_1_2() {
    let default = parse_config(&vless_config(
        None,
        r#"{"network":"tcp","security":"tls","tlsSettings":{"serverName":"example.com"}}"#,
    ))
    .expect("valid config");
    let explicit = parse_config(&vless_config(
        None,
        r#"{"network":"tcp","security":"tls","tlsSettings":{"serverName":"example.com","minVersion":"1.2"}}"#,
    ))
    .expect("valid config");

    for (parsed, expected) in [(default, TlsVersion::Tls13), (explicit, TlsVersion::Tls12)] {
        match &parsed.config.outbounds[0] {
            OutboundConfig::Vless { base, .. } => match &base.security {
                SecurityKind::Tls(tls) => assert_eq!(tls.min_version, expected),
                other => panic!("expected TLS, got {other:?}"),
            },
            other => panic!("expected VLESS, got {other:?}"),
        }
    }
}

#[test]
fn unsupported_tls_version_is_rejected() {
    let stream = r#"{"network":"tcp","security":"tls","tlsSettings":{"serverName":"example.com","minVersion":"1.0"}}"#;
    assert_invalid(
        parse_err(&vless_config(None, stream)),
        "outbounds[0].streamSettings.tlsSettings.minVersion",
    );
}

#[test]
fn mux_defaults_to_disabled_and_is_parsed_when_present() {
    let settings = vless_settings(None, "example.com", 443);
    let stream = r#"{"network":"tcp","security":"none"}"#;
    let without = parse_config(&config_with("vless", &settings, stream)).expect("valid config");
    let json = format!(
        r#"{{"api_version":1,"outbounds":[{{"tag":"proxy","protocol":"vless","settings":{settings},"streamSettings":{stream},"mux":{{"enabled":true,"concurrency":8,"xudpConcurrency":16,"xudpProxyUDP443":"reject"}}}}]}}"#
    );
    let with = parse_config(&json).expect("valid config");

    match (&without.config.outbounds[0], &with.config.outbounds[0]) {
        (OutboundConfig::Vless { base: off, .. }, OutboundConfig::Vless { base: on, .. }) => {
            assert!(!off.mux.enabled);
            assert_eq!(off.mux.xudp_proxy_udp443, Udp443Policy::Allow);
            assert!(on.mux.enabled);
            assert_eq!(on.mux.concurrency, Some(8));
            assert_eq!(on.mux.xudp_concurrency, Some(16));
            assert_eq!(on.mux.xudp_proxy_udp443, Udp443Policy::Reject);
            assert_eq!(off.mux.xudp_concurrency, None);
        }
        _ => panic!("expected two VLESS outbounds"),
    }
}

#[test]
fn preconnect_defaults_to_auto_and_is_parsed_when_present() {
    let settings = vless_settings(None, "example.com", 443);
    let stream = r#"{"network":"tcp","security":"none"}"#;
    let without = parse_config(&config_with("vless", &settings, stream)).expect("valid config");
    let json = format!(
        r#"{{"api_version":1,"outbounds":[{{"tag":"proxy","protocol":"vless","settings":{settings},"streamSettings":{stream},"preconnect":{{"enabled":true,"connections":3,"ttlSeconds":15}}}}]}}"#
    );
    let with = parse_config(&json).expect("valid config");

    match (&without.config.outbounds[0], &with.config.outbounds[0]) {
        (OutboundConfig::Vless { base: auto, .. }, OutboundConfig::Vless { base: on, .. }) => {
            assert_eq!(auto.preconnect.mode, PreconnectMode::Auto);
            assert!(auto.preconnect.enabled());
            assert_eq!(auto.preconnect.connections, None);
            assert_eq!(auto.preconnect.ttl_seconds, None);
            // Legacy `enabled: true` still parses, as mode `on`.
            assert_eq!(on.preconnect.mode, PreconnectMode::On);
            assert_eq!(on.preconnect.connections, Some(3));
            assert_eq!(on.preconnect.ttl_seconds, Some(15));
        }
        _ => panic!("expected two VLESS outbounds"),
    }
}

#[test]
fn preconnect_accepts_the_tri_state_spelling() {
    let settings = vless_settings(None, "example.com", 443);
    let stream = r#"{"network":"tcp","security":"none"}"#;
    let mode_of = |preconnect: &str| {
        let json = format!(
            r#"{{"api_version":1,"outbounds":[{{"tag":"proxy","protocol":"vless","settings":{settings},"streamSettings":{stream},"preconnect":{preconnect}}}]}}"#
        );
        let parsed = parse_config(&json).expect("valid config");
        match &parsed.config.outbounds[0] {
            OutboundConfig::Vless { base, .. } => base.preconnect,
            _ => panic!("expected a VLESS outbound"),
        }
    };

    // String shorthand.
    assert_eq!(mode_of(r#""auto""#).mode, PreconnectMode::Auto);
    assert_eq!(mode_of(r#""on""#).mode, PreconnectMode::On);
    assert_eq!(mode_of(r#""off""#).mode, PreconnectMode::Off);
    // Object form with `mode`.
    assert_eq!(
        mode_of(r#"{"mode":"off","connections":2}"#),
        PreconnectConfig {
            mode: PreconnectMode::Off,
            connections: Some(2),
            ttl_seconds: None,
        }
    );
    // Legacy boolean forms keep their meaning.
    assert_eq!(mode_of(r#"{"enabled":false}"#).mode, PreconnectMode::Off);
    assert_eq!(mode_of(r#"{"enabled":true}"#).mode, PreconnectMode::On);
    // Sizing-only object: no mode specified means the `auto` default.
    assert_eq!(
        mode_of(r#"{"connections":4,"ttlSeconds":10}"#),
        PreconnectConfig {
            mode: PreconnectMode::Auto,
            connections: Some(4),
            ttl_seconds: Some(10),
        }
    );
    // An explicit tri-state spelling wins over the legacy boolean.
    assert_eq!(
        mode_of(r#"{"mode":"off","enabled":true}"#).mode,
        PreconnectMode::Off
    );
}

#[test]
fn preconnect_rejects_an_unknown_mode() {
    let settings = vless_settings(None, "example.com", 443);
    let stream = r#"{"network":"tcp","security":"none"}"#;
    for (preconnect, field) in [
        (r#""sometimes""#, "outbounds[0].preconnect"),
        (r#"{"mode":"sometimes"}"#, "outbounds[0].preconnect.mode"),
    ] {
        let json = format!(
            r#"{{"api_version":1,"outbounds":[{{"tag":"proxy","protocol":"vless","settings":{settings},"streamSettings":{stream},"preconnect":{preconnect}}}]}}"#
        );
        assert_invalid_mentions(parse_err(&json), field, "unknown preconnect mode");
    }
}

#[test]
fn preconnect_rejects_zero_sizes() {
    let settings = vless_settings(None, "example.com", 443);
    let stream = r#"{"network":"tcp","security":"none"}"#;
    let json = format!(
        r#"{{"api_version":1,"outbounds":[{{"tag":"proxy","protocol":"vless","settings":{settings},"streamSettings":{stream},"preconnect":{{"enabled":true,"connections":0}}}}]}}"#
    );
    assert_invalid_mentions(
        parse_err(&json),
        "outbounds[0].preconnect.connections",
        "at least 1",
    );
    let json = format!(
        r#"{{"api_version":1,"outbounds":[{{"tag":"proxy","protocol":"vless","settings":{settings},"streamSettings":{stream},"preconnect":{{"enabled":true,"ttlSeconds":0}}}}]}}"#
    );
    assert_invalid_mentions(
        parse_err(&json),
        "outbounds[0].preconnect.ttlSeconds",
        "positive",
    );
}

#[test]
fn mux_udp443_policy_accepts_xray_values() {
    let settings = vless_settings(None, "example.com", 443);
    let stream = r#"{"network":"tcp","security":"none"}"#;
    for (text, expected) in [
        ("allow", Udp443Policy::Allow),
        ("reject", Udp443Policy::Reject),
        ("skip", Udp443Policy::Skip),
    ] {
        let json = format!(
            r#"{{"api_version":1,"outbounds":[{{"tag":"proxy","protocol":"vless","settings":{settings},"streamSettings":{stream},"mux":{{"enabled":true,"xudpProxyUDP443":"{text}"}}}}]}}"#
        );
        let parsed = parse_config(&json).expect("valid config");
        let OutboundConfig::Vless { base, .. } = &parsed.config.outbounds[0] else {
            panic!("expected VLESS");
        };
        assert_eq!(base.mux.xudp_proxy_udp443, expected, "{text}");
    }
}

#[test]
fn mux_udp443_policy_rejects_unknown_values() {
    let settings = vless_settings(None, "example.com", 443);
    let stream = r#"{"network":"tcp","security":"none"}"#;
    let json = format!(
        r#"{{"api_version":1,"outbounds":[{{"tag":"proxy","protocol":"vless","settings":{settings},"streamSettings":{stream},"mux":{{"enabled":true,"xudpProxyUDP443":"drop"}}}}]}}"#
    );
    assert_invalid_mentions(parse_err(&json), "outbounds[0].mux.xudpProxyUDP443", "drop");
}

#[test]
fn mux_concurrency_rejects_zero() {
    let settings = vless_settings(None, "example.com", 443);
    let json = format!(
        r#"{{"api_version":1,"outbounds":[{{"tag":"proxy","protocol":"vless","settings":{settings},"mux":{{"enabled":true,"concurrency":0}}}}]}}"#
    );
    assert_invalid_mentions(parse_err(&json), "outbounds[0].mux.concurrency", "0");
}

#[test]
fn mux_concurrency_boundaries_are_accepted() {
    let settings = vless_settings(None, "example.com", 443);
    for concurrency in [1u16, 65535] {
        let json = format!(
            r#"{{"api_version":1,"outbounds":[{{"tag":"proxy","protocol":"vless","settings":{settings},"mux":{{"enabled":true,"concurrency":{concurrency}}}}}]}}"#
        );
        let parsed = parse_config(&json).expect("valid mux concurrency");
        let OutboundConfig::Vless { base, .. } = &parsed.config.outbounds[0] else {
            panic!("expected VLESS");
        };
        assert_eq!(base.mux.concurrency, Some(concurrency));
    }
}

#[test]
fn mux_xudp_concurrency_zero_keeps_xray_fallback_semantics() {
    let settings = vless_settings(None, "example.com", 443);
    let json = format!(
        r#"{{"api_version":1,"outbounds":[{{"tag":"proxy","protocol":"vless","settings":{settings},"mux":{{"enabled":true,"concurrency":8,"xudpConcurrency":0}}}}]}}"#
    );
    let parsed = parse_config(&json).expect("xudp concurrency 0 means fallback");
    let OutboundConfig::Vless { base, .. } = &parsed.config.outbounds[0] else {
        panic!("expected VLESS");
    };
    assert_eq!(base.mux.concurrency, Some(8));
    assert_eq!(base.mux.xudp_concurrency, Some(0));
}

#[test]
fn mux_without_xudp_keeps_xudp_pool_unset() {
    let settings = vless_settings(None, "example.com", 443);
    let json = format!(
        r#"{{"api_version":1,"outbounds":[{{"tag":"proxy","protocol":"vless","settings":{settings},"mux":{{"enabled":true,"concurrency":4}}}}]}}"#
    );
    let parsed = parse_config(&json).expect("valid mux without xudp settings");
    let OutboundConfig::Vless { base, .. } = &parsed.config.outbounds[0] else {
        panic!("expected VLESS");
    };
    assert_eq!(base.mux.concurrency, Some(4));
    assert_eq!(base.mux.xudp_concurrency, None);
    assert_eq!(base.mux.xudp_proxy_udp443, Udp443Policy::Allow);
}

#[test]
fn mux_concurrency_above_u16_is_rejected_with_the_expected_type() {
    let settings = vless_settings(None, "example.com", 443);
    let json = format!(
        r#"{{"api_version":1,"outbounds":[{{"tag":"proxy","protocol":"vless","settings":{settings},"mux":{{"enabled":true,"concurrency":65536}}}}]}}"#
    );
    // The offending value itself is never echoed (it may be a secret in the
    // wrong field); the path and the expected type stay.
    assert_invalid_mentions(
        parse_err(&json),
        "outbounds[0].mux.concurrency",
        "expected u16",
    );
}

#[test]
fn mux_xudp_concurrency_above_u16_is_rejected_with_the_expected_type() {
    let settings = vless_settings(None, "example.com", 443);
    let json = format!(
        r#"{{"api_version":1,"outbounds":[{{"tag":"proxy","protocol":"vless","settings":{settings},"mux":{{"enabled":true,"xudpConcurrency":65536}}}}]}}"#
    );
    assert_invalid_mentions(
        parse_err(&json),
        "outbounds[0].mux.xudpConcurrency",
        "expected u16",
    );
}

#[test]
fn mux_unknown_field_does_not_break_parse() {
    let settings = vless_settings(None, "example.com", 443);
    let json = format!(
        r#"{{"api_version":1,"outbounds":[{{"tag":"proxy","protocol":"vless","settings":{settings},"mux":{{"enabled":true,"concurrency":2,"futureMuxOption":true}}}}]}}"#
    );
    let parsed = parse_config(&json).expect("unknown mux field is ignored");
    let OutboundConfig::Vless { base, .. } = &parsed.config.outbounds[0] else {
        panic!("expected VLESS");
    };
    assert!(base.mux.enabled);
    assert_eq!(base.mux.concurrency, Some(2));
}

#[test]
fn unknown_fields_become_warnings() {
    let settings = format!(
        r#"{{"vnext":[{{"address":"example.com","port":443,"users":[{{"id":"{UUID}"}}]}}],"futureOption":true}}"#
    );
    let stream = r#"{"network":"tcp","security":"none","futureStreamOption":1}"#;
    let parsed = parse_config(&config_with("vless", &settings, stream)).expect("valid config");
    assert!(
        parsed
            .warnings
            .iter()
            .any(|warning| warning.contains("settings.futureOption")),
        "{:?}",
        parsed.warnings
    );
    assert!(
        parsed
            .warnings
            .iter()
            .any(|warning| warning.contains("streamSettings.futureStreamOption")),
        "{:?}",
        parsed.warnings
    );
}

#[test]
fn direct_and_block_outbounds() {
    let parsed = parse_config(
        r#"{"api_version":1,"outbounds":[{"protocol":"freedom"},{"protocol":"blackhole"}]}"#,
    )
    .expect("valid config");
    assert_eq!(
        parsed.config.outbounds,
        vec![OutboundConfig::Direct, OutboundConfig::Block]
    );
    assert_eq!(parsed.config.outbounds[0].tag(), "direct");
    assert_eq!(parsed.config.outbounds[1].tag(), "block");
}

#[test]
fn routing_rules_are_typed_from_raw_json() {
    let parsed = parse_config(
        r#"{"api_version":1,"routing":{"rules":[
            {"domain":["full:example.com","keyword:ads"],"port":"443,8443","network":"tcp","outboundTag":"proxy"},
            {"ip":["10.0.0.0/8","2001:db8::1"],"port":53,"outboundTag":"direct"},
            {"balancerTag":"fast"},
            {"domain":["geosite:cn"],"outboundTag":"direct"}
        ]}}"#,
    )
    .expect("valid routing config");
    let rules = &parsed.config.routing.rules;
    assert_eq!(rules.len(), 3, "the balancer-only rule is dropped");
    assert_eq!(rules[0].domain, vec!["full:example.com", "keyword:ads"]);
    assert_eq!(rules[0].port.as_deref(), Some("443,8443"));
    assert_eq!(rules[0].network.as_deref(), Some("tcp"));
    assert_eq!(rules[0].outbound_tag, "proxy");
    assert_eq!(rules[1].ip, vec!["10.0.0.0/8", "2001:db8::1"]);
    assert_eq!(
        rules[1].port.as_deref(),
        Some("53"),
        "numbers become strings"
    );
    assert_eq!(rules[2].outbound_tag, "direct");
    assert!(
        parsed
            .warnings
            .iter()
            .any(|warning| warning.contains("balancer")),
        "{:?}",
        parsed.warnings
    );
}

#[test]
fn unicode_and_escaped_strings_round_trip() {
    // Raw UTF-8 and \u escapes in one document: tags, hosts, ws path with a
    // NUL, and an escaped emoji in a password.
    let json = r#"{"api_version":1,"outbounds":[{
        "tag":"тег-é-😀","protocol":"vless",
        "settings":{"vnext":[{"address":"пример.испытание","port":443,
            "users":[{"id":"b831381d-6324-4d53-ad4f-8cda48b30811"}]}]},
        "streamSettings":{"network":"ws","wsSettings":{
            "path":"/путь/\u0000?x=1",
            "headers":{"Host":"хост.example","Sec-WebSocket-Protocol":"ранние-данные"}}},
        "mux":{"enabled":true,"concurrency":8}
    },{
        "tag":"emoji","protocol":"trojan",
        "settings":{"servers":[{"address":"example.com","port":443,"password":"p\u00e4ss-\ud83d\ude00"}]}
    }]}"#;
    let parsed = parse_config(json).expect("unicode config");
    assert_eq!(parsed.config.outbounds[0].tag(), "тег-é-😀");
    let rendered = parsed.config.to_json();
    let reparsed = parse_config(&rendered.to_string()).expect("reparse");
    assert_eq!(reparsed.config, parsed.config);
    // The password survives the escape round trip exactly.
    match &reparsed.config.outbounds[1] {
        OutboundConfig::Trojan { password, .. } => assert_eq!(password.expose(), "päss-😀"),
        other => panic!("expected Trojan, got {other:?}"),
    }
}

#[test]
fn duplicate_json_keys_keep_the_last_value() {
    // serde_json's documented behavior for duplicate object keys (Xray/Go
    // does the same): the last occurrence wins.
    let parsed = parse_config(r#"{"api_version":1,"mtu":1400,"mtu":1300}"#).expect("parse");
    assert_eq!(parsed.config.mtu, 1300);
    let parsed = parse_config(
        r#"{"api_version":1,"outbounds":[{"tag":"a","tag":"b","protocol":"freedom"}]}"#,
    )
    .expect("parse");
    assert_eq!(parsed.config.outbounds[0].tag(), "direct");
}

#[test]
fn null_sections_mean_defaults() {
    let parsed = parse_config(
        r#"{"api_version":1,"outbounds":null,"routing":null,"geo":null,"dns":null,
            "identity":null,"ipv6":null,"mtu":null,"pacing":null,"device_class":null}"#,
    )
    .expect("nulls are absent fields");
    assert_eq!(
        parsed.config,
        parse_config(r#"{"api_version":1}"#)
            .expect("minimal")
            .config
    );
}

#[test]
fn deep_nesting_is_rejected_not_a_crash() {
    // serde_json's text recursion limit bounds untrusted nesting before the
    // parser sees it; whatever the depth, the answer is an error, not a
    // panic or a stack overflow.
    for depth in [64usize, 126, 128, 129, 1000, 100_000] {
        let mut text = String::from(
            r#"{"api_version":1,"outbounds":[{"protocol":"vless","settings":{"vnext":"#,
        );
        text.push_str(&"[".repeat(depth));
        text.push_str(&"]".repeat(depth));
        text.push_str("}}]}");
        let result = std::panic::catch_unwind(|| parse_config(&text));
        let error = match result {
            Ok(Ok(_)) => panic!("depth {depth} should not parse"),
            Ok(Err(error)) => error.to_string(),
            Err(_) => panic!("depth {depth} panicked"),
        };
        if depth >= 129 {
            assert!(
                error.contains("recursion limit exceeded"),
                "depth {depth}: {error}"
            );
        }
    }
}

#[test]
fn huge_values_stay_linear_and_do_not_panic() {
    // A 1 MiB tag is kept as-is (tags are not capped here; the routing layer
    // owns their meaning).
    let tag = "x".repeat(1024 * 1024);
    let json = format!(
        r#"{{"api_version":1,"outbounds":[{{"tag":"{tag}","protocol":"vless","settings":{{"vnext":[{{"address":"example.com","port":443,"users":[{{"id":"{UUID}"}}]}}]}}}}]}}"#
    );
    let parsed = parse_config(&json).expect("huge tag parses");
    assert_eq!(parsed.config.outbounds[0].tag().len(), tag.len());

    // 50 000 vnext entries: only the first is used, the rest is one warning.
    let entry = format!(r#"{{"address":"a.example.com","port":1,"users":[{{"id":"{UUID}"}}]}}"#);
    let entries = std::iter::repeat_n(entry, 50_000)
        .collect::<Vec<_>>()
        .join(",");
    let json = format!(
        r#"{{"api_version":1,"outbounds":[{{"protocol":"vless","settings":{{"vnext":[{entries}]}}}}]}}"#
    );
    let parsed = parse_config(&json).expect("many vnext entries parse");
    assert!(
        parsed
            .warnings
            .iter()
            .any(|warning| warning.contains("first of 50000")),
        "{:?}",
        parsed.warnings
    );
}

#[test]
fn xray_string_list_shapes_are_accepted() {
    // Xray's StringList/NetworkList accept a bare string and an array of
    // names; the installed Xray 26.10.31 accepts exactly this rule
    // (`xray run -test`).
    let parsed = parse_config(
        r#"{"api_version":1,"routing":{"rules":[
            {"domain":"example.com","ip":"10.0.0.0/8","network":["tcp","udp"],"outboundTag":"proxy"}
        ]}}"#,
    )
    .expect("Xray accepts a bare string and a network array");
    let rule = &parsed.config.routing.rules[0];
    assert_eq!(rule.domain, vec!["example.com"]);
    assert_eq!(rule.ip, vec!["10.0.0.0/8"]);
    assert_eq!(rule.network.as_deref(), Some("tcp,udp"));

    // Wrong element types stay errors with the failing path.
    for (json, path) in [
        (
            r#"{"api_version":1,"routing":{"rules":[{"domain":[1],"outboundTag":"p"}]}}"#,
            "routing.rules[0].domain[0]",
        ),
        (
            r#"{"api_version":1,"routing":{"rules":[{"network":[1],"outboundTag":"p"}]}}"#,
            "routing.rules[0].network[0]",
        ),
    ] {
        assert_invalid(parse_err(json), path);
    }
}

#[test]
fn xray_rule_metadata_fields_are_accepted() {
    let parsed = parse_config(
        r#"{"api_version":1,"routing":{"domainMatcher":"hybrid","rules":[
            {"type":"field","ruleTag":"block-bt","protocol":["bittorrent"],"outboundTag":"block"},
            {"type":"field","ruleTag":"direct-ru","domain":["regexp:^(.+\\.)?wb\\.ru$"],"outboundTag":"direct"}
        ]}}"#,
    )
    .expect("valid routing config");
    let rules = &parsed.config.routing.rules;
    assert_eq!(rules.len(), 2);
    assert_eq!(rules[0].protocol, vec!["bittorrent"]);
    assert!(rules[1].protocol.is_empty());
    assert!(
        parsed.warnings.is_empty(),
        "ruleTag/domainMatcher are Xray fields, not noise: {:?}",
        parsed.warnings
    );
}

#[test]
fn vmess_settings_are_typed() {
    let settings = format!(
        r#"{{"vnext":[{{"address":"vmess.example.com","port":443,"users":[{{"id":"{UUID}","alterId":0,"security":"auto"}}]}}]}}"#
    );
    let json = config_with("vmess", &settings, "{}");
    match &parse_config(&json).expect("valid config").config.outbounds[0] {
        OutboundConfig::Vmess {
            alter_id, cipher, ..
        } => {
            assert_eq!(*alter_id, 0);
            assert_eq!(*cipher, VmessCipher::Auto);
        }
        other => panic!("expected VMess, got {other:?}"),
    }
}

#[test]
fn wireguard_settings_are_typed() {
    let json = r#"{"api_version":1,"outbounds":[{"tag":"wg","protocol":"wireguard","settings":{
        "secretKey":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
        "peers":[{"publicKey":"Hx4dHBsaGRgXFhUUExIREA8ODQwLCgkIBwYFBAMCAQA=","endpoint":"1.2.3.4:51820","allowedIPs":["0.0.0.0/0"],"keepAlive":25}],
        "mtu":1300
    }}]}"#;
    match &parse_config(json).expect("valid config").config.outbounds[0] {
        OutboundConfig::WireGuard {
            tag,
            private_key,
            peers,
            mtu,
        } => {
            assert_eq!(tag, "wg");
            assert_eq!(
                private_key.expose(),
                "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
            );
            assert_eq!(*mtu, 1300);
            assert_eq!(peers.len(), 1);
            assert_eq!(peers[0].endpoint.as_deref(), Some("1.2.3.4:51820"));
            assert_eq!(peers[0].keep_alive, Some(25));
        }
        other => panic!("expected WireGuard, got {other:?}"),
    }
}

#[test]
fn wireguard_keepalive_boundaries_are_accepted() {
    for keep_alive in [0u16, 25, 65535] {
        let json = wireguard_config(&format!(r#","keepAlive":{keep_alive}"#));
        let OutboundConfig::WireGuard { peers, .. } = &parse_config(&json)
            .expect("valid keepAlive")
            .config
            .outbounds[0]
        else {
            panic!("expected WireGuard");
        };
        assert_eq!(peers[0].keep_alive, Some(keep_alive));
    }
}

#[test]
fn wireguard_negative_keepalive_is_rejected_with_field_and_value() {
    let json = wireguard_config(r#","keepAlive":-1"#);
    assert_invalid_mentions(
        parse_err(&json),
        "outbounds[0].settings.peers[0].keepAlive",
        "-1",
    );
}

#[test]
fn wireguard_huge_keepalive_is_rejected_with_field_and_value() {
    let json = wireguard_config(r#","keepAlive":70000"#);
    assert_invalid_mentions(
        parse_err(&json),
        "outbounds[0].settings.peers[0].keepAlive",
        "70000",
    );
}

#[test]
fn anytls_tls_outbound() {
    let json = config_with(
        "anytls",
        r#"{"servers":[{"address":"any.example.com","port":443,"password":"secret"}]}"#,
        r#"{"network":"tcp","security":"tls","tlsSettings":{"serverName":"any.example.com"}}"#,
    );
    let parsed = parse_config(&json).expect("parse anytls");
    match &parsed.config.outbounds[0] {
        OutboundConfig::AnyTls { base, password } => {
            assert_eq!(base.tag, "proxy");
            assert_eq!(base.endpoint.host, "any.example.com");
            assert_eq!(base.endpoint.port, 443);
            assert_eq!(password.expose(), "secret");
            assert_eq!(format!("{password:?}"), "[redacted]");
            assert!(matches!(base.security, SecurityKind::Tls(_)));
        }
        other => panic!("expected AnyTLS, got {other:?}"),
    }
}

#[test]
fn anytls_requires_tls() {
    let json = config_with(
        "anytls",
        r#"{"servers":[{"address":"any.example.com","port":443,"password":"secret"}]}"#,
        r#"{"network":"tcp","security":"none"}"#,
    );
    match parse_err(&json) {
        ConfigError::Incompatible { path, message } => {
            assert_eq!(path, "outbounds[0].streamSettings.security");
            assert!(message.contains("anytls"), "{message}");
        }
        other => panic!("unexpected: {other:?}"),
    }
}

#[test]
fn naive_tls_outbound() {
    let json = config_with(
        "naive",
        r#"{"servers":[{"address":"naive.example.com","port":443,"username":"user","password":"pass"}]}"#,
        r#"{"network":"tcp","security":"tls","tlsSettings":{"serverName":"naive.example.com"}}"#,
    );
    let parsed = parse_config(&json).expect("parse naive");
    match &parsed.config.outbounds[0] {
        OutboundConfig::Naive {
            base,
            username,
            password,
        } => {
            assert_eq!(base.endpoint.host, "naive.example.com");
            assert_eq!(username.expose(), "user");
            assert_eq!(password.expose(), "pass");
        }
        other => panic!("expected naive, got {other:?}"),
    }
}

#[test]
fn naive_empty_password_is_invalid() {
    let json = config_with(
        "naive",
        r#"{"servers":[{"address":"naive.example.com","port":443,"username":"user","password":""}]}"#,
        r#"{"network":"tcp","security":"tls"}"#,
    );
    assert_invalid(
        parse_err(&json),
        "outbounds[0].settings.servers[0].password",
    );
}

#[test]
fn mkcp_transport_settings() {
    let stream = r#"{"network":"mkcp","kcpSettings":{"mtu":1200,"tti":30,"uplinkCapacity":4,"downlinkCapacity":8,"congestion":true,"readBufferSize":2,"writeBufferSize":3,"header":{"type":"srtp"},"seed":"s3cret"}}"#;
    let parsed = parse_config(&vless_config(None, stream)).expect("parse mKCP");
    match &parsed.config.outbounds[0] {
        OutboundConfig::Vless { base, .. } => {
            let TransportKind::Mkcp(options) = &base.transport else {
                panic!("expected mKCP, got {:?}", base.transport);
            };
            assert_eq!(options.mtu, 1200);
            assert_eq!(options.tti, 30);
            assert_eq!(options.uplink_capacity, 4);
            assert_eq!(options.downlink_capacity, 8);
            assert!(options.congestion);
            assert_eq!(options.read_buffer_size, 2);
            assert_eq!(options.write_buffer_size, 3);
            assert_eq!(options.header, MkcpHeader::Srtp);
            assert_eq!(
                options.seed.as_ref().map(SecretString::expose),
                Some("s3cret")
            );
            // No TLS layer on top of mKCP.
            assert_eq!(base.security, SecurityKind::None);
        }
        other => panic!("expected VLESS, got {other:?}"),
    }
}

#[test]
fn mkcp_defaults() {
    let parsed = parse_config(&vless_config(None, r#"{"network":"kcp"}"#)).expect("parse mKCP");
    match &parsed.config.outbounds[0] {
        OutboundConfig::Vless { base, .. } => {
            assert_eq!(base.transport, TransportKind::Mkcp(MkcpOptions::default()));
        }
        other => panic!("expected VLESS, got {other:?}"),
    }
}

#[test]
fn mkcp_buffer_sizes_are_bounded() {
    for (field, value) in [
        ("readBufferSize", "0"),
        ("readBufferSize", "1025"),
        ("writeBufferSize", "0"),
        ("writeBufferSize", "4294967295"),
    ] {
        let stream = format!(r#"{{"network":"mkcp","kcpSettings":{{"{field}":{value}}}}}"#);
        assert_invalid(
            parse_err(&vless_config(None, &stream)),
            &format!("outbounds[0].streamSettings.kcpSettings.{field}"),
        );
    }
}

#[test]
fn mkcp_buffer_size_boundaries_are_accepted() {
    for size in [1u32, 1024] {
        let stream = format!(
            r#"{{"network":"mkcp","kcpSettings":{{"readBufferSize":{size},"writeBufferSize":{size}}}}}"#
        );
        let parsed = parse_config(&vless_config(None, &stream)).expect("valid buffer size");
        let OutboundConfig::Vless { base, .. } = &parsed.config.outbounds[0] else {
            panic!("expected VLESS");
        };
        let TransportKind::Mkcp(options) = &base.transport else {
            panic!("expected mKCP, got {:?}", base.transport);
        };
        assert_eq!(options.read_buffer_size, size);
        assert_eq!(options.write_buffer_size, size);
    }
}

#[test]
fn mkcp_tti_is_bounded() {
    for tti in ["9", "5001"] {
        let stream = format!(r#"{{"network":"mkcp","kcpSettings":{{"tti":{tti}}}}}"#);
        assert_invalid(
            parse_err(&vless_config(None, &stream)),
            "outbounds[0].streamSettings.kcpSettings.tti",
        );
    }
    for tti in [10u32, 5000] {
        let stream = format!(r#"{{"network":"mkcp","kcpSettings":{{"tti":{tti}}}}}"#);
        let parsed = parse_config(&vless_config(None, &stream)).expect("valid tti");
        let OutboundConfig::Vless { base, .. } = &parsed.config.outbounds[0] else {
            panic!("expected VLESS");
        };
        let TransportKind::Mkcp(options) = &base.transport else {
            panic!("expected mKCP, got {:?}", base.transport);
        };
        assert_eq!(options.tti, tti);
    }
}

#[test]
fn negative_mkcp_values_report_the_field_path() {
    for field in ["tti", "readBufferSize", "writeBufferSize"] {
        let stream = format!(r#"{{"network":"mkcp","kcpSettings":{{"{field}":-1}}}}"#);
        match parse_err(&vless_config(None, &stream)) {
            ConfigError::Json { path, .. } => assert_eq!(
                path,
                format!("outbounds[0].streamSettings.kcpSettings.{field}")
            ),
            other => panic!("expected Json error for {field}, got {other:?}"),
        }
    }
}

#[test]
fn mkcp_rejects_unknown_header() {
    let json = vless_config(
        None,
        r#"{"network":"mkcp","kcpSettings":{"header":{"type":"bogus"}}}"#,
    );
    assert_invalid(
        parse_err(&json),
        "outbounds[0].streamSettings.kcpSettings.header.type",
    );
}

#[test]
fn mkcp_rejects_tls_security() {
    let json = vless_config(
        None,
        r#"{"network":"mkcp","security":"tls","tlsSettings":{"serverName":"example.com"}}"#,
    );
    match parse_err(&json) {
        ConfigError::Incompatible { path, message } => {
            assert_eq!(path, "outbounds[0].streamSettings.security");
            assert!(message.contains("mKCP"), "{message}");
        }
        other => panic!("unexpected: {other:?}"),
    }
}

#[test]
fn mkcp_rejects_invalid_tti() {
    let json = vless_config(None, r#"{"network":"mkcp","kcpSettings":{"tti":1}}"#);
    assert_invalid(
        parse_err(&json),
        "outbounds[0].streamSettings.kcpSettings.tti",
    );
}

#[test]
fn tuic_tls_outbound() {
    let json = config_with(
        "tuic",
        &format!(
            r#"{{"address":"tuic.example.com","port":443,"uuid":"{UUID}","password":"secret","congestion_control":"bbr","udp_relay_mode":"quic"}}"#
        ),
        r#"{"network":"tcp","security":"tls","tlsSettings":{"serverName":"tuic.example.com","alpn":["h3"]}}"#,
    );
    let parsed = parse_config(&json).expect("parse tuic");
    match &parsed.config.outbounds[0] {
        OutboundConfig::Tuic {
            tag,
            endpoint,
            uuid,
            password,
            congestion,
            udp_relay_mode,
            tls,
        } => {
            assert_eq!(tag, "proxy");
            assert_eq!(endpoint.host, "tuic.example.com");
            assert_eq!(endpoint.port, 443);
            assert_eq!(uuid.to_string(), UUID);
            assert_eq!(password.expose(), "secret");
            assert_eq!(*congestion, Congestion::Bbr);
            assert_eq!(*udp_relay_mode, UdpRelayMode::Quic);
            assert_eq!(tls.alpn, vec![b"h3".to_vec()]);
        }
        other => panic!("expected TUIC, got {other:?}"),
    }
}

#[test]
fn tuic_defaults_to_native_cubic() {
    let json = config_with(
        "tuic",
        &format!(
            r#"{{"address":"tuic.example.com","port":443,"uuid":"{UUID}","password":"secret"}}"#
        ),
        r#"{"security":"tls","tlsSettings":{"serverName":"tuic.example.com"}}"#,
    );
    match &parse_config(&json).expect("parse tuic").config.outbounds[0] {
        OutboundConfig::Tuic {
            congestion,
            udp_relay_mode,
            ..
        } => {
            assert_eq!(*congestion, Congestion::Cubic);
            assert_eq!(*udp_relay_mode, UdpRelayMode::Native);
        }
        other => panic!("expected TUIC, got {other:?}"),
    }
}

#[test]
fn tuic_ip_endpoint_without_server_name_is_accepted_with_a_warning() {
    let json = config_with(
        "tuic",
        &format!(r#"{{"address":"203.0.113.1","port":443,"uuid":"{UUID}","password":"secret"}}"#),
        r#"{"security":"tls"}"#,
    );
    let parsed = parse_config(&json).expect("an IP endpoint is a valid certificate name");
    assert!(
        parsed
            .warnings
            .iter()
            .any(|warning| warning.contains("serverName") && warning.contains("203.0.113.1")),
        "{:?}",
        parsed.warnings
    );
}

#[test]
fn tuic_mux_is_a_warning() {
    let json = format!(
        r#"{{"api_version":1,"outbounds":[{{"tag":"proxy","protocol":"tuic","mux":{{"enabled":true}},"settings":{{"address":"tuic.example.com","port":443,"uuid":"{UUID}","password":"secret"}},"streamSettings":{{"security":"tls","tlsSettings":{{"serverName":"tuic.example.com"}}}}}}]}}"#
    );
    let parsed = parse_config(&json).expect("parse tuic with mux");
    assert!(
        parsed
            .warnings
            .iter()
            .any(|warning| warning.contains("mux")),
        "{:?}",
        parsed.warnings
    );
}

#[test]
fn tuic_requires_tls() {
    let json = config_with(
        "tuic",
        &format!(
            r#"{{"address":"tuic.example.com","port":443,"uuid":"{UUID}","password":"secret"}}"#
        ),
        r#"{"network":"tcp","security":"none"}"#,
    );
    match parse_err(&json) {
        ConfigError::Incompatible { path, message } => {
            assert_eq!(path, "outbounds[0].streamSettings.security");
            assert!(message.contains("tuic"), "{message}");
        }
        other => panic!("unexpected: {other:?}"),
    }
}

#[test]
fn httpupgrade_network_maps_to_httpupgrade_transport() {
    let parsed = parse_config(&vless_config(
        None,
        r#"{"network":"httpupgrade","httpupgradeSettings":{"host":"cdn.example.com","path":"/up"}}"#,
    ))
    .expect("parse httpupgrade");
    assert!(
        parsed.warnings.is_empty(),
        "httpupgradeSettings is a known field: {:?}",
        parsed.warnings
    );
    let OutboundConfig::Vless { base, .. } = &parsed.config.outbounds[0] else {
        panic!("expected a VLESS outbound");
    };
    assert_eq!(
        base.transport,
        TransportKind::HttpUpgrade(HttpUpgradeOptions {
            host: Some("cdn.example.com".to_string()),
            path: "/up".to_string(),
        })
    );
}

#[test]
fn h2_network_maps_to_xhttp_stream_one() {
    // Xray removed the old h2 transport in favour of XHTTP stream-one.
    for network in ["http", "h2"] {
        let parsed = parse_config(&vless_config(
            None,
            &format!(
                r#"{{"network":"{network}","httpSettings":{{"host":"h2.example","path":"/h2"}}}}"#
            ),
        ))
        .expect("parse h2 network");
        let OutboundConfig::Vless { base, .. } = &parsed.config.outbounds[0] else {
            panic!("expected a VLESS outbound");
        };
        assert_eq!(
            base.transport,
            TransportKind::Xhttp(HttpOptions {
                host: Some("h2.example".to_string()),
                path: "/h2".to_string(),
                mode: XhttpMode::StreamOne,
                extra: XhttpExtra::default(),
            })
        );
        // The normalized model serializes back as the h2 shape it came from
        // (`xhttpSettings.mode` does not accept `stream-one`, see V10) and
        // round-trips.
        let json = parsed.config.outbounds[0].to_xray_json();
        assert_eq!(json["streamSettings"]["network"], "http");
        assert_eq!(json["streamSettings"]["httpSettings"]["host"], "h2.example");
        assert_eq!(json["streamSettings"]["httpSettings"]["path"], "/h2");
        assert!(json["streamSettings"].get("xhttpSettings").is_none());
        let reparsed = parse_outbound_value(&json).expect("round trip");
        assert_eq!(reparsed, parsed.config.outbounds[0]);
    }
}

#[test]
fn xhttp_settings_are_parsed() {
    let parsed = parse_config(&vless_config(
        None,
        r#"{"network":"xhttp","xhttpSettings":{"mode":"stream-up","path":"/x","host":"edge.example"}}"#,
    ))
    .expect("parse xhttp");
    let OutboundConfig::Vless { base, .. } = &parsed.config.outbounds[0] else {
        panic!("expected a VLESS outbound");
    };
    assert_eq!(
        base.transport,
        TransportKind::Xhttp(HttpOptions {
            host: Some("edge.example".to_string()),
            path: "/x".to_string(),
            mode: XhttpMode::StreamUp,
            extra: XhttpExtra::default(),
        })
    );
}

#[test]
fn xhttp_extra_is_parsed_and_unknown_fields_are_preserved() {
    // Provider configs ship Xray's `extra` blob (uplink method/placement,
    // padding, xmux). The fields the transport acts on are typed; the rest
    // must survive a round trip instead of being dropped.
    let parsed = parse_config(&vless_config(
        None,
        r#"{"network":"xhttp","xhttpSettings":{"mode":"packet-up","path":"/v1/sync",
            "extra":{"uplinkHTTPMethod":"GET","uplinkDataPlacement":"header",
                     "uplinkDataKey":"X-Session-Token","xPaddingObfsMode":true,
                     "xPaddingKey":"_dc","xPaddingHeader":"X-Cache",
                     "xPaddingPlacement":"queryInHeader","xPaddingMethod":"tokenish",
                     "xPaddingBytes":"100-1000",
                     "scMaxEachPostBytes":40000,
                     "xmux":{"cMaxReuseTimes":64,"maxConcurrency":"16-32"}}}}"#,
    ))
    .expect("parse xhttp extra");
    let OutboundConfig::Vless { base, .. } = &parsed.config.outbounds[0] else {
        panic!("expected a VLESS outbound");
    };
    let TransportKind::Xhttp(options) = &base.transport else {
        panic!("expected the xhttp transport");
    };
    assert_eq!(options.mode, XhttpMode::PacketUp);
    assert_eq!(options.extra.uplink_http_method, XhttpUplinkMethod::Get);
    assert_eq!(
        options.extra.uplink_data_placement,
        XhttpDataPlacement::Header
    );
    assert_eq!(
        options.extra.uplink_data_key.as_deref(),
        Some("X-Session-Token")
    );
    assert!(options.extra.padding.obfs_mode);
    assert_eq!(options.extra.padding.key, "_dc");
    assert_eq!(options.extra.padding.header, "X-Cache");
    assert_eq!(
        options.extra.padding.placement,
        XhttpPaddingPlacement::QueryInHeader
    );
    assert_eq!(options.extra.padding.method, XhttpPaddingMethod::Tokenish);
    assert_eq!(
        options.extra.padding.bytes,
        XhttpRange {
            from: 100,
            to: 1000
        }
    );
    assert_eq!(
        options.extra.max_each_post,
        Some(XhttpRange {
            from: 40000,
            to: 40000
        })
    );
    assert!(options.extra.other.contains_key("xmux"));

    let json = parsed.config.outbounds[0].to_xray_json();
    let extra = &json["streamSettings"]["xhttpSettings"]["extra"];
    assert_eq!(extra["uplinkHTTPMethod"], "GET");
    assert_eq!(extra["scMaxEachPostBytes"], 40000);
    assert_eq!(extra["xmux"]["cMaxReuseTimes"], 64);
    let reparsed = parse_outbound_value(&json).expect("round trip");
    assert_eq!(reparsed, parsed.config.outbounds[0]);
}

#[test]
fn malformed_xhttp_extra_is_rejected() {
    let error = parse_config(&vless_config(
        None,
        r#"{"network":"xhttp","xhttpSettings":{"extra":"not an object"}}"#,
    ))
    .expect_err("a non-object extra must be rejected");
    assert!(
        matches!(error, ConfigError::InvalidField { .. }),
        "unexpected: {error:?}"
    );
    let error = parse_config(&vless_config(
        None,
        r#"{"network":"xhttp","xhttpSettings":{"extra":{"uplinkDataPlacement":"nowhere"}}}"#,
    ))
    .expect_err("an unknown placement must be rejected");
    assert!(
        matches!(error, ConfigError::InvalidField { .. }),
        "unexpected: {error:?}"
    );
}

#[test]
fn xhttp_defaults_are_auto_and_root_path() {
    let parsed = parse_config(&vless_config(None, r#"{"network":"xhttp"}"#))
        .expect("parse xhttp without settings");
    let OutboundConfig::Vless { base, .. } = &parsed.config.outbounds[0] else {
        panic!("expected a VLESS outbound");
    };
    assert_eq!(base.transport, TransportKind::Xhttp(HttpOptions::default()));
}

#[test]
fn xhttp_modes_parse_and_reject_unknown() {
    for (name, expected) in [
        ("auto", XhttpMode::Auto),
        ("packet-up", XhttpMode::PacketUp),
        ("stream-up", XhttpMode::StreamUp),
        ("stream-one", XhttpMode::StreamOne),
    ] {
        assert_eq!(XhttpMode::parse(name), Some(expected));
        assert_eq!(expected.name(), name);
    }
    let error = parse_err(&vless_config(
        None,
        r#"{"network":"xhttp","xhttpSettings":{"mode":"sideways"}}"#,
    ));
    assert_invalid(error, "outbounds[0].streamSettings.xhttpSettings.mode");
}

#[test]
fn ws_path_must_be_absolute_and_host_defaults_to_endpoint() {
    // V8 valid: no Host header -> the endpoint host is used.
    let parsed = parse_config(&vless_config(
        None,
        r#"{"network":"ws","wsSettings":{"path":"/ws"}}"#,
    ))
    .expect("valid ws config");
    let OutboundConfig::Vless { base, .. } = &parsed.config.outbounds[0] else {
        panic!("expected a VLESS outbound");
    };
    let TransportKind::Ws(ws) = &base.transport else {
        panic!("expected WS, got {:?}", base.transport);
    };
    assert_eq!(ws.path, "/ws");
    assert_eq!(ws.host.as_deref(), Some("example.com"));

    // V8 invalid: a relative path.
    assert_invalid(
        parse_err(&vless_config(
            None,
            r#"{"network":"ws","wsSettings":{"path":"ws"}}"#,
        )),
        "outbounds[0].streamSettings.wsSettings.path",
    );
    // V8 invalid: an explicitly empty path.
    assert_invalid(
        parse_err(&vless_config(
            None,
            r#"{"network":"ws","wsSettings":{"path":""}}"#,
        )),
        "outbounds[0].streamSettings.wsSettings.path",
    );
}

#[test]
fn grpc_service_name_must_not_be_empty() {
    // V9 valid.
    let parsed = parse_config(&vless_config(
        None,
        r#"{"network":"grpc","grpcSettings":{"serviceName":"svc"}}"#,
    ))
    .expect("valid gRPC config");
    let OutboundConfig::Vless { base, .. } = &parsed.config.outbounds[0] else {
        panic!("expected a VLESS outbound");
    };
    assert_eq!(
        base.transport,
        TransportKind::Grpc(svwin_proto::config::GrpcOptions {
            service_name: "svc".to_string(),
        })
    );

    // V9 invalid: absent and empty serviceName.
    for stream in [
        r#"{"network":"grpc","grpcSettings":{}}"#,
        r#"{"network":"grpc","grpcSettings":{"serviceName":""}}"#,
    ] {
        assert_invalid(
            parse_err(&vless_config(None, stream)),
            "outbounds[0].streamSettings.grpcSettings.serviceName",
        );
    }
}

#[test]
fn xhttp_settings_mode_is_limited_to_the_negotiated_modes() {
    // V10 valid: the three negotiated modes.
    for (name, expected) in [
        ("auto", XhttpMode::Auto),
        ("packet-up", XhttpMode::PacketUp),
        ("stream-up", XhttpMode::StreamUp),
    ] {
        let parsed = parse_config(&vless_config(
            None,
            &format!(r#"{{"network":"xhttp","xhttpSettings":{{"mode":"{name}"}}}}"#),
        ))
        .unwrap_or_else(|error| panic!("parse xhttp {name}: {error}"));
        let OutboundConfig::Vless { base, .. } = &parsed.config.outbounds[0] else {
            panic!("expected a VLESS outbound");
        };
        let TransportKind::Xhttp(http) = &base.transport else {
            panic!("expected XHTTP, got {:?}", base.transport);
        };
        assert_eq!(http.mode, expected, "{name}");
    }

    // V10 invalid: stream-one is only produced by the legacy h2 mapping, and
    // unknown names are rejected as before.
    for mode in ["stream-one", "sideways"] {
        assert_invalid(
            parse_err(&vless_config(
                None,
                &format!(r#"{{"network":"xhttp","xhttpSettings":{{"mode":"{mode}"}}}}"#),
            )),
            "outbounds[0].streamSettings.xhttpSettings.mode",
        );
    }
}

#[test]
fn wireguard_keys_peers_and_endpoints_are_validated() {
    let wg = |settings: &str| {
        format!(
            r#"{{"api_version":1,"outbounds":[{{"tag":"wg","protocol":"wireguard","settings":{settings}}}]}}"#
        )
    };
    let valid_peer = format!(r#"{{"publicKey":"{REALITY_KEY}","endpoint":"1.2.3.4:51820"}}"#);

    // V12 valid: 32-byte keys, one peer with an endpoint.
    let json = wg(&format!(
        r#"{{"secretKey":"{REALITY_KEY}","peers":[{valid_peer}]}}"#
    ));
    parse_config(&json).expect("valid WireGuard config");

    // V12 invalid: secretKey is not 32 bytes.
    assert_invalid(
        parse_err(&wg(&format!(
            r#"{{"secretKey":"short","peers":[{valid_peer}]}}"#
        ))),
        "outbounds[0].settings.secretKey",
    );
    // V12 invalid: a peer publicKey is not 32 bytes.
    assert_invalid(
        parse_err(&wg(&format!(
            r#"{{"secretKey":"{REALITY_KEY}","peers":[{{"publicKey":"{REALITY_KEY_31}","endpoint":"1.2.3.4:51820"}}]}}"#
        ))),
        "outbounds[0].settings.peers[0].publicKey",
    );
    // V12 invalid: no peers at all.
    assert_invalid(
        parse_err(&wg(&format!(
            r#"{{"secretKey":"{REALITY_KEY}","peers":[]}}"#
        ))),
        "outbounds[0].settings.peers",
    );
    // V12 invalid: a peer without an endpoint.
    assert_invalid(
        parse_err(&wg(&format!(
            r#"{{"secretKey":"{REALITY_KEY}","peers":[{{"publicKey":"{REALITY_KEY}"}}]}}"#
        ))),
        "outbounds[0].settings.peers[0].endpoint",
    );
}

#[test]
fn raw_serde_error_reports_the_exact_field_path() {
    let json = r#"{"api_version":1,"outbounds":[{"protocol":42}]}"#;
    match parse_err(json) {
        ConfigError::Json { path, .. } => assert_eq!(path, "outbounds[0].protocol"),
        other => panic!("expected Json, got {other:?}"),
    }
}

#[test]
fn stream_serde_error_reports_the_nested_field_path() {
    let json = vless_config(
        None,
        r#"{"network":"ws","wsSettings":{"headers":{"Host":42}}}"#,
    );
    match parse_err(&json) {
        ConfigError::Json { path, .. } => {
            assert_eq!(path, "outbounds[0].streamSettings.wsSettings.headers.Host")
        }
        other => panic!("expected Json, got {other:?}"),
    }
}

#[test]
fn mux_serde_error_reports_the_nested_field_path() {
    let json =
        r#"{"api_version":1,"outbounds":[{"protocol":"freedom","mux":{"concurrency":"many"}}]}"#;
    match parse_err(json) {
        ConfigError::Json { path, .. } => assert_eq!(path, "outbounds[0].mux.concurrency"),
        other => panic!("expected Json, got {other:?}"),
    }
}

#[test]
fn missing_serde_field_reports_the_outbound_path() {
    let json = r#"{"api_version":1,"outbounds":[{"tag":"x"}]}"#;
    match parse_err(json) {
        ConfigError::Json { path, .. } => assert_eq!(path, "outbounds[0]"),
        other => panic!("expected Json, got {other:?}"),
    }
}

#[test]
fn vmess_alter_id_warns_when_nonzero() {
    let settings = format!(
        r#"{{"vnext":[{{"address":"vmess.example.com","port":443,"users":[{{"id":"{UUID}","alterId":64}}]}}]}}"#
    );
    let parsed = parse_config(&config_with("vmess", &settings, "{}")).expect("valid config");
    assert!(
        parsed
            .warnings
            .iter()
            .any(|warning| warning.contains("alterId") && warning.contains("ignored")),
        "{:?}",
        parsed.warnings
    );
}

#[test]
fn extra_vnext_and_user_entries_warn() {
    let settings = format!(
        r#"{{"vnext":[
            {{"address":"a.example.com","port":443,"users":[{{"id":"{UUID}"}},{{"id":"{UUID}"}}]}},
            {{"address":"b.example.com","port":443,"users":[{{"id":"{UUID}"}}]}}
        ]}}"#
    );
    let parsed = parse_config(&config_with("vless", &settings, "{}")).expect("valid config");
    assert!(
        parsed
            .warnings
            .iter()
            .any(|warning| warning.contains("vnext") && warning.contains("first of 2")),
        "{:?}",
        parsed.warnings
    );
    assert!(
        parsed
            .warnings
            .iter()
            .any(|warning| warning.contains("users") && warning.contains("first of 2")),
        "{:?}",
        parsed.warnings
    );
}

#[test]
fn debug_output_redacts_uuid_and_hwid() {
    let json = format!(
        r#"{{"api_version":1,"identity":{{"hwid":"super-secret-hwid","mode":"custom"}},
            "outbounds":[{{"tag":"proxy","protocol":"vless",
                "settings":{{"vnext":[{{"address":"example.com","port":443,"users":[{{"id":"{UUID}"}}]}}]}}}}]}}"#
    );
    let parsed = parse_config(&json).expect("valid config");
    let debug = format!("{:?}", parsed.config);
    assert!(!debug.contains("super-secret-hwid"), "{debug}");
    assert!(!debug.contains(UUID), "{debug}");
    assert!(debug.contains("[redacted]"), "{debug}");
}

#[test]
fn api_version_must_be_an_integer() {
    assert_invalid(parse_err(r#"{"api_version":"1"}"#), "api_version");
}

#[test]
fn debug_output_redacts_ss_plugin_options() {
    let json = r#"{"api_version":1,"outbounds":[{"tag":"ss","protocol":"shadowsocks","settings":{"servers":[{"address":"ss.example.com","port":8388,"method":"aes-256-gcm","password":"pass","plugin":"kcptun;key=super-secret"}]}}]}"#;
    let parsed = parse_config(json).expect("valid config");
    let debug = format!("{:?}", parsed.config.outbounds[0]);
    assert!(!debug.contains("super-secret"), "{debug}");
    assert!(debug.contains("kcptun"), "{debug}");
}

#[test]
fn outbounds_must_be_an_array() {
    assert_invalid(
        parse_err(r#"{"api_version":1,"outbounds":{}}"#),
        "outbounds",
    );
}

#[test]
fn endpoint_port_must_be_an_integer() {
    let settings = format!(
        r#"{{"vnext":[{{"address":"example.com","port":"443","users":[{{"id":"{UUID}"}}]}}]}}"#
    );
    let json = config_with("vless", &settings, "{}");
    assert_invalid(parse_err(&json), "outbounds[0].settings.vnext[0].port");
}

#[test]
fn vless_user_id_is_required() {
    let settings = r#"{"vnext":[{"address":"example.com","port":443,"users":[{}]}]}"#;
    assert_invalid(
        parse_err(&config_with("vless", settings, "{}")),
        "outbounds[0].settings.vnext[0].users[0].id",
    );
}

#[test]
fn shadowsocks_2022_methods_are_parsed() {
    for (name, expected) in [
        ("2022-blake3-aes-128-gcm", SsMethod::Aead2022Aes128Gcm),
        ("2022-blake3-aes-256-gcm", SsMethod::Aead2022Aes256Gcm),
        (
            "2022-blake3-chacha20-poly1305",
            SsMethod::Aead2022ChaCha20Poly1305,
        ),
    ] {
        let json = config_with(
            "shadowsocks",
            &format!(
                r#"{{"servers":[{{"address":"127.0.0.1","port":8388,"method":"{name}","password":"c2VjcmV0"}}]}}"#
            ),
            "{}",
        );
        let parsed = parse_config(&json).unwrap_or_else(|error| panic!("parse {name}: {error}"));
        match &parsed.config.outbounds[0] {
            OutboundConfig::Shadowsocks { method, .. } => assert_eq!(*method, expected),
            other => panic!("expected Shadowsocks, got {other:?}"),
        }
    }
}

#[test]
fn happy_eyeballs_sockopt_is_parsed_both_spellings_and_stream_wins() {
    let settings = vless_settings(None, "example.com", 443);
    // Outbound-level camelCase.
    let json = format!(
        r#"{{"api_version":1,"outbounds":[{{"tag":"proxy","protocol":"vless","settings":{settings},"streamSettings":{{"network":"tcp","security":"none"}},"sockopt":{{"happyEyeballs":"off"}}}}]}}"#
    );
    let parsed = parse_config(&json).expect("valid config");
    match &parsed.config.outbounds[0] {
        OutboundConfig::Vless { base, .. } => {
            assert_eq!(base.sockopt.happy_eyeballs.as_deref(), Some("off"));
        }
        other => panic!("expected VLESS, got {other:?}"),
    }
    // Snake-case spelling inside streamSettings overrides the outbound one.
    let json = format!(
        r#"{{"api_version":1,"outbounds":[{{"tag":"proxy","protocol":"vless","settings":{settings},"streamSettings":{{"network":"tcp","security":"none","sockopt":{{"happy_eyeballs":"on"}}}},"sockopt":{{"happyEyeballs":"off"}}}}]}}"#
    );
    let parsed = parse_config(&json).expect("valid config");
    match &parsed.config.outbounds[0] {
        OutboundConfig::Vless { base, .. } => {
            assert_eq!(base.sockopt.happy_eyeballs.as_deref(), Some("on"));
        }
        other => panic!("expected VLESS, got {other:?}"),
    }
}

#[test]
fn dial_timeout_sockopt_is_parsed_both_spellings_and_stream_wins() {
    let settings = vless_settings(None, "example.com", 443);
    // Outbound-level camelCase.
    let json = format!(
        r#"{{"api_version":1,"outbounds":[{{"tag":"proxy","protocol":"vless","settings":{settings},"streamSettings":{{"network":"tcp","security":"none"}},"sockopt":{{"dialTimeout":12}}}}]}}"#
    );
    let parsed = parse_config(&json).expect("valid config");
    match &parsed.config.outbounds[0] {
        OutboundConfig::Vless { base, .. } => {
            assert_eq!(base.sockopt.dial_timeout, Some(Duration::from_secs(12)));
        }
        other => panic!("expected VLESS, got {other:?}"),
    }
    // Snake-case spelling inside streamSettings overrides the outbound one.
    let json = format!(
        r#"{{"api_version":1,"outbounds":[{{"tag":"proxy","protocol":"vless","settings":{settings},"streamSettings":{{"network":"tcp","security":"none","sockopt":{{"dial_timeout":7}}}},"sockopt":{{"dialTimeout":12}}}}]}}"#
    );
    let parsed = parse_config(&json).expect("valid config");
    match &parsed.config.outbounds[0] {
        OutboundConfig::Vless { base, .. } => {
            assert_eq!(base.sockopt.dial_timeout, Some(Duration::from_secs(7)));
        }
        other => panic!("expected VLESS, got {other:?}"),
    }
}

#[test]
fn dns_query_strategy_and_routing_domain_strategy_are_parsed() {
    let parsed = parse_config(
        r#"{"api_version":1,"dns":{"servers":["1.1.1.1"],"queryStrategy":"UseIPv4"},
            "routing":{"domainStrategy":"IPIfNonMatch","rules":[]}}"#,
    )
    .expect("valid config");
    assert_eq!(parsed.config.dns.query_strategy.as_deref(), Some("UseIPv4"));
    assert_eq!(
        parsed.config.routing.domain_strategy.as_deref(),
        Some("IPIfNonMatch")
    );
    // Xray accepts the enum names case-insensitively; the model keeps the raw
    // string and the resolver normalizes it.
    let parsed = parse_config(r#"{"api_version":1,"dns":{"queryStrategy":"useipv6"}}"#)
        .expect("valid config");
    assert_eq!(
        svwin_proto::config::DnsConfig::default()
            .query_strategy
            .as_deref(),
        None
    );
    assert_eq!(parsed.config.dns.query_strategy.as_deref(), Some("useipv6"));
}

#[test]
fn dns_server_policy_and_advanced_options_are_parsed() {
    let parsed = parse_config(
        r#"{"api_version":1,"dns":{
            "servers":[
                "1.1.1.1",
                {"address":"https://doh.example/dns-query","domains":["domain:example.com","full:exact.example"],
                 "expectedIPs":["10.0.0.0/8","192.0.2.1"],"unexpectedIPs":["10.1.0.0/16"],"skipFallback":true}
            ],
            "queryStrategy":"UseSys","enableParallelQuery":true,
            "serveStale":true,"serveExpiredTTL":30}}"#,
    )
    .expect("valid config");
    let dns = &parsed.config.dns;
    assert_eq!(dns.servers.len(), 2);
    assert_eq!(dns.servers[0].address, "1.1.1.1");
    assert!(dns.servers[0].domains.is_empty());
    assert_eq!(dns.servers[1].address, "https://doh.example/dns-query");
    assert_eq!(
        dns.servers[1].domains,
        vec!["domain:example.com", "full:exact.example"]
    );
    assert_eq!(dns.servers[1].expected_ips, vec!["10.0.0.0/8", "192.0.2.1"]);
    assert_eq!(dns.servers[1].unexpected_ips, vec!["10.1.0.0/16"]);
    assert!(dns.servers[1].skip_fallback);
    assert_eq!(dns.query_strategy.as_deref(), Some("UseSys"));
    assert!(dns.parallel_query);
    assert!(dns.serve_stale);
    assert_eq!(dns.serve_expired_ttl, 30);
}

/// `finalmask.tcp[].header-custom` (the M22 server of T266): a scripted
/// fake-TLS dialog with fixed, random and captured items.
#[test]
fn finalmask_header_custom_is_parsed() {
    let parsed = parse_config(&vless_config(
        None,
        r#"{"network":"tcp","security":"none","finalmask":{"tcp":[{"type":"header-custom","settings":{
            "clients":[[{"type":"hex","delay":0,"packet":"16030100050000000045"},
                        {"rand":4,"randRange":"7-9","capture":"nonce"}]],
            "servers":[[{"reuse":"nonce","delay":"1-2"}]],
            "errors":[[{"type":"str","packet":"bye"}]]}}]}}"#,
    ))
    .expect("valid finalmask");
    let OutboundConfig::Vless { base, .. } = &parsed.config.outbounds[0] else {
        panic!("expected a VLESS outbound");
    };
    assert_eq!(base.finalmask.tcp.len(), 1);
    let TcpMask::HeaderCustom(custom) = &base.finalmask.tcp[0] else {
        panic!("expected header-custom, got {:?}", base.finalmask.tcp[0]);
    };
    assert_eq!(custom.clients.len(), 1);
    assert_eq!(custom.clients[0].items.len(), 2);
    assert_eq!(
        custom.clients[0].items[0].kind,
        MaskItemKind::Bytes(vec![
            0x16, 0x03, 0x01, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x45
        ])
    );
    assert_eq!(custom.clients[0].items[0].delay_ms, (0, 0));
    assert_eq!(
        custom.clients[0].items[1].kind,
        MaskItemKind::Random {
            len: 4,
            min: 7,
            max: 9
        }
    );
    assert_eq!(custom.clients[0].items[1].save.as_deref(), Some("nonce"));
    assert_eq!(
        custom.servers[0].items[0].kind,
        MaskItemKind::Reuse("nonce".to_string())
    );
    assert_eq!(custom.servers[0].items[0].delay_ms, (1, 2));
    assert_eq!(
        custom.errors[0].items[0].kind,
        MaskItemKind::Bytes(b"bye".to_vec())
    );
}

/// `fragment` is a client-side DPI trick with no wire dialog: it is accepted
/// with a warning, while an unknown TCP mask type is a clear config error.
#[test]
fn finalmask_fragment_is_accepted_and_unknown_types_are_rejected() {
    let parsed = parse_config(&vless_config(
        None,
        r#"{"network":"tcp","finalmask":{"tcp":[{"type":"fragment","settings":{"packets":"tlshello","length":"20-30"}}]}}"#,
    ))
    .expect("fragment accepted");
    let OutboundConfig::Vless { base, .. } = &parsed.config.outbounds[0] else {
        panic!("expected a VLESS outbound");
    };
    assert_eq!(base.finalmask.tcp, vec![TcpMask::Fragment]);
    assert!(
        parsed
            .warnings
            .iter()
            .any(|warning| warning.contains("fragment is accepted but not applied")),
        "{:?}",
        parsed.warnings
    );

    let error = parse_err(&vless_config(
        None,
        r#"{"network":"tcp","finalmask":{"tcp":[{"type":"noise"}]}}"#,
    ));
    assert_invalid(error, "outbounds[0].streamSettings.finalmask.tcp[0].type");
}

/// A mask item carries exactly one payload kind, and every byte spelling is
/// decoded; a malformed packet names the field instead of being dropped.
#[test]
fn finalmask_item_validation_and_packet_types() {
    let parsed = parse_config(&vless_config(
        None,
        r#"{"network":"tcp","finalmask":{"tcp":[{"type":"header-custom","settings":{"clients":[[{"type":"base64","packet":"AAEC"}]]}}]}}"#,
    ))
    .expect("valid base64 packet");
    let OutboundConfig::Vless { base, .. } = &parsed.config.outbounds[0] else {
        panic!("expected a VLESS outbound");
    };
    let TcpMask::HeaderCustom(custom) = &base.finalmask.tcp[0] else {
        panic!("expected header-custom");
    };
    assert_eq!(
        custom.clients[0].items[0].kind,
        MaskItemKind::Bytes(vec![0, 1, 2])
    );

    let error = parse_err(&vless_config(
        None,
        r#"{"network":"tcp","finalmask":{"tcp":[{"type":"header-custom","settings":{"clients":[[{"packet":[1],"rand":2}]]}}]}}"#,
    ));
    assert_invalid(
        error,
        "outbounds[0].streamSettings.finalmask.tcp[0].settings.clients[0][0]",
    );

    let error = parse_err(&vless_config(
        None,
        r#"{"network":"tcp","finalmask":{"tcp":[{"type":"header-custom","settings":{"clients":[[{"type":"hex","packet":"xyz"}]]}}]}}"#,
    ));
    assert_invalid(
        error,
        "outbounds[0].streamSettings.finalmask.tcp[0].settings.clients[0][0].packet",
    );

    // `capture` saves the bytes of an item: without a payload there is
    // nothing to save, and a name that is not an identifier could never be
    // reused.
    let error = parse_err(&vless_config(
        None,
        r#"{"network":"tcp","finalmask":{"tcp":[{"type":"header-custom","settings":{"clients":[[{"capture":"x"}]]}}]}}"#,
    ));
    assert_invalid(
        error,
        "outbounds[0].streamSettings.finalmask.tcp[0].settings.clients[0][0]",
    );
    let error = parse_err(&vless_config(
        None,
        r#"{"network":"tcp","finalmask":{"tcp":[{"type":"header-custom","settings":{"clients":[[{"packet":[1],"capture":"1bad"}]]}}]}}"#,
    ));
    assert_invalid(
        error,
        "outbounds[0].streamSettings.finalmask.tcp[0].settings.clients[0][0].capture",
    );
}

/// `capture`/`reuse` names are referenced later, so Xray restricts them to
/// identifiers; `transform` (Xray's expression language) is not implemented
/// and must be a clear error, not a mask that silently does nothing.
#[test]
fn finalmask_variable_names_and_transform_are_rejected() {
    let error = parse_err(&vless_config(
        None,
        r#"{"network":"tcp","finalmask":{"tcp":[{"type":"header-custom","settings":{"clients":[[{"capture":"1bad"}]]}}]}}"#,
    ));
    assert_invalid(
        error,
        "outbounds[0].streamSettings.finalmask.tcp[0].settings.clients[0][0].capture",
    );

    let error = parse_err(&vless_config(
        None,
        r#"{"network":"tcp","finalmask":{"tcp":[{"type":"header-custom","settings":{"clients":[[{"transform":{"op":"concat"}}]]}}]}}"#,
    ));
    assert_invalid(
        error,
        "outbounds[0].streamSettings.finalmask.tcp[0].settings.clients[0][0].transform",
    );
}
