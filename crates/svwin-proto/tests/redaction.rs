//! Redaction oracles for the config model (T539).
//!
//! Every case plants a synthetic marker (never a real credential) into a
//! secret-bearing field and asserts that the marker - as text or as its raw
//! bytes - never reaches a `ConfigError` (`Display` or `Debug`) nor the
//! `Debug` output of a parsed value.
//!
//! Run: `cargo test -p svwin-proto --test redaction`

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};
use svwin_proto::config::{
    ConfigError, OutboundConfig, RealityOptions, SecurityKind, VlessEncryption, parse_config,
    parse_outbound_value,
};

/// Synthetic secret: shaped like a provider token, contains no real value.
const MARKER: &str = "SECRET_MARKER_9X2P";
/// Decimal form of the repeated key byte 0xAB (171): a `Debug` dump that
/// prints key bytes instead of text is caught by this.
const KEY_BYTE_DECIMAL: &str = "171";

fn x25519_key(byte: u8) -> String {
    URL_SAFE_NO_PAD.encode([byte; 32])
}

fn vless(user: Value, stream: Value) -> Value {
    json!({
        "protocol": "vless",
        "settings": {"vnext": [{
            "address": "h.example",
            "port": 443,
            "users": [user],
        }]},
        "streamSettings": stream,
    })
}

fn vless_user(user: Value) -> Value {
    vless(user, json!({"network": "tcp"}))
}

fn reality(settings: Value) -> Value {
    json!({"network": "tcp", "security": "reality", "realitySettings": settings})
}

fn parse(value: Value) -> Result<OutboundConfig, ConfigError> {
    parse_outbound_value(&value)
}

fn assert_error_redacted(label: &str, error: ConfigError) {
    let text = format!("{error} {error:?}");
    assert!(
        !text.contains(MARKER),
        "{label}: marker leaked into the error: {text}"
    );
}

/// Every secret-bearing field, with a value that is invalid *and* carries the
/// marker: the error must name the path and the rule, never the value.
#[test]
fn secret_field_errors_do_not_echo_the_value() {
    let valid_uuid = "11111111-1111-4111-8111-111111111111";
    let cases: Vec<(&str, Value)> = vec![
        ("vless id", vless_user(json!({"id": MARKER}))),
        (
            "vless encryption key",
            vless_user(json!({
                "id": valid_uuid,
                "encryption": format!("mlkem768x25519plus.native.0rtt.{MARKER}"),
            })),
        ),
        (
            "vless encryption padded key",
            vless_user(json!({
                "id": valid_uuid,
                "encryption": format!("mlkem768x25519plus.native.0rtt.{}=", x25519_key(0xAB)),
            })),
        ),
        (
            "reality publicKey",
            vless(
                json!({"id": valid_uuid}),
                reality(json!({"serverName": "x.example", "publicKey": MARKER})),
            ),
        ),
        (
            "reality shortId",
            vless(
                json!({"id": valid_uuid}),
                reality(json!({
                    "serverName": "x.example",
                    "publicKey": x25519_key(1),
                    "shortId": MARKER,
                })),
            ),
        ),
        (
            "reality long shortId",
            vless(
                json!({"id": valid_uuid}),
                reality(json!({
                    "serverName": "x.example",
                    "publicKey": x25519_key(1),
                    "shortId": "ab".repeat(9),
                })),
            ),
        ),
        (
            "shadowtls password",
            vless(
                json!({"id": valid_uuid}),
                json!({"network": "tcp", "security": "shadowtls",
                       "shadowtlsSettings": {"password": ""}}),
            ),
        ),
        (
            "ss password",
            json!({"protocol": "shadowsocks",
                   "settings": {"servers": [{"address": "h.example", "port": 8388,
                                             "method": "aes-256-gcm", "password": ""}]}}),
        ),
        (
            "anytls password",
            json!({"protocol": "anytls",
                   "settings": {"servers": [{"address": "h.example", "port": 443, "password": ""}]},
                   "streamSettings": {"network": "tcp", "security": "tls",
                                      "tlsSettings": {"serverName": "x.example"}}}),
        ),
        (
            "naive password",
            json!({"protocol": "naive",
                   "settings": {"servers": [{"address": "h.example", "port": 443,
                                             "username": "user", "password": ""}]},
                   "streamSettings": {"network": "tcp", "security": "tls",
                                      "tlsSettings": {"serverName": "x.example"}}}),
        ),
        (
            "wireguard secretKey",
            json!({"protocol": "wireguard",
                   "settings": {"secretKey": MARKER,
                                "peers": [{"publicKey": x25519_key(2),
                                           "endpoint": "h.example:51820",
                                           "allowedIPs": ["0.0.0.0/0"]}]}}),
        ),
        (
            "wireguard publicKey",
            json!({"protocol": "wireguard",
                   "settings": {"secretKey": x25519_key(3),
                                "peers": [{"publicKey": MARKER,
                                           "endpoint": "h.example:51820",
                                           "allowedIPs": ["0.0.0.0/0"]}]}}),
        ),
        (
            "tuic uuid",
            json!({"protocol": "tuic",
                   "settings": {"address": "h.example", "port": 443, "uuid": MARKER,
                                "password": "x"},
                   "streamSettings": {"network": "tcp", "security": "tls",
                                      "tlsSettings": {"serverName": "x.example"}}}),
        ),
    ];
    for (label, value) in cases {
        match parse(value.clone()) {
            Err(error) => assert_error_redacted(label, error),
            Ok(parsed) => panic!("{label}: expected an error, parsed {parsed:?}"),
        }
    }
}

/// The parsed value's `Debug` must not print credentials.
#[test]
fn debug_output_of_parsed_outbounds_never_carries_secret_material() {
    let valid_uuid = "11111111-1111-4111-8111-111111111111";
    let cases: Vec<(&str, Value)> = vec![
        (
            "vless encryption key",
            vless_user(json!({
                "id": valid_uuid,
                "encryption": format!("mlkem768x25519plus.native.0rtt.{}", x25519_key(0xAB)),
            })),
        ),
        (
            "reality keys",
            vless(
                json!({"id": valid_uuid}),
                reality(json!({
                    "serverName": "x.example",
                    "publicKey": x25519_key(0xAB),
                    "shortId": "abababab",
                    "mldsa65Verify": URL_SAFE_NO_PAD.encode(vec![0xCD; 1952]),
                })),
            ),
        ),
        (
            "shadowtls password",
            vless(
                json!({"id": valid_uuid}),
                json!({"network": "tcp", "security": "shadowtls",
                       "shadowtlsSettings": {"password": MARKER}}),
            ),
        ),
        (
            "ss password and plugin options",
            json!({"protocol": "shadowsocks",
                   "settings": {"servers": [{"address": "h.example", "port": 8388,
                                             "method": "aes-256-gcm", "password": MARKER,
                                             "plugin": format!("kcptun;key={MARKER}")}]}}),
        ),
        (
            "mkcp seed",
            vless(
                json!({"id": valid_uuid}),
                json!({"network": "mkcp", "kcpSettings": {"seed": MARKER}}),
            ),
        ),
        (
            "trojan password",
            json!({"protocol": "trojan",
                   "settings": {"servers": [{"address": "h.example", "port": 443,
                                             "password": MARKER}]},
                   "streamSettings": {"network": "tcp", "security": "tls",
                                      "tlsSettings": {"serverName": "x.example"}}}),
        ),
    ];
    for (label, value) in cases {
        let parsed = parse(value).unwrap_or_else(|error| panic!("{label}: {error}"));
        let debug = format!("{parsed:?}");
        assert!(
            !debug.contains(MARKER),
            "{label}: marker leaked into Debug: {debug}"
        );
        assert!(
            !debug.contains(KEY_BYTE_DECIMAL),
            "{label}: key bytes leaked into Debug: {debug}"
        );
    }

    // The VLESS user id is a credential: redacted even when everything else
    // about the outbound is ordinary.
    let parsed = parse(vless_user(json!({"id": valid_uuid}))).expect("valid vless");
    let debug = format!("{parsed:?}");
    assert!(!debug.contains(valid_uuid), "{debug}");
    assert!(debug.contains("[redacted]"), "{debug}");
}

/// Direct `Debug` of the REALITY options: key material and identifiers are
/// redacted, the non-secret knobs stay for diagnostics.
#[test]
fn reality_debug_redacts_keys_but_keeps_the_knobs() {
    let options = RealityOptions {
        mldsa65_verify: Some(vec![0xAB; 8]),
        server_name: Some("x.example".to_owned()),
        public_key: [0xAB; 32],
        short_id: vec![0xAB; 8],
        fingerprint: Some("chrome".to_owned()),
        spider_x: Some("/".to_owned()),
        reality_timeout: Some(std::time::Duration::from_secs(5)),
    };
    let debug = format!("{options:?}");
    assert!(!debug.contains(KEY_BYTE_DECIMAL), "{debug}");
    assert!(debug.contains("[redacted]"), "{debug}");
    assert!(debug.contains("x.example"), "{debug}");
    assert!(debug.contains("chrome"), "{debug}");
    assert!(debug.contains("5s"), "{debug}");
}

/// `VlessEncryption` keeps its keys out of `Debug` (the canonical string
/// stays available through `Display`/`to_xray_string`).
#[test]
fn vless_encryption_debug_redacts_the_key() {
    let encryption = VlessEncryption::parse(&format!(
        "mlkem768x25519plus.native.0rtt.{}",
        x25519_key(0xAB)
    ))
    .expect("valid")
    .expect("encryption enabled");
    let debug = format!("{encryption:?}");
    assert!(!debug.contains(KEY_BYTE_DECIMAL), "{debug}");
    assert!(debug.contains("[redacted"), "{debug}");
    assert!(encryption.to_xray_string().contains(&x25519_key(0xAB)));
}

/// A secret pasted into a field of the wrong JSON type is echoed by serde
/// (`invalid type: string "…", expected u16`); neither the error text nor its
/// `Debug` may repeat it. The field path and the expected type must stay.
#[test]
fn wrong_typed_fields_never_echo_the_value() {
    let uuid = "11111111-1111-4111-8111-111111111111";
    let cases: Vec<(&str, String, &str)> = vec![
        (
            "mux concurrency",
            format!(
                r#"{{"api_version":1,"outbounds":[{{"protocol":"freedom",
                   "mux":{{"concurrency":"{MARKER}"}}}}]}}"#
            ),
            "outbounds[0].mux.concurrency",
        ),
        (
            "kcp mtu",
            format!(
                r#"{{"api_version":1,"outbounds":[{{"protocol":"vless",
                   "settings":{{"vnext":[{{"address":"h.example","port":443,
                   "users":[{{"id":"{uuid}"}}]}}]}},
                   "streamSettings":{{"network":"mkcp",
                   "kcpSettings":{{"mtu":"{MARKER}"}}}}}}]}}"#
            ),
            "outbounds[0].streamSettings.kcpSettings.mtu",
        ),
        (
            "tls allowInsecure",
            format!(
                r#"{{"api_version":1,"outbounds":[{{"protocol":"vless",
                   "settings":{{"vnext":[{{"address":"h.example","port":443,
                   "users":[{{"id":"{uuid}"}}]}}]}},
                   "streamSettings":{{"network":"tcp","security":"tls",
                   "tlsSettings":{{"allowInsecure":"{MARKER}"}}}}}}]}}"#
            ),
            "outbounds[0].streamSettings.tlsSettings.allowInsecure",
        ),
        (
            "reality timeout",
            format!(
                r#"{{"api_version":1,"outbounds":[{{"protocol":"vless",
                   "settings":{{"vnext":[{{"address":"h.example","port":443,
                   "users":[{{"id":"{uuid}"}}]}}]}},
                   "streamSettings":{{"network":"tcp","security":"reality",
                   "realitySettings":{{"realityTimeout":"{MARKER}"}}}}}}]}}"#
            ),
            "outbounds[0].streamSettings.realitySettings.realityTimeout",
        ),
        (
            "sockopt mark",
            format!(
                r#"{{"api_version":1,"outbounds":[{{"protocol":"freedom",
                   "sockopt":{{"mark":"{MARKER}"}}}}]}}"#
            ),
            "outbounds[0].sockopt.mark",
        ),
    ];
    for (label, json, expected_path) in cases {
        let error = match parse_config(&json) {
            Err(error) => error,
            Ok(parsed) => panic!("{label}: expected a serde error, parsed {parsed:?}"),
        };
        let text = format!("{error} {error:?}");
        assert!(
            !text.contains(MARKER),
            "{label}: marker leaked into the error: {text}"
        );
        assert!(
            text.contains(expected_path),
            "{label}: the field path is lost: {text}"
        );
        match &error {
            ConfigError::Json { source, .. } => {
                let source = source.to_string();
                assert!(
                    !source.contains(MARKER),
                    "{label}: marker leaked into the serde source: {source}"
                );
                assert!(
                    source.contains("expected"),
                    "{label}: the expected type is lost: {source}"
                );
            }
            other => panic!("{label}: expected ConfigError::Json, got {other:?}"),
        }
    }
}

/// `SecurityKind` and the full outbound `Debug` stay free of the REALITY
/// key material.
#[test]
fn outbound_debug_does_not_print_reality_key_bytes() {
    let parsed = parse(vless(
        json!({"id": "11111111-1111-4111-8111-111111111111"}),
        reality(json!({
            "serverName": "x.example",
            "publicKey": x25519_key(0xAB),
            "shortId": "abababab",
        })),
    ))
    .expect("valid reality outbound");
    let debug = format!("{parsed:?}");
    assert!(!debug.contains(KEY_BYTE_DECIMAL), "{debug}");
    if let OutboundConfig::Vless { base, .. } = &parsed {
        assert!(matches!(base.security, SecurityKind::Reality(_)));
    } else {
        panic!("expected vless");
    }
}
