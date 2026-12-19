//! Independent adversarial verification of the `JsonError` value stripping
//! (T566, the fix from T557).
//!
//! For every typed field of the stage-1 config view, plant a synthetic marker
//! in a wrong-typed JSON value (string, array, object, nested object, boolean,
//! number, negative number, null), in many marker spellings (quotes, embedded
//! `", expected "`, newline escapes, unicode, NUL, very long), and assert:
//!
//! 1. neither `Display` nor `Debug` of the error repeats the marker or the
//!    numeric sentinel;
//! 2. the JSON path of the broken field is still reported (the useful part);
//! 3. the error source string is stripped too.
//!
//! No real credential is used; every marker is made up.

use serde_json::{Value, json};
use svwin_proto::config::{ConfigError, parse_config};

/// Synthetic secret: shaped like a provider token, contains no real value.
const MARKER: &str = "SECRET_MARKER_9X2P";
/// A number big enough to be recognisable if a numeric value were echoed.
const NUMERIC: &str = "987654321";

/// Marker spellings that stress the sanitizer: quoted, containing the
/// `, expected ` separator it splits on, escaped line breaks, non-ASCII,
/// a NUL and a value longer than any field.
fn marker_forms() -> Vec<String> {
    let mut forms = vec![
        MARKER.to_owned(),
        format!("\"{MARKER}\""),
        format!("{MARKER}, expected u16"),
        format!("{MARKER}\", expected u16"),
        format!("{MARKER}\\nmore"),
        format!("{MARKER}\nnewline"),
        format!("СЕКРЕТ_{MARKER}"),
        format!("{MARKER}\u{0000}tail"),
        format!("{MARKER}{}", "A".repeat(2048)),
    ];
    forms.dedup();
    forms
}

#[derive(Clone, Copy, Debug)]
enum Shape {
    String,
    Array,
    Object,
    Nested,
    Bool,
    Number,
    Negative,
    Null,
}

const SHAPES: &[Shape] = &[
    Shape::String,
    Shape::Array,
    Shape::Object,
    Shape::Nested,
    Shape::Bool,
    Shape::Number,
    Shape::Negative,
    Shape::Null,
];

fn shape_value(shape: Shape, marker: &str) -> Value {
    match shape {
        Shape::String => json!(marker),
        Shape::Array => json!([marker]),
        Shape::Object => json!({"nested": marker}),
        Shape::Nested => json!({"deep": [marker, {"inner": marker}]}),
        Shape::Bool => json!(true),
        Shape::Number => json!(987_654_321_u64),
        Shape::Negative => json!(-1),
        Shape::Null => Value::Null,
    }
}

/// Writes `leaf` at `path`, creating intermediate objects.
fn set(value: &mut Value, path: &[&str], leaf: Value) {
    let mut current = value;
    for key in path {
        current = current
            .as_object_mut()
            .expect("object on the path")
            .entry((*key).to_owned())
            .or_insert_with(|| json!({}));
    }
    *current = leaf;
}

/// Every typed field of the stage-1 view with the path the error must report.
const FIELDS: &[(&[&str], &str)] = &[
    (&["tag"], "outbounds[0].tag"),
    (&["protocol"], "outbounds[0].protocol"),
    (&["mux", "enabled"], "outbounds[0].mux.enabled"),
    (&["mux", "concurrency"], "outbounds[0].mux.concurrency"),
    (
        &["mux", "xudpConcurrency"],
        "outbounds[0].mux.xudpConcurrency",
    ),
    (
        &["mux", "xudpProxyUDP443"],
        "outbounds[0].mux.xudpProxyUDP443",
    ),
    (&["preconnect"], "outbounds[0].preconnect"),
    (&["preconnect", "mode"], "outbounds[0].preconnect"),
    (&["preconnect", "enabled"], "outbounds[0].preconnect"),
    (&["preconnect", "connections"], "outbounds[0].preconnect"),
    (&["preconnect", "ttlSeconds"], "outbounds[0].preconnect"),
    (&["sockopt", "mark"], "outbounds[0].sockopt.mark"),
    (
        &["sockopt", "tcpNoDelay"],
        "outbounds[0].sockopt.tcpNoDelay",
    ),
    (
        &["sockopt", "tcpFastOpen"],
        "outbounds[0].sockopt.tcpFastOpen",
    ),
    (
        &["sockopt", "domainStrategy"],
        "outbounds[0].sockopt.domainStrategy",
    ),
    (
        &["sockopt", "happyEyeballs"],
        "outbounds[0].sockopt.happyEyeballs",
    ),
    (
        &["sockopt", "dialTimeout"],
        "outbounds[0].sockopt.dialTimeout",
    ),
    (&["streamSettings"], "outbounds[0].streamSettings"),
    (
        &["streamSettings", "network"],
        "outbounds[0].streamSettings.network",
    ),
    (
        &["streamSettings", "security"],
        "outbounds[0].streamSettings.security",
    ),
    (
        &["streamSettings", "tlsSettings"],
        "outbounds[0].streamSettings.tlsSettings",
    ),
    (
        &["streamSettings", "tlsSettings", "serverName"],
        "outbounds[0].streamSettings.tlsSettings.serverName",
    ),
    (
        &["streamSettings", "tlsSettings", "alpn"],
        "outbounds[0].streamSettings.tlsSettings.alpn",
    ),
    (
        &["streamSettings", "tlsSettings", "allowInsecure"],
        "outbounds[0].streamSettings.tlsSettings.allowInsecure",
    ),
    (
        &["streamSettings", "tlsSettings", "minVersion"],
        "outbounds[0].streamSettings.tlsSettings.minVersion",
    ),
    (
        &["streamSettings", "tlsSettings", "fingerprint"],
        "outbounds[0].streamSettings.tlsSettings.fingerprint",
    ),
    (
        &["streamSettings", "realitySettings"],
        "outbounds[0].streamSettings.realitySettings",
    ),
    (
        &["streamSettings", "realitySettings", "realityTimeout"],
        "outbounds[0].streamSettings.realitySettings.realityTimeout",
    ),
    (
        &["streamSettings", "shadowtlsSettings", "version"],
        "outbounds[0].streamSettings.shadowtlsSettings.version",
    ),
    (
        &["streamSettings", "wsSettings", "headers"],
        "outbounds[0].streamSettings.wsSettings.headers",
    ),
    (
        &["streamSettings", "wsSettings", "headers", "Host"],
        "outbounds[0].streamSettings.wsSettings.headers.Host",
    ),
    (
        &[
            "streamSettings",
            "wsSettings",
            "headers",
            "Sec-WebSocket-Protocol",
        ],
        "outbounds[0].streamSettings.wsSettings.headers.Sec-WebSocket-Protocol",
    ),
    (
        &["streamSettings", "grpcSettings", "multiMode"],
        "outbounds[0].streamSettings.grpcSettings.multiMode",
    ),
    (
        &["streamSettings", "kcpSettings", "mtu"],
        "outbounds[0].streamSettings.kcpSettings.mtu",
    ),
    (
        &["streamSettings", "kcpSettings", "tti"],
        "outbounds[0].streamSettings.kcpSettings.tti",
    ),
    (
        &["streamSettings", "kcpSettings", "uplinkCapacity"],
        "outbounds[0].streamSettings.kcpSettings.uplinkCapacity",
    ),
    (
        &["streamSettings", "kcpSettings", "downlinkCapacity"],
        "outbounds[0].streamSettings.kcpSettings.downlinkCapacity",
    ),
    (
        &["streamSettings", "kcpSettings", "congestion"],
        "outbounds[0].streamSettings.kcpSettings.congestion",
    ),
    (
        &["streamSettings", "kcpSettings", "readBufferSize"],
        "outbounds[0].streamSettings.kcpSettings.readBufferSize",
    ),
    (
        &["streamSettings", "kcpSettings", "writeBufferSize"],
        "outbounds[0].streamSettings.kcpSettings.writeBufferSize",
    ),
    (
        &["streamSettings", "kcpSettings", "header"],
        "outbounds[0].streamSettings.kcpSettings.header",
    ),
    (
        &["streamSettings", "kcpSettings", "header", "type"],
        "outbounds[0].streamSettings.kcpSettings.header.type",
    ),
    (
        &["streamSettings", "finalmask", "tcp"],
        "outbounds[0].streamSettings.finalmask.tcp",
    ),
    (
        &["streamSettings", "sockopt", "mark"],
        "outbounds[0].streamSettings.sockopt.mark",
    ),
    (
        &["streamSettings", "wsSettings", "host"],
        "outbounds[0].streamSettings.wsSettings.host",
    ),
    (
        &["streamSettings", "wsSettings", "path"],
        "outbounds[0].streamSettings.wsSettings.path",
    ),
    (
        &["streamSettings", "httpSettings", "host"],
        "outbounds[0].streamSettings.httpSettings.host",
    ),
    (
        &["streamSettings", "httpSettings", "path"],
        "outbounds[0].streamSettings.httpSettings.path",
    ),
    (
        &["streamSettings", "httpupgradeSettings", "host"],
        "outbounds[0].streamSettings.httpupgradeSettings.host",
    ),
    (
        &["streamSettings", "xhttpSettings", "mode"],
        "outbounds[0].streamSettings.xhttpSettings.mode",
    ),
    (
        &["streamSettings", "xhttpSettings", "path"],
        "outbounds[0].streamSettings.xhttpSettings.path",
    ),
    (
        &["streamSettings", "xhttpSettings", "host"],
        "outbounds[0].streamSettings.xhttpSettings.host",
    ),
    (
        &["streamSettings", "realitySettings", "serverName"],
        "outbounds[0].streamSettings.realitySettings.serverName",
    ),
    (
        &["streamSettings", "realitySettings", "publicKey"],
        "outbounds[0].streamSettings.realitySettings.publicKey",
    ),
    (
        &["streamSettings", "realitySettings", "shortId"],
        "outbounds[0].streamSettings.realitySettings.shortId",
    ),
    (
        &["streamSettings", "realitySettings", "mldsa65Verify"],
        "outbounds[0].streamSettings.realitySettings.mldsa65Verify",
    ),
    (
        &["streamSettings", "shadowtlsSettings", "serverName"],
        "outbounds[0].streamSettings.shadowtlsSettings.serverName",
    ),
    (
        &["streamSettings", "shadowtlsSettings", "password"],
        "outbounds[0].streamSettings.shadowtlsSettings.password",
    ),
    (
        &["streamSettings", "kcpSettings", "seed"],
        "outbounds[0].streamSettings.kcpSettings.seed",
    ),
    (
        &["streamSettings", "grpcSettings", "serviceName"],
        "outbounds[0].streamSettings.grpcSettings.serviceName",
    ),
];

fn base_config() -> Value {
    json!({"api_version": 1, "outbounds": [{"protocol": "freedom"}]})
}

/// Asserts the error is stripped but still carries its path.
fn assert_stripped(label: &str, expected_path: &str, error: ConfigError, marker: &str) {
    let display = error.to_string();
    let debug = format!("{error:?}");
    for text in [&display, &debug] {
        assert!(!text.contains(marker), "{label}: marker leaked: {text}");
        assert!(
            !text.contains(NUMERIC),
            "{label}: numeric value leaked: {text}"
        );
    }
    assert!(
        display.contains(expected_path),
        "{label}: the field path is lost: {display}"
    );
    if let ConfigError::Json { source, .. } = &error {
        let source = source.to_string();
        assert!(!source.contains(marker), "{label}: source leaks: {source}");
        assert!(
            !source.contains(NUMERIC),
            "{label}: source leaks a number: {source}"
        );
        assert!(!source.is_empty(), "{label}: empty source");
    }
}

#[test]
fn wrong_typed_values_across_every_field_never_echo_the_value() {
    let forms = marker_forms();
    let mut checked = 0usize;
    // The same field at two outbound positions: the reported index must
    // follow the document, and the corpus doubles.
    for position in [0usize, 1] {
        for (path, expected_path) in FIELDS {
            for shape in SHAPES {
                // String-bearing shapes try every marker spelling; the rest use
                // the base marker (or no marker at all for plain scalars).
                let markers: Vec<&str> = match shape {
                    Shape::String | Shape::Array | Shape::Object | Shape::Nested => {
                        forms.iter().map(String::as_str).collect()
                    }
                    _ => vec![MARKER],
                };
                for marker in markers {
                    let mut config = base_config();
                    if position == 1 {
                        config["outbounds"]
                            .as_array_mut()
                            .expect("outbounds array")
                            .insert(0, json!({"protocol": "freedom"}));
                    }
                    set(
                        &mut config["outbounds"][position],
                        path,
                        shape_value(*shape, marker),
                    );
                    let expected_path = expected_path.replacen(
                        "outbounds[0]",
                        &format!("outbounds[{position}]"),
                        1,
                    );
                    let json = config.to_string();
                    let error = match parse_config(&json) {
                        Err(error) => error,
                        // A shape that happens to be valid for this field.
                        Ok(_) => continue,
                    };
                    // Stage-2 errors (unknown protocol, ...) are documented
                    // residuals with their own echo policy (T539 §4.3); this
                    // oracle covers the serde `JsonError` path.
                    if !matches!(error, ConfigError::Json { .. }) {
                        continue;
                    }
                    assert_stripped(
                        &format!("{path:?} {shape:?} {marker:?}"),
                        &expected_path,
                        error,
                        marker,
                    );
                    checked += 1;
                }
            }
        }
    }
    assert!(checked >= 1000, "only {checked} error cases were generated");
}

/// The outbound item itself (and `streamSettings`) can be a scalar: serde
/// then reports the wrong type at the item path.
#[test]
fn outbound_items_of_the_wrong_type_are_stripped() {
    for value in [
        json!([MARKER]),
        json!([123]),
        json!([true]),
        json!([null]),
        json!([[MARKER]]),
        json!([{
            "protocol": "vless",
            "settings": {"vnext": [{
                "address": "h.example",
                "port": 443,
                "users": [{"id": "11111111-1111-4111-8111-111111111111"}],
            }]},
            "streamSettings": MARKER,
        }]),
        // Note: `"streamSettings": [MARKER]` is valid for serde (struct from
        // a sequence: the first element fills `network`) and fails later as
        // the documented enum echo (`unsupported transport "…"`, T539 §4.3).
    ] {
        let config = json!({"api_version": 1, "outbounds": value});
        let error = match parse_config(&config.to_string()) {
            Err(error) => error,
            Ok(parsed) => panic!("unexpectedly parsed {value:?}: {parsed:?}"),
        };
        let text = format!("{error} {error:?}");
        assert!(!text.contains(MARKER), "marker leaked: {text}");
        assert!(
            text.contains("outbounds[0]"),
            "the item path is lost: {text}"
        );
    }
}

#[test]
fn syntax_errors_keep_position_and_never_quote_the_document() {
    let cases = [
        format!(r#"{{"api_version":1,"outbounds":[{{"protocol":{MARKER}}}]}}"#),
        format!(r#"{{"api_version":1,"outbounds":[{MARKER}]}}"#),
        format!(r#"{{"api_version":1,{MARKER}}}"#),
        format!(r#"{{"api_version":1,"outbounds":[]}}{MARKER}"#),
        format!(r#"{{"api_version":{MARKER}"#),
        format!(r#"{{"api_version":1,,"mtu":{MARKER}}}"#),
    ];
    for json in cases {
        let error = parse_config(&json).expect_err("the document is malformed");
        let text = format!("{error} {error:?}");
        assert!(!text.contains(MARKER), "marker leaked: {text}");
        assert!(
            text.contains("line") && text.contains("column"),
            "the position is lost: {text}"
        );
    }
}

/// Manual (non-serde) field validators: a secret pasted into a scalar field
/// must not be echoed either.
#[test]
fn manual_validators_never_echo_the_value() {
    let cases = [
        json!({"api_version": 1, "outbounds": [], "mtu": MARKER}).to_string(),
        json!({"api_version": 1, "outbounds": [], "ipv6": MARKER}).to_string(),
        json!({"api_version": 1, "outbounds": [], "pacing": 123}).to_string(),
        json!({"api_version": 1, "outbounds": [], "device_class": 123}).to_string(),
        json!({"api_version": 1, "outbounds": MARKER}).to_string(),
        json!({"api_version": MARKER, "outbounds": []}).to_string(),
        json!({
            "api_version": 1,
            "outbounds": [{
                "protocol": "wireguard",
                "settings": {"secretKey": "SECRET123", "mtu": MARKER},
            }],
        })
        .to_string(),
        json!({
            "api_version": 1,
            "outbounds": [{
                "protocol": "vmess",
                "settings": {"vnext": [{
                    "address": "h.example",
                    "port": 443,
                    "users": [{
                        "id": "11111111-1111-4111-8111-111111111111",
                        "alterId": MARKER,
                    }],
                }]},
            }],
        })
        .to_string(),
    ];
    for json in cases {
        let error = parse_config(&json).expect_err("the field is invalid");
        let text = format!("{error} {error:?}");
        assert!(!text.contains(MARKER), "marker leaked: {text}");
    }
}
