//! T513: structured deterministic fuzz of the subscription and share-link
//! parsers with data-preservation and secret invariants.
//!
//! Complements `fuzz_share.rs` (which mutates a small corpus byte-wise):
//! this harness *generates* structured payloads per format family - share
//! lists, JSON outbound documents, Clash YAML (anchors, merges, unknown
//! fields, wrong scalar types, proxy-groups, rules), base64 wrappers in every
//! alphabet/padding spelling, and HTML-ish bodies - and checks invariants
//! beyond "did not panic":
//!
//! - a fully valid entry planted among hostile neighbours always survives;
//! - a parsed share link serializes back to an equal link;
//! - `items` never outnumbers the entries in the payload;
//! - errors and `Debug` output never carry the password/UUID planted in a
//!   link;
//! - every `Ok` item converts (or fails) without panicking.
//!
//! Fixed xorshift64 seeds, no dependencies: a failure is reproducible and it
//! prints the exact input.

use std::collections::BTreeMap;

use svwin_subscription::{
    ShareLink, SubscriptionError, item_to_outbound, parse_share_line, parse_subscription,
    share_to_outbound,
};

const SEED: u64 = 0x713_5EED_0000_0001;
const ITERATIONS: usize = 2_000;
const UUID: &str = "11111111-1111-4111-8111-111111111111";
/// A valid VLESS line that every generated share list contains.
const KEEP_LINE: &str = "vless://11111111-1111-4111-8111-111111111111@203.0.113.10:443?security=tls&sni=cdn.example.com&type=ws&path=%2Fws#KEEP";
/// Password and UUID planted in generated links: they must never show up in
/// an error message.
const PLANTED_PASSWORD: &str = "p@ss-s3cret-T513";
const PLANTED_UUID: &str = "9f0c6a52-8f5f-4d4e-a3a3-713513513513";

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn below(&mut self, bound: usize) -> usize {
        if bound == 0 {
            return 0;
        }
        (self.next() % bound as u64) as usize
    }

    fn chance(&mut self) -> bool {
        self.next() & 1 == 0
    }
}

fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = chunk.get(1).copied().map_or(0, u32::from);
        let b2 = chunk.get(2).copied().map_or(0, u32::from);
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(char::from(ALPHABET[(triple >> 18) as usize & 63]));
        out.push(char::from(ALPHABET[(triple >> 12) as usize & 63]));
        if chunk.len() > 1 {
            out.push(char::from(ALPHABET[(triple >> 6) as usize & 63]));
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(char::from(ALPHABET[triple as usize & 63]));
        } else {
            out.push('=');
        }
    }
    out
}

/// Encodes `text` in a random base64 spelling: standard or URL-safe, padded
/// or bare, optionally with whitespace sprinkled in.
fn base64_spelling(rng: &mut Rng, text: &str) -> String {
    let mut encoded = base64(text.as_bytes());
    if rng.chance() {
        encoded = encoded
            .replace('+', "-")
            .replace('/', "_")
            .trim_end_matches('=')
            .to_owned();
    } else if rng.chance() {
        encoded = encoded.trim_end_matches('=').to_owned();
    }
    if rng.chance() {
        let whitespace = ['\n', '\r', ' ', '\t', '\u{a0}'][rng.below(5)];
        encoded = encoded
            .chars()
            .enumerate()
            .map(|(index, c)| {
                if index > 0 && index % 7 == 0 {
                    format!("{whitespace}{c}")
                } else {
                    c.to_string()
                }
            })
            .collect();
    }
    encoded
}

fn pick_param(rng: &mut Rng) -> (String, String) {
    const KEYS: [&str; 14] = [
        "type",
        "security",
        "sni",
        "flow",
        "path",
        "host",
        "pbk",
        "sid",
        "fp",
        "encryption",
        "serviceName",
        "mode",
        "alpn",
        "extra",
    ];
    let key = KEYS[rng.below(KEYS.len())].to_owned();
    let value = match rng.below(8) {
        0 => String::new(),
        1 => "%zz%".to_owned(),
        2 => "a+b".to_owned(),
        3 => "/ws?ed=2048".to_owned(),
        4 => "xtls-rprx-vision".to_owned(),
        5 => "reality".to_owned(),
        6 => "%F0%9F%87%A9%F0%9F%87%AA".to_owned(),
        _ => format!("v{}", rng.below(1000)),
    };
    (key, value)
}

fn share_line(rng: &mut Rng) -> String {
    match rng.below(6) {
        0 => {
            let mut params = String::new();
            for _ in 0..rng.below(4) {
                let (key, value) = pick_param(rng);
                params.push_str(&format!("&{key}={value}"));
            }
            format!(
                "vless://{PLANTED_UUID}@[{}]:{}{}",
                ["::1", "2001:db8::1", ""][rng.below(3)],
                1 + rng.below(65535),
                if params.is_empty() {
                    String::new()
                } else {
                    format!("?{}", &params[1..])
                }
            )
        }
        1 => format!(
            "trojan://{}@host{}.example:8443?type=ws#{}",
            PLANTED_PASSWORD,
            rng.below(5),
            ["name", "%00", "%E2%9C%93", "+"][rng.below(4)]
        ),
        2 => {
            let method = ["aes-256-gcm", "chacha20-ietf-poly1305", ""][rng.below(3)];
            let legacy = format!("{method}:{PLANTED_PASSWORD}@ss.example:8388");
            format!("ss://{}#legacy", base64(&legacy.into_bytes()))
        }
        3 => format!(
            "ss://{}@ss.example:8388/?plugin=v2ray-plugin%3Btls#sip002",
            base64(format!("aes-256-gcm:{PLANTED_PASSWORD}").as_bytes())
        ),
        4 => {
            let json = format!(
                r#"{{"ps":"vm","add":"vm.example","port":"{}","id":"{PLANTED_UUID}","aid":"0","net":"ws"}}"#,
                [443, 0, 65536][rng.below(3)]
            );
            format!("vmess://{}", base64(json.as_bytes()))
        }
        _ => {
            let scheme = ["hysteria2", "tuic", "wireguard", "HY2", "made-up"][rng.below(5)];
            format!("{scheme}://user:{PLANTED_PASSWORD}@example.com:443?sni=x#n")
        }
    }
}

/// Share list with a planted valid line and hostile neighbours.
fn share_body(rng: &mut Rng) -> String {
    let mut lines = Vec::new();
    for _ in 0..1 + rng.below(8) {
        lines.push(share_line(rng));
    }
    // Broken variants of real lines: truncation, bad port, bad percent.
    for _ in 0..rng.below(4) {
        let mut line = share_line(rng);
        match rng.below(4) {
            0 => {
                let cut = rng.below(line.len() + 1);
                line.truncate(cut);
            }
            1 => line.push_str(":not-a-port"),
            2 => line.push_str("%FF%"),
            _ => line.push_str("?x=%"),
        }
        lines.push(line);
    }
    let keep_at = rng.below(lines.len() + 1);
    lines.insert(keep_at, KEEP_LINE.to_owned());
    let mut body = lines.join("\n");
    body.push('\n');
    body
}

fn json_entry(rng: &mut Rng) -> String {
    let protocol = [
        "vless",
        "vmess",
        "trojan",
        "shadowsocks",
        "wireguard",
        "tuic",
        "freedom",
        "made-up",
        "",
    ][rng.below(9)];
    let server = format!(
        r#""{}": {}"#,
        ["address", "port", "users", "uuid", "password"][rng.below(5)],
        [
            format!("\"10.0.0.{}\"", rng.below(255)),
            format!("{}", rng.below(70000)),
            "null".to_owned(),
            "[]".to_owned(),
            format!("\"{PLANTED_UUID}\""),
            "{}".to_owned(),
        ][rng.below(6)]
    );
    let settings = match rng.below(4) {
        0 => format!(r#"{{"vnext":[{{{server}}}]}}"#),
        1 => format!(r#"{{"servers":[{{{server}}}]}}"#),
        2 => format!(r#"{{"address":"a.example","port":443,"{server}}}"#),
        _ => format!("{{{server}}}"),
    };
    format!(
        r#"{{"tag":"t{}","remarks":{},"protocol":"{protocol}","settings":{settings},"streamSettings":{{"network":{},"security":{}}}}}"#,
        rng.below(5),
        if rng.chance() {
            "\"named\"".to_owned()
        } else {
            "null".to_owned()
        },
        ["\"ws\"", "\"tcp\"", "\"grpc\"", "\"xhttp\"", "123", "null"][rng.below(6)],
        ["\"tls\"", "\"reality\"", "\"none\"", "\"bogus\"", "null"][rng.below(5)],
    )
}

/// JSON body: an array of outbound objects with one planted valid entry.
fn json_body(rng: &mut Rng) -> (String, bool) {
    let keep = r#"{"tag":"KEEP","protocol":"vless","settings":{"vnext":[{"address":"198.51.100.1","port":443,"users":[{"id":"11111111-1111-4111-8111-111111111111"}]}]},"streamSettings":{"security":"tls","tlsSettings":{"serverName":"a.example.com"}}}"#;
    let mut entries = vec![keep.to_owned()];
    for _ in 0..rng.below(6) {
        entries.push(json_entry(rng));
    }
    // Occasionally wrap in an `outbounds` document instead of an array.
    let body = if rng.below(4) == 0 {
        format!(
            r#"{{"outbounds":[{}],"dns":{{"servers":["1.1.1.1"]}}}}"#,
            entries.join(",")
        )
    } else {
        format!("[{}]", entries.join(","))
    };
    (body, true)
}

fn clash_proxy(rng: &mut Rng, index: usize) -> String {
    let kind = [
        "ss",
        "vmess",
        "vless",
        "trojan",
        "hysteria2",
        "tuic",
        "wireguard",
        "snell",
        "",
    ][rng.below(9)];
    let server = [
        "a.example",
        "2001:db8::1",
        "[2001:db8::2]",
        "\"::1\"",
        "127.0.0.1",
        "",
    ][rng.below(6)];
    let port = [
        "443".to_owned(),
        "8388".to_owned(),
        "0".to_owned(),
        "65536".to_owned(),
        "-1".to_owned(),
        "\"443\"".to_owned(),
        "443.5".to_owned(),
        "18446744073709551616".to_owned(),
    ][rng.below(8)]
    .clone();
    let mut fields = vec![
        format!("name: p{index}"),
        format!("type: {kind}"),
        format!("server: {server}"),
        format!("port: {port}"),
    ];
    match rng.below(8) {
        0 => fields.push(format!("password: {PLANTED_PASSWORD}")),
        1 => fields.push(format!("uuid: {PLANTED_UUID}")),
        2 => fields.push("cipher: aes-256-gcm".to_owned()),
        3 => fields.push("private-key: priv\n    public-key: pub".to_owned()),
        4 => fields.push(
            "tls: true\n    servername: sni.example\n    reality-opts:\n      public-key: PK\n      short-id: abcd"
                .to_owned(),
        ),
        5 => fields.push("network: ws\n    ws-opts:\n      path: /ws\n      headers:\n        Host: cdn.example".to_owned()),
        6 => fields.push("plugin: v2ray-plugin\n    plugin-opts:\n      mode: websocket\n      tls: true".to_owned()),
        _ => {}
    }
    if rng.chance() {
        fields.push(format!("unknown-field-{index}: [1, 2, {{a: b}}]"));
    }
    format!("  - {}", fields.join("\n    "))
}

/// Clash YAML: a planted valid proxy plus hostile ones, proxy-groups, rules,
/// anchors/merges and multi-document shapes.
fn clash_body(rng: &mut Rng) -> (String, bool) {
    let keep = "  - name: KEEP\n    type: ss\n    server: keep.example\n    port: 8388\n    cipher: aes-128-gcm\n    password: p";
    let mut proxies = vec![keep.to_owned()];
    for index in 0..rng.below(6) {
        proxies.push(clash_proxy(rng, index));
    }
    let mut body = String::from(
        "mixed-port: 7890\nproxy-groups:\n  - name: auto\n    type: url-test\n    proxies: [KEEP, p0]\nrules:\n  - MATCH,auto\n",
    );
    if rng.chance() {
        body.push_str("common: &common {cipher: aes-128-gcm, password: p}\n");
        proxies.push("  - name: merged\n    type: ss\n    server: m.example\n    port: 8388\n    <<: *common".to_owned());
    }
    body.push_str("proxies:\n");
    body.push_str(&proxies.join("\n"));
    body.push('\n');
    if rng.chance() {
        body.push_str("---\nsecond: document\n");
    }
    (body, true)
}

fn html_body(rng: &mut Rng) -> String {
    let token = "SUPERSECRET";
    let mut body = String::from("<!DOCTYPE html><html><body>");
    for _ in 0..rng.below(6) {
        match rng.below(8) {
            0 => body.push_str(&format!(
                "<meta http-equiv=\"refresh\" content=\"0; url=/sub/{}?token={token}\">",
                rng.below(100)
            )),
            1 => body.push_str(&format!(
                "<script>window.location.href='https://cdn.example/sub/{}?token={token}';</script>",
                rng.below(100)
            )),
            2 => body.push_str(&format!(
                "<a href=\"/subscription/{}?x=1&amp;token={token}\">open</a>",
                rng.below(100)
            )),
            3 => body.push_str(&format!(
                "<a href=\"https://t.me/bot{0}\">bot</a>",
                rng.below(10)
            )),
            4 => body.push_str(&format!(
                "<div>{}</div>",
                ["&amp;", "&amp;quot;", "&unknown;", "&&&", "refresh", "url="][rng.below(6)]
            )),
            5 => body.push_str(&format!(
                "<meta content=\"0;url=https://panel.example/sub?token={token}\">"
            )),
            // The token in the path (no `=` for the marker-pair pass) and a
            // percent-encoded pair: both are URL forms of the same secret.
            6 => body.push_str(&format!(
                "<a href=\"/sub/{}/{token}\">open</a>",
                rng.below(100)
            )),
            _ => body.push_str(&format!(
                "<a href=\"https://panel.example/sub?token%3D{token}\">open</a>"
            )),
        }
    }
    body.push_str("</body></html>");
    body
}

/// Runs the parser on `body` and checks the invariants that hold for every
/// input; `keep_expected` adds the survival check for the planted entry.
fn check_body(rng: &mut Rng, body: &[u8], keep_expected: bool) {
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        parse_subscription(body, &[])
    }));
    let parsed = match outcome {
        Ok(parsed) => parsed,
        Err(payload) => {
            let message = payload
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| payload.downcast_ref::<&str>().map(|s| s.to_string()))
                .unwrap_or_default();
            panic!(
                "parser panicked on {} bytes: {message}\ninput: {:?}",
                body.len(),
                String::from_utf8_lossy(body)
            );
        }
    };
    match parsed {
        Ok(subscription) => {
            // Never more items than payload lines/entries: a dedup or
            // expansion bug would show up here.
            let lines = body.iter().filter(|byte| **byte == b'\n').count() + 1;
            assert!(
                subscription.items.len() <= lines.max(body.len() / 2 + 1),
                "{} items from {} bytes",
                subscription.items.len(),
                body.len()
            );
            if keep_expected {
                assert!(
                    subscription
                        .items
                        .iter()
                        .any(|item| item.name.as_deref() == Some("KEEP")),
                    "the valid entry was lost: {:?}",
                    subscription
                        .items
                        .iter()
                        .map(|item| item.name.clone())
                        .collect::<Vec<_>>()
                );
            }
            for item in &subscription.items {
                let _ = item_to_outbound(item);
            }
            let _ = format!("{subscription:?}");
            let _ = subscription.meta.clone();
        }
        Err(error) => {
            let text = format!("{error} {error:?}");
            // The planted credentials never belong in an error message; the
            // HTML preview is the one place provider text is echoed.
            if !matches!(error, SubscriptionError::HtmlPage { .. })
                && !matches!(error, SubscriptionError::ProviderStub(_))
            {
                assert!(
                    !text.contains(PLANTED_PASSWORD) && !text.contains(PLANTED_UUID),
                    "secret leaked into {text}"
                );
            }
            if let SubscriptionError::HtmlPage { preview, .. } = error {
                assert!(preview.chars().count() <= 80, "{preview:?}");
                assert!(!preview.contains("SUPERSECRET"), "{preview:?}");
            }
        }
    }
    // Base64 wrappers of the same body must stay total too.
    let wrapped = base64_spelling(rng, &String::from_utf8_lossy(body));
    let _ = parse_subscription(wrapped.as_bytes(), &[]);
}

#[test]
fn structured_generators_never_lose_data_or_leak_secrets() {
    let mut rng = Rng(SEED);
    for iteration in 0..ITERATIONS {
        let result =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| match rng.below(5) {
                0 => {
                    let body = share_body(&mut rng);
                    check_body(&mut rng, body.as_bytes(), true);
                }
                1 => {
                    let (body, keep) = json_body(&mut rng);
                    check_body(&mut rng, body.as_bytes(), keep);
                }
                2 => {
                    let (body, keep) = clash_body(&mut rng);
                    check_body(&mut rng, body.as_bytes(), keep);
                }
                3 => {
                    let html = html_body(&mut rng);
                    check_body(&mut rng, html.as_bytes(), false);
                }
                _ => {
                    // Raw bytes: invalid UTF-8, NULs, BOM and NBSP around a body.
                    let mut bytes = Vec::new();
                    if rng.chance() {
                        bytes.extend_from_slice(b"\xEF\xBB\xBF");
                    }
                    for _ in 0..rng.below(32) {
                        bytes.push((rng.next() >> 24) as u8);
                    }
                    bytes.extend_from_slice(KEEP_LINE.as_bytes());
                    bytes.extend_from_slice(&[0u8, 0xFF, 0xFE, b'\n']);
                    let _ = parse_subscription(&bytes, &[]);
                }
            }));
        assert!(result.is_ok(), "iteration {iteration} failed");
    }
}

#[test]
fn share_links_round_trip_and_never_leak_their_credentials_in_errors() {
    let mut rng = Rng(SEED ^ 0x5A5A);
    let mut parsed = 0usize;
    for _ in 0..2_000 {
        let line = share_line(&mut rng);
        match parse_share_line(&line) {
            Ok(link) => {
                parsed += 1;
                let serialized = link.to_link();
                let reparsed = parse_share_line(&serialized).unwrap_or_else(|error| {
                    panic!("{line:?} serialized to {serialized:?} does not parse: {error}")
                });
                if !matches!(link, ShareLink::Unknown { .. }) {
                    assert_eq!(reparsed, link, "round-trip changed {line:?}");
                }
                let _ = share_to_outbound(&link);
                // The parsed form's Debug carries the credentials (it is data),
                // but converting must not panic on any field the parser keeps.
                let _ = format!("{link:?}");
            }
            Err(error) => {
                let text = format!("{error} {error:?}");
                assert!(
                    !text.contains(PLANTED_PASSWORD) && !text.contains(PLANTED_UUID),
                    "secret leaked into {text} for {line:?}"
                );
            }
        }
    }
    assert!(parsed > 500, "only {parsed} generated links parsed");
}

#[test]
fn hostile_parameters_and_fragments_keep_the_link_usable() {
    let mut rng = Rng(SEED ^ 0xBEEF);
    const CHARS: [&str; 16] = [
        "%", "%2", "%F0", "%FF", "+", "#", "?", "&", "=", "@", "[", "]", ":", "/", "я", "😀",
    ];
    for _ in 0..1_000 {
        let mut name = String::new();
        for _ in 0..rng.below(10) {
            name.push_str(CHARS[rng.below(CHARS.len())]);
        }
        let line = format!("vless://{PLANTED_UUID}@[::1]:443?path={name}&sni={name}#{name}");
        let link = parse_share_line(&line).expect("the authority is well formed");
        // A hostile fragment decodes lossily, never panics, and the link
        // still serializes and converts (or fails with a typed error).
        let serialized = link.to_link();
        assert!(parse_share_line(&serialized).is_ok(), "{serialized:?}");
        let _ = share_to_outbound(&link);
    }
}

#[test]
fn meta_headers_from_hostile_values_never_panic() {
    use svwin_subscription::parse_meta;
    let mut rng = Rng(SEED ^ 0xFEED);
    for _ in 0..2_000 {
        let name = [
            "profile-title",
            "profile-update-interval",
            "subscription-userinfo",
            "profile-web-page-url",
            "support-url",
            "fallback-url",
            "host",
            "subscription-send-hwid-enabled",
            "subscription-hwid-in-cookie-enable",
            "subscription-always-hwid-enable",
            "unknown",
        ][rng.below(11)];
        let value: String = (0..rng.below(24))
            .map(|_| {
                [
                    "base64:",
                    "=",
                    ";",
                    " ",
                    "0",
                    "99999999999999999999",
                    "-1",
                    "true",
                    "%",
                    "\u{a0}",
                    "я",
                    "upload",
                    "expire",
                ][rng.below(13)]
            })
            .collect();
        let meta = parse_meta(&[(name.to_owned(), value)]);
        let _ = format!("{meta:?}");
        // Documented invariants: the interval is clamped later by
        // effective_interval, the userinfo only keeps parsable fields.
        let _ = svwin_subscription::effective_interval(meta.update_interval_hours);
    }
}

#[test]
fn share_params_keep_every_distinct_key() {
    // Repeated keys: last occurrence wins, distinct keys survive, and the
    // map is ordered (BTreeMap) so serialization is deterministic.
    let line = format!("vless://{UUID}@example.com:443?b=2&a=1&b=3&&c=&=dropped&d=%2B");
    let link = parse_share_line(&line).expect("parses");
    let ShareLink::Vless(link) = link else {
        panic!("expected vless");
    };
    let expected: BTreeMap<String, String> = [
        ("a".to_owned(), "1".to_owned()),
        ("b".to_owned(), "3".to_owned()),
        ("c".to_owned(), String::new()),
        ("d".to_owned(), "+".to_owned()),
    ]
    .into_iter()
    .collect();
    assert_eq!(link.params, expected);
}
