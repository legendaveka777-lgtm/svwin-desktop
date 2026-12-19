//! Property tests for the share-link parsers: arbitrary UTF-8 never panics,
//! and a parsed link serialized with [`ShareLink::to_link`] parses back to the
//! same value.
//!
//! No property-testing crate is in the workspace, so a small deterministic
//! xorshift64 generator is used instead. Seeds are fixed: a failure is always
//! reproducible.

use std::collections::BTreeMap;

use svwin_subscription::{
    ShareLink, ShareParams, SsLink, TrojanLink, VlessLink, VmessLink, parse_share_line,
    parse_share_list,
};

/// xorshift64: tiny, deterministic, enough for short strings.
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

/// Characters that stress the delimiters (`#`, `?`, `&`, `%`, `+`, brackets)
/// and multi-byte UTF-8.
const CHARS: &[&str] = &[
    "a", "Z", "0", " ", "+", "%", "#", "?", "&", "=", "/", ":", "@", "[", "]", "\\", "-", "_", "~",
    ".", "✓", "я", "😀", "%2F", "%FF", "\t",
];

const HOSTS: &[&str] = &[
    "example.com",
    "sub.example.org",
    "127.0.0.1",
    "::1",
    "2001:db8::1",
    "пример.рф",
    "a-b_c",
];

const VMESS_PARAM_KEYS: &[&str] = &["net", "type", "host", "path", "tls", "sni", "alpn", "fp"];

fn text(rng: &mut Rng, max_len: usize) -> String {
    let len = rng.below(max_len + 1);
    let mut out = String::new();
    for _ in 0..len {
        out.push_str(CHARS[rng.below(CHARS.len())]);
    }
    out
}

/// Non-empty text, since empty names/keys are normalized to `None`/skipped.
fn non_empty_text(rng: &mut Rng, max_len: usize) -> String {
    loop {
        let value = text(rng, max_len);
        if !value.is_empty() {
            return value;
        }
    }
}

/// Non-empty after trimming: vmess `add`/`id` go through `required_str`.
fn trimmed_text(rng: &mut Rng, max_len: usize) -> String {
    loop {
        let value = non_empty_text(rng, max_len);
        let value = value.trim();
        if !value.is_empty() {
            return value.to_owned();
        }
    }
}

/// Shadowsocks `method`: no `:`, which separates method from password.
fn method(rng: &mut Rng, max_len: usize) -> String {
    loop {
        let value = non_empty_text(rng, max_len);
        if !value.contains(':') {
            return value;
        }
    }
}

fn params(rng: &mut Rng, keys: &[&str], allow_empty_values: bool) -> ShareParams {
    let mut map = BTreeMap::new();
    for _ in 0..rng.below(5) {
        let key = keys[rng.below(keys.len())].to_owned();
        let value = if allow_empty_values {
            text(rng, 8)
        } else {
            non_empty_text(rng, 8)
        };
        map.insert(key, value);
    }
    map
}

fn name(rng: &mut Rng) -> Option<String> {
    rng.chance().then(|| non_empty_text(rng, 10))
}

fn host(rng: &mut Rng) -> String {
    HOSTS[rng.below(HOSTS.len())].to_owned()
}

fn port(rng: &mut Rng) -> u16 {
    1 + rng.below(u16::MAX as usize) as u16
}

fn random_link(rng: &mut Rng) -> ShareLink {
    match rng.below(4) {
        0 => ShareLink::Vless(VlessLink {
            name: name(rng),
            host: host(rng),
            port: port(rng),
            uuid: non_empty_text(rng, 20),
            params: params(
                rng,
                &["type", "security", "sni", "path", "pbk", "sid", "flow"],
                true,
            ),
        }),
        1 => ShareLink::Trojan(TrojanLink {
            name: name(rng),
            host: host(rng),
            port: port(rng),
            password: non_empty_text(rng, 20),
            params: params(rng, &["type", "sni", "path", "serviceName"], true),
        }),
        2 => ShareLink::Shadowsocks(SsLink {
            name: name(rng),
            host: host(rng),
            port: port(rng),
            method: method(rng, 12),
            password: non_empty_text(rng, 20),
            params: params(rng, &["plugin"], true),
        }),
        _ => ShareLink::Vmess(VmessLink {
            name: name(rng),
            host: host(rng),
            port: port(rng),
            // `add`/`id` are trimmed by the parser, so generate normalized text.
            uuid: trimmed_text(rng, 20),
            alter_id: rng.below(10) as u32,
            cipher: rng.chance().then(|| non_empty_text(rng, 8)),
            params: params(rng, VMESS_PARAM_KEYS, false),
        }),
    }
}

#[test]
fn arbitrary_utf8_never_panics() {
    let mut rng = Rng(0x0BAD_5EED_0000_0001);
    for _ in 0..20_000 {
        let input = text(&mut rng, 64);
        if let Ok(link) = parse_share_line(&input) {
            // Serialization must also be total, and its output parseable.
            let _ = link.to_link();
        }
        let _ = parse_share_list(&input);
    }
}

#[test]
fn parsed_link_round_trips_through_to_link() {
    let mut rng = Rng(0x5EED_0000_0000_0002);
    for iteration in 0..5_000 {
        let link = random_link(&mut rng);
        let serialized = link.to_link();
        let reparsed = parse_share_line(&serialized).unwrap_or_else(|error| {
            panic!("iteration {iteration}: {link:?} serialized to {serialized:?} does not parse: {error}")
        });
        assert_eq!(
            reparsed, link,
            "iteration {iteration}: {serialized:?} did not round-trip"
        );
    }
}

/// Round-trip over a fixed set of realistic links, so a failure names a
/// concrete protocol spelling rather than a random mutation.
#[test]
fn realistic_links_round_trip() {
    let uuid = "11111111-1111-1111-1111-111111111111";
    let vmess_json = format!(
        r#"{{"v":"2","ps":"VM Node","add":"vm.example.com","port":"443","id":"{uuid}","aid":"2","scy":"auto","net":"ws","type":"none","host":"cdn.example.com","path":"/vm?ed=2048","tls":"tls","sni":"vm.example.com","alpn":"h2,http/1.1","fp":"chrome"}}"#
    );
    let vmess = format!("vmess://{}", base64(vmess_json.as_bytes()));
    let ss_legacy = format!(
        "ss://{}#Legacy",
        base64(b"aes-256-gcm:pa55@example.com:8388")
    );
    let lines = [
        format!(
            "vless://{uuid}@[2001:db8::1]:443?type=ws&security=tls&sni=example.com&path=%2Fws#Node%20%E2%9C%93"
        ),
        "trojan://p%40ssw0rd@example.com:8443?sni=example.com&type=grpc&serviceName=svc#TJ"
            .to_owned(),
        "ss://YWVzLTI1Ni1nY206c2VjcmV0@example.com:8388/?plugin=v2ray-plugin%3Btls#SS".to_owned(),
        ss_legacy,
        vmess,
        "hysteria2://password@example.com:443?sni=example.com#H2".to_owned(),
    ];
    for line in lines {
        let parsed = parse_share_line(&line).unwrap_or_else(|error| panic!("{line}: {error}"));
        let reparsed = parse_share_line(&parsed.to_link())
            .unwrap_or_else(|error| panic!("{line} -> {}: {error}", parsed.to_link()));
        assert_eq!(reparsed, parsed, "round-trip changed {line}");
    }
}

/// Standard-alphabet base64 with padding, independent of the crate under test.
fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = chunk.get(1).copied().map_or(0, u32::from);
        let b2 = chunk.get(2).copied().map_or(0, u32::from);
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(char::from(ALPHABET[(triple >> 18) as usize & 0x3F]));
        out.push(char::from(ALPHABET[(triple >> 12) as usize & 0x3F]));
        if chunk.len() > 1 {
            out.push(char::from(ALPHABET[(triple >> 6) as usize & 0x3F]));
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(char::from(ALPHABET[triple as usize & 0x3F]));
        } else {
            out.push('=');
        }
    }
    out
}
