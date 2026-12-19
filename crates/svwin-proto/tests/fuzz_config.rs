//! Deterministic fuzz of the untrusted-input config parsers.
//!
//! `parse_config` and `parse_outbound_value` consume subscription/config JSON,
//! so on arbitrary input they must either parse or return `Err(ConfigError)`:
//! never panic, hang, or allocate without bound. The generator is an inline
//! xorshift64 with a fixed seed (no new dependencies), so any failure is
//! reproducible from the iteration number printed in the panic message.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::time::{Duration, Instant};

use serde_json::{Map, Value, json};

use svwin_proto::config::{parse_config, parse_outbound_value};

/// Fixed non-zero xorshift64 seed: reruns always generate the same corpus.
const SEED: u64 = 0x5EED_1234_ABCD_0001;
/// Enough mutations to cover the grammar without getting near the 60 s budget.
const ITERATIONS: usize = 100_000;

/// Deterministic xorshift64 PRNG (Marsaglia, 64-bit variant).
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        assert_ne!(seed, 0, "xorshift64 needs a non-zero seed");
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        let mut state = self.0;
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        self.0 = state;
        state
    }

    fn below(&mut self, bound: usize) -> usize {
        if bound == 0 {
            0
        } else {
            (self.next_u64() % bound as u64) as usize
        }
    }
}

/// Valid configs borrowed from the existing tests and fixtures: every protocol
/// the parser knows, plus a hysteria2 entry it deliberately rejects.
fn seed_corpus() -> Vec<String> {
    vec![
        // VLESS + TLS (`config.rs::config_v1_fixture`).
        include_str!("fixtures/config-v1.json").to_string(),
        // VLESS + REALITY + Vision.
        include_str!("fixtures/vless-reality-vision.json").to_string(),
        // Trojan over WS + TLS.
        include_str!("fixtures/trojan-ws-tls.json").to_string(),
        // Shadowsocks AEAD.
        include_str!("fixtures/shadowsocks.json").to_string(),
        // VMess (`config.rs::vmess_settings_are_typed`).
        r#"{"api_version":1,"outbounds":[{"tag":"vmess","protocol":"vmess","settings":{"vnext":[{"address":"vmess.example.com","port":443,"users":[{"id":"b831381d-6324-4d53-ad4f-8cda48b30811","alterId":0,"security":"auto"}]}]},"streamSettings":{"network":"ws","security":"tls","tlsSettings":{"serverName":"vmess.example.com","alpn":["h2"]},"wsSettings":{"path":"/vm"}}}]}"#.to_string(),
        // Hysteria2: not implemented here, must stay a clean `UnknownProtocol`.
        r#"{"api_version":1,"outbounds":[{"tag":"hy2","protocol":"hysteria2","settings":{"servers":[{"address":"hy2.example.com","port":443,"password":"secret"}]},"streamSettings":{"security":"tls","tlsSettings":{"serverName":"hy2.example.com"}}}]}"#.to_string(),
        // TUIC + mux (`config.rs::tuic_mux_is_a_warning`).
        r#"{"api_version":1,"outbounds":[{"tag":"proxy","protocol":"tuic","mux":{"enabled":true,"concurrency":8,"xudpConcurrency":16,"xudpProxyUDP443":"reject"},"settings":{"address":"tuic.example.com","port":443,"uuid":"b831381d-6324-4d53-ad4f-8cda48b30811","password":"secret","congestion_control":"bbr","udp_relay_mode":"quic"},"streamSettings":{"security":"tls","tlsSettings":{"serverName":"tuic.example.com","alpn":["h3"]}}}]}"#.to_string(),
        // mKCP transport (`config.rs::mkcp_transport_settings`).
        r#"{"api_version":1,"outbounds":[{"tag":"proxy","protocol":"vless","settings":{"vnext":[{"address":"example.com","port":443,"users":[{"id":"b831381d-6324-4d53-ad4f-8cda48b30811"}]}]},"streamSettings":{"network":"mkcp","kcpSettings":{"mtu":1200,"tti":30,"uplinkCapacity":4,"downlinkCapacity":8,"congestion":true,"readBufferSize":2,"writeBufferSize":3,"header":{"type":"srtp"},"seed":"s3cret"}}}]}"#.to_string(),
        // WireGuard (`config.rs::wireguard_settings_are_typed`).
        r#"{"api_version":1,"outbounds":[{"tag":"wg","protocol":"wireguard","settings":{"secretKey":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=","peers":[{"publicKey":"Hx4dHBsaGRgXFhUUExIREA8ODQwLCgkIBwYFBAMCAQA=","endpoint":"1.2.3.4:51820","allowedIPs":["0.0.0.0/0"],"keepAlive":25}],"mtu":1300}}]}"#.to_string(),
        // Routing, DNS policy and identity (`config.rs::dns_server_policy_...`).
        r#"{"api_version":1,"geo":{"geoip":"/data/geoip.dat"},"routing":{"domainStrategy":"IPIfNonMatch","rules":[{"domain":["full:example.com","keyword:ads"],"port":"443,8443","network":"tcp","outboundTag":"proxy"},{"ip":["10.0.0.0/8","2001:db8::1"],"port":53,"outboundTag":"direct"}]},"dns":{"servers":["1.1.1.1",{"address":"https://doh.example/dns-query","domains":["domain:example.com"],"expectedIPs":["10.0.0.0/8"],"unexpectedIPs":["10.1.0.0/16"],"skipFallback":true}],"queryStrategy":"UseSys","enableParallelQuery":true,"serveStale":true,"serveExpiredTTL":30},"identity":{"hwid":"secret","mode":"custom"},"ipv6":false}"#.to_string(),
    ]
}

/// JSON fragments spliced into the seeds: punctuation, wrong types, and values
/// that overflow every integer width the parser reads.
const TOKENS: &[&str] = &[
    "{",
    "}",
    "[",
    "]",
    "\"",
    ":",
    ",",
    "null",
    "true",
    "false",
    "-1",
    "0",
    "1e400",
    "-1e400",
    "1e309",
    "18446744073709551616",
    "4294967296",
    "65536",
    "-9223372036854775809",
    "0.0",
    "\"\"",
    "\\u0000",
    "\\ud800",
    "NaN",
    "Infinity",
];

fn mutate(rng: &mut Rng, seed: &str) -> Vec<u8> {
    let mut bytes = seed.as_bytes().to_vec();
    for _ in 0..=rng.below(4) {
        match rng.below(11) {
            0 => flip_bit(rng, &mut bytes),
            1 => truncate(rng, &mut bytes),
            2 => remove_range(rng, &mut bytes),
            3 => duplicate_range(rng, &mut bytes),
            4 => insert_token(rng, &mut bytes),
            5 => replace_range(rng, &mut bytes),
            6 => insert_huge_number(rng, &mut bytes),
            7 => nest_text(rng, &mut bytes),
            8 => corrupt_utf8(rng, &mut bytes),
            9 => structural_edit(rng, &mut bytes),
            _ => splice_seed(rng, &mut bytes),
        }
    }
    bytes
}

fn flip_bit(rng: &mut Rng, bytes: &mut [u8]) {
    if bytes.is_empty() {
        return;
    }
    let index = rng.below(bytes.len());
    bytes[index] ^= 1 << rng.below(8);
}

fn truncate(rng: &mut Rng, bytes: &mut Vec<u8>) {
    if bytes.len() > 1 {
        let len = rng.below(bytes.len());
        bytes.truncate(len);
    }
}

fn remove_range(rng: &mut Rng, bytes: &mut Vec<u8>) {
    if bytes.is_empty() {
        return;
    }
    let start = rng.below(bytes.len());
    let len = 1 + rng.below((bytes.len() - start).min(16));
    bytes.drain(start..start + len);
}

fn duplicate_range(rng: &mut Rng, bytes: &mut Vec<u8>) {
    if bytes.is_empty() {
        return;
    }
    let start = rng.below(bytes.len());
    let len = 1 + rng.below((bytes.len() - start).min(32));
    let chunk = bytes[start..start + len].to_vec();
    let at = rng.below(bytes.len() + 1);
    bytes.splice(at..at, chunk);
}

fn insert_token(rng: &mut Rng, bytes: &mut Vec<u8>) {
    let token = TOKENS[rng.below(TOKENS.len())];
    let at = rng.below(bytes.len() + 1);
    bytes.splice(at..at, token.bytes());
}

fn replace_range(rng: &mut Rng, bytes: &mut Vec<u8>) {
    if bytes.is_empty() {
        return;
    }
    let token = TOKENS[rng.below(TOKENS.len())];
    let start = rng.below(bytes.len());
    let len = 1 + rng.below((bytes.len() - start).min(8));
    bytes.splice(start..start + len, token.bytes());
}

fn insert_huge_number(rng: &mut Rng, bytes: &mut Vec<u8>) {
    let token = TOKENS[TOKENS.len() - 8 + rng.below(8)];
    let at = rng.below(bytes.len() + 1);
    bytes.splice(at..at, token.bytes());
}

/// Wraps the document in arrays up to (and past) serde_json's recursion limit.
fn nest_text(rng: &mut Rng, bytes: &mut Vec<u8>) {
    let depth = [8, 64, 127, 128, 129, 200, 512][rng.below(7)];
    let mut nested = Vec::with_capacity(bytes.len() + 2 * depth);
    nested.extend(std::iter::repeat_n(b'[', depth));
    nested.append(bytes);
    nested.extend(std::iter::repeat_n(b']', depth));
    *bytes = nested;
}

/// Replaces a window with high bytes, so `from_utf8_lossy` has to cut through
/// multi-byte sequences.
fn corrupt_utf8(rng: &mut Rng, bytes: &mut [u8]) {
    if bytes.is_empty() {
        return;
    }
    let start = rng.below(bytes.len());
    let len = 1 + rng.below((bytes.len() - start).min(8));
    for byte in &mut bytes[start..start + len] {
        *byte = 0x80 | (rng.next_u64() as u8 & 0x7f);
    }
}

/// Parses the current text as JSON, edits the tree and serializes it back: this
/// keeps the result valid JSON while producing wrong types, huge numbers and
/// deep values.
fn structural_edit(rng: &mut Rng, bytes: &mut Vec<u8>) {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return;
    };
    let Ok(mut value) = serde_json::from_str::<Value>(text) else {
        return;
    };
    mutate_value(rng, &mut value);
    if let Ok(serialized) = serde_json::to_string(&value) {
        *bytes = serialized.into_bytes();
    }
}

/// Replaces a slice with another seed, mixing protocol grammars.
fn splice_seed(rng: &mut Rng, bytes: &mut Vec<u8>) {
    let corpus = seed_corpus();
    let other = corpus[rng.below(corpus.len())].as_bytes();
    if bytes.is_empty() || other.is_empty() {
        return;
    }
    let start = rng.below(bytes.len());
    let len = 1 + rng.below((bytes.len() - start).min(64));
    let from = rng.below(other.len());
    let take = (other.len() - from).min(len);
    bytes.splice(start..start + len, other[from..from + take].iter().copied());
}

fn mutate_value(rng: &mut Rng, value: &mut Value) {
    // Depths around serde_json's 128-level text limit: text-parsed values can
    // never be deeper, but `parse_outbound_value` takes a `Value` directly.
    let depth = [1, 8, 64, 127, 129, 200][rng.below(6)];
    match rng.below(6) {
        0 => *value = nested_value(rng, depth),
        1 => *value = huge_number(rng),
        2 => *value = Value::String("x".repeat(rng.below(64))),
        3 => {
            if let Value::Object(map) = value {
                map.insert("settings".to_string(), nested_value(rng, depth));
                map.insert("streamSettings".to_string(), nested_value(rng, depth));
            }
        }
        4 => {
            if let Value::Object(map) = value {
                map.insert(
                    "outbounds".to_string(),
                    Value::Array(vec![nested_value(rng, depth)]),
                );
            }
        }
        _ => *value = Value::Array(vec![value.clone(), huge_number(rng)]),
    }
}

/// Builds a deep JSON tree iteratively so the generator itself cannot overflow.
fn nested_value(rng: &mut Rng, depth: usize) -> Value {
    let mut value = json!({"address": "example.com", "port": 443});
    for _ in 0..depth {
        value = match rng.below(4) {
            0 => Value::Array(vec![value]),
            1 => {
                let mut map = Map::new();
                map.insert("k".to_string(), value);
                Value::Object(map)
            }
            2 => Value::Array(vec![Value::Null, value, json!(1e300)]),
            _ => {
                let mut map = Map::new();
                map.insert("settings".to_string(), value);
                Value::Object(map)
            }
        };
    }
    value
}

fn huge_number(rng: &mut Rng) -> Value {
    [
        json!(u64::MAX),
        json!(i64::MIN),
        json!(u32::MAX as u64 + 1),
        json!(1e308),
        json!(-1),
        json!(0),
    ][rng.below(6)]
    .clone()
}

/// Runs one `parse_config` input and reports whether it parsed. The signature
/// already forces every failure to be a `ConfigError`; this only has to prove
/// nothing panics.
fn check_config(input: &str, iteration: usize) -> bool {
    match catch_unwind(AssertUnwindSafe(|| parse_config(input))) {
        Ok(Ok(parsed)) => {
            drop(parsed);
            true
        }
        Ok(Err(error)) => {
            drop(error);
            false
        }
        Err(_) => panic!("parse_config panicked at iteration {iteration} on input {input:?}"),
    }
}

/// Same for `parse_outbound_value`, which receives an already-parsed `Value`.
fn check_outbound(value: &Value, iteration: usize) -> bool {
    match catch_unwind(AssertUnwindSafe(|| parse_outbound_value(value))) {
        Ok(Ok(outbound)) => {
            drop(outbound);
            true
        }
        Ok(Err(error)) => {
            drop(error);
            false
        }
        Err(_) => {
            panic!("parse_outbound_value panicked at iteration {iteration} on value {value:?}")
        }
    }
}

#[test]
fn fuzz_config_parsers_survive_mutations() {
    let corpus = seed_corpus();
    assert!(corpus.len() >= 8, "the seed corpus covers every protocol");
    let mut rng = Rng::new(SEED);
    let started = Instant::now();
    let (mut config_ok, mut json_ok, mut outbound_ok) = (0usize, 0usize, 0usize);

    for iteration in 0..ITERATIONS {
        let seed = &corpus[rng.below(corpus.len())];
        let bytes = mutate(&mut rng, seed);
        let input = String::from_utf8_lossy(&bytes);
        config_ok += usize::from(check_config(&input, iteration));

        // Whatever survived the text stage is fed to the stage-2 entry point,
        // both whole and per outbound.
        if let Ok(value) = serde_json::from_str::<Value>(&input) {
            json_ok += 1;
            outbound_ok += usize::from(check_outbound(&value, iteration));
            if let Some(items) = value.get("outbounds").and_then(Value::as_array) {
                for item in items {
                    outbound_ok += usize::from(check_outbound(item, iteration));
                }
            }
        }

        // Values that text parsing can never produce (too deep), fed directly.
        if rng.below(4) == 0
            && let Ok(mut value) = serde_json::from_str::<Value>(seed)
        {
            mutate_value(&mut rng, &mut value);
            check_outbound(&value, iteration);
        }
    }

    let elapsed = started.elapsed();
    let per_second = ITERATIONS as f64 / elapsed.as_secs_f64();
    eprintln!(
        "fuzz_config: {ITERATIONS} iterations in {elapsed:.2?} ({per_second:.0} iters/sec), \
         valid JSON {json_ok}, parse_config Ok {config_ok}, outbound Ok {outbound_ok}"
    );
    // Not vacuous: mutations keep reaching the parser, not only its JSON gate.
    assert!(json_ok > ITERATIONS / 20, "valid JSON: {json_ok}");
    assert!(config_ok > 0, "no mutation parsed as a config");
    assert!(outbound_ok > 0, "no mutation parsed as an outbound");
    assert!(
        elapsed < Duration::from_secs(60),
        "fuzz run took {elapsed:.2?}; lower ITERATIONS to stay under 60 s"
    );
}
