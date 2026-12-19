//! Deterministic fuzz of the subscription / share-link parsers.
//!
//! No external fuzzer and no new dependencies: an inline xorshift64 PRNG with a
//! fixed seed mutates a small corpus of representative links and subscription
//! bodies, and every mutant is fed to the public parse entry points. A panic is
//! caught and reported together with the exact offending input, so a failure
//! prints a ready-to-use regression case.
//!
//! The parsers promise to be total on arbitrary input: they may return `Ok` or
//! `Err`, but never panic, hang or allocate without bound.

use std::time::Instant;

use svwin_subscription::{
    item_to_outbound, parse_meta, parse_share_line, parse_share_list, parse_subscription,
    share_to_outbound,
};

/// Inputs per run. Kept at 100k so the test stays well under a minute in debug.
const ITERATIONS: usize = 100_000;
/// Fixed seed: a failure is always reproducible.
const SEED: u64 = 0x5EED_1234_ABCD_0001;
/// Mutants are truncated to this length; parsers only need to be total, the
/// fuzzer is not trying to exhaust memory.
const MAX_INPUT: usize = 4096;

/// xorshift64: tiny, deterministic, good enough for byte-level mutations.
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

    fn byte(&mut self) -> u8 {
        (self.next() >> 24) as u8
    }
}

fn main_corpus() -> Vec<String> {
    let vmess_json = r#"{"v":"2","ps":"node","add":"example.com","port":"443","id":"uuid","aid":"0","net":"ws","tls":"tls"}"#;
    let ss_legacy = "aes-256-gcm:password@1.2.3.4:8388";
    let clash = concat!(
        "proxies:\n",
        "  - {name: ss1, type: ss, server: 1.2.3.4, port: 8388, cipher: aes-256-gcm, password: pw}\n",
        "  - name: vm\n",
        "    type: vmess\n",
        "    server: example.com\n",
        "    port: 443\n",
        "    uuid: uuid\n",
        "    alterId: 0\n",
        "    cipher: auto\n",
        "    tls: true\n",
        "    network: ws\n",
        "    ws-opts: {path: /ws, headers: {Host: example.com}}\n",
        "  - {name: deep, type: vless, server: '[::1]', port: 443, uuid: u, reality-opts: {public-key: k, short-id: s}}\n",
    );
    let json = r#"[{"protocol":"vless","tag":"a","settings":{}},{"protocol":"trojan"}]"#;
    let share_list = concat!(
        "vless://uuid@example.com:443?security=tls&sni=example.com&type=ws#one\n",
        "trojan://password@example.com:443?type=grpc#two\n",
        "hysteria2://password@example.com:443#three\n",
    );
    vec![
        "vless://uuid@example.com:443?security=tls&sni=example.com&type=ws&path=%2Fws#node"
            .to_owned(),
        format!("vmess://{}", base64_encode(vmess_json.as_bytes())),
        "trojan://password@example.com:443?type=grpc&serviceName=svc#node".to_owned(),
        format!("ss://{}#node", base64_encode(ss_legacy.as_bytes())),
        format!(
            "ss://{}@example.com:8388?plugin=obfs-local#node",
            base64_encode(b"aes-256-gcm:password")
        ),
        "hysteria2://password@example.com:443?sni=example.com#node".to_owned(),
        clash.to_owned(),
        json.to_owned(),
        format!("outbounds: {}", json),
        format!("base64:{}", base64_encode(share_list.as_bytes())),
        base64_encode(share_list.as_bytes()),
        share_list.to_owned(),
        "proxies:\n".to_owned(),
        "proxies: []".to_owned(),
    ]
}

/// Standard-alphabet base64 with padding, so the corpus and mutations can hit
/// the decoder paths without pulling the crate's private dependency into the
/// test crate.
fn base64_encode(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(ALPHABET[(triple >> 18) as usize & 63] as char);
        out.push(ALPHABET[(triple >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            ALPHABET[(triple >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[triple as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

fn mutate(rng: &mut Rng, seed: &str) -> String {
    let mut bytes = seed.as_bytes().to_vec();
    for _ in 0..1 + rng.below(4) {
        match rng.below(10) {
            // Flip one bit.
            0 if !bytes.is_empty() => {
                let index = rng.below(bytes.len());
                bytes[index] ^= 1 << rng.below(8);
            }
            // Truncate at an arbitrary byte.
            1 => {
                let len = rng.below(bytes.len() + 1);
                bytes.truncate(len);
            }
            // Replace one byte with an arbitrary one.
            2 if !bytes.is_empty() => {
                let index = rng.below(bytes.len());
                bytes[index] = rng.byte();
            }
            // Insert random (often non-UTF-8) bytes.
            3 => {
                let count = rng.below(16);
                let at = rng.below(bytes.len() + 1);
                let inserted: Vec<u8> = (0..count).map(|_| rng.byte()).collect();
                bytes.splice(at..at, inserted);
            }
            // Duplicate a random slice.
            4 if !bytes.is_empty() => {
                let start = rng.below(bytes.len());
                let end = start + rng.below(bytes.len() - start + 1);
                let slice = bytes[start..end].to_vec();
                let at = rng.below(bytes.len() + 1);
                bytes.splice(at..at, slice);
            }
            // Splice in a scheme/prefix that steers the dispatcher.
            5 => {
                const PREFIXES: &[&str] = &[
                    "vmess://",
                    "ss://",
                    "vless://",
                    "trojan://",
                    "hysteria2://",
                    "proxies:\n",
                    "Proxy:\n",
                    "outbounds: ",
                    "base64:",
                    "@",
                    "://",
                    "#",
                    "?",
                    "%FF",
                    "%",
                    "[",
                    "]:",
                    "\n",
                ];
                let prefix = PREFIXES[rng.below(PREFIXES.len())];
                let at = rng.below(bytes.len() + 1);
                bytes.splice(at..at, prefix.as_bytes().iter().copied());
            }
            // Deep nesting, flow and block style.
            6 => {
                let depth = 1 + rng.below(300);
                let nested = if rng.below(2) == 0 {
                    format!("{}{}", "[".repeat(depth), "]".repeat(depth))
                } else {
                    let mut document = String::from("proxies:\n");
                    for level in 0..depth {
                        document.push_str(&" ".repeat(level.min(40)));
                        document.push_str("a:\n");
                    }
                    document
                };
                bytes = nested.into_bytes();
            }
            // Re-encode the current bytes as base64 (padded or bare).
            7 => {
                let encoded = base64_encode(&bytes);
                bytes = if rng.below(2) == 0 {
                    encoded.trim_end_matches('=').as_bytes().to_vec()
                } else {
                    encoded.into_bytes()
                };
            }
            // Append lossy-decoded garbage.
            8 => {
                let count = rng.below(128);
                let garbage: Vec<u8> = (0..count).map(|_| rng.byte()).collect();
                let lossy = String::from_utf8_lossy(&garbage);
                bytes.extend_from_slice(lossy.as_bytes());
            }
            // Huge numbers where a port or counter is parsed.
            9 => {
                let digits = 1 + rng.below(40);
                let number = "9".repeat(digits);
                let at = rng.below(bytes.len() + 1);
                bytes.splice(at..at, number.as_bytes().iter().copied());
            }
            _ => {}
        }
    }
    bytes.truncate(MAX_INPUT);
    String::from_utf8_lossy(&bytes).into_owned()
}

/// Runs every public entry point on one input.
fn exercise(input: &str) {
    let line = parse_share_line(input);
    if let Ok(link) = &line {
        let _ = link.name();
        let _ = share_to_outbound(link);
    }

    for link in parse_share_list(input).into_iter().flatten() {
        let _ = share_to_outbound(&link);
    }

    let headers = [
        (
            "profile-update-interval".to_owned(),
            input.chars().take(24).collect::<String>(),
        ),
        (
            "subscription-userinfo".to_owned(),
            input.chars().take(48).collect::<String>(),
        ),
        (
            "profile-title".to_owned(),
            format!("base64:{}", input.chars().take(32).collect::<String>()),
        ),
    ];
    let _ = parse_meta(&headers);

    if let Ok(subscription) = parse_subscription(input.as_bytes(), &headers) {
        for item in &subscription.items {
            let _ = item_to_outbound(item);
        }
    }
    // The same body wrapped as base64 hits the decoder-then-parse path.
    let wrapped = base64_encode(input.as_bytes());
    let _ = parse_subscription(wrapped.as_bytes(), &[]);
}

fn panic_message(payload: &(dyn std::any::Any + Send)) -> &str {
    payload
        .downcast_ref::<&str>()
        .copied()
        .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
        .unwrap_or("<non-string panic payload>")
}

#[test]
fn fuzz_share_and_subscription_parsers() {
    let corpus = main_corpus();
    let mut rng = Rng(SEED);
    let started = Instant::now();

    for iteration in 0..ITERATIONS {
        let seed = &corpus[rng.below(corpus.len())];
        let input = mutate(&mut rng, seed);
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| exercise(&input)));
        if let Err(payload) = outcome {
            panic!(
                "parser panicked at iteration {iteration} on input {input:?}: {}",
                panic_message(&*payload)
            );
        }
    }

    let elapsed = started.elapsed();
    eprintln!(
        "fuzz: {ITERATIONS} iterations in {elapsed:?} ({:.0} iter/s)",
        ITERATIONS as f64 / elapsed.as_secs_f64()
    );
}
