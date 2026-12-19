//! Provider-scale measurements of the parsers (T481), ignored by default.
//!
//! ```text
//! cargo test --release -p svwin-subscription --test scale -- --ignored --nocapture
//! ```
//!
//! Each test runs one payload shape in its own process (a test binary runs
//! them in parallel otherwise, which would mix RSS numbers): the item count
//! comes from `SVWIN_SCALE_ITEMS` (default 100 000). The printed numbers are
//! wall time, peak RSS (`VmHWM`) and the item count of the parse, then the
//! time to convert every item into an outbound.

use std::time::Instant;

use svwin_subscription::{item_to_outbound, parse_subscription};

const UUID: &str = "11111111-1111-4111-8111-111111111111";

fn items() -> usize {
    std::env::var("SVWIN_SCALE_ITEMS")
        .ok()
        .and_then(|value| value.parse().ok())
        .filter(|value: &usize| *value > 0)
        .unwrap_or(100_000)
}

/// Resident set size in KiB (Linux only).
fn rss_kib() -> Option<u64> {
    proc_kib("VmRSS")
}

/// Peak resident set size in KiB since process start (Linux only).
fn hwm_kib() -> Option<u64> {
    proc_kib("VmHWM")
}

fn proc_kib(key: &str) -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let prefix = format!("{key}:");
    status.lines().find_map(|line| {
        let rest = line.strip_prefix(&prefix)?;
        rest.split_whitespace().next()?.parse().ok()
    })
}

fn report(
    name: &str,
    input_bytes: usize,
    parsed: usize,
    parse: std::time::Duration,
    convert: std::time::Duration,
) {
    println!(
        "{name}: input {input_bytes} B, {parsed} items; parse {parse:?} \
         ({:.1} MB/s), convert {convert:?}; RSS {} KiB, HWM {} KiB",
        input_bytes as f64 / parse.as_secs_f64() / 1e6,
        rss_kib().unwrap_or(0),
        hwm_kib().unwrap_or(0),
    );
}

#[test]
#[ignore = "provider-scale measurement; run alone with --ignored --nocapture"]
fn giant_share_list() {
    let count = items();
    let body: String = (0..count)
        .map(|index| {
            format!(
                "vless://{UUID}@node{index}.example.com:443?type=ws&security=tls\
                 &sni=cdn.example.com&path=%2Fws&fp=chrome#Node-{index}\n"
            )
        })
        .collect();

    let parse_started = Instant::now();
    let subscription = parse_subscription(body.as_bytes(), &[]).expect("share list parses");
    let parse = parse_started.elapsed();

    let convert_started = Instant::now();
    let mut converted = 0usize;
    for item in &subscription.items {
        converted += usize::from(item_to_outbound(item).is_ok());
    }
    let convert = convert_started.elapsed();

    assert_eq!(subscription.items.len(), count);
    assert_eq!(converted, count);
    report(
        "giant_share_list",
        body.len(),
        subscription.items.len(),
        parse,
        convert,
    );
}

#[test]
#[ignore = "provider-scale measurement; run alone with --ignored --nocapture"]
fn giant_json_outbounds() {
    let count = items();
    let outbounds: Vec<serde_json::Value> = (0..count)
        .map(|index| {
            serde_json::json!({
                "tag": format!("node-{index}"),
                "protocol": "vless",
                "settings": {"vnext": [{
                    "address": format!("node{index}.example.com"),
                    "port": 443,
                    "users": [{"id": UUID}]
                }]},
                "streamSettings": {
                    "network": "ws",
                    "security": "tls",
                    "tlsSettings": {"serverName": "cdn.example.com"},
                    "wsSettings": {"path": "/ws"}
                }
            })
        })
        .collect();
    let body = serde_json::to_vec(&outbounds).expect("serializes");

    let parse_started = Instant::now();
    let subscription = parse_subscription(&body, &[]).expect("JSON parses");
    let parse = parse_started.elapsed();

    let convert_started = Instant::now();
    let mut converted = 0usize;
    for item in &subscription.items {
        converted += usize::from(item_to_outbound(item).is_ok());
    }
    let convert = convert_started.elapsed();

    assert_eq!(subscription.items.len(), count);
    assert_eq!(converted, count);
    report(
        "giant_json_outbounds",
        body.len(),
        subscription.items.len(),
        parse,
        convert,
    );
}

#[test]
#[ignore = "provider-scale measurement; run alone with --ignored --nocapture"]
fn giant_clash_yaml() {
    let count = items();
    let mut body = String::from("proxies:\n");
    for index in 0..count {
        body.push_str(&format!(
            "  - name: ss-{index}\n    type: ss\n    server: ss{index}.example.com\n    \
             port: 8388\n    cipher: aes-256-gcm\n    password: synthetic\n"
        ));
    }

    let parse_started = Instant::now();
    let subscription = parse_subscription(body.as_bytes(), &[]).expect("Clash parses");
    let parse = parse_started.elapsed();

    let convert_started = Instant::now();
    let mut converted = 0usize;
    for item in &subscription.items {
        converted += usize::from(item_to_outbound(item).is_ok());
    }
    let convert = convert_started.elapsed();

    assert_eq!(subscription.items.len(), count);
    assert_eq!(converted, count);
    report(
        "giant_clash_yaml",
        body.len(),
        subscription.items.len(),
        parse,
        convert,
    );
}
