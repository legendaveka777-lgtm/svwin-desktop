//! Synthetic parse benchmark for the config and subscription parsers.
//!
//! Every input is generated in-process from fixed templates (no network, no
//! provider data, no secrets). The harness reports median wall time and the
//! allocation count/bytes per operation, so an optimization is accepted only
//! when both move beyond the noise of repeated runs.
//!
//! ```text
//! cargo run --release -p svwin-subscription --example parse_bench
//! ```

use std::alloc::{GlobalAlloc, Layout, System};
use std::hint::black_box;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use svwin_proto::config::{parse_config, parse_outbound_value};
use svwin_subscription::{item_to_outbound, parse_meta, parse_subscription};

struct Counting;

static ALLOCS: AtomicU64 = AtomicU64::new(0);
static BYTES: AtomicU64 = AtomicU64::new(0);

// SAFETY: every method forwards to `System`, which upholds the `GlobalAlloc`
// contract; the counters are plain atomics around the forwarded call.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        BYTES.fetch_add(layout.size() as u64, Ordering::Relaxed);
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        BYTES.fetch_add(new_size as u64, Ordering::Relaxed);
        unsafe { System.realloc(ptr, layout, new_size) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        BYTES.fetch_add(layout.size() as u64, Ordering::Relaxed);
        unsafe { System.alloc_zeroed(layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// Resident set size in KiB (Linux only), for the giant-input scenarios.
fn rss_kib() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    status.lines().find_map(|line| {
        let rest = line.strip_prefix("VmRSS:")?;
        rest.split_whitespace().next()?.parse().ok()
    })
}

/// Runs `op` `iterations` times per sample and prints the median sample.
fn measure(name: &str, iterations: u64, mut op: impl FnMut()) {
    for _ in 0..iterations.min(3) {
        op();
    }
    const SAMPLES: usize = 7;
    let mut times = Vec::with_capacity(SAMPLES);
    let (mut allocs, mut bytes) = (0u64, 0u64);
    let rss_before = rss_kib().unwrap_or(0);
    for _ in 0..SAMPLES {
        let allocs_before = ALLOCS.load(Ordering::Relaxed);
        let bytes_before = BYTES.load(Ordering::Relaxed);
        let started = Instant::now();
        for _ in 0..iterations {
            op();
        }
        let elapsed = started.elapsed();
        allocs = ALLOCS.load(Ordering::Relaxed) - allocs_before;
        bytes = BYTES.load(Ordering::Relaxed) - bytes_before;
        times.push(elapsed);
    }
    let rss_after = rss_kib().unwrap_or(0);
    times.sort();
    let median: Duration = times[SAMPLES / 2];
    let per_op = median.as_secs_f64() * 1e6 / iterations as f64;
    println!(
        "{name:<34} {per_op:>10.1} us/op {:>9.1} allocs/op {:>11.0} B/op  RSS {:+} KiB",
        allocs as f64 / iterations as f64,
        bytes as f64 / iterations as f64,
        rss_after as i64 - rss_before as i64,
    );
}

const UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";
const REALITY_KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";

/// One Xray outbound of a representative protocol mix.
fn outbound(index: usize) -> String {
    match index % 4 {
        0 => format!(
            r#"{{"tag":"reality-{index}","protocol":"vless","settings":{{"vnext":[{{"address":"node{index}.example.com","port":443,"users":[{{"id":"{UUID}","flow":"xtls-rprx-vision","encryption":"none"}}]}}]}},"streamSettings":{{"network":"tcp","security":"reality","realitySettings":{{"serverName":"www.example.com","publicKey":"{REALITY_KEY}","shortId":"0123456789abcdef","fingerprint":"chrome","spiderX":"/"}}}},"mux":{{"enabled":true,"concurrency":8}}}}"#
        ),
        1 => format!(
            r#"{{"tag":"xhttp-{index}","protocol":"vless","settings":{{"vnext":[{{"address":"cdn{index}.example.com","port":443,"users":[{{"id":"{UUID}"}}]}}]}},"streamSettings":{{"network":"xhttp","security":"tls","tlsSettings":{{"serverName":"cdn{index}.example.com","alpn":["h2","http/1.1"]}},"xhttpSettings":{{"mode":"packet-up","path":"/v1/sync","host":"cdn{index}.example.com","extra":{{"uplinkHTTPMethod":"GET","uplinkDataPlacement":"header","uplinkDataKey":"X-Session-Token","xPaddingObfsMode":true,"xPaddingKey":"_dc","xPaddingHeader":"X-Cache","xPaddingPlacement":"queryInHeader","xPaddingMethod":"tokenish","xPaddingBytes":"100-1000","scMaxEachPostBytes":40000,"xmux":{{"cMaxReuseTimes":64,"maxConcurrency":"16-32"}}}}}}}},"sockopt":{{"tcpNoDelay":true,"domainStrategy":"UseIP"}}}}"#
        ),
        2 => format!(
            r#"{{"tag":"trojan-{index}","protocol":"trojan","settings":{{"servers":[{{"address":"tj{index}.example.com","port":8443,"password":"synthetic-password"}}]}},"streamSettings":{{"network":"ws","security":"tls","tlsSettings":{{"serverName":"tj{index}.example.com"}},"wsSettings":{{"path":"/ws","headers":{{"Host":"edge.example.com","Sec-WebSocket-Protocol":"early-data"}}}}}}}}"#
        ),
        _ => format!(
            r#"{{"tag":"ss-{index}","protocol":"shadowsocks","settings":{{"servers":[{{"address":"ss{index}.example.com","port":8388,"method":"aes-256-gcm","password":"synthetic-password","uot":true}}]}},"mux":{{"enabled":true}}}}"#
        ),
    }
}

/// A full `config-v1` document with `count` outbounds and every section.
fn config_json(count: usize) -> String {
    let outbounds: Vec<String> = (0..count).map(outbound).collect();
    format!(
        r#"{{"api_version":1,"outbounds":[{}],"routing":{{"domainStrategy":"IPIfNonMatch","rules":[{{"domain":["full:example.com","keyword:ads"],"port":"443,8443","network":"tcp","outboundTag":"reality-0"}},{{"ip":["10.0.0.0/8","2001:db8::1"],"port":53,"outboundTag":"direct"}}]}},"geo":{{"geoip":"/data/geoip.dat","geosite":"/data/geosite.dat"}},"dns":{{"servers":["1.1.1.1",{{"address":"https://doh.example/dns-query","domains":["domain:example.com"],"expectedIPs":["10.0.0.0/8"],"skipFallback":true}}],"queryStrategy":"UseIPv4","enableParallelQuery":true}},"identity":{{"hwid":"1","mode":"custom"}},"ipv6":true,"pacing":"auto","mtu":1400}}"#,
        outbounds.join(",")
    )
}

/// `count` VLESS share links, one per line.
fn share_list(count: usize) -> String {
    (0..count)
        .map(|index| {
            format!(
                "vless://{UUID}@node{index}.example.com:443?type=ws&security=tls&sni=cdn.example.com&path=%2Fws&fp=chrome#Node-{index}"
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// A Clash/Mihomo document with `count` proxies.
fn clash_yaml(count: usize) -> String {
    let mut yaml = String::from("proxies:\n");
    for index in 0..count {
        match index % 3 {
            0 => yaml.push_str(&format!(
                "  - name: ss-{index}\n    type: ss\n    server: ss{index}.example.com\n    port: 8388\n    cipher: aes-256-gcm\n    password: synthetic\n"
            )),
            1 => yaml.push_str(&format!(
                "  - name: vm-{index}\n    type: vmess\n    server: vm{index}.example.com\n    port: 443\n    uuid: {UUID}\n    alterId: 0\n    cipher: auto\n    tls: true\n    network: ws\n    ws-opts:\n      path: /ws\n      headers:\n        Host: cdn.example.com\n"
            )),
            _ => yaml.push_str(&format!(
                "  - name: vl-{index}\n    type: vless\n    server: vl{index}.example.com\n    port: 443\n    uuid: {UUID}\n    tls: true\n    servername: vl{index}.example.com\n    network: grpc\n    grpc-opts:\n      grpc-service-name: svc\n"
            )),
        }
    }
    yaml
}

fn meta_headers() -> Vec<(String, String)> {
    [
        ("profile-title", "Synthetic provider"),
        ("profile-update-interval", "12"),
        (
            "subscription-userinfo",
            "upload=1; download=2; total=3; expire=4",
        ),
        ("profile-web-page-url", "https://panel.example/"),
        ("support-url", "https://panel.example/support"),
        ("fallback-url", "https://panel.example/fallback"),
        ("host", "panel.example"),
        ("subscription-send-hwid-enabled", "true"),
        ("subscription-hwid-in-cookie-enable", "false"),
        ("subscription-always-hwid-enable", "1"),
    ]
    .iter()
    .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
    .collect()
}

fn main() {
    use base64::Engine as _;
    let engine = base64::engine::general_purpose::STANDARD;

    let config_text = config_json(50);
    let parsed_config = parse_config(&config_text).expect("synthetic config parses");
    let config_value: serde_json::Value =
        serde_json::from_str(&config_text).expect("synthetic config is JSON");
    let outbound_values: Vec<&serde_json::Value> = config_value["outbounds"]
        .as_array()
        .expect("outbounds array")
        .iter()
        .collect();
    measure("json::from_str Value (config)", 40, || {
        black_box(
            serde_json::from_str::<serde_json::Value>(black_box(&config_text)).expect("JSON"),
        );
    });
    measure("config::parse_outbound_value x50", 40, || {
        for value in &outbound_values {
            black_box(parse_outbound_value(black_box(value)).expect("outbound"));
        }
    });
    measure("config::parse_config (50 out)", 40, || {
        black_box(parse_config(black_box(&config_text)).expect("parses"));
    });
    measure("config::to_json (50 out)", 40, || {
        black_box(parsed_config.config.to_json());
    });
    let rendered = parsed_config.config.to_json().to_string();
    measure("config::roundtrip (50 out)", 40, || {
        let parsed = parse_config(black_box(&config_text)).expect("parses");
        let text = parsed.config.to_json().to_string();
        black_box(parse_config(&text).expect("reparses"));
    });
    measure("config::reparse rendered", 40, || {
        black_box(parse_config(black_box(&rendered)).expect("reparses"));
    });

    let links = share_list(300);
    let encoded_links = engine.encode(links.as_bytes());
    measure("sub::share-list plain (300)", 30, || {
        black_box(parse_subscription(black_box(links.as_bytes()), &[]).expect("parses"));
    });
    measure("sub::share-list base64 (300)", 30, || {
        black_box(parse_subscription(black_box(encoded_links.as_bytes()), &[]).expect("parses"));
    });

    let json_items: Vec<serde_json::Value> = (0..120)
        .map(|index| serde_json::from_str(&outbound(index)).expect("outbound JSON"))
        .collect();
    let json_body = serde_json::to_vec(&json_items).expect("serialize");
    measure("sub::json outbounds (120)", 40, || {
        black_box(parse_subscription(black_box(&json_body), &[]).expect("parses"));
    });

    let clash = clash_yaml(90);
    measure("sub::clash yaml (90)", 20, || {
        black_box(parse_subscription(black_box(clash.as_bytes()), &[]).expect("parses"));
    });

    let headers = meta_headers();
    measure("sub::parse_meta (10 headers)", 2000, || {
        black_box(parse_meta(black_box(&headers)));
    });

    let parsed = parse_subscription(links.as_bytes(), &[]).expect("share list parses");
    measure("sub::items -> outbound (300)", 20, || {
        for item in &parsed.items {
            black_box(item_to_outbound(black_box(item)).ok());
        }
    });

    // Giant subscription shapes (T481): the same parsers at provider scale,
    // so memory and time are measured instead of guessed.
    let giant_links = share_list(100_000);
    let giant_encoded = engine.encode(giant_links.as_bytes());
    println!(
        "giant share list: {} KiB plain, {} KiB base64",
        giant_links.len() / 1024,
        giant_encoded.len() / 1024
    );
    measure("sub::share-list plain (100k)", 3, || {
        black_box(parse_subscription(black_box(giant_links.as_bytes()), &[]).expect("parses"));
    });
    measure("sub::share-list base64 (100k)", 3, || {
        black_box(parse_subscription(black_box(giant_encoded.as_bytes()), &[]).expect("parses"));
    });

    let giant_json_items: Vec<serde_json::Value> = (0..20_000)
        .map(|index| serde_json::from_str(&outbound(index)).expect("outbound JSON"))
        .collect();
    let giant_json = serde_json::to_vec(&giant_json_items).expect("serialize");
    println!("giant JSON: {} KiB, 20k outbounds", giant_json.len() / 1024);
    measure("sub::json outbounds (20k)", 3, || {
        black_box(parse_subscription(black_box(&giant_json), &[]).expect("parses"));
    });

    let giant_clash = clash_yaml(20_000);
    println!("giant Clash: {} KiB, 20k proxies", giant_clash.len() / 1024);
    measure("sub::clash yaml (20k)", 3, || {
        black_box(parse_subscription(black_box(giant_clash.as_bytes()), &[]).expect("parses"));
    });

    let giant = parse_subscription(giant_links.as_bytes(), &[]).expect("giant share list");
    measure("sub::items -> outbound (100k)", 3, || {
        for item in &giant.items {
            black_box(item_to_outbound(black_box(item)).ok());
        }
    });
}
