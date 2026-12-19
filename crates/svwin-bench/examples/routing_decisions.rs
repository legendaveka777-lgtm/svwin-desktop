//! Решения маршрутизации: 1M решений, холодный/тёплый путь, p50/p99 на 1000
//! «соединений», аллокации и RSS. Только публичный API `svwin_core::routing` —
//! один и тот же стенд меряет «до» и «после» кэша решений.
//!
//! ```text
//! cargo run --release -p svwin-bench --example routing_decisions
//! ```

use std::alloc::{GlobalAlloc, Layout, System};
use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use svwin_core::routing::{DomainRule, FlowMeta, GeoData, IpRule, Network, RoutingTable, Rule};

struct Counting;
static ALLOCS: AtomicUsize = AtomicUsize::new(0);
static ALLOC_BYTES: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        ALLOC_BYTES.fetch_add(layout.size(), Ordering::Relaxed);
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

fn allocs() -> (usize, usize) {
    (
        ALLOCS.load(Ordering::Relaxed),
        ALLOC_BYTES.load(Ordering::Relaxed),
    )
}

fn rss_kib() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    status.lines().find_map(|line| {
        let rest = line.strip_prefix("VmRSS:")?;
        rest.split_whitespace().next()?.parse().ok()
    })
}

// --- синтез v2ray protobuf (тот же wire-формат, что в бенче routing) --------

const WIRE_VARINT: u8 = 0;
const WIRE_LEN: u8 = 2;

fn varint(mut value: u64) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(byte);
            return out;
        }
        out.push(byte | 0x80);
    }
}

fn tag(field: u32, wire: u8) -> Vec<u8> {
    varint(u64::from(field) << 3 | u64::from(wire))
}

fn len_field(field: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = tag(field, WIRE_LEN);
    out.extend(varint(payload.len() as u64));
    out.extend_from_slice(payload);
    out
}

fn domain_message(kind: u64, value: &str) -> Vec<u8> {
    let mut message = tag(1, WIRE_VARINT);
    message.extend(varint(kind));
    message.extend(len_field(2, value.as_bytes()));
    message
}

fn cidr_message(ip: &[u8], prefix: u64) -> Vec<u8> {
    let mut message = len_field(1, ip);
    message.extend(tag(2, WIRE_VARINT));
    message.extend(varint(prefix));
    message
}

fn geosite_file(suffixes: usize, keywords: usize) -> Vec<u8> {
    let mut site = len_field(1, b"BENCH");
    for i in 0..suffixes {
        let value = format!("d{i}.bench.example");
        site.extend(len_field(2, &domain_message(2, &value)));
    }
    for i in 0..keywords {
        let value = format!("kwbench{i}");
        site.extend(len_field(2, &domain_message(0, &value)));
    }
    len_field(1, &site)
}

fn geoip_file(cidrs: usize) -> Vec<u8> {
    let mut entry = len_field(1, b"BENCHIP");
    for i in 0..cidrs {
        let octets = [11u8, (i / 256) as u8, (i % 256) as u8, 0];
        entry.extend(len_field(2, &cidr_message(&octets, 24)));
    }
    len_field(1, &entry)
}

fn geosite_categories(count: usize) -> Vec<u8> {
    let mut file = Vec::new();
    for i in 0..count {
        let mut site = len_field(1, format!("CAT{i}").as_bytes());
        site.extend(len_field(
            2,
            &domain_message(2, &format!("g{i}.geo.example")),
        ));
        file.extend(len_field(1, &site));
    }
    file
}

fn geoip_categories(count: usize) -> Vec<u8> {
    let mut file = Vec::new();
    for i in 0..count {
        let mut entry = len_field(1, format!("CAT{i}").as_bytes());
        // 172.31.<i>.0/24: outside every address the flow pool synthesizes,
        // so the worst case (all categories evaluated, none matching) is
        // what gets measured.
        entry.extend(len_field(2, &cidr_message(&[172, 31, i as u8, 0], 24)));
        file.extend(len_field(1, &entry));
    }
    file
}

// --- стенд -------------------------------------------------------------------

fn rule(tag: String) -> Rule {
    Rule {
        domain: Vec::new(),
        ip: Vec::new(),
        geo_domain: Vec::new(),
        geo_ip: Vec::new(),
        protocol: Vec::new(),
        port: None,
        network: None,
        app_uid: None,
        outbound_tag: tag,
    }
}

fn build_table() -> RoutingTable {
    RoutingTable::new(bench_rules(), "direct", Some(bench_geo()))
}

fn bench_geo() -> GeoData {
    let mut geo = GeoData::new();
    geo.load_geosite(&geosite_file(20_000, 2_000))
        .expect("geosite");
    geo.load_geoip(&geoip_file(20_000)).expect("geoip");
    geo
}

fn bench_rules() -> Vec<Rule> {
    let mut rules = Vec::new();
    let mut geo_site = rule("geo-site".into());
    geo_site.geo_domain = vec!["BENCH".into()];
    rules.push(geo_site);
    let mut geo_ip = rule("geo-ip".into());
    geo_ip.geo_ip = vec!["BENCHIP".into()];
    rules.push(geo_ip);
    for i in 0..200 {
        let mut r = rule(format!("out-kw{i}"));
        r.domain = vec![DomainRule::Keyword(format!("kw{i}ad"))];
        rules.push(r);
    }
    for i in 0..2_000 {
        let mut r = rule(format!("out-suffix{i}"));
        r.domain = vec![DomainRule::Suffix(format!("site{i}.example.com"))];
        rules.push(r);
    }
    for i in 0..2_000 {
        let mut r = rule(format!("out-exact{i}"));
        r.domain = vec![DomainRule::Exact(format!("host{i}.example.net"))];
        rules.push(r);
    }
    for i in 0..2_000 {
        let mut r = rule(format!("out-cidr{i}"));
        r.ip = vec![IpRule {
            cidr: format!("10.{}. {}.0/24", i / 256, i % 256)
                .replace(' ', "")
                .parse()
                .expect("cidr"),
            port: None,
        }];
        rules.push(r);
    }
    for i in 0..300 {
        let mut r = rule(format!("out-port{i}"));
        r.port = Some((20_000 + i as u16)..=(20_000 + i as u16));
        rules.push(r);
    }
    rules
}

/// T332/D3: the same 6 502-rule table plus 100 `geosite:CATi` and 100
/// `geoip:CATi` rules. Before the geo index every one of them was an
/// always-candidate, overflowing the inline buffer and sending each cold
/// flow into a linear scan of the whole table.
fn build_geo_table(categories: usize) -> RoutingTable {
    let mut geo = bench_geo();
    geo.load_geosite(&geosite_categories(categories))
        .expect("geosite");
    geo.load_geoip(&geoip_categories(categories))
        .expect("geoip");
    let mut rules = bench_rules();
    for i in 0..categories {
        let mut site = rule(format!("geo-site-{i}"));
        site.geo_domain = vec![format!("CAT{i}")];
        rules.push(site);
        let mut ip = rule(format!("geo-ip-{i}"));
        ip.geo_ip = vec![format!("CAT{i}")];
        rules.push(ip);
    }
    RoutingTable::new(rules, "direct", Some(geo))
}

fn flow(domain: Option<String>, ip: Option<IpAddr>, port: u16) -> FlowMeta {
    FlowMeta {
        domain,
        dst_ip: ip,
        dst_port: port,
        network: Network::Tcp,
        app_uid: None,
        protocol: None,
    }
}

fn v4(a: u8, b: u8, c: u8, d: u8) -> Option<IpAddr> {
    Some(IpAddr::V4(Ipv4Addr::new(a, b, c, d)))
}

/// Пул из `n` различных потоков; индекс определяет ветку решения.
fn make_pool(n: usize) -> Vec<FlowMeta> {
    (0..n)
        .map(|i| match i % 6 {
            0 => flow(
                Some(format!("www.d{}.bench.example", i % 20_000)),
                v4(93, 184, 216, i as u8),
                443,
            ),
            1 => flow(
                Some(format!("nope{i}.other.org")),
                v4(192, 168, (i % 256) as u8, 1),
                443,
            ),
            2 => flow(Some(format!("x-kw{}ad-y.example", i % 200)), None, 80),
            3 => flow(
                Some(format!("cdn.site{}.example.com", i % 2_000)),
                v4(8, 8, 8, 8),
                443,
            ),
            4 => flow(None, v4(10, (i / 256 % 256) as u8, (i % 256) as u8, 7), 443),
            _ => flow(
                Some(format!("miss{i}.example.org")),
                v4(11, ((i / 256) % 256) as u8, (i % 256) as u8, 9),
                443,
            ),
        })
        .collect()
}

/// Flows that match no rule at all: the worst case for candidate collection,
/// where a linear scan must probe the whole table.
fn unmatched_pool(n: usize) -> Vec<FlowMeta> {
    (0..n)
        .map(|i| {
            flow(
                Some(format!("none{i}.invalid")),
                v4(203, 0, (i / 256 % 256) as u8, (i % 256) as u8),
                12_345,
            )
        })
        .collect()
}

fn checksum(tag: &str) -> u64 {
    // FNV-1a по тегу + длине: контроль идентичности решений до/после.
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for byte in tag.bytes() {
        h ^= u64::from(byte);
        h = h.wrapping_mul(0x100_0000_01b3);
    }
    h
}

fn percentile(sorted_ns: &[u128], pct: usize) -> u128 {
    let idx = (sorted_ns.len() * pct / 100).min(sorted_ns.len() - 1);
    sorted_ns[idx]
}

fn main() {
    let table = build_table();
    let pool4096 = make_pool(4096);
    let pool262k = make_pool(262_144);
    let rss_before = rss_kib();

    // --- 1000 соединений: p50/p99 холодного и тёплого решения ---
    let conns: Vec<FlowMeta> = pool4096[..1000].to_vec();
    let mut cold = Vec::with_capacity(1000);
    let mut sum = 0u64;
    for f in &conns {
        let started = Instant::now();
        let tag = table.match_flow(black_box(f));
        cold.push(started.elapsed().as_nanos());
        sum ^= checksum(tag);
    }
    let mut warm = Vec::with_capacity(1000);
    for f in &conns {
        let started = Instant::now();
        let tag = table.match_flow(black_box(f));
        warm.push(started.elapsed().as_nanos());
        sum ^= checksum(tag);
    }
    cold.sort_unstable();
    warm.sort_unstable();
    println!(
        "1000 conns cold: p50={}ns p99={}ns max={}ns",
        percentile(&cold, 50),
        percentile(&cold, 99),
        cold.last().expect("1000")
    );
    println!(
        "1000 conns warm: p50={}ns p99={}ns max={}ns",
        percentile(&warm, 50),
        percentile(&warm, 99),
        warm.last().expect("1000")
    );

    // --- тёплый путь: 1M решений по пулу 4096 ---
    let (a0, b0) = allocs();
    let started = Instant::now();
    for i in 0..1_000_000usize {
        let f = &pool4096[i & 4095];
        sum ^= checksum(black_box(table.match_flow(f)));
    }
    let warm_ns = started.elapsed().as_nanos();
    let (a1, b1) = allocs();
    println!(
        "warm 1M (pool 4096): {:.1} ns/decision, allocs={}, alloc_bytes={}",
        warm_ns as f64 / 1e6,
        a1 - a0,
        b1 - b0
    );

    // --- холодный путь: 1M решений по пулу 262144 (кэш не покрывает) ---
    let (a0, b0) = allocs();
    let started = Instant::now();
    for i in 0..1_000_000usize {
        let f = &pool262k[i & 262_143];
        sum ^= checksum(black_box(table.match_flow(f)));
    }
    let cold_ns = started.elapsed().as_nanos();
    let (a1, b1) = allocs();
    println!(
        "cold 1M (pool 262144): {:.1} ns/decision, allocs={}, alloc_bytes={}",
        cold_ns as f64 / 1e6,
        a1 - a0,
        b1 - b0
    );

    println!(
        "checksum={sum:#x} rss_before={rss_before:?}KiB rss_after={:?}KiB",
        rss_kib()
    );
    println!("decision_cache: {:?}", table.decision_cache_stats());

    // --- geo-heavy table: 200 geo rules on top of the base table, cold
    // cache, flows that match nothing (T332/D3) ---
    let geo_table = build_geo_table(100);
    let geo_pool = unmatched_pool(262_144);
    let mut geo_sum = 0u64;
    let mut geo_lat = Vec::with_capacity(1000);
    for f in &geo_pool[..1000] {
        let started = Instant::now();
        geo_sum ^= checksum(geo_table.match_flow(black_box(f)));
        geo_lat.push(started.elapsed().as_nanos());
    }
    geo_lat.sort_unstable();
    println!(
        "geo 1000 conns cold: p50={}ns p99={}ns max={}ns",
        percentile(&geo_lat, 50),
        percentile(&geo_lat, 99),
        geo_lat.last().expect("1000")
    );
    let started = Instant::now();
    for i in 0..100_000usize {
        geo_sum ^= checksum(black_box(geo_table.match_flow(&geo_pool[i & 262_143])));
    }
    println!(
        "geo cold 100k (pool 262144): {:.1} ns/decision checksum={geo_sum:#x}",
        started.elapsed().as_nanos() as f64 / 100_000.0
    );
    println!("geo decision_cache: {:?}", geo_table.decision_cache_stats());
}
