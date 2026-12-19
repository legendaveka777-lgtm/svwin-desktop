//! Real-size routing index stand: real v2fly `geoip.dat`/`geosite.dat`, big
//! rule lists and geo-heavy tables, cold/warm decisions, allocations, RSS.
//!
//! ```text
//! cargo run --release -p svwin-bench --example routing_geo_index -- [dat-dir]
//! ```
//!
//! `dat-dir` defaults to `/opt/happ/bin/core`; it must contain v2fly
//! `geoip.dat` and `geosite.dat`. The stand is the before/after harness of
//! `docs/bench/1.5-routing-index.md`: it prints, per scenario, the build time
//! of the table, the RSS delta, ns/decision (cache disabled = raw match path)
//! and allocation counts. Decisions are checksummed so an A/B run must print
//! the same checksum.

use std::alloc::{GlobalAlloc, Layout, System};
use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use svwin_core::routing::{
    CacheConfig, DomainRule, FlowMeta, GeoData, IpRule, Network, RegexRule, RoutingTable, Rule,
};

// --- allocation counting ----------------------------------------------------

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

// --- rule construction ------------------------------------------------------

fn empty_rule(tag: &str) -> Rule {
    Rule {
        domain: Vec::new(),
        ip: Vec::new(),
        geo_domain: Vec::new(),
        geo_ip: Vec::new(),
        protocol: Vec::new(),
        port: None,
        network: None,
        app_uid: None,
        outbound_tag: tag.to_string(),
    }
}

fn suffix_rule(tag: &str, domain: &str) -> Rule {
    let mut rule = empty_rule(tag);
    rule.domain = vec![DomainRule::Suffix(domain.to_string())];
    rule
}

fn exact_rule(tag: &str, domain: &str) -> Rule {
    let mut rule = empty_rule(tag);
    rule.domain = vec![DomainRule::Exact(domain.to_string())];
    rule
}

fn keyword_rule(tag: &str, keyword: &str) -> Rule {
    let mut rule = empty_rule(tag);
    rule.domain = vec![DomainRule::Keyword(keyword.to_string())];
    rule
}

fn regex_rule(tag: &str, pattern: &str) -> Rule {
    let mut rule = empty_rule(tag);
    rule.domain = vec![DomainRule::Regex(
        RegexRule::new(pattern).expect("valid regex"),
    )];
    rule
}

fn cidr_rule(tag: &str, cidr: &str) -> Rule {
    let mut rule = empty_rule(tag);
    rule.ip = vec![IpRule {
        cidr: cidr.parse().expect("valid CIDR"),
        port: None,
    }];
    rule
}

fn geo_site_rule(tag: &str, code: &str) -> Rule {
    let mut rule = empty_rule(tag);
    rule.geo_domain = vec![code.to_string()];
    rule
}

fn geo_ip_rule(tag: &str, code: &str) -> Rule {
    let mut rule = empty_rule(tag);
    rule.geo_ip = vec![code.to_string()];
    rule
}

// --- scenarios --------------------------------------------------------------

/// Hundreds of thousands of plain matchers, no geo: subscription-style lists.
fn plain_rules(count: usize) -> Vec<Rule> {
    let mut rules = Vec::with_capacity(count);
    for i in 0..count {
        rules.push(match i % 5 {
            0 => suffix_rule("proxy", &format!("site{i}.example.com")),
            1 => exact_rule("direct", &format!("host{i}.example.net")),
            2 => cidr_rule("proxy", &format!("10.{}.{}.0/24", (i / 256) % 256, i % 256)),
            3 => keyword_rule("block", &format!("track{i}")),
            _ => {
                let mut rule = empty_rule("proxy");
                rule.port = Some((20_000 + (i % 2000) as u16)..=(20_000 + (i % 2000) as u16));
                rule
            }
        });
    }
    rules
}

/// Typical subscription profile: a handful of geo rules plus a few thousand
/// plain matchers (`geosite:category-ads-all` → block, `geoip:private` →
/// direct, `geosite:cn` → direct, ...). `with_geo`/`with_regex` let the stand
/// ablate one component at a time.
fn subscription_rules(
    site_codes: &[&str],
    ip_codes: &[&str],
    with_geo: bool,
    with_regex: bool,
) -> Vec<Rule> {
    let mut rules = Vec::new();
    if with_geo {
        for (i, code) in site_codes.iter().enumerate() {
            rules.push(geo_site_rule(
                if i % 2 == 0 { "proxy" } else { "direct" },
                code,
            ));
        }
        for (i, code) in ip_codes.iter().enumerate() {
            rules.push(geo_ip_rule(
                if i % 2 == 0 { "direct" } else { "proxy" },
                code,
            ));
        }
    }
    for i in 0..2_000 {
        rules.push(suffix_rule("proxy", &format!("cdn{i}.example.org")));
    }
    for i in 0..1_000 {
        rules.push(exact_rule("direct", &format!("edge{i}.example.net")));
    }
    for i in 0..200 {
        rules.push(keyword_rule("block", &format!("banner{i}")));
    }
    if with_regex {
        for i in 0..20 {
            rules.push(regex_rule("block", &format!("^ads{i}\\.")));
        }
    }
    for i in 0..1_000 {
        rules.push(cidr_rule(
            "proxy",
            &format!("172.{}.{}.0/24", i / 256, i % 256),
        ));
    }
    for i in 0..100 {
        let mut rule = empty_rule("proxy");
        rule.port = Some((30_000 + i as u16)..=(30_000 + i as u16));
        rules.push(rule);
    }
    rules
}

// --- flow pool --------------------------------------------------------------

fn flow(domain: Option<&str>, ip: Option<IpAddr>) -> FlowMeta {
    FlowMeta {
        domain: domain.map(str::to_owned),
        dst_ip: ip,
        dst_port: 443,
        network: Network::Tcp,
        app_uid: None,
        protocol: None,
    }
}

/// Real domains of the geo categories the rules name, plus misses and plain
/// hits; each entry is one representative flow shape.
fn flow_pool(count: usize) -> Vec<FlowMeta> {
    // Curated real names of big categories (CN, CATEGORY-ADS-ALL,
    // GEOLOCATION-RU, GOOGLE, TELEGRAM, MICROSOFT, APPLE) and of the plain
    // matchers above.
    let hits = [
        "qq.com",
        "www.baidu.com",
        "taobao.com",
        "weibo.com",
        "doubleclick.net",
        "google-analytics.com",
        "adservice.google.com",
        "yandex.ru",
        "vk.com",
        "google.com",
        "www.google.com",
        "telegram.org",
        "t.me",
        "microsoft.com",
        "apple.com",
        "cdn7.example.org",
        "edge7.example.net",
        "x-banner3-y.example",
        "ads1.example",
    ];
    let ips = [
        "114.114.114.114", // CN DNS
        "77.88.8.8",       // RU
        "8.8.8.8",         // US
        "10.0.0.1",        // private
        "172.16.0.1",
        "192.168.1.1",
        "93.184.216.34",
        "1.1.1.1",
        "2001:db8::1",
        "2a00:1450:4001:81b::200e",
    ];
    let ips: Vec<IpAddr> = ips.iter().map(|ip| ip.parse().expect("ip")).collect();
    (0..count)
        .map(|i| match i % 4 {
            0 => flow(Some(hits[i % hits.len()]), None),
            1 => flow(None, Some(ips[i % ips.len()])),
            2 => flow(
                Some(&format!("sub{i}.{}", hits[i % hits.len()])),
                Some(ips[(i / 3) % ips.len()]),
            ),
            _ => flow(
                Some(&format!("miss{i}.invalid")),
                Some(IpAddr::V4(Ipv4Addr::new(
                    203,
                    (i / 256 % 256) as u8,
                    (i % 256) as u8,
                    1,
                ))),
            ),
        })
        .collect()
}

// --- measurement ------------------------------------------------------------

fn percentile(sorted: &[u128], pct: usize) -> u128 {
    let idx = (sorted.len() * pct / 100).min(sorted.len() - 1);
    sorted[idx]
}

fn checksum(table: &RoutingTable, pool: &[FlowMeta]) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for f in pool {
        for byte in table.match_flow(black_box(f)).bytes() {
            h ^= u64::from(byte);
            h = h.wrapping_mul(0x100_0000_01b3);
        }
    }
    h
}

struct Measured {
    ns_per_decision: f64,
    p50: u128,
    p99: u128,
    allocs: usize,
    alloc_bytes: usize,
}

/// Three timed passes over the pool; the median pass is reported, the
/// per-decision latencies come from a separate 1000-flow pass.
fn measure(table: &RoutingTable, pool: &[FlowMeta]) -> Measured {
    let mut runs = Vec::new();
    for _ in 0..3 {
        let (a0, b0) = allocs();
        let started = Instant::now();
        for f in pool {
            black_box(table.match_flow(black_box(f)));
        }
        let elapsed = started.elapsed();
        let (a1, b1) = allocs();
        runs.push((elapsed, a1 - a0, b1 - b0));
    }
    runs.sort_by_key(|(elapsed, _, _)| *elapsed);
    let (elapsed, allocs, alloc_bytes) = runs[1];
    let mut lat: Vec<u128> = pool[..pool.len().min(1000)]
        .iter()
        .map(|f| {
            let started = Instant::now();
            black_box(table.match_flow(black_box(f)));
            started.elapsed().as_nanos()
        })
        .collect();
    lat.sort_unstable();
    Measured {
        ns_per_decision: elapsed.as_nanos() as f64 / pool.len() as f64,
        p50: percentile(&lat, 50),
        p99: percentile(&lat, 99),
        allocs,
        alloc_bytes,
    }
}

fn report(name: &str, build: Duration, rss_delta: i64, m: &Measured, sum: u64) {
    println!(
        "{name:28} build={:8.1}ms rss={:+7}KiB cold={:9.1}ns/dec p50={:6}ns p99={:6}ns allocs={:6} bytes={:8} sum={sum:#018x}",
        build.as_secs_f64() * 1e3,
        rss_delta,
        m.ns_per_decision,
        m.p50,
        m.p99,
        m.allocs,
        m.alloc_bytes,
    );
}

fn build_and_measure(name: &str, rules: Vec<Rule>, geo: Option<GeoData>, pool: &[FlowMeta]) {
    let rss_before = rss_kib().unwrap_or(0);
    let started = Instant::now();
    // Cache disabled: the raw match path is what the index work targets.
    let table = RoutingTable::new_with_cache(
        rules,
        "direct",
        geo,
        CacheConfig {
            capacity: 0,
            ttl: Duration::ZERO,
        },
    );
    let build = started.elapsed();
    let rss_after = rss_kib().unwrap_or(0);
    let m = measure(&table, pool);
    let sum = checksum(&table, pool);
    report(name, build, rss_after as i64 - rss_before as i64, &m, sum);
}

fn timed<T>(f: impl FnOnce() -> T) -> (T, Duration) {
    let started = Instant::now();
    let value = f();
    (value, started.elapsed())
}

fn main() {
    let dat_dir: PathBuf = std::env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/opt/happ/bin/core"));
    let geoip = dat_dir.join("geoip.dat");
    let geosite = dat_dir.join("geosite.dat");
    assert!(
        geoip.exists() && geosite.exists(),
        "missing .dat files in {dat_dir:?}"
    );

    println!("dat dir: {}", dat_dir.display());
    let geo = GeoData::from_paths(Some(geoip.clone()), Some(geosite.clone()));

    // A typical subscription names a handful of categories; the same set is
    // preloaded once and shared by every table below. Codes missing from the
    // data files are dropped with a note instead of failing the stand.
    let site_codes: Vec<&str> = [
        "CN",
        "CATEGORY-ADS-ALL",
        "PRIVATE",
        "CATEGORY-RU",
        "GOOGLE",
        "TELEGRAM",
        "MICROSOFT",
        "APPLE",
    ]
    .into_iter()
    .filter(|code| {
        let known = geo.validate_categories(&[], &[code.to_string()]).is_ok();
        if !known {
            println!("note: geosite category {code} is not in the data files");
        }
        known
    })
    .collect();
    let ip_codes: Vec<&str> = ["CN", "RU", "PRIVATE", "US"]
        .into_iter()
        .filter(|code| {
            let known = geo.validate_categories(&[code.to_string()], &[]).is_ok();
            if !known {
                println!("note: geoip category {code} is not in the data files");
            }
            known
        })
        .collect();

    let (_, preload) = timed(|| {
        geo.preload(ip_codes.iter().copied(), site_codes.iter().copied())
            .expect("named categories preload from the real files");
    });
    println!(
        "geo preload of {} sites + {} ips: {:?} (includes the merged index build), stats {:?}, rss {} KiB",
        site_codes.len(),
        ip_codes.len(),
        preload,
        geo.stats(),
        rss_kib().unwrap_or(0)
    );

    // Lazy merged-index build from in-memory data: every category of the files
    // is decoded first, then the first batch lookup pays for the full merged
    // index (the deferred-preload path on a phone).
    {
        let mut mem = GeoData::new();
        mem.load_geosite(&std::fs::read(&geosite).expect("geosite bytes"))
            .expect("geosite");
        mem.load_geoip(&std::fs::read(&geoip).expect("geoip bytes"))
            .expect("geoip");
        let rss_loaded = rss_kib().unwrap_or(0);
        let started = Instant::now();
        black_box(mem.geosite_matches("www.qq.com"));
        let site_build = started.elapsed();
        let started = Instant::now();
        black_box(mem.geoip_matches("8.8.8.8".parse().expect("ip")));
        let ip_build = started.elapsed();
        println!(
            "lazy merged build (all categories): site {:?}, ip {:?}, rss {rss_loaded} -> {} KiB",
            site_build,
            ip_build,
            rss_kib().unwrap_or(0)
        );
    }

    // Single-category match cost on the big real categories.
    for code in ["CN", "CATEGORY-ADS-ALL", "TELEGRAM"] {
        let domain = match code {
            "CN" => "www.qq.com",
            "CATEGORY-ADS-ALL" => "doubleclick.net",
            _ => "telegram.org",
        };
        let started = Instant::now();
        for _ in 0..100_000 {
            black_box(geo.geosite_match(black_box(domain), black_box(code)));
        }
        println!(
            "geosite_match({domain:?}, {code:?}): {:.1} ns",
            started.elapsed().as_nanos() as f64 / 100_000.0
        );
    }
    // The merged batch lookup: one walk over every loaded category.
    for domain in [
        "www.qq.com",
        "doubleclick.net",
        "telegram.org",
        "miss.invalid",
    ] {
        let started = Instant::now();
        for _ in 0..100_000 {
            black_box(geo.geosite_matches(black_box(domain)));
        }
        println!(
            "geosite_matches({domain:?}) [{} categories]: {:.1} ns",
            site_codes.len(),
            started.elapsed().as_nanos() as f64 / 100_000.0
        );
    }
    for (ip, code) in [
        ("114.114.114.114", "CN"),
        ("77.88.8.8", "RU"),
        ("8.8.8.8", "US"),
    ] {
        let ip: IpAddr = ip.parse().expect("ip");
        let started = Instant::now();
        for _ in 0..100_000 {
            black_box(geo.geoip_match(black_box(ip), black_box(code)));
        }
        println!(
            "geoip_match({ip}, {code:?}): {:.1} ns",
            started.elapsed().as_nanos() as f64 / 100_000.0
        );
    }
    for ip in ["114.114.114.114", "8.8.8.8", "10.0.0.1"] {
        let ip: IpAddr = ip.parse().expect("ip");
        let started = Instant::now();
        for _ in 0..100_000 {
            black_box(geo.geoip_matches(black_box(ip)));
        }
        println!(
            "geoip_matches({ip}) [{} categories]: {:.1} ns",
            ip_codes.len(),
            started.elapsed().as_nanos() as f64 / 100_000.0
        );
    }

    let pool = flow_pool(100_000);

    // 1. Hundreds of thousands of plain matchers, no geo.
    let plain = plain_rules(100_000);
    build_and_measure("plain_100k", plain, None, &pool);

    // 2. Typical subscription: 8 site + 4 ip categories + 4.3k plain rules.
    //    Ablations isolate what the cold decision pays for.
    for (name, with_geo, with_regex) in [
        ("subscription_typical", true, true),
        ("subscription_no_regex", true, false),
        ("subscription_no_geo", false, true),
        ("subscription_plain_only", false, false),
    ] {
        let rules = subscription_rules(&site_codes, &ip_codes, with_geo, with_regex);
        build_and_measure(name, rules, Some(geo.clone()), &pool);
    }

    // 3. Geo-heavy worst case: 100 geosite + 100 geoip rules (the shape the
    // T332/D3 fix and the T396 deferred item use).
    let mut heavy = Vec::new();
    for i in 0..100 {
        heavy.push(geo_site_rule(
            &format!("gs{i}"),
            site_codes[i % site_codes.len()],
        ));
        heavy.push(geo_ip_rule(&format!("gi{i}"), ip_codes[i % ip_codes.len()]));
    }
    heavy.extend(plain_rules(10_000));
    build_and_measure("geo_heavy_200", heavy, Some(geo.clone()), &pool);

    // 4. Same table with the decision cache on, warm pass: the steady-state
    // cost a live session pays.
    let rules = subscription_rules(&site_codes, &ip_codes, true, true);
    let table = RoutingTable::new(rules, "direct", Some(geo.clone()));
    for f in &pool[..8192.min(pool.len())] {
        black_box(table.match_flow(f));
    }
    let hits_before = table.decision_cache_stats().hits;
    let started = Instant::now();
    for f in &pool {
        black_box(table.match_flow(black_box(f)));
    }
    println!(
        "subscription_warm_cache: {:6.1}ns/dec hits={} len={}",
        started.elapsed().as_nanos() as f64 / pool.len() as f64,
        table.decision_cache_stats().hits - hits_before,
        table.decision_cache_stats().len,
    );

    // Keep the geo data alive to the end so RSS includes it.
    black_box(&geo);
}
