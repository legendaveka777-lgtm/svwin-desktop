//! Real-file geo measurements (load time and RSS), ignored by default.
//!
//! ```text
//! SVWIN_GEO_DAT_DIR=/opt/happ/bin/core \
//!   cargo test -p svwin-core --release --test geo_perf -- --ignored --nocapture
//! ```
//!
//! The directory must contain v2fly `geoip.dat`/`geosite.dat`. The test loads
//! the categories a typical rule set names (CN, CATEGORY-ADS-ALL, RU,
//! PRIVATE) and prints the elapsed time and the RSS delta, proving that only
//! those categories are decoded instead of the whole files. It also times
//! the first match of each kind (index build + category decode) and a batch
//! of `SVWIN_GEO_OPS` cached matches (default 1M).
//!
//! Cold-cache numbers need an explicit cache drop between processes:
//! `sync && sudo sh -c 'echo 3 > /proc/sys/vm/drop_caches'` in the shell,
//! not from the test.

use std::hint::black_box;
use std::net::IpAddr;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use svwin_core::routing::{
    CacheConfig, DomainRule, FlowMeta, GeoData, IpRule, Network, RoutingTable, Rule,
};

fn dat_dir() -> Option<PathBuf> {
    std::env::var_os("SVWIN_GEO_DAT_DIR").map(PathBuf::from)
}

/// Resident set size in KiB, straight from `/proc` (Linux only).
fn rss_kib() -> Option<u64> {
    proc_kib("VmRSS")
}

/// Peak RSS in KiB since process start (Linux only).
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

#[test]
#[ignore = "needs v2fly geoip.dat/geosite.dat; set SVWIN_GEO_DAT_DIR"]
fn measure_real_geo_load() {
    let Some(dir) = dat_dir() else {
        eprintln!("SVWIN_GEO_DAT_DIR is not set; nothing measured");
        return;
    };
    let geo = GeoData::from_paths(Some(dir.join("geoip.dat")), Some(dir.join("geosite.dat")));

    let ops: usize = std::env::var("SVWIN_GEO_OPS")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(1_000_000);

    let before = rss_kib();
    let hwm_before = hwm_kib();

    // First matches: each triggers the one-time file index build plus the
    // decode of that one category.
    let t0 = Instant::now();
    assert!(geo.geosite_match("qq.com", "CN"));
    let first_geosite = t0.elapsed();
    let t0 = Instant::now();
    assert!(geo.geoip_match("77.88.8.8".parse().expect("ip"), "RU"));
    let first_geoip = t0.elapsed();

    let t0 = Instant::now();
    geo.preload(["PRIVATE"], ["CATEGORY-ADS-ALL", "SECTIGO@cn"])
        .expect("categories load from the real files");
    let preload_rest = t0.elapsed();
    let stats = geo.stats();
    let after = rss_kib();
    let hwm_after = hwm_kib();

    println!(
        "first match: geosite {first_geosite:?}, geoip {first_geoip:?}; \
         preload rest {preload_rest:?}; total preload {:?}",
        first_geosite + first_geoip + preload_rest
    );
    println!(
        "loaded {} geoip + {} geosite categories",
        stats.geoip, stats.geosite
    );
    if let (Some(before), Some(after)) = (before, after) {
        println!("RSS: {before} KiB -> {after} KiB (+{} KiB)", after - before);
    }
    if let (Some(hwm_before), Some(hwm_after)) = (hwm_before, hwm_after) {
        println!(
            "VmHWM: {hwm_before} KiB -> {hwm_after} KiB (+{} KiB)",
            hwm_after - hwm_before
        );
    }

    // T228: the same category set through the parallel and the deferred
    // preload, on fresh `GeoData` instances (own index/mmap, warm page cache).
    let ip_codes = ["RU", "PRIVATE"];
    let site_codes = ["CN", "CATEGORY-ADS-ALL", "SECTIGO@cn"];
    let parallel_geo =
        GeoData::from_paths(Some(dir.join("geoip.dat")), Some(dir.join("geosite.dat")));
    let t0 = Instant::now();
    parallel_geo
        .preload_parallel(ip_codes, site_codes)
        .expect("parallel preload");
    println!("parallel preload (2 threads): {:?}", t0.elapsed());

    let deferred_geo =
        GeoData::from_paths(Some(dir.join("geoip.dat")), Some(dir.join("geosite.dat")));
    let t0 = Instant::now();
    let handle = deferred_geo.preload_deferred(
        ip_codes.iter().map(ToString::to_string).collect(),
        site_codes.iter().map(ToString::to_string).collect(),
    );
    let start_elapsed = t0.elapsed();
    let outcome = handle.join();
    println!(
        "deferred preload: start {start_elapsed:?}, background total {:?}, outcome {outcome:?}",
        t0.elapsed()
    );
    assert!(deferred_geo.geosite_match("www.qq.com", "CN"));

    // What the deferred *build* pays synchronously (T228): index validation
    // on a fresh instance — no category decoded yet.
    let validating_geo =
        GeoData::from_paths(Some(dir.join("geoip.dat")), Some(dir.join("geosite.dat")));
    let t0 = Instant::now();
    validating_geo
        .validate_categories(
            &ip_codes.iter().map(ToString::to_string).collect::<Vec<_>>(),
            &site_codes
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
        )
        .expect("named categories exist");
    println!(
        "validate categories (indexes only): {:?}, stats {:?}",
        t0.elapsed(),
        validating_geo.stats()
    );

    assert!(geo.geosite_match("doubleclick.net", "CATEGORY-ADS-ALL"));
    assert!(
        geo.geosite_match("oemssl.cn", "SECTIGO@cn"),
        "attribute filter"
    );
    assert!(geo.geoip_match("10.0.0.1".parse().expect("ip"), "PRIVATE"));

    // Cached-match batch: alternating geosite/geoip lookups, hits and misses.
    let domains = [
        ("www.qq.com", "CN"),
        ("doubleclick.net", "CATEGORY-ADS-ALL"),
        ("oemssl.cn", "SECTIGO@cn"),
        ("example.com", "CN"),
        ("a.b.c.qq.com", "CN"),
        ("sub.doubleclick.net", "CATEGORY-ADS-ALL"),
    ];
    let ips = [
        ("77.88.8.8", "RU"),
        ("8.8.8.8", "RU"),
        ("10.0.0.1", "PRIVATE"),
        ("1.1.1.1", "PRIVATE"),
    ];
    let ips: Vec<(std::net::IpAddr, &str)> = ips
        .iter()
        .map(|(ip, code)| (ip.parse().expect("ip"), *code))
        .collect();

    let pre_rss = rss_kib();
    // Warm-up so the batch measures steady state, not lazy decode.
    for i in 0..10_000 {
        let (domain, code) = domains[i % domains.len()];
        black_box(geo.geosite_match(domain, code));
        let (ip, code) = ips[i % ips.len()];
        black_box(geo.geoip_match(ip, code));
    }
    let t0 = Instant::now();
    let mut hits = 0u64;
    for i in 0..ops / 2 {
        let (domain, code) = domains[i % domains.len()];
        hits += u64::from(geo.geosite_match(black_box(domain), code));
        let (ip, code) = ips[i % ips.len()];
        hits += u64::from(geo.geoip_match(black_box(ip), code));
    }
    let batch = t0.elapsed();
    let post_rss = rss_kib();
    println!(
        "{ops} matches in {batch:?} ({:.1} ns/op, {hits} hits)",
        batch.as_nanos() as f64 / ops as f64
    );
    if let (Some(pre), Some(post)) = (pre_rss, post_rss) {
        println!(
            "RSS after batch: {post} KiB (batch delta {:+ } KiB)",
            post as i64 - pre as i64
        );
    }
}

// --- scale scenarios (T481) --------------------------------------------------

/// Runs the phase named `name` unless `SVWIN_GEO_SCENARIO` selects others.
fn selected(name: &str) -> bool {
    match std::env::var("SVWIN_GEO_SCENARIO") {
        Ok(selected) => selected.split(',').any(|entry| entry == name),
        Err(_) => true,
    }
}

/// Runs `f`, then prints its wall time and the RSS/HWM deltas it caused.
fn phase<T>(name: &str, f: impl FnOnce() -> T) -> T {
    let rss_before = rss_kib().unwrap_or(0);
    let hwm_before = hwm_kib().unwrap_or(0);
    let started = Instant::now();
    let value = f();
    let elapsed = started.elapsed();
    let rss_after = rss_kib().unwrap_or(0);
    let hwm_after = hwm_kib().unwrap_or(0);
    println!(
        "{name:<28} {:>9.1}ms  RSS {:>6} -> {:>6} KiB ({:+})  HWM {:+} KiB",
        elapsed.as_secs_f64() * 1e3,
        rss_before,
        rss_after,
        rss_after as i64 - rss_before as i64,
        hwm_after as i64 - hwm_before as i64,
    );
    value
}

fn ip(value: &str) -> IpAddr {
    value.parse().expect("test IP")
}

// Minimal v2ray geo protobuf builders (same wire format as the crate tests).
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

fn varint_field(field: u32, value: u64) -> Vec<u8> {
    let mut out = tag(field, 0);
    out.extend(varint(value));
    out
}

fn len_field(field: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = tag(field, 2);
    out.extend(varint(payload.len() as u64));
    out.extend_from_slice(payload);
    out
}

fn domain_message(kind: u64, value: &str) -> Vec<u8> {
    let mut message = varint_field(1, kind);
    message.extend(len_field(2, value.as_bytes()));
    message
}

fn cidr_message(ip: &[u8], prefix: u64) -> Vec<u8> {
    let mut message = len_field(1, ip);
    message.extend(varint_field(2, prefix));
    message
}

/// One `GeoSite` entry named `code` with `domains` suffix names.
fn geosite_category(code: &str, domains: impl IntoIterator<Item = String>) -> Vec<u8> {
    let mut site = len_field(1, code.as_bytes());
    for domain in domains {
        site.extend(len_field(2, &domain_message(2, &domain)));
    }
    len_field(1, &site)
}

/// One `GeoIP` entry named `code` with the given `(address, prefix)` CIDRs.
fn geoip_category(code: &str, cidrs: &[([u8; 4], u64)]) -> Vec<u8> {
    let mut entry = len_field(1, code.as_bytes());
    for (address, prefix) in cidrs {
        entry.extend(len_field(2, &cidr_message(address, *prefix)));
    }
    len_field(1, &entry)
}

/// Every aligned CIDR of `[start, 2^32)` (a suffix of the v4 space).
fn v4_suffix_cidrs(start: u32) -> Vec<([u8; 4], u64)> {
    let mut out = Vec::new();
    let mut address = start;
    loop {
        let block = if address == 0 {
            1u64 << 32
        } else {
            1u64 << address.trailing_zeros().min(32)
        };
        let prefix = 32 - block.trailing_zeros();
        out.push((address.to_be_bytes(), u64::from(prefix)));
        match address.checked_add(block as u32) {
            Some(next) if next != 0 => address = next,
            _ => break,
        }
    }
    out
}

#[test]
#[ignore = "needs v2fly geoip.dat/geosite.dat; set SVWIN_GEO_DAT_DIR"]
fn measure_geo_scale() {
    let dir = dat_dir();
    if selected("all-ip") {
        let Some(dir) = dir.clone() else {
            eprintln!("SVWIN_GEO_DAT_DIR is not set; file scenarios skipped");
            return;
        };
        let bytes = std::fs::read(dir.join("geoip.dat")).expect("geoip.dat");
        let geo = phase("all-ip: load_geoip", || {
            let mut geo = GeoData::new();
            geo.load_geoip(&bytes).expect("all geoip categories parse");
            geo
        });
        phase("all-ip: merged build", || {
            black_box(geo.geoip_matches(ip("8.8.8.8")));
        });
        for (address, code) in [
            ("8.8.8.8", "US"),
            ("77.88.8.8", "RU"),
            ("10.0.0.1", "PRIVATE"),
        ] {
            phase(&format!("all-ip: match {address} {code}"), || {
                let started = Instant::now();
                for _ in 0..100_000 {
                    black_box(geo.geoip_match(black_box(ip(address)), black_box(code)));
                }
                println!("  {:.1} ns/op", started.elapsed().as_nanos() as f64 / 1e5);
            });
        }
        drop(geo);
        println!("all-ip: RSS after drop {} KiB", rss_kib().unwrap_or(0));
    }
    if selected("all-site") {
        let Some(dir) = dir.clone() else {
            eprintln!("SVWIN_GEO_DAT_DIR is not set; file scenarios skipped");
            return;
        };
        let bytes = std::fs::read(dir.join("geosite.dat")).expect("geosite.dat");
        let geo = phase("all-site: load_geosite", || {
            let mut geo = GeoData::new();
            geo.load_geosite(&bytes)
                .expect("all geosite categories parse");
            geo
        });
        phase("all-site: merged build", || {
            black_box(geo.geosite_matches("www.qq.com"));
        });
        for (domain, code) in [
            ("www.qq.com", "CN"),
            ("doubleclick.net", "CATEGORY-ADS-ALL"),
            ("telegram.org", "TELEGRAM"),
        ] {
            phase(&format!("all-site: match {code}"), || {
                let started = Instant::now();
                for _ in 0..100_000 {
                    black_box(geo.geosite_match(black_box(domain), black_box(code)));
                }
                println!("  {:.1} ns/op", started.elapsed().as_nanos() as f64 / 1e5);
            });
        }
        drop(geo);
        println!("all-site: RSS after drop {} KiB", rss_kib().unwrap_or(0));
    }
    if selected("big-category") {
        let count: usize = std::env::var("SVWIN_GEO_BIG")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(1_000_000);
        let payload = phase("big-category: encode", || {
            geosite_category("BIG", (0..count).map(|i| format!("d{i}.big.example")))
        });
        println!(
            "  payload {} KiB for {count} suffix domains",
            payload.len() / 1024
        );
        let geo = phase("big-category: load", || {
            let mut geo = GeoData::new();
            geo.load_geosite(&payload).expect("big category parses");
            geo
        });
        phase("big-category: merged build", || {
            black_box(geo.geosite_matches("d42.big.example"));
        });
        phase("big-category: hit", || {
            assert!(geo.geosite_match("d42.big.example", "BIG"));
            assert!(geo.geosite_match("a.d42.big.example", "BIG"));
        });
        phase("big-category: miss", || {
            assert!(!geo.geosite_match("d42.other.example", "BIG"));
        });
    }
    if selected("hostile-overlap") {
        let categories: u32 = std::env::var("SVWIN_GEO_OVERLAP")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(2_048);
        // Each category covers [i << 16, 2^32): a suffix expressed as
        // popcount(i) CIDRs. All ranges end at the top of the space, so the
        // sweep's active set grows with every start: the value list of the
        // merged index grows quadratically with the category count.
        let mut payload = Vec::new();
        let mut ranges = 0usize;
        for i in 0..categories {
            let cidrs = v4_suffix_cidrs(i << 16);
            ranges += cidrs.len();
            payload.extend(geoip_category(&format!("OVER{i}"), &cidrs));
        }
        println!("  {categories} categories, {ranges} source ranges");
        let geo = phase("hostile-overlap: load", || {
            let mut geo = GeoData::new();
            geo.load_geoip(&payload).expect("overlapping geoip parses");
            geo
        });
        phase("hostile-overlap: merged build", || {
            black_box(geo.geoip_matches(ip("192.168.1.1")));
        });
        phase("hostile-overlap: oracle", || {
            // The exact per-category path must stay correct either way.
            // OVER_i covers [i << 16, 2^32), so OVER300 contains
            // 200.0.0.1 (above its start) but not 1.0.0.1 (below it).
            assert!(geo.geoip_match(ip("200.0.0.1"), "OVER300"));
            assert!(!geo.geoip_match(ip("1.0.0.1"), "OVER300"));
        });
        drop(geo);
        println!(
            "hostile-overlap: RSS after drop {} KiB",
            rss_kib().unwrap_or(0)
        );
    }
    if selected("million-rules") {
        let count: usize = std::env::var("SVWIN_GEO_RULES")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(1_000_000);
        let table = phase(&format!("million-rules: build {count}"), || {
            let rules: Vec<Rule> = (0..count)
                .map(|i| {
                    let mut rule = Rule {
                        domain: Vec::new(),
                        ip: Vec::new(),
                        geo_domain: Vec::new(),
                        geo_ip: Vec::new(),
                        protocol: Vec::new(),
                        port: None,
                        network: None,
                        app_uid: None,
                        outbound_tag: format!("out-{i}"),
                    };
                    match i % 4 {
                        0 => rule.domain = vec![DomainRule::Suffix(format!("s{i}.example.com"))],
                        1 => rule.domain = vec![DomainRule::Exact(format!("e{i}.example.com"))],
                        2 => {
                            rule.ip = vec![IpRule {
                                cidr: format!("10.{}.{}.0/24", (i / 256) % 256, i % 256)
                                    .parse()
                                    .expect("cidr"),
                                port: None,
                            }]
                        }
                        _ => rule.port = Some((i % 60_000) as u16..=(i % 60_000) as u16),
                    }
                    rule
                })
                .collect();
            RoutingTable::new_with_cache(
                rules,
                "direct",
                None,
                CacheConfig {
                    capacity: 0,
                    ttl: Duration::ZERO,
                },
            )
        });
        phase("million-rules: match 100k", || {
            let started = Instant::now();
            let mut hits = 0u64;
            for i in 0..100_000usize {
                let flow = FlowMeta {
                    domain: Some(format!("x.s{}.example.com", i % count)),
                    dst_ip: Some(ip("10.0.0.1")),
                    dst_port: (i % 60_000) as u16,
                    network: Network::Tcp,
                    app_uid: None,
                    protocol: None,
                };
                hits += table.match_flow(black_box(&flow)).len() as u64;
            }
            println!(
                "  {:.1} ns/decision ({hits} tag bytes)",
                started.elapsed().as_nanos() as f64 / 1e5
            );
        });
        drop(table);
        println!(
            "million-rules: RSS after drop {} KiB",
            rss_kib().unwrap_or(0)
        );
    }
}
