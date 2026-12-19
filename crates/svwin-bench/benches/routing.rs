//! Микробенчмарки маршрутизации (`svwin_core::routing`).
//!
//! Сценарии: 1k/10k правил; домен (suffix/full/keyword), CIDR и порт;
//! попадание в первое правило, в последнее и промах. Плюс geo-v2ray
//! (protobuf `geoip.dat`/`geosite.dat`, собранный тем же wire-форматом, что и
//! в тестах крейта).

use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use criterion::{Criterion, criterion_group, criterion_main};
use svwin_core::routing::{DomainRule, FlowMeta, GeoData, IpRule, Network, RoutingTable, Rule};

fn rule(domain: Vec<DomainRule>, ip: Vec<IpRule>, tag: String) -> Rule {
    Rule {
        domain,
        ip,
        geo_domain: Vec::new(),
        geo_ip: Vec::new(),
        protocol: Vec::new(),
        port: None,
        network: None,
        app_uid: None,
        outbound_tag: tag,
    }
}

fn domain_table(kind: fn(usize) -> DomainRule, count: usize) -> RoutingTable {
    let rules = (0..count)
        .map(|index| rule(vec![kind(index)], Vec::new(), format!("out-{index}")))
        .collect();
    RoutingTable::new(rules, "direct", None)
}

fn suffix(index: usize) -> DomainRule {
    DomainRule::Suffix(format!("site{index}.example.com"))
}

fn exact(index: usize) -> DomainRule {
    DomainRule::Exact(format!("host{index}.example.net"))
}

fn keyword(index: usize) -> DomainRule {
    DomainRule::Keyword(format!("kw{index}ads"))
}

fn ip_table(count: usize) -> RoutingTable {
    let rules = (0..count)
        .map(|index| {
            let third = index / 256;
            let fourth = index % 256;
            rule(
                Vec::new(),
                vec![IpRule {
                    cidr: format!("10.{third}.{fourth}.0/24")
                        .parse()
                        .expect("valid CIDR"),
                    port: None,
                }],
                format!("out-{index}"),
            )
        })
        .collect();
    RoutingTable::new(rules, "direct", None)
}

/// Порт-правила без индекса: каждый `port`-селектор попадает в `bare`
/// кандидатов, и после `INLINE_CANDIDATES` таблица уходит в линейный скан.
fn port_table(count: usize) -> RoutingTable {
    let rules = (0..count)
        .map(|index| {
            let mut rule = rule(Vec::new(), Vec::new(), format!("out-{index}"));
            let port = 10_000 + index as u16;
            rule.port = Some(port..=port);
            rule
        })
        .collect();
    RoutingTable::new(rules, "direct", None)
}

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

fn ip(index: usize) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(
        10,
        (index / 256) as u8,
        (index % 256) as u8,
        7,
    ))
}

fn bench_domain(c: &mut Criterion) {
    let miss = flow(Some("nothing.example.org"), None);
    for count in [1_000usize, 10_000] {
        let suffix_table = domain_table(suffix, count);
        let exact_table = domain_table(exact, count);
        let keyword_table = domain_table(keyword, count);
        let first_suffix = "cdn.site0.example.com".to_owned();
        let last_suffix = format!("cdn.site{}.example.com", count - 1);
        let first_exact = "host0.example.net".to_owned();
        let last_exact = format!("host{}.example.net", count - 1);
        let first_keyword = "x-kw0ads-y.example".to_owned();
        let last_keyword = format!("x-kw{}ads-y.example", count - 1);

        let mut group = c.benchmark_group(format!("routing_domain_{count}"));
        group.warm_up_time(Duration::from_secs(1));
        group.measurement_time(Duration::from_secs(2));
        for (name, table, hit) in [
            ("suffix_hit_first", &suffix_table, &first_suffix),
            ("suffix_hit_last", &suffix_table, &last_suffix),
            ("full_hit_first", &exact_table, &first_exact),
            ("full_hit_last", &exact_table, &last_exact),
            ("keyword_hit_first", &keyword_table, &first_keyword),
            ("keyword_hit_last", &keyword_table, &last_keyword),
        ] {
            let hit = flow(Some(hit), None);
            group.bench_function(name, |b| {
                b.iter(|| black_box(table.match_flow(black_box(&hit))))
            });
        }
        group.bench_function("miss", |b| {
            b.iter(|| black_box(suffix_table.match_flow(black_box(&miss))))
        });
        group.finish();
    }
}

fn bench_ip(c: &mut Criterion) {
    let miss = flow(None, Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))));
    for count in [1_000usize, 10_000] {
        let table = ip_table(count);
        let first = flow(None, Some(ip(0)));
        let last = flow(None, Some(ip(count - 1)));
        let mut group = c.benchmark_group(format!("routing_ip_{count}"));
        group.warm_up_time(Duration::from_secs(1));
        group.measurement_time(Duration::from_secs(2));
        group.bench_function("hit_first", |b| {
            b.iter(|| black_box(table.match_flow(black_box(&first))))
        });
        group.bench_function("hit_last", |b| {
            b.iter(|| black_box(table.match_flow(black_box(&last))))
        });
        group.bench_function("miss", |b| {
            b.iter(|| black_box(table.match_flow(black_box(&miss))))
        });
        group.finish();
    }
}

fn bench_port(c: &mut Criterion) {
    for count in [1_000usize, 10_000] {
        let table = port_table(count);
        let flow_at = |port: u16| FlowMeta {
            dst_port: port,
            ..FlowMeta::default()
        };
        let first = flow_at(10_000);
        let last = flow_at(10_000 + count as u16 - 1);
        let miss = flow_at(1);
        let mut group = c.benchmark_group(format!("routing_port_{count}"));
        group.warm_up_time(Duration::from_secs(1));
        group.measurement_time(Duration::from_secs(2));
        group.bench_function("hit_first", |b| {
            b.iter(|| black_box(table.match_flow(black_box(&first))))
        });
        group.bench_function("hit_last", |b| {
            b.iter(|| black_box(table.match_flow(black_box(&last))))
        });
        group.bench_function("miss", |b| {
            b.iter(|| black_box(table.match_flow(black_box(&miss))))
        });
        group.finish();
    }
}

/// The three scenarios of the original benchmark, kept so the report can show
/// a before/after for the overlapping 1000-rule cases.
fn bench_legacy(c: &mut Criterion) {
    let domains = domain_table(suffix, 1000);
    let ips = ip_table(1000);
    let domain_flow = flow(Some("cdn.site777.example.com"), None);
    let ip_flow = flow(None, Some(IpAddr::V4(Ipv4Addr::new(10, 3, 231, 7))));
    let miss_flow = flow(
        Some("other.example.org"),
        Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))),
    );

    let mut group = c.benchmark_group("routing_legacy_1000");
    group.bench_function("domain_trie", |b| {
        b.iter(|| black_box(domains.match_flow(black_box(&domain_flow))))
    });
    group.bench_function("ip_binary_search", |b| {
        b.iter(|| black_box(ips.match_flow(black_box(&ip_flow))))
    });
    group.bench_function("no_match", |b| {
        b.iter(|| black_box(domains.match_flow(black_box(&miss_flow))))
    });
    group.finish();
}

// --- geo-v2ray protobuf ------------------------------------------------------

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

fn varint_field(field: u32, value: u64) -> Vec<u8> {
    let mut out = tag(field, WIRE_VARINT);
    out.extend(varint(value));
    out
}

fn len_field(field: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = tag(field, WIRE_LEN);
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

/// `GeoSiteList`: `entries` категорий по `domains` suffix-доменов.
fn geosite_file(entries: usize, domains: usize) -> Vec<u8> {
    let mut file = Vec::new();
    for entry in 0..entries {
        let code = format!("SITE{entry}");
        let mut message = len_field(1, code.as_bytes());
        for domain in 0..domains {
            let value = format!("d{domain}.site{entry}.example");
            message.extend(len_field(2, &domain_message(2, &value)));
        }
        file.extend(len_field(1, &message));
    }
    file
}

/// `GeoIPList`: `entries` категорий по `cidrs` сетей /16.
fn geoip_file(entries: usize, cidrs: usize) -> Vec<u8> {
    let mut file = Vec::new();
    for entry in 0..entries {
        let code = format!("NET{entry}");
        let mut message = len_field(1, code.as_bytes());
        for cidr in 0..cidrs {
            let octets = [10, entry as u8, cidr as u8, 0];
            message.extend(len_field(2, &cidr_message(&octets, 24)));
        }
        file.extend(len_field(1, &message));
    }
    file
}

fn bench_geo(c: &mut Criterion) {
    let mut geo = GeoData::new();
    geo.load_geosite(&geosite_file(50, 20))
        .expect("geosite loads");
    geo.load_geoip(&geoip_file(50, 20)).expect("geoip loads");

    let mut group = c.benchmark_group("routing_geo");
    group.warm_up_time(Duration::from_secs(1));
    group.measurement_time(Duration::from_secs(2));
    group.bench_function("geosite_match_hit", |b| {
        b.iter(|| black_box(geo.geosite_match(black_box("d7.site33.example"), black_box("SITE33"))))
    });
    group.bench_function("geoip_match_hit", |b| {
        b.iter(|| {
            black_box(geo.geoip_match(
                black_box(IpAddr::V4(Ipv4Addr::new(10, 33, 7, 9))),
                black_box("NET33"),
            ))
        })
    });
    // Lowercase codes are the usual config spelling (`geosite:site33`): the
    // lookup must fold case without allocating an uppercase copy.
    group.bench_function("geosite_match_lowercase_code", |b| {
        b.iter(|| black_box(geo.geosite_match(black_box("D7.SITE33.EXAMPLE"), black_box("site33"))))
    });
    group.bench_function("geoip_match_lowercase_code", |b| {
        b.iter(|| {
            black_box(geo.geoip_match(
                black_box(IpAddr::V4(Ipv4Addr::new(10, 33, 7, 9))),
                black_box("net33"),
            ))
        })
    });
    group.finish();
}

/// Decision-cache scenarios: the same flow repeated (hit path) and a large
/// pool of distinct flows cycled once per iteration setup (miss path).
fn bench_cache(c: &mut Criterion) {
    use std::cell::Cell;
    let table = domain_table(suffix, 1000);
    let hit = flow(Some("cdn.site777.example.com"), None);
    let pool: Vec<FlowMeta> = (0..100_000)
        .map(|i| flow(Some(&format!("cdn.site{}.example.com", i % 1000)), None))
        .collect();
    // Distinct domains so the 8192-entry cache cannot hold the working set.
    let cold_pool: Vec<FlowMeta> = (0..100_000)
        .map(|i| flow(Some(&format!("u{i}.site{}.example.com", i % 1000)), None))
        .collect();

    let mut group = c.benchmark_group("routing_cache");
    group.warm_up_time(Duration::from_secs(1));
    group.measurement_time(Duration::from_secs(2));
    group.bench_function("warm_hit", |b| {
        b.iter(|| black_box(table.match_flow(black_box(&hit))))
    });
    let index = Cell::new(0usize);
    group.bench_function("cold_distinct_flows", |b| {
        b.iter_batched(
            || {
                let i = index.get();
                index.set(i + 1);
                &pool[i % pool.len()]
            },
            |f| black_box(table.match_flow(black_box(f))),
            criterion::BatchSize::SmallInput,
        )
    });
    let index = Cell::new(0usize);
    group.bench_function("cold_unique_domains", |b| {
        b.iter_batched(
            || {
                let i = index.get();
                index.set(i + 1);
                &cold_pool[i % cold_pool.len()]
            },
            |f| black_box(table.match_flow(black_box(f))),
            criterion::BatchSize::SmallInput,
        )
    });
    group.finish();
}

/// One million trie lookups (cache disabled) over 10k suffix rules: the
/// string-keyed hash map on the domain path, A/B-able between hashers.
fn bench_lookup_1m(c: &mut Criterion) {
    let table = domain_table(suffix, 10_000);
    let pool: Vec<FlowMeta> = (0..10_000)
        .map(|i| flow(Some(&format!("cdn.site{i}.example.com")), None))
        .collect();
    let mut group = c.benchmark_group("routing_lookup_1m");
    group.warm_up_time(Duration::from_secs(1));
    group.measurement_time(Duration::from_secs(3));
    group.bench_function("suffix_10k_rules", |b| {
        b.iter(|| {
            let mut hits = 0u64;
            for _ in 0..100 {
                for f in &pool {
                    hits += table.match_flow(black_box(f)).len() as u64;
                }
            }
            black_box(hits)
        })
    });
    group.finish();
}

criterion_group!(
    benches,
    bench_domain,
    bench_ip,
    bench_port,
    bench_legacy,
    bench_geo,
    bench_cache,
    bench_lookup_1m
);
criterion_main!(benches);
