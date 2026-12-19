//! Deterministic property tests for the routing engine.
//!
//! `RoutingTable::match_flow` uses pre-built domain/IP indexes and a
//! candidate buffer; a naive linear scan over the same rules is the reference
//! implementation below. Every case is generated from a hand-rolled xorshift
//! RNG so a failure reproduces from the seed printed in the assertion message,
//! and no extra dependency is needed.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ops::RangeInclusive;

use ipnet::IpNet;

use svwin_core::routing::{DomainRule, FlowMeta, GeoData, IpRule, Network, RoutingTable, Rule};

// --- deterministic RNG ------------------------------------------------------

struct XorShift64(u64);

impl XorShift64 {
    fn new(seed: u64) -> Self {
        Self(seed | 1)
    }

    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn below(&mut self, upper: u64) -> u64 {
        self.next() % upper
    }

    fn bool(&mut self) -> bool {
        self.next() & 1 == 1
    }

    fn pick<'a, T>(&mut self, values: &'a [T]) -> &'a T {
        &values[self.below(values.len() as u64) as usize]
    }
}

// --- generators -------------------------------------------------------------

const DOMAINS: &[&str] = &[
    "example.com",
    "a.example.com",
    "com",
    "ads.example.org",
    "Example.COM",
    "foo",
    "sub.foo.org",
    "",
    ".",
    "example.com.",
    "my-ads.example",
    "x.y.z",
];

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

fn random_domain_rule(rng: &mut XorShift64) -> DomainRule {
    let pattern = rng.pick(DOMAINS).to_string();
    match rng.below(3) {
        0 => DomainRule::Exact(pattern),
        1 => DomainRule::Suffix(pattern),
        _ => DomainRule::Keyword(pattern),
    }
}

fn random_cidr(rng: &mut XorShift64) -> IpNet {
    if rng.bool() {
        let prefix = rng.below(33) as u8;
        let address = Ipv4Addr::from(rng.next() as u32);
        IpNet::new(IpAddr::V4(address), prefix).expect("valid v4 prefix")
    } else {
        let address = Ipv6Addr::from((u128::from(rng.next()) << 64) | u128::from(rng.next()));
        let prefix = rng.below(129) as u8;
        IpNet::new(IpAddr::V6(address), prefix).expect("valid v6 prefix")
    }
}

fn random_port_range(rng: &mut XorShift64) -> RangeInclusive<u16> {
    let a = rng.next() as u16;
    let b = rng.next() as u16;
    match rng.below(4) {
        0 => a..=a,
        1 | 2 => {
            let (low, high) = if a <= b { (a, b) } else { (b, a) };
            low..=high
        }
        // Inverted ranges are invalid input but must never panic.
        _ => a..=b,
    }
}

fn random_rule(
    rng: &mut XorShift64,
    id: usize,
    interesting_ips: &mut Vec<IpAddr>,
    interesting_ports: &mut Vec<u16>,
) -> Rule {
    let mut rule = empty_rule(&format!("r{id}"));
    for _ in 0..rng.below(3) {
        rule.domain.push(random_domain_rule(rng));
    }
    for _ in 0..rng.below(3) {
        let cidr = random_cidr(rng);
        let port = rng.bool().then(|| random_port_range(rng));
        let (start, end) = bounds(cidr.network(), cidr.prefix_len());
        interesting_ips.push(start);
        interesting_ips.push(end);
        if let Some(range) = &port {
            interesting_ports.push(*range.start());
            interesting_ports.push(*range.end());
        }
        rule.ip.push(IpRule { cidr, port });
    }
    if rng.below(3) == 0 {
        let range = random_port_range(rng);
        interesting_ports.push(*range.start());
        interesting_ports.push(*range.end());
        rule.port = Some(range);
    }
    if rng.below(4) == 0 {
        rule.network = Some(if rng.bool() {
            Network::Tcp
        } else {
            Network::Udp
        });
    }
    if rng.below(4) == 0 {
        let count = rng.below(4) as u32;
        rule.app_uid = Some((0..count).map(|_| rng.below(4) as u32).collect());
    }
    rule
}

fn random_ip(rng: &mut XorShift64) -> IpAddr {
    if rng.bool() {
        IpAddr::V4(Ipv4Addr::from(rng.next() as u32))
    } else {
        IpAddr::V6(Ipv6Addr::from(
            (u128::from(rng.next()) << 64) | u128::from(rng.next()),
        ))
    }
}

fn random_flow(rng: &mut XorShift64, ips: &[IpAddr], ports: &[u16]) -> FlowMeta {
    let domain = if rng.below(4) == 0 {
        None
    } else {
        Some(rng.pick(DOMAINS).to_string())
    };
    let dst_ip = match rng.below(4) {
        0 => None,
        1 if !ips.is_empty() => Some(*rng.pick(ips)),
        _ => Some(random_ip(rng)),
    };
    let dst_port = if !ports.is_empty() && rng.bool() {
        *rng.pick(ports)
    } else {
        rng.next() as u16
    };
    FlowMeta {
        domain,
        dst_ip,
        dst_port,
        network: if rng.bool() {
            Network::Tcp
        } else {
            Network::Udp
        },
        app_uid: if rng.below(3) == 0 {
            None
        } else {
            Some(rng.below(4) as u32)
        },
        protocol: if rng.bool() {
            None
        } else {
            Some(["tls", "http1", "bittorrent"][rng.below(3) as usize].to_string())
        },
    }
}

// --- reference implementation ----------------------------------------------

/// First and last address of a prefix, computed with plain bit arithmetic.
fn bounds(network: IpAddr, prefix: u8) -> (IpAddr, IpAddr) {
    match network {
        IpAddr::V4(address) => {
            let host_bits = 32 - u32::from(prefix);
            let mask = if host_bits == 32 {
                u32::MAX
            } else {
                (1u32 << host_bits) - 1
            };
            let start = u32::from(address) & !mask;
            (
                IpAddr::V4(Ipv4Addr::from(start)),
                IpAddr::V4(Ipv4Addr::from(start | mask)),
            )
        }
        IpAddr::V6(address) => {
            let host_bits = 128 - u32::from(prefix);
            let mask = if host_bits == 128 {
                u128::MAX
            } else {
                (1u128 << host_bits) - 1
            };
            let start = u128::from(address) & !mask;
            (
                IpAddr::V6(Ipv6Addr::from(start)),
                IpAddr::V6(Ipv6Addr::from(start | mask)),
            )
        }
    }
}

fn ip_before(ip: IpAddr) -> Option<IpAddr> {
    match ip {
        IpAddr::V4(address) => u32::from(address)
            .checked_sub(1)
            .map(|value| IpAddr::V4(Ipv4Addr::from(value))),
        IpAddr::V6(address) => u128::from(address)
            .checked_sub(1)
            .map(|value| IpAddr::V6(Ipv6Addr::from(value))),
    }
}

fn ip_after(ip: IpAddr) -> Option<IpAddr> {
    match ip {
        IpAddr::V4(address) => u32::from(address)
            .checked_add(1)
            .map(|value| IpAddr::V4(Ipv4Addr::from(value))),
        IpAddr::V6(address) => u128::from(address)
            .checked_add(1)
            .map(|value| IpAddr::V6(Ipv6Addr::from(value))),
    }
}

fn normalize(domain: &str) -> String {
    let domain = domain.strip_suffix('.').unwrap_or(domain);
    domain.to_ascii_lowercase()
}

fn domain_matches(matcher: &DomainRule, domain: &str) -> bool {
    let domain = normalize(domain);
    match matcher {
        DomainRule::Exact(pattern) => {
            let pattern = normalize(pattern);
            !pattern.is_empty() && domain == pattern
        }
        DomainRule::Suffix(pattern) => {
            let pattern = normalize(pattern);
            !pattern.is_empty()
                && (domain == pattern
                    || domain
                        .strip_suffix(&pattern)
                        .is_some_and(|prefix| prefix.ends_with('.')))
        }
        DomainRule::Keyword(keyword) => {
            let keyword = normalize(keyword);
            !keyword.is_empty() && domain.contains(&keyword)
        }
        DomainRule::Regex(regex) => regex::Regex::new(regex.pattern())
            .expect("compiled regex")
            .is_match(&domain),
    }
}

fn rule_matches(rule: &Rule, flow: &FlowMeta) -> bool {
    if !rule.domain.is_empty()
        && !flow.domain.as_deref().is_some_and(|domain| {
            rule.domain
                .iter()
                .any(|matcher| domain_matches(matcher, domain))
        })
    {
        return false;
    }
    if !rule.ip.is_empty() {
        let Some(ip) = flow.dst_ip else {
            return false;
        };
        if !rule.ip.iter().any(|matcher| {
            matcher.cidr.contains(&ip)
                && matcher
                    .port
                    .as_ref()
                    .is_none_or(|range| range.contains(&flow.dst_port))
        }) {
            return false;
        }
    }
    if let Some(range) = &rule.port
        && !range.contains(&flow.dst_port)
    {
        return false;
    }
    if let Some(network) = rule.network
        && network != flow.network
    {
        return false;
    }
    if let Some(uids) = &rule.app_uid
        && !flow.app_uid.is_some_and(|uid| uids.contains(&uid))
    {
        return false;
    }
    true
}

fn reference_match<'a>(rules: &'a [Rule], flow: &FlowMeta, default: &'a str) -> &'a str {
    rules
        .iter()
        .find(|rule| rule_matches(rule, flow))
        .map_or(default, |rule| rule.outbound_tag.as_str())
}

fn reference_match_opt<'a>(rules: &'a [Rule], flow: &FlowMeta) -> Option<&'a str> {
    rules
        .iter()
        .find(|rule| rule_matches(rule, flow))
        .map(|rule| rule.outbound_tag.as_str())
}

// --- geo-aware reference ----------------------------------------------------

/// [`rule_matches`] extended with the geo halves, resolved through the exact
/// per-category matchers (the oracle the merged index must agree with).
fn rule_matches_geo(rule: &Rule, flow: &FlowMeta, geo: &GeoData) -> bool {
    if !rule.domain.is_empty() || !rule.geo_domain.is_empty() {
        let Some(domain) = flow.domain.as_deref() else {
            return false;
        };
        let matched = rule
            .domain
            .iter()
            .any(|matcher| domain_matches(matcher, domain))
            || rule
                .geo_domain
                .iter()
                .any(|code| geo.geosite_match(domain, code));
        if !matched {
            return false;
        }
    }
    if !rule.ip.is_empty() || !rule.geo_ip.is_empty() {
        let Some(ip) = flow.dst_ip else {
            return false;
        };
        let matched = rule.ip.iter().any(|matcher| {
            matcher.cidr.contains(&ip)
                && matcher
                    .port
                    .as_ref()
                    .is_none_or(|range| range.contains(&flow.dst_port))
        }) || rule.geo_ip.iter().any(|code| geo.geoip_match(ip, code));
        if !matched {
            return false;
        }
    }
    if let Some(range) = &rule.port
        && !range.contains(&flow.dst_port)
    {
        return false;
    }
    if let Some(network) = rule.network
        && network != flow.network
    {
        return false;
    }
    if let Some(uids) = &rule.app_uid
        && !flow.app_uid.is_some_and(|uid| uids.contains(&uid))
    {
        return false;
    }
    true
}

fn reference_match_geo<'a>(
    rules: &'a [Rule],
    flow: &FlowMeta,
    geo: &GeoData,
    default: &'a str,
) -> &'a str {
    rules
        .iter()
        .find(|rule| rule_matches_geo(rule, flow, geo))
        .map_or(default, |rule| rule.outbound_tag.as_str())
}

// --- properties -------------------------------------------------------------

#[test]
fn router_indexed_match_agrees_with_linear_reference() {
    let mut rng = XorShift64::new(0x5EED_1234_ABCD_0001);
    for case in 0..2000 {
        let count = rng.below(10) as usize;
        let mut ips = Vec::new();
        let mut ports = Vec::new();
        let mut rules = Vec::new();
        for id in 0..count {
            rules.push(random_rule(&mut rng, id, &mut ips, &mut ports));
        }
        let table = RoutingTable::new(rules.clone(), "default", None);
        for _ in 0..20 {
            let flow = random_flow(&mut rng, &ips, &ports);
            assert_eq!(
                table.match_flow(&flow),
                reference_match(&rules, &flow, "default"),
                "case {case}: rules={rules:?} flow={flow:?}"
            );
            assert_eq!(
                table.match_flow_opt(&flow),
                reference_match_opt(&rules, &flow),
                "case {case}: rules={rules:?} flow={flow:?}"
            );
        }
    }
}

#[test]
fn router_overflow_path_agrees_with_linear_reference() {
    // More bare rules than the inline candidate buffer: the table must fall
    // back to a linear scan and still return the first match.
    let mut rng = XorShift64::new(0x0F10_0000_1234_5678);
    let mut rules = Vec::new();
    for id in 0..70u16 {
        let mut rule = empty_rule(&format!("r{id}"));
        rule.port = Some(id..=id.saturating_add(10));
        rules.push(rule);
    }
    let table = RoutingTable::new(rules.clone(), "default", None);
    for _ in 0..200 {
        let flow = FlowMeta {
            dst_port: rng.next() as u16,
            ..FlowMeta::default()
        };
        assert_eq!(
            table.match_flow(&flow),
            reference_match(&rules, &flow, "default"),
            "flow={flow:?}"
        );
    }
}

#[test]
fn router_cidr_boundaries_match_network_and_broadcast() {
    let mut rng = XorShift64::new(0xC1D2_0000_0000_0001);
    for case in 0..500 {
        let cidr = random_cidr(&mut rng);
        let description = cidr.to_string();
        let (start, end) = bounds(cidr.network(), cidr.prefix_len());
        let mut rule = empty_rule("ip");
        rule.ip.push(IpRule { cidr, port: None });
        let table = RoutingTable::new(vec![rule], "default", None);
        let route = |ip: IpAddr| {
            table.match_flow(&FlowMeta {
                dst_ip: Some(ip),
                ..FlowMeta::default()
            })
        };
        assert_eq!(route(start), "ip", "case {case}: network of {description}");
        assert_eq!(route(end), "ip", "case {case}: broadcast of {description}");
        if let Some(before) = ip_before(start) {
            assert_eq!(
                route(before),
                "default",
                "case {case}: one before {description}"
            );
        }
        if let Some(after) = ip_after(end) {
            assert_eq!(
                route(after),
                "default",
                "case {case}: one past {description}"
            );
        }
    }
}

#[test]
fn router_domain_suffix_exact_keyword_semantics() {
    let mut exact = empty_rule("exact");
    exact.domain = vec![DomainRule::Exact("example.com".into())];
    let mut suffix = empty_rule("suffix");
    suffix.domain = vec![DomainRule::Suffix("example.com".into())];
    let mut keyword = empty_rule("keyword");
    keyword.domain = vec![DomainRule::Keyword("ads".into())];
    let table = RoutingTable::new(vec![exact, suffix, keyword], "default", None);
    let route = |domain: &str| {
        table.match_flow(&FlowMeta {
            domain: Some(domain.into()),
            ..FlowMeta::default()
        })
    };
    assert_eq!(route("example.com"), "exact");
    assert_eq!(route("EXAMPLE.COM."), "exact");
    assert_eq!(route("a.example.com"), "suffix");
    assert_eq!(route("A.EXAMPLE.COM."), "suffix");
    assert_eq!(route("notexample.com"), "default");
    assert_eq!(route("example.com.evil"), "default");
    assert_eq!(route("my-ads.example.org"), "keyword");
    assert_eq!(route("MY-ADS.EXAMPLE.ORG."), "keyword");
    assert_eq!(route("other.org"), "default");
}

#[test]
fn router_port_range_endpoints_are_inclusive() {
    let mut rng = XorShift64::new(0x9012_3456_789A_BCDE);
    for case in 0..500 {
        let a = rng.next() as u16;
        let b = rng.next() as u16;
        let (low, high) = if a <= b { (a, b) } else { (b, a) };
        let mut rule = empty_rule("port");
        rule.port = Some(low..=high);
        let table = RoutingTable::new(vec![rule], "default", None);
        let route = |port: u16| {
            table.match_flow(&FlowMeta {
                dst_port: port,
                ..FlowMeta::default()
            })
        };
        assert_eq!(route(low), "port", "case {case}: low of {low}-{high}");
        assert_eq!(route(high), "port", "case {case}: high of {low}-{high}");
        if low > 0 {
            assert_eq!(route(low - 1), "default", "case {case}: below {low}-{high}");
        }
        if high < u16::MAX {
            assert_eq!(
                route(high + 1),
                "default",
                "case {case}: above {low}-{high}"
            );
        }
    }
}

#[test]
fn router_domain_matching_is_case_insensitive() {
    let mut rng = XorShift64::new(0xCA5E_0000_0000_0001);
    for case in 0..500 {
        let mut rules = Vec::new();
        for id in 0..rng.below(6) as usize {
            let mut rule = empty_rule(&format!("r{id}"));
            for _ in 0..rng.below(3) {
                rule.domain.push(random_domain_rule(&mut rng));
            }
            rules.push(rule);
        }
        let table = RoutingTable::new(rules, "default", None);
        let domain = rng.pick(DOMAINS).trim_end_matches('.').to_string();
        let route = |domain: String| {
            table.match_flow(&FlowMeta {
                domain: Some(domain),
                ..FlowMeta::default()
            })
        };
        let expected = route(domain.clone());
        assert_eq!(
            route(domain.to_ascii_uppercase()),
            expected,
            "case {case}: {domain:?}"
        );
        assert_eq!(
            route(format!("{domain}.")),
            expected,
            "case {case}: {domain:?} with trailing dot"
        );
    }
}

#[test]
fn router_empty_and_invalid_rules_never_panic() {
    let mut weird = empty_rule("weird");
    weird.domain = vec![
        DomainRule::Exact(String::new()),
        DomainRule::Suffix(".".into()),
        DomainRule::Keyword(String::new()),
        DomainRule::Suffix("example..com".into()),
        DomainRule::Exact("Example.COM.".into()),
    ];
    // Variables keep clippy's `reversed_empty_ranges` from rejecting the
    // intentionally inverted ranges at compile time.
    let (inverted_low, inverted_high) = (10u16, 5u16);
    weird.ip = vec![IpRule {
        cidr: "0.0.0.0/0".parse().expect("test CIDR"),
        port: Some(inverted_low..=inverted_high),
    }];
    weird.port = Some(5..=10);
    let mut inverted = empty_rule("inverted");
    inverted.port = Some(inverted_low..=inverted_high);
    let empty = empty_rule("empty");
    let table = RoutingTable::new(vec![weird, inverted, empty], "default", None);
    let flows = [
        FlowMeta::default(),
        FlowMeta {
            domain: Some(String::new()),
            ..FlowMeta::default()
        },
        FlowMeta {
            domain: Some("EXAMPLE.COM.".into()),
            dst_ip: Some("0.0.0.0".parse().expect("test IP")),
            dst_port: 7,
            ..FlowMeta::default()
        },
        FlowMeta {
            domain: Some("example..com".into()),
            dst_ip: Some("255.255.255.255".parse().expect("test IP")),
            dst_port: 0,
            ..FlowMeta::default()
        },
    ];
    for flow in flows {
        let _ = table.match_flow(&flow);
        let _ = table.match_flow_opt(&flow);
    }
    let empty_table = RoutingTable::new(Vec::new(), "default", None);
    assert_eq!(empty_table.match_flow(&FlowMeta::default()), "default");
    assert_eq!(empty_table.match_flow_opt(&FlowMeta::default()), None);
}

/// Real v2fly `.dat` excerpts, the same fixtures `routing.rs` unit tests use.
const GEOSITE_DAT: &[u8] = include_bytes!("data/geo/geosite.dat");
const GEOIP_DAT: &[u8] = include_bytes!("data/geo/geoip.dat");

/// The geo half goes through the merged category index and a hash-set
/// shortcut; the reference runs the exact per-category matchers. Same flow,
/// same rules: the answers must be identical, including OR/AND mixes,
/// attribute codes, reversed GeoIP codes and missing categories.
#[test]
fn router_geo_match_agrees_with_linear_reference() {
    let mut geo = GeoData::new();
    geo.load_geosite(GEOSITE_DAT).expect("geosite fixture");
    geo.load_geoip(GEOIP_DAT).expect("geoip fixture");
    let site_codes = [
        "NODEJS",
        "SECTIGO",
        "SECTIGO@cn",
        "BOOTSTRAP",
        "CATEGORY-CONTAINER",
        "MISSING",
        "nodejs",
    ];
    let ip_codes = ["PRIVATE", "AD", "!PRIVATE", "MISSING"];
    let domains = [
        "nodejs.org",
        "a.nodejs.org",
        "bootstrapcdn.com",
        "oemssl.cn",
        "sectigo.com",
        "123.dkr.ecr.us-east-1.amazonaws.com",
        "example.com",
        "my-ads.example",
        "MIXED.Case.Org",
        "x.nodejs.org.",
    ];
    let mut rng = XorShift64::new(0x6E0_1234_5678_9ABC);
    for case in 0..400 {
        let count = rng.below(8) as usize;
        let mut ips = Vec::new();
        let mut ports = Vec::new();
        let mut rules = Vec::new();
        for id in 0..count {
            let mut rule = random_rule(&mut rng, id, &mut ips, &mut ports);
            if rng.bool() {
                let code = *rng.pick(&site_codes);
                rule.geo_domain.push(code.to_string());
            }
            if rng.bool() {
                let code = *rng.pick(&ip_codes);
                rule.geo_ip.push(code.to_string());
            }
            rules.push(rule);
        }
        let table = RoutingTable::new(rules.clone(), "default", Some(geo.clone()));
        for _ in 0..20 {
            let domain = if rng.bool() {
                Some((*rng.pick(&domains)).to_string())
            } else {
                None
            };
            let dst_ip = if rng.below(4) == 0 {
                None
            } else {
                Some(random_ip(&mut rng))
            };
            let flow = FlowMeta {
                domain,
                dst_ip,
                dst_port: rng.next() as u16,
                network: if rng.bool() {
                    Network::Tcp
                } else {
                    Network::Udp
                },
                app_uid: if rng.below(3) == 0 {
                    None
                } else {
                    Some(rng.below(4) as u32)
                },
                protocol: None,
            };
            assert_eq!(
                table.match_flow(&flow),
                reference_match_geo(&rules, &flow, &geo, "default"),
                "case {case}: rules={rules:?} flow={flow:?}"
            );
        }
    }
}
