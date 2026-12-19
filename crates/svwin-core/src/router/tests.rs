//! Tests of the outbound registry and the flow router.

use std::future::Future;
use std::net::Ipv4Addr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use svwin_proto::config::{
    OutboundConfig, RoutingConfig, RoutingRuleConfig, SecretString, parse_config,
};
use svwin_proto::vless::VlessAddress;

use super::{OutboundSet, OutboundSetError, Router, RouterError};
use crate::outbound::{
    BoxedStream, NoopProtector, Outbound, OutboundError, SharedProtector, Target,
};
use crate::routing::{FlowMeta, Network, RoutingTable, Rule};

fn noop() -> SharedProtector {
    Arc::new(NoopProtector)
}

fn flow(ip: &str, port: u16) -> FlowMeta {
    FlowMeta {
        domain: None,
        dst_ip: Some(ip.parse().expect("test IP")),
        dst_port: port,
        network: Network::Tcp,
        app_uid: None,
        protocol: None,
    }
}

fn target() -> Target {
    Target {
        address: VlessAddress::Ipv4(Ipv4Addr::LOCALHOST),
        port: 80,
    }
}

fn rule(outbound_tag: &str) -> RoutingRuleConfig {
    RoutingRuleConfig {
        outbound_tag: outbound_tag.to_string(),
        ..RoutingRuleConfig::default()
    }
}

/// Outbound that counts connects and then refuses them.
#[derive(Default)]
struct CountingOutbound {
    connects: AtomicUsize,
}

impl Outbound for CountingOutbound {
    fn connect<'a>(
        &'a self,
        _target: Target,
    ) -> Pin<Box<dyn Future<Output = Result<BoxedStream, OutboundError>> + Send + 'a>> {
        Box::pin(async move {
            self.connects.fetch_add(1, Ordering::SeqCst);
            Err(OutboundError::Blocked)
        })
    }
}

/// Outbound that counts rebinds (T225 dedup check).
#[derive(Default)]
struct RebindCountingOutbound {
    rebinds: AtomicUsize,
}

impl Outbound for RebindCountingOutbound {
    fn connect<'a>(
        &'a self,
        _target: Target,
    ) -> Pin<Box<dyn Future<Output = Result<BoxedStream, OutboundError>> + Send + 'a>> {
        Box::pin(async { Err(OutboundError::Blocked) })
    }

    fn rebind(&self) -> crate::outbound::RebindStats {
        self.rebinds.fetch_add(1, Ordering::SeqCst);
        crate::outbound::RebindStats {
            tunnels_dropped: 3,
            pools_cleared: 1,
            ..Default::default()
        }
    }
}

/// T225: the same outbound under two tags is rebound once, not twice.
#[test]
fn router_rebind_deduplicates_shared_outbounds() {
    let shared: Arc<dyn Outbound> = Arc::new(RebindCountingOutbound::default());
    let mut set = OutboundSet::default();
    set.insert("a", Arc::clone(&shared)).expect("insert a");
    set.insert("b", Arc::clone(&shared)).expect("insert b");
    let router = Router::from_parts(set, RoutingTable::new(Vec::new(), "a", None));

    let stats = router.rebind();
    assert_eq!(stats.tunnels_dropped, 3, "counted once: {stats:?}");
    assert_eq!(stats.pools_cleared, 1);
}

#[test]
fn builds_direct_and_block_outbounds() {
    let set = OutboundSet::from_configs(&[OutboundConfig::Direct, OutboundConfig::Block], noop())
        .expect("set");
    assert_eq!(set.default_tag(), "direct");
    assert!(set.get("direct").is_some());
    assert!(set.get("block").is_some());
    assert!(set.get("missing").is_none());
}

#[test]
fn empty_outbound_list_is_an_error() {
    let error = OutboundSet::from_configs(&[], noop()).expect_err("empty list");
    assert!(
        matches!(error, OutboundSetError::Empty),
        "unexpected: {error:?}"
    );
}

#[test]
fn duplicate_tags_are_rejected() {
    let error =
        OutboundSet::from_configs(&[OutboundConfig::Direct, OutboundConfig::Direct], noop())
            .expect_err("duplicate");
    match error {
        OutboundSetError::DuplicateTag(tag) => assert_eq!(tag, "direct"),
        other => panic!("unexpected: {other:?}"),
    }
}

#[test]
fn unsupported_outbound_is_an_error_in_strict_mode() {
    let parsed = parse_config(
        r#"{"api_version":1,"outbounds":[{"protocol":"wireguard","settings":{"secretKey":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","peers":[{"publicKey":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","endpoint":"127.0.0.1:51820","allowedIPs":["0.0.0.0/0"]}]}}]}"#,
    )
    .expect("config parses");
    let error = OutboundSet::from_configs_strict(&parsed.config.outbounds, noop())
        .expect_err("wireguard is not built");
    assert!(
        matches!(error, OutboundSetError::Outbound { .. }),
        "unexpected: {error:?}"
    );
}

/// A protocol the factory refuses, for skip tests.
fn broken_outbound(tag: &str) -> OutboundConfig {
    OutboundConfig::WireGuard {
        tag: tag.to_string(),
        private_key: SecretString::new("key"),
        peers: Vec::new(),
        mtu: 1420,
    }
}

#[test]
fn broken_outbounds_are_skipped_and_the_rest_builds() {
    let configs = [
        OutboundConfig::Direct,
        broken_outbound("wg"),
        OutboundConfig::Block,
    ];
    let report = OutboundSet::from_configs_with_report(&configs, noop()).expect("two build");
    assert_eq!(report.set.default_tag(), "direct");
    assert!(report.set.get("block").is_some());
    assert!(report.set.get("wg").is_none());
    assert_eq!(report.skipped.len(), 1);
    assert_eq!(report.skipped[0].tag, "wg");
    assert!(
        report.skipped[0].reason.contains("wireguard"),
        "{}",
        report.skipped[0].reason
    );
}

#[test]
fn all_outbounds_broken_is_a_clear_error() {
    let error = OutboundSet::from_configs(&[broken_outbound("a"), broken_outbound("b")], noop())
        .expect_err("nothing builds");
    match error {
        OutboundSetError::NoWorkingOutbounds { skipped, first } => {
            assert_eq!(skipped, 2);
            assert!(first.starts_with("a: "), "{first}");
        }
        other => panic!("unexpected: {other:?}"),
    }
}

#[test]
fn strict_assembly_fails_on_the_first_broken_outbound() {
    let configs = [OutboundConfig::Direct, broken_outbound("wg")];
    let error =
        OutboundSet::from_configs_strict(&configs, noop()).expect_err("strict assembly fails");
    assert!(
        matches!(error, OutboundSetError::Outbound { ref tag, .. } if tag == "wg"),
        "unexpected: {error:?}"
    );
}

#[test]
fn routing_rule_to_a_skipped_outbound_is_rewritten_to_direct() {
    let routing = RoutingConfig {
        rules: vec![RoutingRuleConfig {
            ip: vec!["10.0.0.0/8".to_string()],
            ..rule("wg")
        }],
        ..RoutingConfig::default()
    };
    let router = Router::new(
        &[OutboundConfig::Direct, broken_outbound("wg")],
        &routing,
        noop(),
    )
    .expect("a skipped tag must not fail the router");
    assert_eq!(router.table.match_flow(&flow("10.1.2.3", 80)), "direct");
}

#[test]
fn reality_outbound_without_server_name_uses_the_endpoint() {
    // Xray falls back to the endpoint address when realitySettings.serverName
    // is absent, so such an entry must build instead of being skipped.
    let parsed = parse_config(
        r#"{"api_version":1,"outbounds":[
            {"tag":"good","protocol":"freedom"},
            {"tag":"no-sni","protocol":"vless","settings":{"vnext":[{"address":"127.0.0.1","port":443,"users":[{"id":"b831381d-6324-4d53-ad4f-8cda48b30811"}]}]},"streamSettings":{"network":"tcp","security":"reality","realitySettings":{"publicKey":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8","shortId":"0123","fingerprint":"chrome"}}},
            {"tag":"good2","protocol":"blackhole"}]}"#,
    )
    .expect("REALITY serverName is optional, like in Xray");
    let report = OutboundSet::from_configs_with_report(&parsed.config.outbounds, noop())
        .expect("all three outbounds build");
    assert!(report.set.get("direct").is_some());
    assert!(report.set.get("block").is_some());
    assert!(report.set.get("no-sni").is_some());
    assert!(report.skipped.is_empty(), "{:?}", report.skipped);
}

#[test]
fn strict_router_rejects_a_broken_outbound() {
    let error = Router::new_strict(
        &[OutboundConfig::Direct, broken_outbound("wg")],
        &RoutingConfig::default(),
        noop(),
    )
    .expect_err("strict router");
    assert!(
        matches!(
            error,
            RouterError::Outbounds(OutboundSetError::Outbound { .. })
        ),
        "unexpected: {error:?}"
    );
}

#[test]
fn port_rule_selects_block() {
    let routing = RoutingConfig {
        rules: vec![RoutingRuleConfig {
            port: Some("443".to_string()),
            ..rule("block")
        }],
        ..RoutingConfig::default()
    };
    let router = Router::new(
        &[OutboundConfig::Direct, OutboundConfig::Block],
        &routing,
        noop(),
    )
    .expect("router");
    assert_eq!(router.table.match_flow(&flow("192.0.2.1", 443)), "block");
    assert_eq!(router.table.match_flow(&flow("192.0.2.1", 80)), "direct");
}

#[test]
fn ip_rule_selects_direct() {
    let routing = RoutingConfig {
        rules: vec![RoutingRuleConfig {
            ip: vec!["10.0.0.0/8".to_string()],
            ..rule("direct")
        }],
        ..RoutingConfig::default()
    };
    // Block is first, so the default route is block: only the IP rule can
    // select direct.
    let router = Router::new(
        &[OutboundConfig::Block, OutboundConfig::Direct],
        &routing,
        noop(),
    )
    .expect("router");
    assert_eq!(router.table.match_flow(&flow("10.1.2.3", 80)), "direct");
    assert_eq!(router.table.match_flow(&flow("192.0.2.1", 80)), "block");
}

#[test]
fn no_rule_match_uses_first_outbound() {
    let router = Router::new(
        &[OutboundConfig::Block, OutboundConfig::Direct],
        &RoutingConfig::default(),
        noop(),
    )
    .expect("router");
    assert_eq!(router.table.match_flow(&flow("192.0.2.1", 80)), "block");
}

#[test]
fn empty_routing_uses_default() {
    let router = Router::new(
        &[OutboundConfig::Direct, OutboundConfig::Block],
        &RoutingConfig::default(),
        noop(),
    )
    .expect("router");
    assert_eq!(router.table.match_flow(&flow("10.0.0.1", 443)), "direct");
    assert_eq!(router.table.default_tag, "direct");
}

#[test]
fn routing_rules_are_built_from_raw_json() {
    let parsed = parse_config(
        r#"{
            "api_version": 1,
            "outbounds": [
                {"tag": "proxy", "protocol": "freedom"},
                {"tag": "block", "protocol": "blackhole"}
            ],
            "routing": {"rules": [
                {"domain": ["full:example.com"], "port": "443", "network": "tcp", "outboundTag": "block"}
            ]}
        }"#,
    )
    .expect("config");
    let router =
        Router::new(&parsed.config.outbounds, &parsed.config.routing, noop()).expect("router");
    assert_eq!(router.table.rules.len(), 1);
    let rule = &router.table.rules[0];
    assert_eq!(rule.outbound_tag, "block");
    assert_eq!(rule.port, Some(443..=443));
    assert_eq!(rule.network, Some(Network::Tcp));
    assert_eq!(rule.domain.len(), 1);
    assert_eq!(
        router.table.match_flow(&FlowMeta {
            domain: Some("example.com".to_string()),
            dst_port: 443,
            ..FlowMeta::default()
        }),
        "block"
    );
}

#[test]
fn protocol_only_rule_never_becomes_a_catch_all() {
    // Xray matches `protocol` on the sniffed application protocol. The rule
    // is kept, but a flow without a sniffed protocol must not match it: a
    // protocol-only rule would otherwise block every flow.
    let parsed = parse_config(
        r#"{
            "api_version": 1,
            "outbounds": [
                {"tag": "proxy", "protocol": "freedom"},
                {"tag": "block", "protocol": "blackhole"}
            ],
            "routing": {"rules": [
                {"protocol": ["bittorrent"], "outboundTag": "block"}
            ]}
        }"#,
    )
    .expect("config");
    let router =
        Router::new(&parsed.config.outbounds, &parsed.config.routing, noop()).expect("router");
    assert_eq!(router.table.rules.len(), 1, "the rule is kept");
    assert_eq!(
        router.table.match_flow(&flow("10.0.0.1", 443)),
        "direct",
        "a flow without a protocol does not match the rule"
    );
    let bittorrent = FlowMeta {
        dst_ip: Some("10.0.0.1".parse().expect("ip")),
        dst_port: 9,
        protocol: Some("bittorrent".to_string()),
        ..FlowMeta::default()
    };
    assert_eq!(router.table.match_flow(&bittorrent), "block");
    // Xray's prefix semantics: `http` covers `http1`/`http2`.
    let http_rule = Router::new(
        &parsed.config.outbounds,
        &RoutingConfig {
            rules: vec![RoutingRuleConfig {
                protocol: vec!["http".to_string()],
                ..rule("block")
            }],
            ..RoutingConfig::default()
        },
        noop(),
    )
    .expect("router");
    for name in ["http1", "http2"] {
        let http = FlowMeta {
            dst_ip: Some("10.0.0.1".parse().expect("ip")),
            protocol: Some(name.to_string()),
            ..FlowMeta::default()
        };
        assert_eq!(http_rule.table.match_flow(&http), "block", "{name}");
    }
    let tls = FlowMeta {
        dst_ip: Some("10.0.0.1".parse().expect("ip")),
        protocol: Some("tls".to_string()),
        ..FlowMeta::default()
    };
    assert_eq!(http_rule.table.match_flow(&tls), "direct");
}

#[test]
fn regexp_domain_matcher_is_honored() {
    let routing = RoutingConfig {
        rules: vec![RoutingRuleConfig {
            domain: vec![r"regexp:^(.+\.)?wb\.ru$".to_string()],
            ..rule("block")
        }],
        ..RoutingConfig::default()
    };
    let router = Router::new(
        &[OutboundConfig::Direct, OutboundConfig::Block],
        &routing,
        noop(),
    )
    .expect("router");
    let domain = |name: &str| FlowMeta {
        domain: Some(name.to_string()),
        dst_port: 443,
        ..FlowMeta::default()
    };
    assert_eq!(router.table.match_flow(&domain("www.wb.ru")), "block");
    assert_eq!(router.table.match_flow(&domain("wb.ru")), "block");
    assert_eq!(router.table.match_flow(&domain("notwb.ru")), "direct");
}

#[test]
fn port_ranges_and_network_are_compiled() {
    let routing = RoutingConfig {
        rules: vec![RoutingRuleConfig {
            port: Some("1000-2000".to_string()),
            network: Some("tcp".to_string()),
            ..rule("block")
        }],
        ..RoutingConfig::default()
    };
    let router = Router::new(
        &[OutboundConfig::Direct, OutboundConfig::Block],
        &routing,
        noop(),
    )
    .expect("router");
    assert_eq!(router.table.match_flow(&flow("192.0.2.1", 1500)), "block");
    assert_eq!(router.table.match_flow(&flow("192.0.2.1", 2500)), "direct");
    assert_eq!(
        router.table.match_flow(&FlowMeta {
            network: Network::Udp,
            ..flow("192.0.2.1", 1500)
        }),
        "direct"
    );
}

#[test]
fn multi_port_rule_expands_into_one_rule_per_range() {
    let routing = RoutingConfig {
        rules: vec![RoutingRuleConfig {
            port: Some("80,443".to_string()),
            ..rule("block")
        }],
        ..RoutingConfig::default()
    };
    let router = Router::new(
        &[OutboundConfig::Direct, OutboundConfig::Block],
        &routing,
        noop(),
    )
    .expect("router");
    assert_eq!(router.table.rules.len(), 2);
    assert_eq!(router.table.match_flow(&flow("192.0.2.1", 80)), "block");
    assert_eq!(router.table.match_flow(&flow("192.0.2.1", 443)), "block");
    assert_eq!(router.table.match_flow(&flow("192.0.2.1", 8080)), "direct");
}

#[test]
fn unknown_rule_tag_is_an_error() {
    let routing = RoutingConfig {
        rules: vec![rule("missing")],
        ..RoutingConfig::default()
    };
    let error = Router::new(&[OutboundConfig::Direct], &routing, noop()).expect_err("dangling tag");
    assert!(
        matches!(error, RouterError::UnknownOutbound { rule: 0, .. }),
        "unexpected: {error:?}"
    );
}

#[test]
fn unsupported_matcher_is_an_error() {
    let routing = RoutingConfig {
        rules: vec![RoutingRuleConfig {
            domain: vec!["ext:cn@foo".to_string()],
            ..rule("direct")
        }],
        ..RoutingConfig::default()
    };
    let error = Router::new(&[OutboundConfig::Direct], &routing, noop())
        .expect_err("ext: needs an external geosite file");
    assert!(
        matches!(error, RouterError::Rule { rule: 0, .. }),
        "unexpected: {error:?}"
    );
}

#[tokio::test]
async fn connections_are_split_between_outbounds() {
    let direct = Arc::new(CountingOutbound::default());
    let block = Arc::new(CountingOutbound::default());
    let mut set = OutboundSet::default();
    set.insert("direct", direct.clone()).expect("insert direct");
    set.insert("block", block.clone()).expect("insert block");
    let table = RoutingTable::new(
        vec![Rule {
            domain: Vec::new(),
            ip: Vec::new(),
            geo_domain: Vec::new(),
            geo_ip: Vec::new(),
            protocol: Vec::new(),
            port: Some(443..=443),
            network: None,
            app_uid: None,
            outbound_tag: "block".to_string(),
        }],
        "direct",
        None,
    );
    let router = Router::from_parts(set, table);

    for port in [443, 443, 80] {
        let _ = router
            .select(&flow("192.0.2.1", port))
            .connect(target())
            .await;
    }

    assert_eq!(direct.connects.load(Ordering::SeqCst), 1);
    assert_eq!(block.connects.load(Ordering::SeqCst), 2);
}

fn ip_rule(tag: &str, cidr: &str) -> Rule {
    Rule {
        domain: Vec::new(),
        ip: vec![crate::routing::IpRule {
            cidr: cidr.parse().expect("test CIDR"),
            port: None,
        }],
        geo_domain: Vec::new(),
        geo_ip: Vec::new(),
        protocol: Vec::new(),
        port: None,
        network: None,
        app_uid: None,
        outbound_tag: tag.to_string(),
    }
}

fn domain_rule(tag: &str, domain: &str) -> Rule {
    let mut rule = ip_rule(tag, "192.0.2.0/24");
    rule.ip.clear();
    rule.domain = vec![crate::routing::DomainRule::Suffix(domain.to_string())];
    rule
}

fn flow_without_domain(ip: &str) -> FlowMeta {
    FlowMeta {
        domain: None,
        dst_ip: Some(ip.parse().expect("test IP")),
        dst_port: 443,
        network: Network::Tcp,
        app_uid: None,
        protocol: None,
    }
}

fn domain_flow(domain: &str, ip: Option<&str>) -> FlowMeta {
    FlowMeta {
        domain: Some(domain.to_string()),
        dst_ip: ip.map(|ip| ip.parse().expect("test IP")),
        dst_port: 443,
        network: Network::Tcp,
        app_uid: None,
        protocol: None,
    }
}

/// Router with an IP rule for `block` before a domain rule for `proxy`.
#[allow(clippy::type_complexity)]
fn strategy_router(
    strategy: crate::routing::DomainStrategy,
) -> (
    Router,
    Arc<dyn Outbound>,
    Arc<dyn Outbound>,
    Arc<dyn Outbound>,
) {
    let direct: Arc<dyn Outbound> = Arc::new(CountingOutbound::default());
    let block: Arc<dyn Outbound> = Arc::new(CountingOutbound::default());
    let proxy: Arc<dyn Outbound> = Arc::new(CountingOutbound::default());
    let mut set = OutboundSet::default();
    set.insert("direct", direct.clone()).expect("direct");
    set.insert("block", block.clone()).expect("block");
    set.insert("proxy", proxy.clone()).expect("proxy");
    let table = RoutingTable::new(
        vec![
            ip_rule("block", "10.0.0.0/8"),
            domain_rule("proxy", "example.com"),
        ],
        "direct",
        None,
    );
    (
        Router::from_parts_with_strategy(set, table, strategy),
        direct,
        block,
        proxy,
    )
}

#[test]
fn as_is_ignores_the_ip_after_a_domain_override() {
    // Xray oracle: with destOverride the target becomes the domain, so an IP
    // rule does not match unless the strategy resolves it.
    let (router, _, block, proxy) = strategy_router(crate::routing::DomainStrategy::AsIs);
    let flow = domain_flow("example.com", Some("10.1.2.3"));
    assert!(Arc::ptr_eq(&router.select(&flow), &proxy));
    // A flow without a domain still matches the IP rule.
    let flow = flow_without_domain("10.1.2.3");
    assert!(Arc::ptr_eq(&router.select(&flow), &block));
}

#[test]
fn ip_if_non_match_defers_ip_rules_to_the_second_pass() {
    let (router, _, block, proxy) = strategy_router(crate::routing::DomainStrategy::IpIfNonMatch);
    // The domain rule wins in the first pass, before the IP rule is tried.
    let flow = domain_flow("example.com", Some("10.1.2.3"));
    assert!(Arc::ptr_eq(&router.select(&flow), &proxy));
    // A name no domain rule knows is retried with its address.
    let flow = domain_flow("other.example.org", Some("10.1.2.3"));
    assert!(Arc::ptr_eq(&router.select(&flow), &block));
}

#[test]
fn ip_on_demand_uses_a_known_address_in_the_first_pass() {
    let (router, _, block, _) = strategy_router(crate::routing::DomainStrategy::IpOnDemand);
    let flow = domain_flow("example.com", Some("10.1.2.3"));
    assert!(Arc::ptr_eq(&router.select(&flow), &block));
}

#[test]
fn needs_resolution_only_without_an_address() {
    let (router, _, block, _) = strategy_router(crate::routing::DomainStrategy::IpIfNonMatch);
    assert!(router.needs_resolution(&domain_flow("other.example.org", None)));
    assert!(!router.needs_resolution(&domain_flow("other.example.org", Some("10.1.2.3"))));
    // A domain rule already matches: resolving cannot change the route.
    assert!(!router.needs_resolution(&domain_flow("example.com", None)));
    let resolved = router.select_with_ip(
        &domain_flow("other.example.org", None),
        Some("10.1.2.3".parse().expect("ip")),
    );
    assert!(Arc::ptr_eq(&resolved, &block));
}

#[test]
fn domain_strategy_comes_from_the_config() {
    let config = RoutingConfig {
        rules: Vec::new(),
        domain_strategy: Some("IPIfNonMatch".into()),
    };
    let router = Router::new(&[OutboundConfig::Direct], &config, noop()).expect("router");
    assert_eq!(
        router.domain_strategy(),
        crate::routing::DomainStrategy::IpIfNonMatch
    );
    let config = RoutingConfig {
        rules: Vec::new(),
        domain_strategy: Some("IPOnDemand".into()),
    };
    let router = Router::new(&[OutboundConfig::Direct], &config, noop()).expect("router");
    assert_eq!(
        router.domain_strategy(),
        crate::routing::DomainStrategy::IpOnDemand
    );
}

#[test]
fn replace_outbound_keeps_routing_table_working() {
    let config = RoutingConfig {
        rules: vec![rule("proxy")],
        domain_strategy: None,
    };
    let outbounds = [
        OutboundConfig::Direct,
        parse_config(
            r#"{"api_version":1,"outbounds":[
                {"tag":"proxy","protocol":"vless","settings":{"vnext":[{
                    "address":"127.0.0.1","port":443,
                    "users":[{"id":"b831381d-6324-4d53-ad4f-8cda48b30811"}]}]}}]}"#,
        )
        .expect("config")
        .config
        .outbounds[0]
            .clone(),
    ];
    let mut router = Router::new(&outbounds, &config, noop()).expect("router");
    assert_eq!(router.default_tag(), "direct");
    let original = router.outbound("proxy").expect("proxy");
    let replacement: Arc<dyn Outbound> = Arc::new(CountingOutbound::default());
    assert!(router.replace_outbound("proxy", Arc::clone(&replacement)));
    assert!(!router.replace_outbound("missing", Arc::clone(&replacement)));
    assert!(Arc::ptr_eq(
        &router.outbound("proxy").expect("proxy"),
        &replacement
    ));
    assert!(!Arc::ptr_eq(&original, &replacement));
    // The rule still routes to the proxy tag, now the replacement.
    assert!(Arc::ptr_eq(
        &router.select(&flow("10.0.0.1", 80)),
        &replacement
    ));
}

/// Writes the shared v2fly geosite fixture to a temp file and returns the
/// path (the router tests sit one directory deeper than routing's).
fn temp_geosite(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("svwin-router-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let path = dir.join("geosite.dat");
    std::fs::write(&path, include_bytes!("../../tests/data/geo/geosite.dat")).expect("fixture");
    path
}

#[test]
fn deferred_geo_preload_builds_now_and_matches_after_join() {
    use crate::routing::{GeoData, GeoPreloadOutcome};
    use svwin_transport::pacing::PacingMode;

    let path = temp_geosite("deferred");
    let geo = GeoData::from_paths(None, Some(path.clone()));
    let routing = RoutingConfig {
        rules: vec![RoutingRuleConfig {
            domain: vec!["geosite:NODEJS".to_string()],
            ..rule("direct")
        }],
        ..RoutingConfig::default()
    };
    let (router, handle) = Router::new_with_pacing_and_preconnect_deferred_geo(
        &[OutboundConfig::Block, OutboundConfig::Direct],
        &routing,
        noop(),
        Some(geo),
        PacingMode::Auto,
        svwin_proto::config::PreconnectMode::Auto,
    )
    .expect("deferred build must not fail on geo");
    let handle = handle.expect("deferred preload handle");
    assert_eq!(handle.join(), GeoPreloadOutcome::Completed);
    let meta = FlowMeta {
        domain: Some("nodejs.org".to_string()),
        ..flow("192.0.2.1", 443)
    };
    assert_eq!(router.table.match_flow(&meta), "direct");
    std::fs::remove_dir_all(path.parent().expect("temp dir")).expect("cleanup");
}

#[test]
fn deferred_geo_preload_still_rejects_an_unknown_category_at_build() {
    use crate::routing::GeoData;
    use svwin_transport::pacing::PacingMode;

    let path = temp_geosite("deferred-broken");
    let geo = GeoData::from_paths(None, Some(path.clone()));
    let routing = RoutingConfig {
        rules: vec![RoutingRuleConfig {
            domain: vec!["geosite:NO-SUCH-CATEGORY".to_string()],
            ..rule("direct")
        }],
        ..RoutingConfig::default()
    };
    // Validation against the index is synchronous (T228): a typo fails the
    // build exactly like the eager preload, only the decode is deferred.
    let error = Router::new_with_pacing_and_preconnect_deferred_geo(
        &[OutboundConfig::Block, OutboundConfig::Direct],
        &routing,
        noop(),
        Some(geo),
        PacingMode::Auto,
        svwin_proto::config::PreconnectMode::Auto,
    )
    .expect_err("unknown category must fail the build");
    assert!(
        error.to_string().contains("NO-SUCH-CATEGORY"),
        "unexpected error: {error}"
    );
    std::fs::remove_dir_all(path.parent().expect("temp dir")).expect("cleanup");
}
