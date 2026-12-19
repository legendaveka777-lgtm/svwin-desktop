//! Host tests for Clash/Mihomo YAML and mixed payload shapes (no network).

use serde_json::json;
use svwin_subscription::{Subscription, SubscriptionError, parse_subscription};

fn parse(body: &str) -> Result<Subscription, SubscriptionError> {
    parse_subscription(body.as_bytes(), &[])
}

fn parse_with_headers(
    body: &str,
    headers: &[(&str, &str)],
) -> Result<Subscription, SubscriptionError> {
    let headers: Vec<(String, String)> = headers
        .iter()
        .map(|(name, value)| ((*name).to_string(), (*value).to_string()))
        .collect();
    parse_subscription(body.as_bytes(), &headers)
}

const CORE_TYPES: &str = r#"
proxies:
  - name: ss-1
    type: ss
    server: ss.example
    port: 8388
    cipher: aes-256-gcm
    password: ss-pass
  - name: vmess-1
    type: vmess
    server: vm.example
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    alterId: 0
    cipher: auto
    tls: true
    servername: vm.example
    network: ws
    ws-opts:
      path: /ws
      headers:
        Host: cdn.example
  - name: vless-1
    type: vless
    server: vl.example
    port: 443
    uuid: 22222222-2222-2222-2222-222222222222
    tls: true
    servername: vl.example
    network: grpc
    grpc-opts:
      grpc-service-name: svc
  - name: trojan-1
    type: trojan
    server: tr.example
    port: 8443
    password: tr-pass
    sni: tr.example
    skip-cert-verify: true
  - name: hy2-1
    type: hysteria2
    server: hy.example
    port: 443
    password: hy-pass
    sni: hy.example
    obfs: salamander
    obfs-password: obfs-pass
"#;

#[test]
fn clash_yaml_converts_core_proxy_types() {
    let subscription = parse(CORE_TYPES).expect("clash yaml");
    let items = &subscription.items;
    assert_eq!(items.len(), 5);
    assert_eq!(
        items
            .iter()
            .map(|item| item.name.as_deref().unwrap_or_default())
            .collect::<Vec<_>>(),
        ["ss-1", "vmess-1", "vless-1", "trojan-1", "hy2-1"]
    );

    let ss = &items[0].raw;
    assert_eq!(ss["protocol"], json!("shadowsocks"));
    assert_eq!(ss["tag"], json!("ss-1"));
    assert_eq!(ss["settings"]["servers"][0]["address"], json!("ss.example"));
    assert_eq!(ss["settings"]["servers"][0]["port"], json!(8388));
    assert_eq!(ss["settings"]["servers"][0]["method"], json!("aes-256-gcm"));

    let vmess = &items[1].raw;
    assert_eq!(vmess["protocol"], json!("vmess"));
    assert_eq!(
        vmess["settings"]["vnext"][0]["address"],
        json!("vm.example")
    );
    assert_eq!(
        vmess["settings"]["vnext"][0]["users"][0]["id"],
        json!("11111111-1111-1111-1111-111111111111")
    );
    assert_eq!(vmess["streamSettings"]["network"], json!("ws"));
    assert_eq!(vmess["streamSettings"]["wsSettings"]["path"], json!("/ws"));
    assert_eq!(
        vmess["streamSettings"]["wsSettings"]["headers"]["Host"],
        json!("cdn.example")
    );
    assert_eq!(
        vmess["streamSettings"]["tlsSettings"]["serverName"],
        json!("vm.example")
    );

    let vless = &items[2].raw;
    assert_eq!(vless["protocol"], json!("vless"));
    assert_eq!(vless["streamSettings"]["network"], json!("grpc"));
    assert_eq!(
        vless["streamSettings"]["grpcSettings"]["serviceName"],
        json!("svc")
    );
    assert_eq!(
        vless["settings"]["vnext"][0]["users"][0]["encryption"],
        json!("none")
    );

    let trojan = &items[3].raw;
    assert_eq!(trojan["protocol"], json!("trojan"));
    assert_eq!(
        trojan["streamSettings"]["tlsSettings"]["allowInsecure"],
        json!(true)
    );
    assert_eq!(
        trojan["streamSettings"]["tlsSettings"]["serverName"],
        json!("tr.example")
    );

    let hy2 = &items[4].raw;
    assert_eq!(hy2["protocol"], json!("hysteria2"));
    assert_eq!(hy2["settings"]["password"], json!("hy-pass"));
    assert_eq!(hy2["settings"]["obfs"], json!("salamander"));
    assert_eq!(hy2["settings"]["obfs-password"], json!("obfs-pass"));
    assert_eq!(
        hy2["streamSettings"]["tlsSettings"]["serverName"],
        json!("hy.example")
    );
}

#[test]
fn clash_yaml_resolves_anchors_and_aliases() {
    let body = r#"
proxies:
  - &shared
    name: a
    type: trojan
    server: shared.example
    port: 443
    password: p
  - *shared
  - name: b
    type: trojan
    server: shared.example
    port: 8443
    password: q
"#;
    let subscription = parse(body).expect("anchors resolve");
    assert_eq!(subscription.items.len(), 3);
    for item in &subscription.items {
        assert_eq!(
            item.raw["settings"]["servers"][0]["address"],
            json!("shared.example")
        );
    }
}

#[test]
fn clash_invalid_yaml_is_error() {
    assert_eq!(
        parse("proxies:\n  - name: [unclosed\n"),
        Err(SubscriptionError::InvalidYaml)
    );
}

#[test]
fn clash_proxies_not_a_sequence_is_error() {
    assert_eq!(
        parse("proxies:\n  server: a.example\n"),
        Err(SubscriptionError::InvalidYaml)
    );
}

#[test]
fn clash_broken_proxy_is_skipped_with_warning() {
    let body = r#"
proxies:
  - name: ok
    type: ss
    server: a.example
    port: 8388
    cipher: aes-128-gcm
    password: p
  - name: no-port
    type: ss
    server: b.example
    cipher: aes-128-gcm
    password: p
"#;
    let subscription = parse(body).expect("one good proxy");
    assert_eq!(subscription.items.len(), 1);
    assert_eq!(subscription.items[0].name.as_deref(), Some("ok"));
    assert_eq!(subscription.warnings.len(), 1);
    assert!(
        subscription.warnings[0].starts_with("proxies[1]:"),
        "{:?}",
        subscription.warnings
    );
}

#[test]
fn clash_unknown_proxy_type_is_skipped_with_warning() {
    let body = r#"
proxies:
  - name: good
    type: ss
    server: a.example
    port: 8388
    cipher: aes-128-gcm
    password: p
  - name: snell
    type: snell
    server: b.example
    port: 1
    psk: x
"#;
    let subscription = parse(body).expect("one good proxy");
    assert_eq!(subscription.items.len(), 1);
    assert_eq!(subscription.warnings.len(), 1);
    assert!(
        subscription.warnings[0].contains("unsupported proxy type"),
        "{:?}",
        subscription.warnings
    );
}

#[test]
fn clash_ipv6_servers_keep_addresses() {
    let body = r#"
proxies:
  - name: plain
    type: ss
    server: "2001:db8::1"
    port: 8388
    cipher: aes-128-gcm
    password: p
  - name: bracketed
    type: ss
    server: "[2001:db8::2]"
    port: 8388
    cipher: aes-128-gcm
    password: p
"#;
    let subscription = parse(body).expect("ipv6 servers");
    assert_eq!(
        subscription.items[0].raw["settings"]["servers"][0]["address"],
        json!("2001:db8::1")
    );
    assert_eq!(
        subscription.items[1].raw["settings"]["servers"][0]["address"],
        json!("2001:db8::2")
    );
}

#[test]
fn clash_wireguard_and_tuic() {
    let body = r#"
proxies:
  - name: wg
    type: wireguard
    server: wg.example
    port: 51820
    private-key: priv
    public-key: pub
    ip: 10.0.0.2
    ipv6: "fd00::2"
    mtu: 1420
  - name: tuic
    type: tuic
    server: tuic.example
    port: 443
    uuid: u-1
    password: p
    sni: tuic.example
    alpn: [h3]
  - name: tuic6
    type: tuic
    server: "2001:db8::3"
    port: 443
    uuid: u-2
    password: p
"#;
    let subscription = parse(body).expect("wireguard and tuic");
    assert_eq!(subscription.items.len(), 3);

    let wg = &subscription.items[0].raw;
    assert_eq!(wg["protocol"], json!("wireguard"));
    assert_eq!(wg["settings"]["secretKey"], json!("priv"));
    assert_eq!(wg["settings"]["mtu"], json!(1420));
    assert_eq!(
        wg["settings"]["peers"][0]["endpoint"],
        json!("wg.example:51820")
    );
    assert_eq!(wg["settings"]["peers"][0]["publicKey"], json!("pub"));
    assert_eq!(wg["settings"]["address"], json!(["10.0.0.2", "fd00::2"]));

    let tuic = &subscription.items[1].raw;
    assert_eq!(tuic["protocol"], json!("tuic"));
    assert_eq!(tuic["settings"]["uuid"], json!("u-1"));
    assert_eq!(tuic["streamSettings"]["tlsSettings"]["alpn"], json!(["h3"]));

    let tuic6 = &subscription.items[2].raw;
    assert_eq!(tuic6["settings"]["address"], json!("2001:db8::3"));
    assert_eq!(tuic6["streamSettings"]["security"], json!("tls"));
}

#[test]
fn clash_yaml_inside_base64() {
    let body = "cHJveGllczoKICAtIG5hbWU6IGI2NAogICAgdHlwZTogc3MKICAgIHNlcnZlcjogYjY0LmV4YW1wbGUKICAgIHBvcnQ6IDgzODgKICAgIGNpcGhlcjogYWVzLTI1Ni1nY20KICAgIHBhc3N3b3JkOiBwCg==";
    let subscription = parse(body).expect("base64 wrapped clash");
    assert_eq!(subscription.items.len(), 1);
    assert_eq!(subscription.items[0].name.as_deref(), Some("b64"));
    assert_eq!(
        subscription.items[0].raw["settings"]["servers"][0]["address"],
        json!("b64.example")
    );
    assert_eq!(
        subscription.items[0].raw["settings"]["servers"][0]["port"],
        json!(8388)
    );
}

#[test]
fn clash_meta_headers_are_parsed_too() {
    let subscription = parse_with_headers(
        CORE_TYPES,
        &[
            ("Profile-Title", "Clash provider"),
            ("subscription-userinfo", "upload=5; total=10"),
        ],
    )
    .expect("clash with headers");
    assert_eq!(subscription.meta.title.as_deref(), Some("Clash provider"));
    assert_eq!(
        subscription.meta.userinfo.and_then(|info| info.total),
        Some(10)
    );
}

#[test]
fn clash_empty_proxies_is_no_items() {
    assert_eq!(parse("proxies: []\n"), Err(SubscriptionError::NoItems));
}

#[test]
fn json_outbounds_with_meta_fields() {
    let body = r#"{
        "outbounds": [
            {"tag": "proxy", "protocol": "vless", "remarks": "Berlin"},
            {"tag": "direct", "protocol": "freedom"}
        ],
        "dns": {"servers": ["1.1.1.1"]},
        "routing": {"rules": []}
    }"#;
    let subscription = parse_with_headers(body, &[("profile-title", "Happ")])
        .expect("outbounds object with extra fields");
    assert_eq!(subscription.items.len(), 2);
    assert_eq!(subscription.items[0].name.as_deref(), Some("Berlin"));
    assert_eq!(subscription.items[1].name.as_deref(), Some("direct"));
    assert_eq!(subscription.meta.title.as_deref(), Some("Happ"));
}

#[test]
fn json_array_with_remarks_and_tag() {
    let body = r#"[{"remarks":"A","tag":"a"},{"tag":"b"},{"name":"c"}]"#;
    let subscription = parse(body).expect("array");
    assert_eq!(subscription.items.len(), 3);
    assert_eq!(subscription.items[0].name.as_deref(), Some("A"));
    assert_eq!(subscription.items[1].name.as_deref(), Some("b"));
    assert_eq!(subscription.items[2].name.as_deref(), Some("c"));
}

#[test]
fn clash_entries_keep_yaml_scalar_types() {
    let body = r#"
proxies:
  - name: numbers
    type: vmess
    server: 10.0.0.1
    port: "443"
    uuid: 1234
    alterId: 0
    tls: false
"#;
    let subscription = parse(body).expect("scalar coercion");
    let raw = &subscription.items[0].raw;
    assert_eq!(raw["settings"]["vnext"][0]["address"], json!("10.0.0.1"));
    assert_eq!(raw["settings"]["vnext"][0]["port"], json!(443));
    assert_eq!(raw["settings"]["vnext"][0]["users"][0]["id"], json!("1234"));
    assert_eq!(raw["streamSettings"], json!({}));
}

#[test]
fn deeply_nested_yaml_is_depth_error_not_crash() {
    // ~200 KB of `- - - ...`, about 100k levels deep: block nesting is not
    // bounded by the parser, only by this crate's depth limit.
    let body = format!("proxies:\n  - {}x\n", "- ".repeat(100_000));
    assert_eq!(parse(&body), Err(SubscriptionError::DepthExceeded));
}

#[test]
fn clash_vless_reality_opts() {
    let body = r#"
proxies:
  - name: reality
    type: vless
    server: r.example
    port: 443
    uuid: u-1
    tls: true
    servername: www.example.com
    client-fingerprint: chrome
    reality-opts:
      public-key: PK
      short-id: abcd
"#;
    let subscription = parse(body).expect("reality proxy");
    let stream = &subscription.items[0].raw["streamSettings"];
    assert_eq!(stream["security"], json!("reality"));
    assert_eq!(stream["realitySettings"]["publicKey"], json!("PK"));
    assert_eq!(stream["realitySettings"]["shortId"], json!("abcd"));
    assert_eq!(
        stream["realitySettings"]["serverName"],
        json!("www.example.com")
    );
    assert_eq!(stream["realitySettings"]["fingerprint"], json!("chrome"));
}

#[test]
fn clash_vless_skip_cert_verify() {
    let body = r#"
proxies:
  - name: insecure
    type: vless
    server: i.example
    port: 443
    uuid: u-1
    tls: true
    servername: i.example
    skip-cert-verify: true
"#;
    let subscription = parse(body).expect("vless tls");
    assert_eq!(
        subscription.items[0].raw["streamSettings"]["tlsSettings"]["allowInsecure"],
        json!(true)
    );
}

#[test]
fn clash_h2_transport() {
    let body = r#"
proxies:
  - name: h2
    type: vmess
    server: h.example
    port: 443
    uuid: u-1
    tls: true
    network: h2
    h2-opts:
      host: [h2.example]
      path: /h2
"#;
    let subscription = parse(body).expect("h2 proxy");
    let stream = &subscription.items[0].raw["streamSettings"];
    assert_eq!(stream["network"], json!("h2"));
    assert_eq!(stream["httpSettings"]["host"], json!("h2.example"));
    assert_eq!(stream["httpSettings"]["path"], json!("/h2"));
}

#[test]
fn clash_shadowsocks_v2ray_plugin() {
    let body = r#"
proxies:
  - name: ss-plugin
    type: ss
    server: p.example
    port: 8388
    cipher: aes-256-gcm
    password: p
    plugin: v2ray-plugin
    plugin-opts:
      mode: websocket
      host: cdn.example
      path: /ws
      tls: true
"#;
    let subscription = parse(body).expect("ss plugin");
    assert_eq!(
        subscription.items[0].raw["settings"]["servers"][0]["plugin"],
        json!("v2ray-plugin;mode=websocket;host=cdn.example;path=/ws;tls")
    );
}

#[test]
fn clash_merge_keys_are_expanded() {
    let body = r#"
common: &common
  type: trojan
  server: merged.example
  port: 443
  password: p
first: &first {type: trojan, server: one.example, port: 443, password: p}
second: &second {type: trojan, server: two.example, port: 443, password: q}
proxies:
  - name: merged
    <<: *common
  - name: sequence
    <<: [*first, *second]
"#;
    let subscription = parse(body).expect("merge keys");
    assert_eq!(subscription.items.len(), 2);
    assert_eq!(
        subscription.items[0].raw["settings"]["servers"][0]["address"],
        json!("merged.example")
    );
    // In a merge sequence the earlier mapping wins.
    assert_eq!(
        subscription.items[1].raw["settings"]["servers"][0]["address"],
        json!("one.example")
    );
}

#[test]
fn clash_duplicate_keys_are_rejected() {
    let body = r#"
proxies:
  - name: dup
    type: ss
    server: a.example
    server: b.example
    port: 8388
    cipher: aes-128-gcm
    password: p
"#;
    assert_eq!(parse(body), Err(SubscriptionError::InvalidYaml));
}

#[test]
fn clash_null_proxies_is_no_items() {
    assert_eq!(parse("proxies:\n"), Err(SubscriptionError::NoItems));
}

#[test]
fn clash_all_entries_broken_keeps_warnings() {
    let body = r#"
proxies:
  - name: no-port
    type: ss
    server: a.example
    cipher: aes-128-gcm
    password: p
  - name: unknown
    type: snell
    server: b.example
    port: 1
"#;
    let subscription = parse(body).expect("diagnostics instead of no items");
    assert!(subscription.items.is_empty());
    assert_eq!(subscription.warnings.len(), 2);
}
