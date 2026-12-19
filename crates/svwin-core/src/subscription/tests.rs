//! Host tests for the subscription pipeline.

use std::collections::HashSet;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use svwin_identity::{HwidMode, IdentityConfig, IdentityError};
use svwin_proto::config::OutboundConfig;
use svwin_subscription::SubscriptionError;

use super::{LoadedSubscription, PipelineError, TagDeduper, load_subscription};
use crate::outbound::NoopProtector;
use crate::router::OutboundSet;

/// Sanitized share list: one VLESS/WS/TLS, one Trojan/TLS, one Shadowsocks.
const SHARE_LIST: &str = "\
vless://11111111-1111-4111-8111-111111111111@203.0.113.10:443?type=ws&security=tls&sni=cdn.example.com&path=%2Fws#DE-1
trojan://secret-pass@203.0.113.20:8443?security=tls&sni=t.example.com#US-2
ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ=@203.0.113.30:8388#SG-3
";

/// `base64` of a one-entry JSON array: a tagged VLESS outbound.
const BASE64_JSON: &str = "W3sidGFnIjoianNvbi0xIiwicHJvdG9jb2wiOiJ2bGVzcyIsInNldHRpbmdzIjp7InZuZXh0IjpbeyJhZGRyZXNzIjoiMTk4LjUxLjEwMC41IiwicG9ydCI6NDQzLCJ1c2VycyI6W3siaWQiOiIyMjIyMjIyMi0yMjIyLTQyMjItODIyMi0yMjIyMjIyMjIyMjIifV19XX0sInN0cmVhbVNldHRpbmdzIjp7Im5ldHdvcmsiOiJ0Y3AiLCJzZWN1cml0eSI6InRscyIsInRsc1NldHRpbmdzIjp7InNlcnZlck5hbWUiOiJqc29uLmV4YW1wbGUuY29tIn19fV0=";

/// Two JSON outbounds that share the tag `dup`.
const DUPLICATE_TAGS: &str = r#"[
  {"tag": "dup", "protocol": "vless",
   "settings": {"vnext": [{"address": "198.51.100.1", "port": 443,
     "users": [{"id": "33333333-3333-4333-8333-333333333333"}]}]},
   "streamSettings": {"security": "tls", "tlsSettings": {"serverName": "a.example.com"}}},
  {"tag": "dup", "protocol": "trojan",
   "settings": {"servers": [{"address": "198.51.100.2", "port": 443, "password": "p"}]},
   "streamSettings": {"security": "tls", "tlsSettings": {"serverName": "b.example.com"}}}
]"#;

/// Two JSON outbounds without a tag.
const UNTAGGED: &str = r#"[
  {"protocol": "vless",
   "settings": {"vnext": [{"address": "198.51.100.3", "port": 443,
     "users": [{"id": "55555555-5555-4555-8555-555555555555"}]}]},
   "streamSettings": {"security": "tls", "tlsSettings": {"serverName": "c.example.com"}}},
  {"protocol": "trojan",
   "settings": {"servers": [{"address": "198.51.100.4", "port": 443, "password": "p"}]},
   "streamSettings": {"security": "tls", "tlsSettings": {"serverName": "d.example.com"}}}
]"#;

/// `base64({"add": ..., "ps": "VM-1", ...})`, a VMess share link.
const VMESS_LINK: &str = "vmess://eyJhZGQiOiIxOTguNTEuMTAwLjgiLCJwb3J0IjoiNDQzIiwiaWQiOiI0NDQ0NDQ0NC00NDQ0LTQ0NDQtODQ0NC00NDQ0NDQ0NDQ0NDQiLCJwcyI6IlZNLTEifQ==";

fn load(body: &str) -> Result<LoadedSubscription, PipelineError> {
    load_subscription(body.as_bytes(), &[], &IdentityConfig::default(), None)
}

fn outbound_at(loaded: &LoadedSubscription, index: usize) -> &OutboundConfig {
    &loaded.outbounds[index].outbound
}

fn tag_of(outbound: &OutboundConfig) -> &str {
    match outbound {
        OutboundConfig::Vless { base, .. }
        | OutboundConfig::Vmess { base, .. }
        | OutboundConfig::Trojan { base, .. }
        | OutboundConfig::AnyTls { base, .. }
        | OutboundConfig::Naive { base, .. } => &base.tag,
        OutboundConfig::Shadowsocks { tag, .. }
        | OutboundConfig::WireGuard { tag, .. }
        | OutboundConfig::Tuic { tag, .. } => tag,
        OutboundConfig::Direct | OutboundConfig::Block => "",
    }
}

#[test]
fn share_list_fixture_loads_all_three_protocols() {
    let headers = vec![
        ("Profile-Title".to_string(), "My provider".to_string()),
        (
            "subscription-userinfo".to_string(),
            "upload=10; download=20; total=30; expire=40".to_string(),
        ),
    ];
    let loaded = load_subscription(
        SHARE_LIST.as_bytes(),
        &headers,
        &IdentityConfig::default(),
        None,
    )
    .expect("share list should load");

    assert_eq!(loaded.outbounds.len(), 3);
    assert!(matches!(
        outbound_at(&loaded, 0),
        OutboundConfig::Vless { .. }
    ));
    assert!(matches!(
        outbound_at(&loaded, 1),
        OutboundConfig::Trojan { .. }
    ));
    assert!(matches!(
        outbound_at(&loaded, 2),
        OutboundConfig::Shadowsocks { .. }
    ));
    assert_eq!(loaded.meta.title.as_deref(), Some("My provider"));
    let userinfo = loaded.meta.userinfo.expect("userinfo should be parsed");
    assert_eq!(userinfo.upload, Some(10));
    assert_eq!(userinfo.download, Some(20));
    assert_eq!(userinfo.total, Some(30));
    assert_eq!(userinfo.expire, Some(40));
    assert_eq!(loaded.identity.as_str(), "1");
    assert!(loaded.warnings.is_empty());
}

#[test]
fn base64_json_subscription_is_decoded() {
    let loaded = load(BASE64_JSON).expect("base64 JSON should load");
    assert_eq!(loaded.outbounds.len(), 1);
    match outbound_at(&loaded, 0) {
        OutboundConfig::Vless { base, .. } => {
            assert_eq!(base.tag, "json-1");
            assert_eq!(base.endpoint.host, "198.51.100.5");
            assert_eq!(base.endpoint.port, 443);
        }
        other => panic!("expected VLESS, got {other:?}"),
    }
}

#[test]
fn mixed_share_and_json_body_keeps_only_share_entries() {
    // svwin-subscription recognizes one format per body (JSON, then base64,
    // then a share list). A body mixing share links with JSON lines is read as
    // a share list and the JSON lines are dropped before the pipeline sees
    // them; teaching the parser hybrid bodies is out of this crate's scope.
    let body = format!(
        "{SHARE_LIST}{}\n",
        r#"{"tag": "json-line", "protocol": "trojan", "settings": {"servers": [{"address": "198.51.100.7", "port": 443, "password": "p"}]}}"#
    );
    let loaded = load(&body).expect("share entries should load");
    assert_eq!(loaded.outbounds.len(), 3);
    assert_eq!(tag_of(outbound_at(&loaded, 0)), "DE-1");
    assert_eq!(tag_of(outbound_at(&loaded, 2)), "SG-3");
}

#[test]
fn share_link_names_are_unicode_and_kept_as_tags() {
    let body = "\
vless://11111111-1111-4111-8111-111111111111@203.0.113.10:443?security=tls&sni=a.example.com#%F0%9F%87%A9%F0%9F%87%AA%20Германия
trojan://pass@203.0.113.20:8443?security=tls&sni=b.example.com#%F0%9F%87%BA%F0%9F%87%B8%20USA
";
    let loaded = load(body).expect("share list loads");
    assert_eq!(tag_of(outbound_at(&loaded, 0)), "🇩🇪 Германия");
    assert_eq!(tag_of(outbound_at(&loaded, 1)), "🇺🇸 USA");
    assert!(loaded.warnings.is_empty());
}

#[test]
fn duplicate_display_names_are_suffixed() {
    let body = "\
vless://11111111-1111-4111-8111-111111111111@203.0.113.10:443?security=tls&sni=a.example.com#dup
trojan://pass@203.0.113.20:8443?security=tls&sni=b.example.com#dup
";
    let loaded = load(body).expect("duplicates load");
    assert_eq!(tag_of(outbound_at(&loaded, 0)), "dup");
    assert_eq!(tag_of(outbound_at(&loaded, 1)), "dup-2");
    assert_eq!(loaded.warnings.len(), 1);
    assert!(loaded.warnings[0].contains("dup-2"));
}

#[test]
fn json_remarks_name_becomes_the_tag() {
    let body = r#"[
      {"remarks": "Remark name", "protocol": "vless",
       "settings": {"vnext": [{"address": "198.51.100.1", "port": 443,
         "users": [{"id": "33333333-3333-4333-8333-333333333333"}]}]},
       "streamSettings": {"security": "tls", "tlsSettings": {"serverName": "a.example.com"}}}
    ]"#;
    let loaded = load(body).expect("JSON loads");
    assert_eq!(tag_of(outbound_at(&loaded, 0)), "Remark name");
}

#[test]
fn duplicate_tags_are_renamed_with_a_warning() {
    let loaded = load(DUPLICATE_TAGS).expect("duplicate tags should load");
    assert_eq!(loaded.outbounds.len(), 2);
    assert_eq!(tag_of(outbound_at(&loaded, 0)), "dup");
    assert_eq!(tag_of(outbound_at(&loaded, 1)), "dup-2");
    assert_eq!(loaded.warnings.len(), 1);
    assert!(loaded.warnings[0].contains("duplicate tag"));
    assert!(loaded.warnings[0].contains("dup-2"));
}

#[test]
fn untagged_outbounds_get_stable_names() {
    let loaded = load(UNTAGGED).expect("untagged outbounds should load");
    assert_eq!(tag_of(outbound_at(&loaded, 0)), "sub-1");
    assert_eq!(tag_of(outbound_at(&loaded, 1)), "sub-2");
    assert!(loaded.warnings.is_empty());
}

#[test]
fn empty_subscription_is_empty_error() {
    assert!(matches!(load("   \n"), Err(PipelineError::Empty)));
    assert!(matches!(
        load(r#"{"outbounds": []}"#),
        Err(PipelineError::Empty)
    ));
}

#[test]
fn broken_body_is_subscription_error() {
    let error = load("%%% not a subscription %%%").expect_err("broken body must fail");
    assert!(matches!(
        error,
        PipelineError::Subscription(SubscriptionError::InvalidBase64)
    ));
}

#[test]
fn unknown_scheme_is_skipped_with_warning() {
    let loaded = load("hysteria2://pass@198.51.100.9:443#HY\n")
        .expect("an unsupported scheme is a warning, not a failure");
    assert!(loaded.outbounds.is_empty());
    assert_eq!(loaded.warnings.len(), 1);
    assert!(loaded.warnings[0].contains("hysteria2"));
}

#[test]
fn vmess_share_is_skipped_with_warning() {
    let loaded = load(&format!("{VMESS_LINK}\n")).expect("vmess is a warning, not a failure");
    assert!(loaded.outbounds.is_empty());
    assert_eq!(loaded.warnings.len(), 1);
    assert!(loaded.warnings[0].contains("vmess"));
}

#[test]
fn one_bad_entry_does_not_hide_good_ones() {
    let body = "hysteria2://pass@198.51.100.9:443#HY\n\
         vless://11111111-1111-4111-8111-111111111111@203.0.113.10:443?security=tls&sni=cdn.example.com#DE-1\n";
    let loaded = load(body).expect("the good entry loads");
    assert_eq!(loaded.outbounds.len(), 1);
    assert_eq!(tag_of(outbound_at(&loaded, 0)), "DE-1");
    assert_eq!(loaded.warnings.len(), 1);
    assert!(loaded.warnings[0].contains("hysteria2"));
}

#[test]
fn clash_parse_warnings_reach_the_loaded_subscription() {
    let body = r#"
proxies:
  - name: good
    type: ss
    server: a.example
    port: 8388
    cipher: aes-128-gcm
    password: p
  - name: broken
    type: ss
    server: b.example
    cipher: aes-128-gcm
    password: p
"#;
    let loaded = load(body).expect("clash loads");
    assert_eq!(loaded.outbounds.len(), 1);
    assert_eq!(tag_of(outbound_at(&loaded, 0)), "good");
    assert_eq!(loaded.warnings.len(), 1);
    assert!(
        loaded.warnings[0].starts_with("proxies[1]:"),
        "{:?}",
        loaded.warnings
    );
}

#[test]
fn clash_hysteria2_entry_is_skipped_but_vless_loads() {
    let body = r#"
proxies:
  - name: quic
    type: hysteria2
    server: hy.example
    port: 443
    password: p
  - name: tcp
    type: vless
    server: vl.example
    port: 443
    uuid: 11111111-1111-4111-8111-111111111111
    tls: true
    servername: vl.example
"#;
    let loaded = load(body).expect("the vless entry loads");
    assert_eq!(loaded.outbounds.len(), 1);
    assert_eq!(tag_of(outbound_at(&loaded, 0)), "tcp");
    assert_eq!(loaded.warnings.len(), 1);
    assert!(
        loaded.warnings[0].contains("hysteria2"),
        "{:?}",
        loaded.warnings
    );
}

#[test]
fn provider_stub_is_a_stub_error_not_empty_outbounds() {
    let body = "vless://not-a-uuid@203.0.113.10:443?security=tls#\
                Устройство%20не%20поддерживается\n";
    let error = load(body).expect_err("stub payload must fail");
    match &error {
        PipelineError::ProviderStub(message) => {
            assert!(message.contains("не поддерживается"), "{message}");
        }
        other => panic!("expected ProviderStub, got {other:?}"),
    }
    assert!(
        error.to_string().contains("stub entry"),
        "error must explain the stub, got: {error}"
    );
}

#[test]
fn provider_stub_json_entry_is_a_stub_error() {
    let body = r#"[{"tag":"ОШИБКА","protocol":"vless",
        "settings":{"vnext":[{"address":"203.0.113.10","port":443,
        "users":[{"id":"broken"}]}]}}]"#;
    let error = load(body).expect_err("stub payload must fail");
    assert!(
        matches!(&error, PipelineError::ProviderStub(message) if message.contains("ОШИБКА")),
        "{error:?}"
    );
}

#[test]
fn support_named_server_among_real_ones_still_loads() {
    let body = "\
vless://11111111-1111-4111-8111-111111111111@203.0.113.10:443?security=tls&sni=a.example.com#Support DE
vless://22222222-2222-4222-8222-222222222222@203.0.113.11:443?security=tls&sni=b.example.com#DE-1
";
    let loaded = load(body).expect("real servers load");
    assert_eq!(loaded.outbounds.len(), 2);
}

#[test]
fn mixed_stub_entries_are_dropped_with_warning() {
    let body = "\
vless://00000000-0000-0000-0000-000000000000@0.0.0.0:1#Превышен%20лимит%20устройств\n\
vless://11111111-1111-4111-8111-111111111111@203.0.113.10:443?security=tls&sni=a.example.com#Germany\n\
vless://00000000-0000-0000-0000-000000000000@0.0.0.0:1#Скачайте%20Happ\n";
    let loaded = load(body).expect("the valid server loads");
    assert_eq!(loaded.outbounds.len(), 1);
    assert!(
        loaded
            .warnings
            .iter()
            .any(|warning| warning.contains("provider stub")),
        "warnings: {:?}",
        loaded.warnings
    );
}

#[test]
fn identity_default_resolves_to_one() {
    let loaded = load(SHARE_LIST).expect("share list should load");
    assert_eq!(loaded.identity.as_str(), "1");
}

#[test]
fn identity_auto_uses_android_id() {
    let config = IdentityConfig {
        mode: HwidMode::Auto,
        custom_value: None,
        preset_value: None,
    };
    let loaded = load_subscription(
        SHARE_LIST.as_bytes(),
        &[],
        &config,
        Some("9774d56d682e549c"),
    )
    .expect("auto identity with android_id should load");
    assert_eq!(loaded.identity.as_str(), "9774d56d682e549c");
}

#[test]
fn identity_auto_without_android_id_fails() {
    let config = IdentityConfig {
        mode: HwidMode::Auto,
        custom_value: None,
        preset_value: None,
    };
    let error = load_subscription(SHARE_LIST.as_bytes(), &[], &config, None)
        .expect_err("auto identity needs android_id");
    assert!(matches!(
        error,
        PipelineError::Identity(IdentityError::MissingAndroidId)
    ));
}

/// Two documents in the Xray playlist shape: the default profile first.
const PLAYLIST: &str = r#"[
  {"remarks": "Profile A",
   "dns": {"servers": ["1.2.3.4"]},
   "outbounds": [
     {"tag": "proxy", "protocol": "vless",
      "settings": {"vnext": [{"address": "198.51.100.10", "port": 443,
        "users": [{"id": "66666666-6666-4666-8666-666666666666"}]}]},
      "streamSettings": {"security": "tls", "tlsSettings": {"serverName": "a.example.com"}}},
     {"tag": "direct", "protocol": "freedom"}
   ]},
  {"remarks": "Profile B",
   "outbounds": [
     {"tag": "proxy", "protocol": "vless",
      "settings": {"vnext": [{"address": "198.51.100.11", "port": 8443,
        "users": [{"id": "77777777-7777-4777-8777-777777777777"}]}]},
      "streamSettings": {"security": "tls", "tlsSettings": {"serverName": "b.example.com"}}}
   ]}
]"#;

#[test]
fn playlist_profiles_become_namespaced_tags_in_profile_order() {
    let loaded = load(PLAYLIST).expect("playlist loads");

    assert_eq!(loaded.outbounds.len(), 2, "freedom is not a server");
    assert_eq!(
        loaded
            .outbounds
            .iter()
            .map(|entry| tag_of(&entry.outbound))
            .collect::<Vec<_>>(),
        vec!["Profile A: proxy", "Profile B: proxy"],
        "the first profile stays first, so it is the default route"
    );
    assert_eq!(
        loaded.outbounds[0].name.as_deref(),
        Some("Profile A: proxy")
    );
    assert!(
        loaded
            .warnings
            .iter()
            .all(|warning| !warning.contains("skipped")),
        "{:?}",
        loaded.warnings
    );
    assert_eq!(
        loaded
            .profile
            .as_ref()
            .and_then(|profile| profile.get("remarks")),
        Some(&serde_json::json!("Profile A"))
    );
}

#[test]
fn playlist_profiles_with_the_same_remarks_still_get_unique_tags() {
    let mangled = PLAYLIST
        .replace("\"Profile B\"", "\"Profile A\"")
        .replace("\"port\": 8443", "\"port\": 9443");
    let loaded = load(&mangled).expect("playlist loads");
    assert_eq!(loaded.outbounds.len(), 2);
    assert_eq!(tag_of(outbound_at(&loaded, 0)), "Profile A: proxy");
    assert_eq!(tag_of(outbound_at(&loaded, 1)), "Profile A: proxy-2");
    assert!(
        loaded
            .warnings
            .iter()
            .any(|warning| warning.contains("renamed")),
        "{:?}",
        loaded.warnings
    );
}

// --- Hostile and broken inputs (T472) ---------------------------------------

/// Tags of every loaded outbound, in subscription order.
fn tags(loaded: &LoadedSubscription) -> Vec<String> {
    loaded
        .outbounds
        .iter()
        .map(|entry| tag_of(&entry.outbound).to_owned())
        .collect()
}

/// Asserts every outbound tag is unique and non-empty.
fn assert_unique_tags(loaded: &LoadedSubscription) {
    let mut seen = HashSet::new();
    for tag in tags(loaded) {
        assert!(!tag.is_empty(), "empty tag");
        assert!(seen.insert(tag.clone()), "duplicate tag {tag:?}");
    }
}

/// A valid server every hostile corpus is mixed with: it must survive.
const KEEP_LINE: &str = "vless://11111111-1111-4111-8111-111111111111@203.0.113.10:443?security=tls&sni=cdn.example.com#KEEP";

#[test]
fn hostile_share_lines_never_hide_the_valid_server() {
    let huge_name = format!("vless://u@h:1#{}", "x".repeat(100_000));
    let huge_userinfo = format!("vless://{}@h:1", "u".repeat(100_000));
    let hostile: Vec<&str> = vec![
        "vless://",
        "vless://@",
        "vless://uuid@",
        "vless://uuid@host",
        "vless://uuid@host:",
        "vless://uuid@host:0",
        "vless://uuid@host:65536",
        "vless://uuid@host:-1",
        "vless://uuid@host:443:444",
        "vless://uuid@[::1]:443",
        "vless://uuid@[::1]",
        "vless://uuid@[::1:443",
        "vless://uuid@[]:443",
        "vless://uuid@ho st:443",
        "vless://uuid@host:443?security=reality&pbk=AAAA&sid=zz&fp=",
        "vless://uuid@host:443?security=reality&pbk=&sid=&fp=chrome",
        "vless://uuid@host:443?path=%2F%00%ff&host=%0d%0a",
        "vless://uuid@host:443?type=ws&path=//evil#x",
        "vless://u@h:1#%F0",
        "vless://u@h:1#%00%0d%0a",
        "vless://u@h:1?x=%zz%&y=%",
        "vless://u@h:1?a=b&a=c&=&",
        "vless://u@h:1?path=%%%%",
        "vless://u@h:1#\u{202e}\u{0}",
        "trojan://@host:443",
        "trojan://pass@:443",
        "ss://@@@",
        "ss://not-base64-!!",
        "ss://YWVzLTI1Ni1nY206cGFzcw==@[::1]:8388#ok-ss",
        "vmess://",
        "vmess://!!!!",
        "hysteria2://pass@[2001:db8::1]:443?sni=x#H",
        "tuic://u:p@h:1#t",
        "://",
        "a://b",
        &huge_name,
        &huge_userinfo,
    ];
    for line in hostile {
        let body = format!("{line}\n{KEEP_LINE}\n");
        let loaded = load(&body)
            .unwrap_or_else(|error| panic!("{line:?} must not fail the payload: {error:?}"));
        assert!(
            tags(&loaded).iter().any(|tag| tag == "KEEP"),
            "{line:?}: {:?}",
            tags(&loaded)
        );
        assert_unique_tags(&loaded);
    }
}

/// A valid JSON outbound, mixed with hostile entries below.
const KEEP_JSON: &str = r#"{"tag":"KEEP","protocol":"vless",
  "settings":{"vnext":[{"address":"198.51.100.1","port":443,
    "users":[{"id":"33333333-3333-4333-8333-333333333333"}]}]},
  "streamSettings":{"security":"tls","tlsSettings":{"serverName":"a.example.com"}}}"#;

#[test]
fn hostile_json_entries_never_hide_the_valid_server() {
    let hostile = [
        r#"{"protocol":"vless"}"#,
        r#"{"protocol":"vless","settings":null}"#,
        r#"{"protocol":"vless","settings":{"vnext":[]}}"#,
        r#"{"protocol":"vless","settings":{"vnext":[{}]}}"#,
        r#"{"protocol":"vless","settings":{"vnext":[{"address":null,"port":null,"users":null}]}}"#,
        r#"{"protocol":"vless","settings":{"vnext":[{"address":"::1","port":"443","users":[{"id":12345}]}]}}"#,
        r#"{"protocol":"vless","settings":{"vnext":[{"address":"[::1]","port":443,"users":[{"id":"not-a-uuid"}]}]}}"#,
        r#"{"protocol":"trojan","settings":{"servers":[{"address":"","port":0}]}}"#,
        r#"{"protocol":"shadowsocks","settings":{"servers":[{"address":"h","port":1,"method":"","password":""}]}}"#,
        r#"{"protocol":"made-up","settings":{}}"#,
        r#"{"protocol":"vless","settings":{"vnext":[{"address":"h","port":99999999999999999999,"users":[{"id":"11111111-1111-4111-8111-111111111111"}]}]}}"#,
        r#"{"protocol":"vless","settings":{"vnext":{"address":"h"}}}"#,
        r#"{"protocol":"vless","streamSettings":{"network":123}}"#,
        r#"{"protocol":"vless","streamSettings":{"network":"ws","wsSettings":{"path":5,"headers":"x"}}}"#,
        r#"{"protocol":"vless","streamSettings":{"security":"reality","realitySettings":{"publicKey":"","shortId":"zz","fingerprint":""}}}"#,
        r#"{"protocol":"vless","tag":"\u0000\r\n","settings":{"vnext":[{"address":"h","port":443,"users":[{"id":"11111111-1111-4111-8111-111111111111"}]}]}}"#,
    ];
    let body = format!("[{KEEP_JSON},{}]", hostile.join(","));
    let loaded = load(&body).expect("the valid entry keeps the payload usable");
    assert!(
        tags(&loaded).iter().any(|tag| tag == "KEEP"),
        "{:?}",
        tags(&loaded)
    );
    assert_unique_tags(&loaded);
}

#[test]
fn hostile_bodies_are_answered_without_panicking() {
    let valid_share = SHARE_LIST.as_bytes().to_vec();
    let bodies: Vec<Vec<u8>> = vec![
        b"\xff\xfe\x00".to_vec(),
        b"<!doctype html><html><body>landing</body></html>".to_vec(),
        b"<html><meta http-equiv=\"refresh\" content=\"0;url=https://t.me/x\">".to_vec(),
        STANDARD.encode([0xff, 0xfe]).into_bytes(),
        b"A".repeat(1_000_000),
        b" ".repeat(1_000_000),
        "[".repeat(100_000).into_bytes(),
        format!("proxies: {} {}", "[".repeat(100), "]".repeat(100)).into_bytes(),
        b"proxies:".to_vec(),
        b"proxies:\n  - name: a\n    type: ss\n    port: 0\n".to_vec(),
        b"{}".to_vec(),
        b"[]".to_vec(),
        b"null".to_vec(),
        b"0".to_vec(),
        b"\"x\"".to_vec(),
        [b"\xEF\xBB\xBF".to_vec(), valid_share].concat(),
        [b"\xEF\xBB\xBF".to_vec()].concat(),
        [b"\xEF\xBB\xBF".to_vec(), b" ".repeat(10)].concat(),
        format!("{}\u{a0}\n", STANDARD.encode(SHARE_LIST)).into_bytes(),
        [b"\x00\x00".to_vec(), SHARE_LIST.as_bytes().to_vec()].concat(),
    ];
    for body in bodies {
        // The contract is: an answer (Ok or a typed Err), never a panic,
        // hang or allocation blow-up proportional to anything but the input.
        let _ = load_subscription(&body, &[], &IdentityConfig::default(), None);
    }

    // The shapes that must be classified, not just survived:
    assert!(matches!(
        load("{}"),
        Err(PipelineError::Subscription(SubscriptionError::InvalidJson))
    ));
    assert!(matches!(load("[]"), Err(PipelineError::Empty)));
    assert!(matches!(
        load("0"),
        Err(PipelineError::Subscription(SubscriptionError::InvalidJson))
    ));
    assert!(matches!(
        load(&format!("proxies: {} {}", "[".repeat(100), "]".repeat(100))),
        Err(PipelineError::Subscription(
            SubscriptionError::DepthExceeded
        ))
    ));
    assert!(matches!(
        load(&"A".repeat(1_000_000)),
        Err(PipelineError::Subscription(SubscriptionError::InvalidJson))
    ));
}

#[test]
fn base64_spellings_and_whitespace_variants_load() {
    // The tag holds bytes that encode to `+` and `/` in the standard
    // alphabet, so the URL-safe spellings are really different strings.
    let body = r#"[{"tag":"A>>>???B","protocol":"freedom"}]"#;
    let payload = body.as_bytes();
    let spellings = [
        STANDARD.encode(payload),
        STANDARD_NO_PAD.encode(payload),
        URL_SAFE.encode(payload),
        URL_SAFE_NO_PAD.encode(payload),
    ];
    assert_ne!(spellings[0], spellings[2], "alphabets must differ here");
    for encoded in spellings {
        let loaded = load(&format!("  {encoded}\n")).expect("base64 spelling loads");
        assert_eq!(loaded.outbounds.len(), 1);
    }
    // Unicode whitespace (NBSP) inside the base64 text is ignored.
    let spaced: String = STANDARD
        .encode(payload)
        .chars()
        .collect::<Vec<_>>()
        .chunks(4)
        .map(|chunk| chunk.iter().collect::<String>() + "\u{a0}")
        .collect();
    assert_eq!(
        load(&spaced)
            .expect("NBSP-separated base64 loads")
            .outbounds
            .len(),
        1
    );
}

#[test]
fn hostile_but_valid_share_uris_keep_their_fields() {
    let body = "\
vless://11111111-1111-4111-8111-111111111111@[2001:db8::1]:8443?type=tcp&security=reality&sni=cdn.example&pbk=AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8&sid=0123&fp=chrome&path=%2Fws%3Fed%3D1&host=cdn.example#IPv6%20REALITY
trojan://p%40ss%3Aword@203.0.113.20:443?security=tls&sni=t.example.com#T
ss://YWVzLTI1Ni1nY206cGFzcw==@[2001:db8::2]:8388#SS
";
    let loaded = load(body).expect("hostile-but-valid links load");
    assert_eq!(loaded.outbounds.len(), 3, "warnings: {:?}", loaded.warnings);
    assert_unique_tags(&loaded);
    match outbound_at(&loaded, 0) {
        OutboundConfig::Vless { base, .. } => {
            assert_eq!(base.endpoint.host, "2001:db8::1");
            assert_eq!(base.endpoint.port, 8443);
        }
        other => panic!("expected VLESS, got {other:?}"),
    }
    match outbound_at(&loaded, 1) {
        OutboundConfig::Trojan { base, .. } => assert_eq!(base.tag, "T"),
        other => panic!("expected Trojan, got {other:?}"),
    }
}

#[test]
fn subscription_meta_headers_survive_hostile_values() {
    let headers = vec![
        ("Profile-Title".to_string(), "base64:%%%".to_string()),
        (
            "subscription-userinfo".to_string(),
            "upload=-1; download=abc; total=1; expire=999999999999999999999999".to_string(),
        ),
        (
            "profile-update-interval".to_string(),
            "999999999999999999999".to_string(),
        ),
        (
            "subscription-send-hwid-enabled".to_string(),
            "maybe".to_string(),
        ),
    ];
    let loaded = load_subscription(
        SHARE_LIST.as_bytes(),
        &headers,
        &IdentityConfig::default(),
        None,
    )
    .expect("meta headers never fail the payload");
    assert_eq!(loaded.meta.update_interval_hours, None);
    assert_eq!(loaded.meta.subscription_send_hwid_enabled, None);
    let userinfo = loaded.meta.userinfo.expect("the parsable field survives");
    assert_eq!(userinfo.total, Some(1));
    assert_eq!(userinfo.upload, None);
    assert_eq!(userinfo.expire, None);
    assert!(
        loaded
            .warnings
            .iter()
            .any(|warning| warning.contains("profile-update-interval")),
        "{:?}",
        loaded.warnings
    );
}

#[test]
fn repeated_control_outbounds_and_reserved_names_still_build_a_router() {
    let body = r#"[
      {"protocol":"freedom"},
      {"protocol":"blackhole"},
      {"protocol":"freedom"},
      {"tag":"direct","protocol":"vless",
       "settings":{"vnext":[{"address":"198.51.100.5","port":443,
         "users":[{"id":"11111111-1111-4111-8111-111111111111"}]}]},
       "streamSettings":{"security":"tls","tlsSettings":{"serverName":"a.example.com"}}}
    ]"#;
    let loaded = load(body).expect("control entries never fail the payload");
    let controls: Vec<&str> = loaded
        .outbounds
        .iter()
        .filter_map(|entry| match entry.outbound {
            OutboundConfig::Direct => Some("direct"),
            OutboundConfig::Block => Some("block"),
            _ => None,
        })
        .collect();
    assert_eq!(
        controls,
        ["direct", "block"],
        "one of each control outbound"
    );
    assert_eq!(tags(&loaded), ["", "", "direct-2"], "the proxy is renamed");
    assert!(
        loaded
            .warnings
            .iter()
            .any(|warning| warning.contains("duplicate direct")),
        "{:?}",
        loaded.warnings
    );

    // The pipeline's output is what `Router::new` consumes: it must assemble.
    let configs: Vec<OutboundConfig> = loaded
        .outbounds
        .iter()
        .map(|entry| entry.outbound.clone())
        .collect();
    let set = OutboundSet::from_configs(&configs, Arc::new(NoopProtector))
        .expect("subscription outbounds must assemble without duplicate tags");
    assert!(set.get("direct").is_some());
    assert!(set.get("block").is_some());
    assert!(set.get("direct-2").is_some());
}

#[test]
fn a_proxy_named_like_a_control_route_is_renamed() {
    // A routing rule for `direct` must always reach the DIRECT outbound, so a
    // provider server may not take that tag even when no control outbound is
    // in the payload.
    let body = r#"[{"tag":"direct","protocol":"vless",
      "settings":{"vnext":[{"address":"198.51.100.6","port":443,
        "users":[{"id":"22222222-2222-4222-8222-222222222222"}]}]}}]"#;
    let loaded = load(body).expect("loads");
    assert_eq!(tag_of(outbound_at(&loaded, 0)), "direct-2");
    assert!(
        loaded
            .warnings
            .iter()
            .any(|warning| warning.contains("renamed")),
        "{:?}",
        loaded.warnings
    );
}

#[test]
fn tag_dedup_matches_the_rescan_reference() {
    // Deterministic xorshift over bases that look like generated suffixes
    // ("a-2"), so the memo must agree with a from-scratch rescan exactly.
    let mut state = 0x2545_F491_4F6C_DD1Du64;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let bases = ["a", "a-2", "a-3", "b", "dup", "dup-2", "🇩🇪 x", ""];
    let mut deduper = TagDeduper::new(HashSet::new());
    let mut used = HashSet::new();
    for _ in 0..2000 {
        let base = bases[(next() % bases.len() as u64) as usize];
        let mut reference = base.to_owned();
        let mut suffix = 2;
        while !used.insert(reference.clone()) {
            reference = format!("{base}-{suffix}");
            suffix += 1;
        }
        assert_eq!(deduper.claim(base), reference, "base {base:?}");
    }
}

#[test]
fn many_duplicate_names_are_renamed_in_linear_work() {
    use super::TAG_PROBES;

    let count = 20_000;
    TAG_PROBES.with(|probes| probes.set(0));
    let body = format!("{KEEP_LINE}\n").repeat(count);
    let loaded = load(&body).expect("duplicates load");
    assert_eq!(loaded.outbounds.len(), count);
    assert_unique_tags(&loaded);
    assert_eq!(tag_of(outbound_at(&loaded, 0)), "KEEP");
    assert_eq!(tag_of(outbound_at(&loaded, 1)), "KEEP-2");
    assert_eq!(
        tag_of(outbound_at(&loaded, count - 1)),
        format!("KEEP-{count}")
    );
    let probes = TAG_PROBES.with(std::cell::Cell::get);
    assert!(
        probes <= 2 * count,
        "{probes} tag probes for {count} duplicates: the rename must not rescan"
    );
}
