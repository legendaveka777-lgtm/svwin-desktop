//! Host tests for payload and meta-header parsing (no network).

use serde_json::{Value, json};
use svwin_subscription::{
    MetaParams, ShareLink, Subscription, SubscriptionError, SubscriptionUserInfo,
    parse_subscription,
};

fn headers(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs
        .iter()
        .map(|(name, value)| ((*name).to_string(), (*value).to_string()))
        .collect()
}

fn parse(body: &[u8], pairs: &[(&str, &str)]) -> Result<Subscription, SubscriptionError> {
    parse_subscription(body, &headers(pairs))
}

#[test]
fn json_array_parses_all_items() {
    let body = br#"[{"tag":"a","protocol":"vless"},{"tag":"b","protocol":"vmess"}]"#;
    let subscription = parse(body, &[]).expect("valid array");
    assert_eq!(subscription.items.len(), 2);
    assert_eq!(subscription.items[0].name.as_deref(), Some("a"));
    assert_eq!(subscription.items[1].name.as_deref(), Some("b"));
    assert_eq!(subscription.items[1].raw["protocol"], json!("vmess"));
    assert_eq!(subscription.meta, MetaParams::default());
}

#[test]
fn json_object_with_outbounds() {
    let body = br#"{"outbounds":[{"tag":"proxy"},{"tag":"direct","protocol":"freedom"}]}"#;
    let subscription = parse(body, &[]).expect("outbounds object");
    assert_eq!(subscription.items.len(), 2);
    assert_eq!(subscription.items[0].name.as_deref(), Some("proxy"));
    assert_eq!(subscription.items[1].raw["protocol"], json!("freedom"));
}

#[test]
fn base64_standard_with_padding() {
    let subscription = parse(b"W3sidGFnIjoiYSJ9XQ==", &[]).expect("standard base64");
    assert_eq!(subscription.items.len(), 1);
    assert_eq!(subscription.items[0].name.as_deref(), Some("a"));
}

#[test]
fn base64_standard_without_padding() {
    let subscription = parse(b"W3sidGFnIjoiYSJ9XQ", &[]).expect("unpadded standard base64");
    assert_eq!(subscription.items.len(), 1);
    assert_eq!(subscription.items[0].name.as_deref(), Some("a"));
}

#[test]
fn base64_url_safe_alphabet() {
    // `[{"tag": "ÿ"}]`; `_` is only valid in the URL-safe alphabet.
    let subscription = parse(b"W3sidGFnIjogIsO_In1d", &[]).expect("url-safe base64");
    assert_eq!(subscription.items[0].name.as_deref(), Some("ÿ"));
}

#[test]
fn base64_url_safe_with_padding() {
    // `[{"tag":"ÿ?x"}]`.
    let subscription = parse(b"W3sidGFnIjoiw78_eCJ9XQ==", &[]).expect("padded url-safe base64");
    assert_eq!(subscription.items[0].name.as_deref(), Some("ÿ?x"));
}

#[test]
fn base64_with_embedded_whitespace() {
    let subscription = parse(b"W3sidGFnIjoi\nYSJ9XQ==", &[]).expect("base64 with newline");
    assert_eq!(subscription.items[0].name.as_deref(), Some("a"));
}

#[test]
fn headers_fill_meta() {
    let subscription = parse(
        br#"[{"tag":"a"}]"#,
        &[
            ("profile-title", " My Provider "),
            ("profile-update-interval", "12"),
            ("profile-web-page-url", "https://panel.example/"),
            ("support-url", "https://panel.example/support"),
            ("fallback-url", "https://panel.example/fallback"),
            ("host", "panel.example"),
        ],
    )
    .expect("valid payload");
    let meta = subscription.meta;
    assert_eq!(meta.title.as_deref(), Some("My Provider"));
    assert_eq!(meta.update_interval_hours, Some(12));
    assert_eq!(meta.web_page_url.as_deref(), Some("https://panel.example/"));
    assert_eq!(
        meta.support_url.as_deref(),
        Some("https://panel.example/support")
    );
    assert_eq!(
        meta.fallback_url.as_deref(),
        Some("https://panel.example/fallback")
    );
    assert_eq!(meta.host.as_deref(), Some("panel.example"));
    assert_eq!(meta.userinfo, None);
}

#[test]
fn subscription_userinfo_full() {
    let subscription = parse(
        br#"[{"tag":"a"}]"#,
        &[(
            "subscription-userinfo",
            "upload=1; download=2; total=3; expire=4",
        )],
    )
    .expect("valid payload");
    assert_eq!(
        subscription.meta.userinfo,
        Some(SubscriptionUserInfo {
            upload: Some(1),
            download: Some(2),
            total: Some(3),
            expire: Some(4),
        })
    );
}

#[test]
fn subscription_userinfo_partial_and_garbage() {
    let subscription = parse(
        br#"[{"tag":"a"}]"#,
        &[(
            "subscription-userinfo",
            "upload=10; download=oops; total=20; expire=-5; unknown=7",
        )],
    )
    .expect("valid payload");
    assert_eq!(
        subscription.meta.userinfo,
        Some(SubscriptionUserInfo {
            upload: Some(10),
            download: None,
            total: Some(20),
            expire: None,
        })
    );
}

#[test]
fn subscription_userinfo_zero_is_kept() {
    let subscription = parse(
        br#"[{"tag":"a"}]"#,
        &[("subscription-userinfo", "upload=0; download=0")],
    )
    .expect("valid payload");
    assert_eq!(
        subscription.meta.userinfo,
        Some(SubscriptionUserInfo {
            upload: Some(0),
            download: Some(0),
            total: None,
            expire: None,
        })
    );
}

#[test]
fn subscription_userinfo_header_name_and_spacing_are_tolerant() {
    let subscription = parse(
        br#"[{"tag":"a"}]"#,
        &[(
            "Subscription-Userinfo",
            " Upload = 10 ;Download= 20; TOTAL =30;expire= 40 ;",
        )],
    )
    .expect("valid payload");
    assert_eq!(
        subscription.meta.userinfo,
        Some(SubscriptionUserInfo {
            upload: Some(10),
            download: Some(20),
            total: Some(30),
            expire: Some(40),
        })
    );
}

#[test]
fn subscription_userinfo_expire_only() {
    let subscription = parse(
        br#"[{"tag":"a"}]"#,
        &[("subscription-userinfo", "expire=1700000000")],
    )
    .expect("valid payload");
    assert_eq!(
        subscription.meta.userinfo,
        Some(SubscriptionUserInfo {
            expire: Some(1_700_000_000),
            ..SubscriptionUserInfo::default()
        })
    );
}

#[test]
fn subscription_userinfo_without_known_keys_is_ignored() {
    let subscription = parse(
        br#"[{"tag":"a"}]"#,
        &[("subscription-userinfo", "foo=1; bar=2")],
    )
    .expect("valid payload");
    assert_eq!(subscription.meta.userinfo, None);
}

#[test]
fn empty_body_is_empty_error() {
    assert_eq!(parse(b"", &[]), Err(SubscriptionError::Empty));
}

#[test]
fn whitespace_only_body_is_empty_error() {
    assert_eq!(parse(b" \r\n\t ", &[]), Err(SubscriptionError::Empty));
}

#[test]
fn invalid_base64_is_error() {
    assert_eq!(
        parse(b"!!!not base64!!!", &[]),
        Err(SubscriptionError::InvalidBase64)
    );
}

#[test]
fn decoded_base64_is_not_json() {
    // `hello world`.
    assert_eq!(
        parse(b"aGVsbG8gd29ybGQ=", &[]),
        Err(SubscriptionError::InvalidJson)
    );
}

#[test]
fn array_with_non_object_item_is_invalid_json() {
    assert_eq!(
        parse(br#"[{"tag":"a"},"oops"]"#, &[]),
        Err(SubscriptionError::InvalidJson)
    );
}

#[test]
fn empty_array_is_no_items() {
    assert_eq!(parse(b"[]", &[]), Err(SubscriptionError::NoItems));
}

#[test]
fn empty_outbounds_is_no_items() {
    assert_eq!(
        parse(br#"{"outbounds":[]}"#, &[]),
        Err(SubscriptionError::NoItems)
    );
}

#[test]
fn object_without_outbounds_is_invalid_json() {
    assert_eq!(
        parse(br#"{"api_version":1}"#, &[]),
        Err(SubscriptionError::InvalidJson)
    );
}

#[test]
fn base64_prefixed_header_value_is_decoded() {
    let subscription = parse(
        br#"[{"tag":"a"}]"#,
        &[(
            "profile-title",
            "base64:0JzQvtC5INC/0YDQvtCy0LDQudC00LXRgA==",
        )],
    )
    .expect("valid payload");
    assert_eq!(subscription.meta.title.as_deref(), Some("Мой провайдер"));
}

#[test]
fn header_names_are_case_insensitive() {
    let subscription = parse(
        br#"[{"tag":"a"}]"#,
        &[
            ("Profile-Title", "Case"),
            ("SUBSCRIPTION-USERINFO", "total=5"),
        ],
    )
    .expect("valid payload");
    assert_eq!(subscription.meta.title.as_deref(), Some("Case"));
    assert_eq!(
        subscription.meta.userinfo,
        Some(SubscriptionUserInfo {
            total: Some(5),
            ..SubscriptionUserInfo::default()
        })
    );
}

#[test]
fn remarks_wins_over_tag_and_name() {
    let subscription = parse(
        br#"[{"remarks":"r","tag":"t","name":"n"},{"tag":"t","name":"n"},{"name":"n"}]"#,
        &[],
    )
    .expect("valid payload");
    assert_eq!(subscription.items[0].name.as_deref(), Some("r"));
    assert_eq!(subscription.items[1].name.as_deref(), Some("t"));
    assert_eq!(subscription.items[2].name.as_deref(), Some("n"));
}

#[test]
fn no_headers_yields_default_meta() {
    let subscription = parse(br#"[{"tag":"a"}]"#, &[]).expect("valid payload");
    assert_eq!(subscription.meta, MetaParams::default());
}

#[test]
fn utf8_body_with_cyrillic_names() {
    let subscription = parse("[{\"tag\":\"Москва\"}]".as_bytes(), &[]).expect("utf-8 payload");
    assert_eq!(subscription.items[0].name.as_deref(), Some("Москва"));
}

#[test]
fn multiple_items_keep_raw_values() {
    let subscription = parse(b"eyJvdXRib3VuZHMiOlt7InRhZyI6IngifV19", &[]).expect("one outbound");
    assert_eq!(subscription.items.len(), 1);
    assert_eq!(subscription.items[0].raw["tag"], json!("x"));
}

#[test]
fn plain_share_list_body() {
    let body = b"vless://11111111-1111-1111-1111-111111111111@a.example:443?security=tls#A\n\
                 trojan://pass@b.example:8443#B\n";
    let subscription = parse(body, &[]).expect("plain share list");
    assert_eq!(subscription.items.len(), 2);
    assert_eq!(subscription.items[0].name.as_deref(), Some("A"));
    assert_eq!(subscription.items[0].raw, Value::Null);
    assert!(matches!(
        subscription.items[0].link,
        Some(ShareLink::Vless(_))
    ));
    assert_eq!(subscription.items[1].name.as_deref(), Some("B"));
    assert!(matches!(
        subscription.items[1].link,
        Some(ShareLink::Trojan(_))
    ));
}

#[test]
fn base64_encoded_share_list_body() {
    // base64 of the two-line share list above.
    let body = b"dmxlc3M6Ly8xMTExMTExMS0xMTExLTExMTEtMTExMS0xMTExMTExMTExMTFAYS5leGFtcGxlOjQ0MyNBCnRyb2phbjovL3Bhc3NAYi5leGFtcGxlOjg0NDMjQgo=";
    let subscription = parse(body, &[]).expect("base64 share list");
    assert_eq!(subscription.items.len(), 2);
    assert_eq!(subscription.items[0].name.as_deref(), Some("A"));
    assert_eq!(subscription.items[1].name.as_deref(), Some("B"));
}

#[test]
fn share_list_skips_broken_lines() {
    let body = b"vless://broken-without-port\n\
                 vless://11111111-1111-1111-1111-111111111111@a.example:443#A\n";
    let subscription = parse(body, &[]).expect("one valid line is enough");
    assert_eq!(subscription.items.len(), 1);
    assert_eq!(subscription.items[0].name.as_deref(), Some("A"));
}

#[test]
fn share_list_without_valid_lines_is_no_items() {
    assert_eq!(
        parse(b"vless://broken-without-port\n", &[]),
        Err(SubscriptionError::NoItems)
    );
}

#[test]
fn hwid_meta_flags_are_parsed() {
    let subscription = parse(
        br#"[{"tag":"a"}]"#,
        &[
            ("subscription-send-hwid-enabled", "false"),
            ("subscription-hwid-in-cookie-enable", "true"),
        ],
    )
    .expect("valid payload");
    assert_eq!(
        subscription.meta.subscription_send_hwid_enabled,
        Some(false)
    );
    assert_eq!(
        subscription.meta.subscription_hwid_in_cookie_enable,
        Some(true)
    );
}

#[test]
fn hwid_meta_names_are_case_insensitive() {
    let subscription = parse(
        br#"[{"tag":"a"}]"#,
        &[
            ("Subscription-Send-HWID-Enabled", " TRUE "),
            ("Subscription-HWID-In-Cookie-Enable", "0"),
        ],
    )
    .expect("valid payload");
    assert_eq!(subscription.meta.subscription_send_hwid_enabled, Some(true));
    assert_eq!(
        subscription.meta.subscription_hwid_in_cookie_enable,
        Some(false)
    );
}

#[test]
fn invalid_hwid_meta_values_are_ignored() {
    let subscription = parse(
        br#"[{"tag":"a"}]"#,
        &[
            ("subscription-send-hwid-enabled", "banana"),
            ("subscription-hwid-in-cookie-enable", ""),
        ],
    )
    .expect("valid payload");
    assert_eq!(subscription.meta.subscription_send_hwid_enabled, None);
    assert_eq!(subscription.meta.subscription_hwid_in_cookie_enable, None);
}

#[test]
fn first_hwid_meta_occurrence_wins() {
    let subscription = parse(
        br#"[{"tag":"a"}]"#,
        &[
            ("subscription-send-hwid-enabled", "false"),
            ("subscription-send-hwid-enabled", "true"),
        ],
    )
    .expect("valid payload");
    assert_eq!(
        subscription.meta.subscription_send_hwid_enabled,
        Some(false)
    );
}

#[test]
fn body_with_utf8_bom_parses() {
    let mut body = b"\xEF\xBB\xBF".to_vec();
    body.extend_from_slice(br#"[{"tag":"a"}]"#);
    let subscription = parse(&body, &[]).expect("BOM payload");
    assert_eq!(subscription.items.len(), 1);
    assert_eq!(subscription.items[0].name.as_deref(), Some("a"));
}

#[test]
fn bom_and_unicode_whitespace_around_json_are_tolerated() {
    let body = "\u{feff}\u{a0}[{\"tag\":\"a\"}]\u{a0}";
    let subscription = parse(body.as_bytes(), &[]).expect("BOM and NBSP payload");
    assert_eq!(subscription.items.len(), 1);
}

#[test]
fn bom_and_nbsp_only_body_is_empty() {
    assert_eq!(
        parse("\u{feff}\u{a0}\u{2003}".as_bytes(), &[]),
        Err(SubscriptionError::Empty)
    );
}

#[test]
fn base64_with_nbsp_whitespace_decodes() {
    // `[{"tag":"a"}]` with an NBSP inside the base64 text.
    let subscription = parse("W3sidGFnIjoi\u{a0}YSJ9XQ==".as_bytes(), &[]).expect("NBSP in base64");
    assert_eq!(subscription.items.len(), 1);
    assert_eq!(subscription.items[0].name.as_deref(), Some("a"));
}

#[test]
fn invalid_update_interval_warns() {
    let subscription =
        parse(br#"[{"tag":"a"}]"#, &[("profile-update-interval", "soon")]).expect("valid payload");
    assert_eq!(subscription.meta.update_interval_hours, None);
    assert!(
        subscription
            .warnings
            .iter()
            .any(|warning| warning.contains("profile-update-interval")),
        "{:?}",
        subscription.warnings
    );
}

#[test]
fn valid_update_interval_after_invalid_does_not_warn() {
    let subscription = parse(
        br#"[{"tag":"a"}]"#,
        &[
            ("profile-update-interval", "soon"),
            ("profile-update-interval", "12"),
        ],
    )
    .expect("valid payload");
    assert_eq!(subscription.meta.update_interval_hours, Some(12));
    assert!(
        subscription.warnings.is_empty(),
        "{:?}",
        subscription.warnings
    );
}

#[test]
fn playlist_documents_become_prefixed_items() {
    let body = r#"[
      {"remarks":"Профиль A","dns":{"servers":["1.1.1.1"]},
       "inbounds":[{"tag":"socks-in","protocol":"socks","port":1080}],
       "outbounds":[
         {"tag":"proxy","protocol":"vless","settings":{"vnext":[]}},
         {"tag":"direct","protocol":"freedom"},
         {"tag":"block","protocol":"blackhole"}
       ],
       "routing":{"rules":[{"type":"field","outboundTag":"direct","ip":["geoip:private"]}]}},
      {"remarks":"Профиль B","outbounds":[
         {"tag":"proxy","protocol":"vless","settings":{"vnext":[]}},
         {"tag":"proxy","protocol":"trojan","settings":{}}
       ]}
    ]"#;
    let subscription = parse(body.as_bytes(), &[]).expect("playlist");

    assert_eq!(
        subscription
            .items
            .iter()
            .map(|item| item.name.as_deref().expect("name"))
            .collect::<Vec<_>>(),
        vec!["Профиль A: proxy", "Профиль B: proxy", "Профиль B: proxy",],
        "plumbing outbounds are dropped, duplicates stay for the tag policy"
    );
    assert_eq!(subscription.items[0].raw["protocol"], json!("vless"));
    assert!(subscription.profile.is_some(), "default profile is kept");
    let profile = subscription.profile.expect("profile");
    assert_eq!(profile["remarks"], json!("Профиль A"));
    assert_eq!(profile["dns"]["servers"][0], json!("1.1.1.1"));
    assert_eq!(
        profile["routing"]["rules"][0]["outboundTag"],
        json!("direct")
    );
    assert!(
        subscription.warnings.is_empty(),
        "{:?}",
        subscription.warnings
    );
}

#[test]
fn base64_playlist_is_parsed() {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;

    let body = r#"[{"remarks":"P","outbounds":[{"tag":"proxy","protocol":"vless"}]}]"#;
    let encoded = STANDARD.encode(body);
    let subscription = parse(encoded.as_bytes(), &[]).expect("base64 playlist");
    assert_eq!(subscription.items.len(), 1);
    assert_eq!(
        subscription.items[0].name.as_deref(),
        Some("P: proxy"),
        "the remarks prefix survives base64"
    );
    assert!(subscription.profile.is_some());
}

#[test]
fn playlist_documents_without_remarks_keep_the_outbound_tag() {
    let subscription = parse(
        br#"[{"outbounds":[{"tag":"NL","protocol":"vless"}]},
             {"remarks":"","outbounds":[{"tag":"DE","protocol":"vless"}]}]"#,
        &[],
    )
    .expect("playlist");
    assert_eq!(subscription.items[0].name.as_deref(), Some("NL"));
    assert_eq!(subscription.items[1].name.as_deref(), Some("DE"));
}

#[test]
fn playlist_document_without_outbounds_warns() {
    let subscription = parse(
        br#"[{"remarks":"empty"},{"remarks":"ok","outbounds":[
             {"tag":"proxy","protocol":"vless"}]}]"#,
        &[],
    )
    .expect("playlist");
    assert_eq!(subscription.items.len(), 1);
    assert!(
        subscription
            .warnings
            .iter()
            .any(|warning| warning.contains("playlist document 1")),
        "{:?}",
        subscription.warnings
    );
}

#[test]
fn playlist_of_control_outbounds_only_has_no_items_but_a_warning() {
    let subscription = parse(
        br#"[{"remarks":"route","outbounds":[{"tag":"direct","protocol":"freedom"}]}]"#,
        &[],
    )
    .expect("a payload whose entries all failed is not an error");
    assert!(subscription.items.is_empty());
    assert!(!subscription.warnings.is_empty());
}

#[test]
fn base64_share_list_with_three_links_parses_all_servers() {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;

    let body = "vless://11111111-1111-1111-1111-111111111111@a.example:443?security=tls#NL-1\n\
                vless://22222222-2222-2222-2222-222222222222@b.example:8443?security=tls#DE-1\n\
                vless://33333333-3333-3333-3333-333333333333@c.example:2053#US-1";
    let encoded = STANDARD.encode(body);
    let subscription = parse(encoded.as_bytes(), &[]).expect("base64 link list");
    assert_eq!(subscription.items.len(), 3);
    assert_eq!(
        subscription
            .items
            .iter()
            .map(|item| item.name.as_deref().expect("fragment name"))
            .collect::<Vec<_>>(),
        vec!["NL-1", "DE-1", "US-1"]
    );
    assert!(
        subscription
            .items
            .iter()
            .all(|item| matches!(item.link, Some(ShareLink::Vless(_))))
    );
}

#[test]
fn always_hwid_meta_flag_is_parsed() {
    let subscription = parse(
        br#"[{"tag":"a"}]"#,
        &[("subscription-always-hwid-enable", "true")],
    )
    .expect("valid payload");
    assert_eq!(
        subscription.meta.subscription_always_hwid_enable,
        Some(true)
    );
}

#[test]
fn html_body_is_html_page_error_with_sanitized_preview() {
    let body = "<html><a href=\"https://panel.example/sub?token=SUPERSECRET\">open</a> \
                <meta http-equiv=\"refresh\" content=\"0;url=https://t.me/bot\"></html>";
    let error = parse(
        body.as_bytes(),
        &[("content-type", "text/html; charset=utf-8")],
    )
    .expect_err("html is not a subscription");
    match &error {
        SubscriptionError::HtmlPage {
            content_type,
            body_len,
            preview,
        } => {
            assert_eq!(content_type.as_deref(), Some("text/html; charset=utf-8"));
            assert_eq!(*body_len, body.len());
            assert!(preview.starts_with("<html>"), "preview: {preview:?}");
            assert!(
                !preview.contains("SUPERSECRET"),
                "preview must redact tokens: {preview:?}"
            );
            assert!(preview.chars().count() <= 80, "preview: {preview:?}");
        }
        other => panic!("expected HtmlPage, got {other:?}"),
    }
    let message = error.to_string();
    assert!(
        message.contains("web page instead of a subscription"),
        "{message}"
    );
    assert!(message.contains("text/html"), "{message}");
}

#[test]
fn html_body_without_content_type_is_detected_by_prolog() {
    let error = parse(b"<!DOCTYPE html><html><body>landing</body></html>", &[])
        .expect_err("html prolog is not a subscription");
    assert!(
        matches!(error, SubscriptionError::HtmlPage { .. }),
        "{error:?}"
    );
}

#[test]
fn provider_stub_single_vless_with_bad_userinfo_is_stub_error() {
    let body = "vless://not-a-uuid@203.0.113.10:443?security=tls#\
                Устройство%20не%20поддерживается\n";
    let error = parse(body.as_bytes(), &[]).expect_err("stub must fail");
    match &error {
        SubscriptionError::ProviderStub(message) => {
            assert!(message.contains("не поддерживается"), "{message}");
            assert!(message.contains("not a UUID"), "{message}");
        }
        other => panic!("expected ProviderStub, got {other:?}"),
    }
}

#[test]
fn provider_stub_single_entry_named_error_is_stub_even_with_uuid() {
    // A lone entry named like an import error is a placeholder even when
    // its userinfo happens to parse as a UUID.
    let body = "vless://11111111-1111-4111-8111-111111111111@203.0.113.10:443#\
                ОШИБКА_ИМПОРТА_КЛЮЧА\n";
    let error = parse(body.as_bytes(), &[]).expect_err("stub must fail");
    match &error {
        SubscriptionError::ProviderStub(message) => {
            assert!(message.contains("ОШИБКА_ИМПОРТА_КЛЮЧА"), "{message}");
        }
        other => panic!("expected ProviderStub, got {other:?}"),
    }
}

#[test]
fn provider_stub_json_vless_with_bad_user_id_is_stub_error() {
    let body = r#"[{"tag":"Устройство не поддерживается","protocol":"vless",
        "settings":{"vnext":[{"address":"203.0.113.10","port":443,
        "users":[{"id":"broken"}]}]}}]"#;
    let error = parse(body.as_bytes(), &[]).expect_err("stub must fail");
    assert!(
        matches!(&error, SubscriptionError::ProviderStub(message) if message.contains("не поддерживается")),
        "{error:?}"
    );
}

#[test]
fn provider_stub_three_entries_ru_zero_uuid_placeholder_is_stub_error() {
    // sub4 shape from the T265 audit: three different wordings, zero UUIDs,
    // placeholder endpoints (0.0.0.0 / :: / 127.0.0.1 at port 1).
    let body = "\
vless://00000000-0000-0000-0000-000000000000@0.0.0.0:1#Превышен%20лимит%20устройств\n\
vless://00000000-0000-0000-0000-000000000000@[::]:1#Это%20приложение%20не%20поддерживается\n\
vless://00000000-0000-0000-0000-000000000000@127.0.0.1:1#Скачайте%20Happ%20или%20INCY\n";
    let error = parse(body.as_bytes(), &[]).expect_err("all-stub payload must fail");
    match &error {
        SubscriptionError::ProviderStub(message) => {
            assert!(message.contains("stub entries"), "{message}");
            assert!(message.contains("Превышен лимит устройств"), "{message}");
            assert!(message.contains("не поддерживается"), "{message}");
            assert!(message.contains("Скачайте Happ или INCY"), "{message}");
            assert!(message.contains("placeholder endpoint"), "{message}");
        }
        other => panic!("expected ProviderStub, got {other:?}"),
    }
}

#[test]
fn provider_stub_three_entries_en_valid_uuids_real_hosts_is_stub_error() {
    // sub5/sub3 English shape: every name is a message to the user, but the
    // UUIDs are well-formed and the hosts look real — the name payload rule
    // (all strong markers) must still catch it.
    let body = "\
vless://11111111-1111-4111-8111-111111111111@a.example:443#Device%20not%20supported\n\
vless://22222222-2222-4222-8222-222222222222@b.example:443#Contact%20support\n\
vless://33333333-3333-4333-8333-333333333333@c.example:443#Subscription%20expired\n";
    let error = parse(body.as_bytes(), &[]).expect_err("all-stub payload must fail");
    match &error {
        SubscriptionError::ProviderStub(message) => {
            assert!(message.contains("stub entries"), "{message}");
            assert!(message.contains("Device not supported"), "{message}");
            assert!(message.contains("Contact support"), "{message}");
            assert!(message.contains("Subscription expired"), "{message}");
        }
        other => panic!("expected ProviderStub, got {other:?}"),
    }
}

#[test]
fn provider_stub_json_three_entries_hwid_zero_uuid_placeholder_is_stub_error() {
    // sub1 shape as JSON outbounds: only the first name carries the classic
    // marker; the HWID and client-switch messages are stubs too.
    let body = r#"[
        {"tag":"Приложение не поддерживается","protocol":"vless",
         "settings":{"vnext":[{"address":"0.0.0.0","port":1,
         "users":[{"id":"00000000-0000-0000-0000-000000000000"}]}]}},
        {"tag":"Включите HWID в настройках приложения","protocol":"vless",
         "settings":{"vnext":[{"address":"0.0.0.0","port":1,
         "users":[{"id":"00000000-0000-0000-0000-000000000000"}]}]}},
        {"tag":"Или перейдите на Happ/Incy","protocol":"vless",
         "settings":{"vnext":[{"address":"0.0.0.0","port":1,
         "users":[{"id":"00000000-0000-0000-0000-000000000000"}]}]}}
    ]"#;
    let error = parse(body.as_bytes(), &[]).expect_err("all-stub payload must fail");
    match &error {
        SubscriptionError::ProviderStub(message) => {
            assert!(message.contains("stub entries"), "{message}");
            assert!(message.contains("Включите HWID"), "{message}");
            assert!(message.contains("Happ/Incy"), "{message}");
            assert!(message.contains("placeholder endpoint"), "{message}");
        }
        other => panic!("expected ProviderStub, got {other:?}"),
    }
}

#[test]
fn provider_stub_placeholder_endpoints_with_neutral_names_is_stub_error() {
    // No name markers at all, valid UUIDs — but every endpoint is a
    // placeholder, which cannot be a usable server.
    let body = "\
vless://11111111-1111-4111-8111-111111111111@0.0.0.0:1#DE-1\n\
vless://22222222-2222-4222-8222-222222222222@0.0.0.0:1#DE-2\n\
vless://33333333-3333-4333-8333-333333333333@127.0.0.1:1#DE-3\n";
    let error = parse(body.as_bytes(), &[]).expect_err("all-stub payload must fail");
    match &error {
        SubscriptionError::ProviderStub(message) => {
            assert!(message.contains("stub entries"), "{message}");
            assert!(message.contains("placeholder endpoint"), "{message}");
            assert!(message.contains("DE-1"), "{message}");
        }
        other => panic!("expected ProviderStub, got {other:?}"),
    }
}

#[test]
fn mixed_stub_and_valid_entries_keep_valid_with_warning() {
    let body = "\
vless://00000000-0000-0000-0000-000000000000@0.0.0.0:1#Превышен%20лимит%20устройств\n\
vless://11111111-1111-4111-8111-111111111111@203.0.113.10:443?security=tls#Germany\n\
vless://00000000-0000-0000-0000-000000000000@0.0.0.0:1#Скачайте%20Happ\n";
    let subscription = parse(body.as_bytes(), &[]).expect("the valid server loads");
    assert_eq!(subscription.items.len(), 1);
    assert_eq!(subscription.items[0].name.as_deref(), Some("Germany"));
    assert!(
        subscription.warnings.iter().any(|warning| warning
            .contains("dropped 2 provider stub entries")
            && warning.contains("Превышен лимит устройств")),
        "warnings: {:?}",
        subscription.warnings
    );
}

#[test]
fn support_named_server_among_real_ones_is_not_a_stub() {
    let body = "vless://11111111-1111-1111-1111-111111111111@a.example:443#Support%20DE\n\
                vless://22222222-2222-2222-2222-222222222222@b.example:443#DE-1\n";
    let subscription = parse(body.as_bytes(), &[]).expect("real servers load");
    assert_eq!(subscription.items.len(), 2);
}

#[test]
fn url_meta_comes_from_query_and_fragment() {
    let meta = svwin_subscription::parse_url_meta(
        "https://example.com/sub?subscription-send-hwid-enabled=true\
         &subscription-hwid-in-cookie-enable=false#subscription-always-hwid-enable=1",
    );
    assert_eq!(meta.subscription_send_hwid_enabled, Some(true));
    assert_eq!(meta.subscription_hwid_in_cookie_enable, Some(false));
    assert_eq!(meta.subscription_always_hwid_enable, Some(true));

    let meta = svwin_subscription::parse_url_meta("https://example.com/sub");
    assert_eq!(meta, MetaParams::default());
    let meta = svwin_subscription::parse_url_meta("not a url");
    assert_eq!(meta, MetaParams::default());
}
