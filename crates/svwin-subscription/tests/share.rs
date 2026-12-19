//! Share-link parsing tests (`vless://`, `vmess://`, `trojan://`, `ss://`).

use std::collections::BTreeMap;

use svwin_subscription::{ShareError, ShareLink, parse_share_line, parse_share_list};

const UUID: &str = "11111111-1111-1111-1111-111111111111";

fn params(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
        .collect()
}

fn vless(line: &str) -> svwin_subscription::VlessLink {
    match parse_share_line(line).expect("valid vless link") {
        ShareLink::Vless(link) => link,
        other => panic!("expected vless, got {other:?}"),
    }
}

#[test]
fn vless_parses_all_parts() {
    let line = format!(
        "vless://{UUID}@example.com:443?type=tcp&security=reality&sni=example.com\
         &pbk=public-key&sid=0123&flow=xtls-rprx-vision#Node"
    );
    let link = vless(&line);
    assert_eq!(link.name.as_deref(), Some("Node"));
    assert_eq!(link.host, "example.com");
    assert_eq!(link.port, 443);
    assert_eq!(link.uuid, UUID);
    assert_eq!(
        link.params,
        params(&[
            ("type", "tcp"),
            ("security", "reality"),
            ("sni", "example.com"),
            ("pbk", "public-key"),
            ("sid", "0123"),
            ("flow", "xtls-rprx-vision"),
        ])
    );
}

#[test]
fn vless_name_is_percent_decoded() {
    // `%20` becomes a space, `+` stays a plus in the fragment, UTF-8 survives.
    let link = vless(&format!(
        "vless://{UUID}@example.com:443#Node%20%E2%9C%93+A"
    ));
    assert_eq!(link.name.as_deref(), Some("Node ✓+A"));
}

#[test]
fn vless_query_values_are_percent_decoded() {
    let link = vless(&format!(
        "vless://{UUID}@example.com:443?type=ws&path=%2Fws%3Fed%3D2048&host=cdn.example.com\
         &serviceName=grpc&security=tls"
    ));
    assert_eq!(
        link.params.get("path").map(String::as_str),
        Some("/ws?ed=2048")
    );
    assert_eq!(
        link.params.get("host").map(String::as_str),
        Some("cdn.example.com")
    );
    assert_eq!(
        link.params.get("serviceName").map(String::as_str),
        Some("grpc")
    );
}

#[test]
fn vless_ipv6_host_is_unbracketed() {
    let link = vless(&format!("vless://{UUID}@[::1]:443?security=tls#v6"));
    assert_eq!(link.host, "::1");
    assert_eq!(link.port, 443);
}

#[test]
fn vless_without_port_is_error() {
    assert_eq!(
        parse_share_line(&format!("vless://{UUID}@example.com#x")),
        Err(ShareError::MissingPort)
    );
}

#[test]
fn vless_without_userinfo_is_error() {
    assert_eq!(
        parse_share_line("vless://example.com:443"),
        Err(ShareError::MissingUserInfo)
    );
}

#[test]
fn vless_invalid_port_is_error() {
    assert_eq!(
        parse_share_line(&format!("vless://{UUID}@example.com:99999")),
        Err(ShareError::InvalidPort)
    );
}

#[test]
fn trojan_parses_password_and_query() {
    let line = "trojan://p%40ssw0rd@example.com:8443?sni=example.com&type=ws&path=%2Ftj#TJ%20Node";
    let ShareLink::Trojan(link) = parse_share_line(line).expect("valid trojan") else {
        panic!("expected trojan");
    };
    assert_eq!(link.name.as_deref(), Some("TJ Node"));
    assert_eq!(link.host, "example.com");
    assert_eq!(link.port, 8443);
    assert_eq!(link.password, "p@ssw0rd");
    assert_eq!(
        link.params,
        params(&[("sni", "example.com"), ("type", "ws"), ("path", "/tj")])
    );
}

#[test]
fn ss_sip002_base64_userinfo() {
    // base64("chacha20-ietf-poly1305:secret").
    let line = "ss://Y2hhY2hhMjAtaWV0Zi1wb2x5MTMwNTpzZWNyZXQ=@example.com:8388#SS%20Node";
    let ShareLink::Shadowsocks(link) = parse_share_line(line).expect("valid ss") else {
        panic!("expected shadowsocks");
    };
    assert_eq!(link.name.as_deref(), Some("SS Node"));
    assert_eq!(link.host, "example.com");
    assert_eq!(link.port, 8388);
    assert_eq!(link.method, "chacha20-ietf-poly1305");
    assert_eq!(link.password, "secret");
    assert!(link.params.is_empty());
}

#[test]
fn ss_sip002_plain_userinfo_with_plugin() {
    let line = "ss://aes-256-gcm:p%40ss@example.com:8388/?plugin=v2ray-plugin%3Btls#plugin";
    let ShareLink::Shadowsocks(link) = parse_share_line(line).expect("valid ss") else {
        panic!("expected shadowsocks");
    };
    assert_eq!(link.method, "aes-256-gcm");
    assert_eq!(link.password, "p@ss");
    assert_eq!(link.host, "example.com");
    assert_eq!(link.port, 8388);
    assert_eq!(
        link.params.get("plugin").map(String::as_str),
        Some("v2ray-plugin;tls")
    );
}

#[test]
fn ss_legacy_fully_encoded() {
    // base64("aes-256-gcm:pa55@example.com:8388").
    let line = "ss://YWVzLTI1Ni1nY206cGE1NUBleGFtcGxlLmNvbTo4Mzg4#Legacy";
    let ShareLink::Shadowsocks(link) = parse_share_line(line).expect("valid ss") else {
        panic!("expected shadowsocks");
    };
    assert_eq!(link.name.as_deref(), Some("Legacy"));
    assert_eq!(link.host, "example.com");
    assert_eq!(link.port, 8388);
    assert_eq!(link.method, "aes-256-gcm");
    assert_eq!(link.password, "pa55");
}

#[test]
fn ss_url_safe_base64_without_padding() {
    // url-safe base64 without padding of "aes-256-gcm:???@example.com:8388".
    let line = "ss://YWVzLTI1Ni1nY206Pz8_QGV4YW1wbGUuY29tOjgzODg#urlsafe";
    let ShareLink::Shadowsocks(link) = parse_share_line(line).expect("valid ss") else {
        panic!("expected shadowsocks");
    };
    assert_eq!(link.method, "aes-256-gcm");
    assert_eq!(link.password, "???");
    assert_eq!(link.host, "example.com");
    assert_eq!(link.port, 8388);
}

#[test]
fn ss_invalid_payload_is_error() {
    assert!(matches!(
        parse_share_line("ss://!!!not-base64!!!"),
        Err(ShareError::InvalidShadowsocks { .. })
    ));
}

#[test]
fn vmess_parses_json_payload() {
    // base64 of a sanitized vmess JSON object.
    let line = "vmess://eyJ2IjoiMiIsInBzIjoiVk0gTm9kZSIsImFkZCI6InZtLmV4YW1wbGUuY29tIiwicG9ydCI6IjQ0MyIsImlkIjoiMTExMTExMTEtMTExMS0xMTExLTExMTEtMTExMTExMTExMTExIiwiYWlkIjoiMCIsInNjeSI6ImF1dG8iLCJuZXQiOiJ3cyIsInBhdGgiOiIvdm0iLCJ0bHMiOiJ0bHMiLCJzbmkiOiJ2bS5leGFtcGxlLmNvbSJ9";
    let ShareLink::Vmess(link) = parse_share_line(line).expect("valid vmess") else {
        panic!("expected vmess");
    };
    assert_eq!(link.name.as_deref(), Some("VM Node"));
    assert_eq!(link.host, "vm.example.com");
    assert_eq!(link.port, 443);
    assert_eq!(link.uuid, UUID);
    assert_eq!(link.alter_id, 0);
    assert_eq!(link.cipher.as_deref(), Some("auto"));
    assert_eq!(
        link.params,
        params(&[
            ("net", "ws"),
            ("path", "/vm"),
            ("tls", "tls"),
            ("sni", "vm.example.com"),
        ])
    );
}

#[test]
fn vmess_accepts_numeric_port_and_aid() {
    let json =
        format!(r#"{{"v":"2","ps":"n","add":"vm.example.com","port":8443,"id":"{UUID}","aid":2}}"#);
    let line = format!("vmess://{}", base64_std(json.as_bytes()));
    let ShareLink::Vmess(link) = parse_share_line(&line).expect("valid vmess") else {
        panic!("expected vmess");
    };
    assert_eq!(link.port, 8443);
    assert_eq!(link.alter_id, 2);
    assert_eq!(link.cipher, None);
}

#[test]
fn vmess_invalid_json_is_error() {
    // base64("not json").
    assert!(matches!(
        parse_share_line("vmess://bm90IGpzb24="),
        Err(ShareError::InvalidVmess { .. })
    ));
}

#[test]
fn unknown_scheme_is_not_an_error() {
    let line = "hysteria2://user@example.com:443?sni=example.com#H2";
    let link = parse_share_line(line).expect("unknown schemes are kept");
    let ShareLink::Unknown { scheme, raw } = link else {
        panic!("expected unknown");
    };
    assert_eq!(scheme, "hysteria2");
    assert_eq!(raw, line);
}

#[test]
fn missing_scheme_is_error() {
    assert_eq!(
        parse_share_line("not a link"),
        Err(ShareError::MissingScheme)
    );
    assert_eq!(parse_share_line("   "), Err(ShareError::Empty));
}

#[test]
fn list_skips_blank_lines_and_comments() {
    let text = "\n# provider comment\nvless://11111111-1111-1111-1111-111111111111@a.example:443#A\n\n\
                trojan://pass@b.example:8443#B\n";
    let entries = parse_share_list(text);
    assert_eq!(entries.len(), 2);
    assert!(matches!(entries[0], Ok(ShareLink::Vless(_))));
    assert!(matches!(entries[1], Ok(ShareLink::Trojan(_))));
}

#[test]
fn list_keeps_broken_lines_in_order() {
    let text = "vless://11111111-1111-1111-1111-111111111111@a.example:443#A\n\
                vless://broken-without-port\n\
                hysteria2://user@c.example:443#C\n";
    let entries = parse_share_list(text);
    assert_eq!(entries.len(), 3);
    assert!(matches!(entries[0], Ok(ShareLink::Vless(_))));
    assert_eq!(entries[1], Err(ShareError::MissingPort));
    assert!(matches!(entries[2], Ok(ShareLink::Unknown { .. })));
}

#[test]
fn empty_list_is_empty() {
    assert!(parse_share_list("").is_empty());
    assert!(parse_share_list("\n# only a comment\n").is_empty());
}

/// Standard base64 with padding, independent of the crate under test.
fn base64_std(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = chunk.get(1).copied().map_or(0, u32::from);
        let b2 = chunk.get(2).copied().map_or(0, u32::from);
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(char::from(ALPHABET[(triple >> 18) as usize & 0x3F]));
        out.push(char::from(ALPHABET[(triple >> 12) as usize & 0x3F]));
        if chunk.len() > 1 {
            out.push(char::from(ALPHABET[(triple >> 6) as usize & 0x3F]));
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(char::from(ALPHABET[triple as usize & 0x3F]));
        } else {
            out.push('=');
        }
    }
    out
}
