//! Share-link and subscription-item conversion into typed outbounds.

use serde_json::json;
use svwin_proto::config::{
    ConfigError, Flow, GrpcOptions, OutboundConfig, SecurityKind, SsMethod, TransportKind,
    WsOptions, XhttpMode,
};
use svwin_subscription::{
    ConvertError, ShareLink, SubscriptionItem, item_to_outbound, parse_share_line,
    parse_share_list, share_to_outbound,
};

const UUID: &str = "11111111-1111-1111-1111-111111111111";
/// base64url (no padding) of the 32 bytes `0..32`.
const REALITY_KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";

fn link(line: &str) -> ShareLink {
    parse_share_line(line).unwrap_or_else(|error| panic!("parse {line}: {error}"))
}

#[test]
fn vless_tls_ws_keeps_transport_and_tls() {
    let outbound = share_to_outbound(&link(&format!(
        "vless://{UUID}@ws.example.com:443?type=ws&security=tls&sni=cdn.example.com\
         &host=cdn.example.com&path=%2Fws&fp=firefox#WS"
    )))
    .expect("converts");

    let OutboundConfig::Vless { base, uuid, .. } = outbound else {
        panic!("expected VLESS");
    };
    assert_eq!(uuid.to_string(), UUID);
    assert_eq!(base.endpoint.host, "ws.example.com");
    assert_eq!(base.endpoint.port, 443);
    assert_eq!(
        base.transport,
        TransportKind::Ws(WsOptions {
            path: "/ws".to_string(),
            host: Some("cdn.example.com".to_string()),
            subprotocol: None,
        })
    );
    let SecurityKind::Tls(tls) = base.security else {
        panic!("expected TLS");
    };
    assert_eq!(tls.server_name.as_deref(), Some("cdn.example.com"));
    assert_eq!(tls.fingerprint.as_deref(), Some("firefox"));
}

#[test]
fn vless_reality_keeps_key_short_id_and_fingerprint() {
    let outbound = share_to_outbound(&link(&format!(
        "vless://{UUID}@reality.example.com:443?type=tcp&security=reality\
         &sni=www.example.com&pbk={REALITY_KEY}&sid=0123456789abcdef&fp=chrome#R"
    )))
    .expect("converts");

    let OutboundConfig::Vless { base, .. } = outbound else {
        panic!("expected VLESS");
    };
    let SecurityKind::Reality(reality) = base.security else {
        panic!("expected REALITY");
    };
    assert_eq!(reality.server_name.as_deref(), Some("www.example.com"));
    assert_eq!(
        reality.public_key,
        std::array::from_fn::<u8, 32, _>(|index| index as u8)
    );
    assert_eq!(
        reality.short_id,
        vec![0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef]
    );
    assert_eq!(reality.fingerprint.as_deref(), Some("chrome"));
}

#[test]
fn vless_vision_flow_is_kept() {
    let outbound = share_to_outbound(&link(&format!(
        "vless://{UUID}@vision.example.com:443?type=tcp&security=tls\
         &sni=vision.example.com&flow=xtls-rprx-vision&encryption=none#V"
    )))
    .expect("converts");

    let OutboundConfig::Vless { base, flow, .. } = outbound else {
        panic!("expected VLESS");
    };
    assert_eq!(flow, Some(Flow::XtlsRprxVision));
    assert!(matches!(base.security, SecurityKind::Tls(_)));
}

#[test]
fn vless_grpc_service_name_and_alpn() {
    let outbound = share_to_outbound(&link(&format!(
        "vless://{UUID}@grpc.example.com:443?type=grpc&security=tls\
         &sni=grpc.example.com&serviceName=svc&alpn=h2#G"
    )))
    .expect("converts");

    let OutboundConfig::Vless { base, .. } = outbound else {
        panic!("expected VLESS");
    };
    assert_eq!(
        base.transport,
        TransportKind::Grpc(GrpcOptions {
            service_name: "svc".to_string(),
        })
    );
    let SecurityKind::Tls(tls) = base.security else {
        panic!("expected TLS");
    };
    assert_eq!(tls.alpn, vec![b"h2".to_vec()]);
}

#[test]
fn vless_xhttp_keeps_path_host_mode_and_extra() {
    let outbound = share_to_outbound(&link(&format!(
        "vless://{UUID}@xhttp.example.com:443?type=xhttp&security=reality\
         &sni=www.example.com&pbk={REALITY_KEY}&sid=0123456789abcdef&fp=chrome\
         &path=%2Fv1%2Fsync&host=cdn.example.com&mode=stream-up\
         &extra=%7B%22xmux%22%3A%7B%22cMaxReuseTimes%22%3A64%7D%7D#X"
    )))
    .expect("xmux in extra must not fail conversion");

    let OutboundConfig::Vless { base, .. } = outbound else {
        panic!("expected VLESS");
    };
    let TransportKind::Xhttp(options) = base.transport else {
        panic!("expected XHTTP");
    };
    assert_eq!(options.host.as_deref(), Some("cdn.example.com"));
    assert_eq!(options.path, "/v1/sync");
    assert_eq!(options.mode, XhttpMode::StreamUp);
    // `extra` is copied verbatim; the fields SvWin does not interpret stay.
    assert_eq!(
        options.extra.other.get("xmux").map(|value| value.to_json()),
        Some(json!({"cMaxReuseTimes": 64}))
    );
}

#[test]
fn trojan_ws_tls_keeps_password() {
    let outbound = share_to_outbound(&link(
        "trojan://p%40ss@trojan.example.com:8443?type=ws&security=tls\
         &sni=trojan.example.com&path=%2Ftj#TJ",
    ))
    .expect("converts");

    let OutboundConfig::Trojan { base, password } = outbound else {
        panic!("expected Trojan");
    };
    assert_eq!(password.expose(), "p@ss");
    assert_eq!(base.endpoint.host, "trojan.example.com");
    assert_eq!(base.endpoint.port, 8443);
    assert_eq!(
        base.transport,
        TransportKind::Ws(WsOptions {
            path: "/tj".to_string(),
            // V8: an unset WS Host falls back to the endpoint host (Xray compatible).
            host: Some("trojan.example.com".to_string()),
            subprotocol: None,
        })
    );
    let SecurityKind::Tls(tls) = base.security else {
        panic!("expected TLS");
    };
    assert_eq!(tls.server_name.as_deref(), Some("trojan.example.com"));
}

#[test]
fn shadowsocks_keeps_method_password_and_endpoint() {
    let outbound = share_to_outbound(&link("ss://aes-256-gcm:secret@ss.example.com:8388#SS"))
        .expect("converts");

    let OutboundConfig::Shadowsocks {
        endpoint,
        method,
        password,
        ..
    } = outbound
    else {
        panic!("expected Shadowsocks");
    };
    assert_eq!(endpoint.host, "ss.example.com");
    assert_eq!(endpoint.port, 8388);
    assert_eq!(method, SsMethod::Aes256Gcm);
    assert_eq!(password.expose(), "secret");
}

#[test]
fn raw_json_item_is_parsed() {
    let item = SubscriptionItem {
        name: Some("raw".to_string()),
        raw: json!({
            "protocol": "vless",
            "settings": {
                "vnext": [{
                    "address": "raw.example.com",
                    "port": 443,
                    "users": [{"id": UUID}]
                }]
            },
            "streamSettings": {
                "network": "ws",
                "security": "tls",
                "tlsSettings": {"serverName": "raw.example.com"},
                "wsSettings": {"path": "/raw"}
            }
        }),
        link: None,
    };

    let OutboundConfig::Vless { base, .. } = item_to_outbound(&item).expect("converts") else {
        panic!("expected VLESS");
    };
    assert_eq!(base.endpoint.host, "raw.example.com");
    assert_eq!(
        base.transport,
        TransportKind::Ws(WsOptions {
            path: "/raw".to_string(),
            host: Some("raw.example.com".to_string()),
            subprotocol: None,
        })
    );
}

#[test]
fn broken_raw_item_reports_config_error() {
    let item = SubscriptionItem {
        name: None,
        raw: json!({"protocol": "vless", "settings": {}}),
        link: None,
    };

    match item_to_outbound(&item) {
        Err(ConvertError::Config(ConfigError::InvalidField { path, .. })) => {
            assert_eq!(path, "$.settings.vnext");
        }
        other => panic!("expected Config(InvalidField), got {other:?}"),
    }
}

#[test]
fn unknown_scheme_is_unsupported() {
    let link = link("hysteria2://user@example.com:443?sni=example.com#H2");
    assert!(matches!(
        share_to_outbound(&link),
        Err(ConvertError::UnsupportedScheme(scheme)) if scheme == "hysteria2"
    ));
}

#[test]
fn vmess_is_not_mapped_yet() {
    // base64 of a sanitized vmess JSON payload.
    let link = link(
        "vmess://eyJ2IjoiMiIsInBzIjoiVk0gTm9kZSIsImFkZCI6InZtLmV4YW1wbGUuY29tIiwicG9ydCI6IjQ0MyIsImlkIjoiMTExMTExMTEtMTExMS0xMTExLTExMTEtMTExMTExMTExMTExIiwiYWlkIjoiMCIsInNjeSI6ImF1dG8iLCJuZXQiOiJ3cyIsInBhdGgiOiIvdm0iLCJ0bHMiOiJ0bHMiLCJzbmkiOiJ2bS5leGFtcGxlLmNvbSJ9",
    );
    assert!(matches!(
        share_to_outbound(&link),
        Err(ConvertError::UnsupportedScheme(scheme)) if scheme == "vmess"
    ));
}

#[test]
fn server_host_and_port_are_preserved() {
    let outbound = share_to_outbound(&link(&format!(
        "vless://{UUID}@203.0.113.7:8443?security=tls&sni=edge.example.com"
    )))
    .expect("converts");

    let OutboundConfig::Vless { base, .. } = outbound else {
        panic!("expected VLESS");
    };
    assert_eq!(base.endpoint.host, "203.0.113.7");
    assert_eq!(base.endpoint.port, 8443);
}

#[test]
fn several_items_convert_in_order() {
    let text = format!(
        "vless://{UUID}@a.example.com:443?security=tls&sni=a.example.com#A\n\
         trojan://pass@b.example.com:8443?security=tls&sni=b.example.com#B\n\
         ss://aes-256-gcm:secret@c.example.com:8388#C\n"
    );
    let links: Vec<ShareLink> = parse_share_list(&text)
        .into_iter()
        .map(|entry| entry.expect("valid link"))
        .collect();
    let outbounds: Vec<OutboundConfig> = links
        .iter()
        .map(|link| share_to_outbound(link).expect("converts"))
        .collect();

    assert_eq!(outbounds.len(), 3);
    assert!(matches!(outbounds[0], OutboundConfig::Vless { .. }));
    assert!(matches!(outbounds[1], OutboundConfig::Trojan { .. }));
    assert!(matches!(outbounds[2], OutboundConfig::Shadowsocks { .. }));
}
