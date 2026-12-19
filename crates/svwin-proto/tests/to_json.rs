//! Round-trip tests: `parse_outbound_value(to_xray_json(x)) == x`.

use std::time::Duration;

use svwin_proto::config::SecretString;
use svwin_proto::config::{
    Congestion, Endpoint, FinalMask, Flow, GrpcOptions, HeaderCustomMask, HttpOptions,
    HttpUpgradeOptions, MaskItem, MaskItemKind, MaskSequence, MkcpHeader, MkcpOptions, MuxConfig,
    OutboundBase, OutboundConfig, PreconnectConfig, PreconnectMode, RealityOptions, SecurityKind,
    SockOpt, SsMethod, SsPlugin, TcpMask, TlsOptions, TlsVersion, TransportKind, Udp443Policy,
    UdpRelayMode, VmessCipher, WgPeer, WsOptions, XhttpExtra, XhttpMode, parse_outbound_value,
};

const UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";

fn base(tag: &str) -> OutboundBase {
    OutboundBase {
        tag: tag.to_string(),
        endpoint: Endpoint {
            host: "proxy.example.com".to_string(),
            port: 443,
        },
        transport: TransportKind::Tcp,
        security: SecurityKind::None,
        finalmask: FinalMask::default(),
        mux: MuxConfig::default(),
        preconnect: PreconnectConfig::default(),
        sockopt: SockOpt::default(),
    }
}

fn tls(server_name: &str) -> TlsOptions {
    TlsOptions {
        server_name: Some(server_name.to_string()),
        alpn: Vec::new(),
        allow_insecure: false,
        min_version: TlsVersion::Tls13,
        fingerprint: None,
    }
}

fn reality() -> RealityOptions {
    RealityOptions {
        server_name: Some("www.example.com".to_string()),
        mldsa65_verify: Some(vec![0x42; 1952]),
        public_key: std::array::from_fn(|index| index as u8),
        short_id: vec![0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef],
        fingerprint: Some("chrome".to_string()),
        spider_x: Some("/".to_string()),
        reality_timeout: Some(Duration::from_secs(10)),
    }
}

fn uuid() -> uuid::Uuid {
    UUID.parse().expect("test UUID")
}

fn round_trip(outbound: OutboundConfig) {
    let json = outbound.to_xray_json();
    let parsed =
        parse_outbound_value(&json).unwrap_or_else(|error| panic!("parse {json}: {error}"));
    assert_eq!(parsed, outbound, "round trip failed for {json}");
}

#[test]
fn vless_ws_tls_round_trip() {
    let mut base = base("ws-node");
    base.transport = TransportKind::Ws(WsOptions {
        path: "/ws".to_string(),
        host: Some("cdn.example.com".to_string()),
        subprotocol: Some("early-data".to_string()),
    });
    base.security = SecurityKind::Tls(TlsOptions {
        server_name: Some("cdn.example.com".to_string()),
        alpn: vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        allow_insecure: false,
        min_version: TlsVersion::Tls12,
        fingerprint: Some("firefox".to_string()),
    });
    round_trip(OutboundConfig::Vless {
        base,
        uuid: uuid(),
        flow: None,
        encryption: None,
    });
}

#[test]
fn vless_reality_vision_round_trip() {
    let mut base = base("reality-node");
    base.security = SecurityKind::Reality(reality());
    round_trip(OutboundConfig::Vless {
        base,
        uuid: uuid(),
        flow: Some(Flow::XtlsRprxVision),
        encryption: None,
    });
}

#[test]
fn vless_shadowtls_round_trip() {
    let mut base = base("shadowtls-node");
    base.security = SecurityKind::ShadowTls(svwin_proto::config::ShadowTlsOptions {
        server_name: Some("www.example.com".to_string()),
        password: SecretString::new("secret"),
        version: 3,
    });
    round_trip(OutboundConfig::Vless {
        base,
        uuid: uuid(),
        flow: None,
        encryption: None,
    });
}

#[test]
fn vmess_grpc_tls_round_trip() {
    let mut base = base("vmess-node");
    base.transport = TransportKind::Grpc(GrpcOptions {
        service_name: "svc".to_string(),
    });
    base.security = SecurityKind::Tls(TlsOptions {
        alpn: vec![b"h2".to_vec()],
        ..tls("grpc.example.com")
    });
    round_trip(OutboundConfig::Vmess {
        base,
        uuid: uuid(),
        alter_id: 0,
        cipher: VmessCipher::Chacha20Poly1305,
    });
}

#[test]
fn trojan_tcp_tls_round_trip() {
    let mut base = base("trojan-node");
    base.security = SecurityKind::Tls(tls("trojan.example.com"));
    round_trip(OutboundConfig::Trojan {
        base,
        password: SecretString::new("p@ss"),
    });
}

#[test]
fn shadowsocks_round_trip() {
    round_trip(OutboundConfig::Shadowsocks {
        tag: "ss-node".to_string(),
        endpoint: Endpoint {
            host: "ss.example.com".to_string(),
            port: 8388,
        },
        method: SsMethod::ChaCha20Poly1305,
        password: SecretString::new("secret"),
        plugin: Some(SsPlugin {
            name: "obfs-local".to_string(),
            options: Some("obfs=http".to_string()),
        }),
        udp: true,
        mux: MuxConfig {
            enabled: true,
            concurrency: Some(8),
            xudp_concurrency: Some(4),
            xudp_proxy_udp443: Udp443Policy::Allow,
        },
    });
}

#[test]
fn wireguard_round_trip() {
    round_trip(OutboundConfig::WireGuard {
        tag: "wg-node".to_string(),
        private_key: SecretString::new("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="),
        peers: vec![WgPeer {
            public_key: "Hx4dHBsaGRgXFhUUExIREA8ODQwLCgkIBwYFBAMCAQA=".to_string(),
            endpoint: Some("203.0.113.7:51820".to_string()),
            allowed_ips: vec!["0.0.0.0/0".to_string(), "::/0".to_string()],
            keep_alive: Some(25),
        }],
        mtu: 1280,
    });
}

#[test]
fn direct_and_block_round_trip() {
    round_trip(OutboundConfig::Direct);
    round_trip(OutboundConfig::Block);
}

#[test]
fn vless_httpupgrade_transport_round_trip() {
    let mut base = base("http-node");
    base.transport = TransportKind::HttpUpgrade(HttpUpgradeOptions {
        host: Some("cdn.example.com".to_string()),
        path: "/up".to_string(),
    });
    base.security = SecurityKind::Tls(TlsOptions {
        alpn: vec![b"http/1.1".to_vec()],
        ..tls("cdn.example.com")
    });
    round_trip(OutboundConfig::Vless {
        base,
        uuid: uuid(),
        flow: None,
        encryption: None,
    });
}

#[test]
fn vless_xhttp_transport_round_trip() {
    let mut base = base("xhttp-node");
    base.transport = TransportKind::Xhttp(HttpOptions {
        host: Some("edge.example.com".to_string()),
        path: "/x".to_string(),
        mode: XhttpMode::PacketUp,
        extra: XhttpExtra::default(),
    });
    base.security = SecurityKind::Tls(TlsOptions {
        alpn: vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        ..tls("edge.example.com")
    });
    round_trip(OutboundConfig::Vless {
        base,
        uuid: uuid(),
        flow: None,
        encryption: None,
    });
}

#[test]
fn non_utf8_alpn_ids_are_omitted() {
    let outbound = OutboundConfig::Vless {
        base: OutboundBase {
            security: SecurityKind::Tls(TlsOptions {
                alpn: vec![vec![0xff], b"h2".to_vec()],
                ..tls("a.example.com")
            }),
            ..base("alpn-node")
        },
        uuid: uuid(),
        flow: None,
        encryption: None,
    };

    let json = outbound.to_xray_json();
    assert_eq!(
        json["streamSettings"]["tlsSettings"]["alpn"],
        serde_json::json!(["h2"])
    );
}

#[test]
fn mux_and_sockopt_round_trip() {
    let mut base = base("options-node");
    base.mux = MuxConfig {
        enabled: true,
        concurrency: Some(8),
        xudp_concurrency: Some(16),
        xudp_proxy_udp443: Udp443Policy::Reject,
    };
    base.sockopt = SockOpt {
        mark: Some(255),
        tcp_no_delay: Some(true),
        tcp_fast_open: Some(false),
        domain_strategy: Some("UseIP".to_string()),
        happy_eyeballs: Some("off".to_string()),
        dial_timeout: Some(Duration::from_secs(12)),
    };
    round_trip(OutboundConfig::Vless {
        base,
        uuid: uuid(),
        flow: None,
        encryption: None,
    });
}

#[test]
fn preconnect_round_trip() {
    let mut base = base("preconnect-node");
    base.preconnect = PreconnectConfig {
        mode: PreconnectMode::On,
        connections: Some(3),
        ttl_seconds: Some(15),
    };
    let outbound = OutboundConfig::Vless {
        base,
        uuid: uuid(),
        flow: None,
        encryption: None,
    };
    let json = outbound.to_xray_json();
    assert_eq!(
        json["preconnect"],
        serde_json::json!({"mode": "on", "enabled": true, "connections": 3, "ttlSeconds": 15})
    );
    round_trip(outbound);
}

#[test]
fn preconnect_off_round_trip_and_auto_is_omitted() {
    let mut off = base("preconnect-off");
    off.preconnect = PreconnectConfig {
        mode: PreconnectMode::Off,
        connections: None,
        ttl_seconds: None,
    };
    let outbound = OutboundConfig::Vless {
        base: off,
        uuid: uuid(),
        flow: None,
        encryption: None,
    };
    let json = outbound.to_xray_json();
    assert_eq!(
        json["preconnect"],
        serde_json::json!({"mode": "off", "enabled": false})
    );
    round_trip(outbound);

    // The default (`auto`, unsized) is omitted, like other defaults.
    let auto = OutboundConfig::Vless {
        base: base("preconnect-auto"),
        uuid: uuid(),
        flow: None,
        encryption: None,
    };
    let json = auto.to_xray_json();
    assert!(json.get("preconnect").is_none(), "json: {json}");
    round_trip(auto);
}

#[test]
fn anytls_round_trip() {
    let mut base = base("anytls-node");
    base.security = SecurityKind::Tls(tls("any.example.com"));
    round_trip(OutboundConfig::AnyTls {
        base,
        password: SecretString::new("secret"),
    });
}

#[test]
fn naive_round_trip() {
    let mut base = base("naive-node");
    base.security = SecurityKind::Tls(TlsOptions {
        alpn: vec![b"h2".to_vec()],
        ..tls("naive.example.com")
    });
    round_trip(OutboundConfig::Naive {
        base,
        username: SecretString::new("user"),
        password: SecretString::new("pass"),
    });
}

#[test]
fn tuic_round_trip() {
    round_trip(OutboundConfig::Tuic {
        tag: "tuic-node".to_string(),
        endpoint: Endpoint {
            host: "tuic.example.com".to_string(),
            port: 443,
        },
        uuid: uuid(),
        password: SecretString::new("secret"),
        congestion: Congestion::Bbr,
        udp_relay_mode: UdpRelayMode::Quic,
        tls: TlsOptions {
            alpn: vec![b"h3".to_vec()],
            ..tls("tuic.example.com")
        },
    });
}

#[test]
fn vless_mkcp_round_trip() {
    let mut base = base("mkcp-node");
    base.transport = TransportKind::Mkcp(MkcpOptions {
        mtu: 1200,
        tti: 30,
        uplink_capacity: 4,
        downlink_capacity: 8,
        congestion: true,
        read_buffer_size: 2,
        write_buffer_size: 3,
        header: MkcpHeader::Srtp,
        seed: Some(SecretString::new("s3cret")),
    });
    round_trip(OutboundConfig::Vless {
        base,
        uuid: uuid(),
        flow: None,
        encryption: None,
    });
}

#[test]
fn shadowsocks_2022_round_trip() {
    for method in [
        SsMethod::Aead2022Aes128Gcm,
        SsMethod::Aead2022Aes256Gcm,
        SsMethod::Aead2022ChaCha20Poly1305,
    ] {
        round_trip(OutboundConfig::Shadowsocks {
            tag: "ss-2022".to_string(),
            endpoint: Endpoint {
                host: "ss.example.com".to_string(),
                port: 8388,
            },
            method,
            password: SecretString::new("c2VjcmV0"),
            plugin: None,
            udp: false,
            mux: MuxConfig::default(),
        });
    }
}

#[test]
fn routing_rule_protocol_round_trips() {
    // `protocol` is part of the model (the router matches sniffed protocols),
    // so `to_json` must write it back: dropping it would widen the rule from
    // "bittorrent only" to every flow.
    let input = r#"{"api_version":1,"routing":{"rules":[{"protocol":["bittorrent"],"outboundTag":"block"}]}}"#;
    let parsed = svwin_proto::config::parse_config(input).expect("parse routing rule");
    let rendered = parsed.config.to_json();
    assert_eq!(
        rendered["routing"]["rules"][0]["protocol"],
        serde_json::json!(["bittorrent"])
    );
    let reparsed =
        svwin_proto::config::parse_config(&rendered.to_string()).expect("reparse rendered config");
    assert_eq!(reparsed.config.routing.rules, parsed.config.routing.rules);
}

#[test]
fn vless_finalmask_header_custom_round_trip() {
    let mut base = base("finalmask-node");
    base.finalmask = FinalMask {
        tcp: vec![
            TcpMask::HeaderCustom(HeaderCustomMask {
                clients: vec![MaskSequence {
                    items: vec![
                        MaskItem {
                            delay_ms: (0, 0),
                            kind: MaskItemKind::Bytes(vec![0x16, 0x03, 0x01, 0x00, 0x05]),
                            save: None,
                        },
                        MaskItem {
                            delay_ms: (1, 3),
                            kind: MaskItemKind::Random {
                                len: 8,
                                min: 7,
                                max: 9,
                            },
                            save: Some("nonce".to_string()),
                        },
                    ],
                }],
                servers: vec![MaskSequence {
                    items: vec![MaskItem {
                        delay_ms: (0, 0),
                        kind: MaskItemKind::Reuse("nonce".to_string()),
                        save: None,
                    }],
                }],
                errors: Vec::new(),
            }),
            TcpMask::Fragment,
        ],
    };
    round_trip(OutboundConfig::Vless {
        base,
        uuid: uuid(),
        flow: None,
        encryption: None,
    });
}
