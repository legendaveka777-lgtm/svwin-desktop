//! Host tests for the outbound factory.

use std::sync::Arc;
use std::time::Duration;

use shadowsocks_crypto::CipherKind;
use svwin_proto::config::{
    Endpoint, Flow, GrpcOptions, HttpOptions, HttpUpgradeOptions, MkcpOptions, MuxConfig,
    OutboundBase, OutboundConfig, PreconnectConfig, PreconnectMode, RealityOptions, SecretString,
    SecurityKind, SockOpt, SsMethod, SsPlugin, TlsOptions, TransportKind, VmessCipher, WsOptions,
};
use svwin_proto::vless::{VLESS_VERSION, VlessAddress};

use super::{BuiltOutbound, OutboundFactory, tls_options};
use crate::outbound::shadowsocks::tests::{
    ServerBehaviour as SsServerBehaviour, legacy_key as ss_legacy_key,
    spawn_server as spawn_ss_server,
};
use crate::outbound::trojan::tests::{
    password_hash, spawn_plain_server as spawn_plain_trojan_server,
    spawn_server as spawn_trojan_server,
};
use crate::outbound::vless::tests::{
    domain, echo_roundtrip, endpoint, spawn_plain_server, spawn_tls_server, target, uuid,
};
use crate::outbound::vless::{VlessOutbound, VlessSecurity};
use crate::outbound::{NoopProtector, Outbound, OutboundError, SharedProtector};

fn noop() -> SharedProtector {
    Arc::new(NoopProtector)
}

fn base(endpoint: Endpoint, transport: TransportKind, security: SecurityKind) -> OutboundBase {
    OutboundBase {
        tag: "proxy".to_string(),
        endpoint,
        transport,
        security,
        finalmask: svwin_proto::config::FinalMask::default(),
        mux: MuxConfig::default(),
        preconnect: svwin_proto::config::PreconnectConfig::default(),
        sockopt: SockOpt::default(),
    }
}

fn vless(endpoint: Endpoint, security: SecurityKind) -> OutboundConfig {
    OutboundConfig::Vless {
        base: base(endpoint, TransportKind::Tcp, security),
        uuid: uuid(),
        flow: None,
        encryption: None,
    }
}

fn unused_endpoint() -> Endpoint {
    Endpoint {
        host: "proxy.example".to_string(),
        port: 443,
    }
}

#[test]
fn preconnect_config_reaches_the_vless_outbound() {
    let mut config = vless(unused_endpoint(), SecurityKind::None);
    let OutboundConfig::Vless { base, .. } = &mut config else {
        panic!("expected a VLESS config");
    };
    base.preconnect = PreconnectConfig {
        mode: PreconnectMode::On,
        connections: Some(3),
        ttl_seconds: Some(10),
    };
    let built = OutboundFactory::new(noop())
        .build(&config)
        .expect("build VLESS");
    let BuiltOutbound::Vless(outbound) = built else {
        panic!("expected a VLESS outbound");
    };
    assert!(outbound.preconnect_stats().is_some());
}

/// T218: the pool is installed for TLS and REALITY securities too, not
/// only for plain connections.
#[test]
fn preconnect_config_reaches_tls_and_reality_outbounds() {
    let securities = [
        SecurityKind::Tls(TlsOptions::default()),
        SecurityKind::Reality(RealityOptions {
            server_name: Some("cdn.example.com".to_string()),
            mldsa65_verify: None,
            public_key: [7; 32],
            short_id: Vec::new(),
            fingerprint: None,
            spider_x: None,
            reality_timeout: None,
        }),
    ];
    for security in securities {
        let mut config = vless(unused_endpoint(), security);
        let OutboundConfig::Vless { base, .. } = &mut config else {
            panic!("expected a VLESS config");
        };
        base.preconnect = PreconnectConfig {
            mode: svwin_proto::config::PreconnectMode::On,
            connections: Some(2),
            ttl_seconds: None,
        };
        let built = OutboundFactory::new(noop())
            .build(&config)
            .expect("build VLESS");
        let BuiltOutbound::Vless(outbound) = built else {
            panic!("expected a VLESS outbound");
        };
        assert!(
            outbound.preconnect_stats().is_some(),
            "preconnect pool reaches TLS/REALITY outbounds"
        );
    }
}

#[test]
fn preconnect_auto_is_the_default_for_plain_tcp() {
    // No `preconnect` in the config at all: the default mode is `auto`,
    // which builds the pool for plain TCP VLESS (T211).
    let built = OutboundFactory::new(noop())
        .build(&vless(unused_endpoint(), SecurityKind::None))
        .expect("build VLESS");
    let BuiltOutbound::Vless(outbound) = built else {
        panic!("expected a VLESS outbound");
    };
    assert!(
        outbound.preconnect_stats().is_some(),
        "default auto must install the pool"
    );
}

#[test]
fn preconnect_off_installs_no_pool() {
    let mut config = vless(unused_endpoint(), SecurityKind::None);
    let OutboundConfig::Vless { base, .. } = &mut config else {
        panic!("expected a VLESS config");
    };
    base.preconnect = PreconnectConfig {
        mode: PreconnectMode::Off,
        connections: None,
        ttl_seconds: None,
    };
    let built = OutboundFactory::new(noop())
        .build(&config)
        .expect("build VLESS");
    let BuiltOutbound::Vless(outbound) = built else {
        panic!("expected a VLESS outbound");
    };
    assert!(
        outbound.preconnect_stats().is_none(),
        "off keeps the pre-T211 no-pool behaviour"
    );
}

#[test]
fn preconnect_factory_override_wins_over_the_outbound_setting() {
    // Desktop global `off` (resource saving) beats an outbound `on`…
    let mut config = vless(unused_endpoint(), SecurityKind::None);
    let OutboundConfig::Vless { base, .. } = &mut config else {
        panic!("expected a VLESS config");
    };
    base.preconnect.mode = PreconnectMode::On;
    let built = OutboundFactory::new(noop())
        .with_preconnect_mode(PreconnectMode::Off)
        .build(&config)
        .expect("build VLESS");
    let BuiltOutbound::Vless(outbound) = built else {
        panic!("expected a VLESS outbound");
    };
    assert!(outbound.preconnect_stats().is_none());

    // …and a global `on` beats an outbound `off`.
    let OutboundConfig::Vless { base, .. } = &mut config else {
        panic!("expected a VLESS config");
    };
    base.preconnect.mode = PreconnectMode::Off;
    let built = OutboundFactory::new(noop())
        .with_preconnect_mode(PreconnectMode::On)
        .build(&config)
        .expect("build VLESS");
    let BuiltOutbound::Vless(outbound) = built else {
        panic!("expected a VLESS outbound");
    };
    assert!(outbound.preconnect_stats().is_some());
}

#[test]
fn preconnect_is_skipped_for_non_tcp_transports() {
    let config = OutboundConfig::Vless {
        base: base(
            unused_endpoint(),
            TransportKind::Ws(WsOptions::default()),
            SecurityKind::None,
        ),
        uuid: uuid(),
        flow: None,
        encryption: None,
    };
    let built = OutboundFactory::new(noop())
        .build(&config)
        .expect("build WS VLESS");
    let BuiltOutbound::Vless(outbound) = built else {
        panic!("expected a VLESS outbound");
    };
    assert!(
        outbound.preconnect_stats().is_none(),
        "only plain TCP CONNECT uses the pool"
    );
}

#[test]
fn preconnect_is_skipped_for_muxed_outbounds() {
    let mut config = vless(unused_endpoint(), SecurityKind::None);
    let OutboundConfig::Vless { base, .. } = &mut config else {
        panic!("expected a VLESS config");
    };
    base.preconnect = PreconnectConfig {
        mode: PreconnectMode::On,
        connections: Some(2),
        ttl_seconds: None,
    };
    base.mux = MuxConfig {
        enabled: true,
        ..MuxConfig::default()
    };
    let built = OutboundFactory::new(noop())
        .build(&config)
        .expect("build muxed VLESS");
    assert!(matches!(built, BuiltOutbound::Mux(_)));
}

#[tokio::test]
async fn vless_plain_from_config_uses_stored_endpoint() {
    let server = spawn_plain_server(VLESS_VERSION).await;
    let built = OutboundFactory::new(noop())
        .build(&vless(endpoint(server.addr), SecurityKind::None))
        .expect("build VLESS");

    // No endpoint argument: `connect` must use the one stored at build time.
    let mut stream = built.connect(target(domain())).await.expect("connect");
    echo_roundtrip(&mut stream).await;

    let header = server.seen.await.expect("server saw request");
    assert_eq!(header.uuid, uuid());
}

#[tokio::test]
async fn vless_tls_from_config_connects_to_mock_server() {
    let (addr, seen, cert) = spawn_tls_server().await;
    let security = SecurityKind::Tls(TlsOptions {
        server_name: Some("localhost".to_string()),
        ..TlsOptions::default()
    });
    let built = OutboundFactory::new(noop())
        .build(&vless(endpoint(addr), security))
        .expect("build VLESS");
    let BuiltOutbound::Vless(outbound) = built else {
        panic!("expected a VLESS outbound");
    };

    let mut stream = outbound
        .connect_with_roots(
            &endpoint(addr),
            target(domain()),
            Duration::from_secs(5),
            vec![cert],
        )
        .await
        .expect("TLS connect");
    echo_roundtrip(&mut stream).await;

    assert_eq!(seen.await.expect("server saw request").uuid, uuid());
}

#[tokio::test]
async fn vless_vision_flow_is_forwarded_from_config() {
    let (addr, seen, cert) = spawn_tls_server().await;
    let config = OutboundConfig::Vless {
        base: base(
            endpoint(addr),
            TransportKind::Tcp,
            SecurityKind::Tls(TlsOptions {
                server_name: Some("localhost".to_string()),
                ..TlsOptions::default()
            }),
        ),
        uuid: uuid(),
        flow: Some(Flow::XtlsRprxVision),
        encryption: None,
    };
    let built = OutboundFactory::new(noop())
        .build(&config)
        .expect("build VLESS");
    let BuiltOutbound::Vless(outbound) = built else {
        panic!("expected a VLESS outbound");
    };

    let mut stream = outbound
        .connect_with_roots(
            &endpoint(addr),
            target(domain()),
            Duration::from_secs(5),
            vec![cert],
        )
        .await
        .expect("TLS connect");
    echo_roundtrip(&mut stream).await;

    let header = seen.await.expect("server saw request");
    let mut expected = vec![0x0a, 16];
    expected.extend_from_slice(b"xtls-rprx-vision");
    assert_eq!(header.addons, expected);
}

#[tokio::test]
async fn vless_mux_enabled_builds_a_mux_outbound() {
    let mut config = vless(unused_endpoint(), SecurityKind::None);
    let OutboundConfig::Vless { base, .. } = &mut config else {
        panic!("expected a VLESS config");
    };
    base.mux = MuxConfig {
        enabled: true,
        concurrency: Some(4),
        xudp_concurrency: Some(8),
        ..MuxConfig::default()
    };
    let built = OutboundFactory::new(noop())
        .build(&config)
        .expect("build mux VLESS");
    let BuiltOutbound::Mux(outbound) = built else {
        panic!("expected a mux outbound");
    };
    assert_eq!(outbound.options().concurrency, 4);
    assert_eq!(outbound.options().xudp_concurrency, 8);
}

#[tokio::test]
async fn vless_without_mux_stays_a_plain_outbound() {
    let built = OutboundFactory::new(noop())
        .build(&vless(unused_endpoint(), SecurityKind::None))
        .expect("build VLESS");
    assert!(matches!(built, BuiltOutbound::Vless(_)));
}

#[tokio::test]
async fn block_outbound_rejects_every_connection() {
    let built = OutboundFactory::new(noop())
        .build(&OutboundConfig::Block)
        .expect("build Block");
    assert!(matches!(built, BuiltOutbound::Block));

    let err = built
        .connect(target(domain()))
        .await
        .err()
        .expect("blocked outbound must fail");
    assert!(matches!(err, OutboundError::Blocked), "unexpected: {err:?}");
}

#[test]
fn direct_config_builds_direct_outbound() {
    match OutboundFactory::new(noop())
        .build(&OutboundConfig::Direct)
        .expect("build Direct")
    {
        BuiltOutbound::Direct(_) => {}
        other => panic!("unexpected: {other:?}"),
    }
}

#[test]
fn unsupported_protocol_reports_its_name() {
    let config = OutboundConfig::WireGuard {
        tag: "wg".to_string(),
        private_key: SecretString::new("key"),
        peers: Vec::new(),
        mtu: 1420,
    };
    let err = OutboundFactory::new(noop())
        .build(&config)
        .expect_err("WireGuard is not implemented");
    match err {
        OutboundError::Unsupported(message) => {
            assert!(
                message.contains("wireguard"),
                "unexpected message: {message}"
            );
        }
        other => panic!("unexpected: {other:?}"),
    }
}

#[test]
fn vmess_config_builds_vmess_outbound() {
    let config = OutboundConfig::Vmess {
        base: base(unused_endpoint(), TransportKind::Tcp, SecurityKind::None),
        uuid: uuid(),
        alter_id: 0,
        cipher: VmessCipher::Auto,
    };
    let built = OutboundFactory::new(noop())
        .build(&config)
        .expect("build VMess");
    assert!(
        matches!(built, BuiltOutbound::Vmess(_)),
        "unexpected: {built:?}"
    );
}

#[test]
fn vmess_mux_enabled_builds_a_mux_outbound() {
    let mut base = base(unused_endpoint(), TransportKind::Tcp, SecurityKind::None);
    base.mux = MuxConfig {
        enabled: true,
        concurrency: Some(4),
        xudp_concurrency: Some(8),
        ..MuxConfig::default()
    };
    let config = OutboundConfig::Vmess {
        base,
        uuid: uuid(),
        alter_id: 0,
        cipher: VmessCipher::Auto,
    };
    let built = OutboundFactory::new(noop())
        .build(&config)
        .expect("build mux VMess");
    let BuiltOutbound::Mux(outbound) = built else {
        panic!("expected a mux outbound");
    };
    assert_eq!(outbound.options().concurrency, 4);
    assert_eq!(outbound.options().xudp_concurrency, 8);
}

#[test]
fn vmess_alter_id_config_is_accepted() {
    let config = OutboundConfig::Vmess {
        base: base(unused_endpoint(), TransportKind::Tcp, SecurityKind::None),
        uuid: uuid(),
        alter_id: 32,
        cipher: VmessCipher::Auto,
    };
    let built = OutboundFactory::new(noop())
        .build(&config)
        .expect("legacy alterId configuration is accepted");
    let BuiltOutbound::Vmess(outbound) = built else {
        panic!("expected a VMess outbound");
    };
    assert_eq!(
        outbound.auth_mode(),
        crate::outbound::vmess::AuthMode::Legacy { alter_id: 32 }
    );
}

#[test]
fn reality_security_builds_vless_outbound() {
    let security = SecurityKind::Reality(RealityOptions {
        server_name: Some("example.com".to_string()),
        mldsa65_verify: None,
        public_key: [7; 32],
        short_id: vec![0x01, 0x23],
        fingerprint: Some("chrome".to_string()),
        spider_x: None,
        reality_timeout: Some(Duration::from_secs(8)),
    });
    let built = OutboundFactory::new(noop())
        .build(&vless(unused_endpoint(), security))
        .expect("REALITY is a supported VLESS security layer");
    let BuiltOutbound::Vless(outbound) = built else {
        panic!("expected a VLESS outbound");
    };
    match outbound.security() {
        VlessSecurity::Reality(options) => {
            assert_eq!(options.server_name, "example.com");
            assert_eq!(options.public_key, [7; 32]);
            assert_eq!(options.short_id, vec![0x01, 0x23]);
            assert_eq!(options.fingerprint.as_deref(), Some("chrome"));
            assert_eq!(options.reality_timeout, Some(Duration::from_secs(8)));
        }
        other => panic!("unexpected security: {other:?}"),
    }
}

#[test]
fn tls_to_an_ip_without_server_name_uses_the_ip() {
    let endpoint = Endpoint {
        host: "192.0.2.10".to_string(),
        port: 443,
    };
    let options = tls_options(&TlsOptions::default(), &endpoint);
    assert_eq!(options.server_name.as_deref(), Some("192.0.2.10"));
}

#[test]
fn tls_server_name_wins_over_the_endpoint() {
    let endpoint = Endpoint {
        host: "192.0.2.10".to_string(),
        port: 443,
    };
    let configured = TlsOptions {
        server_name: Some("cdn.example.com".to_string()),
        ..TlsOptions::default()
    };
    let options = tls_options(&configured, &endpoint);
    assert_eq!(options.server_name.as_deref(), Some("cdn.example.com"));
}

#[test]
fn reality_without_server_name_uses_the_endpoint_host() {
    let reality = || {
        SecurityKind::Reality(RealityOptions {
            server_name: None,
            mldsa65_verify: None,
            public_key: [7; 32],
            short_id: Vec::new(),
            fingerprint: None,
            spider_x: None,
            reality_timeout: None,
        })
    };
    let built = OutboundFactory::new(noop())
        .build(&vless(unused_endpoint(), reality()))
        .expect("REALITY falls back to the endpoint host, like Xray");
    let BuiltOutbound::Vless(outbound) = built else {
        panic!("expected a VLESS outbound");
    };
    match outbound.security() {
        VlessSecurity::Reality(options) => {
            assert_eq!(options.server_name, "proxy.example");
        }
        other => panic!("unexpected security: {other:?}"),
    }

    // An IP endpoint stays an IP: rustls sends no SNI for it, exactly like
    // Go/Xray, and the REALITY server's default certificate is used.
    let endpoint = Endpoint {
        host: "192.0.2.10".to_string(),
        port: 443,
    };
    let built = OutboundFactory::new(noop())
        .build(&vless(endpoint, reality()))
        .expect("an IP endpoint is accepted");
    let BuiltOutbound::Vless(outbound) = built else {
        panic!("expected a VLESS outbound");
    };
    match outbound.security() {
        VlessSecurity::Reality(options) => {
            assert_eq!(options.server_name, "192.0.2.10");
        }
        other => panic!("unexpected security: {other:?}"),
    }
}

#[test]
fn vless_ws_transport_builds() {
    let config = OutboundConfig::Vless {
        base: base(
            unused_endpoint(),
            TransportKind::Ws(WsOptions::default()),
            SecurityKind::None,
        ),
        uuid: uuid(),
        flow: None,
        encryption: None,
    };
    let built = OutboundFactory::new(noop())
        .build(&config)
        .expect("WS transport is supported for VLESS");
    assert!(matches!(built, BuiltOutbound::Vless(_)));
}

#[test]
fn vless_grpc_and_http_transports_build() {
    for transport in [
        TransportKind::Grpc(GrpcOptions {
            service_name: "Svc".to_string(),
        }),
        TransportKind::HttpUpgrade(HttpUpgradeOptions::default()),
    ] {
        let config = OutboundConfig::Vless {
            base: base(unused_endpoint(), transport, SecurityKind::None),
            uuid: uuid(),
            flow: None,
            encryption: None,
        };
        let built = OutboundFactory::new(noop())
            .build(&config)
            .expect("gRPC/HTTP transports are supported for VLESS");
        assert!(matches!(built, BuiltOutbound::Vless(_)));
    }
}

#[test]
fn xhttp_transport_defaults_to_h2_alpn() {
    let config = OutboundConfig::Vless {
        base: base(
            unused_endpoint(),
            TransportKind::Xhttp(HttpOptions::default()),
            SecurityKind::Tls(TlsOptions {
                server_name: Some("localhost".to_string()),
                ..TlsOptions::default()
            }),
        ),
        uuid: uuid(),
        flow: None,
        encryption: None,
    };
    let built = OutboundFactory::new(noop())
        .build(&config)
        .expect("XHTTP transport is supported for VLESS");
    let BuiltOutbound::Vless(outbound) = built else {
        panic!("expected a VLESS outbound");
    };
    match outbound.security() {
        VlessSecurity::Tls(options) => {
            assert_eq!(options.alpn, vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
        }
        other => panic!("unexpected security: {other:?}"),
    }
}

#[test]
fn vmess_non_tcp_transport_is_unsupported() {
    let config = OutboundConfig::Vmess {
        base: base(
            unused_endpoint(),
            TransportKind::Ws(WsOptions::default()),
            SecurityKind::None,
        ),
        uuid: uuid(),
        alter_id: 0,
        cipher: VmessCipher::Aes128Gcm,
    };
    let err = OutboundFactory::new(noop())
        .build(&config)
        .expect_err("WS transport is not implemented for VMess");
    match err {
        OutboundError::Unsupported(message) => {
            assert!(message.contains("ws"), "unexpected message: {message}");
        }
        other => panic!("unexpected: {other:?}"),
    }
}

#[tokio::test]
async fn unbound_vless_has_no_endpoint() {
    let outbound = VlessOutbound::new(uuid(), None, None, noop());
    let err = outbound
        .connect(target(domain()))
        .await
        .err()
        .expect("unbound outbound must fail");
    assert!(
        matches!(err, OutboundError::MissingEndpoint),
        "unexpected: {err:?}"
    );
}

#[tokio::test]
async fn shadowsocks_from_config_connects() {
    let kind = CipherKind::AES_128_GCM;
    let server = spawn_ss_server(
        kind,
        ss_legacy_key("secret", kind),
        SsServerBehaviour::default(),
    )
    .await;
    let config = OutboundConfig::Shadowsocks {
        tag: "ss".to_string(),
        endpoint: endpoint(server.addr),
        method: SsMethod::Aes128Gcm,
        password: SecretString::new("secret"),
        plugin: None,
        udp: false,
        mux: MuxConfig::default(),
    };
    let built = OutboundFactory::new(noop())
        .build(&config)
        .expect("build Shadowsocks");
    let mut stream = built.connect(target(domain())).await.expect("connect");
    echo_roundtrip(&mut stream).await;

    let (address, port) = server.seen.await.expect("server saw request");
    assert_eq!(address, VlessAddress::Domain("example.com".into()));
    assert_eq!(port, 443);
}

#[tokio::test]
async fn trojan_from_config_connects() {
    let server = spawn_trojan_server(password_hash("secret")).await;
    let config = OutboundConfig::Trojan {
        base: base(
            endpoint(server.addr),
            TransportKind::Tcp,
            SecurityKind::Tls(TlsOptions {
                server_name: Some("localhost".to_string()),
                ..TlsOptions::default()
            }),
        ),
        password: SecretString::new("secret"),
    };
    let built = OutboundFactory::new(noop())
        .build(&config)
        .expect("build Trojan");
    let BuiltOutbound::Trojan(outbound) = built else {
        panic!("expected a Trojan outbound");
    };

    let mut stream = outbound
        .connect_with_roots(
            &endpoint(server.addr),
            target(domain()),
            Duration::from_secs(5),
            vec![server.cert.clone()],
        )
        .await
        .expect("TLS connect");
    echo_roundtrip(&mut stream).await;

    let (hash, cmd, address, port) = server.seen.await.expect("server saw request");
    assert_eq!(hash, password_hash("secret"));
    assert_eq!(cmd, 1);
    assert_eq!(address, VlessAddress::Domain("example.com".into()));
    assert_eq!(port, 443);
}

#[test]
fn trojan_mux_enabled_builds_a_mux_outbound() {
    let mut base = base(
        unused_endpoint(),
        TransportKind::Tcp,
        SecurityKind::Tls(TlsOptions {
            server_name: Some("example.com".to_string()),
            ..TlsOptions::default()
        }),
    );
    base.mux = MuxConfig {
        enabled: true,
        concurrency: Some(2),
        xudp_concurrency: None,
        ..MuxConfig::default()
    };
    let config = OutboundConfig::Trojan {
        base,
        password: SecretString::new("secret"),
    };
    let built = OutboundFactory::new(noop())
        .build(&config)
        .expect("build mux Trojan");
    let BuiltOutbound::Mux(outbound) = built else {
        panic!("expected a mux outbound");
    };
    assert_eq!(outbound.options().concurrency, 2);
    assert_eq!(outbound.options().xudp_concurrency, 0);
}

#[test]
fn shadowsocks_plugin_is_unsupported() {
    let config = OutboundConfig::Shadowsocks {
        tag: "ss".to_string(),
        endpoint: unused_endpoint(),
        method: SsMethod::Aes128Gcm,
        password: SecretString::new("secret"),
        plugin: Some(SsPlugin {
            name: "v2ray-plugin".to_string(),
            options: None,
        }),
        udp: false,
        mux: MuxConfig::default(),
    };
    let err = OutboundFactory::new(noop())
        .build(&config)
        .expect_err("SIP003 plugins are not implemented");
    assert!(
        matches!(err, OutboundError::Unsupported(_)),
        "unexpected: {err:?}"
    );
}

#[tokio::test]
async fn trojan_security_none_connects_over_plain_tcp() {
    let server = spawn_plain_trojan_server(password_hash("secret")).await;
    let config = OutboundConfig::Trojan {
        base: base(
            endpoint(server.addr),
            TransportKind::Tcp,
            SecurityKind::None,
        ),
        password: SecretString::new("secret"),
    };
    let built = OutboundFactory::new(noop())
        .build(&config)
        .expect("build plain Trojan");
    let BuiltOutbound::Trojan(outbound) = built else {
        panic!("expected a Trojan outbound");
    };

    let mut stream = outbound
        .connect_to(&endpoint(server.addr), target(domain()))
        .await
        .expect("plain connect");
    echo_roundtrip(&mut stream).await;

    let (hash, cmd, address, port) = server.seen.await.expect("server saw request");
    assert_eq!(hash, password_hash("secret"));
    assert_eq!(cmd, 1);
    assert_eq!(address, VlessAddress::Domain("example.com".into()));
    assert_eq!(port, 443);
}

#[test]
fn shadowsocks_udp_builds() {
    let config = OutboundConfig::Shadowsocks {
        tag: "ss".to_string(),
        endpoint: unused_endpoint(),
        method: SsMethod::Aes128Gcm,
        password: SecretString::new("secret"),
        plugin: None,
        udp: true,
        mux: MuxConfig::default(),
    };
    OutboundFactory::new(noop())
        .build(&config)
        .expect("UDP-capable shadowsocks outbound");
}

#[test]
fn shadowsocks_mux_enabled_builds_a_mux_outbound() {
    let config = OutboundConfig::Shadowsocks {
        tag: "ss".to_string(),
        endpoint: unused_endpoint(),
        method: SsMethod::Aes128Gcm,
        password: SecretString::new("secret"),
        plugin: None,
        udp: false,
        mux: MuxConfig {
            enabled: true,
            concurrency: Some(3),
            xudp_concurrency: Some(2),
            ..MuxConfig::default()
        },
    };
    let built = OutboundFactory::new(noop())
        .build(&config)
        .expect("build mux Shadowsocks");
    let BuiltOutbound::Mux(outbound) = built else {
        panic!("expected a mux outbound");
    };
    assert_eq!(outbound.options().concurrency, 3);
    assert_eq!(outbound.options().xudp_concurrency, 2);
}

fn tls_security() -> SecurityKind {
    SecurityKind::Tls(TlsOptions {
        server_name: Some("localhost".to_string()),
        ..TlsOptions::default()
    })
}

#[test]
fn anytls_and_naive_build_from_config() {
    let anytls = OutboundFactory::new(noop())
        .build(&OutboundConfig::AnyTls {
            base: base(unused_endpoint(), TransportKind::Tcp, tls_security()),
            password: SecretString::new("secret"),
        })
        .expect("build AnyTLS");
    assert!(
        matches!(anytls, BuiltOutbound::AnyTls(_)),
        "unexpected: {anytls:?}"
    );

    let naive = OutboundFactory::new(noop())
        .build(&OutboundConfig::Naive {
            base: base(unused_endpoint(), TransportKind::Tcp, tls_security()),
            username: SecretString::new("user"),
            password: SecretString::new("secret"),
        })
        .expect("build naive");
    assert!(
        matches!(naive, BuiltOutbound::Naive(_)),
        "unexpected: {naive:?}"
    );
}

#[test]
fn anytls_and_naive_without_tls_are_unsupported() {
    for config in [
        OutboundConfig::AnyTls {
            base: base(unused_endpoint(), TransportKind::Tcp, SecurityKind::None),
            password: SecretString::new("secret"),
        },
        OutboundConfig::Naive {
            base: base(unused_endpoint(), TransportKind::Tcp, SecurityKind::None),
            username: SecretString::new("user"),
            password: SecretString::new("secret"),
        },
    ] {
        let err = OutboundFactory::new(noop())
            .build(&config)
            .expect_err("TLS is mandatory");
        assert!(
            matches!(err, OutboundError::Unsupported(_)),
            "unexpected: {err:?}"
        );
    }
}

#[test]
fn naive_with_foreign_alpn_is_unsupported() {
    let config = OutboundConfig::Naive {
        base: base(
            unused_endpoint(),
            TransportKind::Tcp,
            SecurityKind::Tls(TlsOptions {
                alpn: vec![b"http/1.1".to_vec()],
                ..TlsOptions::default()
            }),
        ),
        username: SecretString::new("user"),
        password: SecretString::new("secret"),
    };
    let err = OutboundFactory::new(noop())
        .build(&config)
        .expect_err("naive is h2-only");
    assert!(
        matches!(err, OutboundError::Unsupported(_)),
        "unexpected: {err:?}"
    );
}

#[test]
fn vless_mkcp_transport_builds() {
    let config = OutboundConfig::Vless {
        base: base(
            unused_endpoint(),
            TransportKind::Mkcp(MkcpOptions::default()),
            SecurityKind::None,
        ),
        uuid: uuid(),
        flow: None,
        encryption: None,
    };
    let built = OutboundFactory::new(noop())
        .build(&config)
        .expect("mKCP transport is supported");
    let BuiltOutbound::Vless(outbound) = built else {
        panic!("expected VLESS");
    };
    assert!(matches!(outbound.transport(), TransportKind::Mkcp(_)));
}

#[test]
fn vless_encryption_is_installed_on_the_outbound() {
    let key = "v6Z9vXigrN5QpTqO3C9Ur7_9Mj-NddaYWau6nEl2iEY";
    let encryption = svwin_proto::config::VlessEncryption::parse(&format!(
        "mlkem768x25519plus.native.0rtt.{key}"
    ))
    .expect("parse")
    .expect("encryption");
    let config = OutboundConfig::Vless {
        base: base(unused_endpoint(), TransportKind::Tcp, SecurityKind::None),
        uuid: uuid(),
        flow: None,
        encryption: Some(encryption),
    };
    let built = OutboundFactory::new(noop())
        .build(&config)
        .expect("encrypted VLESS builds");
    let BuiltOutbound::Vless(outbound) = built else {
        panic!("expected a VLESS outbound");
    };
    assert!(outbound.has_encryption());
}

#[test]
fn vless_encryption_rejects_invalid_padding() {
    let key = "v6Z9vXigrN5QpTqO3C9Ur7_9Mj-NddaYWau6nEl2iEY";
    let encryption = svwin_proto::config::VlessEncryption::parse(&format!(
        "mlkem768x25519plus.native.0rtt.10-20-30.{key}"
    ))
    .expect("proto accepts the segment shape")
    .expect("encryption");
    let config = OutboundConfig::Vless {
        base: base(unused_endpoint(), TransportKind::Tcp, SecurityKind::None),
        uuid: uuid(),
        flow: None,
        encryption: Some(encryption),
    };
    let err = OutboundFactory::new(noop())
        .build(&config)
        .expect_err("short padding must be rejected");
    assert!(
        matches!(err, OutboundError::VlessEncryption(_)),
        "unexpected error: {err:?}"
    );
}
