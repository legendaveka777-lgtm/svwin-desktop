//! Host tests for the HTTPUpgrade transport.

use svwin_proto::config::HttpUpgradeOptions;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use super::{HttpUpgradeError, connect};
use crate::transport::tests::{accept_httpupgrade, read_request_head};

async fn local_listener() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").await.expect("bind")
}

#[tokio::test]
async fn handshake_sends_path_and_host() {
    let listener = local_listener().await;
    let addr = listener.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        let (_tcp, head) = accept_httpupgrade(&listener).await.expect("upgrade");
        head
    });

    let tcp = TcpStream::connect(addr).await.expect("connect");
    let options = HttpUpgradeOptions {
        host: Some("edge.example".to_string()),
        path: "/upgrade".to_string(),
    };
    let _stream = connect(tcp, &options, "edge.example")
        .await
        .expect("upgrade");

    let head = server.await.expect("server");
    assert_eq!(head.method.as_deref(), Some("GET"));
    assert_eq!(head.path.as_deref(), Some("/upgrade"));
    assert_eq!(head.header("host"), Some("edge.example"));
    assert_eq!(
        head.header("upgrade").map(str::to_ascii_lowercase),
        Some("websocket".into())
    );
    assert_eq!(
        head.header("connection").map(str::to_ascii_lowercase),
        Some("upgrade".into())
    );
    assert!(head.header("sec-websocket-key").is_some());
}

#[tokio::test]
async fn raw_bytes_echo_both_ways() {
    let listener = local_listener().await;
    let addr = listener.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        let (mut tcp, _head) = accept_httpupgrade(&listener).await.expect("upgrade");
        let mut buf = [0u8; 4];
        tcp.read_exact(&mut buf).await.expect("request payload");
        tcp.write_all(&buf).await.expect("echo");
    });

    let tcp = TcpStream::connect(addr).await.expect("connect");
    let mut stream = connect(tcp, &HttpUpgradeOptions::default(), "example.com")
        .await
        .expect("upgrade");
    stream.write_all(b"ping").await.expect("write");
    let mut reply = [0u8; 4];
    stream.read_exact(&mut reply).await.expect("read");
    assert_eq!(&reply, b"ping");
    server.await.expect("server");
}

#[tokio::test]
async fn bytes_after_the_101_response_are_preserved() {
    let listener = local_listener().await;
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let (mut tcp, _head) = accept_httpupgrade(&listener).await.expect("upgrade");
        // The first payload arrives in the same segment as the 101.
        tcp.write_all(b"early").await.expect("early data");
    });

    let tcp = TcpStream::connect(addr).await.expect("connect");
    let mut stream = connect(tcp, &HttpUpgradeOptions::default(), "example.com")
        .await
        .expect("upgrade");
    let mut reply = [0u8; 5];
    stream.read_exact(&mut reply).await.expect("read");
    assert_eq!(&reply, b"early");
}

#[tokio::test]
async fn non_101_response_is_a_status_error() {
    let listener = local_listener().await;
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let (mut tcp, _) = listener.accept().await.expect("accept");
        let _head = read_request_head(&mut tcp).await.expect("request head");
        tcp.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
            .await
            .expect("response");
    });

    let tcp = TcpStream::connect(addr).await.expect("connect");
    let error = connect(tcp, &HttpUpgradeOptions::default(), "example.com")
        .await
        .err()
        .expect("404 must be rejected");
    match error {
        HttpUpgradeError::Status(status) => assert_eq!(status, 404),
        other => panic!("unexpected: {other:?}"),
    }
}

#[tokio::test]
async fn missing_upgrade_header_is_rejected() {
    let listener = local_listener().await;
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let (mut tcp, _) = listener.accept().await.expect("accept");
        let _head = read_request_head(&mut tcp).await.expect("request head");
        // 101 without the protocol switch headers.
        tcp.write_all(b"HTTP/1.1 101 Switching Protocols\r\n\r\n")
            .await
            .expect("response");
    });

    let tcp = TcpStream::connect(addr).await.expect("connect");
    let error = connect(tcp, &HttpUpgradeOptions::default(), "example.com")
        .await
        .err()
        .expect("missing headers must be rejected");
    assert!(
        matches!(error, HttpUpgradeError::NotUpgraded),
        "unexpected: {error:?}"
    );
}

#[tokio::test]
#[ignore = "requires Xray; run with --ignored"]
async fn xray_httpupgrade_interop() {
    use std::sync::Arc;

    use svwin_proto::config::{Endpoint, TransportKind};

    use crate::outbound::NoopProtector;
    use crate::outbound::vless::VlessOutbound;
    use crate::transport::tests::{INTEROP_UUID, XrayLab, vless_echo};

    let lab = XrayLab::start(serde_json::json!({
        "network": "httpupgrade",
        "httpupgradeSettings": { "path": "/up" }
    }))
    .await
    .expect("Xray binary not found: set SVWIN_XRAY_BIN or install /opt/happ/bin/core/xray");
    let endpoint = Endpoint {
        host: "127.0.0.1".to_string(),
        port: lab.addr.port(),
    };
    let outbound = VlessOutbound::new_with_endpoint(
        endpoint,
        uuid::Uuid::parse_str(INTEROP_UUID).expect("uuid"),
        None,
        None,
        Arc::new(NoopProtector),
    )
    .with_transport(TransportKind::HttpUpgrade(HttpUpgradeOptions {
        host: None,
        path: "/up".to_string(),
    }));
    let payload: Vec<u8> = (0..64 * 1024).map(|index| (index % 251) as u8).collect();
    assert_eq!(vless_echo(&outbound, &lab, &payload).await, payload);
}

#[tokio::test]
async fn header_injection_in_host_is_rejected() {
    let (client, _server) = tokio::io::duplex(64);
    let error = connect(client, &HttpUpgradeOptions::default(), "exa mple.com")
        .await
        .err()
        .expect("space in the host must be rejected");
    assert!(
        matches!(error, HttpUpgradeError::InvalidOption("host")),
        "unexpected: {error:?}"
    );
}
