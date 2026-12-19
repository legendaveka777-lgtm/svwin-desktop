//! T272: robustness against "dirty" subscription responses.
//!
//! Every case is a malformed, hostile or unhelpful provider answer that was
//! seen in the wild (landing pages, app-scheme redirects, stubs, oversized or
//! stalled bodies). The contract under test:
//!
//! - a dirty answer either parses correctly or fails with a precise error;
//! - it never panics and never hangs (every fetch is bounded by the timeout);
//! - a failed refresh leaves the previously stored subscription untouched.

use std::io::{Read, Write};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use svwin_subscription::{
    SubFetchError, SubFetchOptions, SubscriptionError, SubscriptionStore, fetch_subscription,
    refresh_store,
};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

/// A UUID-shaped user id, so a stub is only recognized by its name.
const UUID: &str = "11111111-1111-4111-8111-111111111111";

fn options() -> SubFetchOptions {
    SubFetchOptions {
        allow_http: true,
        timeout: Duration::from_secs(5),
        user_agent_fallbacks: Vec::new(),
        ..SubFetchOptions::default()
    }
}

fn url(server: &MockServer, route: &str) -> String {
    format!("{}{route}", server.uri())
}

async fn mount(server: &MockServer, route: &str, response: ResponseTemplate) {
    Mock::given(method("GET"))
        .and(path(route))
        .respond_with(response)
        .mount(server)
        .await;
}

/// Percent-encodes everything but unreserved characters (how providers
/// encode a display name in a share-link fragment).
fn pct(text: &str) -> String {
    let mut out = String::new();
    for byte in text.as_bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(*byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn vless(name: &str) -> String {
    format!(
        "vless://{UUID}@203.0.113.10:443?security=tls&encryption=none#{}",
        pct(name)
    )
}

fn share_list() -> String {
    format!("{}\n{}\n", vless("DE-1"), vless("NL-2"))
}

fn playlist() -> String {
    serde_json::json!([
        {
            "remarks": "Profile A",
            "outbounds": [
                {"tag": "node-a", "protocol": "vless"},
                {"tag": "direct", "protocol": "freedom"}
            ]
        },
        {
            "remarks": "Profile B",
            "outbounds": [{"tag": "node-b", "protocol": "vless"}]
        }
    ])
    .to_string()
}

#[tokio::test]
async fn html_landing_without_a_subscription_link_is_a_clear_error() {
    let server = MockServer::start().await;
    let html = "<!DOCTYPE html><html><body><h1>SvWin</h1>\
                <a href=\"https://panel.example/help?token=TOPSECRET\">help</a>\
                <a href=\"https://t.me/some_bot\">bot</a></body></html>";
    mount(
        &server,
        "/landing",
        ResponseTemplate::new(200).set_body_raw(html, "text/html; charset=utf-8"),
    )
    .await;

    let error = fetch_subscription(&url(&server, "/landing"), &options())
        .await
        .expect_err("a landing page is not a subscription");
    match &error {
        SubFetchError::LandingPage {
            status,
            content_type,
            preview,
            ..
        } => {
            assert_eq!(*status, 200);
            assert!(content_type.contains("text/html"), "{content_type}");
            assert!(!preview.contains("TOPSECRET"), "{preview:?}");
        }
        other => panic!("expected LandingPage, got {other:?}"),
    }
}

#[tokio::test]
async fn html_landing_with_an_app_scheme_link_reaches_the_subscription() {
    let server = MockServer::start().await;
    mount(
        &server,
        "/real",
        ResponseTemplate::new(200).set_body_string(STANDARD.encode(share_list())),
    )
    .await;
    let target = url(&server, "/real");
    let html = format!(
        "<html><body><a href=\"incy://add/{}\">import</a></body></html>",
        pct(&target)
    );
    mount(
        &server,
        "/landing",
        ResponseTemplate::new(200).set_body_raw(html, "text/html"),
    )
    .await;

    let subscription = fetch_subscription(&url(&server, "/landing"), &options())
        .await
        .expect("the landing hop reaches the subscription");
    assert_eq!(subscription.items.len(), 2);
}

#[tokio::test]
async fn redirect_to_incy_or_happ_is_unwrapped_and_followed() {
    let server = MockServer::start().await;
    mount(
        &server,
        "/real-incy",
        ResponseTemplate::new(200).set_body_string(STANDARD.encode(share_list())),
    )
    .await;
    mount(
        &server,
        "/real-happ",
        ResponseTemplate::new(200).set_body_string(share_list()),
    )
    .await;
    for (route, scheme, real) in [
        ("/to-incy", "incy", "/real-incy"),
        ("/to-happ", "happ", "/real-happ"),
    ] {
        let target = pct(&url(&server, real));
        mount(
            &server,
            route,
            ResponseTemplate::new(302)
                .insert_header("Location", format!("{scheme}://add/{target}")),
        )
        .await;
    }

    let incy = fetch_subscription(&url(&server, "/to-incy"), &options())
        .await
        .expect("incy redirect is followed");
    assert_eq!(incy.items.len(), 2);
    let happ = fetch_subscription(&url(&server, "/to-happ"), &options())
        .await
        .expect("happ redirect is followed");
    assert_eq!(happ.items.len(), 2);
}

#[tokio::test]
async fn redirect_to_an_app_scheme_without_an_inner_url_is_invalid() {
    let server = MockServer::start().await;
    mount(
        &server,
        "/to-nowhere",
        ResponseTemplate::new(302).insert_header("Location", "happ://add/"),
    )
    .await;

    let error = fetch_subscription(&url(&server, "/to-nowhere"), &options())
        .await
        .expect_err("there is nothing to follow");
    assert!(matches!(error, SubFetchError::InvalidUrl), "{error:?}");
}

#[tokio::test]
async fn valid_body_with_an_html_content_type_still_parses() {
    // Some panels are behind a webserver that labels every response as
    // text/html; the body, not the label, decides whether it is a page.
    let server = MockServer::start().await;
    mount(
        &server,
        "/sub",
        ResponseTemplate::new(200)
            .set_body_raw(STANDARD.encode(share_list()), "text/html; charset=utf-8"),
    )
    .await;

    let subscription = fetch_subscription(&url(&server, "/sub"), &options())
        .await
        .expect("a valid body is not rejected because of its content type");
    assert_eq!(subscription.items.len(), 2);
}

#[tokio::test]
async fn base64_share_list_parses() {
    let server = MockServer::start().await;
    mount(
        &server,
        "/sub",
        ResponseTemplate::new(200).set_body_string(STANDARD.encode(share_list())),
    )
    .await;

    let subscription = fetch_subscription(&url(&server, "/sub"), &options())
        .await
        .expect("base64 list parses");
    assert_eq!(subscription.items.len(), 2);
}

#[tokio::test]
async fn json_playlist_array_parses_into_items() {
    let server = MockServer::start().await;
    mount(
        &server,
        "/sub",
        ResponseTemplate::new(200)
            .set_body_raw(playlist(), "application/json")
            .insert_header("profile-update-interval", "6"),
    )
    .await;

    let subscription = fetch_subscription(&url(&server, "/sub"), &options())
        .await
        .expect("playlist parses");
    let names: Vec<&str> = subscription
        .items
        .iter()
        .filter_map(|item| item.name.as_deref())
        .collect();
    assert_eq!(names, ["Profile A: node-a", "Profile B: node-b"]);
    assert!(subscription.profile.is_some(), "first profile is kept");
    assert_eq!(subscription.meta.update_interval_hours, Some(6));
}

#[tokio::test]
async fn garbage_and_binary_bodies_are_parse_errors_not_panics() {
    let server = MockServer::start().await;
    mount(
        &server,
        "/text",
        ResponseTemplate::new(200).set_body_string("это не подписка, а мусор\n"),
    )
    .await;
    mount(
        &server,
        "/binary",
        ResponseTemplate::new(200)
            .set_body_raw(vec![0xff, 0xfe, 0x00, 0x01], "application/octet-stream"),
    )
    .await;

    for route in ["/text", "/binary"] {
        let error = fetch_subscription(&url(&server, route), &options())
            .await
            .expect_err("garbage is not a subscription");
        assert!(
            matches!(error, SubFetchError::Parse(_)),
            "{route}: {error:?}"
        );
    }
}

#[tokio::test]
async fn empty_body_is_an_empty_parse_error() {
    let server = MockServer::start().await;
    mount(
        &server,
        "/empty",
        ResponseTemplate::new(200).set_body_string(""),
    )
    .await;

    let error = fetch_subscription(&url(&server, "/empty"), &options())
        .await
        .expect_err("an empty body is not a subscription");
    assert!(
        matches!(error, SubFetchError::Parse(SubscriptionError::Empty)),
        "{error:?}"
    );
}

#[tokio::test]
async fn http_error_statuses_keep_their_code() {
    let server = MockServer::start().await;
    mount(&server, "/forbidden", ResponseTemplate::new(403)).await;
    mount(&server, "/bad-gateway", ResponseTemplate::new(502)).await;

    for (route, status) in [("/forbidden", 403), ("/bad-gateway", 502)] {
        let error = fetch_subscription(&url(&server, route), &options())
            .await
            .expect_err("a non-success status is an error");
        assert!(
            matches!(error, SubFetchError::Http { status: seen, .. } if seen == status),
            "{route}: {error:?}"
        );
    }
}

#[tokio::test]
async fn body_over_ten_mebibytes_is_too_large() {
    let server = MockServer::start().await;
    // One byte over the 10 MiB default limit, with a Content-Length.
    let body = "x".repeat(10 * 1024 * 1024 + 1);
    mount(
        &server,
        "/huge",
        ResponseTemplate::new(200).set_body_string(body),
    )
    .await;

    let error = fetch_subscription(&url(&server, "/huge"), &options())
        .await
        .expect_err("oversized body is rejected");
    assert!(matches!(error, SubFetchError::TooLarge), "{error:?}");
}

/// One-shot HTTP server answering with an endless chunked body (no
/// Content-Length), so the size limit is enforced while streaming.
fn spawn_chunked_server(chunks: usize, chunk: &'static [u8]) -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let address = listener.local_addr().expect("local addr");
    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let mut request = [0u8; 1024];
        let _ = stream.read(&mut request);
        if stream
            .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
            .is_err()
        {
            return;
        }
        for _ in 0..chunks {
            let header = format!("{:x}\r\n", chunk.len());
            if stream.write_all(header.as_bytes()).is_err()
                || stream.write_all(chunk).is_err()
                || stream.write_all(b"\r\n").is_err()
            {
                return; // the client dropped the connection at the limit
            }
        }
        let _ = stream.write_all(b"0\r\n\r\n");
    });
    format!("http://{address}/sub")
}

#[tokio::test]
async fn streamed_body_over_ten_mebibytes_is_too_large_without_content_length() {
    // 64 KiB * 170 = 10.625 MiB: over the default limit, no Content-Length.
    let url = spawn_chunked_server(170, &[b'x'; 64 * 1024]);
    let error = fetch_subscription(&url, &options())
        .await
        .expect_err("streamed oversized body is rejected");
    assert!(matches!(error, SubFetchError::TooLarge), "{error:?}");
}

#[tokio::test]
async fn slow_server_times_out_instead_of_hanging() {
    let server = MockServer::start().await;
    mount(
        &server,
        "/slow",
        ResponseTemplate::new(200)
            .set_delay(Duration::from_secs(30))
            .set_body_string(share_list()),
    )
    .await;
    let opts = SubFetchOptions {
        timeout: Duration::from_millis(150),
        ..options()
    };

    let started = Instant::now();
    let error = fetch_subscription(&url(&server, "/slow"), &opts)
        .await
        .expect_err("a stalled server times out");
    assert!(matches!(error, SubFetchError::Network(_)), "{error:?}");
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "the timeout bounds the wait, took {:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn provider_stub_entries_are_named_errors_not_servers() {
    let server = MockServer::start().await;
    let stubs = [
        ("/unsupported", "Устройство не поддерживается"),
        ("/limit", "Превышен лимит устройств"),
        ("/download", "Скачайте Happ"),
    ];
    for (route, name) in stubs {
        mount(
            &server,
            route,
            ResponseTemplate::new(200).set_body_string(format!("{}\n", vless(name))),
        )
        .await;
    }

    for (route, name) in stubs {
        let error = fetch_subscription(&url(&server, route), &options())
            .await
            .expect_err("a stub is not a usable subscription");
        match &error {
            SubFetchError::Parse(SubscriptionError::ProviderStub(message)) => {
                assert!(message.contains(name), "{route}: {message}");
            }
            other => panic!("{route}: expected ProviderStub for {name:?}, got {other:?}"),
        }
    }
}

#[tokio::test]
async fn provider_stub_json_entry_is_a_named_error() {
    let server = MockServer::start().await;
    let body = serde_json::json!([{
        "tag": "Превышен лимит устройств",
        "protocol": "vless",
        "settings": {"vnext": [{
            "address": "203.0.113.10",
            "port": 443,
            "users": [{"id": UUID}]
        }]}
    }])
    .to_string();
    mount(
        &server,
        "/sub",
        ResponseTemplate::new(200).set_body_raw(body, "application/json"),
    )
    .await;

    let error = fetch_subscription(&url(&server, "/sub"), &options())
        .await
        .expect_err("a JSON stub is not a usable subscription");
    assert!(
        matches!(&error, SubFetchError::Parse(SubscriptionError::ProviderStub(m)) if m.contains("лимит")),
        "{error:?}"
    );
}

#[tokio::test]
async fn failed_refresh_keeps_the_stored_subscription() {
    let server = MockServer::start().await;
    let good = STANDARD.encode(share_list());
    mount(
        &server,
        "/good",
        ResponseTemplate::new(200).set_body_string(good),
    )
    .await;
    mount(
        &server,
        "/garbage",
        ResponseTemplate::new(200).set_body_string("not a subscription at all"),
    )
    .await;
    mount(
        &server,
        "/landing",
        ResponseTemplate::new(200).set_body_raw("<html><body>hello</body></html>", "text/html"),
    )
    .await;
    mount(&server, "/down", ResponseTemplate::new(503)).await;

    let initial = fetch_subscription(&url(&server, "/good"), &options())
        .await
        .expect("initial subscription");
    let store = SubscriptionStore::new(initial);
    let before = store.snapshot();
    assert_eq!(store.generation(), 0);

    for route in ["/garbage", "/landing", "/down"] {
        refresh_store(&store, &url(&server, route), &options())
            .await
            .expect_err("the dirty answer fails the refresh");
        assert!(
            Arc::ptr_eq(&before, &store.snapshot()),
            "{route}: the stored subscription must be untouched"
        );
        assert_eq!(store.generation(), 0, "{route}: no new generation");
    }
}
