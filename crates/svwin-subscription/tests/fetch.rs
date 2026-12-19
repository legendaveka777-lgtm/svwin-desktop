use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use svwin_subscription::{
    SubFetchError, SubFetchOptions, Subscription, SubscriptionError, fetch_subscription,
    fetch_subscription_raw,
};
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn options() -> SubFetchOptions {
    SubFetchOptions {
        allow_http: true,
        timeout: Duration::from_secs(5),
        ..SubFetchOptions::default()
    }
}

fn base64_body() -> String {
    let json = r#"[{"tag":"node-a","protocol":"vless","server":"example.com"}]"#;
    STANDARD.encode(json)
}

fn sub_url(server: &MockServer, path: &str) -> String {
    format!("{}{}", server.uri(), path)
}

async fn ok_subscription(server: &MockServer, path: &str) -> Subscription {
    fetch_subscription(&sub_url(server, path), &options())
        .await
        .expect("fetch should succeed")
}

/// Starts a one-shot HTTP server on a random port and returns its URL.
///
/// The handler runs after the request line is read, so it can emit arbitrary
/// (chunked, truncated, delayed) responses that wiremock cannot produce.
fn spawn_raw_server(handler: impl FnOnce(TcpStream) + Send + 'static) -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let address = listener.local_addr().expect("local addr");
    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let mut request = [0u8; 1024];
        let _ = stream.read(&mut request);
        handler(stream);
    });
    format!("http://{address}/sub")
}

#[tokio::test]
async fn fetches_body_and_meta_headers() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/sub"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("profile-title", "Test Sub")
                .insert_header(
                    "subscription-userinfo",
                    "upload=1; download=2; total=3; expire=4",
                )
                .set_body_string(base64_body()),
        )
        .mount(&server)
        .await;

    let sub = ok_subscription(&server, "/sub").await;

    assert_eq!(sub.meta.title.as_deref(), Some("Test Sub"));
    let userinfo = sub.meta.userinfo.expect("userinfo header should parse");
    assert_eq!(userinfo.upload, Some(1));
    assert_eq!(userinfo.download, Some(2));
    assert_eq!(userinfo.total, Some(3));
    assert_eq!(userinfo.expire, Some(4));
    assert_eq!(sub.items.len(), 1);
    assert_eq!(sub.items[0].name.as_deref(), Some("node-a"));
}

#[tokio::test]
async fn raw_fetch_returns_headers_and_body() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/raw"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("profile-title", "Raw Sub")
                .set_body_string(base64_body()),
        )
        .mount(&server)
        .await;

    let fetched = fetch_subscription_raw(&sub_url(&server, "/raw"), &options())
        .await
        .expect("raw fetch should succeed");

    assert_eq!(fetched.body, base64_body().into_bytes());
    assert!(
        fetched
            .headers
            .iter()
            .any(|(name, value)| name == "profile-title" && value == "Raw Sub"),
        "headers: {:?}",
        fetched.headers
    );
}

#[tokio::test]
async fn non_success_status_maps_to_http_error() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/missing"))
        .respond_with(ResponseTemplate::new(404))
        .mount(&server)
        .await;

    let error = fetch_subscription(&sub_url(&server, "/missing"), &options())
        .await
        .expect_err("404 should fail");

    assert!(matches!(error, SubFetchError::Http { status: 404, .. }));
    let message = error.to_string();
    assert!(message.contains("HTTP 404"), "{message}");
    assert!(message.contains("hosts: 127.0.0.1"), "{message}");
}

#[tokio::test]
async fn follows_redirects() {
    let server = MockServer::start().await;
    let target = sub_url(&server, "/new");
    Mock::given(method("GET"))
        .and(path("/old"))
        .respond_with(ResponseTemplate::new(302).insert_header("Location", target.as_str()))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/new"))
        .respond_with(ResponseTemplate::new(200).set_body_string(base64_body()))
        .mount(&server)
        .await;

    let sub = ok_subscription(&server, "/old").await;
    assert_eq!(sub.items.len(), 1);
}

#[tokio::test]
async fn plain_http_is_rejected_by_default() {
    let server = MockServer::start().await;
    let opts = SubFetchOptions {
        timeout: Duration::from_secs(5),
        ..SubFetchOptions::default()
    };

    let error = fetch_subscription(&sub_url(&server, "/sub"), &opts)
        .await
        .expect_err("http should be rejected");

    assert!(matches!(error, SubFetchError::InsecureScheme));
}

#[tokio::test]
async fn plain_http_works_when_allowed() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/sub"))
        .respond_with(ResponseTemplate::new(200).set_body_string(base64_body()))
        .mount(&server)
        .await;

    let sub = ok_subscription(&server, "/sub").await;
    assert_eq!(sub.items.len(), 1);
}

#[tokio::test]
async fn body_over_limit_is_too_large() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/big"))
        .respond_with(ResponseTemplate::new(200).set_body_string("x".repeat(128)))
        .mount(&server)
        .await;
    let opts = SubFetchOptions {
        max_body: 16,
        ..options()
    };

    let error = fetch_subscription(&sub_url(&server, "/big"), &opts)
        .await
        .expect_err("oversized body should fail");

    assert!(matches!(error, SubFetchError::TooLarge));
}

#[tokio::test]
async fn timeout_maps_to_network_error() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/slow"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_secs(2))
                .set_body_string(base64_body()),
        )
        .mount(&server)
        .await;
    let opts = SubFetchOptions {
        timeout: Duration::from_millis(100),
        ..options()
    };

    let error = fetch_subscription(&sub_url(&server, "/slow"), &opts)
        .await
        .expect_err("timeout should fail");

    assert!(matches!(error, SubFetchError::Network(_)));
}

#[tokio::test]
async fn timeout_while_reading_body_maps_to_network_error() {
    let url = spawn_raw_server(|mut stream| {
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\npartial")
            .expect("write headers");
        std::thread::sleep(Duration::from_millis(500));
    });
    let opts = SubFetchOptions {
        timeout: Duration::from_millis(100),
        ..options()
    };

    let error = fetch_subscription(&url, &opts)
        .await
        .expect_err("stalled body should time out");

    assert!(matches!(error, SubFetchError::Network(_)));
}

#[tokio::test]
async fn body_over_limit_is_too_large_without_content_length() {
    let url = spawn_raw_server(|mut stream| {
        let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n");
        for _ in 0..4 {
            let _ = stream.write_all(b"8\r\nxxxxxxxx\r\n");
        }
        let _ = stream.write_all(b"0\r\n\r\n");
    });
    let opts = SubFetchOptions {
        max_body: 16,
        ..options()
    };

    let error = fetch_subscription(&url, &opts)
        .await
        .expect_err("chunked body over the limit should fail");

    assert!(matches!(error, SubFetchError::TooLarge));
}

#[tokio::test]
async fn zero_redirects_returns_the_redirect_response() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/old"))
        .respond_with(ResponseTemplate::new(302).insert_header("Location", "/new"))
        .mount(&server)
        .await;
    let opts = SubFetchOptions {
        max_redirects: 0,
        ..options()
    };

    let error = fetch_subscription(&sub_url(&server, "/old"), &opts)
        .await
        .expect_err("unfollowed redirect is not a success status");

    assert!(matches!(error, SubFetchError::Http { status: 302, .. }));
}

#[tokio::test]
async fn exceeding_redirect_limit_is_rejected() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/a"))
        .respond_with(ResponseTemplate::new(302).insert_header("Location", "/b"))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/b"))
        .respond_with(ResponseTemplate::new(302).insert_header("Location", "/c"))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/c"))
        .respond_with(ResponseTemplate::new(200).set_body_string(base64_body()))
        .mount(&server)
        .await;
    let opts = SubFetchOptions {
        max_redirects: 1,
        ..options()
    };

    let error = fetch_subscription(&sub_url(&server, "/a"), &opts)
        .await
        .expect_err("second redirect exceeds the limit");

    assert!(matches!(error, SubFetchError::TooManyRedirects { .. }));
}

#[tokio::test]
async fn invalid_url_is_rejected() {
    let error = fetch_subscription("not a url", &options())
        .await
        .expect_err("invalid url should fail");

    assert!(matches!(error, SubFetchError::InvalidUrl));
}

#[tokio::test]
async fn empty_body_maps_to_parse_empty() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/empty"))
        .respond_with(ResponseTemplate::new(200).set_body_string(""))
        .mount(&server)
        .await;

    let error = fetch_subscription(&sub_url(&server, "/empty"), &options())
        .await
        .expect_err("empty body should fail");

    assert!(matches!(
        error,
        SubFetchError::Parse(SubscriptionError::Empty)
    ));
}

#[tokio::test]
async fn extra_headers_are_sent_with_the_request() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/sub"))
        .and(header("X-HWID", "1"))
        .respond_with(ResponseTemplate::new(200).set_body_string(base64_body()))
        .mount(&server)
        .await;
    let opts = SubFetchOptions {
        headers: vec![("X-HWID".to_owned(), "1".to_owned())],
        ..options()
    };

    fetch_subscription_raw(&sub_url(&server, "/sub"), &opts)
        .await
        .expect("the header reaches the server");
}

#[tokio::test]
async fn happ_device_headers_are_sent_with_the_request() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/sub"))
        .and(header("X-HWID", "1"))
        .and(header("X-Device-OS", "Android"))
        .and(header("X-Ver-OS", "14"))
        .and(header("X-Device-model", "Pixel 8"))
        .and(header("X-App-Version", "1.5.0"))
        .respond_with(ResponseTemplate::new(200).set_body_string(base64_body()))
        .mount(&server)
        .await;

    let opts = options().with_happ_headers(svwin_subscription::HappHeaders {
        hwid: Some("1"),
        device_os: Some("Android"),
        os_version: Some("14"),
        device_model: Some("Pixel 8"),
        app_version: Some("1.5.0"),
    });
    let sub = fetch_subscription(&sub_url(&server, "/sub"), &opts)
        .await
        .expect("all Happ headers reach the server");
    assert_eq!(sub.items.len(), 1);
}

/// A panel that answers `302`/an empty body unless the Happ device headers
/// are present: the compatibility symptom this helper exists for.
#[tokio::test]
async fn provider_that_needs_happ_headers_is_unlocked_by_them() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/sub"))
        .and(header("X-Device-OS", "Android"))
        .respond_with(ResponseTemplate::new(200).set_body_string(base64_body()))
        .mount(&server)
        .await;
    // Without the header: a redirect to a landing page instead of the payload.
    Mock::given(method("GET"))
        .and(path("/sub"))
        .respond_with(ResponseTemplate::new(302).insert_header("Location", "/landing"))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/landing"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(
            "<!DOCTYPE html><html><body>install Happ</body></html>",
            "text/html",
        ))
        .mount(&server)
        .await;

    let without = fetch_subscription(&sub_url(&server, "/sub"), &options_no_fallback())
        .await
        .expect_err("without device headers the panel redirects to a landing");
    assert!(
        matches!(without, SubFetchError::LandingPage { .. }),
        "{without:?}"
    );

    let opts = options_no_fallback().with_happ_headers(svwin_subscription::HappHeaders {
        device_os: Some("Android"),
        ..svwin_subscription::HappHeaders::default()
    });
    let sub = fetch_subscription(&sub_url(&server, "/sub"), &opts)
        .await
        .expect("the device header unlocks the subscription");
    assert_eq!(sub.items.len(), 1);
}

#[tokio::test]
async fn invalid_extra_header_is_rejected() {
    let opts = SubFetchOptions {
        headers: vec![("bad name".to_owned(), "1".to_owned())],
        ..options()
    };

    let error = fetch_subscription_raw("http://127.0.0.1:1/sub", &opts)
        .await
        .expect_err("a header name with a space is invalid");

    assert!(matches!(error, SubFetchError::InvalidHeader { .. }));
}

#[tokio::test]
async fn cross_origin_redirect_strips_hwid_header() {
    let target = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/new"))
        .respond_with(ResponseTemplate::new(200).set_body_string(base64_body()))
        .mount(&target)
        .await;
    let source = MockServer::start().await;
    let location = format!("{}/new", target.uri());
    Mock::given(method("GET"))
        .and(path("/old"))
        .respond_with(ResponseTemplate::new(302).insert_header("Location", location.as_str()))
        .mount(&source)
        .await;

    let opts = SubFetchOptions {
        headers: vec![("X-HWID".to_owned(), "1".to_owned())],
        ..options()
    };
    fetch_subscription_raw(&sub_url(&source, "/old"), &opts)
        .await
        .expect("cross-origin redirect is followed");

    let requests = target.received_requests().await.expect("requests recorded");
    assert_eq!(requests.len(), 1);
    assert!(
        !requests[0].headers.contains_key("x-hwid"),
        "HWID must not follow a cross-origin redirect"
    );
}

#[tokio::test]
async fn same_origin_redirect_keeps_hwid_header() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/old"))
        .respond_with(ResponseTemplate::new(302).insert_header("Location", "/new"))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/new"))
        .respond_with(ResponseTemplate::new(200).set_body_string(base64_body()))
        .mount(&server)
        .await;

    let opts = SubFetchOptions {
        headers: vec![("X-HWID".to_owned(), "1".to_owned())],
        ..options()
    };
    fetch_subscription_raw(&sub_url(&server, "/old"), &opts)
        .await
        .expect("same-origin redirect is followed");

    let requests = server.received_requests().await.expect("requests recorded");
    let redirected = requests
        .iter()
        .find(|request| request.url.path() == "/new")
        .expect("second request recorded");
    let hwid = redirected
        .headers
        .get("x-hwid")
        .expect("X-HWID is kept on a same-origin redirect");
    assert_eq!(hwid.to_str().expect("ASCII header"), "1");
}

fn agent_of(request: &wiremock::Request) -> Option<String> {
    request
        .headers
        .get("user-agent")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned)
}

/// Rejects the agent of this client with `502` and serves everyone else.
async fn provider_whitelist(server: &MockServer, route: &str, accepted: &str) {
    Mock::given(method("GET"))
        .and(path(route))
        .and(header("User-Agent", svwin_subscription::DEFAULT_USER_AGENT))
        .respond_with(ResponseTemplate::new(502))
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path(route))
        .and(header("User-Agent", accepted))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("profile-title", "Provider")
                .set_body_string(base64_body()),
        )
        .mount(server)
        .await;
}

#[tokio::test]
async fn provider_rejection_falls_back_to_a_popular_user_agent() {
    let server = MockServer::start().await;
    provider_whitelist(&server, "/sub", "Happ/2.9").await;

    let fetched = fetch_subscription_raw(&sub_url(&server, "/sub"), &options())
        .await
        .expect("the fallback agent is accepted");

    assert_eq!(fetched.user_agent.as_deref(), Some("Happ/2.9"));
    assert_eq!(fetched.body, base64_body().into_bytes());
    let requests = server.received_requests().await.expect("requests recorded");
    let agents: Vec<String> = requests.iter().filter_map(agent_of).collect();
    assert_eq!(
        agents,
        vec![
            svwin_subscription::DEFAULT_USER_AGENT.to_owned(),
            "Happ/2.9".to_owned()
        ],
        "the own agent first, then the first fallback"
    );
}

#[tokio::test]
async fn second_fallback_agent_is_tried_before_giving_up() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/sub"))
        .and(header("User-Agent", "Happ/2.9"))
        .respond_with(ResponseTemplate::new(502))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/sub"))
        .and(header("User-Agent", "v2rayTun/5.25.81"))
        .respond_with(ResponseTemplate::new(200).set_body_string(base64_body()))
        .mount(&server)
        .await;

    let fetched = fetch_subscription_raw(&sub_url(&server, "/sub"), &options())
        .await
        .expect("the second fallback is accepted");

    assert_eq!(fetched.user_agent.as_deref(), Some("v2rayTun/5.25.81"));
}

#[tokio::test]
async fn empty_body_triggers_the_agent_fallback() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/sub"))
        .and(header("User-Agent", svwin_subscription::DEFAULT_USER_AGENT))
        .respond_with(ResponseTemplate::new(200).set_body_string(""))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/sub"))
        .and(header("User-Agent", "Happ/2.9"))
        .respond_with(ResponseTemplate::new(200).set_body_string(base64_body()))
        .mount(&server)
        .await;

    let fetched = fetch_subscription_raw(&sub_url(&server, "/sub"), &options())
        .await
        .expect("an empty answer is retried");

    assert_eq!(fetched.user_agent.as_deref(), Some("Happ/2.9"));
    assert_eq!(fetched.body, base64_body().into_bytes());
}

#[tokio::test]
async fn every_agent_rejected_reports_the_last_http_status() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/sub"))
        .respond_with(ResponseTemplate::new(503))
        .mount(&server)
        .await;

    let error = fetch_subscription_raw(&sub_url(&server, "/sub"), &options())
        .await
        .expect_err("every agent was rejected");

    assert!(matches!(error, SubFetchError::Http { status: 503, .. }));
    let requests = server.received_requests().await.expect("requests recorded");
    assert_eq!(
        requests.len(),
        1 + svwin_subscription::FALLBACK_USER_AGENTS.len()
    );
}

#[tokio::test]
async fn explicit_user_agent_disables_the_fallback() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/sub"))
        .respond_with(ResponseTemplate::new(502))
        .mount(&server)
        .await;
    let opts = SubFetchOptions {
        user_agent: "Happ/2.9".to_owned(),
        user_agent_fallbacks: Vec::new(),
        ..options()
    };

    let error = fetch_subscription_raw(&sub_url(&server, "/sub"), &opts)
        .await
        .expect_err("a single explicit agent is not retried");

    assert!(matches!(error, SubFetchError::Http { status: 502, .. }));
    assert_eq!(server.received_requests().await.expect("recorded").len(), 1);
}

#[tokio::test]
async fn configured_fallback_order_is_honored() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/sub"))
        .and(header("User-Agent", "Custom/1"))
        .respond_with(ResponseTemplate::new(200).set_body_string(base64_body()))
        .mount(&server)
        .await;
    let opts = SubFetchOptions {
        user_agent: "First/1".to_owned(),
        user_agent_fallbacks: vec!["Custom/1".to_owned()],
        ..options()
    };

    let fetched = fetch_subscription_raw(&sub_url(&server, "/sub"), &opts)
        .await
        .expect("the configured fallback is used");

    assert_eq!(fetched.user_agent.as_deref(), Some("Custom/1"));
}

#[tokio::test]
async fn default_request_carries_the_client_user_agent() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/sub"))
        .respond_with(ResponseTemplate::new(200).set_body_string(base64_body()))
        .mount(&server)
        .await;

    fetch_subscription_raw(&sub_url(&server, "/sub"), &options())
        .await
        .expect("fetch");

    let requests = server.received_requests().await.expect("recorded");
    assert_eq!(
        agent_of(&requests[0]).as_deref(),
        Some(svwin_subscription::DEFAULT_USER_AGENT)
    );
}

/// Percent-encodes everything but unreserved characters (test helper for
/// building app-scheme wrapped URLs the way providers emit them).
fn pct_encode(text: &str) -> String {
    let mut out = String::new();
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn options_no_fallback() -> SubFetchOptions {
    SubFetchOptions {
        user_agent_fallbacks: Vec::new(),
        ..options()
    }
}

async fn mount_body(server: &MockServer, route: &str, body: String) {
    Mock::given(method("GET"))
        .and(path(route))
        .respond_with(ResponseTemplate::new(200).set_body_string(body))
        .mount(server)
        .await;
}

#[tokio::test]
async fn follows_incy_redirect_with_encoded_inner_url() {
    let server = MockServer::start().await;
    mount_body(&server, "/real", base64_body()).await;
    let inner = pct_encode(&sub_url(&server, "/real"));
    Mock::given(method("GET"))
        .and(path("/old"))
        .respond_with(
            ResponseTemplate::new(302).insert_header("Location", format!("incy://add/{inner}")),
        )
        .mount(&server)
        .await;

    let sub = ok_subscription(&server, "/old").await;
    assert_eq!(sub.items.len(), 1);
}

#[tokio::test]
async fn follows_app_scheme_redirect_shapes() {
    let server = MockServer::start().await;
    mount_body(&server, "/real", base64_body()).await;
    let target = sub_url(&server, "/real");
    let encoded = pct_encode(&target);
    let shapes: Vec<(&str, String)> = vec![
        ("/via-happ", format!("happ://add/{target}")),
        ("/via-v2rayng", format!("v2rayng://install?url={encoded}")),
        (
            "/via-clash",
            format!("clash://install-config?url={encoded}"),
        ),
        // Three nested layers: at the depth limit, still followed.
        (
            "/via-deep",
            format!(
                "incy://add/{}",
                pct_encode(&format!(
                    "happ://add/{}",
                    pct_encode(&format!("incy://add/{encoded}"))
                ))
            ),
        ),
    ];
    for (route, location) in &shapes {
        Mock::given(method("GET"))
            .and(path(*route))
            .respond_with(ResponseTemplate::new(302).insert_header("Location", location.as_str()))
            .mount(&server)
            .await;
    }
    for (route, _) in &shapes {
        let sub = ok_subscription(&server, route).await;
        assert_eq!(sub.items.len(), 1, "{route}");
    }
}

#[tokio::test]
async fn initial_app_scheme_url_is_unwrapped() {
    let server = MockServer::start().await;
    mount_body(&server, "/real", base64_body()).await;
    let wrapped = format!("incy://add/{}", pct_encode(&sub_url(&server, "/real")));

    let sub = fetch_subscription(&wrapped, &options())
        .await
        .expect("wrapped fetches");
    assert_eq!(sub.items.len(), 1);
}

#[tokio::test]
async fn app_scheme_depth_over_limit_is_rejected() {
    let server = MockServer::start().await;
    mount_body(&server, "/real", base64_body()).await;
    // Four nested layers exceed MAX_APP_SCHEME_DEPTH (3).
    let mut location = sub_url(&server, "/real");
    for _ in 0..4 {
        location = format!("incy://add/{}", pct_encode(&location));
    }
    Mock::given(method("GET"))
        .and(path("/old"))
        .respond_with(ResponseTemplate::new(302).insert_header("Location", location))
        .mount(&server)
        .await;

    let error = fetch_subscription(&sub_url(&server, "/old"), &options())
        .await
        .expect_err("four layers exceed the depth limit");
    assert!(
        matches!(error, SubFetchError::TooManyRedirects { .. }),
        "{error:?}"
    );
}

#[tokio::test]
async fn app_scheme_redirect_without_inner_url_is_invalid() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/old"))
        .respond_with(ResponseTemplate::new(302).insert_header("Location", "incy://add/"))
        .mount(&server)
        .await;

    let error = fetch_subscription(&sub_url(&server, "/old"), &options_no_fallback())
        .await
        .expect_err("no inner URL to follow");
    assert!(matches!(error, SubFetchError::InvalidUrl), "{error:?}");
}

#[tokio::test]
async fn http_redirect_cycle_is_detected() {
    let server = MockServer::start().await;
    for (from, to) in [("/a", "/b"), ("/b", "/a")] {
        Mock::given(method("GET"))
            .and(path(from))
            .respond_with(ResponseTemplate::new(302).insert_header("Location", to))
            .mount(&server)
            .await;
    }

    let error = fetch_subscription(&sub_url(&server, "/a"), &options_no_fallback())
        .await
        .expect_err("a redirect cycle must fail");
    match &error {
        SubFetchError::RedirectLoop {
            hosts,
            status,
            content_type,
        } => {
            assert_eq!(*status, Some(302));
            assert!(content_type.is_none(), "{content_type:?}");
            // /a -> /b -> /a: initial host, hop host, repeated host.
            assert_eq!(hosts.len(), 3, "hosts: {hosts:?}");
            assert!(hosts.iter().all(|host| host == "127.0.0.1"), "{hosts:?}");
        }
        other => panic!("expected RedirectLoop, got {other:?}"),
    }
    let message = error.to_string();
    assert!(message.contains("redirect loop"), "{message}");
    assert!(message.contains("302"), "{message}");
    assert!(message.contains("hosts:"), "{message}");
}

#[tokio::test]
async fn html_landing_meta_refresh_to_subscription_is_followed() {
    let server = MockServer::start().await;
    mount_body(&server, "/sub/real", base64_body()).await;
    let html = "<!DOCTYPE html><html><head>\
                <meta http-equiv=\"refresh\" content=\"0; url=/sub/real\">\
                </head><body>redirecting</body></html>";
    Mock::given(method("GET"))
        .and(path("/landing"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string(html)
                .insert_header("Content-Type", "text/html; charset=utf-8"),
        )
        .mount(&server)
        .await;

    let sub = fetch_subscription(&sub_url(&server, "/landing"), &options_no_fallback())
        .await
        .expect("landing hop reaches the subscription");
    assert_eq!(sub.items.len(), 1);
}

#[tokio::test]
async fn html_landing_location_href_to_subscription_is_followed() {
    let server = MockServer::start().await;
    mount_body(&server, "/sub/token", base64_body()).await;
    let target = sub_url(&server, "/sub/token");
    let html = format!(
        "<html><body><script>setTimeout(function(){{ \
         window.location.href = '{target}'; }}, 100);</script></body></html>"
    );
    Mock::given(method("GET"))
        .and(path("/landing"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(html, "text/html"))
        .mount(&server)
        .await;

    let sub = fetch_subscription(&sub_url(&server, "/landing"), &options_no_fallback())
        .await
        .expect("location.href hop reaches the subscription");
    assert_eq!(sub.items.len(), 1);
}

#[tokio::test]
async fn html_landing_without_subscription_url_is_landing_error() {
    let server = MockServer::start().await;
    let html = "<!DOCTYPE html><html><body>\
                <a href=\"https://panel.example/help?token=TOPSECRET\">help</a>\
                <meta http-equiv=\"refresh\" content=\"0;url=https://t.me/some_bot\">\
                <script>window.location.href='https://t.me/some_bot';</script>\
                </body></html>";
    Mock::given(method("GET"))
        .and(path("/landing"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(html, "text/html; charset=utf-8"))
        .mount(&server)
        .await;

    let error = fetch_subscription(&sub_url(&server, "/landing"), &options_no_fallback())
        .await
        .expect_err("a bot landing is not a subscription");
    match &error {
        SubFetchError::LandingPage {
            status,
            content_type,
            body_len,
            preview,
            hosts,
            points_back,
        } => {
            assert_eq!(*status, 200);
            assert!(content_type.contains("text/html"), "{content_type}");
            assert_eq!(*body_len, html.len());
            assert!(preview.starts_with("<!DOCTYPE html>"), "{preview:?}");
            assert!(
                !preview.contains("TOPSECRET"),
                "preview must redact tokens: {preview:?}"
            );
            assert_eq!(hosts, &vec!["127.0.0.1".to_owned()], "{hosts:?}");
            assert!(!points_back);
        }
        other => panic!("expected LandingPage, got {other:?}"),
    }
    let message = error.to_string();
    assert!(
        message.contains("web page instead of a subscription"),
        "{message}"
    );
    assert!(message.contains("200"), "{message}");
    assert!(message.contains("text/html"), "{message}");
    assert!(message.contains("different client or HWID"), "{message}");
    assert!(message.contains("hosts: 127.0.0.1"), "{message}");
    assert!(!message.contains("TOPSECRET"), "{message}");
}

#[tokio::test]
async fn html_landing_preview_redacts_a_token_in_the_url_path() {
    // A subscription token usually lives in the path, not the query: the
    // preview of the landing page must drop it like the diagnostics URL mask.
    let server = MockServer::start().await;
    let html = "<!DOCTYPE html><html><body>\
                <a href=\"https://panel.example/help/SECRET_MARKER_7Q4Z\">help</a>\
                </body></html>";
    Mock::given(method("GET"))
        .and(path("/landing"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(html, "text/html"))
        .mount(&server)
        .await;

    let error = fetch_subscription(&sub_url(&server, "/landing"), &options_no_fallback())
        .await
        .expect_err("a help page is not a subscription");
    let SubFetchError::LandingPage { preview, .. } = &error else {
        panic!("expected LandingPage, got {error:?}");
    };
    assert!(!preview.contains("SECRET_MARKER_7Q4Z"), "{preview:?}");
    assert!(preview.contains("panel.example"), "{preview:?}");
    assert!(!error.to_string().contains("SECRET_MARKER_7Q4Z"));
}

#[tokio::test]
async fn html_detected_by_body_without_html_content_type() {
    let server = MockServer::start().await;
    let html = "<!DOCTYPE html><html><body>please use the bot</body></html>";
    Mock::given(method("GET"))
        .and(path("/landing"))
        .respond_with(ResponseTemplate::new(200).set_body_string(html))
        .mount(&server)
        .await;

    let error = fetch_subscription(&sub_url(&server, "/landing"), &options_no_fallback())
        .await
        .expect_err("an HTML body is not a subscription");
    assert!(
        matches!(error, SubFetchError::LandingPage { .. }),
        "{error:?}"
    );
}

#[tokio::test]
async fn html_self_refresh_is_a_landing_pointing_back_not_a_loop() {
    // sub6 shape: an HTML page whose refresh points at an already visited
    // URL is a landing (the page is the blocker), not a transport loop.
    let server = MockServer::start().await;
    let html = "<html><head><meta http-equiv=\"refresh\" content=\"0;url=/landing\">\
                </head></html>";
    Mock::given(method("GET"))
        .and(path("/landing"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(html, "text/html"))
        .mount(&server)
        .await;

    let error = fetch_subscription(&sub_url(&server, "/landing"), &options_no_fallback())
        .await
        .expect_err("html self-refresh is a landing");
    match &error {
        SubFetchError::LandingPage {
            status,
            content_type,
            hosts,
            points_back,
            ..
        } => {
            assert_eq!(*status, 200);
            assert!(content_type.contains("text/html"), "{content_type}");
            assert!(*points_back);
            assert_eq!(hosts.len(), 2, "hosts: {hosts:?}");
        }
        other => panic!("expected LandingPage, got {other:?}"),
    }
    let message = error.to_string();
    assert!(
        message.contains("points back to an already visited URL"),
        "{message}"
    );
    assert!(message.contains("200"), "{message}");
    assert!(!message.contains("redirect loop detected"), "{message}");
}

#[tokio::test]
async fn html_landing_candidate_404_html_is_landing_with_chain_not_loop() {
    // sub6 internal URL: the landing offers a subscription URL, that URL
    // answers 404 with an HTML page. The honest error is the 404 landing
    // with the host chain, not "redirect loop".
    let server = MockServer::start().await;
    let html = "<!DOCTYPE html><html><head>\
                <meta http-equiv=\"refresh\" content=\"0; url=/sub/internal\">\
                </head><body>redirecting</body></html>";
    Mock::given(method("GET"))
        .and(path("/landing"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(html, "text/html"))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/sub/internal"))
        .respond_with(ResponseTemplate::new(404).set_body_raw(
            "<html><body>not found</body></html>",
            "text/html; charset=utf-8",
        ))
        .mount(&server)
        .await;

    let error = fetch_subscription(&sub_url(&server, "/landing"), &options_no_fallback())
        .await
        .expect_err("the internal URL is a 404 landing");
    match &error {
        SubFetchError::LandingPage {
            status,
            content_type,
            hosts,
            points_back,
            ..
        } => {
            assert_eq!(*status, 404);
            assert!(content_type.contains("text/html"), "{content_type}");
            assert!(!points_back);
            assert_eq!(hosts.len(), 2, "hosts: {hosts:?}");
        }
        other => panic!("expected LandingPage(404), got {other:?}"),
    }
    let message = error.to_string();
    assert!(message.contains("404"), "{message}");
    assert!(message.contains("hosts:"), "{message}");
    assert!(!message.contains("redirect loop"), "{message}");
}

#[tokio::test]
async fn html_landing_candidate_plain_404_is_http_with_chain_not_loop() {
    let server = MockServer::start().await;
    let html = "<!DOCTYPE html><html><head>\
                <meta http-equiv=\"refresh\" content=\"0; url=/sub/internal\">\
                </head></html>";
    Mock::given(method("GET"))
        .and(path("/landing"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(html, "text/html"))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/sub/internal"))
        .respond_with(ResponseTemplate::new(404))
        .mount(&server)
        .await;

    let error = fetch_subscription(&sub_url(&server, "/landing"), &options_no_fallback())
        .await
        .expect_err("the internal URL is a plain 404");
    match &error {
        SubFetchError::Http { status, hosts } => {
            assert_eq!(*status, 404);
            assert_eq!(hosts.len(), 2, "hosts: {hosts:?}");
        }
        other => panic!("expected Http(404), got {other:?}"),
    }
    let message = error.to_string();
    assert!(message.contains("HTTP 404"), "{message}");
    assert!(!message.contains("redirect loop"), "{message}");
}

#[tokio::test]
async fn html_page_pointing_back_via_internal_url_is_landing_with_chain() {
    // The landing offers an internal URL; that URL serves the same landing
    // again, which offers the internal URL once more. Already visited now:
    // reported as a landing pointing back, with the chain — and the token
    // in the offered URL must not leak into the message.
    let server = MockServer::start().await;
    let html = "<!DOCTYPE html><html><head>\
                <meta http-equiv=\"refresh\" \
                content=\"0; url=/sub/internal?token=TOPSECRET\">\
                </head><body>spa</body></html>";
    Mock::given(method("GET"))
        .and(path("/landing"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(html, "text/html"))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/sub/internal"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(html, "text/html"))
        .mount(&server)
        .await;

    let error = fetch_subscription(&sub_url(&server, "/landing"), &options_no_fallback())
        .await
        .expect_err("the second landing points back");
    match &error {
        SubFetchError::LandingPage {
            status,
            points_back,
            ..
        } => {
            assert_eq!(*status, 200);
            assert!(*points_back);
        }
        other => panic!("expected LandingPage, got {other:?}"),
    }
    let message = error.to_string();
    assert!(message.contains("points back"), "{message}");
    assert!(!message.contains("TOPSECRET"), "{message}");
    assert!(!message.contains("redirect loop detected"), "{message}");
}

#[tokio::test]
async fn provider_stub_body_maps_to_stub_parse_error() {
    let server = MockServer::start().await;
    let body = "vless://not-a-uuid@203.0.113.10:443?security=tls#\
                Устройство%20не%20поддерживается\n";
    mount_body(&server, "/sub", body.to_owned()).await;

    let error = fetch_subscription(&sub_url(&server, "/sub"), &options_no_fallback())
        .await
        .expect_err("a stub payload must fail");
    match &error {
        SubFetchError::Parse(SubscriptionError::ProviderStub(message)) => {
            assert!(message.contains("не поддерживается"), "{message}");
        }
        other => panic!("expected Parse(ProviderStub), got {other:?}"),
    }
    assert!(error.to_string().contains("не поддерживается"), "{error}");
}
