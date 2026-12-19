//! End-to-end redaction oracles for subscription payloads (T539).
//!
//! Every test plants a synthetic marker (never a real credential) where a
//! provider token can appear - in an HTML landing page, in a share link, in a
//! base64-wrapped body - and asserts that the marker never reaches an error
//! text, a `Debug` dump or the sanitized preview that is shown to the user and
//! written to logcat.
//!
//! Run: `cargo test -p svwin-subscription --test redaction`

use svwin_subscription::{SubscriptionError, VlessLink, parse_share_line, parse_subscription};

/// Synthetic secret. Shaped like a provider token, contains no real value.
const MARKER: &str = "SECRET_MARKER_7Q4Z";

/// Parses `body` as an HTML page and returns the sanitized preview.
fn html_preview(body: &str) -> String {
    match parse_subscription(
        body.as_bytes(),
        &[("content-type".to_owned(), "text/html".to_owned())],
    ) {
        Err(SubscriptionError::HtmlPage { preview, .. }) => preview,
        other => panic!("expected an HtmlPage error, got {other:?}"),
    }
}

/// The marker must not survive into `text` (error text, `Debug` or preview).
fn assert_redacted(text: &str, context: &str) {
    assert!(
        !text.contains(MARKER),
        "{MARKER} leaked into {context}: {text:?}"
    );
}

#[test]
fn html_preview_redacts_url_path_tokens() {
    // A subscription URL usually carries its token in the path
    // (`https://panel.example/sub/<token>`), which has no `=` for the
    // marker-pair pass: the whole path of a URL must be dropped.
    for body in [
        format!("<html><a href=\"https://panel.example/sub/{MARKER}\">open</a></html>"),
        format!("<html>see https://panel.example/{MARKER}</html>"),
        format!("<html><a href=\"https://user:{MARKER}@panel.example/sub\">open</a></html>"),
        format!(
            "<html><meta http-equiv=\"refresh\" content=\"0;url=https://panel.example/{MARKER}\"></html>"
        ),
        format!("<html><script>location.href='https://cdn.example/{MARKER}';</script></html>"),
    ] {
        let preview = html_preview(&body);
        assert_redacted(&preview, "HTML preview");
        assert!(preview.contains("panel.example") || preview.contains("cdn.example"));
    }
}

#[test]
fn html_preview_redacts_relative_url_path_tokens() {
    // The same token in a relative URL: no host, so the path is dropped too.
    for body in [
        format!("<html><a href=\"/sub/{MARKER}\">open</a></html>"),
        format!("<html>meta content=\"0;url=/{MARKER}\"></html>"),
        format!("<html><img src='/{MARKER}'></html>"),
    ] {
        let preview = html_preview(&body);
        assert_redacted(&preview, "relative HTML preview");
    }
}

#[test]
fn html_preview_redacts_percent_encoded_marker_pairs() {
    // `token%3D…` is `token=…` in URL encoding; a whole encoded URL puts the
    // pair behind `%3F`. Both separators are recognized.
    for body in [
        format!("<html><a href=\"/sub?token%3D{MARKER}\">open</a></html>"),
        format!("<html><a href=\"/sub?token%3d{MARKER}\">open</a></html>"),
        format!("<html>redirect=https%3A%2F%2Fpanel.example%2Fsub%3Ftoken%3D{MARKER}</html>"),
        format!("<html>session%3D{MARKER}&key%3D{MARKER}2</html>"),
        format!("<html>password%3d{MARKER}</html>"),
    ] {
        let preview = html_preview(&body);
        assert_redacted(&preview, "encoded HTML preview");
    }
}

#[test]
fn html_preview_redacts_every_plain_marker_pair_and_userinfo() {
    for body in [
        format!("<html>token={MARKER}&key={MARKER}2&uuid={MARKER}3&secret={MARKER}4</html>"),
        format!("<html><a href=\"https://panel.example/sub?token={MARKER}\">open</a></html>"),
        format!("<html>meta content=\"0;url=/sub?token={MARKER}\"></html>"),
        format!("<html>https://user:{MARKER}@panel.example/sub</html>"),
    ] {
        let preview = html_preview(&body);
        assert_redacted(&preview, "plain HTML preview");
    }
}

#[test]
fn html_preview_is_bounded_and_redacted_for_very_long_bodies() {
    let mut body = format!("<html><a href=\"https://panel.example/{MARKER}\">");
    body.push_str(&"A".repeat(1024 * 1024));
    body.push_str("</a></html>");
    let preview = html_preview(&body);
    assert_redacted(&preview, "long HTML preview");
    assert!(preview.chars().count() <= 80, "{preview:?}");

    // A marker beyond the preview window is not part of the output at all.
    let mut late = "<html>".to_owned();
    late.push_str(&"A".repeat(512));
    late.push_str(MARKER);
    let preview = html_preview(&late);
    assert_redacted(&preview, "late marker");
}

#[test]
fn base64_wrapped_html_does_not_carry_the_marker_into_the_error() {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;

    // A landing page whose links are relative: the decoded body is neither
    // JSON nor Clash nor a share list, so the error is a plain `InvalidJson`
    // with no body echo.
    let html = format!("<html><a href=\"/sub/{MARKER}\">open</a></html>");
    let body = STANDARD.encode(&html);
    let error = parse_subscription(body.as_bytes(), &[]).expect_err("not a subscription");
    let text = format!("{error} {error:?}");
    assert_redacted(&text, "base64-wrapped HTML error");
}

#[test]
fn fetch_options_debug_prints_header_names_only() {
    // `headers` may carry the HWID in an `X-HWID`/`Cookie` value.
    let options = svwin_subscription::SubFetchOptions {
        headers: vec![
            ("X-HWID".to_owned(), MARKER.to_owned()),
            ("Cookie".to_owned(), MARKER.to_owned()),
        ],
        ..svwin_subscription::SubFetchOptions::default()
    };
    let debug = format!("{options:?}");
    assert!(!debug.contains(MARKER), "{debug}");
    assert!(debug.contains("X-HWID"), "{debug}");
    assert!(debug.contains("Cookie"), "{debug}");
}

#[test]
fn clash_warnings_never_carry_credentials() {
    let yaml = format!(
        "proxies:\n  - name: broken\n    type: trojan\n    server: h.example\n    \
         port: not-a-port\n    password: {MARKER}\n"
    );
    let subscription = parse_subscription(yaml.as_bytes(), &[]).expect("clash payload parses");
    assert!(
        subscription
            .warnings
            .iter()
            .any(|warning| warning.contains("invalid `port`")),
        "expected a port warning: {:?}",
        subscription.warnings
    );
    assert_redacted(&subscription.warnings.join("\n"), "clash parser warnings");
}

#[test]
fn share_link_errors_never_echo_credentials() {
    // The credential of a share link lives in its userinfo (uuid/password).
    // A broken link must report the shape problem, not the credential.
    let uuid = "11111111-1111-4111-8111-111111111111";
    for line in [
        format!("vless://{MARKER}@host.example"),
        format!("vless://{MARKER}@host.example:not-a-port"),
        format!("vless://{MARKER}@[broken:443"),
        format!("trojan://{MARKER}@host.example"),
        format!("ss://{MARKER}"),
        format!("vmess://{MARKER}"),
        // The port/host positions are arbitrary input of a broken link: a
        // credential pasted there must not be echoed either.
        format!("vless://{uuid}@host.example:{MARKER}"),
        format!("vless://{uuid}@[{MARKER}:443"),
        format!("vless://{uuid}@:{MARKER}"),
        format!("trojan://{MARKER}@host.example:{MARKER}"),
    ] {
        let error = parse_share_line(&line).expect_err("the link is broken");
        let text = format!("{error} {error:?}");
        assert_redacted(&text, &format!("share error for {line:?}"));
    }
}

#[test]
fn share_link_with_a_secret_stays_usable() {
    // The happy path: a credential is data, not an error. It must parse and
    // carry the credential in its typed fields without any error text.
    let line = format!("vless://{MARKER}@host.example:443?security=tls#{MARKER}");
    let link = parse_share_line(&line).expect("well formed link");
    let VlessLink { uuid, name, .. } = match &link {
        svwin_subscription::ShareLink::Vless(link) => link.clone(),
        other => panic!("expected vless, got {other:?}"),
    };
    assert_eq!(uuid, MARKER);
    assert_eq!(name.as_deref(), Some(MARKER));
}
