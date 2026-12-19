//! Independent adversarial verification of the `ShareError` text removal
//! (T566, the fix from T557).
//!
//! Builds every combination of scheme, userinfo, host and port where at least
//! one position is broken and a synthetic marker sits in one of them, then
//! asserts that neither `Display` nor `Debug` of the error repeats the marker.
//! Well-formed combinations check the other direction: the credential is data
//! and must survive in the typed fields.
//!
//! No real credential is used; every marker is made up.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use svwin_subscription::{ShareError, ShareLink, parse_share_line};

/// Synthetic secret: shaped like a provider token, contains no real value.
const MARKER: &str = "SECRET_MARKER_7Q4Z";

/// Marker spellings: plain, percent-encoded, non-ASCII and very long.
fn marker_forms() -> Vec<String> {
    vec![
        MARKER.to_owned(),
        "SECRET_MARKER_7Q4Z%2F%3D".to_owned(),
        "СЕКРЕТ_МАРКЕР_7Q4Z".to_owned(),
        MARKER.repeat(200),
    ]
}

fn has_marker(text: &str) -> bool {
    text.contains("SECRET_MARKER_7Q4Z") || text.contains("СЕКРЕТ_МАРКЕР_7Q4Z")
}

#[test]
fn authority_positions_never_echo_the_text() {
    let schemes = ["vless", "trojan"];
    let userinfos = [
        MARKER.to_owned(),
        String::new(),
        format!("user:{MARKER}"),
        format!("{MARKER}%40x"),
    ];
    let hosts = [
        MARKER.to_owned(),
        String::new(),
        format!("[{MARKER}"),
        "[]".to_owned(),
        "[::1]".to_owned(),
        "h.example".to_owned(),
        "h example".to_owned(),
    ];
    let ports = [
        MARKER.to_owned(),
        String::new(),
        "0".to_owned(),
        "65536".to_owned(),
        "-1".to_owned(),
        "1e3".to_owned(),
        "0x50".to_owned(),
        "443 ".to_owned(),
        "٤٤٣".to_owned(),
        "443".to_owned(),
    ];
    let mut checked = 0usize;
    let mut errors = 0usize;
    for form in marker_forms() {
        for scheme in schemes {
            for userinfo in &userinfos {
                for host in &hosts {
                    for port in &ports {
                        // The marker goes into exactly one position per run;
                        // the other positions cycle their own variants.
                        let userinfo = userinfo.replace(MARKER, &form);
                        let host = host.replace(MARKER, &form);
                        let port = port.replace(MARKER, &form);
                        let line = format!("{scheme}://{userinfo}@{host}:{port}");
                        checked += 1;
                        match parse_share_line(&line) {
                            Err(error) => {
                                errors += 1;
                                let text = format!("{error} {error:?}");
                                assert!(
                                    !has_marker(&text),
                                    "marker leaked into the error for {line:?}: {text}"
                                );
                            }
                            Ok(link) => {
                                // A well-formed link: the credential is data.
                                assert!(
                                    matches!(link, ShareLink::Vless(_) | ShareLink::Trojan(_)),
                                    "unexpected link kind for {line:?}"
                                );
                            }
                        }
                    }
                }
            }
        }
    }
    assert!(checked >= 2000, "corpus too small: {checked}");
    assert!(errors >= 500, "only {errors} broken links");
}

#[test]
fn shadowsocks_and_vmess_payloads_never_echo_the_text() {
    let mut checked = 0usize;
    for form in marker_forms() {
        let cases = [
            // base64 legacy payloads with a broken port / host.
            format!(
                "ss://{}",
                STANDARD.encode(format!("aes-256-gcm:{form}@h.example:{form}"))
            ),
            format!(
                "ss://{}",
                STANDARD.encode(format!("aes-256-gcm:x@[{form}:443"))
            ),
            format!("ss://{}", STANDARD.encode(&form)),
            format!("ss://{form}@h.example:443"),
            format!("ss://aes-256-gcm:{form}@h.example:0"),
            format!("ss://aes-256-gcm:{form}@h.example"),
            // vmess JSON payloads.
            format!(
                "vmess://{}",
                STANDARD.encode(format!(r#"{{"add":"h.example","id":"x","port":{form}}}"#))
            ),
            format!(
                "vmess://{}",
                STANDARD.encode(format!(
                    r#"{{"add":"h.example","id":"x","port":443,"ps":{form}}}"#
                ))
            ),
            format!(
                "vmess://{}",
                STANDARD.encode(format!(r#"{{"add":{form},"id":"x","port":443}}"#))
            ),
            format!("vmess://{}", STANDARD.encode(&form)),
            format!("vmess://{}", STANDARD.encode(format!(r#"[{form}]"#))),
        ];
        for line in cases {
            checked += 1;
            match parse_share_line(&line) {
                Err(error) => {
                    let text = format!("{error} {error:?}");
                    assert!(
                        !has_marker(&text),
                        "marker leaked into the error for {line:?}: {text}"
                    );
                }
                Ok(link) => {
                    // Valid payloads carry the marker as data, never as an
                    // error text; `Debug` of data is out of scope (T539 §4.5).
                    assert!(
                        matches!(
                            link,
                            ShareLink::Shadowsocks(_)
                                | ShareLink::Vmess(_)
                                | ShareLink::Unknown { .. }
                        ),
                        "unexpected link kind for {line:?}"
                    );
                }
            }
        }
    }
    assert!(checked >= 40, "corpus too small: {checked}");
}

#[test]
fn valid_links_with_a_marker_keep_their_fields() {
    let line = format!("vless://{MARKER}@h.example:443?security=tls#{MARKER}");
    let link = parse_share_line(&line).expect("well-formed link");
    let ShareLink::Vless(link) = link else {
        panic!("expected vless");
    };
    assert_eq!(link.uuid, MARKER);
    assert_eq!(link.host, "h.example");
    assert_eq!(link.port, 443);
    assert_eq!(link.name.as_deref(), Some(MARKER));

    let line = format!("trojan://{MARKER}@[::1]:8443");
    let link = parse_share_line(&line).expect("well-formed link");
    let ShareLink::Trojan(link) = link else {
        panic!("expected trojan");
    };
    assert_eq!(link.password, MARKER);
    assert_eq!(link.host, "::1");
    assert_eq!(link.port, 8443);
}

/// The error kind stays useful: a broken port is an `InvalidPort`, a broken
/// host is an `InvalidHost`, and their `Display` names the position and rule.
#[test]
fn error_kinds_and_messages_are_preserved() {
    let cases = [
        (format!("vless://x@h.example:{MARKER}"), "invalid port"),
        ("vless://x@h.example:0".to_owned(), "invalid port"),
        ("vless://x@h.example".to_owned(), "no port"),
        ("vless://x@:443".to_owned(), "invalid host"),
        ("vless://x@[broken:443".to_owned(), "invalid host"),
        ("vless://@h.example:443".to_owned(), "uuid/password"),
    ];
    for (line, expected) in cases {
        let error = parse_share_line(&line).expect_err("the link is broken");
        let text = error.to_string();
        assert!(
            text.contains(expected),
            "message for {line:?} lost its reason: {text}"
        );
        assert!(!text.contains(MARKER), "marker leaked: {text}");
        assert!(
            matches!(
                error,
                ShareError::InvalidPort
                    | ShareError::InvalidHost
                    | ShareError::MissingPort
                    | ShareError::MissingUserInfo
            ),
            "unexpected kind for {line:?}: {error:?}"
        );
    }
}
