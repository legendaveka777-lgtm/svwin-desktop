//! Subscriptions: fetching and parsing of subscription payloads and meta
//! headers.
//!
//! [`fetch_subscription`] downloads a URL over HTTP(S) with size and redirect
//! limits, then [`parse_subscription`] turns the body plus response headers
//! into a [`Subscription`]. HWID headers and the store live in other layers.

mod clash;
mod convert;
mod fetch;
pub mod refresh;
mod share;

use std::borrow::Cow;
use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub use convert::{ConvertError, item_to_outbound, share_to_outbound};
pub use fetch::{
    DEFAULT_USER_AGENT, FALLBACK_USER_AGENTS, FetchedSubscription, HappHeaders,
    MAX_APP_SCHEME_DEPTH, SubFetchError, SubFetchOptions, extract_app_scheme_target,
    fetch_subscription, fetch_subscription_raw, is_app_scheme_url,
};
pub use refresh::{
    BACKOFF_BASE, BACKOFF_MAX, DEFAULT_UPDATE_INTERVAL, JITTER_FRACTION, MAX_UPDATE_INTERVAL,
    MIN_UPDATE_INTERVAL, RefreshScheduler, RefreshUpdated, SubscriptionStore, apply_jitter,
    backoff_delay, effective_interval, fetch_error_kind, jitter_fraction_from_seed,
    random_jitter_fraction, refresh_store,
};
pub use share::{
    ShareError, ShareLink, ShareParams, SsLink, TrojanLink, VlessLink, VmessLink, parse_share_line,
    parse_share_list,
};

/// Metadata carried by subscription response headers.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetaParams {
    /// `profile-title`.
    pub title: Option<String>,
    /// `profile-update-interval`, in hours (units still need verification).
    pub update_interval_hours: Option<u32>,
    /// `subscription-userinfo`.
    pub userinfo: Option<SubscriptionUserInfo>,
    /// `support-url`.
    pub support_url: Option<String>,
    /// `profile-web-page-url`.
    pub web_page_url: Option<String>,
    /// `fallback-url`.
    pub fallback_url: Option<String>,
    /// `host`.
    pub host: Option<String>,
    /// `subscription-send-hwid-enabled`: the provider asks whether the HWID
    /// may be sent. Unrecognized values are ignored.
    pub subscription_send_hwid_enabled: Option<bool>,
    /// `subscription-hwid-in-cookie-enable`: the provider asks for Cookie
    /// mode instead of `X-HWID`. Unrecognized values are ignored.
    pub subscription_hwid_in_cookie_enable: Option<bool>,
    /// `subscription-always-hwid-enable`: the provider asks to send the HWID
    /// on every request, not only on the first one. Unrecognized values are
    /// ignored.
    pub subscription_always_hwid_enable: Option<bool>,
}

/// Traffic counters from the `subscription-userinfo` header.
///
/// Sizes are bytes; `expire` is a Unix timestamp in seconds. A missing field
/// stays `None` instead of being invented.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubscriptionUserInfo {
    pub upload: Option<u64>,
    pub download: Option<u64>,
    pub total: Option<u64>,
    pub expire: Option<u64>,
}

/// One subscription entry: a raw JSON outbound or a parsed share link.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SubscriptionItem {
    /// Taken from `remarks`, `tag` or `name`, in that order; for share links
    /// from the URL fragment (or vmess `ps`).
    pub name: Option<String>,
    /// Untouched JSON entry; interpreting it is `svwin-proto`'s job.
    /// [`Value::Null`] when [`link`](Self::link) is set.
    pub raw: Value,
    /// Parsed plain-text share link, when the entry came from a link list.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link: Option<ShareLink>,
}

/// A parsed subscription payload together with its meta parameters.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Subscription {
    pub meta: MetaParams,
    pub items: Vec<SubscriptionItem>,
    /// First document of an Xray playlist (a JSON array of config documents,
    /// see [`parse_subscription`]). Kept so callers can reuse the `dns` and
    /// `routing` sections of the profile the provider made default. `None`
    /// for every other payload shape.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<Value>,
    /// Non-fatal diagnostics: entries that were dropped while parsing
    /// (for example a broken Clash proxy) and meta headers that could not be
    /// used. An empty list is omitted from JSON so existing payloads keep
    /// their shape.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// Everything that can go wrong while parsing a subscription.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubscriptionError {
    /// The body is empty or whitespace only.
    Empty,
    /// The body is not JSON, base64 or a share-link list.
    InvalidBase64,
    /// The body decoded, but is not a supported JSON shape.
    InvalidJson,
    /// The body looks like a Clash/Mihomo YAML config but does not parse.
    InvalidYaml,
    /// The Clash YAML nests deeper than the parser accepts.
    DepthExceeded,
    /// The payload is valid but contains no items and no diagnostics.
    ///
    /// A payload whose entries all failed still returns a [`Subscription`]
    /// with empty `items` and the reasons in `warnings`.
    NoItems,
    /// The provider answered with an HTML page (landing, bot redirect, …)
    /// instead of a subscription payload.
    ///
    /// `preview` is a sanitized prefix of the body: at most 80 characters
    /// with URL queries and token-like values redacted, so it is safe to
    /// show to the user.
    HtmlPage {
        /// `Content-Type` response header, when the caller supplied one.
        content_type: Option<String>,
        /// Body size in bytes.
        body_len: usize,
        /// Sanitized first characters of the body.
        preview: String,
    },
    /// The payload is a provider stub (for example a single VLESS entry
    /// named «Устройство не поддерживается» with a non-UUID userinfo)
    /// rather than usable servers. The string carries the stub entry's
    /// own text for the error message.
    ProviderStub(String),
}

impl fmt::Display for SubscriptionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("subscription body is empty"),
            Self::InvalidBase64 => {
                f.write_str("subscription body is neither JSON, base64 nor a share-link list")
            }
            Self::InvalidJson => f.write_str("subscription body is not a supported JSON payload"),
            Self::InvalidYaml => f.write_str("subscription body is not valid Clash YAML"),
            Self::DepthExceeded => f.write_str("subscription payload is nested too deeply"),
            Self::NoItems => f.write_str("subscription contains no items"),
            Self::HtmlPage {
                content_type,
                body_len,
                preview,
            } => write!(
                f,
                "provider returned a web page instead of a subscription \
                 (content-type {}, {} bytes, starts with {preview:?}); \
                 possibly a different client or HWID is required",
                content_type.as_deref().unwrap_or("unknown"),
                body_len,
            ),
            Self::ProviderStub(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for SubscriptionError {}

/// Parses a subscription body and its response headers.
///
/// The body is read as JSON first, then as Clash/Mihomo YAML, then as base64
/// (standard or URL-safe, with or without padding, whitespace ignored) with
/// the same order applied to the decoded text, and finally as a plain
/// share-link list. A leading UTF-8 BOM is ignored and surrounding Unicode
/// whitespace (including NBSP) is tolerated. Accepted JSON shapes are an
/// array of outbound objects, an object with an `outbounds` array, and an Xray
/// playlist (an array of config documents with `remarks`; see
/// [`Subscription::profile`]). Header names are case-insensitive and values
/// may carry Happ's `base64:` prefix.
pub fn parse_subscription(
    body: &[u8],
    headers: &[(String, String)],
) -> Result<Subscription, SubscriptionError> {
    let body = strip_bom(body);
    if is_blank(body) {
        return Err(SubscriptionError::Empty);
    }
    let content_type = content_type_of(headers);
    if looks_like_html_prolog(body) {
        return Err(SubscriptionError::HtmlPage {
            content_type,
            body_len: body.len(),
            preview: body_preview(body),
        });
    }

    let mut parsed = parse_body(body)?;
    // Provider stubs: a placeholder entry (0.0.0.0:1, zero UUID, a name that
    // is a message to the user) is not a server. When every entry is a stub
    // the payload is an error carrying the panel's own text; when only some
    // are, they are dropped with a warning and the real servers stay.
    let signals = stub_signals(&parsed.items);
    let stub_indexes = stub_entry_indexes(&signals);
    if !parsed.items.is_empty() && stub_indexes.len() == parsed.items.len() {
        return Err(SubscriptionError::ProviderStub(stub_message(
            &parsed.items,
            &signals,
            &stub_indexes,
        )));
    }
    if !stub_indexes.is_empty() {
        let warning = stub_warning(&parsed.items, &signals, &stub_indexes);
        // The indexes are ascending, so one forward cursor keeps this linear
        // and `retain` keeps the vector's capacity.
        let mut stubs = stub_indexes.iter().copied().peekable();
        let mut position = 0usize;
        parsed.items.retain(|_| {
            let is_stub = stubs.peek() == Some(&position);
            if is_stub {
                stubs.next();
            }
            position += 1;
            !is_stub
        });
        parsed.warnings.push(warning);
    }
    if parsed.items.is_empty() && parsed.warnings.is_empty() {
        return Err(SubscriptionError::NoItems);
    }

    let meta = parse_meta(headers);
    let mut warnings = parsed.warnings;
    warnings.extend(meta_warnings(headers, &meta));
    Ok(Subscription {
        meta,
        items: parsed.items,
        profile: parsed.profile,
        warnings,
    })
}

/// Strips one leading UTF-8 BOM; panels sometimes put one in front of JSON.
fn strip_bom(body: &[u8]) -> &[u8] {
    body.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(body)
}

/// Whether the body carries no content, treating Unicode whitespace
/// (including NBSP) as empty when it is valid UTF-8.
pub(crate) fn is_blank(body: &[u8]) -> bool {
    match std::str::from_utf8(body) {
        Ok(text) => text.trim().is_empty(),
        Err(_) => body.iter().all(|byte| byte.is_ascii_whitespace()),
    }
}

/// First `Content-Type` header value, trimmed; empty values are absent.
pub(crate) fn content_type_of(headers: &[(String, String)]) -> Option<String> {
    headers
        .iter()
        .find(|(name, _)| name.trim().eq_ignore_ascii_case("content-type"))
        .map(|(_, value)| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

/// Whether a `Content-Type` header declares an HTML page.
pub(crate) fn is_html_content_type(content_type: Option<&str>) -> bool {
    content_type.is_some_and(|value| value.to_ascii_lowercase().contains("text/html"))
}

/// Whether a body (after a BOM and whitespace) opens with an HTML prolog/tag.
///
/// No accepted subscription format (JSON, base64, share list, Clash YAML)
/// starts with `<`, so this check cannot misfire on a usable payload.
pub(crate) fn looks_like_html_prolog(body: &[u8]) -> bool {
    let window = &body[..body.len().min(4096)];
    if window.is_ascii() {
        // ASCII: 4096 bytes are 4096 chars, so this window is exactly the
        // char window of the allocation-based check below; trim and compare
        // in place instead of building a lowercase copy of the body.
        let mut start = 0;
        while start < window.len()
            && matches!(window[start], b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c)
        {
            start += 1;
        }
        let head = &window[start..];
        let starts_with = |prefix: &[u8]| {
            head.len() >= prefix.len() && head[..prefix.len()].eq_ignore_ascii_case(prefix)
        };
        return starts_with(b"<!doctype html")
            || starts_with(b"<html")
            || starts_with(b"<head")
            || starts_with(b"<body")
            || (head.first() == Some(&b'<') && contains_ignore_ascii_case(head, b"<html"));
    }
    html_prolog_slow(body)
}

/// Case-insensitive `contains` for ASCII needles.
fn contains_ignore_ascii_case(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window.eq_ignore_ascii_case(needle))
}

/// Allocation-based prolog check for bodies whose head is not ASCII: the
/// first 4096 chars are lowercased after trimming Unicode whitespace.
fn html_prolog_slow(body: &[u8]) -> bool {
    let head: String = String::from_utf8_lossy(body)
        .chars()
        .take(4096)
        .collect::<String>()
        .trim_start()
        .to_ascii_lowercase();
    head.starts_with("<!doctype html")
        || head.starts_with("<html")
        || head.starts_with("<head")
        || head.starts_with("<body")
        || (head.starts_with('<') && head.contains("<html"))
}

/// Whether a body is an HTML page rather than a subscription payload.
///
/// True when the `Content-Type` says `text/html`, or when the body opens
/// with an HTML prolog/tag. The fetch layer uses this to look for a
/// subscription link inside a page; [`parse_subscription`] trusts the body
/// over the label and only reports [`SubscriptionError::HtmlPage`] when the
/// body does not parse either.
pub(crate) fn looks_like_html(body: &[u8], content_type: Option<&str>) -> bool {
    is_html_content_type(content_type) || looks_like_html_prolog(body)
}

/// Sanitized preview of a body for error messages: the first 80
/// characters (after whitespace collapsing), with URL queries, URL
/// userinfo and token-like `key=value` values redacted. Subscription URLs
/// carry tokens, so neither the full preview nor a URL taken from it may
/// leak into logs or UI errors.
pub(crate) fn body_preview(body: &[u8]) -> String {
    let chunk: String = String::from_utf8_lossy(body).chars().take(512).collect();
    sanitize_preview(&chunk).chars().take(80).collect()
}

fn sanitize_preview(text: &str) -> String {
    text.split_whitespace()
        .map(redact_preview_word)
        .collect::<Vec<_>>()
        .join(" ")
}

fn redact_preview_word(word: &str) -> String {
    if let Some(scheme_end) = word.find("://") {
        let (head, rest) = word.split_at(scheme_end);
        let rest = &rest["://".len()..];
        // Keep scheme and host only: the path, query and fragment of a
        // subscription URL carry the provider token (the same policy as the
        // URL masking of the diagnostics buffer). A token in a path segment
        // (`https://panel.example/sub/<token>`) would otherwise survive:
        // it has no `=` for the marker-pair pass below.
        let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
        let authority = match authority.rsplit_once('@') {
            Some((_, host)) => format!("***@{host}"),
            None => authority.to_owned(),
        };
        // The part before the URL may itself carry a token pair or a relative
        // URL: an attribute URL and a script URL can share one whitespace-free
        // word, as in `href="/sub?token=…"><script>location.href='https://…'`.
        return format!(
            "{}://{authority}",
            redact_preview_paths(&redact_marker_pairs(head))
        );
    }
    redact_preview_paths(&redact_marker_pairs(word))
}

/// Drops a relative URL's path from `word`: everything after the first `/`
/// that opens a path (at the start of the word or after `=`, a quote, `(`,
/// `:` or `;`) is replaced by `…`.
///
/// A relative URL has no host to keep, and its path can carry the provider
/// token just like an absolute URL's (`href="/sub/<token>"`); ordinary text
/// with slashes (`and/or`, `2026/12/17`, `</html>`) does not match an opener
/// and is left alone.
fn redact_preview_paths(word: &str) -> String {
    const OPENERS: [char; 6] = ['=', '"', '\'', '(', ':', ';'];
    for (index, ch) in word.char_indices() {
        if ch != '/' {
            continue;
        }
        let opener = word[..index].chars().next_back();
        if opener.is_none() || opener.is_some_and(|opener| OPENERS.contains(&opener)) {
            return format!("{}/…", &word[..index]);
        }
    }
    word.to_owned()
}

/// Redacts the value of every token-like `marker=value` pair in `word`.
///
/// One left-to-right pass over the separators: the key runs from the previous
/// delimiter, so a pair buried inside a word (a relative URL in a meta
/// refresh: `content="0;url=/sub?token=…"`) is found like a leading one, and
/// no later pair survives because an earlier one was redacted. A
/// percent-encoded separator (`token%3D…`) is the same pair in URL encoding
/// and is redacted too.
fn redact_marker_pairs(word: &str) -> String {
    const SECRET_KEYS: [&str; 9] = [
        "token", "secret", "password", "passwd", "auth", "hwid", "uuid", "key", "session",
    ];
    const DELIMITERS: [char; 8] = ['&', '"', '\'', '>', ';', ',', ' ', ')'];
    let mut out = String::with_capacity(word.len());
    let mut rest = word;
    while let Some((at, separator_len)) = find_marker_separator(rest) {
        let key_start = rest[..at]
            .rfind(DELIMITERS)
            .map_or(0, |delimiter| delimiter + 1);
        let key = rest[key_start..at].to_ascii_lowercase();
        out.push_str(&rest[..at + separator_len]);
        if SECRET_KEYS.iter().any(|marker| key.contains(marker)) {
            out.push_str("***");
            let after = &rest[at + separator_len..];
            let value_end = after.find(DELIMITERS).unwrap_or(after.len());
            rest = &after[value_end..];
        } else {
            rest = &rest[at + separator_len..];
        }
    }
    out.push_str(rest);
    out
}

/// Position and length of the first `=` or percent-encoded `%3D` in `text`.
fn find_marker_separator(text: &str) -> Option<(usize, usize)> {
    let bytes = text.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'=' => return Some((index, 1)),
            b'%' if bytes.get(index + 1) == Some(&b'3')
                && matches!(bytes.get(index + 2), Some(b'd' | b'D')) =>
            {
                return Some((index, 3));
            }
            _ => index += 1,
        }
    }
    None
}

/// Name fragments that read as a message to the user, not a server name:
/// «Устройство не поддерживается», «Превышен лимит устройств», «Скачайте Happ
/// или INCY», "device limit exceeded", "subscription expired", …
const STUB_NAME_STRONG_MARKERS: &[&str] = &[
    // Russian
    "не поддержива",
    "превышен лимит",
    "лимит устройств",
    "лимит",
    "скачайте",
    "скачать",
    "установите приложение",
    "другое приложение",
    "другой клиент",
    "перейдите на happ",
    "перейдите на incy",
    "перейдите в happ",
    "используйте happ",
    "используйте incy",
    "или перейдите",
    "hwid",
    "свяжитесь",
    "напишите в",
    "обратитесь в",
    "служба поддержки",
    "ошибк",
    "недоступн",
    "истёк",
    "истек",
    "подписка закончилась",
    "закончилась подписка",
    "заблокирован",
    // English
    "not supported",
    "unsupported",
    "device limit",
    "limit exceeded",
    "limit reached",
    "too many devices",
    "download happ",
    "download incy",
    "download the app",
    "get happ",
    "use happ",
    "use incy",
    "install happ",
    "install incy",
    "happ or incy",
    "contact support",
    "error",
    "expired",
    "unavailable",
    "blocked",
];

/// Weaker name fragments: a support/contact hint. Alone they do not make an
/// entry a stub («Support DE» can be a real server name), but combined with
/// other payload-wide evidence they do.
const STUB_NAME_WEAK_MARKERS: &[&str] = &[
    "support",
    "поддержк",
    "contact",
    "help",
    "помощь",
    "telegram",
    "t.me",
];

/// `(strong, weak)` name-marker hit for `name`.
fn stub_name_strength(name: Option<&str>) -> (bool, bool) {
    let Some(name) = name else {
        return (false, false);
    };
    let lowered = name.to_lowercase();
    let strong = STUB_NAME_STRONG_MARKERS
        .iter()
        .any(|marker| lowered.contains(marker));
    let weak = STUB_NAME_WEAK_MARKERS
        .iter()
        .any(|marker| lowered.contains(marker));
    (strong, weak)
}

/// User identifier of a VLESS/VMess entry, when the entry carries one:
/// the share link's uuid, or the JSON `settings.vnext[].users[].id`
/// (Clash VLESS entries are converted to that shape), or `settings.uuid`
/// (TUIC-shaped entries).
fn item_user_id(item: &SubscriptionItem) -> Option<&str> {
    if let Some(link) = &item.link {
        return match link {
            ShareLink::Vless(link) => Some(link.uuid.as_str()),
            ShareLink::Vmess(link) => Some(link.uuid.as_str()),
            ShareLink::Trojan(_) | ShareLink::Shadowsocks(_) | ShareLink::Unknown { .. } => None,
        };
    }
    let settings = item.raw.get("settings")?;
    settings
        .get("vnext")?
        .as_array()?
        .first()?
        .get("users")?
        .as_array()?
        .first()?
        .get("id")?
        .as_str()
        .or_else(|| settings.get("uuid").and_then(Value::as_str))
}

/// Display name used for stub classification and messages. Unknown-scheme
/// share links carry no parsed name, so their `#fragment` is the text.
fn item_display_name(item: &SubscriptionItem) -> Option<Cow<'_, str>> {
    if let Some(name) = &item.name {
        return Some(Cow::Borrowed(name.as_str()));
    }
    match &item.link {
        Some(ShareLink::Unknown { raw, .. }) => raw
            .split_once('#')
            .map(|(_, fragment)| Cow::Owned(crate::share::percent_decode(fragment, false))),
        _ => None,
    }
}

/// Endpoint of an entry, when the entry carries one in a known shape.
///
/// The host borrows from the item where possible: stub assessment runs for
/// every entry of every payload and must not clone its strings.
struct ItemEndpoint<'a> {
    host: Option<Cow<'a, str>>,
    port: Option<u16>,
}

fn item_endpoint(item: &SubscriptionItem) -> Option<ItemEndpoint<'_>> {
    if let Some(link) = &item.link {
        return match link {
            ShareLink::Vless(link) => Some(ItemEndpoint {
                host: Some(Cow::Borrowed(&link.host)),
                port: Some(link.port),
            }),
            ShareLink::Vmess(link) => Some(ItemEndpoint {
                host: Some(Cow::Borrowed(&link.host)),
                port: Some(link.port),
            }),
            ShareLink::Trojan(link) => Some(ItemEndpoint {
                host: Some(Cow::Borrowed(&link.host)),
                port: Some(link.port),
            }),
            ShareLink::Shadowsocks(link) => Some(ItemEndpoint {
                host: Some(Cow::Borrowed(&link.host)),
                port: Some(link.port),
            }),
            ShareLink::Unknown { raw, .. } => reqwest::Url::parse(raw).ok().and_then(|url| {
                let host = url.host_str()?.to_owned();
                url.port().map(|port| ItemEndpoint {
                    host: Some(Cow::Owned(host)),
                    port: Some(port),
                })
            }),
        };
    }
    json_endpoint(&item.raw)
}

/// Endpoint of a JSON outbound: `settings.vnext[]`/`settings.servers[]`
/// (first server), `address`+`port` on `settings` or the entry itself
/// (hysteria2/tuic/anytls shapes), or a WireGuard peer `endpoint`.
fn json_endpoint(raw: &Value) -> Option<ItemEndpoint<'_>> {
    let settings = raw.get("settings");
    if let Some(settings) = settings {
        for key in ["vnext", "servers"] {
            if let Some(server) = settings
                .get(key)
                .and_then(Value::as_array)
                .and_then(|servers| servers.first())
                && let Some(object) = server.as_object()
            {
                return Some(server_object_endpoint(object));
            }
        }
        if settings.get("address").is_some() || settings.get("port").is_some() {
            return Some(server_object_endpoint(
                settings
                    .as_object()
                    .expect("settings with address is an object"),
            ));
        }
        if let Some(peer) = settings
            .get("peers")
            .and_then(Value::as_array)
            .and_then(|peers| peers.first())
            .and_then(|peer| peer.get("endpoint"))
            .and_then(Value::as_str)
            && let Some((host, port)) = parse_host_port(peer)
        {
            return Some(ItemEndpoint {
                host: Some(Cow::Owned(host)),
                port: Some(port),
            });
        }
    }
    if raw.get("address").is_some() || raw.get("port").is_some() {
        return raw.as_object().map(server_object_endpoint);
    }
    None
}

fn server_object_endpoint(object: &serde_json::Map<String, Value>) -> ItemEndpoint<'_> {
    ItemEndpoint {
        host: object
            .get("address")
            .and_then(Value::as_str)
            .map(Cow::Borrowed),
        port: object.get("port").and_then(json_port),
    }
}

fn json_port(value: &Value) -> Option<u16> {
    let number = match value {
        Value::Number(number) => number.as_u64(),
        Value::String(text) => text.trim().parse().ok(),
        _ => None,
    };
    number
        .and_then(|port| u16::try_from(port).ok())
        .filter(|port| *port != 0)
}

/// `host:port` or `[ipv6]:port`.
fn parse_host_port(value: &str) -> Option<(String, u16)> {
    let (host, port) = if let Some(rest) = value.trim().strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        (host, after.strip_prefix(':')?)
    } else {
        value.trim().rsplit_once(':')?
    };
    let port = json_port(&Value::String(port.to_owned()))?;
    Some((host.to_owned(), port))
}

/// Whether `value` spells a UUID (hyphenated, or 32 hex digits).
fn is_uuid_str(value: &str) -> bool {
    let value = value.trim();
    let hex = |byte: u8| byte.is_ascii_hexdigit();
    if value.len() == 32 {
        return value.bytes().all(hex);
    }
    if value.len() != 36 {
        return false;
    }
    value.bytes().enumerate().all(|(index, byte)| {
        if matches!(index, 8 | 13 | 18 | 23) {
            byte == b'-'
        } else {
            hex(byte)
        }
    })
}

/// Whether `value` is the zero UUID (`00000000-…` or 32 zeroes): the
/// panels' "no account here" placeholder, never a usable login.
fn is_zero_uuid(value: &str) -> bool {
    is_uuid_str(value)
        && value
            .bytes()
            .filter(|byte| *byte != b'-')
            .all(|byte| byte == b'0')
}

/// Whether `host` is a placeholder a panel puts in a stub entry instead of
/// a server address: the unspecified address, loopback, or `localhost`.
fn is_placeholder_host(host: &str) -> bool {
    let host = host.trim();
    let host = host
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(host);
    matches!(
        host.to_ascii_lowercase().as_str(),
        "0.0.0.0" | "::" | "::1" | "127.0.0.1" | "localhost"
    )
}

/// Stub evidence for one entry, gathered from its name, endpoint and user id.
#[derive(Debug, Clone, Copy, Default)]
struct StubSignals {
    name_strong: bool,
    name_weak: bool,
    placeholder_host: bool,
    port_one: bool,
    missing_endpoint: bool,
    zero_uuid: bool,
    non_uuid_id: bool,
}

impl StubSignals {
    fn any_name(self) -> bool {
        self.name_strong || self.name_weak
    }

    fn endpoint_signal(self) -> bool {
        self.placeholder_host || self.port_one || self.missing_endpoint
    }

    /// Non-name evidence: an unusable identity or endpoint.
    fn other_signal(self) -> bool {
        self.zero_uuid || self.non_uuid_id || self.endpoint_signal()
    }

    /// Entry-local stub verdict, without payload context.
    ///
    /// A placeholder endpoint (`0.0.0.0:1` alike) or a zero UUID cannot be a
    /// usable server on its own. A non-UUID user id counts together with a
    /// marked name or a broken endpoint, and a strong message-like name
    /// counts together with a broken endpoint — so a legitimately named
    /// server («Support DE» at a real address with a real UUID) is kept.
    fn entry_stub(self) -> bool {
        (self.placeholder_host && self.port_one)
            || self.zero_uuid
            || (self.non_uuid_id && (self.any_name() || self.endpoint_signal()))
            || (self.name_strong && self.endpoint_signal())
    }

    fn reason(self) -> &'static str {
        if self.placeholder_host && self.port_one {
            "placeholder endpoint"
        } else if self.zero_uuid {
            "zero UUID"
        } else if self.non_uuid_id {
            "user id is not a UUID"
        } else if self.placeholder_host || self.port_one {
            "placeholder endpoint"
        } else if self.missing_endpoint {
            "no valid server address"
        } else {
            "the entry is not a usable server"
        }
    }
}

fn assess_item(item: &SubscriptionItem) -> StubSignals {
    let display_name = item_display_name(item);
    let (name_strong, name_weak) = stub_name_strength(display_name.as_deref());
    let mut signals = StubSignals {
        name_strong,
        name_weak,
        ..StubSignals::default()
    };
    match item_endpoint(item) {
        Some(endpoint) => {
            signals.placeholder_host = endpoint.host.as_deref().is_some_and(is_placeholder_host);
            signals.port_one = endpoint.port == Some(1);
            signals.missing_endpoint = endpoint
                .host
                .as_deref()
                .is_none_or(|host| host.trim().is_empty())
                || endpoint.port.is_none();
        }
        None => signals.missing_endpoint = true,
    }
    if let Some(id) = item_user_id(item) {
        signals.zero_uuid = is_zero_uuid(id);
        signals.non_uuid_id = !is_uuid_str(id);
    }
    signals
}

/// Per-entry stub signals, computed once per payload and reused by the
/// index, message and warning helpers.
fn stub_signals(items: &[SubscriptionItem]) -> Vec<StubSignals> {
    items.iter().map(assess_item).collect()
}

/// Indexes of the stub entries, with payload context applied.
///
/// On top of the entry-local verdicts ([`StubSignals::entry_stub`]):
///
/// - a lone entry whose name carries any stub marker is a stub (the
///   single-entry panels: «App not supported», «ОШИБКА»);
/// - when every name is a strong message, or a strong majority of names
///   are messages and the rest carry at least a weak marker, every entry
///   is a stub — panels serve different wording per entry («Превышен
///   лимит устройств», «Это приложение не поддерживается», «Скачайте Happ
///   или INCY»), so requiring a marker in *every* weaker sense misses them;
/// - when every name carries at least a weak marker and at least one entry
///   also has broken identity/endpoint evidence, every entry is a stub.
fn stub_entry_indexes(signals: &[StubSignals]) -> Vec<usize> {
    if signals.is_empty() {
        return Vec::new();
    }
    let mut stub: Vec<bool> = signals.iter().map(|signals| signals.entry_stub()).collect();
    if signals.len() == 1 && signals[0].any_name() {
        stub[0] = true;
    }
    let strong_count = signals.iter().filter(|signals| signals.name_strong).count();
    let all_named = signals.iter().all(|signals| signals.any_name());
    let strong_majority = strong_count * 2 > signals.len();
    let all_strong = strong_count == signals.len();
    let any_other = signals.iter().any(|signals| signals.other_signal());
    if all_strong || (all_named && strong_majority) || (all_named && any_other) {
        stub.fill(true);
    }
    stub.iter()
        .enumerate()
        .filter(|(_, is_stub)| **is_stub)
        .map(|(index, _)| index)
        .collect()
}

/// Distinct stub reasons over `indexes`, in first-seen order.
fn stub_reasons(signals: &[StubSignals], indexes: &[usize]) -> Vec<&'static str> {
    let mut reasons: Vec<&'static str> = Vec::new();
    for index in indexes {
        let reason = signals[*index].reason();
        if !reasons.contains(&reason) {
            reasons.push(reason);
        }
    }
    reasons
}

/// Truncated display names of the entries at `indexes` (at most three).
fn stub_names(items: &[SubscriptionItem], indexes: &[usize]) -> (Vec<String>, usize) {
    let names = indexes
        .iter()
        .take(3)
        .map(|index| {
            item_display_name(&items[*index])
                .map(|name| name.chars().take(120).collect::<String>())
                .unwrap_or_else(|| "unnamed entry".to_owned())
        })
        .collect::<Vec<_>>();
    let extra = indexes.len().saturating_sub(names.len());
    (names, extra)
}

/// Error text for an all-stub payload, carrying the stubs' own words.
fn stub_message(items: &[SubscriptionItem], signals: &[StubSignals], indexes: &[usize]) -> String {
    let (names, extra) = stub_names(items, indexes);
    let reasons = stub_reasons(signals, indexes).join(", ");
    let quoted: Vec<String> = names.iter().map(|name| format!("{name:?}")).collect();
    if items.len() == 1 {
        format!(
            "provider returned a stub entry instead of a subscription: {} ({reasons})",
            quoted.join(", ")
        )
    } else {
        let more = if extra > 0 {
            format!(" (+{extra} more stub entries)")
        } else {
            String::new()
        };
        format!(
            "provider returned stub entries instead of a subscription: {}{more} ({reasons})",
            quoted.join(", ")
        )
    }
}

/// Warning text for stub entries dropped from an otherwise usable payload.
fn stub_warning(items: &[SubscriptionItem], signals: &[StubSignals], indexes: &[usize]) -> String {
    let (names, extra) = stub_names(items, indexes);
    let reasons = stub_reasons(signals, indexes).join(", ");
    let quoted: Vec<String> = names.iter().map(|name| format!("{name:?}")).collect();
    let more = if extra > 0 {
        format!(" (+{extra} more)")
    } else {
        String::new()
    };
    let noun = if indexes.len() == 1 {
        "entry"
    } else {
        "entries"
    };
    format!(
        "dropped {} provider stub {noun}: {}{more} ({reasons})",
        indexes.len(),
        quoted.join(", ")
    )
}

/// Detects a provider stub payload: every entry is a placeholder the
/// panel serves instead of servers (for example VLESS entries named
/// «Устройство не поддерживается» at `0.0.0.0:1` with a zero UUID).
///
/// See [`stub_entry_indexes`] for the per-entry and payload-wide rules.
/// Returns the error message (carrying the stubs' own text) or `None` when
/// at least one entry looks usable; partial stubs are reported through
/// [`Subscription::warnings`] by [`parse_subscription`] instead.
pub fn provider_stub_message(items: &[SubscriptionItem]) -> Option<String> {
    if items.is_empty() {
        return None;
    }
    let signals = stub_signals(items);
    let indexes = stub_entry_indexes(&signals);
    if indexes.len() != items.len() {
        return None;
    }
    Some(stub_message(items, &signals, &indexes))
}

/// Parses `bytes` as JSON, tolerating surrounding Unicode whitespace.
fn parse_json(bytes: &[u8]) -> Option<Value> {
    serde_json::from_slice(bytes).ok().or_else(|| {
        std::str::from_utf8(bytes)
            .ok()
            .and_then(|text| serde_json::from_str(text.trim()).ok())
    })
}

/// Items plus the warnings produced while reading the body.
struct ParsedBody {
    items: Vec<SubscriptionItem>,
    warnings: Vec<String>,
    profile: Option<Value>,
}

impl ParsedBody {
    fn from_items(items: Vec<SubscriptionItem>) -> Self {
        Self {
            items,
            warnings: Vec::new(),
            profile: None,
        }
    }
}

/// JSON (raw or base64-wrapped) first, then Clash YAML, then a share list.
fn parse_body(body: &[u8]) -> Result<ParsedBody, SubscriptionError> {
    if let Some(value) = parse_json(body) {
        return parse_document(value);
    }
    let text = std::str::from_utf8(body).ok();
    if let Some(text) = text
        && let Some(parsed) = parse_clash_text(text)?
    {
        return Ok(parsed);
    }
    // A share list contains `://`, which is outside every base64 alphabet, so
    // trying it before the base64 decode cannot steal a base64 payload and
    // saves a full copy plus four failed decodes for every plain link list.
    if let Some(text) = text
        && let Some(items) = share_payload(text)
    {
        return Ok(ParsedBody::from_items(items));
    }
    if let Ok(decoded) = decode_base64_body(body) {
        let decoded = strip_bom(&decoded);
        if let Some(value) = parse_json(decoded) {
            return parse_document(value);
        }
        if let Ok(text) = std::str::from_utf8(decoded)
            && let Some(parsed) = parse_clash_text(text)?
        {
            return Ok(parsed);
        }
        if let Ok(text) = std::str::from_utf8(decoded)
            && let Some(items) = share_payload(text)
        {
            return Ok(ParsedBody::from_items(items));
        }
        return Err(SubscriptionError::InvalidJson);
    }
    Err(SubscriptionError::InvalidBase64)
}

/// Reads `text` as Clash YAML; `None` when it is not a Clash config.
fn parse_clash_text(text: &str) -> Result<Option<ParsedBody>, SubscriptionError> {
    match clash::parse_clash(text) {
        clash::ClashOutcome::NotClash => Ok(None),
        clash::ClashOutcome::Invalid => Err(SubscriptionError::InvalidYaml),
        clash::ClashOutcome::TooDeep => Err(SubscriptionError::DepthExceeded),
        clash::ClashOutcome::Parsed(clash) => Ok(Some(ParsedBody {
            items: clash.items,
            warnings: clash.warnings,
            profile: None,
        })),
    }
}

/// Parses `text` as a share-link list when it looks like one.
///
/// Lines that fail to parse are dropped here; [`parse_share_list`] keeps them
/// for callers that need per-line errors.
fn share_payload(text: &str) -> Option<Vec<SubscriptionItem>> {
    let lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect();
    if !lines.iter().any(|line| line.contains("://")) {
        return None;
    }
    let items = lines
        .into_iter()
        .filter_map(|line| parse_share_line(line).ok())
        .map(|link| SubscriptionItem {
            name: link.name().map(str::to_owned),
            raw: Value::Null,
            link: Some(link),
        })
        .collect();
    Some(items)
}

/// Reads meta parameters from header-like pairs.
///
/// Names are case-insensitive and values are trimmed. Empty values are
/// skipped, so for duplicated headers the first non-empty occurrence wins;
/// for parsed fields (`profile-update-interval`, `subscription-userinfo`, the
/// boolean flags) an unparseable value leaves the field unset and a later
/// duplicate may still fill it. The same function serves HTTP response
/// headers and URL query/fragment pairs, so callers can parse the provider
/// meta before the request is made.
pub fn parse_meta(headers: &[(String, String)]) -> MetaParams {
    let mut meta = MetaParams::default();
    for (name, value) in headers {
        let value = decode_meta_value(value);
        let value = value.trim();
        if value.is_empty() {
            continue;
        }
        match meta_field(name.trim()) {
            Some(MetaField::Title) => set_if_none(&mut meta.title, value),
            Some(MetaField::UpdateInterval) => {
                if meta.update_interval_hours.is_none() {
                    meta.update_interval_hours = value.parse().ok();
                }
            }
            Some(MetaField::UserInfo) => {
                if meta.userinfo.is_none() {
                    meta.userinfo = parse_userinfo(value);
                }
            }
            Some(MetaField::WebPageUrl) => set_if_none(&mut meta.web_page_url, value),
            Some(MetaField::SupportUrl) => set_if_none(&mut meta.support_url, value),
            Some(MetaField::FallbackUrl) => set_if_none(&mut meta.fallback_url, value),
            Some(MetaField::Host) => set_if_none(&mut meta.host, value),
            Some(MetaField::SendHwid) if meta.subscription_send_hwid_enabled.is_none() => {
                meta.subscription_send_hwid_enabled = parse_meta_bool(value);
            }
            Some(MetaField::HwidInCookie) if meta.subscription_hwid_in_cookie_enable.is_none() => {
                meta.subscription_hwid_in_cookie_enable = parse_meta_bool(value);
            }
            Some(MetaField::AlwaysHwid) if meta.subscription_always_hwid_enable.is_none() => {
                meta.subscription_always_hwid_enable = parse_meta_bool(value);
            }
            Some(_) | None => {}
        }
    }
    meta
}

/// Meta header names the parser understands.
#[derive(Clone, Copy)]
enum MetaField {
    Title,
    UpdateInterval,
    UserInfo,
    WebPageUrl,
    SupportUrl,
    FallbackUrl,
    Host,
    SendHwid,
    HwidInCookie,
    AlwaysHwid,
}

/// Static name table: matching is case-insensitive and allocation-free.
const META_FIELDS: [(&str, MetaField); 10] = [
    ("profile-title", MetaField::Title),
    ("profile-update-interval", MetaField::UpdateInterval),
    ("subscription-userinfo", MetaField::UserInfo),
    ("profile-web-page-url", MetaField::WebPageUrl),
    ("support-url", MetaField::SupportUrl),
    ("fallback-url", MetaField::FallbackUrl),
    ("host", MetaField::Host),
    ("subscription-send-hwid-enabled", MetaField::SendHwid),
    (
        "subscription-hwid-in-cookie-enable",
        MetaField::HwidInCookie,
    ),
    ("subscription-always-hwid-enable", MetaField::AlwaysHwid),
];

fn meta_field(name: &str) -> Option<MetaField> {
    META_FIELDS
        .iter()
        .find(|(known, _)| name.eq_ignore_ascii_case(known))
        .map(|(_, field)| *field)
}

/// Parses meta parameters carried by a subscription URL itself.
///
/// Query pairs come first, then fragment pairs, both decoded like
/// `application/x-www-form-urlencoded`. Some panels announce
/// `subscription-send-hwid-enabled` or `subscription-hwid-in-cookie-enable`
/// only in the URL, so the first request can already honor them (Android's JNI
/// layer does the same). An unparseable URL yields no meta.
pub fn parse_url_meta(url: &str) -> MetaParams {
    let Ok(url) = reqwest::Url::parse(url) else {
        return MetaParams::default();
    };
    let mut pairs: Vec<(String, String)> = url
        .query_pairs()
        .map(|(name, value)| (name.into_owned(), value.into_owned()))
        .collect();
    if let Some(fragment) = url.fragment() {
        pairs.extend(
            url::form_urlencoded::parse(fragment.as_bytes())
                .map(|(name, value)| (name.into_owned(), value.into_owned())),
        );
    }
    parse_meta(&pairs)
}

/// Warnings for meta headers that were present but unusable.
///
/// `parse_meta` is best-effort and has no warning channel of its own, so the
/// subscription parser reports an invalid `profile-update-interval` here:
/// only when no occurrence produced a value, so a later valid duplicate does
/// not warn.
fn meta_warnings(headers: &[(String, String)], meta: &MetaParams) -> Vec<String> {
    if meta.update_interval_hours.is_some() {
        return Vec::new();
    }
    let invalid = headers
        .iter()
        .filter(|(name, _)| name.trim().eq_ignore_ascii_case("profile-update-interval"))
        .map(|(_, value)| decode_meta_value(value))
        .map(|value| value.trim().to_string())
        .find(|value| !value.is_empty());
    match invalid {
        Some(value) => vec![format!(
            "profile-update-interval: invalid value {value:?} ignored"
        )],
        None => Vec::new(),
    }
}

/// Decodes a header value, honoring the `base64:` prefix.
///
/// A value that fails to decode is kept verbatim: meta parameters are
/// best-effort and must not turn a usable subscription into an error. The
/// common no-prefix case borrows the input instead of copying it.
fn decode_meta_value(value: &str) -> std::borrow::Cow<'_, str> {
    let value = value.trim();
    let Some(encoded) = value.strip_prefix("base64:") else {
        return std::borrow::Cow::Borrowed(value);
    };
    let compact: String = encoded
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    match decode_base64(&compact).and_then(|bytes| String::from_utf8(bytes).ok()) {
        Some(decoded) => std::borrow::Cow::Owned(decoded),
        None => std::borrow::Cow::Borrowed(value),
    }
}

/// Parses `upload=...; download=...; total=...; expire=...`.
///
/// Unknown keys and values that are not non-negative integers are ignored;
/// `None` means nothing usable was present.
fn parse_userinfo(value: &str) -> Option<SubscriptionUserInfo> {
    let mut info = SubscriptionUserInfo::default();
    for part in value.split(';') {
        let Some((key, raw)) = part.split_once('=') else {
            continue;
        };
        let Ok(number) = raw.trim().parse::<u64>() else {
            continue;
        };
        match key.trim().to_ascii_lowercase().as_str() {
            "upload" => info.upload = Some(number),
            "download" => info.download = Some(number),
            "total" => info.total = Some(number),
            "expire" => info.expire = Some(number),
            _ => {}
        }
    }
    (info != SubscriptionUserInfo::default()).then_some(info)
}

fn set_if_none(slot: &mut Option<String>, value: &str) {
    if slot.is_none() {
        *slot = Some(value.to_string());
    }
}

/// Parses a meta boolean; unrecognized values are ignored (`None`).
///
/// Panels emit the flags in several spellings, so `true`/`1`/`yes`/`on` and
/// `false`/`0`/`no`/`off` are accepted case-insensitively. Anything else is
/// treated as absent instead of guessing, since a wrong guess would send the
/// HWID when the provider asked not to.
fn parse_meta_bool(value: &str) -> Option<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Some(true),
        "false" | "0" | "no" | "off" => Some(false),
        _ => None,
    }
}

/// Parses a JSON body: an outbound array, an `outbounds` object or an Xray
/// playlist.
///
/// A subscription may carry a *playlist*: a JSON array of complete Xray
/// documents, each with its own `remarks` (profile name), `outbounds`, `dns`
/// and `routing`. Providers such as Happ-aware panels serve one document per
/// profile. The default profile is the first document, so its `dns`/`routing`
/// sections are exposed through [`Subscription::profile`] and its outbounds
/// come first in [`Subscription::items`].
fn parse_document(value: Value) -> Result<ParsedBody, SubscriptionError> {
    match value {
        Value::Array(entries) if is_playlist(&entries) => Ok(playlist(entries)),
        _ => extract_items(value).map(ParsedBody::from_items),
    }
}

/// Whether `entries` is a playlist: at least one element is a config document
/// (an object with `outbounds`/`inbounds` and no `protocol` of its own) rather
/// than a bare outbound.
fn is_playlist(entries: &[Value]) -> bool {
    entries.iter().filter_map(Value::as_object).any(|document| {
        !document.contains_key("protocol")
            && (document
                .get("outbounds")
                .is_some_and(serde_json::Value::is_array)
                || document
                    .get("inbounds")
                    .is_some_and(serde_json::Value::is_array))
    })
}

/// Outbound protocols that are Xray plumbing, not servers.
const CONTROL_PROTOCOLS: [&str; 4] = ["freedom", "blackhole", "dns", "loopback"];

/// Flattens playlist documents into one item list.
///
/// Each proxy outbound keeps its JSON shape (so `svwin-proto` converts it
/// unchanged) and is named `<remarks>: <tag>`, which keeps the profile visible
/// in the server list and leaves duplicate handling to the tag policy of
/// `svwin-core`. Plumbing outbounds (`freedom`, `blackhole`, `dns`,
/// `loopback`) are dropped: they are routes inside one profile, not servers.
fn playlist(entries: Vec<Value>) -> ParsedBody {
    let mut items = Vec::new();
    let mut warnings = Vec::new();
    let mut profile = None;
    for (index, entry) in entries.into_iter().enumerate() {
        let Value::Object(mut document) = entry else {
            warnings.push(format!("playlist document {} is not an object", index + 1));
            continue;
        };
        let position = index + 1;
        let remarks = document
            .get("remarks")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|remarks| !remarks.is_empty())
            .map(str::to_owned);
        if profile.is_none() {
            profile = Some(Value::Object(document.clone()));
        }
        let outbounds = match document.remove("outbounds") {
            Some(Value::Array(outbounds)) => outbounds,
            _ => {
                warnings.push(format!("playlist document {position} has no outbounds"));
                continue;
            }
        };
        let mut added = 0;
        for outbound in outbounds {
            let protocol = outbound
                .get("protocol")
                .and_then(Value::as_str)
                .unwrap_or_default();
            if CONTROL_PROTOCOLS
                .iter()
                .any(|control| control.eq_ignore_ascii_case(protocol))
            {
                continue;
            }
            let tag = outbound
                .get("tag")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|tag| !tag.is_empty());
            let name = match (remarks.as_deref(), tag) {
                (Some(remarks), Some(tag)) => Some(format!("{remarks}: {tag}")),
                (Some(remarks), None) => Some(remarks.to_owned()),
                (None, Some(tag)) => Some(tag.to_owned()),
                (None, None) => None,
            };
            items.push(SubscriptionItem {
                name,
                raw: outbound,
                link: None,
            });
            added += 1;
        }
        if added == 0 {
            warnings.push(format!(
                "playlist document {position} lists no proxy outbounds"
            ));
        }
    }
    ParsedBody {
        items,
        warnings,
        profile,
    }
}

fn extract_items(value: Value) -> Result<Vec<SubscriptionItem>, SubscriptionError> {
    match value {
        Value::Array(entries) => entries.into_iter().map(item_from_value).collect(),
        Value::Object(mut object) => match object.remove("outbounds") {
            Some(Value::Array(entries)) => entries.into_iter().map(item_from_value).collect(),
            _ => Err(SubscriptionError::InvalidJson),
        },
        _ => Err(SubscriptionError::InvalidJson),
    }
}
fn item_from_value(value: Value) -> Result<SubscriptionItem, SubscriptionError> {
    if !value.is_object() {
        return Err(SubscriptionError::InvalidJson);
    }
    let name = ["remarks", "tag", "name"]
        .iter()
        .find_map(|key| value.get(key).and_then(Value::as_str))
        .filter(|name| !name.is_empty())
        .map(str::to_owned);
    Ok(SubscriptionItem {
        name,
        raw: value,
        link: None,
    })
}

fn decode_base64_body(body: &[u8]) -> Result<Vec<u8>, SubscriptionError> {
    let text = std::str::from_utf8(body).map_err(|_| SubscriptionError::InvalidBase64)?;
    if !text.chars().any(char::is_whitespace) {
        return decode_base64(text).ok_or(SubscriptionError::InvalidBase64);
    }
    // Unicode whitespace (NBSP included) is ignored, like ASCII whitespace.
    let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    decode_base64(&compact).ok_or(SubscriptionError::InvalidBase64)
}

/// Tries every alphabet/padding combination that real panels emit.
///
/// The alphabet the text actually uses is tried first: a wrong alphabet fails
/// only after allocating its output buffer. The accepted set is unchanged
/// (all four combinations are still attempted).
fn decode_base64(value: &str) -> Option<Vec<u8>> {
    let url_safe = value.bytes().any(|byte| matches!(byte, b'-' | b'_'));
    let padded = value.ends_with('=');
    let (primary, primary_no_pad, secondary, secondary_no_pad) = if url_safe {
        (URL_SAFE, URL_SAFE_NO_PAD, STANDARD, STANDARD_NO_PAD)
    } else {
        (STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD)
    };
    let (first, second) = if padded {
        (primary, primary_no_pad)
    } else {
        (primary_no_pad, primary)
    };
    first
        .decode(value)
        .or_else(|_| second.decode(value))
        .or_else(|_| secondary.decode(value))
        .or_else(|_| secondary_no_pad.decode(value))
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn html_prolog_fast_path_agrees_with_the_allocating_check() {
        for body in [
            &b"<!DOCTYPE html><html>"[..],
            b"<html>",
            b"  \r\n\t<head>",
            b"<body>",
            b"<div>no prolog but <html> later",
            b"not html at all",
            b"<",
        ] {
            assert!(body.is_ascii());
            assert_eq!(
                looks_like_html_prolog(body),
                html_prolog_slow(body),
                "{:?}",
                String::from_utf8_lossy(body)
            );
        }
    }

    #[test]
    fn html_prolog_handles_unicode_whitespace_and_the_4096_char_window() {
        let mut nbsp = "\u{a0}".as_bytes().to_vec();
        nbsp.extend_from_slice(b"<html>");
        assert!(looks_like_html_prolog(&nbsp));

        // Exactly the first 4096 chars are inspected: whitespace beyond the
        // window hides the prolog, a prolog inside it is found.
        let mut beyond = vec![b' '; 4096];
        beyond.extend_from_slice(b"<html>");
        assert!(!looks_like_html_prolog(&beyond));
        let mut inside = vec![b' '; 4090];
        inside.extend_from_slice(b"<html>");
        assert!(looks_like_html_prolog(&inside));
    }

    #[test]
    fn base64_engine_order_keeps_every_accepted_spelling() {
        // `\xfb\xff` maps to `+/` in the standard and `-_` in the URL-safe
        // alphabet, so all four engine combinations are exercised.
        let payload = b"\xfb\xff\x00";
        for encoded in [
            STANDARD.encode(payload),
            STANDARD_NO_PAD.encode(payload),
            URL_SAFE.encode(payload),
            URL_SAFE_NO_PAD.encode(payload),
        ] {
            assert_eq!(
                decode_base64(&encoded).as_deref(),
                Some(&payload[..]),
                "{encoded}"
            );
        }
        assert_eq!(decode_base64("!!!"), None);
    }

    #[test]
    fn preview_redacts_a_token_that_precedes_an_embedded_url() {
        // One whitespace-free word carries an attribute URL with a token and
        // later a script URL: the scheme branch used to skip the token check,
        // so the first token survived into the preview.
        let body = b"<!DOCTYPE html><html><body><a href=\"/sub/59?x=1&amp;token=SUPERSECRET\">open</a><script>window.location.href='https://cdn.example/sub/94?token=ALSO-SECRET';</script></body></html>";
        let preview = body_preview(body);
        assert!(!preview.contains("SUPERSECRET"), "{preview:?}");
        assert!(!preview.contains("ALSO-SECRET"), "{preview:?}");
        assert!(preview.chars().count() <= 80, "{preview:?}");
        // Ordinary shapes keep their previous output.
        assert_eq!(
            body_preview(b"<html><a href=\"https://x.example/sub?token=T\">"),
            "<html><a href=\"https://x.example"
        );
        assert_eq!(
            body_preview(b"<html>meta content=\"0;url=/sub?token=T\">"),
            "<html>meta content=\"0;url=/…"
        );
    }

    #[test]
    fn preview_redacts_every_marker_pair_not_only_the_first_in_list_order() {
        // `redact_marker_pairs` returned after the first marker of the
        // SECRET_KEYS list, not the first in the word: `token=` was handled
        // and `secret=` right after it survived. When the first `k=v` key of
        // the word was itself a marker, the old code dropped the whole tail;
        // the single-pair version leaked the earlier value instead.
        for (body, secrets) in [
            (
                &b"<html>meta content=\"0;url=/sub?token=TOK-VALUE&secret=SEC-VALUE\">"[..],
                &["TOK-VALUE", "SEC-VALUE"][..],
            ),
            (
                &b"<html>token=TOK-VALUE&secret=SEC-VALUE"[..],
                &["TOK-VALUE", "SEC-VALUE"][..],
            ),
            (
                &b"<html>key=KEY-VALUE&token=TOK-VALUE"[..],
                &["KEY-VALUE", "TOK-VALUE"][..],
            ),
        ] {
            let preview = body_preview(body);
            for secret in secrets {
                assert!(
                    !preview.contains(secret),
                    "{secret} survived into {preview:?}"
                );
            }
        }
    }
}
