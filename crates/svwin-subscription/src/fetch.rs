//! HTTP fetching of subscription URLs.
//!
//! The body is size-limited while it streams and is handed to
//! [`parse_subscription`] together with the response headers, so meta
//! parameters keep working exactly as for pre-fetched payloads.

use std::collections::HashSet;
use std::fmt;
use std::time::Duration;

use reqwest::Url;
use reqwest::redirect::Policy;
use thiserror::Error;

use crate::share::percent_decode;
use crate::{
    Subscription, SubscriptionError, body_preview, content_type_of, is_blank, looks_like_html,
    looks_like_html_prolog, parse_subscription, strip_bom,
};

const DEFAULT_MAX_BODY: usize = 10 * 1024 * 1024;
/// `User-Agent` this client sends first.
pub const DEFAULT_USER_AGENT: &str = "SvWin/0.1";
/// Popular provider clients tried, in order, when the server rejects our own
/// `User-Agent` (HTTP 4xx/5xx or an empty body).
///
/// Some panels whitelist client families instead of allowing unknown agents;
/// these three octet streams were the ones that worked against the Provider
/// reported in T157. A successful fallback is remembered per host by the
/// caller, so a provider pays for the discovery only once.
pub const FALLBACK_USER_AGENTS: [&str; 3] = ["Happ/2.9", "v2rayTun/5.25.81", "v2rayNG/1.9.16"];
const DEFAULT_MAX_REDIRECTS: u32 = 5;
/// Maximum number of app-scheme wrappers (`incy://add/…` and friends) to
/// unwrap for one URL. Provider endpoints bounce through a client scheme
/// once; a deeper chain (or a cycle) is a misconfiguration, not a path to
/// a subscription.
pub const MAX_APP_SCHEME_DEPTH: usize = 3;
/// Client schemes whose `Location` (or pasted URL) wraps the real
/// subscription URL instead of being fetchable over HTTP.
const APP_SCHEMES: [&str; 4] = ["incy", "happ", "v2rayng", "clash"];

/// Limits and policy for [`fetch_subscription`].
///
/// `Debug` prints header names only: [`headers`](Self::headers) may carry the
/// HWID in a `X-HWID`/`Cookie` value.
#[derive(Clone, PartialEq, Eq)]
pub struct SubFetchOptions {
    /// Total request timeout, including reading the body.
    pub timeout: Duration,
    /// Maximum accepted body size in bytes.
    pub max_body: usize,
    /// `User-Agent` sent first; empty means "do not set one".
    pub user_agent: String,
    /// `User-Agent` values tried in order when the first request fails with a
    /// non-success status or an empty body. Empty disables the fallback, which
    /// is what an explicit [`user_agent`](Self::user_agent) choice should do.
    pub user_agent_fallbacks: Vec<String>,
    /// Whether plain `http://` URLs are allowed. Off by default: subscriptions
    /// carry tokens and must travel over TLS.
    pub allow_http: bool,
    /// Maximum number of redirects to follow; `0` disables redirects.
    pub max_redirects: u32,
    /// Extra request headers, for example the HWID channel header
    /// (`X-HWID` or `Cookie`).
    ///
    /// Headers are sent on every redirect hop, including cross-origin ones;
    /// stripping them on origin changes (design risk R5) is not implemented
    /// yet.
    pub headers: Vec<(String, String)>,
    /// HTTP proxy URL (`http://127.0.0.1:port`), for callers that must route
    /// the download through their own socket (for example a marked socket
    /// that bypasses a system tunnel).
    pub proxy: Option<String>,
}

impl Default for SubFetchOptions {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(15),
            max_body: DEFAULT_MAX_BODY,
            user_agent: DEFAULT_USER_AGENT.to_string(),
            user_agent_fallbacks: FALLBACK_USER_AGENTS
                .iter()
                .map(|agent| (*agent).to_owned())
                .collect(),
            allow_http: false,
            max_redirects: DEFAULT_MAX_REDIRECTS,
            headers: Vec::new(),
            proxy: None,
        }
    }
}

impl fmt::Debug for SubFetchOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let header_names: Vec<&str> = self.headers.iter().map(|(name, _)| name.as_str()).collect();
        f.debug_struct("SubFetchOptions")
            .field("timeout", &self.timeout)
            .field("max_body", &self.max_body)
            .field("user_agent", &self.user_agent)
            .field("user_agent_fallbacks", &self.user_agent_fallbacks)
            .field("allow_http", &self.allow_http)
            .field("max_redirects", &self.max_redirects)
            .field("headers", &header_names)
            .field("proxy", &self.proxy)
            .finish()
    }
}

/// Happ-compatible subscription headers.
///
/// Some panels answer a `302` or an empty body unless the request carries the
/// device metadata Happ sends next to the HWID. SvWin keeps Happ's header
/// names for compatibility; the values come from the resolved identity and
/// the platform snapshot. `None` and empty values are skipped, so a caller
/// without (say) an app version does not send an empty header.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HappHeaders<'a> {
    /// `X-HWID`: the resolved HWID (header channel; Cookie mode is the
    /// caller's choice).
    pub hwid: Option<&'a str>,
    /// `X-Device-OS`: `Android` or `AndroidTV`.
    pub device_os: Option<&'a str>,
    /// `X-Ver-OS`: the OS release.
    pub os_version: Option<&'a str>,
    /// `X-Device-model`: the device model.
    pub device_model: Option<&'a str>,
    /// `X-App-Version`: the SvWin version.
    pub app_version: Option<&'a str>,
}

impl HappHeaders<'_> {
    /// Header pairs in Happ's order (`X-HWID`, `X-Device-OS`, `X-Ver-OS`,
    /// `X-Device-model`, `X-App-Version`), skipping absent and empty values.
    pub fn to_pairs(&self) -> Vec<(String, String)> {
        [
            ("X-HWID", self.hwid),
            ("X-Device-OS", self.device_os),
            ("X-Ver-OS", self.os_version),
            ("X-Device-model", self.device_model),
            ("X-App-Version", self.app_version),
        ]
        .into_iter()
        .filter_map(|(name, value)| {
            let value = value?.trim();
            (!value.is_empty()).then(|| (name.to_owned(), value.to_owned()))
        })
        .collect()
    }
}

impl SubFetchOptions {
    /// Adds [`HappHeaders::to_pairs`] to [`Self::headers`].
    ///
    /// A header already present under the same name (case-insensitive) is
    /// replaced, so the explicit value wins.
    pub fn with_happ_headers(mut self, headers: HappHeaders<'_>) -> Self {
        for (name, value) in headers.to_pairs() {
            self.headers
                .retain(|(known, _)| !known.eq_ignore_ascii_case(&name));
            self.headers.push((name, value));
        }
        self
    }
}

/// Everything that can go wrong while fetching a subscription.
#[derive(Debug, Error)]
pub enum SubFetchError {
    /// The URL is not a valid `http(s)` URL.
    #[error("subscription URL is invalid")]
    InvalidUrl,
    /// A plain `http://` URL was used while [`SubFetchOptions::allow_http`] is off.
    #[error("plain HTTP is not allowed for subscription URLs")]
    InsecureScheme,
    /// The server answered with a non-success status code.
    #[error("subscription server returned HTTP {status} (hosts: {})", host_chain(.hosts))]
    Http {
        status: u16,
        /// Hosts visited by this fetch, oldest first, without queries.
        hosts: Vec<String>,
    },
    /// The body exceeded [`SubFetchOptions::max_body`].
    #[error("subscription body exceeds the size limit")]
    TooLarge,
    /// A transport-level failure: DNS, TLS, connection, timeout.
    #[error("network error while fetching the subscription")]
    Network(#[source] reqwest::Error),
    /// More redirects than [`SubFetchOptions::max_redirects`].
    #[error(
        "too many redirects while fetching the subscription (hosts: {})",
        host_chain(.hosts)
    )]
    TooManyRedirects {
        /// Hosts visited by this fetch, oldest first, without queries.
        hosts: Vec<String>,
    },
    /// An HTTP redirect (or an app-scheme unwrap) points back to a URL that
    /// was already visited in this fetch. An HTML page pointing back is a
    /// [`SubFetchError::LandingPage`], not a loop: the page is the blocker.
    #[error("subscription redirect loop detected{}", loop_context(.hosts, .status, .content_type))]
    RedirectLoop {
        /// Hosts visited by this fetch plus the repeated host, oldest first,
        /// without queries.
        hosts: Vec<String>,
        /// Status of the response that closed the loop, when there was one.
        status: Option<u16>,
        /// `Content-Type` of that response, when present.
        content_type: Option<String>,
    },
    /// The server answered with an HTML page (landing, bot redirect, …)
    /// and no subscription URL could be extracted from it — or the only URL
    /// it offered was already visited in this fetch (`points_back`).
    ///
    /// `preview` is sanitized like the parse-layer preview: at most 80
    /// characters with URL queries and token-like values redacted.
    #[error(
        "provider returned a web page instead of a subscription \
         (status {status}, content-type {content_type}, {body_len} bytes, \
         starts with {preview:?}){}; \
         possibly a different client or HWID is required",
        landing_context(.hosts, .points_back)
    )]
    LandingPage {
        /// HTTP status of the page response.
        status: u16,
        /// `Content-Type` header value, or `unknown` when absent.
        content_type: String,
        /// Body size in bytes.
        body_len: usize,
        /// Sanitized first characters of the body.
        preview: String,
        /// Hosts visited by this fetch, oldest first, without queries.
        hosts: Vec<String>,
        /// The page points back to a URL already visited in this fetch
        /// (self-refresh / SPA router), which is why it is a landing and
        /// not a transport redirect loop.
        points_back: bool,
    },
    /// The body was fetched but could not be parsed.
    #[error(transparent)]
    Parse(SubscriptionError),
    /// An extra request header has an invalid name or value.
    #[error("invalid request header {name:?}")]
    InvalidHeader {
        /// Header name, echoed for diagnostics (never a value).
        name: String,
    },
    /// [`SubFetchOptions::proxy`] is not a valid proxy URL.
    #[error("invalid proxy URL")]
    InvalidProxy,
}

/// Host chain for error messages: hosts only, never queries or userinfo,
/// so a subscription URL's token cannot leak through an error.
fn host_chain(hosts: &[String]) -> String {
    if hosts.is_empty() {
        "unknown".to_owned()
    } else {
        hosts.join(" -> ")
    }
}

/// Host of `url` for error chains (`None` for URLs without a host).
fn host_of(url: &Url) -> String {
    url.host_str().unwrap_or("unknown").to_owned()
}

/// `loop hosts + last response` suffix for [`SubFetchError::RedirectLoop`].
fn loop_context(hosts: &[String], status: &Option<u16>, content_type: &Option<String>) -> String {
    let mut parts = vec![format!("hosts: {}", host_chain(hosts))];
    if let Some(status) = status {
        parts.push(format!("last response status {status}"));
    }
    if let Some(content_type) = content_type.as_deref().filter(|value| !value.is_empty()) {
        parts.push(format!("content-type {content_type}"));
    }
    format!(" ({})", parts.join("; "))
}

/// Hosts suffix for [`SubFetchError::LandingPage`]; notes a page that
/// points back to an already visited URL.
fn landing_context(hosts: &[String], points_back: &bool) -> String {
    let mut parts = vec![format!("hosts: {}", host_chain(hosts))];
    if *points_back {
        parts.push("the page points back to an already visited URL".to_owned());
    }
    format!(" ({})", parts.join("; "))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RedirectDecision {
    Follow,
    TooMany,
    Insecure,
    Invalid,
}

/// Decides what to do with one redirect hop.
///
/// The scheme check runs on every hop, so an `https` subscription cannot be
/// silently downgraded to `http` by a redirect.
fn redirect_decision(
    next_scheme: &str,
    previous_len: usize,
    allow_http: bool,
    max_redirects: u32,
) -> RedirectDecision {
    match next_scheme {
        "https" => {}
        "http" if allow_http => {}
        "http" => return RedirectDecision::Insecure,
        _ => return RedirectDecision::Invalid,
    }
    if previous_len > max_redirects as usize {
        RedirectDecision::TooMany
    } else {
        RedirectDecision::Follow
    }
}

/// Whether `name` is a header that must not follow a cross-origin redirect.
///
/// `reqwest` strips these itself while following redirects, but redirects
/// are followed manually here so extra HWID headers can be stripped too.
fn is_sensitive_header(name: &str) -> bool {
    ["x-hwid", "cookie", "authorization", "proxy-authorization"]
        .iter()
        .any(|sensitive| name.eq_ignore_ascii_case(sensitive))
}

/// Whether both URLs share scheme, host and port.
fn same_origin(a: &Url, b: &Url) -> bool {
    a.scheme() == b.scheme()
        && a.host_str() == b.host_str()
        && a.port_or_known_default() == b.port_or_known_default()
}

fn is_app_scheme(scheme: &str) -> bool {
    APP_SCHEMES
        .iter()
        .any(|known| known.eq_ignore_ascii_case(scheme))
}

/// Whether `raw` uses one of the client app schemes (`incy://`,
/// `happ://`, `v2rayng://`, `clash://`) that wrap a subscription URL.
pub fn is_app_scheme_url(raw: &str) -> bool {
    raw.trim()
        .split_once("://")
        .is_some_and(|(scheme, _)| is_app_scheme(scheme))
}

/// Extracts the wrapped `http(s)` URL from an app-scheme URL.
///
/// Handles the shapes providers emit: `incy://add/<url>` and
/// `happ://add/<url>` with the inner URL plain or percent-encoded, and
/// `v2rayng://…` / `clash://…` URLs carrying the inner URL in a query
/// parameter (`?url=…`). The remainder is percent-decoded first, then the
/// first `http://`/`https://` inside it starts the inner URL. Returns
/// `None` for non-app schemes and for app URLs with no inner HTTP(S) URL.
pub fn extract_app_scheme_target(location: &str) -> Option<String> {
    let trimmed = location
        .trim()
        .trim_matches(|c: char| matches!(c, '"' | '\'' | '<' | '>'));
    let (scheme, rest) = trimmed.split_once("://")?;
    if !is_app_scheme(scheme) {
        return None;
    }
    let decoded = percent_decode(rest, false);
    // `add/<inner>` shape: the inner URL is the next layer itself (it may
    // be another app scheme), not the HTTP URL buried inside it — the
    // caller unwraps layer by layer so the depth limit applies.
    let inner = match decoded
        .strip_prefix("add/")
        .or_else(|| decoded.strip_prefix("ADD/"))
    {
        Some(inner) => {
            // Only a real next layer (HTTP(S) or another app scheme)
            // counts; `add/not-a-url` has no extractable target.
            let lowered = inner.to_ascii_lowercase();
            let is_next_layer = lowered.starts_with("http://")
                || lowered.starts_with("https://")
                || APP_SCHEMES
                    .iter()
                    .any(|known| lowered.starts_with(&format!("{known}://")));
            if !is_next_layer {
                return None;
            }
            inner
        }
        None => {
            let start = find_nested_url_start(&decoded)?;
            &decoded[start..]
        }
    };
    let candidate = inner.trim().trim_end_matches(|c: char| {
        c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | ',' | ')')
    });
    (!candidate.is_empty()).then(|| candidate.to_owned())
}

/// Earliest start of an HTTP URL or a nested app-scheme URL in `text`.
fn find_nested_url_start(text: &str) -> Option<usize> {
    let lowered = text.to_ascii_lowercase();
    let mut starts: Vec<usize> = Vec::new();
    for needle in ["https://", "http://"] {
        if let Some(start) = lowered.find(needle) {
            starts.push(start);
        }
    }
    for scheme in APP_SCHEMES {
        if let Some(start) = lowered.find(&format!("{scheme}://")) {
            starts.push(start);
        }
    }
    starts.into_iter().min()
}

/// Unwraps app-scheme layers down to a fetchable HTTP(S) URL.
///
/// At most [`MAX_APP_SCHEME_DEPTH`] layers are unwrapped. Every stage
/// (app URL and final HTTP URL, in `Url` string form) is recorded in
/// `visited`; re-entering a recorded stage is [`SubFetchError::RedirectLoop`],
/// exceeding the depth is [`SubFetchError::TooManyRedirects`]. `hosts` is
/// the chain so far and is only read to build those errors.
fn unwrap_app_scheme_url(
    raw: &str,
    visited: &mut HashSet<String>,
    hosts: &[String],
) -> Result<Url, SubFetchError> {
    let mut current = raw.trim().to_owned();
    let mut depth = 0usize;
    loop {
        let parsed = Url::parse(&current).map_err(|_| SubFetchError::InvalidUrl)?;
        if visited.contains(&parsed.to_string()) {
            let mut chain = hosts.to_vec();
            chain.push(host_of(&parsed));
            return Err(SubFetchError::RedirectLoop {
                hosts: chain,
                status: None,
                content_type: None,
            });
        }
        visited.insert(parsed.to_string());
        match parsed.scheme() {
            "http" | "https" => return Ok(parsed),
            scheme if is_app_scheme(scheme) => {
                if depth >= MAX_APP_SCHEME_DEPTH {
                    return Err(SubFetchError::TooManyRedirects {
                        hosts: hosts.to_vec(),
                    });
                }
                current = extract_app_scheme_target(&current).ok_or(SubFetchError::InvalidUrl)?;
                depth += 1;
            }
            _ => return Err(SubFetchError::InvalidUrl),
        }
    }
}

/// Minimal HTML entity decoding for URLs lifted out of markup.
///
/// One left-to-right pass: a decoded `&` is never decoded again, so a doubly
/// escaped entity (`&amp;quot;` in the source, `&quot;` in the DOM) stays
/// `&quot;`, exactly as a browser renders it.
fn html_unescape(text: &str) -> String {
    const ENTITIES: [(&str, &str); 6] = [
        ("&amp;", "&"),
        ("&#38;", "&"),
        ("&quot;", "\""),
        ("&#39;", "'"),
        ("&#x27;", "'"),
        ("&apos;", "'"),
    ];
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        match ENTITIES
            .iter()
            .find(|(pattern, _)| rest.starts_with(pattern))
        {
            Some((pattern, replacement)) => {
                out.push_str(replacement);
                rest = &rest[pattern.len()..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// Whether a host is a chat/social destination a landing page redirects
/// to — never the subscription itself.
fn is_social_host(host: &str) -> bool {
    let lowered = host.to_ascii_lowercase();
    lowered == "t.me"
        || lowered.ends_with(".t.me")
        || lowered == "telegram.me"
        || lowered.ends_with(".telegram.me")
        || lowered.contains("telegram")
}

/// Whether `url` looks like a subscription endpoint by path: a `sub`,
/// `subscription` or `subscribe` path segment.
fn is_subscription_like(url: &Url) -> bool {
    url.path().to_ascii_lowercase().split('/').any(|segment| {
        segment == "sub"
            || segment.starts_with("sub-")
            || segment.starts_with("sub_")
            || segment.starts_with("subscription")
            || segment.starts_with("subscribe")
    })
}

/// Resolves one candidate lifted from HTML against `base`.
///
/// App-scheme candidates are unwrapped to their inner HTTP(S) URL;
/// relative candidates resolve against the page URL. Social/chat hosts
/// and non-HTTP(S) schemes are rejected.
fn resolve_html_candidate(raw: &str, base: &Url) -> Option<Url> {
    let cleaned = html_unescape(
        raw.trim()
            .trim_matches(|c: char| matches!(c, '"' | '\'' | '<' | '>')),
    );
    if cleaned.is_empty() || cleaned.starts_with('#') {
        return None;
    }
    if is_app_scheme_url(&cleaned) {
        let mut visited = HashSet::new();
        let url = unwrap_app_scheme_url(&cleaned, &mut visited, &[]).ok()?;
        return is_fetchable_html_url(&url).then_some(url);
    }
    let url = base.join(&cleaned).ok()?;
    is_fetchable_html_url(&url).then_some(url)
}

fn is_fetchable_html_url(url: &Url) -> bool {
    matches!(url.scheme(), "http" | "https") && !url.host_str().is_some_and(is_social_host)
}

/// `url=` values of `<meta http-equiv="refresh">` tags, in document order.
///
/// One pass over the tags: every tag is inspected at most once and its bytes
/// are never revisited, so hostile markup with many `refresh` tokens cannot
/// rescan the body per token (T513: the old per-token backward scan to `<` and
/// forward scan to `>` was quadratic in time, and it cloned one value per
/// token, quadratic in memory: 27 KB of crafted markup yielded 27 MB of
/// candidates). An unterminated tag at the end of the body is still read to
/// the end, as before.
fn meta_refresh_candidates(html: &str, lowered: &str) -> Vec<String> {
    let mut candidates = Vec::new();
    let mut cursor = 0usize;
    while let Some(open_rel) = lowered[cursor..].find('<') {
        let open = cursor + open_rel;
        let close = lowered[open..]
            .find('>')
            .map_or(html.len(), |end| open + end);
        let tag_lower = &lowered[open..close];
        if tag_lower.contains("refresh")
            && let Some(url_at) = tag_lower.find("url=")
        {
            let mut value = html[open + url_at + 4..close].trim();
            if let Some(quote) = value.chars().next().filter(|c| matches!(c, '"' | '\'')) {
                value = &value[quote.len_utf8()..];
                if let Some(end) = value.find(quote) {
                    value = &value[..end];
                }
            } else if let Some(end) = value.find(['"', '\'', ' ']) {
                value = &value[..end];
            }
            candidates.push(value.trim().trim_end_matches(';').to_owned());
        }
        if close == html.len() {
            break;
        }
        cursor = close + 1;
    }
    candidates
}

/// Quoted targets of `location.href = …`, `location.replace(…)` and
/// similar JavaScript redirects, in document order.
fn location_candidates(html: &str, lowered: &str) -> Vec<String> {
    let mut candidates = Vec::new();
    let mut search = 0usize;
    while let Some(relative) = lowered[search..].find("location") {
        let index = search + relative;
        let mut window_end = (index + 160).min(html.len());
        while window_end > index && !html.is_char_boundary(window_end) {
            window_end -= 1;
        }
        let window = &html[index..window_end];
        // The first quote after `=` or `(` opens the target literal.
        let after = window
            .find(['=', '('])
            .map(|at| &window[at + 1..])
            .unwrap_or("");
        if let Some(open) = after.find(['"', '\'']) {
            let quote = after[open..].chars().next().expect("quote found above");
            let rest = &after[open + quote.len_utf8()..];
            if let Some(end) = rest.find(quote) {
                candidates.push(rest[..end].to_owned());
            }
        }
        search = index + "location".len();
    }
    candidates
}

/// Values of `href=`/`src=`/`action=` attributes, in document order.
fn attribute_candidates(html: &str, lowered: &str) -> Vec<String> {
    let mut candidates = Vec::new();
    for attribute in ["href=", "href =", "src=", "action="] {
        let mut search = 0usize;
        while let Some(relative) = lowered[search..].find(attribute) {
            let index = search + relative + attribute.len();
            let mut value = &html[index..];
            value = value.trim_start();
            if let Some(quote) = value.chars().next().filter(|c| matches!(c, '"' | '\'')) {
                value = &value[quote.len_utf8()..];
                if let Some(end) = value.find(quote) {
                    candidates.push(value[..end].to_owned());
                }
            } else if let Some(end) = value.find(|c: char| c.is_whitespace() || c == '>') {
                candidates.push(value[..end].to_owned());
            }
            search = index;
        }
    }
    candidates
}

/// Bare `http(s)://` URLs mentioned in the page text, in document order.
fn bare_url_candidates(html: &str, lowered: &str) -> Vec<String> {
    let mut candidates = Vec::new();
    let mut search = 0usize;
    while search < lowered.len() {
        let next = ["https://", "http://"]
            .iter()
            .filter_map(|needle| lowered[search..].find(needle))
            .min();
        let Some(relative) = next else { break };
        let start = search + relative;
        let rest = &html[start..];
        let end = rest
            .find(|c: char| {
                c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | '`' | ')' | ']')
            })
            .unwrap_or(rest.len());
        candidates.push(rest[..end].to_owned());
        search = start + end.max(1);
    }
    candidates
}

/// Finds a subscription URL inside an HTML landing page.
///
/// Priority: `<meta refresh>` targets, JavaScript `location` redirects,
/// `href`/`src`/`action` attributes pointing at a subscription-like path
/// (or wrapping one in an app scheme), then bare URLs in the text with a
/// subscription-like path. Chat/social destinations (Telegram bots and
/// the like) are never returned: a landing that only redirects to a bot
/// yields `None`, and the caller reports the page as a landing.
pub(crate) fn extract_html_subscription_url(html: &str, base: &Url) -> Option<Url> {
    let lowered = html.to_ascii_lowercase();
    for candidate in meta_refresh_candidates(html, &lowered) {
        if let Some(url) = resolve_html_candidate(&candidate, base) {
            return Some(url);
        }
    }
    for candidate in location_candidates(html, &lowered) {
        if let Some(url) = resolve_html_candidate(&candidate, base) {
            return Some(url);
        }
    }
    for candidate in attribute_candidates(html, &lowered) {
        let cleaned = html_unescape(candidate.trim());
        if is_app_scheme_url(&cleaned) {
            if let Some(url) = resolve_html_candidate(&cleaned, base) {
                return Some(url);
            }
            continue;
        }
        if let Some(url) = resolve_html_candidate(&candidate, base)
            && is_subscription_like(&url)
        {
            return Some(url);
        }
    }
    for candidate in bare_url_candidates(html, &lowered) {
        if let Some(url) = resolve_html_candidate(&candidate, base)
            && is_subscription_like(&url)
        {
            return Some(url);
        }
    }
    None
}

/// Raw outcome of a subscription request: headers and body as received.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchedSubscription {
    /// Response headers as `(name, value)` pairs, in wire order.
    pub headers: Vec<(String, String)>,
    /// The body, capped at [`SubFetchOptions::max_body`].
    pub body: Vec<u8>,
    /// `User-Agent` that produced this response: the configured one or, after
    /// the fallback, one of [`SubFetchOptions::user_agent_fallbacks`]. The
    /// caller remembers it per host so the provider is asked only once.
    pub user_agent: Option<String>,
}

/// Fetches `url` and returns the response headers and body.
///
/// This is the transport half of [`fetch_subscription`], for callers that run
/// their own parsing pipeline (for example the JNI layer, which feeds the body
/// into `svwin_core::subscription::load_subscription`).
///
/// Redirects are limited by [`SubFetchOptions::max_redirects`], may not
/// downgrade to plain HTTP unless [`SubFetchOptions::allow_http`] is set, and
/// the body is capped at [`SubFetchOptions::max_body`] both by
/// `Content-Length` (when present) and by the number of bytes actually read.
///
/// Real-world provider quirks are followed within the same redirect
/// budget: a `Location` (or the pasted URL itself) using a client app
/// scheme (`incy://add/…`, `happ://add/…`, `v2rayng://…`, `clash://…`) is
/// unwrapped to its inner HTTP(S) URL (at most [`MAX_APP_SCHEME_DEPTH`]
/// layers, cycles rejected), and an HTML landing page that points at a
/// subscription URL (`meta refresh`, `location.href`, a `/sub…` link) is
/// followed there. An HTML page with no subscription URL is
/// [`SubFetchError::LandingPage`].
///
/// Provider `User-Agent` compatibility: panels may whitelist client families
/// and answer our own agent with HTTP 4xx/5xx or an empty body. Such a
/// response is retried with [`SubFetchOptions::user_agent_fallbacks`] in
/// order; transport errors are not retried, since a different `User-Agent`
/// cannot fix them.
pub async fn fetch_subscription_raw(
    url: &str,
    opts: &SubFetchOptions,
) -> Result<FetchedSubscription, SubFetchError> {
    let mut visited = HashSet::new();
    let url = unwrap_app_scheme_url(url, &mut visited, &[])?;
    let initial_hosts = vec![host_of(&url)];
    match url.scheme() {
        "https" => {}
        "http" if opts.allow_http => {}
        "http" => return Err(SubFetchError::InsecureScheme),
        _ => return Err(SubFetchError::InvalidUrl),
    }

    let client = build_client(opts)?;
    let mut last_error: Option<SubFetchError> = None;
    let mut last_landing: Option<SubFetchError> = None;
    let mut last_empty: Option<FetchedSubscription> = None;
    for agent in user_agent_candidates(opts) {
        match fetch_once(
            &client,
            url.clone(),
            visited.clone(),
            initial_hosts.clone(),
            opts,
            agent.as_deref(),
        )
        .await
        {
            Ok(fetched) if is_blank(&fetched.body) => {
                log_fallback(agent.as_deref(), "empty body");
                last_empty = Some(fetched);
            }
            Ok(fetched) => {
                if fetched.user_agent.as_deref() != Some(opts.user_agent.as_str()) {
                    log::info!(
                        "subscription: provider accepted User-Agent {:?}",
                        fetched.user_agent.as_deref().unwrap_or_default()
                    );
                }
                return Ok(fetched);
            }
            Err(error @ SubFetchError::Http { status, .. }) => {
                log_fallback(agent.as_deref(), &format!("HTTP {status}"));
                last_error = Some(error);
            }
            Err(error @ SubFetchError::LandingPage { .. }) => {
                // A landing page for one agent may be a subscription for
                // a whitelisted popular client.
                log_fallback(agent.as_deref(), "landing page");
                last_landing = Some(error);
            }
            // DNS, TLS, timeout, size and header errors do not depend on the
            // agent; retrying would only multiply the delay.
            Err(error) => return Err(error),
        }
    }
    // A blank success is more useful than a status error: both are failures,
    // but the parser turns the first into a precise `Empty` diagnostic.
    // A landing page is more informative than a bare status, so it wins
    // over the HTTP error when both were seen.
    match (last_empty, last_landing, last_error) {
        (Some(fetched), _, _) => Ok(fetched),
        (None, Some(error), _) => Err(error),
        (None, None, Some(error)) => Err(error),
        (None, None, None) => Err(SubFetchError::InvalidUrl),
    }
}

/// Logs one rejected attempt; the value is never a secret (an agent string).
fn log_fallback(agent: Option<&str>, reason: &str) {
    log::debug!(
        "subscription: User-Agent {:?} rejected ({reason}), trying the next one",
        agent.unwrap_or_default()
    );
}

/// Builds the HTTP client shared by every `User-Agent` attempt.
fn build_client(opts: &SubFetchOptions) -> Result<reqwest::Client, SubFetchError> {
    let mut builder = reqwest::Client::builder()
        .timeout(opts.timeout)
        // Redirects are followed manually below, so headers can be dropped
        // when the origin changes.
        .redirect(Policy::none())
        .https_only(!opts.allow_http);
    if let Some(proxy) = &opts.proxy {
        let proxy = reqwest::Proxy::all(proxy.clone()).map_err(|_| SubFetchError::InvalidProxy)?;
        builder = builder.proxy(proxy);
    }
    builder.build().map_err(SubFetchError::Network)
}

/// Agent values to try, in order.
///
/// An empty primary agent means "send none"; the fallback list stays usable.
/// Duplicates (an explicit value repeated in the list) are tried once.
fn user_agent_candidates(opts: &SubFetchOptions) -> Vec<Option<String>> {
    let mut candidates: Vec<Option<String>> = Vec::new();
    let primary = opts.user_agent.trim();
    if !primary.is_empty() {
        candidates.push(Some(primary.to_owned()));
    }
    for agent in &opts.user_agent_fallbacks {
        let agent = agent.trim();
        if agent.is_empty()
            || candidates
                .iter()
                .flatten()
                .any(|known| known.eq_ignore_ascii_case(agent))
        {
            continue;
        }
        candidates.push(Some(agent.to_owned()));
    }
    if candidates.is_empty() {
        candidates.push(None);
    }
    candidates
}

/// One request (with redirects) using `user_agent`.
///
/// HTTP redirects, app-scheme `Location` unwraps and HTML landing hops
/// share one loop, one redirect budget (`opts.max_redirects`) and one
/// `visited` set (seeded by the initial unwrap). A transport cycle is a
/// [`SubFetchError::RedirectLoop`]; an HTML page that points back to a
/// visited URL is a [`SubFetchError::LandingPage`] with `points_back` —
/// the page, not the transport, is the blocker. Every hop appends its
/// host to `hosts` so errors carry the chain (hosts only, no queries).
async fn fetch_once(
    client: &reqwest::Client,
    mut url: Url,
    mut visited: HashSet<String>,
    mut hosts: Vec<String>,
    opts: &SubFetchOptions,
    user_agent: Option<&str>,
) -> Result<FetchedSubscription, SubFetchError> {
    let mut headers = opts.headers.clone();
    // An empty explicit agent in the extra headers wins: callers that cannot
    // use the client builder still control the wire value.
    if let Some(agent) = user_agent {
        headers.retain(|(name, _)| !name.eq_ignore_ascii_case("user-agent"));
        headers.insert(0, ("User-Agent".to_owned(), agent.to_owned()));
    }
    let mut redirects = 0usize;
    loop {
        let mut request = client.get(url.clone());
        for (name, value) in &headers {
            let header_name = reqwest::header::HeaderName::from_bytes(name.as_bytes())
                .map_err(|_| SubFetchError::InvalidHeader { name: name.clone() })?;
            let header_value = reqwest::header::HeaderValue::from_str(value)
                .map_err(|_| SubFetchError::InvalidHeader { name: name.clone() })?;
            request = request.header(header_name, header_value);
        }
        let mut response = request.send().await.map_err(SubFetchError::Network)?;
        let status = response.status();
        let response_headers: Vec<(String, String)> = response
            .headers()
            .iter()
            .map(|(name, value)| {
                (
                    name.as_str().to_owned(),
                    String::from_utf8_lossy(value.as_bytes()).into_owned(),
                )
            })
            .collect();
        let response_content_type = content_type_of(&response_headers);

        if status.is_redirection()
            && opts.max_redirects > 0
            && let Some(location) = response
                .headers()
                .get(reqwest::header::LOCATION)
                .map(|value| value.to_str().map(str::to_owned))
        {
            let location = location.map_err(|_| SubFetchError::InvalidUrl)?;
            let next = if is_app_scheme_url(&location) {
                unwrap_app_scheme_url(&location, &mut visited, &hosts)?
            } else {
                let joined = url.join(&location).map_err(|_| SubFetchError::InvalidUrl)?;
                if visited.contains(&joined.to_string()) {
                    let mut chain = hosts.clone();
                    chain.push(host_of(&joined));
                    return Err(SubFetchError::RedirectLoop {
                        hosts: chain,
                        status: Some(status.as_u16()),
                        content_type: response_content_type,
                    });
                }
                visited.insert(joined.to_string());
                joined
            };
            apply_redirect_decision(
                &next,
                redirects + 1,
                opts.allow_http,
                opts.max_redirects,
                &hosts,
            )?;
            if !same_origin(&url, &next) {
                headers.retain(|(name, _)| !is_sensitive_header(name));
            }
            hosts.push(host_of(&next));
            url = next;
            redirects += 1;
            continue;
        }

        if !status.is_success() {
            // An error status with an HTML body (a 404 landing page, a
            // panel error page) is explained better as a landing than as a
            // bare status; a plain error keeps the HTTP diagnostic.
            let ct = response_content_type.clone();
            if let Some(error_body) = read_body_limited(&mut response, opts.max_body).await
                && looks_like_html(&error_body, ct.as_deref())
            {
                return Err(SubFetchError::LandingPage {
                    status: status.as_u16(),
                    content_type: ct.unwrap_or_else(|| "unknown".to_owned()),
                    body_len: error_body.len(),
                    preview: body_preview(&error_body),
                    hosts,
                    points_back: false,
                });
            }
            return Err(SubFetchError::Http {
                status: status.as_u16(),
                hosts,
            });
        }
        if response
            .content_length()
            .is_some_and(|length| length > opts.max_body as u64)
        {
            return Err(SubFetchError::TooLarge);
        }

        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(SubFetchError::Network)? {
            if body.len().saturating_add(chunk.len()) > opts.max_body {
                return Err(SubFetchError::TooLarge);
            }
            body.extend_from_slice(&chunk);
        }

        let content_type = content_type_of(&response_headers);
        if looks_like_html(&body, content_type.as_deref()) {
            // A webserver may label every response `text/html`; a body that
            // parses as a subscription is not a page, whatever the label says.
            if !looks_like_html_prolog(&body)
                && parse_subscription(&body, &response_headers).is_ok()
            {
                return Ok(FetchedSubscription {
                    headers: response_headers,
                    body,
                    user_agent: user_agent.map(str::to_owned),
                });
            }
            let html = String::from_utf8_lossy(strip_bom(&body)).into_owned();
            match extract_html_subscription_url(&html, &url) {
                Some(candidate) => {
                    if visited.contains(&candidate.to_string()) {
                        // The page points back at a URL from this very
                        // fetch (SPA router / self-refresh): the blocker
                        // is the landing page itself, not a transport
                        // redirect cycle, so report it as a landing.
                        let mut chain = hosts.clone();
                        chain.push(host_of(&candidate));
                        return Err(SubFetchError::LandingPage {
                            status: status.as_u16(),
                            content_type: content_type.unwrap_or_else(|| "unknown".to_owned()),
                            body_len: body.len(),
                            preview: body_preview(&body),
                            hosts: chain,
                            points_back: true,
                        });
                    }
                    apply_redirect_decision(
                        &candidate,
                        redirects + 1,
                        opts.allow_http,
                        opts.max_redirects,
                        &hosts,
                    )?;
                    if !same_origin(&url, &candidate) {
                        headers.retain(|(name, _)| !is_sensitive_header(name));
                    }
                    visited.insert(candidate.to_string());
                    hosts.push(host_of(&candidate));
                    url = candidate;
                    redirects += 1;
                    continue;
                }
                None => {
                    return Err(SubFetchError::LandingPage {
                        status: status.as_u16(),
                        content_type: content_type.unwrap_or_else(|| "unknown".to_owned()),
                        body_len: body.len(),
                        preview: body_preview(&body),
                        hosts,
                        points_back: false,
                    });
                }
            }
        }

        return Ok(FetchedSubscription {
            headers: response_headers,
            body,
            user_agent: user_agent.map(str::to_owned),
        });
    }
}

/// Reads a response body up to `max_body`; `None` on transport failure or
/// when the body exceeds the cap (the caller keeps its status diagnostic).
async fn read_body_limited(response: &mut reqwest::Response, max_body: usize) -> Option<Vec<u8>> {
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.ok()? {
        if body.len().saturating_add(chunk.len()) > max_body {
            return None;
        }
        body.extend_from_slice(&chunk);
    }
    Some(body)
}

/// Maps a [`RedirectDecision`] for `next` onto the fetch error type.
fn apply_redirect_decision(
    next: &Url,
    previous_len: usize,
    allow_http: bool,
    max_redirects: u32,
    hosts: &[String],
) -> Result<(), SubFetchError> {
    match redirect_decision(next.scheme(), previous_len, allow_http, max_redirects) {
        RedirectDecision::Follow => Ok(()),
        RedirectDecision::TooMany => {
            let mut chain = hosts.to_vec();
            chain.push(host_of(next));
            Err(SubFetchError::TooManyRedirects { hosts: chain })
        }
        RedirectDecision::Insecure => Err(SubFetchError::InsecureScheme),
        RedirectDecision::Invalid => Err(SubFetchError::InvalidUrl),
    }
}

/// Fetches `url` and parses it as a subscription.
///
/// Response headers are passed to [`parse_subscription`] as meta parameters.
/// Redirects, size limits and the plain-HTTP policy are documented on
/// [`fetch_subscription_raw`].
pub async fn fetch_subscription(
    url: &str,
    opts: &SubFetchOptions,
) -> Result<Subscription, SubFetchError> {
    let fetched = fetch_subscription_raw(url, opts).await?;
    parse_subscription(&fetched.body, &fetched.headers).map_err(SubFetchError::Parse)
}

#[cfg(test)]
mod tests {
    use reqwest::Url;

    use super::{
        HappHeaders, RedirectDecision, SubFetchOptions, extract_app_scheme_target,
        extract_html_subscription_url, redirect_decision,
    };

    #[test]
    fn happ_headers_keep_happ_order_and_skip_empty_values() {
        let headers = HappHeaders {
            hwid: Some("1"),
            device_os: Some("Android"),
            os_version: Some("14"),
            device_model: Some(""),
            app_version: None,
        };
        assert_eq!(
            headers.to_pairs(),
            vec![
                ("X-HWID".to_owned(), "1".to_owned()),
                ("X-Device-OS".to_owned(), "Android".to_owned()),
                ("X-Ver-OS".to_owned(), "14".to_owned()),
            ]
        );
        assert!(HappHeaders::default().to_pairs().is_empty());

        // An explicit header of the same name is replaced, not duplicated.
        let options = SubFetchOptions {
            headers: vec![("x-hwid".to_owned(), "old".to_owned())],
            ..SubFetchOptions::default()
        }
        .with_happ_headers(HappHeaders {
            hwid: Some("new"),
            ..HappHeaders::default()
        });
        assert_eq!(
            options.headers,
            vec![("X-HWID".to_owned(), "new".to_owned())]
        );
    }

    #[test]
    fn redirect_to_http_is_rejected_unless_allowed() {
        assert_eq!(
            redirect_decision("http", 1, false, 5),
            RedirectDecision::Insecure
        );
        assert_eq!(
            redirect_decision("http", 1, true, 5),
            RedirectDecision::Follow
        );
        assert_eq!(
            redirect_decision("https", 1, false, 5),
            RedirectDecision::Follow
        );
    }

    #[test]
    fn redirect_limit_is_enforced() {
        assert_eq!(
            redirect_decision("https", 5, true, 5),
            RedirectDecision::Follow
        );
        assert_eq!(
            redirect_decision("https", 6, true, 5),
            RedirectDecision::TooMany
        );
    }

    #[test]
    fn app_scheme_targets_are_extracted() {
        // Plain inner URL after `add/` (incy/happ shape).
        assert_eq!(
            extract_app_scheme_target("incy://add/https://panel.example/sub?token=t1").as_deref(),
            Some("https://panel.example/sub?token=t1")
        );
        assert_eq!(
            extract_app_scheme_target("happ://add/https://panel.example/sub").as_deref(),
            Some("https://panel.example/sub")
        );
        // Fully percent-encoded inner URL.
        assert_eq!(
            extract_app_scheme_target("incy://add/https%3A%2F%2Fpanel.example%2Fsub%3Ftoken%3Dt1")
                .as_deref(),
            Some("https://panel.example/sub?token=t1")
        );
        // Inner URL carried in a query parameter (v2rayng/clash shape).
        assert_eq!(
            extract_app_scheme_target("v2rayng://install?url=https%3A%2F%2Fpanel.example%2Fsub")
                .as_deref(),
            Some("https://panel.example/sub")
        );
        assert_eq!(
            extract_app_scheme_target("clash://install-config?url=https://panel.example/sub")
                .as_deref(),
            Some("https://panel.example/sub")
        );
    }

    #[test]
    fn nested_app_scheme_extracts_one_layer_at_a_time() {
        // One extraction must yield the next app-scheme layer, not jump
        // straight to the buried HTTP URL: the depth limit counts layers.
        assert_eq!(
            extract_app_scheme_target(
                "incy://add/incy%3A%2F%2Fadd%2Fhttps%3A%2F%2Fpanel.example%2Fsub"
            )
            .as_deref(),
            Some("incy://add/https://panel.example/sub")
        );
        assert_eq!(
            extract_app_scheme_target("incy://add/happ://add/https://panel.example/sub").as_deref(),
            Some("happ://add/https://panel.example/sub")
        );
    }

    #[test]
    fn app_scheme_targets_are_none_without_inner_http_url() {
        assert_eq!(extract_app_scheme_target("https://panel.example/sub"), None);
        assert_eq!(extract_app_scheme_target("incy://add/"), None);
        assert_eq!(extract_app_scheme_target("incy://add/not-a-url"), None);
        assert_eq!(extract_app_scheme_target("not a url"), None);
    }

    #[test]
    fn html_meta_refresh_yields_subscription_url() {
        let base = Url::parse("https://panel.example/landing").expect("base");
        let html = "<html><head><meta http-equiv=\"refresh\" content=\"0; url=/sub/abc123\">\
                    </head></html>";
        assert_eq!(
            extract_html_subscription_url(html, &base).map(|url| url.to_string()),
            Some("https://panel.example/sub/abc123".to_owned())
        );
    }

    #[test]
    fn html_location_href_yields_subscription_url() {
        let base = Url::parse("https://panel.example/").expect("base");
        let html = "<script>window.location.href='https://cdn.example/sub/token';</script>";
        assert_eq!(
            extract_html_subscription_url(html, &base).map(|url| url.to_string()),
            Some("https://cdn.example/sub/token".to_owned())
        );
    }

    #[test]
    fn html_sub_href_is_followed_but_telegram_redirect_is_not() {
        let base = Url::parse("https://panel.example/").expect("base");
        let with_sub =
            "<html><body><a href=\"/subscription/go?x=1&amp;y=2\">open</a></body></html>";
        assert_eq!(
            extract_html_subscription_url(with_sub, &base).map(|url| url.to_string()),
            Some("https://panel.example/subscription/go?x=1&y=2".to_owned())
        );

        let telegram_only = "<html><head><meta http-equiv=\"refresh\" \
            content=\"0;url=https://t.me/some_bot\"></head>\
            <body><a href=\"https://t.me/some_bot\">bot</a></body></html>";
        assert_eq!(extract_html_subscription_url(telegram_only, &base), None);
    }

    #[test]
    fn html_app_scheme_href_is_unwrapped() {
        let base = Url::parse("https://panel.example/").expect("base");
        let html = "<html><body><a href=\"incy://add/https%3A%2F%2Fpanel.example%2Freal-sub\">\
                    import</a></body></html>";
        assert_eq!(
            extract_html_subscription_url(html, &base).map(|url| url.to_string()),
            Some("https://panel.example/real-sub".to_owned())
        );
    }

    #[test]
    fn arbitrary_html_never_panics_in_the_landing_extractor() {
        // Deterministic xorshift over tag soup: quotes, brackets, entities,
        // app schemes and multi-byte characters exercise every byte-index
        // slice of the extractor (the 160-byte location window included).
        let mut state = 0x7135_EED0_0000_0002u64;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        const PIECES: [&str; 24] = [
            "<",
            ">",
            "<meta",
            "<a ",
            "refresh",
            "url=",
            "href=",
            "href =",
            "src=",
            "action=",
            "location",
            "=",
            "(",
            ")",
            "'",
            "\"",
            "&amp;",
            "&quot;",
            "&#x27;",
            "https://",
            "incy://add/",
            "%",
            "я",
            "😀",
        ];
        let base = Url::parse("https://panel.example/landing").expect("base");
        for _ in 0..3_000 {
            let mut html = String::new();
            for _ in 0..(next() % 40) {
                html.push_str(PIECES[(next() % PIECES.len() as u64) as usize]);
            }
            if let Some(url) = extract_html_subscription_url(&html, &base) {
                assert!(matches!(url.scheme(), "http" | "https"), "{url}");
            }
        }
    }

    #[test]
    fn hostile_refresh_markup_is_scanned_linearly() {
        // One tag stuffed with refresh tokens and a long unquoted url= tail.
        // The old per-token rescan cloned the tail once per token: 27 KB of
        // input produced 27 MB of candidates, growing quadratically.
        let tokens = 1000;
        let html = format!(
            "<refresh url={}",
            ("refresh".to_owned() + &"A".repeat(20)).repeat(tokens)
        );
        let lowered = html.to_ascii_lowercase();
        let candidates = super::meta_refresh_candidates(&html, &lowered);
        let bytes: usize = candidates.iter().map(String::len).sum();
        assert!(
            bytes <= html.len(),
            "{bytes} candidate bytes from {} input bytes",
            html.len()
        );

        // Without any url= only the rescans remain, which is quadratic time
        // with no allocation at all. 256 KB took seconds before; a one-pass
        // scan needs well under a millisecond. The bound is three orders of
        // magnitude above the expected time, so scheduling noise is not it.
        let html = "refresh ".repeat(32 * 1024);
        let lowered = html.to_ascii_lowercase();
        let started = std::time::Instant::now();
        let candidates = super::meta_refresh_candidates(&html, &lowered);
        let elapsed = started.elapsed();
        assert!(candidates.is_empty());
        assert!(
            elapsed < std::time::Duration::from_secs(1),
            "256 KB body took {elapsed:?}"
        );
    }

    #[test]
    fn html_entities_are_decoded_exactly_once() {
        use super::html_unescape;
        assert_eq!(html_unescape("a&amp;b"), "a&b");
        assert_eq!(
            html_unescape("&amp;quot;"),
            "&quot;",
            "a doubly escaped entity must not be decoded twice"
        );
        assert_eq!(html_unescape("&quot;&#39;&apos;"), "\"''");
        assert_eq!(html_unescape("plain & text"), "plain & text");
        assert_eq!(html_unescape("&unknown;"), "&unknown;");
    }
}
