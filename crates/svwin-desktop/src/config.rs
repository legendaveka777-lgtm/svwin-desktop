//! Configuration sources for the desktop client.
//!
//! One entry point, [`load`], accepts everything the CLI documents:
//!
//! - a share link (`vless://`, `vmess://`, `trojan://`, `ss://`, ...);
//! - a subscription URL (all body formats `svwin-subscription` understands);
//! - a `config-v1` JSON document, a subscription JSON body, or a path to one.
//!
//! The result is the same internal model the Android tunnel consumes:
//! outbounds, routing rules, DNS settings and the resolved HWID. Server choice
//! ([`select_by_tag`], [`select_by_ping`]) reorders the outbound list so the
//! chosen server is the default route.

use std::collections::BTreeMap;
use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use svwin_core::bandit::{BanditOutcome, FailureClass, ServerBandit};
use svwin_core::hwid::{HwidChannelMode, HwidSendPolicy, HwidSendSettings, hwid_channel_header};
use svwin_core::outbound::{DirectOutbound, Outbound, OutboundFactory, SharedProtector};
use svwin_core::ping::{PingError, ping_outbound, probe_target};
use svwin_core::subscription::{PipelineError, load_subscription};
use svwin_identity::{Hwid, HwidMode, IdentityConfig};
use svwin_proto::config::{Config, DnsConfig, OutboundConfig, RoutingConfig, parse_config};
use svwin_subscription::{
    DEFAULT_USER_AGENT, FALLBACK_USER_AGENTS, FetchedSubscription, HappHeaders, MetaParams,
    ShareLink, SubFetchOptions, fetch_subscription_raw, parse_meta, parse_share_line,
    parse_url_meta, share_to_outbound,
};
use thiserror::Error;
use tokio::task::JoinSet;

use crate::http_proxy;
use crate::settings::Settings;

/// Default HWID source on desktop: the machine id, like `android_id` on a
/// phone. The value is sent verbatim, matching `svwin-identity` semantics.
const MACHINE_ID_PATHS: [&str; 2] = ["/etc/machine-id", "/var/lib/dbus/machine-id"];

/// Device metadata sent with subscription requests next to the HWID.
///
/// Happ-compatible panels may answer a `302` or an empty body unless the
/// request carries the device headers Happ sends, so the fetch uses the same
/// names (`X-Device-OS`, `X-Ver-OS`, `X-Device-model`, `X-App-Version`).
/// Empty values are skipped; `X-App-Version` is always the version of this
/// build.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HappDevice {
    /// `X-Device-OS`: the platform name (`Linux` on a Linux desktop,
    /// `Android`/`AndroidTV` on Android). `None` disables the header.
    pub device_os: Option<String>,
    /// `X-Ver-OS`: OS release, when known.
    pub os_version: Option<String>,
    /// `X-Device-model`: device model, when known.
    pub device_model: Option<String>,
}

impl Default for HappDevice {
    fn default() -> Self {
        Self {
            device_os: Some(platform_device_os().to_owned()),
            os_version: None,
            device_model: None,
        }
    }
}

/// `X-Device-OS` value of this build, spelled like Happ's (`Android`).
fn platform_device_os() -> &'static str {
    match std::env::consts::OS {
        "linux" => "Linux",
        "macos" => "macOS",
        "windows" => "Windows",
        "android" => "Android",
        "ios" => "iOS",
        "freebsd" => "FreeBSD",
        other => other,
    }
}

/// Options shared by every configuration source.
#[derive(Debug, Clone)]
pub struct LoadOptions {
    /// Explicit HWID (highest priority).
    pub hwid: Option<String>,
    /// File with the HWID, one value.
    pub hwid_file: Option<std::path::PathBuf>,
    /// Timeout of a subscription download.
    pub fetch_timeout: Duration,
    /// Allow plain `http://` subscription URLs (off by default: they carry
    /// tokens).
    pub allow_http: bool,
    /// Protector for the subscription download sockets. When set, the
    /// download goes through a loopback proxy whose outbound applies it -
    /// `reqwest` itself cannot set `SO_MARK`.
    pub protector: Option<SharedProtector>,
    /// Explicit `User-Agent` of subscription downloads. `None` (the default)
    /// means automatic: our own agent first, then the popular-client
    /// fallbacks; empty or blank is treated as `None`.
    pub user_agent: Option<String>,
    /// Host -> `User-Agent` that a provider accepted after rejecting our own
    /// (the settings file keeps this cache). Hosts are not secrets.
    pub user_agents: BTreeMap<String, String>,
    /// Whether and how the HWID travels on the subscription request.
    pub hwid_send: HwidSendSettings,
    /// Device metadata sent with the subscription request next to the HWID
    /// (Happ-compatible panels gate on it).
    pub device: HappDevice,
    /// On-disk subscription cache (T228): when set, a subscription URL is
    /// served from the cached body immediately and the cache is refilled by
    /// the fetch that follows (or in the background, see
    /// `cache_refresh_in_background`). `None` (the default) keeps the
    /// always-fetch behaviour.
    pub cache: Option<Arc<crate::subcache::SubscriptionCache>>,
    /// With `cache` set: after a cache hit, refresh the cache from the
    /// provider in a background task instead of waiting for it. Errors are
    /// logged, never returned — the cached configuration already handed to
    /// the caller stays authoritative for this run.
    pub cache_refresh_in_background: bool,
}

impl Default for LoadOptions {
    fn default() -> Self {
        Self {
            hwid: None,
            hwid_file: None,
            fetch_timeout: Duration::from_secs(20),
            allow_http: false,
            protector: None,
            user_agent: None,
            user_agents: BTreeMap::new(),
            hwid_send: HwidSendSettings::default(),
            device: HappDevice::default(),
            cache: None,
            cache_refresh_in_background: false,
        }
    }
}

/// Everything the daemon needs from a configuration source.
#[derive(Debug, Clone)]
pub struct LoadedConfig {
    /// Outbounds in the order the source listed them.
    pub outbounds: Vec<OutboundConfig>,
    /// Routing rules (empty for subscription and share-link sources).
    pub routing: RoutingConfig,
    /// DNS servers declared by the source.
    pub dns: DnsConfig,
    /// Whether IPv6 is announced to applications.
    pub ipv6: bool,
    /// Pacing policy of the send paths (from the configuration root).
    pub pacing: svwin_transport::pacing::PacingMode,
    /// Resolved hardware id.
    pub hwid: Hwid,
    /// Non-fatal diagnostics from parsing.
    pub warnings: Vec<String>,
    /// Provider `User-Agent` that worked for this subscription host after our
    /// own was rejected: `(host, agent)`. The caller saves it in the settings
    /// so the provider is asked only once.
    pub subscription_user_agent: Option<(String, String)>,
    /// Effective HWID channel of the subscription request (diagnostics).
    pub hwid_policy: HwidSendPolicy,
    /// Provider meta of a subscription source (`profile-update-interval`,
    /// traffic budget, …); empty for share-link and JSON-file sources. The
    /// background refresher schedules from `update_interval_hours` here and
    /// the GUI reads the traffic budget from it.
    pub meta: MetaParams,
}

/// Errors of configuration loading.
#[derive(Debug, Error)]
pub enum ConfigError {
    /// The source string is not a URL, a share link, a file or JSON.
    #[error("unrecognized configuration source: {0}")]
    UnknownSource(String),
    /// A file could not be read.
    #[error("cannot read {path}: {source}")]
    File {
        /// Path that failed.
        path: String,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },
    /// The subscription URL could not be fetched.
    #[error("subscription fetch failed: {0}")]
    Fetch(#[from] svwin_subscription::SubFetchError),
    /// The body is not a supported configuration.
    #[error("invalid configuration: {0}")]
    Invalid(String),
    /// The HWID could not be resolved.
    #[error("identity: {0}")]
    Identity(#[from] svwin_identity::IdentityError),
    /// The requested server tag does not exist.
    #[error("unknown server {tag:?}; available: {available}")]
    UnknownServer {
        /// Requested tag.
        tag: String,
        /// Comma-separated tags of the loaded servers.
        available: String,
    },
    /// No server answered a latency probe.
    #[error("no server answered the ping probe")]
    NoReachableServer,
    /// The client has no subscription saved in its settings.
    #[error("no saved subscription: pass --config or load a subscription in the client")]
    NoSavedSubscription,
    /// The source lists no usable outbound.
    #[error("configuration has no outbound")]
    Empty,
    /// The provider answered with stub entries instead of servers.
    ///
    /// The message is the subscription layer's own text (it quotes the stub
    /// names and reasons), so the user sees why the payload is unusable
    /// instead of a generic JSON error.
    #[error("{0}")]
    ProviderStub(String),
    /// The loopback proxy for a protected subscription download failed.
    #[error("subscription proxy: {0}")]
    Proxy(#[source] std::io::Error),
}

impl From<PipelineError> for ConfigError {
    fn from(error: PipelineError) -> Self {
        match error {
            PipelineError::Empty => Self::Empty,
            PipelineError::ProviderStub(message) => Self::ProviderStub(message),
            other => Self::Invalid(other.to_string()),
        }
    }
}

/// Loads `source` into the internal configuration model.
///
/// # Errors
///
/// [`ConfigError`] when the source cannot be read, fetched or parsed.
pub async fn load(source: &str, options: &LoadOptions) -> Result<LoadedConfig, ConfigError> {
    // The HWID file and machine-id probes are blocking file reads.
    let hwid_options = options.clone();
    let hwid = tokio::task::spawn_blocking(move || resolve_hwid(&hwid_options))
        .await
        .map_err(|error| ConfigError::Invalid(error.to_string()))??;

    if is_subscription_url(source) {
        // T228: with a cache configured, a hit is served now and the
        // provider is re-asked in the background (or not at all, when
        // `cache_refresh_in_background` is off) — startup no longer waits
        // for the network. A corrupt/unparseable cached body falls through
        // to the fresh fetch below.
        if let Some(cache) = &options.cache
            && let Some(cached) = cache.load(source)
        {
            match from_subscription(&cached.body, &cached.headers, hwid.clone()) {
                Ok(loaded) => {
                    log::info!(
                        "subscription: served from cache (fetched {} ms ago)",
                        now_ms().saturating_sub(cached.fetched_at_ms)
                    );
                    if options.cache_refresh_in_background {
                        spawn_cache_refresh(source, options, hwid.clone(), Arc::clone(cache));
                    }
                    return Ok(loaded);
                }
                Err(error) => {
                    log::warn!("subscription: cached body rejected ({error}); fetching fresh");
                }
            }
        }
        let fresh = load_subscription_fresh(source, options, &hwid).await?;
        if let Some(cache) = &options.cache {
            cache.store(source, &fresh.body, &fresh.headers);
        }
        return Ok(fresh.loaded);
    }

    if is_share_link(source) && !source.contains('\n') {
        let outbound = outbound_from_share(source)?;
        return Ok(LoadedConfig {
            outbounds: vec![outbound],
            routing: RoutingConfig::default(),
            dns: DnsConfig::default(),
            ipv6: true,
            pacing: svwin_transport::pacing::PacingMode::Auto,
            hwid,
            warnings: Vec::new(),
            subscription_user_agent: None,
            hwid_policy: HwidSendSettings::default().resolve(None, None),
            meta: MetaParams::default(),
        });
    }

    let text_source = source.to_owned();
    let text = tokio::task::spawn_blocking(move || read_source_text(&text_source))
        .await
        .map_err(|error| ConfigError::Invalid(error.to_string()))??;
    let trimmed = text.trim();
    if is_share_link(trimmed) && !trimmed.contains('\n') {
        let outbound = outbound_from_share(trimmed)?;
        return Ok(LoadedConfig {
            outbounds: vec![outbound],
            routing: RoutingConfig::default(),
            dns: DnsConfig::default(),
            ipv6: true,
            pacing: svwin_transport::pacing::PacingMode::Auto,
            hwid,
            warnings: Vec::new(),
            subscription_user_agent: None,
            hwid_policy: HwidSendSettings::default().resolve(None, None),
            meta: MetaParams::default(),
        });
    }

    match parse_config(trimmed) {
        Ok(parsed) => {
            // An explicit `identity` section of the document wins over the
            // machine id, like `--hwid` wins over both.
            let identity_given = options.hwid.is_none()
                && options.hwid_file.is_none()
                && serde_json::from_str::<serde_json::Value>(trimmed)
                    .ok()
                    .and_then(|value| value.get("identity").cloned())
                    .is_some();
            let hwid = if identity_given {
                let identity = &parsed.config.identity;
                // The proto parser fills a missing `hwid` with the placeholder
                // "1"; an `auto` section means the machine id, exactly like
                // the settings dialog, so the placeholder must not win.
                if identity.mode.trim().eq_ignore_ascii_case("auto") {
                    hwid
                } else {
                    resolve_custom(identity.hwid.trim())?
                }
            } else {
                hwid
            };
            Ok(from_config(parsed.config, parsed.warnings, hwid))
        }
        Err(config_error) => match from_subscription(trimmed.as_bytes(), &[], hwid.clone()) {
            Ok(loaded) => Ok(loaded),
            // A provider stub explains itself better than the JSON error the
            // native parser produced for the same body.
            Err(stub @ ConfigError::ProviderStub(_)) => Err(stub),
            Err(sub_error)
                if matches!(
                    config_error,
                    svwin_proto::config::ConfigError::MissingApiVersion
                ) =>
            {
                Err(sub_error)
            }
            // A share-link list is not JSON: the native parser only ever
            // reports a syntax error on its first line. When the subscription
            // pipeline also found nothing usable, the per-line reasons are the
            // useful answer.
            Err(sub_error) => match share_list_reason(trimmed) {
                Some(reason) if matches!(sub_error, ConfigError::Empty) => {
                    Err(ConfigError::Invalid(reason))
                }
                _ => Err(ConfigError::Invalid(config_error.to_string())),
            },
        },
    }
}

/// Loads the subscription saved in the client settings.
///
/// This is the "startup" and "refresh" entry point of the GUI: refresh is the
/// same call with the same settings.
///
/// # Errors
///
/// [`ConfigError::NoSavedSubscription`] when the settings hold no subscription,
/// plus every error of [`load`].
pub async fn load_saved(
    settings: &Settings,
    options: &LoadOptions,
) -> Result<LoadedConfig, ConfigError> {
    let source = settings
        .subscription_url
        .as_deref()
        .filter(|url| !url.trim().is_empty())
        .ok_or(ConfigError::NoSavedSubscription)?;
    load(source, options).await
}

/// A freshly fetched subscription: the parsed config plus the raw body and
/// headers, so the caller can refill the cache without a second fetch.
struct FreshSubscription {
    loaded: LoadedConfig,
    body: Vec<u8>,
    headers: Vec<(String, String)>,
}

/// Fetches `source` from the provider (through the protector proxy when one
/// is configured) and parses the body.
///
/// # Errors
///
/// [`ConfigError`] when the proxy, the fetch or the parse fails.
async fn load_subscription_fresh(
    source: &str,
    options: &LoadOptions,
    hwid: &Hwid,
) -> Result<FreshSubscription, ConfigError> {
    // reqwest cannot mark its sockets; route the download through a
    // loopback proxy whose outbound applies the daemon's protector so it
    // does not enter the system tunnel.
    let _proxy = match &options.protector {
        Some(protector) => {
            let outbound: Arc<dyn Outbound> = Arc::new(DirectOutbound::new(protector.clone()));
            let proxy = http_proxy::spawn(outbound)
                .await
                .map_err(ConfigError::Proxy)?;
            Some(proxy)
        }
        None => None,
    };
    let proxy = _proxy
        .as_ref()
        .map(|proxy| format!("http://{}", proxy.addr));
    let fetched = fetch_provider_subscription(source, options, hwid, proxy).await?;
    let body = fetched.fetched.body.clone();
    let headers = fetched.fetched.headers.clone();
    let mut loaded = from_subscription(&body, &headers, hwid.clone())?;
    loaded.hwid_policy = fetched.policy;
    loaded.subscription_user_agent = rememberable_agent(source, options, &fetched.fetched);
    Ok(FreshSubscription {
        loaded,
        body,
        headers,
    })
}

/// Refills the subscription cache from the provider on a detached task
/// (T228); failures are logged — the caller already runs on the cached body.
fn spawn_cache_refresh(
    source: &str,
    options: &LoadOptions,
    hwid: Hwid,
    cache: Arc<crate::subcache::SubscriptionCache>,
) {
    let source = source.to_owned();
    let options = options.clone();
    tokio::spawn(async move {
        match load_subscription_fresh(&source, &options, &hwid).await {
            Ok(fresh) => {
                cache.store(&source, &fresh.body, &fresh.headers);
                log::info!("subscription: cache refreshed in background");
            }
            Err(error) => {
                log::warn!("subscription: background refresh failed: {error}");
            }
        }
    });
}

/// Loads `source` from the subscription cache without any network access
/// (T228): the GUI startup path. Blocking (HWID resolution reads files) —
/// callers on an async runtime should use `spawn_blocking`.
///
/// `None` on every miss: no cache entry for this source, an HWID that does
/// not resolve, or a cached body that no longer parses. The caller then
/// falls back to [`load`].
pub fn load_from_cache(
    source: &str,
    options: &LoadOptions,
    cache: &crate::subcache::SubscriptionCache,
) -> Option<LoadedConfig> {
    let cached = cache.load(source)?;
    let hwid = resolve_hwid(options).ok()?;
    from_subscription(&cached.body, &cached.headers, hwid).ok()
}

/// Fetches `source` fresh, refills the cache (T228) and returns the parsed
/// configuration: the background-refresh half of the GUI startup path.
///
/// # Errors
///
/// [`ConfigError`] when the HWID, the fetch or the parse fails.
pub async fn refresh_subscription(
    source: &str,
    options: &LoadOptions,
    cache: &crate::subcache::SubscriptionCache,
) -> Result<LoadedConfig, ConfigError> {
    let hwid_options = options.clone();
    let hwid = tokio::task::spawn_blocking(move || resolve_hwid(&hwid_options))
        .await
        .map_err(|error| ConfigError::Invalid(error.to_string()))??;
    let fresh = load_subscription_fresh(source, options, &hwid).await?;
    cache.store(source, &fresh.body, &fresh.headers);
    Ok(fresh.loaded)
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
        })
}

/// Whether `source` is a subscription URL.
pub fn is_subscription_url(source: &str) -> bool {
    let lower = source.trim().to_ascii_lowercase();
    lower.starts_with("http://") || lower.starts_with("https://")
}

/// System machine id used by `Auto` HWID, if readable.
pub fn machine_id() -> Option<String> {
    MACHINE_ID_PATHS
        .iter()
        .find_map(|path| std::fs::read_to_string(path).ok())
        .map(|text| text.trim().to_owned())
        .filter(|text| !text.is_empty())
}

/// Reads a JSON document from a path, or returns the string itself.
///
/// A source that looks like a path but does not exist is reported as a file
/// error carrying that path, instead of being parsed as an inline document.
fn read_source_text(source: &str) -> Result<String, ConfigError> {
    let path = Path::new(source);
    if path.is_file() {
        // `is_file` is only a hint that this is a path rather than an inline
        // document: the read opens once and checks the type on the open
        // descriptor, so a path swapped for a FIFO cannot block it.
        return crate::settings::read_regular_file_following(path).map_err(|error| {
            ConfigError::File {
                path: source.to_owned(),
                source: error,
            }
        });
    }
    if looks_like_path(source) {
        return Err(ConfigError::File {
            path: display_source(source),
            source: std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "configuration file not found",
            ),
        });
    }
    Ok(source.to_owned())
}

/// The source string as an error may print it.
///
/// A filesystem path is shown verbatim (it is what the user must fix), but a
/// URL-like string is never a readable file and may carry a token in its
/// userinfo, path or query (T539): only `scheme://host` survives.
fn display_source(source: &str) -> String {
    if !source.contains("://") {
        return source.to_owned();
    }
    match url::Url::parse(source) {
        Ok(url) => match url.host_str() {
            Some(host) => format!("{}://{host}", url.scheme()),
            None => "[redacted source]".to_owned(),
        },
        Err(_) => "[redacted source]".to_owned(),
    }
}

/// Whether `source` is clearly a filesystem path rather than an inline body.
fn looks_like_path(source: &str) -> bool {
    let trimmed = source.trim();
    if trimmed.is_empty() || trimmed.starts_with('{') || trimmed.contains('\n') {
        return false;
    }
    if trimmed.starts_with('/')
        || trimmed.starts_with("./")
        || trimmed.starts_with("../")
        || trimmed.starts_with("~/")
    {
        return true;
    }
    matches!(
        Path::new(trimmed).extension().and_then(|ext| ext.to_str()),
        Some("json" | "yaml" | "yml" | "toml" | "txt")
    )
}

/// Whether `text` starts with a scheme `svwin-subscription` parses.
pub fn is_share_link(text: &str) -> bool {
    let Some((scheme, _)) = text.split_once("://") else {
        return false;
    };
    matches!(
        scheme.to_ascii_lowercase().as_str(),
        "vless" | "vmess" | "trojan" | "ss" | "anytls" | "hysteria2" | "hy2" | "tuic"
    )
}

/// How many per-line reasons of a failed share-link list are quoted; the rest
/// is summarized by count so a 1000-line list does not become a 1000-line error.
const MAX_SHARE_LINE_REASONS: usize = 3;

/// Why a share-link list produced no outbound, with file line numbers.
///
/// The native parser reads JSON only, so for a link list its error is a syntax
/// error at the first character and hides the real reason. This walks the same
/// lines as `svwin-subscription` (blank and `#` lines skipped) and quotes each
/// line's own failure. Only parser error text is used: a link carries a
/// UUID/password and must never be echoed back.
///
/// `None` when `text` is not a share-link list (a JSON document, an HTML page,
/// plain text): the caller then keeps the native error.
fn share_list_reason(text: &str) -> Option<String> {
    let lines: Vec<(usize, &str)> = text
        .lines()
        .enumerate()
        .map(|(index, line)| (index + 1, line.trim().trim_start_matches('\u{feff}')))
        .filter(|(_, line)| !line.is_empty() && !line.starts_with('#'))
        .collect();
    // Every line of a link list carries `://`; a JSON/HTML/YAML document does
    // not, or opens with a structural character, even when it embeds a URL.
    if lines.is_empty()
        || !lines.iter().all(|(_, line)| line.contains("://"))
        || lines.iter().any(|(_, line)| {
            line.starts_with('{') || line.starts_with('[') || line.starts_with('<')
        })
    {
        return None;
    }
    let mut reasons = Vec::new();
    let mut failed = 0usize;
    for (number, line) in &lines {
        let reason = match parse_share_line(line) {
            Ok(link) => match share_to_outbound(&link) {
                Ok(_) => continue,
                Err(error) => error.to_string(),
            },
            Err(error) => error.to_string(),
        };
        failed += 1;
        if reasons.len() < MAX_SHARE_LINE_REASONS {
            reasons.push(format!("line {number}: {reason}"));
        }
    }
    if failed == 0 {
        return None;
    }
    let mut message = format!(
        "share link list: no usable server ({failed}/{} lines failed): {}",
        lines.len(),
        reasons.join("; ")
    );
    if failed > MAX_SHARE_LINE_REASONS {
        message.push_str(&format!("; and {} more", failed - MAX_SHARE_LINE_REASONS));
    }
    Some(message)
}

/// Converts one share link, giving an untagged outbound a stable name.
fn outbound_from_share(line: &str) -> Result<OutboundConfig, ConfigError> {
    let link: ShareLink = parse_share_line(line)
        .map_err(|error| ConfigError::Invalid(format!("share link: {error}")))?;
    let name = link.name().map(str::to_owned);
    let mut outbound = share_to_outbound(&link)
        .map_err(|error| ConfigError::Invalid(format!("share link: {error}")))?;
    if outbound.tag().trim().is_empty() {
        set_tag(&mut outbound, name.unwrap_or_else(|| "server-1".to_owned()));
    }
    Ok(outbound)
}

/// Parses a subscription body with the shared pipeline.
fn from_subscription(
    body: &[u8],
    headers: &[(String, String)],
    hwid: Hwid,
) -> Result<LoadedConfig, ConfigError> {
    let identity = IdentityConfig {
        mode: HwidMode::Custom,
        custom_value: Some(hwid.as_str().to_owned()),
        preset_value: None,
    };
    let loaded = load_subscription(body, headers, &identity, None)?;
    if loaded.outbounds.is_empty() {
        return Err(ConfigError::Empty);
    }
    let mut warnings = loaded.warnings;
    let mut tags: Vec<String> = loaded
        .outbounds
        .iter()
        .map(|entry| entry.outbound.tag().to_owned())
        .collect();
    // A playlist profile routes to its own `direct`/`blackhole` outbounds,
    // which `playlist()` drops as plumbing. Their fixed tags exist in the
    // router whenever the embedder adds those outbounds, so map the rules onto
    // them instead of dropping the whole direct/block half of the policy.
    for control in ["direct", "block"] {
        if !tags.iter().any(|tag| tag == control) {
            tags.push(control.to_owned());
        }
    }
    let (dns, routing) = match &loaded.profile {
        Some(profile) => {
            let sections = profile_sections(profile, &tags);
            warnings.extend(sections.warnings);
            (sections.dns, sections.routing)
        }
        None => (DnsConfig::default(), RoutingConfig::default()),
    };
    let mut outbounds: Vec<OutboundConfig> = loaded
        .outbounds
        .into_iter()
        .map(|entry| entry.outbound)
        .collect();
    for (control, outbound) in [
        ("direct", OutboundConfig::Direct),
        ("block", OutboundConfig::Block),
    ] {
        if routing
            .rules
            .iter()
            .any(|rule| rule.outbound_tag == control)
            && !outbounds.iter().any(|known| known.tag() == control)
        {
            outbounds.push(outbound);
        }
    }
    Ok(LoadedConfig {
        outbounds,
        routing,
        dns,
        ipv6: true,
        pacing: svwin_transport::pacing::PacingMode::Auto,
        hwid,
        warnings,
        subscription_user_agent: None,
        hwid_policy: HwidSendSettings::default().resolve(None, None),
        meta: loaded.meta.clone(),
    })
}

/// A subscription response together with the HWID channel that produced it.
struct ProviderFetch {
    fetched: FetchedSubscription,
    policy: HwidSendPolicy,
}

/// Downloads a subscription with provider compatibility:
///
/// - `User-Agent`: the configured one, the remembered one for this host, or
///   our own followed by the popular-client fallbacks (handled inside
///   [`fetch_subscription_raw`]);
/// - HWID: the channel resolved from the URL meta and the settings; when the
///   response asks for Cookie mode and the request used `X-HWID`, the request
///   is repeated once with `Cookie` (some panels only announce the flag in the
///   response, so the retry is the only way to honor it).
async fn fetch_provider_subscription(
    source: &str,
    options: &LoadOptions,
    hwid: &Hwid,
    proxy: Option<String>,
) -> Result<ProviderFetch, ConfigError> {
    let host = url::Url::parse(source)
        .ok()
        .and_then(|url| url.host_str().map(str::to_ascii_lowercase));
    let url_meta = parse_url_meta(source);
    let policy = options.hwid_send.resolve(
        url_meta.subscription_send_hwid_enabled,
        url_meta.subscription_hwid_in_cookie_enable,
    );

    let mut fetch = SubFetchOptions {
        timeout: options.fetch_timeout,
        allow_http: options.allow_http,
        proxy,
        ..SubFetchOptions::default()
    };
    // An explicit choice is used verbatim; otherwise a remembered agent goes
    // first and our own agent stays as the first fallback, so a provider that
    // changes its whitelist recovers without manual action.
    match options
        .user_agent
        .as_deref()
        .map(str::trim)
        .filter(|agent| !agent.is_empty())
    {
        Some(agent) => {
            fetch.user_agent = agent.to_owned();
            fetch.user_agent_fallbacks.clear();
        }
        None => {
            if let Some(known) = host
                .as_deref()
                .and_then(|host| options.user_agents.get(host))
            {
                fetch.user_agent = known.clone();
                let mut fallbacks = vec![DEFAULT_USER_AGENT.to_owned()];
                fallbacks.extend(FALLBACK_USER_AGENTS.iter().map(|agent| (*agent).to_owned()));
                fetch.user_agent_fallbacks = fallbacks;
            }
        }
    }
    // Happ-compatible device headers go out with every attempt: some panels
    // answer a 302 or an empty body without them. X-HWID is emitted by the
    // Happ block itself (Happ's order); Cookie mode keeps its own header.
    let mode = policy.mode();
    let channel = hwid_channel(policy, hwid)?;
    if let Some(header) = &channel
        && mode != HwidChannelMode::Header
    {
        fetch.headers.push(header.clone());
    }
    fetch = fetch.with_happ_headers(HappHeaders {
        hwid: (mode == HwidChannelMode::Header).then_some(hwid.as_str()),
        device_os: options.device.device_os.as_deref(),
        os_version: options.device.os_version.as_deref(),
        device_model: options.device.device_model.as_deref(),
        app_version: Some(env!("CARGO_PKG_VERSION")),
    });

    let fetched = fetch_subscription_raw(source, &fetch).await?;
    // Response headers win over the URL meta for the flags of the next request.
    let response_meta = parse_meta(&fetched.headers);
    let effective = options.hwid_send.resolve(
        response_meta
            .subscription_send_hwid_enabled
            .or(url_meta.subscription_send_hwid_enabled),
        response_meta
            .subscription_hwid_in_cookie_enable
            .or(url_meta.subscription_hwid_in_cookie_enable),
    );
    if effective.cookie && !policy.cookie {
        let mut retry = fetch.clone();
        retry.headers.retain(|(name, _)| !is_hwid_header(name));
        if let Some(header) = hwid_channel(effective, hwid)? {
            retry.headers.push(header);
        }
        let retried = fetch_subscription_raw(source, &retry).await?;
        return Ok(ProviderFetch {
            fetched: retried,
            policy: effective,
        });
    }
    Ok(ProviderFetch {
        fetched,
        policy: effective,
    })
}

/// Whether `name` is one of the HWID channel headers.
fn is_hwid_header(name: &str) -> bool {
    ["x-hwid", "cookie"]
        .iter()
        .any(|header| name.eq_ignore_ascii_case(header))
}

/// Builds the single HWID header of `policy`, if any.
fn hwid_channel(
    policy: HwidSendPolicy,
    hwid: &Hwid,
) -> Result<Option<(String, String)>, ConfigError> {
    hwid_channel_header(hwid, policy.mode())
        .map_err(|error| ConfigError::Invalid(format!("identity: {error}")))
}

/// The `(host, agent)` pair worth storing in the settings.
///
/// Only a fallback agent that differs from the configured/own one is stored:
/// there is nothing to remember when the first attempt worked or when the user
/// chose the agent explicitly.
fn rememberable_agent(
    source: &str,
    options: &LoadOptions,
    fetched: &FetchedSubscription,
) -> Option<(String, String)> {
    let explicit = options
        .user_agent
        .as_deref()
        .map(str::trim)
        .is_some_and(|agent| !agent.is_empty());
    let agent = fetched.user_agent.as_deref()?;
    if explicit || agent == DEFAULT_USER_AGENT {
        return None;
    }
    let host = url::Url::parse(source)
        .ok()?
        .host_str()?
        .to_ascii_lowercase();
    Some((host, agent.to_owned()))
}

/// DNS and routing of a playlist's default profile.
struct ProfileSections {
    dns: DnsConfig,
    routing: RoutingConfig,
    warnings: Vec<String>,
}

/// Extracts `dns`/`routing` from the first playlist document.
///
/// A playlist profile is a complete Xray config whose routing rules point at
/// its own outbound tags (`proxy`, `direct`, ...). Our tags are
/// `<remarks>: <tag>` and plumbing outbounds (`freedom`, `blackhole`) are not
/// loaded at all, so the rules are remapped onto the loaded tags and the rest
/// is dropped with a warning: keeping an unknown tag would make `Router::new`
/// refuse the whole configuration.
fn profile_sections(profile: &serde_json::Value, tags: &[String]) -> ProfileSections {
    let mut warnings = Vec::new();
    let mut document = serde_json::Map::new();
    document.insert("api_version".to_owned(), serde_json::Value::from(1));
    let mut has_section = false;
    for key in ["dns", "routing"] {
        if let Some(section) = profile.get(key).filter(|value| !value.is_null()) {
            document.insert(key.to_owned(), section.clone());
            has_section = true;
        }
    }
    if !has_section {
        return ProfileSections {
            dns: DnsConfig::default(),
            routing: RoutingConfig::default(),
            warnings,
        };
    }
    let text = serde_json::Value::Object(document).to_string();
    let parsed = match parse_config(&text) {
        Ok(parsed) => parsed,
        Err(error) => {
            warnings.push(format!("playlist profile: dns/routing skipped ({error})"));
            return ProfileSections {
                dns: DnsConfig::default(),
                routing: RoutingConfig::default(),
                warnings,
            };
        }
    };
    let mut routing = parsed.config.routing;
    let remarks = profile
        .get("remarks")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default();
    let before = routing.rules.len();
    routing.rules.retain_mut(
        |rule| match map_profile_tag(&rule.outbound_tag, remarks, tags) {
            Some(tag) => {
                rule.outbound_tag = tag;
                true
            }
            None => false,
        },
    );
    if routing.rules.len() < before {
        warnings.push(format!(
            "playlist profile: {} routing rules dropped (they reference outbounds this build does not load)",
            before - routing.rules.len()
        ));
    }
    warnings.extend(parsed.warnings);
    ProfileSections {
        dns: parsed.config.dns,
        routing,
        warnings,
    }
}

/// Maps a playlist routing tag onto a loaded outbound tag.
fn map_profile_tag(tag: &str, remarks: &str, tags: &[String]) -> Option<String> {
    if !remarks.is_empty() {
        let prefixed = format!("{remarks}: {tag}");
        if tags.iter().any(|known| known == &prefixed) {
            return Some(prefixed);
        }
    }
    if tags.iter().any(|known| known == tag) {
        return Some(tag.to_owned());
    }
    let suffix = format!(": {tag}");
    tags.iter().find(|known| known.ends_with(&suffix)).cloned()
}

/// Wraps a parsed `config-v1` document.
fn from_config(config: Config, warnings: Vec<String>, hwid: Hwid) -> LoadedConfig {
    LoadedConfig {
        outbounds: config.outbounds,
        routing: config.routing,
        dns: config.dns,
        ipv6: config.ipv6,
        // Both enums spell the same three values; the transport one owns
        // the runtime behaviour.
        pacing: config
            .pacing
            .as_str()
            .parse()
            .unwrap_or(svwin_transport::pacing::PacingMode::Auto),
        hwid,
        warnings,
        subscription_user_agent: None,
        hwid_policy: HwidSendSettings::default().resolve(None, None),
        meta: MetaParams::default(),
    }
}

/// Resolves the HWID: `--hwid`, then `--hwid-file`, then the machine id.
///
/// # Errors
///
/// [`ConfigError::File`] when the HWID file cannot be read and
/// [`ConfigError::Identity`] when no value is available at all.
pub fn resolve_hwid(options: &LoadOptions) -> Result<Hwid, ConfigError> {
    if let Some(value) = options
        .hwid
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        return resolve_custom(value);
    }
    if let Some(path) = &options.hwid_file {
        // A user-supplied path may be a symlink, but the type is decided on
        // the open descriptor: read_to_string on a FIFO blocks forever.
        let text = crate::settings::read_regular_file_following(path).map_err(|error| {
            ConfigError::File {
                path: path.display().to_string(),
                source: error,
            }
        })?;
        let value = text.trim();
        if value.is_empty() {
            return Err(ConfigError::Identity(
                svwin_identity::IdentityError::MissingCustomValue,
            ));
        }
        return resolve_custom(value);
    }
    let machine_id = machine_id();
    let identity = IdentityConfig {
        mode: HwidMode::Auto,
        custom_value: None,
        preset_value: None,
    };
    Ok(svwin_identity::resolve(&identity, machine_id.as_deref())?)
}

/// Resolves a verbatim HWID value through the identity crate.
fn resolve_custom(value: &str) -> Result<Hwid, ConfigError> {
    let identity = IdentityConfig {
        mode: HwidMode::Custom,
        custom_value: Some(value.to_owned()),
        preset_value: None,
    };
    Ok(svwin_identity::resolve(&identity, None)?)
}

/// Moves the server named `tag` to the front (it becomes the default route).
///
/// # Errors
///
/// [`ConfigError::UnknownServer`] when no outbound carries that tag.
pub fn select_by_tag(outbounds: &mut Vec<OutboundConfig>, tag: &str) -> Result<(), ConfigError> {
    let index = outbounds
        .iter()
        .position(|outbound| outbound.tag().eq_ignore_ascii_case(tag))
        .ok_or_else(|| ConfigError::UnknownServer {
            tag: tag.to_owned(),
            available: tags(outbounds),
        })?;
    let chosen = outbounds.remove(index);
    outbounds.insert(0, chosen);
    Ok(())
}

/// Latency-probes every proxy outbound and moves the fastest to the front.
///
/// Returns the tag and latency of the winner. Servers that cannot be built or
/// do not answer within `timeout` are skipped.
///
/// # Errors
///
/// [`ConfigError::NoReachableServer`] when every probe failed.
pub async fn select_by_ping(
    outbounds: &mut Vec<OutboundConfig>,
    timeout: Duration,
    protector: SharedProtector,
) -> Result<(String, Duration), ConfigError> {
    let factory = OutboundFactory::new(protector);
    let mut best: Option<(usize, Duration)> = None;
    for (index, config) in outbounds.iter().enumerate() {
        if matches!(config, OutboundConfig::Direct | OutboundConfig::Block) {
            continue;
        }
        let Ok(outbound) = factory.build(config) else {
            continue;
        };
        match ping_outbound(&outbound, probe_target(), timeout).await {
            Ok(latency) if best.is_none_or(|(_, best)| latency < best) => {
                best = Some((index, latency));
            }
            Ok(_) => {}
            Err(_) => {}
        }
    }
    let Some((index, latency)) = best else {
        return Err(ConfigError::NoReachableServer);
    };
    let chosen = outbounds.remove(index);
    let tag = chosen.tag().to_owned();
    outbounds.insert(0, chosen);
    Ok((tag, latency))
}

/// How many bandit-ranked servers [`select_by_bandit`] probes once warm.
pub const BANDIT_TOP_CANDIDATES: usize = 3;

/// How many of the best-pinging candidates get a throughput measurement.
///
/// The speed probe downloads real bytes, so only the servers that could
/// actually win by speed are measured; the rest keep the ping ranking.
pub const BANDIT_SPEED_CANDIDATES: usize = 3;

/// How many ping probes run at once.
///
/// A cold selector probes every server; serial probes cost one full timeout
/// per dead server (5 s each), which a 39-server subscription turns into
/// minutes. Four in flight keeps the worst case bounded without flooding a
/// mobile link or skewing the latencies with scheduler contention.
pub const BANDIT_PING_CONCURRENCY: usize = 4;

/// Download size of one selection speed probe (256 KiB): enough for several
/// TCP windows on a fast path, small enough that a startup selection does not
/// burn a user's mobile traffic.
pub const BANDIT_SPEED_BYTES: usize = 256 * 1024;

/// Deadline of one selection speed probe.
pub const BANDIT_SPEED_TIMEOUT: Duration = Duration::from_secs(5);

/// Total time the speed phase may spend probing.
///
/// Three probes at their own timeout would stall a startup for 15 s when the
/// servers are slow; the phase budget bounds that tail while the first
/// (best-pinging) candidates keep the full per-probe timeout.
pub const BANDIT_SPEED_BUDGET: Duration = Duration::from_secs(8);

/// How long a measured speed is reused for the same server.
///
/// A reconnect within the TTL costs no download: the previous measurement
/// ranks the candidates and the ping stays fresh. Same lifetime as the ping
/// cache, so both measurements age together.
pub const BANDIT_SPEED_TTL: Duration = Duration::from_secs(300);

/// Relative gap under which two measured speeds are a tie.
///
/// Within the gap the ping ranking decides: a 3% faster burst is noise, while
/// a clearly faster server wins even when its ping is worse (T182: 32 Mbit/s
/// at 249 ms versus 9.4 Mbit/s at 190 ms).
pub const BANDIT_SPEED_TIE_FRACTION: f64 = 0.10;

/// Measures the candidates of the auto selector.
///
/// Separated from the network so the selection policy (speed over ping, tie
/// by latency, failures fed back to the bandit) is testable without dialing.
pub trait ServerProbe: Send + Sync {
    /// Latency of one built outbound: the time to a `generate_204` answer.
    fn ping<'a>(
        &'a self,
        tag: &'a str,
        outbound: &'a dyn Outbound,
        timeout: Duration,
    ) -> Pin<Box<dyn Future<Output = Result<Duration, PingError>> + Send + 'a>>;

    /// Download throughput in Mbit/s of one built outbound, `None` when the
    /// measurement failed (the ping ranking then stands).
    fn speed<'a>(
        &'a self,
        tag: &'a str,
        outbound: &'a dyn Outbound,
        timeout: Duration,
    ) -> Pin<Box<dyn Future<Output = Option<f64>> + Send + 'a>>;
}

/// [`ServerProbe`] over the real network: gstatic latency, Cloudflare
/// throughput.
#[derive(Debug, Clone, Copy, Default)]
pub struct NetworkProbe;

impl ServerProbe for NetworkProbe {
    fn ping<'a>(
        &'a self,
        _tag: &'a str,
        outbound: &'a dyn Outbound,
        timeout: Duration,
    ) -> Pin<Box<dyn Future<Output = Result<Duration, PingError>> + Send + 'a>> {
        Box::pin(ping_outbound(outbound, probe_target(), timeout))
    }

    fn speed<'a>(
        &'a self,
        _tag: &'a str,
        outbound: &'a dyn Outbound,
        timeout: Duration,
    ) -> Pin<Box<dyn Future<Output = Option<f64>> + Send + 'a>> {
        Box::pin(async move {
            svwin_core::speed::speed_probe(outbound, BANDIT_SPEED_BYTES, timeout)
                .await
                .ok()
        })
    }
}

/// One server that answered the ping probe.
#[derive(Debug, Clone)]
struct Candidate {
    index: usize,
    tag: String,
    latency: Duration,
    mbps: Option<f64>,
}

/// Winner of a selection: a measured speed beats a better ping, speeds within
/// [`BANDIT_SPEED_TIE_FRACTION`] are tied and the smallest latency wins.
///
/// Only servers with a measured (or cached) speed compete on speed; a server
/// whose speed probe failed keeps its latency but cannot win against a
/// measured one, because an unknown speed is not a fast speed. When no
/// candidate has a speed at all, the smallest latency wins.
fn pick_candidate(answered: &[Candidate]) -> Option<&Candidate> {
    // A speed is usable only when it is a real measurement. `remember_speed`
    // is a public API taking any f64, and a NaN would win `max_by(total_cmp)`
    // and then fail every `>= threshold` comparison, returning None from a
    // non-empty list - the caller's expect would panic.
    let measured: Vec<&Candidate> = answered
        .iter()
        .filter(|candidate| {
            candidate
                .mbps
                .is_some_and(|mbps| mbps.is_finite() && mbps >= 0.0)
        })
        .collect();
    if let Some(best) = measured
        .iter()
        .filter_map(|candidate| candidate.mbps)
        .max_by(f64::total_cmp)
    {
        let threshold = best * (1.0 - BANDIT_SPEED_TIE_FRACTION);
        return measured
            .into_iter()
            .filter(|candidate| candidate.mbps.unwrap_or(0.0) >= threshold)
            .min_by(|left, right| {
                left.latency
                    .cmp(&right.latency)
                    .then_with(|| left.index.cmp(&right.index))
            });
    }
    answered.iter().min_by(|left, right| {
        left.latency
            .cmp(&right.latency)
            .then_with(|| left.index.cmp(&right.index))
    })
}

/// Result of [`select_by_bandit`].
#[derive(Debug, Clone, PartialEq)]
pub struct BanditSelection {
    /// Tag of the fastest probed server (now first in the list).
    pub tag: String,
    /// Its measured latency.
    pub latency: Duration,
    /// Its measured download speed, `None` when no speed probe ran or all
    /// of them failed.
    pub mbps: Option<f64>,
    /// Servers probed this run.
    pub probed: usize,
    /// Speed probes that really ran (cache misses within the budget).
    pub speed_probes: usize,
    /// Candidates whose speed came from the TTL cache instead of a probe.
    pub cached_speeds: usize,
    /// Whether the candidates came from the bandit (warm) instead of the
    /// whole list (cold start).
    pub from_bandit: bool,
}

/// The servers [`select_by_bandit`] probes: every tag on a cold start,
/// else the bandit's best `top` tags in sampled order.
///
/// A server that is cooling down after a live failure (T434) is skipped
/// while any other server is available; when all of them are cooling, the
/// soonest-expiring one is still returned - the selector never has zero
/// candidates.
///
/// The boolean is `true` when the order came from the bandit.
pub fn bandit_probe_order(
    bandit: &mut ServerBandit,
    tags: &[String],
    top: usize,
) -> (Vec<String>, bool) {
    bandit_probe_order_at(bandit, tags, top, now_secs())
}

/// [`bandit_probe_order`] with an explicit clock (deterministic tests).
pub fn bandit_probe_order_at(
    bandit: &mut ServerBandit,
    tags: &[String],
    top: usize,
    now: u64,
) -> (Vec<String>, bool) {
    if bandit.is_cold(tags) {
        return (tags.to_vec(), false);
    }
    (bandit.available_top(tags, top.max(1), now), true)
}

/// Bandit-aware [`select_by_ping`]: probes only the bandit's top candidates
/// once it has enough evidence, records every outcome, and moves the fastest
/// probed server to the front.
///
/// A cold selector (first runs, a new subscription) probes every server,
/// exactly like [`select_by_ping`], so the first decision stays the current
/// ping ranking and it teaches the bandit. Later runs spend at most `top`
/// probes. Failures are fed back as failed attempts.
///
/// # Errors
///
/// [`ConfigError::NoReachableServer`] when every probe failed.
pub async fn select_by_bandit(
    outbounds: &mut Vec<OutboundConfig>,
    timeout: Duration,
    protector: SharedProtector,
    bandit: &mut ServerBandit,
    top: usize,
) -> Result<BanditSelection, ConfigError> {
    select_by_bandit_with(
        outbounds,
        timeout,
        protector,
        bandit,
        top,
        Arc::new(NetworkProbe),
    )
    .await
}

/// [`select_by_bandit`] with an explicit [`ServerProbe`]: the policy half,
/// testable without the network.
///
/// The ping phase runs at most [`BANDIT_PING_CONCURRENCY`] probes at once and
/// the best-pinging candidates get one throughput measurement each (at most
/// [`BANDIT_SPEED_CANDIDATES`], within [`BANDIT_SPEED_BUDGET`], reusing a
/// measurement younger than [`BANDIT_SPEED_TTL`] and stopping once a speed
/// reaches the reward model's reference). The measured speed decides, a tie
/// inside [`BANDIT_SPEED_TIE_FRACTION`] goes to the lower latency. Every
/// answered server is fed into the bandit once, with its speed when measured
/// and its latency always; failures are fed as failed attempts. The posterior
/// thus learns speed and stability, while the current choice never waits for
/// it.
pub async fn select_by_bandit_with(
    outbounds: &mut Vec<OutboundConfig>,
    timeout: Duration,
    protector: SharedProtector,
    bandit: &mut ServerBandit,
    top: usize,
    probe: Arc<dyn ServerProbe>,
) -> Result<BanditSelection, ConfigError> {
    let factory = OutboundFactory::new(protector);
    let proxies: Vec<(usize, String)> = outbounds
        .iter()
        .enumerate()
        .filter(|(_, config)| !matches!(config, OutboundConfig::Direct | OutboundConfig::Block))
        .map(|(index, config)| (index, config.tag().to_owned()))
        .collect();
    if proxies.is_empty() {
        return Err(ConfigError::NoReachableServer);
    }
    let tags: Vec<String> = proxies.iter().map(|(_, tag)| tag.clone()).collect();
    let (order, from_bandit) = bandit_probe_order(bandit, &tags, top);
    let index_of: BTreeMap<&str, usize> = proxies
        .iter()
        .map(|(index, tag)| (tag.as_str(), *index))
        .collect();
    let candidates: Vec<(usize, String)> = order
        .into_iter()
        .filter_map(|tag| index_of.get(tag.as_str()).map(|index| (*index, tag)))
        .collect();

    // Ping phase: bounded concurrency (a cold start probes every server),
    // successes collected per candidate, failures fed to the bandit.
    let mut latencies: Vec<Option<Duration>> = vec![None; candidates.len()];
    let mut tasks: JoinSet<(usize, Option<Duration>)> = JoinSet::new();
    let mut next = 0usize;
    loop {
        while tasks.len() < BANDIT_PING_CONCURRENCY && next < candidates.len() {
            let position = next;
            let (index, tag) = candidates[position].clone();
            let factory = factory.clone();
            let probe = Arc::clone(&probe);
            let config = outbounds[index].clone();
            tasks.spawn(async move {
                let latency = match factory.build(&config) {
                    Ok(outbound) => probe.ping(&tag, &outbound, timeout).await.ok(),
                    Err(_) => None,
                };
                (position, latency)
            });
            next += 1;
        }
        let Some(joined) = tasks.join_next().await else {
            break;
        };
        match joined {
            Ok((position, latency)) => latencies[position] = latency,
            Err(error) => log::warn!("auto-select: ping task failed: {error}"),
        }
    }
    let mut probed = candidates.len();
    let mut answered: Vec<Candidate> = Vec::new();
    let now = now_secs();
    for (position, (index, tag)) in candidates.iter().enumerate() {
        match latencies[position] {
            Some(latency) => answered.push(Candidate {
                index: *index,
                tag: tag.clone(),
                latency,
                mbps: None,
            }),
            // A probe that did not answer is a live failure: the posterior
            // drops and the arm cools down instead of being probed again on
            // the next selection.
            None => bandit.record_live_failure(tag, FailureClass::Server, now),
        }
    }
    // The bandit may have ranked three dead servers first; never turn that
    // into "no server is reachable" while the rest of the list is untried.
    // The fallback probes the remaining servers in list order until one
    // answers, and the failures teach the bandit to avoid them.
    if answered.is_empty() && from_bandit {
        for (index, tag) in &proxies {
            if candidates.iter().any(|(known, _)| known == index) {
                continue;
            }
            probed += 1;
            let Ok(outbound) = factory.build(&outbounds[*index]) else {
                bandit.record_live_failure(tag, FailureClass::Server, now);
                continue;
            };
            match probe.ping(tag, &outbound, timeout).await {
                Ok(latency) => {
                    answered.push(Candidate {
                        index: *index,
                        tag: tag.clone(),
                        latency,
                        mbps: None,
                    });
                    break;
                }
                Err(_) => bandit.record_live_failure(tag, FailureClass::Server, now),
            }
        }
    }
    if answered.is_empty() {
        return Err(ConfigError::NoReachableServer);
    }

    // Speed phase: the best-pinging candidates only, in order, with a TTL
    // cache, a total budget and an early stop at the reward model's
    // reference speed (above it the speed term of the reward saturates).
    answered.sort_by(|left, right| {
        left.latency
            .cmp(&right.latency)
            .then_with(|| left.index.cmp(&right.index))
    });
    let early_stop = bandit.config().speed_reference_mbps;
    let mut remaining = BANDIT_SPEED_BUDGET;
    let mut speed_probes = 0usize;
    let mut cached_speeds = 0usize;
    for candidate in answered.iter_mut().take(BANDIT_SPEED_CANDIDATES) {
        if let Some(mbps) = bandit.cached_speed(&candidate.tag, now, BANDIT_SPEED_TTL) {
            candidate.mbps = Some(mbps);
            cached_speeds += 1;
        } else if !remaining.is_zero() {
            let Ok(outbound) = factory.build(&outbounds[candidate.index]) else {
                continue;
            };
            let started = Instant::now();
            candidate.mbps = probe
                .speed(
                    &candidate.tag,
                    &outbound,
                    BANDIT_SPEED_TIMEOUT.min(remaining),
                )
                .await
                .filter(|mbps| mbps.is_finite() && *mbps >= 0.0);
            remaining = remaining.saturating_sub(started.elapsed());
            speed_probes += 1;
            if let Some(mbps) = candidate.mbps {
                bandit.remember_speed(&candidate.tag, mbps, now);
            }
        }
        if candidate.mbps.is_some_and(|mbps| mbps >= early_stop) {
            break;
        }
    }
    // One outcome per answered server: the fresh speed (when measured) and
    // latency train the posterior that orders the candidates next time; an
    // answer also proves a previous cooldown stale.
    for candidate in &answered {
        bandit.clear_cooldown(&candidate.tag);
        bandit.record(
            &candidate.tag,
            BanditOutcome::Success {
                mbps: candidate.mbps,
                rtt_ms: Some(candidate.latency.as_secs_f64() * 1000.0),
            },
        );
    }

    let winner = pick_candidate(&answered).expect("answered is not empty");
    let (index, tag, latency, mbps) = (
        winner.index,
        winner.tag.clone(),
        winner.latency,
        winner.mbps,
    );
    log::info!(
        "auto-select: {probed} ping, {speed_probes} speed ({cached_speeds} cached), \
         winner {tag} at {} ms{}",
        latency.as_millis().max(1),
        mbps.map(|mbps| format!(", {mbps:.1} Mbit/s"))
            .unwrap_or_default()
    );
    let chosen = outbounds.remove(index);
    outbounds.insert(0, chosen);
    Ok(BanditSelection {
        tag,
        latency,
        mbps,
        probed,
        speed_probes,
        cached_speeds,
        from_bandit,
    })
}

/// Unix time in seconds (the speed cache clock).
fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// Comma-separated tags of `outbounds`, for error messages.
fn tags(outbounds: &[OutboundConfig]) -> String {
    if outbounds.is_empty() {
        return "none".to_owned();
    }
    outbounds
        .iter()
        .map(OutboundConfig::tag)
        .collect::<Vec<_>>()
        .join(", ")
}

fn set_tag(outbound: &mut OutboundConfig, tag: String) {
    match outbound {
        OutboundConfig::Vless { base, .. }
        | OutboundConfig::Vmess { base, .. }
        | OutboundConfig::Trojan { base, .. }
        | OutboundConfig::AnyTls { base, .. }
        | OutboundConfig::Naive { base, .. } => base.tag = tag,
        OutboundConfig::Shadowsocks { tag: value, .. }
        | OutboundConfig::WireGuard { tag: value, .. }
        | OutboundConfig::Tuic { tag: value, .. } => *value = tag,
        OutboundConfig::Direct | OutboundConfig::Block => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VLESS: &str = "vless://b831381d-6324-4d53-ad4f-8cda48b30811@127.0.0.1:443?\
                         encryption=none&security=tls&sni=example.com#Server%20A";
    const CONFIG: &str = r#"{"api_version":1,"outbounds":[
        {"tag":"a","protocol":"vless","settings":{"vnext":[{"address":"127.0.0.1","port":443,
          "users":[{"id":"b831381d-6324-4d53-ad4f-8cda48b30811"}]}]}},
        {"tag":"b","protocol":"freedom"}]}"#;

    fn options(hwid: &str) -> LoadOptions {
        LoadOptions {
            hwid: Some(hwid.to_owned()),
            ..LoadOptions::default()
        }
    }

    #[tokio::test]
    async fn loads_share_link() {
        let loaded = load(VLESS, &options("test-hwid")).await.expect("load");
        assert_eq!(loaded.outbounds.len(), 1);
        assert_eq!(loaded.hwid.as_str(), "test-hwid");
        assert!(!loaded.outbounds[0].tag().is_empty());
    }

    #[tokio::test]
    async fn loads_config_json() {
        let loaded = load(CONFIG, &options("test-hwid")).await.expect("load");
        // The fixture keeps its own freedom outbound, so the loaded list has
        // one server plus that plumbing entry.
        assert_eq!(loaded.outbounds.len(), 2);
        assert_eq!(loaded.outbounds[0].tag(), "a");
    }

    #[tokio::test]
    async fn loads_subscription_link_list() {
        let body = format!("{VLESS}\n");
        let loaded = load(&body, &options("test-hwid")).await.expect("load");
        assert_eq!(loaded.outbounds.len(), 1);
    }

    #[tokio::test]
    async fn selects_server_by_tag() {
        let mut outbounds = parse_config(CONFIG).expect("config").config.outbounds;
        select_by_tag(&mut outbounds, "direct").expect("select");
        assert_eq!(outbounds[0].tag(), "direct");
        let error = select_by_tag(&mut outbounds, "missing").expect_err("unknown");
        assert!(error.to_string().contains("direct, a"), "{error}");
    }

    #[test]
    fn bandit_probes_everything_cold_and_the_top_three_warm() {
        let tags: Vec<String> = ["a", "b", "c", "d", "e"]
            .iter()
            .map(|tag| (*tag).to_owned())
            .collect();
        let mut bandit = ServerBandit::new(5);

        let (order, from_bandit) = bandit_probe_order(&mut bandit, &tags, 3);
        assert_eq!(order, tags, "cold start keeps the current full ranking");
        assert!(!from_bandit);

        for _ in 0..2 {
            for tag in &tags {
                bandit.record(tag, BanditOutcome::Failure);
            }
        }
        let (order, from_bandit) = bandit_probe_order(&mut bandit, &tags, 3);
        assert!(from_bandit, "ten outcomes warm the selector");
        assert_eq!(order.len(), 3);
        assert!(order.iter().all(|tag| tags.contains(tag)));
        assert_eq!(
            order.len(),
            order
                .iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len()
        );
    }

    #[test]
    fn a_cooling_server_is_not_probed_while_another_is_available() {
        let tags: Vec<String> = ["a", "b"].iter().map(|tag| (*tag).to_owned()).collect();
        let config = svwin_core::bandit::BanditConfig {
            exploration: 0.0,
            ..Default::default()
        };
        let mut bandit = ServerBandit::with_config(5, config);
        for _ in 0..30 {
            bandit.record(
                "a",
                BanditOutcome::Success {
                    mbps: Some(50.0),
                    rtt_ms: Some(10.0),
                },
            );
            bandit.record("b", BanditOutcome::Failure);
        }
        // "a" is clearly the best, then fails live: it must cool down.
        bandit.record_live_failure("a", svwin_core::bandit::FailureClass::Server, 1_000);
        let (order, from_bandit) = bandit_probe_order_at(&mut bandit, &tags, 1, 1_000);
        assert!(from_bandit);
        assert_eq!(order, ["b"], "the cooling best server waits");
        // After the TTL it is retried, not banned.
        let (order, _) = bandit_probe_order_at(&mut bandit, &tags, 1, 1_060);
        assert_eq!(order, ["a"]);
    }

    // -- T404: speed-aware selection, without the network -------------------

    /// Probe answering from fixed per-tag tables.
    #[derive(Default)]
    struct FakeProbe {
        ping: std::collections::BTreeMap<String, Duration>,
        speed: std::collections::BTreeMap<String, f64>,
        speed_calls: std::sync::atomic::AtomicUsize,
    }

    impl ServerProbe for FakeProbe {
        fn ping<'a>(
            &'a self,
            tag: &'a str,
            _outbound: &'a dyn Outbound,
            _timeout: Duration,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<Duration, PingError>> + Send + 'a>,
        > {
            let answer = self.ping.get(tag).copied().ok_or(PingError::Timeout);
            Box::pin(async move { answer })
        }

        fn speed<'a>(
            &'a self,
            tag: &'a str,
            _outbound: &'a dyn Outbound,
            _timeout: Duration,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Option<f64>> + Send + 'a>> {
            self.speed_calls
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let answer = self.speed.get(tag).copied();
            Box::pin(async move { answer })
        }
    }

    /// Probe whose ping futures wait for a barrier: proves the ping phase
    /// really runs [`BANDIT_PING_CONCURRENCY`] probes at once.
    struct BarrierProbe {
        barrier: Arc<tokio::sync::Barrier>,
        active: std::sync::atomic::AtomicUsize,
        peak: std::sync::atomic::AtomicUsize,
    }

    impl ServerProbe for BarrierProbe {
        fn ping<'a>(
            &'a self,
            _tag: &'a str,
            _outbound: &'a dyn Outbound,
            _timeout: Duration,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<Duration, PingError>> + Send + 'a>,
        > {
            use std::sync::atomic::Ordering;
            Box::pin(async move {
                let active = self.active.fetch_add(1, Ordering::SeqCst) + 1;
                self.peak.fetch_max(active, Ordering::SeqCst);
                self.barrier.wait().await;
                self.active.fetch_sub(1, Ordering::SeqCst);
                Ok(millis(1))
            })
        }

        fn speed<'a>(
            &'a self,
            _tag: &'a str,
            _outbound: &'a dyn Outbound,
            _timeout: Duration,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Option<f64>> + Send + 'a>> {
            Box::pin(async { None })
        }
    }

    /// Three plain VLESS servers `a`, `b`, `c`.
    fn three_servers() -> Vec<OutboundConfig> {
        let body = format!(
            r#"{{"api_version":1,"outbounds":[{},{},{}]}}"#,
            vless_outbound("a", 443),
            vless_outbound("b", 444),
            vless_outbound("c", 445)
        );
        parse_config(&body).expect("config").config.outbounds
    }

    fn millis(ms: u64) -> Duration {
        Duration::from_millis(ms)
    }

    fn protector() -> SharedProtector {
        Arc::new(svwin_core::outbound::NoopProtector)
    }

    #[tokio::test]
    async fn selection_prefers_a_measured_speed_over_a_better_ping() {
        let mut outbounds = three_servers();
        let mut bandit = ServerBandit::new(7);
        let probe = FakeProbe {
            ping: [
                ("a".to_owned(), millis(10)),
                ("b".to_owned(), millis(30)),
                ("c".to_owned(), millis(20)),
            ]
            .into(),
            speed: [
                ("a".to_owned(), 5.0),
                ("b".to_owned(), 50.0),
                ("c".to_owned(), 10.0),
            ]
            .into(),
            ..Default::default()
        };
        let selection = select_by_bandit_with(
            &mut outbounds,
            Duration::from_secs(1),
            protector(),
            &mut bandit,
            3,
            Arc::new(probe),
        )
        .await
        .expect("selection");
        assert_eq!(selection.tag, "b", "50 Mbit/s beats a 10 ms ping");
        assert_eq!(selection.mbps, Some(50.0));
        assert_eq!(outbounds[0].tag(), "b", "the winner becomes the default");
        assert_eq!(selection.probed, 3);
        assert!(!selection.from_bandit, "cold start probes everything");
    }

    #[tokio::test]
    async fn selection_ties_close_speeds_by_ping() {
        let mut outbounds = three_servers();
        let mut bandit = ServerBandit::new(7);
        let probe = FakeProbe {
            ping: [
                ("a".to_owned(), millis(10)),
                ("b".to_owned(), millis(30)),
                ("c".to_owned(), millis(20)),
            ]
            .into(),
            // a and b are within 10%: the lower ping decides; c is far slower.
            // All below the reward reference, so every candidate is measured.
            speed: [
                ("a".to_owned(), 40.0),
                ("b".to_owned(), 38.0),
                ("c".to_owned(), 20.0),
            ]
            .into(),
            ..Default::default()
        };
        let selection = select_by_bandit_with(
            &mut outbounds,
            Duration::from_secs(1),
            protector(),
            &mut bandit,
            3,
            Arc::new(probe),
        )
        .await
        .expect("selection");
        assert_eq!(selection.tag, "a", "95 vs 100 is a tie, 10 ms wins");
    }

    #[tokio::test]
    async fn selection_falls_back_to_ping_when_every_speed_fails() {
        let mut outbounds = three_servers();
        let mut bandit = ServerBandit::new(7);
        let probe = FakeProbe {
            ping: [
                ("a".to_owned(), millis(40)),
                ("b".to_owned(), millis(30)),
                ("c".to_owned(), millis(20)),
            ]
            .into(),
            speed: Default::default(),
            ..Default::default()
        };
        let selection = select_by_bandit_with(
            &mut outbounds,
            Duration::from_secs(1),
            protector(),
            &mut bandit,
            3,
            Arc::new(probe),
        )
        .await
        .expect("selection");
        assert_eq!(selection.tag, "c");
        assert_eq!(selection.mbps, None);
    }

    #[tokio::test]
    async fn selection_feeds_speed_and_failures_into_the_bandit() {
        let mut outbounds = three_servers();
        let mut bandit = ServerBandit::new(7);
        let probe = FakeProbe {
            ping: [
                ("a".to_owned(), millis(10)),
                ("b".to_owned(), millis(20)),
                // c does not answer: a failed attempt.
            ]
            .into(),
            speed: [("a".to_owned(), 2.0), ("b".to_owned(), 60.0)].into(),
            ..Default::default()
        };
        select_by_bandit_with(
            &mut outbounds,
            Duration::from_secs(1),
            protector(),
            &mut bandit,
            3,
            Arc::new(probe),
        )
        .await
        .expect("selection");
        let fast = bandit.arm("b").expect("b arm");
        let slow = bandit.arm("a").expect("a arm");
        assert!(
            fast.mean() > slow.mean(),
            "speed must move the posterior: b {} vs a {}",
            fast.mean(),
            slow.mean()
        );
        assert_eq!(bandit.arm("c").expect("c arm").failures(), 1);
    }

    #[tokio::test]
    async fn a_failed_candidate_cools_down_for_the_next_selection() {
        let mut outbounds = three_servers();
        let mut bandit = ServerBandit::new(7);
        let probe = FakeProbe {
            ping: [
                ("a".to_owned(), millis(10)),
                ("b".to_owned(), millis(20)),
                // c does not answer.
            ]
            .into(),
            speed: [("a".to_owned(), 5.0), ("b".to_owned(), 6.0)].into(),
            ..Default::default()
        };
        select_by_bandit_with(
            &mut outbounds,
            Duration::from_secs(1),
            protector(),
            &mut bandit,
            3,
            Arc::new(probe),
        )
        .await
        .expect("selection");
        let now = now_secs();
        assert!(bandit.suspect("c", now), "a dead candidate must cool down");
        assert_eq!(bandit.cooldown_remaining("c", now), 60);
        assert!(!bandit.suspect("a", now), "an answered one is clear");
    }

    #[tokio::test]
    async fn selection_reuses_a_fresh_speed_instead_of_probing_again() {
        use std::sync::atomic::Ordering;

        let mut outbounds = three_servers();
        let mut bandit = ServerBandit::new(7);
        let now = now_secs();
        for (tag, mbps) in [("a", 40.0), ("b", 30.0), ("c", 20.0)] {
            bandit.remember_speed(tag, mbps, now);
        }
        let probe = Arc::new(FakeProbe {
            ping: [
                ("a".to_owned(), millis(10)),
                ("b".to_owned(), millis(30)),
                ("c".to_owned(), millis(20)),
            ]
            .into(),
            // Would reorder the pick if it were used: the cache must win.
            speed: [
                ("a".to_owned(), 1.0),
                ("b".to_owned(), 90.0),
                ("c".to_owned(), 80.0),
            ]
            .into(),
            ..Default::default()
        });
        let selection = select_by_bandit_with(
            &mut outbounds,
            Duration::from_secs(1),
            protector(),
            &mut bandit,
            3,
            Arc::clone(&probe) as Arc<dyn ServerProbe>,
        )
        .await
        .expect("selection");
        assert_eq!(probe.speed_calls.load(Ordering::Relaxed), 0, "no download");
        assert_eq!(selection.speed_probes, 0);
        assert_eq!(selection.cached_speeds, 3);
        assert_eq!(selection.tag, "a", "the cached 40 beats 30 and 20");
        assert_eq!(selection.mbps, Some(40.0));
    }

    #[tokio::test]
    async fn selection_stops_speed_probes_at_the_reference_speed() {
        use std::sync::atomic::Ordering;

        let mut outbounds = three_servers();
        let mut bandit = ServerBandit::new(7);
        let probe = Arc::new(FakeProbe {
            ping: [
                ("a".to_owned(), millis(10)),
                ("b".to_owned(), millis(20)),
                ("c".to_owned(), millis(30)),
            ]
            .into(),
            // `a` already saturates the reward's speed term (reference 50):
            // the two better hypothetical speeds are not worth 512 KiB.
            speed: [
                ("a".to_owned(), 60.0),
                ("b".to_owned(), 100.0),
                ("c".to_owned(), 100.0),
            ]
            .into(),
            ..Default::default()
        });
        let selection = select_by_bandit_with(
            &mut outbounds,
            Duration::from_secs(1),
            protector(),
            &mut bandit,
            3,
            Arc::clone(&probe) as Arc<dyn ServerProbe>,
        )
        .await
        .expect("selection");
        assert_eq!(probe.speed_calls.load(Ordering::Relaxed), 1, "early stop");
        assert_eq!(selection.speed_probes, 1);
        assert_eq!(selection.tag, "a");
    }

    #[tokio::test]
    async fn selection_survives_a_non_finite_speed() {
        let mut outbounds = three_servers();
        let mut bandit = ServerBandit::new(7);
        let probe = FakeProbe {
            ping: [
                ("a".to_owned(), millis(10)),
                ("b".to_owned(), millis(20)),
                ("c".to_owned(), millis(30)),
            ]
            .into(),
            speed: [
                ("a".to_owned(), f64::NAN),
                ("b".to_owned(), 10.0),
                ("c".to_owned(), 5.0),
            ]
            .into(),
            ..Default::default()
        };
        let selection = select_by_bandit_with(
            &mut outbounds,
            Duration::from_secs(1),
            protector(),
            &mut bandit,
            3,
            Arc::new(probe),
        )
        .await
        .expect("a NaN rate must not panic the pick");
        assert_eq!(selection.tag, "b", "the NaN candidate is not a winner");
    }

    #[test]
    fn a_non_finite_speed_never_hides_an_answered_server() {
        // remember_speed is public and takes any f64: a NaN wins
        // max_by(total_cmp) and then fails every threshold comparison, so the
        // pick was None from a non-empty list and the selector's expect
        // panicked. A non-finite speed is no measurement.
        let answered = [
            Candidate {
                index: 0,
                tag: "nan".to_owned(),
                latency: millis(1),
                mbps: Some(f64::NAN),
            },
            Candidate {
                index: 1,
                tag: "good".to_owned(),
                latency: millis(5),
                mbps: Some(10.0),
            },
        ];
        assert_eq!(
            pick_candidate(&answered).map(|candidate| candidate.tag.as_str()),
            Some("good")
        );
        let only_nan = [Candidate {
            index: 0,
            tag: "nan".to_owned(),
            latency: millis(1),
            mbps: Some(f64::NAN),
        }];
        assert!(
            pick_candidate(&only_nan).is_some(),
            "a non-empty list of answered servers must have a winner"
        );
    }

    #[tokio::test]
    async fn ping_probes_run_concurrently_within_the_bound() {
        use std::sync::atomic::Ordering;

        let body = format!(
            r#"{{"api_version":1,"outbounds":[{}]}}"#,
            (0..8)
                .map(|index| vless_outbound(&format!("s{index}"), 443 + index as u16))
                .collect::<Vec<_>>()
                .join(",")
        );
        let mut outbounds = parse_config(&body).expect("config").config.outbounds;
        let mut bandit = ServerBandit::new(11);
        let probe = Arc::new(BarrierProbe {
            barrier: Arc::new(tokio::sync::Barrier::new(BANDIT_PING_CONCURRENCY)),
            active: std::sync::atomic::AtomicUsize::new(0),
            peak: std::sync::atomic::AtomicUsize::new(0),
        });
        let selection = tokio::time::timeout(
            Duration::from_secs(5),
            select_by_bandit_with(
                &mut outbounds,
                Duration::from_secs(1),
                protector(),
                &mut bandit,
                3,
                Arc::clone(&probe) as Arc<dyn ServerProbe>,
            ),
        )
        .await
        .expect("a serial ping phase would deadlock on the barrier")
        .expect("selection");
        assert_eq!(selection.probed, 8, "cold start probes every server");
        assert_eq!(
            probe.peak.load(Ordering::SeqCst),
            BANDIT_PING_CONCURRENCY,
            "exactly the configured number of probes run at once"
        );
    }

    #[tokio::test]
    async fn selection_falls_back_to_the_rest_when_the_bandit_top_is_dead() {
        let six = ["a", "b", "c", "d", "e", "f"];
        let body = format!(
            r#"{{"api_version":1,"outbounds":[{}]}}"#,
            six.iter()
                .enumerate()
                .map(|(index, tag)| vless_outbound(tag, 443 + index as u16))
                .collect::<Vec<_>>()
                .join(",")
        );
        let mut outbounds = parse_config(&body).expect("config").config.outbounds;
        let config = svwin_core::bandit::BanditConfig {
            exploration: 0.0,
            ..Default::default()
        };
        let mut bandit = ServerBandit::with_config(7, config);
        let good = BanditOutcome::Success {
            mbps: Some(40.0),
            rtt_ms: Some(20.0),
        };
        for _ in 0..40 {
            for tag in ["a", "b", "c"] {
                bandit.record(tag, good);
            }
            for tag in ["d", "e", "f"] {
                bandit.record(tag, BanditOutcome::Failure);
            }
        }
        let probe = FakeProbe {
            ping: [("d".to_owned(), millis(50))].into(),
            speed: [("d".to_owned(), 10.0)].into(),
            ..Default::default()
        };
        let selection = select_by_bandit_with(
            &mut outbounds,
            Duration::from_secs(1),
            protector(),
            &mut bandit,
            3,
            Arc::new(probe),
        )
        .await
        .expect("the rest of the list is still tried");
        assert!(selection.from_bandit);
        assert_eq!(selection.tag, "d");
        assert_eq!(
            selection.probed, 4,
            "three dead candidates plus the fallback"
        );
    }

    #[tokio::test]
    async fn rejects_unknown_source() {
        let error = load("not a config", &options("x"))
            .await
            .expect_err("invalid");
        assert!(matches!(error, ConfigError::Invalid(_)));
    }

    // -- T540: a share-link list that yields no outbound ---------------------

    /// Parses as a link but cannot become an outbound: `pbk` is not a
    /// 32-byte X25519 key.
    const BROKEN_REALITY: &str = "vless://b831381d-6324-4d53-ad4f-8cda48b30811@127.0.0.1:443\
         ?encryption=none&security=reality&sni=example.com&pbk=short#Broken";

    /// Writes a temporary configuration file and returns its path.
    fn temp_config(name: &str, body: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("svwin-config-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let path = dir.join("config.txt");
        std::fs::write(&path, body).expect("write config");
        path
    }

    /// Loads a configuration file written to a temporary directory.
    async fn load_file(name: &str, body: &str) -> Result<LoadedConfig, ConfigError> {
        let path = temp_config(name, body);
        load(path.to_str().expect("utf-8 path"), &options("test-hwid")).await
    }

    #[tokio::test]
    async fn a_share_link_list_without_a_convertible_line_reports_the_line_reasons() {
        let body = format!("{BROKEN_REALITY}\n{BROKEN_REALITY}\n");
        let error = load_file("all-broken", &body)
            .await
            .expect_err("no line converts");

        let message = error.to_string();
        assert!(matches!(error, ConfigError::Invalid(_)), "{error:?}");
        assert!(
            message.contains("line 1") && message.contains("line 2"),
            "each line must be named: {message}"
        );
        assert!(
            message.contains("X25519"),
            "the share-link reason must be shown: {message}"
        );
        assert!(
            !message.contains("invalid JSON") && !message.contains("expected value"),
            "the JSON syntax error is not the reason: {message}"
        );
        assert!(
            !message.contains("b831381d-6324-4d53-ad4f-8cda48b30811"),
            "the link (and its uuid) must not be echoed: {message}"
        );
    }

    #[tokio::test]
    async fn a_long_broken_list_is_summarized() {
        let body: String = (0..5).map(|_| format!("{BROKEN_REALITY}\n")).collect();
        let error = load_file("long-broken", &body)
            .await
            .expect_err("no line converts");
        let message = error.to_string();
        assert!(message.contains("5/5 lines failed"), "{message}");
        assert!(message.contains("and 2 more"), "{message}");
    }

    #[tokio::test]
    async fn a_share_link_list_of_syntactically_broken_lines_reports_each_line() {
        let body = "vless://b831381d-6324-4d53-ad4f-8cda48b30811@127.0.0.1\nfoo://bar\n";
        let error = load_file("broken-lines", body)
            .await
            .expect_err("no line parses");

        let message = error.to_string();
        assert!(message.contains("line 1"), "{message}");
        assert!(message.contains("port"), "missing port: {message}");
        assert!(message.contains("line 2"), "{message}");
        assert!(message.contains("foo"), "unsupported scheme: {message}");
        assert!(!message.contains("invalid JSON"), "{message}");
    }

    #[tokio::test]
    async fn a_share_link_list_keeps_the_valid_lines() {
        let body = format!("{VLESS}\n{BROKEN_REALITY}\n");
        let loaded = load_file("mixed", &body)
            .await
            .expect("the valid line still loads");
        assert_eq!(loaded.outbounds.len(), 1);
        assert!(
            loaded
                .warnings
                .iter()
                .any(|warning| warning.contains("skipped")),
            "the broken line is reported as a warning: {:?}",
            loaded.warnings
        );
    }

    #[tokio::test]
    async fn an_inline_share_link_list_is_a_list_not_one_concatenated_link() {
        let body = format!("{VLESS}\n{BROKEN_REALITY}\n");
        let loaded = load(&body, &options("test-hwid"))
            .await
            .expect("the valid line still loads");
        assert_eq!(loaded.outbounds.len(), 1);
    }

    #[tokio::test]
    async fn one_valid_line_among_many_broken_ones_loads() {
        let broken: String = (0..20).map(|_| format!("{BROKEN_REALITY}\n")).collect();
        let body = format!("{broken}{VLESS}\n");
        let loaded = load_file("one-good", &body)
            .await
            .expect("one server is enough");
        assert_eq!(loaded.outbounds.len(), 1);
    }

    #[tokio::test]
    async fn an_empty_config_source_keeps_the_json_error() {
        for source in ["", "\n\n", "   \n"] {
            let error = load(source, &options("test-hwid"))
                .await
                .expect_err("empty source");
            assert!(matches!(error, ConfigError::Invalid(_)), "{error:?}");
            assert!(
                error.to_string().contains("invalid JSON"),
                "existing message is kept: {error}"
            );
        }
    }

    #[tokio::test]
    async fn a_broken_json_config_keeps_the_json_error() {
        let body = r#"{"api_version":1,"outbounds":[{"protocol":"freedom""#;
        let error = load(body, &options("test-hwid"))
            .await
            .expect_err("broken json");
        let message = error.to_string();
        assert!(matches!(error, ConfigError::Invalid(_)), "{error:?}");
        assert!(message.contains("invalid JSON"), "{message}");
        assert!(!message.contains("share link"), "{message}");
    }

    #[tokio::test]
    async fn a_json_config_with_an_unknown_protocol_keeps_the_native_error() {
        let body = r#"{"api_version":1,"outbounds":[{"protocol":"bogus"}]}"#;
        let error = load(body, &options("test-hwid"))
            .await
            .expect_err("unknown protocol");
        let message = error.to_string();
        assert!(message.contains("unknown protocol"), "{message}");
        assert!(!message.contains("share link"), "{message}");
    }

    #[tokio::test]
    async fn missing_config_file_reports_the_path() {
        let path = std::env::temp_dir()
            .join(format!("svwin-desktop-missing-{}", std::process::id()))
            .join("config.json");
        assert!(!path.exists());
        let source = path.to_str().expect("utf-8 path");
        match load(source, &options("x")).await.expect_err("missing") {
            ConfigError::File {
                path: reported,
                source: error,
            } => {
                assert_eq!(reported, source);
                assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
            }
            other => panic!("unexpected error: {other}"),
        }
    }

    #[tokio::test]
    async fn a_url_like_source_is_not_echoed_with_its_token() {
        // A source that looks like a path but is a URL (an extension decides)
        // used to be printed verbatim in the file error, userinfo and all.
        const TOKEN: &str = "SECRET_MARKER_7Q4Z";
        let source = format!("ftp://user:{TOKEN}@example.com/sub.json");
        let error = load(&source, &options("x")).await.expect_err("not a file");
        let message = error.to_string();
        assert!(matches!(error, ConfigError::File { .. }), "{error:?}");
        assert!(!message.contains(TOKEN), "the token is echoed: {message}");
        assert!(
            message.contains("example.com"),
            "the host stays for diagnosis: {message}"
        );
    }

    #[tokio::test]
    async fn identity_section_of_the_json_config_is_used() {
        let json = r#"{"api_version":1,"identity":{"hwid":"json-hwid","mode":"custom"},
            "outbounds":[{"protocol":"freedom"}]}"#;
        let loaded = load(json, &LoadOptions::default()).await.expect("load");
        assert_eq!(loaded.hwid.as_str(), "json-hwid");
    }

    #[tokio::test]
    async fn identity_section_in_auto_mode_keeps_the_machine_hwid() {
        // The proto parser fills a missing `hwid` with the placeholder "1";
        // `mode: auto` means the machine id, exactly like the settings dialog.
        let json = r#"{"api_version":1,"identity":{"mode":"auto"},
            "outbounds":[{"protocol":"freedom"}]}"#;
        let loaded = load(json, &LoadOptions::default()).await.expect("load");
        let machine = machine_id().expect("this host has a machine id");
        assert_ne!(loaded.hwid.as_str(), "1", "the placeholder must not win");
        assert_eq!(loaded.hwid.as_str(), machine.trim());
    }

    #[tokio::test]
    async fn loads_subscription_over_http() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
        let addr = listener.local_addr().expect("addr");
        let body = format!("{VLESS}\n");
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let mut request = [0u8; 1024];
            let _ = socket.read(&mut request).await;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = socket.write_all(response.as_bytes()).await;
        });
        let options = LoadOptions {
            hwid: Some("test-hwid".to_owned()),
            allow_http: true,
            ..LoadOptions::default()
        };
        let loaded = load(&format!("http://{addr}/sub"), &options)
            .await
            .expect("load");
        assert_eq!(loaded.outbounds.len(), 1);
    }

    #[tokio::test]
    async fn subscription_fetch_sockets_are_protected() {
        use std::sync::{Arc, Mutex};

        use svwin_core::outbound::{ProtectError, SharedProtector, SocketProtector};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        #[derive(Debug, Default)]
        struct RecordingProtector {
            fds: Mutex<Vec<i32>>,
        }

        impl SocketProtector for RecordingProtector {
            fn protect(&self, fd: std::os::fd::RawFd) -> Result<(), ProtectError> {
                self.fds.lock().expect("lock").push(fd);
                Ok(())
            }
        }

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
        let addr = listener.local_addr().expect("addr");
        let body = format!("{VLESS}\n");
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let mut request = [0u8; 2048];
            let _ = socket.read(&mut request).await;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = socket.write_all(response.as_bytes()).await;
        });
        let protector = Arc::new(RecordingProtector::default());
        let options = LoadOptions {
            hwid: Some("test-hwid".to_owned()),
            allow_http: true,
            protector: Some(protector.clone() as SharedProtector),
            ..LoadOptions::default()
        };
        let loaded = load(&format!("http://{addr}/sub"), &options)
            .await
            .expect("load");
        assert_eq!(loaded.outbounds.len(), 1);
        assert!(
            !protector.fds.lock().expect("lock").is_empty(),
            "the subscription download must dial through the protected outbound"
        );
    }

    #[tokio::test]
    async fn loads_the_subscription_saved_in_the_settings() {
        let mut settings = Settings::default();
        assert!(settings.remember_subscription(VLESS));
        let loaded = load_saved(&settings, &options("saved-hwid"))
            .await
            .expect("saved subscription");
        assert_eq!(loaded.outbounds.len(), 1);
        assert_eq!(loaded.hwid.as_str(), "saved-hwid");
    }

    #[tokio::test]
    async fn load_saved_without_a_subscription_is_a_clear_error() {
        let error = load_saved(&Settings::default(), &options("x"))
            .await
            .expect_err("no subscription");
        assert!(matches!(error, ConfigError::NoSavedSubscription));
        assert!(
            error.to_string().contains("no saved subscription"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn hwid_file_wins_over_machine_id() {
        let dir = std::env::temp_dir().join(format!("svwin-desktop-hwid-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("hwid");
        std::fs::write(&path, "file-hwid\n").expect("write");
        let options = LoadOptions {
            hwid_file: Some(path),
            ..LoadOptions::default()
        };
        assert_eq!(resolve_hwid(&options).expect("hwid").as_str(), "file-hwid");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_hwid_file_that_is_a_fifo_is_an_error_instead_of_a_hang() {
        // The path is user-supplied: read_to_string on a FIFO blocks forever.
        // The worker runs in a thread so a regression fails by deadline; on
        // the old code the thread stays blocked and dies with the process.
        let dir = std::env::temp_dir().join(format!(
            "svwin-hwid-fifo-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("dir");
        let fifo = dir.join("hwid");
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .expect("mkfifo runs")
                .success()
        );
        let (done, finished) = std::sync::mpsc::channel();
        let path = fifo.clone();
        let worker = std::thread::spawn(move || {
            let options = LoadOptions {
                hwid_file: Some(path),
                ..LoadOptions::default()
            };
            let _ = done.send(resolve_hwid(&options).is_err());
        });
        let result = finished.recv_timeout(Duration::from_secs(5));
        let _ = std::fs::remove_dir_all(&dir);
        if result.is_ok() {
            let _ = worker.join();
        }
        assert_eq!(result, Ok(true), "resolve_hwid blocked on a FIFO");
    }

    #[cfg(unix)]
    #[test]
    fn a_hwid_file_symlink_to_a_regular_file_is_read() {
        // Explicit paths may be symlinks (dotfiles); only the type is
        // enforced, on the open descriptor.
        let dir = std::env::temp_dir().join(format!(
            "svwin-hwid-link-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("dir");
        let target = dir.join("real-hwid");
        std::fs::write(&target, "file-hwid\n").expect("write");
        let link = dir.join("hwid");
        std::os::unix::fs::symlink(&target, &link).expect("symlink");
        let options = LoadOptions {
            hwid_file: Some(link),
            ..LoadOptions::default()
        };
        assert_eq!(resolve_hwid(&options).expect("hwid").as_str(), "file-hwid");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// One outbound for the playlists below.
    fn vless_outbound(tag: &str, port: u16) -> String {
        format!(
            r#"{{"tag":"{tag}","protocol":"vless","settings":{{"vnext":[{{"address":"127.0.0.1","port":{port},"users":[{{"id":"b831381d-6324-4d53-ad4f-8cda48b30811"}}]}}]}}}}"#
        )
    }

    /// Two-document Xray playlist, the shape a provider such as STI Host
    /// serves (array of documents, each with `remarks`).
    fn playlist() -> String {
        format!(
            r#"[
              {{"remarks":"Profile A","dns":{{"servers":["1.2.3.4"]}},
                "inbounds":[{{"tag":"socks-in","protocol":"socks","port":1080}}],
                "outbounds":[{},{{"tag":"direct","protocol":"freedom"}}],
                "routing":{{"rules":[
                  {{"type":"field","domain":["geosite:private"],"outboundTag":"proxy"}},
                  {{"type":"field","ip":["geoip:private"],"outboundTag":"direct"}}
                ]}}}},
              {{"remarks":"Profile B","outbounds":[{}]}}
            ]"#,
            vless_outbound("proxy", 443),
            vless_outbound("proxy", 8443)
        )
    }

    /// Servers of a loaded playlist, without the `direct`/`block` control
    /// outbounds that a profile's routing rules may add (T286).
    fn server_tags(loaded: &LoadedConfig) -> Vec<String> {
        loaded
            .outbounds
            .iter()
            .filter(|outbound| !matches!(outbound, OutboundConfig::Direct | OutboundConfig::Block))
            .map(|outbound| outbound.tag().to_owned())
            .collect()
    }

    #[tokio::test]
    async fn playlist_documents_become_prefixed_servers() {
        let loaded = load(&playlist(), &options("test-hwid"))
            .await
            .expect("playlist");
        let tags: Vec<&str> = loaded.outbounds.iter().map(OutboundConfig::tag).collect();
        assert_eq!(tags, ["Profile A: proxy", "Profile B: proxy", "direct"]);
        assert!(
            loaded
                .warnings
                .iter()
                .all(|warning| !warning.contains("skipped")),
            "{:?}",
            loaded.warnings
        );
    }

    #[tokio::test]
    async fn playlist_keeps_the_dns_and_routing_of_the_first_profile() {
        let loaded = load(&playlist(), &options("test-hwid"))
            .await
            .expect("playlist");
        assert_eq!(loaded.dns.servers.len(), 1);
        assert_eq!(loaded.routing.rules.len(), 2, "{:?}", loaded.routing);
        assert_eq!(loaded.routing.rules[0].outbound_tag, "Profile A: proxy");
        assert_eq!(loaded.routing.rules[1].outbound_tag, "direct");
        assert!(
            loaded
                .outbounds
                .iter()
                .any(|outbound| outbound.tag() == "direct"),
            "the `direct` outbound the profile routes to is added: {:?}",
            loaded.outbounds
        );
        assert!(
            loaded
                .warnings
                .iter()
                .all(|warning| !warning.contains("routing rules dropped")),
            "no rule is dropped any more: {:?}",
            loaded.warnings
        );
    }

    /// Local provider mock: records request heads and answers through
    /// `handler`. No extra test dependency, like the other HTTP tests here.
    struct MockProvider {
        requests: std::sync::Mutex<Vec<String>>,
    }

    impl MockProvider {
        fn heads(&self) -> Vec<String> {
            self.requests
                .lock()
                .map(|heads| heads.clone())
                .unwrap_or_default()
        }

        fn header(&self, index: usize, name: &str) -> Option<String> {
            let heads = self.heads();
            let head = heads.get(index)?;
            head.lines().find_map(|line| {
                let (key, value) = line.split_once(':')?;
                key.trim()
                    .eq_ignore_ascii_case(name)
                    .then(|| value.trim().to_owned())
            })
        }
    }

    /// Starts a provider mock and returns `(url, mock)`.
    async fn mock_provider<F>(handler: F) -> (String, std::sync::Arc<MockProvider>)
    where
        F: Fn(&str) -> (u16, Vec<(String, String)>, String) + Send + Sync + 'static,
    {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
        let addr = listener.local_addr().expect("addr");
        let mock = std::sync::Arc::new(MockProvider {
            requests: std::sync::Mutex::new(Vec::new()),
        });
        let shared = std::sync::Arc::clone(&mock);
        let handler = std::sync::Arc::new(handler);
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let shared = std::sync::Arc::clone(&shared);
                let handler = std::sync::Arc::clone(&handler);
                tokio::spawn(async move {
                    let mut buffer = Vec::new();
                    let mut chunk = [0u8; 1024];
                    while !buffer.windows(4).any(|window| window == b"\r\n\r\n") {
                        match socket.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(read) => buffer.extend_from_slice(&chunk[..read]),
                        }
                    }
                    let head = String::from_utf8_lossy(&buffer).into_owned();
                    if let Ok(mut heads) = shared.requests.lock() {
                        heads.push(head.clone());
                    }
                    let (status, headers, body) = handler(&head);
                    let reason = if status == 200 { "OK" } else { "Error" };
                    let mut response = format!(
                        "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n",
                        body.len()
                    );
                    for (name, value) in headers {
                        response.push_str(&format!("{name}: {value}\r\n"));
                    }
                    response.push_str("\r\n");
                    response.push_str(&body);
                    let _ = socket.write_all(response.as_bytes()).await;
                });
            }
        });
        (format!("http://{addr}/sub"), mock)
    }

    fn http_options() -> LoadOptions {
        LoadOptions {
            hwid: Some("test-hwid".to_owned()),
            allow_http: true,
            fetch_timeout: std::time::Duration::from_secs(5),
            ..LoadOptions::default()
        }
    }

    #[tokio::test]
    async fn provider_rejecting_the_own_agent_is_retried_and_remembered() {
        let (url, mock) = mock_provider(|head| {
            if head.contains("user-agent: SvWin/0.1") {
                (502, Vec::new(), String::new())
            } else {
                (
                    200,
                    vec![("profile-title".to_owned(), "Provider".to_owned())],
                    playlist(),
                )
            }
        })
        .await;

        let loaded = load(&url, &http_options()).await.expect("fallback load");

        assert_eq!(server_tags(&loaded).len(), 2);
        assert_eq!(
            loaded.subscription_user_agent,
            Some(("127.0.0.1".to_owned(), "Happ/2.9".to_owned()))
        );
        assert_eq!(
            mock.header(0, "user-agent").as_deref(),
            Some("SvWin/0.1"),
            "the own agent is tried first"
        );
        assert_eq!(mock.header(1, "user-agent").as_deref(), Some("Happ/2.9"));
    }

    #[tokio::test]
    async fn remembered_agent_is_used_first_for_the_same_host() {
        let (url, mock) = mock_provider(|_| (200, Vec::new(), playlist())).await;
        let mut options = http_options();
        options
            .user_agents
            .insert("127.0.0.1".to_owned(), "v2rayTun/5.25.81".to_owned());

        let loaded = load(&url, &options).await.expect("load");

        assert_eq!(server_tags(&loaded).len(), 2);
        assert_eq!(
            mock.header(0, "user-agent").as_deref(),
            Some("v2rayTun/5.25.81")
        );
        assert_eq!(
            mock.heads().len(),
            1,
            "the remembered agent needs no discovery"
        );
    }

    #[tokio::test]
    async fn explicit_agent_setting_is_sent_verbatim() {
        let (url, mock) = mock_provider(|_| (200, Vec::new(), playlist())).await;
        let mut options = http_options();
        options.user_agent = Some("Streisand/2.0".to_owned());

        let loaded = load(&url, &options).await.expect("load");

        assert_eq!(server_tags(&loaded).len(), 2);
        assert_eq!(loaded.subscription_user_agent, None);
        assert_eq!(
            mock.header(0, "user-agent").as_deref(),
            Some("Streisand/2.0")
        );
    }

    #[tokio::test]
    async fn hwid_header_is_sent_by_default_and_the_panel_stub_is_avoided() {
        let (url, mock) = mock_provider(|head| {
            if head.contains("x-hwid: test-hwid") {
                (200, Vec::new(), playlist())
            } else {
                // The real panel's answer to a client without the HWID.
                (
                    200,
                    Vec::new(),
                    "vless://00000000-0000-0000-0000-000000000000@0.0.0.0:1#stub\n".to_owned(),
                )
            }
        })
        .await;

        let loaded = load(&url, &http_options()).await.expect("load");

        assert_eq!(server_tags(&loaded).len(), 2);
        assert!(loaded.hwid_policy.send);
        assert!(!loaded.hwid_policy.cookie);
        assert_eq!(mock.heads().len(), 1);
    }

    /// Positions of `name:` header lines in a request head (case-insensitive).
    fn header_positions(head: &str, names: &[&str]) -> Vec<usize> {
        let lowered = head.to_ascii_lowercase();
        names
            .iter()
            .map(|name| {
                lowered
                    .find(&format!("{}:", name.to_ascii_lowercase()))
                    .unwrap_or_else(|| panic!("header {name} missing in {head}"))
            })
            .collect()
    }

    #[tokio::test]
    async fn happ_device_headers_are_sent_with_the_subscription_request() {
        let (url, mock) = mock_provider(|_| (200, Vec::new(), playlist())).await;
        let mut options = http_options();
        options.device = HappDevice {
            device_os: Some("Android".to_owned()),
            os_version: Some("14".to_owned()),
            device_model: Some("Pixel 8".to_owned()),
        };

        let loaded = load(&url, &options).await.expect("load");

        assert_eq!(server_tags(&loaded).len(), 2);
        let head = mock.heads().remove(0);
        assert_eq!(mock_header(&head, "x-hwid").as_deref(), Some("test-hwid"));
        assert_eq!(
            mock_header(&head, "x-device-os").as_deref(),
            Some("Android")
        );
        assert_eq!(mock_header(&head, "x-ver-os").as_deref(), Some("14"));
        assert_eq!(
            mock_header(&head, "x-device-model").as_deref(),
            Some("Pixel 8")
        );
        assert_eq!(
            mock_header(&head, "x-app-version").as_deref(),
            Some(env!("CARGO_PKG_VERSION"))
        );
        let positions = header_positions(
            &head,
            &[
                "x-hwid",
                "x-device-os",
                "x-ver-os",
                "x-device-model",
                "x-app-version",
            ],
        );
        assert!(
            positions.windows(2).all(|pair| pair[0] < pair[1]),
            "Happ header order, got {positions:?} in {head}"
        );
    }

    /// Value of one header line of a captured request head.
    fn mock_header(head: &str, name: &str) -> Option<String> {
        head.lines().find_map(|line| {
            let (header, value) = line.split_once(':')?;
            header
                .trim()
                .eq_ignore_ascii_case(name)
                .then(|| value.trim().to_owned())
        })
    }

    #[tokio::test]
    async fn provider_that_needs_the_device_headers_is_unlocked() {
        let (url, _mock) = mock_provider(|head| {
            if head.starts_with("GET /landing") {
                return (
                    200,
                    vec![("Content-Type".to_owned(), "text/html".to_owned())],
                    "<html><body>install Happ</body></html>".to_owned(),
                );
            }
            if mock_header(head, "x-device-os").is_some() {
                (200, Vec::new(), playlist())
            } else {
                (
                    302,
                    vec![("Location".to_owned(), "/landing".to_owned())],
                    String::new(),
                )
            }
        })
        .await;

        let mut without_device = http_options();
        without_device.device.device_os = None;
        let error = load(&url, &without_device)
            .await
            .expect_err("without the device header the panel sends a landing page");
        assert!(
            matches!(
                error,
                ConfigError::Fetch(svwin_subscription::SubFetchError::LandingPage { .. })
            ),
            "{error:?}"
        );

        let mut options = http_options();
        options.device.device_os = Some("Android".to_owned());
        let loaded = load(&url, &options).await.expect("unlocked");
        assert_eq!(server_tags(&loaded).len(), 2);
    }

    #[tokio::test]
    async fn cookie_mode_keeps_the_device_headers() {
        let (url, mock) = mock_provider(|_| (200, Vec::new(), playlist())).await;
        let url = format!("{url}?subscription-hwid-in-cookie-enable=true");

        let loaded = load(&url, &http_options()).await.expect("load");

        assert!(loaded.hwid_policy.cookie);
        let head = mock.heads().remove(0);
        assert_eq!(mock_header(&head, "cookie").as_deref(), Some("test-hwid"));
        assert_eq!(mock_header(&head, "x-hwid"), None);
        assert_eq!(
            mock_header(&head, "x-device-os").as_deref(),
            Some(platform_device_os()),
            "the platform default stays on the Cookie request"
        );
    }

    #[tokio::test]
    async fn stub_payload_reports_the_stub_message_instead_of_a_json_error() {
        // A panel stub shaped as an Xray-style document: the native parser
        // rejects it for the missing `api_version`, but the subscription
        // layer knows it is a stub and its message is the useful one.
        let body = r#"{"outbounds":[{"tag":"stub","protocol":"vless","settings":{
            "vnext":[{"address":"0.0.0.0","port":1,
                      "users":[{"id":"b831381d-6324-4d53-ad4f-8cda48b30811"}]}]}}]}"#;

        let error = load(body, &http_options()).await.expect_err("stub");

        let message = error.to_string();
        assert!(message.contains("provider returned a stub"), "{message}");
        assert!(!message.contains("api_version"), "{message}");
        assert!(matches!(error, ConfigError::ProviderStub(_)));
    }

    #[tokio::test]
    async fn cookie_mode_is_retried_when_the_response_asks_for_it() {
        let (url, mock) = mock_provider(|head| {
            if head.contains("cookie: test-hwid") {
                let body = format!(
                    r#"[{{"remarks":"Profile A","outbounds":[{},{}]}}]"#,
                    vless_outbound("proxy", 443),
                    vless_outbound("proxy", 8443)
                );
                (200, Vec::new(), body)
            } else {
                (
                    200,
                    vec![(
                        "subscription-hwid-in-cookie-enable".to_owned(),
                        "true".to_owned(),
                    )],
                    playlist(),
                )
            }
        })
        .await;

        let loaded = load(&url, &http_options()).await.expect("load");

        assert!(loaded.hwid_policy.cookie, "the effective channel is Cookie");
        assert_eq!(
            loaded.outbounds.len(),
            2,
            "the retried response is the one used"
        );
        assert_eq!(
            mock.header(0, "x-hwid").as_deref(),
            Some("test-hwid"),
            "the first request uses the header"
        );
        assert_eq!(mock.header(0, "cookie"), None);
        assert_eq!(
            mock.header(1, "cookie").as_deref(),
            Some("test-hwid"),
            "the retry switches to Cookie"
        );
        assert_eq!(mock.header(1, "x-hwid"), None);
        assert_eq!(mock.heads().len(), 2);
    }

    #[tokio::test]
    async fn cookie_mode_from_the_url_is_used_on_the_first_request() {
        let (url, mock) = mock_provider(|_| (200, Vec::new(), playlist())).await;
        let url = format!("{url}?subscription-hwid-in-cookie-enable=true");

        let loaded = load(&url, &http_options()).await.expect("load");

        assert!(loaded.hwid_policy.cookie);
        assert_eq!(mock.header(0, "cookie").as_deref(), Some("test-hwid"));
        assert_eq!(mock.header(0, "x-hwid"), None);
        assert_eq!(mock.heads().len(), 1, "no retry was needed");
    }

    #[tokio::test]
    async fn base64_link_list_from_a_provider_yields_every_server() {
        use base64::Engine as _;
        use base64::engine::general_purpose::STANDARD;

        let body = format!("{VLESS}\n{VLESS}\n{VLESS}\n");
        let encoded = STANDARD.encode(body);
        let (url, _) = mock_provider(move |_| (200, Vec::new(), encoded.clone())).await;

        let loaded = load(&url, &http_options()).await.expect("load");

        assert_eq!(loaded.outbounds.len(), 3);
        assert!(
            loaded
                .outbounds
                .iter()
                .all(|outbound| outbound.tag().starts_with("Server A")),
            "fragment names survive; duplicate tags get a suffix"
        );
    }

    // --- subscription cache (T228) ---

    fn temp_subcache(name: &str) -> Arc<crate::subcache::SubscriptionCache> {
        let dir =
            std::env::temp_dir().join(format!("svwin-config-cache-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        Arc::new(crate::subcache::SubscriptionCache::at(
            dir.join("subscription-cache.json"),
        ))
    }

    fn cache_options(cache: Arc<crate::subcache::SubscriptionCache>, refresh: bool) -> LoadOptions {
        let mut options = http_options();
        options.cache = Some(cache);
        options.cache_refresh_in_background = refresh;
        options
    }

    const CACHED_VLESS: &str = "vless://b831381d-6324-4d53-ad4f-8cda48b30811@127.0.0.1:443\
         ?encryption=none&security=tls&sni=example.com#Cached%20Server";

    #[tokio::test]
    async fn cache_hit_returns_stale_fast_and_refreshes_in_background() {
        let cache = temp_subcache("hit-refresh");
        // The provider answers slowly (500 ms): a blocking load would take
        // at least that long, the cache path must not.
        let (url, _mock) = mock_provider(|_| {
            std::thread::sleep(std::time::Duration::from_millis(500));
            (200, Vec::new(), format!("{VLESS}\n"))
        })
        .await;
        assert!(cache.store(&url, format!("{CACHED_VLESS}\n").as_bytes(), &[]));

        let started = std::time::Instant::now();
        let loaded = load(&url, &cache_options(Arc::clone(&cache), true))
            .await
            .expect("cached load");
        let elapsed = started.elapsed();
        println!("cache-hit load against a 500 ms provider: {elapsed:?}");
        assert!(
            elapsed < std::time::Duration::from_millis(400),
            "cache hit must not wait for the provider, took {elapsed:?}"
        );
        assert!(
            loaded.outbounds[0].tag().contains("Cached"),
            "the cached body is served: {}",
            loaded.outbounds[0].tag()
        );

        // …and the background refresh replaces the cached body.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            let body = cache.load(&url).map(|cached| cached.body);
            if body.as_deref().is_some_and(|body| {
                body.windows(b"Server%20A".len())
                    .any(|w| w == b"Server%20A")
            }) {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "background refresh never landed: {body:?}"
            );
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
    }

    #[tokio::test]
    async fn cache_hit_without_refresh_never_fetches() {
        let cache = temp_subcache("hit-no-refresh");
        let (url, mock) = mock_provider(|_| (200, Vec::new(), format!("{VLESS}\n"))).await;
        assert!(cache.store(&url, format!("{CACHED_VLESS}\n").as_bytes(), &[]));

        let loaded = load(&url, &cache_options(Arc::clone(&cache), false))
            .await
            .expect("cached load");
        assert!(loaded.outbounds[0].tag().contains("Cached"));
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        assert_eq!(mock.heads().len(), 0, "no fetch without background refresh");
    }

    #[tokio::test]
    async fn fresh_fetch_populates_the_cache_for_the_next_start() {
        let cache = temp_subcache("populate");
        let fetches = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = Arc::clone(&fetches);
        let (url, mock) = mock_provider(move |_| {
            counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            (200, Vec::new(), format!("{VLESS}\n"))
        })
        .await;
        let options = cache_options(Arc::clone(&cache), false);

        let first = load(&url, &options).await.expect("fresh load");
        assert_eq!(first.outbounds.len(), 1);
        assert!(
            cache.load(&url).is_some(),
            "the fresh fetch refills the cache"
        );

        let second = load(&url, &options).await.expect("cached load");
        assert_eq!(second.outbounds.len(), 1);
        assert_eq!(mock.heads().len(), 1, "the second start hits the cache");
        assert_eq!(fetches.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn corrupt_or_unparseable_cache_falls_back_to_a_fresh_fetch() {
        let cache = temp_subcache("corrupt");
        let (url, _mock) = mock_provider(|_| (200, Vec::new(), format!("{VLESS}\n"))).await;

        std::fs::write(cache.path(), "this is not json").expect("seed corrupt cache");
        let loaded = load(&url, &cache_options(Arc::clone(&cache), false))
            .await
            .expect("corrupt cache must not fail the load");
        assert_eq!(loaded.outbounds.len(), 1);

        assert!(cache.store(&url, b"not a subscription at all\n", &[]));
        let loaded = load(&url, &cache_options(Arc::clone(&cache), false))
            .await
            .expect("unparseable cache must not fail the load");
        assert_eq!(loaded.outbounds.len(), 1);
        assert!(
            cache
                .load(&url)
                .is_some_and(|cached| cached.body.windows(5).any(|w| w == b"vless")),
            "the fresh fetch overwrote the bad entry"
        );
    }

    #[tokio::test]
    async fn refresh_subscription_fetches_stores_and_returns_fresh() {
        let cache = temp_subcache("refresh-api");
        let (url, _mock) = mock_provider(|_| (200, Vec::new(), playlist())).await;
        let loaded = refresh_subscription(&url, &http_options(), &cache)
            .await
            .expect("refresh");
        assert_eq!(server_tags(&loaded).len(), 2);
        assert!(cache.load(&url).is_some());

        let cached = load_from_cache(&url, &http_options(), &cache).expect("cache load");
        assert_eq!(server_tags(&cached).len(), 2);
        assert_eq!(cached.hwid.as_str(), "test-hwid");
    }

    // -- T555: share-link diagnostics and hostile config paths ---------------

    #[tokio::test]
    async fn share_list_line_numbers_are_the_file_lines() {
        // Blank lines and comments are skipped by the parser, but the
        // reported numbers must still be the real file lines.
        let body = format!("# provider list\n\n{BROKEN_REALITY}\n\nfoo://bar\n");
        let error = load_file("line-numbers", &body)
            .await
            .expect_err("no line converts");
        let message = error.to_string();
        assert!(message.contains("line 3:"), "{message}");
        assert!(message.contains("line 5:"), "{message}");
        assert!(
            !message.contains("line 1:")
                && !message.contains("line 2:")
                && !message.contains("line 4:"),
            "comments and blanks are not links: {message}"
        );
        assert!(message.contains("2/2 lines failed"), "{message}");
    }

    #[tokio::test]
    async fn three_failed_lines_are_all_quoted_without_a_more_suffix() {
        let body: String = (0..3).map(|_| format!("{BROKEN_REALITY}\n")).collect();
        let error = load_file("three-broken", &body)
            .await
            .expect_err("no line converts");
        let message = error.to_string();
        assert!(message.contains("3/3 lines failed"), "{message}");
        assert!(!message.contains("more"), "nothing is left out: {message}");
    }

    #[tokio::test]
    async fn four_failed_lines_end_with_one_more() {
        let body: String = (0..4).map(|_| format!("{BROKEN_REALITY}\n")).collect();
        let error = load_file("four-broken", &body)
            .await
            .expect_err("no line converts");
        let message = error.to_string();
        assert!(message.contains("4/4 lines failed"), "{message}");
        assert!(message.contains("and 1 more"), "{message}");
    }

    #[tokio::test]
    async fn share_link_credentials_are_never_echoed_in_the_list_error() {
        use base64::Engine as _;
        use base64::engine::general_purpose::STANDARD;

        const UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";
        const TROJAN_PASSWORD: &str = "trojan-password-9f2c";
        let ss_userinfo = STANDARD.encode("not-a-method:sub-secret-77");
        let body = format!(
            "trojan://{TROJAN_PASSWORD}@127.0.0.1:443?security=reality&pbk=short#t\n\
             ss://{ss_userinfo}@127.0.0.1:8388#s\n\
             vless://{UUID}@127.0.0.1:99999#v\n"
        );
        let error = load_file("secret-echo", &body)
            .await
            .expect_err("no line converts");
        let message = error.to_string();
        for secret in [TROJAN_PASSWORD, "sub-secret-77", UUID, ss_userinfo.as_str()] {
            assert!(
                !message.contains(secret),
                "credential {secret:?} echoed: {message}"
            );
        }
        // The reasons are still the useful ones.
        assert!(message.contains("line 1"), "{message}");
        assert!(message.contains("line 3"), "{message}");
        assert!(message.contains("invalid port"), "{message}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_symlinked_config_file_is_read() {
        // An explicitly passed path may be a symlink (dotfiles); only the
        // auto-loaded settings/cache paths refuse one.
        use std::os::unix::fs::symlink;
        let dir = std::env::temp_dir().join(format!("svwin-config-link-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let real = dir.join("real.json");
        std::fs::write(&real, CONFIG).expect("write");
        let link = dir.join("link.json");
        symlink(&real, &link).expect("symlink");
        let loaded = load(link.to_str().expect("utf-8"), &options("test-hwid"))
            .await
            .expect("load through the link");
        assert_eq!(loaded.outbounds.len(), 2);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_config_path_swapped_under_the_reader_never_blocks() {
        // read_source_text stat'ed the path and then opened it by name: a
        // swap to a FIFO between the two calls blocked the CLI forever. The
        // open must be non-blocking and the type checked on the descriptor.
        use std::sync::atomic::{AtomicBool, Ordering};

        let dir = std::env::temp_dir().join(format!("svwin-config-swap-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("config.txt");
        let regular = dir.join("regular.txt");
        let fifo = dir.join("fifo");
        std::fs::write(&regular, CONFIG).expect("write");
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .expect("mkfifo runs")
                .success()
        );
        std::fs::hard_link(&regular, &path).expect("link");

        let stop = std::sync::Arc::new(AtomicBool::new(false));
        let swapper = {
            let stop = std::sync::Arc::clone(&stop);
            let path = path.clone();
            let regular = regular.clone();
            let fifo = fifo.clone();
            std::thread::spawn(move || {
                let mut flip = false;
                while !stop.load(Ordering::Relaxed) {
                    let source = if flip { &fifo } else { &regular };
                    flip = !flip;
                    let _ = std::fs::remove_file(&path);
                    let _ = std::fs::hard_link(source, &path);
                }
            })
        };
        let (done, finished) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            let source = path.to_str().expect("utf-8 path").to_owned();
            for _ in 0..5000 {
                let _ = read_source_text(&source);
            }
            let _ = done.send(());
        });
        let completed = finished
            .recv_timeout(std::time::Duration::from_secs(10))
            .is_ok();
        stop.store(true, Ordering::Relaxed);
        let _ = swapper.join();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            completed,
            "read_source_text blocked on a config path swapped to a FIFO"
        );
        let _ = worker.join();
    }
}
