//! Background auto-refresh of the saved subscription (desktop daemon).
//!
//! [`spawn_auto_refresh`] runs beside the tunnel: it watches the
//! [`RefreshScheduler`] from `svwin-subscription`, and when a refresh comes
//! due *and* a network is present it re-loads the subscription source with
//! the same options the startup load used (same HWID, same `User-Agent`
//! caches, same protector). A successful load atomically replaces the
//! [`ConfigStore`] snapshot via [`ConfigStore::replace`]; a failed one
//! leaves the snapshot untouched and backs off exponentially (1 min → 24 h,
//! see [`svwin_subscription::backoff_delay`]).
//!
//! The refresh never touches the running tunnel: the router was built from
//! the startup snapshot and keeps routing with it, so new servers take
//! effect at the next connection (next daemon start, or a reconnect that
//! rebuilds from the store). The selected server is re-applied to the new
//! snapshot before it is stored, the learned `User-Agent` cache and the
//! schedule (interval, last fetch, next due, failure streak) are persisted
//! in the settings, and log lines carry only an error *kind* — never the
//! subscription URL or a token.
//!
//! "Network present" and "network changed" are handled by polling:
//! [`network_available`] probes the route to the configured resolver, and
//! the loop re-checks every [`AutoRefreshConfig::poll_interval`], so a
//! refresh that came due offline fires as soon as connectivity returns
//! instead of being dropped.

use std::net::{SocketAddr, UdpSocket};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use svwin_subscription::{RefreshScheduler, fetch_error_kind, random_jitter_fraction};
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::config::{self, ConfigError, LoadOptions, LoadedConfig};
use crate::settings::Settings;

/// Current [`LoadedConfig`] behind a short lock, replaced atomically.
///
/// Same contract as `svwin_subscription::SubscriptionStore`, one layer up:
/// `snapshot()` clones an `Arc`, `replace()` swaps the pointer under a
/// brief write lock. Readers holding an old snapshot keep the old config;
/// the running tunnel, built from its own snapshot, is unaffected until
/// the next connection builds from the store again.
#[derive(Debug)]
pub struct ConfigStore {
    inner: RwLock<StoreInner>,
}

#[derive(Debug)]
struct StoreInner {
    current: Arc<LoadedConfig>,
    generation: u64,
}

impl ConfigStore {
    /// A store holding `initial` as generation 0.
    pub fn new(initial: LoadedConfig) -> Self {
        Self {
            inner: RwLock::new(StoreInner {
                current: Arc::new(initial),
                generation: 0,
            }),
        }
    }

    /// The current snapshot (cheap `Arc` clone under a brief read lock).
    pub fn snapshot(&self) -> Arc<LoadedConfig> {
        let inner = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Arc::clone(&inner.current)
    }

    /// Generation of the current snapshot (increments on every replace).
    pub fn generation(&self) -> u64 {
        let inner = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        inner.generation
    }

    /// Atomically installs `next`, returning the new generation.
    pub fn replace(&self, next: Arc<LoadedConfig>) -> u64 {
        let mut inner = self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        inner.current = next;
        inner.generation = inner.generation.saturating_add(1);
        inner.generation
    }
}

/// Current Unix time in seconds (the scheduler clock on desktop).
pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// First `nameserver` of `/etc/resolv.conf` as a UDP target, if any.
fn default_resolver_target() -> Option<SocketAddr> {
    let text = std::fs::read_to_string("/etc/resolv.conf").ok()?;
    text.lines().find_map(|line| {
        let mut fields = line.split_whitespace();
        if fields.next()? != "nameserver" {
            return None;
        }
        let ip: std::net::IpAddr = fields.next()?.parse().ok()?;
        Some(SocketAddr::new(ip, 53))
    })
}

/// Whether a route to the configured resolver exists (no packet is sent).
///
/// A UDP `connect` performs a route lookup only, so this fails exactly
/// when the machine is offline (or has no default route). When no resolver
/// is configured the answer is "assume online": the fetch itself will fail
/// and the exponential backoff takes over from there.
pub fn network_available() -> bool {
    let Some(target) = default_resolver_target() else {
        return true;
    };
    let bind: SocketAddr = if target.is_ipv6() {
        "[::]:0".parse().expect("ipv6 wildcard")
    } else {
        "0.0.0.0:0".parse().expect("ipv4 wildcard")
    };
    match UdpSocket::bind(bind).and_then(|socket| socket.connect(target)) {
        Ok(()) => true,
        Err(error) => {
            log::debug!("subscription auto-refresh: no network route ({error})");
            false
        }
    }
}

/// Token-free category of a load error, for refresh logs.
fn error_kind(error: &ConfigError) -> &'static str {
    match error {
        ConfigError::Fetch(fetch) => fetch_error_kind(fetch),
        ConfigError::UnknownSource(_) => "unknown-source",
        ConfigError::File { .. } => "file",
        ConfigError::Invalid(_) => "invalid",
        ConfigError::ProviderStub(_) => "provider-stub",
        ConfigError::Identity(_) => "identity",
        ConfigError::UnknownServer { .. } => "unknown-server",
        ConfigError::NoReachableServer => "no-reachable-server",
        ConfigError::NoSavedSubscription => "no-saved-subscription",
        ConfigError::Empty => "empty",
        ConfigError::Proxy(_) => "proxy",
    }
}

/// Tunables of [`spawn_auto_refresh`].
pub struct AutoRefreshConfig {
    /// Subscription source (URL) re-loaded on every refresh.
    pub source: String,
    /// Load options of the startup load: carries the resolved HWID, the
    /// `User-Agent` caches and the download protector, so a refresh asks
    /// the provider exactly like the startup load did.
    pub options: LoadOptions,
    /// Server tag to re-select (move to the front) in every new snapshot;
    /// `None` keeps the provider's order. A tag that disappeared from the
    /// new subscription is logged and ignored — never fatal.
    pub selected_tag: Option<String>,
    /// Live active server of the running tunnel (the failover publishes it):
    /// wins over `selected_tag`, so a background refresh never resurrects a
    /// server the tunnel just abandoned. `None` keeps the frozen tag.
    pub live_tag: Option<watch::Receiver<String>>,
    /// How often the loop re-checks due-ness and the network. 30 s keeps a
    /// deferred (offline) refresh prompt without busy-waking.
    pub poll_interval: Duration,
    /// Network-presence probe; injectable for tests.
    pub network: Arc<dyn Fn() -> bool + Send + Sync>,
    /// Jitter source in ±10 %; injectable for deterministic tests.
    pub jitter: Arc<dyn Fn() -> f64 + Send + Sync>,
}

impl AutoRefreshConfig {
    /// A config with production defaults (30 s poll, route probe, jitter).
    pub fn new(source: String, options: LoadOptions) -> Self {
        Self {
            source,
            options,
            selected_tag: None,
            live_tag: None,
            poll_interval: Duration::from_secs(30),
            network: Arc::new(network_available),
            jitter: Arc::new(random_jitter_fraction),
        }
    }
}

/// Tag to keep first in a refreshed snapshot: the live active server wins
/// over the tag frozen at startup (a failover may have moved on since).
fn selection_tag(config: &AutoRefreshConfig) -> Option<String> {
    config
        .live_tag
        .as_ref()
        .map(|live| live.borrow().clone())
        .or_else(|| config.selected_tag.clone())
}

/// Seeds the scheduler for a daemon start.
///
/// A persisted schedule (next due + last fetch from an earlier process)
/// is restored as-is, so a failure streak — and its backoff — survives
/// restarts instead of resetting on every launch. Without one, the
/// startup load counts as the first success and the next refresh is due
/// one jittered interval later.
pub fn seed_scheduler(
    settings: &Settings,
    meta_update_interval_hours: Option<u32>,
    now_secs: u64,
    jitter_fraction: f64,
) -> RefreshScheduler {
    if let (Some(next_due), Some(last_success)) = (
        settings.subscription_next_refresh_at,
        settings.subscription_last_fetched_at,
    ) {
        return RefreshScheduler::restored(
            settings
                .subscription_update_interval_hours
                .or(meta_update_interval_hours),
            settings.subscription_refresh_failures,
            next_due,
            Some(last_success),
        );
    }
    RefreshScheduler::new(meta_update_interval_hours, now_secs, jitter_fraction)
}

/// Persists the scheduler state (and a learned `User-Agent`) to `settings`.
fn persist(
    settings: &Arc<Mutex<Settings>>,
    settings_path: &Option<PathBuf>,
    scheduler: &RefreshScheduler,
    learned_agent: Option<&str>,
    source: &str,
) {
    let snapshot = {
        let mut guard = settings
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.subscription_update_interval_hours = scheduler.interval_hours();
        guard.subscription_last_fetched_at = scheduler.last_success_secs();
        guard.subscription_next_refresh_at = Some(scheduler.next_due_secs());
        guard.subscription_refresh_failures = scheduler.consecutive_failures();
        if let Some(agent) = learned_agent {
            guard.remember_subscription_agent(source, agent);
        }
        guard.clone()
    };
    let result = match settings_path {
        Some(path) => snapshot.save_to(path),
        None => snapshot.save(),
    };
    if let Err(error) = result {
        log::warn!("subscription auto-refresh: cannot persist the schedule: {error}");
    }
}

/// Starts the background refresh loop beside the tunnel.
///
/// The task owns clones of `store`, `settings` and the load options; the
/// tunnel and the UI thread are never involved. It stops when `shutdown`
/// flips to `true`. All I/O (fetch, settings save) is async or brief, and
/// the store lock is only ever held for an `Arc` swap.
pub fn spawn_auto_refresh(
    store: Arc<ConfigStore>,
    config: AutoRefreshConfig,
    settings: Arc<Mutex<Settings>>,
    settings_path: Option<PathBuf>,
    mut shutdown: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut config = config;
        let initial_hours = store.snapshot().meta.update_interval_hours;
        let seeded = {
            let guard = settings
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            seed_scheduler(&guard, initial_hours, now_unix_secs(), (config.jitter)())
        };
        let mut scheduler = seeded;
        persist(&settings, &settings_path, &scheduler, None, &config.source);
        log::info!(
            "subscription auto-refresh: next refresh in {}s",
            scheduler.delay_until_due(now_unix_secs()).as_secs()
        );

        loop {
            if *shutdown.borrow() {
                break;
            }
            if scheduler.is_due(now_unix_secs(), (config.network)()) {
                match config::load(&config.source, &config.options).await {
                    Ok(mut loaded) => {
                        if let Some(tag) = selection_tag(&config).as_deref()
                            && config::select_by_tag(&mut loaded.outbounds, tag).is_err()
                        {
                            log::warn!(
                                "subscription auto-refresh: selected server {tag:?} \
                                 is gone from the new snapshot; keeping the provider order"
                            );
                        }
                        let learned_agent = loaded.subscription_user_agent.take();
                        if let Some((host, agent)) = &learned_agent {
                            // Keep the cache in memory too, not only on disk:
                            // the next refresh of this process goes straight
                            // to the accepted agent.
                            config
                                .options
                                .user_agents
                                .insert(host.clone(), agent.clone());
                        }
                        let hours = loaded.meta.update_interval_hours;
                        let servers = loaded.outbounds.len();
                        let generation = store.replace(Arc::new(loaded));
                        let delay = scheduler.on_success(now_unix_secs(), hours, (config.jitter)());
                        persist(
                            &settings,
                            &settings_path,
                            &scheduler,
                            learned_agent.as_ref().map(|(_, agent)| agent.as_str()),
                            &config.source,
                        );
                        log::info!(
                            "subscription auto-refresh: snapshot {generation} \
                             ({servers} servers), next in {}s",
                            delay.as_secs()
                        );
                    }
                    Err(error) => {
                        let delay = scheduler.on_failure(now_unix_secs());
                        persist(&settings, &settings_path, &scheduler, None, &config.source);
                        log::warn!(
                            "subscription auto-refresh failed ({}); \
                             keeping the current snapshot, retry in {}s (failure {})",
                            error_kind(&error),
                            delay.as_secs(),
                            scheduler.consecutive_failures()
                        );
                    }
                }
                continue;
            }
            tokio::select! {
                _ = tokio::time::sleep(config.poll_interval) => {}
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const VLESS: &str = "vless://b831381d-6324-4d53-ad4f-8cda48b30811@127.0.0.1:443?\
                         encryption=none&security=tls&sni=example.com#Server%20A";

    fn vless_outbound(tag: &str, port: u16) -> String {
        format!(
            r#"{{"tag":"{tag}","protocol":"vless","settings":{{"vnext":[{{"address":"127.0.0.1","port":{port},"users":[{{"id":"b831381d-6324-4d53-ad4f-8cda48b30811"}}]}}]}}}}"#
        )
    }

    fn two_server_body() -> String {
        format!(
            "[{},{}]",
            vless_outbound("srv-a", 443),
            vless_outbound("srv-b", 8443)
        )
    }

    fn http_options() -> LoadOptions {
        LoadOptions {
            hwid: Some("test-hwid".to_owned()),
            allow_http: true,
            fetch_timeout: Duration::from_secs(5),
            ..LoadOptions::default()
        }
    }

    /// Local provider: counts requests, answers `(status, body)` from `handler`.
    async fn mock_provider<F>(handler: F) -> (String, Arc<AtomicUsize>)
    where
        F: Fn() -> (u16, String) + Send + Sync + 'static,
    {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener");
        let addr = listener.local_addr().expect("addr");
        let requests = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&requests);
        let handler = Arc::new(handler);
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                counter.fetch_add(1, Ordering::Relaxed);
                let handler = Arc::clone(&handler);
                tokio::spawn(async move {
                    let mut buffer = Vec::new();
                    let mut chunk = [0u8; 1024];
                    while !buffer.windows(4).any(|window| window == b"\r\n\r\n") {
                        match socket.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(read) => buffer.extend_from_slice(&chunk[..read]),
                        }
                    }
                    let (status, body) = handler();
                    let reason = if status == 200 { "OK" } else { "Error" };
                    let response = format!(
                        "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\n\
                         profile-update-interval: 12\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = socket.write_all(response.as_bytes()).await;
                });
            }
        });
        (format!("http://{addr}/sub"), requests)
    }

    fn temp_settings() -> (PathBuf, Settings) {
        let path = std::env::temp_dir().join(format!(
            "svwin-desktop-refresh-{}-{}.json",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        (path, Settings::default())
    }

    fn due_settings() -> Settings {
        let now = now_unix_secs();
        Settings {
            subscription_update_interval_hours: Some(12),
            subscription_last_fetched_at: Some(now - 13 * 3600),
            subscription_next_refresh_at: Some(now - 1),
            ..Settings::default()
        }
    }

    async fn wait_until<F>(what: &str, mut condition: F)
    where
        F: FnMut() -> bool,
    {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while !condition() {
            assert!(
                std::time::Instant::now() < deadline,
                "timed out waiting for {what}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    fn test_config(source: String, online: Arc<AtomicBool>) -> AutoRefreshConfig {
        AutoRefreshConfig {
            source,
            options: http_options(),
            selected_tag: Some("srv-b".to_owned()),
            live_tag: None,
            poll_interval: Duration::from_millis(10),
            network: Arc::new(move || online.load(Ordering::Relaxed)),
            jitter: Arc::new(|| 0.0),
        }
    }

    async fn initial_store() -> Arc<ConfigStore> {
        let loaded = config::load(
            VLESS,
            &LoadOptions {
                hwid: Some("test-hwid".to_owned()),
                ..LoadOptions::default()
            },
        )
        .await
        .expect("initial load");
        Arc::new(ConfigStore::new(loaded))
    }

    #[tokio::test]
    async fn due_refresh_replaces_the_snapshot_and_preserves_the_selection() {
        let (url, requests) = mock_provider(|| (200, two_server_body())).await;
        let store = initial_store().await;
        let before = store.snapshot();
        let (path, _) = temp_settings();
        let settings = Arc::new(Mutex::new(due_settings()));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let task = spawn_auto_refresh(
            Arc::clone(&store),
            test_config(url, Arc::new(AtomicBool::new(true))),
            Arc::clone(&settings),
            Some(path.clone()),
            shutdown_rx,
        );

        wait_until("snapshot replaced", || store.generation() >= 1).await;

        let after = store.snapshot();
        assert_eq!(after.outbounds.len(), 2);
        assert_eq!(
            after.outbounds[0].tag(),
            "srv-b",
            "the selected server is re-applied to the new snapshot"
        );
        assert_eq!(after.meta.update_interval_hours, Some(12));
        assert_eq!(before.outbounds.len(), 1, "old snapshot readers unaffected");
        assert!(requests.load(Ordering::Relaxed) >= 1);

        let persisted = settings.lock().expect("settings").clone();
        assert_eq!(persisted.subscription_refresh_failures, 0);
        let next = persisted.subscription_next_refresh_at.expect("next due");
        assert!(next > now_unix_secs(), "next due is in the future: {next}");
        assert!(persisted.subscription_last_fetched_at.is_some());
        let on_disk = Settings::load_from(&path);
        assert_eq!(on_disk.subscription_next_refresh_at, Some(next));

        let _ = shutdown_tx.send(true);
        let _ = task.await;
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn failed_refresh_keeps_the_snapshot_and_backs_off() {
        let (url, _requests) = mock_provider(|| (500, String::new())).await;
        let store = initial_store().await;
        let before = store.snapshot();
        let settings = Arc::new(Mutex::new(due_settings()));
        // A temp path: a refresh writes its schedule, and the test must never
        // touch the user's real settings file.
        let (path, _) = temp_settings();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let task = spawn_auto_refresh(
            Arc::clone(&store),
            test_config(url, Arc::new(AtomicBool::new(true))),
            Arc::clone(&settings),
            Some(path.clone()),
            shutdown_rx,
        );

        wait_until("first failure recorded", || {
            settings
                .lock()
                .expect("settings")
                .subscription_refresh_failures
                >= 1
        })
        .await;

        assert_eq!(store.generation(), 0, "a failed refresh must not swap");
        assert!(
            Arc::ptr_eq(&before, &store.snapshot()),
            "the stored snapshot is untouched"
        );
        let persisted = settings.lock().expect("settings").clone();
        let next = persisted.subscription_next_refresh_at.expect("next due");
        let now = now_unix_secs();
        assert!(
            (now + 30..=now + 120).contains(&next),
            "first retry is ~1 min out, got {next} with now {now}"
        );
        // The schedule reached the temp file, not the real settings.
        assert_eq!(
            Settings::load_from(&path).subscription_next_refresh_at,
            Some(next)
        );

        let _ = shutdown_tx.send(true);
        let _ = task.await;
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn dirty_refresh_body_keeps_the_snapshot_and_the_saved_subscription() {
        // HTTP 200 with an unparseable body: the failure is in the payload,
        // not the transport, and must be as harmless as an HTTP error.
        let (url, _requests) = mock_provider(|| (200, "not a subscription".to_owned())).await;
        let store = initial_store().await;
        let before = store.snapshot();
        let saved = "https://saved.example/sub";
        let mut settings_value = due_settings();
        settings_value.subscription_url = Some(saved.to_owned());
        let settings = Arc::new(Mutex::new(settings_value));
        // A temp path: a refresh writes its schedule, and the test must never
        // touch the user's real settings file.
        let (path, _) = temp_settings();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let task = spawn_auto_refresh(
            Arc::clone(&store),
            test_config(url, Arc::new(AtomicBool::new(true))),
            Arc::clone(&settings),
            Some(path.clone()),
            shutdown_rx,
        );

        wait_until("first failure recorded", || {
            settings
                .lock()
                .expect("settings")
                .subscription_refresh_failures
                >= 1
        })
        .await;

        assert_eq!(store.generation(), 0, "a dirty body must not swap");
        assert!(
            Arc::ptr_eq(&before, &store.snapshot()),
            "the stored snapshot (and its selection) is untouched"
        );
        assert_eq!(
            settings
                .lock()
                .expect("settings")
                .subscription_url
                .as_deref(),
            Some(saved),
            "a failed refresh never rewrites the saved subscription"
        );

        let _ = shutdown_tx.send(true);
        let _ = task.await;
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn offline_refresh_is_deferred_not_dropped() {
        let (url, requests) = mock_provider(|| (200, two_server_body())).await;
        let store = initial_store().await;
        let online = Arc::new(AtomicBool::new(false));
        let settings = Arc::new(Mutex::new(due_settings()));
        // A temp path: a refresh writes its schedule, and the test must never
        // touch the user's real settings file.
        let (path, _) = temp_settings();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let task = spawn_auto_refresh(
            Arc::clone(&store),
            test_config(url, Arc::clone(&online)),
            Arc::clone(&settings),
            Some(path.clone()),
            shutdown_rx,
        );

        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(
            requests.load(Ordering::Relaxed),
            0,
            "no fetch while offline, even though overdue"
        );
        assert_eq!(store.generation(), 0);

        // Connectivity returns: the overdue refresh fires without waiting
        // for a fresh interval.
        online.store(true, Ordering::Relaxed);
        wait_until("deferred refresh fires", || store.generation() >= 1).await;
        assert_eq!(store.snapshot().outbounds.len(), 2);

        let _ = shutdown_tx.send(true);
        let _ = task.await;
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn seed_restores_a_persisted_schedule_and_starts_fresh_without_one() {
        let mut settings = due_settings();
        settings.subscription_refresh_failures = 4;
        let scheduler = seed_scheduler(&settings, Some(1), 9_999_999, 0.0);
        assert_eq!(
            scheduler.consecutive_failures(),
            4,
            "backoff survives restarts"
        );
        assert_eq!(
            scheduler.interval_hours(),
            Some(12),
            "persisted interval wins"
        );

        let fresh = seed_scheduler(&Settings::default(), Some(2), 1_000, 0.0);
        assert_eq!(fresh.consecutive_failures(), 0);
        assert_eq!(fresh.next_due_secs(), 1_000 + 2 * 3600);
        assert_eq!(fresh.last_success_secs(), Some(1_000));
    }

    #[test]
    fn the_live_active_server_wins_over_the_frozen_selection() {
        let (tx, rx) = watch::channel("srv-a".to_owned());
        let mut config = AutoRefreshConfig {
            source: "unused".to_owned(),
            options: http_options(),
            selected_tag: Some("srv-b".to_owned()),
            live_tag: Some(rx),
            poll_interval: Duration::from_millis(10),
            network: Arc::new(|| true),
            jitter: Arc::new(|| 0.0),
        };
        assert_eq!(selection_tag(&config).as_deref(), Some("srv-a"));
        tx.send("srv-c".to_owned()).expect("send");
        assert_eq!(
            selection_tag(&config).as_deref(),
            Some("srv-c"),
            "a failover after startup must move the selection too"
        );
        config.live_tag = None;
        assert_eq!(selection_tag(&config).as_deref(), Some("srv-b"));
    }

    #[tokio::test]
    async fn a_due_refresh_follows_the_live_active_server() {
        let (url, _requests) = mock_provider(|| (200, two_server_body())).await;
        let store = initial_store().await;
        let settings = Arc::new(Mutex::new(due_settings()));
        let (path, _) = temp_settings();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (_live_tx, live_rx) = watch::channel("srv-a".to_owned());
        let mut config = test_config(url, Arc::new(AtomicBool::new(true)));
        config.live_tag = Some(live_rx);
        let task = spawn_auto_refresh(
            Arc::clone(&store),
            config,
            Arc::clone(&settings),
            Some(path.clone()),
            shutdown_rx,
        );

        wait_until("snapshot replaced", || store.generation() >= 1).await;
        assert_eq!(
            store.snapshot().outbounds[0].tag(),
            "srv-a",
            "the live active server, not the tag frozen at startup"
        );

        let _ = shutdown_tx.send(true);
        let _ = task.await;
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn tunnel_router_built_from_the_old_snapshot_is_not_restarted() {
        use svwin_core::outbound::NoopProtector;
        use svwin_core::router::Router;
        use svwin_proto::config::RoutingConfig;

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let store = runtime.block_on(initial_store());
        let before = store.snapshot();
        let protector: svwin_core::outbound::SharedProtector = Arc::new(NoopProtector);
        let router = Router::new(&before.outbounds, &RoutingConfig::default(), protector)
            .expect("router from the startup snapshot");
        let default_before = router.default_tag().to_owned();

        // A background refresh swaps the store snapshot …
        let refreshed = runtime
            .block_on(config::load(&two_server_body(), &http_options()))
            .expect("refreshed load");
        store.replace(Arc::new(refreshed));

        // … but the running tunnel still routes with the startup config.
        assert_eq!(store.snapshot().outbounds.len(), 2);
        assert_eq!(router.default_tag(), default_before);
        assert_eq!(before.outbounds.len(), 1);
    }

    #[test]
    fn config_store_replace_is_atomic_for_existing_readers() {
        // `initial_store` is async; exercise ConfigStore directly instead.
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let store = runtime.block_on(initial_store());
        let before = store.snapshot();
        let replacement = (*before).clone();
        let generation = store.replace(Arc::new(replacement));
        assert_eq!(generation, 1);
        assert!(
            !Arc::ptr_eq(&before, &store.snapshot()),
            "snapshot() now returns the new config"
        );
        assert_eq!(before.outbounds.len(), 1, "the held snapshot is unchanged");
    }
}
