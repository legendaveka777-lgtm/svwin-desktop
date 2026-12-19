//! Background auto-refresh of a subscription: scheduling, backoff and an
//! atomically replaced snapshot.
//!
//! The provider announces how often it wants to be asked again through the
//! `profile-update-interval` header (hours, see [`crate::MetaParams`]).
//! [`effective_interval`] turns that announcement into a usable duration
//! (default 12 h, clamped to 15 min..=7 days), [`RefreshScheduler`] tracks
//! when the next background refresh is due, and [`SubscriptionStore`] holds
//! the current snapshot behind a short lock so a refresh can swap it
//! atomically: readers that already took the old [`Subscription`] keep using
//! it, and the new one takes effect for the next connection — a running
//! tunnel is never restarted or blocked by a refresh.
//!
//! All scheduler arithmetic uses seconds on the caller's clock (Unix time on
//! desktop/Android, so a persisted `next_due` survives restarts; small
//! counters in tests). Nothing here knows about URLs beyond the fetch
//! helpers, and logs produced here never carry a URL or a token.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::{SubFetchError, SubFetchOptions, Subscription, fetch_subscription};

/// Default interval when the provider announces none: 12 hours.
pub const DEFAULT_UPDATE_INTERVAL: Duration = Duration::from_secs(12 * 60 * 60);
/// Shortest interval honoured, even if the provider asks for less.
pub const MIN_UPDATE_INTERVAL: Duration = Duration::from_secs(15 * 60);
/// Longest interval honoured, even if the provider asks for more.
pub const MAX_UPDATE_INTERVAL: Duration = Duration::from_secs(7 * 24 * 60 * 60);
/// First retry delay after a failed refresh.
pub const BACKOFF_BASE: Duration = Duration::from_secs(60);
/// Longest retry delay: exponential backoff stops growing at one day.
pub const BACKOFF_MAX: Duration = Duration::from_secs(24 * 60 * 60);
/// Jitter applied to the regular interval, as a fraction (±10 %).
pub const JITTER_FRACTION: f64 = 0.10;

/// Interval to schedule from a `profile-update-interval` announcement.
///
/// `None` (header absent or unparseable) means [`DEFAULT_UPDATE_INTERVAL`];
/// any announced value is clamped to
/// [`MIN_UPDATE_INTERVAL`]..=[`MAX_UPDATE_INTERVAL`], so `0` schedules in
/// 15 minutes and a year-long announcement in 7 days.
pub fn effective_interval(update_interval_hours: Option<u32>) -> Duration {
    match update_interval_hours {
        None => DEFAULT_UPDATE_INTERVAL,
        Some(hours) => Duration::from_secs(u64::from(hours).saturating_mul(3600))
            .clamp(MIN_UPDATE_INTERVAL, MAX_UPDATE_INTERVAL),
    }
}

/// `interval` shifted by `fraction` (clamped to ±[`JITTER_FRACTION`]).
///
/// A non-finite fraction means "no jitter". Jitter spreads the refreshes of
/// many clients so a provider is not hit by a synchronized wave.
pub fn apply_jitter(interval: Duration, fraction: f64) -> Duration {
    let fraction = if fraction.is_finite() {
        fraction.clamp(-JITTER_FRACTION, JITTER_FRACTION)
    } else {
        0.0
    };
    let seconds = interval.as_secs_f64() * (1.0 + fraction);
    if seconds.is_finite() && seconds > 0.0 {
        // `Duration::MAX` (or anything near it) overflows the f64 -> Duration
        // conversion; the unjittered interval is a safe representative then.
        Duration::try_from_secs_f64(seconds).unwrap_or(interval)
    } else {
        Duration::ZERO
    }
}

/// Deterministic jitter fraction in ±[`JITTER_FRACTION`] for a seed.
///
/// SplitMix64: the same seed always yields the same fraction, which keeps
/// scheduling testable without a randomness dependency.
pub fn jitter_fraction_from_seed(seed: u64) -> f64 {
    let mut state = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
    state = (state ^ (state >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    state = (state ^ (state >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    let mixed = state ^ (state >> 31);
    // Top 53 bits -> [0, 1), then map to [-0.1, 0.1).
    let unit = (mixed >> 11) as f64 / (1u64 << 53) as f64;
    (unit * 2.0 - 1.0) * JITTER_FRACTION
}

static JITTER_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Non-deterministic jitter fraction for production scheduling.
///
/// Seeded from the wall clock, the process id and a monotonic counter; the
/// result is still clamped to ±[`JITTER_FRACTION`] by construction.
pub fn random_jitter_fraction() -> f64 {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos() as u64);
    let counter = JITTER_COUNTER.fetch_add(0x9E37_79B9_7F4A_7C15, Ordering::Relaxed);
    jitter_fraction_from_seed(nanos ^ counter ^ (u64::from(std::process::id()) << 32))
}

/// Retry delay after `consecutive_failures` failed refreshes.
///
/// Exponential from [`BACKOFF_BASE`] (1 min, 2 min, 4 min, …) capped at
/// [`BACKOFF_MAX`] (24 h). Zero failures means no delay.
pub fn backoff_delay(consecutive_failures: u32) -> Duration {
    if consecutive_failures == 0 {
        return Duration::ZERO;
    }
    let shift = consecutive_failures - 1;
    let seconds = BACKOFF_BASE.as_secs().saturating_mul(1u64 << shift.min(63));
    Duration::from_secs(seconds).min(BACKOFF_MAX)
}

/// When the next background refresh is due, and how failures back off.
///
/// The scheduler is a pure state machine over caller-supplied seconds: it
/// never reads the clock and never touches the network, so the desktop
/// daemon, the Android worker and tests all drive it the same way. A
/// refresh that comes due while there is no network is *deferred*, not
/// dropped: [`is_due`](Self::is_due) stays true until a successful or
/// failed attempt reschedules it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefreshScheduler {
    interval: Duration,
    interval_hours: Option<u32>,
    next_due_secs: u64,
    consecutive_failures: u32,
    last_success_secs: Option<u64>,
    last_attempt_secs: Option<u64>,
}

impl RefreshScheduler {
    /// A scheduler whose initial load just succeeded at `now_secs`.
    ///
    /// The next refresh is due one jittered [`effective_interval`] later.
    pub fn new(update_interval_hours: Option<u32>, now_secs: u64, jitter_fraction: f64) -> Self {
        let interval = effective_interval(update_interval_hours);
        let delay = apply_jitter(interval, jitter_fraction);
        Self {
            interval,
            interval_hours: update_interval_hours,
            next_due_secs: now_secs.saturating_add(delay.as_secs()),
            consecutive_failures: 0,
            last_success_secs: Some(now_secs),
            last_attempt_secs: Some(now_secs),
        }
    }

    /// Restores a scheduler persisted by an earlier process run.
    ///
    /// `next_due_secs == 0` means "due now" (nothing was recorded).
    pub fn restored(
        update_interval_hours: Option<u32>,
        consecutive_failures: u32,
        next_due_secs: u64,
        last_success_secs: Option<u64>,
    ) -> Self {
        Self {
            interval: effective_interval(update_interval_hours),
            interval_hours: update_interval_hours,
            next_due_secs,
            consecutive_failures,
            last_success_secs,
            last_attempt_secs: last_success_secs,
        }
    }

    /// Base (unjittered) interval from the last announcement.
    pub fn interval(&self) -> Duration {
        self.interval
    }

    /// Raw `profile-update-interval` hours of the last announcement.
    pub fn interval_hours(&self) -> Option<u32> {
        self.interval_hours
    }

    /// Caller-clock second at which the next refresh is due.
    pub fn next_due_secs(&self) -> u64 {
        self.next_due_secs
    }

    /// Consecutive failed refreshes since the last success.
    pub fn consecutive_failures(&self) -> u32 {
        self.consecutive_failures
    }

    /// Caller-clock second of the last successful refresh, if any.
    pub fn last_success_secs(&self) -> Option<u64> {
        self.last_success_secs
    }

    /// Caller-clock second of the last attempt, if any.
    pub fn last_attempt_secs(&self) -> Option<u64> {
        self.last_attempt_secs
    }

    /// Time until the next refresh is due (`ZERO` when overdue).
    pub fn delay_until_due(&self, now_secs: u64) -> Duration {
        Duration::from_secs(self.next_due_secs.saturating_sub(now_secs))
    }

    /// Whether a refresh should run now: due *and* a network is present.
    ///
    /// Without a network the answer is always no, and the overdue state is
    /// kept, so the refresh fires as soon as connectivity returns.
    pub fn is_due(&self, now_secs: u64, network_available: bool) -> bool {
        network_available && now_secs >= self.next_due_secs
    }

    /// Whether a network change should trigger a refresh right now.
    ///
    /// A network change alone does not force an early refresh; it only
    /// unblocks one that is already due (typically one deferred while
    /// offline). Callers invoke this from a connectivity callback instead
    /// of waiting for the next polling tick.
    pub fn should_refresh_on_network_change(&self, now_secs: u64, network_available: bool) -> bool {
        self.is_due(now_secs, network_available)
    }

    /// Records a successful refresh and schedules the next one.
    ///
    /// The announced interval replaces the previous one, the failure streak
    /// resets, and the returned delay is the jittered interval actually
    /// scheduled.
    pub fn on_success(
        &mut self,
        now_secs: u64,
        update_interval_hours: Option<u32>,
        jitter_fraction: f64,
    ) -> Duration {
        let interval = effective_interval(update_interval_hours);
        let delay = apply_jitter(interval, jitter_fraction);
        self.interval = interval;
        self.interval_hours = update_interval_hours;
        self.consecutive_failures = 0;
        self.last_success_secs = Some(now_secs);
        self.last_attempt_secs = Some(now_secs);
        self.next_due_secs = now_secs.saturating_add(delay.as_secs());
        delay
    }

    /// [`on_success`](Self::on_success) with production jitter.
    pub fn on_success_random_jitter(
        &mut self,
        now_secs: u64,
        update_interval_hours: Option<u32>,
    ) -> Duration {
        self.on_success(now_secs, update_interval_hours, random_jitter_fraction())
    }

    /// Records a failed refresh and schedules the retry.
    ///
    /// Returns the [`backoff_delay`] for the new failure streak length.
    pub fn on_failure(&mut self, now_secs: u64) -> Duration {
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        self.last_attempt_secs = Some(now_secs);
        let delay = backoff_delay(self.consecutive_failures);
        self.next_due_secs = now_secs.saturating_add(delay.as_secs());
        delay
    }
}

/// Current subscription snapshot behind a short read/write lock.
///
/// [`snapshot`](Self::snapshot) clones only an `Arc`; the lock is held just
/// long enough to swap the pointer, so readers never wait on network I/O.
/// A reader that took the old snapshot keeps it alive and unchanged while
/// [`replace`](Self::replace) publishes the new one — that is the atomicity
/// the running tunnel relies on: it keeps its old config, the next
/// connection picks up the new snapshot.
#[derive(Debug)]
pub struct SubscriptionStore {
    inner: RwLock<StoreInner>,
}

#[derive(Debug)]
struct StoreInner {
    current: Arc<Subscription>,
    generation: u64,
}

impl SubscriptionStore {
    /// A store holding `initial` as generation 0.
    pub fn new(initial: Subscription) -> Self {
        Self {
            inner: RwLock::new(StoreInner {
                current: Arc::new(initial),
                generation: 0,
            }),
        }
    }

    /// The current snapshot. Cheap: one lock acquisition and an `Arc` clone.
    pub fn snapshot(&self) -> Arc<Subscription> {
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

    /// Atomically swaps in `next` and returns the new generation.
    ///
    /// Snapshots readers already hold are untouched; only the next
    /// [`snapshot`](Self::snapshot) observes the new subscription.
    pub fn replace(&self, next: Subscription) -> u64 {
        let mut inner = self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        inner.current = Arc::new(next);
        inner.generation = inner.generation.saturating_add(1);
        inner.generation
    }
}

/// Outcome of one successful [`refresh_store`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RefreshUpdated {
    /// Store generation after the swap.
    pub generation: u64,
    /// Number of items in the new snapshot.
    pub items: usize,
    /// `profile-update-interval` of the new snapshot, for scheduling.
    pub update_interval_hours: Option<u32>,
}

/// Fetches `url` and atomically replaces the store snapshot on success.
///
/// On any fetch or parse error the store is left exactly as it was (same
/// snapshot, same generation) and the error is returned; the failure is
/// logged by [`fetch_error_kind`] only, never with the URL. Callers drive
/// [`RefreshScheduler`] from the result and apply the stored snapshot at
/// the next connection.
pub async fn refresh_store(
    store: &SubscriptionStore,
    url: &str,
    opts: &SubFetchOptions,
) -> Result<RefreshUpdated, SubFetchError> {
    let fetched = match fetch_subscription(url, opts).await {
        Ok(subscription) => subscription,
        Err(error) => {
            log::warn!(
                "subscription auto-refresh failed ({}); keeping the current snapshot",
                fetch_error_kind(&error)
            );
            return Err(error);
        }
    };
    // A payload whose entries all failed still parses (with warnings): an
    // empty refresh must not throw away the servers that still work.
    if fetched.items.is_empty() {
        log::warn!("subscription auto-refresh returned no items; keeping the current snapshot");
        return Err(SubFetchError::Parse(crate::SubscriptionError::NoItems));
    }
    let items = fetched.items.len();
    let update_interval_hours = fetched.meta.update_interval_hours;
    let generation = store.replace(fetched);
    Ok(RefreshUpdated {
        generation,
        items,
        update_interval_hours,
    })
}

/// Token-free category of a fetch error, for logs.
///
/// `SubFetchError` messages are already URL-free, but a background refresh
/// logs only this category so a future error variant cannot leak a token
/// into the log by accident.
pub fn fetch_error_kind(error: &SubFetchError) -> &'static str {
    match error {
        SubFetchError::InvalidUrl => "invalid-url",
        SubFetchError::InsecureScheme => "insecure-scheme",
        SubFetchError::Http { .. } => "http",
        SubFetchError::TooLarge => "too-large",
        SubFetchError::Network(_) => "network",
        SubFetchError::TooManyRedirects { .. } => "too-many-redirects",
        SubFetchError::RedirectLoop { .. } => "redirect-loop",
        SubFetchError::LandingPage { .. } => "landing-page",
        SubFetchError::Parse(_) => "parse",
        SubFetchError::InvalidHeader { .. } => "invalid-header",
        SubFetchError::InvalidProxy => "invalid-proxy",
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use serde_json::json;

    use super::*;
    use crate::{SubscriptionItem, parse_subscription};

    fn subscription_with(items: usize, update_interval_hours: Option<u32>) -> Subscription {
        let mut headers = Vec::new();
        if let Some(hours) = update_interval_hours {
            headers.push(("profile-update-interval".to_owned(), hours.to_string()));
        }
        let body = (0..items)
            .map(|index| json!({"tag": format!("server-{index}")}))
            .collect::<Vec<_>>();
        parse_subscription(
            serde_json::to_string(&body).expect("body").as_bytes(),
            &headers,
        )
        .expect("subscription")
    }

    #[test]
    fn effective_interval_defaults_and_clamps() {
        assert_eq!(effective_interval(None), DEFAULT_UPDATE_INTERVAL);
        assert_eq!(effective_interval(None), Duration::from_secs(12 * 3600));
        assert_eq!(effective_interval(Some(12)), Duration::from_secs(12 * 3600));
        assert_eq!(effective_interval(Some(1)), Duration::from_secs(3600));
        assert_eq!(effective_interval(Some(0)), MIN_UPDATE_INTERVAL);
        assert_eq!(MIN_UPDATE_INTERVAL, Duration::from_secs(15 * 60));
        assert_eq!(effective_interval(Some(24 * 365)), MAX_UPDATE_INTERVAL);
        assert_eq!(MAX_UPDATE_INTERVAL, Duration::from_secs(7 * 24 * 3600));
    }

    #[test]
    fn jitter_is_bounded_and_clamped() {
        let interval = Duration::from_secs(3600);
        assert_eq!(apply_jitter(interval, 0.0), interval);
        assert_eq!(apply_jitter(interval, 0.10), Duration::from_secs(3960));
        assert_eq!(apply_jitter(interval, -0.10), Duration::from_secs(3240));
        assert_eq!(apply_jitter(interval, 5.0), Duration::from_secs(3960));
        assert_eq!(apply_jitter(interval, -5.0), Duration::from_secs(3240));
        assert_eq!(apply_jitter(interval, f64::NAN), interval);
        assert_eq!(apply_jitter(interval, f64::INFINITY), interval);
    }

    #[test]
    fn jitter_does_not_overflow_on_extreme_intervals() {
        // `Duration::MAX` seconds do not fit an f64 exactly (2^64 rounds up),
        // so even a zero fraction could overflow the conversion; the
        // unjittered interval is returned instead of panicking.
        assert_eq!(apply_jitter(Duration::MAX, 0.0), Duration::MAX);
        assert_eq!(apply_jitter(Duration::MAX, 0.10), Duration::MAX);
        let shrunk = apply_jitter(Duration::MAX, -0.10);
        assert!(
            shrunk > Duration::ZERO && shrunk < Duration::MAX,
            "{shrunk:?}"
        );
        assert_eq!(
            apply_jitter(Duration::from_secs(3600), 0.10),
            Duration::from_secs(3960),
            "ordinary intervals keep the exact jittered value"
        );
    }

    #[test]
    fn jitter_from_seed_is_deterministic_and_bounded() {
        for seed in 0..512u64 {
            let fraction = jitter_fraction_from_seed(seed);
            assert_eq!(fraction, jitter_fraction_from_seed(seed));
            assert!(
                (-JITTER_FRACTION..=JITTER_FRACTION).contains(&fraction),
                "seed {seed}: {fraction}"
            );
        }
        assert!(
            (0..64u64).any(|seed| jitter_fraction_from_seed(seed) > 0.05),
            "seeds should spread across the range"
        );
        let production = random_jitter_fraction();
        assert!((-JITTER_FRACTION..=JITTER_FRACTION).contains(&production));
    }

    #[test]
    fn backoff_grows_exponentially_and_caps_at_a_day() {
        assert_eq!(backoff_delay(0), Duration::ZERO);
        assert_eq!(backoff_delay(1), Duration::from_secs(60));
        assert_eq!(backoff_delay(2), Duration::from_secs(120));
        assert_eq!(backoff_delay(3), Duration::from_secs(240));
        assert_eq!(backoff_delay(4), Duration::from_secs(480));
        assert_eq!(backoff_delay(100), BACKOFF_MAX);
        assert_eq!(BACKOFF_MAX, Duration::from_secs(24 * 3600));
        let delays: Vec<Duration> = (1..=20).map(backoff_delay).collect();
        assert!(
            delays.windows(2).all(|pair| pair[0] <= pair[1]),
            "backoff must not shrink: {delays:?}"
        );
    }

    #[test]
    fn scheduler_is_due_only_when_due_and_online() {
        let mut scheduler = RefreshScheduler::new(Some(1), 1_000, 0.0);
        assert_eq!(scheduler.interval(), Duration::from_secs(3600));
        assert_eq!(scheduler.next_due_secs(), 1_000 + 3600);
        assert_eq!(scheduler.last_success_secs(), Some(1_000));
        assert!(!scheduler.is_due(1_000 + 3599, true), "not yet due");
        assert!(scheduler.is_due(1_000 + 3600, true), "due and online");
        assert!(
            !scheduler.is_due(1_000 + 86_400, false),
            "overdue but offline: deferred, not dropped"
        );
        // A network change unblocks an overdue refresh immediately …
        assert!(scheduler.should_refresh_on_network_change(1_000 + 86_400, true));
        // … but does not force one that is not due yet.
        assert!(!scheduler.should_refresh_on_network_change(1_001, true));

        let delay = scheduler.on_success(1_000 + 86_400, Some(12), 0.0);
        assert_eq!(delay, Duration::from_secs(12 * 3600));
        assert_eq!(scheduler.consecutive_failures(), 0);
        assert_eq!(scheduler.next_due_secs(), 1_000 + 86_400 + 12 * 3600);
    }

    #[test]
    fn scheduler_backs_off_on_failure_and_resets_on_success() {
        let mut scheduler = RefreshScheduler::new(None, 0, 0.0);
        assert_eq!(scheduler.on_failure(100), Duration::from_secs(60));
        assert_eq!(scheduler.next_due_secs(), 160);
        assert_eq!(scheduler.on_failure(160), Duration::from_secs(120));
        assert_eq!(scheduler.next_due_secs(), 280);
        assert_eq!(scheduler.consecutive_failures(), 2);
        assert!(scheduler.is_due(280, true));

        let delay = scheduler.on_success(280, Some(2), 0.10);
        assert_eq!(delay, Duration::from_secs(7920), "2 h + 10 % jitter");
        assert_eq!(scheduler.consecutive_failures(), 0);
        assert_eq!(scheduler.interval_hours(), Some(2));
        assert_eq!(scheduler.last_success_secs(), Some(280));
        assert_eq!(scheduler.delay_until_due(280), Duration::from_secs(7920));
        assert_eq!(scheduler.delay_until_due(9_999_999), Duration::ZERO);
    }

    #[test]
    fn restored_scheduler_keeps_the_persisted_due_time() {
        let scheduler = RefreshScheduler::restored(Some(6), 3, 5_000, Some(4_000));
        assert_eq!(scheduler.interval(), Duration::from_secs(6 * 3600));
        assert_eq!(scheduler.consecutive_failures(), 3);
        assert!(!scheduler.is_due(4_999, true));
        assert!(scheduler.is_due(5_000, true));

        let overdue = RefreshScheduler::restored(None, 0, 0, None);
        assert!(overdue.is_due(1, true), "next_due 0 means due now");
    }

    #[test]
    fn store_replace_is_atomic_for_existing_readers() {
        let store = SubscriptionStore::new(subscription_with(1, Some(12)));
        let before: Arc<Subscription> = store.snapshot();
        assert_eq!(store.generation(), 0);
        assert_eq!(before.items.len(), 1);

        let generation = store.replace(subscription_with(3, Some(1)));
        assert_eq!(generation, 1);
        assert_eq!(store.generation(), 1);

        // The snapshot a running reader holds is untouched …
        assert_eq!(before.items.len(), 1);
        assert_eq!(before.meta.update_interval_hours, Some(12));
        // … and only the next snapshot() sees the new subscription.
        let after = store.snapshot();
        assert!(!Arc::ptr_eq(&before, &after));
        assert_eq!(after.items.len(), 3);
        assert_eq!(after.meta.update_interval_hours, Some(1));
    }

    #[test]
    fn store_snapshot_items_carry_through() {
        let mut subscription = subscription_with(1, None);
        subscription.items.push(SubscriptionItem {
            name: Some("extra".to_owned()),
            raw: json!({"tag": "extra"}),
            link: None,
        });
        let store = SubscriptionStore::new(subscription);
        assert_eq!(store.snapshot().items.len(), 2);
    }

    #[tokio::test]
    async fn refresh_store_swaps_on_success_and_keeps_on_failure() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let body = r#"[{"tag":"new-a"},{"tag":"new-b"}]"#;
        Mock::given(method("GET"))
            .and(path("/sub"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_raw(body, "application/json")
                    .insert_header("profile-update-interval", "6"),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/dead"))
            .respond_with(ResponseTemplate::new(500))
            .mount(&server)
            .await;

        let store = SubscriptionStore::new(subscription_with(1, Some(12)));
        let before = store.snapshot();
        let opts = SubFetchOptions {
            allow_http: true,
            ..SubFetchOptions::default()
        };

        let updated = refresh_store(&store, &format!("{}/sub", server.uri()), &opts)
            .await
            .expect("refresh succeeds");
        assert_eq!(updated.generation, 1);
        assert_eq!(updated.items, 2);
        assert_eq!(updated.update_interval_hours, Some(6));
        assert_eq!(store.snapshot().items.len(), 2);
        assert_eq!(before.items.len(), 1, "old snapshot readers unaffected");

        let kept = store.snapshot();
        let error = refresh_store(&store, &format!("{}/dead", server.uri()), &opts)
            .await
            .expect_err("HTTP 500 for every User-Agent");
        assert_eq!(fetch_error_kind(&error), "http");
        assert!(
            Arc::ptr_eq(&kept, &store.snapshot()),
            "a failed refresh must not touch the stored snapshot"
        );
        assert_eq!(store.generation(), 1);
    }

    #[tokio::test]
    async fn refresh_store_keeps_the_snapshot_when_the_payload_has_no_items() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        // A playlist whose only outbounds are plumbing: it parses with a
        // warning but yields zero servers.
        let body = r#"[{"remarks":"empty","outbounds":[{"tag":"direct","protocol":"freedom"}]}]"#;
        Mock::given(method("GET"))
            .and(path("/sub"))
            .respond_with(ResponseTemplate::new(200).set_body_raw(body, "application/json"))
            .mount(&server)
            .await;

        let store = SubscriptionStore::new(subscription_with(1, Some(12)));
        let before = store.snapshot();
        let opts = SubFetchOptions {
            allow_http: true,
            ..SubFetchOptions::default()
        };

        let error = refresh_store(&store, &format!("{}/sub", server.uri()), &opts)
            .await
            .expect_err("an empty payload is not a successful refresh");
        assert_eq!(fetch_error_kind(&error), "parse");
        assert!(Arc::ptr_eq(&before, &store.snapshot()));
        assert_eq!(store.generation(), 0);
    }
}
