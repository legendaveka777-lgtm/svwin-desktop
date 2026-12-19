//! On-disk cache of the last fetched subscription body (T228).
//!
//! Startup used to fetch the subscription over the network before anything
//! else could happen — the dominant startup phase whenever the provider is
//! slow. With this cache the daemon/GUI load the *cached* body immediately
//! and refresh it in the background (stale-while-revalidate): the next
//! start sees fresh data, this one does not wait for the provider.
//!
//! The cache holds exactly what the settings file already holds a pointer
//! to (the subscription body behind the saved URL), so it is written
//! owner-only (`0600` on Unix) next to the settings file. Every failure —
//! missing file, corrupt JSON, a different source URL, a non-UTF-8 body —
//! is a cache *miss*, never an error: callers fall back to the fresh fetch.

use std::io::Write as _;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::settings::Settings;

/// Cache file name, next to `settings.json`.
const CACHE_FILE: &str = "subscription-cache.json";

/// Current cache format version; anything else is a miss.
const CACHE_VERSION: u64 = 1;

/// One cached subscription body with the headers that arrived with it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedSubscription {
    /// Subscription URL the body was fetched from.
    pub source: String,
    /// Raw response body.
    pub body: Vec<u8>,
    /// Response headers (`profile-title` and friends ride along).
    pub headers: Vec<(String, String)>,
    /// Fetch time, milliseconds since the Unix epoch.
    pub fetched_at_ms: u64,
}

/// File-backed subscription cache (see the module docs).
#[derive(Debug, Clone)]
pub struct SubscriptionCache {
    path: PathBuf,
}

impl SubscriptionCache {
    /// Cache at an explicit path (tests, custom settings locations).
    pub fn at(path: PathBuf) -> Self {
        Self { path }
    }

    /// The default cache location: `subscription-cache.json` next to the
    /// settings file, or `None` when no config directory is known.
    pub fn default_path() -> Option<PathBuf> {
        Settings::config_path().map(|path| path.with_file_name(CACHE_FILE))
    }

    /// The cache at [`Self::default_path`], if it has one.
    pub fn new_default() -> Option<Self> {
        Self::default_path().map(Self::at)
    }

    /// Cache file path.
    pub fn path(&self) -> &std::path::Path {
        &self.path
    }

    /// The cached body for `source`, or `None` on any miss (see module docs).
    pub fn load(&self, source: &str) -> Option<CachedSubscription> {
        // Only a regular file is a cache: a FIFO or a device at the path
        // would block or stream forever (the path is user-controlled). The
        // type is checked on the open descriptor, so the path cannot be
        // swapped between the check and the read.
        let text = crate::settings::read_regular_file(&self.path).ok()?;
        let document: serde_json::Value = serde_json::from_str(&text).ok()?;
        if document.get("version").and_then(serde_json::Value::as_u64) != Some(CACHE_VERSION) {
            return None;
        }
        let cached_source = document.get("source")?.as_str()?;
        if cached_source != source {
            return None;
        }
        let body = document.get("body")?.as_str()?;
        let headers = document
            .get("headers")
            .map(parse_headers)
            .unwrap_or_default();
        let fetched_at_ms = document
            .get("fetched_at_ms")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);
        Some(CachedSubscription {
            source: source.to_owned(),
            body: body.as_bytes().to_vec(),
            headers,
            fetched_at_ms,
        })
    }

    /// Stores `body`/`headers` for `source`, best effort: `false` when the
    /// body is not UTF-8 (subscription bodies are text; a binary body is
    /// left uncached rather than mangled) or the write fails. The write is
    /// tmp-file + rename so a crash mid-write cannot leave a torn cache.
    pub fn store(&self, source: &str, body: &[u8], headers: &[(String, String)]) -> bool {
        let Ok(body) = std::str::from_utf8(body) else {
            log::debug!("subscription cache: body is not UTF-8, not caching");
            return false;
        };
        let document = serde_json::json!({
            "version": CACHE_VERSION,
            "source": source,
            "fetched_at_ms": now_ms(),
            "headers": headers
                .iter()
                .map(|(name, value)| serde_json::json!([name, value]))
                .collect::<Vec<_>>(),
            "body": body,
        });
        let text = document.to_string();
        let Some(parent) = self.path.parent() else {
            return false;
        };
        if crate::settings::create_private_dir(parent).is_err() {
            return false;
        }
        // The temporary name is predictable (pid + counter): create it
        // exclusively so a file pre-created there by someone else is never
        // followed or reused, and retry with a fresh name on collision.
        let mut attempts = 0u32;
        let tmp = loop {
            let candidate = crate::settings::temporary_sibling(&self.path);
            match write_private(&candidate, &text) {
                Ok(()) => break candidate,
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists && attempts < 8 => {
                    attempts += 1;
                }
                Err(_) => return false,
            }
        };
        match std::fs::rename(&tmp, &self.path) {
            Ok(()) => true,
            Err(error) => {
                log::debug!(
                    "subscription cache: cannot install {}: {error}",
                    self.path.display()
                );
                let _ = std::fs::remove_file(&tmp);
                false
            }
        }
    }
}

/// Parses the `[name, value]` header pairs; malformed entries are skipped.
fn parse_headers(value: &serde_json::Value) -> Vec<(String, String)> {
    let Some(items) = value.as_array() else {
        return Vec::new();
    };
    items
        .iter()
        .filter_map(|item| {
            let pair = item.as_array()?;
            let name = pair.first()?.as_str()?;
            let value = pair.get(1)?.as_str()?;
            Some((name.to_owned(), value.to_owned()))
        })
        .collect()
}

/// Writes `text` readable by its owner only (the body carries subscription
/// tokens, like the settings file itself).
fn write_private(path: &std::path::Path, text: &str) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        // `create_new`: the temporary name is predictable, so an existing
        // file at it must make the open fail, never be followed or reused.
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        file.write_all(text.as_bytes())
    }
    #[cfg(not(unix))]
    {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)?;
        file.write_all(text.as_bytes())
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_cache(name: &str) -> SubscriptionCache {
        let dir =
            std::env::temp_dir().join(format!("svwin-subcache-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        SubscriptionCache::at(dir.join(CACHE_FILE))
    }

    #[test]
    fn concurrent_stores_keep_a_complete_cache() {
        // The startup load and the background refresh both store the body;
        // with one shared temporary name a store can rename the file another
        // is still writing (the cache then fails to parse and refetches) or
        // fail with "no such file".
        let cache = temp_cache("concurrent");
        let source = "https://example.com/sub";
        let body = "vless://x\n".repeat(4096);
        let threads: Vec<std::thread::JoinHandle<usize>> = (0..4)
            .map(|_| {
                let cache = cache.clone();
                let body = body.clone();
                std::thread::spawn(move || {
                    let mut errors = 0;
                    for _ in 0..25 {
                        if !cache.store(source, body.as_bytes(), &[]) {
                            errors += 1;
                        }
                    }
                    errors
                })
            })
            .collect();
        let errors: usize = threads
            .into_iter()
            .map(|thread| thread.join().expect("join"))
            .sum();
        assert_eq!(errors, 0, "every concurrent store must land");
        let loaded = cache.load(source).expect("the cache is still usable");
        assert_eq!(loaded.body, body.as_bytes());
    }

    #[cfg(unix)]
    #[test]
    fn a_non_regular_cache_path_is_a_miss_instead_of_blocking() {
        let dir = std::env::temp_dir().join(format!("svwin-subcache-fifo-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let fifo = dir.join(CACHE_FILE);
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("mkfifo runs");
        assert!(status.success());
        let cache = SubscriptionCache::at(fifo);
        let started = std::time::Instant::now();
        assert!(cache.load("https://example.com/sub").is_none());
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "the cache loader blocked on a FIFO"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn a_symlinked_cache_is_a_miss() {
        // O_NOFOLLOW: the cache opens the path itself, never a symlink target.
        use std::os::unix::fs::symlink;
        let dir =
            std::env::temp_dir().join(format!("svwin-subcache-symlink-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let target = dir.join("real.json");
        let real = SubscriptionCache::at(target.clone());
        assert!(real.store("https://example.com/sub", b"vless://x\n", &[]));
        let link = dir.join(CACHE_FILE);
        symlink(&target, &link).expect("symlink");
        let cache = SubscriptionCache::at(link);
        assert!(cache.load("https://example.com/sub").is_none());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn a_directory_cache_path_is_a_miss() {
        let dir = std::env::temp_dir().join(format!("svwin-subcache-dir-{}", std::process::id()));
        let path = dir.join(CACHE_FILE);
        std::fs::create_dir_all(&path).expect("dir");
        let cache = SubscriptionCache::at(path);
        let started = std::time::Instant::now();
        assert!(cache.load("https://example.com/sub").is_none());
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "the cache loader blocked on a directory"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn a_cache_path_swapped_under_the_loader_never_blocks() {
        // Same race oracle as the settings loader: a regular file and a FIFO
        // alternate at the path; open-then-check always returns.
        use std::sync::atomic::{AtomicBool, Ordering};
        let dir = std::env::temp_dir().join(format!("svwin-subcache-swap-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let path = dir.join(CACHE_FILE);
        let regular = dir.join("regular.json");
        let fifo = dir.join("fifo");
        let cache = SubscriptionCache::at(regular.clone());
        assert!(cache.store("https://example.com/sub", b"vless://x\n", &[]));
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("mkfifo runs");
        assert!(status.success());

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
        let worker_path = path.clone();
        let worker = std::thread::spawn(move || {
            let cache = SubscriptionCache::at(worker_path);
            for _ in 0..100 {
                let _ = cache.load("https://example.com/sub");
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
            "the cache loader blocked on a path swapped to a FIFO"
        );
        let _ = worker.join();
    }

    #[cfg(unix)]
    #[test]
    fn the_cache_file_is_private() {
        // The body carries the subscription token: owner-only like settings.
        use std::os::unix::fs::PermissionsExt as _;
        let cache = temp_cache("private");
        assert!(cache.store("https://example.com/sub", b"vless://x\n", &[]));
        let mode = std::fs::metadata(cache.path())
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[test]
    fn store_then_load_round_trips() {
        let cache = temp_cache("roundtrip");
        let headers = vec![("profile-title".to_owned(), "Provider".to_owned())];
        assert!(cache.store("https://example.com/sub", b"vless://x\n", &headers));
        let loaded = cache.load("https://example.com/sub").expect("hit");
        assert_eq!(loaded.body, b"vless://x\n");
        assert_eq!(loaded.headers, headers);
        assert!(loaded.fetched_at_ms > 0);
    }

    #[test]
    fn missing_corrupt_and_foreign_entries_are_misses() {
        let cache = temp_cache("misses");
        assert!(
            cache.load("https://example.com/sub").is_none(),
            "missing file"
        );
        std::fs::write(cache.path(), "not json").expect("seed corrupt");
        assert!(cache.load("https://example.com/sub").is_none(), "corrupt");
        assert!(cache.store("https://other.example/sub", b"vless://y\n", &[]));
        assert!(
            cache.load("https://example.com/sub").is_none(),
            "a different source never hits"
        );
        assert!(cache.load("https://other.example/sub").is_some());
    }

    #[test]
    fn non_utf8_body_is_not_cached() {
        let cache = temp_cache("nonutf8");
        assert!(!cache.store("https://example.com/sub", &[0xff, 0xfe], &[]));
        assert!(cache.load("https://example.com/sub").is_none());
    }

    #[test]
    fn wrong_version_is_a_miss() {
        let cache = temp_cache("version");
        let document = serde_json::json!({
            "version": 99,
            "source": "https://example.com/sub",
            "body": "vless://x\n",
        });
        std::fs::write(cache.path(), document.to_string()).expect("seed");
        assert!(cache.load("https://example.com/sub").is_none());
    }

    // -- T555: hostile files and concurrent access -------------------------

    #[cfg(unix)]
    #[test]
    fn a_device_cache_path_is_a_miss() {
        let started = std::time::Instant::now();
        assert!(
            SubscriptionCache::at("/dev/null".into())
                .load("https://example.com/sub")
                .is_none()
        );
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "the cache loader blocked on a device"
        );
    }

    #[test]
    fn truncated_and_oversized_caches_are_misses() {
        let cache = temp_cache("hostile-sizes");
        std::fs::write(cache.path(), r#"{"version":1,"source":"#).expect("truncated");
        assert!(cache.load("https://example.com/sub").is_none());
        std::fs::write(cache.path(), "x".repeat(8 * 1024 * 1024)).expect("oversized");
        let started = std::time::Instant::now();
        assert!(cache.load("https://example.com/sub").is_none());
        assert!(
            started.elapsed() < std::time::Duration::from_secs(10),
            "a large garbage cache must not hang the loader"
        );
        // The path is not poisoned: a store replaces the garbage.
        assert!(cache.store("https://example.com/sub", b"vless://x\n", &[]));
        assert!(cache.load("https://example.com/sub").is_some());
    }

    #[cfg(unix)]
    #[test]
    fn an_unreadable_cache_is_a_miss() {
        use std::os::unix::fs::PermissionsExt as _;
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let cache = temp_cache("unreadable");
        assert!(cache.store("https://example.com/sub", b"vless://x\n", &[]));
        std::fs::set_permissions(cache.path(), std::fs::Permissions::from_mode(0o000))
            .expect("chmod");
        assert!(cache.load("https://example.com/sub").is_none());
        let _ = std::fs::remove_dir_all(cache.path().parent().expect("parent"));
    }

    #[test]
    fn a_store_with_a_file_as_parent_is_false() {
        let dir =
            std::env::temp_dir().join(format!("svwin-subcache-parent-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let parent = dir.join("not-a-dir");
        std::fs::write(&parent, "x").expect("write");
        let cache = SubscriptionCache::at(parent.join(CACHE_FILE));
        assert!(!cache.store("https://example.com/sub", b"vless://x\n", &[]));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn storing_over_a_symlink_replaces_the_link_not_its_target() {
        use std::os::unix::fs::symlink;
        let dir =
            std::env::temp_dir().join(format!("svwin-subcache-save-link-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let target = dir.join("victim.json");
        std::fs::write(&target, "do not touch").expect("write");
        let path = dir.join(CACHE_FILE);
        symlink(&target, &path).expect("symlink");
        let cache = SubscriptionCache::at(path.clone());
        assert!(cache.store("https://example.com/sub", b"vless://x\n", &[]));
        assert_eq!(
            std::fs::read_to_string(&target).expect("target"),
            "do not touch",
            "the store must not write through the symlink"
        );
        assert!(
            !std::fs::symlink_metadata(&path)
                .expect("metadata")
                .file_type()
                .is_symlink()
        );
        assert!(cache.load("https://example.com/sub").is_some());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn a_symlink_swapped_under_the_cache_loader_is_never_followed() {
        use std::os::unix::fs::symlink;
        use std::sync::atomic::{AtomicBool, Ordering};

        let dir = std::env::temp_dir().join(format!(
            "svwin-subcache-symlink-swap-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("dir");
        let target = dir.join("real.json");
        let real = SubscriptionCache::at(target.clone());
        assert!(real.store("https://example.com/sub", b"vless://x\n", &[]));
        let fifo = dir.join("fifo");
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .expect("mkfifo runs")
                .success()
        );
        let path = dir.join(CACHE_FILE);
        symlink(&target, &path).expect("symlink");

        let stop = std::sync::Arc::new(AtomicBool::new(false));
        let swapper = {
            let stop = std::sync::Arc::clone(&stop);
            let path = path.clone();
            let target = target.clone();
            let fifo = fifo.clone();
            std::thread::spawn(move || {
                let mut flip = false;
                while !stop.load(Ordering::Relaxed) {
                    let destination = if flip { &fifo } else { &target };
                    flip = !flip;
                    let _ = std::fs::remove_file(&path);
                    let _ = symlink(destination, &path);
                }
            })
        };
        let (done, finished) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            let cache = SubscriptionCache::at(path);
            let mut never_followed = true;
            for _ in 0..300 {
                never_followed &= cache.load("https://example.com/sub").is_none();
            }
            let _ = done.send(never_followed);
        });
        let result = finished.recv_timeout(std::time::Duration::from_secs(10));
        stop.store(true, Ordering::Relaxed);
        let _ = swapper.join();
        let _ = std::fs::remove_dir_all(&dir);
        match result {
            Ok(never_followed) => assert!(never_followed, "a symlink was followed"),
            Err(_) => panic!("the cache loader blocked on a swapped symlink"),
        }
        let _ = worker.join();
    }

    #[cfg(unix)]
    #[test]
    fn a_temporary_cache_name_cannot_be_hijacked_with_a_symlink() {
        // The temporary name is predictable (pid + counter): a symlink
        // pre-created there must make the open fail instead of redirecting
        // the write into its target.
        use std::os::unix::fs::symlink;
        let dir =
            std::env::temp_dir().join(format!("svwin-subcache-tmp-link-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let victim = dir.join("victim");
        std::fs::write(&victim, "do not touch").expect("write");
        let temporary = crate::settings::temporary_sibling(&dir.join(CACHE_FILE));
        symlink(&victim, &temporary).expect("symlink");
        let error = write_private(&temporary, "secret").expect_err("a symlink is not a temporary");
        assert_eq!(error.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(
            std::fs::read_to_string(&victim).expect("victim"),
            "do not touch"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn a_created_cache_directory_is_private() {
        // The cached body carries the subscription token: a directory the
        // store creates gets the same 0700 as the settings directory, while
        // an existing directory keeps its mode (see create_private_dir).
        use std::os::unix::fs::PermissionsExt as _;
        let dir = std::env::temp_dir().join(format!(
            "svwin-subcache-private-dir-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        let cache = SubscriptionCache::at(dir.join(CACHE_FILE));
        assert!(cache.store("https://example.com/sub", b"vless://x\n", &[]));
        let mode = std::fs::metadata(&dir)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(mode, 0o700);
    }
}
