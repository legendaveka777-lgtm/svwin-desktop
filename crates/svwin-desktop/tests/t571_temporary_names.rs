//! T571: the exclusive temporary names of the settings and cache writes,
//! attacked ahead of time.
//!
//! One test in this file on purpose: the temporary counter is process-wide and
//! starts at zero, so a fresh process lets the test place foreign objects at
//! the *next* names and prove the retry loop (not just `write_private`) skips
//! them. In the shared lib test binary other tests advance the counter and the
//! attack would miss.
//!
//! The name format is the documented one (`.{name}.tmp.{pid}.{counter}`); a
//! change of the format or of the retry budget must update this test, which is
//! exactly the regression it guards.

use std::path::{Path, PathBuf};

use svwin_desktop::settings::{SETTINGS_FILE, Settings, SettingsError};
use svwin_desktop::subcache::SubscriptionCache;

fn temp_dir() -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "svwin-t571-names-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).expect("temp dir");
    dir
}

fn temporary_name(dir: &Path, file: &str, counter: u64) -> PathBuf {
    dir.join(format!(".{file}.tmp.{}.{counter}", std::process::id()))
}

#[test]
fn hostile_objects_at_the_next_temporary_names_are_skipped_or_fail_closed() {
    let dir = temp_dir();
    let settings_path = dir.join(SETTINGS_FILE);
    let cache_path = dir.join("subscription-cache.json");

    // 1. Five directories occupy the first five temporary names: the save
    //    must retry past them and succeed on the sixth.
    let hijacked_dirs: Vec<PathBuf> = (0..5)
        .map(|counter| temporary_name(&dir, SETTINGS_FILE, counter))
        .collect();
    for path in &hijacked_dirs {
        std::fs::create_dir(path).expect("hijack dir");
    }
    Settings::default()
        .save_to(&settings_path)
        .expect("save retries past the directories");
    for path in &hijacked_dirs {
        assert!(path.is_dir(), "a foreign directory was replaced");
        assert_eq!(
            std::fs::read_dir(path).expect("read").count(),
            0,
            "something was written into a foreign directory"
        );
    }
    let installed = std::fs::read_to_string(&settings_path).expect("settings installed");

    // 2. Five plain files occupy the next five names of the cache write: the
    //    store must retry past them, not reuse or truncate them.
    let hijacked_files: Vec<PathBuf> = (6..11)
        .map(|counter| temporary_name(&dir, "subscription-cache.json", counter))
        .collect();
    for (index, path) in hijacked_files.iter().enumerate() {
        std::fs::write(path, format!("hijacked-{index}")).expect("hijack file");
    }
    let cache = SubscriptionCache::at(cache_path.clone());
    assert!(cache.store("https://example.com/sub", b"vless://x\n", &[]));
    for (index, path) in hijacked_files.iter().enumerate() {
        assert_eq!(
            std::fs::read_to_string(path).expect("still there"),
            format!("hijacked-{index}"),
            "a foreign file at a temporary name was reused"
        );
    }
    assert!(cache.load("https://example.com/sub").is_some());

    // 3. Nine files occupy every name the save may try: it must fail closed
    //    (no rename, no write into the foreign files), not loop forever.
    let exhausted: Vec<PathBuf> = (12..21)
        .map(|counter| temporary_name(&dir, SETTINGS_FILE, counter))
        .collect();
    for (index, path) in exhausted.iter().enumerate() {
        std::fs::write(path, format!("exhausted-{index}")).expect("hijack file");
    }
    let error = Settings::default()
        .save_to(&settings_path)
        .expect_err("no free temporary name is an error, not a reuse");
    assert!(matches!(error, SettingsError::Io { .. }), "{error:?}");
    for (index, path) in exhausted.iter().enumerate() {
        assert_eq!(
            std::fs::read_to_string(path).expect("still there"),
            format!("exhausted-{index}")
        );
    }
    assert_eq!(
        std::fs::read_to_string(&settings_path).expect("settings"),
        installed,
        "a failed save left the installed document untouched"
    );

    // 4. The same budget for the cache store: it reports `false` and leaves
    //    the foreign files alone.
    let cache_exhausted: Vec<PathBuf> = (21..30)
        .map(|counter| temporary_name(&dir, "subscription-cache.json", counter))
        .collect();
    for (index, path) in cache_exhausted.iter().enumerate() {
        std::fs::write(path, format!("cache-exhausted-{index}")).expect("hijack file");
    }
    assert!(!cache.store("https://example.com/other", b"vless://y\n", &[]));
    for (index, path) in cache_exhausted.iter().enumerate() {
        assert_eq!(
            std::fs::read_to_string(path).expect("still there"),
            format!("cache-exhausted-{index}")
        );
    }

    let _ = std::fs::remove_dir_all(dir);
}
