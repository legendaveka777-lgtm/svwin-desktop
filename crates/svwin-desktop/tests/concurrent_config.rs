//! T555: concurrent saves and loads of the desktop settings and of the
//! subscription cache.
//!
//! These run in their own process (not in the lib test binary): they hold
//! dozens of descriptors for their whole life, and a neighbouring test that
//! samples the process-wide `/proc/self/fd` counter would see them as a leak.
//! The invariant here is the atomic rename: a reader always sees one complete
//! document, never a torn file and never a missing path.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use svwin_desktop::settings::{SETTINGS_FILE, Settings};
use svwin_desktop::subcache::SubscriptionCache;

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("svwin-concurrent-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    dir
}

#[test]
fn concurrent_settings_writers_and_readers_never_observe_a_torn_document() {
    let dir = temp_dir("settings");
    let path = dir.join(SETTINGS_FILE);
    Settings {
        subscription_url: Some("https://seed.example/sub".to_owned()),
        ..Settings::default()
    }
    .save_to(&path)
    .expect("seed");
    let stop = Arc::new(AtomicBool::new(false));
    let torn = Arc::new(AtomicUsize::new(0));
    let writers: Vec<std::thread::JoinHandle<()>> = (0..6)
        .map(|index| {
            let path = path.clone();
            std::thread::spawn(move || {
                let settings = Settings {
                    hwid_value: format!("writer-{index}-{}", "ab".repeat(64 * 1024)),
                    subscription_url: Some(format!("https://writer{index}.example/sub")),
                    ..Settings::default()
                };
                for _ in 0..20 {
                    settings
                        .save_to(&path)
                        .expect("every concurrent save lands");
                }
            })
        })
        .collect();
    let readers: Vec<std::thread::JoinHandle<()>> = (0..6)
        .map(|_| {
            let path = path.clone();
            let stop = Arc::clone(&stop);
            let torn = Arc::clone(&torn);
            std::thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    let settings = Settings::load_from(&path);
                    let Some(url) = settings.subscription_url.as_deref() else {
                        // Only a torn/non-JSON document loses every field.
                        torn.fetch_add(1, Ordering::Relaxed);
                        continue;
                    };
                    // A complete writer document pairs its own hwid with its
                    // own subscription.
                    if let Some(index) = url
                        .strip_prefix("https://writer")
                        .and_then(|rest| rest.split('.').next())
                    {
                        assert!(
                            settings.hwid_value.starts_with(&format!("writer-{index}-")),
                            "mixed document: {url} with {:?}",
                            settings.hwid_value
                        );
                    }
                }
            })
        })
        .collect();
    for writer in writers {
        writer.join().expect("writer");
    }
    stop.store(true, Ordering::Relaxed);
    for reader in readers {
        reader.join().expect("reader");
    }
    assert_eq!(
        torn.load(Ordering::Relaxed),
        0,
        "a reader saw a torn or missing document"
    );
    let installed = Settings::load_from(&path);
    let url = installed.subscription_url.expect("final subscription");
    let index = url
        .strip_prefix("https://writer")
        .and_then(|rest| rest.split('.').next())
        .expect("one writer document");
    assert!(
        installed
            .hwid_value
            .starts_with(&format!("writer-{index}-"))
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn concurrent_cache_stores_and_loads_never_observe_a_torn_cache() {
    let dir = temp_dir("subcache");
    let cache = SubscriptionCache::at(dir.join("subscription-cache.json"));
    let source = "https://example.com/sub";
    assert!(cache.store(source, b"vless://seed\n", &[]));
    let stop = Arc::new(AtomicBool::new(false));
    let bad = Arc::new(AtomicUsize::new(0));
    let writers: Vec<std::thread::JoinHandle<()>> = (0..6)
        .map(|index| {
            let cache = cache.clone();
            std::thread::spawn(move || {
                for round in 0..20 {
                    let body = format!("vless://writer-{index}-{round}\n");
                    assert!(cache.store(source, body.as_bytes(), &[]));
                }
            })
        })
        .collect();
    let readers: Vec<std::thread::JoinHandle<()>> = (0..6)
        .map(|_| {
            let cache = cache.clone();
            let stop = Arc::clone(&stop);
            let bad = Arc::clone(&bad);
            std::thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    match cache.load(source) {
                        Some(cached) => {
                            let text = String::from_utf8(cached.body).expect("utf-8 body");
                            assert!(
                                text.starts_with("vless://") && text.ends_with('\n'),
                                "torn body: {text:?}"
                            );
                        }
                        None => {
                            bad.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
            })
        })
        .collect();
    for writer in writers {
        writer.join().expect("writer");
    }
    stop.store(true, Ordering::Relaxed);
    for reader in readers {
        reader.join().expect("reader");
    }
    assert_eq!(
        bad.load(Ordering::Relaxed),
        0,
        "a reader saw a torn or missing cache"
    );
    let installed = cache.load(source).expect("final cache");
    let text = String::from_utf8(installed.body).expect("utf-8");
    assert!(text.starts_with("vless://writer-"), "{text:?}");
    let _ = std::fs::remove_dir_all(dir);
}
