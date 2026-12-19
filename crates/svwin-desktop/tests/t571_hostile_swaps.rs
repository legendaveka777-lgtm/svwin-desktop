//! T571: independent re-check of the T555 descriptor discipline.
//!
//! One test in this file on purpose: it samples the process-wide
//! `/proc/self/fd` count, which neighbouring tests would disturb. The worker
//! runs in its own thread with a deadline, so a regression to a blocking open
//! fails the test instead of hanging the suite.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use svwin_desktop::config::{LoadOptions, load};
use svwin_desktop::settings::Settings;

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "svwin-t571-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).expect("temp dir");
    dir
}

fn mkfifo(path: &Path) {
    assert!(
        std::process::Command::new("mkfifo")
            .arg(path)
            .status()
            .expect("mkfifo runs")
            .success()
    );
}

fn open_descriptors() -> usize {
    std::fs::read_dir("/proc/self/fd").expect("procfs").count()
}

#[test]
fn hostile_swaps_never_block_or_leak_descriptors() {
    let dir = temp_dir("swap");
    let regular = dir.join("regular.json");
    std::fs::write(
        &regular,
        r#"{"api_version":1,"outbounds":[{"protocol":"freedom"}]}"#,
    )
    .expect("write");
    let fifo = dir.join("fifo");
    mkfifo(&fifo);
    let directory = dir.join("directory");
    std::fs::create_dir(&directory).expect("dir");
    let large = dir.join("large.json");
    std::fs::File::create(&large)
        .expect("large")
        .set_len(64 * 1024 * 1024)
        .expect("sparse");

    let (done, finished) = std::sync::mpsc::channel();
    let root = dir.clone();
    let worker = std::thread::spawn(move || {
        let path = root.join("config.json");
        let settings_path = root.join("settings.json");
        let settings_regular = root.join("settings-regular.json");
        std::fs::write(&settings_regular, r#"{"socks_port":2080}"#).expect("write");

        let stop = Arc::new(AtomicBool::new(false));
        let swapper = {
            let stop = Arc::clone(&stop);
            let path = path.clone();
            let settings_path = settings_path.clone();
            let targets = [
                regular.clone(),
                fifo.clone(),
                directory.clone(),
                PathBuf::from("/dev/null"),
            ];
            let settings_targets = [settings_regular.clone(), fifo.clone()];
            std::thread::spawn(move || {
                let mut index = 0usize;
                while !stop.load(Ordering::Relaxed) {
                    let _ = std::fs::remove_file(&path);
                    let _ = std::os::unix::fs::symlink(&targets[index % targets.len()], &path);
                    let _ = std::fs::remove_file(&settings_path);
                    let _ = std::fs::hard_link(
                        &settings_targets[index % settings_targets.len()],
                        &settings_path,
                    );
                    index += 1;
                }
            })
        };

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let options = LoadOptions {
            hwid: Some("t571-hwid".to_owned()),
            ..LoadOptions::default()
        };
        let source = path.to_str().expect("utf-8 path").to_owned();

        // Warm up the runtime and the blocking pool before the baseline.
        for _ in 0..100 {
            let _ = runtime.block_on(load(&source, &options));
            let _ = Settings::load_from(&settings_path);
        }
        // A large regular file is read whole (known T516 limit) but must
        // complete and give its descriptor back.
        let large_started = Instant::now();
        let _ = runtime.block_on(load(large.to_str().expect("utf-8"), &options));
        let large_elapsed = large_started.elapsed();

        let before = open_descriptors();
        let started = Instant::now();
        for _ in 0..1000 {
            let _ = runtime.block_on(load(&source, &options));
            let _ = Settings::load_from(&settings_path);
        }
        let elapsed = started.elapsed();
        let after = open_descriptors();

        stop.store(true, Ordering::Relaxed);
        let _ = swapper.join();
        let _ = done.send((before, after, elapsed, large_elapsed));
    });
    let result = finished.recv_timeout(Duration::from_secs(90));
    let _ = std::fs::remove_dir_all(&dir);
    let (before, after, elapsed, large_elapsed) =
        result.expect("a blocking open: the swap never returned");
    let _ = worker.join();

    assert!(
        large_elapsed < Duration::from_secs(30),
        "64 MiB source took {large_elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_secs(60),
        "1000 swapped loads took {elapsed:?}"
    );
    assert!(
        after <= before + 2,
        "descriptors leaked across swapped loads: {before} -> {after}"
    );
    println!(
        "swapped loads: 1000 config + 1000 settings in {elapsed:?}, fds {before} -> {after}; 64 MiB source {large_elapsed:?}"
    );
}
