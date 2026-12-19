//! T555: the real CLI's exit code and message for `--config` inputs.
//!
//! Only the failure paths are spawned: a runnable configuration starts the
//! daemon and listens. The child gets a private settings path and config
//! root, so the live settings of the user are never read or written.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// Parses as a link but cannot become an outbound (`pbk` is not a key).
const BROKEN_REALITY: &str = "vless://b831381d-6324-4d53-ad4f-8cda48b30811@127.0.0.1:443\
    ?encryption=none&security=reality&sni=example.com&pbk=short#Broken";

const UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "svwin-desktop-cli-{}-{name}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).expect("dir");
    dir
}

fn run_cli(dir: &Path, config: &str) -> Output {
    Command::new(env!("CARGO_BIN_EXE_svwin-desktop"))
        .arg("--settings")
        .arg(dir.join("settings.json"))
        .arg("run")
        .arg("--config")
        .arg(config)
        .arg("--hwid")
        .arg("test-hwid")
        .arg("--no-health")
        .arg("--no-sub-refresh")
        .env("SVWIN_CONFIG_DIR", dir)
        .env("XDG_CONFIG_HOME", dir)
        .env("RUST_LOG", "off")
        .output()
        .expect("the CLI runs")
}

#[test]
fn a_broken_share_link_list_exits_1_with_the_line_reasons() {
    let dir = temp_dir("share-list");
    let config = dir.join("list.txt");
    std::fs::write(&config, format!("{BROKEN_REALITY}\n{BROKEN_REALITY}\n")).expect("write");
    let output = run_cli(&dir, config.to_str().expect("utf-8"));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "stderr: {stderr}");
    assert!(stderr.contains("share link list"), "{stderr}");
    assert!(
        stderr.contains("line 1") && stderr.contains("line 2"),
        "{stderr}"
    );
    assert!(!stderr.contains("invalid JSON"), "{stderr}");
    assert!(!stderr.contains(UUID), "the link is not echoed: {stderr}");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn a_missing_config_file_exits_1_with_its_path() {
    let dir = temp_dir("missing");
    let missing = dir.join("absent.json");
    let output = run_cli(&dir, missing.to_str().expect("utf-8"));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "stderr: {stderr}");
    assert!(stderr.contains("absent.json"), "{stderr}");
    assert!(stderr.contains("not found"), "{stderr}");
    let _ = std::fs::remove_dir_all(dir);
}
