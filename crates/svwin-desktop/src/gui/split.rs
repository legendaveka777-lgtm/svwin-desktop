//! Control channel of the TUN daemon for per-app split tunneling.
//!
//! The desktop daemon (T143) exposes a Unix socket that accepts one JSON
//! request per line. This module is the client used by the GUI and the
//! engine:
//!
//! ```text
//! {"cmd":"set_apps","apps":["firefox","telegram"]}
//! ```
//!
//! This matches `svwin-desktop` (`control.rs`): the TUN process binds
//! `$XDG_RUNTIME_DIR/svwin-tun.sock` and answers each request with one JSON
//! line. The path can be overridden with `SVWIN_SPLIT_SOCKET`. When the daemon
//! is not running, [`apply`] reports the reason and the GUI shows the selection
//! as local-only.

use std::path::{Path, PathBuf};

/// Socket file name inside `$XDG_RUNTIME_DIR`.
pub const SOCKET_FILE: &str = "svwin-tun.sock";

/// Control socket path (environment override wins).
pub fn socket_path() -> PathBuf {
    if let Some(value) = std::env::var_os("SVWIN_SPLIT_SOCKET").filter(|value| !value.is_empty()) {
        return PathBuf::from(value);
    }
    std::env::var_os("XDG_RUNTIME_DIR")
        .filter(|value| !value.is_empty())
        .map_or_else(
            || PathBuf::from("/run/user/0").join(SOCKET_FILE),
            |dir| PathBuf::from(dir).join(SOCKET_FILE),
        )
}

/// Whether the control socket accepts connections.
pub fn available() -> bool {
    #[cfg(unix)]
    {
        std::os::unix::net::UnixStream::connect(socket_path()).is_ok()
    }
    #[cfg(not(unix))]
    {
        false
    }
}

/// Sends the allowed application names to the daemon at [`socket_path`].
///
/// # Errors
///
/// A human-readable message when the socket is missing, refuses the
/// connection or cannot be written.
pub fn apply(apps: &[String]) -> Result<(), String> {
    #[cfg(unix)]
    {
        apply_at(&socket_path(), apps)
    }
    #[cfg(not(unix))]
    {
        let _ = apps;
        Err("сплит-туннель поддерживается только на Linux".to_owned())
    }
}

/// [`apply`] against an explicit socket path.
///
/// The daemon's answer is read back: a rejected selection (for example in the
/// full-tunnel mode, which has no cgroup) is an error, not a silent success.
///
/// # Errors
///
/// Same as [`apply`], plus the error text returned by the daemon.
#[cfg(unix)]
pub fn apply_at(path: &Path, apps: &[String]) -> Result<(), String> {
    use std::io::{BufRead, BufReader, Write};
    use std::time::Duration;

    let mut stream = std::os::unix::net::UnixStream::connect(path)
        .map_err(|error| format!("демон TUN не отвечает: {error}"))?;
    let _ = stream.set_write_timeout(Some(Duration::from_millis(300)));
    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
    stream
        .write_all(request(apps).as_bytes())
        .map_err(|error| format!("не удалось отправить список приложений: {error}"))?;
    let mut line = String::new();
    BufReader::new(stream)
        .read_line(&mut line)
        .map_err(|error| format!("демон TUN не ответил: {error}"))?;
    let response: serde_json::Value = serde_json::from_str(line.trim())
        .map_err(|error| format!("ответ демона TUN не разобран: {error}"))?;
    if response.get("ok").and_then(serde_json::Value::as_bool) == Some(true) {
        return Ok(());
    }
    Err(response
        .get("error")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("демон TUN отклонил команду")
        .to_owned())
}

/// JSON line understood by the daemon.
pub fn request(apps: &[String]) -> String {
    let request = serde_json::json!({
        "cmd": "set_apps",
        "apps": apps,
    });
    format!("{request}\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_is_one_json_line() {
        let apps = vec!["firefox".to_owned(), "telegram".to_owned()];
        let line = request(&apps);
        assert!(line.ends_with('\n'));
        assert_eq!(line.matches('\n').count(), 1);
        let parsed: serde_json::Value = serde_json::from_str(line.trim()).expect("json");
        assert_eq!(parsed["cmd"], "set_apps");
        assert_eq!(parsed["apps"][0], "firefox");
        assert_eq!(parsed["apps"][1], "telegram");
    }

    #[test]
    fn missing_socket_reports_a_human_message() {
        let path = std::env::temp_dir().join(format!(
            "svwin-split-missing-{}-{}.sock",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |time| time.subsec_nanos())
        ));
        let error = apply_at(&path, &["code".to_owned()]).expect_err("missing socket");
        assert!(error.contains("демон TUN"), "{error}");
    }

    #[cfg(unix)]
    fn temp_socket(name: &str) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!(
            "svwin-split-{name}-{}-{}.sock",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |time| time.subsec_nanos())
        ));
        let _ = std::fs::remove_file(&path);
        path
    }

    /// Accepts one request, returns it and writes `reply` back.
    #[cfg(unix)]
    fn fake_daemon(
        listener: std::os::unix::net::UnixListener,
        reply: &'static str,
    ) -> std::thread::JoinHandle<String> {
        use std::io::{BufRead, BufReader, Write};

        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut line = String::new();
            BufReader::new(stream.try_clone().expect("clone"))
                .read_line(&mut line)
                .expect("read");
            stream.write_all(reply.as_bytes()).expect("reply");
            line
        })
    }

    #[cfg(unix)]
    #[test]
    fn sends_the_selection_to_a_listening_daemon() {
        let path = temp_socket("ok");
        let listener = std::os::unix::net::UnixListener::bind(&path).expect("bind");
        let reader = fake_daemon(listener, "{\"ok\":true,\"status\":{}}\n");
        apply_at(&path, &["firefox".to_owned()]).expect("apply");
        let line = reader.join().expect("thread");
        let _ = std::fs::remove_file(&path);
        let parsed: serde_json::Value = serde_json::from_str(line.trim()).expect("json");
        assert_eq!(parsed["apps"][0], "firefox");
    }

    #[cfg(unix)]
    #[test]
    fn daemon_rejection_is_reported() {
        let path = temp_socket("reject");
        let listener = std::os::unix::net::UnixListener::bind(&path).expect("bind");
        let reader = fake_daemon(
            listener,
            "{\"ok\":false,\"error\":\"per-app control requires --split-apps\"}\n",
        );
        let error = apply_at(&path, &[]).expect_err("rejected");
        assert!(error.contains("per-app control"), "{error}");
        reader.join().expect("thread");
        let _ = std::fs::remove_file(&path);
    }
}
