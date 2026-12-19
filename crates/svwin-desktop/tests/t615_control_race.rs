//! T615 stress oracles for the control socket, with real child processes:
//! simultaneous instances on one path, a SIGKILLed instance, 100 restart
//! cycles with an fd check and the `SUDO_UID` ownership policy. Everything
//! runs in temporary directories - never on the live socket.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus};
use std::sync::Arc;
use std::time::{Duration, Instant};

use svwin_desktop::control::{self, ControlRequest, ControlStatus, Handler};
use tokio::sync::watch;

/// Name of the probe test that a parent test re-executes as a child process.
const CHILD_TEST: &str = "t615_child_probe";

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "svwin-t615-{}-{name}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).expect("dir");
    dir
}

fn status() -> ControlStatus {
    ControlStatus {
        running: true,
        tun: "tun9".to_owned(),
        cgroup: String::new(),
        apps: Vec::new(),
        pids: Vec::new(),
        rx_bytes: 0,
        tx_bytes: 0,
        connections: 0,
        total_connections: 0,
        uptime_ms: 0,
        server: None,
        health: None,
    }
}

fn handler() -> Handler {
    Arc::new(|_| Ok(status()))
}

fn current_exe() -> PathBuf {
    std::env::current_exe().expect("test executable")
}

fn open_fds() -> usize {
    std::fs::read_dir("/proc/self/fd")
        .map(Iterator::count)
        .unwrap_or(0)
}

async fn wait_for_answer(path: &Path) {
    for _ in 0..200 {
        if control::request(path, &ControlRequest::Status)
            .await
            .is_ok()
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the control server on {} never answered", path.display());
}

fn child_command(mode: &str) -> Command {
    let mut command = Command::new(current_exe());
    command.args(["--exact", CHILD_TEST, "--test-threads", "1"]);
    command.env("SVWIN_T615_CHILD", mode);
    command
}

fn wait_for_exit(child: &mut Child, limit: Duration) -> ExitStatus {
    let deadline = Instant::now() + limit;
    loop {
        if let Some(status) = child.try_wait().expect("try_wait") {
            return status;
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("the child process did not finish within {limit:?}");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn wait_for_file(path: &Path, limit: Duration) {
    let deadline = Instant::now() + limit;
    while !path.exists() {
        assert!(
            Instant::now() < deadline,
            "{} never appeared",
            path.display()
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn run_child(mode: &str, envs: &[(&str, &str)]) -> ExitStatus {
    let mut command = child_command(mode);
    for (key, value) in envs {
        command.env(key, value);
    }
    let mut child = command.spawn().expect("spawn the child");
    wait_for_exit(&mut child, Duration::from_secs(120))
}

/// The child side of the stress tests: does nothing unless a parent test
/// re-executed the binary with `SVWIN_T615_CHILD` set.
#[tokio::test]
async fn t615_child_probe() {
    let Ok(mode) = std::env::var("SVWIN_T615_CHILD") else {
        return;
    };
    match mode.as_str() {
        "restart" => restart_cycles().await,
        "sudo" => sudo_policy(),
        "hold" => hold(),
        other => panic!("unknown child mode {other}"),
    }
}

/// 100 bind/serve/shutdown cycles: every socket must be gone afterwards, the
/// directory empty, and the descriptor count stable (a leak per cycle would
/// add at least 100 descriptors).
async fn restart_cycles() {
    let directory = temp_dir("restart-child");
    let path = directory.join(control::SOCKET_FILE);
    let before = open_fds();
    for cycle in 0..100 {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let server = tokio::spawn({
            let path = path.clone();
            let handler = handler();
            async move { control::serve(&path, handler, shutdown_rx).await }
        });
        wait_for_answer(&path).await;
        shutdown_tx.send(true).expect("shutdown");
        server.await.expect("join").expect("serve");
        assert!(
            !path.exists(),
            "cycle {cycle}: the socket file was left behind"
        );
        let leftovers = std::fs::read_dir(&directory)
            .expect("read the directory")
            .count();
        assert_eq!(leftovers, 0, "cycle {cycle}: directory leftovers");
    }
    let after = open_fds();
    assert!(
        after <= before,
        "descriptor leak over 100 restarts: {before} -> {after}"
    );
    let _ = std::fs::remove_dir_all(&directory);
}

/// The ownership policy of the TUN helper: the socket directory must belong
/// to the invoking user (`SUDO_UID` under sudo, the effective user
/// otherwise). `SVWIN_T615_EXPECT` is `0` for a refusal or `1` for success.
fn sudo_policy() {
    let directory = temp_dir("sudo-child");
    let path = directory.join(control::SOCKET_FILE);
    let expected = std::env::var("SVWIN_T615_EXPECT").expect("expected outcome");
    let result = control::bind(&path);
    match expected.as_str() {
        "0" => {
            let error = result.expect_err("a foreign directory must be refused");
            assert_eq!(
                error.kind(),
                std::io::ErrorKind::PermissionDenied,
                "{error}"
            );
        }
        "1" => {
            let bound = result.expect("the invoking user's directory must be accepted");
            drop(bound);
        }
        other => panic!("bad SVWIN_T615_EXPECT {other}"),
    }
    let _ = std::fs::remove_dir_all(&directory);
}

/// Binds the path and holds it until the stop file appears (or 60 s pass),
/// signalling success with the ready file. Used for the cross-process race
/// and the SIGKILL scenario.
fn hold() {
    let path = PathBuf::from(std::env::var_os("SVWIN_T615_HOLD").expect("hold path"));
    let ready = PathBuf::from(std::env::var_os("SVWIN_T615_READY").expect("ready file"));
    let stop = PathBuf::from(std::env::var_os("SVWIN_T615_STOP").expect("stop file"));
    match control::bind(&path) {
        Ok(bound) => {
            std::fs::write(&ready, b"ok").expect("ready file");
            let deadline = Instant::now() + Duration::from_secs(60);
            while Instant::now() < deadline && !stop.exists() {
                std::thread::sleep(Duration::from_millis(20));
            }
            drop(bound);
        }
        Err(error) => {
            eprintln!("BIND_ERR {error}");
            std::process::exit(3);
        }
    }
}

/// Three real processes start on one path at once: exactly one may bind it,
/// the others must fail with an address-in-use error, and the winner keeps a
/// live socket that is removed only when the winner exits.
#[test]
fn concurrent_processes_never_both_win_the_same_socket_path() {
    for round in 0..10 {
        let directory = temp_dir(&format!("race-proc-{round}"));
        let path = directory.join(control::SOCKET_FILE);
        drop(std::os::unix::net::UnixListener::bind(&path).expect("stale socket"));
        let mut children = Vec::new();
        let mut files = Vec::new();
        for index in 0..3 {
            let ready = directory.join(format!("ready-{index}"));
            let stop = directory.join(format!("stop-{index}"));
            let child = child_command("hold")
                .env("SVWIN_T615_HOLD", &path)
                .env("SVWIN_T615_READY", &ready)
                .env("SVWIN_T615_STOP", &stop)
                .spawn()
                .expect("spawn the contender");
            children.push(child);
            files.push((ready, stop));
        }
        // Wait until every contender either won (ready file) or exited.
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            let settled = children.iter_mut().zip(&files).all(|(child, (ready, _))| {
                ready.exists() || child.try_wait().expect("try_wait").is_some()
            });
            if settled {
                break;
            }
            assert!(Instant::now() < deadline, "the contenders did not settle");
            std::thread::sleep(Duration::from_millis(10));
        }
        let winners: Vec<usize> = files
            .iter()
            .enumerate()
            .filter(|(_, (ready, _))| ready.exists())
            .map(|(index, _)| index)
            .collect();
        assert_eq!(
            winners.len(),
            1,
            "round {round}: {} processes won the same path",
            winners.len()
        );
        // The winner's socket is live while it holds it.
        std::os::unix::net::UnixStream::connect(&path).expect("the winner's socket is live");
        let winner = winners[0];
        std::fs::write(&files[winner].1, b"stop").expect("stop the winner");
        for (index, child) in children.iter_mut().enumerate() {
            let status = wait_for_exit(child, Duration::from_secs(60));
            if index == winner {
                assert!(status.success(), "the winner exited with {status}");
            } else {
                assert_eq!(status.code(), Some(3), "a loser exited with {status}");
            }
        }
        assert!(!path.exists(), "round {round}: the winner left its socket");
        let _ = std::fs::remove_dir_all(&directory);
    }
}

/// A SIGKILLed instance leaves a stale socket file; the next instance must
/// replace it and serve normally.
#[tokio::test]
async fn a_sigkilled_instance_leaves_a_stale_socket_that_is_replaced() {
    let directory = temp_dir("sigkill");
    let path = directory.join(control::SOCKET_FILE);
    let ready = directory.join("ready");
    let stop = directory.join("stop");
    let mut child = child_command("hold")
        .env("SVWIN_T615_HOLD", &path)
        .env("SVWIN_T615_READY", &ready)
        .env("SVWIN_T615_STOP", &stop)
        .spawn()
        .expect("spawn");
    wait_for_file(&ready, Duration::from_secs(60));
    assert!(path.exists(), "the held socket must exist");
    child.kill().expect("SIGKILL");
    let status = child.wait().expect("wait");
    assert!(!status.success(), "the killed child must not exit cleanly");
    assert!(path.exists(), "the stale socket file must survive SIGKILL");
    assert!(
        std::os::unix::net::UnixStream::connect(&path).is_err(),
        "the stale socket must refuse connections"
    );
    // The next instance replaces the stale file and serves.
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server = tokio::spawn({
        let path = path.clone();
        let handler = handler();
        async move { control::serve(&path, handler, shutdown_rx).await }
    });
    wait_for_answer(&path).await;
    shutdown_tx.send(true).expect("shutdown");
    server.await.expect("join").expect("serve");
    assert!(!path.exists());
    let _ = std::fs::remove_dir_all(&directory);
}

/// 100 bind/serve/shutdown cycles in a fresh process: every socket is
/// removed, the directory stays empty and the descriptor count is stable.
#[test]
fn a_hundred_restart_cycles_do_not_leak_descriptors() {
    assert!(
        run_child("restart", &[]).success(),
        "the restart cycles failed"
    );
}

/// The `SUDO_UID` ownership policy in a fresh process: a directory owned by
/// the effective user is refused when `SUDO_UID` names another user, and
/// accepted when it names the effective user.
#[test]
fn the_sudo_uid_policy_is_enforced_in_a_fresh_process() {
    let output = Command::new("id").arg("-u").output().expect("id -u");
    let uid = String::from_utf8(output.stdout)
        .expect("utf8")
        .trim()
        .to_owned();
    assert!(
        run_child(
            "sudo",
            &[
                ("SUDO_UID", "0"),
                ("SUDO_GID", "0"),
                ("SVWIN_T615_EXPECT", "0"),
            ]
        )
        .success(),
        "a directory of the effective user must be refused when SUDO_UID names another user"
    );
    assert!(
        run_child(
            "sudo",
            &[
                ("SUDO_UID", &uid),
                ("SUDO_GID", "0"),
                ("SVWIN_T615_EXPECT", "1"),
            ]
        )
        .success(),
        "the invoking user's directory must be accepted"
    );
}
