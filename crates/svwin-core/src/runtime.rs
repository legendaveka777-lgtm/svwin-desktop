//! Construction of the tunnel tokio runtime (T186).
//!
//! Both production entry points — the desktop/CLI binary and the Android
//! JNI boundary — used to take tokio's defaults: one worker per *logical*
//! core (12 on a 6-core SMT desktop, 8 on a phone with little cores) and a
//! `spawn_blocking` pool capped at 512 threads. The measurements in
//! `docs/bench/runtime-tuning.md` show that past 4 workers nothing on the
//! tunnel data plane gets faster: a single flow is protocol-serial, four
//! relay flows saturate at four executors, and sequential dial latency
//! stops improving at 2 workers. Extra workers only hold parked threads
//! (and, on SMT hosts, oversubscribe sibling hardware threads).
//!
//! So the desktop/CLI runtime is bounded to `min(4, cores)` executors by
//! default, overridable with `--workers` or the `SVWIN_WORKERS`
//! environment variable. The Android/JNI runtime keeps tokio's
//! core-count default (its behaviour was not to be changed by T186) but
//! accepts the same environment override, and both share the remaining
//! bounds: explicit IO/time drivers, a 60 s worker-thread keep-alive so
//! idle workers park-exit instead of spinning a thread pool for the
//! process lifetime, and a `spawn_blocking` pool capped far below
//! tokio's 512-thread default.

use std::io;
use std::num::NonZeroUsize;
use std::time::Duration;
use tokio::runtime::Runtime;

/// Hard ceiling for the desktop/CLI worker count, however many cores the
/// host reports. Four executors saturate the relay path (see the module
/// docs); the remaining cores stay with the OS and other applications.
pub const MAX_WORKERS: usize = 4;

/// How long an idle worker (or blocking) thread stays parked before it
/// exits. Tokio's default is to park forever; on a mostly-idle tunnel
/// that pins one parked thread per worker for the process lifetime.
pub const THREAD_KEEP_ALIVE: Duration = Duration::from_secs(60);

/// Cap for the `spawn_blocking` pool. Tokio's default allows 512 blocking
/// threads; the tunnel only offloads short control work there (TUN
/// snapshots, config reads), never bulk crypto.
pub const MAX_BLOCKING_THREADS: usize = 8;

/// Environment variable overriding the worker count when no flag is given.
pub const WORKERS_ENV: &str = "SVWIN_WORKERS";

/// Logical cores visible to this process (tokio's own default basis).
pub fn available_cores() -> usize {
    std::thread::available_parallelism().map_or(1, NonZeroUsize::get)
}

/// Default desktop/CLI worker count for a host with `cores` logical
/// cores: `min(4, cores)`, at least 1.
pub fn bounded_workers(cores: usize) -> usize {
    cores.clamp(1, MAX_WORKERS)
}

/// Parses a worker-count override (`SVWIN_WORKERS`). Anything that is not
/// a positive integer is ignored, so a stray export can at worst fall
/// back to the default instead of failing startup.
pub fn parse_workers_override(value: Option<&str>) -> Option<usize> {
    let parsed: usize = value?.trim().parse().ok()?;
    (parsed > 0).then_some(parsed)
}

/// The process's `SVWIN_WORKERS` override, if set and valid.
pub fn env_workers_override() -> Option<usize> {
    parse_workers_override(std::env::var(WORKERS_ENV).ok().as_deref())
}

/// Resolves the desktop/CLI worker count: explicit flag wins, then the
/// environment override, then [`bounded_workers`].
pub fn resolve_desktop_workers(
    flag: Option<usize>,
    env_override: Option<usize>,
    cores: usize,
) -> usize {
    match flag {
        Some(workers) if workers > 0 => workers,
        _ => match env_override {
            Some(workers) if workers > 0 => workers,
            _ => bounded_workers(cores),
        },
    }
}

/// Builds the tunnel runtime shared by the desktop/CLI and JNI entry
/// points.
///
/// `workers` is the executor count; `None` keeps tokio's default of one
/// worker per logical core (the JNI/Android behaviour). IO and time are
/// enabled explicitly instead of `enable_all` so a future
/// `enable_all` addition of new drivers does not silently change this
/// runtime's profile.
pub fn build_tunnel_runtime(name: &str, workers: Option<usize>) -> io::Result<Runtime> {
    let mut builder = tokio::runtime::Builder::new_multi_thread();
    if let Some(workers) = workers {
        builder.worker_threads(workers.max(1));
    }
    builder
        .enable_io()
        .enable_time()
        .thread_name(name.to_owned())
        .thread_keep_alive(THREAD_KEEP_ALIVE)
        .max_blocking_threads(MAX_BLOCKING_THREADS)
        .build()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_workers_is_min_4_cores_at_least_1() {
        assert_eq!(bounded_workers(0), 1);
        assert_eq!(bounded_workers(1), 1);
        assert_eq!(bounded_workers(2), 2);
        assert_eq!(bounded_workers(4), 4);
        assert_eq!(bounded_workers(6), MAX_WORKERS);
        assert_eq!(bounded_workers(12), MAX_WORKERS);
        assert_eq!(bounded_workers(32), MAX_WORKERS);
    }

    #[test]
    fn resolve_prefers_flag_then_env_then_bounded_default() {
        assert_eq!(resolve_desktop_workers(Some(3), Some(2), 12), 3);
        assert_eq!(resolve_desktop_workers(None, Some(2), 12), 2);
        assert_eq!(resolve_desktop_workers(None, None, 12), MAX_WORKERS);
        assert_eq!(resolve_desktop_workers(None, None, 2), 2);
        // Zero is not a worker count: the CLI rejects it, but the pure
        // resolver must not produce a 0-thread runtime either.
        assert_eq!(resolve_desktop_workers(Some(0), Some(2), 12), 2);
        assert_eq!(resolve_desktop_workers(None, Some(0), 3), 3);
        assert_eq!(resolve_desktop_workers(None, None, 0), 1);
    }

    #[test]
    fn parses_only_positive_integer_overrides() {
        assert_eq!(parse_workers_override(Some("3")), Some(3));
        assert_eq!(parse_workers_override(Some(" 8 ")), Some(8));
        assert_eq!(parse_workers_override(Some("0")), None);
        assert_eq!(parse_workers_override(Some("-1")), None);
        assert_eq!(parse_workers_override(Some("many")), None);
        assert_eq!(parse_workers_override(Some("")), None);
        assert_eq!(parse_workers_override(None), None);
    }

    #[test]
    fn builds_a_working_runtime_with_and_without_bound() {
        let bounded = build_tunnel_runtime("svwin-test-bounded", Some(2)).expect("bounded");
        assert_eq!(bounded.block_on(async { 42 }), 42);
        let unbounded = build_tunnel_runtime("svwin-test-unbounded", None).expect("unbounded");
        assert_eq!(unbounded.block_on(async { "ok" }), "ok");
    }
}
