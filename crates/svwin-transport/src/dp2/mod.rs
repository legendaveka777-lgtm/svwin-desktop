//! Data plane v2: one io_uring reactor per worker (B2, T378).
//!
//! The current data plane pays one syscall plus one wakeup per packet on the
//! epoll path (T281: 89 MiB = 51k `recv` + 13k `send` + 52k `epoll_wait`).
//! This module keeps one io_uring ring for the whole worker and serves the TUN
//! queue and every relay socket from it: provided buffers for receives,
//! batched submissions, registered files, completions routed to long-lived
//! ops instead of one future per packet.
//!
//! The design is in `docs/architecture/dataplane-v2.md`; the measured slice is
//! in `docs/bench/1.5-dataplane-v2.md`.
//!
//! Runtime-gated by `SVWIN_DATAPLANE_V2` (`off` by default, `on`/`auto`
//! enable it when the kernel probe succeeds) and build-gated by the
//! `io-uring` feature. Every failure falls back to the current path.

pub mod buffer;
pub mod reactor;
pub mod tcp;
pub mod tun;

pub use buffer::{OwnedBuf, Pool, PoolStats, ProvidedBuf};
pub use reactor::{Config, FileSlot, OpId, OpKind, Reactor, ReactorStats, global_reactor};
pub use tcp::{Dp2Tcp, Dp2TcpStats};
pub use tun::Dp2Tun;

/// Environment variable selecting the data plane v2.
pub const ENV: &str = "SVWIN_DATAPLANE_V2";

/// How the data plane v2 is selected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Mode {
    /// Keep the current path (the default).
    #[default]
    Off,
    /// Use the reactor when the kernel probe succeeds, the current path
    /// otherwise.
    Auto,
    /// Use the reactor when the probe succeeds; a failure is a warning, not
    /// an error: the tunnel keeps running on the current path.
    On,
}

impl Mode {
    /// Reads [`ENV`].
    pub fn from_env() -> Self {
        match std::env::var(ENV) {
            Ok(value) => Self::parse(&value),
            Err(_) => Self::Off,
        }
    }

    /// Parses one [`ENV`] value; unknown values stay on the safe side.
    pub fn parse(value: &str) -> Self {
        match value.trim().to_ascii_lowercase().as_str() {
            "1" | "on" | "true" | "yes" => Self::On,
            "auto" => Self::Auto,
            _ => Self::Off,
        }
    }

    /// Whether the reactor may be attempted at all.
    pub fn enabled(self) -> bool {
        !matches!(self, Self::Off)
    }
}

/// Logs the reactor state when it stops making progress, for stall hunts.
///
/// Enabled by `SVWIN_DP2_WATCHDOG=1`; a diagnostic, never a control path.
fn start_watchdog(reactor: std::sync::Arc<reactor::Reactor>) {
    std::thread::spawn(move || {
        let mut last = reactor.stats().completed;
        loop {
            std::thread::sleep(std::time::Duration::from_secs(3));
            let now = reactor.stats().completed;
            if now != last {
                last = now;
                continue;
            }
            let dump = reactor.debug_dump();
            eprintln!("data plane v2 watchdog: no progress in 3 s\n{dump}");
        }
    });
}

/// Helpers shared by the dp2 tests.
#[cfg(all(test, not(miri)))]
pub(crate) mod test_util {
    use std::sync::Arc;

    use super::reactor::{Config, Reactor};

    /// A small reactor with its drive task running.
    pub async fn reactor() -> Arc<Reactor> {
        let reactor = Reactor::new(Config {
            entries: 64,
            tun_slot: 2048,
            tun_buffers: 32,
            stream_slot: 4096,
            stream_buffers: 32,
            ..Config::default()
        })
        .expect("reactor");
        reactor.start_driver();
        if std::env::var("SVWIN_DP2_WATCHDOG").is_ok_and(|v| v == "1") {
            super::start_watchdog(std::sync::Arc::clone(&reactor));
        }
        reactor
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mode_parses_the_environment_spellings() {
        assert_eq!(Mode::parse("1"), Mode::On);
        assert_eq!(Mode::parse(" on "), Mode::On);
        assert_eq!(Mode::parse("AUTO"), Mode::Auto);
        assert_eq!(Mode::parse("0"), Mode::Off);
        assert_eq!(Mode::parse("off"), Mode::Off);
        assert_eq!(Mode::parse("nonsense"), Mode::Off);
        assert!(!Mode::Off.enabled());
        assert!(Mode::Auto.enabled());
        assert!(Mode::On.enabled());
    }
}
