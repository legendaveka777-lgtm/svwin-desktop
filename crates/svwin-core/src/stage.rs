//! Per-connection stage timings of connection setup (opt-in).
//!
//! Enabled by `SVWIN_STAGE_TRACE=1`. The SOCKS server owns the connection
//! clock (it starts at `accept`); the core records the stages it owns (dial,
//! DNS, TCP, transport security, encryption exchange, VLESS request/response
//! headers, first payload byte). One line per connection goes to stderr:
//!
//! ```text
//! STAGE setup socks=120 dial=0 dns=350 tcp=18040 tls=145200 enc=210 hdr=430 tunnel=165000 reply=165400 resp=171000 first=171500
//! ```
//!
//! Values are microseconds since the connection was accepted; `-` means the
//! stage was not reached (pool reuse, error path, disabled). Marks are
//! first-wins and shared between the connection task and its early-dial task,
//! so overlapping stages are visible in the same record: compare `socks` with
//! `dial`/`tls` to see what actually ran in parallel.

use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Instant;

/// Stage of one connection setup, in recording order.
#[derive(Clone, Copy)]
#[repr(usize)]
pub enum Stage {
    /// SOCKS5 greeting and CONNECT request read from the client.
    Socks,
    /// First dial attempt started (early dial or sequential).
    Dial,
    /// Proxy endpoint hostname resolved.
    Dns,
    /// Proxy TCP connection established.
    Tcp,
    /// Transport security (TLS/REALITY/ShadowTLS) handshake finished.
    Tls,
    /// VLESS Encryption exchange finished.
    Enc,
    /// VLESS request header written to the wire.
    Hdr,
    /// Tunnel handed to the CONNECT path (after any wait on the dial).
    Tunnel,
    /// SOCKS5 success reply written to the client.
    Reply,
    /// VLESS response header consumed.
    Resp,
    /// First payload byte delivered from the tunnel.
    First,
}

/// Number of recorded stages.
const STAGES: usize = 11;
/// Names in [`Stage`] order, used by [`StageTrace::emit`].
const NAMES: [&str; STAGES] = [
    "socks", "dial", "dns", "tcp", "tls", "enc", "hdr", "tunnel", "reply", "resp", "first",
];

tokio::task_local! {
    static CURRENT: Arc<StageTrace>;
}

/// Whether stage tracing was requested for this process.
pub fn enabled() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| {
        std::env::var_os("SVWIN_STAGE_TRACE").is_some_and(|value| !value.is_empty() && value != "0")
    })
}

/// One connection's clock and stage marks.
#[derive(Debug)]
pub struct StageTrace {
    start: Instant,
    /// Microseconds since `start` plus one; zero means "not reached".
    marks: [AtomicU64; STAGES],
    /// Physical dial attempts made for this connection (retries included).
    dials: AtomicU64,
}

impl StageTrace {
    /// A fresh trace, or `None` when tracing is disabled.
    pub fn new() -> Option<Arc<Self>> {
        enabled().then(|| {
            Arc::new(Self {
                start: Instant::now(),
                marks: std::array::from_fn(|_| AtomicU64::new(0)),
                dials: AtomicU64::new(0),
            })
        })
    }

    /// Records `stage` if it was not recorded yet.
    pub fn mark(&self, stage: Stage) {
        let micros = u64::try_from(self.start.elapsed().as_micros()).unwrap_or(u64::MAX);
        let _ = self.marks[stage as usize].compare_exchange(
            0,
            micros.saturating_add(1),
            Ordering::Relaxed,
            Ordering::Relaxed,
        );
    }

    /// Records `stage` on the current task's trace, if one is scoped.
    pub fn mark_current(stage: Stage) {
        let _ = CURRENT.try_with(|trace| trace.mark(stage));
    }

    /// Counts one physical dial attempt on the current task's trace.
    pub fn attempt_current() {
        let _ = CURRENT.try_with(|trace| {
            trace.dials.fetch_add(1, Ordering::Relaxed);
        });
    }

    /// Runs `future` with `trace` as the task-local record.
    pub async fn scope<F: Future>(trace: Arc<Self>, future: F) -> F::Output {
        CURRENT.scope(trace, future).await
    }

    /// Writes the record as one `STAGE <tag> name=µs ...` line to stderr.
    pub fn emit(&self, tag: &str) {
        eprintln!("{}", self.render(tag));
    }

    /// Renders the record as one `STAGE <tag> name=µs ...` line.
    pub fn render(&self, tag: &str) -> String {
        use std::fmt::Write as _;
        let mut line = format!("STAGE {tag}");
        for (index, name) in NAMES.iter().enumerate() {
            let value = self.marks[index].load(Ordering::Relaxed);
            if value == 0 {
                let _ = write!(line, " {name}=-");
            } else {
                let _ = write!(line, " {name}={}", value - 1);
            }
        }
        let _ = write!(line, " dials={}", self.dials.load(Ordering::Relaxed));
        line
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn trace() -> StageTrace {
        StageTrace {
            start: Instant::now(),
            marks: std::array::from_fn(|_| AtomicU64::new(0)),
            dials: AtomicU64::new(0),
        }
    }

    #[test]
    fn marks_are_first_wins_and_rendered_in_stage_order() {
        let trace = trace();
        trace.mark(Stage::Dial);
        let first_dial = trace.marks[Stage::Dial as usize].load(Ordering::Relaxed);
        trace.mark(Stage::Dial);
        assert_eq!(
            trace.marks[Stage::Dial as usize].load(Ordering::Relaxed),
            first_dial,
            "a second mark must not overwrite the first"
        );
        trace.mark(Stage::First);

        let line = trace.render("conn");
        assert!(line.starts_with("STAGE conn socks=- dial="), "{line}");
        assert!(line.contains(" tls=- "), "{line}");
        assert!(line.ends_with(" dials=0"), "{line}");
        let dial = line
            .split_whitespace()
            .find_map(|field| field.strip_prefix("dial="))
            .expect("dial field");
        assert_ne!(dial, "-");
    }

    #[tokio::test]
    async fn marks_and_dials_count_on_the_current_task() {
        let trace = Arc::new(trace());
        StageTrace::scope(trace.clone(), async {
            StageTrace::mark_current(Stage::Tcp);
            StageTrace::attempt_current();
            StageTrace::attempt_current();
        })
        .await;
        assert_eq!(trace.dials.load(Ordering::Relaxed), 2);
        assert_ne!(trace.marks[Stage::Tcp as usize].load(Ordering::Relaxed), 0);
        assert_eq!(
            trace.marks[Stage::Socks as usize].load(Ordering::Relaxed),
            0
        );
    }

    #[test]
    fn unmarked_stages_render_as_dashes() {
        let line = trace().render("idle");
        for name in NAMES {
            assert!(
                line.contains(&format!(" {name}=-")),
                "{name} missing from {line}"
            );
        }
        assert!(line.ends_with(" dials=0"), "{line}");
    }
}
