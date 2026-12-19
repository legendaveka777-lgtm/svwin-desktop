//! Waker ownership for streams that drive both directions from one half.
//!
//! An inner stream keeps one waker slot per direction. A read path that also
//! pushes queued writes (draining a frame, finishing a lazy header) must poll
//! the write side with the waker of the task waiting for write readiness: the
//! reader's waker would overwrite the writer's registration and the parked
//! writer would never wake again. This only shows up when reader and writer
//! are different tasks (`tokio::io::split`), not under one shared `poll_fn`.

use std::task::{Context, Waker};

/// Remembers the waker of the task waiting for write readiness.
///
/// The write half registers on every poll; the read half borrows the stored
/// waker for its opportunistic write work and wakes the writer once that work
/// completed (the inner registration is gone with the completed write).
#[derive(Default)]
pub(crate) struct WriteWaker {
    waker: Option<Waker>,
}

impl WriteWaker {
    /// Records the waker of the current write poll.
    pub(crate) fn register(&mut self, cx: &Context<'_>) {
        match &self.waker {
            Some(waker) if waker.will_wake(cx.waker()) => {}
            _ => self.waker = Some(cx.waker().clone()),
        }
    }

    /// The waker to poll write-side work with: the waiting writer's when one
    /// is parked, the caller's otherwise.
    pub(crate) fn poll_waker(&self, cx: &Context<'_>) -> Waker {
        self.waker.clone().unwrap_or_else(|| cx.waker().clone())
    }

    /// Wakes a parked writer after the read path finished its write work.
    pub(crate) fn wake(&mut self) {
        if let Some(waker) = self.waker.take() {
            waker.wake();
        }
    }
}
