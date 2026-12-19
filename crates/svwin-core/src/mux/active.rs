//! Live-session counter of one mux connection.
//!
//! The counter is shared by tasks of one connection that run concurrently:
//! stream tasks reserve a slot when they open and give it back when they
//! unregister, the frame reader gives one back on `End`, the idle closer
//! reads it, and `begin_close` zeroes it while every other task may still be
//! in flight. A plain `AtomicUsize` with independent `fetch_add`,
//! `fetch_sub` and `store` is not linearizable here: a `fetch_sub` that lands
//! after `begin_close`'s `store(0)` wraps to `usize::MAX`, and a
//! `fetch_add` that lands after it leaks a count on a closed connection
//! (caught by `loom_tests`, fixed by packing a closed bit into the same
//! word so every transition is a CAS on the state it observed).
//!
//! Under the `loom` feature the atomic is loom's and the interleavings are
//! explored exhaustively; production keeps `std`.

#[cfg(feature = "loom")]
use loom::sync::atomic::{AtomicUsize, Ordering};
#[cfg(not(feature = "loom"))]
use std::sync::atomic::{AtomicUsize, Ordering};

/// High bit of the counter: the connection is closed and the count is zero.
const CLOSED: usize = 1 << (usize::BITS - 1);

/// Mask of the live-session count.
const COUNT: usize = CLOSED - 1;

/// Number of live sessions of one connection, with a closed flag.
pub(crate) struct ActiveSessions {
    state: AtomicUsize,
}

impl ActiveSessions {
    pub(super) fn new() -> Self {
        Self {
            state: AtomicUsize::new(0),
        }
    }

    /// Number of live sessions; zero once the connection is closed.
    pub(super) fn get(&self) -> usize {
        self.state.load(Ordering::Acquire) & COUNT
    }

    /// Whether the connection has been closed (the count is zero then).
    #[cfg(test)]
    pub(super) fn is_closed(&self) -> bool {
        self.state.load(Ordering::Acquire) & CLOSED != 0
    }

    /// Reserves one slot if the connection is open and below `capacity`.
    pub(super) fn try_reserve(&self, capacity: usize) -> bool {
        let mut state = self.state.load(Ordering::Acquire);
        loop {
            if state & CLOSED != 0 || state >= capacity {
                return false;
            }
            match self.state.compare_exchange_weak(
                state,
                state + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(observed) => state = observed,
            }
        }
    }

    /// Gives one slot back. A release that races with a close is dropped:
    /// the closed counter is zero by definition, and subtracting from it
    /// would wrap.
    pub(super) fn release(&self) {
        let mut state = self.state.load(Ordering::Acquire);
        loop {
            if state & CLOSED != 0 || state & COUNT == 0 {
                return;
            }
            match self.state.compare_exchange_weak(
                state,
                state - 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return,
                Err(observed) => state = observed,
            }
        }
    }

    /// Marks the connection closed and zeroes the count. Every later
    /// reserve fails and every later release is a no-op.
    pub(super) fn close_all(&self) {
        let mut state = self.state.load(Ordering::Acquire);
        loop {
            if state & CLOSED != 0 {
                return;
            }
            match self.state.compare_exchange_weak(
                state,
                CLOSED,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return,
                Err(observed) => state = observed,
            }
        }
    }
}

#[cfg(all(test, not(feature = "loom")))]
mod tests {
    use super::ActiveSessions;

    /// The interleaving loom finds: `begin_close` zeroes the counter after a
    /// stream removed its session but before it decrements. An unconditional
    /// `fetch_sub` wraps to `usize::MAX`; the closed bit makes the release a
    /// no-op instead.
    #[test]
    fn release_after_close_does_not_wrap() {
        let active = ActiveSessions::new();
        assert!(active.try_reserve(4));
        active.close_all();
        active.release();
        assert!(active.is_closed());
        assert_eq!(active.get(), 0, "release after close wrapped the count");
        assert!(
            !active.try_reserve(4),
            "a closed connection must not admit sessions"
        );
    }

    /// Reserve/release alone must not leave a count behind.
    #[test]
    fn reserve_release_is_balanced() {
        let active = ActiveSessions::new();
        assert!(active.try_reserve(1));
        assert!(!active.try_reserve(1), "capacity 1 admits one session");
        active.release();
        assert_eq!(active.get(), 0);
        assert!(active.try_reserve(1));
    }
}

/// Exhaustive interleavings of reserve, release and close on one connection.
#[cfg(all(test, feature = "loom"))]
mod loom_tests {
    use loom::sync::Arc;
    use loom::thread;

    use super::ActiveSessions;

    /// Three tasks of one connection: an opener reserving a slot, a stream
    /// releasing one, and `begin_close` zeroing the counter. Checked: the
    /// count never leaves `[0, capacity]`, is zero after the close, and the
    /// close is final.
    #[test]
    fn close_races_reserve_and_release_without_wrap_or_leak() {
        loom::model(|| {
            let active = Arc::new(ActiveSessions::new());
            assert!(active.try_reserve(2), "one session is open before the race");

            let opener = {
                let active = Arc::clone(&active);
                thread::spawn(move || active.try_reserve(2))
            };
            let releaser = {
                let active = Arc::clone(&active);
                thread::spawn(move || active.release())
            };
            let closer = {
                let active = Arc::clone(&active);
                thread::spawn(move || active.close_all())
            };

            let opened = opener.join().unwrap();
            releaser.join().unwrap();
            closer.join().unwrap();

            assert!(active.is_closed(), "close must win eventually");
            assert_eq!(active.get(), 0, "closed connection keeps a count");
            assert!(!active.try_reserve(2), "reserve after close must fail");
            active.release();
            assert_eq!(active.get(), 0, "release after close wrapped");
            // The opener may or may not have won its slot before the close;
            // either way the close absorbs it.
            let _ = opened;
        });
    }
}
