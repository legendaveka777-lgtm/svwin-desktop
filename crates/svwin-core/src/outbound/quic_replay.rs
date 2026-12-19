//! Anti-replay primitives for QUIC 0-RTT auth (Hysteria2, TUIC).
//!
//! 0-RTT data can be replayed by an attacker, so anything that authorises an
//! early action must be accepted at most once. A TLS 1.3 session ticket is
//! such a one-time token (the server rejects a ticket it has already
//! accepted), and so is the auth material a client sends before the
//! handshake completes. [`OneTimeTokens`] is the bounded, TTL'd set used for
//! both: a token is remembered by a keyed digest, and the second use is
//! rejected.
//!
//! The set is bounded on purpose: when it is full the oldest entries are
//! forgotten, like ids falling out of a replay window. Callers size it for
//! the tokens that can be live within the TTL; forgetting an old token only
//! weakens the guard, it never rejects a fresh one.
//!
//! A set, not a window: TLS tickets and auth tokens are unordered single-use
//! values without a sequence number, so there is nothing to slide over.

use std::collections::{HashSet, VecDeque};
use std::fmt;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// A bounded set of one-time tokens with a TTL.
pub(crate) struct OneTimeTokens {
    ttl: Duration,
    capacity: usize,
    /// Per-instance hash key, so the stored digests do not reveal tokens.
    key: [u8; blake3::KEY_LEN],
    inner: Mutex<Inner>,
}

impl fmt::Debug for OneTimeTokens {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OneTimeTokens")
            .field("ttl", &self.ttl)
            .field("capacity", &self.capacity)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Default)]
struct Inner {
    /// Insertion order, for expiry and capacity eviction.
    order: VecDeque<Entry>,
    seen: HashSet<[u8; blake3::OUT_LEN]>,
}

#[derive(Debug)]
struct Entry {
    digest: [u8; blake3::OUT_LEN],
    at: Instant,
}

impl OneTimeTokens {
    /// Creates an empty set that remembers a token for `ttl` and at most
    /// `capacity` tokens at a time.
    pub(crate) fn new(ttl: Duration, capacity: usize) -> Self {
        let mut key = [0u8; blake3::KEY_LEN];
        if getrandom::fill(&mut key).is_err() {
            // Without OS entropy the digest is unkeyed; the one-time check
            // itself never depends on the key, only on not storing raw tokens.
            key = [0u8; blake3::KEY_LEN];
        }
        Self {
            ttl,
            capacity: capacity.max(1),
            key,
            inner: Mutex::new(Inner::default()),
        }
    }

    fn digest(&self, token: &[u8]) -> [u8; blake3::OUT_LEN] {
        blake3::Hasher::new_keyed(&self.key)
            .update(token)
            .finalize()
            .into()
    }

    fn drop_expired(&self, inner: &mut Inner, now: Instant) {
        while inner
            .order
            .front()
            .is_some_and(|entry| now.duration_since(entry.at) >= self.ttl)
        {
            if let Some(entry) = inner.order.pop_front() {
                inner.seen.remove(&entry.digest);
            }
        }
    }

    /// Whether `token` was already consumed (and is still remembered).
    #[cfg(test)]
    pub(crate) fn is_consumed(&self, token: &[u8]) -> bool {
        let digest = self.digest(token);
        let mut inner = self.inner.lock().expect("one-time token lock");
        self.drop_expired(&mut inner, Instant::now());
        inner.seen.contains(&digest)
    }

    /// Consumes `token`: `true` on first use, `false` for a replay.
    pub(crate) fn consume(&self, token: &[u8]) -> bool {
        let digest = self.digest(token);
        let now = Instant::now();
        let mut inner = self.inner.lock().expect("one-time token lock");
        self.drop_expired(&mut inner, now);
        if inner.seen.contains(&digest) {
            return false;
        }
        while inner.order.len() >= self.capacity {
            let Some(entry) = inner.order.pop_front() else {
                break;
            };
            inner.seen.remove(&entry.digest);
        }
        inner.seen.insert(digest);
        inner.order.push_back(Entry { digest, at: now });
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repeated_token_is_rejected() {
        let tokens = OneTimeTokens::new(Duration::from_secs(60), 8);
        assert!(tokens.consume(b"nonce-1"), "first use is accepted");
        assert!(!tokens.consume(b"nonce-1"), "a repeated token is a replay");
        assert!(!tokens.is_consumed(b"nonce-2"));
        assert!(tokens.consume(b"nonce-2"), "a different token is fresh");
        assert!(tokens.is_consumed(b"nonce-2"));
    }

    #[test]
    fn expired_tokens_are_forgotten() {
        let tokens = OneTimeTokens::new(Duration::from_millis(20), 8);
        assert!(tokens.consume(b"nonce"));
        assert!(!tokens.consume(b"nonce"));
        std::thread::sleep(Duration::from_millis(40));
        assert!(
            tokens.consume(b"nonce"),
            "the TTL elapsed: no longer a replay"
        );
    }

    #[test]
    fn capacity_evicts_the_oldest_token() {
        let tokens = OneTimeTokens::new(Duration::from_secs(60), 2);
        assert!(tokens.consume(b"a"));
        assert!(tokens.consume(b"b"));
        assert!(
            tokens.consume(b"c"),
            "capacity is full, the oldest is evicted"
        );
        assert!(
            tokens.consume(b"a"),
            "`a` was evicted, so it is accepted again"
        );
        assert!(tokens.consume(b"b"), "`b` was evicted by the `a` insert");
        assert!(
            !tokens.consume(b"a"),
            "`a` is remembered again after its insert"
        );
    }
}

#[cfg(test)]
mod stress_tests {
    use std::sync::{Arc, Barrier};

    use super::*;

    /// Eight threads consuming the same token at once: the mutex-protected
    /// check-and-insert must admit exactly one, round after round (a
    /// check-then-insert race would admit several and weaken the replay
    /// guard non-deterministically).
    #[test]
    fn stress_concurrent_consume_admits_exactly_one() {
        let tokens = Arc::new(OneTimeTokens::new(Duration::from_secs(60), 64));
        for round in 0..100u32 {
            let token = format!("token-{round}");
            let barrier = Arc::new(Barrier::new(8));
            let handles: Vec<_> = (0..8)
                .map(|_| {
                    let tokens = Arc::clone(&tokens);
                    let token = token.clone();
                    let barrier = Arc::clone(&barrier);
                    std::thread::spawn(move || {
                        barrier.wait();
                        tokens.consume(token.as_bytes())
                    })
                })
                .collect();
            let admitted = handles
                .into_iter()
                .map(|handle| handle.join().expect("consume thread"))
                .filter(|admitted| *admitted)
                .count();
            assert_eq!(
                admitted, 1,
                "round {round}: replay guard admitted {admitted}"
            );
        }
    }
}
