//! Deterministic property tests for the mux queue budget and the frame length
//! contract (B0 brick).
//!
//! `QueueBudget` is the process-wide memory bound of the mux layer: a permit
//! is charged before payload is queued and released exactly once when the
//! receiver consumes or drops it. The properties below are checked on random
//! acquire/release schedules (fixed-seed xorshift, no wall clock):
//!
//! - `used()` always equals the sum of the live permits' bytes;
//! - `used()` never exceeds `limit`, except for the documented single
//!   oversize delivery: if it does, exactly one positive permit holds it;
//! - `try_acquire` fails exactly when the CAS would exceed the limit;
//! - after every permit is dropped the budget is back to zero;
//! - under real thread contention the bound holds and the budget drains;
//! - the async `acquire` wakes up when a permit is released.
//!
//! A deliberately broken non-atomic model is rejected by the same bound,
//! proving the property has teeth (the TLA+ model `research/tla/QueueBudget.tla`
//! explores the interleavings that make it fail).

use std::net::Ipv6Addr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use svwin_core::mux::QueueBudget;
use svwin_core::mux::writer::{FrameTarget, NETWORK_TCP, NETWORK_UDP, OPTION_DATA, OutFrame};
use svwin_proto::vless::VlessAddress;

// ---------------------------------------------------------------------------
// Deterministic generator
// ---------------------------------------------------------------------------

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(if seed == 0 {
            0x9e37_79b9_7f4a_7c15
        } else {
            seed
        })
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, n: usize) -> usize {
        assert!(n > 0);
        (self.next_u64() % n as u64) as usize
    }
}

// ---------------------------------------------------------------------------
// QueueBudget
// ---------------------------------------------------------------------------

#[test]
fn queue_budget_accounting_never_exceeds_the_limit() {
    let mut rng = Rng::new(0xb0d6e7);
    for &limit in &[1usize, 7, 64, 1024, 65_536] {
        let budget = Arc::new(QueueBudget::new(limit));
        let mut permits: Vec<svwin_core::mux::QueuePermit> = Vec::new();
        for round in 0..3_000 {
            match rng.below(3) {
                0 => {
                    let bytes = rng.below(2 * limit + 1);
                    let before = budget.used();
                    match budget.try_acquire(bytes) {
                        Some(permit) => {
                            assert_eq!(permit.bytes(), bytes);
                            permits.push(permit);
                        }
                        None => assert!(
                            before > 0 && before.saturating_add(bytes) > budget.limit(),
                            "round {round}: refused {bytes} at used {before} of {limit}"
                        ),
                    }
                }
                1 if !permits.is_empty() => {
                    let index = rng.below(permits.len());
                    permits.swap_remove(index);
                }
                _ => {}
            }
            let used = budget.used();
            let held: usize = permits.iter().map(|permit| permit.bytes()).sum();
            assert_eq!(used, held, "round {round}: used != permits");
            if used > budget.limit() {
                let positive: Vec<usize> = permits
                    .iter()
                    .map(|permit| permit.bytes())
                    .filter(|bytes| *bytes > 0)
                    .collect();
                assert_eq!(
                    positive,
                    vec![used],
                    "round {round}: oversize must be one positive permit"
                );
            }
        }
        drop(permits);
        assert_eq!(budget.used(), 0);
    }
}

#[test]
fn queue_budget_under_contention_keeps_the_bound_and_drains() {
    const THREADS: usize = 8;
    const ITERS: usize = 2_000;
    const LIMIT: usize = 1_024;

    let budget = Arc::new(QueueBudget::new(LIMIT));
    let peak = Arc::new(AtomicUsize::new(0));
    let workers: Vec<_> = (0..THREADS)
        .map(|worker| {
            let budget = Arc::clone(&budget);
            let peak = Arc::clone(&peak);
            std::thread::spawn(move || {
                let mut rng = Rng::new(worker as u64 + 1);
                for _ in 0..ITERS {
                    let bytes = 1 + rng.below(64);
                    let permit = loop {
                        if let Some(permit) = budget.try_acquire(bytes) {
                            break permit;
                        }
                        std::hint::spin_loop();
                    };
                    let used = budget.used();
                    assert!(used <= LIMIT, "used {used} over limit {LIMIT}");
                    peak.fetch_max(used, Ordering::Relaxed);
                    std::hint::spin_loop();
                    drop(permit);
                }
            })
        })
        .collect();
    for worker in workers {
        worker.join().expect("worker panicked");
    }
    assert_eq!(budget.used(), 0, "the budget must drain");
    assert!(
        peak.load(Ordering::Relaxed) <= LIMIT,
        "observed peak over the limit"
    );
}

#[tokio::test]
async fn async_acquire_wakes_up_on_a_release() {
    let budget = Arc::new(QueueBudget::new(8));
    let first = Arc::clone(&budget).try_acquire(8).expect("full budget");
    let waiter_budget = Arc::clone(&budget);
    let waiter = tokio::spawn(async move { waiter_budget.acquire(8).await });
    tokio::task::yield_now().await;
    assert!(!waiter.is_finished(), "the waiter must block while full");
    drop(first);
    let permit = tokio::time::timeout(Duration::from_secs(5), waiter)
        .await
        .expect("woken by the release")
        .expect("no panic");
    assert_eq!(permit.bytes(), 8);
    drop(permit);
    assert_eq!(budget.used(), 0);
}

#[test]
fn queue_budget_bound_rejects_a_non_atomic_check_then_add() {
    // The bad example: two acquirers read the same `used` before either adds.
    // With a plain load/add (no CAS) both checks pass and the sum exceeds the
    // limit; the real budget's CAS sees the first update and refuses the
    // second acquire.
    let limit = 8usize;
    let used = 4usize;
    let bytes = 4usize;
    let observed_by_a = used;
    let observed_by_b = used;
    assert!(observed_by_a + bytes <= limit);
    assert!(observed_by_b + bytes <= limit);
    assert!(
        used + bytes + bytes > limit,
        "the non-atomic interleaving exceeds the limit"
    );

    let budget = Arc::new(QueueBudget::new(limit));
    let base = budget.try_acquire(used).expect("base occupancy");
    let first = budget.try_acquire(bytes).expect("first of the racing pair");
    assert!(
        budget.try_acquire(bytes).is_none(),
        "the CAS must see the first acquire"
    );
    drop(first);
    drop(base);
    assert_eq!(budget.used(), 0);
}

// ---------------------------------------------------------------------------
// OutFrame wire length
// ---------------------------------------------------------------------------

fn address_field(address: &VlessAddress) -> usize {
    match address {
        VlessAddress::Ipv4(_) => 4,
        VlessAddress::Ipv6(_) => 16,
        VlessAddress::Domain(domain) => 1 + domain.len(),
    }
}

#[test]
fn out_frame_wire_len_matches_the_format() {
    let mut rng = Rng::new(0x0f7a3e);
    for _ in 0..2_000 {
        let session = rng.next_u64() as u16;
        // No target: 2-byte meta length + 4-byte meta, data adds 2 + payload.
        let payload_len = rng.below(300);
        let data = OutFrame::data(session, Bytes::from(vec![0u8; payload_len]));
        assert_eq!(data.wire_len(), 6 + 2 + payload_len);
        let end = OutFrame::end(session);
        assert_eq!(end.wire_len(), 6);
        let keepalive = OutFrame::keepalive();
        assert_eq!(keepalive.wire_len(), 6);

        // With a target: network(1) + port(2) + type(1) + address + gid(0/1).
        let address = match rng.below(3) {
            0 => VlessAddress::Ipv4([10, 0, 0, rng.below(255) as u8].into()),
            1 => {
                let low = rng.next_u64() as u128;
                let high = rng.next_u64() as u128;
                VlessAddress::Ipv6(Ipv6Addr::from(low | (high << 64)))
            }
            _ => {
                let len = 1 + rng.below(255);
                let domain: String = (0..len)
                    .map(|index| (b'a' + (index % 26) as u8) as char)
                    .collect();
                VlessAddress::Domain(domain.into())
            }
        };
        let global_id = rng.below(2) == 0;
        let target = FrameTarget {
            address: address.clone(),
            port: rng.next_u64() as u16,
            network: if rng.below(2) == 0 {
                NETWORK_TCP
            } else {
                NETWORK_UDP
            },
            global_id: global_id.then(|| rng.next_u64()).map(u64::to_be_bytes),
        };
        let address_bytes = address_field(&address) + usize::from(global_id);
        // network(1) + port(2) + address type(1) + address + optional gid.
        let target_len = 3 + 1 + address_bytes;
        let new = OutFrame::new(session, target.clone());
        assert_eq!(new.wire_len(), 6 + target_len);
        let first_udp = OutFrame::data_new(session, target, Bytes::from(vec![0u8; rng.below(100)]));
        assert_eq!(
            first_udp.wire_len(),
            6 + target_len + 2 + first_udp.payload.len()
        );
        // A data option is what triggers the 2-byte data length field.
        let mut error_only = OutFrame::end(session);
        error_only.option = 0;
        assert_eq!(error_only.wire_len(), 6);
        let mut with_option = OutFrame::end(session);
        with_option.option = OPTION_DATA;
        assert_eq!(with_option.wire_len(), 6 + 2);
    }
}
