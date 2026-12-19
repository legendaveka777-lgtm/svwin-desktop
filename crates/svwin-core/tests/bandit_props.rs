//! Deterministic property tests for the Thompson-sampling selector.
//!
//! A hand-rolled xorshift RNG drives random outcome streams (keys, success,
//! speeds including NaN/infinity/negatives, latencies) so every failure
//! reproduces from the printed seed and no extra dependency is needed.
//! Invariants checked after every step:
//!
//! - posteriors stay finite and positive, the mean stays in `[0, 1]`;
//! - the decayed evidence never exceeds the configured window (plus f64
//!   rounding);
//! - the reward of any outcome is a finite number in `[0, 1]`;
//! - `top(k)` is exactly the prefix of `rank`;
//! - the persisted document reloads to the same arms;
//! - the arm map never grows past `max_arms`.

use svwin_core::bandit::{BanditConfig, BanditOutcome, FailureClass, ServerBandit};

struct XorShift64(u64);

impl XorShift64 {
    fn new(seed: u64) -> Self {
        Self(seed.max(1))
    }

    fn next(&mut self) -> u64 {
        let mut value = self.0;
        value ^= value << 13;
        value ^= value >> 7;
        value ^= value << 17;
        self.0 = value;
        value
    }

    fn below(&mut self, bound: usize) -> usize {
        (self.next() % bound as u64) as usize
    }

    fn fraction(&mut self) -> f64 {
        (self.next() >> 11) as f64 / (1u64 << 53) as f64
    }

    /// A speed that may be plausible, absurd or not a number at all.
    fn speed(&mut self) -> Option<f64> {
        match self.below(10) {
            0 => None,
            1 => Some(f64::NAN),
            2 => Some(f64::INFINITY),
            3 => Some(-self.fraction() * 10.0),
            4 => Some(0.0),
            _ => Some(self.fraction() * 120.0),
        }
    }

    fn outcome(&mut self) -> BanditOutcome {
        if self.below(4) == 0 {
            return BanditOutcome::Failure;
        }
        let mbps = self.speed();
        let rtt_ms = match self.below(8) {
            0 => None,
            1 => Some(f64::NAN),
            2 => Some(-5.0),
            _ => Some(self.fraction() * 800.0),
        };
        BanditOutcome::Success { mbps, rtt_ms }
    }
}

const KEYS: [&str; 7] = ["a", "b", "c", "d", "e", "f", "g"];

#[test]
fn posteriors_stay_in_their_domain_under_arbitrary_outcomes() {
    for seed in [1u64, 2, 3, 5, 8, 13, 21, 34, 55, 89, 144, 233] {
        let mut rng = XorShift64::new(seed);
        let mut bandit = ServerBandit::new(seed);
        let window = bandit.config().window as f64;
        for step in 0..2_000 {
            let key = KEYS[rng.below(KEYS.len())];
            let outcome = rng.outcome();
            let reward = outcome.reward(bandit.config());
            assert!(
                reward.is_finite() && (0.0..=1.0).contains(&reward),
                "seed {seed}, step {step}: reward {reward} of {outcome:?}"
            );
            bandit.record(key, outcome);
            if let Some(arm) = bandit.arm(key) {
                assert!(arm.alpha().is_finite() && arm.alpha() > 0.0, "{arm:?}");
                assert!(arm.beta().is_finite() && arm.beta() > 0.0, "{arm:?}");
                let mean = arm.mean();
                assert!(
                    mean.is_finite() && (0.0..=1.0).contains(&mean),
                    "seed {seed}, step {step}: mean {mean}"
                );
                assert!(
                    arm.effective_samples(bandit.config()) <= window + 1e-9,
                    "seed {seed}, step {step}: {} > {window}",
                    arm.effective_samples(bandit.config())
                );
            }
        }
        assert!(bandit.arm_count() <= bandit.config().max_arms);
        for key in KEYS {
            let sample = bandit.sample(key);
            assert!(sample.is_finite() && (0.0..=1.0).contains(&sample));
        }
    }
}

#[test]
fn top_is_the_prefix_of_rank_and_rank_is_a_permutation() {
    for seed in [7u64, 11, 19, 23, 29, 31, 37, 41] {
        let mut rng = XorShift64::new(seed);
        let config = BanditConfig {
            exploration: rng.fraction(),
            ..BanditConfig::default()
        };
        let mut trained = ServerBandit::with_config(seed, config);
        for _ in 0..80 {
            let key = KEYS[rng.below(KEYS.len())];
            trained.record(key, rng.outcome());
        }
        let keys: Vec<&str> = KEYS.to_vec();
        for count in 0..=keys.len() {
            let mut ranked = trained.clone();
            let mut topped = trained.clone();
            let order = ranked.rank(&keys);
            let mut sorted = order.clone();
            sorted.sort();
            assert_eq!(sorted, keys, "seed {seed}: rank is not a permutation");
            assert_eq!(
                topped.top(&keys, count),
                order[..count.min(order.len())].to_vec(),
                "seed {seed}, count {count}"
            );
        }
    }
}

#[test]
fn the_same_seed_and_calls_reproduce_the_selector() {
    let keys: Vec<&str> = KEYS.to_vec();
    let mut first = ServerBandit::new(42);
    let mut second = ServerBandit::new(42);
    let mut rng = XorShift64::new(99);
    for round in 0..500 {
        let key = KEYS[rng.below(KEYS.len())];
        let outcome = rng.outcome();
        first.record(key, outcome);
        second.record(key, outcome);
        assert_eq!(
            first.rank(&keys),
            second.rank(&keys),
            "round {round}: the sampler diverged"
        );
    }
    assert_eq!(first.to_json(), second.to_json());
}

/// Live feedback is bounded and self-healing: a cooldown never exceeds the
/// configured cap from its own failure time, it always expires, and the
/// deterministic helpers stay permutations of the keys.
#[test]
fn live_feedback_cooldowns_are_bounded_and_expire() {
    for seed in [3u64, 17, 42, 99, 123] {
        let mut rng = XorShift64::new(seed);
        let mut bandit = ServerBandit::new(seed);
        let cap = bandit.config().failure_cooldown_max_secs;
        let mut now = 1_000u64;
        for step in 0..500 {
            now = now.saturating_add(u64::from(rng.below(120) as u32));
            let key = KEYS[rng.below(KEYS.len())];
            match rng.below(6) {
                0 => bandit.record_live_failure(key, FailureClass::Server, now),
                1 => bandit.record_live_failure(key, FailureClass::Network, now),
                2 => bandit.record_live_failure(key, FailureClass::Client, now),
                3 => {
                    bandit.record_live_success(key, Some(rng.fraction() * 400.0));
                }
                _ => bandit.record(key, rng.outcome()),
            }
            if let Some(arm) = bandit.arm(key) {
                if let (Some(until), Some(at)) = (arm.suspect_until(), arm.last_failure_at()) {
                    assert!(until >= at, "seed {seed}, step {step}");
                    assert!(
                        until - at <= cap,
                        "seed {seed}, step {step}: cooldown {} > {cap}",
                        until - at
                    );
                }
                assert!(
                    !bandit.suspect(key, now + cap + 1),
                    "seed {seed}, step {step}: a cooldown must expire"
                );
            }
            let order = bandit.preferred_order(&KEYS, now);
            let mut sorted = order.clone();
            sorted.sort();
            let mut expected = KEYS.to_vec();
            expected.sort();
            assert_eq!(
                sorted, expected,
                "seed {seed}, step {step}: not a permutation"
            );
            let top = bandit.available_top(&KEYS, 3, now);
            assert!(top.len() <= 3);
            assert!(top.iter().all(|key| KEYS.contains(&key.as_str())));
        }
    }
}

#[test]
fn persisted_state_reloads_with_the_speed_memory() {
    let mut rng = XorShift64::new(2026);
    let mut bandit = ServerBandit::new(1);
    for step in 0..200 {
        let key = KEYS[rng.below(KEYS.len())];
        bandit.record(key, rng.outcome());
        if let Some(mbps) = rng.speed().filter(|mbps| mbps.is_finite() && *mbps > 0.0) {
            bandit.remember_speed(key, mbps, step);
        }
    }
    let document = bandit.to_json();
    let loaded = ServerBandit::from_json(&document, 2).expect("own document loads");
    let ttl = std::time::Duration::from_secs(300);
    for key in KEYS {
        match (
            loaded.cached_speed(key, 250, ttl),
            bandit.cached_speed(key, 250, ttl),
        ) {
            (Some(restored), Some(original)) => {
                assert!(
                    (restored - original).abs() < 1e-12,
                    "{key}: {restored} vs {original}"
                );
            }
            (left, right) => assert_eq!(left, right, "{key}"),
        }
        match (loaded.arm(key), bandit.arm(key)) {
            (Some(restored), Some(original)) => {
                // serde_json's float parser is not correctly rounded for
                // every value, so posteriors compare within one ulp-scale.
                assert!((restored.alpha() - original.alpha()).abs() < 1e-12, "{key}");
                assert!((restored.beta() - original.beta()).abs() < 1e-12, "{key}");
                assert_eq!(restored.outcomes(), original.outcomes(), "{key}");
                assert_eq!(restored.successes(), original.successes(), "{key}");
                assert_eq!(restored.failures(), original.failures(), "{key}");
            }
            (None, None) => {}
            (left, right) => panic!("{key}: {left:?} vs {right:?}"),
        }
    }
}
