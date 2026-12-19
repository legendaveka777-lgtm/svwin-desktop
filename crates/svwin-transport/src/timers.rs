//! Coalesced wakeup planning for the daemon's periodic timers (T226).
//!
//! Every periodic task used to sleep on its own interval (`sleep(10ms)`
//! backoff, a 1 s maintenance tick, a 10 ms KCP driver tick, …), so an idle
//! process woke up at the *sum* of all cadences. The fix is one rule,
//! applied at each site: compute the nearest deadline among the timers the
//! loop owns, sleep until it (one `sleep_until`), and let housekeeping
//! timers whose deadline falls within their slack window ride along on a
//! wakeup that was going to happen anyway.
//!
//! Two kinds of deadlines:
//! - *exact* — must fire on time (smoltcp `poll_delay`, a health probe).
//!   The plan never sleeps past an exact deadline.
//! - *coalescible* — may fire up to `slack` late (idle-socket reaping,
//!   socket-pool trimming). If an exact deadline lands inside the slack
//!   window, the coalescible timer is deferred to that wakeup instead of
//!   causing a wakeup of its own.
//!
//! Deadline arithmetic is in the caller's millisecond clock (the stack loop
//! already runs on a cached `now_ms`); the idle-tick helper works on
//! `Duration`s for callers on `std::time::Instant` clocks. Cancellation is
//! structural: the plan is recomputed every iteration from the live timer
//! set, so dropping a timer removes it from the very next plan — there is
//! no registration to undo and no stale wakeup to drain.

use std::time::Duration;

/// Upper bound on the idle tick: a loop with nothing to flush or
/// retransmit still checks its long deadlines (keepalive, idle timeout) at
/// most once per second instead of on its active-path interval.
pub const IDLE_TICK_CAP: Duration = Duration::from_secs(1);

/// Plans the next wakeup from an exact deadline and coalescible deadlines,
/// all in the caller's millisecond clock.
///
/// Returns the delay from `now_ms`. `None` means no timer is pending: the
/// caller sleeps until an external event (or forever). A deadline in the
/// past yields `Duration::ZERO` — never a sleep past a due timer.
///
/// Guarantees, for every coalescible timer $i$ with deadline $d_i$ and
/// slack $s_i$ and the exact deadline $E$:
/// - $w \le E$ (the exact deadline is never overslept);
/// - $w \le d_i + s_i$ for every $i$ (no timer is late by more than its own
///   slack);
/// - $w \ge \min(E, \min_i d_i)$ (no wakeup before something is due).
///
/// The wakeup is $\min(E, M)$ with $M=\min_i(d_i+s_i)$ when an exact
/// deadline exists: it services every coalescible timer within its own slack
/// and never oversleeps the exact deadline. Without an exact deadline the
/// earliest coalescible deadline governs (there is nothing to coalesce with,
/// so no timer is delayed).
pub fn plan_wakeup_ms(
    now_ms: u64,
    exact_deadline_ms: Option<u64>,
    coalescible: &[(u64, u64)], // (deadline_ms, slack_ms); u64::MAX = absent
) -> Option<Duration> {
    let mut earliest_deadline: Option<u64> = None;
    let mut slack_horizon: Option<u64> = None;
    for &(deadline, slack_ms) in coalescible {
        if deadline == u64::MAX {
            continue;
        }
        earliest_deadline = Some(earliest_deadline.map_or(deadline, |c| c.min(deadline)));
        let horizon = deadline.saturating_add(slack_ms);
        slack_horizon = Some(slack_horizon.map_or(horizon, |h| h.min(horizon)));
    }
    let wake_ms = match exact_deadline_ms {
        // Never past the exact deadline nor past any coalescible timer's
        // deadline plus its own slack.
        Some(exact) => match slack_horizon {
            Some(horizon) => exact.min(horizon),
            None => exact,
        },
        // Nothing exact to coalesce with: the earliest deadline governs.
        None => earliest_deadline?,
    };
    Some(Duration::from_millis(wake_ms.saturating_sub(now_ms)))
}

/// Delay until the next long deadline for a loop that has nothing active
/// to drive: the minimum of `deadlines`, capped at [`IDLE_TICK_CAP`] so
/// long deadlines are still re-checked regularly, and floored at 1 ms so
/// an overdue deadline cannot busy-spin the loop (the caller's
/// top-of-loop checks service what is due, then this recomputes).
pub fn idle_tick_delay(deadlines: &[Duration]) -> Duration {
    let next = deadlines.iter().min().copied().unwrap_or(IDLE_TICK_CAP);
    next.min(IDLE_TICK_CAP).max(Duration::from_millis(1))
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: u64 = 1000;

    #[test]
    fn no_timers_means_no_wakeup() {
        assert_eq!(plan_wakeup_ms(0, None, &[]), None);
        assert_eq!(plan_wakeup_ms(0, None, &[(u64::MAX, S)]), None);
    }

    #[test]
    fn exact_deadline_is_never_overslept() {
        // Slack timer due at 5s with 1s slack; exact at 10s is past the
        // slack window, so wake at the end of the slack window (6s): the
        // exact timer cannot service the coalescible one, and the latest
        // allowed wakeup still keeps the single wakeup for both.
        let delay = plan_wakeup_ms(0, Some(10 * S), &[(5 * S, S)]).unwrap();
        assert_eq!(delay, Duration::from_secs(6));
        // Exact alone: wake exactly at it.
        let delay = plan_wakeup_ms(2 * S, Some(10 * S), &[]).unwrap();
        assert_eq!(delay, Duration::from_secs(8));
    }

    #[test]
    fn every_coalescible_timer_keeps_its_own_slack() {
        // The old planner used only the earliest timer's slack: with an exact
        // timer at 5.8s it woke at 5.8s, 200ms past the second timer's own
        // slack horizon (5.5s + 100ms). The plan must respect the smallest
        // horizon over all coalescible timers.
        let timers = [(5_000, 1_000), (5_500, 100)];
        let delay = plan_wakeup_ms(0, Some(5_800), &timers).unwrap();
        assert_eq!(delay, Duration::from_millis(5_600));
        // Guarantees over a grid: never past the exact deadline, never more
        // than a timer's own slack past its deadline, never before something
        // is due.
        for exact in [
            None,
            Some(0),
            Some(4_000),
            Some(5_050),
            Some(5_800),
            Some(9_000),
        ] {
            for first in [(5_000, 0), (5_000, 1_000), (7_000, 2_000)] {
                for second in [(5_500, 100), (6_000, 0), (8_000, 500)] {
                    let timers = [first, second];
                    let wake = plan_wakeup_ms(0, exact, &timers)
                        .map(|delay| delay.as_millis() as u64)
                        .unwrap_or(u64::MAX);
                    if let Some(exact) = exact {
                        assert!(wake <= exact, "overslept exact {exact}: {wake}");
                    }
                    for (deadline, slack) in timers {
                        assert!(
                            wake <= deadline + slack,
                            "late beyond slack at {deadline}+{slack}: {wake}"
                        );
                    }
                    let earliest =
                        exact.map_or(first.0.min(second.0), |e| e.min(first.0.min(second.0)));
                    assert!(
                        wake >= earliest,
                        "woke before anything was due: {wake} < {earliest}"
                    );
                }
            }
        }
    }

    #[test]
    fn coalescible_timer_rides_an_exact_wakeup_inside_its_slack() {
        // Maintenance due at 5s (1s slack), exact timer at 5.5s: one
        // wakeup at 5.5s services both; without coalescing there would
        // be two wakeups (5s and 5.5s).
        let delay = plan_wakeup_ms(0, Some(5_500), &[(5 * S, S)]).unwrap();
        assert_eq!(delay, Duration::from_millis(5_500));
    }

    #[test]
    fn slack_timer_with_earlier_exact_wakes_at_exact() {
        let delay = plan_wakeup_ms(0, Some(3 * S), &[(5 * S, S)]).unwrap();
        assert_eq!(delay, Duration::from_secs(3));
    }

    #[test]
    fn earliest_of_several_coalescible_timers_governs() {
        let delay = plan_wakeup_ms(0, None, &[(9 * S, S), (4 * S, S), (7 * S, S)]).unwrap();
        assert_eq!(delay, Duration::from_secs(4));
    }

    #[test]
    fn past_deadline_wakes_immediately() {
        assert_eq!(
            plan_wakeup_ms(10 * S, Some(5 * S), &[]),
            Some(Duration::ZERO)
        );
        assert_eq!(
            plan_wakeup_ms(10 * S, None, &[(5 * S, S)]),
            Some(Duration::ZERO)
        );
    }

    #[test]
    fn cancelled_timer_leaves_the_next_plan() {
        // Timer cancelled = absent from the slice on the next iteration.
        let timers = [(5 * S, S), (30 * S, S)];
        let before = plan_wakeup_ms(0, None, &timers).unwrap();
        let after = plan_wakeup_ms(0, None, &timers[1..]).unwrap();
        assert_eq!(before, Duration::from_secs(5));
        assert_eq!(after, Duration::from_secs(30));
        // And with everything cancelled the loop may sleep indefinitely.
        assert_eq!(plan_wakeup_ms(0, None, &[]), None);
    }

    #[test]
    fn periodic_exact_timer_is_never_missed() {
        // Simulate a periodic exact timer (e.g. the 30 s health probe)
        // sharing the plan with coalescible housekeeping: rescheduling is
        // deadline-based (next = previous deadline + period), and every
        // wakeup must land no later than the pending exact deadline.
        let period = 30 * S;
        let mut exact = period;
        let mut now = 0;
        let mut fires = 0;
        for _ in 0..1000 {
            if fires == 5 {
                break;
            }
            let delay = plan_wakeup_ms(now, Some(exact), &[(now + 7 * S, 2 * S)]).unwrap();
            let wake = now + delay.as_millis() as u64;
            assert!(
                wake <= exact,
                "overslept the exact deadline: {wake} > {exact}"
            );
            assert!(wake >= now);
            now = wake;
            if now >= exact {
                // Fired on time (or exactly at the deadline): advance
                // from the deadline, not from a late wakeup.
                exact += period;
                fires += 1;
            }
        }
        assert_eq!(fires, 5, "periodic exact timer was missed");
    }

    #[test]
    fn idle_tick_is_capped_and_floored() {
        // Nothing pending: re-check long deadlines once a second.
        assert_eq!(idle_tick_delay(&[]), IDLE_TICK_CAP);
        // Nearest deadline wins, but never beyond the cap.
        assert_eq!(idle_tick_delay(&[Duration::from_secs(15)]), IDLE_TICK_CAP);
        assert_eq!(
            idle_tick_delay(&[Duration::from_secs(15), Duration::from_millis(250)]),
            Duration::from_millis(250)
        );
        // Overdue deadline: 1 ms floor, no busy spin.
        assert_eq!(idle_tick_delay(&[Duration::ZERO]), Duration::from_millis(1));
    }
}
