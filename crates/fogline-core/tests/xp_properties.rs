//! Property tests for XP and levels (`docs/PLAN.md`, "Gamification engine").

use fogline_core::{
    Policy, Preset, SignalKind, XpPolicy, XpSignal, award_xp, level_for_xp, level_progress,
    signal_xp, total_xp, xp_for_level,
};
use proptest::prelude::*;

fn arb_xp_policy() -> impl Strategy<Value = XpPolicy> {
    (0.1_f64..100.0, 0.1_f64..10.0, 1.0_f64..1_000.0, 1.0_f64..3.0).prop_map(
        |(base, same_day_divisor, level_base, level_exponent)| XpPolicy {
            base,
            same_day_divisor,
            level_base,
            level_exponent,
        },
    )
}

proptest! {
    #[test]
    fn level_is_the_highest_one_reached(total in 0_u64..10_000_000, xp in arb_xp_policy()) {
        let level = level_for_xp(total, &xp);
        prop_assert!(xp_for_level(level, &xp) <= total);
        prop_assert!(xp_for_level(level + 1, &xp) > total);
        let progress = level_progress(total, &xp);
        prop_assert!(progress.level_xp <= total && total < progress.next_level_xp);
    }

    #[test]
    fn levels_never_go_down_as_xp_grows(a in 0_u64..5_000_000, b in 0_u64..5_000_000, xp in arb_xp_policy()) {
        let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
        prop_assert!(level_for_xp(lo, &xp) <= level_for_xp(hi, &xp));
    }

    #[test]
    fn level_thresholds_strictly_increase(level in 1_u32..500, xp in arb_xp_policy()) {
        prop_assert!(xp_for_level(level + 1, &xp) > xp_for_level(level, &xp));
    }

    #[test]
    fn repeats_the_same_day_never_earn_more(
        weight in 0.0_f64..2.0,
        quality in 0.0_f64..=1.0,
        n in 0_u32..50,
        xp in arb_xp_policy(),
    ) {
        prop_assert!(signal_xp(weight, quality, n + 1, &xp) <= signal_xp(weight, quality, n, &xp));
    }

    #[test]
    fn xp_never_decreases_when_a_signal_is_added(
        qualities in proptest::collection::vec(proptest::option::of(0.0_f64..=1.0), 0..20),
        extra in 0.0_f64..=1.0,
    ) {
        let policy = Policy::from_preset(Preset::Balanced);
        let mut signals: Vec<XpSignal> = qualities
            .iter()
            .enumerate()
            .map(|(i, q)| XpSignal {
                kind: SignalKind::ExplainBack,
                quality: *q,
                occurred_at: i64::try_from(i).unwrap_or(0) * 3_600,
                day: 0,
            })
            .collect();
        let before = total_xp(&signals, &policy);
        // A later signal can't lower earlier ones' XP: the same-day index only looks back.
        signals.push(XpSignal { kind: SignalKind::ExplainBack, quality: Some(extra), occurred_at: 100 * 3_600, day: 0 });
        let after = award_xp(&signals, &policy);
        prop_assert_eq!(after[..after.len() - 1].iter().sum::<u64>(), before);
    }
}
