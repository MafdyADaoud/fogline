//! XP and levels (`docs/PLAN.md`, "Gamification engine").
//!
//! XP is derived from the signal log, like scores, so a policy change can be replayed over
//! history. Every constant comes from the resolved policy: [`XpPolicy`] for the formula and
//! the scoring weights `w` for each signal kind.
//!
//! ```text
//! XP_s = round(base * w_kind(s) * q_s / (1 + n_s / same_day_divisor))
//! level L needs a cumulative level_base * L^level_exponent XP
//! ```
//!
//! `n_s` counts the member's earlier signals of the same kind on the same local day, so the
//! first signal of a kind each day earns full XP and repeats earn less.

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::policy::{Policy, XpPolicy};
use crate::signal::SignalKind;

const SECONDS_PER_DAY: i64 = 86_400;

/// One signal as the XP formula sees it.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct XpSignal {
    /// What kind of engagement this was.
    pub kind: SignalKind,
    /// Quality between 0 and 1, or `None` while ungraded. Ungraded signals earn 0 XP but still
    /// count toward the same-day total, so grading one later never changes another's XP.
    pub quality: Option<f64>,
    /// When it happened, in Unix seconds. Orders signals within a day.
    pub occurred_at: i64,
    /// The member's local day number (see [`local_day`]).
    pub day: i64,
}

/// A member's XP total and where it puts them on the level curve.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LevelProgress {
    /// Lifetime XP.
    pub total_xp: u64,
    /// Current level (0 until the first level's XP is reached).
    pub level: u32,
    /// Cumulative XP the current level needed.
    pub level_xp: u64,
    /// Cumulative XP the next level needs.
    pub next_level_xp: u64,
}

/// Local day number for a Unix timestamp at a fixed UTC offset (minutes east of UTC).
#[must_use]
pub fn local_day(occurred_at: i64, utc_offset_minutes: i32) -> i64 {
    occurred_at.saturating_add(i64::from(utc_offset_minutes) * 60).div_euclid(SECONDS_PER_DAY)
}

/// XP for one signal: `round(base * weight * quality / (1 + same_day_index / divisor))`.
///
/// `same_day_index` is 0 for the first signal of its kind that day. A quality outside `0..=1`
/// is clamped; a non-finite quality or weight earns 0.
#[must_use]
pub fn signal_xp(weight: f64, quality: f64, same_day_index: u32, xp: &XpPolicy) -> u64 {
    if !quality.is_finite() || !weight.is_finite() || weight <= 0.0 {
        return 0;
    }
    let q = quality.clamp(0.0, 1.0);
    let diminishing = 1.0 / (1.0 + f64::from(same_day_index) / xp.same_day_divisor);
    let raw = (xp.base * weight * q * diminishing).round();
    // `as` saturates: negatives and NaN become 0, values past `u64::MAX` become `u64::MAX`.
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let whole = raw as u64;
    whole
}

/// XP for each signal, in the order given.
///
/// The same-day index of a signal counts the signals of its kind and day that happened
/// earlier (by `occurred_at`, then by position in `signals`).
#[must_use]
pub fn award_xp(signals: &[XpSignal], policy: &Policy) -> Vec<u64> {
    let mut order: Vec<usize> = (0..signals.len()).collect();
    order.sort_by_key(|&i| (signals[i].occurred_at, i));

    let mut seen: BTreeMap<(SignalKind, i64), u32> = BTreeMap::new();
    let mut awarded = vec![0_u64; signals.len()];
    for i in order {
        let s = signals[i];
        let n = seen.entry((s.kind, s.day)).or_insert(0);
        if let Some(quality) = s.quality {
            awarded[i] = signal_xp(policy.scoring.weight_for(s.kind), quality, *n, &policy.game.xp);
        }
        *n = n.saturating_add(1);
    }
    awarded
}

/// Total XP for a member's signals.
#[must_use]
pub fn total_xp(signals: &[XpSignal], policy: &Policy) -> u64 {
    award_xp(signals, policy).into_iter().fold(0_u64, u64::saturating_add)
}

/// Cumulative XP level `level` needs: `ceil(level_base * level^level_exponent)`.
#[must_use]
pub fn xp_for_level(level: u32, xp: &XpPolicy) -> u64 {
    if level == 0 {
        return 0;
    }
    let needed = xp.level_base * f64::from(level).powf(xp.level_exponent);
    // Tolerate the last-bit error of `powf` so exact values (4^1.5 = 8) don't round up.
    let ceiled = (needed - 1e-9).ceil();
    if ceiled.is_nan() {
        return u64::MAX;
    }
    // `as` saturates past `u64::MAX`; every level above 0 needs at least 1 XP.
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let whole = ceiled as u64;
    whole.max(1)
}

/// Highest level whose cumulative XP is at most `total_xp`.
#[must_use]
pub fn level_for_xp(total_xp: u64, xp: &XpPolicy) -> u32 {
    #[allow(clippy::cast_precision_loss)]
    let estimate = (total_xp as f64 / xp.level_base).powf(1.0 / xp.level_exponent);
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let mut level = if estimate.is_finite() && estimate > 0.0 {
        estimate.min(f64::from(u32::MAX - 1)).floor() as u32
    } else {
        0
    };
    // The closed form can be off by one from floating-point error; settle it exactly.
    while level > 0 && xp_for_level(level, xp) > total_xp {
        level -= 1;
    }
    while level < u32::MAX - 1 && xp_for_level(level + 1, xp) <= total_xp {
        level += 1;
    }
    level
}

/// A member's level and the XP bounds around it.
#[must_use]
pub fn level_progress(total_xp: u64, xp: &XpPolicy) -> LevelProgress {
    let level = level_for_xp(total_xp, xp);
    LevelProgress {
        total_xp,
        level,
        level_xp: xp_for_level(level, xp),
        next_level_xp: xp_for_level(level.saturating_add(1), xp),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::Preset;

    fn policy() -> Policy {
        Policy::from_preset(Preset::Balanced)
    }

    fn sig(kind: SignalKind, quality: Option<f64>, occurred_at: i64) -> XpSignal {
        XpSignal { kind, quality, occurred_at, day: local_day(occurred_at, 0) }
    }

    #[test]
    fn plan_examples_hold_with_default_constants() {
        let xp = XpPolicy::default();
        assert_eq!(xp_for_level(1, &xp), 100);
        assert_eq!(xp_for_level(4, &xp), 800);
        // "level 10 ≈ 3,160 XP": 100 * 10^1.5 = 3162.28, so 3,163 whole XP.
        assert_eq!(xp_for_level(10, &xp), 3_163);
        assert_eq!(level_for_xp(0, &xp), 0);
        assert_eq!(level_for_xp(99, &xp), 0);
        assert_eq!(level_for_xp(100, &xp), 1);
        assert_eq!(level_for_xp(3_162, &xp), 9);
        assert_eq!(level_for_xp(3_163, &xp), 10);
    }

    #[test]
    fn same_kind_same_day_has_diminishing_returns() {
        let p = policy();
        // explain_back weight 0.9, quality 1.0: 9, then 9/(1+1/3)=6.75->7, 9/(1+2/3)=5.4->5.
        let day = 1_765_000_000;
        let signals = [
            sig(SignalKind::ExplainBack, Some(1.0), day),
            sig(SignalKind::ExplainBack, Some(1.0), day + 60),
            sig(SignalKind::ExplainBack, Some(1.0), day + 120),
            // Another kind the same day starts its own count.
            sig(SignalKind::AuthoredHuman, Some(1.0), day + 180),
            // The next day starts over.
            sig(SignalKind::ExplainBack, Some(1.0), day + 86_400),
        ];
        assert_eq!(award_xp(&signals, &p), vec![9, 7, 5, 10, 9]);
        assert_eq!(total_xp(&signals, &p), 40);
    }

    #[test]
    fn ungraded_signals_earn_nothing_but_still_count_for_the_day() {
        let p = policy();
        let t = 1_765_000_000;
        let signals =
            [sig(SignalKind::ExplainBack, None, t), sig(SignalKind::ExplainBack, Some(1.0), t + 1)];
        assert_eq!(award_xp(&signals, &p), vec![0, 7]);
    }

    #[test]
    fn order_comes_from_time_not_position() {
        let p = policy();
        let t = 1_765_000_000;
        let later_first = [
            sig(SignalKind::ExplainBack, Some(1.0), t + 10),
            sig(SignalKind::ExplainBack, Some(1.0), t),
        ];
        assert_eq!(award_xp(&later_first, &p), vec![7, 9]);
    }

    #[test]
    fn local_day_uses_the_offset() {
        // 23:30 UTC is the next day at UTC+3.
        let t = 1_765_000_000 - 1_765_000_000 % 86_400 + 23 * 3_600 + 1_800;
        assert_eq!(local_day(t, 180), local_day(t, 0) + 1);
        assert_eq!(local_day(t, -720), local_day(t, 0));
        assert_eq!(local_day(-1, 0), -1);
    }

    #[test]
    fn constants_come_from_the_policy() {
        let mut p = policy();
        p.game.xp.base = 20.0;
        p.game.xp.same_day_divisor = 1.0;
        let t = 1_765_000_000;
        let signals = [
            sig(SignalKind::AuthoredHuman, Some(1.0), t),
            sig(SignalKind::AuthoredHuman, Some(1.0), t + 1),
        ];
        assert_eq!(award_xp(&signals, &p), vec![20, 10]);
        p.scoring.weights.insert(SignalKind::AuthoredHuman, 0.0);
        assert_eq!(total_xp(&signals, &p), 0);
    }

    #[test]
    fn progress_brackets_the_total() {
        let xp = XpPolicy::default();
        let progress = level_progress(500, &xp);
        assert_eq!(progress.level, 2);
        assert_eq!(progress.level_xp, 283);
        assert_eq!(progress.next_level_xp, 520);
    }
}
