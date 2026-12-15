//! The scoring model. Formulas are documented in `docs/PLAN.md` ("Scoring engine").

use crate::{ScoringConfig, ScoringPolicy, Signal, SignalKind};

/// Forgetting: weight left after `age_days` with the given half-life.
#[must_use]
pub fn time_decay(age_days: f64, half_life_days: f64) -> f64 {
    if half_life_days <= 0.0 {
        return 0.0;
    }
    (-age_days.max(0.0) / half_life_days).exp2()
}

/// The code moved on without you: share of the module still as it was.
#[must_use]
pub fn change_decay(lines_changed_since: u64, module_size_lines: u64) -> f64 {
    if module_size_lines == 0 {
        return 0.0;
    }
    #[allow(clippy::cast_precision_loss)] // line counts are far below 2^52
    let ratio = lines_changed_since as f64 / module_size_lines as f64;
    (1.0 - ratio).max(0.0)
}

fn weighted_evidence(
    signals: &[Signal],
    module_size_lines: u64,
    half_life_days: f64,
    weight_of: impl Fn(SignalKind) -> f64,
) -> f64 {
    signals
        .iter()
        .map(|s| {
            weight_of(s.kind)
                * s.quality.clamp(0.0, 1.0)
                * time_decay(s.age_days, half_life_days)
                * change_decay(s.lines_changed_since, module_size_lines)
        })
        .sum()
}

/// Raw evidence: the weighted, decayed sum of a person's signals on one module using default weights.
#[must_use]
pub fn evidence(signals: &[Signal], module_size_lines: u64, policy: &ScoringPolicy) -> f64 {
    weighted_evidence(signals, module_size_lines, policy.half_life_days, SignalKind::default_weight)
}

/// Raw evidence using a resolved [`ScoringConfig`], honoring per-signal-kind weight overrides.
#[must_use]
pub fn evidence_with_config(
    signals: &[Signal],
    module_size_lines: u64,
    config: &ScoringConfig,
) -> f64 {
    weighted_evidence(signals, module_size_lines, config.half_life_days, |k| config.weight_for(k))
}

/// Squash raw evidence into a 0–1 understanding score.
#[must_use]
pub fn score(raw_evidence: f64, tau: f64) -> f64 {
    if tau <= 0.0 {
        return 0.0;
    }
    1.0 - (-raw_evidence.max(0.0) / tau).exp()
}

/// Share of critical modules that have at least `min_experts` experts.
///
/// `experts_per_critical_module` holds one entry per critical module.
/// Returns `None` when there are no critical modules.
#[must_use]
pub fn understanding_coverage(
    experts_per_critical_module: &[u32],
    min_experts: u32,
) -> Option<f64> {
    if experts_per_critical_module.is_empty() {
        return None;
    }
    let covered = experts_per_critical_module.iter().filter(|&&n| n >= min_experts).count();
    #[allow(clippy::cast_precision_loss)]
    Some(covered as f64 / experts_per_critical_module.len() as f64)
}

/// Comprehension debt of one module, used to rank the map, quests and bounties.
#[must_use]
pub fn comprehension_debt(criticality: f64, experts: u32, min_experts: u32, ai_share: f64) -> f64 {
    let missing = f64::from(min_experts.saturating_sub(experts));
    criticality.clamp(0.0, 1.0) * missing * (1.0 + ai_share.clamp(0.0, 1.0))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SignalKind;

    const EPS: f64 = 1e-9;

    fn sig(kind: SignalKind, age_days: f64) -> Signal {
        Signal { kind, quality: 1.0, age_days, lines_changed_since: 0 }
    }

    #[test]
    fn half_life_halves_weight() {
        assert!((time_decay(90.0, 90.0) - 0.5).abs() < EPS);
        assert!((time_decay(0.0, 90.0) - 1.0).abs() < EPS);
    }

    #[test]
    fn fully_rewritten_module_erases_old_evidence() {
        assert!(change_decay(500, 400).abs() < EPS);
        assert!((change_decay(100, 400) - 0.75).abs() < EPS);
    }

    #[test]
    fn a_positive_signal_never_lowers_the_score() {
        let p = ScoringPolicy::default();
        let mut signals = vec![sig(SignalKind::ReviewSubstantive, 10.0)];
        let before = score(evidence(&signals, 1_000, &p), p.tau);
        for kind in [SignalKind::ApproveOnly, SignalKind::BriefRead, SignalKind::ExplainBack] {
            signals.push(sig(kind, 0.0));
            let after = score(evidence(&signals, 1_000, &p), p.tau);
            assert!(after >= before);
        }
    }

    #[test]
    fn scores_only_fall_with_time() {
        let p = ScoringPolicy::default();
        let mut last = f64::INFINITY;
        for age in [0.0, 30.0, 90.0, 365.0] {
            let s = score(evidence(&[sig(SignalKind::ExplainBack, age)], 1_000, &p), p.tau);
            assert!(s <= last);
            assert!((0.0..=1.0).contains(&s));
            last = s;
        }
    }

    #[test]
    fn approving_ai_code_is_not_understanding_it() {
        let p = ScoringPolicy::default();
        let rubber_stamps = vec![sig(SignalKind::ApproveOnly, 0.0); 10];
        let s = score(evidence(&rubber_stamps, 1_000, &p), p.tau);
        assert!(s < p.expert_threshold);
    }

    #[test]
    fn coverage_counts_modules_with_enough_experts() {
        assert_eq!(understanding_coverage(&[0, 1, 2, 3], 2), Some(0.5));
        assert_eq!(understanding_coverage(&[], 2), None);
    }

    #[test]
    fn debt_is_zero_once_a_module_is_covered() {
        assert!(comprehension_debt(1.0, 2, 2, 0.9).abs() < EPS);
        assert!(comprehension_debt(1.0, 0, 2, 1.0) > comprehension_debt(1.0, 1, 2, 1.0));
    }
}
