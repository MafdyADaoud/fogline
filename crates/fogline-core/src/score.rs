//! The scoring model. Formulas are documented in `docs/PLAN.md` ("Scoring engine").

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::{CriticalityWeights, ScoringConfig, ScoringPolicy, Signal, SignalKind};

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

/// Whether a person's understanding score qualifies them as an expert (Formula 3).
#[must_use]
pub fn is_expert(member_score: f64, expert_threshold: f64) -> bool {
    member_score >= expert_threshold
}

/// Count how many members meet or exceed `expert_threshold` (Formula 3).
#[must_use]
pub fn count_experts(member_scores: &[f64], expert_threshold: f64) -> u32 {
    #[allow(clippy::cast_possible_truncation)]
    let count = member_scores.iter().filter(|&&s| is_expert(s, expert_threshold)).count() as u32;
    count
}

/// Normalized inputs for computing module criticality (Formula 4).
#[derive(Debug, Clone, Copy, PartialEq, Default, Serialize, Deserialize, JsonSchema)]
pub struct CriticalityInputs {
    /// Normalized code churn in `0.0..=1.0`.
    pub churn: f64,
    /// Normalized incident rate in `0.0..=1.0`.
    pub incidents: f64,
    /// Normalized import fan-in in `0.0..=1.0`.
    pub fanin: f64,
    /// Optional manual criticality boost (for example from config overrides).
    pub override_boost: f64,
}

/// Compute module criticality in `0.0..=1.0` from normalized inputs and policy weights (Formula 4).
#[must_use]
pub fn criticality(inputs: CriticalityInputs, weights: &CriticalityWeights) -> f64 {
    let raw = weights.churn * inputs.churn.max(0.0)
        + weights.incidents * inputs.incidents.max(0.0)
        + weights.fanin * inputs.fanin.max(0.0)
        + inputs.override_boost;
    raw.clamp(0.0, 1.0)
}

/// Criticality after policy overrides: a module listed in `scoring.critical_paths` is floored
/// at `critical_threshold`, so it carries debt in line with other critical modules (Formula 4).
#[must_use]
pub fn effective_criticality(
    criticality_score: f64,
    listed_in_config: bool,
    critical_threshold: f64,
) -> f64 {
    if listed_in_config { criticality_score.max(critical_threshold) } else { criticality_score }
}

/// Whether a module is critical (`criticality >= critical_threshold` or listed in policy).
#[must_use]
pub fn is_critical(
    criticality_score: f64,
    listed_in_config: bool,
    critical_threshold: f64,
) -> bool {
    listed_in_config || criticality_score >= critical_threshold
}

/// Compute one member's understanding score on a module under `config` (Formulas 1 and 2).
#[must_use]
pub fn member_score(signals: &[Signal], module_size_lines: u64, config: &ScoringConfig) -> f64 {
    score(evidence_with_config(signals, module_size_lines, config), config.tau)
}

/// Signals recorded for one member on a module.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MemberSignals {
    /// Member identifier (email or canonical member ID).
    pub member_id: String,
    /// Signals recorded for this member on the module.
    pub signals: Vec<Signal>,
}

/// Pure input describing one module for end-to-end scoring.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModuleInput {
    /// Repository-relative module root path.
    pub root_path: String,
    /// Total source lines in the module.
    pub line_count: u64,
    /// Share of AI-written lines in `0.0..=1.0`.
    pub ai_share: f64,
    /// Normalized criticality inputs.
    pub criticality_inputs: CriticalityInputs,
    /// Whether this module matches `scoring.critical_paths` in policy.
    pub listed_critical: bool,
    /// Per-member signals touching this module.
    pub member_signals: Vec<MemberSignals>,
}

/// Computed scores, criticality, expert count and comprehension debt for one module.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModuleScoreReport {
    /// Repository-relative module root path.
    pub root_path: String,
    /// Computed criticality score in `0.0..=1.0`.
    pub criticality: f64,
    /// Whether the module is critical.
    pub is_critical: bool,
    /// Number of experts (`score >= config.expert_threshold`).
    pub experts: u32,
    /// Module comprehension debt (Formula 6).
    pub comprehension_debt: f64,
    /// Deterministic map of member ID to understanding score.
    pub member_scores: BTreeMap<String, f64>,
}

/// Repository-wide scoring summary across all modules (Formulas 1–6).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RepoScoreReport {
    /// Per-module reports in input order.
    pub modules: Vec<ModuleScoreReport>,
    /// Share of critical modules with at least `min_experts` experts (Formula 5).
    pub understanding_coverage: Option<f64>,
    /// Sum of comprehension debt across all modules.
    pub total_debt: f64,
}

/// Evaluate all formulas (1–4, 6) for a single module under `config`.
#[must_use]
pub fn evaluate_module(input: &ModuleInput, config: &ScoringConfig) -> ModuleScoreReport {
    let mut member_scores = BTreeMap::new();
    for entry in &input.member_signals {
        let s = member_score(&entry.signals, input.line_count, config);
        member_scores.insert(entry.member_id.clone(), s);
    }
    let scores_vec: Vec<f64> = member_scores.values().copied().collect();
    let experts = count_experts(&scores_vec, config.expert_threshold);
    let crit = effective_criticality(
        criticality(input.criticality_inputs, &config.criticality_weights),
        input.listed_critical,
        config.critical_threshold,
    );
    let critical = is_critical(crit, input.listed_critical, config.critical_threshold);
    let debt = comprehension_debt(crit, experts, config.min_experts, input.ai_share);

    ModuleScoreReport {
        root_path: input.root_path.clone(),
        criticality: crit,
        is_critical: critical,
        experts,
        comprehension_debt: debt,
        member_scores,
    }
}

/// Evaluate formulas 1–6 across all modules in a repository under `config`.
#[must_use]
pub fn evaluate_repo(inputs: &[ModuleInput], config: &ScoringConfig) -> RepoScoreReport {
    let modules: Vec<ModuleScoreReport> =
        inputs.iter().map(|m| evaluate_module(m, config)).collect();
    let critical_experts: Vec<u32> =
        modules.iter().filter(|m| m.is_critical).map(|m| m.experts).collect();
    let uc = understanding_coverage(&critical_experts, config.min_experts);
    let total_debt = modules.iter().map(|m| m.comprehension_debt).sum();

    RepoScoreReport { modules, understanding_coverage: uc, total_debt }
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
    fn unknown_authorship_counts_between_ai_accepted_and_human() {
        let p = ScoringPolicy::default();
        let ev = |kind| evidence(&[sig(kind, 0.0)], 1_000, &p);
        let human = ev(SignalKind::AuthoredHuman);
        let unknown = ev(SignalKind::AuthoredUnknown);
        let ai = ev(SignalKind::AuthoredAiAccepted);
        assert!((unknown - 0.5 * human).abs() < EPS);
        assert!(ai < unknown && unknown < human);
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

    #[test]
    fn critical_threshold_comes_from_policy() {
        assert!(is_critical(0.5, false, 0.5));
        assert!(!is_critical(0.45, false, 0.5));
        assert!(is_critical(0.45, false, 0.4));
        assert!(!is_critical(0.5, false, 0.6));
        assert!(is_critical(0.0, true, 0.6));
    }

    #[test]
    fn listed_critical_paths_are_floored_at_the_threshold() {
        assert!((effective_criticality(0.1, true, 0.5) - 0.5).abs() < EPS);
        assert!((effective_criticality(0.8, true, 0.5) - 0.8).abs() < EPS);
        assert!((effective_criticality(0.1, false, 0.5) - 0.1).abs() < EPS);
    }

    #[test]
    fn a_listed_quiet_module_carries_debt_like_other_critical_modules() {
        let config = crate::Policy::from_preset(crate::Preset::Balanced).scoring;
        let module = |listed_critical| ModuleInput {
            root_path: "src/auth".to_string(),
            line_count: 10,
            ai_share: 0.5,
            criticality_inputs: CriticalityInputs { churn: 0.1, ..CriticalityInputs::default() },
            listed_critical,
            member_signals: Vec::new(),
        };
        let listed = evaluate_module(&module(true), &config);
        let unlisted = evaluate_module(&module(false), &config);
        assert!(listed.is_critical);
        assert!(!unlisted.is_critical);
        assert!((listed.criticality - config.critical_threshold).abs() < EPS);
        assert!(listed.comprehension_debt > unlisted.comprehension_debt);

        let stricter = ScoringConfig { critical_threshold: 0.7, ..config };
        let floored = evaluate_module(&module(true), &stricter);
        assert!((floored.criticality - 0.7).abs() < EPS);
    }
}
