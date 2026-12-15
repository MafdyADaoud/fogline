//! Property tests for scoring formulas 1–6 (`docs/PLAN.md`, "Scoring engine").

use fogline_core::{
    CriticalityInputs, CriticalityWeights, Policy, Preset, ScoringConfig, Signal, SignalKind,
    comprehension_debt, criticality, evidence_with_config, member_score, score,
    understanding_coverage,
};
use proptest::prelude::*;

fn arb_signal_kind() -> impl Strategy<Value = SignalKind> {
    prop_oneof![
        Just(SignalKind::IncidentFix),
        Just(SignalKind::AuthoredHuman),
        Just(SignalKind::AuthoredUnknown),
        Just(SignalKind::ExplainBack),
        Just(SignalKind::ReviewSubstantive),
        Just(SignalKind::EditedAiCode),
        Just(SignalKind::AnsweredQuestion),
        Just(SignalKind::TeachBack),
        Just(SignalKind::RecordedDecision),
        Just(SignalKind::AuthoredAiAccepted),
        Just(SignalKind::BriefRead),
        Just(SignalKind::ApproveOnly),
    ]
}

fn arb_signal() -> impl Strategy<Value = Signal> {
    (arb_signal_kind(), 0.0_f64..=1.0, 0.0_f64..=1000.0, 0_u64..=2000).prop_map(
        |(kind, quality, age_days, lines_changed_since)| Signal {
            kind,
            quality,
            age_days,
            lines_changed_since,
        },
    )
}

fn default_config() -> ScoringConfig {
    Policy::from_preset(Preset::Balanced).scoring
}

proptest! {
    #[test]
    fn positive_signal_never_lowers_score(
        mut signals in prop::collection::vec(arb_signal(), 0..25),
        extra in arb_signal(),
        module_size in 1_u64..=5_000,
    ) {
        let cfg = default_config();
        let before = member_score(&signals, module_size, &cfg);
        signals.push(extra);
        let after = member_score(&signals, module_size, &cfg);
        prop_assert!(after + 1e-12 >= before);
        prop_assert!((0.0..=1.0).contains(&after));
    }

    #[test]
    fn score_monotonically_falls_with_age(
        kind in arb_signal_kind(),
        quality in 0.0_f64..=1.0,
        age1 in 0.0_f64..=500.0,
        delta_age in 0.0_f64..=500.0,
        lines_changed in 0_u64..=500,
        module_size in 1_u64..=5_000,
    ) {
        let cfg = default_config();
        let s1 = Signal { kind, quality, age_days: age1, lines_changed_since: lines_changed };
        let s2 = Signal { kind, quality, age_days: age1 + delta_age, lines_changed_since: lines_changed };
        let score1 = member_score(&[s1], module_size, &cfg);
        let score2 = member_score(&[s2], module_size, &cfg);
        prop_assert!(score2 <= score1 + 1e-12);
    }

    #[test]
    fn score_monotonically_falls_with_module_change(
        kind in arb_signal_kind(),
        quality in 0.0_f64..=1.0,
        age_days in 0.0_f64..=365.0,
        delta1 in 0_u64..=2_000,
        extra_delta in 0_u64..=2_000,
        module_size in 1_u64..=5_000,
    ) {
        let cfg = default_config();
        let s1 = Signal { kind, quality, age_days, lines_changed_since: delta1 };
        let s2 = Signal {
            kind,
            quality,
            age_days,
            lines_changed_since: delta1.saturating_add(extra_delta),
        };
        let score1 = member_score(&[s1], module_size, &cfg);
        let score2 = member_score(&[s2], module_size, &cfg);
        prop_assert!(score2 <= score1 + 1e-12);
    }

    #[test]
    fn policy_weight_overrides_scale_raw_evidence(
        weight in 0.0_f64..=2.0,
        quality in 0.0_f64..=1.0,
    ) {
        let mut cfg = default_config();
        cfg.weights.insert(SignalKind::TeachBack, weight);
        let sig = Signal {
            kind: SignalKind::TeachBack,
            quality,
            age_days: 0.0,
            lines_changed_since: 0,
        };
        let ev = evidence_with_config(&[sig], 100, &cfg);
        prop_assert!((ev - weight * quality).abs() < 1e-12);
        let s = score(ev, cfg.tau);
        prop_assert!((0.0..=1.0).contains(&s));
    }

    #[test]
    fn criticality_and_coverage_stay_within_unit_interval(
        churn in 0.0_f64..=2.0,
        incidents in 0.0_f64..=2.0,
        fanin in 0.0_f64..=2.0,
        override_boost in -1.0_f64..=1.0,
        experts in prop::collection::vec(0_u32..=10, 1..20),
        min_experts in 1_u32..=5,
    ) {
        let weights = CriticalityWeights { churn: 0.4, incidents: 0.4, fanin: 0.2 };
        let c = criticality(
            CriticalityInputs { churn, incidents, fanin, override_boost },
            &weights,
        );
        prop_assert!((0.0..=1.0).contains(&c));

        let uc = understanding_coverage(&experts, min_experts).expect("non-empty modules");
        prop_assert!((0.0..=1.0).contains(&uc));
    }

    #[test]
    fn comprehension_debt_is_monotonic_and_zero_when_covered(
        crit in 0.0_f64..=1.0,
        experts in 0_u32..=5,
        min_experts in 1_u32..=5,
        ai1 in 0.0_f64..=1.0,
        ai2 in 0.0_f64..=1.0,
    ) {
        let (lo_ai, hi_ai) = if ai1 <= ai2 { (ai1, ai2) } else { (ai2, ai1) };
        let d_lo = comprehension_debt(crit, experts, min_experts, lo_ai);
        let d_hi = comprehension_debt(crit, experts, min_experts, hi_ai);
        prop_assert!(d_hi + 1e-12 >= d_lo);

        if experts >= min_experts {
            prop_assert!(d_lo.abs() < 1e-12);
        }
        let d_more_experts = comprehension_debt(crit, experts + 1, min_experts, hi_ai);
        prop_assert!(d_more_experts <= d_hi + 1e-12);
    }
}
