//! Native vs WASM JSON-boundary parity tests across all four fixture scenarios.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use fogline_core::{ModuleInput, Policy, Preset, RepoScoreReport, evaluate_repo};
use fogline_wasm::{
    balanced_scoring_config_json, evaluate_module_json, evaluate_repo_json, member_score_json,
    resolve_policy_json, xp_report_json,
};
use serde_json::Value;

fn assert_reports_close(actual: &RepoScoreReport, expected: &RepoScoreReport, eps: f64) {
    assert_eq!(actual.modules.len(), expected.modules.len());
    match (actual.understanding_coverage, expected.understanding_coverage) {
        (Some(a), Some(b)) => assert!((a - b).abs() <= eps, "coverage {a} != {b}"),
        (None, None) => {}
        (a, b) => panic!("coverage mismatch: {a:?} != {b:?}"),
    }
    assert!(
        (actual.total_debt - expected.total_debt).abs() <= eps,
        "total_debt {} != {}",
        actual.total_debt,
        expected.total_debt
    );
    for (a, e) in actual.modules.iter().zip(&expected.modules) {
        assert_eq!(a.root_path, e.root_path);
        assert_eq!(a.is_critical, e.is_critical);
        assert_eq!(a.experts, e.experts);
        assert!((a.criticality - e.criticality).abs() <= eps);
        assert!((a.comprehension_debt - e.comprehension_debt).abs() <= eps);
        assert_eq!(a.member_scores.len(), e.member_scores.len());
        for (member, score_a) in &a.member_scores {
            let score_e = e.member_scores.get(member).expect("matching member");
            assert!((score_a - score_e).abs() <= eps, "score {score_a} != {score_e}");
        }
    }
}

#[test]
fn wasm_wrapper_matches_native_core_and_golden_fixture_scores() {
    let golden_dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("fogline-core")
        .join("tests")
        .join("golden");
    let golden: Value = serde_json::from_str(
        &fs::read_to_string(golden_dir.join("fixtures_scores.json")).expect("read golden"),
    )
    .expect("parse golden");
    let inputs_by_fixture: BTreeMap<String, Vec<ModuleInput>> = serde_json::from_str(
        &fs::read_to_string(golden_dir.join("fixtures_inputs.json")).expect("read golden inputs"),
    )
    .expect("parse golden inputs");
    assert!(!inputs_by_fixture.is_empty());
    let input_keys: BTreeSet<&str> = inputs_by_fixture.keys().map(String::as_str).collect();
    let golden_keys: BTreeSet<&str> =
        golden.as_object().expect("golden object").keys().map(String::as_str).collect();
    assert_eq!(input_keys, golden_keys);

    let config = Policy::from_preset(Preset::Balanced).scoring;
    let config_json = balanced_scoring_config_json().expect("balanced config json");

    for (key, inputs) in &inputs_by_fixture {
        let native = evaluate_repo(inputs, &config);
        let inputs_json = serde_json::to_string(inputs).expect("serialize inputs");
        let wasm_json = evaluate_repo_json(&inputs_json, &config_json).expect("evaluate_repo_json");
        let wasm: RepoScoreReport = serde_json::from_str(&wasm_json).expect("decode wasm report");

        // Bit-for-bit identical JSON when fed identical JSON-decoded structs.
        let decoded_inputs: Vec<ModuleInput> =
            serde_json::from_str(&inputs_json).expect("decode inputs");
        let decoded_cfg: fogline_core::ScoringConfig =
            serde_json::from_str(&config_json).expect("decode config");
        let core_json = serde_json::to_string(&evaluate_repo(&decoded_inputs, &decoded_cfg))
            .expect("serialize core report");
        assert_eq!(wasm_json, core_json);

        assert_reports_close(&wasm, &native, 1e-12);
        let expected: RepoScoreReport =
            serde_json::from_value(golden[key.as_str()].clone()).expect("decode golden report");
        assert_reports_close(&wasm, &expected, 1e-12);

        // Verify per-module and per-member entrypoints match too.
        for input in inputs {
            let single_json = evaluate_module_json(
                &serde_json::to_string(input).expect("serialize module"),
                &config_json,
            )
            .expect("evaluate_module_json");
            let single: fogline_core::ModuleScoreReport =
                serde_json::from_str(&single_json).expect("decode module report");
            for ms in &input.member_signals {
                let s = member_score_json(
                    &serde_json::to_string(&ms.signals).expect("serialize signals"),
                    input.line_count,
                    &config_json,
                )
                .expect("member_score_json");
                assert_eq!(Some(&s), single.member_scores.get(&ms.member_id));
            }
        }
    }
}

#[test]
fn resolve_policy_json_works_over_json_boundary() {
    let resolved_json =
        resolve_policy_json("balanced", "[]", None).expect("resolve balanced policy");
    let resolved: Value = serde_json::from_str(&resolved_json).expect("parse resolved policy");
    assert_eq!(resolved["policy"]["preset"].as_str(), Some("balanced"));
    assert_eq!(resolved["policy"]["visibility"]["individual"].as_str(), Some("private"));
}

#[test]
fn xp_report_matches_native_core() {
    use fogline_core::{SignalKind, XpSignal, award_xp, level_progress, local_day};

    let policy = Policy::from_preset(Preset::Balanced);
    let t = 1_765_000_000_i64;
    let signals: Vec<XpSignal> = [
        (SignalKind::ExplainBack, Some(0.9), t),
        (SignalKind::ExplainBack, Some(1.0), t + 60),
        (SignalKind::AuthoredHuman, Some(0.4), t + 120),
        (SignalKind::ExplainBack, None, t + 180),
        (SignalKind::ReviewSubstantive, Some(0.75), t + 86_400),
    ]
    .into_iter()
    .map(|(kind, quality, at)| XpSignal { kind, quality, occurred_at: at, day: local_day(at, 0) })
    .collect();

    let report: Value = serde_json::from_str(
        &xp_report_json(
            &serde_json::to_string(&signals).expect("signals json"),
            &serde_json::to_string(&policy).expect("policy json"),
        )
        .expect("xp report"),
    )
    .expect("parse report");

    let awarded = award_xp(&signals, &policy);
    let expected = level_progress(awarded.iter().sum(), &policy.game.xp);
    assert_eq!(report["awarded"], serde_json::to_value(&awarded).expect("awarded"));
    assert_eq!(report["progress"], serde_json::to_value(expected).expect("progress"));
}
