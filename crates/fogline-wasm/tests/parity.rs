//! Native vs WASM JSON-boundary parity tests across all four fixture scenarios.

use std::fs;
use std::path::Path;

use fogline_core::{
    CriticalityInputs, MemberSignals, ModuleInput, Policy, Preset, RepoScoreReport, Signal,
    SignalKind, evaluate_repo,
};
use fogline_wasm::{
    balanced_scoring_config_json, evaluate_module_json, evaluate_repo_json, member_score_json,
    resolve_policy_json,
};
use serde_json::Value;

fn sig(kind: SignalKind, quality: f64, age_days: f64, lines_changed_since: u64) -> Signal {
    Signal { kind, quality, age_days, lines_changed_since }
}

fn fixture_inputs() -> [(&'static str, Vec<ModuleInput>); 4] {
    [
        ("git_ai_notes", git_ai_notes_inputs()),
        ("ai_trailers", ai_trailers_inputs()),
        ("single_expert_critical", single_expert_inputs()),
        ("multi_language", multi_language_inputs()),
    ]
}

fn git_ai_notes_inputs() -> Vec<ModuleInput> {
    vec![
        ModuleInput {
            root_path: "src/calc.rs".to_string(),
            line_count: 12,
            ai_share: 8.0 / 12.0,
            criticality_inputs: CriticalityInputs {
                churn: 0.2,
                incidents: 0.0,
                fanin: 0.0,
                override_boost: 0.0,
            },
            listed_critical: false,
            member_signals: vec![MemberSignals {
                member_id: "bob@example.com".to_string(),
                signals: vec![
                    sig(SignalKind::AuthoredAiAccepted, 1.0, 2.0, 0),
                    sig(SignalKind::AuthoredHuman, 4.0 / 12.0, 2.0, 0),
                ],
            }],
        },
        ModuleInput {
            root_path: "src/fmt.rs".to_string(),
            line_count: 8,
            ai_share: 1.0,
            criticality_inputs: CriticalityInputs {
                churn: 0.1,
                incidents: 0.0,
                fanin: 0.0,
                override_boost: 0.0,
            },
            listed_critical: false,
            member_signals: vec![MemberSignals {
                member_id: "carol@example.com".to_string(),
                signals: vec![sig(SignalKind::AuthoredAiAccepted, 1.0, 1.0, 0)],
            }],
        },
    ]
}

fn ai_trailers_inputs() -> Vec<ModuleInput> {
    vec![
        ModuleInput {
            root_path: "src/retry.rs".to_string(),
            line_count: 8,
            ai_share: 1.0,
            criticality_inputs: CriticalityInputs::default(),
            listed_critical: false,
            member_signals: vec![MemberSignals {
                member_id: "bob@example.com".to_string(),
                signals: vec![sig(SignalKind::AuthoredAiAccepted, 1.0, 2.0, 0)],
            }],
        },
        ModuleInput {
            root_path: "src/metrics.rs".to_string(),
            line_count: 7,
            ai_share: 1.0,
            criticality_inputs: CriticalityInputs::default(),
            listed_critical: false,
            member_signals: vec![MemberSignals {
                member_id: "carol@example.com".to_string(),
                signals: vec![sig(SignalKind::AuthoredAiAccepted, 1.0, 1.0, 0)],
            }],
        },
    ]
}

fn single_expert_inputs() -> Vec<ModuleInput> {
    vec![
        ModuleInput {
            root_path: "src/payments".to_string(),
            line_count: 20,
            ai_share: 0.0,
            criticality_inputs: CriticalityInputs {
                churn: 0.8,
                incidents: 0.5,
                fanin: 0.5,
                override_boost: 0.0,
            },
            listed_critical: true,
            member_signals: vec![MemberSignals {
                member_id: "alice@example.com".to_string(),
                signals: vec![
                    sig(SignalKind::AuthoredHuman, 1.0, 1.0, 0),
                    sig(SignalKind::AuthoredHuman, 1.0, 2.0, 0),
                    sig(SignalKind::AuthoredHuman, 1.0, 3.0, 0),
                ],
            }],
        },
        ModuleInput {
            root_path: "src/auth".to_string(),
            line_count: 15,
            ai_share: 0.0,
            criticality_inputs: CriticalityInputs {
                churn: 0.5,
                incidents: 0.5,
                fanin: 0.5,
                override_boost: 0.0,
            },
            listed_critical: true,
            member_signals: vec![
                MemberSignals {
                    member_id: "alice@example.com".to_string(),
                    signals: vec![
                        sig(SignalKind::AuthoredHuman, 1.0, 2.0, 0),
                        sig(SignalKind::ReviewSubstantive, 1.0, 1.0, 0),
                        sig(SignalKind::ExplainBack, 1.0, 1.0, 0),
                    ],
                },
                MemberSignals {
                    member_id: "bob@example.com".to_string(),
                    signals: vec![
                        sig(SignalKind::AuthoredHuman, 1.0, 1.0, 0),
                        sig(SignalKind::ExplainBack, 1.0, 1.0, 0),
                    ],
                },
            ],
        },
        ModuleInput {
            root_path: "src/app".to_string(),
            line_count: 10,
            ai_share: 0.0,
            criticality_inputs: CriticalityInputs {
                churn: 0.2,
                incidents: 0.0,
                fanin: 0.0,
                override_boost: 0.0,
            },
            listed_critical: false,
            member_signals: vec![MemberSignals {
                member_id: "alice@example.com".to_string(),
                signals: vec![sig(SignalKind::AuthoredHuman, 1.0, 3.0, 0)],
            }],
        },
        ModuleInput {
            root_path: "src/util".to_string(),
            line_count: 10,
            ai_share: 0.0,
            criticality_inputs: CriticalityInputs::default(),
            listed_critical: false,
            member_signals: vec![MemberSignals {
                member_id: "alice@example.com".to_string(),
                signals: vec![sig(SignalKind::AuthoredHuman, 1.0, 3.0, 0)],
            }],
        },
    ]
}

fn multi_language_inputs() -> Vec<ModuleInput> {
    [
        "services/billing",
        "apps/web",
        "ml/ranker",
        "cmd/gateway",
        "services/ledger",
        "services/notify",
    ]
    .into_iter()
    .enumerate()
    .map(|(idx, root)| {
        let member = if idx < 3 { "alice@example.com" } else { "bob@example.com" };
        ModuleInput {
            root_path: root.to_string(),
            line_count: 20,
            ai_share: 0.0,
            criticality_inputs: CriticalityInputs::default(),
            listed_critical: false,
            member_signals: vec![MemberSignals {
                member_id: member.to_string(),
                signals: vec![sig(SignalKind::AuthoredHuman, 1.0, 1.0, 0)],
            }],
        }
    })
    .collect()
}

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
    let golden_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("fogline-core")
        .join("tests")
        .join("golden")
        .join("fixtures_scores.json");
    let golden: Value =
        serde_json::from_str(&fs::read_to_string(golden_path).expect("read golden"))
            .expect("parse golden");

    let config = Policy::from_preset(Preset::Balanced).scoring;
    let config_json = balanced_scoring_config_json().expect("balanced config json");

    for (key, inputs) in fixture_inputs() {
        let native = evaluate_repo(&inputs, &config);
        let inputs_json = serde_json::to_string(&inputs).expect("serialize inputs");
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
            serde_json::from_value(golden[key].clone()).expect("decode golden report");
        assert_reports_close(&wasm, &expected, 1e-12);

        // Verify per-module and per-member entrypoints match too.
        for input in &inputs {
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
