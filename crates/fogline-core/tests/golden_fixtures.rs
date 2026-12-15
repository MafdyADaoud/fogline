//! Golden snapshot tests running formulas 1–6 over deterministic fixture inputs.

use std::fs;
use std::path::{Path, PathBuf};

use fogline_core::{
    CriticalityInputs, MemberSignals, ModuleInput, Policy, Preset, RepoScoreReport, Signal,
    SignalKind, evaluate_repo,
};
use serde::Serialize;

#[derive(Debug, Serialize)]
struct FixturesGoldenSuite {
    git_ai_notes: RepoScoreReport,
    ai_trailers: RepoScoreReport,
    single_expert_critical: RepoScoreReport,
    multi_language: RepoScoreReport,
}

fn sig(kind: SignalKind, quality: f64, age_days: f64, lines_changed_since: u64) -> Signal {
    Signal { kind, quality, age_days, lines_changed_since }
}

fn build_golden_suite() -> FixturesGoldenSuite {
    let config = Policy::from_preset(Preset::Balanced).scoring;
    FixturesGoldenSuite {
        git_ai_notes: golden_git_ai_notes(&config),
        ai_trailers: golden_ai_trailers(&config),
        single_expert_critical: golden_single_expert_critical(&config),
        multi_language: golden_multi_language(&config),
    }
}

fn golden_git_ai_notes(config: &fogline_core::ScoringConfig) -> RepoScoreReport {
    evaluate_repo(
        &[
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
        ],
        config,
    )
}

fn golden_ai_trailers(config: &fogline_core::ScoringConfig) -> RepoScoreReport {
    evaluate_repo(
        &[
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
        ],
        config,
    )
}

fn golden_single_expert_critical(config: &fogline_core::ScoringConfig) -> RepoScoreReport {
    evaluate_repo(
        &[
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
                    // Alice is the only author of src/payments, so her own later commits
                    // don't fade her earlier evidence (#75): nothing changed after each signal.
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
        ],
        config,
    )
}

fn golden_multi_language(config: &fogline_core::ScoringConfig) -> RepoScoreReport {
    evaluate_repo(
        &[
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
        .collect::<Vec<_>>(),
        config,
    )
}

fn golden_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests").join("golden").join("fixtures_scores.json")
}

fn render_golden(suite: &FixturesGoldenSuite) -> String {
    let mut s = serde_json::to_string_pretty(suite).expect("serialize golden suite");
    s.push('\n');
    s
}

#[test]
fn golden_fixture_scores_match_committed_snapshot_and_invariants() {
    let suite = build_golden_suite();

    // Domain invariants on single-expert-critical (matching fixtures/single-expert-critical/expected.json)
    assert_eq!(suite.single_expert_critical.understanding_coverage, Some(0.5));
    let payments = &suite.single_expert_critical.modules[0];
    assert_eq!(payments.root_path, "src/payments");
    assert!(payments.is_critical);
    assert_eq!(payments.experts, 1);
    assert!(payments.comprehension_debt > 0.0);

    let auth = &suite.single_expert_critical.modules[1];
    assert_eq!(auth.root_path, "src/auth");
    assert!(auth.is_critical);
    assert_eq!(auth.experts, 2);
    assert!(auth.comprehension_debt.abs() < 1e-12);

    // Accepted AI code alone does not reach expert_threshold (0.6).
    let fmt = &suite.git_ai_notes.modules[1];
    assert_eq!(fmt.experts, 0);
    assert_eq!(suite.ai_trailers.modules[0].experts, 0);
    assert_eq!(suite.multi_language.modules.len(), 6);

    let actual = serde_json::to_value(&suite).expect("serialize golden suite");
    let expected: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(golden_path()).expect("read golden/fixtures_scores.json"),
    )
    .expect("parse golden/fixtures_scores.json");
    let mut mismatches = Vec::new();
    compare_json("$", &actual, &expected, &mut mismatches);
    assert!(
        mismatches.is_empty(),
        "golden snapshot mismatch (run `cargo test -p fogline-core --test golden_fixtures -- --ignored` if intentional):\n{}",
        mismatches.join("\n")
    );
}

/// Absolute tolerance for floating-point fields. `exp`/`exp2` come from each platform's maths
/// library and can differ in the last bit between Linux, macOS, Windows and WASM; anything above
/// this tolerance is a real behaviour change.
const FLOAT_TOLERANCE: f64 = 1e-9;

fn compare_json(
    path: &str,
    actual: &serde_json::Value,
    expected: &serde_json::Value,
    out: &mut Vec<String>,
) {
    use serde_json::Value;
    match (actual, expected) {
        (Value::Number(a), Value::Number(e)) => {
            let (a, e) = (a.as_f64().unwrap_or(f64::NAN), e.as_f64().unwrap_or(f64::NAN));
            if (a - e).abs() > FLOAT_TOLERANCE || a.is_nan() != e.is_nan() {
                out.push(format!("{path}: got {a}, expected {e}"));
            }
        }
        (Value::Object(a), Value::Object(e)) => {
            for key in a.keys().chain(e.keys().filter(|k| !a.contains_key(*k))) {
                match (a.get(key), e.get(key)) {
                    (Some(av), Some(ev)) => compare_json(&format!("{path}.{key}"), av, ev, out),
                    (Some(_), None) => out.push(format!("{path}.{key}: not in snapshot")),
                    (None, _) => out.push(format!("{path}.{key}: missing from result")),
                }
            }
        }
        (Value::Array(a), Value::Array(e)) => {
            if a.len() != e.len() {
                out.push(format!("{path}: {} items, expected {}", a.len(), e.len()));
            }
            for (i, (av, ev)) in a.iter().zip(e).enumerate() {
                compare_json(&format!("{path}[{i}]"), av, ev, out);
            }
        }
        _ if actual == expected => {}
        _ => out.push(format!("{path}: got {actual}, expected {expected}")),
    }
}

#[test]
#[ignore = "run manually when scoring formulas or fixtures change intentionally"]
fn regenerate_golden_fixture_snapshot() {
    let path = golden_path();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create golden dir");
    }
    fs::write(path, render_golden(&build_golden_suite())).expect("write fixtures_scores.json");
}
