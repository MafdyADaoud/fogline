//! Golden snapshot tests running formulas 1–6 over deterministic fixture inputs.

use std::fs;
use std::path::{Path, PathBuf};

use fogline_core::{ModuleInput, Policy, Preset, RepoScoreReport, evaluate_repo};
use serde::{Deserialize, Serialize};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FixturesInputSuite {
    git_ai_notes: Vec<ModuleInput>,
    ai_trailers: Vec<ModuleInput>,
    single_expert_critical: Vec<ModuleInput>,
    multi_language: Vec<ModuleInput>,
}

#[derive(Debug, Serialize)]
struct FixturesGoldenSuite {
    git_ai_notes: RepoScoreReport,
    ai_trailers: RepoScoreReport,
    single_expert_critical: RepoScoreReport,
    multi_language: RepoScoreReport,
}

fn inputs_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests").join("golden").join("fixtures_inputs.json")
}

fn build_golden_suite() -> FixturesGoldenSuite {
    let config = Policy::from_preset(Preset::Balanced).scoring;
    let inputs: FixturesInputSuite = serde_json::from_str(
        &fs::read_to_string(inputs_path()).expect("read golden/fixtures_inputs.json"),
    )
    .expect("parse golden/fixtures_inputs.json");
    FixturesGoldenSuite {
        git_ai_notes: evaluate_repo(&inputs.git_ai_notes, &config),
        ai_trailers: evaluate_repo(&inputs.ai_trailers, &config),
        single_expert_critical: evaluate_repo(&inputs.single_expert_critical, &config),
        multi_language: evaluate_repo(&inputs.multi_language, &config),
    }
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
