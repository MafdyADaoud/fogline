//! Live eval regression gate (#93): runs the three 30-case suites against a real model.
//!
//! Ignored by default so `cargo test` never needs a key or spends money. The `LLM evals (live)`
//! workflow runs it on PRs that touch prompts, eval sets or model defaults:
//!
//! ```text
//! ANTHROPIC_API_KEY=... cargo test -p fogline-llm --test live_evals -- --ignored --nocapture
//! ```
//!
//! It fails when any suite scores more than `max_drop_points` below `evals/baseline_live.json`.
//! With `FOGLINE_REBASELINE=1`, or when that file doesn't exist yet, it records the scores
//! instead: it writes the file and prints it as a GitHub `::notice` so a CI run can be committed.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use fogline_core::policy::{LlmPolicy, LlmProvider as LlmProviderKind};
use fogline_llm::eval::{
    BaselineScores, BriefingEvalCase, EvalSuiteResult, GradingEvalCase, MAX_ALLOWED_DROP_POINTS,
    MIN_EVAL_EXAMPLES, QuestionsEvalCase, check_regression, run_briefing_eval, run_grading_eval,
    run_questions_eval,
};
use fogline_llm::{AnthropicConfig, AnthropicProvider, LlmService};
use serde::de::DeserializeOwned;
use serde_json::json;

/// Every feature runs on this model in the live gate (maintainer decision on #93).
const LIVE_EVAL_MODEL: &str = "claude-haiku-5-5";
/// Hard cap for one run; 90 Haiku 5.5 calls cost about a cent.
const LIVE_EVAL_BUDGET_USD: f64 = 2.0;

fn evals_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("evals")
}

fn load<T: DeserializeOwned>(name: &str) -> T {
    let path = evals_dir().join(name);
    let raw = fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    serde_json::from_str(&raw).unwrap_or_else(|e| panic!("parse {}: {e}", path.display()))
}

fn report(res: &EvalSuiteResult) {
    println!(
        "{}: {:.2}% ({} of {} cases >= 0.80)",
        res.name, res.score_pct, res.passed_cases, res.case_count
    );
    for f in &res.failures {
        println!("  {}: {}", f.id, f.reason);
    }
}

#[tokio::test]
#[ignore = "calls the Anthropic API; run by the `LLM evals (live)` workflow"]
async fn live_eval_suites_hold_their_baseline() {
    let key = std::env::var("ANTHROPIC_API_KEY").unwrap_or_default();
    assert!(!key.trim().is_empty(), "ANTHROPIC_API_KEY is not set");

    let models = BTreeMap::from([
        ("large".to_string(), LIVE_EVAL_MODEL.to_string()),
        ("small".to_string(), LIVE_EVAL_MODEL.to_string()),
    ]);
    let policy = LlmPolicy {
        provider: LlmProviderKind::Anthropic,
        key_env: "ANTHROPIC_API_KEY".to_string(),
        models,
        monthly_budget_usd: LIVE_EVAL_BUDGET_USD,
    };
    let provider =
        AnthropicProvider::new(AnthropicConfig::new(key).expect("valid key")).expect("client");
    let service = LlmService::new(policy, provider);

    let briefing: Vec<BriefingEvalCase> = load("briefing.json");
    let questions: Vec<QuestionsEvalCase> = load("questions.json");
    let grading: Vec<GradingEvalCase> = load("grading.json");

    let b = run_briefing_eval(&service, &briefing, MIN_EVAL_EXAMPLES).await.expect("briefing");
    report(&b);
    let q = run_questions_eval(&service, &questions, MIN_EVAL_EXAMPLES).await.expect("questions");
    report(&q);
    let g = run_grading_eval(&service, &grading, MIN_EVAL_EXAMPLES).await.expect("grading");
    report(&g);
    println!("spent: ${:.4}", service.budget().spent_usd());

    let baseline_path = evals_dir().join("baseline_live.json");
    let rebaseline =
        std::env::var("FOGLINE_REBASELINE").is_ok_and(|v| v == "1") || !baseline_path.exists();
    if rebaseline {
        let recorded = json!({
            "model": LIVE_EVAL_MODEL,
            "briefing": round2(b.score_pct),
            "questions": round2(q.score_pct),
            "grading": round2(g.score_pct),
            "max_drop_points": MAX_ALLOWED_DROP_POINTS,
        });
        let text = serde_json::to_string_pretty(&recorded).expect("serialize baseline");
        fs::write(&baseline_path, format!("{text}\n")).expect("write baseline_live.json");
        // One line, so the workflow can surface it as an annotation to copy into the repo.
        println!("::notice title=New live eval baseline::{recorded}");
        return;
    }

    let baseline: BaselineScores = load("baseline_live.json");
    assert!((baseline.max_drop_points - MAX_ALLOWED_DROP_POINTS).abs() <= 1e-9);
    let mut drops = Vec::new();
    for (res, base) in [(&b, baseline.briefing), (&q, baseline.questions), (&g, baseline.grading)] {
        // Compare at the precision the baseline is stored with: 96.67 recorded against a true
        // 96.667 would otherwise turn an exact 5-point drop into "more than 5".
        if let Err(e) = check_regression(round2(res.score_pct), base, baseline.max_drop_points) {
            drops.push(format!("{}: {e}", res.name));
        }
    }
    assert!(drops.is_empty(), "live eval regression:\n{}", drops.join("\n"));
}

/// Scores are stored in `baseline_live.json` rounded to two decimals.
fn round2(x: f64) -> f64 {
    (x * 100.0).round() / 100.0
}

#[test]
fn an_exact_five_point_drop_against_a_rounded_baseline_passes() {
    // 29/30 against a baseline recorded from 29/30 + one more case dropped: 96.67 -> 91.67.
    let baseline = round2(29.0 / 30.0 * 100.0);
    let actual = 27.5 / 30.0 * 100.0;
    assert!(check_regression(round2(actual), baseline, MAX_ALLOWED_DROP_POINTS).is_ok());
    // A real excess still fails.
    let worse = 27.0 / 30.0 * 100.0;
    assert!(check_regression(round2(worse), baseline, MAX_ALLOWED_DROP_POINTS).is_err());
}
