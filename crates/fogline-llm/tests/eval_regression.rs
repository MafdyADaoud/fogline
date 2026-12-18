//! Regression gate over the >= 30-example eval suites (`briefing`, `questions`, `grading`).

use std::fs;
use std::path::{Path, PathBuf};

use fogline_llm::LlmService;
use fogline_llm::eval::{
    BaselineScores, BriefingEvalCase, GradingEvalCase, MAX_ALLOWED_DROP_POINTS, MIN_EVAL_EXAMPLES,
    QuestionsEvalCase, ReferenceEvalProvider, check_regression, default_eval_policy,
    run_briefing_eval, run_grading_eval, run_questions_eval,
};

fn evals_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("evals")
}

#[tokio::test]
async fn eval_suites_have_at_least_30_examples_and_pass_regression_gate() {
    let dir = evals_dir();
    let baseline: BaselineScores = serde_json::from_str(
        &fs::read_to_string(dir.join("baseline.json")).expect("read baseline.json"),
    )
    .expect("parse baseline.json");
    assert!((baseline.max_drop_points - MAX_ALLOWED_DROP_POINTS).abs() <= 1e-9);

    let briefing: Vec<BriefingEvalCase> = serde_json::from_str(
        &fs::read_to_string(dir.join("briefing.json")).expect("read briefing.json"),
    )
    .expect("parse briefing.json");
    let questions: Vec<QuestionsEvalCase> = serde_json::from_str(
        &fs::read_to_string(dir.join("questions.json")).expect("read questions.json"),
    )
    .expect("parse questions.json");
    let grading: Vec<GradingEvalCase> = serde_json::from_str(
        &fs::read_to_string(dir.join("grading.json")).expect("read grading.json"),
    )
    .expect("parse grading.json");

    assert!(
        briefing.len() >= MIN_EVAL_EXAMPLES,
        "briefing suite has {} (< {})",
        briefing.len(),
        MIN_EVAL_EXAMPLES
    );
    assert!(
        questions.len() >= MIN_EVAL_EXAMPLES,
        "questions suite has {} (< {})",
        questions.len(),
        MIN_EVAL_EXAMPLES
    );
    assert!(
        grading.len() >= MIN_EVAL_EXAMPLES,
        "grading suite has {} (< {})",
        grading.len(),
        MIN_EVAL_EXAMPLES
    );

    let service = LlmService::new(default_eval_policy(), ReferenceEvalProvider);

    let briefing_res =
        run_briefing_eval(&service, &briefing, MIN_EVAL_EXAMPLES).await.expect("run briefing eval");
    assert!(briefing_res.failures.is_empty(), "briefing failures: {:?}", briefing_res.failures);
    check_regression(briefing_res.score_pct, baseline.briefing, baseline.max_drop_points)
        .expect("briefing regression check");

    let questions_res = run_questions_eval(&service, &questions, MIN_EVAL_EXAMPLES)
        .await
        .expect("run questions eval");
    assert!(questions_res.failures.is_empty(), "questions failures: {:?}", questions_res.failures);
    check_regression(questions_res.score_pct, baseline.questions, baseline.max_drop_points)
        .expect("questions regression check");

    let grading_res =
        run_grading_eval(&service, &grading, MIN_EVAL_EXAMPLES).await.expect("run grading eval");
    assert!(grading_res.failures.is_empty(), "grading failures: {:?}", grading_res.failures);
    check_regression(grading_res.score_pct, baseline.grading, baseline.max_drop_points)
        .expect("grading regression check");
}

#[test]
fn regression_gate_fails_on_drop_larger_than_five_points() {
    check_regression(90.0, 95.0, MAX_ALLOWED_DROP_POINTS)
        .expect("exact 5.0-point drop should still pass");
    assert!(
        check_regression(89.9, 95.0, MAX_ALLOWED_DROP_POINTS).is_err(),
        "drop > 5.0 points must fail CI"
    );
}

/// A model that answers with something other than valid JSON.
struct NonJsonProvider;

impl fogline_llm::LlmProvider for NonJsonProvider {
    fn provider_kind(&self) -> fogline_core::policy::LlmProvider {
        fogline_core::policy::LlmProvider::Anthropic
    }

    fn complete(
        &self,
        req: fogline_llm::LlmCompletionRequest,
    ) -> fogline_llm::ProviderFuture<'_, fogline_llm::LlmCompletionResponse> {
        Box::pin(async move {
            Ok(fogline_llm::LlmCompletionResponse {
                text: "Sure! Here is my briefing.".to_string(),
                model: req.model,
                input_tokens: 10,
                output_tokens: 10,
            })
        })
    }
}

#[tokio::test]
async fn invalid_model_answers_score_zero_instead_of_aborting_the_suite() {
    let briefing: Vec<BriefingEvalCase> = serde_json::from_str(
        &fs::read_to_string(evals_dir().join("briefing.json")).expect("read briefing.json"),
    )
    .expect("parse briefing.json");
    let service = LlmService::new(default_eval_policy(), NonJsonProvider);
    let res = run_briefing_eval(&service, &briefing, MIN_EVAL_EXAMPLES)
        .await
        .expect("a bad answer is a 0, not an error");
    assert_eq!(res.case_count, briefing.len());
    assert!(res.score_pct.abs() < 1e-12);
    assert_eq!(res.failures.len(), briefing.len());
}
