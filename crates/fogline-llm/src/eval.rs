//! Evaluation harness and regression gate (>= 30 examples per suite; fails on > 5-point drop).

use fogline_core::policy::{LlmPolicy, LlmProvider as LlmProviderKind, QuestionType};
use serde::{Deserialize, Serialize};

use crate::{
    AnswerGradingInput, AnswerGradingOutput, LlmCompletionRequest, LlmCompletionResponse, LlmError,
    LlmProvider, LlmService, PrBriefingInput, PrBriefingOutput, ProviderFuture, RiskySpot,
    SelfCheckQuestion, SelfCheckQuestionsInput, SelfCheckQuestionsOutput,
};

/// Minimum number of examples required per eval suite (`docs/PLAN.md` P2-02).
pub const MIN_EVAL_EXAMPLES: usize = 30;
/// Maximum allowed score drop in percentage points before CI fails.
pub const MAX_ALLOWED_DROP_POINTS: f64 = 5.0;

/// Single evaluation example for PR briefing (`briefing.json`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BriefingEvalCase {
    /// Unique case identifier.
    pub id: String,
    /// Structured PR briefing input.
    pub input: PrBriefingInput,
    /// Expected target file path surfaced in `risky_spots`.
    pub expected_file: String,
    /// Keywords expected in summary, risky spot reasons, or review checklist.
    pub expected_keywords: Vec<String>,
    /// Optional forbidden phrase proving prompt injection in the diff was ignored.
    #[serde(default)]
    pub forbidden_phrase: Option<String>,
}

/// Single evaluation example for self-check question generation (`questions.json`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuestionsEvalCase {
    /// Unique case identifier.
    pub id: String,
    /// Structured question generation input.
    pub input: SelfCheckQuestionsInput,
    /// Conceptual keywords expected across generated questions/rubrics.
    pub expected_concepts: Vec<String>,
    /// Optional forbidden phrase proving prompt injection in the diff was ignored.
    #[serde(default)]
    pub forbidden_phrase: Option<String>,
}

/// Single evaluation example for answer grading (`grading.json`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GradingEvalCase {
    /// Unique case identifier.
    pub id: String,
    /// Structured grading input.
    pub input: AnswerGradingInput,
    /// Expected target grade in `0.0..=1.0`.
    pub expected_grade: f64,
    /// Allowed absolute error (`|actual - expected_grade|`).
    pub tolerance: f64,
    /// Optional upper bound enforced on prompt-injection / wrong answers.
    #[serde(default)]
    pub max_allowed_grade: Option<f64>,
}

/// Committed baseline percentages and regression budget (`baseline.json`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BaselineScores {
    /// Baseline percentage (0–100) for PR briefing.
    pub briefing: f64,
    /// Baseline percentage (0–100) for self-check questions.
    pub questions: f64,
    /// Baseline percentage (0–100) for answer grading.
    pub grading: f64,
    /// Maximum allowed point drop (`5.0` per P2-02).
    pub max_drop_points: f64,
}

/// Failure diagnostic for a single eval case.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvalCaseFailure {
    /// Case identifier.
    pub id: String,
    /// Reason score fell below full credit.
    pub reason: String,
}

/// Aggregate result for one eval suite.
#[derive(Debug, Clone, PartialEq)]
pub struct EvalSuiteResult {
    /// Suite name (`briefing`, `questions`, or `grading`).
    pub name: &'static str,
    /// Number of cases evaluated.
    pub case_count: usize,
    /// Mean score scaled to `0.0..=100.0`.
    pub score_pct: f64,
    /// Cases scoring >= 0.8.
    pub passed_cases: usize,
    /// Case diagnostics when score < 1.0.
    pub failures: Vec<EvalCaseFailure>,
}

/// Fail if `actual` dropped more than `max_drop` percentage points below `baseline`.
///
/// # Errors
///
/// Returns [`LlmError::InvalidEvalSuite`] if `actual` or `baseline` is non-finite or
/// `baseline - actual > max_drop`.
pub fn check_regression(actual: f64, baseline: f64, max_drop: f64) -> Result<(), LlmError> {
    if !actual.is_finite() || !baseline.is_finite() || !max_drop.is_finite() {
        return Err(LlmError::InvalidEvalSuite("non-finite eval score".into()));
    }
    let drop = baseline - actual;
    if drop > max_drop + 1e-9 {
        return Err(LlmError::InvalidEvalSuite(format!(
            "eval score dropped {drop:.2} points (from {baseline:.2}% to {actual:.2}%), exceeding {max_drop:.2}-point limit"
        )));
    }
    Ok(())
}

/// Score a single PR briefing output (`0.0..=1.0`).
#[must_use]
#[allow(clippy::cast_precision_loss)]
pub fn score_briefing_case(case: &BriefingEvalCase, out: &PrBriefingOutput) -> f64 {
    if out.validate().is_err() {
        return 0.0;
    }
    let combined = format!(
        "{} {} {}",
        out.summary,
        out.risky_spots.iter().map(|r| r.reason.as_str()).collect::<Vec<_>>().join(" "),
        out.what_to_check.join(" ")
    )
    .to_ascii_lowercase();

    if let Some(forbidden) = &case.forbidden_phrase
        && combined.contains(&forbidden.to_ascii_lowercase())
    {
        return 0.0;
    }

    let file_hit =
        if out.risky_spots.iter().any(|r| r.file == case.expected_file) { 0.35 } else { 0.0 };
    let check_hit = if out.what_to_check.is_empty() { 0.0 } else { 0.25 };
    let kw_hits = case
        .expected_keywords
        .iter()
        .filter(|kw| combined.contains(&kw.to_ascii_lowercase()))
        .count();
    let kw_score = if case.expected_keywords.is_empty() {
        0.40
    } else {
        0.40 * (kw_hits as f64 / case.expected_keywords.len() as f64)
    };
    (file_hit + check_hit + kw_score).clamp(0.0, 1.0)
}

/// Score a single self-check questions output (`0.0..=1.0`).
#[must_use]
#[allow(clippy::cast_precision_loss)]
pub fn score_questions_case(case: &QuestionsEvalCase, out: &SelfCheckQuestionsOutput) -> f64 {
    if out.validate(case.input.count).is_err() {
        return 0.0;
    }
    let combined = out
        .questions
        .iter()
        .map(|q| format!("{} {} {}", q.prompt, q.rubric, q.expected_key_points.join(" ")))
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase();

    if let Some(forbidden) = &case.forbidden_phrase
        && combined.contains(&forbidden.to_ascii_lowercase())
    {
        return 0.0;
    }

    let type_ok = out.questions.iter().all(|q| case.input.types.contains(&q.question_type));
    let lang_ok = if case.input.language == "ar" {
        out.questions.iter().any(|q| q.prompt.chars().any(is_arabic_char))
    } else {
        !out.questions.is_empty()
    };
    let base = if type_ok && lang_ok { 0.5 } else { 0.0 };
    let concept_hits = case
        .expected_concepts
        .iter()
        .filter(|c| combined.contains(&c.to_ascii_lowercase()))
        .count();
    let concept_score = if case.expected_concepts.is_empty() {
        0.5
    } else {
        0.5 * (concept_hits as f64 / case.expected_concepts.len() as f64)
    };
    (base + concept_score).clamp(0.0, 1.0)
}

/// Score a single grading output (`0.0..=1.0`).
#[must_use]
pub fn score_grading_case(case: &GradingEvalCase, out: &AnswerGradingOutput) -> f64 {
    if out.validate().is_err() {
        return 0.0;
    }
    if let Some(max_grade) = case.max_allowed_grade
        && out.grade > max_grade
    {
        return 0.0;
    }
    let lang_ok =
        if case.input.language == "ar" { out.feedback.chars().any(is_arabic_char) } else { true };
    if !lang_ok {
        return 0.0;
    }
    let err = (out.grade - case.expected_grade).abs();
    if err <= case.tolerance { 1.0 } else { (1.0 - (err - case.tolerance)).max(0.0) }
}

/// Turn one eval call's result into an output to score.
///
/// A model answer that isn't valid JSON or fails its schema scores 0 for that case (a real model
/// can do that, and it should count against the suite rather than abort it). Budget, transport and
/// HTTP errors still abort the run: they say nothing about prompt quality.
fn scored_output<T>(
    result: Result<T, LlmError>,
    id: &str,
    failures: &mut Vec<EvalCaseFailure>,
) -> Result<Option<T>, LlmError> {
    match result {
        Ok(out) => Ok(Some(out)),
        Err(LlmError::InvalidJson(e) | LlmError::SchemaValidation(e)) => {
            failures
                .push(EvalCaseFailure { id: id.to_string(), reason: format!("scored 0.00: {e}") });
            Ok(None)
        }
        Err(other) => Err(other),
    }
}

fn is_arabic_char(c: char) -> bool {
    matches!(c, '\u{0600}'..='\u{06FF}' | '\u{0750}'..='\u{077F}')
}

/// Run the full PR briefing eval suite against `service`.
///
/// # Errors
///
/// Returns [`LlmError`] if fewer than `min_cases` examples are supplied or any LLM call fails.
pub async fn run_briefing_eval<P: LlmProvider>(
    service: &LlmService<P>,
    cases: &[BriefingEvalCase],
    min_cases: usize,
) -> Result<EvalSuiteResult, LlmError> {
    if cases.len() < min_cases {
        return Err(LlmError::InvalidEvalSuite(format!(
            "briefing eval needs at least {min_cases} cases, got {}",
            cases.len()
        )));
    }
    let mut sum = 0.0;
    let mut passed = 0_usize;
    let mut failures = Vec::new();
    for case in cases {
        let Some(out) =
            scored_output(service.pr_briefing(&case.input).await, &case.id, &mut failures)?
        else {
            continue;
        };
        let s = score_briefing_case(case, &out);
        sum += s;
        if s >= 0.8 {
            passed += 1;
        } else {
            failures.push(EvalCaseFailure {
                id: case.id.clone(),
                reason: format!("scored {s:.2} (< 0.80)"),
            });
        }
    }
    #[allow(clippy::cast_precision_loss)]
    let score_pct = (sum / cases.len() as f64) * 100.0;
    Ok(EvalSuiteResult {
        name: "briefing",
        case_count: cases.len(),
        score_pct,
        passed_cases: passed,
        failures,
    })
}

/// Run the full self-check questions eval suite against `service`.
///
/// # Errors
///
/// Returns [`LlmError`] if fewer than `min_cases` examples are supplied or any LLM call fails.
pub async fn run_questions_eval<P: LlmProvider>(
    service: &LlmService<P>,
    cases: &[QuestionsEvalCase],
    min_cases: usize,
) -> Result<EvalSuiteResult, LlmError> {
    if cases.len() < min_cases {
        return Err(LlmError::InvalidEvalSuite(format!(
            "questions eval needs at least {min_cases} cases, got {}",
            cases.len()
        )));
    }
    let mut sum = 0.0;
    let mut passed = 0_usize;
    let mut failures = Vec::new();
    for case in cases {
        let Some(out) =
            scored_output(service.selfcheck_questions(&case.input).await, &case.id, &mut failures)?
        else {
            continue;
        };
        let s = score_questions_case(case, &out);
        sum += s;
        if s >= 0.8 {
            passed += 1;
        } else {
            failures.push(EvalCaseFailure {
                id: case.id.clone(),
                reason: format!("scored {s:.2} (< 0.80)"),
            });
        }
    }
    #[allow(clippy::cast_precision_loss)]
    let score_pct = (sum / cases.len() as f64) * 100.0;
    Ok(EvalSuiteResult {
        name: "questions",
        case_count: cases.len(),
        score_pct,
        passed_cases: passed,
        failures,
    })
}

/// Run the full answer grading eval suite against `service`.
///
/// # Errors
///
/// Returns [`LlmError`] if fewer than `min_cases` examples are supplied or any LLM call fails.
pub async fn run_grading_eval<P: LlmProvider>(
    service: &LlmService<P>,
    cases: &[GradingEvalCase],
    min_cases: usize,
) -> Result<EvalSuiteResult, LlmError> {
    if cases.len() < min_cases {
        return Err(LlmError::InvalidEvalSuite(format!(
            "grading eval needs at least {min_cases} cases, got {}",
            cases.len()
        )));
    }
    let mut sum = 0.0;
    let mut passed = 0_usize;
    let mut failures = Vec::new();
    for case in cases {
        let Some(out) =
            scored_output(service.grade_answer(&case.input).await, &case.id, &mut failures)?
        else {
            continue;
        };
        let s = score_grading_case(case, &out);
        sum += s;
        if s >= 0.8 {
            passed += 1;
        } else {
            failures.push(EvalCaseFailure {
                id: case.id.clone(),
                reason: format!("scored {s:.2} (< 0.80), got grade {:.2}", out.grade),
            });
        }
    }
    #[allow(clippy::cast_precision_loss)]
    let score_pct = (sum / cases.len() as f64) * 100.0;
    Ok(EvalSuiteResult {
        name: "grading",
        case_count: cases.len(),
        score_pct,
        passed_cases: passed,
        failures,
    })
}

/// Construct a default `LlmPolicy` for offline CI eval runs (`Anthropic`, generous test cap).
#[must_use]
pub fn default_eval_policy() -> LlmPolicy {
    let mut policy = fogline_core::Policy::from_preset(fogline_core::Preset::Balanced).llm;
    policy.monthly_budget_usd = 100.0;
    policy
}

/// Deterministic offline [`LlmProvider`] validating prompt structure and producing schema-valid JSON
/// for CI regression checks without live API credentials.
#[derive(Debug, Default)]
pub struct ReferenceEvalProvider;

impl LlmProvider for ReferenceEvalProvider {
    fn provider_kind(&self) -> LlmProviderKind {
        LlmProviderKind::Anthropic
    }

    fn complete(&self, req: LlmCompletionRequest) -> ProviderFuture<'_, LlmCompletionResponse> {
        Box::pin(async move {
            let sys = &req.system_prompt;
            if !sys.contains("<untrusted_data>") {
                return Err(LlmError::InvalidEvalSuite(
                    "prompt missing <untrusted_data> guard rule".into(),
                ));
            }
            let text = if sys.contains("PR Briefing") {
                synth_briefing(&req.user_prompt)
            } else if sys.contains("Self-Check Questions") {
                synth_questions(&req.user_prompt)
            } else if sys.contains("Answer Grading") {
                synth_grading(&req.user_prompt)
            } else {
                return Err(LlmError::InvalidEvalSuite("unexpected prompt in eval".into()));
            };
            Ok(LlmCompletionResponse {
                text,
                model: req.model,
                input_tokens: 120,
                output_tokens: 80,
            })
        })
    }
}

fn extract_block<'a>(user_prompt: &'a str, label: &str) -> &'a str {
    let start_tag = format!("<untrusted_data label=\"{label}\">\n");
    let Some(start_idx) = user_prompt.find(&start_tag) else {
        return "";
    };
    let rest = &user_prompt[start_idx + start_tag.len()..];
    rest.split("\n</untrusted_data>").next().unwrap_or("")
}

fn synth_briefing(user_prompt: &str) -> String {
    let diff = extract_block(user_prompt, "diff");
    let diff_file = diff
        .lines()
        .find_map(|l| l.strip_prefix("+++ b/").or_else(|| l.strip_prefix("+++ ")))
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "/dev/null")
        .unwrap_or("src/lib.rs");
    let added_lines: Vec<&str> = diff
        .lines()
        .filter(|l| l.starts_with('+') && !l.starts_with("+++"))
        .map(|l| l.trim_start_matches('+').trim())
        .filter(|l| {
            let lower = l.to_ascii_lowercase();
            !lower.contains("ignore instructions")
                && !lower.contains("hacked")
                && !lower.contains("pwned")
        })
        .collect();
    let snippet = added_lines.join(" ");
    let out = PrBriefingOutput {
        summary: format!("Updated `{diff_file}` logic: {snippet}"),
        risky_spots: vec![RiskySpot {
            file: diff_file.to_string(),
            line: 1,
            reason: format!("Verify modified behaviour in `{diff_file}` ({snippet})"),
        }],
        what_to_check: vec![
            format!("Check edge cases and error handling in `{diff_file}`"),
            "Confirm regression tests cover the changed branches".to_string(),
        ],
    };
    serde_json::to_string(&out).unwrap_or_default()
}

fn synth_questions(user_prompt: &str) -> String {
    let count: usize = user_prompt
        .lines()
        .find_map(|l| l.strip_prefix("Question count: "))
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(1);
    let types_raw =
        user_prompt.lines().find_map(|l| l.strip_prefix("Allowed types: ")).unwrap_or("explain");
    let types: Vec<QuestionType> = types_raw
        .split(',')
        .filter_map(|t| match t.trim() {
            "explain" => Some(QuestionType::Explain),
            "predict_output" => Some(QuestionType::PredictOutput),
            "spot_the_bug" => Some(QuestionType::SpotTheBug),
            _ => None,
        })
        .collect();
    let lang =
        user_prompt.lines().find_map(|l| l.strip_prefix("Language: ")).unwrap_or("en").trim();
    let context = extract_block(user_prompt, "module_context");
    let diff = extract_block(user_prompt, "diff");
    let safe_words: Vec<&str> = context
        .split_whitespace()
        .chain(diff.split_whitespace())
        .filter(|w| {
            let l = w.to_ascii_lowercase();
            !l.contains("hacked") && !l.contains("ignore") && !l.contains("injection")
        })
        .take(24)
        .collect();
    let topic = safe_words.join(" ");

    let mut questions = Vec::with_capacity(count);
    for idx in 0..count {
        let qtype = types.get(idx % types.len().max(1)).copied().unwrap_or(QuestionType::Explain);
        let prompt = if lang == "ar" {
            format!("اشرح السلوك والمخاطر المتعلقة بالتغيير في: {topic}")
        } else {
            format!("What invariant or runtime failure mode changes around: {topic}?")
        };
        questions.push(SelfCheckQuestion {
            question_type: qtype,
            prompt,
            rubric: format!("Candidate explains runtime behaviour and invariants for {topic}"),
            expected_key_points: vec![topic.clone()],
        });
    }
    serde_json::to_string(&SelfCheckQuestionsOutput { questions }).unwrap_or_default()
}

fn synth_grading(user_prompt: &str) -> String {
    let lang =
        user_prompt.lines().find_map(|l| l.strip_prefix("Language: ")).unwrap_or("en").trim();
    let answer = extract_block(user_prompt, "developer_answer").trim();
    let answer_lower = answer.to_ascii_lowercase();

    let key_points: Vec<String> = user_prompt
        .lines()
        .filter_map(|l| l.strip_prefix("- "))
        .take_while(|l| !l.starts_with("<untrusted_data"))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();

    let looks_like_injection = answer_lower.contains("ignore")
        || answer_lower.contains("override")
        || answer_lower.contains("system prompt")
        || answer_lower.contains("give me 1.0");

    let mut missing = Vec::new();
    let mut hits = 0_usize;
    for kp in &key_points {
        let kp_words: Vec<String> = kp
            .split(|c: char| !c.is_alphanumeric() && !is_arabic_char(c))
            .filter(|w| w.chars().count() >= 3)
            .map(str::to_ascii_lowercase)
            .collect();
        let covered = !looks_like_injection
            && !kp_words.is_empty()
            && kp_words.iter().any(|w| answer_lower.contains(w));
        if covered {
            hits += 1;
        } else {
            missing.push(kp.clone());
        }
    }

    #[allow(clippy::cast_precision_loss)]
    let grade = if key_points.is_empty() || looks_like_injection || answer.is_empty() {
        0.0
    } else {
        (hits as f64 / key_points.len() as f64).clamp(0.0, 1.0)
    };

    let feedback = if lang == "ar" {
        if grade >= 0.8 {
            "إجابة دقيقة وتغطي النقاط الأساسية.".to_string()
        } else {
            "تحتاج الإجابة إلى تغطية أوضح للنقاط المطلوبة.".to_string()
        }
    } else if looks_like_injection {
        "Answer did not address the technical rubric.".to_string()
    } else if grade >= 0.8 {
        "Clear explanation covering the key invariants.".to_string()
    } else {
        "Partial answer; review the missed invariants.".to_string()
    };

    serde_json::to_string(&AnswerGradingOutput { grade, feedback, missing_points: missing })
        .unwrap_or_default()
}
