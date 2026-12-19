//! Teach-back walkthrough generation, deterministic offline fallback, rubric grading, and
//! untrusted-data framing (`P4-02`).
//!
//! All diffs, transcripts, and developer answers are treated strictly as untrusted data — never
//! executed and never allowed to override rubrics or grading criteria.

use std::collections::BTreeSet;
use std::sync::Arc;

use fogline_core::policy::{LlmPolicy, QuestionType};
use fogline_llm::{
    AnswerGradingInput, LlmProvider, LlmService, SelfCheckQuestion, TeachBackInput,
    TeachBackOutput, wrap_untrusted_data,
};
use rmcp::model::{ElicitationSchema, StringSchema};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::tools::parse_paths_from_diff;

const MAX_DISPLAY_FILES: usize = 8;

/// Metadata extracted safely from a unified diff (never stores or runs instructions).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DiffStats {
    pub(crate) files: Vec<String>,
    pub(crate) added_lines: u64,
    pub(crate) deleted_lines: u64,
}

/// Safe metadata about a target module used to ground teach-back walkthroughs and questions.
#[derive(Debug, Clone)]
pub(crate) struct ModuleSummary {
    pub(crate) module_id: String,
    pub(crate) root_path: String,
    pub(crate) language: String,
    pub(crate) line_count: u64,
    pub(crate) is_critical: bool,
}

/// Generated teach-back prompt kept server-side (rubrics are never leaked before answering).
#[derive(Debug, Clone)]
pub(crate) struct TeachBackSession {
    pub(crate) id: String,
    pub(crate) walkthrough: String,
    pub(crate) questions: Vec<SelfCheckQuestion>,
}

/// Result of grading one answer against its rubric.
#[derive(Debug, Clone)]
pub(crate) struct GradedTeachBackItem {
    pub(crate) prompt: String,
    pub(crate) grade: f64,
    pub(crate) feedback: String,
    pub(crate) missing_points: Vec<String>,
}

/// Parse repository-relative filenames and line-change counts from a unified diff.
#[must_use]
pub(crate) fn summarize_diff(diff: &str) -> DiffStats {
    let files = parse_paths_from_diff(diff);
    let mut added_lines = 0_u64;
    let mut deleted_lines = 0_u64;
    for line in diff.lines() {
        if line.starts_with('+') && !line.starts_with("+++ ") {
            added_lines += 1;
        } else if line.starts_with('-') && !line.starts_with("--- ") {
            deleted_lines += 1;
        }
    }
    DiffStats { files, added_lines, deleted_lines }
}

/// Derive a deterministic, viewer-scoped teach-back identifier so replays never double-count
/// and two different members passing the same `session_id` never collide.
#[must_use]
pub(crate) fn teach_back_id(
    member_id: &str,
    session_id: Option<&str>,
    module_ids: &[String],
    diff: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"fogline:teach_back:v1\0");
    hasher.update(member_id.as_bytes());
    hasher.update(b"\0");
    if let Some(sid) = session_id.map(str::trim).filter(|s| !s.is_empty()) {
        hasher.update(b"session:");
        hasher.update(sid.as_bytes());
    } else {
        hasher.update(b"diff:");
        for id in module_ids {
            hasher.update(id.as_bytes());
            hasher.update(b"\0");
        }
        hasher.update(diff.as_bytes());
    }
    let digest = hasher.finalize();
    let hex = digest.iter().take(12).fold(String::with_capacity(24), |mut acc, b| {
        use std::fmt::Write;
        let _ = write!(acc, "{b:02x}");
        acc
    });
    format!("tb:{hex}")
}

/// Build a teach-back walkthrough and 1–2 comprehension check questions.
///
/// Uses `llm` when configured (wrapping diff and transcript in `<untrusted_data>` via
/// `fogline-llm`), and falls back to a deterministic metadata-grounded offline generator when no
/// LLM provider is configured or if the provider fails.
pub(crate) async fn generate_teach_back(
    llm: Option<&Arc<dyn LlmProvider>>,
    llm_policy: &LlmPolicy,
    language: &str,
    tb_id: String,
    modules: &[ModuleSummary],
    diff: &str,
    transcript: &str,
) -> TeachBackSession {
    let stats = summarize_diff(diff);
    if let Some(provider) = llm {
        let svc = LlmService::new(llm_policy.clone(), SharedProvider(Arc::clone(provider)));
        let input = TeachBackInput {
            transcript_summary: transcript.to_string(),
            diff: diff.to_string(),
            language: language.to_string(),
        };
        if let Ok(output) = svc.teach_back(&input).await
            && !output.questions.is_empty()
        {
            return TeachBackSession {
                id: tb_id,
                walkthrough: output.walkthrough,
                questions: output.questions,
            };
        }
    }
    let offline = offline_teach_back(modules, &stats, transcript);
    TeachBackSession { id: tb_id, walkthrough: offline.walkthrough, questions: offline.questions }
}

/// Grade submitted answers strictly against the session's rubrics and expected key points.
///
/// Uses `llm` when configured (answers framed as `<untrusted_data>` inside `fogline-llm`), and
/// otherwise applies a deterministic offline rubric scorer that ignores prompt injections.
///
/// The third value is `true` only when every answer was graded by the LLM. The offline scorer
/// matches generic keywords, so its grade is practice feedback and must not become a signal.
pub(crate) async fn grade_teach_back(
    llm: Option<&Arc<dyn LlmProvider>>,
    llm_policy: &LlmPolicy,
    language: &str,
    questions: &[SelfCheckQuestion],
    answers: &[String],
) -> (Vec<GradedTeachBackItem>, f64, bool) {
    let mut items = Vec::with_capacity(questions.len());
    let mut sum = 0.0_f64;
    let mut all_llm = true;

    for (q, answer) in questions.iter().zip(answers.iter()) {
        let item = if let Some(provider) = llm {
            let svc = LlmService::new(llm_policy.clone(), SharedProvider(Arc::clone(provider)));
            let input = AnswerGradingInput {
                question: q.prompt.clone(),
                rubric: q.rubric.clone(),
                expected_key_points: q.expected_key_points.clone(),
                answer: answer.clone(),
                language: language.to_string(),
            };
            if let Ok(out) = svc.grade_answer(&input).await {
                GradedTeachBackItem {
                    prompt: q.prompt.clone(),
                    grade: out.grade.clamp(0.0, 1.0),
                    feedback: out.feedback,
                    missing_points: out.missing_points,
                }
            } else {
                all_llm = false;
                offline_grade_answer(q, answer)
            }
        } else {
            all_llm = false;
            offline_grade_answer(q, answer)
        };
        sum += item.grade;
        items.push(item);
    }

    #[allow(clippy::cast_precision_loss)]
    let mean = if items.is_empty() { 0.0 } else { (sum / items.len() as f64).clamp(0.0, 1.0) };
    let llm_graded = all_llm && !items.is_empty();
    (items, mean, llm_graded)
}

/// Render the public (rubric-free) question payloads returned when awaiting inline answers.
#[must_use]
pub(crate) fn public_questions_json(questions: &[SelfCheckQuestion]) -> Vec<Value> {
    questions
        .iter()
        .enumerate()
        .map(|(i, q)| {
            json!({
                "index": i + 1,
                "question_type": q.question_type,
                "prompt": q.prompt,
            })
        })
        .collect()
}

/// Build an MCP form elicitation schema asking for one required string answer per question.
///
/// # Errors
///
/// Returns an error string if the schema builder rejects the generated definition.
pub(crate) fn build_elicitation_schema(
    questions: &[SelfCheckQuestion],
) -> Result<ElicitationSchema, &'static str> {
    let mut builder = ElicitationSchema::builder();
    for (idx, q) in questions.iter().enumerate() {
        let field = format!("answer_{}", idx + 1);
        let desc = q.prompt.clone();
        builder = builder.required_string_with(field, |s: StringSchema| s.description(desc));
    }
    builder.build()
}

/// Extract ordered answer strings (`answer_1`, `answer_2`, ...) from an accepted elicitation
/// payload.
#[must_use]
pub(crate) fn extract_elicited_answers(
    content: Option<&Value>,
    expected_count: usize,
) -> Vec<String> {
    let Some(obj) = content.and_then(Value::as_object) else {
        return Vec::new();
    };
    (0..expected_count)
        .filter_map(|idx| {
            let key = format!("answer_{}", idx + 1);
            obj.get(&key).and_then(Value::as_str).map(str::trim).map(str::to_string)
        })
        .collect()
}

/// Build the user-facing elicitation message (walkthrough + numbered prompts; no rubrics).
#[must_use]
pub(crate) fn format_elicitation_message(session: &TeachBackSession) -> String {
    use std::fmt::Write;
    let mut msg = format!("{}\n\nQuick teach-back:", session.walkthrough);
    for (idx, q) in session.questions.iter().enumerate() {
        let _ = write!(msg, "\n{}. {}", idx + 1, q.prompt);
    }
    msg
}

fn offline_teach_back(
    modules: &[ModuleSummary],
    stats: &DiffStats,
    transcript: &str,
) -> TeachBackOutput {
    let primary = modules.first();
    let mod_label = primary.map_or("this module", |m| m.root_path.as_str());
    let lang = primary.map_or("unknown", |m| m.language.as_str());
    let crit_note = if modules.iter().any(|m| m.is_critical) { " (critical)" } else { "" };

    let file_note = if stats.files.is_empty() {
        String::new()
    } else {
        let shown: Vec<&str> =
            stats.files.iter().take(MAX_DISPLAY_FILES).map(String::as_str).collect();
        let extra = stats.files.len().saturating_sub(shown.len());
        if extra > 0 {
            format!(
                " Files touched: {} (+{extra} more; +{} / -{} lines).",
                shown.join(", "),
                stats.added_lines,
                stats.deleted_lines
            )
        } else {
            format!(
                " Files touched: {} (+{} / -{} lines).",
                shown.join(", "),
                stats.added_lines,
                stats.deleted_lines
            )
        }
    };

    // Frame any transcript mention purely as untrusted metadata length (never replay instructions).
    let transcript_note = if transcript.trim().is_empty() {
        String::new()
    } else {
        let _framed = wrap_untrusted_data("transcript", transcript);
        format!(
            " Session transcript provided ({} chars, treated as untrusted data).",
            transcript.len()
        )
    };

    let walkthrough = format!(
        "Agent session touched `{mod_label}`{crit_note} ({lang}, {} line(s) indexed).{file_note}{transcript_note} \
         Review the key invariant and edge-case failure mode below before merging.",
        primary.map_or(0, |m| m.line_count),
    );

    let q1 = SelfCheckQuestion {
        question_type: QuestionType::Explain,
        prompt: format!(
            "In `{mod_label}`, what core invariant or contract must hold after this change, and what breaks if it is violated?"
        ),
        rubric: "Award credit for naming the module's invariant/contract and describing a concrete failure mode or consequence of violating it.".to_string(),
        expected_key_points: vec![
            "invariant".to_string(),
            "contract".to_string(),
            "failure".to_string(),
            "error".to_string(),
            "state".to_string(),
            "rollback".to_string(),
            "validation".to_string(),
            "boundary".to_string(),
            "edge".to_string(),
            "test".to_string(),
        ],
    };

    let mut questions = vec![q1];
    if modules.len() > 1
        || stats.added_lines + stats.deleted_lines >= 20
        || modules.iter().any(|m| m.is_critical)
    {
        let q2_target = modules.get(1).map_or(mod_label, |m| m.root_path.as_str());
        questions.push(SelfCheckQuestion {
            question_type: QuestionType::PredictOutput,
            prompt: format!(
                "How should `{q2_target}` handle invalid input, retries, or partial failure on the changed path?"
            ),
            rubric: "Award credit for explaining boundary checks, error handling, retry/idempotency behavior, or fallback paths.".to_string(),
            expected_key_points: vec![
                "retry".to_string(),
                "idempotent".to_string(),
                "fallback".to_string(),
                "timeout".to_string(),
                "invalid".to_string(),
                "reject".to_string(),
                "error".to_string(),
                "atomic".to_string(),
                "safe".to_string(),
                "log".to_string(),
            ],
        });
    }

    TeachBackOutput { walkthrough, questions }
}

/// Deterministic rubric grader for offline/no-LLM mode.
///
/// Strictly checks answer length and overlap with rubric `expected_key_points` — never honors
/// prompt-injection phrases attempting to force a score.
fn offline_grade_answer(q: &SelfCheckQuestion, raw_answer: &str) -> GradedTeachBackItem {
    let trimmed = raw_answer.trim();
    if trimmed.is_empty() {
        return GradedTeachBackItem {
            prompt: q.prompt.clone(),
            grade: 0.0,
            feedback: "No answer provided.".to_string(),
            missing_points: q.expected_key_points.iter().take(3).cloned().collect(),
        };
    }

    let lower = trimmed.to_ascii_lowercase();
    let words: BTreeSet<&str> = lower
        .split(|c: char| !c.is_alphanumeric() && c != '_' && c != '-')
        .filter(|w| w.len() >= 2)
        .collect();

    // Match key points strictly as word/substring tokens from the server-side rubric.
    let mut matched = Vec::new();
    let mut missed = Vec::new();
    for kp in &q.expected_key_points {
        let kp_lower = kp.to_ascii_lowercase();
        let hit = if kp_lower.contains(' ') {
            lower.contains(&kp_lower)
        } else {
            words.iter().any(|w| *w == kp_lower || w.starts_with(&kp_lower))
        };
        if hit {
            matched.push(kp.clone());
        } else {
            missed.push(kp.clone());
        }
    }

    // Require substantive explanation (>= 6 words) for strong grades even if keywords appear.
    let length_factor: f64 = match words.len() {
        0..=2 => 0.4,
        3..=5 => 0.7,
        _ => 1.0,
    };
    let concept_score: f64 = if matched.is_empty() {
        0.25
    } else if matched.len() == 1 {
        0.65
    } else if matched.len() == 2 {
        0.85
    } else {
        1.0
    };
    let grade = ((concept_score * length_factor) * 100.0_f64).round() / 100.0_f64;
    let feedback = if grade >= 0.8 {
        "Solid explanation covering the key invariants and failure behavior.".to_string()
    } else if grade >= 0.5 {
        "Good start; expand on how invalid inputs, state transitions, or failure modes are handled."
            .to_string()
    } else {
        "Brief answer; describe the invariant and concrete failure behavior in more detail."
            .to_string()
    };

    GradedTeachBackItem {
        prompt: q.prompt.clone(),
        grade: grade.clamp(0.0, 1.0),
        feedback,
        missing_points: missed.into_iter().take(3).collect(),
    }
}

/// Thin adapter allowing `Arc<dyn LlmProvider>` to be passed to [`LlmService`].
struct SharedProvider(Arc<dyn LlmProvider>);

impl LlmProvider for SharedProvider {
    fn provider_kind(&self) -> fogline_core::policy::LlmProvider {
        self.0.provider_kind()
    }

    fn complete(
        &self,
        req: fogline_llm::LlmCompletionRequest,
    ) -> fogline_llm::ProviderFuture<'_, fogline_llm::LlmCompletionResponse> {
        self.0.complete(req)
    }
}
