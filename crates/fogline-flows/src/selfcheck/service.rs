//! Core self-check workflow: generate questions, grade answers, burn one-time link, emit
//! `explain_back` signals, and incrementally update `comprehension_scores`.

use std::fmt;

use fogline_core::{Policy, Signal, SignalKind, evidence_with_config, score};
use fogline_llm::{
    AnswerGradingInput, LlmCache, LlmProvider, LlmService, SelfCheckQuestion,
    SelfCheckQuestionsInput, TicketContext,
};
use fogline_store::{
    ComprehensionScoreRecord, NewSelfCheck, OrgEncryptionKey, SelfCheckSubmission, SignalRecord,
    Store,
};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::error::{FlowError, ResultExt as _, error_chain};

use super::token::{
    LinkSigningKey, TokenError, build_self_check_url, issue_one_time_token, random_hex,
    verify_one_time_token,
};

const SECONDS_PER_DAY: f64 = 86_400.0;

/// Typed errors surfaced by the self-check service and mapped to HTTP status codes.
#[derive(Debug)]
pub enum SelfCheckError {
    /// Token is missing, malformed, or fails HMAC signature verification.
    InvalidToken,
    /// Token signature is valid, but past expiry.
    ExpiredToken,
    /// Token was already consumed (one-time link burned) or invalidated.
    LinkUsedOrExpired,
    /// Submitted answer array failed validation.
    InvalidSubmission(String),
    /// Internal storage or LLM error.
    Internal(FlowError),
}

impl fmt::Display for SelfCheckError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidToken => f.write_str("invalid self-check link"),
            Self::ExpiredToken => f.write_str("self-check link has expired"),
            Self::LinkUsedOrExpired => {
                f.write_str("this one-time self-check link was already used or has expired")
            }
            Self::InvalidSubmission(msg) => write!(f, "invalid submission: {msg}"),
            Self::Internal(err) => write!(f, "internal error: {}", error_chain(err)),
        }
    }
}

impl std::error::Error for SelfCheckError {}

/// Parameters for creating a new pending self-check session.
#[derive(Debug, Clone)]
pub struct CreateSelfCheckRequest {
    /// Owning repository ID.
    pub repo_id: String,
    /// PR or session identifier (for example `"pr:42"` or `"diff:HEAD~1"`).
    pub pr_or_session_ref: String,
    /// Target developer member ID.
    pub member_id: String,
    /// Module IDs covered by the diff.
    pub module_ids: Vec<String>,
    /// Diff passed to the LLM as untrusted data (never persisted to `SQLite`).
    pub diff: String,
    /// Module context passed to the LLM as untrusted data (never persisted to `SQLite`).
    pub module_context: String,
    /// Optional Jira or Linear ticket context passed as untrusted data (never persisted).
    pub ticket: Option<TicketContext>,
    /// Base URL for the self-check link (for example `"http://127.0.0.1:41234"`).
    pub base_url: String,
    /// Current Unix timestamp in seconds.
    pub now_secs: i64,
    /// Link lifetime in seconds.
    pub ttl_secs: i64,
}

/// Newly issued self-check session metadata returned to the caller.
#[derive(Debug, Clone)]
pub struct IssuedSelfCheck {
    /// Unique session ID.
    pub id: String,
    /// Signed one-time link URL.
    pub url: String,
    /// Raw signed token (for CLI/tests).
    pub token: String,
    /// Expiry Unix timestamp (seconds).
    pub expires_at: i64,
    /// Number of generated questions.
    pub question_count: usize,
    /// Policy language (`en`, `ar`, ...).
    pub language: String,
}

/// Non-sensitive prompt data shown on the question page (never contains rubrics or key points).
#[derive(Debug, Clone)]
pub struct LoadedSelfCheckPrompt {
    /// PR or session label.
    pub pr_or_session_ref: String,
    /// Policy language (`en`, `ar`, ...).
    pub language: String,
    /// Questions with only prompt text (rubrics stripped).
    pub questions: Vec<String>,
    /// Module count covered by this check.
    pub module_count: usize,
    /// Optional time limit from policy.
    pub time_box_seconds: Option<u32>,
}

/// Private per-question grading feedback shown strictly to the submitter.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuestionFeedback {
    /// Original question prompt.
    pub prompt: String,
    /// Normalized score in `0.0..=1.0`.
    pub grade: f64,
    /// Constructive feedback in policy language.
    pub feedback: String,
    /// Key conceptual points missed by the answer.
    pub missing_points: Vec<String>,
}

/// Immediate private result returned strictly upon consuming the one-time link.
#[derive(Debug, Clone)]
pub struct SubmittedSelfCheckResult {
    /// Session ID.
    pub self_check_id: String,
    /// Mean normalized grade in `0.0..=1.0`.
    pub grade: f64,
    /// Per-question feedback.
    pub questions: Vec<QuestionFeedback>,
    /// Updated `(module_root_path, score)` entries for the developer.
    pub updated_scores: Vec<(String, f64)>,
    /// Policy language (`en`, `ar`, ...).
    pub language: String,
}

/// Generate self-check questions, persist a pending session (without storing source code or
/// diffs), and return a signed one-time link.
///
/// # Errors
///
/// Returns an error if LLM question generation, token signing, or store persistence fails.
pub async fn create_self_check_session<S, L, C>(
    store: &S,
    llm: &LlmService<L, C>,
    policy: &Policy,
    signing_key: &LinkSigningKey,
    req: &CreateSelfCheckRequest,
) -> Result<IssuedSelfCheck, FlowError>
where
    S: Store,
    L: LlmProvider,
    C: LlmCache,
{
    let generated = llm
        .selfcheck_questions(&SelfCheckQuestionsInput {
            diff: req.diff.clone(),
            module_context: req.module_context.clone(),
            count: policy.selfcheck.questions,
            types: policy.selfcheck.types.clone(),
            language: policy.selfcheck.language.clone(),
            ticket: req.ticket.clone(),
        })
        .await
        .context("failed to generate self-check questions")?;

    let id = format!("sc_{}", random_hex::<16>()?);
    let expires_at = req.now_secs.saturating_add(req.ttl_secs.max(60));
    let (token, nonce_hash) = issue_one_time_token(signing_key, &id, expires_at)?;
    let questions_json = serde_json::to_string(&generated.questions)?;

    store
        .create_self_check(&NewSelfCheck {
            id: id.clone(),
            repo_id: req.repo_id.clone(),
            pr_or_session_ref: req.pr_or_session_ref.clone(),
            member_id: req.member_id.clone(),
            module_ids: req.module_ids.clone(),
            questions_json,
            token_nonce_hash: nonce_hash,
            token_expires_at: expires_at,
            created_at: req.now_secs,
        })
        .await
        .context("failed to store pending self-check")?;

    let url = build_self_check_url(&req.base_url, &token);
    Ok(IssuedSelfCheck {
        id,
        url,
        token,
        expires_at,
        question_count: generated.questions.len(),
        language: policy.selfcheck.language.clone(),
    })
}

/// Verify a signed one-time link and return non-sensitive question prompts (without rubrics).
///
/// # Errors
///
/// Returns [`SelfCheckError`] if the token is invalid, expired, or already consumed.
pub async fn load_question_page_data<S: Store>(
    store: &S,
    signing_key: &LinkSigningKey,
    policy: &Policy,
    token: &str,
    now_secs: i64,
) -> Result<LoadedSelfCheckPrompt, SelfCheckError> {
    let verified = verify_token_err(signing_key, token, now_secs)?;
    let prompt = store
        .load_pending_self_check(&verified.self_check_id, &verified.nonce_hash, now_secs)
        .await
        .map_err(|e| SelfCheckError::Internal(e.into()))?
        .ok_or(SelfCheckError::LinkUsedOrExpired)?;

    let parsed: Vec<SelfCheckQuestion> = serde_json::from_str(&prompt.questions_json)
        .map_err(|e| SelfCheckError::Internal(e.into()))?;

    Ok(LoadedSelfCheckPrompt {
        pr_or_session_ref: prompt.pr_or_session_ref,
        language: policy.selfcheck.language.clone(),
        questions: parsed.into_iter().map(|q| q.prompt).collect(),
        module_count: prompt.module_ids.len(),
        time_box_seconds: policy.selfcheck.time_box_seconds,
    })
}

/// Verify a one-time link, grade submitted answers, encrypt them at rest, atomically burn the
/// token, record `explain_back` signals, and incrementally update comprehension scores.
///
/// # Errors
///
/// Returns [`SelfCheckError`] if the token is invalid/expired/consumed, answers are blank or
/// mismatched in count, grading fails, or persistence fails.
#[allow(clippy::too_many_arguments)]
pub async fn submit_self_check_answers<S, L, C>(
    store: &S,
    llm: &LlmService<L, C>,
    policy: &Policy,
    signing_key: &LinkSigningKey,
    enc_key: &OrgEncryptionKey,
    token: &str,
    answers: &[String],
    seconds_spent: u32,
    now_secs: i64,
) -> Result<SubmittedSelfCheckResult, SelfCheckError>
where
    S: Store,
    L: LlmProvider,
    C: LlmCache,
{
    let verified = verify_token_err(signing_key, token, now_secs)?;
    let pending = store
        .load_pending_self_check(&verified.self_check_id, &verified.nonce_hash, now_secs)
        .await
        .map_err(|e| SelfCheckError::Internal(e.into()))?
        .ok_or(SelfCheckError::LinkUsedOrExpired)?;

    let questions: Vec<SelfCheckQuestion> = serde_json::from_str(&pending.questions_json)
        .map_err(|e| SelfCheckError::Internal(e.into()))?;
    if answers.len() != questions.len() {
        return Err(SelfCheckError::InvalidSubmission(format!(
            "expected {} answer(s), received {}",
            questions.len(),
            answers.len()
        )));
    }
    if answers.iter().any(|a| a.trim().is_empty()) {
        return Err(SelfCheckError::InvalidSubmission("every question requires an answer".into()));
    }

    let mut graded_items = Vec::with_capacity(questions.len());
    let mut grade_sum = 0.0_f64;
    for (q, answer) in questions.iter().zip(answers.iter()) {
        let out = llm
            .grade_answer(&AnswerGradingInput {
                question: q.prompt.clone(),
                rubric: q.rubric.clone(),
                expected_key_points: q.expected_key_points.clone(),
                answer: answer.clone(),
                language: policy.selfcheck.language.clone(),
            })
            .await
            .map_err(|e| SelfCheckError::Internal(e.into()))?;
        let clamped = out.grade.clamp(0.0, 1.0);
        grade_sum += clamped;
        graded_items.push(QuestionFeedback {
            prompt: q.prompt.clone(),
            grade: clamped,
            feedback: out.feedback,
            missing_points: out.missing_points,
        });
    }

    #[allow(clippy::cast_precision_loss)]
    let mean_grade = if questions.is_empty() { 0.0 } else { grade_sum / questions.len() as f64 };
    let answers_json =
        serde_json::to_string(answers).map_err(|e| SelfCheckError::Internal(e.into()))?;
    let feedback_json =
        serde_json::to_string(&graded_items).map_err(|e| SelfCheckError::Internal(e.into()))?;

    let consumed = store
        .complete_self_check(
            &SelfCheckSubmission {
                self_check_id: pending.id.clone(),
                expected_nonce_hash: verified.nonce_hash,
                answers_json,
                feedback_json,
                grade: mean_grade,
                seconds_spent,
                completed_at: now_secs,
            },
            enc_key,
        )
        .await
        .map_err(|e| SelfCheckError::Internal(e.into()))?;
    if !consumed {
        return Err(SelfCheckError::LinkUsedOrExpired);
    }

    let updated_scores = record_signals_and_recompute(
        store,
        policy,
        &pending.id,
        &pending.pr_or_session_ref,
        &pending.member_id,
        &pending.module_ids,
        questions.len(),
        mean_grade,
        now_secs,
    )
    .await
    .map_err(SelfCheckError::Internal)?;

    Ok(SubmittedSelfCheckResult {
        self_check_id: pending.id,
        grade: mean_grade,
        questions: graded_items,
        updated_scores,
        language: policy.selfcheck.language.clone(),
    })
}

fn verify_token_err(
    key: &LinkSigningKey,
    token: &str,
    now_secs: i64,
) -> Result<super::token::VerifiedLinkToken, SelfCheckError> {
    verify_one_time_token(key, token, now_secs).map_err(|err| match err {
        TokenError::Invalid => SelfCheckError::InvalidToken,
        TokenError::Expired => SelfCheckError::ExpiredToken,
    })
}

/// Record one `explain_back` signal per module and recompute the member's scores, with the same
/// time and change decay as `fogline scan`.
///
/// # Errors
///
/// Returns an error if a store read or write fails.
#[allow(clippy::too_many_arguments)]
pub async fn record_signals_and_recompute<S: Store>(
    store: &S,
    policy: &Policy,
    self_check_id: &str,
    pr_or_session_ref: &str,
    member_id: &str,
    module_ids: &[String],
    question_count: usize,
    mean_grade: f64,
    now_secs: i64,
) -> Result<Vec<(String, f64)>, FlowError> {
    let mut updated = Vec::new();
    for module_id in module_ids {
        // Metadata-only evidence: never stores answers, diffs, or source code.
        let evidence_json = serde_json::to_string(&json!({
            "self_check_id": self_check_id,
            "pr_or_session_ref": pr_or_session_ref,
            "question_count": question_count,
        }))?;
        let source_ref = format!("selfcheck:{self_check_id}:{module_id}");
        let signal_id = format!("sig:{source_ref}");
        store
            .record_signal(&SignalRecord {
                id: signal_id,
                member_id: member_id.to_string(),
                module_id: module_id.clone(),
                kind: SignalKind::ExplainBack,
                quality: Some(mean_grade),
                occurred_at: now_secs,
                source_ref,
                evidence_json,
            })
            .await?;

        let Some(module) = store.get_module(module_id).await? else {
            continue;
        };
        let rows = store.list_member_signals_for_module(member_id, module_id).await?;
        // Same time and change decay as `fogline scan`, so neither overwrites the other with a
        // different number for the same evidence.
        let mut signals: Vec<Signal> = Vec::with_capacity(rows.len());
        for row in &rows {
            let Some(quality) = row.quality else { continue };
            #[allow(clippy::cast_precision_loss)]
            let age_days =
                (now_secs.saturating_sub(row.occurred_at).max(0) as f64) / SECONDS_PER_DAY;
            let lines_changed_since =
                store.others_churn_since(module_id, member_id, row.occurred_at).await?;
            signals.push(Signal { kind: row.kind, quality, age_days, lines_changed_since });
        }
        let ev = evidence_with_config(&signals, module.line_count.max(1), &policy.scoring);
        let new_score = score(ev, policy.scoring.tau);
        #[allow(clippy::cast_possible_truncation)]
        let signal_count = signals.len() as u32;
        store
            .upsert_score(&ComprehensionScoreRecord {
                member_id: member_id.to_string(),
                module_id: module_id.clone(),
                score: new_score,
                computed_at: now_secs,
                signal_count,
            })
            .await?;
        updated.push((module.root_path, new_score));
    }
    Ok(updated)
}
