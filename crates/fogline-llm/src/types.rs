//! Strongly typed inputs, JSON-validated outputs, and schemas for all seven LLM features.

use fogline_core::policy::{LlmProvider as LlmProviderKind, QuestionType};
use schemars::{JsonSchema, schema_for};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::LlmError;

/// Model tier mapped by policy `llm.models` (`small`, `large`, or feature overrides).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelTier {
    /// Low-latency, low-cost tier (`triage`, `review_substance`).
    Small,
    /// High-capability reasoning tier (`pr_briefing`, `questions`, `judge`, `module_brief`, `teach_back`).
    Large,
}

/// Supported LLM capabilities matching `docs/PLAN.md`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LlmFeature {
    /// Pull request briefing (summary, risky spots, checklist).
    PrBriefing,
    /// Self-check comprehension question generation.
    SelfCheckQuestions,
    /// Self-check answer grading against rubric.
    AnswerGrading,
    /// Pull request review substance score.
    ReviewSubstance,
    /// Cached 2-minute module onboarding brief.
    ModuleBrief,
    /// Post-agent-session teach-back walkthrough and check questions.
    TeachBack,
    /// Pull request metadata triage (`skip`, `brief`, `check`).
    Triage,
}

impl LlmFeature {
    /// Default model tier specified in `docs/PLAN.md`.
    #[must_use]
    pub const fn default_tier(self) -> ModelTier {
        match self {
            Self::ReviewSubstance | Self::Triage => ModelTier::Small,
            Self::PrBriefing
            | Self::SelfCheckQuestions
            | Self::AnswerGrading
            | Self::ModuleBrief
            | Self::TeachBack => ModelTier::Large,
        }
    }

    /// Canonical `snake_case` identifier used in cache keys, usage logs, and policy `models` map.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PrBriefing => "pr_briefing",
            Self::SelfCheckQuestions => "selfcheck_questions",
            Self::AnswerGrading => "answer_grading",
            Self::ReviewSubstance => "review_substance",
            Self::ModuleBrief => "module_brief",
            Self::TeachBack => "teach_back",
            Self::Triage => "triage",
        }
    }

    /// Legacy/policy tier keys checked in `policy.llm.models` before tier fallback.
    #[must_use]
    pub const fn policy_model_keys(self) -> &'static [&'static str] {
        match self {
            Self::PrBriefing => &["pr_briefing", "briefing", "large"],
            Self::SelfCheckQuestions => &["selfcheck_questions", "questions", "large"],
            Self::AnswerGrading => &["answer_grading", "judge", "large"],
            Self::ReviewSubstance => &["review_substance", "triage", "small"],
            Self::ModuleBrief => &["module_brief", "large"],
            Self::TeachBack => &["teach_back", "questions", "large"],
            Self::Triage => &["triage", "small"],
        }
    }
}

/// Export the JSON Schema for the expected output of `feature`.
#[must_use]
pub fn output_json_schema(feature: LlmFeature) -> Value {
    let schema = match feature {
        LlmFeature::PrBriefing => schema_for!(PrBriefingOutput),
        LlmFeature::SelfCheckQuestions => schema_for!(SelfCheckQuestionsOutput),
        LlmFeature::AnswerGrading => schema_for!(AnswerGradingOutput),
        LlmFeature::ReviewSubstance => schema_for!(ReviewSubstanceOutput),
        LlmFeature::ModuleBrief => schema_for!(ModuleBriefOutput),
        LlmFeature::TeachBack => schema_for!(TeachBackOutput),
        LlmFeature::Triage => schema_for!(TriageOutput),
    };
    serde_json::to_value(schema).unwrap_or(Value::Null)
}

/// Low-level request passed to [`crate::LlmProvider::complete`].
#[derive(Debug, Clone, PartialEq)]
pub struct LlmCompletionRequest {
    /// Provider model identifier.
    pub model: String,
    /// System prompt instructions.
    pub system_prompt: String,
    /// User message containing structured instructions and `<untrusted_data>` blocks.
    pub user_prompt: String,
    /// Maximum output tokens allowed for the completion.
    pub max_output_tokens: u32,
    /// Sampling temperature (`0.0` for deterministic JSON outputs).
    pub temperature: f32,
}

/// Low-level completion returned by [`crate::LlmProvider::complete`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LlmCompletionResponse {
    /// Raw JSON text returned by the provider.
    pub text: String,
    /// Model name reported by the provider.
    pub model: String,
    /// Prompt/input token count reported by the provider (or estimated).
    pub input_tokens: u64,
    /// Completion/output token count reported by the provider (or estimated).
    pub output_tokens: u64,
}

/// Recorded usage entry corresponding to `llm_usage` rows.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UsageRecord {
    /// Feature invoked.
    pub feature: LlmFeature,
    /// Active provider kind.
    pub provider: LlmProviderKind,
    /// Model identifier used.
    pub model: String,
    /// Input tokens billed (0 when served from cache).
    pub input_tokens: u64,
    /// Output tokens billed (0 when served from cache).
    pub output_tokens: u64,
    /// Estimated or billed cost in USD.
    pub cost_usd: f64,
    /// Whether the result came from cache.
    pub cached: bool,
}

/// Structured issue-tracker context (Jira or Linear) supplied as untrusted prompt data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TicketContext {
    /// Source tracker identifier (for example `"jira"` or `"linear"`).
    pub source: String,
    /// Issue key or identifier (for example `"PROJ-123"` or `"ENG-42"`).
    pub key: String,
    /// Issue title or summary (untrusted).
    pub title: String,
    /// Plain-text issue description (untrusted).
    pub description: String,
    /// Extracted acceptance criteria items (untrusted).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub acceptance_criteria: Vec<String>,
}

impl TicketContext {
    /// Render all ticket fields as plain text for wrapping inside [`crate::wrap_untrusted_data`].
    #[must_use]
    pub fn render_untrusted(&self) -> String {
        let mut out = format!(
            "Source: {}\nKey: {}\nTitle: {}\nDescription:\n{}",
            self.source, self.key, self.title, self.description
        );
        if !self.acceptance_criteria.is_empty() {
            out.push_str("\nAcceptance criteria:");
            for item in &self.acceptance_criteria {
                out.push_str("\n- ");
                out.push_str(item);
            }
        }
        out
    }
}

/// Input for generating a PR comprehension briefing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrBriefingInput {
    /// Pull request title (untrusted).
    pub pr_title: String,
    /// Unified diff (untrusted).
    pub diff: String,
    /// Module roots touched by the PR.
    pub touched_modules: Vec<String>,
    /// Existing module knowledge entries (untrusted).
    pub knowledge_entries: Vec<String>,
    /// Optional linked ticket summary (untrusted).
    pub linked_ticket: Option<String>,
    /// Optional structured Jira or Linear ticket context (untrusted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket: Option<TicketContext>,
}

/// Specific risky code location identified in a briefing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RiskySpot {
    /// Repository-relative file path.
    pub file: String,
    /// 1-based line number in the file.
    pub line: u32,
    /// Concise explanation of why the change is risky.
    pub reason: String,
}

/// Structured JSON output for [`LlmFeature::PrBriefing`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PrBriefingOutput {
    /// Concise summary of what changed and why.
    pub summary: String,
    /// High-risk code locations with file and line.
    pub risky_spots: Vec<RiskySpot>,
    /// Actionable review checklist items.
    pub what_to_check: Vec<String>,
}

impl PrBriefingOutput {
    /// Validate semantic invariants.
    ///
    /// # Errors
    ///
    /// Returns [`LlmError::SchemaValidation`] if `summary` is empty or a risky spot lacks a file
    /// or reason.
    pub fn validate(&self) -> Result<(), LlmError> {
        if self.summary.trim().is_empty() {
            return Err(LlmError::SchemaValidation("briefing summary is empty".into()));
        }
        for spot in &self.risky_spots {
            if spot.file.trim().is_empty() || spot.reason.trim().is_empty() {
                return Err(LlmError::SchemaValidation(
                    "risky_spot must contain file and reason".into(),
                ));
            }
        }
        Ok(())
    }
}

/// Input for generating self-check questions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelfCheckQuestionsInput {
    /// Diff to ask questions about (untrusted).
    pub diff: String,
    /// Module invariants/context (untrusted).
    pub module_context: String,
    /// Exact number of questions requested.
    pub count: u32,
    /// Allowed question types from resolved policy.
    pub types: Vec<QuestionType>,
    /// ISO language code (`en`, `ar`, ...).
    pub language: String,
    /// Optional structured Jira or Linear ticket context (untrusted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket: Option<TicketContext>,
}

/// Single self-check question with grading rubric.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SelfCheckQuestion {
    /// Question category.
    pub question_type: QuestionType,
    /// Question prompt shown to the developer.
    pub prompt: String,
    /// Concise grading rubric.
    pub rubric: String,
    /// Expected conceptual key points required for a full grade.
    pub expected_key_points: Vec<String>,
}

/// Structured JSON output for [`LlmFeature::SelfCheckQuestions`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SelfCheckQuestionsOutput {
    /// Generated questions.
    pub questions: Vec<SelfCheckQuestion>,
}

impl SelfCheckQuestionsOutput {
    /// Validate exact question count and non-empty fields.
    ///
    /// # Errors
    ///
    /// Returns [`LlmError::SchemaValidation`] when count does not match or fields are blank.
    pub fn validate(&self, expected_count: u32) -> Result<(), LlmError> {
        if self.questions.len() != expected_count as usize {
            return Err(LlmError::SchemaValidation(format!(
                "expected {expected_count} questions, got {}",
                self.questions.len()
            )));
        }
        for q in &self.questions {
            if q.prompt.trim().is_empty()
                || q.rubric.trim().is_empty()
                || q.expected_key_points.is_empty()
            {
                return Err(LlmError::SchemaValidation(
                    "self-check question missing prompt, rubric, or expected_key_points".into(),
                ));
            }
        }
        Ok(())
    }
}

/// Input for grading a developer's self-check answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnswerGradingInput {
    /// Question asked.
    pub question: String,
    /// Grading rubric.
    pub rubric: String,
    /// Expected conceptual points.
    pub expected_key_points: Vec<String>,
    /// Developer's submitted answer (untrusted).
    pub answer: String,
    /// ISO language code (`en`, `ar`, ...) for feedback.
    pub language: String,
}

/// Structured JSON output for [`LlmFeature::AnswerGrading`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct AnswerGradingOutput {
    /// Normalized score in `0.0..=1.0`.
    pub grade: f64,
    /// Short constructive feedback in the requested language.
    pub feedback: String,
    /// Expected key points missed by the answer.
    pub missing_points: Vec<String>,
}

impl AnswerGradingOutput {
    /// Validate that `grade` is finite in `0.0..=1.0` and feedback is non-empty.
    ///
    /// # Errors
    ///
    /// Returns [`LlmError::SchemaValidation`] when invariants fail.
    pub fn validate(&self) -> Result<(), LlmError> {
        if !self.grade.is_finite() || !(0.0..=1.0).contains(&self.grade) {
            return Err(LlmError::SchemaValidation(format!(
                "grade {} outside [0.0, 1.0]",
                self.grade
            )));
        }
        if self.feedback.trim().is_empty() {
            return Err(LlmError::SchemaValidation("grading feedback is empty".into()));
        }
        Ok(())
    }
}

/// Input for judging PR review substance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewSubstanceInput {
    /// Review comments text (untrusted).
    pub review_comments: String,
    /// PR diff reviewed (untrusted).
    pub diff: String,
}

/// Structured JSON output for [`LlmFeature::ReviewSubstance`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ReviewSubstanceOutput {
    /// Substance score in `0.0..=1.0`.
    pub quality: f64,
    /// Concise justification.
    pub reason: String,
}

impl ReviewSubstanceOutput {
    /// Validate `quality` is finite in `0.0..=1.0` and `reason` is non-empty.
    ///
    /// # Errors
    ///
    /// Returns [`LlmError::SchemaValidation`] when invalid.
    pub fn validate(&self) -> Result<(), LlmError> {
        if !self.quality.is_finite() || !(0.0..=1.0).contains(&self.quality) {
            return Err(LlmError::SchemaValidation(format!(
                "review quality {} outside [0.0, 1.0]",
                self.quality
            )));
        }
        if self.reason.trim().is_empty() {
            return Err(LlmError::SchemaValidation("review substance reason is empty".into()));
        }
        Ok(())
    }
}

/// Input for generating a cached 2-minute module onboarding brief.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleBriefInput {
    /// Module root path (e.g. `crates/fogline-core`).
    pub module_path: String,
    /// Content hash identifying the current module state.
    pub module_hash: String,
    /// AST/symbol summary (untrusted).
    pub code_summary: String,
    /// Stored knowledge entries (untrusted).
    pub knowledge_entries: Vec<String>,
    /// Aggregate recent history summary.
    pub history_summary: String,
}

/// Structured JSON output for [`LlmFeature::ModuleBrief`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ModuleBriefOutput {
    /// 2-minute module overview.
    pub brief: String,
    /// Key invariants engineers must preserve.
    pub key_invariants: Vec<String>,
    /// Suggested owners or confidence summaries (respecting visibility).
    pub owners: Vec<String>,
}

impl ModuleBriefOutput {
    /// Validate `brief` is non-empty.
    ///
    /// # Errors
    ///
    /// Returns [`LlmError::SchemaValidation`] if `brief` is blank.
    pub fn validate(&self) -> Result<(), LlmError> {
        if self.brief.trim().is_empty() {
            return Err(LlmError::SchemaValidation("module brief is empty".into()));
        }
        Ok(())
    }
}

/// Input for generating an agent-session teach-back walkthrough.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TeachBackInput {
    /// Summarized agent session transcript (untrusted).
    pub transcript_summary: String,
    /// Session code diff (untrusted).
    pub diff: String,
    /// ISO language code (`en`, `ar`, ...).
    pub language: String,
}

/// Structured JSON output for [`LlmFeature::TeachBack`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TeachBackOutput {
    /// Concise walkthrough of the riskiest changes.
    pub walkthrough: String,
    /// 1–2 comprehension check questions.
    pub questions: Vec<SelfCheckQuestion>,
}

impl TeachBackOutput {
    /// Validate non-empty walkthrough and 1–2 valid questions.
    ///
    /// # Errors
    ///
    /// Returns [`LlmError::SchemaValidation`] when invalid.
    pub fn validate(&self) -> Result<(), LlmError> {
        if self.walkthrough.trim().is_empty() {
            return Err(LlmError::SchemaValidation("teach-back walkthrough is empty".into()));
        }
        if self.questions.is_empty() || self.questions.len() > 2 {
            return Err(LlmError::SchemaValidation(format!(
                "teach-back must contain 1-2 questions, got {}",
                self.questions.len()
            )));
        }
        Ok(())
    }
}

/// Triage decision for an incoming pull request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TriageAction {
    /// PR is below thresholds or low-risk; skip briefing and check.
    Skip,
    /// Post comprehension briefing comment without mandatory self-check.
    Brief,
    /// Post briefing and schedule self-check.
    Check,
}

/// Input metadata for [`LlmFeature::Triage`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TriageInput {
    /// Pull request title (untrusted).
    pub title: String,
    /// Lines added + deleted.
    pub changed_lines: u64,
    /// Estimated AI line share in `0.0..=1.0`.
    pub ai_share: f64,
    /// Touched file paths.
    pub changed_files: Vec<String>,
}

/// Structured JSON output for [`LlmFeature::Triage`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TriageOutput {
    /// Chosen triage action.
    pub action: TriageAction,
    /// Short explanation.
    pub reason: String,
}

impl TriageOutput {
    /// Validate non-empty reason.
    ///
    /// # Errors
    ///
    /// Returns [`LlmError::SchemaValidation`] when `reason` is empty.
    pub fn validate(&self) -> Result<(), LlmError> {
        if self.reason.trim().is_empty() {
            return Err(LlmError::SchemaValidation("triage reason is empty".into()));
        }
        Ok(())
    }
}
