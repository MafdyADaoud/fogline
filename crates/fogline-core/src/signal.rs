//! Signals: the append-only evidence that someone engaged with a module.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// The kind of engagement a [`Signal`] records.
///
/// Default weights follow the *Balanced* preset. Every weight can be
/// overridden by policy; these are only the starting point.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum SignalKind {
    /// Merged fix linked to an incident in the module.
    IncidentFix,
    /// Human-written lines in a commit.
    AuthoredHuman,
    /// Lines in a commit with no attribution data (no AI note or trailer).
    ///
    /// Most repositories have no attribution tooling, so this is how hand-written
    /// history is credited there. It weighs less than [`Self::AuthoredHuman`]
    /// because some of those lines may have been written by an AI.
    AuthoredUnknown,
    /// Passed an explain-back self-check on a pull request.
    ExplainBack,
    /// Review comments judged substantive (an "LGTM" scores zero quality).
    ReviewSubstantive,
    /// A human later changed AI-written lines.
    EditedAiCode,
    /// Answered a teammate's question about the module.
    AnsweredQuestion,
    /// Completed a teach-back after an AI agent session.
    TeachBack,
    /// Recorded the "why" behind a change.
    RecordedDecision,
    /// Committed AI-written lines (authorship without evidence of understanding).
    AuthoredAiAccepted,
    /// Opened a module brief.
    BriefRead,
    /// Approved a pull request without any comment.
    ApproveOnly,
}

impl SignalKind {
    /// All signal kinds in canonical order.
    pub const ALL: [Self; 12] = [
        Self::IncidentFix,
        Self::AuthoredHuman,
        Self::AuthoredUnknown,
        Self::ExplainBack,
        Self::ReviewSubstantive,
        Self::EditedAiCode,
        Self::AnsweredQuestion,
        Self::TeachBack,
        Self::RecordedDecision,
        Self::AuthoredAiAccepted,
        Self::BriefRead,
        Self::ApproveOnly,
    ];

    /// Snake-case identifier matching the serialized policy key.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::IncidentFix => "incident_fix",
            Self::AuthoredHuman => "authored_human",
            Self::AuthoredUnknown => "authored_unknown",
            Self::ExplainBack => "explain_back",
            Self::ReviewSubstantive => "review_substantive",
            Self::EditedAiCode => "edited_ai_code",
            Self::AnsweredQuestion => "answered_question",
            Self::TeachBack => "teach_back",
            Self::RecordedDecision => "recorded_decision",
            Self::AuthoredAiAccepted => "authored_ai_accepted",
            Self::BriefRead => "brief_read",
            Self::ApproveOnly => "approve_only",
        }
    }

    /// Default weight under the Balanced preset.
    #[must_use]
    pub const fn default_weight(self) -> f64 {
        match self {
            Self::IncidentFix | Self::AuthoredHuman => 1.0,
            Self::ExplainBack => 0.9,
            Self::ReviewSubstantive => 0.7,
            Self::EditedAiCode | Self::AnsweredQuestion => 0.6,
            Self::AuthoredUnknown | Self::TeachBack => 0.5,
            Self::RecordedDecision => 0.4,
            Self::AuthoredAiAccepted => 0.15,
            Self::BriefRead => 0.1,
            Self::ApproveOnly => 0.05,
        }
    }
}

/// One piece of evidence that a person engaged with a module.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Signal {
    /// What kind of engagement this was.
    pub kind: SignalKind,
    /// Quality between 0 and 1 (for example an LLM grade of an answer).
    pub quality: f64,
    /// Days between the signal and the moment the score is computed.
    pub age_days: f64,
    /// Lines changed in the module since the signal happened.
    pub lines_changed_since: u64,
}
