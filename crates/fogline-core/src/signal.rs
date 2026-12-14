//! Signals: the append-only evidence that someone engaged with a module.

/// The kind of engagement a [`Signal`] records.
///
/// Default weights follow the *Balanced* preset. Every weight can be
/// overridden by policy; these are only the starting point.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SignalKind {
    /// Merged fix linked to an incident in the module.
    IncidentFix,
    /// Human-written lines in a commit.
    AuthoredHuman,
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
    /// Default weight under the Balanced preset.
    #[must_use]
    pub const fn default_weight(self) -> f64 {
        match self {
            Self::IncidentFix | Self::AuthoredHuman => 1.0,
            Self::ExplainBack => 0.9,
            Self::ReviewSubstantive => 0.7,
            Self::EditedAiCode | Self::AnsweredQuestion => 0.6,
            Self::TeachBack => 0.5,
            Self::RecordedDecision => 0.4,
            Self::AuthoredAiAccepted => 0.15,
            Self::BriefRead => 0.1,
            Self::ApproveOnly => 0.05,
        }
    }
}

/// One piece of evidence that a person engaged with a module.
#[derive(Debug, Clone, Copy, PartialEq)]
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
