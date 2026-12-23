//! Domain records and visibility query types for `fogline-store`.

use std::collections::BTreeSet;

use fogline_core::{SignalKind, VisibilityLevel};
use serde::{Deserialize, Serialize};

/// Role of a member or viewer for visibility checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum MemberRole {
    /// Standard contributor.
    #[default]
    Member,
    /// Team lead.
    Lead,
    /// Organization administrator.
    Admin,
}

impl MemberRole {
    /// Stable lowercase representation stored in `SQLite`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Member => "member",
            Self::Lead => "lead",
            Self::Admin => "admin",
        }
    }

    /// Parse the stored lowercase representation.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "member" => Some(Self::Member),
            "lead" => Some(Self::Lead),
            "admin" => Some(Self::Admin),
            _ => None,
        }
    }

    /// Whether this role has lead-level visibility privileges.
    #[must_use]
    pub const fn is_lead_or_admin(self) -> bool {
        matches!(self, Self::Lead | Self::Admin)
    }
}

/// Per-member visibility and leaderboard opt-in flags (default: `Private`, no opt-in).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct MemberConsent {
    /// Widest individual visibility level this member has consented to.
    #[serde(default)]
    pub max_visibility: VisibilityLevel,
    /// Opt in to individual leaderboards.
    #[serde(default)]
    pub leaderboards_opt_in: bool,
}

/// Stored repository metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoRecord {
    /// Stable repository ID.
    pub id: String,
    /// Canonical repository root path.
    pub root_path: String,
    /// Display name.
    pub name: String,
    /// Default branch (for example `"main"`).
    pub default_branch: String,
    /// Deployment mode string (`"ci_only"`, `"saas"`, `"self_hosted"`).
    pub deployment_mode: String,
}

/// Stored member metadata and consent preferences.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberRecord {
    /// Stable member ID.
    pub id: String,
    /// Display name.
    pub display_name: String,
    /// Role in the team/org.
    pub role: MemberRole,
    /// Canonical email address.
    pub email: String,
    /// Platform identity mappings (JSON-serialized).
    pub identities_json: String,
    /// Per-member consent settings (private by default).
    pub consent: MemberConsent,
    /// IANA timezone string.
    pub timezone: String,
    /// Working week days (JSON-serialized).
    pub working_week_json: String,
}

/// Stored module metadata and criticality inputs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModuleRecord {
    /// Stable module ID.
    pub id: String,
    /// Owning repository ID.
    pub repo_id: String,
    /// Repository-relative module root path.
    pub root_path: String,
    /// Short module name.
    pub name: String,
    /// Primary language identifier (`"rust"`, `"typescript"`, etc.).
    pub language: String,
    /// Computed criticality score in `0.0..=1.0`.
    pub criticality: f64,
    /// Serialized criticality inputs (churn, incidents, fan-in, override).
    pub criticality_inputs_json: String,
    /// Total source lines in the module.
    pub line_count: u64,
    /// Number of internal modules importing this module.
    pub fan_in: u32,
}

/// Stored commit attribution summary (never stores source code).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitRecord {
    /// Owning repository ID.
    pub repo_id: String,
    /// Commit SHA hex digest.
    pub sha: String,
    /// Optional resolved author member ID.
    pub author_member_id: Option<String>,
    /// Commit timestamp in Unix seconds.
    pub committed_at: i64,
    /// AI-attributed added lines.
    pub ai_lines: u64,
    /// Human-attributed added lines.
    pub human_lines: u64,
    /// Unknown-authorship added lines.
    pub unknown_lines: u64,
    /// Winning attribution source (`"git_ai"`, `"note_adapter"`, `"trailer"`, `"none"`).
    pub attribution_source: String,
}

/// Lines one commit changed in one module (added plus deleted), written by `fogline scan`.
///
/// Used to apply change decay outside a scan. Counts only; never source code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleChurnRecord {
    /// Module the lines belong to.
    pub module_id: String,
    /// Commit SHA hex digest.
    pub sha: String,
    /// Commit author's member ID, if resolved.
    pub author_member_id: Option<String>,
    /// Commit timestamp in Unix seconds.
    pub committed_at: i64,
    /// Lines added plus lines deleted in the module by this commit.
    pub churn: u64,
}

/// Append-only signal row.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SignalRecord {
    /// Unique signal ID.
    pub id: String,
    /// Member who generated the signal.
    pub member_id: String,
    /// Target module ID.
    pub module_id: String,
    /// Signal kind.
    pub kind: SignalKind,
    /// Optional quality score in `0.0..=1.0` (`None` while ungraded).
    pub quality: Option<f64>,
    /// Event timestamp in Unix seconds.
    pub occurred_at: i64,
    /// Unique idempotency key (for example `"git:<repo>:<sha>:<module>"`).
    pub source_ref: String,
    /// Metadata-only JSON evidence (paths, line counts, hashes — never source code).
    pub evidence_json: String,
}

/// Derived comprehension score row for a `(member_id, module_id)` pair.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ComprehensionScoreRecord {
    /// Member ID.
    pub member_id: String,
    /// Module ID.
    pub module_id: String,
    /// Computed score in `0.0..=1.0`.
    pub score: f64,
    /// Timestamp in Unix seconds when the score was computed.
    pub computed_at: i64,
    /// Number of signals aggregated.
    pub signal_count: u32,
}

/// Caller identity and role passed to [`crate::SqliteStore::visible_scores`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViewerContext {
    /// ID of the authenticated viewer.
    pub member_id: String,
    /// Role of the authenticated viewer.
    pub role: MemberRole,
    /// Member IDs in the viewer's own team (used for the `lead` and `team` levels).
    pub team_member_ids: BTreeSet<String>,
}

/// Scope filter for [`crate::SqliteStore::visible_scores`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScoreScope {
    /// All modules in a repository.
    Repo(String),
    /// One specific module in a repository.
    Module {
        /// Repository ID.
        repo_id: String,
        /// Module ID.
        module_id: String,
    },
}

/// A comprehension score authorized for a viewer by [`crate::SqliteStore::visible_scores`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VisibleScore {
    /// Member ID owning the score.
    pub member_id: String,
    /// Module ID.
    pub module_id: String,
    /// Comprehension score in `0.0..=1.0`.
    pub score: f64,
    /// Computation timestamp in Unix seconds.
    pub computed_at: i64,
    /// Aggregated signal count.
    pub signal_count: u32,
}

/// Decide whether `viewer` may see another member's individual score.
///
/// Visibility is a strict ladder, `private < lead < team < public`, where each level includes
/// everyone the one before it does:
///
/// - `private`: only the member.
/// - `lead`: the member's own team lead(s) and org admins.
/// - `team`: everyone on the member's team, plus org admins.
/// - `public`: everyone in the organization.
///
/// Consent is personal and always required. The policy level is a cap and the member's consent is
/// their own choice below it, so the score is shown at the narrower of the two: a member who
/// consented to `lead` under a `team` policy is seen by their lead and admins, not by teammates.
/// Neither side can widen the other.
pub(crate) fn can_view_member_score(
    viewer: &ViewerContext,
    target_member_id: &str,
    target_consent: MemberConsent,
    visibility: VisibilityLevel,
) -> bool {
    if viewer.member_id == target_member_id {
        return true;
    }
    let same_team = viewer.team_member_ids.contains(target_member_id);
    match visibility.min(target_consent.max_visibility) {
        VisibilityLevel::Private => false,
        VisibilityLevel::Lead => match viewer.role {
            MemberRole::Admin => true,
            MemberRole::Lead => same_team,
            MemberRole::Member => false,
        },
        VisibilityLevel::Team => viewer.role == MemberRole::Admin || same_team,
        VisibilityLevel::Public => true,
    }
}

/// Lifecycle state of a stored self-check session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SelfCheckStatus {
    /// Waiting for the developer to open the one-time link and submit answers.
    Pending,
    /// Answers submitted, graded, encrypted at rest, and one-time link burned.
    Completed,
    /// Link expired before submission.
    Expired,
}

impl SelfCheckStatus {
    /// Stable lowercase representation stored in `SQLite`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Completed => "completed",
            Self::Expired => "expired",
        }
    }

    /// Parse the stored lowercase representation.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "pending" => Some(Self::Pending),
            "completed" => Some(Self::Completed),
            "expired" => Some(Self::Expired),
            _ => None,
        }
    }
}

/// Input parameters for creating a pending self-check session (never stores source code).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewSelfCheck {
    /// Unique self-check session ID.
    pub id: String,
    /// Owning repository ID.
    pub repo_id: String,
    /// Pull request or session reference string (for example `"pr:42"` or `"diff:HEAD~1"`).
    pub pr_or_session_ref: String,
    /// Target developer member ID.
    pub member_id: String,
    /// Module IDs covered by this self-check.
    pub module_ids: Vec<String>,
    /// JSON-encoded questions (and rubrics kept strictly server-side).
    pub questions_json: String,
    /// SHA-256 hex digest of the one-time link nonce (never the raw token).
    pub token_nonce_hash: String,
    /// Unix timestamp (seconds) after which the link expires.
    pub token_expires_at: i64,
    /// Creation timestamp (Unix seconds).
    pub created_at: i64,
}

/// Graded self-check submission written atomically when consuming a one-time link.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SelfCheckSubmission {
    /// Target self-check session ID.
    pub self_check_id: String,
    /// Expected SHA-256 hex digest of the presented one-time link nonce.
    pub expected_nonce_hash: String,
    /// Developer's answers as JSON (encrypted at rest before storage).
    pub answers_json: String,
    /// Grading feedback as JSON (encrypted at rest before storage).
    pub feedback_json: String,
    /// Mean normalized grade in `0.0..=1.0`.
    pub grade: f64,
    /// Elapsed time spent answering in seconds.
    pub seconds_spent: u32,
    /// Completion timestamp (Unix seconds).
    pub completed_at: i64,
}

/// Pending prompt data loaded when verifying an unconsumed one-time link.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelfCheckPromptRecord {
    /// Self-check session ID.
    pub id: String,
    /// Owning repository ID.
    pub repo_id: String,
    /// PR or session reference.
    pub pr_or_session_ref: String,
    /// Owner member ID.
    pub member_id: String,
    /// Covered module IDs.
    pub module_ids: Vec<String>,
    /// Stored questions JSON.
    pub questions_json: String,
    /// Current status (`Pending`).
    pub status: SelfCheckStatus,
    /// Expiry timestamp (Unix seconds).
    pub token_expires_at: i64,
    /// Creation timestamp (Unix seconds).
    pub created_at: i64,
}

/// Owner-only decrypted self-check record returned exclusively to `self_check.member_id`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PrivateSelfCheckResult {
    /// Self-check session ID.
    pub id: String,
    /// Owning repository ID.
    pub repo_id: String,
    /// PR or session reference.
    pub pr_or_session_ref: String,
    /// Owner member ID.
    pub member_id: String,
    /// Covered module IDs.
    pub module_ids: Vec<String>,
    /// Stored questions JSON.
    pub questions_json: String,
    /// Decrypted answers JSON (when completed).
    pub answers_json: Option<String>,
    /// Decrypted grading feedback JSON (when completed).
    pub feedback_json: Option<String>,
    /// Mean normalized grade in `0.0..=1.0` (when completed).
    pub grade: Option<f64>,
    /// Elapsed time in seconds (when completed).
    pub seconds_spent: Option<u32>,
    /// Current lifecycle status.
    pub status: SelfCheckStatus,
    /// Creation timestamp (Unix seconds).
    pub created_at: i64,
    /// Completion timestamp (Unix seconds, when completed).
    pub completed_at: Option<i64>,
}

/// Non-sensitive completion status exposed for gates/UI (never contains answers, feedback, or
/// grade).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelfCheckPublicStatus {
    /// Self-check session ID.
    pub id: String,
    /// Current lifecycle status.
    pub status: SelfCheckStatus,
    /// Completion timestamp (Unix seconds, when completed).
    pub completed_at: Option<i64>,
}

/// Append-only audit log entry recording policy changes, gate bypasses, and visibility changes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditLogRecord {
    /// Unique audit log entry ID.
    pub id: String,
    /// Actor identifier (for example platform login or member ID).
    pub actor_id: String,
    /// Action name (for example `"gate_bypass"` or `"gate_bypass_rejected"`).
    pub action: String,
    /// Target resource (for example `"owner/repo#42"`).
    pub target: String,
    /// Optional JSON snapshot before the action.
    pub before_json: Option<String>,
    /// Optional JSON snapshot after the action.
    pub after_json: Option<String>,
    /// Event timestamp in Unix seconds (UTC).
    pub at: i64,
}

/// Raw stored row from the `knowledge` table (`text_encrypted` is AES-256-GCM ciphertext).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnowledgeRecord {
    /// Unique knowledge entry ID.
    pub id: String,
    /// Owning repository ID.
    pub repo_id: String,
    /// Associated module ID.
    pub module_id: String,
    /// Author member ID.
    pub member_id: String,
    /// Entry kind (for example `"explain_back"`, `"decision"`, `"review_answer"`).
    pub kind: String,
    /// AES-256-GCM encrypted entry text.
    pub text_encrypted: String,
    /// Author-chosen visibility ceiling for this entry.
    pub visibility: VisibilityLevel,
    /// Creation timestamp in Unix seconds (UTC).
    pub created_at: i64,
}

/// Input parameters for recording a new knowledge entry (encrypted at rest before storage).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewKnowledgeEntry {
    /// Unique knowledge entry ID.
    pub id: String,
    /// Owning repository ID.
    pub repo_id: String,
    /// Associated module ID.
    pub module_id: String,
    /// Author member ID.
    pub member_id: String,
    /// Entry kind (for example `"explain_back"`, `"decision"`, `"review_answer"`).
    pub kind: String,
    /// Plaintext body to encrypt at rest. Never store source code unless `data.store_snippets` is
    /// `true`.
    pub text: String,
    /// Author-chosen visibility ceiling for this entry (default: [`VisibilityLevel::Private`]).
    pub visibility: VisibilityLevel,
    /// Creation timestamp in Unix seconds (UTC).
    pub created_at: i64,
}

/// Decrypted knowledge entry authorized for a viewer by
/// [`crate::SqliteStore::search_visible_knowledge`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VisibleKnowledgeEntry {
    /// Unique knowledge entry ID.
    pub id: String,
    /// Owning repository ID.
    pub repo_id: String,
    /// Associated module ID.
    pub module_id: String,
    /// Repository-relative module root path.
    pub module_path: String,
    /// Author member ID.
    pub member_id: String,
    /// Entry kind.
    pub kind: String,
    /// Decrypted text body.
    pub text: String,
    /// Author-chosen visibility ceiling for this entry.
    pub visibility: VisibilityLevel,
    /// Creation timestamp in Unix seconds (UTC).
    pub created_at: i64,
}

/// Aggregate-only module statistics (contains no member IDs, names, emails, or individual scores).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModuleAggregateStats {
    /// Module ID.
    pub module_id: String,
    /// Repository-relative module root path.
    pub root_path: String,
    /// Short module name.
    pub name: String,
    /// Primary language label.
    pub language: String,
    /// Source line count.
    pub line_count: u64,
    /// Cross-module import fan-in.
    pub fan_in: u32,
    /// Normalized criticality in `0.0..=1.0`.
    pub criticality: f64,
    /// Number of members with comprehension score `>= expert_threshold`.
    pub expert_count: u32,
    /// Highest comprehension score on this module (`0.0` when no scores exist).
    pub best_score: f64,
    /// Repository-level AI line share (`0.0..=1.0`; `0.0` if no commits are stored).
    pub ai_share: f64,
}

/// Decide whether `viewer` may read a knowledge entry owned by `owner_id`.
///
/// The owner always sees their own entry. For any other viewer, **both** the entry's own
/// visibility AND the resolved policy visibility must permit `viewer` (and neither may be
/// `private`), and the owner's personal consent must allow it. The entry is therefore shown at the
/// narrowest of the three levels.
pub(crate) fn can_view_knowledge(
    viewer: &ViewerContext,
    owner_id: &str,
    owner_consent: MemberConsent,
    entry_visibility: VisibilityLevel,
    policy_visibility: VisibilityLevel,
) -> bool {
    if viewer.member_id == owner_id {
        return true;
    }
    if entry_visibility == VisibilityLevel::Private || policy_visibility == VisibilityLevel::Private
    {
        return false;
    }
    can_view_member_score(viewer, owner_id, owner_consent, entry_visibility)
        && can_view_member_score(viewer, owner_id, owner_consent, policy_visibility)
}

/// Stable lowercase representation of [`VisibilityLevel`] stored in `SQLite`.
pub(crate) const fn visibility_as_str(level: VisibilityLevel) -> &'static str {
    match level {
        VisibilityLevel::Private => "private",
        VisibilityLevel::Lead => "lead",
        VisibilityLevel::Team => "team",
        VisibilityLevel::Public => "public",
    }
}

/// Parse a stored lowercase [`VisibilityLevel`].
pub(crate) fn parse_visibility(value: &str) -> Option<VisibilityLevel> {
    match value {
        "private" => Some(VisibilityLevel::Private),
        "lead" => Some(VisibilityLevel::Lead),
        "team" => Some(VisibilityLevel::Team),
        "public" => Some(VisibilityLevel::Public),
        _ => None,
    }
}
