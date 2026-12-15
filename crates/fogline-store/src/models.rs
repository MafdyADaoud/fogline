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
/// Consent is personal and always required: the member must have consented to at least the
/// policy's level, otherwise only they see their score. A policy can never show a member's
/// score more widely than that member has opted into.
pub(crate) fn can_view_member_score(
    viewer: &ViewerContext,
    target_member_id: &str,
    target_consent: MemberConsent,
    visibility: VisibilityLevel,
) -> bool {
    if viewer.member_id == target_member_id {
        return true;
    }
    let consented = target_consent.max_visibility >= visibility;
    if !consented {
        return false;
    }
    let same_team = viewer.team_member_ids.contains(target_member_id);
    match visibility {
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
