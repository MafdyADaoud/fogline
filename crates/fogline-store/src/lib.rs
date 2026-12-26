//! # fogline-store
//!
//! Storage: `SQLite` with embedded migrations for local CLI/CI scans, enforcing
//! idempotent writes and privacy-checked score queries (`visible_scores`).
//!
//! Other databases implement [`Store`], filter with the visibility rule exported here, and prove
//! it by running the privacy suite (feature `privacy-suite`).

mod churn_ops;
mod compliance_ops;
mod consent_ops;
mod crypto;
mod error;
mod incident_ops;
mod knowledge_ops;
mod models;
#[cfg(feature = "privacy-suite")]
pub mod privacy_suite;
mod profile_ops;
mod selfcheck_ops;
mod sqlite;
mod store;
mod team_ops;
mod visibility;

pub use fogline_core as core;

pub use churn_ops::HISTORY_SOURCE_PREFIX;
pub use compliance_ops::{
    ComplianceAuditEntry, ComplianceModuleRow, ComplianceReportData, ComplianceSignalCounts,
    pseudonymize_actor,
};
pub use consent_ops::CONSENT_AUDIT_TARGET;
pub use crypto::{OrgEncryptionKey, decrypt_at_rest, encrypt_at_rest};
pub use error::StoreError;
pub use incident_ops::{IncidentMatch, ModuleIncidentStats};
pub use models::{
    AuditLogRecord, CommitRecord, ComprehensionScoreRecord, KnowledgeRecord, MemberConsent,
    MemberRecord, MemberRole, ModuleAggregateStats, ModuleChurnRecord, ModuleRecord,
    NewKnowledgeEntry, NewSelfCheck, PrivateSelfCheckResult, RepoRecord, ScoreScope,
    SelfCheckPromptRecord, SelfCheckPublicStatus, SelfCheckStatus, SelfCheckSubmission,
    SignalRecord, ViewerContext, VisibleKnowledgeEntry, VisibleScore,
};
pub use sqlite::{ScanWriter, SqliteStore};
pub use store::Store;
pub use team_ops::{TeamHealthData, TeamModuleHealthRow, team_health_rows};
pub use visibility::{can_view_knowledge, can_view_member_score, in_team_scope, may_be_counted};
