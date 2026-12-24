//! # fogline-store
//!
//! Storage: `SQLite` with embedded migrations for local CLI/CI scans, enforcing
//! idempotent writes and privacy-checked score queries (`visible_scores`).

mod churn_ops;
mod compliance_ops;
mod consent_ops;
mod crypto;
mod error;
mod incident_ops;
mod knowledge_ops;
mod models;
mod profile_ops;
mod selfcheck_ops;
mod sqlite;
mod team_ops;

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
pub use team_ops::TeamModuleHealthRow;
