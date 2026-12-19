//! # fogline-store
//!
//! Storage: `SQLite` with embedded migrations for local CLI/CI scans, enforcing
//! idempotent writes and privacy-checked score queries (`visible_scores`).

mod churn_ops;
mod crypto;
mod error;
mod models;
mod profile_ops;
mod selfcheck_ops;
mod sqlite;

pub use fogline_core as core;

pub use churn_ops::HISTORY_SOURCE_PREFIX;
pub use crypto::{OrgEncryptionKey, decrypt_at_rest, encrypt_at_rest};
pub use error::StoreError;
pub use models::{
    AuditLogRecord, CommitRecord, ComprehensionScoreRecord, MemberConsent, MemberRecord,
    MemberRole, ModuleChurnRecord, ModuleRecord, NewSelfCheck, PrivateSelfCheckResult, RepoRecord,
    ScoreScope, SelfCheckPromptRecord, SelfCheckPublicStatus, SelfCheckStatus, SelfCheckSubmission,
    SignalRecord, ViewerContext, VisibleScore,
};
pub use sqlite::{ScanWriter, SqliteStore};
