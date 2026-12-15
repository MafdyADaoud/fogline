//! # fogline-store
//!
//! Storage: `SQLite` with embedded migrations for local CLI/CI scans, enforcing
//! idempotent writes and privacy-checked score queries (`visible_scores`).

mod error;
mod models;
mod sqlite;

pub use fogline_core as core;

pub use error::StoreError;
pub use models::{
    CommitRecord, ComprehensionScoreRecord, MemberConsent, MemberRecord, MemberRole, ModuleRecord,
    RepoRecord, ScoreScope, SignalRecord, ViewerContext, VisibleScore,
};
pub use sqlite::{ScanWriter, SqliteStore};
