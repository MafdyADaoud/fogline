//! The storage interface shared by the local `SQLite` store and hosted databases.

use fogline_core::{ScoringConfig, VisibilityLevel};

use crate::crypto::OrgEncryptionKey;
use crate::error::StoreError;
use crate::models::{
    AuditLogRecord, ComprehensionScoreRecord, MemberConsent, MemberRecord, MemberRole,
    ModuleRecord, NewSelfCheck, PrivateSelfCheckResult, RepoRecord, ScoreScope,
    SelfCheckPromptRecord, SelfCheckPublicStatus, SelfCheckSubmission, SignalRecord, ViewerContext,
    VisibleScore,
};
use crate::sqlite::SqliteStore;
use crate::team_ops::TeamModuleHealthRow;

/// What the gate and self-check flows, consent and team figures need from a database.
///
/// An implementation must pass every row about a member through the visibility rule in this crate
/// ([`can_view_member_score`](crate::can_view_member_score) and
/// [`may_be_counted`](crate::may_be_counted)) instead of writing its own, and must pass the
/// privacy suite (feature `privacy-suite`).
///
/// Bulk scan writes, knowledge entries and the local reports are not part of it; they stay on
/// [`SqliteStore`].
pub trait Store: Send + Sync {
    /// Insert or update a repository by `root_path`, returning its canonical stored ID.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Database`] if the query fails.
    fn upsert_repo(
        &self,
        repo: &RepoRecord,
    ) -> impl Future<Output = Result<String, StoreError>> + Send;

    /// Insert or update a member by `email`, returning their canonical stored ID.
    ///
    /// `consent` and `role` are written only when the member is first created. Re-scans must never
    /// reset a member's opt-ins or an admin's role assignment; change those with
    /// [`Self::set_member_consent`] and [`Self::set_member_role`].
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if serialization or the query fails.
    fn upsert_member(
        &self,
        member: &MemberRecord,
    ) -> impl Future<Output = Result<String, StoreError>> + Send;

    /// Insert or update a module by `(repo_id, root_path)`, returning its canonical stored ID.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if integer conversion or the query fails.
    fn upsert_module(
        &self,
        module: &ModuleRecord,
    ) -> impl Future<Output = Result<String, StoreError>> + Send;

    /// Append a signal idempotently by unique `source_ref`.
    ///
    /// Returns `true` if a new signal row was inserted, or `false` if a signal with the same
    /// `source_ref` already existed (replay is a no-op).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Database`] if the query fails.
    fn record_signal(
        &self,
        signal: &SignalRecord,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send;

    /// Insert or update a derived comprehension score for `(member_id, module_id)`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Database`] if the query fails.
    fn upsert_score(
        &self,
        score: &ComprehensionScoreRecord,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// Load a member by ID.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the query fails or stored values cannot be parsed.
    fn get_member(
        &self,
        member_id: &str,
    ) -> impl Future<Output = Result<Option<MemberRecord>, StoreError>> + Send;

    /// Fetch a module record by ID.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if querying or converting integer fields fails.
    fn get_module(
        &self,
        module_id: &str,
    ) -> impl Future<Output = Result<Option<ModuleRecord>, StoreError>> + Send;

    /// Overwrite a member's stored consent without an audit entry (seeding and tests).
    ///
    /// Member-facing code uses [`Self::change_own_visibility_consent`], which records the change.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if serialization or the query fails, or the member is unknown.
    fn set_member_consent(
        &self,
        member_id: &str,
        consent: MemberConsent,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// Set a member's role (an admin action).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the query fails or the member is unknown.
    fn set_member_role(
        &self,
        member_id: &str,
        role: MemberRole,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// Set the widest visibility `member_id` consents to, leaving their leaderboard choice alone,
    /// and write the change to `audit_log` in the same transaction.
    ///
    /// `member_id` is both the actor and the subject: callers must resolve it from the person's
    /// own identity, never from an argument naming someone else. Returns the previous level;
    /// setting the same level again changes nothing and writes no audit entry.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the member is unknown, stored consent JSON is invalid, or a query
    /// fails.
    fn change_own_visibility_consent(
        &self,
        member_id: &str,
        level: VisibilityLevel,
        at: i64,
    ) -> impl Future<Output = Result<VisibilityLevel, StoreError>> + Send;

    /// Return comprehension scores in `scope` that `viewer` is permitted to see under the
    /// policy's `visibility` level. Each member's own consent is always required on top of the
    /// policy; there is no way to bypass it.
    ///
    /// This is the single query-layer gate for individual score visibility (`AGENTS.md` /
    /// `docs/PLAN.md`): under default [`VisibilityLevel::Private`], only `viewer.member_id`'s
    /// own scores are returned.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if querying or parsing stored consent JSON fails.
    fn visible_scores(
        &self,
        viewer: &ViewerContext,
        scope: &ScoreScope,
        visibility: VisibilityLevel,
    ) -> impl Future<Output = Result<Vec<VisibleScore>, StoreError>> + Send;

    /// The viewer's own signals in `repo_id`, oldest first. Never returns another member's
    /// signals, whatever the visibility policy or consent.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the query fails or a row has an unknown signal kind.
    fn own_signals(
        &self,
        viewer: &ViewerContext,
        repo_id: &str,
    ) -> impl Future<Output = Result<Vec<SignalRecord>, StoreError>> + Send;

    /// List all signals recorded for `(member_id, module_id)`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if querying or parsing signal kinds fails.
    fn list_member_signals_for_module(
        &self,
        member_id: &str,
        module_id: &str,
    ) -> impl Future<Output = Result<Vec<SignalRecord>, StoreError>> + Send;

    /// Lines changed in `module_id` strictly after `since` (Unix seconds) by authors other
    /// than `member_id`: the change-decay input for a signal `member_id` earned at `since`.
    ///
    /// Commits whose author is unknown count as someone else's.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the query fails or the stored sum is negative.
    fn others_churn_since(
        &self,
        module_id: &str,
        member_id: &str,
        since: i64,
    ) -> impl Future<Output = Result<u64, StoreError>> + Send;

    /// Return aggregate-only team health rows for `repo_id` comparing expert counts at
    /// `period_start` against current `comprehension_scores` (`now_secs`).
    ///
    /// Only members who consented to at least `lead` visibility are counted, the viewer
    /// included: on a small team even a bare count can point at one person. The policy's own
    /// visibility level doesn't matter here, because no individual is shown.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::InvalidValue`] if `viewer.role` is [`MemberRole::Member`], or
    /// [`StoreError::Database`] if querying fails.
    fn team_module_health(
        &self,
        viewer: &ViewerContext,
        repo_id: &str,
        scoring: &ScoringConfig,
        period_start: i64,
    ) -> impl Future<Output = Result<Vec<TeamModuleHealthRow>, StoreError>> + Send;

    /// Insert a new pending self-check session.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if serialization or the insert fails.
    fn create_self_check(
        &self,
        check: &NewSelfCheck,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// Load a pending, unconsumed, unexpired self-check matching `token_nonce_hash` in constant
    /// time. Returns `Ok(None)` if missing, expired, already completed, or mismatched.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if querying or parsing stored columns fails.
    fn load_pending_self_check(
        &self,
        id: &str,
        token_nonce_hash: &str,
        now_secs: i64,
    ) -> impl Future<Output = Result<Option<SelfCheckPromptRecord>, StoreError>> + Send;

    /// Atomically encrypt answers and feedback, record the grade, and burn the one-time token.
    ///
    /// Returns `Ok(true)` if this call consumed the pending check, or `Ok(false)` if the check
    /// was missing, expired, mismatched, or already consumed.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if encryption or the transaction fails.
    fn complete_self_check(
        &self,
        submission: &SelfCheckSubmission,
        key: &OrgEncryptionKey,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send;

    /// Return the decrypted self-check result strictly to its owner (`viewer.member_id ==
    /// self_check.member_id`).
    ///
    /// **Non-negotiable privacy invariant:** returns `Ok(None)` for every other viewer regardless
    /// of role (`Member`, `Lead`, `Admin`) or any `VisibilityLevel` / consent setting.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the query, parsing JSON, or decrypting fails.
    fn get_self_check_private(
        &self,
        viewer: &ViewerContext,
        id: &str,
        key: &OrgEncryptionKey,
    ) -> impl Future<Output = Result<Option<PrivateSelfCheckResult>, StoreError>> + Send;

    /// Return non-sensitive status metadata for a self-check (never answers, feedback, or grade).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if querying or parsing status fails.
    fn get_self_check_status(
        &self,
        id: &str,
    ) -> impl Future<Output = Result<Option<SelfCheckPublicStatus>, StoreError>> + Send;

    /// Whether a self-check for `pr_or_session_ref` was completed in the repository stored with
    /// `repo_root_path` (the same root string `fogline scan` and `fogline check` write).
    ///
    /// Scoped to one repository, so a shared database never lets `pr:5` in one repo satisfy the
    /// gate on `pr:5` in another. Returns no grade, answers or member data.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if querying fails.
    fn has_completed_self_check(
        &self,
        repo_root_path: &str,
        pr_or_session_ref: &str,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send;

    /// Append an [`AuditLogRecord`] idempotently by `entry.id`.
    ///
    /// Existing audit rows are never overwritten or deleted.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Database`] if the insert fails.
    fn record_audit_log(
        &self,
        entry: &AuditLogRecord,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// List audit log entries in chronological order, optionally filtered by exact `target`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Database`] if the query fails.
    fn list_audit_logs(
        &self,
        target: Option<&str>,
    ) -> impl Future<Output = Result<Vec<AuditLogRecord>, StoreError>> + Send;
}

impl Store for SqliteStore {
    async fn upsert_repo(&self, repo: &RepoRecord) -> Result<String, StoreError> {
        SqliteStore::upsert_repo(self, repo).await
    }

    async fn upsert_member(&self, member: &MemberRecord) -> Result<String, StoreError> {
        SqliteStore::upsert_member(self, member).await
    }

    async fn upsert_module(&self, module: &ModuleRecord) -> Result<String, StoreError> {
        SqliteStore::upsert_module(self, module).await
    }

    async fn record_signal(&self, signal: &SignalRecord) -> Result<bool, StoreError> {
        SqliteStore::record_signal(self, signal).await
    }

    async fn upsert_score(&self, score: &ComprehensionScoreRecord) -> Result<(), StoreError> {
        SqliteStore::upsert_score(self, score).await
    }

    async fn get_member(&self, member_id: &str) -> Result<Option<MemberRecord>, StoreError> {
        SqliteStore::get_member(self, member_id).await
    }

    async fn get_module(&self, module_id: &str) -> Result<Option<ModuleRecord>, StoreError> {
        SqliteStore::get_module(self, module_id).await
    }

    async fn set_member_consent(
        &self,
        member_id: &str,
        consent: MemberConsent,
    ) -> Result<(), StoreError> {
        SqliteStore::set_member_consent(self, member_id, consent).await
    }

    async fn set_member_role(&self, member_id: &str, role: MemberRole) -> Result<(), StoreError> {
        SqliteStore::set_member_role(self, member_id, role).await
    }

    async fn change_own_visibility_consent(
        &self,
        member_id: &str,
        level: VisibilityLevel,
        at: i64,
    ) -> Result<VisibilityLevel, StoreError> {
        SqliteStore::change_own_visibility_consent(self, member_id, level, at).await
    }

    async fn visible_scores(
        &self,
        viewer: &ViewerContext,
        scope: &ScoreScope,
        visibility: VisibilityLevel,
    ) -> Result<Vec<VisibleScore>, StoreError> {
        SqliteStore::visible_scores(self, viewer, scope, visibility).await
    }

    async fn own_signals(
        &self,
        viewer: &ViewerContext,
        repo_id: &str,
    ) -> Result<Vec<SignalRecord>, StoreError> {
        SqliteStore::own_signals(self, viewer, repo_id).await
    }

    async fn list_member_signals_for_module(
        &self,
        member_id: &str,
        module_id: &str,
    ) -> Result<Vec<SignalRecord>, StoreError> {
        SqliteStore::list_member_signals_for_module(self, member_id, module_id).await
    }

    async fn others_churn_since(
        &self,
        module_id: &str,
        member_id: &str,
        since: i64,
    ) -> Result<u64, StoreError> {
        SqliteStore::others_churn_since(self, module_id, member_id, since).await
    }

    async fn team_module_health(
        &self,
        viewer: &ViewerContext,
        repo_id: &str,
        scoring: &ScoringConfig,
        period_start: i64,
    ) -> Result<Vec<TeamModuleHealthRow>, StoreError> {
        SqliteStore::team_module_health(self, viewer, repo_id, scoring, period_start).await
    }

    async fn create_self_check(&self, check: &NewSelfCheck) -> Result<(), StoreError> {
        SqliteStore::create_self_check(self, check).await
    }

    async fn load_pending_self_check(
        &self,
        id: &str,
        token_nonce_hash: &str,
        now_secs: i64,
    ) -> Result<Option<SelfCheckPromptRecord>, StoreError> {
        SqliteStore::load_pending_self_check(self, id, token_nonce_hash, now_secs).await
    }

    async fn complete_self_check(
        &self,
        submission: &SelfCheckSubmission,
        key: &OrgEncryptionKey,
    ) -> Result<bool, StoreError> {
        SqliteStore::complete_self_check(self, submission, key).await
    }

    async fn get_self_check_private(
        &self,
        viewer: &ViewerContext,
        id: &str,
        key: &OrgEncryptionKey,
    ) -> Result<Option<PrivateSelfCheckResult>, StoreError> {
        SqliteStore::get_self_check_private(self, viewer, id, key).await
    }

    async fn get_self_check_status(
        &self,
        id: &str,
    ) -> Result<Option<SelfCheckPublicStatus>, StoreError> {
        SqliteStore::get_self_check_status(self, id).await
    }

    async fn has_completed_self_check(
        &self,
        repo_root_path: &str,
        pr_or_session_ref: &str,
    ) -> Result<bool, StoreError> {
        SqliteStore::has_completed_self_check(self, repo_root_path, pr_or_session_ref).await
    }

    async fn record_audit_log(&self, entry: &AuditLogRecord) -> Result<(), StoreError> {
        SqliteStore::record_audit_log(self, entry).await
    }

    async fn list_audit_logs(
        &self,
        target: Option<&str>,
    ) -> Result<Vec<AuditLogRecord>, StoreError> {
        SqliteStore::list_audit_logs(self, target).await
    }
}
