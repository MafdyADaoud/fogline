//! Self-check persistence, AES-256-GCM encryption at rest, and owner-only read gates.

use fogline_core::SignalKind;
use sqlx::Row;

use crate::crypto::{OrgEncryptionKey, decrypt_at_rest, encrypt_at_rest};
use crate::error::StoreError;
use crate::models::{
    ModuleRecord, NewSelfCheck, PrivateSelfCheckResult, SelfCheckPromptRecord,
    SelfCheckPublicStatus, SelfCheckStatus, SelfCheckSubmission, SignalRecord, ViewerContext,
};
use crate::sqlite::SqliteStore;

fn aad_for(self_check_id: &str, member_id: &str) -> String {
    format!("{self_check_id}:{member_id}")
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0_u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

impl SqliteStore {
    /// Insert a new pending self-check session.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if serialization or the `SQLite` insert fails.
    pub async fn create_self_check(&self, check: &NewSelfCheck) -> Result<(), StoreError> {
        let module_ids_json = serde_json::to_string(&check.module_ids)?;
        sqlx::query(
            "INSERT INTO self_checks (
                id, repo_id, pr_or_session_ref, member_id, module_ids_json, questions_json,
                status, token_nonce_hash, token_expires_at, created_at
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&check.id)
        .bind(&check.repo_id)
        .bind(&check.pr_or_session_ref)
        .bind(&check.member_id)
        .bind(module_ids_json)
        .bind(&check.questions_json)
        .bind(SelfCheckStatus::Pending.as_str())
        .bind(&check.token_nonce_hash)
        .bind(check.token_expires_at)
        .bind(check.created_at)
        .execute(self.pool())
        .await?;
        Ok(())
    }

    /// Load a pending, unconsumed, unexpired self-check matching `token_nonce_hash` in constant
    /// time. Returns `Ok(None)` if missing, expired, already completed, or mismatched.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if querying `SQLite` or parsing stored columns fails.
    pub async fn load_pending_self_check(
        &self,
        id: &str,
        token_nonce_hash: &str,
        now_secs: i64,
    ) -> Result<Option<SelfCheckPromptRecord>, StoreError> {
        let Some(row) = sqlx::query(
            "SELECT id, repo_id, pr_or_session_ref, member_id, module_ids_json, questions_json,
                    status, token_nonce_hash, token_expires_at, token_consumed_at, created_at
             FROM self_checks WHERE id = ?",
        )
        .bind(id)
        .fetch_optional(self.pool())
        .await?
        else {
            return Ok(None);
        };

        let status_str: String = row.try_get("status")?;
        let status = SelfCheckStatus::parse(&status_str)
            .ok_or(StoreError::InvalidValue { field: "status", value: status_str })?;
        let consumed_at: Option<i64> = row.try_get("token_consumed_at")?;
        let expires_at: i64 = row.try_get("token_expires_at")?;
        let stored_hash: String = row.try_get("token_nonce_hash")?;

        if status != SelfCheckStatus::Pending || consumed_at.is_some() || now_secs > expires_at {
            return Ok(None);
        }
        if !ct_eq(stored_hash.as_bytes(), token_nonce_hash.as_bytes()) {
            return Ok(None);
        }

        let module_ids_json: String = row.try_get("module_ids_json")?;
        Ok(Some(SelfCheckPromptRecord {
            id: row.try_get("id")?,
            repo_id: row.try_get("repo_id")?,
            pr_or_session_ref: row.try_get("pr_or_session_ref")?,
            member_id: row.try_get("member_id")?,
            module_ids: serde_json::from_str(&module_ids_json)?,
            questions_json: row.try_get("questions_json")?,
            status,
            token_expires_at: expires_at,
            created_at: row.try_get("created_at")?,
        }))
    }

    /// Atomically encrypt answers and feedback, record the grade, and burn the one-time token.
    ///
    /// Returns `Ok(true)` if this call consumed the pending check, or `Ok(false)` if the check
    /// was missing, expired, mismatched, or already consumed.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if encryption or the `SQLite` transaction fails.
    pub async fn complete_self_check(
        &self,
        submission: &SelfCheckSubmission,
        key: &OrgEncryptionKey,
    ) -> Result<bool, StoreError> {
        let mut tx = self.pool().begin().await?;
        let Some(row) = sqlx::query("SELECT member_id FROM self_checks WHERE id = ?")
            .bind(&submission.self_check_id)
            .fetch_optional(&mut *tx)
            .await?
        else {
            return Ok(false);
        };
        let member_id: String = row.try_get("member_id")?;
        let aad = aad_for(&submission.self_check_id, &member_id);
        let answers_enc = encrypt_at_rest(key, &aad, &submission.answers_json)?;
        let feedback_enc = encrypt_at_rest(key, &aad, &submission.feedback_json)?;

        let result = sqlx::query(
            "UPDATE self_checks
             SET answers_encrypted = ?,
                 feedback_encrypted = ?,
                 grade = ?,
                 seconds_spent = ?,
                 status = ?,
                 token_consumed_at = ?,
                 completed_at = ?
             WHERE id = ?
               AND status = ?
               AND token_consumed_at IS NULL
               AND token_nonce_hash = ?
               AND token_expires_at >= ?",
        )
        .bind(answers_enc)
        .bind(feedback_enc)
        .bind(submission.grade)
        .bind(i64::from(submission.seconds_spent))
        .bind(SelfCheckStatus::Completed.as_str())
        .bind(submission.completed_at)
        .bind(submission.completed_at)
        .bind(&submission.self_check_id)
        .bind(SelfCheckStatus::Pending.as_str())
        .bind(&submission.expected_nonce_hash)
        .bind(submission.completed_at)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(result.rows_affected() == 1)
    }

    /// Return the decrypted self-check result strictly to its owner (`viewer.member_id ==
    /// self_check.member_id`).
    ///
    /// **Non-negotiable privacy invariant:** returns `Ok(None)` for every other viewer regardless
    /// of role (`Member`, `Lead`, `Admin`) or any `VisibilityLevel` / consent setting.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if querying `SQLite`, parsing JSON, or decrypting fails.
    pub async fn get_self_check_private(
        &self,
        viewer: &ViewerContext,
        id: &str,
        key: &OrgEncryptionKey,
    ) -> Result<Option<PrivateSelfCheckResult>, StoreError> {
        let Some(row) = sqlx::query(
            "SELECT id, repo_id, pr_or_session_ref, member_id, module_ids_json, questions_json,
                    answers_encrypted, feedback_encrypted, grade, seconds_spent, status,
                    created_at, completed_at
             FROM self_checks WHERE id = ?",
        )
        .bind(id)
        .fetch_optional(self.pool())
        .await?
        else {
            return Ok(None);
        };

        let member_id: String = row.try_get("member_id")?;
        if viewer.member_id != member_id {
            return Ok(None);
        }

        let status_str: String = row.try_get("status")?;
        let status = SelfCheckStatus::parse(&status_str)
            .ok_or(StoreError::InvalidValue { field: "status", value: status_str })?;
        let aad = aad_for(id, &member_id);
        let answers_enc: Option<String> = row.try_get("answers_encrypted")?;
        let feedback_enc: Option<String> = row.try_get("feedback_encrypted")?;
        let answers_json =
            answers_enc.as_deref().map(|ct| decrypt_at_rest(key, &aad, ct)).transpose()?;
        let feedback_json =
            feedback_enc.as_deref().map(|ct| decrypt_at_rest(key, &aad, ct)).transpose()?;
        let seconds_raw: Option<i64> = row.try_get("seconds_spent")?;
        let seconds_spent = seconds_raw
            .map(|v| {
                u32::try_from(v).map_err(|_| StoreError::InvalidValue {
                    field: "seconds_spent",
                    value: v.to_string(),
                })
            })
            .transpose()?;
        let module_ids_json: String = row.try_get("module_ids_json")?;

        Ok(Some(PrivateSelfCheckResult {
            id: row.try_get("id")?,
            repo_id: row.try_get("repo_id")?,
            pr_or_session_ref: row.try_get("pr_or_session_ref")?,
            member_id,
            module_ids: serde_json::from_str(&module_ids_json)?,
            questions_json: row.try_get("questions_json")?,
            answers_json,
            feedback_json,
            grade: row.try_get("grade")?,
            seconds_spent,
            status,
            created_at: row.try_get("created_at")?,
            completed_at: row.try_get("completed_at")?,
        }))
    }

    /// Return non-sensitive status metadata for a self-check (never answers, feedback, or grade).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if querying `SQLite` or parsing status fails.
    pub async fn get_self_check_status(
        &self,
        id: &str,
    ) -> Result<Option<SelfCheckPublicStatus>, StoreError> {
        let Some(row) =
            sqlx::query("SELECT id, status, completed_at FROM self_checks WHERE id = ?")
                .bind(id)
                .fetch_optional(self.pool())
                .await?
        else {
            return Ok(None);
        };
        let status_str: String = row.try_get("status")?;
        let status = SelfCheckStatus::parse(&status_str)
            .ok_or(StoreError::InvalidValue { field: "status", value: status_str })?;
        Ok(Some(SelfCheckPublicStatus {
            id: row.try_get("id")?,
            status,
            completed_at: row.try_get("completed_at")?,
        }))
    }

    /// Whether a self-check for `pr_or_session_ref` was completed in the repository stored with
    /// `repo_root_path` (the same root string `fogline scan` and `fogline check` write).
    ///
    /// Scoped to one repository, so a shared database never lets `pr:5` in one repo satisfy the
    /// gate on `pr:5` in another. Returns no grade, answers or member data.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if querying `SQLite` fails.
    pub async fn has_completed_self_check(
        &self,
        repo_root_path: &str,
        pr_or_session_ref: &str,
    ) -> Result<bool, StoreError> {
        let row = sqlx::query(
            "SELECT 1 FROM self_checks sc
             JOIN repos r ON r.id = sc.repo_id
             WHERE r.root_path = ? AND sc.pr_or_session_ref = ? AND sc.status = ?
             LIMIT 1",
        )
        .bind(repo_root_path)
        .bind(pr_or_session_ref)
        .bind(SelfCheckStatus::Completed.as_str())
        .fetch_optional(self.pool())
        .await?;
        Ok(row.is_some())
    }

    /// Fetch a module record by ID.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if querying `SQLite` or converting integer fields fails.
    pub async fn get_module(&self, module_id: &str) -> Result<Option<ModuleRecord>, StoreError> {
        let Some(row) = sqlx::query(
            "SELECT id, repo_id, root_path, name, language, criticality,
                    criticality_inputs_json, line_count, fan_in
             FROM modules WHERE id = ?",
        )
        .bind(module_id)
        .fetch_optional(self.pool())
        .await?
        else {
            return Ok(None);
        };
        let line_raw: i64 = row.try_get("line_count")?;
        let fan_raw: i64 = row.try_get("fan_in")?;
        Ok(Some(ModuleRecord {
            id: row.try_get("id")?,
            repo_id: row.try_get("repo_id")?,
            root_path: row.try_get("root_path")?,
            name: row.try_get("name")?,
            language: row.try_get("language")?,
            criticality: row.try_get("criticality")?,
            criticality_inputs_json: row.try_get("criticality_inputs_json")?,
            line_count: u64::try_from(line_raw).map_err(|_| StoreError::InvalidValue {
                field: "line_count",
                value: line_raw.to_string(),
            })?,
            fan_in: u32::try_from(fan_raw).map_err(|_| StoreError::InvalidValue {
                field: "fan_in",
                value: fan_raw.to_string(),
            })?,
        }))
    }

    /// List all signals recorded for `(member_id, module_id)`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if querying `SQLite` or parsing signal kinds fails.
    pub async fn list_member_signals_for_module(
        &self,
        member_id: &str,
        module_id: &str,
    ) -> Result<Vec<SignalRecord>, StoreError> {
        let rows = sqlx::query(
            "SELECT id, member_id, module_id, kind, quality, occurred_at, source_ref, evidence_json
             FROM signals
             WHERE member_id = ? AND module_id = ?
             ORDER BY occurred_at ASC, id ASC",
        )
        .bind(member_id)
        .bind(module_id)
        .fetch_all(self.pool())
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let kind_str: String = row.try_get("kind")?;
            let kind = SignalKind::ALL
                .into_iter()
                .find(|k| k.as_str() == kind_str)
                .ok_or(StoreError::InvalidValue { field: "kind", value: kind_str })?;
            out.push(SignalRecord {
                id: row.try_get("id")?,
                member_id: row.try_get("member_id")?,
                module_id: row.try_get("module_id")?,
                kind,
                quality: row.try_get("quality")?,
                occurred_at: row.try_get("occurred_at")?,
                source_ref: row.try_get("source_ref")?,
                evidence_json: row.try_get("evidence_json")?,
            });
        }
        Ok(out)
    }
}
