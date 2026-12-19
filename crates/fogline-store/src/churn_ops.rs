//! Module churn and recorded-signal queries, so scores computed outside a scan (self-check)
//! and scores computed by a scan use the same evidence and the same change decay.

use fogline_core::SignalKind;
use sqlx::Row;
use sqlx::sqlite::SqliteRow;

use crate::error::StoreError;
use crate::models::{ModuleChurnRecord, SignalRecord};
use crate::sqlite::{ScanWriter, SqliteStore};

/// Prefix of `source_ref` for signals a scan derives from git history.
///
/// A scan recomputes these from history on every run; every other signal (self-checks today,
/// reviews and incidents later) exists only in the signal log and must be read back from it.
pub const HISTORY_SOURCE_PREFIX: &str = "git:";

pub(crate) fn signal_from_row(row: &SqliteRow) -> Result<SignalRecord, StoreError> {
    let kind_str: String = row.try_get("kind")?;
    let kind = SignalKind::ALL
        .into_iter()
        .find(|k| k.as_str() == kind_str)
        .ok_or(StoreError::InvalidValue { field: "kind", value: kind_str })?;
    Ok(SignalRecord {
        id: row.try_get("id")?,
        member_id: row.try_get("member_id")?,
        module_id: row.try_get("module_id")?,
        kind,
        quality: row.try_get("quality")?,
        occurred_at: row.try_get("occurred_at")?,
        source_ref: row.try_get("source_ref")?,
        evidence_json: row.try_get("evidence_json")?,
    })
}

impl SqliteStore {
    /// Signals in `repo_id` that a scan does not derive from git history (their `source_ref`
    /// does not start with [`HISTORY_SOURCE_PREFIX`]), oldest first.
    ///
    /// For internal scoring only: this returns every member's rows, so never show the result
    /// to a person without a visibility check.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the query fails or a row has an unknown signal kind.
    pub async fn list_signals_outside_history(
        &self,
        repo_id: &str,
    ) -> Result<Vec<SignalRecord>, StoreError> {
        let rows = sqlx::query(
            "SELECT s.id, s.member_id, s.module_id, s.kind, s.quality, s.occurred_at,
                    s.source_ref, s.evidence_json
             FROM signals s
             INNER JOIN modules mo ON mo.id = s.module_id
             WHERE mo.repo_id = ? AND substr(s.source_ref, 1, ?) != ?
             ORDER BY s.occurred_at ASC, s.id ASC",
        )
        .bind(repo_id)
        .bind(i64::try_from(HISTORY_SOURCE_PREFIX.len()).unwrap_or(i64::MAX))
        .bind(HISTORY_SOURCE_PREFIX)
        .fetch_all(self.pool())
        .await?;
        rows.iter().map(signal_from_row).collect()
    }

    /// Lines changed in `module_id` strictly after `since` (Unix seconds) by authors other
    /// than `member_id`: the change-decay input for a signal `member_id` earned at `since`.
    ///
    /// Commits whose author is unknown count as someone else's.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the query fails or the stored sum is negative.
    pub async fn others_churn_since(
        &self,
        module_id: &str,
        member_id: &str,
        since: i64,
    ) -> Result<u64, StoreError> {
        let row = sqlx::query(
            "SELECT COALESCE(SUM(churn), 0) AS total
             FROM module_churn
             WHERE module_id = ? AND committed_at > ?
               AND (author_member_id IS NULL OR author_member_id != ?)",
        )
        .bind(module_id)
        .bind(since)
        .bind(member_id)
        .fetch_one(self.pool())
        .await?;
        let total: i64 = row.try_get("total")?;
        u64::try_from(total)
            .map_err(|_| StoreError::InvalidValue { field: "churn", value: total.to_string() })
    }
}

impl ScanWriter {
    /// Record how many lines one commit changed in one module. Re-running is idempotent.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the query fails or `churn` does not fit in `i64`.
    pub async fn upsert_module_churn(
        &mut self,
        churn: &ModuleChurnRecord,
    ) -> Result<(), StoreError> {
        let lines = i64::try_from(churn.churn).map_err(|_| StoreError::InvalidValue {
            field: "churn",
            value: churn.churn.to_string(),
        })?;
        sqlx::query(
            "INSERT INTO module_churn (module_id, sha, author_member_id, committed_at, churn)
             VALUES (?, ?, ?, ?, ?)
             ON CONFLICT(module_id, sha) DO UPDATE SET
                 author_member_id = excluded.author_member_id,
                 committed_at = excluded.committed_at,
                 churn = excluded.churn",
        )
        .bind(&churn.module_id)
        .bind(&churn.sha)
        .bind(&churn.author_member_id)
        .bind(churn.committed_at)
        .bind(lines)
        .execute(&mut *self.tx)
        .await?;
        Ok(())
    }
}
