//! Queries behind a member's private profile (`fogline profile`, P2-08).
//!
//! Every query here is scoped to the viewer: none can return another member's rows.

use sqlx::Row;

use crate::churn_ops::signal_from_row;
use crate::error::StoreError;
use crate::models::{SignalRecord, ViewerContext};
use crate::sqlite::SqliteStore;

impl SqliteStore {
    /// IDs of members whose email matches `email` without regard to case.
    ///
    /// More than one ID means one person's history and self-checks landed on separate rows
    /// (git keeps an email's case; the self-check flow lowers it). They are all the same person.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the query fails.
    pub async fn member_ids_for_email(&self, email: &str) -> Result<Vec<String>, StoreError> {
        let rows = sqlx::query("SELECT id FROM members WHERE lower(email) = lower(?) ORDER BY id")
            .bind(email.trim())
            .fetch_all(self.pool())
            .await?;
        rows.iter().map(|row| Ok(row.try_get("id")?)).collect()
    }

    /// The viewer's own signals in `repo_id`, oldest first. Never returns another member's
    /// signals, whatever the visibility policy or consent.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the query fails or a row has an unknown signal kind.
    pub async fn own_signals(
        &self,
        viewer: &ViewerContext,
        repo_id: &str,
    ) -> Result<Vec<SignalRecord>, StoreError> {
        let rows = sqlx::query(
            "SELECT s.id, s.member_id, s.module_id, s.kind, s.quality, s.occurred_at,
                    s.source_ref, s.evidence_json
             FROM signals s
             INNER JOIN modules mo ON mo.id = s.module_id
             WHERE s.member_id = ? AND mo.repo_id = ?
             ORDER BY s.occurred_at ASC, s.id ASC",
        )
        .bind(&viewer.member_id)
        .bind(repo_id)
        .fetch_all(self.pool())
        .await?;
        rows.iter().map(signal_from_row).collect()
    }
}
