//! A member's own consent changes (`fogline consent`), each one recorded in `audit_log`.

use fogline_core::VisibilityLevel;
use sqlx::Row;

use crate::error::StoreError;
use crate::models::{MemberConsent, visibility_as_str};
use crate::sqlite::SqliteStore;

/// `audit_log.target` of consent changes.
///
/// Deliberately not repository-scoped: consent belongs to the member, not a repository, and the
/// compliance report only exports entries whose target names its repository.
pub const CONSENT_AUDIT_TARGET: &str = "member_consent";

impl SqliteStore {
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
    pub async fn change_own_visibility_consent(
        &self,
        member_id: &str,
        level: VisibilityLevel,
        at: i64,
    ) -> Result<VisibilityLevel, StoreError> {
        let mut tx = self.pool().begin().await?;
        let row = sqlx::query("SELECT consent_json FROM members WHERE id = ?")
            .bind(member_id)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or_else(|| StoreError::InvalidValue {
                field: "member_id",
                value: member_id.to_string(),
            })?;
        let consent_json: String = row.try_get("consent_json")?;
        let before: MemberConsent = serde_json::from_str(&consent_json)?;
        if before.max_visibility == level {
            return Ok(level);
        }

        let after = MemberConsent { max_visibility: level, ..before };
        sqlx::query("UPDATE members SET consent_json = ? WHERE id = ?")
            .bind(serde_json::to_string(&after)?)
            .bind(member_id)
            .execute(&mut *tx)
            .await?;

        // `audit_log` is append-only, so the running count makes the ID unique even when a member
        // changes their mind twice within a second.
        let earlier: i64 =
            sqlx::query("SELECT COUNT(*) AS cnt FROM audit_log WHERE target = ? AND actor_id = ?")
                .bind(CONSENT_AUDIT_TARGET)
                .bind(member_id)
                .fetch_one(&mut *tx)
                .await?
                .try_get("cnt")?;
        let level_json =
            |l: VisibilityLevel| format!("{{\"max_visibility\":\"{}\"}}", visibility_as_str(l));
        sqlx::query(
            "INSERT INTO audit_log (id, actor_id, action, target, before_json, after_json, at)
             VALUES (?, ?, 'consent_change', ?, ?, ?, ?)",
        )
        .bind(format!("audit:consent:{member_id}:{earlier}"))
        .bind(member_id)
        .bind(CONSENT_AUDIT_TARGET)
        .bind(level_json(before.max_visibility))
        .bind(level_json(level))
        .bind(at)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(before.max_visibility)
    }
}
