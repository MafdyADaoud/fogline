//! Member consent: a member's own changes (`fogline consent`), each one recorded in `audit_log`,
//! and the one rule for who may be counted in shared team figures.

use std::collections::{BTreeMap, BTreeSet};

use fogline_core::VisibilityLevel;
use sqlx::Row;

use crate::error::StoreError;
use crate::models::{MemberConsent, visibility_as_str};
use crate::sqlite::SqliteStore;
use crate::visibility::may_be_counted;

/// `audit_log.target` of consent changes.
///
/// Deliberately not repository-scoped: consent belongs to the member, not a repository, and the
/// compliance report only exports entries whose target names its repository.
pub const CONSENT_AUDIT_TARGET: &str = "member_consent";

impl SqliteStore {
    /// Members who may be counted, without a name, in figures shared with other people: those who
    /// consented to `lead` visibility or wider (#82).
    ///
    /// Every team-facing expert count goes through this. On a small team a bare count can point at
    /// one person, so it needs that person's consent too.
    pub(crate) async fn countable_member_ids(&self) -> Result<BTreeSet<String>, StoreError> {
        let rows =
            sqlx::query("SELECT id, consent_json FROM members").fetch_all(self.pool()).await?;
        let mut countable = BTreeSet::new();
        for row in rows {
            let consent_json: String = row.try_get("consent_json")?;
            let consent: MemberConsent = serde_json::from_str(&consent_json)?;
            if may_be_counted(consent) {
                countable.insert(row.try_get("id")?);
            }
        }
        Ok(countable)
    }

    /// Lowercased emails of the people `countable_member_ids` allows, for figures computed
    /// straight from git history.
    ///
    /// One person can have two rows whose emails differ only in case. They are left out unless
    /// every row consents.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the query fails or stored consent JSON is invalid.
    pub async fn countable_member_emails(&self) -> Result<BTreeSet<String>, StoreError> {
        let countable = self.countable_member_ids().await?;
        let rows = sqlx::query("SELECT id, email FROM members").fetch_all(self.pool()).await?;
        let mut consenting = BTreeSet::new();
        let mut others = BTreeSet::new();
        for row in rows {
            let id: String = row.try_get("id")?;
            let email = row.try_get::<String, _>("email")?.to_lowercase();
            if countable.contains(&id) {
                consenting.insert(email)
            } else {
                others.insert(email)
            };
        }
        Ok(consenting.difference(&others).cloned().collect())
    }

    /// Current experts per module of `repo_id`, counting only `counted_members`. Modules with
    /// none are absent.
    pub(crate) async fn expert_counts_among(
        &self,
        repo_id: &str,
        expert_threshold: f64,
        counted_members: &BTreeSet<String>,
    ) -> Result<BTreeMap<String, u32>, StoreError> {
        let rows = sqlx::query(
            "SELECT cs.module_id, cs.member_id
             FROM comprehension_scores cs
             INNER JOIN modules mo ON mo.id = cs.module_id
             WHERE mo.repo_id = ? AND cs.score >= ?",
        )
        .bind(repo_id)
        .bind(expert_threshold)
        .fetch_all(self.pool())
        .await?;

        let mut counts = BTreeMap::new();
        for row in rows {
            let member_id: String = row.try_get("member_id")?;
            if counted_members.contains(&member_id) {
                *counts.entry(row.try_get("module_id")?).or_insert(0) += 1;
            }
        }
        Ok(counts)
    }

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
