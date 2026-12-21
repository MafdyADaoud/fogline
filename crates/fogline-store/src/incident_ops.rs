//! Aggregate-only incident statistics and module criticality updates (`P5-05`).
//!
//! [`ModuleIncidentStats`] contains zero member IDs, display names, emails, or individual scores
//! (not even `best_score`).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sqlx::Row;

use crate::error::StoreError;
use crate::sqlite::SqliteStore;

/// Aggregate-only module statistics enriched with recent `incident_fix` counts.
///
/// By construction this struct holds **no** member IDs, names, emails, or individual scores.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModuleIncidentStats {
    /// Module ID.
    pub module_id: String,
    /// Repository-relative module root path.
    pub root_path: String,
    /// Short module name.
    pub name: String,
    /// Primary language label.
    pub language: String,
    /// Source line count.
    pub line_count: u64,
    /// Computed criticality score in `0.0..=1.0`.
    pub criticality: f64,
    /// Serialized criticality inputs (`churn`, `incidents`, `fanin`, `override_boost`).
    pub criticality_inputs_json: String,
    /// Repository-level AI line share (`0.0..=1.0`; `0.0` when no commits are stored).
    pub ai_share: f64,
    /// Number of members with comprehension score `>= expert_threshold`.
    pub experts: u32,
    /// Number of `incident_fix` signals recorded for this module at or after `since_secs`.
    pub incident_fix_count_window: u32,
    /// Most recent `incident_fix` signal timestamp in Unix seconds within the window, if any.
    pub last_incident_at: Option<i64>,
}

impl SqliteStore {
    /// Update a module's stored `criticality` (`0.0..=1.0`) and `criticality_inputs_json`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::InvalidValue`] if `criticality` is non-finite or outside `0.0..=1.0`,
    /// or if `module_id` does not exist. Returns [`StoreError::Database`] if the update fails.
    pub async fn update_module_criticality(
        &self,
        module_id: &str,
        criticality: f64,
        criticality_inputs_json: &str,
    ) -> Result<(), StoreError> {
        if !criticality.is_finite() || !(0.0..=1.0).contains(&criticality) {
            return Err(StoreError::InvalidValue {
                field: "criticality",
                value: criticality.to_string(),
            });
        }
        let result = sqlx::query(
            "UPDATE modules
             SET criticality = ?, criticality_inputs_json = ?
             WHERE id = ?",
        )
        .bind(criticality)
        .bind(criticality_inputs_json)
        .bind(module_id)
        .execute(self.pool())
        .await?;
        if result.rows_affected() == 0 {
            return Err(StoreError::InvalidValue {
                field: "module_id",
                value: module_id.to_string(),
            });
        }
        Ok(())
    }

    /// List aggregate-only module incident statistics for `repo_id` over signals occurring at or
    /// after `since_secs`.
    ///
    /// Expert counts and `incident_fix` counts are queried separately to avoid join multiplication
    /// across `comprehension_scores` and `signals`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if querying `SQLite` or converting integer fields fails.
    pub async fn list_module_incident_stats(
        &self,
        repo_id: &str,
        since_secs: i64,
        expert_threshold: f64,
    ) -> Result<Vec<ModuleIncidentStats>, StoreError> {
        let ai_share = self.incident_repo_ai_share(repo_id).await?;

        let module_rows = sqlx::query(
            "SELECT mo.id, mo.root_path, mo.name, mo.language, mo.line_count,
                    mo.criticality, mo.criticality_inputs_json,
                    COUNT(CASE WHEN cs.score >= ? THEN 1 END) AS experts
             FROM modules mo
             LEFT JOIN comprehension_scores cs ON cs.module_id = mo.id
             WHERE mo.repo_id = ?
             GROUP BY mo.id, mo.root_path, mo.name, mo.language, mo.line_count,
                      mo.criticality, mo.criticality_inputs_json
             ORDER BY mo.root_path ASC",
        )
        .bind(expert_threshold)
        .bind(repo_id)
        .fetch_all(self.pool())
        .await?;

        let incident_rows = sqlx::query(
            "SELECT s.module_id,
                    COUNT(*) AS incident_count,
                    MAX(s.occurred_at) AS last_incident_at
             FROM signals s
             INNER JOIN modules mo ON mo.id = s.module_id
             WHERE mo.repo_id = ? AND s.kind = 'incident_fix' AND s.occurred_at >= ?
             GROUP BY s.module_id",
        )
        .bind(repo_id)
        .bind(since_secs)
        .fetch_all(self.pool())
        .await?;

        let mut incidents_by_module: BTreeMap<String, (u32, Option<i64>)> = BTreeMap::new();
        for row in incident_rows {
            let module_id: String = row.try_get("module_id")?;
            let count_raw: i64 = row.try_get("incident_count")?;
            let count = u32::try_from(count_raw).map_err(|_| StoreError::InvalidValue {
                field: "incident_fix_count_window",
                value: count_raw.to_string(),
            })?;
            let last_at: Option<i64> = row.try_get("last_incident_at")?;
            incidents_by_module.insert(module_id, (count, last_at));
        }

        let mut stats = Vec::with_capacity(module_rows.len());
        for row in module_rows {
            let module_id: String = row.try_get("id")?;
            let line_raw: i64 = row.try_get("line_count")?;
            let experts_raw: i64 = row.try_get("experts")?;
            let (incident_fix_count_window, last_incident_at) =
                incidents_by_module.get(&module_id).copied().unwrap_or((0, None));
            stats.push(ModuleIncidentStats {
                module_id,
                root_path: row.try_get("root_path")?,
                name: row.try_get("name")?,
                language: row.try_get("language")?,
                line_count: u64::try_from(line_raw).map_err(|_| StoreError::InvalidValue {
                    field: "line_count",
                    value: line_raw.to_string(),
                })?,
                criticality: row.try_get("criticality")?,
                criticality_inputs_json: row.try_get("criticality_inputs_json")?,
                ai_share,
                experts: u32::try_from(experts_raw).map_err(|_| StoreError::InvalidValue {
                    field: "experts",
                    value: experts_raw.to_string(),
                })?,
                incident_fix_count_window,
                last_incident_at,
            });
        }
        Ok(stats)
    }

    async fn incident_repo_ai_share(&self, repo_id: &str) -> Result<f64, StoreError> {
        let row = sqlx::query(
            "SELECT COALESCE(SUM(ai_lines), 0) AS ai,
                    COALESCE(SUM(human_lines), 0) AS human,
                    COALESCE(SUM(unknown_lines), 0) AS unk
             FROM commits WHERE repo_id = ?",
        )
        .bind(repo_id)
        .fetch_one(self.pool())
        .await?;
        let ai: i64 = row.try_get("ai")?;
        let human: i64 = row.try_get("human")?;
        let unk: i64 = row.try_get("unk")?;
        let total = ai.saturating_add(human).saturating_add(unk);
        if total <= 0 {
            return Ok(0.0);
        }
        #[allow(clippy::cast_precision_loss)]
        Ok(ai.max(0) as f64 / total as f64)
    }
}

#[cfg(test)]
mod tests {
    use fogline_core::SignalKind;

    use crate::{
        CommitRecord, ComprehensionScoreRecord, MemberConsent, MemberRecord, MemberRole,
        ModuleRecord, RepoRecord, SignalRecord, SqliteStore,
    };

    async fn seed_repo(store: &SqliteStore) {
        store
            .upsert_repo(&RepoRecord {
                id: "repo:demo".into(),
                root_path: "/tmp/demo".into(),
                name: "demo".into(),
                default_branch: "main".into(),
                deployment_mode: "ci_only".into(),
            })
            .await
            .expect("upsert repo");

        for (id, name, email) in [
            ("member:alice", "Alice Secret", "alice.secret@example.com"),
            ("member:bob", "Bob Secret", "bob.secret@example.com"),
        ] {
            store
                .upsert_member(&MemberRecord {
                    id: id.into(),
                    display_name: name.into(),
                    role: MemberRole::Member,
                    email: email.into(),
                    identities_json: "{}".into(),
                    consent: MemberConsent::default(),
                    timezone: "UTC".into(),
                    working_week_json: "[]".into(),
                })
                .await
                .expect("upsert member");
        }

        store
            .upsert_module(&ModuleRecord {
                id: "mod:auth".into(),
                repo_id: "repo:demo".into(),
                root_path: "src/auth".into(),
                name: "auth".into(),
                language: "rust".into(),
                criticality: 0.4,
                criticality_inputs_json:
                    r#"{"churn":0.5,"incidents":0.0,"fanin":0.2,"override_boost":0.0}"#.into(),
                line_count: 500,
                fan_in: 3,
            })
            .await
            .expect("upsert mod:auth");

        store
            .upsert_module(&ModuleRecord {
                id: "mod:billing".into(),
                repo_id: "repo:demo".into(),
                root_path: "src/billing".into(),
                name: "billing".into(),
                language: "rust".into(),
                criticality: 0.2,
                criticality_inputs_json: "{}".into(),
                line_count: 300,
                fan_in: 1,
            })
            .await
            .expect("upsert mod:billing");

        store
            .upsert_commit(&CommitRecord {
                repo_id: "repo:demo".into(),
                sha: "abc123".into(),
                author_member_id: Some("member:alice".into()),
                committed_at: 1_700_000_000,
                ai_lines: 60,
                human_lines: 30,
                unknown_lines: 10,
                attribution_source: "trailer".into(),
            })
            .await
            .expect("upsert commit");
    }

    #[tokio::test]
    async fn update_module_criticality_updates_row_and_rejects_invalid_inputs() {
        let store = SqliteStore::open_in_memory().await.expect("open");
        seed_repo(&store).await;

        let inputs = r#"{"churn":0.5,"incidents":1.0,"fanin":0.2,"override_boost":0.0}"#;
        store
            .update_module_criticality("mod:auth", 0.64, inputs)
            .await
            .expect("update criticality");
        let updated = store.get_module("mod:auth").await.expect("get").expect("exists");
        assert!((updated.criticality - 0.64).abs() < 1e-9);
        assert_eq!(updated.criticality_inputs_json, inputs);

        assert!(store.update_module_criticality("mod:missing", 0.5, "{}").await.is_err());
        assert!(store.update_module_criticality("mod:auth", 1.2, "{}").await.is_err());
        assert!(store.update_module_criticality("mod:auth", -0.1, "{}").await.is_err());
        assert!(store.update_module_criticality("mod:auth", f64::NAN, "{}").await.is_err());
    }

    #[tokio::test]
    async fn list_module_incident_stats_aggregates_without_join_multiplication_or_member_data() {
        let store = SqliteStore::open_in_memory().await.expect("open");
        seed_repo(&store).await;

        store
            .upsert_score(&ComprehensionScoreRecord {
                member_id: "member:alice".into(),
                module_id: "mod:auth".into(),
                score: 0.95,
                computed_at: 1_700_000_000,
                signal_count: 3,
            })
            .await
            .expect("alice score");
        store
            .upsert_score(&ComprehensionScoreRecord {
                member_id: "member:bob".into(),
                module_id: "mod:auth".into(),
                score: 0.12,
                computed_at: 1_700_000_000,
                signal_count: 1,
            })
            .await
            .expect("bob score");

        // 2 incident_fix signals in window + 1 older outside window + 1 non-incident signal.
        for (id, kind, at) in [
            ("sig:inc:old", SignalKind::IncidentFix, 1_699_000_000),
            ("sig:inc:1", SignalKind::IncidentFix, 1_700_001_000),
            ("sig:inc:2", SignalKind::IncidentFix, 1_700_005_000),
            ("sig:human:1", SignalKind::AuthoredHuman, 1_700_006_000),
        ] {
            store
                .record_signal(&SignalRecord {
                    id: id.into(),
                    member_id: "member:alice".into(),
                    module_id: "mod:auth".into(),
                    kind,
                    quality: Some(1.0),
                    occurred_at: at,
                    source_ref: format!("ref:{id}"),
                    evidence_json: "{}".into(),
                })
                .await
                .expect("record signal");
        }

        let stats = store
            .list_module_incident_stats("repo:demo", 1_700_000_000, 0.6)
            .await
            .expect("list stats");
        assert_eq!(stats.len(), 2);

        let auth = &stats[0];
        assert_eq!(auth.root_path, "src/auth");
        assert_eq!(auth.experts, 1);
        assert_eq!(auth.incident_fix_count_window, 2);
        assert_eq!(auth.last_incident_at, Some(1_700_005_000));
        assert!((auth.ai_share - 0.6).abs() < 1e-9);

        let billing = &stats[1];
        assert_eq!(billing.root_path, "src/billing");
        assert_eq!(billing.experts, 0);
        assert_eq!(billing.incident_fix_count_window, 0);
        assert_eq!(billing.last_incident_at, None);

        let json = serde_json::to_string(&stats).expect("serialize");
        for forbidden in [
            "member:alice",
            "member:bob",
            "Alice Secret",
            "Bob Secret",
            "alice.secret@example.com",
            "bob.secret@example.com",
            "0.95",
            "0.12",
            "best_score",
        ] {
            assert!(!json.contains(forbidden), "leaked `{forbidden}` in {json}");
        }
    }
}
