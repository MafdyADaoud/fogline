//! Aggregate-only incident statistics and module criticality updates (`P5-05`).
//!
//! [`ModuleIncidentStats`] contains zero member IDs, display names, emails, or individual scores
//! (not even `best_score`).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sqlx::Row;

use crate::error::StoreError;
use crate::sqlite::SqliteStore;

/// Aggregate-only module statistics enriched with recent incident counts.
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
    /// Number of members with comprehension score `>= expert_threshold` who consented to `lead`
    /// visibility or wider.
    pub experts: u32,
    /// Number of incidents matched to this module at or after `since_secs`, whether or not
    /// anyone was credited with fixing them.
    pub incident_count_window: u32,
    /// Most recent incident timestamp in Unix seconds within the window, if any.
    pub last_incident_at: Option<i64>,
}

/// One incident matched to one or more modules, without titles, descriptions, or people.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncidentMatch {
    /// Provider-scoped incident reference (for example `pagerduty:PINC123`).
    pub incident_ref: String,
    /// When the incident last changed status, in Unix seconds.
    pub occurred_at: i64,
    /// Modules the incident maps to. Empty when it no longer maps to any.
    pub module_ids: Vec<String>,
}

impl SqliteStore {
    /// Record which modules of `repo_id` each incident maps to, replacing that incident's earlier
    /// mapping, so a corrected `--service-map` doesn't leave stale rows behind.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Database`] if a write fails; nothing is stored in that case.
    pub async fn replace_module_incidents(
        &self,
        repo_id: &str,
        incidents: &[IncidentMatch],
    ) -> Result<(), StoreError> {
        let mut tx = self.pool().begin().await?;
        for incident in incidents {
            sqlx::query(
                "DELETE FROM module_incidents
                 WHERE incident_ref = ?
                   AND module_id IN (SELECT id FROM modules WHERE repo_id = ?)",
            )
            .bind(&incident.incident_ref)
            .bind(repo_id)
            .execute(&mut *tx)
            .await?;
            for module_id in &incident.module_ids {
                sqlx::query(
                    "INSERT INTO module_incidents (module_id, incident_ref, occurred_at)
                     VALUES (?, ?, ?)
                     ON CONFLICT(module_id, incident_ref)
                     DO UPDATE SET occurred_at = excluded.occurred_at",
                )
                .bind(module_id)
                .bind(&incident.incident_ref)
                .bind(incident.occurred_at)
                .execute(&mut *tx)
                .await?;
            }
        }
        tx.commit().await?;
        Ok(())
    }

    /// List `(module_id, incident_ref)` pairs for `repo_id` at or after `since_secs`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Database`] if the query fails.
    pub async fn list_module_incident_refs(
        &self,
        repo_id: &str,
        since_secs: i64,
    ) -> Result<Vec<(String, String)>, StoreError> {
        let rows = sqlx::query(
            "SELECT mi.module_id, mi.incident_ref
             FROM module_incidents mi
             INNER JOIN modules mo ON mo.id = mi.module_id
             WHERE mo.repo_id = ? AND mi.occurred_at >= ?
             ORDER BY mi.module_id, mi.incident_ref",
        )
        .bind(repo_id)
        .bind(since_secs)
        .fetch_all(self.pool())
        .await?;
        rows.into_iter()
            .map(|row| Ok((row.try_get("module_id")?, row.try_get("incident_ref")?)))
            .collect()
    }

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

    /// List aggregate-only module incident statistics for `repo_id` over incidents occurring
    /// at or after `since_secs`.
    ///
    /// Expert counts and incident counts are queried separately to avoid join multiplication
    /// across `comprehension_scores` and `module_incidents`.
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

        let countable = self.countable_member_ids().await?;
        let expert_counts = self.expert_counts_among(repo_id, expert_threshold, &countable).await?;

        let module_rows = sqlx::query(
            "SELECT mo.id, mo.root_path, mo.name, mo.language, mo.line_count,
                    mo.criticality, mo.criticality_inputs_json
             FROM modules mo
             WHERE mo.repo_id = ?
             ORDER BY mo.root_path ASC",
        )
        .bind(repo_id)
        .fetch_all(self.pool())
        .await?;

        let incident_rows = sqlx::query(
            "SELECT mi.module_id,
                    COUNT(*) AS incident_count,
                    MAX(mi.occurred_at) AS last_incident_at
             FROM module_incidents mi
             INNER JOIN modules mo ON mo.id = mi.module_id
             WHERE mo.repo_id = ? AND mi.occurred_at >= ?
             GROUP BY mi.module_id",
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
                field: "incident_count_window",
                value: count_raw.to_string(),
            })?;
            let last_at: Option<i64> = row.try_get("last_incident_at")?;
            incidents_by_module.insert(module_id, (count, last_at));
        }

        let mut stats = Vec::with_capacity(module_rows.len());
        for row in module_rows {
            let module_id: String = row.try_get("id")?;
            let experts = expert_counts.get(&module_id).copied().unwrap_or(0);
            let line_raw: i64 = row.try_get("line_count")?;
            let (incident_count_window, last_incident_at) =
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
                experts,
                incident_count_window,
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
    use crate::{
        CommitRecord, ComprehensionScoreRecord, IncidentMatch, MemberConsent, MemberRecord,
        MemberRole, ModuleRecord, RepoRecord, SqliteStore,
    };

    fn incident(id: &str, occurred_at: i64, module_ids: &[&str]) -> IncidentMatch {
        IncidentMatch {
            incident_ref: format!("pagerduty:{id}"),
            occurred_at,
            module_ids: module_ids.iter().map(ToString::to_string).collect(),
        }
    }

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

        // 2 incidents in the window + 1 older one outside it. Nobody is credited for any of them.
        store
            .replace_module_incidents(
                "repo:demo",
                &[
                    incident("old", 1_699_000_000, &["mod:auth"]),
                    incident("1", 1_700_001_000, &["mod:auth"]),
                    incident("2", 1_700_005_000, &["mod:auth"]),
                ],
            )
            .await
            .expect("record incidents");

        // Alice is an expert, but nobody is counted without their consent.
        let hidden = store.list_module_incident_stats("repo:demo", 0, 0.6).await.expect("stats");
        assert!(hidden.iter().all(|m| m.experts == 0), "{hidden:?}");
        store
            .change_own_visibility_consent(
                "member:alice",
                fogline_core::VisibilityLevel::Lead,
                1_700_000_000,
            )
            .await
            .expect("alice consents");

        let stats = store
            .list_module_incident_stats("repo:demo", 1_700_000_000, 0.6)
            .await
            .expect("list stats");
        assert_eq!(stats.len(), 2);

        let auth = &stats[0];
        assert_eq!(auth.root_path, "src/auth");
        assert_eq!(auth.experts, 1);
        assert_eq!(auth.incident_count_window, 2);
        assert_eq!(auth.last_incident_at, Some(1_700_005_000));
        assert!((auth.ai_share - 0.6).abs() < 1e-9);

        let billing = &stats[1];
        assert_eq!(billing.root_path, "src/billing");
        assert_eq!(billing.experts, 0);
        assert_eq!(billing.incident_count_window, 0);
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

    #[tokio::test]
    async fn replacing_an_incident_moves_it_and_stays_inside_the_repo() {
        let store = SqliteStore::open_in_memory().await.expect("open");
        seed_repo(&store).await;
        let first = [incident("1", 1_700_001_000, &["mod:auth"])];
        store.replace_module_incidents("repo:demo", &first).await.expect("first");
        store.replace_module_incidents("repo:demo", &first).await.expect("same again");
        assert_eq!(
            store.list_module_incident_refs("repo:demo", 0).await.expect("list"),
            vec![("mod:auth".to_string(), "pagerduty:1".to_string())]
        );

        // Another repository syncing the same incident must not touch this repository's rows.
        store
            .replace_module_incidents("repo:other", &[incident("1", 1_700_001_000, &[])])
            .await
            .expect("other repo");
        assert_eq!(store.list_module_incident_refs("repo:demo", 0).await.expect("list").len(), 1);

        // A corrected mapping moves the incident instead of counting it twice.
        store
            .replace_module_incidents(
                "repo:demo",
                &[incident("1", 1_700_002_000, &["mod:billing"])],
            )
            .await
            .expect("move");
        assert_eq!(
            store.list_module_incident_refs("repo:demo", 1_700_001_500).await.expect("list"),
            vec![("mod:billing".to_string(), "pagerduty:1".to_string())]
        );
    }
}
