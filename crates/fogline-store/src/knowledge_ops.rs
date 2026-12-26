//! Knowledge persistence, AES-256-GCM encryption at rest, visibility-gated search, and
//! aggregate-only module statistics for MCP read tools (`P3-06`).

use std::collections::BTreeMap;

use fogline_core::{VisibilityLevel, normalize_rel_path};
use sqlx::Row;

use crate::crypto::{OrgEncryptionKey, decrypt_at_rest, encrypt_at_rest};
use crate::error::StoreError;
use crate::models::{
    MemberConsent, MemberRecord, MemberRole, ModuleAggregateStats, ModuleRecord, NewKnowledgeEntry,
    RepoRecord, ViewerContext, VisibleKnowledgeEntry, parse_visibility, visibility_as_str,
};
use crate::sqlite::SqliteStore;
use crate::visibility::{can_view_knowledge, can_view_member_score};

fn knowledge_aad(id: &str, member_id: &str) -> String {
    format!("knowledge:{id}:{member_id}")
}

fn module_matches_filter(module_id: &str, module_path: &str, filter: &str) -> bool {
    let raw = filter.trim();
    if raw.is_empty() {
        return true;
    }
    if module_id == raw {
        return true;
    }
    let norm_filter = normalize_rel_path(raw);
    let norm_mod = normalize_rel_path(module_path);
    if norm_mod.is_empty() {
        return true;
    }
    norm_filter == norm_mod || norm_filter.starts_with(&format!("{norm_mod}/"))
}

impl SqliteStore {
    /// Persist a knowledge entry with `text` encrypted at rest using AES-256-GCM bound to
    /// `knowledge:<id>:<member_id>`. Idempotent by `entry.id`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if encryption or the `SQLite` insert fails.
    pub async fn record_knowledge(
        &self,
        entry: &NewKnowledgeEntry,
        key: &OrgEncryptionKey,
    ) -> Result<(), StoreError> {
        let aad = knowledge_aad(&entry.id, &entry.member_id);
        let text_encrypted = encrypt_at_rest(key, &aad, &entry.text)?;
        sqlx::query(
            "INSERT OR IGNORE INTO knowledge
                (id, repo_id, module_id, member_id, kind, text_encrypted, visibility, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&entry.id)
        .bind(&entry.repo_id)
        .bind(&entry.module_id)
        .bind(&entry.member_id)
        .bind(&entry.kind)
        .bind(text_encrypted)
        .bind(visibility_as_str(entry.visibility))
        .bind(entry.created_at)
        .execute(self.pool())
        .await?;
        Ok(())
    }

    /// Search knowledge entries in `repo_id` that `viewer` is authorized to read.
    ///
    /// Authorization runs **before** decryption: entries blocked by per-entry visibility,
    /// `policy_visibility`, or owner consent are skipped without decrypting or inspecting text.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if querying `SQLite`, parsing metadata, or decrypting an authorized
    /// entry fails.
    pub async fn search_visible_knowledge(
        &self,
        viewer: &ViewerContext,
        repo_id: &str,
        query: &str,
        module_filter: Option<&str>,
        policy_visibility: VisibilityLevel,
        key: &OrgEncryptionKey,
    ) -> Result<Vec<VisibleKnowledgeEntry>, StoreError> {
        let rows = sqlx::query(
            "SELECT k.id, k.repo_id, k.module_id, mo.root_path AS module_path, k.member_id,
                    k.kind, k.text_encrypted, k.visibility, k.created_at, m.consent_json
             FROM knowledge k
             INNER JOIN modules mo ON mo.id = k.module_id
             INNER JOIN members m ON m.id = k.member_id
             WHERE k.repo_id = ?
             ORDER BY k.created_at DESC, k.id ASC",
        )
        .bind(repo_id)
        .fetch_all(self.pool())
        .await?;

        let needle = query.trim().to_ascii_lowercase();
        let mut results = Vec::new();
        for row in rows {
            let module_id: String = row.try_get("module_id")?;
            let module_path: String = row.try_get("module_path")?;
            if let Some(filter) = module_filter
                && !module_matches_filter(&module_id, &module_path, filter)
            {
                continue;
            }

            let owner_id: String = row.try_get("member_id")?;
            let vis_str: String = row.try_get("visibility")?;
            let entry_vis = parse_visibility(&vis_str)
                .ok_or(StoreError::InvalidValue { field: "visibility", value: vis_str })?;
            let consent_json: String = row.try_get("consent_json")?;
            let consent: MemberConsent = serde_json::from_str(&consent_json)?;

            if !can_view_knowledge(viewer, &owner_id, consent, entry_vis, policy_visibility) {
                continue;
            }

            let id: String = row.try_get("id")?;
            let text_enc: String = row.try_get("text_encrypted")?;
            let aad = knowledge_aad(&id, &owner_id);
            let text = decrypt_at_rest(key, &aad, &text_enc)?;
            let kind: String = row.try_get("kind")?;
            if !needle.is_empty()
                && !text.to_ascii_lowercase().contains(&needle)
                && !kind.to_ascii_lowercase().contains(&needle)
                && !module_path.to_ascii_lowercase().contains(&needle)
            {
                continue;
            }

            results.push(VisibleKnowledgeEntry {
                id,
                repo_id: row.try_get("repo_id")?,
                module_id,
                module_path,
                member_id: owner_id,
                kind,
                text,
                visibility: entry_vis,
                created_at: row.try_get("created_at")?,
            });
        }
        Ok(results)
    }

    /// List all modules belonging to `repo_id` ordered by `root_path`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if querying `SQLite` or converting integer fields fails.
    pub async fn list_repo_modules(&self, repo_id: &str) -> Result<Vec<ModuleRecord>, StoreError> {
        let rows = sqlx::query(
            "SELECT id, repo_id, root_path, name, language, criticality,
                    criticality_inputs_json, line_count, fan_in
             FROM modules
             WHERE repo_id = ?
             ORDER BY root_path ASC",
        )
        .bind(repo_id)
        .fetch_all(self.pool())
        .await?;

        let mut modules = Vec::with_capacity(rows.len());
        for row in rows {
            let line_raw: i64 = row.try_get("line_count")?;
            let fan_raw: i64 = row.try_get("fan_in")?;
            modules.push(ModuleRecord {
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
            });
        }
        Ok(modules)
    }

    /// Return aggregate-only statistics per module in `repo_id` (expert count and best score only;
    /// zero member IDs, names, emails, or individual scores).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if querying `SQLite` or converting integer fields fails.
    pub async fn list_module_aggregate_stats(
        &self,
        repo_id: &str,
        expert_threshold: f64,
    ) -> Result<Vec<ModuleAggregateStats>, StoreError> {
        let ai_share = self.repo_ai_share(repo_id).await?;
        let rows = sqlx::query(
            "SELECT mo.id, mo.root_path, mo.name, mo.language, mo.line_count, mo.fan_in,
                    mo.criticality,
                    COUNT(CASE WHEN cs.score >= ? THEN 1 END) AS expert_count,
                    COALESCE(MAX(cs.score), 0.0) AS best_score
             FROM modules mo
             LEFT JOIN comprehension_scores cs ON cs.module_id = mo.id
             WHERE mo.repo_id = ?
             GROUP BY mo.id, mo.root_path, mo.name, mo.language, mo.line_count, mo.fan_in,
                      mo.criticality
             ORDER BY mo.root_path ASC",
        )
        .bind(expert_threshold)
        .bind(repo_id)
        .fetch_all(self.pool())
        .await?;

        let mut stats = Vec::with_capacity(rows.len());
        for row in rows {
            let line_raw: i64 = row.try_get("line_count")?;
            let fan_raw: i64 = row.try_get("fan_in")?;
            let expert_raw: i64 = row.try_get("expert_count")?;
            stats.push(ModuleAggregateStats {
                module_id: row.try_get("id")?,
                root_path: row.try_get("root_path")?,
                name: row.try_get("name")?,
                language: row.try_get("language")?,
                line_count: u64::try_from(line_raw).map_err(|_| StoreError::InvalidValue {
                    field: "line_count",
                    value: line_raw.to_string(),
                })?,
                fan_in: u32::try_from(fan_raw).map_err(|_| StoreError::InvalidValue {
                    field: "fan_in",
                    value: fan_raw.to_string(),
                })?,
                criticality: row.try_get("criticality")?,
                expert_count: u32::try_from(expert_raw).map_err(|_| StoreError::InvalidValue {
                    field: "expert_count",
                    value: expert_raw.to_string(),
                })?,
                best_score: row.try_get("best_score")?,
                ai_share,
            });
        }
        Ok(stats)
    }

    /// Return `member_id -> display_name` strictly for members whose individual data `viewer` is
    /// permitted to see under `policy_visibility` and each member's personal consent.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if querying `SQLite` or parsing consent JSON fails.
    pub async fn visible_member_display_names(
        &self,
        viewer: &ViewerContext,
        member_ids: &[String],
        policy_visibility: VisibilityLevel,
    ) -> Result<BTreeMap<String, String>, StoreError> {
        let mut names = BTreeMap::new();
        for member_id in member_ids {
            let Some(row) =
                sqlx::query("SELECT id, display_name, consent_json FROM members WHERE id = ?")
                    .bind(member_id)
                    .fetch_optional(self.pool())
                    .await?
            else {
                continue;
            };
            let id: String = row.try_get("id")?;
            let consent_json: String = row.try_get("consent_json")?;
            let consent: MemberConsent = serde_json::from_str(&consent_json)?;
            if can_view_member_score(viewer, &id, consent, policy_visibility) {
                let display_name: String = row.try_get("display_name")?;
                names.insert(id, display_name);
            }
        }
        Ok(names)
    }

    /// Look up a stored repository by its canonical `root_path`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Database`] if the query fails.
    pub async fn get_repo_by_root_path(
        &self,
        root_path: &str,
    ) -> Result<Option<RepoRecord>, StoreError> {
        let Some(row) = sqlx::query(
            "SELECT id, root_path, name, default_branch, deployment_mode
             FROM repos WHERE root_path = ?",
        )
        .bind(root_path)
        .fetch_optional(self.pool())
        .await?
        else {
            return Ok(None);
        };
        Ok(Some(RepoRecord {
            id: row.try_get("id")?,
            root_path: row.try_get("root_path")?,
            name: row.try_get("name")?,
            default_branch: row.try_get("default_branch")?,
            deployment_mode: row.try_get("deployment_mode")?,
        }))
    }

    /// Look up a member record by canonical email address (case-insensitive).
    ///
    /// Intended for resolving the authenticated caller's own [`ViewerContext`] at server startup.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if querying `SQLite` or parsing stored columns fails.
    pub async fn get_member_by_email(
        &self,
        email: &str,
    ) -> Result<Option<MemberRecord>, StoreError> {
        let Some(row) = sqlx::query(
            "SELECT id, display_name, role, email, identities_json, consent_json, timezone,
                    working_week_json
             FROM members WHERE LOWER(email) = LOWER(?)",
        )
        .bind(email.trim())
        .fetch_optional(self.pool())
        .await?
        else {
            return Ok(None);
        };
        let role_str: String = row.try_get("role")?;
        let role = MemberRole::parse(&role_str)
            .ok_or(StoreError::InvalidValue { field: "role", value: role_str })?;
        let consent_json: String = row.try_get("consent_json")?;
        Ok(Some(MemberRecord {
            id: row.try_get("id")?,
            display_name: row.try_get("display_name")?,
            role,
            email: row.try_get("email")?,
            identities_json: row.try_get("identities_json")?,
            consent: serde_json::from_str(&consent_json)?,
            timezone: row.try_get("timezone")?,
            working_week_json: row.try_get("working_week_json")?,
        }))
    }

    pub(crate) async fn repo_ai_share(&self, repo_id: &str) -> Result<f64, StoreError> {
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
