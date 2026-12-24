//! Aggregate-only team health queries for MCP `team_health` (`P4-02`).
//!
//! Every query here enforces `viewer.role.is_lead_or_admin()` before touching the database,
//! scopes `MemberRole::Lead` callers to `viewer.team_member_ids` (plus themselves), counts only
//! members who consented to `lead` visibility or wider (#82), and returns strictly aggregate
//! counts — never member IDs, names, emails, or individual scores.

use std::collections::{BTreeMap, BTreeSet};

use fogline_core::{ScoringConfig, Signal, VisibilityLevel, evidence_with_config, score};
use sqlx::Row;

use crate::churn_ops::signal_from_row;
use crate::error::StoreError;
use crate::models::{MemberConsent, MemberRole, ModuleAggregateStats, ViewerContext};
use crate::sqlite::SqliteStore;

const SECONDS_PER_DAY: f64 = 86_400.0;

/// Aggregate-only module snapshot comparing current expert counts against a prior cutoff.
///
/// Contains **no** member IDs, display names, emails, or individual scores (not even `best_score`).
#[derive(Debug, Clone, PartialEq)]
pub struct TeamModuleHealthRow {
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
    /// Normalized criticality in `0.0..=1.0`.
    pub criticality: f64,
    /// Repository-level AI line share (`0.0..=1.0`).
    pub ai_share: f64,
    /// Consenting experts meeting `expert_threshold` at `now_secs`.
    pub current_experts: u32,
    /// Consenting experts meeting `expert_threshold` at `period_start` (derived from `signals` +
    /// `module_churn`). Uses today's consent, so a change of consent never looks like a lost expert.
    pub previous_experts: u32,
}

/// Whether `member_id` is one of the people `viewer` may see team aggregates about.
fn in_team_scope(viewer: &ViewerContext, member_id: &str) -> bool {
    match viewer.role {
        MemberRole::Admin => true, // org-wide
        MemberRole::Lead => {
            viewer.member_id == member_id || viewer.team_member_ids.contains(member_id)
        }
        MemberRole::Member => false,
    }
}

impl SqliteStore {
    /// Return aggregate-only team health rows for `repo_id` comparing expert counts at
    /// `period_start` against current `comprehension_scores` (`now_secs`).
    ///
    /// Only members who consented to at least [`VisibilityLevel::Lead`] are counted, the viewer
    /// included: on a small team even a bare count can point at one person. The policy's own
    /// visibility level doesn't matter here, because no individual is shown.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::InvalidValue`] if `viewer.role` is [`MemberRole::Member`], or
    /// [`StoreError::Database`] if querying `SQLite` fails.
    pub async fn team_module_health(
        &self,
        viewer: &ViewerContext,
        repo_id: &str,
        scoring: &ScoringConfig,
        period_start: i64,
    ) -> Result<Vec<TeamModuleHealthRow>, StoreError> {
        if !viewer.role.is_lead_or_admin() {
            return Err(StoreError::InvalidValue {
                field: "role",
                value: viewer.role.as_str().to_string(),
            });
        }
        let counted_members = self.counted_team_members(viewer).await?;
        let modules: Vec<ModuleAggregateStats> =
            self.list_module_aggregate_stats(repo_id, scoring.expert_threshold).await?;

        let current_by_module = self
            .scoped_current_expert_counts(repo_id, scoring.expert_threshold, &counted_members)
            .await?;
        let previous_by_module = self
            .scoped_period_expert_counts(repo_id, &modules, scoring, period_start, &counted_members)
            .await?;

        let rows = modules
            .into_iter()
            .map(|m| {
                let current_experts = current_by_module.get(&m.module_id).copied().unwrap_or(0);
                let previous_experts =
                    previous_by_module.get(&m.module_id).copied().unwrap_or(current_experts);
                TeamModuleHealthRow {
                    module_id: m.module_id,
                    root_path: m.root_path,
                    name: m.name,
                    language: m.language,
                    line_count: m.line_count,
                    criticality: m.criticality,
                    ai_share: m.ai_share,
                    current_experts,
                    previous_experts,
                }
            })
            .collect();
        Ok(rows)
    }

    /// Members whose expertise may be counted for `viewer`: in the viewer's scope and consenting to
    /// `lead` visibility or wider.
    async fn counted_team_members(
        &self,
        viewer: &ViewerContext,
    ) -> Result<BTreeSet<String>, StoreError> {
        let rows =
            sqlx::query("SELECT id, consent_json FROM members").fetch_all(self.pool()).await?;
        let mut counted = BTreeSet::new();
        for row in rows {
            let member_id: String = row.try_get("id")?;
            let consent_json: String = row.try_get("consent_json")?;
            let consent: MemberConsent = serde_json::from_str(&consent_json)?;
            if consent.max_visibility >= VisibilityLevel::Lead && in_team_scope(viewer, &member_id)
            {
                counted.insert(member_id);
            }
        }
        Ok(counted)
    }

    async fn scoped_current_expert_counts(
        &self,
        repo_id: &str,
        expert_threshold: f64,
        counted_members: &BTreeSet<String>,
    ) -> Result<BTreeMap<String, u32>, StoreError> {
        let rows = sqlx::query(
            "SELECT cs.module_id, cs.member_id, cs.score
             FROM comprehension_scores cs
             INNER JOIN modules mo ON mo.id = cs.module_id
             WHERE mo.repo_id = ?",
        )
        .bind(repo_id)
        .fetch_all(self.pool())
        .await?;

        let mut counts: BTreeMap<String, u32> = BTreeMap::new();
        for row in rows {
            let member_id: String = row.try_get("member_id")?;
            if !counted_members.contains(&member_id) {
                continue;
            }
            let s: f64 = row.try_get("score")?;
            if s >= expert_threshold {
                let module_id: String = row.try_get("module_id")?;
                *counts.entry(module_id).or_insert(0) += 1;
            }
        }
        Ok(counts)
    }

    async fn scoped_period_expert_counts(
        &self,
        repo_id: &str,
        modules: &[ModuleAggregateStats],
        scoring: &ScoringConfig,
        period_start: i64,
        counted_members: &BTreeSet<String>,
    ) -> Result<BTreeMap<String, u32>, StoreError> {
        let line_counts: BTreeMap<&str, u64> =
            modules.iter().map(|m| (m.module_id.as_str(), m.line_count.max(1))).collect();

        let signal_rows = sqlx::query(
            "SELECT s.id, s.member_id, s.module_id, s.kind, s.quality, s.occurred_at,
                    s.source_ref, s.evidence_json
             FROM signals s
             INNER JOIN modules mo ON mo.id = s.module_id
             WHERE mo.repo_id = ? AND s.occurred_at <= ?
             ORDER BY s.occurred_at ASC, s.id ASC",
        )
        .bind(repo_id)
        .bind(period_start)
        .fetch_all(self.pool())
        .await?;

        if signal_rows.is_empty() {
            // If no signals exist prior to `period_start`, we cannot reconstruct historical
            // expert counts from the signal log — return empty so caller falls back to `current`
            // (zero fabricated losses).
            return Ok(BTreeMap::new());
        }

        // Load churn rows up to `period_start` for change decay at the historical snapshot.
        let churn_rows = sqlx::query(
            "SELECT mc.module_id, mc.author_member_id, mc.committed_at, mc.churn
             FROM module_churn mc
             INNER JOIN modules mo ON mo.id = mc.module_id
             WHERE mo.repo_id = ? AND mc.committed_at <= ?",
        )
        .bind(repo_id)
        .bind(period_start)
        .fetch_all(self.pool())
        .await?;

        let mut churn_by_module: BTreeMap<String, Vec<(Option<String>, i64, u64)>> =
            BTreeMap::new();
        for row in churn_rows {
            let module_id: String = row.try_get("module_id")?;
            let author: Option<String> = row.try_get("author_member_id")?;
            let committed_at: i64 = row.try_get("committed_at")?;
            let churn_raw: i64 = row.try_get("churn")?;
            let churn = u64::try_from(churn_raw).unwrap_or(0);
            churn_by_module.entry(module_id).or_default().push((author, committed_at, churn));
        }

        let mut grouped: BTreeMap<(String, String), Vec<Signal>> = BTreeMap::new();
        let mut modules_with_signals: BTreeSet<String> = BTreeSet::new();
        for row in &signal_rows {
            let sig = signal_from_row(row)?;
            if !counted_members.contains(&sig.member_id) {
                continue;
            }
            let Some(quality) = sig.quality else { continue };
            modules_with_signals.insert(sig.module_id.clone());
            #[allow(clippy::cast_precision_loss)]
            let age_days =
                (period_start.saturating_sub(sig.occurred_at).max(0) as f64) / SECONDS_PER_DAY;
            let lines_changed_since = churn_by_module.get(&sig.module_id).map_or(0, |entries| {
                entries
                    .iter()
                    .filter(|(author, ts, _)| {
                        *ts > sig.occurred_at && author.as_deref() != Some(sig.member_id.as_str())
                    })
                    .map(|(_, _, c)| *c)
                    .fold(0_u64, u64::saturating_add)
            });
            grouped.entry((sig.module_id, sig.member_id)).or_default().push(Signal {
                kind: sig.kind,
                quality,
                age_days,
                lines_changed_since,
            });
        }

        let mut counts: BTreeMap<String, u32> =
            modules_with_signals.into_iter().map(|m| (m, 0)).collect();
        for ((module_id, _member_id), signals) in grouped {
            let module_lines = line_counts.get(module_id.as_str()).copied().unwrap_or(1);
            let ev = evidence_with_config(&signals, module_lines, scoring);
            if score(ev, scoring.tau) >= scoring.expert_threshold {
                *counts.entry(module_id).or_insert(0) += 1;
            }
        }
        Ok(counts)
    }
}
