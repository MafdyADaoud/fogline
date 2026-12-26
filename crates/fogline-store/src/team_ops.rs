//! Aggregate-only team health queries for MCP `team_health` (`P4-02`).
//!
//! Every query here enforces `viewer.role.is_lead_or_admin()` before touching the database,
//! scopes `MemberRole::Lead` callers to `viewer.team_member_ids` (plus themselves), counts only
//! members who consented to `lead` visibility or wider (#82), and returns strictly aggregate
//! counts — never member IDs, names, emails, or individual scores.

use std::collections::{BTreeMap, BTreeSet};

use fogline_core::{ScoringConfig, Signal, evidence_with_config, score};
use sqlx::Row;

use crate::churn_ops::signal_from_row;
use crate::error::StoreError;
use crate::models::{
    ComprehensionScoreRecord, MemberConsent, ModuleChurnRecord, ModuleRecord, SignalRecord,
    ViewerContext,
};
use crate::sqlite::SqliteStore;
use crate::visibility::{in_team_scope, may_be_counted};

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

/// Everything [`team_health_rows`] needs from one repository.
///
/// Stores load it unfiltered: the function decides who may be counted.
#[derive(Debug, Clone, Default)]
pub struct TeamHealthData {
    /// Every module of the repository.
    pub modules: Vec<ModuleRecord>,
    /// Repository-level AI line share (`0.0..=1.0`).
    pub ai_share: f64,
    /// Every member's ID and consent.
    pub consents: Vec<(String, MemberConsent)>,
    /// Current scores on the repository's modules.
    pub scores: Vec<ComprehensionScoreRecord>,
    /// Signals on the repository's modules up to the start of the period.
    pub signals: Vec<SignalRecord>,
    /// Lines changed in the repository's modules up to the start of the period.
    pub churn: Vec<ModuleChurnRecord>,
}

/// Count experts per module now and at `period_start`, ordered by module path.
///
/// Every store computes team figures with this function, so consent, team scope and scoring can't
/// differ between databases. Only members who consented to at least `lead` visibility are counted,
/// the viewer included.
///
/// # Errors
///
/// Returns [`StoreError::InvalidValue`] if `viewer` is an ordinary member.
pub fn team_health_rows(
    viewer: &ViewerContext,
    scoring: &ScoringConfig,
    period_start: i64,
    data: &TeamHealthData,
) -> Result<Vec<TeamModuleHealthRow>, StoreError> {
    require_lead_or_admin(viewer)?;
    let counted: BTreeSet<&str> = data
        .consents
        .iter()
        .filter(|(id, consent)| may_be_counted(*consent) && in_team_scope(viewer, id))
        .map(|(id, _)| id.as_str())
        .collect();

    let mut current: BTreeMap<&str, u32> = BTreeMap::new();
    for s in &data.scores {
        if s.score >= scoring.expert_threshold && counted.contains(s.member_id.as_str()) {
            *current.entry(&s.module_id).or_insert(0) += 1;
        }
    }
    let previous = previous_expert_counts(data, &counted, scoring, period_start);

    let mut rows: Vec<TeamModuleHealthRow> = data
        .modules
        .iter()
        .map(|m| {
            let current_experts = current.get(m.id.as_str()).copied().unwrap_or(0);
            TeamModuleHealthRow {
                module_id: m.id.clone(),
                root_path: m.root_path.clone(),
                name: m.name.clone(),
                language: m.language.clone(),
                line_count: m.line_count,
                criticality: m.criticality,
                ai_share: data.ai_share,
                current_experts,
                // Without earlier signals the past can't be reconstructed, so report no change
                // rather than an invented loss.
                previous_experts: previous.get(m.id.as_str()).copied().unwrap_or(current_experts),
            }
        })
        .collect();
    rows.sort_by(|a, b| a.root_path.cmp(&b.root_path));
    Ok(rows)
}

fn require_lead_or_admin(viewer: &ViewerContext) -> Result<(), StoreError> {
    if viewer.role.is_lead_or_admin() {
        return Ok(());
    }
    Err(StoreError::InvalidValue { field: "role", value: viewer.role.as_str().to_string() })
}

/// Experts at `period_start` for each module that a counted member had a graded signal on by then.
fn previous_expert_counts<'a>(
    data: &'a TeamHealthData,
    counted: &BTreeSet<&str>,
    scoring: &ScoringConfig,
    period_start: i64,
) -> BTreeMap<&'a str, u32> {
    let line_counts: BTreeMap<&str, u64> =
        data.modules.iter().map(|m| (m.id.as_str(), m.line_count.max(1))).collect();
    let mut churn_by_module: BTreeMap<&str, Vec<&ModuleChurnRecord>> = BTreeMap::new();
    for c in data.churn.iter().filter(|c| c.committed_at <= period_start) {
        churn_by_module.entry(&c.module_id).or_default().push(c);
    }

    let mut grouped: BTreeMap<(&str, &str), Vec<Signal>> = BTreeMap::new();
    for sig in &data.signals {
        if sig.occurred_at > period_start || !counted.contains(sig.member_id.as_str()) {
            continue;
        }
        let Some(quality) = sig.quality else { continue };
        #[allow(clippy::cast_precision_loss)]
        let age_days =
            (period_start.saturating_sub(sig.occurred_at).max(0) as f64) / SECONDS_PER_DAY;
        let lines_changed_since =
            churn_by_module.get(sig.module_id.as_str()).map_or(0, |entries| {
                entries
                    .iter()
                    .filter(|c| {
                        c.committed_at > sig.occurred_at
                            && c.author_member_id.as_deref() != Some(sig.member_id.as_str())
                    })
                    .map(|c| c.churn)
                    .fold(0_u64, u64::saturating_add)
            });
        grouped.entry((&sig.module_id, &sig.member_id)).or_default().push(Signal {
            kind: sig.kind,
            quality,
            age_days,
            lines_changed_since,
        });
    }

    let mut counts: BTreeMap<&str, u32> = BTreeMap::new();
    for ((module_id, _), signals) in grouped {
        let module_lines = line_counts.get(module_id).copied().unwrap_or(1);
        let is_expert = score(evidence_with_config(&signals, module_lines, scoring), scoring.tau)
            >= scoring.expert_threshold;
        *counts.entry(module_id).or_insert(0) += u32::from(is_expert);
    }
    counts
}

impl SqliteStore {
    /// Return aggregate-only team health rows for `repo_id` comparing expert counts at
    /// `period_start` against current `comprehension_scores` (`now_secs`).
    ///
    /// Only members who consented to at least `lead` visibility are counted, the viewer
    /// included: on a small team even a bare count can point at one person. The policy's own
    /// visibility level doesn't matter here, because no individual is shown.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::InvalidValue`] if `viewer.role` is [`MemberRole::Member`](crate::MemberRole::Member), or
    /// [`StoreError::Database`] if querying `SQLite` fails.
    pub async fn team_module_health(
        &self,
        viewer: &ViewerContext,
        repo_id: &str,
        scoring: &ScoringConfig,
        period_start: i64,
    ) -> Result<Vec<TeamModuleHealthRow>, StoreError> {
        require_lead_or_admin(viewer)?;
        let consents = sqlx::query("SELECT id, consent_json FROM members")
            .fetch_all(self.pool())
            .await?
            .iter()
            .map(|row| {
                let consent_json: String = row.try_get("consent_json")?;
                Ok((row.try_get("id")?, serde_json::from_str(&consent_json)?))
            })
            .collect::<Result<Vec<_>, StoreError>>()?;
        let scores = sqlx::query(
            "SELECT cs.member_id, cs.module_id, cs.score, cs.computed_at, cs.signal_count
             FROM comprehension_scores cs
             INNER JOIN modules mo ON mo.id = cs.module_id
             WHERE mo.repo_id = ?",
        )
        .bind(repo_id)
        .fetch_all(self.pool())
        .await?
        .iter()
        .map(|row| {
            Ok(ComprehensionScoreRecord {
                member_id: row.try_get("member_id")?,
                module_id: row.try_get("module_id")?,
                score: row.try_get("score")?,
                computed_at: row.try_get("computed_at")?,
                signal_count: row.try_get("signal_count")?,
            })
        })
        .collect::<Result<Vec<_>, StoreError>>()?;
        let signals = sqlx::query(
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
        .await?
        .iter()
        .map(signal_from_row)
        .collect::<Result<Vec<_>, StoreError>>()?;
        let churn = sqlx::query(
            "SELECT mc.module_id, mc.sha, mc.author_member_id, mc.committed_at, mc.churn
             FROM module_churn mc
             INNER JOIN modules mo ON mo.id = mc.module_id
             WHERE mo.repo_id = ? AND mc.committed_at <= ?",
        )
        .bind(repo_id)
        .bind(period_start)
        .fetch_all(self.pool())
        .await?
        .iter()
        .map(|row| {
            let churn: i64 = row.try_get("churn")?;
            Ok(ModuleChurnRecord {
                module_id: row.try_get("module_id")?,
                sha: row.try_get("sha")?,
                author_member_id: row.try_get("author_member_id")?,
                committed_at: row.try_get("committed_at")?,
                churn: u64::try_from(churn).unwrap_or(0),
            })
        })
        .collect::<Result<Vec<_>, StoreError>>()?;

        let data = TeamHealthData {
            modules: self.list_repo_modules(repo_id).await?,
            ai_share: self.repo_ai_share(repo_id).await?,
            consents,
            scores,
            signals,
            churn,
        };
        team_health_rows(viewer, scoring, period_start, &data)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use fogline_core::{Preset, SignalKind, VisibilityLevel, resolve_policy};

    use super::*;
    use crate::models::MemberRole;

    /// Experts at `t = 1000` when `tara` wrote the module at `t = 100` and `author` changed ten
    /// times its size at `changed_at`.
    fn experts_before(author: Option<&str>, changed_at: i64) -> u32 {
        let consent =
            MemberConsent { max_visibility: VisibilityLevel::Lead, leaderboards_opt_in: false };
        let data = TeamHealthData {
            modules: vec![ModuleRecord {
                id: "mod".into(),
                repo_id: "repo".into(),
                root_path: "src".into(),
                name: "src".into(),
                language: "rust".into(),
                criticality: 0.5,
                criticality_inputs_json: "{}".into(),
                line_count: 100,
                fan_in: 0,
            }],
            consents: vec![("tara".into(), consent)],
            signals: (0..3)
                .map(|i| SignalRecord {
                    id: i.to_string(),
                    member_id: "tara".into(),
                    module_id: "mod".into(),
                    kind: SignalKind::AuthoredHuman,
                    quality: Some(1.0),
                    occurred_at: 100,
                    source_ref: i.to_string(),
                    evidence_json: "{}".into(),
                })
                .collect(),
            churn: vec![ModuleChurnRecord {
                module_id: "mod".into(),
                sha: "c1".into(),
                author_member_id: author.map(Into::into),
                committed_at: changed_at,
                churn: 1_000,
            }],
            ..TeamHealthData::default()
        };
        let admin = ViewerContext {
            member_id: "ada".into(),
            role: MemberRole::Admin,
            team_member_ids: BTreeSet::new(),
        };
        let policy = resolve_policy(Preset::Balanced, &[], None).expect("policy").policy;
        let rows = team_health_rows(&admin, &policy.scoring, 1_000, &data).expect("rows");
        rows[0].previous_experts
    }

    #[test]
    fn only_later_changes_by_others_fade_past_expertise() {
        assert_eq!(experts_before(Some("tom"), 500), 0, "a colleague rewrote it");
        assert_eq!(experts_before(None, 500), 0, "an unknown author counts as someone else");
        assert_eq!(experts_before(Some("tara"), 500), 1, "own changes don't fade it");
        assert_eq!(experts_before(Some("tom"), 50), 1, "changed before the signal");
        assert_eq!(experts_before(Some("tom"), 2_000), 1, "changed after the period started");
    }
}
