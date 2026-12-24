//! Aggregate-only audit and compliance report queries (`P5-03`).
//!
//! Privacy invariants (non-negotiable):
//! - Never returns member IDs, display names, emails, individual scores, `best_score`,
//!   self-check answers/feedback/grades, or source code snippets.
//! - Pseudonymizes `audit_log.actor_id` with a deterministic domain-separated SHA-256 prefix
//!   (`actor:<12-hex-chars>`).
//! - Sanitizes audit `action`, `target`, and structured summary fields so no PII, emails, or
//!   raw JSON/code bodies leak into exported compliance reports.

use std::collections::{BTreeMap, BTreeSet};

use fogline_core::SignalKind;
use ring::digest::{Context, SHA256};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::Row;

use crate::error::StoreError;
use crate::sqlite::SqliteStore;

const ACTOR_HASH_DOMAIN: &[u8] = b"fogline:compliance-actor:v1:";
const MAX_ACTION_CHARS: usize = 64;
const MAX_TARGET_CHARS: usize = 120;
const MAX_SUMMARY_VALUE_CHARS: usize = 64;
const MAX_SUMMARY_CHARS: usize = 240;

/// Aggregate signal counts within a compliance reporting period (no member attribution).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComplianceSignalCounts {
    /// Committed AI-written lines accepted into modules.
    pub authored_ai_accepted: u64,
    /// Human-authored lines committed.
    pub authored_human: u64,
    /// Lines with unknown authorship.
    pub authored_unknown: u64,
    /// Substantive code review signals.
    pub review_substantive: u64,
    /// Approve-without-comment signals.
    pub approve_only: u64,
    /// Passed explain-back self-checks.
    pub explain_back: u64,
    /// Completed teach-back sessions.
    pub teach_back: u64,
    /// Recorded architectural/design decisions.
    pub recorded_decision: u64,
    /// Human edits to AI-written lines.
    pub edited_ai_code: u64,
    /// Answered teammate questions about a module.
    pub answered_question: u64,
    /// Merged incident-linked fixes.
    pub incident_fix: u64,
    /// Opened module briefs.
    pub brief_read: u64,
}

impl ComplianceSignalCounts {
    /// Increment the counter corresponding to `kind` by `count`.
    pub const fn add(&mut self, kind: SignalKind, count: u64) {
        match kind {
            SignalKind::AuthoredAiAccepted => {
                self.authored_ai_accepted = self.authored_ai_accepted.saturating_add(count);
            }
            SignalKind::AuthoredHuman => {
                self.authored_human = self.authored_human.saturating_add(count);
            }
            SignalKind::AuthoredUnknown => {
                self.authored_unknown = self.authored_unknown.saturating_add(count);
            }
            SignalKind::ReviewSubstantive => {
                self.review_substantive = self.review_substantive.saturating_add(count);
            }
            SignalKind::ApproveOnly => {
                self.approve_only = self.approve_only.saturating_add(count);
            }
            SignalKind::ExplainBack => {
                self.explain_back = self.explain_back.saturating_add(count);
            }
            SignalKind::TeachBack => {
                self.teach_back = self.teach_back.saturating_add(count);
            }
            SignalKind::RecordedDecision => {
                self.recorded_decision = self.recorded_decision.saturating_add(count);
            }
            SignalKind::EditedAiCode => {
                self.edited_ai_code = self.edited_ai_code.saturating_add(count);
            }
            SignalKind::AnsweredQuestion => {
                self.answered_question = self.answered_question.saturating_add(count);
            }
            SignalKind::IncidentFix => {
                self.incident_fix = self.incident_fix.saturating_add(count);
            }
            SignalKind::BriefRead => {
                self.brief_read = self.brief_read.saturating_add(count);
            }
        }
    }

    /// Total active human review signals (`review_substantive + edited_ai_code + answered_question`).
    #[must_use]
    pub const fn human_review_total(&self) -> u64 {
        self.review_substantive
            .saturating_add(self.edited_ai_code)
            .saturating_add(self.answered_question)
    }

    /// Total understanding-verification signals (`explain_back + teach_back + recorded_decision`).
    #[must_use]
    pub const fn understanding_total(&self) -> u64 {
        self.explain_back.saturating_add(self.teach_back).saturating_add(self.recorded_decision)
    }
}

/// Aggregate-only per-module compliance row.
///
/// Intentionally omits `best_score`, member IDs, display names, emails, and individual scores.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ComplianceModuleRow {
    /// Stable module ID.
    pub module_id: String,
    /// Repository-relative module root path.
    pub root_path: String,
    /// Short module name.
    pub name: String,
    /// Primary language label.
    pub language: String,
    /// Source line count.
    pub line_count: u64,
    /// Effective normalized criticality in `0.0..=1.0` (floored at `critical_threshold` when listed).
    pub criticality: f64,
    /// Whether this module is critical under the resolved policy.
    pub is_critical: bool,
    /// Current count of experts meeting `expert_threshold` who consented to `lead` visibility or
    /// wider.
    pub expert_count: u32,
    /// Minimum experts required by the resolved policy.
    pub min_experts: u32,
    /// Whether `expert_count >= min_experts` (always `true` when non-critical).
    pub meets_expert_floor: bool,
    /// Period-filtered human review signals (`review_substantive + edited_ai_code + answered_question`).
    pub review_signals: u64,
    /// Period-filtered understanding signals (`explain_back + teach_back + recorded_decision`).
    pub understanding_signals: u64,
    /// Period-filtered approve-only signals.
    pub approve_only_signals: u64,
    /// Period-filtered AI-accepted authorship signals.
    pub ai_accepted_signals: u64,
    /// Period-filtered human-authored signals.
    pub human_authored_signals: u64,
}

/// Pseudonymized and sanitized audit log entry safe for compliance export.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComplianceAuditEntry {
    /// Deterministic SHA-256 pseudonym (`actor:<12-hex-chars>`).
    pub actor_ref: String,
    /// Sanitized action name.
    pub action: String,
    /// Sanitized target identifier (no emails or control characters).
    pub target: String,
    /// Compact allowlisted metadata summary (no free-form reasons, raw JSON, PII, or code).
    pub summary: String,
    /// Event timestamp in Unix seconds (UTC).
    pub at: i64,
}

/// Complete aggregate-only dataset for a compliance report scoped to one repository and period.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ComplianceReportData {
    /// Stable repository ID.
    pub repo_id: String,
    /// Repository display name.
    pub repo_name: String,
    /// Period start timestamp (inclusive, Unix seconds UTC).
    pub period_since: i64,
    /// Period end timestamp (inclusive, Unix seconds UTC).
    pub period_until: i64,
    /// Report generation timestamp (Unix seconds UTC).
    pub generated_at: i64,
    /// Policy expert score threshold `theta`.
    pub expert_threshold: f64,
    /// Policy critical module threshold.
    pub critical_threshold: f64,
    /// Policy minimum experts per critical module.
    pub min_experts: u32,
    /// Commits recorded in the period.
    pub commits_in_period: u64,
    /// AI-attributed lines added in the period.
    pub ai_lines: u64,
    /// Human-attributed lines added in the period.
    pub human_lines: u64,
    /// Unknown-authorship lines added in the period.
    pub unknown_lines: u64,
    /// Share of AI-attributed lines in the period (`ai / (ai + human + unknown)`).
    pub ai_share: f64,
    /// Total modules tracked for the repository.
    pub total_modules: usize,
    /// Number of critical modules under the resolved policy.
    pub critical_modules: usize,
    /// Number of critical modules meeting `min_experts`.
    pub covered_critical_modules: usize,
    /// Fraction of critical modules covered (`None` when `critical_modules == 0`).
    pub understanding_coverage: Option<f64>,
    /// Period-filtered aggregate signal counts.
    pub signals: ComplianceSignalCounts,
    /// Self-check sessions created within the period.
    pub self_checks_created: u64,
    /// Self-check sessions completed within the period.
    pub self_checks_completed: u64,
    /// Self-check sessions created within the period and still pending.
    pub self_checks_pending: u64,
    /// Self-check sessions created within the period and expired.
    pub self_checks_expired: u64,
    /// Accepted gate bypass audit events in the period.
    pub gate_bypasses_accepted: u64,
    /// Rejected gate bypass audit events in the period.
    pub gate_bypasses_rejected: u64,
    /// Per-module aggregate compliance rows ordered by `root_path`.
    pub modules: Vec<ComplianceModuleRow>,
    /// Pseudonymized, sanitized audit entries in chronological order.
    pub audit_entries: Vec<ComplianceAuditEntry>,
}

/// Deterministically pseudonymize an audit `actor_id` into `actor:<12-hex-chars>` using a
/// domain-separated SHA-256 digest.
#[must_use]
pub fn pseudonymize_actor(actor_id: &str) -> String {
    let normalized = actor_id.trim().to_ascii_lowercase();
    let mut ctx = Context::new(&SHA256);
    ctx.update(ACTOR_HASH_DOMAIN);
    ctx.update(normalized.as_bytes());
    let digest = ctx.finish();
    let bytes = digest.as_ref();
    format!(
        "actor:{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]
    )
}

fn non_negative_u64(raw: i64, field: &'static str) -> Result<u64, StoreError> {
    u64::try_from(raw).map_err(|_| StoreError::InvalidValue { field, value: raw.to_string() })
}

fn matches_prefix_boundary(target: &str, prefix: &str) -> bool {
    if prefix.is_empty() {
        return false;
    }
    if target == prefix {
        return true;
    }
    target
        .strip_prefix(prefix)
        .is_some_and(|rest| rest.starts_with('#') || rest.starts_with(':') || rest.starts_with('/'))
}

fn audit_target_matches_repo(
    target: &str,
    repo_id: &str,
    repo_name: &str,
    repo_audit_prefix: Option<&str>,
) -> bool {
    if matches_prefix_boundary(target, repo_id) {
        return true;
    }
    if let Some(prefix) = repo_audit_prefix.map(str::trim).filter(|p| !p.is_empty()) {
        if matches_prefix_boundary(target, prefix) {
            return true;
        }
        // Only fall back to bare `repo_name` when `target` is not qualified with a different `owner/`.
        let before_issue = target.split('#').next().unwrap_or(target);
        let before_colon = before_issue.split(':').next().unwrap_or(before_issue);
        if !before_colon.contains('/') && matches_prefix_boundary(target, repo_name) {
            return true;
        }
        return false;
    }
    if matches_prefix_boundary(target, repo_name) {
        return true;
    }
    // Without an explicit `--repo owner/name` prefix, also match `<owner>/<repo_name>#<pr>`
    // (or `:<suffix>`) emitted by `fogline gate`.
    target.rsplit_once('/').is_some_and(|(owner_part, tail)| {
        !owner_part.is_empty()
            && !owner_part.contains(['#', ':'])
            && matches_prefix_boundary(tail, repo_name)
    })
}

fn looks_like_email(token: &str) -> bool {
    let trimmed = token.trim_matches(|c: char| {
        matches!(c, '<' | '>' | '(' | ')' | '[' | ']' | '{' | '}' | ',' | ';' | ':' | '"' | '\'')
    });
    let Some((local, domain)) = trimmed.split_once('@') else {
        return false;
    };
    !local.is_empty() && !domain.is_empty() && !domain.contains('@') && domain.contains('.')
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_string();
    }
    if max_chars <= 3 {
        return text.chars().take(max_chars).collect();
    }
    let mut out: String = text.chars().take(max_chars - 3).collect();
    out.push_str("...");
    out
}

fn sanitize_audit_text(raw: &str, max_chars: usize) -> String {
    let cleaned: String = raw.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    let redacted_tokens: Vec<&str> = cleaned
        .split_whitespace()
        .map(|tok| if looks_like_email(tok) { "[redacted-email]" } else { tok })
        .collect();
    truncate_chars(&redacted_tokens.join(" "), max_chars)
}

fn sanitize_audit_target(target: &str) -> String {
    let trimmed = target.trim();
    if trimmed.to_ascii_lowercase().starts_with("member:") {
        return "member:[redacted]".to_string();
    }
    let cleaned = sanitize_audit_text(trimmed, MAX_TARGET_CHARS);
    if cleaned.is_empty() { "-".to_string() } else { cleaned }
}

fn json_value_summary(val: &Value) -> Option<String> {
    match val {
        Value::Bool(b) => Some(b.to_string()),
        Value::Number(n) => Some(n.to_string()),
        Value::String(s) => {
            let clean = sanitize_audit_text(s, MAX_SUMMARY_VALUE_CHARS);
            if clean.is_empty() { None } else { Some(clean) }
        }
        _ => None,
    }
}

fn collect_allowlisted_fields(
    json_str: Option<&str>,
    label: &str,
    keys: &[&str],
    out: &mut Vec<String>,
) {
    let Some(raw) = json_str else {
        return;
    };
    let Ok(Value::Object(map)) = serde_json::from_str::<Value>(raw) else {
        return;
    };
    for &key in keys {
        if let Some(val) = map.get(key)
            && let Some(rendered) = json_value_summary(val)
        {
            out.push(format!("{label}.{key}={rendered}"));
        }
    }
}

fn summarize_audit_json(before_json: Option<&str>, after_json: Option<&str>) -> String {
    const BEFORE_KEYS: &[&str] = &[
        "mode",
        "verdict",
        "matched_rule",
        "preset",
        "visibility",
        "expert_threshold",
        "critical_threshold",
        "min_experts",
    ];
    const AFTER_KEYS: &[&str] = &[
        "actor_role",
        "mode",
        "verdict",
        "check_conclusion",
        "matched_rule",
        "bypass_accepted",
        "bypass_rejected_reason",
        "preset",
        "visibility",
        "expert_threshold",
        "critical_threshold",
        "min_experts",
    ];

    let mut parts = Vec::new();
    collect_allowlisted_fields(before_json, "before", BEFORE_KEYS, &mut parts);
    collect_allowlisted_fields(after_json, "after", AFTER_KEYS, &mut parts);
    if parts.is_empty() {
        "-".to_string()
    } else {
        truncate_chars(&parts.join("; "), MAX_SUMMARY_CHARS)
    }
}

impl SqliteStore {
    /// Collect an aggregate-only audit and compliance report dataset for `repo_id` covering
    /// `[since_secs, until_secs]` (inclusive Unix seconds UTC).
    ///
    /// Never returns member IDs, display names, emails, individual scores, `best_score`,
    /// self-check answers/feedback/grades, or source code snippets. Expert counts, and the coverage
    /// built on them, include only members who consented to `lead` visibility or wider. Audit actors are pseudonymized
    /// via [`pseudonymize_actor`].
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::InvalidValue`] if `since_secs > until_secs`, `repo_id` does not
    /// exist, or a stored row contains an invalid enum/negative count; returns
    /// [`StoreError::Database`] if querying `SQLite` fails.
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub async fn compliance_report(
        &self,
        repo_id: &str,
        since_secs: i64,
        until_secs: i64,
        expert_threshold: f64,
        critical_threshold: f64,
        min_experts: u32,
        listed_critical_paths: &BTreeSet<String>,
        repo_audit_prefix: Option<&str>,
        now_secs: i64,
    ) -> Result<ComplianceReportData, StoreError> {
        if since_secs > until_secs {
            return Err(StoreError::InvalidValue {
                field: "period",
                value: format!("{since_secs}..{until_secs}"),
            });
        }

        let Some(repo_row) = sqlx::query("SELECT name FROM repos WHERE id = ?")
            .bind(repo_id)
            .fetch_optional(self.pool())
            .await?
        else {
            return Err(StoreError::InvalidValue { field: "repo_id", value: repo_id.to_string() });
        };
        let repo_name: String = repo_row.try_get("name")?;

        let commit_row = sqlx::query(
            "SELECT COUNT(*) AS commit_count,
                    COALESCE(SUM(ai_lines), 0) AS ai_lines,
                    COALESCE(SUM(human_lines), 0) AS human_lines,
                    COALESCE(SUM(unknown_lines), 0) AS unknown_lines
             FROM commits
             WHERE repo_id = ? AND committed_at BETWEEN ? AND ?",
        )
        .bind(repo_id)
        .bind(since_secs)
        .bind(until_secs)
        .fetch_one(self.pool())
        .await?;

        let commits_in_period =
            non_negative_u64(commit_row.try_get("commit_count")?, "commit_count")?;
        let ai_lines = non_negative_u64(commit_row.try_get("ai_lines")?, "ai_lines")?;
        let human_lines = non_negative_u64(commit_row.try_get("human_lines")?, "human_lines")?;
        let unknown_lines =
            non_negative_u64(commit_row.try_get("unknown_lines")?, "unknown_lines")?;
        let total_lines = ai_lines.saturating_add(human_lines).saturating_add(unknown_lines);
        #[allow(clippy::cast_precision_loss)]
        let ai_share = if total_lines == 0 { 0.0 } else { ai_lines as f64 / total_lines as f64 };

        // Query signals in period grouped by `(module_id, kind)` — no member identifiers selected.
        let signal_rows = sqlx::query(
            "SELECT s.module_id, s.kind, COUNT(*) AS cnt
             FROM signals s
             INNER JOIN modules mo ON mo.id = s.module_id
             WHERE mo.repo_id = ? AND s.occurred_at BETWEEN ? AND ?
             GROUP BY s.module_id, s.kind",
        )
        .bind(repo_id)
        .bind(since_secs)
        .bind(until_secs)
        .fetch_all(self.pool())
        .await?;

        let mut total_signals = ComplianceSignalCounts::default();
        let mut by_module: BTreeMap<String, ComplianceSignalCounts> = BTreeMap::new();
        for row in signal_rows {
            let module_id: String = row.try_get("module_id")?;
            let kind_str: String = row.try_get("kind")?;
            let cnt = non_negative_u64(row.try_get("cnt")?, "signal_count")?;
            let kind = SignalKind::ALL
                .into_iter()
                .find(|k| k.as_str() == kind_str)
                .ok_or(StoreError::InvalidValue { field: "kind", value: kind_str })?;
            total_signals.add(kind, cnt);
            by_module.entry(module_id).or_default().add(kind, cnt);
        }

        let countable = self.countable_member_ids().await?;
        let expert_counts = self.expert_counts_among(repo_id, expert_threshold, &countable).await?;

        // Query module metadata and aggregate expert count only (never `best_score` or member IDs).
        let module_rows = sqlx::query(
            "SELECT mo.id, mo.root_path, mo.name, mo.language, mo.line_count, mo.criticality
             FROM modules mo
             WHERE mo.repo_id = ?
             ORDER BY mo.root_path ASC",
        )
        .bind(repo_id)
        .fetch_all(self.pool())
        .await?;

        let mut modules = Vec::with_capacity(module_rows.len());
        let mut critical_modules = 0_usize;
        let mut covered_critical_modules = 0_usize;
        for row in module_rows {
            let module_id: String = row.try_get("id")?;
            let root_path: String = row.try_get("root_path")?;
            let line_count = non_negative_u64(row.try_get("line_count")?, "line_count")?;
            let expert_count = expert_counts.get(&module_id).copied().unwrap_or(0);
            let stored_criticality: f64 = row.try_get("criticality")?;
            let listed_critical = listed_critical_paths.contains(&root_path);
            let criticality = if listed_critical {
                stored_criticality.max(critical_threshold)
            } else {
                stored_criticality
            };
            let is_critical = listed_critical || criticality >= critical_threshold;
            let meets_expert_floor = !is_critical || expert_count >= min_experts;
            if is_critical {
                critical_modules += 1;
                if expert_count >= min_experts {
                    covered_critical_modules += 1;
                }
            }
            let mod_sigs = by_module.remove(&module_id).unwrap_or_default();
            modules.push(ComplianceModuleRow {
                module_id,
                root_path,
                name: row.try_get("name")?,
                language: row.try_get("language")?,
                line_count,
                criticality,
                is_critical,
                expert_count,
                min_experts,
                meets_expert_floor,
                review_signals: mod_sigs.human_review_total(),
                understanding_signals: mod_sigs.understanding_total(),
                approve_only_signals: mod_sigs.approve_only,
                ai_accepted_signals: mod_sigs.authored_ai_accepted,
                human_authored_signals: mod_sigs.authored_human,
            });
        }

        let total_modules = modules.len();
        #[allow(clippy::cast_precision_loss)]
        let understanding_coverage = if critical_modules == 0 {
            None
        } else {
            Some(covered_critical_modules as f64 / critical_modules as f64)
        };

        // Aggregate self-check counts only — never select answers, feedback, grades, or member IDs.
        let sc_row = sqlx::query(
            "SELECT
                COALESCE(SUM(CASE WHEN created_at BETWEEN ? AND ? THEN 1 ELSE 0 END), 0) AS created_cnt,
                COALESCE(SUM(CASE WHEN status = 'completed' AND completed_at BETWEEN ? AND ? THEN 1 ELSE 0 END), 0) AS completed_cnt,
                COALESCE(SUM(CASE WHEN status = 'pending' AND created_at BETWEEN ? AND ? THEN 1 ELSE 0 END), 0) AS pending_cnt,
                COALESCE(SUM(CASE WHEN status = 'expired' AND created_at BETWEEN ? AND ? THEN 1 ELSE 0 END), 0) AS expired_cnt
             FROM self_checks
             WHERE repo_id = ?",
        )
        .bind(since_secs)
        .bind(until_secs)
        .bind(since_secs)
        .bind(until_secs)
        .bind(since_secs)
        .bind(until_secs)
        .bind(since_secs)
        .bind(until_secs)
        .bind(repo_id)
        .fetch_one(self.pool())
        .await?;

        let self_checks_created =
            non_negative_u64(sc_row.try_get("created_cnt")?, "self_checks_created")?;
        let self_checks_completed =
            non_negative_u64(sc_row.try_get("completed_cnt")?, "self_checks_completed")?;
        let self_checks_pending =
            non_negative_u64(sc_row.try_get("pending_cnt")?, "self_checks_pending")?;
        let self_checks_expired =
            non_negative_u64(sc_row.try_get("expired_cnt")?, "self_checks_expired")?;

        // Period-filtered audit log entries scoped to this repository and sanitized.
        let audit_rows = sqlx::query(
            "SELECT actor_id, action, target, before_json, after_json, at
             FROM audit_log
             WHERE at BETWEEN ? AND ?
             ORDER BY at ASC, id ASC",
        )
        .bind(since_secs)
        .bind(until_secs)
        .fetch_all(self.pool())
        .await?;

        let mut audit_entries = Vec::new();
        let mut gate_bypasses_accepted = 0_u64;
        let mut gate_bypasses_rejected = 0_u64;
        for row in audit_rows {
            let target_raw: String = row.try_get("target")?;
            if !audit_target_matches_repo(&target_raw, repo_id, &repo_name, repo_audit_prefix) {
                continue;
            }
            let actor_raw: String = row.try_get("actor_id")?;
            let action_raw: String = row.try_get("action")?;
            let before_json: Option<String> = row.try_get("before_json")?;
            let after_json: Option<String> = row.try_get("after_json")?;
            let at: i64 = row.try_get("at")?;

            if action_raw == "gate_bypass" {
                gate_bypasses_accepted = gate_bypasses_accepted.saturating_add(1);
            } else if action_raw == "gate_bypass_rejected" {
                gate_bypasses_rejected = gate_bypasses_rejected.saturating_add(1);
            }

            let action = {
                let s = sanitize_audit_text(&action_raw, MAX_ACTION_CHARS);
                if s.is_empty() { "-".to_string() } else { s }
            };
            audit_entries.push(ComplianceAuditEntry {
                actor_ref: pseudonymize_actor(&actor_raw),
                action,
                target: sanitize_audit_target(&target_raw),
                summary: summarize_audit_json(before_json.as_deref(), after_json.as_deref()),
                at,
            });
        }

        Ok(ComplianceReportData {
            repo_id: repo_id.to_string(),
            repo_name,
            period_since: since_secs,
            period_until: until_secs,
            generated_at: now_secs,
            expert_threshold,
            critical_threshold,
            min_experts,
            commits_in_period,
            ai_lines,
            human_lines,
            unknown_lines,
            ai_share,
            total_modules,
            critical_modules,
            covered_critical_modules,
            understanding_coverage,
            signals: total_signals,
            self_checks_created,
            self_checks_completed,
            self_checks_pending,
            self_checks_expired,
            gate_bypasses_accepted,
            gate_bypasses_rejected,
            modules,
            audit_entries,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use fogline_core::{SignalKind, VisibilityLevel};

    use crate::models::{
        AuditLogRecord, CommitRecord, ComprehensionScoreRecord, MemberConsent, MemberRecord,
        MemberRole, ModuleRecord, NewSelfCheck, RepoRecord, SelfCheckSubmission, SignalRecord,
    };
    use crate::sqlite::SqliteStore;

    use super::{audit_target_matches_repo, pseudonymize_actor};

    async fn seed_repo(store: &SqliteStore, id: &str, root: &str, name: &str) {
        store
            .upsert_repo(&RepoRecord {
                id: id.to_string(),
                root_path: root.to_string(),
                name: name.to_string(),
                default_branch: "main".to_string(),
                deployment_mode: "ci_only".to_string(),
            })
            .await
            .expect("upsert repo");
    }

    async fn seed_member(store: &SqliteStore, id: &str, name: &str, email: &str) {
        store
            .upsert_member(&MemberRecord {
                id: id.to_string(),
                display_name: name.to_string(),
                role: MemberRole::Member,
                email: email.to_string(),
                identities_json: "{}".to_string(),
                consent: MemberConsent::default(),
                timezone: "UTC".to_string(),
                working_week_json: "[\"mon\",\"tue\",\"wed\",\"thu\",\"fri\"]".to_string(),
            })
            .await
            .expect("upsert member");
    }

    #[test]
    fn pseudonymize_actor_is_deterministic_and_case_insensitive() {
        let a = pseudonymize_actor("Bob.Secret@Example.com");
        let b = pseudonymize_actor("  bob.secret@example.com ");
        assert_eq!(a, b);
        assert!(a.starts_with("actor:"));
        assert_eq!(a.len(), "actor:".len() + 12);
        assert!(!a.contains("bob"));
        assert!(!a.contains('@'));
    }

    #[tokio::test]
    async fn empty_repo_returns_zeroed_compliance_report() {
        let store = SqliteStore::open_in_memory().await.expect("open db");
        seed_repo(&store, "repo:empty:1", "/tmp/empty", "empty").await;

        let report = store
            .compliance_report(
                "repo:empty:1",
                1_000,
                2_000,
                0.6,
                0.5,
                2,
                &BTreeSet::new(),
                Some("acme/empty"),
                2_500,
            )
            .await
            .expect("compliance report");

        assert_eq!(report.repo_name, "empty");
        assert_eq!(report.commits_in_period, 0);
        assert_eq!(report.ai_lines, 0);
        assert!((report.ai_share - 0.0).abs() < f64::EPSILON);
        assert_eq!(report.total_modules, 0);
        assert_eq!(report.understanding_coverage, None);
        assert_eq!(report.self_checks_created, 0);
        assert_eq!(report.self_checks_completed, 0);
        assert_eq!(report.gate_bypasses_accepted, 0);
        assert_eq!(report.modules, []);
        assert_eq!(report.audit_entries, []);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn period_filtering_and_privacy_sanitization_are_enforced() {
        let store = SqliteStore::open_in_memory().await.expect("open db");
        seed_repo(&store, "repo:api:1", "/tmp/api", "api").await;
        seed_repo(&store, "repo:other:2", "/tmp/other", "other").await;
        seed_member(&store, "m-alice", "Alice Secret", "alice.secret@example.com").await;
        seed_member(&store, "m-bob", "Bob Secret", "bob.secret@example.com").await;

        store
            .upsert_module(&ModuleRecord {
                id: "mod-pay".to_string(),
                repo_id: "repo:api:1".to_string(),
                root_path: "src/payments".to_string(),
                name: "payments".to_string(),
                language: "rust".to_string(),
                criticality: 0.8,
                criticality_inputs_json: "{}".to_string(),
                line_count: 500,
                fan_in: 3,
            })
            .await
            .expect("upsert module");
        store
            .upsert_module(&ModuleRecord {
                id: "mod-util".to_string(),
                repo_id: "repo:api:1".to_string(),
                root_path: "src/util".to_string(),
                name: "util".to_string(),
                language: "rust".to_string(),
                criticality: 0.1,
                criticality_inputs_json: "{}".to_string(),
                line_count: 100,
                fan_in: 0,
            })
            .await
            .expect("upsert util");

        // Individual scores: never leaked in serialized report.
        store
            .upsert_score(&ComprehensionScoreRecord {
                member_id: "m-alice".to_string(),
                module_id: "mod-pay".to_string(),
                score: 0.95,
                computed_at: 1_500,
                signal_count: 3,
            })
            .await
            .expect("score alice");
        store
            .upsert_score(&ComprehensionScoreRecord {
                member_id: "m-bob".to_string(),
                module_id: "mod-pay".to_string(),
                score: 0.12,
                computed_at: 1_500,
                signal_count: 1,
            })
            .await
            .expect("score bob");

        // Commits: one outside window (t=500), one inside (t=1500), one after (t=2500).
        for (sha, at, ai, human, unknown) in [
            ("c-before", 500, 100, 0, 0),
            ("c-in", 1_500, 60, 30, 10),
            ("c-after", 2_500, 200, 0, 0),
        ] {
            store
                .upsert_commit(&CommitRecord {
                    repo_id: "repo:api:1".to_string(),
                    sha: sha.to_string(),
                    author_member_id: Some("m-alice".to_string()),
                    committed_at: at,
                    ai_lines: ai,
                    human_lines: human,
                    unknown_lines: unknown,
                    attribution_source: "git_ai".to_string(),
                })
                .await
                .expect("commit");
        }

        // Signals: outside and inside window.
        for (id, kind, at, member) in [
            ("s-old", SignalKind::ReviewSubstantive, 500, "m-alice"),
            ("s-ai", SignalKind::AuthoredAiAccepted, 1_200, "m-bob"),
            ("s-rev", SignalKind::ReviewSubstantive, 1_400, "m-alice"),
            ("s-exp", SignalKind::ExplainBack, 1_600, "m-alice"),
            ("s-tb", SignalKind::TeachBack, 1_700, "m-alice"),
            ("s-app", SignalKind::ApproveOnly, 1_800, "m-bob"),
        ] {
            store
                .record_signal(&SignalRecord {
                    id: id.to_string(),
                    member_id: member.to_string(),
                    module_id: "mod-pay".to_string(),
                    kind,
                    quality: Some(0.9),
                    occurred_at: at,
                    source_ref: format!("test:{id}"),
                    evidence_json: "{}".to_string(),
                })
                .await
                .expect("signal");
        }

        // Self-check completed in period with secret answer text.
        store
            .create_self_check(&NewSelfCheck {
                id: "sc-1".to_string(),
                repo_id: "repo:api:1".to_string(),
                pr_or_session_ref: "pr:42".to_string(),
                member_id: "m-alice".to_string(),
                module_ids: vec!["mod-pay".to_string()],
                questions_json: "[]".to_string(),
                token_nonce_hash: "nonce1".to_string(),
                token_expires_at: 9_000,
                created_at: 1_100,
            })
            .await
            .expect("create sc-1");
        let enc_key = crate::crypto::OrgEncryptionKey::from_secret("test-compliance-key")
            .expect("encryption key");
        store
            .complete_self_check(
                &SelfCheckSubmission {
                    self_check_id: "sc-1".to_string(),
                    expected_nonce_hash: "nonce1".to_string(),
                    answers_json: r#"["TOP_SECRET_ANSWER_XYZ"]"#.to_string(),
                    feedback_json: r#"["SECRET_FEEDBACK_ABC"]"#.to_string(),
                    grade: 0.91,
                    seconds_spent: 120,
                    completed_at: 1_550,
                },
                &enc_key,
            )
            .await
            .expect("complete sc-1");

        // Self-check outside period (created before, completed after).
        store
            .create_self_check(&NewSelfCheck {
                id: "sc-2".to_string(),
                repo_id: "repo:api:1".to_string(),
                pr_or_session_ref: "pr:43".to_string(),
                member_id: "m-bob".to_string(),
                module_ids: vec!["mod-pay".to_string()],
                questions_json: "[]".to_string(),
                token_nonce_hash: "nonce2".to_string(),
                token_expires_at: 9_000,
                created_at: 400,
            })
            .await
            .expect("create sc-2");

        // Audit logs: in-repo in-period, out-of-period, other-repo, sibling owner/same-name.
        for entry in [
            AuditLogRecord {
                id: "a-1".to_string(),
                actor_id: "bob.secret@example.com".to_string(),
                action: "gate_bypass".to_string(),
                target: "acme/api#42".to_string(),
                before_json: Some(
                    r#"{"mode":"hard_block","verdict":"hard_block","matched_rule":"ai-hard"}"#
                        .to_string(),
                ),
                after_json: Some(
                    r#"{"actor_role":"lead","verdict":"bypassed","bypass_accepted":true,"reason":"SECRET_BYPASS_REASON alice.secret@example.com fn secret_code() {}"}"#
                        .to_string(),
                ),
                at: 1_650,
            },
            AuditLogRecord {
                id: "a-old".to_string(),
                actor_id: "alice.secret@example.com".to_string(),
                action: "gate_bypass".to_string(),
                target: "acme/api#10".to_string(),
                before_json: None,
                after_json: None,
                at: 500,
            },
            AuditLogRecord {
                id: "a-other".to_string(),
                actor_id: "bob.secret@example.com".to_string(),
                action: "gate_bypass".to_string(),
                target: "other/api#99".to_string(),
                before_json: None,
                after_json: None,
                at: 1_700,
            },
            AuditLogRecord {
                id: "a-bare".to_string(),
                actor_id: "alice.secret@example.com".to_string(),
                action: "gate_bypass_rejected".to_string(),
                target: "api#44".to_string(),
                before_json: None,
                after_json: Some(
                    r#"{"actor_role":"member","bypass_rejected_reason":"role is not authorized for bob.secret@example.com"}"#
                        .to_string(),
                ),
                at: 1_750,
            },
        ] {
            store.record_audit_log(&entry).await.expect("audit log");
        }

        let listed = BTreeSet::from(["src/util".to_string()]);
        let report = store
            .compliance_report(
                "repo:api:1",
                1_000,
                2_000,
                0.6,
                0.5,
                2,
                &listed,
                Some("acme/api"),
                2_100,
            )
            .await
            .expect("compliance report");

        assert_eq!(report.commits_in_period, 1);
        assert_eq!(report.ai_lines, 60);
        assert_eq!(report.human_lines, 30);
        assert_eq!(report.unknown_lines, 10);
        assert!((report.ai_share - 0.6).abs() < 1e-9);
        assert_eq!(report.signals.review_substantive, 1);
        assert_eq!(report.signals.explain_back, 1);
        assert_eq!(report.signals.teach_back, 1);
        assert_eq!(report.signals.approve_only, 1);
        assert_eq!(report.signals.authored_ai_accepted, 1);
        assert_eq!(report.self_checks_created, 1);
        assert_eq!(report.self_checks_completed, 1);
        assert_eq!(report.self_checks_pending, 0);
        assert_eq!(report.critical_modules, 2);
        assert_eq!(report.covered_critical_modules, 0);
        assert_eq!(report.understanding_coverage, Some(0.0));
        assert_eq!(report.gate_bypasses_accepted, 1);
        assert_eq!(report.gate_bypasses_rejected, 1);
        assert_eq!(report.audit_entries.len(), 2);
        assert_eq!(report.audit_entries[0].actor_ref, pseudonymize_actor("bob.secret@example.com"));
        assert!(report.audit_entries[1].summary.contains("[redacted-email]"));

        // Alice is an expert on payments but hasn't consented, so she isn't counted until she does.
        assert_eq!(report.modules[0].expert_count, 0);
        store
            .change_own_visibility_consent("m-alice", VisibilityLevel::Lead, 2_050)
            .await
            .expect("alice consents");
        let consented = store
            .compliance_report(
                "repo:api:1",
                1_000,
                2_100,
                0.6,
                0.5,
                1,
                &listed,
                Some("acme/api"),
                2_100,
            )
            .await
            .expect("report after consent");
        assert_eq!(consented.modules[0].expert_count, 1);
        assert_eq!(consented.covered_critical_modules, 1);
        assert_eq!(consented.audit_entries.len(), 2, "who consented, and when, stays out");

        // Serialize entire report and confirm zero PII, individual scores, answers, or code leak.
        let json = serde_json::to_string(&report).expect("serialize report");
        let lower = json.to_lowercase();
        for needle in [
            "alice secret",
            "bob secret",
            "alice.secret@example.com",
            "bob.secret@example.com",
            "m-alice",
            "m-bob",
            "0.95",
            "0.12",
            "best_score",
            "top_secret_answer_xyz",
            "secret_feedback_abc",
            "secret_bypass_reason",
            "fn secret_code()",
            "other/api#99",
        ] {
            assert!(!lower.contains(needle), "report leaked `{needle}`: {json}");
        }
    }

    #[test]
    fn audit_target_matching_handles_default_and_explicit_repo_prefixes() {
        // Without an explicit `--repo owner/name`, `<owner>/<repo_name>#<pr>` matches so
        // `fogline gate` bypass entries are not silently dropped.
        assert!(audit_target_matches_repo("acme/api#42", "repo:api:1", "api", None));
        assert!(audit_target_matches_repo("acme/sub/api:check", "repo:api:1", "api", None));
        assert!(audit_target_matches_repo("api#44", "repo:api:1", "api", None));
        assert!(!audit_target_matches_repo("acme/api-v2#42", "repo:api:1", "api", None));
        assert!(!audit_target_matches_repo("acme/other#42", "repo:api:1", "api", None));
        assert!(!audit_target_matches_repo("acme#foo/api#42", "repo:api:1", "api", None));

        // With an explicit `--repo acme/api`, other owners sharing the same repo name are excluded.
        assert!(audit_target_matches_repo("acme/api#42", "repo:api:1", "api", Some("acme/api")));
        assert!(!audit_target_matches_repo("other/api#99", "repo:api:1", "api", Some("acme/api")));
        assert!(audit_target_matches_repo("api#44", "repo:api:1", "api", Some("acme/api")));
    }

    #[tokio::test]
    async fn invalid_period_and_unknown_repo_return_errors() {
        let store = SqliteStore::open_in_memory().await.expect("open db");
        let err = store
            .compliance_report("missing", 2_000, 1_000, 0.6, 0.5, 2, &BTreeSet::new(), None, 3_000)
            .await
            .expect_err("inverted period must fail");
        assert!(err.to_string().contains("period"));

        let err2 = store
            .compliance_report("missing", 1_000, 2_000, 0.6, 0.5, 2, &BTreeSet::new(), None, 3_000)
            .await
            .expect_err("missing repo must fail");
        assert!(err2.to_string().contains("repo_id"));
    }
}
