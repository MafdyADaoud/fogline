//! `fogline scan` pipeline: git history walk + AST module detection + scoring + local `SQLite` store.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use fogline_core::{
    CriticalityInputs, MemberSignals, ModuleInput, Policy, RepoScoreReport, Signal, SignalKind,
    evaluate_repo,
};
use fogline_git::{AttributionSource, CommitStats, WalkOptions, walk_history};
use fogline_parse::{ModuleInfo, scan_modules};
use fogline_store::{
    CommitRecord, ComprehensionScoreRecord, MemberConsent, MemberRecord, MemberRole, ModuleRecord,
    RepoRecord, ScanWriter, SignalRecord, SqliteStore,
};

use crate::glob::glob_match;
use crate::policy_cmd::load_repo_policy_or_default;

const SECONDS_PER_DAY: f64 = 86_400.0;

/// Per-module aggregate summary produced by [`run_scan_pipeline`].
#[derive(Debug, Clone)]
pub struct ScannedModule {
    /// Repository-relative module root path.
    pub root_path: String,
    /// Primary language label.
    pub language: String,
    /// Source line count.
    pub line_count: u64,
    /// Cross-module import fan-in.
    pub fan_in: u32,
    /// Fraction of attributed/total lines written by AI (`0.0..=1.0`).
    pub ai_share: f64,
    /// Normalized criticality in `0.0..=1.0`.
    pub criticality: f64,
    /// Whether the module is critical.
    pub is_critical: bool,
    /// Count of experts (`score >= expert_threshold`).
    pub experts: u32,
    /// Comprehension debt score.
    pub comprehension_debt: f64,
    /// Number of commits touching this module.
    pub commit_count: u32,
}

/// Repository-wide scan summary.
#[derive(Debug, Clone)]
pub struct ScanSummary {
    /// Display name of the scanned repository.
    pub repo_name: String,
    /// Number of commits walked.
    pub commits_scanned: usize,
    /// Total added lines across scanned commits.
    pub total_lines_added: u64,
    /// Total AI-attributed added lines.
    pub ai_lines: u64,
    /// Total human-attributed added lines.
    pub human_lines: u64,
    /// Total unknown-authorship added lines.
    pub unknown_lines: u64,
    /// Repository-wide AI share (`ai_lines / total_lines_added`, or `0.0`).
    pub ai_share: f64,
    /// Configured minimum experts per critical module.
    pub min_experts: u32,
    /// Configured expert score threshold.
    pub expert_threshold: f64,
    /// Configured criticality threshold for critical modules.
    pub critical_threshold: f64,
    /// Modules sorted by descending comprehension debt, then path.
    pub modules: Vec<ScannedModule>,
    /// Underlying core report.
    pub report: RepoScoreReport,
}

struct ModuleAccum {
    ai_lines: u64,
    human_lines: u64,
    unknown_lines: u64,
    total_churn: u64,
    commits: BTreeSet<String>,
}

/// Run a full local scan over `repo_path` for the last `months` months (`0` = full history).
///
/// # Errors
///
/// Returns an error if policy loading, AST module parsing, git traversal, or `SQLite` persistence
/// fails.
pub fn run_scan_pipeline(
    repo_path: &Path,
    months: u32,
    db_path: Option<&Path>,
    persist: bool,
) -> Result<ScanSummary> {
    let resolved = load_repo_policy_or_default(repo_path)?;
    let policy = &resolved.policy;

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0_i64, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
    let since_unix_secs = if months == 0 {
        None
    } else {
        let window_secs = i64::from(months).saturating_mul(30 * 86_400);
        Some(now_secs.saturating_sub(window_secs))
    };

    let parsed_modules = scan_modules(repo_path)
        .with_context(|| format!("failed to parse modules in `{}`", repo_path.display()))?;
    let commits =
        walk_history(repo_path, &WalkOptions { rev: "HEAD".to_string(), since_unix_secs })
            .with_context(|| format!("failed to walk git history in `{}`", repo_path.display()))?;

    let (inputs, accum, commit_signals) =
        build_module_inputs(&parsed_modules, &commits, policy, now_secs);
    let report = evaluate_repo(&inputs, &policy.scoring);

    let mut scanned_modules = Vec::with_capacity(parsed_modules.len());
    for ((pm, acc), mr) in parsed_modules.iter().zip(accum.iter()).zip(report.modules.iter()) {
        let total = acc.ai_lines + acc.human_lines + acc.unknown_lines;
        let mod_ai_share = ratio_u64(acc.ai_lines, total);
        #[allow(clippy::cast_possible_truncation)]
        let commit_count = acc.commits.len() as u32;
        scanned_modules.push(ScannedModule {
            root_path: pm.root_path.clone(),
            language: pm.language.as_str().to_string(),
            line_count: pm.line_count,
            fan_in: pm.fan_in,
            ai_share: mod_ai_share,
            criticality: mr.criticality,
            is_critical: mr.is_critical,
            experts: mr.experts,
            comprehension_debt: mr.comprehension_debt,
            commit_count,
        });
    }
    scanned_modules.sort_by(|a, b| {
        b.comprehension_debt
            .total_cmp(&a.comprehension_debt)
            .then_with(|| a.root_path.cmp(&b.root_path))
    });

    let ai_lines: u64 = commits.iter().map(|c| c.ai_lines).sum();
    let human_lines: u64 = commits.iter().map(|c| c.human_lines).sum();
    let unknown_lines: u64 = commits.iter().map(|c| c.unknown_lines).sum();
    let total_lines_added = ai_lines + human_lines + unknown_lines;
    let ai_share = ratio_u64(ai_lines, total_lines_added);

    let repo_name = repo_path
        .canonicalize()
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        .unwrap_or_else(|| "repository".to_string());

    let summary = ScanSummary {
        repo_name: repo_name.clone(),
        commits_scanned: commits.len(),
        total_lines_added,
        ai_lines,
        human_lines,
        unknown_lines,
        ai_share,
        min_experts: policy.scoring.min_experts,
        expert_threshold: policy.scoring.expert_threshold,
        critical_threshold: policy.scoring.critical_threshold,
        modules: scanned_modules,
        report: report.clone(),
    };

    if persist {
        let default_dir = repo_path.join(".fogline");
        let default_db = default_dir.join("fogline.db");
        if db_path.is_none() {
            ignore_state_dir(&default_dir)?;
        }
        let target_db = db_path.unwrap_or(&default_db);
        persist_scan_sqlite(
            target_db,
            repo_path,
            &repo_name,
            policy,
            &parsed_modules,
            &commits,
            &report,
            &commit_signals,
            now_secs,
        )?;
    }

    Ok(summary)
}

/// Create `<repo>/.fogline/` with a `.gitignore` that ignores everything in it.
///
/// The database holds every author's email and per-module scores. Without this, a routine
/// `git add .` would commit individual data into the repository for anyone with read access.
fn ignore_state_dir(dir: &Path) -> Result<()> {
    fs::create_dir_all(dir)
        .with_context(|| format!("failed to create state directory `{}`", dir.display()))?;
    let gitignore = dir.join(".gitignore");
    if !gitignore.exists() {
        fs::write(&gitignore, "# Fogline local state: individual data, never commit.\n*\n")
            .with_context(|| format!("failed to write `{}`", gitignore.display()))?;
    }
    Ok(())
}

#[allow(clippy::cast_precision_loss)]
fn ratio_u64(num: u64, den: u64) -> f64 {
    if den == 0 { 0.0 } else { (num as f64 / den as f64).clamp(0.0, 1.0) }
}

/// Lines one commit touched in one module, split by attribution.
#[derive(Default)]
struct LineDelta {
    ai: u64,
    human: u64,
    unknown: u64,
    churn: u64,
}

struct PendingSignal {
    member_email: String,
    module_idx: usize,
    kind: SignalKind,
    quality: f64,
    occurred_at: i64,
    source_ref: String,
    lines_changed: u64,
}

fn build_module_inputs(
    modules: &[ModuleInfo],
    commits: &[CommitStats],
    policy: &Policy,
    now_secs: i64,
) -> (Vec<ModuleInput>, Vec<ModuleAccum>, Vec<PendingSignal>) {
    let mut file_to_module: BTreeMap<&str, usize> = BTreeMap::new();
    let mut root_prefixes: Vec<(&str, usize)> = Vec::with_capacity(modules.len());
    for (idx, m) in modules.iter().enumerate() {
        root_prefixes.push((m.root_path.as_str(), idx));
        for f in &m.files {
            file_to_module.insert(f.as_str(), idx);
        }
    }
    root_prefixes.sort_by_key(|a| (a.0 == ".", std::cmp::Reverse(a.0.len())));

    let mut accum: Vec<ModuleAccum> = (0..modules.len())
        .map(|_| ModuleAccum {
            ai_lines: 0,
            human_lines: 0,
            unknown_lines: 0,
            total_churn: 0,
            commits: BTreeSet::new(),
        })
        .collect();

    accumulate_module_churn(commits, &file_to_module, &root_prefixes, &mut accum);
    let (per_module_member_signals, pending_signals) =
        collect_commit_signals(modules, commits, &file_to_module, &root_prefixes, &accum, now_secs);
    let inputs = assemble_inputs(modules, &accum, &per_module_member_signals, policy);
    (inputs, accum, pending_signals)
}

fn accumulate_module_churn(
    commits: &[CommitStats],
    file_to_module: &BTreeMap<&str, usize>,
    root_prefixes: &[(&str, usize)],
    accum: &mut [ModuleAccum],
) {
    for commit in commits.iter().rev() {
        for file in &commit.files {
            let Some(idx) = resolve_module_idx(&file.path, file_to_module, root_prefixes) else {
                continue;
            };
            let acc = &mut accum[idx];
            acc.ai_lines += file.ai_lines;
            acc.human_lines += file.human_lines;
            acc.unknown_lines += file.unknown_lines;
            acc.total_churn += file.lines_added + file.lines_deleted;
            acc.commits.insert(commit.sha.clone());
        }
    }
}

fn collect_commit_signals(
    modules: &[ModuleInfo],
    commits: &[CommitStats],
    file_to_module: &BTreeMap<&str, usize>,
    root_prefixes: &[(&str, usize)],
    accum: &[ModuleAccum],
    now_secs: i64,
) -> (Vec<BTreeMap<String, Vec<Signal>>>, Vec<PendingSignal>) {
    let mut running_churn = vec![0_u64; modules.len()];
    let mut per_module_member_signals: Vec<BTreeMap<String, Vec<Signal>>> =
        vec![BTreeMap::new(); modules.len()];
    let mut pending_signals = Vec::new();

    for commit in commits.iter().rev() {
        let mut commit_module_delta: BTreeMap<usize, LineDelta> = BTreeMap::new();
        for file in &commit.files {
            let Some(idx) = resolve_module_idx(&file.path, file_to_module, root_prefixes) else {
                continue;
            };
            let entry = commit_module_delta.entry(idx).or_default();
            entry.ai += file.ai_lines;
            entry.human += file.human_lines;
            entry.unknown += file.unknown_lines;
            entry.churn += file.lines_added + file.lines_deleted;
        }

        #[allow(clippy::cast_precision_loss)]
        let age_days =
            ((now_secs.saturating_sub(commit.committed_at)).max(0) as f64) / SECONDS_PER_DAY;

        for (idx, LineDelta { ai, human, unknown, churn }) in commit_module_delta {
            running_churn[idx] += churn;
            let lines_changed_since = accum[idx].total_churn.saturating_sub(running_churn[idx]);
            let mod_size = modules[idx].line_count.max(1);

            if human > 0 {
                let quality = ratio_u64(human, mod_size);
                push_signal(
                    &mut per_module_member_signals[idx],
                    &mut pending_signals,
                    commit,
                    idx,
                    &modules[idx].root_path,
                    SignalKind::AuthoredHuman,
                    quality,
                    age_days,
                    lines_changed_since,
                    human,
                    "human",
                );
            }
            if unknown > 0 {
                push_signal(
                    &mut per_module_member_signals[idx],
                    &mut pending_signals,
                    commit,
                    idx,
                    &modules[idx].root_path,
                    SignalKind::AuthoredUnknown,
                    ratio_u64(unknown, mod_size),
                    age_days,
                    lines_changed_since,
                    unknown,
                    "unknown",
                );
            }
            if ai > 0 {
                push_signal(
                    &mut per_module_member_signals[idx],
                    &mut pending_signals,
                    commit,
                    idx,
                    &modules[idx].root_path,
                    SignalKind::AuthoredAiAccepted,
                    1.0,
                    age_days,
                    lines_changed_since,
                    ai,
                    "ai",
                );
            }
        }
    }

    (per_module_member_signals, pending_signals)
}

#[allow(clippy::too_many_arguments)]
fn push_signal(
    member_map: &mut BTreeMap<String, Vec<Signal>>,
    pending: &mut Vec<PendingSignal>,
    commit: &CommitStats,
    module_idx: usize,
    root_path: &str,
    kind: SignalKind,
    quality: f64,
    age_days: f64,
    lines_changed_since: u64,
    lines_changed: u64,
    tag: &str,
) {
    member_map.entry(commit.author_email.clone()).or_default().push(Signal {
        kind,
        quality,
        age_days,
        lines_changed_since,
    });
    pending.push(PendingSignal {
        member_email: commit.author_email.clone(),
        module_idx,
        kind,
        quality,
        occurred_at: commit.committed_at,
        source_ref: format!("git:{}:{root_path}:{tag}", commit.sha),
        lines_changed,
    });
}

fn assemble_inputs(
    modules: &[ModuleInfo],
    accum: &[ModuleAccum],
    per_module_member_signals: &[BTreeMap<String, Vec<Signal>>],
    policy: &Policy,
) -> Vec<ModuleInput> {
    let max_churn = accum.iter().map(|a| a.total_churn).max().unwrap_or(0).max(1);
    let max_fanin = modules.iter().map(|m| m.fan_in).max().unwrap_or(0).max(1);

    modules
        .iter()
        .enumerate()
        .map(|(idx, m)| {
            let acc = &accum[idx];
            let total = acc.ai_lines + acc.human_lines + acc.unknown_lines;
            let listed_critical = policy.scoring.critical_paths.iter().any(|pat| {
                glob_match(pat, &m.root_path) || m.files.iter().any(|f| glob_match(pat, f))
            });
            let member_signals = per_module_member_signals[idx]
                .iter()
                .map(|(member_id, signals)| MemberSignals {
                    member_id: member_id.clone(),
                    signals: signals.clone(),
                })
                .collect();

            ModuleInput {
                root_path: m.root_path.clone(),
                line_count: m.line_count,
                ai_share: ratio_u64(acc.ai_lines, total),
                criticality_inputs: CriticalityInputs {
                    churn: ratio_u64(acc.total_churn, max_churn),
                    incidents: 0.0,
                    fanin: ratio_u64(u64::from(m.fan_in), u64::from(max_fanin)),
                    override_boost: 0.0,
                },
                listed_critical,
                member_signals,
            }
        })
        .collect()
}

fn resolve_module_idx(
    file_path: &str,
    file_to_module: &BTreeMap<&str, usize>,
    root_prefixes: &[(&str, usize)],
) -> Option<usize> {
    if let Some(&idx) = file_to_module.get(file_path) {
        return Some(idx);
    }
    for &(prefix, idx) in root_prefixes {
        if prefix == "."
            || file_path == prefix
            || file_path.strip_prefix(prefix).is_some_and(|rest| rest.starts_with('/'))
        {
            return Some(idx);
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn persist_scan_sqlite(
    db_path: &Path,
    repo_path: &Path,
    repo_name: &str,
    policy: &Policy,
    modules: &[ModuleInfo],
    commits: &[CommitStats],
    report: &RepoScoreReport,
    signals: &[PendingSignal],
    now_secs: i64,
) -> Result<()> {
    if let Some(parent) = db_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).with_context(|| {
            format!("failed to create database directory `{}`", parent.display())
        })?;
    }
    let canonical_root = repo_path
        .canonicalize()
        .unwrap_or_else(|_| repo_path.to_path_buf())
        .to_string_lossy()
        .into_owned();

    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    rt.block_on(persist_scan_async(
        db_path,
        canonical_root,
        repo_name,
        policy,
        modules,
        commits,
        report,
        signals,
        now_secs,
    ))?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn persist_scan_async(
    db_path: &Path,
    canonical_root: String,
    repo_name: &str,
    policy: &Policy,
    modules: &[ModuleInfo],
    commits: &[CommitStats],
    report: &RepoScoreReport,
    signals: &[PendingSignal],
    now_secs: i64,
) -> Result<()> {
    let store = SqliteStore::open_path(db_path).await?;
    // One transaction for the whole scan: if anything fails (or the process is killed)
    // before `commit`, the database keeps the previous complete scan.
    let mut writer = store.begin_scan().await?;
    let repo_id = writer
        .upsert_repo(&RepoRecord {
            id: repo_id_for(repo_name, &canonical_root),
            root_path: canonical_root,
            name: repo_name.to_string(),
            default_branch: "main".to_string(),
            deployment_mode: format!("{:?}", policy.mode).to_ascii_lowercase(),
        })
        .await?;

    let mut member_ids: BTreeMap<String, String> = BTreeMap::new();
    for commit in commits {
        if member_ids.contains_key(&commit.author_email) {
            continue;
        }
        let id = writer
            .upsert_member(&MemberRecord {
                id: format!("member:{}", commit.author_email),
                display_name: commit.author_name.clone(),
                role: MemberRole::Member,
                email: commit.author_email.clone(),
                identities_json: "{}".to_string(),
                consent: MemberConsent::default(),
                timezone: "UTC".to_string(),
                working_week_json: "[]".to_string(),
            })
            .await?;
        member_ids.insert(commit.author_email.clone(), id);
    }

    let mut module_ids = Vec::with_capacity(modules.len());
    for (m, mr) in modules.iter().zip(report.modules.iter()) {
        let mod_id = writer
            .upsert_module(&ModuleRecord {
                id: format!("mod:{repo_id}:{}", m.root_path),
                repo_id: repo_id.clone(),
                root_path: m.root_path.clone(),
                name: m.name.clone(),
                language: m.language.as_str().to_string(),
                criticality: mr.criticality,
                criticality_inputs_json: "{}".to_string(),
                line_count: m.line_count,
                fan_in: m.fan_in,
            })
            .await?;
        module_ids.push(mod_id);
    }

    persist_commits_and_signals(
        &mut writer,
        &repo_id,
        &member_ids,
        &module_ids,
        commits,
        report,
        signals,
        now_secs,
    )
    .await?;
    writer.commit().await?;
    Ok(())
}

/// Stable repository ID: the folder name for readability plus a hash of the canonical
/// root path, so two different repos that share a folder name (`api`) never collide.
fn repo_id_for(repo_name: &str, canonical_root: &str) -> String {
    format!("repo:{repo_name}:{:016x}", fnv1a64(canonical_root.as_bytes()))
}

/// 64-bit FNV-1a. Stable across Rust versions and platforms, unlike `DefaultHasher`.
fn fnv1a64(bytes: &[u8]) -> u64 {
    const OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0000_0100_0000_01b3;
    bytes.iter().fold(OFFSET, |hash, &b| (hash ^ u64::from(b)).wrapping_mul(PRIME))
}

#[allow(clippy::too_many_arguments)]
async fn persist_commits_and_signals(
    store: &mut ScanWriter,
    repo_id: &str,
    member_ids: &BTreeMap<String, String>,
    module_ids: &[String],
    commits: &[CommitStats],
    report: &RepoScoreReport,
    signals: &[PendingSignal],
    now_secs: i64,
) -> Result<()> {
    for commit in commits {
        let source = match commit.attribution_source {
            AttributionSource::GitAi => "git_ai",
            AttributionSource::NoteAdapter => "note_adapter",
            AttributionSource::Trailer => "trailer",
            AttributionSource::None => "none",
        };
        store
            .upsert_commit(&CommitRecord {
                repo_id: repo_id.to_string(),
                sha: commit.sha.clone(),
                author_member_id: member_ids.get(&commit.author_email).cloned(),
                committed_at: commit.committed_at,
                ai_lines: commit.ai_lines,
                human_lines: commit.human_lines,
                unknown_lines: commit.unknown_lines,
                attribution_source: source.to_string(),
            })
            .await?;
    }

    let mut signal_counts: BTreeMap<(String, String), u32> = BTreeMap::new();
    for sig in signals {
        let Some(member_id) = member_ids.get(&sig.member_email) else { continue };
        let module_id = &module_ids[sig.module_idx];
        *signal_counts.entry((member_id.clone(), module_id.clone())).or_insert(0) += 1;
        store
            .record_signal(&SignalRecord {
                id: format!("sig:{}", sig.source_ref),
                member_id: member_id.clone(),
                module_id: module_id.clone(),
                kind: sig.kind,
                quality: Some(sig.quality),
                occurred_at: sig.occurred_at,
                source_ref: sig.source_ref.clone(),
                evidence_json: format!("{{\"lines\":{}}}", sig.lines_changed),
            })
            .await?;
    }

    for (idx, mr) in report.modules.iter().enumerate() {
        let module_id = &module_ids[idx];
        for (email, &score) in &mr.member_scores {
            let Some(member_id) = member_ids.get(email) else { continue };
            let count =
                signal_counts.get(&(member_id.clone(), module_id.clone())).copied().unwrap_or(0);
            store
                .upsert_score(&ComprehensionScoreRecord {
                    member_id: member_id.clone(),
                    module_id: module_id.clone(),
                    score,
                    computed_at: now_secs,
                    signal_count: count,
                })
                .await?;
        }
    }
    Ok(())
}

/// Format [`ScanSummary`] as a concise terminal report showing AI share, critical modules,
/// experts per module, and Understanding Coverage.
#[must_use]
pub fn render_terminal_report(summary: &ScanSummary) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    let critical_total = summary.modules.iter().filter(|m| m.is_critical).count();
    let covered_critical = summary
        .modules
        .iter()
        .filter(|m| m.is_critical && m.experts >= summary.min_experts)
        .count();

    let _ = writeln!(out, "Fogline scan report: {}", summary.repo_name);
    let _ = writeln!(
        out,
        "Commits scanned: {} | Lines added: {} (AI: {}, Human: {}, Unknown: {})",
        summary.commits_scanned,
        summary.total_lines_added,
        summary.ai_lines,
        summary.human_lines,
        summary.unknown_lines
    );
    let _ = writeln!(out, "AI share: {:.1}%", summary.ai_share * 100.0);

    let coverage_str = summary.report.understanding_coverage.map_or_else(
        || "n/a (0 critical modules)".to_string(),
        |uc| {
            format!(
                "{:.1}% ({covered_critical}/{critical_total} critical modules covered)",
                uc * 100.0
            )
        },
    );
    let _ = writeln!(
        out,
        "Understanding coverage: {coverage_str} | Critical modules: {critical_total} | Total debt: {:.2}",
        summary.report.total_debt
    );

    if summary.modules.is_empty() {
        let _ = writeln!(out, "\nNo supported source modules detected.");
        return out;
    }

    let _ = writeln!(
        out,
        "\n{:<32} {:<10} {:>6} {:>8} {:>9} {:>7}",
        "Module", "Lang", "Crit", "Experts", "AI share", "Debt"
    );
    for m in &summary.modules {
        let crit_flag = if m.is_critical { "*" } else { " " };
        let experts_str = format!("{}/{}", m.experts, summary.min_experts);
        let _ = writeln!(
            out,
            "{:<32} {:<10} {:>5}{} {:>8} {:>8.1}% {:>7.2}",
            m.root_path,
            m.language,
            format!("{:.2}", m.criticality),
            crit_flag,
            experts_str,
            m.ai_share * 100.0,
            m.comprehension_debt
        );
    }
    let _ = writeln!(
        out,
        "\n* = critical module (criticality >= {:.2} or listed in critical_paths)",
        summary.critical_threshold
    );
    out
}

#[cfg(test)]
mod tests {
    use super::{fnv1a64, repo_id_for};

    #[test]
    fn repo_ids_are_stable_and_differ_by_root_path() {
        // Published FNV-1a 64 test vectors: IDs in existing databases must never change.
        assert_eq!(fnv1a64(b""), 0xcbf2_9ce4_8422_2325);
        assert_eq!(fnv1a64(b"a"), 0xaf63_dc4c_8601_ec8c);
        assert_ne!(repo_id_for("api", "/work/team-a/api"), repo_id_for("api", "/work/team-b/api"));
        assert!(repo_id_for("api", "/work/team-a/api").starts_with("repo:api:"));
    }
}
