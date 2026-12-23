//! `fogline scan` pipeline: git history walk + AST module detection + scoring + local `SQLite` store.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use fogline_core::{
    CriticalityInputs, MemberSignals, ModuleInput, Policy, RepoScoreReport, ScoringConfig, Signal,
    SignalKind, evaluate_repo,
};
use fogline_git::{AttributionSource, CommitStats, WalkOptions, list_tracked_files, walk_history};
use fogline_parse::{ModuleInfo, scan_modules, scan_modules_from_files};
use fogline_store::{
    CommitRecord, ComprehensionScoreRecord, MemberConsent, MemberRecord, MemberRole,
    ModuleChurnRecord, ModuleRecord, RepoRecord, ScanWriter, SignalRecord, SqliteStore,
};
use serde::Serialize;

use crate::glob::glob_match;
use crate::incident::{StoredCriticality, criticality_inputs_json};
use crate::policy_cmd::load_repo_policy_or_default;
use crate::profile::write_private_file;
use crate::selfcheck::git_user_email;

const SECONDS_PER_DAY: f64 = 86_400.0;

/// Schema version for `.fogline/ide-snapshot.json`.
pub const IDE_SNAPSHOT_SCHEMA_VERSION: u32 = 1;

/// Offline, privacy-safe snapshot consumed by the VS Code extension (`P4-03`).
///
/// Holds aggregate per-module metadata plus only the local `git config user.email`'s own
/// [`Signal`]s (never other teammates' emails, names, signals, scores, or source snippets).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct IdeSnapshot {
    /// Snapshot schema version.
    pub schema_version: u32,
    /// Unix timestamp (seconds) when the snapshot was generated.
    pub generated_at: i64,
    /// Display name of the scanned repository.
    pub repo_name: String,
    /// Resolved scoring policy configuration for local WASM evaluation.
    pub scoring_config: ScoringConfig,
    /// Per-module aggregate metadata and the local user's own signals.
    pub modules: Vec<IdeModuleSnapshot>,
}

/// Per-module entry inside [`IdeSnapshot`].
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct IdeModuleSnapshot {
    /// Repository-relative module root path.
    pub root_path: String,
    /// Primary language label.
    pub language: String,
    /// Repository-relative file paths belonging to this module.
    pub files: Vec<String>,
    /// Source line count.
    pub line_count: u64,
    /// Fraction of attributed/total lines written by AI (`0.0..=1.0`).
    pub ai_share: f64,
    /// Cross-module import fan-in.
    pub fan_in: u32,
    /// Normalized criticality inputs for WASM evaluation.
    pub criticality_inputs: CriticalityInputs,
    /// Whether this module matches `scoring.critical_paths` in policy.
    pub listed_critical: bool,
    /// Aggregate count of experts (`score >= expert_threshold`).
    pub experts: u32,
    /// Configured minimum experts per critical module.
    pub min_experts: u32,
    /// Configured expert score threshold `theta`.
    pub expert_threshold: f64,
    /// Only the local `git config user.email`'s own signals on this module (empty when unset).
    pub my_signals: Vec<Signal>,
}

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
    /// Highest member score on this module (`0.0` with no signals). Shown without a name, so
    /// reports stay aggregate-only.
    pub best_score: f64,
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
    /// Lines added plus deleted per author email, for change decay.
    author_churn: BTreeMap<String, u64>,
    commits: BTreeSet<String>,
}

/// Scan repository modules using Git's tracked file index when available, falling back to a
/// filesystem walk for non-Git directories.
///
/// # Errors
///
/// Returns an error if module parsing fails.
pub fn scan_repo_modules(repo_path: &Path) -> Result<Vec<ModuleInfo>> {
    match list_tracked_files(repo_path) {
        Ok(tracked) => scan_modules_from_files(repo_path, &tracked).with_context(|| {
            format!("failed to parse tracked modules in `{}`", repo_path.display())
        }),
        Err(_) => scan_modules(repo_path)
            .with_context(|| format!("failed to parse modules in `{}`", repo_path.display())),
    }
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
    run_scan_pipeline_inner(repo_path, months, db_path, persist, false)
}

/// Run a full local scan and also write a privacy-safe offline IDE snapshot to
/// `<repo_path>/.fogline/ide-snapshot.json` (git-ignored, mode `0600` on Unix).
///
/// # Errors
///
/// Returns an error if policy loading, AST module parsing, git traversal, `SQLite` persistence,
/// or snapshot writing fails.
pub fn run_scan_pipeline_with_ide_snapshot(
    repo_path: &Path,
    months: u32,
    db_path: Option<&Path>,
    persist: bool,
) -> Result<ScanSummary> {
    run_scan_pipeline_inner(repo_path, months, db_path, persist, true)
}

fn run_scan_pipeline_inner(
    repo_path: &Path,
    months: u32,
    db_path: Option<&Path>,
    persist: bool,
    write_ide_snapshot: bool,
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

    let parsed_modules = scan_repo_modules(repo_path)?;
    let commits =
        walk_history(repo_path, &WalkOptions { rev: "HEAD".to_string(), since_unix_secs })
            .with_context(|| format!("failed to walk git history in `{}`", repo_path.display()))?;

    let repo_name = repo_path
        .canonicalize()
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        .unwrap_or_else(|| "repository".to_string());
    let canonical_root = repo_path
        .canonicalize()
        .unwrap_or_else(|_| repo_path.to_path_buf())
        .to_string_lossy()
        .into_owned();
    let default_dir = repo_path.join(".fogline");
    let default_db = default_dir.join("fogline.db");
    let target_db = db_path.unwrap_or(&default_db);
    let RecordedState { signals: recorded, incidents } =
        load_recorded_state(target_db, &repo_id_for(&repo_name, &canonical_root))?;

    let (mut inputs, accum, commit_signals, churn) =
        build_module_inputs(&parsed_modules, &commits, &recorded, policy, now_secs);
    for input in &mut inputs {
        if let Some(rate) = incidents.get(&input.root_path) {
            input.criticality_inputs.incidents = *rate;
        }
    }
    let report = evaluate_repo(&inputs, &policy.scoring);

    let scanned_modules = build_scanned_modules(&parsed_modules, &accum, &report);

    let ai_lines: u64 = commits.iter().map(|c| c.ai_lines).sum();
    let human_lines: u64 = commits.iter().map(|c| c.human_lines).sum();
    let unknown_lines: u64 = commits.iter().map(|c| c.unknown_lines).sum();
    let total_lines_added = ai_lines + human_lines + unknown_lines;
    let ai_share = ratio_u64(ai_lines, total_lines_added);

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
        if db_path.is_none() {
            ignore_state_dir(&default_dir)?;
        }
        persist_scan_sqlite(
            target_db,
            canonical_root,
            &repo_name,
            policy,
            &parsed_modules,
            &inputs,
            &commits,
            &report,
            &ScanEvidence { history: &commit_signals, recorded: &recorded, churn: &churn },
            now_secs,
        )?;
    }

    if write_ide_snapshot {
        write_ide_snapshot_file(
            repo_path,
            &default_dir,
            &repo_name,
            policy,
            &parsed_modules,
            &inputs,
            &report,
            now_secs,
        )?;
    }

    Ok(summary)
}

fn build_scanned_modules(
    parsed_modules: &[ModuleInfo],
    accum: &[ModuleAccum],
    report: &RepoScoreReport,
) -> Vec<ScannedModule> {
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
            best_score: mr.member_scores.values().copied().fold(0.0, f64::max),
            comprehension_debt: mr.comprehension_debt,
            commit_count,
        });
    }
    scanned_modules.sort_by(|a, b| {
        b.comprehension_debt
            .total_cmp(&a.comprehension_debt)
            .then_with(|| a.root_path.cmp(&b.root_path))
    });
    scanned_modules
}

#[allow(clippy::too_many_arguments)]
fn write_ide_snapshot_file(
    repo_path: &Path,
    state_dir: &Path,
    repo_name: &str,
    policy: &Policy,
    parsed_modules: &[ModuleInfo],
    inputs: &[ModuleInput],
    report: &RepoScoreReport,
    now_secs: i64,
) -> Result<()> {
    ignore_state_dir(state_dir)?;
    let local_email = git_user_email(repo_path);
    let snapshot = build_ide_snapshot(
        repo_name,
        policy,
        parsed_modules,
        inputs,
        report,
        local_email.as_deref(),
        now_secs,
    );
    let json =
        serde_json::to_string_pretty(&snapshot).context("failed to serialize IDE snapshot")?;
    write_private_file(&state_dir.join("ide-snapshot.json"), &json)
}

/// Build an offline, privacy-safe [`IdeSnapshot`] containing aggregate module metadata and only
/// the matching `local_email`'s own signals (case-insensitive; empty when `local_email` is `None`).
#[must_use]
pub fn build_ide_snapshot(
    repo_name: &str,
    policy: &Policy,
    parsed_modules: &[ModuleInfo],
    inputs: &[ModuleInput],
    report: &RepoScoreReport,
    local_email: Option<&str>,
    generated_at: i64,
) -> IdeSnapshot {
    let mut modules = Vec::with_capacity(parsed_modules.len());
    for ((pm, input), mr) in parsed_modules.iter().zip(inputs.iter()).zip(report.modules.iter()) {
        let my_signals = match local_email {
            Some(email) => input
                .member_signals
                .iter()
                .filter(|entry| entry.member_id.eq_ignore_ascii_case(email))
                .flat_map(|entry| entry.signals.iter().copied())
                .collect(),
            None => Vec::new(),
        };
        modules.push(IdeModuleSnapshot {
            root_path: pm.root_path.clone(),
            language: pm.language.as_str().to_string(),
            files: pm.files.clone(),
            line_count: pm.line_count,
            ai_share: input.ai_share,
            fan_in: pm.fan_in,
            criticality_inputs: input.criticality_inputs,
            listed_critical: input.listed_critical,
            experts: mr.experts,
            min_experts: policy.scoring.min_experts,
            expert_threshold: policy.scoring.expert_threshold,
            my_signals,
        });
    }
    modules.sort_by(|a, b| a.root_path.cmp(&b.root_path));
    IdeSnapshot {
        schema_version: IDE_SNAPSHOT_SCHEMA_VERSION,
        generated_at,
        repo_name: repo_name.to_string(),
        scoring_config: policy.scoring.clone(),
        modules,
    }
}

/// Create `<repo>/.fogline/` with a `.gitignore` that ignores everything in it.
///
/// The database holds every author's email and per-module scores. Without this, a routine
/// `git add .` would commit individual data into the repository for anyone with read access.
pub(crate) fn ignore_state_dir(dir: &Path) -> Result<()> {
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

/// A signal from the signal log that history can't rebuild (a self-check today), read back so
/// a scan scores the same evidence a self-check recompute does instead of overwriting it.
struct RecordedSignal {
    member_id: String,
    /// Email of the member, used as the scoring key alongside commit authors.
    member_email: String,
    /// Root path of the module the signal is about.
    module_root: String,
    kind: SignalKind,
    quality: f64,
    occurred_at: i64,
}

/// What a previous run stored that git history can't rebuild.
#[derive(Default)]
struct RecordedState {
    signals: Vec<RecordedSignal>,
    /// Normalized incident rate per module root path, from the last `fogline incident sync`.
    incidents: BTreeMap<String, f64>,
}

/// Lines one commit changed in one module (added plus deleted).
struct ChurnEvent {
    module_idx: usize,
    sha: String,
    author_email: String,
    committed_at: i64,
    churn: u64,
}

/// Everything a scan writes about who engaged with which module.
struct ScanEvidence<'a> {
    history: &'a [PendingSignal],
    recorded: &'a [RecordedSignal],
    churn: &'a [ChurnEvent],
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
    recorded: &[RecordedSignal],
    policy: &Policy,
    now_secs: i64,
) -> (Vec<ModuleInput>, Vec<ModuleAccum>, Vec<PendingSignal>, Vec<ChurnEvent>) {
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
            author_churn: BTreeMap::new(),
            commits: BTreeSet::new(),
        })
        .collect();

    accumulate_module_churn(commits, &file_to_module, &root_prefixes, &mut accum);
    let (mut per_module_member_signals, pending_signals) =
        collect_commit_signals(modules, commits, &file_to_module, &root_prefixes, &accum, now_secs);
    let churn = collect_churn_events(commits, &file_to_module, &root_prefixes);
    add_recorded_signals(modules, recorded, &churn, now_secs, &mut per_module_member_signals);
    let inputs = assemble_inputs(modules, &accum, &per_module_member_signals, policy);
    (inputs, accum, pending_signals, churn)
}

/// Per-commit, per-module churn, oldest commit first.
fn collect_churn_events(
    commits: &[CommitStats],
    file_to_module: &BTreeMap<&str, usize>,
    root_prefixes: &[(&str, usize)],
) -> Vec<ChurnEvent> {
    let mut events = Vec::new();
    for commit in commits.iter().rev() {
        let mut per_module: BTreeMap<usize, u64> = BTreeMap::new();
        for file in &commit.files {
            let Some(idx) = resolve_module_idx(&file.path, file_to_module, root_prefixes) else {
                continue;
            };
            *per_module.entry(idx).or_default() += file.lines_added + file.lines_deleted;
        }
        for (module_idx, churn) in per_module {
            events.push(ChurnEvent {
                module_idx,
                sha: commit.sha.clone(),
                author_email: commit.author_email.clone(),
                committed_at: commit.committed_at,
                churn,
            });
        }
    }
    events
}

/// Lines changed in module `module_idx` strictly after `since` by authors other than `email`
/// (compared without case, as the self-check flow stores emails in lower case).
fn others_churn_after(churn: &[ChurnEvent], module_idx: usize, email: &str, since: i64) -> u64 {
    churn
        .iter()
        .filter(|e| {
            e.module_idx == module_idx
                && e.committed_at > since
                && !e.author_email.eq_ignore_ascii_case(email)
        })
        .map(|e| e.churn)
        .sum()
}

/// Add recorded (non-history) signals to the scoring input with the same time and change
/// decay as history signals. Signals on modules that no longer exist are skipped.
fn add_recorded_signals(
    modules: &[ModuleInfo],
    recorded: &[RecordedSignal],
    churn: &[ChurnEvent],
    now_secs: i64,
    per_module_member_signals: &mut [BTreeMap<String, Vec<Signal>>],
) {
    let module_idx: BTreeMap<&str, usize> =
        modules.iter().enumerate().map(|(idx, m)| (m.root_path.as_str(), idx)).collect();
    for sig in recorded {
        let Some(&idx) = module_idx.get(sig.module_root.as_str()) else { continue };
        #[allow(clippy::cast_precision_loss)]
        let age_days = ((now_secs.saturating_sub(sig.occurred_at)).max(0) as f64) / SECONDS_PER_DAY;
        per_module_member_signals[idx].entry(sig.member_email.clone()).or_default().push(Signal {
            kind: sig.kind,
            quality: sig.quality,
            age_days,
            lines_changed_since: others_churn_after(churn, idx, &sig.member_email, sig.occurred_at),
        });
    }
}

/// Read graded signals and incident rates that history can't rebuild from an existing scan
/// database.
///
/// Returns nothing when the database or the repository row doesn't exist yet, so a first scan
/// never creates a database as a side effect.
fn load_recorded_state(db_path: &Path, repo_id: &str) -> Result<RecordedState> {
    if !db_path.is_file() {
        return Ok(RecordedState::default());
    }
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    rt.block_on(async {
        let store = SqliteStore::open_path(db_path)
            .await
            .with_context(|| format!("failed to open scan database `{}`", db_path.display()))?;
        let module_prefix = format!("mod:{repo_id}:");
        let mut emails: BTreeMap<String, Option<String>> = BTreeMap::new();
        let mut out = Vec::new();
        for row in store.list_signals_outside_history(repo_id).await? {
            let Some(quality) = row.quality else { continue };
            let Some(module_root) = row.module_id.strip_prefix(&module_prefix) else { continue };
            if !emails.contains_key(&row.member_id) {
                let email = store.get_member(&row.member_id).await?.map(|m| m.email);
                emails.insert(row.member_id.clone(), email);
            }
            let Some(Some(member_email)) = emails.get(&row.member_id) else { continue };
            out.push(RecordedSignal {
                member_id: row.member_id.clone(),
                member_email: member_email.clone(),
                module_root: module_root.to_string(),
                kind: row.kind,
                quality,
                occurred_at: row.occurred_at,
            });
        }
        let incidents = store
            .list_repo_modules(repo_id)
            .await?
            .into_iter()
            .map(|m| {
                let stored = StoredCriticality::parse(&m.criticality_inputs_json);
                (m.root_path, stored.inputs.incidents)
            })
            .collect();
        Ok(RecordedState { signals: out, incidents })
    })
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
            let churn = file.lines_added + file.lines_deleted;
            acc.total_churn += churn;
            *acc.author_churn.entry(commit.author_email.clone()).or_default() += churn;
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
    let mut running_author_churn: Vec<BTreeMap<String, u64>> = vec![BTreeMap::new(); modules.len()];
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
            let own_running =
                running_author_churn[idx].entry(commit.author_email.clone()).or_default();
            *own_running += churn;
            let lines_changed_since = others_churn_since(
                accum[idx].total_churn,
                running_churn[idx],
                accum[idx].author_churn.get(&commit.author_email).copied().unwrap_or(0),
                *own_running,
            );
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

/// Lines changed in a module after a signal by authors other than the signal's author
/// (the change-decay input `L`).
///
/// `total` and `running` are the module's churn over the whole window and up to and including
/// the signal's commit; `own_total` and `own_running` are the same for the signal's author.
/// An author's own later commits earn their own signals, so they don't fade earlier evidence.
const fn others_churn_since(total: u64, running: u64, own_total: u64, own_running: u64) -> u64 {
    let later = total.saturating_sub(running);
    let own_later = own_total.saturating_sub(own_running);
    later.saturating_sub(own_later)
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
                    // Filled in from the last `fogline incident sync`; history can't tell.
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
    canonical_root: String,
    repo_name: &str,
    policy: &Policy,
    modules: &[ModuleInfo],
    inputs: &[ModuleInput],
    commits: &[CommitStats],
    report: &RepoScoreReport,
    evidence: &ScanEvidence<'_>,
    now_secs: i64,
) -> Result<()> {
    if let Some(parent) = db_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).with_context(|| {
            format!("failed to create database directory `{}`", parent.display())
        })?;
    }
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    rt.block_on(persist_scan_async(
        db_path,
        canonical_root,
        repo_name,
        policy,
        modules,
        inputs,
        commits,
        report,
        evidence,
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
    inputs: &[ModuleInput],
    commits: &[CommitStats],
    report: &RepoScoreReport,
    evidence: &ScanEvidence<'_>,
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
    for sig in evidence.recorded {
        member_ids.entry(sig.member_email.clone()).or_insert_with(|| sig.member_id.clone());
    }

    let mut module_ids = Vec::with_capacity(modules.len());
    for ((m, mi), mr) in modules.iter().zip(inputs.iter()).zip(report.modules.iter()) {
        let criticality_inputs_json =
            criticality_inputs_json(mi.criticality_inputs, mi.listed_critical)
                .unwrap_or_else(|_| "{}".to_string());
        let mod_id = writer
            .upsert_module(&ModuleRecord {
                id: format!("mod:{repo_id}:{}", m.root_path),
                repo_id: repo_id.clone(),
                root_path: m.root_path.clone(),
                name: m.name.clone(),
                language: m.language.as_str().to_string(),
                criticality: mr.criticality,
                criticality_inputs_json,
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
        evidence,
        now_secs,
    )
    .await?;
    writer.commit().await?;
    Ok(())
}

/// Stable repository ID: the folder name for readability plus a hash of the canonical
/// root path, so two different repos that share a folder name (`api`) never collide.
pub(crate) fn repo_id_for(repo_name: &str, canonical_root: &str) -> String {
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
    evidence: &ScanEvidence<'_>,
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

    for event in evidence.churn {
        store
            .upsert_module_churn(&ModuleChurnRecord {
                module_id: module_ids[event.module_idx].clone(),
                sha: event.sha.clone(),
                author_member_id: member_ids.get(&event.author_email).cloned(),
                committed_at: event.committed_at,
                churn: event.churn,
            })
            .await?;
    }

    let mut signal_counts: BTreeMap<(String, String), u32> = BTreeMap::new();
    for sig in evidence.recorded {
        let module_id = format!("mod:{repo_id}:{}", sig.module_root);
        *signal_counts.entry((sig.member_id.clone(), module_id)).or_insert(0) += 1;
    }
    for sig in evidence.history {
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
        "\n{:<32} {:<10} {:>6} {:>8} {:>12} {:>9} {:>7}",
        "Module", "Lang", "Crit", "Experts", "Best score", "AI share", "Debt"
    );
    for m in &summary.modules {
        let crit_flag = if m.is_critical { "*" } else { " " };
        let experts_str = format!("{}/{}", m.experts, summary.min_experts);
        let _ = writeln!(
            out,
            "{:<32} {:<10} {:>5}{} {:>8} {:>12} {:>8.1}% {:>7.2}",
            m.root_path,
            m.language,
            format!("{:.2}", m.criticality),
            crit_flag,
            experts_str,
            best_vs_threshold(m.best_score, summary.expert_threshold),
            m.ai_share * 100.0,
            m.comprehension_debt
        );
    }
    let _ = writeln!(
        out,
        "\n* = critical module (criticality >= {:.2} or listed in critical_paths)",
        summary.critical_threshold
    );
    let _ = writeln!(
        out,
        "Best score = the highest understanding score anyone has on the module, against the \
         expert threshold."
    );
    if no_verified_experts(summary) {
        let _ = writeln!(out, "\n{NO_EXPERTS_MESSAGE}");
    }
    out
}

/// Shown when no module has an expert, so a first scan explains the fog instead of only
/// showing it.
pub const NO_EXPERTS_MESSAGE: &str = "No verified experts yet. History can't prove understanding \
                                      on its own; explain-backs arrive in Phase 2.";

/// Whether the scan found modules but no expert on any of them.
#[must_use]
pub fn no_verified_experts(summary: &ScanSummary) -> bool {
    !summary.modules.is_empty() && summary.modules.iter().all(|m| m.experts == 0)
}

/// Format a module's best score against the expert threshold, for example `0.39 / 0.60`.
#[must_use]
pub fn best_vs_threshold(best_score: f64, expert_threshold: f64) -> String {
    format!("{best_score:.2} / {expert_threshold:.2}")
}

#[cfg(test)]
mod tests {
    use super::{build_module_inputs, fnv1a64, others_churn_since, repo_id_for};
    use fogline_core::{Policy, evaluate_repo};
    use fogline_git::{AttributionSource, CommitStats, FileStat};
    use fogline_parse::{Language, ModuleInfo};

    const NOW: i64 = 1_765_000_000;

    fn module(lines: u64) -> ModuleInfo {
        ModuleInfo {
            root_path: "src/billing".to_string(),
            name: "billing".to_string(),
            language: Language::Rust,
            files: vec!["src/billing/lib.rs".to_string()],
            line_count: lines,
            symbols: Vec::new(),
            imports: Vec::new(),
            depends_on: Vec::new(),
            imported_by: Vec::new(),
            fan_in: 0,
        }
    }

    fn commit(n: usize, email: &str, added: u64, deleted: u64) -> CommitStats {
        CommitStats {
            sha: format!("{n:040x}"),
            author_name: email.to_string(),
            author_email: email.to_string(),
            committed_at: NOW,
            message: format!("change {n}"),
            files: vec![FileStat {
                path: "src/billing/lib.rs".to_string(),
                lines_added: added,
                lines_deleted: deleted,
                ai_lines: 0,
                human_lines: added,
                unknown_lines: 0,
            }],
            ai_lines: 0,
            human_lines: added,
            unknown_lines: 0,
            attribution_source: AttributionSource::None,
            trailer_agent: None,
        }
    }

    /// Score `email` on the single module, given commits oldest first.
    fn score_of(lines: u64, oldest_first: &[CommitStats], email: &str) -> f64 {
        let policy = Policy::default();
        let newest_first: Vec<CommitStats> = oldest_first.iter().rev().cloned().collect();
        let (inputs, _, _, _) =
            build_module_inputs(&[module(lines)], &newest_first, &[], &policy, NOW);
        let report = evaluate_repo(&inputs, &policy.scoring);
        report.modules[0].member_scores.get(email).copied().unwrap_or(0.0)
    }

    #[test]
    fn change_decay_counts_only_other_authors_churn() {
        // 100 lines changed after the signal, 30 of them by the signal's own author.
        assert_eq!(others_churn_since(150, 50, 60, 30), 70);
        // Nothing after the signal.
        assert_eq!(others_churn_since(50, 50, 30, 30), 0);
        // Everything after the signal is the author's own work.
        assert_eq!(others_churn_since(150, 50, 130, 30), 0);
    }

    #[test]
    fn a_sole_author_with_many_commits_scores_like_one_big_commit() {
        let many: Vec<CommitStats> = (0..10).map(|n| commit(n, "ana@example.com", 10, 0)).collect();
        let one = [commit(0, "ana@example.com", 100, 0)];
        let many_score = score_of(100, &many, "ana@example.com");
        let one_score = score_of(100, &one, "ana@example.com");
        assert!(
            many_score >= one_score - 1e-12,
            "many commits {many_score} should score at least one commit {one_score}"
        );
    }

    #[test]
    fn code_rewritten_by_someone_else_still_loses_evidence() {
        let alone = [commit(0, "ana@example.com", 100, 0)];
        let rewritten =
            [commit(0, "ana@example.com", 100, 0), commit(1, "ben@example.com", 100, 100)];
        let before = score_of(100, &alone, "ana@example.com");
        let after = score_of(100, &rewritten, "ana@example.com");
        assert!(
            after < before,
            "rewrite by another author should fade evidence: {after} vs {before}"
        );
    }

    #[test]
    fn repo_ids_are_stable_and_differ_by_root_path() {
        // Published FNV-1a 64 test vectors: IDs in existing databases must never change.
        assert_eq!(fnv1a64(b""), 0xcbf2_9ce4_8422_2325);
        assert_eq!(fnv1a64(b"a"), 0xaf63_dc4c_8601_ec8c);
        assert_ne!(repo_id_for("api", "/work/team-a/api"), repo_id_for("api", "/work/team-b/api"));
        assert!(repo_id_for("api", "/work/team-a/api").starts_with("repo:api:"));
    }
}
