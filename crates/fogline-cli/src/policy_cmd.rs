//! `fogline policy validate`, `explain`, and `simulate` implementations.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use fogline_core::{
    GateDecision, GateVerdict, Policy, PolicyLayer, PolicySource, PrGateInput, Preset,
    ResolvedPolicy, evaluate_gate, resolve_policy,
};
use fogline_git::{CommitStats, WalkOptions, walk_history};

use crate::glob::{glob_match, normalize_rel_path};

const SECONDS_PER_DAY: i64 = 86_400;

/// Compute commit/PR AI share matching `fogline scan` (`ai / (ai + human + unknown)`).
#[must_use]
pub fn commit_ai_share(ai_lines: u64, human_lines: u64, unknown_lines: u64) -> f64 {
    let total = ai_lines.saturating_add(human_lines).saturating_add(unknown_lines);
    if total == 0 {
        0.0
    } else {
        #[allow(clippy::cast_precision_loss)]
        {
            ai_lines as f64 / total as f64
        }
    }
}

/// Convert a non-merge [`CommitStats`] entry into a [`PrGateInput`] for simulation or gating.
#[must_use]
pub fn commit_to_gate_input(commit: &CommitStats) -> PrGateInput {
    let changed_files = commit.files.iter().map(|f| f.path.clone()).collect();
    let changed_lines = commit
        .files
        .iter()
        .fold(0_u64, |acc, f| acc.saturating_add(f.lines_added).saturating_add(f.lines_deleted));
    let ai_share = commit_ai_share(commit.ai_lines, commit.human_lines, commit.unknown_lines);
    PrGateInput { changed_files, changed_lines, ai_share, self_check_passed: false, bypass: None }
}

/// Aggregate summary returned by [`simulate_policy_on_commits`] (no member names or scores).
#[derive(Debug, Clone)]
pub struct SimulationReport {
    /// Total non-merge commits evaluated.
    pub evaluated_count: usize,
    /// Per-commit gate decisions in chronological order (for parity verification).
    #[cfg_attr(not(test), allow(dead_code))]
    pub decisions: Vec<GateDecision>,
    /// Count of changes with [`GateVerdict::Pass`].
    pub pass_count: usize,
    /// Count of changes with [`GateVerdict::Advisory`].
    pub advisory_count: usize,
    /// Count of changes with [`GateVerdict::SoftBlock`].
    pub soft_block_count: usize,
    /// Count of changes with [`GateVerdict::HardBlock`].
    pub hard_block_count: usize,
    /// Count of changes per matched rule name.
    pub by_rule: BTreeMap<String, usize>,
}

/// Evaluate `policy.gates` on every non-merge commit using [`evaluate_gate`].
#[must_use]
pub fn simulate_policy_on_commits(policy: &Policy, commits: &[CommitStats]) -> SimulationReport {
    let mut decisions = Vec::new();
    let mut pass_count = 0_usize;
    let mut advisory_count = 0_usize;
    let mut soft_block_count = 0_usize;
    let mut hard_block_count = 0_usize;
    let mut by_rule: BTreeMap<String, usize> = BTreeMap::new();

    for commit in commits {
        // Merge commits carry empty `files` in `fogline-git`; skip them so changes aren't doubled.
        if commit.files.is_empty() {
            continue;
        }
        let input = commit_to_gate_input(commit);
        let decision = evaluate_gate(policy, &input);
        match decision.verdict {
            GateVerdict::Pass | GateVerdict::Bypassed => pass_count += 1,
            GateVerdict::Advisory => advisory_count += 1,
            GateVerdict::SoftBlock => soft_block_count += 1,
            GateVerdict::HardBlock => hard_block_count += 1,
        }
        let rule_label = decision.matched_rule.as_deref().unwrap_or("(none)").to_string();
        *by_rule.entry(rule_label).or_insert(0) += 1;
        decisions.push(decision);
    }

    SimulationReport {
        evaluated_count: decisions.len(),
        decisions,
        pass_count,
        advisory_count,
        soft_block_count,
        hard_block_count,
        by_rule,
    }
}

/// Replay `policy` gates over the last `days` days of git history in `repo_path`.
///
/// Output is strictly aggregate — no individual author names, emails, or scores are printed.
///
/// # Errors
///
/// Returns an error if policy loading or git history traversal fails.
pub fn run_simulate(repo_path: &Path, file: Option<&Path>, days: u32) -> Result<()> {
    let resolved = match file {
        Some(path) => load_policy_file(path)?.1,
        None => load_repo_policy_or_default(repo_path)?,
    };
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0_i64, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
    let since_unix_secs =
        (days > 0).then(|| now_secs.saturating_sub(i64::from(days) * SECONDS_PER_DAY));
    let commits =
        walk_history(repo_path, &WalkOptions { rev: "HEAD".to_string(), since_unix_secs })
            .with_context(|| format!("failed to walk git history in `{}`", repo_path.display()))?;
    let report = simulate_policy_on_commits(&resolved.policy, &commits);

    let window = if days == 0 { "full history".to_string() } else { format!("last {days} day(s)") };
    println!(
        "Gate simulation for `{}` ({window}, {} commit(s))",
        repo_path.display(),
        report.evaluated_count
    );
    println!("  pass:       {}", report.pass_count);
    println!("  advisory:   {}", report.advisory_count);
    println!("  soft_block: {}", report.soft_block_count);
    println!("  hard_block: {}", report.hard_block_count);
    if !report.by_rule.is_empty() {
        println!("\nBy matched rule:");
        for (rule, count) in &report.by_rule {
            println!("  - {rule}: {count}");
        }
    }
    Ok(())
}

/// Read and resolve a `.fogline.yml` policy file.
///
/// # Errors
///
/// Returns an error if the file cannot be read, YAML is invalid, or cascade resolution fails.
pub fn load_policy_file(file: &Path) -> Result<(PolicyLayer, ResolvedPolicy)> {
    let raw = fs::read_to_string(file)
        .with_context(|| format!("failed to read policy file `{}`", file.display()))?;
    let layer: PolicyLayer = serde_yaml_ng::from_str(&raw)
        .with_context(|| format!("invalid policy YAML in `{}`", file.display()))?;
    if layer.version.is_none() {
        bail!("missing required `version: 1` in `{}`", file.display());
    }
    let preset = layer.preset.unwrap_or(Preset::Balanced);
    let resolved = resolve_policy(preset, &[(PolicySource::Repo, layer.clone())], None)
        .with_context(|| format!("failed to resolve policy in `{}`", file.display()))?;
    Ok((layer, resolved))
}

/// Load `<repo_root>/.fogline.yml` if present, or fall back to [`Preset::Balanced`].
pub fn load_repo_policy_or_default(repo_root: &Path) -> Result<ResolvedPolicy> {
    let candidate = repo_root.join(".fogline.yml");
    if candidate.is_file() {
        let (_, resolved) = load_policy_file(&candidate)?;
        return Ok(resolved);
    }
    Ok(resolve_policy(Preset::Balanced, &[], None)?)
}

/// Validate `.fogline.yml` against [`PolicyLayer`] and print a concise summary.
pub fn run_validate(file: &Path) -> Result<()> {
    let (_, resolved) = load_policy_file(file)?;
    let p = &resolved.policy;
    println!(
        "OK: `{}` is valid (version {}, preset {:?}, platform {:?}, mode {:?})",
        file.display(),
        p.version,
        p.preset,
        p.platform,
        p.mode
    );
    println!(
        "  visibility={:?} (require_consent={}), store_snippets={}, gates={}, critical_paths={}",
        p.visibility.individual,
        p.visibility.require_consent,
        p.data.store_snippets,
        p.gates.len(),
        p.scoring.critical_paths.len()
    );
    Ok(())
}

/// Print the resolved policy for `target_path` along with per-key provenance.
pub fn run_explain(file: &Path, target_path: &str) -> Result<()> {
    let (_, resolved) = load_policy_file(file)?;
    let p = &resolved.policy;
    let norm = normalize_rel_path(target_path);
    let display_target = if norm.is_empty() { "." } else { norm.as_str() };

    println!("Policy explanation for `{display_target}` (from `{}`)\n", file.display());

    let is_listed_critical =
        !norm.is_empty() && p.scoring.critical_paths.iter().any(|pat| glob_match(pat, &norm));
    println!("Critical path match: {}", if is_listed_critical { "yes" } else { "no" });

    println!("\nMatching gates:");
    let mut matched_any_gate = false;
    for gate in &p.gates {
        let matches = norm.is_empty() || gate.paths.iter().any(|pat| glob_match(pat, &norm));
        if matches {
            matched_any_gate = true;
            println!("  - {} (mode: {:?}, paths: {:?})", gate.name, gate.mode, gate.paths);
        }
    }
    if !matched_any_gate {
        println!("  (none)");
    }

    println!("\nResolved values and provenance:");
    let summary_rows = [
        ("version", p.version.to_string()),
        ("preset", format!("{:?}", p.preset)),
        ("platform", format!("{:?}", p.platform)),
        ("mode", format!("{:?}", p.mode)),
        ("visibility.individual", format!("{:?}", p.visibility.individual)),
        ("visibility.require_consent", p.visibility.require_consent.to_string()),
        ("data.retention_months", p.data.retention_months.to_string()),
        ("data.store_snippets", p.data.store_snippets.to_string()),
        ("scoring.half_life_days", p.scoring.half_life_days.to_string()),
        ("scoring.tau", p.scoring.tau.to_string()),
        ("scoring.expert_threshold", p.scoring.expert_threshold.to_string()),
        ("scoring.critical_threshold", p.scoring.critical_threshold.to_string()),
        ("scoring.min_experts", p.scoring.min_experts.to_string()),
        ("scoring.critical_paths", format!("{:?}", p.scoring.critical_paths)),
        ("briefing.enabled", p.briefing.enabled.to_string()),
        ("briefing.min_changed_lines", p.briefing.min_changed_lines.to_string()),
        ("selfcheck.questions", p.selfcheck.questions.to_string()),
        ("selfcheck.answerer", format!("{:?}", p.selfcheck.answerer)),
        ("selfcheck.language", p.selfcheck.language.clone()),
        ("hooks.teach_back_min_lines", p.hooks.teach_back_min_lines.to_string()),
        ("game.mode", format!("{:?}", p.game.mode)),
        ("game.leaderboards", format!("{:?}", p.game.leaderboards)),
        ("notify.digest", format!("{:?}", p.notify.digest)),
        ("notify.quiet_hours.start_hour", p.notify.quiet_hours.start_hour.to_string()),
        ("notify.quiet_hours.end_hour", p.notify.quiet_hours.end_hour.to_string()),
        (
            "notify.quiet_hours.utc_offset_minutes",
            p.notify.quiet_hours.utc_offset_minutes.to_string(),
        ),
    ];

    for (key, value) in summary_rows {
        let source =
            resolved.source_of(key).map_or_else(|| "default".to_string(), ToString::to_string);
        println!("  {key:<32} = {value:<28} [source: {source}]");
    }
    println!(
        "\nNote: visibility.require_consent has no effect yet. It decides whether new members \
         are asked for consent during onboarding, which arrives in P3-04. Each member's own \
         consent is always required before their scores are shown."
    );
    Ok(())
}
