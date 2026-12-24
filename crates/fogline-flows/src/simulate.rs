//! Replay the merge gates over git history to preview a policy.

use std::collections::BTreeMap;

use fogline_core::{GateDecision, GateVerdict, Policy, PrGateInput, evaluate_gate};
use fogline_git::CommitStats;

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
