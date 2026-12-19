//! Pure merge-gate evaluation and repository path glob matching (`**`, `*`, `?`).
//!
//! This module does **no I/O**, reads no clock, and uses no randomness, so the
//! exact same gate decisions run in CI, in `fogline policy simulate`, on the
//! server, and in WebAssembly.

use serde::{Deserialize, Serialize};

use crate::policy::{GateMode, GateRule, Policy};

/// Input facts describing a pull request (or simulated commit) evaluated against policy gates.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PrGateInput {
    /// Repository-relative paths touched by the pull request.
    pub changed_files: Vec<String>,
    /// Total changed lines (`additions + deletions`).
    pub changed_lines: u64,
    /// Fraction of attributed lines written by AI (`0.0..=1.0`).
    pub ai_share: f64,
    /// Whether the required self-check has already been completed.
    pub self_check_passed: bool,
    /// Optional `/fogline bypass <reason>` request parsed from PR comments.
    pub bypass: Option<GateBypassInput>,
}

/// Authenticated metadata for a `/fogline bypass <reason>` command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateBypassInput {
    /// Platform handle / login of the commenter.
    pub actor_login: String,
    /// Trusted role resolved by the caller (never self-declared inside a comment body).
    pub actor_role: String,
    /// Reason supplied after `/fogline bypass`.
    pub reason: String,
}

/// Outcome verdict produced by [`evaluate_gate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GateVerdict {
    /// Gate did not trigger, or the required self-check passed.
    Pass,
    /// Gate triggered in advisory mode (non-blocking).
    Advisory,
    /// Gate triggered in soft-block mode and was neither satisfied nor bypassed.
    SoftBlock,
    /// Gate triggered in hard-block mode and was neither satisfied nor bypassed.
    HardBlock,
    /// Blocking gate was waived via an accepted `/fogline bypass <reason>`.
    Bypassed,
}

impl GateVerdict {
    /// Stable lowercase identifier for serialization, reports, and audit logs.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Advisory => "advisory",
            Self::SoftBlock => "soft_block",
            Self::HardBlock => "hard_block",
            Self::Bypassed => "bypassed",
        }
    }
}

/// Complete, deterministic result of evaluating a policy's merge gates on one change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateDecision {
    /// Enforcement mode of the matched rule (or [`GateMode::Off`] when no rule matched).
    pub mode: GateMode,
    /// Name of the first matching [`GateRule`], if any.
    pub matched_rule: Option<String>,
    /// Whether the matched rule's `when` trigger condition fired.
    pub triggered: bool,
    /// Final gate verdict.
    pub verdict: GateVerdict,
    /// Check-run conclusion label (`"success"`, `"skipped"`, `"action_required"`, `"failure"`).
    pub check_conclusion: &'static str,
    /// `true` when a `/fogline bypass <reason>` request was accepted to waive a blocking gate.
    pub bypass_accepted: bool,
    /// Explanation when a `/fogline bypass <reason>` request was rejected.
    pub bypass_rejected_reason: Option<String>,
    /// Human-readable summary explaining the decision.
    pub reason: String,
}

/// Normalize a repository-relative path to forward slashes without leading `./` or outer slashes.
#[must_use]
pub fn normalize_rel_path(path: &str) -> String {
    let slash = path.replace('\\', "/");
    slash.strip_prefix("./").unwrap_or(&slash).trim_matches('/').to_string()
}

/// Match `path` against a glob `pattern` supporting `*`, `?`, and `**` directory wildcards.
#[must_use]
pub fn glob_match(pattern: &str, path: &str) -> bool {
    let norm_pat = normalize_rel_path(pattern);
    let norm_path = normalize_rel_path(path);
    if norm_pat == "**" {
        return true;
    }
    let pattern_parts: Vec<&str> =
        if norm_pat.is_empty() { Vec::new() } else { norm_pat.split('/').collect() };
    let target_parts: Vec<&str> =
        if norm_path.is_empty() { Vec::new() } else { norm_path.split('/').collect() };
    match_segments(&pattern_parts, &target_parts)
}

fn match_segments(pat: &[&str], path: &[&str]) -> bool {
    if pat.is_empty() {
        return path.is_empty();
    }
    if pat[0] == "**" {
        if match_segments(&pat[1..], path) {
            return true;
        }
        if !path.is_empty() {
            return match_segments(pat, &path[1..]);
        }
        return false;
    }
    if path.is_empty() {
        return false;
    }
    segment_match(pat[0], path[0]) && match_segments(&pat[1..], &path[1..])
}

fn segment_match(pat: &str, text: &str) -> bool {
    let p: Vec<char> = pat.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let mut dp = vec![vec![false; t.len() + 1]; p.len() + 1];
    dp[0][0] = true;
    for i in 1..=p.len() {
        if p[i - 1] == '*' {
            dp[i][0] = dp[i - 1][0];
        }
    }
    for i in 1..=p.len() {
        for j in 1..=t.len() {
            if p[i - 1] == '*' {
                dp[i][j] = dp[i - 1][j] || dp[i][j - 1];
            } else if p[i - 1] == '?' || p[i - 1] == t[j - 1] {
                dp[i][j] = dp[i - 1][j - 1];
            }
        }
    }
    dp[p.len()][t.len()]
}

/// Evaluate `policy.gates` against `input`.
///
/// The first [`GateRule`] whose `paths` match any file in `input.changed_files` wins
/// (matching the ordering in `docs/PLAN.md`, where specific rules precede the catch-all `**`).
#[must_use]
pub fn evaluate_gate(policy: &Policy, input: &PrGateInput) -> GateDecision {
    let Some(rule) = find_matching_rule(&policy.gates, &input.changed_files) else {
        return GateDecision {
            mode: GateMode::Off,
            matched_rule: None,
            triggered: false,
            verdict: GateVerdict::Pass,
            check_conclusion: "success",
            bypass_accepted: false,
            bypass_rejected_reason: None,
            reason: "no gate rule matched changed files".to_string(),
        };
    };

    if !rule_triggered(rule, input) {
        return GateDecision {
            mode: rule.mode,
            matched_rule: Some(rule.name.clone()),
            triggered: false,
            verdict: GateVerdict::Pass,
            check_conclusion: "success",
            bypass_accepted: false,
            bypass_rejected_reason: None,
            reason: format!("gate `{}` did not trigger for this change", rule.name),
        };
    }

    match rule.mode {
        GateMode::Off => GateDecision {
            mode: GateMode::Off,
            matched_rule: Some(rule.name.clone()),
            triggered: true,
            verdict: GateVerdict::Pass,
            check_conclusion: "skipped",
            bypass_accepted: false,
            bypass_rejected_reason: None,
            reason: format!("gate `{}` is off", rule.name),
        },
        GateMode::Advisory => GateDecision {
            mode: GateMode::Advisory,
            matched_rule: Some(rule.name.clone()),
            triggered: true,
            verdict: GateVerdict::Advisory,
            check_conclusion: "success",
            bypass_accepted: false,
            bypass_rejected_reason: None,
            reason: format!("gate `{}` triggered in advisory mode", rule.name),
        },
        GateMode::SoftBlock => evaluate_blocking_gate(
            rule,
            GateMode::SoftBlock,
            GateVerdict::SoftBlock,
            "action_required",
            input,
        ),
        GateMode::HardBlock => evaluate_blocking_gate(
            rule,
            GateMode::HardBlock,
            GateVerdict::HardBlock,
            "failure",
            input,
        ),
    }
}

fn find_matching_rule<'a>(rules: &'a [GateRule], changed_files: &[String]) -> Option<&'a GateRule> {
    if changed_files.is_empty() {
        return None;
    }
    rules
        .iter()
        .find(|rule| rule.paths.iter().any(|pat| changed_files.iter().any(|f| glob_match(pat, f))))
}

fn rule_triggered(rule: &GateRule, input: &PrGateInput) -> bool {
    let Some(cond) = rule.when else {
        return true;
    };
    if cond.ai_share_gte.is_none() && cond.or_size_gte.is_none() {
        return true;
    }
    let ai_hit = cond.ai_share_gte.is_some_and(|threshold| input.ai_share >= threshold);
    let size_hit =
        cond.or_size_gte.is_some_and(|min_lines| input.changed_lines >= u64::from(min_lines));
    ai_hit || size_hit
}

fn evaluate_blocking_gate(
    rule: &GateRule,
    mode: GateMode,
    blocked_verdict: GateVerdict,
    blocked_conclusion: &'static str,
    input: &PrGateInput,
) -> GateDecision {
    if input.self_check_passed {
        return GateDecision {
            mode,
            matched_rule: Some(rule.name.clone()),
            triggered: true,
            verdict: GateVerdict::Pass,
            check_conclusion: "success",
            bypass_accepted: false,
            bypass_rejected_reason: None,
            reason: format!("gate `{}` satisfied by completed self-check", rule.name),
        };
    }

    let mut bypass_rejected_reason = None;
    if let Some(bypass) = &input.bypass {
        match validate_bypass(rule, bypass) {
            Ok(()) => {
                return GateDecision {
                    mode,
                    matched_rule: Some(rule.name.clone()),
                    triggered: true,
                    verdict: GateVerdict::Bypassed,
                    check_conclusion: "success",
                    bypass_accepted: true,
                    bypass_rejected_reason: None,
                    reason: format!(
                        "gate `{}` bypassed by `{}`: {}",
                        rule.name,
                        bypass.actor_login,
                        bypass.reason.trim()
                    ),
                };
            }
            Err(rejection) => {
                bypass_rejected_reason = Some(rejection);
            }
        }
    }

    let base_reason = match mode {
        GateMode::SoftBlock => {
            format!("gate `{}` requires a self-check or authorized bypass (soft block)", rule.name)
        }
        GateMode::HardBlock => {
            format!("gate `{}` blocks merge pending self-check or authorized bypass", rule.name)
        }
        GateMode::Off | GateMode::Advisory => format!("gate `{}` triggered", rule.name),
    };
    let reason = match &bypass_rejected_reason {
        Some(rejected) => format!("{base_reason}; bypass rejected: {rejected}"),
        None => base_reason,
    };

    GateDecision {
        mode,
        matched_rule: Some(rule.name.clone()),
        triggered: true,
        verdict: blocked_verdict,
        check_conclusion: blocked_conclusion,
        bypass_accepted: false,
        bypass_rejected_reason,
        reason,
    }
}

fn validate_bypass(rule: &GateRule, bypass: &GateBypassInput) -> Result<(), String> {
    // Fail closed: a blocking gate can be waived only when its rule says who may waive it.
    if rule.bypass.is_none() {
        return Err(format!(
            "gate `{}` does not allow bypass (its rule has no `bypass:` block)",
            rule.name
        ));
    }
    let reason_trimmed = bypass.reason.trim();
    if reason_trimmed.is_empty() {
        let requires_flag = rule.bypass.as_ref().is_some_and(|b| b.reason_required);
        return if requires_flag {
            Err("bypass reason is required".to_string())
        } else {
            Err("bypass reason must not be empty".to_string())
        };
    }

    if let Some(policy) = &rule.bypass
        && !policy.roles.is_empty()
    {
        let actor_role = bypass.actor_role.trim();
        let allowed = policy.roles.iter().any(|r| r.trim().eq_ignore_ascii_case(actor_role));
        if !allowed {
            return Err(format!(
                "role `{actor_role}` is not authorized to bypass gate `{}` (allowed: {})",
                rule.name,
                policy.roles.join(", ")
            ));
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::policy::{BypassPolicy, GateCondition, GateMode, GateRule, Policy, Preset};

    use super::{GateBypassInput, GateVerdict, PrGateInput, evaluate_gate, glob_match};

    fn policy_with_rules(gates: Vec<GateRule>) -> Policy {
        let mut policy = Policy::from_preset(Preset::Balanced);
        policy.gates = gates;
        policy
    }

    fn base_input(files: &[&str], changed_lines: u64, ai_share: f64) -> PrGateInput {
        PrGateInput {
            changed_files: files.iter().map(|s| (*s).to_string()).collect(),
            changed_lines,
            ai_share,
            self_check_passed: false,
            bypass: None,
        }
    }

    #[test]
    fn glob_matcher_supports_wildcards_and_normalizes_separators() {
        assert!(glob_match("**", "crates/fogline-core/src/lib.rs"));
        assert!(glob_match("src/payments/**", "src/payments/mod.rs"));
        assert!(glob_match("src/payments/**", "src/payments/v2/charge.rs"));
        assert!(!glob_match("src/payments/**", "src/auth/mod.rs"));
        assert!(glob_match("crates/*/src/*.rs", "crates/fogline-core/src/score.rs"));
        assert!(!glob_match("crates/*/src/*.rs", "crates/fogline-core/src/policy/types.rs"));
        assert!(glob_match("./src/auth/**", ".\\src\\auth\\mod.rs"));
    }

    #[test]
    fn evaluates_all_four_modes() {
        let off = policy_with_rules(vec![GateRule {
            name: "disabled".to_string(),
            paths: vec!["**".to_string()],
            when: None,
            mode: GateMode::Off,
            bypass: None,
        }]);
        let d_off = evaluate_gate(&off, &base_input(&["src/lib.rs"], 100, 0.8));
        assert_eq!(d_off.verdict, GateVerdict::Pass);
        assert_eq!(d_off.check_conclusion, "skipped");
        assert!(d_off.triggered);

        let advisory = policy_with_rules(vec![GateRule {
            name: "adv".to_string(),
            paths: vec!["**".to_string()],
            when: None,
            mode: GateMode::Advisory,
            bypass: None,
        }]);
        let d_adv = evaluate_gate(&advisory, &base_input(&["src/lib.rs"], 100, 0.8));
        assert_eq!(d_adv.verdict, GateVerdict::Advisory);
        assert_eq!(d_adv.check_conclusion, "success");

        let soft = policy_with_rules(vec![GateRule {
            name: "soft".to_string(),
            paths: vec!["**".to_string()],
            when: None,
            mode: GateMode::SoftBlock,
            bypass: None,
        }]);
        let d_soft = evaluate_gate(&soft, &base_input(&["src/lib.rs"], 100, 0.8));
        assert_eq!(d_soft.verdict, GateVerdict::SoftBlock);
        assert_eq!(d_soft.check_conclusion, "action_required");

        let hard = policy_with_rules(vec![GateRule {
            name: "hard".to_string(),
            paths: vec!["**".to_string()],
            when: None,
            mode: GateMode::HardBlock,
            bypass: None,
        }]);
        let d_hard = evaluate_gate(&hard, &base_input(&["src/lib.rs"], 100, 0.8));
        assert_eq!(d_hard.verdict, GateVerdict::HardBlock);
        assert_eq!(d_hard.check_conclusion, "failure");
    }

    #[test]
    fn first_matching_rule_wins_and_when_conditions_use_boundaries() {
        let policy = policy_with_rules(vec![
            GateRule {
                name: "payments-hard".to_string(),
                paths: vec!["src/payments/**".to_string()],
                when: Some(GateCondition { ai_share_gte: Some(0.5), or_size_gte: Some(300) }),
                mode: GateMode::HardBlock,
                bypass: Some(BypassPolicy {
                    roles: vec!["lead".to_string()],
                    reason_required: true,
                }),
            },
            GateRule {
                name: "default".to_string(),
                paths: vec!["**".to_string()],
                when: None,
                mode: GateMode::Advisory,
                bypass: None,
            },
        ]);

        // Below both thresholds -> does not trigger (and does NOT fall through to `default`).
        let below = evaluate_gate(&policy, &base_input(&["src/payments/mod.rs"], 299, 0.49));
        assert_eq!(below.matched_rule.as_deref(), Some("payments-hard"));
        assert!(!below.triggered);
        assert_eq!(below.verdict, GateVerdict::Pass);
        assert_eq!(below.check_conclusion, "success");

        // Exact ai_share boundary -> triggers hard block.
        let at_ai = evaluate_gate(&policy, &base_input(&["src/payments/mod.rs"], 10, 0.5));
        assert!(at_ai.triggered);
        assert_eq!(at_ai.verdict, GateVerdict::HardBlock);

        // Exact size boundary -> triggers hard block.
        let at_size = evaluate_gate(&policy, &base_input(&["src/payments/mod.rs"], 300, 0.0));
        assert!(at_size.triggered);
        assert_eq!(at_size.verdict, GateVerdict::HardBlock);

        // NaN ai_share never accidentally triggers the AI threshold.
        let nan_ai = evaluate_gate(&policy, &base_input(&["src/payments/mod.rs"], 10, f64::NAN));
        assert!(!nan_ai.triggered);

        // Unrelated file hits fallback advisory rule.
        let other = evaluate_gate(&policy, &base_input(&["src/docs/readme.md"], 500, 1.0));
        assert_eq!(other.matched_rule.as_deref(), Some("default"));
        assert_eq!(other.verdict, GateVerdict::Advisory);

        // Empty file list matches no rule.
        let empty = evaluate_gate(&policy, &base_input(&[], 0, 0.0));
        assert_eq!(empty.matched_rule, None);
        assert_eq!(empty.verdict, GateVerdict::Pass);
    }

    #[test]
    fn blocking_rule_without_bypass_block_cannot_be_bypassed() {
        let policy = policy_with_rules(vec![GateRule {
            name: "no-bypass".to_string(),
            paths: vec!["**".to_string()],
            when: None,
            mode: GateMode::HardBlock,
            bypass: None,
        }]);
        let mut input = base_input(&["src/lib.rs"], 10, 0.0);
        input.bypass = Some(GateBypassInput {
            actor_login: "pat".to_string(),
            actor_role: "admin".to_string(),
            reason: "please".to_string(),
        });
        let d = evaluate_gate(&policy, &input);
        assert_eq!(d.verdict, GateVerdict::HardBlock);
        assert!(!d.bypass_accepted);
        assert!(d.bypass_rejected_reason.as_deref().is_some_and(|r| r.contains("does not allow")));
    }

    #[test]
    fn self_check_and_bypass_validation() {
        let policy = policy_with_rules(vec![GateRule {
            name: "core-gate".to_string(),
            paths: vec!["crates/fogline-core/**".to_string()],
            when: Some(GateCondition { ai_share_gte: None, or_size_gte: Some(50) }),
            mode: GateMode::HardBlock,
            bypass: Some(BypassPolicy {
                roles: vec!["lead".to_string(), "admin".to_string()],
                reason_required: true,
            }),
        }]);

        let mut passed = base_input(&["crates/fogline-core/src/lib.rs"], 80, 0.2);
        passed.self_check_passed = true;
        let d_pass = evaluate_gate(&policy, &passed);
        assert_eq!(d_pass.verdict, GateVerdict::Pass);
        assert_eq!(d_pass.check_conclusion, "success");

        // Valid bypass (case-insensitive role).
        let mut valid_bypass = base_input(&["crates/fogline-core/src/lib.rs"], 80, 0.2);
        valid_bypass.bypass = Some(GateBypassInput {
            actor_login: "dana".to_string(),
            actor_role: "Lead".to_string(),
            reason: "hotfix for outage #42".to_string(),
        });
        let d_ok = evaluate_gate(&policy, &valid_bypass);
        assert_eq!(d_ok.verdict, GateVerdict::Bypassed);
        assert_eq!(d_ok.check_conclusion, "success");
        assert!(d_ok.bypass_accepted);
        assert!(d_ok.bypass_rejected_reason.is_none());

        // Unauthorized role rejected.
        let mut bad_role = base_input(&["crates/fogline-core/src/lib.rs"], 80, 0.2);
        bad_role.bypass = Some(GateBypassInput {
            actor_login: "sam".to_string(),
            actor_role: "member".to_string(),
            reason: "ship now".to_string(),
        });
        let d_role = evaluate_gate(&policy, &bad_role);
        assert_eq!(d_role.verdict, GateVerdict::HardBlock);
        assert_eq!(d_role.check_conclusion, "failure");
        assert!(!d_role.bypass_accepted);
        assert!(
            d_role.bypass_rejected_reason.as_deref().is_some_and(|r| r.contains("not authorized"))
        );

        // Empty/whitespace reason rejected.
        let mut empty_reason = base_input(&["crates/fogline-core/src/lib.rs"], 80, 0.2);
        empty_reason.bypass = Some(GateBypassInput {
            actor_login: "dana".to_string(),
            actor_role: "lead".to_string(),
            reason: "   ".to_string(),
        });
        let d_empty = evaluate_gate(&policy, &empty_reason);
        assert_eq!(d_empty.verdict, GateVerdict::HardBlock);
        assert!(!d_empty.bypass_accepted);
        assert!(
            d_empty
                .bypass_rejected_reason
                .as_deref()
                .is_some_and(|r| r.contains("reason is required"))
        );
    }
}
