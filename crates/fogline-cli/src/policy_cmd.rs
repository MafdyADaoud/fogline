//! `fogline policy validate` and `fogline policy explain` implementations.

use std::fs;
use std::path::Path;

use anyhow::{Context, Result, bail};
use fogline_core::{PolicyLayer, PolicySource, Preset, ResolvedPolicy, resolve_policy};

use crate::glob::{glob_match, normalize_rel_path};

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
