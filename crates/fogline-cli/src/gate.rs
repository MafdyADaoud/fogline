//! `fogline gate`: evaluate merge gates, process `/fogline bypass <reason>`, write `audit_log`,
//! and publish check runs (`P2-05`).

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use clap::ValueEnum;
use fogline_core::Policy;
use fogline_flows::gate::{GateOptions, GateOutcome, run_gate_check};
use fogline_flows::short_sha;
use fogline_platforms::github::{
    GitHubActionAdapter, GitHubActionConfig, GitHubAppAdapter, GitHubAppConfig,
};
use fogline_platforms::{PullRequestRef, RepoRef};
use fogline_store::SqliteStore;
use serde::Deserialize;

use crate::policy_cmd::{load_policy_file, load_repo_policy_or_default};

/// Platform adapter execution mode for `fogline gate`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum GateRunMode {
    /// Run inside CI (GitHub Actions), keeping code and diffs on the runner.
    Action,
    /// Run over the platform REST API using a GitHub App installation token.
    App,
}

/// CLI arguments for `fogline gate`.
pub struct GateCliArgs {
    /// Repository root path.
    pub path: PathBuf,
    /// Pull request number (auto-detected from `GITHUB_EVENT_PATH` in Action mode when omitted).
    pub pr: Option<u64>,
    /// Target `owner/name` repository (defaults to `GITHUB_REPOSITORY` in Action mode).
    pub repo: Option<String>,
    /// Adapter execution mode.
    pub mode: GateRunMode,
    /// Optional explicit `.fogline.yml` policy file path.
    pub policy_file: Option<PathBuf>,
    /// Optional local `SQLite` database path (defaults to `<path>/.fogline/fogline.db`).
    pub db: Option<PathBuf>,
    /// Optional explicit AI-written line share (`0.0..=1.0`).
    pub ai_share: Option<f64>,
    /// Trusted `login=role` mappings allowed to authorize `/fogline bypass <reason>`.
    pub bypass_roles: Vec<String>,
    /// Print the gate decision without publishing a check run.
    pub dry_run: bool,
    /// Optional override for the platform REST API base URL.
    pub api_url: Option<String>,
}

/// CLI entry point for `fogline gate`.
///
/// # Errors
///
/// Returns an error if policy loading, role parsing, `SQLite` setup, platform configuration, or
/// gate evaluation fail.
pub fn run_gate_command(args: &GateCliArgs) -> Result<()> {
    let resolved = match &args.policy_file {
        Some(file) => load_policy_file(file)?.1,
        None => load_repo_policy_or_default(&args.path)?,
    };
    let policy = &resolved.policy;
    let role_map = load_role_map(&args.bypass_roles)?;
    let (db_path, used_default_dir) = resolve_db_path(&args.path, args.db.as_deref())?;
    if used_default_dir && let Some(parent) = db_path.parent() {
        fs::create_dir_all(parent)?;
        let gi = parent.join(".gitignore");
        if !gi.exists() {
            fs::write(&gi, "*\n")?;
        }
    }

    let options = GateOptions {
        repo_root: args.path.is_dir().then(|| args.path.clone()),
        ai_share_override: args.ai_share,
        role_map,
        dry_run: args.dry_run,
        ..GateOptions::new(current_unix_secs())
    };

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("failed to initialize async runtime")?;

    let outcome = rt.block_on(async {
        let store = SqliteStore::open_path(&db_path)
            .await
            .with_context(|| format!("failed to open store `{}`", db_path.display()))?;
        run_gate_with_mode(args, &store, policy, &options).await
    })?;

    print_gate_outcome(&outcome);
    Ok(())
}

async fn run_gate_with_mode(
    args: &GateCliArgs,
    store: &SqliteStore,
    policy: &Policy,
    options: &GateOptions,
) -> Result<GateOutcome> {
    match args.mode {
        GateRunMode::Action => {
            let mut config = GitHubActionConfig::from_env()
                .context("failed to read GitHub Action configuration from environment")?;
            if args.path.is_dir() {
                config.workspace_dir.clone_from(&args.path);
            }
            if let Some(slug) = &args.repo {
                config.repository = RepoRef::parse(slug)
                    .with_context(|| format!("invalid --repo value `{slug}`"))?;
            }
            if let Some(url) = &args.api_url {
                config.api_base_url.clone_from(url);
            }
            let pr_number = match args.pr {
                Some(n) => n,
                None => read_event_pr_number(&config.event_path)?,
            };
            let pr_ref = PullRequestRef { repo: config.repository.clone(), number: pr_number };
            let adapter = GitHubActionAdapter::new(config)
                .context("failed to build GitHub Action adapter")?;
            Ok(run_gate_check(&adapter, store, policy, &pr_ref, options).await?)
        }
        GateRunMode::App => {
            let token = env::var("GITHUB_TOKEN")
                .ok()
                .filter(|v| !v.trim().is_empty())
                .context("missing GITHUB_TOKEN environment variable for app mode")?;
            let slug = args
                .repo
                .as_deref()
                .context("missing --repo <owner/name> argument for app mode")?;
            let repo =
                RepoRef::parse(slug).with_context(|| format!("invalid --repo value `{slug}`"))?;
            let number = args.pr.context("missing --pr <number> argument for app mode")?;
            let mut config = GitHubAppConfig::new(token);
            if let Some(url) = &args.api_url {
                config = config.with_api_base_url(url);
            }
            let adapter =
                GitHubAppAdapter::new(config).context("failed to build GitHub App adapter")?;
            let pr_ref = PullRequestRef { repo, number };
            Ok(run_gate_check(&adapter, store, policy, &pr_ref, options).await?)
        }
    }
}

/// Parse trusted `login=role` pairs from `FOGLINE_BYPASS_ROLES` and CLI `--bypass-role` flags.
///
/// # Errors
///
/// Returns an error if any entry is malformed (missing `=` or empty login/role).
pub fn load_role_map(cli_entries: &[String]) -> Result<BTreeMap<String, String>> {
    let mut map = BTreeMap::new();
    if let Ok(env_val) = env::var("FOGLINE_BYPASS_ROLES") {
        for part in env_val.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            insert_role_entry(&mut map, part)?;
        }
    }
    for entry in cli_entries {
        insert_role_entry(&mut map, entry.trim())?;
    }
    Ok(map)
}

fn insert_role_entry(map: &mut BTreeMap<String, String>, entry: &str) -> Result<()> {
    let Some((login, role)) = entry.split_once('=') else {
        bail!("invalid bypass role mapping `{entry}` (expected `login=role`)");
    };
    let login = login.trim().to_ascii_lowercase();
    let role = role.trim().to_ascii_lowercase();
    if login.is_empty() || role.is_empty() {
        bail!("invalid bypass role mapping `{entry}` (login and role must be non-empty)");
    }
    map.insert(login, role);
    Ok(())
}

fn print_gate_outcome(outcome: &GateOutcome) {
    let rule = outcome.decision.matched_rule.as_deref().unwrap_or("(none)");
    println!(
        "Gate verdict: {} (rule: {rule}, conclusion: {:?} / {}, commit: {})",
        outcome.decision.verdict.as_str(),
        outcome.conclusion,
        outcome.decision.check_conclusion,
        short_sha(&outcome.head_sha),
    );
    println!("  {}", outcome.decision.reason);
    for id in &outcome.audit_log_ids {
        println!("  audit_log: {id}");
    }
    if let Some(check_id) = &outcome.check_run_id {
        println!("  check_run: {check_id}");
    }
}

fn resolve_db_path(repo_path: &Path, override_path: Option<&Path>) -> Result<(PathBuf, bool)> {
    if let Some(p) = override_path {
        if let Some(parent) = p.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        return Ok((p.to_path_buf(), false));
    }
    let dir = repo_path.join(".fogline");
    Ok((dir.join("fogline.db"), true))
}

fn current_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0_i64, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

#[derive(Debug, Deserialize)]
struct EventEnvelope {
    pull_request: Option<EventPr>,
}

#[derive(Debug, Deserialize)]
struct EventPr {
    number: u64,
}

fn read_event_pr_number(event_path: &Path) -> Result<u64> {
    let raw = fs::read_to_string(event_path)
        .with_context(|| format!("failed to read event payload `{}`", event_path.display()))?;
    let env: EventEnvelope = serde_json::from_str(&raw)
        .with_context(|| format!("invalid JSON in event payload `{}`", event_path.display()))?;
    env.pull_request
        .map(|p| p.number)
        .context("GitHub event payload is missing `pull_request.number`")
}
