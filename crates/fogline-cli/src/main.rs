//! `fogline` — see who on your team understands which parts of your codebase.

mod brief;
mod consent;
mod digest;
mod gate;
mod glob;
mod hook;
mod incident;
mod llm_env;
mod map;
mod mcp_cmd;
mod otel;
mod policy_cmd;
mod profile;
mod report;
mod scan;
mod selfcheck;
mod ticket;

use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use fogline_core::{ScoringPolicy, Signal, SignalKind, evidence, score};

/// Fogline measures who understands which parts of your codebase, and helps
/// your team push back the fog left by AI-generated code.
#[derive(Parser)]
#[command(name = "fogline", version, about, long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Scan git history and report AI share, critical modules and experts per module.
    Scan {
        /// Repository to scan.
        #[arg(default_value = ".")]
        path: PathBuf,
        /// Months of history to read (`0` reads full history).
        #[arg(long, default_value_t = 12)]
        months: u32,
        /// Local `SQLite` database path (defaults to `<path>/.fogline/fogline.db`).
        #[arg(long)]
        db: Option<PathBuf>,
        /// Skip writing scan results to the local `SQLite` store.
        #[arg(long)]
        no_store: bool,
        /// Write a privacy-safe offline snapshot for the VS Code extension to
        /// `<path>/.fogline/ide-snapshot.json` (git-ignored, mode `0600` on Unix).
        #[arg(long)]
        ide_snapshot: bool,
    },
    /// Render the fog-of-war map as a self-contained HTML file.
    Map {
        /// Repository to scan.
        #[arg(default_value = ".")]
        path: PathBuf,
        /// Render self-contained HTML output (default behavior).
        #[arg(long)]
        html: bool,
        /// Output file.
        #[arg(long, default_value = "fogline-map.html")]
        out: PathBuf,
        /// Months of history to read (`0` reads full history).
        #[arg(long, default_value_t = 12)]
        months: u32,
    },
    /// Show your own XP, level and the modules you understand. Private: only your git identity.
    Profile {
        /// Repository root path.
        #[arg(default_value = ".")]
        path: PathBuf,
        /// Local `SQLite` database path (defaults to `<path>/.fogline/fogline.db`).
        #[arg(long)]
        db: Option<PathBuf>,
        /// Also write a self-contained HTML page.
        #[arg(long)]
        html: bool,
        /// HTML output path (defaults to `<path>/.fogline/profile.html`, which git ignores).
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// See or change who may see your own scores. Only for your git identity.
    Consent(consent::ConsentCliArgs),
    /// Generate and update a PR comprehension briefing comment.
    Brief {
        /// Repository root path.
        #[arg(default_value = ".")]
        path: PathBuf,
        /// Pull request number (auto-detected from `GITHUB_EVENT_PATH` in Action mode).
        #[arg(long)]
        pr: Option<u64>,
        /// Target `owner/name` repository (defaults to `GITHUB_REPOSITORY` in Action mode).
        #[arg(long)]
        repo: Option<String>,
        /// Platform adapter mode (`action` keeps code on the runner; `app` uses the REST API).
        #[arg(long, value_enum, default_value_t = brief::BriefMode::Action)]
        mode: brief::BriefMode,
        /// Path to an explicit `.fogline.yml` policy file.
        #[arg(long)]
        policy: Option<PathBuf>,
        /// Override `briefing.min_changed_lines` from the policy.
        #[arg(long)]
        min_lines: Option<u32>,
        /// Render the briefing Markdown without posting or updating a PR comment.
        #[arg(long)]
        dry_run: bool,
        /// Override the platform REST API base URL.
        #[arg(long)]
        api_url: Option<String>,
        /// Override the LLM provider base URL.
        #[arg(long)]
        llm_base_url: Option<String>,
        /// Explicit Jira or Linear ticket key (e.g. `PROJ-123`) overriding auto-detection.
        #[arg(long)]
        ticket: Option<String>,
    },
    /// Run a private self-check for the current branch's changes via a signed one-time link.
    Check {
        /// Repository root path.
        #[arg(default_value = ".")]
        path: PathBuf,
        /// Git base ref for diffing (defaults to `HEAD~1`, falling back to `HEAD`).
        #[arg(long, default_value = "HEAD~1")]
        base: String,
        /// Optional pull request number label.
        #[arg(long)]
        pr: Option<u64>,
        /// Developer email address (defaults to `git config user.email`).
        #[arg(long)]
        member: Option<String>,
        /// Local `SQLite` database path (defaults to `<path>/.fogline/fogline.db`).
        #[arg(long)]
        db: Option<PathBuf>,
        /// Path to an explicit `.fogline.yml` policy file.
        #[arg(long)]
        policy: Option<PathBuf>,
        /// Loopback port for the question page (`0` picks a free port).
        #[arg(long, default_value_t = 0)]
        port: u16,
        /// Signed one-time link lifetime in seconds.
        #[arg(long, default_value_t = 86_400)]
        ttl_seconds: i64,
        /// Override the LLM provider base URL.
        #[arg(long)]
        llm_base_url: Option<String>,
        /// Print the signed one-time link and exit without starting the local server.
        #[arg(long)]
        link_only: bool,
        /// Explicit Jira or Linear ticket key (e.g. `PROJ-123`) overriding auto-detection.
        #[arg(long)]
        ticket: Option<String>,
    },
    /// Evaluate merge gates, process `/fogline bypass <reason>`, and publish a check run.
    Gate {
        /// Repository root path.
        #[arg(default_value = ".")]
        path: PathBuf,
        /// Pull request number (auto-detected from `GITHUB_EVENT_PATH` in Action mode).
        #[arg(long)]
        pr: Option<u64>,
        /// Target `owner/name` repository (defaults to `GITHUB_REPOSITORY` in Action mode).
        #[arg(long)]
        repo: Option<String>,
        /// Platform adapter mode (`action` keeps code on the runner; `app` uses the REST API).
        #[arg(long, value_enum, default_value_t = gate::GateRunMode::Action)]
        mode: gate::GateRunMode,
        /// Path to an explicit `.fogline.yml` policy file.
        #[arg(long)]
        policy: Option<PathBuf>,
        /// Local `SQLite` database path (defaults to `<path>/.fogline/fogline.db`).
        #[arg(long)]
        db: Option<PathBuf>,
        /// Override AI-written line share (`0.0..=1.0`).
        #[arg(long)]
        ai_share: Option<f64>,
        /// Trusted `login=role` mapping allowed to authorize `/fogline bypass <reason>`.
        #[arg(long = "bypass-role")]
        bypass_roles: Vec<String>,
        /// Evaluate the gate without publishing a check run.
        #[arg(long)]
        dry_run: bool,
        /// Override the platform REST API base URL.
        #[arg(long)]
        api_url: Option<String>,
    },
    /// Render or send a team-level weekly Slack, Microsoft Teams, or Discord digest respecting
    /// quiet hours and working week.
    Digest(digest::DigestCliArgs),
    /// Export an aggregate-only audit and compliance report as CSV or PDF.
    Report(report::ReportCliArgs),
    /// Validate, explain, or simulate the team policy in `.fogline.yml`.
    Policy {
        #[command(subcommand)]
        action: PolicyAction,
    },
    /// Start the MCP server so AI agents can ask who understands what.
    Mcp(mcp_cmd::McpCliArgs),
    /// Install or run AI-agent hooks: claude-code, cursor, copilot, codex.
    Hook(hook::HookCliArgs),
    /// Sync PagerDuty/Opsgenie incidents, verify webhooks, or render the on-call readiness brief.
    Incident(incident::IncidentCliArgs),
    /// Export aggregate-only team metrics as OpenTelemetry OTLP/HTTP JSON.
    Otel(otel::OtelCliArgs),
    /// Show how the scoring model behaves on a few example signals.
    Demo,
}

#[derive(Subcommand)]
enum PolicyAction {
    /// Check `.fogline.yml` against the policy schema and resolver.
    Validate {
        /// Path to the policy file.
        #[arg(long, default_value = ".fogline.yml")]
        file: PathBuf,
    },
    /// Print the resolved policy for a path and where each value came from.
    Explain {
        /// Path to explain.
        #[arg(default_value = ".")]
        path: String,
        /// Path to the policy file.
        #[arg(long, default_value = ".fogline.yml")]
        file: PathBuf,
    },
    /// Show which past pull requests (commits) this policy would have gated.
    Simulate {
        /// Repository to inspect.
        #[arg(default_value = ".")]
        path: PathBuf,
        /// Days of history to replay (`0` reads full history).
        #[arg(long, default_value_t = 30)]
        days: u32,
        /// Path to an explicit `.fogline.yml` policy file.
        #[arg(long)]
        file: Option<PathBuf>,
    },
}

fn main() -> ExitCode {
    match Cli::parse().command {
        Command::Demo => {
            demo();
            ExitCode::SUCCESS
        }
        Command::Scan { path, months, db, no_store, ide_snapshot } => {
            handle_scan(&path, months, db.as_deref(), no_store, ide_snapshot)
        }
        Command::Map { path, html: _, out, months } => handle_map(&path, &out, months),
        Command::Profile { path, db, html, out } => {
            exit_from(profile::run_profile(&profile::ProfileArgs { path, db, html, out }))
        }
        Command::Gate {
            path,
            pr,
            repo,
            mode,
            policy,
            db,
            ai_share,
            bypass_roles,
            dry_run,
            api_url,
        } => exit_from(gate::run_gate_command(&gate::GateCliArgs {
            path,
            pr,
            repo,
            mode,
            policy_file: policy,
            db,
            ai_share,
            bypass_roles,
            dry_run,
            api_url,
        })),
        Command::Policy { action } => handle_policy(action),
        Command::Brief {
            path,
            pr,
            repo,
            mode,
            policy,
            min_lines,
            dry_run,
            api_url,
            llm_base_url,
            ticket,
        } => exit_from(brief::run_brief_command(&brief::BriefCliArgs {
            path,
            pr,
            repo,
            mode,
            policy_file: policy,
            min_lines,
            dry_run,
            api_url,
            llm_base_url,
            ticket,
        })),
        Command::Check {
            path,
            base,
            pr,
            member,
            db,
            policy,
            port,
            ttl_seconds,
            llm_base_url,
            link_only,
            ticket,
        } => exit_from(selfcheck::run_check_command(&selfcheck::CheckCliArgs {
            path,
            base,
            pr,
            member,
            db,
            policy_file: policy,
            port,
            ttl_seconds,
            llm_base_url,
            link_only,
            ticket,
        })),
        Command::Consent(args) => exit_from(consent::run_consent_command(&args)),
        Command::Digest(args) => exit_from(digest::run_digest_command(&args)),
        Command::Report(args) => exit_from(report::run_report_command(&args)),
        Command::Mcp(args) => exit_from(mcp_cmd::run_mcp_command(&args)),
        Command::Hook(args) => exit_from(hook::run_hook_command(&args)),
        Command::Incident(args) => exit_from(incident::run_incident_command(&args)),
        Command::Otel(args) => exit_from(otel::run_otel_command(&args)),
    }
}

fn handle_scan(
    path: &std::path::Path,
    months: u32,
    db: Option<&std::path::Path>,
    no_store: bool,
    ide_snapshot: bool,
) -> ExitCode {
    let result = if ide_snapshot {
        scan::run_scan_pipeline_with_ide_snapshot(path, months, db, !no_store)
    } else {
        scan::run_scan_pipeline(path, months, db, !no_store)
    };
    match result {
        Ok(summary) => {
            print!("{}", scan::render_terminal_report(&summary));
            if ide_snapshot {
                let snap = path.join(".fogline").join("ide-snapshot.json");
                println!("\nWrote offline IDE snapshot to `{}`.", snap.display());
            }
            // Carry a non-default history window over, so `map` shows the same picture.
            let months_arg =
                if months == 12 { String::new() } else { format!(" --months {months}") };
            println!(
                "\nNext: run `fogline map {}{months_arg}` to see this as a fog-of-war map.",
                shell_arg(path)
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::FAILURE
        }
    }
}

fn handle_map(path: &std::path::Path, out: &std::path::Path, months: u32) -> ExitCode {
    match scan::run_scan_pipeline(path, months, None, false) {
        Ok(summary) => {
            let rendered = map::render_html_map(&summary);
            if let Err(err) = fs::write(out, rendered) {
                eprintln!("error writing `{}`: {err}", out.display());
                return ExitCode::FAILURE;
            }
            println!("Wrote fog-of-war map to `{}`", out.display());
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::FAILURE
        }
    }
}

fn handle_policy(action: PolicyAction) -> ExitCode {
    match action {
        PolicyAction::Validate { file } => exit_from(policy_cmd::run_validate(&file)),
        PolicyAction::Explain { path, file } => exit_from(policy_cmd::run_explain(&file, &path)),
        PolicyAction::Simulate { path, days, file } => {
            exit_from(policy_cmd::run_simulate(&path, file.as_deref(), days))
        }
    }
}

fn exit_from(result: anyhow::Result<()>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::FAILURE
        }
    }
}

/// Show a path the way a user would type it back, quoting it if it has spaces.
fn shell_arg(path: &std::path::Path) -> String {
    let shown = path.display().to_string();
    if shown.contains(char::is_whitespace) { format!("\"{shown}\"") } else { shown }
}

fn demo() {
    let policy = ScoringPolicy::default();
    let size = 1_000;
    let cases: [(&str, Vec<Signal>); 4] = [
        ("Approved 10 AI-written PRs, no comments", vec![sig(SignalKind::ApproveOnly, 5.0, 0); 10]),
        (
            "Accepted 5 agent sessions into the module",
            vec![sig(SignalKind::AuthoredAiAccepted, 5.0, 0); 5],
        ),
        (
            "2 substantive reviews + 1 explain-back",
            vec![
                sig(SignalKind::ReviewSubstantive, 10.0, 0),
                sig(SignalKind::ReviewSubstantive, 20.0, 0),
                sig(SignalKind::ExplainBack, 3.0, 0),
            ],
        ),
        (
            "Wrote it by hand a year ago; 70% rewritten since",
            vec![sig(SignalKind::AuthoredHuman, 365.0, 700); 3],
        ),
    ];

    println!(
        "Fogline scoring demo (Balanced preset, expert threshold {:.2})\n",
        policy.expert_threshold
    );
    println!("{:<50} {:>6}  understands?", "Example", "score");
    for (label, signals) in cases {
        let s = score(evidence(&signals, size, &policy), policy.tau);
        let verdict = if s >= policy.expert_threshold { "yes" } else { "no" };
        println!("{label:<50} {s:>6.2}  {verdict}");
    }
    println!("\nAuthorship is not understanding. Engagement is.");
}

fn sig(kind: SignalKind, age_days: f64, lines_changed_since: u64) -> Signal {
    Signal { kind, quality: 1.0, age_days, lines_changed_since }
}
