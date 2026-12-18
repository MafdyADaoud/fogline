//! `fogline` — see who on your team understands which parts of your codebase.

mod brief;
mod glob;
mod map;
mod policy_cmd;
mod scan;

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
    },
    /// Run the self-check for the current branch's changes (planned, P2-04).
    #[command(hide = true)]
    Check,
    /// Validate or explain the team policy in `.fogline.yml`.
    Policy {
        #[command(subcommand)]
        action: PolicyAction,
    },
    /// Start the MCP server so AI agents can ask who understands what (planned, P3-06).
    #[command(hide = true)]
    Mcp {
        /// Serve over Streamable HTTP instead of stdio.
        #[arg(long)]
        http: bool,
    },
    /// Install or run AI-agent hooks: claude-code, cursor, copilot, codex (planned, P4-01).
    #[command(hide = true)]
    Hook {
        /// Agent name.
        agent: String,
        /// Hook event (post-edit, stop) or `install`.
        #[arg(long, default_value = "install")]
        event: String,
    },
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
    /// Show which past pull requests this policy would have gated (planned, P2-05).
    #[command(hide = true)]
    Simulate {
        /// Days of history to replay.
        #[arg(long, default_value_t = 30)]
        days: u32,
    },
}

fn main() -> ExitCode {
    match Cli::parse().command {
        Command::Demo => {
            demo();
            ExitCode::SUCCESS
        }
        Command::Scan { path, months, db, no_store } => {
            match scan::run_scan_pipeline(&path, months, db.as_deref(), !no_store) {
                Ok(summary) => {
                    print!("{}", scan::render_terminal_report(&summary));
                    // Carry a non-default history window over, so `map` shows the same picture.
                    let months_arg =
                        if months == 12 { String::new() } else { format!(" --months {months}") };
                    println!(
                        "\nNext: run `fogline map {}{months_arg}` to see this as a fog-of-war map.",
                        shell_arg(&path)
                    );
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("error: {err:#}");
                    ExitCode::FAILURE
                }
            }
        }
        Command::Map { path, html: _, out, months } => {
            match scan::run_scan_pipeline(&path, months, None, false) {
                Ok(summary) => {
                    let rendered = map::render_html_map(&summary);
                    if let Err(err) = fs::write(&out, rendered) {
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
        Command::Policy { action } => match action {
            PolicyAction::Validate { file } => match policy_cmd::run_validate(&file) {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    eprintln!("error: {err:#}");
                    ExitCode::FAILURE
                }
            },
            PolicyAction::Explain { path, file } => match policy_cmd::run_explain(&file, &path) {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    eprintln!("error: {err:#}");
                    ExitCode::FAILURE
                }
            },
            PolicyAction::Simulate { .. } => coming("fogline policy simulate", "P2-05"),
        },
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
        } => {
            let args = brief::BriefCliArgs {
                path,
                pr,
                repo,
                mode,
                policy_file: policy,
                min_lines,
                dry_run,
                api_url,
                llm_base_url,
            };
            match brief::run_brief_command(&args) {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    eprintln!("error: {err:#}");
                    ExitCode::FAILURE
                }
            }
        }
        Command::Check => coming("fogline check", "P2-04"),
        Command::Mcp { .. } => coming("fogline mcp", "P3-06"),
        Command::Hook { .. } => coming("fogline hook", "P4-01"),
    }
}

/// Show a path the way a user would type it back, quoting it if it has spaces.
fn shell_arg(path: &std::path::Path) -> String {
    let shown = path.display().to_string();
    if shown.contains(char::is_whitespace) { format!("\"{shown}\"") } else { shown }
}

fn coming(command: &str, task: &str) -> ExitCode {
    eprintln!(
        "{command} is not implemented yet (roadmap task {task}).\n\
         Follow progress or help build it: https://github.com/MafdyADaoud/fogline"
    );
    ExitCode::from(2)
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
