//! `fogline check`: generate a signed one-time self-check link, serve the local question page,
//! grade answers, record `explain_back` signals, and keep results strictly private (`P2-04`).

pub mod http;

#[cfg(test)]
mod rescan_tests;
#[cfg(test)]
mod tests;

use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use fogline_flows::scan_repo_modules;
use fogline_flows::selfcheck::service::{CreateSelfCheckRequest, create_self_check_session};
use fogline_flows::selfcheck::token::{LinkSigningKey, random_hex};
use fogline_llm::LlmService;
use fogline_store::{
    MemberConsent, MemberRecord, MemberRole, ModuleRecord, OrgEncryptionKey, RepoRecord,
    SqliteStore,
};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

use crate::llm_env::{LazyEnvProvider, validate_provider_base_url};
use crate::policy_cmd::{load_policy_file, load_repo_policy_or_default};
use crate::scan::repo_id_for;
use crate::ticket::{TicketClient, resolve_ticket_context};

use self::http::{SelfCheckServerState, serve_self_check};

const DEFAULT_DIFF_MAX_CHARS: usize = 32_000;

/// CLI arguments for `fogline check`.
pub struct CheckCliArgs {
    /// Repository root path.
    pub path: PathBuf,
    /// Git base ref for diffing (defaults to `HEAD~1`, falling back to `HEAD` when unavailable).
    pub base: String,
    /// Optional pull request number label.
    pub pr: Option<u64>,
    /// Optional member email override (defaults to `git config user.email`).
    pub member: Option<String>,
    /// Optional local `SQLite` database path (defaults to `<path>/.fogline/fogline.db`).
    pub db: Option<PathBuf>,
    /// Optional explicit policy file path.
    pub policy_file: Option<PathBuf>,
    /// Loopback port for the question page (`0` picks an ephemeral free port).
    pub port: u16,
    /// Link lifetime in seconds.
    pub ttl_seconds: i64,
    /// Optional override for the LLM provider base URL.
    pub llm_base_url: Option<String>,
    /// Print the signed one-time link and exit without starting the HTTP server.
    pub link_only: bool,
    /// Optional explicit Jira or Linear ticket key overriding branch/commit auto-detection.
    pub ticket: Option<String>,
}

/// Execute `fogline check`.
///
/// # Errors
///
/// Returns an error if policy loading, git diffing, LLM generation, `SQLite` writes, or HTTP
/// binding fail.
pub fn run_check_command(args: &CheckCliArgs) -> Result<()> {
    let resolved = match &args.policy_file {
        Some(file) => load_policy_file(file)?.1,
        None => load_repo_policy_or_default(&args.path)?,
    };
    let policy = resolved.policy;
    validate_provider_base_url(policy.llm.provider, args.llm_base_url.as_deref())?;
    let ticket_client = TicketClient::from_env()?;

    let (diff, changed_files, effective_ref) = read_local_diff(&args.path, &args.base)?;
    if diff.trim().is_empty() {
        bail!("no changes found to generate a self-check against `{effective_ref}`");
    }
    let truncated_diff = truncate_utf8(&diff, DEFAULT_DIFF_MAX_CHARS);
    let pr_or_session_ref =
        args.pr.map_or_else(|| format!("diff:{effective_ref}"), |n| format!("pr:{n}"));

    let (db_path, used_default_dir) = resolve_db_path(&args.path, args.db.as_deref())?;
    if used_default_dir && let Some(parent) = db_path.parent() {
        fs::create_dir_all(parent)?;
        let gi = parent.join(".gitignore");
        if !gi.exists() {
            fs::write(&gi, "*\n")?;
        }
    }

    let (signing_key, enc_key) = load_check_keys(args.link_only)?;

    let member_email = args.member.clone().filter(|m| !m.trim().is_empty()).unwrap_or_else(|| {
        git_user_email(&args.path).unwrap_or_else(|| "local@fogline.local".into())
    });

    let llm = LlmService::new(
        policy.llm.clone(),
        LazyEnvProvider::from_policy(
            policy.llm.provider,
            &policy.llm.key_env,
            args.llm_base_url.as_deref(),
        ),
    );

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("failed to initialize async runtime")?;

    rt.block_on(async move {
        let store = SqliteStore::open_path(&db_path)
            .await
            .with_context(|| format!("failed to open store `{}`", db_path.display()))?;
        let (repo_id, member_id, module_ids, module_context) =
            seed_check_entities(&store, &args.path, &changed_files, &member_email).await?;

        let listener = TcpListener::bind(("127.0.0.1", args.port))
            .await
            .context("failed to bind loopback self-check listener")?;
        let addr = listener.local_addr()?;
        let base_url = format!("http://{addr}");
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0_i64, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
        let ticket =
            resolve_check_ticket(ticket_client.as_ref(), args.ticket.as_deref(), &args.path)
                .await?;

        let issued = create_self_check_session(
            &store,
            &llm,
            &policy,
            &signing_key,
            &CreateSelfCheckRequest {
                repo_id,
                pr_or_session_ref,
                member_id,
                module_ids,
                diff: truncated_diff,
                module_context,
                ticket,
                base_url,
                now_secs,
                ttl_secs: args.ttl_seconds,
            },
        )
        .await?;

        println!("Self-check `{}` ready ({} question(s)).", issued.id, issued.question_count);
        println!("Open this private one-time link (no Fogline account required):");
        println!("  {}", issued.url);
        println!("Expires at unix timestamp {}.", issued.expires_at);

        if args.link_only {
            return Ok(());
        }

        let state = Arc::new(SelfCheckServerState {
            store,
            llm,
            policy,
            signing_key,
            enc_key,
            shutdown_on_complete: true,
        });
        let (_tx, rx) = oneshot::channel();
        serve_self_check(listener, state, rx).await
    })
}

fn load_check_keys(link_only: bool) -> Result<(LinkSigningKey, OrgEncryptionKey)> {
    let secret = match env::var("FOGLINE_SELFCHECK_SECRET").ok().filter(|s| !s.trim().is_empty()) {
        Some(s) => s,
        None if link_only => {
            bail!(
                "--link-only requires FOGLINE_SELFCHECK_SECRET so a server can later verify the \
                 link and decrypt answers"
            );
        }
        None => random_hex::<32>()?,
    };
    let signing_key = LinkSigningKey::from_secret(&secret)?;
    let enc_key = OrgEncryptionKey::from_secret(&secret)
        .context("failed to derive encryption key for self_checks")?;
    Ok((signing_key, enc_key))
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

async fn seed_check_entities(
    store: &SqliteStore,
    repo_path: &Path,
    changed_files: &[String],
    member_email: &str,
) -> Result<(String, String, Vec<String>, String)> {
    let canonical = repo_path.canonicalize().unwrap_or_else(|_| repo_path.to_path_buf());
    let name = canonical
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("repo")
        .to_string();
    // Same root string `fogline scan` stores, so both commands share one `repos` row.
    let repo_key = canonical.to_string_lossy().into_owned();
    let repo_id = repo_id_for(&name, &repo_key);
    let stored_repo_id = store
        .upsert_repo(&RepoRecord {
            id: repo_id,
            root_path: repo_key,
            name,
            default_branch: "main".to_string(),
            deployment_mode: "ci_only".to_string(),
        })
        .await?;

    let member_id = store
        .upsert_member(&MemberRecord {
            id: format!("member:{}", member_email.to_lowercase()),
            display_name: member_email.to_string(),
            role: MemberRole::Member,
            email: member_email.to_lowercase(),
            identities_json: "{}".to_string(),
            consent: MemberConsent::default(),
            timezone: "UTC".to_string(),
            working_week_json: r#"["mon","tue","wed","thu","fri"]"#.to_string(),
        })
        .await?;

    let parsed_modules = scan_repo_modules(repo_path).unwrap_or_default();
    let mut touched_roots = BTreeSet::new();
    for file in changed_files {
        let matched = parsed_modules
            .iter()
            .find(|m| m.files.iter().any(|f| f == file))
            .map(|m| m.root_path.clone())
            .or_else(|| {
                parsed_modules
                    .iter()
                    .filter(|m| {
                        m.root_path != "." && file.starts_with(&format!("{}/", m.root_path))
                    })
                    .max_by_key(|m| m.root_path.len())
                    .map(|m| m.root_path.clone())
            })
            .unwrap_or_else(|| {
                file.rsplit_once('/').map_or_else(|| ".".to_string(), |(d, _)| d.to_string())
            });
        touched_roots.insert(matched);
    }

    let mut module_ids = Vec::new();
    let mut context_lines = Vec::new();
    for root in touched_roots {
        let parsed = parsed_modules.iter().find(|m| m.root_path == root);
        let mod_name = root.rsplit('/').next().unwrap_or(&root).to_string();
        let lang = parsed.map_or("unknown", |m| m.language.as_str()).to_string();
        let line_count = parsed.map_or(1, |m| m.line_count.max(1));
        let fan_in = parsed.map_or(0, |m| m.fan_in);
        let mod_id = store
            .upsert_module(&ModuleRecord {
                id: format!("mod:{stored_repo_id}:{root}"),
                repo_id: stored_repo_id.clone(),
                root_path: root.clone(),
                name: mod_name,
                language: lang.clone(),
                criticality: 0.0,
                criticality_inputs_json: "{}".to_string(),
                line_count,
                fan_in,
            })
            .await?;
        module_ids.push(mod_id);
        context_lines.push(format!("{root} ({lang}, {line_count} lines)"));
    }

    Ok((stored_repo_id, member_id, module_ids, context_lines.join("\n")))
}

fn read_local_diff(
    repo_path: &Path,
    requested_base: &str,
) -> Result<(String, Vec<String>, String)> {
    if requested_base.is_empty()
        || requested_base.starts_with('-')
        || requested_base.chars().any(char::is_control)
    {
        bail!("invalid git base ref `{requested_base}`");
    }
    let base_ref = if git_ok(repo_path, &["rev-parse", "--verify", "--quiet", requested_base]) {
        requested_base.to_string()
    } else if requested_base == "HEAD~1"
        && git_ok(repo_path, &["rev-parse", "--verify", "--quiet", "HEAD"])
    {
        "HEAD".to_string()
    } else {
        bail!("git base ref `{requested_base}` could not be resolved in `{}`", repo_path.display());
    };

    let diff_out = Command::new("git")
        .arg("-C")
        .arg(repo_path)
        .args(["diff", "--no-ext-diff", "--no-textconv", &base_ref, "--"])
        .output()
        .context("failed to run git diff")?;
    if !diff_out.status.success() {
        bail!("git diff failed: {}", String::from_utf8_lossy(&diff_out.stderr));
    }

    let names_out = Command::new("git")
        .arg("-C")
        .arg(repo_path)
        .args(["diff", "--no-ext-diff", "--no-textconv", "--name-only", &base_ref, "--"])
        .output()
        .context("failed to run git diff --name-only")?;
    let files = String::from_utf8_lossy(&names_out.stdout)
        .lines()
        .map(|l| l.trim().replace('\\', "/"))
        .filter(|l| !l.is_empty())
        .collect();
    Ok((String::from_utf8_lossy(&diff_out.stdout).into_owned(), files, base_ref))
}

fn git_ok(repo_path: &Path, args: &[&str]) -> bool {
    Command::new("git")
        .arg("-C")
        .arg(repo_path)
        .args(args)
        .output()
        .is_ok_and(|o| o.status.success())
}

pub(crate) fn git_user_email(repo_path: &Path) -> Option<String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo_path)
        .args(["config", "user.email"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let email = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (!email.is_empty()).then_some(email)
}

async fn resolve_check_ticket(
    client: Option<&TicketClient>,
    explicit_key: Option<&str>,
    repo_path: &Path,
) -> Result<Option<fogline_llm::TicketContext>> {
    let branch = git_branch_name(repo_path).unwrap_or_default();
    let (commit_subject, commit_body) = git_last_commit_message(repo_path);
    resolve_ticket_context(client, explicit_key, &commit_subject, &commit_body, &branch).await
}

fn git_branch_name(repo_path: &Path) -> Option<String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo_path)
        .args(["rev-parse", "--abbrev-ref", "HEAD"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let name = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (!name.is_empty() && name != "HEAD").then_some(name)
}

fn git_last_commit_message(repo_path: &Path) -> (String, String) {
    let Ok(out) = Command::new("git")
        .arg("-C")
        .arg(repo_path)
        .args(["log", "-1", "--format=%s%n%b"])
        .output()
    else {
        return (String::new(), String::new());
    };
    if !out.status.success() {
        return (String::new(), String::new());
    }
    let text = String::from_utf8_lossy(&out.stdout);
    match text.split_once('\n') {
        Some((subject, body)) => (subject.trim().to_string(), body.trim().to_string()),
        None => (text.trim().to_string(), String::new()),
    }
}

fn truncate_utf8(input: &str, max_chars: usize) -> String {
    if input.chars().count() <= max_chars {
        return input.to_string();
    }
    let end = input.char_indices().nth(max_chars).map_or(input.len(), |(idx, _)| idx);
    let mut out = input[..end].to_string();
    out.push_str("\n... (diff truncated)\n");
    out
}
