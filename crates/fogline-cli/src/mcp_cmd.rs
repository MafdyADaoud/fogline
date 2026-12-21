//! `fogline mcp`: serve the Fogline MCP v1 and v2 tools over stdio or OAuth-protected Streamable
//! HTTP (`P3-06`, `P4-02`).

use std::collections::BTreeSet;
use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use anyhow::{Context, Result};
use clap::Args;
use fogline_mcp::{
    DEFAULT_REQUIRED_SCOPE, HttpServerState, McpServerState, OAuthConfig, serve_http, serve_stdio,
};
use fogline_store::{MemberRole, OrgEncryptionKey, SqliteStore, ViewerContext};
use tokio::io::{BufReader, stdin, stdout};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

use crate::policy_cmd::{load_policy_file, load_repo_policy_or_default};
use crate::scan::repo_id_for;

/// CLI arguments for `fogline mcp`.
#[derive(Args)]
pub struct McpCliArgs {
    /// Repository root path.
    #[arg(default_value = ".")]
    pub path: PathBuf,
    /// Serve over Streamable HTTP with OAuth instead of line-delimited stdio.
    #[arg(long)]
    pub http: bool,
    /// Bind address for Streamable HTTP mode.
    #[arg(long, default_value = "127.0.0.1:8787")]
    pub bind: String,
    /// Local `SQLite` database path (defaults to `<path>/.fogline/fogline.db`).
    #[arg(long)]
    pub db: Option<PathBuf>,
    /// Path to an explicit `.fogline.yml` policy file.
    #[arg(long = "policy")]
    pub policy_file: Option<PathBuf>,
    /// Local stdio viewer email (defaults to `git config user.email`).
    #[arg(long)]
    pub member: Option<String>,
    /// OAuth authorization server issuer URL (`iss` claim and RFC 9728 metadata).
    #[arg(long)]
    pub oauth_issuer: Option<String>,
    /// Expected OAuth token audience (`aud` claim).
    #[arg(long)]
    pub oauth_audience: Option<String>,
}

/// Execute `fogline mcp`.
///
/// # Errors
///
/// Returns an error if policy loading, database access, OAuth configuration, or transport I/O
/// fails.
pub fn run_mcp_command(args: &McpCliArgs) -> Result<()> {
    let resolved = match &args.policy_file {
        Some(file) => load_policy_file(file)?.1,
        None => load_repo_policy_or_default(&args.path)?,
    };

    let oauth = if args.http { Some(build_oauth_config(args)?) } else { None };
    let db_path = args.db.clone().unwrap_or_else(|| args.path.join(".fogline").join("fogline.db"));
    let (canonical_root, repo_id) = normalize_repo_identity(&args.path);
    let knowledge_key = resolve_knowledge_key()?;

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("failed to initialize async runtime")?;

    rt.block_on(async move {
        let store = SqliteStore::open_path(&db_path)
            .await
            .with_context(|| format!("failed to open store `{}`", db_path.display()))?;
        let stored_repo_id = match store.get_repo_by_root_path(&canonical_root).await? {
            Some(repo) => repo.id,
            None => repo_id,
        };
        let has_api_key =
            env::var(&resolved.policy.llm.key_env).is_ok_and(|s| !s.trim().is_empty());
        let airgapped = crate::llm_env::is_airgapped();
        let base_override = crate::llm_env::llm_base_url_env();
        let is_ollama = resolved.policy.llm.provider == fogline_core::policy::LlmProvider::Ollama;
        let enable_llm = has_api_key || is_ollama || (airgapped && base_override.is_some());
        if airgapped && (is_ollama || base_override.is_some()) {
            crate::llm_env::validate_provider_base_url(
                resolved.policy.llm.provider,
                base_override.as_deref(),
            )?;
        }
        let llm = enable_llm.then(|| {
            Arc::new(crate::llm_env::LazyEnvProvider::from_policy(
                resolved.policy.llm.provider,
                &resolved.policy.llm.key_env,
                base_override.as_deref(),
            )) as Arc<dyn fogline_llm::LlmProvider>
        });
        let state = McpServerState {
            store: store.clone(),
            repo_id: stored_repo_id,
            repo_root: Some(args.path.clone()),
            policy: resolved,
            knowledge_key,
            llm,
        };

        if let Some(mut oauth_cfg) = oauth {
            let listener = TcpListener::bind(&args.bind)
                .await
                .with_context(|| format!("failed to bind MCP HTTP server on `{}`", args.bind))?;
            let local_addr = listener.local_addr()?;
            if oauth_cfg.resource_url.is_empty() {
                oauth_cfg.resource_url = format!("http://{local_addr}/mcp");
            }
            let http_state = Arc::new(HttpServerState::new(state, oauth_cfg)?);
            eprintln!("Fogline MCP Streamable HTTP listening on http://{local_addr}/mcp");
            let (_tx, rx) = oneshot::channel();
            serve_http(listener, http_state, rx).await?;
            Ok(())
        } else {
            let viewer = resolve_stdio_viewer(&store, &args.path, args.member.as_deref()).await?;
            let reader = BufReader::new(stdin());
            let writer = stdout();
            serve_stdio(&state, &viewer, reader, writer).await?;
            Ok(())
        }
    })
}

fn build_oauth_config(args: &McpCliArgs) -> Result<OAuthConfig> {
    let secret =
        env::var("FOGLINE_MCP_OAUTH_SECRET").ok().filter(|s| !s.trim().is_empty()).context(
            "--http mode requires FOGLINE_MCP_OAUTH_SECRET (HS256 OAuth signing secret); \
             refusing to start an unauthenticated Streamable HTTP MCP server",
        )?;
    let issuer = args.oauth_issuer.clone().unwrap_or_default();
    let audience = args.oauth_audience.clone().unwrap_or_else(|| "fogline-mcp".to_string());
    let cfg = OAuthConfig {
        issuer,
        audience,
        resource_url: String::new(),
        hs256_secret: secret,
        required_scope: DEFAULT_REQUIRED_SCOPE.to_string(),
    };
    cfg.validate()?;
    Ok(cfg)
}

fn resolve_knowledge_key() -> Result<OrgEncryptionKey> {
    let secret = env::var("FOGLINE_KNOWLEDGE_SECRET")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| env::var("FOGLINE_SELFCHECK_SECRET").ok().filter(|s| !s.trim().is_empty()));
    match secret {
        Some(s) => {
            OrgEncryptionKey::from_secret(&s).context("failed to derive knowledge encryption key")
        }
        None => OrgEncryptionKey::generate()
            .context("failed to generate ephemeral knowledge encryption key"),
    }
}

/// Match `fogline scan`'s canonical root string and FNV-1a repo ID.
fn normalize_repo_identity(repo_path: &Path) -> (String, String) {
    let canonical = repo_path.canonicalize().unwrap_or_else(|_| repo_path.to_path_buf());
    let name =
        canonical.file_name().and_then(|n| n.to_str()).filter(|s| !s.is_empty()).unwrap_or("repo");
    let root_key = canonical.to_string_lossy().into_owned();
    let id = repo_id_for(name, &root_key);
    (root_key, id)
}

async fn resolve_stdio_viewer(
    store: &SqliteStore,
    repo_path: &Path,
    member_override: Option<&str>,
) -> Result<ViewerContext> {
    let email = member_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| git_user_email(repo_path))
        .unwrap_or_else(|| "local@fogline.local".to_string());

    if let Some(member) = store.get_member_by_email(&email).await? {
        let mut team = BTreeSet::new();
        team.insert(member.id.clone());
        return Ok(ViewerContext {
            member_id: member.id,
            role: member.role,
            team_member_ids: team,
        });
    }

    let id = format!("member:{}", email.to_lowercase());
    let mut team = BTreeSet::new();
    team.insert(id.clone());
    Ok(ViewerContext { member_id: id, role: MemberRole::Member, team_member_ids: team })
}

fn git_user_email(repo_path: &Path) -> Option<String> {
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
