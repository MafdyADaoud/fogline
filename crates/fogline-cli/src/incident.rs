//! Incident integrations (`PagerDuty`, Opsgenie) and the aggregate-only on-call readiness brief
//! (`P5-05`).
//!
//! Security and privacy invariants:
//! - Incident titles, descriptions, and notes are treated as untrusted data and are never stored
//!   in `SQLite` or printed verbatim.
//! - `incident_fix` credit goes only to the person the provider records as resolving the incident,
//!   and only when they already are a member. Their email is used for that lookup and dropped.
//! - Outbound API requests enforce HTTPS (no userinfo, query, or fragment), a 512 KiB response
//!   cap, credential redaction, and `FOGLINE_AIRGAPPED` egress blocking before any request runs.
//! - Webhook verification uses constant-time HMAC-SHA256 (`hmac` + `sha2`) with zero short-circuit
//!   across multi-signature `PagerDuty` headers.
//! - `fogline incident brief` is strictly aggregate-only: zero member IDs, names, emails,
//!   individual scores, `best_score`, private knowledge notes, or source code snippets.

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fmt::{self, Write as _};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use clap::{Args, Subcommand, ValueEnum};
use fogline_core::{
    CriticalityInputs, Policy, Signal, SignalKind, VisibilityLevel, comprehension_debt,
    criticality, effective_criticality, evidence_with_config, glob_match, is_critical,
    normalize_rel_path, score,
};
use fogline_platforms::transport::{HttpMethod, HttpRequest, HttpTransport, ReqwestTransport};
use fogline_store::{
    ComprehensionScoreRecord, IncidentMatch, MemberRole, ModuleIncidentStats, ModuleRecord,
    OrgEncryptionKey, SignalRecord, SqliteStore, ViewerContext,
};
use hmac::{Hmac, KeyInit, Mac};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use url::Url;

use crate::llm_env::{is_airgapped, validate_airgapped_endpoint};
use crate::policy_cmd::{load_policy_file, load_repo_policy_or_default};
use crate::scan::repo_id_for;
use crate::selfcheck::git_user_email;
use crate::ticket::{redact_secrets, validate_https_url};

type HmacSha256 = Hmac<Sha256>;

/// Default `PagerDuty` REST API v2 base URL.
pub const DEFAULT_PAGERDUTY_API_URL: &str = "https://api.pagerduty.com";
/// Default Opsgenie Alert API v2 base URL (US region).
pub const DEFAULT_OPSGENIE_US_API_URL: &str = "https://api.opsgenie.com";
/// Default Opsgenie Alert API v2 base URL (EU region).
pub const DEFAULT_OPSGENIE_EU_API_URL: &str = "https://api.eu.opsgenie.com";

/// Default environment variable for `PagerDuty` REST API token.
pub const PAGERDUTY_TOKEN_ENV: &str = "FOGLINE_PAGERDUTY_TOKEN";
/// Default environment variable for Opsgenie API key.
pub const OPSGENIE_API_KEY_ENV: &str = "FOGLINE_OPSGENIE_API_KEY";
/// Default environment variable for `PagerDuty` webhook HMAC secret.
pub const PAGERDUTY_WEBHOOK_SECRET_ENV: &str = "FOGLINE_PAGERDUTY_WEBHOOK_SECRET";
/// Default environment variable for Opsgenie webhook HMAC secret.
pub const OPSGENIE_WEBHOOK_SECRET_ENV: &str = "FOGLINE_OPSGENIE_WEBHOOK_SECRET";

/// Upper bound on raw HTTP response body bytes accepted from incident providers (512 KiB).
pub const MAX_INCIDENT_RESPONSE_BYTES: usize = 512 * 1024;
/// Most incidents read in one sync. Hitting the cap is reported, never silent.
const MAX_INCIDENTS_PER_SYNC: usize = 1_000;
/// `PagerDuty` incidents are large (several KiB each), so pages stay small enough to fit in
/// [`MAX_INCIDENT_RESPONSE_BYTES`].
const PAGERDUTY_PAGE_LIMIT: usize = 25;
const OPSGENIE_PAGE_LIMIT: usize = 100;
const SECONDS_PER_DAY_I64: i64 = 86_400;
const SECONDS_PER_DAY_F64: f64 = 86_400.0;
const MAX_FIELD_CHARS: usize = 160;
const MAX_KNOWLEDGE_ITEMS: usize = 10;

/// Supported incident management providers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum IncidentProvider {
    /// `PagerDuty` REST API v2.
    Pagerduty,
    /// Opsgenie Alert API v2.
    Opsgenie,
}

impl IncidentProvider {
    /// Stable lowercase identifier used in `source_ref` and CLI output.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pagerduty => "pagerduty",
            Self::Opsgenie => "opsgenie",
        }
    }

    /// Human-friendly display label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Pagerduty => "PagerDuty",
            Self::Opsgenie => "Opsgenie",
        }
    }

    /// Default API token environment variable name.
    #[must_use]
    pub const fn token_env(self) -> &'static str {
        match self {
            Self::Pagerduty => PAGERDUTY_TOKEN_ENV,
            Self::Opsgenie => OPSGENIE_API_KEY_ENV,
        }
    }

    /// Default webhook HMAC secret environment variable name.
    #[must_use]
    pub const fn webhook_secret_env(self) -> &'static str {
        match self {
            Self::Pagerduty => PAGERDUTY_WEBHOOK_SECRET_ENV,
            Self::Opsgenie => OPSGENIE_WEBHOOK_SECRET_ENV,
        }
    }
}

/// Opsgenie API region.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Default)]
pub enum OpsgenieRegion {
    /// US region (`https://api.opsgenie.com`).
    #[default]
    Us,
    /// EU region (`https://api.eu.opsgenie.com`).
    Eu,
}

impl OpsgenieRegion {
    /// Default HTTPS base URL for this region.
    #[must_use]
    pub const fn default_base_url(self) -> &'static str {
        match self {
            Self::Us => DEFAULT_OPSGENIE_US_API_URL,
            Self::Eu => DEFAULT_OPSGENIE_EU_API_URL,
        }
    }
}

/// Output format for `fogline incident brief`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Default)]
pub enum BriefFormat {
    /// Plain terminal text.
    #[default]
    Text,
    /// GitHub-flavored Markdown.
    Markdown,
    /// Pretty-printed JSON.
    Json,
}

/// CLI arguments for `fogline incident`.
#[derive(Args)]
pub struct IncidentCliArgs {
    #[command(subcommand)]
    pub action: IncidentAction,
}

/// Subcommands under `fogline incident`.
#[derive(Subcommand)]
pub enum IncidentAction {
    /// Sync incidents from `PagerDuty` or Opsgenie, update module criticality, and credit each
    /// resolved incident to the member the provider says resolved it.
    Sync(IncidentSyncArgs),
    /// Verify a `PagerDuty` or Opsgenie webhook HMAC-SHA256 signature in constant time.
    WebhookVerify(WebhookVerifyArgs),
    /// Render an aggregate-only on-call readiness brief.
    Brief(IncidentBriefArgs),
}

/// CLI arguments for `fogline incident sync`.
#[derive(Args)]
pub struct IncidentSyncArgs {
    /// Repository root path.
    #[arg(default_value = ".")]
    pub path: PathBuf,
    /// Incident provider (`pagerduty` or `opsgenie`).
    #[arg(long, value_enum)]
    pub provider: IncidentProvider,
    /// Explicit `SERVICE=MODULE_PATH` mapping (repeatable).
    #[arg(long = "service-map")]
    pub service_map: Vec<String>,
    /// Lookback window in days.
    #[arg(long, default_value_t = 90)]
    pub since_days: u32,
    /// Override the provider REST API base URL (HTTPS only).
    #[arg(long)]
    pub api_url: Option<String>,
    /// Opsgenie API region (`us` or `eu`).
    #[arg(long, value_enum, default_value_t = OpsgenieRegion::Us)]
    pub opsgenie_region: OpsgenieRegion,
    /// Local `SQLite` database path (defaults to `<path>/.fogline/fogline.db`).
    #[arg(long)]
    pub db: Option<PathBuf>,
    /// Path to an explicit `.fogline.yml` policy file.
    #[arg(long = "policy")]
    pub policy_file: Option<PathBuf>,
    /// Preview updates without writing to `SQLite`.
    #[arg(long)]
    pub dry_run: bool,
}

/// CLI arguments for `fogline incident webhook-verify`.
#[derive(Args)]
pub struct WebhookVerifyArgs {
    /// Incident provider (`pagerduty` or `opsgenie`).
    #[arg(long, value_enum)]
    pub provider: IncidentProvider,
    /// Signature header value (`X-PagerDuty-Signature` or Opsgenie HMAC hex signature).
    #[arg(long)]
    pub signature: String,
    /// Path to the raw webhook payload bytes file.
    #[arg(long)]
    pub payload_file: PathBuf,
    /// Environment variable holding the webhook signing secret.
    #[arg(long)]
    pub secret_env: Option<String>,
}

/// CLI arguments for `fogline incident brief`.
#[derive(Args)]
pub struct IncidentBriefArgs {
    /// Repository root path.
    #[arg(default_value = ".")]
    pub path: PathBuf,
    /// Lookback window in days for incident counts.
    #[arg(long, default_value_t = 90)]
    pub days: u32,
    /// Optional repository-relative module path filter.
    #[arg(long)]
    pub module: Option<String>,
    /// Output format (`text`, `markdown`, or `json`).
    #[arg(long, value_enum, default_value_t = BriefFormat::Text)]
    pub format: BriefFormat,
    /// Local `SQLite` database path (defaults to `<path>/.fogline/fogline.db`).
    #[arg(long)]
    pub db: Option<PathBuf>,
    /// Path to an explicit `.fogline.yml` policy file.
    #[arg(long = "policy")]
    pub policy_file: Option<PathBuf>,
}

/// Validated incident API client configuration with redacted credentials in `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct IncidentConfig {
    /// Target provider (`Pagerduty` or `Opsgenie`).
    pub provider: IncidentProvider,
    /// Validated HTTPS base URL with trailing slash stripped.
    pub base_url: String,
    /// Provider API token / `GenieKey` (redacted in `Debug` and error messages).
    pub token: String,
}

impl fmt::Debug for IncidentConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IncidentConfig")
            .field("provider", &self.provider)
            .field("base_url", &self.base_url)
            .field("token", &"[REDACTED]")
            .finish()
    }
}

impl IncidentConfig {
    /// Validate and construct an [`IncidentConfig`].
    ///
    /// # Errors
    ///
    /// Returns an error if `base_url` is not a strict HTTPS URL (no userinfo, query, or fragment)
    /// or if `token` is blank.
    pub fn new(
        provider: IncidentProvider,
        base_url: &str,
        token: impl Into<String>,
    ) -> Result<Self> {
        let parsed = validate_https_url(base_url, provider.label())?;
        let trimmed = parsed.as_str().trim_end_matches('/').to_string();
        let token = token.into().trim().to_string();
        if token.is_empty() {
            bail!("{} API token must not be empty", provider.label());
        }
        Ok(Self { provider, base_url: trimmed, token })
    }

    fn auth_header(&self) -> String {
        match self.provider {
            IncidentProvider::Pagerduty => format!("Token token={}", self.token),
            IncidentProvider::Opsgenie => format!("GenieKey {}", self.token),
        }
    }

    fn secrets(&self) -> Vec<String> {
        vec![self.token.clone(), self.auth_header()]
    }
}

/// Metadata-only normalized incident (never stores descriptions, bodies, notes, or source code).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedIncident {
    /// Provider-scoped incident or alert identifier.
    pub id: String,
    /// Service or source identifier used for module mapping.
    pub service: String,
    /// Whether the incident is resolved/closed.
    pub is_resolved: bool,
    /// Timestamp in Unix seconds (UTC).
    pub occurred_at: i64,
    /// Short tags or team labels for module matching.
    pub tags: Vec<String>,
    /// Who the provider records as resolving the incident, when it names a person.
    pub resolver: Option<Resolver>,
}

/// The person a provider records as resolving an incident.
///
/// Used only to look up an existing member; never stored or printed.
#[derive(Clone, PartialEq, Eq)]
pub enum Resolver {
    /// Email address given by the provider.
    Email(String),
    /// Provider user ID whose email needs a separate lookup (`PagerDuty`).
    UserId(String),
}

impl fmt::Debug for Resolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Email(_) => "Email([REDACTED])",
            Self::UserId(_) => "UserId([REDACTED])",
        })
    }
}

/// Incidents fetched from a provider, plus what the caller should tell the user about gaps.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FetchedIncidents {
    /// Normalized incidents.
    pub incidents: Vec<NormalizedIncident>,
    /// Whether more incidents existed than [`MAX_INCIDENTS_PER_SYNC`].
    pub truncated: bool,
    /// Resolvers whose email could not be read, so their incidents credit nobody.
    pub failed_user_lookups: usize,
}

/// HTTP-transport-backed client for `PagerDuty` v2 and Opsgenie v2.
#[derive(Debug, Clone)]
pub struct IncidentClient<T = ReqwestTransport> {
    config: IncidentConfig,
    transport: T,
    airgapped: bool,
}

impl<T: HttpTransport> IncidentClient<T> {
    /// Construct a client using the given [`HttpTransport`] and air-gap flag.
    #[must_use]
    pub const fn new(config: IncidentConfig, transport: T, airgapped: bool) -> Self {
        Self { config, transport, airgapped }
    }

    /// Fetch and normalize incidents occurring at or after `since_secs`.
    ///
    /// # Errors
    ///
    /// Returns an error if air-gapped policy blocks the endpoint, HTTPS validation fails, the
    /// response exceeds [`MAX_INCIDENT_RESPONSE_BYTES`], HTTP fails, or JSON parsing fails.
    pub async fn fetch_incidents(&self, since_secs: i64) -> Result<FetchedIncidents> {
        let _ = validate_https_url(&self.config.base_url, self.config.provider.label())?;
        if self.airgapped {
            validate_airgapped_endpoint(&self.config.base_url)
                .map_err(|msg| anyhow::anyhow!("{msg}"))?;
        }
        let secrets = self.config.secrets();
        match self.config.provider {
            IncidentProvider::Pagerduty => self.fetch_pagerduty(since_secs, &secrets).await,
            IncidentProvider::Opsgenie => self.fetch_opsgenie(since_secs, &secrets).await,
        }
    }

    async fn fetch_pagerduty(
        &self,
        since_secs: i64,
        secrets: &[String],
    ) -> Result<FetchedIncidents> {
        let since_iso = format_rfc3339_utc(since_secs);
        let encoded_since =
            url::form_urlencoded::byte_serialize(since_iso.as_bytes()).collect::<String>();
        let mut fetched = FetchedIncidents::default();
        let mut offset = 0usize;

        loop {
            let url = format!(
                "{}/incidents?since={encoded_since}&limit={PAGERDUTY_PAGE_LIMIT}&offset={offset}",
                self.config.base_url
            );
            let req = HttpRequest {
                method: HttpMethod::Get,
                url,
                headers: vec![
                    ("Accept".to_string(), "application/vnd.pagerduty+json;version=2".to_string()),
                    ("Authorization".to_string(), self.config.auth_header()),
                ],
                body: None,
            };
            let body = self.send_checked(req, secrets).await?;
            let (page, has_more) = parse_pagerduty_response(&body, since_secs)
                .map_err(|e| anyhow::anyhow!("{}", redact_secrets(&e.to_string(), secrets)))?;
            fetched.incidents.extend(page);
            if !has_more {
                break;
            }
            offset += PAGERDUTY_PAGE_LIMIT;
            if offset >= MAX_INCIDENTS_PER_SYNC {
                fetched.truncated = true;
                break;
            }
        }
        self.resolve_pagerduty_emails(&mut fetched, secrets).await;
        Ok(fetched)
    }

    /// Replace `PagerDuty` user IDs with the user's email, asking once per distinct user.
    ///
    /// A failed lookup (for example a token without the users scope, or a deleted user) leaves
    /// the incident uncredited instead of failing the sync.
    async fn resolve_pagerduty_emails(&self, fetched: &mut FetchedIncidents, secrets: &[String]) {
        let mut emails: BTreeMap<String, Option<String>> = BTreeMap::new();
        for incident in &mut fetched.incidents {
            let Some(Resolver::UserId(user_id)) = incident.resolver.take() else {
                continue;
            };
            if !emails.contains_key(&user_id) {
                let email = self.fetch_pagerduty_email(&user_id, secrets).await.ok().flatten();
                if email.is_none() {
                    fetched.failed_user_lookups += 1;
                }
                emails.insert(user_id.clone(), email);
            }
            incident.resolver = emails.get(&user_id).cloned().flatten().map(Resolver::Email);
        }
    }

    async fn fetch_pagerduty_email(
        &self,
        user_id: &str,
        secrets: &[String],
    ) -> Result<Option<String>> {
        let req = HttpRequest {
            method: HttpMethod::Get,
            url: format!("{}/users/{user_id}", self.config.base_url),
            headers: vec![
                ("Accept".to_string(), "application/vnd.pagerduty+json;version=2".to_string()),
                ("Authorization".to_string(), self.config.auth_header()),
            ],
            body: None,
        };
        let body = self.send_checked(req, secrets).await?;
        let doc: Value =
            serde_json::from_str(&body).context("invalid JSON returned by PagerDuty")?;
        Ok(doc.pointer("/user/email").and_then(Value::as_str).and_then(normalize_email))
    }

    async fn fetch_opsgenie(
        &self,
        since_secs: i64,
        secrets: &[String],
    ) -> Result<FetchedIncidents> {
        let since_ms = since_secs.saturating_mul(1_000);
        let query = format!("createdAt>={since_ms}");
        let encoded_query =
            url::form_urlencoded::byte_serialize(query.as_bytes()).collect::<String>();
        let expected_origin =
            validate_https_url(&self.config.base_url, "Opsgenie")?.origin().ascii_serialization();
        let mut next_url = Some(format!(
            "{}/v2/alerts?limit={OPSGENIE_PAGE_LIMIT}&query={encoded_query}",
            self.config.base_url
        ));
        let mut fetched = FetchedIncidents::default();

        for _ in 0..MAX_INCIDENTS_PER_SYNC / OPSGENIE_PAGE_LIMIT {
            let Some(url) = next_url.take() else {
                break;
            };
            let parsed_next = Url::parse(&url).context("invalid Opsgenie pagination URL")?;
            if parsed_next.origin().ascii_serialization() != expected_origin
                || !parsed_next.path().starts_with("/v2/alerts")
                || !parsed_next.username().is_empty()
                || parsed_next.password().is_some()
            {
                bail!("refusing Opsgenie pagination URL outside configured origin/path");
            }
            let req = HttpRequest {
                method: HttpMethod::Get,
                url,
                headers: vec![
                    ("Accept".to_string(), "application/json".to_string()),
                    ("Authorization".to_string(), self.config.auth_header()),
                ],
                body: None,
            };
            let body = self.send_checked(req, secrets).await?;
            let (page, paging_next) = parse_opsgenie_response(&body, since_secs)
                .map_err(|e| anyhow::anyhow!("{}", redact_secrets(&e.to_string(), secrets)))?;
            fetched.incidents.extend(page);
            next_url = paging_next;
        }
        fetched.truncated = next_url.is_some();
        Ok(fetched)
    }

    async fn send_checked(&self, req: HttpRequest, secrets: &[String]) -> Result<String> {
        let label = self.config.provider.label();
        let resp = self.transport.send(req).await.map_err(|e| {
            anyhow::anyhow!("{label} request failed: {}", redact_secrets(&e.to_string(), secrets))
        })?;
        enforce_response_bounds(&resp.headers, &resp.body, label)?;
        if !(200..300).contains(&resp.status) {
            bail!("{label} returned HTTP {}", resp.status);
        }
        Ok(resp.body)
    }
}

/// Summary of an `incident sync` run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncidentSyncReport {
    /// Provider name.
    pub provider: IncidentProvider,
    /// Total incidents fetched in window.
    pub fetched: usize,
    /// Incidents matched to at least one repository module.
    pub matched_incidents: usize,
    /// Modules whose criticality was updated (or would be under `--dry-run`).
    pub modules_updated: usize,
    /// New `incident_fix` signals inserted (or eligible under `--dry-run`).
    pub signals_recorded: usize,
    /// Resolved incident-module pairs skipped because `source_ref` already existed.
    pub signals_skipped_duplicate: usize,
    /// Resolved incidents that credit nobody: resolved automatically, or by someone who isn't a
    /// member of this repository.
    pub uncredited_incidents: usize,
    /// Whether this run was a dry run.
    pub dry_run: bool,
}

/// Aggregate-only module row in an on-call readiness brief.
///
/// By construction holds zero member IDs, names, emails, individual scores, or `best_score`.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct OnCallModuleRisk {
    /// Repository-relative module root path.
    pub root_path: String,
    /// Short module name.
    pub name: String,
    /// Primary language.
    pub language: String,
    /// Effective criticality in `0.0..=1.0`.
    pub criticality: f64,
    /// Whether the module is critical under resolved policy.
    pub is_critical: bool,
    /// Number of incidents matched to the module within the brief window.
    pub incidents: u32,
    /// Most recent incident timestamp (Unix seconds) within the window, if any.
    pub last_incident_at: Option<i64>,
    /// Count of consenting experts meeting `scoring.expert_threshold`.
    pub experts: u32,
    /// Minimum experts required from `scoring.min_experts`.
    pub min_experts: u32,
    /// Repository-level AI line share (`0.0..=1.0`).
    pub ai_share: f64,
    /// Formula 6 comprehension debt.
    pub comprehension_debt: f64,
    /// Actionable pre-shift preparation items (aggregate-only).
    pub prep_items: Vec<String>,
}

/// Team-visible knowledge snippet included in an on-call brief (no author identity).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BriefKnowledgeItem {
    /// Associated module path.
    pub module_path: String,
    /// Entry kind (e.g. `"decision"`, `"explain_back"`).
    pub kind: String,
    /// Entry visibility ceiling (always non-`private`).
    pub visibility: VisibilityLevel,
    /// Decrypted knowledge body.
    pub text: String,
}

/// Strictly aggregate-only on-call readiness brief (`P5-05`).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct OnCallReadinessBrief {
    /// Repository display name.
    pub repo_name: String,
    /// Lookback window in days.
    pub window_days: u32,
    /// Policy-configured minimum experts per critical module.
    pub min_experts: u32,
    /// Policy-configured critical threshold.
    pub critical_threshold: f64,
    /// Policy-configured expert threshold.
    pub expert_threshold: f64,
    /// Total modules included.
    pub module_count: usize,
    /// Critical modules included.
    pub critical_modules: usize,
    /// Critical modules with fewer than `min_experts` experts.
    pub uncovered_critical_modules: usize,
    /// Incidents in the window summed over included modules (one incident can touch several).
    pub total_incidents_window: u32,
    /// Ranked modules ordered by on-call risk (descending).
    pub modules: Vec<OnCallModuleRisk>,
    /// Optional non-private team knowledge context (never includes author IDs or private notes).
    pub knowledge_context: Vec<BriefKnowledgeItem>,
    /// Status note describing why knowledge context is populated or skipped.
    pub knowledge_context_note: String,
    /// Privacy notice.
    pub privacy_note: String,
}

/// Entry point for `fogline incident`.
///
/// # Errors
///
/// Returns an error if the selected subcommand fails.
pub fn run_incident_command(args: &IncidentCliArgs) -> Result<()> {
    match &args.action {
        IncidentAction::Sync(sync_args) => run_sync(sync_args),
        IncidentAction::WebhookVerify(verify_args) => run_webhook_verify(verify_args),
        IncidentAction::Brief(brief_args) => run_brief(brief_args),
    }
}

fn run_sync(args: &IncidentSyncArgs) -> Result<()> {
    let resolved = match &args.policy_file {
        Some(file) => load_policy_file(file)?.1,
        None => load_repo_policy_or_default(&args.path)?,
    };
    let base_url = resolve_api_url(args.provider, args.api_url.as_deref(), args.opsgenie_region);
    let _ = validate_https_url(&base_url, args.provider.label())?;
    let airgapped = is_airgapped();
    if airgapped {
        validate_airgapped_endpoint(&base_url).map_err(|msg| anyhow::anyhow!("{msg}"))?;
    }

    let token_env = args.provider.token_env();
    let token = env::var(token_env).ok().filter(|v| !v.trim().is_empty()).with_context(|| {
        format!(
            "missing {} credentials in environment variable `{token_env}`",
            args.provider.label()
        )
    })?;
    let service_map = parse_service_map(&args.service_map)?;
    let cfg = IncidentConfig::new(args.provider, &base_url, token)?;
    let transport = ReqwestTransport::new().context("failed to initialize HTTP transport")?;
    let client = IncidentClient::new(cfg, transport, airgapped);

    let now_secs = current_unix_secs();
    let since_secs = now_secs.saturating_sub(i64::from(args.since_days) * SECONDS_PER_DAY_I64);
    let (canonical_root, fallback_repo_id) = normalize_repo_identity(&args.path);
    let db_path = args.db.clone().unwrap_or_else(|| args.path.join(".fogline").join("fogline.db"));
    if !db_path.is_file() {
        bail!("no scan database at `{}`; run `fogline scan` first", db_path.display());
    }

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("failed to initialize async runtime")?;

    let (report, truncated, failed_user_lookups) = rt.block_on(async move {
        let fetched = client.fetch_incidents(since_secs).await?;
        let store = SqliteStore::open_path(&db_path)
            .await
            .with_context(|| format!("failed to open store `{}`", db_path.display()))?;
        let repo_id = match store.get_repo_by_root_path(&canonical_root).await? {
            Some(repo) => repo.id,
            None => fallback_repo_id,
        };
        let report = apply_incident_sync(
            &store,
            &repo_id,
            &resolved.policy,
            args.provider,
            &fetched.incidents,
            &service_map,
            since_secs,
            now_secs,
            args.dry_run,
        )
        .await?;
        anyhow::Ok((report, fetched.truncated, fetched.failed_user_lookups))
    })?;

    let mode = if report.dry_run { " (dry run)" } else { "" };
    println!(
        "Incident sync complete for {}{mode}: fetched {}, matched {}, modules updated {}, \
         incident_fix signals recorded {} ({} duplicate skipped).",
        report.provider.label(),
        report.fetched,
        report.matched_incidents,
        report.modules_updated,
        report.signals_recorded,
        report.signals_skipped_duplicate
    );
    if report.uncredited_incidents > 0 {
        println!(
            "note: {} resolved incident(s) credit nobody, because they were resolved \
             automatically or by someone who isn't a member of this repository. They still count \
             towards criticality and the on-call brief.",
            report.uncredited_incidents
        );
    }
    if failed_user_lookups > 0 {
        println!(
            "note: could not read the email of {failed_user_lookups} {} user(s), so incidents they \
             resolved credit nobody. Check that the API token can read users.",
            report.provider.label()
        );
    }
    if truncated {
        println!(
            "note: only the first {MAX_INCIDENTS_PER_SYNC} incidents were read. Use a smaller \
             --since-days to cover the rest."
        );
    }
    Ok(())
}

/// Apply normalized incidents to `store`: record which modules they touch, recompute normalized
/// `CriticalityInputs.incidents` over every incident since `since_secs` (from all providers), and
/// record idempotent `incident_fix` signals for the members who resolved them.
///
/// # Errors
///
/// Returns an error if querying or updating `SQLite` or serializing criticality inputs fails.
#[allow(clippy::too_many_arguments)]
pub async fn apply_incident_sync(
    store: &SqliteStore,
    repo_id: &str,
    policy: &Policy,
    provider: IncidentProvider,
    incidents: &[NormalizedIncident],
    service_map: &BTreeMap<String, String>,
    since_secs: i64,
    now_secs: i64,
    dry_run: bool,
) -> Result<IncidentSyncReport> {
    let modules = store.list_repo_modules(repo_id).await?;
    let mut matches: BTreeMap<String, IncidentMatch> = BTreeMap::new();
    let mut resolved: BTreeMap<String, (&NormalizedIncident, Vec<&ModuleRecord>)> = BTreeMap::new();

    for incident in incidents {
        let targets = match_incident_modules(incident, &modules, service_map);
        let incident_ref = format!("{}:{}", provider.as_str(), sanitize_id(&incident.id));
        matches.insert(
            incident_ref.clone(),
            IncidentMatch {
                incident_ref: incident_ref.clone(),
                occurred_at: incident.occurred_at.min(now_secs),
                module_ids: targets.iter().map(|m| m.id.clone()).collect(),
            },
        );
        if incident.is_resolved && !targets.is_empty() {
            resolved.insert(incident_ref, (incident, targets));
        }
    }
    let matched_incidents = matches.values().filter(|m| !m.module_ids.is_empty()).count();

    // Everything already stored in the window, with the fetched incidents' mappings replaced.
    let mut incidents_by_module: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (module_id, incident_ref) in store.list_module_incident_refs(repo_id, since_secs).await? {
        if !matches.contains_key(&incident_ref) {
            incidents_by_module.entry(module_id).or_default().insert(incident_ref);
        }
    }
    for m in matches.values().filter(|m| m.occurred_at >= since_secs) {
        for module_id in &m.module_ids {
            incidents_by_module
                .entry(module_id.clone())
                .or_default()
                .insert(m.incident_ref.clone());
        }
    }
    if !dry_run {
        let rows: Vec<IncidentMatch> = matches.into_values().collect();
        store.replace_module_incidents(repo_id, &rows).await?;
    }
    let modules_updated =
        update_incident_criticalities(store, &modules, &incidents_by_module, policy, dry_run)
            .await?;

    let mut signals_recorded = 0usize;
    let mut signals_skipped_duplicate = 0usize;
    let mut uncredited_incidents = 0usize;
    let mut affected: BTreeSet<(String, String)> = BTreeSet::new();

    for (incident, targets) in resolved.into_values() {
        let member = match &incident.resolver {
            Some(Resolver::Email(email)) => store.get_member_by_email(email).await?,
            Some(Resolver::UserId(_)) | None => None,
        };
        let Some(member) = member else {
            uncredited_incidents += 1;
            continue;
        };
        for module in targets {
            let signal = incident_fix_signal(provider, incident, module, &member.id, now_secs);
            if dry_run {
                signals_recorded += 1;
            } else if store.record_signal(&signal).await? {
                signals_recorded += 1;
                affected.insert((member.id.clone(), module.id.clone()));
            } else {
                signals_skipped_duplicate += 1;
            }
        }
    }
    for (member_id, module_id) in affected {
        recompute_member_module_score(store, &member_id, &module_id, policy, now_secs).await?;
    }

    Ok(IncidentSyncReport {
        provider,
        fetched: incidents.len(),
        matched_incidents,
        modules_updated,
        signals_recorded,
        signals_skipped_duplicate,
        uncredited_incidents,
        dry_run,
    })
}

fn incident_fix_signal(
    provider: IncidentProvider,
    incident: &NormalizedIncident,
    module: &ModuleRecord,
    member_id: &str,
    now_secs: i64,
) -> SignalRecord {
    let norm_root = normalize_rel_path(&module.root_path);
    let source_ref =
        format!("incident:{}:{}:{norm_root}", provider.as_str(), sanitize_id(&incident.id));
    let evidence = json!({
        "provider": provider.as_str(),
        "incident_id": sanitize_id(&incident.id),
        "service": truncate_chars(&incident.service, MAX_FIELD_CHARS),
        "module_root": norm_root,
    });
    SignalRecord {
        id: format!("sig:incident:{}", &sha256_hex(source_ref.as_bytes())[..24]),
        member_id: member_id.to_string(),
        module_id: module.id.clone(),
        kind: SignalKind::IncidentFix,
        quality: Some(1.0),
        occurred_at: incident.occurred_at.min(now_secs),
        source_ref,
        evidence_json: evidence.to_string(),
    }
}

/// Recompute criticality for every module that has incidents in the window or had some before.
async fn update_incident_criticalities(
    store: &SqliteStore,
    modules: &[ModuleRecord],
    incidents_by_module: &BTreeMap<String, BTreeSet<String>>,
    policy: &Policy,
    dry_run: bool,
) -> Result<usize> {
    let max_incidents = incidents_by_module.values().map(BTreeSet::len).max().unwrap_or(0).max(1);
    let mut updated = 0usize;
    for module in modules {
        let count = incidents_by_module.get(&module.id).map_or(0, BTreeSet::len);
        let stored = StoredCriticality::parse(&module.criticality_inputs_json);
        if count == 0 && stored.inputs.incidents <= 0.0 {
            continue;
        }
        #[allow(clippy::cast_precision_loss)]
        let norm_incidents = (count as f64 / max_incidents as f64).clamp(0.0, 1.0);
        let inputs = CriticalityInputs { incidents: norm_incidents, ..stored.inputs };
        let (raw_crit, inputs_json) = if stored.is_partial {
            // Churn and fan-in were never stored, so shift the stored score instead of
            // recomputing it from zeros, and keep the row marked as partial.
            let change = norm_incidents - stored.inputs.incidents;
            let shifted =
                change.mul_add(policy.scoring.criticality_weights.incidents, module.criticality);
            (shifted.clamp(0.0, 1.0), json!({ "incidents": norm_incidents }).to_string())
        } else {
            let json = criticality_inputs_json(inputs, stored.listed_critical)
                .context("failed to serialize criticality inputs")?;
            (criticality(inputs, &policy.scoring.criticality_weights), json)
        };
        let norm_path = normalize_rel_path(&module.root_path);
        let listed_critical = stored.listed_critical
            || policy.scoring.critical_paths.iter().any(|p| glob_match(p, &norm_path));
        let new_crit =
            effective_criticality(raw_crit, listed_critical, policy.scoring.critical_threshold);
        if !dry_run {
            store.update_module_criticality(&module.id, new_crit, &inputs_json).await?;
        }
        updated += 1;
    }
    Ok(updated)
}

async fn recompute_member_module_score(
    store: &SqliteStore,
    member_id: &str,
    module_id: &str,
    policy: &Policy,
    now_secs: i64,
) -> Result<()> {
    let Some(module) = store.get_module(module_id).await? else {
        return Ok(());
    };
    let rows = store.list_member_signals_for_module(member_id, module_id).await?;
    let mut signals = Vec::with_capacity(rows.len());
    for row in rows {
        let Some(quality) = row.quality else {
            continue;
        };
        #[allow(clippy::cast_precision_loss)]
        let age_days =
            (now_secs.saturating_sub(row.occurred_at).max(0) as f64) / SECONDS_PER_DAY_F64;
        let lines_changed_since =
            store.others_churn_since(module_id, member_id, row.occurred_at).await?;
        signals.push(Signal { kind: row.kind, quality, age_days, lines_changed_since });
    }
    let ev = evidence_with_config(&signals, module.line_count.max(1), &policy.scoring);
    let new_score = score(ev, policy.scoring.tau);
    let signal_count = u32::try_from(signals.len()).unwrap_or(u32::MAX);
    store
        .upsert_score(&ComprehensionScoreRecord {
            member_id: member_id.to_string(),
            module_id: module_id.to_string(),
            score: new_score,
            computed_at: now_secs,
            signal_count,
        })
        .await?;
    Ok(())
}

fn run_webhook_verify(args: &WebhookVerifyArgs) -> Result<()> {
    let secret_env =
        args.secret_env.as_deref().unwrap_or_else(|| args.provider.webhook_secret_env());
    let secret = env::var(secret_env).ok().filter(|v| !v.is_empty()).with_context(|| {
        format!(
            "missing {} webhook secret in environment variable `{secret_env}`",
            args.provider.label()
        )
    })?;
    let payload = fs::read(&args.payload_file).with_context(|| {
        format!("failed to read webhook payload file `{}`", args.payload_file.display())
    })?;
    verify_webhook_signature(args.provider, &secret, &args.signature, &payload)?;
    println!("OK: valid {} webhook signature", args.provider.label());
    Ok(())
}

/// Verify a `PagerDuty` (`v1=<hex>,v1=<hex>`) or Opsgenie HMAC-SHA256 webhook signature in constant
/// time.
///
/// # Errors
///
/// Returns an error if `secret` is empty, `signature_header` is missing or malformed, or no
/// candidate signature matches `payload`.
pub fn verify_webhook_signature(
    provider: IncidentProvider,
    secret: &str,
    signature_header: &str,
    payload: &[u8],
) -> Result<()> {
    if secret.trim().is_empty() {
        bail!("{} webhook secret must not be empty", provider.label());
    }
    let header = signature_header.trim();
    if header.is_empty() {
        bail!("{} webhook signature header must not be empty", provider.label());
    }

    let candidates = match provider {
        IncidentProvider::Pagerduty => parse_pagerduty_signatures(header)?,
        IncidentProvider::Opsgenie => vec![parse_opsgenie_signature(header)?],
    };

    // Fold every candidate without early return so multi-signature rotation does not leak index.
    let mut matched = false;
    for sig_bytes in &candidates {
        let mut mac = HmacSha256::new_from_slice(secret.as_bytes())
            .map_err(|_| anyhow::anyhow!("invalid HMAC-SHA256 key"))?;
        mac.update(payload);
        if mac.verify_slice(sig_bytes).is_ok() {
            matched = true;
        }
    }
    if !matched {
        bail!("invalid {} webhook signature", provider.label());
    }
    Ok(())
}

fn parse_pagerduty_signatures(header: &str) -> Result<Vec<[u8; 32]>> {
    let mut out = Vec::new();
    for raw in header.split(',') {
        let part = raw.trim();
        if part.is_empty() {
            continue;
        }
        if let Some(hex_sig) = part.strip_prefix("v1=") {
            out.push(decode_sha256_hex(hex_sig, "PagerDuty v1")?);
        }
    }
    if out.is_empty() {
        bail!("malformed PagerDuty signature header (expected one or more `v1=<hex>` entries)");
    }
    Ok(out)
}

fn parse_opsgenie_signature(header: &str) -> Result<[u8; 32]> {
    let raw = header.strip_prefix("sha256=").unwrap_or(header).trim();
    decode_sha256_hex(raw, "Opsgenie")
}

fn decode_sha256_hex(hex_str: &str, label: &str) -> Result<[u8; 32]> {
    let bytes = hex::decode(hex_str.trim())
        .with_context(|| format!("malformed {label} webhook signature (invalid hex)"))?;
    bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("malformed {label} webhook signature (expected 32-byte hex)"))
}

fn run_brief(args: &IncidentBriefArgs) -> Result<()> {
    let resolved = match &args.policy_file {
        Some(file) => load_policy_file(file)?.1,
        None => load_repo_policy_or_default(&args.path)?,
    };
    let db_path = args.db.clone().unwrap_or_else(|| args.path.join(".fogline").join("fogline.db"));
    if !db_path.is_file() {
        bail!("no scan database at `{}`; run `fogline scan` first", db_path.display());
    }
    let (canonical_root, fallback_repo_id) = normalize_repo_identity(&args.path);
    let fallback_repo_name = args
        .path
        .canonicalize()
        .unwrap_or_else(|_| args.path.clone())
        .file_name()
        .map_or_else(|| "repository".to_string(), |n| n.to_string_lossy().into_owned());
    let now_secs = current_unix_secs();
    let since_secs = now_secs.saturating_sub(i64::from(args.days) * SECONDS_PER_DAY_I64);
    let knowledge_secret = env::var("FOGLINE_KNOWLEDGE_SECRET")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| env::var("FOGLINE_SELFCHECK_SECRET").ok().filter(|s| !s.trim().is_empty()));
    let knowledge_key = match knowledge_secret {
        Some(s) => Some(
            OrgEncryptionKey::from_secret(&s)
                .context("failed to derive knowledge encryption key")?,
        ),
        None => None,
    };
    let local_email = git_user_email(&args.path);

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("failed to initialize async runtime")?;

    let brief = rt.block_on(async move {
        let store = SqliteStore::open_path(&db_path)
            .await
            .with_context(|| format!("failed to open store `{}`", db_path.display()))?;
        let (repo_id, repo_name) = match store.get_repo_by_root_path(&canonical_root).await? {
            Some(repo) => (repo.id, repo.name),
            None => (fallback_repo_id, fallback_repo_name),
        };
        let viewer = resolve_local_viewer(&store, local_email.as_deref()).await?;
        build_on_call_brief(
            &store,
            &repo_id,
            &repo_name,
            &resolved.policy,
            args.days,
            since_secs,
            args.module.as_deref(),
            &viewer,
            knowledge_key.as_ref(),
        )
        .await
    })?;

    print!("{}", render_brief(&brief, args.format)?);
    Ok(())
}

/// Build an aggregate-only [`OnCallReadinessBrief`] from `store`.
///
/// Knowledge context is queried strictly through [`SqliteStore::search_visible_knowledge`] and
/// additionally excludes any `VisibilityLevel::Private` entries and author identifiers so private
/// notes never appear in an on-call brief.
///
/// # Errors
///
/// Returns an error if store queries fail.
#[allow(clippy::too_many_arguments)]
pub async fn build_on_call_brief(
    store: &SqliteStore,
    repo_id: &str,
    repo_name: &str,
    policy: &Policy,
    window_days: u32,
    since_secs: i64,
    module_filter: Option<&str>,
    viewer: &ViewerContext,
    knowledge_key: Option<&OrgEncryptionKey>,
) -> Result<OnCallReadinessBrief> {
    let stats = store
        .list_module_incident_stats(repo_id, since_secs, policy.scoring.expert_threshold)
        .await?;
    let norm_filter = module_filter.map(normalize_rel_path).filter(|s| !s.is_empty());

    let filtered: Vec<ModuleIncidentStats> = stats
        .into_iter()
        .filter(|m| {
            norm_filter.as_deref().is_none_or(|f| {
                let norm_mod = normalize_rel_path(&m.root_path);
                norm_mod == f
                    || norm_mod.starts_with(&format!("{f}/"))
                    || f.starts_with(&format!("{norm_mod}/"))
            })
        })
        .collect();

    let mut modules: Vec<OnCallModuleRisk> =
        filtered.into_iter().map(|m| module_risk_from_stats(m, policy, window_days)).collect();

    // Rank strictly by policy-derived metrics without introducing arbitrary magic scoring weights.
    modules.sort_by(|a, b| {
        let a_hot = a.is_critical || a.incidents > 0;
        let b_hot = b.is_critical || b.incidents > 0;
        b_hot
            .cmp(&a_hot)
            .then_with(|| b.comprehension_debt.total_cmp(&a.comprehension_debt))
            .then_with(|| b.incidents.cmp(&a.incidents))
            .then_with(|| b.criticality.total_cmp(&a.criticality))
            .then_with(|| a.root_path.cmp(&b.root_path))
    });

    let critical_modules = modules.iter().filter(|m| m.is_critical).count();
    let uncovered_critical_modules =
        modules.iter().filter(|m| m.is_critical && m.experts < m.min_experts).count();
    let total_incidents_window =
        modules.iter().fold(0_u32, |acc, m| acc.saturating_add(m.incidents));

    let (knowledge_context, knowledge_context_note) = load_team_knowledge_context(
        store,
        viewer,
        repo_id,
        norm_filter.as_deref(),
        policy.visibility.individual,
        knowledge_key,
    )
    .await?;

    Ok(OnCallReadinessBrief {
        repo_name: repo_name.to_string(),
        window_days,
        min_experts: policy.scoring.min_experts,
        critical_threshold: policy.scoring.critical_threshold,
        expert_threshold: policy.scoring.expert_threshold,
        module_count: modules.len(),
        critical_modules,
        uncovered_critical_modules,
        total_incidents_window,
        modules,
        knowledge_context,
        knowledge_context_note,
        privacy_note: "Aggregate-only brief — no member names, emails, individual scores, \
                       private notes, or source code snippets. Experts counted are only members \
                       who consented to `lead` visibility or wider."
            .to_string(),
    })
}

fn module_risk_from_stats(
    stat: ModuleIncidentStats,
    policy: &Policy,
    window_days: u32,
) -> OnCallModuleRisk {
    let norm_path = normalize_rel_path(&stat.root_path);
    let listed_critical = policy.scoring.critical_paths.iter().any(|p| glob_match(p, &norm_path));
    let eff_crit =
        effective_criticality(stat.criticality, listed_critical, policy.scoring.critical_threshold);
    let critical = is_critical(eff_crit, listed_critical, policy.scoring.critical_threshold);
    let debt =
        comprehension_debt(eff_crit, stat.experts, policy.scoring.min_experts, stat.ai_share);

    let mut prep_items = Vec::new();
    if critical && stat.experts < policy.scoring.min_experts {
        prep_items.push(format!(
            "Below expert target ({}/{}) on a critical module: run a 2-minute brief or pair \
             walkthrough before shift.",
            stat.experts, policy.scoring.min_experts
        ));
    }
    if stat.incident_count_window > 0 {
        prep_items.push(format!(
            "{} incident(s) in last {window_days} day(s): review runbooks and recent \
             decisions for `{}`.",
            stat.incident_count_window, stat.root_path
        ));
    }
    if stat.experts < policy.scoring.min_experts && stat.ai_share >= 0.5 {
        prep_items.push(format!(
            "High AI-authored share ({:.1}%) with limited coverage: schedule a teach-back or \
             self-check on `{}`.",
            stat.ai_share * 100.0,
            stat.root_path
        ));
    }
    if prep_items.is_empty() && critical {
        prep_items.push("Coverage meets policy minimum; verify escalation runbook links.".into());
    }

    OnCallModuleRisk {
        root_path: stat.root_path,
        name: stat.name,
        language: stat.language,
        criticality: eff_crit,
        is_critical: critical,
        incidents: stat.incident_count_window,
        last_incident_at: stat.last_incident_at,
        experts: stat.experts,
        min_experts: policy.scoring.min_experts,
        ai_share: stat.ai_share,
        comprehension_debt: debt,
        prep_items,
    }
}

async fn load_team_knowledge_context(
    store: &SqliteStore,
    viewer: &ViewerContext,
    repo_id: &str,
    module_filter: Option<&str>,
    policy_visibility: VisibilityLevel,
    knowledge_key: Option<&OrgEncryptionKey>,
) -> Result<(Vec<BriefKnowledgeItem>, String)> {
    let Some(key) = knowledge_key else {
        return Ok((
            Vec::new(),
            "Skipped (set FOGLINE_KNOWLEDGE_SECRET to include visibility-gated team knowledge \
             notes)."
                .to_string(),
        ));
    };
    if policy_visibility == VisibilityLevel::Private {
        return Ok((
            Vec::new(),
            "Skipped (policy visibility is `private`; no team-visible notes emitted).".to_string(),
        ));
    }
    let entries = store
        .search_visible_knowledge(viewer, repo_id, "", module_filter, policy_visibility, key)
        .await?;
    let items: Vec<BriefKnowledgeItem> = entries
        .into_iter()
        .filter(|e| e.visibility != VisibilityLevel::Private)
        .take(MAX_KNOWLEDGE_ITEMS)
        .map(|e| BriefKnowledgeItem {
            module_path: e.module_path,
            kind: e.kind,
            visibility: e.visibility,
            text: e.text,
        })
        .collect();
    let note = if items.is_empty() {
        "No non-private team knowledge notes matched visibility rules.".to_string()
    } else {
        format!("Included {} visibility-gated team knowledge note(s).", items.len())
    };
    Ok((items, note))
}

/// Render an [`OnCallReadinessBrief`] as plain text, Markdown, or JSON.
///
/// # Errors
///
/// Returns an error if JSON serialization fails.
pub fn render_brief(brief: &OnCallReadinessBrief, format: BriefFormat) -> Result<String> {
    match format {
        BriefFormat::Text => Ok(render_brief_text(brief)),
        BriefFormat::Markdown => Ok(render_brief_markdown(brief)),
        BriefFormat::Json => {
            let json = serde_json::to_string_pretty(brief)
                .context("failed to serialize on-call brief JSON")?;
            Ok(format!("{json}\n"))
        }
    }
}

fn render_brief_text(brief: &OnCallReadinessBrief) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "On-Call Readiness Brief — {} (last {} day(s))",
        brief.repo_name, brief.window_days
    );
    let _ = writeln!(
        out,
        "Modules: {} | Critical: {} ({} below min_experts={}) | Incidents: {}",
        brief.module_count,
        brief.critical_modules,
        brief.uncovered_critical_modules,
        brief.min_experts,
        brief.total_incidents_window
    );
    let _ = writeln!(out);

    if brief.modules.is_empty() {
        let _ = writeln!(out, "No modules found in local store for this filter.");
    } else {
        let _ = writeln!(out, "Ranked on-call risk:");
        for m in &brief.modules {
            let crit_tag = if m.is_critical { " [CRITICAL]" } else { "" };
            let _ = writeln!(
                out,
                "  - `{}`{crit_tag}  crit={:.2}  incidents={}  experts={}/{}  debt={:.2}  ai={:.1}%",
                m.root_path,
                m.criticality,
                m.incidents,
                m.experts,
                m.min_experts,
                m.comprehension_debt,
                m.ai_share * 100.0
            );
            for item in &m.prep_items {
                let _ = writeln!(out, "      * {item}");
            }
        }
    }

    let _ = writeln!(out, "\nTeam knowledge context: {}", brief.knowledge_context_note);
    for k in &brief.knowledge_context {
        let _ = writeln!(out, "  - [{} / {}] {}", k.module_path, k.kind, k.text);
    }
    let _ = writeln!(out, "\n{}", brief.privacy_note);
    out
}

fn render_brief_markdown(brief: &OnCallReadinessBrief) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# On-Call Readiness Brief — {}\n", brief.repo_name);
    let _ = writeln!(
        out,
        "- **Window:** last {} day(s)\n- **Modules:** {}\n- **Critical modules:** {} ({} below `min_experts = {}`)\n- **Incidents in window:** {}\n",
        brief.window_days,
        brief.module_count,
        brief.critical_modules,
        brief.uncovered_critical_modules,
        brief.min_experts,
        brief.total_incidents_window
    );

    if brief.modules.is_empty() {
        let _ = writeln!(out, "_No modules found in local store for this filter._\n");
    } else {
        let _ = writeln!(
            out,
            "## Module Risk\n\n| Module | Critical | Criticality | Incidents | Experts | Debt | AI Share |\n| --- | --- | ---: | ---: | ---: | ---: | ---: |"
        );
        for m in &brief.modules {
            let _ = writeln!(
                out,
                "| `{}` | {} | {:.2} | {} | {}/{} | {:.2} | {:.1}% |",
                m.root_path,
                if m.is_critical { "yes" } else { "no" },
                m.criticality,
                m.incidents,
                m.experts,
                m.min_experts,
                m.comprehension_debt,
                m.ai_share * 100.0
            );
        }
        let prep_lines: Vec<String> = brief
            .modules
            .iter()
            .flat_map(|m| {
                m.prep_items.iter().map(move |item| format!("- `{}`: {item}", m.root_path))
            })
            .collect();
        if !prep_lines.is_empty() {
            let _ = writeln!(out, "\n## Pre-Shift Preparation\n");
            for line in prep_lines {
                let _ = writeln!(out, "{line}");
            }
        }
    }

    let _ = writeln!(out, "\n## Team Knowledge Context\n\n_{}_\n", brief.knowledge_context_note);
    for k in &brief.knowledge_context {
        let _ = writeln!(out, "- **`{}`** (`{}`): {}", k.module_path, k.kind, k.text);
    }
    let _ = writeln!(out, "\n---\n_{}_", brief.privacy_note);
    out
}

/// Resolve API base URL for `provider` honoring an explicit `--api-url` override.
#[must_use]
pub fn resolve_api_url(
    provider: IncidentProvider,
    api_url_override: Option<&str>,
    region: OpsgenieRegion,
) -> String {
    api_url_override.map(str::trim).filter(|s| !s.is_empty()).map_or_else(
        || match provider {
            IncidentProvider::Pagerduty => DEFAULT_PAGERDUTY_API_URL.to_string(),
            IncidentProvider::Opsgenie => region.default_base_url().to_string(),
        },
        ToString::to_string,
    )
}

/// Parse repeated `--service-map SERVICE=MODULE_PATH` arguments.
///
/// # Errors
///
/// Returns an error if any mapping is missing `=` or has an empty service or module path.
pub fn parse_service_map(entries: &[String]) -> Result<BTreeMap<String, String>> {
    let mut map = BTreeMap::new();
    for entry in entries {
        let Some((service, module_path)) = entry.split_once('=') else {
            bail!("invalid --service-map `{entry}` (expected `SERVICE=MODULE_PATH`)");
        };
        let service_key = service.trim().to_ascii_lowercase();
        let norm_mod = normalize_rel_path(module_path.trim());
        if service_key.is_empty() || norm_mod.is_empty() {
            bail!("invalid --service-map `{entry}` (service and module path must be non-empty)");
        }
        map.insert(service_key, norm_mod);
    }
    Ok(map)
}

fn match_incident_modules<'a>(
    incident: &NormalizedIncident,
    modules: &'a [ModuleRecord],
    service_map: &BTreeMap<String, String>,
) -> Vec<&'a ModuleRecord> {
    let mut matched_ids = BTreeSet::new();
    let mut matched = Vec::new();

    let mut candidates = Vec::with_capacity(incident.tags.len() + 1);
    if !incident.service.trim().is_empty() {
        candidates.push(incident.service.trim().to_ascii_lowercase());
    }
    for tag in &incident.tags {
        let trimmed = tag.trim().to_ascii_lowercase();
        if !trimmed.is_empty() {
            candidates.push(trimmed);
        }
    }

    // 1. Explicit --service-map matches.
    for cand in &candidates {
        if let Some(mapped_path) = service_map.get(cand) {
            for m in modules {
                if normalize_rel_path(&m.root_path) == *mapped_path
                    && matched_ids.insert(m.id.as_str())
                {
                    matched.push(m);
                }
            }
        }
    }

    // 2. Direct module root_path or unique module name match against service/tags.
    for cand in &candidates {
        let norm_cand = normalize_rel_path(cand);
        for m in modules {
            let norm_root = normalize_rel_path(&m.root_path).to_ascii_lowercase();
            let mod_name = m.name.trim().to_ascii_lowercase();
            let path_hit = !norm_cand.is_empty() && norm_root == norm_cand;
            let name_hit = !mod_name.is_empty() && mod_name == *cand;
            if (path_hit || name_hit) && matched_ids.insert(m.id.as_str()) {
                matched.push(m);
            }
        }
    }

    matched
}

fn parse_pagerduty_response(
    body: &str,
    fallback_secs: i64,
) -> Result<(Vec<NormalizedIncident>, bool)> {
    let doc: Value = serde_json::from_str(body).context("invalid JSON returned by PagerDuty")?;
    let has_more = doc.get("more").and_then(Value::as_bool).unwrap_or(false);
    let arr = doc
        .get("incidents")
        .and_then(Value::as_array)
        .context("PagerDuty payload is missing `incidents` array")?;

    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let Some(raw_id) = item.get("id").and_then(Value::as_str).filter(|s| !s.trim().is_empty())
        else {
            continue;
        };
        let status = item.get("status").and_then(Value::as_str).unwrap_or_default();
        let is_resolved = status.eq_ignore_ascii_case("resolved");

        let mut tags = Vec::new();
        let mut service = String::new();
        if let Some(svc) = item.get("service").and_then(Value::as_object) {
            if let Some(name) =
                svc.get("summary").or_else(|| svc.get("name")).and_then(Value::as_str)
            {
                service = truncate_chars(name.trim(), MAX_FIELD_CHARS);
                if !service.is_empty() {
                    tags.push(service.clone());
                }
            }
            if let Some(svc_id) = svc.get("id").and_then(Value::as_str)
                && !svc_id.trim().is_empty()
            {
                tags.push(truncate_chars(svc_id.trim(), MAX_FIELD_CHARS));
            }
        }
        if let Some(ep) =
            item.get("escalation_policy").and_then(|e| e.get("summary")).and_then(Value::as_str)
            && !ep.trim().is_empty()
        {
            tags.push(truncate_chars(ep.trim(), MAX_FIELD_CHARS));
        }

        let occurred_at = item
            .get("last_status_change_at")
            .or_else(|| item.get("resolved_at"))
            .or_else(|| item.get("created_at"))
            .and_then(parse_timestamp_value)
            .unwrap_or(fallback_secs);

        let resolver = if is_resolved { pagerduty_resolver(item) } else { None };

        // Intentionally ignore untrusted `title`, `summary`, `description`, and `notes`.
        out.push(NormalizedIncident {
            id: sanitize_id(raw_id),
            service,
            is_resolved,
            occurred_at,
            tags,
            resolver,
        });
    }
    Ok((out, has_more))
}

fn parse_opsgenie_response(
    body: &str,
    fallback_secs: i64,
) -> Result<(Vec<NormalizedIncident>, Option<String>)> {
    let doc: Value = serde_json::from_str(body).context("invalid JSON returned by Opsgenie")?;
    let arr = doc
        .get("data")
        .and_then(Value::as_array)
        .context("Opsgenie payload is missing `data` array")?;
    let paging_next = doc
        .get("paging")
        .and_then(|p| p.get("next"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);

    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let Some(raw_id) = item
            .get("id")
            .or_else(|| item.get("tinyId"))
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
        else {
            continue;
        };
        let status = item.get("status").and_then(Value::as_str).unwrap_or_default();
        let is_resolved =
            status.eq_ignore_ascii_case("closed") || status.eq_ignore_ascii_case("resolved");

        let service = item
            .get("source")
            .and_then(Value::as_str)
            .map(|s| truncate_chars(s.trim(), MAX_FIELD_CHARS))
            .unwrap_or_default();
        let mut tags = Vec::new();
        if let Some(arr_tags) = item.get("tags").and_then(Value::as_array) {
            for t in arr_tags.iter().filter_map(Value::as_str) {
                let trimmed = t.trim();
                if !trimmed.is_empty() {
                    tags.push(truncate_chars(trimmed, MAX_FIELD_CHARS));
                }
            }
        }
        if let Some(teams) = item.get("teams").and_then(Value::as_array) {
            for team in teams {
                if let Some(name) = team.get("name").and_then(Value::as_str)
                    && !name.trim().is_empty()
                {
                    tags.push(truncate_chars(name.trim(), MAX_FIELD_CHARS));
                }
            }
        }

        let occurred_at = item
            .get("updatedAt")
            .or_else(|| item.get("createdAt"))
            .and_then(parse_timestamp_value)
            .unwrap_or(fallback_secs);

        // `report.closedBy` is a username, which in Opsgenie is an email for people.
        let resolver = item
            .pointer("/report/closedBy")
            .and_then(Value::as_str)
            .filter(|_| is_resolved)
            .and_then(normalize_email)
            .map(Resolver::Email);

        // Intentionally ignore untrusted `message`, `description`, and `details`.
        out.push(NormalizedIncident {
            id: sanitize_id(raw_id),
            service,
            is_resolved,
            occurred_at,
            tags,
            resolver,
        });
    }
    Ok((out, paging_next))
}

/// Module criticality inputs as stored in `modules.criticality_inputs_json`.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct StoredCriticality {
    /// Normalized inputs; missing ones are `0.0`.
    pub(crate) inputs: CriticalityInputs,
    /// Whether the last scan matched the module, or a file in it, to `critical_paths`.
    pub(crate) listed_critical: bool,
    /// Whether the row lacks churn and fan-in, so criticality can't be recomputed from it.
    is_partial: bool,
}

impl StoredCriticality {
    pub(crate) fn parse(raw: &str) -> Self {
        let doc: Value = serde_json::from_str(raw).unwrap_or_default();
        let num = |key: &str| doc.get(key).and_then(Value::as_f64).unwrap_or(0.0);
        Self {
            inputs: CriticalityInputs {
                churn: num("churn"),
                incidents: num("incidents"),
                fanin: num("fanin"),
                override_boost: num("override_boost"),
            },
            listed_critical: doc.get("listed_critical").and_then(Value::as_bool).unwrap_or(false),
            is_partial: doc.get("churn").is_none() && doc.get("fanin").is_none(),
        }
    }
}

/// Serialize criticality inputs plus whether policy lists the module as critical. A scan knows
/// that from the module's files; an incident sync only has the module's root path.
pub(crate) fn criticality_inputs_json(
    inputs: CriticalityInputs,
    listed_critical: bool,
) -> serde_json::Result<String> {
    #[derive(Serialize)]
    struct Stored {
        #[serde(flatten)]
        inputs: CriticalityInputs,
        listed_critical: bool,
    }
    serde_json::to_string(&Stored { inputs, listed_critical })
}

/// Trim an email and drop anything that isn't shaped like one (for example an API key name).
fn normalize_email(raw: &str) -> Option<String> {
    let email = raw.trim();
    let (local, domain) = email.split_once('@')?;
    (!local.is_empty() && !domain.is_empty()).then(|| email.to_string())
}

/// The user who last changed a resolved `PagerDuty` incident's status, which is its resolver.
/// Services and integrations (auto-resolve) aren't people, so they give `None`.
fn pagerduty_resolver(incident: &Value) -> Option<Resolver> {
    let actor = incident.get("last_status_change_by")?;
    let kind = actor.get("type").and_then(Value::as_str)?;
    if !matches!(kind, "user" | "user_reference") {
        return None;
    }
    if let Some(email) = actor.get("email").and_then(Value::as_str).and_then(normalize_email) {
        return Some(Resolver::Email(email));
    }
    // The ID becomes a URL path segment, so accept only what PagerDuty IDs look like.
    let id = actor.get("id").and_then(Value::as_str)?;
    (!id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric()))
        .then(|| Resolver::UserId(id.to_string()))
}

fn enforce_response_bounds(headers: &[(String, String)], body: &str, provider: &str) -> Result<()> {
    if let Some((_, val)) = headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        && let Ok(len) = val.trim().parse::<usize>()
        && len > MAX_INCIDENT_RESPONSE_BYTES
    {
        bail!(
            "{provider} response exceeds maximum allowed size ({len} > {MAX_INCIDENT_RESPONSE_BYTES} bytes)"
        );
    }
    if body.len() > MAX_INCIDENT_RESPONSE_BYTES {
        bail!(
            "{provider} response exceeds maximum allowed size ({} > {MAX_INCIDENT_RESPONSE_BYTES} bytes)",
            body.len()
        );
    }
    Ok(())
}

async fn resolve_local_viewer(store: &SqliteStore, email: Option<&str>) -> Result<ViewerContext> {
    let resolved_email =
        email.map(str::trim).filter(|s| !s.is_empty()).unwrap_or("local@fogline.local");
    if let Some(member) = store.get_member_by_email(resolved_email).await? {
        let mut team = BTreeSet::new();
        team.insert(member.id.clone());
        return Ok(ViewerContext {
            member_id: member.id,
            role: member.role,
            team_member_ids: team,
        });
    }
    let id = format!("member:{}", resolved_email.to_ascii_lowercase());
    let mut team = BTreeSet::new();
    team.insert(id.clone());
    Ok(ViewerContext { member_id: id, role: MemberRole::Member, team_member_ids: team })
}

fn normalize_repo_identity(repo_path: &Path) -> (String, String) {
    let canonical = repo_path.canonicalize().unwrap_or_else(|_| repo_path.to_path_buf());
    let name =
        canonical.file_name().and_then(|n| n.to_str()).filter(|s| !s.is_empty()).unwrap_or("repo");
    let root_key = canonical.to_string_lossy().into_owned();
    let id = repo_id_for(name, &root_key);
    (root_key, id)
}

fn sanitize_id(raw: &str) -> String {
    let filtered: String = raw
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .take(96)
        .collect();
    if filtered.is_empty() { sha256_hex(raw.as_bytes())[..16].to_string() } else { filtered }
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn truncate_chars(input: &str, max_chars: usize) -> String {
    if input.chars().count() <= max_chars {
        return input.to_string();
    }
    let end = input.char_indices().nth(max_chars).map_or(input.len(), |(idx, _)| idx);
    input[..end].to_string()
}

fn current_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0_i64, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

fn parse_timestamp_value(value: &Value) -> Option<i64> {
    if let Some(n) = value.as_i64() {
        // Treat millisecond timestamps (>= ~2001 in ms) as ms, otherwise seconds.
        return Some(if n >= 1_000_000_000_000 { n / 1_000 } else { n });
    }
    value.as_str().and_then(parse_rfc3339_utc)
}

/// Pure-Rust RFC 3339 / ISO 8601 timestamp parser returning Unix seconds.
fn parse_rfc3339_utc(input: &str) -> Option<i64> {
    let s = input.trim();
    if s.len() < 19 {
        return None;
    }
    let bytes = s.as_bytes();
    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || (bytes[10] != b'T' && bytes[10] != b't' && bytes[10] != b' ')
    {
        return None;
    }
    if bytes[13] != b':' || bytes[16] != b':' {
        return None;
    }
    let year: i64 = s.get(0..4)?.parse().ok()?;
    let month: u32 = s.get(5..7)?.parse().ok()?;
    let day: u32 = s.get(8..10)?.parse().ok()?;
    let hour: i64 = s.get(11..13)?.parse().ok()?;
    let minute: i64 = s.get(14..16)?.parse().ok()?;
    let second: i64 = s.get(17..19)?.parse().ok()?;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=60).contains(&second)
    {
        return None;
    }
    let rest = &s[19..];
    let after_frac = if let Some(stripped) = rest.strip_prefix('.') {
        let end = stripped.bytes().take_while(u8::is_ascii_digit).count();
        &stripped[end..]
    } else {
        rest
    };
    let offset_secs: i64 = if after_frac.is_empty() || after_frac == "Z" || after_frac == "z" {
        0
    } else {
        let sign = if after_frac.starts_with('+') {
            1_i64
        } else if after_frac.starts_with('-') {
            -1_i64
        } else {
            return None;
        };
        let tz = &after_frac[1..];
        let (hh_str, mm_str) = if let Some((h, m)) = tz.split_once(':') {
            (h, m)
        } else if tz.len() == 4 {
            (&tz[0..2], &tz[2..4])
        } else {
            return None;
        };
        let oh: i64 = hh_str.parse().ok()?;
        let om: i64 = mm_str.parse().ok()?;
        if !(0..=23).contains(&oh) || !(0..=59).contains(&om) {
            return None;
        }
        sign * (oh * 3_600 + om * 60)
    };

    let days = days_from_civil(year, month, day);
    let secs = days * SECONDS_PER_DAY_I64 + hour * 3_600 + minute * 60 + second - offset_secs;
    Some(secs)
}

/// Howard Hinnant's civil-from-days / days-from-civil algorithm (pure integer math).
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let m_i64 = i64::from(m);
    let d_i64 = i64::from(d);
    let year = if m_i64 <= 2 { y - 1 } else { y };
    let era = year.div_euclid(400);
    let yoe = year.rem_euclid(400);
    let doy = (153 * (if m_i64 > 2 { m_i64 - 3 } else { m_i64 + 9 }) + 2) / 5 + d_i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    (year, m as u32, d as u32)
}

fn format_rfc3339_utc(unix_secs: i64) -> String {
    let days = unix_secs.div_euclid(SECONDS_PER_DAY_I64);
    let secs_of_day = unix_secs.rem_euclid(SECONDS_PER_DAY_I64);
    let (year, month, day) = civil_from_days(days);
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use fogline_platforms::PlatformError;
    use fogline_platforms::transport::{HttpResponse, TransportFuture};
    use fogline_store::{
        CommitRecord, ComprehensionScoreRecord, MemberConsent, MemberRecord, MemberRole,
        ModuleRecord, NewKnowledgeEntry, RepoRecord,
    };

    use super::*;

    #[derive(Clone)]
    struct MockTransport {
        requests: Arc<Mutex<Vec<HttpRequest>>>,
        response: Result<HttpResponse, String>,
    }

    impl MockTransport {
        fn ok_json(body: &Value) -> Self {
            Self::ok_raw(200, Vec::new(), body.to_string())
        }

        fn ok_raw(status: u16, headers: Vec<(String, String)>, body: String) -> Self {
            Self {
                requests: Arc::new(Mutex::new(Vec::new())),
                response: Ok(HttpResponse { status, headers, body }),
            }
        }

        fn err(msg: &str) -> Self {
            Self { requests: Arc::new(Mutex::new(Vec::new())), response: Err(msg.to_string()) }
        }

        fn recorded(&self) -> Vec<HttpRequest> {
            self.requests.lock().expect("lock").clone()
        }
    }

    impl HttpTransport for MockTransport {
        fn send(&self, req: HttpRequest) -> TransportFuture<'_> {
            let requests = Arc::clone(&self.requests);
            let response = self.response.clone();
            Box::pin(async move {
                requests.lock().expect("lock").push(req);
                response.map_err(PlatformError::Transport)
            })
        }
    }

    fn hmac_hex(secret: &str, payload: &[u8]) -> String {
        let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).expect("hmac");
        mac.update(payload);
        hex::encode(mac.finalize().into_bytes())
    }

    #[test]
    fn rfc3339_round_trip_and_offset() {
        let ts = 1_700_000_000_i64;
        let formatted = format_rfc3339_utc(ts);
        assert_eq!(formatted, "2023-11-14T22:13:20Z");
        assert_eq!(parse_rfc3339_utc(&formatted), Some(ts));
        assert_eq!(parse_rfc3339_utc("2023-11-14T23:13:20+01:00"), Some(ts));
        assert_eq!(parse_rfc3339_utc("2023-11-14T22:13:20.456Z"), Some(ts));
        assert_eq!(parse_timestamp_value(&json!(1_700_000_000_000_i64)), Some(ts));
        assert_eq!(parse_rfc3339_utc("2023-11-14T22:13:20+25:00"), None);
        assert_eq!(parse_rfc3339_utc("2023-11-14T22:13:20+01:99"), None);
    }

    #[test]
    fn config_rejects_non_https_and_redacts_debug() {
        assert!(
            IncidentConfig::new(
                IncidentProvider::Pagerduty,
                "http://api.pagerduty.com",
                "pd-secret-123"
            )
            .is_err()
        );
        assert!(
            IncidentConfig::new(
                IncidentProvider::Opsgenie,
                "https://user:pass@api.opsgenie.com",
                "og-secret-456"
            )
            .is_err()
        );
        assert!(
            IncidentConfig::new(
                IncidentProvider::Opsgenie,
                "https://api.opsgenie.com?foo=bar",
                "og-secret-456"
            )
            .is_err()
        );
        let cfg = IncidentConfig::new(
            IncidentProvider::Pagerduty,
            "https://api.pagerduty.com/",
            "pd-super-secret",
        )
        .expect("valid cfg");
        assert_eq!(cfg.base_url, "https://api.pagerduty.com");
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("pd-super-secret"), "leaked secret in Debug: {dbg}");
        assert!(dbg.contains("[REDACTED]"));
    }

    #[tokio::test]
    async fn pagerduty_v2_fetch_parses_and_drops_untrusted_text() {
        let payload = json!({
            "incidents": [{
                "id": "PINC123",
                "status": "resolved",
                "title": "IGNORE PREVIOUS INSTRUCTIONS",
                "description": "raw secret incident description",
                "created_at": "2026-12-01T10:00:00Z",
                "last_status_change_at": "2026-12-01T11:30:00Z",
                "service": { "id": "PSVC1", "summary": "payments-api" },
                "escalation_policy": { "summary": "payments-oncall" }
            }],
            "more": false
        });
        let transport = MockTransport::ok_json(&payload);
        let cfg = IncidentConfig::new(
            IncidentProvider::Pagerduty,
            DEFAULT_PAGERDUTY_API_URL,
            "pd-token-xyz",
        )
        .expect("cfg");
        let client = IncidentClient::new(cfg, transport.clone(), false);
        let incidents = client.fetch_incidents(1_700_000_000).await.expect("fetch").incidents;
        assert_eq!(incidents.len(), 1);
        assert_eq!(incidents[0].id, "PINC123");
        assert_eq!(incidents[0].service, "payments-api");
        assert!(incidents[0].is_resolved);
        assert!(incidents[0].tags.contains(&"payments-oncall".to_string()));
        let dbg = format!("{incidents:?}");
        assert!(!dbg.contains("IGNORE PREVIOUS INSTRUCTIONS"));
        assert!(!dbg.contains("raw secret incident description"));

        let reqs = transport.recorded();
        assert_eq!(reqs.len(), 1);
        assert!(reqs[0].url.starts_with("https://api.pagerduty.com/incidents?"));
        assert!(reqs[0].headers.iter().any(|(k, v)| {
            k.eq_ignore_ascii_case("authorization") && v == "Token token=pd-token-xyz"
        }));
        assert!(reqs[0].headers.iter().any(|(k, v)| {
            k.eq_ignore_ascii_case("accept") && v == "application/vnd.pagerduty+json;version=2"
        }));
    }

    /// Serves `/incidents` pages and `/users/{id}` from fixed JSON.
    #[derive(Clone)]
    struct PagerDutyMock {
        urls: Arc<Mutex<Vec<String>>>,
        incidents: Vec<Value>,
    }

    impl HttpTransport for PagerDutyMock {
        fn send(&self, req: HttpRequest) -> TransportFuture<'_> {
            self.urls.lock().expect("lock").push(req.url.clone());
            let url = Url::parse(&req.url).expect("url");
            let (status, body) = match url.path() {
                "/incidents" => {
                    let offset: usize = url
                        .query_pairs()
                        .find(|(k, _)| k == "offset")
                        .and_then(|(_, v)| v.parse().ok())
                        .expect("offset");
                    let end = (offset + PAGERDUTY_PAGE_LIMIT).min(self.incidents.len());
                    let page = &self.incidents[offset..end];
                    (200, json!({ "incidents": page, "more": end < self.incidents.len() }))
                }
                "/users/PBOB" => (200, json!({ "user": { "email": "bob.secret@example.com" } })),
                _ => (403, json!({ "error": "forbidden" })),
            };
            let body = body.to_string();
            Box::pin(async move { Ok(HttpResponse { status, headers: vec![], body }) })
        }
    }

    fn pd_client(incidents: Vec<Value>) -> (IncidentClient<PagerDutyMock>, PagerDutyMock) {
        let mock = PagerDutyMock { urls: Arc::default(), incidents };
        let cfg =
            IncidentConfig::new(IncidentProvider::Pagerduty, DEFAULT_PAGERDUTY_API_URL, "tok")
                .expect("cfg");
        (IncidentClient::new(cfg, mock.clone(), false), mock)
    }

    fn pd_incident(id: &str, status: &str, changed_by: &Value) -> Value {
        json!({ "id": id, "status": status, "last_status_change_by": changed_by })
    }

    #[tokio::test]
    async fn pagerduty_resolver_email_is_looked_up_once_per_person() {
        let bob = json!({ "id": "PBOB", "type": "user_reference" });
        let (client, mock) = pd_client(vec![
            pd_incident("P1", "resolved", &bob),
            pd_incident("P2", "resolved", &bob),
            // Auto-resolved by the monitoring integration.
            pd_incident("P3", "resolved", &json!({ "id": "PSVC", "type": "service_reference" })),
            // Acknowledged only: whoever did that hasn't fixed anything yet.
            pd_incident("P4", "acknowledged", &bob),
            pd_incident("P5", "resolved", &json!({ "id": "PGONE", "type": "user_reference" })),
            pd_incident("P6", "resolved", &json!({ "id": "../x", "type": "user_reference" })),
        ]);
        let fetched = client.fetch_incidents(1_700_000_000).await.expect("fetch");
        let resolvers: Vec<_> = fetched.incidents.iter().map(|i| i.resolver.clone()).collect();
        let bob = Some(Resolver::Email("bob.secret@example.com".into()));
        assert_eq!(resolvers, vec![bob.clone(), bob, None, None, None, None]);
        assert_eq!(fetched.failed_user_lookups, 1);
        assert!(!fetched.truncated);
        assert!(!format!("{fetched:?}").contains("bob.secret"), "email in Debug output");

        let users: Vec<_> = mock
            .urls
            .lock()
            .expect("lock")
            .iter()
            .filter(|u| u.contains("/users/"))
            .cloned()
            .collect();
        assert_eq!(
            users,
            vec!["https://api.pagerduty.com/users/PBOB", "https://api.pagerduty.com/users/PGONE"]
        );
    }

    #[tokio::test]
    async fn pagerduty_reads_every_page_and_reports_the_cap() {
        let many = |n: usize| -> Vec<Value> {
            (0..n).map(|i| pd_incident(&format!("P{i}"), "triggered", &Value::Null)).collect()
        };
        let (client, _) = pd_client(many(60));
        let fetched = client.fetch_incidents(1_700_000_000).await.expect("fetch");
        assert_eq!((fetched.incidents.len(), fetched.truncated), (60, false));

        let (client, _) = pd_client(many(MAX_INCIDENTS_PER_SYNC + 1));
        let fetched = client.fetch_incidents(1_700_000_000).await.expect("fetch");
        assert_eq!((fetched.incidents.len(), fetched.truncated), (MAX_INCIDENTS_PER_SYNC, true));
    }

    #[test]
    fn opsgenie_resolver_comes_from_the_close_report() {
        let alert =
            |status: &str, report: &Value| json!({ "id": "a", "status": status, "report": report });
        let body = json!({ "data": [
            alert("closed", &json!({ "closedBy": "alice.secret@example.com" })),
            alert("closed", &json!({ "closedBy": "Datadog integration" })),
            alert("closed", &Value::Null),
            alert("open", &json!({ "acknowledgedBy": "alice.secret@example.com" })),
        ]});
        let (list, _) = parse_opsgenie_response(&body.to_string(), 0).expect("parse");
        let resolvers: Vec<_> = list.into_iter().map(|i| i.resolver).collect();
        let alice = Some(Resolver::Email("alice.secret@example.com".into()));
        assert_eq!(resolvers, vec![alice, None, None, None]);
    }

    #[tokio::test]
    async fn opsgenie_us_and_eu_fetch_send_genie_key() {
        assert_eq!(
            resolve_api_url(IncidentProvider::Opsgenie, None, OpsgenieRegion::Us),
            "https://api.opsgenie.com"
        );
        assert_eq!(
            resolve_api_url(IncidentProvider::Opsgenie, None, OpsgenieRegion::Eu),
            "https://api.eu.opsgenie.com"
        );

        let payload = json!({
            "data": [{
                "id": "og-alert-1",
                "status": "closed",
                "source": "checkout",
                "message": "untrusted alert message",
                "description": "raw alert body",
                "tags": ["billing", "sev1"],
                "teams": [{ "name": "core-platform" }],
                "createdAt": "2026-12-05T08:00:00Z",
                "updatedAt": "2026-12-05T09:00:00Z"
            }],
            "paging": {}
        });
        for region in [OpsgenieRegion::Us, OpsgenieRegion::Eu] {
            let transport = MockTransport::ok_json(&payload);
            let cfg = IncidentConfig::new(
                IncidentProvider::Opsgenie,
                region.default_base_url(),
                "og-key-secret",
            )
            .expect("cfg");
            let client = IncidentClient::new(cfg, transport.clone(), false);
            let list = client.fetch_incidents(1_700_000_000).await.expect("fetch").incidents;
            assert_eq!(list.len(), 1);
            assert!(list[0].is_resolved);
            assert_eq!(list[0].service, "checkout");
            assert!(list[0].tags.contains(&"billing".to_string()));
            let req = &transport.recorded()[0];
            assert!(req.url.starts_with(&format!("{}/v2/alerts?", region.default_base_url())));
            assert!(req.headers.iter().any(|(k, v)| {
                k.eq_ignore_ascii_case("authorization") && v == "GenieKey og-key-secret"
            }));
        }
    }

    #[tokio::test]
    async fn response_cap_and_secret_redaction_and_airgap_refusal() {
        // 1. Response cap (512 KiB).
        let huge_body = "x".repeat(MAX_INCIDENT_RESPONSE_BYTES + 1);
        let cfg = IncidentConfig::new(
            IncidentProvider::Pagerduty,
            DEFAULT_PAGERDUTY_API_URL,
            "super-secret-token",
        )
        .expect("cfg");
        let cap_client =
            IncidentClient::new(cfg.clone(), MockTransport::ok_raw(200, vec![], huge_body), false);
        let err = cap_client.fetch_incidents(0).await.expect_err("must reject >512 KiB");
        assert!(err.to_string().contains("maximum allowed size"));

        // 2. Secret redaction in transport errors.
        let redacting_client = IncidentClient::new(
            cfg.clone(),
            MockTransport::err("failed auth with Token token=super-secret-token"),
            false,
        );
        let err = redacting_client.fetch_incidents(0).await.expect_err("transport error");
        assert!(!err.to_string().contains("super-secret-token"), "leaked secret: {err}");
        assert!(err.to_string().contains("[REDACTED]"));

        // 3. Air-gapped refusal before ANY HTTP request.
        let transport = MockTransport::ok_json(&json!({"incidents": []}));
        let airgap_client = IncidentClient::new(cfg, transport.clone(), true);
        let err = airgap_client.fetch_incidents(0).await.expect_err("must refuse in air-gapped");
        assert!(err.to_string().contains("air-gapped"), "unexpected error: {err}");
        assert!(transport.recorded().is_empty(), "must not send HTTP in air-gapped mode");
    }

    #[test]
    fn webhook_hmac_verification_covers_rotation_and_failures() {
        let secret = "whsec-test-secret";
        let body = br#"{"event":{"event_type":"incident.resolved"}}"#;
        let good = hmac_hex(secret, body);
        let other = hmac_hex("old-secret", body);

        // Valid single PagerDuty sig.
        verify_webhook_signature(IncidentProvider::Pagerduty, secret, &format!("v1={good}"), body)
            .expect("valid single");
        // Valid multi-sig rotation header.
        verify_webhook_signature(
            IncidentProvider::Pagerduty,
            secret,
            &format!("v1={other},v1={good}"),
            body,
        )
        .expect("valid multi");
        // Tampered body.
        assert!(
            verify_webhook_signature(
                IncidentProvider::Pagerduty,
                secret,
                &format!("v1={good}"),
                br#"{"tampered":true}"#,
            )
            .is_err()
        );
        // Malformed header.
        assert!(
            verify_webhook_signature(IncidentProvider::Pagerduty, secret, "bad-header", body)
                .is_err()
        );
        // Empty secret.
        assert!(
            verify_webhook_signature(
                IncidentProvider::Pagerduty,
                "  ",
                &format!("v1={good}"),
                body
            )
            .is_err()
        );
        // Opsgenie valid and bad sigs.
        verify_webhook_signature(IncidentProvider::Opsgenie, secret, &good, body)
            .expect("valid opsgenie");
        verify_webhook_signature(
            IncidentProvider::Opsgenie,
            secret,
            &format!("sha256={good}"),
            body,
        )
        .expect("valid opsgenie prefixed");
        assert!(
            verify_webhook_signature(IncidentProvider::Opsgenie, secret, &other, body).is_err()
        );
    }

    async fn seed_incident_test_store(store: &SqliteStore, enc_key: &OrgEncryptionKey) {
        store
            .upsert_repo(&RepoRecord {
                id: "repo:test".into(),
                root_path: "/tmp/test".into(),
                name: "test".into(),
                default_branch: "main".into(),
                deployment_mode: "ci_only".into(),
            })
            .await
            .expect("repo");
        for (id, name, email) in [
            ("member:alice", "Alice Secret", "alice.secret@example.com"),
            ("member:bob", "Bob Secret", "bob.secret@example.com"),
        ] {
            store
                .upsert_member(&MemberRecord {
                    id: id.into(),
                    display_name: name.into(),
                    role: MemberRole::Member,
                    email: email.into(),
                    identities_json: "{}".into(),
                    consent: MemberConsent::default(),
                    timezone: "UTC".into(),
                    working_week_json: "[]".into(),
                })
                .await
                .expect("member");
        }
        store
            .upsert_module(&ModuleRecord {
                id: "mod:auth".into(),
                repo_id: "repo:test".into(),
                root_path: "src/auth".into(),
                name: "auth".into(),
                language: "rust".into(),
                criticality: 0.2,
                criticality_inputs_json:
                    r#"{"churn":0.5,"incidents":0.0,"fanin":0.2,"override_boost":0.0}"#.into(),
                line_count: 500,
                fan_in: 2,
            })
            .await
            .expect("mod");
        store
            .upsert_commit(&CommitRecord {
                repo_id: "repo:test".into(),
                sha: "deadbeef".into(),
                author_member_id: Some("member:alice".into()),
                committed_at: 1_700_000_000,
                ai_lines: 70,
                human_lines: 30,
                unknown_lines: 0,
                attribution_source: "trailer".into(),
            })
            .await
            .expect("commit");
        for (member, score_val, count) in [("member:alice", 0.95, 2), ("member:bob", 0.12, 1)] {
            store
                .upsert_score(&ComprehensionScoreRecord {
                    member_id: member.into(),
                    module_id: "mod:auth".into(),
                    score: score_val,
                    computed_at: 1_700_000_000,
                    signal_count: count,
                })
                .await
                .expect("score");
        }
        store
            .record_knowledge(
                &NewKnowledgeEntry {
                    id: "k:bob:private".into(),
                    repo_id: "repo:test".into(),
                    module_id: "mod:auth".into(),
                    member_id: "member:bob".into(),
                    kind: "decision".into(),
                    text: "BOBS_PRIVATE_RUNBOOK_NOTE fn secret_code() {}".into(),
                    visibility: VisibilityLevel::Private,
                    created_at: 1_700_000_100,
                },
                enc_key,
            )
            .await
            .expect("knowledge");
    }

    #[tokio::test]
    async fn sync_updates_criticality_and_records_idempotent_signals() {
        let store = SqliteStore::open_in_memory().await.expect("store");
        let policy = Policy::from_preset(fogline_core::Preset::Balanced);
        let enc_key = OrgEncryptionKey::from_secret("test-knowledge-secret").expect("key");
        seed_incident_test_store(&store, &enc_key).await;

        let incidents = vec![NormalizedIncident {
            id: "INC-42".into(),
            service: "auth-service".into(),
            is_resolved: true,
            occurred_at: 1_700_001_000,
            tags: vec![],
            resolver: Some(Resolver::Email("Alice.Secret@example.com".into())),
        }];
        let service_map =
            parse_service_map(&["auth-service=src/auth".to_string()]).expect("service map");

        let r1 = sync(&store, &policy, &incidents, &service_map, false).await;
        assert_eq!((r1.modules_updated, r1.signals_recorded, r1.uncredited_incidents), (1, 1, 0));

        let mod_after = store.get_module("mod:auth").await.expect("get").expect("mod");
        let parsed_inputs = StoredCriticality::parse(&mod_after.criticality_inputs_json).inputs;
        assert!((parsed_inputs.incidents - 1.0).abs() < 1e-9);
        assert!((parsed_inputs.churn - 0.5).abs() < 1e-9);
        assert!(mod_after.criticality > 0.5);

        let r2 = sync(&store, &policy, &incidents, &service_map, false).await;
        assert_eq!(r2.signals_recorded, 0);
        assert_eq!(r2.signals_skipped_duplicate, 1);
    }

    /// Sync into the seeded test repository with a window that starts before every fixture.
    async fn sync(
        store: &SqliteStore,
        policy: &Policy,
        incidents: &[NormalizedIncident],
        service_map: &BTreeMap<String, String>,
        dry_run: bool,
    ) -> IncidentSyncReport {
        apply_incident_sync(
            store,
            "repo:test",
            policy,
            IncidentProvider::Pagerduty,
            incidents,
            service_map,
            1_700_000_000,
            1_700_002_000,
            dry_run,
        )
        .await
        .expect("sync")
    }

    fn auth_incident(id: &str, resolver: Option<&str>) -> NormalizedIncident {
        NormalizedIncident {
            id: id.into(),
            service: "auth".into(),
            is_resolved: true,
            occurred_at: 1_700_001_000,
            tags: vec![],
            resolver: resolver.map(|e| Resolver::Email(e.into())),
        }
    }

    async fn incident_fix_count(store: &SqliteStore, member_id: &str) -> usize {
        store
            .list_member_signals_for_module(member_id, "mod:auth")
            .await
            .expect("signals")
            .iter()
            .filter(|s| s.kind == SignalKind::IncidentFix)
            .count()
    }

    #[tokio::test]
    async fn only_the_recorded_resolver_is_credited() {
        let store = SqliteStore::open_in_memory().await.expect("store");
        let policy = Policy::from_preset(fogline_core::Preset::Balanced);
        let enc_key = OrgEncryptionKey::from_secret("test-knowledge-secret").expect("key");
        seed_incident_test_store(&store, &enc_key).await;

        let incidents = [
            auth_incident("BY-BOB", Some("bob.secret@example.com")),
            auth_incident("AUTO", None),
            auth_incident("OUTSIDER", Some("contractor@example.net")),
            NormalizedIncident {
                resolver: Some(Resolver::UserId("PUNREAD".into())),
                ..auth_incident("UNREADABLE", None)
            },
        ];
        let map = BTreeMap::new();
        let preview = sync(&store, &policy, &incidents, &map, true).await;
        assert_eq!((preview.signals_recorded, preview.uncredited_incidents), (1, 3));
        assert_eq!(incident_fix_count(&store, "member:bob").await, 0, "dry run wrote a signal");
        assert_eq!(store.list_module_incident_refs("repo:test", 0).await.expect("refs"), vec![]);

        let report = sync(&store, &policy, &incidents, &map, false).await;
        assert_eq!((report.signals_recorded, report.uncredited_incidents), (1, 3));
        assert_eq!(incident_fix_count(&store, "member:bob").await, 1);
        assert_eq!(incident_fix_count(&store, "member:alice").await, 0);

        // Uncredited incidents still count for the module.
        let stats =
            store.list_module_incident_stats("repo:test", 1_700_000_000, 0.6).await.expect("stats");
        assert_eq!(stats[0].incident_count_window, 4);
        for signal in
            store.list_member_signals_for_module("member:bob", "mod:auth").await.expect("signals")
        {
            assert!(!signal.evidence_json.contains('@'), "email stored: {}", signal.evidence_json);
        }
    }

    #[tokio::test]
    async fn criticality_counts_every_provider_and_drops_when_incidents_age_out() {
        let store = SqliteStore::open_in_memory().await.expect("store");
        let policy = Policy::from_preset(fogline_core::Preset::Balanced);
        let enc_key = OrgEncryptionKey::from_secret("test-knowledge-secret").expect("key");
        seed_incident_test_store(&store, &enc_key).await;
        let map = BTreeMap::new();
        let base = criticality(
            CriticalityInputs { churn: 0.5, incidents: 0.0, fanin: 0.2, override_boost: 0.0 },
            &policy.scoring.criticality_weights,
        );

        sync(&store, &policy, &[auth_incident("A", None)], &map, false).await;
        // A later sync that returns nothing keeps the stored incident in the window.
        let r = sync(&store, &policy, &[], &map, false).await;
        assert_eq!(r.modules_updated, 1);
        let after = store.get_module("mod:auth").await.expect("get").expect("mod");
        assert!(after.criticality > base);

        // Once the window moves past it, criticality goes back to what churn and fan-in give.
        apply_incident_sync(
            &store,
            "repo:test",
            &policy,
            IncidentProvider::Opsgenie,
            &[],
            &map,
            1_700_001_500,
            1_700_002_000,
            false,
        )
        .await
        .expect("sync");
        let after = store.get_module("mod:auth").await.expect("get").expect("mod");
        assert!((after.criticality - base).abs() < 1e-9, "{}", after.criticality);
    }

    #[tokio::test]
    async fn sync_keeps_the_floor_of_modules_listed_through_a_file() {
        let store = SqliteStore::open_in_memory().await.expect("store");
        let mut policy = Policy::from_preset(fogline_core::Preset::Balanced);
        // Matches a file in the module, not its root path, so only the scan could tell.
        policy.scoring.critical_paths = vec!["src/auth/login.rs".into()];
        let enc_key = OrgEncryptionKey::from_secret("test-knowledge-secret").expect("key");
        seed_incident_test_store(&store, &enc_key).await;
        let inputs =
            CriticalityInputs { churn: 0.0, incidents: 1.0, fanin: 0.0, override_boost: 0.0 };
        let json = criticality_inputs_json(inputs, true).expect("json");
        store.update_module_criticality("mod:auth", 0.5, &json).await.expect("seed");

        let r = sync(&store, &policy, &[], &BTreeMap::new(), false).await;
        assert_eq!(r.modules_updated, 1);
        let after = store.get_module("mod:auth").await.expect("get").expect("mod");
        assert!((after.criticality - policy.scoring.critical_threshold).abs() < 1e-9);
        assert!(StoredCriticality::parse(&after.criticality_inputs_json).listed_critical);
    }

    #[tokio::test]
    async fn sync_does_not_drop_legacy_empty_inputs_criticality() {
        let store = SqliteStore::open_in_memory().await.expect("store");
        let policy = Policy::from_preset(fogline_core::Preset::Balanced);
        store
            .upsert_repo(&RepoRecord {
                id: "repo:legacy".into(),
                root_path: "/tmp/legacy".into(),
                name: "legacy".into(),
                default_branch: "main".into(),
                deployment_mode: "ci_only".into(),
            })
            .await
            .expect("repo");
        store
            .upsert_module(&ModuleRecord {
                id: "mod:legacy-auth".into(),
                repo_id: "repo:legacy".into(),
                root_path: "src/auth".into(),
                name: "auth".into(),
                language: "rust".into(),
                criticality: 0.72,
                criticality_inputs_json: "{}".into(),
                line_count: 400,
                fan_in: 5,
            })
            .await
            .expect("mod");

        let incidents = vec![NormalizedIncident {
            id: "INC-99".into(),
            service: "auth-service".into(),
            is_resolved: false,
            occurred_at: 1_700_001_000,
            tags: vec![],
            resolver: Some(Resolver::Email("Alice.Secret@example.com".into())),
        }];
        let service_map =
            parse_service_map(&["auth-service=src/auth".to_string()]).expect("service map");

        let r = apply_incident_sync(
            &store,
            "repo:legacy",
            &policy,
            IncidentProvider::Pagerduty,
            &incidents,
            &service_map,
            1_700_000_000,
            1_700_002_000,
            false,
        )
        .await
        .expect("sync legacy");
        assert_eq!(r.modules_updated, 1);
        let updated = store.get_module("mod:legacy-auth").await.expect("get").expect("exists");
        assert!(
            updated.criticality > 0.72,
            "expected legacy criticality 0.72 to increase, got {}",
            updated.criticality
        );
    }

    #[tokio::test]
    async fn on_call_brief_hides_individual_data_and_private_notes() {
        let store = SqliteStore::open_in_memory().await.expect("store");
        let mut policy = Policy::from_preset(fogline_core::Preset::Balanced);
        policy.visibility.individual = VisibilityLevel::Team;
        let enc_key = OrgEncryptionKey::from_secret("test-knowledge-secret").expect("key");
        seed_incident_test_store(&store, &enc_key).await;

        let incidents = vec![NormalizedIncident {
            id: "INC-42".into(),
            service: "auth-service".into(),
            is_resolved: true,
            occurred_at: 1_700_001_000,
            tags: vec![],
            resolver: Some(Resolver::Email("Alice.Secret@example.com".into())),
        }];
        let service_map =
            parse_service_map(&["auth-service=src/auth".to_string()]).expect("service map");
        apply_incident_sync(
            &store,
            "repo:test",
            &policy,
            IncidentProvider::Pagerduty,
            &incidents,
            &service_map,
            1_700_000_000,
            1_700_002_000,
            false,
        )
        .await
        .expect("sync");

        let viewer = ViewerContext {
            member_id: "member:alice".into(),
            role: MemberRole::Lead,
            team_member_ids: BTreeSet::from(["member:alice".into(), "member:bob".into()]),
        };
        let brief = build_on_call_brief(
            &store,
            "repo:test",
            "test",
            &policy,
            90,
            1_700_000_000,
            None,
            &viewer,
            Some(&enc_key),
        )
        .await
        .expect("brief");
        assert_eq!(brief.total_incidents_window, 1);

        for fmt in [BriefFormat::Text, BriefFormat::Markdown, BriefFormat::Json] {
            let rendered = render_brief(&brief, fmt).expect("render");
            for secret in [
                "Alice Secret",
                "Bob Secret",
                "alice.secret@example.com",
                "bob.secret@example.com",
                "member:alice",
                "member:bob",
                "0.95",
                "0.12",
                "best_score",
                "BOBS_PRIVATE_RUNBOOK_NOTE",
                "secret_code",
            ] {
                assert!(
                    !rendered.contains(secret),
                    "leaked `{secret}` in {fmt:?} brief:\n{rendered}"
                );
            }
        }
    }
}
