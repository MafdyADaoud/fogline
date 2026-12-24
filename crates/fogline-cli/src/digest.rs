//! `fogline digest`: render and send team-level weekly Slack, Microsoft Teams, and Discord digests.
//!
//! Digests are strictly aggregate-only (no member names, emails, individual scores or source
//! snippets), count only consenting members as experts, and respect `notify.working_week` and `notify.quiet_hours`.

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use clap::ValueEnum;
use fogline_core::policy::{DigestCadence, NotifyChannel};
use fogline_core::{
    DigestScheduleDecision, Policy, comprehension_debt, count_experts, evaluate_digest_schedule,
    understanding_coverage,
};
use fogline_platforms::transport::{HttpMethod, HttpRequest, HttpTransport, ReqwestTransport};
use fogline_store::SqliteStore;
use serde::Serialize;
use serde_json::{Value, json};
use url::Url;

use crate::llm_env::{AIRGAPPED_ENV, is_airgapped};
use crate::policy_cmd::{load_policy_file, load_repo_policy_or_default};
use crate::scan::{ScanSummary, run_scan_pipeline};

const MAX_TOP_MODULES: usize = 5;
const SLACK_HOOK_HOST: &str = "hooks.slack.com";
const TEAMS_HOST_SUFFIXES: &[&str] =
    &[".webhook.office.com", ".logic.azure.com", ".api.powerplatform.com"];
const DISCORD_HOOK_HOSTS: &[&str] = &["discord.com", "discordapp.com"];
const DISCORD_HOOK_PATH_PREFIX: &str = "/api/webhooks/";
const DISCORD_EMBED_COLOR: u32 = 3_447_003;
const PRIVACY_FOOTER: &str = "Team-level aggregate only — no names, emails, individual scores or code snippets. Experts \
     counted are only people who agreed to it with `fogline consent`.";

/// CLI value enum for `--channel` on `fogline digest`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum DigestChannelArg {
    /// Slack incoming webhook (Block Kit JSON).
    Slack,
    /// Microsoft Teams incoming/workflow webhook (Adaptive Card v1.4).
    Teams,
    /// Discord incoming webhook (Webhook Embeds).
    Discord,
}

impl From<DigestChannelArg> for NotifyChannel {
    fn from(arg: DigestChannelArg) -> Self {
        match arg {
            DigestChannelArg::Slack => Self::Slack,
            DigestChannelArg::Teams => Self::Teams,
            DigestChannelArg::Discord => Self::Discord,
        }
    }
}

/// CLI arguments for `fogline digest`.
#[derive(clap::Args)]
pub struct DigestCliArgs {
    /// Repository root path.
    #[arg(default_value = ".")]
    pub path: PathBuf,
    /// Months of history to scan (`0` reads full history).
    #[arg(long, default_value_t = 12)]
    pub months: u32,
    /// Path to an explicit `.fogline.yml` policy file.
    #[arg(long = "policy")]
    pub policy_file: Option<PathBuf>,
    /// Override `notify.channel` (`slack`, `teams`, or `discord`).
    #[arg(long, value_enum)]
    pub channel: Option<DigestChannelArg>,
    /// Environment variable holding the incoming webhook URL (defaults per channel).
    #[arg(long)]
    pub webhook_env: Option<String>,
    /// Local `SQLite` database path holding members' consent (defaults to
    /// `<path>/.fogline/fogline.db`; without one, nobody is counted as an expert).
    #[arg(long)]
    pub db: Option<PathBuf>,
    /// Print the rendered JSON payload without sending an HTTP request.
    #[arg(long)]
    pub dry_run: bool,
    /// Override current Unix timestamp (seconds since epoch) for scheduling checks.
    #[arg(long)]
    pub now_unix: Option<i64>,
    /// Send even when outside the working week or inside quiet hours.
    #[arg(long)]
    pub force: bool,
}

/// Default environment variable holding the incoming webhook URL for `channel`.
#[must_use]
pub const fn default_webhook_env(channel: NotifyChannel) -> &'static str {
    match channel {
        NotifyChannel::Slack => "FOGLINE_SLACK_WEBHOOK_URL",
        NotifyChannel::Teams => "FOGLINE_TEAMS_WEBHOOK_URL",
        NotifyChannel::Discord => "FOGLINE_DISCORD_WEBHOOK_URL",
    }
}

const fn channel_label(channel: NotifyChannel) -> &'static str {
    match channel {
        NotifyChannel::Slack => "Slack",
        NotifyChannel::Teams => "Microsoft Teams",
        NotifyChannel::Discord => "Discord",
    }
}

/// Team-level summary row for an uncovered critical module in a weekly digest.
///
/// Contains no member identifiers or individual scores. The module's best score is left out on
/// purpose: on a module one person works on, it *is* that person's score.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct DigestModuleEntry {
    /// Repository-relative module root path.
    pub root_path: String,
    /// Count of consenting experts (`score >= expert_threshold`).
    pub experts: u32,
    /// Required minimum experts from policy.
    pub min_experts: u32,
    /// Fraction of module lines attributed to AI (`0.0..=1.0`).
    pub ai_share: f64,
    /// Comprehension debt score.
    pub comprehension_debt: f64,
}

/// Aggregate-only payload used to render a weekly Slack, Microsoft Teams, or Discord digest.
///
/// By construction this struct holds no member names, emails, individual scores, or source code
/// snippets.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SlackDigestPayload {
    /// Display name of the repository.
    pub repo_name: String,
    /// Share of critical modules meeting `min_experts` (`None` when there are 0 critical modules).
    pub understanding_coverage: Option<f64>,
    /// Total count of critical modules.
    pub critical_modules: usize,
    /// Count of critical modules with at least `min_experts` experts.
    pub covered_critical_modules: usize,
    /// Repository-wide AI-written line share (`0.0..=1.0`).
    pub ai_share: f64,
    /// Total commits scanned in the window.
    pub commits_scanned: usize,
    /// Total comprehension debt across critical modules.
    pub total_debt: f64,
    /// Up to five uncovered critical modules ordered by descending comprehension debt.
    pub top_uncovered_critical: Vec<DigestModuleEntry>,
}

impl SlackDigestPayload {
    /// Build a strictly team-level digest payload from an aggregate [`ScanSummary`].
    #[must_use]
    pub fn from_summary(summary: &ScanSummary) -> Self {
        let critical_modules = summary.modules.iter().filter(|m| m.is_critical).count();
        let covered_critical_modules = summary
            .modules
            .iter()
            .filter(|m| m.is_critical && m.experts >= summary.min_experts)
            .count();

        let mut uncovered: Vec<_> = summary
            .modules
            .iter()
            .filter(|m| m.is_critical && m.experts < summary.min_experts)
            .collect();
        uncovered.sort_by(|a, b| {
            b.comprehension_debt
                .total_cmp(&a.comprehension_debt)
                .then_with(|| a.root_path.cmp(&b.root_path))
        });

        let top_uncovered_critical = uncovered
            .into_iter()
            .take(MAX_TOP_MODULES)
            .map(|m| DigestModuleEntry {
                root_path: m.root_path.clone(),
                experts: m.experts,
                min_experts: summary.min_experts,
                ai_share: m.ai_share,
                comprehension_debt: m.comprehension_debt,
            })
            .collect();

        Self {
            repo_name: summary.repo_name.clone(),
            understanding_coverage: summary.report.understanding_coverage,
            critical_modules,
            covered_critical_modules,
            ai_share: summary.ai_share,
            commits_scanned: summary.commits_scanned,
            total_debt: summary.report.total_debt,
            top_uncovered_critical,
        }
    }

    fn coverage_text(&self) -> String {
        self.understanding_coverage.map_or_else(
            || "n/a (0 critical)".to_string(),
            |uc| {
                format!(
                    "{:.1}% ({}/{})",
                    uc * 100.0,
                    self.covered_critical_modules,
                    self.critical_modules
                )
            },
        )
    }

    fn fallback_text(&self, coverage_text: &str) -> String {
        format!(
            "Fogline weekly digest for {}: coverage {}, AI share {:.1}%, {} commits scanned, {} uncovered critical modules.",
            self.repo_name,
            coverage_text,
            self.ai_share * 100.0,
            self.commits_scanned,
            self.critical_modules.saturating_sub(self.covered_critical_modules)
        )
    }

    fn modules_summary_lines(&self) -> String {
        use std::fmt::Write as _;

        if self.top_uncovered_critical.is_empty() {
            return if self.critical_modules == 0 {
                "No critical modules detected in this scan window.".to_string()
            } else {
                "All critical modules currently meet the configured expert threshold.".to_string()
            };
        }

        let mut text = String::new();
        for m in &self.top_uncovered_critical {
            let _ = writeln!(
                text,
                "• `{}` — experts {}/{} | AI {:.1}% | debt {:.2}",
                m.root_path,
                m.experts,
                m.min_experts,
                m.ai_share * 100.0,
                m.comprehension_debt
            );
        }
        text.trim_end().to_string()
    }

    /// Render this payload for the requested [`NotifyChannel`].
    #[must_use]
    pub fn render_for_channel(&self, channel: NotifyChannel) -> Value {
        match channel {
            NotifyChannel::Slack => self.to_slack_block_kit(),
            NotifyChannel::Teams => self.to_teams_adaptive_card(),
            NotifyChannel::Discord => self.to_discord_embed(),
        }
    }

    /// Render this payload as a Slack Block Kit JSON message.
    #[must_use]
    pub fn to_slack_block_kit(&self) -> Value {
        let coverage_text = self.coverage_text();
        let fallback_text = self.fallback_text(&coverage_text);

        let mut blocks = vec![
            json!({
                "type": "header",
                "text": {
                    "type": "plain_text",
                    "text": format!("Fogline weekly digest — {}", self.repo_name)
                }
            }),
            json!({
                "type": "section",
                "fields": [
                    {
                        "type": "mrkdwn",
                        "text": format!("*Understanding coverage*\n{coverage_text}")
                    },
                    {
                        "type": "mrkdwn",
                        "text": format!(
                            "*Critical modules*\n{}/{} covered",
                            self.covered_critical_modules, self.critical_modules
                        )
                    },
                    {
                        "type": "mrkdwn",
                        "text": format!("*AI share*\n{:.1}%", self.ai_share * 100.0)
                    },
                    {
                        "type": "mrkdwn",
                        "text": format!("*Commits scanned*\n{}", self.commits_scanned)
                    }
                ]
            }),
        ];

        blocks.push(render_modules_block(self));
        blocks.push(json!({
            "type": "context",
            "elements": [{
                "type": "mrkdwn",
                "text": PRIVACY_FOOTER
            }]
        }));

        json!({
            "text": fallback_text,
            "blocks": blocks
        })
    }

    /// Render this payload as a Microsoft Teams Adaptive Card v1.4 webhook message.
    #[must_use]
    pub fn to_teams_adaptive_card(&self) -> Value {
        let coverage_text = self.coverage_text();
        let modules_text = self.modules_summary_lines();

        let mut body = vec![
            json!({
                "type": "TextBlock",
                "size": "Large",
                "weight": "Bolder",
                "wrap": true,
                "text": format!("Fogline weekly digest — {}", self.repo_name)
            }),
            json!({
                "type": "FactSet",
                "facts": [
                    { "title": "Understanding coverage", "value": coverage_text },
                    {
                        "title": "Critical modules",
                        "value": format!(
                            "{}/{} covered",
                            self.covered_critical_modules, self.critical_modules
                        )
                    },
                    { "title": "AI share", "value": format!("{:.1}%", self.ai_share * 100.0) },
                    { "title": "Commits scanned", "value": self.commits_scanned.to_string() }
                ]
            }),
        ];

        if !self.top_uncovered_critical.is_empty() {
            body.push(json!({
                "type": "TextBlock",
                "weight": "Bolder",
                "wrap": true,
                "text": "Top uncovered critical modules"
            }));
        }
        body.push(json!({
            "type": "TextBlock",
            "wrap": true,
            "text": modules_text
        }));
        body.push(json!({
            "type": "TextBlock",
            "isSubtle": true,
            "size": "Small",
            "wrap": true,
            "text": PRIVACY_FOOTER
        }));

        json!({
            "type": "message",
            "attachments": [{
                "contentType": "application/vnd.microsoft.card.adaptive",
                "contentUrl": Value::Null,
                "content": {
                    "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                    "type": "AdaptiveCard",
                    "version": "1.4",
                    "body": body
                }
            }]
        })
    }

    /// Render this payload as a Discord Webhook Embeds JSON message.
    #[must_use]
    pub fn to_discord_embed(&self) -> Value {
        let coverage_text = self.coverage_text();
        let fallback_text = self.fallback_text(&coverage_text);
        let modules_text = self.modules_summary_lines();
        let description = if self.top_uncovered_critical.is_empty() {
            modules_text
        } else {
            format!("**Top uncovered critical modules**\n{modules_text}")
        };

        json!({
            "content": fallback_text,
            "embeds": [{
                "title": format!("Fogline weekly digest — {}", self.repo_name),
                "description": description,
                "color": DISCORD_EMBED_COLOR,
                "fields": [
                    {
                        "name": "Understanding coverage",
                        "value": coverage_text,
                        "inline": true
                    },
                    {
                        "name": "Critical modules",
                        "value": format!(
                            "{}/{} covered",
                            self.covered_critical_modules, self.critical_modules
                        ),
                        "inline": true
                    },
                    {
                        "name": "AI share",
                        "value": format!("{:.1}%", self.ai_share * 100.0),
                        "inline": true
                    },
                    {
                        "name": "Commits scanned",
                        "value": self.commits_scanned.to_string(),
                        "inline": true
                    }
                ],
                "footer": {
                    "text": PRIVACY_FOOTER
                }
            }]
        })
    }
}

fn render_modules_block(payload: &SlackDigestPayload) -> Value {
    let summary = payload.modules_summary_lines();
    let text = if payload.top_uncovered_critical.is_empty() {
        summary
    } else {
        format!("*Top uncovered critical modules*\n{summary}")
    };
    json!({
        "type": "section",
        "text": { "type": "mrkdwn", "text": text }
    })
}

/// Outcome of attempting to deliver a weekly digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DigestSendOutcome {
    /// Digest HTTP POST succeeded with a 2xx status code.
    Sent {
        /// Numeric HTTP response status.
        status: u16,
    },
    /// Digest was deferred because of working-week or quiet-hours rules.
    Deferred(DigestScheduleDecision),
    /// Digests are disabled (`digest: off` or no channel configured).
    SkippedDisabled,
}

/// Validate common HTTPS webhook URL invariants (no credentials, no custom port, non-root path).
fn has_strict_https_webhook_shape(parsed: &Url) -> bool {
    parsed.scheme() == "https"
        && parsed.username().is_empty()
        && parsed.password().is_none()
        && parsed.port().is_none()
        && parsed.path().starts_with('/')
        && parsed.path().len() > 1
}

/// Validate that `webhook_url` points to a trusted Slack endpoint unless `allow_custom_url` is set.
///
/// # Errors
///
/// Returns an error if the URL is invalid or points outside `https://hooks.slack.com/`. The Web
/// API (`chat.postMessage`) is not accepted: it needs a bot token, and it answers HTTP 200 with
/// `"ok": false` on failure, so a send would be reported as delivered when it wasn't.
#[cfg(test)]
pub fn validate_slack_webhook_url(webhook_url: &str, allow_custom_url: bool) -> Result<()> {
    validate_webhook_url(NotifyChannel::Slack, webhook_url, allow_custom_url)
}

/// Validate that `webhook_url` points to a trusted Microsoft Teams webhook origin unless
/// `allow_custom_url` is set.
///
/// Allows HTTPS endpoints under `*.webhook.office.com`, `*.logic.azure.com`, and
/// `*.api.powerplatform.com`.
///
/// # Errors
///
/// Returns an error if the URL is invalid or does not match the Teams allowlist.
#[cfg(test)]
pub fn validate_teams_webhook_url(webhook_url: &str, allow_custom_url: bool) -> Result<()> {
    validate_webhook_url(NotifyChannel::Teams, webhook_url, allow_custom_url)
}

/// Validate that `webhook_url` points to a trusted Discord webhook origin and `/api/webhooks/`
/// path prefix unless `allow_custom_url` is set.
///
/// # Errors
///
/// Returns an error if the URL is invalid or does not match the Discord allowlist.
#[cfg(test)]
pub fn validate_discord_webhook_url(webhook_url: &str, allow_custom_url: bool) -> Result<()> {
    validate_webhook_url(NotifyChannel::Discord, webhook_url, allow_custom_url)
}

/// Validate that `webhook_url` matches the trusted HTTPS origin/path allowlist for `channel`
/// unless `allow_custom_url` is set.
///
/// # Errors
///
/// Returns an error if the URL is invalid or outside the channel's trusted webhook allowlist.
pub fn validate_webhook_url(
    channel: NotifyChannel,
    webhook_url: &str,
    allow_custom_url: bool,
) -> Result<()> {
    let parsed = Url::parse(webhook_url)
        .with_context(|| format!("invalid {} webhook URL", channel_label(channel)))?;
    if allow_custom_url {
        if parsed.scheme() != "https" && parsed.scheme() != "http" {
            bail!("custom webhook URL must use http or https");
        }
        return Ok(());
    }

    let host = parsed.host_str().map(str::to_ascii_lowercase).unwrap_or_default();
    let allowed = match channel {
        NotifyChannel::Slack => has_strict_https_webhook_shape(&parsed) && host == SLACK_HOOK_HOST,
        NotifyChannel::Teams => {
            has_strict_https_webhook_shape(&parsed)
                && TEAMS_HOST_SUFFIXES.iter().any(|suffix| {
                    host.strip_suffix(suffix)
                        .is_some_and(|prefix| !prefix.is_empty() && !prefix.ends_with('.'))
                })
        }
        NotifyChannel::Discord => {
            has_strict_https_webhook_shape(&parsed)
                && DISCORD_HOOK_HOSTS.contains(&host.as_str())
                && parsed
                    .path()
                    .strip_prefix(DISCORD_HOOK_PATH_PREFIX)
                    .is_some_and(|rest| !rest.is_empty())
        }
    };

    if !allowed {
        let expected = match channel {
            NotifyChannel::Slack => "a Slack incoming webhook `https://hooks.slack.com/...`",
            NotifyChannel::Teams => {
                "a Microsoft Teams webhook under `*.webhook.office.com`, `*.logic.azure.com`, or `*.api.powerplatform.com`"
            }
            NotifyChannel::Discord => {
                "a Discord webhook `https://discord.com/api/webhooks/...` or `https://discordapp.com/api/webhooks/...`"
            }
        };
        bail!(
            "refusing to send digest to untrusted URL `{}`; expected {expected}",
            parsed.origin().ascii_serialization()
        );
    }
    Ok(())
}

/// Evaluate working-week and quiet-hours scheduling for any supported [`NotifyChannel`] by
/// delegating the pure timestamp math to `fogline_core::evaluate_digest_schedule`.
fn evaluate_channel_schedule(
    policy: &Policy,
    channel: Option<NotifyChannel>,
    now_unix_secs: i64,
) -> DigestScheduleDecision {
    if channel.is_none() || policy.notify.digest == DigestCadence::Off {
        return DigestScheduleDecision::SkipDisabled;
    }
    // `fogline-core::evaluate_digest_schedule` gates on `Slack`, so keep `fogline-core`
    // unmodified and reuse its pure working-week / quiet-hours rules for Teams and Discord.
    let mut normalized = policy.notify.clone();
    normalized.channel = Some(NotifyChannel::Slack);
    evaluate_digest_schedule(&normalized, now_unix_secs)
}

/// Evaluate schedule rules and POST a team-level weekly digest for `policy.notify.channel`.
///
/// When `force` is `false` and the timestamp falls outside `notify.working_week` or inside
/// `notify.quiet_hours` (or digests are disabled), returns immediately with **0 HTTP requests**.
///
/// # Errors
///
/// Returns an error if the webhook URL fails validation, JSON serialization fails, the HTTP
/// transport errors, or the webhook endpoint responds with a non-2xx status code.
#[cfg(test)]
pub async fn send_weekly_digest<T: HttpTransport>(
    transport: &T,
    webhook_url: &str,
    policy: &Policy,
    summary: &ScanSummary,
    now_unix_secs: i64,
    force: bool,
    allow_custom_url: bool,
) -> Result<DigestSendOutcome> {
    send_weekly_digest_for_channel(
        transport,
        webhook_url,
        policy,
        policy.notify.channel,
        summary,
        now_unix_secs,
        force,
        allow_custom_url,
    )
    .await
}

/// Evaluate schedule rules and POST a team-level weekly digest for an explicit `channel`.
///
/// When `force` is `false` and the timestamp falls outside `notify.working_week` or inside
/// `notify.quiet_hours` (or digests are disabled), returns immediately with **0 HTTP requests**.
///
/// # Errors
///
/// Returns an error if the webhook URL fails validation, JSON serialization fails, the HTTP
/// transport errors, or the webhook endpoint responds with a non-2xx status code.
#[allow(clippy::too_many_arguments)]
pub async fn send_weekly_digest_for_channel<T: HttpTransport>(
    transport: &T,
    webhook_url: &str,
    policy: &Policy,
    channel: Option<NotifyChannel>,
    summary: &ScanSummary,
    now_unix_secs: i64,
    force: bool,
    allow_custom_url: bool,
) -> Result<DigestSendOutcome> {
    let decision = evaluate_channel_schedule(policy, channel, now_unix_secs);
    let target_channel = channel.unwrap_or(NotifyChannel::Slack);
    validate_webhook_url(target_channel, webhook_url, allow_custom_url)?;

    if !force {
        match decision {
            DigestScheduleDecision::SendNow => {}
            DigestScheduleDecision::SkipDisabled => return Ok(DigestSendOutcome::SkippedDisabled),
            other @ (DigestScheduleDecision::DeferNonWorkingDay { .. }
            | DigestScheduleDecision::DeferQuietHours { .. }) => {
                return Ok(DigestSendOutcome::Deferred(other));
            }
        }
    }

    let payload = SlackDigestPayload::from_summary(summary).render_for_channel(target_channel);
    let body = serde_json::to_string(&payload).with_context(|| {
        format!("failed to serialize {} digest JSON", channel_label(target_channel))
    })?;
    let req = HttpRequest {
        method: HttpMethod::Post,
        url: webhook_url.to_string(),
        headers: vec![("content-type".to_string(), "application/json".to_string())],
        body: Some(body),
    };
    let resp = transport.send(req).await.with_context(|| {
        format!("failed to send {} digest request", channel_label(target_channel))
    })?;
    if !(200..300).contains(&resp.status) {
        bail!("{} webhook returned HTTP {}", channel_label(target_channel), resp.status);
    }
    Ok(DigestSendOutcome::Sent { status: resp.status })
}

/// Run the `fogline digest` CLI command.
///
/// # Errors
///
/// Returns an error if policy loading, repository scanning, webhook configuration, or delivery
/// fails.
pub fn run_digest_command(args: &DigestCliArgs) -> Result<()> {
    let resolved = match &args.policy_file {
        Some(file) => load_policy_file(file)?.1,
        None => load_repo_policy_or_default(&args.path)?,
    };
    let effective_channel =
        args.channel.map(NotifyChannel::from).or(resolved.policy.notify.channel);
    // Every webhook the CLI accepts is a public Slack, Teams or Discord host, so there is nothing
    // to send to. Stop before scanning, and without echoing the webhook URL, which is a secret.
    if !args.dry_run && is_airgapped() {
        bail!(
            "air-gapped mode ({AIRGAPPED_ENV}=1): refusing to send a digest to a public chat \
             webhook; use --dry-run to print it instead"
        );
    }
    let now_unix_secs = args.now_unix.unwrap_or_else(current_unix_secs);
    let mut summary = run_scan_pipeline(&args.path, args.months, args.db.as_deref(), false)?;
    let db = args.db.clone().unwrap_or_else(|| args.path.join(".fogline").join("fogline.db"));
    count_only_consenting(&mut summary, &consenting_emails(&db)?);

    if args.dry_run {
        let render_channel = effective_channel.unwrap_or(NotifyChannel::Slack);
        let decision =
            evaluate_channel_schedule(&resolved.policy, effective_channel, now_unix_secs);
        let rendered = serde_json::to_string_pretty(
            &SlackDigestPayload::from_summary(&summary).render_for_channel(render_channel),
        )
        .with_context(|| {
            format!("failed to format {} digest JSON", channel_label(render_channel))
        })?;
        println!("{rendered}");
        if decision != DigestScheduleDecision::SendNow && !args.force {
            eprintln!(
                "note: schedule decision at {now_unix_secs} is {}",
                format_decision(decision)
            );
        }
        return Ok(());
    }

    let decision = evaluate_channel_schedule(&resolved.policy, effective_channel, now_unix_secs);
    if !args.force && decision != DigestScheduleDecision::SendNow {
        println!("Digest not sent: {}", format_decision(decision));
        return Ok(());
    }

    let target_channel = effective_channel.unwrap_or(NotifyChannel::Slack);
    let webhook_env =
        args.webhook_env.as_deref().unwrap_or_else(|| default_webhook_env(target_channel));
    let webhook_url = env::var(webhook_env).with_context(|| {
        format!(
            "missing {} webhook URL in environment variable `{webhook_env}`; pass --dry-run to preview",
            channel_label(target_channel)
        )
    })?;
    let transport = ReqwestTransport::new().context("failed to initialize HTTP client")?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("failed to start async runtime")?;
    let outcome = rt.block_on(send_weekly_digest_for_channel(
        &transport,
        &webhook_url,
        &resolved.policy,
        Some(target_channel),
        &summary,
        now_unix_secs,
        args.force,
        false,
    ))?;
    match outcome {
        DigestSendOutcome::Sent { status } => {
            println!(
                "Sent weekly {} digest for `{}` (HTTP {status}).",
                channel_label(target_channel),
                summary.repo_name
            );
        }
        DigestSendOutcome::Deferred(d) => println!("Digest deferred: {}", format_decision(d)),
        DigestSendOutcome::SkippedDisabled => {
            println!("Digest skipped: {}", format_decision(DigestScheduleDecision::SkipDisabled));
        }
    }
    Ok(())
}

/// Lowercased emails of members who consented to being counted. Without a database nobody has.
fn consenting_emails(db: &Path) -> Result<BTreeSet<String>> {
    if !db.is_file() {
        return Ok(BTreeSet::new());
    }
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    rt.block_on(async {
        let store = SqliteStore::open_path(db)
            .await
            .with_context(|| format!("failed to open `{}`", db.display()))?;
        Ok(store.countable_member_emails().await?)
    })
}

/// Recompute every expert-based figure in `summary` from consenting members only (#82).
///
/// The scan itself counts everyone, which is fine on a developer's own machine. A digest goes to
/// a shared channel, where a bare count on a small team can point at one person.
fn count_only_consenting(summary: &mut ScanSummary, consenting: &BTreeSet<String>) {
    let ai_shares: BTreeMap<String, f64> =
        summary.modules.iter().map(|m| (m.root_path.clone(), m.ai_share)).collect();
    let mut recounted = BTreeMap::new();
    let mut critical_experts = Vec::new();
    for module in &mut summary.report.modules {
        module.member_scores.retain(|email, _| consenting.contains(&email.to_lowercase()));
        let scores: Vec<f64> = module.member_scores.values().copied().collect();
        module.experts = count_experts(&scores, summary.expert_threshold);
        module.comprehension_debt = comprehension_debt(
            module.criticality,
            module.experts,
            summary.min_experts,
            ai_shares.get(&module.root_path).copied().unwrap_or(0.0),
        );
        if module.is_critical {
            critical_experts.push(module.experts);
        }
        recounted.insert(module.root_path.clone(), (module.experts, module.comprehension_debt));
    }
    for module in &mut summary.modules {
        if let Some(&(experts, debt)) = recounted.get(&module.root_path) {
            module.experts = experts;
            module.comprehension_debt = debt;
        }
    }
    summary.report.understanding_coverage =
        understanding_coverage(&critical_experts, summary.min_experts);
    summary.report.total_debt = summary.report.modules.iter().map(|m| m.comprehension_debt).sum();
}

fn current_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0_i64, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

fn format_decision(decision: DigestScheduleDecision) -> String {
    match decision {
        DigestScheduleDecision::SendNow => "send now".to_string(),
        DigestScheduleDecision::SkipDisabled => {
            "disabled (`notify.digest: off` or no channel configured)".to_string()
        }
        DigestScheduleDecision::DeferNonWorkingDay { local_weekday } => {
            format!("non-working day ({local_weekday:?})")
        }
        DigestScheduleDecision::DeferQuietHours { local_hour } => {
            format!("quiet hours (local hour {local_hour:02}:00)")
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};

    use fogline_core::policy::{DigestCadence, NotifyChannel, Weekday};
    use fogline_core::{Preset, QuietHoursPolicy};
    use fogline_platforms::PlatformError;
    use fogline_platforms::transport::{HttpResponse, TransportFuture};

    use super::*;

    const SECONDS_PER_DAY: i64 = 86_400;
    const SECONDS_PER_HOUR: i64 = 3_600;
    static NEXT_TMP_ID: AtomicU64 = AtomicU64::new(0);

    #[derive(Clone, Default)]
    struct MockTransport {
        requests: Arc<Mutex<Vec<HttpRequest>>>,
        status: u16,
    }

    impl MockTransport {
        fn with_status(status: u16) -> Self {
            Self { requests: Arc::new(Mutex::new(Vec::new())), status }
        }

        fn recorded(&self) -> Vec<HttpRequest> {
            self.requests.lock().map_or_else(|_| Vec::new(), |g| g.clone())
        }
    }

    impl HttpTransport for MockTransport {
        fn send(&self, req: HttpRequest) -> TransportFuture<'_> {
            let requests = Arc::clone(&self.requests);
            let status = self.status;
            Box::pin(async move {
                if let Ok(mut guard) = requests.lock() {
                    guard.push(req);
                }
                Ok(HttpResponse { status, headers: Vec::new(), body: "ok".to_string() })
                    as Result<HttpResponse, PlatformError>
            })
        }
    }

    struct TempRepo {
        path: PathBuf,
    }

    impl TempRepo {
        fn new(label: &str) -> Self {
            let seq = NEXT_TMP_ID.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir()
                .join(format!("fogline-digest-{label}-{}-{seq}", std::process::id()));
            if dir.exists() {
                let _ = fs::remove_dir_all(&dir);
            }
            fs::create_dir_all(&dir).expect("create temp dir");
            Self { path: dir }
        }
    }

    impl Drop for TempRepo {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn git(repo: &std::path::Path, args: &[&str]) {
        let out = Command::new("git").arg("-C").arg(repo).args(args).output().expect("run git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn scan_secret_author_repo() -> (TempRepo, ScanSummary) {
        let repo = TempRepo::new("privacy");
        git(&repo.path, &["init", "-q", "-b", "main"]);
        fs::create_dir_all(repo.path.join("src/payments")).expect("mkdir payments");
        fs::write(
            repo.path.join("src/payments/lib.rs"),
            "pub fn charge(amount: u64) -> u64 { amount }\n",
        )
        .expect("write file");
        fs::write(
            repo.path.join(".fogline.yml"),
            "version: 1\nscoring:\n  critical_paths_add: [\"src/payments/**\"]\n",
        )
        .expect("write policy");
        git(&repo.path, &["add", "-A"]);
        git(
            &repo.path,
            &[
                "-c",
                "user.name=Alice SecretPerson",
                "-c",
                "user.email=alice.secret@example.com",
                "commit",
                "-q",
                "-m",
                "add payments",
            ],
        );
        let summary = run_scan_pipeline(&repo.path, 0, None, false).expect("scan repo");
        (repo, summary)
    }

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread().build().expect("tokio runtime")
    }

    fn assert_aggregate_privacy(rendered: &str) {
        let lower = rendered.to_lowercase();
        assert!(rendered.contains("src/payments"), "missing module path:\n{rendered}");
        assert!(rendered.contains("Understanding coverage"), "missing coverage:\n{rendered}");
        assert!(rendered.contains("AI share"), "missing AI share:\n{rendered}");
        assert!(rendered.contains("0.0%"), "missing numeric metrics:\n{rendered}");
        assert!(!rendered.contains("best"), "digest exposes a best score:\n{rendered}");
        for forbidden in ["alice", "secretperson", "@example.com", "pub fn charge"] {
            assert!(!lower.contains(forbidden), "digest leaks `{forbidden}`:\n{rendered}");
        }
    }

    #[test]
    fn digest_payload_is_team_level_only_and_leaks_no_author_identity() {
        let (_repo, summary) = scan_secret_author_repo();
        let payload = SlackDigestPayload::from_summary(&summary);

        let slack = serde_json::to_string_pretty(&payload.to_slack_block_kit())
            .expect("serialize Slack block kit");
        assert_aggregate_privacy(&slack);

        let teams_val = payload.to_teams_adaptive_card();
        assert_eq!(teams_val["type"], "message");
        assert_eq!(
            teams_val["attachments"][0]["contentType"],
            "application/vnd.microsoft.card.adaptive"
        );
        assert_eq!(teams_val["attachments"][0]["content"]["type"], "AdaptiveCard");
        assert_eq!(teams_val["attachments"][0]["content"]["version"], "1.4");
        let teams = serde_json::to_string_pretty(&teams_val).expect("serialize Teams card");
        assert_aggregate_privacy(&teams);

        let discord_val = payload.to_discord_embed();
        assert!(discord_val.get("content").is_some());
        assert_eq!(discord_val["embeds"].as_array().map(Vec::len), Some(1));
        assert!(discord_val["embeds"][0]["fields"].as_array().is_some_and(|f| f.len() == 4));
        let discord = serde_json::to_string_pretty(&discord_val).expect("serialize Discord embed");
        assert_aggregate_privacy(&discord);
    }

    #[test]
    fn digest_respects_quiet_hours_and_middle_east_working_week() {
        let (_repo, summary) = scan_secret_author_repo();
        let rt = runtime();

        for (channel, hook) in [
            (NotifyChannel::Slack, "https://hooks.slack.com/services/T000/B000/SECRET"),
            (
                NotifyChannel::Teams,
                "https://acme.webhook.office.com/webhookb2/abc/IncomingWebhook/def",
            ),
            (NotifyChannel::Discord, "https://discord.com/api/webhooks/123456/token"),
        ] {
            let mut policy = Policy::from_preset(Preset::Balanced);
            policy.notify.channel = Some(channel);
            policy.notify.digest = DigestCadence::Weekly;
            policy.notify.working_week =
                vec![Weekday::Mon, Weekday::Tue, Weekday::Wed, Weekday::Thu, Weekday::Sat];
            policy.notify.quiet_hours =
                QuietHoursPolicy { start_hour: 18, end_hour: 9, utc_offset_minutes: 0 };

            let mock = MockTransport::with_status(200);

            // Friday (day 1) 12:00 UTC -> non-working day for Middle East week -> 0 requests.
            let friday = rt
                .block_on(send_weekly_digest(
                    &mock,
                    hook,
                    &policy,
                    &summary,
                    SECONDS_PER_DAY + 12 * SECONDS_PER_HOUR,
                    false,
                    false,
                ))
                .expect("friday check");
            assert_eq!(
                friday,
                DigestSendOutcome::Deferred(DigestScheduleDecision::DeferNonWorkingDay {
                    local_weekday: Weekday::Fri
                })
            );
            assert_eq!(mock.recorded(), [] as [HttpRequest; 0]);

            // Monday (day 4) 20:00 UTC -> quiet hours -> 0 requests.
            let quiet = rt
                .block_on(send_weekly_digest(
                    &mock,
                    hook,
                    &policy,
                    &summary,
                    4 * SECONDS_PER_DAY + 20 * SECONDS_PER_HOUR,
                    false,
                    false,
                ))
                .expect("quiet check");
            assert_eq!(
                quiet,
                DigestSendOutcome::Deferred(DigestScheduleDecision::DeferQuietHours {
                    local_hour: 20
                })
            );
            assert_eq!(mock.recorded(), [] as [HttpRequest; 0]);

            // Saturday (day 2) 11:00 UTC -> working day outside quiet hours -> exactly 1 POST.
            let sent = rt
                .block_on(send_weekly_digest(
                    &mock,
                    hook,
                    &policy,
                    &summary,
                    2 * SECONDS_PER_DAY + 11 * SECONDS_PER_HOUR,
                    false,
                    false,
                ))
                .expect("saturday send");
            assert_eq!(sent, DigestSendOutcome::Sent { status: 200 });
            let reqs = mock.recorded();
            assert_eq!(reqs.len(), 1);
            assert_eq!(reqs[0].method, HttpMethod::Post);
            assert_eq!(reqs[0].url, hook);
            let body = reqs[0].body.as_deref().expect("json body");
            let parsed: Value = serde_json::from_str(body).expect("valid json");
            match channel {
                NotifyChannel::Slack => {
                    assert!(parsed.get("text").is_some());
                    assert!(
                        parsed
                            .get("blocks")
                            .and_then(Value::as_array)
                            .is_some_and(|b| !b.is_empty())
                    );
                }
                NotifyChannel::Teams => {
                    assert_eq!(parsed["attachments"][0]["content"]["version"], "1.4");
                }
                NotifyChannel::Discord => {
                    assert!(
                        parsed
                            .get("embeds")
                            .and_then(Value::as_array)
                            .is_some_and(|e| !e.is_empty())
                    );
                }
            }
        }
    }

    #[test]
    fn digest_rejects_untrusted_webhook_origins() {
        let (_repo, summary) = scan_secret_author_repo();
        let policy = Policy::from_preset(Preset::Balanced);
        let mock = MockTransport::with_status(200);
        let rt = runtime();

        for bad_url in [
            "https://evil.example.com/hook",
            "http://hooks.slack.com/services/T/B/S",
            "https://hooks.slack.com.evil.example/services/T/B/S",
            "https://user:pass@hooks.slack.com/services/T/B/S",
            "https://slack.com/api/chat.postMessage",
        ] {
            let err = rt
                .block_on(send_weekly_digest(
                    &mock,
                    bad_url,
                    &policy,
                    &summary,
                    4 * SECONDS_PER_DAY + 11 * SECONDS_PER_HOUR,
                    false,
                    false,
                ))
                .expect_err("untrusted Slack webhook must be rejected");
            assert!(err.to_string().contains("untrusted URL"), "{bad_url}: {err}");
        }
        assert_eq!(mock.recorded(), [] as [HttpRequest; 0]);

        // A Slack incoming webhook is allowed.
        validate_slack_webhook_url("https://hooks.slack.com/services/T000/B000/XXXX", false)
            .expect("valid slack webhook");
        let ok = rt
            .block_on(send_weekly_digest(
                &mock,
                "https://hooks.slack.com/services/T000/B000/XXXX",
                &policy,
                &summary,
                4 * SECONDS_PER_DAY + 11 * SECONDS_PER_HOUR,
                false,
                false,
            ))
            .expect("incoming webhook should be allowed");
        assert_eq!(ok, DigestSendOutcome::Sent { status: 200 });
        assert_eq!(mock.recorded().len(), 1);
    }

    #[test]
    fn teams_and_discord_webhook_allowlists_are_strict() {
        for ok_teams in [
            "https://contoso.webhook.office.com/webhookb2/id/IncomingWebhook/secret",
            "https://prod-12.westus.logic.azure.com/workflows/abc/triggers/manual/paths/invoke",
            "https://default123.environment.api.powerplatform.com/powerautomate/automations/direct/workflows/xyz",
        ] {
            validate_teams_webhook_url(ok_teams, false).expect("valid teams webhook");
        }
        for bad_teams in [
            "http://contoso.webhook.office.com/webhookb2/id",
            "https://webhook.office.com/webhookb2/id",
            "https://.webhook.office.com/webhookb2/id",
            "https://contoso.webhook.office.com.evil.example/hook",
            "https://contoso.logic.azure.com:8443/workflows/abc",
            "https://user:pass@contoso.webhook.office.com/webhookb2/id",
            "https://contoso.api.powerplatform.com/",
            "https://evil.example.com/hook",
        ] {
            assert!(
                validate_teams_webhook_url(bad_teams, false).is_err(),
                "must reject Teams URL `{bad_teams}`"
            );
        }

        for ok_discord in [
            "https://discord.com/api/webhooks/123456789/abcdef",
            "https://discordapp.com/api/webhooks/123456789/abcdef",
        ] {
            validate_discord_webhook_url(ok_discord, false).expect("valid discord webhook");
        }
        for bad_discord in [
            "http://discord.com/api/webhooks/123/abc",
            "https://discord.com/api/webhooks/",
            "https://discord.com/api/v10/channels/123/messages",
            "https://discord.com.evil.example/api/webhooks/123/abc",
            "https://sub.discord.com/api/webhooks/123/abc",
            "https://discord.com:4430/api/webhooks/123/abc",
            "https://user:pass@discord.com/api/webhooks/123/abc",
        ] {
            assert!(
                validate_discord_webhook_url(bad_discord, false).is_err(),
                "must reject Discord URL `{bad_discord}`"
            );
        }
    }

    #[test]
    fn default_webhook_env_and_cli_channel_override() {
        assert_eq!(default_webhook_env(NotifyChannel::Slack), "FOGLINE_SLACK_WEBHOOK_URL");
        assert_eq!(default_webhook_env(NotifyChannel::Teams), "FOGLINE_TEAMS_WEBHOOK_URL");
        assert_eq!(default_webhook_env(NotifyChannel::Discord), "FOGLINE_DISCORD_WEBHOOK_URL");

        let (repo, _summary) = scan_secret_author_repo();
        for ch in [DigestChannelArg::Slack, DigestChannelArg::Teams, DigestChannelArg::Discord] {
            run_digest_command(&DigestCliArgs {
                db: None,
                path: repo.path.clone(),
                months: 0,
                policy_file: None,
                channel: Some(ch),
                webhook_env: None,
                dry_run: true,
                now_unix: Some(4 * SECONDS_PER_DAY + 11 * SECONDS_PER_HOUR),
                force: false,
            })
            .expect("dry-run digest succeeds");
        }
    }

    #[test]
    fn digest_force_overrides_schedule_and_surfaces_http_error() {
        let (_repo, summary) = scan_secret_author_repo();
        let policy = Policy::from_preset(Preset::Balanced);
        let mock = MockTransport::with_status(500);
        let rt = runtime();
        let err = rt
            .block_on(send_weekly_digest(
                &mock,
                "https://hooks.slack.com/services/T/B/S",
                &policy,
                &summary,
                4 * SECONDS_PER_DAY + 22 * SECONDS_PER_HOUR,
                true,
                false,
            ))
            .expect_err("HTTP 500 must error");
        assert!(err.to_string().contains("HTTP 500"), "{err}");
        assert_eq!(mock.recorded().len(), 1);
    }
}
