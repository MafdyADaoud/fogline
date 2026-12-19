//! `fogline digest`: render and send team-level weekly Slack digests.
//!
//! Digests are strictly aggregate-only (no member names, emails, individual scores or source
//! snippets) and respect `notify.working_week` and `notify.quiet_hours`.

use std::env;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use fogline_core::{DigestScheduleDecision, Policy, evaluate_digest_schedule};
use fogline_platforms::transport::{HttpMethod, HttpRequest, HttpTransport, ReqwestTransport};
use serde::Serialize;
use serde_json::{Value, json};
use url::Url;

use crate::policy_cmd::{load_policy_file, load_repo_policy_or_default};
use crate::scan::{ScanSummary, run_scan_pipeline};

const MAX_TOP_MODULES: usize = 5;
const SLACK_HOOK_HOST: &str = "hooks.slack.com";
const SLACK_POST_MESSAGE_URL: &str = "https://slack.com/api/chat.postMessage";

/// CLI arguments for `fogline digest`.
pub struct DigestCliArgs {
    /// Repository root path.
    pub path: PathBuf,
    /// Months of history to scan (`0` reads full history).
    pub months: u32,
    /// Optional explicit `.fogline.yml` policy file path.
    pub policy_file: Option<PathBuf>,
    /// Environment variable holding the Slack incoming webhook URL.
    pub webhook_env: String,
    /// Print the Slack Block Kit JSON payload without sending an HTTP request.
    pub dry_run: bool,
    /// Optional Unix timestamp override (seconds since epoch) for deterministic scheduling.
    pub now_unix: Option<i64>,
    /// Send even when outside `notify.working_week` or inside `notify.quiet_hours`.
    pub force: bool,
}

/// Team-level summary row for an uncovered critical module in a Slack digest.
///
/// Contains no member identifiers or individual scores.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct DigestModuleEntry {
    /// Repository-relative module root path.
    pub root_path: String,
    /// Count of experts (`score >= expert_threshold`).
    pub experts: u32,
    /// Required minimum experts from policy.
    pub min_experts: u32,
    /// Highest member score on the module (anonymous, without a name).
    pub best_score: f64,
    /// Expert score threshold from policy.
    pub expert_threshold: f64,
    /// Fraction of module lines attributed to AI (`0.0..=1.0`).
    pub ai_share: f64,
    /// Comprehension debt score.
    pub comprehension_debt: f64,
}

/// Aggregate-only payload used to render a weekly Slack digest.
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
                best_score: m.best_score,
                expert_threshold: summary.expert_threshold,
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

    /// Render this payload as a Slack Block Kit JSON message.
    #[must_use]
    pub fn to_slack_block_kit(&self) -> Value {
        let coverage_text = self.understanding_coverage.map_or_else(
            || "n/a (0 critical)".to_string(),
            |uc| {
                format!(
                    "{:.1}% ({}/{})",
                    uc * 100.0,
                    self.covered_critical_modules,
                    self.critical_modules
                )
            },
        );
        let fallback_text = format!(
            "Fogline weekly digest for {}: coverage {}, AI share {:.1}%, {} commits scanned, {} uncovered critical modules.",
            self.repo_name,
            coverage_text,
            self.ai_share * 100.0,
            self.commits_scanned,
            self.critical_modules.saturating_sub(self.covered_critical_modules)
        );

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
                "text": "Team-level aggregate only — no names, emails, individual scores or code snippets."
            }]
        }));

        json!({
            "text": fallback_text,
            "blocks": blocks
        })
    }
}

fn render_modules_block(payload: &SlackDigestPayload) -> Value {
    use std::fmt::Write as _;

    if payload.top_uncovered_critical.is_empty() {
        let message = if payload.critical_modules == 0 {
            "No critical modules detected in this scan window.".to_string()
        } else {
            "All critical modules currently meet the configured expert threshold.".to_string()
        };
        return json!({
            "type": "section",
            "text": { "type": "mrkdwn", "text": message }
        });
    }

    let mut text = String::from("*Top uncovered critical modules*\n");
    for m in &payload.top_uncovered_critical {
        let _ = writeln!(
            text,
            "• `{}` — experts {}/{} | best {:.2} / {:.2} | AI {:.1}% | debt {:.2}",
            m.root_path,
            m.experts,
            m.min_experts,
            m.best_score,
            m.expert_threshold,
            m.ai_share * 100.0,
            m.comprehension_debt
        );
    }

    json!({
        "type": "section",
        "text": { "type": "mrkdwn", "text": text.trim_end() }
    })
}

/// Outcome of attempting to deliver a weekly Slack digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DigestSendOutcome {
    /// Digest HTTP POST succeeded with a 2xx status code.
    Sent {
        /// Numeric HTTP response status.
        status: u16,
    },
    /// Digest was deferred because of working-week or quiet-hours rules.
    Deferred(DigestScheduleDecision),
    /// Digests are disabled (`digest: off` or non-Slack channel).
    SkippedDisabled,
}

/// Validate that `webhook_url` points to a trusted Slack endpoint unless `allow_custom_url` is set.
///
/// # Errors
///
/// Returns an error if the URL is invalid or points outside `https://hooks.slack.com/` and
/// `https://slack.com/api/chat.postMessage`.
pub fn validate_slack_webhook_url(webhook_url: &str, allow_custom_url: bool) -> Result<()> {
    let parsed = Url::parse(webhook_url).context("invalid Slack webhook URL")?;
    if allow_custom_url {
        if parsed.scheme() != "https" && parsed.scheme() != "http" {
            bail!("custom webhook URL must use http or https");
        }
        return Ok(());
    }

    if webhook_url == SLACK_POST_MESSAGE_URL {
        return Ok(());
    }

    let is_slack_hook = parsed.scheme() == "https"
        && parsed.host_str() == Some(SLACK_HOOK_HOST)
        && parsed.username().is_empty()
        && parsed.password().is_none()
        && parsed.port().is_none()
        && parsed.path().starts_with('/')
        && parsed.path().len() > 1;
    if !is_slack_hook {
        bail!(
            "refusing to send digest to untrusted URL `{}`; expected `https://hooks.slack.com/...` or `{SLACK_POST_MESSAGE_URL}`",
            parsed.origin().ascii_serialization()
        );
    }
    Ok(())
}

/// Evaluate schedule rules and POST a team-level Slack Block Kit digest when permitted.
///
/// When `force` is `false` and the timestamp falls outside `notify.working_week` or inside
/// `notify.quiet_hours` (or digests are disabled), returns immediately with **0 HTTP requests**.
///
/// # Errors
///
/// Returns an error if the webhook URL fails validation, JSON serialization fails, the HTTP
/// transport errors, or Slack responds with a non-2xx status code.
pub async fn send_weekly_digest<T: HttpTransport>(
    transport: &T,
    webhook_url: &str,
    policy: &Policy,
    summary: &ScanSummary,
    now_unix_secs: i64,
    force: bool,
    allow_custom_url: bool,
) -> Result<DigestSendOutcome> {
    validate_slack_webhook_url(webhook_url, allow_custom_url)?;

    let decision = evaluate_digest_schedule(&policy.notify, now_unix_secs);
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

    let payload = SlackDigestPayload::from_summary(summary).to_slack_block_kit();
    let body = serde_json::to_string(&payload).context("failed to serialize Slack digest JSON")?;
    let req = HttpRequest {
        method: HttpMethod::Post,
        url: webhook_url.to_string(),
        headers: vec![("content-type".to_string(), "application/json".to_string())],
        body: Some(body),
    };
    let resp = transport.send(req).await.context("failed to send Slack digest request")?;
    if !(200..300).contains(&resp.status) {
        bail!("Slack webhook returned HTTP {}", resp.status);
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
    let now_unix_secs = args.now_unix.unwrap_or_else(current_unix_secs);
    let summary = run_scan_pipeline(&args.path, args.months, None, false)?;

    if args.dry_run {
        let decision = evaluate_digest_schedule(&resolved.policy.notify, now_unix_secs);
        let rendered = serde_json::to_string_pretty(
            &SlackDigestPayload::from_summary(&summary).to_slack_block_kit(),
        )
        .context("failed to format Slack digest JSON")?;
        println!("{rendered}");
        if decision != DigestScheduleDecision::SendNow && !args.force {
            eprintln!(
                "note: schedule decision at {now_unix_secs} is {}",
                format_decision(decision)
            );
        }
        return Ok(());
    }

    let decision = evaluate_digest_schedule(&resolved.policy.notify, now_unix_secs);
    if !args.force && decision != DigestScheduleDecision::SendNow {
        println!("Digest not sent: {}", format_decision(decision));
        return Ok(());
    }

    let webhook_url = env::var(&args.webhook_env).with_context(|| {
        format!(
            "missing Slack webhook URL in environment variable `{}`; pass --dry-run to preview",
            args.webhook_env
        )
    })?;
    let transport = ReqwestTransport::new().context("failed to initialize HTTP client")?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("failed to start async runtime")?;
    let outcome = rt.block_on(send_weekly_digest(
        &transport,
        &webhook_url,
        &resolved.policy,
        &summary,
        now_unix_secs,
        args.force,
        false,
    ))?;
    match outcome {
        DigestSendOutcome::Sent { status } => {
            println!("Sent weekly Slack digest for `{}` (HTTP {status}).", summary.repo_name);
        }
        DigestSendOutcome::Deferred(d) => println!("Digest deferred: {}", format_decision(d)),
        DigestSendOutcome::SkippedDisabled => {
            println!("Digest skipped: {}", format_decision(DigestScheduleDecision::SkipDisabled));
        }
    }
    Ok(())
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
            "disabled (`notify.digest: off` or non-Slack channel)".to_string()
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

    #[test]
    fn digest_payload_is_team_level_only_and_leaks_no_author_identity() {
        let (_repo, summary) = scan_secret_author_repo();
        let payload = SlackDigestPayload::from_summary(&summary);
        let rendered = serde_json::to_string_pretty(&payload.to_slack_block_kit())
            .expect("serialize Slack block kit");
        let lower = rendered.to_lowercase();

        assert!(rendered.contains("src/payments"), "missing module path:\n{rendered}");
        assert!(rendered.contains("Understanding coverage"), "missing coverage:\n{rendered}");
        assert!(rendered.contains("AI share"), "missing AI share:\n{rendered}");
        assert!(rendered.contains("0.0%"), "missing numeric metrics:\n{rendered}");

        for forbidden in ["alice", "secretperson", "@example.com", "pub fn charge"] {
            assert!(!lower.contains(forbidden), "digest leaks `{forbidden}`:\n{rendered}");
        }
    }

    #[test]
    fn digest_respects_quiet_hours_and_middle_east_working_week() {
        let (_repo, summary) = scan_secret_author_repo();
        let mut policy = Policy::from_preset(Preset::Balanced);
        policy.notify.channel = Some(NotifyChannel::Slack);
        policy.notify.digest = DigestCadence::Weekly;
        policy.notify.working_week =
            vec![Weekday::Mon, Weekday::Tue, Weekday::Wed, Weekday::Thu, Weekday::Sat];
        policy.notify.quiet_hours =
            QuietHoursPolicy { start_hour: 18, end_hour: 9, utc_offset_minutes: 0 };
        let hook = "https://hooks.slack.com/services/T000/B000/SECRET";

        let rt = runtime();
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
            DigestSendOutcome::Deferred(DigestScheduleDecision::DeferQuietHours { local_hour: 20 })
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
        assert!(parsed.get("text").is_some());
        assert!(parsed.get("blocks").and_then(Value::as_array).is_some_and(|b| !b.is_empty()));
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
            "https://slack.com/api/chat.postMessage?extra=1",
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
                .expect_err("untrusted webhook must be rejected");
            assert!(err.to_string().contains("untrusted URL"), "{bad_url}: {err}");
        }
        assert_eq!(mock.recorded(), [] as [HttpRequest; 0]);

        // Slack Web API endpoint is allowed.
        let ok = rt
            .block_on(send_weekly_digest(
                &mock,
                SLACK_POST_MESSAGE_URL,
                &policy,
                &summary,
                4 * SECONDS_PER_DAY + 11 * SECONDS_PER_HOUR,
                false,
                false,
            ))
            .expect("chat.postMessage should be allowed");
        assert_eq!(ok, DigestSendOutcome::Sent { status: 200 });
        assert_eq!(mock.recorded().len(), 1);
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
