//! Merge gates: evaluate the policy, honour `/fogline bypass <reason>`, write `audit_log` and
//! publish a check run.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use fogline_core::{GateBypassInput, GateDecision, Policy, PrGateInput, evaluate_gate};
use fogline_git::{CommitStats, walk_range};
use fogline_platforms::{
    CheckConclusion, CheckRunRequest, CheckStatus, CodePlatform, PullRequestRef,
    parse_bypass_command,
};
use fogline_store::{AuditLogRecord, Store};
use serde_json::json;

use crate::error::{FlowError, ResultExt as _};
use crate::pr::total_changed_lines;
use crate::simulate::commit_ai_share;

/// Check run display name published to code hosting platforms.
pub const GATE_CHECK_NAME: &str = "Fogline comprehension gate";

/// Runtime options controlling [`run_gate_check`].
#[derive(Debug, Clone)]
pub struct GateOptions {
    /// Local checkout used to derive AI share from git attribution metadata.
    pub repo_root: Option<PathBuf>,
    /// The repository's `repos.root_path` in the store, for a server whose repositories are not
    /// named after a local path. Without it, `repo_root` is looked up.
    pub stored_root: Option<String>,
    /// Page linked from the check run, such as the one where the author takes the self-check.
    pub details_url: Option<String>,
    /// AI share (`0.0..=1.0`) to use instead of reading `repo_root`. [`pr_ai_share`] computes it.
    pub ai_share_override: Option<f64>,
    /// Trusted lowercase `login -> role` mapping (unknown logins default to `"member"`).
    pub role_map: BTreeMap<String, String>,
    /// Skip calling `publish_check_run` while still returning the decision.
    pub dry_run: bool,
    /// Evaluation timestamp in Unix seconds (UTC).
    pub now_secs: i64,
}

impl GateOptions {
    /// Options for a published check at `now_secs`, with no checkout and no trusted roles.
    #[must_use]
    pub const fn new(now_secs: i64) -> Self {
        Self {
            repo_root: None,
            stored_root: None,
            details_url: None,
            ai_share_override: None,
            role_map: BTreeMap::new(),
            dry_run: false,
            now_secs,
        }
    }
}

/// Result returned by [`run_gate_check`].
#[derive(Debug, Clone)]
pub struct GateOutcome {
    /// Evaluated merge-gate decision from [`evaluate_gate`].
    pub decision: GateDecision,
    /// Mapped platform check-run conclusion.
    pub conclusion: CheckConclusion,
    /// Published check run ID (`None` in dry-run mode).
    pub check_run_id: Option<String>,
    /// Audit log entry IDs written for bypass attempts, newest first (empty when none).
    pub audit_log_ids: Vec<String>,
    /// Pull request head commit SHA.
    pub head_sha: String,
}

/// Evaluate merge gates for `pr_ref`, audit any bypass attempt, and publish the check run.
///
/// # Errors
///
/// Returns an error if platform calls, store queries, audit log writes, or check-run publishing
/// fail.
pub async fn run_gate_check<P: CodePlatform, S: Store>(
    platform: &P,
    store: &S,
    policy: &Policy,
    pr_ref: &PullRequestRef,
    options: &GateOptions,
) -> Result<GateOutcome, FlowError> {
    let pr = platform
        .get_pull_request(pr_ref)
        .await
        .with_context(|| format!("failed to fetch PR #{} in {}", pr_ref.number, pr_ref.repo))?;
    let files = platform
        .list_changed_files(pr_ref)
        .await
        .with_context(|| format!("failed to list changed files for PR #{}", pr_ref.number))?;
    let comments = platform
        .list_comments(pr_ref)
        .await
        .with_context(|| format!("failed to list comments for PR #{}", pr_ref.number))?;

    let changed_files: Vec<String> = files.iter().map(|f| f.path.clone()).collect();
    let changed_lines = total_changed_lines(&pr, &files);
    let ai_share = options.ai_share_override.map_or_else(
        || {
            let root = options.repo_root.as_deref();
            root.and_then(|root| pr_ai_share(root, &pr.base_sha, &pr.head_sha).ok()).unwrap_or(0.0)
        },
        |s| s.clamp(0.0, 1.0),
    );
    let self_check_passed = has_self_check(store, options, pr.number).await?;

    let input_without_bypass = PrGateInput {
        changed_files: changed_files.clone(),
        changed_lines,
        ai_share,
        self_check_passed,
        bypass: None,
    };
    let baseline = evaluate_gate(policy, &input_without_bypass);

    // Evaluate every `/fogline bypass` comment, newest first. Each attempt on a blocking gate is
    // audited, and the newest authorized one wins, so a later unauthorized comment can't cancel
    // a lead's bypass and no attempt goes unrecorded.
    let bypass_cmds: Vec<_> = comments.iter().rev().filter_map(parse_bypass_command).collect();
    let mut audit_log_ids = Vec::new();
    let mut accepted: Option<GateDecision> = None;
    let mut newest_rejected: Option<GateDecision> = None;
    for cmd in &bypass_cmds {
        let bp = GateBypassInput {
            actor_login: cmd.actor_login.clone(),
            actor_role: resolve_actor_role(&cmd.actor_login, &options.role_map),
            reason: cmd.reason.clone(),
        };
        let attempt = evaluate_gate(
            policy,
            &PrGateInput { bypass: Some(bp.clone()), ..input_without_bypass.clone() },
        );
        if !attempt.bypass_accepted && attempt.bypass_rejected_reason.is_none() {
            // The gate isn't blocking, so there is nothing to bypass.
            continue;
        }
        audit_log_ids.push(
            record_bypass_audit(
                store,
                pr_ref,
                &pr.head_sha,
                cmd,
                &bp,
                &baseline,
                &attempt,
                options.now_secs,
            )
            .await?,
        );
        if attempt.bypass_accepted {
            accepted.get_or_insert(attempt);
        } else {
            newest_rejected.get_or_insert(attempt);
        }
    }
    let decision = accepted.or(newest_rejected).unwrap_or(baseline);

    let conclusion = map_check_conclusion(decision.check_conclusion);
    let check_run_id = if options.dry_run {
        None
    } else {
        let published = platform
            .publish_check_run(
                &pr_ref.repo,
                &CheckRunRequest {
                    name: GATE_CHECK_NAME.to_string(),
                    head_sha: pr.head_sha.clone(),
                    status: CheckStatus::Completed,
                    conclusion: Some(conclusion),
                    title: check_title(&decision),
                    summary: check_summary(&decision, changed_lines, ai_share),
                    details_url: options.details_url.clone(),
                },
            )
            .await
            .with_context(|| format!("failed to publish check run for PR #{}", pr_ref.number))?;
        Some(published.id)
    };

    Ok(GateOutcome { decision, conclusion, check_run_id, audit_log_ids, head_sha: pr.head_sha })
}

/// Only a self-check stored for this same repository counts; without a name or a checkout there is
/// nothing to match against, so the gate stays closed.
async fn has_self_check<S: Store>(
    store: &S,
    options: &GateOptions,
    pull_number: u64,
) -> Result<bool, FlowError> {
    let local = || options.repo_root.as_deref().map(canonical_root_string);
    let Some(root) = options.stored_root.clone().or_else(local) else {
        return Ok(false);
    };
    store
        .has_completed_self_check(&root, &format!("pr:{pull_number}"))
        .await
        .context("failed to query self-check completion status")
}

#[allow(clippy::too_many_arguments)]
async fn record_bypass_audit<S: Store>(
    store: &S,
    pr_ref: &PullRequestRef,
    head_sha: &str,
    cmd: &fogline_platforms::BypassCommand,
    bp: &GateBypassInput,
    baseline: &GateDecision,
    decision: &GateDecision,
    now_secs: i64,
) -> Result<String, FlowError> {
    let action = if decision.bypass_accepted { "gate_bypass" } else { "gate_bypass_rejected" };
    let target = format!("{}#{}", pr_ref.repo, pr_ref.number);
    let id = format!(
        "gate_bypass:{}:{}:{head_sha}:{}:{action}",
        pr_ref.repo, pr_ref.number, cmd.comment_id
    );
    let before_json = json!({
        "head_sha": head_sha,
        "matched_rule": baseline.matched_rule,
        "mode": baseline.mode,
        "verdict": baseline.verdict.as_str(),
    })
    .to_string();
    let after_json = json!({
        "head_sha": head_sha,
        "comment_id": cmd.comment_id,
        "actor_role": bp.actor_role,
        "matched_rule": decision.matched_rule,
        "verdict": decision.verdict.as_str(),
        "check_conclusion": decision.check_conclusion,
        "bypass_accepted": decision.bypass_accepted,
        "bypass_rejected_reason": decision.bypass_rejected_reason,
        "reason": cmd.reason,
    })
    .to_string();
    store
        .record_audit_log(&AuditLogRecord {
            id: id.clone(),
            actor_id: cmd.actor_login.clone(),
            action: action.to_string(),
            target,
            before_json: Some(before_json),
            after_json: Some(after_json),
            at: now_secs,
        })
        .await
        .context("failed to record gate bypass in audit_log")?;
    Ok(id)
}

/// Map a `fogline_core::GateDecision::check_conclusion` string to [`CheckConclusion`].
#[must_use]
pub fn map_check_conclusion(label: &str) -> CheckConclusion {
    match label {
        "success" => CheckConclusion::Success,
        "skipped" => CheckConclusion::Skipped,
        "action_required" => CheckConclusion::ActionRequired,
        "failure" => CheckConclusion::Failure,
        _ => CheckConclusion::Neutral,
    }
}

/// Resolve a commenter's role solely from a trusted mapping, defaulting to `"member"`.
#[must_use]
pub fn resolve_actor_role(login: &str, role_map: &BTreeMap<String, String>) -> String {
    role_map.get(&login.to_ascii_lowercase()).cloned().unwrap_or_else(|| "member".to_string())
}

/// The repo root string that `fogline scan` and `fogline check` store in `repos.root_path`.
fn canonical_root_string(path: &Path) -> String {
    path.canonicalize().unwrap_or_else(|_| path.to_path_buf()).to_string_lossy().into_owned()
}

/// Share of the lines added between `base_sha` and `head_sha` that are attributed to AI.
///
/// [`run_gate_check`] treats a failure here as no AI at all, which can open a gate that depends on
/// the AI share. A caller that can try again later should call this first and pass the result as
/// [`GateOptions::ai_share_override`].
///
/// # Errors
///
/// Returns an error if either commit is missing from the checkout or can't be read.
pub fn pr_ai_share(repo_root: &Path, base_sha: &str, head_sha: &str) -> Result<f64, FlowError> {
    let commits = walk_range(repo_root, base_sha, head_sha)
        .context("failed to read the pull request's commits")?;
    let sum = |lines: fn(&CommitStats) -> u64| {
        commits.iter().fold(0_u64, |total, commit| total.saturating_add(lines(commit)))
    };
    Ok(commit_ai_share(sum(|c| c.ai_lines), sum(|c| c.human_lines), sum(|c| c.unknown_lines)))
}

fn check_title(decision: &GateDecision) -> String {
    match &decision.matched_rule {
        Some(rule) => format!("Fogline gate `{rule}`: {}", decision.verdict.as_str()),
        None => format!("Fogline gate: {}", decision.verdict.as_str()),
    }
}

fn check_summary(decision: &GateDecision, changed_lines: u64, ai_share: f64) -> String {
    let rule = decision.matched_rule.as_deref().unwrap_or("(none)");
    format!(
        "{}\n\n- **Rule:** `{rule}`\n- **Mode:** `{:?}`\n- **Verdict:** `{}`\n- **Changed lines:** {changed_lines}\n- **AI share:** {:.1}%",
        decision.reason,
        decision.mode,
        decision.verdict.as_str(),
        ai_share * 100.0
    )
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};

    use fogline_core::policy::{BypassPolicy, GateCondition, GateMode, GateRule, Preset};
    use fogline_git::{AttributionSource, FileStat};
    use fogline_platforms::github::{GitHubActionAdapter, GitHubActionConfig};
    use fogline_platforms::transport::{
        HttpMethod, HttpRequest, HttpResponse, HttpTransport, TransportFuture,
    };
    use fogline_platforms::{
        AdapterMode, ChangedFile, CheckRunResult, PlatformError, PlatformFuture, PlatformUser,
        PrComment, PrReview, PrState, PullRequest, RepoRef, UpsertCommentOutcome,
    };
    use serde_json::{Value, json};

    use crate::simulate::simulate_policy_on_commits;

    use fogline_store::{
        MemberConsent, MemberRecord, MemberRole, NewSelfCheck, OrgEncryptionKey, RepoRecord,
        SelfCheckSubmission, SqliteStore,
    };

    use super::*;

    static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(0);

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(name: &str) -> Self {
            let seq = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir()
                .join(format!("fogline-gate-{name}-{}-{seq}", std::process::id()));
            if dir.exists() {
                let _ = fs::remove_dir_all(&dir);
            }
            fs::create_dir_all(&dir).expect("mkdir temp");
            Self { path: dir }
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    struct MockPlatform {
        pr: PullRequest,
        files: Vec<ChangedFile>,
        comments: Vec<PrComment>,
        published: Arc<Mutex<Vec<CheckRunRequest>>>,
    }

    impl CodePlatform for MockPlatform {
        fn platform_kind(&self) -> fogline_core::policy::Platform {
            fogline_core::policy::Platform::Github
        }

        fn mode(&self) -> AdapterMode {
            AdapterMode::App
        }

        fn get_pull_request<'a>(
            &'a self,
            _pr: &'a PullRequestRef,
        ) -> PlatformFuture<'a, PullRequest> {
            let pr = self.pr.clone();
            Box::pin(async move { Ok(pr) })
        }

        fn list_changed_files<'a>(
            &'a self,
            _pr: &'a PullRequestRef,
        ) -> PlatformFuture<'a, Vec<ChangedFile>> {
            let files = self.files.clone();
            Box::pin(async move { Ok(files) })
        }

        fn list_comments<'a>(
            &'a self,
            _pr: &'a PullRequestRef,
        ) -> PlatformFuture<'a, Vec<PrComment>> {
            let comments = self.comments.clone();
            Box::pin(async move { Ok(comments) })
        }

        fn upsert_marked_comment<'a>(
            &'a self,
            _pr: &'a PullRequestRef,
            _marker: &'a str,
            _body: &'a str,
        ) -> PlatformFuture<'a, UpsertCommentOutcome> {
            Box::pin(async move { Err(PlatformError::Transport("unused".into())) })
        }

        fn list_reviews<'a>(
            &'a self,
            _pr: &'a PullRequestRef,
        ) -> PlatformFuture<'a, Vec<PrReview>> {
            Box::pin(async move { Ok(Vec::new()) })
        }

        fn publish_check_run<'a>(
            &'a self,
            _repo: &'a RepoRef,
            check: &'a CheckRunRequest,
        ) -> PlatformFuture<'a, CheckRunResult> {
            self.published.lock().expect("lock").push(check.clone());
            let conclusion = check.conclusion;
            Box::pin(async move {
                Ok(CheckRunResult {
                    id: "check-1".to_string(),
                    html_url: None,
                    status: CheckStatus::Completed,
                    conclusion,
                })
            })
        }

        fn get_file_content<'a>(
            &'a self,
            _repo: &'a RepoRef,
            _git_ref: &'a str,
            _path: &'a str,
        ) -> PlatformFuture<'a, Option<String>> {
            Box::pin(async move { Ok(None) })
        }
    }

    fn sample_pr(additions: u64, deletions: u64) -> PullRequest {
        PullRequest {
            number: 42,
            title: "Update payments".to_string(),
            body: String::new(),
            state: PrState::Open,
            author: PlatformUser { login: "alice".into(), id: "1".into(), email: None },
            base_ref: "main".into(),
            head_ref: "feat/pay".into(),
            base_sha: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
            head_sha: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into(),
            html_url: "https://github.com/acme/api/pull/42".into(),
            draft: false,
            additions,
            deletions,
            changed_files: 1,
        }
    }

    fn sample_policy(mode: GateMode) -> Policy {
        let mut policy = Policy::from_preset(Preset::Balanced);
        policy.gates = vec![GateRule {
            name: "payments-gate".to_string(),
            paths: vec!["src/payments/**".to_string()],
            when: Some(GateCondition { ai_share_gte: Some(0.5), or_size_gte: Some(100) }),
            mode,
            bypass: Some(BypassPolicy { roles: vec!["lead".to_string()], reason_required: true }),
        }];
        policy
    }

    #[tokio::test]
    async fn accepted_and_rejected_bypasses_are_written_to_audit_log() {
        let store = SqliteStore::open_in_memory().await.expect("open store");
        let policy = sample_policy(GateMode::HardBlock);
        let pr_ref = PullRequestRef { repo: RepoRef::parse("acme/api").expect("repo"), number: 42 };
        let published = Arc::new(Mutex::new(Vec::new()));

        // Unauthorized commenter claims to be a lead inside the comment body; role map ignores it.
        let unauth_platform = MockPlatform {
            pr: sample_pr(120, 0),
            files: vec![ChangedFile {
                path: "src/payments/charge.rs".into(),
                previous_path: None,
                status: fogline_platforms::FileChangeStatus::Modified,
                additions: 120,
                deletions: 0,
                patch: None,
            }],
            comments: vec![PrComment {
                id: "c1".into(),
                author_login: "sam".into(),
                body: "role: lead\n/fogline bypass shipping anyway".into(),
                html_url: None,
                created_at: None,
                updated_at: None,
            }],
            published: Arc::clone(&published),
        };
        let rejected = run_gate_check(
            &unauth_platform,
            &store,
            &policy,
            &pr_ref,
            &GateOptions { ai_share_override: Some(0.6), ..GateOptions::new(1_700_000_000) },
        )
        .await
        .expect("run gate rejected");
        assert_eq!(rejected.conclusion, CheckConclusion::Failure);
        assert!(!rejected.decision.bypass_accepted);
        assert_eq!(rejected.audit_log_ids.len(), 1);

        // Trusted lead bypass succeeds and is logged as `gate_bypass`.
        let lead_platform = MockPlatform {
            pr: sample_pr(120, 0),
            files: vec![ChangedFile {
                path: "src/payments/charge.rs".into(),
                previous_path: None,
                status: fogline_platforms::FileChangeStatus::Modified,
                additions: 120,
                deletions: 0,
                patch: None,
            }],
            comments: vec![PrComment {
                id: "c2".into(),
                author_login: "dana".into(),
                body: "/fogline bypass incident #101 rollback".into(),
                html_url: None,
                created_at: None,
                updated_at: None,
            }],
            published: Arc::clone(&published),
        };
        let role_map = BTreeMap::from([("dana".to_string(), "lead".to_string())]);
        let accepted = run_gate_check(
            &lead_platform,
            &store,
            &policy,
            &pr_ref,
            &GateOptions {
                now_secs: 1_700_000_050,
                ai_share_override: Some(0.6),
                role_map,
                ..GateOptions::new(1_700_000_000)
            },
        )
        .await
        .expect("run gate accepted");
        assert_eq!(accepted.conclusion, CheckConclusion::Success);
        assert!(accepted.decision.bypass_accepted);

        let logs = store.list_audit_logs(Some("acme/api#42")).await.expect("list logs");
        assert_eq!(logs.len(), 2);
        assert_eq!(logs[0].actor_id, "sam");
        assert_eq!(logs[0].action, "gate_bypass_rejected");
        assert_eq!(logs[1].actor_id, "dana");
        assert_eq!(logs[1].action, "gate_bypass");
        assert!(
            logs[1].after_json.as_deref().is_some_and(|j| j.contains("incident #101 rollback"))
        );
        assert!(logs[1].after_json.as_deref().is_some_and(|j| j.contains("payments-gate")));
    }

    #[tokio::test]
    async fn later_unauthorized_bypass_neither_cancels_a_lead_bypass_nor_skips_the_audit() {
        let store = SqliteStore::open_in_memory().await.expect("open store");
        let policy = sample_policy(GateMode::HardBlock);
        let pr_ref = PullRequestRef { repo: RepoRef::parse("acme/api").expect("repo"), number: 42 };
        let comment = |id: &str, login: &str, body: &str| PrComment {
            id: id.into(),
            author_login: login.into(),
            body: body.into(),
            html_url: None,
            created_at: None,
            updated_at: None,
        };
        let platform = MockPlatform {
            pr: sample_pr(120, 0),
            files: vec![ChangedFile {
                path: "src/payments/charge.rs".into(),
                previous_path: None,
                status: fogline_platforms::FileChangeStatus::Modified,
                additions: 120,
                deletions: 0,
                patch: None,
            }],
            comments: vec![
                comment("c1", "dana", "/fogline bypass incident #7 rollback"),
                comment("c2", "sam", "/fogline bypass me too"),
            ],
            published: Arc::new(Mutex::new(Vec::new())),
        };
        let outcome = run_gate_check(
            &platform,
            &store,
            &policy,
            &pr_ref,
            &GateOptions {
                ai_share_override: Some(0.6),
                role_map: BTreeMap::from([("dana".to_string(), "lead".to_string())]),
                ..GateOptions::new(1_700_000_000)
            },
        )
        .await
        .expect("run gate");
        assert!(outcome.decision.bypass_accepted, "{:?}", outcome.decision);
        assert_eq!(outcome.conclusion, CheckConclusion::Success);
        assert_eq!(outcome.audit_log_ids.len(), 2);
        let logs = store.list_audit_logs(Some("acme/api#42")).await.expect("logs");
        let mut actions: Vec<_> =
            logs.iter().map(|l| (l.actor_id.as_str(), l.action.as_str())).collect();
        actions.sort_unstable();
        assert_eq!(actions, [("dana", "gate_bypass"), ("sam", "gate_bypass_rejected")]);
    }

    #[tokio::test]
    async fn gate_decisions_match_policy_simulate_across_all_four_modes() {
        let store = SqliteStore::open_in_memory().await.expect("open store");
        let pr_ref = PullRequestRef { repo: RepoRef::parse("acme/api").expect("repo"), number: 42 };
        let commits = vec![CommitStats {
            sha: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into(),
            author_name: "Alice".into(),
            author_email: "alice@example.com".into(),
            committed_at: 1_700_000_000,
            message: "payment retry".into(),
            files: vec![FileStat {
                path: "src/payments/retry.rs".into(),
                lines_added: 80,
                lines_deleted: 40,
                ai_lines: 60,
                human_lines: 20,
                unknown_lines: 0,
            }],
            ai_lines: 60,
            human_lines: 20,
            unknown_lines: 0,
            attribution_source: AttributionSource::GitAi,
            trailer_agent: None,
        }];

        for mode in [GateMode::Off, GateMode::Advisory, GateMode::SoftBlock, GateMode::HardBlock] {
            let policy = sample_policy(mode);
            let sim = simulate_policy_on_commits(&policy, &commits);
            assert_eq!(sim.decisions.len(), 1);
            let sim_decision = &sim.decisions[0];

            let platform = MockPlatform {
                pr: sample_pr(80, 40),
                files: vec![ChangedFile {
                    path: "src/payments/retry.rs".into(),
                    previous_path: None,
                    status: fogline_platforms::FileChangeStatus::Modified,
                    additions: 80,
                    deletions: 40,
                    patch: None,
                }],
                comments: Vec::new(),
                published: Arc::new(Mutex::new(Vec::new())),
            };
            let outcome = run_gate_check(
                &platform,
                &store,
                &policy,
                &pr_ref,
                &GateOptions { ai_share_override: Some(0.75), ..GateOptions::new(1_700_000_000) },
            )
            .await
            .expect("run gate");

            assert_eq!(outcome.decision.verdict, sim_decision.verdict, "mode={mode:?}");
            assert_eq!(outcome.decision.check_conclusion, sim_decision.check_conclusion);
            assert_eq!(outcome.decision.matched_rule, sim_decision.matched_rule);
            assert_eq!(outcome.decision.triggered, sim_decision.triggered);
        }
    }

    #[tokio::test]
    async fn a_server_finds_the_self_check_by_the_stored_name() {
        let store = SqliteStore::open_in_memory().await.expect("open store");
        store
            .upsert_repo(&RepoRecord {
                id: "r1".into(),
                root_path: "github:1".into(),
                name: "acme/api".into(),
                default_branch: "main".into(),
                deployment_mode: "github_app".into(),
            })
            .await
            .expect("repo");
        store
            .upsert_member(&MemberRecord {
                id: "alice".into(),
                display_name: "alice".into(),
                role: MemberRole::Member,
                email: "alice@example.com".into(),
                identities_json: "{}".into(),
                consent: MemberConsent::default(),
                timezone: "UTC".into(),
                working_week_json: "[]".into(),
            })
            .await
            .expect("member");
        store
            .create_self_check(&NewSelfCheck {
                id: "sc1".into(),
                repo_id: "r1".into(),
                pr_or_session_ref: "pr:42".into(),
                member_id: "alice".into(),
                module_ids: Vec::new(),
                questions_json: "[]".into(),
                token_nonce_hash: "nonce".into(),
                token_expires_at: 2_000,
                created_at: 1_000,
            })
            .await
            .expect("self-check");

        let platform = MockPlatform {
            pr: sample_pr(120, 0),
            files: vec![ChangedFile {
                path: "src/payments/charge.rs".into(),
                previous_path: None,
                status: fogline_platforms::FileChangeStatus::Modified,
                additions: 120,
                deletions: 0,
                patch: None,
            }],
            comments: Vec::new(),
            published: Arc::default(),
        };
        let policy = sample_policy(GateMode::HardBlock);
        let pr_ref = PullRequestRef { repo: RepoRef::parse("acme/api").expect("repo"), number: 42 };
        let page = Some("https://fogline.example/check".to_string());
        let conclusion = async |stored_root: &str| {
            let options = GateOptions {
                stored_root: Some(stored_root.to_string()),
                details_url: page.clone(),
                ..GateOptions::new(1_500)
            };
            run_gate_check(&platform, &store, &policy, &pr_ref, &options)
                .await
                .expect("gate")
                .conclusion
        };

        assert_eq!(conclusion("github:1").await, CheckConclusion::Failure, "not taken yet");
        let submission = SelfCheckSubmission {
            self_check_id: "sc1".into(),
            expected_nonce_hash: "nonce".into(),
            answers_json: "[]".into(),
            feedback_json: "[]".into(),
            grade: 0.5,
            seconds_spent: 1,
            completed_at: 1_500,
        };
        let key = OrgEncryptionKey::from_secret("a secret for this test only").expect("key");
        assert!(store.complete_self_check(&submission, &key).await.expect("complete"));
        assert_eq!(conclusion("github:1").await, CheckConclusion::Success);
        assert_eq!(conclusion("github:2").await, CheckConclusion::Failure, "another repository");

        let published = platform.published.lock().expect("lock");
        assert!(published.iter().all(|check| check.details_url == page));
    }

    #[test]
    fn ai_share_counts_the_pull_request_only_and_reports_missing_commits() {
        let dir = TempDir::new("ai-share");
        let p = &dir.path;
        let commit = |file: &str, lines: usize, message: &str| {
            fs::write(p.join(file), "line\n".repeat(lines)).expect("write");
            git(p, &["add", "."]);
            git(p, &["commit", "-q", "-m", message]);
            git_stdout(p, &["rev-parse", "HEAD"])
        };
        git(p, &["init", "-b", "main"]);
        git(p, &["config", "user.name", "Alice"]);
        git(p, &["config", "user.email", "alice@example.com"]);
        let base = commit("old.rs", 500, "old work");
        commit("mine.rs", 10, "by hand");
        let head =
            commit("ai.rs", 30, "with help\n\nCo-authored-by: Claude <noreply@anthropic.com>");

        let share = pr_ai_share(p, &base, &head).expect("share");
        assert!((share - 0.75).abs() < 1e-9, "{share}");
        assert!(pr_ai_share(p, &"a".repeat(40), &head).is_err());
        assert!(pr_ai_share(p, &base, &"b".repeat(40)).is_err());
    }

    type RecordedReq = (HttpMethod, String, Option<String>);

    #[derive(Clone, Default)]
    struct RecordingTransport {
        requests: Arc<Mutex<Vec<RecordedReq>>>,
    }

    impl HttpTransport for RecordingTransport {
        fn send(&self, req: HttpRequest) -> TransportFuture<'_> {
            self.requests.lock().expect("lock").push((
                req.method,
                req.url.clone(),
                req.body.clone(),
            ));
            let resp = if req.method == HttpMethod::Get && req.url.contains("/issues/9/comments") {
                HttpResponse { status: 200, headers: Vec::new(), body: "[]".into() }
            } else if req.method == HttpMethod::Post && req.url.ends_with("/check-runs") {
                HttpResponse {
                    status: 201,
                    headers: Vec::new(),
                    body: json!({
                        "id": 777,
                        "html_url": "https://github.com/acme/api/runs/777",
                        "status": "completed",
                        "conclusion": "failure"
                    })
                    .to_string(),
                }
            } else {
                return Box::pin(async move {
                    Err(PlatformError::Transport(format!("unexpected request: {}", req.url)))
                });
            };
            Box::pin(async move { Ok(resp) })
        }
    }

    fn git(dir: &Path, args: &[&str]) {
        let out = Command::new("git").arg("-C").arg(dir).args(args).output().expect("git");
        assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    }

    fn git_stdout(dir: &Path, args: &[&str]) -> String {
        let out = Command::new("git").arg("-C").arg(dir).args(args).output().expect("git");
        assert!(out.status.success());
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    #[tokio::test]
    async fn action_mode_sends_no_source_code_off_runner() {
        let dir = TempDir::new("action-no-code");
        let p = &dir.path;
        git(p, &["init", "-b", "main"]);
        git(p, &["config", "user.name", "Alice"]);
        git(p, &["config", "user.email", "alice@example.com"]);
        fs::create_dir_all(p.join("src/payments")).expect("mkdir");
        fs::write(
            p.join("src/payments/secret.rs"),
            "const SECRET_TOKEN: &str = \"super-secret\";\n",
        )
        .expect("write base");
        git(p, &["add", "."]);
        git(p, &["commit", "-q", "-m", "base"]);
        let base_sha = git_stdout(p, &["rev-parse", "HEAD"]);

        let mut head_body = String::from("const SECRET_TOKEN: &str = \"ultra-secret-code\";\n");
        for i in 0..110 {
            let _ = std::fmt::Write::write_fmt(
                &mut head_body,
                format_args!("pub fn line_{i}() -> u32 {{ {i} }}\n"),
            );
        }
        fs::write(p.join("src/payments/secret.rs"), head_body).expect("write head");
        git(p, &["add", "."]);
        git(p, &["commit", "-q", "-m", "head"]);
        let head_sha = git_stdout(p, &["rev-parse", "HEAD"]);

        let event_path = p.join("event.json");
        let event = json!({
            "repository": { "full_name": "acme/api" },
            "pull_request": {
                "number": 9,
                "title": "Secret change",
                "body": "",
                "state": "open",
                "user": { "login": "alice", "id": 1 },
                "base": { "ref": "main", "sha": base_sha },
                "head": { "ref": "feat", "sha": head_sha },
                "html_url": "https://github.com/acme/api/pull/9",
                "draft": false,
                "additions": 111,
                "deletions": 1,
                "changed_files": 1
            }
        });
        fs::write(&event_path, event.to_string()).expect("write event");

        let transport = RecordingTransport::default();
        let config = GitHubActionConfig {
            token: "ghs_test".into(),
            event_path,
            repository: RepoRef::parse("acme/api").expect("repo"),
            workspace_dir: p.clone(),
            api_base_url: "https://api.github.com".into(),
        };
        let adapter =
            GitHubActionAdapter::with_transport(config, transport.clone()).expect("adapter");
        let store = SqliteStore::open_in_memory().await.expect("store");
        let policy = sample_policy(GateMode::HardBlock);
        let pr_ref = PullRequestRef { repo: RepoRef::parse("acme/api").expect("repo"), number: 9 };

        let outcome =
            run_gate_check(&adapter, &store, &policy, &pr_ref, &GateOptions::new(1_700_000_000))
                .await
                .expect("action gate");
        assert_eq!(outcome.conclusion, CheckConclusion::Failure);

        let sent = transport.requests.lock().expect("lock").clone();
        assert_eq!(sent.len(), 2);
        assert_eq!(sent[0].0, HttpMethod::Get);
        assert!(sent[0].1.contains("/issues/9/comments"));
        assert_eq!(sent[1].0, HttpMethod::Post);
        assert!(sent[1].1.ends_with("/check-runs"));
        let payload = sent[1].2.as_deref().expect("check-run body");
        assert!(!payload.contains("ultra-secret-code"));
        assert!(!payload.contains("SECRET_TOKEN"));
        let parsed: Value = serde_json::from_str(payload).expect("json");
        assert_eq!(parsed["conclusion"], "failure");
    }
}
