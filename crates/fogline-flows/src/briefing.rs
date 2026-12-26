//! Pull request briefing: one comment per pull request, updated in place on every push.

use std::collections::BTreeSet;
use std::error::Error;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::pin::Pin;

use fogline_core::Policy;
use fogline_llm::{
    LlmCache, LlmProvider, LlmService, PrBriefingInput, PrBriefingOutput, TicketContext,
};
use fogline_parse::ModuleInfo;
use fogline_platforms::{ChangedFile, CodePlatform, PullRequest, PullRequestRef};

use crate::error::{FlowError, ResultExt as _};
use crate::modules::scan_repo_modules;
use crate::pr::{short_sha, total_changed_lines};

/// Hidden HTML marker embedded at the top of every briefing comment so pushes update in place.
pub const BRIEFING_COMMENT_MARKER: &str = "<!-- fogline:briefing -->";

/// Default upper bound on diff characters forwarded to the LLM provider.
pub const DEFAULT_MAX_DIFF_CHARS: usize = 32_000;

/// Runtime options controlling [`run_pr_briefing`].
#[derive(Debug, Clone)]
pub struct BriefingOptions {
    /// Local checkout used to map changed files to detected modules.
    pub repo_root: Option<PathBuf>,
    /// Optional override for `policy.briefing.min_changed_lines`.
    pub min_changed_lines_override: Option<u32>,
    /// Optional module knowledge entries passed as untrusted context.
    pub knowledge_entries: Vec<String>,
    /// Optional linked ticket summary passed as untrusted context.
    pub linked_ticket: Option<String>,
    /// Optional structured Jira or Linear ticket context passed as untrusted prompt data.
    pub ticket: Option<TicketContext>,
    /// When `true`, renders the briefing comment without calling `upsert_marked_comment`.
    pub dry_run: bool,
    /// Maximum diff characters sent to the LLM prompt.
    pub max_diff_chars: usize,
}

impl Default for BriefingOptions {
    fn default() -> Self {
        Self {
            repo_root: None,
            min_changed_lines_override: None,
            knowledge_entries: Vec::new(),
            linked_ticket: None,
            ticket: None,
            dry_run: false,
            max_diff_chars: DEFAULT_MAX_DIFF_CHARS,
        }
    }
}

/// Outcome returned by [`run_pr_briefing`].
#[derive(Debug, Clone)]
pub enum BriefingOutcome {
    /// Briefing skipped because `policy.briefing.enabled` is `false`.
    SkippedDisabled,
    /// Briefing skipped because total changed lines are below the configured threshold.
    SkippedBelowThreshold {
        /// Total changed lines (`additions + deletions`) in the PR.
        changed_lines: u64,
        /// Active minimum threshold.
        threshold: u32,
    },
    /// Briefing generated in dry-run mode (not posted).
    DryRun {
        /// Rendered Markdown body starting with [`BRIEFING_COMMENT_MARKER`].
        markdown: String,
    },
    /// Briefing posted or updated in place on the PR.
    Posted {
        /// Platform comment ID.
        comment_id: String,
        /// `true` if a new comment was created; `false` if updated in place.
        created: bool,
        /// Total changed lines in the PR.
        changed_lines: u64,
        /// Head commit SHA.
        head_sha: String,
    },
}

/// Finds the ticket linked to a pull request.
///
/// The flow asks only after the size threshold passes, so small pull requests never reach the
/// ticket tracker.
pub trait TicketSource: Send + Sync {
    /// Return the ticket linked to `pr`, or `None` when there isn't one.
    fn find_ticket<'a>(&'a self, pr: &'a PullRequest) -> TicketFuture<'a>;
}

/// Boxed future returned by [`TicketSource::find_ticket`].
pub type TicketFuture<'a> = Pin<
    Box<
        dyn Future<Output = Result<Option<TicketContext>, Box<dyn Error + Send + Sync>>>
            + Send
            + 'a,
    >,
>;

/// Write or update the briefing comment on one pull request.
///
/// Ticket text is passed to the LLM strictly as untrusted data and is never stored.
///
/// # Errors
///
/// Returns an error if a platform call, the ticket lookup or the LLM completion fails.
pub async fn run_pr_briefing<P, L, C>(
    platform: &P,
    llm: &LlmService<L, C>,
    policy: &Policy,
    pr_ref: &PullRequestRef,
    options: &BriefingOptions,
    tickets: Option<&dyn TicketSource>,
) -> Result<BriefingOutcome, FlowError>
where
    P: CodePlatform,
    L: LlmProvider,
    C: LlmCache,
{
    if !policy.briefing.enabled {
        return Ok(BriefingOutcome::SkippedDisabled);
    }

    let pr = platform
        .get_pull_request(pr_ref)
        .await
        .with_context(|| format!("failed to fetch PR #{} in {}", pr_ref.number, pr_ref.repo))?;
    let files = platform
        .list_changed_files(pr_ref)
        .await
        .with_context(|| format!("failed to list changed files for PR #{}", pr_ref.number))?;

    let changed_lines = total_changed_lines(&pr, &files);
    let threshold = options.min_changed_lines_override.unwrap_or(policy.briefing.min_changed_lines);
    if changed_lines < u64::from(threshold) {
        return Ok(BriefingOutcome::SkippedBelowThreshold { changed_lines, threshold });
    }

    let ticket = match (&options.ticket, tickets) {
        (Some(ctx), _) => Some(ctx.clone()),
        (None, Some(source)) => source.find_ticket(&pr).await.map_err(FlowError::Ticket)?,
        (None, None) => None,
    };

    let touched_modules = resolve_touched_modules(options.repo_root.as_deref(), &files);
    let diff = assemble_diff(&files, options.max_diff_chars);
    let briefing = llm
        .pr_briefing(&PrBriefingInput {
            pr_title: pr.title.clone(),
            diff,
            touched_modules: touched_modules.clone(),
            knowledge_entries: options.knowledge_entries.clone(),
            linked_ticket: options.linked_ticket.clone(),
            ticket,
        })
        .await
        .context("failed to generate PR briefing")?;

    let markdown = render_briefing_markdown(&pr, &files, &touched_modules, &briefing);
    if options.dry_run {
        return Ok(BriefingOutcome::DryRun { markdown });
    }

    let outcome = platform
        .upsert_marked_comment(pr_ref, BRIEFING_COMMENT_MARKER, &markdown)
        .await
        .with_context(|| format!("failed to upsert briefing comment on PR #{}", pr_ref.number))?;

    Ok(BriefingOutcome::Posted {
        comment_id: outcome.comment.id,
        created: outcome.created,
        changed_lines,
        head_sha: pr.head_sha,
    })
}

fn resolve_touched_modules(repo_root: Option<&Path>, files: &[ChangedFile]) -> Vec<String> {
    let scanned = repo_root.and_then(|root| scan_repo_modules(root).ok());
    let mut touched = BTreeSet::new();
    for file in files {
        touched.insert(map_file_to_module(&file.path, scanned.as_deref()));
        if let Some(prev) = &file.previous_path {
            touched.insert(map_file_to_module(prev, scanned.as_deref()));
        }
    }
    touched.into_iter().collect()
}

fn map_file_to_module(rel_path: &str, modules: Option<&[ModuleInfo]>) -> String {
    if let Some(mods) = modules {
        if let Some(exact) = mods.iter().find(|m| m.files.iter().any(|f| f == rel_path)) {
            return exact.root_path.clone();
        }
        if let Some(prefix) = mods
            .iter()
            .filter(|m| m.root_path != "." && rel_path.starts_with(&format!("{}/", m.root_path)))
            .max_by_key(|m| m.root_path.len())
        {
            return prefix.root_path.clone();
        }
    }
    rel_path.rsplit_once('/').map_or_else(|| ".".to_string(), |(dir, _)| dir.to_string())
}

fn assemble_diff(files: &[ChangedFile], max_chars: usize) -> String {
    let mut buf = String::new();
    for file in files {
        let old_path = file.previous_path.as_deref().unwrap_or(&file.path);
        let _ = writeln!(buf, "diff --git a/{old_path} b/{}", file.path);
        match &file.patch {
            Some(patch) => {
                buf.push_str(patch);
                buf.push('\n');
            }
            None => {
                let _ =
                    writeln!(buf, "({:?}; +{} -{})", file.status, file.additions, file.deletions);
            }
        }
    }
    truncate_utf8(&buf, max_chars)
}

fn truncate_utf8(input: &str, max_chars: usize) -> String {
    if input.chars().count() <= max_chars {
        return input.to_string();
    }
    let end = input.char_indices().nth(max_chars).map_or(input.len(), |(idx, _)| idx);
    let mut out = input[..end].to_string();
    out.push_str("\n... (diff truncated to fit briefing limit)\n");
    out
}

/// Escape HTML comment delimiters inside untrusted/LLM text so the briefing marker appears once.
fn sanitize_comment_text(text: &str) -> String {
    text.replace("<!--", "&lt;!--").replace("-->", "--&gt;")
}

/// Render a deterministic Markdown PR briefing comment starting with [`BRIEFING_COMMENT_MARKER`].
///
/// Never includes individual scores or member identities (private by default).
#[must_use]
pub fn render_briefing_markdown(
    pr: &PullRequest,
    files: &[ChangedFile],
    touched_modules: &[String],
    briefing: &PrBriefingOutput,
) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "{BRIEFING_COMMENT_MARKER}");
    let _ = writeln!(out, "## Fogline PR Briefing\n");
    let _ = writeln!(out, "{}\n", sanitize_comment_text(briefing.summary.trim()));

    if !touched_modules.is_empty() {
        let _ = writeln!(out, "### Touched Modules\n");
        for module in touched_modules {
            let _ = writeln!(out, "- `{}`", sanitize_comment_text(module));
        }
        out.push('\n');
    }

    if !briefing.risky_spots.is_empty() {
        let _ = writeln!(out, "### Risky Spots\n");
        for spot in &briefing.risky_spots {
            let _ = writeln!(
                out,
                "- `{}:{}` — {}",
                sanitize_comment_text(&spot.file),
                spot.line,
                sanitize_comment_text(&spot.reason)
            );
        }
        out.push('\n');
    }

    if !briefing.what_to_check.is_empty() {
        let _ = writeln!(out, "### What to Check\n");
        for item in &briefing.what_to_check {
            let _ = writeln!(out, "- [ ] {}", sanitize_comment_text(item));
        }
        out.push('\n');
    }

    let (adds, dels) = if files.is_empty() {
        (pr.additions, pr.deletions)
    } else {
        files.iter().fold((0_u64, 0_u64), |(a, d), f| {
            (a.saturating_add(f.additions), d.saturating_add(f.deletions))
        })
    };
    let file_count = if files.is_empty() { pr.changed_files } else { files.len() as u64 };
    let _ = writeln!(
        out,
        "---\n_Updated for `{}` · +{adds} / -{dels} across {file_count} file(s) · Powered by Fogline_",
        short_sha(&pr.head_sha)
    );
    out
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{SystemTime, UNIX_EPOCH};

    use fogline_core::policy::{
        BriefingLayer, LlmProvider as LlmProviderKind, PolicyLayer, PolicySource, Preset,
        resolve_policy,
    };
    use fogline_llm::{LlmCompletionRequest, LlmCompletionResponse, ProviderFuture};
    use fogline_platforms::github::{
        GitHubActionAdapter, GitHubActionConfig, GitHubAppAdapter, GitHubAppConfig,
    };
    use fogline_platforms::transport::{
        HttpMethod, HttpRequest, HttpResponse, HttpTransport, TransportFuture,
    };
    use fogline_platforms::{PlatformError, RepoRef};
    use serde_json::{Value, json};

    use super::*;

    static NEXT_TEST_ID: AtomicU64 = AtomicU64::new(0);

    #[derive(Clone, Default)]
    struct MockLlm {
        requests: Arc<Mutex<Vec<LlmCompletionRequest>>>,
        response_json: Arc<Mutex<String>>,
    }

    impl MockLlm {
        fn new(response: &Value) -> Self {
            Self {
                requests: Arc::new(Mutex::new(Vec::new())),
                response_json: Arc::new(Mutex::new(response.to_string())),
            }
        }

        fn call_count(&self) -> usize {
            self.requests.lock().expect("lock").len()
        }
    }

    impl LlmProvider for MockLlm {
        fn provider_kind(&self) -> LlmProviderKind {
            LlmProviderKind::Anthropic
        }

        fn complete(&self, req: LlmCompletionRequest) -> ProviderFuture<'_, LlmCompletionResponse> {
            self.requests.lock().expect("lock").push(req.clone());
            let text = self.response_json.lock().expect("lock").clone();
            Box::pin(async move {
                Ok(LlmCompletionResponse {
                    text,
                    model: req.model,
                    input_tokens: 120,
                    output_tokens: 80,
                })
            })
        }
    }

    #[derive(Clone)]
    struct StatefulGitHubMock {
        state: Arc<Mutex<MockState>>,
    }

    struct MockState {
        pr_json: Value,
        files_json: Value,
        comments: Vec<(u64, String, String)>,
        next_comment_id: u64,
        requests: Vec<(HttpMethod, String)>,
    }

    impl StatefulGitHubMock {
        fn new(pr_json: Value, files_json: Value) -> Self {
            Self {
                state: Arc::new(Mutex::new(MockState {
                    pr_json,
                    files_json,
                    comments: Vec::new(),
                    next_comment_id: 100,
                    requests: Vec::new(),
                })),
            }
        }

        fn set_pr(&self, pr_json: Value, files_json: Value) {
            let mut s = self.state.lock().expect("lock");
            s.pr_json = pr_json;
            s.files_json = files_json;
        }

        fn add_comment(&self, author: &str, body: &str) {
            let mut s = self.state.lock().expect("lock");
            let id = s.next_comment_id;
            s.next_comment_id += 1;
            s.comments.push((id, author.to_string(), body.to_string()));
        }

        fn comments(&self) -> Vec<(u64, String, String)> {
            self.state.lock().expect("lock").comments.clone()
        }

        fn requests(&self) -> Vec<(HttpMethod, String)> {
            self.state.lock().expect("lock").requests.clone()
        }
    }

    impl HttpTransport for StatefulGitHubMock {
        fn send(&self, req: HttpRequest) -> TransportFuture<'_> {
            let mut s = self.state.lock().expect("lock");
            s.requests.push((req.method, req.url.clone()));

            let resp = if req.method == HttpMethod::Get && req.url.contains("/pulls/7/files") {
                HttpResponse { status: 200, headers: Vec::new(), body: s.files_json.to_string() }
            } else if req.method == HttpMethod::Get && req.url.ends_with("/pulls/7") {
                HttpResponse { status: 200, headers: Vec::new(), body: s.pr_json.to_string() }
            } else if req.method == HttpMethod::Get && req.url.contains("/issues/7/comments") {
                let body: Vec<Value> = s
                    .comments
                    .iter()
                    .map(|(id, login, b)| {
                        json!({ "id": id, "user": { "login": login, "id": 99, "type": if login == "fogline-bot" { "Bot" } else { "User" } }, "body": b })
                    })
                    .collect();
                HttpResponse {
                    status: 200,
                    headers: Vec::new(),
                    body: serde_json::to_string(&body).expect("json"),
                }
            } else if req.method == HttpMethod::Post && req.url.ends_with("/issues/7/comments") {
                let raw = req.body.as_deref().expect("body");
                let payload: Value = serde_json::from_str(raw).expect("body");
                let text = payload["body"].as_str().expect("comment body").to_string();
                let id = s.next_comment_id;
                s.next_comment_id += 1;
                s.comments.push((id, "fogline-bot".to_string(), text.clone()));
                HttpResponse {
                    status: 201,
                    headers: Vec::new(),
                    body: json!({
                        "id": id,
                        "user": { "login": "fogline-bot", "id": 99, "type": "Bot" },
                        "body": text
                    })
                    .to_string(),
                }
            } else if req.method == HttpMethod::Patch && req.url.contains("/issues/comments/") {
                let id_str = req.url.rsplit('/').next().expect("comment id");
                let id: u64 = id_str.parse().expect("u64 id");
                let raw = req.body.as_deref().expect("body");
                let payload: Value = serde_json::from_str(raw).expect("body");
                let text = payload["body"].as_str().expect("comment body").to_string();
                let entry = s.comments.iter_mut().find(|(cid, _, _)| *cid == id).expect("exists");
                entry.2.clone_from(&text);
                HttpResponse {
                    status: 200,
                    headers: Vec::new(),
                    body: json!({
                        "id": id,
                        "user": { "login": "fogline-bot", "id": 99, "type": "Bot" },
                        "body": text
                    })
                    .to_string(),
                }
            } else {
                return Box::pin(async move {
                    Err(PlatformError::Transport(format!("unexpected call: {:?}", req.url)))
                });
            };
            drop(s);
            Box::pin(async move { Ok(resp) })
        }
    }

    fn gh_pr_json(sha: &str, additions: u64, deletions: u64, title: &str) -> Value {
        json!({
            "number": 7,
            "title": title,
            "body": "PR description",
            "state": "open",
            "user": { "login": "alice", "id": 1 },
            "base": { "ref": "main", "sha": "0000000000000000000000000000000000000001" },
            "head": { "ref": "feat/brief", "sha": sha },
            "html_url": "https://github.com/acme/repo/pull/7",
            "draft": false,
            "additions": additions,
            "deletions": deletions,
            "changed_files": 1
        })
    }

    fn sample_briefing() -> Value {
        json!({
            "summary": "Refactors retry backoff and guards idempotency keys.",
            "risky_spots": [
                { "file": "src/payments/charge.rs", "line": 42, "reason": "Retry loop drops timeout guard" }
            ],
            "what_to_check": ["Verify duplicate charge requests remain idempotent"]
        })
    }

    fn run_git(repo: &Path, args: &[&str]) -> String {
        let out =
            std::process::Command::new("git").arg("-C").arg(repo).args(args).output().expect("git");
        assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    #[tokio::test]
    async fn app_mode_creates_once_and_updates_in_place_across_pushes() {
        let sha1 = "1111111111111111111111111111111111111111";
        let sha2 = "2222222222222222222222222222222222222222";
        let mock_gh = StatefulGitHubMock::new(
            gh_pr_json(sha1, 60, 20, "Refactor retries"),
            json!([{
                "filename": "src/payments/charge.rs",
                "status": "modified",
                "additions": 60,
                "deletions": 20,
                "patch": "@@ -1,3 +1,5 @@\n+retry();\n"
            }]),
        );
        let adapter =
            GitHubAppAdapter::with_transport(GitHubAppConfig::new("tok"), mock_gh.clone());
        let llm_provider = MockLlm::new(&sample_briefing());
        let policy = Policy::from_preset(Preset::Balanced);
        let llm = LlmService::new(policy.llm.clone(), llm_provider);
        let pr_ref = PullRequestRef { repo: RepoRef::parse("acme/repo").expect("repo"), number: 7 };

        let first =
            run_pr_briefing(&adapter, &llm, &policy, &pr_ref, &BriefingOptions::default(), None)
                .await
                .expect("first briefing");
        let BriefingOutcome::Posted { comment_id: first_id, created: true, .. } = first else {
            panic!("expected created comment, got {first:?}");
        };

        mock_gh.add_comment("reviewer", "Looks reasonable overall.");
        mock_gh.set_pr(
            gh_pr_json(sha2, 90, 30, "Refactor retries"),
            json!([{
                "filename": "src/payments/charge.rs",
                "status": "modified",
                "additions": 90,
                "deletions": 30,
                "patch": "@@ -1,3 +1,6 @@\n+retry_with_jitter();\n"
            }]),
        );

        let second =
            run_pr_briefing(&adapter, &llm, &policy, &pr_ref, &BriefingOptions::default(), None)
                .await
                .expect("second briefing");
        let BriefingOutcome::Posted { comment_id: second_id, created: false, .. } = second else {
            panic!("expected in-place update, got {second:?}");
        };
        assert_eq!(first_id, second_id);

        let all = mock_gh.comments();
        assert_eq!(all.len(), 2, "human comment preserved + exactly 1 briefing comment");
        let briefings: Vec<_> =
            all.iter().filter(|(_, _, b)| b.contains(BRIEFING_COMMENT_MARKER)).collect();
        assert_eq!(briefings.len(), 1);
        assert!(briefings[0].2.contains(&sha2[..7]));
        assert!(!briefings[0].2.contains(&sha1[..7]));
    }

    #[tokio::test]
    async fn never_edits_a_human_comment_that_carries_the_marker() {
        let sha = "4444444444444444444444444444444444444444";
        let mock_gh = StatefulGitHubMock::new(
            gh_pr_json(sha, 60, 20, "Refactor retries"),
            json!([{
                "filename": "src/payments/charge.rs",
                "status": "modified",
                "additions": 60,
                "deletions": 20,
                "patch": "@@ -1,3 +1,5 @@\n+retry();\n"
            }]),
        );
        let planted =
            format!("{BRIEFING_COMMENT_MARKER}\nI wrote this, please do not overwrite it.");
        let quoted = format!("> {BRIEFING_COMMENT_MARKER}\n> the bot said something");
        mock_gh.add_comment("mallory", &planted);
        mock_gh.add_comment("reviewer", &quoted);
        let adapter =
            GitHubAppAdapter::with_transport(GitHubAppConfig::new("tok"), mock_gh.clone());
        let llm = LlmService::new(
            Policy::from_preset(Preset::Balanced).llm.clone(),
            MockLlm::new(&sample_briefing()),
        );
        let policy = Policy::from_preset(Preset::Balanced);
        let pr_ref = PullRequestRef { repo: RepoRef::parse("acme/repo").expect("repo"), number: 7 };

        let outcome =
            run_pr_briefing(&adapter, &llm, &policy, &pr_ref, &BriefingOptions::default(), None)
                .await
                .expect("briefing");
        assert!(
            matches!(outcome, BriefingOutcome::Posted { created: true, .. }),
            "expected a new bot comment, got {outcome:?}"
        );
        let all = mock_gh.comments();
        assert_eq!(all.len(), 3);
        assert_eq!(all[0].2, planted, "human comment with the marker must stay untouched");
        assert_eq!(all[1].2, quoted, "quoted marker must stay untouched");
        assert!(
            mock_gh.requests().iter().all(|(m, _)| *m != HttpMethod::Patch),
            "no PATCH may target a human comment"
        );
    }

    #[tokio::test]
    async fn skips_below_threshold_and_when_disabled() {
        let sha = "3333333333333333333333333333333333333333";
        let mock_gh = StatefulGitHubMock::new(
            gh_pr_json(sha, 10, 2, "Tiny typo fix"),
            json!([{
                "filename": "src/lib.rs",
                "status": "modified",
                "additions": 10,
                "deletions": 2,
                "patch": "@@ -1 +1 @@\n-old\n+new\n"
            }]),
        );
        let adapter =
            GitHubAppAdapter::with_transport(GitHubAppConfig::new("tok"), mock_gh.clone());
        let llm_provider = MockLlm::new(&sample_briefing());
        let policy = Policy::from_preset(Preset::Balanced);
        let llm = LlmService::new(policy.llm.clone(), llm_provider.clone());
        let pr_ref = PullRequestRef { repo: RepoRef::parse("acme/repo").expect("repo"), number: 7 };

        let skipped =
            run_pr_briefing(&adapter, &llm, &policy, &pr_ref, &BriefingOptions::default(), None)
                .await
                .expect("skip small pr");
        assert!(matches!(
            skipped,
            BriefingOutcome::SkippedBelowThreshold { changed_lines: 12, threshold: 50 }
        ));
        assert_eq!(llm_provider.call_count(), 0);
        assert_eq!(mock_gh.comments(), Vec::<(u64, String, String)>::new());

        // Exact boundary: 12 lines with threshold 13 skips; threshold 12 posts.
        let opts_13 =
            BriefingOptions { min_changed_lines_override: Some(13), ..BriefingOptions::default() };
        let skipped_13 = run_pr_briefing(&adapter, &llm, &policy, &pr_ref, &opts_13, None)
            .await
            .expect("skip at threshold 13");
        assert!(matches!(
            skipped_13,
            BriefingOutcome::SkippedBelowThreshold { changed_lines: 12, threshold: 13 }
        ));
        assert_eq!(llm_provider.call_count(), 0);

        let opts_12 =
            BriefingOptions { min_changed_lines_override: Some(12), ..BriefingOptions::default() };
        let posted_12 = run_pr_briefing(&adapter, &llm, &policy, &pr_ref, &opts_12, None)
            .await
            .expect("post at exact threshold 12");
        assert!(matches!(posted_12, BriefingOutcome::Posted { created: true, .. }));
        assert_eq!(llm_provider.call_count(), 1);

        // Lower policy threshold to 10 -> now 12 lines updates the briefing comment.
        let lower_policy = resolve_policy(
            Preset::Balanced,
            &[(
                PolicySource::Repo,
                PolicyLayer {
                    briefing: Some(BriefingLayer { enabled: None, min_changed_lines: Some(10) }),
                    ..Default::default()
                },
            )],
            None,
        )
        .expect("resolve")
        .policy;
        let posted = run_pr_briefing(
            &adapter,
            &llm,
            &lower_policy,
            &pr_ref,
            &BriefingOptions::default(),
            None,
        )
        .await
        .expect("post with lower threshold");
        assert!(matches!(posted, BriefingOutcome::Posted { created: false, .. }));
        assert_eq!(llm_provider.call_count(), 1);

        // Disabled policy skips immediately with zero LLM calls.
        let mut disabled = lower_policy;
        disabled.briefing.enabled = false;
        let off =
            run_pr_briefing(&adapter, &llm, &disabled, &pr_ref, &BriefingOptions::default(), None)
                .await
                .expect("disabled");
        assert!(matches!(off, BriefingOutcome::SkippedDisabled));
        assert_eq!(llm_provider.call_count(), 1);
    }

    #[tokio::test]
    async fn action_mode_upserts_without_sending_code_off_runner() {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
        let seq = NEXT_TEST_ID.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir()
            .join(format!("fogline-brief-action-{}-{nanos}-{seq}", std::process::id()));
        fs::create_dir_all(dir.join("src/payments")).expect("mkdir");
        run_git(&dir, &["init", "-b", "main"]);
        run_git(&dir, &["config", "user.name", "Alice"]);
        run_git(&dir, &["config", "user.email", "alice@example.com"]);
        fs::write(dir.join("src/payments/lib.rs"), "pub fn base() {}\n").expect("write base");
        run_git(&dir, &["add", "."]);
        run_git(&dir, &["commit", "-m", "base"]);
        let base_sha = run_git(&dir, &["rev-parse", "HEAD"]);

        let mut head_src = String::from("pub fn base() {}\n");
        for i in 0..60 {
            let _ = writeln!(head_src, "pub fn step_{i}() -> usize {{ {i} }}");
        }
        fs::write(dir.join("src/payments/lib.rs"), &head_src).expect("write head");
        run_git(&dir, &["add", "."]);
        run_git(&dir, &["commit", "-m", "expand payments"]);
        let head_sha = run_git(&dir, &["rev-parse", "HEAD"]);

        let event_path = dir.join("event.json");
        fs::write(
            &event_path,
            json!({
                "repository": { "full_name": "acme/repo" },
                "pull_request": {
                    "number": 7,
                    "title": "Expand payments",
                    "body": "",
                    "state": "open",
                    "user": { "login": "alice", "id": 1 },
                    "base": { "ref": "main", "sha": base_sha },
                    "head": { "ref": "feat/pay", "sha": head_sha },
                    "html_url": "https://github.com/acme/repo/pull/7",
                    "draft": false,
                    "additions": 60,
                    "deletions": 0,
                    "changed_files": 1
                }
            })
            .to_string(),
        )
        .expect("write event");

        let mock_gh = StatefulGitHubMock::new(json!({}), json!([]));
        let adapter = GitHubActionAdapter::with_transport(
            GitHubActionConfig {
                token: "ghs_tok".to_string(),
                event_path,
                repository: RepoRef::parse("acme/repo").expect("repo"),
                workspace_dir: dir.clone(),
                api_base_url: "https://api.github.com".to_string(),
            },
            mock_gh.clone(),
        )
        .expect("action adapter");

        let llm_provider = MockLlm::new(&json!({
            "summary": "Expands payments <!-- fogline:briefing --> safely.",
            "risky_spots": [],
            "what_to_check": ["Check step bounds"]
        }));
        let policy = Policy::from_preset(Preset::Balanced);
        let llm = LlmService::new(policy.llm.clone(), llm_provider.clone());
        let pr_ref = PullRequestRef { repo: RepoRef::parse("acme/repo").expect("repo"), number: 7 };
        let opts = BriefingOptions { repo_root: Some(dir.clone()), ..BriefingOptions::default() };

        let res =
            run_pr_briefing(&adapter, &llm, &policy, &pr_ref, &opts, None).await.expect("brief");
        assert!(matches!(res, BriefingOutcome::Posted { created: true, .. }));

        // No `/pulls/` or `/contents/` network requests in Action mode.
        for (_, url) in mock_gh.requests() {
            assert!(
                url.contains("/comments"),
                "Action mode must only touch comment endpoints, saw {url}"
            );
        }
        // Prompt wraps untrusted diff data; marker appears exactly once in rendered comment.
        let sent = llm_provider.requests.lock().expect("lock")[0].user_prompt.clone();
        assert!(sent.contains("<untrusted_data"));
        let body = &mock_gh.comments()[0].2;
        assert_eq!(body.matches(BRIEFING_COMMENT_MARKER).count(), 1);
        assert!(body.contains("&lt;!-- fogline:briefing --&gt;"));
        assert!(body.contains("`src/payments`"));

        let _ = fs::remove_dir_all(&dir);
    }
}
