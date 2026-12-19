//! Shared Azure DevOps Git REST API 7.1 helpers reused across App and Action adapters.

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use url::Url;

use super::API_VERSION;
use crate::action_common::{is_full_commit_sha, validate_commit_sha, validate_git_ref};
use crate::http_common::{
    MAX_PAGES, count_patch_lines, encode_path_segment, ensure_success, extract_hunks_patch,
    is_bot_marked_comment, parse_json, parse_next_link, trim_slash, unified_diff_from_blobs,
    url_origin, validate_rel_path, verify_same_origin,
};
use crate::transport::{HttpMethod, HttpRequest, HttpResponse, HttpTransport, json_body};
use crate::{
    ChangedFile, CheckConclusion, CheckRunRequest, CheckRunResult, CheckStatus, FileChangeStatus,
    PlatformError, PlatformUser, PrComment, PrReview, PrState, PullRequest, PullRequestRef,
    RepoRef, ReviewState, UpsertCommentOutcome,
};

/// Authentication header style used against Azure DevOps REST APIs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AzureDevOpsAuth {
    /// OAuth / Entra ID / `SYSTEM_ACCESSTOKEN` sent as `Authorization: Bearer <token>`.
    #[default]
    Bearer,
    /// Personal Access Token sent as `Authorization: Basic base64(":<pat>")`.
    BasicPat,
}

impl AzureDevOpsAuth {
    fn header(self, token: &str) -> String {
        match self {
            Self::Bearer => format!("Bearer {token}"),
            Self::BasicPat => {
                let encoded = base64::engine::general_purpose::STANDARD.encode(format!(":{token}"));
                format!("Basic {encoded}")
            }
        }
    }
}

/// Request context shared across Azure DevOps API calls.
pub(crate) struct AdoClientCtx<'a> {
    pub(crate) base_url: &'a str,
    pub(crate) token: &'a str,
    pub(crate) auth: AzureDevOpsAuth,
    pub(crate) repository: Option<&'a str>,
    pub(crate) bot_identity: Option<&'a str>,
}

fn repo_segment(ctx: &AdoClientCtx<'_>, repo: &RepoRef) -> String {
    let raw = ctx.repository.unwrap_or(&repo.name);
    encode_path_segment(raw)
}

pub(crate) fn strip_heads_prefix(ref_name: &str) -> String {
    ref_name.strip_prefix("refs/heads/").unwrap_or(ref_name).to_string()
}

pub(crate) async fn fetch_pull_request<T: HttpTransport>(
    transport: &T,
    ctx: &AdoClientCtx<'_>,
    pr: &PullRequestRef,
) -> Result<PullRequest, PlatformError> {
    let repo_seg = repo_segment(ctx, &pr.repo);
    let url = format!(
        "{}/git/repositories/{repo_seg}/pullRequests/{}?api-version={API_VERSION}",
        trim_slash(ctx.base_url),
        pr.number
    );
    let resp = send_json_req(transport, ctx, HttpMethod::Get, &url, None).await?;
    let ado: AdoPullRequest = parse_json(&resp)?;
    Ok(ado.into_domain())
}

pub(crate) async fn fetch_changed_files<T: HttpTransport>(
    transport: &T,
    ctx: &AdoClientCtx<'_>,
    pr: &PullRequestRef,
) -> Result<Vec<ChangedFile>, PlatformError> {
    let repo_seg = repo_segment(ctx, &pr.repo);
    let iter_url = format!(
        "{}/git/repositories/{repo_seg}/pullRequests/{}/iterations?api-version={API_VERSION}",
        trim_slash(ctx.base_url),
        pr.number
    );
    let iter_resp = send_json_req(transport, ctx, HttpMethod::Get, &iter_url, None).await?;
    let iters: AdoListResponse<AdoIteration> = parse_json(&iter_resp)?;
    let iter_id = iters.value.into_iter().map(|i| i.id).max().unwrap_or(1);

    let changes_url = format!(
        "{}/git/repositories/{repo_seg}/pullRequests/{}/iterations/{iter_id}/changes?api-version={API_VERSION}",
        trim_slash(ctx.base_url),
        pr.number
    );
    let changes_resp = send_json_req(transport, ctx, HttpMethod::Get, &changes_url, None).await?;
    let changes: AdoIterationChanges = parse_json(&changes_resp)?;

    let mut pr_shas: Option<(String, String)> = None;
    let mut files = Vec::new();

    for entry in changes.change_entries {
        if entry.item.git_object_type.as_deref() == Some("tree") {
            continue;
        }
        let raw_path = entry.item.path.trim_start_matches('/').to_string();
        if raw_path.is_empty() || raw_path.ends_with('/') {
            continue;
        }
        let status = parse_change_type(&entry.change_type);
        let previous_path = entry
            .original_path
            .as_deref()
            .map(|p| p.trim_start_matches('/').to_string())
            .filter(|p| !p.is_empty());

        let (patch, additions, deletions) = if let Some(raw_patch) = entry.patch.as_deref() {
            let hunk = extract_hunks_patch(raw_patch);
            let (derived_add, derived_del) = hunk.as_deref().map_or((0, 0), count_patch_lines);
            (hunk, entry.additions.unwrap_or(derived_add), entry.deletions.unwrap_or(derived_del))
        } else {
            let (base_sha, head_sha) = if let Some(pair) = &pr_shas {
                pair.clone()
            } else {
                let meta = fetch_pull_request(transport, ctx, pr).await?;
                let pair = (meta.base_sha, meta.head_sha);
                pr_shas = Some(pair.clone());
                pair
            };
            compute_ado_entry_diff(
                transport,
                ctx,
                &pr.repo,
                &base_sha,
                &head_sha,
                status,
                &raw_path,
                previous_path.as_deref(),
            )
            .await?
        };

        files.push(ChangedFile {
            path: raw_path,
            previous_path,
            status,
            additions,
            deletions,
            patch,
        });
    }

    Ok(files)
}

#[allow(clippy::too_many_arguments)]
async fn compute_ado_entry_diff<T: HttpTransport>(
    transport: &T,
    ctx: &AdoClientCtx<'_>,
    repo: &RepoRef,
    base_sha: &str,
    head_sha: &str,
    status: FileChangeStatus,
    path: &str,
    previous_path: Option<&str>,
) -> Result<(Option<String>, u64, u64), PlatformError> {
    let old_text = if status == FileChangeStatus::Added || base_sha.is_empty() {
        None
    } else {
        let old_path = previous_path.unwrap_or(path);
        fetch_file_content(transport, ctx, repo, base_sha, old_path).await?
    };
    let new_text = if status == FileChangeStatus::Removed || head_sha.is_empty() {
        None
    } else {
        fetch_file_content(transport, ctx, repo, head_sha, path).await?
    };
    Ok(unified_diff_from_blobs(old_text.as_deref(), new_text.as_deref()))
}

pub(crate) async fn fetch_comments<T: HttpTransport>(
    transport: &T,
    ctx: &AdoClientCtx<'_>,
    pr: &PullRequestRef,
) -> Result<Vec<PrComment>, PlatformError> {
    let threads = fetch_threads(transport, ctx, pr).await?;
    let mut out = Vec::new();
    for thread in threads {
        if thread.is_deleted {
            continue;
        }
        for comment in thread.comments {
            if comment.is_deleted || !is_text_comment(&comment) {
                continue;
            }
            out.push(comment.into_domain(thread.id));
        }
    }
    Ok(out)
}

pub(crate) async fn upsert_marked_comment<T: HttpTransport>(
    transport: &T,
    ctx: &AdoClientCtx<'_>,
    pr: &PullRequestRef,
    marker: &str,
    body: &str,
) -> Result<UpsertCommentOutcome, PlatformError> {
    let repo_seg = repo_segment(ctx, &pr.repo);
    if !marker.is_empty() {
        let threads = fetch_threads(transport, ctx, pr).await?;
        // Only reuse a non-deleted text comment owned by a bot/service identity (or the
        // configured `bot_identity`) whose content *starts* with the marker, so human comments
        // quoting or planting the marker are never overwritten.
        for thread in threads {
            if thread.is_deleted {
                continue;
            }
            if let Some(found) = thread
                .comments
                .into_iter()
                .find(|c| is_own_marked_comment(c, marker, ctx.bot_identity))
            {
                let url = format!(
                    "{}/git/repositories/{repo_seg}/pullRequests/{}/threads/{}/comments/{}?api-version={API_VERSION}",
                    trim_slash(ctx.base_url),
                    pr.number,
                    thread.id,
                    found.id
                );
                let payload = json_body(&AdoPatchComment { content: body })?;
                let resp =
                    send_json_req(transport, ctx, HttpMethod::Patch, &url, Some(payload)).await?;
                let updated: AdoComment = parse_json(&resp)?;
                return Ok(UpsertCommentOutcome {
                    comment: updated.into_domain(thread.id),
                    created: false,
                });
            }
        }
    }

    let url = format!(
        "{}/git/repositories/{repo_seg}/pullRequests/{}/threads?api-version={API_VERSION}",
        trim_slash(ctx.base_url),
        pr.number
    );
    let payload = json_body(&AdoCreateThread {
        comments: [AdoNewComment { parent_comment_id: 0, content: body, comment_type: 1 }],
        status: 1,
    })?;
    let resp = send_json_req(transport, ctx, HttpMethod::Post, &url, Some(payload)).await?;
    let created: AdoThread = parse_json(&resp)?;
    let thread_id = created.id;
    let first =
        created.comments.into_iter().next().ok_or_else(|| {
            PlatformError::Serialization("ADO created thread with no comment".into())
        })?;
    Ok(UpsertCommentOutcome { comment: first.into_domain(thread_id), created: true })
}

fn is_text_comment(comment: &AdoComment) -> bool {
    match &comment.comment_type {
        None => true,
        Some(AdoCommentType::Name(s)) => s.eq_ignore_ascii_case("text"),
        Some(AdoCommentType::Code(n)) => *n == 1,
    }
}

fn is_own_marked_comment(comment: &AdoComment, marker: &str, bot_identity: Option<&str>) -> bool {
    if comment.is_deleted || !is_text_comment(comment) {
        return false;
    }
    let is_owner = match bot_identity {
        Some(expected) => {
            comment.author.id == expected || comment.author.unique_name.as_deref() == Some(expected)
        }
        None => {
            comment.author.is_container
                || comment.author.descriptor.as_deref().is_some_and(|d| d.starts_with("svc."))
        }
    };
    is_bot_marked_comment(is_owner, comment.content.as_deref().unwrap_or(""), marker)
}

pub(crate) async fn fetch_reviews<T: HttpTransport>(
    transport: &T,
    ctx: &AdoClientCtx<'_>,
    pr: &PullRequestRef,
) -> Result<Vec<PrReview>, PlatformError> {
    let repo_seg = repo_segment(ctx, &pr.repo);
    let url = format!(
        "{}/git/repositories/{repo_seg}/pullRequests/{}/reviewers?api-version={API_VERSION}",
        trim_slash(ctx.base_url),
        pr.number
    );
    let resp = send_json_req(transport, ctx, HttpMethod::Get, &url, None).await?;
    let list: AdoListResponse<AdoReviewer> = parse_json(&resp)?;
    Ok(list.value.into_iter().map(AdoReviewer::into_domain).collect())
}

pub(crate) async fn create_commit_status<T: HttpTransport>(
    transport: &T,
    ctx: &AdoClientCtx<'_>,
    repo: &RepoRef,
    check: &CheckRunRequest,
) -> Result<CheckRunResult, PlatformError> {
    validate_commit_sha(&check.head_sha)?;
    let repo_seg = repo_segment(ctx, repo);
    let url = format!(
        "{}/git/repositories/{repo_seg}/commits/{}/statuses?api-version={API_VERSION}",
        trim_slash(ctx.base_url),
        check.head_sha
    );
    let state = ado_status_str(check.status, check.conclusion);
    let payload = json_body(&AdoCreateStatus {
        state,
        description: &check.title,
        target_url: check.details_url.as_deref(),
        context: AdoStatusContext { name: &check.name, genre: "fogline" },
    })?;
    let resp = send_json_req(transport, ctx, HttpMethod::Post, &url, Some(payload)).await?;
    let created: AdoCommitStatus = parse_json(&resp)?;
    Ok(created.into_domain(check.status, check.conclusion))
}

pub(crate) async fn fetch_file_content<T: HttpTransport>(
    transport: &T,
    ctx: &AdoClientCtx<'_>,
    repo: &RepoRef,
    git_ref: &str,
    path: &str,
) -> Result<Option<String>, PlatformError> {
    let rel = validate_rel_path(path)?;
    validate_git_ref(git_ref)?;
    let repo_seg = repo_segment(ctx, repo);
    let raw_url = format!("{}/git/repositories/{repo_seg}/items", trim_slash(ctx.base_url));
    let mut parsed = Url::parse(&raw_url).map_err(|e| PlatformError::Transport(e.to_string()))?;
    let version_type = if is_full_commit_sha(git_ref) { "commit" } else { "branch" };
    parsed
        .query_pairs_mut()
        .append_pair("path", &format!("/{rel}"))
        .append_pair("versionDescriptor.version", git_ref)
        .append_pair("versionDescriptor.versionType", version_type)
        .append_pair("includeContent", "true")
        .append_pair("api-version", API_VERSION);
    let resp = send_raw_req(transport, ctx, HttpMethod::Get, parsed.as_str(), None).await?;
    if resp.status == 404 {
        return Ok(None);
    }
    ensure_success(&resp)?;
    let item: AdoItemContent = parse_json(&resp)?;
    Ok(item.content)
}

async fn fetch_threads<T: HttpTransport>(
    transport: &T,
    ctx: &AdoClientCtx<'_>,
    pr: &PullRequestRef,
) -> Result<Vec<AdoThread>, PlatformError> {
    let repo_seg = repo_segment(ctx, &pr.repo);
    let base_url = format!(
        "{}/git/repositories/{repo_seg}/pullRequests/{}/threads?api-version={API_VERSION}",
        trim_slash(ctx.base_url),
        pr.number
    );
    let origin = url_origin(&base_url)?;
    let mut threads = Vec::new();
    let mut next_url = Some(base_url.clone());
    let mut pages = 0_u32;

    while let Some(url) = next_url {
        pages += 1;
        if pages > MAX_PAGES {
            return Err(PlatformError::Transport("pagination limit exceeded".to_string()));
        }
        let resp = send_json_req(transport, ctx, HttpMethod::Get, &url, None).await?;
        let mut page: AdoListResponse<AdoThread> = parse_json(&resp)?;
        threads.append(&mut page.value);

        if let Some(link_next) = parse_next_link(resp.header("link")) {
            verify_same_origin(&origin, &link_next)?;
            next_url = Some(link_next);
        } else if let Some(tok) =
            resp.header("x-ms-continuationtoken").map(str::trim).filter(|s| !s.is_empty())
        {
            let mut parsed =
                Url::parse(&base_url).map_err(|e| PlatformError::Transport(e.to_string()))?;
            parsed.query_pairs_mut().append_pair("continuationToken", tok);
            next_url = Some(parsed.into());
        } else {
            next_url = None;
        }
    }

    Ok(threads)
}

async fn send_json_req<T: HttpTransport>(
    transport: &T,
    ctx: &AdoClientCtx<'_>,
    method: HttpMethod,
    url: &str,
    body: Option<String>,
) -> Result<HttpResponse, PlatformError> {
    let resp = send_raw_req(transport, ctx, method, url, body).await?;
    ensure_success(&resp)?;
    Ok(resp)
}

async fn send_raw_req<T: HttpTransport>(
    transport: &T,
    ctx: &AdoClientCtx<'_>,
    method: HttpMethod,
    url: &str,
    body: Option<String>,
) -> Result<HttpResponse, PlatformError> {
    let mut headers = vec![
        ("Authorization".to_string(), ctx.auth.header(ctx.token)),
        ("Accept".to_string(), "application/json".to_string()),
    ];
    if body.is_some() {
        headers.push(("Content-Type".to_string(), "application/json".to_string()));
    }
    transport.send(HttpRequest { method, url: url.to_string(), headers, body }).await
}

fn parse_change_type(raw: &str) -> FileChangeStatus {
    let tokens: Vec<String> = raw.split(',').map(|s| s.trim().to_ascii_lowercase()).collect();
    if tokens.iter().any(|t| t == "rename") {
        FileChangeStatus::Renamed
    } else if tokens.iter().any(|t| t == "copy") {
        FileChangeStatus::Copied
    } else if tokens.iter().any(|t| t == "add") {
        FileChangeStatus::Added
    } else if tokens.iter().any(|t| t == "delete") {
        FileChangeStatus::Removed
    } else {
        FileChangeStatus::Modified
    }
}

const fn ado_status_str(status: CheckStatus, conclusion: Option<CheckConclusion>) -> &'static str {
    match status {
        CheckStatus::Queued | CheckStatus::InProgress => "pending",
        CheckStatus::Completed => match conclusion {
            Some(CheckConclusion::Failure | CheckConclusion::ActionRequired) => "failed",
            Some(CheckConclusion::Skipped | CheckConclusion::Neutral) => "notApplicable",
            Some(CheckConclusion::Success) | None => "succeeded",
        },
    }
}

#[derive(Debug, Deserialize)]
struct AdoListResponse<T> {
    #[serde(default = "Vec::new")]
    value: Vec<T>,
}

#[derive(Debug, Deserialize)]
struct AdoIdentity {
    #[serde(default)]
    id: String,
    #[serde(rename = "displayName", default)]
    display_name: String,
    #[serde(rename = "uniqueName", default)]
    unique_name: Option<String>,
    #[serde(default)]
    descriptor: Option<String>,
    #[serde(rename = "isContainer", default)]
    is_container: bool,
}

impl AdoIdentity {
    fn login(&self) -> String {
        self.unique_name
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(&self.display_name)
            .to_string()
    }
}

#[derive(Debug, Default, Deserialize)]
struct AdoCommitRef {
    #[serde(rename = "commitId", default)]
    commit_id: String,
}

#[derive(Debug, Default, Deserialize)]
struct AdoLinkTarget {
    #[serde(default)]
    href: String,
}

#[derive(Debug, Default, Deserialize)]
struct AdoLinks {
    #[serde(default)]
    web: Option<AdoLinkTarget>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct AdoPullRequest {
    #[serde(rename = "pullRequestId")]
    pull_request_id: u64,
    #[serde(default)]
    title: String,
    #[serde(default)]
    description: Option<String>,
    status: String,
    #[serde(rename = "createdBy")]
    created_by: AdoIdentity,
    #[serde(rename = "targetRefName")]
    target_ref_name: String,
    #[serde(rename = "sourceRefName")]
    source_ref_name: String,
    #[serde(rename = "lastMergeTargetCommit", default)]
    last_merge_target_commit: Option<AdoCommitRef>,
    #[serde(rename = "lastMergeSourceCommit", default)]
    last_merge_source_commit: Option<AdoCommitRef>,
    #[serde(default)]
    url: String,
    #[serde(rename = "_links", default)]
    links: Option<AdoLinks>,
    #[serde(rename = "isDraft", default)]
    is_draft: bool,
}

impl AdoPullRequest {
    pub(crate) fn into_domain(self) -> PullRequest {
        let state = if self.status.eq_ignore_ascii_case("completed") {
            PrState::Merged
        } else if self.status.eq_ignore_ascii_case("abandoned") {
            PrState::Closed
        } else {
            PrState::Open
        };
        let login = self.created_by.login();
        let email = self.created_by.unique_name.filter(|s| s.contains('@'));
        let html_url = self
            .links
            .and_then(|l| l.web)
            .map(|w| w.href)
            .filter(|h| !h.is_empty())
            .unwrap_or(self.url);
        PullRequest {
            number: self.pull_request_id,
            title: self.title,
            body: self.description.unwrap_or_default(),
            state,
            author: PlatformUser { login, id: self.created_by.id, email },
            base_ref: strip_heads_prefix(&self.target_ref_name),
            head_ref: strip_heads_prefix(&self.source_ref_name),
            base_sha: self.last_merge_target_commit.unwrap_or_default().commit_id,
            head_sha: self.last_merge_source_commit.unwrap_or_default().commit_id,
            html_url,
            draft: self.is_draft,
            additions: 0,
            deletions: 0,
            changed_files: 0,
        }
    }
}

#[derive(Debug, Deserialize)]
struct AdoIteration {
    id: u64,
}

#[derive(Debug, Deserialize)]
struct AdoItemMeta {
    #[serde(default)]
    path: String,
    #[serde(rename = "gitObjectType", default)]
    git_object_type: Option<String>,
}

#[derive(Debug, Deserialize)]
struct AdoChangeEntry {
    #[serde(rename = "changeType", default)]
    change_type: String,
    #[serde(rename = "originalPath", default)]
    original_path: Option<String>,
    item: AdoItemMeta,
    #[serde(default)]
    patch: Option<String>,
    #[serde(default)]
    additions: Option<u64>,
    #[serde(default)]
    deletions: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct AdoIterationChanges {
    #[serde(rename = "changeEntries", default)]
    change_entries: Vec<AdoChangeEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum AdoCommentType {
    Name(String),
    Code(u64),
}

#[derive(Debug, Deserialize)]
struct AdoComment {
    id: u64,
    author: AdoIdentity,
    #[serde(default)]
    content: Option<String>,
    #[serde(rename = "commentType", default)]
    comment_type: Option<AdoCommentType>,
    #[serde(rename = "publishedDate", default)]
    published_date: Option<String>,
    #[serde(rename = "lastUpdatedDate", default)]
    last_updated_date: Option<String>,
    #[serde(rename = "isDeleted", default)]
    is_deleted: bool,
}

impl AdoComment {
    fn into_domain(self, thread_id: u64) -> PrComment {
        PrComment {
            id: format!("{thread_id}:{}", self.id),
            author_login: self.author.login(),
            body: self.content.unwrap_or_default(),
            html_url: None,
            created_at: self.published_date,
            updated_at: self.last_updated_date,
        }
    }
}

#[derive(Debug, Deserialize)]
struct AdoThread {
    id: u64,
    #[serde(default)]
    comments: Vec<AdoComment>,
    #[serde(rename = "isDeleted", default)]
    is_deleted: bool,
}

#[derive(Debug, Serialize)]
struct AdoPatchComment<'a> {
    content: &'a str,
}

#[derive(Debug, Serialize)]
struct AdoNewComment<'a> {
    #[serde(rename = "parentCommentId")]
    parent_comment_id: u64,
    content: &'a str,
    #[serde(rename = "commentType")]
    comment_type: u64,
}

#[derive(Debug, Serialize)]
struct AdoCreateThread<'a> {
    comments: [AdoNewComment<'a>; 1],
    status: u64,
}

#[derive(Debug, Deserialize)]
struct AdoReviewer {
    #[serde(default)]
    id: String,
    #[serde(rename = "displayName", default)]
    display_name: String,
    #[serde(rename = "uniqueName", default)]
    unique_name: Option<String>,
    #[serde(default)]
    vote: i32,
}

impl AdoReviewer {
    fn into_domain(self) -> PrReview {
        let state = match self.vote {
            10 | 5 => ReviewState::Approved,
            -10 | -5 => ReviewState::ChangesRequested,
            _ => ReviewState::Pending,
        };
        let author_login = self
            .unique_name
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(&self.display_name)
            .to_string();
        PrReview { id: self.id, author_login, state, body: String::new(), submitted_at: None }
    }
}

#[derive(Debug, Serialize)]
struct AdoStatusContext<'a> {
    name: &'a str,
    genre: &'a str,
}

#[derive(Debug, Serialize)]
struct AdoCreateStatus<'a> {
    state: &'a str,
    description: &'a str,
    #[serde(rename = "targetUrl", skip_serializing_if = "Option::is_none")]
    target_url: Option<&'a str>,
    context: AdoStatusContext<'a>,
}

#[derive(Debug, Deserialize)]
struct AdoCommitStatus {
    #[serde(default)]
    id: u64,
    state: String,
    #[serde(rename = "targetUrl", default)]
    target_url: Option<String>,
}

impl AdoCommitStatus {
    fn into_domain(
        self,
        requested_status: CheckStatus,
        requested_conclusion: Option<CheckConclusion>,
    ) -> CheckRunResult {
        let (status, conclusion) = match self.state.as_str() {
            "pending" => {
                let s = if requested_status == CheckStatus::InProgress {
                    CheckStatus::InProgress
                } else {
                    CheckStatus::Queued
                };
                (s, None)
            }
            "failed" | "error" => {
                let c = match requested_conclusion {
                    Some(CheckConclusion::ActionRequired) => CheckConclusion::ActionRequired,
                    _ => CheckConclusion::Failure,
                };
                (CheckStatus::Completed, Some(c))
            }
            "notApplicable" => {
                let c = match requested_conclusion {
                    Some(CheckConclusion::Neutral) => CheckConclusion::Neutral,
                    _ => CheckConclusion::Skipped,
                };
                (CheckStatus::Completed, Some(c))
            }
            _ => (CheckStatus::Completed, Some(CheckConclusion::Success)),
        };
        CheckRunResult { id: self.id.to_string(), html_url: self.target_url, status, conclusion }
    }
}

#[derive(Debug, Deserialize)]
struct AdoItemContent {
    #[serde(default)]
    content: Option<String>,
}
