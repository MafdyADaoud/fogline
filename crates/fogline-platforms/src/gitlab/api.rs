//! Shared GitLab REST API v4 client helpers reused across App and Action adapters.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use url::Url;

use crate::action_common::{validate_commit_sha, validate_git_ref};
use crate::http_common::{
    MAX_PAGES, count_patch_lines, decode_base64_utf8, encode_path_segment, ensure_success,
    extract_hunks_patch, is_bot_marked_comment, parse_json, parse_next_link, trim_slash,
    url_origin, validate_project_path, validate_rel_path, verify_same_origin,
};
use crate::transport::{HttpMethod, HttpRequest, HttpResponse, HttpTransport, json_body};
use crate::{
    ChangedFile, CheckConclusion, CheckRunRequest, CheckRunResult, CheckStatus, FileChangeStatus,
    PlatformError, PlatformUser, PrComment, PrReview, PrState, PullRequest, PullRequestRef,
    RepoRef, ReviewState, UpsertCommentOutcome,
};

/// Authentication header style used against GitLab REST API v4.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum GitLabAuth {
    /// OAuth/fine-grained token sent as `Authorization: Bearer <token>`.
    #[default]
    Bearer,
    /// Personal/project/group access token sent as `PRIVATE-TOKEN: <token>`.
    PrivateToken,
    /// GitLab CI runner token sent as `JOB-TOKEN: <token>`.
    JobToken,
}

impl GitLabAuth {
    fn header(self, token: &str) -> (&'static str, String) {
        match self {
            Self::Bearer => ("Authorization", format!("Bearer {token}")),
            Self::PrivateToken => ("PRIVATE-TOKEN", token.to_string()),
            Self::JobToken => ("JOB-TOKEN", token.to_string()),
        }
    }
}

/// Request context shared across GitLab API calls.
pub(crate) struct GitLabClientCtx<'a> {
    pub(crate) base_url: &'a str,
    pub(crate) token: &'a str,
    pub(crate) auth: GitLabAuth,
    pub(crate) project_path: Option<&'a str>,
    pub(crate) bot_username: Option<&'a str>,
}

fn encoded_project(ctx: &GitLabClientCtx<'_>, repo: &RepoRef) -> Result<String, PlatformError> {
    let raw = match ctx.project_path {
        Some(override_path) => validate_project_path(override_path)?,
        None => repo.full_name(),
    };
    Ok(encode_path_segment(&raw))
}

pub(crate) async fn fetch_pull_request<T: HttpTransport>(
    transport: &T,
    ctx: &GitLabClientCtx<'_>,
    pr: &PullRequestRef,
) -> Result<PullRequest, PlatformError> {
    let project = encoded_project(ctx, &pr.repo)?;
    let url =
        format!("{}/projects/{project}/merge_requests/{}", trim_slash(ctx.base_url), pr.number);
    let resp = send_json_req(transport, ctx, HttpMethod::Get, &url, None).await?;
    let mr: GlMergeRequest = parse_json(&resp)?;
    Ok(mr.into_domain())
}

pub(crate) async fn fetch_changed_files<T: HttpTransport>(
    transport: &T,
    ctx: &GitLabClientCtx<'_>,
    pr: &PullRequestRef,
) -> Result<Vec<ChangedFile>, PlatformError> {
    let project = encoded_project(ctx, &pr.repo)?;
    let initial = format!(
        "{}/projects/{project}/merge_requests/{}/diffs?per_page=100",
        trim_slash(ctx.base_url),
        pr.number
    );
    let diffs: Vec<GlDiff> = fetch_paginated(transport, ctx, &initial).await?;
    Ok(diffs.into_iter().map(GlDiff::into_domain).collect())
}

pub(crate) async fn fetch_comments<T: HttpTransport>(
    transport: &T,
    ctx: &GitLabClientCtx<'_>,
    pr: &PullRequestRef,
) -> Result<Vec<PrComment>, PlatformError> {
    let project = encoded_project(ctx, &pr.repo)?;
    let notes = fetch_notes(transport, ctx, &project, pr.number).await?;
    Ok(notes.into_iter().filter(|n| !n.system).map(GlNote::into_domain).collect())
}

pub(crate) async fn upsert_marked_comment<T: HttpTransport>(
    transport: &T,
    ctx: &GitLabClientCtx<'_>,
    pr: &PullRequestRef,
    marker: &str,
    body: &str,
) -> Result<UpsertCommentOutcome, PlatformError> {
    let project = encoded_project(ctx, &pr.repo)?;
    let payload = json_body(&GlNoteBody { body })?;
    if !marker.is_empty() {
        let existing = fetch_notes(transport, ctx, &project, pr.number).await?;
        // Only reuse a non-system note authored by the bot/configured account whose body *starts*
        // with the marker so human comments quoting or planting the marker are never overwritten.
        if let Some(found) =
            existing.into_iter().find(|n| is_own_marked_note(n, marker, ctx.bot_username))
        {
            let url = format!(
                "{}/projects/{project}/merge_requests/{}/notes/{}",
                trim_slash(ctx.base_url),
                pr.number,
                found.id
            );
            let resp = send_json_req(transport, ctx, HttpMethod::Put, &url, Some(payload)).await?;
            let updated: GlNote = parse_json(&resp)?;
            return Ok(UpsertCommentOutcome { comment: updated.into_domain(), created: false });
        }
    }

    let url = format!(
        "{}/projects/{project}/merge_requests/{}/notes",
        trim_slash(ctx.base_url),
        pr.number
    );
    let resp = send_json_req(transport, ctx, HttpMethod::Post, &url, Some(payload)).await?;
    let created: GlNote = parse_json(&resp)?;
    Ok(UpsertCommentOutcome { comment: created.into_domain(), created: true })
}

fn is_own_marked_note(note: &GlNote, marker: &str, bot_username: Option<&str>) -> bool {
    if note.system {
        return false;
    }
    let is_owner = match bot_username {
        Some(expected) => note.author.username == expected,
        None => note.author.bot,
    };
    is_bot_marked_comment(is_owner, &note.body, marker)
}

pub(crate) async fn fetch_reviews<T: HttpTransport>(
    transport: &T,
    ctx: &GitLabClientCtx<'_>,
    pr: &PullRequestRef,
) -> Result<Vec<PrReview>, PlatformError> {
    let project = encoded_project(ctx, &pr.repo)?;
    let approvals_url = format!(
        "{}/projects/{project}/merge_requests/{}/approvals",
        trim_slash(ctx.base_url),
        pr.number
    );
    let resp = send_json_req(transport, ctx, HttpMethod::Get, &approvals_url, None).await?;
    let approvals: GlApprovals = parse_json(&resp)?;

    let mut approved_users = BTreeSet::new();
    let mut reviews = Vec::new();
    for entry in approvals.approved_by {
        approved_users.insert(entry.user.username.clone());
        reviews.push(PrReview {
            id: format!("approval-{}", entry.user.id),
            author_login: entry.user.username,
            state: ReviewState::Approved,
            body: String::new(),
            submitted_at: None,
        });
    }

    // Surface formal GitLab system notes for change requests without treating regular notes/comments
    // as reviews (matching GitHub's separation between comments and reviews).
    let notes = fetch_notes(transport, ctx, &project, pr.number).await?;
    for note in notes {
        if !note.system || approved_users.contains(&note.author.username) {
            continue;
        }
        let lowered = note.body.trim().to_ascii_lowercase();
        if lowered == "requested changes" || lowered.starts_with("requested changes ") {
            reviews.push(PrReview {
                id: format!("note-{}", note.id),
                author_login: note.author.username,
                state: ReviewState::ChangesRequested,
                body: note.body,
                submitted_at: note.created_at,
            });
        }
    }

    Ok(reviews)
}

pub(crate) async fn create_commit_status<T: HttpTransport>(
    transport: &T,
    ctx: &GitLabClientCtx<'_>,
    repo: &RepoRef,
    check: &CheckRunRequest,
) -> Result<CheckRunResult, PlatformError> {
    validate_commit_sha(&check.head_sha)?;
    let project = encoded_project(ctx, repo)?;
    let url =
        format!("{}/projects/{project}/statuses/{}", trim_slash(ctx.base_url), check.head_sha);
    let state = gitlab_status_str(check.status, check.conclusion);
    let payload = json_body(&GlCreateStatus {
        state,
        name: &check.name,
        description: &check.title,
        target_url: check.details_url.as_deref(),
    })?;
    let resp = send_json_req(transport, ctx, HttpMethod::Post, &url, Some(payload)).await?;
    let created: GlCommitStatus = parse_json(&resp)?;
    Ok(created.into_domain(check.conclusion))
}

pub(crate) async fn fetch_file_content<T: HttpTransport>(
    transport: &T,
    ctx: &GitLabClientCtx<'_>,
    repo: &RepoRef,
    git_ref: &str,
    path: &str,
) -> Result<Option<String>, PlatformError> {
    let rel = validate_rel_path(path)?;
    validate_git_ref(git_ref)?;
    let project = encoded_project(ctx, repo)?;
    let encoded_path = encode_path_segment(&rel);
    let raw_url =
        format!("{}/projects/{project}/repository/files/{encoded_path}", trim_slash(ctx.base_url));
    let mut parsed = Url::parse(&raw_url).map_err(|e| PlatformError::Transport(e.to_string()))?;
    parsed.query_pairs_mut().append_pair("ref", git_ref);
    let resp = send_raw_req(transport, ctx, HttpMethod::Get, parsed.as_str(), None).await?;
    if resp.status == 404 {
        return Ok(None);
    }
    ensure_success(&resp)?;
    let file: GlRepositoryFile = parse_json(&resp)?;
    if file.encoding != "base64" {
        return Err(PlatformError::Serialization(format!(
            "unsupported GitLab repository file encoding `{}`",
            file.encoding
        )));
    }
    let text = decode_base64_utf8(&file.content)?;
    Ok(Some(text))
}

async fn fetch_notes<T: HttpTransport>(
    transport: &T,
    ctx: &GitLabClientCtx<'_>,
    encoded_project: &str,
    mr_iid: u64,
) -> Result<Vec<GlNote>, PlatformError> {
    let initial = format!(
        "{}/projects/{encoded_project}/merge_requests/{mr_iid}/notes?per_page=100&sort=asc&order_by=created_at",
        trim_slash(ctx.base_url)
    );
    fetch_paginated(transport, ctx, &initial).await
}

async fn fetch_paginated<T: HttpTransport, Item: for<'de> Deserialize<'de>>(
    transport: &T,
    ctx: &GitLabClientCtx<'_>,
    initial_url: &str,
) -> Result<Vec<Item>, PlatformError> {
    let origin = url_origin(initial_url)?;
    let mut items = Vec::new();
    let mut next_url = Some(initial_url.to_string());
    let mut pages = 0_u32;
    while let Some(url) = next_url {
        pages += 1;
        if pages > MAX_PAGES {
            return Err(PlatformError::Transport("pagination limit exceeded".to_string()));
        }
        let resp = send_json_req(transport, ctx, HttpMethod::Get, &url, None).await?;
        let mut page_items: Vec<Item> = parse_json(&resp)?;
        items.append(&mut page_items);
        next_url = parse_next_link(resp.header("link"));
        // The token goes with every page, so only follow `Link` URLs on the API's own origin.
        if let Some(next) = next_url.as_deref() {
            verify_same_origin(&origin, next)?;
        }
    }
    Ok(items)
}

async fn send_json_req<T: HttpTransport>(
    transport: &T,
    ctx: &GitLabClientCtx<'_>,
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
    ctx: &GitLabClientCtx<'_>,
    method: HttpMethod,
    url: &str,
    body: Option<String>,
) -> Result<HttpResponse, PlatformError> {
    let (auth_name, auth_val) = ctx.auth.header(ctx.token);
    let mut headers = vec![
        (auth_name.to_string(), auth_val),
        ("Accept".to_string(), "application/json".to_string()),
    ];
    if body.is_some() {
        headers.push(("Content-Type".to_string(), "application/json".to_string()));
    }
    transport.send(HttpRequest { method, url: url.to_string(), headers, body }).await
}

const fn gitlab_status_str(
    status: CheckStatus,
    conclusion: Option<CheckConclusion>,
) -> &'static str {
    match status {
        CheckStatus::Queued => "pending",
        CheckStatus::InProgress => "running",
        CheckStatus::Completed => match conclusion {
            Some(CheckConclusion::Failure | CheckConclusion::ActionRequired) => "failed",
            Some(CheckConclusion::Skipped) => "canceled",
            Some(CheckConclusion::Success | CheckConclusion::Neutral) | None => "success",
        },
    }
}

#[derive(Debug, Deserialize)]
pub(crate) struct GlUser {
    pub(crate) id: u64,
    pub(crate) username: String,
    #[serde(default)]
    pub(crate) email: Option<String>,
    #[serde(default)]
    pub(crate) bot: bool,
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct GlDiffRefs {
    #[serde(default)]
    pub(crate) base_sha: Option<String>,
    #[serde(default)]
    pub(crate) head_sha: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct GlMergeRequest {
    pub(crate) iid: u64,
    #[serde(default)]
    pub(crate) title: String,
    #[serde(default)]
    pub(crate) description: Option<String>,
    pub(crate) state: String,
    pub(crate) author: GlUser,
    pub(crate) target_branch: String,
    pub(crate) source_branch: String,
    #[serde(default)]
    pub(crate) diff_refs: Option<GlDiffRefs>,
    #[serde(default)]
    pub(crate) sha: Option<String>,
    #[serde(default)]
    pub(crate) web_url: String,
    #[serde(default)]
    pub(crate) draft: bool,
    #[serde(default)]
    pub(crate) work_in_progress: bool,
    #[serde(default)]
    pub(crate) changes_count: Option<String>,
}

impl GlMergeRequest {
    pub(crate) fn into_domain(self) -> PullRequest {
        let state = if self.state.eq_ignore_ascii_case("merged") {
            PrState::Merged
        } else if self.state.eq_ignore_ascii_case("closed") {
            PrState::Closed
        } else {
            PrState::Open
        };
        let refs = self.diff_refs.unwrap_or_default();
        let base_sha = refs.base_sha.unwrap_or_default();
        let head_sha = self.sha.or(refs.head_sha).unwrap_or_default();
        let changed_files =
            self.changes_count.as_deref().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
        PullRequest {
            number: self.iid,
            title: self.title,
            body: self.description.unwrap_or_default(),
            state,
            author: PlatformUser {
                login: self.author.username,
                id: self.author.id.to_string(),
                email: self.author.email,
            },
            base_ref: self.target_branch,
            head_ref: self.source_branch,
            base_sha,
            head_sha,
            html_url: self.web_url,
            draft: self.draft || self.work_in_progress,
            additions: 0,
            deletions: 0,
            changed_files,
        }
    }
}

#[derive(Debug, Deserialize)]
struct GlDiff {
    old_path: String,
    new_path: String,
    #[serde(default)]
    new_file: bool,
    #[serde(default)]
    renamed_file: bool,
    #[serde(default)]
    deleted_file: bool,
    #[serde(default)]
    diff: String,
}

impl GlDiff {
    fn into_domain(self) -> ChangedFile {
        let status = if self.new_file {
            FileChangeStatus::Added
        } else if self.deleted_file {
            FileChangeStatus::Removed
        } else if self.renamed_file || self.old_path != self.new_path {
            FileChangeStatus::Renamed
        } else {
            FileChangeStatus::Modified
        };
        let previous_path =
            if status == FileChangeStatus::Renamed { Some(self.old_path) } else { None };
        let patch = extract_hunks_patch(&self.diff);
        let (additions, deletions) = patch.as_deref().map_or((0, 0), count_patch_lines);
        ChangedFile { path: self.new_path, previous_path, status, additions, deletions, patch }
    }
}

#[derive(Debug, Serialize)]
struct GlNoteBody<'a> {
    body: &'a str,
}

#[derive(Debug, Deserialize)]
struct GlNote {
    id: u64,
    author: GlUser,
    body: String,
    #[serde(default)]
    system: bool,
    #[serde(default)]
    created_at: Option<String>,
    #[serde(default)]
    updated_at: Option<String>,
}

impl GlNote {
    fn into_domain(self) -> PrComment {
        PrComment {
            id: self.id.to_string(),
            author_login: self.author.username,
            body: self.body,
            html_url: None,
            created_at: self.created_at,
            updated_at: self.updated_at,
        }
    }
}

#[derive(Debug, Deserialize)]
struct GlApprovalEntry {
    user: GlUser,
}

#[derive(Debug, Deserialize)]
struct GlApprovals {
    #[serde(default)]
    approved_by: Vec<GlApprovalEntry>,
}

#[derive(Debug, Serialize)]
struct GlCreateStatus<'a> {
    state: &'a str,
    name: &'a str,
    description: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    target_url: Option<&'a str>,
}

#[derive(Debug, Deserialize)]
struct GlCommitStatus {
    id: u64,
    status: String,
    #[serde(default)]
    target_url: Option<String>,
}

impl GlCommitStatus {
    fn into_domain(self, requested_conclusion: Option<CheckConclusion>) -> CheckRunResult {
        let (status, conclusion) = match self.status.as_str() {
            "pending" => (CheckStatus::Queued, None),
            "running" => (CheckStatus::InProgress, None),
            "failed" => {
                let c = match requested_conclusion {
                    Some(CheckConclusion::ActionRequired) => CheckConclusion::ActionRequired,
                    _ => CheckConclusion::Failure,
                };
                (CheckStatus::Completed, Some(c))
            }
            "canceled" => (CheckStatus::Completed, Some(CheckConclusion::Skipped)),
            _ => {
                let c = match requested_conclusion {
                    Some(CheckConclusion::Neutral) => CheckConclusion::Neutral,
                    _ => CheckConclusion::Success,
                };
                (CheckStatus::Completed, Some(c))
            }
        };
        CheckRunResult { id: self.id.to_string(), html_url: self.target_url, status, conclusion }
    }
}

#[derive(Debug, Deserialize)]
struct GlRepositoryFile {
    encoding: String,
    content: String,
}
