//! Shared GitHub REST API v3 client helpers reused across App and Action adapters.

use serde::{Deserialize, Serialize};
use url::Url;

use crate::http_common::{
    MAX_PAGES, decode_base64_utf8, ensure_success, is_bot_marked_comment, parse_json,
    parse_next_link, trim_slash, url_origin, validate_rel_path, verify_same_origin,
};
use crate::transport::{HttpMethod, HttpRequest, HttpResponse, HttpTransport, json_body};
use crate::{
    ChangedFile, CheckConclusion, CheckRunRequest, CheckRunResult, CheckStatus, FileChangeStatus,
    PlatformError, PlatformUser, PrComment, PrReview, PrState, PullRequest, PullRequestRef,
    RepoRef, ReviewState, UpsertCommentOutcome,
};

const API_VERSION: &str = "2022-11-28";

pub(crate) async fn fetch_pull_request<T: HttpTransport>(
    transport: &T,
    base_url: &str,
    token: &str,
    pr: &PullRequestRef,
) -> Result<PullRequest, PlatformError> {
    let url = format!("{}/repos/{}/pulls/{}", trim_slash(base_url), pr.repo, pr.number);
    let resp = send_json_req(transport, HttpMethod::Get, &url, token, None).await?;
    let gh: GhPullRequest = parse_json(&resp)?;
    Ok(gh.into_domain())
}

pub(crate) async fn fetch_changed_files<T: HttpTransport>(
    transport: &T,
    base_url: &str,
    token: &str,
    pr: &PullRequestRef,
) -> Result<Vec<ChangedFile>, PlatformError> {
    let initial = format!(
        "{}/repos/{}/pulls/{}/files?per_page=100",
        trim_slash(base_url),
        pr.repo,
        pr.number
    );
    let pages: Vec<GhChangedFile> = fetch_paginated(transport, &initial, token).await?;
    Ok(pages.into_iter().map(GhChangedFile::into_domain).collect())
}

pub(crate) async fn fetch_comments<T: HttpTransport>(
    transport: &T,
    base_url: &str,
    token: &str,
    pr: &PullRequestRef,
) -> Result<Vec<PrComment>, PlatformError> {
    let initial = format!(
        "{}/repos/{}/issues/{}/comments?per_page=100",
        trim_slash(base_url),
        pr.repo,
        pr.number
    );
    let pages: Vec<GhComment> = fetch_paginated(transport, &initial, token).await?;
    Ok(pages.into_iter().map(GhComment::into_domain).collect())
}

pub(crate) async fn upsert_marked_comment<T: HttpTransport>(
    transport: &T,
    base_url: &str,
    token: &str,
    pr: &PullRequestRef,
    marker: &str,
    body: &str,
) -> Result<UpsertCommentOutcome, PlatformError> {
    let payload = json_body(&GhCommentBody { body })?;
    if !marker.is_empty() {
        let initial = format!(
            "{}/repos/{}/issues/{}/comments?per_page=100",
            trim_slash(base_url),
            pr.repo,
            pr.number
        );
        let existing: Vec<GhComment> = fetch_paginated(transport, &initial, token).await?;
        // Only reuse a comment that a bot account wrote and that *starts* with the
        // marker. The token can edit other people's comments, so matching any body
        // that merely contains the marker would let a human quote (or an attacker
        // plant) the marker and have their comment overwritten.
        if let Some(found) = existing.into_iter().find(|c| is_own_marked_comment(c, marker)) {
            let url =
                format!("{}/repos/{}/issues/comments/{}", trim_slash(base_url), pr.repo, found.id);
            let resp =
                send_json_req(transport, HttpMethod::Patch, &url, token, Some(payload)).await?;
            let updated: GhComment = parse_json(&resp)?;
            return Ok(UpsertCommentOutcome { comment: updated.into_domain(), created: false });
        }
    }

    let url = format!("{}/repos/{}/issues/{}/comments", trim_slash(base_url), pr.repo, pr.number);
    let resp = send_json_req(transport, HttpMethod::Post, &url, token, Some(payload)).await?;
    let created: GhComment = parse_json(&resp)?;
    Ok(UpsertCommentOutcome { comment: created.into_domain(), created: true })
}

fn is_own_marked_comment(comment: &GhComment, marker: &str) -> bool {
    is_bot_marked_comment(
        comment.user.kind.as_deref() == Some("Bot"),
        comment.body.as_deref().unwrap_or(""),
        marker,
    )
}

pub(crate) async fn fetch_reviews<T: HttpTransport>(
    transport: &T,
    base_url: &str,
    token: &str,
    pr: &PullRequestRef,
) -> Result<Vec<PrReview>, PlatformError> {
    let initial = format!(
        "{}/repos/{}/pulls/{}/reviews?per_page=100",
        trim_slash(base_url),
        pr.repo,
        pr.number
    );
    let pages: Vec<GhReview> = fetch_paginated(transport, &initial, token).await?;
    Ok(pages.into_iter().map(GhReview::into_domain).collect())
}

pub(crate) async fn create_check_run<T: HttpTransport>(
    transport: &T,
    base_url: &str,
    token: &str,
    repo: &RepoRef,
    check: &CheckRunRequest,
) -> Result<CheckRunResult, PlatformError> {
    let url = format!("{}/repos/{repo}/check-runs", trim_slash(base_url));
    let payload = json_body(&GhCreateCheckRun {
        name: &check.name,
        head_sha: &check.head_sha,
        status: check_status_str(check.status),
        conclusion: check.conclusion.map(check_conclusion_str),
        details_url: check.details_url.as_deref(),
        output: GhCheckOutput { title: &check.title, summary: &check.summary },
    })?;
    let resp = send_json_req(transport, HttpMethod::Post, &url, token, Some(payload)).await?;
    let gh: GhCheckRunResponse = parse_json(&resp)?;
    Ok(gh.into_domain())
}

pub(crate) async fn fetch_file_content<T: HttpTransport>(
    transport: &T,
    base_url: &str,
    token: &str,
    repo: &RepoRef,
    git_ref: &str,
    path: &str,
) -> Result<Option<String>, PlatformError> {
    let rel = validate_rel_path(path)?;
    let mut parsed =
        Url::parse(trim_slash(base_url)).map_err(|e| PlatformError::Transport(e.to_string()))?;
    {
        let mut segs = parsed
            .path_segments_mut()
            .map_err(|()| PlatformError::Transport("base URL cannot be a base".to_string()))?;
        segs.push("repos");
        segs.push(&repo.owner);
        segs.push(&repo.name);
        segs.push("contents");
        for part in rel.split('/') {
            segs.push(part);
        }
    }
    parsed.query_pairs_mut().append_pair("ref", git_ref);
    let resp = send_raw_req(transport, HttpMethod::Get, parsed.as_str(), token, None).await?;
    if resp.status == 404 {
        return Ok(None);
    }
    ensure_success(&resp)?;
    let file: GhContentFile = parse_json(&resp)?;
    if file.encoding != "base64" {
        return Err(PlatformError::Serialization(format!(
            "unsupported GitHub contents encoding `{}`",
            file.encoding
        )));
    }
    let text = decode_base64_utf8(&file.content)?;
    Ok(Some(text))
}

async fn fetch_paginated<T: HttpTransport, Item: for<'de> Deserialize<'de>>(
    transport: &T,
    initial_url: &str,
    token: &str,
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
        let resp = send_json_req(transport, HttpMethod::Get, &url, token, None).await?;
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

pub(crate) async fn send_json_req<T: HttpTransport>(
    transport: &T,
    method: HttpMethod,
    url: &str,
    token: &str,
    body: Option<String>,
) -> Result<HttpResponse, PlatformError> {
    let resp = send_raw_req(transport, method, url, token, body).await?;
    ensure_success(&resp)?;
    Ok(resp)
}

async fn send_raw_req<T: HttpTransport>(
    transport: &T,
    method: HttpMethod,
    url: &str,
    token: &str,
    body: Option<String>,
) -> Result<HttpResponse, PlatformError> {
    let mut headers = vec![
        ("Authorization".to_string(), format!("Bearer {token}")),
        ("Accept".to_string(), "application/vnd.github+json".to_string()),
        ("X-GitHub-Api-Version".to_string(), API_VERSION.to_string()),
    ];
    if body.is_some() {
        headers.push(("Content-Type".to_string(), "application/json".to_string()));
    }
    transport.send(HttpRequest { method, url: url.to_string(), headers, body }).await
}

#[derive(Debug, Deserialize)]
pub(crate) struct GhUser {
    pub(crate) login: String,
    pub(crate) id: u64,
    #[serde(default)]
    pub(crate) email: Option<String>,
    /// GitHub account type: `"User"`, `"Bot"` or `"Organization"`.
    #[serde(rename = "type", default)]
    pub(crate) kind: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct GhGitRef {
    #[serde(rename = "ref")]
    pub(crate) branch_ref: String,
    pub(crate) sha: String,
}

#[derive(Debug, Deserialize)]
pub(crate) struct GhPullRequest {
    pub(crate) number: u64,
    #[serde(default)]
    pub(crate) title: String,
    #[serde(default)]
    pub(crate) body: Option<String>,
    pub(crate) state: String,
    #[serde(default)]
    pub(crate) merged: bool,
    #[serde(default)]
    pub(crate) merged_at: Option<String>,
    pub(crate) user: GhUser,
    pub(crate) base: GhGitRef,
    pub(crate) head: GhGitRef,
    #[serde(default)]
    pub(crate) html_url: String,
    #[serde(default)]
    pub(crate) draft: bool,
    #[serde(default)]
    pub(crate) additions: u64,
    #[serde(default)]
    pub(crate) deletions: u64,
    #[serde(default)]
    pub(crate) changed_files: u64,
}

impl GhPullRequest {
    pub(crate) fn into_domain(self) -> PullRequest {
        let state = if self.merged || self.merged_at.is_some() {
            PrState::Merged
        } else if self.state.eq_ignore_ascii_case("closed") {
            PrState::Closed
        } else {
            PrState::Open
        };
        PullRequest {
            number: self.number,
            title: self.title,
            body: self.body.unwrap_or_default(),
            state,
            author: PlatformUser {
                login: self.user.login,
                id: self.user.id.to_string(),
                email: self.user.email,
            },
            base_ref: self.base.branch_ref,
            head_ref: self.head.branch_ref,
            base_sha: self.base.sha,
            head_sha: self.head.sha,
            html_url: self.html_url,
            draft: self.draft,
            additions: self.additions,
            deletions: self.deletions,
            changed_files: self.changed_files,
        }
    }
}

#[derive(Debug, Deserialize)]
struct GhChangedFile {
    filename: String,
    #[serde(default)]
    previous_filename: Option<String>,
    status: String,
    #[serde(default)]
    additions: u64,
    #[serde(default)]
    deletions: u64,
    #[serde(default)]
    patch: Option<String>,
}

impl GhChangedFile {
    fn into_domain(self) -> ChangedFile {
        let status = match self.status.as_str() {
            "added" => FileChangeStatus::Added,
            "removed" => FileChangeStatus::Removed,
            "renamed" => FileChangeStatus::Renamed,
            "copied" => FileChangeStatus::Copied,
            "changed" => FileChangeStatus::Changed,
            _ => FileChangeStatus::Modified,
        };
        ChangedFile {
            path: self.filename,
            previous_path: self.previous_filename,
            status,
            additions: self.additions,
            deletions: self.deletions,
            patch: self.patch,
        }
    }
}

#[derive(Debug, Serialize)]
struct GhCommentBody<'a> {
    body: &'a str,
}

#[derive(Debug, Deserialize)]
struct GhComment {
    id: u64,
    user: GhUser,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    html_url: Option<String>,
    #[serde(default)]
    created_at: Option<String>,
    #[serde(default)]
    updated_at: Option<String>,
}

impl GhComment {
    fn into_domain(self) -> PrComment {
        PrComment {
            id: self.id.to_string(),
            author_login: self.user.login,
            body: self.body.unwrap_or_default(),
            html_url: self.html_url,
            created_at: self.created_at,
            updated_at: self.updated_at,
        }
    }
}

#[derive(Debug, Deserialize)]
struct GhReview {
    id: u64,
    user: GhUser,
    state: String,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    submitted_at: Option<String>,
}

impl GhReview {
    fn into_domain(self) -> PrReview {
        let state = match self.state.to_ascii_uppercase().as_str() {
            "APPROVED" => ReviewState::Approved,
            "CHANGES_REQUESTED" => ReviewState::ChangesRequested,
            "DISMISSED" => ReviewState::Dismissed,
            "PENDING" => ReviewState::Pending,
            _ => ReviewState::Commented,
        };
        PrReview {
            id: self.id.to_string(),
            author_login: self.user.login,
            state,
            body: self.body.unwrap_or_default(),
            submitted_at: self.submitted_at,
        }
    }
}

#[derive(Debug, Serialize)]
struct GhCreateCheckRun<'a> {
    name: &'a str,
    head_sha: &'a str,
    status: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    conclusion: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    details_url: Option<&'a str>,
    output: GhCheckOutput<'a>,
}

#[derive(Debug, Serialize)]
struct GhCheckOutput<'a> {
    title: &'a str,
    summary: &'a str,
}

#[derive(Debug, Deserialize)]
struct GhCheckRunResponse {
    id: u64,
    #[serde(default)]
    html_url: Option<String>,
    status: String,
    #[serde(default)]
    conclusion: Option<String>,
}

impl GhCheckRunResponse {
    fn into_domain(self) -> CheckRunResult {
        let status = match self.status.as_str() {
            "queued" => CheckStatus::Queued,
            "in_progress" => CheckStatus::InProgress,
            _ => CheckStatus::Completed,
        };
        let conclusion = self.conclusion.as_deref().map(|c| match c {
            "neutral" => CheckConclusion::Neutral,
            "action_required" => CheckConclusion::ActionRequired,
            "failure" => CheckConclusion::Failure,
            "skipped" => CheckConclusion::Skipped,
            _ => CheckConclusion::Success,
        });
        CheckRunResult { id: self.id.to_string(), html_url: self.html_url, status, conclusion }
    }
}

#[derive(Debug, Deserialize)]
struct GhContentFile {
    encoding: String,
    content: String,
}

const fn check_status_str(status: CheckStatus) -> &'static str {
    match status {
        CheckStatus::Queued => "queued",
        CheckStatus::InProgress => "in_progress",
        CheckStatus::Completed => "completed",
    }
}

const fn check_conclusion_str(conclusion: CheckConclusion) -> &'static str {
    match conclusion {
        CheckConclusion::Success => "success",
        CheckConclusion::Neutral => "neutral",
        CheckConclusion::ActionRequired => "action_required",
        CheckConclusion::Failure => "failure",
        CheckConclusion::Skipped => "skipped",
    }
}
