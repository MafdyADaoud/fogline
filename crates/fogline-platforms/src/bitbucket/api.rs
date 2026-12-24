//! Shared Bitbucket REST API helpers covering both Bitbucket Cloud (2.0) and Bitbucket Data
//! Center / Server (1.0).

use std::collections::BTreeMap;

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::action_common::{validate_commit_sha, validate_git_ref};
use crate::http_common::{
    MAX_PAGES, count_patch_lines, encode_path_segment, ensure_success, extract_hunks_patch,
    is_bot_marked_comment, parse_json, trim_slash, url_origin, validate_rel_path,
    verify_same_origin,
};
use crate::transport::{HttpMethod, HttpRequest, HttpResponse, HttpTransport, json_body};
use crate::{
    ChangedFile, CheckConclusion, CheckRunRequest, CheckRunResult, CheckStatus, FileChangeStatus,
    PlatformError, PlatformUser, PrComment, PrReview, PrState, PullRequest, PullRequestRef,
    RepoRef, ReviewState, UpsertCommentOutcome,
};

const DEFAULT_BUILD_STATUS_URL: &str = "https://fogline.dev";
const MAX_BUILD_KEY_LEN: usize = 40;

/// Bitbucket deployment flavor selecting REST API paths and payload schemas.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BitbucketFlavor {
    /// Bitbucket Cloud REST API 2.0 (`https://api.bitbucket.org/2.0`).
    #[default]
    Cloud,
    /// Bitbucket Data Center / Server REST API 1.0 (`https://<host>/rest/api/1.0`).
    DataCenter,
}

/// Authentication header style used against Bitbucket REST APIs.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum BitbucketAuth {
    /// Repository/workspace/HTTP access token or `OAuth2` sent as `Authorization: Bearer <token>`.
    #[default]
    Bearer,
    /// Cloud app password or Data Center basic auth sent as
    /// `Authorization: Basic base64("<username>:<token>")`.
    Basic {
        /// Account username paired with `token`.
        username: String,
    },
}

impl BitbucketAuth {
    fn header(&self, token: &str) -> String {
        match self {
            Self::Bearer => format!("Bearer {token}"),
            Self::Basic { username } => {
                let encoded =
                    base64::engine::general_purpose::STANDARD.encode(format!("{username}:{token}"));
                format!("Basic {encoded}")
            }
        }
    }
}

/// Request context shared across Bitbucket API calls.
pub(crate) struct BitbucketClientCtx<'a> {
    pub(crate) base_url: &'a str,
    pub(crate) token: &'a str,
    pub(crate) auth: &'a BitbucketAuth,
    pub(crate) flavor: BitbucketFlavor,
    pub(crate) bot_username: Option<&'a str>,
}

fn repo_url(ctx: &BitbucketClientCtx<'_>, repo: &RepoRef) -> String {
    let owner = encode_path_segment(&repo.owner);
    let name = encode_path_segment(&repo.name);
    match ctx.flavor {
        BitbucketFlavor::Cloud => {
            format!("{}/repositories/{owner}/{name}", trim_slash(ctx.base_url))
        }
        BitbucketFlavor::DataCenter => {
            format!("{}/projects/{owner}/repos/{name}", trim_slash(ctx.base_url))
        }
    }
}

fn encode_rel_path_segments(rel_path: &str) -> String {
    rel_path.split('/').map(encode_path_segment).collect::<Vec<_>>().join("/")
}

pub(crate) async fn fetch_pull_request<T: HttpTransport>(
    transport: &T,
    ctx: &BitbucketClientCtx<'_>,
    pr: &PullRequestRef,
) -> Result<PullRequest, PlatformError> {
    match ctx.flavor {
        BitbucketFlavor::Cloud => {
            let url = format!("{}/pullrequests/{}", repo_url(ctx, &pr.repo), pr.number);
            let resp = send_json_req(transport, ctx, HttpMethod::Get, &url, None).await?;
            let bb: BbCloudPullRequest = parse_json(&resp)?;
            Ok(bb.into_domain())
        }
        BitbucketFlavor::DataCenter => {
            let url = format!("{}/pull-requests/{}", repo_url(ctx, &pr.repo), pr.number);
            let resp = send_json_req(transport, ctx, HttpMethod::Get, &url, None).await?;
            let bb: BbDcPullRequest = parse_json(&resp)?;
            Ok(bb.into_domain())
        }
    }
}

pub(crate) async fn fetch_changed_files<T: HttpTransport>(
    transport: &T,
    ctx: &BitbucketClientCtx<'_>,
    pr: &PullRequestRef,
) -> Result<Vec<ChangedFile>, PlatformError> {
    match ctx.flavor {
        BitbucketFlavor::Cloud => fetch_cloud_changed_files(transport, ctx, pr).await,
        BitbucketFlavor::DataCenter => fetch_dc_changed_files(transport, ctx, pr).await,
    }
}

async fn fetch_cloud_changed_files<T: HttpTransport>(
    transport: &T,
    ctx: &BitbucketClientCtx<'_>,
    pr: &PullRequestRef,
) -> Result<Vec<ChangedFile>, PlatformError> {
    let base = repo_url(ctx, &pr.repo);
    let initial = format!("{base}/pullrequests/{}/diffstat?pagelen=100", pr.number);
    let entries: Vec<BbCloudDiffstat> = fetch_cloud_paginated(transport, ctx, &initial).await?;

    let diff_url = format!("{base}/pullrequests/{}/diff", pr.number);
    let diff_resp =
        send_raw_req(transport, ctx, HttpMethod::Get, &diff_url, None, "text/plain").await?;
    let patches = if (200..300).contains(&diff_resp.status) {
        parse_unified_diff_by_file(&diff_resp.body)
    } else {
        BTreeMap::new()
    };

    Ok(entries.into_iter().map(|e| e.into_domain(&patches)).collect())
}

async fn fetch_dc_changed_files<T: HttpTransport>(
    transport: &T,
    ctx: &BitbucketClientCtx<'_>,
    pr: &PullRequestRef,
) -> Result<Vec<ChangedFile>, PlatformError> {
    let base = repo_url(ctx, &pr.repo);
    let initial = format!("{base}/pull-requests/{}/changes?limit=100", pr.number);
    let entries: Vec<BbDcChange> = fetch_dc_paginated(transport, ctx, &initial).await?;

    // `/diff` answers structured JSON; `.diff` is the endpoint that answers a raw unified diff.
    let diff_url = format!("{base}/pull-requests/{}.diff", pr.number);
    let diff_resp =
        send_raw_req(transport, ctx, HttpMethod::Get, &diff_url, None, "text/plain").await?;
    let patches = if (200..300).contains(&diff_resp.status) {
        parse_unified_diff_by_file(&diff_resp.body)
    } else {
        BTreeMap::new()
    };

    Ok(entries.into_iter().map(|e| e.into_domain(&patches)).collect())
}

pub(crate) async fn fetch_comments<T: HttpTransport>(
    transport: &T,
    ctx: &BitbucketClientCtx<'_>,
    pr: &PullRequestRef,
) -> Result<Vec<PrComment>, PlatformError> {
    match ctx.flavor {
        BitbucketFlavor::Cloud => {
            let comments = fetch_cloud_comments(transport, ctx, pr).await?;
            Ok(comments
                .into_iter()
                .filter(|c| !c.deleted)
                .map(BbCloudComment::into_domain)
                .collect())
        }
        BitbucketFlavor::DataCenter => {
            let comments = fetch_dc_comments(transport, ctx, pr).await?;
            Ok(comments.into_iter().map(BbDcComment::into_domain).collect())
        }
    }
}

pub(crate) async fn upsert_marked_comment<T: HttpTransport>(
    transport: &T,
    ctx: &BitbucketClientCtx<'_>,
    pr: &PullRequestRef,
    marker: &str,
    body: &str,
) -> Result<UpsertCommentOutcome, PlatformError> {
    match ctx.flavor {
        BitbucketFlavor::Cloud => upsert_cloud_comment(transport, ctx, pr, marker, body).await,
        BitbucketFlavor::DataCenter => upsert_dc_comment(transport, ctx, pr, marker, body).await,
    }
}

async fn upsert_cloud_comment<T: HttpTransport>(
    transport: &T,
    ctx: &BitbucketClientCtx<'_>,
    pr: &PullRequestRef,
    marker: &str,
    body: &str,
) -> Result<UpsertCommentOutcome, PlatformError> {
    let base = repo_url(ctx, &pr.repo);
    let payload = json_body(&BbCloudCommentReq { content: BbCloudContentReq { raw: body } })?;
    if !marker.is_empty() {
        let existing = fetch_cloud_comments(transport, ctx, pr).await?;
        if let Some(found) =
            existing.into_iter().find(|c| is_own_cloud_comment(c, marker, ctx.bot_username))
        {
            let url = format!("{base}/pullrequests/{}/comments/{}", pr.number, found.id);
            let resp = send_json_req(transport, ctx, HttpMethod::Put, &url, Some(payload)).await?;
            let updated: BbCloudComment = parse_json(&resp)?;
            return Ok(UpsertCommentOutcome { comment: updated.into_domain(), created: false });
        }
    }

    let url = format!("{base}/pullrequests/{}/comments", pr.number);
    let resp = send_json_req(transport, ctx, HttpMethod::Post, &url, Some(payload)).await?;
    let created: BbCloudComment = parse_json(&resp)?;
    Ok(UpsertCommentOutcome { comment: created.into_domain(), created: true })
}

async fn upsert_dc_comment<T: HttpTransport>(
    transport: &T,
    ctx: &BitbucketClientCtx<'_>,
    pr: &PullRequestRef,
    marker: &str,
    body: &str,
) -> Result<UpsertCommentOutcome, PlatformError> {
    let base = repo_url(ctx, &pr.repo);
    if !marker.is_empty() {
        let existing = fetch_dc_comments(transport, ctx, pr).await?;
        if let Some(found) =
            existing.into_iter().find(|c| is_own_dc_comment(c, marker, ctx.bot_username))
        {
            let url = format!("{base}/pull-requests/{}/comments/{}", pr.number, found.id);
            let payload = json_body(&BbDcCommentUpdateReq { text: body, version: found.version })?;
            let resp = send_json_req(transport, ctx, HttpMethod::Put, &url, Some(payload)).await?;
            let updated: BbDcComment = parse_json(&resp)?;
            return Ok(UpsertCommentOutcome { comment: updated.into_domain(), created: false });
        }
    }

    let url = format!("{base}/pull-requests/{}/comments", pr.number);
    let payload = json_body(&BbDcCommentCreateReq { text: body })?;
    let resp = send_json_req(transport, ctx, HttpMethod::Post, &url, Some(payload)).await?;
    let created: BbDcComment = parse_json(&resp)?;
    Ok(UpsertCommentOutcome { comment: created.into_domain(), created: true })
}

fn is_own_cloud_comment(
    comment: &BbCloudComment,
    marker: &str,
    bot_username: Option<&str>,
) -> bool {
    if comment.deleted {
        return false;
    }
    let is_owner = match bot_username {
        Some(expected) => comment.user.matches_identity(expected),
        None => matches!(comment.user.user_type.as_deref(), Some("bot" | "app_user")),
    };
    is_bot_marked_comment(is_owner, comment.raw_body(), marker)
}

fn is_own_dc_comment(comment: &BbDcComment, marker: &str, bot_username: Option<&str>) -> bool {
    let is_owner =
        match bot_username {
            Some(expected) => comment.author.matches_identity(expected),
            None => comment.author.user_type.as_deref().is_some_and(|t| {
                t.eq_ignore_ascii_case("BOT") || t.eq_ignore_ascii_case("SERVICE")
            }),
        };
    is_bot_marked_comment(is_owner, &comment.text, marker)
}

pub(crate) async fn fetch_reviews<T: HttpTransport>(
    transport: &T,
    ctx: &BitbucketClientCtx<'_>,
    pr: &PullRequestRef,
) -> Result<Vec<PrReview>, PlatformError> {
    match ctx.flavor {
        BitbucketFlavor::Cloud => {
            let url = format!("{}/pullrequests/{}", repo_url(ctx, &pr.repo), pr.number);
            let resp = send_json_req(transport, ctx, HttpMethod::Get, &url, None).await?;
            let bb: BbCloudPullRequest = parse_json(&resp)?;
            Ok(bb.participants_as_reviews())
        }
        BitbucketFlavor::DataCenter => {
            let url = format!("{}/pull-requests/{}", repo_url(ctx, &pr.repo), pr.number);
            let resp = send_json_req(transport, ctx, HttpMethod::Get, &url, None).await?;
            let bb: BbDcPullRequest = parse_json(&resp)?;
            Ok(bb.reviewers_as_reviews())
        }
    }
}

pub(crate) async fn create_commit_status<T: HttpTransport>(
    transport: &T,
    ctx: &BitbucketClientCtx<'_>,
    repo: &RepoRef,
    check: &CheckRunRequest,
) -> Result<CheckRunResult, PlatformError> {
    validate_commit_sha(&check.head_sha)?;
    let url = match ctx.flavor {
        BitbucketFlavor::Cloud => {
            format!("{}/commit/{}/statuses/build", repo_url(ctx, repo), check.head_sha)
        }
        BitbucketFlavor::DataCenter => {
            format!("{}/commits/{}/builds", repo_url(ctx, repo), check.head_sha)
        }
    };
    let key = build_status_key(&check.name);
    let state = bitbucket_status_str(check.status, check.conclusion);
    let target_url = check.details_url.as_deref().unwrap_or(DEFAULT_BUILD_STATUS_URL);
    let payload = json_body(&BbBuildStatusReq {
        key: &key,
        state,
        name: &check.name,
        description: &check.title,
        url: target_url,
    })?;
    let resp = send_json_req(transport, ctx, HttpMethod::Post, &url, Some(payload)).await?;
    // Data Center acknowledges a build status without echoing it back.
    let created = if resp.body.trim().is_empty() {
        BbBuildStatusResp { key: None, state: state.to_string(), url: Some(target_url.to_string()) }
    } else {
        parse_json(&resp)?
    };
    Ok(created.into_domain(&key, check.details_url.as_deref(), check.conclusion))
}

pub(crate) async fn fetch_file_content<T: HttpTransport>(
    transport: &T,
    ctx: &BitbucketClientCtx<'_>,
    repo: &RepoRef,
    git_ref: &str,
    path: &str,
) -> Result<Option<String>, PlatformError> {
    let rel = validate_rel_path(path)?;
    validate_git_ref(git_ref)?;
    let encoded_path = encode_rel_path_segments(&rel);
    let url = match ctx.flavor {
        BitbucketFlavor::Cloud => {
            let encoded_ref = encode_path_segment(git_ref);
            format!("{}/src/{encoded_ref}/{encoded_path}", repo_url(ctx, repo))
        }
        BitbucketFlavor::DataCenter => {
            let raw = format!("{}/raw/{encoded_path}", repo_url(ctx, repo));
            let mut parsed =
                Url::parse(&raw).map_err(|e| PlatformError::Transport(e.to_string()))?;
            parsed.query_pairs_mut().append_pair("at", git_ref);
            parsed.to_string()
        }
    };
    let resp = send_raw_req(transport, ctx, HttpMethod::Get, &url, None, "text/plain").await?;
    if resp.status == 404 {
        return Ok(None);
    }
    ensure_success(&resp)?;
    Ok(Some(resp.body))
}

async fn fetch_cloud_comments<T: HttpTransport>(
    transport: &T,
    ctx: &BitbucketClientCtx<'_>,
    pr: &PullRequestRef,
) -> Result<Vec<BbCloudComment>, PlatformError> {
    let initial =
        format!("{}/pullrequests/{}/comments?pagelen=100", repo_url(ctx, &pr.repo), pr.number);
    fetch_cloud_paginated(transport, ctx, &initial).await
}

async fn fetch_dc_comments<T: HttpTransport>(
    transport: &T,
    ctx: &BitbucketClientCtx<'_>,
    pr: &PullRequestRef,
) -> Result<Vec<BbDcComment>, PlatformError> {
    let initial =
        format!("{}/pull-requests/{}/activities?limit=100", repo_url(ctx, &pr.repo), pr.number);
    let activities: Vec<BbDcActivity> = fetch_dc_paginated(transport, ctx, &initial).await?;
    Ok(activities
        .into_iter()
        .filter(|a| a.action.eq_ignore_ascii_case("COMMENTED"))
        .filter_map(|a| a.comment)
        .collect())
}

async fn fetch_cloud_paginated<T: HttpTransport, Item: for<'de> Deserialize<'de>>(
    transport: &T,
    ctx: &BitbucketClientCtx<'_>,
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
        let mut page: BbCloudPage<Item> = parse_json(&resp)?;
        items.append(&mut page.values);
        next_url = page.next;
        // Bearer/Basic credentials travel with every request, so block cross-origin `next` URLs.
        if let Some(next) = next_url.as_deref() {
            verify_same_origin(&origin, next)?;
        }
    }
    Ok(items)
}

async fn fetch_dc_paginated<T: HttpTransport, Item: for<'de> Deserialize<'de>>(
    transport: &T,
    ctx: &BitbucketClientCtx<'_>,
    initial_url: &str,
) -> Result<Vec<Item>, PlatformError> {
    let mut items = Vec::new();
    let mut start: Option<u64> = None;
    let mut pages = 0_u32;
    loop {
        pages += 1;
        if pages > MAX_PAGES {
            return Err(PlatformError::Transport("pagination limit exceeded".to_string()));
        }
        let url = if let Some(s) = start {
            let mut parsed =
                Url::parse(initial_url).map_err(|e| PlatformError::Transport(e.to_string()))?;
            parsed.query_pairs_mut().append_pair("start", &s.to_string());
            parsed.to_string()
        } else {
            initial_url.to_string()
        };
        let resp = send_json_req(transport, ctx, HttpMethod::Get, &url, None).await?;
        let mut page: BbDcPage<Item> = parse_json(&resp)?;
        items.append(&mut page.values);
        if page.is_last_page {
            break;
        }
        match page.next_page_start {
            Some(next) if start != Some(next) => start = Some(next),
            _ => break,
        }
    }
    Ok(items)
}

async fn send_json_req<T: HttpTransport>(
    transport: &T,
    ctx: &BitbucketClientCtx<'_>,
    method: HttpMethod,
    url: &str,
    body: Option<String>,
) -> Result<HttpResponse, PlatformError> {
    let resp = send_raw_req(transport, ctx, method, url, body, "application/json").await?;
    ensure_success(&resp)?;
    Ok(resp)
}

async fn send_raw_req<T: HttpTransport>(
    transport: &T,
    ctx: &BitbucketClientCtx<'_>,
    method: HttpMethod,
    url: &str,
    body: Option<String>,
    accept: &str,
) -> Result<HttpResponse, PlatformError> {
    let mut headers = vec![
        ("Authorization".to_string(), ctx.auth.header(ctx.token)),
        ("Accept".to_string(), accept.to_string()),
    ];
    if body.is_some() {
        headers.push(("Content-Type".to_string(), "application/json".to_string()));
    }
    transport.send(HttpRequest { method, url: url.to_string(), headers, body }).await
}

const fn bitbucket_status_str(
    status: CheckStatus,
    conclusion: Option<CheckConclusion>,
) -> &'static str {
    match status {
        CheckStatus::Queued | CheckStatus::InProgress => "INPROGRESS",
        CheckStatus::Completed => match conclusion {
            Some(CheckConclusion::Failure | CheckConclusion::ActionRequired) => "FAILED",
            Some(CheckConclusion::Skipped) => "STOPPED",
            Some(CheckConclusion::Success | CheckConclusion::Neutral) | None => "SUCCESSFUL",
        },
    }
}

/// Produce a deterministic Bitbucket build-status key (at most 40 ASCII chars).
fn build_status_key(name: &str) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in name.bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    let slug: String = name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '-' })
        .collect();
    let trimmed = slug.trim_matches('-');
    let prefix: String = trimmed.chars().take(MAX_BUILD_KEY_LEN - 9).collect();
    let prefix = prefix.trim_end_matches('-');
    if prefix.is_empty() {
        format!("fogline-{hash:08x}")
    } else {
        format!("{prefix}-{:08x}", hash & 0xffff_ffff)
    }
}

/// Path from a `---`/`+++` line. Cloud uses Git's `a/` and `b/`, Data Center `src://` and
/// `dst://`; `/dev/null` (an added or deleted file) gives `None`.
fn strip_diff_prefix<'a>(path: &'a str, prefixes: [&str; 2]) -> Option<&'a str> {
    prefixes.iter().find_map(|prefix| path.strip_prefix(prefix)).map(str::trim)
}

/// Split a multi-file unified diff into a map of repository-relative paths to hunk-only patches.
pub(crate) fn parse_unified_diff_by_file(diff: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let mut sections: Vec<&str> = Vec::new();
    let mut start: Option<usize> = None;
    let mut offset = 0_usize;

    for raw_line in diff.split_inclusive('\n') {
        if raw_line.starts_with("diff --git ") {
            if let Some(prev) = start {
                sections.push(&diff[prev..offset]);
            }
            start = Some(offset);
        }
        offset += raw_line.len();
    }
    if let Some(prev) = start {
        sections.push(&diff[prev..]);
    }

    for section in sections {
        let Some(patch) = extract_hunks_patch(section) else {
            continue;
        };
        let mut old_path: Option<&str> = None;
        let mut new_path: Option<&str> = None;
        for line in section.lines() {
            if line.starts_with("@@") {
                break;
            }
            if let Some(rest) = line.strip_prefix("--- ") {
                old_path = strip_diff_prefix(rest, ["a/", "src://"]);
            } else if let Some(rest) = line.strip_prefix("+++ ") {
                new_path = strip_diff_prefix(rest, ["b/", "dst://"]);
            }
        }
        if new_path.is_none()
            && old_path.is_none()
            && let Some(header) = section.lines().next()
            && let Some(rest) = header.strip_prefix("diff --git a/")
            && let Some((a, b)) = rest.split_once(" b/")
        {
            old_path = Some(a.trim());
            new_path = Some(b.trim());
        }
        if let Some(path) = new_path.filter(|p| !p.is_empty()) {
            out.insert(path.to_string(), patch.clone());
        }
        if let Some(old) = old_path.filter(|p| !p.is_empty()) {
            out.entry(old.to_string()).or_insert(patch);
        }
    }

    out
}

// ---------------------------------------------------------------------------
// Bitbucket Cloud REST API 2.0 wire types
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct BbCloudPage<T> {
    #[serde(default = "Vec::new")]
    values: Vec<T>,
    #[serde(default)]
    next: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct BbCloudUser {
    #[serde(default)]
    nickname: Option<String>,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    account_id: Option<String>,
    #[serde(default)]
    uuid: Option<String>,
    #[serde(default, rename = "type")]
    user_type: Option<String>,
}

impl BbCloudUser {
    fn login(&self) -> String {
        self.nickname
            .clone()
            .or_else(|| self.username.clone())
            .or_else(|| self.display_name.clone())
            .unwrap_or_default()
    }

    fn id(&self) -> String {
        self.account_id.clone().or_else(|| self.uuid.clone()).unwrap_or_default()
    }

    fn matches_identity(&self, expected: &str) -> bool {
        self.nickname.as_deref() == Some(expected)
            || self.username.as_deref() == Some(expected)
            || self.account_id.as_deref() == Some(expected)
            || self.uuid.as_deref() == Some(expected)
    }
}

#[derive(Debug, Default, Deserialize)]
struct BbCloudBranch {
    #[serde(default)]
    name: String,
}

#[derive(Debug, Default, Deserialize)]
struct BbCloudCommitRef {
    #[serde(default)]
    hash: String,
}

#[derive(Debug, Default, Deserialize)]
struct BbCloudEndpoint {
    #[serde(default)]
    branch: BbCloudBranch,
    #[serde(default)]
    commit: BbCloudCommitRef,
}

#[derive(Debug, Default, Deserialize)]
struct BbCloudLink {
    #[serde(default)]
    href: String,
}

#[derive(Debug, Default, Deserialize)]
struct BbCloudLinks {
    #[serde(default)]
    html: Option<BbCloudLink>,
}

#[derive(Debug, Default, Deserialize)]
struct BbCloudParticipant {
    #[serde(default)]
    user: BbCloudUser,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    approved: bool,
    #[serde(default)]
    participated_on: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct BbCloudPullRequest {
    id: u64,
    #[serde(default)]
    title: String,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    state: String,
    #[serde(default)]
    author: BbCloudUser,
    #[serde(default)]
    destination: BbCloudEndpoint,
    #[serde(default)]
    source: BbCloudEndpoint,
    #[serde(default)]
    links: BbCloudLinks,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    participants: Vec<BbCloudParticipant>,
}

impl BbCloudPullRequest {
    pub(crate) fn into_domain(self) -> PullRequest {
        let state = if self.state.eq_ignore_ascii_case("MERGED") {
            PrState::Merged
        } else if self.state.eq_ignore_ascii_case("DECLINED")
            || self.state.eq_ignore_ascii_case("SUPERSEDED")
        {
            PrState::Closed
        } else {
            PrState::Open
        };
        PullRequest {
            number: self.id,
            title: self.title,
            body: self.description.unwrap_or_default(),
            state,
            author: PlatformUser { login: self.author.login(), id: self.author.id(), email: None },
            base_ref: self.destination.branch.name,
            head_ref: self.source.branch.name,
            base_sha: self.destination.commit.hash,
            head_sha: self.source.commit.hash,
            html_url: self.links.html.map_or_else(String::new, |l| l.href),
            draft: self.draft,
            additions: 0,
            deletions: 0,
            changed_files: 0,
        }
    }

    fn participants_as_reviews(self) -> Vec<PrReview> {
        let mut reviews = Vec::new();
        for p in self.participants {
            let state = match p.state.as_deref().map(str::to_ascii_lowercase).as_deref() {
                Some("approved") => ReviewState::Approved,
                Some("changes_requested") => ReviewState::ChangesRequested,
                _ if p.approved => ReviewState::Approved,
                _ => continue,
            };
            let id = p.user.id();
            reviews.push(PrReview {
                id: format!("participant-{id}"),
                author_login: p.user.login(),
                state,
                body: String::new(),
                submitted_at: p.participated_on,
            });
        }
        reviews
    }
}

#[derive(Debug, Deserialize)]
struct BbCloudFileRef {
    path: String,
}

#[derive(Debug, Deserialize)]
struct BbCloudDiffstat {
    status: String,
    #[serde(default)]
    old: Option<BbCloudFileRef>,
    #[serde(default)]
    new: Option<BbCloudFileRef>,
    #[serde(default)]
    lines_added: u64,
    #[serde(default)]
    lines_removed: u64,
}

impl BbCloudDiffstat {
    fn into_domain(self, patches: &BTreeMap<String, String>) -> ChangedFile {
        let status = match self.status.to_ascii_lowercase().as_str() {
            "added" => FileChangeStatus::Added,
            "removed" => FileChangeStatus::Removed,
            "renamed" => FileChangeStatus::Renamed,
            "copied" => FileChangeStatus::Copied,
            _ => FileChangeStatus::Modified,
        };
        let old_path = self.old.map(|f| f.path);
        let new_path = self.new.map(|f| f.path);
        let file_path = new_path.clone().or_else(|| old_path.clone()).unwrap_or_default();
        let previous_path =
            if matches!(status, FileChangeStatus::Renamed | FileChangeStatus::Copied) {
                old_path.filter(|o| o != &file_path)
            } else {
                None
            };
        let hunk_patch = patches.get(&file_path).cloned();
        let (additions, deletions) = if self.lines_added == 0 && self.lines_removed == 0 {
            hunk_patch.as_deref().map_or((0, 0), count_patch_lines)
        } else {
            (self.lines_added, self.lines_removed)
        };
        ChangedFile {
            path: file_path,
            previous_path,
            status,
            additions,
            deletions,
            patch: hunk_patch,
        }
    }
}

#[derive(Debug, Default, Deserialize)]
struct BbCloudContent {
    #[serde(default)]
    raw: String,
}

#[derive(Debug, Deserialize)]
struct BbCloudComment {
    id: u64,
    #[serde(default)]
    user: BbCloudUser,
    #[serde(default)]
    content: BbCloudContent,
    #[serde(default)]
    links: BbCloudLinks,
    #[serde(default)]
    deleted: bool,
    #[serde(default)]
    created_on: Option<String>,
    #[serde(default)]
    updated_on: Option<String>,
}

impl BbCloudComment {
    fn raw_body(&self) -> &str {
        &self.content.raw
    }

    fn into_domain(self) -> PrComment {
        PrComment {
            id: self.id.to_string(),
            author_login: self.user.login(),
            body: self.content.raw,
            html_url: self.links.html.map(|l| l.href),
            created_at: self.created_on,
            updated_at: self.updated_on,
        }
    }
}

#[derive(Debug, Serialize)]
struct BbCloudContentReq<'a> {
    raw: &'a str,
}

#[derive(Debug, Serialize)]
struct BbCloudCommentReq<'a> {
    content: BbCloudContentReq<'a>,
}

// ---------------------------------------------------------------------------
// Bitbucket Data Center / Server REST API 1.0 wire types
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BbDcPage<T> {
    #[serde(default = "Vec::new")]
    values: Vec<T>,
    #[serde(default)]
    is_last_page: bool,
    #[serde(default)]
    next_page_start: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BbDcUser {
    #[serde(default)]
    id: Option<u64>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    slug: Option<String>,
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    email_address: Option<String>,
    #[serde(default, rename = "type")]
    user_type: Option<String>,
}

impl BbDcUser {
    fn login(&self) -> String {
        self.name
            .clone()
            .or_else(|| self.slug.clone())
            .or_else(|| self.display_name.clone())
            .unwrap_or_default()
    }

    fn id(&self) -> String {
        self.id.map(|i| i.to_string()).or_else(|| self.slug.clone()).unwrap_or_default()
    }

    fn matches_identity(&self, expected: &str) -> bool {
        self.name.as_deref() == Some(expected) || self.slug.as_deref() == Some(expected)
    }
}

#[derive(Debug, Default, Deserialize)]
struct BbDcAuthorWrap {
    #[serde(default)]
    user: BbDcUser,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BbDcRef {
    #[serde(default)]
    id: String,
    #[serde(default)]
    display_id: Option<String>,
    #[serde(default)]
    latest_commit: String,
}

impl BbDcRef {
    fn branch_name(&self) -> String {
        self.display_id
            .clone()
            .unwrap_or_else(|| self.id.strip_prefix("refs/heads/").unwrap_or(&self.id).to_string())
    }
}

#[derive(Debug, Default, Deserialize)]
struct BbDcSelfLink {
    #[serde(default)]
    href: String,
}

#[derive(Debug, Default, Deserialize)]
struct BbDcLinks {
    #[serde(default, rename = "self")]
    self_links: Vec<BbDcSelfLink>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BbDcReviewer {
    #[serde(default)]
    user: BbDcUser,
    #[serde(default)]
    approved: bool,
    #[serde(default)]
    status: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct BbDcPullRequest {
    id: u64,
    #[serde(default)]
    title: String,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    state: String,
    #[serde(default)]
    author: BbDcAuthorWrap,
    #[serde(default)]
    to_ref: BbDcRef,
    #[serde(default)]
    from_ref: BbDcRef,
    #[serde(default)]
    links: BbDcLinks,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    reviewers: Vec<BbDcReviewer>,
}

impl BbDcPullRequest {
    pub(crate) fn into_domain(self) -> PullRequest {
        let state = if self.state.eq_ignore_ascii_case("MERGED") {
            PrState::Merged
        } else if self.state.eq_ignore_ascii_case("DECLINED") {
            PrState::Closed
        } else {
            PrState::Open
        };
        PullRequest {
            number: self.id,
            title: self.title,
            body: self.description.unwrap_or_default(),
            state,
            author: PlatformUser {
                login: self.author.user.login(),
                id: self.author.user.id(),
                email: self.author.user.email_address,
            },
            base_ref: self.to_ref.branch_name(),
            head_ref: self.from_ref.branch_name(),
            base_sha: self.to_ref.latest_commit,
            head_sha: self.from_ref.latest_commit,
            html_url: self.links.self_links.into_iter().next().map_or_else(String::new, |l| l.href),
            draft: self.draft,
            additions: 0,
            deletions: 0,
            changed_files: 0,
        }
    }

    fn reviewers_as_reviews(self) -> Vec<PrReview> {
        let mut reviews = Vec::new();
        for r in self.reviewers {
            let state = match r.status.as_deref().map(str::to_ascii_uppercase).as_deref() {
                Some("APPROVED") => ReviewState::Approved,
                Some("NEEDS_WORK") => ReviewState::ChangesRequested,
                _ if r.approved => ReviewState::Approved,
                _ => continue,
            };
            reviews.push(PrReview {
                id: format!("reviewer-{}", r.user.id()),
                author_login: r.user.login(),
                state,
                body: String::new(),
                submitted_at: None,
            });
        }
        reviews
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BbDcPath {
    #[serde(default)]
    to_string: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BbDcChange {
    #[serde(default, rename = "type")]
    change_type: String,
    #[serde(default)]
    path: BbDcPath,
    #[serde(default)]
    src_path: Option<BbDcPath>,
}

impl BbDcChange {
    fn into_domain(self, patches: &BTreeMap<String, String>) -> ChangedFile {
        let status = match self.change_type.to_ascii_uppercase().as_str() {
            "ADD" => FileChangeStatus::Added,
            "DELETE" => FileChangeStatus::Removed,
            "MOVE" | "RENAME" => FileChangeStatus::Renamed,
            "COPY" => FileChangeStatus::Copied,
            _ => FileChangeStatus::Modified,
        };
        let file_path = self.path.to_string;
        let previous_path =
            if matches!(status, FileChangeStatus::Renamed | FileChangeStatus::Copied) {
                self.src_path.map(|p| p.to_string).filter(|p| !p.is_empty() && p != &file_path)
            } else {
                None
            };
        let hunk_patch = patches.get(&file_path).cloned();
        let (additions, deletions) = hunk_patch.as_deref().map_or((0, 0), count_patch_lines);
        ChangedFile {
            path: file_path,
            previous_path,
            status,
            additions,
            deletions,
            patch: hunk_patch,
        }
    }
}

#[derive(Debug, Deserialize)]
struct BbDcActivity {
    #[serde(default)]
    action: String,
    #[serde(default)]
    comment: Option<BbDcComment>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BbDcComment {
    id: u64,
    #[serde(default)]
    version: u64,
    #[serde(default)]
    author: BbDcUser,
    #[serde(default)]
    text: String,
    #[serde(default)]
    created_date: Option<i64>,
    #[serde(default)]
    updated_date: Option<i64>,
}

impl BbDcComment {
    fn into_domain(self) -> PrComment {
        PrComment {
            id: self.id.to_string(),
            author_login: self.author.login(),
            body: self.text,
            html_url: None,
            created_at: self.created_date.map(|d| d.to_string()),
            updated_at: self.updated_date.map(|d| d.to_string()),
        }
    }
}

#[derive(Debug, Serialize)]
struct BbDcCommentCreateReq<'a> {
    text: &'a str,
}

#[derive(Debug, Serialize)]
struct BbDcCommentUpdateReq<'a> {
    text: &'a str,
    version: u64,
}

// ---------------------------------------------------------------------------
// Shared build status wire types
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize)]
struct BbBuildStatusReq<'a> {
    key: &'a str,
    state: &'a str,
    name: &'a str,
    description: &'a str,
    url: &'a str,
}

#[derive(Debug, Default, Deserialize)]
struct BbBuildStatusResp {
    #[serde(default)]
    key: Option<String>,
    #[serde(default)]
    state: String,
    #[serde(default)]
    url: Option<String>,
}

impl BbBuildStatusResp {
    fn into_domain(
        self,
        fallback_key: &str,
        requested_url: Option<&str>,
        requested_conclusion: Option<CheckConclusion>,
    ) -> CheckRunResult {
        let (status, conclusion) = match self.state.to_ascii_uppercase().as_str() {
            "INPROGRESS" | "UNKNOWN" => (CheckStatus::InProgress, None),
            "FAILED" => {
                let c = match requested_conclusion {
                    Some(CheckConclusion::ActionRequired) => CheckConclusion::ActionRequired,
                    _ => CheckConclusion::Failure,
                };
                (CheckStatus::Completed, Some(c))
            }
            "STOPPED" => (CheckStatus::Completed, Some(CheckConclusion::Skipped)),
            _ => {
                let c = match requested_conclusion {
                    Some(CheckConclusion::Neutral) => CheckConclusion::Neutral,
                    _ => CheckConclusion::Success,
                };
                (CheckStatus::Completed, Some(c))
            }
        };
        let html_url = match requested_url {
            Some(_) => self.url.or_else(|| requested_url.map(ToString::to_string)),
            None => self.url.filter(|u| u != DEFAULT_BUILD_STATUS_URL),
        };
        CheckRunResult {
            id: self.key.unwrap_or_else(|| fallback_key.to_string()),
            html_url,
            status,
            conclusion,
        }
    }
}
