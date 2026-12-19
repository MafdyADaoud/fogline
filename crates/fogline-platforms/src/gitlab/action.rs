//! GitLab CI Action mode adapter (`AdapterMode::Action`): sends no source code off the runner.

use std::fs;
use std::path::PathBuf;

use fogline_core::policy::Platform;
use serde::Deserialize;

use super::DEFAULT_API_BASE_URL;
use super::api::{
    GitLabAuth, GitLabClientCtx, GlMergeRequest, create_commit_status, fetch_comments,
    fetch_reviews, upsert_marked_comment,
};
use crate::action_common::{
    ActionEgressGuard, local_changed_files, local_file_content, optional_env, required_env,
    verify_runner_repo,
};
use crate::http_common::validate_project_path;
use crate::transport::{HttpTransport, ReqwestTransport};
use crate::{
    AdapterMode, ChangedFile, CheckRunRequest, CheckRunResult, CodePlatform, PlatformError,
    PlatformFuture, PlatformUser, PrComment, PrReview, PrState, PullRequest, PullRequestRef,
    RepoRef, UpsertCommentOutcome,
};

/// Configuration for [`GitLabActionAdapter`] read from GitLab CI environment variables or tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitLabActionConfig {
    /// GitLab token (`GITLAB_TOKEN` or `CI_JOB_TOKEN`).
    pub token: String,
    /// Auth header style matching `token`.
    pub auth: GitLabAuth,
    /// Allowed GitLab REST API v4 base URL (`CI_API_V4_URL`, defaults to `https://gitlab.com/api/v4`).
    pub api_base_url: String,
    /// Runner repository identity (`owner/name`, derived from `CI_PROJECT_PATH`).
    pub repository: RepoRef,
    /// Full GitLab project path (supports nested groups like `"org/subgroup/app"`).
    pub project_path: String,
    /// Checked-out repository root on the runner (`CI_PROJECT_DIR`).
    pub workspace_dir: PathBuf,
    /// Optional path to a GitLab MR event JSON file overriding env-var metadata.
    pub event_path: Option<PathBuf>,
    /// Optional MR IID from `CI_MERGE_REQUEST_IID`.
    pub merge_request_iid: Option<u64>,
    /// Optional diff base SHA from `CI_MERGE_REQUEST_DIFF_BASE_SHA`.
    pub base_sha: Option<String>,
    /// Optional head SHA from `CI_COMMIT_SHA`.
    pub head_sha: Option<String>,
    /// Optional bot username used to verify ownership when updating marked notes.
    pub bot_username: Option<String>,
}

impl GitLabActionConfig {
    /// Load configuration from standard GitLab CI environment variables.
    ///
    /// # Errors
    ///
    /// Returns [`PlatformError::MissingEnv`] or [`PlatformError::InvalidRepoRef`] if any required
    /// variable is missing, empty, or malformed.
    pub fn from_env() -> Result<Self, PlatformError> {
        let (token, auth) = if let Some(tok) = optional_env("GITLAB_TOKEN") {
            (tok, GitLabAuth::PrivateToken)
        } else if let Some(job_tok) = optional_env("CI_JOB_TOKEN") {
            (job_tok, GitLabAuth::JobToken)
        } else {
            return Err(PlatformError::MissingEnv("GITLAB_TOKEN"));
        };

        let api_base_url =
            optional_env("CI_API_V4_URL").unwrap_or_else(|| DEFAULT_API_BASE_URL.to_string());
        let project_path = validate_project_path(&required_env("CI_PROJECT_PATH")?)?;
        let repository = repo_ref_from_project_path(&project_path)?;
        let workspace_dir = PathBuf::from(required_env("CI_PROJECT_DIR")?);
        let event_path = optional_env("FOGLINE_GITLAB_EVENT_PATH").map(PathBuf::from);
        let merge_request_iid = optional_env("CI_MERGE_REQUEST_IID")
            .map(|raw| {
                raw.parse::<u64>().map_err(|_| {
                    PlatformError::Serialization(format!("invalid CI_MERGE_REQUEST_IID `{raw}`"))
                })
            })
            .transpose()?;
        let base_sha = optional_env("CI_MERGE_REQUEST_DIFF_BASE_SHA");
        let head_sha = optional_env("CI_COMMIT_SHA");
        let bot_username = optional_env("FOGLINE_GITLAB_BOT_USERNAME");

        Ok(Self {
            token,
            auth,
            api_base_url,
            repository,
            project_path,
            workspace_dir,
            event_path,
            merge_request_iid,
            base_sha,
            head_sha,
            bot_username,
        })
    }
}

fn repo_ref_from_project_path(project_path: &str) -> Result<RepoRef, PlatformError> {
    let mut parts = project_path.rsplitn(2, '/');
    let name = parts.next().ok_or_else(|| PlatformError::InvalidRepoRef(project_path.into()))?;
    let parent = parts.next().ok_or_else(|| PlatformError::InvalidRepoRef(project_path.into()))?;
    let owner = parent.rsplit('/').next().unwrap_or(parent);
    RepoRef::new(owner, name)
}

/// [`CodePlatform`] adapter operating strictly inside a GitLab CI runner.
///
/// Code, diffs, and MR metadata stay on the runner (read from `FOGLINE_GITLAB_EVENT_PATH` or CI
/// env vars, local git, and `CI_PROJECT_DIR`). Only note, review, and commit-status API calls hit
/// `api_base_url` through [`ActionEgressGuard`].
#[derive(Debug, Clone)]
pub struct GitLabActionAdapter<T = ReqwestTransport> {
    config: GitLabActionConfig,
    guarded_transport: ActionEgressGuard<T>,
}

impl GitLabActionAdapter<ReqwestTransport> {
    /// Construct a production [`GitLabActionAdapter`] using [`ReqwestTransport`].
    ///
    /// # Errors
    ///
    /// Returns [`PlatformError`] if client setup fails or `api_base_url` is invalid.
    pub fn new(config: GitLabActionConfig) -> Result<Self, PlatformError> {
        Self::with_transport(config, ReqwestTransport::new()?)
    }
}

impl<T: HttpTransport> GitLabActionAdapter<T> {
    /// Construct a [`GitLabActionAdapter`] with a caller-supplied [`HttpTransport`].
    ///
    /// # Errors
    ///
    /// Returns [`PlatformError::EgressBlocked`] if `config.api_base_url` is invalid.
    pub fn with_transport(config: GitLabActionConfig, transport: T) -> Result<Self, PlatformError> {
        let guarded_transport = ActionEgressGuard::new(&config.api_base_url, transport)?;
        Ok(Self { config, guarded_transport })
    }

    /// Borrow the underlying transport for diagnostics/tests.
    #[must_use]
    pub fn transport(&self) -> &T {
        self.guarded_transport.inner()
    }

    fn ctx(&self) -> GitLabClientCtx<'_> {
        GitLabClientCtx {
            base_url: &self.config.api_base_url,
            token: &self.config.token,
            auth: self.config.auth,
            project_path: Some(&self.config.project_path),
            bot_username: self.config.bot_username.as_deref(),
        }
    }

    fn read_local_pr(&self, pr: &PullRequestRef) -> Result<PullRequest, PlatformError> {
        verify_runner_repo(&self.config.repository, &pr.repo)?;
        if let Some(event_path) = self.config.event_path.as_deref() {
            let raw = fs::read_to_string(event_path)?;
            return parse_event_mr(&raw, &self.config.project_path, pr.number);
        }
        let iid = self
            .config
            .merge_request_iid
            .ok_or(PlatformError::MissingEnv("CI_MERGE_REQUEST_IID"))?;
        if iid != pr.number {
            return Err(PlatformError::Serialization(format!(
                "CI_MERGE_REQUEST_IID {iid} != requested {}",
                pr.number
            )));
        }
        let base_sha = self
            .config
            .base_sha
            .clone()
            .ok_or(PlatformError::MissingEnv("CI_MERGE_REQUEST_DIFF_BASE_SHA"))?;
        let head_sha =
            self.config.head_sha.clone().ok_or(PlatformError::MissingEnv("CI_COMMIT_SHA"))?;
        Ok(PullRequest {
            number: iid,
            title: optional_env("CI_MERGE_REQUEST_TITLE").unwrap_or_default(),
            body: optional_env("CI_MERGE_REQUEST_DESCRIPTION").unwrap_or_default(),
            state: PrState::Open,
            author: PlatformUser {
                login: optional_env("GITLAB_USER_LOGIN").unwrap_or_default(),
                id: optional_env("GITLAB_USER_ID").unwrap_or_default(),
                email: optional_env("GITLAB_USER_EMAIL"),
            },
            base_ref: optional_env("CI_MERGE_REQUEST_TARGET_BRANCH_NAME").unwrap_or_default(),
            head_ref: optional_env("CI_MERGE_REQUEST_SOURCE_BRANCH_NAME").unwrap_or_default(),
            base_sha,
            head_sha,
            html_url: optional_env("CI_MERGE_REQUEST_PROJECT_URL")
                .map(|u| format!("{u}/-/merge_requests/{iid}"))
                .unwrap_or_default(),
            draft: false,
            additions: 0,
            deletions: 0,
            changed_files: 0,
        })
    }
}

impl<T: HttpTransport> CodePlatform for GitLabActionAdapter<T> {
    fn platform_kind(&self) -> Platform {
        Platform::Gitlab
    }

    fn mode(&self) -> AdapterMode {
        AdapterMode::Action
    }

    fn get_pull_request<'a>(&'a self, pr: &'a PullRequestRef) -> PlatformFuture<'a, PullRequest> {
        Box::pin(async move { self.read_local_pr(pr) })
    }

    fn list_changed_files<'a>(
        &'a self,
        pr: &'a PullRequestRef,
    ) -> PlatformFuture<'a, Vec<ChangedFile>> {
        Box::pin(async move {
            let meta = self.read_local_pr(pr)?;
            local_changed_files(&self.config.workspace_dir, &meta.base_sha, &meta.head_sha)
        })
    }

    fn list_comments<'a>(&'a self, pr: &'a PullRequestRef) -> PlatformFuture<'a, Vec<PrComment>> {
        Box::pin(async move {
            verify_runner_repo(&self.config.repository, &pr.repo)?;
            fetch_comments(&self.guarded_transport, &self.ctx(), pr).await
        })
    }

    fn upsert_marked_comment<'a>(
        &'a self,
        pr: &'a PullRequestRef,
        marker: &'a str,
        body: &'a str,
    ) -> PlatformFuture<'a, UpsertCommentOutcome> {
        Box::pin(async move {
            verify_runner_repo(&self.config.repository, &pr.repo)?;
            upsert_marked_comment(&self.guarded_transport, &self.ctx(), pr, marker, body).await
        })
    }

    fn list_reviews<'a>(&'a self, pr: &'a PullRequestRef) -> PlatformFuture<'a, Vec<PrReview>> {
        Box::pin(async move {
            verify_runner_repo(&self.config.repository, &pr.repo)?;
            fetch_reviews(&self.guarded_transport, &self.ctx(), pr).await
        })
    }

    fn publish_check_run<'a>(
        &'a self,
        repo: &'a RepoRef,
        check: &'a CheckRunRequest,
    ) -> PlatformFuture<'a, CheckRunResult> {
        Box::pin(async move {
            verify_runner_repo(&self.config.repository, repo)?;
            create_commit_status(&self.guarded_transport, &self.ctx(), repo, check).await
        })
    }

    fn get_file_content<'a>(
        &'a self,
        repo: &'a RepoRef,
        git_ref: &'a str,
        path: &'a str,
    ) -> PlatformFuture<'a, Option<String>> {
        Box::pin(async move {
            verify_runner_repo(&self.config.repository, repo)?;
            local_file_content(&self.config.workspace_dir, git_ref, path)
        })
    }
}

#[derive(Debug, Deserialize)]
struct GlEventProject {
    path_with_namespace: String,
}

#[derive(Debug, Deserialize)]
struct GlEventEnvelope {
    #[serde(default)]
    project: Option<GlEventProject>,
    #[serde(default)]
    merge_request: Option<GlMergeRequest>,
}

fn parse_event_mr(
    raw: &str,
    expected_project_path: &str,
    expected_iid: u64,
) -> Result<PullRequest, PlatformError> {
    if let Ok(env) = serde_json::from_str::<GlEventEnvelope>(raw)
        && let Some(mr) = env.merge_request
    {
        if let Some(proj) = env.project
            && proj.path_with_namespace != expected_project_path
        {
            return Err(PlatformError::InvalidRepoRef(proj.path_with_namespace));
        }
        if mr.iid != expected_iid {
            return Err(PlatformError::Serialization(format!(
                "event merge_request.iid {} != requested {expected_iid}",
                mr.iid
            )));
        }
        return Ok(mr.into_domain());
    }
    let mr: GlMergeRequest = serde_json::from_str(raw)
        .map_err(|e| PlatformError::Serialization(format!("invalid GitLab event JSON: {e}")))?;
    if mr.iid != expected_iid {
        return Err(PlatformError::Serialization(format!(
            "event merge_request.iid {} != requested {expected_iid}",
            mr.iid
        )));
    }
    Ok(mr.into_domain())
}
