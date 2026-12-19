//! GitHub Action mode adapter (`AdapterMode::Action`): sends no source code off the runner.

use std::fs;
use std::path::PathBuf;

use fogline_core::policy::Platform;
use serde::Deserialize;

use super::DEFAULT_API_BASE_URL;
use super::api::{
    GhPullRequest, create_check_run, fetch_comments, fetch_reviews, upsert_marked_comment,
};
pub use crate::action_common::ActionEgressGuard;
use crate::action_common::{
    local_changed_files, local_file_content, optional_env, required_env, verify_runner_repo,
};
use crate::transport::{HttpTransport, ReqwestTransport};
use crate::{
    AdapterMode, ChangedFile, CheckRunRequest, CheckRunResult, CodePlatform, PlatformError,
    PlatformFuture, PrComment, PrReview, PullRequest, PullRequestRef, RepoRef,
    UpsertCommentOutcome,
};

/// Configuration for [`GitHubActionAdapter`] read from runner environment variables or tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitHubActionConfig {
    /// GitHub Actions `GITHUB_TOKEN` (used strictly for PR comments, reviews, and check runs).
    pub token: String,
    /// Path to the `GITHUB_EVENT_PATH` webhook JSON payload on the runner.
    pub event_path: PathBuf,
    /// Target `owner/name` repository (`GITHUB_REPOSITORY`).
    pub repository: RepoRef,
    /// Checked-out repository root on the runner (`GITHUB_WORKSPACE`).
    pub workspace_dir: PathBuf,
    /// Allowed GitHub REST API base URL (`GITHUB_API_URL`, defaults to `https://api.github.com`).
    pub api_base_url: String,
}

impl GitHubActionConfig {
    /// Load configuration from standard GitHub Actions environment variables.
    ///
    /// # Errors
    ///
    /// Returns [`PlatformError::MissingEnv`] or [`PlatformError::InvalidRepoRef`] if any required
    /// variable is missing, empty, or malformed.
    pub fn from_env() -> Result<Self, PlatformError> {
        let token = required_env("GITHUB_TOKEN")?;
        let event_path = PathBuf::from(required_env("GITHUB_EVENT_PATH")?);
        let repository = RepoRef::parse(&required_env("GITHUB_REPOSITORY")?)?;
        let workspace_dir = PathBuf::from(required_env("GITHUB_WORKSPACE")?);
        let api_base_url =
            optional_env("GITHUB_API_URL").unwrap_or_else(|| DEFAULT_API_BASE_URL.to_string());
        Ok(Self { token, event_path, repository, workspace_dir, api_base_url })
    }
}

/// [`CodePlatform`] adapter operating strictly inside a GitHub Actions runner.
///
/// Code, diffs, and PR metadata stay on the runner (read from `GITHUB_EVENT_PATH`, local git, and
/// `GITHUB_WORKSPACE`). Only comment, review, and check-run API calls hit `api_base_url` through
/// [`ActionEgressGuard`].
#[derive(Debug, Clone)]
pub struct GitHubActionAdapter<T = ReqwestTransport> {
    config: GitHubActionConfig,
    guarded_transport: ActionEgressGuard<T>,
}

impl GitHubActionAdapter<ReqwestTransport> {
    /// Construct a production [`GitHubActionAdapter`] using [`ReqwestTransport`].
    ///
    /// # Errors
    ///
    /// Returns [`PlatformError`] if client setup fails or `api_base_url` is invalid.
    pub fn new(config: GitHubActionConfig) -> Result<Self, PlatformError> {
        Self::with_transport(config, ReqwestTransport::new()?)
    }
}

impl<T: HttpTransport> GitHubActionAdapter<T> {
    /// Construct a [`GitHubActionAdapter`] with a caller-supplied [`HttpTransport`].
    ///
    /// # Errors
    ///
    /// Returns [`PlatformError::EgressBlocked`] if `config.api_base_url` is invalid.
    pub fn with_transport(config: GitHubActionConfig, transport: T) -> Result<Self, PlatformError> {
        let guarded_transport = ActionEgressGuard::new(&config.api_base_url, transport)?;
        Ok(Self { config, guarded_transport })
    }

    /// Borrow the underlying transport for diagnostics/tests.
    #[must_use]
    pub fn transport(&self) -> &T {
        self.guarded_transport.inner()
    }

    fn read_event_pr(&self, pr: &PullRequestRef) -> Result<PullRequest, PlatformError> {
        verify_runner_repo(&self.config.repository, &pr.repo)?;
        let raw = fs::read_to_string(&self.config.event_path)?;
        let envelope: EventPayload = serde_json::from_str(&raw)
            .map_err(|e| PlatformError::Serialization(format!("invalid event JSON: {e}")))?;
        if let Some(repo_meta) = envelope.repository
            && repo_meta.full_name != pr.repo.full_name()
        {
            return Err(PlatformError::InvalidRepoRef(repo_meta.full_name));
        }
        let gh_pr = envelope
            .pull_request
            .ok_or_else(|| PlatformError::Serialization("event missing `pull_request`".into()))?;
        if gh_pr.number != pr.number {
            return Err(PlatformError::Serialization(format!(
                "event pull_request.number {} != requested {}",
                gh_pr.number, pr.number
            )));
        }
        Ok(gh_pr.into_domain())
    }
}

impl<T: HttpTransport> CodePlatform for GitHubActionAdapter<T> {
    fn platform_kind(&self) -> Platform {
        Platform::Github
    }

    fn mode(&self) -> AdapterMode {
        AdapterMode::Action
    }

    fn get_pull_request<'a>(&'a self, pr: &'a PullRequestRef) -> PlatformFuture<'a, PullRequest> {
        Box::pin(async move { self.read_event_pr(pr) })
    }

    fn list_changed_files<'a>(
        &'a self,
        pr: &'a PullRequestRef,
    ) -> PlatformFuture<'a, Vec<ChangedFile>> {
        Box::pin(async move {
            let meta = self.read_event_pr(pr)?;
            local_changed_files(&self.config.workspace_dir, &meta.base_sha, &meta.head_sha)
        })
    }

    fn list_comments<'a>(&'a self, pr: &'a PullRequestRef) -> PlatformFuture<'a, Vec<PrComment>> {
        Box::pin(async move {
            verify_runner_repo(&self.config.repository, &pr.repo)?;
            fetch_comments(
                &self.guarded_transport,
                &self.config.api_base_url,
                &self.config.token,
                pr,
            )
            .await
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
            upsert_marked_comment(
                &self.guarded_transport,
                &self.config.api_base_url,
                &self.config.token,
                pr,
                marker,
                body,
            )
            .await
        })
    }

    fn list_reviews<'a>(&'a self, pr: &'a PullRequestRef) -> PlatformFuture<'a, Vec<PrReview>> {
        Box::pin(async move {
            verify_runner_repo(&self.config.repository, &pr.repo)?;
            fetch_reviews(
                &self.guarded_transport,
                &self.config.api_base_url,
                &self.config.token,
                pr,
            )
            .await
        })
    }

    fn publish_check_run<'a>(
        &'a self,
        repo: &'a RepoRef,
        check: &'a CheckRunRequest,
    ) -> PlatformFuture<'a, CheckRunResult> {
        Box::pin(async move {
            verify_runner_repo(&self.config.repository, repo)?;
            create_check_run(
                &self.guarded_transport,
                &self.config.api_base_url,
                &self.config.token,
                repo,
                check,
            )
            .await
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
struct EventRepo {
    full_name: String,
}

#[derive(Debug, Deserialize)]
struct EventPayload {
    #[serde(default)]
    repository: Option<EventRepo>,
    #[serde(default)]
    pull_request: Option<GhPullRequest>,
}
