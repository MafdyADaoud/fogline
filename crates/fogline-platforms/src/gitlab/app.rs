//! GitLab App/API mode adapter (`AdapterMode::App`).

use fogline_core::policy::Platform;

use super::DEFAULT_API_BASE_URL;
use super::api::{
    GitLabAuth, GitLabClientCtx, create_commit_status, fetch_changed_files, fetch_comments,
    fetch_file_content, fetch_pull_request, fetch_reviews, upsert_marked_comment,
};
use crate::transport::{HttpTransport, ReqwestTransport};
use crate::{
    AdapterMode, ChangedFile, CheckRunRequest, CheckRunResult, CodePlatform, PlatformError,
    PlatformFuture, PrComment, PrReview, PullRequest, PullRequestRef, RepoRef,
    UpsertCommentOutcome,
};

/// Configuration for [`GitLabAppAdapter`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitLabAppConfig {
    /// GitLab REST API v4 base URL (defaults to `https://gitlab.com/api/v4`).
    pub api_base_url: String,
    /// Access token scoped to the target project or group.
    pub token: String,
    /// Authentication header style (`Bearer` by default).
    pub auth: GitLabAuth,
    /// Optional nested GitLab project path override (e.g. `"org/subgroup/app"`).
    pub project_path: Option<String>,
    /// Optional bot username used to verify ownership when updating marked notes.
    pub bot_username: Option<String>,
}

impl GitLabAppConfig {
    /// Construct a [`GitLabAppConfig`] targeting GitLab.com (`https://gitlab.com/api/v4`).
    #[must_use]
    pub fn new(token: impl Into<String>) -> Self {
        Self {
            api_base_url: DEFAULT_API_BASE_URL.to_string(),
            token: token.into(),
            auth: GitLabAuth::Bearer,
            project_path: None,
            bot_username: None,
        }
    }

    /// Override the GitLab REST API v4 base URL (e.g. for self-managed GitLab Server or tests).
    #[must_use]
    pub fn with_api_base_url(mut self, api_base_url: impl Into<String>) -> Self {
        self.api_base_url = api_base_url.into();
        self
    }

    /// Select the authentication header style sent to GitLab.
    #[must_use]
    pub fn with_auth(mut self, auth: GitLabAuth) -> Self {
        self.auth = auth;
        self
    }

    /// Override the GitLab project path (supports nested subgroups like `"org/team/service"`).
    #[must_use]
    pub fn with_project_path(mut self, project_path: impl Into<String>) -> Self {
        self.project_path = Some(project_path.into());
        self
    }

    /// Set the expected bot username for safe in-place note updates.
    #[must_use]
    pub fn with_bot_username(mut self, bot_username: impl Into<String>) -> Self {
        self.bot_username = Some(bot_username.into());
        self
    }
}

/// [`CodePlatform`] adapter operating in hosted API mode over GitLab REST API v4.
#[derive(Debug, Clone)]
pub struct GitLabAppAdapter<T = ReqwestTransport> {
    config: GitLabAppConfig,
    transport: T,
}

impl GitLabAppAdapter<ReqwestTransport> {
    /// Construct a production [`GitLabAppAdapter`] using [`ReqwestTransport`].
    ///
    /// # Errors
    ///
    /// Returns [`PlatformError::Transport`] if TLS/HTTP client initialization fails.
    pub fn new(config: GitLabAppConfig) -> Result<Self, PlatformError> {
        Ok(Self { config, transport: ReqwestTransport::new()? })
    }
}

impl<T: HttpTransport> GitLabAppAdapter<T> {
    /// Construct a [`GitLabAppAdapter`] with a caller-supplied [`HttpTransport`].
    #[must_use]
    pub fn with_transport(config: GitLabAppConfig, transport: T) -> Self {
        Self { config, transport }
    }

    fn ctx(&self) -> GitLabClientCtx<'_> {
        GitLabClientCtx {
            base_url: &self.config.api_base_url,
            token: &self.config.token,
            auth: self.config.auth,
            project_path: self.config.project_path.as_deref(),
            bot_username: self.config.bot_username.as_deref(),
        }
    }
}

impl<T: HttpTransport> CodePlatform for GitLabAppAdapter<T> {
    fn platform_kind(&self) -> Platform {
        Platform::Gitlab
    }

    fn mode(&self) -> AdapterMode {
        AdapterMode::App
    }

    fn get_pull_request<'a>(&'a self, pr: &'a PullRequestRef) -> PlatformFuture<'a, PullRequest> {
        Box::pin(async move { fetch_pull_request(&self.transport, &self.ctx(), pr).await })
    }

    fn list_changed_files<'a>(
        &'a self,
        pr: &'a PullRequestRef,
    ) -> PlatformFuture<'a, Vec<ChangedFile>> {
        Box::pin(async move { fetch_changed_files(&self.transport, &self.ctx(), pr).await })
    }

    fn list_comments<'a>(&'a self, pr: &'a PullRequestRef) -> PlatformFuture<'a, Vec<PrComment>> {
        Box::pin(async move { fetch_comments(&self.transport, &self.ctx(), pr).await })
    }

    fn upsert_marked_comment<'a>(
        &'a self,
        pr: &'a PullRequestRef,
        marker: &'a str,
        body: &'a str,
    ) -> PlatformFuture<'a, UpsertCommentOutcome> {
        Box::pin(async move {
            upsert_marked_comment(&self.transport, &self.ctx(), pr, marker, body).await
        })
    }

    fn list_reviews<'a>(&'a self, pr: &'a PullRequestRef) -> PlatformFuture<'a, Vec<PrReview>> {
        Box::pin(async move { fetch_reviews(&self.transport, &self.ctx(), pr).await })
    }

    fn publish_check_run<'a>(
        &'a self,
        repo: &'a RepoRef,
        check: &'a CheckRunRequest,
    ) -> PlatformFuture<'a, CheckRunResult> {
        Box::pin(
            async move { create_commit_status(&self.transport, &self.ctx(), repo, check).await },
        )
    }

    fn get_file_content<'a>(
        &'a self,
        repo: &'a RepoRef,
        git_ref: &'a str,
        path: &'a str,
    ) -> PlatformFuture<'a, Option<String>> {
        Box::pin(async move {
            fetch_file_content(&self.transport, &self.ctx(), repo, git_ref, path).await
        })
    }
}
