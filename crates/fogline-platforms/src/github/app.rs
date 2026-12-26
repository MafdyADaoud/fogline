//! GitHub App mode adapter (`AdapterMode::App`).

use std::fmt;

use fogline_core::policy::Platform;

use super::DEFAULT_API_BASE_URL;
use super::api::{
    create_check_run, fetch_changed_files, fetch_comments, fetch_file_content, fetch_pull_request,
    fetch_reviews, upsert_marked_comment,
};
use crate::transport::{HttpTransport, ReqwestTransport};
use crate::{
    AdapterMode, ChangedFile, CheckRunRequest, CheckRunResult, CodePlatform, PlatformError,
    PlatformFuture, PrComment, PrReview, PullRequest, PullRequestRef, RepoRef,
    UpsertCommentOutcome,
};

/// Configuration for [`GitHubAppAdapter`].
#[derive(Clone, PartialEq, Eq)]
pub struct GitHubAppConfig {
    /// GitHub REST API base URL (defaults to `https://api.github.com`).
    pub api_base_url: String,
    /// Short-lived installation access token scoped to the target repository.
    pub installation_token: String,
}

/// Leaves the token out, so logging the configuration can't leak it.
impl fmt::Debug for GitHubAppConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GitHubAppConfig")
            .field("api_base_url", &self.api_base_url)
            .finish_non_exhaustive()
    }
}

impl GitHubAppConfig {
    /// Construct a [`GitHubAppConfig`] targeting `https://api.github.com`.
    #[must_use]
    pub fn new(installation_token: impl Into<String>) -> Self {
        Self {
            api_base_url: DEFAULT_API_BASE_URL.to_string(),
            installation_token: installation_token.into(),
        }
    }

    /// Override the GitHub REST API base URL (e.g. for GitHub Enterprise Server or tests).
    #[must_use]
    pub fn with_api_base_url(mut self, api_base_url: impl Into<String>) -> Self {
        self.api_base_url = api_base_url.into();
        self
    }
}

/// [`CodePlatform`] adapter operating in hosted GitHub App mode over the REST API.
#[derive(Debug, Clone)]
pub struct GitHubAppAdapter<T = ReqwestTransport> {
    config: GitHubAppConfig,
    transport: T,
}

impl GitHubAppAdapter<ReqwestTransport> {
    /// Construct a production [`GitHubAppAdapter`] using [`ReqwestTransport`].
    ///
    /// # Errors
    ///
    /// Returns [`PlatformError::Transport`] if TLS/HTTP client initialization fails.
    pub fn new(config: GitHubAppConfig) -> Result<Self, PlatformError> {
        Ok(Self { config, transport: ReqwestTransport::new()? })
    }
}

impl<T: HttpTransport> GitHubAppAdapter<T> {
    /// Construct a [`GitHubAppAdapter`] with a caller-supplied [`HttpTransport`].
    #[must_use]
    pub fn with_transport(config: GitHubAppConfig, transport: T) -> Self {
        Self { config, transport }
    }
}

impl<T: HttpTransport> CodePlatform for GitHubAppAdapter<T> {
    fn platform_kind(&self) -> Platform {
        Platform::Github
    }

    fn mode(&self) -> AdapterMode {
        AdapterMode::App
    }

    fn get_pull_request<'a>(&'a self, pr: &'a PullRequestRef) -> PlatformFuture<'a, PullRequest> {
        Box::pin(async move {
            fetch_pull_request(
                &self.transport,
                &self.config.api_base_url,
                &self.config.installation_token,
                pr,
            )
            .await
        })
    }

    fn list_changed_files<'a>(
        &'a self,
        pr: &'a PullRequestRef,
    ) -> PlatformFuture<'a, Vec<ChangedFile>> {
        Box::pin(async move {
            fetch_changed_files(
                &self.transport,
                &self.config.api_base_url,
                &self.config.installation_token,
                pr,
            )
            .await
        })
    }

    fn list_comments<'a>(&'a self, pr: &'a PullRequestRef) -> PlatformFuture<'a, Vec<PrComment>> {
        Box::pin(async move {
            fetch_comments(
                &self.transport,
                &self.config.api_base_url,
                &self.config.installation_token,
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
            upsert_marked_comment(
                &self.transport,
                &self.config.api_base_url,
                &self.config.installation_token,
                pr,
                marker,
                body,
            )
            .await
        })
    }

    fn list_reviews<'a>(&'a self, pr: &'a PullRequestRef) -> PlatformFuture<'a, Vec<PrReview>> {
        Box::pin(async move {
            fetch_reviews(
                &self.transport,
                &self.config.api_base_url,
                &self.config.installation_token,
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
            create_check_run(
                &self.transport,
                &self.config.api_base_url,
                &self.config.installation_token,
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
            fetch_file_content(
                &self.transport,
                &self.config.api_base_url,
                &self.config.installation_token,
                repo,
                git_ref,
                path,
            )
            .await
        })
    }
}
