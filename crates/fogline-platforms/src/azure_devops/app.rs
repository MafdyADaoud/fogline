//! Azure DevOps App/API mode adapter (`AdapterMode::App`).

use fogline_core::policy::Platform;

use super::DEFAULT_API_BASE_URL;
use super::api::{
    AdoClientCtx, AzureDevOpsAuth, create_commit_status, fetch_changed_files, fetch_comments,
    fetch_file_content, fetch_pull_request, fetch_reviews, upsert_marked_comment,
};
use crate::http_common::{encode_path_segment, trim_slash};
use crate::transport::{HttpTransport, ReqwestTransport};
use crate::{
    AdapterMode, ChangedFile, CheckRunRequest, CheckRunResult, CodePlatform, PlatformError,
    PlatformFuture, PrComment, PrReview, PullRequest, PullRequestRef, RepoRef,
    UpsertCommentOutcome,
};

/// Configuration for [`AzureDevOpsAppAdapter`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AzureDevOpsAppConfig {
    /// Azure DevOps REST API base URL ending in `/_apis`
    /// (e.g. `https://dev.azure.com/{org}/{project}/_apis` or
    /// `https://tfs.corp.local/DefaultCollection/{project}/_apis`).
    pub api_base_url: String,
    /// OAuth token or Personal Access Token.
    pub token: String,
    /// Authentication header style (`Bearer` by default).
    pub auth: AzureDevOpsAuth,
    /// Optional repository name/ID override within the project.
    pub repository: Option<String>,
    /// Optional stable bot identity (`author.id` or `author.uniqueName`) for safe comment updates.
    pub bot_identity: Option<String>,
}

impl AzureDevOpsAppConfig {
    /// Construct an [`AzureDevOpsAppConfig`] targeting `https://dev.azure.com` (call
    /// [`Self::with_api_base_url`] to target an organization/project or on-prem Server).
    #[must_use]
    pub fn new(token: impl Into<String>) -> Self {
        Self {
            api_base_url: DEFAULT_API_BASE_URL.to_string(),
            token: token.into(),
            auth: AzureDevOpsAuth::Bearer,
            repository: None,
            bot_identity: None,
        }
    }

    /// Construct an [`AzureDevOpsAppConfig`] targeting Azure DevOps Services cloud for `org`/`project`.
    #[must_use]
    pub fn cloud(org: &str, project: &str, token: impl Into<String>) -> Self {
        let org_seg = encode_path_segment(org);
        let proj_seg = encode_path_segment(project);
        Self::new(token).with_api_base_url(format!(
            "{}/{org_seg}/{proj_seg}/_apis",
            trim_slash(DEFAULT_API_BASE_URL)
        ))
    }

    /// Override the Azure DevOps REST API base URL (cloud or on-prem Server).
    #[must_use]
    pub fn with_api_base_url(mut self, api_base_url: impl Into<String>) -> Self {
        self.api_base_url = api_base_url.into();
        self
    }

    /// Select the authentication header style (`Bearer` or `BasicPat`).
    #[must_use]
    pub fn with_auth(mut self, auth: AzureDevOpsAuth) -> Self {
        self.auth = auth;
        self
    }

    /// Override the repository name or GUID segment used in REST paths.
    #[must_use]
    pub fn with_repository(mut self, repository: impl Into<String>) -> Self {
        self.repository = Some(repository.into());
        self
    }

    /// Set the expected bot identity (`id` or `uniqueName`) for safe in-place comment updates.
    #[must_use]
    pub fn with_bot_identity(mut self, bot_identity: impl Into<String>) -> Self {
        self.bot_identity = Some(bot_identity.into());
        self
    }
}

/// [`CodePlatform`] adapter operating in hosted API mode over Azure DevOps Git REST API 7.1.
#[derive(Debug, Clone)]
pub struct AzureDevOpsAppAdapter<T = ReqwestTransport> {
    config: AzureDevOpsAppConfig,
    transport: T,
}

impl AzureDevOpsAppAdapter<ReqwestTransport> {
    /// Construct a production [`AzureDevOpsAppAdapter`] using [`ReqwestTransport`].
    ///
    /// # Errors
    ///
    /// Returns [`PlatformError::Transport`] if TLS/HTTP client initialization fails.
    pub fn new(config: AzureDevOpsAppConfig) -> Result<Self, PlatformError> {
        Ok(Self { config, transport: ReqwestTransport::new()? })
    }
}

impl<T: HttpTransport> AzureDevOpsAppAdapter<T> {
    /// Construct an [`AzureDevOpsAppAdapter`] with a caller-supplied [`HttpTransport`].
    #[must_use]
    pub fn with_transport(config: AzureDevOpsAppConfig, transport: T) -> Self {
        Self { config, transport }
    }

    fn ctx(&self) -> AdoClientCtx<'_> {
        AdoClientCtx {
            base_url: &self.config.api_base_url,
            token: &self.config.token,
            auth: self.config.auth,
            repository: self.config.repository.as_deref(),
            bot_identity: self.config.bot_identity.as_deref(),
        }
    }
}

impl<T: HttpTransport> CodePlatform for AzureDevOpsAppAdapter<T> {
    fn platform_kind(&self) -> Platform {
        Platform::AzureDevops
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
