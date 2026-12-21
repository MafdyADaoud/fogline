//! Bitbucket App/API mode adapter (`AdapterMode::App`).

use fogline_core::policy::Platform;

use super::DEFAULT_API_BASE_URL;
use super::api::{
    BitbucketAuth, BitbucketClientCtx, BitbucketFlavor, create_commit_status, fetch_changed_files,
    fetch_comments, fetch_file_content, fetch_pull_request, fetch_reviews, upsert_marked_comment,
};
use crate::transport::{HttpTransport, ReqwestTransport};
use crate::{
    AdapterMode, ChangedFile, CheckRunRequest, CheckRunResult, CodePlatform, PlatformError,
    PlatformFuture, PrComment, PrReview, PullRequest, PullRequestRef, RepoRef,
    UpsertCommentOutcome,
};

/// Configuration for [`BitbucketAppAdapter`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BitbucketAppConfig {
    /// Bitbucket REST API base URL (defaults to `https://api.bitbucket.org/2.0` for Cloud;
    /// typically `https://bitbucket.example.com/rest/api/1.0` for Data Center / Server).
    pub api_base_url: String,
    /// Access token or app password.
    pub token: String,
    /// Authentication header style (`Bearer` by default).
    pub auth: BitbucketAuth,
    /// Bitbucket deployment flavor (`Cloud` or `DataCenter`).
    pub flavor: BitbucketFlavor,
    /// Optional bot username/account ID used to verify ownership when updating marked comments.
    pub bot_username: Option<String>,
}

impl BitbucketAppConfig {
    /// Construct a [`BitbucketAppConfig`] targeting Bitbucket Cloud (`https://api.bitbucket.org/2.0`).
    #[must_use]
    pub fn new(token: impl Into<String>) -> Self {
        Self::cloud(token)
    }

    /// Construct a [`BitbucketAppConfig`] targeting Bitbucket Cloud.
    #[must_use]
    pub fn cloud(token: impl Into<String>) -> Self {
        Self {
            api_base_url: DEFAULT_API_BASE_URL.to_string(),
            token: token.into(),
            auth: BitbucketAuth::Bearer,
            flavor: BitbucketFlavor::Cloud,
            bot_username: None,
        }
    }

    /// Construct a [`BitbucketAppConfig`] targeting a Bitbucket Data Center / Server instance.
    #[must_use]
    pub fn data_center(api_base_url: impl Into<String>, token: impl Into<String>) -> Self {
        Self {
            api_base_url: api_base_url.into(),
            token: token.into(),
            auth: BitbucketAuth::Bearer,
            flavor: BitbucketFlavor::DataCenter,
            bot_username: None,
        }
    }

    /// Override the Bitbucket REST API base URL.
    #[must_use]
    pub fn with_api_base_url(mut self, api_base_url: impl Into<String>) -> Self {
        self.api_base_url = api_base_url.into();
        self
    }

    /// Select the Bitbucket deployment flavor (`Cloud` or `DataCenter`).
    #[must_use]
    pub fn with_flavor(mut self, flavor: BitbucketFlavor) -> Self {
        self.flavor = flavor;
        self
    }

    /// Select the authentication header style sent to Bitbucket.
    #[must_use]
    pub fn with_auth(mut self, auth: BitbucketAuth) -> Self {
        self.auth = auth;
        self
    }

    /// Set the expected bot username or account ID for safe in-place comment updates.
    #[must_use]
    pub fn with_bot_username(mut self, bot_username: impl Into<String>) -> Self {
        self.bot_username = Some(bot_username.into());
        self
    }
}

/// [`CodePlatform`] adapter operating in hosted API mode over Bitbucket Cloud 2.0 or Data Center
/// / Server 1.0 REST APIs.
#[derive(Debug, Clone)]
pub struct BitbucketAppAdapter<T = ReqwestTransport> {
    config: BitbucketAppConfig,
    transport: T,
}

impl BitbucketAppAdapter<ReqwestTransport> {
    /// Construct a production [`BitbucketAppAdapter`] using [`ReqwestTransport`].
    ///
    /// # Errors
    ///
    /// Returns [`PlatformError::Transport`] if TLS/HTTP client initialization fails.
    pub fn new(config: BitbucketAppConfig) -> Result<Self, PlatformError> {
        Ok(Self { config, transport: ReqwestTransport::new()? })
    }
}

impl<T: HttpTransport> BitbucketAppAdapter<T> {
    /// Construct a [`BitbucketAppAdapter`] with a caller-supplied [`HttpTransport`].
    #[must_use]
    pub fn with_transport(config: BitbucketAppConfig, transport: T) -> Self {
        Self { config, transport }
    }

    fn ctx(&self) -> BitbucketClientCtx<'_> {
        BitbucketClientCtx {
            base_url: &self.config.api_base_url,
            token: &self.config.token,
            auth: &self.config.auth,
            flavor: self.config.flavor,
            bot_username: self.config.bot_username.as_deref(),
        }
    }
}

impl<T: HttpTransport> CodePlatform for BitbucketAppAdapter<T> {
    fn platform_kind(&self) -> Platform {
        Platform::Bitbucket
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
