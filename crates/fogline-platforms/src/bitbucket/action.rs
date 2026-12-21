//! Bitbucket Pipelines Action mode adapter (`AdapterMode::Action`): sends no source code off the
//! runner.

use std::fs;
use std::path::PathBuf;

use fogline_core::policy::Platform;
use serde::Deserialize;

use super::DEFAULT_API_BASE_URL;
use super::api::{
    BbCloudPullRequest, BbDcPullRequest, BitbucketAuth, BitbucketClientCtx, BitbucketFlavor,
    create_commit_status, fetch_comments, fetch_reviews, upsert_marked_comment,
};
use crate::action_common::{
    ActionEgressGuard, local_changed_files, local_file_content, optional_env, required_env,
    verify_runner_repo,
};
use crate::transport::{HttpTransport, ReqwestTransport};
use crate::{
    AdapterMode, ChangedFile, CheckRunRequest, CheckRunResult, CodePlatform, PlatformError,
    PlatformFuture, PlatformUser, PrComment, PrReview, PrState, PullRequest, PullRequestRef,
    RepoRef, UpsertCommentOutcome,
};

/// Configuration for [`BitbucketActionAdapter`] read from Bitbucket Pipelines environment
/// variables or constructed directly in tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BitbucketActionConfig {
    /// Bitbucket access token (`BITBUCKET_TOKEN` or `FOGLINE_BITBUCKET_TOKEN`).
    pub token: String,
    /// Authentication header style (`Bearer` by default).
    pub auth: BitbucketAuth,
    /// Bitbucket deployment flavor (`Cloud` or `DataCenter`).
    pub flavor: BitbucketFlavor,
    /// Allowed Bitbucket REST API base URL (defaults to `https://api.bitbucket.org/2.0`).
    pub api_base_url: String,
    /// Runner repository identity (`workspace/repo` or `PROJECT/repo`).
    pub repository: RepoRef,
    /// Checked-out repository root on the runner (`BITBUCKET_CLONE_DIR`).
    pub workspace_dir: PathBuf,
    /// Optional path to a Bitbucket PR event JSON file overriding env-var metadata.
    pub event_path: Option<PathBuf>,
    /// Optional PR ID from `BITBUCKET_PR_ID`.
    pub pull_request_id: Option<u64>,
    /// Optional source branch from `BITBUCKET_BRANCH`.
    pub source_branch: Option<String>,
    /// Optional target branch from `BITBUCKET_PR_DESTINATION_BRANCH`.
    pub target_branch: Option<String>,
    /// Optional base commit SHA from `FOGLINE_BITBUCKET_BASE_SHA`.
    pub base_sha: Option<String>,
    /// Optional head commit SHA from `BITBUCKET_COMMIT`.
    pub head_sha: Option<String>,
    /// Optional bot username or account ID used to verify ownership when updating marked comments.
    pub bot_username: Option<String>,
}

impl BitbucketActionConfig {
    /// Load configuration from standard Bitbucket Pipelines environment variables.
    ///
    /// # Errors
    ///
    /// Returns [`PlatformError::MissingEnv`], [`PlatformError::InvalidRepoRef`], or
    /// [`PlatformError::Serialization`] if any required variable is missing, empty, or malformed.
    pub fn from_env() -> Result<Self, PlatformError> {
        let token = optional_env("BITBUCKET_TOKEN")
            .or_else(|| optional_env("FOGLINE_BITBUCKET_TOKEN"))
            .ok_or(PlatformError::MissingEnv("BITBUCKET_TOKEN"))?;

        let flavor = match optional_env("FOGLINE_BITBUCKET_FLAVOR")
            .map(|s| s.to_ascii_lowercase())
            .as_deref()
        {
            Some("data_center" | "datacenter" | "server") => BitbucketFlavor::DataCenter,
            _ => BitbucketFlavor::Cloud,
        };

        let api_base_url = optional_env("FOGLINE_BITBUCKET_API_BASE_URL")
            .unwrap_or_else(|| DEFAULT_API_BASE_URL.to_string());

        let repository = if let Some(full) = optional_env("BITBUCKET_REPO_FULL_NAME") {
            RepoRef::parse(&full)?
        } else {
            let ws = required_env("BITBUCKET_WORKSPACE")?;
            let slug = required_env("BITBUCKET_REPO_SLUG")?;
            RepoRef::new(ws, slug)?
        };

        let workspace_dir = PathBuf::from(required_env("BITBUCKET_CLONE_DIR")?);
        let event_path = optional_env("FOGLINE_BITBUCKET_EVENT_PATH").map(PathBuf::from);
        let pull_request_id = optional_env("BITBUCKET_PR_ID")
            .map(|raw| {
                raw.parse::<u64>().map_err(|_| {
                    PlatformError::Serialization(format!("invalid BITBUCKET_PR_ID `{raw}`"))
                })
            })
            .transpose()?;
        let source_branch = optional_env("BITBUCKET_BRANCH");
        let target_branch = optional_env("BITBUCKET_PR_DESTINATION_BRANCH");
        let base_sha = optional_env("FOGLINE_BITBUCKET_BASE_SHA");
        let head_sha = optional_env("BITBUCKET_COMMIT");
        let bot_username = optional_env("FOGLINE_BITBUCKET_BOT_USERNAME");

        Ok(Self {
            token,
            auth: BitbucketAuth::Bearer,
            flavor,
            api_base_url,
            repository,
            workspace_dir,
            event_path,
            pull_request_id,
            source_branch,
            target_branch,
            base_sha,
            head_sha,
            bot_username,
        })
    }
}

/// [`CodePlatform`] adapter operating strictly inside a Bitbucket Pipelines runner.
///
/// Code, diffs, and PR metadata stay on the runner (read from `FOGLINE_BITBUCKET_EVENT_PATH` or
/// pipeline env vars, local git, and `BITBUCKET_CLONE_DIR`). Only comment, review, and build-status
/// calls hit `api_base_url` through [`ActionEgressGuard`].
#[derive(Debug, Clone)]
pub struct BitbucketActionAdapter<T = ReqwestTransport> {
    config: BitbucketActionConfig,
    guarded_transport: ActionEgressGuard<T>,
}

impl BitbucketActionAdapter<ReqwestTransport> {
    /// Construct a production [`BitbucketActionAdapter`] using [`ReqwestTransport`].
    ///
    /// # Errors
    ///
    /// Returns [`PlatformError`] if client setup fails or `api_base_url` is invalid.
    pub fn new(config: BitbucketActionConfig) -> Result<Self, PlatformError> {
        Self::with_transport(config, ReqwestTransport::new()?)
    }
}

impl<T: HttpTransport> BitbucketActionAdapter<T> {
    /// Construct a [`BitbucketActionAdapter`] with a caller-supplied [`HttpTransport`].
    ///
    /// # Errors
    ///
    /// Returns [`PlatformError::EgressBlocked`] if `config.api_base_url` is invalid.
    pub fn with_transport(
        config: BitbucketActionConfig,
        transport: T,
    ) -> Result<Self, PlatformError> {
        let guarded_transport = ActionEgressGuard::new(&config.api_base_url, transport)?;
        Ok(Self { config, guarded_transport })
    }

    /// Borrow the underlying transport for diagnostics/tests.
    #[must_use]
    pub fn transport(&self) -> &T {
        self.guarded_transport.inner()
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

    fn read_local_pr(&self, pr: &PullRequestRef) -> Result<PullRequest, PlatformError> {
        verify_runner_repo(&self.config.repository, &pr.repo)?;
        if let Some(event_path) = self.config.event_path.as_deref() {
            let raw = fs::read_to_string(event_path)?;
            return parse_event_pr(&raw, self.config.flavor, pr.number);
        }
        let id = self.config.pull_request_id.ok_or(PlatformError::MissingEnv("BITBUCKET_PR_ID"))?;
        if id != pr.number {
            return Err(PlatformError::Serialization(format!(
                "BITBUCKET_PR_ID {id} != requested {}",
                pr.number
            )));
        }
        let base_sha = self
            .config
            .base_sha
            .clone()
            .ok_or(PlatformError::MissingEnv("FOGLINE_BITBUCKET_BASE_SHA"))?;
        let head_sha =
            self.config.head_sha.clone().ok_or(PlatformError::MissingEnv("BITBUCKET_COMMIT"))?;
        Ok(PullRequest {
            number: id,
            title: optional_env("FOGLINE_BITBUCKET_PR_TITLE").unwrap_or_default(),
            body: optional_env("FOGLINE_BITBUCKET_PR_DESCRIPTION").unwrap_or_default(),
            state: PrState::Open,
            author: PlatformUser {
                login: optional_env("FOGLINE_BITBUCKET_AUTHOR").unwrap_or_default(),
                id: optional_env("FOGLINE_BITBUCKET_AUTHOR_ID").unwrap_or_default(),
                email: optional_env("FOGLINE_BITBUCKET_AUTHOR_EMAIL"),
            },
            base_ref: self.config.target_branch.clone().unwrap_or_default(),
            head_ref: self.config.source_branch.clone().unwrap_or_default(),
            base_sha,
            head_sha,
            html_url: String::new(),
            draft: false,
            additions: 0,
            deletions: 0,
            changed_files: 0,
        })
    }
}

impl<T: HttpTransport> CodePlatform for BitbucketActionAdapter<T> {
    fn platform_kind(&self) -> Platform {
        Platform::Bitbucket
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
struct BbCloudEventEnvelope {
    #[serde(default)]
    pullrequest: Option<BbCloudPullRequest>,
}

#[derive(Debug, Deserialize)]
struct BbDcEventEnvelope {
    #[serde(default, rename = "pullRequest")]
    pull_request: Option<BbDcPullRequest>,
}

fn parse_event_pr(
    raw: &str,
    flavor: BitbucketFlavor,
    expected_id: u64,
) -> Result<PullRequest, PlatformError> {
    let pr = match flavor {
        BitbucketFlavor::Cloud => {
            if let Ok(env) = serde_json::from_str::<BbCloudEventEnvelope>(raw)
                && let Some(pr) = env.pullrequest
            {
                pr.into_domain()
            } else {
                let pr: BbCloudPullRequest = serde_json::from_str(raw).map_err(|e| {
                    PlatformError::Serialization(format!("invalid Bitbucket Cloud event JSON: {e}"))
                })?;
                pr.into_domain()
            }
        }
        BitbucketFlavor::DataCenter => {
            if let Ok(env) = serde_json::from_str::<BbDcEventEnvelope>(raw)
                && let Some(pr) = env.pull_request
            {
                pr.into_domain()
            } else {
                let pr: BbDcPullRequest = serde_json::from_str(raw).map_err(|e| {
                    PlatformError::Serialization(format!(
                        "invalid Bitbucket Data Center event JSON: {e}"
                    ))
                })?;
                pr.into_domain()
            }
        }
    };
    if pr.number != expected_id {
        return Err(PlatformError::Serialization(format!(
            "event pull request id {} != requested {expected_id}",
            pr.number
        )));
    }
    Ok(pr)
}
