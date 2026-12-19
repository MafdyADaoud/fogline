//! Azure Pipelines Action mode adapter (`AdapterMode::Action`): sends no source code off the runner.

use std::fs;
use std::path::PathBuf;

use fogline_core::policy::Platform;
use serde::Deserialize;

use super::api::{
    AdoClientCtx, AdoPullRequest, AzureDevOpsAuth, create_commit_status, fetch_comments,
    fetch_reviews, strip_heads_prefix, upsert_marked_comment,
};
use crate::action_common::{
    ActionEgressGuard, local_changed_files, local_file_content, optional_env, required_env,
    verify_runner_repo,
};
use crate::http_common::{encode_path_segment, trim_slash};
use crate::transport::{HttpTransport, ReqwestTransport};
use crate::{
    AdapterMode, ChangedFile, CheckRunRequest, CheckRunResult, CodePlatform, PlatformError,
    PlatformFuture, PlatformUser, PrComment, PrReview, PrState, PullRequest, PullRequestRef,
    RepoRef, UpsertCommentOutcome,
};

/// Configuration for [`AzureDevOpsActionAdapter`] read from Azure Pipelines environment variables.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AzureDevOpsActionConfig {
    /// Pipeline access token (`SYSTEM_ACCESSTOKEN`).
    pub token: String,
    /// Authentication header style (`Bearer` by default for `SYSTEM_ACCESSTOKEN`).
    pub auth: AzureDevOpsAuth,
    /// Allowed Azure DevOps REST API base URL ending in `/_apis`.
    pub api_base_url: String,
    /// Runner repository identity (`project/repo`).
    pub repository: RepoRef,
    /// Repository name within the Azure DevOps project (`BUILD_REPOSITORY_NAME`).
    pub repository_name: String,
    /// Checked-out repository root on the runner (`BUILD_SOURCESDIRECTORY`).
    pub workspace_dir: PathBuf,
    /// Optional path to an Azure DevOps PR event JSON payload overriding env-var metadata.
    pub event_path: Option<PathBuf>,
    /// Optional PR ID from `SYSTEM_PULLREQUEST_PULLREQUESTID`.
    pub pull_request_id: Option<u64>,
    /// Optional source branch from `SYSTEM_PULLREQUEST_SOURCEBRANCH`.
    pub source_branch: Option<String>,
    /// Optional target branch from `SYSTEM_PULLREQUEST_TARGETBRANCH`.
    pub target_branch: Option<String>,
    /// Optional base commit SHA (`SYSTEM_PULLREQUEST_TARGETCOMMITID` or `FOGLINE_ADO_BASE_SHA`).
    pub base_sha: Option<String>,
    /// Optional head commit SHA (`BUILD_SOURCEVERSION`).
    pub head_sha: Option<String>,
    /// Optional stable bot identity (`id` or `uniqueName`) for safe comment updates.
    pub bot_identity: Option<String>,
}

impl AzureDevOpsActionConfig {
    /// Load configuration from standard Azure Pipelines environment variables.
    ///
    /// # Errors
    ///
    /// Returns [`PlatformError::MissingEnv`] or [`PlatformError::InvalidRepoRef`] if any required
    /// variable is missing, empty, or malformed.
    pub fn from_env() -> Result<Self, PlatformError> {
        let token = required_env("SYSTEM_ACCESSTOKEN")?;
        let collection_uri = required_env("SYSTEM_TEAMFOUNDATIONCOLLECTIONURI")?;
        let project = required_env("SYSTEM_TEAMPROJECT")?;
        let repo_name = required_env("BUILD_REPOSITORY_NAME")?;
        let workspace_dir = PathBuf::from(required_env("BUILD_SOURCESDIRECTORY")?);

        let proj_seg = encode_path_segment(&project);
        let api_base_url = format!("{}/{proj_seg}/_apis", trim_slash(&collection_uri));
        let repository = RepoRef::new(&project, &repo_name)?;

        let event_path = optional_env("FOGLINE_ADO_EVENT_PATH").map(PathBuf::from);
        let pull_request_id = optional_env("SYSTEM_PULLREQUEST_PULLREQUESTID")
            .map(|raw| {
                raw.parse::<u64>().map_err(|_| {
                    PlatformError::Serialization(format!(
                        "invalid SYSTEM_PULLREQUEST_PULLREQUESTID `{raw}`"
                    ))
                })
            })
            .transpose()?;
        let source_branch = optional_env("SYSTEM_PULLREQUEST_SOURCEBRANCH");
        let target_branch = optional_env("SYSTEM_PULLREQUEST_TARGETBRANCH");
        let base_sha = optional_env("FOGLINE_ADO_BASE_SHA")
            .or_else(|| optional_env("SYSTEM_PULLREQUEST_TARGETCOMMITID"));
        let head_sha = optional_env("BUILD_SOURCEVERSION");
        let bot_identity = optional_env("FOGLINE_ADO_BOT_IDENTITY");

        Ok(Self {
            token,
            auth: AzureDevOpsAuth::Bearer,
            api_base_url,
            repository,
            repository_name: repo_name,
            workspace_dir,
            event_path,
            pull_request_id,
            source_branch,
            target_branch,
            base_sha,
            head_sha,
            bot_identity,
        })
    }
}

/// [`CodePlatform`] adapter operating strictly inside an Azure Pipelines agent.
///
/// Code, diffs, and PR metadata stay on the agent (read from `FOGLINE_ADO_EVENT_PATH` or pipeline
/// env vars, local git, and `BUILD_SOURCESDIRECTORY`). Only thread, reviewer, and commit-status
/// calls hit `api_base_url` through [`ActionEgressGuard`].
#[derive(Debug, Clone)]
pub struct AzureDevOpsActionAdapter<T = ReqwestTransport> {
    config: AzureDevOpsActionConfig,
    guarded_transport: ActionEgressGuard<T>,
}

impl AzureDevOpsActionAdapter<ReqwestTransport> {
    /// Construct a production [`AzureDevOpsActionAdapter`] using [`ReqwestTransport`].
    ///
    /// # Errors
    ///
    /// Returns [`PlatformError`] if client setup fails or `api_base_url` is invalid.
    pub fn new(config: AzureDevOpsActionConfig) -> Result<Self, PlatformError> {
        Self::with_transport(config, ReqwestTransport::new()?)
    }
}

impl<T: HttpTransport> AzureDevOpsActionAdapter<T> {
    /// Construct an [`AzureDevOpsActionAdapter`] with a caller-supplied [`HttpTransport`].
    ///
    /// # Errors
    ///
    /// Returns [`PlatformError::EgressBlocked`] if `config.api_base_url` is invalid.
    pub fn with_transport(
        config: AzureDevOpsActionConfig,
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

    fn ctx(&self) -> AdoClientCtx<'_> {
        AdoClientCtx {
            base_url: &self.config.api_base_url,
            token: &self.config.token,
            auth: self.config.auth,
            repository: Some(&self.config.repository_name),
            bot_identity: self.config.bot_identity.as_deref(),
        }
    }

    fn read_local_pr(&self, pr: &PullRequestRef) -> Result<PullRequest, PlatformError> {
        verify_runner_repo(&self.config.repository, &pr.repo)?;
        if let Some(event_path) = self.config.event_path.as_deref() {
            let raw = fs::read_to_string(event_path)?;
            return parse_event_pr(&raw, pr.number);
        }
        let id = self
            .config
            .pull_request_id
            .ok_or(PlatformError::MissingEnv("SYSTEM_PULLREQUEST_PULLREQUESTID"))?;
        if id != pr.number {
            return Err(PlatformError::Serialization(format!(
                "SYSTEM_PULLREQUEST_PULLREQUESTID {id} != requested {}",
                pr.number
            )));
        }
        let base_sha = self
            .config
            .base_sha
            .clone()
            .ok_or(PlatformError::MissingEnv("FOGLINE_ADO_BASE_SHA"))?;
        let head_sha =
            self.config.head_sha.clone().ok_or(PlatformError::MissingEnv("BUILD_SOURCEVERSION"))?;
        let base_ref =
            self.config.target_branch.as_deref().map(strip_heads_prefix).unwrap_or_default();
        let head_ref =
            self.config.source_branch.as_deref().map(strip_heads_prefix).unwrap_or_default();
        Ok(PullRequest {
            number: id,
            title: optional_env("FOGLINE_ADO_PR_TITLE").unwrap_or_default(),
            body: optional_env("FOGLINE_ADO_PR_DESCRIPTION").unwrap_or_default(),
            state: PrState::Open,
            author: PlatformUser {
                login: optional_env("BUILD_REQUESTEDFOR").unwrap_or_default(),
                id: optional_env("BUILD_REQUESTEDFORID").unwrap_or_default(),
                email: optional_env("BUILD_REQUESTEDFOREMAIL"),
            },
            base_ref,
            head_ref,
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

impl<T: HttpTransport> CodePlatform for AzureDevOpsActionAdapter<T> {
    fn platform_kind(&self) -> Platform {
        Platform::AzureDevops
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
struct AdoEventEnvelope {
    #[serde(default)]
    resource: Option<AdoPullRequest>,
}

fn parse_event_pr(raw: &str, expected_id: u64) -> Result<PullRequest, PlatformError> {
    let pr = if let Ok(env) = serde_json::from_str::<AdoEventEnvelope>(raw)
        && let Some(resource) = env.resource
    {
        resource.into_domain()
    } else {
        let ado: AdoPullRequest = serde_json::from_str(raw).map_err(|e| {
            PlatformError::Serialization(format!("invalid Azure DevOps event JSON: {e}"))
        })?;
        ado.into_domain()
    };
    if pr.number != expected_id {
        return Err(PlatformError::Serialization(format!(
            "event pullRequestId {} != requested {expected_id}",
            pr.number
        )));
    }
    Ok(pr)
}
