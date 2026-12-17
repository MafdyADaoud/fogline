//! Platform trait definition shared across GitHub, GitLab, Bitbucket, and Azure DevOps adapters.

use std::future::Future;
use std::pin::Pin;

use fogline_core::policy::Platform;

use crate::{
    AdapterMode, ChangedFile, CheckRunRequest, CheckRunResult, PlatformError, PrComment, PrReview,
    PullRequest, PullRequestRef, RepoRef, UpsertCommentOutcome,
};

/// Object-safe boxed future returned by [`CodePlatform`] methods.
pub type PlatformFuture<'a, T> =
    Pin<Box<dyn Future<Output = Result<T, PlatformError>> + Send + 'a>>;

/// Unified interface over code hosting platforms (`GitHub`, `GitLab`, `Bitbucket`, `Azure DevOps`).
pub trait CodePlatform: Send + Sync {
    /// Underlying platform variant (`github`, `gitlab`, `bitbucket`, `azure_devops`).
    fn platform_kind(&self) -> Platform;

    /// Adapter execution mode ([`AdapterMode::App`] or [`AdapterMode::Action`]).
    fn mode(&self) -> AdapterMode;

    /// Fetch normalized metadata for `pr`.
    fn get_pull_request<'a>(&'a self, pr: &'a PullRequestRef) -> PlatformFuture<'a, PullRequest>;

    /// List changed files (path, status, additions, deletions) for `pr`.
    fn list_changed_files<'a>(
        &'a self,
        pr: &'a PullRequestRef,
    ) -> PlatformFuture<'a, Vec<ChangedFile>>;

    /// List conversation comments on `pr`.
    fn list_comments<'a>(&'a self, pr: &'a PullRequestRef) -> PlatformFuture<'a, Vec<PrComment>>;

    /// Create or update in place the single comment containing `marker`.
    fn upsert_marked_comment<'a>(
        &'a self,
        pr: &'a PullRequestRef,
        marker: &'a str,
        body: &'a str,
    ) -> PlatformFuture<'a, UpsertCommentOutcome>;

    /// List reviews submitted on `pr`.
    fn list_reviews<'a>(&'a self, pr: &'a PullRequestRef) -> PlatformFuture<'a, Vec<PrReview>>;

    /// Publish or update a check run on `check.head_sha`.
    fn publish_check_run<'a>(
        &'a self,
        repo: &'a RepoRef,
        check: &'a CheckRunRequest,
    ) -> PlatformFuture<'a, CheckRunResult>;

    /// Read a repository file at `git_ref`, returning `Ok(None)` when absent.
    fn get_file_content<'a>(
        &'a self,
        repo: &'a RepoRef,
        git_ref: &'a str,
        path: &'a str,
    ) -> PlatformFuture<'a, Option<String>>;
}
