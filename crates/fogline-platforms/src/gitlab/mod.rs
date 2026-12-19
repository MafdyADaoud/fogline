//! GitLab platform adapters for GitLab.com cloud and self-managed GitLab Server.

mod action;
mod api;
mod app;
mod webhook;

pub use action::{GitLabActionAdapter, GitLabActionConfig};
pub use api::GitLabAuth;
pub use app::{GitLabAppAdapter, GitLabAppConfig};
pub use webhook::verify_gitlab_webhook_token;

pub use crate::action_common::ActionEgressGuard;

/// Default GitLab.com REST API v4 base URL.
pub const DEFAULT_API_BASE_URL: &str = "https://gitlab.com/api/v4";

/// Least-privilege scope set required by a Fogline GitLab integration (per `docs/PLAN.md` rule 7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GitLabAppPermissions {
    /// Repository file contents scope (`"read_repository"`).
    pub repository: &'static str,
    /// Merge request metadata and notes permission (`"write"`).
    pub merge_requests: &'static str,
    /// Commit status publishing permission (`"write"`).
    pub commit_statuses: &'static str,
}

impl GitLabAppPermissions {
    /// Return the fixed least-privilege GitLab permission manifest.
    #[must_use]
    pub const fn least_privilege() -> Self {
        Self { repository: "read_repository", merge_requests: "write", commit_statuses: "write" }
    }
}
