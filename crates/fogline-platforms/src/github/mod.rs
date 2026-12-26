//! GitHub platform adapters for hosted GitHub App mode and in-runner GitHub Actions mode.

mod action;
mod api;
mod app;
mod login;
mod redelivery;
mod webhook;

pub use action::{ActionEgressGuard, GitHubActionAdapter, GitHubActionConfig};
pub use app::{GitHubAppAdapter, GitHubAppConfig};
pub use login::{GitHubAppCredentials, InstallationToken, create_installation_token};
pub use redelivery::{RedeliveryOutcome, redeliver_failed_webhooks};
pub use webhook::verify_webhook_signature;

use serde::Serialize;

/// Default GitHub REST API base URL.
pub const DEFAULT_API_BASE_URL: &str = "https://api.github.com";

/// Least-privilege permission set required by the Fogline GitHub App (per `docs/PLAN.md` rule 7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct GitHubAppPermissions {
    /// Repository file contents permission (`"read"`).
    pub contents: &'static str,
    /// Pull request comments & metadata permission (`"write"`).
    pub pull_requests: &'static str,
    /// Commit check runs permission (`"write"`).
    pub checks: &'static str,
    /// Repository metadata permission (`"read"`).
    pub metadata: &'static str,
}

impl GitHubAppPermissions {
    /// Return the fixed least-privilege GitHub App permission manifest.
    #[must_use]
    pub const fn least_privilege() -> Self {
        Self { contents: "read", pull_requests: "write", checks: "write", metadata: "read" }
    }
}
