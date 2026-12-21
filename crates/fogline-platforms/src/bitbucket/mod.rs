//! Bitbucket platform adapters for Bitbucket Cloud (REST API 2.0) and Bitbucket Data Center /
//! Server (REST API 1.0).

mod action;
mod api;
mod app;
mod webhook;

pub use action::{BitbucketActionAdapter, BitbucketActionConfig};
pub use api::{BitbucketAuth, BitbucketFlavor};
pub use app::{BitbucketAppAdapter, BitbucketAppConfig};
pub use webhook::verify_bitbucket_webhook_signature;

pub use crate::action_common::ActionEgressGuard;

/// Default Bitbucket Cloud REST API 2.0 base URL.
pub const DEFAULT_API_BASE_URL: &str = "https://api.bitbucket.org/2.0";

/// Least-privilege scope set required by a Fogline Bitbucket integration (per `docs/PLAN.md` rule 7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BitbucketAppPermissions {
    /// Repository file contents read scope (`"repository"`).
    pub repository: &'static str,
    /// Pull request metadata and comments scope (`"pullrequest:write"`).
    pub pullrequest: &'static str,
    /// Commit build status write scope (`"commit_status:write"`).
    pub statuses: &'static str,
}

impl BitbucketAppPermissions {
    /// Return the fixed least-privilege Bitbucket permission manifest.
    #[must_use]
    pub const fn least_privilege() -> Self {
        Self {
            repository: "repository",
            pullrequest: "pullrequest:write",
            statuses: "commit_status:write",
        }
    }
}
