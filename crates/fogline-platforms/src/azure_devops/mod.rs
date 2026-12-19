//! Azure DevOps platform adapters for Azure DevOps Services cloud and on-prem Server.

mod action;
mod api;
mod app;
mod webhook;

pub use action::{AzureDevOpsActionAdapter, AzureDevOpsActionConfig};
pub use api::AzureDevOpsAuth;
pub use app::{AzureDevOpsAppAdapter, AzureDevOpsAppConfig};
pub use webhook::verify_azure_devops_webhook_secret;

pub use crate::action_common::ActionEgressGuard;

/// Default Azure DevOps Services cloud host.
pub const DEFAULT_API_BASE_URL: &str = "https://dev.azure.com";

/// Azure DevOps Git REST API version used by this adapter.
pub const API_VERSION: &str = "7.1";

/// Least-privilege scope set required by a Fogline Azure DevOps integration (per `docs/PLAN.md` rule 7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AzureDevOpsAppPermissions {
    /// Repository file contents scope (`"vso.code"`).
    pub code: &'static str,
    /// Pull request thread read/write scope (`"vso.code_write"`).
    pub pull_requests: &'static str,
    /// Commit status write scope (`"vso.code_status"`).
    pub statuses: &'static str,
}

impl AzureDevOpsAppPermissions {
    /// Return the fixed least-privilege Azure DevOps scope manifest.
    #[must_use]
    pub const fn least_privilege() -> Self {
        Self { code: "vso.code", pull_requests: "vso.code_write", statuses: "vso.code_status" }
    }
}
