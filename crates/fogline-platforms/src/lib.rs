//! # fogline-platforms
//!
//! Code platform adapters (`GitHub`, `GitLab`, `Bitbucket`, `Azure DevOps`) behind [`CodePlatform`].

mod action_common;
pub mod azure_devops;
pub mod bitbucket;
mod error;
pub mod github;
pub mod gitlab;
mod http_common;
mod platform;
pub mod transport;
mod types;

pub use fogline_core as core;

pub use action_common::ActionEgressGuard;
pub use error::PlatformError;
pub use platform::{CodePlatform, PlatformFuture};
pub use types::{
    AdapterMode, BypassCommand, ChangedFile, CheckConclusion, CheckRunRequest, CheckRunResult,
    CheckStatus, FileChangeStatus, PlatformUser, PrComment, PrReview, PrState, PullRequest,
    PullRequestRef, RepoRef, ReviewState, UpsertCommentOutcome, parse_bypass_command,
};
