//! Shared platform-agnostic pull request, review, comment, and check-run domain types.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::PlatformError;

/// Execution mode for a platform adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdapterMode {
    /// Hosted app integration communicating over the platform REST API.
    App,
    /// In-runner CI action reading code and diffs strictly from local disk and git.
    Action,
}

/// Canonical `owner/name` repository identifier.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct RepoRef {
    /// Repository owner, organization, or namespace.
    pub owner: String,
    /// Repository slug/name.
    pub name: String,
}

impl RepoRef {
    /// Construct and validate a [`RepoRef`].
    ///
    /// # Errors
    ///
    /// Returns [`PlatformError::InvalidRepoRef`] if either segment is empty, contains whitespace,
    /// slashes, backslashes, or `..`.
    pub fn new(owner: impl Into<String>, name: impl Into<String>) -> Result<Self, PlatformError> {
        let owner = owner.into();
        let name = name.into();
        if is_valid_segment(&owner) && is_valid_segment(&name) {
            Ok(Self { owner, name })
        } else {
            Err(PlatformError::InvalidRepoRef(format!("{owner}/{name}")))
        }
    }

    /// Parse `"owner/name"` into a [`RepoRef`].
    ///
    /// # Errors
    ///
    /// Returns [`PlatformError::InvalidRepoRef`] if the input does not have exactly one `/`
    /// separating valid owner and name segments.
    pub fn parse(slug: &str) -> Result<Self, PlatformError> {
        let Some((owner, name)) = slug.split_once('/') else {
            return Err(PlatformError::InvalidRepoRef(slug.to_string()));
        };
        if name.contains('/') {
            return Err(PlatformError::InvalidRepoRef(slug.to_string()));
        }
        Self::new(owner, name)
    }

    /// Return the canonical `"owner/name"` form.
    #[must_use]
    pub fn full_name(&self) -> String {
        format!("{}/{}", self.owner, self.name)
    }
}

impl fmt::Display for RepoRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.owner, self.name)
    }
}

fn is_valid_segment(seg: &str) -> bool {
    !seg.is_empty()
        && seg != "."
        && seg != ".."
        && !seg.contains('/')
        && !seg.contains('\\')
        && !seg.chars().any(char::is_whitespace)
}

/// Identifies a single pull request or merge request in a repository.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PullRequestRef {
    /// Target repository.
    pub repo: RepoRef,
    /// Numeric pull request identifier.
    pub number: u64,
}

/// Platform account metadata for a PR author, commenter, or reviewer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlatformUser {
    /// Platform handle / username.
    pub login: String,
    /// Stable numeric or string account ID on the platform.
    pub id: String,
    /// Optional verified email if exposed by the platform payload.
    pub email: Option<String>,
}

/// Pull request lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrState {
    /// Open and active.
    Open,
    /// Closed without merging.
    Closed,
    /// Merged into its base branch.
    Merged,
}

/// Platform-normalized pull request metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PullRequest {
    /// Pull request number.
    pub number: u64,
    /// Pull request title (untrusted data).
    pub title: String,
    /// Pull request description body (untrusted data).
    pub body: String,
    /// Current state.
    pub state: PrState,
    /// Pull request author.
    pub author: PlatformUser,
    /// Base branch name.
    pub base_ref: String,
    /// Head branch name.
    pub head_ref: String,
    /// Base commit SHA.
    pub base_sha: String,
    /// Head commit SHA.
    pub head_sha: String,
    /// Web URL for the pull request.
    pub html_url: String,
    /// Whether the pull request is marked as draft.
    pub draft: bool,
    /// Total added lines in the pull request.
    pub additions: u64,
    /// Total deleted lines in the pull request.
    pub deletions: u64,
    /// Count of changed files.
    pub changed_files: u64,
}

/// Kind of modification applied to a file in a pull request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileChangeStatus {
    /// Newly added file.
    Added,
    /// Modified existing file.
    Modified,
    /// Deleted file.
    Removed,
    /// Renamed or moved file.
    Renamed,
    /// Copied file.
    Copied,
    /// Mode or metadata changed.
    Changed,
}

/// File-level diff summary for a pull request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangedFile {
    /// Repository-relative path after the change.
    pub path: String,
    /// Previous path when `status` is [`FileChangeStatus::Renamed`] or [`FileChangeStatus::Copied`].
    pub previous_path: Option<String>,
    /// Change status.
    pub status: FileChangeStatus,
    /// Lines added in this file.
    pub additions: u64,
    /// Lines deleted in this file.
    pub deletions: u64,
    /// Optional unified diff patch when available without extra requests.
    pub patch: Option<String>,
}

/// Issue or PR conversation comment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrComment {
    /// Platform comment identifier.
    pub id: String,
    /// Login of the comment author.
    pub author_login: String,
    /// Markdown body text (untrusted data).
    pub body: String,
    /// Optional direct link to the comment.
    pub html_url: Option<String>,
    /// Optional RFC 3339 creation timestamp.
    pub created_at: Option<String>,
    /// Optional RFC 3339 update timestamp.
    pub updated_at: Option<String>,
}

/// Result of creating or updating a marked briefing comment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpsertCommentOutcome {
    /// Created or updated comment returned by the platform.
    pub comment: PrComment,
    /// `true` when a new comment was created; `false` when an existing comment was updated in place.
    pub created: bool,
}

/// Outcome of a pull request review submission.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewState {
    /// Reviewer approved changes.
    Approved,
    /// Reviewer requested changes.
    ChangesRequested,
    /// General review comment without explicit approval/block.
    Commented,
    /// Previously submitted review dismissed.
    Dismissed,
    /// Pending draft review.
    Pending,
}

/// Pull request review summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrReview {
    /// Platform review identifier.
    pub id: String,
    /// Reviewer login.
    pub author_login: String,
    /// Review state.
    pub state: ReviewState,
    /// Review summary body (untrusted data).
    pub body: String,
    /// Optional RFC 3339 submission timestamp.
    pub submitted_at: Option<String>,
}

/// Execution lifecycle status for a commit status / check run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    /// Waiting to start.
    Queued,
    /// Currently running.
    InProgress,
    /// Finished executing.
    Completed,
}

/// Final conclusion for a completed check run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckConclusion {
    /// Check passed (or advisory gate).
    Success,
    /// Informational neutral status (e.g. skipped PR below threshold).
    Neutral,
    /// Soft block or confirmation needed from human reviewer.
    ActionRequired,
    /// Hard block failure.
    Failure,
    /// Explicitly skipped.
    Skipped,
}

/// Input payload for publishing a check run on a commit SHA.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckRunRequest {
    /// Check run display name (for example `"Fogline comprehension gate"`).
    pub name: String,
    /// Target commit SHA.
    pub head_sha: String,
    /// Execution status.
    pub status: CheckStatus,
    /// Final conclusion when `status` is [`CheckStatus::Completed`].
    pub conclusion: Option<CheckConclusion>,
    /// Short summary title rendered in the platform UI.
    pub title: String,
    /// Detailed Markdown summary rendered in the check details panel.
    pub summary: String,
    /// Optional URL linking back to detailed check results.
    pub details_url: Option<String>,
}

/// Published check run metadata returned by the platform.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckRunResult {
    /// Platform check run identifier.
    pub id: String,
    /// Optional URL to the check run page.
    pub html_url: Option<String>,
    /// Recorded status.
    pub status: CheckStatus,
    /// Recorded conclusion, if any.
    pub conclusion: Option<CheckConclusion>,
}

/// Parsed `/fogline bypass <reason>` slash command from a PR comment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BypassCommand {
    /// Comment ID where the command appeared.
    pub comment_id: String,
    /// Login of the commenter requesting the bypass.
    pub actor_login: String,
    /// Trimmed non-empty bypass reason supplied after `/fogline bypass`.
    pub reason: String,
}

/// Extract a `/fogline bypass <reason>` command from a PR comment, if present on its own line.
#[must_use]
pub fn parse_bypass_command(comment: &PrComment) -> Option<BypassCommand> {
    for raw_line in comment.body.lines() {
        let line = raw_line.trim();
        let Some((head, rest)) = line.split_once(char::is_whitespace) else {
            continue;
        };
        if !head.eq_ignore_ascii_case("/fogline") {
            continue;
        }
        let rest = rest.trim_start();
        let Some((subcmd, reason_part)) = rest.split_once(char::is_whitespace) else {
            continue;
        };
        if !subcmd.eq_ignore_ascii_case("bypass") {
            continue;
        }
        let reason = reason_part.trim();
        if !reason.is_empty() {
            return Some(BypassCommand {
                comment_id: comment.id.clone(),
                actor_login: comment.author_login.clone(),
                reason: reason.to_string(),
            });
        }
    }
    None
}
