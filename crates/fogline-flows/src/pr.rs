//! Small pull request helpers shared by the flows.

use fogline_platforms::{ChangedFile, PullRequest};

/// Added plus deleted lines, summed over `files`, or the pull request's own totals when the
/// platform returned none.
pub(crate) fn total_changed_lines(pr: &PullRequest, files: &[ChangedFile]) -> u64 {
    let from_files: u64 = files
        .iter()
        .fold(0_u64, |acc, f| acc.saturating_add(f.additions).saturating_add(f.deletions));
    if from_files > 0 { from_files } else { pr.additions.saturating_add(pr.deletions) }
}

/// First seven characters of a commit SHA.
#[must_use]
pub fn short_sha(sha: &str) -> &str {
    let end = sha.char_indices().nth(7).map_or(sha.len(), |(idx, _)| idx);
    &sha[..end]
}
