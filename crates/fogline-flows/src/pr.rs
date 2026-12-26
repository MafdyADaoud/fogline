//! Small pull request helpers shared by the flows.

use std::fmt::Write as _;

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

/// The changed files' patches as one text for the model, at most `max_chars` characters long.
///
/// Files whose patch the platform leaves out, such as binary ones, get a line with their counts.
#[must_use]
pub fn diff_text(files: &[ChangedFile], max_chars: usize) -> String {
    let mut buf = String::new();
    for file in files {
        let old_path = file.previous_path.as_deref().unwrap_or(&file.path);
        let _ = writeln!(buf, "diff --git a/{old_path} b/{}", file.path);
        match &file.patch {
            Some(patch) => {
                buf.push_str(patch);
                buf.push('\n');
            }
            None => {
                let _ =
                    writeln!(buf, "({:?}; +{} -{})", file.status, file.additions, file.deletions);
            }
        }
    }
    truncate_utf8(&buf, max_chars)
}

fn truncate_utf8(input: &str, max_chars: usize) -> String {
    if input.chars().count() <= max_chars {
        return input.to_string();
    }
    let end = input.char_indices().nth(max_chars).map_or(input.len(), |(idx, _)| idx);
    let mut out = input[..end].to_string();
    out.push_str("\n... (diff truncated)\n");
    out
}
