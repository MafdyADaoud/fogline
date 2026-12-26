//! Repository history walk, per-commit file stats and attribution pipeline using `gix`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use gix::bstr::ByteSlice;
use gix::object::tree::diff::{Action, Change};
use serde::{Deserialize, Serialize};

use crate::error::GitError;
use crate::notes::{
    FileLineRanges, GitAiNoteAdapter, LineAttribution, NoteAdapter, count_intersection,
    merge_intervals, subtract_intervals,
};
use crate::trailers::parse_ai_coauthor;

/// How a commit's AI vs human authorship was determined (in priority order).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttributionSource {
    /// Line-level attribution from Git AI notes under `refs/notes/ai`.
    GitAi,
    /// Line-level attribution from another `NoteAdapter`.
    NoteAdapter,
    /// Whole-commit AI attribution from a `Co-authored-by` trailer.
    Trailer,
    /// No attribution metadata present; lines stay `unknown`.
    None,
}

/// Per-file line statistics and attribution for a single commit (no source code stored).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileStat {
    /// Repository-relative file path.
    pub path: String,
    /// Total added lines in this commit.
    pub lines_added: u64,
    /// Total deleted lines in this commit.
    pub lines_deleted: u64,
    /// Added lines attributed to AI.
    pub ai_lines: u64,
    /// Added lines attributed to a human author.
    pub human_lines: u64,
    /// Added lines with unknown authorship.
    pub unknown_lines: u64,
}

/// Extracted statistics and authorship attribution for one commit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitStats {
    /// Commit SHA-1/SHA-256 hex digest.
    pub sha: String,
    /// Commit author display name.
    pub author_name: String,
    /// Commit author email address.
    pub author_email: String,
    /// Commit timestamp in Unix seconds (UTC).
    pub committed_at: i64,
    /// Full commit message.
    pub message: String,
    /// Per-file stats for this commit. Always empty for merge commits, whose changes are already
    /// counted on the commits being merged.
    pub files: Vec<FileStat>,
    /// Total AI-attributed added lines across all files.
    pub ai_lines: u64,
    /// Total human-attributed added lines across all files.
    pub human_lines: u64,
    /// Total unknown-authorship added lines across all files.
    pub unknown_lines: u64,
    /// Winning attribution source for this commit.
    pub attribution_source: AttributionSource,
    /// Matched AI agent trailer value when `attribution_source` is [`AttributionSource::Trailer`].
    pub trailer_agent: Option<String>,
}

/// Configuration for [`walk_history`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalkOptions {
    /// Revision to walk backwards from (defaults to `"HEAD"`).
    pub rev: String,
    /// Optional inclusive lower bound on `committed_at` (Unix seconds).
    pub since_unix_secs: Option<i64>,
}

impl Default for WalkOptions {
    fn default() -> Self {
        Self { rev: "HEAD".to_string(), since_unix_secs: None }
    }
}

/// List regular files tracked in the Git index at `repo_path`, sorted and normalized with
/// forward slashes.
///
/// Symlinks and submodules (gitlinks) are excluded so callers only receive regular repository
/// files; untracked and ignored files are never included.
///
/// # Errors
///
/// Returns [`GitError`] if the repository cannot be opened or its index cannot be read.
pub fn list_tracked_files(repo_path: &Path) -> Result<Vec<String>, GitError> {
    let repo = gix::open(repo_path).map_err(|e| GitError::Open(e.to_string()))?;
    let index = repo.index_or_empty().map_err(|e| GitError::Traversal(e.to_string()))?;
    let mut files = BTreeSet::new();
    for entry in index.entries() {
        if !matches!(
            entry.mode,
            gix::index::entry::Mode::FILE | gix::index::entry::Mode::FILE_EXECUTABLE
        ) {
            continue;
        }
        let rel = entry.path(&index).to_str_lossy().replace('\\', "/");
        if !rel.is_empty() {
            files.insert(rel);
        }
    }
    Ok(files.into_iter().collect())
}

/// Walk commit history from `options.rev` in `repo_path` and compute per-commit file stats and
/// AI/human/unknown attribution.
///
/// Attribution priority order (per `docs/PLAN.md`):
/// 1. Git AI notes under `refs/notes/ai` ([`GitAiNoteAdapter`]) -> [`AttributionSource::GitAi`].
/// 2. Other registered [`NoteAdapter`]s -> [`AttributionSource::NoteAdapter`].
/// 3. `Co-authored-by` AI trailer -> [`AttributionSource::Trailer`].
/// 4. Otherwise -> [`AttributionSource::None`] (unknown lines remain `unknown_lines`).
///
/// # Errors
///
/// Returns [`GitError`] if the repository cannot be opened, `options.rev` cannot be resolved, or
/// object/tree traversal fails.
pub fn walk_history(repo_path: &Path, options: &WalkOptions) -> Result<Vec<CommitStats>, GitError> {
    walk_history_with_adapters(repo_path, options, &[])
}

/// Like [`walk_history`], for the commits that `head` has and `base` doesn't: what a pull request
/// adds. Only these commits' files are read, so it also works in a clone that lacks older ones.
///
/// # Errors
///
/// Returns [`GitError`] if the repository cannot be opened, `base` or `head` is not a commit in
/// it, or object/tree traversal fails.
pub fn walk_range(repo_path: &Path, base: &str, head: &str) -> Result<Vec<CommitStats>, GitError> {
    let options = WalkOptions { rev: head.to_string(), since_unix_secs: None };
    walk(repo_path, &options, Some(base), &[])
}

/// Walk commit history with additional custom [`NoteAdapter`]s consulted after [`GitAiNoteAdapter`].
///
/// # Errors
///
/// Returns [`GitError`] if the repository cannot be opened, `options.rev` cannot be resolved, or
/// object/tree traversal fails.
pub fn walk_history_with_adapters(
    repo_path: &Path,
    options: &WalkOptions,
    extra_adapters: &[&dyn NoteAdapter],
) -> Result<Vec<CommitStats>, GitError> {
    walk(repo_path, options, None, extra_adapters)
}

fn commit_id(repo: &gix::Repository, rev: &str) -> Result<gix::ObjectId, GitError> {
    let unresolved = |detail: String| GitError::RevParse { rev: rev.to_string(), detail };
    let object = repo
        .rev_parse_single(rev)
        .map_err(|e| unresolved(e.to_string()))?
        .object()
        .map_err(|e| unresolved(e.to_string()))?;
    Ok(object.try_into_commit().map_err(|e| unresolved(e.to_string()))?.id)
}

fn walk(
    repo_path: &Path,
    options: &WalkOptions,
    exclude: Option<&str>,
    extra_adapters: &[&dyn NoteAdapter],
) -> Result<Vec<CommitStats>, GitError> {
    let repo = gix::open(repo_path).map_err(|e| GitError::Open(e.to_string()))?;
    let tip = commit_id(&repo, &options.rev)?;
    let excluded = exclude.map(|rev| commit_id(&repo, rev)).transpose()?;

    let notes_tree = load_notes_tree(&repo, "refs/notes/ai")?;
    let mailmap = repo.open_mailmap();

    let walk = repo
        .rev_walk([tip])
        .with_hidden(excluded)
        .all()
        .map_err(|e| GitError::Traversal(e.to_string()))?;

    let git_ai = GitAiNoteAdapter;
    let mut commits = Vec::new();

    for entry in walk {
        let info = entry.map_err(|e| GitError::Traversal(e.to_string()))?;
        let commit = info.object().map_err(|e| GitError::Traversal(e.to_string()))?;

        let raw_author = commit.author().map_err(|e| GitError::Traversal(e.to_string()))?;
        let author = mailmap.resolve_cow(raw_author);
        let committer = commit.committer().map_err(|e| GitError::Traversal(e.to_string()))?;
        let committed_at =
            committer.time().map_err(|e| GitError::Traversal(e.to_string()))?.seconds;

        if let Some(since) = options.since_unix_secs
            && committed_at < since
        {
            continue;
        }

        let sha = commit.id.to_string();
        let author_name = author.name.to_str_lossy().into_owned();
        let author_email = author.email.to_str_lossy().into_owned();
        let message = commit.message_raw_sloppy().to_str_lossy().into_owned();

        // A merge commit's diff against its first parent re-applies every change from the merged
        // branch. Those lines are already counted on the branch's own commits, so counting them
        // again would double the totals and credit the whole branch to whoever merged it.
        let is_merge = commit.parent_ids().nth(1).is_some();
        let raw_files = if is_merge { Vec::new() } else { diff_commit_files(&repo, &commit)? };
        let note_body = notes_tree
            .as_ref()
            .and_then(|tree| read_note_for_commit(&repo, tree, &sha).transpose())
            .transpose()?;

        let (files, attribution_source, trailer_agent) =
            attribute_files(raw_files, note_body.as_deref(), &message, git_ai, extra_adapters);

        let ai_lines = files.iter().map(|f| f.ai_lines).sum();
        let human_lines = files.iter().map(|f| f.human_lines).sum();
        let unknown_lines = files.iter().map(|f| f.unknown_lines).sum();

        commits.push(CommitStats {
            sha,
            author_name,
            author_email,
            committed_at,
            message,
            files,
            ai_lines,
            human_lines,
            unknown_lines,
            attribution_source,
            trailer_agent,
        });
    }

    Ok(commits)
}

struct RawFileDiff {
    path: String,
    added: u64,
    deleted: u64,
    /// Sorted, non-overlapping 1-based inclusive new-file line ranges added in this commit.
    added_ranges: Vec<(u64, u64)>,
}

fn attribute_files(
    raw_files: Vec<RawFileDiff>,
    note_body: Option<&str>,
    message: &str,
    git_ai: GitAiNoteAdapter,
    extra_adapters: &[&dyn NoteAdapter],
) -> (Vec<FileStat>, AttributionSource, Option<String>) {
    if let Some(body) = note_body {
        if let Some(ranges_map) = git_ai.parse_ranges(body) {
            let stats = apply_note_ranges(raw_files, &ranges_map);
            return (stats, AttributionSource::GitAi, None);
        }
        for adapter in extra_adapters {
            if let Some(ranges_map) = adapter.parse_ranges(body) {
                let stats = apply_note_ranges(raw_files, &ranges_map);
                return (stats, AttributionSource::NoteAdapter, None);
            }
            if let Some(map) = adapter.parse(body) {
                let stats = apply_note_map(raw_files, &map);
                return (stats, AttributionSource::NoteAdapter, None);
            }
        }
    }

    if let Some(agent) = parse_ai_coauthor(message) {
        let stats = raw_files
            .into_iter()
            .map(|f| FileStat {
                path: f.path,
                lines_added: f.added,
                lines_deleted: f.deleted,
                ai_lines: f.added,
                human_lines: 0,
                unknown_lines: 0,
            })
            .collect();
        return (stats, AttributionSource::Trailer, Some(agent));
    }

    let stats = raw_files
        .into_iter()
        .map(|f| FileStat {
            path: f.path,
            lines_added: f.added,
            lines_deleted: f.deleted,
            ai_lines: 0,
            human_lines: 0,
            unknown_lines: f.added,
        })
        .collect();
    (stats, AttributionSource::None, None)
}

fn apply_note_ranges(
    raw_files: Vec<RawFileDiff>,
    map: &BTreeMap<String, FileLineRanges>,
) -> Vec<FileStat> {
    raw_files
        .into_iter()
        .map(|f| {
            let (ai, human) = match map.get(&f.path) {
                Some(ranges) => {
                    let ai_merged = merge_intervals(ranges.ai_ranges.clone());
                    let human_merged = merge_intervals(ranges.human_ranges.clone());
                    // AI takes precedence if a line appears in both AI and human ranges.
                    let human_only = subtract_intervals(&human_merged, &ai_merged);
                    let ai_count = count_intersection(&f.added_ranges, &ai_merged);
                    let human_count = count_intersection(&f.added_ranges, &human_only);
                    (ai_count, human_count)
                }
                None => (0, 0),
            };
            let unknown = f.added.saturating_sub(ai + human);
            FileStat {
                path: f.path,
                lines_added: f.added,
                lines_deleted: f.deleted,
                ai_lines: ai,
                human_lines: human,
                unknown_lines: unknown,
            }
        })
        .collect()
}

fn apply_note_map(
    raw_files: Vec<RawFileDiff>,
    map: &BTreeMap<String, LineAttribution>,
) -> Vec<FileStat> {
    raw_files
        .into_iter()
        .map(|f| {
            let (ai, human) = map.get(&f.path).map_or((0, 0), |a| (a.ai_lines, a.human_lines));
            let ai_clamped = ai.min(f.added);
            let human_clamped = human.min(f.added.saturating_sub(ai_clamped));
            let unknown = f.added.saturating_sub(ai_clamped + human_clamped);
            FileStat {
                path: f.path,
                lines_added: f.added,
                lines_deleted: f.deleted,
                ai_lines: ai_clamped,
                human_lines: human_clamped,
                unknown_lines: unknown,
            }
        })
        .collect()
}

fn load_notes_tree<'repo>(
    repo: &'repo gix::Repository,
    ref_name: &str,
) -> Result<Option<gix::Tree<'repo>>, GitError> {
    let Some(mut reference) =
        repo.try_find_reference(ref_name).map_err(|e| GitError::Traversal(e.to_string()))?
    else {
        return Ok(None);
    };
    let tree = reference.peel_to_tree().map_err(|e| GitError::Traversal(e.to_string()))?;
    Ok(Some(tree))
}

fn read_note_for_commit(
    repo: &gix::Repository,
    notes_tree: &gix::Tree<'_>,
    sha: &str,
) -> Result<Option<String>, GitError> {
    let fanout =
        if sha.len() > 2 { format!("{}/{}", &sha[..2], &sha[2..]) } else { sha.to_string() };
    for candidate in [sha, fanout.as_str()] {
        if let Some(entry) = notes_tree
            .lookup_entry_by_path(candidate)
            .map_err(|e| GitError::Traversal(e.to_string()))?
        {
            let obj = repo
                .find_object(entry.object_id())
                .map_err(|e| GitError::Traversal(e.to_string()))?;
            if let Ok(blob) = obj.try_into_blob() {
                return Ok(Some(blob.data.to_str_lossy().into_owned()));
            }
        }
    }
    Ok(None)
}

fn diff_commit_files(
    repo: &gix::Repository,
    commit: &gix::Commit<'_>,
) -> Result<Vec<RawFileDiff>, GitError> {
    let commit_tree = commit.tree().map_err(|e| GitError::Traversal(e.to_string()))?;
    let parent_tree = match commit.parent_ids().next() {
        Some(parent_id) => {
            let parent_obj =
                repo.find_object(parent_id).map_err(|e| GitError::Traversal(e.to_string()))?;
            let parent_commit =
                parent_obj.try_into_commit().map_err(|e| GitError::Traversal(e.to_string()))?;
            parent_commit.tree().map_err(|e| GitError::Traversal(e.to_string()))?
        }
        None => repo.empty_tree(),
    };

    let mut diffs = Vec::new();
    let mut diff_err: Option<GitError> = None;
    let mut changes = parent_tree.changes().map_err(|e| GitError::Traversal(e.to_string()))?;
    changes
        .for_each_to_obtain_tree(&commit_tree, |change| {
            let step = (|| -> Result<(), GitError> {
                match change {
                    Change::Addition { entry_mode, id, location, .. } => {
                        if entry_mode.is_blob() {
                            let bytes = read_blob_bytes(repo, id.detach())?;
                            let added = count_text_lines(&bytes);
                            let added_ranges =
                                if added > 0 { vec![(1, added)] } else { Vec::new() };
                            diffs.push(RawFileDiff {
                                path: location.to_str_lossy().into_owned(),
                                added,
                                deleted: 0,
                                added_ranges,
                            });
                        }
                    }
                    Change::Deletion { entry_mode, id, location, .. } => {
                        if entry_mode.is_blob() {
                            let bytes = read_blob_bytes(repo, id.detach())?;
                            let deleted = count_text_lines(&bytes);
                            diffs.push(RawFileDiff {
                                path: location.to_str_lossy().into_owned(),
                                added: 0,
                                deleted,
                                added_ranges: Vec::new(),
                            });
                        }
                    }
                    Change::Modification { entry_mode, previous_id, id, location, .. } => {
                        if entry_mode.is_blob() {
                            // Only the file's mode changed, so its content may be missing from a
                            // partial clone.
                            if previous_id == id {
                                diffs.push(RawFileDiff {
                                    path: location.to_str_lossy().into_owned(),
                                    added: 0,
                                    deleted: 0,
                                    added_ranges: Vec::new(),
                                });
                                return Ok(());
                            }
                            let old_bytes = read_blob_bytes(repo, previous_id.detach())?;
                            let new_bytes = read_blob_bytes(repo, id.detach())?;
                            let (added, deleted, added_ranges) =
                                diff_blob_lines(&old_bytes, &new_bytes);
                            diffs.push(RawFileDiff {
                                path: location.to_str_lossy().into_owned(),
                                added,
                                deleted,
                                added_ranges,
                            });
                        }
                    }
                    Change::Rewrite { entry_mode, source_id, id, location, .. } => {
                        if entry_mode.is_blob() {
                            let old_bytes = read_blob_bytes(repo, source_id.detach())?;
                            let new_bytes = read_blob_bytes(repo, id.detach())?;
                            let (added, deleted, added_ranges) =
                                diff_blob_lines(&old_bytes, &new_bytes);
                            diffs.push(RawFileDiff {
                                path: location.to_str_lossy().into_owned(),
                                added,
                                deleted,
                                added_ranges,
                            });
                        }
                    }
                }
                Ok(())
            })();
            match step {
                Ok(()) => Ok::<_, gix::Error>(Action::Continue(())),
                Err(err) => {
                    diff_err = Some(err);
                    Ok(Action::Break(()))
                }
            }
        })
        .map_err(|e| GitError::Traversal(e.to_string()))?;
    if let Some(err) = diff_err {
        return Err(err);
    }

    diffs.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(diffs)
}

fn read_blob_bytes(repo: &gix::Repository, id: gix::ObjectId) -> Result<Vec<u8>, GitError> {
    let obj = repo.find_object(id).map_err(|e| GitError::Traversal(e.to_string()))?;
    let blob = obj.try_into_blob().map_err(|e| GitError::Traversal(e.to_string()))?;
    Ok(blob.data.clone())
}

fn is_binary(bytes: &[u8]) -> bool {
    let prefix = bytes.get(..8192).unwrap_or(bytes);
    prefix.contains(&0)
}

fn count_text_lines(bytes: &[u8]) -> u64 {
    if bytes.is_empty() || is_binary(bytes) {
        return 0;
    }
    #[allow(clippy::naive_bytecount)]
    let newlines = bytes.iter().filter(|&&b| b == b'\n').count() as u64;
    if bytes.last() == Some(&b'\n') { newlines } else { newlines + 1 }
}

fn diff_blob_lines(old: &[u8], new: &[u8]) -> (u64, u64, Vec<(u64, u64)>) {
    if is_binary(old) || is_binary(new) {
        return (0, 0, Vec::new());
    }
    let input = gix::diff::blob::InternedInput::new(old, new);
    let diff =
        gix::diff::blob::diff_with_slider_heuristics(gix::diff::blob::Algorithm::Histogram, &input);
    let added_ranges = diff
        .hunks()
        .filter(|h| !h.after.is_empty())
        .map(|h| (u64::from(h.after.start) + 1, u64::from(h.after.end)))
        .collect();
    (u64::from(diff.count_additions()), u64::from(diff.count_removals()), added_ranges)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diff_blob_lines_reports_one_based_added_hunk_ranges() {
        let old = b"line 1\nline 2\nline 3\nline 4\nline 5\n";
        let new = b"line 1\nchanged 2\nline 3\nchanged 4\ninserted 4b\nline 5\n";
        let (added, deleted, ranges) = diff_blob_lines(old, new);
        assert_eq!(added, 3);
        assert_eq!(deleted, 2);
        assert_eq!(ranges, vec![(2, 2), (4, 5)]);
    }

    #[test]
    fn diff_blob_lines_deletion_only_has_empty_added_ranges() {
        let old = b"a\nb\nc\nd\n";
        let new = b"a\nd\n";
        let (added, deleted, ranges) = diff_blob_lines(old, new);
        assert_eq!(added, 0);
        assert_eq!(deleted, 2);
        assert_eq!(ranges, Vec::<(u64, u64)>::new());
    }

    #[test]
    fn apply_note_ranges_intersects_only_added_lines_with_ai_precedence() {
        let raw = vec![RawFileDiff {
            path: "src/app.rs".to_string(),
            added: 5,
            deleted: 0,
            added_ranges: vec![(10, 14)],
        }];
        let map = BTreeMap::from([(
            "src/app.rs".to_string(),
            FileLineRanges {
                ai_ranges: vec![(1, 11)],
                // Overlaps AI on line 11 (AI wins), covers 13-14 (human); 12 stays unknown.
                human_ranges: vec![(11, 11), (13, 14), (13, 14)],
            },
        )]);

        let stats = apply_note_ranges(raw, &map);
        assert_eq!(
            stats,
            vec![FileStat {
                path: "src/app.rs".to_string(),
                lines_added: 5,
                lines_deleted: 0,
                ai_lines: 2,
                human_lines: 2,
                unknown_lines: 1,
            }]
        );
    }

    #[test]
    fn apply_note_ranges_credits_zero_ai_when_edit_is_outside_ai_ranges() {
        let raw = vec![RawFileDiff {
            path: "src/big.rs".to_string(),
            added: 2,
            deleted: 2,
            added_ranges: vec![(50, 51)],
        }];
        let map = BTreeMap::from([(
            "src/big.rs".to_string(),
            FileLineRanges { ai_ranges: vec![(1, 49), (52, 100)], human_ranges: Vec::new() },
        )]);

        let stats = apply_note_ranges(raw, &map);
        assert_eq!(stats[0].ai_lines, 0);
        assert_eq!(stats[0].human_lines, 0);
        assert_eq!(stats[0].unknown_lines, 2);
    }
}
