//! Git notes readers and pluggable provenance adapters.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Line-level AI vs human attribution counts extracted from a note for one file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct LineAttribution {
    /// Lines attributed to an AI coding agent or model.
    pub ai_lines: u64,
    /// Lines explicitly attributed to a human author.
    pub human_lines: u64,
}

/// Merged, sorted, 1-based inclusive line ranges extracted from a note for one file.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct FileLineRanges {
    /// 1-based inclusive line ranges attributed to an AI coding agent or model.
    pub ai_ranges: Vec<(u64, u64)>,
    /// 1-based inclusive line ranges explicitly attributed to a human author.
    pub human_ranges: Vec<(u64, u64)>,
}

/// Pluggable parser for Git notes storing line-level authorship provenance.
pub trait NoteAdapter {
    /// Short stable identifier for this adapter (used in diagnostics and metadata).
    fn name(&self) -> &'static str;

    /// Parse a raw note body into per-file attribution counts.
    ///
    /// Returns `None` if the note is not in a format recognized by this adapter.
    fn parse(&self, note_body: &str) -> Option<BTreeMap<String, LineAttribution>>;

    /// Parse a raw note body into per-file 1-based inclusive line ranges.
    ///
    /// When implemented, callers intersect these ranges with the diff hunks' added-line ranges
    /// so small edits do not inherit attribution from untouched lines in the note. Returns
    /// `None` if the adapter only provides whole-file counts (or does not recognize the note).
    fn parse_ranges(&self, _note_body: &str) -> Option<BTreeMap<String, FileLineRanges>> {
        None
    }
}

/// Reader for [Git AI](https://github.com/acunniffe/git-ai) notes (`authorship/3.0.0`) stored
/// under `refs/notes/ai`.
#[derive(Debug, Clone, Copy, Default)]
pub struct GitAiNoteAdapter;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TokenKind {
    Ai,
    Human,
}

#[derive(Default)]
struct FileIntervals {
    ai: Vec<(u64, u64)>,
    human: Vec<(u64, u64)>,
}

impl NoteAdapter for GitAiNoteAdapter {
    fn name(&self) -> &'static str {
        "git_ai"
    }

    fn parse(&self, note_body: &str) -> Option<BTreeMap<String, LineAttribution>> {
        let ranges = self.parse_ranges(note_body)?;
        Some(
            ranges
                .into_iter()
                .map(|(file, entry)| {
                    (
                        file,
                        LineAttribution {
                            ai_lines: count_intervals(&entry.ai_ranges),
                            human_lines: count_intervals(&entry.human_ranges),
                        },
                    )
                })
                .collect(),
        )
    }

    fn parse_ranges(&self, note_body: &str) -> Option<BTreeMap<String, FileLineRanges>> {
        let normalized = note_body.replace("\r\n", "\n");
        let (attestation, metadata_str) = split_note_sections(&normalized)?;
        let metadata: Value = serde_json::from_str(metadata_str.trim()).ok()?;

        let schema = metadata.get("schema_version")?.as_str()?;
        if !schema.starts_with("authorship/") {
            return None;
        }

        let human_keys: BTreeSet<&str> = metadata
            .get("humans")
            .and_then(Value::as_object)
            .map(|m| m.keys().map(String::as_str).collect())
            .unwrap_or_default();
        let ai_keys: BTreeSet<&str> = metadata
            .get("sessions")
            .and_then(Value::as_object)
            .into_iter()
            .flat_map(|m| m.keys().map(String::as_str))
            .chain(
                metadata
                    .get("prompts")
                    .and_then(Value::as_object)
                    .into_iter()
                    .flat_map(|m| m.keys().map(String::as_str)),
            )
            .collect();

        let mut per_file_intervals: BTreeMap<String, FileIntervals> = BTreeMap::new();
        let mut current_file: Option<String> = None;

        for raw_line in attestation.lines() {
            let line = raw_line.trim();
            if line.is_empty() {
                continue;
            }
            let (file, token, ranges_str) = parse_attestation_line(line, current_file.as_deref())?;
            current_file = Some(file.clone());

            let Some(kind) = classify_token(token, &human_keys, &ai_keys) else {
                continue;
            };
            let intervals = parse_line_ranges(ranges_str)?;
            let entry = per_file_intervals.entry(file).or_default();
            match kind {
                TokenKind::Ai => entry.ai.extend(intervals),
                TokenKind::Human => entry.human.extend(intervals),
            }
        }

        let result = per_file_intervals
            .into_iter()
            .map(|(file, intervals)| {
                let ai_ranges = merge_intervals(intervals.ai);
                let human_merged = merge_intervals(intervals.human);
                // AI takes precedence when a line appears in both AI and human ranges so we
                // never double-count lines or over-credit human authorship on conflicting notes.
                let human_ranges = subtract_intervals(&human_merged, &ai_ranges);
                (file, FileLineRanges { ai_ranges, human_ranges })
            })
            .collect();

        Some(result)
    }
}

fn split_note_sections(normalized: &str) -> Option<(&str, &str)> {
    if let Some(rest) = normalized.strip_prefix("---\n") {
        return Some(("", rest));
    }
    let idx = normalized.find("\n---\n")?;
    let attestation = &normalized[..idx];
    let metadata = &normalized[idx + "\n---\n".len()..];
    Some((attestation, metadata))
}

fn parse_attestation_line<'a>(
    line: &'a str,
    current_file: Option<&str>,
) -> Option<(String, &'a str, &'a str)> {
    let mut parts = line.rsplitn(3, char::is_whitespace).filter(|s| !s.is_empty());
    let ranges = parts.next()?;
    let token = parts.next()?;
    match parts.next() {
        Some(file) => Some((file.to_string(), token, ranges)),
        None => Some((current_file?.to_string(), token, ranges)),
    }
}

fn classify_token(
    token: &str,
    human_keys: &BTreeSet<&str>,
    ai_keys: &BTreeSet<&str>,
) -> Option<TokenKind> {
    if token.starts_with("h_") || human_keys.contains(token) {
        return Some(TokenKind::Human);
    }
    if token.contains("::") || token.starts_with("s_") || token.starts_with("t_") {
        return Some(TokenKind::Ai);
    }
    if ai_keys.contains(token) {
        return Some(TokenKind::Ai);
    }
    None
}

fn parse_line_ranges(spec: &str) -> Option<Vec<(u64, u64)>> {
    let mut intervals = Vec::new();
    for part in spec.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if let Some((start_s, end_s)) = part.split_once('-') {
            let start: u64 = start_s.parse().ok()?;
            let end: u64 = end_s.parse().ok()?;
            if end < start {
                return None;
            }
            intervals.push((start, end));
        } else {
            let line: u64 = part.parse().ok()?;
            intervals.push((line, line));
        }
    }
    Some(intervals)
}

pub(crate) fn merge_intervals(mut intervals: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    intervals.retain(|&(start, end)| start <= end);
    if intervals.is_empty() {
        return Vec::new();
    }
    intervals.sort_unstable();
    let mut merged = Vec::with_capacity(intervals.len());
    let mut cur_start = intervals[0].0;
    let mut cur_end = intervals[0].1;

    for (start, end) in intervals.into_iter().skip(1) {
        if start <= cur_end.saturating_add(1) {
            cur_end = cur_end.max(end);
        } else {
            merged.push((cur_start, cur_end));
            cur_start = start;
            cur_end = end;
        }
    }
    merged.push((cur_start, cur_end));
    merged
}

/// Remove every line covered by `remove` from `base`.
///
/// Both slices must be sorted, merged, and non-overlapping (as produced by [`merge_intervals`]).
pub(crate) fn subtract_intervals(base: &[(u64, u64)], remove: &[(u64, u64)]) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    let mut j = 0;

    for &(b_start, b_end) in base {
        while j < remove.len() && remove[j].1 < b_start {
            j += 1;
        }
        let mut cur = Some(b_start);
        while let Some(c) = cur {
            if j >= remove.len() || remove[j].0 > b_end {
                break;
            }
            let (r_start, r_end) = remove[j];
            if r_start > c {
                out.push((c, r_start - 1));
            }
            if r_end >= b_end {
                cur = None;
            } else {
                cur = Some(r_end + 1);
                j += 1;
            }
        }
        if let Some(c) = cur
            && c <= b_end
        {
            out.push((c, b_end));
        }
    }
    out
}

/// Count lines present in both `a` and `b`.
///
/// Both slices must be sorted, merged, and non-overlapping (as produced by [`merge_intervals`]).
pub(crate) fn count_intersection(a: &[(u64, u64)], b: &[(u64, u64)]) -> u64 {
    let mut total = 0_u64;
    let mut i = 0;
    let mut j = 0;
    while i < a.len() && j < b.len() {
        let (a_start, a_end) = a[i];
        let (b_start, b_end) = b[j];
        let lo = a_start.max(b_start);
        let hi = a_end.min(b_end);
        if lo <= hi {
            total = total.saturating_add((hi - lo).saturating_add(1));
        }
        if a_end < b_end {
            i += 1;
        } else {
            j += 1;
        }
    }
    total
}

/// Count total lines covered by a slice of non-overlapping inclusive intervals.
pub(crate) fn count_intervals(intervals: &[(u64, u64)]) -> u64 {
    // Inverted ranges from a custom adapter count as empty instead of underflowing.
    intervals
        .iter()
        .filter(|&&(s, e)| s <= e)
        .fold(0_u64, |acc, &(s, e)| acc.saturating_add((e - s).saturating_add(1)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_authorship_v3_with_continuation_and_human_override() {
        let note = "\
src/main.rs s_abc::t_1 1-10,15-20
s_abc::t_2 25,30-35
h_human1 42-50
src/lib.rs s_xyz::t_9 1-5
---
{
  \"schema_version\": \"authorship/3.0.0\",
  \"humans\": { \"h_human1\": { \"author\": \"Alice <alice@example.com>\" } },
  \"sessions\": { \"s_abc\": {}, \"s_xyz\": {} }
}";
        let parsed = GitAiNoteAdapter.parse(note).expect("parse git-ai note");
        assert_eq!(
            parsed.get("src/main.rs"),
            Some(&LineAttribution { ai_lines: 23, human_lines: 9 })
        );
        assert_eq!(
            parsed.get("src/lib.rs"),
            Some(&LineAttribution { ai_lines: 5, human_lines: 0 })
        );
    }

    #[test]
    fn rejects_non_git_ai_or_malformed_notes() {
        assert!(GitAiNoteAdapter.parse("plain git note without divider").is_none());
        assert!(
            GitAiNoteAdapter
                .parse("src/a.rs s_1::t_1 1-3\n---\n{\"schema_version\":\"other/1.0\"}")
                .is_none()
        );
        assert!(
            GitAiNoteAdapter
                .parse("src/a.rs s_1::t_1 10-5\n---\n{\"schema_version\":\"authorship/3.0.0\"}")
                .is_none()
        );
    }

    #[test]
    fn merges_overlapping_intervals_without_double_counting() {
        let note = "\
src/a.rs s_1::t_1 1-5
s_1::t_2 3-8
---
{\"schema_version\": \"authorship/3.0.0\"}";
        let parsed = GitAiNoteAdapter.parse(note).expect("parse overlapping ranges");
        assert_eq!(parsed.get("src/a.rs"), Some(&LineAttribution { ai_lines: 8, human_lines: 0 }));
    }

    #[test]
    fn ai_takes_precedence_over_overlapping_human_ranges() {
        let note = "\
src/a.rs s_1::t_1 3-6
h_alice 1-8
---
{\"schema_version\": \"authorship/3.0.0\", \"humans\": {\"h_alice\": {}}}";
        let ranges = GitAiNoteAdapter.parse_ranges(note).expect("parse overlapping ai and human");
        let entry = ranges.get("src/a.rs").expect("src/a.rs entry");
        assert_eq!(entry.ai_ranges, vec![(3, 6)]);
        assert_eq!(entry.human_ranges, vec![(1, 2), (7, 8)]);

        let counts = GitAiNoteAdapter.parse(note).expect("parse counts");
        assert_eq!(counts.get("src/a.rs"), Some(&LineAttribution { ai_lines: 4, human_lines: 4 }));
    }

    #[test]
    fn interval_helpers_handle_boundaries_and_max_u64() {
        assert_eq!(merge_intervals(vec![(5, 8), (1, 3), (4, 4), (9, 2)]), vec![(1, 8)]);
        assert_eq!(
            subtract_intervals(&[(1, 10), (15, 20)], &[(0, 2), (5, 7), (10, 16), (19, u64::MAX)]),
            vec![(3, 4), (8, 9), (17, 18)]
        );
        assert_eq!(
            subtract_intervals(&[(1, u64::MAX)], &[(1, u64::MAX)]),
            Vec::<(u64, u64)>::new()
        );
        assert_eq!(count_intersection(&[(1, 5), (10, 15)], &[(4, 11), (15, 20)]), 5);
        assert_eq!(count_intersection(&[(1, 5)], &[(6, 10)]), 0);
        assert_eq!(count_intersection(&[(1, 5)], &[(0, 0)]), 0);
        assert_eq!(count_intervals(&[(1, 3), (9, 2), (5, 5)]), 4);
    }
}
