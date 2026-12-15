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

/// Pluggable parser for Git notes storing line-level authorship provenance.
pub trait NoteAdapter {
    /// Short stable identifier for this adapter (used in diagnostics and metadata).
    fn name(&self) -> &'static str;

    /// Parse a raw note body into per-file attribution counts.
    ///
    /// Returns `None` if the note is not in a format recognized by this adapter.
    fn parse(&self, note_body: &str) -> Option<BTreeMap<String, LineAttribution>>;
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
                (
                    file,
                    LineAttribution {
                        ai_lines: count_merged_lines(intervals.ai),
                        human_lines: count_merged_lines(intervals.human),
                    },
                )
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

fn count_merged_lines(mut intervals: Vec<(u64, u64)>) -> u64 {
    if intervals.is_empty() {
        return 0;
    }
    intervals.sort_unstable();
    let mut total = 0_u64;
    let mut cur_start = intervals[0].0;
    let mut cur_end = intervals[0].1;

    for (start, end) in intervals.into_iter().skip(1) {
        if start <= cur_end.saturating_add(1) {
            cur_end = cur_end.max(end);
        } else {
            total += cur_end - cur_start + 1;
            cur_start = start;
            cur_end = end;
        }
    }
    total + (cur_end - cur_start + 1)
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
}
