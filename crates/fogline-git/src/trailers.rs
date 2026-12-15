//! Commit trailer parsing for AI co-authorship attribution.

const TRAILER_PREFIX: &str = "co-authored-by:";

const AI_AGENT_PATTERNS: &[&str] = &[
    "claude",
    "anthropic.com",
    "copilot",
    "cursor",
    "codex",
    "openai.com",
    "gemini",
    "devin",
    "cognition.ai",
    "aider",
    "windsurf",
    "codeium",
    "amazon q",
    "tabnine",
    "cody@sourcegraph",
];

/// Inspect a commit message for a `Co-authored-by` trailer naming an AI coding agent.
///
/// Returns the trimmed trailer value (for example `"Claude <noreply@anthropic.com>"`) when an
/// AI agent trailer is present, or `None` when no AI trailer is found. Human co-authors are
/// ignored.
#[must_use]
pub fn parse_ai_coauthor(message: &str) -> Option<String> {
    for raw_line in message.lines() {
        let trimmed = raw_line.trim();
        let Some(prefix) = trimmed.get(..TRAILER_PREFIX.len()) else {
            continue;
        };
        if !prefix.eq_ignore_ascii_case(TRAILER_PREFIX) {
            continue;
        }
        let value = trimmed[TRAILER_PREFIX.len()..].trim();
        if value.is_empty() {
            continue;
        }
        let lower = value.to_ascii_lowercase();
        if AI_AGENT_PATTERNS.iter().any(|pat| lower.contains(pat)) {
            return Some(value.to_string());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::parse_ai_coauthor;

    #[test]
    fn detects_known_ai_trailers_case_insensitively() {
        let msg = "feat: add parser\n\nco-authored-by: Claude <noreply@anthropic.com>\n";
        assert_eq!(parse_ai_coauthor(msg).as_deref(), Some("Claude <noreply@anthropic.com>"));

        let copilot = "fix: edge case\n\nCo-authored-by: GitHub Copilot <copilot@github.com>";
        assert_eq!(
            parse_ai_coauthor(copilot).as_deref(),
            Some("GitHub Copilot <copilot@github.com>")
        );

        let cursor = "refactor: clean up\n\nCo-authored-by: Cursor Agent <agent@cursor.com>";
        assert_eq!(parse_ai_coauthor(cursor).as_deref(), Some("Cursor Agent <agent@cursor.com>"));
    }

    #[test]
    fn ignores_human_coauthors_and_empty_trailers() {
        let human = "feat: pair programming\n\nCo-authored-by: Bob <bob@example.com>";
        assert_eq!(parse_ai_coauthor(human), None);

        let empty = "feat: empty\n\nCo-authored-by:   ";
        assert_eq!(parse_ai_coauthor(empty), None);
    }
}
