//! Commit trailer parsing for AI co-authorship attribution.
//!
//! A `Co-authored-by` value is treated as an AI agent only on strong evidence: an email at a
//! domain used for AI agents, or an agent name appearing as a whole word. Plain substring matching
//! is deliberately avoided because it misattributes people: "Claude Martin", "Devin Lee" or
//! "Haider Ali" (which contains "aider") are human co-authors, not agents.

const TRAILER_PREFIX: &str = "co-authored-by:";

/// Email domains that only AI coding agents commit from. Subdomains match too.
const AI_EMAIL_DOMAINS: &[&str] = &[
    "anthropic.com",
    "cursor.com",
    "openai.com",
    "cognition.ai",
    "aider.chat",
    "codeium.com",
    "windsurf.com",
    "sourcegraph.com",
    "tabnine.com",
];

/// Agent names matched as whole words (or whole-word phrases) in the trailer's name part.
///
/// Common human first names that are also agent names (Claude, Devin) are intentionally absent;
/// those agents are recognised by their email domain instead.
const AI_NAME_PHRASES: &[&str] = &[
    "copilot",
    "codex",
    "cursor agent",
    "aider",
    "windsurf",
    "codeium",
    "tabnine",
    "gemini code assist",
    "amazon q",
    "cody",
    "devin ai integration",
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
        if !value.is_empty() && is_ai_agent(value) {
            return Some(value.to_string());
        }
    }
    None
}

/// Decide whether a `Name <email>` trailer value identifies an AI agent.
fn is_ai_agent(value: &str) -> bool {
    let (name, email) = split_name_email(value);
    email_is_ai(email) || name_is_ai(name)
}

fn split_name_email(value: &str) -> (&str, Option<&str>) {
    match (value.find('<'), value.rfind('>')) {
        (Some(open), Some(close)) if open < close => {
            (value[..open].trim(), Some(value[open + 1..close].trim()))
        }
        _ => (value, None),
    }
}

fn email_is_ai(email: Option<&str>) -> bool {
    let Some(domain) = email.and_then(|e| e.rsplit_once('@')).map(|(_, d)| d) else {
        return false;
    };
    let domain = domain.to_ascii_lowercase();
    AI_EMAIL_DOMAINS
        .iter()
        .any(|d| domain == *d || domain.strip_suffix(d).is_some_and(|rest| rest.ends_with('.')))
}

fn name_is_ai(name: &str) -> bool {
    let words: Vec<String> = name
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(str::to_lowercase)
        .collect();
    let padded = format!(" {} ", words.join(" "));
    AI_NAME_PHRASES.iter().any(|phrase| padded.contains(&format!(" {phrase} ")))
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

        let aider = "fix: x\n\nCo-authored-by: aider (gpt-4o) <noreply@aider.chat>";
        assert!(parse_ai_coauthor(aider).is_some());

        let copilot_bot =
            "feat: y\n\nCo-authored-by: Copilot <198982749+Copilot@users.noreply.github.com>";
        assert!(parse_ai_coauthor(copilot_bot).is_some());
    }

    #[test]
    fn ignores_human_coauthors_and_empty_trailers() {
        let human = "feat: pair programming\n\nCo-authored-by: Bob <bob@example.com>";
        assert_eq!(parse_ai_coauthor(human), None);

        let empty = "feat: empty\n\nCo-authored-by:   ";
        assert_eq!(parse_ai_coauthor(empty), None);
    }

    #[test]
    fn people_whose_names_contain_agent_names_are_not_agents() {
        for human in [
            "Claude Martin <claude.martin@example.com>",
            "Devin Lee <devin@example.com>",
            "Haider Ali <haider@example.org>",
            "Jane Codexter <jane@example.com>",
            "Sam <sam@notanthropic.com>",
        ] {
            let msg = format!("feat: z\n\nCo-authored-by: {human}");
            assert_eq!(parse_ai_coauthor(&msg), None, "{human} wrongly treated as an AI agent");
        }
    }
}
