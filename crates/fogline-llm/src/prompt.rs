//! Versioned prompt templates (`crates/fogline-llm/prompts/*.md`) and untrusted data framing.

use std::fmt::Write as _;

use crate::cache::sha256_hex;
use crate::{
    AnswerGradingInput, LlmFeature, ModuleBriefInput, PrBriefingInput, ReviewSubstanceInput,
    SelfCheckQuestionsInput, TeachBackInput, TriageInput,
};

const PROMPT_PR_BRIEFING: &str = include_str!("../prompts/pr_briefing.md");
const PROMPT_SELFCHECK_QUESTIONS: &str = include_str!("../prompts/selfcheck_questions.md");
const PROMPT_ANSWER_GRADING: &str = include_str!("../prompts/answer_grading.md");
const PROMPT_REVIEW_SUBSTANCE: &str = include_str!("../prompts/review_substance.md");
const PROMPT_MODULE_BRIEF: &str = include_str!("../prompts/module_brief.md");
const PROMPT_TEACH_BACK: &str = include_str!("../prompts/teach_back.md");
const PROMPT_TRIAGE: &str = include_str!("../prompts/triage.md");

/// Wrap untrusted diffs, comments, tickets, transcripts, or answers in delimited data blocks.
///
/// Escapes any embedded `<untrusted_data` / `</untrusted_data` sequences so untrusted text cannot
/// close the delimiter and inject system instructions.
#[must_use]
pub fn wrap_untrusted_data(label: &str, content: &str) -> String {
    let safe_label: String = label
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '_' || c == '-' { c } else { '_' })
        .collect();
    let escaped = escape_delimiter_tags(content);
    format!("<untrusted_data label=\"{safe_label}\">\n{escaped}\n</untrusted_data>")
}

fn escape_delimiter_tags(input: &str) -> String {
    let lower = input.to_ascii_lowercase();
    let needle = "untrusted_data";
    if !lower.contains(needle) {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len() + 16);
    let mut cursor = 0;
    while cursor < input.len() {
        let rest = &input[cursor..];
        let rest_lower = &lower[cursor..];
        if let Some(rel) = rest_lower.find('<') {
            out.push_str(&rest[..rel]);
            let after_lt = &rest_lower[rel..];
            if after_lt.starts_with("<untrusted_data") || after_lt.starts_with("</untrusted_data") {
                out.push_str("&lt;");
            } else {
                out.push('<');
            }
            cursor += rel + 1;
        } else {
            out.push_str(rest);
            break;
        }
    }
    out
}

/// Access embedded versioned prompts and build injection-safe user messages.
#[derive(Debug, Clone, Default)]
pub struct PromptRegistry;

impl PromptRegistry {
    /// Return the embedded Markdown system prompt for `feature`.
    #[must_use]
    pub const fn system_prompt(&self, feature: LlmFeature) -> &'static str {
        match feature {
            LlmFeature::PrBriefing => PROMPT_PR_BRIEFING,
            LlmFeature::SelfCheckQuestions => PROMPT_SELFCHECK_QUESTIONS,
            LlmFeature::AnswerGrading => PROMPT_ANSWER_GRADING,
            LlmFeature::ReviewSubstance => PROMPT_REVIEW_SUBSTANCE,
            LlmFeature::ModuleBrief => PROMPT_MODULE_BRIEF,
            LlmFeature::TeachBack => PROMPT_TEACH_BACK,
            LlmFeature::Triage => PROMPT_TRIAGE,
        }
    }

    /// Deterministic SHA-256 hex digest of the prompt template for cache invalidation.
    #[must_use]
    pub fn prompt_hash(&self, feature: LlmFeature) -> String {
        sha256_hex(self.system_prompt(feature).as_bytes())
    }

    /// Render the user message for [`LlmFeature::PrBriefing`].
    #[must_use]
    pub fn build_pr_briefing(&self, input: &PrBriefingInput) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "Touched modules: {}", input.touched_modules.join(", "));
        let _ = writeln!(out, "{}", wrap_untrusted_data("pr_title", &input.pr_title));
        if let Some(ticket) = &input.linked_ticket {
            let _ = writeln!(out, "{}", wrap_untrusted_data("linked_ticket", ticket));
        }
        if let Some(ticket) = &input.ticket {
            let _ = writeln!(out, "{}", wrap_untrusted_data("ticket", &ticket.render_untrusted()));
        }
        for (idx, entry) in input.knowledge_entries.iter().enumerate() {
            let _ = writeln!(out, "{}", wrap_untrusted_data(&format!("knowledge_{idx}"), entry));
        }
        let _ = writeln!(out, "{}", wrap_untrusted_data("diff", &input.diff));
        out
    }

    /// Render the user message for [`LlmFeature::SelfCheckQuestions`].
    #[must_use]
    pub fn build_selfcheck_questions(&self, input: &SelfCheckQuestionsInput) -> String {
        let types: Vec<String> = input
            .types
            .iter()
            .map(|t| serde_json::to_string(t).unwrap_or_default().trim_matches('"').to_string())
            .collect();
        let ticket_block = input
            .ticket
            .as_ref()
            .map(|t| format!("\n{}", wrap_untrusted_data("ticket", &t.render_untrusted())))
            .unwrap_or_default();
        format!(
            "Question count: {}\nAllowed types: {}\nLanguage: {}\n{}\n{}{}",
            input.count,
            types.join(", "),
            input.language,
            wrap_untrusted_data("module_context", &input.module_context),
            wrap_untrusted_data("diff", &input.diff),
            ticket_block,
        )
    }

    /// Render the user message for [`LlmFeature::AnswerGrading`].
    #[must_use]
    pub fn build_answer_grading(&self, input: &AnswerGradingInput) -> String {
        format!(
            "Language: {}\nQuestion: {}\nRubric: {}\nExpected key points:\n- {}\n{}",
            input.language,
            input.question,
            input.rubric,
            input.expected_key_points.join("\n- "),
            wrap_untrusted_data("developer_answer", &input.answer),
        )
    }

    /// Render the user message for [`LlmFeature::ReviewSubstance`].
    #[must_use]
    pub fn build_review_substance(&self, input: &ReviewSubstanceInput) -> String {
        format!(
            "{}\n{}",
            wrap_untrusted_data("review_comments", &input.review_comments),
            wrap_untrusted_data("diff", &input.diff),
        )
    }

    /// Render the user message for [`LlmFeature::ModuleBrief`].
    #[must_use]
    pub fn build_module_brief(&self, input: &ModuleBriefInput) -> String {
        let mut out = format!(
            "Module path: {}\nHistory summary: {}\n{}\n",
            input.module_path,
            input.history_summary,
            wrap_untrusted_data("code_summary", &input.code_summary),
        );
        for (idx, entry) in input.knowledge_entries.iter().enumerate() {
            let _ = writeln!(out, "{}", wrap_untrusted_data(&format!("knowledge_{idx}"), entry));
        }
        out
    }

    /// Render the user message for [`LlmFeature::TeachBack`].
    #[must_use]
    pub fn build_teach_back(&self, input: &TeachBackInput) -> String {
        format!(
            "Language: {}\n{}\n{}",
            input.language,
            wrap_untrusted_data("transcript_summary", &input.transcript_summary),
            wrap_untrusted_data("diff", &input.diff),
        )
    }

    /// Render the user message for [`LlmFeature::Triage`].
    #[must_use]
    pub fn build_triage(&self, input: &TriageInput) -> String {
        format!(
            "Changed lines: {}\nAI share: {:.2}\nChanged files: {}\n{}",
            input.changed_lines,
            input.ai_share,
            input.changed_files.join(", "),
            wrap_untrusted_data("pr_title", &input.title),
        )
    }
}
