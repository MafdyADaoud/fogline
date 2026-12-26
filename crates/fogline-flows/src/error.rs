//! Error type shared by every flow.

use std::error::Error as StdError;
use std::fmt::Write as _;

use fogline_git::GitError;
use fogline_llm::LlmError;
use fogline_parse::ParseError;
use fogline_platforms::PlatformError;
use fogline_store::StoreError;
use thiserror::Error;

use crate::policy::PolicyFileError;

/// Errors returned by the briefing, gate and self-check flows.
#[derive(Debug, Error)]
pub enum FlowError {
    /// Code platform request failed.
    #[error(transparent)]
    Platform(#[from] PlatformError),
    /// LLM call, budget check or response validation failed.
    #[error(transparent)]
    Llm(#[from] LlmError),
    /// Database read or write failed.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// Source module detection failed.
    #[error(transparent)]
    Parse(#[from] ParseError),
    /// Git history could not be read.
    #[error(transparent)]
    Git(#[from] GitError),
    /// JSON encoding or decoding failed.
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    /// `.fogline.yml` is not a valid policy.
    #[error(transparent)]
    Policy(#[from] PolicyFileError),
    /// The caller's ticket lookup failed.
    #[error(transparent)]
    Ticket(Box<dyn StdError + Send + Sync>),
    /// Key derivation, signing or random generation failed.
    #[error("{0}")]
    Crypto(&'static str),
    /// Another flow error, with a note on what was being attempted.
    #[error("{context}")]
    Context {
        /// What the flow was doing.
        context: String,
        /// The error that stopped it.
        source: Box<FlowError>,
    },
}

/// Adds a note on what was being attempted to any error a [`FlowError`] can hold.
pub(crate) trait ResultExt<T> {
    fn context(self, context: &str) -> Result<T, FlowError>;
    fn with_context(self, context: impl FnOnce() -> String) -> Result<T, FlowError>;
}

impl<T, E: Into<FlowError>> ResultExt<T> for Result<T, E> {
    fn context(self, context: &str) -> Result<T, FlowError> {
        self.with_context(|| context.to_string())
    }

    fn with_context(self, context: impl FnOnce() -> String) -> Result<T, FlowError> {
        self.map_err(|e| FlowError::Context { context: context(), source: Box::new(e.into()) })
    }
}

/// `err` and everything that caused it on one line, separated by `: `.
pub(crate) fn error_chain(err: &dyn StdError) -> String {
    let mut out = err.to_string();
    let mut source = err.source();
    while let Some(cause) = source {
        let _ = write!(out, ": {cause}");
        source = cause.source();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chain_lists_the_context_before_the_cause() {
        let failed: Result<(), LlmError> = Err(LlmError::MissingApiKey);
        let err = failed.context("failed to generate PR briefing").expect_err("error");
        assert_eq!(error_chain(&err), "failed to generate PR briefing: missing LLM API key");
    }
}
