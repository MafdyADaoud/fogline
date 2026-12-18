//! Error types for the Fogline LLM layer.

use thiserror::Error;

/// Errors returned by [`crate::LlmProvider`], [`crate::BudgetGuard`], [`crate::LlmService`], and
/// eval runners.
#[derive(Debug, Error)]
pub enum LlmError {
    /// Required API key was missing or empty when constructing a hosted provider.
    #[error("missing LLM API key")]
    MissingApiKey,
    /// Monthly USD budget would be exceeded and no affordable fallback model is available.
    #[error(
        "monthly LLM budget exceeded: estimated ${estimated_usd:.4}, remaining ${remaining_usd:.4}"
    )]
    BudgetExceeded {
        /// Estimated USD cost of the skipped request.
        estimated_usd: f64,
        /// Remaining monthly USD budget before the request.
        remaining_usd: f64,
    },
    /// Provider HTTP API returned a non-2xx status code.
    #[error("provider HTTP {status}: {body}")]
    HttpStatus {
        /// HTTP status code returned by the provider.
        status: u16,
        /// Bounded response snippet for diagnostics.
        body: String,
    },
    /// Transport or network failure.
    #[error("transport error: {0}")]
    Transport(String),
    /// Provider response was not valid JSON for the expected schema.
    #[error("invalid JSON from LLM: {0}")]
    InvalidJson(String),
    /// Deserialized JSON violated semantic or range invariants.
    #[error("schema validation failed: {0}")]
    SchemaValidation(String),
    /// Evaluation suite failed minimum size, validity, or regression threshold.
    #[error("eval suite error: {0}")]
    InvalidEvalSuite(String),
}
