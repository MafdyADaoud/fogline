//! Error types for code hosting platform adapters.

use thiserror::Error;

/// Errors returned by [`crate::CodePlatform`] implementations and helpers.
#[derive(Debug, Error)]
pub enum PlatformError {
    /// Repository owner/name identifier was malformed.
    #[error("invalid repository reference `{0}` (expected `owner/name`)")]
    InvalidRepoRef(String),
    /// A repository-relative path escaped the workspace or was invalid.
    #[error("invalid repository path `{0}`")]
    InvalidPath(String),
    /// A required environment variable was missing or empty.
    #[error("missing required environment variable `{0}`")]
    MissingEnv(&'static str),
    /// Local filesystem I/O failure.
    #[error("filesystem error: {0}")]
    Io(#[from] std::io::Error),
    /// Local `git` invocation failed.
    #[error("git command failed: {0}")]
    GitCommand(String),
    /// Remote platform API returned a non-success HTTP status.
    #[error("platform API HTTP {status}: {body}")]
    HttpStatus {
        /// HTTP status code returned by the platform.
        status: u16,
        /// Response body (truncated/untrusted text for diagnostics).
        body: String,
    },
    /// Network or HTTP transport error.
    #[error("transport error: {0}")]
    Transport(String),
    /// Payload or response deserialization failure.
    #[error("serialization error: {0}")]
    Serialization(String),
    /// The GitHub App private key could not be read or used to sign.
    #[error("invalid GitHub App private key: {0}")]
    AppPrivateKey(String),
    /// Webhook HMAC signature was missing, malformed, or did not verify.
    #[error("invalid webhook signature")]
    WebhookSignature,
    /// Action mode blocked an HTTP request outside the configured API origin.
    #[error("action mode blocked outbound request to `{url}`: {reason}")]
    EgressBlocked {
        /// Target URL that was blocked.
        url: String,
        /// Reason the egress check rejected the request.
        reason: String,
    },
}
