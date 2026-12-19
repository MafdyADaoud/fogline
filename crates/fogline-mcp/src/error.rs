//! Error types for `fogline-mcp`.

use thiserror::Error;

/// Errors produced by the Fogline MCP server, transports, and OAuth verifier.
#[derive(Debug, Error)]
pub enum McpError {
    /// Underlying `fogline-store` persistence or encryption error.
    #[error("store error: {0}")]
    Store(#[from] fogline_store::StoreError),

    /// JSON serialization or deserialization error.
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),

    /// I/O error on stdio or TCP sockets.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    /// Authentication or token signing configuration error.
    #[error("auth error: {0}")]
    Auth(String),

    /// MCP transport or lifecycle failure reported by `rmcp`.
    #[error("transport error: {0}")]
    Transport(String),

    /// Invalid server configuration or argument.
    #[error("config error: {0}")]
    Config(String),
}
