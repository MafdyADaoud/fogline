//! Error types for `fogline-store`.

use thiserror::Error;

/// Errors produced by `fogline-store` database operations and serialization.
#[derive(Debug, Error)]
pub enum StoreError {
    /// Underlying `sqlx` database or migration failure.
    #[error("database error: {0}")]
    Database(#[from] sqlx::Error),

    /// Migration runner failure.
    #[error("migration error: {0}")]
    Migration(#[from] sqlx::migrate::MigrateError),

    /// JSON serialization or deserialization failure for structured columns.
    #[error("json serialization error: {0}")]
    Json(#[from] serde_json::Error),

    /// Invalid enum or stored value encountered while reading rows.
    #[error("invalid stored value for `{field}`: {value}")]
    InvalidValue {
        /// Column or field name.
        field: &'static str,
        /// Unexpected value.
        value: String,
    },

    /// Encryption, key derivation, or decryption failure for sensitive columns.
    #[error("encryption error: {0}")]
    Crypto(String),
}
