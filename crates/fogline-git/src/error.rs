//! Error types for `fogline-git`.

use thiserror::Error;

/// Errors produced while inspecting a Git repository or parsing attribution metadata.
#[derive(Debug, Error)]
pub enum GitError {
    /// Failed to open the repository at the given path.
    #[error("failed to open git repository: {0}")]
    Open(String),

    /// Failed to resolve the requested revision or reference.
    #[error("failed to resolve revision `{rev}`: {detail}")]
    RevParse {
        /// Requested revision spec (for example `HEAD` or `main`).
        rev: String,
        /// Underlying failure message.
        detail: String,
    },

    /// Failed while walking repository commit history or reading objects.
    #[error("git traversal failed: {0}")]
    Traversal(String),
}
