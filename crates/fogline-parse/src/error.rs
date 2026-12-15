//! Error types for `fogline-parse`.

use std::path::PathBuf;

use thiserror::Error;

/// Errors produced while walking or parsing a repository's source files.
#[derive(Debug, Error)]
pub enum ParseError {
    /// Failed to read a file or directory on disk.
    #[error("I/O error at `{path}`: {detail}")]
    Io {
        /// Path that caused the failure.
        path: PathBuf,
        /// Underlying error description.
        detail: String,
    },

    /// Failed to configure the `tree-sitter` parser for a language.
    #[error("failed to initialize parser for {language}: {detail}")]
    LanguageInit {
        /// Language name.
        language: &'static str,
        /// Underlying error description.
        detail: String,
    },

    /// `tree-sitter` returned no syntax tree for a source file.
    #[error("failed to parse `{path}` as {language}")]
    ParseFailed {
        /// Repository-relative file path.
        path: String,
        /// Language name.
        language: &'static str,
    },
}
