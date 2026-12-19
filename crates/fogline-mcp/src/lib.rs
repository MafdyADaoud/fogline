//! # fogline-mcp
//!
//! Model Context Protocol server for Fogline (`P3-06`, `P4-02`), built on [`rmcp`]. It speaks every
//! revision `rmcp` knows, up to `2026-07-28`; clients that `initialize` get `2025-11-25` or the
//! older revision they asked for.
//!
//! Exposes the 5 v1 read tools (`who_understands`, `module_brief`, `coverage_risk`,
//! `my_learning_path`, `search_knowledge`), the 3 v2 tools (`teach_back`, `record_decision`,
//! `team_health`), resources (`fogline://module/{id}`, `fogline://policy/resolved?path=...`), and
//! prompts (`review-with-fogline`, `onboard-me`) over newline-delimited stdio (for Claude Code and
//! local agents) and Streamable HTTP with `HS256` OAuth bearer JWT verification and RFC 9728
//! protected-resource metadata.
//!
//! All individual data passes through `fogline-store`'s visibility checks (`visible_scores`,
//! `search_visible_knowledge`, and `visible_member_display_names`).

pub mod auth;
pub mod error;
pub mod http;
pub mod protocol;
pub mod server;
mod teach_back;
pub mod tools;

pub use fogline_core as core;

pub use auth::{
    AuthError, DEFAULT_REQUIRED_SCOPE, DEFAULT_WRITE_SCOPE, JwtAudience, OAuthClaims, OAuthConfig,
    protected_resource_metadata, sign_hs256_jwt, verify_bearer_jwt,
};
pub use error::McpError;
pub use http::{HttpServerState, serve_http};
pub use protocol::{INITIALIZE_PROTOCOL_VERSION, PROTOCOL_VERSION};
pub use server::{FoglineMcp, serve_stdio};
pub use tools::{McpServerState, parse_paths_from_diff};
