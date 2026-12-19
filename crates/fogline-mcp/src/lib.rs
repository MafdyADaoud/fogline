//! # fogline-mcp
//!
//! Model Context Protocol (`2025-03-26`) server for Fogline (`P3-06`).
//!
//! Exposes the 5 v1 read tools (`who_understands`, `module_brief`, `coverage_risk`,
//! `my_learning_path`, `search_knowledge`), resources (`fogline://module/{id}`,
//! `fogline://policy/resolved?path=...`), and prompts (`review-with-fogline`, `onboard-me`) over
//! line-delimited stdio (for Claude Code and local agents) and Streamable HTTP with `HS256` OAuth
//! bearer JWT verification and RFC 9728 protected-resource metadata.
//!
//! All individual data passes through `fogline-store`'s visibility checks (`visible_scores`,
//! `search_visible_knowledge`, and `visible_member_display_names`).

pub mod auth;
pub mod error;
pub mod http;
pub mod protocol;
pub mod server;
pub mod tools;

pub use fogline_core as core;

pub use auth::{
    AuthError, DEFAULT_REQUIRED_SCOPE, JwtAudience, OAuthClaims, OAuthConfig,
    protected_resource_metadata, sign_hs256_jwt, verify_bearer_jwt,
};
pub use error::McpError;
pub use http::{HttpServerState, serve_http};
pub use protocol::PROTOCOL_VERSION;
pub use server::{handle_jsonrpc_value, serve_stdio};
pub use tools::{McpServerState, parse_paths_from_diff};
