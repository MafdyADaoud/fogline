//! MCP protocol versions and the static tool, resource and prompt manifests.
//!
//! The JSON-RPC framing, lifecycle and version negotiation come from [`rmcp`]; this module only
//! holds Fogline's own manifests so that `tools.rs` stays transport-independent.

use serde_json::{Value, json};

/// Newest Model Context Protocol revision this server speaks (`2026-07-28`, no `initialize`
/// handshake; each request carries its version in `_meta`).
pub const PROTOCOL_VERSION: &str = "2026-07-28";

/// Newest revision that still uses the `initialize` handshake (`2025-11-25`). Clients that
/// initialize with an older revision this server supports get that revision back; anything else
/// is answered with this one.
pub const INITIALIZE_PROTOCOL_VERSION: &str = "2025-11-25";

/// Static MCP `tools/list` manifest for Fogline v1 and v2 tools.
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn tools_list_result() -> Value {
    json!({
        "tools": [
            {
                "name": "who_understands",
                "description": "Return up to 5 visible experts with confidence bands (high/medium) for a module or file path. Hidden experts appear only as an anonymous count with a request_intro action.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": { "type": "string", "description": "Repository-relative file or directory path." },
                        "module": { "type": "string", "description": "Module ID or root path." }
                    },
                    "additionalProperties": false
                }
            },
            {
                "name": "module_brief",
                "description": "Return a concise brief for a module: language, lines, fan-in, criticality, expert count, key symbols, visibility-filtered knowledge entries, and visibility-filtered owners.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": { "type": "string", "description": "Repository-relative file or directory path." },
                        "module": { "type": "string", "description": "Module ID or root path." }
                    },
                    "additionalProperties": false
                }
            },
            {
                "name": "coverage_risk",
                "description": "Evaluate criticality, expert count, comprehension debt, coverage risk flag, and visibility-filtered suggested reviewers for a list of paths or a unified diff.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "paths": {
                            "type": "array",
                            "items": { "type": "string" },
                            "description": "Repository-relative file paths."
                        },
                        "diff": { "type": "string", "description": "Unified diff text (treated strictly as untrusted data; only filenames are parsed)." }
                    },
                    "additionalProperties": false
                }
            },
            {
                "name": "my_learning_path",
                "description": "Return the authenticated caller's own ranked modules to learn next (prioritizing critical uncovered modules) and why. Never returns another member's data.",
                "inputSchema": {
                    "type": "object",
                    "properties": {},
                    "additionalProperties": false
                }
            },
            {
                "name": "search_knowledge",
                "description": "Search recorded decisions, explain-backs, and review answers filtered strictly by per-entry visibility, policy visibility, and owner consent.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "query": { "type": "string", "description": "Case-insensitive search query." },
                        "path": { "type": "string", "description": "Optional repository-relative file or module path filter." },
                        "module": { "type": "string", "description": "Optional module ID or root path filter." }
                    },
                    "required": ["query"],
                    "additionalProperties": false
                }
            },
            {
                "name": "teach_back",
                "description": "Generate a concise walkthrough and 1-2 comprehension check questions for an agent session or diff (treated strictly as untrusted data). Uses interactive MCP elicitation when supported, otherwise returns questions for inline `answers` submission. When answered, grades and records a private `teach_back` signal for the authenticated viewer only. Requires `mcp:write` scope over HTTP.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "session_id": { "type": "string", "description": "Optional agent session identifier used for idempotent signal recording." },
                        "diff": { "type": "string", "description": "Unified diff text (treated strictly as untrusted data)." },
                        "transcript": { "type": "string", "description": "Optional summarized session transcript (treated strictly as untrusted data)." },
                        "path": { "type": "string", "description": "Optional repository-relative file or module path." },
                        "module": { "type": "string", "description": "Optional module ID or root path." },
                        "answers": {
                            "type": "array",
                            "items": { "type": "string" },
                            "description": "Optional inline answers to the comprehension check questions (two-step / non-elicitation fallback)."
                        }
                    },
                    "additionalProperties": false
                }
            },
            {
                "name": "record_decision",
                "description": "Encrypt and store a design decision knowledge entry under the authenticated viewer (private by default, capped by policy visibility), record a `recorded_decision` signal with replay deduplication, and recompute the viewer's module score. Requires `mcp:write` scope over HTTP.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": { "type": "string", "description": "Repository-relative file or module path." },
                        "module": { "type": "string", "description": "Optional module ID or root path alias." },
                        "text": { "type": "string", "description": "Decision prose explaining the 'why' behind a change." },
                        "visibility": {
                            "type": "string",
                            "enum": ["private", "lead", "team", "public"],
                            "description": "Optional visibility level (defaults to private; capped by resolved policy)."
                        },
                        "tags": {
                            "type": "array",
                            "items": { "type": "string" },
                            "description": "Optional metadata tags."
                        }
                    },
                    "required": ["text"],
                    "additionalProperties": false
                }
            },
            {
                "name": "team_health",
                "description": "Return team-level aggregate comprehension health metrics (coverage trend, modules that lost experts, modules below min_experts, top comprehension debt). Counts include only members who consented to `lead` visibility or wider. Zero individual names, emails, or scores. Leads and admins only.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "team": { "type": "string", "description": "Optional team label (leads are always scoped to their own team)." },
                        "period": { "type": "string", "description": "Lookback window such as `7d`, `30d`, or `90d` (default: `30d`)." }
                    },
                    "additionalProperties": false
                }
            }
        ]
    })
}

/// Static MCP `resources/list` manifest (dynamic module IDs are also exposed via template).
#[must_use]
pub fn resources_list_result() -> Value {
    json!({
        "resources": [
            {
                "uri": "fogline://policy/resolved?path=.",
                "name": "Resolved Fogline policy",
                "description": "Effective policy and per-key provenance for a path.",
                "mimeType": "application/json"
            }
        ],
        "resourceTemplates": [
            {
                "uriTemplate": "fogline://module/{id}",
                "name": "Module brief resource",
                "description": "Visibility-checked module brief JSON for a module ID or root path.",
                "mimeType": "application/json"
            },
            {
                "uriTemplate": "fogline://policy/resolved?path={path}",
                "name": "Resolved policy for path",
                "description": "Effective policy values and provenance for a repository-relative path.",
                "mimeType": "application/json"
            }
        ]
    })
}

/// Static MCP `prompts/list` manifest.
#[must_use]
pub fn prompts_list_result() -> Value {
    json!({
        "prompts": [
            {
                "name": "review-with-fogline",
                "description": "Review a pull request using Fogline coverage risk and visible module context.",
                "arguments": [
                    { "name": "paths", "description": "Comma-separated list of changed paths.", "required": false },
                    { "name": "pr", "description": "Optional pull request number or label.", "required": false }
                ]
            },
            {
                "name": "onboard-me",
                "description": "Build a first-week learning plan from your private learning path and visible module briefs.",
                "arguments": [
                    { "name": "focus", "description": "Optional area or module prefix to focus on.", "required": false }
                ]
            }
        ]
    })
}

/// Wrap structured JSON data as an MCP `tools/call` success result.
#[must_use]
pub fn tool_json_result(payload: &Value) -> Value {
    let text = serde_json::to_string_pretty(payload).unwrap_or_else(|_| "{}".to_string());
    json!({
        "content": [{ "type": "text", "text": text }],
        "structuredContent": payload,
        "isError": false,
    })
}

/// Wrap an error message as an MCP `tools/call` error result.
#[must_use]
pub fn tool_error_result(message: impl Into<String>) -> Value {
    json!({
        "content": [{ "type": "text", "text": message.into() }],
        "isError": true,
    })
}

#[cfg(test)]
mod tests {
    use rmcp::model::ProtocolVersion;

    use super::{INITIALIZE_PROTOCOL_VERSION, PROTOCOL_VERSION};

    #[test]
    fn advertised_versions_match_rmcp() {
        assert_eq!(PROTOCOL_VERSION, ProtocolVersion::LATEST.as_str());
        assert_eq!(INITIALIZE_PROTOCOL_VERSION, ProtocolVersion::LATEST_WITH_INITIALIZE.as_str());
    }
}
