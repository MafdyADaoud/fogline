//! MCP `2025-03-26` JSON-RPC 2.0 wire types and static tool/resource/prompt manifests.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// Supported Model Context Protocol revision.
pub const PROTOCOL_VERSION: &str = "2025-03-26";

/// JSON-RPC 2.0 parse error code.
pub const ERR_PARSE: i64 = -32700;
/// JSON-RPC 2.0 invalid request code.
pub const ERR_INVALID_REQUEST: i64 = -32600;
/// JSON-RPC 2.0 method not found code.
pub const ERR_METHOD_NOT_FOUND: i64 = -32601;
/// JSON-RPC 2.0 invalid params code.
pub const ERR_INVALID_PARAMS: i64 = -32602;
/// JSON-RPC 2.0 internal error code.
pub const ERR_INTERNAL: i64 = -32603;

/// Incoming JSON-RPC 2.0 request or notification.
#[derive(Debug, Clone, Deserialize)]
pub struct JsonRpcRequest {
    /// Must equal `"2.0"`.
    pub jsonrpc: String,
    /// Present for requests, omitted for notifications.
    #[serde(default)]
    pub id: Option<Value>,
    /// Method name (for example `"initialize"`, `"tools/list"`, `"tools/call"`).
    pub method: String,
    /// Optional structured parameters.
    #[serde(default)]
    pub params: Option<Value>,
}

/// Outgoing JSON-RPC 2.0 error object.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcError {
    /// Numeric error code.
    pub code: i64,
    /// Concise error message.
    pub message: String,
    /// Optional structured error details.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

/// Outgoing JSON-RPC 2.0 response envelope.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcResponse {
    /// Always `"2.0"`.
    pub jsonrpc: String,
    /// Echoed request ID (`Value::Null` when request parsing failed).
    pub id: Value,
    /// Success payload (mutually exclusive with `error`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    /// Error payload (mutually exclusive with `result`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
}

impl JsonRpcResponse {
    /// Construct a success JSON-RPC response.
    #[must_use]
    pub fn ok(id: Value, result: Value) -> Self {
        Self { jsonrpc: "2.0".to_string(), id, result: Some(result), error: None }
    }

    /// Construct an error JSON-RPC response.
    #[must_use]
    pub fn err(id: Value, code: i64, message: impl Into<String>) -> Self {
        Self {
            jsonrpc: "2.0".to_string(),
            id,
            result: None,
            error: Some(JsonRpcError { code, message: message.into(), data: None }),
        }
    }
}

/// Server metadata and capabilities returned by `initialize`.
#[must_use]
pub fn initialize_result() -> Value {
    json!({
        "protocolVersion": PROTOCOL_VERSION,
        "capabilities": {
            "tools": { "listChanged": false },
            "resources": { "subscribe": false, "listChanged": false },
            "prompts": { "listChanged": false },
        },
        "serverInfo": {
            "name": "fogline-mcp",
            "version": env!("CARGO_PKG_VERSION"),
        },
    })
}

/// Static MCP `tools/list` manifest for v1 read-only tools.
#[must_use]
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
