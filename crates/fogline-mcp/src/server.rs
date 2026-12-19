//! JSON-RPC 2.0 dispatcher and stdio transport for MCP `2025-03-26` (`P3-06`).

use fogline_store::ViewerContext;
use serde_json::{Value, json};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt};

use crate::error::McpError;
use crate::protocol::{
    ERR_INTERNAL, ERR_INVALID_PARAMS, ERR_INVALID_REQUEST, ERR_METHOD_NOT_FOUND, ERR_PARSE,
    JsonRpcRequest, JsonRpcResponse, initialize_result, prompts_list_result, resources_list_result,
    tools_list_result,
};
use crate::tools::McpServerState;

/// Dispatch a single JSON-RPC 2.0 request object or batch array.
///
/// Returns `Ok(None)` for pure notifications (no response required).
/// The second tuple element is `true` when the payload included an `initialize` request.
pub async fn handle_jsonrpc_value(
    state: &McpServerState,
    viewer: &ViewerContext,
    payload: Value,
) -> (Option<Value>, bool) {
    match payload {
        Value::Array(items) => {
            if items.is_empty() {
                let err = JsonRpcResponse::err(Value::Null, ERR_INVALID_REQUEST, "empty batch");
                return (serde_json::to_value(err).ok(), false);
            }
            let mut responses = Vec::new();
            let mut saw_init = false;
            for item in items {
                let (resp, is_init) = dispatch_single(state, viewer, item).await;
                saw_init |= is_init;
                if let Some(r) = resp {
                    responses.push(r);
                }
            }
            if responses.is_empty() {
                (None, saw_init)
            } else {
                (Some(Value::Array(responses)), saw_init)
            }
        }
        other => dispatch_single(state, viewer, other).await,
    }
}

async fn dispatch_single(
    state: &McpServerState,
    viewer: &ViewerContext,
    value: Value,
) -> (Option<Value>, bool) {
    let req: JsonRpcRequest = match serde_json::from_value(value) {
        Ok(r) => r,
        Err(e) => {
            let err = JsonRpcResponse::err(
                Value::Null,
                ERR_INVALID_REQUEST,
                format!("invalid JSON-RPC request: {e}"),
            );
            return (serde_json::to_value(err).ok(), false);
        }
    };
    if req.jsonrpc != "2.0" {
        let id = req.id.unwrap_or(Value::Null);
        let err = JsonRpcResponse::err(id, ERR_INVALID_REQUEST, "jsonrpc version must be \"2.0\"");
        return (serde_json::to_value(err).ok(), false);
    }

    let is_init = req.method == "initialize";
    // Notifications have no `id` and receive no response.
    let Some(id) = req.id else {
        return (None, false);
    };

    let params = req.params.unwrap_or_else(|| json!({}));
    let response = match req.method.as_str() {
        "initialize" => JsonRpcResponse::ok(id, initialize_result()),
        "ping" => JsonRpcResponse::ok(id, json!({})),
        "tools/list" => JsonRpcResponse::ok(id, tools_list_result()),
        "tools/call" => handle_tool_call(state, viewer, id, &params).await,
        "resources/list" => JsonRpcResponse::ok(id, resources_list_result()),
        "resources/read" => handle_resource_read(state, viewer, id, &params).await,
        "prompts/list" => JsonRpcResponse::ok(id, prompts_list_result()),
        "prompts/get" => handle_prompt_get(state, id, &params),
        method => {
            JsonRpcResponse::err(id, ERR_METHOD_NOT_FOUND, format!("method not found: `{method}`"))
        }
    };
    (serde_json::to_value(response).ok(), is_init)
}

async fn handle_tool_call(
    state: &McpServerState,
    viewer: &ViewerContext,
    id: Value,
    params: &Value,
) -> JsonRpcResponse {
    let Some(name) = params.get("name").and_then(Value::as_str) else {
        return JsonRpcResponse::err(id, ERR_INVALID_PARAMS, "missing string param `name`");
    };
    let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
    if !args.is_object() {
        return JsonRpcResponse::err(id, ERR_INVALID_PARAMS, "`arguments` must be an object");
    }
    match state.call_tool(viewer, name, &args).await {
        Ok(result) => JsonRpcResponse::ok(id, result),
        Err(err) => JsonRpcResponse::err(id, ERR_INTERNAL, err.to_string()),
    }
}

async fn handle_resource_read(
    state: &McpServerState,
    viewer: &ViewerContext,
    id: Value,
    params: &Value,
) -> JsonRpcResponse {
    let Some(uri) = params.get("uri").and_then(Value::as_str) else {
        return JsonRpcResponse::err(id, ERR_INVALID_PARAMS, "missing string param `uri`");
    };
    match state.read_resource(viewer, uri).await {
        Ok(Some(res)) => JsonRpcResponse::ok(id, res),
        Ok(None) => {
            JsonRpcResponse::err(id, ERR_INVALID_PARAMS, format!("unknown resource `{uri}`"))
        }
        Err(err) => JsonRpcResponse::err(id, ERR_INTERNAL, err.to_string()),
    }
}

fn handle_prompt_get(state: &McpServerState, id: Value, params: &Value) -> JsonRpcResponse {
    let Some(name) = params.get("name").and_then(Value::as_str) else {
        return JsonRpcResponse::err(id, ERR_INVALID_PARAMS, "missing string param `name`");
    };
    let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
    match state.get_prompt(name, &args) {
        Some(res) => JsonRpcResponse::ok(id, res),
        None => JsonRpcResponse::err(id, ERR_INVALID_PARAMS, format!("unknown prompt `{name}`")),
    }
}

/// Serve line-delimited JSON-RPC 2.0 MCP messages over stdio (compatible with Claude Code).
///
/// # Errors
///
/// Returns [`McpError::Io`] or [`McpError::Json`] if reading or writing fails.
pub async fn serve_stdio<R, W>(
    state: &McpServerState,
    viewer: &ViewerContext,
    mut reader: R,
    mut writer: W,
) -> Result<(), McpError>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut line = String::new();
    loop {
        line.clear();
        let read = reader.read_line(&mut line).await?;
        if read == 0 {
            return Ok(());
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let response = match serde_json::from_str::<Value>(trimmed) {
            Ok(payload) => handle_jsonrpc_value(state, viewer, payload).await.0,
            Err(e) => {
                let err = JsonRpcResponse::err(Value::Null, ERR_PARSE, format!("parse error: {e}"));
                serde_json::to_value(err).ok()
            }
        };
        if let Some(resp) = response {
            let encoded = serde_json::to_string(&resp)?;
            writer.write_all(encoded.as_bytes()).await?;
            writer.write_all(b"\n").await?;
            writer.flush().await?;
        }
    }
}
