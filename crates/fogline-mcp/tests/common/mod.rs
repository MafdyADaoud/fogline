//! Transport helpers shared by the MCP integration tests: run a stdio session to completion, and
//! speak Streamable HTTP (legacy sessions and `2026-07-28` stateless requests) with `reqwest`.

#![allow(dead_code)]

use std::collections::BTreeMap;
use std::io::Cursor;

use fogline_mcp::{McpServerState, PROTOCOL_VERSION, serve_stdio};
use fogline_store::ViewerContext;
use serde_json::{Value, json};
use tokio::io::AsyncReadExt;

/// `_meta` a `2026-07-28` request carries instead of an `initialize` handshake.
pub fn meta_2026() -> Value {
    json!({
        "io.modelcontextprotocol/protocolVersion": PROTOCOL_VERSION,
        "io.modelcontextprotocol/clientCapabilities": {},
    })
}

/// A `2026-07-28` `tools/call` request (no handshake needed).
pub fn tools_call_2026(id: u64, name: &str, arguments: &Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "tools/call",
        "params": { "name": name, "arguments": arguments, "_meta": meta_2026() }
    })
}

/// Feed `requests` to a stdio server running as `viewer`, close stdin, and return every response
/// keyed by its JSON-RPC `id`. Responses may be written in any order.
pub async fn run_stdio(
    state: &McpServerState,
    viewer: &ViewerContext,
    requests: &[Value],
) -> BTreeMap<u64, Value> {
    let mut input = String::new();
    for req in requests {
        input.push_str(&serde_json::to_string(req).expect("encode"));
        input.push('\n');
    }
    let (writer, mut reader) = tokio::io::duplex(1 << 16);
    let collector = tokio::spawn(async move {
        let mut out = String::new();
        reader.read_to_string(&mut out).await.expect("read stdout");
        out
    });
    serve_stdio(state, viewer, Cursor::new(input.into_bytes()), writer).await.expect("serve_stdio");
    let out = collector.await.expect("join collector");
    out.lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("valid JSON-RPC line"))
        .map(|msg| (msg["id"].as_u64().expect("response id"), msg))
        .collect()
}

/// One HTTP response, with the JSON-RPC message pulled out of a JSON or SSE body.
#[derive(Debug)]
pub struct HttpReply {
    pub status: u16,
    pub headers: reqwest::header::HeaderMap,
    pub body: String,
}

impl HttpReply {
    pub fn header(&self, name: &str) -> Option<String> {
        self.headers.get(name).and_then(|v| v.to_str().ok()).map(str::to_string)
    }

    pub fn content_type(&self) -> String {
        self.header("content-type").unwrap_or_default()
    }

    /// The JSON-RPC message in the body: the body itself for `application/json`, or the first
    /// SSE `data:` line holding a JSON-RPC object for `text/event-stream`.
    pub fn jsonrpc(&self) -> Value {
        if self.content_type().starts_with("text/event-stream") {
            self.body
                .lines()
                .filter_map(|line| line.strip_prefix("data:"))
                .filter_map(|data| serde_json::from_str::<Value>(data.trim()).ok())
                .find(|msg| msg.get("jsonrpc").is_some())
                .unwrap_or_else(|| panic!("no JSON-RPC message in SSE body: {}", self.body))
        } else {
            serde_json::from_str(&self.body)
                .unwrap_or_else(|e| panic!("bad JSON body ({e}): {}", self.body))
        }
    }
}

/// Send `body` to `url` with `headers` plus the `Accept` and `Content-Type` MCP requires.
pub async fn post(
    client: &reqwest::Client,
    url: &str,
    headers: &[(&str, &str)],
    body: &Value,
) -> HttpReply {
    let mut req = client
        .post(url)
        .header("Accept", "application/json, text/event-stream")
        .header("Content-Type", "application/json")
        .body(serde_json::to_string(body).expect("json body"));
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    reply(req).await
}

/// Send a prepared request and read the whole reply.
pub async fn reply(req: reqwest::RequestBuilder) -> HttpReply {
    let resp = req.send().await.expect("send");
    let status = resp.status().as_u16();
    let headers = resp.headers().clone();
    let body = resp.text().await.expect("body");
    HttpReply { status, headers, body }
}

/// Headers SEP-2243 requires on a `2026-07-28` `tools/call`.
pub fn headers_2026_tools_call(tool: &str) -> [(&'static str, String); 3] {
    [
        ("MCP-Protocol-Version", PROTOCOL_VERSION.to_string()),
        ("Mcp-Method", "tools/call".to_string()),
        ("Mcp-Name", tool.to_string()),
    ]
}
