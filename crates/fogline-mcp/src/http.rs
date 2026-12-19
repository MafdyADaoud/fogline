//! Streamable HTTP transport with OAuth bearer JWT authentication and RFC 9728 metadata
//! for MCP `2025-03-26` (`P3-06`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ring::rand::{SecureRandom, SystemRandom};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{RwLock, oneshot};
use tokio::time::timeout;

use crate::auth::{AuthError, OAuthConfig, protected_resource_metadata, verify_bearer_jwt};
use crate::error::McpError;
use crate::protocol::{ERR_PARSE, JsonRpcResponse};
use crate::server::handle_jsonrpc_value;
use crate::tools::McpServerState;

const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_BODY_BYTES: usize = 256 * 1024;
const REQUEST_READ_TIMEOUT: Duration = Duration::from_secs(10);
const SESSION_HEADER: &str = "mcp-session-id";

/// Shared state for the Streamable HTTP MCP server.
#[derive(Debug)]
pub struct HttpServerState {
    /// Core MCP state (`store`, `repo_id`, `policy`, `knowledge_key`).
    pub mcp: McpServerState,
    /// OAuth bearer JWT verification and RFC 9728 metadata config.
    pub oauth: OAuthConfig,
    sessions: RwLock<BTreeSet<String>>,
}

impl HttpServerState {
    /// Construct HTTP server state after validating `oauth`.
    ///
    /// # Errors
    ///
    /// Returns [`McpError::Config`] if `oauth` is missing a signing secret or scope.
    pub fn new(mcp: McpServerState, oauth: OAuthConfig) -> Result<Self, McpError> {
        oauth.validate()?;
        Ok(Self { mcp, oauth, sessions: RwLock::new(BTreeSet::new()) })
    }

    async fn create_session(&self) -> Result<String, McpError> {
        // Session IDs must be unguessable (MCP spec), so draw them from the OS CSPRNG.
        let mut bytes = [0_u8; 16];
        SystemRandom::new()
            .fill(&mut bytes)
            .map_err(|_| McpError::Config("failed to draw random session id".into()))?;
        let id = hex::encode(bytes);
        self.sessions.write().await.insert(id.clone());
        Ok(id)
    }

    async fn has_session(&self, id: &str) -> bool {
        self.sessions.read().await.contains(id)
    }

    async fn remove_session(&self, id: &str) -> bool {
        self.sessions.write().await.remove(id)
    }
}

/// Serve MCP Streamable HTTP on `listener` until `shutdown` fires.
///
/// Endpoints:
/// - `GET /.well-known/oauth-protected-resource` — RFC 9728 metadata (public).
/// - `POST /mcp` — OAuth-protected JSON-RPC 2.0 endpoint (`application/json` or SSE).
/// - `DELETE /mcp` — OAuth-protected session termination.
///
/// # Errors
///
/// Returns [`McpError::Io`] if accepting connections fails fatally.
pub async fn serve_http(
    listener: TcpListener,
    state: Arc<HttpServerState>,
    mut shutdown: oneshot::Receiver<()>,
) -> Result<(), McpError> {
    loop {
        tokio::select! {
            _ = &mut shutdown => return Ok(()),
            accepted = listener.accept() => {
                let (mut stream, _) = accepted?;
                let state = Arc::clone(&state);
                tokio::spawn(async move {
                    handle_connection(&mut stream, &state).await;
                });
            }
        }
    }
}

struct ParsedHttpRequest {
    method: String,
    path: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

async fn handle_connection(stream: &mut TcpStream, state: &HttpServerState) {
    let Ok(Ok(parsed)) = timeout(REQUEST_READ_TIMEOUT, read_http_request(stream)).await else {
        let _ = write_json(stream, 400, "Bad Request", &[], br#"{"error":"bad request"}"#).await;
        return;
    };
    let Some(req) = parsed else {
        let _ = write_json(
            stream,
            413,
            "Payload Too Large",
            &[],
            br#"{"error":"request exceeded size limit"}"#,
        )
        .await;
        return;
    };

    // DNS-rebinding defence required by the MCP Streamable HTTP spec: a browser request from a
    // foreign page carries its own `Origin`, so refuse anything that isn't this server's.
    if let Some(origin) = req.headers.get("origin")
        && !origin_allowed(origin, &state.oauth.resource_url)
    {
        let _ =
            write_json(stream, 403, "Forbidden", &[], br#"{"error":"origin not allowed"}"#).await;
        return;
    }

    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/.well-known/oauth-protected-resource") => {
            let body = serde_json::to_vec(&protected_resource_metadata(&state.oauth))
                .unwrap_or_else(|_| b"{}".to_vec());
            let _ = write_json(stream, 200, "OK", &[], &body).await;
        }
        ("POST", "/mcp") => handle_mcp_post(stream, state, &req).await,
        ("DELETE", "/mcp") => handle_mcp_delete(stream, state, &req).await,
        (_, "/mcp") => {
            let headers = [("Allow", "POST, DELETE")];
            let _ = write_json(
                stream,
                405,
                "Method Not Allowed",
                &headers,
                br#"{"error":"method not allowed"}"#,
            )
            .await;
        }
        _ => {
            let _ = write_json(stream, 404, "Not Found", &[], br#"{"error":"not found"}"#).await;
        }
    }
}

async fn authenticate_request(
    stream: &mut TcpStream,
    state: &HttpServerState,
    req: &ParsedHttpRequest,
) -> Option<fogline_store::ViewerContext> {
    let auth_header = req.headers.get("authorization").map_or("", String::as_str);
    let metadata_url = metadata_url_for(&state.oauth);
    let Some(token) =
        auth_header.strip_prefix("Bearer ").or_else(|| auth_header.strip_prefix("bearer "))
    else {
        let chal = format!(r#"Bearer realm="fogline-mcp", resource_metadata="{metadata_url}""#);
        let headers = [("WWW-Authenticate", chal.as_str())];
        let _ = write_json(
            stream,
            401,
            "Unauthorized",
            &headers,
            br#"{"error":"missing bearer token"}"#,
        )
        .await;
        return None;
    };

    let now_secs = current_unix_secs();
    match verify_bearer_jwt(token, &state.oauth, now_secs) {
        Ok((_claims, viewer)) => Some(viewer),
        Err(AuthError::Unauthorized(msg)) => {
            let chal = format!(
                r#"Bearer realm="fogline-mcp", error="invalid_token", resource_metadata="{metadata_url}""#
            );
            let headers = [("WWW-Authenticate", chal.as_str())];
            let body = format!(r#"{{"error":"{msg}"}}"#);
            let _ = write_json(stream, 401, "Unauthorized", &headers, body.as_bytes()).await;
            None
        }
        Err(AuthError::Forbidden(msg)) => {
            let chal = format!(
                r#"Bearer realm="fogline-mcp", error="insufficient_scope", scope="{}""#,
                state.oauth.required_scope
            );
            let headers = [("WWW-Authenticate", chal.as_str())];
            let body = format!(r#"{{"error":"{msg}"}}"#);
            let _ = write_json(stream, 403, "Forbidden", &headers, body.as_bytes()).await;
            None
        }
    }
}

async fn handle_mcp_post(stream: &mut TcpStream, state: &HttpServerState, req: &ParsedHttpRequest) {
    let Some(viewer) = authenticate_request(stream, state, req).await else {
        return;
    };

    let incoming_session = req.headers.get(SESSION_HEADER).cloned().filter(|s| !s.is_empty());
    if let Some(ref sid) = incoming_session
        && !state.has_session(sid).await
    {
        let _ =
            write_json(stream, 404, "Not Found", &[], br#"{"error":"unknown session id"}"#).await;
        return;
    }

    let (response_val, saw_init) = match serde_json::from_slice::<Value>(&req.body) {
        Ok(payload) => handle_jsonrpc_value(&state.mcp, &viewer, payload).await,
        Err(e) => {
            let err = JsonRpcResponse::err(Value::Null, ERR_PARSE, format!("parse error: {e}"));
            (serde_json::to_value(err).ok(), false)
        }
    };

    let session_id = match (incoming_session, saw_init) {
        (Some(sid), _) => Some(sid),
        (None, true) => {
            let Ok(sid) = state.create_session().await else {
                let _ = write_json(
                    stream,
                    500,
                    "Internal Server Error",
                    &[],
                    br#"{"error":"could not create session"}"#,
                )
                .await;
                return;
            };
            Some(sid)
        }
        (None, false) => None,
    };

    let mut extra_headers: Vec<(&str, String)> = Vec::new();
    if let Some(ref sid) = session_id {
        extra_headers.push(("Mcp-Session-Id", sid.clone()));
    }
    let header_refs: Vec<(&str, &str)> =
        extra_headers.iter().map(|(k, v)| (*k, v.as_str())).collect();

    let Some(resp) = response_val else {
        let _ = write_empty(stream, 202, "Accepted", &header_refs).await;
        return;
    };

    let body = serde_json::to_vec(&resp).unwrap_or_else(|_| b"{}".to_vec());
    let wants_sse = req
        .headers
        .get("accept")
        .is_some_and(|a| a.to_ascii_lowercase().contains("text/event-stream"));
    if wants_sse {
        let _ = write_sse(stream, &header_refs, &body).await;
    } else {
        let _ = write_json(stream, 200, "OK", &header_refs, &body).await;
    }
}

async fn handle_mcp_delete(
    stream: &mut TcpStream,
    state: &HttpServerState,
    req: &ParsedHttpRequest,
) {
    if authenticate_request(stream, state, req).await.is_none() {
        return;
    }
    let Some(sid) = req.headers.get(SESSION_HEADER).filter(|s| !s.is_empty()) else {
        let _ = write_json(
            stream,
            400,
            "Bad Request",
            &[],
            br#"{"error":"missing Mcp-Session-Id header"}"#,
        )
        .await;
        return;
    };
    if state.remove_session(sid).await {
        let _ = write_empty(stream, 204, "No Content", &[]).await;
    } else {
        let _ =
            write_json(stream, 404, "Not Found", &[], br#"{"error":"unknown session id"}"#).await;
    }
}

/// Accept an `Origin` equal to the resource URL's origin, or any loopback origin when the server
/// itself is served on loopback (`localhost`, `127.0.0.1`, `[::1]`).
pub(crate) fn origin_allowed(origin: &str, resource_url: &str) -> bool {
    let Ok(resource) = url::Url::parse(resource_url) else {
        return false;
    };
    let Ok(candidate) = url::Url::parse(origin.trim()) else {
        return false;
    };
    if candidate.origin() == resource.origin() {
        return true;
    }
    let is_loopback = |u: &url::Url| match u.host() {
        Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    };
    is_loopback(&resource) && is_loopback(&candidate)
}

fn metadata_url_for(oauth: &OAuthConfig) -> String {
    if let Ok(mut parsed) = url::Url::parse(&oauth.resource_url) {
        parsed.set_path("/.well-known/oauth-protected-resource");
        parsed.set_query(None);
        parsed.set_fragment(None);
        return parsed.to_string();
    }
    "/.well-known/oauth-protected-resource".to_string()
}

fn current_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0_i64, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

async fn read_http_request(stream: &mut TcpStream) -> std::io::Result<Option<ParsedHttpRequest>> {
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0_u8; 2048];
    let header_end = loop {
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        if buf.len() >= MAX_HEADER_BYTES {
            return Ok(None);
        }
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "eof"));
        }
        buf.extend_from_slice(&chunk[..n]);
    };

    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = head.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut req_parts = request_line.split_whitespace();
    let (Some(method), Some(target), Some(_version)) =
        (req_parts.next(), req_parts.next(), req_parts.next())
    else {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "bad request line"));
    };
    let path = target.split_once('?').map_or(target, |(p, _)| p).to_string();

    let mut headers = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let content_length: usize =
        headers.get("content-length").and_then(|v| v.parse().ok()).unwrap_or(0);
    if content_length > MAX_BODY_BYTES {
        return Ok(None);
    }

    let mut body = buf[header_end + 4..].to_vec();
    while body.len() < content_length {
        let remaining = content_length - body.len();
        let to_read = remaining.min(chunk.len());
        let n = stream.read(&mut chunk[..to_read]).await?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_length);

    Ok(Some(ParsedHttpRequest { method: method.to_string(), path, headers, body }))
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

async fn write_json(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    extra: &[(&str, &str)],
    body: &[u8],
) -> std::io::Result<()> {
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Connection: close\r\n",
        body.len()
    );
    for (k, v) in extra {
        head.push_str(k);
        head.push_str(": ");
        head.push_str(v);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.flush().await
}

async fn write_sse(
    stream: &mut TcpStream,
    extra: &[(&str, &str)],
    json_body: &[u8],
) -> std::io::Result<()> {
    let mut payload = Vec::with_capacity(json_body.len() + 24);
    payload.extend_from_slice(b"event: message\ndata: ");
    payload.extend_from_slice(json_body);
    payload.extend_from_slice(b"\n\n");

    let mut head = format!(
        "HTTP/1.1 200 OK\r\n\
         Content-Type: text/event-stream\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Connection: close\r\n",
        payload.len()
    );
    for (k, v) in extra {
        head.push_str(k);
        head.push_str(": ");
        head.push_str(v);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(&payload).await?;
    stream.flush().await
}

async fn write_empty(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    extra: &[(&str, &str)],
) -> std::io::Result<()> {
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Length: 0\r\n\
         Cache-Control: no-store\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Connection: close\r\n"
    );
    for (k, v) in extra {
        head.push_str(k);
        head.push_str(": ");
        head.push_str(v);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).await?;
    stream.flush().await
}

#[cfg(test)]
mod tests {
    use super::origin_allowed;

    #[test]
    fn origin_check_accepts_own_and_loopback_origins_only() {
        let local = "http://127.0.0.1:8787/mcp";
        assert!(origin_allowed("http://127.0.0.1:8787", local));
        assert!(origin_allowed("http://localhost:3000", local));
        assert!(origin_allowed("http://[::1]:9000", local));
        assert!(!origin_allowed("https://evil.example", local));
        assert!(!origin_allowed("null", local));

        let hosted = "https://mcp.example.com/mcp";
        assert!(origin_allowed("https://mcp.example.com", hosted));
        assert!(!origin_allowed("http://localhost:3000", hosted));
        assert!(!origin_allowed("https://mcp.example.com.evil.example", hosted));
    }
}
