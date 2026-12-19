//! Streamable HTTP transport with OAuth bearer JWT authentication and RFC 9728 metadata
//! (`P3-06`).
//!
//! `rmcp`'s [`StreamableHttpService`] speaks the protocol: legacy sessions (`Mcp-Session-Id`) for
//! clients that `initialize`, and stateless requests for `2026-07-28` clients. In front of it sits
//! Fogline's gate, which:
//! - rejects a foreign browser `Origin` on every route (DNS-rebinding defence),
//! - serves `GET /.well-known/oauth-protected-resource` (RFC 9728),
//! - verifies the bearer JWT on every `/mcp` request and answers `401`/`403` with the
//!   `WWW-Authenticate` challenges MCP clients use to discover the authorization server,
//! - binds each session to the token subject that created it, and
//! - attaches the verified viewer to the request, the only place the handler reads it from.

use std::collections::HashMap;
use std::convert::Infallible;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::{HeaderValue, Method, Request, Response, StatusCode, header};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use rmcp::transport::streamable_http_server::session::SessionManager;
use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
use rmcp::transport::streamable_http_server::{StreamableHttpServerConfig, StreamableHttpService};
use tokio::net::TcpListener;
use tokio::sync::{Mutex, oneshot};
use tokio_util::sync::CancellationToken;

use crate::auth::{
    AuthError, DEFAULT_WRITE_SCOPE, OAuthConfig, protected_resource_metadata, verify_bearer_jwt,
};
use crate::error::McpError;
use crate::server::{AuthenticatedViewer, FoglineMcp};
use crate::tools::McpServerState;

const MAX_BODY_BYTES: usize = 256 * 1024;
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);
const SESSION_HEADER: &str = "mcp-session-id";
const METADATA_PATH: &str = "/.well-known/oauth-protected-resource";
const MCP_PATH: &str = "/mcp";
/// Prune the session-owner map of sessions `rmcp` has expired once it grows past this size.
const SESSION_OWNER_PRUNE_AT: usize = 1024;

type HttpBody = BoxBody<Bytes, Infallible>;
type McpService = StreamableHttpService<FoglineMcp, LocalSessionManager>;

/// Shared state for the Streamable HTTP MCP server.
#[derive(Debug)]
pub struct HttpServerState {
    /// Core MCP state (`store`, `repo_id`, `policy`, `knowledge_key`).
    pub mcp: McpServerState,
    /// OAuth bearer JWT verification and RFC 9728 metadata config.
    pub oauth: OAuthConfig,
    /// Session ID -> token subject (`sub`) that created it.
    session_owners: Mutex<HashMap<String, String>>,
}

impl HttpServerState {
    /// Construct HTTP server state after validating `oauth`.
    ///
    /// # Errors
    ///
    /// Returns [`McpError::Config`] if `oauth` is missing a signing secret or scope.
    pub fn new(mcp: McpServerState, oauth: OAuthConfig) -> Result<Self, McpError> {
        oauth.validate()?;
        Ok(Self { mcp, oauth, session_owners: Mutex::new(HashMap::new()) })
    }
}

struct Gate {
    state: Arc<HttpServerState>,
    sessions: Arc<LocalSessionManager>,
    service: McpService,
}

/// Serve MCP Streamable HTTP on `listener` until `shutdown` fires.
///
/// Endpoints:
/// - `GET /.well-known/oauth-protected-resource`: RFC 9728 metadata (public).
/// - `POST /mcp`, `GET /mcp`, `DELETE /mcp`: OAuth-protected MCP Streamable HTTP endpoint.
///
/// # Errors
///
/// Returns [`McpError::Io`] if accepting connections fails fatally, or [`McpError::Config`] if
/// the resource URL in the OAuth config is not an absolute URL.
pub async fn serve_http(
    listener: TcpListener,
    state: Arc<HttpServerState>,
    mut shutdown: oneshot::Receiver<()>,
) -> Result<(), McpError> {
    let cancel = CancellationToken::new();
    let config = StreamableHttpServerConfig::default()
        .with_allowed_hosts(allowed_hosts(&state.oauth.resource_url)?)
        .with_json_response(true)
        .with_max_request_body_bytes(MAX_BODY_BYTES)
        .with_cancellation_token(cancel.clone());
    let sessions = Arc::new(LocalSessionManager::default());
    let mcp = Arc::new(state.mcp.clone());
    let service = StreamableHttpService::new(
        move || Ok(FoglineMcp::for_http(Arc::clone(&mcp))),
        Arc::clone(&sessions),
        config,
    );
    let gate = Arc::new(Gate { state, sessions, service });

    let result = loop {
        tokio::select! {
            _ = &mut shutdown => break Ok(()),
            accepted = listener.accept() => {
                let (stream, _) = match accepted {
                    Ok(conn) => conn,
                    Err(e) => break Err(McpError::Io(e)),
                };
                let gate = Arc::clone(&gate);
                tokio::spawn(async move {
                    let svc = service_fn(move |req| {
                        let gate = Arc::clone(&gate);
                        async move { Ok::<_, Infallible>(gate.route(req).await) }
                    });
                    let _ = http1::Builder::new()
                        .timer(TokioTimer::new())
                        .header_read_timeout(HEADER_READ_TIMEOUT)
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        }
    };
    cancel.cancel();
    result
}

impl Gate {
    async fn route(&self, mut req: Request<Incoming>) -> Response<HttpBody> {
        // DNS-rebinding defence required by the MCP Streamable HTTP spec: a browser request from a
        // foreign page carries its own `Origin`, so refuse anything that isn't this server's.
        if let Some(origin) = req.headers().get(header::ORIGIN) {
            let allowed =
                origin.to_str().is_ok_and(|o| origin_allowed(o, &self.state.oauth.resource_url));
            if !allowed {
                return json_response(
                    StatusCode::FORBIDDEN,
                    &[],
                    r#"{"error":"origin not allowed"}"#,
                );
            }
        }

        match req.uri().path() {
            METADATA_PATH if req.method() == Method::GET => {
                let body = serde_json::to_string(&protected_resource_metadata(&self.state.oauth))
                    .unwrap_or_else(|_| "{}".to_string());
                json_response(StatusCode::OK, &[], body)
            }
            MCP_PATH => {
                let (sub, viewer, can_write) = match self.authenticate(&req) {
                    Ok(ok) => ok,
                    Err(resp) => return resp,
                };
                let incoming_session = req
                    .headers()
                    .get(SESSION_HEADER)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string);
                if let Some(sid) = &incoming_session
                    && self.state.session_owners.lock().await.get(sid) != Some(&sub)
                {
                    // Unknown, expired or someone else's: indistinguishable to the caller.
                    return json_response(
                        StatusCode::NOT_FOUND,
                        &[],
                        r#"{"error":"unknown session id"}"#,
                    );
                }
                let is_delete = req.method() == Method::DELETE;
                req.extensions_mut().insert(AuthenticatedViewer { viewer, can_write });

                let resp = self.service.handle(req).await;

                if incoming_session.is_none()
                    && let Some(new_sid) = resp.headers().get(SESSION_HEADER)
                    && let Ok(new_sid) = new_sid.to_str()
                {
                    self.record_session_owner(new_sid.to_string(), sub).await;
                } else if is_delete
                    && resp.status().is_success()
                    && let Some(sid) = incoming_session
                {
                    self.state.session_owners.lock().await.remove(&sid);
                }
                resp
            }
            _ => json_response(StatusCode::NOT_FOUND, &[], r#"{"error":"not found"}"#),
        }
    }

    async fn record_session_owner(&self, sid: String, sub: String) {
        let mut owners = self.state.session_owners.lock().await;
        if owners.len() >= SESSION_OWNER_PRUNE_AT {
            let mut live = HashMap::with_capacity(owners.len());
            for (id, owner) in owners.drain() {
                if self.sessions.has_session(&id.as_str().into()).await.unwrap_or(false) {
                    live.insert(id, owner);
                }
            }
            *owners = live;
        }
        owners.insert(sid, sub);
    }

    fn authenticate(
        &self,
        req: &Request<Incoming>,
    ) -> Result<(String, fogline_store::ViewerContext, bool), Response<HttpBody>> {
        let oauth = &self.state.oauth;
        let metadata_url = metadata_url_for(oauth);
        let auth_header =
            req.headers().get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).unwrap_or("");
        let Some(token) =
            auth_header.strip_prefix("Bearer ").or_else(|| auth_header.strip_prefix("bearer "))
        else {
            let chal = format!(r#"Bearer realm="fogline-mcp", resource_metadata="{metadata_url}""#);
            return Err(json_response(
                StatusCode::UNAUTHORIZED,
                &[(header::WWW_AUTHENTICATE, chal)],
                r#"{"error":"missing bearer token"}"#,
            ));
        };
        match verify_bearer_jwt(token, oauth, current_unix_secs()) {
            Ok((claims, viewer)) => {
                let can_write = claims.has_scope(DEFAULT_WRITE_SCOPE);
                Ok((claims.sub, viewer, can_write))
            }
            Err(AuthError::Unauthorized(msg)) => {
                let chal = format!(
                    r#"Bearer realm="fogline-mcp", error="invalid_token", resource_metadata="{metadata_url}""#
                );
                Err(json_response(
                    StatusCode::UNAUTHORIZED,
                    &[(header::WWW_AUTHENTICATE, chal)],
                    serde_json::json!({ "error": msg }).to_string(),
                ))
            }
            Err(AuthError::Forbidden(msg)) => {
                let chal = format!(
                    r#"Bearer realm="fogline-mcp", error="insufficient_scope", scope="{}""#,
                    oauth.required_scope
                );
                Err(json_response(
                    StatusCode::FORBIDDEN,
                    &[(header::WWW_AUTHENTICATE, chal)],
                    serde_json::json!({ "error": msg }).to_string(),
                ))
            }
        }
    }
}

fn json_response(
    status: StatusCode,
    extra: &[(header::HeaderName, String)],
    body: impl Into<String>,
) -> Response<HttpBody> {
    let mut resp = Response::new(Full::new(Bytes::from(body.into())).boxed());
    *resp.status_mut() = status;
    let headers = resp.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    for (name, value) in extra {
        if let Ok(value) = HeaderValue::from_str(value) {
            headers.insert(name.clone(), value);
        }
    }
    resp
}

/// `Host` values `rmcp` accepts: the resource URL's authority, plus the loopback names when the
/// server itself is served on loopback.
fn allowed_hosts(resource_url: &str) -> Result<Vec<String>, McpError> {
    let parsed = url::Url::parse(resource_url).map_err(|e| {
        McpError::Config(format!("invalid OAuth resource URL `{resource_url}`: {e}"))
    })?;
    let host = parsed
        .host_str()
        .ok_or_else(|| {
            McpError::Config(format!("OAuth resource URL `{resource_url}` has no host"))
        })?
        .to_string();
    let mut hosts = vec![match parsed.port() {
        Some(port) => format!("{host}:{port}"),
        None => host,
    }];
    if is_loopback(&parsed) {
        hosts.extend(["localhost", "127.0.0.1", "[::1]"].map(str::to_string));
    }
    Ok(hosts)
}

fn is_loopback(u: &url::Url) -> bool {
    match u.host() {
        Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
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
    is_loopback(&resource) && is_loopback(&candidate)
}

fn metadata_url_for(oauth: &OAuthConfig) -> String {
    if let Ok(mut parsed) = url::Url::parse(&oauth.resource_url) {
        parsed.set_path(METADATA_PATH);
        parsed.set_query(None);
        parsed.set_fragment(None);
        return parsed.to_string();
    }
    METADATA_PATH.to_string()
}

fn current_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0_i64, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

#[cfg(test)]
mod tests {
    use super::{allowed_hosts, origin_allowed};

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

    #[test]
    fn allowed_hosts_add_loopback_names_only_for_a_loopback_resource() {
        assert_eq!(
            allowed_hosts("http://127.0.0.1:8787/mcp").expect("local"),
            vec!["127.0.0.1:8787", "localhost", "127.0.0.1", "[::1]"]
        );
        assert_eq!(
            allowed_hosts("https://mcp.example.com/mcp").expect("hosted"),
            vec!["mcp.example.com"]
        );
        assert!(allowed_hosts("not a url").is_err());
    }
}
