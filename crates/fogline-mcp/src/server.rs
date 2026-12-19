//! The Fogline MCP handler on top of [`rmcp`], and the stdio transport (`P3-06`).
//!
//! [`FoglineMcp`] implements [`rmcp::ServerHandler`] by delegating to [`McpServerState`]. The
//! viewer every tool sees is fixed at startup for stdio, and taken from the verified OAuth bearer
//! token of each HTTP request otherwise. Nothing in a request body can choose the viewer.

use std::future::{Future, ready};
use std::sync::Arc;

use fogline_store::ViewerContext;
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, GetPromptRequestParams,
    GetPromptResponse, GetPromptResult, Implementation, ListPromptsResult,
    ListResourceTemplatesResult, ListResourcesResult, ListToolsResult, PaginatedRequestParams,
    ProtocolVersion, ReadResourceRequestParams, ReadResourceResponse, ReadResourceResult,
    ServerCapabilities, ServerConfig,
};
use rmcp::service::{RequestContext, ServerInitializeError};
use rmcp::{ErrorData, RoleServer, ServerHandler, ServiceExt};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::error::McpError;
use crate::protocol::{prompts_list_result, resources_list_result, tools_list_result};
use crate::tools::McpServerState;

/// The viewer proven by a verified OAuth bearer token, attached to an HTTP request by the
/// transport. The type is private to this crate, so only the auth gate in `http.rs` can attach it.
#[derive(Debug, Clone)]
pub(crate) struct AuthenticatedViewer(pub(crate) ViewerContext);

/// Fogline's MCP server handler.
#[derive(Debug, Clone)]
pub struct FoglineMcp {
    state: Arc<McpServerState>,
    fixed_viewer: Option<Arc<ViewerContext>>,
}

impl FoglineMcp {
    /// A handler whose every request runs as `viewer` (stdio: one local user per process).
    #[must_use]
    pub fn for_viewer(state: Arc<McpServerState>, viewer: ViewerContext) -> Self {
        Self { state, fixed_viewer: Some(Arc::new(viewer)) }
    }

    /// A handler that takes the viewer from each authenticated HTTP request and refuses requests
    /// that carry none.
    pub(crate) fn for_http(state: Arc<McpServerState>) -> Self {
        Self { state, fixed_viewer: None }
    }

    fn viewer(&self, ctx: &RequestContext<RoleServer>) -> Result<ViewerContext, ErrorData> {
        if let Some(viewer) = &self.fixed_viewer {
            return Ok(viewer.as_ref().clone());
        }
        ctx.extensions
            .get::<http::request::Parts>()
            .and_then(|parts| parts.extensions.get::<AuthenticatedViewer>())
            .map(|auth| auth.0.clone())
            .ok_or_else(|| ErrorData::invalid_request("request is not authenticated", None))
    }
}

fn from_manifest<T: DeserializeOwned>(value: Value) -> Result<T, ErrorData> {
    serde_json::from_value(value)
        .map_err(|e| ErrorData::internal_error(format!("invalid manifest: {e}"), None))
}

fn internal(err: &McpError) -> ErrorData {
    ErrorData::internal_error(err.to_string(), None)
}

impl ServerHandler for FoglineMcp {
    fn get_info(&self) -> ServerConfig {
        let capabilities = ServerCapabilities::builder()
            .enable_tools()
            .enable_resources()
            .enable_prompts()
            .build();
        let mut server_info = Implementation::default();
        "fogline-mcp".clone_into(&mut server_info.name);
        env!("CARGO_PKG_VERSION").clone_into(&mut server_info.version);
        ServerConfig::new(capabilities)
            .with_server_info(server_info)
            .with_protocol_version(ProtocolVersion::LATEST_WITH_INITIALIZE)
    }

    fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _ctx: RequestContext<RoleServer>,
    ) -> impl Future<Output = Result<ListToolsResult, ErrorData>> + Send + '_ {
        ready(from_manifest(tools_list_result()))
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let viewer = self.viewer(&ctx)?;
        let args = Value::Object(request.arguments.unwrap_or_default());
        let result =
            self.state.call_tool(&viewer, &request.name, &args).await.map_err(|e| internal(&e))?;
        Ok(from_manifest::<CallToolResult>(result)?.into())
    }

    fn list_resources(
        &self,
        _request: Option<PaginatedRequestParams>,
        _ctx: RequestContext<RoleServer>,
    ) -> impl Future<Output = Result<ListResourcesResult, ErrorData>> + Send + '_ {
        let manifest = resources_list_result();
        ready(from_manifest(json!({ "resources": manifest["resources"] })))
    }

    fn list_resource_templates(
        &self,
        _request: Option<PaginatedRequestParams>,
        _ctx: RequestContext<RoleServer>,
    ) -> impl Future<Output = Result<ListResourceTemplatesResult, ErrorData>> + Send + '_ {
        let manifest = resources_list_result();
        ready(from_manifest(json!({ "resourceTemplates": manifest["resourceTemplates"] })))
    }

    async fn read_resource(
        &self,
        request: ReadResourceRequestParams,
        ctx: RequestContext<RoleServer>,
    ) -> Result<ReadResourceResponse, ErrorData> {
        let viewer = self.viewer(&ctx)?;
        match self.state.read_resource(&viewer, &request.uri).await {
            Ok(Some(result)) => Ok(from_manifest::<ReadResourceResult>(result)?.into()),
            Ok(None) => Err(ErrorData::resource_not_found(
                format!("unknown resource `{}`", request.uri),
                None,
            )),
            Err(e) => Err(internal(&e)),
        }
    }

    fn list_prompts(
        &self,
        _request: Option<PaginatedRequestParams>,
        _ctx: RequestContext<RoleServer>,
    ) -> impl Future<Output = Result<ListPromptsResult, ErrorData>> + Send + '_ {
        ready(from_manifest(prompts_list_result()))
    }

    fn get_prompt(
        &self,
        request: GetPromptRequestParams,
        _ctx: RequestContext<RoleServer>,
    ) -> impl Future<Output = Result<GetPromptResponse, ErrorData>> + Send + '_ {
        let args = Value::Object(request.arguments.unwrap_or_default());
        let result = match self.state.get_prompt(&request.name, &args) {
            Some(result) => from_manifest::<GetPromptResult>(result).map(Into::into),
            None => {
                Err(ErrorData::invalid_params(format!("unknown prompt `{}`", request.name), None))
            }
        };
        ready(result)
    }
}

/// Serve MCP over newline-delimited stdio (Claude Code and other local agents) until the client
/// closes `reader`. Every request runs as `viewer`.
///
/// # Errors
///
/// Returns [`McpError::Transport`] if the transport fails or the first request is neither
/// `initialize` nor a request carrying `2026-07-28` metadata.
pub async fn serve_stdio<R, W>(
    state: &McpServerState,
    viewer: &ViewerContext,
    reader: R,
    writer: W,
) -> Result<(), McpError>
where
    R: AsyncRead + Send + Unpin + 'static,
    W: AsyncWrite + Send + Unpin + 'static,
{
    let handler = FoglineMcp::for_viewer(Arc::new(state.clone()), viewer.clone());
    let running = match handler.serve((reader, writer)).await {
        Ok(running) => running,
        // The client went away before sending a request: nothing to serve.
        Err(ServerInitializeError::ConnectionClosed(_)) => return Ok(()),
        Err(e) => return Err(McpError::Transport(e.to_string())),
    };
    running.waiting().await.map_err(|e| McpError::Transport(e.to_string()))?;
    Ok(())
}
