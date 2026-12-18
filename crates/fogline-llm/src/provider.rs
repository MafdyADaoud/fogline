//! Async [`LlmProvider`] trait plus Anthropic and OpenAI-compatible HTTP adapters.

use std::future::Future;
use std::pin::Pin;

use fogline_core::policy::LlmProvider as LlmProviderKind;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::transport::{HttpMethod, HttpRequest, HttpResponse, HttpTransport, ReqwestTransport};
use crate::{LlmCompletionRequest, LlmCompletionResponse, LlmError};

/// Default Anthropic Messages API base URL.
pub const DEFAULT_ANTHROPIC_BASE_URL: &str = "https://api.anthropic.com";
/// Default OpenAI-compatible Chat Completions API base URL.
pub const DEFAULT_OPENAI_BASE_URL: &str = "https://api.openai.com/v1";
const ANTHROPIC_VERSION: &str = "2023-06-01";

/// Boxed future returned by [`LlmProvider::complete`].
pub type ProviderFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, LlmError>> + Send + 'a>>;

/// Provider-agnostic LLM completion trait implemented by Anthropic, OpenAI-compatible, and test
/// providers.
pub trait LlmProvider: Send + Sync {
    /// Configured provider kind matching [`fogline_core::policy::LlmProvider`].
    fn provider_kind(&self) -> LlmProviderKind;

    /// Execute one completion request returning raw text and token usage.
    fn complete(&self, req: LlmCompletionRequest) -> ProviderFuture<'_, LlmCompletionResponse>;
}

/// Configuration for [`AnthropicProvider`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnthropicConfig {
    /// API base URL (defaults to `https://api.anthropic.com`).
    pub base_url: String,
    /// Anthropic API key (`x-api-key`).
    pub api_key: String,
}

impl AnthropicConfig {
    /// Construct an [`AnthropicConfig`] for the default Anthropic endpoint.
    ///
    /// # Errors
    ///
    /// Returns [`LlmError::MissingApiKey`] if `api_key` is blank.
    pub fn new(api_key: impl Into<String>) -> Result<Self, LlmError> {
        let key = api_key.into();
        if key.trim().is_empty() {
            return Err(LlmError::MissingApiKey);
        }
        Ok(Self { base_url: DEFAULT_ANTHROPIC_BASE_URL.to_string(), api_key: key })
    }

    /// Override the Anthropic base URL (useful for gateways and mock servers).
    #[must_use]
    pub fn with_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = base_url.into();
        self
    }
}

/// Anthropic Messages API (`/v1/messages`) adapter.
#[derive(Debug, Clone)]
pub struct AnthropicProvider<T = ReqwestTransport> {
    config: AnthropicConfig,
    transport: T,
}

impl AnthropicProvider<ReqwestTransport> {
    /// Construct a production [`AnthropicProvider`] backed by [`ReqwestTransport`].
    ///
    /// # Errors
    ///
    /// Returns [`LlmError`] if HTTP client initialization fails.
    pub fn new(config: AnthropicConfig) -> Result<Self, LlmError> {
        Ok(Self { config, transport: ReqwestTransport::new()? })
    }
}

impl<T: HttpTransport> AnthropicProvider<T> {
    /// Construct an [`AnthropicProvider`] with a custom [`HttpTransport`].
    #[must_use]
    pub fn with_transport(config: AnthropicConfig, transport: T) -> Self {
        Self { config, transport }
    }
}

impl<T: HttpTransport> LlmProvider for AnthropicProvider<T> {
    fn provider_kind(&self) -> LlmProviderKind {
        LlmProviderKind::Anthropic
    }

    fn complete(&self, req: LlmCompletionRequest) -> ProviderFuture<'_, LlmCompletionResponse> {
        Box::pin(async move {
            let url = format!("{}/v1/messages", self.config.base_url.trim_end_matches('/'));
            let payload = AnthropicRequest {
                model: &req.model,
                max_tokens: req.max_output_tokens,
                system: &req.system_prompt,
                messages: [AnthropicMessage { role: "user", content: &req.user_prompt }],
            };
            let body = serde_json::to_string(&payload)
                .map_err(|e| LlmError::InvalidJson(e.to_string()))?;
            let resp = self
                .transport
                .send(HttpRequest {
                    method: HttpMethod::Post,
                    url,
                    headers: vec![
                        ("x-api-key".to_string(), self.config.api_key.clone()),
                        ("anthropic-version".to_string(), ANTHROPIC_VERSION.to_string()),
                        ("content-type".to_string(), "application/json".to_string()),
                    ],
                    body,
                })
                .await?;
            ensure_http_ok(&resp)?;
            let parsed: AnthropicResponse = serde_json::from_str(&resp.body)
                .map_err(|e| LlmError::InvalidJson(e.to_string()))?;
            match parsed.stop_reason.as_deref() {
                Some("refusal") => {
                    return Err(LlmError::InvalidJson(
                        "Anthropic declined the request (refusal)".into(),
                    ));
                }
                Some("max_tokens") => {
                    return Err(LlmError::InvalidJson(
                        "Anthropic response hit max_tokens before finishing the JSON".into(),
                    ));
                }
                _ => {}
            }
            let text: String = parsed
                .content
                .into_iter()
                .filter_map(|block| (block.kind == "text").then_some(block.text).flatten())
                .collect();
            if text.trim().is_empty() {
                return Err(LlmError::InvalidJson("Anthropic response contained no text".into()));
            }
            Ok(LlmCompletionResponse {
                text,
                model: parsed.model.unwrap_or(req.model),
                input_tokens: parsed.usage.as_ref().map_or(0, |u| u.input_tokens),
                output_tokens: parsed.usage.as_ref().map_or(0, |u| u.output_tokens),
            })
        })
    }
}

/// Configuration for [`OpenAiCompatibleProvider`] (`OpenAI`, Ollama, vLLM, or Azure-compatible
/// chat endpoints).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenAiCompatibleConfig {
    /// Underlying provider variant reported in usage records (`Openai`, `Ollama`, ...).
    pub provider_kind: LlmProviderKind,
    /// OpenAI-compatible base URL including `/v1` when expected by the endpoint.
    pub base_url: String,
    /// Optional Bearer API key (`None` allowed for local Ollama/vLLM servers).
    pub api_key: Option<String>,
    /// Whether to request `response_format: {"type": "json_object"}`.
    pub enforce_json_object: bool,
}

impl OpenAiCompatibleConfig {
    /// Construct configuration for `OpenAI` (`https://api.openai.com/v1`).
    ///
    /// # Errors
    ///
    /// Returns [`LlmError::MissingApiKey`] if `api_key` is blank.
    pub fn openai(api_key: impl Into<String>) -> Result<Self, LlmError> {
        let key = api_key.into();
        if key.trim().is_empty() {
            return Err(LlmError::MissingApiKey);
        }
        Ok(Self {
            provider_kind: LlmProviderKind::Openai,
            base_url: DEFAULT_OPENAI_BASE_URL.to_string(),
            api_key: Some(key),
            enforce_json_object: true,
        })
    }

    /// Construct configuration for a local OpenAI-compatible server (Ollama/vLLM) without an API key.
    #[must_use]
    pub fn local_ollama(base_url: impl Into<String>) -> Self {
        Self {
            provider_kind: LlmProviderKind::Ollama,
            base_url: base_url.into(),
            api_key: None,
            enforce_json_object: true,
        }
    }

    /// Override the OpenAI-compatible base URL.
    #[must_use]
    pub fn with_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = base_url.into();
        self
    }

    /// Toggle whether `response_format: {"type": "json_object"}` is included in requests.
    #[must_use]
    pub const fn with_json_object(mut self, enabled: bool) -> Self {
        self.enforce_json_object = enabled;
        self
    }
}

/// `OpenAI` Chat Completions (`/chat/completions`) adapter supporting `OpenAI`, Ollama, and vLLM.
#[derive(Debug, Clone)]
pub struct OpenAiCompatibleProvider<T = ReqwestTransport> {
    config: OpenAiCompatibleConfig,
    transport: T,
}

impl OpenAiCompatibleProvider<ReqwestTransport> {
    /// Construct a production [`OpenAiCompatibleProvider`] backed by [`ReqwestTransport`].
    ///
    /// # Errors
    ///
    /// Returns [`LlmError`] if HTTP client initialization fails.
    pub fn new(config: OpenAiCompatibleConfig) -> Result<Self, LlmError> {
        Ok(Self { config, transport: ReqwestTransport::new()? })
    }
}

impl<T: HttpTransport> OpenAiCompatibleProvider<T> {
    /// Construct an [`OpenAiCompatibleProvider`] with a custom [`HttpTransport`].
    #[must_use]
    pub fn with_transport(config: OpenAiCompatibleConfig, transport: T) -> Self {
        Self { config, transport }
    }
}

impl<T: HttpTransport> LlmProvider for OpenAiCompatibleProvider<T> {
    fn provider_kind(&self) -> LlmProviderKind {
        self.config.provider_kind
    }

    fn complete(&self, req: LlmCompletionRequest) -> ProviderFuture<'_, LlmCompletionResponse> {
        Box::pin(async move {
            let url = format!("{}/chat/completions", self.config.base_url.trim_end_matches('/'));
            let mut body_json = json!({
                "model": req.model,
                "temperature": req.temperature,
                "max_tokens": req.max_output_tokens,
                "messages": [
                    { "role": "system", "content": req.system_prompt },
                    { "role": "user", "content": req.user_prompt }
                ]
            });
            if self.config.enforce_json_object
                && let Some(obj) = body_json.as_object_mut()
            {
                obj.insert("response_format".to_string(), json!({ "type": "json_object" }));
            }
            let body = serde_json::to_string(&body_json)
                .map_err(|e| LlmError::InvalidJson(e.to_string()))?;
            let mut headers = vec![("content-type".to_string(), "application/json".to_string())];
            if let Some(key) = &self.config.api_key {
                headers.push(("authorization".to_string(), format!("Bearer {key}")));
            }
            let resp = self
                .transport
                .send(HttpRequest { method: HttpMethod::Post, url, headers, body })
                .await?;
            ensure_http_ok(&resp)?;
            let parsed: OpenAiResponse = serde_json::from_str(&resp.body)
                .map_err(|e| LlmError::InvalidJson(e.to_string()))?;
            let text =
                parsed.choices.into_iter().next().and_then(|c| c.message.content).ok_or_else(
                    || LlmError::InvalidJson("OpenAI response missing choice".into()),
                )?;
            if text.trim().is_empty() {
                return Err(LlmError::InvalidJson("OpenAI response contained empty text".into()));
            }
            Ok(LlmCompletionResponse {
                text,
                model: parsed.model.unwrap_or(req.model),
                input_tokens: parsed.usage.as_ref().map_or(0, |u| u.prompt_tokens),
                output_tokens: parsed.usage.as_ref().map_or(0, |u| u.completion_tokens),
            })
        })
    }
}

fn ensure_http_ok(resp: &HttpResponse) -> Result<(), LlmError> {
    if (200..300).contains(&resp.status) {
        return Ok(());
    }
    let snippet: String = resp.body.chars().take(512).collect();
    Err(LlmError::HttpStatus { status: resp.status, body: snippet })
}

#[derive(Serialize)]
struct AnthropicRequest<'a> {
    model: &'a str,
    max_tokens: u32,
    // No `temperature`: current Claude models (Opus 5.5, Haiku 5.5, and every model from API
    // version 2026-10-21) reject sampling parameters with a 400.
    system: &'a str,
    messages: [AnthropicMessage<'a>; 1],
}

#[derive(Serialize)]
struct AnthropicMessage<'a> {
    role: &'a str,
    content: &'a str,
}

#[derive(Deserialize)]
struct AnthropicResponse {
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    stop_reason: Option<String>,
    #[serde(default)]
    content: Vec<AnthropicContentBlock>,
    #[serde(default)]
    usage: Option<AnthropicUsage>,
}

#[derive(Deserialize)]
struct AnthropicContentBlock {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    text: Option<String>,
}

#[derive(Deserialize)]
struct AnthropicUsage {
    #[serde(default)]
    input_tokens: u64,
    #[serde(default)]
    output_tokens: u64,
}

#[derive(Deserialize)]
struct OpenAiResponse {
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    choices: Vec<OpenAiChoice>,
    #[serde(default)]
    usage: Option<OpenAiUsage>,
}

#[derive(Deserialize)]
struct OpenAiChoice {
    message: OpenAiMessage,
}

#[derive(Deserialize)]
struct OpenAiMessage {
    #[serde(default)]
    content: Option<String>,
}

#[derive(Deserialize)]
struct OpenAiUsage {
    #[serde(default)]
    prompt_tokens: u64,
    #[serde(default)]
    completion_tokens: u64,
}

pub(crate) fn strip_json_code_fence(raw: &str) -> &str {
    let trimmed = raw.trim();
    if let Some(after_open) = trimmed.strip_prefix("```") {
        let rest = after_open
            .strip_prefix("json")
            .or_else(|| after_open.strip_prefix("JSON"))
            .unwrap_or(after_open);
        if let Some(stripped) = rest.strip_suffix("```") {
            return stripped.trim();
        }
    }
    let _ = Value::Null;
    trimmed
}
