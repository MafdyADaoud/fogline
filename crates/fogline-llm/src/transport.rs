//! HTTP transport abstraction so LLM providers are tested cleanly without live network access.

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use crate::LlmError;

/// HTTP verb used by hosted/local LLM endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpMethod {
    /// `POST` JSON request.
    Post,
}

/// Outbound HTTP request submitted via [`HttpTransport`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequest {
    /// Request method.
    pub method: HttpMethod,
    /// Endpoint URL.
    pub url: String,
    /// Header pairs `(name, value)`.
    pub headers: Vec<(String, String)>,
    /// UTF-8 JSON request body.
    pub body: String,
}

/// Buffered HTTP response returned by [`HttpTransport`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    /// Numeric HTTP status code.
    pub status: u16,
    /// UTF-8 response body.
    pub body: String,
}

/// Boxed future returned by [`HttpTransport::send`].
pub type TransportFuture<'a> =
    Pin<Box<dyn Future<Output = Result<HttpResponse, LlmError>> + Send + 'a>>;

/// Minimal async HTTP transport implemented by [`ReqwestTransport`] and test doubles.
pub trait HttpTransport: Send + Sync {
    /// Send `req` and return the buffered response.
    fn send(&self, req: HttpRequest) -> TransportFuture<'_>;
}

/// Production [`HttpTransport`] backed by `reqwest` with `rustls` native root certificates.
#[derive(Debug, Clone)]
pub struct ReqwestTransport {
    client: reqwest::Client,
}

impl ReqwestTransport {
    /// Create a [`ReqwestTransport`] with a 10-minute timeout and Fogline user agent.
    ///
    /// Non-streaming calls with up to 16,000 output tokens (thinking included) can take minutes;
    /// 10 minutes matches the Anthropic SDKs' default.
    ///
    /// # Errors
    ///
    /// Returns [`LlmError::Transport`] if HTTP client initialization fails.
    pub fn new() -> Result<Self, LlmError> {
        let client = reqwest::Client::builder()
            .user_agent(concat!("fogline-llm/", env!("CARGO_PKG_VERSION")))
            .timeout(Duration::from_mins(10))
            .build()
            .map_err(|e| LlmError::Transport(e.to_string()))?;
        Ok(Self { client })
    }
}

impl HttpTransport for ReqwestTransport {
    fn send(&self, req: HttpRequest) -> TransportFuture<'_> {
        Box::pin(async move {
            let method = match req.method {
                HttpMethod::Post => reqwest::Method::POST,
            };
            let mut builder = self.client.request(method, &req.url);
            for (k, v) in req.headers {
                builder = builder.header(k, v);
            }
            builder = builder.body(req.body);
            let resp = builder.send().await.map_err(|e| LlmError::Transport(e.to_string()))?;
            let status = resp.status().as_u16();
            let body = resp.text().await.map_err(|e| LlmError::Transport(e.to_string()))?;
            Ok(HttpResponse { status, body })
        })
    }
}
