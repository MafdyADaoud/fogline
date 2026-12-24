//! HTTP transport abstraction so platform adapters can be tested without live network calls.

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use serde::Serialize;

use crate::PlatformError;

/// HTTP verbs used by platform adapters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpMethod {
    /// `GET` request.
    Get,
    /// `POST` request.
    Post,
    /// `PUT` request.
    Put,
    /// `PATCH` request.
    Patch,
}

/// Outbound HTTP request descriptor passed through [`HttpTransport`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequest {
    /// Request method.
    pub method: HttpMethod,
    /// Full target URL.
    pub url: String,
    /// `(name, value)` request headers.
    pub headers: Vec<(String, String)>,
    /// Optional UTF-8 request body (typically JSON).
    pub body: Option<String>,
}

/// Raw HTTP response returned by [`HttpTransport`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    /// Numeric HTTP status code.
    pub status: u16,
    /// Response headers (case preserved from the underlying transport).
    pub headers: Vec<(String, String)>,
    /// UTF-8 response body.
    pub body: String,
}

impl HttpResponse {
    /// Return the first header value matching `name` ASCII-case-insensitively.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }
}

/// Boxed future returned by [`HttpTransport::send`].
pub type TransportFuture<'a> =
    Pin<Box<dyn Future<Output = Result<HttpResponse, PlatformError>> + Send + 'a>>;

/// Minimal async HTTP client abstraction implemented by [`ReqwestTransport`] and test doubles.
pub trait HttpTransport: Send + Sync {
    /// Execute `req` and return the buffered response.
    fn send(&self, req: HttpRequest) -> TransportFuture<'_>;
}

/// Production [`HttpTransport`] backed by `reqwest` with `rustls` native root certificates.
#[derive(Debug, Clone)]
pub struct ReqwestTransport {
    client: reqwest::Client,
}

impl ReqwestTransport {
    /// Create a [`ReqwestTransport`] configured with a 30-second timeout and Fogline user agent.
    ///
    /// # Errors
    ///
    /// Returns [`PlatformError::Transport`] if TLS or client initialization fails.
    pub fn new() -> Result<Self, PlatformError> {
        let client = reqwest::Client::builder()
            .user_agent(concat!("fogline-platforms/", env!("CARGO_PKG_VERSION")))
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|e| PlatformError::Transport(e.to_string()))?;
        Ok(Self { client })
    }
}

impl HttpTransport for ReqwestTransport {
    fn send(&self, req: HttpRequest) -> TransportFuture<'_> {
        Box::pin(async move {
            let method = match req.method {
                HttpMethod::Get => reqwest::Method::GET,
                HttpMethod::Post => reqwest::Method::POST,
                HttpMethod::Put => reqwest::Method::PUT,
                HttpMethod::Patch => reqwest::Method::PATCH,
            };
            let mut builder = self.client.request(method, &req.url);
            for (k, v) in req.headers {
                builder = builder.header(k, v);
            }
            if let Some(body) = req.body {
                builder = builder.body(body);
            }
            let resp = builder.send().await.map_err(|e| PlatformError::Transport(e.to_string()))?;
            let status = resp.status().as_u16();
            let headers = resp
                .headers()
                .iter()
                .filter_map(|(k, v)| {
                    v.to_str().ok().map(|val| (k.as_str().to_string(), val.to_string()))
                })
                .collect();
            let body = resp.text().await.map_err(|e| PlatformError::Transport(e.to_string()))?;
            Ok(HttpResponse { status, headers, body })
        })
    }
}

pub(crate) fn json_body<T: Serialize>(value: &T) -> Result<String, PlatformError> {
    serde_json::to_string(value).map_err(|e| PlatformError::Serialization(e.to_string()))
}
