//! Shared lazy environment-backed LLM provider for CLI commands (`brief`, `check`, `mcp`).
//!
//! When `FOGLINE_AIRGAPPED` is truthy (`1`, `true`, `yes`), all LLM calls (and, through
//! [`validate_airgapped_endpoint`], incident, ticket and telemetry requests) are strictly restricted
//! to loopback, RFC 1918 private, IPv6 ULA, and cluster-internal/local endpoints before any
//! network connection is attempted, and local OpenAI-compatible servers (Ollama, vLLM) work
//! without a cloud API key.

use std::env;
use std::net::{Ipv4Addr, Ipv6Addr};

use anyhow::{Result, bail};
use fogline_core::policy::LlmProvider as LlmProviderKind;
use fogline_llm::{
    AnthropicConfig, AnthropicProvider, DEFAULT_ANTHROPIC_BASE_URL, DEFAULT_OPENAI_BASE_URL,
    LlmCompletionRequest, LlmCompletionResponse, LlmError, LlmProvider, OpenAiCompatibleConfig,
    OpenAiCompatibleProvider, ProviderFuture,
};
use url::{Host, Url};

/// Environment variable that enables strict air-gapped egress enforcement.
pub(crate) const AIRGAPPED_ENV: &str = "FOGLINE_AIRGAPPED";
/// Optional environment variable overriding the LLM provider base URL (used in Helm/Docker).
pub(crate) const LLM_BASE_URL_ENV: &str = "FOGLINE_LLM_BASE_URL";
/// Default local Ollama OpenAI-compatible endpoint.
pub(crate) const DEFAULT_OLLAMA_BASE_URL: &str = "http://localhost:11434/v1";

/// Return whether air-gapped mode is enabled via `FOGLINE_AIRGAPPED` (`1`, `true`, or `yes`).
pub(crate) fn is_airgapped() -> bool {
    parse_airgapped_flag(env::var(AIRGAPPED_ENV).ok().as_deref())
}

/// Parse a boolean flag string (`1`, `true`, `yes`, case-insensitive) for air-gapped mode.
pub(crate) fn parse_airgapped_flag(value: Option<&str>) -> bool {
    value.map(str::trim).is_some_and(|v| {
        v == "1" || v.eq_ignore_ascii_case("true") || v.eq_ignore_ascii_case("yes")
    })
}

/// Read a non-blank `FOGLINE_LLM_BASE_URL` environment override.
pub(crate) fn llm_base_url_env() -> Option<String> {
    env::var(LLM_BASE_URL_ENV).ok().map(|v| v.trim().to_string()).filter(|v| !v.is_empty())
}

/// Resolve an explicit `--llm-base-url` override, falling back to `FOGLINE_LLM_BASE_URL`.
pub(crate) fn effective_base_override(base_override: Option<&str>) -> Option<String> {
    base_override
        .map(str::trim)
        .filter(|u| !u.is_empty())
        .map(ToString::to_string)
        .or_else(llm_base_url_env)
}

/// Validate that an endpoint URL is safe to contact in air-gapped mode. Used for LLM providers,
/// incident providers, ticket trackers and OpenTelemetry collectors.
///
/// Allows only `http`/`https` URLs pointing to:
/// - loopback (`localhost`, `*.localhost`, `127.0.0.0/8`, `::1`),
/// - RFC 1918 private IPv4 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`),
/// - IPv6 unique local addresses (`fc00::/7`),
/// - IPv4-mapped IPv6 addresses whose embedded IPv4 matches the allowlist above,
/// - cluster-internal/local domains (`.local`, `.internal`, `.cluster.local`, `.svc`), or
/// - valid single-label Kubernetes service names (e.g. `ollama`, `vllm`, `local-llm`).
///
/// Rejects empty hosts, non-http(s) schemes, userinfo (`@`), backslashes (`\`), percent-encoded
/// authorities (`%`), whitespace/control characters, cloud metadata (`169.254.0.0/16`),
/// unspecified addresses (`0.0.0.0`, `::`), and all public internet hosts.
pub(crate) fn validate_airgapped_endpoint(raw_url: &str) -> Result<(), String> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return Err("air-gapped mode: refusing empty endpoint URL".to_string());
    }
    if trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(
            "air-gapped mode: refusing endpoint URL containing whitespace or control characters"
                .to_string(),
        );
    }

    let Some((_, after_scheme)) = trimmed.split_once("://") else {
        return Err(format!(
            "air-gapped mode: refusing endpoint `{trimmed}` (expected http:// or https:// URL)"
        ));
    };
    let authority_end = after_scheme.find(['/', '?', '#']).unwrap_or(after_scheme.len());
    let raw_authority = &after_scheme[..authority_end];
    if raw_authority.is_empty() {
        return Err(format!("air-gapped mode: refusing endpoint `{trimmed}` with empty host"));
    }
    if raw_authority.contains('@') || raw_authority.contains('\\') || raw_authority.contains('%') {
        return Err(format!(
            "air-gapped mode: refusing endpoint `{trimmed}` with userinfo, backslash, or \
             percent-encoded host"
        ));
    }

    let parsed = Url::parse(trimmed)
        .map_err(|e| format!("air-gapped mode: invalid endpoint URL `{trimmed}`: {e}"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(format!(
            "air-gapped mode: refusing non-http(s) endpoint scheme `{}`",
            parsed.scheme()
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(format!(
            "air-gapped mode: refusing endpoint `{trimmed}` containing userinfo credentials"
        ));
    }

    let host_allowed = match parsed.host() {
        Some(Host::Ipv4(ip)) => is_allowed_ipv4(ip),
        Some(Host::Ipv6(ip)) => is_allowed_ipv6(ip),
        Some(Host::Domain(domain)) => is_allowed_local_domain(domain),
        None => false,
    };

    if !host_allowed {
        return Err(format!(
            "air-gapped mode ({AIRGAPPED_ENV}=1): refusing outbound request to non-local host \
             `{}` ({trimmed}); point at a local/cluster endpoint (for an LLM, e.g. \
             http://localhost:11434/v1 or http://ollama:11434/v1)",
            parsed.host_str().unwrap_or("<empty>")
        ));
    }
    Ok(())
}

fn is_allowed_ipv4(ip: Ipv4Addr) -> bool {
    ip.is_loopback() || ip.is_private()
}

fn is_allowed_ipv6(ip: Ipv6Addr) -> bool {
    if ip.is_loopback() {
        return true;
    }
    // IPv6 Unique Local Address (fc00::/7).
    if (ip.segments()[0] & 0xfe00) == 0xfc00 {
        return true;
    }
    // Reject IPv4-mapped public/link-local addresses (e.g. ::ffff:8.8.8.8).
    if let Some(mapped) = ip.to_ipv4_mapped() {
        return is_allowed_ipv4(mapped);
    }
    false
}

fn is_allowed_local_domain(raw_domain: &str) -> bool {
    let trimmed = raw_domain.trim_end_matches('.');
    if trimmed.is_empty()
        || trimmed.starts_with('.')
        || trimmed.ends_with('.')
        || trimmed.contains("..")
    {
        return false;
    }
    let host = trimmed.to_ascii_lowercase();
    if host == "localhost"
        || host.strip_suffix(".localhost").is_some()
        || host.strip_suffix(".local").is_some()
        || host.strip_suffix(".internal").is_some()
        || host.strip_suffix(".cluster.local").is_some()
        || host.strip_suffix(".svc").is_some()
    {
        return host.split('.').all(is_valid_dns_label);
    }
    // Single-label Kubernetes/Docker service names (e.g. `ollama`, `vllm`, `local-llm`).
    // Exclude purely numeric or hex-prefixed labels so obfuscated IPv4 integers cannot slip past.
    !host.contains('.')
        && is_valid_dns_label(&host)
        && !host.chars().all(|c| c.is_ascii_digit())
        && !host.starts_with("0x")
}

fn is_valid_dns_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Defers reading the LLM API key until a completion is actually needed so skipped runs work in
/// CI without requiring secrets.
pub(crate) struct LazyEnvProvider {
    pub(crate) kind: LlmProviderKind,
    pub(crate) key_env: String,
    pub(crate) base_url_override: Option<String>,
    pub(crate) airgapped: bool,
}

impl LazyEnvProvider {
    pub(crate) fn from_policy(
        kind: LlmProviderKind,
        key_env: &str,
        base_url_override: Option<&str>,
    ) -> Self {
        Self::from_policy_with_airgap(
            kind,
            key_env,
            effective_base_override(base_url_override),
            is_airgapped(),
        )
    }

    pub(crate) fn from_policy_with_airgap(
        kind: LlmProviderKind,
        key_env: &str,
        base_url_override: Option<String>,
        airgapped: bool,
    ) -> Self {
        Self { kind, key_env: key_env.to_string(), base_url_override, airgapped }
    }

    fn complete_inner(
        &self,
        req: LlmCompletionRequest,
    ) -> ProviderFuture<'_, LlmCompletionResponse> {
        let key_env = self.key_env.clone();
        let base_override = self.base_url_override.clone();
        let kind = self.kind;
        let airgapped = self.airgapped;
        Box::pin(async move {
            match kind {
                LlmProviderKind::Anthropic => {
                    let base = non_empty_or(base_override.as_deref(), DEFAULT_ANTHROPIC_BASE_URL);
                    if airgapped {
                        validate_airgapped_endpoint(&base).map_err(LlmError::Transport)?;
                    }
                    let key = read_api_key(&key_env)?;
                    let cfg = AnthropicConfig::new(key)?.with_base_url(base);
                    AnthropicProvider::new(cfg)?.complete(req).await
                }
                LlmProviderKind::Ollama => {
                    let base = non_empty_or(base_override.as_deref(), DEFAULT_OLLAMA_BASE_URL);
                    if airgapped {
                        validate_airgapped_endpoint(&base).map_err(LlmError::Transport)?;
                    }
                    OpenAiCompatibleProvider::new(OpenAiCompatibleConfig::local_ollama(base))?
                        .complete(req)
                        .await
                }
                LlmProviderKind::Openai
                | LlmProviderKind::AzureOpenai
                | LlmProviderKind::Bedrock
                | LlmProviderKind::Gemini => {
                    let base = openai_compatible_base_url(kind, base_override.as_deref())
                        .ok_or_else(|| LlmError::Transport(missing_base_url_message(kind)))?;
                    if airgapped {
                        validate_airgapped_endpoint(&base).map_err(LlmError::Transport)?;
                        let optional_key = read_optional_api_key(&key_env);
                        let cfg = OpenAiCompatibleConfig {
                            provider_kind: kind,
                            base_url: base,
                            api_key: optional_key,
                            enforce_json_object: true,
                        };
                        return OpenAiCompatibleProvider::new(cfg)?.complete(req).await;
                    }
                    let key = read_api_key(&key_env)?;
                    let cfg = OpenAiCompatibleConfig::openai(key)?.with_base_url(base);
                    OpenAiCompatibleProvider::new(cfg)?.complete(req).await
                }
            }
        })
    }
}

impl LlmProvider for LazyEnvProvider {
    fn provider_kind(&self) -> LlmProviderKind {
        self.kind
    }

    fn complete(&self, req: LlmCompletionRequest) -> ProviderFuture<'_, LlmCompletionResponse> {
        self.complete_inner(req)
    }
}

/// Fail early when a non-`OpenAI` provider lacks an explicit `--llm-base-url`, so its API key is
/// never sent to `api.openai.com`, and enforce air-gapped egress rules when `FOGLINE_AIRGAPPED` is
/// enabled.
pub(crate) fn validate_provider_base_url(
    kind: LlmProviderKind,
    base_override: Option<&str>,
) -> Result<()> {
    let effective = effective_base_override(base_override);
    validate_provider_base_url_with_airgap(kind, effective.as_deref(), is_airgapped())
}

pub(crate) fn validate_provider_base_url_with_airgap(
    kind: LlmProviderKind,
    base_override: Option<&str>,
    airgapped: bool,
) -> Result<()> {
    if matches!(
        kind,
        LlmProviderKind::AzureOpenai | LlmProviderKind::Bedrock | LlmProviderKind::Gemini
    ) && openai_compatible_base_url(kind, base_override).is_none()
    {
        bail!("{}", missing_base_url_message(kind));
    }
    if airgapped {
        let target = resolve_effective_endpoint(kind, base_override)
            .ok_or_else(|| anyhow::anyhow!("{}", missing_base_url_message(kind)))?;
        validate_airgapped_endpoint(&target).map_err(|msg| anyhow::anyhow!("{msg}"))?;
    }
    Ok(())
}

/// Resolve the endpoint URL that a provider call would connect to.
fn resolve_effective_endpoint(
    kind: LlmProviderKind,
    base_override: Option<&str>,
) -> Option<String> {
    match kind {
        LlmProviderKind::Anthropic => Some(non_empty_or(base_override, DEFAULT_ANTHROPIC_BASE_URL)),
        LlmProviderKind::Ollama => Some(non_empty_or(base_override, DEFAULT_OLLAMA_BASE_URL)),
        LlmProviderKind::Openai
        | LlmProviderKind::AzureOpenai
        | LlmProviderKind::Bedrock
        | LlmProviderKind::Gemini => openai_compatible_base_url(kind, base_override),
    }
}

fn non_empty_or(override_url: Option<&str>, default_url: &str) -> String {
    override_url
        .map(str::trim)
        .filter(|u| !u.is_empty())
        .map_or_else(|| default_url.to_string(), ToString::to_string)
}

/// Base URL for providers spoken to through the OpenAI-compatible client.
///
/// Only the `openai` provider may fall back to `api.openai.com`. Azure, Bedrock and Gemini keys
/// must never go to that URL by default, so those providers need an explicit `--llm-base-url`.
pub(crate) fn openai_compatible_base_url(
    kind: LlmProviderKind,
    base_override: Option<&str>,
) -> Option<String> {
    match base_override.map(str::trim).filter(|u| !u.is_empty()) {
        Some(url) => Some(url.to_string()),
        None if kind == LlmProviderKind::Openai => Some(DEFAULT_OPENAI_BASE_URL.to_string()),
        None => None,
    }
}

fn missing_base_url_message(kind: LlmProviderKind) -> String {
    format!(
        "LLM provider {kind:?} needs --llm-base-url pointing at its OpenAI-compatible endpoint; \
         refusing to send its API key to the default OpenAI URL"
    )
}

fn read_api_key(env_name: &str) -> Result<String, LlmError> {
    read_optional_api_key(env_name).ok_or(LlmError::MissingApiKey)
}

fn read_optional_api_key(env_name: &str) -> Option<String> {
    env::var(env_name).ok().filter(|v| !v.trim().is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_openai_providers_never_default_to_the_openai_url() {
        for kind in
            [LlmProviderKind::AzureOpenai, LlmProviderKind::Bedrock, LlmProviderKind::Gemini]
        {
            assert_eq!(openai_compatible_base_url(kind, None), None, "{kind:?}");
            assert_eq!(openai_compatible_base_url(kind, Some("  ")), None, "{kind:?}");
            assert_eq!(
                openai_compatible_base_url(kind, Some("https://proxy.example/v1")).as_deref(),
                Some("https://proxy.example/v1")
            );
        }
        assert_eq!(
            openai_compatible_base_url(LlmProviderKind::Openai, None).as_deref(),
            Some(DEFAULT_OPENAI_BASE_URL)
        );
    }

    #[test]
    fn parse_airgapped_flag_accepts_expected_truthy_values() {
        for v in ["1", "true", "TRUE", "True", "yes", "YES", "  true  "] {
            assert!(parse_airgapped_flag(Some(v)), "expected true for {v:?}");
        }
        for v in [None, Some(""), Some("0"), Some("false"), Some("no"), Some("2")] {
            assert!(!parse_airgapped_flag(v), "expected false for {v:?}");
        }
    }

    #[test]
    fn airgapped_allows_local_private_and_cluster_endpoints() {
        let allowed = [
            "http://localhost:11434/v1",
            "http://LOCALHOST:8000/v1",
            "http://sub.localhost:11434/v1",
            "http://127.0.0.1:11434/v1",
            "http://127.10.20.30:8000/v1",
            "http://[::1]:11434/v1",
            "http://10.0.0.12:11434/v1",
            "http://172.16.4.5:8000/v1",
            "http://192.168.1.50:11434/v1",
            "http://[fd00::1]:11434/v1",
            "http://[fc12::34]:8000/v1",
            "http://[::ffff:127.0.0.1]:11434/v1",
            "http://ollama:11434/v1",
            "http://vllm:8000/v1",
            "http://fogline-ollama:11434/v1",
            "http://ollama.llm.svc:11434/v1",
            "http://ollama.llm.svc.cluster.local:11434/v1",
            "http://model.internal:8000/v1",
            "http://gpu-box.local:11434/v1",
            "https://ollama.llm.svc.cluster.local:11434/v1",
        ];
        for url in allowed {
            assert!(validate_airgapped_endpoint(url).is_ok(), "should allow {url}");
        }
    }

    #[test]
    fn airgapped_blocks_public_cloud_and_trick_urls() {
        let blocked = [
            "",
            "   ",
            "https://api.anthropic.com",
            "https://api.openai.com/v1",
            "https://generativelanguage.googleapis.com/v1beta",
            "https://bedrock-runtime.us-east-1.amazonaws.com",
            "https://myorg.openai.azure.com/openai",
            "https://api.openai.com./v1",
            "https://localhost.evil.com/v1",
            "http://127.0.0.1.nip.io/v1",
            "http://8.8.8.8:8000/v1",
            "http://169.254.169.254/latest/meta-data",
            "http://0.0.0.0:11434/v1",
            "http://[::]:11434/v1",
            "http://[::ffff:8.8.8.8]:11434/v1",
            "http://[::ffff:169.254.169.254]:80/latest",
            "http://134744072/v1",
            "http://0x08080808/v1",
            "http://localhost@api.openai.com/v1",
            "http://user:pass@localhost:11434/v1",
            "http://api%2eopenai%2ecom/v1",
            "http://localhost\\@api.openai.com/v1",
            "http://local\thost:11434/v1",
            "http://api.openai.com\n/v1",
            "ftp://localhost:11434/v1",
            "file:///etc/passwd",
            "http:///v1",
            "localhost:11434/v1",
        ];
        for url in blocked {
            assert!(validate_airgapped_endpoint(url).is_err(), "should block {url:?}");
        }
    }

    #[test]
    fn validate_provider_base_url_blocks_cloud_defaults_in_airgapped_mode() {
        assert!(
            validate_provider_base_url_with_airgap(LlmProviderKind::Anthropic, None, true).is_err()
        );
        assert!(
            validate_provider_base_url_with_airgap(LlmProviderKind::Openai, None, true).is_err()
        );
        assert!(
            validate_provider_base_url_with_airgap(LlmProviderKind::Gemini, None, true).is_err()
        );
        assert!(
            validate_provider_base_url_with_airgap(LlmProviderKind::Bedrock, None, true).is_err()
        );
        assert!(
            validate_provider_base_url_with_airgap(LlmProviderKind::AzureOpenai, None, true)
                .is_err()
        );
        assert!(
            validate_provider_base_url_with_airgap(LlmProviderKind::Ollama, None, true).is_ok()
        );
        assert!(
            validate_provider_base_url_with_airgap(
                LlmProviderKind::Openai,
                Some("http://vllm.ml.svc.cluster.local:8000/v1"),
                true
            )
            .is_ok()
        );
        assert!(
            validate_provider_base_url_with_airgap(
                LlmProviderKind::Ollama,
                Some("https://api.openai.com/v1"),
                true
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn lazy_env_provider_refuses_cloud_calls_in_airgapped_mode_before_key_or_network() {
        let req = LlmCompletionRequest {
            model: "test-model".to_string(),
            system_prompt: "sys".to_string(),
            user_prompt: "usr".to_string(),
            max_output_tokens: 64,
            temperature: 0.0,
        };
        for kind in [LlmProviderKind::Anthropic, LlmProviderKind::Openai] {
            let provider = LazyEnvProvider::from_policy_with_airgap(
                kind,
                "FOGLINE_MISSING_TEST_KEY_AIRGAP",
                None,
                true,
            );
            let err = provider.complete(req.clone()).await.expect_err("must block cloud provider");
            let msg = err.to_string();
            assert!(msg.contains("air-gapped"), "expected air-gapped error for {kind:?}: {msg}");
        }
    }
}
