//! Shared lazy environment-backed LLM provider for CLI commands (`brief`, `check`).

use std::env;

use anyhow::{Result, bail};
use fogline_core::policy::LlmProvider as LlmProviderKind;
use fogline_llm::{
    AnthropicConfig, AnthropicProvider, DEFAULT_ANTHROPIC_BASE_URL, DEFAULT_OPENAI_BASE_URL,
    LlmCompletionRequest, LlmCompletionResponse, LlmError, LlmProvider, OpenAiCompatibleConfig,
    OpenAiCompatibleProvider, ProviderFuture,
};

/// Defers reading the LLM API key until a completion is actually needed so skipped runs work in
/// CI without requiring secrets.
pub(crate) struct LazyEnvProvider {
    pub(crate) kind: LlmProviderKind,
    pub(crate) key_env: String,
    pub(crate) base_url_override: Option<String>,
}

impl LazyEnvProvider {
    pub(crate) fn from_policy(
        kind: LlmProviderKind,
        key_env: &str,
        base_url_override: Option<&str>,
    ) -> Self {
        Self {
            kind,
            key_env: key_env.to_string(),
            base_url_override: base_url_override.map(ToString::to_string),
        }
    }

    fn complete_inner(
        &self,
        req: LlmCompletionRequest,
    ) -> ProviderFuture<'_, LlmCompletionResponse> {
        let key_env = self.key_env.clone();
        let base_override = self.base_url_override.clone();
        let kind = self.kind;
        Box::pin(async move {
            match kind {
                LlmProviderKind::Anthropic => {
                    let key = read_api_key(&key_env)?;
                    let mut cfg = AnthropicConfig::new(key)?.with_base_url(
                        base_override.unwrap_or_else(|| DEFAULT_ANTHROPIC_BASE_URL.to_string()),
                    );
                    if cfg.base_url.trim().is_empty() {
                        cfg.base_url = DEFAULT_ANTHROPIC_BASE_URL.to_string();
                    }
                    AnthropicProvider::new(cfg)?.complete(req).await
                }
                LlmProviderKind::Ollama => {
                    let base =
                        base_override.unwrap_or_else(|| "http://localhost:11434/v1".to_string());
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
/// never sent to `api.openai.com`.
pub(crate) fn validate_provider_base_url(
    kind: LlmProviderKind,
    base_override: Option<&str>,
) -> Result<()> {
    if matches!(
        kind,
        LlmProviderKind::AzureOpenai | LlmProviderKind::Bedrock | LlmProviderKind::Gemini
    ) && openai_compatible_base_url(kind, base_override).is_none()
    {
        bail!("{}", missing_base_url_message(kind));
    }
    Ok(())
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
    env::var(env_name).ok().filter(|v| !v.trim().is_empty()).ok_or(LlmError::MissingApiKey)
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
}
