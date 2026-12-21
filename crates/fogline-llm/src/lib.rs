//! # fogline-llm
//!
//! Provider-agnostic LLM layer: Anthropic and OpenAI-compatible adapters, monthly budget guard,
//! content-addressed cache, versioned prompts, and eval regression suites.

pub mod budget;
pub mod cache;
mod error;
pub mod eval;
pub mod prompt;
pub mod provider;
mod service;
pub mod transport;
mod types;

pub use fogline_core as core;

pub use budget::{BudgetDecision, BudgetGuard, ModelPricing, estimate_tokens};
pub use cache::{CacheKey, InMemoryCache, LlmCache, sha256_hex};
pub use error::LlmError;
pub use prompt::{PromptRegistry, wrap_untrusted_data};
pub use provider::{
    AnthropicConfig, AnthropicProvider, DEFAULT_ANTHROPIC_BASE_URL, DEFAULT_OPENAI_BASE_URL,
    LlmProvider, OpenAiCompatibleConfig, OpenAiCompatibleProvider, ProviderFuture,
};
pub use service::LlmService;
pub use types::{
    AnswerGradingInput, AnswerGradingOutput, LlmCompletionRequest, LlmCompletionResponse,
    LlmFeature, ModelTier, ModuleBriefInput, ModuleBriefOutput, PrBriefingInput, PrBriefingOutput,
    ReviewSubstanceInput, ReviewSubstanceOutput, RiskySpot, SelfCheckQuestion,
    SelfCheckQuestionsInput, SelfCheckQuestionsOutput, TeachBackInput, TeachBackOutput,
    TicketContext, TriageAction, TriageInput, TriageOutput, UsageRecord, output_json_schema,
};
