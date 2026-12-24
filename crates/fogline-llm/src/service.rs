//! High-level orchestrated LLM service combining prompts, caching, budget guard, and schema
//! validation.

use fogline_core::policy::{LlmPolicy, LlmProvider as LlmProviderKind};
use serde::Serialize;

use crate::budget::{BudgetGuard, estimate_tokens};
use crate::cache::{CacheKey, InMemoryCache, LlmCache, sha256_hex};
use crate::prompt::PromptRegistry;
use crate::provider::{LlmProvider, strip_json_code_fence};
use crate::{
    AnswerGradingInput, AnswerGradingOutput, LlmCompletionRequest, LlmError, LlmFeature, ModelTier,
    ModuleBriefInput, ModuleBriefOutput, PrBriefingInput, PrBriefingOutput, ReviewSubstanceInput,
    ReviewSubstanceOutput, SelfCheckQuestionsInput, SelfCheckQuestionsOutput, TeachBackInput,
    TeachBackOutput, TriageInput, TriageOutput, UsageRecord,
};

/// Output cap per call. Current Claude models always think, and thinking counts toward
/// `max_tokens`, so a small cap (it was 1,500) can end the turn before any JSON is written.
/// 16,000 keeps non-streaming requests under SDK timeouts; the budget guard prices each call
/// at this worst case before sending it.
const DEFAULT_MAX_OUTPUT_TOKENS: u32 = 16_000;

/// Times a prompt is sent when the reply isn't valid JSON or breaks the schema. Small models
/// sometimes drop a field or leave a trailing comma, and asking again usually works.
const MAX_ATTEMPTS: u32 = 2;

/// Entry point executing typed Fogline LLM features with policy model resolution, caching,
/// budget guards, and JSON schema validation.
#[derive(Debug)]
pub struct LlmService<P, C = InMemoryCache> {
    policy: LlmPolicy,
    policy_hash: String,
    prompts: PromptRegistry,
    budget: BudgetGuard,
    provider: P,
    cache: C,
}

impl<P: LlmProvider> LlmService<P, InMemoryCache> {
    /// Construct an [`LlmService`] with an in-memory cache.
    #[must_use]
    pub fn new(policy: LlmPolicy, provider: P) -> Self {
        Self::with_cache(policy, provider, InMemoryCache::new())
    }
}

impl<P: LlmProvider, C: LlmCache> LlmService<P, C> {
    /// Construct an [`LlmService`] with a caller-supplied [`LlmCache`].
    #[must_use]
    pub fn with_cache(policy: LlmPolicy, provider: P, cache: C) -> Self {
        let policy_json = serde_json::to_string(&policy).unwrap_or_default();
        let policy_hash = sha256_hex(policy_json.as_bytes());
        let budget = BudgetGuard::new(provider.provider_kind(), policy.monthly_budget_usd);
        Self { policy, policy_hash, prompts: PromptRegistry, budget, provider, cache }
    }

    /// Borrow the underlying [`BudgetGuard`] to inspect recorded usage or pre-seed spend.
    #[must_use]
    pub const fn budget(&self) -> &BudgetGuard {
        &self.budget
    }

    /// Borrow the underlying [`LlmCache`].
    #[must_use]
    pub const fn cache(&self) -> &C {
        &self.cache
    }

    /// Borrow the active [`LlmPolicy`].
    #[must_use]
    pub const fn policy(&self) -> &LlmPolicy {
        &self.policy
    }

    /// Snapshot of recorded usage entries.
    #[must_use]
    pub fn usage_log(&self) -> Vec<UsageRecord> {
        self.budget.usage_log()
    }

    /// Resolve the effective concrete model ID for `feature`.
    #[must_use]
    pub fn resolve_model(&self, feature: LlmFeature) -> String {
        for key in feature.policy_model_keys() {
            if let Some(configured) = self.policy.models.get(*key) {
                return expand_tier_alias(
                    self.provider.provider_kind(),
                    configured,
                    feature.default_tier(),
                );
            }
        }
        default_model_for_tier(self.provider.provider_kind(), feature.default_tier()).to_string()
    }

    fn resolve_fallback_model(&self) -> String {
        self.policy.models.get("small").or_else(|| self.policy.models.get("triage")).map_or_else(
            || default_model_for_tier(self.provider.provider_kind(), ModelTier::Small).to_string(),
            |m| expand_tier_alias(self.provider.provider_kind(), m, ModelTier::Small),
        )
    }

    /// Generate a pull request comprehension briefing.
    ///
    /// # Errors
    ///
    /// Returns [`LlmError`] if budget is exhausted, transport fails, or output fails schema checks.
    pub async fn pr_briefing(&self, input: &PrBriefingInput) -> Result<PrBriefingOutput, LlmError> {
        let user_prompt = self.prompts.build_pr_briefing(input);
        self.execute(LlmFeature::PrBriefing, input, user_prompt, PrBriefingOutput::validate).await
    }

    /// Generate self-check questions in the configured language.
    ///
    /// # Errors
    ///
    /// Returns [`LlmError`] if budget is exhausted, transport fails, or output fails schema checks.
    pub async fn selfcheck_questions(
        &self,
        input: &SelfCheckQuestionsInput,
    ) -> Result<SelfCheckQuestionsOutput, LlmError> {
        let user_prompt = self.prompts.build_selfcheck_questions(input);
        self.execute(
            LlmFeature::SelfCheckQuestions,
            input,
            user_prompt,
            |o: &SelfCheckQuestionsOutput| o.validate(input.count),
        )
        .await
    }

    /// Grade a developer's self-check answer against its rubric.
    ///
    /// # Errors
    ///
    /// Returns [`LlmError`] if budget is exhausted, transport fails, or output fails schema checks.
    pub async fn grade_answer(
        &self,
        input: &AnswerGradingInput,
    ) -> Result<AnswerGradingOutput, LlmError> {
        let user_prompt = self.prompts.build_answer_grading(input);
        self.execute(LlmFeature::AnswerGrading, input, user_prompt, AnswerGradingOutput::validate)
            .await
    }

    /// Judge the substance quality (`0.0..=1.0`) of pull request review comments.
    ///
    /// # Errors
    ///
    /// Returns [`LlmError`] if budget is exhausted, transport fails, or output fails schema checks.
    pub async fn review_substance(
        &self,
        input: &ReviewSubstanceInput,
    ) -> Result<ReviewSubstanceOutput, LlmError> {
        let user_prompt = self.prompts.build_review_substance(input);
        self.execute(
            LlmFeature::ReviewSubstance,
            input,
            user_prompt,
            ReviewSubstanceOutput::validate,
        )
        .await
    }

    /// Generate a cached 2-minute onboarding brief for a module (`module_hash` scopes invalidation).
    ///
    /// # Errors
    ///
    /// Returns [`LlmError`] if budget is exhausted, transport fails, or output fails schema checks.
    pub async fn module_brief(
        &self,
        input: &ModuleBriefInput,
    ) -> Result<ModuleBriefOutput, LlmError> {
        let user_prompt = self.prompts.build_module_brief(input);
        self.execute(LlmFeature::ModuleBrief, input, user_prompt, ModuleBriefOutput::validate).await
    }

    /// Generate an agent-session teach-back walkthrough and 1–2 check questions.
    ///
    /// # Errors
    ///
    /// Returns [`LlmError`] if budget is exhausted, transport fails, or output fails schema checks.
    pub async fn teach_back(&self, input: &TeachBackInput) -> Result<TeachBackOutput, LlmError> {
        let user_prompt = self.prompts.build_teach_back(input);
        self.execute(LlmFeature::TeachBack, input, user_prompt, TeachBackOutput::validate).await
    }

    /// Triage PR metadata into `skip`, `brief`, or `check`.
    ///
    /// # Errors
    ///
    /// Returns [`LlmError`] if budget is exhausted, transport fails, or output fails schema checks.
    pub async fn triage(&self, input: &TriageInput) -> Result<TriageOutput, LlmError> {
        let user_prompt = self.prompts.build_triage(input);
        self.execute(LlmFeature::Triage, input, user_prompt, TriageOutput::validate).await
    }

    /// Run `feature`, validate the parsed output with `validate`, and cache it only once valid.
    ///
    /// Validation happens here, before the cache write, so a schema-invalid answer is never
    /// cached: otherwise every later call with the same input would be served the same invalid
    /// JSON from the cache and fail without ever asking the model again.
    async fn execute<I: Serialize, O: for<'de> serde::Deserialize<'de>>(
        &self,
        feature: LlmFeature,
        input: &I,
        user_prompt: String,
        validate: impl Fn(&O) -> Result<(), LlmError>,
    ) -> Result<O, LlmError> {
        let system_prompt = self.prompts.system_prompt(feature).to_string();
        let primary_model = self.resolve_model(feature);
        let content_bytes =
            serde_json::to_vec(input).map_err(|e| LlmError::InvalidJson(e.to_string()))?;
        let content_hash = sha256_hex(&content_bytes);
        let effective_policy_hash =
            format!("{}:{}", self.policy_hash, self.prompts.prompt_hash(feature));
        let key = CacheKey::compute(feature, &content_hash, &effective_policy_hash, &primary_model);

        if let Some(cached_json) = self.cache.get(&key)
            && let Ok(parsed) = serde_json::from_str::<O>(&cached_json)
            && validate(&parsed).is_ok()
        {
            self.budget.record_usage(feature, &primary_model, 0, 0, true);
            return Ok(parsed);
        }

        let est_input = estimate_tokens(&system_prompt) + estimate_tokens(&user_prompt);
        let fallback = self.resolve_fallback_model();
        let mut attempt = 1;
        loop {
            // Checked before every attempt, so a second one can't overspend the budget.
            let selected_model = self.budget.check_or_fallback(
                &primary_model,
                Some(fallback.as_str()),
                est_input,
                u64::from(DEFAULT_MAX_OUTPUT_TOKENS),
            )?;

            let response = self
                .provider
                .complete(LlmCompletionRequest {
                    model: selected_model.clone(),
                    system_prompt: system_prompt.clone(),
                    user_prompt: user_prompt.clone(),
                    max_output_tokens: DEFAULT_MAX_OUTPUT_TOKENS,
                    temperature: 0.0,
                })
                .await?;

            let clean = strip_json_code_fence(&response.text);
            let in_tok = if response.input_tokens == 0 { est_input } else { response.input_tokens };
            let out_tok = if response.output_tokens == 0 {
                estimate_tokens(clean)
            } else {
                response.output_tokens
            };
            // The call was paid for whether or not its output is usable, so record usage first.
            self.budget.record_usage(feature, &response.model, in_tok, out_tok, false);

            let checked = serde_json::from_str::<O>(clean)
                .map_err(|e| LlmError::InvalidJson(e.to_string()))
                .and_then(|parsed| validate(&parsed).map(|()| parsed));
            match checked {
                Ok(parsed) => {
                    if selected_model == primary_model {
                        self.cache.put(key, clean.to_string());
                    }
                    return Ok(parsed);
                }
                Err(_) if attempt < MAX_ATTEMPTS => attempt += 1,
                Err(e) => return Err(e),
            }
        }
    }
}

fn expand_tier_alias(
    provider: LlmProviderKind,
    configured: &str,
    default_tier: ModelTier,
) -> String {
    if configured.eq_ignore_ascii_case("small") {
        default_model_for_tier(provider, ModelTier::Small).to_string()
    } else if configured.eq_ignore_ascii_case("large") {
        default_model_for_tier(provider, default_tier).to_string()
    } else {
        configured.to_string()
    }
}

const fn default_model_for_tier(provider: LlmProviderKind, tier: ModelTier) -> &'static str {
    match (provider, tier) {
        // Claude Haiku 3.5 and Claude Sonnet 4 are retired (Feb and Jun 2026); calls to them fail.
        (LlmProviderKind::Anthropic, ModelTier::Small) => "claude-haiku-5-5",
        (LlmProviderKind::Anthropic, ModelTier::Large) => "claude-opus-5-5",
        (LlmProviderKind::Openai | LlmProviderKind::AzureOpenai, ModelTier::Small) => "gpt-4o-mini",
        (LlmProviderKind::Openai | LlmProviderKind::AzureOpenai, ModelTier::Large) => "gpt-4o",
        (LlmProviderKind::Bedrock, ModelTier::Small) => "anthropic.claude-haiku-5-5",
        (LlmProviderKind::Bedrock, ModelTier::Large) => "anthropic.claude-opus-5-5",
        (LlmProviderKind::Gemini, ModelTier::Small) => "gemini-2.5-flash",
        (LlmProviderKind::Gemini, ModelTier::Large) => "gemini-2.5-pro",
        (LlmProviderKind::Ollama, ModelTier::Small) => "qwen2.5-coder:7b",
        (LlmProviderKind::Ollama, ModelTier::Large) => "qwen2.5-coder:32b",
    }
}
