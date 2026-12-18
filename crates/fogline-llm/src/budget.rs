//! Pre-call token/cost estimation and monthly budget enforcement (`llm_usage`).

use std::sync::Mutex;

use fogline_core::policy::LlmProvider as LlmProviderKind;

use crate::{LlmError, LlmFeature, UsageRecord};

/// Pricing table (USD per 1M tokens) for estimating spend before and after calls.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ModelPricing {
    /// Cost per 1,000,000 input tokens in USD.
    pub input_per_million_usd: f64,
    /// Cost per 1,000,000 output tokens in USD.
    pub output_per_million_usd: f64,
}

impl ModelPricing {
    /// Estimate USD cost for a completion with `input_tokens` and `output_tokens`.
    #[must_use]
    #[allow(clippy::cast_precision_loss)]
    pub fn estimate_cost_usd(self, input_tokens: u64, output_tokens: u64) -> f64 {
        let in_cost = (input_tokens as f64 / 1_000_000.0) * self.input_per_million_usd.max(0.0);
        let out_cost = (output_tokens as f64 / 1_000_000.0) * self.output_per_million_usd.max(0.0);
        in_cost + out_cost
    }

    /// Default pricing heuristic by provider and model tier string.
    #[must_use]
    pub fn for_model(provider: LlmProviderKind, model: &str) -> Self {
        let lower = model.to_ascii_lowercase();
        if provider == LlmProviderKind::Ollama
            || lower.contains("local")
            || lower.contains("llama")
            || lower.contains("qwen")
        {
            return Self { input_per_million_usd: 0.0, output_per_million_usd: 0.0 };
        }
        // Current Anthropic list prices (USD per 1M tokens, Haiku 5.5 up to 100K-token prompts).
        if lower.contains("claude-haiku-5-5") {
            return Self { input_per_million_usd: 0.10, output_per_million_usd: 0.50 };
        }
        if lower.contains("claude-sonnet-5") {
            return Self { input_per_million_usd: 2.00, output_per_million_usd: 10.00 };
        }
        if lower.contains("claude-opus-5-5") {
            return Self { input_per_million_usd: 4.00, output_per_million_usd: 20.00 };
        }
        // `gemini` contains `mini`, so test the cheap-tier markers on whole name parts only.
        let small = lower.contains("haiku")
            || lower.split(['-', '.', ':', '/']).any(|part| part == "mini" || part == "small")
            || lower.contains("flash");
        if small {
            return Self { input_per_million_usd: 0.80, output_per_million_usd: 4.00 };
        }
        if provider == LlmProviderKind::Openai || lower.contains("gpt") {
            return Self { input_per_million_usd: 2.50, output_per_million_usd: 10.00 };
        }
        Self { input_per_million_usd: 3.00, output_per_million_usd: 15.00 }
    }
}

/// Conservative ~4 chars/token estimator used before an API call.
#[must_use]
pub fn estimate_tokens(text: &str) -> u64 {
    if text.is_empty() { 0 } else { (text.len() as u64).div_ceil(4).max(1) }
}

/// Decision returned by [`BudgetGuard::evaluate_call`].
#[derive(Debug, Clone, PartialEq)]
pub enum BudgetDecision {
    /// Proceed with the requested primary model.
    Allow {
        /// Selected model identifier.
        model: String,
        /// Estimated worst-case USD cost.
        estimated_cost_usd: f64,
    },
    /// Primary model exceeds remaining budget; downgrade to the cheaper fallback model.
    Fallback {
        /// Fallback model identifier.
        model: String,
        /// Estimated worst-case USD cost with the fallback model.
        estimated_cost_usd: f64,
    },
    /// Monthly cap is exhausted even for the fallback model.
    Skip {
        /// Estimated USD cost that exceeded remaining budget.
        estimated_cost_usd: f64,
        /// Remaining monthly USD budget.
        remaining_usd: f64,
    },
}

/// Thread-safe monthly LLM spend tracker and pre-call budget guard.
#[derive(Debug)]
pub struct BudgetGuard {
    monthly_budget_usd: f64,
    provider: LlmProviderKind,
    state: Mutex<BudgetState>,
}

#[derive(Debug, Default)]
struct BudgetState {
    spent_usd: f64,
    records: Vec<UsageRecord>,
}

impl BudgetGuard {
    /// Create a new [`BudgetGuard`] enforcing `monthly_budget_usd` for `provider`.
    #[must_use]
    pub fn new(provider: LlmProviderKind, monthly_budget_usd: f64) -> Self {
        Self {
            monthly_budget_usd: monthly_budget_usd.max(0.0),
            provider,
            state: Mutex::new(BudgetState::default()),
        }
    }

    /// Pre-seed already accrued monthly spend (for example loaded from `llm_usage` on startup).
    pub fn seed_spent_usd(&self, spent_usd: f64) {
        let mut guard = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.spent_usd = spent_usd.max(0.0);
    }

    /// Total USD recorded so far in this billing period.
    #[must_use]
    pub fn spent_usd(&self) -> f64 {
        let guard = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.spent_usd
    }

    /// Remaining USD budget (`>= 0.0`).
    #[must_use]
    pub fn remaining_usd(&self) -> f64 {
        (self.monthly_budget_usd - self.spent_usd()).max(0.0)
    }

    /// Return a snapshot of recorded [`UsageRecord`] entries.
    #[must_use]
    pub fn usage_log(&self) -> Vec<UsageRecord> {
        let guard = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.records.clone()
    }

    /// Check whether a call with `primary_model` fits the remaining budget, falling back to
    /// `fallback_model` if provided and affordable.
    #[must_use]
    pub fn evaluate_call(
        &self,
        primary_model: &str,
        fallback_model: Option<&str>,
        estimated_input_tokens: u64,
        max_output_tokens: u64,
    ) -> BudgetDecision {
        let remaining = self.remaining_usd();
        let primary_cost = ModelPricing::for_model(self.provider, primary_model)
            .estimate_cost_usd(estimated_input_tokens, max_output_tokens);
        if primary_cost <= remaining + f64::EPSILON {
            return BudgetDecision::Allow {
                model: primary_model.to_string(),
                estimated_cost_usd: primary_cost,
            };
        }

        if let Some(fb) = fallback_model
            && fb != primary_model
        {
            let fb_cost = ModelPricing::for_model(self.provider, fb)
                .estimate_cost_usd(estimated_input_tokens, max_output_tokens);
            if fb_cost <= remaining + f64::EPSILON {
                return BudgetDecision::Fallback {
                    model: fb.to_string(),
                    estimated_cost_usd: fb_cost,
                };
            }
        }

        BudgetDecision::Skip { estimated_cost_usd: primary_cost, remaining_usd: remaining }
    }

    /// Enforce budget pre-flight or fail with [`LlmError::BudgetExceeded`].
    ///
    /// # Errors
    ///
    /// Returns [`LlmError::BudgetExceeded`] if neither `primary_model` nor `fallback_model` fits.
    pub fn check_or_fallback(
        &self,
        primary_model: &str,
        fallback_model: Option<&str>,
        estimated_input_tokens: u64,
        max_output_tokens: u64,
    ) -> Result<String, LlmError> {
        match self.evaluate_call(
            primary_model,
            fallback_model,
            estimated_input_tokens,
            max_output_tokens,
        ) {
            BudgetDecision::Allow { model, .. } | BudgetDecision::Fallback { model, .. } => {
                Ok(model)
            }
            BudgetDecision::Skip { estimated_cost_usd, remaining_usd } => {
                Err(LlmError::BudgetExceeded { estimated_usd: estimated_cost_usd, remaining_usd })
            }
        }
    }

    /// Record a completed (or cached) call into the in-memory `llm_usage` log.
    pub fn record_usage(
        &self,
        feature: LlmFeature,
        model: &str,
        input_tokens: u64,
        output_tokens: u64,
        cached: bool,
    ) -> UsageRecord {
        let cost_usd = if cached {
            0.0
        } else {
            ModelPricing::for_model(self.provider, model)
                .estimate_cost_usd(input_tokens, output_tokens)
        };
        let record = UsageRecord {
            feature,
            provider: self.provider,
            model: model.to_string(),
            input_tokens,
            output_tokens,
            cost_usd,
            cached,
        };
        let mut guard = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.spent_usd += cost_usd;
        guard.records.push(record.clone());
        record
    }
}
