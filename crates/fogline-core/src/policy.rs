//! Policy model, built-in presets, cascade resolution, organization floors and JSON Schema.
//!
//! Every constant that affects scoring, gating, visibility or XP comes from a resolved [`Policy`],
//! never hard-coded in business logic.

mod floor;
mod presets;
mod ranges;
mod resolve;
mod types;

#[cfg(test)]
mod tests;

use schemars::{JsonSchema, Schema, schema_for};
use serde::{Deserialize, Serialize};

pub use floor::{OrgFloor, PolicyError};
pub use resolve::{PolicySource, ResolvedPolicy, resolve_policy};
pub use types::{
    Answerer, BriefingLayer, BriefingPolicy, BypassPolicy, CriticalityWeights,
    CriticalityWeightsLayer, DataLayer, DataPolicy, DeploymentMode, DigestCadence, GameLayer,
    GameMode, GamePolicy, GateCondition, GateMode, GateRule, HookLayer, HookPolicy,
    LeaderboardMode, LlmLayer, LlmPolicy, LlmProvider, NotifyChannel, NotifyLayer, NotifyPolicy,
    Platform, Policy, PolicyLayer, Preset, QuestionType, QuietHoursLayer, QuietHoursPolicy,
    ScoringConfig, ScoringLayer, SelfCheckLayer, SelfCheckPolicy, StreakLayer, StreakPolicy,
    VisibilityLayer, VisibilityLevel, VisibilityPolicy, Weekday, XpLayer, XpPolicy,
};

/// The core scoring constants a team can tune (see `.fogline.yml`).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ScoringPolicy {
    /// Days for a signal's weight to halve (forgetting).
    pub half_life_days: f64,
    /// Saturation constant: larger values need more evidence to reach a high score.
    pub tau: f64,
    /// Score at or above which a person counts as understanding a module.
    pub expert_threshold: f64,
    /// Minimum experts a critical module needs to count as covered.
    pub min_experts: u32,
}

impl ScoringPolicy {
    /// The Balanced preset, the default for new teams.
    pub const BALANCED: Self =
        Self { half_life_days: 90.0, tau: 2.0, expert_threshold: 0.6, min_experts: 2 };

    /// The Startup preset, tuned for smaller, fast-moving teams.
    pub const STARTUP: Self =
        Self { half_life_days: 60.0, tau: 1.5, expert_threshold: 0.5, min_experts: 1 };

    /// The Regulated preset, tuned for strict comprehension requirements.
    pub const REGULATED: Self =
        Self { half_life_days: 60.0, tau: 2.5, expert_threshold: 0.7, min_experts: 2 };
}

impl Default for ScoringPolicy {
    fn default() -> Self {
        Self::BALANCED
    }
}

/// Generate the JSON Schema for `.fogline.yml` and sparse policy layers ([`PolicyLayer`]).
#[must_use]
pub fn policy_layer_json_schema() -> Schema {
    schema_for!(PolicyLayer)
}

/// Generate the JSON Schema for a fully resolved [`Policy`].
#[must_use]
pub fn policy_json_schema() -> Schema {
    schema_for!(Policy)
}

/// Generate the JSON Schema for organization policy floors ([`OrgFloor`]).
#[must_use]
pub fn org_floor_json_schema() -> Schema {
    schema_for!(OrgFloor)
}
