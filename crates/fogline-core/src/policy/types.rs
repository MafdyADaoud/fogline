//! Typed configuration model for `.fogline.yml` and team/org policy layers.

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::SignalKind;

/// Built-in policy preset names.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
#[derive(Default)]
pub enum Preset {
    /// Fast-moving startup defaults (lighter thresholds, still private by default).
    Startup,
    /// Recommended defaults for most teams.
    #[default]
    Balanced,
    /// Stricter thresholds and review gates for regulated environments.
    Regulated,
}

/// Code hosting platform integration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema, Default)]
#[serde(rename_all = "snake_case")]
pub enum Platform {
    /// GitHub (App or Action mode).
    #[default]
    Github,
    /// GitLab (cloud or self-managed).
    Gitlab,
    /// Bitbucket.
    Bitbucket,
    /// Azure DevOps (cloud or server).
    AzureDevops,
}

/// Deployment mode for Fogline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema, Default)]
#[serde(rename_all = "snake_case")]
pub enum DeploymentMode {
    /// Hosted Fogline `SaaS`.
    Saas,
    /// Stateless CI/CLI mode sending no code off the runner.
    #[default]
    CiOnly,
    /// Self-hosted server mode.
    SelfHosted,
}

/// Supported LLM providers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema, Default)]
#[serde(rename_all = "snake_case")]
pub enum LlmProvider {
    /// Anthropic Claude API.
    #[default]
    Anthropic,
    /// `OpenAI` API.
    Openai,
    /// Azure `OpenAI` Service.
    AzureOpenai,
    /// AWS Bedrock.
    Bedrock,
    /// Google Gemini API.
    Gemini,
    /// Local Ollama server (OpenAI-compatible).
    Ollama,
}

/// Resolved LLM configuration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct LlmPolicy {
    /// Active LLM provider.
    pub provider: LlmProvider,
    /// Name of the environment variable holding the provider API key.
    pub key_env: String,
    /// Model tier mapping (for example `triage`, `questions`, `judge`).
    pub models: BTreeMap<String, String>,
    /// Monthly LLM spend cap in USD.
    pub monthly_budget_usd: f64,
}

/// Partial LLM configuration layer (maps merge key by key).
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, JsonSchema)]
pub struct LlmLayer {
    /// Override the LLM provider.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<LlmProvider>,
    /// Override the API key environment variable name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_env: Option<String>,
    /// Model tier entries to merge key by key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub models: Option<BTreeMap<String, String>>,
    /// Override the monthly spend cap in USD.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub monthly_budget_usd: Option<f64>,
}

/// Individual score visibility level: a strict ladder where each level includes everyone
/// the one before it does (`private < lead < team < public`).
///
/// The policy level is a cap, never a grant: a member's scores are shown at the narrower of the
/// policy's level and the level that member has consented to.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    JsonSchema,
    Default,
)]
#[serde(rename_all = "snake_case")]
pub enum VisibilityLevel {
    /// Visible only to the individual developer (non-negotiable default).
    #[default]
    Private,
    /// Also visible to the member's own team lead(s) and org admins (with consent).
    Lead,
    /// Also visible to everyone on the member's team, including its leads and org admins
    /// (with consent).
    Team,
    /// Visible to everyone in the organization (with consent).
    Public,
}

/// Resolved visibility and consent policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct VisibilityPolicy {
    /// Maximum visibility of individual scores, answers and XP.
    pub individual: VisibilityLevel,
    /// Whether new members are asked for their consent during onboarding.
    ///
    /// This never widens visibility: each member's own consent is always required
    /// before their data is shown beyond `private`, whatever this says. When `false`,
    /// new members simply aren't prompted and stay private until they opt in
    /// themselves. Takes effect once onboarding ships (P3-04).
    pub require_consent: bool,
}

/// Partial visibility configuration layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct VisibilityLayer {
    /// Override individual visibility level.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub individual: Option<VisibilityLevel>,
    /// Override whether new members are asked for consent during onboarding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub require_consent: Option<bool>,
}

/// Supported self-check question formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum QuestionType {
    /// Ask the developer to explain intent or behaviour.
    Explain,
    /// Ask the developer to predict runtime output or state transitions.
    PredictOutput,
    /// Ask the developer to locate a bug or edge case.
    SpotTheBug,
}

/// Who answers self-checks on a pull request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema, Default)]
#[serde(rename_all = "snake_case")]
pub enum Answerer {
    /// Pull request author.
    #[default]
    Author,
    /// Pull request reviewer.
    Reviewer,
    /// Both author and reviewer.
    Both,
}

/// Resolved self-check configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SelfCheckPolicy {
    /// Number of questions asked per self-check, at least 1.
    #[schemars(range(min = 1))]
    pub questions: u32,
    /// Enabled question formats.
    pub types: Vec<QuestionType>,
    /// Who answers the self-check.
    pub answerer: Answerer,
    /// Optional time limit in seconds (`None` = untimed).
    pub time_box_seconds: Option<u32>,
    /// ISO language code for questions and feedback (`en`, `ar`, ...).
    pub language: String,
}

/// Partial self-check configuration layer.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct SelfCheckLayer {
    /// Override question count.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 1))]
    pub questions: Option<u32>,
    /// Replace question formats.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub types: Option<Vec<QuestionType>>,
    /// Append question formats.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub types_add: Option<Vec<QuestionType>>,
    /// Override who answers the self-check.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answerer: Option<Answerer>,
    /// Override optional time box in seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time_box_seconds: Option<u32>,
    /// Override language code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub language: Option<String>,
}

/// Merge gate enforcement mode, ordered from most permissive to strictest.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    JsonSchema,
    Default,
)]
#[serde(rename_all = "snake_case")]
pub enum GateMode {
    /// Gate disabled.
    Off,
    /// Check passes and posts guidance only.
    #[default]
    Advisory,
    /// Check warns/blocks unless bypassed or self-check completed.
    SoftBlock,
    /// Check blocks merge until comprehension requirements pass.
    HardBlock,
}

/// Trigger thresholds for a merge gate rule.
#[derive(Debug, Clone, Copy, PartialEq, Default, Serialize, Deserialize, JsonSchema)]
pub struct GateCondition {
    /// Trigger when AI-written share is at or above this fraction (0..=1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ai_share_gte: Option<f64>,
    /// Trigger when total changed lines are at or above this count.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub or_size_gte: Option<u32>,
}

/// Bypass policy for a merge gate rule.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct BypassPolicy {
    /// Roles permitted to invoke `/fogline bypass <reason>`.
    #[serde(default)]
    pub roles: Vec<String>,
    /// Whether an audit reason is mandatory on bypass.
    #[serde(default)]
    pub reason_required: bool,
}

/// A path-scoped merge gate rule.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct GateRule {
    /// Human-readable gate rule identifier.
    pub name: String,
    /// Path globs matched by this gate.
    pub paths: Vec<String>,
    /// Optional trigger condition.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub when: Option<GateCondition>,
    /// Gate enforcement mode.
    pub mode: GateMode,
    /// Optional bypass configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bypass: Option<BypassPolicy>,
}

/// Weights for computing module criticality (Formula 4 in `docs/PLAN.md`), each 0 or more.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct CriticalityWeights {
    /// Weight `a` applied to normalised churn.
    #[schemars(schema_with = "super::ranges::non_negative")]
    pub churn: f64,
    /// Weight `b` applied to normalised incidents.
    #[schemars(schema_with = "super::ranges::non_negative")]
    pub incidents: f64,
    /// Weight `c` applied to normalised fan-in.
    #[schemars(schema_with = "super::ranges::non_negative")]
    pub fanin: f64,
}

/// Partial criticality weights layer (merges field by field).
#[derive(Debug, Clone, Copy, PartialEq, Default, Serialize, Deserialize, JsonSchema)]
pub struct CriticalityWeightsLayer {
    /// Override churn weight `a`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "super::ranges::non_negative_opt")]
    pub churn: Option<f64>,
    /// Override incident weight `b`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "super::ranges::non_negative_opt")]
    pub incidents: Option<f64>,
    /// Override fan-in weight `c`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "super::ranges::non_negative_opt")]
    pub fanin: Option<f64>,
}

/// Resolved scoring configuration including signal weights, criticality weights and critical path globs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ScoringConfig {
    /// Days for a signal's weight to halve (forgetting half-life `H`). Must be greater than 0.
    #[schemars(schema_with = "super::ranges::positive")]
    pub half_life_days: f64,
    /// Saturation constant `tau`. Must be greater than 0.
    #[schemars(schema_with = "super::ranges::positive")]
    pub tau: f64,
    /// Score at or above which a person counts as an expert (`theta`), in `(0, 1]`.
    #[schemars(schema_with = "super::ranges::unit")]
    pub expert_threshold: f64,
    /// Minimum experts a critical module needs (`E`), at least 1.
    #[schemars(range(min = 1))]
    pub min_experts: u32,
    /// Criticality at or above which a module counts as critical. Modules matching
    /// `critical_paths` are floored at this value. Defaults to `0.5` when a serialized config
    /// predates the field.
    #[serde(default = "default_critical_threshold")]
    #[schemars(schema_with = "super::ranges::unit")]
    pub critical_threshold: f64,
    /// Glob patterns for modules forced critical regardless of heuristics.
    pub critical_paths: Vec<String>,
    /// Per-signal-kind weights `w`, each 0 or more.
    #[schemars(schema_with = "super::ranges::weights")]
    pub weights: BTreeMap<SignalKind, f64>,
    /// Weights `a`, `b`, `c` for module criticality.
    pub criticality_weights: CriticalityWeights,
}

/// Default criticality threshold (`0.5`) shared by every preset.
#[must_use]
pub const fn default_critical_threshold() -> f64 {
    0.5
}

impl ScoringConfig {
    /// Look up the effective weight `w` for a [`SignalKind`], falling back to its preset default.
    #[must_use]
    pub fn weight_for(&self, kind: SignalKind) -> f64 {
        self.weights.get(&kind).copied().unwrap_or_else(|| kind.default_weight())
    }

    /// Extract the lightweight [`crate::ScoringPolicy`] constants used by core scoring functions.
    #[must_use]
    pub const fn to_scoring_policy(&self) -> crate::ScoringPolicy {
        crate::ScoringPolicy {
            half_life_days: self.half_life_days,
            tau: self.tau,
            expert_threshold: self.expert_threshold,
            min_experts: self.min_experts,
        }
    }
}

/// Partial scoring configuration layer.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, JsonSchema)]
pub struct ScoringLayer {
    /// Override forgetting half-life in days.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "super::ranges::positive_opt")]
    pub half_life_days: Option<f64>,
    /// Override saturation constant `tau`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "super::ranges::positive_opt")]
    pub tau: Option<f64>,
    /// Override expert score threshold `theta`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "super::ranges::unit_opt")]
    pub expert_threshold: Option<f64>,
    /// Override minimum experts per critical module `E`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 1))]
    pub min_experts: Option<u32>,
    /// Override the criticality threshold for critical modules, in `(0, 1]`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "super::ranges::unit_opt")]
    pub critical_threshold: Option<f64>,
    /// Replace critical path globs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub critical_paths: Option<Vec<String>>,
    /// Append critical path globs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub critical_paths_add: Option<Vec<String>>,
    /// Per-signal-kind weight overrides to merge key by key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "super::ranges::weights_opt")]
    pub weights: Option<BTreeMap<SignalKind, f64>>,
    /// Criticality weight overrides to merge key by key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub criticality_weights: Option<CriticalityWeightsLayer>,
}

/// Gamification mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema, Default)]
#[serde(rename_all = "snake_case")]
pub enum GameMode {
    /// Emphasize shared coverage and team milestones.
    #[default]
    Cooperative,
    /// Emphasize competitive quests and bounties.
    Competitive,
}

/// Leaderboard visibility mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema, Default)]
#[serde(rename_all = "snake_case")]
pub enum LeaderboardMode {
    /// Disable leaderboards.
    None,
    /// Show team-level aggregates only.
    #[default]
    TeamOnly,
    /// Include only members who explicitly opted in.
    IndividualOptIn,
}

/// Streak calculation policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct StreakPolicy {
    /// Whether non-working days are excluded from streak breaks.
    pub respect_working_week: bool,
    /// Grace days allowed per streak window.
    pub grace_days: u32,
}

/// Partial streak configuration layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct StreakLayer {
    /// Override whether working week days are respected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub respect_working_week: Option<bool>,
    /// Override grace days.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grace_days: Option<u32>,
}

/// XP and level constants (`docs/PLAN.md`, "Gamification engine").
///
/// `XP_s = round(base * w * q / (1 + n / same_day_divisor))`, where `n` counts earlier signals
/// of the same kind that day; level `L` needs a cumulative `level_base * L^level_exponent` XP.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct XpPolicy {
    /// XP for one full-weight, full-quality signal. Must be greater than 0.
    #[schemars(schema_with = "super::ranges::positive")]
    pub base: f64,
    /// Divisor in the same-day diminishing-returns factor `1 / (1 + n / d)`. Must be greater
    /// than 0.
    #[schemars(schema_with = "super::ranges::positive")]
    pub same_day_divisor: f64,
    /// Cumulative XP for level 1. Must be 1 or more.
    #[schemars(schema_with = "super::ranges::at_least_one_f64")]
    pub level_base: f64,
    /// Exponent of the level curve. Must be 1 or more, so every level costs more XP than the
    /// one before it.
    #[schemars(schema_with = "super::ranges::at_least_one_f64")]
    pub level_exponent: f64,
}

impl Default for XpPolicy {
    fn default() -> Self {
        Self { base: 10.0, same_day_divisor: 3.0, level_base: 100.0, level_exponent: 1.5 }
    }
}

/// Partial XP configuration layer.
#[derive(Debug, Clone, Copy, PartialEq, Default, Serialize, Deserialize, JsonSchema)]
pub struct XpLayer {
    /// Override XP per full signal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "super::ranges::positive_opt")]
    pub base: Option<f64>,
    /// Override the same-day divisor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "super::ranges::positive_opt")]
    pub same_day_divisor: Option<f64>,
    /// Override XP for level 1.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "super::ranges::at_least_one_f64_opt")]
    pub level_base: Option<f64>,
    /// Override the level-curve exponent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "super::ranges::at_least_one_f64_opt")]
    pub level_exponent: Option<f64>,
}

/// Resolved gamification policy.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct GamePolicy {
    /// Cooperative or competitive gamification mode.
    pub mode: GameMode,
    /// Leaderboard visibility mode.
    pub leaderboards: LeaderboardMode,
    /// Length of a season in weeks.
    pub season_weeks: u32,
    /// Streak behaviour.
    pub streaks: StreakPolicy,
    /// XP and level constants.
    #[serde(default)]
    pub xp: XpPolicy,
}

/// Partial gamification configuration layer.
#[derive(Debug, Clone, Copy, PartialEq, Default, Serialize, Deserialize, JsonSchema)]
pub struct GameLayer {
    /// Override gamification mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<GameMode>,
    /// Override leaderboard mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub leaderboards: Option<LeaderboardMode>,
    /// Override season length in weeks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub season_weeks: Option<u32>,
    /// Partial streak overrides.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub streaks: Option<StreakLayer>,
    /// Partial XP overrides.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xp: Option<XpLayer>,
}

/// Notification channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum NotifyChannel {
    /// Slack workspace digest.
    Slack,
    /// Microsoft Teams channel.
    Teams,
    /// Discord channel.
    Discord,
}

/// Digest cadence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema, Default)]
#[serde(rename_all = "snake_case")]
pub enum DigestCadence {
    /// Digests disabled.
    Off,
    /// Daily digest.
    Daily,
    /// Weekly digest.
    #[default]
    Weekly,
}

/// Day of the working week.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Weekday {
    /// Monday.
    Mon,
    /// Tuesday.
    Tue,
    /// Wednesday.
    Wed,
    /// Thursday.
    Thu,
    /// Friday.
    Fri,
    /// Saturday.
    Sat,
    /// Sunday.
    Sun,
}

/// Quiet-hours window for team digests in a fixed UTC offset.
///
/// When `start_hour > end_hour`, the quiet window wraps overnight (for example `18..9` blocks
/// 18:00–23:59 and 00:00–08:59). When `start_hour < end_hour`, it blocks a daytime range
/// `[start_hour, end_hour)`. When `start_hour == end_hour`, quiet hours are disabled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct QuietHoursPolicy {
    /// Local hour (`0..=23`) when quiet hours begin (inclusive).
    #[schemars(range(min = 0, max = 23))]
    pub start_hour: u8,
    /// Local hour (`0..=23`) when quiet hours end (exclusive).
    #[schemars(range(min = 0, max = 23))]
    pub end_hour: u8,
    /// Fixed UTC offset in minutes (`-720..=840`, for example `120` for UTC+02:00).
    #[schemars(range(min = -720, max = 840))]
    pub utc_offset_minutes: i16,
}

impl Default for QuietHoursPolicy {
    fn default() -> Self {
        Self { start_hour: 18, end_hour: 9, utc_offset_minutes: 0 }
    }
}

/// Partial quiet-hours configuration layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct QuietHoursLayer {
    /// Override quiet-hours start hour (`0..=23`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 0, max = 23))]
    pub start_hour: Option<u8>,
    /// Override quiet-hours end hour (`0..=23`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 0, max = 23))]
    pub end_hour: Option<u8>,
    /// Override fixed UTC offset in minutes (`-720..=840`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = -720, max = 840))]
    pub utc_offset_minutes: Option<i16>,
}

/// Resolved notification policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct NotifyPolicy {
    /// Optional chat channel for team-level digests.
    pub channel: Option<NotifyChannel>,
    /// Digest frequency.
    pub digest: DigestCadence,
    /// Configured working days for quiet-hours and streak calculations.
    pub working_week: Vec<Weekday>,
    /// Local quiet hours during which digests are deferred.
    #[serde(default)]
    pub quiet_hours: QuietHoursPolicy,
}

/// Partial notification configuration layer.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct NotifyLayer {
    /// Override notification channel.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel: Option<NotifyChannel>,
    /// Override digest cadence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest: Option<DigestCadence>,
    /// Replace working week days.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub working_week: Option<Vec<Weekday>>,
    /// Append working week days.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub working_week_add: Option<Vec<Weekday>>,
    /// Partial quiet-hours overrides.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quiet_hours: Option<QuietHoursLayer>,
}

/// Resolved data retention and storage policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DataPolicy {
    /// Signal and history retention window in months.
    pub retention_months: u32,
    /// Whether source code snippets may be stored (must default to `false`).
    pub store_snippets: bool,
}

/// Partial data retention configuration layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct DataLayer {
    /// Override retention months.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retention_months: Option<u32>,
    /// Override snippet storage setting.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub store_snippets: Option<bool>,
}

/// Resolved PR briefing comment configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BriefingPolicy {
    /// Whether Fogline posts and updates PR briefing comments.
    pub enabled: bool,
    /// Minimum total changed lines (`additions + deletions`) required to post a briefing.
    pub min_changed_lines: u32,
}

impl Default for BriefingPolicy {
    fn default() -> Self {
        Self { enabled: true, min_changed_lines: 50 }
    }
}

/// Partial PR briefing configuration layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct BriefingLayer {
    /// Override whether PR briefing comments are enabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    /// Override minimum changed lines required to post a briefing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_changed_lines: Option<u32>,
}

/// Resolved agent-hook configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct HookPolicy {
    /// Minimum changed lines in an agent session before `fogline hook <agent> --event stop`
    /// offers a non-blocking teach-back (critical modules always trigger regardless of line count).
    /// Must be at least 1.
    #[schemars(range(min = 1))]
    pub teach_back_min_lines: u32,
}

impl Default for HookPolicy {
    fn default() -> Self {
        Self { teach_back_min_lines: 150 }
    }
}

/// Partial agent-hook configuration layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct HookLayer {
    /// Override minimum changed lines before offering a teach-back at session stop.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 1))]
    pub teach_back_min_lines: Option<u32>,
}

/// Complete resolved policy produced by cascading preset and layers.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Policy {
    /// Schema version (currently `1`).
    pub version: u32,
    /// Base preset name.
    pub preset: Preset,
    /// Code hosting platform.
    pub platform: Platform,
    /// Deployment mode.
    pub mode: DeploymentMode,
    /// LLM provider, model tiers and budget cap.
    pub llm: LlmPolicy,
    /// Visibility and consent defaults.
    pub visibility: VisibilityPolicy,
    /// PR briefing comment settings.
    #[serde(default)]
    pub briefing: BriefingPolicy,
    /// Self-check configuration.
    pub selfcheck: SelfCheckPolicy,
    /// Agent-hook settings.
    #[serde(default)]
    pub hooks: HookPolicy,
    /// Path-scoped merge gates.
    pub gates: Vec<GateRule>,
    /// Scoring parameters, signal weights and critical path globs.
    pub scoring: ScoringConfig,
    /// Gamification settings.
    pub game: GamePolicy,
    /// Team notification settings.
    pub notify: NotifyPolicy,
    /// Data retention and snippet storage rules.
    pub data: DataPolicy,
}

/// Sparse policy layer used in `.fogline.yml`, org/team policies and path overrides.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, JsonSchema)]
pub struct PolicyLayer {
    /// Schema version (currently `1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<u32>,
    /// Base preset selected by this layer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preset: Option<Preset>,
    /// Code hosting platform override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<Platform>,
    /// Deployment mode override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<DeploymentMode>,
    /// Partial LLM overrides.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub llm: Option<LlmLayer>,
    /// Partial visibility overrides.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub visibility: Option<VisibilityLayer>,
    /// Partial PR briefing overrides.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub briefing: Option<BriefingLayer>,
    /// Partial self-check overrides.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selfcheck: Option<SelfCheckLayer>,
    /// Partial agent-hook overrides.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hooks: Option<HookLayer>,
    /// Replace merge gate rules.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gates: Option<Vec<GateRule>>,
    /// Append merge gate rules.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gates_add: Option<Vec<GateRule>>,
    /// Partial scoring overrides.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scoring: Option<ScoringLayer>,
    /// Partial gamification overrides.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub game: Option<GameLayer>,
    /// Partial notification overrides.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notify: Option<NotifyLayer>,
    /// Partial data retention overrides.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<DataLayer>,
}
