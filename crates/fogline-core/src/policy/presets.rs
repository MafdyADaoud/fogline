//! Built-in policy presets (`startup`, `balanced`, `regulated`).

use std::collections::BTreeMap;

use super::types::{
    Answerer, BriefingPolicy, BypassPolicy, CriticalityWeights, DataPolicy, DeploymentMode,
    DigestCadence, GameMode, GamePolicy, GateCondition, GateMode, GateRule, HookPolicy,
    LeaderboardMode, LlmPolicy, LlmProvider, NotifyChannel, NotifyPolicy, Platform, Policy, Preset,
    QuestionType, QuietHoursPolicy, ScoringConfig, SelfCheckPolicy, StreakPolicy, VisibilityLevel,
    VisibilityPolicy, Weekday, XpPolicy,
};
use crate::SignalKind;

fn default_weights() -> BTreeMap<SignalKind, f64> {
    SignalKind::ALL.into_iter().map(|kind| (kind, kind.default_weight())).collect()
}

fn default_llm_models() -> BTreeMap<String, String> {
    BTreeMap::from([
        ("triage".to_string(), "small".to_string()),
        ("questions".to_string(), "large".to_string()),
        ("judge".to_string(), "large".to_string()),
    ])
}

fn standard_working_week() -> Vec<Weekday> {
    vec![Weekday::Mon, Weekday::Tue, Weekday::Wed, Weekday::Thu, Weekday::Fri]
}

impl Policy {
    /// Construct the full starting [`Policy`] for a built-in [`Preset`].
    ///
    /// Privacy defaults (`visibility.individual = private`, `visibility.require_consent = true`
    /// so new members are asked for consent during onboarding, `data.store_snippets = false`)
    /// hold across all presets.
    #[must_use]
    pub fn from_preset(preset: Preset) -> Self {
        let mut base = Self {
            version: 1,
            preset,
            platform: Platform::Github,
            mode: DeploymentMode::CiOnly,
            llm: LlmPolicy {
                provider: LlmProvider::Anthropic,
                key_env: "FOGLINE_LLM_KEY".to_string(),
                models: default_llm_models(),
                monthly_budget_usd: 50.0,
            },
            visibility: VisibilityPolicy {
                individual: VisibilityLevel::Private,
                require_consent: true,
            },
            briefing: BriefingPolicy::default(),
            selfcheck: SelfCheckPolicy {
                questions: 3,
                types: vec![
                    QuestionType::Explain,
                    QuestionType::PredictOutput,
                    QuestionType::SpotTheBug,
                ],
                answerer: Answerer::Author,
                time_box_seconds: None,
                language: "en".to_string(),
            },
            hooks: HookPolicy::default(),
            gates: vec![GateRule {
                name: "default".to_string(),
                paths: vec!["**".to_string()],
                when: None,
                mode: GateMode::Advisory,
                bypass: None,
            }],
            scoring: ScoringConfig {
                half_life_days: 90.0,
                tau: 2.0,
                expert_threshold: 0.6,
                min_experts: 2,
                critical_threshold: super::types::default_critical_threshold(),
                critical_paths: Vec::new(),
                weights: default_weights(),
                criticality_weights: CriticalityWeights { churn: 0.4, incidents: 0.4, fanin: 0.2 },
            },
            game: GamePolicy {
                mode: GameMode::Cooperative,
                leaderboards: LeaderboardMode::TeamOnly,
                season_weeks: 12,
                streaks: StreakPolicy { respect_working_week: true, grace_days: 2 },
                xp: XpPolicy::default(),
            },
            notify: NotifyPolicy {
                channel: Some(NotifyChannel::Slack),
                digest: DigestCadence::Weekly,
                working_week: standard_working_week(),
                quiet_hours: QuietHoursPolicy::default(),
            },
            data: DataPolicy { retention_months: 12, store_snippets: false },
        };

        match preset {
            Preset::Balanced => {}
            Preset::Startup => {
                base.briefing.min_changed_lines = 100;
                base.selfcheck.questions = 2;
                base.selfcheck.types = vec![QuestionType::Explain, QuestionType::SpotTheBug];
                base.scoring.half_life_days = 60.0;
                base.scoring.tau = 1.5;
                base.scoring.expert_threshold = 0.5;
                base.scoring.min_experts = 1;
                base.game.season_weeks = 8;
                base.game.streaks.grace_days = 3;
                base.data.retention_months = 6;
            }
            Preset::Regulated => {
                base.briefing.min_changed_lines = 20;
                base.selfcheck.questions = 4;
                base.selfcheck.answerer = Answerer::Both;
                base.selfcheck.time_box_seconds = Some(600);
                base.gates = vec![GateRule {
                    name: "default".to_string(),
                    paths: vec!["**".to_string()],
                    when: Some(GateCondition { ai_share_gte: Some(0.3), or_size_gte: Some(150) }),
                    mode: GateMode::SoftBlock,
                    bypass: Some(BypassPolicy {
                        roles: vec!["lead".to_string()],
                        reason_required: true,
                    }),
                }];
                base.scoring.half_life_days = 60.0;
                base.scoring.tau = 2.5;
                base.scoring.expert_threshold = 0.7;
                base.scoring.min_experts = 2;
                base.game.leaderboards = LeaderboardMode::None;
                base.data.retention_months = 24;
            }
        }

        base
    }
}

impl Default for Policy {
    fn default() -> Self {
        Self::from_preset(Preset::Balanced)
    }
}
