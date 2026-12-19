use std::collections::BTreeMap;

use super::types::{
    BypassPolicy, CriticalityWeightsLayer, DataLayer, DeploymentMode, DigestCadence, GameLayer,
    GameMode, GateCondition, GateMode, GateRule, LeaderboardMode, LlmLayer, LlmProvider,
    NotifyChannel, NotifyLayer, Platform, QuestionType, ScoringLayer, SelfCheckLayer, StreakLayer,
    VisibilityLayer, Weekday, XpLayer,
};
use super::{
    OrgFloor, Policy, PolicyError, PolicyLayer, PolicySource, Preset, ScoringPolicy,
    VisibilityLevel, resolve_policy,
};
use crate::{Signal, SignalKind, evidence_with_config};

#[test]
fn presets_preserve_privacy_defaults_and_distinct_scoring() {
    for preset in [Preset::Startup, Preset::Balanced, Preset::Regulated] {
        let p = Policy::from_preset(preset);
        assert_eq!(p.version, 1);
        assert_eq!(p.preset, preset);
        assert_eq!(p.visibility.individual, VisibilityLevel::Private);
        assert!(p.visibility.require_consent);
        assert!(!p.data.store_snippets);
    }

    let startup = Policy::from_preset(Preset::Startup);
    assert_eq!(startup.scoring.to_scoring_policy(), ScoringPolicy::STARTUP);

    let balanced = Policy::from_preset(Preset::Balanced);
    assert_eq!(balanced.scoring.to_scoring_policy(), ScoringPolicy::BALANCED);

    let regulated = Policy::from_preset(Preset::Regulated);
    assert_eq!(regulated.scoring.to_scoring_policy(), ScoringPolicy::REGULATED);
    assert_eq!(regulated.gates[0].mode, GateMode::SoftBlock);
    assert_eq!(regulated.game.leaderboards, LeaderboardMode::None);
}

#[test]
fn cascade_order_more_specific_layer_wins_and_records_provenance() {
    let layers = vec![
        (
            PolicySource::Org,
            PolicyLayer {
                scoring: Some(ScoringLayer {
                    half_life_days: Some(75.0),
                    min_experts: Some(3),
                    ..Default::default()
                }),
                ..Default::default()
            },
        ),
        (
            PolicySource::Team,
            PolicyLayer {
                scoring: Some(ScoringLayer { half_life_days: Some(60.0), ..Default::default() }),
                ..Default::default()
            },
        ),
        (
            PolicySource::Repo,
            PolicyLayer {
                scoring: Some(ScoringLayer { half_life_days: Some(45.0), ..Default::default() }),
                ..Default::default()
            },
        ),
        (
            PolicySource::Path("src/payments/**".to_string()),
            PolicyLayer {
                scoring: Some(ScoringLayer { half_life_days: Some(30.0), ..Default::default() }),
                ..Default::default()
            },
        ),
    ];

    let resolved = resolve_policy(Preset::Balanced, &layers, None).expect("resolve cascade");
    assert!((resolved.policy.scoring.half_life_days - 30.0).abs() < f64::EPSILON);
    assert_eq!(resolved.policy.scoring.min_experts, 3);
    assert!((resolved.policy.scoring.expert_threshold - 0.6).abs() < f64::EPSILON);

    assert_eq!(
        resolved.source_of("scoring.half_life_days"),
        Some(&PolicySource::Path("src/payments/**".to_string()))
    );
    assert_eq!(resolved.source_of("scoring.min_experts"), Some(&PolicySource::Org));
    assert_eq!(
        resolved.source_of("scoring.expert_threshold"),
        Some(&PolicySource::Preset(Preset::Balanced))
    );
}

#[test]
fn out_of_order_layers_are_rejected() {
    let layers = vec![
        (PolicySource::Repo, PolicyLayer::default()),
        (PolicySource::Org, PolicyLayer::default()),
    ];
    let err = resolve_policy(Preset::Balanced, &layers, None).expect_err("reject invalid order");
    assert_eq!(
        err,
        PolicyError::InvalidLayerOrder { previous: PolicySource::Repo, current: PolicySource::Org }
    );
}

#[test]
fn maps_merge_key_by_key_without_dropping_siblings() {
    let layers = vec![
        (
            PolicySource::Org,
            PolicyLayer {
                llm: Some(LlmLayer {
                    models: Some(BTreeMap::from([("triage".to_string(), "medium".to_string())])),
                    ..Default::default()
                }),
                scoring: Some(ScoringLayer {
                    weights: Some(BTreeMap::from([(SignalKind::ExplainBack, 0.95)])),
                    criticality_weights: Some(CriticalityWeightsLayer {
                        churn: Some(0.5),
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
                ..Default::default()
            },
        ),
        (
            PolicySource::Repo,
            PolicyLayer {
                llm: Some(LlmLayer {
                    models: Some(BTreeMap::from([(
                        "questions".to_string(),
                        "reasoning".to_string(),
                    )])),
                    ..Default::default()
                }),
                scoring: Some(ScoringLayer {
                    weights: Some(BTreeMap::from([(SignalKind::TeachBack, 0.7)])),
                    criticality_weights: Some(CriticalityWeightsLayer {
                        fanin: Some(0.3),
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
                ..Default::default()
            },
        ),
    ];

    let resolved = resolve_policy(Preset::Balanced, &layers, None).expect("merge maps");
    assert_eq!(resolved.policy.llm.models.get("triage").map(String::as_str), Some("medium"));
    assert_eq!(resolved.policy.llm.models.get("questions").map(String::as_str), Some("reasoning"));
    assert_eq!(resolved.policy.llm.models.get("judge").map(String::as_str), Some("large"));
    assert_eq!(resolved.source_of("llm.models.triage"), Some(&PolicySource::Org));
    assert_eq!(resolved.source_of("llm.models.questions"), Some(&PolicySource::Repo));
    assert_eq!(
        resolved.source_of("llm.models.judge"),
        Some(&PolicySource::Preset(Preset::Balanced))
    );

    assert!((resolved.policy.scoring.weight_for(SignalKind::ExplainBack) - 0.95).abs() < 1e-9);
    assert!((resolved.policy.scoring.weight_for(SignalKind::TeachBack) - 0.7).abs() < 1e-9);
    assert!((resolved.policy.scoring.weight_for(SignalKind::IncidentFix) - 1.0).abs() < 1e-9);
    assert_eq!(resolved.source_of("scoring.weights.explain_back"), Some(&PolicySource::Org));
    assert_eq!(resolved.source_of("scoring.weights.teach_back"), Some(&PolicySource::Repo));
    assert_eq!(
        resolved.source_of("scoring.weights.incident_fix"),
        Some(&PolicySource::Preset(Preset::Balanced))
    );

    assert!((resolved.policy.scoring.criticality_weights.churn - 0.5).abs() < 1e-9);
    assert!((resolved.policy.scoring.criticality_weights.incidents - 0.4).abs() < 1e-9);
    assert!((resolved.policy.scoring.criticality_weights.fanin - 0.3).abs() < 1e-9);

    let ev = evidence_with_config(
        &[Signal {
            kind: SignalKind::TeachBack,
            quality: 1.0,
            age_days: 0.0,
            lines_changed_since: 0,
        }],
        100,
        &resolved.policy.scoring,
    );
    assert!((ev - 0.7).abs() < 1e-9);
}

#[test]
fn lists_replace_unless_suffixed_with_add() {
    let hard_gate = GateRule {
        name: "payments-hard-gate".to_string(),
        paths: vec!["src/payments/**".to_string()],
        when: Some(GateCondition { ai_share_gte: Some(0.5), or_size_gte: Some(300) }),
        mode: GateMode::HardBlock,
        bypass: Some(BypassPolicy { roles: vec!["lead".to_string()], reason_required: true }),
    };

    let layers = vec![
        (
            PolicySource::Org,
            PolicyLayer {
                scoring: Some(ScoringLayer {
                    critical_paths: Some(vec!["src/core/**".to_string()]),
                    ..Default::default()
                }),
                notify: Some(NotifyLayer {
                    working_week: Some(vec![Weekday::Mon, Weekday::Tue, Weekday::Wed]),
                    ..Default::default()
                }),
                ..Default::default()
            },
        ),
        (
            PolicySource::Team,
            PolicyLayer {
                scoring: Some(ScoringLayer {
                    critical_paths_add: Some(vec!["src/auth/**".to_string()]),
                    ..Default::default()
                }),
                selfcheck: Some(SelfCheckLayer {
                    types: Some(vec![QuestionType::Explain]),
                    ..Default::default()
                }),
                notify: Some(NotifyLayer {
                    working_week_add: Some(vec![Weekday::Thu, Weekday::Sat]),
                    ..Default::default()
                }),
                gates_add: Some(vec![hard_gate]),
                ..Default::default()
            },
        ),
        (
            PolicySource::Repo,
            PolicyLayer {
                selfcheck: Some(SelfCheckLayer {
                    types_add: Some(vec![QuestionType::SpotTheBug]),
                    ..Default::default()
                }),
                ..Default::default()
            },
        ),
    ];

    let resolved = resolve_policy(Preset::Balanced, &layers, None).expect("resolve lists");
    assert_eq!(resolved.policy.scoring.critical_paths, vec!["src/core/**", "src/auth/**"]);
    assert_eq!(resolved.source_of("scoring.critical_paths"), Some(&PolicySource::Team));
    assert_eq!(resolved.source_of("scoring.critical_paths_add"), Some(&PolicySource::Team));

    assert_eq!(
        resolved.policy.selfcheck.types,
        vec![QuestionType::Explain, QuestionType::SpotTheBug]
    );
    assert_eq!(resolved.policy.gates.len(), 2);
    assert_eq!(resolved.policy.gates[0].name, "default");
    assert_eq!(resolved.policy.gates[1].name, "payments-hard-gate");
    assert_eq!(
        resolved.policy.notify.working_week,
        vec![Weekday::Mon, Weekday::Tue, Weekday::Wed, Weekday::Thu, Weekday::Sat]
    );
}

fn floor_violation_cases() -> Vec<(&'static str, PolicyLayer)> {
    vec![
        (
            "visibility.individual",
            PolicyLayer {
                visibility: Some(VisibilityLayer {
                    individual: Some(VisibilityLevel::Public),
                    ..Default::default()
                }),
                ..Default::default()
            },
        ),
        (
            "visibility.require_consent",
            PolicyLayer {
                visibility: Some(VisibilityLayer {
                    require_consent: Some(false),
                    ..Default::default()
                }),
                ..Default::default()
            },
        ),
        (
            "data.store_snippets",
            PolicyLayer {
                data: Some(DataLayer { store_snippets: Some(true), ..Default::default() }),
                ..Default::default()
            },
        ),
        (
            "data.retention_months",
            PolicyLayer {
                data: Some(DataLayer { retention_months: Some(24), ..Default::default() }),
                ..Default::default()
            },
        ),
        (
            "scoring.min_experts",
            PolicyLayer {
                scoring: Some(ScoringLayer { min_experts: Some(1), ..Default::default() }),
                ..Default::default()
            },
        ),
        (
            "scoring.expert_threshold",
            PolicyLayer {
                scoring: Some(ScoringLayer { expert_threshold: Some(0.4), ..Default::default() }),
                ..Default::default()
            },
        ),
        (
            "scoring.half_life_days",
            PolicyLayer {
                scoring: Some(ScoringLayer { half_life_days: Some(180.0), ..Default::default() }),
                ..Default::default()
            },
        ),
        (
            "scoring.tau",
            PolicyLayer {
                scoring: Some(ScoringLayer { tau: Some(1.0), ..Default::default() }),
                ..Default::default()
            },
        ),
        (
            "scoring.critical_threshold",
            PolicyLayer {
                scoring: Some(ScoringLayer { critical_threshold: Some(0.8), ..Default::default() }),
                ..Default::default()
            },
        ),
        (
            "scoring.weights.authored_ai_accepted",
            PolicyLayer {
                scoring: Some(ScoringLayer {
                    weights: Some(BTreeMap::from([(SignalKind::AuthoredAiAccepted, 0.5)])),
                    ..Default::default()
                }),
                ..Default::default()
            },
        ),
        (
            "scoring.critical_paths",
            PolicyLayer {
                scoring: Some(ScoringLayer {
                    critical_paths: Some(vec!["src/other/**".to_string()]),
                    ..Default::default()
                }),
                ..Default::default()
            },
        ),
        (
            "selfcheck.questions",
            PolicyLayer {
                selfcheck: Some(SelfCheckLayer { questions: Some(1), ..Default::default() }),
                ..Default::default()
            },
        ),
        (
            "gates.mode",
            PolicyLayer {
                gates: Some(vec![GateRule {
                    name: "off".to_string(),
                    paths: vec!["**".to_string()],
                    when: None,
                    mode: GateMode::Off,
                    bypass: None,
                }]),
                ..Default::default()
            },
        ),
    ]
}

#[test]
fn org_floors_reject_relaxing_layers_and_name_the_floor() {
    let floor = OrgFloor {
        max_individual_visibility: Some(VisibilityLevel::Team),
        require_consent: Some(true),
        forbid_store_snippets: true,
        max_retention_months: Some(12),
        min_experts: Some(2),
        min_expert_threshold: Some(0.6),
        max_half_life_days: Some(90.0),
        min_tau: Some(1.5),
        max_critical_threshold: Some(0.6),
        max_weights: BTreeMap::from([(SignalKind::AuthoredAiAccepted, 0.2)]),
        required_critical_paths: vec!["src/payments/**".to_string()],
        min_questions: Some(3),
        min_gate_mode: Some(GateMode::Advisory),
    };

    let base_layer = vec![(
        PolicySource::Org,
        PolicyLayer {
            scoring: Some(ScoringLayer {
                critical_paths_add: Some(vec!["src/payments/**".to_string()]),
                ..Default::default()
            }),
            ..Default::default()
        },
    )];
    resolve_policy(Preset::Balanced, &base_layer, Some(&floor)).expect("balanced passes floor");

    for (expected_floor, layer) in floor_violation_cases() {
        let save_err = floor
            .check_layer(&layer, &PolicySource::Repo)
            .expect_err("check_layer should reject violation");
        let mut layers = base_layer.clone();
        layers.push((PolicySource::Repo, layer));
        let resolve_err = resolve_policy(Preset::Balanced, &layers, Some(&floor))
            .expect_err("resolve_policy should reject violation");

        for err in [save_err, resolve_err] {
            match &err {
                PolicyError::FloorViolation { floor: f, layer: l, .. } => {
                    assert_eq!(f, expected_floor);
                    assert_eq!(l, &PolicySource::Repo);
                }
                other => panic!("unexpected error variant: {other:?}"),
            }
            assert!(err.to_string().contains(expected_floor));
        }
    }
}

#[test]
fn unsupported_version_and_full_layer_serde_round_trip() {
    let bad = PolicyLayer { version: Some(2), ..Default::default() };
    assert_eq!(
        resolve_policy(Preset::Balanced, &[(PolicySource::Repo, bad)], None),
        Err(PolicyError::UnsupportedVersion { version: 2 })
    );

    let full = PolicyLayer {
        version: Some(1),
        preset: Some(Preset::Balanced),
        platform: Some(Platform::Github),
        mode: Some(DeploymentMode::CiOnly),
        llm: Some(LlmLayer {
            provider: Some(LlmProvider::Anthropic),
            key_env: Some("FOGLINE_LLM_KEY".to_string()),
            models: Some(BTreeMap::from([("triage".to_string(), "small".to_string())])),
            monthly_budget_usd: Some(20.0),
        }),
        visibility: Some(VisibilityLayer {
            individual: Some(VisibilityLevel::Private),
            require_consent: Some(true),
        }),
        briefing: Some(super::BriefingLayer { enabled: Some(true), min_changed_lines: Some(50) }),
        selfcheck: Some(SelfCheckLayer {
            questions: Some(3),
            types: Some(vec![QuestionType::Explain, QuestionType::PredictOutput]),
            types_add: None,
            answerer: Some(super::types::Answerer::Author),
            time_box_seconds: None,
            language: Some("en".to_string()),
        }),
        hooks: Some(super::HookLayer { teach_back_min_lines: Some(150) }),
        gates: Some(vec![GateRule {
            name: "core-soft-gate".to_string(),
            paths: vec!["crates/fogline-core/**".to_string()],
            when: Some(GateCondition { ai_share_gte: None, or_size_gte: Some(50) }),
            mode: GateMode::SoftBlock,
            bypass: Some(BypassPolicy { roles: vec!["lead".to_string()], reason_required: true }),
        }]),
        gates_add: None,
        scoring: Some(ScoringLayer {
            half_life_days: Some(90.0),
            tau: Some(2.0),
            expert_threshold: Some(0.6),
            min_experts: Some(2),
            critical_threshold: Some(0.5),
            critical_paths: None,
            critical_paths_add: Some(vec!["crates/fogline-core/**".to_string()]),
            weights: None,
            criticality_weights: None,
        }),
        game: Some(GameLayer {
            mode: Some(GameMode::Cooperative),
            leaderboards: Some(LeaderboardMode::TeamOnly),
            season_weeks: Some(12),
            streaks: Some(StreakLayer { respect_working_week: Some(true), grace_days: Some(2) }),
            xp: Some(XpLayer { base: Some(12.0), ..Default::default() }),
        }),
        notify: Some(NotifyLayer {
            channel: Some(NotifyChannel::Slack),
            digest: Some(DigestCadence::Weekly),
            working_week: Some(vec![
                Weekday::Mon,
                Weekday::Tue,
                Weekday::Wed,
                Weekday::Thu,
                Weekday::Sat,
            ]),
            working_week_add: None,
            quiet_hours: None,
        }),
        data: Some(DataLayer { retention_months: Some(12), store_snippets: Some(false) }),
    };

    let json = serde_json::to_string_pretty(&full).expect("serialize layer");
    let decoded: PolicyLayer = serde_json::from_str(&json).expect("deserialize layer");
    assert_eq!(decoded, full);
}

#[test]
fn critical_threshold_defaults_from_preset_and_layers_override_it() {
    for preset in [Preset::Startup, Preset::Balanced, Preset::Regulated] {
        let p = Policy::from_preset(preset);
        assert!((p.scoring.critical_threshold - 0.5).abs() < f64::EPSILON);
    }

    let layers = vec![
        (
            PolicySource::Team,
            PolicyLayer {
                scoring: Some(ScoringLayer { critical_threshold: Some(0.6), ..Default::default() }),
                ..Default::default()
            },
        ),
        (
            PolicySource::Repo,
            PolicyLayer {
                scoring: Some(ScoringLayer { critical_threshold: Some(0.4), ..Default::default() }),
                ..Default::default()
            },
        ),
    ];
    let resolved = resolve_policy(Preset::Balanced, &layers, None).expect("resolve threshold");
    assert!((resolved.policy.scoring.critical_threshold - 0.4).abs() < f64::EPSILON);
    assert_eq!(resolved.source_of("scoring.critical_threshold"), Some(&PolicySource::Repo));

    let untouched = resolve_policy(Preset::Regulated, &[], None).expect("resolve preset");
    assert_eq!(
        untouched.source_of("scoring.critical_threshold"),
        Some(&PolicySource::Preset(Preset::Regulated))
    );
}

#[test]
fn critical_threshold_parses_from_a_layer() {
    let layer: PolicyLayer =
        serde_json::from_str(r#"{"scoring":{"critical_threshold":0.65}}"#).expect("parse layer");
    assert_eq!(layer.scoring.and_then(|s| s.critical_threshold), Some(0.65));
}

#[test]
fn scoring_config_without_critical_threshold_still_parses() {
    let mut json = serde_json::to_value(Policy::from_preset(Preset::Balanced).scoring)
        .expect("serialize scoring config");
    json.as_object_mut().expect("object").remove("critical_threshold");
    let config: super::ScoringConfig = serde_json::from_value(json).expect("parse older config");
    assert!((config.critical_threshold - 0.5).abs() < f64::EPSILON);
}

fn scoring_layer(scoring: ScoringLayer) -> PolicyLayer {
    PolicyLayer { scoring: Some(scoring), ..Default::default() }
}

fn xp_layer(xp: XpLayer) -> PolicyLayer {
    PolicyLayer {
        game: Some(GameLayer { xp: Some(xp), ..Default::default() }),
        ..Default::default()
    }
}

fn out_of_range_cases() -> Vec<(&'static str, PolicyLayer)> {
    let weights = |w: f64| ScoringLayer {
        weights: Some(BTreeMap::from([(SignalKind::AuthoredHuman, w)])),
        ..Default::default()
    };
    vec![
        (
            "scoring.expert_threshold",
            scoring_layer(ScoringLayer { expert_threshold: Some(0.0), ..Default::default() }),
        ),
        (
            "scoring.expert_threshold",
            scoring_layer(ScoringLayer { expert_threshold: Some(1.01), ..Default::default() }),
        ),
        (
            "scoring.expert_threshold",
            scoring_layer(ScoringLayer { expert_threshold: Some(f64::NAN), ..Default::default() }),
        ),
        (
            "scoring.critical_threshold",
            scoring_layer(ScoringLayer { critical_threshold: Some(0.0), ..Default::default() }),
        ),
        (
            "scoring.critical_threshold",
            scoring_layer(ScoringLayer { critical_threshold: Some(1.2), ..Default::default() }),
        ),
        ("scoring.tau", scoring_layer(ScoringLayer { tau: Some(0.0), ..Default::default() })),
        ("scoring.tau", scoring_layer(ScoringLayer { tau: Some(-1.0), ..Default::default() })),
        (
            "scoring.tau",
            scoring_layer(ScoringLayer { tau: Some(f64::INFINITY), ..Default::default() }),
        ),
        (
            "scoring.half_life_days",
            scoring_layer(ScoringLayer { half_life_days: Some(0.0), ..Default::default() }),
        ),
        (
            "scoring.min_experts",
            scoring_layer(ScoringLayer { min_experts: Some(0), ..Default::default() }),
        ),
        ("scoring.weights.authored_human", scoring_layer(weights(-0.1))),
        ("scoring.weights.authored_human", scoring_layer(weights(f64::NAN))),
        (
            "scoring.criticality_weights.fanin",
            scoring_layer(ScoringLayer {
                criticality_weights: Some(CriticalityWeightsLayer {
                    fanin: Some(-0.2),
                    ..Default::default()
                }),
                ..Default::default()
            }),
        ),
        ("game.xp.base", xp_layer(XpLayer { base: Some(0.0), ..Default::default() })),
        (
            "game.xp.same_day_divisor",
            xp_layer(XpLayer { same_day_divisor: Some(-1.0), ..Default::default() }),
        ),
        (
            "game.xp.level_base",
            xp_layer(XpLayer { level_base: Some(f64::NAN), ..Default::default() }),
        ),
        (
            "game.xp.level_exponent",
            xp_layer(XpLayer { level_exponent: Some(0.5), ..Default::default() }),
        ),
        (
            "selfcheck.questions",
            PolicyLayer {
                selfcheck: Some(SelfCheckLayer { questions: Some(0), ..Default::default() }),
                ..Default::default()
            },
        ),
    ]
}

#[test]
fn out_of_range_values_are_rejected_and_named() {
    for (expected_key, layer) in out_of_range_cases() {
        let err = resolve_policy(Preset::Balanced, &[(PolicySource::Repo, layer)], None)
            .expect_err("out-of-range value must be rejected");
        match &err {
            PolicyError::OutOfRange { key, layer, .. } => {
                assert_eq!(key, expected_key);
                assert_eq!(layer, &PolicySource::Repo);
            }
            other => panic!("expected OutOfRange for {expected_key}, got {other:?}"),
        }
        let message = err.to_string();
        assert!(message.contains(expected_key), "{message}");
        assert!(message.contains("set by repo"), "{message}");
    }
}

#[test]
fn values_at_the_edge_of_their_range_are_accepted() {
    let layer = PolicyLayer {
        scoring: Some(ScoringLayer {
            expert_threshold: Some(1.0),
            critical_threshold: Some(1.0),
            tau: Some(0.001),
            half_life_days: Some(0.5),
            min_experts: Some(1),
            weights: Some(BTreeMap::from([(SignalKind::AuthoredHuman, 0.0)])),
            criticality_weights: Some(CriticalityWeightsLayer {
                churn: Some(0.0),
                incidents: Some(0.0),
                fanin: Some(0.0),
            }),
            ..Default::default()
        }),
        selfcheck: Some(SelfCheckLayer { questions: Some(1), ..Default::default() }),
        ..Default::default()
    };
    resolve_policy(Preset::Balanced, &[(PolicySource::Repo, layer)], None)
        .expect("edge values are in range");
}

#[test]
fn every_preset_is_in_range() {
    for preset in [Preset::Startup, Preset::Balanced, Preset::Regulated] {
        resolve_policy(preset, &[], None).expect("preset values are in range");
    }
}

#[test]
fn json_schema_publishes_the_ranges() {
    let schema = serde_json::to_value(super::policy_layer_json_schema()).expect("schema json");
    let scoring = &schema["$defs"]["ScoringLayer"]["properties"];
    assert_eq!(scoring["expert_threshold"]["exclusiveMinimum"], 0.0);
    assert_eq!(scoring["expert_threshold"]["maximum"], 1.0);
    assert_eq!(scoring["tau"]["exclusiveMinimum"], 0.0);
    assert_eq!(scoring["half_life_days"]["exclusiveMinimum"], 0.0);
    assert_eq!(scoring["min_experts"]["minimum"], 1.0);
    assert_eq!(scoring["critical_threshold"]["exclusiveMinimum"], 0.0);
    assert_eq!(scoring["critical_threshold"]["maximum"], 1.0);
    assert_eq!(scoring["weights"]["additionalProperties"]["minimum"], 0.0);
    let cw = &schema["$defs"]["CriticalityWeightsLayer"]["properties"];
    assert_eq!(cw["churn"]["minimum"], 0.0);
    let selfcheck = &schema["$defs"]["SelfCheckLayer"]["properties"];
    assert_eq!(selfcheck["questions"]["minimum"], 1.0);

    let resolved = serde_json::to_value(super::policy_json_schema()).expect("schema json");
    let scoring = &resolved["$defs"]["ScoringConfig"]["properties"];
    assert_eq!(scoring["expert_threshold"]["maximum"], 1.0);
    assert_eq!(scoring["tau"]["exclusiveMinimum"], 0.0);

    let floor_schema = serde_json::to_value(super::org_floor_json_schema()).expect("floor schema");
    let floor_props = &floor_schema["properties"];
    assert_eq!(floor_props["min_experts"]["minimum"], 1);
    assert_eq!(floor_props["min_expert_threshold"]["exclusiveMinimum"], 0.0);
    assert_eq!(floor_props["min_expert_threshold"]["maximum"], 1.0);
    assert_eq!(floor_props["max_half_life_days"]["exclusiveMinimum"], 0.0);
    assert_eq!(floor_props["min_tau"]["exclusiveMinimum"], 0.0);
    assert_eq!(floor_props["max_critical_threshold"]["exclusiveMinimum"], 0.0);
    assert_eq!(floor_props["max_critical_threshold"]["maximum"], 1.0);
    assert_eq!(floor_props["max_weights"]["additionalProperties"]["minimum"], 0.0);
    assert_eq!(floor_props["required_critical_paths"]["type"], "array");
    assert_eq!(floor_props["min_questions"]["minimum"], 1);
    assert!(floor_props.get("max_individual_visibility").is_some());
    assert!(floor_props.get("require_consent").is_some());
    assert!(floor_props.get("forbid_store_snippets").is_some());
    assert!(floor_props.get("max_retention_months").is_some());
    assert!(floor_props.get("min_gate_mode").is_some());
}

#[test]
fn org_floor_caps_visibility_on_the_ladder() {
    // `lead` is narrower than `team`, so a `lead` cap allows `lead` and rejects `team`.
    let floor =
        OrgFloor { max_individual_visibility: Some(VisibilityLevel::Lead), ..Default::default() };
    let at = |level| PolicyLayer {
        visibility: Some(VisibilityLayer { individual: Some(level), require_consent: None }),
        ..Default::default()
    };
    resolve_policy(
        Preset::Balanced,
        &[(PolicySource::Repo, at(VisibilityLevel::Lead))],
        Some(&floor),
    )
    .expect("lead is within a lead cap");
    let err = resolve_policy(
        Preset::Balanced,
        &[(PolicySource::Repo, at(VisibilityLevel::Team))],
        Some(&floor),
    )
    .expect_err("team is wider than a lead cap");
    assert!(matches!(err, PolicyError::FloorViolation { .. }), "{err:?}");
}

#[test]
fn briefing_policy_presets_cascade_and_backwards_compat() {
    assert_eq!(Policy::from_preset(Preset::Startup).briefing.min_changed_lines, 100);
    assert_eq!(Policy::from_preset(Preset::Balanced).briefing.min_changed_lines, 50);
    assert_eq!(Policy::from_preset(Preset::Regulated).briefing.min_changed_lines, 20);
    for preset in [Preset::Startup, Preset::Balanced, Preset::Regulated] {
        assert!(Policy::from_preset(preset).briefing.enabled);
    }

    let layers = vec![
        (
            PolicySource::Org,
            PolicyLayer {
                briefing: Some(super::BriefingLayer {
                    enabled: Some(true),
                    min_changed_lines: Some(75),
                }),
                ..Default::default()
            },
        ),
        (
            PolicySource::Repo,
            PolicyLayer {
                briefing: Some(super::BriefingLayer {
                    enabled: Some(false),
                    min_changed_lines: Some(15),
                }),
                ..Default::default()
            },
        ),
    ];
    let resolved = resolve_policy(Preset::Balanced, &layers, None).expect("resolve briefing");
    assert!(!resolved.policy.briefing.enabled);
    assert_eq!(resolved.policy.briefing.min_changed_lines, 15);
    assert_eq!(resolved.source_of("briefing.enabled"), Some(&PolicySource::Repo));
    assert_eq!(resolved.source_of("briefing.min_changed_lines"), Some(&PolicySource::Repo));

    let mut json = serde_json::to_value(Policy::from_preset(Preset::Balanced)).expect("to json");
    json.as_object_mut().expect("object").remove("briefing");
    let decoded: Policy = serde_json::from_value(json).expect("decode without briefing");
    assert_eq!(decoded.briefing, super::BriefingPolicy::default());
}

#[test]
fn quiet_hours_defaults_cascade_and_backwards_compat() {
    for preset in [Preset::Startup, Preset::Balanced, Preset::Regulated] {
        let qh = Policy::from_preset(preset).notify.quiet_hours;
        assert_eq!(
            qh,
            super::QuietHoursPolicy { start_hour: 18, end_hour: 9, utc_offset_minutes: 0 }
        );
    }

    let layers = vec![
        (
            PolicySource::Org,
            PolicyLayer {
                notify: Some(NotifyLayer {
                    quiet_hours: Some(super::QuietHoursLayer {
                        start_hour: Some(20),
                        end_hour: Some(8),
                        utc_offset_minutes: Some(120),
                    }),
                    ..Default::default()
                }),
                ..Default::default()
            },
        ),
        (
            PolicySource::Team,
            PolicyLayer {
                notify: Some(NotifyLayer {
                    quiet_hours: Some(super::QuietHoursLayer {
                        end_hour: Some(7),
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
                ..Default::default()
            },
        ),
    ];
    let resolved = resolve_policy(Preset::Balanced, &layers, None).expect("resolve quiet hours");
    assert_eq!(
        resolved.policy.notify.quiet_hours,
        super::QuietHoursPolicy { start_hour: 20, end_hour: 7, utc_offset_minutes: 120 }
    );
    assert_eq!(resolved.source_of("notify.quiet_hours.start_hour"), Some(&PolicySource::Org));
    assert_eq!(resolved.source_of("notify.quiet_hours.end_hour"), Some(&PolicySource::Team));
    assert_eq!(
        resolved.source_of("notify.quiet_hours.utc_offset_minutes"),
        Some(&PolicySource::Org)
    );

    let mut json = serde_json::to_value(Policy::from_preset(Preset::Balanced)).expect("to json");
    json.get_mut("notify")
        .expect("notify")
        .as_object_mut()
        .expect("notify object")
        .remove("quiet_hours");
    let decoded: Policy = serde_json::from_value(json).expect("decode without quiet_hours");
    assert_eq!(decoded.notify.quiet_hours, super::QuietHoursPolicy::default());
}

#[test]
fn quiet_hours_range_validation() {
    for (start_hour, end_hour, utc_offset_minutes) in [(0, 23, -720), (23, 0, 840)] {
        let resolved = resolve_policy(
            Preset::Balanced,
            &[(
                PolicySource::Repo,
                PolicyLayer {
                    notify: Some(NotifyLayer {
                        quiet_hours: Some(super::QuietHoursLayer {
                            start_hour: Some(start_hour),
                            end_hour: Some(end_hour),
                            utc_offset_minutes: Some(utc_offset_minutes),
                        }),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
            )],
            None,
        )
        .expect("boundary quiet hours should be valid");
        assert_eq!(resolved.policy.notify.quiet_hours.utc_offset_minutes, utc_offset_minutes);
    }

    for (key, qh) in [
        (
            "notify.quiet_hours.start_hour",
            super::QuietHoursLayer { start_hour: Some(24), ..Default::default() },
        ),
        (
            "notify.quiet_hours.end_hour",
            super::QuietHoursLayer { end_hour: Some(24), ..Default::default() },
        ),
        (
            "notify.quiet_hours.utc_offset_minutes",
            super::QuietHoursLayer { utc_offset_minutes: Some(-721), ..Default::default() },
        ),
        (
            "notify.quiet_hours.utc_offset_minutes",
            super::QuietHoursLayer { utc_offset_minutes: Some(841), ..Default::default() },
        ),
    ] {
        let err = resolve_policy(
            Preset::Balanced,
            &[(
                PolicySource::Repo,
                PolicyLayer {
                    notify: Some(NotifyLayer { quiet_hours: Some(qh), ..Default::default() }),
                    ..Default::default()
                },
            )],
            None,
        )
        .expect_err("out-of-range quiet hours must be rejected");
        assert!(matches!(err, PolicyError::OutOfRange { key: ref k, .. } if k == key), "{err:?}");
    }
}

#[test]
fn floor_min_tau_enforces_bound_and_rejects_non_finite() {
    let floor = OrgFloor { min_tau: Some(2.0), ..Default::default() };

    for valid in [2.0, 3.5] {
        let layer = scoring_layer(ScoringLayer { tau: Some(valid), ..Default::default() });
        floor.check_layer(&layer, &PolicySource::Team).expect("tau >= min_tau passes save check");
        resolve_policy(Preset::Balanced, &[(PolicySource::Team, layer)], Some(&floor))
            .expect("tau >= min_tau passes resolve check");
    }

    let below = scoring_layer(ScoringLayer { tau: Some(1.5), ..Default::default() });
    let err = floor.check_layer(&below, &PolicySource::Team).expect_err("below min_tau rejected");
    assert!(matches!(err, PolicyError::FloorViolation { ref floor, .. } if floor == "scoring.tau"));

    // Preset Startup has tau = 1.5, so resolving with no override must fail and blame the preset.
    let err = resolve_policy(Preset::Startup, &[], Some(&floor))
        .expect_err("preset tau below min_tau rejected");
    assert!(matches!(
        err,
        PolicyError::FloorViolation { ref floor, layer: PolicySource::Preset(Preset::Startup), .. }
            if floor == "scoring.tau"
    ));

    for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        let layer = scoring_layer(ScoringLayer { tau: Some(bad), ..Default::default() });
        assert!(matches!(
            floor.check_layer(&layer, &PolicySource::Repo),
            Err(PolicyError::FloorViolation { ref floor, .. }) if floor == "scoring.tau"
        ));
        let mut policy = Policy::from_preset(Preset::Balanced);
        policy.scoring.tau = bad;
        assert!(matches!(
            floor.check_policy(&policy, &BTreeMap::new()),
            Err(PolicyError::FloorViolation { ref floor, .. }) if floor == "scoring.tau"
        ));
    }

    let nan_floor = OrgFloor { min_tau: Some(f64::NAN), ..Default::default() };
    let layer = scoring_layer(ScoringLayer { tau: Some(2.0), ..Default::default() });
    assert!(matches!(
        nan_floor.check_layer(&layer, &PolicySource::Repo),
        Err(PolicyError::FloorViolation { ref floor, .. }) if floor == "scoring.tau"
    ));
}

#[test]
fn floor_max_weights_enforces_per_signal_kind_caps() {
    let floor = OrgFloor {
        max_weights: BTreeMap::from([
            (SignalKind::AuthoredAiAccepted, 0.2),
            (SignalKind::ApproveOnly, 0.1),
        ]),
        ..Default::default()
    };

    // Values at/below caps and uncapped signal kinds are allowed.
    let ok = scoring_layer(ScoringLayer {
        weights: Some(BTreeMap::from([
            (SignalKind::AuthoredAiAccepted, 0.2),
            (SignalKind::ApproveOnly, 0.05),
            (SignalKind::AuthoredHuman, 2.0),
        ])),
        ..Default::default()
    });
    floor.check_layer(&ok, &PolicySource::Team).expect("weights within cap pass check_layer");
    resolve_policy(Preset::Balanced, &[(PolicySource::Team, ok)], Some(&floor))
        .expect("weights within cap pass resolve_policy");

    let over = scoring_layer(ScoringLayer {
        weights: Some(BTreeMap::from([(SignalKind::AuthoredAiAccepted, 0.25)])),
        ..Default::default()
    });
    assert!(matches!(
        floor.check_layer(&over, &PolicySource::Repo),
        Err(PolicyError::FloorViolation { ref floor, .. })
            if floor == "scoring.weights.authored_ai_accepted"
    ));
    assert!(matches!(
        resolve_policy(Preset::Balanced, &[(PolicySource::Repo, over)], Some(&floor)),
        Err(PolicyError::FloorViolation { ref floor, layer: PolicySource::Repo, .. })
            if floor == "scoring.weights.authored_ai_accepted"
    ));

    // When a preset weight itself exceeds the cap and no layer lowers it, check_policy rejects it.
    let strict = OrgFloor {
        max_weights: BTreeMap::from([(SignalKind::AuthoredHuman, 0.8)]),
        ..Default::default()
    };
    assert!(matches!(
        resolve_policy(Preset::Balanced, &[], Some(&strict)),
        Err(PolicyError::FloorViolation { ref floor, layer: PolicySource::Preset(Preset::Balanced), .. })
            if floor == "scoring.weights.authored_human"
    ));

    for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        let layer = scoring_layer(ScoringLayer {
            weights: Some(BTreeMap::from([(SignalKind::ApproveOnly, bad)])),
            ..Default::default()
        });
        assert!(matches!(
            floor.check_layer(&layer, &PolicySource::Repo),
            Err(PolicyError::FloorViolation { ref floor, .. })
                if floor == "scoring.weights.approve_only"
        ));
        let mut policy = Policy::from_preset(Preset::Balanced);
        policy.scoring.weights.insert(SignalKind::ApproveOnly, bad);
        assert!(matches!(
            floor.check_policy(&policy, &BTreeMap::new()),
            Err(PolicyError::FloorViolation { ref floor, .. })
                if floor == "scoring.weights.approve_only"
        ));
    }
}

#[test]
fn floor_max_critical_threshold_prevents_raising_cutoff() {
    let floor = OrgFloor { max_critical_threshold: Some(0.5), ..Default::default() };

    for valid in [0.5, 0.3] {
        let layer =
            scoring_layer(ScoringLayer { critical_threshold: Some(valid), ..Default::default() });
        floor.check_layer(&layer, &PolicySource::Team).expect("threshold <= max passes save check");
        resolve_policy(Preset::Balanced, &[(PolicySource::Team, layer)], Some(&floor))
            .expect("threshold <= max passes resolve check");
    }

    let raised =
        scoring_layer(ScoringLayer { critical_threshold: Some(0.75), ..Default::default() });
    assert!(matches!(
        floor.check_layer(&raised, &PolicySource::Team),
        Err(PolicyError::FloorViolation { ref floor, .. }) if floor == "scoring.critical_threshold"
    ));
    assert!(matches!(
        resolve_policy(Preset::Balanced, &[(PolicySource::Team, raised)], Some(&floor)),
        Err(PolicyError::FloorViolation { ref floor, layer: PolicySource::Team, .. })
            if floor == "scoring.critical_threshold"
    ));

    // Preset default is 0.5, so a tighter floor rejects it at resolve time.
    let tighter = OrgFloor { max_critical_threshold: Some(0.4), ..Default::default() };
    assert!(matches!(
        resolve_policy(Preset::Balanced, &[], Some(&tighter)),
        Err(PolicyError::FloorViolation { ref floor, layer: PolicySource::Preset(Preset::Balanced), .. })
            if floor == "scoring.critical_threshold"
    ));

    for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        let layer =
            scoring_layer(ScoringLayer { critical_threshold: Some(bad), ..Default::default() });
        assert!(matches!(
            floor.check_layer(&layer, &PolicySource::Repo),
            Err(PolicyError::FloorViolation { ref floor, .. })
                if floor == "scoring.critical_threshold"
        ));
        let mut policy = Policy::from_preset(Preset::Balanced);
        policy.scoring.critical_threshold = bad;
        assert!(matches!(
            floor.check_policy(&policy, &BTreeMap::new()),
            Err(PolicyError::FloorViolation { ref floor, .. })
                if floor == "scoring.critical_threshold"
        ));
    }
}

#[test]
fn floor_required_critical_paths_blocks_removal_and_allows_add() {
    let floor = OrgFloor {
        required_critical_paths: vec!["src/payments/**".to_string(), "src/auth/**".to_string()],
        ..Default::default()
    };

    // Appending without repeating required paths is allowed at save time.
    let add_only = scoring_layer(ScoringLayer {
        critical_paths_add: Some(vec!["src/crypto/**".to_string()]),
        ..Default::default()
    });
    floor.check_layer(&add_only, &PolicySource::Repo).expect("critical_paths_add allowed");

    // Replacing while dropping a required path is rejected at save time.
    let drops_one = scoring_layer(ScoringLayer {
        critical_paths: Some(vec!["src/payments/**".to_string(), "src/crypto/**".to_string()]),
        ..Default::default()
    });
    let err = floor
        .check_layer(&drops_one, &PolicySource::Repo)
        .expect_err("dropping required path rejected");
    assert!(matches!(
        err,
        PolicyError::FloorViolation { ref floor, layer: PolicySource::Repo, ref detail }
            if floor == "scoring.critical_paths" && detail.contains("src/auth/**")
    ));

    // Replacing while keeping every required path is allowed.
    let keeps_all = scoring_layer(ScoringLayer {
        critical_paths: Some(vec![
            "src/payments/**".to_string(),
            "src/auth/**".to_string(),
            "src/billing/**".to_string(),
        ]),
        ..Default::default()
    });
    floor.check_layer(&keeps_all, &PolicySource::Repo).expect("keeping all required paths allowed");

    // A different spelling of the same glob still counts as keeping it.
    let respelled = scoring_layer(ScoringLayer {
        critical_paths: Some(vec!["./src/payments/**".to_string(), " src/auth/** ".to_string()]),
        ..Default::default()
    });
    floor.check_layer(&respelled, &PolicySource::Repo).expect("equivalent spelling accepted");

    // Replacing without one required path but re-adding it in the same layer is allowed.
    let replace_and_readd = scoring_layer(ScoringLayer {
        critical_paths: Some(vec!["src/payments/**".to_string()]),
        critical_paths_add: Some(vec!["src/auth/**".to_string()]),
        ..Default::default()
    });
    floor
        .check_layer(&replace_and_readd, &PolicySource::Repo)
        .expect("replace plus re-add preserves required paths");

    // Resolved policy must include every required path.
    let missing_err = resolve_policy(Preset::Balanced, &[], Some(&floor))
        .expect_err("missing required paths fail resolve_policy");
    assert!(matches!(
        missing_err,
        PolicyError::FloorViolation { ref floor, layer: PolicySource::Preset(Preset::Balanced), ref detail }
            if floor == "scoring.critical_paths" && detail.contains("src/payments/**")
    ));

    let org = (
        PolicySource::Org,
        scoring_layer(ScoringLayer {
            critical_paths_add: Some(vec![
                "src/payments/**".to_string(),
                "src/auth/**".to_string(),
            ]),
            ..Default::default()
        }),
    );
    let team_add = (PolicySource::Team, add_only);
    let resolved = resolve_policy(Preset::Balanced, &[org.clone(), team_add], Some(&floor))
        .expect("org required paths + team add passes");
    assert_eq!(
        resolved.policy.scoring.critical_paths,
        vec!["src/payments/**", "src/auth/**", "src/crypto/**"]
    );

    let team_drop = (PolicySource::Team, drops_one);
    let err = resolve_policy(Preset::Balanced, &[org, team_drop], Some(&floor))
        .expect_err("team replacing critical_paths without required path fails");
    assert!(matches!(
        err,
        PolicyError::FloorViolation { ref floor, layer: PolicySource::Team, ref detail }
            if floor == "scoring.critical_paths" && detail.contains("src/auth/**")
    ));
}

#[test]
fn existing_float_floors_reject_non_finite_values() {
    let floor = OrgFloor {
        min_expert_threshold: Some(0.6),
        max_half_life_days: Some(90.0),
        ..Default::default()
    };
    for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        let theta_layer =
            scoring_layer(ScoringLayer { expert_threshold: Some(bad), ..Default::default() });
        assert!(matches!(
            floor.check_layer(&theta_layer, &PolicySource::Repo),
            Err(PolicyError::FloorViolation { ref floor, .. }) if floor == "scoring.expert_threshold"
        ));
        let half_life_layer =
            scoring_layer(ScoringLayer { half_life_days: Some(bad), ..Default::default() });
        assert!(matches!(
            floor.check_layer(&half_life_layer, &PolicySource::Repo),
            Err(PolicyError::FloorViolation { ref floor, .. }) if floor == "scoring.half_life_days"
        ));
    }
}

#[test]
fn org_floor_serde_omits_empty_and_stays_backwards_compatible() {
    let empty_json = serde_json::to_value(OrgFloor::default()).expect("serialize default floor");
    assert!(empty_json.get("min_tau").is_none());
    assert!(empty_json.get("max_critical_threshold").is_none());
    assert!(empty_json.get("max_weights").is_none());
    assert!(empty_json.get("required_critical_paths").is_none());

    let legacy: OrgFloor =
        serde_json::from_str(r#"{"min_experts":2}"#).expect("deserialize legacy floor");
    assert_eq!(legacy.min_experts, Some(2));
    assert_eq!(legacy.min_tau, None);
    assert_eq!(legacy.max_critical_threshold, None);
    assert!(legacy.max_weights.is_empty());
    assert_eq!(legacy.required_critical_paths, Vec::<String>::new());

    let full = OrgFloor {
        min_tau: Some(2.0),
        max_critical_threshold: Some(0.5),
        max_weights: BTreeMap::from([(SignalKind::ApproveOnly, 0.05)]),
        required_critical_paths: vec!["src/payments/**".to_string()],
        ..Default::default()
    };
    let encoded = serde_json::to_string(&full).expect("encode full floor");
    let decoded: OrgFloor = serde_json::from_str(&encoded).expect("decode full floor");
    assert_eq!(decoded, full);
}

#[test]
fn hooks_policy_defaults_cascade_and_range() {
    for preset in [Preset::Startup, Preset::Balanced, Preset::Regulated] {
        let resolved = resolve_policy(preset, &[], None).expect("resolve default hooks");
        assert_eq!(resolved.policy.hooks.teach_back_min_lines, 150);
        assert_eq!(
            resolved.source_of("hooks.teach_back_min_lines"),
            Some(&PolicySource::Preset(preset))
        );
    }

    let layers = [(
        PolicySource::Repo,
        PolicyLayer {
            hooks: Some(super::HookLayer { teach_back_min_lines: Some(75) }),
            ..Default::default()
        },
    )];
    let resolved = resolve_policy(Preset::Balanced, &layers, None).expect("resolve override");
    assert_eq!(resolved.policy.hooks.teach_back_min_lines, 75);
    assert_eq!(resolved.source_of("hooks.teach_back_min_lines"), Some(&PolicySource::Repo));

    let bad_layers = [(
        PolicySource::Team,
        PolicyLayer {
            hooks: Some(super::HookLayer { teach_back_min_lines: Some(0) }),
            ..Default::default()
        },
    )];
    let err = resolve_policy(Preset::Balanced, &bad_layers, None).expect_err("reject zero");
    match err {
        PolicyError::OutOfRange { ref key, ref value, ref layer, .. } => {
            assert_eq!(key, "hooks.teach_back_min_lines");
            assert_eq!(value, "0");
            assert_eq!(*layer, PolicySource::Team);
        }
        other => panic!("unexpected error: {other:?}"),
    }

    let mut json = serde_json::to_value(Policy::from_preset(Preset::Balanced)).expect("to json");
    json.as_object_mut().expect("object").remove("hooks");
    let decoded: Policy = serde_json::from_value(json).expect("decode legacy policy");
    assert_eq!(decoded.hooks, super::HookPolicy::default());
}
