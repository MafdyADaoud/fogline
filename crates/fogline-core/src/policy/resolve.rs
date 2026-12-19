//! Cascade policy resolver (`preset -> org -> team -> repo -> path -> floor`) with provenance.

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::floor::{OrgFloor, PolicyError};
use super::ranges::check_ranges;
use super::types::{Policy, PolicyLayer, Preset, XpLayer, XpPolicy};
use crate::SignalKind;

/// Which configuration layer set a resolved policy value.
#[derive(
    Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum PolicySource {
    /// Built-in preset (`startup`, `balanced`, `regulated`).
    Preset(Preset),
    /// Organization-wide configuration layer.
    Org,
    /// Team-level configuration layer.
    Team,
    /// Repository `.fogline.yml` configuration layer.
    Repo,
    /// Path-scoped override matching a glob pattern.
    Path(String),
    /// Organization floor constraint.
    Floor,
}

impl PolicySource {
    const fn cascade_rank(&self) -> u8 {
        match self {
            Self::Preset(_) => 0,
            Self::Org => 1,
            Self::Team => 2,
            Self::Repo => 3,
            Self::Path(_) => 4,
            Self::Floor => 5,
        }
    }
}

/// A resolved [`Policy`] paired with per-key provenance tracking which layer set each value.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ResolvedPolicy {
    /// Effective policy values after applying preset, cascade layers and floor checks.
    pub policy: Policy,
    /// Dotted policy key -> [`PolicySource`] mapping.
    pub provenance: BTreeMap<String, PolicySource>,
}

impl ResolvedPolicy {
    /// Look up which [`PolicySource`] set a given dotted key (for example `"scoring.min_experts"`).
    #[must_use]
    pub fn source_of(&self, key: &str) -> Option<&PolicySource> {
        self.provenance.get(key)
    }
}

/// Resolve a policy from a starting [`Preset`], ordered cascade layers, and an optional
/// [`OrgFloor`].
///
/// Resolution rules (from `docs/PLAN.md`, "Configuration system"):
/// 1. Start from `preset`.
/// 2. Apply layers in cascade order (`org -> team -> repo -> path`); more specific layers win.
/// 3. Maps (`llm.models`, `scoring.weights`, `scoring.criticality_weights`) merge key by key.
/// 4. Lists replace unless using the `_add` suffix (`gates_add`, `critical_paths_add`,
///    `types_add`, `working_week_add`), which appends.
/// 5. Check value ranges (for example `expert_threshold` in `(0, 1]`, `tau > 0`).
/// 6. Validate against `floor` last, rejecting any violation with a message naming the floor.
///
/// # Errors
///
/// Returns [`PolicyError::UnsupportedVersion`] if a layer sets `version != 1`,
/// [`PolicyError::InvalidLayerOrder`] if layers are not in non-decreasing specificity order,
/// [`PolicyError::OutOfRange`] if a resolved value is outside its allowed range, or
/// [`PolicyError::FloorViolation`] if any value relaxes `floor`.
pub fn resolve_policy(
    preset: Preset,
    layers: &[(PolicySource, PolicyLayer)],
    floor: Option<&OrgFloor>,
) -> Result<ResolvedPolicy, PolicyError> {
    let mut policy = Policy::from_preset(preset);
    let mut provenance = initial_provenance(preset, &policy);

    let mut prev_source: Option<&PolicySource> = None;
    for (source, layer) in layers {
        if let Some(prev) = prev_source
            && source.cascade_rank() < prev.cascade_rank()
        {
            return Err(PolicyError::InvalidLayerOrder {
                previous: prev.clone(),
                current: source.clone(),
            });
        }
        prev_source = Some(source);
        apply_layer(&mut policy, &mut provenance, source, layer)?;
    }

    check_ranges(&policy, &provenance)?;

    if let Some(org_floor) = floor {
        org_floor.check_policy(&policy, &provenance)?;
    }

    Ok(ResolvedPolicy { policy, provenance })
}

fn initial_provenance(preset: Preset, policy: &Policy) -> BTreeMap<String, PolicySource> {
    let src = PolicySource::Preset(preset);
    let mut map = BTreeMap::new();
    for key in [
        "version",
        "preset",
        "platform",
        "mode",
        "llm.provider",
        "llm.key_env",
        "llm.monthly_budget_usd",
        "visibility.individual",
        "visibility.require_consent",
        "briefing.enabled",
        "briefing.min_changed_lines",
        "selfcheck.questions",
        "selfcheck.types",
        "selfcheck.answerer",
        "selfcheck.time_box_seconds",
        "selfcheck.language",
        "hooks.teach_back_min_lines",
        "gates",
        "scoring.half_life_days",
        "scoring.tau",
        "scoring.expert_threshold",
        "scoring.min_experts",
        "scoring.critical_threshold",
        "scoring.critical_paths",
        "scoring.criticality_weights.churn",
        "scoring.criticality_weights.incidents",
        "scoring.criticality_weights.fanin",
        "game.mode",
        "game.leaderboards",
        "game.season_weeks",
        "game.streaks.respect_working_week",
        "game.streaks.grace_days",
        "game.xp.base",
        "game.xp.same_day_divisor",
        "game.xp.level_base",
        "game.xp.level_exponent",
        "notify.channel",
        "notify.digest",
        "notify.working_week",
        "notify.quiet_hours.start_hour",
        "notify.quiet_hours.end_hour",
        "notify.quiet_hours.utc_offset_minutes",
        "data.retention_months",
        "data.store_snippets",
    ] {
        map.insert(key.to_string(), src.clone());
    }
    for model_key in policy.llm.models.keys() {
        map.insert(format!("llm.models.{model_key}"), src.clone());
    }
    for kind in SignalKind::ALL {
        map.insert(format!("scoring.weights.{}", kind.as_str()), src.clone());
    }
    map
}

fn set_opt<T>(
    target: &mut T,
    val: Option<T>,
    key: &str,
    source: &PolicySource,
    provenance: &mut BTreeMap<String, PolicySource>,
) {
    if let Some(v) = val {
        *target = v;
        provenance.insert(key.to_string(), source.clone());
    }
}

fn apply_list<T>(
    target: &mut Vec<T>,
    replace: Option<Vec<T>>,
    add: Option<Vec<T>>,
    key: &str,
    source: &PolicySource,
    provenance: &mut BTreeMap<String, PolicySource>,
) {
    if let Some(items) = replace {
        *target = items;
        provenance.insert(key.to_string(), source.clone());
    }
    if let Some(extra) = add {
        target.extend(extra);
        provenance.insert(key.to_string(), source.clone());
        provenance.insert(format!("{key}_add"), source.clone());
    }
}

fn apply_layer(
    policy: &mut Policy,
    provenance: &mut BTreeMap<String, PolicySource>,
    source: &PolicySource,
    layer: &PolicyLayer,
) -> Result<(), PolicyError> {
    if let Some(version) = layer.version {
        if version != 1 {
            return Err(PolicyError::UnsupportedVersion { version });
        }
        policy.version = version;
        provenance.insert("version".to_string(), source.clone());
    }

    set_opt(&mut policy.preset, layer.preset, "preset", source, provenance);
    set_opt(&mut policy.platform, layer.platform, "platform", source, provenance);
    set_opt(&mut policy.mode, layer.mode, "mode", source, provenance);
    apply_llm_layer(&mut policy.llm, layer.llm.as_ref(), source, provenance);
    apply_visibility_and_selfcheck(policy, layer, source, provenance);
    apply_list(
        &mut policy.gates,
        layer.gates.clone(),
        layer.gates_add.clone(),
        "gates",
        source,
        provenance,
    );
    apply_scoring_layer(&mut policy.scoring, layer.scoring.as_ref(), source, provenance);
    apply_game_notify_data(policy, layer, source, provenance);
    Ok(())
}

fn apply_llm_layer(
    target: &mut super::types::LlmPolicy,
    layer: Option<&super::types::LlmLayer>,
    source: &PolicySource,
    provenance: &mut BTreeMap<String, PolicySource>,
) {
    let Some(llm) = layer else { return };
    set_opt(&mut target.provider, llm.provider, "llm.provider", source, provenance);
    set_opt(&mut target.key_env, llm.key_env.clone(), "llm.key_env", source, provenance);
    set_opt(
        &mut target.monthly_budget_usd,
        llm.monthly_budget_usd,
        "llm.monthly_budget_usd",
        source,
        provenance,
    );
    if let Some(models) = &llm.models {
        for (k, v) in models {
            target.models.insert(k.clone(), v.clone());
            provenance.insert(format!("llm.models.{k}"), source.clone());
        }
    }
}

fn apply_visibility_and_selfcheck(
    policy: &mut Policy,
    layer: &PolicyLayer,
    source: &PolicySource,
    provenance: &mut BTreeMap<String, PolicySource>,
) {
    if let Some(vis) = layer.visibility {
        set_opt(
            &mut policy.visibility.individual,
            vis.individual,
            "visibility.individual",
            source,
            provenance,
        );
        set_opt(
            &mut policy.visibility.require_consent,
            vis.require_consent,
            "visibility.require_consent",
            source,
            provenance,
        );
    }

    if let Some(briefing) = layer.briefing {
        set_opt(
            &mut policy.briefing.enabled,
            briefing.enabled,
            "briefing.enabled",
            source,
            provenance,
        );
        set_opt(
            &mut policy.briefing.min_changed_lines,
            briefing.min_changed_lines,
            "briefing.min_changed_lines",
            source,
            provenance,
        );
    }

    if let Some(sc) = &layer.selfcheck {
        set_opt(
            &mut policy.selfcheck.questions,
            sc.questions,
            "selfcheck.questions",
            source,
            provenance,
        );
        apply_list(
            &mut policy.selfcheck.types,
            sc.types.clone(),
            sc.types_add.clone(),
            "selfcheck.types",
            source,
            provenance,
        );
        set_opt(
            &mut policy.selfcheck.answerer,
            sc.answerer,
            "selfcheck.answerer",
            source,
            provenance,
        );
        if let Some(tb) = sc.time_box_seconds {
            policy.selfcheck.time_box_seconds = Some(tb);
            provenance.insert("selfcheck.time_box_seconds".to_string(), source.clone());
        }
        set_opt(
            &mut policy.selfcheck.language,
            sc.language.clone(),
            "selfcheck.language",
            source,
            provenance,
        );
    }

    if let Some(hooks) = layer.hooks {
        set_opt(
            &mut policy.hooks.teach_back_min_lines,
            hooks.teach_back_min_lines,
            "hooks.teach_back_min_lines",
            source,
            provenance,
        );
    }
}

fn apply_scoring_layer(
    target: &mut super::types::ScoringConfig,
    layer: Option<&super::types::ScoringLayer>,
    source: &PolicySource,
    provenance: &mut BTreeMap<String, PolicySource>,
) {
    let Some(scoring) = layer else { return };
    set_opt(
        &mut target.half_life_days,
        scoring.half_life_days,
        "scoring.half_life_days",
        source,
        provenance,
    );
    set_opt(&mut target.tau, scoring.tau, "scoring.tau", source, provenance);
    set_opt(
        &mut target.expert_threshold,
        scoring.expert_threshold,
        "scoring.expert_threshold",
        source,
        provenance,
    );
    set_opt(
        &mut target.min_experts,
        scoring.min_experts,
        "scoring.min_experts",
        source,
        provenance,
    );
    set_opt(
        &mut target.critical_threshold,
        scoring.critical_threshold,
        "scoring.critical_threshold",
        source,
        provenance,
    );
    apply_list(
        &mut target.critical_paths,
        scoring.critical_paths.clone(),
        scoring.critical_paths_add.clone(),
        "scoring.critical_paths",
        source,
        provenance,
    );
    if let Some(weights) = &scoring.weights {
        for (kind, weight) in weights {
            target.weights.insert(*kind, *weight);
            provenance.insert(format!("scoring.weights.{}", kind.as_str()), source.clone());
        }
    }
    if let Some(cw) = scoring.criticality_weights {
        set_opt(
            &mut target.criticality_weights.churn,
            cw.churn,
            "scoring.criticality_weights.churn",
            source,
            provenance,
        );
        set_opt(
            &mut target.criticality_weights.incidents,
            cw.incidents,
            "scoring.criticality_weights.incidents",
            source,
            provenance,
        );
        set_opt(
            &mut target.criticality_weights.fanin,
            cw.fanin,
            "scoring.criticality_weights.fanin",
            source,
            provenance,
        );
    }
}

fn apply_xp_layer(
    target: &mut XpPolicy,
    xp: XpLayer,
    source: &PolicySource,
    provenance: &mut BTreeMap<String, PolicySource>,
) {
    set_opt(&mut target.base, xp.base, "game.xp.base", source, provenance);
    set_opt(
        &mut target.same_day_divisor,
        xp.same_day_divisor,
        "game.xp.same_day_divisor",
        source,
        provenance,
    );
    set_opt(&mut target.level_base, xp.level_base, "game.xp.level_base", source, provenance);
    set_opt(
        &mut target.level_exponent,
        xp.level_exponent,
        "game.xp.level_exponent",
        source,
        provenance,
    );
}

fn apply_game_notify_data(
    policy: &mut Policy,
    layer: &PolicyLayer,
    source: &PolicySource,
    provenance: &mut BTreeMap<String, PolicySource>,
) {
    if let Some(game) = layer.game {
        set_opt(&mut policy.game.mode, game.mode, "game.mode", source, provenance);
        set_opt(
            &mut policy.game.leaderboards,
            game.leaderboards,
            "game.leaderboards",
            source,
            provenance,
        );
        set_opt(
            &mut policy.game.season_weeks,
            game.season_weeks,
            "game.season_weeks",
            source,
            provenance,
        );
        if let Some(streaks) = game.streaks {
            set_opt(
                &mut policy.game.streaks.respect_working_week,
                streaks.respect_working_week,
                "game.streaks.respect_working_week",
                source,
                provenance,
            );
            set_opt(
                &mut policy.game.streaks.grace_days,
                streaks.grace_days,
                "game.streaks.grace_days",
                source,
                provenance,
            );
        }
        if let Some(xp) = game.xp {
            apply_xp_layer(&mut policy.game.xp, xp, source, provenance);
        }
    }

    if let Some(notify) = &layer.notify {
        if let Some(ch) = notify.channel {
            policy.notify.channel = Some(ch);
            provenance.insert("notify.channel".to_string(), source.clone());
        }
        set_opt(&mut policy.notify.digest, notify.digest, "notify.digest", source, provenance);
        apply_list(
            &mut policy.notify.working_week,
            notify.working_week.clone(),
            notify.working_week_add.clone(),
            "notify.working_week",
            source,
            provenance,
        );
        if let Some(qh) = notify.quiet_hours {
            set_opt(
                &mut policy.notify.quiet_hours.start_hour,
                qh.start_hour,
                "notify.quiet_hours.start_hour",
                source,
                provenance,
            );
            set_opt(
                &mut policy.notify.quiet_hours.end_hour,
                qh.end_hour,
                "notify.quiet_hours.end_hour",
                source,
                provenance,
            );
            set_opt(
                &mut policy.notify.quiet_hours.utc_offset_minutes,
                qh.utc_offset_minutes,
                "notify.quiet_hours.utc_offset_minutes",
                source,
                provenance,
            );
        }
    }

    if let Some(data) = layer.data {
        set_opt(
            &mut policy.data.retention_months,
            data.retention_months,
            "data.retention_months",
            source,
            provenance,
        );
        set_opt(
            &mut policy.data.store_snippets,
            data.store_snippets,
            "data.store_snippets",
            source,
            provenance,
        );
    }
}
