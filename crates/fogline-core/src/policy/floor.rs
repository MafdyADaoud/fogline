//! Organization floors and policy validation errors.

use std::collections::BTreeMap;
use std::fmt;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use super::resolve::PolicySource;
use super::types::{GateMode, Policy, PolicyLayer, VisibilityLevel};

/// Organization-level minimum strictness boundaries that lower layers cannot relax.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, JsonSchema)]
pub struct OrgFloor {
    /// Widest allowed individual visibility on the ladder `private < lead < team < public`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_individual_visibility: Option<VisibilityLevel>,
    /// When `Some(true)`, lower layers cannot turn off the onboarding consent prompt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub require_consent: Option<bool>,
    /// When `true`, lower layers cannot set `data.store_snippets = true`.
    #[serde(default)]
    pub forbid_store_snippets: bool,
    /// Maximum allowed retention window in months.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_retention_months: Option<u32>,
    /// Minimum required experts per critical module (`E`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_experts: Option<u32>,
    /// Minimum required expert score threshold (`theta`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_expert_threshold: Option<f64>,
    /// Maximum allowed signal decay half-life in days (`H`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_half_life_days: Option<f64>,
    /// Minimum required self-check question count.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_questions: Option<u32>,
    /// Minimum required merge gate enforcement mode across all gate rules.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_gate_mode: Option<GateMode>,
}

/// Errors produced when validating or resolving a policy.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PolicyError {
    /// A policy layer or resolved value attempted to relax an organization floor.
    #[error("policy violates org floor `{floor}` (set by {layer}): {detail}")]
    FloorViolation {
        /// Dotted name of the violated floor setting.
        floor: String,
        /// Layer that introduced the violating value.
        layer: PolicySource,
        /// Human-readable explanation of the constraint.
        detail: String,
    },
    /// A resolved policy value is outside its allowed range.
    #[error("policy value `{key}` = {value} (set by {layer}) is out of range: must be {expected}")]
    OutOfRange {
        /// Dotted policy key (for example `scoring.tau`).
        key: String,
        /// The rejected value, as written.
        value: String,
        /// The allowed range, in words.
        expected: String,
        /// Layer that set the rejected value.
        layer: PolicySource,
    },
    /// A policy layer specified an unsupported schema version.
    #[error("unsupported policy version {version}; expected 1")]
    UnsupportedVersion {
        /// Unsupported version number.
        version: u32,
    },
    /// Layers were supplied out of cascade precedence order.
    #[error("policy layer `{current}` cannot follow more specific layer `{previous}`")]
    InvalidLayerOrder {
        /// Previous (more specific) layer.
        previous: PolicySource,
        /// Subsequent (less specific) layer.
        current: PolicySource,
    },
}

fn violation(floor: &str, layer: &PolicySource, detail: String) -> PolicyError {
    PolicyError::FloorViolation { floor: floor.to_string(), layer: layer.clone(), detail }
}

fn source_for(provenance: &BTreeMap<String, PolicySource>, key: &str) -> PolicySource {
    provenance.get(key).cloned().unwrap_or(PolicySource::Org)
}

impl OrgFloor {
    /// Validate a single [`PolicyLayer`] against this floor (used at save time).
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::FloorViolation`] naming the violated floor if any explicitly set
    /// field in `layer` relaxes this floor.
    pub fn check_layer(
        &self,
        layer: &PolicyLayer,
        source: &PolicySource,
    ) -> Result<(), PolicyError> {
        self.check_layer_privacy_and_data(layer, source)?;
        self.check_layer_scoring_and_gates(layer, source)
    }

    fn check_layer_privacy_and_data(
        &self,
        layer: &PolicyLayer,
        source: &PolicySource,
    ) -> Result<(), PolicyError> {
        if let Some(vis) = layer.visibility {
            if let Some(max_vis) = self.max_individual_visibility
                && let Some(individual) = vis.individual
                && individual > max_vis
            {
                return Err(violation(
                    "visibility.individual",
                    source,
                    format!("{individual:?} exceeds max_individual_visibility {max_vis:?}"),
                ));
            }
            if self.require_consent == Some(true) && vis.require_consent == Some(false) {
                return Err(violation(
                    "visibility.require_consent",
                    source,
                    "require_consent cannot be disabled".to_string(),
                ));
            }
        }

        if let Some(data) = layer.data {
            if self.forbid_store_snippets && data.store_snippets == Some(true) {
                return Err(violation(
                    "data.store_snippets",
                    source,
                    "forbid_store_snippets prohibits storing source snippets".to_string(),
                ));
            }
            if let Some(max_months) = self.max_retention_months
                && let Some(months) = data.retention_months
                && months > max_months
            {
                return Err(violation(
                    "data.retention_months",
                    source,
                    format!("{months} exceeds max_retention_months {max_months}"),
                ));
            }
        }

        Ok(())
    }

    fn check_layer_scoring_and_gates(
        &self,
        layer: &PolicyLayer,
        source: &PolicySource,
    ) -> Result<(), PolicyError> {
        if let Some(scoring) = &layer.scoring {
            if let Some(min_e) = self.min_experts
                && let Some(e) = scoring.min_experts
                && e < min_e
            {
                return Err(violation(
                    "scoring.min_experts",
                    source,
                    format!("{e} is below min_experts {min_e}"),
                ));
            }
            if let Some(min_theta) = self.min_expert_threshold
                && let Some(theta) = scoring.expert_threshold
                && theta < min_theta
            {
                return Err(violation(
                    "scoring.expert_threshold",
                    source,
                    format!("{theta} is below min_expert_threshold {min_theta}"),
                ));
            }
            if let Some(max_h) = self.max_half_life_days
                && let Some(h) = scoring.half_life_days
                && h > max_h
            {
                return Err(violation(
                    "scoring.half_life_days",
                    source,
                    format!("{h} exceeds max_half_life_days {max_h}"),
                ));
            }
        }

        if let Some(sc) = &layer.selfcheck
            && let Some(min_q) = self.min_questions
            && let Some(q) = sc.questions
            && q < min_q
        {
            return Err(violation(
                "selfcheck.questions",
                source,
                format!("{q} is below min_questions {min_q}"),
            ));
        }

        if let Some(min_mode) = self.min_gate_mode {
            if let Some(gates) = &layer.gates {
                check_gates_floor(gates, min_mode, source)?;
            }
            if let Some(gates_add) = &layer.gates_add {
                for rule in gates_add {
                    if rule.mode < min_mode {
                        return Err(violation(
                            "gates.mode",
                            source,
                            format!(
                                "gate `{}` mode {:?} is below min_gate_mode {min_mode:?}",
                                rule.name, rule.mode
                            ),
                        ));
                    }
                }
            }
        }

        Ok(())
    }

    /// Validate a resolved [`Policy`] against this floor using provenance to identify the
    /// offending layer.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::FloorViolation`] naming the violated floor and source layer.
    pub fn check_policy(
        &self,
        policy: &Policy,
        provenance: &BTreeMap<String, PolicySource>,
    ) -> Result<(), PolicyError> {
        if let Some(max_vis) = self.max_individual_visibility
            && policy.visibility.individual > max_vis
        {
            return Err(violation(
                "visibility.individual",
                &source_for(provenance, "visibility.individual"),
                format!(
                    "{:?} exceeds max_individual_visibility {max_vis:?}",
                    policy.visibility.individual
                ),
            ));
        }

        if self.require_consent == Some(true) && !policy.visibility.require_consent {
            return Err(violation(
                "visibility.require_consent",
                &source_for(provenance, "visibility.require_consent"),
                "require_consent cannot be disabled".to_string(),
            ));
        }

        if self.forbid_store_snippets && policy.data.store_snippets {
            return Err(violation(
                "data.store_snippets",
                &source_for(provenance, "data.store_snippets"),
                "forbid_store_snippets prohibits storing source snippets".to_string(),
            ));
        }

        if let Some(max_months) = self.max_retention_months
            && policy.data.retention_months > max_months
        {
            return Err(violation(
                "data.retention_months",
                &source_for(provenance, "data.retention_months"),
                format!(
                    "{} exceeds max_retention_months {max_months}",
                    policy.data.retention_months
                ),
            ));
        }

        if let Some(min_e) = self.min_experts
            && policy.scoring.min_experts < min_e
        {
            return Err(violation(
                "scoring.min_experts",
                &source_for(provenance, "scoring.min_experts"),
                format!("{} is below min_experts {min_e}", policy.scoring.min_experts),
            ));
        }

        if let Some(min_theta) = self.min_expert_threshold
            && policy.scoring.expert_threshold < min_theta
        {
            return Err(violation(
                "scoring.expert_threshold",
                &source_for(provenance, "scoring.expert_threshold"),
                format!(
                    "{} is below min_expert_threshold {min_theta}",
                    policy.scoring.expert_threshold
                ),
            ));
        }

        if let Some(max_h) = self.max_half_life_days
            && policy.scoring.half_life_days > max_h
        {
            return Err(violation(
                "scoring.half_life_days",
                &source_for(provenance, "scoring.half_life_days"),
                format!("{} exceeds max_half_life_days {max_h}", policy.scoring.half_life_days),
            ));
        }

        if let Some(min_q) = self.min_questions
            && policy.selfcheck.questions < min_q
        {
            return Err(violation(
                "selfcheck.questions",
                &source_for(provenance, "selfcheck.questions"),
                format!("{} is below min_questions {min_q}", policy.selfcheck.questions),
            ));
        }

        if let Some(min_mode) = self.min_gate_mode {
            check_gates_floor(&policy.gates, min_mode, &source_for(provenance, "gates"))?;
        }

        Ok(())
    }
}

fn check_gates_floor(
    gates: &[super::types::GateRule],
    min_mode: GateMode,
    source: &PolicySource,
) -> Result<(), PolicyError> {
    if gates.is_empty() {
        return Err(violation(
            "gates.mode",
            source,
            format!("gates cannot be empty when min_gate_mode is {min_mode:?}"),
        ));
    }
    for rule in gates {
        if rule.mode < min_mode {
            return Err(violation(
                "gates.mode",
                source,
                format!(
                    "gate `{}` mode {:?} is below min_gate_mode {min_mode:?}",
                    rule.name, rule.mode
                ),
            ));
        }
    }
    Ok(())
}

impl fmt::Display for PolicySource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Preset(preset) => write!(f, "preset:{preset:?}"),
            Self::Org => f.write_str("org"),
            Self::Team => f.write_str("team"),
            Self::Repo => f.write_str("repo"),
            Self::Path(glob) => write!(f, "path:{glob}"),
            Self::Floor => f.write_str("floor"),
        }
    }
}
