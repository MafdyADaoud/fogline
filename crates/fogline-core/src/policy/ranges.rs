//! Value range checks for resolved policies and the matching JSON Schema fragments.
//!
//! The resolver rejects values that would break the scoring model (for example a zero `tau`,
//! which divides by zero, or an `expert_threshold` above `1.0`, which no score can reach). The
//! same ranges are published in the JSON Schema so editors flag them before `fogline policy
//! validate` does.

use std::collections::BTreeMap;

use schemars::SchemaGenerator;
use schemars::schema::{InstanceType, NumberValidation, Schema, SchemaObject, SingleOrVec};

use super::floor::PolicyError;
use super::resolve::PolicySource;
use super::types::Policy;

/// Range for `expert_threshold` and `critical_threshold`: scores and criticality live in
/// `[0, 1]`, so a threshold outside `(0, 1]` either matches everything or nothing.
const UNIT_INTERVAL: &str = "greater than 0 and at most 1";
/// Range for `tau` and `half_life_days`: both appear as divisors in the scoring formulas.
const POSITIVE: &str = "a finite number greater than 0";
/// Range for signal and criticality weights.
const NON_NEGATIVE: &str = "a finite number of 0 or more";
/// Range for counts that must not be zero.
const AT_LEAST_ONE: &str = "at least 1";
/// Range for the level curve's base and exponent: with both at 1 or more, every level needs
/// at least one more whole XP than the one before, so no level is skipped.
const AT_LEAST_ONE_NUMBER: &str = "a finite number of 1 or more";
/// Range for quiet-hours clock hours.
const HOUR_OF_DAY: &str = "between 0 and 23";
/// Range for fixed UTC offsets in minutes (UTC-12:00 through UTC+14:00).
const UTC_OFFSET_MINUTES: &str = "between -720 and 840";

fn out_of_range(
    key: &str,
    value: String,
    expected: &str,
    provenance: &BTreeMap<String, PolicySource>,
) -> PolicyError {
    PolicyError::OutOfRange {
        key: key.to_string(),
        value,
        expected: expected.to_string(),
        layer: provenance.get(key).cloned().unwrap_or(PolicySource::Org),
    }
}

fn check_f64(
    key: &str,
    value: f64,
    ok: bool,
    expected: &str,
    provenance: &BTreeMap<String, PolicySource>,
) -> Result<(), PolicyError> {
    if ok { Ok(()) } else { Err(out_of_range(key, value.to_string(), expected, provenance)) }
}

fn is_positive(value: f64) -> bool {
    value.is_finite() && value > 0.0
}

fn is_non_negative(value: f64) -> bool {
    value.is_finite() && value >= 0.0
}

fn is_unit(value: f64) -> bool {
    value > 0.0 && value <= 1.0
}

/// Check every ranged value in a resolved policy, naming the key, the value, the allowed range
/// and the layer that set it.
///
/// `NaN` and infinities fail every check.
pub(super) fn check_ranges(
    policy: &Policy,
    provenance: &BTreeMap<String, PolicySource>,
) -> Result<(), PolicyError> {
    let scoring = &policy.scoring;
    check_f64(
        "scoring.expert_threshold",
        scoring.expert_threshold,
        is_unit(scoring.expert_threshold),
        UNIT_INTERVAL,
        provenance,
    )?;
    check_f64(
        "scoring.critical_threshold",
        scoring.critical_threshold,
        is_unit(scoring.critical_threshold),
        UNIT_INTERVAL,
        provenance,
    )?;
    check_f64("scoring.tau", scoring.tau, is_positive(scoring.tau), POSITIVE, provenance)?;
    check_f64(
        "scoring.half_life_days",
        scoring.half_life_days,
        is_positive(scoring.half_life_days),
        POSITIVE,
        provenance,
    )?;
    if scoring.min_experts < 1 {
        return Err(out_of_range(
            "scoring.min_experts",
            scoring.min_experts.to_string(),
            AT_LEAST_ONE,
            provenance,
        ));
    }
    for (kind, weight) in &scoring.weights {
        let key = format!("scoring.weights.{}", kind.as_str());
        check_f64(&key, *weight, is_non_negative(*weight), NON_NEGATIVE, provenance)?;
    }
    let cw = scoring.criticality_weights;
    for (key, weight) in [
        ("scoring.criticality_weights.churn", cw.churn),
        ("scoring.criticality_weights.incidents", cw.incidents),
        ("scoring.criticality_weights.fanin", cw.fanin),
    ] {
        check_f64(key, weight, is_non_negative(weight), NON_NEGATIVE, provenance)?;
    }
    let xp = policy.game.xp;
    for (key, value) in
        [("game.xp.base", xp.base), ("game.xp.same_day_divisor", xp.same_day_divisor)]
    {
        check_f64(key, value, is_positive(value), POSITIVE, provenance)?;
    }
    for (key, value) in
        [("game.xp.level_base", xp.level_base), ("game.xp.level_exponent", xp.level_exponent)]
    {
        let ok = value.is_finite() && value >= 1.0;
        check_f64(key, value, ok, AT_LEAST_ONE_NUMBER, provenance)?;
    }
    if policy.selfcheck.questions < 1 {
        return Err(out_of_range(
            "selfcheck.questions",
            policy.selfcheck.questions.to_string(),
            AT_LEAST_ONE,
            provenance,
        ));
    }
    let qh = policy.notify.quiet_hours;
    if qh.start_hour > 23 {
        return Err(out_of_range(
            "notify.quiet_hours.start_hour",
            qh.start_hour.to_string(),
            HOUR_OF_DAY,
            provenance,
        ));
    }
    if qh.end_hour > 23 {
        return Err(out_of_range(
            "notify.quiet_hours.end_hour",
            qh.end_hour.to_string(),
            HOUR_OF_DAY,
            provenance,
        ));
    }
    if !(-720..=840).contains(&qh.utc_offset_minutes) {
        return Err(out_of_range(
            "notify.quiet_hours.utc_offset_minutes",
            qh.utc_offset_minutes.to_string(),
            UTC_OFFSET_MINUTES,
            provenance,
        ));
    }
    Ok(())
}

// --- JSON Schema fragments (used with `#[schemars(schema_with = "...")]`) ---

fn number_schema(nullable: bool, validation: NumberValidation) -> Schema {
    let instance_type = if nullable {
        SingleOrVec::Vec(vec![InstanceType::Number, InstanceType::Null])
    } else {
        SingleOrVec::Single(Box::new(InstanceType::Number))
    };
    Schema::Object(SchemaObject {
        instance_type: Some(instance_type),
        format: Some("double".to_string()),
        number: Some(Box::new(validation)),
        ..SchemaObject::default()
    })
}

fn positive_validation() -> NumberValidation {
    NumberValidation { exclusive_minimum: Some(0.0), ..NumberValidation::default() }
}

fn unit_validation() -> NumberValidation {
    NumberValidation {
        exclusive_minimum: Some(0.0),
        maximum: Some(1.0),
        ..NumberValidation::default()
    }
}

fn at_least_one_validation() -> NumberValidation {
    NumberValidation { minimum: Some(1.0), ..NumberValidation::default() }
}

/// Schema for a number of 1 or more.
pub(super) fn at_least_one_f64(_: &mut SchemaGenerator) -> Schema {
    number_schema(false, at_least_one_validation())
}

/// Schema for an optional number of 1 or more.
pub(super) fn at_least_one_f64_opt(_: &mut SchemaGenerator) -> Schema {
    number_schema(true, at_least_one_validation())
}

fn non_negative_validation() -> NumberValidation {
    NumberValidation { minimum: Some(0.0), ..NumberValidation::default() }
}

/// Schema for a number greater than 0.
pub(super) fn positive(_: &mut SchemaGenerator) -> Schema {
    number_schema(false, positive_validation())
}

/// Schema for an optional number greater than 0.
pub(super) fn positive_opt(_: &mut SchemaGenerator) -> Schema {
    number_schema(true, positive_validation())
}

/// Schema for a number in `(0, 1]`.
pub(super) fn unit(_: &mut SchemaGenerator) -> Schema {
    number_schema(false, unit_validation())
}

/// Schema for an optional number in `(0, 1]`.
pub(super) fn unit_opt(_: &mut SchemaGenerator) -> Schema {
    number_schema(true, unit_validation())
}

/// Schema for a number of 0 or more.
pub(super) fn non_negative(_: &mut SchemaGenerator) -> Schema {
    number_schema(false, non_negative_validation())
}

/// Schema for an optional number of 0 or more.
pub(super) fn non_negative_opt(_: &mut SchemaGenerator) -> Schema {
    number_schema(true, non_negative_validation())
}

fn weights_schema(nullable: bool) -> Schema {
    let instance_type = if nullable {
        SingleOrVec::Vec(vec![InstanceType::Object, InstanceType::Null])
    } else {
        SingleOrVec::Single(Box::new(InstanceType::Object))
    };
    let mut schema = SchemaObject { instance_type: Some(instance_type), ..SchemaObject::default() };
    schema.object().additional_properties =
        Some(Box::new(number_schema(false, non_negative_validation())));
    Schema::Object(schema)
}

/// Schema for a map of signal kind to a weight of 0 or more.
pub(super) fn weights(_: &mut SchemaGenerator) -> Schema {
    weights_schema(false)
}

/// Schema for an optional map of signal kind to a weight of 0 or more.
pub(super) fn weights_opt(_: &mut SchemaGenerator) -> Schema {
    weights_schema(true)
}
