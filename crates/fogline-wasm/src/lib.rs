//! # fogline-wasm
//!
//! WebAssembly (`wasm-bindgen`) wrapper over [`fogline_core`] so VS Code and browser tools run the
//! exact same pure scoring and policy engine as native Rust.

pub use fogline_core as core;

use fogline_core::{
    LevelProgress, ModuleInput, OrgFloor, Policy, PolicyLayer, PolicySource, Preset, ScoringConfig,
    Signal, XpSignal, award_xp, evaluate_module as core_evaluate_module,
    evaluate_repo as core_evaluate_repo, member_score as core_member_score,
    resolve_policy as core_resolve_policy,
};
use serde::Serialize;
use thiserror::Error;
use wasm_bindgen::prelude::*;

/// Errors returned by `fogline-wasm` JSON boundary entrypoints.
#[derive(Debug, Error)]
pub enum WasmError {
    /// Failed to parse JSON input or serialize JSON output.
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),

    /// Unknown policy preset name.
    #[error("unknown preset `{0}`; expected `startup`, `balanced`, or `regulated`")]
    UnknownPreset(String),

    /// Policy cascade or organization floor validation failed.
    #[error("policy error: {0}")]
    Policy(#[from] fogline_core::PolicyError),
}

impl From<WasmError> for JsValue {
    fn from(err: WasmError) -> Self {
        Self::from_str(&err.to_string())
    }
}

fn parse_preset(name: &str) -> Result<Preset, WasmError> {
    match name.trim().to_ascii_lowercase().as_str() {
        "startup" => Ok(Preset::Startup),
        "balanced" => Ok(Preset::Balanced),
        "regulated" => Ok(Preset::Regulated),
        _ => Err(WasmError::UnknownPreset(name.to_string())),
    }
}

/// Evaluate formulas 1–6 over a JSON array of [`ModuleInput`] and a [`ScoringConfig`].
///
/// # Errors
///
/// Returns [`WasmError::Json`] if either JSON payload is malformed.
pub fn evaluate_repo_json(inputs_json: &str, config_json: &str) -> Result<String, WasmError> {
    let inputs: Vec<ModuleInput> = serde_json::from_str(inputs_json)?;
    let config: ScoringConfig = serde_json::from_str(config_json)?;
    let report = core_evaluate_repo(&inputs, &config);
    Ok(serde_json::to_string(&report)?)
}

/// Evaluate formulas 1–4 and 6 for a single [`ModuleInput`] JSON payload.
///
/// # Errors
///
/// Returns [`WasmError::Json`] if either JSON payload is malformed.
pub fn evaluate_module_json(input_json: &str, config_json: &str) -> Result<String, WasmError> {
    let input: ModuleInput = serde_json::from_str(input_json)?;
    let config: ScoringConfig = serde_json::from_str(config_json)?;
    let report = core_evaluate_module(&input, &config);
    Ok(serde_json::to_string(&report)?)
}

/// Compute a member's understanding score (`0.0..=1.0`) from JSON [`Signal`]s and [`ScoringConfig`].
///
/// # Errors
///
/// Returns [`WasmError::Json`] if either JSON payload is malformed.
pub fn member_score_json(
    signals_json: &str,
    module_size_lines: u64,
    config_json: &str,
) -> Result<f64, WasmError> {
    let signals: Vec<Signal> = serde_json::from_str(signals_json)?;
    let config: ScoringConfig = serde_json::from_str(config_json)?;
    Ok(core_member_score(&signals, module_size_lines, &config))
}

/// Resolve a policy from preset name, JSON `[(PolicySource, PolicyLayer)]`, and optional
/// [`OrgFloor`] JSON.
///
/// # Errors
///
/// Returns [`WasmError`] on unknown preset, malformed JSON, or org floor/order violation.
pub fn resolve_policy_json(
    preset: &str,
    layers_json: &str,
    floor_json: Option<&str>,
) -> Result<String, WasmError> {
    let parsed_preset = parse_preset(preset)?;
    let layers: Vec<(PolicySource, PolicyLayer)> = serde_json::from_str(layers_json)?;
    let floor: Option<OrgFloor> = floor_json.map(serde_json::from_str).transpose()?;
    let resolved = core_resolve_policy(parsed_preset, &layers, floor.as_ref())?;
    Ok(serde_json::to_string(&resolved)?)
}

/// XP for each signal plus the member's level, as returned by [`xp_report_json`].
#[derive(Debug, Serialize)]
pub struct XpReport {
    /// XP each signal earned, in input order.
    pub awarded: Vec<u64>,
    /// Lifetime total and level.
    pub progress: LevelProgress,
}

/// XP and level for one member's JSON [`XpSignal`]s under a resolved [`Policy`] JSON.
///
/// # Errors
///
/// Returns [`WasmError::Json`] if either JSON payload is malformed.
pub fn xp_report_json(signals_json: &str, policy_json: &str) -> Result<String, WasmError> {
    let signals: Vec<XpSignal> = serde_json::from_str(signals_json)?;
    let policy: Policy = serde_json::from_str(policy_json)?;
    let awarded = award_xp(&signals, &policy);
    let total = awarded.iter().copied().fold(0_u64, u64::saturating_add);
    let progress = fogline_core::level_progress(total, &policy.game.xp);
    Ok(serde_json::to_string(&XpReport { awarded, progress })?)
}

/// Serialize the default Balanced [`ScoringConfig`] to JSON.
///
/// # Errors
///
/// Returns [`WasmError::Json`] if serialization fails.
pub fn balanced_scoring_config_json() -> Result<String, WasmError> {
    let cfg = Policy::from_preset(Preset::Balanced).scoring;
    Ok(serde_json::to_string(&cfg)?)
}

/// Evaluate formulas 1–6 over JSON inputs and config from JavaScript/TypeScript.
///
/// # Errors
///
/// Returns a [`JsValue`] error string if input JSON is invalid.
#[wasm_bindgen(js_name = evaluateRepo)]
pub fn evaluate_repo(inputs_json: &str, config_json: &str) -> Result<String, JsValue> {
    Ok(evaluate_repo_json(inputs_json, config_json)?)
}

/// Evaluate a single module from JavaScript/TypeScript.
///
/// # Errors
///
/// Returns a [`JsValue`] error string if input JSON is invalid.
#[wasm_bindgen(js_name = evaluateModule)]
pub fn evaluate_module(input_json: &str, config_json: &str) -> Result<String, JsValue> {
    Ok(evaluate_module_json(input_json, config_json)?)
}

/// Compute one member's score from JavaScript/TypeScript.
///
/// # Errors
///
/// Returns a [`JsValue`] error string if input JSON is invalid.
#[wasm_bindgen(js_name = memberScore)]
pub fn member_score(
    signals_json: &str,
    module_size_lines: u64,
    config_json: &str,
) -> Result<f64, JsValue> {
    Ok(member_score_json(signals_json, module_size_lines, config_json)?)
}

/// Resolve a cascaded policy with provenance and floor checks from JavaScript/TypeScript.
///
/// # Errors
///
/// Returns a [`JsValue`] error string on unknown preset, invalid JSON, or floor violation.
#[wasm_bindgen(js_name = resolvePolicy)]
#[allow(clippy::needless_pass_by_value)] // wasm-bindgen requires owned Option<String> across the JS ABI
pub fn resolve_policy(
    preset: &str,
    layers_json: &str,
    floor_json: Option<String>,
) -> Result<String, JsValue> {
    Ok(resolve_policy_json(preset, layers_json, floor_json.as_deref())?)
}

/// Return the default Balanced [`ScoringConfig`] JSON from JavaScript/TypeScript.
///
/// # Errors
///
/// Returns a [`JsValue`] error string if serialization fails.
#[wasm_bindgen(js_name = balancedScoringConfig)]
pub fn balanced_scoring_config() -> Result<String, JsValue> {
    Ok(balanced_scoring_config_json()?)
}

/// XP and level for one member's signals from JavaScript/TypeScript.
///
/// # Errors
///
/// Returns a [`JsValue`] error string if input JSON is invalid.
#[wasm_bindgen(js_name = xpReport)]
pub fn xp_report(signals_json: &str, policy_json: &str) -> Result<String, JsValue> {
    Ok(xp_report_json(signals_json, policy_json)?)
}
