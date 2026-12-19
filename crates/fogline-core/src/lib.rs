//! # fogline-core
//!
//! The pure heart of Fogline: domain types, the scoring model and the policy
//! defaults. This crate does **no I/O**, reads no clock and uses no randomness,
//! so the exact same logic runs natively, in CI, on the server and in
//! WebAssembly (VS Code, the browser).
//!
//! The model in one paragraph: every time a person engages with a module
//! (writes it, reviews it substantively, explains it back, fixes an incident in
//! it) Fogline records a [`Signal`]. Signals fade with time and with change to
//! the module. The decayed, weighted sum is squashed into a 0–1 [`score`]. A
//! person "understands" a module above a threshold, and a team's
//! [`understanding_coverage`] is the share of critical modules that at least
//! `min_experts` people understand.

pub mod digest;
pub mod gate;
pub mod policy;
pub mod score;
pub mod signal;
pub mod xp;

pub use digest::{DigestScheduleDecision, evaluate_digest_schedule};
pub use gate::{
    GateBypassInput, GateDecision, GateVerdict, PrGateInput, evaluate_gate, glob_match,
    normalize_rel_path,
};
pub use policy::{
    CriticalityWeights, HookLayer, HookPolicy, OrgFloor, Policy, PolicyError, PolicyLayer,
    PolicySource, Preset, QuietHoursLayer, QuietHoursPolicy, ResolvedPolicy, ScoringConfig,
    ScoringPolicy, VisibilityLevel, XpPolicy, org_floor_json_schema, policy_json_schema,
    policy_layer_json_schema, resolve_policy,
};
pub use score::{
    CriticalityInputs, MemberSignals, ModuleInput, ModuleScoreReport, RepoScoreReport,
    change_decay, comprehension_debt, count_experts, criticality, effective_criticality,
    evaluate_module, evaluate_repo, evidence, evidence_with_config, is_critical, is_expert,
    member_score, score, time_decay, understanding_coverage,
};
pub use signal::{Signal, SignalKind};
pub use xp::{
    LevelProgress, XpSignal, award_xp, level_for_xp, level_progress, local_day, signal_xp,
    total_xp, xp_for_level,
};
