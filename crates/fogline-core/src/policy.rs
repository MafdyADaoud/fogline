//! Scoring policy. Every constant that affects a score lives here, never in code.

/// The scoring constants a team can tune (see `.fogline.yml`).
#[derive(Debug, Clone, Copy, PartialEq)]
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
}

impl Default for ScoringPolicy {
    fn default() -> Self {
        Self::BALANCED
    }
}
