#![forbid(unsafe_code)]
//! Seed freshness and havoc stacking budget calculator (Wave K M568).
//!
//! Combines seed age decay, execution decay and novelty boost into a smooth
//! freshness score, then derives a havoc stack depth and per-stage execution
//! budget. Pure `std` + `serde`, deterministic, no unsafe code.

use serde::{Deserialize, Serialize};

/// Minimum havoc stack depth (number of stacked havoc mutations per stage).
pub const MIN_STACK_DEPTH: u32 = 1;
/// Maximum havoc stack depth.
pub const MAX_STACK_DEPTH: u32 = 64;

/// Minimum per-stage execution budget.
pub const MIN_STAGE_BUDGET: u32 = 8;
/// Maximum per-stage execution budget.
pub const MAX_STAGE_BUDGET: u32 = 4096;

/// Default MOpt best-operator probability when the input is non-finite.
const DEFAULT_MOPT_BEST_PROB: f64 = 0.167;
/// Lower bound for a sanitized MOpt best-operator probability.
const MIN_MOPT_BEST_PROB: f64 = 0.03;

/// Inputs feeding the havoc budget calculator.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
pub struct HavocBudgetInput {
    pub seed_age_gens: u32,
    pub execs_since_discovery: u64,
    pub new_edges_found: u32,
    pub power_energy: u32,
    pub mopt_best_prob: f64,
}

/// Derived havoc stacking budget for a single seed.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
pub struct HavocBudget {
    pub stack_depth: u32,
    pub stage_budget: u32,
    pub freshness_score: f64,
}

/// Computes a smooth freshness score in `[0.0, 1.0]`.
///
/// Combines age decay, execution decay and a novelty boost so that fresher
/// and higher-novelty seeds score strictly higher.
pub fn compute_freshness(
    seed_age_gens: u32,
    execs_since_discovery: u64,
    new_edges_found: u32,
) -> f64 {
    let age_decay = 1.0 / (1.0 + 0.15 * seed_age_gens as f64);
    let exec_decay = 1.0 / (1.0 + (execs_since_discovery as f64 / 5000.0));
    let edges = new_edges_found as f64;
    let novelty = edges / (edges + 4.0);

    let base = 0.5 * age_decay + 0.3 * exec_decay;
    let score = base + 0.2 * novelty;
    if score.is_finite() {
        score.clamp(0.0, 1.0)
    } else {
        0.0
    }
}

/// Sanitizes `mopt_best_prob`: clamps finite values into `0.03..=1.0`,
/// defaulting to `0.167` when non-finite.
fn sanitize_mopt_prob(value: f64) -> f64 {
    if value.is_finite() {
        value.clamp(MIN_MOPT_BEST_PROB, 1.0)
    } else {
        DEFAULT_MOPT_BEST_PROB
    }
}

/// Computes the havoc stacking budget for a seed.
pub fn compute_havoc_budget(input: &HavocBudgetInput) -> HavocBudget {
    let mopt_prob = sanitize_mopt_prob(input.mopt_best_prob);
    let freshness_score = compute_freshness(
        input.seed_age_gens,
        input.execs_since_discovery,
        input.new_edges_found,
    );

    // Fresher, higher-novelty seeds get focused shallow-to-medium stacking;
    // stale seeds escalate deeper havoc stacking.
    let depth_span = (MAX_STACK_DEPTH - MIN_STACK_DEPTH) as f64;
    let raw_depth = MIN_STACK_DEPTH as f64 + (1.0 - freshness_score) * depth_span;
    let rounded_depth = if raw_depth.is_finite() {
        raw_depth.round()
    } else {
        MIN_STACK_DEPTH as f64
    };
    let stack_depth = rounded_depth
        .clamp(MIN_STACK_DEPTH as f64, MAX_STACK_DEPTH as f64) as u32;

    // Stage budget scales with power energy, freshness and MOpt confidence.
    let raw_budget = input.power_energy as f64 * (0.5 + freshness_score) * (0.75 + mopt_prob);
    let rounded_budget = if raw_budget.is_finite() {
        raw_budget.round()
    } else {
        MIN_STAGE_BUDGET as f64
    };
    let stage_budget = rounded_budget
        .clamp(MIN_STAGE_BUDGET as f64, MAX_STAGE_BUDGET as f64) as u32;

    HavocBudget {
        stack_depth,
        stage_budget,
        freshness_score,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fresh_high_novelty_beats_stale_zero_novelty() {
        let fresh = HavocBudgetInput {
            seed_age_gens: 0,
            execs_since_discovery: 0,
            new_edges_found: 32,
            power_energy: 200,
            mopt_best_prob: 0.4,
        };
        let stale = HavocBudgetInput {
            seed_age_gens: 500,
            execs_since_discovery: 1_000_000,
            new_edges_found: 0,
            power_energy: 200,
            mopt_best_prob: 0.4,
        };
        let fresh_budget = compute_havoc_budget(&fresh);
        let stale_budget = compute_havoc_budget(&stale);

        assert!(
            fresh_budget.freshness_score > stale_budget.freshness_score,
            "fresh {} should beat stale {}",
            fresh_budget.freshness_score,
            stale_budget.freshness_score
        );
        assert!(fresh_budget.stage_budget >= stale_budget.stage_budget);
        assert!(fresh_budget.stack_depth <= stale_budget.stack_depth);
    }

    #[test]
    fn stack_depth_always_clamped_in_range() {
        let extremes = [
            (0u32, 0u64, 0u32),
            (u32::MAX, u64::MAX, u32::MAX),
            (1, 1, 1),
            (10_000, 5_000_000, 300),
        ];
        for &(age, execs, edges) in &extremes {
            let budget = compute_havoc_budget(&HavocBudgetInput {
                seed_age_gens: age,
                execs_since_discovery: execs,
                new_edges_found: edges,
                power_energy: 100,
                mopt_best_prob: 0.5,
            });
            assert!(
                (MIN_STACK_DEPTH..=MAX_STACK_DEPTH).contains(&budget.stack_depth),
                "depth {} out of range",
                budget.stack_depth
            );
        }
    }

    #[test]
    fn stage_budget_saturates_at_max() {
        let huge = HavocBudgetInput {
            seed_age_gens: 0,
            execs_since_discovery: 0,
            new_edges_found: 1_000_000,
            power_energy: u32::MAX,
            mopt_best_prob: 1.0,
        };
        let budget = compute_havoc_budget(&huge);
        assert!(
            budget.stage_budget <= MAX_STAGE_BUDGET,
            "budget {} exceeded max",
            budget.stage_budget
        );
        assert_eq!(budget.stage_budget, MAX_STAGE_BUDGET);
    }

    #[test]
    fn non_finite_mopt_prob_is_sanitized() {
        for &bad in &[f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            let budget = compute_havoc_budget(&HavocBudgetInput {
                seed_age_gens: 3,
                execs_since_discovery: 100,
                new_edges_found: 5,
                power_energy: 512,
                mopt_best_prob: bad,
            });
            assert!(budget.freshness_score.is_finite());
            assert!((MIN_STACK_DEPTH..=MAX_STACK_DEPTH).contains(&budget.stack_depth));
            assert!((MIN_STAGE_BUDGET..=MAX_STAGE_BUDGET).contains(&budget.stage_budget));

            let clean = compute_havoc_budget(&HavocBudgetInput {
                seed_age_gens: 3,
                execs_since_discovery: 100,
                new_edges_found: 5,
                power_energy: 512,
                mopt_best_prob: DEFAULT_MOPT_BEST_PROB,
            });
            assert_eq!(budget, clean);
        }
    }

    #[test]
    fn zero_inputs_are_safe() {
        let budget = compute_havoc_budget(&HavocBudgetInput {
            seed_age_gens: 0,
            execs_since_discovery: 0,
            new_edges_found: 0,
            power_energy: 0,
            mopt_best_prob: 0.0,
        });
        assert!(budget.freshness_score.is_finite());
        assert!((0.0..=1.0).contains(&budget.freshness_score));
        assert!((MIN_STACK_DEPTH..=MAX_STACK_DEPTH).contains(&budget.stack_depth));
        assert_eq!(budget.stage_budget, MIN_STAGE_BUDGET);
    }
}