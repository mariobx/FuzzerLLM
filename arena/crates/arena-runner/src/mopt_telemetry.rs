#![forbid(unsafe_code)]
//! Live MOpt batch yield ingestion and havoc budget feedback bridge (Wave L M574).
//!
//! Translates batches of per-operator yield observations into MOpt swarm
//! updates and derives a recommended havoc budget from the resulting snapshot.

use serde::{Deserialize, Serialize};

use crate::havoc_budget::{compute_havoc_budget, HavocBudget, HavocBudgetInput};
use crate::mopt_scheduler::{MoptScheduler, MoptSnapshot, MutatorOp};

/// Bonus edges credited per observed crash, boosting crashy operators.
const CRASH_EDGE_BONUS: u64 = 16;

/// A single per-operator yield observation from a live MOpt batch.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OperatorYield {
    pub op: MutatorOp,
    pub execs: u64,
    pub new_edges: u64,
    #[serde(default)]
    pub crashes: u64,
}

/// Outcome of ingesting a batch of [`OperatorYield`] observations.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MoptBatchSummary {
    pub applied_entries: usize,
    pub skipped_zero_exec: usize,
    pub snapshot: MoptSnapshot,
    pub recommended_havoc: HavocBudget,
}

/// Ingest a batch of operator yield observations into `scheduler` and derive
/// a recommended havoc budget from the resulting state.
///
/// Entries with zero executions carry no efficiency signal and are skipped
/// safely rather than polluting the swarm. Crashes are credited as bonus
/// effective edges so that crash-prone operators are favored.
pub fn ingest_yield_batch(
    scheduler: &mut MoptScheduler,
    batch: &[OperatorYield],
    seed_age_gens: u64,
    power_energy: u64,
) -> MoptBatchSummary {
    let mut applied_entries: usize = 0;
    let mut skipped_zero_exec: usize = 0;
    let mut total_execs: u64 = 0;
    let mut total_edges: u64 = 0;

    for entry in batch {
        if entry.execs == 0 {
            skipped_zero_exec += 1;
            continue;
        }
        let effective_edges = entry
            .new_edges
            .saturating_add(entry.crashes.saturating_mul(CRASH_EDGE_BONUS));
        scheduler.record_yield(entry.op, entry.execs, effective_edges);
        applied_entries += 1;
        total_execs = total_execs.saturating_add(entry.execs);
        total_edges = total_edges.saturating_add(effective_edges);
    }

    let snapshot = scheduler.snapshot();
    let best_prob = snapshot
        .probabilities
        .iter()
        .map(|(_, p)| *p)
        .fold(0.0_f64, f64::max);

    let recommended_havoc = compute_havoc_budget(&HavocBudgetInput {
        seed_age_gens: clamp_u32(seed_age_gens),
        execs_since_discovery: total_execs,
        new_edges_found: clamp_u32(total_edges),
        power_energy: clamp_u32(power_energy),
        mopt_best_prob: best_prob,
    });

    MoptBatchSummary {
        applied_entries,
        skipped_zero_exec,
        snapshot,
        recommended_havoc,
    }
}

/// Saturating narrowing conversion to `u32`.
fn clamp_u32(value: u64) -> u32 {
    if value > u32::MAX as u64 {
        u32::MAX
    } else {
        value as u32
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::havoc_budget::{MAX_STACK_DEPTH, MAX_STAGE_BUDGET, MIN_STACK_DEPTH, MIN_STAGE_BUDGET};

    #[test]
    fn empty_batch_is_idempotent() {
        let mut sched = MoptScheduler::new(11);
        let before = sched.snapshot();

        let summary = ingest_yield_batch(&mut sched, &[], 5, 300);

        assert_eq!(summary.applied_entries, 0);
        assert_eq!(summary.skipped_zero_exec, 0);
        assert_eq!(summary.snapshot, before);
        assert_eq!(summary.snapshot, sched.snapshot());
        assert_eq!(summary.snapshot.total_updates, 0);
    }

    #[test]
    fn zero_exec_entries_are_skipped_safely() {
        let mut sched = MoptScheduler::new(23);
        let batch = [
            OperatorYield {
                op: MutatorOp::Bitflip,
                execs: 0,
                new_edges: 50,
                crashes: 4,
            },
            OperatorYield {
                op: MutatorOp::Havoc,
                execs: 0,
                new_edges: 0,
                crashes: 0,
            },
            OperatorYield {
                op: MutatorOp::I2s,
                execs: 100,
                new_edges: 12,
                crashes: 0,
            },
        ];

        let summary = ingest_yield_batch(&mut sched, &batch, 2, 256);

        assert_eq!(summary.skipped_zero_exec, 2);
        assert_eq!(summary.applied_entries, 1);
        assert_eq!(summary.snapshot.total_updates, 1);
        for (_, p) in &summary.snapshot.probabilities {
            assert!(p.is_finite(), "non-finite probability: {p}");
            assert!(*p > 0.0);
        }
    }

    #[test]
    fn crash_bonus_boosts_operator_probability() {
        let mut plain_sched = MoptScheduler::new(31);
        let mut crash_sched = MoptScheduler::new(31);

        let plain = [OperatorYield {
            op: MutatorOp::Dict,
            execs: 100,
            new_edges: 10,
            crashes: 0,
        }];
        let crashy = [OperatorYield {
            op: MutatorOp::Dict,
            execs: 100,
            new_edges: 10,
            crashes: 20,
        }];

        for _ in 0..8 {
            ingest_yield_batch(&mut plain_sched, &plain, 1, 128);
            ingest_yield_batch(&mut crash_sched, &crashy, 1, 128);
        }

        let plain_prob = plain_sched
            .snapshot()
            .probabilities
            .iter()
            .find(|(op, _)| *op == MutatorOp::Dict)
            .map(|(_, p)| *p)
            .expect("dict probability present");
        let crash_prob = crash_sched
            .snapshot()
            .probabilities
            .iter()
            .find(|(op, _)| *op == MutatorOp::Dict)
            .map(|(_, p)| *p)
            .expect("dict probability present");

        assert!(
            crash_prob > plain_prob,
            "crash bonus should boost Dict: plain {plain_prob} vs crashy {crash_prob}"
        );
    }

    #[test]
    fn recommended_havoc_stays_within_valid_bounds() {
        let mut sched = MoptScheduler::new(41);
        let batch = [
            OperatorYield {
                op: MutatorOp::Havoc,
                execs: 5_000,
                new_edges: 300,
                crashes: 5,
            },
            OperatorYield {
                op: MutatorOp::Splice,
                execs: 1_000,
                new_edges: 20,
                crashes: 0,
            },
        ];

        for &(age, energy) in &[(0u64, 0u64), (u64::MAX, u64::MAX), (7, 900), (250, 128)] {
            let summary = ingest_yield_batch(&mut sched, &batch, age, energy);
            let havoc = summary.recommended_havoc;
            assert!(
                (MIN_STACK_DEPTH..=MAX_STACK_DEPTH).contains(&havoc.stack_depth),
                "stack_depth {} out of range",
                havoc.stack_depth
            );
            assert!(
                (MIN_STAGE_BUDGET..=MAX_STAGE_BUDGET).contains(&havoc.stage_budget),
                "stage_budget {} out of range",
                havoc.stage_budget
            );
            assert!(havoc.freshness_score.is_finite());
            assert!((0.0..=1.0).contains(&havoc.freshness_score));
        }
    }
}