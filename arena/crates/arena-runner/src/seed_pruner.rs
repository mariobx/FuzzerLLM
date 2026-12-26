#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::collections::HashSet;

pub const MAX_PRUNE_SEEDS: usize = 512;
pub const MAX_EDGES_PER_SEED: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeedCoverageRecord {
    #[serde(default)]
    pub seed_id: String,
    #[serde(default)]
    pub size_bytes: usize,
    #[serde(default)]
    pub exec_us: u64,
    #[serde(default)]
    pub age_secs: u64,
    #[serde(default)]
    pub edges: Vec<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeedPruneDecision {
    pub seed_id: String,
    pub dominated_by: String,
    pub size_bytes: usize,
    pub exec_us: u64,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrunePlanReport {
    pub input_seed_count: usize,
    pub kept_seed_ids: Vec<String>,
    pub evicted: Vec<SeedPruneDecision>,
    pub unique_edges_before: usize,
    pub unique_edges_after: usize,
    pub bytes_reclaimed: usize,
}

/// Computes a prune plan that guarantees zero coverage loss.
///
/// Seeds are processed in preference order (fastest, smallest, freshest, then
/// seed id). A seed is kept unless an already-kept seed covers all of its
/// edges. Because every edge of an evicted seed is contained in some kept seed,
/// the union of edges across all kept seeds equals the union across all input
/// seeds.
pub fn compute_prune_plan(
    seeds: &[SeedCoverageRecord],
    stale_after_secs: u64,
) -> Result<PrunePlanReport, String> {
    if seeds.len() > MAX_PRUNE_SEEDS {
        return Err(format!(
            "seed count {} exceeds MAX_PRUNE_SEEDS ({})",
            seeds.len(),
            MAX_PRUNE_SEEDS
        ));
    }

    for (idx, seed) in seeds.iter().enumerate() {
        if seed.edges.len() > MAX_EDGES_PER_SEED {
            return Err(format!(
                "seed at index {} has {} edges, exceeding MAX_EDGES_PER_SEED ({})",
                idx,
                seed.edges.len(),
                MAX_EDGES_PER_SEED
            ));
        }
    }

    // Deduplicate edges per seed and compute the global union before pruning.
    let edge_sets: Vec<HashSet<u32>> = seeds
        .iter()
        .map(|seed| seed.edges.iter().copied().collect())
        .collect();

    let mut unique_edges_before: HashSet<u32> = HashSet::new();
    for set in &edge_sets {
        for edge in set {
            unique_edges_before.insert(*edge);
        }
    }
    let unique_edges_before = unique_edges_before.len();

    // Preference order: faster exec, smaller size, fresher (not stale), then id.
    let mut order: Vec<usize> = (0..seeds.len()).collect();
    order.sort_by(|&a, &b| {
        let sa = &seeds[a];
        let sb = &seeds[b];
        let stale_a = sa.age_secs >= stale_after_secs;
        let stale_b = sb.age_secs >= stale_after_secs;
        sa.exec_us
            .cmp(&sb.exec_us)
            .then_with(|| sa.size_bytes.cmp(&sb.size_bytes))
            .then_with(|| stale_a.cmp(&stale_b))
            .then_with(|| sa.seed_id.cmp(&sb.seed_id))
    });

    let mut kept: Vec<usize> = Vec::new();
    let mut evicted: Vec<SeedPruneDecision> = Vec::new();
    let mut unique_edges_after: HashSet<u32> = HashSet::new();
    let mut bytes_reclaimed: usize = 0;

    for &idx in &order {
        let candidate_edges = &edge_sets[idx];

        // Find an already-kept seed whose edge set covers the candidate's.
        let dominating = kept
            .iter()
            .copied()
            .find(|&k| candidate_edges.is_subset(&edge_sets[k]));

        match dominating {
            Some(dom) => {
                let seed = &seeds[idx];
                let reason = if edge_sets[dom].len() == candidate_edges.len() {
                    "equal edge coverage; preferred seed kept".to_string()
                } else {
                    "edges are a strict subset of a preferred kept seed".to_string()
                };
                bytes_reclaimed = bytes_reclaimed.saturating_add(seed.size_bytes);
                evicted.push(SeedPruneDecision {
                    seed_id: seed.seed_id.clone(),
                    dominated_by: seeds[dom].seed_id.clone(),
                    size_bytes: seed.size_bytes,
                    exec_us: seed.exec_us,
                    reason,
                });
            }
            None => {
                kept.push(idx);
                for edge in candidate_edges {
                    unique_edges_after.insert(*edge);
                }
            }
        }
    }

    let kept_seed_ids: Vec<String> = kept.iter().map(|&i| seeds[i].seed_id.clone()).collect();

    debug_assert_eq!(unique_edges_after.len(), unique_edges_before);

    Ok(PrunePlanReport {
        input_seed_count: seeds.len(),
        kept_seed_ids,
        evicted,
        unique_edges_before,
        unique_edges_after: unique_edges_after.len(),
        bytes_reclaimed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seed(id: &str, size: usize, exec: u64, age: u64, edges: &[u32]) -> SeedCoverageRecord {
        SeedCoverageRecord {
            seed_id: id.to_string(),
            size_bytes: size,
            exec_us: exec,
            age_secs: age,
            edges: edges.to_vec(),
        }
    }

    #[test]
    fn disjoint_edges_keep_all_seeds() {
        let seeds = vec![
            seed("a", 100, 10, 0, &[1, 2]),
            seed("b", 100, 20, 0, &[3, 4]),
            seed("c", 100, 30, 0, &[5, 6]),
        ];
        let report = compute_prune_plan(&seeds, 3600).expect("plan should succeed");
        assert_eq!(report.input_seed_count, 3);
        assert_eq!(report.kept_seed_ids.len(), 3);
        assert!(report.evicted.is_empty());
        assert_eq!(report.bytes_reclaimed, 0);
        assert_eq!(report.unique_edges_before, 6);
        assert_eq!(report.unique_edges_after, 6);
    }

    #[test]
    fn strict_subset_slower_larger_seed_is_evicted() {
        // "small" has fewer edges but covers a strict subset; "big" has more edges.
        // Wait: a seed is only evicted when its edges are a subset of a kept seed.
        // Here the "superset" seed must be preferred (or at least kept before the subset seed).
        // We set the superset seed to be faster/smaller so it is kept first.
        let superset = seed("superset", 50, 5, 0, &[1, 2, 3]);
        let subset = seed("subset", 90, 50, 100, &[1]);
        let seeds = vec![subset, superset];
        // Preference order: superset (exec 5) before subset (exec 50).
        // Superset kept; subset edges {1} is subset of {1,2,3} -> evicted.
        let report = compute_prune_plan(&seeds, 3600).expect("plan should succeed");
        assert_eq!(report.kept_seed_ids, vec!["superset".to_string()]);
        assert_eq!(report.evicted.len(), 1);
        assert_eq!(report.evicted[0].seed_id, "subset");
        assert_eq!(report.evicted[0].dominated_by, "superset");
        assert_eq!(report.bytes_reclaimed, 90);
        assert_eq!(report.unique_edges_before, 3);
        assert_eq!(report.unique_edges_after, 3);
    }

    #[test]
    fn equal_edges_tie_break_keeps_faster_smaller_seed() {
        let fast_small = seed("fast_small", 40, 10, 0, &[7, 8, 9]);
        let slow_large = seed("slow_large", 80, 99, 10, &[7, 8, 9]);
        let seeds = vec![slow_large, fast_small];
        let report = compute_prune_plan(&seeds, 3600).expect("plan should succeed");
        assert_eq!(report.kept_seed_ids, vec!["fast_small".to_string()]);
        assert_eq!(report.evicted.len(), 1);
        assert_eq!(report.evicted[0].seed_id, "slow_large");
        assert_eq!(report.evicted[0].dominated_by, "fast_small");
        assert_eq!(report.bytes_reclaimed, 80);
        assert_eq!(report.unique_edges_before, 3);
        assert_eq!(report.unique_edges_after, 3);
    }

    #[test]
    fn zero_coverage_loss_invariant_holds() {
        let seeds = vec![
            seed("a", 100, 10, 0, &[1, 2, 3]),
            seed("b", 120, 20, 0, &[2, 3, 4]),
            seed("c", 80, 30, 0, &[1]),
            seed("d", 50, 5, 0, &[1, 2, 3, 4]),
            seed("e", 10, 40, 4000, &[9]),
            seed("e_dup", 10, 41, 10, &[9]),
        ];
        let report = compute_prune_plan(&seeds, 3600).expect("plan should succeed");
        assert_eq!(
            report.unique_edges_after, report.unique_edges_before,
            "unique edge count must not shrink"
        );
        assert!(report.kept_seed_ids.contains(&"d".to_string()));
        assert!(report.kept_seed_ids.contains(&"e".to_string()));
    }

    #[test]
    fn rejects_over_max_seeds_or_edges() {
        let too_many_seeds: Vec<SeedCoverageRecord> = (0..=MAX_PRUNE_SEEDS)
            .map(|i| seed(&format!("s{i}"), 10, 1, 0, &[i as u32]))
            .collect();
        assert!(compute_prune_plan(&too_many_seeds, 3600).is_err());

        let mut huge_edges = Vec::with_capacity(MAX_EDGES_PER_SEED + 1);
        for i in 0..=(MAX_EDGES_PER_SEED as u32) {
            huge_edges.push(i);
        }
        let too_many_edges = vec![seed("huge", 10, 1, 0, &huge_edges)];
        assert!(compute_prune_plan(&too_many_edges, 3600).is_err());

        // At the boundary, exactly MAX seeds and MAX edges should be accepted.
        let at_max_seeds: Vec<SeedCoverageRecord> = (0..MAX_PRUNE_SEEDS)
            .map(|i| seed(&format!("s{i}"), 10, 1, 0, &[i as u32]))
            .collect();
        assert!(compute_prune_plan(&at_max_seeds, 3600).is_ok());

        let at_max_edges: Vec<u32> = (0..(MAX_EDGES_PER_SEED as u32)).collect();
        let ok_seed = vec![seed("ok", 10, 1, 0, &at_max_edges)];
        assert!(compute_prune_plan(&ok_seed, 3600).is_ok());
    }
}