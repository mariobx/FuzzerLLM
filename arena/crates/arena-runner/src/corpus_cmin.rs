#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::collections::HashSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CminTieBreak {
    #[default]
    Size,
    Speed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CminSeed {
    pub seed_id: String,
    pub size_bytes: usize,
    #[serde(default)]
    pub exec_us: u64,
    pub edges: Vec<u32>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CminReport {
    pub total_seeds: usize,
    pub kept_seed_ids: Vec<String>,
    pub dropped_count: usize,
    pub bytes_before: usize,
    pub bytes_after: usize,
    pub compression_ratio: f64,
    pub total_unique_edges: usize,
    pub preserved_edges: usize,
}

pub fn distill_corpus_cmin(seeds: &[CminSeed], tie_break: CminTieBreak) -> CminReport {
    let mut universe: HashSet<u32> = HashSet::new();
    let mut bytes_before: usize = 0;

    for seed in seeds {
        bytes_before = bytes_before.saturating_add(seed.size_bytes);
        for edge in &seed.edges {
            universe.insert(*edge);
        }
    }

    if seeds.is_empty() || universe.is_empty() {
        let compression_ratio = if bytes_before == 0 { 0.0 } else { 1.0 };
        return CminReport {
            total_seeds: seeds.len(),
            kept_seed_ids: vec![],
            dropped_count: seeds.len(),
            bytes_before,
            bytes_after: 0,
            compression_ratio,
            total_unique_edges: 0,
            preserved_edges: 0,
        };
    }

    let deduped_edges: Vec<HashSet<u32>> = seeds
        .iter()
        .map(|seed| seed.edges.iter().copied().collect::<HashSet<u32>>())
        .collect();

    let mut uncovered = universe.clone();
    let mut used = vec![false; seeds.len()];
    let mut kept_seed_ids: Vec<String> = Vec::new();
    let mut bytes_after: usize = 0;

    while !uncovered.is_empty() {
        let mut best_idx: Option<usize> = None;
        let mut best_gain: usize = 0;

        for idx in 0..seeds.len() {
            if used[idx] {
                continue;
            }
            let gain = deduped_edges[idx]
                .iter()
                .filter(|edge| uncovered.contains(edge))
                .count();
            if gain == 0 {
                continue;
            }

            let better = match best_idx {
                None => true,
                Some(current_best) => {
                    if gain != best_gain {
                        gain > best_gain
                    } else {
                        tie_break_less(&seeds[idx], &seeds[current_best], tie_break)
                    }
                }
            };

            if better {
                best_idx = Some(idx);
                best_gain = gain;
            }
        }

        let chosen = match best_idx {
            Some(idx) => idx,
            None => break,
        };

        used[chosen] = true;
        kept_seed_ids.push(seeds[chosen].seed_id.clone());
        bytes_after = bytes_after.saturating_add(seeds[chosen].size_bytes);

        for edge in &deduped_edges[chosen] {
            uncovered.remove(edge);
        }
    }

    let preserved_edges = universe.len().saturating_sub(uncovered.len());
    let total_unique_edges = universe.len();
    let compression_ratio = if bytes_before == 0 {
        0.0
    } else {
        (1.0 - (bytes_after as f64 / bytes_before as f64)).clamp(0.0, 1.0)
    };

    CminReport {
        total_seeds: seeds.len(),
        kept_seed_ids,
        dropped_count: seeds.len().saturating_sub(used.iter().filter(|u| **u).count()),
        bytes_before,
        bytes_after,
        compression_ratio,
        total_unique_edges,
        preserved_edges,
    }
}

fn tie_break_less(a: &CminSeed, b: &CminSeed, tie_break: CminTieBreak) -> bool {
    match tie_break {
        CminTieBreak::Size => {
            if a.size_bytes != b.size_bytes {
                a.size_bytes < b.size_bytes
            } else if a.exec_us != b.exec_us {
                a.exec_us < b.exec_us
            } else {
                a.seed_id < b.seed_id
            }
        }
        CminTieBreak::Speed => {
            if a.exec_us != b.exec_us {
                a.exec_us < b.exec_us
            } else if a.size_bytes != b.size_bytes {
                a.size_bytes < b.size_bytes
            } else {
                a.seed_id < b.seed_id
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seed(id: &str, size: usize, exec: u64, edges: &[u32]) -> CminSeed {
        CminSeed {
            seed_id: id.to_string(),
            size_bytes: size,
            exec_us: exec,
            edges: edges.to_vec(),
        }
    }

    #[test]
    fn preserves_all_edges_and_drops_redundant() {
        let seeds = vec![
            seed("s1", 100, 10, &[1, 2, 3]),
            seed("s2", 100, 10, &[1, 2, 3]),
            seed("s3", 50, 5, &[1, 2]),
            seed("s4", 80, 8, &[4, 5]),
            seed("s5", 200, 20, &[1, 2, 3, 4, 5]),
        ];
        let report = distill_corpus_cmin(&seeds, CminTieBreak::Size);
        assert_eq!(report.total_seeds, 5);
        assert_eq!(report.total_unique_edges, 5);
        assert_eq!(report.preserved_edges, 5);
        assert!(report.kept_seed_ids.contains(&"s5".to_string()) || report.kept_seed_ids.len() <= 2);
        assert!(report.dropped_count >= 1);
        assert!(report.kept_seed_ids.len() < seeds.len());
    }

    #[test]
    fn tie_break_size_prefers_smaller_size() {
        let seeds = vec![
            seed("large", 500, 10, &[1]),
            seed("small", 100, 10, &[1]),
        ];
        let report = distill_corpus_cmin(&seeds, CminTieBreak::Size);
        assert_eq!(report.kept_seed_ids, vec!["small".to_string()]);
        assert_eq!(report.dropped_count, 1);
    }

    #[test]
    fn tie_break_speed_prefers_faster_exec() {
        let seeds = vec![
            seed("slow", 100, 500, &[1]),
            seed("fast", 500, 10, &[1]),
        ];
        let report_speed = distill_corpus_cmin(&seeds, CminTieBreak::Speed);
        assert_eq!(report_speed.kept_seed_ids, vec!["fast".to_string()]);
        let report_size = distill_corpus_cmin(&seeds, CminTieBreak::Size);
        assert_eq!(report_size.kept_seed_ids, vec!["slow".to_string()]);
    }

    #[test]
    fn deterministic_independent_of_permutation() {
        let base = vec![
            seed("a", 100, 10, &[1, 2]),
            seed("b", 100, 10, &[3, 4]),
            seed("c", 100, 10, &[1, 2, 3, 4]),
            seed("d", 100, 10, &[5]),
        ];
        let reversed: Vec<CminSeed> = base.iter().rev().cloned().collect();
        let r1 = distill_corpus_cmin(&base, CminTieBreak::Size);
        let r2 = distill_corpus_cmin(&reversed, CminTieBreak::Size);
        assert_eq!(r1.kept_seed_ids, r2.kept_seed_ids);
        assert_eq!(r1.preserved_edges, r2.preserved_edges);
        assert_eq!(r1.total_unique_edges, r2.total_unique_edges);
    }

    #[test]
    fn empty_and_zero_edge_seeds_are_safe() {
        let empty: Vec<CminSeed> = vec![];
        let r = distill_corpus_cmin(&empty, CminTieBreak::Size);
        assert_eq!(r.kept_seed_ids, Vec::<String>::new());
        assert_eq!(r.dropped_count, 0);
        assert_eq!(r.bytes_before, 0);
        assert_eq!(r.bytes_after, 0);
        assert_eq!(r.compression_ratio, 0.0);
        assert_eq!(r.total_unique_edges, 0);
        assert_eq!(r.preserved_edges, 0);

        let zero_edges = vec![seed("z1", 20, 5, &[]), seed("z2", 30, 6, &[])];
        let r2 = distill_corpus_cmin(&zero_edges, CminTieBreak::Size);
        assert_eq!(r2.kept_seed_ids, Vec::<String>::new());
        assert_eq!(r2.dropped_count, 2);
        assert_eq!(r2.bytes_before, 50);
        assert_eq!(r2.bytes_after, 0);
        assert_eq!(r2.compression_ratio, 1.0);
        assert_eq!(r2.total_unique_edges, 0);
        assert_eq!(r2.preserved_edges, 0);
    }

    #[test]
    fn compression_ratio_and_dedup_edge_counts() {
        let seeds = vec![
            seed("s1", 100, 10, &[1, 2, 2, 3]),
            seed("s2", 300, 20, &[4, 5]),
        ];
        let report = distill_corpus_cmin(&seeds, CminTieBreak::Size);
        assert_eq!(report.bytes_before, 400);
        assert_eq!(report.bytes_after, 400);
        assert_eq!(report.compression_ratio, 0.0);
        assert_eq!(report.total_unique_edges, 5);
        assert_eq!(report.preserved_edges, 5);
        assert_eq!(report.kept_seed_ids.len(), 2);
    }
}