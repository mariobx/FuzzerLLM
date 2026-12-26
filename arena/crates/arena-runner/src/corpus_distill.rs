//! Greedy weighted set-cover corpus distillation (`cmin`) for arena seeds.
//!
//! Given a collection of seed documents, each linked to the set of graph
//! edges it covers, this module selects a minimal-cost subset of seeds whose
//! union of edges equals the union of all edges reachable from the input.

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::collections::HashSet;

/// Summary of a corpus distillation run.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DistillReport {
    pub before_count: usize,
    pub after_count: usize,
    pub total_unique_edges: usize,
    pub covered_edges: usize,
    pub before_bytes: usize,
    pub after_bytes: usize,
    pub selected_ids: Vec<String>,
}

/// Pick seeds with a deterministic greedy weighted set-cover.
///
/// Each input tuple is `(seed_id, covered_edge_ids, byte_len)`. Selection
/// maximizes newly-covered edges, breaking ties by smallest `byte_len` and
/// then lexicographically smallest `seed_id`. Seeds with no edges are never
/// selected.
pub fn distill_corpus_greedy(seed_edges: &[(String, Vec<u32>, usize)]) -> Vec<String> {
    let mut remaining: Vec<(&str, HashSet<u32>, usize)> = seed_edges
        .iter()
        .map(|(id, edges, bytes)| {
            (
                id.as_str(),
                edges.iter().copied().collect::<HashSet<u32>>(),
                *bytes,
            )
        })
        .filter(|(_, set, _)| !set.is_empty())
        .collect();

    let mut uncovered: HashSet<u32> = remaining
        .iter()
        .flat_map(|(_, s, _)| s.iter().copied())
        .collect();
    let mut selected: Vec<String> = Vec::new();

    while !uncovered.is_empty() {
        let mut best: Option<(usize, usize, &str)> = None;
        for (id, set, bytes) in &remaining {
            let gain = set.iter().filter(|e| uncovered.contains(e)).count();
            if gain == 0 {
                continue;
            }
            let key = (gain, *bytes, *id);
            let better = match best {
                None => true,
                Some((bg, bb, bi)) => {
                    gain > bg || (gain == bg && (key.1 < bb || (key.1 == bb && key.2 < bi)))
                }
            };
            if better {
                best = Some((gain, *bytes, *id));
            }
        }
        let Some((_, _, winner_id)) = best else {
            break;
        };
        let Some(pos) = remaining.iter().position(|(id, _, _)| *id == winner_id) else {
            break;
        };
        let (_, set, _) = remaining.swap_remove(pos);
        uncovered.retain(|e| !set.contains(e));
        selected.push(winner_id.to_string());
    }

    selected
}

/// Run greedy distillation and return a full [`DistillReport`].
pub fn distill_corpus_with_report(seed_edges: &[(String, Vec<u32>, usize)]) -> DistillReport {
    let mut all_edges: HashSet<u32> = HashSet::new();
    let mut before_bytes = 0usize;
    for (_, edges, bytes) in seed_edges {
        all_edges.extend(edges.iter().copied());
        before_bytes += *bytes;
    }

    let selected_ids = distill_corpus_greedy(seed_edges);
    let selected_set: HashSet<&str> = selected_ids.iter().map(String::as_str).collect();

    let mut covered: HashSet<u32> = HashSet::new();
    let mut after_bytes = 0usize;
    for (id, edges, bytes) in seed_edges {
        if selected_set.contains(id.as_str()) {
            covered.extend(edges.iter().copied());
            after_bytes += *bytes;
        }
    }

    DistillReport {
        before_count: seed_edges.len(),
        after_count: selected_ids.len(),
        total_unique_edges: all_edges.len(),
        covered_edges: covered.intersection(&all_edges).count(),
        before_bytes,
        after_bytes,
        selected_ids,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_input_yields_empty_selection() {
        let ids = distill_corpus_greedy(&[]);
        assert!(ids.is_empty());
        let report = distill_corpus_with_report(&[]);
        assert_eq!(
            report,
            DistillReport {
                before_count: 0,
                after_count: 0,
                total_unique_edges: 0,
                covered_edges: 0,
                before_bytes: 0,
                after_bytes: 0,
                selected_ids: vec![],
            }
        );
    }

    #[test]
    fn redundant_superset_eliminated() {
        let input = vec![
            ("small".to_string(), vec![1, 2, 3], 10),
            ("big".to_string(), vec![1, 2, 3], 100),
        ];
        let ids = distill_corpus_greedy(&input);
        assert_eq!(ids, vec!["small".to_string()]);
    }

    #[test]
    fn tie_breaks_on_smallest_bytes() {
        let input = vec![
            ("a".to_string(), vec![1, 2], 50),
            ("b".to_string(), vec![1, 2], 20),
            ("c".to_string(), vec![1, 2], 20),
        ];
        let ids = distill_corpus_greedy(&input);
        assert_eq!(ids, vec!["b".to_string()]);
    }

    #[test]
    fn disjoint_partition_retention() {
        let input = vec![
            ("x".to_string(), vec![1, 2], 5),
            ("y".to_string(), vec![3, 4], 5),
            ("z".to_string(), vec![5], 5),
        ];
        let ids = distill_corpus_greedy(&input);
        assert_eq!(ids.len(), 3);
        for want in ["x", "y", "z"] {
            assert!(ids.contains(&want.to_string()));
        }
    }

    #[test]
    fn duplicate_edge_ids_within_seed_deduplicated() {
        let input = vec![
            ("dup".to_string(), vec![1, 1, 2, 2, 3], 10),
            ("other".to_string(), vec![9, 9], 5),
        ];
        let report = distill_corpus_with_report(&input);
        assert_eq!(report.total_unique_edges, 4);
        assert_eq!(report.covered_edges, 4);
        assert_eq!(report.after_count, 2);
        assert_eq!(report.before_bytes, 15);
        assert_eq!(report.after_bytes, 15);
    }
}