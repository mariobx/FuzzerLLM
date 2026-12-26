#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaneBitmapInput {
    pub lane_id: String,
    pub engine: String,
    pub edges: Vec<u32>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LaneNoveltyEntry {
    pub lane_id: String,
    pub engine: String,
    pub total_edges: usize,
    pub unique_edges: usize,
    pub novelty_pct: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PairwiseOverlap {
    pub lane_a: String,
    pub lane_b: String,
    pub shared_edges: usize,
    pub union_edges: usize,
    pub jaccard: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EnsembleNoveltyReport {
    pub total_union_edges: usize,
    pub ensemble_synergy_pct: f64,
    pub mean_jaccard_overlap: f64,
    pub lanes: Vec<LaneNoveltyEntry>,
    pub pairwise: Vec<PairwiseOverlap>,
}

pub fn score_ensemble_novelty(lanes: &[LaneBitmapInput]) -> EnsembleNoveltyReport {
    let lane_sets: Vec<HashSet<u32>> = lanes
        .iter()
        .map(|lane| lane.edges.iter().copied().collect())
        .collect();

    let mut edge_counts: HashMap<u32, usize> = HashMap::new();
    for set in &lane_sets {
        for edge in set {
            *edge_counts.entry(*edge).or_insert(0) += 1;
        }
    }

    let total_union_edges = edge_counts.len();

    let mut lane_entries: Vec<LaneNoveltyEntry> = lanes
        .iter()
        .zip(lane_sets.iter())
        .map(|(lane, set)| {
            let total_edges = lane.edges.len();
            let unique_edges = set
                .iter()
                .filter(|edge| edge_counts.get(edge).copied().unwrap_or(0) == 1)
                .count();
            let novelty_pct = if total_union_edges == 0 {
                0.0
            } else {
                (unique_edges as f64 / total_union_edges as f64) * 100.0
            };
            LaneNoveltyEntry {
                lane_id: lane.lane_id.clone(),
                engine: lane.engine.clone(),
                total_edges,
                unique_edges,
                novelty_pct,
            }
        })
        .collect();

    let total_unique_across_all_lanes: usize = lane_entries.iter().map(|e| e.unique_edges).sum();
    let ensemble_synergy_pct = if total_union_edges == 0 {
        0.0
    } else {
        (total_unique_across_all_lanes as f64 / total_union_edges as f64) * 100.0
    };

    let mut pairwise: Vec<PairwiseOverlap> = Vec::new();
    for i in 0..lanes.len() {
        for j in (i + 1)..lanes.len() {
            let set_a = &lane_sets[i];
            let set_b = &lane_sets[j];
            let shared_edges = set_a.intersection(set_b).count();
            let union_edges = set_a.union(set_b).count();
            let jaccard = if union_edges == 0 {
                0.0
            } else {
                shared_edges as f64 / union_edges as f64
            };
            pairwise.push(PairwiseOverlap {
                lane_a: lanes[i].lane_id.clone(),
                lane_b: lanes[j].lane_id.clone(),
                shared_edges,
                union_edges,
                jaccard,
            });
        }
    }

    let mean_jaccard_overlap = if pairwise.is_empty() {
        0.0
    } else {
        pairwise.iter().map(|p| p.jaccard).sum::<f64>() / pairwise.len() as f64
    };

    lane_entries.sort_by(|a, b| {
        b.unique_edges
            .cmp(&a.unique_edges)
            .then_with(|| a.lane_id.cmp(&b.lane_id))
    });

    EnsembleNoveltyReport {
        total_union_edges,
        ensemble_synergy_pct,
        mean_jaccard_overlap,
        lanes: lane_entries,
        pairwise,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lane(id: &str, engine: &str, edges: Vec<u32>) -> LaneBitmapInput {
        LaneBitmapInput {
            lane_id: id.to_string(),
            engine: engine.to_string(),
            edges,
        }
    }

    #[test]
    fn disjoint_engines_are_fully_synergistic() {
        let lanes = vec![
            lane("a", "engine_a", vec![1, 2, 3]),
            lane("b", "engine_b", vec![4, 5, 6]),
        ];
        let report = score_ensemble_novelty(&lanes);
        assert_eq!(report.total_union_edges, 6);
        assert!((report.ensemble_synergy_pct - 100.0).abs() < 1e-9);
        assert!((report.mean_jaccard_overlap - 0.0).abs() < 1e-9);
        assert_eq!(report.pairwise.len(), 1);
        assert_eq!(report.pairwise[0].shared_edges, 0);
        assert_eq!(report.pairwise[0].union_edges, 6);
        for entry in &report.lanes {
            assert_eq!(entry.unique_edges, 3);
            assert!((entry.novelty_pct - 50.0).abs() < 1e-9);
        }
    }

    #[test]
    fn identical_engines_have_zero_synergy() {
        let lanes = vec![
            lane("a", "engine_a", vec![1, 2, 3]),
            lane("b", "engine_b", vec![1, 2, 3]),
        ];
        let report = score_ensemble_novelty(&lanes);
        assert_eq!(report.total_union_edges, 3);
        assert!((report.ensemble_synergy_pct - 0.0).abs() < 1e-9);
        assert!((report.mean_jaccard_overlap - 1.0).abs() < 1e-9);
        assert_eq!(report.pairwise[0].shared_edges, 3);
        assert_eq!(report.pairwise[0].union_edges, 3);
        assert!((report.pairwise[0].jaccard - 1.0).abs() < 1e-9);
        for entry in &report.lanes {
            assert_eq!(entry.unique_edges, 0);
            assert!((entry.novelty_pct - 0.0).abs() < 1e-9);
        }
    }

    #[test]
    fn partial_overlap_computes_exact_metrics() {
        let lanes = vec![
            lane("a", "engine_a", vec![1, 2, 3, 4]),
            lane("b", "engine_b", vec![3, 4, 5, 6]),
        ];
        let report = score_ensemble_novelty(&lanes);
        assert_eq!(report.total_union_edges, 6);
        assert_eq!(report.pairwise[0].shared_edges, 2);
        assert_eq!(report.pairwise[0].union_edges, 6);
        assert!((report.pairwise[0].jaccard - (2.0 / 6.0)).abs() < 1e-9);
        assert!((report.ensemble_synergy_pct - (4.0 / 6.0) * 100.0).abs() < 1e-9);
        assert!((report.mean_jaccard_overlap - (2.0 / 6.0)).abs() < 1e-9);
        for entry in &report.lanes {
            assert_eq!(entry.unique_edges, 2);
            assert!((entry.novelty_pct - (2.0 / 6.0) * 100.0).abs() < 1e-9);
        }
    }

    #[test]
    fn empty_and_single_lane_are_safe() {
        let empty_report = score_ensemble_novelty(&[]);
        assert_eq!(empty_report.total_union_edges, 0);
        assert_eq!(empty_report.ensemble_synergy_pct, 0.0);
        assert_eq!(empty_report.mean_jaccard_overlap, 0.0);
        assert!(empty_report.lanes.is_empty());
        assert!(empty_report.pairwise.is_empty());

        let single = score_ensemble_novelty(&[lane("a", "engine_a", vec![1, 2])]);
        assert_eq!(single.total_union_edges, 2);
        assert!((single.ensemble_synergy_pct - 100.0).abs() < 1e-9);
        assert_eq!(single.mean_jaccard_overlap, 0.0);
        assert!(single.pairwise.is_empty());
        assert_eq!(single.lanes.len(), 1);

        let all_empty_edges = score_ensemble_novelty(&[
            lane("a", "engine_a", vec![]),
            lane("b", "engine_b", vec![]),
        ]);
        assert_eq!(all_empty_edges.total_union_edges, 0);
        assert_eq!(all_empty_edges.ensemble_synergy_pct, 0.0);
        assert_eq!(all_empty_edges.mean_jaccard_overlap, 0.0);
        assert_eq!(all_empty_edges.pairwise[0].jaccard, 0.0);
    }

    #[test]
    fn duplicate_edges_are_deduplicated_and_order_is_deterministic() {
        let lanes = vec![
            lane("b", "engine_b", vec![10, 10, 11]),
            lane("a", "engine_a", vec![11, 12, 12]),
            lane("c", "engine_c", vec![13]),
        ];
        let first = score_ensemble_novelty(&lanes);
        let second = score_ensemble_novelty(&lanes);
        assert_eq!(first, second);

        let ids: Vec<&str> = first.lanes.iter().map(|l| l.lane_id.as_str()).collect();
        assert_eq!(ids, vec!["a", "b", "c"]);

        let entry_a = &first.lanes[0];
        assert_eq!(entry_a.total_edges, 3);
        assert_eq!(entry_a.unique_edges, 1);

        let entry_b = &first.lanes[1];
        assert_eq!(entry_b.total_edges, 3);
        assert_eq!(entry_b.unique_edges, 1);
    }
}