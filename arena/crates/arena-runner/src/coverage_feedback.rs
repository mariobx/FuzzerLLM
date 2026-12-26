#![forbid(unsafe_code)]

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

/// Standard AFL++ edge coverage map size.
pub const AFL_MAP_SIZE: usize = 65_536;

/// Classifies a raw 8-bit hit count into the AFL++ hit-count bucket bitmask.
///
/// The returned value is a single-bit mask (powers of two) for every
/// non-zero count, saturating at `128` for counts of `128..=255`.
pub fn hit_count_bucket(count: u8) -> u8 {
    match count {
        0 => 0,
        1 => 1,
        2 => 2,
        3 => 4,
        4..=7 => 8,
        8..=15 => 16,
        16..=31 => 32,
        32..=127 => 64,
        128..=255 => 128,
    }
}

/// Difference in virgin coverage between a baseline and a candidate trace.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VirginDeltaReport {
    /// Number of edges never observed before.
    pub new_edges: usize,
    /// Number of already-seen edges that appeared in a new hit-count bucket.
    pub new_hit_buckets: usize,
    /// Total distinct edges observed so far in the map.
    pub total_observed_edges: usize,
    /// Whether the trace added any virgin bits.
    pub is_interesting: bool,
}

/// Tracks virgin coverage over a sparse edge map, accumulating hit-count
/// buckets as a bitmask per edge.
#[derive(Debug, Clone)]
pub struct VirginCoverageMap {
    seen: HashMap<u32, u8>,
}

impl Default for VirginCoverageMap {
    fn default() -> Self {
        Self::new()
    }
}

impl VirginCoverageMap {
    /// Creates an empty virgin coverage map.
    pub fn new() -> Self {
        Self {
            seen: HashMap::new(),
        }
    }

    /// Evaluates `edge_hits` against the accumulated map and merges any new
    /// coverage into the map.
    ///
    /// Entries with `raw_count == 0` are ignored.
    pub fn evaluate_and_merge(&mut self, edge_hits: &[(u32, u8)]) -> VirginDeltaReport {
        let mut new_edges = 0usize;
        let mut new_hit_buckets = 0usize;

        for &(edge_id, raw_count) in edge_hits {
            if raw_count == 0 {
                continue;
            }
            let bucket = hit_count_bucket(raw_count);
            match self.seen.get_mut(&edge_id) {
                None => {
                    new_edges += 1;
                    self.seen.insert(edge_id, bucket);
                }
                Some(existing) => {
                    if (*existing & bucket) == 0 {
                        new_hit_buckets += 1;
                        *existing |= bucket;
                    }
                }
            }
        }

        VirginDeltaReport {
            new_edges,
            new_hit_buckets,
            total_observed_edges: self.seen.len(),
            is_interesting: new_edges > 0 || new_hit_buckets > 0,
        }
    }
}

/// Pure functional wrapper that seeds a fresh map with `baseline_hits` and
/// evaluates `candidate_hits` against it.
pub fn evaluate_virgin_delta(
    baseline_hits: &[(u32, u8)],
    candidate_hits: &[(u32, u8)],
) -> VirginDeltaReport {
    let mut map = VirginCoverageMap::new();
    map.evaluate_and_merge(baseline_hits);
    map.evaluate_and_merge(candidate_hits)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hit_count_buckets_and_saturation() {
        assert_eq!(hit_count_bucket(0), 0);
        assert_eq!(hit_count_bucket(1), 1);
        assert_eq!(hit_count_bucket(2), 2);
        assert_eq!(hit_count_bucket(3), 4);
        assert_eq!(hit_count_bucket(4), 8);
        assert_eq!(hit_count_bucket(7), 8);
        assert_eq!(hit_count_bucket(8), 16);
        assert_eq!(hit_count_bucket(15), 16);
        assert_eq!(hit_count_bucket(16), 32);
        assert_eq!(hit_count_bucket(31), 32);
        assert_eq!(hit_count_bucket(32), 64);
        assert_eq!(hit_count_bucket(127), 64);
        assert_eq!(hit_count_bucket(128), 128);
        assert_eq!(hit_count_bucket(255), 128);
    }

    #[test]
    fn empty_maps_are_safe() {
        let mut map = VirginCoverageMap::default();
        let report = map.evaluate_and_merge(&[]);
        assert_eq!(
            report,
            VirginDeltaReport {
                new_edges: 0,
                new_hit_buckets: 0,
                total_observed_edges: 0,
                is_interesting: false,
            }
        );

        let delta = evaluate_virgin_delta(&[], &[]);
        assert_eq!(delta, report);
    }

    #[test]
    fn novel_edge_increments_new_edges() {
        let report = evaluate_virgin_delta(&[(1, 1)], &[(2, 3)]);
        assert_eq!(report.new_edges, 1);
        assert_eq!(report.new_hit_buckets, 0);
        assert_eq!(report.total_observed_edges, 2);
        assert!(report.is_interesting);
    }

    #[test]
    fn same_edge_new_bucket_increments_new_hit_buckets() {
        let report = evaluate_virgin_delta(&[(7, 1)], &[(7, 4)]);
        assert_eq!(report.new_edges, 0);
        assert_eq!(report.new_hit_buckets, 1);
        assert_eq!(report.total_observed_edges, 1);
        assert!(report.is_interesting);
    }

    #[test]
    fn repeated_identical_trace_is_not_interesting() {
        let trace = [(1u32, 1u8), (2, 3), (3, 16), (4, 200)];
        let report = evaluate_virgin_delta(&trace, &trace);
        assert_eq!(report.new_edges, 0);
        assert_eq!(report.new_hit_buckets, 0);
        assert_eq!(report.total_observed_edges, trace.len());
        assert!(!report.is_interesting);
    }
}