#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::{collections::HashMap, fmt::Write};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BranchSeedObs {
    #[serde(default)]
    pub seed_id: String,
    #[serde(default)]
    pub branch_hits: Vec<(u32, u32)>,
    #[serde(default)]
    pub payload_hex: String,
}

fn default_rare_threshold() -> u32 {
    3
}

fn default_max_mask_bytes() -> usize {
    256
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RareBranchMaskConfig {
    #[serde(default = "default_rare_threshold")]
    pub rare_hit_threshold: u32,
    #[serde(default = "default_max_mask_bytes")]
    pub max_mask_bytes: usize,
}

impl Default for RareBranchMaskConfig {
    fn default() -> Self {
        Self {
            rare_hit_threshold: default_rare_threshold(),
            max_mask_bytes: default_max_mask_bytes(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RareBranchMaskReport {
    pub rare_branch_ids: Vec<u32>,
    pub frozen_offsets: Vec<usize>,
    pub mutable_offsets: Vec<usize>,
    pub mutation_mask_hex: String,
    pub protected_ratio: f64,
}

/// Safely decodes a hex string into bytes, ignoring invalid characters and capping length.
fn decode_hex_capped(hex: &str, max_bytes: usize) -> Vec<u8> {
    let mut nibble: Option<u8> = None;
    let mut out: Vec<u8> = Vec::new();

    for ch in hex.chars() {
        if out.len() >= max_bytes {
            break;
        }
        let Some(v) = ch.to_digit(16) else {
            continue;
        };
        match nibble {
            None => nibble = Some(v as u8),
            Some(hi) => {
                out.push((hi << 4) | (v as u8));
                nibble = None;
            }
        }
    }
    out
}

/// Internal helper struct used to avoid returning large tuples
/// (which would trip `clippy::type_complexity`).
struct RareBranchMaskParts {
    mask: Vec<u8>,
    rare_obs: Vec<Vec<u8>>,
    mask_len: usize,
}

pub fn compute_rare_branch_mask(
    observations: &[BranchSeedObs],
    cfg: &RareBranchMaskConfig,
) -> RareBranchMaskReport {
    let max_bytes = cfg.max_mask_bytes.clamp(1, 65_536);

    // Aggregate branch hit counts across all observations.
    let mut total_hits: HashMap<u32, u32> = HashMap::new();
    for obs in observations {
        for &(branch_id, hits) in &obs.branch_hits {
            let entry = total_hits.entry(branch_id).or_insert(0);
            *entry = entry.saturating_add(hits);
        }
    }

    let threshold = cfg.rare_hit_threshold.max(1);
    let mut rare_branch_ids: Vec<u32> = total_hits
        .iter()
        .filter(|(_, &hits)| hits > 0 && hits <= threshold)
        .map(|(&id, _)| id)
        .collect();
    rare_branch_ids.sort_unstable();

    // Collect payloads from observations that hit any rare branch.
    let mut rare_obs: Vec<Vec<u8>> = Vec::new();
    for obs in observations {
        let hits_rare = obs
            .branch_hits
            .iter()
            .any(|&(branch_id, hits)| hits > 0 && rare_branch_ids.contains(&branch_id));
        if hits_rare {
            rare_obs.push(decode_hex_capped(&obs.payload_hex, max_bytes));
        }
    }

    let mask_len = rare_obs
        .iter()
        .map(|b| b.len())
        .max()
        .unwrap_or(0)
        .min(max_bytes);

    let mut mask: Vec<u8> = vec![0xFF; mask_len];
    let mut frozen_offsets: Vec<usize> = Vec::new();
    let mut mutable_offsets: Vec<usize> = Vec::new();

    if !rare_obs.is_empty() && mask_len > 0 {
        for (i, mask_byte) in mask.iter_mut().enumerate().take(mask_len) {
            let mut first: Option<u8> = None;
            let mut all_same = true;
            for obs in &rare_obs {
                if let Some(&byte) = obs.get(i) {
                    match first {
                        None => first = Some(byte),
                        Some(prev) if prev != byte => {
                            all_same = false;
                            break;
                        }
                        Some(_) => {}
                    }
                }
            }
            if all_same && first.is_some() {
                *mask_byte = 0x00;
                frozen_offsets.push(i);
            } else {
                *mask_byte = 0xFF;
                mutable_offsets.push(i);
            }
        }
    }

    let parts = RareBranchMaskParts {
        mask,
        rare_obs,
        mask_len,
    };

    if parts.rare_obs.is_empty() {
        return RareBranchMaskReport {
            rare_branch_ids,
            frozen_offsets: Vec::new(),
            mutable_offsets: Vec::new(),
            mutation_mask_hex: String::new(),
            protected_ratio: 0.0,
        };
    }

    let mut mutation_mask_hex = String::with_capacity(parts.mask.len().saturating_mul(2));
    for b in &parts.mask {
        let _ = write!(&mut mutation_mask_hex, "{:02x}", b);
    }

    let protected_ratio = if parts.mask_len == 0 {
        0.0
    } else {
        frozen_offsets.len() as f64 / parts.mask_len as f64
    };

    RareBranchMaskReport {
        rare_branch_ids,
        frozen_offsets,
        mutable_offsets,
        mutation_mask_hex,
        protected_ratio,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn obs(id: &str, hits: Vec<(u32, u32)>, hex: &str) -> BranchSeedObs {
        BranchSeedObs {
            seed_id: id.to_string(),
            branch_hits: hits,
            payload_hex: hex.to_string(),
        }
    }

    #[test]
    fn invariant_header_frozen_tail_mutable() {
        let observations = vec![
            obs("a", vec![(1, 1)], "deadbeef0102"),
            obs("b", vec![(1, 1)], "deadbeef0304"),
            obs("c", vec![(1, 1)], "deadbeef0506"),
        ];
        let cfg = RareBranchMaskConfig::default();
        let report = compute_rare_branch_mask(&observations, &cfg);
        assert_eq!(report.rare_branch_ids, vec![1]);
        assert_eq!(report.frozen_offsets, vec![0, 1, 2, 3]);
        assert_eq!(report.mutable_offsets, vec![4, 5]);
        assert_eq!(report.mutation_mask_hex, "00000000ffff");
        assert!((report.protected_ratio - (4.0 / 6.0)).abs() < 1e-9);
    }

    #[test]
    fn common_branches_above_threshold_excluded() {
        let observations = vec![
            obs("a", vec![(7, 2), (9, 3)], "aabb"),
            obs("b", vec![(7, 2), (9, 3)], "aabb"),
            obs("c", vec![(7, 2), (9, 3)], "ccdd"),
        ];
        let cfg = RareBranchMaskConfig::default();
        let report = compute_rare_branch_mask(&observations, &cfg);
        assert!(report.rare_branch_ids.is_empty());
        assert!(report.frozen_offsets.is_empty());
        assert!(report.mutable_offsets.is_empty());
        assert_eq!(report.mutation_mask_hex, "");
        assert_eq!(report.protected_ratio, 0.0);
    }

    #[test]
    fn empty_observations_safe() {
        let cfg = RareBranchMaskConfig::default();
        let report = compute_rare_branch_mask(&[], &cfg);
        assert!(report.rare_branch_ids.is_empty());
        assert!(report.frozen_offsets.is_empty());
        assert!(report.mutable_offsets.is_empty());
        assert_eq!(report.mutation_mask_hex, "");
        assert_eq!(report.protected_ratio, 0.0);
    }

    #[test]
    fn invalid_and_odd_hex_handled_safely() {
        let observations = vec![
            obs("a", vec![(1, 1)], "zzde ad be ef"),
            obs("b", vec![(1, 1)], "d3a?dbe?ef01"),
        ];
        let cfg = RareBranchMaskConfig::default();
        let report = compute_rare_branch_mask(&observations, &cfg);
        assert_eq!(report.rare_branch_ids, vec![1]);
        assert!(report.mutation_mask_hex.len().is_multiple_of(2));
    }

    #[test]
    fn max_mask_bytes_clamping_respected() {
        let observations = vec![
            obs("a", vec![(1, 1)], "deadbeefcafebabe0102030405060708"),
            obs("b", vec![(1, 1)], "deadbeefcafebabe1112131415161718"),
        ];
        let cfg = RareBranchMaskConfig {
            rare_hit_threshold: 3,
            max_mask_bytes: 4,
        };
        let report = compute_rare_branch_mask(&observations, &cfg);
        assert_eq!(report.mutation_mask_hex, "00000000");
        assert_eq!(report.frozen_offsets, vec![0, 1, 2, 3]);
        assert!(report.mutable_offsets.is_empty());
        assert!((report.protected_ratio - 1.0).abs() < 1e-9);
    }
}