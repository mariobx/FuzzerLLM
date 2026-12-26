#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

const DEFAULT_MAX_BYTES_PER_EDGE: f64 = 512.0;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SeedEfficiency {
    pub seed_id: String,
    pub size_bytes: usize,
    pub shannon_entropy: f64,
    pub edge_gain: usize,
    pub coverage_per_byte: f64,
    pub bloated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CorpusBloatReport {
    pub total_seeds: usize,
    pub total_bytes: usize,
    pub bloat_ratio: f64,
    pub mean_entropy: f64,
    pub bloated_seeds: Vec<SeedEfficiency>,
    pub recommendations: Vec<String>,
}

/// Compute the Shannon entropy (in bits per byte, clamped to `[0.0, 8.0]`)
/// of a byte slice using an exact 256-bin byte histogram.
pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }

    let mut histogram = [0u64; 256];
    for &byte in data {
        histogram[byte as usize] += 1;
    }

    let total = data.len() as f64;
    let mut entropy = 0.0_f64;
    for &count in &histogram {
        if count > 0 {
            let p = (count as f64) / total;
            entropy -= p * p.log2();
        }
    }

    entropy.clamp(0.0, 8.0)
}

/// Analyze corpus seeds for bloat, entropy, and coverage-per-byte efficiency.
pub fn analyze_corpus_bloat(
    seeds: &[(&str, &[u8], usize)],
    max_bytes_per_edge: f64,
) -> CorpusBloatReport {
    let max_bpe = if !max_bytes_per_edge.is_finite() || max_bytes_per_edge <= 0.0 {
        DEFAULT_MAX_BYTES_PER_EDGE
    } else {
        max_bytes_per_edge
    };

    let total_seeds = seeds.len();
    let mut total_bytes: usize = 0;
    let mut bloated_bytes: usize = 0;
    let mut entropy_sum: f64 = 0.0;
    let mut bloated_seeds: Vec<SeedEfficiency> = Vec::new();

    for &(seed_id, bytes, edge_gain) in seeds {
        let size_bytes = bytes.len();
        let entropy = shannon_entropy(bytes);
        let coverage_per_byte = if size_bytes == 0 {
            0.0
        } else {
            (edge_gain as f64) / (size_bytes as f64)
        };
        let bloated = (edge_gain == 0 && size_bytes > 64)
            || (edge_gain > 0 && (size_bytes as f64) / (edge_gain as f64) > max_bpe);

        total_bytes = total_bytes.saturating_add(size_bytes);
        entropy_sum += entropy;

        if bloated {
            bloated_bytes = bloated_bytes.saturating_add(size_bytes);
            bloated_seeds.push(SeedEfficiency {
                seed_id: seed_id.to_string(),
                size_bytes,
                shannon_entropy: entropy,
                edge_gain,
                coverage_per_byte,
                bloated,
            });
        }
    }

    bloated_seeds.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.seed_id.cmp(&b.seed_id))
    });

    let bloat_ratio = if total_bytes == 0 {
        0.0
    } else {
        (bloated_bytes as f64) / (total_bytes.max(1) as f64)
    }
    .clamp(0.0, 1.0);

    let mean_entropy = if total_seeds == 0 {
        0.0
    } else {
        entropy_sum / (total_seeds as f64)
    };

    let mut recommendations: Vec<String> = Vec::new();
    if bloat_ratio > 0.25 {
        recommendations.push(format!(
            "Bloat ratio {:.2} exceeds 0.25: run `cmin` to minimize the corpus.",
            bloat_ratio
        ));
    }
    if mean_entropy > 7.2 {
        recommendations.push(format!(
            "Mean entropy {:.2} > 7.2: check for compressed or encrypted seeds.",
            mean_entropy
        ));
    }
    if !bloated_seeds.is_empty() {
        recommendations.push(format!(
            "{} bloated seed(s) detected: review or drop the largest entries.",
            bloated_seeds.len()
        ));
    }
    if recommendations.is_empty() {
        recommendations.push("Corpus looks healthy: no bloat or entropy anomalies.".to_string());
    }

    CorpusBloatReport {
        total_seeds,
        total_bytes,
        bloat_ratio,
        mean_entropy,
        bloated_seeds,
        recommendations,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_slice_entropy_is_zero() {
        let entropy = shannon_entropy(&[]);
        assert!(entropy == 0.0);
    }

    #[test]
    fn constant_bytes_entropy_is_zero() {
        let data = vec![0xAA_u8; 1024];
        let entropy = shannon_entropy(&data);
        assert!(entropy.abs() < 1e-12);
    }

    #[test]
    fn uniform_256_bytes_entropy_is_eight() {
        let data: Vec<u8> = (0..=255).collect();
        let entropy = shannon_entropy(&data);
        assert!((entropy - 8.0).abs() < 1e-12);
    }

    #[test]
    fn bloated_oversized_low_edge_seed_flagged() {
        let big_bytes = vec![0x41_u8; 4096];
        let seeds: [(&str, &[u8], usize); 1] = [("oversized-low-edge", &big_bytes, 1)];
        let report = analyze_corpus_bloat(&seeds, 512.0);
        assert_eq!(report.bloated_seeds.len(), 1);
        assert!(report.bloated_seeds[0].bloated);
        assert_eq!(report.bloated_seeds[0].seed_id, "oversized-low-edge");
        assert_eq!(report.bloated_seeds[0].size_bytes, 4096);
        assert!(report.bloat_ratio > 0.0);
        assert!(report
            .recommendations
            .iter()
            .any(|r| r.contains("cmin")));
    }

    #[test]
    fn empty_corpus_is_safe() {
        let report = analyze_corpus_bloat(&[], f64::NAN);
        assert_eq!(report.total_seeds, 0);
        assert_eq!(report.total_bytes, 0);
        assert!(report.bloat_ratio == 0.0);
        assert!(report.mean_entropy == 0.0);
        assert!(report.bloated_seeds.is_empty());
        assert!(!report.recommendations.is_empty());
    }
}