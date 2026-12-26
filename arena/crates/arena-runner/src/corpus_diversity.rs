#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::collections::HashSet;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiversitySeedInput {
    pub seed_id: String,
    pub payload_hex: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CorpusDiversityReport {
    pub seed_count: usize,
    pub total_bytes: usize,
    pub simpson_diversity: f64,
    pub unique_bigrams: usize,
    pub bigram_richness_pct: f64,
    pub size_p50: usize,
    pub size_p90: usize,
    pub size_p99: usize,
    pub bloat_warnings: Vec<String>,
}

const MAX_SEEDS: usize = 512;
const MAX_BYTES_PER_SEED: usize = 4096;

pub fn decode_seed_hex_capped(raw: &str, max_bytes: usize) -> Vec<u8> {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("0x") {
        return decode_hex_body(rest, max_bytes);
    }
    if trimmed.starts_with("0X") {
        return Vec::new();
    }
    decode_hex_body(trimmed, max_bytes)
}

fn decode_hex_body(body: &str, max_bytes: usize) -> Vec<u8> {
    let bytes = body.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return Vec::new();
    }
    let mut out = Vec::new();
    for chunk in bytes.chunks(2) {
        if out.len() >= max_bytes {
            break;
        }
        let hi = (chunk[0] as char).to_digit(16);
        let lo = (chunk[1] as char).to_digit(16);
        match (hi, lo) {
            (Some(h), Some(l)) => out.push(((h << 4) | l) as u8),
            _ => return Vec::new(),
        }
    }
    out
}

fn percentile(sorted: &[usize], p: usize) -> usize {
    if sorted.is_empty() {
        return 0;
    }
    let rank = (sorted.len() * p).div_ceil(100).saturating_sub(1);
    sorted[rank.min(sorted.len() - 1)]
}

pub fn evaluate_corpus_diversity(seeds: &[DiversitySeedInput]) -> CorpusDiversityReport {
    let capped: Vec<&DiversitySeedInput> = seeds.iter().take(MAX_SEEDS).collect();
    let mut histogram = [0u64; 256];
    let mut total_bytes = 0usize;
    let mut bigrams: HashSet<u16> = HashSet::new();
    let mut lengths: Vec<usize> = Vec::with_capacity(capped.len());

    for seed in &capped {
        let bytes = decode_seed_hex_capped(&seed.payload_hex, MAX_BYTES_PER_SEED);
        lengths.push(bytes.len());
        total_bytes += bytes.len();
        for &b in &bytes {
            histogram[b as usize] += 1;
        }
        for pair in bytes.chunks(2) {
            if pair.len() == 2 {
                let bigram = ((pair[0] as u16) << 8) | (pair[1] as u16);
                bigrams.insert(bigram);
            }
        }
    }

    let simpson_diversity = if total_bytes == 0 {
        0.0
    } else {
        let total = total_bytes as f64;
        let sum: f64 = histogram
            .iter()
            .filter(|&&c| c > 0)
            .map(|&c| {
                let p = c as f64 / total;
                p * p
            })
            .sum();
        (1.0 - sum).clamp(0.0, 1.0)
    };

    let unique_bigrams = bigrams.len();
    let bigram_richness_pct = ((unique_bigrams as f64 / 4096.0) * 100.0).clamp(0.0, 100.0);

    lengths.sort_unstable();
    let size_p50 = percentile(&lengths, 50);
    let size_p90 = percentile(&lengths, 90);
    let size_p99 = percentile(&lengths, 99);

    let mut bloat_warnings = Vec::new();
    if size_p99 > 2048 {
        bloat_warnings.push("oversized_tail_seeds".to_string());
    }
    if simpson_diversity < 0.25 && total_bytes > 0 {
        bloat_warnings.push("low_byte_diversity".to_string());
    }
    if capped.len() > 1 && unique_bigrams < 16 {
        bloat_warnings.push("near_duplicate_corpus".to_string());
    }

    CorpusDiversityReport {
        seed_count: capped.len(),
        total_bytes,
        simpson_diversity,
        unique_bigrams,
        bigram_richness_pct,
        size_p50,
        size_p90,
        size_p99,
        bloat_warnings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_corpus_is_safe() {
        let report = evaluate_corpus_diversity(&[]);
        assert_eq!(report.seed_count, 0);
        assert_eq!(report.total_bytes, 0);
        assert_eq!(report.simpson_diversity, 0.0);
        assert_eq!(report.unique_bigrams, 0);
        assert_eq!(report.bigram_richness_pct, 0.0);
        assert_eq!(report.size_p50, 0);
        assert!(report.bloat_warnings.is_empty());
    }

    #[test]
    fn uniform_constant_bytes_low_diversity() {
        let seeds = vec![
            DiversitySeedInput {
                seed_id: "a".into(),
                payload_hex: "4141414141414141".into(),
            },
            DiversitySeedInput {
                seed_id: "b".into(),
                payload_hex: "0x4141414141414141".into(),
            },
        ];
        let report = evaluate_corpus_diversity(&seeds);
        assert_eq!(report.seed_count, 2);
        assert_eq!(report.total_bytes, 16);
        assert!(report.simpson_diversity < 0.25);
        assert!(report.bloat_warnings.contains(&"low_byte_diversity".to_string()));
        assert!(report.bloat_warnings.contains(&"near_duplicate_corpus".to_string()));
    }

    #[test]
    fn varied_seeds_yield_high_diversity_and_richness() {
        let mut seeds = Vec::new();
        for i in 0u8..64 {
            let mut bytes = Vec::new();
            for j in 0u8..32 {
                bytes.push(i.wrapping_mul(37).wrapping_add(j.wrapping_mul(11)));
            }
            let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
            seeds.push(DiversitySeedInput {
                seed_id: format!("s{i}"),
                payload_hex: hex,
            });
        }
        let report = evaluate_corpus_diversity(&seeds);
        assert_eq!(report.seed_count, 64);
        assert!(report.simpson_diversity > 0.5);
        assert!(report.unique_bigrams > 16);
        assert!(report.bigram_richness_pct > 0.0);
        assert!(!report.bloat_warnings.contains(&"near_duplicate_corpus".to_string()));
    }

    #[test]
    fn percentile_accuracy() {
        let mut seeds = Vec::new();
        for len in [10usize, 20, 30, 40, 50, 60, 70, 80, 90, 100] {
            let payload: String = "ab".repeat(len);
            seeds.push(DiversitySeedInput {
                seed_id: format!("len{len}"),
                payload_hex: payload,
            });
        }
        let report = evaluate_corpus_diversity(&seeds);
        assert_eq!(report.size_p50, 50);
        assert_eq!(report.size_p90, 90);
        assert_eq!(report.size_p99, 100);
    }

    #[test]
    fn hex_cap_safety() {
        assert_eq!(decode_seed_hex_capped("0xdeadbeef", 2), vec![0xde, 0xad]);
        assert_eq!(decode_seed_hex_capped("zzzz", 10), Vec::<u8>::new());
        assert_eq!(decode_seed_hex_capped("abc", 10), Vec::<u8>::new());
        assert_eq!(decode_seed_hex_capped(" 0X41 ", 10), Vec::<u8>::new());
        assert_eq!(decode_seed_hex_capped("", 10), Vec::<u8>::new());
        let long = "ff".repeat(5000);
        assert_eq!(decode_seed_hex_capped(&long, MAX_BYTES_PER_SEED).len(), MAX_BYTES_PER_SEED);
    }
}