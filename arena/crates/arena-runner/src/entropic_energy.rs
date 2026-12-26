#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Per-seed edge/hit profile fed into the entropic energy scheduler.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeedEdgeProfile {
    pub seed_id: String,
    #[serde(default)]
    pub hit_edge_ids: Vec<u32>,
    #[serde(default)]
    pub exec_time_us: u64,
    #[serde(default)]
    pub sanitizer_hits: u32,
    #[serde(default)]
    pub depth: u32,
}

fn default_base_energy() -> f64 {
    1.0
}

fn default_min_energy() -> f64 {
    0.1
}

fn default_max_energy() -> f64 {
    32.0
}

fn default_sanitizer_boost() -> f64 {
    0.6
}

fn default_rare_edge_decay() -> f64 {
    1.0
}

/// Scheduler configuration: global edge frequencies and energy shaping knobs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EntropicConfig {
    #[serde(default)]
    pub global_edge_counts: Vec<(u32, u64)>,
    #[serde(default = "default_base_energy")]
    pub base_energy: f64,
    #[serde(default = "default_min_energy")]
    pub min_energy: f64,
    #[serde(default = "default_max_energy")]
    pub max_energy: f64,
    #[serde(default = "default_sanitizer_boost")]
    pub sanitizer_boost: f64,
    #[serde(default = "default_rare_edge_decay")]
    pub rare_edge_decay: f64,
}

impl Default for EntropicConfig {
    fn default() -> Self {
        Self {
            global_edge_counts: Vec::new(),
            base_energy: default_base_energy(),
            min_energy: default_min_energy(),
            max_energy: default_max_energy(),
            sanitizer_boost: default_sanitizer_boost(),
            rare_edge_decay: default_rare_edge_decay(),
        }
    }
}

/// Energy score assigned to one seed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SeedEnergyScore {
    pub seed_id: String,
    pub shannon_entropy: f64,
    pub rare_edge_bonus: f64,
    pub sanitizer_weight: f64,
    pub energy: f64,
    pub rank: usize,
}

/// Aggregate entropic scheduling report.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EntropicEnergyReport {
    pub total_seeds: usize,
    pub mean_entropy: f64,
    pub top_seed_id: Option<String>,
    pub scores: Vec<SeedEnergyScore>,
}

/// Sanitize a float, falling back to `fallback` when non-finite.
fn finite_or(value: f64, fallback: f64) -> f64 {
    if value.is_finite() {
        value
    } else {
        fallback
    }
}

/// Compute the entropy-based energy schedule for all provided seeds.
pub fn score_entropic_energy(
    seeds: &[SeedEdgeProfile],
    cfg: &EntropicConfig,
) -> Result<EntropicEnergyReport, String> {
    let base_e = finite_or(cfg.base_energy, default_base_energy());
    let mut min_e = finite_or(cfg.min_energy, default_min_energy());
    let mut max_e = finite_or(cfg.max_energy, default_max_energy());
    let sanitizer_boost = finite_or(cfg.sanitizer_boost, default_sanitizer_boost());
    let rare_edge_decay = finite_or(cfg.rare_edge_decay, default_rare_edge_decay());

    if min_e > max_e {
        std::mem::swap(&mut min_e, &mut max_e);
    }

    if seeds.is_empty() {
        return Ok(EntropicEnergyReport {
            total_seeds: 0,
            mean_entropy: 0.0,
            top_seed_id: None,
            scores: Vec::new(),
        });
    }

    // Build global edge frequency map.
    let mut edge_counts: HashMap<u32, u64> = HashMap::with_capacity(cfg.global_edge_counts.len());
    for &(edge_id, count) in &cfg.global_edge_counts {
        edge_counts.insert(edge_id, count);
    }

    // Ensure every hit edge has a count >= 1.
    for seed in seeds {
        for &edge_id in &seed.hit_edge_ids {
            let entry = edge_counts.entry(edge_id).or_insert(0);
            if *entry == 0 {
                *entry = 1;
            }
        }
    }

    let decay_exp = rare_edge_decay.clamp(0.1, 4.0);
    let boost = sanitizer_boost.clamp(0.0, 10.0);

    let mut scores: Vec<SeedEnergyScore> = Vec::with_capacity(seeds.len());

    for seed in seeds {
        // Deduplicate edges for entropy/bonus computation but keep profile semantics.
        let mut edge_weights: Vec<f64> = Vec::with_capacity(seed.hit_edge_ids.len());
        let mut sum_w = 0.0_f64;

        for &edge_id in &seed.hit_edge_ids {
            let count = edge_counts.get(&edge_id).copied().unwrap_or(1).max(1);
            let w = 1.0 / (count as f64).powf(decay_exp);
            edge_weights.push(w);
            sum_w += w;
        }

        let edge_len = seed.hit_edge_ids.len();

        let shannon_entropy = if edge_len <= 1 || sum_w <= 0.0 {
            0.0
        } else {
            let mut h = 0.0_f64;
            for &w in &edge_weights {
                let p = w / sum_w;
                if p > 0.0 {
                    h -= p * p.ln();
                }
            }
            h
        };

        let rare_edge_bonus = sum_w / (edge_len.max(1) as f64);

        let sanitizer_weight =
            1.0 + boost * (seed.sanitizer_hits as f64).ln_1p();

        let speed = 1.0 / (1.0 + (seed.exec_time_us as f64 / 5_000.0).ln_1p());

        let raw_energy = base_e
            * (1.0 + shannon_entropy + 2.0 * rare_edge_bonus)
            * sanitizer_weight
            * speed;

        let energy = if raw_energy.is_finite() {
            raw_energy.clamp(min_e, max_e)
        } else {
            min_e
        };

        scores.push(SeedEnergyScore {
            seed_id: seed.seed_id.clone(),
            shannon_entropy,
            rare_edge_bonus,
            sanitizer_weight,
            energy,
            rank: 0,
        });
    }

    // Sort descending by energy, tie-break ascending by seed_id.
    scores.sort_by(|a, b| {
        b.energy
            .total_cmp(&a.energy)
            .then_with(|| a.seed_id.cmp(&b.seed_id))
    });

    for (idx, score) in scores.iter_mut().enumerate() {
        score.rank = idx + 1;
    }

    let total_seeds = scores.len();
    let mean_entropy = if total_seeds == 0 {
        0.0
    } else {
        scores.iter().map(|s| s.shannon_entropy).sum::<f64>() / total_seeds as f64
    };
    let top_seed_id = scores.first().map(|s| s.seed_id.clone());

    Ok(EntropicEnergyReport {
        total_seeds,
        mean_entropy,
        top_seed_id,
        scores,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg_with_counts(counts: Vec<(u32, u64)>) -> EntropicConfig {
        EntropicConfig {
            global_edge_counts: counts,
            ..Default::default()
        }
    }

    #[test]
    fn rare_edge_seed_outranks_saturated_edge_seed() {
        // Edge 1 is saturated (10000 hits), edge 2 is rare (2 hits).
        let cfg = cfg_with_counts(vec![(1, 10_000), (2, 2)]);

        let saturated = SeedEdgeProfile {
            seed_id: "saturated".to_string(),
            hit_edge_ids: vec![1],
            exec_time_us: 100,
            sanitizer_hits: 0,
            depth: 1,
        };
        let rare = SeedEdgeProfile {
            seed_id: "rare".to_string(),
            hit_edge_ids: vec![2],
            exec_time_us: 100,
            sanitizer_hits: 0,
            depth: 1,
        };

        let report = score_entropic_energy(&[saturated, rare], &cfg).expect("score ok");
        assert_eq!(report.total_seeds, 2);
        assert_eq!(report.scores[0].seed_id, "rare");
        assert_eq!(report.scores[0].rank, 1);
        assert_eq!(report.scores[1].seed_id, "saturated");
        assert_eq!(report.top_seed_id.as_deref(), Some("rare"));
        assert!(report.scores[0].energy > report.scores[1].energy);
    }

    #[test]
    fn sanitizer_hits_monotonically_boost_energy() {
        let cfg = cfg_with_counts(vec![(1, 50)]);

        let make = |hits: u32| SeedEdgeProfile {
            seed_id: format!("seed-{hits}"),
            hit_edge_ids: vec![1],
            exec_time_us: 250,
            sanitizer_hits: hits,
            depth: 2,
        };

        let report = score_entropic_energy(&[make(0), make(1), make(5), make(20)], &cfg)
            .expect("score ok");

        let mut sorted_by_hits: Vec<&SeedEnergyScore> = report.scores.iter().collect();
        sorted_by_hits.sort_by(|a, b| {
            let ah: u32 = a.seed_id.trim_start_matches("seed-").parse().unwrap_or(0);
            let bh: u32 = b.seed_id.trim_start_matches("seed-").parse().unwrap_or(0);
            ah.cmp(&bh)
        });

        for pair in sorted_by_hits.windows(2) {
            assert!(
                pair[1].energy >= pair[0].energy,
                "sanitizer hits must not decrease energy"
            );
            assert!(
                pair[1].sanitizer_weight >= pair[0].sanitizer_weight,
                "sanitizer weight must be monotonic"
            );
        }
    }

    #[test]
    fn empty_corpus_handling() {
        let cfg = EntropicConfig::default();
        let report = score_entropic_energy(&[], &cfg).expect("score ok");
        assert_eq!(report.total_seeds, 0);
        assert_eq!(report.mean_entropy, 0.0);
        assert!(report.top_seed_id.is_none());
        assert!(report.scores.is_empty());
    }

    #[test]
    fn zero_edge_seed_safety() {
        let cfg = EntropicConfig::default();
        let seed = SeedEdgeProfile {
            seed_id: "no-edges".to_string(),
            hit_edge_ids: Vec::new(),
            exec_time_us: 0,
            sanitizer_hits: 0,
            depth: 0,
        };

        let report = score_entropic_energy(&[seed], &cfg).expect("score ok");
        assert_eq!(report.total_seeds, 1);
        let score = &report.scores[0];
        assert_eq!(score.shannon_entropy, 0.0);
        assert_eq!(score.rare_edge_bonus, 0.0);
        assert!(score.energy.is_finite());
        assert!(score.energy >= cfg.min_energy && score.energy <= cfg.max_energy);
    }

    #[test]
    fn nan_and_inf_config_float_sanitization() {
        let cfg = EntropicConfig {
            global_edge_counts: vec![(1, 10)],
            base_energy: f64::NAN,
            min_energy: f64::INFINITY,
            max_energy: f64::NEG_INFINITY,
            sanitizer_boost: f64::NAN,
            rare_edge_decay: f64::INFINITY,
        };

        let seed = SeedEdgeProfile {
            seed_id: "sanitize-me".to_string(),
            hit_edge_ids: vec![1],
            exec_time_us: 500,
            sanitizer_hits: 2,
            depth: 3,
        };

        let report = score_entropic_energy(&[seed], &cfg).expect("score ok");
        assert_eq!(report.total_seeds, 1);
        let score = &report.scores[0];
        assert!(score.energy.is_finite());
        assert!(score.shannon_entropy.is_finite());
        assert!(score.rare_edge_bonus.is_finite());
        assert!(score.sanitizer_weight.is_finite());
        // Defaults: base=1.0, min=0.1, max=32.0 -> energy must be in sane bounds.
        assert!(score.energy >= 0.1);
        assert!(score.energy <= 32.0);
    }
}