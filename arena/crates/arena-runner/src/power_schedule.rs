//! Deterministic power schedule engine (AFL++ / AFLFast inspired).
//!
//! Computes per-seed fuzzing energy from execution speed, coverage edge count,
//! depth/handicap heuristics and fuzzing history. Pure `std` + `serde`, no
//! unsafe code, deterministic ranking.

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

/// Power schedule strategy used to derive seed energy.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PowerSchedule {
    /// Balanced exploration weighting fuzz-level mildly.
    Explore,
    /// AFLFast-style exponential decay plus inverse execution frequency.
    Fast,
    /// Cut-Off Exponential: over-fuzzed seeds are cut off entirely.
    Coe,
    /// Prioritises seeds with the lowest execution counts.
    Rare,
}

/// Per-seed scheduling statistics feeding the power schedule.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct SeedScheduleStats {
    pub exec_count: u64,
    pub cov_edges: u32,
    pub depth: u32,
    pub exec_us: u64,
    pub handicap: u32,
    pub fuzz_level: u32,
}

/// Minimum non-zero energy assigned to a seed.
pub const MIN_ENERGY: u32 = 1;
/// Maximum energy assigned to a seed.
pub const MAX_ENERGY: u32 = 1600;

/// Default baseline execution time in microseconds used when input is invalid.
const DEFAULT_BASELINE_US: f64 = 1000.0;
/// Default average execution count used when input is invalid.
const DEFAULT_AVG_EXECS: f64 = 1.0;

/// Sanitizes a floating-point baseline value: non-finite or non-positive
/// values fall back to the provided default.
fn sanitize(value: f64, default: f64) -> f64 {
    if value.is_finite() && value > 0.0 {
        value
    } else {
        default
    }
}

/// Computes the base performance score shared by all schedules.
fn base_score(stats: &SeedScheduleStats, baseline_us: f64) -> f64 {
    let exec_us = stats.exec_us.max(1) as f64;
    let speed_ratio = (baseline_us / exec_us).clamp(0.25, 4.0);
    let cov_factor = 1.0 + (stats.cov_edges as f64).min(256.0) / 256.0;
    let depth_boost = if stats.depth < 4 { 1.25 } else { 1.0 };
    let handicap_factor = 1.0 + (stats.handicap as f64).min(8.0) / 8.0;
    speed_ratio * cov_factor * depth_boost * handicap_factor
}

/// Computes the fuzzing energy for a single seed.
///
/// Returns `0` only when the `Coe` schedule cuts off an over-fuzzed seed.
/// All other results are clamped into `MIN_ENERGY..=MAX_ENERGY`.
pub fn compute_energy(
    schedule: PowerSchedule,
    stats: &SeedScheduleStats,
    baseline_us: f64,
    avg_execs: f64,
) -> u32 {
    let baseline_us = sanitize(baseline_us, DEFAULT_BASELINE_US);
    let avg_execs = sanitize(avg_execs, DEFAULT_AVG_EXECS);
    let base = base_score(stats, baseline_us);

    let raw = match schedule {
        PowerSchedule::Explore => {
            base * 8.0 / (1.0 + 0.1 * stats.fuzz_level as f64)
        }
        PowerSchedule::Fast => {
            let decay = 0.9_f64.powi(stats.fuzz_level.min(64) as i32);
            let inv_freq = 1.0 / (stats.exec_count.max(1) as f64).powf(0.5);
            base * 16.0 * decay * inv_freq
        }
        PowerSchedule::Coe => {
            if stats.exec_count as f64 > avg_execs * 2.0 {
                return 0;
            }
            let exp_boost = 2.0_f64.powi(stats.fuzz_level.min(6) as i32);
            base * 4.0 * exp_boost
        }
        PowerSchedule::Rare => {
            let ratio = (avg_execs / stats.exec_count.max(1) as f64).clamp(0.25, 8.0);
            base * 8.0 * ratio
        }
    };

    let rounded = if raw.is_finite() { raw.round() } else { 0.0 };
    if rounded < MIN_ENERGY as f64 {
        return MIN_ENERGY;
    }
    if rounded > MAX_ENERGY as f64 {
        return MAX_ENERGY;
    }
    rounded as u32
}

/// Ranks seeds by computed energy (descending), breaking ties by seed id
/// lexicographically. Deterministic for a given input.
pub fn rank_seeds_by_energy(
    schedule: PowerSchedule,
    seeds: &[(String, SeedScheduleStats)],
    baseline_us: f64,
) -> Vec<(String, u32)> {
    let mut total_execs: u64 = seeds
        .iter()
        .map(|(_, stats)| stats.exec_count)
        .fold(0u64, u64::saturating_add);
    let avg = if seeds.is_empty() {
        DEFAULT_AVG_EXECS
    } else {
        (total_execs as f64 / seeds.len() as f64).max(1.0)
    };

    let mut ranked: Vec<(String, u32)> = seeds
        .iter()
        .map(|(id, stats)| (id.clone(), compute_energy(schedule, stats, baseline_us, avg)))
        .collect();
    ranked.sort_by(|(a_id, a_energy), (b_id, b_energy)| {
        b_energy.cmp(a_energy).then_with(|| a_id.cmp(b_id))
    });
    ranked
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stats(exec_count: u64, fuzz_level: u32) -> SeedScheduleStats {
        SeedScheduleStats {
            exec_count,
            cov_edges: 64,
            depth: 2,
            exec_us: 500,
            handicap: 0,
            fuzz_level,
        }
    }

    #[test]
    fn fast_favors_rare_seeds() {
        let rare = stats(1, 2);
        let frequent = stats(500, 2);
        let rare_energy = compute_energy(PowerSchedule::Fast, &rare, 1000.0, 100.0);
        let frequent_energy = compute_energy(PowerSchedule::Fast, &frequent, 1000.0, 100.0);
        assert!(
            rare_energy > frequent_energy,
            "rare ({rare_energy}) should beat frequent ({frequent_energy})"
        );
    }

    #[test]
    fn coe_cuts_off_over_fuzzed() {
        let hot = stats(500, 3);
        let energy = compute_energy(PowerSchedule::Coe, &hot, 1000.0, 100.0);
        assert_eq!(energy, 0, "over-fuzzed seed should be cut off");

        let cold = stats(10, 3);
        let cold_energy = compute_energy(PowerSchedule::Coe, &cold, 1000.0, 100.0);
        assert!(cold_energy >= MIN_ENERGY && cold_energy <= MAX_ENERGY);
    }

    #[test]
    fn speed_bonus_favors_faster_seeds() {
        let mut fast_seed = stats(10, 1);
        fast_seed.exec_us = 100;
        let mut slow_seed = stats(10, 1);
        slow_seed.exec_us = 4000;
        let fast_energy = compute_energy(PowerSchedule::Explore, &fast_seed, 1000.0, 10.0);
        let slow_energy = compute_energy(PowerSchedule::Explore, &slow_seed, 1000.0, 10.0);
        assert!(
            fast_energy > slow_energy,
            "fast ({fast_energy}) should beat slow ({slow_energy})"
        );
    }

    #[test]
    fn invalid_baseline_guards_never_panic() {
        let s = stats(50, 4);
        let baselines = [
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
            0.0,
            -1.0,
            1e-9,
            1e12,
        ];
        for &baseline in &baselines {
            for schedule in [
                PowerSchedule::Explore,
                PowerSchedule::Fast,
                PowerSchedule::Coe,
                PowerSchedule::Rare,
            ] {
                let energy = compute_energy(schedule, &s, baseline, f64::NAN);
                assert!(energy <= MAX_ENERGY, "energy {energy} exceeded max");
                if schedule != PowerSchedule::Coe {
                    assert!(energy >= MIN_ENERGY, "energy {energy} below min");
                }
            }
        }
    }

    #[test]
    fn rank_seeds_is_deterministic() {
        let seeds = vec![
            ("seed-b".to_string(), stats(500, 2)),
            ("seed-a".to_string(), stats(1, 2)),
            ("seed-c".to_string(), stats(1, 2)),
        ];
        let first = rank_seeds_by_energy(PowerSchedule::Fast, &seeds, 1000.0);
        let second = rank_seeds_by_energy(PowerSchedule::Fast, &seeds, 1000.0);
        assert_eq!(first, second);
        // Lowest exec_count seeds must lead; ties broken lexicographically.
        assert_eq!(first[0].0, "seed-a");
        assert_eq!(first[1].0, "seed-c");
        assert_eq!(first[2].0, "seed-b");
        for pair in first.windows(2) {
            let (a_id, a_energy) = &pair[0];
            let (b_id, b_energy) = &pair[1];
            assert!(a_energy > b_energy || (a_energy == b_energy && a_id < b_id));
        }
    }
}