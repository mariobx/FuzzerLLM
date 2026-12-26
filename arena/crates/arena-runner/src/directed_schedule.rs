#![forbid(unsafe_code)]

use std::collections::HashMap;
use serde::{Deserialize, Serialize};

pub const MIN_ENERGY_MULTIPLIER: f64 = 0.25;
pub const MAX_ENERGY_MULTIPLIER: f64 = 4.0;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DistanceMap {
    pub schema_version: u32,
    pub distances: HashMap<String, f64>,
    #[serde(default)]
    pub unreachable_count: usize,
}

impl DistanceMap {
    pub fn parse_json(raw: &str) -> Result<Self, serde_json::Error> {
        let mut dm: Self = serde_json::from_str(raw)?;
        dm.distances.retain(|_, v| v.is_finite() && *v >= 0.0);
        Ok(dm)
    }

    pub fn distance_for(&self, func: &str) -> Option<f64> {
        self.distances.get(func).copied().filter(|v| v.is_finite() && *v >= 0.0)
    }

    pub fn min_max(&self) -> Option<(f64, f64)> {
        let mut iter = self.distances.values()
            .copied()
            .filter(|v| v.is_finite() && *v >= 0.0);
        let first = iter.next()?;
        let mut min = first;
        let mut max = first;
        for v in iter {
            if v < min {
                min = v;
            }
            if v > max {
                max = v;
            }
        }
        Some((min, max))
    }
}

/// AFLGo exponential cooling schedule.
/// T = 20^(-ratio) where ratio = (elapsed / t_x).clamp(0.0, 2.0).
/// Returns value clamped to [0.01, 1.0].
pub fn cooling_temperature(elapsed_secs: f64, time_to_exploitation_secs: f64) -> f64 {
    if !elapsed_secs.is_finite() || !time_to_exploitation_secs.is_finite()
        || time_to_exploitation_secs <= 0.0
    {
        return 1.0;
    }
    let ratio = (elapsed_secs / time_to_exploitation_secs).clamp(0.0, 2.0);
    let t = 20.0_f64.powf(-ratio);
    t.clamp(0.01, 1.0)
}

/// Compute directed energy for seed scheduling.
pub fn compute_directed_energy(
    base_energy: u64,
    seed_distance: f64,
    min_dist: f64,
    max_dist: f64,
    temperature: f64,
) -> u64 {
    if base_energy == 0 {
        return 0;
    }
    if !seed_distance.is_finite() || seed_distance < 0.0 {
        return ((base_energy as f64) * MIN_ENERGY_MULTIPLIER).round().max(1.0) as u64;
    }

    let range = max_dist - min_dist;
    let norm = if range.abs() < 1e-9 || !min_dist.is_finite() || !max_dist.is_finite() {
        0.5
    } else {
        ((seed_distance - min_dist) / range).clamp(0.0, 1.0)
    };

    let t = if temperature.is_finite() {
        temperature.clamp(0.01, 1.0)
    } else {
        1.0
    };

    let prox = 1.0 - norm;
    let mult = (1.0 + (1.0 - t) * (3.0 * prox - 0.75))
        .clamp(MIN_ENERGY_MULTIPLIER, MAX_ENERGY_MULTIPLIER);

    ((base_energy as f64) * mult).round().clamp(1.0, 1_000_000.0) as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_json_filters_nan_and_negatives() {
        let raw = r#"{
            "schema_version": 1,
            "distances": {"a": 1.0, "b": -5.0, "c": 3.0},
            "unreachable_count": 0
        }"#;
        let dm = DistanceMap::parse_json(raw).unwrap();
        assert_eq!(dm.distances.len(), 2);
        assert!(dm.distance_for("a").is_some());
        assert!(dm.distance_for("b").is_none());
        assert!(dm.distance_for("c").is_some());
        assert_eq!(dm.min_max(), Some((1.0, 3.0)));
    }

    #[test]
    fn test_cooling_temperature_monotonically_decreases() {
        let t0 = cooling_temperature(0.0, 100.0);
        let t25 = cooling_temperature(25.0, 100.0);
        let t50 = cooling_temperature(50.0, 100.0);
        let t100 = cooling_temperature(100.0, 100.0);
        assert!(t0 >= t25);
        assert!(t25 >= t50);
        assert!(t50 >= t100);
        assert!(t0 <= 1.0);
        assert!(t100 >= 0.01);
    }

    #[test]
    fn test_closer_seed_beats_farther_seed_under_exploitation() {
        // At low temperature (exploitation), closer seeds should get more energy
        let base = 100u64;
        let low_t = 0.01;
        let closer = compute_directed_energy(base, 0.0, 0.0, 10.0, low_t);
        let farther = compute_directed_energy(base, 10.0, 0.0, 10.0, low_t);
        assert!(closer > farther, "closer={}, farther={}", closer, farther);
    }

    #[test]
    fn test_non_finite_inputs_safe() {
        let nan = f64::NAN;
        let inf = f64::INFINITY;
        // Non-finite seed_distance returns MIN multiplier
        let e = compute_directed_energy(100, nan, 0.0, 10.0, 0.5);
        assert_eq!(e, 25); // 100 * 0.25 = 25

        // Non-finite temperature defaults to 1.0
        let e2 = compute_directed_energy(100, 5.0, 0.0, 10.0, inf);
        // t=1.0, prox=0.5, mult=1.0+(0)*(1.5-0.75)=1.0 => 100
        assert_eq!(e2, 100);

        // Non-finite elapsed returns 1.0
        let t = cooling_temperature(nan, 100.0);
        assert_eq!(t, 1.0);

        // Negative time_to_exploitation returns 1.0
        let t2 = cooling_temperature(10.0, -1.0);
        assert_eq!(t2, 1.0);
    }

    #[test]
    fn test_zero_base_energy_returns_zero() {
        assert_eq!(compute_directed_energy(0, 5.0, 0.0, 10.0, 0.5), 0);
        assert_eq!(compute_directed_energy(0, 0.0, 0.0, 10.0, 0.01), 0);
        assert_eq!(compute_directed_energy(0, f64::NAN, 0.0, 10.0, 1.0), 0);
    }
}