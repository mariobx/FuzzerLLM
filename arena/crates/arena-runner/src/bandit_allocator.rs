#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

const MAX_WEIGHT: f64 = 1_000_000.0;
const CRASH_BONUS_SCALE: f64 = 0.05;
const FLOOR_SCALE: f64 = 0.05;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BanditArm {
    pub target_id: String,
    pub alpha: f64,
    pub beta: f64,
    #[serde(default)]
    pub pulls: u64,
    #[serde(default)]
    pub crashes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AllocationDecision {
    pub target_id: String,
    pub sampled_score: f64,
    pub budget_share: f64,
}

/// Deterministic xorshift64 PRNG.
#[derive(Debug, Clone)]
struct Xorshift64 {
    state: u64,
}

impl Xorshift64 {
    fn new(seed: u64) -> Self {
        let state = if seed == 0 {
            0x9E37_79B9_7F4A_7C15
        } else {
            seed
        };
        Self { state }
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.state = x;
        x
    }

    /// Uniform in (0.0, 1.0), avoiding exact 0.0 for safety in log/ln calls.
    fn next_f64(&mut self) -> f64 {
        let bits = self.next_u64() >> 11;
        let unit = (bits as f64) * (1.0 / ((1u64 << 53) as f64));
        unit.clamp(f64::MIN_POSITIVE, 1.0 - f64::EPSILON)
    }

    /// Standard normal via Box-Muller.
    fn next_normal(&mut self) -> f64 {
        let u1 = self.next_f64();
        let u2 = self.next_f64();
        let radius = (-2.0 * u1.ln()).sqrt();
        let theta = 2.0 * std::f64::consts::PI * u2;
        radius * theta.cos()
    }

    /// Marsaglia-Tsang Gamma(shape, 1.0) sampler.
    fn next_gamma(&mut self, shape: f64) -> f64 {
        if !shape.is_finite() || shape <= 0.0 {
            return 0.0;
        }
        if shape < 1.0 {
            let u = self.next_f64();
            return self.next_gamma(shape + 1.0) * u.powf(1.0 / shape);
        }
        let d = shape - 1.0 / 3.0;
        let c = 1.0 / (9.0 * d).sqrt();
        loop {
            let x = self.next_normal();
            let v = (1.0 + c * x).powi(3);
            if v <= 0.0 {
                continue;
            }
            let u = self.next_f64();
            let _v_cube = v * v * v;
            if u < 1.0 - 0.0331 * (x * x) * (x * x) {
                return d * v;
            }
            if u.ln() < 0.5 * x * x + d * (1.0 - v + v.ln()) {
                return d * v;
            }
        }
    }

    /// Beta(alpha, beta) = Gamma(alpha) / (Gamma(alpha) + Gamma(beta)).
    fn next_beta(&mut self, alpha: f64, beta: f64) -> f64 {
        let a = sanitize_shape(alpha);
        let b = sanitize_shape(beta);
        let x = self.next_gamma(a);
        let y = self.next_gamma(b);
        let denom = x + y;
        if !denom.is_finite() || denom <= 0.0 {
            return 0.0;
        }
        (x / denom).clamp(0.0, 1.0)
    }
}

fn sanitize_shape(value: f64) -> f64 {
    if !value.is_finite() || value <= 0.0 {
        1.0
    } else {
        value.min(MAX_WEIGHT)
    }
}

fn clamp_weight(value: f64) -> f64 {
    if !value.is_finite() {
        1.0
    } else {
        value.clamp(1.0, MAX_WEIGHT)
    }
}

pub fn update_arm(arm: &mut BanditArm, new_edges: u64, found_crash: bool) {
    arm.alpha = clamp_weight(arm.alpha);
    arm.beta = clamp_weight(arm.beta);
    arm.pulls = arm.pulls.saturating_add(1);

    if found_crash {
        arm.crashes = arm.crashes.saturating_add(1);
        arm.alpha = (arm.alpha + 4.0).min(MAX_WEIGHT);
    }
    if new_edges > 0 {
        let bonus = (new_edges as f64).ln_1p().min(5.0);
        arm.alpha = (arm.alpha + bonus).min(MAX_WEIGHT);
    } else if !found_crash {
        arm.beta = (arm.beta + 1.0).min(MAX_WEIGHT);
    }
}

pub fn rank_targets_thompson(arms: &[BanditArm], seed: u64) -> Vec<AllocationDecision> {
    if arms.is_empty() {
        return Vec::new();
    }

    let mut rng = Xorshift64::new(seed);
    let mut scored: Vec<(String, f64)> = Vec::with_capacity(arms.len());

    for arm in arms {
        let beta_sample = rng.next_beta(arm.alpha, arm.beta);
        let crash_bonus = CRASH_BONUS_SCALE * (arm.crashes as f64).ln_1p();
        let score = (beta_sample + crash_bonus).clamp(0.0, 1.0);
        scored.push((arm.target_id.clone(), score));
    }

    let n = arms.len() as f64;
    let floor = FLOOR_SCALE / n;
    let total: f64 = scored.iter().map(|(_, s)| s.max(floor)).sum();

    let mut decisions: Vec<AllocationDecision> = scored
        .into_iter()
        .map(|(target_id, sampled_score)| {
            let raw = sampled_score.max(floor);
            let share = if total > 0.0 { raw / total } else { 1.0 / n };
            AllocationDecision {
                target_id,
                sampled_score,
                budget_share: share,
            }
        })
        .collect();

    decisions.sort_by(|a, b| {
        b.sampled_score
            .partial_cmp(&a.sampled_score)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.target_id.cmp(&b.target_id))
    });

    decisions
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_arm(id: &str, alpha: f64, beta: f64) -> BanditArm {
        BanditArm {
            target_id: id.to_string(),
            alpha,
            beta,
            pulls: 0,
            crashes: 0,
        }
    }

    #[test]
    fn deterministic_same_seed() {
        let arms = vec![
            make_arm("a", 2.0, 1.0),
            make_arm("b", 1.0, 3.0),
            make_arm("c", 3.0, 2.0),
        ];
        let first = rank_targets_thompson(&arms, 42);
        let second = rank_targets_thompson(&arms, 42);
        assert_eq!(first, second);
    }

    #[test]
    fn high_alpha_beats_high_beta_across_seeds() {
        let good = make_arm("good", 20.0, 1.0);
        let bad = make_arm("bad", 1.0, 20.0);
        let arms = vec![good, bad];
        for seed in 1..=20 {
            let ranked = rank_targets_thompson(&arms, seed);
            assert_eq!(ranked[0].target_id, "good");
            assert!(ranked[0].sampled_score > ranked[1].sampled_score);
        }
    }

    #[test]
    fn shares_sum_to_one_with_floor() {
        let arms = vec![
            make_arm("a", 1.0, 1.0),
            make_arm("b", 1.0, 1.0),
            make_arm("c", 1.0, 100.0),
        ];
        let ranked = rank_targets_thompson(&arms, 7);
        let floor = FLOOR_SCALE / arms.len() as f64;
        let total: f64 = ranked.iter().map(|d| d.budget_share).sum();
        assert!((total - 1.0).abs() < 1e-9);
        for decision in &ranked {
            assert!(decision.budget_share >= floor - 1e-12);
        }
    }

    #[test]
    fn empty_arms_safe() {
        let ranked = rank_targets_thompson(&[], 123);
        assert!(ranked.is_empty());
    }

    #[test]
    fn nan_and_negative_weights_sanitized() {
        let mut arm = make_arm("x", f64::NAN, -5.0);
        update_arm(&mut arm, 0, false);
        assert!(arm.alpha.is_finite() && arm.alpha >= 1.0);
        assert!(arm.beta.is_finite() && arm.beta >= 1.0);
        assert_eq!(arm.pulls, 1);
        assert_eq!(arm.crashes, 0);

        let mut crash_arm = make_arm("y", f64::INFINITY, f64::NAN);
        update_arm(&mut crash_arm, 100, true);
        assert!(crash_arm.alpha.is_finite() && crash_arm.alpha <= MAX_WEIGHT);
        assert!(crash_arm.beta.is_finite() && crash_arm.beta <= MAX_WEIGHT);
        assert_eq!(crash_arm.pulls, 1);
        assert_eq!(crash_arm.crashes, 1);

        let ranked = rank_targets_thompson(&[arm, crash_arm], 9);
        for decision in &ranked {
            assert!(decision.sampled_score.is_finite());
            assert!((0.0..=1.0).contains(&decision.sampled_score));
        }
    }
}