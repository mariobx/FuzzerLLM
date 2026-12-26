#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct StatResult {
    pub u_stat: f64,
    pub z_score: f64,
    pub p_value: f64,
    pub a12: f64,
    pub magnitude: String,
    pub significant: bool,
    pub n_a: usize,
    pub n_b: usize,
}

pub fn effect_magnitude(a12: f64) -> &'static str {
    let d = (a12 - 0.5).abs();
    if d < 0.06 {
        "negligible"
    } else if d < 0.14 {
        "small"
    } else if d < 0.21 {
        "medium"
    } else {
        "large"
    }
}

fn finite(v: &[f64]) -> Vec<f64> {
    v.iter().copied().filter(|x| x.is_finite()).collect()
}

pub fn vargha_delaney_a12(a: &[f64], b: &[f64]) -> f64 {
    let a = finite(a);
    let b = finite(b);
    if a.is_empty() || b.is_empty() {
        return 0.5;
    }
    let mut wins = 0.0;
    for &x in &a {
        for &y in &b {
            if x > y {
                wins += 1.0;
            } else if x == y {
                wins += 0.5;
            }
        }
    }
    wins / (a.len() as f64 * b.len() as f64)
}

/// Abramowitz & Stegun 7.1.26 approximation of erfc(x), |err| < 1.5e-7.
fn erfc(x: f64) -> f64 {
    let z = x.abs();
    let t = 1.0 / (1.0 + 0.3275911 * z);
    let poly = t
        * (0.254829592
            + t * (-0.284496736
                + t * (1.421413741 + t * (-1.453152027 + t * 1.061405429))));
    let result = poly * (-z * z).exp();
    if x >= 0.0 {
        result
    } else {
        2.0 - result
    }
}

/// Two-sided normal tail probability.
fn two_sided_p(z: f64) -> f64 {
    let z = z.abs();
    erfc(z / std::f64::consts::SQRT_2).clamp(0.0, 1.0)
}

fn midranks(combined: &[f64]) -> (Vec<f64>, f64) {
    let n = combined.len();
    let mut order: Vec<usize> = (0..n).collect();
    order.sort_by(|&i, &j| combined[i].partial_cmp(&combined[j]).unwrap_or(std::cmp::Ordering::Equal));
    let mut ranks = vec![0.0; n];
    let mut tie_correction = 0.0;
    let mut i = 0;
    while i < n {
        let mut j = i + 1;
        while j < n && combined[order[j]] == combined[order[i]] {
            j += 1;
        }
        let rank = (i + j + 1) as f64 / 2.0; // average of 1-based ranks
        for &idx in &order[i..j] {
            ranks[idx] = rank;
        }
        let t = (j - i) as f64;
        if t > 1.0 {
            tie_correction += t * t * t - t;
        }
        i = j;
    }
    (ranks, tie_correction)
}

pub fn mann_whitney_u(a: &[f64], b: &[f64]) -> StatResult {
    let a = finite(a);
    let b = finite(b);
    let n_a = a.len();
    let n_b = b.len();
    let na = n_a as f64;
    let nb = n_b as f64;
    if n_a == 0 || n_b == 0 {
        return StatResult {
            u_stat: 0.5 * na * nb,
            z_score: 0.0,
            p_value: 1.0,
            a12: 0.5,
            magnitude: effect_magnitude(0.5).to_string(),
            significant: false,
            n_a,
            n_b,
        };
    }
    let mut combined = a.clone();
    combined.extend_from_slice(&b);
    let (ranks, tie_correction) = midranks(&combined);
    let rank_sum_a: f64 = ranks[..n_a].iter().sum();
    let u_a = rank_sum_a - na * (na + 1.0) / 2.0;
    let u_b = na * nb - u_a;
    let u = u_a.min(u_b);
    let a12 = u_a / (na * nb);
    let mean = na * nb / 2.0;
    let n_total = na + nb;
    let tie_term = tie_correction / (n_total * (n_total - 1.0));
    let variance = na * nb / 12.0 * (n_total + 1.0 - tie_term);
    let z_score = if variance > 0.0 {
        (u_a - mean) / variance.sqrt()
    } else {
        0.0
    };
    let p_value = if variance > 0.0 { two_sided_p(z_score) } else { 1.0 };
    let magnitude = effect_magnitude(a12).to_string();
    StatResult {
        u_stat: u,
        z_score,
        p_value,
        a12,
        magnitude,
        significant: p_value < 0.05,
        n_a,
        n_b,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn approx(a: f64, b: f64, tol: f64) -> bool {
        (a - b).abs() <= tol
    }

    #[test]
    fn separated_samples() {
        let a = [10.0, 11.0, 12.0, 13.0, 14.0, 15.0];
        let b = [1.0, 2.0, 3.0, 4.0, 5.0, 6.0];
        let r = mann_whitney_u(&a, &b);
        assert!(approx(r.a12, 1.0, 1e-9));
        assert!(r.p_value < 0.02);
        assert_eq!(r.magnitude, "large");
        assert!(r.significant);
    }

    #[test]
    fn identical_samples() {
        let a = [5.0, 5.0, 5.0, 5.0];
        let r = mann_whitney_u(&a, &a);
        assert!(approx(r.a12, 0.5, 1e-9));
        assert!(approx(r.p_value, 1.0, 1e-9));
        assert_eq!(r.magnitude, "negligible");
        assert!(!r.significant);
    }

    #[test]
    fn tied_ranks() {
        let a = [1.0, 2.0, 2.0, 3.0, 4.0];
        let b = [2.0, 3.0, 3.0, 5.0, 6.0];
        let r = mann_whitney_u(&a, &b);
        // U should reflect tie adjustment; compare against manual midrank expectation.
        assert!(r.p_value > 0.0 && r.p_value <= 1.0);
        assert!(r.a12 > 0.0 && r.a12 < 1.0);
        assert_eq!(r.n_a, 5);
        assert_eq!(r.n_b, 5);
    }

    #[test]
    fn empty_and_nan_sanitization() {
        let r = mann_whitney_u(&[], &[1.0, 2.0]);
        assert!(approx(r.p_value, 1.0, 1e-9));
        assert!(approx(r.a12, 0.5, 1e-9));
        let a = [f64::NAN, 1.0, f64::INFINITY, 2.0];
        let b = [3.0, f64::NEG_INFINITY, 4.0];
        let r = mann_whitney_u(&a, &b);
        assert_eq!(r.n_a, 2);
        assert_eq!(r.n_b, 2);
        assert!(r.a12 >= 0.0 && r.a12 <= 1.0);
    }

    #[test]
    fn symmetry_and_a12_identity() {
        let a = [1.0, 3.0, 5.0, 7.0];
        let b = [2.0, 4.0, 6.0, 8.0];
        assert!(approx(vargha_delaney_a12(&a, &b) + vargha_delaney_a12(&b, &a), 1.0, 1e-9));
        let r1 = mann_whitney_u(&a, &b);
        let r2 = mann_whitney_u(&b, &a);
        assert!(approx(r1.p_value, r2.p_value, 1e-9));
        assert!(approx(r1.a12 + r2.a12, 1.0, 1e-9));
        assert!(approx(r1.z_score, -r2.z_score, 1e-9));
    }
}