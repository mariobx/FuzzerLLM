#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

fn default_rss_ceiling() -> f64 {
    4096.0
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TargetSchedInput {
    pub target_id: String,
    #[serde(default)]
    pub cov_velocity_per_min: f64,
    #[serde(default)]
    pub unique_crashes: u64,
    #[serde(default)]
    pub plateau_secs: u64,
    #[serde(default)]
    pub rss_mb: f64,
    #[serde(default = "default_rss_ceiling")]
    pub rss_ceiling_mb: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CoreAllocation {
    pub target_id: String,
    pub cores_assigned: usize,
    pub share_pct: f64,
    pub weight: f64,
    pub starvation_guard_active: bool,
    pub rationale: String,
}

fn sanitize_nonneg(v: f64) -> f64 {
    if v.is_finite() && v > 0.0 {
        v
    } else {
        0.0
    }
}

fn compute_weight(t: &TargetSchedInput) -> f64 {
    let vel = sanitize_nonneg(t.cov_velocity_per_min);
    let crash_bonus = (t.unique_crashes as f64).ln_1p() * 1.5;
    let plateau_secs = t.plateau_secs as f64;
    let plateau_decay = 1.0 / (1.0 + plateau_secs / 300.0);
    let rss = sanitize_nonneg(t.rss_mb);
    let ceiling = sanitize_nonneg(t.rss_ceiling_mb);
    let rss_ratio = if ceiling > 0.0 { rss / ceiling } else { 0.0 };
    let mem_penalty = if rss_ratio >= 0.90 {
        0.25
    } else if rss_ratio >= 0.75 {
        0.65
    } else {
        1.0
    };
    let raw = (1.0 + vel.ln_1p() * 2.0 + crash_bonus) * plateau_decay * mem_penalty;
    if raw.is_finite() {
        raw.max(0.05)
    } else {
        0.05
    }
}

pub fn allocate_cores(
    targets: &[TargetSchedInput],
    total_cores: usize,
    min_cores_per_target: usize,
) -> Vec<CoreAllocation> {
    if targets.is_empty() {
        return Vec::new();
    }
    let n = targets.len();
    if total_cores == 0 {
        let mut out: Vec<CoreAllocation> = targets
            .iter()
            .map(|t| CoreAllocation {
                target_id: t.target_id.clone(),
                cores_assigned: 0,
                share_pct: 0.0,
                weight: compute_weight(t),
                starvation_guard_active: false,
                rationale: "no cores available".to_string(),
            })
            .collect();
        out.sort_by(|a, b| {
            b.cores_assigned
                .cmp(&a.cores_assigned)
                .then(a.target_id.cmp(&b.target_id))
        });
        return out;
    }

    let weights: Vec<f64> = targets.iter().map(compute_weight).collect();
    let effective_min = min_cores_per_target.min(total_cores / n);
    let floor_total = effective_min * n;
    let remaining = total_cores - floor_total;

    let weight_sum: f64 = weights.iter().sum();
    let weight_sum = if weight_sum.is_finite() && weight_sum > 0.0 {
        weight_sum
    } else {
        n as f64
    };

    let mut extra: Vec<usize> = vec![0; n];
    let mut frac: Vec<f64> = vec![0.0; n];
    let mut assigned_extra = 0usize;
    for i in 0..n {
        let quota = (weights[i] / weight_sum) * remaining as f64;
        let whole = quota.floor();
        let w = if whole.is_finite() && whole > 0.0 {
            whole as usize
        } else {
            0
        };
        extra[i] = w;
        assigned_extra += w;
        let f = quota - whole;
        frac[i] = if f.is_finite() { f } else { 0.0 };
    }

    let mut leftover = remaining.saturating_sub(assigned_extra);
    let mut order: Vec<usize> = (0..n).collect();
    order.sort_by(|&a, &b| {
        frac[b]
            .partial_cmp(&frac[a])
            .unwrap_or(std::cmp::Ordering::Equal)
            .then(targets[a].target_id.cmp(&targets[b].target_id))
    });
    let mut idx = 0usize;
    while leftover > 0 && n > 0 {
        extra[order[idx % n]] += 1;
        leftover -= 1;
        idx += 1;
    }

    let mut out: Vec<CoreAllocation> = Vec::with_capacity(n);
    for i in 0..n {
        let cores_assigned = effective_min + extra[i];
        let share_pct = (cores_assigned as f64 / total_cores as f64) * 100.0;
        let starvation_guard_active = effective_min > 0 && cores_assigned == effective_min;
        let rationale = if starvation_guard_active {
            "held at starvation-free floor".to_string()
        } else if cores_assigned > effective_min {
            "weighted allocation above floor".to_string()
        } else {
            "allocated".to_string()
        };
        out.push(CoreAllocation {
            target_id: targets[i].target_id.clone(),
            cores_assigned,
            share_pct,
            weight: weights[i],
            starvation_guard_active,
            rationale,
        });
    }

    out.sort_by(|a, b| {
        b.cores_assigned
            .cmp(&a.cores_assigned)
            .then(a.target_id.cmp(&b.target_id))
    });
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk(id: &str, vel: f64, crashes: u64, plateau: u64, rss: f64, ceil: f64) -> TargetSchedInput {
        TargetSchedInput {
            target_id: id.to_string(),
            cov_velocity_per_min: vel,
            unique_crashes: crashes,
            plateau_secs: plateau,
            rss_mb: rss,
            rss_ceiling_mb: ceil,
        }
    }

    #[test]
    fn exact_core_sum_conservation() {
        let targets = vec![
            mk("a", 10.0, 3, 0, 100.0, 4096.0),
            mk("b", 5.0, 1, 60, 200.0, 4096.0),
            mk("c", 1.0, 0, 600, 50.0, 4096.0),
        ];
        for total in [1usize, 2, 7, 16, 33] {
            let res = allocate_cores(&targets, total, 1);
            let sum: usize = res.iter().map(|r| r.cores_assigned).sum();
            assert_eq!(sum, total, "sum mismatch for total={total}");
        }
    }

    #[test]
    fn high_velocity_beats_plateaued() {
        let targets = vec![
            mk("fast", 100.0, 5, 0, 100.0, 4096.0),
            mk("plateau", 0.0, 0, 3600, 100.0, 4096.0),
        ];
        let res = allocate_cores(&targets, 16, 1);
        assert_eq!(res[0].target_id, "fast");
        assert!(res[0].cores_assigned > res[1].cores_assigned);
    }

    #[test]
    fn rss_penalty_throttles_memory_heavy() {
        let targets = vec![
            mk("heavy", 10.0, 2, 0, 4000.0, 4096.0),
            mk("light", 10.0, 2, 0, 100.0, 4096.0),
        ];
        let res = allocate_cores(&targets, 10, 1);
        let heavy = res.iter().find(|r| r.target_id == "heavy").unwrap();
        let light = res.iter().find(|r| r.target_id == "light").unwrap();
        assert!(light.cores_assigned > heavy.cores_assigned);
        assert!(heavy.weight < light.weight);
    }

    #[test]
    fn starvation_guard_guarantees_min_cores() {
        let targets = vec![
            mk("dom", 1000.0, 50, 0, 10.0, 4096.0),
            mk("weak", 0.0, 0, 10000, 10.0, 4096.0),
        ];
        let res = allocate_cores(&targets, 10, 3);
        for r in &res {
            assert!(r.cores_assigned >= 3);
        }
        let weak = res.iter().find(|r| r.target_id == "weak").unwrap();
        assert!(weak.starvation_guard_active);
    }

    #[test]
    fn empty_zero_and_nan_safety() {
        assert!(allocate_cores(&[], 8, 1).is_empty());

        let zero = vec![mk("x", 1.0, 0, 0, 10.0, 4096.0)];
        let res = allocate_cores(&zero, 0, 1);
        assert_eq!(res.len(), 1);
        assert_eq!(res[0].cores_assigned, 0);
        assert_eq!(res[0].share_pct, 0.0);

        let nan_targets = vec![
            mk("nan", f64::NAN, 0, 0, f64::INFINITY, f64::NAN),
            mk("inf", f64::INFINITY, 0, 0, f64::NAN, 0.0),
        ];
        let res = allocate_cores(&nan_targets, 5, 1);
        let sum: usize = res.iter().map(|r| r.cores_assigned).sum();
        assert_eq!(sum, 5);
        for r in &res {
            assert!(r.weight.is_finite() && r.weight >= 0.05);
        }
    }
}