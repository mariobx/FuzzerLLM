#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

pub const MAX_REPRIORITIZE_TARGETS: usize = 256;

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct TargetLiveSignal {
    #[serde(default)]
    pub target_id: String,
    #[serde(default)]
    pub static_priority: f64,
    #[serde(default)]
    pub cov_velocity_per_min: f64,
    #[serde(default)]
    pub unique_crashes: u32,
    #[serde(default)]
    pub open_blockers: u32,
    #[serde(default)]
    pub total_execs: u64,
    #[serde(default)]
    pub plateau_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PrioritizedTarget {
    pub target_id: String,
    pub dynamic_score: f64,
    pub ucb_exploration_bonus: f64,
    pub crash_yield_bonus: f64,
    pub plateau_penalty: f64,
    pub recommended_rank: usize,
    pub rationale: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TargetReprioritizeReport {
    pub total_targets: usize,
    pub top_target_id: Option<String>,
    pub ranked: Vec<PrioritizedTarget>,
}

fn sanitize_static_priority(value: f64) -> f64 {
    if value.is_finite() {
        value.clamp(0.0, 100.0)
    } else if value.is_sign_positive() {
        100.0
    } else {
        0.0
    }
}

fn sanitize_cov_velocity(value: f64) -> f64 {
    if value.is_finite() {
        value.max(0.0)
    } else {
        0.0
    }
}

pub fn reprioritize_targets(
    signals: &[TargetLiveSignal],
) -> Result<TargetReprioritizeReport, String> {
    if signals.len() > MAX_REPRIORITIZE_TARGETS {
        return Err(format!(
            "too many targets: {} exceeds MAX_REPRIORITIZE_TARGETS ({})",
            signals.len(),
            MAX_REPRIORITIZE_TARGETS
        ));
    }

    if signals.is_empty() {
        return Ok(TargetReprioritizeReport {
            total_targets: 0,
            top_target_id: None,
            ranked: Vec::new(),
        });
    }

    let total_campaign_execs = signals
        .iter()
        .map(|s| s.total_execs)
        .sum::<u64>()
        .max(1) as f64;
    let ln_total_campaign_execs = total_campaign_execs.ln().max(0.0);

    let mut ranked: Vec<PrioritizedTarget> = signals
        .iter()
        .map(|signal| {
            let static_pri = sanitize_static_priority(signal.static_priority);
            let cov_vel = sanitize_cov_velocity(signal.cov_velocity_per_min);

            let static_term = static_pri * 0.35;
            let velocity_term = (cov_vel.ln_1p() * 14.0).min(35.0);
            let crash_yield_bonus =
                ((signal.unique_crashes as f64).ln_1p() * 16.0).min(30.0);
            let blocker_bonus =
                ((signal.open_blockers as f64).ln_1p() * 5.0).min(12.0);
            let ucb_exploration_bonus =
                (2.0 * ln_total_campaign_execs / ((signal.total_execs as f64) + 1.0))
                    .sqrt()
                    .min(20.0);
            let plateau_penalty =
                ((signal.plateau_secs as f64 / 300.0) * 8.0).min(25.0);

            let dynamic_score = (static_term
                + velocity_term
                + crash_yield_bonus
                + blocker_bonus
                + ucb_exploration_bonus
                - plateau_penalty)
                .clamp(0.0, 100.0);

            let rationale = format!(
                "static={:.2} velocity={:.2} crash={:.2} blocker={:.2} ucb={:.2} plateau={:.2}",
                static_term,
                velocity_term,
                crash_yield_bonus,
                blocker_bonus,
                ucb_exploration_bonus,
                plateau_penalty
            );

            PrioritizedTarget {
                target_id: signal.target_id.clone(),
                dynamic_score,
                ucb_exploration_bonus,
                crash_yield_bonus,
                plateau_penalty,
                recommended_rank: 0,
                rationale,
            }
        })
        .collect();

    ranked.sort_by(|a, b| {
        b.dynamic_score
            .total_cmp(&a.dynamic_score)
            .then_with(|| a.target_id.cmp(&b.target_id))
    });

    for (index, target) in ranked.iter_mut().enumerate() {
        target.recommended_rank = index + 1;
    }

    let top_target_id = ranked.first().map(|t| t.target_id.clone());

    Ok(TargetReprioritizeReport {
        total_targets: signals.len(),
        top_target_id,
        ranked,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signal(
        id: &str,
        static_priority: f64,
        cov_velocity: f64,
        crashes: u32,
        blockers: u32,
        execs: u64,
        plateau: u64,
    ) -> TargetLiveSignal {
        TargetLiveSignal {
            target_id: id.to_string(),
            static_priority,
            cov_velocity_per_min: cov_velocity,
            unique_crashes: crashes,
            open_blockers: blockers,
            total_execs: execs,
            plateau_secs: plateau,
        }
    }

    #[test]
    fn empty_signals_safe() {
        let report = reprioritize_targets(&[]).expect("empty input should succeed");
        assert_eq!(report.total_targets, 0);
        assert_eq!(report.top_target_id, None);
        assert!(report.ranked.is_empty());
    }

    #[test]
    fn high_velocity_and_crashes_outrank_plateaued_target() {
        let active = signal("active", 40.0, 25.0, 8, 2, 1000, 0);
        let plateaued = signal("plateaued", 45.0, 0.5, 0, 0, 1000, 3600);

        let report =
            reprioritize_targets(&[plateaued, active]).expect("reprioritize should succeed");

        assert_eq!(report.ranked.len(), 2);
        assert_eq!(report.top_target_id.as_deref(), Some("active"));
        assert_eq!(report.ranked[0].recommended_rank, 1);
        assert_eq!(report.ranked[1].recommended_rank, 2);
        assert!(report.ranked[0].dynamic_score > report.ranked[1].dynamic_score);
        assert!(report.ranked[1].plateau_penalty > 0.0);
    }

    #[test]
    fn under_explored_target_gets_ucb_bonus() {
        let explored = signal("explored", 50.0, 0.0, 0, 0, 100_000, 0);
        let under_explored = signal("under_explored", 50.0, 0.0, 0, 0, 1, 0);

        let report = reprioritize_targets(&[explored, under_explored])
            .expect("reprioritize should succeed");

        assert_eq!(report.top_target_id.as_deref(), Some("under_explored"));
        assert!(
            report.ranked[0].ucb_exploration_bonus > report.ranked[1].ucb_exploration_bonus
        );
    }

    #[test]
    fn nan_inf_inputs_sanitized() {
        let bad = signal("bad", f64::NAN, f64::INFINITY, 3, 1, 500, 600);
        let negative_inf = signal("neg_inf", f64::NEG_INFINITY, f64::NAN, 1, 0, 500, 0);
        let huge = signal("huge", f64::INFINITY, 1e9, 2, 0, 0, 0);

        let report = reprioritize_targets(&[bad, negative_inf, huge])
            .expect("non-finite inputs should be sanitized");

        assert_eq!(report.total_targets, 3);
        for target in &report.ranked {
            assert!(target.dynamic_score.is_finite());
            assert!((0.0..=100.0).contains(&target.dynamic_score));
            assert!(target.ucb_exploration_bonus.is_finite());
            assert!(target.crash_yield_bonus.is_finite());
            assert!(target.plateau_penalty.is_finite());
        }
    }

    #[test]
    fn rejects_over_max_targets() {
        let signals: Vec<TargetLiveSignal> = (0..=MAX_REPRIORITIZE_TARGETS)
            .map(|i| signal(&format!("t{i}"), 1.0, 1.0, 0, 0, 1, 0))
            .collect();

        let result = reprioritize_targets(&signals);
        assert!(result.is_err());
    }
}