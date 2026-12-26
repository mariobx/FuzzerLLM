#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

fn default_budget_secs() -> u64 {
    3600
}

fn default_window_secs() -> u64 {
    300
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StoppingDecision {
    Continue,
    Reallocate,
    StopCampaign,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StoppingInput {
    pub observed_edges: u64,
    pub total_execs: u64,
    pub elapsed_secs: u64,
    #[serde(default = "default_budget_secs")]
    pub budget_secs: u64,
    #[serde(default)]
    pub recent_edges_gained: u64,
    #[serde(default = "default_window_secs")]
    pub recent_window_secs: u64,
    #[serde(default)]
    pub plateau_secs: u64,
    #[serde(default)]
    pub singletons_f1: u64,
    #[serde(default)]
    pub unique_crashes: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StoppingReport {
    pub decision: StoppingDecision,
    pub good_turing_p0: f64,
    pub marginal_edges_per_min: f64,
    pub budget_used_pct: f64,
    pub confidence: f64,
    pub rationale: String,
}

fn sanitize(value: f64) -> f64 {
    if value.is_finite() {
        value
    } else {
        0.0
    }
}

pub fn evaluate_stopping_rule(input: &StoppingInput) -> StoppingReport {
    let good_turing_p0 = if input.total_execs == 0 {
        1.0
    } else {
        let mut f1 = if input.singletons_f1 > 0 {
            input.singletons_f1 as f64
        } else {
            ((input.observed_edges as f64) * 0.02).max(1.0)
        };
        if input.plateau_secs >= 600 && input.singletons_f1 == 0 {
            f1 *= 0.5;
        }
        let p0 = f1 / (input.total_execs as f64);
        sanitize(p0).clamp(0.0, 1.0)
    };

    let marginal_edges_per_min = if input.recent_window_secs == 0 {
        0.0
    } else {
        let window_minutes = (input.recent_window_secs as f64) / 60.0;
        let rate = (input.recent_edges_gained as f64) / window_minutes;
        sanitize(rate)
    };

    let budget_used_pct = if input.budget_secs == 0 {
        0.0
    } else {
        let pct = ((input.elapsed_secs as f64) / (input.budget_secs as f64)) * 100.0;
        sanitize(pct).clamp(0.0, 100.0)
    };

    let (decision, confidence, rationale) =
        if input.budget_secs > 0 && input.elapsed_secs >= input.budget_secs {
            (
                StoppingDecision::StopCampaign,
                0.99,
                "Campaign wall-clock budget reached",
            )
        } else if input.total_execs >= 100_000
            && good_turing_p0 < 1e-4
            && input.plateau_secs >= 600
            && marginal_edges_per_min < 0.25
        {
            (
                StoppingDecision::StopCampaign,
                0.92,
                "Good-Turing p0 saturated and marginal edge ROI exhausted",
            )
        } else if input.plateau_secs >= 300 && marginal_edges_per_min < 1.0 {
            (
                StoppingDecision::Reallocate,
                0.80,
                "Marginal edge velocity stalled; reallocate cores or synthesize seeds",
            )
        } else {
            (
                StoppingDecision::Continue,
                0.85,
                "Active edge discovery continues within budget",
            )
        };

    StoppingReport {
        decision,
        good_turing_p0,
        marginal_edges_per_min,
        budget_used_pct,
        confidence: sanitize(confidence).clamp(0.0, 1.0),
        rationale: rationale.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_input() -> StoppingInput {
        StoppingInput {
            observed_edges: 12_000,
            total_execs: 500_000,
            elapsed_secs: 600,
            budget_secs: 7_200,
            recent_edges_gained: 250,
            recent_window_secs: 300,
            plateau_secs: 0,
            singletons_f1: 4_000,
            unique_crashes: 3,
        }
    }

    #[test]
    fn active_campaign_continues() {
        let report = evaluate_stopping_rule(&base_input());
        assert_eq!(report.decision, StoppingDecision::Continue);
        assert!((report.confidence - 0.85).abs() < 1e-9);
        assert!(report.marginal_edges_per_min > 1.0);
    }

    #[test]
    fn stalled_campaign_reallocates() {
        let mut input = base_input();
        input.plateau_secs = 400;
        input.recent_edges_gained = 2;
        input.recent_window_secs = 300;
        let report = evaluate_stopping_rule(&input);
        assert_eq!(report.decision, StoppingDecision::Reallocate);
        assert!((report.confidence - 0.80).abs() < 1e-9);
    }

    #[test]
    fn saturated_low_p0_long_plateau_stops() {
        let mut input = base_input();
        input.total_execs = 200_000;
        input.singletons_f1 = 1;
        input.plateau_secs = 900;
        input.recent_edges_gained = 0;
        let report = evaluate_stopping_rule(&input);
        assert!(report.good_turing_p0 < 1e-4);
        assert_eq!(report.decision, StoppingDecision::StopCampaign);
        assert!((report.confidence - 0.92).abs() < 1e-9);
    }

    #[test]
    fn budget_exceeded_stops() {
        let mut input = base_input();
        input.elapsed_secs = 7_200;
        let report = evaluate_stopping_rule(&input);
        assert_eq!(report.decision, StoppingDecision::StopCampaign);
        assert!((report.confidence - 0.99).abs() < 1e-9);
        assert!((report.budget_used_pct - 100.0).abs() < 1e-9);
    }

    #[test]
    fn zero_input_is_safe_and_finite() {
        let input = StoppingInput {
            observed_edges: 0,
            total_execs: 0,
            elapsed_secs: 0,
            budget_secs: 0,
            recent_edges_gained: 0,
            recent_window_secs: 0,
            plateau_secs: 0,
            singletons_f1: 0,
            unique_crashes: 0,
        };
        let report = evaluate_stopping_rule(&input);
        assert!(report.good_turing_p0.is_finite());
        assert!(report.marginal_edges_per_min.is_finite());
        assert!(report.budget_used_pct.is_finite());
        assert!(report.confidence.is_finite());
        assert_eq!(report.good_turing_p0, 1.0);
        assert_eq!(report.marginal_edges_per_min, 0.0);
        assert_eq!(report.budget_used_pct, 0.0);
        assert_eq!(report.decision, StoppingDecision::Continue);
    }
}