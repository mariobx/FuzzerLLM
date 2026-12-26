#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

fn default_core_hour_usd() -> f64 {
    0.045
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CampaignRoiInput {
    pub cores_used: usize,
    pub elapsed_secs: u64,
    pub total_execs: u64,
    pub cov_edges: u64,
    pub unique_crashes: u64,
    #[serde(default = "default_core_hour_usd")]
    pub usd_per_core_hour: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CampaignRoiReport {
    pub cpu_core_hours: f64,
    pub estimated_cost_usd: f64,
    pub edges_per_core_hour: f64,
    pub execs_per_core_sec: f64,
    pub cost_per_unique_crash_usd: Option<f64>,
    pub efficiency_score: f64,
    pub grade: String,
    pub summary: String,
}

fn sanitize_rate(rate: f64) -> f64 {
    if !rate.is_finite() || rate < 0.0 {
        0.0
    } else {
        rate
    }
}

pub fn estimate_campaign_roi(input: &CampaignRoiInput) -> CampaignRoiReport {
    let rate = sanitize_rate(input.usd_per_core_hour);
    let cpu_core_hours = (input.cores_used as f64) * (input.elapsed_secs as f64) / 3600.0;
    let estimated_cost_usd = cpu_core_hours * rate;
    let edges_per_core_hour = if cpu_core_hours > 1e-6 {
        input.cov_edges as f64 / cpu_core_hours
    } else {
        0.0
    };
    let execs_per_core_sec = if input.cores_used > 0 && input.elapsed_secs > 0 {
        input.total_execs as f64 / (input.cores_used as f64 * input.elapsed_secs as f64)
    } else {
        0.0
    };
    let cost_per_unique_crash_usd = if input.unique_crashes > 0 {
        Some(estimated_cost_usd / input.unique_crashes as f64)
    } else {
        None
    };
    let edge_component = (edges_per_core_hour.ln_1p() * 7.5).min(50.0);
    let exec_component = (execs_per_core_sec.ln_1p() * 4.0).min(30.0);
    let crash_component = ((input.unique_crashes as f64).ln_1p() * 10.0).min(20.0);
    let efficiency_score = (edge_component + exec_component + crash_component).clamp(0.0, 100.0);
    let grade = if efficiency_score >= 85.0 {
        "A"
    } else if efficiency_score >= 70.0 {
        "B"
    } else if efficiency_score >= 55.0 {
        "C"
    } else if efficiency_score >= 40.0 {
        "D"
    } else {
        "F"
    };
    let summary = format!(
        "Campaign used {:.2} core-hours costing ${:.2}, achieving {:.1} edges/core-hour, {:.1} execs/core-sec, and {} unique crashes (grade {}).",
        cpu_core_hours, estimated_cost_usd, edges_per_core_hour, execs_per_core_sec, input.unique_crashes, grade
    );
    CampaignRoiReport {
        cpu_core_hours,
        estimated_cost_usd,
        edges_per_core_hour,
        execs_per_core_sec,
        cost_per_unique_crash_usd,
        efficiency_score,
        grade: grade.to_string(),
        summary,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> CampaignRoiInput {
        CampaignRoiInput {
            cores_used: 32,
            elapsed_secs: 7200,
            total_execs: 2_000_000_000,
            cov_edges: 250_000,
            unique_crashes: 12,
            usd_per_core_hour: 0.045,
        }
    }

    #[test]
    fn productive_campaign_gets_a_or_b() {
        let report = estimate_campaign_roi(&sample());
        assert!(report.grade == "A" || report.grade == "B");
        let cpc = report.cost_per_unique_crash_usd.expect("crashes present");
        assert!(cpc > 0.0 && cpc.is_finite());
    }

    #[test]
    fn zero_crashes_returns_none_cost() {
        let mut input = sample();
        input.unique_crashes = 0;
        let report = estimate_campaign_roi(&input);
        assert_eq!(report.cost_per_unique_crash_usd, None);
    }

    #[test]
    fn zero_elapsed_and_cores_are_finite_zeroes() {
        let input = CampaignRoiInput {
            cores_used: 0,
            elapsed_secs: 0,
            total_execs: 0,
            cov_edges: 0,
            unique_crashes: 0,
            usd_per_core_hour: 0.045,
        };
        let report = estimate_campaign_roi(&input);
        assert_eq!(report.cpu_core_hours, 0.0);
        assert_eq!(report.estimated_cost_usd, 0.0);
        assert_eq!(report.edges_per_core_hour, 0.0);
        assert_eq!(report.execs_per_core_sec, 0.0);
        assert_eq!(report.cost_per_unique_crash_usd, None);
        assert!(report.efficiency_score.is_finite());
    }

    #[test]
    fn nan_and_inf_rates_are_safe() {
        for rate in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -1.0] {
            let mut input = sample();
            input.usd_per_core_hour = rate;
            let report = estimate_campaign_roi(&input);
            assert!(report.cpu_core_hours.is_finite());
            assert!(report.estimated_cost_usd.is_finite());
            assert!(report.edges_per_core_hour.is_finite());
            assert!(report.execs_per_core_sec.is_finite());
            assert!(report.efficiency_score.is_finite());
            assert!(report.cost_per_unique_crash_usd.is_none_or(f64::is_finite));
        }
    }

    #[test]
    fn deterministic_and_monotonic() {
        let low = sample();
        let mut high = sample();
        high.cov_edges *= 2;
        high.total_execs *= 2;
        high.unique_crashes *= 2;
        let r1 = estimate_campaign_roi(&low);
        let r2 = estimate_campaign_roi(&low);
        assert_eq!(r1, r2);
        let rh = estimate_campaign_roi(&high);
        assert!(rh.efficiency_score >= r1.efficiency_score);
    }
}