#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

const DEFAULT_P0_THRESHOLD: f64 = 0.001;
const DEFAULT_MIN_SATURATION: f64 = 0.90;
const F0_HAT_CAP: f64 = 1_000_000.0;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EdgeHistogram {
    pub total_execs: u64,
    pub total_edges_seen: usize,
    pub f1_singletons: usize,
    pub f2_doubletons: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CampaignForecast {
    pub observed_edges: usize,
    pub chao1_total_estimate: f64,
    pub remaining_edges_estimate: f64,
    pub good_turing_p0: f64,
    pub saturation_ratio: f64,
    pub recommended_stop: bool,
    pub rationale: String,
}

pub fn estimate_campaign_forecast(
    hist: &EdgeHistogram,
    stop_p0_threshold: f64,
    min_saturation: f64,
) -> CampaignForecast {
    let p0_thr = if !stop_p0_threshold.is_finite() || stop_p0_threshold < 0.0 {
        DEFAULT_P0_THRESHOLD
    } else {
        stop_p0_threshold.clamp(0.0, 1.0)
    };
    let sat_thr = if !min_saturation.is_finite() {
        DEFAULT_MIN_SATURATION
    } else {
        min_saturation.clamp(0.0, 1.0)
    };

    let good_turing_p0 = if hist.total_execs == 0 {
        1.0
    } else {
        ((hist.f1_singletons as f64) / (hist.total_execs as f64)).clamp(0.0, 1.0)
    };

    let f1 = hist.f1_singletons as f64;
    let f2 = hist.f2_doubletons as f64;
    let f0_hat = if hist.f2_doubletons > 0 {
        (f1 * f1) / (2.0 * f2)
    } else {
        (f1 * (f1 - 1.0).max(0.0)) / 2.0
    };
    let f0_hat = if f0_hat.is_finite() {
        f0_hat.clamp(0.0, F0_HAT_CAP)
    } else {
        F0_HAT_CAP
    };

    let observed = hist.total_edges_seen as f64;
    let chao1_total_estimate = observed + f0_hat;
    let remaining_edges_estimate = f0_hat;
    let saturation_ratio = if chao1_total_estimate <= 0.0 {
        0.0
    } else {
        (observed / chao1_total_estimate).clamp(0.0, 1.0)
    };

    let recommended_stop = hist.total_execs >= 100
        && hist.total_edges_seen > 0
        && good_turing_p0 <= p0_thr
        && saturation_ratio >= sat_thr;

    let rationale = format!(
        "execs={} observed_edges={} f1={} f2={} good_turing_p0={:.6} (thr {:.6}) chao1_total={:.2} remaining={:.2} saturation={:.4} (thr {:.4}) recommended_stop={}",
        hist.total_execs,
        hist.total_edges_seen,
        hist.f1_singletons,
        hist.f2_doubletons,
        good_turing_p0,
        p0_thr,
        chao1_total_estimate,
        remaining_edges_estimate,
        saturation_ratio,
        sat_thr,
        recommended_stop
    );

    CampaignForecast {
        observed_edges: hist.total_edges_seen,
        chao1_total_estimate,
        remaining_edges_estimate,
        good_turing_p0,
        saturation_ratio,
        recommended_stop,
        rationale,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_execs_never_recommends_stop() {
        let hist = EdgeHistogram {
            total_execs: 0,
            total_edges_seen: 0,
            f1_singletons: 0,
            f2_doubletons: 0,
        };
        let fc = estimate_campaign_forecast(&hist, 0.01, 0.90);
        assert!(!fc.recommended_stop);
        assert_eq!(fc.good_turing_p0, 1.0);
        assert_eq!(fc.saturation_ratio, 0.0);
        assert!(fc.chao1_total_estimate.is_finite());
        assert!(fc.remaining_edges_estimate.is_finite());
    }

    #[test]
    fn high_singleton_fresh_campaign_has_low_saturation_and_high_remaining() {
        let hist = EdgeHistogram {
            total_execs: 120,
            total_edges_seen: 50,
            f1_singletons: 40,
            f2_doubletons: 5,
        };
        let fc = estimate_campaign_forecast(&hist, 0.01, 0.90);
        assert!(!fc.recommended_stop);
        assert!(fc.saturation_ratio < 0.5, "saturation {}", fc.saturation_ratio);
        assert!(fc.remaining_edges_estimate > 100.0, "remaining {}", fc.remaining_edges_estimate);
        assert!(fc.good_turing_p0 > 0.1);
    }

    #[test]
    fn saturated_low_f1_campaign_recommends_stop() {
        let hist = EdgeHistogram {
            total_execs: 1000,
            total_edges_seen: 500,
            f1_singletons: 0,
            f2_doubletons: 10,
        };
        let fc = estimate_campaign_forecast(&hist, 0.01, 0.90);
        assert!(fc.recommended_stop, "rationale: {}", fc.rationale);
        assert_eq!(fc.saturation_ratio, 1.0);
        assert_eq!(fc.good_turing_p0, 0.0);
        assert_eq!(fc.remaining_edges_estimate, 0.0);
    }

    #[test]
    fn f2_zero_bias_corrected_fallback_stays_finite() {
        let hist = EdgeHistogram {
            total_execs: 500,
            total_edges_seen: 200,
            f1_singletons: 1000,
            f2_doubletons: 0,
        };
        let fc = estimate_campaign_forecast(&hist, 0.5, 0.5);
        assert!(fc.chao1_total_estimate.is_finite());
        assert!(fc.remaining_edges_estimate.is_finite());
        assert!(fc.saturation_ratio.is_finite());
        assert!(fc.saturation_ratio >= 0.0 && fc.saturation_ratio <= 1.0);
        assert!(fc.good_turing_p0 <= 1.0);
        // fallback: f1*(f1-1)/2 = 1000*999/2 = 499500
        assert!((fc.remaining_edges_estimate - 499_500.0).abs() < 1.0);
    }

    #[test]
    fn nan_thresholds_are_sanitized_safely() {
        let hist = EdgeHistogram {
            total_execs: 500,
            total_edges_seen: 400,
            f1_singletons: 0,
            f2_doubletons: 20,
        };
        let fc = estimate_campaign_forecast(&hist, f64::NAN, f64::NAN);
        assert!(fc.recommended_stop, "rationale: {}", fc.rationale);
        assert!(fc.good_turing_p0.is_finite());
        assert!(fc.saturation_ratio.is_finite());

        let negative = estimate_campaign_forecast(&hist, -5.0, -1.0);
        assert!(negative.recommended_stop);
        assert!(negative.rationale.contains("thr 0.001000"));
        assert!(negative.rationale.contains("thr 0.0000"));
    }
}