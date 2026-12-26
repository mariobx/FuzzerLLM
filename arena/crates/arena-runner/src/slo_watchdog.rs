#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SloSeverity {
    Info,
    Warn,
    Critical,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SloPolicy {
    pub min_execs_per_sec: f64,
    pub min_stability_pct: f64,
    pub max_rss_mb: f64,
    pub max_crash_rate_per_min: f64,
    pub max_plateau_secs: u64,
}

impl Default for SloPolicy {
    fn default() -> Self {
        Self {
            min_execs_per_sec: 100.0,
            min_stability_pct: 85.0,
            max_rss_mb: 4096.0,
            max_crash_rate_per_min: 30.0,
            max_plateau_secs: 600,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SloTelemetrySample {
    pub execs_per_sec: f64,
    pub stability_pct: f64,
    pub rss_mb: f64,
    pub crash_rate_per_min: f64,
    pub plateau_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SloViolation {
    pub metric: String,
    pub severity: SloSeverity,
    pub observed: f64,
    pub threshold: f64,
    pub recommended_action: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SloEvaluation {
    pub healthy: bool,
    pub worst_severity: Option<SloSeverity>,
    pub violations: Vec<SloViolation>,
}

fn sanitize(value: f64) -> f64 {
    if value.is_finite() {
        value
    } else {
        0.0
    }
}

fn sanitize_policy(policy: &SloPolicy) -> SloPolicy {
    let defaults = SloPolicy::default();
    SloPolicy {
        min_execs_per_sec: if policy.min_execs_per_sec.is_finite() {
            policy.min_execs_per_sec
        } else {
            defaults.min_execs_per_sec
        },
        min_stability_pct: if policy.min_stability_pct.is_finite() {
            policy.min_stability_pct
        } else {
            defaults.min_stability_pct
        },
        max_rss_mb: if policy.max_rss_mb.is_finite() {
            policy.max_rss_mb
        } else {
            defaults.max_rss_mb
        },
        max_crash_rate_per_min: if policy.max_crash_rate_per_min.is_finite() {
            policy.max_crash_rate_per_min
        } else {
            defaults.max_crash_rate_per_min
        },
        max_plateau_secs: policy.max_plateau_secs,
    }
}

fn severity_rank(severity: SloSeverity) -> u8 {
    match severity {
        SloSeverity::Info => 0,
        SloSeverity::Warn => 1,
        SloSeverity::Critical => 2,
    }
}

fn push_violation(
    violations: &mut Vec<SloViolation>,
    metric: &str,
    severity: SloSeverity,
    observed: f64,
    threshold: f64,
    action: &str,
    message: String,
) {
    violations.push(SloViolation {
        metric: metric.to_string(),
        severity,
        observed,
        threshold,
        recommended_action: action.to_string(),
        message,
    });
}

pub fn evaluate_slo(sample: &SloTelemetrySample, policy: &SloPolicy) -> SloEvaluation {
    let execs_per_sec = sanitize(sample.execs_per_sec);
    let stability_pct = sanitize(sample.stability_pct);
    let rss_mb = sanitize(sample.rss_mb);
    let crash_rate_per_min = sanitize(sample.crash_rate_per_min);

    let policy = sanitize_policy(policy);
    let mut violations: Vec<SloViolation> = Vec::new();

    if execs_per_sec < policy.min_execs_per_sec {
        let severity = if execs_per_sec < 0.25 * policy.min_execs_per_sec {
            SloSeverity::Critical
        } else {
            SloSeverity::Warn
        };
        push_violation(
            &mut violations,
            "execs_per_sec",
            severity,
            execs_per_sec,
            policy.min_execs_per_sec,
            "switch_mutator_bank",
            format!(
                "exec rate {:.2} execs/sec is below minimum {:.2}",
                execs_per_sec, policy.min_execs_per_sec
            ),
        );
    }

    if stability_pct < policy.min_stability_pct {
        let severity = if stability_pct < 60.0 {
            SloSeverity::Critical
        } else {
            SloSeverity::Warn
        };
        push_violation(
            &mut violations,
            "stability_pct",
            severity,
            stability_pct,
            policy.min_stability_pct,
            "audit_harness_determinism",
            format!(
                "stability {:.2}% is below minimum {:.2}%",
                stability_pct, policy.min_stability_pct
            ),
        );
    }

    if rss_mb > policy.max_rss_mb {
        let severity = if rss_mb > 1.25 * policy.max_rss_mb {
            SloSeverity::Critical
        } else {
            SloSeverity::Warn
        };
        push_violation(
            &mut violations,
            "rss_mb",
            severity,
            rss_mb,
            policy.max_rss_mb,
            "throttle_workers",
            format!(
                "rss {:.2} MB exceeds limit {:.2} MB",
                rss_mb, policy.max_rss_mb
            ),
        );
    }

    if crash_rate_per_min > policy.max_crash_rate_per_min {
        let severity = if crash_rate_per_min > 2.0 * policy.max_crash_rate_per_min {
            SloSeverity::Critical
        } else {
            SloSeverity::Warn
        };
        push_violation(
            &mut violations,
            "crash_rate_per_min",
            severity,
            crash_rate_per_min,
            policy.max_crash_rate_per_min,
            "trigger_cmin",
            format!(
                "crash rate {:.2}/min exceeds limit {:.2}/min",
                crash_rate_per_min, policy.max_crash_rate_per_min
            ),
        );
    }

    if sample.plateau_secs > policy.max_plateau_secs {
        let severity = if sample.plateau_secs > 2 * policy.max_plateau_secs {
            SloSeverity::Critical
        } else {
            SloSeverity::Warn
        };
        push_violation(
            &mut violations,
            "plateau_secs",
            severity,
            sample.plateau_secs as f64,
            policy.max_plateau_secs as f64,
            "snapshot_and_stop",
            format!(
                "plateau of {}s exceeds limit {}s",
                sample.plateau_secs, policy.max_plateau_secs
            ),
        );
    }

    let worst_severity = violations
        .iter()
        .map(|v| v.severity)
        .max_by_key(|s| severity_rank(*s));

    SloEvaluation {
        healthy: violations.is_empty(),
        worst_severity,
        violations,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn healthy_sample_is_healthy() {
        let sample = SloTelemetrySample {
            execs_per_sec: 500.0,
            stability_pct: 99.0,
            rss_mb: 1024.0,
            crash_rate_per_min: 2.0,
            plateau_secs: 30,
        };
        let evaluation = evaluate_slo(&sample, &SloPolicy::default());
        assert!(evaluation.healthy);
        assert_eq!(evaluation.violations.len(), 0);
        assert_eq!(evaluation.worst_severity, None);
    }

    #[test]
    fn rss_spike_triggers_critical_throttle() {
        let sample = SloTelemetrySample {
            execs_per_sec: 500.0,
            stability_pct: 99.0,
            rss_mb: 6000.0,
            crash_rate_per_min: 2.0,
            plateau_secs: 30,
        };
        let evaluation = evaluate_slo(&sample, &SloPolicy::default());
        assert!(!evaluation.healthy);
        assert_eq!(evaluation.worst_severity, Some(SloSeverity::Critical));
        let rss_violation = evaluation
            .violations
            .iter()
            .find(|v| v.metric == "rss_mb")
            .expect("expected rss violation");
        assert_eq!(rss_violation.severity, SloSeverity::Critical);
        assert_eq!(rss_violation.recommended_action, "throttle_workers");
    }

    #[test]
    fn low_stability_triggers_warn_and_critical() {
        let policy = SloPolicy::default();

        let warn_sample = SloTelemetrySample {
            execs_per_sec: 500.0,
            stability_pct: 80.0,
            rss_mb: 1024.0,
            crash_rate_per_min: 2.0,
            plateau_secs: 30,
        };
        let warn_eval = evaluate_slo(&warn_sample, &policy);
        assert!(!warn_eval.healthy);
        let warn_violation = warn_eval
            .violations
            .iter()
            .find(|v| v.metric == "stability_pct")
            .expect("expected stability violation");
        assert_eq!(warn_violation.severity, SloSeverity::Warn);

        let critical_sample = SloTelemetrySample {
            execs_per_sec: 500.0,
            stability_pct: 55.0,
            rss_mb: 1024.0,
            crash_rate_per_min: 2.0,
            plateau_secs: 30,
        };
        let critical_eval = evaluate_slo(&critical_sample, &policy);
        assert!(!critical_eval.healthy);
        let critical_violation = critical_eval
            .violations
            .iter()
            .find(|v| v.metric == "stability_pct")
            .expect("expected stability violation");
        assert_eq!(critical_violation.severity, SloSeverity::Critical);
    }

    #[test]
    fn plateau_triggers_snapshot_and_stop() {
        let sample = SloTelemetrySample {
            execs_per_sec: 500.0,
            stability_pct: 99.0,
            rss_mb: 1024.0,
            crash_rate_per_min: 2.0,
            plateau_secs: 1500,
        };
        let evaluation = evaluate_slo(&sample, &SloPolicy::default());
        assert!(!evaluation.healthy);
        let plateau_violation = evaluation
            .violations
            .iter()
            .find(|v| v.metric == "plateau_secs")
            .expect("expected plateau violation");
        assert_eq!(plateau_violation.recommended_action, "snapshot_and_stop");
        assert_eq!(plateau_violation.severity, SloSeverity::Critical);
    }

    #[test]
    fn nan_inputs_are_sanitized_safely() {
        let sample = SloTelemetrySample {
            execs_per_sec: f64::NAN,
            stability_pct: f64::INFINITY,
            rss_mb: f64::NEG_INFINITY,
            crash_rate_per_min: f64::NAN,
            plateau_secs: 30,
        };
        let bad_policy = SloPolicy {
            min_execs_per_sec: f64::NAN,
            min_stability_pct: f64::INFINITY,
            max_rss_mb: f64::NAN,
            max_crash_rate_per_min: f64::NEG_INFINITY,
            max_plateau_secs: 600,
        };
        let evaluation = evaluate_slo(&sample, &bad_policy);
        assert!(!evaluation.healthy);
        assert!(evaluation.worst_severity.is_some());
        for violation in &evaluation.violations {
            assert!(violation.observed.is_finite());
            assert!(violation.threshold.is_finite());
        }
    }
}