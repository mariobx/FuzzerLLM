#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GateVerdict {
    Pass,
    Warn,
    Fail,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CiPolicyConfig {
    #[serde(default)]
    pub max_critical_crashes: u64,
    #[serde(default = "default_max_high")]
    pub max_high_crashes: u64,
    #[serde(default = "default_min_cov")]
    pub min_line_coverage_pct: f64,
    #[serde(default = "default_min_stab")]
    pub min_stability_pct: f64,
    #[serde(default = "default_max_plateau")]
    pub max_plateau_secs: u64,
    #[serde(default = "default_max_cov_drop")]
    pub max_cov_regression_pct: f64,
}

fn default_max_high() -> u64 {
    0
}

fn default_min_cov() -> f64 {
    50.0
}

fn default_min_stab() -> f64 {
    90.0
}

fn default_max_plateau() -> u64 {
    1800
}

fn default_max_cov_drop() -> f64 {
    5.0
}

impl Default for CiPolicyConfig {
    fn default() -> Self {
        Self {
            max_critical_crashes: 0,
            max_high_crashes: default_max_high(),
            min_line_coverage_pct: default_min_cov(),
            min_stability_pct: default_min_stab(),
            max_plateau_secs: default_max_plateau(),
            max_cov_regression_pct: default_max_cov_drop(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CiCampaignMetrics {
    #[serde(default)]
    pub critical_crashes: u64,
    #[serde(default)]
    pub high_crashes: u64,
    #[serde(default)]
    pub line_coverage_pct: f64,
    #[serde(default = "default_full_stab")]
    pub stability_pct: f64,
    #[serde(default)]
    pub plateau_secs: u64,
    #[serde(default)]
    pub cov_regression_pct: f64,
}

fn default_full_stab() -> f64 {
    100.0
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GateCheckResult {
    pub rule: String,
    pub passed: bool,
    pub severity: String,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CiGateReport {
    pub verdict: GateVerdict,
    pub passed_rules: usize,
    pub total_rules: usize,
    pub checks: Vec<GateCheckResult>,
    pub summary: String,
}

fn sanitize(value: f64, fallback: f64) -> f64 {
    if value.is_finite() {
        value
    } else {
        fallback
    }
}

fn make_check(rule: &str, violation: Option<(&str, String)>) -> GateCheckResult {
    match violation {
        Some((severity, detail)) => GateCheckResult {
            rule: rule.to_string(),
            passed: false,
            severity: severity.to_string(),
            detail,
        },
        None => GateCheckResult {
            rule: rule.to_string(),
            passed: true,
            severity: "pass".to_string(),
            detail: format!("{rule} within policy thresholds"),
        },
    }
}

pub fn evaluate_ci_policy(metrics: &CiCampaignMetrics, policy: &CiPolicyConfig) -> CiGateReport {
    let line_cov = sanitize(metrics.line_coverage_pct, 0.0);
    let stability = sanitize(metrics.stability_pct, 0.0);
    let cov_reg = sanitize(metrics.cov_regression_pct, 0.0);

    let mut checks = Vec::with_capacity(6);

    checks.push(make_check(
        "critical_crashes",
        if metrics.critical_crashes > policy.max_critical_crashes {
            Some((
                "fail",
                format!(
                    "critical crashes {} exceed max {}",
                    metrics.critical_crashes, policy.max_critical_crashes
                ),
            ))
        } else {
            None
        },
    ));

    checks.push(make_check(
        "high_crashes",
        if metrics.high_crashes > policy.max_high_crashes {
            Some((
                "fail",
                format!(
                    "high crashes {} exceed max {}",
                    metrics.high_crashes, policy.max_high_crashes
                ),
            ))
        } else {
            None
        },
    ));

    checks.push(make_check(
        "line_coverage_pct",
        if line_cov < policy.min_line_coverage_pct {
            Some((
                "fail",
                format!(
                    "line coverage {line_cov:.2}% below min {:.2}%",
                    policy.min_line_coverage_pct
                ),
            ))
        } else {
            None
        },
    ));

    checks.push(make_check(
        "stability_pct",
        if stability < policy.min_stability_pct {
            Some((
                "warn",
                format!(
                    "stability {stability:.2}% below min {:.2}%",
                    policy.min_stability_pct
                ),
            ))
        } else {
            None
        },
    ));

    checks.push(make_check(
        "plateau_secs",
        if metrics.plateau_secs > policy.max_plateau_secs {
            Some((
                "warn",
                format!(
                    "plateau {}s exceeds max {}s",
                    metrics.plateau_secs, policy.max_plateau_secs
                ),
            ))
        } else {
            None
        },
    ));

    checks.push(make_check(
        "cov_regression_pct",
        if cov_reg > policy.max_cov_regression_pct {
            Some((
                "fail",
                format!(
                    "coverage regression {cov_reg:.2}% exceeds max {:.2}%",
                    policy.max_cov_regression_pct
                ),
            ))
        } else {
            None
        },
    ));

    let passed_rules = checks.iter().filter(|c| c.passed).count();
    let total_rules = checks.len();

    let verdict = if checks.iter().any(|c| c.severity == "fail") {
        GateVerdict::Fail
    } else if checks.iter().any(|c| c.severity == "warn") {
        GateVerdict::Warn
    } else {
        GateVerdict::Pass
    };

    let summary = format!(
        "verdict {:?}: {passed_rules}/{total_rules} rules passed",
        verdict
    );

    CiGateReport {
        verdict,
        passed_rules,
        total_rules,
        checks,
        summary,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn clean_metrics() -> CiCampaignMetrics {
        CiCampaignMetrics {
            critical_crashes: 0,
            high_crashes: 0,
            line_coverage_pct: 85.0,
            stability_pct: 98.0,
            plateau_secs: 600,
            cov_regression_pct: 1.0,
        }
    }

    #[test]
    fn clean_campaign_passes() {
        let report = evaluate_ci_policy(&clean_metrics(), &CiPolicyConfig::default());
        assert_eq!(report.verdict, GateVerdict::Pass);
        assert_eq!(report.passed_rules, 6);
        assert_eq!(report.total_rules, 6);
        assert!(report.checks.iter().all(|c| c.severity == "pass"));
    }

    #[test]
    fn critical_crash_fails() {
        let mut m = clean_metrics();
        m.critical_crashes = 2;
        let report = evaluate_ci_policy(&m, &CiPolicyConfig::default());
        assert_eq!(report.verdict, GateVerdict::Fail);
        let check = report
            .checks
            .iter()
            .find(|c| c.rule == "critical_crashes")
            .expect("critical_crashes check");
        assert_eq!(check.severity, "fail");
        assert!(!check.passed);
    }

    #[test]
    fn low_coverage_fails() {
        let mut m = clean_metrics();
        m.line_coverage_pct = 12.5;
        let report = evaluate_ci_policy(&m, &CiPolicyConfig::default());
        assert_eq!(report.verdict, GateVerdict::Fail);
        let check = report
            .checks
            .iter()
            .find(|c| c.rule == "line_coverage_pct")
            .expect("line_coverage_pct check");
        assert_eq!(check.severity, "fail");
    }

    #[test]
    fn low_stability_and_plateau_warn() {
        let mut m = clean_metrics();
        m.stability_pct = 60.0;
        m.plateau_secs = 9000;
        let report = evaluate_ci_policy(&m, &CiPolicyConfig::default());
        assert_eq!(report.verdict, GateVerdict::Warn);
        assert_eq!(report.passed_rules, 4);
        assert!(report
            .checks
            .iter()
            .any(|c| c.rule == "stability_pct" && c.severity == "warn"));
        assert!(report
            .checks
            .iter()
            .any(|c| c.rule == "plateau_secs" && c.severity == "warn"));
        assert!(report.checks.iter().all(|c| c.severity != "fail"));
    }

    #[test]
    fn nan_and_inf_are_sanitized() {
        let mut m = clean_metrics();
        m.line_coverage_pct = f64::NAN;
        m.stability_pct = f64::INFINITY;
        m.cov_regression_pct = f64::NEG_INFINITY;
        let report = evaluate_ci_policy(&m, &CiPolicyConfig::default());
        assert_eq!(report.verdict, GateVerdict::Fail);
        assert_eq!(report.total_rules, 6);
        for check in &report.checks {
            assert!(check.detail.is_ascii());
            assert!(!check.detail.contains("NaN"));
            assert!(!check.detail.contains("inf"));
        }
        let cov = report
            .checks
            .iter()
            .find(|c| c.rule == "line_coverage_pct")
            .expect("coverage check");
        assert_eq!(cov.severity, "fail");
    }
}