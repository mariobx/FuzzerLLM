#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::cmp::Ordering;

const MAX_TICKS: usize = 2048;
const EWMA_ALPHA: f64 = 0.3;

fn default_stability() -> f64 {
    100.0
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TelemetryTick {
    pub elapsed_secs: u64,
    pub execs_per_sec: f64,
    pub cov_edges: u64,
    pub rss_mb: f64,
    #[serde(default = "default_stability")]
    pub stability_pct: f64,
    #[serde(default)]
    pub timeout_count: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AnomalyAlert {
    pub kind: String,
    pub severity: String,
    pub z_score: f64,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AnomalyReport {
    pub sample_count: usize,
    pub status: String,
    pub ewma_execs_per_sec: f64,
    pub rss_slope_mb_per_min: f64,
    pub alerts: Vec<AnomalyAlert>,
}

fn sanitize(v: f64, fallback: f64) -> f64 {
    if v.is_finite() {
        v
    } else {
        fallback
    }
}

fn sanitize_tick(t: &TelemetryTick) -> TelemetryTick {
    TelemetryTick {
        elapsed_secs: t.elapsed_secs,
        execs_per_sec: sanitize(t.execs_per_sec, 0.0),
        cov_edges: t.cov_edges,
        rss_mb: sanitize(t.rss_mb, 0.0),
        stability_pct: sanitize(t.stability_pct, 100.0),
        timeout_count: t.timeout_count,
    }
}

fn compute_ewma(values: &[f64]) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    let mut ewma = values[0];
    for &v in &values[1..] {
        ewma = EWMA_ALPHA * v + (1.0 - EWMA_ALPHA) * ewma;
    }
    ewma
}

fn mean_stddev(values: &[f64]) -> (f64, f64) {
    if values.is_empty() {
        return (0.0, 0.0);
    }
    let n = values.len() as f64;
    let mean = values.iter().sum::<f64>() / n;
    let var = values
        .iter()
        .map(|v| {
            let d = v - mean;
            d * d
        })
        .sum::<f64>()
        / n;
    (mean, var.sqrt())
}

fn rss_slope(ticks: &[TelemetryTick]) -> f64 {
    if ticks.len() < 2 {
        return 0.0;
    }
    let xs: Vec<f64> = ticks.iter().map(|t| t.elapsed_secs as f64 / 60.0).collect();
    let ys: Vec<f64> = ticks.iter().map(|t| t.rss_mb).collect();
    let n = xs.len() as f64;
    let mean_x = xs.iter().sum::<f64>() / n;
    let mean_y = ys.iter().sum::<f64>() / n;
    let mut num = 0.0;
    let mut den = 0.0;
    for i in 0..xs.len() {
        let dx = xs[i] - mean_x;
        num += dx * (ys[i] - mean_y);
        den += dx * dx;
    }
    if den.abs() < f64::EPSILON {
        0.0
    } else {
        let slope = num / den;
        sanitize(slope, 0.0)
    }
}

fn clamp_score(v: f64) -> f64 {
    if v.is_finite() {
        v.clamp(-1e6, 1e6)
    } else {
        0.0
    }
}

fn detect_throughput(
    ticks: &[TelemetryTick],
    ewma_latest: f64,
    alerts: &mut Vec<AnomalyAlert>,
) {
    if ticks.len() < 4 {
        return;
    }
    let half = ticks.len() / 2;
    let baseline: Vec<f64> = ticks[..half].iter().map(|t| t.execs_per_sec).collect();
    let (mean, std) = mean_stddev(&baseline);
    if mean <= 0.0 || !mean.is_finite() {
        return;
    }
    let sd = if std < f64::EPSILON { 1e-9 } else { std };
    let z = (ewma_latest - mean) / sd;
    let drop_ratio = (mean - ewma_latest) / mean;
    if drop_ratio > 0.4 && z <= -2.0 {
        let severity = if drop_ratio > 0.6 {
            "critical"
        } else {
            "warning"
        };
        let detail = format!(
            "EWMA throughput dropped {:.1}% below baseline mean {:.2}",
            drop_ratio * 100.0,
            mean
        );
        alerts.push(AnomalyAlert {
            kind: "throughput_cliff".to_string(),
            severity: severity.to_string(),
            z_score: clamp_score(z),
            detail,
        });
    }
}

fn detect_memory(
    ticks: &[TelemetryTick],
    slope: f64,
    alerts: &mut Vec<AnomalyAlert>,
) {
    if ticks.len() < 2 {
        return;
    }
    let growth = ticks[ticks.len() - 1].rss_mb - ticks[0].rss_mb;
    if slope > 64.0 && growth > 128.0 {
        alerts.push(AnomalyAlert {
            kind: "memory_leak_ramp".to_string(),
            severity: "critical".to_string(),
            z_score: clamp_score(slope),
            detail: format!(
                "RSS growing {:.1} MB/min with {:.1} MB total growth",
                slope, growth
            ),
        });
    } else if slope > 16.0 && growth > 32.0 {
        alerts.push(AnomalyAlert {
            kind: "memory_leak_ramp".to_string(),
            severity: "warning".to_string(),
            z_score: clamp_score(slope),
            detail: format!(
                "RSS growing {:.1} MB/min with {:.1} MB total growth",
                slope, growth
            ),
        });
    }
}

fn detect_stability(ticks: &[TelemetryTick], alerts: &mut Vec<AnomalyAlert>) {
    let min_stab = ticks
        .iter()
        .map(|t| t.stability_pct)
        .fold(f64::INFINITY, f64::min);
    if !min_stab.is_finite() {
        return;
    }
    if min_stab < 75.0 {
        alerts.push(AnomalyAlert {
            kind: "flaky_nondeterminism".to_string(),
            severity: "critical".to_string(),
            z_score: clamp_score(min_stab - 100.0),
            detail: format!("Minimum stability dropped to {:.1}%", min_stab),
        });
    } else if min_stab < 90.0 {
        alerts.push(AnomalyAlert {
            kind: "flaky_nondeterminism".to_string(),
            severity: "warning".to_string(),
            z_score: clamp_score(min_stab - 100.0),
            detail: format!("Minimum stability dropped to {:.1}%", min_stab),
        });
    }
}

fn detect_coverage(ticks: &[TelemetryTick], alerts: &mut Vec<AnomalyAlert>) {
    if ticks.len() < 5 {
        return;
    }
    let last = &ticks[ticks.len() - 1];
    let start = &ticks[ticks.len() - 5];
    if last.elapsed_secs >= start.elapsed_secs
        && last.elapsed_secs - start.elapsed_secs >= 120
        && last.cov_edges <= start.cov_edges
    {
        alerts.push(AnomalyAlert {
            kind: "coverage_plateau".to_string(),
            severity: "info".to_string(),
            z_score: 0.0,
            detail: format!(
                "Coverage plateau at {} edges over {} secs",
                last.cov_edges,
                last.elapsed_secs - start.elapsed_secs
            ),
        });
    }
}

fn detect_timeouts(ticks: &[TelemetryTick], alerts: &mut Vec<AnomalyAlert>) {
    let delta = ticks[ticks.len() - 1]
        .timeout_count
        .saturating_sub(ticks[0].timeout_count);
    if delta >= 10 {
        alerts.push(AnomalyAlert {
            kind: "hang_storm".to_string(),
            severity: "warning".to_string(),
            z_score: clamp_score(delta as f64),
            detail: format!("{} timeouts accumulated over run", delta),
        });
    }
}

fn compute_status(alerts: &[AnomalyAlert], sample_count: usize) -> String {
    if alerts.iter().any(|a| a.severity == "critical") {
        return "critical".to_string();
    }
    if sample_count < 3 {
        return "insufficient_data".to_string();
    }
    if alerts.iter().any(|a| a.severity == "warning") {
        return "degraded".to_string();
    }
    "nominal".to_string()
}

pub fn detect_telemetry_anomalies(ticks: &[TelemetryTick]) -> AnomalyReport {
    let capped: Vec<TelemetryTick> = ticks
        .iter()
        .take(MAX_TICKS)
        .map(sanitize_tick)
        .collect();

    let execs: Vec<f64> = capped.iter().map(|t| t.execs_per_sec).collect();
    let ewma_latest = sanitize(compute_ewma(&execs), 0.0);

    if capped.len() < 3 {
        return AnomalyReport {
            sample_count: capped.len(),
            status: "insufficient_data".to_string(),
            ewma_execs_per_sec: ewma_latest,
            rss_slope_mb_per_min: 0.0,
            alerts: Vec::new(),
        };
    }

    let slope = rss_slope(&capped);
    let mut alerts = Vec::new();

    detect_throughput(&capped, ewma_latest, &mut alerts);
    detect_memory(&capped, slope, &mut alerts);
    detect_stability(&capped, &mut alerts);
    detect_coverage(&capped, &mut alerts);
    detect_timeouts(&capped, &mut alerts);

    alerts.sort_by(|a, b| match a.severity.cmp(&b.severity) {
        Ordering::Equal => a.kind.cmp(&b.kind),
        other => other.reverse(),
    });

    let status = compute_status(&alerts, capped.len());

    AnomalyReport {
        sample_count: capped.len(),
        status,
        ewma_execs_per_sec: ewma_latest,
        rss_slope_mb_per_min: slope,
        alerts,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tick(elapsed: u64, eps: f64, cov: u64, rss: f64, stab: f64, timeout: u64) -> TelemetryTick {
        TelemetryTick {
            elapsed_secs: elapsed,
            execs_per_sec: eps,
            cov_edges: cov,
            rss_mb: rss,
            stability_pct: stab,
            timeout_count: timeout,
        }
    }

    #[test]
    fn nominal_steady_ticks() {
        let ticks: Vec<TelemetryTick> = (0..10)
            .map(|i| tick(i * 30, 1000.0 + (i % 2) as f64, 100 + i, 50.0 + i as f64 * 0.1, 100.0, 0))
            .collect();
        let report = detect_telemetry_anomalies(&ticks);
        assert_eq!(report.status, "nominal");
        assert!(report.alerts.is_empty());
        assert_eq!(report.sample_count, 10);
        assert!(report.ewma_execs_per_sec.is_finite());
    }

    #[test]
    fn throughput_cliff_detected() {
        let mut ticks: Vec<TelemetryTick> = (0..6)
            .map(|i| tick(i * 10, 1000.0, 100, 50.0, 100.0, 0))
            .collect();
        for i in 6..14 {
            ticks.push(tick(i * 10, 300.0, 100, 50.0, 100.0, 0));
        }
        let report = detect_telemetry_anomalies(&ticks);
        let cliff = report
            .alerts
            .iter()
            .find(|a| a.kind == "throughput_cliff")
            .expect("throughput cliff alert expected");
        assert!(cliff.z_score <= -2.0);
        assert!(report.status == "critical" || report.status == "degraded");
    }

    #[test]
    fn rss_leak_ramp_detected() {
        let ticks: Vec<TelemetryTick> = (0..15)
            .map(|i| tick(i * 60, 1000.0, 100 + i, 50.0 + i as f64 * 80.0, 100.0, 0))
            .collect();
        let report = detect_telemetry_anomalies(&ticks);
        assert!(report.rss_slope_mb_per_min > 16.0);
        let leak = report
            .alerts
            .iter()
            .find(|a| a.kind == "memory_leak_ramp")
            .expect("memory leak alert expected");
        assert_eq!(leak.severity, "critical");
        assert_eq!(report.status, "critical");
    }

    #[test]
    fn flaky_stability_and_hang_storm() {
        let ticks: Vec<TelemetryTick> = (0..12)
            .map(|i| {
                let stab = if i == 5 { 70.0 } else { 100.0 };
                tick(i * 30, 1000.0, 100 + i, 50.0, stab, i * 2)
            })
            .collect();
        let report = detect_telemetry_anomalies(&ticks);
        let flaky = report
            .alerts
            .iter()
            .find(|a| a.kind == "flaky_nondeterminism")
            .expect("flaky alert expected");
        assert_eq!(flaky.severity, "critical");
        let hang = report
            .alerts
            .iter()
            .find(|a| a.kind == "hang_storm")
            .expect("hang storm alert expected");
        assert_eq!(hang.severity, "warning");
        assert_eq!(report.status, "critical");
    }

    #[test]
    fn empty_and_nan_inf_safety() {
        let empty: Vec<TelemetryTick> = Vec::new();
        let report = detect_telemetry_anomalies(&empty);
        assert_eq!(report.status, "insufficient_data");
        assert_eq!(report.sample_count, 0);
        assert!(report.ewma_execs_per_sec.is_finite());
        assert_eq!(report.rss_slope_mb_per_min, 0.0);

        let dirty = vec![
            tick(0, f64::NAN, 1, f64::INFINITY, f64::NAN, 0),
            tick(10, f64::INFINITY, 2, f64::NEG_INFINITY, f64::INFINITY, 1),
            tick(20, 100.0, 3, 50.0, 100.0, 2),
            tick(30, 100.0, 4, 50.0, 100.0, 3),
        ];
        let report = detect_telemetry_anomalies(&dirty);
        assert!(report.ewma_execs_per_sec.is_finite());
        assert!(report.rss_slope_mb_per_min.is_finite());
        assert_eq!(report.sample_count, 4);
        for alert in &report.alerts {
            assert!(alert.z_score.is_finite());
        }
    }
}