//! Rolling linear-regression RSS leak-slope oracle (Wave C M502, RBZZER).
//!
//! Fits an OLS line to `(timestamp_sec, rss_mb)` samples to detect runaway
//! memory growth in long-running fuzzing targets. Pure `std`, no `unsafe`.

#![forbid(unsafe_code)]

use std::collections::VecDeque;

use serde::{Deserialize, Serialize};

/// A single RSS observation from a monitored process.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct RssSample {
    /// Wall-clock timestamp in seconds.
    pub timestamp_sec: f64,
    /// Resident set size in megabytes.
    pub rss_mb: f64,
    /// Cumulative executions reported by the target.
    pub execs: u64,
}

/// Outcome of a leak-slope estimation pass.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RssLeakReport {
    /// Whether the window is judged to be leaking.
    pub leaking: bool,
    /// OLS slope of RSS over wall-clock time (MB/sec).
    pub slope_mb_per_sec: f64,
    /// OLS slope of RSS over executions (MB per 1k execs).
    pub slope_mb_per_1k_execs: f64,
    /// Coefficient of determination of the time-based fit.
    pub r_squared: f64,
    /// Number of finite samples used in the fit.
    pub sample_count: usize,
    /// Absolute RSS change across the window (MB).
    pub delta_mb: f64,
    /// Human-readable explanation of the verdict.
    pub reason: String,
}

/// Default minimum `r_squared` used by [`RollingRssLeakMonitor`].
const MONITOR_MIN_R_SQUARED: f64 = 0.7;

/// Ordinary least squares: returns `(slope, intercept, r_squared)`.
///
/// Degenerate inputs yield a zero slope; a perfectly flat `y` with zero
/// residual is treated as a perfect fit (`r_squared = 1.0`).
fn ols_fit(xs: &[f64], ys: &[f64]) -> (f64, f64, f64) {
    let n = xs.len();
    if n == 0 || n != ys.len() {
        return (0.0, 0.0, 0.0);
    }
    let mean_x = xs.iter().sum::<f64>() / n as f64;
    let mean_y = ys.iter().sum::<f64>() / n as f64;

    let mut sxx = 0.0;
    let mut sxy = 0.0;
    for (&x, &y) in xs.iter().zip(ys.iter()) {
        let dx = x - mean_x;
        sxx += dx * dx;
        sxy += dx * (y - mean_y);
    }
    let (slope, intercept) = if sxx > 0.0 {
        let s = sxy / sxx;
        (s, mean_y - s * mean_x)
    } else {
        (0.0, mean_y)
    };

    let mut ss_tot = 0.0;
    let mut ss_res = 0.0;
    for (&x, &y) in xs.iter().zip(ys.iter()) {
        let residual = y - (slope * x + intercept);
        ss_res += residual * residual;
        let dy = y - mean_y;
        ss_tot += dy * dy;
    }
    let r_squared = if ss_tot > 0.0 {
        (1.0 - ss_res / ss_tot).clamp(0.0, 1.0)
    } else {
        // Constant y: perfect fit iff residuals are zero.
        if ss_res <= f64::EPSILON { 1.0 } else { 0.0 }
    };
    (slope, intercept, r_squared)
}

/// Estimate the RSS leak slope over `samples` using OLS regression.
///
/// Non-finite samples (`NaN`/`inf` timestamps or RSS values) are ignored.
/// `leaking` is `true` only when all of the following hold:
/// `valid_count >= min_samples`, `slope >= slope_threshold_mb_per_sec`,
/// `delta_mb >= min_delta_mb`, and `r_squared >= min_r_squared`.
pub fn estimate_rss_leak_slope(
    samples: &[RssSample],
    min_samples: usize,
    slope_threshold_mb_per_sec: f64,
    min_delta_mb: f64,
    min_r_squared: f64,
) -> RssLeakReport {
    let valid: Vec<RssSample> = samples
        .iter()
        .copied()
        .filter(|s| s.timestamp_sec.is_finite() && s.rss_mb.is_finite())
        .collect();

    if valid.len() < min_samples {
        return RssLeakReport {
            leaking: false,
            slope_mb_per_sec: 0.0,
            slope_mb_per_1k_execs: 0.0,
            r_squared: 0.0,
            sample_count: valid.len(),
            delta_mb: 0.0,
            reason: format!(
                "insufficient samples: {} valid < {} required",
                valid.len(),
                min_samples
            ),
        };
    }

    let time_x: Vec<f64> = valid.iter().map(|s| s.timestamp_sec).collect();
    let rss_y: Vec<f64> = valid.iter().map(|s| s.rss_mb).collect();
    let execs_x: Vec<f64> = valid.iter().map(|s| s.execs as f64 / 1000.0).collect();

    let (slope_sec, _, r_squared) = ols_fit(&time_x, &rss_y);
    let (slope_execs, _, _) = ols_fit(&execs_x, &rss_y);
    let delta_mb = rss_y[rss_y.len() - 1] - rss_y[0];

    let leaking = slope_sec >= slope_threshold_mb_per_sec
        && delta_mb >= min_delta_mb
        && r_squared >= min_r_squared;

    let reason = if leaking {
        format!(
            "leak detected: slope {slope_sec:.4} MB/s >= {slope_threshold_mb_per_sec}, \
             delta {delta_mb:.2} MB >= {min_delta_mb}, r^2 {r_squared:.4} >= {min_r_squared}"
        )
    } else {
        format!(
            "no leak: slope {slope_sec:.4} MB/s, delta {delta_mb:.2} MB, \
             r^2 {r_squared:.4} (thresholds {slope_threshold_mb_per_sec} MB/s, \
             {min_delta_mb} MB, {min_r_squared})"
        )
    };

    RssLeakReport {
        leaking,
        slope_mb_per_sec: slope_sec,
        slope_mb_per_1k_execs: slope_execs,
        r_squared,
        sample_count: valid.len(),
        delta_mb,
        reason,
    }
}

/// Rolling-window RSS leak monitor.
///
/// Retains at most `window_size` samples; each [`RollingRssLeakMonitor::record`]
/// evicts the oldest sample beyond the window and re-estimates the leak slope.
pub struct RollingRssLeakMonitor {
    window: VecDeque<RssSample>,
    window_size: usize,
    slope_threshold_mb_per_sec: f64,
    min_delta_mb: f64,
    min_samples: usize,
}

impl RollingRssLeakMonitor {
    /// Create a new monitor with the given configuration.
    pub fn new(
        window_size: usize,
        slope_threshold_mb_per_sec: f64,
        min_delta_mb: f64,
        min_samples: usize,
    ) -> Self {
        let capacity = window_size.max(1);
        Self {
            window: VecDeque::with_capacity(capacity + 1),
            window_size: capacity,
            slope_threshold_mb_per_sec,
            min_delta_mb,
            min_samples: min_samples.max(2),
        }
    }

    /// Record a sample and return the leak report for the current window.
    pub fn record(&mut self, sample: RssSample) -> RssLeakReport {
        self.window.push_back(sample);
        while self.window.len() > self.window_size {
            self.window.pop_front();
        }
        estimate_rss_leak_slope(
            self.window.make_contiguous(),
            self.min_samples,
            self.slope_threshold_mb_per_sec,
            self.min_delta_mb,
            MONITOR_MIN_R_SQUARED,
        )
    }

    /// Clear all retained samples.
    pub fn reset(&mut self) {
        self.window.clear();
    }

    /// Number of samples currently in the window.
    pub fn len(&self) -> usize {
        self.window.len()
    }

    /// Whether the window is empty.
    pub fn is_empty(&self) -> bool {
        self.window.is_empty()
    }
}

impl Default for RollingRssLeakMonitor {
    fn default() -> Self {
        Self::new(30, 0.5, 16.0, 6)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(t: f64, rss_mb: f64, execs: u64) -> RssSample {
        RssSample {
            timestamp_sec: t,
            rss_mb,
            execs,
        }
    }

    #[test]
    fn flat_rss_reports_no_leak() {
        let samples: Vec<RssSample> = (0..10)
            .map(|i| sample(i as f64, 100.0, i * 1000))
            .collect();
        let report = estimate_rss_leak_slope(&samples, 6, 0.5, 16.0, 0.7);
        assert!(!report.leaking);
        assert!(report.slope_mb_per_sec.abs() < 1e-9);
        assert!((report.r_squared - 1.0).abs() < 1e-9);
        assert!(report.delta_mb.abs() < 1e-9);
        assert_eq!(report.sample_count, 10);
    }

    #[test]
    fn linear_growth_reports_leak_with_high_r_squared() {
        // 2 MB/sec growth over 10 seconds -> slope 2.0, delta 18 MB.
        let samples: Vec<RssSample> = (0..10)
            .map(|i| sample(i as f64, 100.0 + 2.0 * i as f64, i as u64 * 500))
            .collect();
        let report = estimate_rss_leak_slope(&samples, 6, 0.5, 16.0, 0.9);
        assert!(report.leaking);
        assert!((report.slope_mb_per_sec - 2.0).abs() < 1e-9);
        assert!(report.r_squared > 0.999);
        assert!((report.delta_mb - 18.0).abs() < 1e-9);
        // Execs advance 500 per second -> 0.5k execs/sec * 2 MB/s = 4 MB/1k execs.
        assert!((report.slope_mb_per_1k_execs - 4.0).abs() < 1e-9);
    }

    #[test]
    fn insufficient_samples_report_no_leak() {
        let samples: Vec<RssSample> = (0..3)
            .map(|i| sample(i as f64, 100.0 + 5.0 * i as f64, i as u64 * 1000))
            .collect();
        let report = estimate_rss_leak_slope(&samples, 6, 0.5, 16.0, 0.7);
        assert!(!report.leaking);
        assert_eq!(report.sample_count, 3);
        assert!(report.reason.contains("insufficient"));
    }

    #[test]
    fn non_finite_samples_are_ignored_cleanly() {
        let mut samples: Vec<RssSample> = (0..10)
            .map(|i| sample(i as f64, 100.0 + 3.0 * i as f64, i as u64 * 1000))
            .collect();
        samples[2].rss_mb = f64::NAN;
        samples[4].timestamp_sec = f64::INFINITY;
        samples[6].rss_mb = f64::NEG_INFINITY;
        let report = estimate_rss_leak_slope(&samples, 6, 0.5, 16.0, 0.7);
        assert_eq!(report.sample_count, 7);
        assert!(report.leaking);
        assert!(report.slope_mb_per_sec.is_finite());
        assert!(report.r_squared.is_finite());
    }

    #[test]
    fn monitor_evicts_beyond_window_and_resets() {
        let mut monitor = RollingRssLeakMonitor::new(3, 0.5, 16.0, 2);
        for i in 0..5 {
            let report = monitor.record(sample(i as f64, 100.0 + 10.0 * i as f64, i as u64));
            let _ = report;
        }
        assert_eq!(monitor.len(), 3);
        assert!(!monitor.is_empty());

        // Window holds samples t=2,3,4 -> slope 10 MB/s, delta 20 MB -> leaking.
        let report = monitor.record(sample(5.0, 150.0, 5));
        assert_eq!(monitor.len(), 3);
        assert!(report.leaking);
        assert_eq!(report.sample_count, 3);

        monitor.reset();
        assert!(monitor.is_empty());
        assert_eq!(monitor.len(), 0);

        // After reset, a too-small window must not leak.
        let report = monitor.record(sample(0.0, 100.0, 0));
        assert!(!report.leaking);
        assert!(report.reason.contains("insufficient"));
    }

    #[test]
    fn default_monitor_matches_spec() {
        let monitor = RollingRssLeakMonitor::default();
        assert_eq!(monitor.len(), 0);
        assert!(monitor.is_empty());
    }
}