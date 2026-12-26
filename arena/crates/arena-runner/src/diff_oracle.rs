#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DivergenceKind {
    OutputMismatch,
    ExitCodeFlip,
    TimingRegression,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RunObservation {
    pub label: String,
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub duration_us: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DiffVerdict {
    pub divergent: bool,
    pub kinds: Vec<DivergenceKind>,
    pub slowdown_ratio: f64,
    pub summary: String,
}

/// Compare a baseline run against a candidate run and produce a deterministic verdict.
pub fn compare_runs(
    baseline: &RunObservation,
    candidate: &RunObservation,
    slowdown_threshold: f64,
) -> DiffVerdict {
    let thr = if slowdown_threshold.is_finite() && slowdown_threshold > 1.0 {
        slowdown_threshold
    } else {
        10.0
    };

    let mut kinds: Vec<DivergenceKind> = Vec::new();

    if baseline.exit_code != candidate.exit_code {
        kinds.push(DivergenceKind::ExitCodeFlip);
    }

    if baseline.stdout != candidate.stdout {
        kinds.push(DivergenceKind::OutputMismatch);
    }

    let base_us = baseline.duration_us.max(1) as f64;
    let cand_us = candidate.duration_us as f64;
    let ratio = cand_us / base_us;

    if candidate.duration_us >= 1000 && ratio >= thr {
        kinds.push(DivergenceKind::TimingRegression);
    }

    let divergent = !kinds.is_empty();

    let summary = if divergent {
        let mut parts: Vec<String> = Vec::new();
        for kind in &kinds {
            match kind {
                DivergenceKind::ExitCodeFlip => {
                    parts.push(format!(
                        "exit_code {} -> {}",
                        baseline.exit_code, candidate.exit_code
                    ));
                }
                DivergenceKind::OutputMismatch => {
                    parts.push(format!("stdout differs ({} vs {} bytes)", baseline.stdout.len(), candidate.stdout.len()));
                }
                DivergenceKind::TimingRegression => {
                    parts.push(format!("timing regression {:.2}x", ratio));
                }
            }
        }
        format!(
            "DIVERGENT [{}] vs [{}]: {}",
            baseline.label,
            candidate.label,
            parts.join("; ")
        )
    } else {
        format!(
            "OK [{}] vs [{}]: {:.2}x",
            baseline.label, candidate.label, ratio
        )
    };

    DiffVerdict {
        divergent,
        kinds,
        slowdown_ratio: ratio,
        summary,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn obs(label: &str, code: i32, stdout: &str, duration_us: u64) -> RunObservation {
        RunObservation {
            label: label.to_string(),
            exit_code: code,
            stdout: stdout.to_string(),
            stderr: String::new(),
            duration_us,
        }
    }

    #[test]
    fn identical_runs_non_divergent() {
        let a = obs("base", 0, "hello", 5000);
        let b = obs("cand", 0, "hello", 5000);
        let v = compare_runs(&a, &b, 10.0);
        assert!(!v.divergent);
        assert!(v.kinds.is_empty());
        assert_eq!(v.slowdown_ratio, 1.0);
    }

    #[test]
    fn exit_code_flip_detected() {
        let a = obs("base", 0, "ok", 2000);
        let b = obs("cand", 1, "ok", 2000);
        let v = compare_runs(&a, &b, 10.0);
        assert!(v.divergent);
        assert!(v.kinds.contains(&DivergenceKind::ExitCodeFlip));
        assert!(!v.kinds.contains(&DivergenceKind::OutputMismatch));
    }

    #[test]
    fn stdout_mismatch_detected() {
        let a = obs("base", 0, "abc", 2000);
        let b = obs("cand", 0, "xyz", 2000);
        let v = compare_runs(&a, &b, 10.0);
        assert!(v.divergent);
        assert!(v.kinds.contains(&DivergenceKind::OutputMismatch));
        assert!(!v.kinds.contains(&DivergenceKind::ExitCodeFlip));
    }

    #[test]
    fn slowdown_triggers_timing_regression() {
        let a = obs("base", 0, "ok", 1000);
        let b = obs("cand", 0, "ok", 20_000);
        let v = compare_runs(&a, &b, 10.0);
        assert!(v.divergent);
        assert!(v.kinds.contains(&DivergenceKind::TimingRegression));
        assert!((v.slowdown_ratio - 20.0).abs() < 1e-9);
    }

    #[test]
    fn sub_ms_jitter_and_zero_baseline_safe() {
        // Sub-millisecond jitter must not trigger a timing regression.
        let a = obs("base", 0, "ok", 200);
        let b = obs("cand", 0, "ok", 900);
        let v = compare_runs(&a, &b, 2.0);
        assert!(!v.divergent);
        assert!(v.slowdown_ratio.is_finite());
        assert!(!v.kinds.contains(&DivergenceKind::TimingRegression));

        // Zero-duration baseline must not produce NaN or Inf.
        let zero = obs("base", 0, "ok", 0);
        let cand = obs("cand", 0, "ok", 5000);
        let v2 = compare_runs(&zero, &cand, 10.0);
        assert!(v2.slowdown_ratio.is_finite());
        assert!(!v2.slowdown_ratio.is_nan());
        assert!(v2.kinds.contains(&DivergenceKind::TimingRegression));

        // Non-finite / invalid threshold must sanitize to default without NaN.
        let v3 = compare_runs(&zero, &cand, f64::NAN);
        assert!(v3.slowdown_ratio.is_finite());
        let v4 = compare_runs(&zero, &cand, 1.0);
        assert!(!v4.slowdown_ratio.is_nan());
    }
}