#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BottleneckKind {
    CpuBound,
    MemoryBandwidth,
    IoStalled,
    SanitizerOverhead,
    Balanced,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LaneProfileSample {
    pub lane_id: String,
    pub engine: String,
    #[serde(default)]
    pub sanitizer: String,
    pub execs_per_sec: f64,
    pub cpu_pct: f64,
    pub rss_mb: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LaneLatencyStat {
    pub lane_id: String,
    pub engine: String,
    pub execs_per_sec: f64,
    pub mean_latency_us: f64,
    pub efficiency_ratio: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ThroughputProfileReport {
    pub lane_count: usize,
    pub aggregate_execs_per_sec: f64,
    pub mean_latency_us: f64,
    pub sanitizer_overhead_ratio: f64,
    pub cpu_saturation_pct: f64,
    pub bottleneck: BottleneckKind,
    pub lanes: Vec<LaneLatencyStat>,
    pub recommendation: String,
}

fn sanitize(value: f64) -> f64 {
    if value.is_finite() && value >= 0.0 {
        value
    } else {
        0.0
    }
}

fn is_unsanitized(sanitizer: &str) -> bool {
    let lowered = sanitizer.trim().to_ascii_lowercase();
    lowered.is_empty() || lowered == "none"
}

pub fn profile_throughput(samples: &[LaneProfileSample]) -> ThroughputProfileReport {
    if samples.is_empty() {
        return ThroughputProfileReport {
            lane_count: 0,
            aggregate_execs_per_sec: 0.0,
            mean_latency_us: 0.0,
            sanitizer_overhead_ratio: 1.0,
            cpu_saturation_pct: 0.0,
            bottleneck: BottleneckKind::Balanced,
            lanes: Vec::new(),
            recommendation: "No lane samples available; collect telemetry before profiling.".to_string(),
        };
    }

    let count = samples.len() as f64;
    let mut aggregate_execs = 0.0_f64;
    let mut cpu_sum = 0.0_f64;
    let mut rss_sum = 0.0_f64;
    let mut unsanitized_sum = 0.0_f64;
    let mut unsanitized_count = 0usize;
    let mut sanitized_sum = 0.0_f64;
    let mut sanitized_count = 0usize;
    let mut lanes = Vec::with_capacity(samples.len());

    for sample in samples {
        let execs = sanitize(sample.execs_per_sec);
        let cpu = sanitize(sample.cpu_pct).min(100.0);
        let rss = sanitize(sample.rss_mb);

        aggregate_execs += execs;
        cpu_sum += cpu;
        rss_sum += rss;

        if is_unsanitized(&sample.sanitizer) {
            unsanitized_sum += execs;
            unsanitized_count += 1;
        } else {
            sanitized_sum += execs;
            sanitized_count += 1;
        }

        lanes.push(LaneLatencyStat {
            lane_id: sample.lane_id.clone(),
            engine: sample.engine.clone(),
            execs_per_sec: execs,
            mean_latency_us: if execs > 0.0 {
                1_000_000.0 / execs
            } else {
                0.0
            },
            efficiency_ratio: if execs > 0.0 {
                cpu / execs
            } else {
                0.0
            },
        });
    }

    lanes.sort_by(|a, b| {
        b.execs_per_sec
            .partial_cmp(&a.execs_per_sec)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.lane_id.cmp(&b.lane_id))
    });

    let mean_latency_us = if aggregate_execs > 0.0 {
        1_000_000.0 / aggregate_execs
    } else {
        0.0
    };
    let cpu_saturation_pct = (cpu_sum / count).clamp(0.0, 100.0);
    let mean_rss_mb = rss_sum / count;

    let sanitizer_overhead_ratio = if unsanitized_count > 0 && sanitized_count > 0 {
        let unsanitized_mean = unsanitized_sum / unsanitized_count as f64;
        let sanitized_mean = sanitized_sum / sanitized_count as f64;
        if sanitized_mean > 0.0 {
            unsanitized_mean / sanitized_mean
        } else {
            1.0
        }
    } else {
        1.0
    };

    let bottleneck = if sanitizer_overhead_ratio >= 2.2 {
        BottleneckKind::SanitizerOverhead
    } else if mean_rss_mb >= 2048.0 && cpu_saturation_pct < 65.0 {
        BottleneckKind::MemoryBandwidth
    } else if cpu_saturation_pct < 40.0 && aggregate_execs > 0.0 {
        BottleneckKind::IoStalled
    } else if cpu_saturation_pct >= 88.0 {
        BottleneckKind::CpuBound
    } else {
        BottleneckKind::Balanced
    };

    let recommendation = match bottleneck {
        BottleneckKind::SanitizerOverhead => {
            "Run sanitizer-free lanes for throughput baselines and isolate sanitizer runs for validation.".to_string()
        }
        BottleneckKind::CpuBound => {
            "CPU saturation is high; scale lane concurrency or optimize hot paths.".to_string()
        }
        BottleneckKind::MemoryBandwidth => {
            "High RSS with low CPU indicates memory pressure; reduce footprint or shard lanes.".to_string()
        }
        BottleneckKind::IoStalled => {
            "Low CPU with active execs indicates I/O stalls; move corpora to faster storage or batch I/O.".to_string()
        }
        BottleneckKind::Balanced => {
            "Lane throughput is balanced; continue monitoring for drift.".to_string()
        }
    };

    ThroughputProfileReport {
        lane_count: samples.len(),
        aggregate_execs_per_sec: aggregate_execs,
        mean_latency_us,
        sanitizer_overhead_ratio,
        cpu_saturation_pct,
        bottleneck,
        lanes,
        recommendation,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(
        lane_id: &str,
        engine: &str,
        sanitizer: &str,
        execs: f64,
        cpu: f64,
        rss: f64,
    ) -> LaneProfileSample {
        LaneProfileSample {
            lane_id: lane_id.to_string(),
            engine: engine.to_string(),
            sanitizer: sanitizer.to_string(),
            execs_per_sec: execs,
            cpu_pct: cpu,
            rss_mb: rss,
        }
    }

    #[test]
    fn diagnoses_sanitizer_overhead() {
        let samples = vec![
            sample("a", "libfuzzer", "", 1000.0, 80.0, 100.0),
            sample("b", "libfuzzer", "none", 1200.0, 80.0, 120.0),
            sample("c", "libfuzzer", "asan", 400.0, 70.0, 300.0),
            sample("d", "libfuzzer", "ubsan", 300.0, 70.0, 280.0),
        ];
        let report = profile_throughput(&samples);
        assert_eq!(report.bottleneck, BottleneckKind::SanitizerOverhead);
        assert!(report.sanitizer_overhead_ratio >= 2.2);
        assert_eq!(report.lane_count, 4);
        assert!((report.aggregate_execs_per_sec - 2900.0).abs() < 1e-9);
    }

    #[test]
    fn diagnoses_cpu_io_and_memory() {
        let cpu_bound = vec![sample("a", "e", "", 500.0, 95.0, 200.0)];
        assert_eq!(
            profile_throughput(&cpu_bound).bottleneck,
            BottleneckKind::CpuBound
        );

        let io_stalled = vec![sample("a", "e", "", 100.0, 20.0, 200.0)];
        assert_eq!(
            profile_throughput(&io_stalled).bottleneck,
            BottleneckKind::IoStalled
        );

        let memory = vec![sample("a", "e", "", 500.0, 50.0, 4096.0)];
        assert_eq!(
            profile_throughput(&memory).bottleneck,
            BottleneckKind::MemoryBandwidth
        );
    }

    #[test]
    fn diagnoses_balanced() {
        let samples = vec![
            sample("b", "e", "", 400.0, 60.0, 512.0),
            sample("a", "e", "none", 600.0, 60.0, 512.0),
        ];
        let report = profile_throughput(&samples);
        assert_eq!(report.bottleneck, BottleneckKind::Balanced);
        assert_eq!(report.sanitizer_overhead_ratio, 1.0);
        // sorted descending by execs_per_sec
        assert_eq!(report.lanes[0].lane_id, "a");
        assert_eq!(report.lanes[1].lane_id, "b");
    }

    #[test]
    fn handles_empty_input_safely() {
        let report = profile_throughput(&[]);
        assert_eq!(report.lane_count, 0);
        assert_eq!(report.aggregate_execs_per_sec, 0.0);
        assert_eq!(report.mean_latency_us, 0.0);
        assert_eq!(report.sanitizer_overhead_ratio, 1.0);
        assert_eq!(report.cpu_saturation_pct, 0.0);
        assert_eq!(report.bottleneck, BottleneckKind::Balanced);
        assert!(report.lanes.is_empty());
    }

    #[test]
    fn sanitizes_nan_and_inf() {
        let samples = vec![sample(
            "a",
            "e",
            "asan",
            f64::NAN,
            150.0,
            f64::INFINITY,
        )];
        let report = profile_throughput(&samples);
        assert_eq!(report.aggregate_execs_per_sec, 0.0);
        assert_eq!(report.cpu_saturation_pct, 100.0);
        assert_eq!(report.lanes[0].execs_per_sec, 0.0);
        assert_eq!(report.lanes[0].mean_latency_us, 0.0);
        assert!(report.mean_latency_us.is_finite());
        assert!(report.sanitizer_overhead_ratio.is_finite());

        let samples = vec![sample("a", "e", "asan", -5.0, f64::NEG_INFINITY, -1.0)];
        let report = profile_throughput(&samples);
        assert_eq!(report.aggregate_execs_per_sec, 0.0);
        assert_eq!(report.cpu_saturation_pct, 0.0);
        assert_eq!(report.lanes[0].execs_per_sec, 0.0);
    }
}