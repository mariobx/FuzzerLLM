#![forbid(unsafe_code)]

use std::collections::{BTreeMap, VecDeque};

use crate::protocol::{
    AggregateTelemetry, AnomalyFlag, AnomalyKind, CampaignState, WorkerState, WorkerTelemetry,
};

/// A fixed-capacity ring buffer backed by a `VecDeque`.
///
/// When the buffer is at capacity, pushing a new item evicts the oldest item.
#[derive(Debug, Clone)]
pub struct RingBuffer<T> {
    items: VecDeque<T>,
    capacity: usize,
}

impl<T> RingBuffer<T> {
    /// Create a new ring buffer with the given capacity.
    ///
    /// The capacity is clamped to a minimum of `1`.
    pub fn new(capacity: usize) -> Self {
        let capacity = capacity.max(1);
        RingBuffer {
            items: VecDeque::with_capacity(capacity),
            capacity,
        }
    }

    /// Push an item, evicting the oldest item if the buffer is at capacity.
    pub fn push(&mut self, item: T) {
        if self.items.len() == self.capacity {
            self.items.pop_front();
        }
        self.items.push_back(item);
    }

    /// The number of items currently in the buffer.
    pub fn len(&self) -> usize {
        self.items.len()
    }

    /// Whether the buffer is empty.
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// The configured capacity of the buffer.
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// The most recently pushed item, if any.
    pub fn last(&self) -> Option<&T> {
        self.items.back()
    }

    /// Iterate over the items in insertion order (oldest first).
    pub fn iter(&self) -> std::collections::vec_deque::Iter<'_, T> {
        self.items.iter()
    }

    /// Convert the buffer contents into a `Vec`, preserving insertion order.
    pub fn to_vec(&self) -> Vec<T>
    where
        T: Clone,
    {
        self.items.iter().cloned().collect()
    }

    /// Remove all items from the buffer.
    pub fn clear(&mut self) {
        self.items.clear();
    }
}

/// Configuration for the [`TelemetryAggregator`].
#[derive(Debug, Clone)]
pub struct AggregatorConfig {
    /// EMA smoothing factor for `execs_per_sec` in `[0.0, 1.0]`.
    pub ema_alpha: f64,
    /// Seconds of no coverage gain before a plateau is declared.
    pub plateau_threshold_secs: u64,
    /// Number of timeouts within a 30s window that triggers a spike.
    pub timeout_spike_delta: u64,
    /// Stability below this percentage triggers a `LowStability` anomaly.
    pub low_stability_threshold: f64,
    /// Number of crash transitions within 60s that triggers a crash loop.
    pub crash_loop_threshold: usize,
    /// Maximum number of aggregate snapshots retained in the ring buffer.
    pub history_capacity: usize,
}

impl Default for AggregatorConfig {
    fn default() -> Self {
        AggregatorConfig {
            ema_alpha: 0.25,
            plateau_threshold_secs: 60,
            timeout_spike_delta: 5,
            low_stability_threshold: 85.0,
            crash_loop_threshold: 3,
            history_capacity: 1800,
        }
    }
}

/// Per-worker aggregation state.
#[derive(Debug, Clone)]
struct WorkerStateAgg {
    latest: WorkerTelemetry,
    ema_execs_per_sec: Option<f64>,
    prev_oom_count: Option<u64>,
    prev_timeout_count: u64,
    timeout_timestamps: VecDeque<i64>,
    leak_seen: bool,
    crash_transition_times: VecDeque<i64>,
    anomalies: Vec<AnomalyFlag>,
}

/// Aggregates per-worker telemetry into campaign-wide aggregates and anomalies.
#[derive(Debug, Clone)]
pub struct TelemetryAggregator {
    config: AggregatorConfig,
    workers: BTreeMap<String, WorkerStateAgg>,
    peak_cov_edges: u64,
    last_cov_gain_ms: Option<i64>,
    total_execs: u64,
    unique_crashes: u64,
    history: RingBuffer<AggregateTelemetry>,
}

impl TelemetryAggregator {
    /// Create a new aggregator with the given configuration.
    pub fn new(config: AggregatorConfig) -> Self {
        let history_capacity = config.history_capacity.max(1);
        TelemetryAggregator {
            config,
            workers: BTreeMap::new(),
            peak_cov_edges: 0,
            last_cov_gain_ms: None,
            total_execs: 0,
            unique_crashes: 0,
            history: RingBuffer::new(history_capacity),
        }
    }

    /// Create a new aggregator with default configuration.
    pub fn with_defaults() -> Self {
        TelemetryAggregator::new(AggregatorConfig::default())
    }

    /// Ingest a single worker telemetry sample.
    pub fn ingest_worker(&mut self, sample: WorkerTelemetry, now_ms: i64) {
        let worker_id = sample.worker_id.clone();
        let alpha = self.config.ema_alpha;

        {
            let agg = self.workers.entry(worker_id.clone()).or_insert_with(|| WorkerStateAgg {
                latest: sample.clone(),
                ema_execs_per_sec: None,
                prev_oom_count: None,
                prev_timeout_count: 0,
                timeout_timestamps: VecDeque::new(),
                leak_seen: false,
                crash_transition_times: VecDeque::new(),
                anomalies: Vec::new(),
            });

            // EMA smoothing of execs_per_sec.
            match agg.ema_execs_per_sec {
                Some(prev) => {
                    agg.ema_execs_per_sec =
                        Some(alpha * sample.execs_per_sec + (1.0 - alpha) * prev);
                }
                None => {
                    agg.ema_execs_per_sec = Some(sample.execs_per_sec);
                }
            }

            // OOM spike detection.
            if let Some(prev_oom) = agg.prev_oom_count {
                if sample.oom_count > prev_oom {
                    agg.anomalies.push(AnomalyFlag {
                        kind: AnomalyKind::OomSpike,
                        severity: "warning".into(),
                        worker_id: Some(worker_id.clone()),
                        message: format!(
                            "oom_count increased {} -> {}",
                            prev_oom, sample.oom_count
                        ),
                        ts_ms: now_ms,
                    });
                }
            }
            agg.prev_oom_count = Some(sample.oom_count);

            // Timeout spike detection within a 30s sliding window.
            // Only push a timestamp when timeout_count actually increased.
            if sample.timeout_count > agg.prev_timeout_count {
                agg.timeout_timestamps.push_back(now_ms);
            }
            agg.prev_timeout_count = sample.timeout_count;

            while let Some(&front) = agg.timeout_timestamps.front() {
                if now_ms - front >= 30_000 {
                    agg.timeout_timestamps.pop_front();
                } else {
                    break;
                }
            }
            if agg.timeout_timestamps.len() as u64 >= self.config.timeout_spike_delta {
                agg.anomalies.push(AnomalyFlag {
                    kind: AnomalyKind::TimeoutSpike,
                    severity: "warning".into(),
                    worker_id: Some(worker_id.clone()),
                    message: format!(
                        "{} timeouts within 30s window",
                        agg.timeout_timestamps.len()
                    ),
                    ts_ms: now_ms,
                });
            }

            // Leak detection.
            if sample.leak_count > 0 && !agg.leak_seen {
                agg.leak_seen = true;
                agg.anomalies.push(AnomalyFlag {
                    kind: AnomalyKind::LeakDetected,
                    severity: "warning".into(),
                    worker_id: Some(worker_id.clone()),
                    message: format!("leak_count = {}", sample.leak_count),
                    ts_ms: now_ms,
                });
            }

            // Low stability detection.
            if sample.stability_pct > 0.0
                && sample.stability_pct < self.config.low_stability_threshold
            {
                agg.anomalies.push(AnomalyFlag {
                    kind: AnomalyKind::LowStability,
                    severity: "warning".into(),
                    worker_id: Some(worker_id.clone()),
                    message: format!("stability_pct = {}", sample.stability_pct),
                    ts_ms: now_ms,
                });
            }

            // Crash loop detection: transitions into WorkerState::Error within 60s.
            if sample.state == WorkerState::Error {
                agg.crash_transition_times.push_back(now_ms);
                while let Some(&front) = agg.crash_transition_times.front() {
                    if now_ms - front >= 60_000 {
                        agg.crash_transition_times.pop_front();
                    } else {
                        break;
                    }
                }
                if agg.crash_transition_times.len() >= self.config.crash_loop_threshold {
                    agg.anomalies.push(AnomalyFlag {
                        kind: AnomalyKind::WorkerCrashLoop,
                        severity: "error".into(),
                        worker_id: Some(worker_id.clone()),
                        message: format!(
                            "{} crash transitions within 60s",
                            agg.crash_transition_times.len()
                        ),
                        ts_ms: now_ms,
                    });
                }
            }

            // Cap anomalies to at most 64 most-recent entries.
            if agg.anomalies.len() > 64 {
                let excess = agg.anomalies.len() - 64;
                agg.anomalies.drain(..excess);
            }

            agg.latest = sample;
        }

        // Track monotonic global peak cov_edges (per-target max summed across targets).
        let target_cov = self.target_cov_edges();
        if target_cov > self.peak_cov_edges {
            self.peak_cov_edges = target_cov;
            self.last_cov_gain_ms = Some(now_ms);
        }
    }

    /// Remove a worker from aggregation.
    pub fn remove_worker(&mut self, worker_id: &str) {
        self.workers.remove(worker_id);
    }

    /// Set the unique crash count.
    pub fn set_unique_crashes(&mut self, count: u64) {
        self.unique_crashes = count;
    }

    /// Access the history ring buffer of aggregate telemetry.
    pub fn history(&self) -> &RingBuffer<AggregateTelemetry> {
        &self.history
    }

    /// Compute the sum of per-target max cov_edges across distinct targets.
    fn target_cov_edges(&self) -> u64 {
        let mut per_target_max: BTreeMap<String, u64> = BTreeMap::new();
        for agg in self.workers.values() {
            let entry = per_target_max
                .entry(agg.latest.target_id.clone())
                .or_insert(0);
            *entry = (*entry).max(agg.latest.cov_edges);
        }
        per_target_max.values().copied().sum()
    }

    /// Compute the sum of per-target max features across distinct targets.
    fn target_features(&self) -> u64 {
        let mut per_target_max: BTreeMap<String, u64> = BTreeMap::new();
        for agg in self.workers.values() {
            let entry = per_target_max
                .entry(agg.latest.target_id.clone())
                .or_insert(0);
            *entry = (*entry).max(agg.latest.features);
        }
        per_target_max.values().copied().sum()
    }

    /// Compute the sum of per-target max corpus_count across distinct targets.
    fn target_corpus_count(&self) -> u64 {
        let mut per_target_max: BTreeMap<String, u64> = BTreeMap::new();
        for agg in self.workers.values() {
            let entry = per_target_max
                .entry(agg.latest.target_id.clone())
                .or_insert(0);
            *entry = (*entry).max(agg.latest.corpus_count);
        }
        per_target_max.values().copied().sum()
    }

    /// Compute the sum of per-target max corpus_bytes across distinct targets.
    fn target_corpus_bytes(&self) -> u64 {
        let mut per_target_max: BTreeMap<String, u64> = BTreeMap::new();
        for agg in self.workers.values() {
            let entry = per_target_max
                .entry(agg.latest.target_id.clone())
                .or_insert(0);
            *entry = (*entry).max(agg.latest.corpus_bytes);
        }
        per_target_max.values().copied().sum()
    }

    /// Snapshot the current aggregate state, pushing to history.
    pub fn snapshot(
        &mut self,
        now_ms: i64,
        _elapsed_secs: u64,
        _duration_limit_secs: u64,
        state: CampaignState,
    ) -> (AggregateTelemetry, Vec<WorkerTelemetry>) {
        let mut execs_per_sec = 0.0f64;
        let mut total_execs = 0u64;
        let mut stability_sum = 0.0f64;
        let mut stability_count = 0u64;

        for agg in self.workers.values() {
            if let Some(ema) = agg.ema_execs_per_sec {
                execs_per_sec += ema;
            }
            total_execs += agg.latest.total_execs;
            if agg.latest.stability_pct > 0.0 {
                stability_sum += agg.latest.stability_pct;
                stability_count += 1;
            }
        }

        let avg_stability = if stability_count > 0 {
            stability_sum / stability_count as f64
        } else {
            100.0
        };

        // Plateau detection.
        let plateau_secs = if total_execs > 0 && state == CampaignState::Running {
            match self.last_cov_gain_ms {
                Some(last_gain) => {
                    let secs = (now_ms.saturating_sub(last_gain)) / 1000;
                    secs as u64
                }
                None => {
                    self.last_cov_gain_ms = Some(now_ms);
                    0
                }
            }
        } else {
            0
        };

        let mut anomalies: Vec<AnomalyFlag> = Vec::new();
        if plateau_secs >= self.config.plateau_threshold_secs {
            anomalies.push(AnomalyFlag {
                kind: AnomalyKind::Plateau,
                severity: "warning".into(),
                worker_id: None,
                message: format!("no coverage gain for {}s", plateau_secs),
                ts_ms: now_ms,
            });
        }

        for agg in self.workers.values() {
            anomalies.extend(agg.anomalies.iter().cloned());
        }

        let aggregate = AggregateTelemetry {
            execs_per_sec,
            total_execs,
            cov_edges: self.peak_cov_edges,
            features: self.target_features(),
            corpus_count: self.target_corpus_count(),
            corpus_bytes: self.target_corpus_bytes(),
            unique_crashes: self.unique_crashes,
            stability_pct: avg_stability,
            plateau_secs,
            anomalies,
        };

        self.total_execs = total_execs;

        let workers_vec: Vec<WorkerTelemetry> = self
            .workers
            .values()
            .map(|agg| {
                let mut w = agg.latest.clone();
                w.execs_per_sec = agg.ema_execs_per_sec.unwrap_or(0.0);
                w
            })
            .collect();

        self.history.push(aggregate.clone());

        (aggregate, workers_vec)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::{EngineKind, Language};

    fn sample_worker(worker_id: &str, target_id: &str) -> WorkerTelemetry {
        WorkerTelemetry {
            worker_id: worker_id.into(),
            host_id: "h1".into(),
            target_id: target_id.into(),
            lane_id: "l1".into(),
            engine: EngineKind::AflPp,
            language: Language::Rust,
            state: WorkerState::Running,
            execs_per_sec: 100.0,
            total_execs: 0,
            cov_edges: 0,
            features: 0,
            corpus_count: 0,
            corpus_bytes: 0,
            rss_mb: 0.0,
            cpu_pct: 0.0,
            stability_pct: 100.0,
            oom_count: 0,
            timeout_count: 0,
            leak_count: 0,
        }
    }

    #[test]
    fn ring_buffer_capacity_wraparound() {
        let mut rb: RingBuffer<i32> = RingBuffer::new(3);
        assert_eq!(rb.capacity(), 3);
        assert!(rb.is_empty());
        assert_eq!(rb.len(), 0);

        rb.push(1);
        rb.push(2);
        rb.push(3);
        assert_eq!(rb.len(), 3);
        assert_eq!(rb.last(), Some(&3));
        assert_eq!(rb.to_vec(), vec![1, 2, 3]);

        rb.push(4);
        assert_eq!(rb.len(), 3);
        assert_eq!(rb.last(), Some(&4));
        assert_eq!(rb.to_vec(), vec![2, 3, 4]);

        // Capacity clamped to minimum of 1.
        let mut small: RingBuffer<i32> = RingBuffer::new(0);
        assert_eq!(small.capacity(), 1);
        small.push(42);
        small.push(43);
        assert_eq!(small.to_vec(), vec![43]);
    }

    #[test]
    fn ema_convergence() {
        let mut agg = TelemetryAggregator::with_defaults();
        let mut w = sample_worker("w1", "t1");

        // First sample: direct value.
        w.execs_per_sec = 100.0;
        agg.ingest_worker(w.clone(), 0);
        let (_, workers) = agg.snapshot(1000, 1, 0, CampaignState::Running);
        assert!((workers[0].execs_per_sec - 100.0).abs() < 1e-9);

        // Subsequent samples: EMA smoothing.
        w.execs_per_sec = 200.0;
        agg.ingest_worker(w.clone(), 1000);
        let (_, workers) = agg.snapshot(2000, 1, 0, CampaignState::Running);
        // alpha = 0.25: 0.25 * 200 + 0.75 * 100 = 125
        assert!((workers[0].execs_per_sec - 125.0).abs() < 1e-9);
    }

    #[test]
    fn plateau_onset_and_reset() {
        let mut agg = TelemetryAggregator::with_defaults();
        let mut w = sample_worker("w1", "t1");
        w.total_execs = 1000;
        agg.ingest_worker(w.clone(), 0);

        // No plateau immediately.
        let (agg_telem, _) = agg.snapshot(1000, 1, 0, CampaignState::Running);
        assert_eq!(agg_telem.plateau_secs, 0);
        assert!(agg_telem.anomalies.is_empty());

        // After threshold, plateau detected.
        let (agg_telem, _) = agg.snapshot(61_000, 60, 0, CampaignState::Running);
        assert!(agg_telem.plateau_secs >= 60);
        assert!(agg_telem.anomalies.contains(&AnomalyFlag {
            kind: AnomalyKind::Plateau,
            severity: "warning".into(),
            worker_id: None,
            message: "no coverage gain for 60s".into(),
            ts_ms: 61_000,
        }));

        // Coverage gain resets plateau.
        w.cov_edges = 5000;
        agg.ingest_worker(w.clone(), 62_000);
        let (agg_telem, _) = agg.snapshot(62_000, 61, 0, CampaignState::Running);
        assert_eq!(agg_telem.plateau_secs, 0);
        assert!(agg_telem.anomalies.is_empty());
    }

    #[test]
    fn oom_spike_trigger() {
        let mut agg = TelemetryAggregator::with_defaults();
        let mut w = sample_worker("w1", "t1");
        w.oom_count = 0;
        agg.ingest_worker(w.clone(), 0);

        w.oom_count = 1;
        agg.ingest_worker(w.clone(), 1000);
        let (agg_telem, _) = agg.snapshot(1000, 1, 0, CampaignState::Running);
        assert!(agg_telem
            .anomalies
            .iter()
            .any(|a| a.kind == AnomalyKind::OomSpike));
    }

    #[test]
    fn timeout_spike_trigger() {
        let mut agg = TelemetryAggregator::with_defaults();
        let mut w = sample_worker("w1", "t1");
        w.timeout_count = 1;

        for i in 0..5 {
            w.timeout_count = (i + 1) as u64;
            agg.ingest_worker(w.clone(), i * 5000);
        }
        let (agg_telem, _) = agg.snapshot(20000, 20, 0, CampaignState::Running);
        assert!(agg_telem
            .anomalies
            .iter()
            .any(|a| a.kind == AnomalyKind::TimeoutSpike));
    }

    #[test]
    fn leak_detected_trigger() {
        let mut agg = TelemetryAggregator::with_defaults();
        let mut w = sample_worker("w1", "t1");
        w.leak_count = 0;
        agg.ingest_worker(w.clone(), 0);

        w.leak_count = 3;
        agg.ingest_worker(w.clone(), 1000);
        let (agg_telem, _) = agg.snapshot(1000, 1, 0, CampaignState::Running);
        assert!(agg_telem
            .anomalies
            .iter()
            .any(|a| a.kind == AnomalyKind::LeakDetected));
    }

    #[test]
    fn low_stability_trigger() {
        let mut agg = TelemetryAggregator::with_defaults();
        let mut w = sample_worker("w1", "t1");
        w.stability_pct = 50.0;
        agg.ingest_worker(w.clone(), 0);
        let (agg_telem, _) = agg.snapshot(0, 0, 0, CampaignState::Running);
        assert!(agg_telem
            .anomalies
            .iter()
            .any(|a| a.kind == AnomalyKind::LowStability));
    }

    #[test]
    fn worker_crash_loop_trigger() {
        let mut agg = TelemetryAggregator::with_defaults();
        let mut w = sample_worker("w1", "t1");

        // 3 crash transitions within 60s.
        for i in 0..3 {
            w.state = WorkerState::Error;
            agg.ingest_worker(w.clone(), i * 20_000);
        }
        let (agg_telem, _) = agg.snapshot(60_000, 60, 0, CampaignState::Running);
        assert!(agg_telem
            .anomalies
            .iter()
            .any(|a| a.kind == AnomalyKind::WorkerCrashLoop));
    }

    #[test]
    fn multi_lane_target_no_double_count() {
        let mut agg = TelemetryAggregator::with_defaults();
        let mut w1 = sample_worker("w1", "t1");
        w1.cov_edges = 1000;
        agg.ingest_worker(w1, 0);

        let mut w2 = sample_worker("w2", "t1");
        w2.cov_edges = 2000;
        agg.ingest_worker(w2, 1000);

        let (agg_telem, _) = agg.snapshot(1000, 1, 0, CampaignState::Running);
        // Per-target max: 2000, not 3000.
        assert_eq!(agg_telem.cov_edges, 2000);
    }
}
