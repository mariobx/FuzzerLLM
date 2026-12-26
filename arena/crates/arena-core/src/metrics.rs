#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde::{Deserialize, Serialize};

use crate::protocol::{
    AggregateTelemetry, AnomalyFlag, AnomalyKind, CampaignState, WorkerState, WorkerTelemetry,
};

/// A single per-target telemetry sample recorded on each snapshot tick.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TargetTelemetryPoint {
    pub ts_ms: i64,
    pub elapsed_secs: u64,
    pub execs_per_sec: f64,
    pub total_execs: u64,
    pub cov_edges: u64,
    pub features: u64,
    pub corpus_count: u64,
    pub corpus_bytes: u64,
    pub stability_pct: f64,
    pub active_workers: usize,
}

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
    history_cap: usize,
    target_histories: BTreeMap<String, VecDeque<TargetTelemetryPoint>>,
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
            history_cap: history_capacity,
            target_histories: BTreeMap::new(),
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

    /// Recorded per-target telemetry history (oldest first).
    pub fn target_history(&self, target_id: &str) -> Vec<TargetTelemetryPoint> {
        self.target_histories
            .get(target_id)
            .map(|d| d.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// All target ids that have recorded telemetry history.
    pub fn all_target_ids(&self) -> Vec<String> {
        self.target_histories.keys().cloned().collect()
    }

    /// Sum over targets of the maximum value of `f` across that target's workers.
    fn per_target_max<F>(&self, f: F) -> u64
    where
        F: Fn(&WorkerTelemetry) -> u64,
    {
        let mut maxes: BTreeMap<&str, u64> = BTreeMap::new();
        for agg in self.workers.values() {
            let w = &agg.latest;
            let entry = maxes.entry(w.target_id.as_str()).or_insert(0);
            *entry = (*entry).max(f(w));
        }
        maxes.values().sum()
    }

    fn target_cov_edges(&self) -> u64 {
        self.per_target_max(|w| w.cov_edges)
    }

    /// Produce an aggregate snapshot, append it to history, and record
    /// per-target telemetry points for this tick.
    ///
    /// Returns the aggregate together with the latest per-worker telemetry.
    pub fn snapshot(
        &mut self,
        now_ms: i64,
        elapsed_secs: u64,
        duration_limit_secs: u64,
        camp_state: CampaignState,
    ) -> (AggregateTelemetry, Vec<WorkerTelemetry>) {
        // Reserved for future use; accepted to keep the public signature stable.
        let _ = (duration_limit_secs, camp_state);

        let workers: Vec<WorkerTelemetry> =
            self.workers.values().map(|a| a.latest.clone()).collect();

        let execs_per_sec: f64 = self
            .workers
            .values()
            .map(|a| a.ema_execs_per_sec.unwrap_or(0.0))
            .sum();
        let total_execs: u64 = workers.iter().map(|w| w.total_execs).sum();
        self.total_execs = total_execs;

        let stability_pct = if workers.is_empty() {
            100.0
        } else {
            let sum: f64 = workers.iter().map(|w| w.stability_pct).sum();
            sum / workers.len() as f64
        };

        let plateau_secs = match self.last_cov_gain_ms {
            Some(last) => (now_ms - last).max(0) as u64 / 1000,
            None => 0,
        };

        let mut anomalies: Vec<AnomalyFlag> = self
            .workers
            .values()
            .flat_map(|a| a.anomalies.iter().cloned())
            .collect();

        if plateau_secs >= self.config.plateau_threshold_secs {
            anomalies.push(AnomalyFlag {
                kind: AnomalyKind::Plateau,
                severity: "warning".into(),
                worker_id: None,
                message: format!("no new coverage for {plateau_secs}s"),
                ts_ms: now_ms,
            });
        }

        anomalies.sort_by_key(|a| a.ts_ms);
        if anomalies.len() > 64 {
            let excess = anomalies.len() - 64;
            anomalies.drain(..excess);
        }

        let agg = AggregateTelemetry {
            execs_per_sec,
            total_execs,
            cov_edges: self.target_cov_edges(),
            features: self.per_target_max(|w| w.features),
            corpus_count: self.per_target_max(|w| w.corpus_count),
            corpus_bytes: self.per_target_max(|w| w.corpus_bytes),
            unique_crashes: self.unique_crashes,
            stability_pct,
            plateau_secs,
            anomalies,
        };

        // Record per-target points for every distinct target present in workers.
        let target_ids: BTreeSet<String> = self
            .workers
            .values()
            .map(|a| a.latest.target_id.clone())
            .collect();

        for tid in target_ids {
            let members: Vec<&WorkerStateAgg> = self
                .workers
                .values()
                .filter(|a| a.latest.target_id == tid)
                .collect();
            let active = members.len();
            if active == 0 {
                continue;
            }

            let point_execs: f64 = members
                .iter()
                .map(|a| a.ema_execs_per_sec.unwrap_or(0.0))
                .sum();
            let point_total: u64 = members.iter().map(|a| a.latest.total_execs).sum();
            let point_cov = members.iter().map(|a| a.latest.cov_edges).max().unwrap_or(0);
            let point_features = members.iter().map(|a| a.latest.features).max().unwrap_or(0);
            let point_corpus_count = members
                .iter()
                .map(|a| a.latest.corpus_count)
                .max()
                .unwrap_or(0);
            let point_corpus_bytes = members
                .iter()
                .map(|a| a.latest.corpus_bytes)
                .max()
                .unwrap_or(0);
            let stab_sum: f64 = members.iter().map(|a| a.latest.stability_pct).sum();

            let point = TargetTelemetryPoint {
                ts_ms: now_ms,
                elapsed_secs,
                execs_per_sec: point_execs,
                total_execs: point_total,
                cov_edges: point_cov,
                features: point_features,
                corpus_count: point_corpus_count,
                corpus_bytes: point_corpus_bytes,
                stability_pct: stab_sum / active as f64,
                active_workers: active,
            };

            let hist = self.target_histories.entry(tid).or_default();
            hist.push_back(point);
            while hist.len() > self.history_cap {
                hist.pop_front();
            }
        }

        self.history.push(agg.clone());

        (agg, workers)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(worker: &str, target: &str, total_execs: u64, cov: u64) -> WorkerTelemetry {
        WorkerTelemetry {
            worker_id: worker.into(),
            target_id: target.into(),
            total_execs,
            cov_edges: cov,
            execs_per_sec: 10.0,
            ..Default::default()
        }
    }

    #[test]
    fn ring_buffer_evicts_oldest() {
        let mut rb = RingBuffer::new(2);
        rb.push(1);
        rb.push(2);
        rb.push(3);
        assert_eq!(rb.to_vec(), vec![2, 3]);
        assert_eq!(rb.len(), 2);
        assert_eq!(rb.capacity(), 2);
        assert_eq!(rb.last(), Some(&3));
        rb.clear();
        assert!(rb.is_empty());
    }

    #[test]
    fn ring_buffer_capacity_clamped() {
        let rb: RingBuffer<u8> = RingBuffer::new(0);
        assert_eq!(rb.capacity(), 1);
    }

    #[test]
    fn snapshot_returns_tuple_with_workers() {
        let mut agg = TelemetryAggregator::with_defaults();
        agg.ingest_worker(sample("w1", "t1", 100, 5), 0);
        agg.ingest_worker(sample("w2", "t1", 200, 7), 0);

        let (a, workers) = agg.snapshot(1000, 1, 60, CampaignState::Running);
        assert_eq!(workers.len(), 2);
        assert_eq!(a.total_execs, 300);
        assert_eq!(a.cov_edges, 7);
        assert_eq!(agg.history().len(), 1);
    }

    #[test]
    fn target_history_recorded_per_snapshot() {
        let mut agg = TelemetryAggregator::with_defaults();
        agg.ingest_worker(sample("w1", "t1", 10, 1), 0);
        agg.ingest_worker(sample("w2", "t2", 20, 2), 0);

        let _ = agg.snapshot(1000, 1, 60, CampaignState::Running);
        let _ = agg.snapshot(2000, 2, 60, CampaignState::Running);

        assert_eq!(agg.all_target_ids(), vec!["t1".to_string(), "t2".to_string()]);
        let h1 = agg.target_history("t1");
        assert_eq!(h1.len(), 2);
        assert_eq!(h1[1].elapsed_secs, 2);
        assert_eq!(h1[1].active_workers, 1);
        assert_eq!(agg.target_history("missing"), Vec::new());
    }
}