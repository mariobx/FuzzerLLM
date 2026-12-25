#![forbid(unsafe_code)]

use std::fmt;
use std::str::FromStr;
use serde::{Deserialize, Serialize};

#[derive(Debug, Copy, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QueueItemStatus {
    Pending,
    Building,
    Ready,
    Running,
    Paused,
    Completed,
    Failed,
}

impl FromStr for QueueItemStatus {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "pending" => Ok(Self::Pending),
            "building" => Ok(Self::Building),
            "ready" => Ok(Self::Ready),
            "running" => Ok(Self::Running),
            "paused" => Ok(Self::Paused),
            "completed" => Ok(Self::Completed),
            "failed" => Ok(Self::Failed),
            _ => Err(format!("unknown queue item status: {}", s)),
        }
    }
}

impl fmt::Display for QueueItemStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", self)
    }
}

#[derive(Debug, Copy, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum QueuePolicyMode {
    #[default]
    FairTimeSlice,
    Ucb1Adaptive,
    ManualPin,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct QueueSource {
    pub id: String,
    pub path: String,
    pub label: String,
    pub watch_enabled: bool,
    pub last_scan_ms: i64,
    pub discovered_count: u32,
    pub created_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct QueueItem {
    pub id: String,
    pub source_id: String,
    pub batch_label: String,
    pub target_id: String,
    pub name: String,
    pub language: String,
    pub harness_path: String,
    pub binary_path: Option<String>,
    pub corpus_dir: String,
    pub source_files: Vec<String>,
    pub status: QueueItemStatus,
    pub priority: i32,
    pub enabled: bool,
    pub pinned_workers: Option<u32>,
    pub build_log: String,
    pub last_error: Option<String>,
    pub execs_total: u64,
    pub cov_edges: u64,
    pub crashes_found: u64,
    pub updated_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct QueueSchedulePolicy {
    pub mode: QueuePolicyMode,
    pub time_slice_secs: u64,
    pub build_concurrency: u32,
    pub max_fuzz_workers: u32,
}

impl Default for QueueSchedulePolicy {
    fn default() -> Self {
        Self {
            mode: QueuePolicyMode::default(),
            time_slice_secs: 300,
            build_concurrency: 4,
            max_fuzz_workers: 0,
        }
    }
}

impl QueueSchedulePolicy {
    pub fn sanitize(&mut self) {
        self.time_slice_secs = self.time_slice_secs.clamp(15, 86400);
        self.build_concurrency = self.build_concurrency.clamp(1, 16);
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct QueueSnapshot {
    pub sources: Vec<QueueSource>,
    pub items: Vec<QueueItem>,
    pub policy: QueueSchedulePolicy,
    pub building_count: u32,
    pub ready_count: u32,
    pub running_count: u32,
    pub failed_count: u32,
}

impl QueueSnapshot {
    pub fn from_parts(sources: Vec<QueueSource>, items: Vec<QueueItem>, policy: QueueSchedulePolicy) -> Self {
        let building_count = items.iter().filter(|i| i.status == QueueItemStatus::Building).count() as u32;
        let ready_count = items.iter().filter(|i| i.status == QueueItemStatus::Ready).count() as u32;
        let running_count = items.iter().filter(|i| i.status == QueueItemStatus::Running).count() as u32;
        let failed_count = items.iter().filter(|i| i.status == QueueItemStatus::Failed).count() as u32;
        Self {
            sources,
            items,
            policy,
            building_count,
            ready_count,
            running_count,
            failed_count,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_queue_item_status_from_str() {
        assert_eq!(QueueItemStatus::from_str("pending").unwrap(), QueueItemStatus::Pending);
        assert_eq!(QueueItemStatus::from_str("building").unwrap(), QueueItemStatus::Building);
        assert_eq!(QueueItemStatus::from_str("ready").unwrap(), QueueItemStatus::Ready);
        assert_eq!(QueueItemStatus::from_str("running").unwrap(), QueueItemStatus::Running);
        assert_eq!(QueueItemStatus::from_str("paused").unwrap(), QueueItemStatus::Paused);
        assert_eq!(QueueItemStatus::from_str("completed").unwrap(), QueueItemStatus::Completed);
        assert_eq!(QueueItemStatus::from_str("failed").unwrap(), QueueItemStatus::Failed);
        assert!(QueueItemStatus::from_str("invalid").is_err());
    }

    #[test]
    fn test_queue_policy_defaults() {
        let policy = QueueSchedulePolicy::default();
        assert_eq!(policy.mode, QueuePolicyMode::FairTimeSlice);
        assert_eq!(policy.time_slice_secs, 300);
        assert_eq!(policy.build_concurrency, 4);
        assert_eq!(policy.max_fuzz_workers, 0);
    }

    #[test]
    fn test_queue_policy_sanitize() {
        let mut policy = QueueSchedulePolicy {
            mode: QueuePolicyMode::FairTimeSlice,
            time_slice_secs: 10,
            build_concurrency: 20,
            max_fuzz_workers: 0,
        };
        policy.sanitize();
        assert_eq!(policy.time_slice_secs, 15);
        assert_eq!(policy.build_concurrency, 16);

        let mut policy2 = QueueSchedulePolicy {
            mode: QueuePolicyMode::FairTimeSlice,
            time_slice_secs: 90000,
            build_concurrency: 0,
            max_fuzz_workers: 0,
        };
        policy2.sanitize();
        assert_eq!(policy2.time_slice_secs, 86400);
        assert_eq!(policy2.build_concurrency, 1);
    }

    #[test]
    fn test_queue_snapshot_from_parts() {
        let items = vec![
            QueueItem {
                id: "1".into(),
                source_id: "s1".into(),
                batch_label: "b1".into(),
                target_id: "t1".into(),
                name: "n1".into(),
                language: "rust".into(),
                harness_path: "h1".into(),
                binary_path: None,
                corpus_dir: "c1".into(),
                source_files: vec![],
                status: QueueItemStatus::Building,
                priority: 0,
                enabled: true,
                pinned_workers: None,
                build_log: "".into(),
                last_error: None,
                execs_total: 0,
                cov_edges: 0,
                crashes_found: 0,
                updated_at_ms: 0,
            },
            QueueItem {
                id: "2".into(),
                source_id: "s1".into(),
                batch_label: "b1".into(),
                target_id: "t2".into(),
                name: "n2".into(),
                language: "rust".into(),
                harness_path: "h2".into(),
                binary_path: None,
                corpus_dir: "c2".into(),
                source_files: vec![],
                status: QueueItemStatus::Ready,
                priority: 0,
                enabled: true,
                pinned_workers: None,
                build_log: "".into(),
                last_error: None,
                execs_total: 0,
                cov_edges: 0,
                crashes_found: 0,
                updated_at_ms: 0,
            },
            QueueItem {
                id: "3".into(),
                source_id: "s1".into(),
                batch_label: "b1".into(),
                target_id: "t3".into(),
                name: "n3".into(),
                language: "rust".into(),
                harness_path: "h3".into(),
                binary_path: None,
                corpus_dir: "c3".into(),
                source_files: vec![],
                status: QueueItemStatus::Running,
                priority: 0,
                enabled: true,
                pinned_workers: None,
                build_log: "".into(),
                last_error: None,
                execs_total: 0,
                cov_edges: 0,
                crashes_found: 0,
                updated_at_ms: 0,
            },
            QueueItem {
                id: "4".into(),
                source_id: "s1".into(),
                batch_label: "b1".into(),
                target_id: "t4".into(),
                name: "n4".into(),
                language: "rust".into(),
                harness_path: "h4".into(),
                binary_path: None,
                corpus_dir: "c4".into(),
                source_files: vec![],
                status: QueueItemStatus::Failed,
                priority: 0,
                enabled: true,
                pinned_workers: None,
                build_log: "".into(),
                last_error: None,
                execs_total: 0,
                cov_edges: 0,
                crashes_found: 0,
                updated_at_ms: 0,
            },
        ];
        let snapshot = QueueSnapshot::from_parts(vec![], items, QueueSchedulePolicy::default());
        assert_eq!(snapshot.building_count, 1);
        assert_eq!(snapshot.ready_count, 1);
        assert_eq!(snapshot.running_count, 1);
        assert_eq!(snapshot.failed_count, 1);
    }

    #[test]
    fn test_serde_roundtrip() {
        let json = r#"{
            "sources": [{"id":"s1","path":"/p1","label":"l1","watch_enabled":true,"last_scan_ms":100,"discovered_count":1,"created_at_ms":900000000}],
            "items": [{"id":"i1","source_id":"s1","batch_label":"b1","target_id":"t1","name":"n1","language":"rust","harness_path":"h1","binary_path":null,"corpus_dir":"c1","source_files":[],"status":"ready","priority":1,"enabled":true,"pinned_workers":null,"build_log":"r1","last_error":null,"execs_total":10,"cov_edges":100,"crashes_found":2,"updated_at_ms":1000000000}],
            "policy":{"mode":"fair_time_slice","time_slice_secs":300,"build_concurrency":4,"max_fuzz_workers":0},
            "building_count":0,"ready_count":1,"running_count":0,"failed_count":0}"#;
        let decoded: QueueSnapshot = serde_json::from_str(json).unwrap();
        assert_eq!(decoded.items[0].status, QueueItemStatus::Ready);
        assert_eq!(decoded.policy.mode, QueuePolicyMode::FairTimeSlice);
        assert_eq!(decoded.building_count, 0);
    }
}
