use std::fmt;

use serde::{Deserialize, Serialize};

use crate::manifest::{EngineKind, Language};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CampaignState {
    Idle,
    Running,
    Paused,
    Stopping,
    Completed,
    Replaying,
}

impl CampaignState {
    pub fn as_str(&self) -> &'static str {
        match self {
            CampaignState::Idle => "idle",
            CampaignState::Running => "running",
            CampaignState::Paused => "paused",
            CampaignState::Stopping => "stopping",
            CampaignState::Completed => "completed",
            CampaignState::Replaying => "replaying",
        }
    }
}

impl fmt::Display for CampaignState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum WorkerState {
    Starting,
    Running,
    Paused,
    Stopped,
    Crashed,
    Error,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum AnomalyKind {
    Plateau,
    OomSpike,
    TimeoutSpike,
    LeakDetected,
    LowStability,
    WorkerCrashLoop,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AnomalyFlag {
    pub kind: AnomalyKind,
    pub severity: String,
    pub worker_id: Option<String>,
    pub message: String,
    pub ts_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct WorkerTelemetry {
    pub worker_id: String,
    pub host_id: String,
    pub target_id: String,
    pub lane_id: String,
    pub engine: EngineKind,
    pub language: Language,
    pub state: WorkerState,
    pub execs_per_sec: f64,
    pub total_execs: u64,
    pub cov_edges: u64,
    pub features: u64,
    pub corpus_count: u64,
    pub corpus_bytes: u64,
    pub rss_mb: f64,
    pub cpu_pct: f64,
    pub stability_pct: f64,
    pub oom_count: u64,
    pub timeout_count: u64,
    pub leak_count: u64,
}

impl Default for WorkerTelemetry {
    fn default() -> Self {
        WorkerTelemetry {
            worker_id: String::new(),
            host_id: String::new(),
            target_id: String::new(),
            lane_id: String::new(),
            engine: EngineKind::LibFuzzer,
            language: Language::C,
            state: WorkerState::Starting,
            execs_per_sec: 0.0,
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
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct AggregateTelemetry {
    pub execs_per_sec: f64,
    pub total_execs: u64,
    pub cov_edges: u64,
    pub features: u64,
    pub corpus_count: u64,
    pub corpus_bytes: u64,
    pub unique_crashes: u64,
    pub stability_pct: f64,
    pub plateau_secs: u64,
    pub anomalies: Vec<AnomalyFlag>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LogLine {
    pub ts_ms: i64,
    pub host_id: String,
    pub worker_id: String,
    pub stream: String,
    pub text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CrashSummary {
    pub id: String,
    pub signature: String,
    pub target_id: String,
    pub lane_id: String,
    pub host_id: String,
    pub severity: String,
    pub is_security_impact: bool,
    pub error_kind: String,
    pub top_frame: String,
    pub reproducibility_pct: f64,
    pub false_crash_risk: String,
    pub count: u64,
    pub first_seen_ms: i64,
    pub culprit_commit: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FileCoverageSummary {
    pub file: String,
    pub covered_lines: u32,
    pub executable_lines: u32,
    pub coverage_pct: f64,
    pub blocker_count: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct HostCapabilities {
    pub num_cpus: u32,
    pub total_ram_mb: u64,
    pub avail_ram_mb: u64,
    pub has_bwrap: bool,
    pub languages: Vec<Language>,
    pub has_aflpp: bool,
    pub has_llvm_cov: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct HostNodeStatus {
    pub host_id: String,
    pub online: bool,
    pub last_heartbeat_ms: i64,
    pub max_workers: u32,
    pub active_workers: u32,
    pub cpu_pct: f64,
    pub ram_used_mb: u64,
    pub ram_total_mb: u64,
    pub execs_per_sec: f64,
    pub capabilities: HostCapabilities,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AgentHello {
    pub host_id: String,
    pub max_workers: u32,
    pub capabilities: HostCapabilities,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AgentHeartbeat {
    pub host_id: String,
    pub ts_ms: i64,
    pub cpu_pct: f64,
    pub ram_used_mb: u64,
    pub active_workers: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AgentTaskAssign {
    pub target_id: String,
    pub lane_id: String,
    pub workers: u32,
    pub bundle_url: String,
    pub bundle_sha256: String,
    pub duration_secs: u64,
    pub mem_limit_mb: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AgentWireMsg {
    Hello(AgentHello),
    Heartbeat(AgentHeartbeat),
    TaskAssign(AgentTaskAssign),
    Telemetry {
        host_id: String,
        workers: Vec<WorkerTelemetry>,
    },
    Logs {
        host_id: String,
        lines: Vec<LogLine>,
    },
    SeedAnnounce {
        host_id: String,
        target_id: String,
        sha256s: Vec<String>,
    },
    SeedRequest {
        target_id: String,
        sha256s: Vec<String>,
    },
    SeedPayload {
        target_id: String,
        sha256: String,
        bytes_b64: String,
    },
    CrashUpload {
        host_id: String,
        target_id: String,
        lane_id: String,
        stack_trace: String,
        payload_b64: String,
    },
    Control(ControlCommand),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum ControlCommand {
    Start {
        duration_secs: u64,
        workers: usize,
    },
    PauseAll,
    ResumeAll,
    StopAll,
    ScaleWorkers { workers: usize },
    PauseWorker { worker_id: String },
    ResumeWorker { worker_id: String },
    KillWorker { worker_id: String },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WsServerMsg {
    TelemetryBatch {
        ts_ms: i64,
        campaign_state: CampaignState,
        elapsed_secs: u64,
        duration_limit_secs: u64,
        aggregate: AggregateTelemetry,
        workers: Vec<WorkerTelemetry>,
    },
    LogBatch { lines: Vec<LogLine> },
    CrashDiscovered { crash: CrashSummary },
    CoverageUpdated {
        target_id: String,
        files: Vec<FileCoverageSummary>,
    },
    CorpusSyncEvent {
        from_lane: String,
        to_lane: String,
        seeds_copied: usize,
        ts_ms: i64,
    },
    BoostProgress {
        target_id: String,
        stage: String,
        message: String,
        cov_before: u64,
        cov_after: Option<u64>,
        done: bool,
    },
    BisectProgress {
        crash_id: String,
        status: String,
        current_commit: Option<String>,
        culprit_commit: Option<String>,
        summary: Option<String>,
    },
    FleetStatus { hosts: Vec<HostNodeStatus> },
    QueueUpdated { snapshot: crate::queue::QueueSnapshot },
    SynthesisProgress {
        job_id: String,
        target_id: String,
        engine: String,
        stage: String,
        progress_pct: u8,
        message: String,
        ts_ms: i64,
    },
    StudioStageEvent {
        event: crate::studio::PipelineStageEvent,
    },
    StudioStateUpdated {
        snapshot: Box<crate::studio::StudioStateSnapshot>,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn telemetry_batch_round_trip() {
        let msg = WsServerMsg::TelemetryBatch {
            ts_ms: 1_700_000_000_000,
            campaign_state: CampaignState::Running,
            elapsed_secs: 42,
            duration_limit_secs: 3600,
            aggregate: AggregateTelemetry {
                execs_per_sec: 1234.5,
                total_execs: 999_999,
                cov_edges: 5000,
                features: 120,
                corpus_count: 300,
                corpus_bytes: 1_048_576,
                unique_crashes: 2,
                stability_pct: 99.1,
                plateau_secs: 0,
                anomalies: vec![AnomalyFlag {
                    kind: AnomalyKind::Plateau,
                    severity: "warning".into(),
                    worker_id: Some("w1".into()),
                    message: "no new edges".into(),
                    ts_ms: 1_700_000_000_000,
                }],
            },
            workers: vec![WorkerTelemetry {
                worker_id: "w1".into(),
                host_id: "h1".into(),
                target_id: "t1".into(),
                lane_id: "l1".into(),
                engine: EngineKind::AflPp,
                language: Language::Rust,
                state: WorkerState::Running,
                execs_per_sec: 617.25,
                total_execs: 500_000,
                cov_edges: 2500,
                features: 60,
                corpus_count: 150,
                corpus_bytes: 524_288,
                rss_mb: 256.0,
                cpu_pct: 95.0,
                stability_pct: 99.5,
                oom_count: 0,
                timeout_count: 1,
                leak_count: 0,
            }],
        };

        let json = serde_json::to_string(&msg).expect("serialize");
        assert!(json.contains(r#""type":"telemetry_batch""#), "tag must be telemetry_batch: {json}");
        assert!(json.contains(r#""campaign_state":"running""#), "state must be snake_case: {json}");

        let back: WsServerMsg = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(msg, back);
    }

    #[test]
    fn control_command_round_trip() {
        let cmd = ControlCommand::Start {
            duration_secs: 600,
            workers: 4,
        };
        let json = serde_json::to_string(&cmd).expect("serialize");
        assert!(json.contains(r#""cmd":"start""#), "tag must be cmd=start: {json}");

        let back: ControlCommand = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(cmd, back);

        let kill = ControlCommand::KillWorker {
            worker_id: "w9".into(),
        };
        let j2 = serde_json::to_string(&kill).expect("serialize");
        assert!(j2.contains(r#""cmd":"kill_worker""#), "tag must be kill_worker: {j2}");
        let b2: ControlCommand = serde_json::from_str(&j2).expect("deserialize");
        assert_eq!(kill, b2);
    }

    #[test]
    fn agent_wire_msg_round_trip() {
        let hello = AgentWireMsg::Hello(AgentHello {
            host_id: "h1".into(),
            max_workers: 8,
            capabilities: HostCapabilities {
                num_cpus: 16,
                total_ram_mb: 32_768,
                avail_ram_mb: 20_000,
                has_bwrap: true,
                languages: vec![Language::Rust, Language::C],
                has_aflpp: true,
                has_llvm_cov: true,
            },
        });
        let json = serde_json::to_string(&hello).expect("serialize");
        assert!(json.contains(r#""type":"hello""#), "tag must be hello: {json}");
        let back: AgentWireMsg = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(hello, back);

        let hb = AgentWireMsg::Heartbeat(AgentHeartbeat {
            host_id: "h1".into(),
            ts_ms: 1_700_000_000_123,
            cpu_pct: 42.0,
            ram_used_mb: 12_000,
            active_workers: 3,
        });
        let j2 = serde_json::to_string(&hb).expect("serialize");
        assert!(j2.contains(r#""type":"heartbeat""#), "tag must be heartbeat: {j2}");
        let b2: AgentWireMsg = serde_json::from_str(&j2).expect("deserialize");
        assert_eq!(hb, b2);

        let ta = AgentWireMsg::TaskAssign(AgentTaskAssign {
            target_id: "t1".into(),
            lane_id: "l1".into(),
            workers: 2,
            bundle_url: "https://example.com/bundle.tar.gz".into(),
            bundle_sha256: "abc123".into(),
            duration_secs: 300,
            mem_limit_mb: 1024,
        });
        let j3 = serde_json::to_string(&ta).expect("serialize");
        assert!(j3.contains(r#""type":"task_assign""#), "tag must be task_assign: {j3}");
        let b3: AgentWireMsg = serde_json::from_str(&j3).expect("deserialize");
        assert_eq!(ta, b3);

        let ctrl = AgentWireMsg::Control(ControlCommand::PauseAll);
        let j4 = serde_json::to_string(&ctrl).expect("serialize");
        assert!(j4.contains(r#""type":"control""#), "tag must be control: {j4}");
        assert!(j4.contains(r#""cmd":"pause_all""#), "inner cmd must be pause_all: {j4}");
        let b4: AgentWireMsg = serde_json::from_str(&j4).expect("deserialize");
        assert_eq!(ctrl, b4);
    }

    #[test]
    fn queue_updated_and_synthesis_progress_round_trip() {
        let queue_msg = WsServerMsg::QueueUpdated {
            snapshot: crate::queue::QueueSnapshot::default(),
        };
        let qjson = serde_json::to_string(&queue_msg).expect("serialize");
        assert!(
            qjson.contains(r#""type":"queue_updated""#),
            "tag must be queue_updated: {qjson}"
        );
        let qback: WsServerMsg = serde_json::from_str(&qjson).expect("deserialize");
        assert_eq!(queue_msg, qback);

        let synth_msg = WsServerMsg::SynthesisProgress {
            job_id: "job-1".into(),
            target_id: "t1".into(),
            engine: "libfuzzer".into(),
            stage: "generating".into(),
            progress_pct: 42,
            message: "synthesizing harness".into(),
            ts_ms: 1_700_000_000_500,
        };
        let sjson = serde_json::to_string(&synth_msg).expect("serialize");
        assert!(
            sjson.contains(r#""type":"synthesis_progress""#),
            "tag must be synthesis_progress: {sjson}"
        );
        let sback: WsServerMsg = serde_json::from_str(&sjson).expect("deserialize");
        assert_eq!(synth_msg, sback);
    }
}
