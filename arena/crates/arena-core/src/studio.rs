#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

/// Studio operating mode.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum StudioMode {
    #[default]
    Create,
    Arena,
}

/// The kind of job the studio is running.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum StudioJobKind {
    #[default]
    Rank,
    Fuzz,
    Repair,
    ImproveFromArena,
}

/// The lifecycle status of a studio job.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum StudioJobStatus {
    #[default]
    Idle,
    Queued,
    Running,
    Completed,
    Failed,
    Cancelled,
}

/// Specification describing a single studio job.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "snake_case")]
pub struct StudioJobSpec {
    pub job_id: String,
    pub kind: StudioJobKind,
    pub source_dir: String,
    #[serde(default)]
    pub languages: Vec<String>,
    #[serde(default)]
    pub provider_id: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub max_targets: u32,
    #[serde(default)]
    pub max_repair_attempts: u32,
    #[serde(default)]
    pub budget_usd: f64,
    #[serde(default)]
    pub auto_enqueue: bool,
    #[serde(default)]
    pub target_id: Option<String>,
    #[serde(default)]
    pub guidance: Option<String>,
    #[serde(default)]
    pub selected_symbols: Vec<String>,
}

/// A single event emitted during pipeline execution.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "snake_case")]
pub struct PipelineStageEvent {
    pub job_id: String,
    #[serde(default)]
    pub target_id: Option<String>,
    pub stage: String,
    pub status: String,
    pub message: String,
    pub progress_pct: u8,
    pub ts_ms: i64,
}

/// Details for a single repair attempt on a target.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "snake_case")]
pub struct RepairAttemptDiff {
    pub attempt: u32,
    pub compiler_error: String,
    pub unified_diff: String,
    pub harness_code: String,
    pub passed: bool,
    pub model: String,
    pub ts_ms: i64,
}

/// Aggregate LLM usage totals for a run.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "snake_case")]
pub struct LlmUsageTotals {
    #[serde(default)]
    pub prompt_tokens: u64,
    #[serde(default)]
    pub completion_tokens: u64,
    #[serde(default)]
    pub total_tokens: u64,
    #[serde(default)]
    pub estimated_cost_usd: f64,
    #[serde(default)]
    pub model: String,
    #[serde(default)]
    pub provider_id: String,
}

/// A ranked candidate produced during the ranking stage.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "snake_case")]
pub struct RankingCandidate {
    pub symbol: String,
    pub file: String,
    pub line: u32,
    pub language: String,
    pub risk_score: f64,
    pub complexity: u32,
    #[serde(default)]
    pub sink_matches: Vec<String>,
    #[serde(default)]
    pub reachable: bool,
    #[serde(default)]
    pub signature: String,
    #[serde(default)]
    pub summary: String,
}

/// A serialized artifact describing a single studio target.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "snake_case")]
pub struct StudioTargetArtifact {
    pub target_id: String,
    pub symbol: String,
    pub language: String,
    pub stage: String,
    pub harness_code: String,
    #[serde(default)]
    pub source_code: String,
    #[serde(default)]
    pub build_sh: String,
    #[serde(default)]
    pub dockerfile: String,
    #[serde(default)]
    pub project_yaml: String,
    #[serde(default)]
    pub callers: Vec<String>,
    #[serde(default)]
    pub diagnostics: Vec<String>,
    #[serde(default)]
    pub repairs: Vec<RepairAttemptDiff>,
    #[serde(default)]
    pub seeds_count: u32,
    #[serde(default)]
    pub dict_entries: Vec<String>,
    #[serde(default)]
    pub compliance_ok: bool,
    #[serde(default)]
    pub compliance_notes: Vec<String>,
    #[serde(default)]
    pub harness_path: Option<String>,
    #[serde(default)]
    pub corpus_dir: Option<String>,
    #[serde(default)]
    pub dict_path: Option<String>,
}

/// Metadata describing a loaded studio run folder.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "snake_case")]
pub struct StudioRunFolder {
    pub id: String,
    pub name: String,
    pub path: String,
    pub created_at_ms: i64,
    pub target_count: u32,
    #[serde(default)]
    pub languages: Vec<String>,
    #[serde(default)]
    pub has_oss_fuzz: bool,
}

/// A complete snapshot of the studio state.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "snake_case")]
pub struct StudioStateSnapshot {
    pub mode: StudioMode,
    pub exec_enabled: bool,
    pub active_job_id: Option<String>,
    pub job_status: StudioJobStatus,
    pub stage: String,
    pub usage: LlmUsageTotals,
    #[serde(default)]
    pub candidates: Vec<RankingCandidate>,
    #[serde(default)]
    pub targets: Vec<StudioTargetArtifact>,
    #[serde(default)]
    pub events: Vec<PipelineStageEvent>,
    #[serde(default)]
    pub loaded_run_dir: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round_trip<T>(value: &T)
    where
        T: serde::Serialize + serde::de::DeserializeOwned + std::fmt::Debug + PartialEq,
    {
        let json = serde_json::to_string(value).expect("serialize");
        let back: T = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(&back, value, "round-trip mismatch");
    }

    #[test]
    fn test_studio_mode_round_trip() {
        for mode in [StudioMode::Create, StudioMode::Arena] {
            round_trip(&mode);
        }
    }

    #[test]
    fn test_studio_mode_default() {
        assert_eq!(StudioMode::default(), StudioMode::Create);
    }

    #[test]
    fn test_studio_job_kind_round_trip() {
        for kind in [
            StudioJobKind::Rank,
            StudioJobKind::Fuzz,
            StudioJobKind::Repair,
            StudioJobKind::ImproveFromArena,
        ] {
            round_trip(&kind);
        }
    }

    #[test]
    fn test_studio_job_status_round_trip() {
        for status in [
            StudioJobStatus::Idle,
            StudioJobStatus::Queued,
            StudioJobStatus::Running,
            StudioJobStatus::Completed,
            StudioJobStatus::Failed,
            StudioJobStatus::Cancelled,
        ] {
            round_trip(&status);
        }
    }

    #[test]
    fn test_studio_job_status_default() {
        assert_eq!(StudioJobStatus::default(), StudioJobStatus::Idle);
    }

    #[test]
    fn test_studio_job_spec_round_trip() {
        let spec = StudioJobSpec {
            job_id: "job-1".into(),
            kind: StudioJobKind::Repair,
            source_dir: "/src".into(),
            languages: vec!["rust".into(), "c".into()],
            provider_id: Some("openai".into()),
            model: Some("gpt-4".into()),
            max_targets: 10,
            max_repair_attempts: 3,
            budget_usd: 5.0,
            auto_enqueue: true,
            target_id: Some("target-1".into()),
            guidance: Some("fix bugs".into()),
            selected_symbols: vec!["foo".into()],
        };
        round_trip(&spec);
    }

    #[test]
    fn test_pipeline_stage_event_round_trip() {
        let event = PipelineStageEvent {
            job_id: "job-1".into(),
            target_id: Some("target-1".into()),
            stage: "rank".into(),
            status: "ok".into(),
            message: "done".into(),
            progress_pct: 42,
            ts_ms: 1_700_000_000,
        };
        round_trip(&event);
    }

    #[test]
    fn test_repair_attempt_diff_round_trip() {
        let diff = RepairAttemptDiff {
            attempt: 1,
            compiler_error: "error: x".into(),
            unified_diff: "diff".into(),
            harness_code: "int main() {}".into(),
            passed: false,
            model: "gpt-4".into(),
            ts_ms: 1_700_000_001,
        };
        round_trip(&diff);
    }

    #[test]
    fn test_llm_usage_totals_round_trip() {
        let usage = LlmUsageTotals {
            prompt_tokens: 100,
            completion_tokens: 50,
            total_tokens: 150,
            estimated_cost_usd: 0.25,
            model: "gpt-4".into(),
            provider_id: "openai".into(),
        };
        round_trip(&usage);
    }

    #[test]
    fn test_llm_usage_totals_default() {
        let default = LlmUsageTotals::default();
        assert_eq!(default.prompt_tokens, 0);
        assert_eq!(default.completion_tokens, 0);
        assert_eq!(default.total_tokens, 0);
        assert_eq!(default.estimated_cost_usd, 0.0);
        assert_eq!(default.model, "");
        assert_eq!(default.provider_id, "");
    }

    #[test]
    fn test_ranking_candidate_round_trip() {
        let candidate = RankingCandidate {
            symbol: "foo".into(),
            file: "src/foo.rs".into(),
            line: 12,
            language: "rust".into(),
            risk_score: 0.87,
            complexity: 34,
            sink_matches: vec!["memcpy".into()],
            reachable: true,
            signature: "fn foo()".into(),
            summary: "risky".into(),
        };
        round_trip(&candidate);
    }

    #[test]
    fn test_studio_target_artifact_round_trip() {
        let artifact = StudioTargetArtifact {
            target_id: "target-1".into(),
            symbol: "foo".into(),
            language: "rust".into(),
            stage: "repair".into(),
            harness_code: "int main() {}".into(),
            source_code: "fn foo() {}".into(),
            build_sh: "./build.sh".into(),
            dockerfile: "FROM rust".into(),
            project_yaml: "name: x".into(),
            callers: vec!["main".into()],
            diagnostics: vec!["warn: unused".into()],
            repairs: vec![RepairAttemptDiff {
                attempt: 1,
                compiler_error: "".into(),
                unified_diff: "".into(),
                harness_code: "".into(),
                passed: true,
                model: "gpt-4".into(),
                ts_ms: 1,
            }],
            seeds_count: 5,
            dict_entries: vec!["a".into(), "b".into()],
            compliance_ok: true,
            compliance_notes: vec!["ok".into()],
            harness_path: Some("harness.rs".into()),
            corpus_dir: Some("corpus".into()),
            dict_path: Some("dict".into()),
        };
        round_trip(&artifact);
    }

    #[test]
    fn test_studio_target_artifact_default() {
        let artifact = StudioTargetArtifact::default();
        assert_eq!(artifact.target_id, "");
        assert!(!artifact.compliance_ok);
        assert!(artifact.callers.is_empty());
        assert!(artifact.repairs.is_empty());
        assert!(artifact.dict_entries.is_empty());
        assert!(artifact.harness_path.is_none());
        assert!(artifact.corpus_dir.is_none());
        assert!(artifact.dict_path.is_none());
    }

    #[test]
    fn test_studio_run_folder_round_trip() {
        let folder = StudioRunFolder {
            id: "run-1".into(),
            name: "my run".into(),
            path: "/runs/run-1".into(),
            created_at_ms: 1_700_000_000,
            target_count: 3,
            languages: vec!["rust".into()],
            has_oss_fuzz: true,
        };
        round_trip(&folder);
    }

    #[test]
    fn test_studio_state_snapshot_round_trip() {
        let snapshot = StudioStateSnapshot {
            mode: StudioMode::Arena,
            exec_enabled: true,
            active_job_id: Some("job-1".into()),
            job_status: StudioJobStatus::Running,
            stage: "fuzz".into(),
            usage: LlmUsageTotals {
                prompt_tokens: 10,
                completion_tokens: 20,
                total_tokens: 30,
                estimated_cost_usd: 0.1,
                model: "gpt-4".into(),
                provider_id: "openai".into(),
            },
            candidates: vec![RankingCandidate {
                symbol: "foo".into(),
                file: "src/foo.rs".into(),
                line: 1,
                language: "rust".into(),
                risk_score: 0.1,
                complexity: 5,
                sink_matches: vec![],
                reachable: false,
                signature: "".into(),
                summary: "".into(),
            }],
            targets: vec![StudioTargetArtifact::default()],
            events: vec![PipelineStageEvent {
                job_id: "job-1".into(),
                target_id: Some("target-1".into()),
                stage: "rank".into(),
                status: "ok".into(),
                message: "".into(),
                progress_pct: 0,
                ts_ms: 0,
            }],
            loaded_run_dir: Some("/runs/run-1".into()),
        };
        round_trip(&snapshot);
    }
}