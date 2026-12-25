#![forbid(unsafe_code)]

use std::path::Path;

use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

use crate::manifest::ArenaManifest;
use crate::protocol::{AggregateTelemetry, CampaignState, WorkerTelemetry};

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("not found: {0}")]
    NotFound(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CrashRecord {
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
    pub artifact_path: String,
    pub minimized_path: Option<String>,
    pub culprit_commit: Option<String>,
    pub stack_trace: String,
    pub payload_hex_preview: String,
    pub first_seen_ms: i64,
    pub count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CampaignHeader {
    pub id: String,
    pub name: String,
    pub started_at_ms: i64,
    pub ended_at_ms: Option<i64>,
    pub state: CampaignState,
    pub duration_limit_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TelemetryPoint {
    pub ts_ms: i64,
    pub elapsed_secs: u64,
    pub aggregate: AggregateTelemetry,
    pub workers: Vec<WorkerTelemetry>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CampaignReplay {
    pub header: CampaignHeader,
    pub manifest: Option<ArenaManifest>,
    pub snapshots: Vec<TelemetryPoint>,
    pub crashes: Vec<CrashRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CampaignDiff {
    pub base_id: String,
    pub compare_id: String,
    pub peak_cov_delta: i64,
    pub peak_features_delta: i64,
    pub peak_execs_per_sec_delta: f64,
    pub unique_crashes_delta: i64,
    pub base_peak_cov: u64,
    pub compare_peak_cov: u64,
}

pub struct CampaignStore {
    conn: Connection,
}

impl CampaignStore {
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        let conn = Connection::open(path)?;
        Self::init_schema(&conn)?;
        Ok(Self { conn })
    }

    pub fn open_in_memory() -> Result<Self, StoreError> {
        let conn = Connection::open_in_memory()?;
        Self::init_schema(&conn)?;
        Ok(Self { conn })
    }

    fn init_schema(conn: &Connection) -> Result<(), StoreError> {
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA synchronous=NORMAL;
             PRAGMA foreign_keys=ON;",
        )?;

        conn.execute(
            "CREATE TABLE IF NOT EXISTS campaigns (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                started_at_ms INTEGER NOT NULL,
                ended_at_ms INTEGER,
                state TEXT NOT NULL,
                manifest_json TEXT NOT NULL,
                duration_limit_secs INTEGER NOT NULL
            )",
            [],
        )?;

        conn.execute(
            "CREATE TABLE IF NOT EXISTS telemetry_snapshots (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                campaign_id TEXT NOT NULL,
                ts_ms INTEGER NOT NULL,
                elapsed_secs INTEGER NOT NULL,
                aggregate_json TEXT NOT NULL,
                workers_json TEXT NOT NULL,
                FOREIGN KEY(campaign_id) REFERENCES campaigns(id) ON DELETE CASCADE
            )",
            [],
        )?;

        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_snapshots_camp_ts ON telemetry_snapshots(campaign_id, ts_ms)",
            [],
        )?;

        conn.execute(
            "CREATE TABLE IF NOT EXISTS crashes (
                id TEXT PRIMARY KEY,
                campaign_id TEXT NOT NULL,
                signature TEXT NOT NULL,
                target_id TEXT NOT NULL,
                lane_id TEXT NOT NULL,
                host_id TEXT NOT NULL,
                severity TEXT NOT NULL,
                is_security_impact INTEGER NOT NULL,
                error_kind TEXT NOT NULL,
                top_frame TEXT NOT NULL,
                reproducibility_pct REAL NOT NULL,
                false_crash_risk TEXT NOT NULL,
                artifact_path TEXT NOT NULL,
                minimized_path TEXT,
                culprit_commit TEXT,
                stack_trace TEXT NOT NULL,
                payload_hex_preview TEXT NOT NULL,
                first_seen_ms INTEGER NOT NULL,
                count INTEGER NOT NULL,
                UNIQUE(campaign_id, signature),
                FOREIGN KEY(campaign_id) REFERENCES campaigns(id) ON DELETE CASCADE
            )",
            [],
        )?;

        conn.execute(
            "CREATE TABLE IF NOT EXISTS coverage_snapshots (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                campaign_id TEXT NOT NULL,
                target_id TEXT NOT NULL,
                ts_ms INTEGER NOT NULL,
                coverage_json TEXT NOT NULL,
                FOREIGN KEY(campaign_id) REFERENCES campaigns(id) ON DELETE CASCADE
            )",
            [],
        )?;

        conn.execute(
            "CREATE TABLE IF NOT EXISTS corpus_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                campaign_id TEXT NOT NULL,
                ts_ms INTEGER NOT NULL,
                target_id TEXT NOT NULL,
                action TEXT NOT NULL,
                details_json TEXT NOT NULL,
                FOREIGN KEY(campaign_id) REFERENCES campaigns(id) ON DELETE CASCADE
            )",
            [],
        )?;

        Ok(())
    }

    pub fn create_campaign(
        &self,
        manifest: &ArenaManifest,
        started_at_ms: i64,
        duration_limit_secs: u64,
    ) -> Result<String, StoreError> {
        let id = Uuid::new_v4().to_string();
        let manifest_json = serde_json::to_string(manifest)?;
        self.conn.execute(
            "INSERT INTO campaigns (id, name, started_at_ms, ended_at_ms, state, manifest_json, duration_limit_secs)
             VALUES (?1, ?2, ?3, NULL, ?4, ?5, ?6)",
            params![id, manifest.campaign_name, started_at_ms, CampaignState::Idle.as_str(), manifest_json, duration_limit_secs],
        )?;
        Ok(id)
    }

    pub fn update_campaign_state(
        &self,
        campaign_id: &str,
        state: CampaignState,
        ended_at_ms: Option<i64>,
    ) -> Result<(), StoreError> {
        let rows = self.conn.execute(
            "UPDATE campaigns SET state = ?2, ended_at_ms = ?3 WHERE id = ?1",
            params![campaign_id, state.as_str(), ended_at_ms],
        )?;
        if rows == 0 {
            return Err(StoreError::NotFound(campaign_id.to_string()));
        }
        Ok(())
    }

    pub fn append_snapshot(
        &self,
        campaign_id: &str,
        ts_ms: i64,
        elapsed_secs: u64,
        agg: &AggregateTelemetry,
        workers: &[WorkerTelemetry],
    ) -> Result<(), StoreError> {
        let aggregate_json = serde_json::to_string(agg)?;
        let workers_json = serde_json::to_string(workers)?;
        self.conn.execute(
            "INSERT INTO telemetry_snapshots (campaign_id, ts_ms, elapsed_secs, aggregate_json, workers_json)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![campaign_id, ts_ms, elapsed_secs, aggregate_json, workers_json],
        )?;
        Ok(())
    }

    pub fn upsert_crash(&self, campaign_id: &str, crash: &CrashRecord) -> Result<bool, StoreError> {
        let existing: Option<i64> = self.conn
            .query_row(
                "SELECT count FROM crashes WHERE campaign_id = ?1 AND signature = ?2",
                params![campaign_id, crash.signature],
                |row| row.get(0),
            )
            .optional()?;

        match existing {
            Some(_) => {
                self.conn.execute(
                    "UPDATE crashes SET count = count + 1 WHERE campaign_id = ?1 AND signature = ?2",
                    params![campaign_id, crash.signature],
                )?;
                Ok(false)
            }
            None => {
                self.conn.execute(
                    "INSERT INTO crashes (id, campaign_id, signature, target_id, lane_id, host_id, severity, is_security_impact, error_kind, top_frame, reproducibility_pct, false_crash_risk, artifact_path, minimized_path, culprit_commit, stack_trace, payload_hex_preview, first_seen_ms, count)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19)",
                    params![
                        crash.id,
                        campaign_id,
                        crash.signature,
                        crash.target_id,
                        crash.lane_id,
                        crash.host_id,
                        crash.severity,
                        crash.is_security_impact as i64,
                        crash.error_kind,
                        crash.top_frame,
                        crash.reproducibility_pct,
                        crash.false_crash_risk,
                        crash.artifact_path,
                        crash.minimized_path,
                        crash.culprit_commit,
                        crash.stack_trace,
                        crash.payload_hex_preview,
                        crash.first_seen_ms,
                        crash.count
                    ],
                )?;
                Ok(true)
            }
        }
    }

    pub fn update_crash_triage(
        &self,
        crash_id: &str,
        reproducibility_pct: Option<f64>,
        false_crash_risk: Option<&str>,
        minimized_path: Option<&str>,
        culprit_commit: Option<&str>,
    ) -> Result<(), StoreError> {
        let rows = self.conn.execute(
            "UPDATE crashes SET
                reproducibility_pct = COALESCE(?2, reproducibility_pct),
                false_crash_risk = COALESCE(?3, false_crash_risk),
                minimized_path = COALESCE(?4, minimized_path),
                culprit_commit = COALESCE(?5, culprit_commit)
             WHERE id = ?1",
            params![crash_id, reproducibility_pct, false_crash_risk, minimized_path, culprit_commit],
        )?;
        if rows == 0 {
            return Err(StoreError::NotFound(crash_id.to_string()));
        }
        Ok(())
    }

    pub fn list_crashes(&self, campaign_id: &str) -> Result<Vec<CrashRecord>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, signature, target_id, lane_id, host_id, severity, is_security_impact, error_kind, top_frame,
                    reproducibility_pct, false_crash_risk, artifact_path, minimized_path, culprit_commit,
                    stack_trace, payload_hex_preview, first_seen_ms, count
             FROM crashes WHERE campaign_id = ?1",
        )?;
        let rows = stmt.query_map(params![campaign_id], |row| {
            Ok(CrashRecord {
                id: row.get(0)?,
                signature: row.get(1)?,
                target_id: row.get(2)?,
                lane_id: row.get(3)?,
                host_id: row.get(4)?,
                severity: row.get(5)?,
                is_security_impact: row.get::<_, i64>(6)? != 0,
                error_kind: row.get(7)?,
                top_frame: row.get(8)?,
                reproducibility_pct: row.get(9)?,
                false_crash_risk: row.get(10)?,
                artifact_path: row.get(11)?,
                minimized_path: row.get(12)?,
                culprit_commit: row.get(13)?,
                stack_trace: row.get(14)?,
                payload_hex_preview: row.get(15)?,
                first_seen_ms: row.get(16)?,
                count: row.get::<_, i64>(17)? as u64,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn get_crash(&self, crash_id: &str) -> Result<Option<CrashRecord>, StoreError> {
        let rec: Option<CrashRecord> = self.conn
            .query_row(
                "SELECT id, signature, target_id, lane_id, host_id, severity, is_security_impact, error_kind, top_frame,
                        reproducibility_pct, false_crash_risk, artifact_path, minimized_path, culprit_commit,
                        stack_trace, payload_hex_preview, first_seen_ms, count
                 FROM crashes WHERE id = ?1",
                params![crash_id],
                |row| {
                    Ok(CrashRecord {
                        id: row.get(0)?,
                        signature: row.get(1)?,
                        target_id: row.get(2)?,
                        lane_id: row.get(3)?,
                        host_id: row.get(4)?,
                        severity: row.get(5)?,
                        is_security_impact: row.get::<_, i64>(6)? != 0,
                        error_kind: row.get(7)?,
                        top_frame: row.get(8)?,
                        reproducibility_pct: row.get(9)?,
                        false_crash_risk: row.get(10)?,
                        artifact_path: row.get(11)?,
                        minimized_path: row.get(12)?,
                        culprit_commit: row.get(13)?,
                        stack_trace: row.get(14)?,
                        payload_hex_preview: row.get(15)?,
                        first_seen_ms: row.get(16)?,
                        count: row.get::<_, i64>(17)? as u64,
                    })
                },
            )
            .optional()?;
        Ok(rec)
    }

    pub fn append_coverage_snapshot(
        &self,
        campaign_id: &str,
        target_id: &str,
        ts_ms: i64,
        coverage_json: &str,
    ) -> Result<(), StoreError> {
        self.conn.execute(
            "INSERT INTO coverage_snapshots (campaign_id, target_id, ts_ms, coverage_json)
             VALUES (?1, ?2, ?3, ?4)",
            params![campaign_id, target_id, ts_ms, coverage_json],
        )?;
        Ok(())
    }

    pub fn append_corpus_event(
        &self,
        campaign_id: &str,
        ts_ms: i64,
        target_id: &str,
        action: &str,
        details_json: &str,
    ) -> Result<(), StoreError> {
        self.conn.execute(
            "INSERT INTO corpus_events (campaign_id, ts_ms, target_id, action, details_json)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![campaign_id, ts_ms, target_id, action, details_json],
        )?;
        Ok(())
    }

    pub fn list_campaigns(&self) -> Result<Vec<CampaignHeader>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, name, started_at_ms, ended_at_ms, state, duration_limit_secs
             FROM campaigns ORDER BY started_at_ms DESC",
        )?;
        let rows = stmt.query_map([], |row| {
            let state_str: String = row.get(4)?;
            let state = Self::parse_campaign_state(&state_str)
                .map_err(|e| rusqlite::Error::FromSqlConversionFailure(4, rusqlite::types::Type::Text, Box::new(e)))?;
            Ok(CampaignHeader {
                id: row.get(0)?,
                name: row.get(1)?,
                started_at_ms: row.get(2)?,
                ended_at_ms: row.get(3)?,
                state,
                duration_limit_secs: row.get::<_, i64>(5)? as u64,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    fn parse_campaign_state(s: &str) -> Result<CampaignState, StoreError> {
        match s {
            "idle" => Ok(CampaignState::Idle),
            "running" => Ok(CampaignState::Running),
            "paused" => Ok(CampaignState::Paused),
            "stopping" => Ok(CampaignState::Stopping),
            "completed" => Ok(CampaignState::Completed),
            "replaying" => Ok(CampaignState::Replaying),
            other => Err(StoreError::NotFound(format!("unknown campaign state: {other}"))),
        }
    }

    pub fn load_replay(&self, campaign_id: &str, limit: Option<usize>) -> Result<CampaignReplay, StoreError> {
        let header: CampaignHeader = self.conn.query_row(
            "SELECT id, name, started_at_ms, ended_at_ms, state, duration_limit_secs
             FROM campaigns WHERE id = ?1",
            params![campaign_id],
            |row| {
                let state_str: String = row.get(4)?;
                let state = Self::parse_campaign_state(&state_str)
                    .map_err(|e| rusqlite::Error::FromSqlConversionFailure(4, rusqlite::types::Type::Text, Box::new(e)))?;
                Ok(CampaignHeader {
                    id: row.get(0)?,
                    name: row.get(1)?,
                    started_at_ms: row.get(2)?,
                    ended_at_ms: row.get(3)?,
                    state,
                    duration_limit_secs: row.get::<_, i64>(5)? as u64,
                })
            },
        )?;

        let manifest_json: String = self.conn.query_row(
            "SELECT manifest_json FROM campaigns WHERE id = ?1",
            params![campaign_id],
            |row| row.get(0),
        )?;
        let manifest: Option<ArenaManifest> = serde_json::from_str(&manifest_json).ok();

        let mut snapshots = Vec::new();
        let mut stmt = self.conn.prepare(
            "SELECT ts_ms, elapsed_secs, aggregate_json, workers_json
             FROM telemetry_snapshots WHERE campaign_id = ?1 ORDER BY ts_ms ASC",
        )?;
        let rows = stmt.query_map(params![campaign_id], |row| {
            let ts_ms: i64 = row.get(0)?;
            let elapsed_secs: i64 = row.get(1)?;
            let aggregate_json: String = row.get(2)?;
            let workers_json: String = row.get(3)?;
            Ok((ts_ms, elapsed_secs, aggregate_json, workers_json))
        })?;
        for r in rows {
            let (ts_ms, elapsed_secs, aggregate_json, workers_json) = r?;
            let aggregate: AggregateTelemetry = serde_json::from_str(&aggregate_json)?;
            let workers: Vec<WorkerTelemetry> = serde_json::from_str(&workers_json)?;
            snapshots.push(TelemetryPoint {
                ts_ms,
                elapsed_secs: elapsed_secs as u64,
                aggregate,
                workers,
            });
        }
        if let Some(lim) = limit {
            snapshots.truncate(lim);
        }

        let crashes = self.list_crashes(campaign_id)?;

        Ok(CampaignReplay {
            header,
            manifest,
            snapshots,
            crashes,
        })
    }

    pub fn diff_campaigns(&self, base_id: &str, compare_id: &str) -> Result<CampaignDiff, StoreError> {
        let base = self.load_replay(base_id, None)?;
        let cmp = self.load_replay(compare_id, None)?;

        let base_peak_cov = base.snapshots.iter().map(|s| s.aggregate.cov_edges).max().unwrap_or(0);
        let compare_peak_cov = cmp.snapshots.iter().map(|s| s.aggregate.cov_edges).max().unwrap_or(0);

        let base_peak_ft = base.snapshots.iter().map(|s| s.aggregate.features).max().unwrap_or(0);
        let cmp_peak_ft = cmp.snapshots.iter().map(|s| s.aggregate.features).max().unwrap_or(0);

        let base_peak_eps = base.snapshots.iter().map(|s| s.aggregate.execs_per_sec).fold(0.0_f64, f64::max);
        let cmp_peak_eps = cmp.snapshots.iter().map(|s| s.aggregate.execs_per_sec).fold(0.0_f64, f64::max);

        let base_crashes = base.crashes.len() as i64;
        let cmp_crashes = cmp.crashes.len() as i64;

        Ok(CampaignDiff {
            base_id: base_id.to_string(),
            compare_id: compare_id.to_string(),
            peak_cov_delta: compare_peak_cov as i64 - base_peak_cov as i64,
            peak_features_delta: cmp_peak_ft as i64 - base_peak_ft as i64,
            peak_execs_per_sec_delta: cmp_peak_eps - base_peak_eps,
            unique_crashes_delta: cmp_crashes - base_crashes,
            base_peak_cov,
            compare_peak_cov,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::{EngineKind, Language, LaneSpec, TargetSpec};
    use crate::protocol::{AnomalyFlag, AnomalyKind, WorkerState};
    use std::path::PathBuf;

    fn make_manifest() -> ArenaManifest {
        ArenaManifest {
            schema_version: 1,
            campaign_name: "test campaign".to_string(),
            run_dir: PathBuf::from("runs"),
            source_root: PathBuf::from("src"),
            git_commit: Some("abc123".to_string()),
            targets: vec![TargetSpec {
                id: "t1".to_string(),
                name: "Target One".to_string(),
                language: Language::Rust,
                harness_path: PathBuf::from("harness.rs"),
                binary_path: None,
                corpus_dir: PathBuf::from("corpus"),
                dict_path: None,
                source_files: vec![],
                lanes: vec![LaneSpec {
                    id: "l1".to_string(),
                    engine: EngineKind::CargoFuzz,
                    sanitizer: "asan".to_string(),
                    binary_path: None,
                    extra_args: vec![],
                }],
                static_reachability: None,
                static_blockers: vec![],
            }],
        }
    }

    fn make_agg(cov: u64, features: u64, eps: f64, crashes: u64) -> AggregateTelemetry {
        AggregateTelemetry {
            execs_per_sec: eps,
            total_execs: 1000,
            cov_edges: cov,
            features,
            corpus_count: 100,
            corpus_bytes: 1024,
            unique_crashes: crashes,
            stability_pct: 99.0,
            plateau_secs: 0,
            anomalies: vec![AnomalyFlag {
                kind: AnomalyKind::Plateau,
                severity: "info".to_string(),
                worker_id: None,
                message: "test".to_string(),
                ts_ms: 0,
            }],
        }
    }

    fn make_worker() -> WorkerTelemetry {
        WorkerTelemetry {
            worker_id: "w1".to_string(),
            host_id: "h1".to_string(),
            target_id: "t1".to_string(),
            lane_id: "l1".to_string(),
            engine: EngineKind::CargoFuzz,
            language: Language::Rust,
            state: WorkerState::Running,
            execs_per_sec: 500.0,
            total_execs: 500,
            cov_edges: 250,
            features: 50,
            corpus_count: 50,
            corpus_bytes: 512,
            rss_mb: 128.0,
            cpu_pct: 50.0,
            stability_pct: 99.0,
            oom_count: 0,
            timeout_count: 0,
            leak_count: 0,
        }
    }

    fn make_crash(id: &str, sig: &str) -> CrashRecord {
        CrashRecord {
            id: id.to_string(),
            signature: sig.to_string(),
            target_id: "t1".to_string(),
            lane_id: "l1".to_string(),
            host_id: "h1".to_string(),
            severity: "high".to_string(),
            is_security_impact: true,
            error_kind: "segfault".to_string(),
            top_frame: "main".to_string(),
            reproducibility_pct: 100.0,
            false_crash_risk: "low".to_string(),
            artifact_path: "/tmp/artifact".to_string(),
            minimized_path: None,
            culprit_commit: None,
            stack_trace: "stack".to_string(),
            payload_hex_preview: "deadbeef".to_string(),
            first_seen_ms: 1000,
            count: 1,
        }
    }

    #[test]
    fn test_open_in_memory() {
        let store = CampaignStore::open_in_memory().expect("should open in-memory store");
        let campaigns = store.list_campaigns().expect("should list campaigns");
        assert!(campaigns.is_empty());
    }

    #[test]
    fn test_create_campaign() {
        let store = CampaignStore::open_in_memory().expect("should open");
        let manifest = make_manifest();
        let id = store
            .create_campaign(&manifest, 1000, 3600)
            .expect("should create campaign");
        assert!(!id.is_empty());

        let campaigns = store.list_campaigns().expect("should list");
        assert_eq!(campaigns.len(), 1);
        assert_eq!(campaigns[0].id, id);
        assert_eq!(campaigns[0].name, "test campaign");
        assert_eq!(campaigns[0].started_at_ms, 1000);
        assert_eq!(campaigns[0].state, CampaignState::Idle);
        assert_eq!(campaigns[0].duration_limit_secs, 3600);
    }

    #[test]
    fn test_append_snapshot() {
        let store = CampaignStore::open_in_memory().expect("should open");
        let manifest = make_manifest();
        let id = store.create_campaign(&manifest, 1000, 3600).expect("create");

        let agg = make_agg(100, 10, 500.0, 0);
        let workers = vec![make_worker()];
        store
            .append_snapshot(&id, 2000, 1, &agg, &workers)
            .expect("append snapshot");

        let replay = store.load_replay(&id, None).expect("load replay");
        assert_eq!(replay.snapshots.len(), 1);
        assert_eq!(replay.snapshots[0].ts_ms, 2000);
        assert_eq!(replay.snapshots[0].elapsed_secs, 1);
        assert_eq!(replay.snapshots[0].aggregate.cov_edges, 100);
        assert_eq!(replay.snapshots[0].workers.len(), 1);
    }

    #[test]
    fn test_crash_dedup_upsert() {
        let store = CampaignStore::open_in_memory().expect("should open");
        let manifest = make_manifest();
        let id = store.create_campaign(&manifest, 1000, 3600).expect("create");

        let crash = make_crash("crash1", "sig1");
        let inserted = store.upsert_crash(&id, &crash).expect("upsert 1");
        assert!(inserted, "first upsert should insert");

        let inserted2 = store.upsert_crash(&id, &crash).expect("upsert 2");
        assert!(!inserted2, "second upsert should dedup");

        let crashes = store.list_crashes(&id).expect("list crashes");
        assert_eq!(crashes.len(), 1);
        assert_eq!(crashes[0].count, 2);
    }

    #[test]
    fn test_update_crash_triage() {
        let store = CampaignStore::open_in_memory().expect("should open");
        let manifest = make_manifest();
        let id = store.create_campaign(&manifest, 1000, 3600).expect("create");

        let crash = make_crash("crash1", "sig1");
        store.upsert_crash(&id, &crash).expect("upsert");

        store
            .update_crash_triage("crash1", Some(80.0), Some("medium"), Some("/tmp/min"), Some("commit123"))
            .expect("triage");

        let rec = store.get_crash("crash1").expect("get crash").expect("should exist");
        assert_eq!(rec.reproducibility_pct, 80.0);
        assert_eq!(rec.false_crash_risk, "medium");
        assert_eq!(rec.minimized_path.as_deref(), Some("/tmp/min"));
        assert_eq!(rec.culprit_commit.as_deref(), Some("commit123"));
    }

    #[test]
    fn test_load_replay() {
        let store = CampaignStore::open_in_memory().expect("should open");
        let manifest = make_manifest();
        let id = store.create_campaign(&manifest, 1000, 3600).expect("create");

        let agg = make_agg(200, 20, 600.0, 1);
        let workers = vec![make_worker()];
        store.append_snapshot(&id, 2000, 1, &agg, &workers).expect("snapshot");

        let crash = make_crash("crash1", "sig1");
        store.upsert_crash(&id, &crash).expect("crash");

        let replay = store.load_replay(&id, None).expect("replay");
        assert_eq!(replay.header.id, id);
        assert_eq!(replay.header.name, "test campaign");
        assert!(replay.manifest.is_some());
        assert_eq!(replay.snapshots.len(), 1);
        assert_eq!(replay.crashes.len(), 1);
        assert_eq!(replay.crashes[0].signature, "sig1");
    }

    #[test]
    fn test_diff_campaigns() {
        let store = CampaignStore::open_in_memory().expect("should open");
        let manifest = make_manifest();

        let base_id = store.create_campaign(&manifest, 1000, 3600).expect("base");
        let compare_id = store.create_campaign(&manifest, 2000, 3600).expect("compare");

        let base_agg = make_agg(100, 10, 500.0, 1);
        store.append_snapshot(&base_id, 1500, 1, &base_agg, &[]).expect("base snap");

        let compare_agg = make_agg(200, 20, 600.0, 3);
        store.append_snapshot(&compare_id, 2500, 1, &compare_agg, &[]).expect("compare snap");

        let crash1 = make_crash("c1", "s1");
        store.upsert_crash(&base_id, &crash1).expect("base crash");

        let crash2 = make_crash("c2", "s2");
        store.upsert_crash(&compare_id, &crash2).expect("compare crash");
        store.upsert_crash(&compare_id, &crash2).expect("compare crash dup");

        let diff = store.diff_campaigns(&base_id, &compare_id).expect("diff");
        assert_eq!(diff.base_id, base_id);
        assert_eq!(diff.compare_id, compare_id);
        assert_eq!(diff.base_peak_cov, 100);
        assert_eq!(diff.compare_peak_cov, 200);
        assert_eq!(diff.peak_cov_delta, 100);
        assert_eq!(diff.peak_features_delta, 10);
        assert!((diff.peak_execs_per_sec_delta - 100.0).abs() < f64::EPSILON);
        assert_eq!(diff.unique_crashes_delta, 0);
    }
}
