use std::collections::HashMap;
use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use tokio::sync::{broadcast, Mutex, RwLock};

use arena_core::{
    ArenaManifest, CampaignStore, DiagnosticsLog, DiagnosticLevel, LogLine, ProviderStore,
    TelemetryAggregator, WsServerMsg, HostNodeStatus,
};
use arena_runner::{BuildPool, PythonBridge, TargetCoverageReport, WorkerPool};

const LOG_BUF_CAP: usize = 400;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerMode {
    Live,
    Replay,
    Studio,
}

#[derive(Clone)]
pub struct AuthConfig {
    pub required: bool,
    pub token: Option<String>,
}

impl AuthConfig {
    pub fn new(required: bool, token: Option<String>) -> Self {
        AuthConfig { required, token }
    }
}

impl fmt::Debug for AuthConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthConfig")
            .field("required", &self.required)
            .field("token", &self.token.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

impl fmt::Display for AuthConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AuthConfig {{ required: {} }}", self.required)
    }
}

pub type ModelsCache = HashMap<String, (Instant, Vec<String>)>;

#[derive(Clone)]
pub struct AppState {
    pub mode: ServerMode,
    pub auth: AuthConfig,
    pub manifest: Option<Arc<ArenaManifest>>,
    pub campaign_id: Arc<RwLock<Option<String>>>,
    #[allow(dead_code)]
    pub db_path: PathBuf,
    pub store: Arc<Mutex<CampaignStore>>,
    pub aggregator: Arc<Mutex<TelemetryAggregator>>,
    pub pool: Option<Arc<WorkerPool>>,
    pub bridge: Arc<PythonBridge>,
    pub ws_tx: broadcast::Sender<WsServerMsg>,
    pub log_buf: Arc<Mutex<Vec<LogLine>>>,
    pub coverage_cache: Arc<RwLock<HashMap<String, TargetCoverageReport>>>,
    pub fleet_hosts: Arc<RwLock<HashMap<String, HostNodeStatus>>>,
    pub provider_store: Arc<ProviderStore>,
    pub diagnostics: Arc<DiagnosticsLog>,
    pub models_cache: Arc<RwLock<ModelsCache>>,
    #[allow(dead_code)]
    pub build_pool: Arc<BuildPool>,
    pub max_workers: usize,
    pub mem_limit_mb: u64,
    pub agent_hub: Arc<Mutex<crate::hub_agents::AgentHub>>,
    pub started_at: std::time::Instant,
    pub ensemble_shutdown_tx: Arc<Mutex<Option<tokio::sync::oneshot::Sender<()>>>>,
    pub exec_enabled: bool,
    pub studio_state: Arc<RwLock<arena_core::StudioStateSnapshot>>,
    pub studio_active_job: Arc<Mutex<Option<arena_runner::StudioJobHandle>>>,
}

impl AppState {
    pub fn is_replay(&self) -> bool {
        self.mode == ServerMode::Replay
    }
    pub fn is_exec_enabled(&self) -> bool {
        self.exec_enabled && self.mode != ServerMode::Replay
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_diagnostic(
        &self,
        level: DiagnosticLevel,
        component: impl Into<String>,
        action: impl Into<String>,
        target_id: Option<String>,
        http_status: Option<u16>,
        message: impl Into<String>,
        detail: Option<String>,
    ) {
        let _ = self.diagnostics.record(
            level,
            component,
            action,
            target_id,
            http_status,
            message,
            detail,
        );
    }

    pub fn broadcast(&self, msg: WsServerMsg) {
        // Ignore send errors: broadcast send fails when there are no active
        // receivers, which is a normal condition (e.g. before any WS client
        // has connected).
        let _ = self.ws_tx.send(msg);
    }

    pub async fn push_log(&self, line: LogLine) {
        let mut buf = self.log_buf.lock().await;
        buf.push(line);
        if buf.len() > LOG_BUF_CAP {
            let overflow = buf.len() - LOG_BUF_CAP;
            buf.drain(0..overflow);
        }
    }

    pub async fn drain_logs(&self, max_lines: usize) -> Vec<LogLine> {
        let mut buf = self.log_buf.lock().await;
        if buf.len() <= max_lines {
            std::mem::take(&mut *buf)
        } else {
            let len = buf.len();
            buf.drain((len - max_lines)..).collect()
        }
    }

    pub async fn set_campaign_id(&self, id: String) {
        *self.campaign_id.write().await = Some(id);
    }

    pub async fn campaign_id(&self) -> Option<String> {
        self.campaign_id.read().await.clone()
    }

    pub async fn set_coverage(&self, target_id: String, report: TargetCoverageReport) {
        self.coverage_cache
            .write()
            .await
            .insert(target_id, report);
    }

    #[allow(dead_code)]
    pub async fn record_host(&self, status: HostNodeStatus) {
        self.fleet_hosts
            .write()
            .await
            .insert(status.host_id.clone(), status);
    }

    #[allow(dead_code)]
    pub async fn host_count(&self) -> usize {
        self.fleet_hosts.read().await.len()
    }
}