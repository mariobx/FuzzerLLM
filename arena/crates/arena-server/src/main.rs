#![forbid(unsafe_code)]

mod assets;
mod auth;
mod hub_agents;
mod routes;
mod state;
mod ws;

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use arena_core::{
    ArenaManifest, CampaignStore, ControlCommand, CrashSummary, LogLine, TelemetryAggregator,
    WsServerMsg,
};
use arena_core::format_hex_preview;
use arena_runner::{
    EnsembleCoordinator, EnsembleLaneDir, PythonBridge, PythonBridgeConfig, RunnerOutputEvent,
    SandboxLimits, WorkerPool,
};
use clap::Parser;
use tokio::sync::broadcast;
use tokio::sync::Mutex;

use crate::state::{AppState, AuthConfig, ServerMode};

/// FuzzerLLM Arena Server
#[derive(Parser, Debug)]
#[command(name = "fuzzerllm-arena", version, about = "FuzzerLLM Arena Server")]
struct Cli {
    /// Path to a campaign manifest JSON file.
    #[arg(long)]
    manifest: Option<PathBuf>,

    /// Path to a replay recording to serve.
    #[arg(long)]
    replay: Option<PathBuf>,

    /// Allow execution of code produced by created targets.
    #[arg(long, default_value_t = false)]
    dangerously_execute_created_code: bool,

    /// Host interface to bind the HTTP server to.
    #[arg(long, default_value = "127.0.0.1")]
    host: String,

    /// TCP port to bind the HTTP server to.
    #[arg(long, default_value_t = 8787)]
    port: u16,

    /// Shared auth token; falls back to a generated token when omitted.
    #[arg(long = "auth-token", env = "FUZZERLLM_ARENA_TOKEN")]
    auth_token: Option<String>,

    /// Campaign duration limit in seconds.
    #[arg(long, default_value_t = 600)]
    duration: u64,

    /// Number of worker processes to spawn (0 = auto).
    #[arg(long, default_value_t = 0)]
    workers: usize,

    /// Per-worker memory limit in megabytes.
    #[arg(long = "mem-limit-mb", default_value_t = 2048)]
    mem_limit_mb: u64,

    /// Path to the SQLite campaign database.
    #[arg(long)]
    db: Option<PathBuf>,

    /// Automatically start the campaign on startup.
    #[arg(long, default_value_t = false)]
    autostart: bool,
}

/// Validates CLI arguments and determines which server mode to run.
fn validate_startup(cli: &Cli) -> Result<ServerMode, (i32, String)> {
    let has_manifest = cli.manifest.is_some();
    let has_replay = cli.replay.is_some();

    if has_manifest && has_replay {
        return Err((
            2,
            "specify at most one of --manifest or --replay".to_string(),
        ));
    }

    if !has_manifest && !has_replay {
        return Err((
            2,
            "exactly one of --manifest or --replay is required".to_string(),
        ));
    }

    if has_manifest && !cli.dangerously_execute_created_code {
        return Err((
            2,
            "SECURITY REFUSAL: --manifest requires --dangerously-execute-created-code".to_string(),
        ));
    }

    if has_manifest {
        Ok(ServerMode::Live)
    } else {
        Ok(ServerMode::Replay)
    }
}

/// Resolves the authentication configuration for the running server.
fn setup_auth(cli: &Cli) -> AuthConfig {
    if !auth::is_loopback_host(&cli.host) {
        if let Some(token) = &cli.auth_token {
            if !token.trim().is_empty() {
                return AuthConfig::new(true, Some(token.clone()));
            }
        }

        let generated = auth::generate_auth_token();
        eprintln!("ARENA AUTH TOKEN: {generated}");
        return AuthConfig::new(true, Some(generated));
    }

    if let Some(token) = &cli.auth_token {
        if !token.trim().is_empty() {
            return AuthConfig::new(true, Some(token.clone()));
        }
    }

    AuthConfig::new(false, None)
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn default_db_path() -> PathBuf {
    std::env::temp_dir().join("fuzzerllm-arena/arena_campaign.sqlite3")
}

async fn run_event_loop(
    mut event_rx: tokio::sync::mpsc::Receiver<RunnerOutputEvent>,
    state: AppState,
    aggregator: Arc<Mutex<TelemetryAggregator>>,
    campaign_id: String,
) {
    while let Some(event) = event_rx.recv().await {
        match event {
            RunnerOutputEvent::Telemetry(sample) => {
                let now_ms = now_ms();
                aggregator.lock().await.ingest_worker(sample, now_ms);
            }
            RunnerOutputEvent::Log(line) => {
                state.push_log(line).await;
            }
            RunnerOutputEvent::CrashArtifact {
                worker_id: _,
                target_id,
                lane_id,
                artifact_path,
                log_tail,
            } => {
                let parsed = arena_core::parse_crash_trace(&log_tail);
                let bytes = match &artifact_path {
                    Some(path) => std::fs::read(path).unwrap_or_default(),
                    None => Vec::new(),
                };
                let artifact_path_str = artifact_path
                    .clone()
                    .map(|p| p.to_string_lossy().to_string())
                    .unwrap_or_default();
                let record = arena_core::CrashRecord {
                    id: parsed.signature.clone(),
                    signature: parsed.signature.clone(),
                    target_id: target_id.clone(),
                    lane_id: lane_id.clone(),
                    host_id: "local".into(),
                    severity: parsed.severity.as_str().into(),
                    is_security_impact: parsed.is_security_impact,
                    error_kind: parsed.error_kind.clone(),
                    top_frame: parsed.top_frame.clone(),
                    reproducibility_pct: 100.0,
                    false_crash_risk: "unknown".into(),
                    artifact_path: artifact_path_str,
                    minimized_path: None,
                    culprit_commit: None,
                    stack_trace: log_tail,
                    payload_hex_preview: format_hex_preview(&bytes, 16),
                    first_seen_ms: now_ms(),
                    count: 1,
                };
                let _ = state
                    .store
                    .lock()
                    .await
                    .upsert_crash(&campaign_id, &record);
                let summary = CrashSummary {
                    id: parsed.signature.clone(),
                    signature: parsed.signature,
                    target_id,
                    lane_id,
                    host_id: "local".to_string(),
                    severity: parsed.severity.as_str().to_string(),
                    is_security_impact: parsed.is_security_impact,
                    error_kind: parsed.error_kind,
                    top_frame: parsed.top_frame,
                    reproducibility_pct: 0.0,
                    false_crash_risk: "unknown".to_string(),
                    count: 1,
                    first_seen_ms: now_ms(),
                    culprit_commit: None,
                };
                state.broadcast(WsServerMsg::CrashDiscovered { crash: summary });
            }
            RunnerOutputEvent::CampaignStateChanged(_) => {}
        }
    }
}

async fn serve_until_signal() {
    let mut sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
        .expect("SIGINT");
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .expect("SIGTERM");
    tokio::select! {
        _ = sigint.recv() => {}
        _ = sigterm.recv() => {}
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_writer(std::io::stderr)
        .init();

    let cli = Cli::parse();

    let mode = match validate_startup(&cli) {
        Ok(mode) => mode,
        Err((code, msg)) => {
            eprintln!("error: {msg}");
            return ExitCode::from(code as u8);
        }
    };

    let auth = setup_auth(&cli);
    tracing::info!(mode = match mode { ServerMode::Live => "live", ServerMode::Replay => "replay" }, ?auth, "arena server starting");

    let db_path = match (&cli.replay, &cli.db) {
        (Some(path), _) => path.clone(),
        (_, Some(path)) => path.clone(),
        (_, _) => default_db_path(),
    };

    if let Some(parent) = db_path.parent() {
        if !parent.as_os_str().is_empty() {
            if let Err(err) = std::fs::create_dir_all(parent) {
                eprintln!("failed to create database directory {parent:?}: {err}");
                return ExitCode::from(1);
            }
        }
    }

    let store = match CampaignStore::open(&db_path) {
        Ok(store) => store,
        Err(err) => {
            eprintln!("failed to open campaign database at {db_path:?}: {err}");
            return ExitCode::from(1);
        }
    };

    let aggregator = TelemetryAggregator::with_defaults();
    let bridge = PythonBridge::new(PythonBridgeConfig::detect(None));
    let agent_hub = hub_agents::AgentHub::new();
    let (ws_tx, _ws_rx) = broadcast::channel::<WsServerMsg>(512);

    let workers = if cli.workers == 0 {
        std::thread::available_parallelism()
            .map(|n| n.get() / 2)
            .unwrap_or(1)
            .max(1)
    } else {
        cli.workers
    };

    let campaign_id = Arc::new(tokio::sync::RwLock::new(None));
    let log_buf = Arc::new(tokio::sync::Mutex::new(Vec::<LogLine>::new()));
    let coverage_cache = Arc::new(tokio::sync::RwLock::new(std::collections::HashMap::new()));
    let fleet_hosts = Arc::new(tokio::sync::RwLock::new(std::collections::HashMap::new()));

    let mut state = AppState {
        mode,
        auth,
        manifest: None,
        campaign_id,
        db_path,
        store: Arc::new(tokio::sync::Mutex::new(store)),
        aggregator: Arc::new(tokio::sync::Mutex::new(aggregator)),
        pool: None,
        bridge: Arc::new(bridge),
        ws_tx,
        log_buf,
        coverage_cache,
        fleet_hosts,
        max_workers: workers,
        mem_limit_mb: cli.mem_limit_mb,
        agent_hub: Arc::new(tokio::sync::Mutex::new(agent_hub)),
        started_at: std::time::Instant::now(),
    };

    if mode == ServerMode::Live {
        let manifest_path = cli
            .manifest
            .clone()
            .expect("startup validation guarantees a manifest in live mode");

        let manifest = match ArenaManifest::load_from_path(&manifest_path) {
            Ok(manifest) => Arc::new(manifest),
            Err(err) => {
                eprintln!("failed to load manifest: {err}");
                return ExitCode::from(1);
            }
        };

        state.manifest = Some(manifest.clone());

        let cid = match state
            .store
            .lock()
            .await
            .create_campaign(&manifest, now_ms(), cli.duration)
        {
            Ok(id) => id,
            Err(err) => {
                eprintln!("failed to create campaign: {err}");
                return ExitCode::from(1);
            }
        };
        state.set_campaign_id(cid.clone()).await;

        let pool_cfg = arena_runner::PoolConfig {
            host_id: "local".to_string(),
            default_workers: workers,
            limits: SandboxLimits {
                mem_limit_mb: cli.mem_limit_mb,
                ..SandboxLimits::default()
            },
            work_root: std::env::temp_dir().join("fuzzerllm-arena-work"),
        };

        let (event_tx, event_rx) = tokio::sync::mpsc::channel::<RunnerOutputEvent>(256);

        let work_root = pool_cfg.work_root.clone();
        let worker_pool = Arc::new(WorkerPool::new((*manifest).clone(), pool_cfg, event_tx));
        state.pool = Some(worker_pool.clone());

        let aggregator = state.aggregator.clone();
        let campaign_id = cid.clone();
        tokio::spawn(run_event_loop(event_rx, state.clone(), aggregator, campaign_id));

        for target in &manifest.targets {
            let bundle_dir = work_root.join("bundles").join(&target.id);
            match hub_agents::AgentHub::build_target_bundle(
                target,
                &manifest.source_root,
                &bundle_dir,
            ) {
                Ok((path, sha)) => {
                    state
                        .agent_hub
                        .lock()
                        .await
                        .bundle_cache
                        .insert(target.id.clone(), (path, sha));
                }
                Err(err) => {
                    tracing::warn!(target_id = %target.id, %err, "failed to prebuild target bundle; continuing without it");
                }
            }
        }

        let has_ensemble = manifest
            .targets
            .iter()
            .any(|t| t.effective_lanes().len() >= 2);
        if has_ensemble {
            let lanes: Vec<EnsembleLaneDir> = manifest
                .targets
                .iter()
                .filter(|t| t.effective_lanes().len() >= 2)
                .flat_map(|t| {
                    t.effective_lanes().into_iter().map(move |lane| EnsembleLaneDir {
                        target_id: t.id.clone(),
                        lane_id: lane.id.clone(),
                        corpus_dir: t.corpus_dir.clone(),
                        import_dir: t.corpus_dir.clone(),
                    })
                })
                .collect();

            let (ens_tx, mut ens_rx) = tokio::sync::mpsc::channel::<WsServerMsg>(64);
            let (_shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
            let ws_tx = state.ws_tx.clone();
            tokio::spawn(async move {
                while let Some(msg) = ens_rx.recv().await {
                    if ws_tx.send(msg).is_err() {
                        break;
                    }
                }
            });

            let coordinator = EnsembleCoordinator::default_coordinator();
            coordinator.spawn_sync_loop(lanes, 10, ens_tx, shutdown_rx);
        }

        if cli.autostart {
            let _ = worker_pool
                .handle_command(ControlCommand::Start {
                    duration_secs: cli.duration,
                    workers,
                })
                .await;
        }
    }

    let state = Arc::new(state);
    ws::spawn_telemetry_loop(state.clone());

    let addr = format!("{}:{}", cli.host, cli.port);
    let listener = match tokio::net::TcpListener::bind(&addr).await {
        Ok(listener) => listener,
        Err(err) => {
            eprintln!("failed to bind {addr}: {err}");
            return ExitCode::from(1);
        }
    };
    eprintln!("Arena server listening on http://{addr}");

    let router = routes::build_router(state.clone());

    let serve_result = tokio::select! {
        res = axum::serve(listener, router) => res,
        _ = serve_until_signal() => {
            if let Some(pool) = &state.pool {
                let _ = pool.stop_all().await;
            }
            return ExitCode::SUCCESS;
        }
    };

    match serve_result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("server error: {err}");
            ExitCode::from(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cli_with(host: &str, manifest: bool, replay: bool, danger: bool, token: Option<&str>) -> Cli {
        Cli {
            manifest: if manifest {
                Some(PathBuf::from("manifest.json"))
            } else {
                None
            },
            replay: if replay {
                Some(PathBuf::from("replay.json"))
            } else {
                None
            },
            dangerously_execute_created_code: danger,
            host: host.to_string(),
            port: 8787,
            auth_token: token.map(|s| s.to_string()),
            duration: 600,
            workers: 0,
            mem_limit_mb: 2048,
            db: None,
            autostart: false,
        }
    }

    #[test]
    fn live_mode_requires_danger_flag() {
        let cli = cli_with("127.0.0.1", true, false, false, None);
        let result = validate_startup(&cli);
        assert!(result.is_err(), "manifest without danger flag must be rejected");
        let (code, msg) = result.unwrap_err();
        assert_eq!(code, 2);
        assert!(msg.contains("SECURITY REFUSAL"), "message was: {msg}");
    }

    #[test]
    fn replay_mode_allows_without_danger_flag() {
        let cli = cli_with("127.0.0.1", false, true, false, None);
        let result = validate_startup(&cli);
        assert_eq!(result.unwrap(), ServerMode::Replay);
    }

    #[test]
    fn non_loopback_requires_auth() {
        let cli = cli_with("0.0.0.0", false, true, false, None);
        let config = setup_auth(&cli);
        assert!(config.required, "non-loopback host must require auth");
        assert!(
            config.token.as_ref().map(|t| !t.is_empty()).unwrap_or(false),
            "non-loopback host must generate a token"
        );
    }
}
