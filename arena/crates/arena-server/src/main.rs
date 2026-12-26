#![forbid(unsafe_code)]

mod assets;
mod auth;
mod diagnostics_routes;
mod hub_agents;
mod v3_routes;
mod providers_routes;
mod queue_routes;
mod routes;
mod advisor_routes;
mod mopt_routes;
mod bandit_routes;
mod dedup_routes;
mod forecast_routes;
mod genealogy_routes;
mod ensemble_routes;
mod slo_routes;
mod triage_routes;
mod taint_grammar_routes;
mod cmin_frame_routes;
mod anomaly_dict_routes;
mod solver_sched_routes;
mod recipe_stopping_routes;
mod hybrid_policy_routes;
mod novelty_repro_routes;
mod diversity_roi_routes;
mod profiler_ddmin_routes;
mod seq_entropic_routes;
mod wave_ad_routes;
mod wave_af_routes;
mod wave_ag_routes;
#[cfg(test)]
mod wave_ae_contract_tests;

mod stats_routes;
mod energy_routes;
mod forensics_routes;
mod patch_routes;
mod studio_routes;
mod state;
mod ws;

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use arena_core::format_hex_preview;
use arena_core::{
    ArenaManifest, CampaignStore, ControlCommand, CrashSummary, LogLine, QueueSource,
    TelemetryAggregator, WsServerMsg,
};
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

    /// Directory to watch and ingest into the Arena target queue (repeatable).
    #[arg(long = "watch")]
    watch: Vec<PathBuf>,

    /// Launch Unified Studio in Create mode (safe without --dangerously-execute-created-code).
    #[arg(long, default_value_t = false)]
    studio: bool,

    /// Initial UI mode: "create" or "arena".
    #[arg(long)]
    mode: Option<String>,
}

/// Validates CLI arguments and determines which server mode to run.
fn validate_startup(cli: &Cli) -> Result<ServerMode, (i32, String)> {
    let has_manifest = cli.manifest.is_some();
    let has_replay = cli.replay.is_some();
    let has_watch = !cli.watch.is_empty();
    let is_studio = cli.studio || cli.mode.as_deref() == Some("create");

    if has_manifest && has_replay {
        return Err((
            2,
            "specify at most one of --manifest or --replay".to_string(),
        ));
    }

    if has_replay && has_watch {
        return Err((
            2,
            "specify at most one of --replay or --watch".to_string(),
        ));
    }

    if !has_manifest && !has_replay && !has_watch && !is_studio {
        return Err((
            2,
            "exactly one of --manifest, --replay, or --watch is required".to_string(),
        ));
    }

    if (has_manifest || has_watch) && !cli.dangerously_execute_created_code {
        return Err((
            2,
            "SECURITY REFUSAL: --manifest/--watch requires --dangerously-execute-created-code"
                .to_string(),
        ));
    }

    if has_manifest || has_watch {
        Ok(ServerMode::Live)
    } else if has_replay {
        Ok(ServerMode::Replay)
    } else {
        Ok(ServerMode::Studio)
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

/// Registers a watch directory as a queue source, discovers initial harnesses,
/// and spawns a lightweight polling loop that rescans for newly created scripts.
async fn register_watch_source(state: &AppState, dir: &Path) {
    let dir_str = dir.to_string_lossy().to_string();
    let corpus_root = dir.to_path_buf();

    let ts = now_ms();
    let src = QueueSource {
        id: dir_str.clone(),
        path: dir_str.clone(),
        label: dir_str.clone(),
        watch_enabled: true,
        last_scan_ms: ts,
        discovered_count: 0,
        created_at_ms: ts,
    };

    {
        let store = state.store.lock().await;
        if let Err(err) = store.upsert_queue_source(&src) {
            tracing::warn!(dir = %dir_str, %err, "failed to register queue source");
            return;
        }
    }

    let initial = arena_runner::discover_harnesses_in_dir(dir, &src.id, &src.label, &corpus_root);
    let mut known_ids: HashSet<String> = HashSet::new();
    if !initial.is_empty() {
        let store = state.store.lock().await;
        for harness in &initial {
            known_ids.insert(harness.id.clone());
            if let Err(err) = store.upsert_queue_item(harness) {
                tracing::warn!(dir = %dir_str, %err, "failed to upsert initial harness");
            }
        }
    }

    let state_clone = state.clone();
    let watch_dir = dir.to_path_buf();
    let source_id = src.id.clone();
    let source_label = src.label.clone();
    let corpus_root = corpus_root.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(5));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Skip the immediate first tick; initial discovery already ran.
        interval.tick().await;
        loop {
            interval.tick().await;
            let discovered = arena_runner::discover_harnesses_in_dir(
                &watch_dir,
                &source_id,
                &source_label,
                &corpus_root,
            );
            if discovered.is_empty() {
                continue;
            }
            let mut new_count = 0usize;
            {
                let store = state_clone.store.lock().await;
                for harness in &discovered {
                    match store.upsert_queue_item(harness) {
                        Ok(()) => {
                            if known_ids.insert(harness.id.clone()) {
                                new_count += 1;
                            }
                        }
                        Err(err) => {
                            tracing::warn!(dir = %watch_dir.display(), %err, "failed to upsert discovered harness");
                        }
                    }
                }
            }
            if new_count > 0 {
                let snapshot_opt = {
                    let store = state_clone.store.lock().await;
                    store.load_queue_snapshot().ok()
                };
                if let Some(snapshot) = snapshot_opt {
                    state_clone.broadcast(WsServerMsg::QueueUpdated { snapshot });
                }
            }
        }
    });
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
    tracing::info!(mode = match mode { ServerMode::Live => "live", ServerMode::Replay => "replay", ServerMode::Studio => "studio" }, ?auth, "arena server starting");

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

    let store = match CampaignStore::open(db_path.as_path()) {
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
    let mut initial_hosts = std::collections::HashMap::new();
    initial_hosts.insert("local".to_string(), v3_routes::detect_local_host_status(workers));
    let fleet_hosts = Arc::new(tokio::sync::RwLock::new(initial_hosts));
    let diag_path = db_path.parent().map(|p| p.join("arena_diagnostics.jsonl"));
    let diagnostics = Arc::new(arena_core::DiagnosticsLog::with_default_capacity(diag_path));
    let models_cache = Arc::new(tokio::sync::RwLock::new(std::collections::HashMap::new()));

    let provider_store = Arc::new(arena_core::ProviderStore::new(
        arena_core::default_config_dir(),
    ));
    let build_pool = Arc::new(arena_runner::BuildPool::new(4));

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
        provider_store,
        diagnostics,
        models_cache,
        build_pool,
        started_at: std::time::Instant::now(),
        ensemble_shutdown_tx: Arc::new(tokio::sync::Mutex::new(None)),
        exec_enabled: mode == ServerMode::Live && cli.dangerously_execute_created_code,
        studio_state: Arc::new(tokio::sync::RwLock::new(arena_core::StudioStateSnapshot {
            mode: if mode == ServerMode::Studio {
                arena_core::StudioMode::Create
            } else {
                arena_core::StudioMode::Arena
            },
            exec_enabled: mode == ServerMode::Live && cli.dangerously_execute_created_code,
            ..Default::default()
        })),
        studio_active_job: Arc::new(tokio::sync::Mutex::new(None)),
    };

    if mode == ServerMode::Live {
        if let Some(manifest_path) = cli.manifest.clone() {
            let manifest = match ArenaManifest::load_from_path(manifest_path.as_path()) {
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
                let mut lanes: Vec<EnsembleLaneDir> = Vec::new();
                for t in manifest.targets.iter().filter(|t| t.effective_lanes().len() >= 2) {
                    for (lane_idx, lane) in t.effective_lanes().into_iter().enumerate() {
                        let (corpus_dir, import_dir) = if lane.engine == arena_core::EngineKind::AflPp {
                            let safe_wid: String = format!("{}-{}", t.id, lane.id)
                                .chars()
                                .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
                                .collect();
                            let base = work_root.join("workers").join(&safe_wid);
                            (base.join("afl-out/default/queue"), base.join("afl-out/arena_sync/queue"))
                        } else {
                            let lane_dir = work_root.join("ensemble").join(&t.id).join(&lane.id);
                            let _ = std::fs::create_dir_all(&lane_dir);
                            let cd = if lane_idx == 0 { t.corpus_dir.clone() } else { lane_dir };
                            (cd, t.corpus_dir.clone())
                        };
                        lanes.push(EnsembleLaneDir {
                            target_id: t.id.clone(),
                            lane_id: lane.id.clone(),
                            corpus_dir,
                            import_dir,
                        });
                    }
                }
                let (ens_tx, mut ens_rx) = tokio::sync::mpsc::channel::<WsServerMsg>(64);
                let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
                *state.ensemble_shutdown_tx.lock().await = Some(shutdown_tx);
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
        let _ = state.store.lock().await.update_campaign_state(&cid, arena_core::CampaignState::Running, None);
            }
        }

        for dir in &cli.watch {
            if dir.exists() {
                register_watch_source(&state, dir).await;
            } else {
                tracing::warn!(dir = %dir.display(), "watch directory does not exist; skipping");
            }
        }
    } else if mode == ServerMode::Replay {
        let replay_opt = {
            let store = state.store.lock().await;
            store
                .list_campaigns()
                .ok()
                .and_then(|list| list.into_iter().next())
                .and_then(|c| store.load_replay(&c.id, None).ok())
        };
        if let Some(replay) = replay_opt {
            state.manifest = replay.manifest.map(Arc::new);
            state.set_campaign_id(replay.header.id.clone()).await;
            if let Some(last_snap) = replay.snapshots.last() {
                let mut agg = state.aggregator.lock().await;
                for w in &last_snap.workers {
                    agg.ingest_worker(w.clone(), now_ms());
                }

                // Replay persisted coverage snapshots into the in-memory coverage cache.
                {
                    let loader = state.store.lock().await;
                    match loader.load_latest_coverage_snapshots(&replay.header.id) {
                        Ok(snapshots) => {
                            let mut cache = state.coverage_cache.write().await;
                            for (target_id, cov_json) in snapshots {
                                if let Ok(report) = serde_json::from_str::<
                                    arena_runner::coverage::TargetCoverageReport,
                                >(&cov_json)
                                {
                                    cache.insert(target_id, report);
                                }
                            }
                        }
                        Err(err) => {
                            tracing::warn!(%err, "failed to load latest coverage snapshots");
                        }
                    }
                }
            }
        }
    }

    let state = Arc::new(state);
    ws::spawn_telemetry_loop(state.clone());
    v3_routes::spawn_local_fleet_loop(state.clone());
    v3_routes::spawn_auto_coverage_loop(state.clone());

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
            if let Some(tx) = state.ensemble_shutdown_tx.lock().await.take() { let _ = tx.send(()); }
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
            watch: Vec::new(),
            studio: false,
            mode: None,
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
    #[test]
    fn studio_mode_allows_without_danger_flag() {
        let mut cli = cli_with("127.0.0.1", false, false, false, None);
        cli.studio = true;
        assert!(validate_startup(&cli).is_ok());
    }

    #[test]
    fn studio_mode_create_flag_allows_without_danger_flag() {
        let mut cli = cli_with("127.0.0.1", false, false, false, None);
        cli.mode = Some("create".to_string());
        assert!(validate_startup(&cli).is_ok());
    }

}
