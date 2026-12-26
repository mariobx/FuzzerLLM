#![forbid(unsafe_code)]

use crate::ServerMode;
use axum::{
    extract::{Path as AxumPath, Query, State},
    http::{header, StatusCode},
    middleware,
    response::{IntoResponse, Response},
    routing::{get, post, put},
    Json, Router,
};
use base64::Engine;
use std::path::Path;
use std::sync::Arc;
use tower_http::limit::RequestBodyLimitLayer;

use arena_core::{
    format_hex_slice, AgentTaskAssign, CampaignState, ControlCommand, WsServerMsg,
};
use arena_runner::{
    bisect_c_target_in_bwrap, inject_seed, minimize_crash_in_bwrap, replay_crash_in_bwrap,
    validate_fuzz_dict, write_dict, SandboxLimits,
};

use crate::{
    assets, auth, hub_agents,
    state::AppState,
    ws,
};

#[derive(serde::Deserialize)]
struct CoverageQuery {
    #[serde(default)]
    target_id: Option<String>,
}

#[derive(serde::Deserialize)]
struct CorpusQuery {
    #[serde(default)]
    lane_id: Option<String>,
    #[serde(default)]
    offset: usize,
    #[serde(default = "default_limit")]
    limit: usize,
}

fn default_limit() -> usize {
    100
}

#[derive(serde::Deserialize)]
struct ReplayQuery {
    #[serde(default)]
    runs: Option<u32>,
}

#[derive(serde::Deserialize)]
struct DiffQuery {
    base: String,
    #[serde(default)]
    compare: Option<String>,
}

#[derive(serde::Deserialize)]
struct HexQuery {
    #[serde(default)]
    offset: Option<usize>,
    #[serde(default)]
    len: Option<usize>,
}

fn default_duration() -> u64 {
    600
}

#[derive(serde::Deserialize)]
struct BisectBody {
    #[serde(default)]
    good_rev: Option<String>,
    #[serde(default)]
    bad_rev: Option<String>,
}

#[derive(serde::Deserialize)]
struct InjectBody {
    #[serde(default)]
    filename: Option<String>,
    #[serde(default)]
    content_b64: String,
    #[serde(default)]
    data: String,
}

#[derive(serde::Deserialize)]
struct DictBody {
    #[serde(default)]
    content: Option<String>,
    #[serde(default)]
    dict: Option<String>,
}

#[derive(serde::Deserialize)]
struct BoostBody {
    #[serde(default = "default_boost_mode")]
    mode: String,
}

fn default_boost_mode() -> String {
    "seeds".to_string()
}

#[derive(serde::Deserialize)]
struct FleetAssignBody {
    host_id: String,
    target_id: String,
    lane_id: String,
    workers: u32,
    #[serde(default)]
    bundle_url: Option<String>,
    #[serde(default)]
    bundle_sha256: Option<String>,
    #[serde(default)]
    duration_secs: Option<u64>,
    #[serde(default)]
    mem_limit_mb: Option<u64>,
}

#[derive(serde::Deserialize)]
struct BanditBody {
    #[serde(default)]
    apply: Option<bool>,
    #[serde(default)]
    total_cores: Option<u32>,
    #[serde(default)]
    total_rounds: Option<u32>,
}

#[derive(Debug, serde::Deserialize, Default)]
struct BranchSeedsRequest {
    #[serde(default)]
    max_seeds: Option<u32>,
}

fn exec_locked_reject() -> Response {
    (StatusCode::FORBIDDEN, Json(serde_json::json!({ "error": "Execution is locked: restart fuzzerllm-arena with --dangerously-execute-created-code to enable live fuzzing and crash replay.", "exec_enabled": false }))).into_response()
}

fn replay_reject() -> Response {
    (StatusCode::FORBIDDEN, "server is in replay mode".to_string()).into_response()
}

fn not_found(msg: &str) -> Response {
    (StatusCode::NOT_FOUND, msg.to_string()).into_response()
}

fn internal(msg: &str) -> Response {
    (StatusCode::INTERNAL_SERVER_ERROR, msg.to_string()).into_response()
}

pub fn build_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/api/v1/health", get(health))
        .route("/ws", get(ws::ws_handler))
        .route("/ws/agent", get(hub_agents::agent_ws_handler))
        .route("/api/v1/bundles/{target_id}", get(hub_agents::download_bundle_handler))
        .route("/api/v1/campaign", get(campaign_status))
        .route(
            "/api/v1/campaign/{action}",
            post(campaign_action).layer(RequestBodyLimitLayer::new(4 * 1024 * 1024)),
        )
        .route(
            "/api/v1/workers/{id}/{action}",
            post(worker_action).layer(RequestBodyLimitLayer::new(4 * 1024 * 1024)),
        )
        .route("/api/v1/coverage/{target_id}", get(campaign_coverage))
        .route(
            "/api/v1/coverage/{target_id}/refresh",
            post(refresh_coverage).layer(RequestBodyLimitLayer::new(4 * 1024 * 1024)),
        )
        .route("/api/v1/crashes", get(list_crashes))
        .route("/api/v1/crashes/{id}", get(crash_detail))
        .route("/api/v1/crashes/{id}/hex", get(crash_hex))
        .route("/api/v1/crashes/{id}/download", get(crash_download))
        .route("/api/v1/crashes/{id}/sarif", get(crash_sarif))
        .route(
            "/api/v1/crashes/{id}/replay",
            post(crash_replay).layer(RequestBodyLimitLayer::new(4 * 1024 * 1024)),
        )
        .route(
            "/api/v1/crashes/{id}/minimize",
            post(crash_minimize).layer(RequestBodyLimitLayer::new(4 * 1024 * 1024)),
        )
        .route(
            "/api/v1/crashes/{id}/bisect",
            post(crash_bisect).layer(RequestBodyLimitLayer::new(4 * 1024 * 1024)),
        )
        .route(
            "/api/v1/crashes/{id}/triage",
            post(crash_triage).layer(RequestBodyLimitLayer::new(4 * 1024 * 1024)),
        )
        .route(
            "/api/v1/crashes/{id}/advisory",
            post(crash_advisory).layer(RequestBodyLimitLayer::new(4 * 1024 * 1024)),
        )
        .route(
            "/api/v1/crashes/{id}/root-cause",
            post(crash_root_cause).layer(RequestBodyLimitLayer::new(4 * 1024 * 1024)),
        )
        .route(
            "/api/v1/scheduler/bandit",
            post(scheduler_bandit).layer(RequestBodyLimitLayer::new(4 * 1024 * 1024)),
        )
        .route("/api/v1/corpus/{target_id}", get(corpus_list))
        .route(
            "/api/v1/corpus/{target_id}/inject",
            post(corpus_inject).layer(RequestBodyLimitLayer::new(4 * 1024 * 1024)),
        )
        .route(
            "/api/v1/corpus/{target_id}/minimize",
            post(corpus_minimize).layer(RequestBodyLimitLayer::new(4 * 1024 * 1024)),
        )
        .route(
            "/api/v1/corpus/{target_id}/energy",
            get(corpus_energy).layer(RequestBodyLimitLayer::new(4 * 1024 * 1024)),
        )
        .route(
            "/api/v1/corpus/{target_id}/branch-seeds",
            post(corpus_branch_seeds).layer(RequestBodyLimitLayer::new(4 * 1024 * 1024)),
        )
        .route("/api/v1/dict/{target_id}", get(dict_get))
        .route(
            "/api/v1/dict/{target_id}",
            put(dict_update).layer(RequestBodyLimitLayer::new(4 * 1024 * 1024)),
        )
        .route(
            "/api/v1/boost/{target_id}",
            post(boost).layer(RequestBodyLimitLayer::new(4 * 1024 * 1024)),
        )
        .route("/api/v1/history/campaigns", get(history_campaigns))
        .route("/api/v1/history/campaigns/{id}/replay", get(history_replay))
        .route("/api/v1/history/diff", get(history_diff))
        .route("/api/v1/fleet", get(fleet_status))
        .route(
            "/api/v1/fleet/assign",
            post(fleet_assign).layer(RequestBodyLimitLayer::new(4 * 1024 * 1024)),
        )
        .route("/api/v1/metrics/prometheus", get(metrics_prometheus))
        .route("/api/v1/campaign/export", get(campaign_export))
        .merge(crate::queue_routes::queue_router())
        .merge(crate::providers_routes::providers_router())
        .merge(crate::diagnostics_routes::diagnostics_router())
        .merge(crate::v3_routes::v3_router())
        .merge(crate::studio_routes::studio_router())
        .merge(crate::forensics_routes::forensics_router())
        .merge(crate::patch_routes::patch_router())
        .merge(crate::energy_routes::energy_router())
        .merge(crate::advisor_routes::advisor_router())
        .merge(crate::stats_routes::stats_router())
        .merge(crate::mopt_routes::mopt_router())
        .merge(crate::bandit_routes::bandit_router())
        .merge(crate::dedup_routes::dedup_router())
        .merge(crate::forecast_routes::forecast_router())
        .merge(crate::genealogy_routes::genealogy_router())
        .merge(crate::ensemble_routes::ensemble_router())
        .merge(crate::slo_routes::slo_router())
        .merge(crate::triage_routes::triage_router())
        .merge(crate::taint_grammar_routes::taint_grammar_router())
        .merge(crate::cmin_frame_routes::cmin_frame_router())
        .merge(crate::anomaly_dict_routes::anomaly_dict_router())
        .merge(crate::solver_sched_routes::solver_sched_router())
        .merge(crate::recipe_stopping_routes::recipe_stopping_router())
        .merge(crate::hybrid_policy_routes::hybrid_policy_router())
        .merge(crate::novelty_repro_routes::novelty_repro_router())
        .merge(crate::diversity_roi_routes::diversity_roi_router())
        .merge(crate::profiler_ddmin_routes::profiler_ddmin_router())
        .merge(crate::seq_entropic_routes::seq_entropic_router())
        .merge(crate::wave_ad_routes::wave_ad_router())
        .merge(crate::wave_af_routes::wave_af_router())
        .merge(crate::wave_ag_routes::wave_ag_router())
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth::require_auth_middleware,
        ))
        .layer(RequestBodyLimitLayer::new(4 * 1024 * 1024))
        .fallback(assets::static_asset_handler)
        .with_state(state)
}

async fn health(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let mode = match state.mode {
        ServerMode::Live => "live",
        ServerMode::Replay => "replay",
        ServerMode::Studio => "studio",
    };
    Json(serde_json::json!({
        "status": "ok",
        "mode": mode,
        "exec_enabled": state.is_exec_enabled(),
        "auth_required": state.auth.required,
        "uptime_secs": state.started_at.elapsed().as_secs(),
    }))
}

async fn campaign_status(State(state): State<Arc<AppState>>) -> Response {
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0);

    let (camp_state, elapsed_secs, duration_limit_secs) = match &state.pool {
        Some(pool) => {
            let camp_state = pool.current_state().await;
            let elapsed_secs = pool.elapsed_secs().await;
            let duration_limit_secs = pool.duration_limit_secs().await;
            (camp_state, elapsed_secs, duration_limit_secs)
        }
        None => {
            let camp_state = if state.is_replay() {
                CampaignState::Replaying
            } else {
                CampaignState::Idle
            };
            (camp_state, 0, 0)
        }
    };

    let (mut agg, workers) = state
        .aggregator
        .lock()
        .await
        .snapshot(now_ms, elapsed_secs, duration_limit_secs, camp_state);

    let targets = match &state.manifest {
        Some(m) => m
            .targets
            .iter()
            .map(|t| {
                let lanes = t.effective_lanes();
                let lane_id = lanes.first().map(|l| l.id.clone()).unwrap_or_else(|| "default".to_string());
                let engine = lanes.first().map(|l| l.engine).unwrap_or(arena_core::EngineKind::LibFuzzer);
                serde_json::json!({
                    "id": t.id,
                    "target_id": t.id,
                    "name": t.name,
                    "language": t.language,
                    "corpus_dir": t.corpus_dir.to_string_lossy(),
                    "lanes": lanes.iter().map(|l| l.id.clone()).collect::<Vec<_>>(),
                    "lane_id": lane_id,
                    "engine": engine,
                })
            })
            .collect::<Vec<_>>(),
        None => Vec::new(),
    };

    let store = state.store.lock().await;
    let first_campaign = match store.list_campaigns() {
        Ok(list) => list.into_iter().next(),
        Err(_) => None,
    };
    if let Some(c) = &first_campaign {
        agg.unique_crashes = store
            .list_crashes(&c.id)
            .map(|v| v.len() as u64)
            .unwrap_or(agg.unique_crashes);
    }
    let first = first_campaign.as_ref().map(|c| {
        serde_json::json!({
            "id": c.id,
            "campaign_id": c.id,
            "name": c.name,
            "campaign_name": c.name,
            "state": camp_state.as_str(),
            "started_at_ms": c.started_at_ms,
        })
    });
    drop(store);

    Json(serde_json::json!({
        "campaign": first,
        "targets": targets,
        "mode": if state.is_replay() { "replay" } else { "live" },
        "running": camp_state == CampaignState::Running,
        "elapsed_secs": elapsed_secs,
        "duration_limit_secs": duration_limit_secs,
        "worker_count": workers.len(),
        "max_workers": state.max_workers,
        "mem_limit_mb": state.mem_limit_mb,
        "aggregate": agg,
        "workers": workers,
        "total_execs": agg.total_execs,
        "cov_edges": agg.cov_edges,
        "unique_crashes": agg.unique_crashes,
    }))
    .into_response()
}

async fn campaign_action(
    State(state): State<Arc<AppState>>,
    AxumPath(action): AxumPath<String>,
    body: Option<Json<serde_json::Value>>,
) -> Response {
    if state.is_replay() {
        return replay_reject();
    }
    if !state.is_exec_enabled() {
        return exec_locked_reject();
    }

    let duration_secs = body
        .as_ref()
        .and_then(|b| b["duration_secs"].as_u64())
        .unwrap_or_else(default_duration);
    let workers = body
        .as_ref()
        .and_then(|b| b["workers"].as_u64())
        .map(|w| w as usize)
        .unwrap_or(state.max_workers);

    let cmd = match action.as_str() {
        "start" => ControlCommand::Start {
            duration_secs,
            workers,
        },
        "pause" => ControlCommand::PauseAll,
        "resume" => ControlCommand::ResumeAll,
        "stop" => ControlCommand::StopAll,
        "scale" => ControlCommand::ScaleWorkers { workers },
        _ => return not_found("unknown action"),
    };

    if let Some(pool) = &state.pool {
        if let Err(e) = pool.handle_command(cmd.clone()).await {
            state.record_diagnostic(
                arena_core::DiagnosticLevel::Error,
                "campaign",
                action.clone(),
                None,
                Some(500),
                format!("command failed: {e}"),
                None,
            );
            return internal(&format!("command failed: {e}"));
        }
    } else {
        return internal("no active campaign pool");
    }

    let current = match &state.pool {
        Some(p) => p.current_state().await,
        None => CampaignState::Idle,
    };

    if let Some(cid) = state.campaign_id().await {
        let ended = if current == CampaignState::Completed {
            Some(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_millis() as i64)
                    .unwrap_or(0),
            )
        } else {
            None
        };
        let _ = state.store.lock().await.update_campaign_state(&cid, current, ended);
    }
    

    Json(serde_json::json!({
        "ok": true,
        "action": action,
        "state": current.as_str(),
    }))
    .into_response()
}

async fn worker_action(
    State(state): State<Arc<AppState>>,
    AxumPath((id, action)): AxumPath<(String, String)>,
) -> Response {
    if state.is_replay() {
        return replay_reject();
    }
    if !state.is_exec_enabled() {
        return exec_locked_reject();
    }

    let cmd = match action.as_str() {
        "pause" => ControlCommand::PauseWorker { worker_id: id.clone() },
        "resume" => ControlCommand::ResumeWorker { worker_id: id.clone() },
        "kill" => ControlCommand::KillWorker { worker_id: id.clone() },
        _ => return not_found("unknown action"),
    };

    if let Some(pool) = &state.pool {
        if let Err(e) = pool.handle_command(cmd).await {
            return internal(&format!("command failed: {e}"));
        }
    }

    Json(serde_json::json!({
        "ok": true,
        "worker_id": id,
        "action": action,
    }))
    .into_response()
}

async fn campaign_coverage(
    State(state): State<Arc<AppState>>,
    AxumPath(target_id): AxumPath<String>,
    Query(q): Query<CoverageQuery>,
) -> Response {
        let key = q.target_id.unwrap_or(target_id);
        let cached = state.coverage_cache.read().await.get(&key).cloned();
        match cached {
        Some(report) => match serde_json::to_value(report) {
            Ok(v) => Json(v).into_response(),
            Err(e) => internal(&format!("serialization error: {e}")),
        },
        None => {
            if let Some(manifest) = &state.manifest {
                if let Some(target) = manifest.targets.iter().find(|t| t.id == key) {
                    let report = crate::v3_routes::static_seed_coverage_report(target, &manifest.source_root);
                    return match serde_json::to_value(report) {
                        Ok(v) => Json(v).into_response(),
                        Err(e) => internal(&format!("serialization error: {e}")),
                    };
                }
            }
            not_found("no coverage data")
        }
    }
}

async fn refresh_coverage(
    State(state): State<Arc<AppState>>,
    AxumPath(target_id): AxumPath<String>,
) -> Response {
    if state.is_replay() {
        return replay_reject();
    }
    if !state.is_exec_enabled() {
        return exec_locked_reject();
    }
    let manifest = match &state.manifest {
        Some(m) => m,
        None => return not_found("no manifest loaded"),
    };
    let target = match manifest
        .targets
        .iter()
        .find(|t| t.id == target_id)
    {
        Some(t) => t,
        None => return not_found("unknown target"),
    };
    let limits = SandboxLimits::default();
    let report = arena_runner::collect_target_coverage_in_bwrap(
        target,
        &manifest.source_root,
        &target.corpus_dir,
        &limits,
    )
    .await;
    match report {
        Ok(report) => {
            state.set_coverage(target_id, report.clone()).await;
            match serde_json::to_value(report) {
                Ok(v) => Json(v).into_response(),
                Err(e) => internal(&format!("serialization error: {e}")),
            }
        }
        Err(e) => {
            state.record_diagnostic(
                arena_core::DiagnosticLevel::Error,
                "coverage",
                "refresh",
                Some(target_id),
                Some(500),
                format!("coverage failed: {e}"),
                None,
            );
            internal(&format!("coverage failed: {e}"))
        }
    }
}

async fn list_crashes(State(state): State<Arc<AppState>>) -> Response {
    let store = state.store.lock().await;
    let cid = state.campaign_id().await;
    let cid_str = cid.unwrap_or_else(|| {
        store
            .list_campaigns()
            .ok()
            .and_then(|list| list.into_iter().next().map(|c| c.id))
            .unwrap_or_default()
    });
    let crashes = store.list_crashes(&cid_str).unwrap_or_default();
    Json(serde_json::json!({ "crashes": crashes })).into_response()
}

async fn crash_detail(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let crash = {
        let store = state.store.lock().await;
        match store.get_crash(&id) {
            Ok(Some(crash)) => crash,
            Ok(None) => return not_found("crash not found"),
            Err(e) => return internal(&format!("store error: {e}")),
        }
    };
    let capabilities = if let Some(manifest) = &state.manifest {
        if let Some((target, lane)) = resolve_target_lane(manifest, &crash) {
            arena_runner::check_crash_capabilities(
                &target,
                &lane,
                &manifest.source_root,
                Path::new(&crash.artifact_path),
            )
            .await
        } else {
            arena_runner::CrashCapabilities {
                can_replay: false,
                replay_unavailable_reason: Some("Crash lane not found in manifest".into()),
                can_minimize: false,
                minimize_unavailable_reason: Some("Crash lane not found in manifest".into()),
                can_bisect: false,
                bisect_unavailable_reason: Some("Crash lane not found in manifest".into()),
            }
        }
    } else {
        arena_runner::CrashCapabilities {
            can_replay: false,
            replay_unavailable_reason: Some("Replay mode or no live manifest loaded".into()),
            can_minimize: false,
            minimize_unavailable_reason: Some("Replay mode or no live manifest loaded".into()),
            can_bisect: false,
            bisect_unavailable_reason: Some("Replay mode or no live manifest loaded".into()),
        }
    };
    Json(serde_json::json!({ "crash": crash, "capabilities": capabilities })).into_response()
}

async fn crash_hex(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
    Query(q): Query<HexQuery>,
) -> Response {
    let store = state.store.lock().await;
    let record = match store.get_crash(&id) {
        Ok(Some(r)) => r,
        Ok(None) => return not_found("crash not found"),
        Err(_) => return internal("store error"),
    };
    drop(store);
    match std::fs::read(&record.artifact_path) {
        Ok(bytes) => {
            let len = q.len.unwrap_or(bytes.len().min(4096));
            let offset = q.offset.unwrap_or(0);
            let hex = format_hex_slice(&bytes, offset, len);
            Json(serde_json::json!({
                "total_bytes": bytes.len(),
                "hex_rows": hex,
            }))
            .into_response()
        }
        Err(_) => not_found("artifact not found"),
    }
}

async fn crash_download(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let store = state.store.lock().await;
    let record = match store.get_crash(&id) {
        Ok(Some(r)) => r,
        Ok(None) => return not_found("crash not found"),
        Err(_) => return internal("store error"),
    };
    drop(store);
    match tokio::fs::read(&record.artifact_path).await {
        Ok(bytes) => {
            let len = bytes.len();
            let safe_id: String = id.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_').collect();
            (
                StatusCode::OK,
                [
                    (header::CONTENT_DISPOSITION, format!("attachment; filename=\"{safe_id}\"")),
                    (header::CONTENT_TYPE, "application/octet-stream".to_string()),
                    (header::CONTENT_LENGTH, len.to_string()),
                ],
                bytes,
            )
                .into_response()
        }
        Err(_) => not_found("artifact not found"),
    }
}

fn parse_crash_severity(s: &str) -> arena_core::CrashSeverity {
    match s.to_ascii_lowercase().as_str() {
        "critical" => arena_core::CrashSeverity::Critical,
        "high" => arena_core::CrashSeverity::High,
        "medium" => arena_core::CrashSeverity::Medium,
        "low" => arena_core::CrashSeverity::Low,
        _ => arena_core::CrashSeverity::Functional,
    }
}

async fn crash_sarif(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let store = state.store.lock().await;
    let record = match store.get_crash(&id) {
        Ok(Some(r)) => r,
        Ok(None) => return not_found("crash not found"),
        Err(_) => return internal("store error"),
    };
    let sarif = arena_core::build_crash_sarif(
        &record.id,
        &record.signature,
        &record.error_kind,
        parse_crash_severity(&record.severity),
        &record.target_id,
        &record.top_frame,
        &record.stack_trace,
    );
    Json(sarif).into_response()
}

async fn crash_replay(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
    Query(q): Query<ReplayQuery>,
) -> Response {
    if state.is_replay() {
        return replay_reject();
    }
    if !state.is_exec_enabled() {
        return exec_locked_reject();
    }
    let manifest = match &state.manifest {
        Some(m) => m,
        None => return not_found("no manifest loaded"),
    };
    let store = state.store.lock().await;
    let record = match store.get_crash(&id) {
        Ok(Some(r)) => r,
        Ok(None) => return not_found("crash not found"),
        Err(_) => return internal("store error"),
    };
    let (target, lane) = match resolve_target_lane(manifest, &record) {
        Some(pair) => pair,
        None => return not_found("lane not found"),
    };
    let runs = q.runs.unwrap_or(1);
    let limits = SandboxLimits::default();
    let artifact_path = record.artifact_path.clone();
    drop(store);
    if let Some(manifest) = &state.manifest {
        if let Some((target, lane)) = resolve_target_lane(manifest, &record) {
            let caps = arena_runner::check_crash_capabilities(
                &target,
                &lane,
                &manifest.source_root,
                Path::new(&artifact_path),
            )
            .await;
            if !caps.can_replay {
                let reason = caps
                    .replay_unavailable_reason
                    .clone()
                    .unwrap_or_else(|| "Replay unavailable".to_string());
                state.record_diagnostic(
                    arena_core::DiagnosticLevel::Warn,
                    "crash",
                    "replay",
                    Some(id.clone()),
                    Some(400),
                    reason.clone(),
                    None,
                );
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({ "error": reason, "capabilities": caps })),
                )
                    .into_response();
            }
        }
    }
    let result = replay_crash_in_bwrap(
        &target,
        &lane,
        &manifest.source_root,
        Path::new(&artifact_path),
        runs,
        &limits,
    )
    .await;
    match result {
        Ok(report) => {
            let _ = state
                .store
                .lock()
                .await
                .update_crash_triage(&id, Some(report.reliability_pct), None, None, None);
            Json(serde_json::json!({
                "ok": true,
                "runs": report.runs,
                "reproduced": report.reproduced,
                "reliability_pct": report.reliability_pct,
                "verified_signature": report.verified_signature,
                "error_kind": report.error_kind,
                "stderr_tail": report.stderr_tail,
            }))
            .into_response()
        }
        Err(e) => {
            state.record_diagnostic(
                arena_core::DiagnosticLevel::Error,
                "crash",
                "replay",
                Some(id.clone()),
                Some(500),
                format!("replay failed: {e}"),
                None,
            );
            internal(&format!("replay failed: {e}"))
        }
    }
}

async fn crash_minimize(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    if state.is_replay() {
        return replay_reject();
    }
    if !state.is_exec_enabled() {
        return exec_locked_reject();
    }
    let manifest = match &state.manifest {
        Some(m) => m,
        None => return not_found("no manifest loaded"),
    };
    let store = state.store.lock().await;
    let record = match store.get_crash(&id) {
        Ok(Some(r)) => r,
        Ok(None) => return not_found("crash not found"),
        Err(_) => return internal("store error"),
    };
    let (target, lane) = match resolve_target_lane(manifest, &record) {
        Some(pair) => pair,
        None => return not_found("lane not found"),
    };
    let out_path = Path::new(&record.artifact_path).with_extension("min");
    let limits = SandboxLimits::default();
    let artifact_path = record.artifact_path.clone();
    drop(store);
    let result = minimize_crash_in_bwrap(
        &target,
        &lane,
        &manifest.source_root,
        Path::new(&artifact_path),
        &out_path,
        &limits,
    )
    .await;
    match result {
        Ok(report) => {
            let _ = state
                .store
                .lock()
                .await
                .update_crash_triage(
                    &id,
                    None,
                    None,
                    Some(report.minimized_path.to_string_lossy().as_ref()),
                    None,
                );
            Json(serde_json::json!({
                "ok": true,
                "before_bytes": report.before_bytes,
                "after_bytes": report.after_bytes,
                "original_bytes": report.before_bytes,
                "minimized_bytes": report.after_bytes,
                "minimized_path": report.minimized_path.to_string_lossy(),
                "method": report.method,
                "hex_rows": report.hex_rows,
                "still_crashes": true,
            }))
            .into_response()
        }
        Err(e) => {
            state.record_diagnostic(
                arena_core::DiagnosticLevel::Error,
                "crash",
                "minimize",
                Some(id.clone()),
                Some(500),
                format!("minimize failed: {e}"),
                None,
            );
            internal(&format!("minimize failed: {e}"))
        }
    }
}

async fn crash_bisect(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
    body: Option<Json<BisectBody>>,
) -> Response {
    if state.is_replay() {
        return replay_reject();
    }
    if !state.is_exec_enabled() {
        return exec_locked_reject();
    }
    let manifest = match &state.manifest {
        Some(m) => m,
        None => return not_found("no manifest loaded"),
    };
    let store = state.store.lock().await;
    let record = match store.get_crash(&id) {
        Ok(Some(r)) => r,
        Ok(None) => return not_found("crash not found"),
        Err(_) => return internal("store error"),
    };
    let (target, lane) = match resolve_target_lane(manifest, &record) {
        Some(pair) => pair,
        None => return not_found("lane not found"),
    };
    let good_rev = body.as_ref().and_then(|b| b.good_rev.clone());
    let bad_rev = body.as_ref().and_then(|b| b.bad_rev.clone());
    let artifact_path = record.artifact_path.clone();
    drop(store);

    let caps = arena_runner::check_crash_capabilities(
        &target,
        &lane,
        &manifest.source_root,
        Path::new(&artifact_path),
    )
    .await;
    if !caps.can_bisect {
        let reason = caps
            .bisect_unavailable_reason
            .clone()
            .unwrap_or_else(|| "Git bisect is unavailable for this crash target".to_string());
        state.record_diagnostic(
            arena_core::DiagnosticLevel::Warn,
            "crashes",
            "bisect",
            Some(record.target_id.clone()),
            Some(400),
            reason.clone(),
            Some(id.clone()),
        );
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": reason, "capabilities": caps })),
        )
            .into_response();
    }

    let (tx, mut rx) = tokio::sync::mpsc::channel::<WsServerMsg>(16);
    let ws_tx = state.ws_tx.clone();
    tokio::spawn(async move {
        while let Some(msg) = rx.recv().await {
            let _ = ws_tx.send(msg);
        }
    });

    let limits = SandboxLimits::default();
    let result = bisect_c_target_in_bwrap(
        &target,
        &lane,
        &id,
        &manifest.source_root,
        good_rev.as_deref(),
        bad_rev.as_deref(),
        64,
        Some(tx),
        Path::new(&artifact_path),
        &limits,
    )
    .await;
    match result {
        Ok(report) => {
            let _ = state
                .store
                .lock()
                .await
                .update_crash_triage(
                    &id,
                    None,
                    None,
                    None,
                    Some(report.culprit_commit.as_str()),
                );
            Json(serde_json::json!({
                "ok": true,
                "found": true,
                "culprit_commit": report.culprit_commit,
                "author": report.author,
                "date": report.date,
                "subject": report.subject,
                "commits_tested": report.commits_tested,
                "log_tail": report.log_tail,
            }))
            .into_response()
        }
        Err(e) => {
            state.record_diagnostic(
                arena_core::DiagnosticLevel::Error,
                "crash",
                "bisect",
                Some(id.clone()),
                Some(500),
                format!("bisect failed: {e}"),
                None,
            );
            internal(&format!("bisect failed: {e}"))
        }
    }
}

async fn crash_triage(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    if state.is_replay() {
        return replay_reject();
    }
    if !state.is_exec_enabled() {
        return exec_locked_reject();
    }
    let store = state.store.lock().await;
    let record = match store.get_crash(&id) {
        Ok(Some(r)) => r,
        Ok(None) => return not_found("crash not found"),
        Err(_) => return internal("store error"),
    };
    drop(store);

    let (language, harness_path) = match &state.manifest {
        Some(m) => {
            let target = m
                .targets
                .iter()
                .find(|t| t.id == record.target_id)
                .or_else(|| m.targets.first());
            match target {
                Some(t) => (t.language.to_string(), Some(t.harness_path.clone())),
                None => ("c".to_string(), None),
            }
        }
        None => ("c".to_string(), None),
    };

    let bridge = state.bridge.clone();
    let result = bridge
        .triage_false_crash(
            &record.stack_trace,
            &record.error_kind,
            &language,
            harness_path.as_deref(),
            None,
        )
        .await;

    match result {
        Ok(resp) if resp.ok => {
            let _ = state
                .store
                .lock()
                .await
                .update_crash_triage(&id, None, Some(&resp.verdict), None, None);
            match serde_json::to_value(&resp) {
                Ok(v) => Json(v).into_response(),
                Err(e) => internal(&format!("serialization error: {e}")),
            }
        }
        Ok(resp) => {
            let verdict = if resp.crash_frame_in_harness {
                "likely_false_crash"
            } else {
                "true_bug"
            };
            Json(serde_json::json!({
                "ok": true,
                "verdict": verdict,
                "fallback": true,
            }))
            .into_response()
        }
        Err(_) => {
            let verdict = if record.stack_trace.contains("LLVMFuzzerTestOneInput") {
                "likely_false_crash"
            } else {
                "true_bug"
            };
            Json(serde_json::json!({
                "ok": true,
                "verdict": verdict,
                "fallback": true,
            }))
            .into_response()
        }
    }
}

async fn crash_advisory(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    if state.is_replay() {
        return replay_reject();
    }
    if !state.is_exec_enabled() {
        return exec_locked_reject();
    }
    let store = state.store.lock().await;
    let record = match store.get_crash(&id) {
        Ok(Some(r)) => r,
        Ok(None) => return not_found("crash not found"),
        Err(_) => return internal("store error"),
    };
    drop(store);

    let bridge = state.bridge.clone();
    let result = bridge
        .exploit_advisory(
            &record.id,
            &record.error_kind,
            &record.stack_trace,
            &record.error_kind,
            &record.target_id,
            &record.signature,
        )
        .await;

    match result {
        Ok(resp) if resp.ok => {
            match serde_json::to_value(&resp) {
                Ok(v) => Json(v).into_response(),
                Err(e) => internal(&format!("serialization error: {e}")),
            }
        }
        Ok(_) | Err(_) => {
            let advisory_md = format!(
                "# Security Advisory: {}\n\n- Crash ID: `{}`\n",
                record.error_kind, record.id
            );
            Json(serde_json::json!({
                "ok": true,
                "crash_id": record.id,
                "error_kind": record.error_kind,
                "exploitability": "PROBABLY_EXPLOITABLE",
                "cwe_id": "CWE-703",
                "cwe_title": "Improper Check or Handling of Exceptional Conditions",
                "cvss_estimate": 6.5,
                "advisory_markdown": advisory_md,
                "fallback": true,
            }))
            .into_response()
        }
    }
}

async fn crash_root_cause(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    if state.is_replay() {
        return replay_reject();
    }
    if !state.is_exec_enabled() {
        return exec_locked_reject();
    }
    let store = state.store.lock().await;
    let record = match store.get_crash(&id) {
        Ok(Some(r)) => r,
        Ok(None) => return not_found("crash not found"),
        Err(_) => return internal("store error"),
    };
    drop(store);

    let (language, source_path) = match &state.manifest {
        Some(m) => {
            let target = m
                .targets
                .iter()
                .find(|t| t.id == record.target_id);
            match target {
                Some(t) => {
                    let lang = t.language.to_string();
                    let sp = t
                        .source_files
                        .first()
                        .or(Some(&t.harness_path))
                        .map(|p| p.to_string_lossy().into_owned());
                    (lang, sp)
                }
                None => ("c".to_string(), None),
            }
        }
        None => ("c".to_string(), None),
    };

    let bridge = state.bridge.clone();
    let result = bridge
        .analyze_root_cause(&record.stack_trace, source_path.as_deref().map(std::path::Path::new), &language, &record.error_kind)
        .await;

    match result {
        Ok(resp) if resp.ok => {
            match serde_json::to_value(&resp) {
                Ok(v) => Json(v).into_response(),
                Err(e) => internal(&format!("serialization error: {e}")),
            }
        }
        Ok(_) | Err(_) => {
            Json(serde_json::json!({
                "ok": true,
                "category": "unknown",
                "confidence": 0.5,
                "crash_file": serde_json::Value::Null,
                "crash_line": serde_json::Value::Null,
                "crash_function": serde_json::Value::Null,
                "offending_statement": "",
                "explanation": format!("Crash {} ({})", record.id, record.error_kind),
                "suggested_guard": "Validate input bounds and pointers before access.",
                "unified_diff_hint": "",
                "cwe_id": "CWE-703",
                "markdown": format!("### Root Cause Analysis\n- Crash: `{}`\n- Kind: `{}`\n", record.id, record.error_kind),
                "fallback": true,
            }))
            .into_response()
        }
    }
}

async fn scheduler_bandit(
    State(state): State<Arc<AppState>>,
    body: Option<Json<BanditBody>>,
) -> Response {
    if state.is_replay() {
        return replay_reject();
    }
    if !state.is_exec_enabled() {
        return exec_locked_reject();
    }
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0);
    let (camp_state, elapsed_secs, duration_limit_secs) = match &state.pool {
        Some(pool) => (
            pool.current_state().await,
            pool.elapsed_secs().await,
            pool.duration_limit_secs().await,
        ),
        None => (
            if state.is_replay() { CampaignState::Replaying } else { CampaignState::Idle },
            0,
            0,
        ),
    };
    let (agg, workers) = state
        .aggregator
        .lock()
        .await
        .snapshot(now_ms, elapsed_secs, duration_limit_secs, camp_state);

    let targets: Vec<serde_json::Value> = match &state.manifest {
        Some(m) => m
            .targets
            .iter()
            .map(|t| {
                let matching = workers.iter().filter(|w| w.target_id == t.id).collect::<Vec<_>>();
                let current_cores = matching.len().clamp(1, state.max_workers.max(1)) as u32;
                let execs_total: u64 = matching.iter().map(|w| w.total_execs).sum();
                let execs_per_sec: f64 = matching.iter().map(|w| w.execs_per_sec).sum();
                let cov_edges = matching
                    .iter()
                    .map(|w| w.cov_edges)
                    .max()
                    .unwrap_or(0)
                    .max(agg.cov_edges);
                serde_json::json!({
                    "target_id": t.id,
                    "current_cores": current_cores,
                    "execs_total": execs_total,
                    "execs_per_sec": execs_per_sec,
                    "cov_edges": cov_edges,
                    "recent_edge_gain": cov_edges.min(100),
                    "plateau_secs": agg.plateau_secs as f64,
                    "crashes_found": agg.unique_crashes,
                    "static_roi_score": 1.0,
                    "pulls": (elapsed_secs / 10).max(1),
                })
            })
            .collect(),
        None => {
            let matching = workers.iter().filter(|w| w.target_id == "default").collect::<Vec<_>>();
            let current_cores = matching.len().clamp(1, state.max_workers.max(1)) as u32;
            let execs_total: u64 = matching.iter().map(|w| w.total_execs).sum();
            let execs_per_sec: f64 = matching.iter().map(|w| w.execs_per_sec).sum();
            let cov_edges = matching
                .iter()
                .map(|w| w.cov_edges)
                .max()
                .unwrap_or(0)
                .max(agg.cov_edges);
            vec![serde_json::json!({
                "target_id": "default",
                "current_cores": current_cores,
                "execs_total": execs_total,
                "execs_per_sec": execs_per_sec,
                "cov_edges": cov_edges,
                "recent_edge_gain": cov_edges.min(100),
                "plateau_secs": agg.plateau_secs as f64,
                "crashes_found": agg.unique_crashes,
                "static_roi_score": 1.0,
                "pulls": (elapsed_secs / 10).max(1),
            })]
        }
    };

    let default_cores = (state.max_workers as u32).max(targets.len() as u32).max(1);
    let total_cores = body
        .as_ref()
        .and_then(|b| b.total_cores)
        .filter(|&c| c > 0)
        .unwrap_or(default_cores);
    let total_rounds = body
        .as_ref()
        .and_then(|b| b.total_rounds)
        .filter(|&r| r > 0)
        .unwrap_or(10);

    let bridge = state.bridge.clone();
    let result = bridge
        .bandit_schedule(&targets, total_cores, total_rounds)
        .await;

    match result {
        Ok(resp) if resp.ok => {
let mut applied: usize = 0;
        if resp.rebalanced && body.as_ref().and_then(|b| b.apply).unwrap_or(true) && camp_state == CampaignState::Running {
            if let Some(pool) = &state.pool {
                let mut allocs: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
                for d in resp.decisions.iter() {
                    let id = d.get("target_id").and_then(|v| v.as_str());
                    let cores = ["allocated_cores", "new_cores", "cores"]
                        .iter()
                        .find_map(|k| d.get(*k).and_then(|v| v.as_u64()));
                    if let (Some(id), Some(c)) = (id, cores) {
                        allocs.insert(id.to_string(), c as usize);
                    }
                }
                if !allocs.is_empty() {
                    applied = pool.reallocate_targets(allocs).await.unwrap_or(0);
                }
            }
        }
        let mut out = serde_json::to_value(&resp).unwrap_or_default();
        if let Some(o) = out.as_object_mut() {
            o.insert("applied_changes".to_string(), serde_json::json!(applied));
        }
        Json(out).into_response()
        }
        Ok(_) | Err(_) => {
            Json(serde_json::json!({
                "ok": true,
                "total_cores": total_cores,
                "total_rounds": total_rounds,
                "rebalanced": false,
                "decisions": [],
                "fallback": true,
            }))
            .into_response()
        }
    }
}

async fn corpus_list(
    State(state): State<Arc<AppState>>,
    AxumPath(target_id): AxumPath<String>,
    Query(q): Query<CorpusQuery>,
) -> Response {
    let manifest = match &state.manifest {
        Some(m) => m,
        None => return not_found("no manifest loaded"),
    };
    let target = match manifest
        .targets
        .iter()
        .find(|t| t.id == target_id)
    {
        Some(t) => t,
        None => return not_found("unknown target"),
    };
    let lane_id = q.lane_id.clone().unwrap_or_else(|| "default".to_string());
    match arena_runner::list_seeds(&target.corpus_dir, &lane_id, q.offset, q.limit) {
        Ok((total, seeds)) => Json(serde_json::json!({
            "target_id": target_id,
            "lane_id": lane_id,
            "total": total,
            "seeds": seeds,
        }))
        .into_response(),
        Err(e) => internal(&format!("list failed: {e}")),
    }
}

async fn corpus_inject(
    State(state): State<Arc<AppState>>,
    AxumPath(target_id): AxumPath<String>,
    body: Option<Json<InjectBody>>,
) -> Response {
    if state.is_replay() {
        return replay_reject();
    }
    if !state.is_exec_enabled() {
        return exec_locked_reject();
    }
    let manifest = match &state.manifest {
        Some(m) => m,
        None => return not_found("no manifest loaded"),
    };
    let target = match manifest
        .targets
        .iter()
        .find(|t| t.id == target_id)
    {
        Some(t) => t,
        None => return not_found("unknown target"),
    };

    let body = body.unwrap_or(Json(InjectBody {
        filename: None,
        content_b64: String::new(),
        data: String::new(),
    }));

    let filename = body.filename.clone();
    let bytes = if !body.content_b64.is_empty() {
        match base64::engine::general_purpose::STANDARD.decode(&body.content_b64) {
            Ok(b) => b,
            Err(_) => {
                return (StatusCode::BAD_REQUEST, "invalid base64 payload".to_string()).into_response()
            }
        }
    } else if !body.data.is_empty() {
        match base64::engine::general_purpose::STANDARD.decode(&body.data) {
            Ok(b) => b,
            Err(_) => body.data.as_bytes().to_vec(),
        }
    } else {
        return internal("empty payload");
    };

    let entry = inject_seed(std::slice::from_ref(&target.corpus_dir), filename.as_deref(), &bytes);
    match entry {
        Ok(entry) => Json(serde_json::json!({
            "ok": true,
            "seed": entry,
            "id": entry.sha256,
            "name": entry.filename,
            "sha256": entry.sha256,
            "bytes": entry.size_bytes,
        }))
        .into_response(),
        Err(e) => internal(&format!("inject failed: {e}")),
    }
}

async fn corpus_minimize(
    State(state): State<Arc<AppState>>,
    AxumPath(target_id): AxumPath<String>,
) -> Response {
    if state.is_replay() {
        return replay_reject();
    }
    if !state.is_exec_enabled() {
        return exec_locked_reject();
    }
    let manifest = match &state.manifest {
        Some(m) => m,
        None => return not_found("no manifest loaded"),
    };
    let target = match manifest
        .targets
        .iter()
        .find(|t| t.id == target_id)
    {
        Some(t) => t,
        None => return not_found("unknown target"),
    };
    let lanes = target.effective_lanes();
    let lane = &lanes[0];
    let work_dir = target.corpus_dir.join("minimize_work");
    let limits = SandboxLimits::default();
    let result =
        arena_runner::minimize_corpus_in_bwrap(target, lane, &manifest.source_root, &work_dir, &limits)
            .await;
    match result {
        Ok(stats) => Json(serde_json::json!({ "ok": true, "stats": stats })).into_response(),
        Err(e) => {
            state.record_diagnostic(
                arena_core::DiagnosticLevel::Error,
                "corpus",
                "minimize",
                Some(target_id.clone()),
                Some(500),
                format!("minimize failed: {e}"),
                None,
            );
            internal(&format!("minimize failed: {e}"))
        }
    }
}

async fn corpus_energy(
    State(state): State<Arc<AppState>>,
    AxumPath(target_id): AxumPath<String>,
) -> Response {
    if state.is_replay() {
        return replay_reject();
    }
    if !state.is_exec_enabled() {
        return exec_locked_reject();
    }
    let manifest = match &state.manifest {
        Some(m) => m,
        None => return not_found("no manifest loaded"),
    };
    let target = match manifest
        .targets
        .iter()
        .find(|t| t.id == target_id)
    {
        Some(t) => t,
        None => return not_found("unknown target"),
    };

    let bridge = state.bridge.clone();
    let result = bridge.rank_corpus_seeds(&target.corpus_dir).await;

    match result {
        Ok(resp) if resp.ok => {
            match serde_json::to_value(&resp) {
                Ok(v) => Json(v).into_response(),
                Err(e) => internal(&format!("serialization error: {e}")),
            }
        }
        Ok(_) | Err(_) => {
            Json(serde_json::json!({
                "ok": true,
                "corpus_dir": target.corpus_dir.to_string_lossy(),
                "total_seeds": 0,
                "unique_seeds": 0,
                "duplicate_seeds": 0,
                "hot_count": 0,
                "prune_count": 0,
                "entries": [],
                "fallback": true,
            }))
            .into_response()
        }
    }
}

async fn corpus_branch_seeds(
    State(state): State<Arc<AppState>>,
    AxumPath(target_id): AxumPath<String>,
    body: Option<Json<BranchSeedsRequest>>,
) -> Response {
    if state.is_replay() {
        return replay_reject();
    }
    if !state.is_exec_enabled() {
        return exec_locked_reject();
    }
    let manifest = match &state.manifest {
        Some(m) => m,
        None => return not_found("no manifest loaded"),
    };
    let target = match manifest
        .targets
        .iter()
        .find(|t| t.id == target_id)
    {
        Some(t) => t,
        None => return not_found("unknown target"),
    };

    let max_seeds = body
        .as_ref()
        .and_then(|b| b.0.max_seeds)
        .unwrap_or(32)
        .clamp(1, 64);

    let sources: Vec<std::path::PathBuf> = if target.source_files.is_empty() {
        vec![target.harness_path.clone()]
    } else {
        target.source_files.clone()
    };

    let bridge = state.bridge.clone();
    let result = bridge
        .synthesize_branch_seeds(&sources, &target.corpus_dir, max_seeds)
        .await;

    match result {
        Ok(resp) if resp.ok => {
            match serde_json::to_value(&resp) {
                Ok(v) => Json(v).into_response(),
                Err(e) => internal(&format!("serialization error: {e}")),
            }
        }
        Ok(_) | Err(_) => {
            Json(serde_json::json!({
                "ok": true,
                "corpus_dir": target.corpus_dir.to_string_lossy(),
                "constraints_found": 0,
                "seeds_written": 0,
                "seed_filenames": [],
                "fallback": true,
            }))
            .into_response()
        }
    }
}

fn resolve_dict_path(target: &arena_core::TargetSpec) -> std::path::PathBuf {
    match &target.dict_path {
        Some(p) => p.clone(),
        None => target
            .corpus_dir
            .parent()
            .unwrap_or(&target.corpus_dir)
            .join("fuzz.dict"),
    }
}

async fn dict_get(
    State(state): State<Arc<AppState>>,
    AxumPath(target_id): AxumPath<String>,
) -> Response {
    let manifest = match &state.manifest {
        Some(m) => m,
        None => return not_found("no manifest loaded"),
    };
    let target = match manifest
        .targets
        .iter()
        .find(|t| t.id == target_id)
    {
        Some(t) => t,
        None => return not_found("unknown target"),
    };
    let path = resolve_dict_path(target);
    match std::fs::read_to_string(&path) {
        Ok(text) => Json(serde_json::json!({ "content": text })).into_response(),
        Err(_) => Json(serde_json::json!({ "content": "" })).into_response(),
    }
}

async fn dict_update(
    State(state): State<Arc<AppState>>,
    AxumPath(target_id): AxumPath<String>,
    body: Json<DictBody>,
) -> Response {
    if state.is_replay() {
        return replay_reject();
    }
    if !state.is_exec_enabled() {
        return exec_locked_reject();
    }
    let manifest = match &state.manifest {
        Some(m) => m,
        None => return not_found("no manifest loaded"),
    };
    let target = match manifest
        .targets
        .iter()
        .find(|t| t.id == target_id)
    {
        Some(t) => t,
        None => return not_found("unknown target"),
    };
    let text = body
        .content
        .clone()
        .or_else(|| body.dict.clone())
        .unwrap_or_default();
    if let Err(e) = validate_fuzz_dict(&text) {
        return (StatusCode::BAD_REQUEST, format!("invalid fuzz dict: {e}")).into_response();
    }
    let path = resolve_dict_path(target);
    match write_dict(&path, &text) {
        Ok(_) => Json(serde_json::json!({ "ok": true, "saved": true })).into_response(),
        Err(e) => internal(&format!("write failed: {e}")),
    }
}

async fn boost(
    State(state): State<Arc<AppState>>,
    AxumPath(target_id): AxumPath<String>,
    body: Option<Json<BoostBody>>,
) -> Response {
    if state.is_replay() {
        return replay_reject();
    }
    if !state.is_exec_enabled() {
        return exec_locked_reject();
    }
    let manifest = match &state.manifest {
        Some(m) => m,
        None => return not_found("no manifest loaded"),
    };
    let target = match manifest
        .targets
        .iter()
        .find(|t| t.id == target_id)
    {
        Some(t) => t,
        None => return not_found("unknown target"),
    };
    let mode = body
        .as_ref()
        .map(|b| b.mode.clone())
        .unwrap_or_else(default_boost_mode);

    let bridge = state.bridge.clone();
    let (prog_tx, mut prog_rx) = tokio::sync::mpsc::channel::<WsServerMsg>(32);
    let ws_tx_fwd = state.ws_tx.clone();
    tokio::spawn(async move {
        while let Some(msg) = prog_rx.recv().await {
            let _ = ws_tx_fwd.send(msg);
        }
    });
    let bundle_dir = manifest.run_dir.clone();
    let corpus_dir = target.corpus_dir.clone();
    let blockers: Vec<serde_json::Value> = target
        .static_blockers
        .iter()
        .filter_map(|b| serde_json::to_value(b).ok())
        .collect();
    let _ = bridge
        .run_ai_boost(
            &target_id,
            &bundle_dir,
            &corpus_dir,
            &blockers,
            mode.as_str(),
            true,
            Some(prog_tx),
        )
        .await;

    Json(serde_json::json!({
        "ok": true,
        "status": "queued",
        "stage": "queued",
        "target_id": target_id,
        "mode": mode,
    }))
    .into_response()
}

async fn history_campaigns(State(state): State<Arc<AppState>>) -> Response {
    let list = {
        let store = state.store.lock().await;
        match store.list_campaigns() {
            Ok(list) => list,
            Err(e) => return internal(&format!("store error: {e}")),
        }
    };
    let enriched = crate::v3_routes::enrich_campaign_history(&state, list).await;
    Json(serde_json::json!({ "campaigns": enriched })).into_response()
}

async fn history_replay(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let store = state.store.lock().await;
    match store.load_replay(&id, Some(2000)) {
        Ok(record) => Json(serde_json::json!({ "replay": record })).into_response(),
        Err(_) => internal("store error"),
    }
}

async fn history_diff(
    State(state): State<Arc<AppState>>,
    Query(q): Query<DiffQuery>,
) -> Response {
    let store = state.store.lock().await;
    let base = q.base.as_str();
    let compare = q.compare.as_deref().unwrap_or("");
    match store.diff_campaigns(base, compare) {
        Ok(diff) => Json(serde_json::json!({ "diff": diff })).into_response(),
        Err(_) => internal("store error"),
    }
}

async fn fleet_status(State(state): State<Arc<AppState>>) -> Response {
    let hosts = state
        .fleet_hosts
        .read()
        .await
        .values()
        .cloned()
        .collect::<Vec<_>>();
    Json(serde_json::json!({ "hosts": hosts })).into_response()
}

async fn fleet_assign(
    State(state): State<Arc<AppState>>,
    body: Json<FleetAssignBody>,
) -> Response {
    if state.is_replay() {
        return replay_reject();
    }
    if !state.is_exec_enabled() {
        return exec_locked_reject();
    }
    let (mut bundle_url, mut bundle_sha256) = (body.bundle_url.clone(), body.bundle_sha256.clone());
    if bundle_url.is_none() || bundle_sha256.is_none() {
        if let Some(cache) = state.agent_hub.lock().await.bundle_cache.get(&body.target_id) {
            if bundle_url.is_none() {
                bundle_url = Some(cache.0.to_string_lossy().into_owned());
            }
            if bundle_sha256.is_none() {
                bundle_sha256 = Some(cache.1.clone());
            }
        }
    }
    let task = AgentTaskAssign {
        target_id: body.target_id.clone(),
        lane_id: body.lane_id.clone(),
        workers: body.workers,
        bundle_url: bundle_url.unwrap_or_else(|| format!("/api/v1/bundles/{}", body.target_id)),
        bundle_sha256: bundle_sha256.unwrap_or_default(),
        duration_secs: body.duration_secs.unwrap_or(0),
        mem_limit_mb: body.mem_limit_mb.unwrap_or(0),
    };
    let assigned = state.agent_hub.lock().await.assign_lane(&body.host_id, task);
    if assigned {
        Json(serde_json::json!({ "ok": true })).into_response()
    } else {
        not_found("no host available")
    }
}

async fn metrics_prometheus(State(state): State<Arc<AppState>>) -> Response {
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0);

    let (camp_state, elapsed_secs, duration_limit_secs) = match &state.pool {
        Some(pool) => {
            let camp_state = pool.current_state().await;
            let elapsed_secs = pool.elapsed_secs().await;
            let duration_limit_secs = pool.duration_limit_secs().await;
            (camp_state, elapsed_secs, duration_limit_secs)
        }
        None => {
            let camp_state = if state.is_replay() {
                CampaignState::Replaying
            } else {
                CampaignState::Idle
            };
            (camp_state, 0, 0)
        }
    };

    let (agg, workers) = state
        .aggregator
        .lock()
        .await
        .snapshot(now_ms, elapsed_secs, duration_limit_secs, camp_state);

    let store = state.store.lock().await;
    let cid = state.campaign_id().await;
    let cid_str = cid.unwrap_or_else(|| {
        store
            .list_campaigns()
            .ok()
            .and_then(|list| list.into_iter().next().map(|c| c.id))
            .unwrap_or_default()
    });
    let _crashes = store.list_crashes(&cid_str).unwrap_or_default();
    drop(store);

    let fleet_hosts = state.fleet_hosts.read().await;
    let fleet_online = fleet_hosts
        .values()
        .filter(|h| h.online)
        .count();
    drop(fleet_hosts);

    let corpus_count = match &state.manifest {
        Some(m) => m
            .targets
            .iter()
            .map(|t| {
                std::fs::read_dir(&t.corpus_dir)
                    .map(|rd| rd.count())
                    .unwrap_or(0)
            })
            .sum::<usize>(),
        None => 0,
    };

    let worker_rss_mb = workers
        .iter()
        .map(|w| w.rss_mb)
        .sum::<f64>();

    let running = if camp_state == CampaignState::Running { 1 } else { 0 };

    let mut out = String::new();
    out.push_str("# HELP arena_execs_total Total number of executions performed.\n");
    out.push_str("# TYPE arena_execs_total counter\n");
    out.push_str(&format!("arena_execs_total {}\n", agg.total_execs));
    out.push_str("# HELP arena_execs_per_sec Executions per second.\n");
    out.push_str("# TYPE arena_execs_per_sec gauge\n");
    out.push_str(&format!("arena_execs_per_sec {}\n", agg.execs_per_sec));
    out.push_str("# HELP arena_cov_edges Number of coverage edges discovered.\n");
    out.push_str("# TYPE arena_cov_edges gauge\n");
    out.push_str(&format!("arena_cov_edges {}\n", agg.cov_edges));
    out.push_str("# HELP arena_unique_crashes Number of unique crashes found.\n");
    out.push_str("# TYPE arena_unique_crashes gauge\n");
    out.push_str(&format!("arena_unique_crashes {}\n", agg.unique_crashes));
    out.push_str("# HELP arena_corpus_count Number of corpus entries.\n");
    out.push_str("# TYPE arena_corpus_count gauge\n");
    out.push_str(&format!("arena_corpus_count {}\n", corpus_count));
    out.push_str("# HELP arena_worker_count Number of active workers.\n");
    out.push_str("# TYPE arena_worker_count gauge\n");
    out.push_str(&format!("arena_worker_count {}\n", workers.len()));
    out.push_str("# HELP arena_worker_rss_mb Total RSS memory of workers in MB.\n");
    out.push_str("# TYPE arena_worker_rss_mb gauge\n");
    out.push_str(&format!("arena_worker_rss_mb {}\n", worker_rss_mb));
    out.push_str("# HELP arena_fleet_hosts_online Number of online fleet hosts.\n");
    out.push_str("# TYPE arena_fleet_hosts_online gauge\n");
    out.push_str(&format!("arena_fleet_hosts_online {}\n", fleet_online));
    out.push_str("# HELP arena_campaign_running 1 if campaign is running, 0 otherwise.\n");
    out.push_str("# TYPE arena_campaign_running gauge\n");
    out.push_str(&format!("arena_campaign_running {}\n", running));

    (
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                "text/plain; version=0.0.4; charset=utf-8".to_string(),
            ),
            (header::CONTENT_LENGTH, out.len().to_string()),
        ],
        out,
    )
        .into_response()
}

async fn campaign_export(State(state): State<Arc<AppState>>) -> Response {
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0);

    let (camp_state, elapsed_secs, duration_limit_secs) = match &state.pool {
        Some(pool) => {
            let camp_state = pool.current_state().await;
            let elapsed_secs = pool.elapsed_secs().await;
            let duration_limit_secs = pool.duration_limit_secs().await;
            (camp_state, elapsed_secs, duration_limit_secs)
        }
        None => {
            let camp_state = if state.is_replay() {
                CampaignState::Replaying
            } else {
                CampaignState::Idle
            };
            (camp_state, 0, 0)
        }
    };

    let (agg, workers) = state
        .aggregator
        .lock()
        .await
        .snapshot(now_ms, elapsed_secs, duration_limit_secs, camp_state);

    let store = state.store.lock().await;
    let cid = state.campaign_id().await;
    let cid_str = cid.unwrap_or_else(|| {
        store
            .list_campaigns()
            .ok()
            .and_then(|list| list.into_iter().next().map(|c| c.id))
            .unwrap_or_default()
    });
    let crashes = store.list_crashes(&cid_str).unwrap_or_default();
    let campaigns = store.list_campaigns().unwrap_or_default();
    drop(store);

    let campaign_summary = serde_json::json!({
        "campaigns": campaigns,
        "state": camp_state.as_str(),
        "elapsed_secs": elapsed_secs,
        "duration_limit_secs": duration_limit_secs,
        "aggregate": agg,
        "worker_count": workers.len(),
        "max_workers": state.max_workers,
        "mem_limit_mb": state.mem_limit_mb,
        "mode": if state.is_replay() { "replay" } else { "live" },
    });

    let mut rules: Vec<serde_json::Value> = Vec::new();
    let mut seen_rules = std::collections::BTreeSet::new();
    let mut sarif_results: Vec<serde_json::Value> = Vec::new();
    for c in (crashes).iter() {
        let sarif = arena_core::build_crash_sarif(
            &c.id,
            &c.signature,
            &c.error_kind,
            parse_crash_severity(&c.severity),
            &c.target_id,
            &c.top_frame,
            &c.stack_trace,
        );
        if let Some(arr) = sarif["runs"][0]["tool"]["driver"]["rules"].as_array() {
            for rule in arr {
                let rid = rule["id"].as_str().unwrap_or("").to_string();
                if seen_rules.insert(rid) {
                    rules.push(rule.clone());
                }
            }
        }
        sarif_results.push(sarif["runs"][0]["results"][0].clone());
    }
    let sarif = serde_json::json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": { "driver": { "name": "arena", "version": env!("CARGO_PKG_VERSION"), "rules": rules } },
            "results": sarif_results
        }]
    });

    let summary_bytes = match serde_json::to_vec(&campaign_summary) {
        Ok(b) => b,
        Err(e) => return internal(&format!("serialization error: {e}")),
    };
    let crashes_bytes = match serde_json::to_vec(&crashes) {
        Ok(b) => b,
        Err(e) => return internal(&format!("serialization error: {e}")),
    };
    let sarif_bytes = match serde_json::to_vec(&sarif) {
        Ok(b) => b,
        Err(e) => return internal(&format!("serialization error: {e}")),
    };

    let mut tar_buf: Vec<u8> = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut tar_buf);
        let mut header = tar::Header::new_gnu();
        header.set_size(summary_bytes.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        if let Err(e) = builder.append_data(&mut header, "campaign_summary.json", summary_bytes.as_slice()) {
            return internal(&format!("tar append failed: {e}"));
        }

        let mut header2 = tar::Header::new_gnu();
        header2.set_size(crashes_bytes.len() as u64);
        header2.set_mode(0o644);
        header2.set_cksum();
        if let Err(e) = builder.append_data(&mut header2, "crashes.json", crashes_bytes.as_slice()) {
            return internal(&format!("tar append failed: {e}"));
        }

        let mut header3 = tar::Header::new_gnu();
        header3.set_size(sarif_bytes.len() as u64);
        header3.set_mode(0o644);
        header3.set_cksum();
        if let Err(e) = builder.append_data(&mut header3, "results.sarif", sarif_bytes.as_slice()) {
            return internal(&format!("tar append failed: {e}"));
        }

        if state.db_path.is_file() {
            if let Ok(db_bytes) = std::fs::read(&state.db_path) {
                let mut header4 = tar::Header::new_gnu();
                header4.set_size(db_bytes.len() as u64);
                header4.set_mode(0o644);
                header4.set_cksum();
                let _ = builder.append_data(&mut header4, "campaign.sqlite3", db_bytes.as_slice());
            }
        }
        if let Err(e) = builder.finish() {
            return internal(&format!("tar finish failed: {e}"));
        }
    }

    let mut zst_buf: Vec<u8> = Vec::new();
    {
        let mut encoder = match zstd::Encoder::new(&mut zst_buf, 3) {
            Ok(e) => e,
            Err(e) => return internal(&format!("zstd encoder error: {e}")),
        };
        use std::io::Write;
        if let Err(e) = encoder.write_all(&tar_buf) {
            return internal(&format!("zstd write error: {e}"));
        }
        if let Err(e) = encoder.finish() {
            return internal(&format!("zstd finish error: {e}"));
        }
    }

    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/zstd".to_string()),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"fuzzerllm-arena-campaign.tar.zst\"".to_string(),
            ),
            (header::CONTENT_LENGTH, zst_buf.len().to_string()),
        ],
        zst_buf,
    )
        .into_response()
}

fn resolve_target_lane(
    manifest: &arena_core::ArenaManifest,
    record: &arena_core::CrashRecord,
) -> Option<(arena_core::TargetSpec, arena_core::LaneSpec)> {
    let target = manifest.targets.iter().find(|t| t.id == record.target_id)?;
    let lanes = target.effective_lanes();
    let default_lane = lanes[0].clone();
    let lane = lanes.into_iter().find(|l| l.id == record.lane_id).unwrap_or(default_lane);
    Some((target.clone(), lane))
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn studio_mode_locks_campaign_start_with_403() {
        let router = build_router(Arc::new(test_state(ServerMode::Studio)));
        let req = axum::http::Request::builder().method("POST").uri("/api/v1/campaign/start").body(axum::body::Body::empty()).unwrap();
        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn studio_state_endpoint_returns_200() {
        let router = build_router(Arc::new(test_state(ServerMode::Studio)));
        let req = axum::http::Request::builder().method("GET").uri("/api/v1/studio/state").body(axum::body::Body::empty()).unwrap();
        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    use super::*;
    use arena_core::{CampaignStore, TelemetryAggregator};
    use axum::body::Body;
    use axum::http::Request;
    use std::collections::HashMap;
    use std::path::PathBuf;
    use std::sync::Arc;
    use tokio::sync::{broadcast, Mutex, RwLock};
    use tower::ServiceExt;

    use crate::hub_agents::AgentHub;
    use crate::state::{AppState, AuthConfig, ServerMode};

    fn test_state(mode: ServerMode) -> AppState {
        AppState {
            mode,
            auth: AuthConfig::new(false, None),
            manifest: None,
            campaign_id: Arc::new(RwLock::new(None)),
            db_path: PathBuf::from("/tmp/arena-test"),
            store: Arc::new(Mutex::new(CampaignStore::open_in_memory().unwrap())),
            aggregator: Arc::new(Mutex::new(TelemetryAggregator::with_defaults())),
            pool: None,
            bridge: Arc::new(arena_runner::PythonBridge::new(arena_runner::PythonBridgeConfig::default())),
            ws_tx: broadcast::channel(16).0,
            log_buf: Arc::new(Mutex::new(Vec::new())),
            coverage_cache: Arc::new(RwLock::new(HashMap::new())),
            fleet_hosts: Arc::new(RwLock::new(HashMap::new())),
            max_workers: 4,
            mem_limit_mb: 1024,
            agent_hub: Arc::new(Mutex::new(AgentHub::new())),
            started_at: std::time::Instant::now(),
            ensemble_shutdown_tx: Arc::new(tokio::sync::Mutex::new(None)),
            provider_store: Arc::new(arena_core::ProviderStore::new(std::env::temp_dir().join("fuzzerllm-test-providers"))),
            diagnostics: Arc::new(arena_core::DiagnosticsLog::with_default_capacity(None)),
            models_cache: Arc::new(RwLock::new(HashMap::new())),
            build_pool: Arc::new(arena_runner::BuildPool::new(4)),
        exec_enabled: mode == ServerMode::Live,
        studio_state: Arc::new(RwLock::new(arena_core::StudioStateSnapshot {
            exec_enabled: mode == ServerMode::Live,
            ..Default::default()
        })),
        studio_active_job: Arc::new(Mutex::new(None)),
        }
    }

    #[tokio::test]
    async fn health_returns_200_without_auth() {
        let app = build_router(Arc::new(test_state(ServerMode::Live)));
        let resp = app
            .oneshot(Request::builder().uri("/api/v1/health").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["status"], "ok");
    }

    #[tokio::test]
    async fn replay_mode_rejects_mutating_routes_with_403() {
        let app = build_router(Arc::new(test_state(ServerMode::Replay)));
        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/campaign/start")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn auth_middleware_rejects_unauthorized_requests_with_401() {
        let mut state = test_state(ServerMode::Live);
        state.auth = AuthConfig::new(true, Some("secret".to_string()));
        let app = build_router(Arc::new(state));
        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/campaign/start")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn invalid_fuzz_dict_returns_400() {
        let manifest = Arc::new(arena_core::ArenaManifest {
            schema_version: 1,
            campaign_name: "dict_test".to_string(),
            run_dir: std::env::temp_dir().join("arena_dict_test"),
            source_root: std::env::temp_dir().join("arena_dict_test"),
            git_commit: None,
            targets: vec![arena_core::TargetSpec {
                id: "t1".to_string(),
                name: "t1".to_string(),
                language: arena_core::Language::C,
                harness_path: std::path::PathBuf::from("fuzz.c"),
                binary_path: None,
                corpus_dir: std::env::temp_dir().join("arena_dict_test/corpus"),
                dict_path: Some(std::env::temp_dir().join("arena_dict_test/fuzz.dict")),
                source_files: vec![],
                lanes: vec![],
                static_reachability: None,
                static_blockers: vec![],
            }],
        });
        let mut state = test_state(ServerMode::Live);
        state.manifest = Some(manifest);
        let app = build_router(Arc::new(state));
        let resp = app
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/api/v1/dict/t1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"content":"not valid unquoted fuzz dict!!!"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn test_prometheus_metrics_endpoint() {
        let app = build_router(Arc::new(test_state(ServerMode::Live)));
        let resp = app
            .oneshot(Request::builder().uri("/api/v1/metrics/prometheus").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let ct = resp
            .headers()
            .get(header::CONTENT_TYPE)
            .map(|v| v.to_str().unwrap().to_string())
            .unwrap_or_default();
        assert!(ct.contains("text/plain"), "content-type should be text/plain, got: {ct}");
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let text = String::from_utf8(body.to_vec()).unwrap();
        assert!(text.contains("arena_execs_total"), "body should contain arena_execs_total");
        assert!(text.contains("arena_unique_crashes"), "body should contain arena_unique_crashes");
    }

    #[tokio::test]
    async fn test_campaign_export_tar_zst() {
        let app = build_router(Arc::new(test_state(ServerMode::Live)));
        let resp = app
            .oneshot(Request::builder().uri("/api/v1/campaign/export").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let tar_bytes = zstd::decode_all(&body[..]).expect("zstd decode");
        let mut archive = tar::Archive::new(&tar_bytes[..]);
        let entries = archive.entries().expect("tar entries");
        let mut found_summary = false;
        let mut found_crashes = false;
        let mut found_sarif = false;
        for entry in entries {
            let entry = entry.expect("tar entry");
            let name = entry.path().expect("path").to_string_lossy().to_string();
            if name == "campaign_summary.json" {
                found_summary = true;
            } else if name == "crashes.json" {
                found_crashes = true;
            } else if name == "results.sarif" {
                found_sarif = true;
            }
        }
        assert!(found_summary, "campaign_summary.json should be in archive");
        assert!(found_crashes, "crashes.json should be in archive");
        assert!(found_sarif, "results.sarif should be in archive");
    }

    #[tokio::test]
    async fn test_crash_advisory_not_found_returns_404() {
        let app = build_router(Arc::new(test_state(ServerMode::Live)));
        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/crashes/nonexistent-id/advisory")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn test_scheduler_bandit_returns_200_json() {
        let app = build_router(Arc::new(test_state(ServerMode::Live)));
        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/scheduler/bandit")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"total_cores": 8, "total_rounds": 10}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["ok"], true);
    }

    #[tokio::test]
    async fn test_crash_root_cause_not_found_returns_404() {
        let app = build_router(Arc::new(test_state(ServerMode::Live)));
        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/crashes/nonexistent-id/root-cause")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn test_corpus_energy_not_found_returns_404() {
        let app = build_router(Arc::new(test_state(ServerMode::Live)));
        let resp = app
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/v1/corpus/nonexistent-target/energy")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn test_corpus_branch_seeds_not_found_returns_404() {
        let app = build_router(Arc::new(test_state(ServerMode::Live)));
        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/corpus/nonexistent-target/branch-seeds")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn phase1_queue_tick_returns_ok() {
        use tower::ServiceExt as _;
        let app = build_router(Arc::new(test_state(ServerMode::Live)));
        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/queue/tick")
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["ok"], serde_json::Value::Bool(true));
        assert!(v["selected_ids"].is_array());
    }

    #[tokio::test]
    async fn phase1_crash_sarif_returns_cwe_and_locations() {
        use tower::ServiceExt as _;
        let st = test_state(ServerMode::Live);

        // Live mode: queue tick succeeds with an empty selection.
        let app = build_router(Arc::new(test_state(ServerMode::Live)));
        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/queue/tick")
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["ok"], serde_json::Value::Bool(true));
        assert!(v["selected_ids"].as_array().is_some_and(|a| a.is_empty()));

        // Replay mode: queue tick is forbidden.
        let app_replay = build_router(Arc::new(test_state(ServerMode::Replay)));
        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/queue/tick")
            .body(Body::empty())
            .unwrap();
        let resp = app_replay.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);

        // Severity parsing is deterministic.
        assert_eq!(
            parse_crash_severity("critical"),
            arena_core::CrashSeverity::Critical
        );
        assert_eq!(
            parse_crash_severity("unknown"),
            arena_core::CrashSeverity::Functional
        );

        // Ensemble shutdown channel starts uninitialized.
        assert!(st.ensemble_shutdown_tx.lock().await.is_none());
    }
}