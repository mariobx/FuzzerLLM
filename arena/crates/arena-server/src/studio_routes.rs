#![forbid(unsafe_code)]
//! Studio HTTP routes bridging the Create/Arena studio UI to the runner bridge.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::sync::{mpsc, oneshot};

use arena_core::{
    CampaignStore, PipelineStageEvent, QueueItem, QueueItemStatus, QueueSnapshot, QueueSource,
    RankingCandidate, RepairAttemptDiff, StudioJobKind, StudioJobStatus,
    StudioMode, StudioStateSnapshot, StudioTargetArtifact, WsServerMsg,
};
use arena_runner::{StudioJobHandle, 
    discover_studio_run_folders, redact_secrets, run_studio_bridge_streaming,
    validate_studio_path, PythonBridgeConfig, TargetCoverageReport,
};

use crate::state::AppState;

/// Build the Studio router mounted under `/api/v1/studio`.
pub fn studio_router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/api/v1/studio/state", get(get_state))
        .route("/api/v1/studio/jobs", post(create_job))
        .route("/api/v1/studio/jobs/{id}/cancel", post(cancel_job))
        .route("/api/v1/studio/runs", get(list_runs))
        .route("/api/v1/studio/runs/load", post(load_run))
        .route("/api/v1/studio/handoff", post(handoff))
        .route("/api/v1/studio/improve-from-arena", post(improve_from_arena))
        .route("/api/v1/studio/oss-fuzz/export", get(export_oss_fuzz))
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn error_json(status: StatusCode, message: impl Into<String>) -> axum::response::Response {
    (status, Json(json!({ "ok": false, "error": redact_secrets(&message.into()) }))).into_response()
}

fn allowed_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    if let Ok(cwd) = std::env::current_dir() {
        roots.push(cwd);
    }
    if let Ok(tmp) = std::env::temp_dir().canonicalize() {
        roots.push(tmp);
    } else {
        roots.push(std::env::temp_dir());
    }
    roots
}

fn bridge_bin() -> String {
    PythonBridgeConfig::detect(None)
        .bin_path
        .to_string_lossy()
        .to_string()
}

fn safe_identifier(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        out.push_str("target");
    }
    out
}

fn language_extension(language: &str) -> &'static str {
    match language.to_ascii_lowercase().as_str() {
        "rust" | "rs" => "rs",
        "c" | "cc" | "cpp" | "c++" | "cxx" => "cc",
        "go" | "golang" => "go",
        "python" | "py" => "py",
        "java" => "java",
        "javascript" | "js" => "js",
        "typescript" | "ts" => "ts",
        _ => "c",
    }
}

fn merge_bridge_result(
    state: &StudioStateSnapshot,
    result: &Value,
) -> (Vec<RankingCandidate>, Vec<StudioTargetArtifact>) {
    let updated = state.clone();
    let mut candidates = updated.candidates.clone();
    let mut targets = updated.targets.clone();

    if let Some(arr) = result.get("candidates").and_then(Value::as_array) {
        for c in arr {
            if let Ok(parsed) = serde_json::from_value::<RankingCandidate>(c.clone()) {
                candidates.push(parsed);
            }
        }
    }

    if let Some(arr) = result.get("targets").and_then(Value::as_array) {
        for t in arr {
            if let Ok(parsed) = serde_json::from_value::<StudioTargetArtifact>(t.clone()) {
                if let Some(existing) = targets.iter_mut().find(|e| e.target_id == parsed.target_id) {
                    existing.stage = parsed.stage;
                    if !parsed.harness_code.is_empty() {
                        existing.harness_code = parsed.harness_code;
                    }
                    if !parsed.source_code.is_empty() {
                        existing.source_code = parsed.source_code;
                    }
                    if !parsed.build_sh.is_empty() {
                        existing.build_sh = parsed.build_sh;
                    }
                    if !parsed.dockerfile.is_empty() {
                        existing.dockerfile = parsed.dockerfile;
                    }
                    if !parsed.project_yaml.is_empty() {
                        existing.project_yaml = parsed.project_yaml;
                    }
                    if !parsed.diagnostics.is_empty() {
                        existing.diagnostics = parsed.diagnostics;
                    }
                    if !parsed.repairs.is_empty() {
                        for r in parsed.repairs {
                            existing.repairs.push(r);
                        }
                    }
                } else {
                    targets.push(parsed);
                }
            }
        }
    }

    if let Some(repairs) = result.get("repairs").and_then(Value::as_array) {
        for r in repairs {
            if let Ok(parsed) = serde_json::from_value::<RepairAttemptDiff>(r.clone()) {
                if let Some(target) = targets.first_mut() {
                    target.repairs.push(parsed);
                }
            }
        }
    }

    (candidates, targets)
}

// ---------------------------------------------------------------------------
// 1. GET /api/v1/studio/state
// ---------------------------------------------------------------------------

async fn get_state(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let studio = state.studio_state.read().await;
    let mut snapshot = studio.clone();
    snapshot.exec_enabled = state.is_exec_enabled();
    (StatusCode::OK, Json(snapshot))
}

// ---------------------------------------------------------------------------
// 2. POST /api/v1/studio/jobs
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Deserialize)]
struct CreateJobRequest {
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    source_dir: Option<String>,
    #[serde(default)]
    provider_id: Option<String>,
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    guidance: Option<String>,
}

async fn create_job(
    State(state): State<Arc<AppState>>,
    Json(req): Json<CreateJobRequest>,
) -> impl IntoResponse {
    let roots = allowed_roots();

    if let Some(dir) = req.source_dir.as_deref() {
        if !dir.trim().is_empty() {
            if let Err(err) = validate_studio_path(dir, &roots) {
                return error_json(StatusCode::BAD_REQUEST, format!("invalid source_dir: {}", err));
            }
        }
    }

    let job_id = format!("studio-{}", now_ms());
    let (event_tx, mut event_rx) = mpsc::channel::<Value>(64);
    let (cancel_tx, cancel_rx) = oneshot::channel::<()>();

    let handle = StudioJobHandle::new(job_id.clone(), Some(cancel_tx));
    {
        let mut active = state.studio_active_job.lock().await;
        *active = Some(handle);
    }

    {
        let mut studio = state.studio_state.write().await;
        studio.active_job_id = Some(job_id.clone());
        studio.job_status = StudioJobStatus::Running;
        studio.stage = "Running".to_string();
        studio.exec_enabled = state.is_exec_enabled();
    }

    let request_json = json!({
        "action": "studio-job",
        "kind": req.kind.unwrap_or_else(|| "rank".to_string()),
        "source_dir": req.source_dir,
        "provider_id": req.provider_id,
        "model": req.model,
        "guidance": req.guidance,
        "job_id": job_id,
        "allowed_roots": roots.iter().map(|p| p.to_string_lossy().to_string()).collect::<Vec<_>>(),
    });

    let state_for_task = Arc::clone(&state);
    let job_id_for_task = job_id.clone();
    let args = vec![
        "--json".to_string(),
        request_json.to_string(),
    ];

    tokio::spawn(async move {
        let bridge = bridge_bin();
        let bridge_args = args.clone();

        let forward = {
            let state_fwd = Arc::clone(&state_for_task);
            let job_id_fwd = job_id_for_task.clone();
            tokio::spawn(async move {
                while let Some(event_val) = event_rx.recv().await {
                    if let Ok(parsed) = serde_json::from_value::<PipelineStageEvent>(event_val.clone()) {
                        state_fwd.broadcast(WsServerMsg::StudioStageEvent {
                            event: parsed.clone(),
                        });
                        let mut studio = state_fwd.studio_state.write().await;
                        studio.events.push(parsed);
                    } else if let Some(event_val) = event_val.get("event") {
                        if let Ok(parsed) =
                            serde_json::from_value::<PipelineStageEvent>(event_val.clone())
                        {
                            state_fwd.broadcast(WsServerMsg::StudioStageEvent {
                                event: parsed.clone(),
                            });
                            let mut studio = state_fwd.studio_state.write().await;
                            studio.events.push(parsed);
                        }
                    }
                    let _ = &job_id_fwd;
                }
            })
        };

        let result = run_studio_bridge_streaming(
            &bridge,
            &bridge_args,
            serde_json::Value::Null,
            event_tx,
            cancel_rx,
        )
        .await;

        let _ = forward.await;

        match result {
            Ok(value) => {
                let candidates;
                let targets;
                {
                    let studio = state_for_task.studio_state.read().await;
                    let (c, t) = merge_bridge_result(&studio, &value);
                    candidates = c;
                    targets = t;
                }
                {
                    let mut studio = state_for_task.studio_state.write().await;
                    studio.candidates = candidates;
                    studio.targets = targets;
                    studio.job_status = StudioJobStatus::Completed;
                    studio.stage = "Completed".to_string();
                    if let Some(usage) = value.get("usage") {
                        if let Ok(u) =
                            serde_json::from_value::<arena_core::LlmUsageTotals>(usage.clone())
                        {
                            studio.usage = u;
                        }
                    }
                    studio.exec_enabled = state_for_task.is_exec_enabled();
                }
                {
                    let mut active = state_for_task.studio_active_job.lock().await;
                    *active = None;
                }
            }
            Err(err) => {
                let mut studio = state_for_task.studio_state.write().await;
                studio.job_status = StudioJobStatus::Failed;
                studio.stage = format!("Failed: {}", redact_secrets(&err.to_string()));
                studio.exec_enabled = state_for_task.is_exec_enabled();
                drop(studio);
                let mut active = state_for_task.studio_active_job.lock().await;
                *active = None;
            }
        }

        let snapshot = {
            let studio = state_for_task.studio_state.read().await;
            studio.clone()
        };
        state_for_task.broadcast(WsServerMsg::StudioStateUpdated {
            snapshot: Box::new(snapshot),
        });
    });

    (
        StatusCode::OK,
        Json(json!({ "ok": true, "job_id": job_id, "status": "running" })),
    ).into_response()
    }

// ---------------------------------------------------------------------------
// 3. POST /api/v1/studio/jobs/{id}/cancel
// ---------------------------------------------------------------------------

async fn cancel_job(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> impl IntoResponse {
    {
        let mut active = state.studio_active_job.lock().await;
        if let Some(handle) = active.as_mut() {
            handle.cancel();
        }
        *active = None;
    }

    {
        let mut studio = state.studio_state.write().await;
        studio.job_status = StudioJobStatus::Cancelled;
        studio.stage = "Cancelled".to_string();
        studio.active_job_id = None;
        studio.exec_enabled = state.is_exec_enabled();
    }

    let snapshot = {
        let studio = state.studio_state.read().await;
        studio.clone()
    };
    state.broadcast(WsServerMsg::StudioStateUpdated {
        snapshot: Box::new(snapshot),
    });

    (
        StatusCode::OK,
        Json(json!({ "ok": true, "job_id": id })),
    ).into_response()
    }

// ---------------------------------------------------------------------------
// 4. GET /api/v1/studio/runs
// ---------------------------------------------------------------------------

async fn list_runs(State(_state): State<Arc<AppState>>) -> impl IntoResponse {
    let roots = allowed_roots();
    let runs = discover_studio_run_folders(&roots, 64);
    (StatusCode::OK, Json(json!({ "runs": runs }))).into_response()
    }

// ---------------------------------------------------------------------------
// 5. POST /api/v1/studio/runs/load
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct LoadRunRequest {
    path: String,
}

async fn load_run(
    State(state): State<Arc<AppState>>,
    Json(req): Json<LoadRunRequest>,
) -> impl IntoResponse {
    let roots = allowed_roots();
    if let Err(err) = validate_studio_path(&req.path, &roots) {
        return error_json(StatusCode::BAD_REQUEST, format!("invalid run path: {}", err));
    }

    let (event_tx, mut event_rx) = mpsc::channel::<Value>(64);
    let (_cancel_tx, cancel_rx) = oneshot::channel::<()>();

    let request_json = json!({
        "action": "studio-load-run",
        "run_dir": req.path,
        "path": req.path,
        "allowed_roots": roots.iter().map(|p| p.to_string_lossy().to_string()).collect::<Vec<_>>(),
    });

    let args = vec![
        "--json".to_string(),
        request_json.to_string(),
    ];

    let bridge = bridge_bin();
    let result = run_studio_bridge_streaming(
        &bridge,
        &args,
        serde_json::Value::Null,
        event_tx,
        cancel_rx,
    )
    .await;

    while let Ok(event_val) = event_rx.try_recv() {
        if let Ok(parsed) = serde_json::from_value::<PipelineStageEvent>(event_val.clone()) {
            state.broadcast(WsServerMsg::StudioStageEvent {
                event: parsed.clone(),
            });
            let mut studio = state.studio_state.write().await;
            studio.events.push(parsed);
        }
    }

    match result {
        Ok(value) => {
            let candidates;
            let targets;
            {
                let studio = state.studio_state.read().await;
                let (c, t) = merge_bridge_result(&studio, &value);
                candidates = c;
                targets = t;
            }
            {
                let mut studio = state.studio_state.write().await;
                studio.candidates = candidates;
                studio.targets = targets;
                studio.loaded_run_dir = Some(req.path.clone());
                studio.stage = "Loaded".to_string();
                if let Some(usage) = value.get("usage") {
                    if let Ok(u) =
                        serde_json::from_value::<arena_core::LlmUsageTotals>(usage.clone())
                    {
                        studio.usage = u;
                    }
                }
                studio.exec_enabled = state.is_exec_enabled();
            }
            let snapshot = {
                let studio = state.studio_state.read().await;
                studio.clone()
            };
            state.broadcast(WsServerMsg::StudioStateUpdated {
                snapshot: Box::new(snapshot.clone()),
            });
            (StatusCode::OK, Json(snapshot)).into_response()
        }
        Err(err) => error_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("failed to load run: {}", err),
        ),
    }
}

// ---------------------------------------------------------------------------
// 6. POST /api/v1/studio/handoff
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct HandoffRequest {
    target_id: String,
    #[serde(default)]
    harness_path: Option<String>,
    #[serde(default)]
    harness_code: Option<String>,
    #[serde(default)]
    language: Option<String>,
    #[serde(default)]
    corpus_dir: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    dict_entries: Option<Vec<String>>,
    #[serde(default)]
    switch_to_arena: Option<bool>,
}

async fn handoff(
    State(state): State<Arc<AppState>>,
    Json(req): Json<HandoffRequest>,
) -> impl IntoResponse {
    let roots = allowed_roots();
    let now = now_ms();

    // Resolve harness path: use provided path if valid, else write temp file.
    let harness_path = match req.harness_path.as_deref() {
        Some(p) if !p.trim().is_empty() => match validate_studio_path(p, &roots) {
            Ok(valid) => valid.to_string_lossy().to_string(),
            Err(_) => match &req.harness_code {
                Some(code) => match write_temp_harness(&req.target_id, &req.language, code) {
                    Ok(path) => path.to_string_lossy().to_string(),
                    Err(err) => return error_json(StatusCode::INTERNAL_SERVER_ERROR, err),
                },
                None => return error_json(
                    StatusCode::BAD_REQUEST,
                    "harness_path is outside allowed roots and no harness_code provided",
                ),
            },
        },
        _ => match &req.harness_code {
            Some(code) => match write_temp_harness(&req.target_id, &req.language, code) {
                Ok(path) => path.to_string_lossy().to_string(),
                Err(err) => return error_json(StatusCode::INTERNAL_SERVER_ERROR, err),
            },
            None => return error_json(
                StatusCode::BAD_REQUEST,
                "either harness_path or harness_code is required",
            ),
        },
    };

    let language = req.language.clone().unwrap_or_else(|| "c".to_string());
    let corpus_dir = req.corpus_dir.clone().unwrap_or_default();

    let source_id = format!("studio-handoff-{}", safe_identifier(&req.target_id));
    let source = QueueSource {
        id: source_id.clone(),
        path: harness_path.clone(),
        label: format!("Studio handoff for {}", req.target_id),
        watch_enabled: false,
        last_scan_ms: now,
        discovered_count: 1,
        created_at_ms: now,
    };

    let item_id = format!("q-{}", safe_identifier(&req.target_id));
    let item = QueueItem {
        id: item_id.clone(),
        source_id,
        batch_label: "studio-handoff".to_string(),
        target_id: req.target_id.clone(),
        name: req.target_id.clone(),
        language,
        harness_path: harness_path.clone(),
        binary_path: None,
        corpus_dir,
        source_files: vec![harness_path],
        status: QueueItemStatus::Ready,
        priority: 0,
        enabled: true,
        pinned_workers: None,
        build_log: String::new(),
        last_error: None,
        execs_total: 0,
        cov_edges: 0,
        crashes_found: 0,
        updated_at_ms: now,
    };

    let snapshot: QueueSnapshot = {
        let store = state.store.lock().await;
        let _ = store.upsert_queue_source(&source);
        let _ = store.upsert_queue_item(&item);
        match store.load_queue_snapshot() {
            Ok(snap) => snap,
            Err(err) => {
                return error_json(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("failed to load queue snapshot: {}", err),
                );
            }
        }
    };

    state.broadcast(WsServerMsg::QueueUpdated { snapshot });

    if req.switch_to_arena.unwrap_or(true) {
        let mut studio = state.studio_state.write().await;
        studio.mode = StudioMode::Arena;
    }

    (
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "queue_item_id": item_id,
            "target_id": req.target_id,
            "message": "Enqueued target into Arena queue",
        })),
    ).into_response()
    }

fn write_temp_harness(
    target_id: &str,
    language: &Option<String>,
    code: &str,
) -> Result<PathBuf, String> {
    let ext = language_extension(language.as_deref().unwrap_or("c"));
    let safe = safe_identifier(target_id);
    let mut dir = std::env::temp_dir();
    dir.push("arena-studio-handoff");
    std::fs::create_dir_all(&dir).map_err(|e| format!("failed to create temp dir: {}", e))?;
    let file = dir.join(format!("fuzz_{}.{}", safe, ext));
    std::fs::write(&file, code).map_err(|e| format!("failed to write harness: {}", e))?;
    Ok(file)
}

// ---------------------------------------------------------------------------
// 7. POST /api/v1/studio/improve-from-arena
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
struct PartialBranchInfo {
    #[serde(default)]
    file: String,
    #[serde(default)]
    line: u32,
    #[serde(default)]
    col: u32,
    #[serde(default)]
    taken_count: u64,
    #[serde(default)]
    not_taken_count: u64,
}

#[derive(Debug, Deserialize)]
struct ImproveFromArenaRequest {
    target_id: String,
    #[serde(default)]
    provider_id: Option<String>,
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    guidance: Option<String>,
    #[serde(default)]
    hotspots: Option<Vec<String>>,
    #[serde(default)]
    partial_branches: Option<Vec<PartialBranchInfo>>,
}

async fn improve_from_arena(
    State(state): State<Arc<AppState>>,
    Json(req): Json<ImproveFromArenaRequest>,
) -> impl IntoResponse {
    let cached: Option<TargetCoverageReport> = {
        let guard = state.coverage_cache.read().await;
        guard.get(&req.target_id).cloned()
    };

    let mut blockers: Vec<String> = Vec::new();
    let mut partials: Vec<PartialBranchInfo> = Vec::new();

    if let Some(cov) = cached {
        for blocker in cov.blockers {
            blockers.push(format!(
                "{}:{} {} [{}]",
                blocker.file, blocker.line, blocker.function_name, blocker.blocker_kind
            ));
        }
        for pb in cov.partial_branches {
            partials.push(PartialBranchInfo {
                file: pb.file,
                line: pb.line,
                col: pb.col,
                taken_count: pb.taken_count,
                not_taken_count: pb.not_taken_count,
            });
        }
    }

    if let Some(extra) = req.partial_branches {
        partials.extend(extra);
    }

    let hotspots = req.hotspots.unwrap_or_default();

    let mut guidance = String::new();
    if let Some(user_guidance) = req.guidance.as_deref() {
        let trimmed = user_guidance.trim();
        if !trimmed.is_empty() {
            guidance.push_str(trimmed);
            guidance.push('\n');
        }
    }

    if !blockers.is_empty() {
        guidance.push_str("Coverage blockers to address:\n");
        for b in &blockers {
            guidance.push_str("  - ");
            guidance.push_str(b);
            guidance.push('\n');
        }
    }

    if !partials.is_empty() {
        guidance.push_str("Partial branches to explore:\n");
        for p in &partials {
            guidance.push_str(&format!(
                "  - {}:{}:{} taken={} not_taken={}\n",
                p.file, p.line, p.col, p.taken_count, p.not_taken_count
            ));
        }
    }

    if !hotspots.is_empty() {
        guidance.push_str("Hotspots:\n");
        for h in &hotspots {
            guidance.push_str("  - ");
            guidance.push_str(h);
            guidance.push('\n');
        }
    }

    if guidance.trim().is_empty() {
        guidance = format!(
            "Improve fuzz harness for {} based on Arena coverage feedback.",
            req.target_id
        );
    }

    let job_spec = json!({
        "kind": StudioJobKind::ImproveFromArena,
        "target_id": req.target_id,
        "provider_id": req.provider_id,
        "model": req.model,
        "guidance": guidance,
        "hotspots": hotspots,
        "partial_branch_count": partials.len(),
        "blocker_count": blockers.len(),
    });

    {
        let mut studio = state.studio_state.write().await;
        studio.mode = StudioMode::Create;
    }

    (
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "target_id": req.target_id,
            "guidance": guidance,
            "job_spec": job_spec,
            "blocker_count": blockers.len(),
            "partial_branch_count": partials.len(),
        })),
    )
}

// ---------------------------------------------------------------------------
// 8. GET /api/v1/studio/oss-fuzz/export
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct ExportQuery {
    #[serde(default)]
    target_id: Option<String>,
}

async fn export_oss_fuzz(
    State(state): State<Arc<AppState>>,
    Query(query): Query<ExportQuery>,
) -> impl IntoResponse {
    let target = {
        let studio = state.studio_state.read().await;
        match query.target_id.as_deref() {
            Some(tid) => studio.targets.iter().find(|t| t.target_id == tid).cloned(),
            None => studio.targets.first().cloned(),
        }
    };

    let target = match target {
        Some(t) => t,
        None => {
            return error_json(StatusCode::NOT_FOUND, "no matching target found").into_response();
        }
    };

    let safe_id = safe_identifier(&target.target_id);
    let ext = language_extension(&target.language);

    let mut buf: Vec<u8> = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut buf);

        let dockerfile = if target.dockerfile.is_empty() {
            "FROM gcr.io/oss-fuzz-base/base-builder
COPY . /src
WORKDIR /src
COPY build.sh $SRC/
".to_string()
        } else {
            target.dockerfile.clone()
        };
        let build_sh = if target.build_sh.is_empty() {
            format!(
                "#!/bin/bash -eu\n$CXX $CXXFLAGS -o $OUT/fuzz_{id} $SRC/fuzz_{id}.{ext} $LIB_FUZZING_ENGINE\n",
                id = safe_id,
                ext = ext
            )
        } else {
            target.build_sh.clone()
        };
        let project_yaml = if target.project_yaml.is_empty() {
            format!(
                "homepage: \"https://example.com\"\nlanguage: {}\nmain_repo: \"\"\nauto_ccs:\n  - {}\n",
                target.language, safe_id
            )
        } else {
            target.project_yaml.clone()
        };

        let _ = append_tar_entry(&mut builder, "Dockerfile", dockerfile.as_bytes());
        let _ = append_tar_entry(&mut builder, "build.sh", build_sh.as_bytes());
        let _ = append_tar_entry(&mut builder, "project.yaml", project_yaml.as_bytes());

        let harness_name = format!("fuzz_{}.{}", safe_id, ext);
        let harness_code = if target.harness_code.is_empty() {
            format!("// harness for {}\n", target.target_id)
        } else {
            target.harness_code.clone()
        };
        let _ = append_tar_entry(&mut builder, &harness_name, harness_code.as_bytes());

        let _ = builder.finish();
    }

    let mut headers = HeaderMap::new();
    headers.insert(
        axum::http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/x-tar"),
    );
    let disposition = format!("attachment; filename=\"oss-fuzz-{}.tar\"", safe_id);
    if let Ok(value) = HeaderValue::from_str(&disposition) {
        headers.insert(axum::http::header::CONTENT_DISPOSITION, value);
    }

    (StatusCode::OK, headers, buf).into_response()
}

fn append_tar_entry<W: std::io::Write>(
    builder: &mut tar::Builder<W>,
    path: &str,
    data: &[u8],
) -> std::io::Result<()> {
    let mut header = tar::Header::new_gnu();
    header.set_size(data.len() as u64);
    header.set_mode(0o644);
    header.set_cksum();
    builder.append_data(&mut header, path, data)
}

// ---------------------------------------------------------------------------
// Unused-type marker to keep imports meaningful
// ---------------------------------------------------------------------------

#[allow(dead_code)]
struct _DummyStore(Option<Arc<tokio::sync::Mutex<CampaignStore>>>);