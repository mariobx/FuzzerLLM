#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::extract::{Path as AxumPath, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, patch, post, put};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

use arena_core::queue::{
    QueueItem, QueueItemStatus, QueueSchedulePolicy, QueueSnapshot, QueueSource,
};
use arena_core::WsServerMsg;
use arena_runner::queue_manager::{browse_directory, discover_harnesses_in_dir, select_next_items, FsBrowseResponse};

use crate::state::AppState;

/// Build the queue / batch scheduler / safe folder picker router.
///
/// `routes.rs::build_router` can merge this directly:
/// `router.merge(crate::queue_routes::queue_router()).with_state(state)`.
pub fn queue_router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/api/v1/queue/tick", post(tick_queue_scheduler))
        .route("/api/v1/queue", get(get_queue_snapshot))
        .route("/api/v1/queue/sources", post(create_queue_source))
        .route("/api/v1/queue/sources/{id}", delete(delete_queue_source))
        .route(
            "/api/v1/queue/sources/{id}/rescan",
            post(rescan_queue_source),
        )
        .route("/api/v1/queue/items/{id}", patch(patch_queue_item))
        .route("/api/v1/queue/items/{id}/retry", post(retry_queue_item))
        .route("/api/v1/queue/policy", put(put_queue_policy))
        .route("/api/v1/fs/browse", get(fs_browse))
}

// ---------------------------------------------------------------------------
// Error handling
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct ApiError {
    status: StatusCode,
    message: String,
}

impl ApiError {
    fn bad_request(message: impl Into<String>) -> Self {
        ApiError {
            status: StatusCode::BAD_REQUEST,
            message: message.into(),
        }
    }

    fn forbidden(message: impl Into<String>) -> Self {
        ApiError {
            status: StatusCode::FORBIDDEN,
            message: message.into(),
        }
    }

    fn not_found(message: impl Into<String>) -> Self {
        ApiError {
            status: StatusCode::NOT_FOUND,
            message: message.into(),
        }
    }

    fn internal(message: impl Into<String>) -> Self {
        ApiError {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            message: message.into(),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.status, Json(json!({ "error": self.message }))).into_response()
    }
}

fn now_ms() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn reject_replay(state: &AppState) -> Result<(), ApiError> {
    if state.is_replay() {
        return Err(ApiError::forbidden(
            "queue mutations are disabled in replay mode",
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Request / response payloads
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct CreateSourceRequest {
    path: String,
    #[serde(default)]
    label: Option<String>,
    #[serde(default)]
    watch_enabled: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct PatchItemRequest {
    #[serde(default)]
    priority: Option<i32>,
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    pinned_workers: Option<Option<u32>>,
    #[serde(default)]
    status: Option<QueueItemStatus>,
}

#[derive(Debug, Deserialize)]
struct PolicyRequest {
    #[serde(default)]
    mode: Option<arena_core::queue::QueuePolicyMode>,
    #[serde(default)]
    time_slice_secs: Option<u64>,
    #[serde(default)]
    build_concurrency: Option<u32>,
    #[serde(default)]
    max_fuzz_workers: Option<u32>,
}

#[derive(Debug, Deserialize)]
struct BrowseQuery {
    #[serde(default)]
    path: Option<String>,
}

#[derive(Debug, Serialize)]
struct OkResponse {
    ok: bool,
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn canonicalize_dir(raw: &str) -> Result<PathBuf, ApiError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ApiError::bad_request("path must not be empty"));
    }
    let candidate = Path::new(trimmed);
    let canonical = std::fs::canonicalize(candidate)
        .map_err(|e| ApiError::bad_request(format!("invalid path: {e}")))?;
    if !canonical.is_dir() {
        return Err(ApiError::bad_request("path is not a directory"));
    }
    Ok(canonical)
}

fn default_label_for(path: &Path) -> String {
    path.file_name()
        .and_then(|n| n.to_str())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .unwrap_or_else(|| path.to_string_lossy().to_string())
}

fn corpus_root() -> PathBuf {
    std::env::temp_dir().join("fuzzerllm-arena-corpora")
}

fn build_queue_item(source: &QueueSource, discovered: &QueueItem) -> QueueItem {
    let now = now_ms();
    QueueItem {
        id: Uuid::new_v4().to_string(),
        source_id: source.id.clone(),
        batch_label: source.label.clone(),
        target_id: discovered.target_id.clone(),
        name: discovered.name.clone(),
        language: discovered.language.clone(),
        harness_path: discovered.harness_path.clone(),
        binary_path: None,
        corpus_dir: discovered.corpus_dir.clone(),
        source_files: discovered.source_files.clone(),
        status: QueueItemStatus::Pending,
        priority: 0,
        enabled: true,
        pinned_workers: None,
        build_log: String::new(),
        last_error: None,
        execs_total: 0,
        cov_edges: 0,
        crashes_found: 0,
        updated_at_ms: now,
    }
}

async fn broadcast_snapshot(state: &AppState) {
    let snapshot = {
        let store = state.store.lock().await;
        store.load_queue_snapshot()
    };
    if let Ok(snapshot) = snapshot {
        state.broadcast(WsServerMsg::QueueUpdated { snapshot });
    }
}

/// Spawn background compilation for a set of queue items.
///
/// Each item transitions `Pending -> Building -> Ready | Failed` in SQLite and
/// a `QueueUpdated` snapshot is broadcast after each transition.
fn spawn_build_tasks(state: Arc<AppState>, items: Vec<QueueItem>) {
    if items.is_empty() {
        return;
    }
    tokio::spawn(async move {
        for item in items {
            let item_id = item.id.clone();
            let harness_path = item.harness_path.clone();

            // Mark as Building.
            {
                let store = state.store.lock().await;
                let _ = store.update_queue_item_build(
                    &item_id,
                    QueueItemStatus::Building,
                    None,
                    "",
                    None,
                    now_ms(),
                );
            }
            broadcast_snapshot(&state).await;

            // Perform the build (blocking filesystem work off the async runtime).
            let build_result = tokio::task::spawn_blocking(move || {
                build_harness_binary(Path::new(&harness_path))
            })
            .await;

            let (status, binary_path, build_log, last_error) = match build_result {
                Ok(Ok(bin)) => (
                    QueueItemStatus::Ready,
                    Some(bin.to_string_lossy().to_string()),
                    "build succeeded".to_string(),
                    None,
                ),
                Ok(Err(err)) => (
                    QueueItemStatus::Failed,
                    None,
                    format!("build failed: {err}"),
                    Some(err),
                ),
                Err(join_err) => (
                    QueueItemStatus::Failed,
                    None,
                    format!("build task panicked: {join_err}"),
                    Some("build task panicked".to_string()),
                ),
            };

            {
                let store = state.store.lock().await;
                let _ = store.update_queue_item_build(
                    &item_id,
                    status,
                    binary_path.as_deref(),
                    &build_log,
                    last_error.as_deref(),
                    now_ms(),
                );
            }
            broadcast_snapshot(&state).await;
        }
    });
}

/// Minimal harness build step: verify the harness file exists and is readable.
///
/// The full compiler integration lives in the runner; here we validate the
/// harness path and return it as the resolved binary artifact path.
fn build_harness_binary(harness_path: &Path) -> Result<PathBuf, String> {
    if !harness_path.exists() {
        return Err(format!(
            "harness file not found: {}",
            harness_path.display()
        ));
    }
    if !harness_path.is_file() {
        return Err(format!(
            "harness path is not a file: {}",
            harness_path.display()
        ));
    }
    Ok(harness_path.to_path_buf())
}

fn allowed_roots(state: &AppState) -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> = Vec::new();

    if let Ok(cwd) = std::env::current_dir() {
        roots.push(cwd);
    }
    if let Ok(home) = std::env::var("HOME") {
        if !home.is_empty() {
            roots.push(PathBuf::from(home));
        }
    }
    roots.push(PathBuf::from("/tmp"));

    if let Some(manifest) = state.manifest.as_ref() {
        let source_root = PathBuf::from(&manifest.source_root);
        if !source_root.as_os_str().is_empty() {
            roots.push(source_root);
        }
    }

    roots
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

async fn get_queue_snapshot(
    State(state): State<Arc<AppState>>,
) -> Result<Json<QueueSnapshot>, ApiError> {
    let store = state.store.lock().await;
    let snapshot = store
        .load_queue_snapshot()
        .map_err(|e| ApiError::internal(format!("failed to load queue snapshot: {e}")))?;
    Ok(Json(snapshot))
}

async fn create_queue_source(
    State(state): State<Arc<AppState>>,
    Json(req): Json<CreateSourceRequest>,
) -> Result<Json<QueueSource>, ApiError> {
    reject_replay(&state)?;
    if !state.is_exec_enabled() {
        return Err(ApiError::forbidden("queue execution is locked until --dangerously-execute-created-code is enabled"));
    }

    let canonical = canonicalize_dir(&req.path)?;
    let canonical_str = canonical.to_string_lossy().to_string();

    let label = req
        .label
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .unwrap_or_else(|| default_label_for(&canonical));

    let now = now_ms();
    let source = QueueSource {
        id: Uuid::new_v4().to_string(),
        path: canonical_str.clone(),
        label,
        watch_enabled: req.watch_enabled.unwrap_or(true),
        last_scan_ms: now,
        discovered_count: 0,
        created_at_ms: now,
    };

    let corpus_root = corpus_root();
    let discovered = discover_harnesses_in_dir(
        &canonical,
        &source.id,
        &source.label,
        &corpus_root,
    );

    let mut source = source;
    source.discovered_count = discovered.len() as u32;

    let mut new_items: Vec<QueueItem> = Vec::with_capacity(discovered.len());
    for harness in &discovered {
        new_items.push(build_queue_item(&source, harness));
    }

    {
        let store = state.store.lock().await;
        store
            .upsert_queue_source(&source)
            .map_err(|e| ApiError::internal(format!("failed to persist source: {e}")))?;
        for item in &new_items {
            store
                .upsert_queue_item(item)
                .map_err(|e| ApiError::internal(format!("failed to persist item: {e}")))?;
        }
    }

    broadcast_snapshot(&state).await;
    spawn_build_tasks(state.clone(), new_items);

    Ok(Json(source))
}

async fn delete_queue_source(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> Result<Json<OkResponse>, ApiError> {
    reject_replay(&state)?;

    let deleted = {
        let store = state.store.lock().await;
        store
            .delete_queue_source(&id)
            .map_err(|e| ApiError::internal(format!("failed to delete source: {e}")))?
    };

    if !deleted {
        return Err(ApiError::not_found("queue source not found"));
    }

    broadcast_snapshot(&state).await;
    Ok(Json(OkResponse { ok: deleted }))
}

async fn rescan_queue_source(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> Result<Json<QueueSnapshot>, ApiError> {
    reject_replay(&state)?;

    let mut source = {
        let store = state.store.lock().await;
        let sources = store
            .list_queue_sources()
            .map_err(|e| ApiError::internal(format!("failed to list sources: {e}")))?;
        sources
            .into_iter()
            .find(|s| s.id == id)
            .ok_or_else(|| ApiError::not_found("queue source not found"))?
    };

    let canonical = canonicalize_dir(&source.path)?;
    let corpus_root = corpus_root();
    let discovered = discover_harnesses_in_dir(
        &canonical,
        &source.id,
        &source.label,
        &corpus_root,
    );

    let existing_items = {
        let store = state.store.lock().await;
        store
            .list_queue_items()
            .map_err(|e| ApiError::internal(format!("failed to list items: {e}")))?
    };

    let existing_harness_paths: std::collections::HashSet<String> = existing_items
        .iter()
        .filter(|i| i.source_id == source.id)
        .map(|i| i.harness_path.clone())
        .collect();

    let mut new_items: Vec<QueueItem> = Vec::new();
    for harness in &discovered {
        if !existing_harness_paths.contains(&harness.harness_path) {
            new_items.push(build_queue_item(&source, harness));
        }
    }

    source.last_scan_ms = now_ms();
    source.discovered_count = discovered.len() as u32;

    let snapshot = {
        let store = state.store.lock().await;
        store
            .upsert_queue_source(&source)
            .map_err(|e| ApiError::internal(format!("failed to persist source: {e}")))?;
        for item in &new_items {
            store
                .upsert_queue_item(item)
                .map_err(|e| ApiError::internal(format!("failed to persist item: {e}")))?;
        }
        store
            .load_queue_snapshot()
            .map_err(|e| ApiError::internal(format!("failed to load snapshot: {e}")))?
    };

    state.broadcast(WsServerMsg::QueueUpdated {
        snapshot: snapshot.clone(),
    });
    spawn_build_tasks(state.clone(), new_items);

    Ok(Json(snapshot))
}

async fn patch_queue_item(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
    Json(req): Json<PatchItemRequest>,
) -> Result<Json<QueueItem>, ApiError> {
    reject_replay(&state)?;

    let mut item = {
        let store = state.store.lock().await;
        store
            .get_queue_item(&id)
            .map_err(|e| ApiError::internal(format!("failed to load item: {e}")))?
            .ok_or_else(|| ApiError::not_found("queue item not found"))?
    };

    if let Some(priority) = req.priority {
        item.priority = priority;
    }
    if let Some(enabled) = req.enabled {
        item.enabled = enabled;
    }
    if let Some(pinned) = req.pinned_workers {
        item.pinned_workers = pinned;
    }
    if let Some(status) = req.status {
        item.status = status;
    }
    item.updated_at_ms = now_ms();

    {
        let store = state.store.lock().await;
        store
            .upsert_queue_item(&item)
            .map_err(|e| ApiError::internal(format!("failed to persist item: {e}")))?;
    }

    broadcast_snapshot(&state).await;
    Ok(Json(item))
}

async fn retry_queue_item(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> Result<Json<QueueItem>, ApiError> {
    reject_replay(&state)?;

    let mut item = {
        let store = state.store.lock().await;
        store
            .get_queue_item(&id)
            .map_err(|e| ApiError::internal(format!("failed to load item: {e}")))?
            .ok_or_else(|| ApiError::not_found("queue item not found"))?
    };

    item.status = QueueItemStatus::Pending;
    item.last_error = None;
    item.build_log.clear();
    item.updated_at_ms = now_ms();

    {
        let store = state.store.lock().await;
        store
            .upsert_queue_item(&item)
            .map_err(|e| ApiError::internal(format!("failed to persist item: {e}")))?;
    }

    broadcast_snapshot(&state).await;
    spawn_build_tasks(state.clone(), vec![item.clone()]);

    Ok(Json(item))
}

async fn put_queue_policy(
    State(state): State<Arc<AppState>>,
    Json(req): Json<PolicyRequest>,
) -> Result<Json<QueueSchedulePolicy>, ApiError> {
    reject_replay(&state)?;

    let mut policy = {
        let store = state.store.lock().await;
        store
            .get_queue_policy()
            .map_err(|e| ApiError::internal(format!("failed to load policy: {e}")))?
    };

    if let Some(mode) = req.mode {
        policy.mode = mode;
    }
    if let Some(time_slice_secs) = req.time_slice_secs {
        policy.time_slice_secs = time_slice_secs;
    }
    if let Some(build_concurrency) = req.build_concurrency {
        policy.build_concurrency = build_concurrency;
    }
    if let Some(max_fuzz_workers) = req.max_fuzz_workers {
        policy.max_fuzz_workers = max_fuzz_workers;
    }

    policy.sanitize();

    {
        let store = state.store.lock().await;
        store
            .save_queue_policy(&policy)
            .map_err(|e| ApiError::internal(format!("failed to save policy: {e}")))?;
    }

    broadcast_snapshot(&state).await;
    let _ = apply_queue_schedule_tick(&state, 0).await;
    Ok(Json(policy))
}

async fn fs_browse(
    State(state): State<Arc<AppState>>,
    Query(query): Query<BrowseQuery>,
) -> Result<Json<FsBrowseResponse>, ApiError> {
    let roots = allowed_roots(&state);
    let response = browse_directory(query.path.as_deref(), &roots)
        .map_err(|e| ApiError::bad_request(format!("invalid browse path: {e}")))?;
    Ok(Json(response))
}

async fn apply_queue_schedule_tick(state: &AppState, tick_index: u64) -> Result<Vec<String>, ApiError> {
    let mut changed = false;
    let selected: Vec<String> = {
        let store = state.store.lock().await;
        let snapshot = store.load_queue_snapshot().map_err(|e| ApiError::internal(format!("failed to load queue snapshot: {e}")))?;
        let max_slots = (snapshot.policy.max_fuzz_workers as usize).max(1);
        let selected = select_next_items(&snapshot.items, &snapshot.policy, max_slots, tick_index);
        let selected_set: std::collections::HashSet<&str> = selected.iter().map(String::as_str).collect();
        for item in snapshot.items.iter() {
            let next = if item.status == QueueItemStatus::Ready && selected_set.contains(item.id.as_str()) {
                QueueItemStatus::Running
            } else if item.status == QueueItemStatus::Running && !selected_set.contains(item.id.as_str()) {
                QueueItemStatus::Ready
            } else {
                continue;
            };
            let mut updated = item.clone();
            updated.status = next;
            updated.updated_at_ms = now_ms();
            let _ = store.upsert_queue_item(&updated);
            changed = true;
        }
        drop(selected_set);
        selected
    };
    if changed {
        broadcast_snapshot(state).await;
    }
    Ok(selected)
}

async fn tick_queue_scheduler(State(state): State<Arc<AppState>>) -> Result<Json<serde_json::Value>, ApiError> {
    reject_replay(&state)?;
    let tick = (now_ms().max(0) as u64) / 1000;
    let selected = apply_queue_schedule_tick(&state, tick).await?;
    Ok(Json(json!({ "ok": true, "selected_ids": selected })))
}
