#![forbid(unsafe_code)]

//! Arena v3 backend endpoints and background loops.
//!
//! Provides telemetry, coverage, corpus, and provider-model endpoints along
//! with the local fleet heartbeat loop, auto-coverage loop, and campaign
//! history enrichment helpers.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::extract::{Path as AxumPath, Query, State};
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use arena_core::{
    CampaignHeader, CampaignState, DiagnosticLevel, HostCapabilities, HostNodeStatus, Language,
    ProviderProtocol, TargetSpec,
};
use arena_runner::{
    attach_source_lines, collect_target_coverage_in_bwrap, compute_blocker_overlay,
    FileCoverageOverlay, SandboxLimits, TargetCoverageReport,
};

use crate::AppState;

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

pub fn v3_router() -> Router<Arc<AppState>> {
    Router::new()
        .route(
            "/api/v1/telemetry/targets/{target_id}",
            get(get_target_telemetry),
        )
        .route("/api/v1/coverage", get(all_targets_coverage))
        .route("/api/v1/corpus", get(all_targets_corpus))
        .route("/api/v1/providers/{id}/models", get(list_provider_models))
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn shannon_entropy_bits(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    let mut entropy = 0.0f64;
    for &c in counts.iter() {
        if c > 0 {
            let p = (c as f64) / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

fn ascii_preview(data: &[u8]) -> String {
    data.iter()
        .map(|&b| {
            if (0x20..=0x7e).contains(&b) {
                b as char
            } else {
                '.'
            }
        })
        .collect()
}

async fn live_snapshot(
    state: &AppState,
) -> (arena_core::AggregateTelemetry, Vec<arena_core::WorkerTelemetry>) {
    let (camp_state, elapsed_secs, duration_limit_secs) = if let Some(pool) = &state.pool {
        (
            pool.current_state().await,
            pool.elapsed_secs().await,
            pool.duration_limit_secs().await,
        )
    } else {
        (CampaignState::Idle, 0, 0)
    };
    let now = now_ms() as i64;
    let mut agg = state.aggregator.lock().await;
    agg.snapshot(now, elapsed_secs, duration_limit_secs, camp_state)
}

// ---------------------------------------------------------------------------
// Telemetry
// ---------------------------------------------------------------------------

async fn get_target_telemetry(
    State(state): State<Arc<AppState>>,
    AxumPath(target_id): AxumPath<String>,
) -> Json<Value> {
    let points = state.aggregator.lock().await.target_history(&target_id);
    Json(json!({
        "target_id": target_id,
        "points": points,
    }))
}

// ---------------------------------------------------------------------------
// Coverage
// ---------------------------------------------------------------------------

async fn all_targets_coverage(State(state): State<Arc<AppState>>) -> Json<Value> {
    let manifest = state.manifest.clone();
    let coverage_cache = state.coverage_cache.read().await.clone();
    let (_agg, workers) = live_snapshot(&state).await;

    let mut rows: Vec<Value> = Vec::new();
    let mut all_blockers: Vec<Value> = Vec::new();
    let mut total_covered_lines: u64 = 0;
    let mut total_lines: u64 = 0;
    let mut total_edges: u64 = 0;

    if let Some(manifest) = manifest.as_ref() {
        for target in &manifest.targets {
            let target_id = target.id.clone();

            let mut cov_edges: u64 = 0;
            let mut execs_per_sec: f64 = 0.0;
            for w in &workers {
                if w.target_id == target_id {
                    cov_edges = cov_edges.max(w.cov_edges);
                    execs_per_sec += w.execs_per_sec;
                }
            }

            let (covered_lines, total_lines_t, line_pct, file_count, top_blocker) =
                if let Some(report) = coverage_cache.get(&target_id) {
                    for b in &report.blockers {
                        all_blockers.push(json!({
                            "file": b.file,
                            "line": b.line,
                            "function_name": b.function_name,
                            "blocker_kind": b.blocker_kind,
                            "kind": b.blocker_kind,
                            "priority_score": b.priority_score,
                            "priority": b.priority_score,
                            "detail": format!("{} ({})", b.function_name, b.blocker_kind),
                        }));
                    }

                    let top_blocker = report.blockers.first().map(|b| {
                        json!({
                            "file": b.file,
                            "line": b.line,
                            "function_name": b.function_name,
                            "blocker_kind": b.blocker_kind,
                            "kind": b.blocker_kind,
                            "priority_score": b.priority_score,
                            "priority": b.priority_score,
                            "detail": format!("{} ({})", b.function_name, b.blocker_kind),
                        })
                    });

                    (
                        report.total_covered_lines as u64,
                        report.total_executable_lines as u64,
                        report.line_coverage_pct,
                        report.files.len(),
                        top_blocker,
                    )
                } else {
                    let file_count = if !target.source_files.is_empty() {
                        target.source_files.len()
                    } else if !target.harness_path.as_os_str().is_empty() {
                        1
                    } else {
                        0
                    };
                    (0u64, 0u64, 0.0f64, file_count, None::<Value>)
                };

            total_covered_lines += covered_lines;
            total_lines += total_lines_t;
            total_edges += cov_edges;

            rows.push(json!({
                "target_id": target_id,
                "name": target.name,
                "language": target.language.as_str(),
                "file_count": file_count,
                "covered_lines": covered_lines,
                "total_lines": total_lines_t,
                "executable_lines": total_lines_t,
                "line_pct": line_pct,
                "line_coverage_pct": line_pct,
                "blocker_count": if top_blocker.is_some() { 1 } else { 0 },
                "top_blocker": top_blocker,
                "cov_edges": cov_edges,
                "execs_per_sec": execs_per_sec,
            }));
        }
    }

    let overall_line_pct = if total_lines > 0 {
        (total_covered_lines as f64 / total_lines as f64) * 100.0
    } else {
        0.0
    };

    all_blockers.sort_by(|a, b| {
        let pa = a.get("priority").and_then(|v| v.as_f64()).unwrap_or(0.0);
        let pb = b.get("priority").and_then(|v| v.as_f64()).unwrap_or(0.0);
        pb.partial_cmp(&pa).unwrap_or(std::cmp::Ordering::Equal)
    });
    all_blockers.truncate(30);

    Json(json!({
        "targets": rows,
        "blockers": all_blockers,
        "total_cov_edges": total_edges,
        "overall_line_coverage_pct": overall_line_pct,
        "total_blockers": all_blockers.len(),

        "summary": {
            "target_count": rows.len(),
            "covered_lines": total_covered_lines,
            "total_lines": total_lines,
            "line_pct": overall_line_pct,
            "line_coverage_pct": overall_line_pct,
            "blocker_count": all_blockers.len(),
            "total_edges": total_edges,
        }
    }))
}

// ---------------------------------------------------------------------------
// Corpus
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct CorpusAllQuery {
    pub offset: Option<usize>,
    pub limit: Option<usize>,
}

async fn all_targets_corpus(
    State(state): State<Arc<AppState>>,
    Query(q): Query<CorpusAllQuery>,
) -> Json<Value> {
    let offset = q.offset.unwrap_or(0);
    let limit = q.limit.unwrap_or(100).clamp(1, 500);

    let manifest = state.manifest.clone();

    let mut entries: Vec<Value> = Vec::new();
    let mut counts_map: BTreeMap<String, usize> = BTreeMap::new();

    if let Some(manifest) = manifest.as_ref() {
        for target in &manifest.targets {
            let corpus_dir = &target.corpus_dir;
            let read_dir = match std::fs::read_dir(corpus_dir) {
                Ok(rd) => rd,
                Err(_) => continue,
            };

            for dir_entry in read_dir.flatten() {
                let path = dir_entry.path();
                let file_type = match dir_entry.file_type() {
                    Ok(ft) => ft,
                    Err(_) => continue,
                };
                if !file_type.is_file() {
                    continue;
                }
                let filename = match dir_entry.file_name().into_string() {
                    Ok(name) => name,
                    Err(_) => continue,
                };
                if filename.starts_with('.') {
                    continue;
                }

                let data = match std::fs::read(&path) {
                    Ok(d) => d,
                    Err(_) => continue,
                };

                let size_bytes = data.len() as u64;

                let modified_ms = dir_entry
                    .metadata()
                    .ok()
                    .and_then(|m| m.modified().ok())
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_millis() as u64)
                    .unwrap_or(0);

                let mut hasher = Sha256::new();
                hasher.update(&data);
                let sha256 = hex::encode(hasher.finalize());

                let entropy_sample = &data[..data.len().min(4096)];
                let entropy_bits = shannon_entropy_bits(entropy_sample);

                let preview_sample = &data[..data.len().min(48)];
                let preview = ascii_preview(preview_sample);

                *counts_map.entry(target.id.clone()).or_insert(0) += 1;

                entries.push(json!({
                    "filename": filename,
                    "target_id": target.id,
                    "target_name": target.name,
                    "language": target.language.as_str(),
                    "lane": "default",
                    "size_bytes": size_bytes,
                    "modified_ms": modified_ms,
                    "sha256": sha256,
                    "entropy_bits": entropy_bits,
                    "preview": preview,
                }));
            }
        }
    }

    entries.sort_by(|a, b| {
        let ma = a.get("modified_ms").and_then(|v| v.as_u64()).unwrap_or(0);
        let mb = b.get("modified_ms").and_then(|v| v.as_u64()).unwrap_or(0);
        mb.cmp(&ma).then_with(|| {
            let fa = a.get("filename").and_then(|v| v.as_str()).unwrap_or("");
            let fb = b.get("filename").and_then(|v| v.as_str()).unwrap_or("");
            fa.cmp(fb)
        })
    });

    let total = entries.len();
    let page: Vec<Value> = entries.into_iter().skip(offset).take(limit).collect();

    Json(json!({
        "seeds": page,
        "total": total,
        "offset": offset,
        "limit": limit,
        "target_counts": counts_map,
        "target_count": counts_map.len(),
    }))
}

// ---------------------------------------------------------------------------
// Provider models
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct ModelsQuery {
    pub refresh: Option<String>,
}

fn is_cloud_model(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    let cloud_markers = [
        "gpt-", "o1", "o3", "claude", "gemini", "davinci", "turbo", "text-embedding",
    ];
    cloud_markers.iter().any(|m| lower.contains(m))
}

fn normalize_base_url(base_url: &str) -> String {
    base_url.trim().trim_end_matches('/').to_string()
}

fn parse_models_payload(value: &Value) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(arr) = value.get("data").and_then(|v| v.as_array()) {
        for item in arr {
            if let Some(id) = item.get("id").and_then(|v| v.as_str()) {
                out.push(id.to_string());
            }
        }
    }
    if let Some(arr) = value.get("models").and_then(|v| v.as_array()) {
        for item in arr {
            if let Some(id) = item.get("id").and_then(|v| v.as_str()) {
                out.push(id.to_string());
            } else if let Some(name) = item.get("name").and_then(|v| v.as_str()) {
                out.push(name.to_string());
            } else if let Some(s) = item.as_str() {
                out.push(s.to_string());
            }
        }
    }
    out
}

async fn list_provider_models(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
    Query(q): Query<ModelsQuery>,
) -> (StatusCode, Json<Value>) {
    if state.is_replay() {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({
                "ok": false,
                "provider_id": id,
                "error": "server is in replay mode",
            })),
        );
    }
    let refresh = q
        .refresh
        .as_deref()
        .map(|s| matches!(s.to_ascii_lowercase().as_str(), "true" | "1" | "yes"))
        .unwrap_or(false);

    if !refresh {
        let cache = state.models_cache.read().await;
        if let Some((fetched_at, models)) = cache.get(&id) {
            if fetched_at.elapsed() < Duration::from_secs(60) {
                let fetched_at_ms = now_ms().saturating_sub(fetched_at.elapsed().as_millis() as u64);
                return (
                    StatusCode::OK,
                    Json(json!({
                        "ok": true,
                        "provider_id": id,
                        "models": models,
                        "count": models.len(),
                        "cached": true,
                        "fetched_at_ms": fetched_at_ms,
                        "error": Value::Null,
                    })),
                );
            }
        }
    }

    // Resolve provider config.
    let mut base_url = String::new();
    let mut protocol = ProviderProtocol::OpenAi;
    let mut secret: Option<String> = None;
    let mut known = false;

    if let Some((record, resolved)) = state.provider_store.resolve_secret_server_side(&id) {
        base_url = record.base_url.clone();
        protocol = record.protocol;
        secret = resolved;
        known = true;
    } else {
        for entry in state.provider_store.list_status() {
            if entry.id == id {
                base_url = entry.base_url.clone();
                protocol = entry.protocol;
                known = true;
                break;
            }
        }
    }

    if !known {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({
                "ok": false,
                "provider_id": id,
                "error": "unknown provider",
            })),
        );
    }

    let base = normalize_base_url(&base_url);
    let url = match protocol {
        ProviderProtocol::Anthropic => format!("{base}/v1/models"),
        ProviderProtocol::Gemini => format!("{base}/v1beta/models"),
        _ => {
            if base.ends_with("/v1") {
                format!("{base}/models")
            } else {
                format!("{base}/v1/models")
            }
        }
    };

    if !(url.starts_with("http://") || url.starts_with("https://"))

        || url.chars().any(|c| c.is_whitespace() || c.is_control())

    {

        return (

            StatusCode::BAD_REQUEST,

            Json(json!({

                "ok": false,

                "provider_id": id,

                "error": "invalid provider url",

            })),

        );

    }

    let client = match reqwest::Client::builder().redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(5))
        .build()
    {
        Ok(c) => c,
        Err(_) => {
            state.record_diagnostic(
                DiagnosticLevel::Warn,
                "v3_routes",
                "list_provider_models",
                Some(id.clone()),
                Some(500),
                "failed to build http client",
                None,
            );
            return (
                StatusCode::OK,
                Json(json!({
                    "ok": false,
                    "provider_id": id,
                    "models": [],
                    "count": 0,
                    "cached": false,
                    "fetched_at_ms": now_ms(),
                    "error": "client build failed",
                })),
            );
        }
    };

    let mut req = client.get(&url);
    if let Some(tok) = secret.as_ref() {
        match protocol {
            ProviderProtocol::Anthropic => {
                req = req.header("x-api-key", tok);
            }
            _ => {
                req = req.header("Authorization", format!("Bearer {tok}"));
            }
        }
    }

    let fetch_result = req.send().await;

    let mut models: Vec<String> = Vec::new();
    let mut error: Option<String> = None;

    match fetch_result {
        Ok(resp) => {
            let status = resp.status();
            if status.is_success() {
                match resp.json::<Value>().await {
                    Ok(v) => {
                        models = parse_models_payload(&v);
                    }
                    Err(_) => {
                        error = Some("invalid json response".to_string());
                    }
                }
            } else {
                error = Some(format!("upstream status {}", status.as_u16()));
            }
        }
        Err(_) => {
            error = Some("request failed".to_string());
        }
    }

    if let Some(err) = &error {
        state.record_diagnostic(
            DiagnosticLevel::Warn,
            "v3_routes",
            "list_provider_models",
            Some(id.clone()),
            None,
            format!("model fetch failed: {err}"),
            None,
        );
    }

    // Dedupe, sort local-first then alphabetical, cap at 600.
    let mut unique: Vec<String> = models;
    unique.sort();
    unique.dedup();
    unique.sort_by(|a, b| {
        let ca = is_cloud_model(a);
        let cb = is_cloud_model(b);
        ca.cmp(&cb).then_with(|| a.cmp(b))
    });
    if unique.len() > 600 {
        unique.truncate(600);
    }

    let fetched_at_ms = now_ms();
    if error.is_none() {
        state.models_cache.write().await.insert(
            id.clone(),
            (Instant::now(), unique.clone()),
        );
    }

    (
        StatusCode::OK,
        Json(json!({
            "ok": error.is_none(),
            "provider_id": id,
            "models": unique,
            "count": unique.len(),
            "cached": false,
            "fetched_at_ms": fetched_at_ms,
            "error": error,
        })),
    )
}

// ---------------------------------------------------------------------------
// Static seed coverage report
// ---------------------------------------------------------------------------

pub fn static_seed_coverage_report(
    target: &TargetSpec,
    source_root: &Path,
) -> TargetCoverageReport {
    let mut files: Vec<FileCoverageOverlay> = Vec::new();

    let sources: Vec<_> = if !target.source_files.is_empty() {
        target.source_files.clone()
    } else if !target.harness_path.as_os_str().is_empty() {
        vec![target.harness_path.clone()]
    } else {
        Vec::new()
    };

    for src in &sources {
        let executable_lines = std::fs::read_to_string(src)
            .map(|s| s.lines().count() as u32)
            .unwrap_or(0);
        files.push(FileCoverageOverlay {
            file: src.display().to_string(),
            covered_lines: 0,
            executable_lines,
            coverage_pct: 0.0,
            blocker_count: 0,
            lines: Vec::new(),
            branches_covered: 0,
            branches_total: 0,
            branch_coverage_pct: 0.0,
            partial_branches: Vec::new(),
        });
    }

    attach_source_lines(&mut files, source_root);

    let mut blockers: Vec<arena_runner::StaticBlockerInput> = Vec::new();
    for sb in &target.static_blockers {
        blockers.push(arena_runner::StaticBlockerInput {
            file: sb.file.clone(),
            line: sb.line,
            function_name: sb.function.clone(),
            blocker_kind: sb.kind.clone(),
            uncovered_descendants: sb.complexity,
        });
    }

    let reachable = target
        .static_reachability
        .as_ref()
        .map(|r| r.reachable_functions)
        .unwrap_or(0);

    compute_blocker_overlay(&target.id, files, reachable, &blockers)
}

// ---------------------------------------------------------------------------
// Local host detection
// ---------------------------------------------------------------------------

fn read_meminfo_mb() -> (u64, u64) {
    let content = std::fs::read_to_string("/proc/meminfo").unwrap_or_default();
    let mut total = 0u64;
    let mut avail = 0u64;
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            if let Some(kb) = rest.split_whitespace().next().and_then(|s| s.parse::<u64>().ok()) {
                total = kb / 1024;
            }
        } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
            if let Some(kb) = rest.split_whitespace().next().and_then(|s| s.parse::<u64>().ok()) {
                avail = kb / 1024;
            }
        }
    }
    (total, avail)
}

fn which(bin: &str) -> bool {
    if let Some(paths) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&paths) {
            if dir.join(bin).is_file() {
                return true;
            }
        }
    }
    false
}

pub fn detect_local_host_status(max_workers: usize) -> HostNodeStatus {
    let num_cpus = num_cpus::get() as u32;
    let (ram_total_mb, avail_ram_mb) = read_meminfo_mb();

    let has_bwrap = which("bwrap");
    let has_aflpp = which("afl-fuzz");
    let has_llvm_cov = which("llvm-cov");

    let mut languages = Vec::new();
    if which("python3") {
        languages.push(Language::Python);
    }
    if which("clang") {
        languages.push(Language::C);
    }
    if which("rustc") {
        languages.push(Language::Rust);
    }
    if which("go") {
        languages.push(Language::Go);
    }
    if which("swift") {
        languages.push(Language::Swift);
    }

    HostNodeStatus {
        host_id: "local".to_string(),
        online: true,
        last_heartbeat_ms: now_ms() as i64,
        max_workers: max_workers as u32,
        active_workers: 0,
        cpu_pct: 0.0,
        ram_used_mb: ram_total_mb.saturating_sub(avail_ram_mb),
        ram_total_mb,
        execs_per_sec: 0.0,
        capabilities: HostCapabilities {
            num_cpus,
            total_ram_mb: ram_total_mb,
            avail_ram_mb,
            has_bwrap,
            languages,
            has_aflpp,
            has_llvm_cov,
        },
    }
}

// ---------------------------------------------------------------------------
// Background loops
// ---------------------------------------------------------------------------

pub fn spawn_local_fleet_loop(state: Arc<AppState>) {
    tokio::spawn(async move {
        let mut tick: u64 = 0;
        loop {
            let (_live_agg, live_workers) = live_snapshot(&state).await;
            let local_workers: Vec<&arena_core::WorkerTelemetry> = live_workers
                .iter()
                .filter(|w| w.host_id == "local" || w.host_id.is_empty())
                .collect();
            let active_workers = local_workers
                .iter()
                .filter(|w| matches!(w.state, arena_core::WorkerState::Running))
                .count() as u32;
            let execs_per_sec: f64 = local_workers.iter().map(|w| w.execs_per_sec).sum();
            let cpu_pct: f64 = local_workers.iter().map(|w| w.cpu_pct).sum();
            let mut merged = detect_local_host_status(state.max_workers.max(1));
            merged.max_workers = (state.max_workers as u32).max(active_workers).max(1);
            merged.active_workers = active_workers;
            merged.execs_per_sec = execs_per_sec;
            merged.cpu_pct = cpu_pct;
            {
                let mut hosts = state.fleet_hosts.write().await;
                hosts.insert("local".to_string(), merged);
            }

            tick = tick.wrapping_add(1);
            if tick.is_multiple_of(2) && !state.is_replay() {
                let campaign_id = state.campaign_id().await;
                if let Some(cid) = campaign_id {
                    let (agg, workers) = live_snapshot(&state).await;
                    let elapsed = if let Some(pool) = &state.pool {
                        pool.elapsed_secs().await
                    } else {
                        0
                    };
                    let camp_state = if let Some(pool) = &state.pool {
                        pool.current_state().await
                    } else {
                        CampaignState::Idle
                    };
                    let store = state.store.clone();
                    let cid_clone = cid.clone();
                    let now = now_ms() as i64;
                    let guard = store.lock().await;
                    let _ = guard.append_snapshot(&cid_clone, now, elapsed, &agg, &workers);
                    let ended = if matches!(camp_state, CampaignState::Completed)
                    {
                        Some(now)
                    } else {
                        None
                    };
                    let _ = guard.update_campaign_state(&cid_clone, camp_state, ended);
                }
            }

            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    });
}

pub fn spawn_auto_coverage_loop(state: Arc<AppState>) {
    tokio::spawn(async move {
        if state.is_replay() {
            return;
        }
        tokio::time::sleep(Duration::from_secs(6)).await;
        loop {
            let manifest = state.manifest.clone();
            if let Some(manifest) = manifest.as_ref() {
                for target in &manifest.targets {
                    let limits = SandboxLimits::default();
                    if let Ok(report) = collect_target_coverage_in_bwrap(target, &manifest.source_root, &target.corpus_dir, &limits).await {
                        state.set_coverage(target.id.clone(), report).await;
                    }
                }
            }
            tokio::time::sleep(Duration::from_secs(45)).await;
        }
    });
}

// ---------------------------------------------------------------------------
// Campaign history enrichment
// ---------------------------------------------------------------------------

pub async fn enrich_campaign_history(
    state: &AppState,
    headers: Vec<CampaignHeader>,
) -> Vec<Value> {
    let (live_agg, _workers) = live_snapshot(state).await;
    let live_execs = live_agg.total_execs;
    let live_edges = live_agg.cov_edges;
    let live_eps = live_agg.execs_per_sec;
    let live_crashes = live_agg.unique_crashes;

    let active_id = state.campaign_id().await;

    let mut out: Vec<Value> = Vec::with_capacity(headers.len());

    for h in headers {
        let mut total_execs: u64 = 0;
        let mut peak_cov_edges: u64 = 0;
        let mut cov_edges: u64 = 0;
        let mut execs_per_sec: f64 = 0.0;
        let mut unique_crashes: u64 = 0;

        let store = state.store.lock().await;
        if let Ok(replay) = store.load_replay(&h.id, Some(200)) {
            for pt in &replay.snapshots {
                total_execs = total_execs.max(pt.aggregate.total_execs);
                peak_cov_edges = peak_cov_edges.max(pt.aggregate.cov_edges);
                cov_edges = cov_edges.max(pt.aggregate.cov_edges);
                if pt.aggregate.execs_per_sec > execs_per_sec {
                    execs_per_sec = pt.aggregate.execs_per_sec;
                }
                unique_crashes = unique_crashes.max(pt.aggregate.unique_crashes);
            }
        }
        drop(store);

        if active_id.as_deref() == Some(h.id.as_str()) {
            total_execs = total_execs.max(live_execs);
            peak_cov_edges = peak_cov_edges.max(live_edges);
            cov_edges = cov_edges.max(live_edges);
            if live_eps > execs_per_sec {
                execs_per_sec = live_eps;
            }
            unique_crashes = unique_crashes.max(live_crashes);
        }

        out.push(json!({
            "id": h.id,
            "name": h.name,
            "state": h.state,
            "total_execs": total_execs,
            "peak_cov_edges": peak_cov_edges,
            "cov_edges": cov_edges,
            "execs_per_sec": execs_per_sec,
            "unique_crashes": unique_crashes,
        }));
    }

    out
}
