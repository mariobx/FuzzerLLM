#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::extract::{Path as AxumPath, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use arena_core::providers::{ProviderProtocol, SavedProviderRecord};
use arena_core::WsServerMsg;

use crate::state::AppState;

const ENGINES: [&str; 4] = [
    "branch_magic",
    "concolic_crc32",
    "grammar_infill",
    "llm_g2fuzz",
];
const MODEL_ID_LIMIT: usize = 100;
const TEST_TIMEOUT_SECS: u64 = 10;
const DEFAULT_MAX_SEEDS: u32 = 64;
const MAX_SEEDS_LIMIT: u32 = 10_000;
const HISTORY_LIMIT: usize = 50;
const TINY_CORPUS_THRESHOLD: usize = 8;
const PLATEAU_THRESHOLD_SECS: u64 = 60;
const PREVIEW_SEED_LIMIT: usize = 50;
const PREVIEW_BYTES: u64 = 64;

#[derive(Deserialize)]
struct UpsertProviderBody {
    id: String,
    label: String,
    base_url: String,
    protocol: String,
    default_model: Option<String>,
    env_key_name: Option<String>,
    api_key: Option<String>,
}

#[derive(Deserialize, Default)]
struct TestProviderBody {
    base_url: Option<String>,
    api_key: Option<String>,
}

#[derive(Deserialize)]
struct HistoryQuery {
    target_id: Option<String>,
}

#[derive(Deserialize)]
struct RunSynthesisBody {
    engine: String,
    max_seeds: Option<u32>,
    provider_id: Option<String>,
    model: Option<String>,
    blocker_file: Option<String>,
    blocker_line: Option<u32>,
    blocker_kind: Option<String>,
}

#[derive(Serialize)]
struct SeedPreview {
    file: String,
    filename: String,
    sha256: String,
    size_bytes: u64,
    hex_preview: String,
    ascii_preview: String,
}

#[derive(Serialize)]
struct SynthesisRunRecord {
    id: String,
    run_id: String,
    created_at_ms: i64,
    target_id: String,
    engine: String,
    status: &'static str,
    provider_id: Option<String>,
    model: Option<String>,
    max_seeds: u32,
    started_at_ms: u64,
    duration_ms: u64,
    corpus_before: usize,
    corpus_after: usize,
    seeds_added: usize,
    seeds: Vec<SeedPreview>,
    bridge_output: Option<Value>,
    error: Option<String>,
}

struct TargetPaths {
    corpus_dir: PathBuf,
    sources: Vec<PathBuf>,
}

type EnvPlan = (Option<String>, Option<String>, Vec<(String, String)>);

pub fn providers_router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/api/v1/providers", get(list_providers).post(upsert_provider))
        .route("/api/v1/providers/{id}", delete(delete_provider))
        .route("/api/v1/providers/{id}/test", post(test_provider))
        .route("/api/v1/synthesis/history", get(synthesis_history))
        .route("/api/v1/synthesis/{target_id}/recommend", get(recommend_engine))
        .route("/api/v1/synthesis/{target_id}/run", post(run_synthesis))
}

fn api_error(status: StatusCode, msg: impl Into<String>) -> Response {
    (status, Json(json!({ "error": msg.into() }))).into_response()
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

fn io_status(e: &io::Error) -> StatusCode {
    if e.kind() == io::ErrorKind::InvalidInput {
        StatusCode::BAD_REQUEST
    } else {
        StatusCode::INTERNAL_SERVER_ERROR
    }
}

fn parse_protocol(raw: &str) -> Option<ProviderProtocol> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "open_ai" | "openai" => Some(ProviderProtocol::OpenAi),
        "anthropic" => Some(ProviderProtocol::Anthropic),
        "gemini" => Some(ProviderProtocol::Gemini),
        _ => None,
    }
}

fn protocol_label(p: ProviderProtocol) -> &'static str {
    match p {
        ProviderProtocol::OpenAi => "openai",
        ProviderProtocol::Anthropic => "anthropic",
        ProviderProtocol::Gemini => "gemini",
    }
}

fn non_empty(value: Option<&str>) -> Option<&str> {
    value.map(str::trim).filter(|s| !s.is_empty())
}

async fn list_providers(State(state): State<Arc<AppState>>) -> Json<Value> {
    Json(json!({ "providers": state.provider_store.list_status() }))
}

async fn upsert_provider(
    State(state): State<Arc<AppState>>,
    Json(body): Json<UpsertProviderBody>,
) -> Response {
    if state.is_replay() {
        return api_error(StatusCode::FORBIDDEN, "provider mutation disabled in replay mode");
    }

    let Some(protocol) = parse_protocol(&body.protocol) else {
        return api_error(
            StatusCode::BAD_REQUEST,
            format!("unsupported protocol: {}", body.protocol),
        );
    };

    let rec = SavedProviderRecord {
        id: body.id.trim().to_string(),
        label: body.label.trim().to_string(),
        base_url: body.base_url.trim().to_string(),
        protocol,
        default_model: non_empty(body.default_model.as_deref()).map(str::to_string),
        env_key_name: non_empty(body.env_key_name.as_deref()).map(str::to_string),
        enabled: true,
    };

    let api_key = non_empty(body.api_key.as_deref());
    if let Err(e) = state.provider_store.upsert_provider(rec.clone(), api_key) {
        return api_error(io_status(&e), e.to_string());
    }

    let entry = state
        .provider_store
        .list_status()
        .into_iter()
        .find(|p| p.id == rec.id);

    match entry {
        Some(entry) => Json(serde_json::to_value(entry).unwrap_or_else(|_| json!({}))).into_response(),
        None => api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "provider saved but status entry unavailable",
        ),
    }
}

async fn delete_provider(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    if state.is_replay() {
        return api_error(StatusCode::FORBIDDEN, "provider mutation disabled in replay mode");
    }

    match state.provider_store.delete_provider(&id) {
        Ok(deleted) => Json(json!({ "ok": deleted })).into_response(),
        Err(e) => api_error(io_status(&e), e.to_string()),
    }
}

fn validate_live_url(url: &str) -> Result<(), String> {
    if url.is_empty() {
        return Err("base_url must not be empty".to_string());
    }
    if url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("base_url must not contain whitespace or control characters".to_string());
    }
    if !(url.starts_with("http://") || url.starts_with("https://")) {
        return Err("base_url must start with http:// or https://".to_string());
    }
    Ok(())
}

fn models_endpoint(base_url: &str, protocol: ProviderProtocol) -> String {
    let trimmed = base_url.trim_end_matches('/');
    match protocol {
        ProviderProtocol::Anthropic => {
            if trimmed.ends_with("/v1") {
                format!("{trimmed}/models")
            } else {
                format!("{trimmed}/v1/models")
            }
        }
        ProviderProtocol::OpenAi | ProviderProtocol::Gemini => format!("{trimmed}/models"),
    }
}

fn extract_model_ids(body: &Value) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    if let Some(arr) = body.get("data").and_then(Value::as_array) {
        for item in arr {
            if out.len() >= MODEL_ID_LIMIT {
                break;
            }
            if let Some(id) = item.get("id").and_then(Value::as_str) {
                if seen.insert(id.to_string()) {
                    out.push(id.to_string());
                }
            }
        }
    }
    out
}

async fn test_provider(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
    body: Option<Json<TestProviderBody>>,
) -> Response {
    if state.is_replay() {
        return api_error(StatusCode::FORBIDDEN, "provider testing disabled in replay mode");
    }

    let body = body.map(|Json(b)| b).unwrap_or_default();

    let resolved = state.provider_store.resolve_secret_server_side(&id);
    let (rec, stored_key) = match resolved {
        Some(pair) => pair,
        None => {
            let status_entry = state
                .provider_store
                .list_status()
                .into_iter()
                .find(|p| p.id == id);
            match status_entry {
                Some(entry) => {
                    let rec = SavedProviderRecord {
                        id: entry.id.clone(),
                        label: entry.label.clone(),
                        base_url: entry.base_url.clone(),
                        protocol: entry.protocol,
                        default_model: entry.default_model.clone(),
                        env_key_name: None,
                        enabled: true,
                    };
                    (rec, None)
                }
                None => {
                    return api_error(StatusCode::NOT_FOUND, format!("unknown provider: {id}"));
                }
            }
        }
    };

    let base_url = non_empty(body.base_url.as_deref())
        .map(str::to_string)
        .unwrap_or_else(|| rec.base_url.clone());

    if let Err(msg) = validate_live_url(&base_url) {
        return api_error(StatusCode::BAD_REQUEST, msg);
    }

    let api_key = non_empty(body.api_key.as_deref())
        .map(str::to_string)
        .or(stored_key);

    let url = models_endpoint(&base_url, rec.protocol);

    let client = match reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(TEST_TIMEOUT_SECS))
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            return Json(json!({
                "ok": false,
                "provider_id": id,
                "http_status": Value::Null,
                "latency_ms": 0,
                "models": Vec::<String>::new(),
                "error": format!("failed to build http client: {e}"),
            }))
            .into_response();
        }
    };

    let mut req = client.get(&url);
    match rec.protocol {
        ProviderProtocol::Anthropic => {
            if let Some(key) = api_key.as_deref() {
                req = req
                    .header("x-api-key", key)
                    .header("anthropic-version", "2023-06-01");
            }
        }
        ProviderProtocol::OpenAi | ProviderProtocol::Gemini => {
            if let Some(key) = api_key.as_deref() {
                req = req.header("authorization", format!("Bearer {key}"));
            }
        }
    }

    let started = Instant::now();
    let result = req.send().await;
    let latency_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

    match result {
        Ok(resp) => {
            let status = resp.status();
            let http_status = status.as_u16();
            let text = resp.text().await.unwrap_or_default();
            let parsed: Option<Value> = serde_json::from_str(&text).ok();
            let models = parsed
                .as_ref()
                .map(extract_model_ids)
                .unwrap_or_default();
            let ok = status.is_success();
            let error = if ok {
                None
            } else {
                Some(format!("provider returned HTTP {http_status}"))
            };
            Json(json!({
                "ok": ok,
                "provider_id": id,
                "http_status": http_status,
                "latency_ms": latency_ms,
                "models": models,
                "error": error,
            }))
            .into_response()
        }
        Err(e) => Json(json!({
            "ok": false,
            "provider_id": id,
            "http_status": Value::Null,
            "latency_ms": latency_ms,
            "models": Vec::<String>::new(),
            "error": format!("request failed: {e}"),
        }))
        .into_response(),
    }
}

fn count_corpus_files(dir: &Path) -> usize {
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    let mut count = 0usize;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_file() {
            count += 1;
        }
    }
    count
}

fn list_corpus_files(dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut files: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_file())
        .collect();
    files.sort();
    files
}

fn preview_seed(path: &Path) -> Option<SeedPreview> {
    let meta = fs::metadata(path).ok()?;
    let size_bytes = meta.len();
    let mut file = fs::File::open(path).ok()?;
    let mut buf = vec![0u8; usize::try_from(PREVIEW_BYTES.min(size_bytes)).unwrap_or(0)];
    let mut read_total = 0usize;
    while read_total < buf.len() {
        match file.read(&mut buf[read_total..]) {
            Ok(0) => break,
            Ok(n) => read_total += n,
            Err(_) => break,
        }
    }
    buf.truncate(read_total);

    let mut hex = String::with_capacity(buf.len() * 2);
    for b in &buf {
        hex.push_str(&format!("{b:02x}"));
    }
    let ascii: String = buf
        .iter()
        .map(|&b| {
            if (0x20..=0x7e).contains(&b) {
                b as char
            } else {
                '.'
            }
        })
        .collect();

    let fname = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();
    let sha256 = fs::read(path)
        .map(|b| hex::encode(Sha256::digest(&b)))
        .unwrap_or_default();
    Some(SeedPreview {
        file: fname.clone(),
        filename: fname,
        sha256,
        size_bytes,
        hex_preview: hex,
        ascii_preview: ascii,
    })
}

async fn resolve_target_paths(state: &AppState, target_id: &str) -> Option<TargetPaths> {
    if let Some(manifest) = state.manifest.as_ref() {
        if let Some(target) = manifest.targets.iter().find(|t| t.id == target_id) {
            let corpus_dir = PathBuf::from(&target.corpus_dir);
            let mut sources: Vec<PathBuf> = Vec::new();
            for s in &target.source_files {
                sources.push(PathBuf::from(s));
            }
            if !target.harness_path.as_os_str().is_empty() && !sources.contains(&target.harness_path) {
                sources.push(target.harness_path.clone());
            }
            return Some(TargetPaths {
                corpus_dir,
                sources,
            });
        }
    }

    { let store = state.store.lock().await;
        if let Ok(items) = store.list_queue_items() {
            if let Some(item) = items.iter().find(|q| q.target_id == target_id) {
                let corpus_dir = PathBuf::from(&item.corpus_dir);
                let mut sources: Vec<PathBuf> = Vec::new();
                for s in &item.source_files {
                    sources.push(PathBuf::from(s));
                }
                if !item.harness_path.is_empty() {
                    let hp = PathBuf::from(&item.harness_path);
                    if !sources.contains(&hp) {
                        sources.push(hp);
                    }
                }
                return Some(TargetPaths {
                    corpus_dir,
                    sources,
                });
            }
        }
    }

    None
}

async fn recommend_engine(
    State(state): State<Arc<AppState>>,
    AxumPath(target_id): AxumPath<String>,
) -> Response {
    let providers = state.provider_store.list_status();
    let has_llm_provider = providers.iter().any(|p| p.configured);

    let coverage = {
        let cache = state.coverage_cache.read().await;
        cache.get(&target_id).cloned()
    };

    let (blocker_count, blocker_text) = match coverage {
        Some(report) => {
            let blockers = report.blockers.clone();
            let count = blockers.len();
            let text = blockers
                .iter()
                .map(|b| format!("{b:?}").to_ascii_lowercase())
                .collect::<Vec<_>>()
                .join(" ");
            (count, text)
        }
        None => (0usize, String::new()),
    };

    let plateau_secs: u64 = {
        let agg = state.aggregator.lock().await;
        agg.history().last().map(|a| a.plateau_secs).unwrap_or(0)
    };

    let corpus_size = resolve_target_paths(&state, &target_id).await
        .map(|p| count_corpus_files(&p.corpus_dir))
        .unwrap_or(0);

    let (recommended_engine, reason) = if blocker_count > 0
        && (blocker_text.contains("checksum") || blocker_text.contains("crc"))
    {
        (
            "concolic_crc32",
            "checksum/CRC blocker detected; concolic CRC32 synthesis is the best fit",
        )
    } else if plateau_secs >= PLATEAU_THRESHOLD_SECS && has_llm_provider {
        (
            "llm_g2fuzz",
            "coverage plateaued and an LLM provider is configured; LLM-guided synthesis recommended",
        )
    } else if blocker_count > 0 {
        (
            "branch_magic",
            "branch/magic-value blockers detected; branch magic synthesis recommended",
        )
    } else if corpus_size < TINY_CORPUS_THRESHOLD {
        (
            "branch_magic",
            "corpus is tiny; branch magic synthesis recommended to bootstrap coverage",
        )
    } else {
        (
            "grammar_infill",
            "no blockers and healthy corpus; grammar infill recommended",
        )
    };

    Json(json!({
        "target_id": target_id,
        "recommended_engine": recommended_engine,
        "reason": reason,
        "plateau_secs": plateau_secs,
        "blocker_count": blocker_count,
        "has_llm_provider": has_llm_provider,
    }))
    .into_response()
}

async fn synthesis_history(
    State(state): State<Arc<AppState>>,
    Query(query): Query<HistoryQuery>,
) -> Response {
    let store = state.store.lock().await;
    let runs = store
        .list_synthesis_runs(query.target_id.as_deref(), HISTORY_LIMIT)
        .unwrap_or_default();
    Json(json!({ "runs": runs })).into_response()
}

fn build_env_plan(
    state: &AppState,
    engine: &str,
    provider_id: Option<&str>,
    model: Option<&str>,
) -> EnvPlan {
    if engine != "llm_g2fuzz" {
        return (None, None, Vec::new());
    }

    let mut env_vars: Vec<(String, String)> = Vec::new();
    let mut resolved_provider_id: Option<String> = None;
    let mut resolved_model: Option<String> = model.map(str::to_string);

    let candidate_id = provider_id.map(str::to_string).or_else(|| {
        state
            .provider_store
            .list_status()
            .into_iter()
            .find(|p| p.configured)
            .map(|p| p.id)
    });

    if let Some(pid) = candidate_id {
        if let Some((rec, key)) = state.provider_store.resolve_secret_server_side(&pid) {
            resolved_provider_id = Some(rec.id.clone());
            if resolved_model.is_none() {
                resolved_model = rec.default_model.clone();
            }
            env_vars.push(("ARENA_LLM_BASE_URL".to_string(), rec.base_url.clone()));
            env_vars.push((
                "ARENA_LLM_PROTOCOL".to_string(),
                protocol_label(rec.protocol).to_string(),
            ));
            if let Some(k) = key {
                env_vars.push(("ARENA_LLM_API_KEY".to_string(), k));
            }
        }
    }

    if let Some(m) = resolved_model.as_deref() {
        env_vars.push(("ARENA_LLM_MODEL".to_string(), m.to_string()));
    }

    (resolved_provider_id, resolved_model, env_vars)
}

async fn run_synthesis(
    State(state): State<Arc<AppState>>,
    AxumPath(target_id): AxumPath<String>,
    Json(body): Json<RunSynthesisBody>,
) -> Response {
    if state.is_replay() {
        return api_error(StatusCode::FORBIDDEN, "synthesis disabled in replay mode");
    }

    let engine = body.engine.trim().to_string();
    if !ENGINES.contains(&engine.as_str()) {
        return api_error(
            StatusCode::BAD_REQUEST,
            format!(
                "unsupported engine: {engine}; expected one of {}",
                ENGINES.join(", ")
            ),
        );
    }

    let max_seeds = body
        .max_seeds
        .unwrap_or(DEFAULT_MAX_SEEDS)
        .clamp(1, MAX_SEEDS_LIMIT);

    let Some(paths) = resolve_target_paths(&state, &target_id).await else {
        return api_error(
            StatusCode::NOT_FOUND,
            format!("unknown target: {target_id}"),
        );
    };

    let run_id = format!("syn-{}-{}", target_id, now_ms());
    let started_at_ms = now_ms();
    let started = Instant::now();

    let corpus_before = count_corpus_files(&paths.corpus_dir);
    let before_files: HashSet<PathBuf> = list_corpus_files(&paths.corpus_dir).into_iter().collect();

    state.broadcast(WsServerMsg::SynthesisProgress {
        job_id: run_id.clone(),
        target_id: target_id.clone(),
        engine: engine.clone(),
        stage: "analyzing".to_string(),
        progress_pct: 10,
        message: format!("analyzing target {target_id} (corpus={corpus_before})"),
        ts_ms: i64::try_from(now_ms()).unwrap_or(i64::MAX),
    });

    let (mut resolved_provider_id, resolved_model, mut env_vars) =
        build_env_plan(&state, &engine, body.provider_id.as_deref(), body.model.as_deref());

    if engine == "llm_g2fuzz" {
        let has_base_url = env_vars
            .iter()
            .any(|(k, v)| k == "ARENA_LLM_BASE_URL" && !v.trim().is_empty());
        if !has_base_url {
            if let Some(pid) = body.provider_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                if let Some(p) = state
                    .provider_store
                    .list_status()
                    .into_iter()
                    .find(|p| p.id == pid && (!p.requires_key || p.configured))
                {
                    resolved_provider_id = Some(p.id.clone());
                    env_vars.push(("ARENA_LLM_BASE_URL".to_string(), p.base_url));
                    env_vars.push(("ARENA_LLM_PROTOCOL".to_string(), protocol_label(p.protocol).to_string()));
                }
            }
        }
        if !env_vars.iter().any(|(k, v)| k == "ARENA_LLM_BASE_URL" && !v.trim().is_empty()) {
            state.record_diagnostic(
                arena_core::DiagnosticLevel::Warn,
                "synthesis",
                "run",
                Some(target_id.clone()),
                Some(400),
                "No configured LLM provider found for llm_g2fuzz",
                body.provider_id.clone(),
            );
            return api_error(
                StatusCode::BAD_REQUEST,
                "No configured LLM provider found for llm_g2fuzz. Select a provider or configure one in Providers.",
            );
        }
        if resolved_model.as_deref().map(str::trim).filter(|s| !s.is_empty()).is_none() {
            state.record_diagnostic(
                arena_core::DiagnosticLevel::Warn,
                "synthesis",
                "run",
                Some(target_id.clone()),
                Some(400),
                "No model selected for llm_g2fuzz",
                resolved_provider_id.clone(),
            );
            return api_error(
                StatusCode::BAD_REQUEST,
                "No model selected for llm_g2fuzz. Choose a model from the provider list.",
            );
        }
    }

    type ProviderEnvRef<'a> = (&'a str, Option<&'a str>, Option<&'a str>, Option<&'a str>);
    let provider_env: Option<ProviderEnvRef<'_>> =
        if engine == "llm_g2fuzz" {
            let base_url = env_vars
                .iter()
                .find(|(k, _)| k == "ARENA_LLM_BASE_URL")
                .map(|(_, v)| v.as_str());
            let api_key = env_vars
                .iter()
                .find(|(k, _)| k == "ARENA_LLM_API_KEY")
                .map(|(_, v)| v.as_str());
            let model = env_vars
                .iter()
                .find(|(k, _)| k == "ARENA_LLM_MODEL")
                .map(|(_, v)| v.as_str());
            let protocol = env_vars
                .iter()
                .find(|(k, _)| k == "ARENA_LLM_PROTOCOL")
                .map(|(_, v)| v.as_str());
            base_url.map(|b| (b, api_key, model, protocol))
        } else {
            None
        };

    state.broadcast(WsServerMsg::SynthesisProgress {
        job_id: run_id.clone(),
        target_id: target_id.clone(),
        engine: engine.clone(),
        stage: "synthesizing".to_string(),
        progress_pct: 35,
        message: format!("synthesizing seeds with engine {engine} (max_seeds={max_seeds})"),
        ts_ms: i64::try_from(now_ms()).unwrap_or(i64::MAX),
    });

    let bridge_result = state
        .bridge
        .synthesize_seeds(
            &target_id,
            &engine,
            paths.sources.as_slice(),
            paths.corpus_dir.as_path(),
            max_seeds,
            body.blocker_file.as_deref(),
            body.blocker_line,
            body.blocker_kind.as_deref(),
            provider_env,
        )
        .await;

    state.broadcast(WsServerMsg::SynthesisProgress {
        job_id: run_id.clone(),
        target_id: target_id.clone(),
        engine: engine.clone(),
        stage: "verifying".to_string(),
        progress_pct: 60,
        message: "verifying synthesized seeds".to_string(),
        ts_ms: i64::try_from(now_ms()).unwrap_or(i64::MAX),
    });

    let (bridge_output, error) = match bridge_result {
        Ok(value) => (serde_json::to_value(value).ok(), None),
        Err(e) => {
            state.record_diagnostic(
                arena_core::DiagnosticLevel::Error,
                "synthesis",
                "run",
                Some(target_id.clone()),
                Some(502),
                format!("synthesis bridge failed: {e}"),
                resolved_model.clone(),
            );
            (None, Some(e.to_string()))
        }
    };

    state.broadcast(WsServerMsg::SynthesisProgress {
        job_id: run_id.clone(),
        target_id: target_id.clone(),
        engine: engine.clone(),
        stage: "injecting".to_string(),
        progress_pct: 80,
        message: "injecting seeds into corpus".to_string(),
        ts_ms: i64::try_from(now_ms()).unwrap_or(i64::MAX),
    });

    let after_files = list_corpus_files(&paths.corpus_dir);
    let corpus_after = after_files.len();
    let new_files: Vec<PathBuf> = after_files
        .into_iter()
        .filter(|p| !before_files.contains(p))
        .collect();
    let seeds_added = new_files.len();

    let seeds: Vec<SeedPreview> = new_files
        .iter()
        .take(PREVIEW_SEED_LIMIT)
        .filter_map(|p| preview_seed(p))
        .collect();

    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let status: &'static str = if error.is_some() { "failed" } else { "complete" };

    let record = SynthesisRunRecord {
        id: run_id.clone(),
        run_id: run_id.clone(),
        created_at_ms: i64::try_from(started_at_ms).unwrap_or(0),
        target_id: target_id.clone(),
        engine: engine.clone(),
        status,
        provider_id: resolved_provider_id,
        model: resolved_model,
        max_seeds,
        started_at_ms,
        duration_ms,
        corpus_before,
        corpus_after,
        seeds_added,
        seeds,
        bridge_output,
        error: error.clone(),
    };

    let record_value = serde_json::to_value(&record).unwrap_or_else(|_| json!({}));
    let record_json_str = serde_json::to_string(&record_value).unwrap_or_else(|_| "{}".to_string());
    let created_at_ms = i64::try_from(now_ms()).unwrap_or(i64::MAX);

    {
        let store = state.store.lock().await;
        if let Err(e) = store.insert_synthesis_run(
            &run_id,
            &target_id,
            &engine,
            status,
            &record_json_str,
            created_at_ms,
        ) {
            return api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("failed to persist synthesis run: {e}"),
            );
        }
    }

    let final_stage = if error.is_some() { "failed" } else { "complete" };
    let final_message = match &error {
        Some(e) => format!("synthesis failed: {e}"),
        None => format!("synthesis complete: {seeds_added} seed(s) added"),
    };

    state.broadcast(WsServerMsg::SynthesisProgress {
        job_id: run_id,
        target_id,
        engine,
        stage: final_stage.to_string(),
        progress_pct: 100,
        message: final_message,
        ts_ms: i64::try_from(now_ms()).unwrap_or(i64::MAX),
    });

    Json(record_value).into_response()
}
