#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use axum::http::StatusCode;
use axum::routing::post;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};

use arena_runner::corpus_entropy::{analyze_corpus_bloat, CorpusBloatReport};
use arena_runner::stack_dedup::{deduplicate_traces, parse_sanitizer_trace, DedupCluster};

use crate::state::AppState;

/// Maximum number of traces accepted in a dedup request.
const MAX_TRACES: usize = 256;
/// Maximum number of edges accepted in a frontier request.
const MAX_EDGES: usize = 4096;
/// Maximum number of seeds accepted in a bloat request.
const MAX_SEEDS: usize = 512;
/// Hard cap on returned frontier blockers.
const MAX_TOP_K: usize = 100;

/// Default similarity threshold for stack dedup clustering.
fn default_threshold() -> f64 {
    0.65
}

/// Default number of frontier blockers returned.
fn default_top_k() -> usize {
    20
}

/// Default max bytes-per-edge ratio for bloat detection.
fn default_max_bpe() -> f64 {
    512.0
}

/// Request body for the crash stack dedup endpoint.
#[derive(Debug, Deserialize)]
pub struct DedupRequest {
    pub traces: Vec<String>,
    #[serde(default = "default_threshold")]
    pub threshold: f64,
}

/// Response body for the crash stack dedup endpoint.
#[derive(Debug, Serialize)]
pub struct DedupResponse {
    pub total_traces: usize,
    pub unique_clusters: usize,
    pub clusters: Vec<DedupCluster>,
}

/// Request body for the coverage frontier ranking endpoint.
#[derive(Debug, Deserialize)]
pub struct FrontierRequest {
    pub edges: Vec<(String, String)>,
    pub covered: Vec<String>,
    #[serde(default)]
    pub sink_weights: HashMap<String, f64>,
    #[serde(default = "default_top_k")]
    pub top_k: usize,
}

/// A ranked frontier blocker: a covered caller with uncovered immediate callees.
#[derive(Debug, Serialize)]
pub struct FrontierBlockerItem {
    pub caller: String,
    pub sink_roi_score: f64,
    pub uncovered_callees: Vec<String>,
}

/// Response body for the coverage frontier ranking endpoint.
#[derive(Debug, Serialize)]
pub struct FrontierResponse {
    pub total_blockers: usize,
    pub blockers: Vec<FrontierBlockerItem>,
}

/// Input seed descriptor for the corpus bloat endpoint.
#[derive(Debug, Deserialize)]
pub struct BloatSeedInput {
    pub seed_id: String,
    pub payload_utf8: String,
    pub edge_gain: usize,
}

/// Request body for the corpus bloat diagnostics endpoint.
#[derive(Debug, Deserialize)]
pub struct BloatRequest {
    pub seeds: Vec<BloatSeedInput>,
    #[serde(default = "default_max_bpe")]
    pub max_bytes_per_edge: f64,
}

async fn post_crash_dedup(
    Json(req): Json<DedupRequest>,
) -> Result<Json<DedupResponse>, StatusCode> {
    if req.traces.len() > MAX_TRACES {
        return Err(StatusCode::BAD_REQUEST);
    }
    let parsed: Vec<_> = req.traces.iter().map(|t| parse_sanitizer_trace(t)).collect();
    let clusters = deduplicate_traces(&parsed, req.threshold);
    let unique_clusters = clusters.len();
    Ok(Json(DedupResponse {
        total_traces: req.traces.len(),
        unique_clusters,
        clusters,
    }))
}

async fn post_coverage_frontier(
    Json(req): Json<FrontierRequest>,
) -> Result<Json<FrontierResponse>, StatusCode> {
    if req.edges.len() > MAX_EDGES {
        return Err(StatusCode::BAD_REQUEST);
    }
    let covered: HashSet<&str> = req.covered.iter().map(String::as_str).collect();

    // Group uncovered immediate callees by covered caller, preserving edge order.
    let mut uncovered_by_caller: HashMap<&str, Vec<&str>> = HashMap::new();
    for (caller, callee) in &req.edges {
        if covered.contains(caller.as_str()) && !covered.contains(callee.as_str()) {
            let entry = uncovered_by_caller.entry(caller.as_str()).or_default();
            if !entry.contains(&callee.as_str()) {
                entry.push(callee.as_str());
            }
        }
    }

    let sink_weight = |callee: &str| -> f64 {
        match req.sink_weights.get(callee) {
            Some(w) if w.is_finite() && *w >= 0.0 => *w,
            _ => 1.0,
        }
    };

    let mut blockers: Vec<FrontierBlockerItem> = uncovered_by_caller
        .into_iter()
        .map(|(caller, callees)| {
            let score: f64 = callees.iter().map(|c| sink_weight(c)).sum();
            FrontierBlockerItem {
                caller: caller.to_string(),
                sink_roi_score: score,
                uncovered_callees: callees.into_iter().map(str::to_string).collect(),
            }
        })
        .collect();

    blockers.sort_by(|a, b| {
        b.sink_roi_score
            .partial_cmp(&a.sink_roi_score)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.caller.cmp(&b.caller))
    });

    let total_blockers = blockers.len();
    let limit = req.top_k.min(MAX_TOP_K);
    blockers.truncate(limit);

    Ok(Json(FrontierResponse {
        total_blockers,
        blockers,
    }))
}

async fn post_corpus_bloat(
    Json(req): Json<BloatRequest>,
) -> Result<Json<CorpusBloatReport>, StatusCode> {
    if req.seeds.len() > MAX_SEEDS {
        return Err(StatusCode::BAD_REQUEST);
    }
    let owned: Vec<(String, String, usize)> = req
        .seeds
        .into_iter()
        .map(|s| (s.seed_id, s.payload_utf8, s.edge_gain))
        .collect();
    let seeds: Vec<(&str, &[u8], usize)> = owned
        .iter()
        .map(|(id, payload, gain)| (id.as_str(), payload.as_bytes(), *gain))
        .collect();
    let report = analyze_corpus_bloat(&seeds, req.max_bytes_per_edge);
    Ok(Json(report))
}

/// Build the dedup / frontier / bloat router mounted under `/api/v1`.
pub fn dedup_router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/api/v1/crashes/dedup", post(post_crash_dedup))
        .route("/api/v1/coverage/frontier", post(post_coverage_frontier))
        .route("/api/v1/corpus/bloat", post(post_corpus_bloat))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    /// Minimal router exercising handlers without constructing `AppState`.
    fn test_router() -> Router {
        Router::new()
            .route("/api/v1/crashes/dedup", post(post_crash_dedup))
            .route("/api/v1/coverage/frontier", post(post_coverage_frontier))
            .route("/api/v1/corpus/bloat", post(post_corpus_bloat))
    }

    async fn response_json(resp: axum::response::Response) -> serde_json::Value {
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .expect("body collect failed");
        serde_json::from_slice(&body).expect("json decode failed")
    }

    #[tokio::test]
    async fn dedup_merges_duplicate_asan_traces() {
        let app = test_router();
        let trace = "AddressSanitizer: heap-buffer-overflow\n    #0 0x1000 in parser::parse /src/parser.rs:42\n    #1 0x1004 in parser::run /src/parser.rs:12\n    #2 0x1008 in main /src/main.rs:5\n";
        let body = serde_json::json!({ "traces": [trace, trace] }).to_string();
        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/crashes/dedup")
            .header("content-type", "application/json")
            .body(Body::from(body))
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let json = response_json(resp).await;
        assert_eq!(json["total_traces"].as_u64(), Some(2));
        assert_eq!(json["unique_clusters"].as_u64(), Some(1));
        let clusters = json["clusters"].as_array().expect("clusters array");
        assert_eq!(clusters.len(), 1);
        assert_eq!(
            clusters[0]["member_indices"].as_array().map(Vec::len),
            Some(2)
        );
    }

    #[tokio::test]
    async fn frontier_ranks_high_weight_sink_caller_first() {
        let app = test_router();
        let body = r#"{
            "edges": [
                ["caller_low", "sink_low"],
                ["caller_high", "sink_high"]
            ],
            "covered": ["caller_low", "caller_high"],
            "sink_weights": {"sink_low": 1.0, "sink_high": 9.5},
            "top_k": 10
        }"#;
        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/coverage/frontier")
            .header("content-type", "application/json")
            .body(Body::from(body))
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let json = response_json(resp).await;
        assert_eq!(json["total_blockers"].as_u64(), Some(2));
        let blockers = json["blockers"].as_array().expect("blockers array");
        assert_eq!(blockers[0]["caller"].as_str(), Some("caller_high"));
        assert!((blockers[0]["sink_roi_score"].as_f64().unwrap() - 9.5).abs() < 1e-9);
        assert_eq!(blockers[1]["caller"].as_str(), Some("caller_low"));
    }

    #[tokio::test]
    async fn bloat_flags_oversized_zero_edge_seed() {
        let app = test_router();
        let payload = "A".repeat(4096);
        let body = serde_json::json!({
            "seeds": [
                {"seed_id": "fat-zero-edge", "payload_utf8": payload, "edge_gain": 0}
            ]
        })
        .to_string();
        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/corpus/bloat")
            .header("content-type", "application/json")
            .body(Body::from(body))
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let json = response_json(resp).await;
        let bloated = json["bloated_seeds"].as_array().expect("bloated_seeds");
        assert_eq!(bloated.len(), 1);
        assert_eq!(bloated[0]["seed_id"].as_str(), Some("fat-zero-edge"));
        assert_eq!(bloated[0]["bloated"].as_bool(), Some(true));
    }

    #[tokio::test]
    async fn oversized_input_rejected_with_400() {
        let app = test_router();
        let traces: Vec<String> = (0..=MAX_TRACES).map(|i| format!("trace-{i}")).collect();
        let body = serde_json::json!({ "traces": traces }).to_string();
        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/crashes/dedup")
            .header("content-type", "application/json")
            .body(Body::from(body))
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }
}