#![forbid(unsafe_code)]

use std::sync::Arc;

use axum::http::StatusCode;
use axum::routing::post;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};

use arena_runner::coverage_feedback::{evaluate_virgin_delta, VirginDeltaReport};
use arena_runner::crash_priority::{rank_crashes, CrashTriageInput, PrioritizedCrash};

use crate::state::AppState;

/// Maximum number of crashes accepted in a single prioritization request.
const MAX_CRASHES: usize = 512;

/// Maximum number of sparse edge hits accepted per trace.
const MAX_HITS: usize = 16384;

/// Default number of prioritized crashes returned when `top_n` is omitted.
fn default_top_n() -> usize {
    25
}

/// Request body for `POST /api/v1/crashes/prioritize`.
#[derive(Debug, Deserialize)]
pub struct PrioritizeRequest {
    pub crashes: Vec<CrashTriageInput>,
    #[serde(default = "default_top_n")]
    pub top_n: usize,
}

/// Response body for `POST /api/v1/crashes/prioritize`.
#[derive(Debug, Serialize)]
pub struct PrioritizeResponse {
    pub total_input: usize,
    pub prioritized: Vec<PrioritizedCrash>,
}

/// Request body for `POST /api/v1/coverage/virgin-delta`.
#[derive(Debug, Deserialize)]
pub struct VirginDeltaRequest {
    pub baseline_hits: Vec<(u32, u8)>,
    pub candidate_hits: Vec<(u32, u8)>,
}

/// POST `/api/v1/crashes/prioritize`: rank crashes by exploitability priority.
async fn post_crashes_prioritize(
    Json(req): Json<PrioritizeRequest>,
) -> Result<Json<PrioritizeResponse>, StatusCode> {
    if req.crashes.len() > MAX_CRASHES {
        return Err(StatusCode::BAD_REQUEST);
    }
    let total_input = req.crashes.len();
    let prioritized = rank_crashes(&req.crashes, req.top_n.min(256));
    Ok(Json(PrioritizeResponse {
        total_input,
        prioritized,
    }))
}

/// POST `/api/v1/coverage/virgin-delta`: evaluate AFL++ virgin-bit coverage delta.
async fn post_virgin_delta(
    Json(req): Json<VirginDeltaRequest>,
) -> Result<Json<VirginDeltaReport>, StatusCode> {
    if req.baseline_hits.len() > MAX_HITS || req.candidate_hits.len() > MAX_HITS {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(Json(evaluate_virgin_delta(
        &req.baseline_hits,
        &req.candidate_hits,
    )))
}

/// Build the crash exploitation priority queue and virgin-bits coverage router.
pub fn triage_router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/api/v1/crashes/prioritize", post(post_crashes_prioritize))
        .route("/api/v1/coverage/virgin-delta", post(post_virgin_delta))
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
            .route("/api/v1/crashes/prioritize", post(post_crashes_prioritize))
            .route("/api/v1/coverage/virgin-delta", post(post_virgin_delta))
    }

    async fn response_json(resp: axum::response::Response) -> serde_json::Value {
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .expect("body collect failed");
        serde_json::from_slice(&body).expect("json decode failed")
    }

    fn post_json(uri: &str, value: serde_json::Value) -> Request<Body> {
        Request::builder()
            .method("POST")
            .uri(uri)
            .header("content-type", "application/json")
            .body(Body::from(value.to_string()))
            .unwrap()
    }

    #[tokio::test]
    async fn uaf_outranks_oom_in_prioritize() {
        let app = test_router();
        let body = serde_json::json!({
            "crashes": [
                {
                    "crash_id": "c-oom",
                    "error_kind": "oom",
                    "reproducibility_pct": 99.0,
                    "input_bytes": 8,
                    "surface_weight": 1.5
                },
                {
                    "crash_id": "c-uaf",
                    "error_kind": "use-after-free",
                    "reproducibility_pct": 99.0,
                    "input_bytes": 8,
                    "surface_weight": 1.5
                }
            ]
        });
        let resp = app
            .oneshot(post_json("/api/v1/crashes/prioritize", body))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let json = response_json(resp).await;
        assert_eq!(json["total_input"].as_u64(), Some(2));
        let prioritized = json["prioritized"].as_array().expect("prioritized array");
        assert_eq!(prioritized.len(), 2);
        assert_eq!(prioritized[0]["crash_id"].as_str(), Some("c-uaf"));
        assert_eq!(prioritized[0]["rank"].as_u64(), Some(1));
        assert_eq!(prioritized[0]["tier"].as_str(), Some("critical_uaf"));
        assert_eq!(prioritized[1]["crash_id"].as_str(), Some("c-oom"));
        assert_eq!(prioritized[1]["rank"].as_u64(), Some(2));
    }

    #[tokio::test]
    async fn oversized_crashes_rejected_with_400() {
        let app = test_router();
        let crashes: Vec<serde_json::Value> = (0..=MAX_CRASHES)
            .map(|i| {
                serde_json::json!({
                    "crash_id": format!("c-{i}"),
                    "error_kind": "segv"
                })
            })
            .collect();
        let body = serde_json::json!({ "crashes": crashes });
        let resp = app
            .oneshot(post_json("/api/v1/crashes/prioritize", body))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn novel_edge_and_bucket_transition_marked_interesting() {
        let app = test_router();
        let body = serde_json::json!({
            "baseline_hits": [[7, 1]],
            "candidate_hits": [[7, 4], [42, 1]]
        });
        let resp = app
            .oneshot(post_json("/api/v1/coverage/virgin-delta", body))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let json = response_json(resp).await;
        assert_eq!(json["new_edges"].as_u64(), Some(1));
        assert_eq!(json["new_hit_buckets"].as_u64(), Some(1));
        assert_eq!(json["total_observed_edges"].as_u64(), Some(2));
        assert_eq!(json["is_interesting"].as_bool(), Some(true));
    }

    #[tokio::test]
    async fn identical_trace_not_interesting() {
        let app = test_router();
        let trace = serde_json::json!([[1, 1], [2, 3], [3, 16], [4, 200]]);
        let body = serde_json::json!({
            "baseline_hits": trace,
            "candidate_hits": trace
        });
        let resp = app
            .oneshot(post_json("/api/v1/coverage/virgin-delta", body))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let json = response_json(resp).await;
        assert_eq!(json["new_edges"].as_u64(), Some(0));
        assert_eq!(json["new_hit_buckets"].as_u64(), Some(0));
        assert_eq!(json["total_observed_edges"].as_u64(), Some(4));
        assert_eq!(json["is_interesting"].as_bool(), Some(false));
    }
}