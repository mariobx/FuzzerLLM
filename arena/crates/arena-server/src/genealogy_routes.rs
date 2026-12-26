#![forbid(unsafe_code)]

use std::sync::Arc;

use axum::http::StatusCode;
use axum::routing::post;
use axum::{Json, Router};
use serde::Deserialize;

use arena_runner::diff_oracle::{
    compare_runs, DiffVerdict, RunObservation,
};
use arena_runner::seed_genealogy::{GenealogyStats, SeedGenealogyDag, SeedNode};

use crate::state::AppState;

/// Maximum accepted number of seed nodes in a genealogy request.
const MAX_NODES: usize = 2048;
/// Maximum number of top mutators returned.
const MAX_TOP_K: usize = 32;

/// Default number of top mutators to return.
fn default_top_k() -> usize {
    6
}

/// Default slowdown ratio threshold for timing regression detection.
fn default_slowdown() -> f64 {
    10.0
}

/// Request body for the corpus seed genealogy endpoint.
#[derive(Debug, Deserialize)]
pub struct GenealogyRequest {
    pub nodes: Vec<SeedNode>,
    #[serde(default = "default_top_k")]
    pub top_k: usize,
}

/// Request body for the differential/ReDoS regression oracle endpoint.
#[derive(Debug, Deserialize)]
pub struct DiffCheckRequest {
    pub baseline: RunObservation,
    pub candidate: RunObservation,
    #[serde(default = "default_slowdown")]
    pub slowdown_threshold: f64,
}

async fn post_genealogy(
    Json(req): Json<GenealogyRequest>,
) -> Result<Json<GenealogyStats>, StatusCode> {
    if req.nodes.len() > MAX_NODES {
        return Err(StatusCode::BAD_REQUEST);
    }

    let mut dag = SeedGenealogyDag::new();
    for node in req.nodes {
        dag.record_seed(
            node.id,
            node.parent_id,
            node.mutator,
            node.new_edges,
            node.depth,
        );
    }

    let top_k = req.top_k.min(MAX_TOP_K);
    Ok(Json(dag.stats(top_k)))
}

async fn post_diff_check(Json(req): Json<DiffCheckRequest>) -> Json<DiffVerdict> {
    let verdict = compare_runs(&req.baseline, &req.candidate, req.slowdown_threshold);
    Json(verdict)
}

/// Build the corpus genealogy / diff oracle router mounted under `/api/v1`.
pub fn genealogy_router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/api/v1/corpus/genealogy", post(post_genealogy))
        .route("/api/v1/oracles/diff-check", post(post_diff_check))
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
            .route("/api/v1/corpus/genealogy", post(post_genealogy))
            .route("/api/v1/oracles/diff-check", post(post_diff_check))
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
    async fn genealogy_ranks_top_mutator_and_max_depth() {
        let app = test_router();
        let body = serde_json::json!({
            "nodes": [
                {"id": "root", "parent_id": null, "mutator": "alpha", "new_edges": 3, "depth": 0},
                {"id": "child1", "parent_id": "root", "mutator": "beta", "new_edges": 9, "depth": 1},
                {"id": "child2", "parent_id": "child1", "mutator": "beta", "new_edges": 4, "depth": 2}
            ],
            "top_k": 5
        });
        let resp = app
            .oneshot(post_json("/api/v1/corpus/genealogy", body))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let json = response_json(resp).await;
        assert_eq!(json["total_nodes"].as_u64(), Some(3));
        assert_eq!(json["root_count"].as_u64(), Some(1));
        assert_eq!(json["max_depth"].as_u64(), Some(2));
        assert_eq!(json["total_new_edges"].as_u64(), Some(16));
        let top = json["top_mutators"].as_array().expect("top_mutators array");
        assert_eq!(top.len(), 2);
        assert_eq!(top[0]["mutator"].as_str(), Some("beta"));
        assert_eq!(top[0]["seeds_created"].as_u64(), Some(2));
        assert_eq!(top[0]["total_new_edges"].as_u64(), Some(13));
    }

    #[tokio::test]
    async fn oversized_nodes_rejected_with_400() {
        let app = test_router();
        let mut nodes = Vec::with_capacity(MAX_NODES + 1);
        for i in 0..=MAX_NODES {
            nodes.push(serde_json::json!({
                "id": format!("n{i}"),
                "parent_id": null,
                "mutator": "m",
                "new_edges": 1,
                "depth": 0
            }));
        }
        let body = serde_json::json!({ "nodes": nodes, "top_k": 6 });
        let resp = app
            .oneshot(post_json("/api/v1/corpus/genealogy", body))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn diff_check_detects_exit_code_flip_and_timing_regression() {
        let app = test_router();
        let body = serde_json::json!({
            "baseline": {
                "label": "base",
                "exit_code": 0,
                "stdout": "ok",
                "stderr": "",
                "duration_us": 1000
            },
            "candidate": {
                "label": "cand",
                "exit_code": 1,
                "stdout": "ok",
                "stderr": "",
                "duration_us": 20000
            }
        });
        let resp = app
            .oneshot(post_json("/api/v1/oracles/diff-check", body))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let json = response_json(resp).await;
        assert_eq!(json["divergent"].as_bool(), Some(true));
        let kinds = json["kinds"].as_array().expect("kinds array");
        assert!(kinds.iter().any(|k| k.as_str() == Some("exit_code_flip")));
        assert!(kinds.iter().any(|k| k.as_str() == Some("timing_regression")));
        assert!((json["slowdown_ratio"].as_f64().unwrap() - 20.0).abs() < 1e-9);
    }

    #[tokio::test]
    async fn identical_runs_non_divergent() {
        let app = test_router();
        let body = serde_json::json!({
            "baseline": {
                "label": "base",
                "exit_code": 0,
                "stdout": "hello",
                "stderr": "",
                "duration_us": 5000
            },
            "candidate": {
                "label": "cand",
                "exit_code": 0,
                "stdout": "hello",
                "stderr": "",
                "duration_us": 5000
            }
        });
        let resp = app
            .oneshot(post_json("/api/v1/oracles/diff-check", body))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let json = response_json(resp).await;
        assert_eq!(json["divergent"].as_bool(), Some(false));
        assert!(json["kinds"].as_array().unwrap().is_empty());
        assert_eq!(json["slowdown_ratio"].as_f64(), Some(1.0));
        let _ = (arena_runner::diff_oracle::DivergenceKind::ExitCodeFlip, default_top_k(), default_slowdown());
    }
}