#![forbid(unsafe_code)]

use std::sync::Arc;

use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::post,
    Json, Router,
};
use serde::Deserialize;

use arena_runner::compcov_progress::{
    score_compcov_progress, CompCovObservation, MAX_COMPCOV_BYTES, MAX_COMPCOV_OBSERVATIONS,
};
use arena_runner::seed_pruner::{
    compute_prune_plan, SeedCoverageRecord, MAX_EDGES_PER_SEED, MAX_PRUNE_SEEDS,
};

use crate::state::AppState;

const DEFAULT_STALE_AFTER_SECS: u64 = 3600;

fn default_stale_secs() -> u64 {
    DEFAULT_STALE_AFTER_SECS
}

#[derive(Debug, Clone, Deserialize)]
pub struct CompCovRequest {
    #[serde(default)]
    pub observations: Vec<CompCovObservation>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PrunePlanRequest {
    #[serde(default)]
    pub seeds: Vec<SeedCoverageRecord>,
    #[serde(default = "default_stale_secs")]
    pub stale_after_secs: u64,
}

fn bad_request(msg: String) -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(serde_json::json!({ "error": msg })),
    )
        .into_response()
}

async fn handle_compcov_score(Json(req): Json<CompCovRequest>) -> Response {
    if req.observations.len() > MAX_COMPCOV_OBSERVATIONS {
        return bad_request(format!(
            "too many observations: {} exceeds cap {}",
            req.observations.len(),
            MAX_COMPCOV_OBSERVATIONS
        ));
    }
    for (idx, obs) in req.observations.iter().enumerate() {
        if obs.matched_bytes.len() > MAX_COMPCOV_BYTES || obs.target_bytes.len() > MAX_COMPCOV_BYTES
        {
            return bad_request(format!(
                "observation {} has {} matched / {} target bytes, exceeds cap {}",
                idx,
                obs.matched_bytes.len(),
                obs.target_bytes.len(),
                MAX_COMPCOV_BYTES
            ));
        }
    }
    match score_compcov_progress(&req.observations) {
        Ok(report) => (StatusCode::OK, Json(report)).into_response(),
        Err(err) => bad_request(err),
    }
}

async fn handle_prune_plan(Json(req): Json<PrunePlanRequest>) -> Response {
    if req.seeds.len() > MAX_PRUNE_SEEDS {
        return bad_request(format!(
            "too many seeds: {} exceeds cap {}",
            req.seeds.len(),
            MAX_PRUNE_SEEDS
        ));
    }
    for (idx, seed) in req.seeds.iter().enumerate() {
        if seed.edges.len() > MAX_EDGES_PER_SEED {
            return bad_request(format!(
                "seed {} has {} edges, exceeds cap {}",
                idx,
                seed.edges.len(),
                MAX_EDGES_PER_SEED
            ));
        }
    }
    match compute_prune_plan(&req.seeds, req.stale_after_secs) {
        Ok(report) => (StatusCode::OK, Json(report)).into_response(),
        Err(err) => bad_request(err),
    }
}

pub fn wave_af_router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/api/v1/compcov/score", post(handle_compcov_score))
        .route("/api/v1/corpus/prune-plan", post(handle_prune_plan))
}

#[cfg(test)]
mod tests {
    use super::*;
    use arena_runner::compcov_progress::CompCovKind;

    fn make_observation(seed_id: &str) -> CompCovObservation {
        CompCovObservation {
            site_id: 1,
            kind: CompCovKind::Magic,
            seed_id: seed_id.to_string(),
            matched_bytes: vec![137, 80, 78, 0],
            target_bytes: vec![137, 80, 78, 71],
            base_priority: 1.0,
        }
    }

    fn make_seed(seed_id: &str, edges: Vec<u32>) -> SeedCoverageRecord {
        SeedCoverageRecord {
            seed_id: seed_id.to_string(),
            size_bytes: 128,
            exec_us: 0,
            age_secs: 0,
            edges,
        }
    }

    #[tokio::test]
    async fn compcov_score_returns_200_with_progress_report() {
        let req = CompCovRequest {
            observations: vec![make_observation("seed-a"), make_observation("seed-b")],
        };
        let resp = handle_compcov_score(Json(req)).await;
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn compcov_score_rejects_oversized_batch_with_400() {
        let observations: Vec<CompCovObservation> = (0..=MAX_COMPCOV_OBSERVATIONS)
            .map(|i| make_observation(&format!("seed-{i}")))
            .collect();
        let req = CompCovRequest { observations };
        let resp = handle_compcov_score(Json(req)).await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn prune_plan_returns_200_and_preserves_edges() {
        let req = PrunePlanRequest {
            seeds: vec![make_seed("seed-1", vec![1, 2])],
            stale_after_secs: default_stale_secs(),
        };
        let resp = handle_prune_plan(Json(req)).await;
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn prune_plan_rejects_oversized_seed_list_with_400() {
        let seeds: Vec<SeedCoverageRecord> = (0..=MAX_PRUNE_SEEDS)
            .map(|i| make_seed(&format!("seed-{i}"), vec![i as u32]))
            .collect();
        let req = PrunePlanRequest {
            seeds,
            stale_after_secs: default_stale_secs(),
        };
        let resp = handle_prune_plan(Json(req)).await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn prune_plan_empty_input_returns_200_empty_report() {
        let req = PrunePlanRequest {
            seeds: Vec::new(),
            stale_after_secs: default_stale_secs(),
        };
        let resp = handle_prune_plan(Json(req)).await;
        assert_eq!(resp.status(), StatusCode::OK);
    }
}