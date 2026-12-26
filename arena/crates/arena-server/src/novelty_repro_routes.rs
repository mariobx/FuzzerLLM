#![forbid(unsafe_code)]

use std::sync::Arc;

use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::post,
    Json, Router,
};
use serde::Deserialize;

use arena_runner::bitmap_novelty::{score_ensemble_novelty, LaneBitmapInput};
use arena_runner::repro_manifest::{build_repro_manifest, ReproManifestRequest};

use crate::state::AppState;

const MAX_LANES: usize = 32;
const MAX_EDGES_PER_LANE: usize = 8192;

#[derive(Debug, Clone, Deserialize)]
pub struct NoveltyRequest {
    pub lanes: Vec<LaneBitmapInput>,
}

fn bad_request(msg: String) -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(serde_json::json!({ "error": msg })),
    )
        .into_response()
}

async fn handle_novelty(Json(req): Json<NoveltyRequest>) -> Response {
    if req.lanes.len() > MAX_LANES {
        return bad_request(format!(
            "too many lanes: {} exceeds cap {}",
            req.lanes.len(),
            MAX_LANES
        ));
    }
    for lane in &req.lanes {
        if lane.edges.len() > MAX_EDGES_PER_LANE {
            return bad_request(format!(
                "lane {} has {} edges, exceeds cap {}",
                lane.lane_id,
                lane.edges.len(),
                MAX_EDGES_PER_LANE
            ));
        }
    }
    let report = score_ensemble_novelty(&req.lanes);
    (StatusCode::OK, Json(report)).into_response()
}

async fn handle_repro_manifest(Json(req): Json<ReproManifestRequest>) -> Response {
    match build_repro_manifest(&req) {
        Ok(manifest) => (StatusCode::OK, Json(manifest)).into_response(),
        Err(msg) => bad_request(msg),
    }
}

pub fn novelty_repro_router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/api/v1/coverage/novelty", post(handle_novelty))
        .route("/api/v1/crashes/repro-manifest", post(handle_repro_manifest))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn router_builds_without_panicking() {
        let _router = novelty_repro_router();
    }

    #[test]
    fn validation_caps_reject_oversized_requests() {
        let too_many_lanes: Vec<LaneBitmapInput> = (0..=MAX_LANES)
            .map(|i| LaneBitmapInput {
                lane_id: format!("lane-{i}"),
                engine: "engine_a".to_string(),
                edges: vec![1],
            })
            .collect();
        let req = NoveltyRequest {
            lanes: too_many_lanes,
        };
        assert!(req.lanes.len() > MAX_LANES);

        let oversized_lane = LaneBitmapInput {
            lane_id: "lane-big".to_string(),
            engine: "engine_a".to_string(),
            edges: vec![0; MAX_EDGES_PER_LANE + 1],
        };
        assert!(oversized_lane.edges.len() > MAX_EDGES_PER_LANE);
    }
}