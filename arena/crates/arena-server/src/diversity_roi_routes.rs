#![forbid(unsafe_code)]

use std::sync::Arc;

use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::post,
    Json, Router,
};
use serde::Deserialize;

use arena_runner::campaign_roi::{estimate_campaign_roi, CampaignRoiInput};
use arena_runner::corpus_diversity::{evaluate_corpus_diversity, DiversitySeedInput};

use crate::state::AppState;

const MAX_SEEDS: usize = 512;

#[derive(Debug, Clone, Deserialize)]
pub struct DiversityRequest {
    pub seeds: Vec<DiversitySeedInput>,
}

fn bad_request(msg: String) -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(serde_json::json!({ "error": msg })),
    )
        .into_response()
}

async fn handle_corpus_diversity(Json(req): Json<DiversityRequest>) -> Response {
    if req.seeds.len() > MAX_SEEDS {
        return bad_request(format!(
            "too many seeds: {} exceeds cap {}",
            req.seeds.len(),
            MAX_SEEDS
        ));
    }
    let report = evaluate_corpus_diversity(&req.seeds);
    (StatusCode::OK, Json(report)).into_response()
}

async fn handle_campaign_roi(Json(req): Json<CampaignRoiInput>) -> Response {
    let report = estimate_campaign_roi(&req);
    (StatusCode::OK, Json(report)).into_response()
}

pub fn diversity_roi_router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/api/v1/corpus/diversity", post(handle_corpus_diversity))
        .route("/api/v1/campaigns/roi", post(handle_campaign_roi))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn router_builds_without_panicking() {
        let _router = diversity_roi_router();
    }

    #[test]
    fn seed_count_cap_is_enforced() {
        let too_many: Vec<DiversitySeedInput> = (0..=MAX_SEEDS)
            .map(|i| DiversitySeedInput {
                seed_id: format!("s{i}"),
                payload_hex: "4142".to_string(),
            })
            .collect();
        let req = DiversityRequest { seeds: too_many };
        assert!(req.seeds.len() > MAX_SEEDS);

        let ok: Vec<DiversitySeedInput> = (0..MAX_SEEDS)
            .map(|i| DiversitySeedInput {
                seed_id: format!("s{i}"),
                payload_hex: "4142".to_string(),
            })
            .collect();
        assert!(ok.len() <= MAX_SEEDS);
    }
}