#![forbid(unsafe_code)]

use std::sync::Arc;

use axum::{
    http::StatusCode,
    response::IntoResponse,
    routing::post,
    Json, Router,
};
use serde::Deserialize;

use arena_runner::corpus_cmin::{distill_corpus_cmin, CminSeed, CminTieBreak};
use arena_runner::frame_mutator::{mutate_frame, FrameMutationConfig};

use crate::state::AppState;
use crate::taint_grammar_routes::decode_hex_capped;

const MAX_SEEDS: usize = 512;
const MAX_EDGES_PER_SEED: usize = 4096;
const MAX_INPUT_BYTES: usize = 2048;

#[derive(Debug, Clone, Deserialize)]
pub struct CminRequest {
    pub seeds: Vec<CminSeed>,
    #[serde(default)]
    pub tie_break: CminTieBreak,
}

#[derive(Debug, Clone, Deserialize)]
pub struct FramePreviewRequest {
    pub input_hex: String,
    #[serde(default)]
    pub seed: Option<u64>,
    #[serde(default)]
    pub max_output_bytes: Option<usize>,
}

fn validate_cmin_request(req: &CminRequest) -> Result<(), String> {
    if req.seeds.len() > MAX_SEEDS {
        return Err(format!(
            "seeds exceeds max of {MAX_SEEDS} entries (got {})",
            req.seeds.len()
        ));
    }
    for (idx, seed) in req.seeds.iter().enumerate() {
        if seed.edges.len() > MAX_EDGES_PER_SEED {
            return Err(format!(
                "seeds[{idx}].edges exceeds max of {MAX_EDGES_PER_SEED} entries (got {})",
                seed.edges.len()
            ));
        }
    }
    Ok(())
}

async fn handle_cmin(Json(req): Json<CminRequest>) -> impl IntoResponse {
    if let Err(msg) = validate_cmin_request(&req) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": msg })),
        )
            .into_response();
    }
    let report = distill_corpus_cmin(&req.seeds, req.tie_break);
    (StatusCode::OK, Json(report)).into_response()
}

async fn handle_frame_preview(Json(req): Json<FramePreviewRequest>) -> impl IntoResponse {
    let input = match decode_hex_capped(&req.input_hex, MAX_INPUT_BYTES) {
        Ok(bytes) => bytes,
        Err(msg) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": msg })),
            )
                .into_response();
        }
    };
    let cfg = FrameMutationConfig {
        seed: req.seed.unwrap_or_default(),
        max_output_bytes: req.max_output_bytes.unwrap_or(2048).clamp(16, 4096),
    };
    let (_bytes, preview) = mutate_frame(&input, &cfg);
    (StatusCode::OK, Json(preview)).into_response()
}

pub fn cmin_frame_router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/api/v1/corpus/cmin", post(handle_cmin))
        .route("/api/v1/mutator/frame-preview", post(handle_frame_preview))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seed_with_edges(count: usize) -> CminSeed {
        CminSeed {
            seed_id: "s".to_string(),
            size_bytes: 16,
            exec_us: 1,
            edges: vec![1; count],
        }
    }

    #[test]
    fn router_builds_without_panicking() {
        let _router = cmin_frame_router();
    }

    #[test]
    fn cmin_validation_accepts_empty_and_rejects_oversized() {
        let empty = CminRequest {
            seeds: vec![],
            tie_break: CminTieBreak::Size,
        };
        assert!(validate_cmin_request(&empty).is_ok());

        let too_many_seeds = CminRequest {
            seeds: vec![seed_with_edges(1); MAX_SEEDS + 1],
            tie_break: CminTieBreak::Size,
        };
        assert!(validate_cmin_request(&too_many_seeds).is_err());

        let too_many_edges = CminRequest {
            seeds: vec![seed_with_edges(MAX_EDGES_PER_SEED + 1)],
            tie_break: CminTieBreak::Size,
        };
        assert!(validate_cmin_request(&too_many_edges).is_err());

        let at_limit = CminRequest {
            seeds: vec![seed_with_edges(MAX_EDGES_PER_SEED)],
            tie_break: CminTieBreak::Size,
        };
        assert!(validate_cmin_request(&at_limit).is_ok());
    }
}