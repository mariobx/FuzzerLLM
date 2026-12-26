#![forbid(unsafe_code)]

use std::sync::Arc;

use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::post,
    Json, Router,
};
use serde::Deserialize;

use arena_runner::call_seq_mutator::{mutate_call_sequence, CallSeqConfig, CallStep};
use arena_runner::entropic_energy::{score_entropic_energy, EntropicConfig, SeedEdgeProfile};

use crate::state::AppState;

const MAX_SEQ_STEPS: usize = 256;
const MAX_DICT_STEPS: usize = 512;
const MAX_SEEDS: usize = 1024;
const MAX_EDGES_PER_SEED: usize = 4096;
const MAX_GLOBAL_EDGES: usize = 8192;

#[derive(Debug, Clone, Deserialize)]
pub struct SeqMutateRequest {
    #[serde(default)]
    pub steps: Vec<CallStep>,
    #[serde(default)]
    pub dict: Vec<CallStep>,
    #[serde(default)]
    pub config: CallSeqConfig,
}

#[derive(Debug, Clone, Deserialize)]
pub struct EntropicScoreRequest {
    #[serde(default)]
    pub seeds: Vec<SeedEdgeProfile>,
    #[serde(default)]
    pub config: EntropicConfig,
}

fn bad_request(msg: String) -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(serde_json::json!({ "error": msg })),
    )
        .into_response()
}

async fn handle_seq_mutate(Json(req): Json<SeqMutateRequest>) -> Response {
    if req.steps.len() > MAX_SEQ_STEPS {
        return bad_request(format!(
            "too many steps: {} exceeds cap {}",
            req.steps.len(),
            MAX_SEQ_STEPS
        ));
    }
    if req.dict.len() > MAX_DICT_STEPS {
        return bad_request(format!(
            "too many dict steps: {} exceeds cap {}",
            req.dict.len(),
            MAX_DICT_STEPS
        ));
    }
    match mutate_call_sequence(&req.steps, &req.dict, &req.config) {
        Ok(result) => (StatusCode::OK, Json(result)).into_response(),
        Err(err) => bad_request(err),
    }
}

async fn handle_entropic_score(Json(req): Json<EntropicScoreRequest>) -> Response {
    if req.seeds.len() > MAX_SEEDS {
        return bad_request(format!(
            "too many seeds: {} exceeds cap {}",
            req.seeds.len(),
            MAX_SEEDS
        ));
    }
    if req.config.global_edge_counts.len() > MAX_GLOBAL_EDGES {
        return bad_request(format!(
            "too many global edge counts: {} exceeds cap {}",
            req.config.global_edge_counts.len(),
            MAX_GLOBAL_EDGES
        ));
    }
    for (i, seed) in req.seeds.iter().enumerate() {
        if seed.hit_edge_ids.len() > MAX_EDGES_PER_SEED {
            return bad_request(format!(
                "seed {} has too many edges: {} exceeds cap {}",
                i,
                seed.hit_edge_ids.len(),
                MAX_EDGES_PER_SEED
            ));
        }
    }
    match score_entropic_energy(&req.seeds, &req.config) {
        Ok(result) => (StatusCode::OK, Json(result)).into_response(),
        Err(err) => bad_request(err),
    }
}

pub fn seq_entropic_router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/api/v1/seq-mutator/mutate", post(handle_seq_mutate))
        .route("/api/v1/entropic/score", post(handle_entropic_score))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_step(op_name: &str) -> CallStep {
        serde_json::from_value(serde_json::json!({
            "op_name": op_name,
            "args": [],
            "produces_handle": null,
            "consumes_handle": null,
        }))
        .expect("CallStep deserializes with defaults")
    }

    fn make_seed(seed_id: &str, edges: Vec<u32>) -> SeedEdgeProfile {
        serde_json::from_value(serde_json::json!({
            "seed_id": seed_id,
            "hit_edge_ids": edges,
        }))
        .expect("SeedEdgeProfile deserializes with defaults")
    }

    #[test]
    fn router_builds_without_panicking() {
        let _r = seq_entropic_router();
    }

    #[tokio::test]
    async fn mutate_happy_path_returns_200() {
        let req = SeqMutateRequest {
            steps: vec![make_step("malloc"), make_step("free")],
            dict: vec![],
            config: CallSeqConfig::default(),
        };

        let resp = handle_seq_mutate(Json(req)).await;
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn mutate_oversized_steps_returns_400() {
        let steps: Vec<CallStep> = (0..=MAX_SEQ_STEPS)
            .map(|i| make_step(&format!("fn{}", i)))
            .collect();

        let req = SeqMutateRequest {
            steps,
            dict: vec![],
            config: CallSeqConfig::default(),
        };

        let resp = handle_seq_mutate(Json(req)).await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn entropic_happy_path_returns_200() {
        let req = EntropicScoreRequest {
            seeds: vec![
                make_seed("common", vec![1, 2, 3]),
                make_seed("rare", vec![99]),
            ],
            config: EntropicConfig::default(),
        };

        let resp = handle_entropic_score(Json(req)).await;
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn entropic_oversized_seeds_returns_400() {
        let seeds: Vec<SeedEdgeProfile> = (0..=MAX_SEEDS)
            .map(|i| make_seed(&format!("s{}", i), vec![1]))
            .collect();

        let req = EntropicScoreRequest {
            seeds,
            config: EntropicConfig::default(),
        };

        let resp = handle_entropic_score(Json(req)).await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }
}