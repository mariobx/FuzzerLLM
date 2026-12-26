#![forbid(unsafe_code)]

use std::sync::Arc;

use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::post,
    Json, Router,
};
use serde::Deserialize;

use arena_runner::crash_exploitability::{score_crash_exploitability, CrashTriageInput};
use arena_runner::rare_branch_mask::{
    compute_rare_branch_mask, BranchSeedObs, RareBranchMaskConfig,
};

use crate::state::AppState;

const MAX_TRIAGE_FRAMES: usize = 128;
const MAX_MASK_OBSERVATIONS: usize = 512;
const MAX_MASK_BYTES: usize = 65536;

#[derive(Debug, Clone, Deserialize)]
pub struct RareMaskRequest {
    #[serde(default)]
    pub observations: Vec<BranchSeedObs>,
    #[serde(default)]
    pub config: RareBranchMaskConfig,
}

fn bad_request(msg: String) -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(serde_json::json!({ "error": msg })),
    )
        .into_response()
}

async fn handle_exploit_triage(Json(input): Json<CrashTriageInput>) -> Response {
    if input.stack_frames.len() > MAX_TRIAGE_FRAMES {
        return bad_request(format!(
            "too many stack frames: {} exceeds cap {}",
            input.stack_frames.len(),
            MAX_TRIAGE_FRAMES
        ));
    }
    (
        StatusCode::OK,
        Json(score_crash_exploitability(&input)),
    )
        .into_response()
}

async fn handle_rare_branch_mask(Json(req): Json<RareMaskRequest>) -> Response {
    if req.observations.len() > MAX_MASK_OBSERVATIONS {
        return bad_request(format!(
            "too many observations: {} exceeds cap {}",
            req.observations.len(),
            MAX_MASK_OBSERVATIONS
        ));
    }
    if req.config.max_mask_bytes > MAX_MASK_BYTES {
        return bad_request(format!(
            "max_mask_bytes {} exceeds cap {}",
            req.config.max_mask_bytes, MAX_MASK_BYTES
        ));
    }
    (
        StatusCode::OK,
        Json(compute_rare_branch_mask(&req.observations, &req.config)),
    )
        .into_response()
}

pub fn wave_ad_router() -> Router<Arc<AppState>> {
    Router::new()
        .route(
            "/api/v1/crashes/exploit-triage",
            post(handle_exploit_triage),
        )
        .route(
            "/api/v1/corpus/rare-branch-mask",
            post(handle_rare_branch_mask),
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_triage_input(frames: usize) -> CrashTriageInput {
        let stack_frames: Vec<String> = (0..frames)
            .map(|i| format!("frame_{i}"))
            .collect();
        CrashTriageInput {
            crash_id: "c-1".to_string(),
            sanitizer: arena_runner::crash_exploitability::SanitizerKind::Asan,
            error_kind: "heap-use-after-free".to_string(),
            is_write: true,
            fault_address: Some(0x123456),
            stack_frames,
        }
    }

    fn make_observation(seed_id: &str) -> BranchSeedObs {
        serde_json::from_value(serde_json::json!({
            "seed_id": seed_id,
        }))
        .expect("BranchSeedObs deserializes with defaults")
    }

    #[test]
    fn router_builds_without_panicking() {
        let _r = wave_ad_router();
    }

    #[tokio::test]
    async fn exploit_triage_happy_path_returns_200() {
        let input = make_triage_input(4);
        let resp = handle_exploit_triage(Json(input)).await;
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn exploit_triage_oversized_frames_returns_400() {
        let input = make_triage_input(MAX_TRIAGE_FRAMES + 1);
        let resp = handle_exploit_triage(Json(input)).await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn rare_mask_happy_path_returns_200() {
        let req = RareMaskRequest {
            observations: vec![
                make_observation("seed-a"),
                make_observation("seed-b"),
            ],
            config: RareBranchMaskConfig::default(),
        };
        let resp = handle_rare_branch_mask(Json(req)).await;
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn rare_mask_oversized_observations_returns_400() {
        let observations: Vec<BranchSeedObs> = (0..=MAX_MASK_OBSERVATIONS)
            .map(|i| make_observation(&format!("seed-{}", i)))
            .collect();
        let req = RareMaskRequest {
            observations,
            config: RareBranchMaskConfig::default(),
        };
        let resp = handle_rare_branch_mask(Json(req)).await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }
}