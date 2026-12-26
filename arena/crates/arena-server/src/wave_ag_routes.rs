#![forbid(unsafe_code)]

use std::sync::Arc;

use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::post,
    Json, Router,
};
use serde::Deserialize;

use arena_runner::target_prioritizer::{
    reprioritize_targets, TargetLiveSignal, MAX_REPRIORITIZE_TARGETS,
};

use crate::state::AppState;

#[derive(Debug, Clone, Deserialize)]
pub struct ReprioritizeRequest {
    #[serde(default)]
    pub targets: Vec<TargetLiveSignal>,
}

fn bad_request(msg: String) -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(serde_json::json!({ "error": msg })),
    )
        .into_response()
}

async fn handle_reprioritize(Json(req): Json<ReprioritizeRequest>) -> Response {
    if req.targets.len() > MAX_REPRIORITIZE_TARGETS {
        return bad_request(format!(
            "too many targets: {} exceeds cap {}",
            req.targets.len(),
            MAX_REPRIORITIZE_TARGETS
        ));
    }
    match reprioritize_targets(&req.targets) {
        Ok(report) => (StatusCode::OK, Json(report)).into_response(),
        Err(err) => bad_request(err),
    }
}

pub fn wave_ag_router() -> Router<Arc<AppState>> {
    Router::new().route("/api/v1/targets/reprioritize", post(handle_reprioritize))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_signal(target_id: &str) -> TargetLiveSignal {
        TargetLiveSignal {
            target_id: target_id.to_string(),
            static_priority: 50.0,
            cov_velocity_per_min: 12.5,
            unique_crashes: 2,
            open_blockers: 1,
            total_execs: 1_000,
            plateau_secs: 30,
        }
    }

    #[tokio::test]
    async fn reprioritize_happy_path_returns_200() {
        let req = ReprioritizeRequest {
            targets: vec![make_signal("target-a"), make_signal("target-b")],
        };
        let resp = handle_reprioritize(Json(req)).await;
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn reprioritize_oversized_returns_400() {
        let targets: Vec<TargetLiveSignal> = (0..=MAX_REPRIORITIZE_TARGETS)
            .map(|i| make_signal(&format!("target-{i}")))
            .collect();
        let req = ReprioritizeRequest { targets };
        let resp = handle_reprioritize(Json(req)).await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn reprioritize_empty_returns_200() {
        let req = ReprioritizeRequest {
            targets: Vec::new(),
        };
        let resp = handle_reprioritize(Json(req)).await;
        assert_eq!(resp.status(), StatusCode::OK);
    }
}