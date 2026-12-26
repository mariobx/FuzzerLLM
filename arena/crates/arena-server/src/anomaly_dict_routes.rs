#![forbid(unsafe_code)]

use std::sync::Arc;

use axum::{
    http::StatusCode,
    response::IntoResponse,
    routing::post,
    Json, Router,
};
use serde::Deserialize;

use crate::state::AppState;
use arena_runner::anomaly_detector::{detect_telemetry_anomalies, TelemetryTick};
use arena_runner::dict_auto_miner::mine_dictionary_tokens;

const MAX_SOURCE_TEXT_BYTES: usize = 65_536;
const MAX_TICKS: usize = 2048;

#[derive(Debug, Clone, Deserialize)]
pub struct DictMineRequest {
    pub source_text: String,
    #[serde(default)]
    pub max_entries: Option<usize>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AnomalyRequest {
    pub ticks: Vec<TelemetryTick>,
}

fn validate_dict_mine(req: &DictMineRequest) -> Result<(), String> {
    if req.source_text.len() > MAX_SOURCE_TEXT_BYTES {
        return Err(format!(
            "source_text exceeds max of {MAX_SOURCE_TEXT_BYTES} bytes (got {})",
            req.source_text.len()
        ));
    }
    Ok(())
}

fn validate_anomaly(req: &AnomalyRequest) -> Result<(), String> {
    if req.ticks.len() > MAX_TICKS {
        return Err(format!(
            "ticks exceeds max of {MAX_TICKS} entries (got {})",
            req.ticks.len()
        ));
    }
    Ok(())
}

async fn handle_dict_mine(Json(req): Json<DictMineRequest>) -> impl IntoResponse {
    if let Err(msg) = validate_dict_mine(&req) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": msg })),
        )
            .into_response();
    }
    let max_entries = req.max_entries.unwrap_or(64).clamp(1, 256);
    let report = mine_dictionary_tokens(req.source_text.as_bytes(), max_entries);
    (StatusCode::OK, Json(report)).into_response()
}

async fn handle_anomalies(Json(req): Json<AnomalyRequest>) -> impl IntoResponse {
    if let Err(msg) = validate_anomaly(&req) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": msg })),
        )
            .into_response();
    }
    let report = detect_telemetry_anomalies(&req.ticks);
    (StatusCode::OK, Json(report)).into_response()
}

pub fn anomaly_dict_router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/api/v1/dict/mine", post(handle_dict_mine))
        .route("/api/v1/telemetry/anomalies", post(handle_anomalies))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn router_builds_without_panicking() {
        let _router = anomaly_dict_router();
    }

    #[test]
    fn payload_caps_accept_at_limit_and_reject_oversized() {
        let at_limit_dict = DictMineRequest {
            source_text: "a".repeat(MAX_SOURCE_TEXT_BYTES),
            max_entries: None,
        };
        assert!(validate_dict_mine(&at_limit_dict).is_ok());

        let too_big_dict = DictMineRequest {
            source_text: "a".repeat(MAX_SOURCE_TEXT_BYTES + 1),
            max_entries: None,
        };
        assert!(validate_dict_mine(&too_big_dict).is_err());

        let tick = TelemetryTick {
            elapsed_secs: 0,
            execs_per_sec: 1.0,
            cov_edges: 0,
            rss_mb: 1.0,
            stability_pct: 100.0,
            timeout_count: 0,
        };
        let at_limit_anomaly = AnomalyRequest {
            ticks: vec![tick.clone(); MAX_TICKS],
        };
        assert!(validate_anomaly(&at_limit_anomaly).is_ok());

        let too_many_ticks = AnomalyRequest {
            ticks: vec![tick; MAX_TICKS + 1],
        };
        assert!(validate_anomaly(&too_many_ticks).is_err());
    }
}