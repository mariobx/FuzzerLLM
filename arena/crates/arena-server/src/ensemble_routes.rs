#![forbid(unsafe_code)]

use std::sync::Arc;

use axum::http::StatusCode;
use axum::routing::post;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};

use arena_runner::engine_metrics::{parse_engine_tick, EngineStreamKind, NormalizedEngineTick};
use arena_runner::ensemble_selector::{select_ensemble_strategy, EnsembleRecommendation, EnsembleSignals};

use crate::state::AppState;

/// Maximum accepted raw engine log payload size in bytes.
const MAX_RAW_TICK_LEN: usize = 65536;

/// Request body for the engine tick parsing / normalization endpoint.
#[derive(Debug, Deserialize)]
pub struct ParseTickRequest {
    pub engine: EngineStreamKind,
    pub raw: String,
}

/// Response body echoing the engine kind alongside a recommendation.
#[derive(Debug, Serialize)]
#[allow(dead_code)]
pub struct EnsembleRecommendationEnvelope {
    #[serde(flatten)]
    pub recommendation: EnsembleRecommendation,
}

/// POST `/api/v1/ensemble/recommend`: select an ensemble strategy from campaign signals.
async fn post_ensemble_recommend(
    Json(signals): Json<EnsembleSignals>,
) -> Json<EnsembleRecommendation> {
    Json(select_ensemble_strategy(&signals))
}

/// POST `/api/v1/engines/parse-tick`: normalize a raw engine log tick.
async fn post_parse_tick(
    Json(req): Json<ParseTickRequest>,
) -> Result<Json<NormalizedEngineTick>, StatusCode> {
    if req.raw.len() > MAX_RAW_TICK_LEN {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(Json(parse_engine_tick(req.engine, &req.raw)))
}

/// Build the ensemble strategy selection and multi-engine telemetry router.
pub fn ensemble_router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/api/v1/ensemble/recommend", post(post_ensemble_recommend))
        .route("/api/v1/engines/parse-tick", post(post_parse_tick))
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
            .route("/api/v1/ensemble/recommend", post(post_ensemble_recommend))
            .route("/api/v1/engines/parse-tick", post(post_parse_tick))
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
    async fn bootstrap_recommendation_picks_explore() {
        let app = test_router();
        let body = serde_json::json!({
            "elapsed_secs": 20,
            "plateau_secs": 0,
            "corpus_bloat_ratio": 0.10,
            "saturation_ratio": 0.10,
            "has_directed_targets": false,
            "has_grammar": true
        });
        let resp = app
            .oneshot(post_json("/api/v1/ensemble/recommend", body))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let json = response_json(resp).await;
        assert_eq!(json["phase"].as_str(), Some("bootstrap"));
        assert_eq!(json["schedule"].as_str(), Some("explore"));
    }

    #[tokio::test]
    async fn saturated_bloated_recommendation_picks_coe_and_cmin() {
        let app = test_router();
        let body = serde_json::json!({
            "elapsed_secs": 400,
            "plateau_secs": 700,
            "corpus_bloat_ratio": 0.55,
            "saturation_ratio": 0.95,
            "has_directed_targets": true,
            "has_grammar": false
        });
        let resp = app
            .oneshot(post_json("/api/v1/ensemble/recommend", body))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let json = response_json(resp).await;
        assert_eq!(json["phase"].as_str(), Some("saturation"));
        assert_eq!(json["schedule"].as_str(), Some("coe"));
        assert_eq!(json["trigger_cmin"].as_bool(), Some(true));
    }

    #[tokio::test]
    async fn libfuzzer_tick_parses_cov_execs_rss() {
        let app = test_router();
        let body = serde_json::json!({
            "engine": "lib_fuzzer",
            "raw": "#1024\tpulse\tcov: 512 ft: 1024 corp: 12/12b exec/s: 1000 rss: 10Mb\n"
        });
        let resp = app
            .oneshot(post_json("/api/v1/engines/parse-tick", body))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let json = response_json(resp).await;
        assert_eq!(json["engine"].as_str(), Some("libfuzzer"));
        assert_eq!(json["total_execs"].as_u64(), Some(1024));
        assert_eq!(json["cov_edges"].as_u64(), Some(512));
        assert_eq!(json["corpus_count"].as_u64(), Some(12));
        assert_eq!(json["execs_per_sec"].as_f64(), Some(1000.0));
        assert_eq!(json["rss_mb"].as_f64(), Some(10.0));
    }

    #[tokio::test]
    async fn oversized_raw_log_rejected_with_400() {
        let app = test_router();
        let body = serde_json::json!({
            "engine": "lib_fuzzer",
            "raw": "x".repeat(MAX_RAW_TICK_LEN + 1)
        });
        let resp = app
            .oneshot(post_json("/api/v1/engines/parse-tick", body))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }
}