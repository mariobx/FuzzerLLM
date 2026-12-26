#![forbid(unsafe_code)]

use std::sync::Arc;

use axum::http::StatusCode;
use axum::routing::post;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};

use arena_runner::campaign_scorecard::{
    estimate_campaign_forecast, CampaignForecast, EdgeHistogram,
};
use arena_runner::dict_mutator::{DictMutator, DictMutationPreview, DictMutatorOp};

use crate::state::AppState;

/// Maximum accepted `input_utf8` length in bytes for mutator preview.
const MAX_INPUT_BYTES: usize = 8192;
/// Maximum accepted rounds for mutator preview.
const MAX_ROUNDS: usize = 32;
/// Maximum preview characters returned for mutated bytes.
const MAX_PREVIEW_CHARS: usize = 128;

/// Default Good-Turing p0 threshold for stopping a campaign.
fn default_stop_p0() -> f64 {
    0.001
}

/// Default minimum saturation ratio for stopping a campaign.
fn default_min_sat() -> f64 {
    0.90
}

/// Default mutator havoc rounds.
fn default_rounds() -> usize {
    4
}

/// Default deterministic mutator seed.
fn default_seed() -> u64 {
    42
}

/// Request body for the campaign forecast endpoint.
#[derive(Debug, Deserialize)]
pub struct ForecastRequest {
    pub total_execs: u64,
    pub total_edges_seen: usize,
    pub f1_singletons: usize,
    pub f2_doubletons: usize,
    #[serde(default = "default_stop_p0")]
    pub stop_p0_threshold: f64,
    #[serde(default = "default_min_sat")]
    pub min_saturation: f64,
}

/// Request body for the dict mutator preview endpoint.
#[derive(Debug, Deserialize)]
pub struct MutatorPreviewRequest {
    pub input_utf8: String,
    #[serde(default)]
    pub dict_raw: String,
    #[serde(default)]
    pub donor_utf8: Option<String>,
    #[serde(default = "default_rounds")]
    pub rounds: usize,
    #[serde(default = "default_seed")]
    pub seed: u64,
}

/// A single mutator preview item returned to the caller.
#[derive(Debug, Serialize)]
pub struct PreviewItem {
    pub op: DictMutatorOp,
    pub offset: usize,
    pub token_hex: Option<String>,
    pub mutated_len: usize,
    pub mutated_preview_utf8: String,
}

/// Response body for the dict mutator preview endpoint.
#[derive(Debug, Serialize)]
pub struct MutatorPreviewResponse {
    pub rounds_run: usize,
    pub previews: Vec<PreviewItem>,
}

async fn post_campaign_forecast(
    Json(req): Json<ForecastRequest>,
) -> Json<CampaignForecast> {
    let hist = EdgeHistogram {
        total_execs: req.total_execs,
        total_edges_seen: req.total_edges_seen,
        f1_singletons: req.f1_singletons,
        f2_doubletons: req.f2_doubletons,
    };
    let forecast = estimate_campaign_forecast(
        &hist,
        req.stop_p0_threshold,
        req.min_saturation,
    );
    Json(forecast)
}

fn to_preview_item(preview: DictMutationPreview) -> PreviewItem {
    let mutated_len = preview.mutated.len();
    let full_preview = String::from_utf8_lossy(&preview.mutated);
    let mutated_preview_utf8: String = full_preview.chars().take(MAX_PREVIEW_CHARS).collect();
    PreviewItem {
        op: preview.op,
        offset: preview.offset,
        token_hex: preview.token_hex,
        mutated_len,
        mutated_preview_utf8,
    }
}

async fn post_mutator_preview(
    Json(req): Json<MutatorPreviewRequest>,
) -> Result<Json<MutatorPreviewResponse>, StatusCode> {
    if req.input_utf8.len() > MAX_INPUT_BYTES || req.rounds > MAX_ROUNDS {
        return Err(StatusCode::BAD_REQUEST);
    }

    let tokens = DictMutator::parse_afl_dict(&req.dict_raw);
    let mut mutator = DictMutator::new(tokens, req.seed);

    let donor_bytes: Vec<u8> = req
        .donor_utf8
        .as_deref()
        .map(|s| s.as_bytes().to_vec())
        .unwrap_or_default();
    let donors: Vec<&[u8]> = if donor_bytes.is_empty() {
        Vec::new()
    } else {
        vec![donor_bytes.as_slice()]
    };

    let raw_previews = mutator.mutate_havoc(req.input_utf8.as_bytes(), &donors, req.rounds);
    let rounds_run = raw_previews.len();
    let previews = raw_previews.into_iter().map(to_preview_item).collect();

    Ok(Json(MutatorPreviewResponse {
        rounds_run,
        previews,
    }))
}

/// Build the forecast / mutator preview router mounted under `/api/v1`.
pub fn forecast_router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/api/v1/campaigns/forecast", post(post_campaign_forecast))
        .route("/api/v1/mutator/preview", post(post_mutator_preview))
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
            .route("/api/v1/campaigns/forecast", post(post_campaign_forecast))
            .route("/api/v1/mutator/preview", post(post_mutator_preview))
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
    async fn saturated_forecast_recommends_stop() {
        let app = test_router();
        let body = serde_json::json!({
            "total_execs": 1000,
            "total_edges_seen": 500,
            "f1_singletons": 0,
            "f2_doubletons": 10
        });
        let resp = app
            .oneshot(post_json("/api/v1/campaigns/forecast", body))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let json = response_json(resp).await;
        assert_eq!(json["recommended_stop"].as_bool(), Some(true));
        assert_eq!(json["observed_edges"].as_u64(), Some(500));
        assert!(json["saturation_ratio"].as_f64().unwrap() >= 0.9);
    }

    #[tokio::test]
    async fn fresh_campaign_continues() {
        let app = test_router();
        let body = serde_json::json!({
            "total_execs": 120,
            "total_edges_seen": 50,
            "f1_singletons": 40,
            "f2_doubletons": 5
        });
        let resp = app
            .oneshot(post_json("/api/v1/campaigns/forecast", body))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let json = response_json(resp).await;
        assert_eq!(json["recommended_stop"].as_bool(), Some(false));
        assert!(json["remaining_edges_estimate"].as_f64().unwrap() > 0.0);
    }

    #[tokio::test]
    async fn mutator_preview_applies_afl_dict_token() {
        let app = test_router();
        let body = serde_json::json!({
            "input_utf8": "hello world",
            "dict_raw": "tok1=\"MAGICTOKEN\"\n",
            "rounds": 8,
            "seed": 7
        });
        let resp = app
            .oneshot(post_json("/api/v1/mutator/preview", body))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let json = response_json(resp).await;
        assert_eq!(json["rounds_run"].as_u64(), Some(8));
        let previews = json["previews"].as_array().expect("previews array");
        assert_eq!(previews.len(), 8);

        let magic_hex = "4d41474943544f4b454e"; // "MAGICTOKEN"
        let applied = previews.iter().any(|p| {
            p["token_hex"].as_str() == Some(magic_hex)
                && p["mutated_preview_utf8"]
                    .as_str()
                    .map(|s| s.contains("MAGICTOKEN"))
                    .unwrap_or(false)
        });
        assert!(applied, "mutator never applied the AFL dict token");
    }

    #[tokio::test]
    async fn oversized_input_rejected_with_400() {
        let app = test_router();
        let big_input = "A".repeat(MAX_INPUT_BYTES + 1);
        let body = serde_json::json!({
            "input_utf8": big_input,
            "dict_raw": "tok1=\"X\"\n",
            "rounds": 4
        });
        let resp = app
            .oneshot(post_json("/api/v1/mutator/preview", body))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

        let too_many_rounds = serde_json::json!({
            "input_utf8": "ok",
            "dict_raw": "",
            "rounds": MAX_ROUNDS + 1
        });
        let resp2 = test_router()
            .oneshot(post_json("/api/v1/mutator/preview", too_many_rounds))
            .await
            .unwrap();
        assert_eq!(resp2.status(), StatusCode::BAD_REQUEST);
    }
}