#![forbid(unsafe_code)]

use std::sync::Arc;

use axum::http::StatusCode;
use axum::routing::post;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};

use crate::state::AppState;

pub const MAX_STAT_SAMPLES: usize = 10_000;

#[derive(Debug, Deserialize)]
pub struct SignificanceRequest {
    pub sample_a: Vec<f64>,
    pub sample_b: Vec<f64>,
    #[serde(default)]
    pub label: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, PartialEq)]
pub struct SignificanceResponse {
    pub label: String,
    pub result: arena_core::stats::StatResult,
}

pub fn stats_router() -> Router<Arc<AppState>> {
    Router::new().route("/api/v1/compare/significance", post(significance_handler))
}

async fn significance_handler(
    Json(req): Json<SignificanceRequest>,
) -> Result<Json<SignificanceResponse>, StatusCode> {
    if req.sample_a.len() > MAX_STAT_SAMPLES || req.sample_b.len() > MAX_STAT_SAMPLES {
        return Err(StatusCode::BAD_REQUEST);
    }
    let result = arena_core::stats::mann_whitney_u(&req.sample_a, &req.sample_b);
    let label = req.label.unwrap_or_else(|| "comparison".to_string());
    Ok(Json(SignificanceResponse { label, result }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn call(req: SignificanceRequest) -> Result<SignificanceResponse, StatusCode> {
        // Mirrors significance_handler without requiring an HTTP server.
        if req.sample_a.len() > MAX_STAT_SAMPLES || req.sample_b.len() > MAX_STAT_SAMPLES {
            return Err(StatusCode::BAD_REQUEST);
        }
        let result = arena_core::stats::mann_whitney_u(&req.sample_a, &req.sample_b);
        let label = req.label.unwrap_or_else(|| "comparison".to_string());
        Ok(SignificanceResponse { label, result })
    }

    #[test]
    fn separated_samples_are_significant() {
        let req = SignificanceRequest {
            sample_a: vec![10.0, 11.0, 12.0, 13.0, 14.0, 15.0],
            sample_b: vec![1.0, 2.0, 3.0, 4.0, 5.0, 6.0],
            label: Some("sep".into()),
        };
        let resp = call(req).expect("should succeed");
        assert_eq!(resp.label, "sep");
        assert!(resp.result.significant);
    }

    #[test]
    fn identical_samples_have_p_value_one() {
        let sample = vec![5.0, 5.0, 5.0, 5.0];
        let req = SignificanceRequest {
            sample_a: sample.clone(),
            sample_b: sample,
            label: None,
        };
        let resp = call(req).expect("should succeed");
        assert_eq!(resp.label, "comparison");
        assert!((resp.result.p_value - 1.0).abs() < 1e-9);
    }

    #[test]
    fn empty_samples_have_a12_half() {
        let req = SignificanceRequest {
            sample_a: Vec::new(),
            sample_b: Vec::new(),
            label: None,
        };
        let resp = call(req).expect("should succeed");
        assert!((resp.result.a12 - 0.5).abs() < 1e-9);
    }

    #[test]
    fn oversized_sample_is_rejected() {
        let req = SignificanceRequest {
            sample_a: vec![0.0; MAX_STAT_SAMPLES + 1],
            sample_b: vec![1.0],
            label: None,
        };
        assert_eq!(call(req), Err(StatusCode::BAD_REQUEST));
    }
}