#![forbid(unsafe_code)]

use std::sync::Arc;

use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::post,
    Json, Router,
};
use serde::Deserialize;

use crate::state::AppState;
use crate::taint_grammar_routes::decode_hex_capped;
use arena_runner::ci_policy_gate::{evaluate_ci_policy, CiCampaignMetrics, CiPolicyConfig};
use arena_runner::hybrid_crossover::{taint_aware_crossover, HybridCrossoverConfig};

const MAX_INPUT_HEX_BYTES: usize = 2048;

#[derive(Debug, Clone, Deserialize)]
pub struct TaintSpliceRequest {
    pub parent_hex: String,
    pub donor_hex: String,
    #[serde(default)]
    pub seed: Option<u64>,
    #[serde(default)]
    pub max_output_bytes: Option<usize>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CiGateRequest {
    pub metrics: CiCampaignMetrics,
    #[serde(default)]
    pub policy: CiPolicyConfig,
}

fn bad_request(msg: String) -> Response {
    (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": msg }))).into_response()
}

async fn handle_taint_splice(Json(req): Json<TaintSpliceRequest>) -> Response {
    let parent = match decode_hex_capped(&req.parent_hex, MAX_INPUT_HEX_BYTES) {
        Ok(bytes) => bytes,
        Err(msg) => return bad_request(msg),
    };
    let donor = match decode_hex_capped(&req.donor_hex, MAX_INPUT_HEX_BYTES) {
        Ok(bytes) => bytes,
        Err(msg) => return bad_request(msg),
    };
    let defaults = HybridCrossoverConfig::default();
    let cfg = HybridCrossoverConfig {
        seed: req.seed.unwrap_or(defaults.seed),
        max_output_bytes: req
            .max_output_bytes
            .unwrap_or(defaults.max_output_bytes)
            .clamp(16, 4096),
        colorize_iters: defaults.colorize_iters,
    };
    let (_, report) = taint_aware_crossover(&parent, &donor, &cfg);
    (StatusCode::OK, Json(report)).into_response()
}

async fn handle_ci_gate(Json(req): Json<CiGateRequest>) -> impl IntoResponse {
    let report = evaluate_ci_policy(&req.metrics, &req.policy);
    (StatusCode::OK, Json(report)).into_response()
}

pub fn hybrid_policy_router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/api/v1/mutator/taint-splice", post(handle_taint_splice))
        .route("/api/v1/campaigns/ci-gate", post(handle_ci_gate))
}

#[cfg(test)]
mod tests {
    use super::*;
    use arena_runner::ci_policy_gate::GateVerdict;

    #[test]
    fn router_builds_without_panicking() {
        let _router = hybrid_policy_router();
    }

    #[test]
    fn default_policy_gate_evaluation() {
        let metrics = CiCampaignMetrics {
            critical_crashes: 0,
            high_crashes: 0,
            line_coverage_pct: 80.0,
            stability_pct: 95.0,
            plateau_secs: 100,
            cov_regression_pct: 0.0,
        };
        let report = evaluate_ci_policy(&metrics, &CiPolicyConfig::default());
        assert_eq!(report.verdict, GateVerdict::Pass);
        assert_eq!(report.passed_rules, report.total_rules);
    }
}