#![forbid(unsafe_code)]

use std::sync::Arc;

use axum::http::StatusCode;
use axum::routing::post;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};

use arena_runner::delta_min::ddmin;
use arena_runner::slo_watchdog::{evaluate_slo, SloEvaluation, SloPolicy, SloTelemetrySample};

use crate::state::AppState;

/// Maximum accepted hex-encoded payload length (characters).
const MAX_PAYLOAD_HEX_LEN: usize = 8192;
/// Maximum accepted required-substring length (bytes).
const MAX_REQUIRED_SUBSTRING_LEN: usize = 256;
/// Hard cap on ddmin step budget regardless of request.
const MAX_STEP_BUDGET: usize = 1024;
/// Maximum length of the UTF-8 preview rendered from the minimized payload.
const MAX_UTF8_PREVIEW: usize = 256;

/// Default ddmin step budget when the client omits the field.
fn default_step_budget() -> usize {
    256
}

/// Request body for the SLO watchdog evaluation endpoint.
#[derive(Debug, Deserialize)]
pub struct SloEvaluateRequest {
    pub sample: SloTelemetrySample,
    #[serde(default)]
    pub policy: SloPolicy,
}

/// Request body for the ddmin delta-debugger preview endpoint.
#[derive(Debug, Deserialize)]
pub struct DdminPreviewRequest {
    pub payload_hex: String,
    pub required_substring: String,
    #[serde(default = "default_step_budget")]
    pub step_budget: usize,
}

/// Response body for the ddmin delta-debugger preview endpoint.
#[derive(Debug, Serialize)]
pub struct DdminPreviewResponse {
    pub original_len: usize,
    pub minimized_len: usize,
    pub steps_used: usize,
    pub exhausted_budget: bool,
    pub minimized_hex: String,
    pub minimized_utf8_preview: String,
}

/// Lowercase hex encoding of a byte slice.
fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Decode a lowercase/uppercase hex string into bytes. Returns `None` on invalid input.
fn decode_hex(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

async fn post_slo_evaluate(Json(req): Json<SloEvaluateRequest>) -> Json<SloEvaluation> {
    Json(evaluate_slo(&req.sample, &req.policy))
}

async fn post_ddmin_preview(
    Json(req): Json<DdminPreviewRequest>,
) -> Result<Json<DdminPreviewResponse>, StatusCode> {
    if req.payload_hex.len() > MAX_PAYLOAD_HEX_LEN
        || req.required_substring.is_empty()
        || req.required_substring.len() > MAX_REQUIRED_SUBSTRING_LEN
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let payload = decode_hex(&req.payload_hex).ok_or(StatusCode::BAD_REQUEST)?;
    let needle = req.required_substring.as_bytes();

    let budget = req.step_budget.min(MAX_STEP_BUDGET);
    let result = ddmin(&payload, budget, |cand| {
        cand.windows(needle.len()).any(|w| w == needle)
    });

    let mut preview = String::from_utf8_lossy(&result.minimized).into_owned();
    if preview.len() > MAX_UTF8_PREVIEW {
        let mut end = MAX_UTF8_PREVIEW;
        while end > 0 && !preview.is_char_boundary(end) {
            end -= 1;
        }
        preview.truncate(end);
    }

    Ok(Json(DdminPreviewResponse {
        original_len: result.original_len,
        minimized_len: result.minimized_len,
        steps_used: result.steps_used,
        exhausted_budget: result.exhausted_budget,
        minimized_hex: encode_hex(&result.minimized),
        minimized_utf8_preview: preview,
    }))
}

/// Build the SLO watchdog / ddmin preview router mounted under `/api/v1`.
pub fn slo_router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/api/v1/slo/evaluate", post(post_slo_evaluate))
        .route("/api/v1/crashes/ddmin-preview", post(post_ddmin_preview))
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
            .route("/api/v1/slo/evaluate", post(post_slo_evaluate))
            .route("/api/v1/crashes/ddmin-preview", post(post_ddmin_preview))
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
    async fn healthy_slo_returns_healthy_true() {
        let app = test_router();
        let body = serde_json::json!({
            "sample": {
                "execs_per_sec": 500.0,
                "stability_pct": 99.0,
                "rss_mb": 1024.0,
                "crash_rate_per_min": 2.0,
                "plateau_secs": 30
            }
        });
        let resp = app
            .oneshot(post_json("/api/v1/slo/evaluate", body))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let json = response_json(resp).await;
        assert_eq!(json["healthy"].as_bool(), Some(true));
        assert_eq!(json["violations"].as_array().unwrap().len(), 0);
    }

    #[tokio::test]
    async fn rss_spike_returns_critical_violation() {
        let app = test_router();
        let body = serde_json::json!({
            "sample": {
                "execs_per_sec": 500.0,
                "stability_pct": 99.0,
                "rss_mb": 6000.0,
                "crash_rate_per_min": 2.0,
                "plateau_secs": 30
            }
        });
        let resp = app
            .oneshot(post_json("/api/v1/slo/evaluate", body))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let json = response_json(resp).await;
        assert_eq!(json["healthy"].as_bool(), Some(false));
        assert_eq!(json["worst_severity"].as_str(), Some("critical"));
        let violations = json["violations"].as_array().unwrap();
        assert!(violations
            .iter()
            .any(|v| v["metric"].as_str() == Some("rss_mb")
                && v["severity"].as_str() == Some("critical")));
    }

    #[tokio::test]
    async fn ddmin_preview_shrinks_to_four_bytes() {
        let app = test_router();
        let mut payload = vec![b'A'; 128];
        payload[60..64].copy_from_slice(b"BOOM");
        let body = serde_json::json!({
            "payload_hex": encode_hex(&payload),
            "required_substring": "BOOM"
        });
        let resp = app
            .oneshot(post_json("/api/v1/crashes/ddmin-preview", body))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let json = response_json(resp).await;
        assert_eq!(json["original_len"].as_u64(), Some(128));
        assert_eq!(json["minimized_len"].as_u64(), Some(4));
        assert_eq!(json["minimized_hex"].as_str(), Some("424f4f4d"));
        assert_eq!(json["minimized_utf8_preview"].as_str(), Some("BOOM"));
        assert_eq!(json["exhausted_budget"].as_bool(), Some(false));
    }

    #[tokio::test]
    async fn invalid_hex_rejected_with_400() {
        let app = test_router();
        let body = serde_json::json!({
            "payload_hex": "zz",
            "required_substring": "BOOM"
        });
        let resp = app
            .oneshot(post_json("/api/v1/crashes/ddmin-preview", body))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }
}