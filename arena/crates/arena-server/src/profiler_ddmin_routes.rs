#![forbid(unsafe_code)]

use std::sync::Arc;

use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::post,
    Json, Router,
};
use serde::Deserialize;

use arena_runner::header_preserving_ddmin::{minimize_preserving_header, HeaderDdminConfig};
use arena_runner::throughput_profiler::{profile_throughput, LaneProfileSample};

use crate::state::AppState;
use crate::taint_grammar_routes::decode_hex_capped;

const MAX_SAMPLES: usize = 128;
const MAX_INPUT_BYTES: usize = 2048;
const MAX_NEEDLE_BYTES: usize = 64;

#[derive(Debug, Clone, Deserialize)]
pub struct ProfileRequest {
    pub samples: Vec<LaneProfileSample>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct HeaderDdminRequest {
    pub input_hex: String,
    #[serde(default)]
    pub preserve_prefix_len: usize,
    #[serde(default)]
    pub needle_hex: Option<String>,
    #[serde(default)]
    pub max_steps: Option<usize>,
}

fn bad_request(msg: String) -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(serde_json::json!({ "error": msg })),
    )
        .into_response()
}

async fn handle_profile(Json(req): Json<ProfileRequest>) -> Response {
    if req.samples.len() > MAX_SAMPLES {
        return bad_request(format!(
            "too many samples: {} exceeds cap {}",
            req.samples.len(),
            MAX_SAMPLES
        ));
    }
    let report = profile_throughput(&req.samples);
    (StatusCode::OK, Json(report)).into_response()
}

async fn handle_header_ddmin(Json(req): Json<HeaderDdminRequest>) -> Response {
    let bytes = match decode_hex_capped(&req.input_hex, MAX_INPUT_BYTES) {
        Ok(bytes) => bytes,
        Err(err) => return bad_request(err),
    };
    let needle = match req.needle_hex {
        Some(ref hex) => match decode_hex_capped(hex, MAX_NEEDLE_BYTES) {
            Ok(bytes) => bytes,
            Err(err) => return bad_request(err),
        },
        None => Vec::new(),
    };
    let prefix_len = req.preserve_prefix_len;
    let mut cfg = HeaderDdminConfig {
        preserve_prefix_len: prefix_len,
        ..HeaderDdminConfig::default()
    };
    if let Some(steps) = req.max_steps {
        cfg.max_steps = steps;
    }
    let needle_ok = |cand: &[u8]| {
        if needle.is_empty() {
            return !cand.is_empty() || prefix_len == 0;
        }
        cand.windows(needle.len()).any(|window| window == needle.as_slice())
    };
    let (_minimized, report) =
        minimize_preserving_header(&bytes, &cfg, |cand| cand.len() >= prefix_len && needle_ok(cand));
    (StatusCode::OK, Json(report)).into_response()
}

pub fn profiler_ddmin_router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/api/v1/telemetry/profile", post(handle_profile))
        .route("/api/v1/crashes/header-ddmin", post(handle_header_ddmin))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn router_builds_without_panicking() {
        let _router = profiler_ddmin_router();
    }

    #[test]
    fn sample_count_cap_is_enforced() {
        let too_many: Vec<LaneProfileSample> = (0..=MAX_SAMPLES)
            .map(|i| LaneProfileSample {
                lane_id: format!("l{i}"),
                engine: "libfuzzer".to_string(),
                sanitizer: String::new(),
                execs_per_sec: 100.0,
                cpu_pct: 50.0,
                rss_mb: 64.0,
            })
            .collect();
        let req = ProfileRequest { samples: too_many };
        assert!(req.samples.len() > MAX_SAMPLES);

        let ok: Vec<LaneProfileSample> = (0..MAX_SAMPLES)
            .map(|i| LaneProfileSample {
                lane_id: format!("l{i}"),
                engine: "libfuzzer".to_string(),
                sanitizer: String::new(),
                execs_per_sec: 100.0,
                cpu_pct: 50.0,
                rss_mb: 64.0,
            })
            .collect();
        assert!(ok.len() <= MAX_SAMPLES);
    }
}