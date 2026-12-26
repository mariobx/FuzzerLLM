#![forbid(unsafe_code)]

use std::sync::Arc;

use axum::extract::Path;
use axum::http::StatusCode;
use axum::routing::post;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};

use arena_runner::bandit_allocator::{rank_targets_thompson, AllocationDecision, BanditArm};
use arena_runner::cmplog_i2s::{apply_i2s_pass, extract_cmplog_candidates, CmpLogEntry, I2sMutation};

use crate::state::AppState;

/// Maximum accepted length of a `target_id`.
const MAX_TARGET_ID_LEN: usize = 128;
/// Maximum number of CmpLog entries accepted in a preview request.
const MAX_ENTRIES: usize = 128;
/// Maximum accepted length of the hex-encoded seed.
const MAX_SEED_HEX_LEN: usize = 8192;
/// Maximum number of arms accepted in a bandit rank request.
const MAX_ARMS: usize = 256;

/// Default cap on the number of mutations produced by a preview pass.
fn default_max_mutations() -> usize {
    32
}

/// Default RNG seed for Thompson-sampling bandit ranking.
fn default_seed() -> u64 {
    42
}

/// Validate a `target_id`: non-empty, bounded, and restricted to a safe charset.
fn validate_target_id(id: &str) -> Result<(), StatusCode> {
    if id.is_empty() || id.len() > MAX_TARGET_ID_LEN {
        return Err(StatusCode::BAD_REQUEST);
    }
    if id.contains("..") || id.contains('/') || id.contains('\\') || id.contains('\0') {
        return Err(StatusCode::BAD_REQUEST);
    }
    let valid_chars = id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if !valid_chars {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(())
}

/// Pure-Rust hex decode; returns `None` on odd length or invalid characters.
fn decode_hex(input: &str) -> Option<Vec<u8>> {
    if !input.len().is_multiple_of(2) {
        return None;
    }
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for chunk in bytes.as_chunks::<2>().0 {
        let hi = hex_nibble(chunk[0])?;
        let lo = hex_nibble(chunk[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

/// Convert a single ASCII hex digit into its numeric value.
fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Pure-Rust hex encode using lowercase ASCII digits.
fn encode_hex(data: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(data.len() * 2);
    for &b in data {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Request body for the CmpLog I2S preview endpoint.
#[derive(Debug, Deserialize)]
pub struct I2sPreviewRequest {
    pub seed_hex: String,
    pub entries: Vec<CmpLogEntry>,
    #[serde(default = "default_max_mutations")]
    pub max_mutations: usize,
}

/// Response body for the CmpLog I2S preview endpoint.
#[derive(Debug, Serialize)]
pub struct I2sPreviewResponse {
    pub target_id: String,
    pub candidates_count: usize,
    pub mutated_hex: Vec<String>,
    pub candidates: Vec<I2sMutation>,
}

/// Request body for the Thompson bandit ranking endpoint.
#[derive(Debug, Deserialize)]
pub struct BanditRankRequest {
    pub arms: Vec<BanditArm>,
    #[serde(default = "default_seed")]
    pub seed: u64,
}

/// Response body for the Thompson bandit ranking endpoint.
#[derive(Debug, Serialize)]
pub struct BanditRankResponse {
    pub seed: u64,
    pub decisions: Vec<AllocationDecision>,
}

async fn post_i2s_preview(
    Path(target_id): Path<String>,
    Json(req): Json<I2sPreviewRequest>,
) -> Result<Json<I2sPreviewResponse>, StatusCode> {
    validate_target_id(&target_id)?;
    if req.entries.len() > MAX_ENTRIES || req.seed_hex.len() > MAX_SEED_HEX_LEN {
        return Err(StatusCode::BAD_REQUEST);
    }
    let seed = decode_hex(&req.seed_hex).ok_or(StatusCode::BAD_REQUEST)?;
    let candidates = extract_cmplog_candidates(&seed, &req.entries);
    let candidates_count = candidates.len();
    let mutated = apply_i2s_pass(&seed, &req.entries, req.max_mutations);
    let mutated_hex = mutated.iter().map(|m| encode_hex(m)).collect();
    Ok(Json(I2sPreviewResponse {
        target_id,
        candidates_count,
        mutated_hex,
        candidates,
    }))
}

async fn post_bandit_rank(
    Json(req): Json<BanditRankRequest>,
) -> Result<Json<BanditRankResponse>, StatusCode> {
    if req.arms.len() > MAX_ARMS {
        return Err(StatusCode::BAD_REQUEST);
    }
    let decisions = rank_targets_thompson(&req.arms, req.seed);
    Ok(Json(BanditRankResponse {
        seed: req.seed,
        decisions,
    }))
}

/// Build the bandit / I2S preview router mounted under `/api/v1`.
pub fn bandit_router() -> Router<Arc<AppState>> {
    Router::new()
        .route(
            "/api/v1/targets/{target_id}/i2s/preview",
            post(post_i2s_preview),
        )
        .route("/api/v1/bandit/rank", post(post_bandit_rank))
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
            .route(
                "/api/v1/targets/{target_id}/i2s/preview",
                post(post_i2s_preview),
            )
            .route("/api/v1/bandit/rank", post(post_bandit_rank))
    }

    async fn response_json(resp: axum::response::Response) -> serde_json::Value {
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .expect("body collect failed");
        serde_json::from_slice(&body).expect("json decode failed")
    }

    #[tokio::test]
    async fn i2s_preview_transforms_magic_bytes() {
        let app = test_router();
        // seed = "\x00\x00ELF\x00\x00"
        let body = r#"{
            "seed_hex": "0000454c460000",
            "entries": [
                {"lhs":[69,76,70,0],"rhs":[77,65,71,49],"width":4}
            ]
        }"#;
        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/targets/i2s-target/i2s/preview")
            .header("content-type", "application/json")
            .body(Body::from(body))
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let json = response_json(resp).await;
        assert_eq!(json["target_id"].as_str(), Some("i2s-target"));
        assert!(json["candidates_count"].as_u64().unwrap() >= 1);
        let mutated = json["mutated_hex"].as_array().expect("mutated_hex array");
        assert!(!mutated.is_empty(), "expected at least one mutation");
        assert!(
            mutated
                .iter()
                .any(|m| m.as_str().unwrap().contains("4d414731")),
            "expected a mutation embedding MAG1 (4d414731)"
        );
    }

    #[tokio::test]
    async fn i2s_preview_invalid_hex_rejected_with_400() {
        let app = test_router();
        let body = r#"{"seed_hex":"zzzz","entries":[]}"#;
        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/targets/bad-hex-target/i2s/preview")
            .header("content-type", "application/json")
            .body(Body::from(body))
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn bandit_rank_budget_share_sums_to_one() {
        let app = test_router();
        let body = r#"{
            "arms": [
                {"target_id":"alpha","alpha":3,"beta":1},
                {"target_id":"beta","alpha":1,"beta":3}
            ],
            "seed": 42
        }"#;
        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/bandit/rank")
            .header("content-type", "application/json")
            .body(Body::from(body))
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let json = response_json(resp).await;
        let decisions = json["decisions"].as_array().expect("decisions array");
        assert_eq!(decisions.len(), 2);
        let sum: f64 = decisions
            .iter()
            .map(|d| d["budget_share"].as_f64().expect("budget_share number"))
            .sum();
        assert!((sum - 1.0).abs() < 1e-9, "expected sum 1.0, got {sum}");
    }

    #[tokio::test]
    async fn bandit_rank_oversized_arms_rejected_with_400() {
        let app = test_router();
        let mut arms = Vec::new();
        for i in 0..(MAX_ARMS + 1) {
            arms.push(format!(
                r#"{{"target_id":"arm-{i}","alpha":1,"beta":1}}"#
            ));
        }
        let body = format!(r#"{{"arms":[{}]}}"#, arms.join(","));
        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/bandit/rank")
            .header("content-type", "application/json")
            .body(Body::from(body))
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }
}