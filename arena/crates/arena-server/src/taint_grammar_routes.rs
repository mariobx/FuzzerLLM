#![forbid(unsafe_code)]

use std::sync::Arc;

use axum::{
    http::StatusCode,
    response::IntoResponse,
    routing::post,
    Json, Router,
};
use serde::Deserialize;

use arena_runner::colorization::{
    build_taint_mask, colorize_input, default_demo_eval, ColorizeConfig,
};
use arena_runner::grammar_splicer::{
    splice_subtrees, validate_tree, GrammarNode, SpliceConfig,
};

use crate::state::AppState;

#[derive(Debug, Clone, Deserialize)]
pub struct ColorizeRequest {
    pub input_hex: String,
    #[serde(default)]
    pub max_iters: Option<usize>,
    #[serde(default)]
    pub seed: Option<u64>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SpliceRequest {
    pub base: GrammarNode,
    pub donor: GrammarNode,
    #[serde(default)]
    pub max_depth: Option<usize>,
    #[serde(default)]
    pub seed: Option<u64>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ValidateTreeRequest {
    pub tree: GrammarNode,
    #[serde(default)]
    pub max_depth: Option<usize>,
}

pub fn decode_hex_capped(raw: &str, max_bytes: usize) -> Result<Vec<u8>, String> {
    let trimmed = raw.trim();
    let body = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    let bytes = body.as_bytes();

    if !bytes.len().is_multiple_of(2) {
        return Err("hex input must have an even number of digits".to_string());
    }
    if bytes.len() / 2 > max_bytes {
        return Err(format!("hex input exceeds max of {max_bytes} bytes"));
    }

    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(byte: u8) -> Result<u8, String> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(format!("invalid hex digit: {}", byte as char)),
    }
}

fn colorize_config(max_iters: Option<usize>, seed: Option<u64>) -> ColorizeConfig {
    let defaults = ColorizeConfig::default();
    ColorizeConfig {
        max_iters: max_iters.unwrap_or(defaults.max_iters),
        seed: seed.unwrap_or(defaults.seed),
    }
}

async fn handle_colorize(Json(req): Json<ColorizeRequest>) -> impl IntoResponse {
    let bytes = match decode_hex_capped(&req.input_hex, 1024) {
        Ok(bytes) => bytes,
        Err(msg) => {
            return (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": msg })))
                .into_response();
        }
    };
    let cfg = colorize_config(req.max_iters, req.seed);
    let baseline = default_demo_eval(&bytes);
    let report = colorize_input(&bytes, baseline, &cfg, default_demo_eval);
    (StatusCode::OK, Json(report)).into_response()
}

async fn handle_mask(Json(req): Json<ColorizeRequest>) -> impl IntoResponse {
    let bytes = match decode_hex_capped(&req.input_hex, 1024) {
        Ok(bytes) => bytes,
        Err(msg) => {
            return (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": msg })))
                .into_response();
        }
    };
    let cfg = colorize_config(req.max_iters, req.seed);
    let baseline = default_demo_eval(&bytes);
    let report = colorize_input(&bytes, baseline, &cfg, default_demo_eval);
    let mask = build_taint_mask(&report);
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "input_len": report.input_len,
            "taint_ratio": report.taint_ratio,
            "mask": mask,
        })),
    )
        .into_response()
}

async fn handle_splice(Json(req): Json<SpliceRequest>) -> impl IntoResponse {
    let max_depth = req.max_depth.unwrap_or(16).clamp(1, 32);
    if let Err(msg) = validate_tree(&req.base, max_depth) {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": msg })))
            .into_response();
    }
    if let Err(msg) = validate_tree(&req.donor, max_depth) {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": msg })))
            .into_response();
    }
    let cfg = SpliceConfig {
        max_depth,
        seed: req.seed.unwrap_or_else(|| SpliceConfig::default().seed),
    };
    let result = splice_subtrees(&req.base, &req.donor, &cfg);
    (StatusCode::OK, Json(result)).into_response()
}

async fn handle_validate(Json(req): Json<ValidateTreeRequest>) -> impl IntoResponse {
    let max_depth = req.max_depth.unwrap_or(16).clamp(1, 32);
    let body = match validate_tree(&req.tree, max_depth) {
        Ok(nodes_count) => serde_json::json!({
            "ok": true,
            "nodes_count": nodes_count,
            "error": null,
        }),
        Err(msg) => serde_json::json!({
            "ok": false,
            "nodes_count": 0,
            "error": msg,
        }),
    };
    (StatusCode::OK, Json(body)).into_response()
}

pub fn taint_grammar_router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/api/v1/taint/colorize", post(handle_colorize))
        .route("/api/v1/taint/mask", post(handle_mask))
        .route("/api/v1/grammar/splice", post(handle_splice))
        .route("/api/v1/grammar/validate", post(handle_validate))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_hex_capped_accepts_valid_and_empty_inputs() {
        assert_eq!(decode_hex_capped("", 4), Ok(vec![]));
        assert_eq!(decode_hex_capped("  ", 4), Ok(vec![]));
        assert_eq!(decode_hex_capped("0x", 4), Ok(vec![]));
        assert_eq!(decode_hex_capped("0X00ff10", 4), Ok(vec![0x00, 0xff, 0x10]));
        assert_eq!(decode_hex_capped("  deAdBeef ", 4), Ok(vec![0xde, 0xad, 0xbe, 0xef]));
        assert_eq!(decode_hex_capped("0xABCD", 2), Ok(vec![0xab, 0xcd]));
    }

    #[test]
    fn decode_hex_capped_rejects_odd_invalid_and_oversized_inputs() {
        assert!(decode_hex_capped("abc", 8).is_err());
        assert!(decode_hex_capped("0x123", 8).is_err());
        assert!(decode_hex_capped("zz", 8).is_err());
        assert!(decode_hex_capped("0x00 11", 8).is_err());
        assert!(decode_hex_capped("001122", 2).is_err());
        assert!(decode_hex_capped("00", 0).is_err());
        assert!(decode_hex_capped("0011", 2).is_ok());
    }
}