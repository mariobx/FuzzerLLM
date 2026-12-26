#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex};

use axum::extract::Path;
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};

use arena_runner::mopt_scheduler::{MoptScheduler, MoptSnapshot, MutatorOp};

use crate::state::AppState;

/// Maximum number of simultaneously tracked targets.
const MAX_TARGETS: usize = 256;
/// Maximum accepted length of a `target_id`.
const MAX_TARGET_ID_LEN: usize = 128;

/// Module-level scheduler registry keyed by `target_id`.
static SCHEDULERS: LazyLock<Mutex<HashMap<String, MoptScheduler>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Wire representation of an operator's probability.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct OpProbability {
    pub op: MutatorOp,
    pub probability: f64,
}

/// JSON snapshot returned by both GET and POST endpoints.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MoptResponse {
    pub target_id: String,
    pub total_updates: u64,
    pub best_op: MutatorOp,
    pub probabilities: Vec<OpProbability>,
}

/// Request body for recording an operator yield observation.
#[derive(Debug, Clone, Deserialize)]
pub struct RecordYieldRequest {
    pub op: MutatorOp,
    pub execs: u64,
    pub new_edges: u64,
}

/// Deterministic 64-bit FNV-1a hash used to seed per-target schedulers.
fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// Validate a `target_id`: non-empty, bounded, and restricted to a safe charset.
fn validate_target_id(target_id: &str) -> Result<(), StatusCode> {
    if target_id.is_empty() || target_id.len() > MAX_TARGET_ID_LEN {
        return Err(StatusCode::BAD_REQUEST);
    }
    if target_id.contains("..")
        || target_id.contains('/')
        || target_id.contains('\\')
        || target_id.contains('\0')
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let valid_chars = target_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if !valid_chars {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(())
}

/// Convert a scheduler snapshot into the JSON response shape.
fn to_response(target_id: &str, snap: MoptSnapshot) -> MoptResponse {
    let probabilities = snap
        .probabilities
        .into_iter()
        .map(|(op, probability)| OpProbability { op, probability })
        .collect();
    MoptResponse {
        target_id: target_id.to_string(),
        total_updates: snap.total_updates,
        best_op: snap.best_op,
        probabilities,
    }
}

/// Run `f` against the scheduler for `target_id`, creating it if absent.
///
/// Enforces the global target cap while holding the registry lock, keeping
/// the registry bounded even under adversarial traffic.
fn with_scheduler<R>(
    target_id: &str,
    f: impl FnOnce(&mut MoptScheduler) -> R,
) -> Result<R, StatusCode> {
    let mut guard = SCHEDULERS.lock().map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    if !guard.contains_key(target_id) && guard.len() >= MAX_TARGETS {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    let seed = fnv1a_64(target_id.as_bytes());
    let scheduler = guard
        .entry(target_id.to_string())
        .or_insert_with(|| MoptScheduler::new(seed));
    Ok(f(scheduler))
}

async fn get_mopt(Path(target_id): Path<String>) -> Result<Json<MoptResponse>, StatusCode> {
    validate_target_id(&target_id)?;
    let snap = with_scheduler(&target_id, |sched| sched.snapshot())?;
    Ok(Json(to_response(&target_id, snap)))
}

async fn post_mopt(
    Path(target_id): Path<String>,
    Json(req): Json<RecordYieldRequest>,
) -> Result<Json<MoptResponse>, StatusCode> {
    validate_target_id(&target_id)?;
    if req.execs == 0 {
        return Err(StatusCode::BAD_REQUEST);
    }
    let snap = with_scheduler(&target_id, |sched| {
        sched.record_yield(req.op, req.execs, req.new_edges);
        sched.snapshot()
    })?;
    Ok(Json(to_response(&target_id, snap)))
}

/// Build the MOpt scheduler router mounted under `/api/v1`.
pub fn mopt_router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/api/v1/targets/{target_id}/mopt", get(get_mopt).post(post_mopt))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use axum::routing::post;
    use tower::ServiceExt;

    /// Minimal router exercising handlers without constructing `AppState`.
    fn test_router() -> Router {
        Router::new().route(
            "/api/v1/targets/{target_id}/mopt",
            get(get_mopt).post(post_mopt),
        )
    }

    async fn response_json(resp: axum::response::Response) -> serde_json::Value {
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .expect("body collect failed");
        serde_json::from_slice(&body).expect("json decode failed")
    }

    #[tokio::test]
    async fn get_default_snapshot_uniform_sums_to_one() {
        let app = test_router();
        let req = Request::builder()
            .method("GET")
            .uri("/api/v1/targets/unseen-default-prob/mopt")
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let json = response_json(resp).await;
        let probs = json["probabilities"].as_array().expect("probabilities array");
        assert_eq!(probs.len(), 6);
        let sum: f64 = probs
            .iter()
            .map(|p| p["probability"].as_f64().expect("probability number"))
            .sum();
        assert!((sum - 1.0).abs() < 1e-9, "expected sum 1.0, got {sum}");
        assert_eq!(json["total_updates"].as_u64(), Some(0));
    }

    #[tokio::test]
    async fn post_updates_target_probability_and_respects_floor() {
        let app = test_router();
        let post_req = Request::builder()
            .method("POST")
            .uri("/api/v1/targets/pso-update-target/mopt")
            .header("content-type", "application/json")
            .body(Body::from(
                r#"{"op":"i2s","execs":100,"new_edges":90}"#,
            ))
            .unwrap();
        let resp = app.clone().oneshot(post_req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let json = response_json(resp).await;
        assert_eq!(json["total_updates"].as_u64(), Some(1));
        let probs = json["probabilities"].as_array().expect("probabilities array");
        let sum: f64 = probs.iter().map(|p| p["probability"].as_f64().unwrap()).sum();
        assert!((sum - 1.0).abs() < 1e-9, "expected sum 1.0, got {sum}");
        for p in probs {
            let prob = p["probability"].as_f64().unwrap();
            assert!(prob >= 0.03, "probability {prob} below exploration floor");
        }
    }

    #[tokio::test]
    async fn zero_execs_rejected_with_400() {
        let app = test_router();
        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/targets/zero-exec-target/mopt")
            .header("content-type", "application/json")
            .body(Body::from(
                r#"{"op":"bitflip","execs":0,"new_edges":0}"#,
            ))
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn traversal_target_id_rejected_with_400() {
        let app = test_router();
        let req = Request::builder()
            .method("GET")
            .uri("/api/v1/targets/..%2Fetc/mopt")
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        // %2F decodes to '/' inside the path segment; either the traversal
        // guard or routing layer must reject it rather than accept it.
        assert!(
            resp.status() == StatusCode::BAD_REQUEST || resp.status() == StatusCode::NOT_FOUND,
            "expected 400 or 404, got {}",
            resp.status()
        );
    }

    // Silence unused-import lint for `post` on some feature combinations.
    #[allow(dead_code)]
    fn _unused_post_router() -> Router {
        Router::new().route("/", post(get_mopt))
    }
}