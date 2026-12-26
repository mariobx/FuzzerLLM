#![forbid(unsafe_code)]

use std::sync::Arc;

use axum::{http::StatusCode, response::IntoResponse, routing::post, Json, Router};
use serde::Deserialize;

use crate::state::AppState;
use arena_runner::branch_solver_hints::{solve_branch_hints, BranchPredicate};
use arena_runner::core_scheduler::{allocate_cores, TargetSchedInput};

const MAX_PREDICATES: usize = 256;
const MAX_TARGETS: usize = 128;
const MAX_TOTAL_CORES: usize = 1024;

fn default_min_cores() -> usize {
    1
}

#[derive(Debug, Clone, Deserialize)]
pub struct BranchHintsRequest {
    pub predicates: Vec<BranchPredicate>,
    #[serde(default)]
    pub max_hints: Option<usize>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AllocateCoresRequest {
    pub targets: Vec<TargetSchedInput>,
    pub total_cores: usize,
    #[serde(default = "default_min_cores")]
    pub min_cores_per_target: usize,
}

fn validate_hints(req: &BranchHintsRequest) -> Result<(), String> {
    if req.predicates.len() > MAX_PREDICATES {
        return Err(format!(
            "predicates exceeds max of {MAX_PREDICATES} entries (got {})",
            req.predicates.len()
        ));
    }
    Ok(())
}

fn validate_allocate(req: &AllocateCoresRequest) -> Result<(), String> {
    if req.targets.len() > MAX_TARGETS {
        return Err(format!(
            "targets exceeds max of {MAX_TARGETS} entries (got {})",
            req.targets.len()
        ));
    }
    if req.total_cores > MAX_TOTAL_CORES {
        return Err(format!(
            "total_cores exceeds max of {MAX_TOTAL_CORES} (got {})",
            req.total_cores
        ));
    }
    Ok(())
}

async fn handle_branch_hints(Json(req): Json<BranchHintsRequest>) -> impl IntoResponse {
    if let Err(msg) = validate_hints(&req) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": msg })),
        )
            .into_response();
    }
    let cap = req.max_hints.unwrap_or(32).clamp(1, 256);
    let hints = solve_branch_hints(&req.predicates, cap);
    (
        StatusCode::OK,
        Json(serde_json::json!({ "count": hints.len(), "hints": hints })),
    )
        .into_response()
}

async fn handle_allocate_cores(Json(req): Json<AllocateCoresRequest>) -> impl IntoResponse {
    if let Err(msg) = validate_allocate(&req) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": msg })),
        )
            .into_response();
    }
    let allocations = allocate_cores(&req.targets, req.total_cores, req.min_cores_per_target);
    (StatusCode::OK, Json(allocations)).into_response()
}

pub fn solver_sched_router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/api/v1/branches/hints", post(handle_branch_hints))
        .route("/api/v1/scheduler/allocate", post(handle_allocate_cores))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn router_builds_without_panicking() {
        let _router = solver_sched_router();
    }

    #[test]
    fn payload_caps_accept_at_limit_and_reject_oversized() {
        let mut predicates = Vec::new();
        for i in 0..MAX_PREDICATES {
            predicates.push(BranchPredicate {
                branch_id: format!("b{i}"),
                offset: i,
                width_bytes: 4,
                op: arena_runner::branch_solver_hints::BranchOp::Eq,
                rhs_u64: i as u64,
                mask_u64: 0,
                magic_hex: None,
                little_endian: false,
            });
        }
        let at_limit = BranchHintsRequest {
            predicates: predicates.clone(),
            max_hints: None,
        };
        assert!(validate_hints(&at_limit).is_ok());
        assert!(validate_hints(&BranchHintsRequest {
            predicates: {
                let mut v = predicates;
                v.push(BranchPredicate {
                    branch_id: "extra".to_string(),
                    offset: 0,
                    width_bytes: 4,
                    op: arena_runner::branch_solver_hints::BranchOp::Eq,
                    rhs_u64: 0,
                    mask_u64: 0,
                    magic_hex: None,
                    little_endian: false,
                });
                v
            },
            max_hints: None,
        })
        .is_err());

        let target = TargetSchedInput {
            target_id: "t".to_string(),
            cov_velocity_per_min: 1.0,
            unique_crashes: 0,
            plateau_secs: 0,
            rss_mb: 1.0,
            rss_ceiling_mb: 4096.0,
        };
        let at_limit_alloc = AllocateCoresRequest {
            targets: vec![target.clone(); MAX_TARGETS],
            total_cores: MAX_TOTAL_CORES,
            min_cores_per_target: 1,
        };
        assert!(validate_allocate(&at_limit_alloc).is_ok());
        assert!(validate_allocate(&AllocateCoresRequest {
            targets: vec![target.clone(); MAX_TARGETS + 1],
            total_cores: 1,
            min_cores_per_target: 1,
        })
        .is_err());
        assert!(validate_allocate(&AllocateCoresRequest {
            targets: vec![target],
            total_cores: MAX_TOTAL_CORES + 1,
            min_cores_per_target: 1,
        })
        .is_err());
    }
}