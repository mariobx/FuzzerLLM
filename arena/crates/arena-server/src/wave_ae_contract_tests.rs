#![forbid(unsafe_code)]

use arena_core::{CampaignStore, TelemetryAggregator};
use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::{broadcast, Mutex, RwLock};
use tower::ServiceExt;

use crate::hub_agents::AgentHub;
use crate::routes::build_router;
use crate::state::{AppState, AuthConfig, ServerMode};

fn test_state(mode: ServerMode) -> AppState {
    AppState {
        mode,
        auth: AuthConfig::new(false, None),
        manifest: None,
        campaign_id: Arc::new(RwLock::new(None)),
        db_path: PathBuf::from("/tmp/arena-test"),
        store: Arc::new(Mutex::new(CampaignStore::open_in_memory().unwrap())),
        aggregator: Arc::new(Mutex::new(TelemetryAggregator::with_defaults())),
        pool: None,
        bridge: Arc::new(arena_runner::PythonBridge::new(
            arena_runner::PythonBridgeConfig::default(),
        )),
        ws_tx: broadcast::channel(16).0,
        log_buf: Arc::new(Mutex::new(Vec::new())),
        coverage_cache: Arc::new(RwLock::new(HashMap::new())),
        fleet_hosts: Arc::new(RwLock::new(HashMap::new())),
        max_workers: 4,
        mem_limit_mb: 1024,
        agent_hub: Arc::new(Mutex::new(AgentHub::new())),
        started_at: std::time::Instant::now(),
        ensemble_shutdown_tx: Arc::new(tokio::sync::Mutex::new(None)),
        provider_store: Arc::new(arena_core::ProviderStore::new(
            std::env::temp_dir().join("fuzzerllm-test-providers"),
        )),
        diagnostics: Arc::new(arena_core::DiagnosticsLog::with_default_capacity(None)),
        models_cache: Arc::new(RwLock::new(HashMap::new())),
        build_pool: Arc::new(arena_runner::BuildPool::new(4)),
        exec_enabled: mode == ServerMode::Live,
        studio_state: Arc::new(RwLock::new(arena_core::StudioStateSnapshot {
            exec_enabled: mode == ServerMode::Live,
            ..Default::default()
        })),
        studio_active_job: Arc::new(Mutex::new(None)),
    }
}

#[tokio::test]
async fn replay_mode_blocks_mutating_campaign_start() {
    let status = post_json("/api/v1/campaign/start", serde_json::json!({})).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn all_wave_s_to_ad_analytics_routes_return_200_in_replay_mode() {
    let routes: &[(&str, serde_json::Value)] = &[
        (
            "/api/v1/telemetry/profile",
            serde_json::json!({ "samples": [] }),
        ),
        (
            "/api/v1/crashes/header-ddmin",
            serde_json::json!({ "input_hex": "41424344" }),
        ),
        (
            "/api/v1/seq-mutator/mutate",
            serde_json::json!({ "input": [], "seed": 0 }),
        ),
        (
            "/api/v1/entropic/score",
            serde_json::json!({ "corpus": [] }),
        ),
        (
            "/api/v1/crashes/exploit-triage",
            serde_json::json!({ "crashes": [] }),
        ),
        (
            "/api/v1/corpus/rare-branch-mask",
            serde_json::json!({ "corpus": [] }),
        ),
        (
            "/api/v1/campaigns/ci-gate",
            serde_json::json!({
                "metrics": {
                    "critical_crashes": 0,
                    "high_crashes": 0,
                    "line_coverage_pct": 80.0,
                    "stability_pct": 95.0,
                    "plateau_secs": 100,
                    "cov_regression_pct": 0.0
                }
            }),
        ),
        (
            "/api/v1/campaigns/roi",
            serde_json::json!({
                "cores_used": 4,
                "elapsed_secs": 600,
                "total_execs": 50000,
                "cov_edges": 250,
                "unique_crashes": 2
            }),
        ),
        (
            "/api/v1/coverage/novelty",
            serde_json::json!({ "lanes": [] }),
        ),
        (
            "/api/v1/corpus/cmin",
            serde_json::json!({ "seeds": [] }),
        ),
        (
            "/api/v1/compcov/score",
            serde_json::json!({
                "observations": [{
                    "site_id": 1,
                    "kind": "magic",
                    "seed_id": "s0",
                    "matched_bytes": [137, 80, 78, 0],
                    "target_bytes": [137, 80, 78, 71],
                    "base_priority": 1.0
                }]
            }),
        ),
        (
            "/api/v1/corpus/prune-plan",
            serde_json::json!({
                "seeds": [{
                    "seed_id": "s0",
                    "size_bytes": 16,
                    "exec_us": 100,
                    "age_secs": 10,
                    "edges": [1, 2]
                }],
                "stale_after_secs": 3600
            }),
        ),
        (
            "/api/v1/targets/reprioritize",
            serde_json::json!({
                "targets": [{
                    "target_id": "t0",
                    "static_priority": 80.0,
                    "cov_velocity_per_min": 12.0,
                    "unique_crashes": 1,
                    "open_blockers": 2,
                    "total_execs": 1000,
                    "plateau_secs": 0
                }]
            }),
        ),
    ];

    for (uri, body) in routes {
        let status = post_json(uri, body.clone()).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "expected 200 OK from {} in replay mode, got {}",
            uri,
            status
        );
    }
}

async fn post_json(uri: &str, body: serde_json::Value) -> StatusCode {
    let app = build_router(Arc::new(test_state(ServerMode::Replay)));
    let req = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .expect("failed to build request");
    let resp = app.oneshot(req).await.expect("oneshot failed");
    resp.status()
}