#![forbid(unsafe_code)]

use std::sync::Arc;
use std::time::Duration;

use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        State,
    },
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use futures_util::{SinkExt, StreamExt};
use tokio::sync::broadcast::error::RecvError;

use arena_core::protocol::{CampaignState, WsServerMsg};

use crate::state::{AppState, ServerMode};

/// Upgrade handler for WebSocket connections.
pub async fn ws_handler(
    ws: WebSocketUpgrade,
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    // Validate Origin header to prevent Cross-Site WebSocket Hijacking (CSWSH).
    if let Some(origin) = headers.get(header::ORIGIN) {
        let origin = match origin.to_str() {
            Ok(s) => s,
            Err(_) => {
                return (StatusCode::FORBIDDEN, "invalid Origin header").into_response();
            }
        };

        let allowed = origin.starts_with("http://127.0.0.1")
            || origin.starts_with("http://localhost")
            || origin.starts_with("https://127.0.0.1")
            || origin.starts_with("https://localhost")
            || origin.starts_with("http://[::1]");

        if !allowed {
            // Also allow if Origin matches the request's Host header.
            let host_ok = headers
                .get(header::HOST)
                .and_then(|h| h.to_str().ok())
                .map(|host| {
                    // Compare the host portion of the origin (scheme://host[:port])
                    let origin_host = origin
                        .strip_prefix("http://")
                        .or_else(|| origin.strip_prefix("https://"))
                        .unwrap_or(origin);
                    // Strip port if present
                    let origin_host_no_port = origin_host.split(':').next().unwrap_or(origin_host);
                    let host_no_port = host.split(':').next().unwrap_or(host);
                    origin_host_no_port == host_no_port
                })
                .unwrap_or(false);

            if !host_ok {
                return (StatusCode::FORBIDDEN, "forbidden origin").into_response();
            }
        }
    }

    // Echo back the negotiated Sec-WebSocket-Protocol if provided.
    let protocol = headers
        .get(header::SEC_WEBSOCKET_PROTOCOL)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(',').next())
        .map(|p| p.trim().to_string());

    let mut resp: Response = ws
        .on_upgrade(move |socket| handle_socket(socket, state))
        .into_response();

    if let Some(proto) = &protocol {
        if let Ok(val) = proto.parse() {
            resp.headers_mut().insert(header::SEC_WEBSOCKET_PROTOCOL, val);
        }
    }

    resp
}

/// Per-connection WebSocket task.
async fn handle_socket(socket: WebSocket, state: Arc<AppState>) {
    let (mut ws_tx, mut ws_rx) = socket.split();
    let mut sub = state.ws_tx.subscribe();

    let mut replay_points_sent = false;
    if state.is_replay() {
        let cid = state.campaign_id.read().await.clone();
        if let Some(cid) = cid {
            let replay_opt = {
                let store = state.store.lock().await;
                store.load_replay(&cid, Some(60)).ok()
            };
            if let Some(replay) = replay_opt {
                for pt in &replay.snapshots {
                    let msg = WsServerMsg::TelemetryBatch {
                        ts_ms: pt.ts_ms,
                        campaign_state: CampaignState::Replaying,
                        elapsed_secs: pt.elapsed_secs,
                        duration_limit_secs: replay.header.duration_limit_secs,
                        aggregate: pt.aggregate.clone(),
                        workers: pt.workers.clone(),
                    };
                    if let Ok(text) = serde_json::to_string(&msg) {
                        let _ = ws_tx.send(Message::Text(text.into())).await;
                        replay_points_sent = true;
                    }
                }
            }
        }
    }

    // Send an initial snapshot immediately.
    if !replay_points_sent {
        // Fetch pool state FIRST, before locking the aggregator.
        let (camp_state, elapsed, limit) = match &state.pool {
            Some(p) => (
                p.current_state().await,
                p.elapsed_secs().await,
                p.duration_limit_secs().await,
            ),
            None => (
                if state.is_replay() {
                    CampaignState::Replaying
                } else {
                    CampaignState::Idle
                },
                0,
                0,
            ),
        };

        let now = chrono::Utc::now().timestamp_millis();

        // Lock aggregator in a tight inner block, compute snapshot, drop guard.
        let (agg_telem, workers) = {
            let mut agg = state.aggregator.lock().await;
            agg.snapshot(now, elapsed, limit, camp_state)
        };

        // Serialize and send AFTER the MutexGuard is dropped.
        let msg = WsServerMsg::TelemetryBatch {
            ts_ms: now,
            campaign_state: camp_state,
            elapsed_secs: elapsed,
            duration_limit_secs: limit,
            aggregate: agg_telem,
            workers,
        };
        if let Ok(text) = serde_json::to_string(&msg) {
            let _ = ws_tx.send(Message::Text(text.into())).await;
        }
    }

    loop {
        tokio::select! {
            incoming = ws_rx.next() => {
                match incoming {
                    Some(Ok(Message::Ping(payload))) => {
                        let _ = ws_tx.send(Message::Pong(payload)).await;
                    }
                    Some(Ok(Message::Close(_))) | None => break,
                    _ => {}
                }
            }
            batch = sub.recv() => {
                match batch {
                    Ok(msg) => {
                        if let Ok(text) = serde_json::to_string(&msg) {
                            let _ = ws_tx.send(Message::Text(text.into())).await;
                        }
                    }
                    Err(RecvError::Lagged(_)) => {}
                    Err(RecvError::Closed) => break,
                }
            }
        }
    }
}

/// Spawn the 5 Hz telemetry broadcast loop.
pub fn spawn_telemetry_loop(state: Arc<AppState>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_millis(200));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut tick_count: u64 = 0;
        let mut last_persisted_state: Option<CampaignState> = None;

        loop {
            ticker.tick().await;
            if state.is_replay() { continue; }
            tick_count += 1;
            let now_ms = chrono::Utc::now().timestamp_millis();

            // Fetch pool state FIRST, before locking the aggregator.
            let (camp_state, elapsed_secs, duration_limit_secs) = match &state.pool {
                Some(pool) => (
                    pool.current_state().await,
                    pool.elapsed_secs().await,
                    pool.duration_limit_secs().await,
                ),
                None => (
                    if state.is_replay() {
                        CampaignState::Replaying
                    } else {
                        CampaignState::Idle
                    },
                    0,
                    0,
                ),
            };

            // Lock aggregator in a tight inner block, compute snapshot, drop guard.
            let (agg_telem, workers) = {
                let mut agg = state.aggregator.lock().await;
                agg.snapshot(now_ms, elapsed_secs, duration_limit_secs, camp_state)
            };

            let msg = WsServerMsg::TelemetryBatch {
                ts_ms: now_ms,
                campaign_state: camp_state,
                elapsed_secs,
                duration_limit_secs,
                aggregate: agg_telem.clone(),
                workers: workers.clone(),
            };
            state.broadcast(msg);

            let lines = state.drain_logs(200).await;
            if !lines.is_empty() {
                state.broadcast(WsServerMsg::LogBatch { lines });
            }

            // 1s interval snapshotting (every 5 ticks)
            if tick_count.is_multiple_of(5)
                && state.mode == ServerMode::Live
                && camp_state == CampaignState::Running
            {
                if let Some(cid) = state.campaign_id().await {
                    let _ = state
                        .store
                        .lock()
                        .await
                        .append_snapshot(&cid, now_ms, elapsed_secs, &agg_telem, &workers);
                }
            }

            // 10s interval or state-change persistence for campaign status
            let state_changed = last_persisted_state != Some(camp_state);
            if (tick_count.is_multiple_of(50) || state_changed)
                && state.mode == ServerMode::Live
            {
                if let Some(cid) = state.campaign_id().await {
                    let completion_ts = if matches!(camp_state, CampaignState::Completed) {
                        Some(now_ms)
                    } else {
                        None
                    };
                    let _ = state
                        .store
                        .lock()
                        .await
                        .update_campaign_state(&cid, camp_state, completion_ts);
                    last_persisted_state = Some(camp_state);
                }
            }
        }
    })
}