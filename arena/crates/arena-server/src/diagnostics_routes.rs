#![forbid(unsafe_code)]

use std::sync::Arc;

use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;

use arena_core::diagnostics::DiagnosticLevel;

use crate::state::AppState;

#[derive(Debug, Deserialize)]
pub struct DiagnosticsQuery {
    #[serde(default)]
    pub level: Option<String>,
    pub component: Option<String>,
    pub limit: Option<usize>,
}

#[derive(Debug, Deserialize)]
pub struct ClientErrorPayload {
    pub component: Option<String>,
    pub action: Option<String>,
    pub target_id: Option<String>,
    pub http_status: Option<u16>,
    pub message: String,
    pub detail: Option<String>,
    #[serde(default)]
    pub level: Option<String>,
}

impl ClientErrorPayload {
    fn component(&self) -> &str {
        self.component.as_deref().unwrap_or("client_ui")
    }

    fn action(&self) -> &str {
        self.action.as_deref().unwrap_or("ui_error")
    }

    fn level(&self) -> DiagnosticLevel {
        match self.level.as_deref() {
            Some("info") => DiagnosticLevel::Info,
            Some("warn") => DiagnosticLevel::Warn,
            _ => DiagnosticLevel::Error,
        }
    }
}

pub fn diagnostics_router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/api/v1/diagnostics/events", get(list_diagnostics_events))
        .route("/api/v1/diagnostics/client-error", post(record_client_error))
}

async fn list_diagnostics_events(
    State(state): State<Arc<AppState>>,
    Query(query): Query<DiagnosticsQuery>,
) -> Response {
    let parsed_level = match query.level.as_deref().map(|s| s.to_lowercase()).as_deref() {
        Some("info") => Some(DiagnosticLevel::Info),
        Some("warn") => Some(DiagnosticLevel::Warn),
        Some("error") => Some(DiagnosticLevel::Error),
        _ => None,
    };

    let mut events = state.diagnostics.list(500);
    events.reverse();

    if let Some(lvl) = parsed_level {
        events.retain(|e| e.level == lvl);
    }

    if let Some(comp) = query.component.as_deref() {
        let trimmed = comp.trim();
        if !trimmed.is_empty() {
            events.retain(|e| e.component.eq_ignore_ascii_case(trimmed));
        }
    }

    let limit = query.limit.unwrap_or(100).clamp(1, 500);
    events.truncate(limit);

    let jsonl_path = state
        .diagnostics
        .jsonl_path()
        .map(|p| p.to_string_lossy().to_string());

    Json(json!({
        "events": events,
        "count": events.len(),
        "jsonl_path": jsonl_path,
    }))
    .into_response()
}

async fn record_client_error(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<ClientErrorPayload>,
) -> Response {
    if state.is_replay() {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "read-only in replay mode" })),
        )
            .into_response();
    }

    if payload.message.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "message must not be empty" })),
        )
            .into_response();
    }

    let level = payload.level();
    let component = payload.component().to_string();
    let action = payload.action().to_string();

    let event = state.diagnostics.record(
        level,
        component,
        action,
        payload.target_id,
        payload.http_status,
        payload.message,
        payload.detail,
    );

    Json(json!({
        "ok": true,
        "event": event,
    }))
    .into_response()
}