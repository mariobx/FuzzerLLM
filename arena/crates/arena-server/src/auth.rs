#![forbid(unsafe_code)]

use std::net::IpAddr;
use std::sync::Arc;

use axum::body::Body;
use axum::extract::State;
use axum::http::{Request, Response, StatusCode};
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::Digest;
use sha2::Sha256;
use subtle::ConstantTimeEq;

use crate::state::AppState;

/// Returns `true` when `host` refers to a loopback address.
///
/// Handles `localhost`, `127.0.0.1`, `::1`, `[::1]`, `[::1]:8787`,
/// `localhost:8787`, and `127.0.0.1:8787`.
pub fn is_loopback_host(host: &str) -> bool {
    let trimmed = host.trim();
    if trimmed.is_empty() {
        return false;
    }

    // Fast path: exact loopback literals.
    if trimmed.eq_ignore_ascii_case("localhost")
        || trimmed == "::1"
        || trimmed == "[::1]"
        || trimmed
            .parse::<IpAddr>()
            .map(|ip| ip.is_loopback())
            .unwrap_or(false)
    {
        return true;
    }

    // Strip `[...]` around an IPv6 host before a port, e.g. `[::1]:8787`.
    let normalized = if let Some(stripped) = trimmed.strip_prefix('[') {
        if let Some(end) = stripped.find(']') {
            stripped[..end].to_string()
        } else {
            trimmed.to_string()
        }
    } else if let Some(pos) = trimmed.rfind(':') {
        // Only strip `:port` when there is a single `:` or `]` before `:`,
        // NOT bare IPv6 `::1`.
        let before = &trimmed[..pos];
        if before.contains(':') && !before.starts_with('[') {
            // Bare IPv6 like `::1` — leave as-is.
            trimmed.to_string()
        } else {
            before.to_string()
        }
    } else {
        trimmed.to_string()
    };

    normalized.eq_ignore_ascii_case("localhost")
        || normalized
            .parse::<IpAddr>()
            .map(|ip| ip.is_loopback())
            .unwrap_or(false)
}

/// Generates a 64-character lowercase hex token from 32 random bytes.
pub fn generate_auth_token() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

/// Constant-time comparison of two token strings.
/// Returns `false` if either is empty or their lengths differ.
pub fn constant_time_token_eq(expected: &str, provided: &str) -> bool {
    if expected.is_empty() || provided.is_empty() {
        return false;
    }
    let expected_digest = Sha256::digest(expected.as_bytes());
    let provided_digest = Sha256::digest(provided.as_bytes());
    expected_digest.ct_eq(&provided_digest).into()
}

/// Extracts an auth token from a request via `Authorization: Bearer`,
/// `?token=` query param, or `Sec-WebSocket-Protocol: arena-auth.<tok>`.
pub fn extract_request_token(req: &Request<Body>) -> Option<String> {
    // 1. Authorization: Bearer <tok>
    if let Some(auth) = req.headers().get("authorization") {
        if let Ok(val) = auth.to_str() {
            if let Some(tok) = val.strip_prefix("Bearer ") {
                let tok = tok.trim();
                if !tok.is_empty() {
                    return Some(tok.to_string());
                }
            }
        }
    }

    // 2. ?token=<tok> query param
    if let Some(query) = req.uri().query() {
        for pair in query.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                if k == "token" && !v.is_empty() {
                    return Some(v.to_string());
                }
            }
        }
    }

    // 3. Sec-WebSocket-Protocol: arena-auth.<tok>
    if let Some(proto) = req.headers().get("sec-websocket-protocol") {
        if let Ok(val) = proto.to_str() {
            for p in val.split(',') {
                let p = p.trim();
                if let Some(tok) = p.strip_prefix("arena-auth.") {
                    if !tok.is_empty() {
                        return Some(tok.to_string());
                    }
                }
            }
        }
    }

    None
}

/// Middleware that enforces auth on `/api/*` and `/ws*` routes.
/// Passes through `/api/v1/health` and non-API, non-WS static assets.
pub async fn require_auth_middleware(
    State(state): State<Arc<AppState>>,
    req: Request<Body>,
    next: axum::middleware::Next,
) -> Response<Body> {
    if !state.auth.required {
        return next.run(req).await;
    }

    let path = req.uri().path();

    // Allow health check and static SPA assets without auth.
    if path == "/api/v1/health"
        || (!path.starts_with("/api/") && !path.starts_with("/ws"))
    {
        return next.run(req).await;
    }

    // Validate token for /api/* and /ws* routes.
    let expected = match &state.auth.token {
        Some(t) => t,
        None => {
            let body = serde_json::json!({
                "error": "unauthorized",
                "auth_required": true
            })
            .to_string();
            return Response::builder()
                .status(StatusCode::UNAUTHORIZED)
                .header("content-type", "application/json")
                .body(Body::from(body))
                .unwrap_or_else(|_| {
                    Response::new(Body::from(
                        r#"{"error":"unauthorized","auth_required":true}"#,
                    ))
                });
        }
    };

    match extract_request_token(&req) {
        Some(tok) if constant_time_token_eq(expected, &tok) => next.run(req).await,
        _ => {
            let body = serde_json::json!({
                "error": "unauthorized",
                "auth_required": true
            })
            .to_string();
            Response::builder()
                .status(StatusCode::UNAUTHORIZED)
                .header("content-type", "application/json")
                .body(Body::from(body))
                .unwrap_or_else(|_| {
                    Response::new(Body::from(
                        r#"{"error":"unauthorized","auth_required":true}"#,
                    ))
                })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::Request;

    #[test]
    fn test_is_loopback_host() {
        assert!(is_loopback_host("127.0.0.1"));
        assert!(is_loopback_host("::1"));
        assert!(is_loopback_host("[::1]:8787"));
        assert!(is_loopback_host("localhost"));
        assert!(!is_loopback_host("0.0.0.0"));
        assert!(!is_loopback_host("192.168.1.1"));
    }

    #[test]
    fn test_generate_auth_token() {
        let tok = generate_auth_token();
        assert_eq!(tok.len(), 64);
        for c in tok.chars() {
            assert!(c.is_ascii_hexdigit() && !c.is_ascii_uppercase());
        }
    }

    #[test]
    fn test_constant_time_token_eq() {
        assert!(constant_time_token_eq("abc123", "abc123"));
        assert!(!constant_time_token_eq("abc123", "abc124"));
        assert!(!constant_time_token_eq("abc", "abcdef"));
        assert!(!constant_time_token_eq("", "abc"));
        assert!(!constant_time_token_eq("abc", ""));
    }

    #[test]
    fn test_extract_request_token_bearer() {
        let req = Request::builder()
            .header("authorization", "Bearer mytoken123")
            .body(Body::empty())
            .unwrap();
        assert_eq!(extract_request_token(&req).as_deref(), Some("mytoken123"));
    }

    #[test]
    fn test_extract_request_token_query() {
        let req = Request::builder()
            .uri("/api/v1/data?token=querytok456")
            .body(Body::empty())
            .unwrap();
        assert_eq!(extract_request_token(&req).as_deref(), Some("querytok456"));
    }

    #[test]
    fn test_extract_request_token_no_token() {
        let req = Request::builder()
            .uri("/api/v1/data")
            .body(Body::empty())
            .unwrap();
        assert_eq!(extract_request_token(&req), None);
    }
}
