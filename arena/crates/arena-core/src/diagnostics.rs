#![forbid(unsafe_code)]
//! Thread-safe structured diagnostics logger for Arena server and UI actions.
//!
//! This module provides [`DiagnosticsLog`], a bounded ring-buffer backed log that
//! records [`DiagnosticEvent`]s with optional JSONL persistence. All recorded
//! messages are passed through [`redact_secrets`] to avoid leaking credentials.

use std::collections::VecDeque;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

/// Severity level of a [`DiagnosticEvent`].
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticLevel {
    /// Informational message.
    Info,
    /// Recoverable or unexpected condition.
    Warn,
    /// Failure or unrecoverable condition.
    #[default]
    Error,
}

/// A single structured diagnostic entry.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiagnosticEvent {
    /// Monotonically increasing identifier.
    pub id: u64,
    /// Server-side timestamp in milliseconds since the Unix epoch.
    pub ts_ms: i64,
    /// Severity level.
    pub level: DiagnosticLevel,
    /// Component that produced the event.
    pub component: String,
    /// Action that was performed.
    pub action: String,
    /// Optional target identifier (e.g. session id, entity id).
    pub target_id: Option<String>,
    /// Optional HTTP status code associated with the action.
    pub http_status: Option<u16>,
    /// Human-readable message. Secrets are redacted before storage.
    pub message: String,
    /// Optional free-form detail. Clamped to 4096 UTF-8 bytes.
    pub detail: Option<String>,
}

/// Maximum number of UTF-8 bytes retained in a [`DiagnosticEvent::detail`] field.
const MAX_DETAIL_BYTES: usize = 4096;
/// Minimum ring buffer capacity.
const MIN_CAPACITY: usize = 16;
/// Default ring buffer capacity.
const DEFAULT_CAPACITY: usize = 500;
/// Maximum number of entries returned by [`DiagnosticsLog::list`].
const MAX_LIST_LIMIT: usize = 500;

/// Redact common secret patterns in `input`.
///
/// Handles:
/// * `Bearer <token>` (case-insensitive) -> `Bearer [REDACTED]`
/// * `Authorization: <value>` (case-insensitive) -> `Authorization: [REDACTED]`
/// * API keys of the form `sk-`, `sk-ant-`, `sk-proj-`, `sk-or-`, `gsk_`,
///   `ghp_`, `gho_`, `AIza`, `xai-`, `hf_` followed by >= 8 token characters
///   -> the prefix is preserved and the value replaced with `[REDACTED_KEY]`
/// * `api_key=`, `apikey=`, `token=` assignments and `x-api-key:` header values
///   -> `[REDACTED]`
///
/// This function never panics, even when given input with invalid UTF-8
/// boundaries or malformed sequences. Multi-byte characters are preserved
/// intact.
pub fn redact_secrets(input: &str) -> String {
    if input.is_empty() {
        return String::new();
    }

    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut i = 0;

    while i < len {
        // Match "Bearer <token>" (case-insensitive).
        if let Some(end) = matches_bearer(bytes, i) {
            out.push_str("Bearer [REDACTED]");
            i = end;
            continue;
        }

        // Match `Authorization: <value>` (case-insensitive).
        if let Some(end) = matches_header_value(bytes, i, b"authorization:") {
            out.push_str("Authorization: [REDACTED]");
            i = end;
            continue;
        }

        // Match API-key-like prefixes followed by >= 8 token characters.
        if let Some((prefix_len, keyword)) = matches_api_key_prefix(bytes, i) {
            let value_start = i + prefix_len;
            let value_end = find_api_key_value_end(bytes, value_start);
            if value_end - value_start >= 8 {
                out.push_str(keyword);
                out.push_str("[REDACTED_KEY]");
                i = value_end;
                continue;
            }
        }

        // Match `api_key=`, `apikey=`, `token=` assignments.
        if let Some((keyword, keyword_len)) = matches_assignment(bytes, i) {
            let value_start = i + keyword_len;
            let value_end = find_assignment_value_end(bytes, value_start);
            if value_end > value_start {
                out.push_str(keyword);
                out.push_str("[REDACTED]");
                i = value_end;
                continue;
            }
        }

        // Match `x-api-key:` header values.
        if let Some(end) = matches_header_value(bytes, i, b"x-api-key:") {
            out.push_str("x-api-key: [REDACTED]");
            i = end;
            continue;
        }

        // Fall through: copy the current character (always on a char boundary here).
        let n = ch_len(input, i);
        out.push_str(&input[i..i + n]);
        i += n;
    }

    out
}

/// Byte length of the character starting at `i` (`i` must be a char boundary < len).
fn ch_len(input: &str, i: usize) -> usize {
    match input[i..].chars().next() {
        Some(c) => c.len_utf8(),
        None => 1,
    }
}

/// Case-insensitive ASCII comparison of `bytes[start..]` against `pat`.
fn matches_ci_prefix(bytes: &[u8], start: usize, pat: &[u8]) -> bool {
    bytes.len() >= start + pat.len() && bytes[start..start + pat.len()].eq_ignore_ascii_case(pat)
}

/// Returns the end index of a `Bearer <token>` match beginning at `start`.
/// Only matches when at least one non-separator token byte follows the whitespace.
fn matches_bearer(bytes: &[u8], start: usize) -> Option<usize> {
    if !matches_ci_prefix(bytes, start, b"bearer") {
        return None;
    }
    let sep = start + 6;
    if sep >= bytes.len() || !(bytes[sep] == b' ' || bytes[sep] == b'\t') {
        return None;
    }
    let value_start = skip_whitespace(bytes, sep);
    let mut j = value_start;
    while j < bytes.len() && !is_bearer_token_separator(bytes[j]) {
        j += 1;
    }
    if j > value_start {
        Some(j)
    } else {
        None
    }
}

fn skip_whitespace(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t') {
        i += 1;
    }
    i
}

fn is_bearer_token_separator(byte: u8) -> bool {
    matches!(
        byte,
        b' ' | b'\t' | b'\n' | b'\r' | b',' | b';' | b'"' | b'\''
    )
}

/// Returns the end index of a header value (`<keyword> <value>`) beginning at
/// `start`, when the value contains at least one non-space character.
fn matches_header_value(bytes: &[u8], start: usize, keyword: &[u8]) -> Option<usize> {
    if !matches_ci_prefix(bytes, start, keyword) {
        return None;
    }
    let value_start = skip_whitespace(bytes, start + keyword.len());
    if value_start >= bytes.len() {
        return None;
    }
    let mut j = value_start;
    while j < bytes.len() && !matches!(bytes[j], b'\n' | b',' | b';') {
        j += 1;
    }
    if j > value_start {
        Some(j)
    } else {
        None
    }
}

/// Returns `Some((prefix_len, keyword))` when an API-key prefix begins at `start`.
fn matches_api_key_prefix(bytes: &[u8], start: usize) -> Option<(usize, &str)> {
    const PREFIXES: &[(&[u8], &str)] = &[
        (b"sk-ant-", "sk-ant-"),
        (b"sk-proj-", "sk-proj-"),
        (b"sk-or-", "sk-or-"),
        (b"sk-", "sk-"),
        (b"gsk_", "gsk_"),
        (b"ghp_", "ghp_"),
        (b"gho_", "gho_"),
        (b"AIza", "AIza"),
        (b"xai-", "xai-"),
        (b"hf_", "hf_"),
    ];
    for &(prefix, keyword) in PREFIXES {
        if matches_ci_prefix_exact(bytes, start, prefix) {
            return Some((prefix.len(), keyword));
        }
    }
    None
}

/// Case-sensitive exact match of `pat` at `start`.
fn matches_ci_prefix_exact(bytes: &[u8], start: usize, pat: &[u8]) -> bool {
    bytes.len() >= start + pat.len() && &bytes[start..start + pat.len()] == pat
}

fn find_api_key_value_end(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && !is_api_key_value_separator(bytes[i]) {
        i += 1;
    }
    i
}

fn is_api_key_value_separator(byte: u8) -> bool {
    matches!(
        byte,
        b' ' | b'\t'
            | b'\n'
            | b'\r'
            | b','
            | b';'
            | b'"'
            | b'\''
            | b'<'
            | b'>'
            | b'('
            | b')'
    )
}

/// Returns `Some((keyword, keyword_len))` when an `api_key=`, `apikey=`, or
/// `token=` assignment begins at `start`.
fn matches_assignment(bytes: &[u8], start: usize) -> Option<(&str, usize)> {
    const ASSIGNMENTS: &[(&[u8], &str)] = &[
        (b"api_key=", "api_key="),
        (b"apikey=", "apikey="),
        (b"token=", "token="),
    ];
    for &(keyword, name) in ASSIGNMENTS {
        if matches_ci_prefix_exact(bytes, start, keyword) {
            return Some((name, keyword.len()));
        }
    }
    None
}

fn find_assignment_value_end(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len()
        && bytes[i] != b' '
        && bytes[i] != b'\t'
        && bytes[i] != b'\n'
        && bytes[i] != b','
        && bytes[i] != b';'
    {
        i += 1;
    }
    i
}

/// Clamp `s` to at most [`MAX_DETAIL_BYTES`] UTF-8 bytes, preserving character
/// boundaries so the result is always valid UTF-8.
fn truncate_detail(s: &str) -> String {
    let mut result = String::with_capacity(s.len().min(MAX_DETAIL_BYTES));
    let mut byte_len = 0usize;
    for c in s.chars() {
        let len = c.len_utf8();
        if byte_len + len > MAX_DETAIL_BYTES {
            break;
        }
        result.push(c);
        byte_len += len;
    }
    result
}

fn unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Append one event as a JSON line to `path`.
fn append_jsonl(path: &Path, event: &DiagnosticEvent) -> std::io::Result<()> {
    let line = serde_json::to_string(event).map_err(std::io::Error::other)?;
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?;
    writeln!(file, "{line}")
}

#[derive(Default)]
struct DiagnosticsInner {
    events: VecDeque<DiagnosticEvent>,
    next_id: u64,
    capacity: usize,
}

/// Thread-safe, bounded diagnostics log.
pub struct DiagnosticsLog {
    inner: Mutex<DiagnosticsInner>,
    jsonl_path: Option<PathBuf>,
}

impl DiagnosticsLog {
    /// Create a new log with the given ring buffer capacity.
    ///
    /// The capacity is clamped to at least [`MIN_CAPACITY`].
    pub fn new(capacity: usize, jsonl_path: Option<PathBuf>) -> Self {
        let capacity = capacity.max(MIN_CAPACITY);
        Self {
            inner: Mutex::new(DiagnosticsInner {
                events: VecDeque::with_capacity(capacity),
                next_id: 0,
                capacity,
            }),
            jsonl_path,
        }
    }

    /// Create a new log with the default capacity ([`DEFAULT_CAPACITY`]).
    pub fn with_default_capacity(jsonl_path: Option<PathBuf>) -> Self {
        Self::new(DEFAULT_CAPACITY, jsonl_path)
    }

    /// Path to the JSONL persistence file, if configured.
    pub fn jsonl_path(&self) -> Option<&Path> {
        self.jsonl_path.as_deref()
    }

    /// Record a diagnostic event, redacting secrets and persisting to disk.
    #[allow(clippy::too_many_arguments)]
    pub fn record(
        &self,
        level: DiagnosticLevel,
        component: impl Into<String>,
        action: impl Into<String>,
        target_id: Option<String>,
        http_status: Option<u16>,
        message: impl Into<String>,
        detail: Option<String>,
    ) -> DiagnosticEvent {
        let component = component.into();
        let action = action.into();
        let message = redact_secrets(&message.into());
        let detail = detail.as_deref().map(|d| truncate_detail(&redact_secrets(d)));

        let event = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let id = guard.next_id;
            guard.next_id = guard.next_id.wrapping_add(1);

            let event = DiagnosticEvent {
                id,
                ts_ms: unix_ms(),
                level,
                component,
                action,
                target_id,
                http_status,
                message,
                detail,
            };

            if guard.events.len() >= guard.capacity {
                guard.events.pop_front();
            }
            guard.events.push_back(event.clone());
            event
        };

        if let Some(path) = &self.jsonl_path {
            // Persistence is best-effort; failures must not break the caller.
            let _ = append_jsonl(path, &event);
        }

        event
    }

    /// Return up to `limit` most recent events (capped at [`MAX_LIST_LIMIT`]),
    /// in chronological order.
    pub fn list(&self, limit: usize) -> Vec<DiagnosticEvent> {
        let limit = limit.min(MAX_LIST_LIMIT);
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let skip = guard.events.len().saturating_sub(limit);
        guard.events.iter().skip(skip).cloned().collect()
    }
}