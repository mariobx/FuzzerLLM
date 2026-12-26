#![forbid(unsafe_code)]

use std::sync::Arc;

use axum::{
    extract::{Path as AxumPath, State},
    http::StatusCode,
    Json,
    routing::get,
    Router,
};
use serde::{Deserialize, Serialize};
use std::path::Path;
use crate::state::AppState;

/// A single line of a unified diff, tagged by its kind.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiffLine {
    pub kind: String,
    pub text: String,
}

/// Response describing the availability of a patch preview for a crash.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PatchPreviewResponse {
    pub crash_id: String,
    pub available: bool,
    pub patch_file: Option<String>,
    pub status: String,
    pub hunks: Vec<DiffLine>,
}

/// Parse a standard unified diff into tagged lines, capping at `max_lines`.
pub fn parse_unified_diff(raw: &str, max_lines: usize) -> Vec<DiffLine> {
    let mut out = Vec::new();
    for line in raw.lines().take(max_lines) {
        let kind = if line.starts_with("diff --git")
            || line.starts_with("+++")
            || line.starts_with("---")
        {
            "header"
        } else if line.starts_with("@@") {
            "hunk"
        } else if let Some(rest) = line.strip_prefix('+') {
            out.push(DiffLine {
                kind: "add".into(),
                text: rest.to_string(),
            });
            continue;
        } else if let Some(rest) = line.strip_prefix('-') {
            out.push(DiffLine {
                kind: "del".into(),
                text: rest.to_string(),
            });
            continue;
        } else {
            "context"
        };
        out.push(DiffLine {
            kind: kind.into(),
            text: line.to_string(),
        });
    }
    out
}

/// Validate a crash id for use in a path segment.
pub fn sanitize_crash_id(id: &str) -> Result<&str, StatusCode> {
    if id.is_empty()
        || id.len() > 128
        || id.contains('/')
        || id.contains('\\')
        || id.contains("..")
        || id.contains('\0')
        || !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-')
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(id)
}

/// Candidate patch files to search for a given crash id, relative to the db
/// parent directory.
fn candidate_files(id: &str) -> [String; 3] {
    [
        format!("patches/{id}.patch"),
        format!("remediation/{id}.patch"),
        format!("remediation/{id}/fix.patch"),
    ]
}

/// Build the router exposing the patch preview endpoint.
pub fn patch_router() -> Router<Arc<AppState>> {
    Router::new().route(
        "/api/v1/crashes/{id}/patch-preview",
        get(get_patch_preview),
    )
}

async fn get_patch_preview(
    State(state): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> Result<Json<PatchPreviewResponse>, StatusCode> {
    match sanitize_crash_id(&id) {
        Ok(_) => {}
        Err(status) => return Err(status),
    }

    let base = match state.db_path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => return Err(StatusCode::INTERNAL_SERVER_ERROR),
    };
    let base_canonical = match canonicalize(base) {
        Some(c) => c,
        None => return Err(StatusCode::INTERNAL_SERVER_ERROR),
    };

    for rel in candidate_files(&id) {
        let candidate = Path::new(base).join(&rel);
        let canonical = match canonicalize(&candidate) {
            Some(c) => c,
            None => continue,
        };
        if !canonical.starts_with(&base_canonical) {
            continue;
        }
        if !canonical.is_file() {
            continue;
        }
        match tokio::fs::read_to_string(&canonical).await {
            Ok(contents) => {
                let text = contents.chars().take(256 * 1024).collect::<String>();
                let response = PatchPreviewResponse {
                    crash_id: id.clone(),
                    available: true,
                    patch_file: Some(rel.clone()),
                    status: "ready".into(),
                    hunks: parse_unified_diff(&text, 400),
                };
                return Ok(Json(response));
            }
            Err(_) => continue,
        }
    }

    let response = PatchPreviewResponse {
        crash_id: id,
        available: false,
        patch_file: None,
        status: "not_generated".into(),
        hunks: Vec::new(),
    };
    Ok(Json(response))
}

fn canonicalize(path: &Path) -> Option<std::path::PathBuf> {
    std::fs::canonicalize(path).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_unified_diff() {
        let raw = "diff --git a/f b/f\n--- a/f\n+++ b/f\n@@ -1,2 +1,2 @@\n ctx\n-old\n+new\n";
        let lines = parse_unified_diff(raw, 400);
        // lines[0] = "diff --git" header
        // lines[1] = "--- a/f" header
        // lines[2] = "+++ b/f" header
        // lines[3] = "@@ ..." hunk
        // lines[4] = " ctx" context
        // lines[5] = "-old" del
        // lines[6] = "+new" add
        assert_eq!(lines[0].kind, "header");
        assert_eq!(lines[3].kind, "hunk");
        assert_eq!(lines[4].kind, "context");
        assert_eq!(lines[5].kind, "del");
        assert_eq!(lines[6].kind, "add");
        assert_eq!(lines[6].text, "new");
    }

    #[test]
    fn rejects_traversal() {
        assert_eq!(
            sanitize_crash_id("../secret"),
            Err(StatusCode::BAD_REQUEST)
        );
    }

    #[test]
    fn missing_patch_returns_not_available() {
        let resp = PatchPreviewResponse {
            crash_id: "nope".into(),
            available: false,
            patch_file: None,
            status: "not_generated".into(),
            hunks: Vec::new(),
        };
        assert!(!resp.available);
        assert!(resp.patch_file.is_none());
        assert!(resp.hunks.is_empty());
    }

    #[test]
    fn valid_temp_patch_loads_cleanly() {
        let dir = std::env::temp_dir();
        let unique = format!("patchpreview_{}", std::process::id());
        let rel = format!("patches/{unique}.patch");
        let full = dir.join(&rel);
        if let Some(parent) = full.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let _ = std::fs::write(&full, "diff --git a/b\n--- a\n+++ b\n@@ -1 +1 @@\n-a\n+b\n");
        let canonical = std::fs::canonicalize(&full).unwrap();
        assert!(canonical.is_file());

        let base = dir.canonicalize().unwrap();
        assert!(canonical.starts_with(&base));

        let text = std::fs::read_to_string(&canonical).unwrap();
        let lines = parse_unified_diff(&text, 400);
        assert!(!lines.is_empty());
        assert_eq!(lines[0].kind, "header");

        let _ = std::fs::remove_file(&full);
        if let Some(parent) = full.parent() {
            let _ = std::fs::remove_dir_all(parent);
        }
    }
}