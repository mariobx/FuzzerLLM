#![forbid(unsafe_code)]

//! Wave G M536 — Forensics & Corpus Distillation REST endpoints.
//!
//! Provides three routes:
//! 1. `POST /api/v1/corpus/{target_id}/distill`
//! 2. `GET  /api/v1/targets/{target_id}/rss-leak`
//! 3. `GET  /api/v1/crashes/{target_id}/clusters`

use std::collections::BTreeMap;
use std::hash::{Hash, Hasher};
use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;

use arena_runner::{distill_corpus_with_report, DistillReport};

use crate::state::AppState;

const MAX_SEED_FILES: usize = 200;
const MAX_SEED_BYTES: usize = 64 * 1024;

#[derive(Deserialize, Default)]
struct DistillRequest {
    #[serde(default)]
    seeds: Vec<SeedEdgesInput>,
}

#[derive(Deserialize, Default)]
struct SeedEdgesInput {
    id: String,
    #[serde(default)]
    edges: Vec<u32>,
    #[serde(default)]
    bytes: usize,
}

/// Pure target-id validation helper. Returns `Err` for empty, path traversal,
/// separators, or NUL bytes.
fn validate_id(id: &str) -> Result<(), StatusCode> {
    if id.is_empty() {
        return Err(StatusCode::BAD_REQUEST);
    }
    if id.contains("..")
        || id.contains('/')
        || id.contains('\\')
        || id.contains('\0')
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(())
}

/// Deterministic synthetic edge id derived from 64-byte chunk content.
fn synthetic_edge_hash(chunk: &[u8]) -> u32 {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    chunk.hash(&mut hasher);
    hasher.finish() as u32
}

/// Build seed tuples from a directory of regular files, assigning synthetic
/// edge hashes per unique 64-byte chunk so distillation is deterministic even
/// without an instrumented binary.
fn collect_corpus_seeds(dir: &std::path::Path) -> Vec<(String, Vec<u32>, usize)> {
    let mut out: Vec<(String, Vec<u32>, usize)> = Vec::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return out;
    };
    let mut paths: Vec<std::path::PathBuf> = entries
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.is_file())
        .collect();
    paths.sort();

    for path in paths.into_iter().take(MAX_SEED_FILES) {
        let Ok(meta) = std::fs::metadata(&path) else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        let Ok(bytes) = std::fs::read(&path) else {
            continue;
        };
        let truncated = &bytes[..bytes.len().min(MAX_SEED_BYTES)];
        let mut edges: Vec<u32> = Vec::new();
        for chunk in truncated.chunks(64) {
            if chunk.is_empty() {
                continue;
            }
            edges.push(synthetic_edge_hash(chunk));
        }
        edges.sort_unstable();
        edges.dedup();
        let id = path
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| format!("seed-{}", out.len()));
        out.push((id, edges, truncated.len()));
    }
    out
}

/// Resolve the target's corpus directory from the manifest, if present.
fn corpus_dir_for_target(state: &AppState, target_id: &str) -> Option<std::path::PathBuf> {
    let manifest = state.manifest.as_ref()?;
    manifest
        .targets
        .iter()
        .find(|t| t.id == target_id)
        .map(|t| t.corpus_dir.clone())
}

/// Summarize worker telemetry rows into an RSS leak report.
fn summarize_rss_leak(workers: &[(String, u64, u64)]) -> serde_json::Value {
    let mut max_rss = 0u64;
    let mut total_leaks = 0u64;
    for (_, rss, leaks) in workers {
        if *rss > max_rss {
            max_rss = *rss;
        }
        total_leaks = total_leaks.saturating_add(*leaks);
    }
    json!({
        "max_rss_mb": max_rss,
        "total_leak_events": total_leaks,
        "is_leak": total_leaks > 0,
        "worker_count": workers.len(),
    })
}

/// A single crash row used for grouping.
#[derive(Debug, Clone)]
struct CrashRow {
    target_id: String,
    crash_type: String,
    dedup_key: String,
}

/// Group crash rows by `(crash_type, dedup_key)` deterministically, sorted by
/// count descending then by key ascending.
fn group_crash_summaries(rows: &[CrashRow], target_id: &str) -> serde_json::Value {
    let mut groups: BTreeMap<(String, String), usize> = BTreeMap::new();
    for row in rows {
        if target_id != "all" && row.target_id != target_id {
            continue;
        }
        *groups
            .entry((row.crash_type.clone(), row.dedup_key.clone()))
            .or_insert(0) += 1;
    }
    let mut clusters: Vec<(String, String, usize)> = groups
        .into_iter()
        .map(|((ct, dk), count)| (ct, dk, count))
        .collect();
    clusters.sort_by(|a, b| {
        b.2.cmp(&a.2)
            .then_with(|| a.0.cmp(&b.0))
            .then_with(|| a.1.cmp(&b.1))
    });
    let cluster_json: Vec<serde_json::Value> = clusters
        .iter()
        .map(|(ct, dk, count)| {
            json!({
                "crash_type": ct,
                "dedup_key": dk,
                "count": count,
            })
        })
        .collect();
    json!({
        "target_id": target_id,
        "cluster_count": cluster_json.len(),
        "clusters": cluster_json,
    })
}

/// POST /api/v1/corpus/{target_id}/distill
async fn distill_corpus(
    State(state): State<Arc<AppState>>,
    Path(target_id): Path<String>,
    body: Option<Json<DistillRequest>>,
) -> impl IntoResponse {
    if let Err(code) = validate_id(&target_id) {
        return code.into_response();
    }

    let tuples: Vec<(String, Vec<u32>, usize)> = match body {
        Some(Json(req)) if !req.seeds.is_empty() => req
            .seeds
            .into_iter()
            .map(|s| (s.id, s.edges, s.bytes))
            .collect(),
        _ => match corpus_dir_for_target(&state, &target_id) {
            Some(dir) => collect_corpus_seeds(&dir),
            None => Vec::new(),
        },
    };

    let rep: DistillReport = distill_corpus_with_report(&tuples);

    Json(json!({
        "target_id": target_id,
        "before_count": rep.before_count,
        "after_count": rep.after_count,
        "before_bytes": rep.before_bytes,
        "after_bytes": rep.after_bytes,
        "unique_edges": rep.total_unique_edges,
        "kept_ids": rep.selected_ids,
    }))
    .into_response()
}

/// GET /api/v1/targets/{target_id}/rss-leak
async fn get_target_rss_leak(
    State(state): State<Arc<AppState>>,
    Path(target_id): Path<String>,
) -> impl IntoResponse {
    if let Err(code) = validate_id(&target_id) {
        return code.into_response();
    }

    let mut agg = state.aggregator.lock().await;
    let (_aggregate, workers) = agg.snapshot(0, 0, 0, arena_core::CampaignState::Running);
    let rows: Vec<(String, u64, u64)> = workers
        .into_iter()
        .filter(|w| target_id == "all" || w.target_id == target_id)
        .map(|w| (w.target_id, w.rss_mb.max(0.0) as u64, w.leak_count))
        .collect();
    drop(agg);

    let mut summary = summarize_rss_leak(&rows);
    if let Some(obj) = summary.as_object_mut() {
        obj.insert("target_id".to_string(), json!(target_id));
    }
    Json(summary).into_response()
}

/// GET /api/v1/crashes/{target_id}/clusters
async fn get_crash_clusters(
    State(state): State<Arc<AppState>>,
    Path(target_id): Path<String>,
) -> impl IntoResponse {
    if let Err(code) = validate_id(&target_id) {
        return code.into_response();
    }

    let campaign = state.campaign_id().await;
    let store = state.store.lock().await;
    let raw = campaign
        .as_deref()
        .and_then(|cid| store.list_crashes(cid).ok())
        .unwrap_or_default();
    let rows: Vec<CrashRow> = raw
        .into_iter()
        .map(|c| CrashRow {
            target_id: c.target_id,
            crash_type: c.error_kind,
            dedup_key: c.signature,
        })
        .collect();
    drop(store);

    Json(group_crash_summaries(&rows, &target_id)).into_response()
}

/// Forensics REST router.
pub fn forensics_router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/api/v1/corpus/{target_id}/distill", post(distill_corpus))
        .route("/api/v1/targets/{target_id}/rss-leak", get(get_target_rss_leak))
        .route(
            "/api/v1/crashes/{target_id}/clusters",
            get(get_crash_clusters),
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_id_rejects_traversal() {
        assert!(validate_id("../etc").is_err());
        assert!(validate_id("a/b").is_err());
        assert!(validate_id("a\\b").is_err());
        assert!(validate_id("a\0b").is_err());
        assert!(validate_id("").is_err());
        assert!(validate_id("valid-target_123").is_ok());
    }

    #[test]
    fn group_crash_summaries_sorts_by_count_desc() {
        let rows = vec![
            CrashRow {
                target_id: "t1".into(),
                crash_type: "segv".into(),
                dedup_key: "aa".into(),
            },
            CrashRow {
                target_id: "t1".into(),
                crash_type: "segv".into(),
                dedup_key: "aa".into(),
            },
            CrashRow {
                target_id: "t1".into(),
                crash_type: "abort".into(),
                dedup_key: "bb".into(),
            },
        ];
        let out = group_crash_summaries(&rows, "t1");
        assert_eq!(out["cluster_count"], 2);
        assert_eq!(out["clusters"][0]["count"], 2);
        assert_eq!(out["clusters"][1]["count"], 1);
    }

    #[test]
    fn distillation_keeps_minimal_set() {
        let tuples = vec![
            ("small".to_string(), vec![1, 2, 3], 10),
            ("big".to_string(), vec![1, 2, 3], 100),
        ];
        let rep = distill_corpus_with_report(&tuples);
        assert_eq!(rep.selected_ids, vec!["small".to_string()]);
    }

    #[test]
    fn synthetic_edge_hash_is_deterministic() {
        let a = synthetic_edge_hash(b"hello world");
        let b = synthetic_edge_hash(b"hello world");
        assert_eq!(a, b);
        let c = synthetic_edge_hash(b"different");
        assert_ne!(a, c);
    }
}