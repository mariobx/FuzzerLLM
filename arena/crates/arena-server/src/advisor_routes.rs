#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use axum::extract::{Path as AxumPath, State};
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use serde::Serialize;

use crate::state::AppState;

const MAX_TARGET_ID_LEN: usize = 128;
const MIN_STALL_UPTIME: u64 = 30;
const STALL_COV_THRESHOLD: u64 = 5;
const CORPUS_BLOAT_THRESHOLD: u64 = 2000;
const SLOW_EXEC_THRESHOLD: f64 = 10.0;

#[derive(Debug, Clone, Serialize)]
pub struct AdvisorAction {
    pub action: String,
    pub priority: u8,
    pub severity: String,
    pub rationale: String,
    pub cli_hint: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct TargetRemediation {
    pub target_id: String,
    pub plateau_detected: bool,
    pub stagnation_secs: u64,
    pub cov_edges: u64,
    pub execs_per_sec: f64,
    pub corpus_count: u64,
    pub leak_count: u64,
    pub uptime_secs: u64,
    pub recommended_actions: Vec<AdvisorAction>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CampaignAdvisorReport {
    pub uptime_secs: u64,
    pub targets_analyzed: usize,
    pub plateau_targets: usize,
    pub recommendations: Vec<TargetRemediation>,
}

pub fn advisor_router() -> Router<Arc<AppState>> {
    Router::new()
        .route(
            "/api/v1/targets/{target_id}/remediation",
            get(get_target_remediation),
        )
        .route("/api/v1/campaign/advisor", get(get_campaign_advisor))
}

fn validate_target_id(target_id: &str) -> Result<(), StatusCode> {
    if target_id.is_empty()
        || target_id.len() > MAX_TARGET_ID_LEN
        || target_id.contains("..")
        || target_id.contains('/')
        || target_id.contains('\\')
        || target_id.contains('\0')
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(())
}

fn push_action(
    actions: &mut Vec<AdvisorAction>,
    priority: u8,
    severity: &str,
    action: &str,
    rationale: &str,
    cli_hint: String,
) {
    actions.push(AdvisorAction {
        action: action.to_string(),
        priority,
        severity: severity.to_string(),
        rationale: rationale.to_string(),
        cli_hint,
    });
}

pub fn build_target_remediation(
    target_id: &str,
    cov_edges: u64,
    execs_per_sec: f64,
    corpus_count: u64,
    leak_count: u64,
    uptime_secs: u64,
) -> TargetRemediation {
    let stalled_cov = uptime_secs >= MIN_STALL_UPTIME && cov_edges < STALL_COV_THRESHOLD;
    let slow_exec = execs_per_sec > 0.0 && execs_per_sec < SLOW_EXEC_THRESHOLD;
    let plateau_detected = stalled_cov || leak_count > 0;
    let stagnation_secs = if stalled_cov { uptime_secs } else { 0 };

    let mut actions: Vec<AdvisorAction> = Vec::new();

    if leak_count > 0 {
        push_action(
            &mut actions,
            1,
            "critical",
            "rss_leak_isolate",
            &format!("{leak_count} worker(s) exceeded RSS budget"),
            format!("fuzzerllm advisor {target_id} --rss-leaking"),
        );
    }
    if corpus_count >= CORPUS_BLOAT_THRESHOLD {
        push_action(
            &mut actions,
            2,
            "warning",
            "corpus_distill_cmin",
            &format!("corpus has {corpus_count} seeds; minimize with cmin"),
            format!("fuzzerllm minimize-corpus --target {target_id}"),
        );
    }
    if stalled_cov {
        push_action(
            &mut actions,
            3,
            "warning",
            "z3_smt_and_autodict",
            &format!("no coverage growth ({cov_edges}) after {uptime_secs}s"),
            format!("fuzzerllm advisor {target_id} --stalled 5 --blockers magic_bytes"),
        );
    }
    if slow_exec {
        push_action(
            &mut actions,
            4,
            "info",
            "switch_power_schedule_fast",
            &format!("low throughput ({execs_per_sec:.2} execs/s)"),
            format!("fuzzerllm advisor {target_id} --schedule fast"),
        );
    }

    actions.sort_by_key(|a| a.priority);

    TargetRemediation {
        target_id: target_id.to_string(),
        plateau_detected,
        stagnation_secs,
        cov_edges,
        execs_per_sec,
        corpus_count,
        leak_count,
        uptime_secs,
        recommended_actions: actions,
    }
}

#[derive(Clone)]
struct TargetMetrics {
    cov_edges: u64,
    execs_per_sec: f64,
    corpus_count: u64,
    leak_count: u64,
    uptime_secs: u64,
}

impl TargetMetrics {
    fn empty(uptime_secs: u64) -> Self {
        TargetMetrics {
            cov_edges: 0,
            execs_per_sec: 0.0,
            corpus_count: 0,
            leak_count: 0,
            uptime_secs,
        }
    }
}

async fn collect_metrics(state: &Arc<AppState>) -> BTreeMap<String, TargetMetrics> {
    let uptime_secs = state.started_at.elapsed().as_secs();
    let mut out: BTreeMap<String, TargetMetrics> = BTreeMap::new();

    if let Some(manifest) = state.manifest.as_ref() {
        for target in &manifest.targets {
            out.entry(target.id.clone())
                .or_insert_with(|| TargetMetrics::empty(uptime_secs));
        }
    }

    let mut agg = state.aggregator.lock().await;
    let (_agg, workers) = agg.snapshot(0, 0, 0, arena_core::CampaignState::Running);
    for worker in workers {
        let entry = out
            .entry(worker.target_id.clone())
            .or_insert_with(|| TargetMetrics::empty(uptime_secs));
        entry.cov_edges = entry.cov_edges.max(worker.cov_edges);
        let eps = worker.execs_per_sec;
        if eps.is_finite() && eps > entry.execs_per_sec {
            entry.execs_per_sec = eps;
        }
        entry.corpus_count = entry.corpus_count.max(worker.corpus_count);
        entry.leak_count = entry.leak_count.saturating_add(worker.leak_count);
    }
    out
}

async fn get_target_remediation(
    State(state): State<Arc<AppState>>,
    AxumPath(target_id): AxumPath<String>,
) -> Result<Json<TargetRemediation>, StatusCode> {
    validate_target_id(&target_id)?;
    let metrics = collect_metrics(&state).await;
    let m = metrics
        .get(&target_id)
        .cloned()
        .unwrap_or_else(|| TargetMetrics::empty(state.started_at.elapsed().as_secs()));
    Ok(Json(build_target_remediation(
        &target_id,
        m.cov_edges,
        m.execs_per_sec,
        m.corpus_count,
        m.leak_count,
        m.uptime_secs,
    )))
}

async fn get_campaign_advisor(
    State(state): State<Arc<AppState>>,
) -> Result<Json<CampaignAdvisorReport>, StatusCode> {
    let uptime_secs = state.started_at.elapsed().as_secs();
    let metrics = collect_metrics(&state).await;
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut recommendations = Vec::new();
    for (target_id, m) in metrics {
        seen.insert(target_id.clone());
        recommendations.push(build_target_remediation(
            &target_id,
            m.cov_edges,
            m.execs_per_sec,
            m.corpus_count,
            m.leak_count,
            m.uptime_secs,
        ));
    }
    let plateau_targets = recommendations.iter().filter(|r| r.plateau_detected).count();
    Ok(Json(CampaignAdvisorReport {
        uptime_secs,
        targets_analyzed: seen.len(),
        plateau_targets,
        recommendations,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn traversal_target_id_rejected() {
        assert_eq!(validate_target_id("../etc"), Err(StatusCode::BAD_REQUEST));
        assert_eq!(validate_target_id(""), Err(StatusCode::BAD_REQUEST));
        assert_eq!(validate_target_id("a/b"), Err(StatusCode::BAD_REQUEST));
        assert_eq!(validate_target_id("a\\b"), Err(StatusCode::BAD_REQUEST));
        assert_eq!(validate_target_id("a\0b"), Err(StatusCode::BAD_REQUEST));
        assert_eq!(
            validate_target_id(&"x".repeat(MAX_TARGET_ID_LEN + 1)),
            Err(StatusCode::BAD_REQUEST)
        );
        assert!(validate_target_id("target-1").is_ok());
    }

    #[test]
    fn leak_triggers_priority_one_action() {
        let r = build_target_remediation("t1", 100, 50.0, 10, 2, 10);
        let first = r.recommended_actions.first().expect("expected action");
        assert_eq!(first.priority, 1);
        assert_eq!(first.action, "rss_leak_isolate");
        assert_eq!(first.cli_hint, "fuzzerllm advisor t1 --rss-leaking");
        assert!(r.recommended_actions.windows(2).all(|w| w[0].priority <= w[1].priority));
    }

    #[test]
    fn corpus_bloat_triggers_cmin() {
        let r = build_target_remediation("t2", 100, 50.0, 2500, 0, 10);
        let cmin = r
            .recommended_actions
            .iter()
            .find(|a| a.action == "corpus_distill_cmin")
            .expect("expected cmin action");
        assert_eq!(cmin.cli_hint, "fuzzerllm minimize-corpus --target t2");
    }

    #[test]
    fn healthy_fast_target_not_plateaued() {
        let r = build_target_remediation("t3", 900, 400.0, 50, 0, 5);
        assert!(!r.plateau_detected);
        assert_eq!(r.stagnation_secs, 0);
        assert!(r.recommended_actions.is_empty());
    }
}