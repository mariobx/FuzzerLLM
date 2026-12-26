#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::extract::{Path as AxumPath, Query, State};
use axum::http::StatusCode;
use axum::routing::post;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};

use arena_runner::{rank_seeds_by_energy, PowerSchedule, SeedScheduleStats};

use crate::state::AppState;

const DEFAULT_SCHEDULE: &str = "fast";
const DEFAULT_BASELINE_US: f64 = 1000.0;
const MAX_SCAN_SEEDS: usize = 100;

#[derive(Debug, Deserialize)]
pub struct SeedEnergyInput {
    pub id: String,
    pub exec_count: u64,
    pub cov_edges: u32,
    pub depth: u32,
    pub exec_us: u64,
    pub handicap: u32,
    pub fuzz_level: u32,
}

#[derive(Debug, Deserialize)]
pub struct EnergyRequest {
    #[serde(default)]
    pub schedule: Option<String>,
    #[serde(default)]
    pub baseline_us: Option<f64>,
    #[serde(default)]
    pub seeds: Vec<SeedEnergyInput>,
}

#[derive(Debug, Deserialize)]
pub struct EnergyQuery {
    #[serde(default)]
    pub schedule: Option<String>,
    #[serde(default)]
    pub baseline_us: Option<f64>,
}

#[derive(Debug, Serialize)]
pub struct SeedEnergyOut {
    pub id: String,
    pub energy: u32,
    pub share_pct: f64,
}

#[derive(Debug, Serialize)]
pub struct EnergyResponse {
    pub target_id: String,
    pub schedule: String,
    pub baseline_us: f64,
    pub total_energy: u64,
    pub seeds: Vec<SeedEnergyOut>,
}

pub fn energy_router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/api/v1/corpus/{target_id}/power-schedule", post(post_energy))
        .route("/api/v1/corpus/{target_id}/power-schedule", axum::routing::get(get_energy))
}

fn validate_target_id(target_id: &str) -> Result<(), StatusCode> {
    if target_id.is_empty()
        || target_id.contains("..")
        || target_id.contains('/')
        || target_id.contains('\\')
        || target_id.contains('\0')
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(())
}

fn parse_schedule(raw: Option<&str>) -> Result<PowerSchedule, StatusCode> {
    let name = raw.unwrap_or(DEFAULT_SCHEDULE);
    match name.to_ascii_lowercase().as_str() {
        "explore" => Ok(PowerSchedule::Explore),
        "fast" => Ok(PowerSchedule::Fast),
        "coe" => Ok(PowerSchedule::Coe),
        "rare" => Ok(PowerSchedule::Rare),
        _ => Err(StatusCode::BAD_REQUEST),
    }
}

fn sanitize_baseline(value: Option<f64>) -> f64 {
    match value {
        Some(b) if b.is_finite() && b > 0.0 => b,
        _ => DEFAULT_BASELINE_US,
    }
}

fn schedule_name(sched: PowerSchedule) -> &'static str {
    match sched {
        PowerSchedule::Explore => "explore",
        PowerSchedule::Fast => "fast",
        PowerSchedule::Coe => "coe",
        PowerSchedule::Rare => "rare",
    }
}

fn build_response(
    target_id: &str,
    sched: PowerSchedule,
    baseline_us: f64,
    items: &[(String, SeedScheduleStats)],
) -> EnergyResponse {
    let ranked = rank_seeds_by_energy(sched, items, baseline_us);
    let total_energy: u64 = ranked.iter().map(|(_, e)| *e as u64).sum();
    let seeds = ranked
        .into_iter()
        .map(|(id, energy)| {
            let share_pct = if total_energy == 0 {
                0.0
            } else {
                (energy as f64 / total_energy as f64) * 100.0
            };
            SeedEnergyOut {
                id,
                energy,
                share_pct,
            }
        })
        .collect();
    EnergyResponse {
        target_id: target_id.to_string(),
        schedule: schedule_name(sched).to_string(),
        baseline_us,
        total_energy,
        seeds,
    }
}

async fn post_energy(
    State(_state): State<Arc<AppState>>,
    AxumPath(target_id): AxumPath<String>,
    Json(req): Json<EnergyRequest>,
) -> Result<Json<EnergyResponse>, StatusCode> {
    validate_target_id(&target_id)?;
    let sched = parse_schedule(req.schedule.as_deref())?;
    let baseline_us = sanitize_baseline(req.baseline_us);
    let items: Vec<(String, SeedScheduleStats)> = req
        .seeds
        .into_iter()
        .map(|s| {
            (
                s.id,
                SeedScheduleStats {
                    exec_count: s.exec_count,
                    cov_edges: s.cov_edges,
                    depth: s.depth,
                    exec_us: s.exec_us,
                    handicap: s.handicap,
                    fuzz_level: s.fuzz_level,
                },
            )
        })
        .collect();
    Ok(Json(build_response(&target_id, sched, baseline_us, &items)))
}

fn synthesize_from_dir(dir: &Path) -> Vec<(String, SeedScheduleStats)> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut files: Vec<(String, u64)> = entries
        .flatten()
        .filter_map(|e| {
            let path = e.path();
            if !path.is_file() {
                return None;
            }
            let name = e.file_name().to_string_lossy().to_string();
            let size = e.metadata().map(|m| m.len()).unwrap_or(0);
            Some((name, size))
        })
        .collect();
    files.sort_by(|a, b| a.0.cmp(&b.0));
    files.truncate(MAX_SCAN_SEEDS);
    files
        .into_iter()
        .enumerate()
        .map(|(order, (name, size))| {
            let stats = SeedScheduleStats {
                exec_count: (order as u64) + 1,
                cov_edges: (size.min(u32::MAX as u64) as u32),
                depth: ((order % 5) as u32) + 1,
                exec_us: size.max(1),
                handicap: (order % 3) as u32,
                fuzz_level: (order % 4) as u32,
            };
            (name, stats)
        })
        .collect()
}

async fn get_energy(
    State(state): State<Arc<AppState>>,
    AxumPath(target_id): AxumPath<String>,
    Query(q): Query<EnergyQuery>,
) -> Result<Json<EnergyResponse>, StatusCode> {
    validate_target_id(&target_id)?;
    let sched = parse_schedule(q.schedule.as_deref())?;
    let baseline_us = sanitize_baseline(q.baseline_us);

    let corpus_dir: Option<PathBuf> = state.manifest.as_ref().and_then(|m| {
        m.targets
            .iter()
            .find(|t| t.id == target_id)
            .map(|t| PathBuf::from(&t.corpus_dir))
    });

    let items = match corpus_dir {
        Some(dir) => synthesize_from_dir(&dir),
        None => Vec::new(),
    };

    Ok(Json(build_response(&target_id, sched, baseline_us, &items)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_target_id_rejected() {
        assert_eq!(validate_target_id(""), Err(StatusCode::BAD_REQUEST));
        assert_eq!(validate_target_id("a..b"), Err(StatusCode::BAD_REQUEST));
        assert_eq!(validate_target_id("a/b"), Err(StatusCode::BAD_REQUEST));
        assert_eq!(validate_target_id("a\\b"), Err(StatusCode::BAD_REQUEST));
        assert_eq!(validate_target_id("a\0b"), Err(StatusCode::BAD_REQUEST));
        assert!(validate_target_id("target-1").is_ok());
    }

    #[test]
    fn parse_schedule_variants() {
        assert_eq!(parse_schedule(Some("explore")), Ok(PowerSchedule::Explore));
        assert_eq!(parse_schedule(Some("FAST")), Ok(PowerSchedule::Fast));
        assert_eq!(parse_schedule(Some("Coe")), Ok(PowerSchedule::Coe));
        assert_eq!(parse_schedule(Some("rare")), Ok(PowerSchedule::Rare));
        assert_eq!(parse_schedule(None), Ok(PowerSchedule::Fast));
        assert_eq!(parse_schedule(Some("bogus")), Err(StatusCode::BAD_REQUEST));
    }

    #[test]
    fn sanitize_non_finite_baseline() {
        assert_eq!(sanitize_baseline(Some(f64::NAN)), DEFAULT_BASELINE_US);
        assert_eq!(sanitize_baseline(Some(f64::INFINITY)), DEFAULT_BASELINE_US);
        assert_eq!(sanitize_baseline(Some(f64::NEG_INFINITY)), DEFAULT_BASELINE_US);
        assert_eq!(sanitize_baseline(Some(0.0)), DEFAULT_BASELINE_US);
        assert_eq!(sanitize_baseline(Some(-5.0)), DEFAULT_BASELINE_US);
        assert_eq!(sanitize_baseline(None), DEFAULT_BASELINE_US);
        assert_eq!(sanitize_baseline(Some(250.0)), 250.0);
    }

    #[test]
    fn deterministic_ranking_and_coe_cutoff() {
        let mk = |exec_count: u64, fuzz_level: u32| SeedScheduleStats {
            exec_count,
            cov_edges: 64,
            depth: 2,
            exec_us: 500,
            handicap: 0,
            fuzz_level,
        };
        let items = vec![
            ("seed-a".to_string(), mk(1, 2)),
            ("seed-b".to_string(), mk(500, 3)),
            ("seed-c".to_string(), mk(2, 2)),
        ];
        let fast = build_response("t", PowerSchedule::Fast, 1000.0, &items);
        let fast2 = build_response("t", PowerSchedule::Fast, 1000.0, &items);
        assert_eq!(fast.seeds.len(), fast2.seeds.len());
        for (a, b) in fast.seeds.iter().zip(fast2.seeds.iter()) {
            assert_eq!(a.id, b.id);
            assert_eq!(a.energy, b.energy);
        }
        assert_eq!(fast.seeds[0].id, "seed-a");

        let coe = build_response("t", PowerSchedule::Coe, 1000.0, &items);
        let cut_off = coe.seeds.iter().find(|s| s.id == "seed-b").unwrap();
        assert_eq!(cut_off.energy, 0);
        assert_eq!(cut_off.share_pct, 0.0);
    }
}