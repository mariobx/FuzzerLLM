#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

pub const MAX_COMPCOV_OBSERVATIONS: usize = 512;
pub const MAX_COMPCOV_BYTES: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompCovKind {
    #[default]
    Magic,
    Integer,
    String,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct CompCovObservation {
    #[serde(default)]
    pub site_id: u64,
    #[serde(default)]
    pub kind: CompCovKind,
    #[serde(default)]
    pub seed_id: String,
    #[serde(default)]
    pub matched_bytes: Vec<u8>,
    #[serde(default)]
    pub target_bytes: Vec<u8>,
    #[serde(default)]
    pub base_priority: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CompCovSeedScore {
    pub site_id: u64,
    pub seed_id: String,
    pub kind: CompCovKind,
    pub prefix_match_len: usize,
    pub total_len: usize,
    pub progress_ratio: f64,
    pub priority_boost: f64,
    pub boosted_priority: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CompCovProgressReport {
    pub total_observations: usize,
    pub max_progress_ratio: f64,
    pub mean_progress_ratio: f64,
    pub scores: Vec<CompCovSeedScore>,
}

fn kind_weight(kind: CompCovKind) -> f64 {
    match kind {
        CompCovKind::Magic => 2.5,
        CompCovKind::String => 2.0,
        CompCovKind::Integer => 1.8,
    }
}

fn sanitize_priority(base_priority: f64) -> f64 {
    if base_priority.is_finite() {
        base_priority
    } else {
        0.0
    }
}

pub fn score_compcov_progress(
    observations: &[CompCovObservation],
) -> Result<CompCovProgressReport, String> {
    if observations.len() > MAX_COMPCOV_OBSERVATIONS {
        return Err(format!(
            "observation count {} exceeds maximum {}",
            observations.len(),
            MAX_COMPCOV_OBSERVATIONS
        ));
    }

    let mut scores = Vec::with_capacity(observations.len());
    for (idx, obs) in observations.iter().enumerate() {
        if obs.matched_bytes.len() > MAX_COMPCOV_BYTES {
            return Err(format!(
                "observation {} matched_bytes length {} exceeds maximum {}",
                idx,
                obs.matched_bytes.len(),
                MAX_COMPCOV_BYTES
            ));
        }
        if obs.target_bytes.len() > MAX_COMPCOV_BYTES {
            return Err(format!(
                "observation {} target_bytes length {} exceeds maximum {}",
                idx,
                obs.target_bytes.len(),
                MAX_COMPCOV_BYTES
            ));
        }

        let prefix_match_len = obs
            .matched_bytes
            .iter()
            .zip(obs.target_bytes.iter())
            .take_while(|(a, b)| a == b)
            .count();
        let total_len = obs.target_bytes.len();
        let progress_ratio = if total_len == 0 {
            0.0
        } else {
            (prefix_match_len as f64 / total_len as f64).clamp(0.0, 1.0)
        };
        let priority_boost = kind_weight(obs.kind) * progress_ratio.powf(1.5);
        let base = sanitize_priority(obs.base_priority);
        let boosted_priority = base + priority_boost;

        scores.push(CompCovSeedScore {
            site_id: obs.site_id,
            seed_id: obs.seed_id.clone(),
            kind: obs.kind,
            prefix_match_len,
            total_len,
            progress_ratio,
            priority_boost,
            boosted_priority,
        });
    }

    scores.sort_by(|a, b| {
        b.progress_ratio
            .partial_cmp(&a.progress_ratio)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| {
                b.boosted_priority
                    .partial_cmp(&a.boosted_priority)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .then_with(|| a.seed_id.cmp(&b.seed_id))
    });

    let total_observations = scores.len();
    let max_progress_ratio = scores
        .iter()
        .map(|s| s.progress_ratio)
        .fold(0.0_f64, f64::max);
    let mean_progress_ratio = if total_observations == 0 {
        0.0
    } else {
        scores.iter().map(|s| s.progress_ratio).sum::<f64>() / total_observations as f64
    };

    Ok(CompCovProgressReport {
        total_observations,
        max_progress_ratio,
        mean_progress_ratio,
        scores,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_observations_returns_zero_report() {
        let report = score_compcov_progress(&[]).expect("empty observations should be valid");
        assert_eq!(report.total_observations, 0);
        assert_eq!(report.max_progress_ratio, 0.0);
        assert_eq!(report.mean_progress_ratio, 0.0);
        assert!(report.scores.is_empty());
    }

    #[test]
    fn magic_3_of_4_bytes_earns_deterministic_boost() {
        let obs = CompCovObservation {
            site_id: 42,
            kind: CompCovKind::Magic,
            seed_id: "seed-magic".to_string(),
            matched_bytes: vec![0xDE, 0xAD, 0xBE, 0x11],
            target_bytes: vec![0xDE, 0xAD, 0xBE, 0xEF],
            base_priority: 10.0,
        };
        let report = score_compcov_progress(&[obs]).expect("observation should be valid");
        assert_eq!(report.scores.len(), 1);
        let score = &report.scores[0];
        assert_eq!(score.prefix_match_len, 3);
        assert_eq!(score.total_len, 4);
        assert_eq!(score.progress_ratio, 0.75);
        let expected_boost = 2.5 * 0.75_f64.powf(1.5);
        assert!((score.priority_boost - expected_boost).abs() < 1e-12);
        assert!((score.boosted_priority - (10.0 + expected_boost)).abs() < 1e-12);
    }

    #[test]
    fn string_7_of_8_bytes_outscores_2_of_8() {
        let high = CompCovObservation {
            site_id: 1,
            kind: CompCovKind::String,
            seed_id: "high".to_string(),
            matched_bytes: vec![b'a'; 8],
            target_bytes: vec![b'a'; 7]
                .into_iter()
                .chain(std::iter::once(b'b'))
                .collect(),
            base_priority: 5.0,
        };
        let low = CompCovObservation {
            site_id: 2,
            kind: CompCovKind::String,
            seed_id: "low".to_string(),
            matched_bytes: vec![b'a', b'a'],
            target_bytes: vec![b'a'; 8],
            base_priority: 5.0,
        };
        let report = score_compcov_progress(&[high, low]).expect("observations should be valid");
        assert_eq!(report.scores.len(), 2);
        assert_eq!(report.scores[0].seed_id, "high");
        assert_eq!(report.scores[0].prefix_match_len, 7);
        assert_eq!(report.scores[1].seed_id, "low");
        assert_eq!(report.scores[1].prefix_match_len, 2);
        assert!(report.scores[0].priority_boost > report.scores[1].priority_boost);
    }

    #[test]
    fn full_match_yields_ratio_one_and_max_boost() {
        let obs = CompCovObservation {
            site_id: 7,
            kind: CompCovKind::Magic,
            seed_id: "full".to_string(),
            matched_bytes: vec![1, 2, 3, 4],
            target_bytes: vec![1, 2, 3, 4],
            base_priority: 1.0,
        };
        let report = score_compcov_progress(&[obs]).expect("observation should be valid");
        let score = &report.scores[0];
        assert_eq!(score.progress_ratio, 1.0);
        assert_eq!(score.prefix_match_len, 4);
        assert_eq!(score.total_len, 4);
        assert!((score.priority_boost - 2.5).abs() < 1e-12);
        assert!((score.boosted_priority - 3.5).abs() < 1e-12);
    }

    #[test]
    fn rejects_over_max_observations_or_bytes() {
        let many = vec![CompCovObservation::default(); MAX_COMPCOV_OBSERVATIONS + 1];
        assert!(score_compcov_progress(&many).is_err());

        let big_matched = CompCovObservation {
            matched_bytes: vec![0u8; MAX_COMPCOV_BYTES + 1],
            ..CompCovObservation::default()
        };
        assert!(score_compcov_progress(&[big_matched]).is_err());

        let big_target = CompCovObservation {
            target_bytes: vec![0u8; MAX_COMPCOV_BYTES + 1],
            ..CompCovObservation::default()
        };
        assert!(score_compcov_progress(&[big_target]).is_err());
    }
}