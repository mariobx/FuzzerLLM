#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

fn default_repro() -> f64 {
    50.0
}

fn default_input_bytes() -> usize {
    1024
}

fn default_surface_weight() -> f64 {
    1.0
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CrashTriageInput {
    pub crash_id: String,
    pub error_kind: String,
    #[serde(default = "default_repro")]
    pub reproducibility_pct: f64,
    #[serde(default = "default_input_bytes")]
    pub input_bytes: usize,
    #[serde(default = "default_surface_weight")]
    pub surface_weight: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PrioritizedCrash {
    pub rank: usize,
    pub crash_id: String,
    pub tier: String,
    pub priority_score: f64,
    pub rationale: String,
}

pub fn exploitability_tier_score(error_kind: &str) -> (&'static str, f64) {
    match error_kind.trim().to_ascii_lowercase().as_str() {
        "use-after-free" | "uaf" => ("critical_uaf", 98.0),
        "heap-buffer-overflow" | "stack-buffer-overflow" | "oob-write" => {
            ("critical_oob_write", 92.0)
        }
        "double-free" => ("high_double_free", 86.0),
        "oob-read" | "global-buffer-overflow" | "null-deref" | "segv" => {
            ("high_memory_read", 78.0)
        }
        "data-race" | "race" | "tsan" => ("high_race", 74.0),
        "panic" | "index-out-of-bounds" | "assertion" | "ubsan" => ("medium_logic_panic", 56.0),
        "oom" | "timeout" | "leak" => ("low_dos", 35.0),
        _ => ("low_other", 25.0),
    }
}

fn sanitize_repro(value: f64) -> f64 {
    if value.is_finite() {
        value.clamp(0.0, 100.0)
    } else if value.is_nan() {
        0.0
    } else if value > 0.0 {
        100.0
    } else {
        0.0
    }
}

fn sanitize_surface(value: f64) -> f64 {
    if value.is_finite() {
        value.clamp(0.5, 1.5)
    } else if value.is_nan() {
        0.5
    } else if value > 0.0 {
        1.5
    } else {
        0.5
    }
}

fn compactness_bonus(input_bytes: usize) -> f64 {
    let raw = (input_bytes as f64) / 256.0;
    let value = 1.0 / (1.0 + raw.ln_1p());
    if value.is_finite() && value > 0.0 {
        value
    } else {
        f64::MIN_POSITIVE
    }
}

pub fn rank_crashes(inputs: &[CrashTriageInput], top_n: usize) -> Vec<PrioritizedCrash> {
    let mut scored: Vec<PrioritizedCrash> = inputs
        .iter()
        .map(|input| {
            let (tier, base) = exploitability_tier_score(&input.error_kind);
            let repro = sanitize_repro(input.reproducibility_pct);
            let surface = sanitize_surface(input.surface_weight);
            let compact = compactness_bonus(input.input_bytes);
            let raw_score = base * (0.5 + 0.5 * (repro / 100.0)) * surface + 5.0 * compact;
            let score = (raw_score / 1.55).clamp(0.0, 100.0);
            let rationale = format!(
                "tier={} base={:.1} repro={:.1}% surface={:.2} bytes={} compact={:.3}",
                tier, base, repro, surface, input.input_bytes, compact
            );
            PrioritizedCrash {
                rank: 0,
                crash_id: input.crash_id.clone(),
                tier: tier.to_string(),
                priority_score: score,
                rationale,
            }
        })
        .collect();

    scored.sort_by(|a, b| {
        b.priority_score
            .total_cmp(&a.priority_score)
            .then_with(|| a.crash_id.cmp(&b.crash_id))
    });

    if top_n < scored.len() {
        scored.truncate(top_n);
    }

    for (index, item) in scored.iter_mut().enumerate() {
        item.rank = index + 1;
    }

    scored
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk(id: &str, kind: &str, repro: f64, bytes: usize, surface: f64) -> CrashTriageInput {
        CrashTriageInput {
            crash_id: id.to_string(),
            error_kind: kind.to_string(),
            reproducibility_pct: repro,
            input_bytes: bytes,
            surface_weight: surface,
        }
    }

    #[test]
    fn tier_ordering_uaf_oob_panic_oom() {
        let inputs = vec![
            mk("oom", "oom", 99.0, 8, 1.5),
            mk("panic", "panic", 99.0, 8, 1.5),
            mk("oob", "oob-write", 99.0, 8, 1.5),
            mk("uaf", "use-after-free", 99.0, 8, 1.5),
        ];
        let ranked = rank_crashes(&inputs, 4);
        assert_eq!(ranked[0].crash_id, "uaf");
        assert_eq!(ranked[1].crash_id, "oob");
        assert_eq!(ranked[2].crash_id, "panic");
        assert_eq!(ranked[3].crash_id, "oom");
        for item in &ranked {
            assert!(!item.rationale.contains('\u{2014}'));
        }
    }

    #[test]
    fn compact_reproducible_beats_bloated_flaky() {
        let inputs = vec![
            mk("bloated", "heap-buffer-overflow", 20.0, 4_000_000, 1.0),
            mk("compact", "heap-buffer-overflow", 95.0, 16, 1.0),
        ];
        let ranked = rank_crashes(&inputs, 2);
        assert_eq!(ranked[0].crash_id, "compact");
        assert!(ranked[0].priority_score > ranked[1].priority_score);
    }

    #[test]
    fn deterministic_tie_breaking() {
        let inputs = vec![
            mk("b_crash", "double-free", 50.0, 512, 1.0),
            mk("a_crash", "double-free", 50.0, 512, 1.0),
        ];
        let first = rank_crashes(&inputs, 2);
        let second = rank_crashes(&inputs, 2);
        assert_eq!(first, second);
        assert_eq!(first[0].crash_id, "a_crash");
        assert_eq!(first[0].rank, 1);
        assert_eq!(first[1].rank, 2);
    }

    #[test]
    fn top_n_truncation() {
        let inputs = vec![
            mk("c1", "uaf", 100.0, 10, 1.5),
            mk("c2", "oob-read", 80.0, 100, 1.2),
            mk("c3", "panic", 60.0, 1000, 1.0),
        ];
        let ranked = rank_crashes(&inputs, 2);
        assert_eq!(ranked.len(), 2);
        assert_eq!(ranked[0].rank, 1);
        assert_eq!(ranked[1].rank, 2);
        assert!(rank_crashes(&inputs, 0).is_empty());
    }

    #[test]
    fn empty_and_nan_inputs_are_safe() {
        assert!(rank_crashes(&[], 5).is_empty());

        let inputs = vec![
            mk("nan", "segv", f64::NAN, 1024, f64::NAN),
            mk("inf", "segv", f64::INFINITY, usize::MAX, f64::NEG_INFINITY),
        ];
        let ranked = rank_crashes(&inputs, 5);
        assert_eq!(ranked.len(), 2);
        for item in &ranked {
            assert!(item.priority_score.is_finite());
            assert!((0.0..=100.0).contains(&item.priority_score));
        }
    }
}