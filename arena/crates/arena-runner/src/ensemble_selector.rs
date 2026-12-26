#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CampaignPhase {
    Bootstrap,
    Exploration,
    DirectedExploitation,
    Saturation,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PowerScheduleChoice {
    Fast,
    Coe,
    Explore,
    Directed,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MutatorBankWeights {
    pub havoc: f64,
    pub i2s: f64,
    pub dict: f64,
    pub grammar: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct EnsembleSignals {
    pub elapsed_secs: u64,
    pub plateau_secs: u64,
    pub corpus_bloat_ratio: f64,
    pub saturation_ratio: f64,
    pub has_directed_targets: bool,
    pub has_grammar: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct EnsembleRecommendation {
    pub phase: CampaignPhase,
    pub schedule: PowerScheduleChoice,
    pub weights: MutatorBankWeights,
    pub trigger_cmin: bool,
    pub rationale: String,
}

fn sanitize_unit(value: f64) -> f64 {
    if !value.is_finite() {
        0.0
    } else {
        value.clamp(0.0, 1.0)
    }
}

fn normalize_weights(mut weights: MutatorBankWeights) -> MutatorBankWeights {
    for w in [
        &mut weights.havoc,
        &mut weights.i2s,
        &mut weights.dict,
        &mut weights.grammar,
    ] {
        *w = sanitize_unit(*w);
    }

    let total = weights.havoc + weights.i2s + weights.dict + weights.grammar;
    if !total.is_finite() || total <= 0.0 {
        return MutatorBankWeights {
            havoc: 0.25,
            i2s: 0.25,
            dict: 0.25,
            grammar: 0.25,
        };
    }

    MutatorBankWeights {
        havoc: weights.havoc / total,
        i2s: weights.i2s / total,
        dict: weights.dict / total,
        grammar: weights.grammar / total,
    }
}

pub fn select_ensemble_strategy(signals: &EnsembleSignals) -> EnsembleRecommendation {
    let saturation_ratio = sanitize_unit(signals.saturation_ratio);
    let corpus_bloat_ratio = sanitize_unit(signals.corpus_bloat_ratio);

    let (phase, schedule, raw_weights, rationale) = if signals.elapsed_secs < 60
        && saturation_ratio < 0.25
    {
        let grammar = if signals.has_grammar { 0.30 } else { 0.05 };
        let dict = if signals.has_grammar { 0.25 } else { 0.35 };
        (
            CampaignPhase::Bootstrap,
            PowerScheduleChoice::Explore,
            MutatorBankWeights {
                havoc: 0.20,
                i2s: 0.25,
                dict,
                grammar,
            },
            "Bootstrap phase: early campaign with low saturation, favor exploration and dictionary/grammar input".to_string(),
        )
    } else if saturation_ratio >= 0.90 || signals.plateau_secs >= 600 {
        (
            CampaignPhase::Saturation,
            PowerScheduleChoice::Coe,
            MutatorBankWeights {
                havoc: 0.20,
                i2s: 0.40,
                dict: 0.20,
                grammar: 0.20,
            },
            "Saturation phase: high saturation or plateau detected, use cut-off exponential schedule with boosted i2s and grammar to escape local optima".to_string(),
        )
    } else if signals.has_directed_targets && signals.elapsed_secs >= 180 {
        (
            CampaignPhase::DirectedExploitation,
            PowerScheduleChoice::Directed,
            MutatorBankWeights {
                havoc: 0.35,
                i2s: 0.40,
                dict: 0.15,
                grammar: 0.10,
            },
            "Directed exploitation phase: directed targets available after warm-up, boost i2s and havoc toward target paths".to_string(),
        )
    } else {
        (
            CampaignPhase::Exploration,
            PowerScheduleChoice::Fast,
            MutatorBankWeights {
                havoc: 0.30,
                i2s: 0.30,
                dict: 0.20,
                grammar: 0.20,
            },
            "Exploration phase: balanced campaign strategy using fast schedule with even mutator bank weighting".to_string(),
        )
    };

    let weights = normalize_weights(raw_weights);
    let trigger_cmin = corpus_bloat_ratio > 0.30;

    EnsembleRecommendation {
        phase,
        schedule,
        weights,
        trigger_cmin,
        rationale,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_signals() -> EnsembleSignals {
        EnsembleSignals {
            elapsed_secs: 30,
            plateau_secs: 0,
            corpus_bloat_ratio: 0.10,
            saturation_ratio: 0.10,
            has_directed_targets: false,
            has_grammar: false,
        }
    }

    #[test]
    fn bootstrap_chooses_explore() {
        let signals = EnsembleSignals {
            elapsed_secs: 20,
            saturation_ratio: 0.10,
            has_grammar: true,
            ..base_signals()
        };
        let rec = select_ensemble_strategy(&signals);
        assert_eq!(rec.phase, CampaignPhase::Bootstrap);
        assert_eq!(rec.schedule, PowerScheduleChoice::Explore);
        assert!(rec.weights.dict > rec.weights.havoc);
        assert!(rec.weights.grammar > rec.weights.havoc);
    }

    #[test]
    fn directed_targets_choose_directed() {
        let signals = EnsembleSignals {
            elapsed_secs: 200,
            has_directed_targets: true,
            saturation_ratio: 0.40,
            ..base_signals()
        };
        let rec = select_ensemble_strategy(&signals);
        assert_eq!(rec.phase, CampaignPhase::DirectedExploitation);
        assert_eq!(rec.schedule, PowerScheduleChoice::Directed);
        assert!(rec.weights.i2s >= rec.weights.dict);
    }

    #[test]
    fn saturation_or_plateau_chooses_coe() {
        let high_sat = EnsembleSignals {
            elapsed_secs: 300,
            saturation_ratio: 0.95,
            ..base_signals()
        };
        let rec_sat = select_ensemble_strategy(&high_sat);
        assert_eq!(rec_sat.phase, CampaignPhase::Saturation);
        assert_eq!(rec_sat.schedule, PowerScheduleChoice::Coe);

        let plateau = EnsembleSignals {
            elapsed_secs: 300,
            plateau_secs: 700,
            saturation_ratio: 0.40,
            ..base_signals()
        };
        let rec_plateau = select_ensemble_strategy(&plateau);
        assert_eq!(rec_plateau.phase, CampaignPhase::Saturation);
        assert_eq!(rec_plateau.schedule, PowerScheduleChoice::Coe);
    }

    #[test]
    fn bloat_triggers_cmin() {
        let signals = EnsembleSignals {
            corpus_bloat_ratio: 0.45,
            ..base_signals()
        };
        let rec = select_ensemble_strategy(&signals);
        assert!(rec.trigger_cmin);

        let no_bloat = ensemble_signals_with_bloat(0.20);
        let rec_no = select_ensemble_strategy(&no_bloat);
        assert!(!rec_no.trigger_cmin);
    }

    fn ensemble_signals_with_bloat(bloat: f64) -> EnsembleSignals {
        EnsembleSignals {
            corpus_bloat_ratio: bloat,
            ..base_signals()
        }
    }

    #[test]
    fn weights_always_sum_to_one_even_on_nan() {
        let signals = EnsembleSignals {
            elapsed_secs: 5,
            plateau_secs: 0,
            corpus_bloat_ratio: f64::NAN,
            saturation_ratio: f64::INFINITY,
            has_directed_targets: false,
            has_grammar: true,
        };
        let rec = select_ensemble_strategy(&signals);
        let sum = rec.weights.havoc + rec.weights.i2s + rec.weights.dict + rec.weights.grammar;
        assert!((sum - 1.0).abs() < 1e-6, "sum was {sum}");
        assert!(rec.weights.havoc.is_finite() && rec.weights.havoc >= 0.0);
        assert!(rec.weights.i2s.is_finite() && rec.weights.i2s >= 0.0);
        assert!(rec.weights.dict.is_finite() && rec.weights.dict >= 0.0);
        assert!(rec.weights.grammar.is_finite() && rec.weights.grammar >= 0.0);

        let negative = EnsembleSignals {
            saturation_ratio: -5.0,
            corpus_bloat_ratio: 7.0,
            ..base_signals()
        };
        let rec_neg = select_ensemble_strategy(&negative);
        let sum_neg = rec_neg.weights.havoc
            + rec_neg.weights.i2s
            + rec_neg.weights.dict
            + rec_neg.weights.grammar;
        assert!((sum_neg - 1.0).abs() < 1e-6, "sum was {sum_neg}");
    }
}