#![forbid(unsafe_code)]

//! M676: Taint-Aware Hybrid Dictionary and Framing Crossover Engine.

use serde::{Deserialize, Serialize};

use crate::colorization::{
    build_taint_mask, colorize_input, default_demo_eval, ColorizeConfig,
};
use crate::dict_auto_miner::mine_dictionary_tokens;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridCrossoverConfig {
    #[serde(default = "default_hc_seed")]
    pub seed: u64,
    #[serde(default = "default_hc_max_bytes")]
    pub max_output_bytes: usize,
    #[serde(default = "default_hc_max_iters")]
    pub colorize_iters: usize,
}

fn default_hc_seed() -> u64 {
    0x4859_4252_4944_0001
}

fn default_hc_max_bytes() -> usize {
    2048
}

fn default_hc_max_iters() -> usize {
    48
}

impl Default for HybridCrossoverConfig {
    fn default() -> Self {
        Self {
            seed: default_hc_seed(),
            max_output_bytes: default_hc_max_bytes(),
            colorize_iters: default_hc_max_iters(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HybridCrossoverReport {
    pub original_len: usize,
    pub mutated_len: usize,
    pub invariant_bytes_count: usize,
    pub preserved_sensitive_bytes: usize,
    pub token_injected: bool,
    pub spliced_from_donor: bool,
    pub mutated_hex: String,
}

struct XorShift64Star {
    state: u64,
}

impl XorShift64Star {
    fn new(seed: u64) -> Self {
        Self {
            state: seed | 1,
        }
    }

    fn next(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.state = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn next_below(&mut self, bound: usize) -> usize {
        if bound == 0 {
            0
        } else {
            (self.next() % bound as u64) as usize
        }
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn decode_token_hex(token_hex: &str) -> Vec<u8> {
    if !token_hex.len().is_multiple_of(2) {
        return Vec::new();
    }
    let raw = token_hex.as_bytes();
    let (chunks, _) = raw.as_chunks::<2>();
    let mut out = Vec::with_capacity(chunks.len());
    for chunk in chunks {
        let hi = (chunk[0] as char).to_digit(16);
        let lo = (chunk[1] as char).to_digit(16);
        if let (Some(h), Some(l)) = (hi, lo) {
            out.push(((h << 4) | l) as u8);
        }
    }
    out
}

pub fn taint_aware_crossover(
    parent: &[u8],
    donor: &[u8],
    cfg: &HybridCrossoverConfig,
) -> (Vec<u8>, HybridCrossoverReport) {
    let original_len = parent.len();
    let max_bytes = cfg.max_output_bytes.clamp(16, 4096);

    let baseline = default_demo_eval(parent);
    let col_config = ColorizeConfig {
        max_iters: cfg.colorize_iters,
        seed: cfg.seed,
    };
    let col_report = colorize_input(parent, baseline, &col_config, default_demo_eval);
    let mask = build_taint_mask(&col_report);

    let sensitive_count = mask.iter().filter(|&&m| m).count();
    let invariant_count = mask.len().saturating_sub(sensitive_count);

    let mut out = parent.to_vec();
    let tokens = mine_dictionary_tokens(donor, 16).entries;
    let mut rng = XorShift64Star::new(cfg.seed | 1);

    let mut token_injected = false;
    let mut spliced_from_donor = false;

    if !out.is_empty() && invariant_count > 0 {
        let mut spans: Vec<(usize, usize)> = Vec::new();
        let mut start: Option<usize> = None;
        for (i, &sensitive) in mask.iter().enumerate() {
            if !sensitive {
                if start.is_none() {
                    start = Some(i);
                }
            } else if let Some(s) = start.take() {
                spans.push((s, i));
            }
        }
        if let Some(s) = start {
            spans.push((s, mask.len()));
        }

        if let Some((span_start, span_end)) = spans.get(rng.next_below(spans.len())).copied() {
            let span_len = span_end - span_start;
            let done = if !tokens.is_empty() && span_len >= 2 {
                let token = &tokens[rng.next_below(tokens.len())];
                let tb = decode_token_hex(&token.token_hex);
                if !tb.is_empty() && tb.len() <= span_len {
                    let offset = span_start + rng.next_below(span_len - tb.len() + 1);
                    out[offset..offset + tb.len()].copy_from_slice(&tb);
                    token_injected = true;
                    true
                } else {
                    false
                }
            } else {
                false
            };

            if !done && !donor.is_empty() && span_len >= 1 {
                let dl = donor.len();
                let blen = 1 + rng.next_below(span_len.min(dl).max(1));
                let dstart = rng.next_below(dl.saturating_sub(blen) + 1);
                let ostart = span_start + rng.next_below(span_len - blen + 1);
                out[ostart..ostart + blen].copy_from_slice(&donor[dstart..dstart + blen]);
                spliced_from_donor = true;
            }
        }
    }

    while out.len() > max_bytes {
        let mut removed = false;
        for i in (0..out.len()).rev() {
            if !mask.get(i).copied().unwrap_or(false) {
                out.remove(i);
                removed = true;
                break;
            }
        }
        if !removed {
            break;
        }
    }
    out.truncate(max_bytes);

    let mutated_len = out.len();
    let preserved_sensitive_bytes = if mutated_len == original_len {
        mask.iter().filter(|&&m| m).count()
    } else {
        original_len.min(mutated_len)
    };

    let report = HybridCrossoverReport {
        original_len,
        mutated_len,
        invariant_bytes_count: invariant_count,
        preserved_sensitive_bytes,
        token_injected,
        spliced_from_donor,
        mutated_hex: hex_encode(&out),
    };

    (out, report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_sensitive_header_bytes() {
        let parent = b"GET /api/users/12345 HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let donor = b"PATCH /admin/config/v2?mode=debug&token=abc HTTP/1.1\r\n";
        let cfg = HybridCrossoverConfig::default();

        let baseline = default_demo_eval(parent);
        let col_report = colorize_input(
            parent,
            baseline,
            &ColorizeConfig {
                max_iters: cfg.colorize_iters,
                seed: cfg.seed,
            },
            default_demo_eval,
        );
        let mask = build_taint_mask(&col_report);

        let (mutated, report) = taint_aware_crossover(parent, donor, &cfg);

        assert_eq!(report.original_len, parent.len());
        assert!(report.invariant_bytes_count > 0);
        assert_eq!(mutated.len(), report.mutated_len);

        let mut any_invariant_changed = false;
        for i in 0..mutated.len().min(mask.len()) {
            if mask[i] {
                assert_eq!(mutated[i], parent[i], "sensitive byte {} modified", i);
            } else if mutated[i] != parent[i] {
                any_invariant_changed = true;
            }
        }
        assert!(any_invariant_changed, "expected an invariant byte to change");
    }

    #[test]
    fn injects_mined_token_from_donor() {
        let parent = b"request body payload data with invariant region";
        let donor = b"magic=\"MAGIC_CONST\" token=\"tok_abcd1234\"\x00\x01\x02";
        let cfg = HybridCrossoverConfig {
            seed: 0x1234_5678_9abc_def1,
            max_output_bytes: 2048,
            colorize_iters: 48,
        };

        let tokens = mine_dictionary_tokens(donor, 16).entries;
        assert!(!tokens.is_empty(), "donor should yield tokens");

        let (mutated, report) = taint_aware_crossover(parent, donor, &cfg);
        assert_eq!(report.mutated_len, mutated.len());
        assert!(report.token_injected || report.spliced_from_donor);
        if report.token_injected {
            let contains_token = tokens.iter().any(|t| {
                let tb = decode_token_hex(&t.token_hex);
                !tb.is_empty() && mutated.windows(tb.len()).any(|w| w == tb.as_slice())
            });
            assert!(contains_token, "injected token should appear in output");
        }
    }

    #[test]
    fn handles_empty_all_sensitive_and_cap() {
        let cfg = HybridCrossoverConfig::default();

        let (empty_out, empty_report) = taint_aware_crossover(&[], b"donor", &cfg);
        assert!(empty_out.is_empty());
        assert_eq!(empty_report.original_len, 0);
        assert_eq!(empty_report.mutated_len, 0);

        let sensitive = b"GET / HTTP/1.1\r\nHost: x\r\n";
        let baseline = default_demo_eval(sensitive);
        let col_report = colorize_input(
            sensitive,
            baseline,
            &ColorizeConfig {
                max_iters: cfg.colorize_iters,
                seed: cfg.seed,
            },
            default_demo_eval,
        );
        let mask = build_taint_mask(&col_report);
        if mask.iter().all(|&m| m) {
            let (out, report) = taint_aware_crossover(sensitive, b"donor bytes", &cfg);
            assert_eq!(out, sensitive.to_vec());
            assert_eq!(report.invariant_bytes_count, 0);
        }

        let big: Vec<u8> = (0..5000u32).map(|i| (i % 251) as u8).collect();
        let donor: Vec<u8> = (0..200u32).map(|i| (i % 197) as u8).collect();
        let cap_cfg = HybridCrossoverConfig {
            max_output_bytes: 4096,
            ..cfg
        };
        let (out, report) = taint_aware_crossover(&big, &donor, &cap_cfg);
        assert!(out.len() <= 4096);
        assert_eq!(report.mutated_len, out.len());
    }

    #[test]
    fn deterministic_under_fixed_seed() {
        let parent = b"POST /submit HTTP/1.1\r\nContent-Length: 12\r\n\r\npadding!";
        let donor = b"token=\"abc123\" magic=0xDEADBEEF framing";
        let cfg = HybridCrossoverConfig {
            seed: 0xCAFE_BABE_0000_0001,
            max_output_bytes: 2048,
            colorize_iters: 48,
        };

        let (out_a, rep_a) = taint_aware_crossover(parent, donor, &cfg);
        let (out_b, rep_b) = taint_aware_crossover(parent, donor, &cfg);

        assert_eq!(out_a, out_b);
        assert_eq!(rep_a, rep_b);
    }

    #[test]
    fn e2e_chain_colorize_crossover_feedback_cmin_stopping() {
        use crate::corpus_cmin::{distill_corpus_cmin, CminSeed, CminTieBreak};
        use crate::coverage_feedback::VirginCoverageMap;
        use crate::stopping_rule::{evaluate_stopping_rule, StoppingDecision, StoppingInput};

        let parent = b"GET /api/items/42?sort=asc HTTP/1.1\r\nHost: svc.local\r\n\r\nbodydata";
        let donor = b"MAGIC=\x00\x01\x02 TOKEN=\"tok_zzz999\" PATH=/admin/debug\r\n";

        let cfg = HybridCrossoverConfig::default();
        let (mutated, report) = taint_aware_crossover(parent, donor, &cfg);
        assert_eq!(report.mutated_len, mutated.len());

        let mut feedback = VirginCoverageMap::new();
        let parent_hits: Vec<(u32, u8)> = vec![(1, 1), (2, 1), (3, 1)];
        let mutated_hits: Vec<(u32, u8)> = vec![(1, 1), (2, 2), (4, 1)];
        let baseline_delta = feedback.evaluate_and_merge(&parent_hits);
        assert!(baseline_delta.new_edges >= 1);
        let mutated_delta = feedback.evaluate_and_merge(&mutated_hits);
        assert!(mutated_delta.is_interesting);

        let corpus: Vec<Vec<u8>> = vec![parent.to_vec(), mutated.clone()];
        let seeds: Vec<CminSeed> = corpus
            .iter()
            .enumerate()
            .map(|(i, data)| {
                let edges = if i == 0 {
                    parent_hits.iter().map(|&(e, _)| e).collect()
                } else {
                    mutated_hits.iter().map(|&(e, _)| e).collect()
                };
                CminSeed {
                    seed_id: format!("seed-{i}"),
                    size_bytes: data.len(),
                    exec_us: 100,
                    edges,
                }
            })
            .collect();

        let cmin = distill_corpus_cmin(&seeds, CminTieBreak::Size);
        assert!(!cmin.kept_seed_ids.is_empty());
        assert_eq!(cmin.preserved_edges, cmin.total_unique_edges);

        let distilled: Vec<Vec<u8>> = cmin
            .kept_seed_ids
            .iter()
            .filter_map(|id| id.strip_prefix("seed-"))
            .filter_map(|idx| idx.parse::<usize>().ok())
            .filter_map(|idx| corpus.get(idx).cloned())
            .collect();
        assert!(!distilled.is_empty());

        let stopping = evaluate_stopping_rule(&StoppingInput {
            observed_edges: mutated_delta.total_observed_edges as u64,
            total_execs: seeds.len() as u64,
            elapsed_secs: 10,
            budget_secs: 3600,
            recent_edges_gained: mutated_delta.new_edges as u64,
            recent_window_secs: 300,
            plateau_secs: 0,
            singletons_f1: 0,
            unique_crashes: 0,
        });
        assert!(stopping.good_turing_p0.is_finite());
        assert!(stopping.budget_used_pct <= 100.0);
        assert_eq!(stopping.decision, StoppingDecision::Continue);
    }
}