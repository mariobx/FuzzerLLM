#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::fmt::Write;

fn default_ddmin_steps() -> usize {
    128
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeaderDdminConfig {
    #[serde(default)]
    pub preserve_prefix_len: usize,
    #[serde(default = "default_ddmin_steps")]
    pub max_steps: usize,
}

impl Default for HeaderDdminConfig {
    fn default() -> Self {
        Self {
            preserve_prefix_len: 0,
            max_steps: default_ddmin_steps(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HeaderDdminReport {
    pub original_len: usize,
    pub minimized_len: usize,
    pub preserved_prefix_len: usize,
    pub reduction_pct: f64,
    pub steps_executed: usize,
    pub minimized_hex: String,
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn build_report(
    original_len: usize,
    best: &[u8],
    preserved_prefix_len: usize,
    steps_executed: usize,
) -> HeaderDdminReport {
    let reduction_pct = if original_len == 0 {
        0.0
    } else {
        ((original_len - best.len()) as f64 / original_len as f64) * 100.0
    };
    HeaderDdminReport {
        original_len,
        minimized_len: best.len(),
        preserved_prefix_len,
        reduction_pct,
        steps_executed,
        minimized_hex: encode_hex(best),
    }
}

pub fn minimize_preserving_header<F>(
    input: &[u8],
    cfg: &HeaderDdminConfig,
    predicate: F,
) -> (Vec<u8>, HeaderDdminReport)
where
    F: Fn(&[u8]) -> bool,
{
    let prefix_len = cfg.preserve_prefix_len.min(input.len());
    let max_steps = cfg.max_steps.clamp(1, 512);
    let prefix = &input[..prefix_len];
    let tail = &input[prefix_len..];

    if tail.is_empty() || !predicate(input) {
        return (
            input.to_vec(),
            build_report(input.len(), input, prefix_len, 0),
        );
    }

    let mut best_tail: Vec<u8> = tail.to_vec();
    let mut steps = 0usize;
    let mut granularity = 2usize;

    while !best_tail.is_empty() && steps < max_steps && granularity > 1 {
        if granularity > best_tail.len() {
            granularity = best_tail.len().max(2);
        }
        let chunk_len = best_tail.len().div_ceil(granularity);
        let mut reduced = false;
        let cur_gran = granularity;

        for i in 0..cur_gran {
            if steps >= max_steps {
                break;
            }
            let start = i * chunk_len;
            if start >= best_tail.len() {
                break;
            }
            let end = (start + chunk_len).min(best_tail.len());

            let mut candidate = Vec::with_capacity(prefix.len() + best_tail.len() - (end - start));
            candidate.extend_from_slice(prefix);
            candidate.extend_from_slice(&best_tail[..start]);
            candidate.extend_from_slice(&best_tail[end..]);
            steps += 1;

            if predicate(&candidate) {
                best_tail.drain(start..end);
                granularity = granularity.saturating_sub(1).max(2);
                reduced = true;
                break;
            }
        }

        if !reduced {
            if granularity >= best_tail.len() {
                break;
            }
            granularity = (granularity * 2).min(best_tail.len());
        }
    }

    let mut best = Vec::with_capacity(prefix.len() + best_tail.len());
    best.extend_from_slice(prefix);
    best.extend_from_slice(&best_tail);

    let report = build_report(input.len(), &best, prefix_len, steps);
    (best, report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_magic_prefix_while_minimizing_tail() {
        let mut input = Vec::new();
        input.extend_from_slice(b"\x7fTLV");
        input.extend_from_slice(&[0xAA; 60]);
        input.extend_from_slice(&[0xDE, 0xAD]);
        assert_eq!(input.len(), 66);

        let cfg = HeaderDdminConfig {
            preserve_prefix_len: 4,
            max_steps: 256,
        };
        let (minimized, report) = minimize_preserving_header(&input, &cfg, |candidate| {
            candidate.starts_with(b"\x7fTLV")
                && candidate[4..].contains(&0xDE)
                && candidate[4..].contains(&0xAD)
        });

        assert!(minimized.starts_with(b"\x7fTLV"));
        assert_eq!(&minimized[4..], &[0xDE, 0xAD]);
        assert_eq!(report.preserved_prefix_len, 4);
        assert_eq!(report.original_len, 66);
        assert_eq!(report.minimized_len, minimized.len());
        assert!(report.reduction_pct > 0.0);
        assert_eq!(report.minimized_hex, "7f544c56dead");
    }

    #[test]
    fn handles_prefix_covering_whole_input() {
        let input = b"\x7fTLVpayload";
        let cfg = HeaderDdminConfig {
            preserve_prefix_len: 64,
            max_steps: 32,
        };
        let (minimized, report) = minimize_preserving_header(input, &cfg, |_| true);

        assert_eq!(minimized, input);
        assert_eq!(report.preserved_prefix_len, input.len());
        assert_eq!(report.minimized_len, input.len());
        assert_eq!(report.reduction_pct, 0.0);
        assert_eq!(report.steps_executed, 0);
    }

    #[test]
    fn handles_failing_baseline_predicate() {
        let input = b"\x7fTLVsomepayload";
        let cfg = HeaderDdminConfig {
            preserve_prefix_len: 1,
            max_steps: 32,
        };
        let (minimized, report) = minimize_preserving_header(input, &cfg, |_| false);

        assert_eq!(minimized, input);
        assert_eq!(report.reduction_pct, 0.0);
        assert_eq!(report.steps_executed, 0);
        assert_eq!(report.preserved_prefix_len, 1);
    }

    #[test]
    fn enforces_max_steps_cap() {
        let input: Vec<u8> = (0u8..64).collect();
        let cfg = HeaderDdminConfig {
            preserve_prefix_len: 0,
            max_steps: 2,
        };
        let (minimized, report) = minimize_preserving_header(&input, &cfg, |_| true);

        assert!(report.steps_executed <= 2);
        assert_eq!(report.original_len, 64);
        assert_eq!(report.minimized_len, minimized.len());
    }

    #[test]
    fn handles_empty_input_without_panic() {
        let cfg = HeaderDdminConfig::default();
        let (minimized, report) = minimize_preserving_header(&[], &cfg, |_| true);

        assert!(minimized.is_empty());
        assert_eq!(report.original_len, 0);
        assert_eq!(report.minimized_len, 0);
        assert_eq!(report.reduction_pct, 0.0);
        assert_eq!(report.steps_executed, 0);
        assert_eq!(report.minimized_hex, "");
    }
}