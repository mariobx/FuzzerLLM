#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaintKind {
    Invariant,
    Sensitive,
    Structural,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaintRange {
    pub start: usize,
    pub end: usize,
    pub kind: TaintKind,
}

fn default_max_iters() -> usize {
    64
}

fn default_seed() -> u64 {
    0x5eed_cafe_1234_5678
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ColorizeConfig {
    #[serde(default = "default_max_iters")]
    pub max_iters: usize,
    #[serde(default = "default_seed")]
    pub seed: u64,
}

impl Default for ColorizeConfig {
    fn default() -> Self {
        Self {
            max_iters: default_max_iters(),
            seed: default_seed(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ColorizeReport {
    pub input_len: usize,
    pub taint_ranges: Vec<TaintRange>,
    pub taint_ratio: f64,
    pub flips_executed: usize,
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

    fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.state = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn next_byte(&mut self) -> u8 {
        (self.next_u64() >> 32) as u8
    }

    fn next_replacement(&mut self, original: u8) -> u8 {
        let mut candidate = self.next_byte();
        if candidate == original {
            candidate = candidate.wrapping_add(1);
            if candidate == original {
                candidate = original.wrapping_add(2);
            }
        }
        candidate
    }
}

fn is_structural_byte(byte: u8) -> bool {
    matches!(
        byte,
        b'{' | b'}' | b'[' | b']' | b':' | b',' | b'<' | b'>' | b'\n' | 0x00 | 0x7f
    )
}

fn coalesce_ranges(len: usize, kinds: &[Option<TaintKind>]) -> Vec<TaintRange> {
    let mut sorted: Vec<TaintRange> = Vec::new();
    let mut start = 0usize;
    let mut current: Option<TaintKind> = None;
    for (index, slot) in kinds.iter().take(len).enumerate() {
        let kind = slot.unwrap_or(TaintKind::Sensitive);
        if current.is_none() {
            current = Some(kind);
            start = index;
        } else if current != Some(kind) {
            if let Some(prev) = current {
                sorted.push(TaintRange {
                    start,
                    end: index,
                    kind: prev,
                });
            }
            current = Some(kind);
            start = index;
        }
    }
    if let Some(prev) = current {
        sorted.push(TaintRange {
            start,
            end: len,
            kind: prev,
        });
    }
    sorted
}

pub fn colorize_input<F>(
    input: &[u8],
    baseline_hash: u64,
    cfg: &ColorizeConfig,
    eval: F,
) -> ColorizeReport
where
    F: Fn(&[u8]) -> u64,
{
    let len = input.len();
    if len == 0 {
        return ColorizeReport {
            input_len: 0,
            taint_ranges: Vec::new(),
            taint_ratio: 0.0,
            flips_executed: 0,
        };
    }

    let max_iters = cfg.max_iters.clamp(1, 512);
    let mut rng = XorShift64Star::new(cfg.seed | 1);
    let mut kinds: Vec<Option<TaintKind>> = vec![None; len];
    let mut queue: Vec<(usize, usize)> = vec![(0, len)];
    let mut flips_executed = 0usize;
    let mut candidate: Vec<u8> = input.to_vec();

    while flips_executed < max_iters {
        let (start, end) = match queue.pop() {
            Some(range) => range,
            None => break,
        };
        if start >= end || end > len {
            continue;
        }
        for (offset, slot) in candidate[start..end].iter_mut().enumerate() {
            let index = start + offset;
            *slot = rng.next_replacement(input[index]);
        }
        let hash = eval(&candidate);
        flips_executed += 1;
        candidate[start..end].copy_from_slice(&input[start..end]);

        if hash == baseline_hash {
            for slot in kinds[start..end].iter_mut() {
                *slot = Some(TaintKind::Invariant);
            }
        } else if end - start == 1 {
            let byte = input[start];
            kinds[start] = Some(if is_structural_byte(byte) {
                TaintKind::Structural
            } else {
                TaintKind::Sensitive
            });
        } else {
            let mid = start + (end - start) / 2;
            if mid > start && mid < end {
                queue.push((mid, end));
                queue.push((start, mid));
            }
        }
    }

    for slot in kinds.iter_mut() {
        if slot.is_none() {
            *slot = Some(TaintKind::Sensitive);
        }
    }

    let taint_ranges = coalesce_ranges(len, &kinds);
    let tainted_bytes: usize = taint_ranges
        .iter()
        .filter(|range| {
            matches!(
                range.kind,
                TaintKind::Sensitive | TaintKind::Structural
            )
        })
        .map(|range| range.end - range.start)
        .sum();
    let ratio = (tainted_bytes as f64 / len as f64).clamp(0.0, 1.0);

    ColorizeReport {
        input_len: len,
        taint_ranges,
        taint_ratio: ratio,
        flips_executed,
    }
}

pub fn build_taint_mask(report: &ColorizeReport) -> Vec<bool> {
    let mut mask = vec![false; report.input_len];
    for range in &report.taint_ranges {
        let preserve = matches!(
            range.kind,
            TaintKind::Sensitive | TaintKind::Structural
        );
        let end = range.end.min(report.input_len);
        for slot in mask.iter_mut().take(end).skip(range.start) {
            *slot = preserve;
        }
    }
    mask
}

pub fn default_demo_eval(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    let prime: u64 = 0x0000_0100_0000_01b3;

    let header_len = bytes.len().min(4);
    for byte in &bytes[..header_len] {
        hash ^= *byte as u64;
        hash = hash.wrapping_mul(prime);
    }

    for byte in bytes {
        if matches!(
            *byte,
            b'{' | b'}' | b':' | b'=' | b'<' | b'>' | 0x00
        ) {
            hash ^= *byte as u64;
            hash = hash.wrapping_mul(prime);
        }
    }

    hash = hash.wrapping_mul(prime);
    hash
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_and_single_byte_inputs() {
        let cfg = ColorizeConfig::default();
        let empty = colorize_input(&[], 42, &cfg, default_demo_eval);
        assert_eq!(empty.input_len, 0);
        assert!(empty.taint_ranges.is_empty());
        assert_eq!(empty.taint_ratio, 0.0);
        assert_eq!(empty.flips_executed, 0);

        let one = *b"a";
        let baseline = default_demo_eval(&one);
        let report = colorize_input(&one, baseline, &cfg, default_demo_eval);
        assert_eq!(report.input_len, 1);
        assert_eq!(report.taint_ranges.len(), 1);
        assert_eq!(report.taint_ranges[0].start, 0);
        assert_eq!(report.taint_ranges[0].end, 1);
        assert_eq!(report.taint_ranges[0].kind, TaintKind::Sensitive);
        assert_eq!(report.taint_ratio, 1.0);
        assert!(report.flips_executed <= 64);
    }

    #[test]
    fn header_sensitive_vs_invariant_payload_separation() {
        let input = b"abCDpayloadbodytext";
        let baseline = default_demo_eval(input);
        let cfg = ColorizeConfig::default();
        let report = colorize_input(input, baseline, &cfg, default_demo_eval);

        let mask = build_taint_mask(&report);
        assert_eq!(mask.len(), input.len());
        for (index, item) in mask.iter().enumerate().take(4) {
            assert!(*item, "header byte {index} should be tainted");
        }
        for (index, item) in mask.iter().enumerate().take(input.len()).skip(4) {
            assert!(
                !*item,
                "payload byte {index} should be invariant"
            );
        }
    }

    #[test]
    fn deterministic_repeatability_under_fixed_seed() {
        let input = b"head-MIDDLE-bytes{}:<>";
        let baseline = default_demo_eval(input);
        let cfg = ColorizeConfig {
            max_iters: 40,
            seed: 0xdead_beef_0000_1234,
        };
        let first = colorize_input(input, baseline, &cfg, default_demo_eval);
        let second = colorize_input(input, baseline, &cfg, default_demo_eval);
        assert_eq!(first, second);
    }

    #[test]
    fn build_taint_mask_length_and_semantics() {
        let input = b"abcd{payload}";
        let baseline = default_demo_eval(input);
        let cfg = ColorizeConfig::default();
        let report = colorize_input(input, baseline, &cfg, default_demo_eval);
        let mask = build_taint_mask(&report);
        assert_eq!(mask.len(), input.len());

        let mut reconstructed = vec![false; input.len()];
        for range in &report.taint_ranges {
            let preserve = matches!(
                range.kind,
                TaintKind::Sensitive | TaintKind::Structural
            );
            for slot in reconstructed.iter_mut().take(range.end).skip(range.start) {
                *slot = preserve;
            }
        }
        assert_eq!(mask, reconstructed);

        let structural_positions: Vec<usize> = input
            .iter()
            .enumerate()
            .filter(|(_, b)| **b == b'{' || **b == b'}')
            .map(|(i, _)| i)
            .collect();
        for pos in structural_positions {
            assert!(mask[pos], "structural byte at {pos} should be preserved");
        }
    }

    #[test]
    fn max_iters_budget_enforcement() {
        let input = b"0123456789abcdef";
        let baseline = default_demo_eval(input);
        let cfg_low = ColorizeConfig {
            max_iters: 3,
            seed: 7,
        };
        let low = colorize_input(input, baseline, &cfg_low, default_demo_eval);
        assert!(low.flips_executed <= 3);

        let cfg_zero = ColorizeConfig {
            max_iters: 0,
            seed: 7,
        };
        let zero = colorize_input(input, baseline, &cfg_zero, default_demo_eval);
        assert_eq!(zero.flips_executed, 1);

        let cfg_high = ColorizeConfig {
            max_iters: 10_000,
            seed: 7,
        };
        let high = colorize_input(input, baseline, &cfg_high, default_demo_eval);
        assert!(high.flips_executed <= 512);
    }
}