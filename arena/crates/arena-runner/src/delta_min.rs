#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MinimizationResult {
    pub minimized: Vec<u8>,
    pub steps_used: usize,
    pub original_len: usize,
    pub minimized_len: usize,
    pub exhausted_budget: bool,
}

/// Partition `len` into `n` contiguous chunks; last chunk may be shorter.
fn chunk_bounds(len: usize, n: usize) -> Vec<(usize, usize)> {
    let mut bounds = Vec::with_capacity(n);
    if n == 0 || len == 0 {
        return bounds;
    }
    let mut start = 0usize;
    for i in 0..n {
        let remaining = len - start;
        let parts_left = n - i;
        let size = remaining.div_ceil(parts_left);
        let end = if i + 1 == n { len } else { (start + size).min(len) };
        bounds.push((start, end));
        start = end;
        if start >= len {
            break;
        }
    }
    bounds
}

pub fn ddmin<F>(input: &[u8], step_budget: usize, mut still_triggers: F) -> MinimizationResult
where
    F: FnMut(&[u8]) -> bool,
{
    let original_len = input.len();
    let mut current = input.to_vec();
    let mut n: usize = 2;
    let mut steps: usize = 0;
    let mut exhausted_budget = false;

    if current.is_empty() {
        return MinimizationResult {
            minimized: current.clone(),
            steps_used: 0,
            original_len,
            minimized_len: current.len(),
            exhausted_budget: false,
        };
    }
    if step_budget == 0 {
        return MinimizationResult {
            minimized: current.clone(),
            steps_used: 0,
            original_len,
            minimized_len: current.len(),
            exhausted_budget: true,
        };
    }

    'outer: while current.len() >= 2 && steps < step_budget {
        let eff_n = n.min(current.len());
        let bounds = chunk_bounds(current.len(), eff_n);
        let mut reduced = false;

        // 1. Try reducing to any single chunk.
        for &(s, e) in &bounds {
            if steps >= step_budget {
                exhausted_budget = true;
                break 'outer;
            }
            let chunk = &current[s..e];
            steps += 1;
            if still_triggers(chunk) {
                current = chunk.to_vec();
                n = 2;
                reduced = true;
                break;
            }
        }
        if reduced {
            continue;
        }

        // 2. Try complements.
        for &(s, e) in &bounds {
            if steps >= step_budget {
                exhausted_budget = true;
                break 'outer;
            }
            let mut complement = Vec::with_capacity(current.len() - (e - s));
            complement.extend_from_slice(&current[..s]);
            complement.extend_from_slice(&current[e..]);
            steps += 1;
            if still_triggers(&complement) {
                current = complement;
                n = n.saturating_sub(1).max(2);
                reduced = true;
                break;
            }
        }
        if reduced {
            continue;
        }

        // 3. Increase granularity.
        if n < current.len() {
            n = (n * 2).min(current.len());
        } else {
            break;
        }
    }

    // Final empty-input check.
    if current.len() == 1 {
        if steps < step_budget {
            steps += 1;
            if still_triggers(&[]) {
                current.clear();
            }
        } else {
            exhausted_budget = true;
        }
    }

    MinimizationResult {
        minimized_len: current.len(),
        minimized: current,
        steps_used: steps,
        original_len,
        exhausted_budget,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn minimizes_to_exact_crash_marker() {
        let mut payload = vec![b'A'; 128];
        payload[60..65].copy_from_slice(b"CRASH");
        let result = ddmin(&payload, 10_000, |cand| cand.windows(5).any(|w| w == b"CRASH"));
        assert_eq!(result.minimized, b"CRASH");
        assert_eq!(result.minimized_len, 5);
        assert_eq!(result.original_len, 128);
        assert!(!result.exhausted_budget);
    }

    #[test]
    fn minimizes_non_contiguous_two_byte_trigger() {
        let mut payload = vec![b'z'; 64];
        payload[10] = b'X';
        payload[50] = b'Y';
        let result = ddmin(&payload, 10_000, |cand| {
            cand.contains(&b'X') && cand.contains(&b'Y')
        });
        assert_eq!(result.minimized.len(), 2);
        assert_eq!(result.minimized, b"XY");
        assert!(!result.exhausted_budget);
    }

    #[test]
    fn strict_step_budget_halts_early() {
        let payload = vec![b'D'; 100];
        let result = ddmin(&payload, 3, |_cand| false);
        assert!(result.exhausted_budget);
        assert!(result.steps_used <= 3);
    }

    #[test]
    fn empty_input_is_safe() {
        let result = ddmin(&[], 100, |_cand| true);
        assert!(result.minimized.is_empty());
        assert_eq!(result.steps_used, 0);
        assert_eq!(result.original_len, 0);
        assert_eq!(result.minimized_len, 0);
        assert!(!result.exhausted_budget);
    }

    #[test]
    fn always_true_predicate_reduces_to_empty() {
        let payload = vec![b'Q'; 32];
        let result = ddmin(&payload, 10_000, |_cand| true);
        assert!(result.minimized.is_empty());
        assert_eq!(result.minimized_len, 0);
        assert!(!result.exhausted_budget);
    }
}