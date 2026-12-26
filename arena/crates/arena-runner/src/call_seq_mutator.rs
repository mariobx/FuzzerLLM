#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SeqMutationOp {
    InsertCall,
    DeleteCall,
    SwapCalls,
    MutateArg,
    SpliceSubseq,
}

impl SeqMutationOp {
    const ALL: [SeqMutationOp; 5] = [
        SeqMutationOp::InsertCall,
        SeqMutationOp::DeleteCall,
        SeqMutationOp::SwapCalls,
        SeqMutationOp::MutateArg,
        SeqMutationOp::SpliceSubseq,
    ];
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallArg {
    pub kind: String,
    pub value_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallStep {
    pub op_name: String,
    pub args: Vec<CallArg>,
    pub produces_handle: Option<String>,
    pub consumes_handle: Option<String>,
}

fn default_max_steps() -> usize {
    64
}

fn default_max_arg_bytes() -> usize {
    512
}

fn default_seed() -> u64 {
    0x5eed_cafe
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallSeqConfig {
    #[serde(default = "default_max_steps")]
    pub max_steps: usize,
    #[serde(default = "default_max_arg_bytes")]
    pub max_arg_bytes: usize,
    #[serde(default = "default_seed")]
    pub seed: u64,
    #[serde(default)]
    pub ops: Vec<SeqMutationOp>,
}

impl Default for CallSeqConfig {
    fn default() -> Self {
        Self {
            max_steps: default_max_steps(),
            max_arg_bytes: default_max_arg_bytes(),
            seed: default_seed(),
            ops: SeqMutationOp::ALL.to_vec(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallSeqMutateReport {
    pub before_steps: usize,
    pub after_steps: usize,
    pub op_applied: SeqMutationOp,
    pub handle_def_use_valid: bool,
    pub mutated: Vec<CallStep>,
}

pub fn validate_handle_def_use(steps: &[CallStep]) -> bool {
    let mut produced: Vec<&str> = Vec::new();
    for step in steps {
        if let Some(consumes) = step.consumes_handle.as_deref() {
            if !produced.contains(&consumes) {
                return false;
            }
        }
        if let Some(produces) = step.produces_handle.as_deref() {
            produced.push(produces);
        }
    }
    true
}

struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, bound: usize) -> usize {
        if bound == 0 {
            return 0;
        }
        (self.next_u64() % bound as u64) as usize
    }
}

fn noop_step() -> CallStep {
    CallStep {
        op_name: "noop".to_string(),
        args: Vec::new(),
        produces_handle: None,
        consumes_handle: None,
    }
}

fn truncate_hex(s: &mut String, max_chars: usize) {
    if s.len() > max_chars {
        let mut cut = max_chars;
        while cut > 0 && !s.is_char_boundary(cut) {
            cut -= 1;
        }
        s.truncate(cut);
    }
}

const NIBBLE_ALPHABET: &[u8; 16] = b"0123456789abcdef";

fn mutate_hex_value(hex: &str, rng: &mut SplitMix64) -> String {
    let mut chars: Vec<u8> = hex.as_bytes().to_vec();
    if chars.is_empty() {
        return "00".to_string();
    }
    let idx = rng.below(chars.len());
    let pick = NIBBLE_ALPHABET[rng.below(NIBBLE_ALPHABET.len())];
    chars[idx] = pick;
    String::from_utf8_lossy(&chars).into_owned()
}

fn apply_insert_call(
    steps: &[CallStep],
    dict: &[CallStep],
    rng: &mut SplitMix64,
    max_steps: usize,
) -> Vec<CallStep> {
    let mut out = steps.to_vec();
    if out.len() >= max_steps {
        return out;
    }
    let candidate = if dict.is_empty() {
        noop_step()
    } else {
        dict[rng.below(dict.len())].clone()
    };
    let pos = rng.below(out.len() + 1);
    out.insert(pos, candidate);
    out
}

fn apply_delete_call(steps: &[CallStep], rng: &mut SplitMix64) -> Vec<CallStep> {
    let mut out = steps.to_vec();
    if out.len() <= 1 {
        return out;
    }
    let idx = rng.below(out.len());
    out.remove(idx);
    out
}

fn apply_swap_calls(steps: &[CallStep], rng: &mut SplitMix64) -> Vec<CallStep> {
    let mut out = steps.to_vec();
    if out.len() < 2 {
        return out;
    }
    let was_valid = validate_handle_def_use(&out);
    let a = rng.below(out.len());
    let mut b = rng.below(out.len());
    if a == b {
        b = (a + 1) % out.len();
    }
    out.swap(a, b);
    if was_valid && !validate_handle_def_use(&out) {
        out.swap(a, b);
    }
    out
}

fn apply_mutate_arg(
    steps: &[CallStep],
    rng: &mut SplitMix64,
    max_hex_chars: usize,
) -> Vec<CallStep> {
    let mut out = steps.to_vec();
    let candidates: Vec<usize> = out
        .iter()
        .enumerate()
        .filter(|(_, s)| !s.args.is_empty())
        .map(|(i, _)| i)
        .collect();
    if candidates.is_empty() {
        return out;
    }
    let step_idx = candidates[rng.below(candidates.len())];
    let arg_count = out[step_idx].args.len();
    let arg_idx = rng.below(arg_count);
    let current = out[step_idx].args[arg_idx].value_hex.clone();
    let flipped = mutate_hex_value(&current, rng);
    let mut truncated = flipped;
    truncate_hex(&mut truncated, max_hex_chars);
    out[step_idx].args[arg_idx].value_hex = truncated;
    out
}

fn apply_splice_subseq(
    steps: &[CallStep],
    dict: &[CallStep],
    rng: &mut SplitMix64,
    max_steps: usize,
) -> Vec<CallStep> {
    let mut out = steps.to_vec();
    if dict.is_empty() || out.len() >= max_steps {
        return out;
    }
    let remaining = max_steps - out.len();
    let take = 1 + rng.below(2);
    let take = take.min(dict.len()).min(remaining);
    if take == 0 {
        return out;
    }
    let start = rng.below(dict.len() - take + 1);
    let slice = &dict[start..start + take];
    let pos = rng.below(out.len() + 1);
    let mut inserted = Vec::with_capacity(slice.len());
    inserted.extend_from_slice(slice);
    let mut result = Vec::with_capacity(out.len() + inserted.len());
    result.extend_from_slice(&out[..pos]);
    result.extend_from_slice(&inserted);
    result.extend_from_slice(&out[pos..]);
    out = result;
    out
}

pub fn mutate_call_sequence(
    steps: &[CallStep],
    dict: &[CallStep],
    cfg: &CallSeqConfig,
) -> Result<CallSeqMutateReport, String> {
    let max_steps = cfg.max_steps.clamp(1, 256);
    let max_arg_bytes = cfg.max_arg_bytes.clamp(1, 4096);
    let max_hex_chars = max_arg_bytes.saturating_mul(2);

    let seed = cfg.seed ^ (steps.len() as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    let mut rng = SplitMix64::new(seed);

    let op_pool: Vec<SeqMutationOp> = if cfg.ops.is_empty() {
        SeqMutationOp::ALL.to_vec()
    } else {
        cfg.ops.clone()
    };
    let op = op_pool[rng.below(op_pool.len())];

    let before_steps = steps.len();

    let mut mutated: Vec<CallStep> = match op {
        SeqMutationOp::InsertCall => apply_insert_call(steps, dict, &mut rng, max_steps),
        SeqMutationOp::DeleteCall => apply_delete_call(steps, &mut rng),
        SeqMutationOp::SwapCalls => apply_swap_calls(steps, &mut rng),
        SeqMutationOp::MutateArg => apply_mutate_arg(steps, &mut rng, max_hex_chars),
        SeqMutationOp::SpliceSubseq => apply_splice_subseq(steps, dict, &mut rng, max_steps),
    };

    for step in &mut mutated {
        for arg in &mut step.args {
            truncate_hex(&mut arg.value_hex, max_hex_chars);
        }
    }

    if mutated.len() > max_steps {
        mutated.truncate(max_steps);
    }

    let handle_def_use_valid = validate_handle_def_use(&mutated);
    let after_steps = mutated.len();

    Ok(CallSeqMutateReport {
        before_steps,
        after_steps,
        op_applied: op,
        handle_def_use_valid,
        mutated,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn step(name: &str, arg_hex: &str) -> CallStep {
        CallStep {
            op_name: name.to_string(),
            args: vec![CallArg {
                kind: "bytes".to_string(),
                value_hex: arg_hex.to_string(),
            }],
            produces_handle: None,
            consumes_handle: None,
        }
    }

    fn handle_step(
        name: &str,
        produces: Option<&str>,
        consumes: Option<&str>,
    ) -> CallStep {
        CallStep {
            op_name: name.to_string(),
            args: Vec::new(),
            produces_handle: produces.map(|s| s.to_string()),
            consumes_handle: consumes.map(|s| s.to_string()),
        }
    }

    #[test]
    fn determinism_with_identical_seed() {
        let cfg = CallSeqConfig {
            seed: 42,
            ops: vec![SeqMutationOp::InsertCall],
            ..CallSeqConfig::default()
        };
        let steps = vec![step("a", "deadbeef"), step("b", "cafebabe")];
        let dict = vec![step("d", "01020304")];
        let r1 = mutate_call_sequence(&steps, &dict, &cfg).expect("r1");
        let r2 = mutate_call_sequence(&steps, &dict, &cfg).expect("r2");
        assert_eq!(r1, r2);
    }

    #[test]
    fn handle_def_use_preservation() {
        let steps = vec![
            handle_step("alloc", Some("h1"), None),
            handle_step("use", None, Some("h1")),
            handle_step("free", None, Some("h1")),
        ];
        assert!(validate_handle_def_use(&steps));

        let cfg = CallSeqConfig {
            seed: 7,
            ops: vec![SeqMutationOp::SwapCalls],
            ..CallSeqConfig::default()
        };
        let report = mutate_call_sequence(&steps, &[], &cfg).expect("mutate");
        assert!(report.handle_def_use_valid);
        assert!(validate_handle_def_use(&report.mutated));
    }

    #[test]
    fn max_steps_and_max_arg_bytes_clamping() {
        let cfg = CallSeqConfig {
            max_steps: 3,
            max_arg_bytes: 2,
            seed: 99,
            ops: vec![SeqMutationOp::SpliceSubseq],
        };
        let steps = vec![step("a", "00112233445566778899")];
        let dict = vec![step("x", "aabbccddeeff"), step("y", "0102030405")];
        let report = mutate_call_sequence(&steps, &dict, &cfg).expect("mutate");
        assert!(report.mutated.len() <= 3);
        for s in &report.mutated {
            for a in &s.args {
                assert!(a.value_hex.len() <= 4);
            }
        }
    }

    #[test]
    fn empty_steps_insert_from_dict() {
        let cfg = CallSeqConfig {
            max_steps: 8,
            max_arg_bytes: 16,
            seed: 123,
            ops: vec![SeqMutationOp::InsertCall],
        };
        let dict = vec![step("from_dict", "aa")];
        let report = mutate_call_sequence(&[], &dict, &cfg).expect("mutate");
        assert_eq!(report.before_steps, 0);
        assert_eq!(report.after_steps, 1);
        assert_eq!(report.op_applied, SeqMutationOp::InsertCall);
        assert_eq!(report.mutated[0].op_name, "from_dict");
    }

    #[test]
    fn mutate_arg_changes_hex_value() {
        let cfg = CallSeqConfig {
            max_steps: 8,
            max_arg_bytes: 64,
            seed: 555,
            ops: vec![SeqMutationOp::MutateArg],
        };
        let steps = vec![step("call", "deadbeef")];
        let report = mutate_call_sequence(&steps, &[], &cfg).expect("mutate");
        assert_eq!(report.op_applied, SeqMutationOp::MutateArg);
        assert!(!report.mutated.is_empty());
        assert_ne!(report.mutated[0].args[0].value_hex, "deadbeef");
    }
}