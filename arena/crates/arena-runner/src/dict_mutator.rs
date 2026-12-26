#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

const MAX_TOKENS: usize = 256;
const MAX_OUTPUT_LEN: usize = 65_536;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DictMutatorOp {
    DictInsert,
    DictReplace,
    Splice,
    ArithAdd,
    InterestingInt,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DictMutationPreview {
    pub op: DictMutatorOp,
    pub offset: usize,
    pub token_hex: Option<String>,
    pub mutated: Vec<u8>,
}

pub struct DictMutator {
    tokens: Vec<Vec<u8>>,
    state: u64,
}

impl DictMutator {
    pub fn new(tokens: Vec<Vec<u8>>, seed: u64) -> Self {
        let filtered: Vec<Vec<u8>> = tokens
            .into_iter()
            .filter(|t| !t.is_empty())
            .take(MAX_TOKENS)
            .collect();
        let state = if seed == 0 { 0x9e37_79b9_7f4a_7c15 } else { seed };
        Self { tokens: filtered, state }
    }

    pub fn parse_afl_dict(raw: &str) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if out.len() >= MAX_TOKENS {
                break;
            }
            let payload = match trimmed.find('=') {
                Some(pos) => trimmed[pos + 1..].trim(),
                None => trimmed,
            };
            let bytes = decode_quoted(payload);
            if !bytes.is_empty() {
                out.push(bytes);
            }
        }
        out
    }

    pub fn mutate_once(
        &mut self,
        input: &[u8],
        splice_donor: Option<&[u8]>,
        op: DictMutatorOp,
    ) -> DictMutationPreview {
        let offset_rand = self.next_u64();
        match op {
            DictMutatorOp::DictInsert => self.op_insert(input, offset_rand),
            DictMutatorOp::DictReplace => self.op_replace(input, offset_rand),
            DictMutatorOp::Splice => self.op_splice(input, splice_donor, offset_rand),
            DictMutatorOp::ArithAdd => self.op_arith(input, offset_rand),
            DictMutatorOp::InterestingInt => self.op_interesting(input, offset_rand),
        }
    }

    pub fn mutate_havoc(
        &mut self,
        input: &[u8],
        donors: &[&[u8]],
        rounds: usize,
    ) -> Vec<DictMutationPreview> {
        let n = rounds.min(64);
        let ops = [
            DictMutatorOp::DictInsert,
            DictMutatorOp::DictReplace,
            DictMutatorOp::Splice,
            DictMutatorOp::ArithAdd,
            DictMutatorOp::InterestingInt,
        ];
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            let op = ops[(self.next_u64() as usize) % ops.len()];
            let donor = if donors.is_empty() {
                None
            } else {
                Some(donors[(self.next_u64() as usize) % donors.len()])
            };
            out.push(self.mutate_once(input, donor, op));
        }
        out
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.state = x;
        x
    }

    fn pick_token(&mut self) -> Option<&[u8]> {
        if self.tokens.is_empty() {
            return None;
        }
        let idx = (self.next_u64() as usize) % self.tokens.len();
        Some(&self.tokens[idx])
    }

    fn op_insert(&mut self, input: &[u8], rand: u64) -> DictMutationPreview {
        let token = self.pick_token().map(|t| t.to_vec());
        let offset = if input.is_empty() { 0 } else { (rand as usize) % (input.len() + 1) };
        let token_bytes = token.unwrap_or_else(|| vec![0x41]);
        let mut mutated = Vec::with_capacity(input.len() + token_bytes.len());
        mutated.extend_from_slice(&input[..offset]);
        mutated.extend_from_slice(&token_bytes);
        mutated.extend_from_slice(&input[offset..]);
        mutated.truncate(MAX_OUTPUT_LEN);
        DictMutationPreview {
            op: DictMutatorOp::DictInsert,
            offset,
            token_hex: Some(to_hex(&token_bytes)),
            mutated,
        }
    }

    fn op_replace(&mut self, input: &[u8], rand: u64) -> DictMutationPreview {
        let token = self.pick_token().map(|t| t.to_vec());
        let token_bytes = token.unwrap_or_else(|| vec![0x42]);
        let offset = if input.is_empty() { 0 } else { (rand as usize) % input.len() };
        let mut mutated = input.to_vec();
        if mutated.is_empty() {
            mutated.extend_from_slice(&token_bytes);
        } else {
            let end = (offset + token_bytes.len()).min(mutated.len());
            let overlap = end - offset;
            mutated[offset..end].copy_from_slice(&token_bytes[..overlap]);
            if token_bytes.len() > overlap {
                mutated.extend_from_slice(&token_bytes[overlap..]);
            }
        }
        mutated.truncate(MAX_OUTPUT_LEN);
        DictMutationPreview {
            op: DictMutatorOp::DictReplace,
            offset,
            token_hex: Some(to_hex(&token_bytes)),
            mutated,
        }
    }

    fn op_splice(&mut self, input: &[u8], donor: Option<&[u8]>, rand: u64) -> DictMutationPreview {
        let donor_bytes = match donor {
            Some(d) if !d.is_empty() => d.to_vec(),
            _ => input.to_vec(),
        };
        let input_split = if input.is_empty() { 0 } else { (rand as usize) % input.len() };
        let donor_split = if donor_bytes.is_empty() {
            0
        } else {
            ((rand >> 16) as usize) % donor_bytes.len()
        };
        let mut mutated = Vec::with_capacity(input_split + (donor_bytes.len() - donor_split));
        mutated.extend_from_slice(&input[..input_split]);
        mutated.extend_from_slice(&donor_bytes[donor_split..]);
        mutated.truncate(MAX_OUTPUT_LEN);
        DictMutationPreview {
            op: DictMutatorOp::Splice,
            offset: input_split,
            token_hex: None,
            mutated,
        }
    }

    fn op_arith(&mut self, input: &[u8], rand: u64) -> DictMutationPreview {
        let delta = ((rand % 35) + 1) as u8;
        let mut mutated = input.to_vec();
        if mutated.is_empty() {
            mutated.push(delta);
            DictMutationPreview {
                op: DictMutatorOp::ArithAdd,
                offset: 0,
                token_hex: None,
                mutated,
            }
        } else {
            let offset = ((rand >> 8) as usize) % mutated.len();
            mutated[offset] = mutated[offset].wrapping_add(delta);
            DictMutationPreview {
                op: DictMutatorOp::ArithAdd,
                offset,
                token_hex: None,
                mutated,
            }
        }
    }

    fn op_interesting(&mut self, input: &[u8], rand: u64) -> DictMutationPreview {
        let choices: [&[u8]; 10] = [
            &[0x00],
            &[0x7f],
            &[0x80],
            &[0xff],
            &[0xff, 0x7f],
            &[0x00, 0x80],
            &[0xff, 0xff],
            &[0xff, 0xff, 0xff, 0x7f],
            &[0x00, 0x00, 0x00, 0x80],
            &[0xff, 0xff, 0xff, 0xff],
        ];
        let pick = choices[(rand as usize) % choices.len()];
        let offset = if input.is_empty() { 0 } else { ((rand >> 8) as usize) % input.len() };
        let mut mutated = input.to_vec();
        if mutated.is_empty() {
            mutated.extend_from_slice(pick);
            DictMutationPreview {
                op: DictMutatorOp::InterestingInt,
                offset: 0,
                token_hex: Some(to_hex(pick)),
                mutated,
            }
        } else {
            let end = (offset + pick.len()).min(mutated.len());
            let n = end - offset;
            mutated[offset..end].copy_from_slice(&pick[..n]);
            DictMutationPreview {
                op: DictMutatorOp::InterestingInt,
                offset,
                token_hex: Some(to_hex(pick)),
                mutated,
            }
        }
    }
}

fn decode_quoted(payload: &str) -> Vec<u8> {
    let bytes = payload.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    let mut in_quote = false;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' {
            in_quote = !in_quote;
            i += 1;
            continue;
        }
        if !in_quote && b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b == b'\\' && i + 1 < bytes.len() {
            let next = bytes[i + 1];
            match next {
                b'x' | b'X' if i + 3 < bytes.len() => {
                    if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 2]), hex_val(bytes[i + 3])) {
                        out.push((hi << 4) | lo);
                        i += 4;
                        continue;
                    }
                }
                b'n' => {
                    out.push(b'\n');
                    i += 2;
                    continue;
                }
                b'r' => {
                    out.push(b'\r');
                    i += 2;
                    continue;
                }
                b't' => {
                    out.push(b'\t');
                    i += 2;
                    continue;
                }
                b'\\' => {
                    out.push(b'\\');
                    i += 2;
                    continue;
                }
                b'"' => {
                    out.push(b'"');
                    i += 2;
                    continue;
                }
                _ => {}
            }
        }
        if in_quote || !b.is_ascii_whitespace() {
            out.push(b);
        }
        i += 1;
    }
    out.truncate(MAX_OUTPUT_LEN);
    out
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_afl_dict_decodes_hex_and_skips_comments() {
        let raw = "# comment\nkw1=\"GET \"\n\nkw2=\"\\x7fELF\\x00\"\nkw3=\"a\\nb\\r\\t\\\\\\\"\"\n";
        let tokens = DictMutator::parse_afl_dict(raw);
        assert_eq!(tokens.len(), 3);
        assert_eq!(tokens[0], b"GET ".to_vec());
        assert_eq!(tokens[1], vec![0x7f, b'E', b'L', b'F', 0x00]);
        assert_eq!(tokens[2], b"a\nb\r\t\\\"".to_vec());
    }

    #[test]
    fn dict_insert_adds_token() {
        let mut m = DictMutator::new(vec![b"AAA".to_vec()], 42);
        let preview = m.mutate_once(b"xyz", None, DictMutatorOp::DictInsert);
        assert_eq!(preview.op, DictMutatorOp::DictInsert);
        assert!(preview.mutated.windows(3).any(|w| w == b"AAA"));
        assert!(preview.mutated.len() >= 5);
    }

    #[test]
    fn splice_combines_donor() {
        let mut m = DictMutator::new(vec![], 7);
        let preview = m.mutate_once(b"ABCDEF", Some(b"123"), DictMutatorOp::Splice);
        assert_eq!(preview.op, DictMutatorOp::Splice);
        assert!(preview.mutated.len() <= 9);
        assert!(preview.mutated.iter().any(|b| b"123".contains(b)));
    }

    #[test]
    fn interesting_int_safe_on_empty_and_non_empty() {
        let mut m = DictMutator::new(vec![], 99);
        let empty = m.mutate_once(&[], None, DictMutatorOp::InterestingInt);
        assert!(!empty.mutated.is_empty());
        let non_empty = m.mutate_once(b"hello", None, DictMutatorOp::InterestingInt);
        assert!(non_empty.mutated.len() <= 5);
    }

    #[test]
    fn deterministic_same_seed() {
        let mut a = DictMutator::new(vec![b"tok".to_vec(), b"zz".to_vec()], 12345);
        let mut b = DictMutator::new(vec![b"tok".to_vec(), b"zz".to_vec()], 12345);
        let input = b"the quick brown fox";
        let pa = a.mutate_havoc(input, &[b"donor"], 10);
        let pb = b.mutate_havoc(input, &[b"donor"], 10);
        assert_eq!(pa, pb);
        assert_eq!(pa.len(), 10);
    }
}