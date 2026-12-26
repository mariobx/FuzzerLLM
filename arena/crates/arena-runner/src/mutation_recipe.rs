#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::fmt::Write;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum RecipeOp {
    BitFlip { byte_offset: usize, bit_index: u8 },
    ByteXor { offset: usize, mask: u8 },
    InsertBytes { offset: usize, bytes_hex: String },
    DeleteRange { offset: usize, len: usize },
    OverwriteMagic { offset: usize, bytes_hex: String },
    Truncate { new_len: usize },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MutationRecipe {
    pub recipe_id: String,
    pub ops: Vec<RecipeOp>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecipeApplyReport {
    pub recipe_id: String,
    pub recipe_hash: String,
    pub ops_applied: usize,
    pub input_len: usize,
    pub output_len: usize,
    pub output_hex: String,
}

pub fn hash_recipe(ops: &[RecipeOp]) -> String {
    let mut hash: u64 = 0xcbf29ce484222325;
    for op in ops {
        let bytes = serde_json::to_vec(op).unwrap_or_default();
        for b in bytes {
            hash ^= u64::from(b);
            hash = hash.wrapping_mul(0x100000001b3);
        }
    }
    format!("{hash:016x}")
}

fn decode_hex(hex: &str) -> Vec<u8> {
    let raw = hex.as_bytes();
    if !raw.len().is_multiple_of(2) {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(raw.len() / 2);
    for chunk in raw.as_chunks::<2>().0 {
        let mut byte = 0u8;
        for &c in chunk {
            let nibble = match c {
                b'0'..=b'9' => c - b'0',
                b'a'..=b'f' => c - b'a' + 10,
                b'A'..=b'F' => c - b'A' + 10,
                _ => return out,
            };
            byte = (byte << 4) | nibble;
        }
        out.push(byte);
    }
    out
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

pub fn apply_mutation_recipe(
    input: &[u8],
    recipe: &MutationRecipe,
    max_output_bytes: usize,
) -> RecipeApplyReport {
    let cap = max_output_bytes.clamp(16, 4096);
    let mut buf: Vec<u8> = input.iter().copied().take(cap).collect();
    buf.truncate(cap);
    let mut applied = 0usize;
    for op in recipe.ops.iter().take(64) {
        match op {
            RecipeOp::BitFlip { byte_offset, bit_index } => {
                if !buf.is_empty() {
                    let idx = byte_offset % buf.len();
                    buf[idx] ^= 1u8 << (bit_index % 8);
                }
            }
            RecipeOp::ByteXor { offset, mask } => {
                if !buf.is_empty() {
                    let idx = offset % buf.len();
                    buf[idx] ^= *mask;
                }
            }
            RecipeOp::InsertBytes { offset, bytes_hex } => {
                let extra = decode_hex(bytes_hex);
                let pos = (*offset).min(buf.len());
                buf.splice(pos..pos, extra);
            }
            RecipeOp::DeleteRange { offset, len } => {
                if !buf.is_empty() {
                    let start = (*offset).min(buf.len());
                    let end = offset.saturating_add(*len).min(buf.len());
                    if start < end {
                        buf.drain(start..end);
                    }
                }
            }
            RecipeOp::OverwriteMagic { offset, bytes_hex } => {
                let magic = decode_hex(bytes_hex);
                for (pos, b) in ((*offset).min(buf.len())..).zip(magic) {
                    if pos >= cap {
                        break;
                    }
                    if pos == buf.len() {
                        buf.push(b);
                    } else {
                        buf[pos] = b;
                    }
                }
            }
            RecipeOp::Truncate { new_len } => {
                buf.truncate((*new_len).min(cap));
            }
        }
        buf.truncate(cap);
        applied += 1;
    }
    RecipeApplyReport {
        recipe_id: recipe.recipe_id.clone(),
        recipe_hash: hash_recipe(&recipe.ops),
        ops_applied: applied,
        input_len: input.len(),
        output_len: buf.len(),
        output_hex: encode_hex(&buf),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        encode_hex(bytes)
    }

    #[test]
    fn bitflip_and_xor_exact_replay() {
        let recipe = MutationRecipe {
            recipe_id: "flip-xor".into(),
            ops: vec![
                RecipeOp::BitFlip { byte_offset: 1, bit_index: 3 },
                RecipeOp::ByteXor { offset: 2, mask: 0x5a },
            ],
        };
        let input = b"hello world";
        let r1 = apply_mutation_recipe(input, &recipe, 4096);
        let r2 = apply_mutation_recipe(input, &recipe, 4096);
        assert_eq!(r1.output_hex, r2.output_hex);
        assert_eq!(r1.ops_applied, 2);
        let mut expected = input.to_vec();
        expected[1] ^= 1 << 3;
        expected[2] ^= 0x5a;
        assert_eq!(r1.output_hex, hex(&expected));
        assert_eq!(r1.recipe_hash, hash_recipe(&recipe.ops));
    }

    #[test]
    fn insert_delete_truncate_composition() {
        let recipe = MutationRecipe {
            recipe_id: "compose".into(),
            ops: vec![
                RecipeOp::InsertBytes { offset: 2, bytes_hex: "deadbeef".into() },
                RecipeOp::DeleteRange { offset: 4, len: 3 },
                RecipeOp::Truncate { new_len: 8 },
            ],
        };
        let out = apply_mutation_recipe(b"abcdefgh", &recipe, 4096);
        let mut expected = b"ab".to_vec();
        expected.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
        expected.extend_from_slice(b"cdefgh");
        expected.drain(4..7);
        expected.truncate(8);
        assert_eq!(out.output_hex, hex(&expected));
        assert_eq!(out.ops_applied, 3);
    }

    #[test]
    fn overwrite_magic_cross_seed_transfer() {
        let recipe = MutationRecipe {
            recipe_id: "magic".into(),
            ops: vec![RecipeOp::OverwriteMagic { offset: 1, bytes_hex: "cafebabe".into() }],
        };
        let a = apply_mutation_recipe(b"xxxxxxxxxx", &recipe, 4096);
        let b = apply_mutation_recipe(b"yyyyyyyy", &recipe, 4096);
        assert_eq!(a.output_hex, hex(&[b'x', 0xca, 0xfe, 0xba, 0xbe, b'x', b'x', b'x', b'x', b'x']));
        assert_eq!(b.output_hex, hex(&[b'y', 0xca, 0xfe, 0xba, 0xbe, b'y', b'y', b'y']));
    }

    #[test]
    fn empty_oob_and_cap_safety() {
        let recipe = MutationRecipe {
            recipe_id: "safety".into(),
            ops: vec![
                RecipeOp::BitFlip { byte_offset: 999, bit_index: 99 },
                RecipeOp::ByteXor { offset: 777, mask: 0xff },
                RecipeOp::DeleteRange { offset: 500, len: 500 },
                RecipeOp::InsertBytes { offset: 10_000, bytes_hex: "00112233445566778899aabbccddeeff".into() },
                RecipeOp::OverwriteMagic { offset: 2, bytes_hex: "aabbccddeeff00112233445566778899aabbccddeeff".into() },
            ],
        };
        let out = apply_mutation_recipe(&[], &recipe, 1_000_000);
        assert_eq!(out.output_len, 24);
        assert_eq!(out.ops_applied, 5);
        let capped = apply_mutation_recipe(b"abcdef", &recipe, 4);
        assert!(capped.output_len <= 16);
        assert_eq!(capped.input_len, 6);
    }

    #[test]
    fn recipe_hash_deterministic_stability() {
        let ops = vec![
            RecipeOp::BitFlip { byte_offset: 0, bit_index: 1 },
            RecipeOp::Truncate { new_len: 3 },
        ];
        let h1 = hash_recipe(&ops);
        let h2 = hash_recipe(&ops.clone());
        assert_eq!(h1, h2);
        assert_eq!(h1.len(), 16);
        let other = vec![RecipeOp::Truncate { new_len: 3 }];
        assert_ne!(h1, hash_recipe(&other));
        assert!(h1.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
    }
}