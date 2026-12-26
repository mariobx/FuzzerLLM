#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::fmt::Write;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BranchOp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    MagicBytes,
    Bitmask,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BranchPredicate {
    pub branch_id: String,
    pub offset: usize,
    pub width_bytes: usize,
    pub op: BranchOp,
    pub rhs_u64: u64,
    #[serde(default)]
    pub mask_u64: u64,
    #[serde(default)]
    pub magic_hex: Option<String>,
    #[serde(default)]
    pub little_endian: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BranchPatchHint {
    pub branch_id: String,
    pub offset: usize,
    pub patch_hex: String,
    pub flipped_value: u64,
    pub strategy: String,
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for chunk in bytes.as_chunks::<2>().0 {
        let hi = (chunk[0] as char).to_digit(16)?;
        let lo = (chunk[1] as char).to_digit(16)?;
        out.push((hi * 16 + lo) as u8);
    }
    Some(out)
}

fn encode_int(value: u64, width: usize, little_endian: bool) -> String {
    let width = width.clamp(1, 8);
    if little_endian {
        hex_encode(&value.to_le_bytes()[..width])
    } else {
        hex_encode(&value.to_be_bytes()[8 - width..])
    }
}

pub fn solve_branch_hints(predicates: &[BranchPredicate], max_hints: usize) -> Vec<BranchPatchHint> {
    let cap = max_hints.clamp(0, 256);
    if cap == 0 {
        return Vec::new();
    }
    let mut out: Vec<BranchPatchHint> = Vec::new();
    let mut seen: Vec<(String, usize, String)> = Vec::new();

    for p in predicates {
        if out.len() >= cap {
            break;
        }
        let width = p.width_bytes.clamp(1, 8);
        let mut candidates: Vec<(u64, String)> = Vec::new();

        match p.op {
            BranchOp::Eq => candidates.push((p.rhs_u64, "eq_exact".to_string())),
            BranchOp::Ne => {
                candidates.push((p.rhs_u64.wrapping_add(1), "ne_inc".to_string()));
                candidates.push((p.rhs_u64.wrapping_sub(1), "ne_xor1".to_string()));
            }
            BranchOp::Lt => {
                candidates.push((p.rhs_u64.saturating_sub(1), "lt_dec".to_string()));
                candidates.push((0, "lt_zero".to_string()));
            }
            BranchOp::Le => {
                candidates.push((p.rhs_u64, "le_eq".to_string()));
                candidates.push((p.rhs_u64.saturating_sub(1), "le_dec".to_string()));
            }
            BranchOp::Gt => {
                candidates.push((p.rhs_u64.saturating_add(1), "gt_inc".to_string()));
            }
            BranchOp::Ge => {
                candidates.push((p.rhs_u64, "ge_eq".to_string()));
                candidates.push((p.rhs_u64.saturating_add(1), "ge_inc".to_string()));
            }
            BranchOp::Bitmask => {
                let m = if p.mask_u64 == 0 {
                    u64::MAX
                } else {
                    p.mask_u64
                };
                candidates.push((p.rhs_u64 & m, "bitmask_and".to_string()));
            }
            BranchOp::MagicBytes => {
                if let Some(hex) = p.magic_hex.as_deref() {
                    if let Some(bytes) = hex_decode(hex) {
                        if !bytes.is_empty() {
                            let capped = &bytes[..bytes.len().min(64)];
                            candidates.push((p.rhs_u64, hex_encode(capped)));
                        }
                    }
                }
                if candidates.is_empty() {
                    candidates.push((
                        p.rhs_u64,
                        encode_int(p.rhs_u64, width, p.little_endian),
                    ));
                }
            }
        }

        for (value, target_hex) in candidates {
            if out.len() >= cap {
                break;
            }
            let patch_hex = if p.op == BranchOp::MagicBytes {
                target_hex.clone()
            } else {
                encode_int(value, width, p.little_endian)
            };
            let key = (p.branch_id.clone(), p.offset, patch_hex.clone());
            if seen.contains(&key) {
                continue;
            }
            seen.push(key);
            out.push(BranchPatchHint {
                branch_id: p.branch_id.clone(),
                offset: p.offset,
                patch_hex,
                flipped_value: value,
                strategy: target_hex,
            });
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pred(
        id: &str,
        offset: usize,
        width: usize,
        op: BranchOp,
        rhs: u64,
        le: bool,
    ) -> BranchPredicate {
        BranchPredicate {
            branch_id: id.to_string(),
            offset,
            width_bytes: width,
            op,
            rhs_u64: rhs,
            mask_u64: 0,
            magic_hex: None,
            little_endian: le,
        }
    }

    #[test]
    fn eq_ne_lt_gt_integer_flips_le_be() {
        let ps = vec![
            pred("eq", 0x10, 2, BranchOp::Eq, 0x1234, true),
            pred("ne", 0x20, 2, BranchOp::Ne, 0x1234, false),
            pred("lt", 0x30, 4, BranchOp::Lt, 0x00ff0000, true),
            pred("gt", 0x40, 4, BranchOp::Gt, 0x00ff0000, false),
        ];
        let hints = solve_branch_hints(&ps, 32);
        let eq_hint = hints.iter().find(|h| h.branch_id == "eq").unwrap();
        assert_eq!(eq_hint.patch_hex, "3412");

        let ne_hints: Vec<_> = hints.iter().filter(|h| h.branch_id == "ne").collect();
        assert_eq!(ne_hints.len(), 2);
        assert_eq!(ne_hints[0].patch_hex, "1235");

        let lt_hint = hints.iter().find(|h| h.branch_id == "lt").unwrap();
        assert_eq!(lt_hint.patch_hex, "fffffe00");

        let gt_hint = hints.iter().find(|h| h.branch_id == "gt").unwrap();
        assert_eq!(gt_hint.patch_hex, "00ff0001");
    }

    #[test]
    fn bitmask_constraint_solves_to_masked_value() {
        let mut p = pred("mask", 0x0, 4, BranchOp::Bitmask, 0xff00ff00, true);
        p.mask_u64 = 0x00ff00ff;
        let hints = solve_branch_hints(&[p], 8);
        assert_eq!(hints.len(), 1);
        assert_eq!(hints[0].flipped_value, 0x00000000);
        assert_eq!(hints[0].patch_hex, "00000000");

        let mut p2 = pred("mask2", 0x0, 4, BranchOp::Bitmask, 0xa5a5a5a5, true);
        p2.mask_u64 = 0xffff0000;
        let hints2 = solve_branch_hints(&[p2], 8);
        assert_eq!(hints2[0].flipped_value, 0xa5a50000);
    }

    #[test]
    fn magic_bytes_exact_patch() {
        let mut p = pred("magic", 0x5, 4, BranchOp::MagicBytes, 0, true);
        p.magic_hex = Some("deadbeef".to_string());
        let hints = solve_branch_hints(&[p], 8);
        assert_eq!(hints.len(), 1);
        assert_eq!(hints[0].patch_hex, "deadbeef");
        assert_eq!(hints[0].strategy, "deadbeef");
    }

    #[test]
    fn zero_cap_and_empty_predicates() {
        let p = pred("x", 0, 4, BranchOp::Eq, 1, true);
        assert!(solve_branch_hints(std::slice::from_ref(&p), 0).is_empty());
        assert!(solve_branch_hints(&[], 10).is_empty());
        let mut capped = Vec::new();
        for i in 0..300u64 {
            capped.push(pred("y", i as usize, 4, BranchOp::Eq, i, true));
        }
        assert_eq!(solve_branch_hints(&capped, 1000).len(), 256);
    }

    #[test]
    fn deterministic_dedup_by_triple() {
        let ps = vec![
            pred("dup", 0x10, 4, BranchOp::Eq, 42, true),
            pred("dup", 0x10, 4, BranchOp::Eq, 42, true),
            pred("dup", 0x10, 4, BranchOp::Eq, 43, true),
        ];
        let h1 = solve_branch_hints(&ps, 16);
        let h2 = solve_branch_hints(&ps, 16);
        assert_eq!(h1, h2);
        assert_eq!(h1.len(), 2);
    }
}