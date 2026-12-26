#![forbid(unsafe_code)]

//! Wave M M580: CmpLog / RedQueen input-to-state mutator engine.

use serde::{Deserialize, Serialize};

/// A single CmpLog observation of a comparison between `lhs` and `rhs`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CmpLogEntry {
    pub lhs: Vec<u8>,
    pub rhs: Vec<u8>,
    pub width: u8,
    #[serde(default)]
    pub is_endian_swapped: bool,
}

/// A candidate input-to-state mutation derived from a CmpLog entry.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct I2sMutation {
    pub offset: usize,
    pub original: Vec<u8>,
    pub replacement: Vec<u8>,
    pub rule: String,
}

const MAX_CANDIDATES: usize = 256;
const MAX_MATCHES_PER_ENTRY: usize = 4;
const MAX_APPLIED: usize = 128;

fn valid_width(entry: &CmpLogEntry) -> bool {
    let len = entry.lhs.len();
    if len == 0 || entry.rhs.len() != len {
        return false;
    }
    match entry.width {
        1 | 2 | 4 | 8 => len == entry.width as usize,
        0 => len <= 32,
        _ => false,
    }
}

fn find_all(haystack: &[u8], needle: &[u8], limit: usize) -> Vec<usize> {
    let mut out = Vec::new();
    if needle.is_empty() || needle.len() > haystack.len() {
        return out;
    }
    let last_start = haystack.len() - needle.len();
    let mut i = 0;
    while i <= last_start && out.len() < limit {
        if &haystack[i..i + needle.len()] == needle {
            out.push(i);
            i += needle.len();
        } else {
            i += 1;
        }
    }
    out
}

fn boundary_vals(rhs: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    match rhs.len() {
        2 => {
            let v = u16::from_le_bytes([rhs[0], rhs[1]]);
            let minus = v.wrapping_sub(1).to_le_bytes().to_vec();
            let plus = v.wrapping_add(1).to_le_bytes().to_vec();
            Some((minus, plus))
        }
        4 => {
            let v = u32::from_le_bytes([rhs[0], rhs[1], rhs[2], rhs[3]]);
            let minus = v.wrapping_sub(1).to_le_bytes().to_vec();
            let plus = v.wrapping_add(1).to_le_bytes().to_vec();
            Some((minus, plus))
        }
        8 => {
            let v = u64::from_le_bytes([
                rhs[0], rhs[1], rhs[2], rhs[3], rhs[4], rhs[5], rhs[6], rhs[7],
            ]);
            let minus = v.wrapping_sub(1).to_le_bytes().to_vec();
            let plus = v.wrapping_add(1).to_le_bytes().to_vec();
            Some((minus, plus))
        }
        _ => None,
    }
}

/// Extracts input-to-state candidate mutations from CmpLog entries.
pub fn extract_cmplog_candidates(seed: &[u8], entries: &[CmpLogEntry]) -> Vec<I2sMutation> {
    let mut out: Vec<I2sMutation> = Vec::new();
    if seed.is_empty() {
        return out;
    }

    for entry in entries {
        if out.len() >= MAX_CANDIDATES {
            break;
        }
        if !valid_width(entry) || entry.lhs == entry.rhs {
            continue;
        }

        let reversed_lhs: Vec<u8> = entry.lhs.iter().rev().copied().collect();
        let reversed_rhs: Vec<u8> = entry.rhs.iter().rev().copied().collect();

        let offsets = find_all(seed, &entry.lhs, MAX_MATCHES_PER_ENTRY);
        let rev_offsets = if entry.lhs.len() >= 2 && reversed_lhs != entry.lhs {
            find_all(seed, &reversed_lhs, MAX_MATCHES_PER_ENTRY)
        } else {
            Vec::new()
        };
        if offsets.is_empty() && rev_offsets.is_empty() {
            continue;
        }
        let boundary = boundary_vals(&entry.rhs);

        for offset in offsets {
            if out.len() >= MAX_CANDIDATES {
                break;
            }
            let original = seed[offset..offset + entry.lhs.len()].to_vec();

            out.push(I2sMutation {
                offset,
                original: original.clone(),
                replacement: entry.rhs.clone(),
                rule: "i2s_exact".to_string(),
            });

            if entry.is_endian_swapped {
                out.push(I2sMutation {
                    offset,
                    original: original.clone(),
                    replacement: reversed_rhs.clone(),
                    rule: "i2s_endian_swap".to_string(),
                });
            }

            if let Some((minus, plus)) = &boundary {
                out.push(I2sMutation {
                    offset,
                    original: original.clone(),
                    replacement: minus.clone(),
                    rule: "i2s_boundary_minus1".to_string(),
                });
                out.push(I2sMutation {
                    offset,
                    original,
                    replacement: plus.clone(),
                    rule: "i2s_boundary_plus1".to_string(),
                });
            }
        }

        for offset in rev_offsets {
            if out.len() >= MAX_CANDIDATES {
                break;
            }
            out.push(I2sMutation {
                offset,
                original: seed[offset..offset + reversed_lhs.len()].to_vec(),
                replacement: reversed_rhs.clone(),
                rule: "i2s_endian_swap".to_string(),
            });
        }
    }

    dedup_candidates(out)
}

fn dedup_candidates(candidates: Vec<I2sMutation>) -> Vec<I2sMutation> {
    let mut seen: Vec<(usize, Vec<u8>)> = Vec::new();
    let mut out: Vec<I2sMutation> = Vec::new();
    for cand in candidates {
        let key = (cand.offset, cand.replacement.clone());
        if seen.contains(&key) {
            continue;
        }
        seen.push(key);
        out.push(cand);
        if out.len() >= MAX_CANDIDATES {
            break;
        }
    }
    out
}

/// Applies an input-to-state pass, producing mutated copies of `seed`.
pub fn apply_i2s_pass(seed: &[u8], entries: &[CmpLogEntry], max_mutations: usize) -> Vec<Vec<u8>> {
    let candidates = extract_cmplog_candidates(seed, entries);
    let cap = max_mutations.min(MAX_APPLIED);
    let mut out = Vec::new();

    for cand in candidates {
        if out.len() >= cap {
            break;
        }
        if cand.offset >= seed.len() {
            continue;
        }
        let end = cand.offset + cand.original.len();
        if end > seed.len() {
            continue;
        }
        let mut mutated = seed.to_vec();
        if mutated.len() < cand.offset + cand.replacement.len() {
            mutated.resize(cand.offset + cand.replacement.len(), 0);
        }
        mutated[cand.offset..cand.offset + cand.replacement.len()]
            .copy_from_slice(&cand.replacement);
        out.push(mutated);
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_four_byte_magic_match() {
        let seed = b"\x00\x00ELF\x00\x00".to_vec();
        let entries = vec![CmpLogEntry {
            lhs: b"ELF\x00".to_vec(),
            rhs: b"MAG1".to_vec(),
            width: 4,
            is_endian_swapped: false,
        }];
        let cands = extract_cmplog_candidates(&seed, &entries);
        assert!(cands
            .iter()
            .any(|c| c.rule == "i2s_exact" && c.offset == 2 && c.replacement == b"MAG1"));
    }

    #[test]
    fn endian_swapped_four_byte_match() {
        let seed = b"\x01\x02\x03\x04".to_vec();
        let entries = vec![CmpLogEntry {
            lhs: b"\x04\x03\x02\x01".to_vec(),
            rhs: b"\xAA\xBB\xCC\xDD".to_vec(),
            width: 4,
            is_endian_swapped: true,
        }];
        let cands = extract_cmplog_candidates(&seed, &entries);
        assert!(cands.iter().any(|c| c.rule == "i2s_endian_swap"
            && c.offset == 0
            && c.replacement == b"\xDD\xCC\xBB\xAA"));
    }

    #[test]
    fn boundary_generation_plus_minus_one() {
        let seed = b"\xFF\xFF\xFF\xFF".to_vec();
        let entries = vec![CmpLogEntry {
            lhs: b"\xFF\xFF\xFF\xFF".to_vec(),
            rhs: 5u32.to_le_bytes().to_vec(),
            width: 4,
            is_endian_swapped: false,
        }];
        let cands = extract_cmplog_candidates(&seed, &entries);
        assert!(cands
            .iter()
            .any(|c| c.rule == "i2s_boundary_minus1" && c.replacement == 4u32.to_le_bytes()));
        assert!(cands
            .iter()
            .any(|c| c.rule == "i2s_boundary_plus1" && c.replacement == 6u32.to_le_bytes()));
    }

    #[test]
    fn invalid_width_and_empty_seed_skipped() {
        let seed = b"hello world".to_vec();
        let entries = vec![
            CmpLogEntry {
                lhs: b"hello".to_vec(),
                rhs: b"world".to_vec(),
                width: 3,
                is_endian_swapped: false,
            },
            CmpLogEntry {
                lhs: b"hello".to_vec(),
                rhs: b"world".to_vec(),
                width: 5,
                is_endian_swapped: false,
            },
            CmpLogEntry {
                lhs: Vec::new(),
                rhs: b"x".to_vec(),
                width: 1,
                is_endian_swapped: false,
            },
        ];
        assert!(extract_cmplog_candidates(&seed, &entries).is_empty());
        assert!(extract_cmplog_candidates(&[], &entries).is_empty());
    }

    #[test]
    fn max_mutations_cap_honored() {
        let mut entries = Vec::new();
        for i in 0u8..20 {
            let lhs = vec![i; 4];
            let rhs = vec![i.wrapping_add(100); 4];
            entries.push(CmpLogEntry {
                lhs,
                rhs,
                width: 4,
                is_endian_swapped: false,
            });
        }
        let seed = vec![0u8; 64];
        let results = apply_i2s_pass(&seed, &entries, 5);
        assert!(results.len() <= 5);
    }
}