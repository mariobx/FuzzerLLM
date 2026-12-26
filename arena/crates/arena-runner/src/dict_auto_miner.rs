#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt::Write;

const MAX_SCAN_BYTES: usize = 65_536;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MinedDictEntry {
    pub token_hex: String,
    pub escaped_dict_line: String,
    pub kind: String,
    pub frequency: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DictMineReport {
    pub input_bytes: usize,
    pub entry_count: usize,
    pub entries: Vec<MinedDictEntry>,
    pub dict_text: String,
}

const PROTOCOL_MAGICS: &[&[u8]] = &[
    b"\x7fELF",
    b"\x89PNG",
    b"PK\x03\x04",
    b"HTTP/",
    b"GET ",
    b"POST ",
    b"SELECT ",
    b"UNION ",
];

const DELIMITERS: &[&[u8]] = &[
    b"\r\n\r\n",
    b"<!--",
    b"-->",
    b"::",
    b"//",
    b"{{",
    b"}}",
];

pub fn format_afl_dict_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2 + 2);
    out.push('"');
    for &b in bytes {
        match b {
            b'\\' => out.push_str("\\\\"),
            b'"' => out.push_str("\\\""),
            0x20..=0x7e => out.push(b as char),
            _ => {
                let _ = write!(out, "\\x{b:02x}");
            }
        }
    }
    out.push('"');
    out
}

pub fn mine_dictionary_tokens(input: &[u8], max_entries: usize) -> DictMineReport {
    let limit = max_entries.clamp(1, 256);
    let scan_len = input.len().min(MAX_SCAN_BYTES);
    let data = &input[..scan_len];

    let mut counts: HashMap<Vec<u8>, (String, usize)> = HashMap::new();
    let mut add = |tok: &[u8], kind: &str| {
        if tok.is_empty() {
            return;
        }
        let entry = counts
            .entry(tok.to_vec())
            .or_insert_with(|| (kind.to_string(), 0));
        entry.1 += 1;
    };

    // Pass 1: quoted literals.
    let mut i = 0;
    while i < data.len() {
        let q = data[i];
        if q == b'"' || q == b'\'' {
            let start = i + 1;
            let mut j = start;
            while j < data.len() && data[j] != q {
                j += 1;
            }
            if j < data.len() {
                let len = j - start;
                if (2..=32).contains(&len) {
                    add(&data[start..j], "quoted_literal");
                }
                i = j + 1;
                continue;
            }
        }
        i += 1;
    }

    // Pass 2: hex magic literals 0x[0-9a-fA-F]{4,16} with even digit count.
    let mut i = 0;
    while i + 3 < data.len() {
        if data[i] == b'0' && (data[i + 1] == b'x' || data[i + 1] == b'X') {
            let mut j = i + 2;
            while j < data.len() && data[j].is_ascii_hexdigit() && j - i < 18 {
                j += 1;
            }
            let digits = &data[i + 2..j];
            if digits.len() >= 4 && digits.len() <= 16 && digits.len().is_multiple_of(2) {
                let bytes = decode_hex(digits);
                add(&bytes, "magic_hex");
                i = j;
                continue;
            }
        }
        i += 1;
    }

    // Pass 3: protocol keywords and delimiters.
    for magic in PROTOCOL_MAGICS {
        let mut i = 0;
        while i + magic.len() <= data.len() {
            if &data[i..i + magic.len()] == *magic {
                add(magic, "protocol_keyword");
                i += magic.len();
            } else {
                i += 1;
            }
        }
    }
    for delim in DELIMITERS {
        let mut i = 0;
        while i + delim.len() <= data.len() {
            if &data[i..i + delim.len()] == *delim {
                add(delim, "delimiter_run");
                i += delim.len();
            } else {
                i += 1;
            }
        }
    }

    let mut entries: Vec<(Vec<u8>, usize, String)> = counts
        .into_iter()
        .map(|(tok, (kind, freq))| (tok, freq, kind))
        .collect();

    entries.sort_by(|a, b| {
        b.1.cmp(&a.1)
            .then_with(|| a.0.len().cmp(&b.0.len()))
            .then_with(|| hex_string(&a.0).cmp(&hex_string(&b.0)))
    });
    entries.truncate(limit);

    let mut dict_text = String::new();
    let mut out_entries = Vec::with_capacity(entries.len());

    for (idx, (tok, freq, kind)) in entries.iter().enumerate() {
        let escaped = format_afl_dict_bytes(tok);
        let line = format!("tok_{idx:03}={escaped}");
        if idx > 0 {
            dict_text.push('\n');
        }
        dict_text.push_str(&line);
        out_entries.push(MinedDictEntry {
            token_hex: hex_string(tok),
            escaped_dict_line: line,
            kind: kind.clone(),
            frequency: *freq,
        });
    }

    DictMineReport {
        input_bytes: scan_len,
        entry_count: out_entries.len(),
        entries: out_entries,
        dict_text,
    }
}

fn hex_string(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn decode_hex(digits: &[u8]) -> Vec<u8> {
    let (pairs, _) = digits.as_chunks::<2>();
    pairs
        .iter()
        .map(|[hi, lo]| (hex_val(*hi) << 4) | hex_val(*lo))
        .collect()
}

fn hex_val(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_input_yields_empty_report() {
        let report = mine_dictionary_tokens(&[], 16);
        assert_eq!(report.input_bytes, 0);
        assert_eq!(report.entry_count, 0);
        assert!(report.entries.is_empty());
        assert!(report.dict_text.is_empty());
    }

    #[test]
    fn extracts_quoted_string_literals() {
        let input = b"foo \"hello\" and 'world'";
        let report = mine_dictionary_tokens(input, 16);
        let tokens: Vec<&str> = report
            .entries
            .iter()
            .map(|e| e.token_hex.as_str())
            .collect();
        assert!(tokens.contains(&"68656c6c6f"));
        assert!(tokens.contains(&"776f726c64"));
        assert!(report
            .entries
            .iter()
            .all(|e| e.kind == "quoted_literal"));
    }

    #[test]
    fn extracts_and_dedups_magic_hex() {
        let input = b"0xDEADBEEF and again 0xDEADBEEF";
        let report = mine_dictionary_tokens(input, 16);
        let deadbeef = report
            .entries
            .iter()
            .find(|e| e.token_hex == "deadbeef")
            .expect("deadbeef entry");
        assert_eq!(deadbeef.kind, "magic_hex");
        assert_eq!(deadbeef.frequency, 2);
    }

    #[test]
    fn formats_afl_dict_escapes() {
        let formatted = format_afl_dict_bytes(b"a\"b\\c\x00\x7f");
        assert_eq!(formatted, "\"a\\\"b\\\\c\\x00\\x7f\"");
    }

    #[test]
    fn caps_entries_and_orders_deterministically() {
        let mut input = Vec::new();
        for _ in 0..10 {
            input.extend_from_slice(b"GET ");
        }
        input.extend_from_slice(b"\"unique\"");
        let report = mine_dictionary_tokens(&input, 2);
        assert_eq!(report.entry_count, 2);
        assert_eq!(report.entries[0].kind, "protocol_keyword");
        assert_eq!(report.entries[0].frequency, 10);
        assert_eq!(report.entries[1].kind, "quoted_literal");
        assert!(report.dict_text.starts_with("tok_000=\"GET \""));
    }
}