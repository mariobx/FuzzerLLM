#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::fmt::Write;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FrameFormat {
    Tlv,
    HttpHeaders,
    JsonObject,
    VarintStream,
    RawFallback,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrameMutationConfig {
    #[serde(default = "default_frame_seed")]
    pub seed: u64,
    #[serde(default = "default_frame_max_bytes")]
    pub max_output_bytes: usize,
}

fn default_frame_seed() -> u64 {
    0x4652_414d_4500_0001
}

fn default_frame_max_bytes() -> usize {
    2048
}

impl Default for FrameMutationConfig {
    fn default() -> Self {
        Self {
            seed: default_frame_seed(),
            max_output_bytes: default_frame_max_bytes(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrameMutationPreview {
    pub detected_format: FrameFormat,
    pub mutation_op: String,
    pub original_len: usize,
    pub mutated_len: usize,
    pub length_field_updated: bool,
    pub mutated_hex: String,
}

struct Xorshift64Star {
    state: u64,
}

impl Xorshift64Star {
    fn new(seed: u64) -> Self {
        let state = seed | 1;
        Self { state }
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.state = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            0
        } else {
            (self.next_u64() % bound as u64) as usize
        }
    }
}

pub fn detect_frame_format(input: &[u8]) -> FrameFormat {
    let trimmed = match std::str::from_utf8(input) {
        Ok(s) => s.trim(),
        Err(_) => "",
    };
    if trimmed.starts_with('{') && trimmed.ends_with('}') {
        return FrameFormat::JsonObject;
    }

    if input.len() >= 2 {
        let has_crlf = input.windows(2).any(|w| w == b"\r\n");
        if has_crlf {
            let text = String::from_utf8_lossy(input);
            let starts_with_verb = text.starts_with("GET ")
                || text.starts_with("POST ")
                || text.starts_with("PUT ")
                || text.starts_with("HTTP/");
            let looks_like_header_line = input
                .split(|b| *b == b'\n')
                .next()
                .map(is_header_line)
                .unwrap_or(false);
            if starts_with_verb || looks_like_header_line {
                return FrameFormat::HttpHeaders;
            }
        }
    }

    if input.len() >= 5 {
        let be_len_2 = u16::from_be_bytes([input[2], input[3]]) as usize;
        if be_len_2 == input.len().saturating_sub(4) {
            return FrameFormat::Tlv;
        }
        let be_len_1 = u16::from_be_bytes([input[1], input[2]]) as usize;
        if be_len_1 == input.len().saturating_sub(3) {
            return FrameFormat::Tlv;
        }
    }

    if input.len() >= 2 && input[0] & 0x80 != 0 && input[1..].iter().any(|b| b & 0x80 == 0) {
        return FrameFormat::VarintStream;
    }

    FrameFormat::RawFallback
}

fn is_header_line(line: &[u8]) -> bool {
    let line = match line.strip_suffix(b"\r") {
        Some(l) => l,
        None => line,
    };
    let mut colon_seen = false;
    for (idx, b) in line.iter().enumerate() {
        if *b == b':' {
            if idx == 0 {
                return false;
            }
            colon_seen = true;
            if line.get(idx + 1) == Some(&b' ') && line.get(idx + 2).is_some() {
                return true;
            }
            break;
        }
        if !(b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_') {
            return false;
        }
    }
    colon_seen
}

pub fn mutate_frame(input: &[u8], cfg: &FrameMutationConfig) -> (Vec<u8>, FrameMutationPreview) {
    let format = detect_frame_format(input);
    let cap = cfg.max_output_bytes.clamp(16, 4096);
    let mut rng = Xorshift64Star::new(cfg.seed);

    let (mutated, op, length_field_updated) = match format {
        FrameFormat::Tlv => mutate_tlv(input, cap, &mut rng),
        FrameFormat::HttpHeaders => mutate_http(input, cap, &mut rng),
        FrameFormat::JsonObject => mutate_json(input, cap, &mut rng),
        FrameFormat::VarintStream => mutate_varint(input, cap, &mut rng),
        FrameFormat::RawFallback => mutate_raw(input, cap, &mut rng),
    };

    let mut mutated = mutated;
    if mutated.len() > cap {
        mutated.truncate(cap);
    }

    let mutated_hex = encode_hex(&mutated);
    let preview = FrameMutationPreview {
        detected_format: format,
        mutation_op: op.to_string(),
        original_len: input.len(),
        mutated_len: mutated.len(),
        length_field_updated,
        mutated_hex,
    };
    (mutated, preview)
}

fn mutate_tlv(input: &[u8], cap: usize, rng: &mut Xorshift64Star) -> (Vec<u8>, &'static str, bool) {
    let header = if input.len() >= 4 { 4 } else { input.len().min(2) };
    let payload_start = header;
    let payload = if input.len() > payload_start {
        &input[payload_start..]
    } else {
        &[]
    };

    let mut new_payload = payload.to_vec();
    const BOUNDARY: [u8; 3] = [0x00, 0xff, 0x7f];
    match rng.next_usize(3) {
        0 => {
            let idx = rng.next_usize(new_payload.len() + 1);
            let byte = BOUNDARY[rng.next_usize(BOUNDARY.len())];
            new_payload.insert(idx, byte);
        }
        1 => {
            if new_payload.is_empty() {
                new_payload.push(BOUNDARY[rng.next_usize(BOUNDARY.len())]);
            } else {
                let idx = rng.next_usize(new_payload.len());
                new_payload[idx] = new_payload[idx].wrapping_add(1);
            }
        }
        _ => {
            if !new_payload.is_empty() {
                let idx = rng.next_usize(new_payload.len());
                new_payload[idx] ^= 0x01;
            }
        }
    }

    let mut out = Vec::with_capacity(4 + new_payload.len());
    let mut prefix = [0u8; 4];
    if input.len() >= 4 {
        prefix.copy_from_slice(&input[0..4]);
    } else if input.len() >= 2 {
        prefix[0] = input[0];
        prefix[1] = input[1];
    }
    let payload_len = new_payload.len().min(u16::MAX as usize);
    new_payload.truncate(payload_len);
    let len_bytes = (payload_len as u16).to_be_bytes();
    prefix[2] = len_bytes[0];
    prefix[3] = len_bytes[1];
    out.extend_from_slice(&prefix);
    out.extend_from_slice(&new_payload);
    if out.len() > cap {
        out.truncate(cap);
    }
    (out, "tlv_payload_resize_and_len_fix", true)
}

fn mutate_http(input: &[u8], cap: usize, rng: &mut Xorshift64Star) -> (Vec<u8>, &'static str, bool) {
    let sep_pos = find_subslice(input, b"\r\n\r\n");
    let (head, body) = match sep_pos {
        Some(pos) => (&input[..pos], &input[pos + 4..]),
        None => (input, &[][..]),
    };

    let head_text = String::from_utf8_lossy(head);
    let mut lines: Vec<String> = head_text.split("\r\n").map(|s| s.to_string()).collect();

    if lines.is_empty() {
        lines.push("GET / HTTP/1.1".to_string());
    }

    let inject_probe = rng.next_usize(2) == 0;
    let mut header_found = false;
    for line in lines.iter_mut().skip(1) {
        if line.to_ascii_lowercase().starts_with("content-length:") {
            header_found = true;
            *line = format!("Content-Length: {}", body.len());
            break;
        }
    }
    if !header_found {
        lines.push(format!("Content-Length: {}", body.len()));
    }
    if inject_probe {
        lines.push("X-Fuzz-Probe: 0".to_string());
    }

    let mut out = Vec::new();
    for (idx, line) in lines.iter().enumerate() {
        if idx > 0 {
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(line.as_bytes());
    }
    out.extend_from_slice(b"\r\n\r\n");
    out.extend_from_slice(body);
    if out.len() > cap {
        out.truncate(cap);
    }
    (out, "http_header_inject_and_cl_sync", true)
}

fn mutate_json(input: &[u8], cap: usize, rng: &mut Xorshift64Star) -> (Vec<u8>, &'static str, bool) {
    let text = String::from_utf8_lossy(input);
    let trimmed_start = text.len() - text.trim_start().len();
    let trimmed_end = text.trim_end().len();
    let body = &text[trimmed_start..trimmed_end];

    let (inner, closed) = if body.starts_with('{') && body.ends_with('}') {
        (&body[1..body.len() - 1], true)
    } else {
        (body, false)
    };

    let mut new_inner = inner.trim().to_string();
    if rng.next_usize(2) == 0 {
        let value = if rng.next_usize(2) == 0 {
            "2147483647"
        } else {
            "null"
        };
        if new_inner.is_empty() {
            new_inner = format!("\"_fuzz_edge\":{value}");
        } else {
            let last = new_inner.chars().rev().find(|c| !c.is_whitespace());
            let sep = if last == Some('{') || last.is_none() || last == Some(',') {
                ""
            } else {
                ","
            };
            new_inner = format!("{new_inner}{sep}\"_fuzz_edge\":{value}");
        }
    } else if new_inner.is_empty() {
        new_inner = "\"_fuzz_edge\":0".to_string();
    } else {
        let mut chars: Vec<char> = new_inner.chars().collect();
        if let Some(pos) = chars.iter().position(|c| *c == ':') {
            chars.insert(pos + 1, '0');
        } else {
            chars.push(' ');
        }
        new_inner = chars.into_iter().collect();
    }

    let mut out = String::new();
    out.push('{');
    out.push_str(&new_inner);
    if closed {
        out.push('}');
    }
    let mut bytes = out.into_bytes();
    if bytes.len() > cap {
        bytes.truncate(cap);
    }
    (bytes, "json_kv_boundary_inject", false)
}

fn mutate_varint(input: &[u8], cap: usize, rng: &mut Xorshift64Star) -> (Vec<u8>, &'static str, bool) {
    let interesting: [u32; 5] = [0, 127, 128, 16384, u32::MAX];
    let value = interesting[rng.next_usize(interesting.len())];

    let mut consumed = 0usize;
    while consumed < input.len() {
        let b = input[consumed];
        consumed += 1;
        if b & 0x80 == 0 {
            break;
        }
        if consumed >= 5 {
            break;
        }
    }
    let trailing = if consumed < input.len() {
        &input[consumed..]
    } else {
        &[][..]
    };

    let mut out = Vec::with_capacity(5 + trailing.len());
    let mut v = value;
    loop {
        let mut byte = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if v == 0 {
            break;
        }
    }
    out.extend_from_slice(trailing);
    if out.len() > cap {
        out.truncate(cap);
    }
    (out, "varint_boundary_reencode", true)
}

fn mutate_raw(input: &[u8], cap: usize, rng: &mut Xorshift64Star) -> (Vec<u8>, &'static str, bool) {
    const INTERESTING: [u8; 4] = [0x00, 0x7f, 0x80, 0xff];
    let mut out = input.to_vec();
    if out.is_empty() {
        out.push(INTERESTING[rng.next_usize(INTERESTING.len())]);
    } else if rng.next_usize(2) == 0 {
        let idx = rng.next_usize(out.len());
        out[idx] = INTERESTING[rng.next_usize(INTERESTING.len())];
    } else {
        let idx = rng.next_usize(out.len() + 1);
        out.insert(idx, INTERESTING[rng.next_usize(INTERESTING.len())]);
    }
    if out.len() > cap {
        out.truncate(cap);
    }
    (out, "raw_interesting_byte", false)
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_tlv(payload: &[u8]) -> Vec<u8> {
        let mut v = vec![0xaa, 0xbb];
        v.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        v.extend_from_slice(payload);
        v
    }

    #[test]
    fn tlv_length_updated() {
        let input = make_tlv(b"payload-123");
        assert_eq!(detect_frame_format(&input), FrameFormat::Tlv);
        let cfg = FrameMutationConfig::default();
        let (out, preview) = mutate_frame(&input, &cfg);
        assert!(preview.length_field_updated);
        assert_eq!(preview.mutation_op, "tlv_payload_resize_and_len_fix");
        let declared = u16::from_be_bytes([out[2], out[3]]) as usize;
        assert_eq!(declared, out.len().saturating_sub(4));
    }

    #[test]
    fn http_headers_preserved() {
        let input = b"GET /x HTTP/1.1\r\nHost: example.com\r\n\r\nhello";
        let cfg = FrameMutationConfig::default();
        let (_out, preview) = mutate_frame(input, &cfg);
        assert_eq!(preview.detected_format, FrameFormat::HttpHeaders);
        assert!(preview.length_field_updated);
        assert_eq!(preview.mutation_op, "http_header_inject_and_cl_sync");
        let out = &_out;
        assert!(out.starts_with(b"GET /x HTTP/1.1\r\n"));
        assert!(find_subslice(out, b"Host: example.com").is_some());
        assert!(find_subslice(out, b"Content-Length: 5").is_some());
    }

    #[test]
    fn json_braces_preserved() {
        let input = br#"{"a":1}"#;
        assert_eq!(detect_frame_format(input), FrameFormat::JsonObject);
        let cfg = FrameMutationConfig::default();
        let (out, preview) = mutate_frame(input, &cfg);
        assert!(!preview.length_field_updated);
        assert_eq!(preview.mutation_op, "json_kv_boundary_inject");
        assert_eq!(out.first(), Some(&b'{'));
        assert_eq!(out.last(), Some(&b'}'));
    }

    #[test]
    fn varint_leb128_terminator() {
        let input = [0x80, 0x80, 0x01, 0x42];
        let cfg = FrameMutationConfig::default();
        let (out, preview) = mutate_frame(&input, &cfg);
        assert_eq!(preview.detected_format, FrameFormat::VarintStream);
        assert_eq!(preview.mutation_op, "varint_boundary_reencode");
        assert!(out.contains(&0x42));
        let mut idx = 0usize;
        while idx < out.len() && out[idx] & 0x80 != 0 {
            idx += 1;
        }
        assert!(idx < out.len());
        assert_eq!(out[idx] & 0x80, 0);
    }

    #[test]
    fn empty_and_determinism() {
        let cfg = FrameMutationConfig::default();
        let (out, preview) = mutate_frame(&[], &cfg);
        assert_eq!(preview.detected_format, FrameFormat::RawFallback);
        assert_eq!(out.len(), 1);
        assert_eq!(preview.mutation_op, "raw_interesting_byte");

        let input = b"some raw bytes";
        let (a, pa) = mutate_frame(input, &cfg);
        let (b, pb) = mutate_frame(input, &cfg);
        assert_eq!(a, b);
        assert_eq!(pa, pb);
    }
}