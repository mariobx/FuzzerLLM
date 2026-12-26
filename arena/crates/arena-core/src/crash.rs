#![forbid(unsafe_code)]
//! Crash trace parsing, severity classification, and hex formatting utilities.

use std::fmt;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Severity of a crash, ordered from most to least severe.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CrashSeverity {
    Critical,
    High,
    Medium,
    Low,
    Functional,
}

impl CrashSeverity {
    /// Returns the canonical string representation of this severity.
    pub fn as_str(&self) -> &'static str {
        match self {
            CrashSeverity::Critical => "critical",
            CrashSeverity::High => "high",
            CrashSeverity::Medium => "medium",
            CrashSeverity::Low => "low",
            CrashSeverity::Functional => "functional",
        }
    }
}

impl fmt::Display for CrashSeverity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A parsed crash trace with normalized fields.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ParsedCrash {
    pub error_kind: String,
    pub top_frame: String,
    pub normalized_frames: Vec<String>,
    pub signature: String,
    pub severity: CrashSeverity,
    pub is_security_impact: bool,
}

/// A single row of a hex dump.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct HexRow {
    pub offset: usize,
    pub hex_bytes: Vec<String>,
    pub ascii: String,
}

/// Classify a crash by its error kind string.
///
/// Returns `(severity, is_security_impact)`.
pub fn classify_severity(error_kind: &str) -> (CrashSeverity, bool) {
    let lower = error_kind.to_ascii_lowercase();

    let critical_markers = [
        "heap-use-after-free",
        "heap-buffer-overflow",
        "stack-buffer-overflow",
        "double-free",
        "use-after-poison",
        "command-injection",
        "sql-injection",
        "code-injection",
        "fuzzersecurityissuecritical",
        "fuzzersecurityissuehigh",
        "remote code execution",
    ];
    if critical_markers.iter().any(|m| lower.contains(m)) {
        return (CrashSeverity::Critical, true);
    }

    let high_markers = [
        "segv",
        "global-buffer-overflow",
        "buffer-overflow",
        "stack-overflow",
        "deadly signal",
        "null-dereference",
        "dereferencing null",
        "out-of-bounds",
        "index out of bounds",
        "index out of range",
        "slice bounds out of range",
    ];
    if high_markers.iter().any(|m| lower.contains(m)) {
        return (CrashSeverity::High, true);
    }

    let medium_markers = [
        "signed integer overflow",
        "unsigned integer overflow",
        "shift exponent",
        "division by zero",
        "zerodivisionerror",
        "runtime error",
        "memory leak",
        "detected memory leaks",
        "out-of-memory",
        "fuzzersecurityissuemedium",
    ];
    if medium_markers.iter().any(|m| lower.contains(m)) {
        return (CrashSeverity::Medium, true);
    }

    let low_markers = [
        "timeout",
        "panic",
        "fatal error",
        "nullpointerexception",
        "rangeerror",
        "typeerror",
        "valueerror",
        "keyerror",
        "attributeerror",
        "indexerror",
    ];
    if low_markers.iter().any(|m| lower.contains(m)) {
        return (CrashSeverity::Low, false);
    }

    (CrashSeverity::Functional, false)
}

/// Parse a raw crash log into a `ParsedCrash`.
pub fn parse_crash_trace(raw_log: &str) -> ParsedCrash {
    let error_kind = extract_error_kind(raw_log);
    let normalized_frames = extract_frames(raw_log);
    let top_frame = normalized_frames.first().cloned().unwrap_or_default();
    let signature = compute_signature(&error_kind, &normalized_frames);
    let (severity, is_security_impact) = classify_severity(&error_kind);

    ParsedCrash {
        error_kind,
        top_frame,
        normalized_frames,
        signature,
        severity,
        is_security_impact,
    }
}

fn strip_pid_prefix(s: &str) -> &str {
    let s = s.trim_start();
    if let Some(rest) = s.strip_prefix("==") {
        let after_digits = rest.trim_start_matches(|c: char| c.is_ascii_digit());
        if let Some(after_close) = after_digits.strip_prefix("==") {
            return after_close.trim_start();
        }
    }
    s
}

fn extract_error_kind(raw_log: &str) -> String {
    let lines: Vec<&str> = raw_log.lines().collect();

    // a) ASan / MSan / TSan / LSan / libFuzzer
    let asan_kind = for_sanitizer_kind(&lines);
    if let Some(kind) = asan_kind {
        return kind;
    }

    // b) UBSan
    for line in &lines {
        let trimmed = line.trim();
        if trimmed.contains("runtime error:") && !trimmed.starts_with("panic:") {
            let after = trimmed
                .split_once("runtime error:")
                .map(|x| x.1)
                .unwrap_or("")
                .trim();
            // Take up to the first ':' or newline
            let result = after.split(':').next().unwrap_or(after).trim();
            if !result.is_empty() {
                return result.to_string();
            }
        }
    }

    // c) Jazzer security issues
    for line in &lines {
        let trimmed = line.trim();
        if trimmed.contains("FuzzerSecurityIssueCritical") {
            return "FuzzerSecurityIssueCritical".to_string();
        }
        if trimmed.contains("FuzzerSecurityIssueHigh") {
            return "FuzzerSecurityIssueHigh".to_string();
        }
        if trimmed.contains("FuzzerSecurityIssueMedium") {
            return "FuzzerSecurityIssueMedium".to_string();
        }
    }

    // d) Rust panic
    for (i, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.contains("panicked at '") {
            // Extract message inside single quotes
            if let Some(pos) = trimmed.find("panicked at '") {
                let rest = &trimmed[pos + "panicked at '".len()..];
                if let Some(end) = rest.find('\'') {
                    return rest[..end].to_string();
                }
            }
        }
        if trimmed.contains("panicked at ") {
            // Modern Rust 1.73+ format: take next non-empty line
            for next_line in lines.iter().skip(i + 1) {
                let nl = next_line.trim();
                if !nl.is_empty() {
                    return nl.to_string();
                }
            }
        }
    }

    // e) Go panic
    for line in &lines {
        let trimmed = line.trim();
        if trimmed.starts_with("panic:") {
            let after = trimmed
                .split_once("panic:")
                .map(|x| x.1)
                .unwrap_or("")
                .trim();
            if !after.is_empty() {
                return after.to_string();
            }
        }
    }

    // f) Swift fatal error
    for line in &lines {
        let trimmed = line.trim();
        if trimmed.starts_with("Fatal error:") {
            let after = trimmed
                .split_once("Fatal error:")
                .map(|x| x.1)
                .unwrap_or("")
                .trim();
            // Strip " : file " suffix if present
            let result = if let Some(pos) = after.find(": file ") {
                &after[..pos]
            } else {
                after
            };
            let result = result.trim();
            if !result.is_empty() {
                return result.to_string();
            }
        }
    }

    // g) Java/Kotlin exceptions
    for line in &lines {
        let trimmed = line.trim();
        if trimmed.contains("Exception") && !trimmed.starts_with("== Java Exception:") {
            // Extract the exception class name (e.g. java.lang.NullPointerException)
            // Look for a token ending in "Exception" or "Error"
            for token in trimmed.split_whitespace() {
                let clean = token.trim_end_matches([':', ',', ';']);
                if (clean.ends_with("Exception") || clean.ends_with("Error"))
                    && (clean.len() > "Exception".len() || clean.contains('.'))
                {
                    return clean.to_string();
                }
            }
        }
    }

    // h) JavaScript/Node/Jazzer.js
    for line in &lines {
        let trimmed = line.trim();
        if trimmed.starts_with("== JavaScript Error:") {
            continue;
        }
        for prefix in [
            "TypeError:",
            "RangeError:",
            "ReferenceError:",
            "SyntaxError:",
            "Error:",
        ] {
            if trimmed.starts_with(prefix) {
                return trimmed.to_string();
            }
        }
    }

    // i) Python Traceback
    if lines.iter().any(|l| l.contains("Traceback (most recent call last):")) {
        // Find the last non-empty non-indented line containing ':'
        let mut last_exception: Option<String> = None;
        for line in lines.iter().rev() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            // Non-indented: doesn't start with whitespace
            if line.starts_with(' ') || line.starts_with('\t') {
                continue;
            }
            if trimmed.contains(':') {
                // Extract exception class before ':'
                let before_colon = trimmed.split(':').next().unwrap_or("").trim();
                if !before_colon.is_empty() {
                    last_exception = Some(before_colon.to_string());
                    break;
                }
            }
        }
        if let Some(exc) = last_exception {
            return exc;
        }
    }

    // j) Fallback
    "unknown crash".to_string()
}

fn for_sanitizer_kind(lines: &[&str]) -> Option<String> {
    let markers = [
        "AddressSanitizer",
        "MemorySanitizer",
        "ThreadSanitizer",
        "LeakSanitizer",
        "libFuzzer",
    ];

    let mut summary_kind: Option<String> = None;

    for &marker in &markers {
        let error_prefix = format!("ERROR: {marker}:");
        let summary_prefix = format!("SUMMARY: {marker}:");

        for line in lines {
            let trimmed = line.trim();
            let clean = strip_pid_prefix(trimmed);

            if clean.starts_with(&error_prefix) {
                let after_san = if let Some(pos) = clean.find(&format!("{marker}:")) {
                    clean[pos + marker.len() + 1..].trim()
                } else {
                    ""
                };
                if after_san.starts_with("deadly signal") {
                    return Some("deadly signal".to_string());
                }
                if let Some(first_token) = after_san.split_whitespace().next() {
                    if !first_token.is_empty() {
                        return Some(first_token.to_string());
                    }
                }
            } else if clean.starts_with(&summary_prefix) && summary_kind.is_none() {
                let after_san = if let Some(pos) = clean.find(&format!("{marker}:")) {
                    clean[pos + marker.len() + 1..].trim()
                } else {
                    ""
                };
                if after_san.starts_with("deadly signal") {
                    summary_kind = Some("deadly signal".to_string());
                } else if let Some(first_token) = after_san.split_whitespace().next() {
                    if !first_token.is_empty() {
                        summary_kind = Some(first_token.to_string());
                    }
                }
            }
        }
    }

    summary_kind
}

fn extract_frames(raw_log: &str) -> Vec<String> {
    let lines: Vec<&str> = raw_log.lines().collect();
    let mut frames: Vec<String> = Vec::new();

    for line in &lines {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let normalized = if let Some(frame) = parse_numbered_frame(trimmed) {
            Some(frame)
        } else if let Some(frame) = parse_python_frame(trimmed) {
            Some(frame)
        } else if let Some(frame) = parse_go_frame(trimmed) {
            Some(frame)
        } else if let Some(frame) = parse_at_frame(trimmed) {
            Some(frame)
        } else if let Some((num, rest)) = trimmed.split_once(": ") {
            if !num.is_empty() && num.chars().all(|c| c.is_ascii_digit()) {
                let norm = normalize_frame(rest.trim());
                if !is_noise_frame(&norm) {
                    frames.push(norm);
                }
            }
            None
        } else {
            None
        };

        if let Some(frame) = normalized {
            if !is_noise_frame(&frame) {
                frames.push(frame);
            }
        }
    }

    frames
}

fn normalize_frame(s: &str) -> String {
    let stripped = strip_hex_address(s);
    let stripped = stripped.strip_prefix("in ").unwrap_or(&stripped);
    collapse_spaces(stripped)
}

fn parse_numbered_frame(trimmed: &str) -> Option<String> {
    // Lines starting with #<num>
    if !trimmed.starts_with('#') {
        return None;
    }
    let after_hash = trimmed.trim_start_matches('#');
    let after_num = after_hash.trim_start_matches(|c: char| c.is_ascii_digit());
    let after_num = after_num.trim_start();
    // Reject libFuzzer status ticker lines (e.g. "#13\tINITED cov: 5 ...")
    if after_num.starts_with("INITED")
        || after_num.starts_with("NEW")
        || after_num.starts_with("REDUCE")
        || after_num.starts_with("DONE")
        || after_num.starts_with("pulse")
        || after_num.starts_with("RELOAD")
        || after_num.starts_with("READ")
        || (after_num.contains("cov:") && (after_num.contains("exec/s:") || after_num.contains("corp:")))
    {
        return None;
    }
    // Strip 0x[0-9a-fA-F]+
    let stripped = strip_hex_address(after_num);
    // Strip leading "in "
    let stripped = stripped.strip_prefix("in ").unwrap_or(&stripped);
    // Collapse spaces
    let collapsed = collapse_spaces(stripped);
    if collapsed.is_empty() {
        None
    } else {
        Some(collapsed)
    }
}

fn parse_python_frame(trimmed: &str) -> Option<String> {
    // File "test.py", line 5, in main
    if !trimmed.starts_with("File ") {
        return None;
    }
    let after_file = trimmed.strip_prefix("File ")?;
    // Extract filename in quotes
    let filename = extract_quoted_string(after_file)?;
    // Extract line number
    let line_num = extract_line_number(after_file)?;
    // Extract function name after "in "
    let func = extract_in_function(after_file).unwrap_or_default();
    let frame = if func.is_empty() {
        format!("{}:{}", filename, line_num)
    } else {
        format!("{}:{} in {}", filename, line_num, func)
    };
    Some(frame)
}

fn parse_go_frame(trimmed: &str) -> Option<String> {
    // main.main() or /app/main.go:42 +0x125
    if trimmed.starts_with("main.") || trimmed.starts_with("/") {
        // Strip +0x[0-9a-fA-F]+
        let stripped = strip_go_offset(trimmed);
        if !stripped.is_empty() {
            return Some(stripped);
        }
    }
    None
}

fn parse_at_frame(trimmed: &str) -> Option<String> {
    // Lines starting with "at "
    if !trimmed.starts_with("at ") {
        return None;
    }
    let after_at = trimmed.strip_prefix("at ")?;
    // Strip hex addresses
    let stripped = strip_hex_address(after_at);
    let collapsed = collapse_spaces(&stripped);
    if collapsed.is_empty() {
        None
    } else {
        Some(collapsed)
    }
}

fn strip_hex_address(s: &str) -> String {
    // Remove 0x[0-9a-fA-F]+ tokens
    let mut result = String::with_capacity(s.len());
    let mut chars = s.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        if c == '0' && chars.peek().is_some_and(|&(_, nc)| nc == 'x') {
            // Skip 0x and following hex digits
            chars.next(); // skip 'x'
            while let Some(&(_, hc)) = chars.peek() {
                if hc.is_ascii_hexdigit() {
                    chars.next();
                } else {
                    break;
                }
            }
            // Skip trailing space
            if chars.peek().is_some_and(|&(_, sc)| sc == ' ') {
                chars.next();
            }
            let _ = i;
        } else {
            result.push(c);
        }
    }
    result.trim().to_string()
}

fn strip_go_offset(s: &str) -> String {
    // Strip +0x[0-9a-fA-F]+
    if let Some(pos) = s.find("+0x") {
        let before = &s[..pos];
        return before.trim().to_string();
    }
    s.trim().to_string()
}

fn collapse_spaces(s: &str) -> String {
    let mut result = String::with_capacity(s.len());
    let mut prev_space = false;
    for c in s.chars() {
        if c == ' ' {
            if !prev_space && !result.is_empty() {
                result.push(' ');
            }
            prev_space = true;
        } else {
            result.push(c);
            prev_space = false;
        }
    }
    result.trim().to_string()
}

fn extract_quoted_string(s: &str) -> Option<&str> {
    let start = s.find('"')?;
    let rest = &s[start + 1..];
    let end = rest.find('"')?;
    Some(&rest[..end])
}

fn extract_line_number(s: &str) -> Option<usize> {
    let after_line = s.find("line ")?;
    let rest = &s[after_line + 5..];
    let num_str: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    num_str.parse().ok()
}

fn extract_in_function(s: &str) -> Option<&str> {
    let after_in = s.rfind(", in ")?;
    Some(s[after_in + 5..].trim())
}

fn is_noise_frame(frame: &str) -> bool {
    const NOISE_MARKERS: &[&str] = &[
        "__asan_",
        "__ubsan_",
        "__sanitizer_",
        "__libc_start_main",
        "_start",
        "libFuzzer",
        "fuzzer::",
        "std::panicking",
        "core::panicking",
    ];
    let trimmed = frame.trim();
    NOISE_MARKERS.iter().any(|m| trimmed.contains(m))
        || trimmed.contains("/rustc/")
        || trimmed.contains("panicking.rs")
}

fn compute_signature(error_kind: &str, normalized_frames: &[String]) -> String {
    let top3: Vec<&str> = normalized_frames.iter().take(3).map(String::as_str).collect();
    let input = format!("{}\n{}", error_kind, top3.join("\n"));
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    let hash = hasher.finalize();
    let hex = hex::encode(hash);
    hex[..16].to_string()
}

/// Format a slice of bytes into hex dump rows.
pub fn format_hex_slice(bytes: &[u8], offset: usize, length: usize) -> Vec<HexRow> {
    if bytes.is_empty() || offset >= bytes.len() || length == 0 {
        return Vec::new();
    }
    let end = offset.saturating_add(length).min(bytes.len());
    let slice = &bytes[offset..end];
    let mut rows = Vec::new();
    for (idx, chunk) in slice.chunks(16).enumerate() {
        let row_offset = offset + idx * 16;
        let hex_bytes: Vec<String> = chunk.iter().map(|b| format!("{b:02X}")).collect();
        let ascii: String = chunk
            .iter()
            .map(|&b| if (0x20..=0x7e).contains(&b) { b as char } else { '.' })
            .collect();
        rows.push(HexRow {
            offset: row_offset,
            hex_bytes,
            ascii,
        });
    }
    rows
}

/// Format a hex preview of up to `max_bytes` bytes.
pub fn format_hex_preview(bytes: &[u8], max_bytes: usize) -> String {
    if bytes.is_empty() {
        return "0x".to_string();
    }
    let preview_len = max_bytes.min(bytes.len());
    let hex_parts: Vec<String> = bytes[..preview_len]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let mut result = format!("0x{}", hex_parts.join(" "));
    if bytes.len() > max_bytes {
        result.push_str(" ...");
    }
    result
}

/// Format a hex dump of a byte slice.
pub fn format_hex_dump(bytes: &[u8], offset: usize, length: usize) -> String {
    let rows = format_hex_slice(bytes, offset, length);
    let mut out = String::new();
    for row in &rows {
        let hex_str = row.hex_bytes.join(" ");
        out.push_str(&format!("{:08x}  {} |{}|\n", row.offset, hex_str, row.ascii));
    }
    out
}


/// Map a textual error kind to a (CWE id, short description) pair.
///
/// Returns a fallback mapping when the error kind is not recognised.
pub fn map_error_to_cwe(error_kind: &str) -> (&'static str, &'static str) {
    let normalized = error_kind.trim().to_lowercase();
    let contains = |needles: &[&str]| -> bool {
        needles.iter().any(|needle| normalized.contains(needle))
    };
    if contains(&[
        "heap-buffer-overflow",
        "stack-buffer-overflow",
        "global-buffer-overflow",
        "buffer-overflow",
    ]) {
        return ("CWE-787", "Out-of-bounds Write");
    }
    if contains(&[
        "heap-use-after-free",
        "double-free",
        "use-after-poison",
        "use-after-poison",
    ]) {
        return ("CWE-416", "Use After Free");
    }
    if contains(&[
        "null-dereference",
        "dereferencing null",
        "nullpointerexception",
        "segv",
    ]) {
        return ("CWE-476", "NULL Pointer Dereference");
    }
    if contains(&[
        "out-of-bounds",
        "index out of bounds",
        "index out of range",
        "slice bounds",
        "char_boundary",
    ]) {
        return ("CWE-125", "Out-of-bounds Read or Slice Indexing");
    }
    if contains(&[
        "integer overflow",
        "shift exponent",
        "division by zero",
    ]) {
        return ("CWE-190", "Integer Overflow or Arithmetic Fault");
    }
    if contains(&["memory leak", "out-of-memory"]) {
        return ("CWE-400", "Uncontrolled Resource Consumption");
    }
    if contains(&[
        "command-injection",
        "sql-injection",
        "code-injection",
    ]) {
        return ("CWE-94", "Improper Control of Generation of Code");
    }
    ("CWE-20", "Improper Input Validation")
}

/// Extract a `(file, line)` location from a stack frame or stack line.
///
/// Recognises `file.ext:line` and `file.ext:line:col` substrings anywhere in
/// the input, e.g. `at crates/foo/src/bar.rs:739:23` or
/// `#0 0x123 in fn /src/a.c:42`. Returns `None` when no such location exists.
pub fn extract_frame_location(frame: &str) -> Option<(String, u32)> {
    let mut cursor = 0usize;
    while cursor <= frame.len() {
        let rest = &frame[cursor..];
        if let Some(colon) = rest.find(':') {
            let candidate = &rest[..colon];
            // The location must end in a known source extension.
            if candidate
                .split('.')
                .next_back()
                .map(|ext| matches!(ext, "rs" | "c" | "cpp" | "cc" | "h" | "hpp" | "py" | "go" | "js" | "ts" | "kt" | "swift" | "java"))
                .unwrap_or(false)
            {
                let rest_after = &rest[colon + 1..];
                let first = rest_after.split(':').next().unwrap_or("");
                if let Ok(line) = first.parse::<u32>() {
                    if line > 0 {
                        let clean = candidate.split_whitespace().next_back().unwrap_or(candidate).trim_start_matches('(').trim_end_matches(')');
                        return Some((clean.to_string(), line));
                    }
                }
            }
        }
        // Advance past the next ':' so we can scan for later locations.
        match rest.find(':') {
            Some(idx) => cursor += idx + 1,
            None => break,
        }
    }
    None
}

/// Build a SARIF 2.1.0 document describing a single arena crash.
#[allow(clippy::too_many_arguments)]
pub fn build_crash_sarif(
    crash_id: &str,
    signature: &str,
    error_kind: &str,
    severity: CrashSeverity,
    target_id: &str,
    top_frame: &str,
    stack_trace: &str,
) -> serde_json::Value {
    let (cwe_id, cwe_desc) = map_error_to_cwe(error_kind);
    let level = match severity {
        CrashSeverity::Critical | CrashSeverity::High => "error",
        CrashSeverity::Medium => "warning",
        CrashSeverity::Low | CrashSeverity::Functional => "note",
    };

    let location = extract_frame_location(top_frame);
    let (uri, start_line) = location.unwrap_or((format!("{}:crash", target_id), 1));

    let mut thread_flow_locations = serde_json::json!([]);
    let mut code_flow_locations = serde_json::json!([]);
    let mut index = 0u32;
    for line in stack_trace.lines() {
        if line.trim().is_empty() {
            continue;
        }
        if let Some((loc_uri, loc_line)) = extract_frame_location(line) {
            thread_flow_locations
                .as_array_mut()
                .unwrap()
                .push(serde_json::json!({
                    "id": index,
                    "location": {
                        "physicalLocation": {
                            "artifactLocation": { "uri": loc_uri },
                            "region": { "startLine": loc_line }
                        }
                    }
                }));
            code_flow_locations
                .as_array_mut()
                .unwrap()
                .push(serde_json::json!({ "threadFlowLocationIndex": index }));
            index += 1;
        }
    }
    if code_flow_locations.as_array().unwrap().is_empty() {
        code_flow_locations = serde_json::json!([{ "threadFlowLocationIndex": 0 }]);
    }

    serde_json::json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "arena",
                    "informationUri": "https://example.com/arena",
                    "version": env!("CARGO_PKG_VERSION"),
                    "rules": [{
                        "id": cwe_id,
                        "shortDescription": { "text": cwe_desc },
                        "properties": { "tags": ["arena", "crash"] }
                    }]
                }
            },
            "results": [{
                "ruleId": cwe_id,
                "level": level,
                "message": { "text": signature },
                "fingerprints": {
                    "arenaSignature": crash_id
                },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": uri },
                        "region": { "startLine": start_line }
                    }
                }],
                "codeFlows": [{
                    "codeFlowTarget": { "threadIndex": 0 },
                    "threadFlows": [{
                        "locations": code_flow_locations
                    }]
                }]
            }]
        }]
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_map_error_to_cwe() {
        assert_eq!(map_error_to_cwe("heap-buffer-overflow"), ("CWE-787", "Out-of-bounds Write"));
        assert_eq!(map_error_to_cwe("heap-use-after-free"), ("CWE-416", "Use After Free"));
        assert_eq!(map_error_to_cwe("null-dereference"), ("CWE-476", "NULL Pointer Dereference"));
        assert_eq!(map_error_to_cwe("index out of bounds"), ("CWE-125", "Out-of-bounds Read or Slice Indexing"));
        assert_eq!(map_error_to_cwe("division by zero"), ("CWE-190", "Integer Overflow or Arithmetic Fault"));
        assert_eq!(map_error_to_cwe("memory leak"), ("CWE-400", "Uncontrolled Resource Consumption"));
        assert_eq!(map_error_to_cwe("command-injection"), ("CWE-94", "Improper Control of Generation of Code"));
        assert_eq!(map_error_to_cwe("totally-unknown"), ("CWE-20", "Improper Input Validation"));
    }

    #[test]
    fn test_build_crash_sarif_has_location_cwe_and_codeflow() {
        let doc = build_crash_sarif(
            "crash-1",
            "arena panic",
            "heap-buffer-overflow",
            CrashSeverity::High,
            "target-1",
            "at crates/foo/src/bar.rs:739:23",
            "   #0 0x1 in fn /src/a.c:42\n   #1 0x2 in main /src/main.c:10",
        );
        assert_eq!(doc["version"], "2.1.0");
        let rule = &doc["runs"][0]["tool"]["driver"]["rules"][0];
        assert_eq!(rule["id"], "CWE-787");
        assert_eq!(rule["shortDescription"]["text"], "Out-of-bounds Write");
        assert_eq!(doc["runs"][0]["results"][0]["ruleId"], "CWE-787");
        assert_eq!(doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], "crates/foo/src/bar.rs");
        assert_eq!(doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"], 739);
        assert_eq!(doc["runs"][0]["results"][0]["fingerprints"]["arenaSignature"], "crash-1");
        assert_eq!(doc["runs"][0]["results"][0]["codeFlows"][0]["threadFlows"][0]["locations"].as_array().unwrap().len(), 2);
    }
}

#[cfg(test)]
mod sarif_tests {
    use super::*;

    #[test]
    fn test_classify_severity_critical() {
        assert_eq!(
            classify_severity("heap-use-after-free"),
            (CrashSeverity::Critical, true)
        );
        assert_eq!(
            classify_severity("HEAP-USE-AFTER-FREE"),
            (CrashSeverity::Critical, true)
        );
        assert_eq!(
            classify_severity("double-free"),
            (CrashSeverity::Critical, true)
        );
        assert_eq!(
            classify_severity("command-injection"),
            (CrashSeverity::Critical, true)
        );
        assert_eq!(
            classify_severity("FuzzerSecurityIssueCritical"),
            (CrashSeverity::Critical, true)
        );
        assert_eq!(
            classify_severity("remote code execution"),
            (CrashSeverity::Critical, true)
        );
    }

    #[test]
    fn test_classify_severity_high() {
        assert_eq!(
            classify_severity("SEGV"),
            (CrashSeverity::High, true)
        );
        assert_eq!(
            classify_severity("deadly signal"),
            (CrashSeverity::High, true)
        );
        assert_eq!(
            classify_severity("index out of bounds"),
            (CrashSeverity::High, true)
        );
        assert_eq!(
            classify_severity("slice bounds out of range"),
            (CrashSeverity::High, true)
        );
    }

    #[test]
    fn test_classify_severity_medium() {
        assert_eq!(
            classify_severity("signed integer overflow"),
            (CrashSeverity::Medium, true)
        );
        assert_eq!(
            classify_severity("division by zero"),
            (CrashSeverity::Medium, true)
        );
        assert_eq!(
            classify_severity("out-of-memory"),
            (CrashSeverity::Medium, true)
        );
        assert_eq!(
            classify_severity("FuzzerSecurityIssueMedium"),
            (CrashSeverity::Medium, true)
        );
    }

    #[test]
    fn test_classify_severity_low() {
        assert_eq!(
            classify_severity("timeout"),
            (CrashSeverity::Low, false)
        );
        assert_eq!(
            classify_severity("panic"),
            (CrashSeverity::Low, false)
        );
        assert_eq!(
            classify_severity("NullPointerException"),
            (CrashSeverity::Low, false)
        );
        assert_eq!(
            classify_severity("TypeError"),
            (CrashSeverity::Low, false)
        );
    }

    #[test]
    fn test_classify_severity_functional() {
        assert_eq!(
            classify_severity("something else"),
            (CrashSeverity::Functional, false)
        );
        assert_eq!(
            classify_severity(""),
            (CrashSeverity::Functional, false)
        );
    }

    #[test]
    fn test_severity_as_str_and_display() {
        assert_eq!(CrashSeverity::Critical.as_str(), "critical");
        assert_eq!(CrashSeverity::High.as_str(), "high");
        assert_eq!(CrashSeverity::Medium.as_str(), "medium");
        assert_eq!(CrashSeverity::Low.as_str(), "low");
        assert_eq!(CrashSeverity::Functional.as_str(), "functional");
        assert_eq!(format!("{}", CrashSeverity::Critical), "critical");
    }

    #[test]
    fn test_parse_asan_crash() {
        let log = r#"ERROR: AddressSanitizer: heap-use-after-free on address 0x602000000010 at pc 0x4f2a1b bp 0x7ffd12345678 sp 0x7ffd12345670
READ of size 4 at 0x602000000010 thread T0
    #0 0x4f2a1b in use_after_free src/main.rs:10:5
    #1 0x4f2b2c in main src/main.rs:20:1
    #2 0x7f1234567890 in __libc_start_main /usr/lib/libc.so.6
    #3 0x4004a8 in _start
"#;
        let parsed = parse_crash_trace(log);
        assert_eq!(parsed.error_kind, "heap-use-after-free");
        assert_eq!(parsed.severity, CrashSeverity::Critical);
        assert!(parsed.is_security_impact);
        assert_eq!(parsed.top_frame, "use_after_free src/main.rs:10:5");
        assert_eq!(parsed.normalized_frames.len(), 2); // noise frames filtered
        assert!(!parsed.normalized_frames[0].contains("__asan_"));
        assert!(!parsed
            .normalized_frames
            .iter()
            .any(|f| f.contains("__libc_start_main")));
        assert!(!parsed
            .normalized_frames
            .iter()
            .any(|f| f.contains("_start")));
        // Signature should be stable (ASLR-independent)
        let parsed2 = parse_crash_trace(log);
        assert_eq!(parsed.signature, parsed2.signature);
        assert_eq!(parsed.signature.len(), 16);
    }

    #[test]
    fn test_parse_ubsan_crash() {
        let log = r#"runtime error: signed integer overflow: 2147483647 + 1 cannot be represented in an 'i32'
    #0 0x4a1b2c in overflow_func src/overflow.rs:5:10
    #1 0x4a1d3e in main src/main.rs:10:1
"#;
        let parsed = parse_crash_trace(log);
        assert_eq!(parsed.error_kind, "signed integer overflow");
        assert_eq!(parsed.severity, CrashSeverity::Medium);
        assert!(parsed.is_security_impact);
        assert_eq!(parsed.top_frame, "overflow_func src/overflow.rs:5:10");
    }

    #[test]
    fn test_parse_python_crash() {
        let log = r#"Traceback (most recent call last):
  File "test.py", line 5, in main
    result = compute(x)
  File "compute.py", line 12, in compute
    return x / 0
ZeroDivisionError: division by zero
"#;
        let parsed = parse_crash_trace(log);
        assert_eq!(parsed.error_kind, "ZeroDivisionError");
        assert_eq!(parsed.severity, CrashSeverity::Medium);
        assert!(parsed.is_security_impact);
        assert_eq!(parsed.top_frame, "test.py:5 in main");
        assert_eq!(parsed.normalized_frames.len(), 2);
    }

    #[test]
    fn test_parse_go_crash() {
        let log = r#"panic: runtime error: index out of range [5] with length 3
main.main()
	/app/main.go:42 +0x125
runtime.gopanic
	/usr/local/go/src/runtime/panic.go:869 +0x25c
"#;
        let parsed = parse_crash_trace(log);
        assert_eq!(
            parsed.error_kind,
            "runtime error: index out of range [5] with length 3"
        );
        assert_eq!(parsed.severity, CrashSeverity::High);
        assert!(parsed.is_security_impact);
        assert_eq!(parsed.top_frame, "main.main()");
    }

    #[test]
    fn test_parse_rust_panic_crash() {
        let log = r#"thread 'main' panicked at 'index out of bounds: the len is 3 but the index is 5', src/main.rs:10:5
note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace
   0: std::panicking::rust_panic_with_hook
             at /rustc/src/libstd/src/panicking.rs:695:0
   1: core::panicking::panic_fmt
             at /rustc/src/libcore/src/panicking.rs:70:4
   2: core::panicking::panic_bounds_check
             at /rustc/src/libcore/src/panicking.rs:141:0
   3: main::main
             at ./src/main.rs:10:5
"#;
        let parsed = parse_crash_trace(log);
        assert_eq!(
            parsed.error_kind,
            "index out of bounds: the len is 3 but the index is 5"
        );
        assert_eq!(parsed.severity, CrashSeverity::High);
        assert!(parsed.is_security_impact);
        // Noise frames (std::panicking, core::panicking) should be filtered
        assert!(!parsed
            .normalized_frames
            .iter()
            .any(|f| f.contains("std::panicking")));
        assert!(!parsed
            .normalized_frames
            .iter()
            .any(|f| f.contains("core::panicking")));
        assert_eq!(parsed.top_frame, "main::main");
    }

    #[test]
    fn test_parse_js_crash() {
        let log = r#"== JavaScript Error:
TypeError: Cannot read property 'x' of undefined
    at Object.<anonymous> (/app/test.js:10:5)
    at Module._compile (node:internal/modules/cjs/loader:1201:27)
"#;
        let parsed = parse_crash_trace(log);
        assert_eq!(
            parsed.error_kind,
            "TypeError: Cannot read property 'x' of undefined"
        );
        assert_eq!(parsed.severity, CrashSeverity::Low);
        assert!(!parsed.is_security_impact);
        assert_eq!(parsed.top_frame, "Object.<anonymous> (/app/test.js:10:5)");
    }

    #[test]
    fn test_parse_java_crash() {
        let log = r#"== Java Exception:
java.lang.NullPointerException: Cannot invoke method on null object
	at com.example.Main.process(Main.java:42)
	at com.example.Main.main(Main.java:10)
"#;
        let parsed = parse_crash_trace(log);
        assert_eq!(parsed.error_kind, "java.lang.NullPointerException");
        assert_eq!(parsed.severity, CrashSeverity::Low);
        assert!(!parsed.is_security_impact);
        assert_eq!(parsed.top_frame, "com.example.Main.process(Main.java:42)");
    }

    #[test]
    fn test_parse_swift_crash() {
        let log = r#"Fatal error: Index out of range: index is less than lower bound
	0  libswiftCore.so 0x00000001a2b3c4d5
	1  MyApp 0x0000000100123456
"#;
        let parsed = parse_crash_trace(log);
        assert_eq!(
            parsed.error_kind,
            "Index out of range: index is less than lower bound"
        );
        assert_eq!(parsed.severity, CrashSeverity::High);
        assert!(parsed.is_security_impact);
    }

    #[test]
    fn test_parse_unknown_crash() {
        let log = "some random log line\nanother line\n";
        let parsed = parse_crash_trace(log);
        assert_eq!(parsed.error_kind, "unknown crash");
        assert_eq!(parsed.severity, CrashSeverity::Functional);
        assert!(!parsed.is_security_impact);
    }

    #[test]
    fn test_parse_jazzer_security_critical() {
        let log = r#"FuzzerSecurityIssueCritical: command-injection in handler
    #0 0x4a1b2c in handler src/handler.rs:5:10
"#;
        let parsed = parse_crash_trace(log);
        assert_eq!(parsed.error_kind, "FuzzerSecurityIssueCritical");
        assert_eq!(parsed.severity, CrashSeverity::Critical);
        assert!(parsed.is_security_impact);
    }

    #[test]
    fn test_parse_pid_prefixed_asan_segv_ignores_inited_ticker() {
        let log = r#"#13\tINITED cov: 5 ft: 5 corp: 2/10b exec/s: 0 rss: 43Mb
==2==ERROR: AddressSanitizer: SEGV on unknown address 0x0 (pc 0x562b sp 0x7ffd12345678 stack 0x7ffd12345000)
    #0 0x562b in parse_packet_header /src/buggy_packet.c:17:22
SUMMARY: AddressSanitizer: SEGV /src/buggy_packet.c:17:22 in parse_packet_header
"#;
        let parsed = parse_crash_trace(log);
        assert_eq!(parsed.error_kind, "SEGV");
        assert_eq!(parsed.severity, CrashSeverity::High);
        assert!(parsed.is_security_impact);
        assert!(parsed.top_frame.contains("parse_packet_header"));
        assert!(!parsed.top_frame.contains("INITED"));
    }

    #[test]
    fn test_parse_pid_prefixed_libfuzzer_deadly_signal() {
        let log = r#"#206693\tREDUCE cov: 53 ft: 10 corp: 5/20b exec/s: 100 rss: 50Mb
==2== ERROR: libFuzzer: deadly signal
SUMMARY: libFuzzer: deadly signal
"#;
        let parsed = parse_crash_trace(log);
        assert_eq!(parsed.error_kind, "deadly signal");
        assert_eq!(parsed.severity, CrashSeverity::High);
    }

    #[test]
    fn test_parse_ubsan_file_line_prefixed() {
        let log = r#"target.c:42:11: runtime error: signed integer overflow: 2147483647 + 1 cannot be represented in an 'i32'
"#;
        let parsed = parse_crash_trace(log);
        assert_eq!(parsed.severity, CrashSeverity::Medium);
        assert!(parsed.error_kind.contains("signed integer overflow"));
    }

    #[test]
    fn test_format_hex_slice_basic() {
        let bytes = [
            0x48, 0x65, 0x6c, 0x6c, 0x6f, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
            0x08, 0x09, 0x0a, 0x0b, 0x0c,
        ];
        let rows = format_hex_slice(&bytes, 0, 18);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].offset, 0);
        assert_eq!(rows[0].hex_bytes.len(), 16);
        assert_eq!(rows[0].hex_bytes[0], "48");
        assert_eq!(rows[0].hex_bytes[1], "65");
        assert_eq!(rows[0].ascii.len(), 16);
        assert_eq!(rows[0].ascii, "Hello...........");
        assert_eq!(rows[1].offset, 16);
        assert_eq!(rows[1].hex_bytes.len(), 2);
        assert_eq!(rows[1].hex_bytes[0], "0B");
        assert_eq!(rows[1].hex_bytes[1], "0C");
        assert_eq!(rows[1].ascii.len(), 2);
        assert_eq!(rows[1].ascii, "..");
    }

    #[test]
    fn test_format_hex_slice_empty() {
        let bytes: [u8; 0] = [];
        assert!(format_hex_slice(&bytes, 0, 10).is_empty());
    }

    #[test]
    fn test_format_hex_slice_offset_beyond_len() {
        let bytes = [1u8, 2, 3];
        assert!(format_hex_slice(&bytes, 10, 5).is_empty());
    }

    #[test]
    fn test_format_hex_slice_zero_length() {
        let bytes = [1u8, 2, 3];
        assert!(format_hex_slice(&bytes, 0, 0).is_empty());
    }

    #[test]
    fn test_format_hex_slice_offset_and_length() {
        let bytes = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];
        let rows = format_hex_slice(&bytes, 2, 3);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].offset, 2);
        assert_eq!(
            rows[0].hex_bytes,
            vec!["CC".to_string(), "DD".to_string(), "EE".to_string()]
        );
        assert_eq!(rows[0].ascii, "...");
    }

    #[test]
    fn test_format_hex_slice_max_length_no_panic() {
        let bytes = b"hello";
        let rows = format_hex_slice(bytes, 1, usize::MAX);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].offset, 1);
        assert_eq!(rows[0].hex_bytes.len(), 4);
        assert_eq!(rows[0].ascii, "ello");
    }

    #[test]
    fn test_format_hex_preview_basic() {
        let bytes = [0x01, 0x02, 0x03, 0x04, 0x05];
        let preview = format_hex_preview(&bytes, 3);
        assert_eq!(preview, "0x01 02 03 ...");
    }

    #[test]
    fn test_format_hex_preview_all_bytes() {
        let bytes = [0x01, 0x02, 0x03];
        let preview = format_hex_preview(&bytes, 10);
        assert_eq!(preview, "0x01 02 03");
    }

    #[test]
    fn test_format_hex_preview_empty() {
        let bytes: [u8; 0] = [];
        assert_eq!(format_hex_preview(&bytes, 10), "0x");
    }

    #[test]
    fn test_format_hex_dump_basic() {
        let bytes = [0x48, 0x65, 0x6c, 0x6c, 0x6f];
        let dump = format_hex_dump(&bytes, 0, 5);
        assert_eq!(dump, "00000000  48 65 6C 6C 6F |Hello|\n");
    }

    #[test]
    fn test_format_hex_dump_empty() {
        let bytes: [u8; 0] = [];
        assert_eq!(format_hex_dump(&bytes, 0, 10), "");
    }

    #[test]
    fn test_format_hex_dump_offset() {
        let bytes = [0x00, 0x00, 0x41, 0x42, 0x43];
        let dump = format_hex_dump(&bytes, 2, 3);
        assert_eq!(dump, "00000002  41 42 43 |ABC|\n");
    }

    #[test]
    fn test_signature_stability() {
        let log1 = r#"ERROR: AddressSanitizer: heap-use-after-free on address 0x602000000010 at pc 0x4f2a1b
    #0 0x4f2a1b in use_after_free src/main.rs:10:5
    #1 0x4f2b2c in main src/main.rs:20:1
"#;
        let log2 = r#"ERROR: AddressSanitizer: heap-use-after-free on address 0x602000000010 at pc 0x4f2a1b
    #0 0x4f2a1b in use_after_free src/main.rs:10:5
    #1 0x4f2b2c in main src/main.rs:20:1
"#;
        let p1 = parse_crash_trace(log1);
        let p2 = parse_crash_trace(log2);
        assert_eq!(p1.signature, p2.signature);
        assert_eq!(p1.signature.len(), 16);
        // Verify it's valid hex
        for c in p1.signature.chars() {
            assert!(c.is_ascii_hexdigit());
        }
    }

    #[test]
    fn test_deadly_signal_classification() {
        let log = r#"ERROR: AddressSanitizer: deadly signal
    #0 0x4f2a1b in crash_func src/crash.rs:5:10
"#;
        let parsed = parse_crash_trace(log);
        assert_eq!(parsed.error_kind, "deadly signal");
        assert_eq!(parsed.severity, CrashSeverity::High);
        assert!(parsed.is_security_impact);
    }

    #[test]
    fn test_rust_panic_modern_format() {
        let log = r#"thread 'main' panicked at src/main.rs:10:5:
index out of bounds: the len is 3 but the index is 5
note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace
   0: std::panicking::rust_panic_with_hook
   1: main::main
             at ./src/main.rs:10:5
"#;
        let parsed = parse_crash_trace(log);
        assert_eq!(
            parsed.error_kind,
            "index out of bounds: the len is 3 but the index is 5"
        );
        assert_eq!(parsed.severity, CrashSeverity::High);
        assert!(parsed.is_security_impact);
    }

    #[test]
    fn test_hex_row_serde_roundtrip() {
        let row = HexRow {
            offset: 0,
            hex_bytes: vec!["48".to_string(), "65".to_string()],
            ascii: "He".to_string(),
        };
        let json = serde_json::to_string(&row).unwrap();
        let deserialized: HexRow = serde_json::from_str(&json).unwrap();
        assert_eq!(row, deserialized);
    }

    #[test]
    fn test_parsed_crash_serde_roundtrip() {
        let parsed = ParsedCrash {
            error_kind: "heap-use-after-free".to_string(),
            top_frame: "use_after_free src/main.rs:10:5".to_string(),
            normalized_frames: vec!["use_after_free src/main.rs:10:5".to_string()],
            signature: "abcdef0123456789".to_string(),
            severity: CrashSeverity::Critical,
            is_security_impact: true,
        };
        let json = serde_json::to_string(&parsed).unwrap();
        let deserialized: ParsedCrash = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, deserialized);
    }

    #[test]
    fn test_crash_severity_serde_roundtrip() {
        let sev = CrashSeverity::High;
        let json = serde_json::to_string(&sev).unwrap();
        assert_eq!(json, "\"high\"");
        let deserialized: CrashSeverity = serde_json::from_str(&json).unwrap();
        assert_eq!(sev, deserialized);
    }
}
