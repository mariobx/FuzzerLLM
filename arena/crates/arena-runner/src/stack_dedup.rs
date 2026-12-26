#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum SanitizerKind {
    Asan,
    Ubsan,
    Msan,
    Tsan,
    Panic,
    Segv,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StackFrame {
    pub index: usize,
    pub function: String,
    pub location: Option<String>,
    pub is_runtime: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ParsedTrace {
    pub sanitizer: SanitizerKind,
    pub error_type: String,
    pub frames: Vec<StackFrame>,
    pub signature_hash: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DedupCluster {
    pub cluster_id: String,
    pub representative_idx: usize,
    pub sanitizer: SanitizerKind,
    pub error_type: String,
    pub member_indices: Vec<usize>,
    pub similarity_scores: Vec<f64>,
}

const MAX_FRAMES: usize = 64;

fn is_runtime_frame(function: &str) -> bool {
    const RUNTIME_PREFIXES: &[&str] = &[
        "__asan_",
        "__sanitizer_",
        "__libc_",
        "std::panicking",
        "core::panicking",
        "rust_begin_unwind",
        "LLVMFuzzerTestOneInput",
    ];
    RUNTIME_PREFIXES
        .iter()
        .any(|prefix| function.starts_with(prefix) || function.contains(prefix))
}

fn detect_sanitizer(raw: &str) -> SanitizerKind {
    if raw.contains("AddressSanitizer") {
        return SanitizerKind::Asan;
    }
    if raw.contains("UndefinedBehaviorSanitizer") || raw.contains("runtime error:") {
        return SanitizerKind::Ubsan;
    }
    if raw.contains("MemorySanitizer") {
        return SanitizerKind::Msan;
    }
    if raw.contains("ThreadSanitizer") {
        return SanitizerKind::Tsan;
    }
    if raw.contains("panicked at") || raw.contains("RUST_BACKTRACE") {
        return SanitizerKind::Panic;
    }
    if raw.contains("SEGV") || raw.contains("Segmentation fault") {
        return SanitizerKind::Segv;
    }
    SanitizerKind::Unknown
}

fn extract_error_type(raw: &str) -> String {
    const KNOWN: &[&str] = &[
        "heap-buffer-overflow",
        "stack-buffer-overflow",
        "use-after-free",
        "index-out-of-bounds",
        "null-deref",
    ];

    for kind in KNOWN {
        if raw.contains(kind) {
            return (*kind).to_string();
        }
    }

    if raw.contains("runtime error:") {
        if let Some(rest) = raw.split("runtime error:").nth(1) {
            let token = rest
                .split_whitespace()
                .next()
                .unwrap_or("")
                .trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_');
            if !token.is_empty() {
                return token.to_string();
            }
        }
    }

    "unknown".to_string()
}

fn parse_frame_line(line: &str) -> Option<(String, Option<String>)> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }

    // Format: "#0 0x... in func_name file:line"
    if let Some(rest) = trimmed.strip_prefix('#') {
        let (_, after_idx) = rest.split_once(char::is_whitespace)?;
        let after_idx = after_idx.trim();
        if let Some(after_in) = after_idx.split_once(" in ") {
            let mut parts = after_in.1.trim().splitn(2, char::is_whitespace);
            let function = parts.next()?.to_string();
            let location = parts
                .next()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            if function.is_empty() {
                return None;
            }
            return Some((function, location));
        }
        // Fallback: no "in"
        return None;
    }

    // Format: "at file:line"
    if let Some(loc) = trimmed.strip_prefix("at ") {
        let location = loc.trim();
        if location.is_empty() {
            return None;
        }
        return Some((location.to_string(), Some(location.to_string())));
    }

    // Format: "N: func_name"
    if let Some((prefix, rest)) = trimmed.split_once(": ") {
        if prefix.chars().all(|c| c.is_ascii_digit()) && !prefix.is_empty() {
            let mut parts = rest.trim().splitn(2, char::is_whitespace);
            let function = parts.next()?.to_string();
            let mut location = parts.next().map(|s| s.trim().to_string());
            if let Some(loc) = location.as_ref() {
                if let Some(after_at) = loc.strip_prefix("at ") {
                    location = Some(after_at.trim().to_string());
                }
            }
            if function.is_empty() {
                return None;
            }
            return Some((
                function,
                location.filter(|s| !s.is_empty()),
            ));
        }
    }

    None
}

fn fnv1a_hash(input: &str) -> u64 {
    const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const FNV_PRIME: u64 = 0x0100_0000_01b3;
    let mut hash = FNV_OFFSET;
    for byte in input.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

fn sanitizer_name(kind: SanitizerKind) -> &'static str {
    match kind {
        SanitizerKind::Asan => "asan",
        SanitizerKind::Ubsan => "ubsan",
        SanitizerKind::Msan => "msan",
        SanitizerKind::Tsan => "tsan",
        SanitizerKind::Panic => "panic",
        SanitizerKind::Segv => "segv",
        SanitizerKind::Unknown => "unknown",
    }
}

pub fn parse_sanitizer_trace(raw: &str) -> ParsedTrace {
    let sanitizer = detect_sanitizer(raw);
    let error_type = extract_error_type(raw);

    let mut frames = Vec::new();
    for (idx, line) in raw.lines().enumerate() {
        if frames.len() >= MAX_FRAMES {
            break;
        }
        if let Some((function, location)) = parse_frame_line(line) {
            let is_runtime = is_runtime_frame(&function);
            frames.push(StackFrame {
                index: idx,
                function,
                location,
                is_runtime,
            });
        }
    }

    let mut signature_input = String::new();
    signature_input.push_str(sanitizer_name(sanitizer));
    signature_input.push('|');
    signature_input.push_str(&error_type);
    signature_input.push('|');
    for (added, frame) in frames.iter().filter(|f| !f.is_runtime).enumerate() {
        if added >= 3 {
            break;
        }
        signature_input.push_str(&frame.function);
        signature_input.push(';');
    }

    let signature_hash = fnv1a_hash(&signature_input);

    ParsedTrace {
        sanitizer,
        error_type,
        frames,
        signature_hash,
    }
}

fn non_runtime_frames(trace: &ParsedTrace, limit: usize) -> Vec<&StackFrame> {
    trace
        .frames
        .iter()
        .filter(|f| !f.is_runtime)
        .take(limit)
        .collect()
}

pub fn frame_similarity(a: &ParsedTrace, b: &ParsedTrace) -> f64 {
    if a.sanitizer != b.sanitizer
        && a.sanitizer != SanitizerKind::Unknown
        && b.sanitizer != SanitizerKind::Unknown
    {
        return 0.0;
    }

    let a_frames = non_runtime_frames(a, 5);
    let b_frames = non_runtime_frames(b, 5);
    if a_frames.is_empty() || b_frames.is_empty() {
        return 0.0;
    }

    // Weighted Jaccard: higher-ranked positions get higher weight.
    let weight = |pos: usize| -> f64 { 1.0 / (pos as f64 + 1.0) };

    let mut union_names: Vec<&str> = Vec::new();
    let mut matched_weight = 0.0_f64;
    let mut union_weight = 0.0_f64;

    for (pos, frame) in a_frames.iter().enumerate() {
        let name = frame.function.as_str();
        let w = weight(pos).max(weight(b_frames.len().saturating_sub(1)));
        let _ = w;
        let wa = weight(pos);
        union_weight += wa;
        if b_frames.iter().any(|bf| bf.function == name) {
            matched_weight += wa;
        }
        if !union_names.contains(&name) {
            union_names.push(name);
        }
    }

    for (pos, frame) in b_frames.iter().enumerate() {
        let name = frame.function.as_str();
        if !union_names.contains(&name) {
            union_names.push(name);
            union_weight += weight(pos);
        }
    }

    let weighted_jaccard = if union_weight > 0.0 {
        (matched_weight / union_weight).clamp(0.0, 1.0)
    } else {
        0.0
    };

    // Position overlap: fraction of positions (top-5) where function names match.
    let compare_len = a_frames.len().min(b_frames.len());
    let mut position_matches = 0usize;
    for i in 0..compare_len {
        if a_frames[i].function == b_frames[i].function {
            position_matches += 1;
        }
    }
    let position_overlap = if compare_len > 0 {
        position_matches as f64 / compare_len as f64
    } else {
        0.0
    };

    ((weighted_jaccard * 0.6) + (position_overlap * 0.4)).clamp(0.0, 1.0)
}

pub fn deduplicate_traces(traces: &[ParsedTrace], threshold: f64) -> Vec<DedupCluster> {
    let threshold = if threshold.is_finite() {
        threshold.clamp(0.0, 1.0)
    } else {
        0.65
    };

    let mut clusters: Vec<DedupCluster> = Vec::new();

    for (idx, trace) in traces.iter().enumerate() {
        let mut assigned = false;
        for cluster in clusters.iter_mut() {
            let rep = &traces[cluster.representative_idx];
            let score = frame_similarity(trace, rep);
            if score >= threshold {
                cluster.member_indices.push(idx);
                cluster.similarity_scores.push(score);
                assigned = true;
                break;
            }
        }
        if !assigned {
            let cluster_id = format!("cluster-{}", clusters.len());
            clusters.push(DedupCluster {
                cluster_id,
                representative_idx: idx,
                sanitizer: trace.sanitizer,
                error_type: trace.error_type.clone(),
                member_indices: vec![idx],
                similarity_scores: vec![1.0],
            });
        }
    }

    clusters
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_asan_trace_parsing_and_runtime_detection() {
        let raw = "\
==1234==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000010
    #0 0x7f1a2b in __asan_memcpy /src/asan/asan_interceptors_memintrinsics.cc:123
    #1 0x401234 in my_crate::parser::parse_input /src/parser.rs:42
    #2 0x401000 in my_crate::main /src/main.rs:12
    #3 0x7f9a00 in __libc_start_main /lib/libc.so:5
";
        let trace = parse_sanitizer_trace(raw);
        assert_eq!(trace.sanitizer, SanitizerKind::Asan);
        assert_eq!(trace.error_type, "heap-buffer-overflow");
        assert_eq!(trace.frames.len(), 4);
        assert!(trace.frames[0].is_runtime);
        assert!(trace.frames[0].function.contains("__asan_memcpy"));
        assert!(!trace.frames[1].is_runtime);
        assert_eq!(trace.frames[1].function, "my_crate::parser::parse_input");
        assert!(!trace.frames[2].is_runtime);
        assert!(trace.frames[3].is_runtime);
    }

    #[test]
    fn test_identical_traces_similarity_is_one() {
        let raw = "\
AddressSanitizer: use-after-free
    #0 0x1000 in alpha::foo /src/a.rs:10
    #1 0x1004 in alpha::bar /src/a.rs:20
    #2 0x1008 in alpha::main /src/main.rs:3
";
        let a = parse_sanitizer_trace(raw);
        let b = parse_sanitizer_trace(raw);
        let sim = frame_similarity(&a, &b);
        assert!((sim - 1.0).abs() < 1e-9, "expected 1.0, got {sim}");
    }

    #[test]
    fn test_distinct_traces_form_separate_clusters() {
        let raw_a = "\
AddressSanitizer: heap-buffer-overflow
    #0 0x1000 in alpha::parse /src/a.rs:10
    #1 0x1004 in alpha::main /src/main.rs:5
";
        let raw_b = "\
ThreadSanitizer: data-race
    #0 0x2000 in beta::race /src/b.rs:30
    #1 0x2004 in beta::main /src/main.rs:7
";
        let traces = vec![
            parse_sanitizer_trace(raw_a),
            parse_sanitizer_trace(raw_b),
        ];
        let clusters = deduplicate_traces(&traces, 0.65);
        assert_eq!(clusters.len(), 2);
        assert_eq!(clusters[0].member_indices, vec![0]);
        assert_eq!(clusters[1].member_indices, vec![1]);
        assert_eq!(clusters[0].cluster_id, "cluster-0");
        assert_eq!(clusters[1].cluster_id, "cluster-1");
    }

    #[test]
    fn test_similar_traces_with_different_offsets_cluster_together() {
        let raw_a = "\
AddressSanitizer: use-after-free
    #0 0x1000 in alpha::parse /src/a.rs:10
    #1 0x1004 in alpha::func_b /src/a.rs:20
    #2 0x1008 in alpha::main /src/main.rs:3
";
        let raw_b = "\
AddressSanitizer: use-after-free
    #0 0x2000 in alpha::parse /src/a.rs:15
    #1 0x2004 in alpha::func_b /src/a.rs:25
    #2 0x2008 in alpha::main /src/main.rs:8
";
        let traces = vec![
            parse_sanitizer_trace(raw_a),
            parse_sanitizer_trace(raw_b),
        ];
        let sim = frame_similarity(&traces[0], &traces[1]);
        assert!(sim > 0.9, "expected high similarity, got {sim}");

        let clusters = deduplicate_traces(&traces, 0.65);
        assert_eq!(clusters.len(), 1);
        assert_eq!(clusters[0].member_indices, vec![0, 1]);
    }

    #[test]
    fn test_empty_and_garbage_trace_safe() {
        let empty = parse_sanitizer_trace("");
        assert_eq!(empty.sanitizer, SanitizerKind::Unknown);
        assert_eq!(empty.error_type, "unknown");
        assert!(empty.frames.is_empty());

        let garbage = parse_sanitizer_trace("@#$%^&* not a trace at all\nrandom line\n");
        assert_eq!(garbage.sanitizer, SanitizerKind::Unknown);
        assert!(garbage.frames.is_empty());

        let clusters = deduplicate_traces(&[empty.clone(), garbage.clone()], f64::NAN);
        assert_eq!(clusters.len(), 2);

        let sim = frame_similarity(&empty, &garbage);
        assert_eq!(sim, 0.0);
    }
}