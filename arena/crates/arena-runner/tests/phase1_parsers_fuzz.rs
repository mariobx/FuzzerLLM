#![forbid(unsafe_code)]

//! Phase 1 parser and sandbox helper tests for `arena_runner`.
//!
//! These tests exercise:
//! - LLVM coverage export parsing with real segment/branch array shapes
//! - a deterministic adversarial corpus that must never panic any coverage parser
//! - `wrap_with_prlimit` resource-limit wrapping for native vs. VM-heavy commands
//! - crash-capability bisect probing against a temporary git repository

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::process::Command;

use arena_core::manifest::{EngineKind, LaneSpec, Language, TargetSpec};
use arena_runner::coverage::{
    parse_go_coverprofile, parse_lcov, parse_llvm_cov_export, parse_python_coverage_json,
};
use arena_runner::sandbox::{check_bwrap_available, find_binary, wrap_with_prlimit, SandboxLimits};

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Deterministic xorshift64* PRNG so the adversarial corpus is reproducible.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed.max(1))
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next_u64() % (n as u64)) as usize
    }
}

fn random_ascii(rng: &mut Rng, len: usize) -> String {
    (0..len)
        .map(|_| (0x20u8 + (rng.below(95) as u8)) as char)
        .collect()
}

fn random_utf8(rng: &mut Rng, len: usize) -> String {
    const POOL: &[char] = &['{', '}', '[', ']', ',', ':', '"', '0', '9', '-', 'é', '中', '🦀', '\n', '\t', '\0'];
    (0..len).map(|_| POOL[rng.below(POOL.len())]).collect()
}

fn git(dir: &Path, args: &[&str]) {
    let status = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .status()
        .expect("failed to spawn git");
    assert!(status.success(), "git {:?} failed", args);
}

fn make_target(language: Language, source_root: &Path, harness: &Path, binary: Option<PathBuf>) -> TargetSpec {
    TargetSpec {
        id: "phase1-target".to_string(),
        name: "phase1-target".to_string(),
        language,
        source_files: vec![source_root.to_path_buf()],
        lanes: Vec::new(),
        corpus_dir: source_root.join("corpus"),
        dict_path: None,
        harness_path: harness.to_path_buf(),
        binary_path: binary,
    
    static_reachability: None,
    static_blockers: Vec::new(),
}
}

fn make_lane(engine: EngineKind, binary: Option<PathBuf>) -> LaneSpec {
    LaneSpec {
        id: "phase1-lane".to_string(),
        engine,
        binary_path: binary,
        sanitizer: String::new(),
        extra_args: Vec::new(),
    }
}

fn args(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| s.to_string()).collect()
}

// ---------------------------------------------------------------------------
// 1) LLVM coverage: real 6-element segments and 9-element branches arrays
// ---------------------------------------------------------------------------

const LLVM_EXPORT: &str = r#"{
  "version": "2.0.1",
  "type": "llvm.coverage.json.export",
  "data": [
    {
      "files": [
        {
          "filename": "src/lib.c",
          "segments": [
            [10, 1, 5, true, true, false],
            [11, 1, 0, true, true, false],
            [12, 1, 0, false, false, true]
          ]
        }
      ],
      "functions": [
        {
          "name": "compute",
          "count": 5,
          "filenames": ["src/lib.c"],
          "branches": [
            [10, 5, 11, 2, 4, 0, 0, 0, 0],
            [14, 5, 15, 2, 3, 2, 0, 0, 0]
          ]
        }
      ],
      "totals": {}
    }
  ]
}"#;

#[test]
fn test_llvm_cov_real_array_segments_and_branches() {
    let overlays = parse_llvm_cov_export(LLVM_EXPORT).expect("valid LLVM export must parse");
    assert!(!overlays.is_empty(), "expected at least one file overlay");
    let overlay = &overlays[0];

    // Two arms in the first branch record (one taken, one not) plus two arms
    // in the second record (both taken) gives 3 covered of 4 total arms.
    assert_eq!(overlay.branches_covered, 3, "covered branch arms");
    assert_eq!(overlay.branches_total, 4, "total branch arms");
    assert_eq!(overlay.partial_branches.len(), 1, "exactly one partial branch");

    // Truncated and malformed prefixes must never panic.
    for cut in 0..LLVM_EXPORT.len() {
        if !LLVM_EXPORT.is_char_boundary(cut) {
            continue;
        }
        let prefix = &LLVM_EXPORT[..cut];
        let result = catch_unwind(AssertUnwindSafe(|| {
            let _ = parse_llvm_cov_export(prefix);
        }));
        assert!(result.is_ok(), "parser panicked on truncated input of length {cut}");
    }

    let malformed = [
        "",
        "{",
        r#"{"data": [{"files": [{"segments": [[10, 1, 5, true]]}]}]}"#,
        r#"{"data": [{"functions": [{"branches": [[1,2,3]]}]}]}"#,
        r#"{"data" [] }"#,
        r#"{"data": [{"files": [{"segments": [[99999999999999999999999, 1, 5, true, true, false]]}]}]}"#,
    ];
    for input in malformed {
        let result = catch_unwind(AssertUnwindSafe(|| {
            let _ = parse_llvm_cov_export(input);
        }));
        assert!(result.is_ok(), "parser panicked on malformed input: {input:?}");
    }
}

// ---------------------------------------------------------------------------
// 2) Adversarial corpus: zero panics across all coverage parsers
// ---------------------------------------------------------------------------

#[test]
fn test_parsers_adversarial_corpus_never_panic() {
    let fixed: Vec<String> = vec![
        String::new(),
        " ".to_string(),
        "{".repeat(4096),
        "[".repeat(4096),
        "}}}]]]".to_string(),
        r#"{"data": [{"files": [{"segments": [[18446744073709551615, 0, 0, true, true, true]]}]}]}"#.to_string(),
        r#"{"data": [{"files": [{"segments": [[-9223372036854775808, 0, 0, true, true, true]]}]}]}"#.to_string(),
        r#"{"data" "missing colon"}"#.to_string(),
        r#"{"data": [1 2 3]}"#.to_string(),
        r#"{"a": 1 "b": 2}"#.to_string(),
        "SF:\nDA:\nBRDA:1,2\nend_of_record".to_string(),
        "SF:a.c\nDA:99999999999999999999999999,-5\nLF:x\nLH:y\nend_of_record".to_string(),
        "mode: set\nfile.go:1.1,\nfile.go:x.y,z.w 1 1".to_string(),
        r#"{"files": {"a.py": {"executed_lines": [1, "x", null]}}}"#.to_string(),
        "\u{0}\u{FFFD}\u{1F980}".to_string(),
    ];

    let mut rng = Rng::new(0x5EED_1234_ABCD_0001);
    let mut inputs: Vec<String> = fixed;
    while inputs.len() < 500 {
        let len = rng.below(256);
        let input = match rng.below(3) {
            0 => random_ascii(&mut rng, len),
            1 => random_utf8(&mut rng, len),
            _ => {
                // Mutate a valid-ish JSON skeleton by dropping separators.
                let base = r#"{"data":[{"files":[{"filename":"a","segments":[[1,2,3,true,false,true]]}]}]}"#;
                let mut s = base.to_string();
                let idx = rng.below(s.len());
                if s.is_char_boundary(idx) {
                    s.remove(idx);
                }
                s
            }
        };
        inputs.push(input);
    }
    assert_eq!(inputs.len(), 500);

    let mut panics = 0usize;
    for input in &inputs {
        let outcome = catch_unwind(AssertUnwindSafe(|| {
            let _ = parse_llvm_cov_export(input);
            let _ = parse_lcov(input);
            let _ = parse_go_coverprofile(input);
            let _ = parse_python_coverage_json(input);
        }));
        if outcome.is_err() {
            panics += 1;
        }
    }
    assert_eq!(panics, 0, "coverage parsers panicked on adversarial input");
}

// ---------------------------------------------------------------------------
// 3) wrap_with_prlimit: native gets --as, ASan/JVM/Node do not
// ---------------------------------------------------------------------------

fn has_prefix(argv: &[String], prefix: &str) -> bool {
    argv.iter().any(|a| a.starts_with(prefix))
}

#[test]
fn test_wrap_with_prlimit_asan_vs_native() {
    if find_binary("prlimit").is_none() {
        eprintln!("prlimit not installed; skipping prlimit wrapping assertions");
        return;
    }

    let limits = SandboxLimits {
        cpu_threads: 2,
        mem_limit_mb: 1024,
        timeout_secs: 30,
    };
    let no_env: Vec<(String, String)> = Vec::new();
    let asan_env = vec![("ASAN_OPTIONS".to_string(), "detect_leaks=0".to_string())];

    // Native binary: --as must be present alongside the other limits.
    let native = wrap_with_prlimit(&limits, &no_env, &args(&["/work/fuzzer_native", "-runs=1"]));
    assert_eq!(native[0], "prlimit");
    assert!(has_prefix(&native, "--as="), "native command must receive --as");
    assert!(has_prefix(&native, "--nproc="), "native command must receive --nproc");
    assert!(has_prefix(&native, "--fsize="), "native command must receive --fsize");
    assert!(has_prefix(&native, "--cpu="), "native command must receive --cpu");
    assert_eq!(native.last().map(String::as_str), Some("-runs=1"));

    // ASan via ASAN_OPTIONS env: no --as, still nproc/fsize/cpu.
    let asan_env_cmd = wrap_with_prlimit(&limits, &asan_env, &args(&["/work/fuzzer_native"]));
    assert!(!has_prefix(&asan_env_cmd, "--as="), "ASan env command must omit --as");
    assert!(has_prefix(&asan_env_cmd, "--nproc="));
    assert!(has_prefix(&asan_env_cmd, "--fsize="));
    assert!(has_prefix(&asan_env_cmd, "--cpu="));

    // ASan via binary name.
    let asan_name = wrap_with_prlimit(&limits, &no_env, &args(&["/opt/llvm/bin/asan_harness"]));
    assert!(!has_prefix(&asan_name, "--as="), "asan-named binary must omit --as");
    assert!(has_prefix(&asan_name, "--nproc="));
    assert!(has_prefix(&asan_name, "--fsize="));
    assert!(has_prefix(&asan_name, "--cpu="));

    // JVM and Node.
    for inner in [["/usr/bin/java", "-jar", "x.jar"], ["/usr/bin/node", "h.js", ""]] {
        let wrapped = wrap_with_prlimit(&limits, &no_env, &args(&inner));
        assert!(!has_prefix(&wrapped, "--as="), "{} must omit --as", inner[0]);
        assert!(has_prefix(&wrapped, "--nproc="));
        assert!(has_prefix(&wrapped, "--fsize="));
        assert!(has_prefix(&wrapped, "--cpu="));
    }
}

// ---------------------------------------------------------------------------
// 4) Crash capabilities: bisect support for C/C++/Rust/Python, not Go
// ---------------------------------------------------------------------------

fn init_two_commit_repo(dir: &Path) {
    git(dir, &["init", "-q"]);
    git(dir, &["config", "user.email", "test@example.com"]);
    git(dir, &["config", "user.name", "test"]);
    std::fs::write(dir.join("a.txt"), "one\n").expect("write a.txt");
    git(dir, &["add", "a.txt"]);
    git(dir, &["commit", "-q", "-m", "first"]);
    std::fs::write(dir.join("a.txt"), "two\n").expect("write a.txt");
    git(dir, &["add", "a.txt"]);
    git(dir, &["commit", "-q", "-m", "second"]);
}

#[test]
fn test_crash_caps_supports_c_cpp_rust_python_bisect() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(&repo).expect("mkdir repo");
    init_two_commit_repo(&repo);

    let artifact = tmp.path().join("crash-artifact");
    std::fs::write(&artifact, b"\x00\x01crash").expect("write artifact");

    let binary = tmp.path().join("fuzzer_bin");
    std::fs::write(&binary, b"#!/bin/sh\nexit 0\n").expect("write binary");

    let harness = tmp.path().join("fuzz_harness.py");
    std::fs::write(&harness, "def fuzz(data):\n    pass\n").expect("write harness");

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");

    let bwrap_ok = check_bwrap_available().is_ok();

    for language in [Language::C, Language::Cpp, Language::Rust, Language::Python] {
        let target = make_target(language, &repo, &harness, Some(binary.clone()));
        let lane = make_lane(EngineKind::LibFuzzer, Some(binary.clone()));
        let caps = rt.block_on(arena_runner::check_crash_capabilities(
            &target,
            &lane,
            &repo,
            &artifact,
        ));
        if bwrap_ok {
            assert!(caps.can_bisect, "{language:?} should support bisect: {:?}", caps.bisect_unavailable_reason);
            assert!(caps.bisect_unavailable_reason.is_none());
        } else {
            assert!(!caps.can_bisect, "{language:?} must not claim bisect without bwrap");
            assert!(caps.bisect_unavailable_reason.is_some(), "{language:?} must explain why bisect is unavailable");
        }
    }
}