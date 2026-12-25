#![forbid(unsafe_code)]

use arena_runner::corpus::{sanitize_seed_filename, shannon_entropy, validate_fuzz_dict};
use arena_runner::coverage::{
    parse_go_coverprofile, parse_llvm_cov_export, parse_lcov, parse_python_coverage_json,
};
use arena_runner::sandbox::{build_bwrap_argv, BwrapConfig, SandboxLimits};

#[test]
fn sanitize_seed_filename_blocks_traversal_and_special_chars() {
    for bad in [
        "../etc/passwd",
        "..\\win",
        "foo/bar",
        "",
        "..",
        "a\0b",
        "/abs/path",
        ".",
        " . ",
        "foo..bar",
    ] {
        assert!(sanitize_seed_filename(bad).is_err(), "should reject {bad:?}");
    }
    assert!(sanitize_seed_filename("seed_001.bin").is_ok());
    assert!(sanitize_seed_filename("crash-deadbeef").is_ok());
}

#[test]
fn validate_fuzz_dict_accepts_valid_and_rejects_malformed() {
    let valid = "# comment\ntok1=\"MAGIC\"\n\"\\x00\\xff\"\n";
    assert!(validate_fuzz_dict(valid).is_ok(), "valid dict must pass");
    for bad in ["unterminated=\"abc", "foo=bar", "\0"] {
        assert!(validate_fuzz_dict(bad).is_err(), "should reject {bad:?}");
    }
}

#[test]
fn shannon_entropy_bounds() {
    let empty: &[u8] = &[];
    assert!(shannon_entropy(empty) < 1e-9, "empty entropy must be ~0");
    let zeros = [0u8; 64];
    assert!(shannon_entropy(&zeros) < 1e-9, "all-zero entropy must be ~0");
    let full: Vec<u8> = (0u8..=255).collect();
    let e = shannon_entropy(&full);
    assert!((e - 8.0).abs() < 1e-6, "full-range entropy must be ~8.0, got {e}");
}

#[test]
fn coverage_parsers_never_panic_on_adversarial_inputs() {
    let inputs: Vec<String> = vec![
        String::new(),
        "\0\0".to_string(),
        "{}".to_string(),
        "{broken json".to_string(),
        "SF:/tmp/x\nDA:abc,def\nend_of_record\n".to_string(),
        "mode: set\nbadline\n".to_string(),
        "a".repeat(32768),
    ];
    for s in &inputs {
        let _ = parse_llvm_cov_export(s);
        let _ = parse_lcov(s);
        let _ = parse_go_coverprofile(s);
        let _ = parse_python_coverage_json(s);
    }
}

#[test]
fn bwrap_argv_enforces_zero_network_and_isolation_flags() {
    let tmp = std::env::temp_dir();
    let cfg = BwrapConfig {
        source_root_ro: tmp.join("src"),
        work_dir_rw: tmp.join("work"),
        corpus_dir_rw: tmp.join("corpus"),
        crash_dir_rw: tmp.join("crashes"),
        extra_ro_binds: Vec::new(),
        extra_env: Vec::new(),
        limits: SandboxLimits::default(),
    };
    let argv = build_bwrap_argv(&cfg, &["/work/fuzzer".to_string()])
        .expect("bwrap argv construction must succeed");
    for flag in [
        "--unshare-all",
        "--unshare-net",
        "--die-with-parent",
        "--cap-drop",
        "ALL",
        "--clearenv",
    ] {
        assert!(argv.contains(&flag.to_string()), "missing required flag {flag}");
    }
    assert!(!argv.contains(&"--share-net".to_string()), "must not share network");
}
