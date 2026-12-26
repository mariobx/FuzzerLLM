use arena_core::{build_crash_sarif, extract_frame_location, map_error_to_cwe, parse_crash_trace};

#[test]
fn test_build_crash_sarif_schema_across_all_languages() {
    let traces: &[&str] = &[
        "at crates/foo/src/lib.rs:42:5",
        "#0 0x1 in parse /src/parser.c:18",
        "File \"/src/app.py\", line 99",
        "main.go:55",
        "at Foo.kt:12",
        "at Fuzz.swift:7",
        "at index.js:33:4",
    ];

    for label in traces {
        let parsed = parse_crash_trace(label);
        let _ = extract_frame_location(&parsed.top_frame);
        let _ = map_error_to_cwe(&parsed.error_kind);

        let sarif = build_crash_sarif(
            "target-1",
            &parsed.signature,
            &parsed.error_kind,
            parsed.severity,
            "target-1",
            &parsed.top_frame,
            label,
        );

        assert_eq!(sarif["version"], "2.1.0", "version mismatch for {label}");

        let rule_id = sarif["runs"][0]["tool"]["driver"]["rules"][0]["id"]
            .as_str()
            .unwrap_or("");
        assert!(rule_id.starts_with("CWE-"), "rule id {rule_id:?} must start with CWE- for {label}");

        let uri = sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
            ["artifactLocation"]["uri"]
            .as_str()
            .unwrap_or("");
        assert!(!uri.is_empty(), "artifact uri must be non-empty for {label}");

        let start_line = sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
            ["region"]["startLine"]
            .as_i64()
            .unwrap_or(0);
        assert!(start_line >= 1, "startLine must be >= 1 for {label}");

        assert!(
            sarif["runs"][0]["results"][0]["codeFlows"].is_array(),
            "codeFlows must be a non-empty array for {label}",
        );
        assert!(
            !sarif["runs"][0]["results"][0]["codeFlows"].as_array().unwrap().is_empty(),
            "codeFlows must be non-empty for {label}",
        );
    }
}

#[test]
fn test_adversarial_sarif_and_location_never_panic() {
    let long_str = "x".repeat(4096);
    let long_frame = format!("{}.rs:123", long_str);

    let inputs: Vec<&str> = vec![
        "",
        "::::",
        "é🎉.rs:42",
        "foo.rs:999999999999999999999",
        "foo.rs:0",
        "foo.rs:0:0",
        "foo.rs:-1",
        "\x00\x00\x00",
        "foo.rs:1\x00bar",
        "a\x07b\x08c.rs:3",
        &long_str,
        &long_frame,
        "\n\t\r",
        "     ",
        ":::",
        ":::::",
        "▚▞.py",
        "foo.rs:999999999999999999999:5",
        "#0",
        "#0 0x1",
        "#0 0x1 in parse /src/parser.c",
        "File",
        "File \"/src/app.py\"",
        "main.go",
        "at",
        "at Foo.kt",
        "at index.js:",
    ];

    let mut panic_count = 0usize;
    for _ in 0..100 {
        for input in inputs.iter() {
            let parsed = parse_crash_trace(input);
            let _ = extract_frame_location(&parsed.top_frame);
            let _ = map_error_to_cwe(&parsed.error_kind);
            let _ = build_crash_sarif(
                "target-1",
                &parsed.signature,
                &parsed.error_kind,
                parsed.severity,
                "target-1",
                &parsed.top_frame,
                input,
            );

            let sarif = build_crash_sarif(
                "target-1",
                &parsed.signature,
                &parsed.error_kind,
                parsed.severity,
                "target-1",
                &parsed.top_frame,
                input,
            );

            if sarif["version"].as_str() != Some("2.1.0") {
                panic_count += 1;
            }
        }
    }

    assert_eq!(panic_count, 0, "build_crash_sarif produced an invalid SARIF for an adversarial input");
}