"""Tests for fuzzer_llm.ingestion.api_surface_diff."""

import json
import time

from fuzzer_llm.ingestion.api_surface_diff import analyze_unified_diff


def test_analyze_multilang_pr_diff_detects_new_sinks_and_ranks_hotspots():
    diff = (
        "diff --git a/src/http.c b/src/http.c\n"
        "index 1111111..2222222 100644\n"
        "--- a/src/http.c\n"
        "+++ b/src/http.c\n"
        "@@ -10,6 +10,10 @@\n"
        " void parse_header(const char *buf) {\n"
        "+    char out[64];\n"
        "+    strcpy(out, buf);\n"
        "+    memcpy(out, buf, 32);\n"
        "+    return;\n"
        " }\n"
        "diff --git a/src/codec.rs b/src/codec.rs\n"
        "index 3333333..4444444 100644\n"
        "--- a/src/codec.rs\n"
        "+++ b/src/codec.rs\n"
        "@@ -20,6 +20,9 @@\n"
        " fn decode_frame(bytes: &[u8]) -> Frame {\n"
        "+    unsafe {\n"
        "+        std::mem::transmute::<[u8; 4], u32>([0u8; 4])\n"
        "+    }\n"
        " }\n"
        "diff --git a/README.md b/README.md\n"
        "index 5555555..6666666 100644\n"
        "--- a/README.md\n"
        "+++ b/README.md\n"
        "@@ -1,3 +1,4 @@\n"
        " # Project\n"
        "+\n"
        "+This is a documentation-only change.\n"
        " More text.\n"
    )

    rep = analyze_unified_diff(diff)

    assert rep.files_changed == 3
    assert rep.overall_pr_risk in {"CRITICAL", "HIGH"}
    assert len(rep.hotspots) >= 2

    all_sinks = [s for h in rep.hotspots for s in h.new_dangerous_sinks]
    assert "memcpy" in all_sinks
    assert "strcpy" in all_sinks
    assert "unsafe" in all_sinks

    json.dumps(rep.to_dict())

    md = rep.to_markdown()
    assert "http.c" in md
    assert "codec.rs" in md


def test_deleted_sinks_do_not_trigger_new_sink_alerts():
    diff = (
        "diff --git a/src/http.c b/src/http.c\n"
        "index 1111111..2222222 100644\n"
        "--- a/src/http.c\n"
        "+++ b/src/http.c\n"
        "@@ -10,6 +10,6 @@\n"
        " void parse_header(const char *buf) {\n"
        "-    strcpy(out, buf);\n"
        "+    snprintf(out, sizeof(out), \"%s\", buf);\n"
        " }\n"
    )

    rep = analyze_unified_diff(diff)

    all_sinks = [s for h in rep.hotspots for s in h.new_dangerous_sinks]
    assert all_sinks == []
    assert rep.overall_pr_risk in {"MEDIUM", "LOW"}


def test_empty_and_binary_and_malformed_diffs_safe():
    cases = [
        "",
        "Binary files a/img.png and b/img.png differ\n",
        "x" * 50_000,
    ]

    for text in cases:
        start = time.perf_counter()
        rep = analyze_unified_diff(text)
        elapsed = time.perf_counter() - start
        assert elapsed < 0.1
        assert rep.files_changed >= 0
        assert rep.overall_pr_risk in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}
        json.dumps(rep.to_dict())
