"""M260 ClusterFuzz Fuzzy Crash Clusterer Tests.

These tests exercise the public API of ``fuzzer_llm.verification.crash_clusterer``
without importing anything from the ``src`` package directly.
"""

from __future__ import annotations

import json
import xml.etree.ElementTree as ET

from fuzzer_llm.verification.crash_clusterer import (
    ClusterReport,
    CrashCluster,
    RawCrashInput,
    cluster_crashes,
    normalize_stack_frames,
    stack_similarity,
)

_USE_AFTER_FREE_STACK = (
    "#0 0x7f8a9b0c1d2e in free_session "
    "app/session.c:88:5\n"
    "#1 0x7f8a9b0c1d2e in close_conn "
    "app/connection.c:201:12\n"
    "#2 0x55a1c2d3e4f0 in LLVMFuzzerTestOneInput "
    "test/fuzz_session.cc:22:8\n"
)

_ASAN_STACK = (
    "#0 0x55a1c2d3e4f0 in __asan_memcpy "
    "/src/compiler-rt/lib/asan/asan_memcpy.cc:32:3\n"
    "#1 0x7f8a9b0c1d2e in parse_header "
    "app/parser.c:128:15\n"
    "#2 0x7f8a9b0c1d2e in decode_msg "
    "app/decoder.c:256:9\n"
    "#3 0x55a1c2d3e4f0 in LLVMFuzzerTestOneInput "
    "test/fuzz_decode.cc:14:22\n"
    "#4 0x7f8a9b0c1d2e in fuzzer::Fuzzer::ExecuteCallback "
    "/src/compiler-rt/lib/Fuzzer/FuzzerMain.cpp:20:10\n"
)

_PYTHON_TRACEBACK = (
    "Traceback (most recent call last):\n"
    '  File "app.py", line 10, in <module>\n'
    "    main()\n"
    '  File "app.py", line 7, in parse_json\n'
    "    return json.loads(payload)\n"
    "json.decoder.JSONDecodeError: Expecting value\n"
)

_RUST_PANIC_FRAME = (
    "thread 'main' panicked at crates/parser/src/lib.rs:42:14:\n"
    "index out of bounds: the len is 0 but the index is 0\n"
    "note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace\n"
    "0: mycrate::parser::decode\n"
    "1: mycrate::main\n"
)


def _asan_crash(crash_id: str, *, sanitizer: str = "asan") -> RawCrashInput:
    return RawCrashInput(
        crash_id=crash_id,
        error_kind="heap-buffer-overflow",
        stack_trace=_ASAN_STACK,
        sanitizer=sanitizer,
        target_id="libfoo",
    )


def _use_after_free_crash(crash_id: str) -> RawCrashInput:
    return RawCrashInput(
        crash_id=crash_id,
        error_kind="use-after-free",
        stack_trace=_USE_AFTER_FREE_STACK,
        sanitizer="asan",
        target_id="libfoo",
    )


def test_normalize_frames_strips_runtime_wrappers() -> None:
    frames = normalize_stack_frames(_ASAN_STACK)

    joined = "\n".join(frames)
    assert "parse_header" in joined
    assert "decode_msg" in joined
    assert "__asan_memcpy" not in joined
    assert "LLVMFuzzerTestOneInput" not in joined
    assert "fuzzer::Fuzzer::ExecuteCallback" not in joined

    py_frames = normalize_stack_frames(_PYTHON_TRACEBACK)
    assert "parse_json" in py_frames

    rust_frames = normalize_stack_frames(_RUST_PANIC_FRAME)
    assert "mycrate::parser::decode" in rust_frames
    assert "std::panicking" not in rust_frames
    assert "decode" in "\n".join(rust_frames)

    assert "mycrate::parser::decode" in normalize_stack_frames(
        "   0: mycrate::parser::decode\n   1: std::panicking::begin_panic\n"
    )
    assert "std::panicking" not in normalize_stack_frames(
        "   0: mycrate::parser::decode\n   1: std::panicking::begin_panic\n"
    )


def test_fuzzy_clustering_deduplicates_crash_storm() -> None:
    crashes: list[RawCrashInput] = [
        _asan_crash("crash-1"),
        _asan_crash("crash-2"),
        _asan_crash("crash-3", sanitizer="ubsan"),
        _use_after_free_crash("crash-4"),
        _use_after_free_crash("crash-5"),
    ]

    report = cluster_crashes(crashes)

    assert isinstance(report, ClusterReport)
    assert report.total_raw_crashes == 5
    assert report.unique_clusters == 2
    assert report.dedup_ratio_pct >= 50.0

    cwe_ids = {cluster.cwe_id for cluster in report.clusters}
    assert {"CWE-787", "CWE-125"}.intersection(cwe_ids)
    assert "CWE-416" in cwe_ids

    scores = [cluster.priority_score for cluster in report.clusters]
    assert scores == sorted(scores, reverse=True)

    for cluster in report.clusters:
        assert isinstance(cluster, CrashCluster)
        assert cluster.count >= 1
        assert cluster.member_ids
        assert cluster.sanitizers_seen

    assert report.clusters[0].count >= 3
    assert "ubsan" in report.clusters[0].sanitizers_seen

    serialized = json.dumps(report.to_dict())
    assert json.loads(serialized)["total_raw_crashes"] == 5


def test_exports_valid_junit_xml_sarif_and_markdown() -> None:
    crashes = [
        _asan_crash("crash-1"),
        _asan_crash("crash-2"),
        _asan_crash("crash-3", sanitizer="ubsan"),
        _use_after_free_crash("crash-4"),
        _use_after_free_crash("crash-5"),
    ]
    report = cluster_crashes(crashes)

    xml_str = report.to_junit_xml()
    root = ET.fromstring(xml_str)
    assert root.tag == "testsuites"
    test_cases = root.findall(".//testcase")
    failures = root.findall(".//failure")
    assert test_cases
    assert failures

    sarif = report.to_sarif()
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"]) == 1
    assert len(sarif["runs"][0]["results"]) == 2

    markdown = report.to_markdown()
    assert "CWE-416" in markdown
    assert "CWE-787" in markdown or "CWE-125" in markdown


def test_empty_crash_list_safe() -> None:
    report = cluster_crashes([])

    assert report.total_raw_crashes == 0
    assert report.unique_clusters == 0
    assert report.dedup_ratio_pct == 0.0
    assert report.clusters == []

    xml_str = report.to_junit_xml()
    root = ET.fromstring(xml_str)
    assert root.tag == "testsuites"
    assert root.findall(".//testcase") == []

    sarif = report.to_sarif()
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["results"] == []

    assert report.to_markdown()


def test_stack_similarity_bounds() -> None:
    frames_a = normalize_stack_frames(_ASAN_STACK)
    frames_b = normalize_stack_frames(_ASAN_STACK)
    frames_c = normalize_stack_frames(_USE_AFTER_FREE_STACK)

    assert stack_similarity(frames_a, frames_b) == 1.0
    assert 0.0 <= stack_similarity(frames_a, frames_c) <= 1.0
    assert stack_similarity([], []) == 1.0
