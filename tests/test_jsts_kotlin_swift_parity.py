"""Deterministic parity tests for JS/TS, Kotlin, and Swift fuzz runners (Wave D)."""

from __future__ import annotations

import json
import re
import shutil
from pathlib import Path

import pytest

from fuzzer_llm.verification.js_ts_fuzz_runner import (
    parse_v8_coverage_json,
    run_js_with_v8_coverage_in_bwrap,
)
from fuzzer_llm.verification.kotlin_fuzz_runner import (
    locate_jazzer_jvm_jars,
    parse_jacoco_xml_coverage,
)
from fuzzer_llm.verification.swift_fuzz_runner import (
    find_swift_fuzz_target,
    normalize_swift_stack_trace,
    run_swift_smoke_in_bwrap,
)


def test_parse_v8_coverage_json(tmp_path: Path) -> None:
    cov_dir = tmp_path / "v8cov"
    cov_dir.mkdir()

    payload = {
        "result": [
            {
                "scriptId": "1",
                "url": "file:///work/parser.js",
                "functions": [
                    {
                        "functionName": "parse",
                        "ranges": [
                            {"startOffset": 0, "endOffset": 40, "count": 3},
                            {"startOffset": 10, "endOffset": 20, "count": 0},
                        ],
                        "isBlockCoverage": True,
                    }
                ],
            },
            {
                "scriptId": "2",
                "url": "node:internal/fs",
                "functions": [
                    {
                        "functionName": "readFile",
                        "ranges": [
                            {"startOffset": 0, "endOffset": 20, "count": 5},
                        ],
                        "isBlockCoverage": True,
                    }
                ],
            },
        ]
    }
    (cov_dir / "coverage-1.json").write_text(json.dumps(payload), encoding="utf-8")

    stats = parse_v8_coverage_json(cov_dir)
    assert stats["cov_edges"] > 0
    # node:* internal files must not be counted.
    internal_only = {
        "result": [
            {
                "scriptId": "9",
                "url": "node:internal/fs",
                "functions": [
                    {
                        "functionName": "readFile",
                        "ranges": [
                            {"startOffset": 0, "endOffset": 20, "count": 5},
                        ],
                        "isBlockCoverage": True,
                    }
                ],
            }
        ]
    }
    other_dir = tmp_path / "v8cov_internal"
    other_dir.mkdir()
    (other_dir / "coverage-2.json").write_text(
        json.dumps(internal_only), encoding="utf-8"
    )
    internal_stats = parse_v8_coverage_json(other_dir)
    assert internal_stats["cov_edges"] == 0


def test_live_node_v8_coverage_in_bwrap(tmp_path: Path) -> None:
    if shutil.which("node") is None or shutil.which("bwrap") is None:
        pytest.skip("node or bwrap not available")

    work_dir = tmp_path / "work"
    work_dir.mkdir()
    entry = work_dir / "entry.js"
    entry.write_text(
        "function add(a, b) { if (a > b) { return a + b; } return a - b; }\n"
        "let acc = 0;\n"
        "for (let i = 0; i < 10; i++) { acc += add(i, i % 3); }\n"
        "console.log(acc);\n",
        encoding="utf-8",
    )

    stats = run_js_with_v8_coverage_in_bwrap(
        entry,
        work_dir,
        dangerously_execute_created_code=True,
        timeout_seconds=20,
    )
    assert stats["cov_edges"] > 0


def test_kotlin_jazzer_locator_and_jacoco_parser(tmp_path: Path) -> None:
    jar = tmp_path / "jazzer_standalone.jar"
    jar.write_bytes(b"PK\x03\x04fake-jar")

    found = locate_jazzer_jvm_jars([tmp_path])
    assert found == jar

    xml = (
        '<report name="fuzz">'
        "<counter type=\"BRANCH\" missed=\"2\" covered=\"7\"/>"
        "</report>"
    )
    stats = parse_jacoco_xml_coverage(xml)
    assert stats["branches_covered"] == 7
    assert stats["cov_edges"] == 7


def test_swift_find_target_and_stack_normalizer(tmp_path: Path) -> None:
    harness_dir = tmp_path / "harness"
    harness_dir.mkdir()
    target = harness_dir / "FuzzTarget.swift"
    target.write_text("func fuzz(_ x: Int) {}\n", encoding="utf-8")
    assert find_swift_fuzz_target(tmp_path) == target

    raw_stack = (
        "Fatal error: Index out of range\n"
        "0x0000000104a1b2c3 FuzzTarget.fuzz(Int) -> () in FuzzTarget\n"
        "0x0000000104a1c4d5 main + 12 in FuzzTarget\n"
    )
    frames = normalize_swift_stack_trace(raw_stack)
    assert frames
    for frame in frames:
        assert re.search(r"0x[0-9a-fA-F]+", frame) is None
    assert any("FuzzTarget.fuzz" in f for f in frames)

    # If swiftc is unavailable, the smoke runner must report unsupported_language.
    if shutil.which("swiftc") is None:
        bundle_dir = tmp_path / "bundle"
        (bundle_dir / "harness").mkdir(parents=True)
        (bundle_dir / "harness" / "FuzzTarget.swift").write_text(
            "func fuzz(_ x: Int) {}\n", encoding="utf-8"
        )
        result = run_swift_smoke_in_bwrap(bundle_dir)
        assert result.status == "unsupported_language"