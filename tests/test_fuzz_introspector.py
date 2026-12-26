"""Deterministic offline unit tests for Wave D M509 FuzzIntrospector integration."""

from __future__ import annotations

import json
from pathlib import Path

from fuzzer_llm.ingestion.target_roi_scorer import apply_introspector_reachability, score_repository_roi
from fuzzer_llm.verification.harness_coverage_estimator import (
    apply_introspector_to_report,
    estimate_directory_coverage_ceiling,
    parse_fuzz_introspector_summary,
)

_JSON_SUMMARY = {
    "version": "1.0",
    "project": "demo",
    "functions": [
        {
            "function_name": "parse_header",
            "file_path": "src/demo/parser.py",
            "line_number": 10,
            "static_reachability": 0.85,
            "runtime_coverage": 0.0,
            "covered": False,
        },
        {
            "function_name": "parse_body",
            "file_path": "src/demo/parser.py",
            "line_number": 42,
            "static_reachability": 0.95,
            "runtime_coverage": 0.9,
            "covered": True,
        },
        {
            "function_name": "parse_footer",
            "file_path": "src/demo/parser.py",
            "line_number": 88,
            "static_reachability": 0.2,
            "runtime_coverage": 0.1,
            "covered": False,
        },
    ],
}

_YAML_SUMMARY = """\
version: "1.0"
project: demo
functions:
  - function_name: parse_header
    file_path: src/demo/parser.py
    line_number: 10
    static_reachability: 0.85
    runtime_coverage: 0.0
    covered: false
  - function_name: parse_body
    file_path: src/demo/parser.py
    line_number: 42
    static_reachability: 0.95
    runtime_coverage: 0.9
    covered: true
"""


def _write_python_target(root: Path) -> Path:
    target = root / "parser.py"
    target.write_text(
        "def parse_header(data):\n"
        "    if data.startswith(b'HTTP'):\n"
        "        return data.split(b'\\r\\n')\n"
        "    return []\n"
        "\n"
        "def parse_body(data):\n"
        "    return [line for line in data.splitlines() if line]\n",
        encoding="utf-8",
    )
    return target


def test_parse_fuzz_introspector_json_and_yaml(tmp_path: Path) -> None:
    json_path = tmp_path / "summary.json"
    json_path.write_text(json.dumps(_JSON_SUMMARY), encoding="utf-8")
    yaml_path = tmp_path / "summary.yaml"
    yaml_path.write_text(_YAML_SUMMARY, encoding="utf-8")

    json_entries = parse_fuzz_introspector_summary(json_path)
    yaml_entries = parse_fuzz_introspector_summary(yaml_path)

    assert len(json_entries) == 3
    assert len(yaml_entries) == 2

    header = json_entries[0]
    assert header.function_name == "parse_header"
    assert header.file_path == "src/demo/parser.py"
    assert header.cyclomatic_complexity is not None
    assert header.static_reachability == 0.85
    assert header.runtime_coverage == 0.0
    assert header.blocked is True

    body = json_entries[1]
    assert body.function_name == "parse_body"
    assert body.static_reachability == 0.95
    assert body.runtime_coverage == 0.9
    assert body.blocked is False

    footer = json_entries[2]
    assert footer.function_name == "parse_footer"
    assert footer.static_reachability == 0.2
    assert footer.runtime_coverage == 0.1
    assert footer.blocked is False

    yaml_header = yaml_entries[0]
    assert yaml_header.function_name == "parse_header"
    assert yaml_header.static_reachability == 0.85
    assert yaml_header.runtime_coverage == 0.0
    assert yaml_header.blocked is True


def test_apply_introspector_reranks_blocked_high_reachability_first(
    tmp_path: Path,
) -> None:
    _write_python_target(tmp_path)
    report = score_repository_roi(tmp_path)

    assert report.targets, "expected at least one scored target"

    before_rank = {
        getattr(item, "file_path", None): index
        for index, item in enumerate(report.targets)
    }

    json_path = tmp_path / "summary.json"
    json_path.write_text(json.dumps(_JSON_SUMMARY), encoding="utf-8")
    entries = parse_fuzz_introspector_summary(json_path)
    blocked = [entry for entry in entries if entry.blocked]
    assert blocked, "fixture must include a blocked function"

    header_entry = blocked[0]
    existing_paths = [
        getattr(item, "file_path", None) for item in report.targets
    ]
    header_entry.file_path = existing_paths[0]

    updated = apply_introspector_reachability(report, entries)

    header_path = header_entry.file_path

    matched = [
        item
        for item in updated.targets
        if getattr(item, "function_name", None) == header_entry.function_name
        or getattr(item, "symbol", None) == header_entry.function_name
        or getattr(item, "file_path", None) == header_path
    ]
    assert matched, "blocked function must appear in the updated report"

    header_score = next(
        (
            item
            for item in matched
            if getattr(item, "function_name", None) == header_entry.function_name
        ),
        matched[0],
    )

    assert getattr(header_score, "introspector_blocked", None) is True
    assert getattr(header_score, "static_reachability", None) == 0.85

    after_index = updated.targets.index(header_score)
    prior_index = before_rank.get(header_path)
    assert prior_index is not None
    assert after_index <= prior_index


def test_apply_introspector_to_coverage_ceiling_report(tmp_path: Path) -> None:
    _write_python_target(tmp_path)
    baseline = estimate_directory_coverage_ceiling(tmp_path)
    baseline_dict = baseline.to_dict()
    baseline_markdown = baseline.to_markdown()

    json_path = tmp_path / "summary.json"
    json_path.write_text(json.dumps(_JSON_SUMMARY), encoding="utf-8")
    entries = parse_fuzz_introspector_summary(json_path)

    result = apply_introspector_to_report(baseline, entries)

    assert result is not None
    assert isinstance(result, type(baseline))
    result_dict = result.to_dict()

    assert set(baseline_dict.keys()) <= set(result_dict.keys())
    for key, value in baseline_dict.items():
        comparable = result_dict[key]
        if isinstance(value, list):
            assert isinstance(comparable, list)
        else:
            assert comparable == value

    assert isinstance(result.to_markdown(), str)
    assert result.to_markdown()
    assert baseline.to_markdown() == baseline_markdown