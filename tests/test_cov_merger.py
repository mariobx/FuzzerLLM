"""Tests for ``fuzzer_llm.verification.cov_merger``.

Deterministic unit tests covering ensemble coverage merging, LCOV parsing,
and empty-input handling.
"""

from __future__ import annotations

import json

from fuzzer_llm.verification.cov_merger import (
    EnsembleCoverageReport,
    LaneCoverageInput,
    merge_ensemble_coverage,
    parse_lcov_to_units,
)


def test_merge_ensemble_unique_vs_redundant_lanes() -> None:
    lane_a = LaneCoverageInput(
        lane_id="asan",
        engine="llvm",
        sanitizer="asan",
        covered_units={"a:1", "a:2", "a:3", "a:4", "a:5", "a:6"},
        total_units=10,
    )
    lane_b = LaneCoverageInput(
        lane_id="ubsan",
        engine="llvm",
        sanitizer="ubsan",
        covered_units={"a:1", "a:2", "a:7"},
        total_units=10,
    )
    lane_c = LaneCoverageInput(
        lane_id="msan",
        engine="llvm",
        sanitizer="msan",
        covered_units={"a:1", "a:2"},
        total_units=10,
    )

    rep = merge_ensemble_coverage([lane_a, lane_b, lane_c], total_executable_units=10)

    assert isinstance(rep, EnsembleCoverageReport)
    assert rep.union_covered_count == 7
    assert rep.union_coverage_pct == 70.0
    assert "msan" in rep.redundant_lanes
    assert rep.overlap_matrix["asan"]["ubsan"] == 2

    dumped = json.dumps(rep.to_dict())
    assert "asan" in dumped
    assert "ubsan" in dumped
    assert "msan" in dumped

    markdown = rep.to_markdown()
    assert "asan" in markdown
    assert "ubsan" in markdown
    assert "msan" in markdown


def test_parse_lcov_to_units() -> None:
    lcov_text = (
        "TN:sample.cpp\n"
        "SF:src/a.cpp\n"
        "DA:1,1\n"
        "DA:2,0\n"
        "DA:bad\n"
        "LF:2\n"
        "LH:1\n"
        "end_of_record\n"
        "TN:sample2.cpp\n"
        "SF:src/b.cpp\n"
        "DA:1,1\n"
        "DA:2,1\n"
        "DA:3,0\n"
        "LF:3\n"
        "LH:2\n"
        "end_of_record\n"
    )

    covered, total = parse_lcov_to_units(lcov_text)

    assert covered == {"src/a.cpp:1", "src/b.cpp:1", "src/b.cpp:2"}
    assert total == 5


def test_empty_lanes_safe() -> None:
    rep = merge_ensemble_coverage([], total_executable_units=0)

    assert isinstance(rep, EnsembleCoverageReport)
    assert rep.lane_count == 0
    assert rep.union_covered_count == 0
    assert rep.total_executable_units == 0
    assert rep.union_coverage_pct == 0.0
    assert rep.redundant_lanes == []
    assert rep.attributions == []

    dumped = json.dumps(rep.to_dict())
    assert isinstance(dumped, str)

    markdown = rep.to_markdown()
    assert isinstance(markdown, str)
