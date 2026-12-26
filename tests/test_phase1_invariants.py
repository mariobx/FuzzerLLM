"""Phase 1 invariant tests for LLVM coverage parsing and fake-definition guard."""

from __future__ import annotations

import pytest

from fuzzer_llm.verification.fake_def_guard import check_fake_definitions
from fuzzer_llm.verification.llvm_cov_feedback import (
    BranchCoveragePoint,
    parse_llvm_cov_branches,
    parse_llvm_cov_json,
)


def _single_file_report(segments=None, branches=None, file_key="filename"):
    file_entry = {file_key: "a.c"}
    if segments is not None:
        file_entry["segments"] = segments
    if branches is not None:
        file_entry["branches"] = branches
    return {"data": [{"files": [file_entry]}]}


@pytest.mark.parametrize("payload", [{}, {"data": []}])
def test_parse_json_empty_reports_return_empty(payload):
    assert parse_llvm_cov_json(payload) == {}


@pytest.mark.parametrize("segment", [[], [7], [7, 0], [7, 0, 1]])
def test_parse_json_short_segments_never_raise(segment):
    result = parse_llvm_cov_json(_single_file_report(segments=[segment]))
    assert isinstance(result, dict)


def test_parse_json_valid_six_element_segments():
    report = _single_file_report(
        segments=[
            [10, 1, 5, True, True, False],
            [11, 1, 0, True, True, False],
        ]
    )
    result = parse_llvm_cov_json(report)
    assert result == {"a.c": {10: 5, 11: 0}}


@pytest.mark.parametrize(
    "branch", [[], [1, 2, 3], ["bad", 0, 0, 0, None, None], "not-a-list"]
)
def test_parse_branches_malformed_entries_are_skipped(branch):
    report = _single_file_report(branches=[branch])
    result = parse_llvm_cov_branches(report)
    # Result is a 3-tuple; points list should be empty for malformed input
    assert isinstance(result, tuple)
    _taken, _not_taken, points = result
    assert points == []


def test_branch_coverage_point_is_partial_invariants():
    base = {"file_path": "a.c", "line": 5, "col": 2}
    assert BranchCoveragePoint(**base, taken_count=3, not_taken_count=0).is_partial is True
    assert BranchCoveragePoint(**base, taken_count=3, not_taken_count=2).is_partial is False
    assert BranchCoveragePoint(**base, taken_count=0, not_taken_count=0).is_partial is False


@pytest.mark.parametrize("file_key", ["filename", "file"])
def test_parse_branches_target_file_filter_excludes_other_files(file_key):
    report = {
        "data": [
            {
                "files": [
                    {file_key: "other.c", "branches": [[9, 1, 10, 5, 4, 4, 0, 0, 0]]},
                    {file_key: "a.c", "branches": [[5, 2, 6, 10, 3, 0, 0, 0, 0]]},
                ]
            }
        ]
    }
    _taken, _not_taken, points = parse_llvm_cov_branches(report, target_file="a.c")
    assert len(points) >= 1
    assert any(p.file_path == "a.c" and p.line == 5 and p.col == 2 for p in points)


@pytest.mark.parametrize("file_key", ["filename", "file"])
def test_parse_branches_accepts_filename_or_file_key(file_key):
    report = _single_file_report(branches=[[5, 2, 6, 10, 3, 0, 0, 0, 0]], file_key=file_key)
    _taken, _not_taken, points = parse_llvm_cov_branches(report, target_file="a.c")
    assert len(points) >= 1
    assert points[0].col == 2


def test_fake_def_guard_flags_kotlin_todo_stub():
    report = check_fake_definitions("kotlin", "fun parse(input: String): Int = TODO()", "parse")
    assert report.clean is False
    assert any(f.severity == "error" for f in report.findings)


def test_fake_def_guard_flags_swift_fatal_error_stub():
    code = 'func parse(_ input: String) -> Int {\n    fatalError("not implemented")\n}'
    report = check_fake_definitions("swift", code, "parse")
    assert report.clean is False
    assert any(f.severity == "error" for f in report.findings)


def test_fake_def_guard_flags_rust_unimplemented_stub():
    code = "fn parse(x: i32) -> i32 {\n    unimplemented!()\n}"
    report = check_fake_definitions("rust", code, "parse")
    assert report.clean is False
    assert any(f.severity == "error" for f in report.findings)


def test_fake_def_guard_clean_harness_has_no_false_positives():
    code = "def run(target_func):\n    return target_func(1, 2)\n"
    report = check_fake_definitions("python", code, "target_func")
    assert report.target_name == "target_func"
    assert report.clean is True
    assert report.findings == []