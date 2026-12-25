"""Deterministic tests for ``fuzzer_llm.verification.llvm_cov_diff``.

These tests exercise the public API of :mod:`fuzzer_llm.verification.llvm_cov_diff`
against hand-built LCOV dumps.  No network access, no mocking, no randomness.
"""

from __future__ import annotations

import json

from fuzzer_llm.verification.llvm_cov_diff import (
    CoverageDiffReport,
    FileCoverageDelta,
    diff_lcov_reports,
    parse_lcov_by_file,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _make_lcov(
    covered: list[int],
    missed: list[int],
    *,
    file_path: str = "parser.c",
) -> str:
    """Build a minimal LCOV text blob covering exactly ``covered`` lines.

    ``missed`` lines are emitted as ``DA:<n>,0`` records so that the resulting
    report is a faithful representation of a real ``lcov`` dump.
    """

    lines: list[str] = []
    lines.append("TN:")  # test-name section header
    lines.append(f"SF:{file_path}")  # source-file marker

    for n in covered:
        lines.append(f"DA:{n},1")  # hit
    for n in missed:
        lines.append(f"DA:{n},0")  # miss

    lines.append("end_of_record")
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# 1. Improved / regressed / unchanged
# ---------------------------------------------------------------------------
def test_diff_lcov_improved_and_regressed_and_unchanged() -> None:
    baseline = _make_lcov(covered=[1, 2], missed=[3, 4])
    candidate = _make_lcov(covered=[1, 2, 3, 4], missed=[])

    # --- baseline -> candidate : IMPROVED --------------------------------
    report = diff_lcov_reports(baseline, candidate)

    assert isinstance(report, CoverageDiffReport)
    assert report.verdict == "IMPROVED"
    assert report.total_gained_lines == 2
    assert report.total_lost_lines == 0
    assert report.delta_pct == 50.0

    # Coverage totals line up with the hand-built dumps.
    assert report.baseline_covered_total == 2
    assert report.candidate_covered_total == 4
    assert report.total_lines == 4
    assert report.baseline_pct == 50.0
    assert report.candidate_pct == 100.0

    # Per-file delta is present and correct.
    assert len(report.files) == 1
    delta = report.files[0]
    assert isinstance(delta, FileCoverageDelta)
    assert delta.file_path == "parser.c"
    assert delta.baseline_covered == 2
    assert delta.candidate_covered == 4
    assert delta.total_lines == 4
    assert delta.gained_lines == [3, 4]
    assert delta.lost_lines == []
    assert delta.delta_pct == 50.0

    # --- candidate -> baseline : REGRESSED -------------------------------
    reversed_report = diff_lcov_reports(candidate, baseline)

    assert reversed_report.verdict == "REGRESSED"
    assert reversed_report.total_gained_lines == 0
    assert reversed_report.total_lost_lines == 2
    assert reversed_report.delta_pct == -50.0

    reversed_delta = reversed_report.files[0]
    assert reversed_delta.gained_lines == []
    assert reversed_delta.lost_lines == [3, 4]
    assert reversed_delta.delta_pct == -50.0

    # --- identical dumps : UNCHANGED -------------------------------------
    unchanged = diff_lcov_reports(baseline, baseline)

    assert unchanged.verdict == "UNCHANGED"
    assert unchanged.total_gained_lines == 0
    assert unchanged.total_lost_lines == 0
    assert unchanged.delta_pct == 0.0
    assert unchanged.files[0].gained_lines == []
    assert unchanged.files[0].lost_lines == []

    # --- serialisation surface -------------------------------------------
    dumped = json.dumps(report.to_dict())
    assert isinstance(dumped, str)
    assert json.loads(dumped) == report.to_dict()

    markdown = report.to_markdown()
    assert isinstance(markdown, str)
    assert "|" in markdown  # markdown table rows use the pipe delimiter


# ---------------------------------------------------------------------------
# 2. Malformed / empty LCOV is handled safely
# ---------------------------------------------------------------------------
def test_malformed_and_empty_lcov_safe() -> None:
    for text in ("", "\x00", "garbage\n\x00\nnot lcov at all\n"):
        parsed = parse_lcov_by_file(text)
        assert parsed == {}, f"expected empty parse for {text!r}, got {parsed!r}"

        report = diff_lcov_reports(text, text)
        assert isinstance(report, CoverageDiffReport)
        assert report.verdict == "UNCHANGED"
        assert report.total_gained_lines == 0
        assert report.total_lost_lines == 0
        assert report.delta_pct == 0.0
        assert report.files == []
        assert report.baseline_covered_total == 0
        assert report.candidate_covered_total == 0
        assert report.total_lines == 0

        # Serialisation must not raise on the empty report either.
        json.dumps(report.to_dict())
        report.to_markdown()
