"""Tests for fuzzer_llm.verification.harness_grader (M270)."""

from __future__ import annotations

from pathlib import Path

from fuzzer_llm.verification.harness_grader import (
    HarnessGradeReport,
    RubricCheck,
    detect_harness_language,
    grade_harness,
    grade_harness_file,
)

C_HARNESS = """\
#include <stdint.h>
#include <stddef.h>
#include <FuzzedDataProvider.h>

extern void process(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
    if (Size < 4 || Size > 4096) return 0;
    FuzzedDataProvider dp(Data, Size);
    size_t n = dp.consumeIntegral<size_t>();
    (void)n;
    process(Data, Size);
    return 0;
}
"""

PYTHON_HARNESS = """\
import atheris
import sys

def TestOneInput(data):
    try:
        if len(data) < 2:
            return
        dp = atheris.FuzzedDataProvider(data)
        n = dp.ConsumeIntInRange(0, 100)
        _ = n
    except ValueError:
        pass

atheris.Setup(sys.argv, TestOneInput)
atheris.Fuzz()
"""

RUST_HARNESS = """\
// Cargo.toml: [package.fuzz] fuzz_target = "src/lib.rs:fuzz_target"
#[cfg(fuzzing)]
mod fuzz {
    pub fn fuzz_target(data: &[u8]) {
        let _ = data.len();
    }
}
"""

GO_HARNESS = """\
package fuzz

import "testing"

func FuzzParse(f *testing.F) {
    f.Fuzz(func(t *testing.T, data []byte) {})
}
"""

JS_HARNESS = """\
export function fuzz(data) {
    return data.length;
}
"""

BAD_PYTHON_HARNESS = """\
import random
import requests
import os

def TestOneInput(data):
    n = random.randint(0, 1000)
    requests.get("http://example.com")
    os.system("echo hi")
    with open("/home/alice/secret") as f:
        _ = f.read()
    return n
"""


def _assert_valid_report(report: HarnessGradeReport) -> None:
    assert isinstance(report.total_score, int)
    assert 0 <= report.total_score <= 100
    assert report.grade in ("A", "B", "C", "D", "F")
    assert isinstance(report.checks, list)
    for check in report.checks:
        assert isinstance(check, RubricCheck)
        assert isinstance(check.weight, int)
        assert isinstance(check.score, int)
        assert isinstance(check.passed, bool)


def test_high_quality_c_and_python_harnesses_score_a_or_b() -> None:
    c_report = grade_harness(C_HARNESS, language="c", filename="harness.c")
    _assert_valid_report(c_report)
    assert c_report.language == "c"
    assert c_report.total_score >= 85
    assert c_report.grade in ("A", "B")

    py_report = grade_harness(PYTHON_HARNESS, language="python", filename="harness.py")
    _assert_valid_report(py_report)
    assert py_report.language == "python"
    assert py_report.total_score >= 85
    assert py_report.grade in ("A", "B")


def test_bad_nondeterministic_harness_scores_low_with_actionable_hints() -> None:
    report = grade_harness(BAD_PYTHON_HARNESS, language="python", filename="bad.py")
    _assert_valid_report(report)
    assert report.language == "python"
    assert report.total_score <= 50
    assert report.grade in ("D", "F")
    assert len(report.recommendations) >= 3


def test_multilang_rust_go_js_detection_and_grading() -> None:
    assert detect_harness_language(RUST_HARNESS) == "rust"
    assert detect_harness_language(GO_HARNESS) == "go"
    assert detect_harness_language(JS_HARNESS) == "javascript"

    for code, language in (
        (RUST_HARNESS, "rust"),
        (GO_HARNESS, "go"),
        (JS_HARNESS, "javascript"),
    ):
        report = grade_harness(code, language=language, filename=f"harness.{language}")
        _assert_valid_report(report)
        assert report.language == language

        as_dict = report.to_dict()
        assert isinstance(as_dict, dict)
        assert as_dict["language"] == language
        assert isinstance(as_dict["checks"], list)
        assert isinstance(as_dict["recommendations"], list)

        markdown = report.to_markdown()
        assert isinstance(markdown, str)
        assert language in markdown


def test_grade_harness_file_roundtrip(tmp_path: Path) -> None:
    harness_path = tmp_path / "harness.c"
    harness_path.write_text(C_HARNESS)

    report = grade_harness_file(harness_path)
    _assert_valid_report(report)
    assert report.language == "c"
    assert report.filename == harness_path.name
    assert 0 <= report.total_score <= 100
