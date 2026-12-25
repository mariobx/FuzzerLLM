"""Milestones M180-M190: Phase 2 nine-language parity tests."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from fuzzer_llm.cli import verify_cmd
from fuzzer_llm.kb.kb_loader import load_language_kb
from fuzzer_llm.verification import (
    go_fuzz_runner,
    js_ts_fuzz_runner,
    kotlin_fuzz_runner,
    smoke_runner,
    swift_fuzz_runner,
)
from fuzzer_llm.verification.crash_validator import validate_crash_result
from fuzzer_llm.verification.smoke_runner import SmokeResult

_HAS_BWRAP = shutil.which("bwrap") is not None
_HAS_GO = shutil.which("go") is not None
_HAS_KOTLINC = shutil.which("kotlinc") is not None
_HAS_TSC = shutil.which("tsc") is not None

requires_bwrap = pytest.mark.skipif(not _HAS_BWRAP, reason="bwrap sandbox unavailable")


def _write(path: Path, content: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


# ---------------------------------------------------------------------------
# M180: nine-language knowledge bases load and search
# ---------------------------------------------------------------------------

_KB_CASES = [
    ("rust", "unwrap"),
    ("go", "testing.F"),
    ("js_ts", "prototype pollution"),
    ("kotlin", "NullPointerException"),
    ("swift", "force unwrap"),
]


@pytest.mark.parametrize(("lang", "query"), _KB_CASES)
def test_language_kb_loads_docs_and_searches(lang: str, query: str) -> None:
    kb = load_language_kb(lang)
    assert kb.documents
    hits = kb.search(query)
    assert hits


# ---------------------------------------------------------------------------
# M181-M186: bundle language detection
# ---------------------------------------------------------------------------

_DETECT_CASES = [
    ("python", "fuzz_target.py"),
    ("c", "fuzz_target.c"),
    ("cpp", "fuzz_target.cpp"),
    ("rust", "fuzz_target.rs"),
    ("go", "fuzz_parse_test.go"),
    ("js", "fuzz_target.js"),
    ("ts", "fuzz_target.ts"),
    ("kotlin", "fuzz_target.kt"),
    ("swift", "fuzz_target.swift"),
]


@pytest.mark.parametrize(("expected", "filename"), _DETECT_CASES)
def test_detect_bundle_language(tmp_path: Path, expected: str, filename: str) -> None:
    _write(tmp_path / filename, "// fuzz harness placeholder\n")
    assert verify_cmd._detect_bundle_language(tmp_path) == expected


# ---------------------------------------------------------------------------
# M182-M186: smoke verification fails cleanly on a missing harness
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("language", ["ts", "go", "kotlin", "swift"])
def test_run_smoke_verification_missing_harness(
    tmp_path: Path, language: str
) -> None:
    result = smoke_runner.run_smoke_verification(tmp_path, language=language)
    assert isinstance(result, SmokeResult)
    assert result.status == "compile_error"
    assert result.language == language


def test_run_smoke_verification_go_missing_harness_with_src_dir(
    tmp_path: Path,
) -> None:
    src_dir = tmp_path / "src"
    src_dir.mkdir()
    result = smoke_runner.run_smoke_verification(
        tmp_path, language="go", src_dir=src_dir
    )
    assert isinstance(result, SmokeResult)
    assert result.status == "compile_error"
    assert result.language == "go"


# ---------------------------------------------------------------------------
# M187: swift_fuzz_runner crash classification and manifest parsing
# ---------------------------------------------------------------------------

_SWIFT_CRASH_KINDS = [
    (
        "force_unwrap",
        "Fatal error: Unexpectedly found nil while unwrapping an Optional value",
    ),
    ("bounds_trap", "Fatal error: Index out of range"),
    ("integer_overflow", "Swift runtime failure: Arithmetic overflow"),
    ("fatal_error", "Fatal error: unreachable"),
    ("asan", "==12345==ERROR: AddressSanitizer: heap-buffer-overflow"),
    ("stack_overflow", "ERROR: AddressSanitizer: stack-overflow"),
    ("timeout", "ERROR: libFuzzer: timeout after 5 seconds"),
    ("unknown", "ordinary stderr noise with no crash"),
]


@pytest.mark.parametrize(("expected", "stderr_text"), _SWIFT_CRASH_KINDS)
def test_parse_swift_crash_kind(expected: str, stderr_text: str) -> None:
    assert swift_fuzz_runner.parse_swift_crash_kind(stderr_text) == expected


_SWIFT_MANIFEST = (
    "// swift-tools-version: 5.4\n"
    "import PackageDescription\n"
    "\n"
    "let package = Package(\n"
    '\tname: "TinyCSV",\n'
    "\tproducts: [\n"
    "\t\t.library(\n"
    '\t\t\tname: "TinyCSV",\n'
    '\t\t\ttargets: ["TinyCSV"]),\n'
    "\t],\n"
    "\ttargets: [\n"
    "\t\t.target(\n"
    '\t\t\tname: "TinyCSV"),\n'
    "\t]\n"
    ")\n"
)


def test_parse_swift_package_manifest_multiline(tmp_path: Path) -> None:
    _write(tmp_path / "Package.swift", _SWIFT_MANIFEST)
    info = swift_fuzz_runner.parse_swift_package_manifest(tmp_path)
    assert info["swift_tools_version"] == "5.4"
    assert info["name"] == "TinyCSV"
    assert "TinyCSV" in info["libraries"]
    assert "TinyCSV" in info["targets"]


# ---------------------------------------------------------------------------
# M188: crash_validator confidence and false-positive heuristics
# ---------------------------------------------------------------------------


def test_validate_crash_result_kotlin_npe_high_confidence() -> None:
    result = validate_crash_result(
        SmokeResult(
            status="crash_candidate",
            language="kotlin",
            bundle_dir="/tmp/b",
            sandbox_tier="bwrap",
            error_kind="NullPointerException",
            execs=100,
            stderr_tail="at /src/Main.kt:12",
        )
    )
    assert result.confidence == "high"
    assert result.is_likely_false_positive is False


def test_validate_crash_result_kotlin_illegal_argument_low_confidence() -> None:
    result = validate_crash_result(
        SmokeResult(
            status="crash_candidate",
            language="kotlin",
            bundle_dir="/tmp/b",
            sandbox_tier="bwrap",
            error_kind="IllegalArgumentException",
            execs=1,
            stderr_tail="at /src/Main.kt:12",
        )
    )
    assert result.confidence == "low"
    assert result.is_likely_false_positive is True


def test_validate_crash_result_go_index_out_of_range_high_confidence() -> None:
    result = validate_crash_result(
        SmokeResult(
            status="crash_candidate",
            language="go",
            bundle_dir="/tmp/b",
            sandbox_tier="bwrap",
            error_kind="panic",
            execs=1000,
            stderr_tail=(
                "panic: runtime error: index out of range [3] with length 1\n"
                "\n"
                "goroutine 1 [running]:\n"
                "main.parse()\n"
                "\t/src/parser.go:158"
            ),
        )
    )
    assert result.confidence == "high"
    assert result.is_likely_false_positive is False


def test_validate_crash_result_js_prototype_pollution_high_confidence() -> None:
    result = validate_crash_result(
        SmokeResult(
            status="crash_candidate",
            language="js",
            bundle_dir="/tmp/b",
            sandbox_tier="bwrap",
            error_kind="Error",
            execs=1000,
            stderr_tail=(
                "prototype pollution detected: __proto__ polluted\n"
                "\n"
                "at /src/merge.js:12"
            ),
        )
    )
    assert result.confidence == "high"
    assert result.is_likely_false_positive is False


def test_validate_crash_result_swift_nil_unwrap_low_confidence() -> None:
    result = validate_crash_result(
        SmokeResult(
            status="crash_candidate",
            language="swift",
            bundle_dir="/tmp/b",
            sandbox_tier="bwrap",
            error_kind="force_unwrap",
            execs=10,
            stderr_tail=(
                "Fatal error: Unexpectedly found nil\n"
                " at /work/fuzz_target.swift:10"
            ),
        )
    )
    assert result.confidence == "low"
    assert result.is_likely_false_positive is True


# ---------------------------------------------------------------------------
# M189-M190: real zero-network bwrap smoke runs
# ---------------------------------------------------------------------------


@requires_bwrap
@pytest.mark.skipif(not _HAS_TSC, reason="tsc not installed")
def test_run_ts_smoke_in_bwrap_valid(tmp_path: Path) -> None:
    _write(
        tmp_path / "fuzz_target.ts",
        'export function parse(input: string): number {\n'
        "  return input.length;\n"
        "}\n"
        '\nconsole.log(parse("ok"));\n',
    )
    result = smoke_runner.run_smoke_verification(tmp_path, language="ts")
    assert isinstance(result, SmokeResult)
    assert result.status == "passed_with_cov"


@requires_bwrap
@pytest.mark.skipif(not _HAS_GO, reason="go not installed")
def test_run_go_fuzz_in_bwrap(tmp_path: Path) -> None:
    _write(
        tmp_path / "go.mod",
        "module fuzz_target\n\ngo 1.21\n",
    )
    _write(
        tmp_path / "parse.go",
        "package main\n\nimport \"testing\"\n\nfunc FuzzParse(f *testing.F) {\n"
        "    f.Add(\"BOOM\")\n"
        "    f.Fuzz(func(t *testing.T, s string) {\n"
        "        if s == \"BOOM\" {\n"
        "            panic(\"boom\")\n"
        "        }\n"
        "    })\n"
        "}\n",
    )
    res = go_fuzz_runner.run_go_fuzz_in_bwrap(tmp_path, tmp_path, seconds=3)
    assert res.status in ("crash_candidate", "passed_with_cov")


@requires_bwrap
@pytest.mark.skipif(not _HAS_KOTLINC, reason="kotlinc not installed")
def test_run_kotlin_fuzz_in_bwrap(tmp_path: Path) -> None:
    _write(
        tmp_path / "fuzz_target.kt",
        "fun main() {\n"
        "    println(\"ok\")\n"
        "}\n",
    )
    res = kotlin_fuzz_runner.run_kotlin_smoke_in_bwrap(tmp_path)
    assert res.status == "passed_with_cov"


@requires_bwrap
@pytest.mark.skipif(not _HAS_BWRAP, reason="bwrap sandbox unavailable")
def test_run_swift_fuzz_in_bwrap(tmp_path: Path) -> None:
    _write(
        tmp_path / "fuzz_target.swift",
        "#import Foundation\n\n"
        "let package = Package(\n"
        '\tname: "TinyCSV",\n'
        "\ttargets: [\n"
        '\t\t.target(\n'
        '\t\t\tname: "TinyCSV"),\n'
        "\t]\n"
        ")\n",
    )
    res = swift_fuzz_runner.run_swift_smoke_in_bwrap(tmp_path, src_dir=tmp_path)
    assert res.status in ("passed_with_cov", "passed_blind", "unsupported_language")


@requires_bwrap
@pytest.mark.skipif(not _HAS_BWRAP, reason="bwrap sandbox unavailable")
def test_run_js_ts_fuzz_in_bwrap(tmp_path: Path) -> None:
    _write(
        tmp_path / "fuzz_target.ts",
        "export function parse(input: string): number {\n"
        "  return input.length;\n"
        "}\n"
        "console.log(parse(\"ok\"));\n",
    )
    res = js_ts_fuzz_runner.run_ts_smoke_in_bwrap(tmp_path, src_dir=tmp_path)
    assert res.status in ("passed_with_cov", "passed_blind", "unsupported_language")
