"""Tests for multi-language source scanner."""

from __future__ import annotations

from pathlib import Path

from fuzzer_llm.ingestion.scanner import discover_source_files, is_test_path

FIXTURES = Path(__file__).parent / "fixtures" / "multilang"


def test_discover_all_seven_languages() -> None:
    files = discover_source_files(FIXTURES)
    langs = {f.language for f in files}
    assert langs == {"python", "c", "cpp", "rust", "go", "js", "ts", "kotlin", "swift"}
    assert files == sorted(files, key=lambda f: (f.language, f.rel_path))


def test_language_filter_and_test_detection() -> None:
    py_files = discover_source_files(FIXTURES, languages=["python"])
    assert {f.rel_path for f in py_files} == {"parser.py", "protocol_session.py", "test_parser.py"}
    by_path = {f.rel_path: f.is_test_file for f in py_files}
    assert by_path["parser.py"] is False
    assert by_path["test_parser.py"] is True


def test_header_reclassified_to_cpp(tmp_path: Path) -> None:
    (tmp_path / "plain.h").write_text("int foo(int x);\n", encoding="utf-8")
    (tmp_path / "modern.h").write_text("namespace ns { class Box {}; }\n", encoding="utf-8")
    files = discover_source_files(tmp_path)
    by_path = {f.rel_path: f.language for f in files}
    assert by_path == {"plain.h": "c", "modern.h": "cpp"}


def test_skip_dirs_and_suffixes(tmp_path: Path) -> None:
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "dep.js").write_text("export function x() {}\n", encoding="utf-8")
    (tmp_path / "bundle.min.js").write_text("function a(){}\n", encoding="utf-8")
    (tmp_path / "keep.js").write_text("export function ok() { return 1; }\n", encoding="utf-8")
    files = discover_source_files(tmp_path)
    assert [f.rel_path for f in files] == ["keep.js"]


def test_is_test_path_patterns() -> None:
    assert is_test_path("tests/test_a.py") is True
    assert is_test_path("pkg/foo_test.go") is True
    assert is_test_path("src/bar.spec.ts") is True
    assert is_test_path("src/parser.py") is False
