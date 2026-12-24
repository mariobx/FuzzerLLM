"""Tests for seed generation, oracle auditing, and C++ context extraction."""
from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

from fuzzer_llm.ingestion.cpp_context import extract_cpp_header_context
from fuzzer_llm.ingestion.seed_generator import generate_format_seeds, merge_seeds
from fuzzer_llm.verification.oracle_auditor import audit_harness_oracles

_FORMATS = ["json", "ini", "toml", "semver", "http", "uri", "env", "generic"]


def test_seed_generator_detects_formats() -> None:
    for fmt in _FORMATS:
        symbol = SimpleNamespace(name=f"{fmt}_symbol", file_path=f"/src/{fmt}.txt")
        seeds = generate_format_seeds(symbol)
        assert seeds
        for seed in seeds:
            assert seed["content_utf8"] is not None
            assert len(seed["content_utf8"]) <= 512
    http_symbol = SimpleNamespace(name="phr_decode_chunked", file_path="/src/x")
    http_seeds = generate_format_seeds(http_symbol)
    assert http_seeds


def test_merge_seeds_dedupes_dicts_and_objects() -> None:
    obj = SimpleNamespace(name="a", content_utf8="shared", content_hex="h1")
    llm_seeds = [obj, SimpleNamespace(name="b", content_utf8="one", content_hex=None)]
    generated_seeds = [
        {"name": "c", "content_utf8": "two", "content_hex": None},
        {"name": "d", "content_utf8": "shared", "content_hex": "h1"},
    ]
    merged = merge_seeds(llm_seeds, generated_seeds, max_total=12)
    contents = [s["content_utf8"] if isinstance(s, dict) else s.content_utf8 for s in merged]
    assert contents == ["shared", "one", "two"]
    assert len(merged) == 3

    merged_limited = merge_seeds(llm_seeds, generated_seeds, max_total=2)
    assert len(merged_limited) == 2


def test_oracle_auditor_roundtrip_bounds_differential() -> None:
    code = (
        "if (i <= len(buf)) {\n"
        "  __builtin_trap();\n"
        "  json.Unmarshal(data, &v);\n"
        "  parse(v);\n"
        "}\n"
    )
    result = audit_harness_oracles(
        "go",
        code,
        roundtrip_pair="roundtrip.parse",
    )
    assert result.has_roundtrip_check is True
    assert result.has_bounds_check is True
    assert result.has_differential_check is True
    assert result.tautology_hits == []
    assert result.oracle_strength == "strong"


def test_oracle_auditor_determinism_and_tautologies() -> None:
    code = (
        "var a = Version.parse(x);\n"
        "var b = Version.parse(y);\n"
        "if (a == b) {}\n"
    )
    result = audit_harness_oracles("ts", code, target_callable="Version.parse")
    assert result.has_determinism_check is True

    plain = "return 1 + 1;\n"
    assert audit_harness_oracles("ts", plain).has_determinism_check is False

    tautology_code = (
        "assert(true);\n"
        "assert!(true);\n"
        "catch {}\n"
        "catch (...) {}\n"
    )
    hits = audit_harness_oracles("cpp", tautology_code).tautology_hits
    assert hits


def test_cpp_context_extracts_header_only_metadata(tmp_path: Path) -> None:
    header = tmp_path / "demo.h"
    header.write_text(
        "#ifndef DEMO_GUARD\n"
        "#define DEMO_GUARD\n"
        "namespace demo {\n"
        "typedef int DemoInt;\n"
        "template<typename T>\n"
        "class Decoder {}\n"
        "}  // namespace demo\n"
        "#endif\n",
        encoding="utf-8",
    )
    source = tmp_path / "main.cpp"
    source.write_text(
        "int main() {\n"
        "  Decoder<int> d;\n"
        "  d.Decode(x);\n"
        "}\n",
        encoding="utf-8",
    )
    symbol = SimpleNamespace(name="Decode", source_code="DEMO_GUARD")
    result = extract_cpp_header_context(symbol, tmp_path)
    assert any("namespace demo" in scope for scope in result.enclosing_scopes)
    assert any("DemoInt" in t for t in result.typedefs)
    assert "DEMO_GUARD" in result.macro_guards
    assert any("Decode(x)" in call for call in result.sample_call_sites)
    assert "{" not in result.sample_call_sites


def test_cpp_context_empty_name_returns_empty_calls(tmp_path: Path) -> None:
    source = tmp_path / "main.cpp"
    source.write_text("Decode(x);\n", encoding="utf-8")
    symbol = SimpleNamespace(name="", source_code="")
    result = extract_cpp_header_context(symbol, tmp_path)
    assert result.sample_call_sites == []
    assert result.format_context() == ""
