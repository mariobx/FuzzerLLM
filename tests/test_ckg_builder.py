"""Tests for multi-language tree-sitter CKG builder."""

from __future__ import annotations

from pathlib import Path

from fuzzer_llm.ingestion.ckg_builder import build_ckg
from fuzzer_llm.ingestion.scanner import discover_source_files

FIXTURES = Path(__file__).parent / "fixtures" / "multilang"


def test_build_ckg_extracts_all_seven_languages() -> None:
    files = discover_source_files(FIXTURES)
    ckg = build_ckg(FIXTURES, files)
    langs = {s.language for s in ckg.symbols.values()}
    assert langs == {"python", "c", "cpp", "rust", "go", "js", "ts", "kotlin", "swift"}
    names = {s.name for s in ckg.symbols.values()}
    assert {"parse_packet", "decode_frame", "parse_header", "decode_tlv", "DecodeToken", "parseQuery", "decodeHeader"} <= names


def test_ckg_mines_test_usage_snippets_and_helper_context() -> None:
    files = discover_source_files(FIXTURES, languages=["python"])
    ckg = build_ckg(FIXTURES, files)
    parse_sym = next(s for s in ckg.symbols.values() if s.name == "parse_packet")
    snippets = ckg.usage_snippets.get(parse_sym.target_id, [])
    assert len(snippets) >= 1
    assert snippets[0].is_from_test is True
    assert "parse_packet" in snippets[0].snippet
    assert len(ckg.helper_context[parse_sym.target_id]) <= 6000
    assert "parse_packet" in ckg.helper_context[parse_sym.target_id]


def test_ckg_flags_unsafe_c_and_untrusted_params() -> None:
    files = discover_source_files(FIXTURES, languages=["c", "rust", "go"])
    ckg = build_ckg(FIXTURES, files)
    c_sym = next(s for s in ckg.symbols.values() if s.name == "decode_frame")
    assert c_sym.has_unsafe is True
    assert any(p.has_untrusted_shape for p in c_sym.parameters)
    rs_sym = next(s for s in ckg.symbols.values() if s.name == "decode_tlv")
    assert rs_sym.is_exported is True
    assert any(p.has_untrusted_shape for p in rs_sym.parameters)
    go_sym = next(s for s in ckg.symbols.values() if s.name == "DecodeToken")
    assert go_sym.is_exported is True
