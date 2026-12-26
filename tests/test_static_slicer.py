"""Tests for static slicing and reachability ranking around sink hits."""

from __future__ import annotations

from fuzzer_llm.ingestion.ckg_models import CodeKnowledgeGraph, SymbolNode
from fuzzer_llm.ingestion.sink_scanner import SinkHit
from fuzzer_llm.ingestion.static_slicer import (
    rank_slices_by_reachability,
    slice_around_sink,
)

REACHABLE_IDS = ("parse_entry", "decode_hdr", "copy_payload")
DEAD_IDS = ("dead_helper_a", "dead_helper_b")


def _make_symbol(
    target_id: str,
    *,
    is_exported: bool,
    start_line: int,
) -> SymbolNode:
    file_path = "/tmp/repo/parser.c"
    return SymbolNode(
        target_id=target_id,
        symbol_id=target_id,
        name=target_id,
        qualname=target_id,
        kind="function",
        language="c",
        file_path=file_path,
        abs_path=file_path,
        start_line=start_line,
        end_line=start_line + 5,
        signature=f"void {target_id}(void)",
        source_code=f"void {target_id}(void) {{\n    /* body */\n}}\n",
        is_exported=is_exported,
    )


def _build_graph() -> CodeKnowledgeGraph:
    """Build a 5-symbol graph: 3 reachable from an exported entry, 2 dead helpers."""
    symbols = {
        "parse_entry": _make_symbol("parse_entry", is_exported=True, start_line=1),
        "decode_hdr": _make_symbol("decode_hdr", is_exported=False, start_line=20),
        "copy_payload": _make_symbol("copy_payload", is_exported=False, start_line=40),
        "dead_helper_a": _make_symbol(
            "dead_helper_a", is_exported=False, start_line=60
        ),
        "dead_helper_b": _make_symbol(
            "dead_helper_b", is_exported=False, start_line=80
        ),
    }
    call_edges = [("parse_entry", "decode_hdr"), ("decode_hdr", "copy_payload")]
    return CodeKnowledgeGraph(
        src_dir="/tmp/repo",
        symbols=symbols,
        call_edges=call_edges,
    )


def _make_hit(symbol: SymbolNode) -> SinkHit:
    return SinkHit(
        target_id=symbol.target_id,
        file_path=symbol.file_path,
        line=symbol.start_line,
        column=1,
        sink_name="memcpy",
        sink_kind="memcpy",
        category="memory",
        severity="high",
        message=f"unchecked copy in {symbol.target_id}",
        snippet="memcpy(dst, src, len);",
        pattern="memcpy",
    )


def _hits(ckg: CodeKnowledgeGraph) -> dict[str, SinkHit]:
    return {tid: _make_hit(sym) for tid, sym in ckg.symbols.items()}


def test_reachable_slices_are_reachable_from_entry() -> None:
    ckg = _build_graph()
    hits = _hits(ckg)
    for tid in REACHABLE_IDS:
        result = slice_around_sink(ckg, tid, [hits[tid]])
        assert result.reachable_from_entry is True
        assert result.source_excerpt
    parse_result = slice_around_sink(ckg, "parse_entry", [hits["parse_entry"]])
    assert "parse_entry" in parse_result.included_symbols or (
        parse_result.entry_symbol == "parse_entry"
    )


def test_dead_helpers_are_not_reachable_from_entry() -> None:
    ckg = _build_graph()
    hits = _hits(ckg)
    for tid in DEAD_IDS:
        result = slice_around_sink(ckg, tid, [hits[tid]])
        assert result.reachable_from_entry is False


def test_rank_places_all_reachable_slices_ahead_of_unreachable() -> None:
    ckg = _build_graph()
    hits = _hits(ckg)
    slices = [
        slice_around_sink(ckg, tid, [hits[tid]])
        for tid in (
            "dead_helper_a",
            "parse_entry",
            "dead_helper_b",
            "decode_hdr",
            "copy_payload",
        )
    ]
    ranked = rank_slices_by_reachability(slices)
    flags = [s.reachable_from_entry for s in ranked]
    assert flags == [True, True, True, False, False]


def test_missing_target_id_returns_safe_empty_slice() -> None:
    ckg = _build_graph()
    hit = _make_hit(ckg.symbols["parse_entry"])
    hit = hit.model_copy(update={"target_id": "does_not_exist"})
    result = slice_around_sink(ckg, "does_not_exist", [hit])
    assert result.reachable_from_entry is False
    assert not result.included_symbols