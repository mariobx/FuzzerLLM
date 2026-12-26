"""Deterministic unit tests for M479 (src/fuzzer_llm/ingestion/api_knowledge_graph.py).

These tests build a ``CodeKnowledgeGraph`` with ``SymbolNode`` entries, mine a real
``ContractMiningReport`` from a C snippet containing guard clauses and a
``ctx_init``/``ctx_free`` lifecycle pair, and verify the API knowledge graph built
from them.
"""

from __future__ import annotations

from fuzzer_llm.ingestion.api_contract_miner import mine_api_contracts_from_source
from fuzzer_llm.ingestion.api_knowledge_graph import (
    build_api_knowledge_graph,
    summarize_api_preconditions,
)
from fuzzer_llm.ingestion.ckg_models import CodeKnowledgeGraph, SymbolNode

README_TEXT = "Call ctx_init before ctx_parse and release with ctx_free."

C_SOURCE = """\
int ctx_init(Context *ctx) {
    ctx->ready = 1;
    return 0;
}

int ctx_parse(Context *ctx, const uint8_t *buf, size_t len) {
    if (!ctx) return -1;
    if (len < 4) return -1;
    return 0;
}

void ctx_free(Context *ctx) {
    free(ctx);
}
"""


def _symbol(name: str, start_line: int, end_line: int) -> SymbolNode:
    """Build a function SymbolNode with all required fields populated."""
    return SymbolNode(
        name=name,
        target_id=name,
        kind="function",
        language="c",
        file_path="ctx.c",
        abs_path="/tmp/repo/ctx.c",
        qualname=name,
        signature=f"{name}(...)",
        start_line=start_line,
        end_line=end_line,
        source_code=f"{name}(...) {{ ... }}",
    )


def _make_code_knowledge_graph() -> CodeKnowledgeGraph:
    """Build a CKG with ctx_init/ctx_parse/ctx_free symbols and call edges."""
    symbols = {
        "ctx_init": _symbol("ctx_init", 1, 4),
        "ctx_parse": _symbol("ctx_parse", 6, 10),
        "ctx_free": _symbol("ctx_free", 12, 14),
    }
    return CodeKnowledgeGraph(
        src_dir="/tmp/repo",
        symbols=symbols,
        call_edges=[("ctx_parse", "ctx_init")],
    )


def test_build_api_knowledge_graph_ctx_parse() -> None:
    """The ctx_parse node should carry lifecycle ordering, conditions, and edges."""
    ckg = _make_code_knowledge_graph()
    contract_report = mine_api_contracts_from_source(C_SOURCE, file_path="ctx.c", language="c")

    graph = build_api_knowledge_graph(ckg, contract_report, readme_text=README_TEXT)

    parse_node = graph.nodes["ctx_parse"]
    assert "ctx_init" in parse_node.lifecycle_order
    assert "ctx_free" in parse_node.lifecycle_order
    assert parse_node.preconditions
    assert parse_node.doc_hints

    edge_labels = {(src, dst, label) for src, dst, label in graph.edges}
    assert any(src == "ctx_init" and dst == "ctx_parse" and label == "init_before"
               for src, dst, label in edge_labels)
    assert any(src == "ctx_parse" and dst == "ctx_free" and label == "destroy_after"
               for src, dst, label in edge_labels)


def test_summarize_api_preconditions_ctx_parse() -> None:
    """The preconditions summary should be non-empty and mention both symbols."""
    ckg = _make_code_knowledge_graph()
    contract_report = mine_api_contracts_from_source(C_SOURCE, file_path="ctx.c", language="c")

    graph = build_api_knowledge_graph(ckg, contract_report, readme_text=README_TEXT)

    summary = summarize_api_preconditions(graph, "ctx_parse")
    assert summary
    assert "ctx_init" in summary
    assert "ctx_free" in summary