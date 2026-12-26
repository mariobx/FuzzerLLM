"""M479: Multi-source API knowledge graph inspired by PromeFuzz.

Combines the code knowledge graph, mined API contracts, lifecycle pairs and
README text into a single deterministic, offline graph of API symbols.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from typing import Any

from pydantic import BaseModel, Field

from fuzzer_llm.ingestion.api_contract_miner import ContractMiningReport
from fuzzer_llm.ingestion.ckg_models import CodeKnowledgeGraph

_PRECONDITION_KEYWORDS: tuple[str, ...] = (
    "must",
    "requires",
    "non-null",
    "valid",
    "init",
    "free",
    "before",
    "after",
    "thread-safe",
    "utf-8",
    "len >=",
)
_MAX_README_HINTS_PER_NODE = 5
_SENTENCE_SPLIT = re.compile(r"(?<=[.!?])\s+|\n+")
_COMMENT_PREFIX = re.compile(r"^\s*(?:/\*+|\*+/?|//+|#+|\"\"\"|'''|\*)\s*")
_DOC_ATTRS: tuple[str, ...] = ("docstring", "doc", "doc_comment", "comment", "comments")


class ApiKnowledgeNode(BaseModel):
    """A single API symbol with its preconditions and documentation hints."""

    symbol: str
    target_id: str = ""
    language: str = ""
    preconditions: list[str] = Field(default_factory=list)
    lifecycle_order: list[str] = Field(default_factory=list)
    doc_hints: list[str] = Field(default_factory=list)


class ApiKnowledgeGraph(BaseModel):
    """Graph of API nodes keyed by symbol name, plus labelled relation edges."""

    nodes: dict[str, ApiKnowledgeNode] = Field(default_factory=dict)
    edges: list[tuple[str, str, str]] = Field(default_factory=list)


def _first_attr(obj: Any, names: Iterable[str]) -> str:
    for name in names:
        value = getattr(obj, name, None)
        if value:
            return str(value)
    return ""


def _add_edge(graph: ApiKnowledgeGraph, edge: tuple[str, str, str]) -> None:
    if edge not in graph.edges:
        graph.edges.append(edge)


def _text_fragments(symbol: Any) -> list[str]:
    fragments: list[str] = []
    for attr in _DOC_ATTRS:
        value = getattr(symbol, attr, None)
        if isinstance(value, str):
            fragments.append(value)
        elif isinstance(value, (list, tuple)):
            fragments.extend(str(item) for item in value if isinstance(item, str))
    return fragments


def _extract_hints(texts: Iterable[str]) -> list[str]:
    hints: list[str] = []
    for text in texts:
        for line in text.splitlines():
            cleaned = _COMMENT_PREFIX.sub("", line).strip()
            if not cleaned:
                continue
            lowered = cleaned.lower()
            if any(keyword in lowered for keyword in _PRECONDITION_KEYWORDS) and cleaned not in hints:
                hints.append(cleaned)
    return hints


def _iter_call_pairs(ckg: CodeKnowledgeGraph) -> Iterable[tuple[str, str]]:
    for edge in getattr(ckg, "call_edges", None) or []:
        if isinstance(edge, (tuple, list)) and len(edge) >= 2:
            src, dst = str(edge[0]), str(edge[1])
        else:
            src = _first_attr(edge, ("caller", "src", "source", "from_symbol"))
            dst = _first_attr(edge, ("callee", "dst", "target", "to_symbol"))
        if src and dst:
            yield src, dst


def _find_node(graph: ApiKnowledgeGraph, key: str) -> ApiKnowledgeNode | None:
    if key in graph.nodes:
        return graph.nodes[key]
    for name in sorted(graph.nodes):
        node = graph.nodes[name]
        if node.target_id == key or node.symbol == key:
            return node
    return None


def _apply_contracts(
    graph: ApiKnowledgeGraph,
    ckg: CodeKnowledgeGraph,
    report: ContractMiningReport,
) -> None:
    for contract in getattr(report, "contracts", None) or []:
        symbol_key = _first_attr(contract, ("function_name", "symbol", "function", "target", "api"))
        node = _find_node(graph, symbol_key) if symbol_key and symbol_key != "<unknown>" else None
        if node is None:
            contract_file = str(getattr(contract, "file_path", "") or "")
            line_num = int(getattr(contract, "line_number", 0) or 0)
            if contract_file and line_num:
                for sym in ckg.symbols.values():
                    sym_file = str(getattr(sym, "file_path", "") or "")
                    if not sym_file:
                        continue
                    if not (
                        sym_file == contract_file
                        or contract_file.endswith(f"/{sym_file}")
                        or contract_file.startswith(f"{sym_file}/")
                    ):
                        continue
                    start_line = int(getattr(sym, "start_line", 0) or 0)
                    end_line = int(getattr(sym, "end_line", 0) or 0)
                    if start_line <= line_num <= end_line:
                        node = _find_node(graph, str(getattr(sym, "name", "") or ""))
                        if node is not None:
                            break
        if node is None:
            continue
        kind = getattr(contract, "kind", "")
        expression = getattr(contract, "expression", "")
        rationale = getattr(contract, "rationale", "")
        text = f"{kind}: {expression} ({rationale})"
        if text not in node.preconditions:
            node.preconditions.append(text)


def _apply_lifecycles(graph: ApiKnowledgeGraph, report: ContractMiningReport) -> None:
    pairs = getattr(report, "lifecycle_pairs", None) or getattr(report, "lifecycles", None) or []
    for pair in pairs:
        prefix = str(getattr(pair, "prefix", "") or "")
        init_func = str(getattr(pair, "init_func", "") or "")
        destroy_func = str(getattr(pair, "destroy_func", "") or "")
        anchors = {name for name in (init_func, destroy_func) if name}
        for symbol in sorted(graph.nodes):
            is_member = (prefix and symbol.startswith(prefix)) or symbol in anchors
            if not is_member:
                continue
            order: list[str] = []
            for item in (init_func, symbol, destroy_func):
                if item and item not in order:
                    order.append(item)
            node = graph.nodes[symbol]
            if len(order) >= 2:
                node.lifecycle_order = order
            if init_func and symbol != init_func:
                _add_edge(graph, (init_func, symbol, "init_before"))
            if destroy_func and symbol != destroy_func:
                _add_edge(graph, (symbol, destroy_func, "destroy_after"))


def _apply_readme(graph: ApiKnowledgeGraph, readme_text: str) -> None:
    sentences = [s.strip() for s in _SENTENCE_SPLIT.split(readme_text) if s and s.strip()]
    names = sorted(name for name in graph.nodes if name)
    patterns = {name: re.compile(rf"\b{re.escape(name)}\b") for name in names}
    counts = dict.fromkeys(names, 0)
    for sentence in sentences:
        mentions: list[tuple[int, str]] = []
        for name in names:
            match = patterns[name].search(sentence)
            if match is not None:
                mentions.append((match.start(), name))
        mentions.sort()
        for _, name in mentions:
            node = graph.nodes[name]
            if counts[name] < _MAX_README_HINTS_PER_NODE and sentence not in node.doc_hints:
                node.doc_hints.append(sentence)
                counts[name] += 1
        ordered = [name for _, name in mentions]
        for left, right in zip(ordered, ordered[1:], strict=False):
            _add_edge(graph, (left, right, "doc_mentions"))


def build_api_knowledge_graph(
    ckg: CodeKnowledgeGraph,
    contract_report: ContractMiningReport | None = None,
    readme_text: str = "",
) -> ApiKnowledgeGraph:
    """Build a deterministic API knowledge graph from code, contracts and docs."""
    graph = ApiKnowledgeGraph()

    symbols = sorted(
        ckg.symbols.values(),
        key=lambda sym: str(getattr(sym, "name", "") or ""),
    )
    for symbol in symbols:
        name = str(getattr(symbol, "name", "") or "")
        if not name or name in graph.nodes:
            continue
        graph.nodes[name] = ApiKnowledgeNode(
            symbol=name,
            target_id=str(getattr(symbol, "target_id", "") or ""),
            language=str(getattr(symbol, "language", "") or ""),
            preconditions=_extract_hints(_text_fragments(symbol)),
        )

    for src, dst in _iter_call_pairs(ckg):
        _add_edge(graph, (src, dst, "calls"))

    if contract_report is not None:
        _apply_contracts(graph, ckg, contract_report)
        _apply_lifecycles(graph, contract_report)

    if readme_text:
        _apply_readme(graph, readme_text)

    return graph


def summarize_api_preconditions(graph: ApiKnowledgeGraph, symbol_or_target_id: str) -> str:
    """Return a compact, deterministic prompt summary for one API symbol."""
    node = _find_node(graph, symbol_or_target_id)
    if node is None:
        return ""
    if not node.preconditions and not node.doc_hints:
        return ""

    lines = [f"API: {node.symbol}"]
    if node.target_id:
        lines.append(f"Target: {node.target_id}")
    if node.lifecycle_order:
        lines.append("Lifecycle: " + " -> ".join(node.lifecycle_order))
    if node.preconditions:
        lines.append("Preconditions:")
        lines.extend(f"- {item}" for item in node.preconditions)
    if node.doc_hints:
        lines.append("Doc hints:")
        lines.extend(f"- {item}" for item in node.doc_hints)
    return "\n".join(lines)