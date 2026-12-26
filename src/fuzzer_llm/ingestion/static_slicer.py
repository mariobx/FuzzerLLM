"""Function-level static slicing around SARIF/sink warnings.

Inspired by FuzzSlice, this module walks the call graph recorded in a
``CodeKnowledgeGraph`` to build a bounded "slice" of the functions that are
relevant to a particular sink warning.  Slices are used downstream to gather
context for LLM-driven fuzzing, so they are intentionally compact and ordered
from the exported entry point down to the offending function.
"""

from __future__ import annotations

from collections import deque
from collections.abc import Mapping, Sequence
from typing import Any

from pydantic import BaseModel, Field

from fuzzer_llm.ingestion.ckg_models import CodeKnowledgeGraph, SymbolNode
from fuzzer_llm.ingestion.sink_scanner import SinkHit


class StaticSlice(BaseModel):
    """A bounded static slice centered on a single sink warning.

    Attributes:
        target_id: The symbol id that is the direct subject of the slice.
        entry_symbol: The exported, non-test ancestor (or the target's own
            symbol) that the slice is rooted at.
        included_symbols: Ordered list of ``target_id``-style symbol ids that
            make up the slice, in BFS/topological order from the entry point.
        sink_hits: The sink warnings that triggered this slice.
        reachable_from_entry: Whether the target is reachable from an exported
            entry point within the bounded traversal.
        depth: The maximum traversal depth that was used.
        source_excerpt: Human-readable, concatenated source for quick context.
    """

    target_id: str
    entry_symbol: str
    included_symbols: list[str] = Field(default_factory=list)
    sink_hits: list[SinkHit] = Field(default_factory=list)
    reachable_from_entry: bool = True
    depth: int = 0
    source_excerpt: str = ""


def _edge_endpoints(edge: Any) -> tuple[str | None, str | None]:
    """Extract ``(caller, callee)`` from a tuple/list, mapping, or object edge."""
    if isinstance(edge, (tuple, list)):
        if len(edge) < 2:
            return None, None
        return edge[0], edge[1]
    if isinstance(edge, Mapping):
        return edge.get("caller"), edge.get("callee")
    return getattr(edge, "caller", None), getattr(edge, "callee", None)


def _build_adjacency(
    call_edges: Sequence[Any],
) -> tuple[dict[str, list[str]], dict[str, list[str]]]:
    """Build forward (caller -> callees) and reverse (callee -> callers) maps."""
    forward: dict[str, list[str]] = {}
    reverse: dict[str, list[str]] = {}
    for edge in call_edges:
        caller, callee = _edge_endpoints(edge)
        if not caller or not callee:
            continue
        forward.setdefault(caller, []).append(callee)
        reverse.setdefault(callee, []).append(caller)
    return forward, reverse


def _is_exported(node: SymbolNode | None) -> bool:
    """Return ``True`` if the node is exported and not a test helper."""
    if node is None:
        return False
    return bool(getattr(node, "is_exported", False)) and not _is_test(node)


def _is_test(node: SymbolNode | None) -> bool:
    """Return ``True`` if the node looks like a test or spec."""
    if node is None:
        return False
    if bool(getattr(node, "is_test_file", False)):
        return True
    name = getattr(node, "name", "") or ""
    lowered = str(name).lower()
    return "test" in lowered or "spec" in lowered


def slice_around_sink(
    ckg: CodeKnowledgeGraph,
    target_id: str,
    sink_hits: Sequence[SinkHit],
    *,
    max_depth: int = 2,
    max_chars: int = 12000,
) -> StaticSlice:
    """Build a bounded static slice around a single sink warning.

    The traversal runs up to ``max_depth`` steps in both directions along the
    call graph: backwards toward an exported entry point (callers) and
    forwards toward helpers (callees).  The nearest exported, non-test caller
    becomes the slice's ``entry_symbol``.
    """
    empty = StaticSlice(
        target_id=target_id,
        entry_symbol="",
        reachable_from_entry=False,
        depth=max_depth,
    )
    if target_id not in ckg.symbols:
        return empty

    forward, reverse = _build_adjacency(ckg.call_edges)
    nodes_by_id: Mapping[str, SymbolNode] = ckg.symbols

    included: list[str] = []
    seen: set[str] = set()
    reachable_from_entry = False

    def _record(symbol_id: str, reached_entry: bool) -> None:
        nonlocal reachable_from_entry
        if symbol_id in seen or symbol_id not in nodes_by_id:
            return
        seen.add(symbol_id)
        included.append(symbol_id)
        if reached_entry:
            reachable_from_entry = True

    target_node = nodes_by_id[target_id]
    target_exported = _is_exported(target_node)

    # Backward BFS toward an exported, non-test entry point.
    entry_symbol = ""
    backward_queue: deque[tuple[str, int, bool]] = deque()
    backward_queue.append((target_id, 0, target_exported))
    while backward_queue:
        current, distance, reached_entry = backward_queue.popleft()
        if distance > max_depth:
            continue
        _record(current, reached_entry)
        if reached_entry and not entry_symbol:
            entry_symbol = current
        for caller in reverse.get(current, []):
            caller_node = nodes_by_id.get(caller)
            caller_is_exported = _is_exported(caller_node)
            caller_reached = reached_entry or caller_is_exported
            caller_test = _is_test(caller_node)
            # Never climb through or into a test/spec node.
            if caller_test:
                continue
            backward_queue.append((caller, distance + 1, caller_reached))

    # Forward BFS toward helpers needed by the target.
    forward_queue: deque[str] = deque()
    forward_queue.append(target_id)
    while forward_queue:
        current = forward_queue.popleft()
        for callee in forward.get(current, []):
            _record(callee, False)
            forward_queue.append(callee)

    if not entry_symbol:
        entry_symbol = target_id if target_exported else ""

    if not included:
        included = [target_id]
        _ = _record(target_id, target_exported)

    source_excerpt = _build_source_excerpt(
        included,
        nodes_by_id,
        max_chars=max_chars,
    )

    return StaticSlice(
        target_id=target_id,
        entry_symbol=entry_symbol,
        included_symbols=included,
        sink_hits=list(sink_hits),
        reachable_from_entry=reachable_from_entry,
        depth=max_depth,
        source_excerpt=source_excerpt,
    )


def _build_source_excerpt(
    included_symbols: Sequence[str],
    nodes_by_id: Mapping[str, SymbolNode],
    *,
    max_chars: int = 12000,
) -> str:
    """Concatenate ``// file:line symbol`` headers and source snippets."""
    chunks: list[str] = []
    length = 0
    for symbol_id in included_symbols:
        node = nodes_by_id.get(symbol_id)
        if node is None:
            continue
        header = f"// {getattr(node, 'source_file', '')}:{getattr(node, 'source_line', 0)} {getattr(node, 'name', symbol_id)}\n"
        body = getattr(node, "source_code", "") or ""
        snippet = header + body
        if not snippet:
            continue
        if length + len(snippet) > max_chars:
            remaining = max_chars - length
            if remaining <= 0:
                break
            # Trim the final snippet (header included) to fit the budget.
            snippet = snippet[:remaining]
            length = max_chars
        else:
            length += len(snippet)
        chunks.append(snippet)
    return "\n".join(chunks)


def rank_slices_by_reachability(slices: Sequence[StaticSlice]) -> list[StaticSlice]:
    """Rank slices so reachable, high-severity, tight slices come first.

    Ordering:
        1. Reachable slices before unreachable ones.
        2. Higher severity sink count first.
        3. Tighter slices (fewer included symbols) first.
        4. Lexicographically smaller ``target_id`` for determinism.
    """
    def _severity_count(slice_item: StaticSlice) -> int:
        total = 0
        for hit in slice_item.sink_hits:
            total += int(getattr(hit, "severity_rank", 0) or 0)
        return total

    ordered = sorted(
        slices,
        key=lambda slice_item: (
            not slice_item.reachable_from_entry,
            -_severity_count(slice_item),
            len(slice_item.included_symbols),
            slice_item.target_id,
        ),
    )
    return list(ordered)