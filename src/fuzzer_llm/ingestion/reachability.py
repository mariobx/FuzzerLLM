"""Static call-graph reachability and complexity scoring utilities."""
from __future__ import annotations

import re
from collections import deque
from typing import Any

from pydantic import BaseModel, Field

_BRANCH_RE = re.compile(r"\b(if|else|elif|for|while|switch|case|match|catch|except)\b")
_MAX_DEPTH = 6
_MAX_SIBLINGS = 8


def _iter_call_edges(call_edges: Any) -> Any:
    if not call_edges:
        return
    for edge in call_edges:
        if isinstance(edge, dict):
            caller = edge.get("caller") or edge.get("src")
            callee = edge.get("callee") or edge.get("dst")
        else:
            caller = getattr(edge, "caller", None) or getattr(edge, "src", None)
            callee = getattr(edge, "callee", None) or getattr(edge, "dst", None)
        if caller is not None and callee is not None:
            yield caller, callee


def _count_non_empty_lines(source_code: str | None) -> int:
    if not source_code:
        return 0
    return sum(1 for line in source_code.splitlines() if line.strip())


def _estimate_branch_density(source_code: str | None) -> float:
    if not source_code:
        return 0.0
    matches = _BRANCH_RE.findall(source_code)
    non_empty = _count_non_empty_lines(source_code)
    return round(len(matches) / max(non_empty, 1), 3)


def _bfs_reachable(adjacency: dict[Any, list[Any]], start: Any) -> tuple[set, int]:
    visited: set[Any] = {start}
    queue: deque[tuple[Any, int]] = deque([(start, 0)])
    max_depth = 0
    while queue:
        node, depth = queue.popleft()
        if depth >= _MAX_DEPTH:
            continue
        for neighbor in adjacency.get(node, []):
            if neighbor not in visited:
                visited.add(neighbor)
                max_depth = max(max_depth, depth + 1)
                queue.append((neighbor, depth + 1))
    return visited, max_depth


def _build_adjacency(call_edges: Any) -> dict[Any, list[Any]]:
    adjacency: dict[Any, list[Any]] = {}
    for caller, callee in _iter_call_edges(call_edges):
        adjacency.setdefault(caller, []).append(callee)
    return adjacency


def _sibling_qualnames(origin_symbol: Any, ckg: Any, visited: set[Any]) -> list[str]:
    symbols = getattr(ckg, "symbols", None)
    if not isinstance(symbols, dict):
        return []
    origin_tid = getattr(origin_symbol, "target_id", None)
    origin_qual = getattr(origin_symbol, "qualname", None)
    siblings: list[str] = []
    for symbol in symbols.values():
        if getattr(symbol, "is_exported", False) is False:
            continue
        if origin_symbol is symbol:
            continue
        if origin_tid is not None and getattr(symbol, "target_id", None) == origin_tid:
            continue
        if getattr(origin_symbol, "file_path", None) and getattr(symbol, "file_path", None) != origin_symbol.file_path:
            continue
        qualname = getattr(symbol, "qualname", None)
        if not qualname or qualname in visited or qualname == origin_qual:
            continue
        if getattr(symbol, "target_id", None) in visited:
            continue
        siblings.append(qualname)
        if len(siblings) >= _MAX_SIBLINGS:
            break
    return siblings


class ReachabilityMetrics(BaseModel):
    reachable_count: int = 0
    max_depth: int = 0
    branch_density: float = 0.0
    unreached_siblings: list[str] = Field(default_factory=list)


def analyze_reachability(symbol: Any, ckg: Any) -> ReachabilityMetrics:
    call_edges = getattr(ckg, "call_edges", None) or []
    adjacency = _build_adjacency(call_edges)

    target_id = getattr(symbol, "target_id", None)
    visited: set[Any] = set()
    max_depth = 0
    if target_id is not None:
        visited, max_depth = _bfs_reachable(adjacency, target_id)

    reachable_count = max(len(visited) - 1, 0)
    branch_density = _estimate_branch_density(getattr(symbol, "source_code", None))
    unreached_siblings = _sibling_qualnames(symbol, ckg, visited)

    return ReachabilityMetrics(
        reachable_count=reachable_count,
        max_depth=max_depth,
        branch_density=branch_density,
        unreached_siblings=unreached_siblings,
    )
