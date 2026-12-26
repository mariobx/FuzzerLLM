"""Harmonic distance-to-sink directed ranking.

Implements directed, harmonic-distance-based ranking of functions in a call
graph for use as an input-selection heuristic in directed fuzzing.
"""

from __future__ import annotations

import json
import math
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from typing import Any

__all__ = [
    "compute_sink_distances",
    "rank_functions_directed",
    "export_distance_map",
]


@dataclass(frozen=True)
class _NodeSet:
    """Collects all nodes referenced in a call graph."""

    nodes: set[str]


def _collect_nodes(call_graph: dict[str, list[str]]) -> set[str]:
    """Return the set of all nodes, including referenced callees."""
    nodes: set[str] = set()
    for caller, callees in call_graph.items():
        nodes.add(caller)
        if not isinstance(callees, list):
            continue
        for callee in callees:
            if isinstance(callee, str):
                nodes.add(callee)
    return nodes


def compute_sink_distances(
    call_graph: dict[str, list[str]],
    targets: set[str] | list[str],
    *,
    max_depth: int = 32,
) -> dict[str, float]:
    """Compute harmonic distance-to-sink for every node in the call graph."""
    all_nodes = _collect_nodes(call_graph)
    for t in targets:
        if isinstance(t, str):
            all_nodes.add(t)

    reverse_adj: dict[str, list[str]] = {node: [] for node in all_nodes}
    for caller, callees in call_graph.items():
        if not isinstance(callees, list):
            continue
        for callee in callees:
            if not isinstance(callee, str):
                continue
            reverse_adj.setdefault(callee, [])
            reverse_adj.setdefault(caller, [])
            reverse_adj[callee].append(caller)

    dist_map: dict[str, dict[str, float]] = {t: {} for t in targets}

    for t in targets:
        if not isinstance(t, str):
            continue
        queue: deque[str] = deque()
        dist_map[t][t] = 0.0
        queue.append(t)
        while queue:
            current = queue.popleft()
            current_dist = dist_map[t][current]
            if current_dist >= max_depth:
                continue
            for caller in reverse_adj.get(current, ()):
                if caller in dist_map[t]:
                    continue
                dist_map[t][caller] = current_dist + 1
                queue.append(caller)

    finite_max_depth = max(0, int(max_depth))

    distances: dict[str, float] = {}
    for u in all_nodes:
        finite_distances: list[float] = []
        for t in targets:
            if not isinstance(t, str):
                continue
            d = dist_map[t].get(u)
            if d is None:
                continue
            if d <= finite_max_depth:
                finite_distances.append(d)

        if not finite_distances:
            distances[u] = float("inf")
            continue

        total = sum(1.0 / max(float(d), 0.5) for d in finite_distances)
        if total <= 0.0:
            distances[u] = float("inf")
        else:
            distances[u] = len(finite_distances) / total

    return distances


def rank_functions_directed(
    distances: dict[str, float],
    complexity: dict[str, float] | None = None,
    *,
    alpha: float = 0.7,
) -> list[tuple[str, float]]:
    """Rank functions by a proximity/complexity blend."""
    if not math.isfinite(alpha):
        alpha = 0.7
    alpha = max(0.0, min(1.0, alpha))

    max_c = 0.0
    if complexity:
        for v in complexity.values():
            if isinstance(v, (int, float)) and math.isfinite(v) and v > max_c:
                max_c = float(v)

    has_complexity = bool(complexity)
    use_complexity = has_complexity and max_c > 0.0

    results: list[tuple[str, float]] = []
    for fn, dist in distances.items():
        if not math.isfinite(dist) or dist < 0:
            proximity = 0.0
        else:
            proximity = 1.0 / (1.0 + dist)

        if use_complexity:
            raw = complexity.get(fn, 0.0)
            if isinstance(raw, (int, float)) and math.isfinite(raw) and raw >= 0:
                norm_complexity = max(0.0, min(1.0, float(raw) / max_c))
            else:
                norm_complexity = 0.0
        else:
            norm_complexity = 0.0

        score = alpha * proximity + (1.0 - alpha) * norm_complexity
        score = round(max(0.0, min(1.0, score)), 6)
        results.append((fn, score))

    results.sort(key=lambda item: (-item[1], item[0]))
    return results


def export_distance_map(distances: dict[str, float], path: Path) -> dict[str, float]:
    """Write the finite distances to ``path`` as JSON."""
    finite_distances: dict[str, float] = {}
    for fn, dist in sorted(distances.items()):
        if math.isfinite(dist):
            finite_distances[fn] = round(dist, 6)

    payload: dict[str, Any] = {
        "schema_version": 1,
        "distances": finite_distances,
        "unreachable_count": len(distances) - len(finite_distances),
    }

    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, sort_keys=True)
        handle.write("\n")

    return finite_distances