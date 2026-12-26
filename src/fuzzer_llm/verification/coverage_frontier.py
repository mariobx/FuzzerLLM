"""Wave N M590: Call-Graph Coverage Frontier and Unreached Sink Blocker Analyzer."""

from __future__ import annotations

import math
from collections import deque
from dataclasses import dataclass


@dataclass(frozen=True)
class FrontierBlocker:
    """Represents a caller that blocks coverage of downstream callees."""

    caller: str
    uncovered_callees: tuple[str, ...]
    sink_roi_score: float
    depth: int
    recommended_focus: str

    def to_dict(self) -> dict:
        return {
            "caller": self.caller,
            "uncovered_callees": list(self.uncovered_callees),
            "sink_roi_score": self.sink_roi_score,
            "depth": self.depth,
            "recommended_focus": self.recommended_focus,
        }


def _sanitize_weight(value: object) -> float:
    """Return a safe finite non-negative weight from *value*."""
    if not isinstance(value, (int, float)):
        return 1.0
    result = float(value)
    if math.isnan(result) or math.isinf(result):
        return 1.0
    return max(0.0, result)


def _bounded_bfs_sink_roi(
    uncovered: list[str],
    call_graph: dict[str, list[str]],
    sink_weights: dict[str, float],
    *,
    max_depth: int = 16,
    visited_cap: int = 512,
) -> tuple[float, int]:
    """Bounded BFS from *uncovered* nodes accumulating weighted sink ROI.

    Returns (raw_score, min_hop_distance).
    """
    raw_score = 0.0
    min_hop = max_depth + 1
    visited: set[str] = set()
    queue: deque[tuple[str, int]] = deque()

    for node in uncovered:
        if node not in visited and len(visited) < visited_cap:
            visited.add(node)
            w = _sanitize_weight(sink_weights.get(node, 1.0))
            # hop distance 0 from seed perspective
            raw_score += w / (1.0 + 0.0)
            min_hop = min(min_hop, 0)
            queue.append((node, 0))

    while queue and len(visited) < visited_cap:
        current, hop = queue.popleft()
        if hop >= max_depth:
            continue
        next_hop = hop + 1
        callees = call_graph.get(current, [])
        if not isinstance(callees, list):
            continue
        for callee in callees:
            if not isinstance(callee, str) or not callee:
                continue
            if callee in visited:
                continue
            if len(visited) >= visited_cap:
                break
            visited.add(callee)
            w = _sanitize_weight(sink_weights.get(callee, 1.0))
            raw_score += w / (1.0 + next_hop)
            min_hop = min(min_hop, next_hop)
            queue.append((callee, next_hop))

    # Adjust min_hop: if we found nodes at hop 0 from seeds, the depth
    # relative to caller is 1 (immediate callee). Otherwise use actual.
    if min_hop == 0:
        depth = 1
    elif min_hop <= max_depth:
        depth = min_hop + 1
    else:
        depth = max_depth + 1

    return raw_score, depth


def compute_coverage_frontier(
    call_graph: dict[str, list[str]],
    covered_fns: set[str] | list[str],
    *,
    sink_weights: dict[str, float] | None = None,
    top_k: int = 20,
) -> list[FrontierBlocker]:
    """Compute the coverage frontier blockers sorted by ROI descending."""
    # Guard against non-dict or empty graphs
    if not isinstance(call_graph, dict):
        return []

    # Normalize covered_fns to a set of strings
    if isinstance(covered_fns, (set, list)):
        covered_set = {fn for fn in covered_fns if isinstance(fn, str) and fn}
    else:
        return []

    if not call_graph or not covered_set:
        return []

    # Normalize sink_weights
    weights: dict[str, float] = {}
    if isinstance(sink_weights, dict):
        for k, v in sink_weights.items():
            if isinstance(k, str) and k:
                weights[k] = _sanitize_weight(v)

    blockers: list[FrontierBlocker] = []

    for caller in covered_set:
        if caller not in call_graph:
            continue

        callees = call_graph[caller]
        if not isinstance(callees, list):
            continue

        uncovered = sorted(
            {c for c in callees if isinstance(c, str) and c and c not in covered_set}
        )

        if not uncovered:
            continue

        raw_score, depth = _bounded_bfs_sink_roi(
            uncovered, call_graph, weights
        )

        sink_roi_score = round(min(100.0, max(0.0, raw_score)), 4)

        recommended_focus = (
            "high_value_sink_gate" if sink_roi_score >= 5.0 else "branch_frontier_unlock"
        )

        blockers.append(
            FrontierBlocker(
                caller=caller,
                uncovered_callees=tuple(uncovered),
                sink_roi_score=sink_roi_score,
                depth=depth,
                recommended_focus=recommended_focus,
            )
        )

    # Sort descending by (-sink_roi_score, -len(uncovered_callees), caller)
    blockers.sort(key=lambda b: (-b.sink_roi_score, -len(b.uncovered_callees), b.caller))

    return blockers[: max(0, top_k)]


def summarize_frontier(blockers: list[FrontierBlocker]) -> dict[str, object]:
    """Summarize a list of frontier blockers."""
    total_uncovered = sum(len(b.uncovered_callees) for b in blockers)
    max_roi = max((b.sink_roi_score for b in blockers), default=0.0)
    top_blocker = blockers[0].caller if blockers else None

    return {
        "blocker_count": len(blockers),
        "total_uncovered_callees": total_uncovered,
        "top_blocker": top_blocker,
        "max_roi_score": max_roi,
    }