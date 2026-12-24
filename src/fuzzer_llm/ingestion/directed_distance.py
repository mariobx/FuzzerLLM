"""Pure-Python reverse-BFS call-graph distance scorer for directed fuzzing."""
from __future__ import annotations

from collections import deque

__all__ = ["compute_callgraph_distances", "rank_by_distance"]


def compute_callgraph_distances(
    call_edges: list[tuple[str, str]], target_ids: set[str]
) -> dict[str, int]:
    """Compute BFS distance from every node to the nearest target.

    Edges are ``(caller, callee)``. We build a reverse adjacency list
    (``callee -> [callers]``) and run multi-source BFS from every target,
    so the resulting distance of a node is the minimum number of call edges
    needed to reach some target in ``target_ids``.
    """
    reverse_adj: dict[str, list[str]] = {}
    all_nodes: set[str] = set()

    for caller, callee in call_edges:
        all_nodes.add(caller)
        all_nodes.add(callee)
        reverse_adj.setdefault(callee, []).append(caller)

    distances: dict[str, int] = {}
    queue: deque[str] = deque()

    for target in target_ids:
        if target not in distances:
            distances[target] = 0
            queue.append(target)

    while queue:
        node = queue.popleft()
        current_dist = distances[node]
        for caller in reverse_adj.get(node, ()):
            if caller not in distances:
                distances[caller] = current_dist + 1
                queue.append(caller)

    return distances


def rank_by_distance(
    distances: dict[str, int], *, top_n: int = 20
) -> list[tuple[str, int]]:
    """Return ``(node_id, distance)`` entries sorted by ``(dist, node_id)``."""
    return sorted(distances.items(), key=lambda item: (item[1], item[0]))[:top_n]
