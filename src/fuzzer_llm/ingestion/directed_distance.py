"""Pure-Python reverse-BFS call-graph distance scorer for directed fuzzing."""
from __future__ import annotations

from collections import deque

__all__ = [
    "compute_callgraph_distances",
    "compute_fishfuzz_target_scores",
    "compute_shared_precondition_scores",
    "rank_by_distance",
]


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

    for caller, callee in call_edges:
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


def compute_shared_precondition_scores(
    adjacency: dict[str, list[str]], target_ids: list[str] | set[str]
) -> dict[str, float]:
    """Score nodes by how many alarm targets they can upstream-reach.

    ``adjacency`` maps ``caller -> [callees]`` (the forward call graph).
    We build the reverse adjacency (``callee -> [callers]``) and, for each
    unique target ``t``, run a reverse BFS from ``t`` to compute
    ``dist_t[node]`` — the minimum number of hops from ``node`` to ``t``
    (with ``dist_t[t] == 0``).

    For every node ``n`` that can reach at least one target we compute::

        score(n) = sum(1.0 / (1.0 + dist_t[n]) for each reachable t)
                   * (1.0 + 0.5 * (reached_count - 1))

    so an upstream shared-precondition node reaching multiple alarm targets
    strictly outranks isolated single-target paths at a similar distance.

    Returns a mapping of ``{node: round(score, 6)}`` sorted by score
    descending, then node ascending.
    """
    # De-duplicate targets while preserving them as a set for lookups.
    unique_targets: set[str] = set(target_ids)

    # Build reverse adjacency: callee -> [callers].
    reverse_adj: dict[str, list[str]] = {}
    for caller, callees in adjacency.items():
        for callee in callees:
            reverse_adj.setdefault(callee, []).append(caller)

    # For each target, run reverse BFS to obtain dist_t for reachable nodes.
    per_target_distances: list[dict[str, int]] = []
    for target in unique_targets:
        dist_t: dict[str, int] = {target: 0}
        queue: deque[str] = deque([target])
        while queue:
            node = queue.popleft()
            current_dist = dist_t[node]
            for caller in reverse_adj.get(node, ()):
                if caller not in dist_t:
                    dist_t[caller] = current_dist + 1
                    queue.append(caller)
        per_target_distances.append(dist_t)

    # Accumulate the shared-precondition score for every reachable node.
    contributions: dict[str, float] = {}
    reached_count: dict[str, int] = {}
    for dist_t in per_target_distances:
        for node, dist in dist_t.items():
            contributions[node] = contributions.get(node, 0.0) + 1.0 / (
                1.0 + dist
            )
            reached_count[node] = reached_count.get(node, 0) + 1

    scores: dict[str, float] = {}
    for node, contribution in contributions.items():
        reached = reached_count[node]
        multiplier = 1.0 + 0.5 * (reached - 1)
        scores[node] = round(contribution * multiplier, 6)

    return dict(
        sorted(scores.items(), key=lambda item: (-item[1], item[0]))
    )


def compute_fishfuzz_target_scores(
    call_edges: list[tuple[str, str]],
    target_ids: set[str],
    *,
    alpha: float = 1.0,
) -> dict[str, float]:
    """FishFuzz harmonic/inverse-distance multi-target ranking.

    For each target ``tid`` in ``target_ids`` we perform a reverse BFS
    (starting from ``tid`` along ``callee -> callers`` edges) and record
    ``d(u, tid)`` — the minimum number of call edges from ``u`` to ``tid``.

    A node ``u`` that is reachable to one or more targets then receives the
    harmonic/inverse-distance score::

        score(u) = sum(1.0 / ((d + 1.0) ** alpha) for d in dists_to_targets)

    and the result is rounded to six decimals so that a node sitting close to
    *more* distinct targets earns a strictly higher score.  The returned
    dictionary preserves the deterministic ordering sorted by
    ``(-score, node_id)``.
    """
    # Build reverse adjacency: callee -> [callers].
    reverse_adj: dict[str, list[str]] = {}
    for caller, callee in call_edges:
        reverse_adj.setdefault(callee, []).append(caller)

    # Collect per-target reverse-BFS distances.
    per_target_distances: list[dict[str, int]] = []
    for target in target_ids:
        dist_t: dict[str, int] = {target: 0}
        queue: deque[str] = deque([target])
        while queue:
            node = queue.popleft()
            current_dist = dist_t[node]
            for caller in reverse_adj.get(node, ()):
                if caller not in dist_t:
                    dist_t[caller] = current_dist + 1
                    queue.append(caller)
        per_target_distances.append(dist_t)

    # Accumulate harmonic/inverse-distance contributions.
    contributions: dict[str, float] = {}
    for dist_t in per_target_distances:
        for node, dist in dist_t.items():
            contributions[node] = contributions.get(node, 0.0) + 1.0 / (
                (dist + 1.0) ** alpha
            )

    scores: dict[str, float] = {}
    for node, contribution in contributions.items():
        scores[node] = round(contribution, 6)

    return dict(sorted(scores.items(), key=lambda item: (-item[1], item[0])))