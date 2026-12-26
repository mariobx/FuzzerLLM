"""Wave K M567: Beacon S&P '22 Directed Fuzzing Backward-Reachability Path Pruner.

Pure stdlib, O(V+E) reverse BFS pruning. Deterministic, 100% offline.
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field


@dataclass
class PruningReport:
    """Result of a beacon-driven backward-reachability pruning pass."""

    target_sinks: list[str]
    reachable_nodes: list[str]
    pruned_nodes: list[str]
    allowlist: list[str]
    total_nodes: int
    reduction_ratio: float
    missing_sinks: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        """Serialize the report to a plain dict."""
        return {
            "target_sinks": list(self.target_sinks),
            "reachable_nodes": list(self.reachable_nodes),
            "pruned_nodes": list(self.pruned_nodes),
            "allowlist": list(self.allowlist),
            "total_nodes": self.total_nodes,
            "reduction_ratio": self.reduction_ratio,
            "missing_sinks": list(self.missing_sinks),
        }

    def to_markdown(self) -> str:
        """Render the report as a Markdown summary table."""
        lines = ["# Beacon Pruning Report", ""]
        lines.append("| Metric | Value |")
        lines.append("| --- | --- |")
        lines.append(f"| Total nodes | {self.total_nodes} |")
        lines.append(f"| Reachable nodes | {len(self.reachable_nodes)} |")
        lines.append(f"| Pruned nodes | {len(self.pruned_nodes)} |")
        lines.append(f"| Reduction ratio | {self.reduction_ratio:.4f} |")
        lines.append(f"| Missing sinks | {len(self.missing_sinks)} |")
        lines.append(f"| Target sinks | {len(self.target_sinks)} |")
        lines.append("")
        lines.append("## Reachable nodes")
        if self.reachable_nodes:
            lines.extend(f"- {n}" for n in self.reachable_nodes)
        else:
            lines.append("- _(none)_")
        lines.append("")
        lines.append("## Pruned nodes")
        if self.pruned_nodes:
            lines.extend(f"- {n}" for n in self.pruned_nodes)
        else:
            lines.append("- _(none)_")
        return "\n".join(lines)


def _coerce_edges(
    call_graph: dict[str, list[str]] | list[tuple[str, str]],
) -> tuple[dict[str, set[str]], set[str]]:
    """Normalize the call graph into (caller -> callees, node universe)."""
    adj: dict[str, set[str]] = {}
    nodes: set[str] = set()

    if isinstance(call_graph, dict):
        for caller, callees in call_graph.items():
            caller = str(caller)
            nodes.add(caller)
            bucket = adj.setdefault(caller, set())
            for callee in callees or []:
                callee = str(callee)
                nodes.add(callee)
                bucket.add(callee)
    else:
        for edge in call_graph or []:
            if not isinstance(edge, (tuple, list)) or len(edge) != 2:
                continue
            caller = str(edge[0])
            callee = str(edge[1])
            nodes.add(caller)
            nodes.add(callee)
            adj.setdefault(caller, set()).add(callee)

    return adj, nodes


def compute_beacon_pruning(
    call_graph: dict[str, list[str]] | list[tuple[str, str]],
    target_sinks: list[str],
    *,
    all_nodes: list[str] | None = None,
    entry_points: list[str] | None = None,
) -> PruningReport:
    """Run beacon-driven backward-reachability path pruning.

    Builds the reverse adjacency map ``callee -> set(callers)`` and performs an
    O(V+E) reverse BFS from the present ``target_sinks``. If ``entry_points`` is
    supplied, a forward BFS from the entries is intersected with the
    backward-reachable set so that only nodes lying on a path
    ``entry_points -> target_sinks`` survive. Everything else is provably
    unreachable and recorded in ``pruned_nodes``.
    """
    adj, nodes = _coerce_edges(call_graph)

    if all_nodes is not None:
        nodes |= {str(n) for n in all_nodes}

    sink_set = {str(s) for s in target_sinks}
    missing_sinks = sorted(s for s in sink_set if s not in nodes)
    present_sinks = [s for s in sorted(sink_set) if s in nodes]

    # Reverse adjacency: callee -> set(callers).
    reverse: dict[str, set[str]] = {}
    for caller, callees in adj.items():
        for callee in callees:
            reverse.setdefault(callee, set()).add(caller)

    # O(V+E) reverse BFS from the present sinks (cycle-safe via visited set).
    reachable: set[str] = set()
    queue: deque[str] = deque(present_sinks)
    while queue:
        node = queue.popleft()
        if node in reachable:
            continue
        reachable.add(node)
        for caller in reverse.get(node, ()):  # type: ignore[arg-type]
            if caller not in reachable:
                queue.append(caller)

    # Optional forward BFS from entry points, intersect to keep only nodes on
    # a path entry -> sink.
    if entry_points:
        entries = {str(e) for e in entry_points if str(e) in nodes}
        forward: set[str] = set()
        fqueue: deque[str] = deque(entries)
        while fqueue:
            node = fqueue.popleft()
            if node in forward:
                continue
            forward.add(node)
            for callee in adj.get(node, ()):  # type: ignore[arg-type]
                if callee not in forward:
                    fqueue.append(callee)
        reachable &= forward

    reachable_nodes = sorted(reachable)
    pruned_nodes = sorted(nodes - reachable)
    allowlist = reachable_nodes
    total_nodes = len(nodes)
    reduction_ratio = (len(pruned_nodes) / total_nodes) if total_nodes > 0 else 0.0

    return PruningReport(
        target_sinks=list(sink_set),
        reachable_nodes=reachable_nodes,
        pruned_nodes=pruned_nodes,
        allowlist=allowlist,
        total_nodes=total_nodes,
        reduction_ratio=reduction_ratio,
        missing_sinks=missing_sinks,
    )