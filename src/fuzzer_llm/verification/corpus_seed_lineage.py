from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class SeedLineageNode:
    seed_id: str
    parent_id: str | None = None
    operator: str = "initial"
    new_edges: int = 0
    is_crash: bool = False
    size_bytes: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "seed_id": self.seed_id,
            "parent_id": self.parent_id,
            "operator": self.operator,
            "new_edges": self.new_edges,
            "is_crash": self.is_crash,
            "size_bytes": self.size_bytes,
        }


@dataclass(frozen=True)
class SeedLineageReport:
    total_seeds: int
    root_count: int
    crash_count: int
    max_depth: int
    most_productive_root: str | None
    root_edge_attribution: dict[str, int]
    operator_edge_attribution: dict[str, int]
    crash_chains: dict[str, list[str]]

    def to_dict(self) -> dict[str, Any]:
        return {
            "total_seeds": self.total_seeds,
            "root_count": self.root_count,
            "crash_count": self.crash_count,
            "max_depth": self.max_depth,
            "most_productive_root": self.most_productive_root,
            "root_edge_attribution": self.root_edge_attribution,
            "operator_edge_attribution": self.operator_edge_attribution,
            "crash_chains": self.crash_chains,
        }

    def to_mermaid(self, max_nodes: int = 40) -> str:
        if not self.crash_chains and not self.root_edge_attribution:
            return "flowchart TD\n    Empty[\"No lineage data\"]"

        def sanitize(s: str) -> str:
            return re.sub(r"[<>\r\n\"]", "_", s)

        lines = ["flowchart TD"]
        nodes_to_show = set()
        for chain in self.crash_chains.values():
            nodes_to_show.update(chain)

        if len(nodes_to_show) > max_nodes:
            nodes_to_show = set(list(nodes_to_show)[:max_nodes])

        for chain in self.crash_chains.values():
            if len(chain) > max_nodes:
                chain = chain[:max_nodes]
            for i in range(len(chain) - 1):
                u_id = sanitize(chain[i])
                v_id = sanitize(chain[i + 1])
                u_label = chain[i].replace('"', '\\"')
                v_label = chain[i + 1].replace('"', '\\"')
                lines.append(f'    {u_id}["{u_label}"] --> {v_id}["{v_label}"]')

        return "\n".join(lines)


def analyze_seed_lineage(nodes: Sequence[SeedLineageNode]) -> SeedLineageReport:
    if not nodes:
        return SeedLineageReport(
            0, 0, 0, 0, None, {}, {}, {}
        )

    node_map: dict[str, SeedLineageNode] = {n.seed_id: n for n in nodes}
    children_map: dict[str, list[str]] = {}
    for n in nodes:
        if n.parent_id and n.parent_id in node_map:
            children_map.setdefault(n.parent_id, []).append(n.seed_id)

    def get_lineage(seed_id: str) -> list[str]:
        path = []
        curr = seed_id
        visited = set()
        while curr and curr in node_map and curr not in visited:
            visited.add(curr)
            path.append(curr)
            curr = node_map[curr].parent_id
        return path[::-1]

    def get_depth(seed_id: str) -> int:
        depth = 0
        curr = seed_id
        visited = set()
        while curr and curr in node_map and curr not in visited:
            visited.add(curr)
            depth += 1
            curr = node_map[curr].parent_id
        return depth

    def get_subtree_edges(root_id: str) -> int:
        total = 0
        stack = [root_id]
        visited = set()
        while stack:
            curr = stack.pop()
            if curr in visited:
                continue
            visited.add(curr)
            total += node_map[curr].new_edges
            stack.extend(children_map.get(curr, []))
        return total

    op_edge_attr: dict[str, int] = {}
    crash_chains: dict[str, list[str]] = {}
    max_d = 0
    crash_cnt = 0
    roots = []
    root_edge_attr: dict[str, int] = {}

    for n in nodes:
        if n.new_edges > 0:
            op_edge_attr[n.operator] = op_edge_attr.get(n.operator, 0) + n.new_edges

        d = get_depth(n.seed_id)
        if d > max_d:
            max_d = d

        if n.is_crash:
            crash_cnt += 1
            chain = get_lineage(n.seed_id)
            if chain:
                crash_chains[n.seed_id] = chain

    for n in nodes:
        if n.parent_id is None or n.parent_id not in node_map:
            roots.append(n.seed_id)
            root_edge_attr[n.seed_id] = get_subtree_edges(n.seed_id)

    most_prod = None
    if root_edge_attr:
        most_prod = max(root_edge_attr.items(), key=lambda x: x[1])[0]

    return SeedLineageReport(
        total_seeds=len(nodes),
        root_count=len(roots),
        crash_count=crash_cnt,
        max_depth=max_d,
        most_productive_root=most_prod,
        root_edge_attribution=dict(sorted(root_edge_attr.items())),
        operator_edge_attribution=dict(sorted(op_edge_attr.items())),
        crash_chains=dict(sorted(crash_chains.items())),
    )


__all__ = ["SeedLineageNode", "SeedLineageReport", "analyze_seed_lineage"]
