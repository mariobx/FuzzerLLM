from __future__ import annotations

import re
from typing import Any

from pydantic import BaseModel, Field

__all__ = [
    "ApiEdge",
    "ApiGraph",
    "ApiSequence",
    "build_stateful_sequences",
    "render_sequence_hint",
]

_INIT_RE = re.compile(r"(?:^|[._])(?:init|new|create|open|build|make|from)(?:$|[._])|__init__", re.IGNORECASE)
_CLEANUP_RE = re.compile(
    r"(?:^|[._])(?:free|close|destroy|delete|drop|cleanup|dispose|release|shutdown)(?:$|[._])|__del__",
    re.IGNORECASE,
)
_QUERY_RE = re.compile(
    r"(?:^|[._])(?:get|find|lookup|query|read|check|is|has|to|dump|print|serialize|encode|format|size|len|count)(?:$|[._])",
    re.IGNORECASE,
)


def _classify_phase(name: str) -> str:
    if _INIT_RE.search(name):
        return "init"
    if _CLEANUP_RE.search(name):
        return "cleanup"
    if _QUERY_RE.search(name):
        return "query"
    return "mutator"


class ApiSequence(BaseModel):
    container: str
    init_methods: list[str] = Field(default_factory=list)
    mutator_methods: list[str] = Field(default_factory=list)
    query_methods: list[str] = Field(default_factory=list)
    cleanup_methods: list[str] = Field(default_factory=list)


class ApiEdge(BaseModel):
    src: str
    dst: str
    weight: float = 1.0
    success_count: int = 0
    misuse_crash_count: int = 0


class ApiGraph:
    def __init__(self) -> None:
        self._edges: dict[tuple[str, str], ApiEdge] = {}

    def add_edge(self, src: str, dst: str, weight: float = 1.0) -> ApiEdge:
        key = (src, dst)
        edge = self._edges.get(key)
        if edge is None:
            edge = ApiEdge(src=src, dst=dst, weight=weight)
            self._edges[key] = edge
        return edge

    def get_edge(self, src: str, dst: str) -> ApiEdge | None:
        return self._edges.get((src, dst))

    @classmethod
    def from_sequences(cls, sequences: list[ApiSequence]) -> ApiGraph:
        graph = cls()
        phase_pairs = (
            ("init", "mutator"),
            ("init", "query"),
            ("mutator", "query"),
            ("mutator", "cleanup"),
            ("query", "cleanup"),
            ("init", "cleanup"),
        )

        for sequence in sequences:
            phases = {
                "init": sequence.init_methods,
                "mutator": sequence.mutator_methods,
                "query": sequence.query_methods,
                "cleanup": sequence.cleanup_methods,
            }
            for src_phase, dst_phase in phase_pairs:
                for src in phases[src_phase]:
                    for dst in phases[dst_phase]:
                        if src != dst:
                            graph.add_edge(src, dst)

            for src in sequence.mutator_methods:
                for dst in sequence.mutator_methods:
                    if src != dst:
                        graph.add_edge(src, dst)

        return graph

    def record_execution(
        self,
        call_order: list[str],
        *,
        crashed: bool,
        is_api_misuse: bool = False,
    ) -> None:
        for src, dst in zip(call_order, call_order[1:], strict=False):
            edge = self.add_edge(src, dst)
            if crashed and is_api_misuse:
                edge.misuse_crash_count += 1
                edge.weight = round(edge.weight * 0.25, 4)
            elif not crashed:
                edge.success_count += 1
                edge.weight = round(min(10.0, edge.weight + 0.5), 4)
            else:
                edge.success_count += 1
                edge.weight = round(min(10.0, edge.weight + 0.25), 4)

    def valid_next_calls(self, current: str, *, min_weight: float = 0.2) -> list[str]:
        edges = [
            edge
            for edge in self._edges.values()
            if edge.src == current and edge.weight >= min_weight
        ]
        edges.sort(key=lambda edge: (-edge.weight, edge.dst))
        return [edge.dst for edge in edges]

    def prune_misuse_edges(self, *, min_weight: float = 0.2) -> int:
        to_remove = [
            key for key, edge in self._edges.items() if edge.weight < min_weight
        ]
        for key in to_remove:
            del self._edges[key]
        return len(to_remove)

    def to_dict(self) -> dict[str, Any]:
        nodes = sorted(
            {name for edge in self._edges.values() for name in (edge.src, edge.dst)}
        )
        sorted_edges = sorted(
            self._edges.values(), key=lambda edge: (edge.src, edge.dst)
        )
        return {
            "nodes": nodes,
            "edges": [edge.model_dump() for edge in sorted_edges],
        }


def build_stateful_sequences(symbols: list[Any]) -> list[ApiSequence]:
    groups: dict[str, list[str]] = {}
    for sym in symbols:
        qualname = getattr(sym, "qualname", "")
        if not qualname or "." not in qualname:
            continue
        container = qualname.split(".")[0]
        if not container:
            continue
        groups.setdefault(container, []).append(qualname)

    sequences: list[ApiSequence] = []
    for container, method_names in groups.items():
        seq = ApiSequence(container=container)
        for method_name in set(method_names):
            phase = _classify_phase(method_name)
            if phase == "init":
                seq.init_methods.append(method_name)
            elif phase == "cleanup":
                seq.cleanup_methods.append(method_name)
            elif phase == "query":
                seq.query_methods.append(method_name)
            else:
                seq.mutator_methods.append(method_name)
        seq.init_methods = sorted(set(seq.init_methods))
        seq.mutator_methods = sorted(set(seq.mutator_methods))
        seq.query_methods = sorted(set(seq.query_methods))
        seq.cleanup_methods = sorted(set(seq.cleanup_methods))
        sequences.append(seq)

    sequences.sort(key=lambda s: s.container)
    return sequences


def render_sequence_hint(seq: ApiSequence) -> str:
    parts = [f"Sequence hint for container {seq.container!r}:"]
    steps = [
        ("init", seq.init_methods),
        ("mutate", seq.mutator_methods),
        ("query", seq.query_methods),
        ("cleanup", seq.cleanup_methods),
    ]
    ordered = [f"{label}({', '.join(methods)})" for label, methods in steps if methods]
    if ordered:
        parts.append("Call order: " + " -> ".join(ordered) + ".")
    else:
        parts.append("No classified methods found.")
    return " ".join(parts)