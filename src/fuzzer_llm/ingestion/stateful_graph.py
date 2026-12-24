from __future__ import annotations

import re
from typing import Any

from pydantic import BaseModel, Field

__all__ = ["ApiSequence", "build_stateful_sequences", "render_sequence_hint"]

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
