"""Exact greedy set-cover corpus minimizer (AFL ``afl-cmin`` / ClusterFuzz).

Pure-stdlib, deterministic, 100% edge/line coverage retention.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

__all__ = [
    "SeedCoverageProfile",
    "SetCoverMinimizationReport",
    "minimize_corpus_set_cover",
    "parse_lcov_hit_lines",
    "minimize_lcov_seed_profiles",
]

_LCOV_LINE_RE = re.compile(r"^DA:(\d+),(\d+)$")


@dataclass(frozen=True)
class SeedCoverageProfile:
    """Coverage profile for a single fuzzing seed."""

    seed_id: str
    size_bytes: int
    covered_edges: frozenset[str]
    exec_time_us: float = 100.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "seed_id": self.seed_id,
            "size_bytes": self.size_bytes,
            "covered_edges": sorted(self.covered_edges),
            "exec_time_us": self.exec_time_us,
        }


@dataclass(frozen=True)
class SetCoverMinimizationReport:
    """Result of a set-cover corpus minimization run."""

    input_seeds: int
    kept_seeds: int
    pruned_seeds: int
    total_edges: int
    retained_edges: int
    coverage_retention_pct: float
    input_bytes: int
    kept_bytes: int
    byte_reduction_pct: float
    kept_seed_ids: list[str]
    pruned_seed_ids: list[str]
    edge_owners: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "input_seeds": self.input_seeds,
            "kept_seeds": self.kept_seeds,
            "pruned_seeds": self.pruned_seeds,
            "total_edges": self.total_edges,
            "retained_edges": self.retained_edges,
            "coverage_retention_pct": self.coverage_retention_pct,
            "input_bytes": self.input_bytes,
            "kept_bytes": self.kept_bytes,
            "byte_reduction_pct": self.byte_reduction_pct,
            "kept_seed_ids": list(self.kept_seed_ids),
            "pruned_seed_ids": list(self.pruned_seed_ids),
            "edge_owners": dict(self.edge_owners),
        }

    def to_markdown(self) -> str:
        lines = [
            "# Set-Cover Corpus Minimization Report",
            "",
            f"- Input seeds: {self.input_seeds}",
            f"- Kept seeds: {self.kept_seeds}",
            f"- Pruned seeds: {self.pruned_seeds}",
            f"- Total edges: {self.total_edges}",
            f"- Retained edges: {self.retained_edges}",
            f"- Coverage retention: {self.coverage_retention_pct:.2f}%",
            f"- Input bytes: {self.input_bytes}",
            f"- Kept bytes: {self.kept_bytes}",
            f"- Byte reduction: {self.byte_reduction_pct:.2f}%",
            "",
            "## Keed Seeds",
            "",
        ]
        for sid in self.kept_seed_ids:
            lines.append(f"- {sid}")
        lines.append("")
        lines.append("## Pruned Seeds")
        lines.append("")
        for sid in self.pruned_seed_ids:
            lines.append(f"- {sid}")
        lines.append("")
        lines.append("## Edge Owners")
        lines.append("")
        for edge in sorted(self.edge_owners):
            lines.append(f"- {edge} -> {self.edge_owners[edge]}")
        lines.append("")
        return "\n".join(lines)


def minimize_corpus_set_cover(
    profiles: Sequence[SeedCoverageProfile],
    *,
    prefer_speed: bool = False,
) -> SetCoverMinimizationReport:
    """Minimize a corpus via exact greedy set-cover.

    Phase 1: keep seeds that are the sole owner of any edge.
    Phase 2: greedy weighted set-cover on remaining uncovered edges.
    """
    total_edges = len(set().union(*(p.covered_edges for p in profiles)) if profiles else set())
    input_bytes = sum(p.size_bytes for p in profiles)

    if total_edges == 0:
        return SetCoverMinimizationReport(
            input_seeds=len(profiles),
            kept_seeds=0,
            pruned_seeds=len(profiles),
            total_edges=0,
            retained_edges=0,
            coverage_retention_pct=100.0,
            input_bytes=input_bytes,
            kept_bytes=0,
            byte_reduction_pct=100.0,
            kept_seed_ids=[],
            pruned_seed_ids=[p.seed_id for p in profiles],
            edge_owners={},
        )

    universe: set[str] = set()
    for p in profiles:
        universe |= p.covered_edges

    # Edge -> list of seed_ids that cover it
    edge_to_seeds: dict[str, list[str]] = {}
    for p in profiles:
        for e in p.covered_edges:
            edge_to_seeds.setdefault(e, []).append(p.seed_id)

    kept: list[SeedCoverageProfile] = []
    kept_ids: set[str] = set()
    edge_owners: dict[str, str] = {}
    covered: set[str] = set()

    # Phase 1: essential seeds (sole owner of at least one edge)
    for p in profiles:
        for e in p.covered_edges:
            if len(edge_to_seeds[e]) == 1 and p.seed_id not in kept_ids:
                kept.append(p)
                kept_ids.add(p.seed_id)
                for e2 in p.covered_edges:
                    if e2 not in covered:
                        covered.add(e2)
                        edge_owners[e2] = p.seed_id
                break

    uncovered = universe - covered

    # Phase 2: greedy weighted set-cover
    remaining = [p for p in profiles if p.seed_id not in kept_ids]
    while uncovered:
        best: SeedCoverageProfile | None = None
        best_key: tuple[float, int, int, float, str] | None = None
        for p in remaining:
            gain = len(p.covered_edges & uncovered)
            if gain == 0:
                continue
            cost = max(1.0, p.exec_time_us) if prefer_speed else max(1.0, float(p.size_bytes))
            ratio = gain / cost
            key = (ratio, gain, -p.size_bytes, -p.exec_time_us, p.seed_id)
            if best_key is None or key > best_key:
                best = p
                best_key = key
        if best is None:
            break
        kept.append(best)
        kept_ids.add(best.seed_id)
        remaining = [p for p in remaining if p.seed_id != best.seed_id]
        for e in best.covered_edges & uncovered:
            uncovered.discard(e)
            covered.add(e)
            edge_owners[e] = best.seed_id

    kept_bytes = sum(p.size_bytes for p in kept)
    pruned_ids = [p.seed_id for p in profiles if p.seed_id not in kept_ids]
    retained = len(covered)
    retention = (retained / total_edges * 100.0) if total_edges else 100.0
    byte_red = ((input_bytes - kept_bytes) / input_bytes * 100.0) if input_bytes else 100.0

    return SetCoverMinimizationReport(
        input_seeds=len(profiles),
        kept_seeds=len(kept),
        pruned_seeds=len(pruned_ids),
        total_edges=total_edges,
        retained_edges=retained,
        coverage_retention_pct=retention,
        input_bytes=input_bytes,
        kept_bytes=kept_bytes,
        byte_reduction_pct=byte_red,
        kept_seed_ids=[p.seed_id for p in kept],
        pruned_seed_ids=pruned_ids,
        edge_owners=edge_owners,
    )


def parse_lcov_hit_lines(lcov_text: str) -> frozenset[str]:
    """Extract ``"<file>:<line>"`` for every ``DA:<line>,<hits>`` with hits > 0."""
    hits: set[str] = set()
    current_file = ""
    for line in lcov_text.splitlines():
        line = line.strip()
        if line.startswith("SF:"):
            current_file = line[3:]
        elif line.startswith("DA:"):
            m = _LCOV_LINE_RE.match(line)
            if m and int(m.group(2)) > 0:
                hits.add(f"{current_file}:{m.group(1)}")
        elif line == "end_of_record":
            current_file = ""
    return frozenset(hits)


def minimize_lcov_seed_profiles(
    seed_lcov_map: dict[str, tuple[int, str]],
) -> SetCoverMinimizationReport:
    """Convenience wrapper: map ``seed_id -> (size_bytes, lcov_text)`` and minimize."""
    profiles = [
        SeedCoverageProfile(
            seed_id=sid,
            size_bytes=size,
            covered_edges=parse_lcov_hit_lines(lcov),
        )
        for sid, (size, lcov) in seed_lcov_map.items()
    ]
    return minimize_corpus_set_cover(profiles)
