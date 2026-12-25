"""Multi-engine ensemble coverage merger and lane attribution.

Merges line/edge coverage maps across multiple fuzzing lanes and computes
exact per-lane unique contribution, union coverage, redundancy ratio, and
pruning recommendations. Pure standard library, fully static/offline.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal

__all__ = [
    "LaneCoverageInput",
    "LaneAttribution",
    "EnsembleCoverageReport",
    "parse_lcov_to_units",
    "merge_ensemble_coverage",
]


@dataclass
class LaneCoverageInput:
    """Coverage contribution of a single fuzzing lane."""

    lane_id: str
    engine: str
    sanitizer: str
    covered_units: set[str] = field(default_factory=set)
    total_units: int = 0


@dataclass
class LaneAttribution:
    """Attribution summary for a single lane."""

    lane_id: str
    engine: str
    sanitizer: str
    covered_count: int
    unique_only_count: int
    shared_count: int
    redundancy_pct: float
    verdict: Literal["ESSENTIAL", "VALUABLE", "REDUNDANT"]

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation of this attribution."""

        return {
            "lane_id": self.lane_id,
            "engine": self.engine,
            "sanitizer": self.sanitizer,
            "covered_count": self.covered_count,
            "unique_only_count": self.unique_only_count,
            "shared_count": self.shared_count,
            "redundancy_pct": self.redundancy_pct,
            "verdict": self.verdict,
        }


@dataclass
class EnsembleCoverageReport:
    """Aggregate coverage report across all fuzzing lanes."""

    lane_count: int
    union_covered_count: int
    total_executable_units: int
    union_coverage_pct: float
    overlap_matrix: dict[str, dict[str, int]]
    attributions: list[LaneAttribution]
    redundant_lanes: list[str]

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation of this report."""

        return {
            "lane_count": self.lane_count,
            "union_covered_count": self.union_covered_count,
            "total_executable_units": self.total_executable_units,
            "union_coverage_pct": self.union_coverage_pct,
            "overlap_matrix": self.overlap_matrix,
            "attributions": [attr.to_dict() for attr in self.attributions],
            "redundant_lanes": self.redundant_lanes,
        }

    def to_markdown(self) -> str:
        """Render this report as a Markdown table."""

        lines: list[str] = [
            "# Ensemble Coverage Report",
            "",
            f"- Lanes: {self.lane_count}",
            f"- Union covered: {self.union_covered_count}",
            f"- Total executable units: {self.total_executable_units}",
            f"- Union coverage: {self.union_coverage_pct:.2f}%",
            "",
            "| Lane | Engine | Sanitizer | Covered | Unique | Shared | Redundancy | Verdict |",
            "| --- | --- | --- | ---: | ---: | ---: | ---: | --- |",
        ]
        for attr in self.attributions:
            lines.append(
                f"| {attr.lane_id} | {attr.engine} | {attr.sanitizer} "
                f"| {attr.covered_count} | {attr.unique_only_count} "
                f"| {attr.shared_count} | {attr.redundancy_pct:.2f}% | {attr.verdict} |",
            )
        if self.redundant_lanes:
            lines += ["", "## Redundant lanes", ""]
            lines += [f"- {lane}" for lane in self.redundant_lanes]
        return "\n".join(lines)


def parse_lcov_to_units(lcov_text: str) -> tuple[set[str], int]:
    """Parse LCOV text into covered units and total executable line count.

    Each executable line ``DA:<line>,<hits>`` becomes a unit ``<file>:<line>``.
    Only lines with at least one hit are recorded as covered.
    """

    file: str | None = None
    covered: set[str] = set()
    total: int = 0

    for raw_line in lcov_text.splitlines():
        line = raw_line.strip()
        if line.startswith("SF:"):
            file = line[3:].strip()
        elif line.startswith("DA:") and file is not None:
            payload = line[3:].strip()
            parts = payload.split(",")
            if len(parts) < 2:
                continue
            try:
                lineno = int(parts[0])
                hits = int(parts[1])
            except ValueError:
                continue
            total += 1
            if hits > 0:
                covered.add(f"{file}:{lineno}")
        elif line == "end_of_record":
            file = None

    return covered, total


def _verdict_for(
    unique_only_count: int,
    union_covered_count: int,
    lane_count: int,
) -> Literal["ESSENTIAL", "VALUABLE", "REDUNDANT"]:
    """Compute the verdict for a single lane."""

    if unique_only_count == 0:
        if lane_count == 1:
            return "ESSENTIAL"
        return "REDUNDANT"

    if unique_only_count >= 5 or unique_only_count / max(1, union_covered_count) >= 0.05:
        return "ESSENTIAL"
    return "VALUABLE"


def merge_ensemble_coverage(
    lanes: list[LaneCoverageInput],
    *,
    total_executable_units: int | None = None,
) -> EnsembleCoverageReport:
    """Merge coverage across all lanes and attribute per-lane contribution."""

    lane_count = len(lanes)
    if lane_count == 0:
        return EnsembleCoverageReport(
            lane_count=0,
            union_covered_count=0,
            total_executable_units=total_executable_units or 0,
            union_coverage_pct=0.0,
            overlap_matrix={},
            attributions=[],
            redundant_lanes=[],
        )

    coverage_by_lane: dict[str, set[str]] = {lane.lane_id: set(lane.covered_units) for lane in lanes}
    union: set[str] = set()
    for units in coverage_by_lane.values():
        union.update(units)

    union_covered_count = len(union)

    overlap_matrix: dict[str, dict[str, int]] = {}
    for lane_id_a in coverage_by_lane:
        overlap_matrix[lane_id_a] = {}
        for lane_id_b in coverage_by_lane:
            overlap_matrix[lane_id_a][lane_id_b] = len(
                coverage_by_lane[lane_id_a] & coverage_by_lane[lane_id_b],
            )

    unit_lane_counts: dict[str, int] = {}
    for units in coverage_by_lane.values():
        for unit in units:
            unit_lane_counts[unit] = unit_lane_counts.get(unit, 0) + 1

    attributions: list[LaneAttribution] = []
    redundant_lanes: list[str] = []
    for lane in lanes:
        covered = coverage_by_lane[lane.lane_id]
        unique_only = sum(1 for unit in covered if unit_lane_counts[unit] == 1)
        shared = len(covered) - unique_only
        redundancy_pct = (shared / len(covered) * 100.0) if covered else 100.0
        verdict = _verdict_for(unique_only, union_covered_count, lane_count)
        if verdict == "REDUNDANT":
            redundant_lanes.append(lane.lane_id)
        attributions.append(
            LaneAttribution(
                lane_id=lane.lane_id,
                engine=lane.engine,
                sanitizer=lane.sanitizer,
                covered_count=len(covered),
                unique_only_count=unique_only,
                shared_count=shared,
                redundancy_pct=redundancy_pct,
                verdict=verdict,
            ),
        )

    attributions.sort(key=lambda a: (-a.unique_only_count, -a.covered_count, a.lane_id))

    if total_executable_units is None:
        total_executable_units = max(union_covered_count, 0)
    union_coverage_pct = (union_covered_count / total_executable_units * 100.0) if total_executable_units else 0.0

    return EnsembleCoverageReport(
        lane_count=lane_count,
        union_covered_count=union_covered_count,
        total_executable_units=total_executable_units,
        union_coverage_pct=union_coverage_pct,
        overlap_matrix=overlap_matrix,
        attributions=attributions,
        redundant_lanes=redundant_lanes,
    )
