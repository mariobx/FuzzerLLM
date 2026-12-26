"""Wave J M561: Multi-Language Coverage and Parser-Boundary Delta CI Gate Tracker.

Deterministic, offline-only coverage delta analysis. Compares a baseline
coverage snapshot set against a candidate snapshot set to produce a verdict
gate suitable for CI. Stdlib only.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class FileCoverageSnapshot:
    """Coverage snapshot for a single source file."""

    file_path: str
    lines_covered: int
    lines_total: int
    branches_covered: int = 0
    branches_total: int = 0
    boundary_tags: list[str] = field(default_factory=list)


@dataclass
class FileCoverageDelta:
    """Per-file coverage delta computed from baseline vs candidate."""

    file_path: str
    line_delta: int
    branch_delta: int
    pct_delta: float
    status: str
    boundary_tags: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "file_path": self.file_path,
            "line_delta": self.line_delta,
            "branch_delta": self.branch_delta,
            "pct_delta": round(self.pct_delta, 4),
            "status": self.status,
            "boundary_tags": list(self.boundary_tags),
        }


@dataclass
class CoverageDeltaReport:
    """Aggregate report comparing baseline vs candidate coverage."""

    verdict: str
    total_line_delta: int
    total_branch_delta: int
    overall_pct_before: float
    overall_pct_after: float
    regressed_files: list[FileCoverageDelta]
    improved_files: list[FileCoverageDelta]
    uncovered_boundary_files: list[str]
    files: list[FileCoverageDelta]

    def to_dict(self) -> dict[str, Any]:
        return {
            "verdict": self.verdict,
            "total_line_delta": self.total_line_delta,
            "total_branch_delta": self.total_branch_delta,
            "overall_pct_before": round(self.overall_pct_before, 4),
            "overall_pct_after": round(self.overall_pct_after, 4),
            "regressed_files": [f.to_dict() for f in self.regressed_files],
            "improved_files": [f.to_dict() for f in self.improved_files],
            "uncovered_boundary_files": list(self.uncovered_boundary_files),
            "files": [f.to_dict() for f in self.files],
        }

    def to_markdown(self) -> str:
        lines = ["| file_path | line_delta | branch_delta | pct_delta | status |",
                 "| --- | ---: | ---: | ---: | --- |"]
        for f in self.files:
            lines.append(
                f"| {f.file_path} | {f.line_delta} | {f.branch_delta} | "
                f"{f.pct_delta:.4f} | {f.status} |"
            )
        summary = [
            "",
            f"Overall coverage: {self.overall_pct_before:.4f}% -> {self.overall_pct_after:.4f}% "
            f"(delta {self.total_line_delta})",
            f"Verdict: **{self.verdict}**",
        ]
        if self.uncovered_boundary_files:
            summary.append(
                "Uncovered parser-boundary files: "
                + ", ".join(self.uncovered_boundary_files)
            )
        return "\n".join(lines + summary)


def _as_snapshot(item: FileCoverageSnapshot | dict[str, Any]) -> FileCoverageSnapshot:
    if isinstance(item, FileCoverageSnapshot):
        return item
    return FileCoverageSnapshot(
        file_path=str(item["file_path"]),
        lines_covered=int(item["lines_covered"]),
        lines_total=int(item["lines_total"]),
        branches_covered=int(item.get("branches_covered", 0)),
        branches_total=int(item.get("branches_total", 0)),
        boundary_tags=list(item.get("boundary_tags", [])),
    )


def _coverage_pct(covered: int, total: int) -> float:
    if total <= 0:
        return 0.0
    return (covered / total) * 100.0


def compute_coverage_delta(
    baseline: list[FileCoverageSnapshot | dict[str, Any]],
    candidate: list[FileCoverageSnapshot | dict[str, Any]],
    *,
    max_allowed_drop_pct: float = 2.0,
    warn_drop_pct: float = 0.5,
) -> CoverageDeltaReport:
    """Compare baseline vs candidate coverage and produce a gate report."""
    baseline_by_path = {
        _as_snapshot(s).file_path: _as_snapshot(s) for s in baseline
    }
    candidate_by_path = {
        _as_snapshot(s).file_path: _as_snapshot(s) for s in candidate
    }

    all_paths = sorted(set(baseline_by_path) | set(candidate_by_path))

    files: list[FileCoverageDelta] = []
    regressed_files: list[FileCoverageDelta] = []
    improved_files: list[FileCoverageDelta] = []
    uncovered_boundary_files: list[str] = []

    for path in all_paths:
        base = baseline_by_path.get(path)
        cand = candidate_by_path.get(path)
        if cand is None:
            files.append(
                FileCoverageDelta(
                    file_path=path,
                    line_delta=0,
                    branch_delta=0,
                    pct_delta=0.0,
                    status="removed",
                    boundary_tags=[],
                )
            )
            continue
        if base is None:
            files.append(
                FileCoverageDelta(
                    file_path=path,
                    line_delta=cand.lines_covered,
                    branch_delta=cand.branches_covered,
                    pct_delta=_coverage_pct(cand.lines_covered, cand.lines_total),
                    status="added",
                    boundary_tags=list(cand.boundary_tags),
                )
            )
            continue

        line_delta = cand.lines_covered - base.lines_covered
        branch_delta = cand.branches_covered - base.branches_covered
        before_pct = _coverage_pct(base.lines_covered, base.lines_total)
        after_pct = _coverage_pct(cand.lines_covered, cand.lines_total)
        pct_delta = after_pct - before_pct

        if line_delta > 0:
            status = "improved"
        elif line_delta < 0:
            status = "regressed"
        else:
            status = "unchanged"

        files.append(
            FileCoverageDelta(
                file_path=path,
                line_delta=line_delta,
                branch_delta=branch_delta,
                pct_delta=pct_delta,
                status=status,
                boundary_tags=list(cand.boundary_tags),
            )
        )

        if line_delta < 0:
            regressed_files.append(files[-1])
        elif line_delta > 0:
            improved_files.append(files[-1])

        if cand.boundary_tags and cand.lines_covered == 0 and base.lines_covered > 0 and path not in uncovered_boundary_files:
            uncovered_boundary_files.append(path)

    overall_lines_before = sum(b.lines_covered for b in baseline_by_path.values())
    overall_lines_total = sum(b.lines_total for b in baseline_by_path.values())
    overall_branches_before = sum(b.branches_covered for b in baseline_by_path.values())
    sum(b.branches_total for b in baseline_by_path.values())
    overall_lines_after = sum(c.lines_covered for c in candidate_by_path.values())
    overall_lines_total_after = sum(c.lines_total for c in candidate_by_path.values())
    overall_branches_after = sum(c.branches_total for c in candidate_by_path.values())

    overall_pct_before = _coverage_pct(overall_lines_before, overall_lines_total)
    overall_pct_after = _coverage_pct(overall_lines_after, overall_lines_total_after)
    overall_drop = overall_pct_before - overall_pct_after

    if overall_drop > max_allowed_drop_pct or uncovered_boundary_files:
        verdict = "regress"
    elif overall_drop > warn_drop_pct:
        verdict = "warn"
    else:
        verdict = "pass"

    return CoverageDeltaReport(
        verdict=verdict,
        total_line_delta=overall_lines_after - overall_lines_before,
        total_branch_delta=overall_branches_after - overall_branches_before,
        overall_pct_before=overall_pct_before,
        overall_pct_after=overall_pct_after,
        regressed_files=regressed_files,
        improved_files=improved_files,
        uncovered_boundary_files=uncovered_boundary_files,
        files=files,
    )