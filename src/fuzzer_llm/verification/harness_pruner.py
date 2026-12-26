"""Multi-harness quality gate & Pareto auto-pruner for Wave F M526.

This module provides deterministic, pure-stdlib pruning logic that evaluates
a batch of harness reports and produces a :class:`PruneReport` indicating
which harnesses to keep and which to prune.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class PruneDecision:
    """Outcome for a single harness in the pruning batch."""

    harness_id: str
    score: int
    grade: str
    cov_edges: int
    kept: bool
    reason: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a plain dictionary."""
        return {
            "harness_id": self.harness_id,
            "score": self.score,
            "grade": self.grade,
            "cov_edges": self.cov_edges,
            "kept": self.kept,
            "reason": self.reason,
        }


@dataclass
class PruneReport:
    """Aggregated pruning results for a batch of harness reports."""

    total: int
    kept_count: int
    pruned_count: int
    min_score: int
    decisions: list[PruneDecision] = field(default_factory=list)

    @property
    def kept_ids(self) -> list[str]:
        """Return the list of harness IDs that were kept."""
        return [d.harness_id for d in self.decisions if d.kept]

    @property
    def pruned_ids(self) -> list[str]:
        """Return the list of harness IDs that were pruned."""
        return [d.harness_id for d in self.decisions if not d.kept]

    def to_dict(self) -> dict[str, Any]:
        """Serialize the full report to a plain dictionary."""
        return {
            "total": self.total,
            "kept_count": self.kept_count,
            "pruned_count": self.pruned_count,
            "min_score": self.min_score,
            "kept_ids": self.kept_ids,
            "pruned_ids": self.pruned_ids,
            "decisions": [d.to_dict() for d in self.decisions],
        }

    def to_markdown(self) -> str:
        """Render a human-readable Markdown summary of the pruning report."""
        lines: list[str] = []
        lines.append("# Prune Report")
        lines.append("")
        lines.append(f"- **Total harnesses**: {self.total}")
        lines.append(f"- **Kept**: {self.kept_count}")
        lines.append(f"- **Pruned**: {self.pruned_count}")
        lines.append(f"- **Min score threshold**: {self.min_score}")
        lines.append("")
        lines.append("## Decisions")
        lines.append("")
        lines.append("| Harness ID | Score | Grade | Cov Edges | Kept | Reason |")
        lines.append("|------------|-------|-------|-----------|------|--------|")
        for d in self.decisions:
            kept_str = "✅" if d.kept else "❌"
            lines.append(
                f"| {d.harness_id} | {d.score} | {d.grade} | "
                f"{d.cov_edges} | {kept_str} | {d.reason} |"
            )
        lines.append("")
        return "\n".join(lines)


def _extract_harness_id(r: Any, index: int) -> str:
    """Extract a deterministic harness identifier from a report object."""
    return (
        getattr(r, "target_id", "")
        or getattr(r, "harness_path", "")
        or f"h_{index}"
    )


def _extract_score(r: Any) -> int:
    """Extract the integer score from a report object."""
    return int(getattr(r, "total_score", getattr(r, "score", 0)))


def _extract_grade(r: Any) -> str:
    """Extract the grade string from a report object."""
    return str(getattr(r, "grade", "F"))


def prune_harness_batch(
    reports: Sequence[Any],
    coverage_map: dict[str, int] | None = None,
    *,
    min_score: int = 55,
    max_keep: int | None = None,
) -> PruneReport:
    """Evaluate a batch of harness reports and prune dominated/low-quality entries.

    Parameters
    ----------
    reports:
        Sequence of harness report objects (typically ``HarnessGradeReport``).
    coverage_map:
        Optional mapping from harness ID to the number of coverage edges
        exercised by that harness.
    min_score:
        Harnesses scoring below this threshold are pruned unconditionally.
    max_keep:
        If set, limits the number of kept harnesses.  When the number of
        survivors exceeds *max_keep*, the lowest-quality harnesses are pruned
        (sorted by ``(-cov_edges, -score, harness_id)`` ascending — keep
        the best *max_keep*).

    Returns
    -------
    PruneReport
        A report containing per-harness decisions and summary statistics.
    """
    # Phase 1: extract metadata and apply the min-score gate.
    entries: list[tuple[str, int, str, int]] = []  # (id, score, grade, cov_edges)
    decisions: list[PruneDecision] = []

    for i, r in enumerate(reports):
        harness_id = _extract_harness_id(r, i)
        score = _extract_score(r)
        grade = _extract_grade(r)
        cov_edges = (coverage_map or {}).get(harness_id, 0)

        if score < min_score:
            decisions.append(
                PruneDecision(
                    harness_id=harness_id,
                    score=score,
                    grade=grade,
                    cov_edges=cov_edges,
                    kept=False,
                    reason="below_min_score",
                )
            )
        else:
            entries.append((harness_id, score, grade, cov_edges))

    # Phase 2: prune zero-coverage duplicates when higher-coverage harnesses exist.
    if coverage_map is not None:
        max_cov = max((e[3] for e in entries), default=0)
        if max_cov > 0:
            # Separate entries with cov_edges == 0 from those with coverage.
            survivors: list[tuple[str, int, str, int]] = []
            for harness_id, score, grade, cov_edges in entries:
                if cov_edges == 0 and max_cov > 0:
                    # Strictly dominated: zero coverage while higher-coverage exists.
                    decisions.append(
                        PruneDecision(
                            harness_id=harness_id,
                            score=score,
                            grade=grade,
                            cov_edges=cov_edges,
                            kept=False,
                            reason="zero_coverage_dominated",
                        )
                    )
                else:
                    survivors.append((harness_id, score, grade, cov_edges))
            entries = survivors

    # Phase 3: apply max_keep limit by sorting and keeping the best harnesses.
    # Sort by (-cov_edges, -score, harness_id): higher coverage first, then
    # higher score, then lexicographic on ID for determinism.
    entries.sort(key=lambda e: (-e[3], -e[1], e[0]))

    if max_keep is not None and len(entries) > max_keep:
        for harness_id, score, grade, cov_edges in entries[max_keep:]:
            decisions.append(
                PruneDecision(
                    harness_id=harness_id,
                    score=score,
                    grade=grade,
                    cov_edges=cov_edges,
                    kept=False,
                    reason="max_keep_exceeded",
                )
            )
        entries = entries[:max_keep]

    # Phase 4: remaining entries are kept.
    for harness_id, score, grade, cov_edges in entries:
        decisions.append(
            PruneDecision(
                harness_id=harness_id,
                score=score,
                grade=grade,
                cov_edges=cov_edges,
                kept=True,
                reason="kept",
            )
        )

    # Stable sort final decisions by harness_id for deterministic output.
    decisions.sort(key=lambda d: d.harness_id)

    kept_count = sum(1 for d in decisions if d.kept)
    pruned_count = len(decisions) - kept_count

    return PruneReport(
        total=len(reports),
        kept_count=kept_count,
        pruned_count=pruned_count,
        min_score=min_score,
        decisions=decisions,
    )