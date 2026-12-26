"""Generalized Cross-Version Differential Replay Oracle.

Compares replay outcomes from two versions of a target to detect regressions
(new crashes), fixes (resolved crashes), behavioral divergences, and
performance regressions. Pure stdlib, fully offline, deterministic.
"""
from __future__ import annotations

import math
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any


@dataclass
class ReplayOutcome:
    """Result of replaying a single seed against one build version."""

    seed_id: str
    version_label: str = ""
    exit_code: int = 0
    crashed: bool = False
    crash_signature: str = ""
    stdout_hash: str = ""
    stderr_hash: str = ""
    duration_ms: float = 0.0
    cov_edges: int = 0


@dataclass
class DiffFinding:
    """A single cross-version difference between matching seeds."""

    seed_id: str
    kind: str
    severity: str
    v1_summary: str
    v2_summary: str
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "seed_id": self.seed_id,
            "kind": self.kind,
            "severity": self.severity,
            "v1_summary": self.v1_summary,
            "v2_summary": self.v2_summary,
            "detail": self.detail,
        }


@dataclass
class DiffSummary:
    """Aggregated result of comparing two sets of replay outcomes."""

    seeds_compared: int
    findings: list[DiffFinding] = field(default_factory=list)

    @property
    def new_crashes(self) -> int:
        return sum(1 for f in self.findings if f.kind == "new_crash")

    @property
    def fixed_crashes(self) -> int:
        return sum(1 for f in self.findings if f.kind == "fixed_crash")

    @property
    def divergences(self) -> int:
        return sum(
            1
            for f in self.findings
            if f.kind
            in {
                "crash_signature_changed",
                "exit_code_divergence",
                "output_divergence",
            }
        )

    @property
    def perf_regressions(self) -> int:
        return sum(1 for f in self.findings if f.kind == "perf_regression")

    def to_dict(self) -> dict[str, Any]:
        return {
            "seeds_compared": self.seeds_compared,
            "findings": [f.to_dict() for f in self.findings],
            "new_crashes": self.new_crashes,
            "fixed_crashes": self.fixed_crashes,
            "divergences": self.divergences,
            "perf_regressions": self.perf_regressions,
        }

    def to_markdown(self) -> str:
        lines = ["# Cross-Version Diff Summary", ""]
        lines.append(f"- Seeds compared: {self.seeds_compared}")
        lines.append(f"- New crashes: {self.new_crashes}")
        lines.append(f"- Fixed crashes: {self.fixed_crashes}")
        lines.append(f"- Divergences: {self.divergences}")
        lines.append(f"- Perf regressions: {self.perf_regressions}")
        if not self.findings:
            lines.append("")
            lines.append("No differences detected.")
            return "\n".join(lines)
        lines.append("")
        lines.append("| Seed | Kind | Severity | Detail |")
        lines.append("| --- | --- | --- | --- |")
        for f in self.findings:
            lines.append(
                f"| {f.seed_id} | {f.kind} | {f.severity} | {f.detail} |"
            )
        return "\n".join(lines)


def _coerce(raw: ReplayOutcome | dict[str, Any]) -> ReplayOutcome:
    if isinstance(raw, ReplayOutcome):
        return raw
    if isinstance(raw, dict):
        seed_id = raw.get("seed_id", "")
        kwargs = {
            k: v
            for k, v in raw.items()
            if k != "seed_id" and k in ReplayOutcome.__dataclass_fields__
        }
        return ReplayOutcome(seed_id=seed_id, **kwargs)
    raise TypeError(f"Unsupported replay outcome type: {type(raw)!r}")


def _safe_duration(value: Any) -> float:
    try:
        d = float(value)
    except (TypeError, ValueError):
        return 0.0
    if math.isnan(d) or math.isinf(d):
        return 0.0
    return d if d > 0.0 else 0.0


def _coerce_int(value: Any) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def _summary(o: ReplayOutcome) -> str:
    if o.crashed:
        return f"crashed ({o.crash_signature or 'unknown'})"
    return f"exit={o.exit_code}"


def diff_replay_outcomes(
    v1: list[ReplayOutcome | dict[str, Any]],
    v2: list[ReplayOutcome | dict[str, Any]],
    *,
    perf_regression_ratio: float = 2.0,
    min_duration_ms: float = 10.0,
) -> DiffSummary:
    """Compare two sets of replay outcomes by matching ``seed_id``."""
    try:
        ratio = float(perf_regression_ratio)
    except (TypeError, ValueError):
        ratio = 2.0
    if math.isnan(ratio) or math.isinf(ratio) or ratio <= 0.0:
        ratio = 2.0
    try:
        min_dur = float(min_duration_ms)
    except (TypeError, ValueError):
        min_dur = 10.0
    if math.isnan(min_dur) or math.isinf(min_dur):
        min_dur = 10.0

    def _index(
        items: Iterable[ReplayOutcome | dict[str, Any]]
    ) -> dict[str, ReplayOutcome]:
        out: dict[str, ReplayOutcome] = {}
        for raw in items:
            o = _coerce(raw)
            if o.seed_id not in out:
                out[o.seed_id] = o
        return out

    idx1 = _index(v1)
    idx2 = _index(v2)
    keys = sorted(set(idx1) & set(idx2))

    findings: list[DiffFinding] = []
    for seed_id in keys:
        a = idx1[seed_id]
        b = idx2[seed_id]
        v1_summary = _summary(a)
        v2_summary = _summary(b)

        if (not a.crashed) and b.crashed:
            findings.append(
                DiffFinding(
                    seed_id=seed_id,
                    kind="new_crash",
                    severity="critical",
                    v1_summary=v1_summary,
                    v2_summary=v2_summary,
                    detail=f"v1 exited cleanly ({v1_summary}); v2 crashed ({b.crash_signature or 'unknown'}).",
                )
            )
        elif a.crashed and (not b.crashed):
            findings.append(
                DiffFinding(
                    seed_id=seed_id,
                    kind="fixed_crash",
                    severity="info",
                    v1_summary=v1_summary,
                    v2_summary=v2_summary,
                    detail=f"v1 crashed ({a.crash_signature or 'unknown'}); v2 exited cleanly ({v2_summary}).",
                )
            )
        elif a.crashed and b.crashed and a.crash_signature and b.crash_signature:
            if a.crash_signature != b.crash_signature:
                findings.append(
                    DiffFinding(
                        seed_id=seed_id,
                        kind="crash_signature_changed",
                        severity="high",
                        v1_summary=v1_summary,
                        v2_summary=v2_summary,
                        detail=(
                            f"crash signature changed: '{a.crash_signature}' -> "
                            f"'{b.crash_signature}'."
                        ),
                    )
                )
        elif (not a.crashed) and (not b.crashed) and a.exit_code != b.exit_code:
            findings.append(
                DiffFinding(
                    seed_id=seed_id,
                    kind="exit_code_divergence",
                    severity="high",
                    v1_summary=v1_summary,
                    v2_summary=v2_summary,
                    detail=f"exit code changed: {a.exit_code} -> {b.exit_code}.",
                )
            )
        elif (
            (not a.crashed)
            and (not b.crashed)
            and a.stdout_hash
            and b.stdout_hash
            and a.stdout_hash != b.stdout_hash
        ):
            findings.append(
                DiffFinding(
                    seed_id=seed_id,
                    kind="output_divergence",
                    severity="medium",
                    v1_summary=v1_summary,
                    v2_summary=v2_summary,
                    detail="stdout diverged between versions.",
                )
            )

        a_dur = _safe_duration(a.duration_ms)
        b_dur = _safe_duration(b.duration_ms)
        if (
            b_dur >= min_dur
            and a_dur > 0.0
            and b_dur >= a_dur * ratio
        ):
            findings.append(
                DiffFinding(
                    seed_id=seed_id,
                    kind="perf_regression",
                    severity="low",
                    v1_summary=v1_summary,
                    v2_summary=v2_summary,
                    detail=(
                        f"duration {a_dur:.3f}ms -> {b_dur:.3f}ms "
                        f"(>= {ratio:.2f}x)."
                    ),
                )
            )

    return DiffSummary(seeds_compared=len(keys), findings=findings)