"""Coverage velocity, power-law saturation forecast & stopping-time estimator.

Inspired by STADS (Böhme et al., CCS / TSE) & FuzzBench statistical coverage
forecasting. Given a series of ``(elapsed_secs, total_execs, cov_edges)``
samples, computes exact coverage milestones, marginal edge discovery rates, a
log-log OLS power-law fit ``edges(t) ~= a * t**b`` and an actionable campaign
recommendation.

Pure standard library, fully static/offline, strongly typed.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Any, Literal

__all__ = [
    "CoverageSample",
    "CoverageVelocityReport",
    "analyze_coverage_velocity",
]


@dataclass(frozen=True)
class CoverageSample:
    """A single coverage observation taken at a point in time."""

    elapsed_secs: float
    total_execs: int
    cov_edges: int


@dataclass(frozen=True)
class CoverageVelocityReport:
    """Aggregated coverage-velocity analysis over a campaign."""

    sample_count: int
    duration_secs: float
    peak_edges: int
    total_execs: int
    overall_edges_per_million_execs: float
    recent_edges_per_million_execs: float
    power_law_exponent: float
    projected_edges_2x_time: int
    projected_edges_4x_time: int
    time_to_50pct_secs: float | None
    time_to_80pct_secs: float | None
    time_to_95pct_secs: float | None
    recommendation: Literal["CONTINUE", "BOOST_SEEDS", "PIVOT_TARGET", "STOP_SATURATED"]
    rationale: str

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable dictionary view of the report."""

        return {
            "sample_count": self.sample_count,
            "duration_secs": self.duration_secs,
            "peak_edges": self.peak_edges,
            "total_execs": self.total_execs,
            "overall_edges_per_million_execs": self.overall_edges_per_million_execs,
            "recent_edges_per_million_execs": self.recent_edges_per_million_execs,
            "power_law_exponent": self.power_law_exponent,
            "projected_edges_2x_time": self.projected_edges_2x_time,
            "projected_edges_4x_time": self.projected_edges_4x_time,
            "time_to_50pct_secs": self.time_to_50pct_secs,
            "time_to_80pct_secs": self.time_to_80pct_secs,
            "time_to_95pct_secs": self.time_to_95pct_secs,
            "recommendation": self.recommendation,
            "rationale": self.rationale,
        }

    def to_markdown(self) -> str:
        """Render the report as a compact Markdown summary."""

        lines = ["## Coverage Velocity Report", ""]
        lines.append(f"- Samples: {self.sample_count}")
        lines.append(f"- Duration: {self.duration_secs:.1f}s")
        lines.append(f"- Peak edges: {self.peak_edges}")
        lines.append(f"- Total execs: {self.total_execs}")
        lines.append(
            f"- Overall edges/M: {self.overall_edges_per_million_execs:.3f}"
        )
        lines.append(
            f"- Recent edges/M: {self.recent_edges_per_million_execs:.3f}"
        )
        lines.append(f"- Power-law exponent (b): {self.power_law_exponent:.4f}")
        lines.append(f"- Projected edges @2x: {self.projected_edges_2x_time}")
        lines.append(f"- Projected edges @4x: {self.projected_edges_4x_time}")
        lines.append(
            f"- Time to 50/80/95%: "
            f"{self.time_to_50pct_secs}, "
            f"{self.time_to_80pct_secs}, "
            f"{self.time_to_95pct_secs}"
        )
        lines.append(f"- Recommendation: **{self.recommendation}**")
        lines.append("")
        lines.append(self.rationale)
        return "\n".join(lines)


def _finite(value: float) -> float:
    """Return ``value`` when finite, otherwise ``0.0``."""

    return value if math.isfinite(value) else 0.0


def _ols_loglog(points: list[tuple[float, float]]) -> float:
    """Return the OLS slope ``b`` of ``log(edges)`` vs ``log(t)``.

    ``b < 0.1`` indicates heavy saturation, ``b > 0.35`` active discovery.
    """

    if len(points) < 2:
        return 0.0

    xs = [math.log(t) for t, _ in points]
    ys = [math.log(e) for _, e in points]

    n = len(xs)
    mean_x = sum(xs) / n
    mean_y = sum(ys) / n

    num = sum((x - mean_x) * (y - mean_y) for x, y in zip(xs, ys, strict=False))
    den = sum((x - mean_x) ** 2 for x in xs)

    if den == 0.0:
        return 0.0

    return num / den


def _interpolate_time(
    samples: list[CoverageSample], target: int
) -> float | None:
    """Linearly interpolate the elapsed time at which ``target`` edges appear."""

    if not samples:
        return None

    if samples[-1].cov_edges < target:
        return None

    for prev, curr in zip(samples, samples[1:], strict=False):
        if curr.cov_edges >= target:
            span = curr.cov_edges - prev.cov_edges
            if span == 0:
                return curr.elapsed_secs
            frac = (target - prev.cov_edges) / span
            return prev.elapsed_secs + frac * (curr.elapsed_secs - prev.elapsed_secs)

    return None


def analyze_coverage_velocity(
    samples: list[CoverageSample],
) -> CoverageVelocityReport:
    """Analyse coverage velocity and forecast campaign behaviour."""

    sample_count = len(samples)

    if sample_count == 0:
        return CoverageVelocityReport(
            sample_count=0,
            duration_secs=0.0,
            peak_edges=0,
            total_execs=0,
            overall_edges_per_million_execs=0.0,
            recent_edges_per_million_execs=0.0,
            power_law_exponent=0.0,
            projected_edges_2x_time=0,
            projected_edges_4x_time=0,
            time_to_50pct_secs=None,
            time_to_80pct_secs=None,
            time_to_95pct_secs=None,
            recommendation="STOP_SATURATED",
            rationale="No samples recorded; cannot assess coverage velocity.",
        )

    duration_secs = _finite(samples[-1].elapsed_secs - samples[0].elapsed_secs)
    peak_edges = max(s.cov_edges for s in samples)
    total_execs = samples[-1].total_execs

    overall_edges_per_million = (
        (peak_edges / total_execs) * 1_000_000 if total_execs > 0 else 0.0
    )

    window = max(1, sample_count // 4)
    recent = samples[-window:]
    recent_edges = recent[-1].cov_edges - recent[0].cov_edges
    recent_execs = recent[-1].total_execs - recent[0].total_execs
    recent_edges_per_million = (
        (recent_edges / recent_execs) * 1_000_000 if recent_execs > 0 else 0.0
    )

    points = [
        (s.elapsed_secs, s.cov_edges)
        for s in samples
        if s.elapsed_secs > 0 and s.cov_edges > 0
    ]
    b = _finite(_ols_loglog(points))
    power_law_exponent = b if b > 0.0 else 0.0

    projected_edges_2x_time = max(
        peak_edges,
        int(round(peak_edges * (2.0 ** max(0.0, min(b, 1.0))))),
    )
    projected_edges_4x_time = max(
        peak_edges,
        int(round(peak_edges * (4.0 ** max(0.0, min(b, 1.0))))),
    )

    time_to_50pct = _interpolate_time(samples, max(1, int(0.5 * peak_edges)))
    time_to_80pct = _interpolate_time(samples, max(1, int(0.8 * peak_edges)))
    time_to_95pct = _interpolate_time(samples, max(1, int(0.95 * peak_edges)))

    flat_recent = (
        sample_count >= 4
        and duration_secs >= 300.0
        and b < 0.08
        and recent_edges == 0
    )
    slowing = (
        peak_edges > 0
        and overall_edges_per_million > 0.0
        and recent_edges_per_million < 0.15 * overall_edges_per_million
    )
    rising = b >= 0.25 or (recent_edges_per_million > 0 and slowing is False)

    if flat_recent:
        recommendation: Literal[
            "CONTINUE", "BOOST_SEEDS", "PIVOT_TARGET", "STOP_SATURATED"
        ] = "STOP_SATURATED"
        rationale = (
            "Recent window discovered zero new edges over "
            f"{duration_secs:.0f}s with a flat power-law exponent "
            f"(b={power_law_exponent:.3f}); campaign is saturated."
        )
    elif slowing:
        recommendation = "BOOST_SEEDS"
        rationale = (
            "Edge discovery has slowed sharply "
            f"(recent {recent_edges_per_million:.3f} vs "
            f"overall {overall_edges_per_million:.3f} edges/M); inject new "
            "seeds to reinvigorate coverage."
        )
    elif rising:
        recommendation = "CONTINUE"
        rationale = (
            "Coverage is still rising "
            f"(b={power_law_exponent:.3f}); continue the campaign and expect "
            f"~{projected_edges_2x_time} edges by 2x runtime."
        )
    else:
        recommendation = "PIVOT_TARGET"
        rationale = (
            "Discovery is plateauing without clear saturation "
            f"(b={power_law_exponent:.3f}); pivot to a new target to "
            "unlock further coverage."
        )

    return CoverageVelocityReport(
        sample_count=sample_count,
        duration_secs=duration_secs,
        peak_edges=peak_edges,
        total_execs=total_execs,
        overall_edges_per_million_execs=_finite(overall_edges_per_million),
        recent_edges_per_million_execs=_finite(recent_edges_per_million),
        power_law_exponent=_finite(power_law_exponent),
        projected_edges_2x_time=projected_edges_2x_time,
        projected_edges_4x_time=projected_edges_4x_time,
        time_to_50pct_secs=time_to_50pct,
        time_to_80pct_secs=time_to_80pct,
        time_to_95pct_secs=time_to_95pct,
        recommendation=recommendation,
        rationale=rationale,
    )
