"""Campaign benchmark leaderboard with Mann-Whitney U and A12 effect sizes.

Builds a compact, FuzzBench-style leaderboard from multi-trial coverage curves.
Each engine is scored by median final coverage and trapezoidal AUC, then
compared against a baseline engine using the Mann-Whitney U test plus the
Vargha-Delaney A12 effect size. Only the Python standard library and the
``fuzzer_llm.benchmarks.stat_sig`` module are used.
"""

from __future__ import annotations

import math
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from fuzzer_llm.benchmarks.stat_sig import mann_whitney_u, vargha_delaney_a12


@dataclass(frozen=True)
class TrialCurve:
    """A single engine's coverage curve for one trial.

    ``points`` holds ``(time_secs, cov_edges)`` pairs sampled along the run.
    """

    engine: str
    trial_id: str
    points: tuple[tuple[float, float], ...]


@dataclass(frozen=True)
class EngineRanking:
    """Aggregated ranking row for a single engine."""

    rank: int
    engine: str
    trials: int
    median_final_cov: float
    mean_auc: float
    a12_vs_baseline: float
    p_value_vs_baseline: float
    significant_win: bool

    def to_dict(self) -> dict[str, Any]:
        """Return the ranking as a plain dictionary."""
        return {
            "rank": self.rank,
            "engine": self.engine,
            "trials": self.trials,
            "median_final_cov": self.median_final_cov,
            "mean_auc": self.mean_auc,
            "a12_vs_baseline": self.a12_vs_baseline,
            "p_value_vs_baseline": self.p_value_vs_baseline,
            "significant_win": self.significant_win,
        }


def compute_trapezoidal_auc(points: Sequence[tuple[float, float]]) -> float:
    """Compute the trapezoidal AUC over ``(time, coverage)`` ``points``.

    Non-finite points are dropped, then the remaining points are sorted by
    ascending time and integrated with the standard trapezoidal rule. Fewer
    than two points yield ``0.0``.
    """
    finite = [p for p in points if len(p) == 2 and math.isfinite(p[0]) and math.isfinite(p[1])]
    if len(finite) < 2:
        return 0.0
    ordered = sorted(finite, key=lambda p: p[0])
    area = 0.0
    for idx in range(len(ordered) - 1):
        t0, y0 = ordered[idx]
        t1, y1 = ordered[idx + 1]
        area += 0.5 * (y0 + y1) * (t1 - t0)
    return area


def _median(values: Sequence[float]) -> float:
    """Return the median of ``values``, or ``0.0`` when empty."""
    ordered = sorted(values)
    n = len(ordered)
    if n == 0:
        return 0.0
    mid = n // 2
    if n % 2 == 1:
        return ordered[mid]
    return 0.5 * (ordered[mid - 1] + ordered[mid])


def rank_benchmark_trials(
    trials: Sequence[TrialCurve],
    *,
    baseline_engine: str | None = None,
    alpha: float = 0.05,
) -> list[EngineRanking]:
    """Rank engines by final coverage and AUC, comparing each to a baseline.

    Baseline selection prefers ``baseline_engine`` when given, otherwise the
    alphabetically first engine present. Each engine is compared against the
    baseline with a Mann-Whitney U test and Vargha-Delaney A12 effect size; a
    engine is a ``significant_win`` when significant and ``a12 > 0.5``.
    """
    by_engine: dict[str, list[TrialCurve]] = {}
    for trial in trials:
        by_engine.setdefault(trial.engine, []).append(trial)

    if not by_engine:
        return []

    engines = sorted(by_engine)
    if baseline_engine is None or baseline_engine not in by_engine:
        baseline_engine = engines[0]

    per_engine: list[dict[str, Any]] = []
    for engine in engines:
        engine_trials = by_engine[engine]
        final_covs = []
        aucs = []
        for trial in engine_trials:
            finite = [y for _, y in trial.points if math.isfinite(y)]
            if finite:
                final_covs.append(finite[-1])
            aucs.append(compute_trapezoidal_auc(trial.points))
        per_engine.append(
            {
                "engine": engine,
                "trials": len(engine_trials),
                "median_final_cov": _median(final_covs),
                "mean_auc": (sum(aucs) / len(aucs)) if aucs else 0.0,
                "final_covs": final_covs,
            }
        )

    baseline_covs = next(e["final_covs"] for e in per_engine if e["engine"] == baseline_engine)

    scored: list[EngineRanking] = []
    for entry in per_engine:
        a12 = 0.5
        p_value = 1.0
        if entry["final_covs"] and baseline_covs:
            result = mann_whitney_u(entry["final_covs"], baseline_covs, alpha=alpha)
            a12 = vargha_delaney_a12(entry["final_covs"], baseline_covs)
            p_value = result.p_value
        scored.append(
            EngineRanking(
                rank=0,
                engine=entry["engine"],
                trials=entry["trials"],
                median_final_cov=entry["median_final_cov"],
                mean_auc=entry["mean_auc"],
                a12_vs_baseline=a12,
                p_value_vs_baseline=p_value,
                significant_win=result.significant and a12 > 0.5 if entry["final_covs"] and baseline_covs else False,
            )
        )

    scored.sort(key=lambda r: (-r.median_final_cov, -r.mean_auc, r.engine))
    for position, ranking in enumerate(scored, start=1):
        ranked = EngineRanking(
            rank=position,
            engine=ranking.engine,
            trials=ranking.trials,
            median_final_cov=ranking.median_final_cov,
            mean_auc=ranking.mean_auc,
            a12_vs_baseline=ranking.a12_vs_baseline,
            p_value_vs_baseline=ranking.p_value_vs_baseline,
            significant_win=ranking.significant_win,
        )
        scored[position - 1] = ranked

    return scored


def render_leaderboard_markdown(rankings: Sequence[EngineRanking]) -> str:
    """Render rankings as a compact Markdown leaderboard table.

    Uses ASCII hyphens only; no em dashes appear anywhere in the output.
    """
    lines = [
        "| Rank | Engine | Trials | Median Cov | Mean AUC | A12 | p-value | Win |",
        "| ---: | :--- | ---: | ---: | ---: | ---: | ---: | :--: |",
    ]
    for r in rankings:
        lines.append(
            f"| {r.rank} | {r.engine} | {r.trials} | {r.median_final_cov:.4f} "
            f"| {r.mean_auc:.4f} | {r.a12_vs_baseline:.4f} | {r.p_value_vs_baseline:.4f} "
            f"| {'yes' if r.significant_win else 'no'} |"
        )
    return "\n".join(lines)