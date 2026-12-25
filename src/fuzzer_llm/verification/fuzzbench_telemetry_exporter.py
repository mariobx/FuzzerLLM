"""FuzzBench trial telemetry exporter and Mann-Whitney U / Vargha-Delaney A12 statistical evaluator.

Implements Klees et al. (CCS 2018) / Google FuzzBench methodology:
standardized CSV/JSON trial export, exact Mann-Whitney U test (tie-corrected,
two-sided p-value via ``math.erfc``), and Vargha-Delaney A12 effect size.
"""

from __future__ import annotations

import csv
import io
import math
import statistics
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Literal

__all__ = [
    "TrialDataPoint",
    "StatisticalComparison",
    "export_fuzzbench_csv",
    "compute_vargha_delaney_a12",
    "mann_whitney_u_test",
    "compare_fuzzer_trials",
]


@dataclass(frozen=True)
class TrialDataPoint:
    """A single fuzzing trial observation for one fuzzer on one benchmark."""

    fuzzer: str
    benchmark: str
    trial_id: int
    time_secs: float
    edges_covered: int
    execs_done: int = 0
    unique_crashes: int = 0

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation."""
        return {
            "fuzzer": self.fuzzer,
            "benchmark": self.benchmark,
            "trial_id": self.trial_id,
            "time_secs": self.time_secs,
            "edges_covered": self.edges_covered,
            "execs_done": self.execs_done,
            "unique_crashes": self.unique_crashes,
        }


@dataclass(frozen=True)
class StatisticalComparison:
    """Result of a Mann-Whitney U / Vargha-Delaney A12 comparison between two fuzzers."""

    benchmark: str
    fuzzer_a: str
    fuzzer_b: str
    n_a: int
    n_b: int
    median_a: float
    median_b: float
    iqr_a: float
    iqr_b: float
    u_statistic: float
    p_value: float
    a12_effect_size: float
    effect_magnitude: Literal["negligible", "small", "medium", "large"]
    statistically_significant: bool
    winner: str

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation."""
        return {
            "benchmark": self.benchmark,
            "fuzzer_a": self.fuzzer_a,
            "fuzzer_b": self.fuzzer_b,
            "n_a": self.n_a,
            "n_b": self.n_b,
            "median_a": self.median_a,
            "median_b": self.median_b,
            "iqr_a": self.iqr_a,
            "iqr_b": self.iqr_b,
            "u_statistic": self.u_statistic,
            "p_value": self.p_value,
            "a12_effect_size": self.a12_effect_size,
            "effect_magnitude": self.effect_magnitude,
            "statistically_significant": self.statistically_significant,
            "winner": self.winner,
        }

    def to_markdown(self) -> str:
        """Render a compact Markdown table row for this comparison."""
        return (
            f"| {self.benchmark} | {self.fuzzer_a} | {self.fuzzer_b} "
            f"| {self.n_a} | {self.n_b} | {self.median_a:.2f} | {self.median_b:.2f} "
            f"| {self.iqr_a:.2f} | {self.iqr_b:.2f} | {self.u_statistic:.2f} "
            f"| {self.p_value:.4f} | {self.a12_effect_size:.3f} "
            f"| {self.effect_magnitude} | {self.statistically_significant} | {self.winner} |"
        )


def export_fuzzbench_csv(points: Sequence[TrialDataPoint]) -> str:
    """Serialize trial data points to a FuzzBench-compatible CSV string.

    Uses the stdlib ``csv`` module to guarantee correct quoting and to prevent
    CSV-injection issues.
    """
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(
        ["fuzzer", "benchmark", "trial_id", "time", "edges_covered", "execs_done", "unique_crashes"]
    )
    for p in points:
        writer.writerow(
            [p.fuzzer, p.benchmark, p.trial_id, p.time_secs, p.edges_covered, p.execs_done, p.unique_crashes]
        )
    return buf.getvalue()


def compute_vargha_delaney_a12(
    sample_a: Sequence[float], sample_b: Sequence[float]
) -> tuple[float, Literal["negligible", "small", "medium", "large"]]:
    """Compute the Vargha-Delaney A12 effect size and its magnitude label.

    A12 is the probability that a random observation from ``sample_a`` exceeds a
    random observation from ``sample_b``, with ties contributing 0.5.
    """
    n_a = len(sample_a)
    n_b = len(sample_b)
    if n_a == 0 or n_b == 0:
        raise ValueError("samples must be non-empty")

    wins = 0.0
    for a in sample_a:
        for b in sample_b:
            if a > b:
                wins += 1.0
            elif a == b:
                wins += 0.5
    a12 = wins / (n_a * n_b)

    diff = abs(a12 - 0.5)
    if diff < 0.06:
        magnitude: Literal["negligible", "small", "medium", "large"] = "negligible"
    elif diff < 0.14:
        magnitude = "small"
    elif diff < 0.21:
        magnitude = "medium"
    else:
        magnitude = "large"
    return a12, magnitude


def mann_whitney_u_test(sample_a: Sequence[float], sample_b: Sequence[float]) -> tuple[float, float]:
    """Compute the tie-corrected Mann-Whitney U statistic and two-sided p-value.

    Ranks pooled observations with average ranks for ties, computes
    ``U_a = R_a - n_a*(n_a+1)/2`` and ``U = min(U_a, n_a*n_b - U_a)``, then
    derives a continuity-corrected z-score and a two-sided p-value via
    ``math.erfc``.
    """
    n_a = len(sample_a)
    n_b = len(sample_b)
    if n_a == 0 or n_b == 0:
        raise ValueError("samples must be non-empty")

    # Pooled observations tagged with their group.
    pooled: list[tuple[float, int]] = [(v, 0) for v in sample_a] + [(v, 1) for v in sample_b]
    pooled.sort(key=lambda t: t[0])

    # Assign average ranks for ties.
    ranks: list[float] = [0.0] * len(pooled)
    i = 0
    while i < len(pooled):
        j = i
        while j + 1 < len(pooled) and pooled[j + 1][0] == pooled[i][0]:
            j += 1
        avg_rank = (i + j) / 2.0 + 1.0
        for k in range(i, j + 1):
            ranks[k] = avg_rank
        i = j + 1

    r_a = sum(r for r, (_, grp) in zip(ranks, pooled, strict=True) if grp == 0)
    u_a = r_a - n_a * (n_a + 1) / 2.0
    u_stat = min(u_a, n_a * n_b - u_a)

    n = n_a + n_b
    tie_term = 0.0
    i = 0
    while i < n:
        j = i
        while j + 1 < n and pooled[j + 1][0] == pooled[i][0]:
            j += 1
        t = j - i + 1
        if t > 1:
            tie_term += t**3 - t
        i = j + 1

    if n == 1:
        sigma = 0.0
    else:
        sigma_sq = (n_a * n_b / 12.0) * ((n + 1) - tie_term / (n * (n - 1)))
        sigma = math.sqrt(sigma_sq)

    if sigma == 0.0:
        return u_stat, 1.0

    mean_u = n_a * n_b / 2.0
    z = (abs(u_a - mean_u) - 0.5) / sigma
    if z < 0.0:
        z = 0.0
    p_value = math.erfc(z / math.sqrt(2.0))
    if p_value < 0.0:
        p_value = 0.0
    elif p_value > 1.0:
        p_value = 1.0
    return u_stat, p_value


def compare_fuzzer_trials(
    benchmark: str,
    fuzzer_a: str,
    scores_a: Sequence[float],
    fuzzer_b: str,
    scores_b: Sequence[float],
    *,
    alpha: float = 0.05,
) -> StatisticalComparison:
    """Compare two fuzzers on a benchmark using Mann-Whitney U and Vargha-Delaney A12.

    Returns a :class:`StatisticalComparison` with medians, IQRs, the U statistic,
    a two-sided p-value, the A12 effect size and its magnitude, significance at
    ``alpha``, and the winning fuzzer (or ``"tie"``).
    """
    if len(scores_a) == 0 or len(scores_b) == 0:
        raise ValueError("score sequences must be non-empty")

    u_stat, p_value = mann_whitney_u_test(scores_a, scores_b)
    a12, magnitude = compute_vargha_delaney_a12(scores_a, scores_b)

    med_a = statistics.median(scores_a)
    med_b = statistics.median(scores_b)
    iqr_a = statistics.quantiles(scores_a, n=4, method="inclusive")[2] - statistics.quantiles(
        scores_a, n=4, method="inclusive"
    )[0]
    iqr_b = statistics.quantiles(scores_b, n=4, method="inclusive")[2] - statistics.quantiles(
        scores_b, n=4, method="inclusive"
    )[0]

    significant = p_value < alpha
    if significant and a12 > 0.5:
        winner = fuzzer_a
    elif significant and a12 < 0.5:
        winner = fuzzer_b
    else:
        winner = "tie"

    return StatisticalComparison(
        benchmark=benchmark,
        fuzzer_a=fuzzer_a,
        fuzzer_b=fuzzer_b,
        n_a=len(scores_a),
        n_b=len(scores_b),
        median_a=med_a,
        median_b=med_b,
        iqr_a=iqr_a,
        iqr_b=iqr_b,
        u_statistic=u_stat,
        p_value=p_value,
        a12_effect_size=a12,
        effect_magnitude=magnitude,
        statistically_significant=significant,
        winner=winner,
    )
