"""Statistical significance evaluator for FuzzBench-grade benchmark comparisons.

Implements the Mann-Whitney U test with tie correction and the Vargha-Delaney
A12 effect size estimator using only the Python standard library. All operations
are fully offline and deterministic.
"""

from __future__ import annotations

import math
from collections.abc import Sequence
from dataclasses import dataclass


@dataclass
class StatResult:
    """Result of a Mann-Whitney U / Vargha-Delaney A12 significance test."""

    u_stat: float
    z_score: float
    p_value: float
    a12: float
    magnitude: str
    significant: bool
    n_a: int
    n_b: int

    def to_dict(self) -> dict:
        """Return the result as a plain dictionary."""
        return {
            "u_stat": self.u_stat,
            "z_score": self.z_score,
            "p_value": self.p_value,
            "a12": self.a12,
            "magnitude": self.magnitude,
            "significant": self.significant,
            "n_a": self.n_a,
            "n_b": self.n_b,
        }


def _finite(values: Sequence[float]) -> list[float]:
    """Filter out non-finite entries (NaN / Inf) from ``values``."""
    return [x for x in values if math.isfinite(x)]


def vargha_delaney_a12(a: Sequence[float], b: Sequence[float]) -> float:
    """Compute the Vargha-Delaney A12 effect size.

    Non-finite entries are filtered out. If either filtered sequence is empty
    the effect size is ``0.5`` (no effect). Otherwise the exact A12 is computed
    as ``(wins + 0.5 * ties) / (n_a * n_b)``.
    """
    fa = _finite(a)
    fb = _finite(b)
    if not fa or not fb:
        return 0.5

    wins = 0
    ties = 0
    for x in fa:
        for y in fb:
            if x > y:
                wins += 1
            elif x == y:
                ties += 1
    n_a = len(fa)
    n_b = len(fb)
    return (wins + 0.5 * ties) / (n_a * n_b)


def effect_magnitude(a12: float) -> str:
    """Classify the A12 effect size using standard Vargha-Delaney thresholds."""
    d = abs(a12 - 0.5)
    if d < 0.06:
        return "negligible"
    if d < 0.14:
        return "small"
    if d < 0.21:
        return "medium"
    return "large"


def _midranks(data: Sequence[float]) -> tuple[list[float], int]:
    """Assign midranks to ``data``.

    Returns a list of ranks aligned with the input plus the total number of
    entries. Ties receive the mean of the ranks they would otherwise occupy.
    """
    n = len(data)
    if n == 0:
        return [], 0

    order = sorted(range(n), key=lambda i: data[i])
    ranks = [0.0] * n
    i = 0
    while i < n:
        j = i
        while j + 1 < n and data[order[j + 1]] == data[order[i]]:
            j += 1
        avg = (i + j) / 2.0 + 1.0
        for k in range(i, j + 1):
            ranks[order[k]] = avg
        i = j + 1
    return ranks, n


def mann_whitney_u(a: Sequence[float], b: Sequence[float], *, alpha: float = 0.05) -> StatResult:
    """Run the Mann-Whitney U test with Vargha-Delaney A12 effect size.

    Non-finite entries are filtered out. If either sequence is empty an
    inconclusive result is returned. Otherwise the U statistic with full tie
    correction, normal approximation, exact A12, and magnitude classification
    are computed.
    """
    fa = _finite(a)
    fb = _finite(b)
    n_a = len(fa)
    n_b = len(fb)
    if n_a == 0 or n_b == 0:
        return StatResult(0.0, 0.0, 1.0, 0.5, "negligible", False, n_a, n_b)

    combined = fa + fb
    ranks, n_total = _midranks(combined)
    rank_sum_a = sum(ranks[:n_a])

    u1 = rank_sum_a - n_a * (n_a + 1) / 2.0
    u = min(u1, n_a * n_b - u1)
    mean_u = n_a * n_b / 2.0

    tie_term = 0.0
    i = 0
    while i < n_total:
        j = i
        while j + 1 < n_total and combined[order_j(j + 1, combined)] == combined[order_j(i, combined)]:
            j += 1
        t = j - i + 1
        if t > 1:
            tie_term += t ** 3 - t
        i = j + 1
    tie_term /= n_total * (n_total - 1)

    var_u = n_a * n_b / 12.0 * ((n_total + 1) - tie_term)
    if var_u <= 0.0:
        z = 0.0
        p = 1.0
    else:
        z = (u1 - mean_u) / math.sqrt(var_u)
        p = math.erfc(abs(z) / math.sqrt(2.0))
        p = max(0.0, min(1.0, p))

    a12 = u1 / (n_a * n_b)
    magnitude = effect_magnitude(a12)
    significant = p < alpha

    return StatResult(u, z, p, a12, magnitude, significant, n_a, n_b)


def order_j(idx: int, combined: Sequence[float]) -> int:
    """Helper for tie detection kept as a small indirection."""
    return idx

varha_delaney_a12 = vargha_delaney_a12
