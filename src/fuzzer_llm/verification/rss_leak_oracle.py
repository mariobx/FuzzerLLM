"""Rolling RSS memory leak-slope oracle for RBZZER (Wave C M502).

Mirrors the Rust arena-runner estimator: an ordinary least squares fit of
RSS against wall-clock time (and against executions, when execs vary),
gated by slope, total growth, and goodness of fit.
"""

from __future__ import annotations

import math
from collections import deque
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

__all__ = [
    "RssLeakReport",
    "RssSample",
    "RollingRssLeakMonitor",
    "estimate_rss_leak_slope",
]


@dataclass(frozen=True)
class RssSample:
    """A single RSS observation taken at a given time and execution count."""

    timestamp_sec: float
    rss_mb: float
    execs: int = 0


@dataclass(frozen=True)
class RssLeakReport:
    """Result of a leak-slope estimate over a set of RSS samples."""

    leaking: bool
    slope_mb_per_sec: float
    slope_mb_per_1k_execs: float
    r_squared: float
    sample_count: int
    delta_mb: float
    reason: str


def _as_finite_float(value: Any) -> float | None:
    """Coerce ``value`` to a finite float, or return ``None`` if impossible."""
    if value is None or isinstance(value, bool):
        return None
    if not isinstance(value, (int, float)):
        try:
            value = float(value)
        except (TypeError, ValueError):
            return None
    try:
        result = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    if not math.isfinite(result):
        return None
    return result


def _as_execs(value: Any) -> int:
    """Best-effort coercion of an execution count to ``int`` (default 0)."""
    if value is None or isinstance(value, bool):
        return 0
    try:
        return int(value)
    except (TypeError, ValueError, OverflowError):
        return 0


def _coerce_sample(sample: Any) -> RssSample | None:
    """Convert a hostile/malformed sample into a valid ``RssSample``.

    Accepts ``RssSample`` instances, 2/3-tuples ``(timestamp_sec, rss_mb[, execs])``,
    and dicts with ``timestamp_sec``/``rss_mb`` (and optional ``execs``).
    Returns ``None`` when a finite timestamp/RSS cannot be extracted.
    """
    if isinstance(sample, RssSample):
        raw_ts: Any = sample.timestamp_sec
        raw_rss: Any = sample.rss_mb
        raw_execs: Any = sample.execs
    elif isinstance(sample, dict):
        raw_ts = sample.get("timestamp_sec")
        raw_rss = sample.get("rss_mb")
        raw_execs = sample.get("execs", 0)
    elif isinstance(sample, (tuple, list)):
        if len(sample) == 2:
            raw_ts, raw_rss = sample
            raw_execs = 0
        elif len(sample) == 3:
            raw_ts, raw_rss, raw_execs = sample
        else:
            return None
    else:
        raw_ts = getattr(sample, "timestamp_sec", None)
        raw_rss = getattr(sample, "rss_mb", None)
        raw_execs = getattr(sample, "execs", 0)

    timestamp_sec = _as_finite_float(raw_ts)
    if timestamp_sec is None:
        return None
    rss_mb = _as_finite_float(raw_rss)
    if rss_mb is None or rss_mb < 0.0:
        return None
    execs = _as_execs(raw_execs)
    return RssSample(timestamp_sec=timestamp_sec, rss_mb=rss_mb, execs=execs)


def _valid_samples(samples: Iterable[Any] | None) -> list[RssSample]:
    """Return valid samples (coerced) with finite timestamp and RSS, sorted by time."""
    if samples is None:
        return []
    try:
        iterator = iter(samples)
    except TypeError:
        return []

    kept: list[RssSample] = []
    for raw in iterator:
        coerced = _coerce_sample(raw)
        if coerced is not None:
            kept.append(coerced)
    kept.sort(key=lambda s: s.timestamp_sec)
    return kept


def _ols(xs: list[float], ys: list[float]) -> tuple[float, float] | None:
    """Ordinary least squares fit of ys against xs.

    Returns ``(slope, r_squared)``, or ``None`` when ``xs`` has zero variance
    (the slope is undefined). When ``ys`` has zero variance the slope is 0.0
    and r_squared is 0.0, since no variation is explained.
    """
    n = len(xs)
    if n < 2:
        return None
    mean_x = sum(xs) / n
    mean_y = sum(ys) / n
    sxx = sum((x - mean_x) ** 2 for x in xs)
    if sxx <= 0.0 or not math.isfinite(sxx):
        return None
    syy = sum((y - mean_y) ** 2 for y in ys)
    sxy = sum(
        (x - mean_x) * (y - mean_y) for x, y in zip(xs, ys, strict=True)
    )
    slope = sxy / sxx
    if not math.isfinite(slope):
        return None
    if syy <= 0.0 or not math.isfinite(syy):
        return slope, 0.0
    r_squared = (sxy * sxy) / (sxx * syy)
    if not math.isfinite(r_squared):
        r_squared = 0.0
    r_squared = min(1.0, max(0.0, r_squared))
    return slope, r_squared


def estimate_rss_leak_slope(
    samples: Iterable[Any],
    *,
    min_samples: int = 6,
    slope_threshold_mb_per_sec: float = 0.5,
    min_delta_mb: float = 16.0,
    min_r_squared: float = 0.7,
) -> RssLeakReport:
    """Estimate whether RSS is growing steadily enough to indicate a leak.

    A leak is flagged only when all of the following hold:
    - at least ``min_samples`` valid samples are present,
    - the time-regression slope is >= ``slope_threshold_mb_per_sec``,
    - the total RSS growth (last minus first, by time) is >= ``min_delta_mb``,
    - the time-regression r_squared is >= ``min_r_squared``.

    Each element may be an :class:`RssSample`, a 2/3-tuple
    ``(timestamp_sec, rss_mb[, execs])``, or a mapping with
    ``timestamp_sec``/``rss_mb`` keys. Elements lacking finite numeric
    values (or with negative RSS) are skipped. NaN and infinite values are
    dropped before analysis.
    """
    valid = _valid_samples(samples)
    n = len(valid)
    delta_mb = valid[-1].rss_mb - valid[0].rss_mb if n else 0.0

    if n < min_samples:
        return RssLeakReport(
            leaking=False,
            slope_mb_per_sec=0.0,
            slope_mb_per_1k_execs=0.0,
            r_squared=0.0,
            sample_count=n,
            delta_mb=delta_mb,
            reason=f"insufficient samples: {n} < {min_samples}",
        )

    ts = [s.timestamp_sec for s in valid]
    rss = [s.rss_mb for s in valid]

    fit = _ols(ts, rss)
    if fit is None:
        return RssLeakReport(
            leaking=False,
            slope_mb_per_sec=0.0,
            slope_mb_per_1k_execs=0.0,
            r_squared=0.0,
            sample_count=n,
            delta_mb=delta_mb,
            reason="degenerate timestamps: zero variance in time",
        )
    slope, r_squared = fit

    slope_per_1k = 0.0
    execs_values = [s.execs for s in valid]
    if len(set(execs_values)) > 1:
        exec_fit = _ols([e / 1000.0 for e in execs_values], rss)
        if exec_fit is not None:
            slope_per_1k = exec_fit[0]

    failures: list[str] = []
    if slope < slope_threshold_mb_per_sec:
        failures.append(
            f"slope {slope:.4f} < {slope_threshold_mb_per_sec:.4f} MB/s"
        )
    if delta_mb < min_delta_mb:
        failures.append(f"delta {delta_mb:.2f} < {min_delta_mb:.2f} MB")
    if r_squared < min_r_squared:
        failures.append(f"r_squared {r_squared:.4f} < {min_r_squared:.4f}")

    leaking = not failures
    if leaking:
        reason = (
            f"leak detected: slope {slope:.4f} MB/s, delta {delta_mb:.2f} MB, "
            f"r_squared {r_squared:.4f}"
        )
    else:
        reason = "no leak: " + "; ".join(failures)

    return RssLeakReport(
        leaking=leaking,
        slope_mb_per_sec=slope,
        slope_mb_per_1k_execs=slope_per_1k,
        r_squared=r_squared,
        sample_count=n,
        delta_mb=delta_mb,
        reason=reason,
    )


class RollingRssLeakMonitor:
    """Maintains a rolling window of RSS samples and re-estimates on each record."""

    def __init__(
        self,
        window_size: int = 30,
        *,
        min_samples: int = 6,
        slope_threshold_mb_per_sec: float = 0.5,
        min_delta_mb: float = 16.0,
        min_r_squared: float = 0.7,
    ) -> None:
        if window_size < 1:
            raise ValueError(f"window_size must be >= 1, got {window_size}")
        self._window_size = window_size
        self._min_samples = min_samples
        self._slope_threshold = slope_threshold_mb_per_sec
        self._min_delta = min_delta_mb
        self._min_r_squared = min_r_squared
        self._samples: deque[RssSample] = deque(maxlen=window_size)

    @property
    def window_size(self) -> int:
        """Maximum number of samples retained in the rolling window."""
        return self._window_size

    def record(
        self,
        timestamp_sec: float,
        rss_mb: float,
        execs: int = 0,
    ) -> RssLeakReport:
        """Add a sample to the window and return the updated leak report."""
        self._samples.append(
            RssSample(timestamp_sec=timestamp_sec, rss_mb=rss_mb, execs=execs)
        )
        return estimate_rss_leak_slope(
            list(self._samples),
            min_samples=self._min_samples,
            slope_threshold_mb_per_sec=self._slope_threshold,
            min_delta_mb=self._min_delta,
            min_r_squared=self._min_r_squared,
        )

    def reset(self) -> None:
        """Discard all retained samples."""
        self._samples.clear()