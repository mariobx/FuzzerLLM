"""Offline unit tests for ``fuzzer_llm.verification.rss_leak_oracle`` (M502).

These tests exercise the RSS leak detection logic without any live monitoring:
they feed synthetic sample lists to :func:`estimate_rss_leak_slope` and drive a
:class:`RollingRssLeakMonitor` with hand-crafted readings.
"""

from __future__ import annotations

import math

from fuzzer_llm.verification.rss_leak_oracle import (
    RollingRssLeakMonitor,
    RssLeakReport,
    RssSample,
    estimate_rss_leak_slope,
)


def test_flat_rss_does_not_flag_leak() -> None:
    """Constant RSS should yield a near-zero slope and no leak flagged."""
    samples = [
        RssSample(timestamp_sec=float(t), rss_mb=120.0, execs=t * 1000)
        for t in range(10)
    ]

    report = estimate_rss_leak_slope(samples)

    assert report.leaking is False
    assert abs(report.slope_mb_per_sec) < 0.01
    assert isinstance(report, RssLeakReport)


def test_linear_rss_growth_flags_leak() -> None:
    """A clearly linear growth of 5 MB/sec must be flagged as a leak."""
    samples = [
        RssSample(timestamp_sec=float(t), rss_mb=100.0 + 5.0 * float(t), execs=t * 1000)
        for t in range(10)
    ]

    report = estimate_rss_leak_slope(samples)

    assert report.leaking is True
    assert report.slope_mb_per_sec > 4.0
    assert report.r_squared > 0.99


def test_insufficient_samples_does_not_flag_leak() -> None:
    """Fewer than ``min_samples`` readings must not trigger a leak report."""
    samples = [
        RssSample(timestamp_sec=float(t), rss_mb=100.0 + 5.0 * float(t), execs=t * 1000)
        for t in range(3)
    ]

    report = estimate_rss_leak_slope(samples)

    assert report.leaking is False


def test_rolling_monitor_detects_sustained_leak() -> None:
    """A :class:`RollingRssLeakMonitor` should flag a sustained linear growth."""
    monitor = RollingRssLeakMonitor(window_size=12)

    for t in range(10):
        rss_mb = 100.0 + 5.0 * float(t)
        monitor.record(timestamp_sec=float(t), rss_mb=rss_mb, execs=t * 1000)

    # After seeing enough growing samples, the monitor must flag a leak.
    assert monitor.window_size == 12
    last_report = monitor.record(
        timestamp_sec=10.0, rss_mb=100.0 + 5.0 * 10.0, execs=10000
    )
    assert last_report.leaking is True

    # reset() must clear history so a single fresh reading is not enough to leak.
    monitor.reset()
    assert monitor.window_size == 12
    after_reset = monitor.record(
        timestamp_sec=0.0, rss_mb=100.0, execs=0
    )
    assert after_reset.leaking is False
    assert after_reset.sample_count == 1
    assert math.isfinite(after_reset.slope_mb_per_sec)