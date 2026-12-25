"""Deterministic unit tests for ``fuzzer_llm.verification.coverage_velocity``."""

from __future__ import annotations

import json

from fuzzer_llm.verification.coverage_velocity import (
    CoverageSample,
    CoverageVelocityReport,
    analyze_coverage_velocity,
)


def _power_law_samples() -> list[CoverageSample]:
    """20 samples following ``edges = 50 * sqrt(t)`` with ``execs = 10000 * t``."""
    samples: list[CoverageSample] = []
    for i in range(1, 21):
        t = 10.0 * i  # t = 10, 20, ..., 200 seconds
        samples.append(
            CoverageSample(
                elapsed_secs=t,
                total_execs=int(t * 10000),
                cov_edges=int(50 * (t**0.5)),
            )
        )
    return samples


def _saturated_samples() -> list[CoverageSample]:
    """20 samples over 600s where coverage is stuck at 100 edges from t=60s onward."""
    samples: list[CoverageSample] = []
    for i in range(1, 21):
        t = 30.0 * i  # t = 30, 60, ..., 600 seconds
        cov_edges = 100 if t >= 60 else int(50 * (t**0.5))
        samples.append(
            CoverageSample(
                elapsed_secs=t,
                total_execs=int(t * 10000),
                cov_edges=cov_edges,
            )
        )
    return samples


def test_rising_power_law_campaign_recommends_continue() -> None:
    report = analyze_coverage_velocity(_power_law_samples())

    assert isinstance(report, CoverageVelocityReport)
    assert report.sample_count == 20
    assert 0.35 <= report.power_law_exponent <= 0.65
    assert report.projected_edges_2x_time > report.peak_edges
    assert report.time_to_50pct_secs is not None
    assert report.recommendation == "CONTINUE"


def test_saturated_plateau_campaign_recommends_stop_or_boost() -> None:
    report = analyze_coverage_velocity(_saturated_samples())

    assert report.recent_edges_per_million_execs == 0.0
    assert report.recommendation in {"STOP_SATURATED", "BOOST_SEEDS"}
    assert json.dumps(report.to_dict()) is not None
    assert report.to_markdown() != ""


def test_empty_and_single_sample_finite_and_safe() -> None:
    empty_report = analyze_coverage_velocity([])
    single_report = analyze_coverage_velocity([CoverageSample(0.0, 0, 0)])

    for report in (empty_report, single_report):
        assert report.sample_count >= 0
        assert report.duration_secs >= 0.0
        assert report.peak_edges >= 0
        assert report.total_execs >= 0
        assert report.overall_edges_per_million_execs == report.overall_edges_per_million_execs
        assert report.recent_edges_per_million_execs == report.recent_edges_per_million_execs
        assert report.power_law_exponent == report.power_law_exponent
        assert report.projected_edges_2x_time >= 0
        assert report.projected_edges_4x_time >= 0
        assert report.time_to_50pct_secs is None or report.time_to_50pct_secs >= 0.0
        assert report.time_to_80pct_secs is None or report.time_to_80pct_secs >= 0.0
        assert report.time_to_95pct_secs is None or report.time_to_95pct_secs >= 0.0
        assert report.to_dict() == report.to_dict()
        assert report.to_markdown() != ""
