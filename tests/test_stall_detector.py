import json
import sqlite3
from pathlib import Path

from fuzzer_llm.verification.stall_detector import (
    TelemetryPoint,
    analyze_telemetry_series,
    profile_sqlite_campaign,
)


def test_healthy_climbing_campaign() -> None:
    """Tests a campaign with rising coverage and stable performance."""
    points = [
        TelemetryPoint(elapsed_secs=0.0, total_execs=0, execs_per_sec=500.0, cov_edges=10, rss_mb=45.0),
        TelemetryPoint(elapsed_secs=30.0, total_execs=15000, execs_per_sec=500.0, cov_edges=40, rss_mb=45.0),
        TelemetryPoint(elapsed_secs=60.0, total_execs=30000, execs_per_sec=500.0, cov_edges=90, rss_mb=45.0),
        TelemetryPoint(elapsed_secs=90.0, total_execs=45000, execs_per_sec=500.0, cov_edges=140, rss_mb=45.0),
        TelemetryPoint(elapsed_secs=120.0, total_execs=60000, execs_per_sec=500.0, cov_edges=180, rss_mb=45.0),
    ]

    report = analyze_telemetry_series(points)

    assert report.status == "HEALTHY"
    assert report.edge_velocity_per_min > 0
    assert report.plateau_secs == 0
    assert isinstance(json.dumps(report.to_dict()), str)
    assert "HEALTHY" in report.to_markdown()


def test_plateau_detection() -> None:
    """Tests detection of a coverage plateau."""
    points = [
        TelemetryPoint(elapsed_secs=0.0, total_execs=0, execs_per_sec=500.0, cov_edges=10),
        TelemetryPoint(elapsed_secs=30.0, total_execs=15000, execs_per_sec=500.0, cov_edges=100),
        # Stays at 100 edges from 30s to 180s
        TelemetryPoint(elapsed_secs=60.0, total_execs=30000, execs_per_sec=500.0, cov_edges=100),
        TelemetryPoint(elapsed_secs=120.0, total_execs=45000, execs_per_sec=500.0, cov_edges=100),
        TelemetryPoint(elapsed_secs=180.0, total_execs=60000, execs_per_sec=500.0, cov_edges=100),
    ]

    report = analyze_telemetry_series(points)

    assert report.status == "PLATEAU"
    assert report.plateau_secs >= 120
    # Check if coverage_plateau diagnostic is emitted
    diagnostic_kinds = {d.kind for d in report.diagnostics}
    assert "coverage_plateau" in diagnostic_kinds


def test_rss_leak_and_throughput_collapse_degraded() -> None:
    """Tests detection of memory leaks and throughput collapse."""
    points = [
        # Start healthy
        TelemetryPoint(elapsed_secs=0.0, total_execs=0, execs_per_sec=1000.0, cov_edges=10, rss_mb=50.0),
        # RSS grows 50 -> 120 -> 210 (approx 80MB increase over 180s, which is > 10MB/min)
        # Throughput collapses 1000 -> 200
        TelemetryPoint(elapsed_secs=60.0, total_execs=60000, execs_per_sec=1000.0, cov_edges=50, rss_mb=120.0),
        TelemetryPoint(elapsed_secs=120.0, total_execs=110000, execs_per_sec=800.0, cov_edges=80, rss_mb=165.0),
        TelemetryPoint(elapsed_secs=180.0, total_execs=130000, execs_per_sec=200.0, cov_edges=90, rss_mb=210.0),
    ]

    report = analyze_telemetry_series(points)

    assert report.status == "DEGRADED"
    assert report.rss_slope_mb_per_min >= 20
    
    diagnostic_kinds = {d.kind for d in report.diagnostics}
    assert "rss_leak_suspected" in diagnostic_kinds
    assert "throughput_collapse" in diagnostic_kinds


def test_insufficient_data_safe() -> None:
    """Ensures the analyzer handles empty or single-point series gracefully."""
    # Zero points
    report_empty = analyze_telemetry_series([])
    assert report_empty.status == "INSUFFICIENT_DATA"

    # One point
    report_single = analyze_telemetry_series([
        TelemetryPoint(elapsed_secs=0.0, total_execs=0, execs_per_sec=500.0, cov_edges=10)
    ])
    assert report_single.status == "INSUFFICIENT_DATA"


def test_profile_sqlite_campaign(tmp_path: Path) -> None:
    """Tests the SQLite profiling integration."""
    db_path = tmp_path / "arena.db"
    
    with sqlite3.connect(db_path) as conn:
        conn.execute("""
            CREATE TABLE telemetry_snapshots (
                campaign_id TEXT,
                elapsed_secs REAL,
                total_execs INTEGER,
                execs_per_sec REAL,
                cov_edges INTEGER,
                corpus_count INTEGER,
                rss_mb REAL
            )
        """)
        conn.execute("""
            INSERT INTO telemetry_snapshots 
            VALUES ('camp_1', 0.0, 0, 500.0, 10, 0, 45.0),
                   ('camp_1', 60.0, 30000, 500.0, 50, 5, 45.0),
                   ('camp_1', 120.0, 60000, 500.0, 100, 10, 45.0)
        """)
        conn.commit()

    report = profile_sqlite_campaign(db_path, campaign_id="camp_1")

    assert report.points_analyzed == 3
    assert report.duration_secs == 120.0
    assert report.status == "HEALTHY"
