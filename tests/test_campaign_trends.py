import json
import sqlite3
from pathlib import Path

import pytest

from fuzzer_llm.verification.campaign_trends import (
    CampaignSnapshot,
    CampaignTrendReport,
    analyze_campaign_trends,
    load_snapshot_from_sqlite,
)


def _build_snapshot(
    label: str,
    peak_edges: int,
    total_execs: int,
    duration_secs: float,
    unique_crashes: int,
    false_crashes: int,
    time_to_first_crash_secs: float | None,
) -> CampaignSnapshot:
    execs_per_sec = (total_execs / duration_secs) if duration_secs > 0 else 0.0
    return CampaignSnapshot(
        label=label,
        timestamp="2024-01-01T00:00:00Z",
        total_execs=total_execs,
        duration_secs=duration_secs,
        peak_edges=peak_edges,
        unique_crashes=unique_crashes,
        false_crashes=false_crashes,
        time_to_first_crash_secs=time_to_first_crash_secs,
        execs_per_sec=execs_per_sec,
    )


def _seed_populated_db(db_path: Path) -> None:
    conn = sqlite3.connect(db_path)
    try:
        conn.execute(
            """
            CREATE TABLE campaigns (
                id INTEGER PRIMARY KEY,
                label TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                total_execs INTEGER NOT NULL,
                duration_secs REAL NOT NULL,
                peak_edges INTEGER NOT NULL,
                unique_crashes INTEGER NOT NULL,
                false_crashes INTEGER NOT NULL,
                time_to_first_crash_secs REAL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE telemetry_samples (
                id INTEGER PRIMARY KEY,
                campaign_id INTEGER NOT NULL,
                execs INTEGER NOT NULL,
                edges INTEGER NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE crashes (
                id INTEGER PRIMARY KEY,
                campaign_id INTEGER NOT NULL,
                crash_type TEXT NOT NULL,
                is_false_positive INTEGER NOT NULL
            )
            """
        )
        conn.execute(
            "INSERT INTO campaigns (label, timestamp, total_execs, duration_secs, peak_edges, unique_crashes, false_crashes, time_to_first_crash_secs) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                "nightly-2024-01-01",
                "2024-01-01T00:00:00Z",
                1_000_000,
                3600.0,
                210,
                3,
                1,
                1200.5,
            ),
        )
        conn.execute(
            "INSERT INTO telemetry_samples (campaign_id, execs, edges) VALUES (1, 500000, 200)"
        )
        conn.execute(
            "INSERT INTO crashes (campaign_id, crash_type, is_false_positive) VALUES (1, 'SIGSEGV', 1)"
        )
        conn.commit()
    finally:
        conn.close()


def test_improving_trend_and_mttb_and_false_crash_rate() -> None:
    s1 = _build_snapshot(
        label="t1",
        peak_edges=100,
        total_execs=1000,
        duration_secs=100.0,
        unique_crashes=2,
        false_crashes=1,
        time_to_first_crash_secs=500.0,
    )
    s2 = _build_snapshot(
        label="t2",
        peak_edges=140,
        total_execs=2000,
        duration_secs=200.0,
        unique_crashes=1,
        false_crashes=1,
        time_to_first_crash_secs=800.0,
    )
    s3 = _build_snapshot(
        label="t3",
        peak_edges=210,
        total_execs=3000,
        duration_secs=300.0,
        unique_crashes=0,
        false_crashes=0,
        time_to_first_crash_secs=1500.0,
    )

    report = analyze_campaign_trends([s1, s2, s3])

    assert isinstance(report, CampaignTrendReport)
    assert report.coverage_trend == "IMPROVING"
    assert report.edge_delta_first_to_last == 110
    assert report.edge_growth_pct > 0.0
    assert report.campaign_count == 3
    assert report.snapshots == [s1, s2, s3]
    assert report.total_unique_crashes == 3
    assert report.mean_time_to_first_crash_secs == pytest.approx(
        (500.0 + 800.0 + 1500.0) / 3
    )
    assert report.avg_execs_per_sec == pytest.approx(
        (10.0 + 10.0 + 10.0) / 3
    )
    assert report.overall_false_crash_rate_pct > 0.0
    assert isinstance(report.recommendations, list)
    assert len(report.recommendations) > 0

    as_dict = report.to_dict()
    assert isinstance(as_dict, dict)
    json.dumps(as_dict)

    md = report.to_markdown()
    assert isinstance(md, str)
    assert "|" in md


def test_regressing_and_empty_snapshots() -> None:
    empty_report = analyze_campaign_trends([])
    assert empty_report.coverage_trend == "INSUFFICIENT_DATA"
    assert empty_report.campaign_count == 0
    assert empty_report.edge_delta_first_to_last == 0
    assert empty_report.mean_time_to_first_crash_secs is None
    assert empty_report.to_dict() is not None
    assert isinstance(empty_report.to_markdown(), str)

    single_report = analyze_campaign_trends(
        [
            _build_snapshot(
                label="only",
                peak_edges=100,
                total_execs=1000,
                duration_secs=100.0,
                unique_crashes=0,
                false_crashes=0,
                time_to_first_crash_secs=None,
            )
        ]
    )
    assert single_report.coverage_trend == "INSUFFICIENT_DATA"

    falling = analyze_campaign_trends(
        [
            _build_snapshot(
                label="a",
                peak_edges=200,
                total_execs=1000,
                duration_secs=100.0,
                unique_crashes=0,
                false_crashes=0,
                time_to_first_crash_secs=None,
            ),
            _build_snapshot(
                label="b",
                peak_edges=150,
                total_execs=1000,
                duration_secs=100.0,
                unique_crashes=0,
                false_crashes=0,
                time_to_first_crash_secs=None,
            ),
        ]
    )
    assert falling.coverage_trend == "REGRESSING"
    assert falling.edge_delta_first_to_last == -50
    assert falling.edge_growth_pct < 0.0


def test_load_snapshot_from_real_sqlite_and_empty_sqlite(tmp_path: Path) -> None:
    populated_db = tmp_path / "populated.sqlite"
    _seed_populated_db(populated_db)

    snapshot = load_snapshot_from_sqlite(populated_db, label="nightly-2024-01-01")
    assert isinstance(snapshot, CampaignSnapshot)
    assert snapshot.label == "nightly-2024-01-01"
    assert snapshot.total_execs == 1_000_000
    assert snapshot.duration_secs == 3600.0
    assert snapshot.peak_edges == 210
    assert snapshot.unique_crashes == 3
    assert snapshot.false_crashes == 1
    assert snapshot.time_to_first_crash_secs == 1200.5
    assert snapshot.execs_per_sec == pytest.approx(1_000_000 / 3600.0)

    empty_db = tmp_path / "empty.sqlite"
    empty_conn = sqlite3.connect(empty_db)
    try:
        empty_conn.execute(
            "CREATE TABLE campaigns (id INTEGER PRIMARY KEY, label TEXT, timestamp TEXT, total_execs INTEGER, duration_secs REAL, peak_edges INTEGER, unique_crashes INTEGER, false_crashes INTEGER, time_to_first_crash_secs REAL)"
        )
        empty_conn.commit()
    finally:
        empty_conn.close()

    empty_snapshot = load_snapshot_from_sqlite(empty_db, label="empty")
    assert isinstance(empty_snapshot, CampaignSnapshot)
    assert empty_snapshot.total_execs == 0
    assert empty_snapshot.duration_secs == 0.0
    assert empty_snapshot.peak_edges == 0
    assert empty_snapshot.unique_crashes == 0
    assert empty_snapshot.false_crashes == 0
    assert empty_snapshot.time_to_first_crash_secs is None
    assert empty_snapshot.execs_per_sec == 0.0
    assert empty_snapshot.to_dict() is not None
