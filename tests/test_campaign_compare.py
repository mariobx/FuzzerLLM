"""Tests for fuzzer_llm.verification.campaign_compare."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest

from fuzzer_llm.verification.campaign_compare import (
    compare_campaigns,
    load_campaign_snapshot,
    write_campaign_diff_report,
)


def _make_db(db_path: Path, *, peak_edges: int, execs_per_sec: float,
             crashes: list[tuple[str, str]] | None = None) -> None:
    """Create a minimal Arena-style SQLite DB with telemetry_samples and crashes."""
    conn = sqlite3.connect(db_path)
    try:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS telemetry_samples ("
            "  id INTEGER PRIMARY KEY AUTOINCREMENT,"
            "  campaign_id TEXT,"
            "  ts INTEGER,"
            "  edges INTEGER,"
            "  features INTEGER,"
            "  corpus_size INTEGER,"
            "  execs INTEGER,"
            "  execs_per_sec REAL"
            ")"
        )
        conn.execute(
            "CREATE TABLE IF NOT EXISTS crashes ("
            "  id INTEGER PRIMARY KEY AUTOINCREMENT,"
            "  campaign_id TEXT,"
            "  signature TEXT,"
            "  crash_type TEXT,"
            "  ts INTEGER"
            ")"
        )
        # Insert a single telemetry sample representing the peak.
        conn.execute(
            "INSERT INTO telemetry_samples "
            "(campaign_id, ts, edges, features, corpus_size, execs, execs_per_sec) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            ("default", 1000, peak_edges, 50, 100, 10000, execs_per_sec),
        )
        if crashes:
            for sig, ctype in crashes:
                conn.execute(
                    "INSERT INTO crashes (campaign_id, signature, crash_type, ts) "
                    "VALUES (?, ?, ?, ?)",
                    ("default", sig, ctype, 1000),
                )
        conn.commit()
    finally:
        conn.close()


def _make_empty_db(db_path: Path) -> None:
    """Create a SQLite DB with the expected tables but zero rows."""
    conn = sqlite3.connect(db_path)
    try:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS telemetry_samples ("
            "  id INTEGER PRIMARY KEY AUTOINCREMENT,"
            "  campaign_id TEXT,"
            "  ts INTEGER,"
            "  edges INTEGER,"
            "  features INTEGER,"
            "  corpus_size INTEGER,"
            "  execs INTEGER,"
            "  execs_per_sec REAL"
            ")"
        )
        conn.execute(
            "CREATE TABLE IF NOT EXISTS crashes ("
            "  id INTEGER PRIMARY KEY AUTOINCREMENT,"
            "  campaign_id TEXT,"
            "  signature TEXT,"
            "  crash_type TEXT,"
            "  ts INTEGER"
            ")"
        )
        conn.commit()
    finally:
        conn.close()


def test_compare_campaigns_improved_and_new_bugs(tmp_path: Path) -> None:
    base_db = tmp_path / "base.db"
    cand_db = tmp_path / "cand.db"

    _make_db(
        base_db,
        peak_edges=120,
        execs_per_sec=1500.0,
        crashes=[("sig_old", "stack-buffer-overflow")],
    )
    _make_db(
        cand_db,
        peak_edges=260,
        execs_per_sec=2200.0,
        crashes=[("sig_new", "heap-use-after-free")],
    )

    report = compare_campaigns(
        base_db,
        cand_db,
        baseline_label="v1",
        candidate_label="v2",
    )

    assert report.edges_delta == 140
    assert report.new_crashes == ["sig_new"]
    assert report.resolved_crashes == ["sig_old"]
    assert report.verdict == "NEW_BUGS_FOUND"

    md = report.to_markdown()
    assert "v1" in md
    assert "v2" in md
    assert "NEW_BUGS_FOUND" in md

    # to_dict must be JSON-serializable.
    json.dumps(report.to_dict())


def test_compare_campaigns_improved_no_new_bugs(tmp_path: Path) -> None:
    base_db = tmp_path / "base.db"
    cand_db = tmp_path / "cand.db"

    _make_db(base_db, peak_edges=100, execs_per_sec=1000.0, crashes=[])
    _make_db(cand_db, peak_edges=180, execs_per_sec=1400.0, crashes=[])

    report = compare_campaigns(base_db, cand_db)

    assert report.verdict == "IMPROVED"


def test_compare_campaigns_regressed_and_empty_db(tmp_path: Path) -> None:
    # Regressed case.
    base_db = tmp_path / "base.db"
    cand_db = tmp_path / "cand.db"

    _make_db(base_db, peak_edges=200, execs_per_sec=1800.0, crashes=[])
    _make_db(cand_db, peak_edges=80, execs_per_sec=900.0, crashes=[])

    report = compare_campaigns(base_db, cand_db)
    assert report.verdict == "REGRESSED"

    # Empty DBs.
    empty_base = tmp_path / "empty_base.db"
    empty_cand = tmp_path / "empty_cand.db"
    _make_empty_db(empty_base)
    _make_empty_db(empty_cand)

    empty_report = compare_campaigns(empty_base, empty_cand)
    assert empty_report.verdict == "NEUTRAL"
    assert empty_report.baseline.sample_count == 0
    assert empty_report.candidate.sample_count == 0


def test_write_campaign_diff_report_and_missing_db(tmp_path: Path) -> None:
    base_db = tmp_path / "base.db"
    cand_db = tmp_path / "cand.db"

    _make_db(base_db, peak_edges=100, execs_per_sec=1000.0, crashes=[])
    _make_db(cand_db, peak_edges=150, execs_per_sec=1200.0, crashes=[])

    report = compare_campaigns(base_db, cand_db)

    out_dir = tmp_path / "out"
    md_path, json_path = write_campaign_diff_report(report, out_dir)

    assert md_path == out_dir / "campaign_diff.md"
    assert json_path == out_dir / "campaign_diff.json"
    assert md_path.is_file()
    assert json_path.is_file()
    # Both files must be strictly inside out_dir.
    assert md_path.parent == out_dir
    assert json_path.parent == out_dir

    # Missing DB must raise FileNotFoundError.
    with pytest.raises(FileNotFoundError):
        load_campaign_snapshot(tmp_path / "does_not_exist.db")
