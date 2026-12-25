"""Tests for fuzzer_llm.export.executive_audit_report."""

from __future__ import annotations

import json
import sqlite3
import textwrap
from pathlib import Path

from fuzzer_llm.export.executive_audit_report import (
    build_executive_audit_report,
    write_executive_audit_bundle,
)


def _make_repo_with_c(tmp_path: Path) -> Path:
    """Create a minimal repo with a C file containing memcpy."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "parser.c").write_text(
        textwrap.dedent(
            """\
            #include <string.h>
            void parse(char *buf, size_t n) {
                char out[64];
                memcpy(out, buf, n);
            }
            """
        ),
        encoding="utf-8",
    )
    return repo


def _make_clean_repo(tmp_path: Path) -> Path:
    """Create a clean repo with only a Python file."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "lib.py").write_text(
        textwrap.dedent(
            """\
            def add(a, b):
                return a + b
            """
        ),
        encoding="utf-8",
    )
    return repo


def _make_sqlite_db(tmp_path: Path) -> Path:
    """Create a real SQLite DB with telemetry_snapshots and crashes tables."""
    db_path = tmp_path / "telemetry.db"
    conn = sqlite3.connect(str(db_path))
    cur = conn.cursor()
    cur.execute(
        """\
        CREATE TABLE telemetry_snapshots (
            id INTEGER PRIMARY KEY,
            timestamp TEXT,
            metric TEXT,
            value REAL
        )
        """
    )
    cur.execute(
        """\
        CREATE TABLE crashes (
            id INTEGER PRIMARY KEY,
            timestamp TEXT,
            error TEXT,
            stack_trace TEXT,
            input_hash TEXT
        )
        """
    )
    # Insert a hostile XSS crash error string
    cur.execute(
        "INSERT INTO crashes (timestamp, error, stack_trace, input_hash) VALUES (?, ?, ?, ?)",
        (
            "2024-01-01T00:00:00Z",
            "<script>alert(1)</script> heap-buffer-overflow",
            "frame0: memcpy\nframe1: parse",
            "abc123",
        ),
    )
    cur.execute(
        "INSERT INTO telemetry_snapshots (timestamp, metric, value) VALUES (?, ?, ?)",
        ("2024-01-01T00:00:00Z", "crash_rate", 0.5),
    )
    conn.commit()
    conn.close()
    return db_path


def test_build_and_export_audit_bundle_with_sqlite_crashes(tmp_path: Path) -> None:
    """Build an audit report with SQLite crashes and verify XSS-safe HTML output."""
    repo = _make_repo_with_c(tmp_path)
    db = _make_sqlite_db(tmp_path)

    hostile_project_name = "<img src=x onerror=alert(1)>"
    report = build_executive_audit_report(
        repo,
        project_name=hostile_project_name,
        sqlite_db=db,
    )

    # Verify report fields
    assert report.total_raw_crashes >= 1
    assert report.unique_crash_clusters >= 1
    assert report.overall_risk_rating in {"CRITICAL", "HIGH"}

    # Write the bundle
    out_dir = tmp_path / "out"
    write_executive_audit_bundle(report, out_dir)

    # Assert all three files exist strictly inside out_dir
    md_path = out_dir / "audit_report.md"
    json_path = out_dir / "audit_report.json"
    html_path = out_dir / "audit_report.html"

    assert md_path.is_file(), f"audit_report.md not found at {md_path}"
    assert json_path.is_file(), f"audit_report.json not found at {json_path}"
    assert html_path.is_file(), f"audit_report.html not found at {html_path}"

    # Verify paths are strictly inside out_dir
    assert md_path.resolve().is_relative_to(out_dir.resolve())
    assert json_path.resolve().is_relative_to(out_dir.resolve())
    assert html_path.resolve().is_relative_to(out_dir.resolve())

    # Read HTML and check XSS safety
    html_content = html_path.read_text(encoding="utf-8")

    # The hostile script tag must NOT appear unescaped
    assert "<script>alert(1)</script>" not in html_content, (
        "Unescaped <script>alert(1)</script> found in HTML output"
    )

    # The hostile img tag must NOT appear unescaped
    assert "<img src=x" not in html_content, (
        "Unescaped <img src=x found in HTML output"
    )

    # The escaped version of the script tag MUST be present
    assert "&lt;script&gt;" in html_content, (
        "Escaped &lt;script&gt; not found in HTML output"
    )

    # Zero external CDN links
    assert "https://cdn" not in html_content, (
        "External CDN link found in HTML output"
    )
    assert "<script src=" not in html_content, (
        "External <script src= link found in HTML output"
    )


def test_audit_bundle_without_sqlite_db(tmp_path: Path) -> None:
    """Build an audit report without SQLite DB and verify null-safe fields."""
    repo = _make_clean_repo(tmp_path)

    report = build_executive_audit_report(repo, sqlite_db=None)

    # Without SQLite, campaign efficiency should be None
    assert report.campaign_efficiency_score is None

    # No crashes means zero unique clusters
    assert report.unique_crash_clusters == 0

    # to_dict must be JSON-serializable
    serialized = json.dumps(report.to_dict())
    assert isinstance(serialized, str)
    assert len(serialized) > 0

    # to_markdown must produce non-empty output
    md = report.to_markdown()
    assert isinstance(md, str)
    assert len(md) > 0
