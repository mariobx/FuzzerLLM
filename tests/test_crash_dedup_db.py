"""Deterministic, unmocked tests for ``fuzzer_llm.verification.crash_dedup_db``.

These tests exercise the real :class:`CrashKnowledgeBase` against a temporary
SQLite database (no mocking).  They cover the full lifecycle of a crash
signature (new -> duplicate -> fixed -> regressed), the false-crash ignore
path, the summary/markdown reporting, and SQL-injection safety.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from fuzzer_llm.verification.crash_dedup_db import (
    CrashKnowledgeBase,
)


def _ingest(
    kb: CrashKnowledgeBase,
    signature_hash: str,
    commit_sha: str,
    target_name: str = "target",
    error_kind: str = "AssertionError",
    cwe_id: str = "CWE-703",
    exploitability: str = "UNKNOWN",
    cvss_estimate: float = 0.0,
    pov_sha256: str = "",
    notes: str = "",
) -> None:
    """Helper that ingests a crash and asserts the expected disposition."""
    result = kb.ingest_crash(
        signature_hash=signature_hash,
        target_name=target_name,
        error_kind=error_kind,
        commit_sha=commit_sha,
        cwe_id=cwe_id,
        exploitability=exploitability,
        cvss_estimate=cvss_estimate,
        pov_sha256=pov_sha256,
        notes=notes,
    )
    assert result.disposition == signature_hash  # type: ignore[comparison-overlap]  # noqa: E501


def test_new_duplicate_fixed_and_regressed_lifecycle(tmp_path: Path) -> None:
    """A signature should flow NEW -> DUPLICATE -> FIXED -> REGRESSED."""
    kb = CrashKnowledgeBase(tmp_path / "kb.sqlite3")

    # First sighting: brand new entry.
    result = kb.ingest_crash(
        signature_hash="sig1",
        target_name="target",
        error_kind="AssertionError",
        commit_sha="c1",
    )
    assert result.disposition == "NEW"
    assert result.entry.status == "OPEN"
    assert result.entry.occurrences == 1
    assert result.entry.first_seen_commit == "c1"
    assert result.entry.last_seen_commit == "c1"

    # Second sighting on a later commit: duplicate, occurrence bumped.
    result = kb.ingest_crash(
        signature_hash="sig1",
        target_name="target",
        error_kind="AssertionError",
        commit_sha="c2",
    )
    assert result.disposition == "DUPLICATE"
    assert result.entry.occurrences == 2
    assert result.entry.last_seen_commit == "c2"

    # Mark it fixed with a note.
    entry = kb.set_status("sig1", "FIXED", notes="patched in PR #42")
    assert entry is not None
    assert entry.status == "FIXED"
    assert entry.notes == "patched in PR #42"

    # Re-ingest after the fix: this is a regression.
    result = kb.ingest_crash(
        signature_hash="sig1",
        target_name="target",
        error_kind="AssertionError",
        commit_sha="c3",
    )
    assert result.disposition == "REGRESSED"
    assert result.entry.status == "REGRESSED"
    assert result.entry.occurrences == 3
    assert result.entry.last_seen_commit == "c3"

    # False-crash handling: ingest sig2, mark it FALSE_CRASH, then re-ingest.
    # Re-ingesting an existing FALSE_CRASH signature yields IGNORED_FALSE_CRASH.
    kb.ingest_crash(
        signature_hash="sig2",
        target_name="target",
        error_kind="AssertionError",
        commit_sha="c4",
    )
    kb.set_status("sig2", "FALSE_CRASH")
    result = kb.ingest_crash(
        signature_hash="sig2",
        target_name="target",
        error_kind="AssertionError",
        commit_sha="c5",
    )
    assert result.disposition == "IGNORED_FALSE_CRASH"

    # Reporting: summary counts, JSON serialisation, and markdown content.
    summary = kb.summary_report()
    counts_by_status = summary["counts_by_status"]
    assert counts_by_status["REGRESSED"] == 1
    assert counts_by_status["FALSE_CRASH"] == 1
    assert summary["total_occurrences"] == 5
    assert summary["regressed_signatures"] == ["sig1"]

    # ``json.dumps`` must succeed (guards against non-serialisable values).
    json.dumps(summary)

    markdown = kb.to_markdown()
    assert "REGRESSED" in markdown


def test_sql_injection_payload_safely_parameterized(tmp_path: Path) -> None:
    """Malicious-looking payloads must be stored as data, not executed."""
    kb = CrashKnowledgeBase(tmp_path / "kb.sqlite3")

    malicious_hash = "abc'; DROP TABLE crash_kb; --"
    malicious_target = "foo' OR '1'='1"

    result = kb.ingest_crash(
        signature_hash=malicious_hash,
        target_name=malicious_target,
        error_kind="AssertionError",
        commit_sha="c1",
    )
    assert result.disposition == "NEW"

    # The table must still exist and be queryable.
    conn = sqlite3.connect(str(tmp_path / "kb.sqlite3"))
    try:
        cursor = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='crash_kb'"
        )
        assert cursor.fetchone() is not None
    finally:
        conn.close()

    # The exact record must be retrievable by its (malicious) signature hash.
    entry = kb.get_entry(malicious_hash)
    assert entry is not None
    assert entry.signature_hash == malicious_hash
    assert entry.target_name == malicious_target
    assert entry.first_seen_commit == "c1"
    assert entry.last_seen_commit == "c1"
    assert entry.occurrences == 1
