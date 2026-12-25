"""Persistent SQLite Crash Knowledge Base & Cross-Campaign Deduplication/Regression Tracker.

This module implements a ClusterFuzz-style crash knowledge base backed by SQLite.
It tracks crashes by their signature hash, deduplicates across campaigns, and
detects regressions of previously-fixed crashes. All SQL access uses parameterized
queries exclusively to guarantee zero SQL injection.
"""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

__all__ = [
    "CrashStatus",
    "IngestDisposition",
    "CrashKBEntry",
    "CrashIngestResult",
    "CrashKnowledgeBase",
]

CrashStatus = Literal["OPEN", "FIXED", "REGRESSED", "FALSE_CRASH", "WONTFIX"]
IngestDisposition = Literal["NEW", "DUPLICATE", "REGRESSED", "IGNORED_FALSE_CRASH"]


def _utc_now_iso() -> str:
    """Return the current UTC time as an ISO-8601 string."""
    return datetime.now(UTC).isoformat()


@dataclass(frozen=True)
class CrashKBEntry:
    """A single crash record in the knowledge base."""

    signature_hash: str
    target_name: str
    error_kind: str
    cwe_id: str
    exploitability: str
    cvss_estimate: float
    status: CrashStatus
    first_seen_commit: str
    last_seen_commit: str
    occurrences: int
    pov_sha256: str
    notes: str

    def to_dict(self) -> dict[str, Any]:
        """Return the entry as a plain dictionary."""
        return {
            "signature_hash": self.signature_hash,
            "target_name": self.target_name,
            "error_kind": self.error_kind,
            "cwe_id": self.cwe_id,
            "exploitability": self.exploitability,
            "cvss_estimate": self.cvss_estimate,
            "status": self.status,
            "first_seen_commit": self.first_seen_commit,
            "last_seen_commit": self.last_seen_commit,
            "occurrences": self.occurrences,
            "pov_sha256": self.pov_sha256,
            "notes": self.notes,
        }


@dataclass(frozen=True)
class CrashIngestResult:
    """The result of ingesting a crash into the knowledge base."""

    disposition: IngestDisposition
    entry: CrashKBEntry

    def to_dict(self) -> dict[str, Any]:
        """Return the result as a plain dictionary."""
        return {
            "disposition": self.disposition,
            "entry": self.entry.to_dict(),
        }


def _entry_from_row(row: sqlite3.Row) -> CrashKBEntry:
    """Build a :class:`CrashKBEntry` from a database row."""
    return CrashKBEntry(
        signature_hash=row["signature_hash"],
        target_name=row["target_name"],
        error_kind=row["error_kind"],
        cwe_id=row["cwe_id"],
        exploitability=row["exploitability"],
        cvss_estimate=row["cvss_estimate"],
        status=row["status"],
        first_seen_commit=row["first_seen_commit"],
        last_seen_commit=row["last_seen_commit"],
        occurrences=row["occurrences"],
        pov_sha256=row["pov_sha256"],
        notes=row["notes"],
    )


class CrashKnowledgeBase:
    """A SQLite-backed crash knowledge base and regression tracker."""

    def __init__(self, db_path: Path) -> None:
        """Initialize the knowledge base, creating parent dirs and the schema."""
        self._db_path = Path(db_path)
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS crash_kb (
                    signature_hash TEXT PRIMARY KEY,
                    target_name TEXT NOT NULL,
                    error_kind TEXT NOT NULL,
                    cwe_id TEXT NOT NULL DEFAULT 'CWE-703',
                    exploitability TEXT NOT NULL DEFAULT 'UNKNOWN',
                    cvss_estimate REAL NOT NULL DEFAULT 0.0,
                    status TEXT NOT NULL DEFAULT 'OPEN',
                    first_seen_commit TEXT NOT NULL,
                    last_seen_commit TEXT NOT NULL,
                    occurrences INTEGER NOT NULL DEFAULT 1,
                    pov_sha256 TEXT NOT NULL DEFAULT '',
                    notes TEXT NOT NULL DEFAULT '',
                    updated_at TEXT NOT NULL
                )
                """
            )
            conn.commit()

    def _connect(self) -> sqlite3.Connection:
        """Open a SQLite connection with row access by column name."""
        conn = sqlite3.connect(str(self._db_path))
        conn.row_factory = sqlite3.Row
        return conn

    def ingest_crash(
        self,
        *,
        signature_hash: str,
        target_name: str,
        error_kind: str,
        commit_sha: str,
        cwe_id: str = "CWE-703",
        exploitability: str = "UNKNOWN",
        cvss_estimate: float = 0.0,
        pov_sha256: str = "",
        notes: str = "",
    ) -> CrashIngestResult:
        """Ingest a crash, deduplicating or detecting regressions as needed."""
        now = _utc_now_iso()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM crash_kb WHERE signature_hash = ?",
                (signature_hash,),
            ).fetchone()

            if row is None:
                conn.execute(
                    """
                    INSERT INTO crash_kb (
                        signature_hash, target_name, error_kind, cwe_id,
                        exploitability, cvss_estimate, status,
                        first_seen_commit, last_seen_commit, occurrences,
                        pov_sha256, notes, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, 'OPEN', ?, ?, 1, ?, ?, ?)
                    """,
                    (
                        signature_hash,
                        target_name,
                        error_kind,
                        cwe_id,
                        exploitability,
                        cvss_estimate,
                        commit_sha,
                        commit_sha,
                        pov_sha256,
                        notes,
                        now,
                    ),
                )
                conn.commit()
                entry = self.get_entry(signature_hash)
                assert entry is not None
                return CrashIngestResult(disposition="NEW", entry=entry)

            status = row["status"]
            if status == "FIXED":
                conn.execute(
                    """
                    UPDATE crash_kb
                    SET status = 'REGRESSED',
                        occurrences = occurrences + 1,
                        last_seen_commit = ?,
                        notes = ?,
                        updated_at = ?
                    WHERE signature_hash = ?
                    """,
                    (commit_sha, notes, now, signature_hash),
                )
                conn.commit()
                entry = self.get_entry(signature_hash)
                assert entry is not None
                return CrashIngestResult(disposition="REGRESSED", entry=entry)

            if status == "FALSE_CRASH":
                conn.execute(
                    """
                    UPDATE crash_kb
                    SET occurrences = occurrences + 1,
                        last_seen_commit = ?,
                        notes = ?,
                        updated_at = ?
                    WHERE signature_hash = ?
                    """,
                    (commit_sha, notes, now, signature_hash),
                )
                conn.commit()
                entry = self.get_entry(signature_hash)
                assert entry is not None
                return CrashIngestResult(
                    disposition="IGNORED_FALSE_CRASH", entry=entry
                )

            conn.execute(
                """
                UPDATE crash_kb
                SET occurrences = occurrences + 1,
                    last_seen_commit = ?,
                    notes = ?,
                    updated_at = ?
                WHERE signature_hash = ?
                """,
                (commit_sha, notes, now, signature_hash),
            )
            conn.commit()
            entry = self.get_entry(signature_hash)
            assert entry is not None
            return CrashIngestResult(disposition="DUPLICATE", entry=entry)

    def set_status(
        self,
        signature_hash: str,
        status: CrashStatus,
        *,
        notes: str | None = None,
    ) -> CrashKBEntry | None:
        """Update the status of an existing crash entry."""
        now = _utc_now_iso()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM crash_kb WHERE signature_hash = ?",
                (signature_hash,),
            ).fetchone()
            if row is None:
                return None
            if notes is None:
                conn.execute(
                    """
                    UPDATE crash_kb
                    SET status = ?, updated_at = ?
                    WHERE signature_hash = ?
                    """,
                    (status, now, signature_hash),
                )
            else:
                conn.execute(
                    """
                    UPDATE crash_kb
                    SET status = ?, notes = ?, updated_at = ?
                    WHERE signature_hash = ?
                    """,
                    (status, notes, now, signature_hash),
                )
            conn.commit()
        return self.get_entry(signature_hash)

    def get_entry(self, signature_hash: str) -> CrashKBEntry | None:
        """Return a single crash entry, or ``None`` if it does not exist."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM crash_kb WHERE signature_hash = ?",
                (signature_hash,),
            ).fetchone()
        if row is None:
            return None
        return _entry_from_row(row)

    def list_entries(
        self,
        *,
        status: CrashStatus | None = None,
        target_name: str | None = None,
    ) -> list[CrashKBEntry]:
        """List crash entries, optionally filtered by status and target."""
        clauses: list[str] = []
        params: list[Any] = []
        if status is not None:
            clauses.append("status = ?")
            params.append(status)
        if target_name is not None:
            clauses.append("target_name = ?")
            params.append(target_name)
        where = ""
        if clauses:
            where = "WHERE " + " AND ".join(clauses)
        with self._connect() as conn:
            rows = conn.execute(
                f"SELECT * FROM crash_kb {where} ORDER BY first_seen_commit",
                params,
            ).fetchall()
        return [_entry_from_row(row) for row in rows]

    def summary_report(self) -> dict[str, Any]:
        """Return a summary report of the knowledge base contents."""
        counts_by_status: dict[str, int] = {}
        counts_by_exploitability: dict[str, int] = {}
        total_occurrences = 0
        regressed_signatures: list[str] = []
        with self._connect() as conn:
            status_rows = conn.execute(
                "SELECT status, COUNT(*) AS n FROM crash_kb GROUP BY status"
            ).fetchall()
            for status_row in status_rows:
                counts_by_status[status_row["status"]] = status_row["n"]

            exploit_rows = conn.execute(
                "SELECT exploitability, COUNT(*) AS n "
                "FROM crash_kb GROUP BY exploitability"
            ).fetchall()
            for exploit_row in exploit_rows:
                counts_by_exploitability[exploit_row["exploitability"]] = (
                    exploit_row["n"]
                )

            total = conn.execute(
                "SELECT COALESCE(SUM(occurrences), 0) AS total FROM crash_kb"
            ).fetchone()
            total_occurrences = total["total"]

            regressed = conn.execute(
                "SELECT signature_hash FROM crash_kb WHERE status = 'REGRESSED'"
            ).fetchall()
            regressed_signatures = [r["signature_hash"] for r in regressed]
        return {
            "counts_by_status": counts_by_status,
            "counts_by_exploitability": counts_by_exploitability,
            "total_occurrences": total_occurrences,
            "regressed_signatures": regressed_signatures,
        }

    def to_markdown(self) -> str:
        """Render a Markdown status dashboard for the knowledge base."""
        report = self.summary_report()
        lines: list[str] = ["# Crash Knowledge Base Dashboard", ""]
        lines.append("## Summary")
        lines.append("")
        lines.append("| Metric | Value |")
        lines.append("| --- | --- |")
        lines.append(f"| Total occurrences | {report['total_occurrences']} |")
        lines.append(
            f"| Regressed signatures | {len(report['regressed_signatures'])} |"
        )
        lines.append("")
        lines.append("### Counts by status")
        lines.append("")
        lines.append("| Status | Count |")
        lines.append("| --- | --- |")
        for status in ("OPEN", "FIXED", "REGRESSED", "FALSE_CRASH", "WONTFIX"):
            lines.append(f"| {status} | {report['counts_by_status'].get(status, 0)} |")
        lines.append("")
        lines.append("### Counts by exploitability")
        lines.append("")
        lines.append("| Exploitability | Count |")
        lines.append("| --- | --- |")
        if report["counts_by_exploitability"]:
            for exploitability, count in sorted(
                report["counts_by_exploitability"].items()
            ):
                lines.append(f"| {exploitability} | {count} |")
        else:
            lines.append("| _none_ | 0 |")
        lines.append("")
        lines.append("## Open & Regressed Bugs")
        lines.append("")
        lines.append(
            "| Signature | Target | Error | Status | Occurrences | CVSS |"
        )
        lines.append("| --- | --- | --- | --- | --- | --- |")
        entries = self.list_entries()
        if not entries:
            lines.append("| _none_ | | | | | |")
        else:
            for entry in entries:
                if entry.status not in ("OPEN", "REGRESSED"):
                    continue
                lines.append(
                    f"| `{entry.signature_hash}` | {entry.target_name} | "
                    f"{entry.error_kind} | {entry.status} | "
                    f"{entry.occurrences} | {entry.cvss_estimate} |"
                )
        lines.append("")
        return "\n".join(lines)
