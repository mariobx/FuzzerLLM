"""Multi-Campaign Longitudinal Telemetry & Engineering KPI Analytics engine.

This module is a pure-stdlib, fully offline analytics engine that ingests
``CampaignSnapshot`` objects (typically produced by :func:`load_snapshot_from_sqlite`)
and derives longitudinal trend information across multiple fuzzing campaigns.
"""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

__all__ = [
    "CampaignSnapshot",
    "CampaignTrendReport",
    "analyze_campaign_trends",
    "load_snapshot_from_sqlite",
]


@dataclass(frozen=True)
class CampaignSnapshot:
    """A single point-in-time snapshot of a fuzzing campaign's telemetry."""

    label: str
    timestamp: str
    total_execs: int
    duration_secs: float
    peak_edges: int
    unique_crashes: int
    false_crashes: int
    time_to_first_crash_secs: float | None
    execs_per_sec: float

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation of the snapshot."""
        return {
            "label": self.label,
            "timestamp": self.timestamp,
            "total_execs": self.total_execs,
            "duration_secs": self.duration_secs,
            "peak_edges": self.peak_edges,
            "unique_crashes": self.unique_crashes,
            "false_crashes": self.false_crashes,
            "time_to_first_crash_secs": self.time_to_first_crash_secs,
            "execs_per_sec": self.execs_per_sec,
        }


@dataclass(frozen=True)
class CampaignTrendReport:
    """Aggregated longitudinal trend report across multiple campaigns."""

    campaign_count: int
    snapshots: list[CampaignSnapshot]
    edge_delta_first_to_last: int
    edge_growth_pct: float
    total_unique_crashes: int
    mean_time_to_first_crash_secs: float | None
    overall_false_crash_rate_pct: float
    avg_execs_per_sec: float
    coverage_trend: Literal["IMPROVING", "STABLE", "REGRESSING", "INSUFFICIENT_DATA"]
    recommendations: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation of the report."""
        return {
            "campaign_count": self.campaign_count,
            "snapshots": [s.to_dict() for s in self.snapshots],
            "edge_delta_first_to_last": self.edge_delta_first_to_last,
            "edge_growth_pct": self.edge_growth_pct,
            "total_unique_crashes": self.total_unique_crashes,
            "mean_time_to_first_crash_secs": self.mean_time_to_first_crash_secs,
            "overall_false_crash_rate_pct": self.overall_false_crash_rate_pct,
            "avg_execs_per_sec": self.avg_execs_per_sec,
            "coverage_trend": self.coverage_trend,
            "recommendations": list(self.recommendations),
        }

    def to_markdown(self) -> str:
        """Return a Markdown representation of the report, including a table."""
        lines: list[str] = []
        lines.append("# Campaign Trend Report")
        lines.append("")
        lines.append(f"- Campaign count: {self.campaign_count}")
        lines.append(f"- Coverage trend: {self.coverage_trend}")
        lines.append(f"- Edge delta (first to last): {self.edge_delta_first_to_last}")
        lines.append(f"- Edge growth (%): {self.edge_growth_pct:.2f}")
        lines.append(f"- Total unique crashes: {self.total_unique_crashes}")
        mttb = (
            f"{self.mean_time_to_first_crash_secs:.2f}"
            if self.mean_time_to_first_crash_secs is not None
            else "N/A"
        )
        lines.append(f"- Mean time to first crash (secs): {mttb}")
        lines.append(
            f"- Overall false crash rate (%): {self.overall_false_crash_rate_pct:.2f}"
        )
        lines.append(f"- Avg executions per sec: {self.avg_execs_per_sec:.2f}")
        lines.append("")
        lines.append("## Snapshots")
        lines.append("")
        lines.append("| Label | Timestamp | Total Execs | Duration (s) | Peak Edges | Unique Crashes | False Crashes | TTFC (s) | Execs/s |")
        lines.append("| --- | --- | --- | --- | --- | --- | --- | --- | --- |")
        for snap in self.snapshots:
            ttfc = (
                f"{snap.time_to_first_crash_secs:.2f}"
                if snap.time_to_first_crash_secs is not None
                else "N/A"
            )
            lines.append(
                f"| {snap.label} | {snap.timestamp} | {snap.total_execs} | "
                f"{snap.duration_secs:.2f} | {snap.peak_edges} | "
                f"{snap.unique_crashes} | {snap.false_crashes} | {ttfc} | "
                f"{snap.execs_per_sec:.2f} |"
            )
        lines.append("")
        if self.recommendations:
            lines.append("## Recommendations")
            lines.append("")
            for rec in self.recommendations:
                lines.append(f"- {rec}")
            lines.append("")
        return "\n".join(lines)


def _table_exists(conn: sqlite3.Connection, table: str) -> bool:
    """Return ``True`` if ``table`` exists in the database."""
    try:
        row = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)
        ).fetchone()
    except (sqlite3.Error, OSError):
        return False
    return row is not None


def _columns(conn: sqlite3.Connection, table: str) -> list[str]:
    """Return the list of column names for ``table`` via ``PRAGMA table_info``."""
    try:
        rows = conn.execute(f"PRAGMA table_info({table})").fetchall()
    except sqlite3.Error:
        return []
    return [r[1] for r in rows]


def _coerce_int(value: Any) -> int:
    """Coerce a possibly-``None`` value to an ``int``."""
    if value is None:
        return 0
    return int(value)


def _coerce_float(value: Any) -> float:
    """Coerce a possibly-``None`` value to a ``float``."""
    if value is None:
        return 0.0
    return float(value)


def _empty_snapshot(label: str) -> CampaignSnapshot:
    return CampaignSnapshot(
        label=label,
        timestamp="",
        total_execs=0,
        duration_secs=0.0,
        peak_edges=0,
        unique_crashes=0,
        false_crashes=0,
        time_to_first_crash_secs=None,
        execs_per_sec=0.0,
    )


def load_snapshot_from_sqlite(
    db_path: Path, *, label: str | None = None
) -> CampaignSnapshot:
    """Load a :class:`CampaignSnapshot` from a SQLite database.

    The loader inspects the database schema defensively: it never assumes that
    columns exist and never runs ``SUM(*)`` or ``SUM(text_col)`` queries. Missing
    tables or columns yield zero-filled snapshots rather than exceptions.
    """
    resolved_label = label or db_path.stem
    snapshot = _empty_snapshot(resolved_label)

    if not db_path.is_file():
        return snapshot

    try:
        conn = sqlite3.connect(f"file:{db_path.resolve()}?mode=ro", uri=True)
    except (sqlite3.Error, OSError):
        return snapshot

    try:
        if not _table_exists(conn, "campaigns"):
            return snapshot

        campaign_columns = _columns(conn, "campaigns")
        if "id" in campaign_columns:
            query = "SELECT * FROM campaigns ORDER BY id DESC LIMIT 1"
        else:
            query = "SELECT * FROM campaigns LIMIT 1"

        try:
            cursor = conn.execute(query)
        except (sqlite3.Error, OSError):
            return snapshot

        rows = cursor.fetchall()
        if not rows:
            return snapshot

        row = rows[0]
        columns = [d[0] for d in cursor.description] if cursor.description else []
        record = dict(zip(columns, row, strict=False))

        def _get(col: str, default: Any = None) -> Any:
            return record.get(col, default) if col in record else default

        total_execs = _coerce_int(_get("total_execs", 0))
        duration_secs = _coerce_float(_get("duration_secs", 0.0))
        peak_edges = _coerce_int(_get("peak_edges", 0))
        unique_crashes = _coerce_int(_get("unique_crashes", 0))
        false_crashes = _coerce_int(_get("false_crashes", 0))
        ttfc = _get("time_to_first_crash_secs")
        ttfc_value: float | None = _coerce_float(ttfc) if ttfc is not None else None
        ts = _get("timestamp", "")

        if duration_secs > 0:
            execs_per_sec = total_execs / duration_secs
        else:
            execs_per_sec = 0.0

        snapshot = CampaignSnapshot(
            label=resolved_label,
            timestamp=ts if isinstance(ts, str) else "",
            total_execs=total_execs,
            duration_secs=duration_secs,
            peak_edges=peak_edges,
            unique_crashes=unique_crashes,
            false_crashes=false_crashes,
            time_to_first_crash_secs=ttfc_value,
            execs_per_sec=execs_per_sec,
        )

        # Fallback to telemetry tables if totals are still zero.
        if total_execs == 0 or peak_edges == 0:
            telemetry_table = None
            for candidate in ("telemetry_samples", "telemetry"):
                if _table_exists(conn, candidate):
                    telemetry_table = candidate
                    break

            if telemetry_table is not None:
                telemetry_columns = _columns(conn, telemetry_table)
                execs_col = None
                edges_col = None
                if "execs" in telemetry_columns:
                    execs_col = "execs"
                elif "total_execs" in telemetry_columns:
                    execs_col = "total_execs"
                if "edges" in telemetry_columns:
                    edges_col = "edges"
                elif "cov_edges" in telemetry_columns:
                    edges_col = "cov_edges"

                if execs_col is not None and total_execs == 0:
                    try:
                        max_execs = conn.execute(
                            f"SELECT MAX({execs_col}) FROM {telemetry_table}"
                        ).fetchone()
                        total_execs = _coerce_int(max_execs[0]) if max_execs else 0
                    except (sqlite3.Error, OSError):
                        pass

                if edges_col is not None and peak_edges == 0:
                    try:
                        max_edges = conn.execute(
                            f"SELECT MAX({edges_col}) FROM {telemetry_table}"
                        ).fetchone()
                        peak_edges = _coerce_int(max_edges[0]) if max_edges else 0
                    except (sqlite3.Error, OSError):
                        pass

                if duration_secs > 0 and total_execs > 0:
                    execs_per_sec = total_execs / duration_secs
                else:
                    execs_per_sec = (
                        total_execs / duration_secs if duration_secs > 0 else 0.0
                    )

                snapshot = CampaignSnapshot(
                    label=resolved_label,
                    timestamp=snapshot.timestamp,
                    total_execs=total_execs,
                    duration_secs=duration_secs,
                    peak_edges=peak_edges,
                    unique_crashes=snapshot.unique_crashes,
                    false_crashes=snapshot.false_crashes,
                    time_to_first_crash_secs=snapshot.time_to_first_crash_secs,
                    execs_per_sec=execs_per_sec,
                )

        # Fallback to crashes table for crash counts if still zero.
        if unique_crashes == 0 and _table_exists(conn, "crashes"):
            try:
                count_row = conn.execute(
                    "SELECT COUNT(*) FROM crashes"
                ).fetchone()
                unique_crashes = _coerce_int(count_row[0]) if count_row else 0
            except (sqlite3.Error, OSError):
                pass

        if false_crashes == 0 and _table_exists(conn, "crashes"):
            crash_columns = _columns(conn, "crashes")
            false_col: str | None = None
            if "is_false_positive" in crash_columns:
                false_col = "is_false_positive"
            elif "triage_verdict" in crash_columns:
                false_col = "triage_verdict"
            elif "verdict" in crash_columns:
                false_col = "verdict"

            if false_col is not None:
                try:
                    false_row = conn.execute(
                        f"SELECT COUNT(*) FROM crashes WHERE {false_col} = 'likely_false_crash'"
                    ).fetchone()
                    false_crashes = _coerce_int(false_row[0]) if false_row else 0
                except (sqlite3.Error, OSError):
                    pass

        if duration_secs > 0 and total_execs > 0:
            execs_per_sec = total_execs / duration_secs
        else:
            execs_per_sec = (
                total_execs / duration_secs if duration_secs > 0 else 0.0
            )

        snapshot = CampaignSnapshot(
            label=resolved_label,
            timestamp=snapshot.timestamp,
            total_execs=total_execs,
            duration_secs=duration_secs,
            peak_edges=peak_edges,
            unique_crashes=unique_crashes,
            false_crashes=false_crashes,
            time_to_first_crash_secs=snapshot.time_to_first_crash_secs,
            execs_per_sec=execs_per_sec,
        )
    finally:
        conn.close()

    return snapshot


def analyze_campaign_trends(snapshots: list[CampaignSnapshot]) -> CampaignTrendReport:
    """Aggregate a list of :class:`CampaignSnapshot` objects into a trend report."""
    recommendations: list[str] = []

    if not snapshots:
        return CampaignTrendReport(
            campaign_count=0,
            snapshots=[],
            edge_delta_first_to_last=0,
            edge_growth_pct=0.0,
            total_unique_crashes=0,
            mean_time_to_first_crash_secs=None,
            overall_false_crash_rate_pct=0.0,
            avg_execs_per_sec=0.0,
            coverage_trend="INSUFFICIENT_DATA",
            recommendations=["No snapshots available to analyze; collect campaign telemetry."],
        )

    if len(snapshots) < 2:
        first = snapshots[0]
        total_unique_crashes = sum(s.unique_crashes for s in snapshots)
        total_false = sum(s.false_crashes for s in snapshots)
        overall_false_crash_rate_pct = (
            (100.0 * total_false / total_unique_crashes)
            if total_unique_crashes > 0
            else 0.0
        )
        ttfc_values = [
            s.time_to_first_crash_secs for s in snapshots if s.time_to_first_crash_secs is not None
        ]
        mean_ttfc = (sum(ttfc_values) / len(ttfc_values)) if ttfc_values else None
        avg_execs_per_sec = (
            sum(s.execs_per_sec for s in snapshots) / len(snapshots)
        )

        recommendations.append(
            "Collect additional campaign snapshots to establish a reliable trend."
        )
        if overall_false_crash_rate_pct >= 25.0:
            recommendations.append(
                "High false-crash rate detected; refine crash triage to reduce noise."
            )
        if mean_ttfc is None:
            recommendations.append(
                "No crashes observed; document the clean run and continue monitoring."
            )

        return CampaignTrendReport(
            campaign_count=len(snapshots),
            snapshots=list(snapshots),
            edge_delta_first_to_last=0,
            edge_growth_pct=0.0,
            total_unique_crashes=total_unique_crashes,
            mean_time_to_first_crash_secs=mean_ttfc,
            overall_false_crash_rate_pct=overall_false_crash_rate_pct,
            avg_execs_per_sec=avg_execs_per_sec,
            coverage_trend="INSUFFICIENT_DATA",
            recommendations=recommendations,
        )

    first = snapshots[0]
    last = snapshots[-1]
    edge_delta_first_to_last = last.peak_edges - first.peak_edges
    if first.peak_edges > 0:
        edge_growth_pct = (100.0 * edge_delta_first_to_last) / first.peak_edges
    elif last.peak_edges > 0:
        edge_growth_pct = 100.0
    else:
        edge_growth_pct = 0.0

    if edge_growth_pct >= 5.0:
        coverage_trend: Literal["IMPROVING", "STABLE", "REGRESSING", "INSUFFICIENT_DATA"] = (
            "IMPROVING"
        )
    elif edge_growth_pct <= -5.0:
        coverage_trend = "REGRESSING"
    else:
        coverage_trend = "STABLE"

    total_unique_crashes = sum(s.unique_crashes for s in snapshots)
    total_false = sum(s.false_crashes for s in snapshots)
    overall_false_crash_rate_pct = (
        (100.0 * total_false / total_unique_crashes)
        if total_unique_crashes > 0
        else 0.0
    )

    ttfc_values = [
        s.time_to_first_crash_secs
        for s in snapshots
        if s.time_to_first_crash_secs is not None
    ]
    mean_ttfc = (sum(ttfc_values) / len(ttfc_values)) if ttfc_values else None
    avg_execs_per_sec = sum(s.execs_per_sec for s in snapshots) / len(snapshots)

    if coverage_trend == "IMPROVING":
        recommendations.append(
            "Edge coverage is improving; continue current fuzzing strategy."
        )
    elif coverage_trend == "REGRESSING":
        recommendations.append(
            "Edge coverage is regressing; investigate corpus or target regressions."
        )
    else:
        recommendations.append(
            "Edge coverage is stable; consider diversifying inputs to find new paths."
        )

    if overall_false_crash_rate_pct >= 25.0:
        recommendations.append(
            "High false-crash rate detected; refine crash triage to reduce noise."
        )

    if total_unique_crashes > 0:
        recommendations.append(
            "Crashes observed; prioritize triage of the most recent unique crashes."
        )
    elif mean_ttfc is None:
        recommendations.append(
            "No crashes observed; document the clean run and continue monitoring."
        )

    return CampaignTrendReport(
        campaign_count=len(snapshots),
        snapshots=list(snapshots),
        edge_delta_first_to_last=edge_delta_first_to_last,
        edge_growth_pct=edge_growth_pct,
        total_unique_crashes=total_unique_crashes,
        mean_time_to_first_crash_secs=mean_ttfc,
        overall_false_crash_rate_pct=overall_false_crash_rate_pct,
        avg_execs_per_sec=avg_execs_per_sec,
        coverage_trend=coverage_trend,
        recommendations=recommendations,
    )
