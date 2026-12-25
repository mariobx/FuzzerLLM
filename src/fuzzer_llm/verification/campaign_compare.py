"""Compare two FuzzerLLM Arena SQLite telemetry databases and produce a structured diff + executive report."""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from fuzzer_llm.verification.stall_detector import profile_sqlite_campaign


@dataclass
class CampaignSnapshot:
    """A snapshot of a single Arena campaign's telemetry and crash data."""

    label: str
    db_path: str
    sample_count: int
    peak_edges: int
    peak_features: int
    peak_corpus_size: int
    total_execs: int
    avg_execs_per_sec: float
    peak_execs_per_sec: float
    unique_crash_signatures: list[str]
    crash_details: dict[str, dict[str, Any]]
    health_grade: str
    efficiency_score: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "label": self.label,
            "db_path": self.db_path,
            "sample_count": self.sample_count,
            "peak_edges": self.peak_edges,
            "peak_features": self.peak_features,
            "peak_corpus_size": self.peak_corpus_size,
            "total_execs": self.total_execs,
            "avg_execs_per_sec": self.avg_execs_per_sec,
            "peak_execs_per_sec": self.peak_execs_per_sec,
            "unique_crash_signatures": self.unique_crash_signatures,
            "crash_details": self.crash_details,
            "health_grade": self.health_grade,
            "efficiency_score": self.efficiency_score,
        }


@dataclass
class CampaignDiffReport:
    """A diff report comparing a baseline and candidate campaign snapshot."""

    baseline: CampaignSnapshot
    candidate: CampaignSnapshot
    edges_delta: int
    edges_delta_pct: float
    features_delta: int
    avg_execs_per_sec_delta: float
    avg_execs_per_sec_delta_pct: float
    new_crashes: list[str]
    resolved_crashes: list[str]
    persistent_crashes: list[str]
    efficiency_delta: float
    verdict: Literal["IMPROVED", "REGRESSED", "NEUTRAL", "NEW_BUGS_FOUND"]
    summary_bullets: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "baseline": self.baseline.to_dict(),
            "candidate": self.candidate.to_dict(),
            "edges_delta": self.edges_delta,
            "edges_delta_pct": self.edges_delta_pct,
            "features_delta": self.features_delta,
            "avg_execs_per_sec_delta": self.avg_execs_per_sec_delta,
            "avg_execs_per_sec_delta_pct": self.avg_execs_per_sec_delta_pct,
            "new_crashes": self.new_crashes,
            "resolved_crashes": self.resolved_crashes,
            "persistent_crashes": self.persistent_crashes,
            "efficiency_delta": self.efficiency_delta,
            "verdict": self.verdict,
            "summary_bullets": self.summary_bullets,
        }

    def to_markdown(self) -> str:
        lines: list[str] = []
        lines.append("# Campaign Comparison Report")
        lines.append("")
        lines.append(f"**Comparison:** `{self.baseline.label}` vs `{self.candidate.label}`")
        lines.append("")
        lines.append(f"**Verdict:** `{self.verdict}`")
        lines.append("")
        lines.append("## Executive Summary")
        lines.append("")
        for bullet in self.summary_bullets:
            lines.append(f"- {bullet}")
        lines.append("")
        lines.append("## Metrics Comparison")
        lines.append("")
        lines.append(f"| Metric | {self.baseline.label} | {self.candidate.label} | Delta | Delta % |")
        lines.append("|--------|----------|-----------|-------|---------|")
        lines.append(
            f"| Edges | {self.baseline.peak_edges} | {self.candidate.peak_edges} "
            f"| {self.edges_delta:+d} | {self.edges_delta_pct:+.2f}% |"
        )
        lines.append(
            f"| Features | {self.baseline.peak_features} | {self.candidate.peak_features} "
            f"| {self.features_delta:+d} | - |"
        )
        lines.append(
            f"| Avg Exec/s | {self.baseline.avg_execs_per_sec:.2f} | {self.candidate.avg_execs_per_sec:.2f} "
            f"| {self.avg_execs_per_sec_delta:+.2f} | {self.avg_execs_per_sec_delta_pct:+.2f}% |"
        )
        lines.append(
            f"| Peak Corpus | {self.baseline.peak_corpus_size} | {self.candidate.peak_corpus_size} "
            f"| {self.candidate.peak_corpus_size - self.baseline.peak_corpus_size:+d} | - |"
        )
        lines.append(
            f"| Unique Crashes | {len(self.baseline.unique_crash_signatures)} "
            f"| {len(self.candidate.unique_crash_signatures)} "
            f"| {len(self.candidate.unique_crash_signatures) - len(self.baseline.unique_crash_signatures):+d} | - |"
        )
        lines.append(
            f"| Efficiency Score | {self.baseline.efficiency_score:.1f} | {self.candidate.efficiency_score:.1f} "
            f"| {self.efficiency_delta:+.1f} | - |"
        )
        lines.append(
            f"| Health Grade | {self.baseline.health_grade} | {self.candidate.health_grade} | - | - |"
        )
        lines.append("")
        lines.append("## Crash Analysis")
        lines.append("")
        if self.new_crashes:
            lines.append(f"**New Crashes ({len(self.new_crashes)}):**")
            lines.append("")
            for sig in self.new_crashes:
                lines.append(f"- `{sig}`")
            lines.append("")
        if self.resolved_crashes:
            lines.append(f"**Resolved Crashes ({len(self.resolved_crashes)}):**")
            lines.append("")
            for sig in self.resolved_crashes:
                lines.append(f"- `{sig}`")
            lines.append("")
        if self.persistent_crashes:
            lines.append(f"**Persistent Crashes ({len(self.persistent_crashes)}):**")
            lines.append("")
            for sig in self.persistent_crashes:
                lines.append(f"- `{sig}`")
            lines.append("")
        if not self.new_crashes and not self.resolved_crashes and not self.persistent_crashes:
            lines.append("No crashes detected in either campaign.")
            lines.append("")
        return "\n".join(lines)


def _get_table_columns(conn: sqlite3.Connection, table_name: str) -> list[str]:
    """Return column names for a table, or empty list if table doesn't exist."""
    try:
        cursor = conn.execute(f"PRAGMA table_info({table_name})")
        rows = cursor.fetchall()
        return [row[1] for row in rows]
    except sqlite3.OperationalError:
        return []


def _find_column(columns: list[str], candidates: list[str]) -> str | None:
    """Find the first matching column name from a list of candidates."""
    for col in candidates:
        if col in columns:
            return col
    return None


def _load_telemetry_snapshot(
    conn: sqlite3.Connection,
    campaign_id: str | None,
) -> tuple[int, int, int, int, int, float, float]:
    """Load telemetry metrics from the database.

    Returns (sample_count, peak_edges, peak_features, peak_corpus_size,
             total_execs, avg_execs_per_sec, peak_execs_per_sec).
    """
    # Try telemetry_samples first, then telemetry
    table_name = None
    for candidate_table in ("telemetry_samples", "telemetry"):
        cols = _get_table_columns(conn, candidate_table)
        if cols:
            table_name = candidate_table
            break

    if table_name is None:
        return (0, 0, 0, 0, 0, 0.0, 0.0)

    cols = _get_table_columns(conn, table_name)

    # Identify relevant columns
    edges_col = _find_column(cols, ["cov_edges", "edges"])
    features_col = _find_column(cols, ["cov_features", "features"])
    corpus_col = _find_column(cols, ["corpus_size", "corpus_count"])
    execs_col = _find_column(cols, ["execs_total", "execs"])
    eps_col = _find_column(cols, ["execs_per_sec"])
    campaign_col = _find_column(cols, ["campaign_id"])

    # Build query
    select_parts: list[str] = []
    if edges_col:
        select_parts.append(f"MAX({edges_col})")
    if features_col:
        select_parts.append(f"MAX({features_col})")
    if corpus_col:
        select_parts.append(f"MAX({corpus_col})")
    if execs_col:
        select_parts.append(f"SUM({execs_col})")
    if eps_col:
        select_parts.append(f"AVG({eps_col})")
        select_parts.append(f"MAX({eps_col})")

    if not select_parts:
        return (0, 0, 0, 0, 0, 0.0, 0.0)

    # Count query
    count_query = f"SELECT COUNT(*) FROM {table_name}"
    if campaign_col and campaign_id is not None:
        count_query += f" WHERE {campaign_col} = ?"

    count_params: list[Any] = []
    if campaign_col and campaign_id is not None:
        count_params.append(campaign_id)

    cursor = conn.execute(count_query, count_params)
    row = cursor.fetchone()
    sample_count = row[0] if row and row[0] is not None else 0

    if sample_count == 0:
        return (0, 0, 0, 0, 0, 0.0, 0.0)

    # Aggregate query
    agg_query = f"SELECT {', '.join(select_parts)} FROM {table_name}"
    if campaign_col and campaign_id is not None:
        agg_query += f" WHERE {campaign_col} = ?"

    agg_params: list[Any] = []
    if campaign_col and campaign_id is not None:
        agg_params.append(campaign_id)

    cursor = conn.execute(agg_query, agg_params)
    agg_row = cursor.fetchone()

    peak_edges = 0
    peak_features = 0
    peak_corpus_size = 0
    total_execs = 0
    avg_execs_per_sec = 0.0
    peak_execs_per_sec = 0.0

    idx = 0
    if edges_col:
        peak_edges = int(agg_row[idx] or 0)
        idx += 1
    if features_col:
        peak_features = int(agg_row[idx] or 0)
        idx += 1
    if corpus_col:
        peak_corpus_size = int(agg_row[idx] or 0)
        idx += 1
    if execs_col:
        total_execs = int(agg_row[idx] or 0)
        idx += 1
    if eps_col:
        avg_execs_per_sec = float(agg_row[idx] or 0.0)
        idx += 1
        peak_execs_per_sec = float(agg_row[idx] or 0.0)

    return (
        sample_count,
        peak_edges,
        peak_features,
        peak_corpus_size,
        total_execs,
        avg_execs_per_sec,
        peak_execs_per_sec,
    )


def _load_crash_data(
    conn: sqlite3.Connection,
    campaign_id: str | None,
) -> tuple[list[str], dict[str, dict[str, Any]]]:
    """Load crash signatures and details from the database.

    Returns (unique_crash_signatures, crash_details).
    """
    cols = _get_table_columns(conn, "crashes")
    if not cols:
        return ([], {})

    sig_col = _find_column(cols, ["dedup_hash", "signature"])
    error_kind_col = _find_column(cols, ["error_kind", "crash_type"])
    top_frame_col = _find_column(cols, ["top_frame"])
    triage_col = _find_column(cols, ["triage_verdict"])
    campaign_col = _find_column(cols, ["campaign_id"])

    if sig_col is None:
        return ([], {})

    select_parts = [sig_col]
    if error_kind_col:
        select_parts.append(error_kind_col)
    if top_frame_col:
        select_parts.append(top_frame_col)
    if triage_col:
        select_parts.append(triage_col)

    query = f"SELECT {', '.join(select_parts)} FROM crashes"
    params: list[Any] = []
    if campaign_col and campaign_id is not None:
        query += f" WHERE {campaign_col} = ?"
        params.append(campaign_id)

    cursor = conn.execute(query, params)
    rows = cursor.fetchall()

    signatures: list[str] = []
    details: dict[str, dict[str, Any]] = {}

    for row in rows:
        sig = str(row[0])
        if sig not in details:
            signatures.append(sig)
            detail: dict[str, Any] = {}
            idx = 1
            if error_kind_col:
                detail["error_kind"] = str(row[idx]) if row[idx] is not None else ""
                idx += 1
            if top_frame_col:
                detail["top_frame"] = str(row[idx]) if row[idx] is not None else ""
                idx += 1
            if triage_col:
                detail["triage_verdict"] = str(row[idx]) if row[idx] is not None else ""
            details[sig] = detail

    return (signatures, details)


def _compute_health_and_efficiency(
    db_path: Path,
    campaign_id: str | None,
    sample_count: int,
) -> tuple[str, float]:
    """Compute health grade and efficiency score using stall_detector.

    Returns (health_grade, efficiency_score). Falls back to ("N/A", 0.0)
    if no samples exist or profiling fails.
    """
    if sample_count == 0:
        return ("N/A", 0.0)

    try:
        profile = profile_sqlite_campaign(db_path, campaign_id=campaign_id)
        return (profile.status, profile.efficiency_score)
    except Exception:
        return ("N/A", 0.0)


def load_campaign_snapshot(
    db_path: Path,
    *,
    label: str | None = None,
    campaign_id: str | None = None,
) -> CampaignSnapshot:
    """Load a campaign snapshot from an Arena SQLite database.

    Opens the database in read-only mode. Raises FileNotFoundError if the
    database file does not exist. Handles empty databases cleanly.
    """
    if not db_path.exists():
        raise FileNotFoundError(f"Database file not found: {db_path}")

    effective_label = label if label is not None else db_path.stem

    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        (
            sample_count,
            peak_edges,
            peak_features,
            peak_corpus_size,
            total_execs,
            avg_execs_per_sec,
            peak_execs_per_sec,
        ) = _load_telemetry_snapshot(conn, campaign_id)

        unique_crash_signatures, crash_details = _load_crash_data(conn, campaign_id)

        health_grade, efficiency_score = _compute_health_and_efficiency(
            db_path, campaign_id, sample_count
        )
    finally:
        conn.close()

    return CampaignSnapshot(
        label=effective_label,
        db_path=str(db_path),
        sample_count=sample_count,
        peak_edges=peak_edges,
        peak_features=peak_features,
        peak_corpus_size=peak_corpus_size,
        total_execs=total_execs,
        avg_execs_per_sec=avg_execs_per_sec,
        peak_execs_per_sec=peak_execs_per_sec,
        unique_crash_signatures=unique_crash_signatures,
        crash_details=crash_details,
        health_grade=health_grade,
        efficiency_score=efficiency_score,
    )


def compare_campaigns(
    baseline_db: Path,
    candidate_db: Path,
    *,
    baseline_label: str = "baseline",
    candidate_label: str = "candidate",
    baseline_campaign_id: str | None = None,
    candidate_campaign_id: str | None = None,
) -> CampaignDiffReport:
    """Compare two Arena campaign databases and produce a diff report."""
    baseline = load_campaign_snapshot(
        baseline_db, label=baseline_label, campaign_id=baseline_campaign_id
    )
    candidate = load_campaign_snapshot(
        candidate_db, label=candidate_label, campaign_id=candidate_campaign_id
    )

    edges_delta = candidate.peak_edges - baseline.peak_edges
    edges_delta_pct = (
        (edges_delta / baseline.peak_edges * 100.0)
        if baseline.peak_edges > 0
        else 0.0
    )

    features_delta = candidate.peak_features - baseline.peak_features

    avg_execs_per_sec_delta = candidate.avg_execs_per_sec - baseline.avg_execs_per_sec
    avg_execs_per_sec_delta_pct = (
        (avg_execs_per_sec_delta / baseline.avg_execs_per_sec * 100.0)
        if baseline.avg_execs_per_sec > 0
        else 0.0
    )

    baseline_sigs = set(baseline.unique_crash_signatures)
    candidate_sigs = set(candidate.unique_crash_signatures)

    new_crashes = sorted(candidate_sigs - baseline_sigs)
    resolved_crashes = sorted(baseline_sigs - candidate_sigs)
    persistent_crashes = sorted(baseline_sigs & candidate_sigs)

    efficiency_delta = candidate.efficiency_score - baseline.efficiency_score

    # Verdict logic
    if new_crashes:
        verdict: Literal["IMPROVED", "REGRESSED", "NEUTRAL", "NEW_BUGS_FOUND"] = (
            "NEW_BUGS_FOUND"
        )
    elif (
        edges_delta > 0
        or (edges_delta == 0 and len(resolved_crashes) > 0)
        or (edges_delta == 0 and avg_execs_per_sec_delta_pct >= 10.0)
    ):
        verdict = "IMPROVED"
    elif edges_delta < 0 or avg_execs_per_sec_delta_pct <= -15.0:
        verdict = "REGRESSED"
    else:
        verdict = "NEUTRAL"

    # Build summary bullets
    summary_bullets: list[str] = []
    summary_bullets.append(
        f"Edges: {baseline.peak_edges} -> {candidate.peak_edges} "
        f"({edges_delta:+d}, {edges_delta_pct:+.2f}%)"
    )
    summary_bullets.append(
        f"Features: {baseline.peak_features} -> {candidate.peak_features} "
        f"({features_delta:+d})"
    )
    summary_bullets.append(
        f"Avg Exec/s: {baseline.avg_execs_per_sec:.2f} -> {candidate.avg_execs_per_sec:.2f} "
        f"({avg_execs_per_sec_delta:+.2f}, {avg_execs_per_sec_delta_pct:+.2f}%)"
    )
    summary_bullets.append(
        f"Unique Crashes: {len(baseline.unique_crash_signatures)} -> "
        f"{len(candidate.unique_crash_signatures)} "
        f"(+{len(new_crashes)} new, -{len(resolved_crashes)} resolved, "
        f"{len(persistent_crashes)} persistent)"
    )
    summary_bullets.append(
        f"Efficiency Score: {baseline.efficiency_score:.1f} -> "
        f"{candidate.efficiency_score:.1f} ({efficiency_delta:+.1f})"
    )
    summary_bullets.append(
        f"Health Grade: {baseline.health_grade} -> {candidate.health_grade}"
    )

    return CampaignDiffReport(
        baseline=baseline,
        candidate=candidate,
        edges_delta=edges_delta,
        edges_delta_pct=edges_delta_pct,
        features_delta=features_delta,
        avg_execs_per_sec_delta=avg_execs_per_sec_delta,
        avg_execs_per_sec_delta_pct=avg_execs_per_sec_delta_pct,
        new_crashes=new_crashes,
        resolved_crashes=resolved_crashes,
        persistent_crashes=persistent_crashes,
        efficiency_delta=efficiency_delta,
        verdict=verdict,
        summary_bullets=summary_bullets,
    )


def write_campaign_diff_report(
    report: CampaignDiffReport,
    out_dir: Path,
) -> tuple[Path, Path]:
    """Write the campaign diff report as Markdown and JSON files.

    Returns the paths to the written .md and .json files.
    """
    resolved_out_dir = out_dir.resolve()
    resolved_out_dir.mkdir(parents=True, exist_ok=True)

    md_path = resolved_out_dir / "campaign_diff.md"
    json_path = resolved_out_dir / "campaign_diff.json"

    # Verify paths are relative to out_dir
    if not md_path.is_relative_to(resolved_out_dir):
        raise ValueError(f"Markdown path {md_path} is not inside {resolved_out_dir}")
    if not json_path.is_relative_to(resolved_out_dir):
        raise ValueError(f"JSON path {json_path} is not inside {resolved_out_dir}")

    md_path.write_text(report.to_markdown(), encoding="utf-8")

    json_data = report.to_dict()
    json_path.write_text(
        json.dumps(json_data, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )

    return (md_path, json_path)
