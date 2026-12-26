"""M695: Cross-Target Crash Deduplication and Root-Cause Cluster Exporter."""

from __future__ import annotations

import sqlite3
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path

from fuzzer_llm.verification.sanitizer_log_parser import parse_sanitizer_log

_SEVERITY_ORDER: dict[str, int] = {"critical": 0, "high": 1, "medium": 2, "low": 3}
_CWE_MAP: dict[str, str] = {
    "heap-buffer-overflow": "CWE-122",
    "stack-buffer-overflow": "CWE-121",
    "use-after-free": "CWE-416",
    "double-free": "CWE-415",
    "null-dereference": "CWE-476",
    "integer-overflow": "CWE-190",
    "divide-by-zero": "CWE-369",
    "out-of-bounds-read": "CWE-125",
    "out-of-bounds-write": "CWE-787",
    "memory-leak": "CWE-401",
    "timeout": "CWE-400",
}
_EXPLOIT_TIERS: dict[str, str] = {"critical": "P0", "high": "P1", "medium": "P2", "low": "P3"}


@dataclass(frozen=True)
class CrashClusterSummary:
    """Summary of a deduplicated crash cluster."""

    canonical_signature: str
    sanitizer: str
    error_kind: str
    exploitability_tier: str
    cwe_id: str
    crash_ids: tuple[str, ...]
    affected_targets: tuple[str, ...]
    total_occurrences: int
    top_frame: str

    def to_dict(self) -> dict[str, object]:
        return {
            "canonical_signature": self.canonical_signature,
            "sanitizer": self.sanitizer,
            "error_kind": self.error_kind,
            "exploitability_tier": self.exploitability_tier,
            "cwe_id": self.cwe_id,
            "crash_ids": list(self.crash_ids),
            "affected_targets": list(self.affected_targets),
            "total_occurrences": self.total_occurrences,
            "top_frame": self.top_frame,
        }


@dataclass(frozen=True)
class CrashClusterExportReport:
    """Full export report for crash cluster analysis."""

    campaign_id: str
    raw_crash_rows: int
    unique_clusters: int
    dedup_reduction_pct: float
    clusters: tuple[CrashClusterSummary, ...]
    markdown: str

    def to_dict(self) -> dict[str, object]:
        return {
            "campaign_id": self.campaign_id,
            "raw_crash_rows": self.raw_crash_rows,
            "unique_clusters": self.unique_clusters,
            "dedup_reduction_pct": self.dedup_reduction_pct,
            "clusters": [c.to_dict() for c in self.clusters],
            "markdown": self.markdown,
        }


def _rank_key(summary: CrashClusterSummary) -> tuple[int, int, str]:
    sev = _SEVERITY_ORDER.get(summary.exploitability_tier.lower(), 99)
    return (sev, -summary.total_occurrences, summary.canonical_signature)


def _render_markdown(
    campaign_id: str,
    raw_count: int,
    clusters: tuple[CrashClusterSummary, ...],
    reduction_pct: float,
) -> str:
    lines: list[str] = []
    lines.append(f"# Crash Cluster Triage Report: {campaign_id}")
    lines.append("")
    lines.append(f"**Raw crash rows:** {raw_count}")
    lines.append(f"**Unique clusters:** {len(clusters)}")
    lines.append(f"**Dedup reduction:** {reduction_pct:.1f}%")
    lines.append("")
    lines.append("| # | Signature | Tier | CWE | Error Kind | Targets | Occurrences | Top Frame |")
    lines.append("|---|-----------|------|-----|------------|---------|-------------|-----------|")
    for idx, c in enumerate(clusters, start=1):
        targets = ", ".join(c.affected_targets) if c.affected_targets else "n/a"
        sig = c.canonical_signature[:40]
        frame = c.top_frame[:30] if c.top_frame else "n/a"
        lines.append(
            f"| {idx} | {sig} | {c.exploitability_tier} | {c.cwe_id} "
            f"| {c.error_kind} | {targets} | {c.total_occurrences} | {frame} |"
        )
    lines.append("")
    return "\n".join(lines)


def export_db_crash_clusters(
    db_path: Path, *, campaign_id: str | None = None
) -> CrashClusterExportReport:
    """Read crash data from arena DB, deduplicate, and export cluster report."""
    uri = f"file:{db_path.resolve()}?mode=ro"
    conn = sqlite3.connect(uri, uri=True)
    conn.row_factory = sqlite3.Row
    try:
        if campaign_id is None:
            row = conn.execute(
                "SELECT id FROM campaigns ORDER BY started_at_ms DESC LIMIT 1"
            ).fetchone()
            if row is None:
                raise ValueError("No campaigns found in database")
            campaign_id = str(row["id"])

        rows = conn.execute(
            "SELECT id, campaign_id, signature, target_id, lane_id, host_id, "
            "severity, is_security_impact, error_kind, top_frame, "
            "reproducibility_pct, false_crash_risk, artifact_path, "
            "minimized_path, culprit_commit, stack_trace, "
            "payload_hex_preview, first_seen_ms, count "
            "FROM crashes WHERE campaign_id = ?",
            (campaign_id,),
        ).fetchall()
    finally:
        conn.close()

    raw_count = len(rows)

    # Group rows into clusters by canonical signature or fallback key
    clusters_map: dict[str, list[sqlite3.Row]] = defaultdict(list)
    for row in rows:
        stack_trace = row["stack_trace"] or ""
        parsed = parse_sanitizer_log(stack_trace)
        if parsed.sanitizer != "unknown":
            key = parsed.canonical_signature
        else:
            key = f"{row['error_kind']}:{row['top_frame']}"
        clusters_map[key].append(row)

    # Build summaries
    summaries: list[CrashClusterSummary] = []
    for key, crash_rows in clusters_map.items():
        first_row = crash_rows[0]
        stack_trace = first_row["stack_trace"] or ""
        parsed = parse_sanitizer_log(stack_trace)
        sanitizer = parsed.sanitizer if parsed.sanitizer != "unknown" else "unknown"
        error_kind = first_row["error_kind"] or "unknown"
        severity = first_row["severity"] or "medium"
        tier = _EXPLOIT_TIERS.get(severity.lower(), "P3")
        cwe = _CWE_MAP.get(error_kind.lower(), "CWE-unknown")

        crash_ids = tuple(str(r["id"]) for r in crash_rows)
        targets = tuple(sorted({str(r["target_id"]) for r in crash_rows if r["target_id"]}))
        total_occ = sum(int(r["count"] or 0) for r in crash_rows)
        top_frame = first_row["top_frame"] or ""

        summaries.append(
            CrashClusterSummary(
                canonical_signature=key,
                sanitizer=sanitizer,
                error_kind=error_kind,
                exploitability_tier=tier,
                cwe_id=cwe,
                crash_ids=crash_ids,
                affected_targets=targets,
                total_occurrences=total_occ,
                top_frame=top_frame,
            )
        )

    # Sort by severity rank, then occurrences desc, then signature
    summaries.sort(key=_rank_key)
    clusters_tuple = tuple(summaries)

    unique_clusters = len(clusters_tuple)
    if raw_count > 0:
        reduction_pct = ((raw_count - unique_clusters) / raw_count) * 100.0
    else:
        reduction_pct = 0.0

    md = _render_markdown(campaign_id, raw_count, clusters_tuple, reduction_pct)

    return CrashClusterExportReport(
        campaign_id=campaign_id,
        raw_crash_rows=raw_count,
        unique_clusters=unique_clusters,
        dedup_reduction_pct=round(reduction_pct, 1),
        clusters=clusters_tuple,
        markdown=md,
    )