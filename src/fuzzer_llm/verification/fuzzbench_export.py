"""M662: FuzzBench-compatible campaign export and time-series evaluator."""

from __future__ import annotations

import csv
import json
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Any

CSV_COLUMNS = (
    "experiment",
    "fuzzer",
    "benchmark",
    "trial_id",
    "time",
    "edges_covered",
    "execs_per_sec",
    "unique_crashes",
)


@dataclass(frozen=True)
class FuzzBenchRow:
    experiment: str
    fuzzer: str
    benchmark: str
    trial_id: int
    time: int
    edges_covered: int
    execs_per_sec: float
    unique_crashes: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "experiment": self.experiment,
            "fuzzer": self.fuzzer,
            "benchmark": self.benchmark,
            "trial_id": self.trial_id,
            "time": self.time,
            "edges_covered": self.edges_covered,
            "execs_per_sec": self.execs_per_sec,
            "unique_crashes": self.unique_crashes,
        }


@dataclass(frozen=True)
class FuzzBenchExportBundle:
    campaign_id: str
    campaign_name: str
    row_count: int
    peak_edges: int
    peak_execs_per_sec: float
    total_unique_crashes: int
    rows: tuple[FuzzBenchRow, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "campaign_id": self.campaign_id,
            "campaign_name": self.campaign_name,
            "row_count": self.row_count,
            "peak_edges": self.peak_edges,
            "peak_execs_per_sec": self.peak_execs_per_sec,
            "total_unique_crashes": self.total_unique_crashes,
            "rows": [row.to_dict() for row in self.rows],
        }


def _connect_readonly(db_path: Path) -> sqlite3.Connection:
    uri = f"file:{db_path.resolve()}?mode=ro"
    conn = sqlite3.connect(uri, uri=True)
    conn.row_factory = sqlite3.Row
    return conn


def _select_campaign(conn: sqlite3.Connection, campaign_id: str | None) -> sqlite3.Row | None:
    if campaign_id is not None:
        return conn.execute(
            "SELECT id, name FROM campaigns WHERE id = ?",
            (campaign_id,),
        ).fetchone()
    return conn.execute(
        "SELECT id, name FROM campaigns ORDER BY started_at_ms DESC, id DESC LIMIT 1"
    ).fetchone()


def _num(value: Any, default: float = 0.0) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _entry_edges(entry: dict[str, Any]) -> int:
    return int(entry.get("cov_edges") or entry.get("edges_covered") or 0)


def load_fuzzbench_bundle(
    db_path: Path,
    *,
    campaign_id: str | None = None,
    fuzzer_name: str = "fuzzerllm-arena",
) -> FuzzBenchExportBundle:
    conn = _connect_readonly(db_path)
    try:
        campaign = _select_campaign(conn, campaign_id)
        if campaign is None:
            return FuzzBenchExportBundle(
                campaign_id=campaign_id or "",
                campaign_name="",
                row_count=0,
                peak_edges=0,
                peak_execs_per_sec=0.0,
                total_unique_crashes=0,
                rows=(),
            )
        cid = str(campaign["id"])
        cname = str(campaign["name"])
        snapshots = conn.execute(
            "SELECT ts_ms, elapsed_secs, aggregate_json FROM telemetry_snapshots "
            "WHERE campaign_id = ? ORDER BY ts_ms ASC, id ASC",
            (cid,),
        ).fetchall()
        crash_rows = conn.execute(
            "SELECT signature, target_id, severity FROM crashes WHERE campaign_id = ?",
            (cid,),
        ).fetchall()
    finally:
        conn.close()

    crash_keys: list[tuple[str, str, str]] = []
    for cr in crash_rows:
        crash_keys.append(
            (str(cr["signature"]), str(cr["target_id"]), str(cr["severity"]))
        )

    rows: list[FuzzBenchRow] = []
    crash_count = 0
    for index, snap in enumerate(snapshots):
        try:
            aggregate = json.loads(snap["aggregate_json"] or "{}")
        except (TypeError, ValueError):
            aggregate = {}
        if not isinstance(aggregate, dict):
            aggregate = {}
        edges = _entry_edges(aggregate)
        eps = _num(aggregate.get("execs_per_sec", aggregate.get("execsps", 0.0)))
        elapsed = int(round(_num(snap["elapsed_secs"], _num(snap["ts_ms"]) / 1000.0)))
        if index < len(crash_keys):
            crash_count += 1
        rows.append(
            FuzzBenchRow(
                experiment=cname,
                fuzzer=fuzzer_name,
                benchmark=cname,
                trial_id=1,
                time=elapsed,
                edges_covered=edges,
                execs_per_sec=eps,
                unique_crashes=crash_count,
            )
        )

    peak_edges = max((r.edges_covered for r in rows), default=0)
    peak_eps = max((r.execs_per_sec for r in rows), default=0.0)
    total_crashes = len(crash_keys)
    if rows and total_crashes > 0:
        last = rows[-1]
        rows[-1] = FuzzBenchRow(
            experiment=last.experiment,
            fuzzer=last.fuzzer,
            benchmark=last.benchmark,
            trial_id=last.trial_id,
            time=last.time,
            edges_covered=last.edges_covered,
            execs_per_sec=last.execs_per_sec,
            unique_crashes=total_crashes,
        )

    return FuzzBenchExportBundle(
        campaign_id=cid,
        campaign_name=cname,
        row_count=len(rows),
        peak_edges=peak_edges,
        peak_execs_per_sec=peak_eps,
        total_unique_crashes=total_crashes,
        rows=tuple(rows),
    )


def _resolve_bundle(
    db_path: Path | FuzzBenchExportBundle,
    *,
    campaign_id: str | None,
    fuzzer_name: str,
) -> FuzzBenchExportBundle:
    if isinstance(db_path, FuzzBenchExportBundle):
        return db_path
    return load_fuzzbench_bundle(
        db_path, campaign_id=campaign_id, fuzzer_name=fuzzer_name
    )


def export_fuzzbench_csv(
    db_path: Path | FuzzBenchExportBundle,
    out_csv: Path,
    *,
    campaign_id: str | None = None,
    fuzzer_name: str = "fuzzerllm-arena",
) -> FuzzBenchExportBundle:
    bundle = _resolve_bundle(
        db_path, campaign_id=campaign_id, fuzzer_name=fuzzer_name
    )
    out_csv = Path(out_csv)
    out_csv.parent.mkdir(parents=True, exist_ok=True)
    with out_csv.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(CSV_COLUMNS))
        writer.writeheader()
        for row in bundle.rows:
            writer.writerow(row.to_dict())
    return bundle


def export_fuzzbench_json(
    db_path: Path | FuzzBenchExportBundle,
    out_json: Path,
    *,
    campaign_id: str | None = None,
    fuzzer_name: str = "fuzzerllm-arena",
) -> FuzzBenchExportBundle:
    bundle = _resolve_bundle(
        db_path, campaign_id=campaign_id, fuzzer_name=fuzzer_name
    )
    out_json = Path(out_json)
    out_json.parent.mkdir(parents=True, exist_ok=True)
    with out_json.open("w", encoding="utf-8") as handle:
        json.dump(bundle.to_dict(), handle, indent=2, sort_keys=True)
    return bundle


def render_fuzzbench_markdown(bundle: FuzzBenchExportBundle) -> str:
    lines: list[str] = []
    lines.append(f"# FuzzBench Export: {bundle.campaign_name or bundle.campaign_id}")
    lines.append("")
    lines.append(f"- Rows: {bundle.row_count}")
    lines.append(f"- Peak edges: {bundle.peak_edges}")
    lines.append(f"- Peak execs/s: {bundle.peak_execs_per_sec:.2f}")
    lines.append(f"- Unique crashes: {bundle.total_unique_crashes}")
    lines.append("")
    lines.append("| Benchmark | Peak Edges | Peak Execs/s | Unique Crashes |")
    lines.append("| --- | --- | --- | --- |")
    grouped: dict[str, list[FuzzBenchRow]] = {}
    for row in bundle.rows:
        grouped.setdefault(row.benchmark, []).append(row)
    for benchmark in sorted(grouped):
        items = grouped[benchmark]
        peak_edges = max((r.edges_covered for r in items), default=0)
        peak_eps = max((r.execs_per_sec for r in items), default=0.0)
        crashes = max((r.unique_crashes for r in items), default=0)
        lines.append(
            f"| {benchmark} | {peak_edges} | {peak_eps:.2f} | {crashes} |"
        )
    return "\n".join(lines)