from __future__ import annotations

import sqlite3
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Literal


@dataclass(frozen=True)
class TelemetryPoint:
    elapsed_secs: float
    total_execs: int
    execs_per_sec: float
    cov_edges: int
    corpus_count: int = 0
    rss_mb: float = 0.0


@dataclass(frozen=True)
class CampaignDiagnostic:
    kind: Literal["coverage_plateau", "rss_leak_suspected", "throughput_collapse", "healthy"]
    severity: Literal["info", "warn", "critical"]
    message: str
    recommendation: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class StallProfileReport:
    points_analyzed: int
    duration_secs: float
    edge_velocity_per_min: float
    plateau_secs: float
    rss_slope_mb_per_min: float
    peak_execs_per_sec: float
    recent_execs_per_sec: float
    efficiency_score: float
    status: Literal["HEALTHY", "PLATEAU", "DEGRADED", "INSUFFICIENT_DATA"]
    diagnostics: list[CampaignDiagnostic]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def to_markdown(self) -> str:
        return (
            f"## Fuzzing Stall Profile Report\n"
            f"- **Status**: {self.status}\n"
            f"- **Points Analyzed**: {self.points_analyzed}\n"
            f"- **Duration**: {self.duration_secs:.1f}s\n"
            f"- **Edge Velocity**: {self.edge_velocity_per_min:.2f} edges/min\n"
            f"- **Plateau Duration**: {self.plateau_secs:.1f}s\n"
            f"- **RSS Slope**: {self.rss_slope_mb_per_min:.2f} MB/min\n"
            f"- **Throughput**: {self.recent_execs_per_sec:.1f} exec/s (Peak: {self.peak_execs_per_sec:.1f})\n"
            f"- **Efficiency**: {self.efficiency_score:.1f}%\n"
            f"### Diagnostics\n"
            + "\n".join([f"- **[{d.severity.upper()}]** {d.message} -> *{d.recommendation}*" for d in self.diagnostics])
        )


def analyze_telemetry_series(
    points: list[TelemetryPoint | dict[str, Any]],
    *,
    plateau_threshold_secs: float = 60.0,
    leak_slope_threshold_mb_per_min: float = 10.0,
) -> StallProfileReport:
    processed: list[TelemetryPoint] = []
    for p in points:
        if isinstance(p, dict):
            processed.append(TelemetryPoint(**p))
        else:
            processed.append(p)

    processed.sort(key=lambda x: x.elapsed_secs)

    if len(processed) < 2:
        return StallProfileReport(
            0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, "INSUFFICIENT_DATA", []
        )

    first, last = processed[0], processed[-1]
    duration = last.elapsed_secs - first.elapsed_secs
    duration_min = max(duration / 60.0, 0.001)

    # Edge Velocity & Plateau
    last_edge_increase_time = first.elapsed_secs
    for i in range(1, len(processed)):
        if processed[i].cov_edges > processed[i - 1].cov_edges:
            last_edge_increase_time = processed[i].elapsed_secs

    plateau_secs = last.elapsed_secs - last_edge_increase_time
    edge_gain = last.cov_edges - first.cov_edges
    edge_velocity = edge_gain / duration_min

    # RSS Slope (OLS: slope = sum((x - x_avg)(y - y_avg)) / sum((x - x_avg)^2))
    rss_slope_mb_per_min = 0.0
    if len(processed) >= 2:
        x_vals = [p.elapsed_secs for p in processed]
        y_vals = [p.rss_mb for p in processed]
        x_avg = sum(x_vals) / len(x_vals)
        y_avg = sum(y_vals) / len(y_vals)
        num = sum((x - x_avg) * (y - y_avg) for x, y in zip(x_vals, y_vals, strict=True))
        den = sum((x - x_avg) ** 2 for x in x_vals)
        if den > 0:
            rss_slope_mb_per_min = (num / den) * 60.0

    # Throughput
    peak_execs = max(p.execs_per_sec for p in processed)
    recent_execs = last.execs_per_sec

    # Diagnostics & Status
    diagnostics: list[CampaignDiagnostic] = []
    status: Literal["HEALTHY", "PLATEAU", "DEGRADED"] = "HEALTHY"

    if plateau_secs >= plateau_threshold_secs:
        diagnostics.append(
            CampaignDiagnostic(
                "coverage_plateau",
                "warn",
                f"Coverage plateau detected ({plateau_secs:.1f}s).",
                "Boost G2FUZZ with branch_solver and llvm_cov_feedback.",
            )
        )
        status = "PLATEAU"

    if rss_slope_mb_per_min >= leak_slope_threshold_mb_per_min:
        sev = "critical" if rss_slope_mb_per_min >= 25.0 else "warn"
        diagnostics.append(
            CampaignDiagnostic(
                "rss_leak_suspected",
                sev,
                f"Memory leak suspected ({rss_slope_mb_per_min:.2f} MB/min).",
                "Enable ASan/LSan and implement worker memory caps.",
            )
        )
        status = "DEGRADED"

    if peak_execs > 0 and recent_execs < peak_execs * 0.4:
        diagnostics.append(
            CampaignDiagnostic(
                "throughput_collapse",
                "warn",
                f"Throughput collapsed ({recent_execs:.1f} vs peak {peak_execs:.1f}).",
                "Run corpus_minimizer to prune slow or oversized seeds.",
            )
        )
        if status != "PLATEAU":
            status = "DEGRADED"

    if not diagnostics:
        diagnostics.append(
            CampaignDiagnostic("healthy", "info", "Campaign performing within normal parameters.", "")
        )

    # Efficiency Score (Heuristic: ratio of current execs to peak, scaled)
    eff_score = (recent_execs / peak_execs * 100.0) if peak_execs > 0 else 100.0

    return StallProfileReport(
        points_analyzed=len(processed),
        duration_secs=duration,
        edge_velocity_per_min=edge_velocity,
        plateau_secs=plateau_secs,
        rss_slope_mb_per_min=rss_slope_mb_per_min,
        peak_execs_per_sec=peak_execs,
        recent_execs_per_sec=recent_execs,
        efficiency_score=min(eff_score, 100.0),
        status=status,
        diagnostics=diagnostics,
    )


def profile_sqlite_campaign(db_path: Path, *, campaign_id: str | None = None) -> StallProfileReport:
    points: list[TelemetryPoint] = []
    query = "SELECT elapsed_secs, total_execs, execs_per_sec, cov_edges, corpus_count, rss_mb FROM telemetry_snapshots"
    params: list[Any] = []

    if campaign_id:
        query += " WHERE campaign_id = ?"
        params.append(campaign_id)

    query += " ORDER BY rowid ASC"

    with sqlite3.connect(f"file:{db_path}?mode=ro", uri=True) as conn:
        conn.row_factory = sqlite3.Row
        cursor = conn.execute(query, params)
        for row in cursor:
            points.append(
                TelemetryPoint(
                    elapsed_secs=float(row["elapsed_secs"]),
                    total_execs=int(row["total_execs"]),
                    execs_per_sec=float(row["execs_per_sec"]),
                    cov_edges=int(row["cov_edges"]),
                    corpus_count=int(row["corpus_count"] if row["corpus_count"] is not None else 0),
                    rss_mb=float(row["rss_mb"] if row["rss_mb"] is not None else 0.0),
                )
            )

    return analyze_telemetry_series(points)
