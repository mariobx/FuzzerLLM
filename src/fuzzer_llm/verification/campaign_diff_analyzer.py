"""Cross-Campaign Differential Comparator (M639)."""

from __future__ import annotations

import json
import math
import sqlite3
import statistics
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class CampaignDiffReport:
    """Immutable report comparing two fuzzing campaign snapshots."""

    baseline_id: str
    candidate_id: str
    cov_edge_delta: int
    cov_edge_pct_delta: float
    new_crash_sigs: tuple[str, ...]
    fixed_crash_sigs: tuple[str, ...]
    execs_per_sec_baseline_median: float
    execs_per_sec_candidate_median: float
    mann_whitney_u: float
    mann_whitney_p_approx: float
    verdict: str  # "improved", "regressed", "neutral", "insufficient_data"

    def to_dict(self) -> dict[str, object]:
        """Serialize the report to a plain dictionary."""
        return {
            "baseline_id": self.baseline_id,
            "candidate_id": self.candidate_id,
            "cov_edge_delta": self.cov_edge_delta,
            "cov_edge_pct_delta": self.cov_edge_pct_delta,
            "new_crash_sigs": list(self.new_crash_sigs),
            "fixed_crash_sigs": list(self.fixed_crash_sigs),
            "execs_per_sec_baseline_median": self.execs_per_sec_baseline_median,
            "execs_per_sec_candidate_median": self.execs_per_sec_candidate_median,
            "mann_whitney_u": self.mann_whitney_u,
            "mann_whitney_p_approx": self.mann_whitney_p_approx,
            "verdict": self.verdict,
        }


def mann_whitney_u_test(
    xs: Sequence[float], ys: Sequence[float]
) -> tuple[float, float]:
    """Pure-stdlib exact rank-based Mann-Whitney U with tie handling.

    Uses average ranks for ties and normal approximation for the
    two-sided p-value via ``math.erfc(abs(z) / math.sqrt(2.0))``.
    Returns ``(0.0, 1.0)`` if either sequence is empty or variance is 0.
    """
    n1 = len(xs)
    n2 = len(ys)
    if n1 == 0 or n2 == 0:
        return (0.0, 1.0)

    # Combine and sort with group labels
    combined = [(v, 0) for v in xs] + [(v, 1) for v in ys]
    combined.sort(key=lambda t: t[0])

    # Assign ranks with average tie handling
    ranks: list[float] = [0.0] * len(combined)
    i = 0
    while i < len(combined):
        j = i
        # Find end of tie group
        while j < len(combined) and combined[j][0] == combined[i][0]:
            j += 1
        # Average rank for this tie group (ranks are 1-based)
        avg_rank = (i + 1 + j) / 2.0
        for k in range(i, j):
            ranks[k] = avg_rank
        i = j

    # Sum of ranks for group 1 (xs)
    r1 = sum(ranks[k] for k in range(len(ranks)) if combined[k][1] == 0)

    # U statistics
    u1 = r1 - n1 * (n1 + 1) / 2.0
    u2 = n1 * n2 - u1
    u_stat = min(u1, u2)

    # Normal approximation
    mu = n1 * n2 / 2.0
    # Variance with tie correction
    # Count tie groups
    tie_counts: list[int] = []
    i = 0
    while i < len(combined):
        j = i
        while j < len(combined) and combined[j][0] == combined[i][0]:
            j += 1
        tie_counts.append(j - i)
        i = j

    n = n1 + n2
    tie_correction = sum(t**3 - t for t in tie_counts)
    var = (n1 * n2 / 12.0) * ((n + 1) - tie_correction / (n * (n - 1)))

    if var <= 0.0:
        return (0.0, 1.0)

    # z-score
    z = (u_stat - mu) / math.sqrt(var)
    # Two-sided p-value
    p = math.erfc(abs(z) / math.sqrt(2.0))
    p = max(0.0, min(1.0, p))

    return (float(u_stat), float(p))


def compare_campaign_snapshots(
    baseline: dict[str, Any], candidate: dict[str, Any]
) -> CampaignDiffReport:
    """Compare two campaign snapshot dictionaries and produce a diff report.

    Expects dicts with keys:
      - ``campaign_id: str``
      - ``cov_edges: list[int]`` (or ``max_cov_edges: int``)
      - ``execs_per_sec: list[float]``
      - ``crash_signatures: list[str]``
    """
    baseline_id: str = baseline.get("campaign_id", "")
    candidate_id: str = candidate.get("campaign_id", "")

    # Coverage edges: use max value from list or fallback to max_cov_edges
    base_cov_list: list[int] = baseline.get("cov_edges", [])
    if base_cov_list:
        base_cov = max(base_cov_list)
    else:
        base_cov = baseline.get("max_cov_edges", 0)

    cand_cov_list: list[int] = candidate.get("cov_edges", [])
    if cand_cov_list:
        cand_cov = max(cand_cov_list)
    else:
        cand_cov = candidate.get("max_cov_edges", 0)

    cov_edge_delta = cand_cov - base_cov
    cov_edge_pct_delta = (
        ((cand_cov - base_cov) / base_cov) * 100.0 if base_cov > 0 else 0.0
    )

    # Crash signatures
    base_sigs = set(baseline.get("crash_signatures", []))
    cand_sigs = set(candidate.get("crash_signatures", []))
    new_crash_sigs = tuple(sorted(cand_sigs - base_sigs))
    fixed_crash_sigs = tuple(sorted(base_sigs - cand_sigs))

    # Execs per second
    base_eps: list[float] = baseline.get("execs_per_sec", [])
    cand_eps: list[float] = candidate.get("execs_per_sec", [])

    base_median = statistics.median(base_eps) if base_eps else 0.0
    cand_median = statistics.median(cand_eps) if cand_eps else 0.0

    # Mann-Whitney U test
    u_stat, p_value = mann_whitney_u_test(base_eps, cand_eps)

    # Verdict logic
    both_eps_empty = (not base_eps) and (not cand_eps)
    both_cov_empty = (not base_cov_list and not baseline.get("max_cov_edges", 0)) and (
        not cand_cov_list and not candidate.get("max_cov_edges", 0)
    )

    if both_eps_empty and both_cov_empty:
        verdict = "insufficient_data"
    elif cov_edge_delta > 0:
        verdict = "improved"
    elif cov_edge_delta < 0:
        verdict = "regressed"
    else:
        # cov_edge_delta == 0
        if (
            len(new_crash_sigs) > len(fixed_crash_sigs)
        ) or (
            cand_median > base_median * 1.05
            and p_value < 0.05
        ):
            verdict = "improved"
        elif (
            cand_median < base_median * 0.95
            and p_value < 0.05
        ):
            verdict = "regressed"
        else:
            verdict = "neutral"

    return CampaignDiffReport(
        baseline_id=baseline_id,
        candidate_id=candidate_id,
        cov_edge_delta=cov_edge_delta,
        cov_edge_pct_delta=cov_edge_pct_delta,
        new_crash_sigs=new_crash_sigs,
        fixed_crash_sigs=fixed_crash_sigs,
        execs_per_sec_baseline_median=base_median,
        execs_per_sec_candidate_median=cand_median,
        mann_whitney_u=u_stat,
        mann_whitney_p_approx=p_value,
        verdict=verdict,
    )


def load_campaign_summary_readonly(
    db_path: Path, campaign_id: str | None = None
) -> dict[str, Any]:
    """Load campaign summary from a SQLite database in strict read-only mode.

    Opens the database using ``file:...?mode=ro`` URI mode. If *campaign_id*
    is given, uses that campaign; otherwise picks the latest campaign.
    """
    uri = f"file:{db_path.resolve()}?mode=ro"
    conn = sqlite3.connect(uri, uri=True)
    conn.row_factory = sqlite3.Row
    try:
        cur = conn.cursor()

        # Determine campaign_id
        if campaign_id is None:
            cur.execute(
                "SELECT id FROM campaigns ORDER BY started_at_ms DESC LIMIT 1"
            )
            row = cur.fetchone()
            if row is None:
                return {
                    "campaign_id": "",
                    "cov_edges": [],
                    "execs_per_sec": [],
                    "crash_signatures": [],
                }
            campaign_id = row["id"]

        # Read telemetry_snapshots for coverage and exec rates
        cov_edges: list[int] = []
        execs_per_sec: list[float] = []

        cur.execute(
            "SELECT aggregate_json FROM telemetry_snapshots "
            "WHERE campaign_id = ? ORDER BY ts_ms ASC",
            (campaign_id,),
        )
        for row in cur.fetchall():
            agg_raw = row["aggregate_json"]
            if agg_raw is None:
                continue
            try:
                agg = json.loads(agg_raw) if isinstance(agg_raw, str) else agg_raw
            except (json.JSONDecodeError, TypeError):
                continue
            if not isinstance(agg, dict):
                continue
            ce = agg.get("cov_edges")
            if isinstance(ce, (int, float)):
                cov_edges.append(int(ce))
            eps = agg.get("execs_per_sec")
            if isinstance(eps, (int, float)):
                execs_per_sec.append(float(eps))

        # Read unique crash signatures
        crash_signatures: list[str] = []
        cur.execute(
            "SELECT DISTINCT signature FROM crashes WHERE campaign_id = ?",
            (campaign_id,),
        )
        for row in cur.fetchall():
            sig = row["signature"]
            if sig is not None:
                crash_signatures.append(str(sig))

        return {
            "campaign_id": campaign_id,
            "cov_edges": cov_edges,
            "execs_per_sec": execs_per_sec,
            "crash_signatures": crash_signatures,
        }
    finally:
        conn.close()


def compare_campaign_dbs(
    baseline_db: Path,
    candidate_db: Path,
    baseline_id: str | None = None,
    candidate_id: str | None = None,
) -> CampaignDiffReport:
    """Load two campaign databases in read-only mode and compare them."""
    baseline_snapshot = load_campaign_summary_readonly(baseline_db, baseline_id)
    candidate_snapshot = load_campaign_summary_readonly(candidate_db, candidate_id)
    return compare_campaign_snapshots(baseline_snapshot, candidate_snapshot)