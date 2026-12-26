"""M679: Offline Campaign CI Gate and PR-Comment Report Generator."""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class CiPolicyThresholds:
    """Thresholds for CI gate evaluation rules."""

    max_critical_crashes: int = 0
    max_high_crashes: int = 0
    min_line_coverage_pct: float = 50.0
    min_stability_pct: float = 90.0
    max_plateau_secs: int = 1800


@dataclass(frozen=True)
class CiGateCheck:
    """A single CI gate rule check result."""

    rule: str
    passed: bool
    severity: str  # "pass", "warn", "fail"
    detail: str

    def to_dict(self) -> dict[str, object]:
        """Serialize to dictionary."""
        return {
            "rule": self.rule,
            "passed": self.passed,
            "severity": self.severity,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class CiGateEvaluation:
    """Full evaluation result for a campaign CI gate check."""

    campaign_id: str
    campaign_name: str
    verdict: str  # "pass", "warn", "fail"
    exit_code: int
    critical_crashes: int
    high_crashes: int
    line_coverage_pct: float
    stability_pct: float
    plateau_secs: int
    checks: tuple[CiGateCheck, ...]
    markdown: str

    def to_dict(self) -> dict[str, object]:
        """Serialize to dictionary."""
        return {
            "campaign_id": self.campaign_id,
            "campaign_name": self.campaign_name,
            "verdict": self.verdict,
            "exit_code": self.exit_code,
            "critical_crashes": self.critical_crashes,
            "high_crashes": self.high_crashes,
            "line_coverage_pct": self.line_coverage_pct,
            "stability_pct": self.stability_pct,
            "plateau_secs": self.plateau_secs,
            "checks": [c.to_dict() for c in self.checks],
            "markdown": self.markdown,
        }


def _open_db(db_path: Path) -> sqlite3.Connection:
    """Open database in strict read-only URI mode."""
    uri = f"file:{db_path.resolve()}?mode=ro"
    return sqlite3.connect(uri, uri=True)


def _get_campaign(
    conn: sqlite3.Connection, campaign_id: str | None
) -> dict[str, Any]:
    """Retrieve campaign row by id or latest."""
    if campaign_id is not None:
        row = conn.execute(
            "SELECT id, name, started_at_ms, ended_at_ms, state, "
            "manifest_json, duration_limit_secs "
            "FROM campaigns WHERE id = ? LIMIT 1",
            (campaign_id,),
        ).fetchone()
    else:
        row = conn.execute(
            "SELECT id, name, started_at_ms, ended_at_ms, state, "
            "manifest_json, duration_limit_secs "
            "FROM campaigns ORDER BY started_at_ms DESC LIMIT 1"
        ).fetchone()
    if row is None:
        msg = f"Campaign not found: {campaign_id!r}"
        raise ValueError(msg)
    return {
        "id": str(row[0]),
        "name": str(row[1]),
        "started_at_ms": row[2],
        "ended_at_ms": row[3],
        "state": str(row[4]),
        "manifest_json": row[5],
        "duration_limit_secs": row[6],
    }


def _count_crashes(
    conn: sqlite3.Connection, campaign_id: str, severity: str
) -> int:
    """Count crashes with a given severity for a campaign."""
    row = conn.execute(
        "SELECT COUNT(*) FROM crashes "
        "WHERE campaign_id = ? AND LOWER(severity) = ?",
        (campaign_id, severity),
    ).fetchone()
    return int(row[0]) if row else 0


def _get_telemetry_metrics(
    conn: sqlite3.Connection, campaign_id: str
) -> tuple[float, int]:
    """Get stability_pct and plateau_secs from latest telemetry."""
    row = conn.execute(
        "SELECT aggregate_json FROM telemetry_snapshots "
        "WHERE campaign_id = ? ORDER BY ts_ms DESC LIMIT 1",
        (campaign_id,),
    ).fetchone()
    if row is None or not row[0]:
        return (100.0, 0)
    try:
        agg = json.loads(row[0]) if isinstance(row[0], str) else row[0]
    except (json.JSONDecodeError, TypeError):
        return (100.0, 0)
    stability_pct = float(agg.get("stability_pct", 100.0))
    plateau_secs = int(agg.get("plateau_secs", 0))
    return (stability_pct, plateau_secs)


def _get_line_coverage_pct(
    conn: sqlite3.Connection, campaign_id: str
) -> float:
    """Compute overall line coverage from latest per-target snapshots."""
    rows = conn.execute(
        "SELECT target_id, coverage_json FROM coverage_snapshots "
        "WHERE campaign_id = ? ORDER BY ts_ms DESC",
        (campaign_id,),
    ).fetchall()
    if not rows:
        return 0.0
    seen: set[str] = set()
    total_covered = 0.0
    total_executable = 0.0
    for target_id, cov_json in rows:
        tid = str(target_id)
        if tid in seen:
            continue
        seen.add(tid)
        try:
            cov = json.loads(cov_json) if isinstance(cov_json, str) else cov_json
        except (json.JSONDecodeError, TypeError):
            continue
        if not isinstance(cov, dict):
            continue
        total_covered += float(cov.get("total_covered_lines", 0))
        total_executable += float(cov.get("total_executable_lines", 0))
    if total_executable <= 0:
        return 0.0
    return (total_covered / total_executable) * 100.0


def _evaluate_rules(
    critical_crashes: int,
    high_crashes: int,
    line_coverage_pct: float,
    stability_pct: float,
    plateau_secs: int,
    thresholds: CiPolicyThresholds,
) -> tuple[CiGateCheck, ...]:
    """Evaluate all 5 CI gate rules."""
    checks: list[CiGateCheck] = []

    # Rule 1: critical crashes (fail)
    passed = critical_crashes <= thresholds.max_critical_crashes
    checks.append(CiGateCheck(
        rule="critical_crashes",
        passed=passed,
        severity="pass" if passed else "fail",
        detail=(
            f"critical_crashes={critical_crashes}, "
            f"max_allowed={thresholds.max_critical_crashes}"
        ),
    ))

    # Rule 2: high crashes (fail)
    passed = high_crashes <= thresholds.max_high_crashes
    checks.append(CiGateCheck(
        rule="high_crashes",
        passed=passed,
        severity="pass" if passed else "fail",
        detail=(
            f"high_crashes={high_crashes}, "
            f"max_allowed={thresholds.max_high_crashes}"
        ),
    ))

    # Rule 3: line coverage (fail)
    passed = line_coverage_pct >= thresholds.min_line_coverage_pct
    checks.append(CiGateCheck(
        rule="line_coverage_pct",
        passed=passed,
        severity="pass" if passed else "fail",
        detail=(
            f"line_coverage_pct={line_coverage_pct:.2f}, "
            f"min_required={thresholds.min_line_coverage_pct:.2f}"
        ),
    ))

    # Rule 4: stability (warn)
    passed = stability_pct >= thresholds.min_stability_pct
    checks.append(CiGateCheck(
        rule="stability_pct",
        passed=passed,
        severity="pass" if passed else "warn",
        detail=(
            f"stability_pct={stability_pct:.2f}, "
            f"min_required={thresholds.min_stability_pct:.2f}"
        ),
    ))

    # Rule 5: plateau (warn)
    passed = plateau_secs <= thresholds.max_plateau_secs
    checks.append(CiGateCheck(
        rule="plateau_secs",
        passed=passed,
        severity="pass" if passed else "warn",
        detail=(
            f"plateau_secs={plateau_secs}, "
            f"max_allowed={thresholds.max_plateau_secs}"
        ),
    ))

    return tuple(checks)


def _render_markdown_table(evaluation_data: dict[str, object]) -> str:
    """Render a clean Markdown table for PR comments."""
    lines: list[str] = []
    lines.append("## CI Gate Report")
    lines.append("")
    lines.append(f"**Campaign:** {evaluation_data['campaign_name']}")
    lines.append(f"**Verdict:** {evaluation_data['verdict']}")
    lines.append("")
    lines.append("| Metric | Value | Threshold | Status |")
    lines.append("|--------|-------|-----------|--------|")
    checks = evaluation_data.get("checks", [])
    for check in checks:
        if isinstance(check, CiGateCheck):
            d = check.to_dict()
        else:
            d = check
        rule = str(d["rule"])
        detail = str(d["detail"])
        passed = bool(d["passed"])
        status = d["severity"]
        # Extract value from detail (e.g., "key=value, max_allowed=...")
        parts = detail.split(", ")
        value_str = parts[0].split("=", 1)[1] if "=" in parts[0] else detail
        threshold_str = parts[1].split("=", 1)[1] if len(parts) > 1 and "=" in parts[1] else "N/A"
        status_label = "PASS" if passed else str(status).upper()
        lines.append(f"| {rule} | {value_str} | {threshold_str} | {status_label} |")
    lines.append("")
    return "\n".join(lines)


def evaluate_campaign_db_gate(
    db_path: Path,
    *,
    campaign_id: str | None = None,
    thresholds: CiPolicyThresholds | None = None,
) -> CiGateEvaluation:
    """Evaluate a campaign against CI gate policy thresholds."""
    if thresholds is None:
        thresholds = CiPolicyThresholds()

    conn = _open_db(db_path)
    try:
        campaign = _get_campaign(conn, campaign_id)
        cid = campaign["id"]

        critical_crashes = _count_crashes(conn, cid, "critical")
        high_crashes = _count_crashes(conn, cid, "high")
        stability_pct, plateau_secs = _get_telemetry_metrics(conn, cid)
        line_coverage_pct = _get_line_coverage_pct(conn, cid)
    finally:
        conn.close()

    checks = _evaluate_rules(
        critical_crashes,
        high_crashes,
        line_coverage_pct,
        stability_pct,
        plateau_secs,
        thresholds,
    )

    # Determine overall verdict and exit code
    has_fail = any(c.severity == "fail" for c in checks)
    has_warn = any(c.severity == "warn" for c in checks)
    if has_fail:
        verdict = "fail"
        exit_code = 1
    elif has_warn:
        verdict = "warn"
        exit_code = 0
    else:
        verdict = "pass"
        exit_code = 0

    eval_dict: dict[str, object] = {
        "campaign_name": campaign["name"],
        "verdict": verdict,
        "checks": checks,
    }
    markdown = _render_markdown_table(eval_dict)

    return CiGateEvaluation(
        campaign_id=cid,
        campaign_name=campaign["name"],
        verdict=verdict,
        exit_code=exit_code,
        critical_crashes=critical_crashes,
        high_crashes=high_crashes,
        line_coverage_pct=line_coverage_pct,
        stability_pct=stability_pct,
        plateau_secs=plateau_secs,
        checks=checks,
        markdown=markdown,
    )