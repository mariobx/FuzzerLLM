import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from fuzzer_llm.verification.false_crash_reducer import analyze_crash_context


@dataclass(frozen=True)
class GateThresholds:
    """Configuration for CI/CD regression gate failure/warning conditions."""

    max_cov_drop_pct: float = 5.0
    max_exec_speed_drop_pct: float = 35.0
    fail_on_new_true_bug: bool = True
    ignore_likely_false_crashes: bool = True


@dataclass(frozen=True)
class CampaignMetrics:
    """Aggregated metrics and crash data for a specific fuzzing campaign."""

    campaign_id: str
    cov_edges: int
    total_execs: int
    execs_per_sec: float
    crashes: list[dict[str, Any]]

    def to_dict(self) -> dict[str, Any]:
        return {
            "campaign_id": self.campaign_id,
            "cov_edges": self.cov_edges,
            "total_execs": self.total_execs,
            "execs_per_sec": self.execs_per_sec,
            "crashes": self.crashes,
        }


@dataclass(frozen=True)
class CiGateDecision:
    """The final verdict of the regression gate comparison."""

    status: Literal["PASS", "WARN", "FAIL"]
    exit_code: int
    cov_delta: int
    cov_delta_pct: float
    exec_speed_delta_pct: float
    new_true_bugs: list[dict[str, Any]]
    filtered_false_crashes: list[dict[str, Any]]
    reasons: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "exit_code": self.exit_code,
            "cov_delta": self.cov_delta,
            "cov_delta_pct": self.cov_delta_pct,
            "exec_speed_delta_pct": self.exec_speed_delta_pct,
            "new_true_bugs": self.new_true_bugs,
            "filtered_false_crashes": self.filtered_false_crashes,
            "reasons": self.reasons,
        }

    def to_markdown(self) -> str:
        """Generates a GitHub PR comment table."""
        header = f"### 🛡️ CI Regression Gate: **{self.status}**\n\n"
        table = (
            "| Metric | Baseline vs Candidate | Delta % |\n"
            "| :--- | :--- | :--- |\n"
            f"| Coverage (Edges) | - | {self.cov_delta_pct:+.2f}% |\n"
            f"| Exec Speed (s/s) | - | {self.exec_speed_delta_pct:+.2f}% |\n\n"
        )
        bug_info = ""
        if self.new_true_bugs:
            bug_info += f"⚠️ **New True Bugs Found:** {len(self.new_true_bugs)}\n"
        if self.filtered_false_crashes:
            bug_info += f"ℹ️ **Filtered False Crashes:** {len(self.filtered_false_crashes)}\n"
        if self.reasons:
            bug_info += "\n**Reasons:**\n- " + "\n- ".join(self.reasons) + "\n"

        return header + table + bug_info


def load_metrics_from_sqlite(db_path: Path, *, campaign_id: str | None = None) -> CampaignMetrics:
    """Loads campaign metrics from an Arena SQLite database."""
    try:
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()

        # 1. Get Telemetry
        query = "SELECT campaign_id, cov_edges, total_execs, execs_per_sec FROM telemetry_snapshots"
        if campaign_id:
            query += " WHERE campaign_id = ?"
        query += " ORDER BY rowid DESC LIMIT 1"

        params = (campaign_id,) if campaign_id else ()
        cursor.execute(query, params)
        row = cursor.fetchone()

        if not row:
            return CampaignMetrics(campaign_id or "unknown", 0, 0, 0.0, [])

        resolved_cid = campaign_id or str(row["campaign_id"])

        # 2. Get Crashes
        crashes = []
        try:
            crash_query = "SELECT * FROM crashes"
            crash_params = ()
            if resolved_cid:
                crash_query += " WHERE campaign_id = ?"
                crash_params = (resolved_cid,)

            cursor.execute(crash_query, crash_params)
            crashes = [dict(r) for r in cursor.fetchall()]
        except sqlite3.Error:
            # If crashes table is missing or schema is incompatible, we don't drop telemetry
            pass

        return CampaignMetrics(
            campaign_id=resolved_cid,
            cov_edges=row["cov_edges"],
            total_execs=row["total_execs"],
            execs_per_sec=row["execs_per_sec"],
            crashes=crashes,
        )
    except sqlite3.Error:
        return CampaignMetrics(campaign_id or "unknown", 0, 0, 0.0, [])
    finally:
        if "conn" in locals():
            conn.close()


def evaluate_ci_gate(
    baseline: CampaignMetrics,
    candidate: CampaignMetrics,
    *,
    thresholds: GateThresholds | None = None,
) -> CiGateDecision:
    """Compares candidate against baseline to determine if CI should pass, warn, or fail."""
    t = thresholds or GateThresholds()
    reasons = []

    # Coverage Delta
    cov_delta = candidate.cov_edges - baseline.cov_edges
    cov_delta_pct = 0.0
    if baseline.cov_edges > 0:
        cov_delta_pct = (cov_delta / baseline.cov_edges) * 100.0

    # Speed Delta
    speed_delta_pct = 0.0
    if baseline.execs_per_sec > 0:
        speed_delta_pct = ((candidate.execs_per_sec - baseline.execs_per_sec) / baseline.execs_per_sec) * 100.0

    # Crash Analysis
    baseline_sigs = {c["signature"] for c in baseline.crashes if "signature" in c}
    new_true_bugs = []
    filtered_false_crashes = []

    for crash in candidate.crashes:
        sig = crash.get("signature")
        if sig and sig in baseline_sigs:
            continue

        if t.ignore_likely_false_crashes and crash.get("false_crash_risk") == "likely_false_crash":
            filtered_false_crashes.append(crash)
            continue

        # Deep analysis via reducer
        verdict = analyze_crash_context(
            stack_trace=crash.get("stack_trace", ""),
            error_kind=crash.get("error_kind", ""),
        )

        if t.ignore_likely_false_crashes and verdict.verdict == "likely_false_crash" or verdict.verdict == "false_crash":
            filtered_false_crashes.append(crash)
        else:
            new_true_bugs.append(crash)

    # Decision Logic
    status: Literal["PASS", "WARN", "FAIL"] = "PASS"
    exit_code = 0

    # Check Failures
    if t.fail_on_new_true_bug and len(new_true_bugs) > 0:
        status = "FAIL"
        exit_code = 1
        reasons.append(f"Detected {len(new_true_bugs)} new true bugs.")

    if baseline.cov_edges > 0 and cov_delta_pct < -t.max_cov_drop_pct:
        status = "FAIL"
        exit_code = 1
        reasons.append(f"Coverage dropped by {abs(cov_delta_pct):.2f}% (threshold: {t.max_cov_drop_pct}%).")

    # Check Warnings (only if not already failed)
    if status != "FAIL":
        if baseline.execs_per_sec > 0 and speed_delta_pct < -t.max_exec_speed_drop_pct:
            status = "WARN"
            reasons.append(f"Execution speed dropped by {abs(speed_delta_pct):.2f}%.")

        if len(filtered_false_crashes) > 0:
            status = "WARN"
            reasons.append(f"Detected {len(filtered_false_crashes)} likely false crashes.")

    return CiGateDecision(
        status=status,
        exit_code=exit_code,
        cov_delta=cov_delta,
        cov_delta_pct=cov_delta_pct,
        exec_speed_delta_pct=speed_delta_pct,
        new_true_bugs=new_true_bugs,
        filtered_false_crashes=filtered_false_crashes,
        reasons=reasons,
    )
