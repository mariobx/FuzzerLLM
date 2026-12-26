from __future__ import annotations

import contextlib
import hashlib
import json
import math
import sqlite3
from pathlib import Path
from typing import Any

DEFAULT_METRICS: dict[str, float | int | str] = {
    "label": "unknown",
    "cov_edges": 0,
    "execs_per_sec": 0.0,
    "unique_crashes": 0,
    "critical_crashes": 0,
    "stability_pct": 0.0,
}


def load_campaign_metrics(path: Path) -> dict[str, float | int | str]:
    """Loads metrics from a JSON file or a SQLite database."""
    if not path.is_file():
        return DEFAULT_METRICS.copy()

    if path.suffix.lower() == ".json":
        try:
            with path.open("r", encoding="utf-8") as f:
                # Limit read to 4 MiB for safety
                content = f.read(4 * 1024 * 1024)
                parsed = json.loads(content)
                if not isinstance(parsed, dict):
                    return DEFAULT_METRICS.copy()

                # Ensure all required keys exist and are correctly typed
                result: dict[str, float | int | str] = {
                    "label": str(parsed.get("label", "unknown")),
                    "cov_edges": int(parsed.get("cov_edges", 0)),
                    "execs_per_sec": float(parsed.get("execs_per_sec", 0.0)),
                    "unique_crashes": int(parsed.get("unique_crashes", 0)),
                    "critical_crashes": int(parsed.get("critical_crashes", 0)),
                    "stability_pct": float(parsed.get("stability_pct", 0.0)),
                }
                return result
        except (json.JSONDecodeError, OSError):
            return DEFAULT_METRICS.copy()

    if path.suffix.lower() in (".db", ".sqlite", ".sqlite3"):
        conn: sqlite3.Connection | None = None
        try:
            # Use URI mode for read-only connection
            uri = f"file:{path.resolve()}?mode=ro"
            conn = sqlite3.connect(uri, uri=True)
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()

            # 1. Get Telemetry
            telemetry_data: dict[str, float | int | str] = {
                "cov_edges": 0,
                "execs_per_sec": 0.0,
                "stability_pct": 0.0,
            }

            try:
                cursor.execute(
                    "SELECT aggregate_json FROM telemetry_snapshots ORDER BY id DESC LIMIT 1"
                )
                row = cursor.fetchone()
                if row and row["aggregate_json"]:
                    telemetry: dict[str, Any] = {}
                    with contextlib.suppress(json.JSONDecodeError):
                        telemetry = json.loads(row["aggregate_json"])

                    telemetry_data["cov_edges"] = int(telemetry.get("cov_edges", 0))
                    telemetry_data["execs_per_sec"] = float(
                        telemetry.get("execs_per_sec", 0.0)
                    )
                    # Stability calculation logic: stability_pct / (total_execs if total_execs > 0 else 1)
                    # But the spec asks to use aggregate_json directly for stability_pct if present
                    # or compute from total_execs. We follow the instruction: 
                    # inspect aggregate_json for stability_pct / total_execs.
                    total_execs = telemetry.get("total_execs", 0)
                    raw_stability = telemetry.get("stability_pct", 0.0)
                    if total_execs > 0:
                        telemetry_data["stability_pct"] = float(raw_stability) / float(total_execs)
                    else:
                        telemetry_data["stability_pct"] = float(raw_stability)
            except sqlite3.Error:
                pass

            # 2. Get Crash Counts
            crash_counts: dict[str, int] = {"unique": 0, "critical": 0}
            try:
                cursor.execute("SELECT COUNT(DISTINCT signature) as uniq FROM crashes")
                uniq_row = cursor.fetchone()
                if uniq_row:
                    crash_counts["unique"] = uniq_row["uniq"]

                cursor.execute("SELECT COUNT(*) as crit FROM crashes WHERE severity = 'critical'")
                crit_row = cursor.fetchone()
                if crit_row:
                    crash_counts["critical"] = crit_row["crit"]
            except sqlite3.Error:
                pass

            return {
                "label": str(path.name),
                "cov_edges": int(telemetry_data["cov_edges"]),
                "execs_per_sec": float(telemetry_data["execs_per_sec"]),
                "unique_crashes": int(crash_counts["unique"]),
                "critical_crashes": int(crash_counts["critical"]),
                "stability_pct": float(telemetry_data["stability_pct"]),
            }
        except (sqlite3.Error, OSError):
            return DEFAULT_METRICS.copy()
        finally:
            if conn:
                conn.close()

    return DEFAULT_METRICS.copy()


def evaluate_release_gate(
    baseline: dict[str, float | int | str],
    candidate: dict[str, float | int | str],
    max_cov_drop_pct: float = 2.0,
    max_tps_drop_pct: float = 10.0,
) -> dict[str, Any]:
    """Evaluates candidate metrics against baseline to determine release readiness."""
    
    def sanitize(val: Any) -> float:
        if isinstance(val, (int, float)):
            return val if math.isfinite(val) else 0.0
        return 0.0

    b_cov = sanitize(baseline.get("cov_edges", 0))
    c_cov = sanitize(candidate.get("cov_edges", 0))
    b_tps = sanitize(baseline.get("execs_per_sec", 0))
    c_tps = sanitize(candidate.get("execs_per_sec", 0))
    b_stab = sanitize(baseline.get("stability_pct", 0))
    c_stab = sanitize(candidate.get("stability_pct", 0))
    b_crit = int(baseline.get("critical_crashes", 0))
    c_crit = int(candidate.get("critical_crashes", 0))

    # Thresholds
    max_cov_drop = max(0.0, max_cov_drop_pct)
    max_tps_drop = max(0.0, max_tps_drop_pct)

    # Deltas
    cov_delta_pct = ((b_cov - c_cov) / b_cov * 100.0) if b_cov > 0 else 0.0
    tps_delta_pct = ((b_tps - c_tps) / b_tps * 100.0) if b_tps > 0 else 0.0
    stability_delta_pct = c_stab - b_stab
    new_critical_crashes = max(0, c_crit - b_crit)

    rules = []
    verdict_val = "PASS"

    # Rule 1: No new critical crashes
    if new_critical_crashes > 0:
        rules.append("no_new_critical_crashes: FAIL")
        verdict_val = "FAIL"

    # Rule 2: Coverage non-regression
    if cov_delta_pct > max_cov_drop:
        rules.append("coverage_non_regression: FAIL")
        verdict_val = "FAIL"

    # Rule 3: Throughput non-regression
    if tps_delta_pct > max_tps_drop:
        rules.append("throughput_non_regression: WARN")
        if verdict_val != "FAIL":
            verdict_val = "WARN"

    # Rule 4: Stability floor
    if c_stab < 85.0 and b_stab >= 85.0:
        rules.append("stability_floor: WARN")
        if verdict_val != "FAIL":
            verdict_val = "WARN"

    report: dict[str, Any] = {
        "verdict": verdict_val,
        "metrics": {
            "cov_delta_pct": cov_delta_pct,
            "tps_delta_pct": tps_delta_pct,
            "new_critical_crashes": new_critical_crashes,
            "stability_delta_pct": stability_delta_pct,
        },
        "rules_triggered": rules,
        "baseline_label": baseline.get("label", "N/A"),
        "candidate_label": candidate.get("label", "N/A"),
    }

    # Deterministic signature
    payload = {k: v for k, v in report.items() if k != "signature_sha256"}
    canonical_json = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    report["signature_sha256"] = hashlib.sha256(canonical_json.encode("utf-8")).hexdigest()

    return report


def render_release_gate_markdown(report: dict[str, Any]) -> str:
    """Renders the release gate report as a Markdown string."""
    verdict = report["verdict"]
    lines = [
        "# Release Gate Report",
        f"**Verdict: {verdict}**",
        "",
        "| Metric | Baseline | Candidate | Delta |",
        "| :--- | :--- | :--- | :--- |",
    ]

    # This assumes we have access to original metrics via the report or we just show deltas
    # The spec implies rendering the report dict provided.
    # We will focus on the delta summary and the rules.
    m = report["metrics"]
    lines.extend([
        f"| Coverage Delta | - | - | {m['cov_delta_pct']:.2f}% |",
        f"| Throughput Delta | - | - | {m['tps_delta_pct']:.2f}% |",
        f"| New Critical Crashes | - | - | {m['new_critical_crashes']} |",
        f"| Stability Delta | - | - | {m['stability_delta_pct']:.2f}% |",
        "",
        "### Rules Triggered",
    ])

    if not report["rules_triggered"]:
        lines.append("None")
    else:
        for rule in report["rules_triggered"]:
            lines.append(f"- {rule}")

    lines.extend([
        "",
        "---",
        f"**Signature:** `{report['signature_sha256']}`",
    ])

    return "\n".join(lines)