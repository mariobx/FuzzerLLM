"""Module for exporting fuzzer execution results into a standalone HTML report."""

from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any


def render_html_report(run_root_dir: Path) -> str:
    """Generates a self-contained HTML string summarizing the fuzzing run."""
    metadata_path = run_root_dir / "metadata_index.json"
    targets_data: list[dict[str, Any]] = []

    if metadata_path.exists():
        try:
            with metadata_path.open("r", encoding="utf-8") as f:
                index = json.load(f)
                # Expecting index to be a list of target names or dicts with 'name'
                target_names = index if isinstance(index, list) else index.get("targets", [])
                for name in target_names:
                    target_dir = run_root_dir / html.escape(str(name), quote=True)
                    report_dir = target_dir / "reports"
                    
                    q_path = report_dir / "quality_score.json"
                    s_path = report_dir / "static_checks.json"
                    
                    q_data = {}
                    if q_path.exists():
                        with q_path.open("r", encoding="utf-8") as f:
                            q_data = json.load(f)
                    
                    s_data = {}
                    if s_path.exists():
                        with s_path.open("r", encoding="utf-8") as f:
                            s_data = json.load(f)
                    
                    targets_data.append({
                        "name": str(name),
                        "tier": q_data.get("tier", "REJECTED"),
                        "quality": q_data.get("score", 0.0),
                        "language": s_data.get("language", "unknown"),
                        "static_status": s_data.get("status", "unknown"),
                        "oracle_mode": s_data.get("oracle_mode", "none"),
                        "oracle_strength": s_data.get("oracle_strength", 0),
                        "p_level": s_data.get("p_level", 0)
                    })
        except (json.JSONDecodeError, OSError):
            pass

    counts = {"GOLD": 0, "SILVER": 0, "BRONZE": 0, "REJECTED": 0}
    total_quality = 0.0
    for t in targets_data:
        tier = t["tier"]
        if tier in counts:
            counts[tier] += 1
        total_quality += t["quality"]

    avg_quality = total_quality / len(targets_data) if targets_data else 0.0

    rows = ""
    for t in targets_data:
        name = html.escape(t["name"], quote=True)
        tier = html.escape(t["tier"], quote=True)
        lang = html.escape(t["language"], quote=True)
        stat = html.escape(t["static_status"], quote=True)
        mode = html.escape(t["oracle_mode"], quote=True)
        strength = html.escape(str(t["oracle_strength"]), quote=True)
        p_val = max(0, min(100, t["p_level"] * 25))
        p_color = {1: "#ef4444", 2: "#f59e0b", 3: "#3b82f6", 4: "#10b981"}.get(t["p_level"], "#6b7280")

        rows += f"""
        <tr>
            <td>{name}</td>
            <td><span class="badge {tier.lower()}">{tier}</span></td>
            <td>{lang}</td>
            <td>{stat}</td>
            <td>{mode}</td>
            <td>{strength}</td>
            <td>
                <div class="progress-bg">
                    <div class="progress-bar" style="width: {p_val}%; background-color: {p_color};"></div>
                </div>
            </td>
        </tr>"""

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Fuzzing Report</title>
    <style>
        body {{ font-family: sans-serif; background: #111827; color: #f3f4f6; margin: 0; padding: 20px; }}
        .summary {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 15px; margin-bottom: 30px; }}
        .card {{ background: #1f2937; padding: 15px; border-radius: 8px; text-align: center; box-shadow: 0 4px 6px rgba(0,0,0,0.3); }}
        .card h3 {{ margin: 0; font-size: 0.8rem; color: #9ca3af; text-transform: uppercase; }}
        .card p {{ margin: 10px 0 0; font-size: 1.5rem; font-weight: bold; }}
        table {{ width: 100%; border-collapse: collapse; background: #1f2937; border-radius: 8px; overflow: hidden; }}
        th, td {{ padding: 12px; text-align: left; border-bottom: 1px solid #374151; }}
        th {{ background: #374151; color: #e5e7eb; font-size: 0.85rem; }}
        .badge {{ padding: 4px 8px; border-radius: 4px; font-size: 0.75rem; font-weight: bold; }}
        .gold {{ background: #fbbf24; color: #000; }}
        .silver {{ background: #9ca3af; color: #000; }}
        .bronze {{ background: #d97706; color: #fff; }}
        .rejected {{ background: #ef4444; color: #fff; }}
        .progress-bg {{ background: #374151; height: 8px; border-radius: 4px; width: 100px; }}
        .progress-bar {{ height: 100%; border-radius: 4px; transition: width 0.3s; }}
        footer {{ margin-top: 40px; text-align: center; color: #6b7280; font-size: 0.8rem; }}
    </style>
</head>
<body>
    <h1>Fuzzing Execution Summary</h1>
    <div class="summary">
        <div class="card"><h3>Total Targets</h3><p>{len(targets_data)}</p></div>
        <div class="card"><h3>Gold</h3><p>{counts['GOLD']}</p></div>
        <div class="card"><h3>Silver</h3><p>{counts['SILVER']}</p></div>
        <div class="card"><h3>Bronze</h3><p>{counts['BRONZE']}</p></div>
        <div class="card"><h3>Rejected</h3><p>{counts['REJECTED']}</p></div>
        <div class="card"><h3>Avg Quality</h3><p>{avg_quality:.2f}</p></div>
    </div>
    <table>
        <thead>
            <tr>
                <th>Target</th><th>Tier</th><th>Lang</th><th>Static</th><th>Oracle</th><th>Strength</th><th>P-Level</th>
            </tr>
        </thead>
        <tbody>{rows}</tbody>
    </table>
    <footer>Static-only zero-execution report.</footer>
</body>
</html>"""


def write_html_report(run_root_dir: Path, out_path: Path | None = None) -> Path:
    """Writes the HTML report to the specified path or default location."""
    target_path = out_path if out_path else (run_root_dir / "report.html")
    html_content = render_html_report(run_root_dir)
    target_path.write_text(html_content, encoding="utf-8")
    return target_path
