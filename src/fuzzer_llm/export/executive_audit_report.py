"""M295 Executive Security Audit & Campaign Bundle Exporter.

Pure-stdlib, 100% static/offline module that aggregates static codebase
analysis, optional Arena SQLite campaign telemetry, and crash clusters into
a single shareable enterprise-ready Security Audit Bundle (Markdown, JSON,
and zero-CDN XSS-safe HTML).
"""

from __future__ import annotations

import html
import json
import sqlite3
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from fuzzer_llm.ingestion.repo_readiness import assess_repo_readiness
from fuzzer_llm.verification.crash_clusterer import RawCrashInput, cluster_crashes
from fuzzer_llm.verification.stall_detector import profile_sqlite_campaign

__all__ = [
    "AuditBundleReport",
    "build_executive_audit_report",
    "write_executive_audit_bundle",
]


@dataclass
class AuditBundleReport:
    """Aggregated executive security audit bundle."""

    project_name: str
    repo_root: str
    generated_at_utc: str
    readiness_score: int
    readiness_tier: str
    detected_languages: list[str]
    rust_unsafe_sites: int
    top_targets: list[dict[str, Any]]
    campaign_efficiency_score: float | None
    campaign_status: str | None
    total_raw_crashes: int
    unique_crash_clusters: int
    critical_or_high_clusters: int
    clusters: list[dict[str, Any]]
    raw_error_samples: list[str] = field(default_factory=list)
    overall_risk_rating: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "PASS"] = "PASS"
    recommendations: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Serialize the report to a plain dict."""
        return {
            "project_name": self.project_name,
            "repo_root": self.repo_root,
            "generated_at_utc": self.generated_at_utc,
            "readiness_score": self.readiness_score,
            "readiness_tier": self.readiness_tier,
            "detected_languages": list(self.detected_languages),
            "rust_unsafe_sites": self.rust_unsafe_sites,
            "top_targets": [dict(t) for t in self.top_targets],
            "campaign_efficiency_score": self.campaign_efficiency_score,
            "campaign_status": self.campaign_status,
            "total_raw_crashes": self.total_raw_crashes,
            "unique_crash_clusters": self.unique_crash_clusters,
            "critical_or_high_clusters": self.critical_or_high_clusters,
            "clusters": [dict(c) for c in self.clusters],
            "raw_error_samples": list(self.raw_error_samples),
            "overall_risk_rating": self.overall_risk_rating,
            "recommendations": list(self.recommendations),
        }

    def to_markdown(self) -> str:
        """Render the report as a Markdown document."""
        lines: list[str] = []
        lines.append(f"# Security Audit Bundle — {self.project_name}")
        lines.append("")
        lines.append(f"- **Repo root:** `{self.repo_root}`")
        lines.append(f"- **Generated (UTC):** {self.generated_at_utc}")
        lines.append(f"- **Overall risk rating:** **{self.overall_risk_rating}**")
        lines.append("")
        lines.append("## Repo Readiness")
        lines.append("")
        lines.append(f"- Score: **{self.readiness_score}** (tier: {self.readiness_tier})")
        langs = ", ".join(self.detected_languages) if self.detected_languages else "none"
        lines.append(f"- Languages: {langs}")
        lines.append(f"- Rust `unsafe` sites: {self.rust_unsafe_sites}")
        lines.append("")
        if self.top_targets:
            lines.append("### Top Fuzz Targets")
            lines.append("")
            lines.append("| Target | Path |")
            lines.append("|---|---|")
            for t in self.top_targets:
                name = str(t.get("name", t.get("target", "unknown")))
                path = str(t.get("path", t.get("file", "")))
                lines.append(f"| {name} | `{path}` |")
            lines.append("")
        lines.append("## Campaign Telemetry")
        lines.append("")
        if self.campaign_status is not None:
            lines.append(f"- Status: **{self.campaign_status}**")
            if self.campaign_efficiency_score is not None:
                lines.append(f"- Efficiency score: {self.campaign_efficiency_score:.2f}")
        else:
            lines.append("- No campaign telemetry available.")
        lines.append("")
        lines.append("## Crash Clusters")
        lines.append("")
        lines.append(f"- Total raw crashes: {self.total_raw_crashes}")
        lines.append(f"- Unique clusters: {self.unique_crash_clusters}")
        lines.append(f"- Critical/High clusters: {self.critical_or_high_clusters}")
        lines.append("")
        if self.clusters:
            lines.append("| Cluster | Severity | CWE | Count |")
            lines.append("|---|---|---|---|")
            for c in self.clusters:
                cid = str(c.get("cluster_id", ""))
                sev = str(c.get("severity", ""))
                cwe = str(c.get("cwe_id", ""))
                cnt = int(c.get("count", 0))
                lines.append(f"| {cid} | {sev} | {cwe} | {cnt} |")
            lines.append("")
        if self.raw_error_samples:
            lines.append("### Raw Error Samples")
            lines.append("")
            for sample in self.raw_error_samples:
                lines.append(f"- `{sample}`")
            lines.append("")
        lines.append("## Recommendations")
        lines.append("")
        if self.recommendations:
            for i, rec in enumerate(self.recommendations, 1):
                lines.append(f"{i}. {rec}")
        else:
            lines.append("- No additional recommendations.")
        lines.append("")
        return "\n".join(lines)

    def to_html(self) -> str:
        """Render a self-contained dark-mode HTML report (zero CDN, XSS-safe)."""
        esc = lambda v: html.escape(str(v), quote=True)  # noqa: E731
        risk = esc(self.overall_risk_rating)
        risk_color = {
            "CRITICAL": "#ff4d4d",
            "HIGH": "#ff9f43",
            "MEDIUM": "#feca57",
            "LOW": "#48dbfb",
            "PASS": "#1dd1a1",
        }.get(self.overall_risk_rating, "#ffffff")

        langs = ", ".join(esc(lang) for lang in self.detected_languages) or "none"
        targets_rows = ""
        for t in self.top_targets:
            name = esc(t.get("name", t.get("target", "unknown")))
            path = esc(t.get("path", t.get("file", "")))
            targets_rows += f"<tr><td>{name}</td><td><code>{path}</code></td></tr>\n"

        if self.campaign_status is not None:
            status_html = f"<strong>{esc(self.campaign_status)}</strong>"
            eff_html = (
                f"{self.campaign_efficiency_score:.2f}"
                if self.campaign_efficiency_score is not None
                else "n/a"
            )
            campaign_html = f"<li>Status: {status_html}</li><li>Efficiency: {eff_html}</li>"
        else:
            campaign_html = "<li>No campaign telemetry available.</li>"

        clusters_rows = ""
        for c in self.clusters:
            cid = esc(c.get("cluster_id", ""))
            sev = esc(c.get("severity", ""))
            cwe = esc(c.get("cwe_id", ""))
            cnt = esc(c.get("count", 0))
            canonical = esc(c.get("canonical_error", ""))
            error_kind = esc(c.get("error_kind", ""))
            clusters_rows += (
                f"<tr><td>{cid}</td><td>{sev}</td><td>{cwe}</td><td>{cnt}</td>"
                f"<td>{canonical}</td><td>{error_kind}</td></tr>\n"
            )

        raw_samples_html = ""
        if self.raw_error_samples:
            raw_samples_html = "<h3>Raw Error Samples</h3><ul>"
            for sample in self.raw_error_samples:
                raw_samples_html += f"<li><code>{esc(sample)}</code></li>\n"
            raw_samples_html += "</ul>"

        recs_html = ""
        for rec in self.recommendations:
            recs_html += f"<li>{esc(rec)}</li>\n"
        if not recs_html:
            recs_html = "<li>No additional recommendations.</li>"

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Security Audit — {esc(self.project_name)}</title>
<style>
:root{{--bg:#0d1117;--fg:#c9d1d9;--card:#161b22;--border:#30363d;--accent:{risk_color};}}
*{{box-sizing:border-box;margin:0;padding:0}}
body{{background:var(--bg);color:var(--fg);font-family:system-ui,-apple-system,sans-serif;line-height:1.6;padding:2rem}}
h1{{font-size:1.8rem;margin-bottom:.5rem}}
h2{{font-size:1.3rem;margin:1.5rem 0 .5rem;border-bottom:1px solid var(--border);padding-bottom:.3rem}}
h3{{font-size:1.1rem;margin:1rem 0 .4rem}}
.badge{{display:inline-block;padding:.2rem .7rem;border-radius:1rem;font-weight:700;color:#000;background:var(--accent)}}
.card{{background:var(--card);border:1px solid var(--border);border-radius:.5rem;padding:1rem;margin:.5rem 0}}
table{{width:100%;border-collapse:collapse;margin:.5rem 0}}
th,td{{text-align:left;padding:.4rem .6rem;border-bottom:1px solid var(--border)}}
th{{color:var(--accent)}}
code{{background:#21262d;padding:.1rem .3rem;border-radius:.2rem;font-size:.9em}}
ul{{padding-left:1.5rem}}
</style>
</head>
<body>
<h1>Security Audit Bundle — {esc(self.project_name)}</h1>
<p>Repo: <code>{esc(self.repo_root)}</code> &middot; Generated: {esc(self.generated_at_utc)}</p>
<p>Overall Risk: <span class="badge">{risk}</span></p>
<h2>Repo Readiness</h2>
<div class="card">
<ul>
<li>Score: <strong>{self.readiness_score}</strong> (tier: {esc(self.readiness_tier)})</li>
<li>Languages: {langs}</li>
<li>Rust <code>unsafe</code> sites: {self.rust_unsafe_sites}</li>
</ul>
</div>
{f'<h2>Top Fuzz Targets</h2><table><tr><th>Target</th><th>Path</th></tr>{targets_rows}</table>' if targets_rows else ''}
<h2>Campaign Telemetry</h2>
<div class="card"><ul>{campaign_html}</ul></div>
<h2>Crash Clusters</h2>
<div class="card">
<ul>
<li>Total raw crashes: {self.total_raw_crashes}</li>
<li>Unique clusters: {self.unique_crash_clusters}</li>
<li>Critical/High clusters: {self.critical_or_high_clusters}</li>
</ul>
{f'<table><tr><th>Cluster</th><th>Severity</th><th>CWE</th><th>Count</th><th>Canonical Error</th><th>Error Kind</th></tr>{clusters_rows}</table>' if clusters_rows else ''}
{raw_samples_html}
</div>
<h2>Recommendations</h2>
<div class="card"><ul>{recs_html}</ul></div>
</body>
</html>"""


def _compute_risk_rating(
    clusters: list[dict[str, Any]],
    rust_unsafe_sites: int,
    readiness_score: int,
) -> Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "PASS"]:
    """Determine the overall risk rating from clusters and readiness."""
    for c in clusters:
        if c.get("severity") == "critical":
            return "CRITICAL"
    for c in clusters:
        if c.get("severity") == "high":
            return "HIGH"
    if clusters or rust_unsafe_sites > 0 or readiness_score < 50:
        return "MEDIUM"
    if readiness_score >= 80:
        return "PASS"
    return "LOW"


def _build_recommendations(
    readiness_score: int,
    rust_unsafe_sites: int,
    clusters: list[dict[str, Any]],
    campaign_status: str | None,
) -> list[str]:
    """Generate actionable recommendations from the audit data."""
    recs: list[str] = []
    if readiness_score < 50:
        recs.append("Improve repo readiness: add build system config, fuzz targets, and CI integration.")
    if rust_unsafe_sites > 0:
        recs.append(f"Review {rust_unsafe_sites} Rust `unsafe` block(s) for memory-safety risks.")
    for c in clusters:
        sev = c.get("severity", "")
        if sev in ("critical", "high"):
            cwe = c.get("cwe_id", "unknown")
            recs.append(f"Prioritize fix for {sev} cluster {c.get('cluster_id', '')} (CWE-{cwe}).")
    if campaign_status in ("PLATEAU", "DEGRADED"):
        recs.append("Fuzz campaign is stalling — consider new inputs, different targets, or longer runs.")
    if not recs:
        recs.append("No critical issues detected. Maintain current fuzzing cadence.")
    return recs


def build_executive_audit_report(
    repo_root: Path,
    *,
    project_name: str | None = None,
    sqlite_db: Path | None = None,
    max_files: int = 120,
) -> AuditBundleReport:
    """Build the executive audit report from static analysis and optional telemetry."""
    name = project_name or repo_root.name or "unknown-project"
    readiness = assess_repo_readiness(repo_root, max_files=max_files)

    campaign_efficiency: float | None = None
    campaign_status: str | None = None
    raw_crashes: list[RawCrashInput] = []
    raw_error_samples: list[str] = []

    if sqlite_db is not None and sqlite_db.exists():
        try:
            profile = profile_sqlite_campaign(sqlite_db)
            campaign_efficiency = profile.efficiency_score
            campaign_status = profile.status
        except sqlite3.Error:
            campaign_efficiency = None
            campaign_status = None

        try:
            conn = sqlite3.connect(f"file:{sqlite_db}?mode=ro", uri=True)
            try:
                conn.row_factory = sqlite3.Row
                rows = [dict(r) for r in conn.execute("SELECT * FROM crashes").fetchall()]
            finally:
                conn.close()
            for idx, row in enumerate(rows):
                error_kind = str(
                    row.get("error_kind")
                    or row.get("crash_type")
                    or row.get("error")
                    or "unknown"
                )
                raw_error = str(
                    row.get("error")
                    or row.get("raw_error")
                    or row.get("stderr")
                    or row.get("raw_stderr")
                    or ""
                )
                if raw_error:
                    raw_error_samples.append(raw_error)
                raw_crashes.append(
                    RawCrashInput(
                        crash_id=str(row.get("crash_id") or row.get("id") or f"crash-{idx}"),
                        error_kind=error_kind,
                        stack_trace=str(
                            row.get("stack_trace")
                            or row.get("raw_stderr")
                            or row.get("stderr")
                            or row.get("top_frame")
                            or ""
                        ),
                        sanitizer=str(row.get("sanitizer") or "asan"),
                        target_id=str(row.get("target_id") or row.get("worker_id") or "target"),
                        artifact_path=str(row.get("artifact_path") or row.get("pov_path") or ""),
                    )
                )
        except sqlite3.Error:
            raw_crashes = []

    cluster_report = cluster_crashes(raw_crashes)
    clusters_dicts = [c.to_dict() for c in cluster_report.clusters]
    crit_high = sum(1 for c in clusters_dicts if c.get("severity") in ("critical", "high"))

    risk = _compute_risk_rating(clusters_dicts, readiness.rust_unsafe_sites, readiness.readiness_score)
    recs = _build_recommendations(
        readiness.readiness_score,
        readiness.rust_unsafe_sites,
        clusters_dicts,
        campaign_status,
    )

    return AuditBundleReport(
        project_name=name,
        repo_root=str(repo_root),
        generated_at_utc=datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        readiness_score=readiness.readiness_score,
        readiness_tier=readiness.tier,
        detected_languages=list(readiness.detected_languages),
        rust_unsafe_sites=readiness.rust_unsafe_sites,
        top_targets=[dict(t) for t in readiness.top_targets],
        campaign_efficiency_score=campaign_efficiency,
        campaign_status=campaign_status,
        total_raw_crashes=cluster_report.total_raw_crashes,
        unique_crash_clusters=cluster_report.unique_clusters,
        critical_or_high_clusters=crit_high,
        clusters=clusters_dicts,
        raw_error_samples=raw_error_samples,
        overall_risk_rating=risk,
        recommendations=recs,
    )


def write_executive_audit_bundle(report: AuditBundleReport, out_dir: Path) -> dict[str, Path]:
    """Write the audit bundle (md, json, html) strictly inside out_dir."""
    resolved = out_dir.resolve()
    resolved.mkdir(parents=True, exist_ok=True)

    paths: dict[str, Path] = {}
    artifacts: list[tuple[str, str]] = [
        ("audit_report.md", report.to_markdown()),
        ("audit_report.json", json.dumps(report.to_dict(), indent=2, ensure_ascii=False)),
        ("audit_report.html", report.to_html()),
    ]
    for fname, content in artifacts:
        target = resolved / fname
        if not target.is_relative_to(resolved):
            raise ValueError(f"Path escapes out_dir: {target}")
        target.write_text(content, encoding="utf-8")
        paths[fname] = target
    return paths
