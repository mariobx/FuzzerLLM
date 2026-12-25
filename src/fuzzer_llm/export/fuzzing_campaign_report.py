"""Offline XSS-safe executive + engineering fuzzing campaign report generator."""

from __future__ import annotations

import hashlib
import html
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

__all__ = [
    "CampaignFindingSummary",
    "CampaignReportInput",
    "GeneratedCampaignReport",
    "generate_campaign_report",
]


@dataclass(frozen=True)
class CampaignFindingSummary:
    """A single fuzzing finding with severity metadata."""

    crash_id: str
    target: str
    cwe_id: str
    cvss_score: float
    exploitability: str
    summary: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "crash_id": self.crash_id,
            "target": self.target,
            "cwe_id": self.cwe_id,
            "cvss_score": self.cvss_score,
            "exploitability": self.exploitability,
            "summary": self.summary,
        }


@dataclass(frozen=True)
class CampaignReportInput:
    """Input data for generating a campaign report."""

    campaign_name: str
    sla_verdict: Literal["PASS", "WARN", "BLOCK_RELEASE"]
    total_execs: int
    peak_edges: int
    corpus_size: int
    duration_secs: float
    findings: tuple[CampaignFindingSummary, ...] = ()
    coverage_delta_pct: float | None = None
    statistical_winner: str | None = None
    statistical_p_value: float | None = None
    recommendations: tuple[str, ...] = ()


@dataclass(frozen=True)
class GeneratedCampaignReport:
    """Generated report with Markdown, HTML, and metadata."""

    campaign_name: str
    sla_verdict: str
    markdown: str
    html: str
    sha256_markdown: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "campaign_name": self.campaign_name,
            "sla_verdict": self.sla_verdict,
            "markdown": self.markdown,
            "html": self.html,
            "sha256_markdown": self.sha256_markdown,
        }

    def write(self, out_dir: Path) -> dict[str, Path]:
        out_dir.mkdir(parents=True, exist_ok=True)
        md_path = out_dir / "campaign_report.md"
        html_path = out_dir / "campaign_report.html"
        json_path = out_dir / "campaign_report.json"
        md_path.write_text(self.markdown, encoding="utf-8")
        html_path.write_text(self.html, encoding="utf-8")
        json_path.write_text(
            json.dumps(self.to_dict(), indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        return {"markdown": md_path, "html": html_path, "json": json_path}


def _esc(x: Any) -> str:
    """Escape a value for safe HTML interpolation."""
    return html.escape(str(x), quote=True)


def _md_cell(x: Any) -> str:
    """Escape pipes and collapse newlines for Markdown table cells."""
    s = str(x).replace("|", "\\|")
    s = " ".join(s.split())
    return s


def _verdict_badge(verdict: str) -> str:
    """Return an HTML badge span for the SLA verdict."""
    color = {
        "PASS": "#22c55e",
        "WARN": "#f59e0b",
        "BLOCK_RELEASE": "#ef4444",
    }.get(verdict, "#6b7280")
    return (
        f'<span style="display:inline-block;padding:4px 12px;border-radius:4px;'
        f'background:{color};color:#fff;font-weight:700;font-size:14px;">'
        f"{_esc(verdict)}</span>"
    )


def _build_markdown(data: CampaignReportInput) -> str:
    lines: list[str] = []
    lines.append(f"# {_md_cell(data.campaign_name)}")
    lines.append("")
    lines.append(f"**SLA Verdict:** {_md_cell(data.sla_verdict)}")
    lines.append("")
    lines.append("## Campaign Metrics")
    lines.append("")
    lines.append("| Metric | Value |")
    lines.append("|--------|-------|")
    lines.append(f"| Total Executions | {_md_cell(data.total_execs)} |")
    lines.append(f"| Peak Edges | {_md_cell(data.peak_edges)} |")
    lines.append(f"| Corpus Size | {_md_cell(data.corpus_size)} |")
    lines.append(f"| Duration (s) | {_md_cell(data.duration_secs)} |")
    if data.coverage_delta_pct is not None:
        lines.append(f"| Coverage Delta (%) | {_md_cell(data.coverage_delta_pct)} |")
    lines.append("")

    if data.statistical_winner is not None:
        lines.append("## Statistical Comparison")
        lines.append("")
        lines.append(f"**Winner:** {_md_cell(data.statistical_winner)}")
        if data.statistical_p_value is not None:
            lines.append(f"**P-value:** {_md_cell(data.statistical_p_value)}")
        lines.append("")

    sorted_findings = sorted(data.findings, key=lambda f: (-f.cvss_score, f.crash_id))
    if sorted_findings:
        lines.append("## Findings")
        lines.append("")
        lines.append("| Crash ID | Target | CWE | CVSS | Exploitability | Summary |")
        lines.append("|----------|--------|-----|------|----------------|---------|")
        for f in sorted_findings:
            lines.append(
                f"| {_md_cell(f.crash_id)} | {_md_cell(f.target)} | {_md_cell(f.cwe_id)} "
                f"| {_md_cell(f.cvss_score)} | {_md_cell(f.exploitability)} | {_md_cell(f.summary)} |"
            )
        lines.append("")
    else:
        lines.append("## Findings")
        lines.append("")
        lines.append("No findings recorded.")
        lines.append("")

    if data.recommendations:
        lines.append("## Recommendations")
        lines.append("")
        for i, rec in enumerate(data.recommendations, 1):
            lines.append(f"{i}. {_md_cell(rec)}")
        lines.append("")

    return "\n".join(lines)


def _build_html(data: CampaignReportInput) -> str:
    style = (
        "body{background:#1a1a2e;color:#e2e8f0;font-family:system-ui,sans-serif;"
        "margin:0;padding:24px;}"
        "h1{color:#f8fafc;font-size:24px;margin-bottom:8px;}"
        "h2{color:#cbd5e1;font-size:18px;margin-top:24px;margin-bottom:8px;}"
        "table{border-collapse:collapse;width:100%;margin:8px 0;}"
        "th{background:#16213e;color:#f87171;padding:8px;text-align:left;"
        "border-bottom:2px solid #ef4444;}"
        "td{padding:8px;border-bottom:1px solid #334155;}"
        "tr:hover{background:#1e293b;}"
        ".badge{display:inline-block;padding:4px 12px;border-radius:4px;"
        "font-weight:700;font-size:14px;}"
        ".metric{display:inline-block;background:#16213e;border:1px solid #334155;"
        "border-radius:6px;padding:12px 16px;margin:4px;min-width:140px;text-align:center;}"
        ".metric .val{font-size:20px;font-weight:700;color:#34d399;}"
        ".metric .lbl{font-size:12px;color:#94a3b8;}"
        "ul{padding-left:20px;}"
        "li{margin:4px 0;}"
    )
    parts: list[str] = []
    parts.append("<!DOCTYPE html>")
    parts.append('<html lang="en">')
    parts.append("<head>")
    parts.append('<meta charset="utf-8">')
    parts.append(f"<title>{_esc(data.campaign_name)}</title>")
    parts.append(f"<style>{style}</style>")
    parts.append("</head>")
    parts.append("<body>")
    parts.append(f"<h1>{_esc(data.campaign_name)}</h1>")
    parts.append(f"<p>SLA Verdict: {_verdict_badge(data.sla_verdict)}</p>")
    parts.append("<h2>Campaign Metrics</h2>")
    parts.append('<div style="display:flex;flex-wrap:wrap;gap:8px;">')
    metrics = [
        ("Total Execs", data.total_execs),
        ("Peak Edges", data.peak_edges),
        ("Corpus Size", data.corpus_size),
        ("Duration (s)", data.duration_secs),
    ]
    if data.coverage_delta_pct is not None:
        metrics.append(("Coverage Δ%", data.coverage_delta_pct))
    for label, val in metrics:
        parts.append(
            f'<div class="metric"><div class="val">{_esc(val)}</div>'
            f'<div class="lbl">{_esc(label)}</div></div>'
        )
    parts.append("</div>")

    if data.statistical_winner is not None:
        parts.append("<h2>Statistical Comparison</h2>")
        parts.append(f"<p>Winner: <strong>{_esc(data.statistical_winner)}</strong>")
        if data.statistical_p_value is not None:
            parts.append(f"<p>P-value: {_esc(data.statistical_p_value)}</p>")

    sorted_findings = sorted(data.findings, key=lambda f: (-f.cvss_score, f.crash_id))
    if sorted_findings:
        parts.append("<h2>Findings</h2>")
        parts.append("<table>")
        parts.append(
            "<tr><th>Crash ID</th><th>Target</th><th>CWE</th>"
            "<th>CVSS</th><th>Exploitability</th><th>Summary</th></tr>"
        )
        for f in sorted_findings:
            parts.append(
                f"<tr><td>{_esc(f.crash_id)}</td><td>{_esc(f.target)}</td>"
                f"<td>{_esc(f.cwe_id)}</td><td>{_esc(f.cvss_score)}</td>"
                f"<td>{_esc(f.exploitability)}</td><td>{_esc(f.summary)}</td></tr>"
            )
        parts.append("</table>")
    else:
        parts.append("<h2>Findings</h2>")
        parts.append("<p>No findings recorded.</p>")

    if data.recommendations:
        parts.append("<h2>Recommendations</h2>")
        parts.append("<ul>")
        for rec in data.recommendations:
            parts.append(f"<li>{_esc(rec)}</li>")
        parts.append("</ul>")

    parts.append("</body>")
    parts.append("</html>")
    return "\n".join(parts)


def generate_campaign_report(data: CampaignReportInput) -> GeneratedCampaignReport:
    """Generate a campaign report from the given input data."""
    markdown = _build_markdown(data)
    html_doc = _build_html(data)
    sha = hashlib.sha256(markdown.encode("utf-8")).hexdigest()
    return GeneratedCampaignReport(
        campaign_name=data.campaign_name,
        sla_verdict=data.sla_verdict,
        markdown=markdown,
        html=html_doc,
        sha256_markdown=sha,
    )
