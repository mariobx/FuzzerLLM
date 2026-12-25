"""SARIF 2.1.0 -> GitHub PR Markdown comment formatter (pure stdlib, XSS-safe)."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Literal

__all__ = ["PrFindingRow", "PrCommentReport", "format_sarif_pr_comment"]

_SEVERITY_RANK: dict[str, int] = {
    "CRITICAL": 0,
    "HIGH": 1,
    "MEDIUM": 2,
    "LOW": 3,
    "INFO": 4,
}

_LEVEL_MAP: dict[str, str] = {
    "error": "HIGH",
    "warning": "MEDIUM",
    "note": "LOW",
}

_TAG_RE = re.compile(r"<[^>]*>")
_WS_RE = re.compile(r"\s+")


def _sanitize(value: str, *, cap: int = 200) -> str:
    """Strip HTML tags, escape pipes, collapse newlines, cap length."""
    if not value:
        return ""
    s = _TAG_RE.sub("", value)
    s = s.replace("|", "\\|")
    s = s.replace("\r", " ").replace("\n", " ")
    s = _WS_RE.sub(" ", s).strip()
    if len(s) > cap:
        s = s[: cap - 1] + "…"
    return s


@dataclass(frozen=True)
class PrFindingRow:
    """One sanitized SARIF finding row for the PR comment table."""

    rule_id: str
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    cwe_id: str
    cvss_score: float
    file_path: str
    line: int
    message: str
    exploitability: str = "UNKNOWN"

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "cwe_id": self.cwe_id,
            "cvss_score": self.cvss_score,
            "file_path": self.file_path,
            "line": self.line,
            "message": self.message,
            "exploitability": self.exploitability,
        }


@dataclass(frozen=True)
class PrCommentReport:
    """Aggregated PR comment payload with pre-rendered Markdown."""

    verdict: Literal["PASS", "WARN", "BLOCK_RELEASE"]
    total_findings: int
    critical_high_count: int
    coverage_delta_pct: float | None
    findings: list[PrFindingRow]
    markdown: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "verdict": self.verdict,
            "total_findings": self.total_findings,
            "critical_high_count": self.critical_high_count,
            "coverage_delta_pct": self.coverage_delta_pct,
            "findings": [f.to_dict() for f in self.findings],
            "markdown": self.markdown,
        }


def _parse_findings(sarif: dict[str, Any]) -> list[PrFindingRow]:
    rows: list[PrFindingRow] = []
    for run in sarif.get("runs", []):
        if not isinstance(run, dict):
            continue
        for result in run.get("results", []):
            if not isinstance(result, dict):
                continue
            rule_id = _sanitize(str(result.get("ruleId", "")), cap=64)
            level = str(result.get("level", "note")).lower()
            severity: str = _LEVEL_MAP.get(level, "LOW")
            message = _sanitize(str(result.get("message", {}).get("text", "")), cap=200)

            file_path = ""
            line = 0
            locations = result.get("locations", [])
            if locations and isinstance(locations[0], dict):
                phys = locations[0].get("physicalLocation", {})
                if isinstance(phys, dict):
                    artifact = phys.get("artifactLocation", {})
                    if isinstance(artifact, dict):
                        file_path = _sanitize(str(artifact.get("uri", "")), cap=120)
                    region = phys.get("region", {})
                    if isinstance(region, dict):
                        line = int(region.get("startLine", 0) or 0)

            props = result.get("properties", {})
            if not isinstance(props, dict):
                props = {}
            cwe_id = _sanitize(str(props.get("cwe_id", props.get("cwe", ""))), cap=32)
            cvss_score = float(props.get("cvss_estimate", props.get("cvss", 0.0)) or 0.0)
            exploitability = _sanitize(str(props.get("exploitability", "UNKNOWN")), cap=32)

            if cvss_score >= 9.0 or exploitability == "EXPLOITABLE":
                severity = "CRITICAL"

            rows.append(
                PrFindingRow(
                    rule_id=rule_id,
                    severity=severity,  # type: ignore[arg-type]
                    cwe_id=cwe_id,
                    cvss_score=cvss_score,
                    file_path=file_path,
                    line=line,
                    message=message,
                    exploitability=exploitability,
                )
            )
    return rows


def _sort_key(row: PrFindingRow) -> tuple[int, int, str, int, str]:
    return (-row.cvss_score, _SEVERITY_RANK.get(row.severity, 9), row.file_path, row.line, row.rule_id)


def _build_markdown(
    verdict: str,
    total: int,
    crit_high: int,
    coverage_delta: float | None,
    rows: list[PrFindingRow],
    max_findings: int,
    repro_command: str,
) -> str:
    lines: list[str] = []
    lines.append(f"## FuzzerLLM Security & Fuzzing Gate: **{verdict}**")
    lines.append("")
    lines.append(f"- **Total Findings:** {total}")
    lines.append(f"- **Critical/High:** {crit_high}")
    if coverage_delta is not None:
        lines.append(f"- **Coverage Delta:** {coverage_delta:+.2f}%")
    lines.append("")

    if not rows:
        lines.append("No new fuzzing findings detected.")
    else:
        lines.append("| Severity | CWE | CVSS | Location | Summary |")
        lines.append("|----------|-----|------|----------|---------|")
        for row in rows[:max_findings]:
            loc = f"{row.file_path}:{row.line}" if row.file_path else f"line {row.line}"
            lines.append(
                f"| {row.severity} | {row.cwe_id or '—'} | {row.cvss_score:.1f} | {loc} | {row.message} |"
            )
        omitted = total - min(total, max_findings)
        if omitted > 0:
            lines.append(f"+{omitted} more findings omitted")
    lines.append("")

    if repro_command:
        safe_cmd = _sanitize(repro_command, cap=200)
        lines.append(f"Reproduce: `{safe_cmd}`")
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def format_sarif_pr_comment(
    sarif: dict[str, Any],
    *,
    sla_verdict: str | None = None,
    coverage_delta_pct: float | None = None,
    max_findings: int = 20,
    repro_command: str = "",
) -> PrCommentReport:
    """Convert a SARIF 2.1.0 document into a safe GitHub PR Markdown comment."""
    all_rows = _parse_findings(sarif)
    all_rows.sort(key=_sort_key)

    total = len(all_rows)
    crit_high = sum(1 for r in all_rows if r.severity in ("CRITICAL", "HIGH"))

    if sla_verdict in ("PASS", "WARN", "BLOCK_RELEASE"):
        verdict: str = sla_verdict
    elif crit_high > 0:
        verdict = "BLOCK_RELEASE"
    elif total > 0 or (coverage_delta_pct is not None and coverage_delta_pct < -2.0):
        verdict = "WARN"
    else:
        verdict = "PASS"

    table_rows = all_rows[:max_findings]
    markdown = _build_markdown(
        verdict, total, crit_high, coverage_delta_pct, table_rows, max_findings, repro_command
    )

    return PrCommentReport(
        verdict=verdict,  # type: ignore[arg-type]
        total_findings=total,
        critical_high_count=crit_high,
        coverage_delta_pct=coverage_delta_pct,
        findings=table_rows,
        markdown=markdown,
    )
