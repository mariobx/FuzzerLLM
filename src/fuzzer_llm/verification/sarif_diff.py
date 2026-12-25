"""Diff two SARIF 2.1.0 reports and render a GitHub PR Review summary.

Pure standard library. 100% static/offline. No network access, no third-party
dependencies.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

__all__ = [
    "SarifDiffReport",
    "SarifFinding",
    "diff_sarif_files",
    "diff_sarif_reports",
    "extract_sarif_findings",
]

_LEVELS = ("error", "warning", "note", "none")


def _coerce_level(value: object) -> str:
    """Return a valid SARIF level, defaulting to ``none`` for unexpected input."""
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in _LEVELS:
            return lowered
    return "none"


def _coerce_int(value: object) -> int:
    """Best-effort conversion of a SARIF location line to a non-negative int."""
    if isinstance(value, bool):
        return 0
    if isinstance(value, int):
        return value if value > 0 else 0
    if isinstance(value, float):
        return int(value) if value > 0 else 0
    if isinstance(value, str):
        try:
            parsed = int(value.strip())
        except (TypeError, ValueError):
            return 0
        return parsed if parsed > 0 else 0
    return 0


def _coerce_str(value: object) -> str:
    """Return ``value`` as a string, or empty string for ``None``."""
    if value is None:
        return ""
    return str(value)


def _extract_fingerprints(result: dict[str, Any]) -> str | None:
    """Return the first usable fingerprint from a SARIF result, if any."""
    partial = result.get("partialFingerprints")
    if isinstance(partial, dict):
        value = partial.get("secondaryLocationFingerprints")
        if isinstance(value, dict) and value.get("sha256"):
            return str(value["sha256"])
        if partial.get("sha256"):
            return str(partial["sha256"])
    fingerprints = result.get("fingerprints")
    if isinstance(fingerprints, dict):
        for key in ("github", "sha1", "sha-1"):
            value = fingerprints.get(key)
            if isinstance(value, str) and value:
                return value
        for value in fingerprints.values():
            if isinstance(value, str) and value:
                return value
    return None


def _default_fingerprint(rule_id: str, level: str, uri: str, start_line: int, message: str) -> str:
    """Deterministic SHA-256 fingerprint when SARIF omits explicit fingerprints."""
    payload = f"{rule_id}\n{level}\n{uri}\n{start_line}\n{message}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class SarifFinding:
    """A single normalized SARIF security finding."""

    fingerprint: str
    rule_id: str
    level: str
    message: str
    file_uri: str
    start_line: int

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation of this finding."""
        return {
            "fingerprint": self.fingerprint,
            "rule_id": self.rule_id,
            "level": self.level,
            "message": self.message,
            "file_uri": self.file_uri,
            "start_line": self.start_line,
        }


@dataclass
class SarifDiffReport:
    """Result of diffing a baseline SARIF report against a candidate report."""

    baseline_count: int = 0
    candidate_count: int = 0
    new_findings: list[SarifFinding] = field(default_factory=list)
    fixed_findings: list[SarifFinding] = field(default_factory=list)
    unchanged_findings: list[SarifFinding] = field(default_factory=list)
    verdict: Literal["FAIL_NEW_FINDINGS", "IMPROVED", "CLEAN"] = "CLEAN"

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation of this diff report."""
        return {
            "baseline_count": self.baseline_count,
            "candidate_count": self.candidate_count,
            "new_findings": [finding.to_dict() for finding in self.new_findings],
            "fixed_findings": [finding.to_dict() for finding in self.fixed_findings],
            "unchanged_findings": [finding.to_dict() for finding in self.unchanged_findings],
            "verdict": self.verdict,
        }

    def to_pr_markdown(self) -> str:
        """Render a clean GitHub PR Review Markdown comment."""
        if self.verdict == "FAIL_NEW_FINDINGS":
            badge = ":x: **FAIL** — New security findings introduced"
        elif self.verdict == "IMPROVED":
            badge = ":chart_with_downwards_trend: **Improved** — Findings resolved, none new"
        else:
            badge = ":white_check_mark: **Clean** — No new findings"

        lines = ["## 🔒 Security Scan Diff", ""]
        lines.append(f"**Verdict:** {badge}")
        lines.append("")
        lines.append("| Metric | Count |")
        lines.append("| --- | ---: |")
        lines.append(f"| Baseline findings | {self.baseline_count} |")
        lines.append(f"| Candidate findings | {self.candidate_count} |")
        lines.append(f"| New findings | {len(self.new_findings)} |")
        lines.append(f"| Fixed findings | {len(self.fixed_findings)} |")
        lines.append(f"| Unchanged findings | {len(self.unchanged_findings)} |")
        lines.append("")

        if self.new_findings:
            lines.append("### 🚨 New Findings")
            lines.append("")
            for finding in self.new_findings:
                lines.append(
                    f"- **{_escape(finding.rule_id)}** "
                    f"`{_escape(finding.level)}` — "
                    f"`{_escape(finding.file_uri)}:{finding.start_line}` — "
                    f"{_escape(finding.message)}"
                )
            lines.append("")

        if self.fixed_findings:
            lines.append("### ✅ Fixed Findings")
            lines.append("")
            for finding in self.fixed_findings:
                lines.append(
                    f"- **{_escape(finding.rule_id)}** "
                    f"`{_escape(finding.level)}` — "
                    f"{_escape(finding.file_uri)}:{finding.start_line}"
                )
            lines.append("")

        if self.verdict == "CLEAN" and not self.fixed_findings:
            lines.append("_No changes detected between baseline and candidate._")
            lines.append("")

        return "\n".join(lines).rstrip() + "\n"


def extract_sarif_findings(sarif_data: Any) -> list[SarifFinding]:
    """Safely walk ``runs[*].results[*]`` and return normalized findings.

    Never raises on malformed or partial SARIF input; unknown shapes are
    skipped gracefully.
    """
    findings: list[SarifFinding] = []
    if not isinstance(sarif_data, dict):
        return findings

    runs = sarif_data.get("runs")
    if not isinstance(runs, list):
        return findings

    for run in runs:
        if not isinstance(run, dict):
            continue
        results = run.get("results")
        if not isinstance(results, list):
            continue

        for result in results:
            if not isinstance(result, dict):
                continue
            rule_id = _coerce_str(result.get("ruleId"))
            if not rule_id:
                rule = result.get("rule")
                if isinstance(rule, dict):
                    rule_id = _coerce_str(rule.get("id"))
            if not rule_id:
                rule_index = result.get("ruleIndex")
                if isinstance(rule_index, int):
                    rule_id = str(rule_index)

            level = _coerce_level(result.get("level"))
            message_obj = result.get("message")
            message = ""
            if isinstance(message_obj, dict):
                message = _coerce_str(message_obj.get("text"))
            elif isinstance(message_obj, str):
                message = message_obj

            locations = result.get("locations")
            uri = ""
            start_line = 0
            if isinstance(locations, list) and locations and all(
                isinstance(location, dict) for location in locations
            ):
                location = locations[0]
            else:
                location = result.get("location")
            if isinstance(location, dict):
                physical_location = location.get("physicalLocation")
                if isinstance(physical_location, dict):
                    uri = _coerce_str(physical_location.get("artifactLocation", {}).get("uri"))
                    start_line = _coerce_int(
                        physical_location.get("region", {}).get("startLine")
                    )

            fingerprint = _extract_fingerprints(result)
            if not fingerprint:
                fingerprint = _default_fingerprint(rule_id, level, uri, start_line, message)

            findings.append(
                SarifFinding(
                    fingerprint=fingerprint,
                    rule_id=rule_id,
                    level=level,
                    message=message,
                    file_uri=uri,
                    start_line=start_line,
                )
            )

    return findings


def diff_sarif_reports(baseline: dict[str, Any], candidate: dict[str, Any]) -> SarifDiffReport:
    """Diff two SARIF reports by fingerprint and compute the review verdict."""
    baseline_findings = extract_sarif_findings(baseline)
    candidate_findings = extract_sarif_findings(candidate)

    baseline_map = {finding.fingerprint: finding for finding in baseline_findings}
    candidate_map = {finding.fingerprint: finding for finding in candidate_findings}

    new_findings = [
        finding
        for finding in candidate_findings
        if finding.fingerprint not in baseline_map
    ]
    fixed_findings = [
        finding
        for finding in baseline_findings
        if finding.fingerprint not in candidate_map
    ]
    unchanged_findings = [
        baseline_map[fingerprint]
        for fingerprint in candidate_map
        if fingerprint in baseline_map
    ]

    if new_findings:
        verdict: Literal["FAIL_NEW_FINDINGS", "IMPROVED", "CLEAN"] = "FAIL_NEW_FINDINGS"
    elif fixed_findings:
        verdict = "IMPROVED"
    else:
        verdict = "CLEAN"

    return SarifDiffReport(
        baseline_count=len(baseline_findings),
        candidate_count=len(candidate_findings),
        new_findings=new_findings,
        fixed_findings=fixed_findings,
        unchanged_findings=unchanged_findings,
        verdict=verdict,
    )


def diff_sarif_files(baseline_path: Path, candidate_path: Path) -> SarifDiffReport:
    """Load two SARIF JSON files and delegate to :func:`diff_sarif_reports`."""
    with baseline_path.open("r", encoding="utf-8") as handle:
        baseline = json.load(handle)
    with candidate_path.open("r", encoding="utf-8") as handle:
        candidate = json.load(handle)
    return diff_sarif_reports(baseline, candidate)


def _escape(text: str) -> str:
    """Escape characters that would break inline Markdown code spans."""
    return text.replace("`", "\\`").replace("|", "\\|")
