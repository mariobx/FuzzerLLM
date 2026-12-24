"""SARIF 2.1.0 importer and sink prioritizer utilities."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from pydantic import BaseModel

LEVEL_BOOST = {"error": 20.0, "warning": 10.0, "note": 4.0}
MAX_BOOST = 40.0


class SarifFinding(BaseModel):
    """A single normalized SARIF result."""

    rule_id: str
    level: str = "warning"
    message: str = ""
    file_path: str = ""
    start_line: int = 0
    boost: float = 0.0


def _normalize_uri(uri: str) -> str:
    """Strip common prefixes and normalize path separators."""
    if not uri:
        return ""
    uri = uri.strip()
    uri = uri.removeprefix("file://")
    while uri.startswith("./"):
        uri = uri[2:]
    return uri.replace("\\", "/").strip("/")


def _as_int(value: Any) -> int:
    """Coerce a possibly missing or null value to an int."""
    if value is None:
        return 0
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def _finding_from_result(
    result: dict[str, Any],
    driver_rules: list[Any],
) -> SarifFinding | None:
    """Build a SarifFinding from a single SARIF result mapping."""
    rule_id = ""
    rule_ref = result.get("ruleId")
    if isinstance(rule_ref, str) and rule_ref:
        rule_id = rule_ref
    else:
        rule_idx = result.get("ruleIndex")
        if isinstance(rule_idx, int) and 0 <= rule_idx < len(driver_rules):
            rule_entry = driver_rules[rule_idx]
            if isinstance(rule_entry, dict):
                rule_id = str(rule_entry.get("id") or "")

    level = str(result.get("level") or "warning").lower()
    message = ""
    msg = result.get("message")
    if isinstance(msg, dict):
        message = str(msg.get("text") or "")
    elif isinstance(msg, str):
        message = msg

    uri = ""
    start_line = 0
    locations = result.get("locations")
    if isinstance(locations, list) and locations:
        first = locations[0] if isinstance(locations[0], dict) else {}
        resource = first.get("physicalLocation") or first.get("logicalLocation") or {}
        if isinstance(resource, dict):
            artifact = resource.get("artifactLocation")
            if isinstance(artifact, dict):
                uri = _normalize_uri(str(artifact.get("uri") or ""))
            region = resource.get("region")
            if isinstance(region, dict):
                start_line = _as_int(region.get("startLine"))

    if not rule_id:
        return None

    return SarifFinding(
        rule_id=rule_id,
        level=level,
        message=message,
        file_path=uri,
        start_line=start_line,
        boost=LEVEL_BOOST.get(level, 2.0),
    )


def load_sarif_findings(sarif_path: Path) -> list[SarifFinding]:
    """Parse a SARIF 2.1.0 file and return normalized findings.

    Returns an empty list when the file is missing or malformed.
    """
    try:
        text = sarif_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return []

    try:
        data = json.loads(text)
    except (ValueError, TypeError):
        return []

    runs = data.get("runs") if isinstance(data, dict) else None
    if not isinstance(runs, list):
        return []

    findings: list[SarifFinding] = []
    for run in runs:
        if not isinstance(run, dict):
            continue
        tool = run.get("tool")
        driver = tool.get("driver") if isinstance(tool, dict) else None
        raw_rules = driver.get("rules") if isinstance(driver, dict) else None
        driver_rules = raw_rules if isinstance(raw_rules, list) else []
        results = run.get("results")
        if not isinstance(results, list):
            continue
        for result in results:
            if not isinstance(result, dict):
                continue
            finding = _finding_from_result(result, driver_rules)
            if finding is not None:
                findings.append(finding)

    return findings


def compute_sarif_boost(symbol: Any, findings: list[SarifFinding]) -> tuple[float, list[SarifFinding]]:
    """Sum the boost of findings matching a symbol, capped at the maximum."""
    symbol_path = _normalize_uri(str(getattr(symbol, "file_path", "") or ""))
    start = _as_int(getattr(symbol, "start_line", 0))
    end = _as_int(getattr(symbol, "end_line", 0))

    matched: list[SarifFinding] = []
    total = 0.0
    for finding in findings:
        if not finding.file_path:
            continue
        if symbol_path and not (
            finding.file_path == symbol_path or finding.file_path.endswith(f"/{symbol_path}")
        ):
            continue
        line = finding.start_line
        if line != 0 and not (start <= line <= end):
            continue
        matched.append(finding)
        total += finding.boost

    return (min(total, MAX_BOOST), matched)
