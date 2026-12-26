"""SARIF 2.1.0 importer and sink prioritizer utilities."""
from __future__ import annotations

import json
from collections import deque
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


def _match_symbol_for_finding(finding: SarifFinding, ckg: Any) -> tuple[str, Any] | None:
    """Match a single finding to the tightest symbol span by file_path and line.

    Returns the ``(tid, sym)`` for the matched symbol with the smallest line
    span, or ``None`` when no symbol spans the finding's location.
    """
    candidate_path = _normalize_uri(finding.file_path)
    if not candidate_path:
        return None
    line = finding.start_line

    best: tuple[tuple[int, int], str, Any] | None = None
    for tid, sym in ckg.symbols.items():
        sym_path = _normalize_uri(str(getattr(sym, "file_path", "") or ""))
        if not sym_path:
            continue
        if sym_path != candidate_path and not candidate_path.endswith(f"/{sym_path}"):
            continue
        start = _as_int(getattr(sym, "start_line", 0))
        end = _as_int(getattr(sym, "end_line", 0))
        if line != 0 and not (start <= line <= end):
            continue
        span = (end - start, tid, sym)
        if best is None or span[0] < best[0]:
            best = span
    if best is None:
        return None
    return best[1], best[2]


def _build_reverse_adjacency(ckg: Any) -> dict[str, list[str]]:
    """Build reverse adjacency (callee -> [callers]) from ckg.call_edges."""
    reverse: dict[str, list[str]] = {}
    for edge in getattr(ckg, "call_edges", []) or []:
        if isinstance(edge, tuple):
            caller = edge[0]
            callee = edge[1]
        else:
            caller = getattr(edge, "caller_id", getattr(edge, "caller", None))
            callee = getattr(edge, "callee_id", getattr(edge, "callee", None))
        if callee is None or caller is None:
            continue
        reverse.setdefault(str(callee), []).append(str(caller))
    return reverse


def _highest_entrypoint(
    start_id: str,
    symbols_by_id: dict[str, Any],
    reverse: dict[str, list[str]],
) -> str | None:
    """Find the highest-level exported non-test ancestor entrypoint.

    Performs a reverse BFS from ``start_id`` through non-test callers, then
    prefers an exported ancestor with no non-test callers (a root entrypoint);
    otherwise falls back to the farthest exported non-test ancestor, or
    ``start_id`` itself.
    """
    if start_id not in symbols_by_id:
        return None

    visited: set[str] = {start_id}
    frontier: deque[tuple[str, int]] = deque([(start_id, 0)])
    non_test_ancestors: list[str] = [start_id]
    exported_ancestors: list[str] = []
    if getattr(symbols_by_id[start_id], "is_exported", False) and not getattr(
        symbols_by_id[start_id], "is_test_file", False
    ):
        exported_ancestors.append(start_id)
    best_farthest: tuple[int, str] | None = None

    while frontier:
        current, depth = frontier.popleft()
        for caller in reverse.get(current, []):
            if caller in visited:
                continue
            caller_symbol = symbols_by_id.get(caller)
            if caller_symbol is None:
                continue
            visited.add(caller)
            frontier.append((caller, depth + 1))
            if not getattr(caller_symbol, "is_test_file", False):
                non_test_ancestors.append(caller)
                if getattr(caller_symbol, "is_exported", False):
                    exported_ancestors.append(caller)
                    if best_farthest is None or depth + 1 >= best_farthest[0]:
                        best_farthest = (depth + 1, caller)

    roots = [ancestor for ancestor in non_test_ancestors if not reverse.get(ancestor)]
    if roots:
        return roots[0]
    if best_farthest is not None:
        return best_farthest[1]
    return start_id


def group_alarms_by_entry(findings: list[SarifFinding], ckg: Any) -> dict[str, list[SarifFinding]]:
    """Group findings by their highest-level exported non-test entrypoint.

    For each finding, resolve the matching symbol in ``ckg.symbols`` and walk
    the reverse call graph to locate the upstream entrypoint. Findings sharing
    the same entrypoint are grouped together and returned keyed by entry id.
    """
    if not findings:
        return {}

    reverse = _build_reverse_adjacency(ckg)
    symbols_by_id: dict[str, Any] = {}
    for tid, sym in ckg.symbols.items():
        symbols_by_id[str(tid)] = sym
        sym_id = getattr(sym, "id", None)
        if sym_id is not None:
            symbols_by_id[str(sym_id)] = sym
        target_id = getattr(sym, "target_id", None)
        if target_id is not None:
            symbols_by_id[str(target_id)] = sym

    groups: dict[str, list[SarifFinding]] = {}
    for finding in findings:
        if not finding.file_path:
            entry_id = "unmapped"
        else:
            match = _match_symbol_for_finding(finding, ckg)
            if match is None:
                entry_id = finding.file_path or "unmapped"
            else:
                target_id, _sym = match
                entry = _highest_entrypoint(target_id, symbols_by_id, reverse)
                entry_id = entry or target_id or finding.file_path or "unmapped"
        groups.setdefault(entry_id, []).append(finding)

    return groups