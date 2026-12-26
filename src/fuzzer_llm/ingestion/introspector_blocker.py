"""M710: OSS-Fuzz Introspector reachability & cyclomatic-complexity blocker scorer."""

from __future__ import annotations

import json
import math
from dataclasses import dataclass
from pathlib import Path
from typing import Any

MAX_FUNCTIONS = 50_000
MAX_INPUT_BYTES = 16 * 1024 * 1024


@dataclass(frozen=True)
class BlockerFinding:
    function: str
    cyclomatic_complexity: int
    reachable: bool
    branch_count: int
    sanitizer_distance: int
    blocker_score: float
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "function": self.function,
            "cyclomatic_complexity": self.cyclomatic_complexity,
            "reachable": self.reachable,
            "branch_count": self.branch_count,
            "sanitizer_distance": self.sanitizer_distance,
            "blocker_score": self.blocker_score,
            "reason": self.reason,
        }


def _safe_int(val: Any, default: int, lo: int, hi: int) -> int:
    if isinstance(val, bool):
        return default
    try:
        if isinstance(val, float) and not math.isfinite(val):
            return default
        return max(lo, min(hi, int(val)))
    except (TypeError, ValueError, OverflowError):
        return default


def load_introspector_summary(path: Path, *, max_bytes: int = MAX_INPUT_BYTES) -> dict[str, Any]:
    try:
        if not path.is_file():
            return {}
        effective = max(1, min(max_bytes, MAX_INPUT_BYTES))
        with open(path, "rb") as fh:
            raw = fh.read(effective)
        text = raw.decode("utf-8", errors="replace")
        parsed = json.loads(text)
        if not isinstance(parsed, dict):
            return {}
        return parsed
    except (OSError, ValueError, json.JSONDecodeError, TypeError):
        return {}


def score_introspector_blockers(summary: dict[str, Any], *, top_k: int = 20) -> dict[str, Any]:
    if not isinstance(summary, dict):
        return {"total_functions": 0, "top_k": max(1, min(top_k, 1000)), "findings": []}

    raw_functions = summary.get("functions")
    if not isinstance(raw_functions, list):
        raw_functions = summary.get("all_functions")
    if not isinstance(raw_functions, list):
        merged = summary.get("merged_project_profile")
        if isinstance(merged, dict):
            raw_functions = merged.get("all_functions")
    if not isinstance(raw_functions, list):
        return {"total_functions": 0, "top_k": max(1, min(top_k, 1000)), "findings": []}

    raw_functions = raw_functions[:MAX_FUNCTIONS]

    findings: list[BlockerFinding] = []
    for entry in raw_functions:
        if not isinstance(entry, dict):
            continue

        func_name = entry.get("function")
        if not isinstance(func_name, str):
            func_name = entry.get("name")
        if not isinstance(func_name, str):
            func_name = entry.get("function_name")
        if not isinstance(func_name, str):
            continue

        cc = _safe_int(entry.get("cyclomatic_complexity", 0), default=0, lo=0, hi=10_000)
        branches = _safe_int(entry.get("branch_count", 0), default=0, lo=0, hi=50_000)
        sanitizer = _safe_int(entry.get("sanitizer_distance", 100), default=100, lo=0, hi=1_000)

        reached_raw = entry.get("reachable", entry.get("is_reached", False))
        reachable = bool(reached_raw)

        complexity_component = min(45.0, math.log1p(cc) * 12.0)
        branch_component = min(30.0, math.log1p(branches) * 7.5)
        sanitizer_component = max(0.0, 25.0 - min(25.0, sanitizer * 2.5))

        score = complexity_component + branch_component + sanitizer_component
        if not reachable:
            score *= 1.15
        else:
            score *= 0.75
        score = max(0.0, min(100.0, score))
        score = round(score, 3)

        if not reachable and cc >= 50:
            reason = "unreached high-complexity sanitizer-adjacent blocker"
        elif not reachable and branches >= 100:
            reason = "unreached branch-dense hotspot"
        elif not reachable:
            reason = "unreached sanitizer-adjacent blocker"
        elif cc >= 50:
            reason = "reached high-complexity sanitizer-adjacent hotspot"
        elif branches >= 100:
            reason = "reached branch-dense hotspot"
        else:
            reason = "reached sanitizer-adjacent hotspot"

        findings.append(
            BlockerFinding(
                function=func_name,
                cyclomatic_complexity=cc,
                reachable=reachable,
                branch_count=branches,
                sanitizer_distance=sanitizer,
                blocker_score=score,
                reason=reason,
            )
        )

    findings.sort(key=lambda f: (-f.blocker_score, f.function))
    clamped_k = max(1, min(top_k, 1000))
    top = findings[:clamped_k]

    return {
        "total_functions": len(findings),
        "top_k": clamped_k,
        "findings": [f.to_dict() for f in top],
    }