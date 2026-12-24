"""Static oracle quality and anti-tautology auditor for fuzzing harnesses."""
from __future__ import annotations

import re
from typing import Literal

from pydantic import BaseModel, Field


class OracleAuditResult(BaseModel):
    has_roundtrip_check: bool = False
    has_bounds_check: bool = False
    has_determinism_check: bool = False
    has_differential_check: bool = False
    tautology_hits: list[str] = Field(default_factory=list)
    oracle_strength: Literal["none", "weak", "moderate", "strong"] = "none"


_TAUTOLOGY_PATTERNS = [
    r"assert\s*\(?\s*True\b",
    r"assert!\s*\(\s*true\b",
    r"if\s*\(\s*true\b",
    r"(?<!\.)\b(\w+)\s*==\s*\1\b",
    r"catch\s*(?:\([^)]*\))?\s*\{\s*\}",
]

_BOUNDS_PATTERNS = [
    r"<=", r">=", r"\blen\s*\(", r"\.len\s*\(\s*\)",
    r"bufsz", r"\bsize\b",
]
_GUARD_PATTERNS = [
    r"\btrap\b", r"\bassert\b", r"\bpanic\b",
    r"\bFatal\b", r"\bthrow\b",
    r"__builtin_trap", r"t\.Fatal", r"assert_eq!",
]
_DIFFERENTIAL_PATTERNS = [
    r"json\.Unmarshal", r"json\.loads",
    r"JSON\.parse", r"serde_json",
]


def _count_calls(code: str, name: str) -> int:
    return len(re.findall(rf"\b{re.escape(name)}\s*\(", code))


def _detect_determinism(code: str, target: str) -> bool:
    if _count_calls(code, target) < 2:
        return False
    return bool(re.search(r"==|assert_eq!", code))


def _detect_differential(code: str) -> bool:
    return any(re.search(p, code) for p in _DIFFERENTIAL_PATTERNS)


def _detect_tautologies(code: str) -> list[str]:
    hits: list[str] = []
    for pattern in _TAUTOLOGY_PATTERNS:
        for match in re.finditer(pattern, code):
            hits.append(match.group(0).strip())
    return hits


def _detect_bounds(code: str) -> bool:
    has_bound = any(re.search(p, code) for p in _BOUNDS_PATTERNS)
    has_guard = any(re.search(p, code) for p in _GUARD_PATTERNS)
    return has_bound and has_guard


def audit_harness_oracles(
    language: str,
    code: str,
    *,
    target_callable: str | None = None,
    roundtrip_pair: str | None = None,
) -> OracleAuditResult:
    target_bare = target_callable.split(".")[-1] if target_callable else False
    has_determinism = _detect_determinism(code, target_bare) if target_bare else False
    has_roundtrip = bool(
        roundtrip_pair
        and _count_calls(code, roundtrip_pair.split(".")[-1]) > 0
    )
    has_bounds = _detect_bounds(code)
    has_differential = _detect_differential(code)
    tautology_hits = _detect_tautologies(code)

    signals = sum(
        [has_roundtrip, has_bounds, has_determinism, has_differential]
    )
    if signals == 0:
        strength = "none"
    elif signals == 1:
        strength = "weak"
    elif signals == 2:
        strength = "moderate" if not tautology_hits else "weak"
    else:
        strength = "strong" if not tautology_hits else "moderate"

    return OracleAuditResult(
        has_roundtrip_check=has_roundtrip,
        has_bounds_check=has_bounds,
        has_determinism_check=has_determinism,
        has_differential_check=has_differential,
        tautology_hits=tautology_hits,
        oracle_strength=strength,
    )
