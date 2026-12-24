"""Static false-positive crash risk detection for generated harness code.

This module performs lightweight, regex-based static analysis to flag common
LLM harness bugs that frequently produce false-positive crashes. It is not a
full type checker or linter; it exists to catch the most frequent patterns
that cause spurious failures in fuzzing pipelines.
"""
from __future__ import annotations

import re
from typing import Literal

from pydantic import BaseModel


class FalseCrashRisk(BaseModel):
    """A single detected false-crash risk in generated code."""

    code: str
    severity: Literal["high", "medium", "low"]
    message: str


_C_CPP_PATTERNS: list[tuple[str, str, str]] = [
    (
        "unchecked_alloc",
        r"malloc\s*\(|calloc\s*\(",
        "malloc/calloc without a NULL check nearby",
    ),
    (
        "uninitialized_struct",
        r"struct\s+\w+\s+\w+\s*;",
        "struct declaration without initialization",
    ),
    (
        "direct_data_index",
        r"\bdata\[\d+\]",
        "direct data indexing without a size guard",
    ),
    (
        "raw_const_char_cast",
        r"\(\s*const\s+char\s*\*\s*\)\s*data\b",
        "raw cast of data pointer to const char*",
    ),
]

_RUST_PATTERNS: list[tuple[str, str, str]] = [
    (
        "unwrap_on_input",
        r"\.unwrap\s*\(\)|\.expect\s*\(",
        "unwrap/expect on input values",
    ),
]

_PYTHON_PATTERNS: list[tuple[str, str, str]] = [
    (
        "broad_except",
        r"except\s+(?:Exception|BaseException)\b|except\s*:",
        "broad or bare except clause",
    ),
]

_GO_PATTERNS: list[tuple[str, str, str]] = [
    (
        "ignored_error",
        r",\s*_\s*:?=.*\(data",
        "error ignored while processing data",
    ),
]

_JSTS_PATTERNS: list[tuple[str, str, str]] = [
    (
        "empty_catch",
        r"catch\s*(?:\([^)]*\))?\s*\{\s*\}",
        "empty catch block",
    ),
]

_KOTLIN_PATTERNS: list[tuple[str, str, str]] = [
    (
        "force_unwrap",
        r"!!",
        "non-null assertion operator (!!) risks NullPointerException",
    ),
    (
        "broad_catch",
        r"catch\s*\(\s*\w+\s*:\s*(?:Throwable|Exception|RuntimeException)\s*\)",
        "broad Kotlin catch block masks real failures",
    ),
]

_SWIFT_PATTERNS: list[tuple[str, str, str]] = [
    (
        "force_try",
        r"\btry!",
        "force-try (try!) crashes on expected thrown errors",
    ),
    (
        "fatal_error",
        r"\bfatalError\s*\(",
        "fatalError() unconditionally crashes harness",
    ),
]


def check_false_crash_risks(language: str, code: str) -> list[FalseCrashRisk]:
    """Return false-crash risks detected in ``code`` for the given ``language``."""
    patterns: list[tuple[str, str, str]]
    if language in ("c", "cpp"):
        patterns = _C_CPP_PATTERNS
    elif language == "rust":
        patterns = _RUST_PATTERNS
    elif language == "python":
        patterns = _PYTHON_PATTERNS
    elif language == "go":
        patterns = _GO_PATTERNS
    elif language in ("js", "ts"):
        patterns = _JSTS_PATTERNS
    elif language == "kotlin":
        patterns = _KOTLIN_PATTERNS
    elif language == "swift":
        patterns = _SWIFT_PATTERNS
    else:
        return []

    risks: list[FalseCrashRisk] = []
    for name, pattern, message in patterns:
        if re.search(pattern, code):
            severity = "high" if name in {
                "unchecked_alloc",
                "direct_data_index",
                "raw_const_char_cast",
                "broad_except",
                "empty_catch",
                "force_try",
                "fatal_error",
            } else "medium"
            risks.append(FalseCrashRisk(code=name, severity=severity, message=message))
    return risks


def is_low_false_crash_risk(risks: list[FalseCrashRisk]) -> bool:
    """Return ``True`` when no high-severity false-crash risk is present."""
    return not any(r.severity == "high" for r in risks)
