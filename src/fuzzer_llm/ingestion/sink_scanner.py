"""Dangerous sink and attack-surface scanner for multiple languages."""
from __future__ import annotations

import re
from typing import Literal

from pydantic import BaseModel

MAX_HITS = 20


class SinkHit(BaseModel):
    category: str
    pattern: str
    line: int = 0
    severity: Literal["high", "medium", "low"] = "medium"


_PATTERNS: dict[str, list[tuple[str, str, str]]] = {
    "c": [
        ("memory_copy", r"\b(?:memcpy|memmove|strcpy|strcat|sprintf|gets)\b", "high"),
        ("alloc", r"\b(?:malloc|calloc|realloc|alloca)\b", "medium"),
        ("exec", r"\b(?:system|popen|execv|execl)\b", "high"),
        ("format_str", r"\bprintf\s*\(", "low"),
    ],
    "cpp": [
        ("memory_copy", r"\b(?:memcpy|memmove|strcpy|strcat|sprintf|gets)\b", "high"),
        ("alloc", r"\b(?:malloc|calloc|realloc|alloca)\b", "medium"),
        ("exec", r"\b(?:system|popen|execv|execl)\b", "high"),
        ("format_str", r"\bprintf\s*\(", "low"),
    ],
    "rust": [
        ("unsafe_block", r"\bunsafe\b", "high"),
        ("unwrap", r"\.unwrap\(", "medium"),
        ("command", r"Command::new", "high"),
    ],
    "python": [
        ("deserialization", r"pickle\.loads|yaml\.load\(", "high"),
        ("code_exec", r"\beval\(|\bexec\(", "high"),
        ("subprocess", r"subprocess\.", "medium"),
        ("regex", r"re\.compile|re\.match|re\.search", "low"),
    ],
    "go": [
        ("unsafe_pkg", r"unsafe\.Pointer", "high"),
        ("exec", r"exec\.Command", "high"),
        ("reflect", r"reflect\.", "low"),
        ("deserialization", r"gob\.NewDecoder|json\.Unmarshal", "low"),
    ],
    "js": [
        ("code_exec", r"\beval\(|new Function\(", "high"),
        ("child_process", r"child_process", "high"),
        ("prototype", r"__proto__|constructor\.prototype", "high"),
        ("regex", r"new RegExp\(", "medium"),
    ],
    "ts": [
        ("code_exec", r"\beval\(|new Function\(", "high"),
        ("child_process", r"child_process", "high"),
        ("prototype", r"__proto__|constructor\.prototype", "high"),
        ("regex", r"new RegExp\(", "medium"),
    ],
    "kotlin": [
        ("exec", r"Runtime\.getRuntime\(\)\.exec|ProcessBuilder", "high"),
        ("deserialization", r"ObjectInputStream|readObject\(", "high"),
        ("force_unwrap", r"!!", "medium"),
        ("regex", r"\bRegex\(", "low"),
    ],
    "swift": [
        ("unsafe_ptr", r"\bUnsafe\w*Pointer\b|\bwithUnsafe\w*", "high"),
        ("exec", r"\bProcess\s*\(", "high"),
        ("force_try", r"\btry!|\bfatalError\(", "medium"),
        ("regex", r"\bNSRegularExpression\b", "low"),
    ],
}


def scan_dangerous_sinks(language: str, source_code: str) -> list[SinkHit]:
    rules = _PATTERNS.get(language.lower())
    if not rules:
        return []

    compiled = [(category, pattern, severity, re.compile(pattern)) for category, pattern, severity in rules]
    hits: list[SinkHit] = []
    seen: set[tuple[str, int]] = set()

    for index, line in enumerate(source_code.splitlines(), start=1):
        for category, pattern, severity, regex in compiled:
            if regex.search(line):
                key = (category, index)
                if key in seen:
                    continue
                seen.add(key)
                hits.append(SinkHit(category=category, pattern=pattern, line=index, severity=severity))
                if len(hits) >= MAX_HITS:
                    return hits

    return hits


def summarize_sinks(hits: list[SinkHit]) -> dict[str, int]:
    summary: dict[str, int] = {}
    for hit in hits:
        summary[hit.category] = summary.get(hit.category, 0) + 1
    return summary
