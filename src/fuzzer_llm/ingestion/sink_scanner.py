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
        ("memory_copy", r"memcpy|memmove|strcpy|strcat|sprintf|gets", "high"),
        ("alloc", r"malloc|calloc|realloc|alloca", "medium"),
        ("exec", r"system|popen|execv|execl", "high"),
        ("format_str", r"printf\s*\(", "low"),
    ],
    "cpp": [
        ("memory_copy", r"memcpy|memmove|strcpy|strcat|sprintf|gets", "high"),
        ("alloc", r"malloc|calloc|realloc|alloca", "medium"),
        ("exec", r"system|popen|execv|execl", "high"),
        ("format_str", r"printf\s*\(", "low"),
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
