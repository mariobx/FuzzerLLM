"""Static analysis of fuzz entry points for FuzzIntrospector-style blocker detection."""
from __future__ import annotations

import re
from typing import Any, Literal

from pydantic import BaseModel, Field

Category = Literal[
    "magic_check",
    "checksum",
    "length_gate",
    "state_precondition",
    "callback_or_thread",
]

_MAGIC_CHECK_RE = re.compile(
    r"0x[0-9A-Fa-f]{4,}"
    r"|memcmp\("
    r"|startsWith\("
    r"|HasPrefix\("
)
_CHECKSUM_RE = re.compile(
    r"crc32|adler32|sha256|md5|checksum|hmac",
    re.IGNORECASE,
)
_LENGTH_GATE_RE = re.compile(
    r"\b(?:size|len\([^)]*\)|length)\s*<\s*(\d+)",
    re.IGNORECASE,
)
_STATE_PRECONDITION_RE = re.compile(
    r"initialized|is_ready|state\s*!=|magic\s*!=|ctx\s*==\s*NULL",
    re.IGNORECASE,
)
_CALLBACK_THREAD_RE = re.compile(
    r"pthread_|std::thread|mutex|callback|threading\.Lock|sync\.Mutex",
    re.IGNORECASE,
)

_BLOCKER_HINTS: dict[str, str] = {
    "magic_check": "Avoid hard-coded magic-value comparisons; use a stable protocol field.",
    "checksum": "Do not gate execution on checksums; treat the input as untrusted.",
    "length_gate": "Prefer a symmetric bounds check instead of a strict lower bound.",
    "state_precondition": "Remove stateful preconditions so the fuzzer can reach the target.",
    "callback_or_thread": "Drop threading or callback indirection to keep the corpus deterministic.",
}

_MAX_BLOCKERS = 8


class FuzzBlocker(BaseModel):
    category: Category
    evidence: str
    recommendation: str


class BlockerReport(BaseModel):
    blockers: list[FuzzBlocker] = Field(default_factory=list)
    difficulty: Literal["low", "medium", "high"] = "low"

    def format_prompt_block(self) -> str:
        if not self.blockers:
            return ""
        lines = [f"- [{b.category}] {b.evidence} ({b.recommendation})" for b in self.blockers]
        return "\n".join(lines)


def _detect(source: str) -> list[tuple[str, str]]:
    findings: list[tuple[str, str]] = []
    for pattern, category in (
        (_MAGIC_CHECK_RE, "magic_check"),
        (_CHECKSUM_RE, "checksum"),
        (_LENGTH_GATE_RE, "length_gate"),
        (_STATE_PRECONDITION_RE, "state_precondition"),
        (_CALLBACK_THREAD_RE, "callback_or_thread"),
    ):
        for match in pattern.finditer(source):
            if category == "length_gate":
                value = int(match.group(1))
                if value < 8:
                    continue
                evidence = match.group(0)
            else:
                evidence = match.group(0)
            findings.append((category, evidence.strip()))
    return findings


def analyze_fuzz_blockers(symbol: Any) -> BlockerReport:
    source = getattr(symbol, "source_code", "") or ""
    raw = _detect(source)

    seen: set[tuple[str, str]] = set()
    blockers: list[FuzzBlocker] = []
    for category, evidence in raw:
        key = (category, evidence.lower())
        if key in seen:
            continue
        seen.add(key)
        blockers.append(
            FuzzBlocker(
                category=category,
                evidence=evidence,
                recommendation=_BLOCKER_HINTS[category],
            )
        )
        if len(blockers) >= _MAX_BLOCKERS:
            break

    count = len(blockers)
    difficulty: Literal["low", "medium", "high"] = (
        "low" if count == 0 else "medium" if count <= 2 else "high"
    )
    return BlockerReport(blockers=blockers, difficulty=difficulty)
