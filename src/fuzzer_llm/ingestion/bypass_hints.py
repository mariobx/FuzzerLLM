from __future__ import annotations

import re

from pydantic import BaseModel

__all__ = ["BypassHint", "analyze_bypass_hints", "format_bypass_hints"]

_MAGIC_BYTES_RE = re.compile(r'memcmp\s*\([^,]+,\s*"([^"]+)"')
_HEX_EQ_RE = re.compile(r'0x[0-9a-fA-F]{4,8}')
_CHECKSUM_RE = re.compile(r'\b(?:crc32|checksum|adler32|sha256|md5|fnv)\b', re.IGNORECASE)
_LENGTH_GATE_RE = re.compile(r'\b(?:len|size|length)\b\s*(?:<|<=|>|>=|==|!=)\s*(\d+)')


class BypassHint(BaseModel):
    kind: str
    evidence: str
    suggestion: str


def analyze_bypass_hints(source_code: str) -> list[BypassHint]:
    hints: list[BypassHint] = []
    seen: set[tuple[str, str]] = set()

    def add(kind: str, evidence: str, suggestion: str) -> None:
        key = (kind, evidence)
        if key in seen:
            return
        seen.add(key)
        hints.append(BypassHint(kind=kind, evidence=evidence, suggestion=suggestion))

    for match in _MAGIC_BYTES_RE.finditer(source_code):
        add(
            "magic_bytes",
            match.group(1),
            f"Add the magic bytes literal {match.group(1)!r} to fuzz.dict and seed the corpus so the fuzzer clears the gate.",
        )

    for match in re.finditer(r'([^\s=<>!]+)\s*(==|!=)\s*(0x[0-9a-fA-F]{4,8})', source_code):
        add(
            "magic_bytes",
            match.group(0).strip(),
            f"Replace hardcoded hex equality check {match.group(0).strip()} with a data-driven comparison.",
        )

    for match in _CHECKSUM_RE.finditer(source_code):
        add(
            "checksum_gate",
            match.group(0),
            f"Verify {match.group(0)} gates are not bypassable; ensure the checksum covers all inputs.",
        )

    for match in _LENGTH_GATE_RE.finditer(source_code):
        add(
            "length_gate",
            match.group(0).strip(),
            f"Validate length gate {match.group(0).strip()} against untrusted input; cap at {match.group(1)}.",
        )

    return hints[:12]


def format_bypass_hints(hints: list[BypassHint]) -> str:
    if not hints:
        return ""
    return "\n".join(f"- [{h.kind}] {h.suggestion} (seen: {h.evidence})" for h in hints)
