"""Static Constraint and Boundary Value Seed Generator (no Z3)."""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass

_MAX_SOURCE_CHARS = 200_000
_MAX_LINES = 5_000
_MAX_LINE_CHARS = 512
_MAX_CONSTRAINTS = 256

_RE_HEX = re.compile(r"0x([0-9a-fA-F]{2,16})")
_RE_LEN_GUARD = re.compile(
    r"(?:size|len|length)\s*(?:==|!=|<=|>=|<|>)\s*(\d{1,9})"
)
_RE_CASE = re.compile(r"case\s+(-?\d{1,10})\s*:")
_RE_INT_CMP = re.compile(r"(?:==|!=|<=|>=|<|>)\s*(-?\d{1,10})\b")
_RE_ASCII = re.compile(r'"([ -~]{2,16})"')
_RE_ASCII_CTX = re.compile(
    r"memcmp|strcmp|strncmp|startswith|==|case|match|b\""
)


@dataclass(frozen=True)
class BoundaryConstraint:
    """A single static constraint extracted from source code."""

    kind: str  # int_cmp | case_literal | hex_magic | ascii_literal | length_guard
    value: str
    source_line: int
    language: str

    def to_dict(self) -> dict:
        """Serialize to a plain dictionary."""
        return {
            "kind": self.kind,
            "value": self.value,
            "source_line": self.source_line,
            "language": self.language,
        }


def extract_constraints(
    source: str, language: str = "c"
) -> list[BoundaryConstraint]:
    """Extract boundary constraints from *source* line-by-line.

    Returns up to 256 deduplicated constraints.  Non-string or empty
    input returns an empty list immediately.
    """
    if not isinstance(source, str) or not source:
        return []

    # Cap total source size to guard against pathological input.
    if len(source) > _MAX_SOURCE_CHARS:
        source = source[:_MAX_SOURCE_CHARS]

    constraints: list[BoundaryConstraint] = []
    seen: set[tuple[str, str]] = set()

    def _add(kind: str, value: str, line_no: int) -> None:
        key = (kind, value)
        if key not in seen and len(constraints) < _MAX_CONSTRAINTS:
            seen.add(key)
            constraints.append(
                BoundaryConstraint(
                    kind=kind, value=value, source_line=line_no, language=language
                )
            )

    line_no = 0
    for raw_line in source.splitlines():
        line_no += 1
        if line_no > _MAX_LINES:
            break
        line = raw_line[:_MAX_LINE_CHARS]
        if not line:
            continue

        # Hex magic literals
        for m in _RE_HEX.finditer(line):
            _add("hex_magic", m.group(0), line_no)

        # Length guards
        for m in _RE_LEN_GUARD.finditer(line):
            _add("length_guard", m.group(1), line_no)

        # Switch / match case literals
        for m in _RE_CASE.finditer(line):
            _add("case_literal", m.group(1), line_no)

        # General integer comparisons
        for m in _RE_INT_CMP.finditer(line):
            _add("int_cmp", m.group(1), line_no)

        # ASCII magic string literals (only in comparison contexts)
        if _RE_ASCII_CTX.search(line):
            for m in _RE_ASCII.finditer(line):
                _add("ascii_literal", m.group(1), line_no)

        if len(constraints) >= _MAX_CONSTRAINTS:
            break

    return constraints


def _int_to_be_bytes(v: int, width: int) -> bytes:
    """Pack *v* into *width* bytes, big-endian (truncating to *width*)."""
    try:
        return v.to_bytes(width, byteorder="big")
    except OverflowError:
        return b""


def _int_to_le_bytes(v: int, width: int) -> bytes:
    """Pack *v* into *width* bytes, little-endian."""
    try:
        return v.to_bytes(width, byteorder="little")
    except OverflowError:
        return b""


def _hex_byte_widths(hex_str: str) -> list[int]:
    """Return candidate byte widths (1, 2, 4, 8) for a hex string."""
    digits = len(hex_str) - 2  # strip 0x
    widths: list[int] = []
    for w in (1, 2, 4, 8):
        if digits <= w * 2:
            widths.append(w)
            break
    if not widths:
        widths.append(8)
    return widths


def _clamp_u32(v: int) -> int:
    """Clamp to unsigned 32-bit range."""
    return max(0, min(v, 0xFFFFFFFF))


def _clamp_i32(v: int) -> int:
    """Clamp to signed 32-bit range."""
    return max(-0x80000000, min(v, 0x7FFFFFFF))


def _pack_i32(v: int) -> bytes:
    """Pack an integer as little-endian 32-bit signed, clamped."""
    return struct.pack("<i", _clamp_i32(v))


def synthesize_boundary_seeds(
    constraints: list[BoundaryConstraint],
    *,
    max_seeds: int = 64,
) -> list[bytes]:
    """Deterministically generate deduplicated boundary seed byte arrays."""
    budget = max(0, max_seeds)
    seeds: list[bytes] = []
    seen: set[bytes] = set()

    def _add(data: bytes) -> None:
        nonlocal budget
        if budget <= 0:
            return
        if data not in seen:
            seen.add(data)
            seeds.append(data)
            budget -= 1

    # Base edge-case seeds
    _add(b"")
    _add(b"\x00")
    _add(b"\xff\xff\xff\xff")

    for c in constraints:
        if budget <= 0:
            break

        if c.kind == "hex_magic":
            try:
                v = int(c.value, 16)
            except ValueError:
                continue
            for w in _hex_byte_widths(c.value):
                _add(_int_to_be_bytes(v, w))
                _add(_int_to_le_bytes(v, w))

        elif c.kind in ("int_cmp", "case_literal"):
            try:
                v = int(c.value)
            except ValueError:
                continue
            _add(_pack_i32(v))
            _add(_pack_i32(v - 1))
            _add(_pack_i32(v + 1))
            _add(str(v).encode("ascii"))

        elif c.kind == "length_guard":
            try:
                v = int(c.value)
            except ValueError:
                continue
            _add(b"A" * min(v, 512))
            _add(b"A" * max(0, min(v - 1, 512)))
            _add(b"A" * min(v + 1, 512))

        elif c.kind == "ascii_literal":
            encoded = c.value.encode("utf-8")
            _add(encoded)
            _add(encoded + b"\x00")

    return seeds