"""Zero-dependency input-buffer constraint & checksum solver for fuzzing roadblocks.

Synthesizes concrete byte payloads that simultaneously satisfy magic prefixes,
fixed byte values, big/little-endian integers, arithmetic byte sums/XOR pairs,
length bounds, trailing XOR checksums, and real IEEE CRC32 checksums.
"""

from __future__ import annotations

import struct
import zlib
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Literal

__all__ = [
    "ConstraintKind",
    "BufferConstraint",
    "SolvedInput",
    "solve_buffer_constraints",
    "verify_buffer_constraints",
]

ConstraintKind = Literal[
    "magic_bytes",
    "byte_eq",
    "u16_be",
    "u16_le",
    "u32_be",
    "u32_le",
    "byte_sum",
    "xor_checksum",
    "crc32_be",
    "crc32_le",
    "min_len",
]

_FIXED_KINDS: frozenset[str] = frozenset(
    {"magic_bytes", "byte_eq", "u16_be", "u16_le", "u32_be", "u32_le"}
)
_RELATIONAL_KINDS: frozenset[str] = frozenset({"byte_sum"})
_CHECKSUM_KINDS: frozenset[str] = frozenset({"xor_checksum", "crc32_be", "crc32_le"})
_ALL_KINDS: frozenset[str] = _FIXED_KINDS | _RELATIONAL_KINDS | _CHECKSUM_KINDS | {"min_len"}


@dataclass(frozen=True)
class BufferConstraint:
    """A single constraint on a concrete input buffer."""

    kind: ConstraintKind
    offset: int = 0
    value: bytes | int = 0
    span_start: int = 0
    span_end: int | None = None

    def to_dict(self) -> dict[str, Any]:
        if isinstance(self.value, bytes):
            value_repr: str = self.value.hex()
        else:
            value_repr = self.value
        return {
            "kind": self.kind,
            "offset": self.offset,
            "value": value_repr,
            "span_start": self.span_start,
            "span_end": self.span_end,
        }


@dataclass(frozen=True)
class SolvedInput:
    """Result of solving a set of buffer constraints."""

    satisfiable: bool
    payload: bytes
    payload_hex: str
    satisfied_count: int
    total_constraints: int
    conflicts: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "satisfiable": self.satisfiable,
            "size_bytes": len(self.payload),
            "payload_hex": self.payload_hex,
            "satisfied_count": self.satisfied_count,
            "total_constraints": self.total_constraints,
            "conflicts": list(self.conflicts),
        }


def _constraint_end_offset(c: BufferConstraint) -> int:
    """Return the exclusive end offset of a constraint's fixed region."""
    if c.kind == "magic_bytes":
        return c.offset + len(c.value)
    if c.kind == "byte_eq":
        return c.offset + 1
    if c.kind in ("u16_be", "u16_le"):
        return c.offset + 2
    if c.kind in ("u32_be", "u32_le"):
        return c.offset + 4
    if c.kind == "byte_sum":
        return max(c.offset, c.span_start) + 1
    if c.kind == "xor_checksum":
        return c.offset + 1
    if c.kind in ("crc32_be", "crc32_le"):
        return c.offset + 4
    return c.offset


def _write_fixed(
    buf: bytearray,
    locked: dict[int, int],
    c: BufferConstraint,
    conflicts: list[str],
) -> None:
    """Write a fixed structural constraint into the buffer, detecting conflicts."""
    if c.kind == "magic_bytes":
        for i, b in enumerate(c.value):
            idx = c.offset + i
            if idx in locked and locked[idx] != b:
                conflicts.append(
                    f"magic_bytes at offset {c.offset}: byte {idx} locked to "
                    f"{locked[idx]:#04x}, conflicts with {b:#04x}"
                )
            else:
                buf[idx] = b
                locked[idx] = b
    elif c.kind == "byte_eq":
        b = int(c.value) & 0xFF
        if c.offset in locked and locked[c.offset] != b:
            conflicts.append(
                f"byte_eq at offset {c.offset}: locked to {locked[c.offset]:#04x}, "
                f"conflicts with {b:#04x}"
            )
        else:
            buf[c.offset] = b
            locked[c.offset] = b
    elif c.kind in ("u16_be", "u16_le", "u32_be", "u32_le"):
        fmt = {
            "u16_be": ">H",
            "u16_le": "<H",
            "u32_be": ">I",
            "u32_le": "<I",
        }[c.kind]
        packed = struct.pack(fmt, int(c.value) & (0xFFFF if fmt.endswith("H") else 0xFFFFFFFF))
        for i, b in enumerate(packed):
            idx = c.offset + i
            if idx in locked and locked[idx] != b:
                conflicts.append(
                    f"{c.kind} at offset {c.offset}: byte {idx} locked to "
                    f"{locked[idx]:#04x}, conflicts with {b:#04x}"
                )
            else:
                buf[idx] = b
                locked[idx] = b


def _solve_byte_sum(
    buf: bytearray,
    locked: dict[int, int],
    c: BufferConstraint,
    conflicts: list[str],
) -> None:
    """Solve a byte_sum constraint: buf[offset] + buf[span_start] == value (mod 256)."""
    target = int(c.value) & 0xFF
    off_locked = c.offset in locked
    span_locked = c.span_start in locked

    if off_locked and span_locked:
        if (buf[c.offset] + buf[c.span_start]) & 0xFF != target:
            conflicts.append(
                f"byte_sum: buf[{c.offset}] + buf[{c.span_start}] = "
                f"{(buf[c.offset] + buf[c.span_start]) & 0xFF:#04x}, expected {target:#04x}"
            )
    elif off_locked:
        buf[c.span_start] = (target - buf[c.offset]) & 0xFF
        locked[c.span_start] = buf[c.span_start]
    elif span_locked:
        buf[c.offset] = (target - buf[c.span_start]) & 0xFF
        locked[c.offset] = buf[c.offset]
    else:
        buf[c.offset] = 0
        locked[c.offset] = 0
        buf[c.span_start] = target
        locked[c.span_start] = target


def _write_checksum(
    buf: bytearray,
    locked: dict[int, int],
    c: BufferConstraint,
    conflicts: list[str],
) -> None:
    """Write a trailing/embedded checksum constraint into the buffer."""
    end = c.span_end if c.span_end is not None else c.offset
    if c.kind == "xor_checksum":
        x = 0
        for i in range(c.span_start, end):
            x ^= buf[i]
        if c.offset in locked and locked[c.offset] != x:
            conflicts.append(
                f"xor_checksum at offset {c.offset}: locked to {locked[c.offset]:#04x}, "
                f"computed {x:#04x}"
            )
        else:
            buf[c.offset] = x
            locked[c.offset] = x
    elif c.kind in ("crc32_be", "crc32_le"):
        crc = zlib.crc32(bytes(buf[c.span_start:end])) & 0xFFFFFFFF
        fmt = ">I" if c.kind == "crc32_be" else "<I"
        packed = struct.pack(fmt, crc)
        for i, b in enumerate(packed):
            idx = c.offset + i
            if idx in locked and locked[idx] != b:
                conflicts.append(
                    f"{c.kind} at offset {c.offset}: byte {idx} locked to "
                    f"{locked[idx]:#04x}, conflicts with {b:#04x}"
                )
            else:
                buf[idx] = b
                locked[idx] = b


def verify_buffer_constraints(
    payload: bytes, constraints: Sequence[BufferConstraint]
) -> tuple[bool, list[str]]:
    """Verify that a payload satisfies all given constraints.

    Returns (all_satisfied, list_of_conflict_messages).
    """
    conflicts: list[str] = []
    for c in constraints:
        if c.kind == "min_len":
            if len(payload) < int(c.value):
                conflicts.append(f"min_len: payload length {len(payload)} < {int(c.value)}")
        elif c.kind == "magic_bytes":
            expected = c.value
            start = c.offset
            end = c.offset + len(expected)
            if start < 0 or end > len(payload):
                conflicts.append(
                    f"magic_bytes at offset {c.offset}: out of bounds "
                    f"(offset {start}, length {len(expected)}, payload length {len(payload)})"
                )
            elif payload[start:end] != expected:
                conflicts.append(
                    f"magic_bytes at offset {c.offset}: expected {expected.hex()}, "
                    f"got {payload[start:end].hex()}"
                )
        elif c.kind == "byte_eq":
            start = c.offset
            end = c.offset + 1
            if start < 0 or end > len(payload):
                conflicts.append(
                    f"byte_eq at offset {c.offset}: out of bounds "
                    f"(offset {start}, length {end - start}, payload length {len(payload)})"
                )
            elif payload[start] != (int(c.value) & 0xFF):
                conflicts.append(
                    f"byte_eq at offset {c.offset}: expected {int(c.value) & 0xFF:#04x}, "
                    f"got {payload[start]:#04x}"
                )
        elif c.kind in ("u16_be", "u16_le", "u32_be", "u32_le"):
            fmt = {
                "u16_be": ">H",
                "u16_le": "<H",
                "u32_be": ">I",
                "u32_le": "<I",
            }[c.kind]
            size = 2 if fmt.endswith("H") else 4
            start = c.offset
            end = c.offset + size
            if start < 0 or end > len(payload):
                conflicts.append(
                    f"{c.kind} at offset {c.offset}: out of bounds "
                    f"(offset {start}, length {size}, payload length {len(payload)})"
                )
            else:
                expected = struct.pack(fmt, int(c.value) & (0xFFFF if size == 2 else 0xFFFFFFFF))
                actual = payload[start:end]
                if actual != expected:
                    conflicts.append(
                        f"{c.kind} at offset {c.offset}: expected {expected.hex()}, "
                        f"got {actual.hex()}"
                    )
        elif c.kind == "byte_sum":
            start = c.offset
            span_start = c.span_start
            if (
                start < 0
                or span_start < 0
                or start >= len(payload)
                or span_start >= len(payload)
            ):
                conflicts.append(
                    f"byte_sum: out of bounds "
                    f"(offset {start}, span_start {span_start}, "
                    f"payload length {len(payload)})"
                )
            else:
                target = int(c.value) & 0xFF
                actual = (payload[start] + payload[span_start]) & 0xFF
                if actual != target:
                    conflicts.append(
                        f"byte_sum: buf[{start}] + buf[{span_start}] = {actual:#04x}, "
                        f"expected {target:#04x}"
                    )
        elif c.kind == "xor_checksum":
            start = c.offset
            span_start = c.span_start
            end = c.span_end if c.span_end is not None else c.offset
            if (
                start < 0
                or span_start < 0
                or end > len(payload)
                or start >= len(payload)
            ):
                conflicts.append(
                    f"xor_checksum at offset {c.offset}: out of bounds "
                    f"(offset {start}, span_start {span_start}, span_end {end}, "
                    f"payload length {len(payload)})"
                )
            else:
                x = 0
                for i in range(span_start, end):
                    x ^= payload[i]
                if payload[start] != x:
                    conflicts.append(
                        f"xor_checksum at offset {c.offset}: expected {x:#04x}, "
                        f"got {payload[start]:#04x}"
                    )
        elif c.kind in ("crc32_be", "crc32_le"):
            start = c.offset
            span_start = c.span_start
            end = c.span_end if c.span_end is not None else c.offset
            if (
                start < 0
                or span_start < 0
                or end > len(payload)
                or start + 4 > len(payload)
            ):
                conflicts.append(
                    f"{c.kind} at offset {c.offset}: out of bounds "
                    f"(offset {start}, span_start {span_start}, span_end {end}, "
                    f"payload length {len(payload)})"
                )
            else:
                crc = zlib.crc32(bytes(payload[span_start:end])) & 0xFFFFFFFF
                fmt = ">I" if c.kind == "crc32_be" else "<I"
                expected = struct.pack(fmt, crc)
                actual = payload[start : start + 4]
                if actual != expected:
                    conflicts.append(
                        f"{c.kind} at offset {c.offset}: expected {expected.hex()}, "
                        f"got {actual.hex()}"
                    )
    return (len(conflicts) == 0, conflicts)


def solve_buffer_constraints(
    constraints: Sequence[BufferConstraint],
    *,
    base_length: int = 16,
    max_length: int = 4096,
) -> SolvedInput:
    """Solve a set of buffer constraints into a concrete payload.

    Deterministic multi-phase algorithm:
      Phase 1: fixed structural constraints (magic, byte_eq, u16/u32)
      Phase 2: relational arithmetic (byte_sum)
      Phase 3: trailing/embedded checksums (xor_checksum, crc32)
      Phase 4: independent self-verification
    """
    conflicts: list[str] = []

    # Step 1: validate bounds
    if base_length < 0 or max_length < 0 or base_length > max_length or max_length > 65536:
        return SolvedInput(
            satisfiable=False,
            payload=b"",
            payload_hex="",
            satisfied_count=0,
            total_constraints=len(constraints),
            conflicts=[
                f"invalid bounds: base_length={base_length}, max_length={max_length} "
                f"(need 0 <= base_length <= max_length <= 65536)"
            ],
        )

    # Step 2: compute required buffer length
    buf_len = base_length
    for c in constraints:
        if c.kind == "min_len":
            buf_len = max(buf_len, int(c.value))
        end_off = _constraint_end_offset(c)
        if end_off > buf_len:
            buf_len = end_off
        # Also ensure span_end is within bounds for checksums
        if c.kind in ("xor_checksum", "crc32_be", "crc32_le") and c.span_end is not None and c.span_end > buf_len:
            buf_len = c.span_end

    if buf_len > max_length:
        return SolvedInput(
            satisfiable=False,
            payload=b"",
            payload_hex="",
            satisfied_count=0,
            total_constraints=len(constraints),
            conflicts=[
                f"required buffer length {buf_len} exceeds max_length {max_length}"
            ],
        )

    # Check for negative offsets or offsets >= max_length
    for c in constraints:
        if c.offset < 0 or c.offset >= max_length:
            conflicts.append(
                f"constraint '{c.kind}' has invalid offset {c.offset} "
                f"(must be 0 <= offset < {max_length})"
            )
        if c.span_start < 0 or c.span_start >= max_length:
            conflicts.append(
                f"constraint '{c.kind}' has invalid span_start {c.span_start} "
                f"(must be 0 <= span_start < {max_length})"
            )
        if c.span_end is not None and (c.span_end < 0 or c.span_end > max_length):
            conflicts.append(
                f"constraint '{c.kind}' has invalid span_end {c.span_end} "
                f"(must be 0 <= span_end <= {max_length})"
            )
        if c.kind == "min_len" and int(c.value) < 0:
            conflicts.append(f"min_len constraint has negative value {int(c.value)}")

    if conflicts:
        return SolvedInput(
            satisfiable=False,
            payload=b"",
            payload_hex="",
            satisfied_count=0,
            total_constraints=len(constraints),
            conflicts=conflicts,
        )

    # Step 3: allocate buffer and locked map
    buf = bytearray(buf_len)
    locked: dict[int, int] = {}

    # Phase 1: fixed structural constraints
    for c in constraints:
        if c.kind in _FIXED_KINDS:
            _write_fixed(buf, locked, c, conflicts)

    # Phase 2: relational arithmetic constraints
    for c in constraints:
        if c.kind in _RELATIONAL_KINDS:
            _solve_byte_sum(buf, locked, c, conflicts)

    # Phase 3: trailing / embedded checksums
    for c in constraints:
        if c.kind in _CHECKSUM_KINDS:
            _write_checksum(buf, locked, c, conflicts)

    # Phase 4: independent self-verification
    ok, verify_conflicts = verify_buffer_constraints(bytes(buf), constraints)
    all_conflicts = conflicts + verify_conflicts
    satisfied_count = len(constraints) - len(all_conflicts) if all_conflicts else len(constraints)

    return SolvedInput(
        satisfiable=(not all_conflicts and ok),
        payload=bytes(buf),
        payload_hex=buf.hex(),
        satisfied_count=satisfied_count,
        total_constraints=len(constraints),
        conflicts=all_conflicts,
    )
