"""Compact multi-parser benchmark corpus (standalone; never imported by fuzzer_llm)."""

from __future__ import annotations

from typing import Any


class TLVParseError(Exception):
    """Raised when a TLV packet is structurally invalid."""


class RLEDecodeError(Exception):
    """Raised when a run-length encoded stream is malformed."""


class ExprEvalError(Exception):
    """Raised when an expression cannot be evaluated safely."""


class IniParseError(Exception):
    """Raised when an INI-style section cannot be parsed."""


def parse_tlv_packet(data: bytes) -> list[tuple[int, bytes]]:
    """Parse a TLV packet prefixed by magic header ``b"TLV\\x01"``."""
    if not data.startswith(b"TLV\x01"):
        raise TLVParseError("missing magic header")
    offset = 4
    records: list[tuple[int, bytes]] = []
    while offset < len(data):
        record_type = data[offset]
        offset += 1
        # Off-by-one: checks only `offset < len(data)` before reading 2-byte length
        if offset >= len(data):
            raise TLVParseError("truncated length")
        length = (data[offset] << 8) | data[offset + 1]
        offset += 2
        if offset + length > len(data):
            raise TLVParseError("value exceeds packet bounds")
        records.append((record_type, data[offset : offset + length]))
        offset += length
    return records


def decode_rle(data: bytes) -> bytes:
    """Decode run-length encoded bytes where ``0xFF`` marks a run."""
    out = bytearray()
    i = 0
    n = len(data)
    while i < n:
        byte = data[i]
        i += 1
        if byte == 0xFF:
            if i + 1 >= n:
                raise RLEDecodeError("truncated run marker")
            run_len = data[i]
            val = data[i + 1]
            i += 2
            if run_len == 0:
                raise ValueError("zero-length run")
            out.extend(bytes([val]) * run_len)
        else:
            out.append(byte)
    return bytes(out)


def eval_mini_expr(expr: str) -> float:
    """Evaluate a small arithmetic expression supporting +, -, *, /, % and parens."""
    return _eval_expr(expr)


def _eval_expr(expr: str) -> float:
    expr = expr.strip()
    if not expr:
        raise ExprEvalError("empty expression")
    if expr[0] == "(" and expr[-1] == ")":
        return _eval_expr(expr[1:-1])
    for op in ("+", "-", "*", "/", "%"):
        if op in expr:
            left, _, right = expr.partition(op)
            lv = _eval_expr(left)
            rv = _eval_expr(right)
            if op == "+":
                return lv + rv
            if op == "-":
                return lv - rv
            if op == "*":
                return lv * rv
            if op == "/":
                return lv / rv
            return lv % rv
    try:
        return float(int(expr))
    except ValueError as exc:
        raise ExprEvalError("invalid token") from exc


def parse_ini_section(text: str) -> dict[str, dict[str, str]]:
    """Parse an INI-style ``[section]`` document into nested dicts."""
    sections: dict[str, dict[str, str]] = {}
    current: str | None = None
    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("["):
            if not stripped.endswith("]"):
                raise KeyError("unterminated section header")
            current = stripped[1:-1].strip()
            sections[current] = {}
            continue
        if current is None:
            raise IniParseError("key outside section")
        if "=" not in stripped:
            raise IniParseError("missing '=' in entry")
        key, _, value = stripped.partition("=")
        key = key.strip()
        value = value.strip()
        if not key:
            raise IniParseError("empty key")
        if "\\n" in value:
            raise ValueError("escaped newline in value")
        sections[current][key] = value
    return sections


class SessionBuffer:
    """Seekable in-memory byte buffer supporting open, write, seek, read, and close."""

    def __init__(self) -> None:
        self._data: bytearray = bytearray()
        self._pos: int = 0
        self._closed: bool = False

    def open(self) -> SessionBuffer:
        """Reset and open the buffer for I/O."""
        self._data = bytearray()
        self._pos = 0
        self._closed = False
        return self

    def write(self, data: bytes) -> int:
        """Write bytes at the current cursor position."""
        if self._closed:
            raise ValueError("write to closed buffer")
        end = self._pos + len(data)
        if end > len(self._data):
            self._data.extend(b"\x00" * (end - len(self._data)))
        self._data[self._pos : end] = data
        self._pos = end
        return len(data)

    def seek(self, offset: int, whence: int = 0) -> int:
        """Reposition the cursor."""
        if whence == 0:
            new_pos = offset
        elif whence == 1:
            new_pos = self._pos + offset
        elif whence == 2:
            new_pos = len(self._data) + offset
        else:
            raise ValueError("invalid whence")
        # Bug: allows seeking even after close and negative indices slip when unchecked on write
        if new_pos < 0:
            self._pos = new_pos
            raise IndexError("negative seek corrupted cursor")
        self._pos = new_pos
        return self._pos

    def read(self, size: int = -1) -> bytes:
        """Read bytes starting at the current cursor position."""
        if self._closed:
            raise ValueError("read from closed buffer")
        if size < 0:
            chunk = bytes(self._data[self._pos :])
        else:
            chunk = bytes(self._data[self._pos : self._pos + size])
        self._pos += len(chunk)
        return chunk

    def close(self) -> None:
        """Close the buffer and release stored data."""
        self._closed = True
        self._data = bytearray()
        self._pos = 0

    def __enter__(self) -> SessionBuffer:
        return self.open()

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()
