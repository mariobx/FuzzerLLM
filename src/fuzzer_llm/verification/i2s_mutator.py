"""Wave I M550: RedQueen-style input-to-state comparison-pair mutator."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

_MAX_RAW_CHARS = 200_000
_MAX_PARSE_ITEMS = 4_096
_VALID_WIDTHS = (1, 2, 4, 8)
_HEX_PAIR_RE = re.compile(r"^\s*([0-9a-fA-F]+)\s*:\s*([0-9a-fA-F]+)\s*$")


@dataclass
class CmpPair:
    lhs: bytes
    rhs: bytes
    width: int = 0
    kind: str = "memcmp"

    def to_dict(self) -> dict[str, Any]:
        return {
            "lhs": self.lhs.hex(),
            "rhs": self.rhs.hex(),
            "width": self.width,
            "kind": self.kind,
        }


def _decode_hex_pair(lhs_hex: str, rhs_hex: str, width: int = 0, kind: str = "memcmp") -> CmpPair | None:
    if len(lhs_hex) > 4096 or len(rhs_hex) > 4096:
        return None
    if len(lhs_hex) % 2 or len(rhs_hex) % 2:
        return None
    try:
        lhs = bytes.fromhex(lhs_hex)
        rhs = bytes.fromhex(rhs_hex)
    except (ValueError, TypeError):
        return None
    if not lhs or not rhs:
        return None
    if width not in (0, *_VALID_WIDTHS):
        return None
    if width and (len(lhs) != width or len(rhs) != width):
        return None
    return CmpPair(lhs=lhs, rhs=rhs, width=width, kind=kind or "memcmp")


def _int_to_bytes(value: Any, width: int | None) -> bytes | None:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    if value < 0:
        return None
    if width is None:
        if value == 0:
            nbytes = 1
        else:
            nbytes = (value.bit_length() + 7) // 8
        if nbytes not in _VALID_WIDTHS:
            nbytes = 8 if nbytes > 8 else 4 if nbytes > 4 else 2 if nbytes > 2 else 1
    else:
        nbytes = width
    if nbytes not in _VALID_WIDTHS or value >= (1 << (8 * nbytes)):
        return None
    return value.to_bytes(nbytes, "little")


def _parse_json_line(line: str) -> CmpPair | None:
    try:
        obj = json.loads(line)
    except (ValueError, TypeError, RecursionError):
        return None
    if not isinstance(obj, dict):
        return None
    kind = obj.get("kind", "memcmp")
    if not isinstance(kind, str):
        kind = "memcmp"
    kind = kind[:64]
    width = 0
    if "width" in obj:
        width_raw = obj["width"]
        if not (
            isinstance(width_raw, int)
            and not isinstance(width_raw, bool)
            and width_raw in (0, 1, 2, 4, 8)
        ):
            return None
        width = width_raw
    lhs_raw = obj.get("lhs")
    rhs_raw = obj.get("rhs")
    if isinstance(lhs_raw, str) and isinstance(rhs_raw, str):
        return _decode_hex_pair(lhs_raw, rhs_raw, width, kind)
    if isinstance(lhs_raw, bool) or isinstance(rhs_raw, bool):
        return None
    if (
        isinstance(lhs_raw, int)
        and not isinstance(lhs_raw, bool)
        and isinstance(rhs_raw, int)
        and not isinstance(rhs_raw, bool)
    ):
        w = width or None
        lhs = _int_to_bytes(lhs_raw, w)
        rhs = _int_to_bytes(rhs_raw, w)
        if lhs is None or rhs is None:
            return None
        return CmpPair(lhs=lhs, rhs=rhs, width=width or len(lhs), kind=kind)
    return None


def parse_cmp_trace(raw: str) -> list[CmpPair]:
    if not isinstance(raw, str):
        return []
    if len(raw) > _MAX_RAW_CHARS:
        raw = raw[:_MAX_RAW_CHARS]
    out: list[CmpPair] = []
    for line in raw.splitlines():
        if len(out) >= _MAX_PARSE_ITEMS:
            break
        stripped = line.strip()
        if not stripped:
            continue
        pair: CmpPair | None = None
        if stripped.startswith("{"):
            pair = _parse_json_line(stripped)
        else:
            match = _HEX_PAIR_RE.match(stripped)
            if match:
                try:
                    pair = _decode_hex_pair(match.group(1), match.group(2))
                except (RecursionError, MemoryError):
                    pair = None
        if pair is not None:
            out.append(pair)
    return out


def _emit(out: list[bytes], seen: set[bytes], candidate: bytes, seed: bytes, max_out: int) -> bool:
    if len(out) >= max_out:
        return False
    if candidate == seed or candidate in seen:
        return True
    seen.add(candidate)
    out.append(candidate)
    return True


def _replace_all(seed: bytes, needle: bytes, repl: bytes, emit: Any, max_out: int) -> None:
    if not needle or needle == repl:
        return
    start = 0
    seen_positions = 0
    while seen_positions < 64:
        idx = seed.find(needle, start)
        if idx < 0:
            return
        candidate = seed[:idx] + repl + seed[idx + len(needle):]
        if not emit(candidate, max_out):
            return
        start = idx + 1
        seen_positions += 1


def _endian_flip(seed: bytes, needle: bytes, repl: bytes, emit: Any, max_out: int) -> None:
    _replace_all(seed, needle[::-1], repl[::-1], emit, max_out)


def apply_i2s_mutations(seed: bytes, pairs: list[CmpPair], *, max_out: int = 32) -> list[bytes]:
    if not isinstance(seed, (bytes, bytearray)) or max_out <= 0:
        return []
    seed = bytes(seed)
    out: list[bytes] = []
    seen: set[bytes] = set()

    def emit(candidate: bytes, cap: int = max_out) -> bool:
        return _emit(out, seen, candidate, seed, cap)

    for pair in pairs:
        if len(out) >= max_out:
            break
        lhs, rhs = pair.lhs, pair.rhs
        if not lhs or not rhs or lhs == rhs:
            continue
        # 1. Exact byte match, both directions, emitting both direct and
        # reversed-endian replacements for integer-width values.
        equal_width = len(lhs) == len(rhs) and len(lhs) in _VALID_WIDTHS
        _replace_all(seed, lhs, rhs, emit, max_out)
        _replace_all(seed, rhs, lhs, emit, max_out)
        if equal_width:
            _replace_all(seed, lhs, rhs[::-1], emit, max_out)
            _replace_all(seed, rhs, lhs[::-1], emit, max_out)
        # 2. Integer LE/BE encodings plus boundary flips.
        if not equal_width:
            continue
        width = len(lhs)
        mask = (1 << (8 * width)) - 1
        _endian_flip(seed, lhs, rhs, emit, max_out)
        _endian_flip(seed, rhs, lhs, emit, max_out)
        lhs_le = int.from_bytes(lhs, "little")
        rhs_le = int.from_bytes(rhs, "little")
        for mod in (rhs_le - 1, rhs_le + 1):
            val = mod & mask
            for enc in (val.to_bytes(width, "little"), val.to_bytes(width, "big")):
                _replace_all(seed, lhs, enc, emit, max_out)
                _replace_all(seed, lhs[::-1], enc, emit, max_out)
        for mod in (lhs_le - 1, lhs_le + 1):
            val = mod & mask
            for enc in (val.to_bytes(width, "little"), val.to_bytes(width, "big")):
                _replace_all(seed, rhs, enc, emit, max_out)
                _replace_all(seed, rhs[::-1], enc, emit, max_out)
    return out[:max_out]