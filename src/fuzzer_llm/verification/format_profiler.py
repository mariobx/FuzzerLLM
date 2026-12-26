"""Offline multi-language seed corpus format signature profiler & AFL++ dictionary generator."""

from __future__ import annotations

import re
import struct
from collections import Counter
from pathlib import Path
from typing import Any

MAX_FILES = 1024
MAX_BYTES_PER_FILE = 65536

_TOKEN_RE = re.compile(rb"[A-Za-z0-9_./:-]{3,32}")

_DELIMITERS = {":", "=", ",", ";", "\n", "\t", "{", "[", "<", "/"}


def _escape_byte(b: int) -> str:
    """Escape a single byte for AFL++ dictionary format."""
    ch = chr(b)
    if ch == '"':
        return "\\x22"
    if ch == "\\":
        return "\\x5c"
    if 0x20 <= b < 0x7F:
        return ch
    return f"\\x{b:02x}"


def _escape_bytes(data: bytes) -> str:
    """Escape raw bytes for inclusion in an AFL++ dictionary string value."""
    return "".join(_escape_byte(b) for b in data)


def profile_corpus_format(
    corpus_dir: Path,
    max_files: int = 256,
    max_bytes_per_file: int = 65536,
) -> dict[str, Any]:
    """Profile the format signatures of a seed corpus directory.

    Returns a deterministic JSON-serializable dictionary describing magic prefixes,
    delimiters, length-prefix framing hints, tokens, and text classification.
    """
    root = Path(corpus_dir).resolve()

    empty_profile: dict[str, Any] = {
        "files_scanned": 0,
        "magic_prefixes": [],
        "delimiters": {},
        "length_prefix_hints": [],
        "tokens": [],
        "is_mostly_text": False,
    }

    if not root.is_dir():
        return empty_profile

    # Clamp limits
    file_cap = max(1, min(max_files, MAX_FILES))
    byte_cap = max(1, min(max_bytes_per_file, MAX_BYTES_PER_FILE))

    # Collect regular files (no symlinks escaping root), sorted by relative path
    collected: list[tuple[str, Path]] = []
    for entry in root.rglob("*"):
        try:
            resolved = entry.resolve()
        except OSError:
            continue
        # Skip symlinks that escape root
        if entry.is_symlink():
            try:
                resolved.relative_to(root)
            except ValueError:
                continue
        if not resolved.is_file():
            continue
        # Verify still under root after resolution
        try:
            rel = str(resolved.relative_to(root))
        except ValueError:
            continue
        collected.append((rel, resolved))

    collected.sort(key=lambda t: t[0])
    collected = collected[:file_cap]

    files_scanned = 0
    magic_counter: Counter[bytes] = Counter()
    delim_counter: Counter[str] = Counter()
    token_counter: Counter[bytes] = Counter()
    length_hints: set[str] = set()
    total_bytes_sampled = 0
    printable_or_ws_bytes = 0

    for _rel, path in collected:
        try:
            with path.open("rb") as fh:
                data = fh.read(byte_cap)
        except OSError:
            continue

        if not data:
            continue

        files_scanned += 1
        data_len = len(data)

        # --- Magic prefixes ---
        prefix_len = 4 if data_len >= 4 else 2
        if data_len >= prefix_len:
            magic_counter[data[:prefix_len]] += 1

        # --- Delimiter frequency ---
        for ch in _DELIMITERS:
            delim_counter[ch] += data.count(ch.encode("ascii"))

        # --- Length-prefix framing hints ---
        if data_len >= 2:
            val_u16_be = struct.unpack(">H", data[:2])[0]
            if val_u16_be == data_len - 2 or val_u16_be == data_len:
                length_hints.add("u16_be")
            val_u16_le = struct.unpack("<H", data[:2])[0]
            if val_u16_le == data_len - 2 or val_u16_le == data_len:
                length_hints.add("u16_le")

        if data_len >= 4:
            val_u32_be = struct.unpack(">I", data[:4])[0]
            if val_u32_be == data_len - 4 or val_u32_be == data_len:
                length_hints.add("u32_be")
            val_u32_le = struct.unpack("<I", data[:4])[0]
            if val_u32_le == data_len - 4 or val_u32_le == data_len:
                length_hints.add("u32_le")

        # --- Tokens ---
        tokens_in_file = _TOKEN_RE.findall(data)
        for tok in tokens_in_file:
            token_counter[tok] += 1

        # --- Text classification ---
        total_bytes_sampled += data_len
        for b in data:
            if (0x20 <= b <= 0x7E) or b in (0x0A, 0x0D, 0x09):
                printable_or_ws_bytes += 1

    # Build magic_prefixes list: top 12 by count descending
    magic_sorted = sorted(magic_counter.items(), key=lambda x: (-x[1], x[0]))[:12]
    magic_prefixes_list = [
        {"hex": item[0].hex(), "count": item[1]} for item in magic_sorted
    ]

    # Build delimiters dict (only those with count > 0)
    delimiters_dict: dict[str, int] = {}
    for ch in sorted(_DELIMITERS):
        cnt = delim_counter.get(ch, 0)
        if cnt > 0:
            delimiters_dict[ch] = cnt

    # Build length_prefix_hints list (sorted for determinism)
    length_prefix_hints_list = sorted(length_hints)

    # Build tokens list: top 64 by (-count, token)
    tokens_sorted = sorted(token_counter.items(), key=lambda x: (-x[1], x[0]))[:64]
    tokens_list = [
        {"token": item[0].decode("ascii", errors="replace"), "count": item[1]}
        for item in tokens_sorted
    ]

    # is_mostly_text
    if total_bytes_sampled > 0:
        ratio = printable_or_ws_bytes / total_bytes_sampled
        is_mostly_text = ratio >= 0.80
    else:
        is_mostly_text = False

    return {
        "files_scanned": files_scanned,
        "magic_prefixes": magic_prefixes_list,
        "delimiters": delimiters_dict,
        "length_prefix_hints": length_prefix_hints_list,
        "tokens": tokens_list,
        "is_mostly_text": is_mostly_text,
    }


def format_profile_to_afl_dict(profile: dict[str, Any], max_tokens: int = 128) -> str:
    """Convert a profile dictionary into valid AFL++/libFuzzer dictionary lines.

    Each line follows the format: name="escaped_value"
    Non-printable, quote, and backslash bytes are escaped as \\xNN.
    Output is capped at max(1, min(max_tokens, 512)) entries.
    """
    cap = max(1, min(max_tokens, 512))
    lines: list[str] = []

    # Magic prefixes
    magic_prefixes = profile.get("magic_prefixes", [])
    for entry in magic_prefixes:
        if len(lines) >= cap:
            break
        hex_str = entry.get("hex", "")
        if not hex_str:
            continue
        try:
            raw = bytes.fromhex(hex_str)
        except ValueError:
            continue
        escaped = _escape_bytes(raw)
        lines.append(f'magic_{len(lines)}="{escaped}"')

    # Tokens
    tokens = profile.get("tokens", [])
    for entry in tokens:
        if len(lines) >= cap:
            break
        token_str = entry.get("token", "")
        if not token_str:
            continue
        raw = token_str.encode("ascii", errors="replace")
        escaped = _escape_bytes(raw)
        lines.append(f'tok_{len(lines)}="{escaped}"')

    # Delimiters (as single-byte entries)
    delimiters = profile.get("delimiters", {})
    for ch, _count in sorted(delimiters.items()):
        if len(lines) >= cap:
            break
        raw = ch.encode("ascii")
        escaped = _escape_bytes(raw)
        lines.append(f'delim_{len(lines)}="{escaped}"')

    return "\n".join(lines) + "\n" if lines else ""