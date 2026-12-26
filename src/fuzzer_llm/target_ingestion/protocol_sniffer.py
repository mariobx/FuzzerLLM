"""Wave M M583: Magic-Byte Protocol Sniffer & Corpus Strategy Selector."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

_SNIFF_LIMIT = 4096

_HTTP_PREFIXES = (b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ", b"PATCH ", b"HTTP/1.", b"HTTP/2")
_SQL_PREFIXES = ("SELECT ", "INSERT ", "UPDATE ", "DELETE ", "CREATE ", "WITH ")


@dataclass(frozen=True)
class ProtocolDetection:
    """Result of magic-byte protocol detection."""

    protocol: str
    confidence: float
    magic_hex: str
    recommended_grammar: str
    recommended_mutators: tuple[str, ...]

    def to_dict(self) -> dict:
        return {
            "protocol": self.protocol,
            "confidence": self.confidence,
            "magic_hex": self.magic_hex,
            "recommended_grammar": self.recommended_grammar,
            "recommended_mutators": list(self.recommended_mutators),
        }


def _unknown(data: bytes) -> ProtocolDetection:
    magic = data[:8].hex() if isinstance(data, (bytes, bytearray)) else ""
    return ProtocolDetection(
        protocol="raw_binary",
        confidence=0.3,
        magic_hex=magic,
        recommended_grammar="binary_tlv",
        recommended_mutators=("i2s", "havoc"),
    )


def _fallback(data: bytes) -> ProtocolDetection:
    magic = data[:8].hex() if isinstance(data, (bytes, bytearray)) else ""
    sample = data[:min(len(data), 512)]
    non_printable = sum(1 for b in sample if b < 0x20 and b not in (0x09, 0x0A, 0x0D))
    ratio = non_printable / max(len(sample), 1)
    if ratio > 0.2:
        return ProtocolDetection(
            protocol="raw_binary",
            confidence=0.3,
            magic_hex=magic,
            recommended_grammar="binary_tlv",
            recommended_mutators=("i2s", "havoc"),
        )
    return ProtocolDetection(
        protocol="plain_text",
        confidence=0.3,
        magic_hex=magic,
        recommended_grammar="http_request",
        recommended_mutators=("grammar", "dict", "splice"),
    )


def _is_protobuf_tlv(data: bytes) -> bool:
    if len(data) < 4:
        return False
    # Check big-endian length prefix
    be_len = int.from_bytes(data[:2], "big")
    if be_len == len(data) - 2 and be_len > 0:
        return True
    be_len4 = int.from_bytes(data[:4], "big")
    if be_len4 == len(data) - 4 and be_len4 > 0:
        return True
    # Check little-endian length prefix
    le_len = int.from_bytes(data[:2], "little")
    if le_len == len(data) - 2 and le_len > 0:
        return True
    le_len4 = int.from_bytes(data[:4], "little")
    if le_len4 == len(data) - 4 and le_len4 > 0:
        return True
    # Heuristic: check first few bytes for valid protobuf field tags
    pos = 0
    valid_tags = 0
    checks = min(len(data), 16)
    while pos < checks:
        b = data[pos]
        wire_type = b & 0x07
        field_num = (b >> 3) & 0x1F
        if wire_type in (0, 1, 2, 5) and 1 <= field_num <= 31:
            valid_tags += 1
            pos += 1
        else:
            break
    return valid_tags >= 2


def sniff_bytes(data: bytes) -> ProtocolDetection:
    """Inspect first 4096 bytes of *data* and detect the protocol."""
    if not isinstance(data, (bytes, bytearray)):
        return _unknown(b"")

    data = bytes(data)[:_SNIFF_LIMIT]
    magic_hex = data[:8].hex()

    # ELF
    if data[:4] == b"\x7fELF":
        return ProtocolDetection("elf", 0.95, magic_hex, "binary_tlv", ("i2s", "havoc", "dict"))

    # WASM
    if data[:4] == b"\x00asm":
        return ProtocolDetection("wasm", 0.95, magic_hex, "binary_tlv", ("i2s", "splice", "havoc"))

    # PNG
    if data[:8] == b"\x89PNG\r\n\x1a\n":
        return ProtocolDetection("png", 0.97, magic_hex, "chunk_tlv", ("i2s", "dict", "bitflip"))

    # ZIP
    if data[:4] in (b"PK\x03\x04", b"PK\x05\x06"):
        return ProtocolDetection("zip", 0.95, magic_hex, "binary_tlv", ("i2s", "havoc"))

    # PDF
    if data[:5] == b"%PDF-":
        return ProtocolDetection("pdf", 0.95, magic_hex, "pdf_obj", ("grammar", "dict", "splice"))

    # HTTP
    for prefix in _HTTP_PREFIXES:
        if data.startswith(prefix):
            return ProtocolDetection("http", 0.92, magic_hex, "http_request", ("grammar", "dict", "i2s"))

    # XML
    stripped = data.strip()
    if stripped.startswith(b"<?xml") or (stripped.startswith(b"<") and b">" in stripped):
        return ProtocolDetection("xml", 0.90, magic_hex, "xml_tree", ("grammar", "splice", "dict"))

    # JSON
    if stripped.startswith(b"{") or stripped.startswith(b"["):
        try:
            json.loads(data)
            return ProtocolDetection("json", 0.93, magic_hex, "json_cfg", ("grammar", "splice", "dict"))
        except (json.JSONDecodeError, ValueError):
            text = data.decode("utf-8", errors="replace")
            if ":" in text or "," in text:
                return ProtocolDetection("json", 0.75, magic_hex, "json_cfg", ("grammar", "splice", "dict"))

    # SQL
    try:
        upper = data[:64].decode("utf-8", errors="replace").upper().strip()
        for prefix in _SQL_PREFIXES:
            if upper.startswith(prefix):
                return ProtocolDetection("sql", 0.88, magic_hex, "sql_stmt", ("grammar", "dict"))
    except Exception:
        pass

    # Protobuf/TLV heuristic
    if len(data) >= 4 and any(b < 9 or (13 < b < 32) or b > 126 for b in data) and _is_protobuf_tlv(data):
        return ProtocolDetection(
            "protobuf_tlv", 0.70, magic_hex, "binary_tlv", ("i2s", "havoc", "bitflip")
        )

    return _fallback(data)


def sniff_corpus_dir(
    corpus_dir: Path,
    *,
    max_files: int = 256,
    max_bytes_per_file: int = 4096,
) -> dict[str, int]:
    """Return sorted count dict {protocol: count} over up to max_files regular files."""
    if not corpus_dir.is_dir():
        return {}

    counts: dict[str, int] = {}
    file_count = 0

    for entry in sorted(corpus_dir.iterdir()):
        if file_count >= max_files:
            break
        if not entry.is_file():
            continue
        try:
            raw = entry.read_bytes()[:max_bytes_per_file]
        except OSError:
            continue
        det = sniff_bytes(raw)
        counts[det.protocol] = counts.get(det.protocol, 0) + 1
        file_count += 1

    return dict(sorted(counts.items()))


def recommend_strategy(data: bytes) -> dict[str, Any]:
    """Return a strategy recommendation dict based on protocol detection."""
    det = sniff_bytes(data)
    return {
        "protocol": det.protocol,
        "confidence": det.confidence,
        "grammar": det.recommended_grammar,
        "enable_i2s": "i2s" in det.recommended_mutators,
        "mutators": list(det.recommended_mutators),
        "magic_hex": det.magic_hex,
    }