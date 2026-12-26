"""Multi-Language AST and Literal Auto-Dictionary Extractor for libFuzzer/AFL++."""

from __future__ import annotations

import ast
import contextlib
import re
from collections import Counter
from dataclasses import dataclass

_MAX_INPUT = 200_000

_PROTOCOL_TOKENS = [
    b"HTTP/1.1", b"HTTP/1.0", b"HTTP/2", b"Content-Length", b"Content-Type",
    b"Authorization", b"Bearer ", b"Basic ", b"Transfer-Encoding",
    b"chunked", b"MIME-Version", b"multipart/", b"boundary=",
    b"application/json", b"text/html", b"text/plain", b"application/xml",
    b"Accept:", b"User-Agent:", b"Host:", b"Connection:", b"Cache-Control:",
]

_RE_DOUBLE = re.compile(r'"((?:[^"\\]|\\.)*)"')
_RE_SINGLE = re.compile(r"'((?:[^'\\]|\\.)*)'")
_RE_BYTE_DQ = re.compile(r'b"((?:[^"\\]|\\.)*)"')
_RE_BYTE_SQ = re.compile(r"b'((?:[^'\\]|\\.)*)'")
_RE_HEX = re.compile(r'\b0x([0-9a-fA-F]{4,16})\b')
_RE_WS_ONLY = re.compile(r'^[\s\x00-\x1f]*$')


@dataclass
class ExtractedToken:
    """A single extracted dictionary token with provenance metadata."""

    value: bytes
    source: str  # "string_literal", "magic_hex", "compare_const", "protocol_delim"
    frequency: int = 1

    def to_dict(self) -> dict:
        """Return a JSON-serialisable representation."""
        return {
            "value": self.value.hex(),
            "source": self.source,
            "frequency": self.frequency,
        }


# ── internal helpers ────────────────────────────────────────────────────────

def _safe(s: str) -> str:
    """Cap length and replace lone surrogates so downstream regex never explodes."""
    if not isinstance(s, str):
        return ""
    if len(s) > _MAX_INPUT:
        s = s[:_MAX_INPUT]
    try:
        s.encode("utf-8")
    except UnicodeEncodeError:
        chars: list[str] = []
        for ch in s:
            try:
                ch.encode("utf-8")
                chars.append(ch)
            except (UnicodeEncodeError, ValueError):
                chars.append("\ufffd")
        s = "".join(chars)
    return s


def _acceptable(data: bytes, lo: int, hi: int) -> bool:
    """True when *data* is printable-ASCII only and within length bounds."""
    if not (lo <= len(data) <= hi):
        return False
    return all(0x20 <= b < 0x7F for b in data)


def _py_ast_strings(source: str) -> list[tuple[bytes, str]]:
    """Extract string/bytes constants from Python AST; returns (raw_bytes, source_tag)."""
    results: list[tuple[bytes, str]] = []
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError, MemoryError, RecursionError):
        return results

    for node in ast.walk(tree):
        if isinstance(node, ast.Constant):
            val = node.value
            tag = "string_literal"
            if isinstance(val, str):
                with contextlib.suppress(Exception):
                    results.append((val.encode("utf-8", errors="replace"), tag))
            elif isinstance(val, bytes):
                results.append((val, tag))
    return results


def _regex_strings(source: str) -> list[tuple[bytes, str]]:
    """Extract quoted / byte string literals via regex."""
    results: list[tuple[bytes, str]] = []
    for pat in (_RE_DOUBLE, _RE_SINGLE):
        for m in pat.finditer(source):
            try:
                raw = m.group(1).encode("utf-8", errors="replace")
            except Exception:
                continue
            if raw:
                results.append((raw, "string_literal"))

    for pat in (_RE_BYTE_DQ, _RE_BYTE_SQ):
        for m in pat.finditer(source):
            try:
                raw = m.group(1).encode("latin-1", errors="replace")
            except Exception:
                continue
            if raw:
                results.append((raw, "string_literal"))
    return results


def _magic_hex_tokens(source: str) -> list[tuple[bytes, str]]:
    """Convert 0x-prefixed hex constants to printable byte representations."""
    results: list[tuple[bytes, str]] = []
    for m in _RE_HEX.finditer(source):
        hx = m.group(1)
        try:
            n = int(hx, 16)
        except (ValueError, OverflowError):
            continue
        if n == 0:
            continue
        byte_len = max(1, (n.bit_length() + 7) // 8)

        # raw hex string token
        results.append((hx.encode("ascii"), "magic_hex"))

        # big-endian bytes (only if all printable)
        be = n.to_bytes(byte_len, "big")
        if _acceptable(be, 2, 64):
            results.append((be, "magic_hex"))

        # little-endian bytes (only if different from BE and all printable)
        le = n.to_bytes(byte_len, "little")
        if le != be and _acceptable(le, 2, 64):
            results.append((le, "magic_hex"))
    return results


def _protocol_tokens(source: str) -> list[tuple[bytes, str]]:
    """Return well-known protocol / header tokens found in *source*."""
    results: list[tuple[bytes, str]] = []
    for tok in _PROTOCOL_TOKENS:
        if tok in source.encode("utf-8", errors="replace"):
            results.append((tok, "protocol_delim"))
    return results


# ── public API ──────────────────────────────────────────────────────────────

def extract_dict_tokens(
    source: str,
    language: str = "c",
    *,
    max_tokens: int = 128,
    min_len: int = 2,
    max_len: int = 64,
) -> list[str]:
    """Extract deterministic, frequency-prioritised dictionary token strings.

    Parameters
    ----------
    source : str
        Source code to analyse (capped at 200 000 characters).
    language : str
        ``"python"`` enables AST-based extraction; other values fall through
        to regex-only heuristics.
    max_tokens : int
        Upper bound on returned tokens.
    min_len / max_len : int
        Acceptable byte-length range for candidate tokens.

    Returns
    -------
    list[str]
        Deduplicated, frequency-sorted token strings (decoded as latin-1).
    """
    source = _safe(source)
    if not source:
        return []

    min_len = max(1, min(min_len, max_len))
    max_len = max(min_len, max_len)

    # ── gather candidates ───────────────────────────────────────────────
    candidates: list[tuple[bytes, str]] = []

    if language == "python":
        ast_results = _py_ast_strings(source)
        candidates.extend(ast_results)
        if not ast_results:
            # graceful fallback when syntax is invalid
            candidates.extend(_regex_strings(source))
    else:
        candidates.extend(_regex_strings(source))

    candidates.extend(_magic_hex_tokens(source))
    candidates.extend(_protocol_tokens(source))

    # ── filter & count ──────────────────────────────────────────────────
    freq: Counter[bytes] = Counter()
    provenance: dict[bytes, str] = {}

    for raw, tag in candidates:
        if not raw or _RE_WS_ONLY.match(raw.decode("latin-1", errors="replace")):
            continue
        if not _acceptable(raw, min_len, max_len):
            continue
        freq[raw] += 1
        if raw not in provenance:
            provenance[raw] = tag

    # ── sort by frequency desc then value asc for determinism ───────────
    ranked = sorted(freq.items(), key=lambda kv: (-kv[1], kv[0]))

    return [tok.decode("latin-1") for tok, _ in ranked[:max_tokens]]


def render_libfuzzer_dict(tokens: list[str] | list[bytes]) -> str:
    """Render a valid AFL++ / libFuzzer ``.dict`` file from *tokens*.

    Each line follows the syntax::

        tok_NNN="\\x41\\x42..."

    Special characters (``\\\\``, ``\\"``, ``\\n``, ``\\r``, ``\\t``) are
    properly escaped; all other non-printable or high bytes use ``\\xNN``.
    """
    lines: list[str] = []
    for idx, tok in enumerate(tokens):
        if isinstance(tok, str):
            try:
                data = tok.encode("utf-8", errors="surrogateescape")
            except Exception:
                data = tok.encode("latin-1", errors="replace")
        else:
            data = bytes(tok)

        parts: list[str] = []
        for b in data:
            if b == 0x5C:       # backslash
                parts.append("\\\\")
            elif b == 0x22:     # double-quote
                parts.append('\\"')
            elif b == 0x0A:     # newline
                parts.append("\\n")
            elif b == 0x0D:     # carriage-return
                parts.append("\\r")
            elif b == 0x09:     # tab
                parts.append("\\t")
            elif 0x20 <= b < 0x7F:
                parts.append(chr(b))
            else:
                parts.append(f"\\x{b:02x}")

        escaped = "".join(parts)
        lines.append(f'tok_{idx:03d}="{escaped}"')

    return "\n".join(lines) + ("\n" if lines else "")