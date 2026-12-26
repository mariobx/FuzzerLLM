"""Parser and protocol boundary detector (Wave G M532, inspired by HLPFuzz).

Pure stdlib, fully offline, ReDoS-safe (single-pass line scan, no backtracking
regexes), input capped at 200_000 characters, and never raises.
"""

from __future__ import annotations

from dataclasses import dataclass, field

__all__ = ["BoundarySignal", "detect_parser_boundaries", "boundary_roi_bonus"]

_MAX_INPUT = 200_000
_MAX_SIGNALS = 400

_PATTERNS: dict[str, tuple[tuple[str, float], ...]] = {
    "length_prefix": (
        ("struct.unpack", 2.4),
        ("from_be_bytes", 2.2),
        ("from_le_bytes", 2.2),
        ("ntohl", 1.8),
        ("ntohs", 1.6),
        ("BigEndian", 1.8),
        ("LittleEndian", 1.8),
        ("DataView", 1.6),
        ("readUInt", 1.8),
        ("readInt", 1.6),
    ),
    "framing_magic": (
        ("startswith", 2.0),
        ("memcmp", 2.0),
        ("magic", 1.8),
        ("preamble", 1.6),
        ("header", 1.2),
    ),
    "deserialization": (
        ("serde_json", 2.2),
        ("json.loads", 2.0),
        ("pickle.load", 2.2),
        ("yaml.load", 2.2),
        ("protobuf", 2.0),
        ("bincode", 2.0),
        ("cbor", 1.8),
        ("msgpack", 1.8),
        ("asn1", 1.8),
        ("toml", 1.6),
        ("xml", 1.2),
    ),
    "state_machine": (
        ("match state", 1.8),
        ("switch (state", 1.8),
        ("state ==", 1.6),
        ("state===", 1.6),
        ("state ==", 1.6),
    ),
    "binary_cursor": (
        ("offset +=", 1.6),
        ("pos +=", 1.6),
        ("cursor", 1.4),
        ("advance(", 1.4),
    ),
    "text_tokenizer": (
        ("splitlines", 1.4),
        ("tokenize", 1.6),
        ("split(", 1.2),
        ("regex", 1.2),
        ("lex", 1.0),
        ("parse_", 1.2),
    ),
}

_KIND_ORDER = (
    "length_prefix",
    "framing_magic",
    "deserialization",
    "state_machine",
    "binary_cursor",
    "text_tokenizer",
)


@dataclass
class BoundarySignal:
    """A single parser/protocol boundary observation."""

    kind: str
    line: int
    weight: float
    evidence: str
    extra: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, object]:
        """Serialize the signal into a JSON-friendly dictionary."""
        return {
            "kind": self.kind,
            "line": self.line,
            "weight": round(float(self.weight), 3),
            "evidence": self.evidence,
        }


def _safe_text(source: object) -> str:
    """Coerce arbitrary input to a bounded, surrogate-safe string."""
    if source is None:
        return ""
    if isinstance(source, bytes):
        try:
            text = source.decode("utf-8", "replace")
        except Exception:
            return ""
    else:
        try:
            text = str(source)
        except Exception:
            return ""
    if len(text) > _MAX_INPUT:
        text = text[:_MAX_INPUT]
    # Drop lone surrogates which can break downstream encoding.
    try:
        text.encode("utf-8")
        return text
    except UnicodeEncodeError:
        return text.encode("utf-8", "replace").decode("utf-8", "replace")


def _scan_line(line: str, lineno: int, out: list[BoundarySignal]) -> None:
    lowered = line.lower()
    for kind in _KIND_ORDER:
        for needle, weight in _PATTERNS[kind]:
            idx = lowered.find(needle.lower())
            if idx < 0:
                continue
            end = idx + len(needle) + 40
            snippet = line[idx:end].strip()
            if len(snippet) > 120:
                snippet = snippet[:120]
            if not snippet:
                continue
            out.append(
                BoundarySignal(
                    kind=kind,
                    line=lineno,
                    weight=weight,
                    evidence=snippet,
                )
            )
            if len(out) >= _MAX_SIGNALS:
                return


def detect_parser_boundaries(source: str, language: str = "c") -> list[BoundarySignal]:
    """Scan ``source`` for parser and protocol boundary signals.

    Args:
        source: Source text to scan. Any object is accepted; input is capped.
        language: Hint about the source language (currently advisory only).

    Returns:
        A list of :class:`BoundarySignal` ordered by line then kind.
    """
    text = _safe_text(source)
    if not text:
        return []
    language = _safe_text(language)[:32] or "c"

    signals: list[BoundarySignal] = []
    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        if not raw_line or raw_line.isspace():
            continue
        _scan_line(raw_line, lineno, signals)
        if len(signals) >= _MAX_SIGNALS:
            break
    return signals


def boundary_roi_bonus(
    signals: list[BoundarySignal], *, max_bonus: float = 20.0
) -> tuple[float, list[str]]:
    """Compute a clamped ROI bonus from detected boundary signals.

    The bonus grows monotonically with the number of distinct signal kinds and
    their accumulated weights, saturating at ``max_bonus``.

    Args:
        signals: Signals produced by :func:`detect_parser_boundaries`.
        max_bonus: Upper clamp for the returned bonus.

    Returns:
        ``(bonus, tags)`` where ``tags`` is a sorted list of unique kinds.
    """
    try:
        cap = float(max_bonus)
    except Exception:
        cap = 20.0
    if cap <= 0.0:
        return 0.0, []

    if not signals:
        return 0.0, []

    kind_weight: dict[str, float] = {}
    for sig in signals:
        if sig is None:
            continue
        kind = getattr(sig, "kind", None)
        if not isinstance(kind, str) or not kind:
            continue
        try:
            w = float(getattr(sig, "weight", 0.0))
        except Exception:
            w = 0.0
        if w < 0.0:
            w = 0.0
        kind_weight[kind] = kind_weight.get(kind, 0.0) + w

    tags = sorted(kind_weight.keys())
    distinct = len(tags)
    if distinct == 0:
        return 0.0, []

    total_weight = sum(kind_weight.values())
    # Monotonic in both distinct-kind count and aggregated weight.
    raw = 2.5 * distinct + 0.75 * total_weight
    bonus = min(cap, max(0.0, raw))
    return round(bonus, 3), tags