"""ClozeMaster-inspired corpus grammar miner and masked template infiller.

This module is 100% static and offline: it never executes target binaries.
It reads seed files, classifies their format, mines structural tokens,
builds masked templates, and synthesizes infilled seeds deterministically.
"""

from __future__ import annotations

import base64
import random
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

FormatFamily = Literal[
    "json",
    "xml",
    "kv_line",
    "http",
    "binary_framed",
    "generic_text",
]

SlotType = Literal["int", "str", "hex", "keyword", "bytes"]

_MAX_SEED_BYTES = 32 * 1024  # 32 KiB per-seed read cap

_INT_BANK = [
    "0",
    "-1",
    "1",
    "2147483647",
    "-2147483648",
    "4294967295",
    "9999999999999999999",
]

_STR_BANK = [
    "",
    "A" * 64,
    "../etc/passwd",
    "\\x00",
    "NaN",
    "null",
    "true",
]

_HEX_BANK = ["00", "ff", "deadbeef", "7fffffff", "80000000"]

_KEYWORD_EXTRA = ["SELECT", "GET", "POST", "ADMIN", "DEBUG"]

_HTTP_VERBS = {"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"}

_TAG_RE = re.compile(r"<(/?)([A-Za-z_][A-Za-z0-9_.-]*)")
_QUOTED_KEY_RE = re.compile(r'"([^"]{1,64})"\s*:')
_UPPER_VERB_RE = re.compile(r"\b([A-Z][A-Z_]{2,})\b")
_HEADER_RE = re.compile(r"^([A-Za-z][A-Za-z0-9-]{1,31})\s*:\s*(.*)$", re.MULTILINE)
_INT_RE = re.compile(r"\b-?\d+\b")
_HEX_RE = re.compile(r"\b0x[0-9A-Fa-f]+\b")
_QUOTED_STR_RE = re.compile(r'"([^"]*)"')
_KV_VALUE_RE = re.compile(r"([=:])\s*(\S+)")


@dataclass
class MinedTemplate:
    """A masked template with typed slots."""

    template_id: str
    format_family: FormatFamily
    skeleton: str
    slot_types: list[SlotType]
    source_seed: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "template_id": self.template_id,
            "format_family": self.format_family,
            "skeleton": self.skeleton,
            "slot_types": list(self.slot_types),
            "source_seed": self.source_seed,
        }


@dataclass
class MinedGrammar:
    """Aggregated grammar mined from a corpus directory."""

    corpus_dir: str
    seeds_analyzed: int
    format_counts: dict[str, int]
    tokens: list[str]
    templates: list[MinedTemplate] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "corpus_dir": self.corpus_dir,
            "seeds_analyzed": self.seeds_analyzed,
            "format_counts": dict(self.format_counts),
            "tokens": list(self.tokens),
            "templates": [t.to_dict() for t in self.templates],
        }


@dataclass
class InfilledSeed:
    """A concrete seed produced by infilling a mined template."""

    name: str
    template_id: str
    payload: bytes
    filled_slots: dict[str, str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "template_id": self.template_id,
            "payload_b64": base64.b64encode(self.payload).decode("ascii"),
            "size_bytes": len(self.payload),
            "filled_slots": dict(self.filled_slots),
        }


def _classify_format(data: bytes) -> FormatFamily:
    """Classify raw seed bytes into a format family."""
    if not data:
        return "generic_text"

    printable = sum(1 for b in data if 32 <= b <= 126 or b in (9, 10, 13))
    non_printable_ratio = 1.0 - (printable / len(data))
    if non_printable_ratio > 0.30:
        return "binary_framed"

    head = data[:16].lstrip(b"\xef\xbb\xbf").lstrip()
    if head[:1] in (b"{", b"["):
        return "json"
    if head[:1] == b"<":
        return "xml"
    first_word = head.split(b" ", 1)[0].decode("ascii", errors="ignore").upper()
    if first_word in _HTTP_VERBS or head.startswith(b"HTTP/"):
        return "http"
    if b"=" in data or b":" in data:
        return "kv_line"
    return "generic_text"


def _extract_tokens(data: bytes, fmt: FormatFamily) -> list[str]:
    """Extract structural tokens from a seed."""
    tokens: list[str] = []
    text = data.decode("utf-8", errors="replace")

    if fmt == "json":
        for m in _QUOTED_KEY_RE.finditer(text):
            tokens.append(m.group(1))
    elif fmt == "xml":
        for m in _TAG_RE.finditer(text):
            tokens.append(m.group(2))
    elif fmt == "http":
        for m in _HEADER_RE.finditer(text):
            tokens.append(m.group(1))
        first_line = text.split("\n", 1)[0]
        parts = first_line.split()
        if parts and parts[0].upper() in _HTTP_VERBS:
            tokens.append(parts[0].upper())
    elif fmt == "kv_line":
        for m in _KV_VALUE_RE.finditer(text):
            parts = text[: m.start()].rsplit(None, 1) if m.start() > 0 else []
            key_part = parts[-1] if parts else ""
            if key_part:
                tokens.append(key_part)
    elif fmt == "binary_framed":
        prefix = data[:4]
        if all(32 <= b <= 126 for b in prefix):
            tokens.append(prefix.decode("ascii"))
    else:
        for m in _UPPER_VERB_RE.finditer(text):
            tokens.append(m.group(1))

    return tokens


def _mask_skeleton(data: bytes, fmt: FormatFamily) -> tuple[str, list[SlotType]]:
    """Replace variable values with <MASK_N> slots and infer slot types."""
    text = data.decode("utf-8", errors="replace")
    slot_types: list[SlotType] = []
    mask_counter = 0

    def _next_mask() -> str:
        nonlocal mask_counter
        tag = f"<MASK_{mask_counter}>"
        mask_counter += 1
        return tag

    if fmt == "json":
        # Mask quoted string values (not keys)
        def _json_str_repl(m: re.Match[str]) -> str:
            slot = _next_mask()
            slot_types.append("str")
            return slot

        text = _QUOTED_STR_RE.sub(_json_str_repl, text)
        # Mask integer values
        def _json_int_repl(m: re.Match[str]) -> str:
            slot = _next_mask()
            slot_types.append("int")
            return slot

        text = _INT_RE.sub(_json_int_repl, text)
        # Mask hex values
        def _json_hex_repl(m: re.Match[str]) -> str:
            slot = _next_mask()
            slot_types.append("hex")
            return slot

        text = _HEX_RE.sub(_json_hex_repl, text)

    elif fmt == "xml":
        # Mask inner tag text (between > and <)
        def _xml_text_repl(m: re.Match[str]) -> str:
            inner = m.group(1)
            if inner.strip():
                slot = _next_mask()
                slot_types.append("str")
                return f">{slot}<"
            return m.group(0)

        text = re.sub(r">([^<]*)<", _xml_text_repl, text)
        # Mask attribute values
        def _xml_attr_repl(m: re.Match[str]) -> str:
            slot = _next_mask()
            slot_types.append("str")
            return m.group(1) + '="' + slot + '"'

        text = re.sub(r'([A-Za-z_][A-Za-z0-9-]*)="([^"]*)"', _xml_attr_repl, text)

    elif fmt == "http":
        lines = text.split("\n")
        new_lines: list[str] = []
        for i, line in enumerate(lines):
            if i == 0:
                # Request line: METHOD /path HTTP/x.x
                parts = line.split(" ", 2)
                if len(parts) >= 3:
                    new_lines.append(parts[0] + " <MASK_" + str(mask_counter) + "> " + parts[2])
                    slot_types.append("str")
                    mask_counter += 1
                else:
                    new_lines.append(line)
            elif ":" in line:
                m = _HEADER_RE.match(line)
                if m:
                    slot = _next_mask()
                    slot_types.append("str")
                    new_lines.append(m.group(1) + ": " + slot)
                else:
                    new_lines.append(line)
            else:
                new_lines.append(line)
        text = "\n".join(new_lines)

    elif fmt == "kv_line":
        def _kv_repl(m: re.Match[str]) -> str:
            sep = m.group(1)
            val = m.group(2)
            if _INT_RE.fullmatch(val):
                slot = _next_mask()
                slot_types.append("int")
            elif _HEX_RE.fullmatch(val):
                slot = _next_mask()
                slot_types.append("hex")
            else:
                slot = _next_mask()
                slot_types.append("str")
            return sep + " " + slot

        text = _KV_VALUE_RE.sub(_kv_repl, text)

    elif fmt == "binary_framed":
        # Mask all bytes after the 4-byte magic prefix
        if len(data) > 4:
            prefix = data[:4].decode("ascii", errors="replace")
            slot = _next_mask()
            slot_types.append("bytes")
            text = prefix + slot
        else:
            slot = _next_mask()
            slot_types.append("bytes")
            text = slot

    else:  # generic_text
        # Mask numbers and quoted strings
        def _generic_int_repl(m: re.Match[str]) -> str:
            slot = _next_mask()
            slot_types.append("int")
            return slot

        text = _INT_RE.sub(_generic_int_repl, text)

        def _generic_str_repl(m: re.Match[str]) -> str:
            slot = _next_mask()
            slot_types.append("str")
            return slot

        text = _QUOTED_STR_RE.sub(_generic_str_repl, text)

    return text, slot_types


def mine_corpus_grammar(
    corpus_dir: Path,
    *,
    extra_tokens: list[str] | None = None,
    max_seeds: int = 200,
) -> MinedGrammar:
    """Mine a grammar from a corpus directory of seed files."""
    if not corpus_dir.is_dir():
        raise FileNotFoundError(f"Corpus directory not found: {corpus_dir}")

    seed_files = sorted(corpus_dir.iterdir())[:max_seeds]
    format_counts: dict[str, int] = {}
    all_tokens: list[str] = []
    templates: list[MinedTemplate] = []
    seen_skeletons: set[str] = set()

    for idx, seed_path in enumerate(seed_files):
        if not seed_path.is_file():
            continue
        try:
            data = seed_path.read_bytes()[:_MAX_SEED_BYTES]
        except OSError:
            continue

        fmt = _classify_format(data)
        format_counts[fmt] = format_counts.get(fmt, 0) + 1

        tokens = _extract_tokens(data, fmt)
        all_tokens.extend(tokens)

        skeleton, slot_types = _mask_skeleton(data, fmt)
        if skeleton not in seen_skeletons:
            seen_skeletons.add(skeleton)
            template_id = f"tpl_{idx:03d}_{fmt}"
            templates.append(
                MinedTemplate(
                    template_id=template_id,
                    format_family=fmt,
                    skeleton=skeleton,
                    slot_types=slot_types,
                    source_seed=seed_path.name,
                )
            )

    # Deduplicate and sort tokens
    deduped_tokens: list[str] = []
    seen: set[str] = set()
    for tok in all_tokens:
        if tok and tok not in seen:
            seen.add(tok)
            deduped_tokens.append(tok)

    if extra_tokens:
        for tok in extra_tokens:
            if tok and tok not in seen:
                seen.add(tok)
                deduped_tokens.append(tok)

    return MinedGrammar(
        corpus_dir=str(corpus_dir),
        seeds_analyzed=len(seed_files),
        format_counts=format_counts,
        tokens=deduped_tokens,
        templates=templates,
    )


def _build_slot_bank(slot_type: SlotType, grammar: MinedGrammar) -> list[str]:
    """Build the value bank for a given slot type."""
    if slot_type == "int":
        return list(_INT_BANK)
    if slot_type == "str":
        return list(_STR_BANK) + list(grammar.tokens)
    if slot_type == "hex":
        return list(_HEX_BANK)
    if slot_type == "keyword":
        return list(grammar.tokens) + list(_KEYWORD_EXTRA)
    # bytes
    return [
        "00" * 16,
        "ff" * 16,
        "00" * 64,
        "de" * 32,
    ]


def synthesize_infilled_seeds(
    grammar: MinedGrammar,
    *,
    count: int = 24,
    seed: int = 1337,
) -> list[InfilledSeed]:
    """Deterministically infill mined templates to produce concrete seeds."""
    rng = random.Random(seed)
    seeds: list[InfilledSeed] = []
    seen_payloads: set[bytes] = set()

    if not grammar.templates:
        return seeds

    template_cycle = list(grammar.templates)
    rng.shuffle(template_cycle)

    for i in range(count):
        template = template_cycle[i % len(template_cycle)]
        filled_slots: dict[str, str] = {}
        payload_text = template.skeleton

        for slot_idx, slot_type in enumerate(template.slot_types):
            mask_tag = f"<MASK_{slot_idx}>"
            bank = _build_slot_bank(slot_type, grammar)
            if not bank:
                value = "0"
            else:
                value = rng.choice(bank)
            filled_slots[f"MASK_{slot_idx}"] = value
            payload_text = payload_text.replace(mask_tag, value, 1)

        payload = payload_text.encode("utf-8", errors="replace")
        if payload in seen_payloads:
            continue
        seen_payloads.add(payload)

        safe_name = re.sub(r"[^A-Za-z0-9_-]", "_", template.source_seed)[:40]
        name = f"cloze_{i:03d}_{safe_name}"
        seeds.append(
            InfilledSeed(
                name=name,
                template_id=template.template_id,
                payload=payload,
                filled_slots=filled_slots,
            )
        )

    return seeds


def write_infilled_seeds(seeds: list[InfilledSeed], out_dir: Path) -> list[Path]:
    """Write infilled seeds to out_dir with sanitized filenames."""
    out_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []

    for idx, seed in enumerate(seeds):
        safe_name = re.sub(r"[^A-Za-z0-9_-]", "_", seed.name)[:64]
        filename = f"cloze_{idx:03d}_{safe_name}.bin"
        target = out_dir / filename

        # Verify the target is relative to out_dir
        try:
            target.resolve().relative_to(out_dir.resolve())
        except ValueError:
            continue

        target.write_bytes(seed.payload)
        written.append(target)

    return written
