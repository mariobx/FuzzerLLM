"""Static branch-condition magic & boundary seed synthesizer.

Pure-stdlib, ReDoS-safe extractor that mines magic comparisons, length
guards and switch/match dispatch constants from source code and synthesizes
concrete boundary seed files plus a libFuzzer ``.dict``.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

__all__ = [
    "BranchConstraint",
    "SynthesizedSeed",
    "BranchExtractionReport",
    "extract_branch_constraints",
    "synthesize_branch_seeds",
    "analyze_source_for_branch_seeds",
    "analyze_directory_for_branch_seeds",
]

_MAX_LINES = 4000
_MAX_LINE = 1024
_MAX_CONSTRAINTS = 200
_MAX_SEEDS = 64

# --- Extraction patterns (no nested quantifiers -> ReDoS-safe) ---------------

_MAGIC_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (
        re.compile(
            r"\b(?:memcmp|strncmp|strcmp)\s*\(\s*"
            r"(?P<ptr>[A-Za-z_]\w*)\s*\+\s*"
            r"(?P<offset>\d+)\s*,\s*"
            r"(?P<byte>[bB]?)\s*"
            r'"(?P<token>[^"]*)"'
            r"(?:\s*,\s*[^)]*)?\s*\)"
        ),
        "ptr_off",
    ),
    (
        re.compile(
            r"\b(?:memcmp|strncmp|strcmp)\s*\(\s*"
            r"(?P<ptr>[A-Za-z_]\w*)\s*\[\s*"
            r"(?P<offset>\d+)\s*\]\s*,\s*"
            r"(?P<byte>[bB]?)\s*"
            r'"(?P<token>[^"]*)"'
            r"(?:\s*,\s*[^)]*)?\s*\)"
        ),
        "arr_off",
    ),
    (
        re.compile(
            r"\b(?:memcmp|strncmp|strcmp)\s*\(\s*"
            r"(?P<ptr>[A-Za-z_]\w*)\s*,\s*"
            r"(?P<byte>[bB]?)\s*"
            r'"(?P<token>[^"]*)"'
            r"(?:\s*,\s*[^)]*)?\s*\)"
        ),
        "plain",
    ),
    (
        re.compile(
            r"\.(?:startsWith|starts_with)\s*\(\s*"
            r"(?P<byte>[bB]?)\s*"
            r'"(?P<token>[^"]*)"'
            r"(?:\s*,\s*[^)]*)?\s*\)"
        ),
        "method",
    ),
    (
        re.compile(
            r"\b(?:bytes\.HasPrefix|strings\.HasPrefix)\s*\(\s*"
            r"(?P<ptr>[A-Za-z_]\w*)\s*\+\s*"
            r"(?P<offset>\d+)\s*,\s*"
            r"(?P<byte>[bB]?)\s*"
            r'"(?P<token>[^"]*)"'
            r"(?:\s*,\s*[^)]*)?\s*\)"
        ),
        "go_ptr",
    ),
    (
        re.compile(
            r"\b(?:bytes\.HasPrefix|strings\.HasPrefix)\s*\(\s*"
            r"(?P<ptr>[A-Za-z_]\w*)\s*,\s*"
            r"(?P<byte>[bB]?)\s*"
            r'"(?P<token>[^"]*)"'
            r"(?:\s*,\s*[^)]*)?\s*\)"
        ),
        "go_plain",
    ),
]

_LENGTH_GUARD = re.compile(r"\b(?:size|len|Size|length)\s*(?:>=|>|==|<|<=)\s*(\d+)")

_SWITCH_HEX = re.compile(r"case\s+0x([0-9a-fA-F]{1,8})\s*:")
_SWITCH_CHAR = re.compile(r"case\s+'([^'\\])'\s*:")
_INT_COMPARE = re.compile(r"==\s*0x([0-9a-fA-F]{2,8})\b")


def _sanitize(source: str) -> list[str]:
    """Strip NUL bytes, cap lines and truncate each line for safe scanning."""
    source = source.replace("\x00", "")
    lines = source.splitlines()[:_MAX_LINES]
    return [line[:_MAX_LINE] for line in lines]


def _decode_literal(raw: str, is_byte: bool) -> bytes:
    """Decode a quoted literal (optionally byte-prefixed) to bytes."""
    if is_byte:
        return raw.encode("latin-1", "replace")
    return raw.encode("utf-8", "replace")


def _hex_to_bytes(value_hex: str) -> bytes:
    """Decode a hex string (optionally ``0x``-prefixed) to ``bytes``.

    Handles odd-length values by left-padding with a zero nibble and tolerates
    a leading ``0x`` marker so that values such as ``"0x5A"`` or ``"0xc"``
    decode without raising ``ValueError`` from ``bytes.fromhex``.
    """
    cleaned = value_hex.strip().lower()
    if cleaned.startswith("0x"):
        cleaned = cleaned[2:]
    if not cleaned:
        return b""
    if len(cleaned) % 2 == 1:
        cleaned = "0" + cleaned
    return bytes.fromhex(cleaned)


def extract_branch_constraints(
    source: str, *, file_path: str = "<memory>", max_constraints: int = _MAX_CONSTRAINTS
) -> list[BranchConstraint]:
    """Extract branch-condition magic constraints from ``source``."""
    lines = _sanitize(source)
    constraints: list[BranchConstraint] = []
    seen: set[tuple[str, str]] = set()

    for lineno, line in enumerate(lines, start=1):
        for pattern, _kind in _MAGIC_PATTERNS:
            match = pattern.search(line)
            if not match:
                continue
            gd = match.groupdict()
            offset = int(gd["offset"]) if gd.get("offset") is not None else 0
            is_byte = bool(gd.get("byte"))
            value = gd["token"]

            payload = _decode_literal(value, is_byte)
            if not payload:
                continue
            key = (payload.hex(), str(offset))
            if key in seen:
                continue
            seen.add(key)
            constraints.append(
                BranchConstraint(
                    kind="magic_bytes",
                    value_hex=payload.hex(),
                    raw_token=value,
                    offset_hint=offset,
                    line_number=lineno,
                    file_path=file_path,
                )
            )
            if len(constraints) >= max_constraints:
                return constraints

        length_match = _LENGTH_GUARD.search(line)
        if length_match:
            n = int(length_match.group(1))
            if 0 <= n <= 4096:
                key = ("len", str(n))
                if key not in seen:
                    seen.add(key)
                    constraints.append(
                        BranchConstraint(
                            kind="length_guard",
                            value_hex=hex(n),
                            raw_token=length_match.group(0),
                            line_number=lineno,
                            file_path=file_path,
                        )
                    )
                    if len(constraints) >= max_constraints:
                        return constraints

        for match in _SWITCH_HEX.finditer(line):
            hex_str = match.group(1)
            key = ("switch_hex", hex_str)
            if key not in seen:
                seen.add(key)
                constraints.append(
                    BranchConstraint(
                        kind="switch_case",
                        value_hex="0x" + hex_str,
                        raw_token=match.group(0),
                        line_number=lineno,
                        file_path=file_path,
                    )
                )
                if len(constraints) >= max_constraints:
                    return constraints

        for match in _SWITCH_CHAR.finditer(line):
            ch = match.group(1)
            key = ("switch_char", ch)
            if key not in seen:
                seen.add(key)
                constraints.append(
                    BranchConstraint(
                        kind="switch_case",
                        value_hex=hex(ord(ch)),
                        raw_token=match.group(0),
                        line_number=lineno,
                        file_path=file_path,
                    )
                )
                if len(constraints) >= max_constraints:
                    return constraints

        for match in _INT_COMPARE.finditer(line):
            hex_str = match.group(1)
            key = ("int_compare", hex_str)
            if key not in seen:
                seen.add(key)
                constraints.append(
                    BranchConstraint(
                        kind="int_compare",
                        value_hex="0x" + hex_str,
                        raw_token=match.group(0),
                        line_number=lineno,
                        file_path=file_path,
                    )
                )
                if len(constraints) >= max_constraints:
                    return constraints

    return constraints


def _encode_dict_token(raw: bytes) -> str:
    """Encode bytes as a libFuzzer-safe double-quoted dict token."""
    escaped = "".join(f"\\x{b:02x}" for b in raw)
    return f'"{escaped}"'


def _int_to_bytes(value: int, size: int) -> tuple[bytes, bytes]:
    """Return ``value`` as big-endian and little-endian byte sequences."""
    be = value.to_bytes(size, "big")
    le = value.to_bytes(size, "little")
    return be, le


def synthesize_branch_seeds(
    constraints: list[BranchConstraint], *, max_seeds: int = _MAX_SEEDS
) -> list[SynthesizedSeed]:
    """Synthesize concrete boundary seeds from extracted constraints."""
    magic_prefix: bytes | None = None
    for constraint in constraints:
        if constraint.kind == "magic_bytes":
            magic_prefix = _hex_to_bytes(constraint.value_hex)
            break

    seeds: list[SynthesizedSeed] = []
    seen: set[str] = set()

    def _add(name: str, payload: bytes, rationale: str) -> None:
        digest = hashlib.sha256(payload).hexdigest()
        if digest in seen:
            return
        seen.add(digest)
        if len(seeds) >= max_seeds:
            return
        seeds.append(
            SynthesizedSeed(
                name=name,
                payload=payload,
                rationale=rationale,
                sha256=digest,
            )
        )

    for constraint in constraints:
        if constraint.kind == "magic_bytes":
            offset = min(constraint.offset_hint or 0, 256)
            magic = _hex_to_bytes(constraint.value_hex)
            prefix = b"\x00" * offset + magic + b"\x00" * 8
            _add(
                f"magic_{constraint.value_hex}",
                prefix,
                f"Exact magic prefix with {offset}-byte offset and padding.",
            )
            for other in constraints:
                if other.kind == "switch_case":
                    tag = _hex_to_bytes(other.value_hex)
                    combined = b"\x00" * offset + magic + tag + b"\x00" * 16
                    _add(
                        f"magic_{constraint.value_hex}_tag_{other.value_hex}",
                        combined,
                        f"Magic followed by switch-case tag {other.value_hex}.",
                    )

        elif constraint.kind == "length_guard":
            n = int(constraint.value_hex, 16)
            n = min(max(n, 0), 1024)
            for delta in (-1, 0, 1):
                size = max(0, n + delta)
                base = magic_prefix if magic_prefix is not None else b"\x00"
                payload = base + b"\x00" * max(0, size - len(base))
                if size < len(payload):
                    payload = payload[:size]
                suffix = f"+{delta}" if delta else ""
                _add(
                    f"length_{n}_{suffix}",
                    payload,
                    f"Boundary length seed for guard of {n} ({delta}).",
                )

        elif constraint.kind in ("int_compare", "switch_case"):
            value = int(constraint.value_hex, 16)
            for size in (2, 4):
                if value > (1 << (size * 8)) - 1:
                    continue
                be, le = _int_to_bytes(value, size)
                _add(
                    f"int_{constraint.value_hex}_be_{size}",
                    be,
                    f"Big-endian representation of {constraint.value_hex} ({size} bytes).",
                )
                _add(
                    f"int_{constraint.value_hex}_le_{size}",
                    le,
                    f"Little-endian representation of {constraint.value_hex} ({size} bytes).",
                )

    return seeds


@dataclass(frozen=True)
class BranchConstraint:
    """A single extracted branch-condition constraint."""

    kind: Literal["magic_bytes", "length_guard", "switch_case", "int_compare"]
    value_hex: str
    raw_token: str
    offset_hint: int | None = None
    line_number: int = 0
    file_path: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation of the constraint."""
        return {
            "kind": self.kind,
            "value_hex": self.value_hex,
            "raw_token": self.raw_token,
            "offset_hint": self.offset_hint,
            "line_number": self.line_number,
            "file_path": self.file_path,
        }


@dataclass(frozen=True)
class SynthesizedSeed:
    """A synthesized concrete seed payload."""

    name: str
    payload: bytes
    rationale: str
    sha256: str

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation of the seed."""
        return {
            "name": self.name,
            "size_bytes": len(self.payload),
            "payload_hex": self.payload.hex(),
            "rationale": self.rationale,
            "sha256": self.sha256,
        }


@dataclass(frozen=True)
class BranchExtractionReport:
    """Aggregated report of branch extraction and seed synthesis."""

    files_scanned: int
    constraints: list[BranchConstraint]
    seeds: list[SynthesizedSeed]
    dict_lines: list[str]

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation of the report."""
        return {
            "files_scanned": self.files_scanned,
            "constraints": [c.to_dict() for c in self.constraints],
            "seeds": [s.to_dict() for s in self.seeds],
            "dict_lines": self.dict_lines,
        }

    def to_markdown(self) -> str:
        """Render the report as a Markdown document."""
        lines: list[str] = ["# Branch Magic Extraction Report", ""]
        lines.append(f"- Files scanned: {self.files_scanned}")
        lines.append(f"- Constraints extracted: {len(self.constraints)}")
        lines.append(f"- Seeds synthesized: {len(self.seeds)}")
        lines.append(f"- Dict entries: {len(self.dict_lines)}")
        lines.append("")
        if self.constraints:
            lines.append("## Constraints")
            lines.append("")
            lines.append("| Kind | Value | Offset | Line | File |")
            lines.append("| --- | --- | --- | --- | --- |")
            for constraint in self.constraints:
                offset_text = (
                    str(constraint.offset_hint)
                    if constraint.offset_hint is not None
                    else "-"
                )
                lines.append(
                    f"| {constraint.kind} | `{constraint.value_hex}` | "
                    f"{offset_text} | {constraint.line_number} | {constraint.file_path} |"
                )
            lines.append("")
        if self.seeds:
            lines.append("## Seeds")
            lines.append("")
            lines.append("| Name | Size | SHA256 | Rationale |")
            lines.append("| --- | --- | --- | --- |")
            for seed in self.seeds:
                lines.append(
                    f"| {seed.name} | {len(seed.payload)} | "
                    f"`{seed.sha256}` | {seed.rationale} |"
                )
            lines.append("")
        if self.dict_lines:
            lines.append("## Dictionary")
            lines.append("")
            lines.append("```")
            lines.extend(self.dict_lines)
            lines.append("```")
        return "\n".join(lines)

    def write_artifacts(self, out_dir: Path) -> dict[str, Any]:
        """Write seeds and the ``.dict`` file, returning summary metadata."""
        out_dir = Path(out_dir)
        seeds_dir = out_dir / "seeds"
        seeds_dir.mkdir(parents=True, exist_ok=True)
        for seed in self.seeds:
            (seeds_dir / f"{seed.name}.bin").write_bytes(seed.payload)
        dict_path = out_dir / "branch_magic.dict"
        dict_path.write_text("\n".join(self.dict_lines) + "\n", encoding="utf-8")
        return {
            "seeds_written": len(self.seeds),
            "dict_lines_written": len(self.dict_lines),
            "seeds_dir": str(seeds_dir),
            "dict_path": str(dict_path),
        }


def _collect_source_files(root_dir: Path, max_files: int) -> list[Path]:
    """Collect candidate source files under ``root_dir``."""
    extensions = {
        ".c",
        ".h",
        ".cpp",
        ".cc",
        ".cxx",
        ".hpp",
        ".rs",
        ".go",
        ".py",
        ".js",
        ".ts",
        ".jsx",
        ".tsx",
    }
    files: list[Path] = []
    for path in sorted(root_dir.rglob("*")):
        if path.suffix.lower() in extensions and path.is_file():
            files.append(path)
            if len(files) >= max_files:
                break
    return files


def _extract_dict_tokens(seeds: list[SynthesizedSeed]) -> set[str]:
    """Build dict tokens from seed payloads."""
    tokens: set[str] = set()
    for seed in seeds:
        for i in range(0, len(seed.payload) - 1):
            tokens.add(_encode_dict_token(seed.payload[i : i + 2]))
        if seed.payload:
            tokens.add(_encode_dict_token(seed.payload))
    return tokens


def analyze_source_for_branch_seeds(
    source: str, *, file_path: str = "<memory>"
) -> BranchExtractionReport:
    """Analyze a single source string for branch seeds."""
    constraints = extract_branch_constraints(source, file_path=file_path)
    seeds = synthesize_branch_seeds(constraints)
    dict_lines = sorted(_extract_dict_tokens(seeds))
    return BranchExtractionReport(
        files_scanned=1,
        constraints=constraints,
        seeds=seeds,
        dict_lines=dict_lines,
    )


def analyze_directory_for_branch_seeds(
    root_dir: Path, *, max_files: int = 200
) -> BranchExtractionReport:
    """Analyze all source files under ``root_dir`` for branch seeds."""
    files = _collect_source_files(root_dir, max_files)
    all_constraints: list[BranchConstraint] = []
    for path in files:
        try:
            source = path.read_text(encoding="utf-8", errors="replace")
        except (OSError, UnicodeDecodeError):
            continue
        all_constraints.extend(extract_branch_constraints(source, file_path=str(path)))
    seeds = synthesize_branch_seeds(all_constraints)
    dict_lines = sorted(_extract_dict_tokens(seeds))
    return BranchExtractionReport(
        files_scanned=len(files),
        constraints=all_constraints,
        seeds=seeds,
        dict_lines=dict_lines,
    )
