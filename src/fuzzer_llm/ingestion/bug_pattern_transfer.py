"""M258 FUTURE-Inspired Historical Bug-Pattern Transfer Engine.

Matches target codebases against a curated bank of canonical real-world bug
archetypes (CWE regression patterns) and generates tailored regression seed
packs for each matched surface.  100% static — zero target execution.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# ---------------------------------------------------------------------------
# Dataclasses
# ---------------------------------------------------------------------------


@dataclass
class BugArchetype:
    """A canonical defensive-QA bug archetype (CWE regression pattern)."""

    archetype_id: str
    cwe_id: str
    title: str
    languages: list[str]
    api_patterns: list[str]
    description: str
    seed_payloads: list[bytes]
    _compiled: list[re.Pattern[str]] = field(default_factory=list, repr=False)

    def compile_patterns(self) -> None:
        """Compile all API regex patterns once for fast per-line matching."""
        self._compiled = [re.compile(p) for p in self.api_patterns]

    def to_dict(self) -> dict[str, Any]:
        return {
            "archetype_id": self.archetype_id,
            "cwe_id": self.cwe_id,
            "title": self.title,
            "languages": list(self.languages),
            "api_patterns": list(self.api_patterns),
            "description": self.description,
            "seed_payload_count": len(self.seed_payloads),
        }


@dataclass
class PatternMatch:
    """A single static-analysis hit linking a source line to an archetype."""

    archetype_id: str
    cwe_id: str
    title: str
    file_path: str
    line_number: int
    matched_api: str
    confidence: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "archetype_id": self.archetype_id,
            "cwe_id": self.cwe_id,
            "title": self.title,
            "file_path": self.file_path,
            "line_number": self.line_number,
            "matched_api": self.matched_api,
            "confidence": self.confidence,
        }


@dataclass
class TransferReport:
    """Aggregated result of scanning a codebase for bug-pattern surfaces."""

    root_dir: str
    files_scanned: int
    matches: list[PatternMatch]
    recommended_seed_count: int
    archetypes_triggered: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "root_dir": self.root_dir,
            "files_scanned": self.files_scanned,
            "matches": [m.to_dict() for m in self.matches],
            "recommended_seed_count": self.recommended_seed_count,
            "archetypes_triggered": list(self.archetypes_triggered),
        }

    def to_markdown(self) -> str:
        lines: list[str] = []
        lines.append("# Bug-Pattern Transfer Report")
        lines.append("")
        lines.append(f"- **Root:** `{self.root_dir}`")
        lines.append(f"- **Files scanned:** {self.files_scanned}")
        lines.append(f"- **Archetypes triggered:** {', '.join(self.archetypes_triggered) or 'none'}")
        lines.append(f"- **Recommended seed count:** {self.recommended_seed_count}")
        lines.append("")
        if self.matches:
            lines.append("## Matches")
            lines.append("")
            lines.append("| Archetype | CWE | File | Line | Matched API | Confidence |")
            lines.append("|-----------|-----|------|------|-------------|------------|")
            for m in self.matches:
                lines.append(
                    f"| {m.archetype_id} | {m.cwe_id} | `{m.file_path}` | {m.line_number} | `{m.matched_api}` | {m.confidence:.2f} |"
                )
            lines.append("")
        return "\n".join(lines)


# ---------------------------------------------------------------------------
# Built-in 10 Canonical Defensive QA Bug Archetypes
# ---------------------------------------------------------------------------

BUILTIN_ARCHETYPES: list[BugArchetype] = [
    BugArchetype(
        archetype_id="cwe120_nul_truncation",
        cwe_id="CWE-120",
        title="NUL Truncation / Buffer Overflow via C String APIs",
        languages=["c", "cpp"],
        api_patterns=[r"strcpy\s*\(", r"strncpy\s*\(", r"strlen\s*\(", r"sprintf\s*\(", r"sscanf\s*\("],
        description="Embedded NUL bytes, max-length non-NUL strings, and format edge tokens that trigger truncation or overflow in C string functions.",
        seed_payloads=[
            b"A" * 256 + b"\x00" + b"B" * 64,
            b"\x00" * 16,
            b"%" * 32 + b"s",
            b"X" * 4096,
            b"hello\x00world",
        ],
    ),
    BugArchetype(
        archetype_id="cwe190_alloc_int_overflow",
        cwe_id="CWE-190",
        title="Integer Overflow in Allocation Size Computation",
        languages=["c", "cpp", "rust"],
        api_patterns=[r"malloc\s*\(", r"calloc\s*\(", r"realloc\s*\(", r"Vec::with_capacity"],
        description="Extreme size values (0xFFFFFFFF, 0x7FFFFFFF, 0x80000000, 0, -1) packed in big-endian and little-endian that cause integer overflow in allocation calculations.",
        seed_payloads=[
            b"\xFF\xFF\xFF\xFF",
            b"\xFF\xFF\xFF\xFF",
            b"\x7F\xFF\xFF\xFF",
            b"\xFF\xFF\xFF\x7F",
            b"\x80\x00\x00\x00",
            b"\x00\x00\x00\x80",
            b"\x00\x00\x00\x00",
            b"\xFF\xFF\xFF\xFF",
        ],
    ),
    BugArchetype(
        archetype_id="cwe022_archive_path_traversal",
        cwe_id="CWE-22",
        title="Path Traversal via Archive Extraction",
        languages=["python", "go", "rust", "c"],
        api_patterns=[r"tarfile", r"zipfile", r"archive/tar", r"zip::ZipArchive", r"filepath\.Join"],
        description="Benign path test strings containing ../, absolute paths, and Windows-style traversal that exercise archive extraction safety.",
        seed_payloads=[
            b"../",
            b"../../etc/passwd",
            b"/abs/path",
            b"foo/../../bar",
            b"..\\..\\windows\\system32",
            b"....//....//etc/shadow",
        ],
    ),
    BugArchetype(
        archetype_id="cwe611_xml_entity_expansion",
        cwe_id="CWE-611",
        title="XML Entity Expansion / Billion Laughs",
        languages=["python", "c", "go", "js"],
        api_patterns=[r"xml\.etree", r"lxml", r"minidom", r"libxml", r"xml\.Unmarshal", r"DOMParser"],
        description="Deeply nested XML tags, malformed CDATA sections, and benign local entity declarations that test entity expansion limits.",
        seed_payloads=[
            b"<a/>" * 512,
            b"<![CDATA[",
            b"<![CDATA[unclosed",
            b'<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x "a">]><r>&x;</r>',
            b"<a><a><a><a><a><a><a><a><a><a>deep</a></a></a></a></a></a></a></a></a></a>",
        ],
    ),
    BugArchetype(
        archetype_id="cwe674_json_deep_recursion",
        cwe_id="CWE-674",
        title="Excessive Resource Consumption via JSON Deep Recursion",
        languages=["python", "c", "go", "rust", "js"],
        api_patterns=[r"json\.loads", r"cJSON_Parse", r"serde_json", r"encoding/json", r"JSON\.parse"],
        description="512-deep nested arrays/objects, NaN/Infinity/-0.0 tokens, and lone surrogate escapes that stress JSON parsers.",
        seed_payloads=[
            b"[" * 512 + b"]" * 512,
            b'{"a":' * 512 + b"}" * 512,
            b"NaN",
            b"Infinity",
            b"-0.0",
            b'"\\uD800"',
        ],
    ),
    BugArchetype(
        archetype_id="cwe1333_regex_backtracking",
        cwe_id="CWE-1333",
        title="Inefficient Regular Expression Complexity (ReDoS)",
        languages=["python", "js", "go", "rust"],
        api_patterns=[r"re\.compile", r"re\.match", r"re\.search", r"new RegExp", r"Regex::new"],
        description="Repetitive boundary strings that trigger catastrophic backtracking in vulnerable regex patterns.",
        seed_payloads=[
            b"a" * 64 + b"!",
            b"/" * 64,
            b"@" * 32,
            b"(a+)+$" + b"!",
            b"aaaab" * 16,
        ],
    ),
    BugArchetype(
        archetype_id="cwe125_tlv_length_mismatch",
        cwe_id="CWE-125",
        title="Out-of-bounds Read via TLV Length Mismatch",
        languages=["c", "cpp", "rust", "go", "python"],
        api_patterns=[r"struct\.unpack", r"ntohs", r"ntohl", r"from_be_bytes", r"binary\.BigEndian"],
        description="Truncated headers, declared length exceeding actual buffer length, and zero-length declarations that cause out-of-bounds reads.",
        seed_payloads=[
            b"\x01\x02",
            b"\xFF\xFF" + b"A" * 4,
            b"\x00\x00",
            b"\x00\x01" + b"",
            b"\x01\x00" + b"X",
        ],
    ),
    BugArchetype(
        archetype_id="cwe835_utf8_overlong_surrogate",
        cwe_id="CWE-835",
        title="Invalid UTF-8 / Overlong Encodings / Surrogates",
        languages=["python", "c", "rust", "go"],
        api_patterns=[r"decode\(", r"from_utf8", r"utf8\.DecodeRune", r"mbstowcs"],
        description="Invalid UTF-8 continuation bytes, overlong encodings, and surrogate code points that test decoder robustness.",
        seed_payloads=[
            b"\xC0\xAF",
            b"\xED\xA0\x80",
            b"\xF4\x90\x80\x80",
            b"\xFF\xFE",
            b"\xC0\x80",
            b"\xF8\x88\x80\x80\x80",
        ],
    ),
    BugArchetype(
        archetype_id="cwe502_deserialization_edge",
        cwe_id="CWE-502",
        title="Deserialization of Untrusted Data Edge Cases",
        languages=["python", "rust", "go"],
        api_patterns=[r"pickle\.loads", r"yaml\.load", r"marshal\.loads", r"bincode::deserialize"],
        description="Truncated/corrupted headers, empty byte strings, and oversized tag bytes that exercise deserialization safety.",
        seed_payloads=[
            b"\x80\x02",
            b"",
            b"\xFF" * 64,
            b"\x80\x03\x93" + b"\x00" * 1024,
            b"---\n!!python/object/apply:os.system ['id']\n",
        ],
    ),
    BugArchetype(
        archetype_id="cwe369_div_zero_numeric",
        cwe_id="CWE-369",
        title="Division by Zero / Numeric Parsing Edge Cases",
        languages=["c", "cpp", "python", "rust", "go"],
        api_patterns=[r"int\(", r"atoi\(", r"strtol\(", r"parse::<", r"strconv\.Atoi"],
        description="Zero, negative zero, INT_MIN, oversized integers, and NaN strings that trigger division-by-zero or parsing failures.",
        seed_payloads=[
            b"0",
            b"-0",
            b"-2147483648",
            b"99999999999999999999",
            b"NaN",
            b"1e999",
        ],
    ),
]

# Pre-compile all archetype patterns at import time.
for _arch in BUILTIN_ARCHETYPES:
    _arch.compile_patterns()

# ---------------------------------------------------------------------------
# Scanning
# ---------------------------------------------------------------------------

_SOURCE_EXTENSIONS = {".py", ".c", ".h", ".cc", ".cpp", ".rs", ".go", ".js", ".ts"}
_SKIP_DIRS = {".git", ".venv", "node_modules", "target", "build", "dist", "tests", "__pycache__"}


def _is_source_file(path: Path) -> bool:
    return path.suffix in _SOURCE_EXTENSIONS and path.is_file()


def _is_comment_line(line: str) -> bool:
    stripped = line.lstrip()
    return stripped.startswith("#") or stripped.startswith("//") or stripped.startswith("/*") or stripped.startswith("*")


def scan_and_transfer_patterns(root_dir: Path, *, max_files: int = 300) -> TransferReport:
    """Walk source files and match compiled archetype regexes per line.

    Returns a TransferReport with deduplicated PatternMatch hits.
    """
    files_scanned = 0
    matches: list[PatternMatch] = []
    seen: set[tuple[str, str, int, str]] = set()
    triggered: set[str] = set()

    for path in sorted(root_dir.rglob("*")):
        if files_scanned >= max_files:
            break
        if not _is_source_file(path):
            continue
        # Skip excluded directories
        parts = path.relative_to(root_dir).parts
        if any(p in _SKIP_DIRS for p in parts):
            continue
        files_scanned += 1
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        rel = str(path.relative_to(root_dir))
        for line_no, line in enumerate(text.splitlines(), start=1):
            if _is_comment_line(line):
                continue
            for arch in BUILTIN_ARCHETYPES:
                for pat in arch._compiled:
                    m = pat.search(line)
                    if m:
                        key = (arch.archetype_id, rel, line_no, m.group(0))
                        if key in seen:
                            continue
                        seen.add(key)
                        matches.append(
                            PatternMatch(
                                archetype_id=arch.archetype_id,
                                cwe_id=arch.cwe_id,
                                title=arch.title,
                                file_path=rel,
                                line_number=line_no,
                                matched_api=m.group(0),
                                confidence=0.85,
                            )
                        )
                        triggered.add(arch.archetype_id)
                        break  # one match per archetype per line

    recommended_seed_count = sum(
        len(a.seed_payloads) for a in BUILTIN_ARCHETYPES if a.archetype_id in triggered
    )
    return TransferReport(
        root_dir=str(root_dir),
        files_scanned=files_scanned,
        matches=matches,
        recommended_seed_count=recommended_seed_count,
        archetypes_triggered=sorted(triggered),
    )


# ---------------------------------------------------------------------------
# Seed Export
# ---------------------------------------------------------------------------


def _sanitize_filename(name: str) -> str:
    """Replace path separators and unsafe characters with underscores."""
    return re.sub(r"[^A-Za-z0-9._-]", "_", name)


def export_transfer_seeds(report: TransferReport, out_dir: Path) -> list[Path]:
    """Write deduplicated regression seeds for all triggered archetypes.

    Each seed is written to ``out_dir / transfer_{archetype_id}_{idx:02d}.bin``.
    Filenames are sanitized and verified to remain within ``out_dir``.
    """
    out_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    for arch in BUILTIN_ARCHETYPES:
        if arch.archetype_id not in report.archetypes_triggered:
            continue
        for idx, payload in enumerate(arch.seed_payloads):
            safe_name = _sanitize_filename(f"transfer_{arch.archetype_id}_{idx:02d}.bin")
            dest = out_dir / safe_name
            if not dest.is_relative_to(out_dir):
                continue
            dest.write_bytes(payload)
            written.append(dest)
    return written
