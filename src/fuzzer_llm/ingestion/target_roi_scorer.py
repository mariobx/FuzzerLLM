"""Unified Multi-Language Security Fuzzing ROI Prioritizer.

Scans source files and ranks candidate fuzz targets by exploitability ROI
with concrete engine, sanitizer, and seed-format recommendations. Pure
stdlib, fully offline, deterministic, and ReDoS-safe (linear scanning only).
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from fuzzer_llm.ingestion.api_contract_miner import mine_api_contracts_from_source

__all__ = [
    "RoiTier",
    "TargetRoiScore",
    "RepoRoiReport",
    "score_source_file_roi",
    "score_repository_roi",
]

_MAX_LINE_LEN = 2048

_IGNORED_DIRS = {".git", ".venv", "node_modules", "target", "build", "__pycache__"}

_IGNORED_SUFFIXES: tuple[str, ...] = (
    ".test.c",
    ".test.cpp",
    ".test.cc",
    ".test.py",
    ".test.rs",
    ".test.go",
    "_test.go",
    "_tests.go",
    "tests.py",
    "test.py",
)

_LANGUAGE_EXTENSIONS: dict[str, tuple[str, ...]] = {
    "c": (".c", ".h"),
    "cpp": (".cpp", ".cc", ".cxx", ".hpp", ".hh"),
    "python": (".py",),
    "rust": (".rs",),
    "go": (".go",),
}

_LANGUAGE_BY_EXT: dict[str, str] = {}
for _lang, _exts in _LANGUAGE_EXTENSIONS.items():
    for _ext in _exts:
        _LANGUAGE_BY_EXT[_ext] = _lang

_PARSER_SIGNALS = (
    "parse",
    "decode",
    "unpack",
    "deserialize",
    "http",
    "dns",
    "json",
    "xml",
    "zip",
    "tlv",
    "asn1",
    "mqtt",
    "websocket",
    "header",
    "packet",
    "frame",
)

_DANGEROUS_SINKS: dict[str, tuple[str, ...]] = {
    "c": (
        "memcpy",
        "memmove",
        "strcpy",
        "strncpy",
        "sprintf",
        "vsprintf",
        "gets",
        "scanf",
        "alloca",
        "realloc",
        "free(",
    ),
    "cpp": (
        "memcpy",
        "memmove",
        "strcpy",
        "strncpy",
        "sprintf",
        "vsprintf",
        "gets",
        "scanf",
        "alloca",
        "realloc",
        "free(",
    ),
    "rust": (
        "unsafe {",
        "unsafe fn",
        "from_raw_parts",
        "transmute",
        "get_unchecked",
    ),
    "python": (
        "pickle.loads",
        "yaml.load",
        "eval(",
        "exec(",
        "ctypes",
        "struct.unpack",
        "marshal.loads",
    ),
    "go": (
        "unsafe.Pointer",
        "reflect.SliceHeader",
        "cgo",
        "encoding/binary",
    ),
}

_BRANCH_TOKENS = (
    "if ",
    "switch ",
    "case ",
    "match ",
    "for ",
    "while ",
    "elif ",
)

_ENGINE_BY_LANGUAGE: dict[str, str] = {
    "c": "libfuzzer",
    "cpp": "libfuzzer",
    "rust": "cargo-fuzz",
    "go": "go-fuzz",
    "python": "atheris",
}

_SANITIZERS_BY_LANGUAGE: dict[str, list[str]] = {
    "c": ["asan", "ubsan"],
    "cpp": ["asan", "ubsan"],
    "rust": ["asan"],
    "go": ["race"],
    "python": ["none"],
}

_SEED_FORMATS_BY_LANGUAGE: dict[str, list[str]] = {
    "c": ["raw-bytes", "libfuzzer-seed"],
    "cpp": ["raw-bytes", "libfuzzer-seed"],
    "rust": ["raw-bytes", "cargo-fuzz-seed"],
    "go": ["raw-bytes", "go-fuzz-seed"],
    "python": ["python-object", "atheris-seed"],
}

RoiTier = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"]


def _normalize_language(language: str | None) -> str:
    if not language:
        return "c"
    return language.strip().lower()


def _truncate(line: str) -> str:
    if len(line) > _MAX_LINE_LEN:
        return line[:_MAX_LINE_LEN]
    return line


def _score_parser_exposure(source_text: str) -> tuple[float, list[str]]:
    lowered = source_text.lower()
    matched = [kw for kw in _PARSER_SIGNALS if kw in lowered]
    if not matched:
        return 0.0, []
    score = min(100.0, len(matched) * 12.5)
    return score, matched


def _score_dangerous_sinks(source_text: str, language: str) -> tuple[float, list[str]]:
    lowered = source_text.lower()
    sinks = _DANGEROUS_SINKS.get(language, ())
    matched = [sink for sink in sinks if sink in lowered]
    if not matched:
        return 0.0, []
    score = min(100.0, len(matched) * 16.6)
    return score, matched


def _score_branch_complexity(source_text: str) -> int:
    count = 0
    for raw_line in source_text.splitlines():
        line = _truncate(raw_line)
        lowered = line.lower()
        for token in _BRANCH_TOKENS:
            if token in lowered:
                count += 1
    return count


def _infer_seed_formats(source_text: str, language: str) -> list[str]:
    lowered = source_text.lower()
    formats = list(_SEED_FORMATS_BY_LANGUAGE.get(language, ["raw-bytes"]))
    if "json" in lowered:
        formats.append("json")
    if "xml" in lowered:
        formats.append("xml")
    if "asn1" in lowered or "ber" in lowered or "der" in lowered:
        formats.append("asn1-ber")
    if "zip" in lowered or "tar" in lowered:
        formats.append("archive")
    if "http" in lowered or "websocket" in lowered:
        formats.append("wire-format")
    seen: set[str] = set()
    ordered: list[str] = []
    for fmt in formats:
        if fmt not in seen:
            seen.add(fmt)
            ordered.append(fmt)
    return ordered


def _tier_for(score: float) -> RoiTier:
    if score >= 75.0:
        return "CRITICAL"
    if score >= 50.0:
        return "HIGH"
    if score >= 25.0:
        return "MEDIUM"
    return "LOW"


@dataclass(frozen=True)
class TargetRoiScore:
    file_path: str
    language: str
    roi_score: float
    tier: RoiTier
    parser_signals: list[str]
    dangerous_sinks: list[str]
    branch_complexity: int
    contract_count: int
    recommended_engine: str
    recommended_sanitizers: list[str]
    recommended_seed_formats: list[str]
    rationale: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "file_path": self.file_path,
            "language": self.language,
            "roi_score": self.roi_score,
            "tier": self.tier,
            "parser_signals": list(self.parser_signals),
            "dangerous_sinks": list(self.dangerous_sinks),
            "branch_complexity": self.branch_complexity,
            "contract_count": self.contract_count,
            "recommended_engine": self.recommended_engine,
            "recommended_sanitizers": list(self.recommended_sanitizers),
            "recommended_seed_formats": list(self.recommended_seed_formats),
            "rationale": self.rationale,
        }


def score_source_file_roi(
    source_text: str,
    *,
    file_path: str,
    language: str | None = None,
) -> TargetRoiScore:
    lang = _normalize_language(language)

    parser_score, parser_signals = _score_parser_exposure(source_text)
    sink_score, dangerous_sinks = _score_dangerous_sinks(source_text, lang)
    branch_complexity = _score_branch_complexity(source_text)

    try:
        report = mine_api_contracts_from_source(source_text, language=lang, file_path=file_path)
        contract_count = len(report.contracts)
    except Exception:
        contract_count = 0

    parser_score = min(35.0, len(parser_signals) * 8.0)
    sink_score = min(35.0, len(dangerous_sinks) * 12.0)
    branch_score = min(20.0, branch_complexity * 1.5)
    contract_score = min(10.0, contract_count * 4.0)
    roi_score = round(min(100.0, parser_score + sink_score + branch_score + contract_score), 2)
    tier = _tier_for(roi_score)

    engine = _ENGINE_BY_LANGUAGE.get(lang, "libfuzzer")
    sanitizers = list(_SANITIZERS_BY_LANGUAGE.get(lang, ["none"]))
    seed_formats = _infer_seed_formats(source_text, lang)

    parts: list[str] = []
    if parser_signals:
        parts.append(f"{len(parser_signals)} parser/protocol exposure signal(s)")
    if dangerous_sinks:
        parts.append(f"{len(dangerous_sinks)} dangerous sink(s)")
    if branch_complexity:
        parts.append(f"{branch_complexity} branch token(s)")
    if contract_count:
        parts.append(f"{contract_count} API contract(s)")
    if not parts:
        rationale = (
            f"ROI {roi_score:.1f}/100 ({tier}): no significant fuzzing signals detected."
        )
    else:
        rationale = f"ROI {roi_score:.1f}/100 ({tier}): " + "; ".join(parts) + "."

    return TargetRoiScore(
        file_path=file_path,
        language=lang,
        roi_score=roi_score,
        tier=tier,
        parser_signals=list(parser_signals),
        dangerous_sinks=list(dangerous_sinks),
        branch_complexity=branch_complexity,
        contract_count=contract_count,
        recommended_engine=engine,
        recommended_sanitizers=sanitizers,
        recommended_seed_formats=seed_formats,
        rationale=rationale,
    )


def _looks_like_source(path: Path) -> bool:
    return path.suffix.lower() in _LANGUAGE_BY_EXT


def _is_test_file(path: Path) -> bool:
    name = path.name.lower()
    if name.endswith(_IGNORED_SUFFIXES):
        return True
    return bool(".test." in name or name.startswith("test_") or name.endswith("_test"))


def _iter_source_files(root_dir: Path, max_files: int) -> list[Path]:
    found: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root_dir):
        dirnames[:] = [d for d in dirnames if d not in _IGNORED_DIRS]
        for filename in filenames:
            candidate = Path(dirpath) / filename
            if not _looks_like_source(candidate):
                continue
            if _is_test_file(candidate):
                continue
            found.append(candidate)
            if len(found) >= max_files:
                return found
    return found


def score_repository_roi(
    root_dir: Path,
    *,
    max_files: int = 300,
) -> RepoRoiReport:
    root_str = os.fspath(root_dir)
    candidates = _iter_source_files(root_dir, max_files)

    targets: list[TargetRoiScore] = []
    for path in candidates:
        try:
            source_text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        language = _LANGUAGE_BY_EXT.get(path.suffix.lower(), "c")
        try:
            score = score_source_file_roi(
                source_text,
                file_path=os.fspath(path),
                language=language,
            )
        except Exception:
            continue
        targets.append(score)

    targets.sort(key=lambda t: (-t.roi_score, t.file_path))

    critical_count = sum(1 for t in targets if t.tier == "CRITICAL")
    high_count = sum(1 for t in targets if t.tier == "HIGH")

    return RepoRoiReport(
        root_dir=root_str,
        files_scanned=len(targets),
        targets=targets,
        critical_count=critical_count,
        high_count=high_count,
    )


@dataclass(frozen=True)
class RepoRoiReport:
    root_dir: str
    files_scanned: int
    targets: list[TargetRoiScore] = field(default_factory=list)
    critical_count: int = 0
    high_count: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "root_dir": self.root_dir,
            "files_scanned": self.files_scanned,
            "targets": [t.to_dict() for t in self.targets],
            "critical_count": self.critical_count,
            "high_count": self.high_count,
        }

    def to_markdown(self) -> str:
        lines: list[str] = []
        lines.append("# Security Fuzzing ROI Report")
        lines.append("")
        lines.append(f"- Root directory: `{self.root_dir}`")
        lines.append(f"- Files scanned: {self.files_scanned}")
        lines.append(f"- CRITICAL targets: {self.critical_count}")
        lines.append(f"- HIGH targets: {self.high_count}")
        lines.append("")
        lines.append("## Top 20 ROI Ranking")
        lines.append("")
        lines.append("| Rank | File | Lang | ROI | Tier | Engine | Sanitizers | Seeds |")
        lines.append("| ---: | --- | --- | ---: | --- | --- | --- | --- |")
        for idx, target in enumerate(self.targets[:20], start=1):
            lines.append(
                f"| {idx} | `{target.file_path}` | {target.language} "
                f"| {target.roi_score:.1f} | {target.tier} "
                f"| {target.recommended_engine} | {', '.join(target.recommended_sanitizers)} "
                f"| {', '.join(target.recommended_seed_formats)} |"
            )
        lines.append("")
        return "\n".join(lines)
