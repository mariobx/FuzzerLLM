"""Header-only C++ macro/template context extractor for local-model ingestion."""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

_MACRO_GUARD_RE = re.compile(r"#\s*define\s+([A-Z0-9_]+)\b")
_IFDEF_RE = re.compile(r"#\s*ifdef\s+([A-Z0-9_]+)\b")
_TYPEDEF_RE = re.compile(r"^\s*(typedef|using)\s+.+$", re.MULTILINE)
_CPP_SUFFIXES = (".cpp", ".cc", ".cxx", ".c", ".h", ".hpp")


class CppHeaderContext(BaseModel):
    """Structured context extracted around a C++ header symbol."""

    enclosing_scopes: list[str] = Field(default_factory=list)
    typedefs: list[str] = Field(default_factory=list)
    macro_guards: list[str] = Field(default_factory=list)
    sample_call_sites: list[str] = Field(default_factory=list)

    def format_context(self, max_chars: int = 1400) -> str:
        """Return a compact context block, empty string when nothing found."""
        parts: list[str] = []
        if self.enclosing_scopes:
            parts.append("scopes: " + "; ".join(self.enclosing_scopes))
        if self.typedefs:
            parts.append("typedefs: " + "; ".join(self.typedefs))
        if self.macro_guards:
            parts.append("guards: " + "; ".join(self.macro_guards))
        if self.sample_call_sites:
            parts.append("calls: " + "; ".join(self.sample_call_sites))
        if not parts:
            return ""
        text = " | ".join(parts)
        return text[:max_chars]


def _iter_candidates(src_dir: Path) -> list[Path]:
    """Yield readable C++ files, skipping .git and unreadable paths."""
    roots = [src_dir] + list(src_dir.rglob("*"))
    candidates: list[Path] = []
    for path in roots:
        try:
            if not path.is_file():
                continue
            if ".git" in path.parts:
                continue
            if path.suffix not in _CPP_SUFFIXES:
                continue
            path.stat()
        except OSError:
            continue
        candidates.append(path)
    return candidates


def _collect_call_sites(symbol_name: str, src_dir: Path, limit: int = 4) -> list[str]:
    """Find up to `limit` lines invoking `symbol_name(` across repo sources."""
    if not symbol_name:
        return []
    needle = f"{symbol_name}("
    hits: list[str] = []
    for path in _iter_candidates(src_dir):
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped or stripped.endswith("{"):
                continue
            if needle in line and stripped not in hits:
                hits.append(stripped)
                if len(hits) >= limit:
                    return hits
    return hits


def extract_cpp_header_context(
    symbol: Any,
    src_dir: Path,
    *,
    max_chars: int = 1400,
) -> CppHeaderContext:
    """Extract header context for a symbol from header-only C++ sources."""
    name = getattr(symbol, "name", "") or ""
    result = CppHeaderContext()

    scopes: list[str] = []
    typedefs: list[str] = []
    guards: list[str] = []

    for path in _iter_candidates(src_dir):
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        for line in text.splitlines():
            lowered = line.lower()
            if "class " in lowered or "struct " in lowered or "template" in lowered or "namespace " in lowered:
                trimmed = line.strip()
                if trimmed and trimmed not in scopes:
                    scopes.append(trimmed)
            if _TYPEDEF_RE.match(line):
                trimmed = line.strip()
                if trimmed and trimmed not in typedefs:
                    typedefs.append(trimmed)
            for match in _MACRO_GUARD_RE.finditer(line):
                guard = match.group(1)
                if guard not in guards:
                    guards.append(guard)
            for match in _IFDEF_RE.finditer(line):
                guard = match.group(1)
                if guard not in guards:
                    guards.append(guard)

    source_code = getattr(symbol, "source_code", "") or ""
    if source_code:
        matched = [g for g in guards if g in source_code]
        guards = matched if matched else guards[:6]

    result.enclosing_scopes = scopes[:8]
    result.typedefs = typedefs[:8]
    result.macro_guards = guards[:8]
    result.sample_call_sites = _collect_call_sites(name, src_dir)

    formatted = result.format_context(max_chars)
    if len(formatted) > max_chars:
        result.sample_call_sites = result.sample_call_sites[:2]
        result.format_context(max_chars)
    return result
