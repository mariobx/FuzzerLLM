"""Static source scanner.

Discovers source files under a directory and classifies them by language
and test-ness. Purely static: no target code is ever executed and no
network access is performed.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field

LanguageId = Literal["python", "c", "cpp", "rust", "go", "js", "ts", "kotlin", "swift"]

EXTENSION_TO_LANGUAGE: dict[str, LanguageId] = {
    ".py": "python",
    ".c": "c",
    ".h": "c",
    ".cc": "cpp",
    ".cpp": "cpp",
    ".cxx": "cpp",
    ".hh": "cpp",
    ".hpp": "cpp",
    ".hxx": "cpp",
    ".rs": "rust",
    ".go": "go",
    ".js": "js",
    ".mjs": "js",
    ".cjs": "js",
    ".jsx": "js",
    ".ts": "ts",
    ".mts": "ts",
    ".cts": "ts",
    ".tsx": "ts",
    ".kt": "kotlin",
    ".kts": "kotlin",
    ".swift": "swift",
}

SKIP_DIRS = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "node_modules",
        "target",
        "build",
        "dist",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        "vendor",
        "third_party",
        "fuzz",
        "crashes",
        ".archive",
        "DerivedData",
        ".gradle",
        ".build",
    }
)

SKIP_SUFFIXES = (".min.js", ".bundle.js", ".pb.go", ".pb.cc", "_pb2.py", ".d.ts")

MAX_FILE_BYTES = 1_048_576

# C++-only indicators used to reclassify '.h' headers as 'cpp'.
_CPP_HEADER_RE = re.compile(
    r"\b(class|namespace|template)\b",
)


class SourceFile(BaseModel):
    """A single discovered source file."""

    language: LanguageId
    rel_path: str = Field(description="Path relative to the scanned directory, POSIX style.")
    abs_path: str = Field(description="Absolute filesystem path.")
    size_bytes: int = Field(ge=0)
    is_test_file: bool = False


def _is_cpp_header(path: Path) -> bool:
    """Return True if a '.h' file looks like C++ (class/namespace/template)."""
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    # Inspect only a bounded prefix; headers declaring templates/classes
    # almost always mention them near the top.
    return bool(_CPP_HEADER_RE.search(text[: MAX_FILE_BYTES]))


def is_test_path(rel_posix: str) -> bool:
    """Heuristic classification of a POSIX-style relative path as test code."""
    name = rel_posix.rsplit("/", 1)[-1]
    segments = rel_posix.split("/")

    # Path segments that denote test/example/doc trees.
    if any(
        seg.lower() in {"tests", "test", "__tests__", "spec", "benches", "examples", "example", "docs", "doc"}
        for seg in segments
    ):
        return True

    # test_*.py, *_test.py, *_test.go
    if re.fullmatch(r"test_.*\.py", name):
        return True
    if re.fullmatch(r".*_test\.py", name):
        return True
    if re.fullmatch(r".*_test\.go", name):
        return True

    # *.test.{js,ts,jsx,tsx} and *.spec.{js,ts,jsx,tsx}
    if re.fullmatch(r".*\.test\.(js|ts|jsx|tsx)", name):
        return True
    if re.fullmatch(r".*\.spec\.(js|ts|jsx|tsx)", name):
        return True

    # Kotlin/Swift test files
    if re.fullmatch(r".*(Tests?|Spec)\.kt", name):
        return True
    return bool(re.fullmatch(r".*Tests?\.swift", name))


def discover_source_files(
    src_dir: Path,
    languages: Sequence[LanguageId] | None = None,
) -> list[SourceFile]:
    """Walk src_dir and return source files, sorted by (language, rel_path).

    Skips vendored/build/VCS directories and generated or minified files.
    Files larger than MAX_FILE_BYTES are skipped. When ``languages`` is
    given, only files whose language is in that sequence are kept.
    """
    allowed: set[str] | None = set(languages) if languages is not None else None
    results: list[SourceFile] = []

    for path in src_dir.rglob("*"):
        if not path.is_file():
            continue
        if any(part in SKIP_DIRS for part in path.relative_to(src_dir).parts[:-1]):
            continue

        rel_posix = path.relative_to(src_dir).as_posix()
        if rel_posix.endswith(SKIP_SUFFIXES):
            continue

        ext = path.suffix.lower()
        language: LanguageId | None = EXTENSION_TO_LANGUAGE.get(ext)
        if language is None:
            continue
        if language == "c" and ext == ".h" and _is_cpp_header(path):
            language = "cpp"
        if allowed is not None and language not in allowed:
            continue

        try:
            size = path.stat().st_size
        except OSError:
            continue
        if size > MAX_FILE_BYTES:
            continue

        results.append(
            SourceFile(
                language=language,
                rel_path=rel_posix,
                abs_path=str(path.resolve()),
                size_bytes=size,
                is_test_file=is_test_path(rel_posix),
            )
        )

    results.sort(key=lambda sf: (sf.language, sf.rel_path))
    return results