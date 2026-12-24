"""Static OSS-Fuzz compliance validation for fuzzer bundles.

This module performs pure static analysis (no execution) to validate that a
fuzzer bundle conforms to Google OSS-Fuzz pull-request requirements. It inspects
the ``oss_fuzz`` scaffolding files and the primary harness source file, emitting
typed issues that distinguish hard errors from soft warnings.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field

from fuzzer_llm.verification.build_sh_linter import lint_build_sh

Language = Literal[
    "c",
    "cpp",
    "python",
    "rust",
    "go",
    "js",
    "ts",
    "kotlin",
    "swift",
]

_REQUIRED_PROJECT_FIELDS = (
    "homepage",
    "language",
    "main_repo",
    "sanitizers",
    "fuzzing_engines",
)

# Each rule item is either a required substring or a tuple of acceptable alternatives (any-of).
_HARNESS_RULES: dict[str, tuple[str | tuple[str, ...], ...]] = {
    "c": ("LLVMFuzzerTestOneInput",),
    "cpp": ('extern "C"', "LLVMFuzzerTestOneInput"),
    "python": ("atheris.Setup", "TestOneInput"),
    "rust": (("fuzz_target!", "pub fn fuzz_one("),),
    "go": ("func Fuzz", "*testing.F"),
    "js": ("fuzz",),
    "ts": ("fuzz",),
    "kotlin": ("@JvmStatic", "fuzzerTestOneInput"),
    "swift": ('@_cdecl("LLVMFuzzerTestOneInput")', "LLVMFuzzerTestOneInput"),
}

_EXCLUDED_SCAN_DIRS = frozenset({"context", "reports", "oss_fuzz", ".git", "__pycache__"})
_LANG_SUFFIXES: dict[str, set[str]] = {
    "c": {".c"},
    "cpp": {".cpp", ".cc", ".cxx"},
    "python": {".py"},
    "rust": {".rs"},
    "go": {".go"},
    "js": {".js", ".mjs", ".cjs"},
    "ts": {".ts", ".mts", ".cts"},
    "kotlin": {".kt"},
    "swift": {".swift"},
}
_ALL_HARNESS_SUFFIXES = frozenset().union(*_LANG_SUFFIXES.values())


class OssFuzzIssue(BaseModel):
    """A single OSS-Fuzz compliance finding."""

    file: str
    code: str
    severity: Literal["error", "warning"]
    message: str


class OssFuzzComplianceReport(BaseModel):
    """Aggregated OSS-Fuzz compliance result for a bundle."""

    compliant: bool
    issues: list[OssFuzzIssue] = Field(default_factory=list)


def _read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except OSError:
        return ""


def _missing_fields(text: str, fields: tuple[str, ...]) -> list[str]:
    return [
        field
        for field in fields
        if re.search(rf"^\s*{re.escape(field)}\s*:", text, re.MULTILINE) is None
    ]


def _primary_file(bundle_dir: Path, language: str) -> Path | None:
    candidates: list[str] = []
    if language == "python":
        candidates = ["harness.py", "harness_test.py", "atheris_harness.py"]
    elif language == "go":
        candidates = ["harness_test.go"]
    elif language in ("c", "cpp"):
        candidates = ["harness.c", "harness.cpp", "harness.cc", "fuzz_target.c", "fuzz_target.cc"]
    elif language == "rust":
        candidates = ["harness.rs", "fuzz/src/main.rs"]
    elif language == "js":
        candidates = ["harness.js"]
    elif language == "ts":
        candidates = ["harness.ts"]
    elif language == "kotlin":
        candidates = ["FuzzTarget.kt", "harness.kt"]
    elif language == "swift":
        candidates = ["FuzzTarget.swift", "harness.swift"]

    for name in candidates:
        path = bundle_dir / name
        if path.exists():
            return path

    glob_patterns: dict[str, tuple[str, ...]] = {
        "rust": ("fuzz/fuzz_targets/*.rs",),
        "go": ("*_fuzz_test.go",),
        "js": ("fuzz_*.js",),
        "ts": ("fuzz_*.ts",),
    }
    for pattern in glob_patterns.get(language, ()):
        matches = sorted(p for p in bundle_dir.glob(pattern) if p.is_file())
        if matches:
            return matches[0]

    preferred_suffixes = _LANG_SUFFIXES.get(language, set())
    fallback: Path | None = None
    for path in sorted(bundle_dir.rglob("*")):
        if not path.is_file():
            continue
        rel_parts = set(path.relative_to(bundle_dir).parts[:-1])
        if rel_parts & _EXCLUDED_SCAN_DIRS:
            continue
        if path.suffix in preferred_suffixes:
            return path
        if fallback is None and path.suffix in _ALL_HARNESS_SUFFIXES:
            fallback = path
    return fallback


def validate_oss_fuzz_bundle(
    bundle_dir: Path,
    language: str,
) -> OssFuzzComplianceReport:
    """Validate OSS-Fuzz scaffolding and harness for ``bundle_dir``.

    Returns a :class:`OssFuzzComplianceReport` whose ``compliant`` flag is
    ``True`` only when no ``error``-severity issues were produced.
    """
    issues: list[OssFuzzIssue] = []

    def add_error(file: str, code: str, message: str) -> None:
        issues.append(
            OssFuzzIssue(
                file=file,
                code=code,
                severity="error",
                message=message,
            )
        )

    def add_warning(file: str, code: str, message: str) -> None:
        issues.append(
            OssFuzzIssue(
                file=file,
                code=code,
                severity="warning",
                message=message,
            )
        )

    project_path = bundle_dir / "oss_fuzz" / "project.yaml"
    project_text = _read(project_path)
    if not project_path.exists():
        add_error(
            "oss_fuzz/project.yaml",
            "MISSING_FILE",
            "oss_fuzz/project.yaml is required.",
        )
    else:
        missing = _missing_fields(project_text, _REQUIRED_PROJECT_FIELDS)
        for field in missing:
            add_error(
                "oss_fuzz/project.yaml",
                "MISSING_FIELD",
                f"project.yaml is missing required field: {field}",
            )
        if "primary_contact:" not in project_text:
            add_warning(
                "oss_fuzz/project.yaml",
                "MISSING_CONTACT",
                "project.yaml is missing primary_contact.",
            )

    docker_path = bundle_dir / "oss_fuzz" / "Dockerfile"
    docker_text = _read(docker_path)
    if not docker_path.exists():
        add_error(
            "oss_fuzz/Dockerfile",
            "MISSING_FILE",
            "oss_fuzz/Dockerfile is required.",
        )
    else:
        for marker in (
            "FROM gcr.io/oss-fuzz-base/base-builder",
            "COPY build.sh $SRC/",
            "WORKDIR $SRC/",
        ):
            if marker not in docker_text:
                add_error(
                    "oss_fuzz/Dockerfile",
                    "MISSING_DIRECTIVE",
                    f"Dockerfile is missing: {marker}",
                )

    build_path = bundle_dir / "oss_fuzz" / "build.sh"
    build_text = _read(build_path)
    if not build_path.exists():
        add_error(
            "oss_fuzz/build.sh",
            "MISSING_FILE",
            "oss_fuzz/build.sh is required.",
        )
    else:
        for lint_issue in lint_build_sh(build_text, language=language):
            if lint_issue.severity == "error":
                add_error("oss_fuzz/build.sh", lint_issue.code, lint_issue.message)
            else:
                add_warning("oss_fuzz/build.sh", lint_issue.code, lint_issue.message)

    if language in _HARNESS_RULES:
        primary = _primary_file(bundle_dir, language)
        if primary is None:
            add_error(
                "harness",
                "MISSING_HARNESS",
                f"No primary {language} harness found in bundle_dir.",
            )
        else:
            harness_text = _read(primary)
            for rule in _HARNESS_RULES[language]:
                if isinstance(rule, tuple):
                    if not any(marker in harness_text for marker in rule):
                        add_error(
                            primary.name,
                            "MISSING_HARNESS_SYMBOL",
                            f"Harness is missing any of required symbols: {', '.join(rule)}",
                        )
                elif rule not in harness_text:
                    add_error(
                        primary.name,
                        "MISSING_HARNESS_SYMBOL",
                        f"Harness is missing required symbol: {rule}",
                    )

    compliant = not any(issue.severity == "error" for issue in issues)
    return OssFuzzComplianceReport(compliant=compliant, issues=issues)
