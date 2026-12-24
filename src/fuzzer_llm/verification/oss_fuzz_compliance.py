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

_HARNESS_RULES: dict[str, tuple[str, ...]] = {
    "c": ("LLVMFuzzerTestOneInput",),
    "cpp": ('extern "C"', "LLVMFuzzerTestOneInput"),
    "python": ("atheris.Setup", "TestOneInput"),
    "rust": ("fuzz_target!",),
    "go": ("func Fuzz", "*testing.F"),
    "js": ("fuzz",),
    "ts": ("fuzz",),
    "kotlin": ("@JvmStatic", "fuzzerTestOneInput"),
    "swift": ('@_cdecl("LLVMFuzzerTestOneInput")', "LLVMFuzzerTestOneInput"),
}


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
    candidates: list[Path] = []
    if language == "python":
        candidates = ["harness.py", "harness_test.py"]
    elif language == "go":
        candidates = ["harness_test.go"]
    elif language in ("c", "cpp"):
        candidates = ["harness.c", "harness.cpp", "harness.cc"]
    elif language == "rust":
        candidates = ["harness.rs"]
    elif language in ("js", "ts"):
        candidates = ["harness.js", "harness.ts"]
    elif language == "kotlin":
        candidates = ["FuzzTarget.kt", "harness.kt"]
    elif language == "swift":
        candidates = ["FuzzTarget.swift", "harness.swift"]

    for name in candidates:
        path = bundle_dir / name
        if path.exists():
            return path

    for path in sorted(bundle_dir.rglob("*")):
        if path.is_file() and path.suffix in {".c", ".cpp", ".cc", ".py", ".kt", ".swift"}:
            return path
    return None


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
        first_line = build_text.splitlines()[0] if build_text else ""
        if not first_line.startswith("#!/bin/bash -eu") and not first_line.startswith(
            "#!/usr/bin/env bash"
        ):
            add_error(
                "oss_fuzz/build.sh",
                "BAD_SHEBANG",
                "build.sh must start with a bash shebang.",
            )

        if "-fsanitize=" in build_text:
            add_error(
                "oss_fuzz/build.sh",
                "HARDCODED_SANITIZER",
                "build.sh must not hardcode -fsanitize=; OSS-Fuzz injects "
                "sanitizers via $CFLAGS/$CXXFLAGS.",
            )

        if language == "go":
            if "compile_native_go_fuzzer" not in build_text:
                add_error(
                    "oss_fuzz/build.sh",
                    "MISSING_GO_ENTRY",
                    "build.sh must reference compile_native_go_fuzzer.",
                )
        elif language == "kotlin":
            if "jazzer_driver" not in build_text:
                add_error(
                    "oss_fuzz/build.sh",
                    "MISSING_JAZZER_DRIVER",
                    "build.sh must reference jazzer_driver.",
                )
        elif language == "swift":
            if "swift build" not in build_text:
                add_error(
                    "oss_fuzz/build.sh",
                    "MISSING_SWIFT_BUILD",
                    "build.sh must reference swift build.",
                )
        else:
            if "$OUT" not in build_text:
                add_error(
                    "oss_fuzz/build.sh",
                    "MISSING_OUT",
                    "build.sh must reference $OUT.",
                )
            if language in ("c", "cpp") and "$LIB_FUZZING_ENGINE" not in build_text:
                add_error(
                    "oss_fuzz/build.sh",
                    "MISSING_FUZZING_ENGINE",
                    "build.sh must reference $LIB_FUZZING_ENGINE.",
                )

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
            for marker in _HARNESS_RULES[language]:
                if marker not in harness_text:
                    add_error(
                        primary.name,
                        "MISSING_HARNESS_SYMBOL",
                        f"Harness is missing required symbol: {marker}",
                    )

    compliant = not any(issue.severity == "error" for issue in issues)
    return OssFuzzComplianceReport(compliant=compliant, issues=issues)
