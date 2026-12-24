from __future__ import annotations

import re
from typing import Literal

from pydantic import BaseModel

__all__ = ["BuildShIssue", "lint_build_sh"]


class BuildShIssue(BaseModel):
    code: str
    severity: Literal["error", "warning"]
    message: str


def _active_lines(script: str) -> str:
    """Return script content with full-line shell comments stripped."""
    return "\n".join(
        line
        for line in script.splitlines()
        if not line.lstrip().startswith("#")
    )


def lint_build_sh(script: str, *, language: str = "c") -> list[BuildShIssue]:
    issues: list[BuildShIssue] = []

    lines = script.splitlines()
    active = _active_lines(script)

    shebang_ok = False
    if lines and (
        lines[0].strip() == "#!/bin/bash -eu"
        or lines[0].strip() == "#!/usr/bin/env bash"
        or lines[0].lstrip().startswith("#!/bin/bash -eu")
        or lines[0].lstrip().startswith("#!/usr/bin/env bash")
    ):
        shebang_ok = True

    if not shebang_ok:
        issues.append(
            BuildShIssue(
                code="BAD_SHEBANG",
                severity="error",
                message="build.sh must start with a bash shebang (#!/bin/bash -eu or #!/usr/bin/env bash)",
            )
        )

    if re.search(r"\-fsanitize\s*=", active):
        issues.append(
            BuildShIssue(
                code="HARDCODED_SANITIZER",
                severity="error",
                message="Avoid hardcoding -fsanitize= flags; rely on the fuzzer engine's defaults",
            )
        )

    if re.search(r"(?m)^\s*sudo\s+", active) or re.search(r"(?<!\S)sudo\s+", active):
        issues.append(
            BuildShIssue(
                code="USES_SUDO",
                severity="error",
                message="Do not use sudo; build.sh runs as root in the container",
            )
        )

    if re.search(r"(?mi)^\s*(curl|wget)\b[^\n]*\|\s*(sh|bash)\b", active):
        issues.append(
            BuildShIssue(
                code="PIPE_TO_SHELL",
                severity="error",
                message="Do not pipe curl/wget output directly into sh/bash",
            )
        )

    if re.search(r"(?m)^\s*git\s+clone\b", active):
        issues.append(
            BuildShIssue(
                code="CLONE_IN_BUILD_SH",
                severity="warning",
                message="Prefer copying sources via Dockerfile COPY or RUN over git clone in build.sh",
            )
        )

    uses_out = "$OUT" in active or "${OUT}" in active

    if language != "go" and not uses_out:
        issues.append(
            BuildShIssue(
                code="MISSING_OUT",
                severity="error",
                message="build.sh must write artifacts to $OUT",
            )
        )

    if language in ("c", "cpp") and "$LIB_FUZZING_ENGINE" not in active and "${LIB_FUZZING_ENGINE}" not in active:
        issues.append(
            BuildShIssue(
                code="MISSING_FUZZING_ENGINE",
                severity="error",
                message="C/C++ build.sh must link against $LIB_FUZZING_ENGINE",
            )
        )

    if language == "go" and "compile_native_go_fuzzer" not in active:
        issues.append(
            BuildShIssue(
                code="MISSING_GO_ENTRY",
                severity="error",
                message="Go build.sh must call compile_native_go_fuzzer",
            )
        )

    if language == "kotlin" and "jazzer_driver" not in active:
        issues.append(
            BuildShIssue(
                code="MISSING_JAZZER_DRIVER",
                severity="error",
                message="Kotlin build.sh must reference jazzer_driver",
            )
        )

    if language == "swift" and not re.search(r"(?m)^\s*swift\s+build\b", active):
        issues.append(
            BuildShIssue(
                code="MISSING_SWIFT_BUILD",
                severity="error",
                message="Swift build.sh must run `swift build`",
            )
        )

    has_corpus_or_dict = bool(
        re.search(r"(?m)^\s*(?:cp|zip)\b", active)
        or re.search(r"(?m)(?:&&|\|\|)\s*(?:cp|zip)\b", active)
    )
    if uses_out and not has_corpus_or_dict:
        issues.append(
            BuildShIssue(
                code="NO_CORPUS_OR_DICT",
                severity="warning",
                message="$OUT is used but no cp/zip of corpus or dictionary was found",
            )
        )

    return issues
