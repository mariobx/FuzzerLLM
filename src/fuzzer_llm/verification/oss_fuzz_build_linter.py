"""Static security and readiness linter for OSS-Fuzz artifacts.

Scans a Dockerfile, build.sh, and project.yaml for common misconfigurations
that break OSS-Fuzz builds or introduce security risks. Uses only linear-time
scanning so it can safely handle very large inputs.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

MAX_INPUT_CHARS = 200_000

RE_HAS_FROM = re.compile(r"^\s*FROM\s+", re.MULTILINE)
RE_FROM_IMAGE = re.compile(r"^\s*FROM\s+(\S+)", re.MULTILINE)
RE_LATEST = re.compile(r":latest\b")
RE_DEPRECATED_BASE = re.compile(r"base-builder:(?:ubuntu-16|ubuntu-18)\b")
RE_GIT_CLONE = re.compile(r"\bgit\s+clone\b")
RE_CLONE_DEPTH = re.compile(r"\b--depth\s*=\?|\b--depth\s+\d+|\b--branch\b|\b--tag\b|\bcheckout\b")
RE_CLONE_AT = re.compile(r"@[0-9a-f]{7,40}\b")
RE_PIP_INSTALL = re.compile(r"\bpip\s+install\b")
RE_PIP_PIN = re.compile(r"==")
RE_PIPE_TO_SHELL = re.compile(r"\b(curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:bash|sh)\b")
RE_COPY_BUILD_SH = re.compile(r"^\s*COPY\s+.*\bbuild\.sh\b", re.MULTILINE)
RE_SET_STRICT = re.compile(r"^\s*set\s+(-[a-z]+\s+)*-?e", re.MULTILINE)
RE_LIB_ENGINE = re.compile(r"\$LIB_FUZZING_ENGINE|\$FUZZING_ENGINE")
RE_OUT_DIR = re.compile(r"\$OUT\b")
RE_ADDR_SANITIZE = re.compile(r"-fsanitize=address")
RE_FUZZ_SANITIZE = re.compile(r"-fsanitize=fuzzer")

VALID_SANITIZERS = {"address", "undefined", "memory", "thread", "coverage", "none"}


@dataclass(frozen=True)
class BuildLintFinding:
    file: str
    line: int
    severity: str
    code: str
    message: str
    fix_hint: str
    details: str = field(default="", compare=False)

    def to_dict(self) -> dict:
        return {
            "file": self.file,
            "line": self.line,
            "severity": self.severity,
            "code": self.code,
            "message": self.message,
            "fix_hint": self.fix_hint,
            "details": self.details,
        }


def _clamp(content: str) -> str:
    if len(content) > MAX_INPUT_CHARS:
        return content[:MAX_INPUT_CHARS]
    return content


def _strip_comments(content: str) -> list[str]:
    cleaned: list[str] = []
    for raw_line in content.splitlines():
        line = raw_line.split("#", 1)[0]
        cleaned.append(line.rstrip())
    return cleaned


def lint_dockerfile(content: str) -> list[BuildLintFinding]:
    findings: list[BuildLintFinding] = []
    content = _clamp(content)

    if not content.strip():
        findings.append(BuildLintFinding(
            file="Dockerfile",
            line=0,
            severity="error",
            code="EMPTY_DOCKERFILE",
            message="Dockerfile is empty",
            fix_hint="Add a FROM base image and build steps.",
        ))
        return findings

    lines = _strip_comments(content)

    if not RE_HAS_FROM.search(content):
        findings.append(BuildLintFinding(
            file="Dockerfile",
            line=0,
            severity="warning",
            code="NON_STANDARD_BASE_IMAGE",
            message="No FROM instruction found",
            fix_hint="Add FROM gcr.io/oss-fuzz-base/base-builder.",
        ))

    from_match = RE_FROM_IMAGE.search(content)
    if from_match:
        image = from_match.group(1)
        if RE_LATEST.search(image) or RE_DEPRECATED_BASE.search(image):
            findings.append(BuildLintFinding(
                file="Dockerfile",
                line=0,
                severity="warning",
                code="DEPRECATED_BASE_IMAGE",
                message=f"Deprecated base image reference: {image}",
                fix_hint="Pin to a recent non-latest oss-fuzz-base tag.",
                details=image,
            ))

    for idx, line in enumerate(lines, start=1):
        if RE_GIT_CLONE.search(line) and not (
            RE_CLONE_DEPTH.search(line) or RE_CLONE_AT.search(line)
        ):
            findings.append(BuildLintFinding(
                file="Dockerfile",
                line=idx,
                severity="warning",
                code="UNPINNED_GIT_CLONE",
                message="git clone without a pinned commit or shallow depth",
                fix_hint="Add --depth 1 or --branch and pin to a commit.",
                details=line.strip(),
            ))

        if RE_PIP_INSTALL.search(line) and not RE_PIP_PIN.search(line):
            findings.append(BuildLintFinding(
                file="Dockerfile",
                line=idx,
                severity="warning",
                code="UNPINNED_PIP_INSTALL",
                message="pip install without version pinning",
                fix_hint="Pin every dependency with ==.",
                details=line.strip(),
            ))

        if RE_PIPE_TO_SHELL.search(line):
            findings.append(BuildLintFinding(
                file="Dockerfile",
                line=idx,
                severity="error",
                code="PIPE_TO_SHELL",
                message="Piping curl/wget output directly into a shell",
                fix_hint="Download to a file, verify, then execute.",
                details=line.strip(),
            ))

    if not RE_COPY_BUILD_SH.search(content):
        findings.append(BuildLintFinding(
            file="Dockerfile",
            line=0,
            severity="error",
            code="MISSING_BUILD_SH_COPY",
            message="build.sh is never copied into the image",
            fix_hint="Add COPY build.sh /app/build.sh.",
        ))

    return findings


def lint_build_sh(content: str) -> list[BuildLintFinding]:
    findings: list[BuildLintFinding] = []
    content = _clamp(content)
    lines = _strip_comments(content)

    if not content.strip():
        findings.append(BuildLintFinding(
            file="build.sh",
            line=0,
            severity="error",
            code="EMPTY_BUILD_SH",
            message="build.sh is empty",
            fix_hint="Add a build routine that invokes the fuzzing engine.",
        ))
        return findings

    has_strict = any(bool(RE_SET_STRICT.search(line)) for line in lines)
    if not has_strict:
        findings.append(BuildLintFinding(
            file="build.sh",
            line=0,
            severity="warning",
            code="MISSING_STRICT_MODE",
            message="Missing set -e style strict mode",
            fix_hint="Add 'set -euo pipefail' near the top.",
        ))

    engine_seen = bool(RE_LIB_ENGINE.search(content))
    if not engine_seen:
        findings.append(BuildLintFinding(
            file="build.sh",
            line=0,
            severity="error",
            code="MISSING_FUZZING_ENGINE",
            message="Does not reference $LIB_FUZZING_ENGINE",
            fix_hint="Invoke $LIB_FUZZING_ENGINE in the build.",
        ))

    out_seen = bool(RE_OUT_DIR.search(content))
    if not out_seen:
        findings.append(BuildLintFinding(
            file="build.sh",
            line=0,
            severity="error",
            code="MISSING_OUT_DIR",
            message="Does not write outputs to $OUT",
            fix_hint="Copy artifacts into $OUT.",
        ))

    for idx, line in enumerate(lines, start=1):
        if RE_ADDR_SANITIZE.search(line) or RE_FUZZ_SANITIZE.search(line):
            findings.append(BuildLintFinding(
                file="build.sh",
                line=idx,
                severity="warning",
                code="HARDCODED_SANITIZER",
                message="Hardcoded sanitizer overrides OSS-Fuzz $SANITIZER",
                fix_hint="Remove explicit -fsanitize flags and rely on $SANITIZER.",
                details=line.strip(),
            ))

    return findings


def lint_project_yaml(content: str) -> list[BuildLintFinding]:
    findings: list[BuildLintFinding] = []
    content = _clamp(content)
    lines = content.splitlines()

    keys = set()
    for idx, raw_line in enumerate(lines, start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("- "):
            continue
        if ":" not in raw_line:
            continue
        key = raw_line.split(":", 1)[0].strip()
        keys.add(key)

        if key == "sanitizer" or (key == "sanitizers" and stripped.startswith("-")):
            value = raw_line.split(":", 1)[1].strip().lstrip("- ").strip()
            candidate = value.split("#", 1)[0].strip()
            if candidate and candidate not in VALID_SANITIZERS:
                findings.append(BuildLintFinding(
                    file="project.yaml",
                    line=idx,
                    severity="warning",
                    code="UNKNOWN_SANITIZER",
                    message=f"Unknown sanitizer: {candidate}",
                    fix_hint=f"Use one of {sorted(VALID_SANITIZERS)}.",
                    details=candidate,
                ))

    if "main_repo" not in keys:
        findings.append(BuildLintFinding(
            file="project.yaml",
            line=0,
            severity="error",
            code="MISSING_MAIN_REPO",
            message="Missing main_repo entry",
            fix_hint="Add main_repo pointing at the source repository.",
        ))

    if "primary_contact" not in keys:
        findings.append(BuildLintFinding(
            file="project.yaml",
            line=0,
            severity="error",
            code="MISSING_PRIMARY_CONTACT",
            message="Missing primary_contact entry",
            fix_hint="Add primary_contact with a valid email.",
        ))

    if "language" not in keys:
        findings.append(BuildLintFinding(
            file="project.yaml",
            line=0,
            severity="warning",
            code="MISSING_LANGUAGE",
            message="Missing language entry",
            fix_hint="Add language such as c++ or go.",
        ))

    return findings


def lint_oss_fuzz_bundle(project_dir: Path) -> list[BuildLintFinding]:
    findings: list[BuildLintFinding] = []

    dockerfile = project_dir / "Dockerfile"
    if dockerfile.exists():
        findings.extend(lint_dockerfile(dockerfile.read_text(encoding="utf-8")))
    else:
        findings.append(BuildLintFinding(
            file="Dockerfile",
            line=0,
            severity="error",
            code="MISSING_FILE",
            message="Dockerfile not found",
            fix_hint="Create a Dockerfile for the project.",
        ))

    build_sh = project_dir / "build.sh"
    if build_sh.exists():
        findings.extend(lint_build_sh(build_sh.read_text(encoding="utf-8")))
    else:
        findings.append(BuildLintFinding(
            file="build.sh",
            line=0,
            severity="error",
            code="MISSING_FILE",
            message="build.sh not found",
            fix_hint="Create a build.sh for the project.",
        ))

    project_yaml = project_dir / "project.yaml"
    if project_yaml.exists():
        findings.extend(lint_project_yaml(project_yaml.read_text(encoding="utf-8")))
    else:
        findings.append(BuildLintFinding(
            file="project.yaml",
            line=0,
            severity="error",
            code="MISSING_FILE",
            message="project.yaml not found",
            fix_hint="Create a project.yaml for the project.",
        ))

    findings.sort(key=lambda item: (item.file, item.line, item.severity))
    return findings