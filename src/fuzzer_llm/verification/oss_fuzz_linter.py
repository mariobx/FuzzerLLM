from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path


@dataclass(frozen=True)
class OssFuzzLintIssue:
    file: str
    rule: str
    severity: str
    message: str


@dataclass(frozen=True)
class OssFuzzLintReport:
    ready_for_pr: bool
    bundle_dir: str
    issues: list[OssFuzzLintIssue] = field(default_factory=list)


def lint_oss_fuzz_bundle(bundle_dir: Path) -> OssFuzzLintReport:
    """Strictly lint oss_fuzz/{Dockerfile,project.yaml,build.sh} for Google OSS-Fuzz PR readiness."""
    issues: list[OssFuzzLintIssue] = []
    oss_fuzz_dir = bundle_dir / "oss_fuzz"

    if not oss_fuzz_dir.is_dir():
        return OssFuzzLintReport(
            ready_for_pr=False,
            bundle_dir=str(bundle_dir),
            issues=[OssFuzzLintIssue("oss_fuzz", "missing_oss_fuzz_dir", "error", "oss_fuzz directory is missing")],
        )

    project_yaml = oss_fuzz_dir / "project.yaml"
    dockerfile = oss_fuzz_dir / "Dockerfile"
    build_sh = oss_fuzz_dir / "build.sh"

    if not project_yaml.is_file():
        issues.append(OssFuzzLintIssue("project.yaml", "missing_project_yaml", "error", "project.yaml is missing"))
    else:
        content = project_yaml.read_text(encoding="utf-8")
        for key in ("homepage:", "language:", "main_repo:"):
            if key not in content:
                issues.append(OssFuzzLintIssue("project.yaml", "missing_project_yaml", "error", f"project.yaml is missing {key.strip()}"))
        if "primary_contact:" not in content:
            issues.append(OssFuzzLintIssue("project.yaml", "missing_primary_contact", "warning", "project.yaml is missing primary_contact"))
        else:
            for placeholder in ("example.com", "todo"):
                if placeholder in content:
                    issues.append(OssFuzzLintIssue("project.yaml", "placeholder_contact", "warning", f"primary_contact contains placeholder {placeholder}"))
                    break

    if not dockerfile.is_file():
        issues.append(OssFuzzLintIssue("Dockerfile", "missing_dockerfile", "error", "Dockerfile is missing"))
    else:
        dockerfile_content = dockerfile.read_text(encoding="utf-8")
        first_inst = next(
            (ln.strip() for ln in dockerfile_content.splitlines() if ln.strip() and not ln.lstrip().startswith("#")),
            "",
        )
        if not first_inst.startswith("FROM gcr.io/oss-fuzz-base/"):
            issues.append(OssFuzzLintIssue("Dockerfile", "non_oss_fuzz_base_image", "error", "Dockerfile must start with FROM gcr.io/oss-fuzz-base/"))

        if "COPY build.sh" not in dockerfile_content:
            issues.append(OssFuzzLintIssue("Dockerfile", "missing_copy_build_sh", "warning", "Dockerfile is missing COPY build.sh"))

        if "git clone" in dockerfile_content and "--depth 1" not in dockerfile_content:
            issues.append(OssFuzzLintIssue("Dockerfile", "unpinned_git_clone", "warning", "git clone is not pinned with --depth 1"))

        if re.search(r"\b(curl|wget)\b.*\|\s*sh\b", dockerfile_content):
            issues.append(OssFuzzLintIssue("Dockerfile", "unsafe_pipe_to_shell", "error", "Unsafe pipe to shell detected"))

    if not build_sh.is_file():
        issues.append(OssFuzzLintIssue("build.sh", "missing_build_sh", "error", "build.sh is missing"))
    else:
        build_sh_content = build_sh.read_text(encoding="utf-8")
        if not build_sh_content.startswith("#!/bin/bash") and not build_sh_content.startswith("#!/usr/bin/env bash"):
            issues.append(OssFuzzLintIssue("build.sh", "missing_bash_shebang", "warning", "build.sh is missing bash shebang"))
        if "$OUT" not in build_sh_content:
            issues.append(OssFuzzLintIssue("build.sh", "missing_out_dir", "error", "build.sh is missing $OUT"))
        if "/home/" in build_sh_content or "/Users/" in build_sh_content:
            issues.append(OssFuzzLintIssue("build.sh", "hardcoded_personal_path", "error", "build.sh contains hardcoded personal path"))

    ready_for_pr = not any(issue.severity == "error" for issue in issues)
    return OssFuzzLintReport(
        ready_for_pr=ready_for_pr,
        bundle_dir=str(bundle_dir),
        issues=issues,
    )
