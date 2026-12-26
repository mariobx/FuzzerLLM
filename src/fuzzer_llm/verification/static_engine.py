"""Run static checks against a harness spec without executing any emitted code."""

from __future__ import annotations

import tempfile
from pathlib import Path
from typing import Any

from fuzzer_llm.backends.base import EmittedFile, LanguageBackend
from fuzzer_llm.ir.harness_spec import HarnessSpec
from fuzzer_llm.ir.static_checks import (
    StaticAuditReport,
    StaticCheckStep,
    ValidationIssue,
)
from fuzzer_llm.verification.fake_def_guard import check_fake_definitions

_CODE_SUFFIXES = frozenset(
    {".py", ".c", ".cc", ".cpp", ".rs", ".go", ".js", ".ts", ".kt", ".swift"}
)
_NON_CODE_NAMES = frozenset({"build.sh", "Dockerfile", "project.yaml"})


def _write_emitted_file(staging_dir: Path, ef: EmittedFile) -> None:
    base = staging_dir.resolve()
    rel = Path(ef.rel_path)
    if rel.is_absolute():
        raise ValueError(f"EmittedFile rel_path must be relative: {ef.rel_path!r}")
    target = (base / rel).resolve()
    if not target.is_relative_to(base):
        raise ValueError(f"EmittedFile rel_path escapes staging_dir: {ef.rel_path!r}")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(ef.content, encoding="utf-8")
    target.chmod(0o755 if ef.executable else 0o644)


def _is_harness_code_file(ef: EmittedFile) -> bool:
    path = Path(ef.rel_path)
    if path.name in _NON_CODE_NAMES:
        return False
    return path.suffix in _CODE_SUFFIXES


def _fake_def_guard_step(spec: HarnessSpec, emitted: list[EmittedFile]) -> StaticCheckStep:
    issues: list[ValidationIssue] = []
    for ef in emitted:
        if not _is_harness_code_file(ef):
            continue
        report = check_fake_definitions(spec.language, ef.content, spec.target_callable)
        for finding in report.findings:
            severity = getattr(finding, "severity", "error")
            kind = getattr(finding, "kind", "fake_def")
            line = getattr(finding, "line", 0)
            issues.append(
                ValidationIssue(
                    severity="error" if severity == "error" else "warning",
                    code=kind or "fake_def_guard",
                    message=f"{ef.rel_path}: {finding.message}",
                    line=line,
                )
            )
    any_error = any(i.severity == "error" for i in issues)
    status = "failed" if any_error else ("warning" if issues else "passed")
    return StaticCheckStep(name="fake_def_guard", status=status, issues=issues)


def verify_spec_statically(
    backend: LanguageBackend,
    spec: HarnessSpec,
    symbol: Any,
    usage_snippets: list[Any],
    src_dir: Path,
    *,
    staging_parent: Path | None = None,
) -> tuple[list[EmittedFile], StaticAuditReport]:
    """Validate and statically check a spec, returning emitted files and the report."""
    spec_report = backend.validate_spec(spec)
    emitted = backend.emit_files(spec, symbol, usage_snippets)

    with tempfile.TemporaryDirectory(dir=staging_parent) as tmp_name:
        staging_path = Path(tmp_name).resolve()
        for ef in emitted:
            _write_emitted_file(staging_path, ef)
        report = backend.run_static_checks(spec, emitted, staging_path, src_dir)

        merged_steps = list(report.steps)
        existing_issue_keys = {
            (i.code, i.message)
            for s in merged_steps
            for i in s.issues
        }
        existing_step_keys = {
            (s.name, tuple((i.code, i.message) for i in s.issues))
            for s in merged_steps
        }
        for s in spec_report.steps:
            if s.status not in ("failed", "warning"):
                continue
            step_key = (s.name, tuple((i.code, i.message) for i in s.issues))
            if step_key in existing_step_keys:
                continue
            if not s.issues:
                merged_steps.append(s)
                existing_step_keys.add(step_key)
                continue
            novel_issues = [
                i for i in s.issues if (i.code, i.message) not in existing_issue_keys
            ]
            if novel_issues:
                has_err = any(i.severity == "error" for i in novel_issues)
                merged_steps.append(
                    s.model_copy(
                        update={
                            "issues": novel_issues,
                            "status": "failed" if has_err else "warning",
                        }
                    )
                )
                existing_issue_keys.update((i.code, i.message) for i in novel_issues)
                existing_step_keys.add(step_key)

        merged_steps.append(_fake_def_guard_step(spec, emitted))
        report.steps = merged_steps

        error_count = sum(1 for s in report.steps if s.status == "failed")
        warning_count = sum(1 for s in report.steps if s.status == "warning")
        skipped_count = sum(1 for s in report.steps if s.status == "skipped_tool_missing")
        overall_status = (
            "HARNESS_DEFECT"
            if error_count > 0
            else "WARNING_ONLY"
            if warning_count > 0
            else "CLEAN"
        )
        report.error_count = error_count
        report.warning_count = warning_count
        report.skipped_count = skipped_count
        report.overall_status = overall_status

    return emitted, report