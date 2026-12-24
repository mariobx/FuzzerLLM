"""Run static checks against a harness spec without executing any emitted code."""

from __future__ import annotations

import tempfile
from pathlib import Path
from typing import Any

from fuzzer_llm.backends.base import EmittedFile, LanguageBackend
from fuzzer_llm.ir.harness_spec import HarnessSpec
from fuzzer_llm.ir.static_checks import StaticAuditReport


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
    backend.validate_spec(spec)
    emitted = backend.emit_files(spec, symbol, usage_snippets)

    with tempfile.TemporaryDirectory(dir=staging_parent) as tmp_name:
        staging_path = Path(tmp_name).resolve()
        for ef in emitted:
            _write_emitted_file(staging_path, ef)
        report = backend.run_static_checks(spec, emitted, staging_path, src_dir)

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
