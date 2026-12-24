"""Run static checks against a harness spec without executing any emitted code."""

from __future__ import annotations

import tempfile
from pathlib import Path
from typing import Any

from fuzzer_llm.backends.base import EmittedFile, LanguageBackend
from fuzzer_llm.ir.harness_spec import HarnessSpec
from fuzzer_llm.ir.static_checks import StaticAuditReport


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

    staging_dir = Path(tempfile.mkdtemp(dir=staging_parent))
    try:
        for ef in emitted:
            _write_emitted_file(staging_dir, ef)
        staging_path = staging_dir.resolve()
        report = backend.run_static_checks(spec, emitted, staging_path, src_dir)

        error_count = sum(1 for s in report.steps if s.status == "error")
        warning_count = sum(1 for s in report.steps if s.status == "warning")
        skipped_count = sum(1 for s in report.steps if s.status == "skipped")
        overall_status = (
            "HARNESS_DEFECT"
            if error_count > 0 or any(s.status == "failed" for s in report.steps)
            else "WARNING_ONLY" if warning_count > 0 else "CLEAN"
        )
        report.error_count = error_count
        report.warning_count = warning_count
        report.skipped_count = skipped_count
        report.overall_status = overall_status
    finally:
        staging_dir.cleanup()

    return emitted, report


def _write_emitted_file(staging_dir: Path, ef: EmittedFile) -> None:
    target = staging_dir / ef.path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(ef.content)
    target.chmod(0o755 if ef.executable else 0o644)
