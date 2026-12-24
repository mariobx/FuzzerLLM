"""KotlinFuzzBackend — pure-python parser + optional kotlinc syntax check (zero jazzer exec)."""

from __future__ import annotations

import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any

from fuzzer_llm.backends.base import EmittedFile, register_backend
from fuzzer_llm.backends.kotlin.emitter import emit_kotlin_files
from fuzzer_llm.backends.kotlin.validator import (
    KOTLIN_ALLOWED_FDP_METHODS,
    validate_kotlin_code,
    validate_kotlin_spec,
)
from fuzzer_llm.ir.harness_spec import HarnessSpec, LanguageId
from fuzzer_llm.ir.static_checks import StaticAuditReport, StaticCheckStep, ValidationIssue


class KotlinFuzzBackend:
    language: LanguageId = "kotlin"
    supported_engines: tuple[str, ...] = ("jazzer-jvm",)
    default_engine: str = "jazzer-jvm"
    kb_subdir: str = "kotlin"
    allowed_api_methods: frozenset[str] = KOTLIN_ALLOWED_FDP_METHODS

    def doctor_checks(self) -> list[dict[str, str]]:
        kotlinc = shutil.which("kotlinc")
        return [
            {"tool": "kotlin-pure-python-parser", "status": "ok", "note": "builtin"},
            {
                "tool": "kotlinc",
                "status": "ok" if kotlinc else "missing_optional",
                "note": kotlinc or "kotlinc not installed (optional)",
            },
        ]

    def validate_spec(self, spec: HarnessSpec) -> StaticAuditReport:
        return validate_kotlin_spec(spec)

    def emit_files(
        self, spec: HarnessSpec, symbol: Any, usage_snippets: list[Any]
    ) -> list[EmittedFile]:
        return emit_kotlin_files(spec, symbol, usage_snippets)

    def run_static_checks(
        self,
        spec: HarnessSpec,
        emitted_files: list[EmittedFile],
        bundle_dir: Path,
        src_dir: Path,
    ) -> StaticAuditReport:
        _ = src_dir
        kt_file = next((e for e in emitted_files if e.rel_path.endswith(".kt")), None)
        base_report = validate_kotlin_code(
            spec, kt_file.content if kt_file else ""
        )
        steps = list(base_report.steps)

        kotlinc_bin = shutil.which("kotlinc")
        if not kotlinc_bin or kt_file is None:
            steps.append(
                StaticCheckStep(
                    name="kotlinc_syntax_only",
                    status="skipped_tool_missing",
                    tool_used="kotlinc",
                )
            )
        else:
            t0 = time.monotonic()
            with tempfile.TemporaryDirectory() as out_dir:
                proc = subprocess.run(
                    [kotlinc_bin, "-Xno-stdlib", "-d", out_dir, str(bundle_dir / kt_file.rel_path)],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.PIPE,
                    text=True,
                    timeout=10,
                    check=False,
                )
            dur = int((time.monotonic() - t0) * 1000)
            failed = proc.returncode != 0
            steps.append(
                StaticCheckStep(
                    name="kotlinc_syntax_only",
                    status="failed" if failed else "passed",
                    tool_used="kotlinc",
                    duration_ms=dur,
                    note=proc.stderr.strip()[:400] if (not failed and proc.stderr.strip()) else "",
                    issues=(
                        [ValidationIssue(code="kotlinc_error", message=proc.stderr.strip()[:400])]
                        if failed
                        else []
                    ),
                )
            )

        err_cnt = sum(1 for s in steps if s.status == "failed")
        warn_cnt = sum(1 for s in steps if s.status == "warning")
        skip_cnt = sum(1 for s in steps if s.status == "skipped_tool_missing")
        overall = "HARNESS_DEFECT" if err_cnt else ("WARNING_ONLY" if warn_cnt else "CLEAN")
        return StaticAuditReport(
            language=spec.language,
            engine=spec.engine,
            overall_status=overall,
            steps=steps,
            api_calls=base_report.api_calls,
            calls_target=base_report.calls_target,
            has_assertions=base_report.has_assertions,
            error_count=err_cnt,
            warning_count=warn_cnt,
            skipped_count=skip_cnt,
        )


register_backend(KotlinFuzzBackend())
