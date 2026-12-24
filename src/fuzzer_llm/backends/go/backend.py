"""GoFuzzBackend — pure tree-sitter-go + optional gofmt -e (zero go test exec)."""

from __future__ import annotations

import shutil
import subprocess
import time
from pathlib import Path
from typing import Any

from fuzzer_llm.backends.base import EmittedFile, register_backend
from fuzzer_llm.backends.go.emitter import emit_go_files
from fuzzer_llm.backends.go.validator import GO_ALLOWED_FUZZ_TYPES, validate_go_code, validate_go_spec
from fuzzer_llm.ir.harness_spec import HarnessSpec, LanguageId
from fuzzer_llm.ir.static_checks import StaticAuditReport, StaticCheckStep, ValidationIssue


class GoFuzzBackend:
    language: LanguageId = "go"
    supported_engines: tuple[str, ...] = ("testing-f",)
    default_engine: str = "testing-f"
    kb_subdir: str = "go"
    allowed_api_methods: frozenset[str] = GO_ALLOWED_FUZZ_TYPES

    def doctor_checks(self) -> list[dict[str, str]]:
        gofmt = shutil.which("gofmt")
        return [
            {"tool": "tree-sitter-go", "status": "ok", "note": "builtin"},
            {
                "tool": "gofmt",
                "status": "ok" if gofmt else "missing_optional",
                "note": gofmt or "gofmt not installed (optional)",
            },
        ]

    def validate_spec(self, spec: HarnessSpec) -> StaticAuditReport:
        return validate_go_spec(spec)

    def emit_files(
        self, spec: HarnessSpec, symbol: Any, usage_snippets: list[Any]
    ) -> list[EmittedFile]:
        return emit_go_files(spec, symbol, usage_snippets)

    def run_static_checks(
        self,
        spec: HarnessSpec,
        emitted_files: list[EmittedFile],
        bundle_dir: Path,
        src_dir: Path,
    ) -> StaticAuditReport:
        _ = src_dir
        go_file = next((e for e in emitted_files if e.rel_path.endswith(".go")), None)
        base_report = validate_go_code(spec, go_file.content if go_file else "")
        steps = list(base_report.steps)

        gofmt_bin = shutil.which("gofmt")
        if not gofmt_bin or go_file is None:
            steps.append(
                StaticCheckStep(
                    name="gofmt_syntax_only",
                    status="skipped_tool_missing",
                    tool_used="gofmt",
                )
            )
        else:
            t0 = time.monotonic()
            proc = subprocess.run(
                [gofmt_bin, "-e", str(bundle_dir / go_file.rel_path)],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                text=True,
                timeout=10,
                check=False,
            )
            dur = int((time.monotonic() - t0) * 1000)
            failed = proc.returncode != 0 or bool(proc.stderr.strip())
            steps.append(
                StaticCheckStep(
                    name="gofmt_syntax_only",
                    status="failed" if failed else "passed",
                    tool_used="gofmt",
                    duration_ms=dur,
                    issues=(
                        [ValidationIssue(code="gofmt_error", message=proc.stderr.strip()[:400])]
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


register_backend(GoFuzzBackend())
