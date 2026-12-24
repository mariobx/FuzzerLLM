"""SwiftFuzzBackend — pure-python + optional swiftc -frontend -parse (zero swift exec)."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path
from typing import Any

from fuzzer_llm.backends.base import EmittedFile, register_backend
from fuzzer_llm.backends.swift.emitter import emit_swift_files
from fuzzer_llm.backends.swift.validator import (
    SWIFT_ALLOWED_API_METHODS,
    validate_swift_code,
    validate_swift_spec,
)
from fuzzer_llm.ir.harness_spec import HarnessSpec, LanguageId
from fuzzer_llm.ir.static_checks import StaticAuditReport, StaticCheckStep, ValidationIssue


class SwiftFuzzBackend:
    language: LanguageId = "swift"
    supported_engines: tuple[str, ...] = ("libfuzzer",)
    default_engine: str = "libfuzzer"
    kb_subdir: str = "swift"
    allowed_api_methods: frozenset[str] = SWIFT_ALLOWED_API_METHODS

    def doctor_checks(self) -> list[dict[str, str]]:
        swiftc = shutil.which("swiftc")
        return [
            {"tool": "pure-python-swift-parser", "status": "ok", "note": "builtin"},
            {
                "tool": "swiftc",
                "status": "ok" if swiftc else "missing_optional",
                "note": swiftc or "swiftc not installed (optional)",
            },
        ]

    def validate_spec(self, spec: HarnessSpec) -> StaticAuditReport:
        return validate_swift_spec(spec)

    def emit_files(
        self, spec: HarnessSpec, symbol: Any, usage_snippets: list[Any]
    ) -> list[EmittedFile]:
        return emit_swift_files(spec, symbol, usage_snippets)

    def run_static_checks(
        self,
        spec: HarnessSpec,
        emitted_files: list[EmittedFile],
        bundle_dir: Path,
        src_dir: Path,
    ) -> StaticAuditReport:
        _ = src_dir
        swift_file = next((e for e in emitted_files if e.rel_path.endswith(".swift")), None)
        report = validate_swift_code(spec, swift_file.content if swift_file else "")
        steps = list(report.steps)

        swiftc_bin = shutil.which("swiftc")
        if swiftc_bin is not None and swift_file is not None:
            proc = subprocess.run(
                [swiftc_bin, "-frontend", "-parse", str(bundle_dir / swift_file.rel_path)],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                text=True,
                timeout=10,
                check=False,
            )
            failed = proc.returncode != 0
            steps.append(
                StaticCheckStep(
                    name="swiftc_syntax_only",
                    status="failed" if failed else "passed",
                    tool_used="swiftc",
                    note=proc.stderr.strip()[:400] if (not failed and proc.stderr.strip()) else "",
                    issues=(
                        [ValidationIssue(code="swiftc_error", message=proc.stderr.strip()[:400])]
                        if failed
                        else []
                    ),
                )
            )
        else:
            steps.append(
                StaticCheckStep(
                    name="swiftc_syntax_only",
                    status="skipped_tool_missing",
                    tool_used="swiftc",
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
            api_calls=report.api_calls,
            calls_target=report.calls_target,
            has_assertions=report.has_assertions,
            error_count=err_cnt,
            warning_count=warn_cnt,
            skipped_count=skip_cnt,
        )


register_backend(SwiftFuzzBackend())
