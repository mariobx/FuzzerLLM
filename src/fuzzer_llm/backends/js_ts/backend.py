"""JsFuzzBackend and TsFuzzBackend — pure tree-sitter + safe node --check / tsc --noEmit."""

from __future__ import annotations

import shutil
import subprocess
import time
from pathlib import Path
from typing import Any

from fuzzer_llm.backends.base import EmittedFile, register_backend
from fuzzer_llm.backends.js_ts.emitter import emit_js_ts_files
from fuzzer_llm.backends.js_ts.validator import (
    JS_VALID_FDP_METHODS,
    validate_js_ts_code,
    validate_js_ts_spec,
)
from fuzzer_llm.ir.harness_spec import HarnessSpec, LanguageId
from fuzzer_llm.ir.static_checks import StaticAuditReport, StaticCheckStep, ValidationIssue


class _BaseJsTsBackend:
    supported_engines: tuple[str, ...] = ("jazzer-js",)
    default_engine: str = "jazzer-js"
    kb_subdir: str = "js_ts"
    allowed_api_methods: frozenset[str] = JS_VALID_FDP_METHODS
    language: LanguageId

    def doctor_checks(self) -> list[dict[str, str]]:
        tool = "tsc" if self.language == "ts" else "node"
        found = shutil.which(tool)
        return [
            {"tool": f"tree-sitter-{self.language}", "status": "ok", "note": "builtin"},
            {
                "tool": tool,
                "status": "ok" if found else "missing_optional",
                "note": found or f"{tool} not installed (optional)",
            },
        ]

    def validate_spec(self, spec: HarnessSpec) -> StaticAuditReport:
        return validate_js_ts_spec(spec)

    def emit_files(
        self, spec: HarnessSpec, symbol: Any, usage_snippets: list[Any]
    ) -> list[EmittedFile]:
        return emit_js_ts_files(spec, symbol, usage_snippets)

    def run_static_checks(
        self,
        spec: HarnessSpec,
        emitted_files: list[EmittedFile],
        bundle_dir: Path,
        src_dir: Path,
    ) -> StaticAuditReport:
        _ = src_dir
        ext = ".ts" if self.language == "ts" else ".js"
        hf = next((e for e in emitted_files if e.rel_path.endswith(ext)), None)
        base_report = validate_js_ts_code(spec, hf.content if hf else "")
        steps = list(base_report.steps)

        if self.language == "js":
            node_bin = shutil.which("node")
            if not node_bin or hf is None:
                steps.append(StaticCheckStep(name="node_syntax_check", status="skipped_tool_missing", tool_used="node"))
            else:
                t0 = time.monotonic()
                proc = subprocess.run(
                    [node_bin, "--check", str(bundle_dir / hf.rel_path)],
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
                dur = int((time.monotonic() - t0) * 1000)
                steps.append(
                    StaticCheckStep(
                        name="node_syntax_check",
                        status="failed" if proc.returncode != 0 else "passed",
                        tool_used="node",
                        duration_ms=dur,
                        issues=(
                            [ValidationIssue(code="node_syntax_error", message=proc.stderr.strip()[:400])]
                            if proc.returncode != 0
                            else []
                        ),
                    )
                )
        else:
            tsc_bin = shutil.which("tsc")
            if not tsc_bin or hf is None:
                steps.append(StaticCheckStep(name="tsc_no_emit", status="skipped_tool_missing", tool_used="tsc"))
            else:
                t0 = time.monotonic()
                proc = subprocess.run(
                    [
                        tsc_bin,
                        "--noEmit",
                        "--strict",
                        "--skipLibCheck",
                        "--target",
                        "ES2022",
                        "--module",
                        "CommonJS",
                        str(bundle_dir / hf.rel_path),
                    ],
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )
                dur = int((time.monotonic() - t0) * 1000)
                out = (proc.stdout + proc.stderr).strip()
                is_missing_mod = "Cannot find module" in out
                steps.append(
                    StaticCheckStep(
                        name="tsc_no_emit",
                        status="passed" if proc.returncode == 0 else ("warning" if is_missing_mod else "failed"),
                        tool_used="tsc",
                        duration_ms=dur,
                        issues=(
                            [
                                ValidationIssue(
                                    code="tsc_missing_module" if is_missing_mod else "tsc_error",
                                    message=out[:400],
                                    severity="warning" if is_missing_mod else "error",
                                )
                            ]
                            if proc.returncode != 0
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


class JsFuzzBackend(_BaseJsTsBackend):
    language: LanguageId = "js"


class TsFuzzBackend(_BaseJsTsBackend):
    language: LanguageId = "ts"


register_backend(JsFuzzBackend())
register_backend(TsFuzzBackend())
