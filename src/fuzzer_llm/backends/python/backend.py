"""PythonAtherisBackend — LanguageBackend implementation (static-only)."""

from __future__ import annotations

import ast
import py_compile
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any

from fuzzer_llm.backends.base import EmittedFile, register_backend
from fuzzer_llm.backends.python.emitter import emit_python_files
from fuzzer_llm.backends.python.validator import (
    PYTHON_VALID_FDP_METHODS,
    validate_python_spec,
)
from fuzzer_llm.ir.harness_spec import HarnessSpec, LanguageId
from fuzzer_llm.ir.static_checks import StaticAuditReport, StaticCheckStep, ValidationIssue


class PythonAtherisBackend:
    language: LanguageId = "python"
    supported_engines: tuple[str, ...] = ("atheris",)
    default_engine: str = "atheris"
    kb_subdir: str = "python"
    allowed_api_methods: frozenset[str] = PYTHON_VALID_FDP_METHODS

    def doctor_checks(self) -> list[dict[str, str]]:
        checks: list[dict[str, str]] = [
            {"tool": "python-ast", "status": "ok", "note": "builtin"},
            {"tool": "py_compile", "status": "ok", "note": "builtin"},
        ]
        for tool in ("ruff", "mypy"):
            if shutil.which(tool):
                checks.append({"tool": tool, "status": "ok", "note": shutil.which(tool) or ""})
            else:
                checks.append({"tool": tool, "status": "missing_optional", "note": f"{tool} not installed"})
        return checks

    def validate_spec(self, spec: HarnessSpec) -> StaticAuditReport:
        return validate_python_spec(spec)

    def emit_files(
        self, spec: HarnessSpec, symbol: Any, usage_snippets: list[Any]
    ) -> list[EmittedFile]:
        return emit_python_files(spec, symbol, usage_snippets)

    def run_static_checks(
        self,
        spec: HarnessSpec,
        emitted_files: list[EmittedFile],
        bundle_dir: Path,
        src_dir: Path,
    ) -> StaticAuditReport:
        _ = emitted_files, src_dir
        base_report = validate_python_spec(spec)
        steps: list[StaticCheckStep] = []
        harness_path = bundle_dir / "atheris_harness.py"
        harness_src = harness_path.read_text(encoding="utf-8") if harness_path.is_file() else ""

        # Step 1: full-file ast.parse
        t0 = time.monotonic()
        try:
            ast.parse(harness_src)
            steps.append(
                StaticCheckStep(
                    name="python_ast_parse",
                    status="passed",
                    tool_used="builtin-ast",
                    duration_ms=int((time.monotonic() - t0) * 1000),
                )
            )
        except SyntaxError as exc:
            steps.append(
                StaticCheckStep(
                    name="python_ast_parse",
                    status="failed",
                    tool_used="builtin-ast",
                    issues=[
                        ValidationIssue(
                            code="syntax_error",
                            message=str(exc.msg),
                            line=exc.lineno or 0,
                            column=exc.offset or 0,
                        )
                    ],
                    duration_ms=int((time.monotonic() - t0) * 1000),
                )
            )

        # Step 2: 11 anti-cheat rules
        steps.extend(base_report.steps)

        # Step 3: py_compile (bytecode only; never executes target or harness)
        t0 = time.monotonic()
        try:
            py_compile.compile(str(harness_path), doraise=True)
            steps.append(
                StaticCheckStep(
                    name="python_py_compile",
                    status="passed",
                    tool_used="py_compile",
                    duration_ms=int((time.monotonic() - t0) * 1000),
                )
            )
        except py_compile.PyCompileError as exc:
            steps.append(
                StaticCheckStep(
                    name="python_py_compile",
                    status="failed",
                    tool_used="py_compile",
                    issues=[ValidationIssue(code="py_compile_error", message=str(exc.msg))],
                    duration_ms=int((time.monotonic() - t0) * 1000),
                )
            )

        # Step 4: optional ruff check
        ruff_bin = shutil.which("ruff")
        if ruff_bin:
            t0 = time.monotonic()
            proc = subprocess.run(
                [ruff_bin, "check", "--no-cache", "--select", "E,F,W", str(harness_path)],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            ruff_issues = (
                [ValidationIssue(code="ruff_warning", message=proc.stdout.strip()[:400], severity="warning")]
                if proc.returncode != 0
                else []
            )
            steps.append(
                StaticCheckStep(
                    name="ruff_check",
                    status="warning" if proc.returncode != 0 else "passed",
                    tool_used="ruff",
                    issues=ruff_issues,
                    duration_ms=int((time.monotonic() - t0) * 1000),
                )
            )
        else:
            steps.append(StaticCheckStep(name="ruff_check", status="skipped_tool_missing", tool_used="ruff"))

        # Step 5: optional mypy check (never follows imports)
        mypy_bin = shutil.which("mypy")
        if mypy_bin:
            t0 = time.monotonic()
            proc = subprocess.run(
                [mypy_bin, "--ignore-missing-imports", "--follow-imports=skip", str(harness_path)],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            mypy_issues = (
                [ValidationIssue(code="mypy_warning", message=(proc.stdout + proc.stderr).strip()[:400], severity="warning")]
                if proc.returncode != 0
                else []
            )
            steps.append(
                StaticCheckStep(
                    name="mypy_check",
                    status="warning" if proc.returncode != 0 else "passed",
                    tool_used="mypy",
                    issues=mypy_issues,
                    duration_ms=int((time.monotonic() - t0) * 1000),
                )
            )
        else:
            steps.append(StaticCheckStep(name="mypy_check", status="skipped_tool_missing", tool_used="mypy"))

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


register_backend(PythonAtherisBackend())
