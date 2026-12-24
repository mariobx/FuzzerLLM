"""CFuzzBackend and CppFuzzBackend — safe clang -fsyntax-only only (never links/executes)."""

from __future__ import annotations

import shutil
import subprocess
import time
from pathlib import Path
from typing import Any

from fuzzer_llm.backends.base import EmittedFile, register_backend
from fuzzer_llm.backends.c_cpp.emitter import emit_c_cpp_files
from fuzzer_llm.backends.c_cpp.validator import (
    CPP_VALID_FDP_METHODS,
    validate_c_cpp_code,
    validate_c_cpp_spec,
)
from fuzzer_llm.ir.harness_spec import HarnessSpec, LanguageId
from fuzzer_llm.ir.static_checks import StaticAuditReport, StaticCheckStep, ValidationIssue


class _BaseCCppBackend:
    supported_engines: tuple[str, ...] = ("libfuzzer", "aflpp")
    default_engine: str = "libfuzzer"
    kb_subdir: str = "c_cpp"
    language: LanguageId
    allowed_api_methods: frozenset[str]

    def _compiler_name(self) -> str:
        return "clang++" if self.language == "cpp" else "clang"

    def doctor_checks(self) -> list[dict[str, str]]:
        cc = self._compiler_name()
        path = shutil.which(cc)
        return [
            {"tool": f"tree-sitter-{self.language}", "status": "ok", "note": "builtin"},
            {
                "tool": cc,
                "status": "ok" if path else "missing_optional",
                "note": path or f"{cc} not installed",
            },
        ]

    def validate_spec(self, spec: HarnessSpec) -> StaticAuditReport:
        return validate_c_cpp_spec(spec)

    def emit_files(
        self, spec: HarnessSpec, symbol: Any, usage_snippets: list[Any]
    ) -> list[EmittedFile]:
        return emit_c_cpp_files(spec, symbol, usage_snippets)

    def run_static_checks(
        self,
        spec: HarnessSpec,
        emitted_files: list[EmittedFile],
        bundle_dir: Path,
        src_dir: Path,
    ) -> StaticAuditReport:
        fname = "fuzz_target.cc" if self.language == "cpp" else "fuzz_target.c"
        harness_path = bundle_dir / fname
        code = harness_path.read_text(encoding="utf-8") if harness_path.is_file() else ""
        base_report = validate_c_cpp_code(spec, code)
        steps = list(base_report.steps)
        _ = emitted_files

        cc = self._compiler_name()
        cc_bin = shutil.which(cc)
        if not cc_bin:
            steps.append(
                StaticCheckStep(
                    name="clang_fsyntax_only",
                    status="skipped_tool_missing",
                    tool_used=cc,
                )
            )
        else:
            std_flag = "-std=c++17" if self.language == "cpp" else "-std=c11"
            include_flags: list[str] = []
            src_root = src_dir.resolve()
            hdr_path: Path | None = None
            if spec.target_import_or_header:
                candidate = (src_root / spec.target_import_or_header).resolve()
                if candidate.is_relative_to(src_root):
                    hdr_path = candidate
                if hdr_path is None or not hdr_path.is_file():
                    hdr_name = Path(spec.target_import_or_header).name
                    if hdr_name:
                        matches = [
                            m
                            for m in src_dir.rglob(hdr_name)
                            if ".git" not in m.parts and m.resolve().is_relative_to(src_root)
                        ]
                        if matches:
                            hdr_path = matches[0].resolve()
            if (
                hdr_path is not None
                and hdr_path.is_relative_to(src_root)
                and hdr_path.parent.is_dir()
                and hdr_path.parent != src_root
            ):
                include_flags.extend(["-I", str(hdr_path.parent)])
            include_flags.extend(["-I", str(src_root)])
            cmd = [
                cc_bin,
                "-fsyntax-only",
                std_flag,
                "-Wall",
                "-Wextra",
                "-fno-color-diagnostics",
                *include_flags,
                str(harness_path),
            ]
            t0 = time.monotonic()
            proc = subprocess.run(
                cmd,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            dur = int((time.monotonic() - t0) * 1000)
            stderr = proc.stderr.strip()
            if proc.returncode == 0:
                steps.append(
                    StaticCheckStep(
                        name="clang_fsyntax_only",
                        status="passed",
                        tool_used=cc,
                        duration_ms=dur,
                    )
                )
            elif "file not found" in stderr and "fatal error:" in stderr:
                steps.append(
                    StaticCheckStep(
                        name="clang_fsyntax_only",
                        status="warning",
                        tool_used=cc,
                        duration_ms=dur,
                        issues=[
                            ValidationIssue(
                                code="external_header_missing",
                                message=stderr[:400],
                                severity="warning",
                            )
                        ],
                    )
                )
            else:
                steps.append(
                    StaticCheckStep(
                        name="clang_fsyntax_only",
                        status="failed",
                        tool_used=cc,
                        duration_ms=dur,
                        issues=[ValidationIssue(code="clang_syntax_error", message=stderr[:400])],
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


class CFuzzBackend(_BaseCCppBackend):
    language: LanguageId = "c"
    allowed_api_methods: frozenset[str] = frozenset()


class CppFuzzBackend(_BaseCCppBackend):
    language: LanguageId = "cpp"
    allowed_api_methods: frozenset[str] = CPP_VALID_FDP_METHODS


register_backend(CFuzzBackend())
register_backend(CppFuzzBackend())
