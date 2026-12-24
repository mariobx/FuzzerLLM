"""RustFuzzBackend — pure tree-sitter + tomllib static validation (zero cargo/rustc exec)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from fuzzer_llm.backends.base import EmittedFile, register_backend
from fuzzer_llm.backends.rust.emitter import emit_rust_files
from fuzzer_llm.backends.rust.validator import (
    RUST_ALLOWED_API,
    validate_rust_code,
    validate_rust_spec,
)
from fuzzer_llm.ir.harness_spec import HarnessSpec, LanguageId
from fuzzer_llm.ir.static_checks import StaticAuditReport, StaticCheckStep


class RustFuzzBackend:
    language: LanguageId = "rust"
    supported_engines: tuple[str, ...] = ("cargo-fuzz", "libafl")
    default_engine: str = "cargo-fuzz"
    kb_subdir: str = "rust"
    allowed_api_methods: frozenset[str] = RUST_ALLOWED_API

    def doctor_checks(self) -> list[dict[str, str]]:
        return [
            {"tool": "tree-sitter-rust", "status": "ok", "note": "builtin"},
            {"tool": "tomllib", "status": "ok", "note": "stdlib"},
            {
                "tool": "cargo/rustc",
                "status": "missing_optional",
                "note": "intentionally skipped to prevent build.rs/proc-macro execution",
            },
        ]

    def validate_spec(self, spec: HarnessSpec) -> StaticAuditReport:
        return validate_rust_spec(spec)

    def emit_files(
        self, spec: HarnessSpec, symbol: Any, usage_snippets: list[Any]
    ) -> list[EmittedFile]:
        return emit_rust_files(spec, symbol, usage_snippets)

    def run_static_checks(
        self,
        spec: HarnessSpec,
        emitted_files: list[EmittedFile],
        bundle_dir: Path,
        src_dir: Path,
    ) -> StaticAuditReport:
        _ = bundle_dir, src_dir
        rs_file = next((e for e in emitted_files if e.rel_path.endswith(".rs")), None)
        cargo_file = next((e for e in emitted_files if e.rel_path.endswith("Cargo.toml")), None)
        report = validate_rust_code(
            spec,
            rs_file.content if rs_file else "",
            cargo_toml=cargo_file.content if cargo_file else None,
        )
        steps = list(report.steps)
        steps.append(
            StaticCheckStep(
                name="rust_build_rs_safety_note",
                status="skipped_tool_missing",
                tool_used="policy",
                note=(
                    "cargo/rustc intentionally skipped to prevent build.rs and "
                    "proc-macro execution; run build.sh in an isolated sandbox."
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
            api_calls=report.api_calls,
            calls_target=report.calls_target,
            has_assertions=report.has_assertions,
            error_count=err_cnt,
            warning_count=warn_cnt,
            skipped_count=skip_cnt,
        )


register_backend(RustFuzzBackend())
