from __future__ import annotations

import ast
import json
import re
import sys
from dataclasses import asdict
from pathlib import Path
from typing import Annotated

import typer

from fuzzer_llm.system_config import SYSTEM_CONFIG
from fuzzer_llm.verification.crash_validator import (
    CrashValidation,
    deduplicate_validations,
    minimize_crash_in_bwrap,
    validate_crash_result,
)
from fuzzer_llm.verification.runtime_feedback import (
    RuntimeDiagnosis,
    format_runtime_feedback_for_repair,
    summarize_smoke_batch,
)
from fuzzer_llm.verification.sandbox import (
    SandboxPolicy,
    detect_sandboxes,
    format_install_guide,
)
from fuzzer_llm.verification.smoke_repair import run_smoke_repair_loop
from fuzzer_llm.verification.smoke_runner import (
    SmokeResult,
    run_smoke_verification,
)

_CODE_FENCE_RE = re.compile(r"```(?:python|py)?\s*\n(.*?)```", re.DOTALL | re.IGNORECASE)


def _extract_python_code(text: str) -> str | None:
    blocks = _CODE_FENCE_RE.findall(text)
    candidate = max(blocks, key=len).strip() if blocks else text.strip()
    if not candidate:
        return None
    try:
        ast.parse(candidate)
    except SyntaxError:
        return None
    return candidate + "\n"


def _make_llm_repair_fn(*, model: str, api_base: str | None) -> object:
    cfg = SYSTEM_CONFIG.resolve_stage_llm_config(
        "repair",
        model=model,
        api_base=api_base,
        max_tokens=4096,
        temperature=0.1,
    )
    lm = SYSTEM_CONFIG.build_dspy_lm(cfg)

    def _repair_fn(
        bundle_dir: Path,
        result: SmokeResult,
        diagnosis: RuntimeDiagnosis,
        coverage_block: str,
    ) -> bool:
        harness_path = bundle_dir / "atheris_harness.py"
        if not harness_path.is_file():
            return False
        current_src = harness_path.read_text(encoding="utf-8", errors="replace")
        feedback = format_runtime_feedback_for_repair(result, diagnosis)
        prompt = (
            "Fix the following Python/Atheris fuzz harness using the sandbox runtime feedback.\n"
            "Rules:\n"
            "- Keep ALL target-package imports INSIDE `with atheris.instrument_imports():`.\n"
            "- Import every symbol you reference (avoid NameError).\n"
            "- Relax over-strict lossless whitespace assertions if reported as oracle_too_strict.\n"
            "- Return ONLY the complete fixed Python file in a single ```python``` block.\n\n"
            f"{feedback}\n\n"
            f"{coverage_block}\n\n"
            f"Current harness:\n```python\n{current_src}\n```\n"
        )
        try:
            raw = lm(prompt)
        except Exception as exc:  # noqa: BLE001
            print(f"       [repair error] {exc}", file=sys.stderr)
            return False
        text = raw[0] if isinstance(raw, list) and raw else str(raw)
        fixed = _extract_python_code(text)
        if not fixed or fixed == current_src:
            return False
        harness_path.write_text(fixed, encoding="utf-8")
        return True

    return _repair_fn

VERIFY_HELP = (
    "Run tiered sandbox smoke verification on a fuzz target bundle or run directory."
)


def _detect_bundle_language(bundle_dir: Path) -> str:
    if (bundle_dir / "atheris_harness.py").is_file() or (bundle_dir / "harness.py").is_file():
        return "python"
    if (bundle_dir / "fuzz_target.cc").is_file() or (bundle_dir / "fuzz_target.cpp").is_file():
        return "cpp"
    if (bundle_dir / "fuzz_target.c").is_file():
        return "c"
    if (
        (bundle_dir / "fuzz_target.js").is_file()
        or (bundle_dir / "harness" / "fuzz_target.js").is_file()
        or any(bundle_dir.glob("fuzz_*.js"))
        or any(bundle_dir.glob("harness/fuzz_*.js"))
    ):
        return "js"
    if (
        (bundle_dir / "fuzz_target.rs").is_file()
        or any(bundle_dir.glob("fuzz_*.rs"))
        or any(bundle_dir.glob("fuzz/fuzz_targets/*.rs"))
        or any(bundle_dir.rglob("fuzz_target.rs"))
    ):
        return "rust"
    if (
        (bundle_dir / "fuzz_target.ts").is_file()
        or (bundle_dir / "harness" / "fuzz_target.ts").is_file()
        or any(bundle_dir.glob("fuzz_*.ts"))
        or any(bundle_dir.glob("harness/fuzz_*.ts"))
    ):
        return "ts"
    if (
        (bundle_dir / "fuzz_target_test.go").is_file()
        or any(bundle_dir.glob("*_test.go"))
        or any(bundle_dir.glob("harness/*_test.go"))
    ):
        return "go"
    if (
        (bundle_dir / "fuzz_target.kt").is_file()
        or (bundle_dir / "harness" / "fuzz_target.kt").is_file()
        or any(bundle_dir.glob("*.kt"))
        or any(bundle_dir.glob("harness/*.kt"))
    ):
        return "kotlin"
    if (
        (bundle_dir / "fuzz_target.swift").is_file()
        or (bundle_dir / "harness" / "fuzz_target.swift").is_file()
        or any(bundle_dir.glob("*.swift"))
        or any(bundle_dir.glob("harness/*.swift"))
    ):
        return "swift"
    return "python"


def _find_bundle_dirs(run_dir: Path) -> list[Path]:
    if not run_dir.exists():
        return []
    if run_dir.is_file():
        return [run_dir]
    if not run_dir.is_dir():
        return []
    bundles: list[Path] = []
    for candidate in sorted(run_dir.iterdir()):
        if not candidate.is_dir():
            continue
        if (
            (candidate / "atheris_harness.py").is_file()
            or (candidate / "fuzz_target.c").is_file()
            or (candidate / "fuzz_target.cc").is_file()
            or (candidate / "fuzz_target.cpp").is_file()
            or (candidate / "fuzz_target.js").is_file()
            or (candidate / "harness" / "fuzz_target.js").is_file()
            or any(candidate.glob("fuzz_*.js"))
            or any(candidate.glob("harness/fuzz_*.js"))
            or (candidate / "fuzz_target.rs").is_file()
            or any(candidate.glob("fuzz_*.rs"))
            or any(candidate.glob("fuzz/fuzz_targets/*.rs"))
            or (candidate / "fuzz.dict").is_file()
            or (candidate / "harness.py").is_file()
            or any(candidate.glob("*.ts"))
            or any(candidate.glob("harness/*.ts"))
            or any(candidate.glob("*_test.go"))
            or any(candidate.glob("harness/*_test.go"))
            or any(candidate.glob("*.kt"))
            or any(candidate.glob("harness/*.kt"))
            or any(candidate.glob("*.swift"))
            or any(candidate.glob("harness/*.swift"))
        ):
            bundles.append(candidate)
    if bundles:
        return bundles
    return [run_dir]


def _write_json(path: Path, payload: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, sort_keys=True)


def _print_summary_table(results: list[SmokeResult]) -> None:
    print("\nSmoke verification summary")
    print("-" * 60)
    for result in results:
        status = result.status
        tier = result.sandbox_tier
        bundle = Path(result.bundle_dir).name
        print(f"[{status}] {tier:<22} {bundle}")
    passed_with_cov = sum(1 for r in results if r.status == "passed_with_cov")
    passed_blind = sum(1 for r in results if r.status == "passed_blind")
    print("-" * 60)
    print(f"passed_with_cov: {passed_with_cov}")
    print(f"passed_blind:    {passed_blind}")
    print(f"total:           {len(results)}")


def _print_sandbox_list() -> None:
    print("Detected sandboxes")
    print("=" * 40)
    for info in detect_sandboxes():
        status = "available" if info.available else "unavailable"
        binary = info.binary or "-"
        print(f"[{status}] {info.tier:<22} {binary}")
        print(f"       {info.isolation_summary}")
        for hint_key, hint_value in info.install_hints.items():
            print(f"       {hint_key}: {hint_value}")
    print("=" * 40)
    print(format_install_guide())


def _run_verify(
    run_dir: Path,
    *,
    execute: bool,
    sandbox_mode: str,
    allow_unsandboxed: bool,
    src_dir: Path | None,
    seconds: int,
    max_len: int,
    max_mem_mb: int,
    limit: int,
    python_bin: str | None,
    use_dict: bool,
    repair: bool = False,
    repair_model: str | None = None,
    api_base: str | None = None,
    max_repairs: int = 2,
    minimize_crashes: bool = False,
) -> int:
    bundle_dirs = _find_bundle_dirs(run_dir)
    if not bundle_dirs:
        print(f"Error: no fuzz target bundles found under {run_dir}", file=sys.stderr)
        return 2

    if limit > 0:
        bundle_dirs = bundle_dirs[:limit]

    repair_cb = None
    if repair:
        chosen_model = repair_model or SYSTEM_CONFIG.fuzzer_llm_model or SYSTEM_CONFIG.atheris_llm_model
        if not chosen_model:
            print("Error: --repair-model or FUZZER_LLM_MODEL is required with --repair.", file=sys.stderr)
            return 2
        repair_cb = _make_llm_repair_fn(model=chosen_model, api_base=api_base)

    def _verify_one(bdir: Path) -> SmokeResult:
        return run_smoke_verification(
            bdir,
            language=_detect_bundle_language(bdir),
            src_dir=src_dir,
            python_bin=python_bin,
            seconds=seconds,
            max_len=max_len,
            sandbox_mode=sandbox_mode,
            policy=SandboxPolicy(
                timeout_seconds=float(seconds),
                max_memory_mb=max_mem_mb,
                allow_unsandboxed=allow_unsandboxed,
            ),
            use_dict=use_dict,
        )

    results: list[SmokeResult] = []
    for bundle_dir in bundle_dirs:
        if not execute:
            print(f"[skip] {bundle_dir} (pass --dangerously-execute-created-code to run)")
            continue
        if repair_cb is not None:
            loop_res = run_smoke_repair_loop(
                bundle_dir,
                repair_fn=repair_cb,  # type: ignore[arg-type]
                verify_fn=_verify_one,
                max_repairs=max_repairs,
            )
            result = loop_res.final_result
            if loop_res.attempts:
                print(
                    f"       [repair] attempts={loop_res.attempts} improved={loop_res.improved} "
                    f"({loop_res.initial_result.status} -> {result.status})"
                )
        else:
            result = _verify_one(bundle_dir)
        results.append(result)
        status = result.status
        tier = result.sandbox_tier
        bundle = Path(result.bundle_dir).name
        print(f"[{status}] {tier:<22} {bundle}")
        if result.error_summary:
            print(f"       {result.error_summary}")
        if result.diagnostics:
            for diagnostic in result.diagnostics:
                print(f"       {diagnostic}")

    if not results:
        return 0

    passed_with_cov = sum(1 for r in results if r.status == "passed_with_cov")
    passed_blind = sum(1 for r in results if r.status == "passed_blind")
    print("\nSmoke verification summary")
    print("-" * 60)
    print(f"passed_with_cov: {passed_with_cov}")
    print(f"passed_blind:    {passed_blind}")
    print(f"total:           {len(results)}")

    if len(results) > 1:
        summary_payload = summarize_smoke_batch(results)
        summary_payload["results"] = [asdict(r) for r in results]
        _write_json(run_dir / "smoke_summary.json", summary_payload)
    validations: list[CrashValidation] = []
    for result in results:
        bundle_dir = Path(result.bundle_dir)
        _write_json(bundle_dir / "reports" / "smoke_verify.json", asdict(result))
        if minimize_crashes and result.status == "crash_candidate":
            val = validate_crash_result(result)
            min_bytes: bytes | None = None
            min_path: Path | None = None
            crash_path = Path(result.crash_artifact) if result.crash_artifact else None
            if (
                src_dir is not None
                and crash_path is not None
                and crash_path.is_file()
            ):
                min_bytes, min_path = minimize_crash_in_bwrap(
                    bundle_dir,
                    crash_path.read_bytes(),
                    language=result.language,
                    src_dir=src_dir,
                    python_bin=python_bin,
                    max_total_time=max(5, seconds),
                    policy=SandboxPolicy(
                        timeout_seconds=float(max(10, seconds + 5)),
                        max_memory_mb=max_mem_mb,
                    ),
                )
            if min_bytes is not None and min_path is not None:
                val = CrashValidation(
                    bundle_dir=val.bundle_dir,
                    signature_hash=val.signature_hash,
                    error_kind=val.error_kind,
                    top_frame_location=val.top_frame_location,
                    origin=val.origin,
                    confidence=val.confidence,
                    is_likely_false_positive=val.is_likely_false_positive,
                    reasons=val.reasons,
                    minimized_artifact=str(min_path),
                    minimized_size_bytes=len(min_bytes),
                )
            validations.append(val)
            _write_json(bundle_dir / "reports" / "crash_validation.json", asdict(val))
            print(
                f"       [crash-val] conf={val.confidence} fp={val.is_likely_false_positive} "
                f"origin={val.origin} sig={val.signature_hash}"
                + (f" min={val.minimized_size_bytes}B" if val.minimized_size_bytes else "")
            )
    if minimize_crashes and validations:
        deduped = deduplicate_validations(validations)
        _write_json(
            run_dir / "crash_validation.json",
            {
                "raw_count": len(validations),
                "unique_count": len(deduped),
                "validations": [asdict(v) for v in deduped],
            },
        )

    return 0


def register_verify_cmd(app: typer.Typer) -> None:
    @app.command("verify")
    def verify(
        run_dir: Annotated[
            Path | None,
            typer.Argument(help="Run directory or single target bundle directory."),
        ] = None,
        dangerously_execute_created_code: Annotated[
            bool,
            typer.Option(
                "--dangerously-execute-created-code/--no-execute",
                help="Execute generated code inside the sandbox.",
            ),
        ] = False,
        sandbox: Annotated[
            str,
            typer.Option(
                "--sandbox",
                help="Sandbox backend: auto, incus, docker, podman, bwrap, or unsandboxed.",
            ),
        ] = "auto",
        allow_unsandboxed: Annotated[
            bool,
            typer.Option(
                "--allow-unsandboxed",
                help="Allow POSIX rlimit sandbox when no namespace sandbox is available.",
            ),
        ] = False,
        src_dir: Annotated[
            Path | None,
            typer.Option(
                "--src-dir",
                help="Mount read-only as /src inside the sandbox.",
            ),
        ] = None,
        seconds: Annotated[
            int,
            typer.Option(
                "--seconds",
                min=1,
                max=300,
                help="Smoke test duration per target (1-300s).",
            ),
        ] = 5,
        max_len: Annotated[
            int,
            typer.Option("--max-len", help="Maximum input length."),
        ] = 4096,
        max_mem_mb: Annotated[
            int,
            typer.Option("--max-mem-mb", help="Memory limit in MB."),
        ] = 512,
        limit: Annotated[
            int,
            typer.Option("--limit", help="Max bundles to verify (0 = all)."),
        ] = 0,
        python_bin: Annotated[
            str | None,
            typer.Option("--python-bin", help="Python interpreter binary path."),
        ] = None,
        no_dict: Annotated[
            bool,
            typer.Option("--no-dict", help="Disable dictionary usage."),
        ] = False,
        show_sandboxes: Annotated[
            bool,
            typer.Option("--show-sandboxes", help="List detected sandboxes and exit."),
        ] = False,
        repair: Annotated[
            bool,
            typer.Option("--repair", help="Auto-repair harness defects via LLM and re-verify in sandbox."),
        ] = False,
        repair_model: Annotated[
            str | None,
            typer.Option("--repair-model", help="Model ID for --repair (defaults to configured model)."),
        ] = None,
        api_base: Annotated[
            str | None,
            typer.Option("--api-base", help="OpenAI-compatible endpoint base URL for --repair."),
        ] = None,
        max_repairs: Annotated[
            int,
            typer.Option("--max-repairs", min=1, max=5, help="Max runtime repair attempts per bundle."),
        ] = 2,
        minimize_crashes: Annotated[
            bool,
            typer.Option(
                "--minimize-crashes",
                help="Validate, deduplicate, and minimize crash artifacts in bwrap.",
            ),
        ] = False,
    ) -> None:
        if show_sandboxes:
            _print_sandbox_list()
            return

        if run_dir is None:
            print("Error: run_dir is required unless --show-sandboxes is passed.", file=sys.stderr)
            raise typer.Exit(code=2)

        if not dangerously_execute_created_code:
            print(
                "Safety: generated code execution is disabled by default. "
                "Pass --dangerously-execute-created-code to run smoke verification.",
                file=sys.stderr,
            )
            print(
                "Example: fuzzerllm verify <run_dir> --dangerously-execute-created-code",
                file=sys.stderr,
            )
            raise typer.Exit(code=2)

        if sandbox == "unsandboxed" and not allow_unsandboxed:
            print(
                "Error: --allow-unsandboxed is required with --sandbox unsandboxed.",
                file=sys.stderr,
            )
            raise typer.Exit(code=2)

        raise typer.Exit(
            code=_run_verify(
                run_dir,
                execute=True,
                sandbox_mode=sandbox,
                allow_unsandboxed=allow_unsandboxed,
                src_dir=src_dir,
                seconds=seconds,
                max_len=max_len,
                max_mem_mb=max_mem_mb,
                limit=limit,
                python_bin=python_bin,
                use_dict=not no_dict,
                repair=repair,
                repair_model=repair_model,
                api_base=api_base,
                max_repairs=max_repairs,
                minimize_crashes=minimize_crashes,
            )
        )
    return None
