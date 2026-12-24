from __future__ import annotations

import json
import sys
from dataclasses import asdict
from pathlib import Path
from typing import Annotated

import typer

from fuzzer_llm.verification.runtime_feedback import summarize_smoke_batch
from fuzzer_llm.verification.sandbox import (
    SandboxPolicy,
    detect_sandboxes,
    format_install_guide,
)
from fuzzer_llm.verification.smoke_runner import (
    SmokeResult,
    run_smoke_verification,
)

VERIFY_HELP = (
    "Run tiered sandbox smoke verification on a fuzz target bundle or run directory."
)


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
        if (candidate / "atheris_harness.py").is_file() or (
            candidate / "fuzz.dict"
        ).is_file() or (candidate / "harness.py").is_file():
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
) -> int:
    bundle_dirs = _find_bundle_dirs(run_dir)
    if not bundle_dirs:
        print(f"Error: no fuzz target bundles found under {run_dir}", file=sys.stderr)
        return 2

    if limit > 0:
        bundle_dirs = bundle_dirs[:limit]

    results: list[SmokeResult] = []
    for bundle_dir in bundle_dirs:
        if not execute:
            print(f"[skip] {bundle_dir} (pass --dangerously-execute-created-code to run)")
            continue
        result = run_smoke_verification(
            bundle_dir,
            language="python",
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
    for result in results:
        bundle_dir = Path(result.bundle_dir)
        _write_json(bundle_dir / "reports" / "smoke_verify.json", asdict(result))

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
            )
        )
    return None
