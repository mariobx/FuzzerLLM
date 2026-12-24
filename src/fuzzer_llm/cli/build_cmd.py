"""Typer command for building a target repository inside a bubblewrap sandbox."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Annotated

import typer

from fuzzer_llm.ingestion.compile_commands import load_compile_commands
from fuzzer_llm.verification.cmake_agent_repair import suggest_build_repair_args
from fuzzer_llm.verification.sandbox_builder import build_project_in_bwrap


def build_command(
    src_dir: Annotated[Path, typer.Argument(help="Target repository directory.")],
    dangerously_execute_created_code: Annotated[
        bool, typer.Option("--dangerously-execute-created-code/--no-execute")
    ] = False,
    out_dir: Annotated[Path | None, typer.Option("--out-dir")] = None,
    build_system: Annotated[str, typer.Option("--build-system")] = "auto",
    timeout: Annotated[int, typer.Option("--timeout", min=10, max=600)] = 120,
    auto_repair: Annotated[
        bool, typer.Option("--auto-repair/--no-auto-repair")
    ] = True,
) -> None:
    """Build a target repository in a sandbox and report artifacts."""
    if not dangerously_execute_created_code:
        print(
            "error: build requires executing untrusted build scripts; "
            "re-run with --dangerously-execute-created-code to acknowledge "
            "this risk.",
            file=sys.stderr,
        )
        raise typer.Exit(code=2)

    if not src_dir.is_dir():
        print(f"error: source directory does not exist: {src_dir}", file=sys.stderr)
        raise typer.Exit(code=2)

    out = out_dir or (Path.cwd() / ".fuzzerllm_build" / src_dir.name)

    res = build_project_in_bwrap(
        src_dir, out, build_system=build_system, timeout_seconds=timeout
    )

    if not res.ok and auto_repair:
        hint = suggest_build_repair_args(res.build_system, res.stderr_tail)
        if hint.suggested_args:
            print(f"[build-repair] retrying with {hint.suggested_args}")
            res = build_project_in_bwrap(
                src_dir,
                out,
                build_system=build_system,
                timeout_seconds=timeout,
                extra_args=hint.suggested_args,
            )

    print(f"ok: {res.ok}")
    print(f"build_system: {res.build_system}")
    print(f"static_libs: {res.static_libs}")
    if res.compile_commands_path:
        print(f"compile_commands_path: {res.compile_commands_path}")
        summary = load_compile_commands(Path(res.compile_commands_path))
        print(f"compile_commands: {summary.entry_count} entries")

    raise typer.Exit(code=0 if res.ok else 1)
