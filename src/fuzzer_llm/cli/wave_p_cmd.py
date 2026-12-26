"""Wave P M610: Offline Typer CLI subcommands for Wave P.

Pure Typer + stdlib, 100% offline, zero execution of untrusted code.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Annotated

import typer

from fuzzer_llm.remediation.compile_repair_planner import (
    analyze_compiler_output,
)
from fuzzer_llm.target_ingestion.attack_surface_map import (
    emit_arena_manifest_stubs,
    scan_attack_surface,
)


def register_wave_p_cmds(app: typer.Typer) -> None:
    """Register two offline commands on *app*."""

    @app.command("attack-surface")
    def attack_surface_cmd(
        root_dir: Annotated[
            Path,
            typer.Argument(help="Repository directory to scan for fuzz attack surfaces"),
        ],
        top_k: Annotated[
            int, typer.Option("--top-k", help="Max manifest target stubs to emit")
        ] = 10,
        manifest_out: Annotated[
            Path | None,
            typer.Option(
                "--manifest-out",
                help="Optional path to write ArenaManifest v1 JSON",
            ),
        ] = None,
    ) -> None:
        """Scan attack surfaces and optionally emit ArenaManifest stubs."""
        report = scan_attack_surface(root_dir)
        manifest = emit_arena_manifest_stubs(report, top_k=top_k)
        if manifest_out is not None:
            manifest_out.write_text(
                json.dumps(manifest, indent=2) + "\n", encoding="utf-8"
            )
        typer.echo(
            json.dumps(
                {"report": report.to_dict(), "manifest": manifest}, indent=2
            )
        )

    @app.command("plan-compile-fix")
    def plan_compile_fix_cmd(
        log_file: Annotated[
            Path, typer.Argument(help="Compiler error log file to analyze")
        ],
        language: Annotated[
            str | None, typer.Option("--language", help="Optional language hint")
        ] = None,
    ) -> None:
        """Analyze compiler errors and print an offline repair plan."""
        if not log_file.is_file():
            raise typer.BadParameter(
                f"Compiler log file does not exist or is not a file: {log_file}",
                param_hint="log_file",
            )
        text = log_file.read_text(encoding="utf-8", errors="replace")
        plan = analyze_compiler_output(text, language=language)
        typer.echo(json.dumps(plan.to_dict(), indent=2))