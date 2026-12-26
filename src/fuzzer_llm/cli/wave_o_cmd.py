"""Wave O M602: Offline Typer CLI subcommands for Wave O.

Pure Typer + stdlib, 100% offline, zero execution of untrusted code.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Annotated

import typer

from fuzzer_llm.oracles.crash_root_cause import classify_crash_root_cause
from fuzzer_llm.verification.cfg_grammar_inferer import (
    infer_cfg_grammar_from_dir,
)


def register_wave_o_cmds(app: typer.Typer) -> None:
    """Register two offline commands on *app*."""

    @app.command("mine-grammar")
    def mine_grammar_cmd(
        corpus_dir: Annotated[
            Path, typer.Argument(help="Seed corpus directory to infer a CFG grammar from")
        ],
        output: Annotated[
            Path | None,
            typer.Option(
                "--output", help="Optional JSON output file for inferred grammar"
            ),
        ] = None,
        max_seeds: Annotated[
            int, typer.Option("--max-seeds", help="Maximum corpus seeds to inspect")
        ] = 128,
    ) -> None:
        """Infer a context-free grammar from a seed corpus without executing it."""
        inferred = infer_cfg_grammar_from_dir(corpus_dir, max_seeds=max_seeds)
        payload = json.dumps(inferred.to_dict(), indent=2)
        if output is not None:
            output.write_text(payload, encoding="utf-8")
        typer.echo(payload)

    @app.command("classify-crash")
    def classify_crash_cmd(
        trace_file: Annotated[
            Path, typer.Argument(help="Path to crash stack trace text file")
        ],
    ) -> None:
        """Classify a crash from stack trace text without executing any target."""
        if not trace_file.is_file():
            raise typer.BadParameter(
                f"Crash trace file does not exist or is not a file: {trace_file}",
                param_hint="trace_file",
            )
        text = trace_file.read_text(encoding="utf-8", errors="replace")
        report = classify_crash_root_cause(text)
        typer.echo(json.dumps(report.to_dict(), indent=2))