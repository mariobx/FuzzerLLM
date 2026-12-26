from __future__ import annotations

import json
import sys
from typing import Annotated

import typer

from fuzzer_llm.verification.parser_self_fuzzer import run_parser_self_fuzz


def register_wave_af_cmds(app: typer.Typer) -> None:
    @app.command("self-fuzz-parsers")
    def self_fuzz_parsers(
        iterations: Annotated[int, typer.Option("--iterations", min=1, max=2000)] = 200,
        json_out: Annotated[bool, typer.Option("--json", help="Emit JSON scorecard.")] = False,
    ) -> None:
        scorecard = run_parser_self_fuzz(iterations=iterations)
        if json_out:
            typer.echo(json.dumps(scorecard.to_dict(), indent=2))
        else:
            typer.echo(f"Executed {scorecard.total_executions} times, {scorecard.unhandled_crashes} unhandled crash(es).")
        if scorecard.unhandled_crashes > 0:
            sys.exit(1)