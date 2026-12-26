from __future__ import annotations

import json
from pathlib import Path
from typing import Annotated

import typer

from fuzzer_llm.ingestion.function_fuzzability import rank_directory_fuzzability


def register_wave_ag_cmds(app: typer.Typer) -> None:
    @app.command("rank-fuzzability")
    def rank_fuzzability_cmd(
        repo_dir: Annotated[Path, typer.Argument(help="Repository directory to scan")],
        top_k: Annotated[int, typer.Option("--top-k", min=1, max=200)] = 20,
        as_json: Annotated[bool, typer.Option("--json", help="Emit JSON report.")] = False,
    ) -> None:
        """Rank functions by fuzzability score across a repository."""
        report = rank_directory_fuzzability(repo_dir, top_k=top_k)
        if as_json:
            typer.echo(json.dumps(report, indent=2))
        else:
            for c in report["candidates"]:
                typer.echo(f"{c['score']} {c['effort']} {c['lang']} {c['file']}:{c['line']} {c['fn']}")