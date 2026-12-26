from __future__ import annotations

import json
from pathlib import Path
from typing import Annotated

import typer

from fuzzer_llm.benchmarks.fuzzbench_rank_sbom import build_corpus_sbom, rank_engines_friedman
from fuzzer_llm.ingestion.introspector_blocker import load_introspector_summary, score_introspector_blockers


def register_wave_ac_cmds(app: typer.Typer) -> None:
    """Register wave-AC subcommands on *app*."""

    @app.command("introspector-blockers")
    def introspector_blockers(
        input_path: Annotated[Path, typer.Argument(help="Introspector JSON summary path")],
        top_k: Annotated[int, typer.Option("--top-k")] = 20,
        as_json: Annotated[bool, typer.Option("--json")] = False,
    ) -> None:
        """Score introspector blockers and report findings."""
        summary = load_introspector_summary(input_path)
        report = score_introspector_blockers(summary, top_k=top_k)
        if as_json:
            typer.echo(json.dumps(report, indent=2))
        else:
            for finding in report:
                typer.echo(str(finding))

    @app.command("fuzzbench-sbom")
    def fuzzbench_sbom(
        scores_json: Annotated[Path | None, typer.Option("--scores-json")] = None,
        corpus_dir: Annotated[Path | None, typer.Option("--corpus-dir")] = None,
        campaign_id: Annotated[str, typer.Option("--campaign-id")] = "offline",
        as_json: Annotated[bool, typer.Option("--json")] = False,
    ) -> None:
        """Build a corpus SBOM and/or rank engines via Friedman."""
        out: dict[str, object] = {}
        if scores_json is not None and scores_json.is_file():
            parsed = json.loads(scores_json.read_text())
            out["ranking"] = rank_engines_friedman(parsed)
        if corpus_dir is not None and corpus_dir.is_dir():
            out["sbom"] = build_corpus_sbom(corpus_dir, campaign_id=campaign_id)
        typer.echo(json.dumps(out, indent=2))