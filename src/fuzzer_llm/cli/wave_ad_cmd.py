from __future__ import annotations

import json
from pathlib import Path
from typing import Annotated

import typer

from fuzzer_llm.benchmarks.release_gate import (
    evaluate_release_gate,
    load_campaign_metrics,
    render_release_gate_markdown,
)
from fuzzer_llm.verification.format_profiler import (
    format_profile_to_afl_dict,
    profile_corpus_format,
)


def register_wave_ad_cmds(app: typer.Typer) -> None:
    """Register offline Wave AD commands on the Typer app."""

    @app.command("format-profile")
    def format_profile_cmd(
        corpus_dir: Annotated[Path, typer.Argument(help="Corpus directory to profile")],
        max_files: Annotated[int, typer.Option("--max-files")] = 256,
        afl_dict: Annotated[bool, typer.Option("--afl-dict")] = False,
    ) -> None:
        profile = profile_corpus_format(corpus_dir, max_files=max_files)
        if afl_dict:
            typer.echo(format_profile_to_afl_dict(profile))
        else:
            typer.echo(json.dumps(profile, indent=2))

    @app.command("release-gate")
    def release_gate_cmd(
        baseline: Annotated[Path, typer.Argument(help="Baseline SQLite DB or JSON")],
        candidate: Annotated[Path, typer.Argument(help="Candidate SQLite DB or JSON")],
        max_cov_drop: Annotated[float, typer.Option("--max-cov-drop")] = 2.0,
        max_tps_drop: Annotated[float, typer.Option("--max-tps-drop")] = 10.0,
        markdown: Annotated[bool, typer.Option("--markdown")] = False,
    ) -> None:
        base = load_campaign_metrics(baseline)
        cand = load_campaign_metrics(candidate)
        report = evaluate_release_gate(base, cand, max_cov_drop, max_tps_drop)
        if markdown:
            typer.echo(render_release_gate_markdown(report))
        else:
            typer.echo(json.dumps(report, indent=2))