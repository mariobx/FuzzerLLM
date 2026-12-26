"""Wave R M626: Offline Typer CLI subcommands for Wave R.

Pure Typer + stdlib, 100% offline, zero execution of untrusted code.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Annotated

import typer

from fuzzer_llm.benchmarks.campaign_leaderboard import (
    TrialCurve,
    rank_benchmark_trials,
    render_leaderboard_markdown,
)
from fuzzer_llm.verification.sandbox_preflight import audit_sandbox_preflight_file


def register_wave_r_cmds(app: typer.Typer) -> None:
    """Register two offline Wave R commands on *app*."""

    @app.command("sandbox-preflight")
    def sandbox_preflight_cmd(
        target_file: Annotated[
            Path, typer.Argument(help="Harness or target source file to audit")
        ],
        language: Annotated[
            str, typer.Option("--language", help="Target language")
        ] = "c",
        strict: Annotated[
            bool, typer.Option("--strict", help="Exit 1 if not sandbox-ready")
        ] = False,
    ) -> None:
        """Audit a harness or target source file for sandbox readiness."""
        report = audit_sandbox_preflight_file(target_file, language=language)
        typer.echo(json.dumps(report.to_dict(), indent=2))
        if strict and not report.ready:
            raise typer.Exit(code=1)

    @app.command("rank-benchmark")
    def rank_benchmark_cmd(
        trials_json: Annotated[
            Path,
            typer.Argument(
                help="JSON list of {engine, trial_id, points: [[t, cov], ...]}"
            ),
        ],
        baseline: Annotated[
            str | None, typer.Option("--baseline", help="Baseline engine name")
        ] = None,
        markdown_out: Annotated[
            Path | None,
            typer.Option("--md-out", help="Optional Markdown leaderboard output path"),
        ] = None,
    ) -> None:
        """Rank benchmark trial curves and render an offline leaderboard."""
        raw_trials = json.loads(trials_json.read_text(encoding="utf-8"))
        curves = [
            TrialCurve(
                engine=str(item["engine"]),
                trial_id=str(item["trial_id"]),
                points=[(point[0], point[1]) for point in item["points"]],
            )
            for item in raw_trials
        ]
        rankings = rank_benchmark_trials(curves, baseline)
        md = render_leaderboard_markdown(rankings)
        if markdown_out is not None:
            markdown_out.write_text(md, encoding="utf-8")
        typer.echo(
            json.dumps(
                {
                    "rankings": [ranking.to_dict() for ranking in rankings],
                    "markdown": md,
                },
                indent=2,
            )
        )