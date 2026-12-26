import json
from pathlib import Path
from typing import Annotated

import typer

from fuzzer_llm.target_ingestion.diff_target_selector import select_targets_from_unified_diff
from fuzzer_llm.verification.harness_bench_scorer import score_harness_directory


def register_wave_z_cmds(app: typer.Typer) -> None:
    @app.command("score-harness-suite")
    def score_harness_suite(
        harness_dir: Annotated[
            Path, typer.Argument(help="Directory of fuzz harnesses to score offline")
        ],
        max_files: Annotated[
            int, typer.Option("--max-files", help="Maximum files to score")
        ] = 100,
    ) -> None:
        if not harness_dir.is_dir():
            raise typer.BadParameter("harness_dir must be an existing directory")
        report = score_harness_directory(harness_dir, max_files=max_files)
        typer.echo(json.dumps(report.to_dict(), indent=2))

    @app.command("select-diff-targets")
    def select_diff_targets(
        diff_file: Annotated[
            Path, typer.Argument(help="Unified git diff file to analyze offline")
        ],
        top_k: Annotated[
            int,
            typer.Option(
                "--top-k", help="Maximum prioritized targets to return"
            ),
        ] = 25,
    ) -> None:
        if not diff_file.is_file():
            raise typer.BadParameter("diff_file must be an existing file")
        text = diff_file.read_text(encoding="utf-8", errors="replace")
        report = select_targets_from_unified_diff(text, top_k=top_k)
        typer.echo(json.dumps(report.to_dict(), indent=2))