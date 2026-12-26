import json
from pathlib import Path
from typing import Annotated

import typer

from fuzzer_llm.target_ingestion.input_type_inferrer import infer_input_adapters_from_file
from fuzzer_llm.verification.ci_gate_report import CiPolicyThresholds, evaluate_campaign_db_gate


def register_wave_y_cmds(app: typer.Typer) -> None:
    @app.command("infer-input-adapters")
    def infer_input_adapters(
        source_file: Annotated[
            Path, typer.Argument(help="Source file to analyze offline")
        ],
    ) -> None:
        if not source_file.is_file():
            raise typer.BadParameter("Source file does not exist")
        report = infer_input_adapters_from_file(source_file)
        typer.echo(json.dumps(report.to_dict(), indent=2))

    @app.command("eval-ci-gate")
    def eval_ci_gate(
        db_path: Annotated[
            Path, typer.Argument(help="Arena SQLite DB to evaluate offline")
        ],
        campaign_id: Annotated[
            str | None, typer.Option("--campaign-id", help="Optional campaign ID")
        ] = None,
        max_critical: Annotated[
            int,
            typer.Option("--max-critical", help="Max allowed critical crashes"),
        ] = 0,
        max_high: Annotated[
            int, typer.Option("--max-high", help="Max allowed high crashes")
        ] = 0,
        min_cov: Annotated[
            float, typer.Option("--min-cov", help="Min line coverage percent")
        ] = 50.0,
    ) -> None:
        if not db_path.is_file():
            raise typer.BadParameter("Database file does not exist")
        thresholds = CiPolicyThresholds(
            max_critical_crashes=max_critical,
            max_high_crashes=max_high,
            min_line_coverage_pct=min_cov,
        )
        result = evaluate_campaign_db_gate(
            db_path, campaign_id=campaign_id, thresholds=thresholds
        )
        typer.echo(json.dumps(result.to_dict(), indent=2))