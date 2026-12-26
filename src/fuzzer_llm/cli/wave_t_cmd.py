"""Offline Typer commands for Wave T."""

import json
from pathlib import Path
from typing import Annotated

import typer

from fuzzer_llm.verification.campaign_diff_analyzer import compare_campaign_dbs
from fuzzer_llm.verification.regression_test_gen import (
    generate_regression_test,
    write_regression_test,
)


def register_wave_t_cmds(app: typer.Typer) -> None:
    @app.command("gen-regression-test")
    def gen_regression_test(
        crash_json: Annotated[Path, typer.Argument(help="Path to crash metadata JSON file")],
        payload_file: Annotated[Path, typer.Argument(help="Path to raw crashing seed payload bytes")],
        lang: Annotated[str | None, typer.Option("--lang", help="Target language")] = None,
        out_dir: Annotated[Path | None, typer.Option("--out-dir", help="Output directory")] = None,
    ) -> None:
        if not crash_json.is_file():
            raise typer.BadParameter("crash_json must be an existing file")
        if not payload_file.is_file():
            raise typer.BadParameter("payload_file must be an existing file")
        spec = generate_regression_test(
            json.loads(crash_json.read_text(encoding="utf-8")),
            payload_file.read_bytes(),
            language=lang,
        )
        data = spec.to_dict()
        if out_dir is not None:
            written = write_regression_test(spec, out_dir)
            data["written_path"] = str(written)
        typer.echo(json.dumps(data, indent=2))

    @app.command("diff-campaigns")
    def diff_campaigns(
        baseline_db: Annotated[Path, typer.Argument(help="Baseline Arena SQLite DB")],
        candidate_db: Annotated[Path, typer.Argument(help="Candidate Arena SQLite DB")],
        baseline_id: Annotated[str | None, typer.Option("--baseline-id")] = None,
        candidate_id: Annotated[str | None, typer.Option("--candidate-id")] = None,
    ) -> None:
        if not baseline_db.is_file():
            raise typer.BadParameter("baseline_db must be an existing file")
        if not candidate_db.is_file():
            raise typer.BadParameter("candidate_db must be an existing file")
        report = compare_campaign_dbs(
            baseline_db, candidate_db,
            baseline_id=baseline_id, candidate_id=candidate_id,
        )
        typer.echo(json.dumps(report.to_dict(), indent=2))