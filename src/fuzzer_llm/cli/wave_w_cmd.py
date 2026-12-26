import json
from pathlib import Path
from typing import Annotated

import typer

from fuzzer_llm.target_ingestion.blast_radius import score_repo_blast_radius
from fuzzer_llm.verification.fuzzbench_export import (
    export_fuzzbench_csv,
    export_fuzzbench_json,
    load_fuzzbench_bundle,
    render_fuzzbench_markdown,
)


def register_wave_w_cmds(app: typer.Typer) -> None:
    @app.command("export-fuzzbench")
    def export_fuzzbench(
        db_path: Annotated[Path, typer.Argument(help="Arena SQLite DB to read offline")],
        out_csv: Annotated[
            Path | None, typer.Option("--out-csv", help="Optional FuzzBench CSV output path")
        ] = None,
        out_json: Annotated[
            Path | None, typer.Option("--out-json", help="Optional FuzzBench JSON output path")
        ] = None,
        campaign_id: Annotated[
            str | None, typer.Option("--campaign-id", help="Optional campaign ID")
        ] = None,
        markdown: Annotated[
            bool, typer.Option("--markdown", help="Include rendered Markdown table in JSON")
        ] = False,
    ) -> None:
        if not db_path.is_file():
            raise typer.BadParameter(f"Database file does not exist: {db_path}")
        bundle = load_fuzzbench_bundle(db_path, campaign_id=campaign_id)
        payload = {
            "campaign_id": bundle.campaign_id,
            "campaign_name": bundle.campaign_name,
            "row_count": bundle.row_count,
            "peak_edges": bundle.peak_edges,
            "peak_execs_per_sec": bundle.peak_execs_per_sec,
            "total_unique_crashes": bundle.total_unique_crashes,
        }
        if out_csv is not None:
            export_fuzzbench_csv(bundle, out_csv)
            payload["out_csv"] = str(out_csv)
        if out_json is not None:
            export_fuzzbench_json(bundle, out_json)
            payload["out_json"] = str(out_json)
        if markdown:
            payload["markdown"] = render_fuzzbench_markdown(bundle)
        print(json.dumps(payload, indent=2))

    @app.command("score-blast-radius")
    def score_blast_radius(
        repo_dir: Annotated[Path, typer.Argument(help="Repository directory to score offline")],
        top_k: Annotated[
            int, typer.Option("--top-k", help="Maximum ranked modules to return")
        ] = 25,
        max_files: Annotated[
            int, typer.Option("--max-files", help="Maximum source files to scan")
        ] = 200,
    ) -> None:
        if not repo_dir.is_dir():
            raise typer.BadParameter(f"Repository directory does not exist: {repo_dir}")
        report = score_repo_blast_radius(repo_dir, max_files=max_files, top_k=top_k)
        print(json.dumps(report.to_dict(), indent=2))