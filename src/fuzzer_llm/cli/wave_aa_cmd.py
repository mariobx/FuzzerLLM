import json
from pathlib import Path
from typing import Annotated

import typer

from fuzzer_llm.target_ingestion.instrumentation_recipes import generate_repo_build_recipes
from fuzzer_llm.verification.crash_cluster_export import export_db_crash_clusters


def register_wave_aa_cmds(app: typer.Typer) -> None:
    @app.command("gen-build-recipes")
    def gen_build_recipes(
        repo_dir: Annotated[Path, typer.Argument(help="Repository directory to inspect offline")],
    ) -> None:
        if not repo_dir.is_dir():
            raise typer.BadParameter(f"Not a directory: {repo_dir}")
        recipes = generate_repo_build_recipes(repo_dir)
        print(json.dumps({"repo_dir": str(repo_dir), "recipes": [r.to_dict() for r in recipes]}, indent=2))

    @app.command("cluster-db-crashes")
    def cluster_db_crashes(
        db_path: Annotated[Path, typer.Argument(help="Arena SQLite DB to deduplicate offline")],
        campaign_id: Annotated[str | None, typer.Option("--campaign-id", help="Optional campaign ID")] = None,
    ) -> None:
        if not db_path.is_file():
            raise typer.BadParameter(f"Not a file: {db_path}")
        report = export_db_crash_clusters(db_path, campaign_id=campaign_id)
        print(json.dumps(report.to_dict(), indent=2))