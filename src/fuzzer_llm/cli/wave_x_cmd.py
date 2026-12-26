import json
from pathlib import Path
from typing import Annotated

import typer

from fuzzer_llm.target_ingestion.target_rank_fusion import fuse_repo_target_ranks
from fuzzer_llm.verification.e2e_pipeline_verifier import verify_offline_e2e_pipeline


def register_wave_x_cmds(app: typer.Typer) -> None:
    @app.command("fuse-target-ranks")
    def fuse_target_ranks(
        repo_dir: Annotated[Path, typer.Argument(help="Repository directory to rank offline")],
        top_k: Annotated[int, typer.Option("--top-k", help="Maximum fused targets to return")] = 25,
        max_files: Annotated[int, typer.Option("--max-files", help="Maximum source files to scan")] = 200,
        rrf_k: Annotated[int, typer.Option("--rrf-k", help="RRF smoothing constant k")] = 60,
    ) -> None:
        if not repo_dir.is_dir():
            raise typer.BadParameter("Repository directory does not exist")
        report = fuse_repo_target_ranks(
            repo_dir, max_files=max_files, top_k=top_k, rrf_k=rrf_k
        )
        typer.echo(json.dumps(report.to_dict(), indent=2))

    @app.command("verify-e2e-pipeline")
    def verify_e2e_pipeline(
        repo_dir: Annotated[Path, typer.Argument(help="Target repository to audit read-only")],
        work_dir: Annotated[Path, typer.Argument(help="Scratch directory for generated pipeline artifacts")],
        protocol: Annotated[str, typer.Option("--protocol", help="Seed pack protocol")] = "tlv",
        max_files: Annotated[int, typer.Option("--max-files", help="Maximum source files to scan")] = 80,
    ) -> None:
        if not repo_dir.is_dir():
            raise typer.BadParameter("Repository directory does not exist")
        report = verify_offline_e2e_pipeline(
            repo_dir, work_dir, protocol=protocol, max_files=max_files
        )
        typer.echo(json.dumps(report.to_dict(), indent=2))