import json
from pathlib import Path
from typing import Annotated

import typer

from fuzzer_llm.target_ingestion.sink_reachability import scan_repo_sink_reachability
from fuzzer_llm.verification.sanitizer_log_parser import parse_sanitizer_log


def register_wave_u_cmds(app: typer.Typer) -> None:
    @app.command("rank-sink-reachability")
    def rank_sink_reachability(
        repo_dir: Annotated[
            Path, typer.Argument(help="Repository directory to scan offline")
        ],
        top_k: Annotated[
            int, typer.Option("--top-k", help="Maximum ranked targets to return")
        ] = 25,
        max_files: Annotated[
            int, typer.Option("--max-files", help="Maximum source files to scan")
        ] = 200,
    ) -> None:
        if not repo_dir.is_dir():
            raise typer.BadParameter("Repository directory must exist")
        report = scan_repo_sink_reachability(repo_dir, max_files=max_files, top_k=top_k)
        typer.echo(json.dumps(report.to_dict(), indent=2))

    @app.command("parse-crash-log")
    def parse_crash_log(
        log_file: Annotated[
            Path, typer.Argument(help="Sanitizer or crash stderr log file to parse")
        ],
    ) -> None:
        if not log_file.is_file():
            raise typer.BadParameter("Log file must exist")
        text = log_file.read_text(encoding="utf-8", errors="replace")
        report = parse_sanitizer_log(text)
        typer.echo(json.dumps(report.to_dict(), indent=2))