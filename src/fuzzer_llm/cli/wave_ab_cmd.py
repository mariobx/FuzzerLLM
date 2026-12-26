"""Offline Typer CLI commands for Wave AB verification and audit export."""

import json
from pathlib import Path
from typing import Annotated

import typer

from fuzzer_llm.verification.executive_audit_bundle import (
    generate_executive_audit_bundle,
    write_executive_audit_bundle,
)
from fuzzer_llm.verification.live_bench_verifier import verify_bench_readiness


def register_wave_ab_cmds(app: typer.Typer) -> None:
    @app.command("verify-bench-readiness")
    def verify_bench_readiness_cmd(
        bench_dir: Annotated[
            Path, typer.Argument(help="Benchmark or harness directory to audit offline")
        ],
    ) -> None:
        if not bench_dir.is_dir():
            raise typer.BadParameter("bench_dir must be an existing directory")
        report = verify_bench_readiness(bench_dir, execute_live=False)
        typer.echo(json.dumps(report.to_dict(), indent=2))

    @app.command("export-audit-bundle")
    def export_audit_bundle_cmd(
        db_path: Annotated[
            Path, typer.Argument(help="Arena SQLite DB to audit offline")
        ],
        out_dir: Annotated[
            Path | None,
            typer.Option(
                "--out-dir",
                help="Optional output directory for JSON and Markdown bundle",
            ),
        ] = None,
        campaign_id: Annotated[
            str | None,
            typer.Option("--campaign-id", help="Optional campaign ID"),
        ] = None,
    ) -> None:
        if not db_path.is_file():
            raise typer.BadParameter("db_path must be an existing file")
        bundle = generate_executive_audit_bundle(db_path, campaign_id=campaign_id)
        payload = bundle.to_dict()
        if out_dir is not None:
            written_json, written_md = write_executive_audit_bundle(bundle, out_dir)
            payload["written_json"] = str(written_json)
            payload["written_md"] = str(written_md)
        typer.echo(json.dumps(payload, indent=2))