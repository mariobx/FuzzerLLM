import json
from pathlib import Path
from typing import Annotated

import typer

from fuzzer_llm.target_ingestion.smart_seed_synthesizer import write_seed_pack
from fuzzer_llm.verification.harness_determinism_audit import audit_harness_file


def register_wave_v_cmds(app: typer.Typer) -> None:
    @app.command("audit-harness-determinism")
    def audit_harness_determinism(
        harness_file: Annotated[
            Path,
            typer.Argument(help="Harness source file to audit offline for non-determinism"),
        ],
    ) -> None:
        if not harness_file.is_file():
            raise typer.BadParameter("Harness file does not exist or is not a file")
        report = audit_harness_file(harness_file)
        typer.echo(json.dumps(report.to_dict(), indent=2))

    @app.command("synth-seed-pack")
    def synth_seed_pack(
        protocol: Annotated[
            str,
            typer.Argument(
                help="Target protocol: http, json, yaml, xml, tlv, sql, dns, utf8, generic, or all"
            ),
        ],
        out_dir: Annotated[
            Path,
            typer.Argument(help="Output corpus directory for generated seed files"),
        ],
        no_manifest: Annotated[
            bool,
            typer.Option("--no-manifest", help="Skip writing manifest.json"),
        ] = False,
    ) -> None:
        manifest = write_seed_pack(protocol, out_dir, write_manifest=not no_manifest)
        typer.echo(json.dumps(manifest.to_dict(), indent=2))