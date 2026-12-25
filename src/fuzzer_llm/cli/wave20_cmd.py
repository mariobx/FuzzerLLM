import json
from pathlib import Path

import typer

from fuzzer_llm.remediation.root_cause_analyzer import analyze_crash_root_cause
from fuzzer_llm.verification.campaign_trends import analyze_campaign_trends, load_snapshot_from_sqlite
from fuzzer_llm.verification.protocol_mutator_bank import (
    generate_protocol_bundle,
    list_supported_protocols,
    write_protocol_corpus,
)

APP = typer.Typer(help="Wave 20 CLI tools for protocol generation, root cause analysis, and campaign trends.")

# Module-level singletons for Typer configuration
OPT_PROTOCOLS = typer.Option("all", help="Comma-separated list of protocols or 'all'")
OPT_OUT_DIR = typer.Option(None, help="Directory to write the protocol corpus")
OPT_JSON = typer.Option(False, "--json", help="Output in JSON format")
ARG_STDERR_FILE = typer.Argument(..., help="Path to the stderr log file")
OPT_SOURCE_FILE = typer.Option(None, help="Path to the source code file")
OPT_LANGUAGE = typer.Option("python", help="Programming language of the source code")
ARG_DB_PATHS = typer.Argument(..., help="List of SQLite database paths")

@APP.command("protocol-seeds")
def protocol_seeds_command(
    protocols: str = OPT_PROTOCOLS,
    out_dir: Path | None = OPT_OUT_DIR,
    json_output: bool = OPT_JSON,
) -> None:
    """Generate protocol seeds and bundles."""
    try:
        supported = list_supported_protocols()
        if protocols.lower() == "all":
            proto_list = supported
        else:
            proto_list = [p.strip() for p in protocols.split(",") if p.strip()]
            # Validate requested protocols exist
            invalid = [p for p in proto_list if p not in supported]
            if invalid:
                typer.echo(f"Error: Unsupported protocols: {invalid}", err=True)
                raise typer.Exit(code=1)

        if out_dir is not None:
            out_dir.mkdir(parents=True, exist_ok=True)
            write_protocol_corpus(proto_list, out_dir)
            if json_output:
                typer.echo(json.dumps({"status": "success", "out_dir": str(out_dir)}, indent=2))
            else:
                typer.echo(f"Protocol corpus written to {out_dir}")
        else:
            bundles = [generate_protocol_bundle(p) for p in proto_list]
            if json_output:
                typer.echo(json.dumps({"protocols": [b.to_dict() for b in bundles]}, indent=2))
            else:
                # Markdown summary table
                typer.echo("| Protocol | Seed Count | Boundary Count |")
                typer.echo("| --- | --- | --- |")
                for b in bundles:
                    d = b.to_dict()
                    typer.echo(f"| {d['protocol']} | {d['seed_count']} | {d['boundary_count']} |")

    except typer.Exit:
        raise
    except Exception as exc:
        typer.echo(f"Error generating protocol seeds: {exc}", err=True)
        raise typer.Exit(code=1) from exc

@APP.command("root-cause")
def root_cause_command(
    stderr_file: Path = ARG_STDERR_FILE,
    source_file: Path | None = OPT_SOURCE_FILE,
    language: str = OPT_LANGUAGE,
    json_output: bool = OPT_JSON,
) -> None:
    """Analyze crash root cause from stderr and source code."""
    try:
        if not stderr_file.exists():
            typer.echo(f"Error: stderr file {stderr_file} not found", err=True)
            raise typer.Exit(code=1)

        stderr_text = stderr_file.read_text(encoding="utf-8", errors="replace")
        source_text = None
        if source_file is not None:
            if source_file.exists():
                source_text = source_file.read_text(encoding="utf-8", errors="replace")
            else:
                typer.echo(f"Warning: Source file {source_file} not found. Proceeding with stderr only.", err=True)

        diag = analyze_crash_root_cause(stderr_text, source_code=source_text, language=language)

        if json_output:
            typer.echo(json.dumps(diag.to_dict(), indent=2))
        else:
            typer.echo(diag.to_markdown())

    except typer.Exit:
        raise
    except Exception as exc:
        typer.echo(f"Error analyzing root cause: {exc}", err=True)
        raise typer.Exit(code=1) from exc

@APP.command("campaign-trends")
def campaign_trends_command(
    db_paths: list[Path] = ARG_DB_PATHS,
    json_output: bool = OPT_JSON,
) -> None:
    """Analyze trends across multiple campaign snapshots."""
    try:
        snapshots = []
        for p in db_paths:
            if not p.exists():
                typer.echo(f"Error: Database path {p} does not exist", err=True)
                raise typer.Exit(code=1)
            snapshots.append(load_snapshot_from_sqlite(p))

        report = analyze_campaign_trends(snapshots)

        if json_output:
            typer.echo(json.dumps(report.to_dict(), indent=2))
        else:
            typer.echo(report.to_markdown())

    except typer.Exit:
        raise
    except Exception as exc:
        typer.echo(f"Error analyzing campaign trends: {exc}", err=True)
        raise typer.Exit(code=1) from exc

if __name__ == "__main__":
    APP()
