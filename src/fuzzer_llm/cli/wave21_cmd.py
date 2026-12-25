import json
import sys
from pathlib import Path

import typer

from fuzzer_llm.export.custom_mutator_codegen import (
    generate_c_custom_mutator,
    list_mutator_formats,
    write_c_custom_mutator,
)
from fuzzer_llm.ingestion.api_contract_miner import (
    mine_api_contracts_from_source,
    mine_api_contracts_in_directory,
)
from fuzzer_llm.verification.campaign_budget import estimate_campaign_budget
from fuzzer_llm.verification.crash_dedup_db import CrashKnowledgeBase
from fuzzer_llm.verification.crash_replay_matrix import run_crash_replay_matrix

app = typer.Typer()

# Module-level singletons for Typer
ARG_TARGET_PATH = typer.Argument(help="Path to target source file or directory")
OPT_LANGUAGE = typer.Option("c", help="Programming language for mining")
OPT_JSON = typer.Option(False, "--json", help="Output results in JSON format")

OPT_FORMAT = typer.Option("tlv_checksum", help="Format kind for custom mutator")
OPT_OUT_DIR = typer.Option(None, "--out-dir", help="Directory to write mutator code")
OPT_MAGIC = typer.Option("", help="Magic prefix for mutator")

ARG_DB_PATH = typer.Argument(help="Path to the CrashKnowledgeBase SQLite database")

ARG_TARGETS_JSON = typer.Argument(help="Path to JSON file containing target definitions")
OPT_CAMPAIGN_NAME = typer.Option("default_campaign", help="Name of the campaign")
OPT_DURATION_HOURS = typer.Option(24.0, help="Default duration in hours")

ARG_BINARIES = typer.Argument(help="List of paths to binaries for replay matrix")
OPT_POV_FILE = typer.Option(None, "--pov-file", help="Path to the POV file")
OPT_TRIALS = typer.Option(5, "--trials", help="Number of trials per binary")
OPT_DANGEROUS = typer.Option(False, "--dangerously-execute-created-code", help="Allow execution of generated code")

@app.command()
def mine_contracts_command(
    target_path: Path = ARG_TARGET_PATH,
    language: str = OPT_LANGUAGE,
    json_output: bool = OPT_JSON,
) -> None:
    """Mine API contracts from a source file or directory."""
    try:
        if target_path.is_dir():
            rep = mine_api_contracts_in_directory(target_path)
        else:
            content = target_path.read_text(encoding="utf-8", errors="replace")
            rep = mine_api_contracts_from_source(
                content, language=language, file_path=str(target_path)
            )

        if json_output:
            print(json.dumps(rep.to_dict(), indent=2))
        else:
            print(rep.to_markdown())
    except typer.Exit:
        raise
    except Exception as exc:
        raise typer.Exit(code=1) from exc

@app.command()
def custom_mutator_command(
    format_kind: str = OPT_FORMAT,
    out_dir: Path | None = OPT_OUT_DIR,
    magic_prefix: str = OPT_MAGIC,
    json_output: bool = OPT_JSON,
) -> None:
    """Generate a C custom mutator."""
    try:
        if format_kind == "list":
            print(list_mutator_formats())
            return

        magic_bytes = magic_prefix.encode("utf-8")
        mutator = generate_c_custom_mutator(format_kind, magic_prefix=magic_bytes)

        if out_dir is not None:
            write_c_custom_mutator(format_kind, out_dir, magic_prefix=magic_bytes)

        if json_output:
            print(json.dumps(mutator.to_dict(), indent=2))
        else:
            print(mutator.source_code)
    except typer.Exit:
        raise
    except Exception as exc:
        raise typer.Exit(code=1) from exc

@app.command()
def crash_kb_command(
    db_path: Path = ARG_DB_PATH,
    json_output: bool = OPT_JSON,
) -> None:
    """Query the Crash Knowledge Base."""
    try:
        kb = CrashKnowledgeBase(db_path)
        if json_output:
            print(json.dumps(kb.summary_report(), indent=2))
        else:
            print(kb.to_markdown())
    except typer.Exit:
        raise
    except Exception as exc:
        raise typer.Exit(code=1) from exc

@app.command()
def budget_command(
    targets_json: Path = ARG_TARGETS_JSON,
    campaign_name: str = OPT_CAMPAIGN_NAME,
    duration_hours: float = OPT_DURATION_HOURS,
    json_output: bool = OPT_JSON,
) -> None:
    """Estimate campaign budget based on target JSON."""
    try:
        with open(targets_json, encoding="utf-8") as f:
            data = json.load(f)

        items = data if isinstance(data, list) else data.get("targets", [])
        rep = estimate_campaign_budget(
            campaign_name, items, default_duration_hours=duration_hours
        )

        if json_output:
            print(json.dumps(rep.to_dict(), indent=2))
        else:
            print(rep.to_markdown())
    except typer.Exit:
        raise
    except Exception as exc:
        raise typer.Exit(code=1) from exc

@app.command()
def replay_matrix_command(
    binary_paths: list[Path] = ARG_BINARIES,
    pov_file: Path | None = OPT_POV_FILE,
    trials: int = OPT_TRIALS,
    dangerously_execute_created_code: bool = OPT_DANGEROUS,
    json_output: bool = OPT_JSON,
) -> None:
    """Run a crash replay matrix across multiple builds."""
    try:
        if not dangerously_execute_created_code:
            print(
                "Error: Must provide --dangerously-execute-created-code to run replay matrix.",
                file=sys.stderr,
            )
            raise typer.Exit(code=2)

        if pov_file is None:
            raise ValueError("pov_file must be provided via --pov-file")

        builds = {p.stem: p for p in binary_paths}
        rep = run_crash_replay_matrix(
            builds, pov_file, trials=trials, dangerously_execute_created_code=True
        )

        if json_output:
            print(json.dumps(rep.to_dict(), indent=2))
        else:
            print(rep.to_markdown())
    except typer.Exit:
        raise
    except Exception as exc:
        raise typer.Exit(code=1) from exc

if __name__ == "__main__":
    app()
