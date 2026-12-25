import json
from pathlib import Path

import typer

from fuzzer_llm.verification.llvm_cov_feedback import (
    analyze_llvm_cov_gaps,
    parse_llvm_cov_json,
    write_llvm_cov_feedback,
)

cov_feedback_app = typer.Typer(help="Generate LLVM-Cov feedback for fuzzing.")

ARG_SOURCE_FILE = typer.Argument(..., help="Path to the source file being analyzed.")
ARG_COV_JSON = typer.Argument(..., help="Path to the LLVM-Cov JSON report.")
OPT_OUT_DIR = typer.Option(None, "--out", help="Directory to write feedback artifacts.")
OPT_MAX_SEEDS = typer.Option(12, "--max-seeds", help="Maximum number of seeds to synthesize.")
OPT_JSON = typer.Option(False, "--json", help="Output results in JSON format.")


@cov_feedback_app.command("run")
def cov_feedback_command(
    source_file: Path = ARG_SOURCE_FILE,
    cov_json_path: Path = ARG_COV_JSON,
    out_dir: Path | None = OPT_OUT_DIR,
    max_seeds: int = OPT_MAX_SEEDS,
    as_json: bool = OPT_JSON,
) -> None:
    """
    Analyze LLVM-Cov JSON to identify coverage gaps and generate LLM feedback.
    """
    if not source_file.is_file():
        typer.echo(f"Error: Source file not found: {source_file}", err=True)
        raise typer.Exit(code=2)

    if not cov_json_path.is_file():
        typer.echo(f"Error: Coverage JSON not found: {cov_json_path}", err=True)
        raise typer.Exit(code=2)

    try:
        cov_json_data = json.loads(cov_json_path.read_text(encoding="utf-8"))
        parsed_files = parse_llvm_cov_json(cov_json_data)
    except Exception as exc:
        typer.echo(f"Error parsing coverage JSON: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    # Match source file in the parsed map
    line_hits: dict[int, int] = {}
    source_name = source_file.name
    source_abs = str(source_file.resolve())

    # Try exact path match, then filename match, then fallback to first entry if single file
    if source_abs in parsed_files:
        line_hits = parsed_files[source_abs]
    elif source_name in parsed_files:
        line_hits = parsed_files[source_name]
    elif len(parsed_files) == 1:
        line_hits = list(parsed_files.values())[0]
    else:
        typer.echo(f"Error: Could not find coverage data for {source_file}", err=True)
        raise typer.Exit(code=2)

    plan = analyze_llvm_cov_gaps(source_file, line_hits, max_seeds=max_seeds)

    if out_dir is not None:
        out_dir.mkdir(parents=True, exist_ok=True)
        write_llvm_cov_feedback(plan, out_dir)

    if as_json:
        typer.echo(json.dumps(plan.to_dict(), indent=2))
    else:
        typer.echo(plan.to_markdown())
