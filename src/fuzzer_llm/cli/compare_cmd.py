from __future__ import annotations

import json
import sys
from dataclasses import asdict
from pathlib import Path
from typing import Annotated

import typer

from fuzzer_llm.verification.run_compare import compare_runs, format_comparison_markdown


def compare_command(
    run_a: Annotated[Path, typer.Argument(help="Path to the first run directory")],
    run_b: Annotated[Path, typer.Argument(help="Path to the second run directory")],
    json_out: Annotated[Path | None, typer.Option("--json-out", help="Path to save comparison JSON")] = None,
) -> None:
    """
    Compares two fuzzing runs and outputs a markdown summary.
    """
    if not run_a.is_dir():
        print(f"Error: run_a path '{run_a}' is not a directory.", file=sys.stderr)
        raise typer.Exit(code=2)

    if not run_b.is_dir():
        print(f"Error: run_b path '{run_b}' is not a directory.", file=sys.stderr)
        raise typer.Exit(code=2)

    cmp = compare_runs(run_a, run_b)

    print(format_comparison_markdown(cmp))

    if json_out is not None:
        json_out.parent.mkdir(parents=True, exist_ok=True)
        with json_out.open("w", encoding="utf-8") as f:
            json.dump(asdict(cmp), f, indent=2)
