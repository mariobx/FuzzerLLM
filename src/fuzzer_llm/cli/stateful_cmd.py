import json
from pathlib import Path
from typing import Any

import typer

from fuzzer_llm.oracles.stateful_fuzzer import (
    StatefulHarness,
    StatefulTarget,
    discover_stateful_targets,
    synthesize_stateful_harness,
)

app = typer.Typer(help="Stateful fuzzer harness synthesis CLI.")

ARG_SOURCE_ROOT = typer.Argument(..., help="Root directory to scan for stateful targets.")
OPT_OUT_DIR = typer.Option(None, "--out", help="Directory to write synthesized harnesses.")
OPT_MODULE_IMPORT = typer.Option("target_pkg", "--module-import", help="Module import string.")
OPT_MAX_STEPS = typer.Option(16, "--max-steps", help="Maximum steps per harness.")
OPT_JSON = typer.Option(False, "--json", help="Output results in JSON format.")


@app.command("stateful")
def stateful_command(
    source_root: Path = ARG_SOURCE_ROOT,
    out_dir: Path | None = OPT_OUT_DIR,
    module_import: str = OPT_MODULE_IMPORT,
    max_steps: int = OPT_MAX_STEPS,
    as_json: bool = OPT_JSON,
) -> None:
    """
    Discover stateful targets and synthesize harnesses.
    """
    if not source_root.exists():
        typer.echo(f"Error: source_root '{source_root}' does not exist.", err=True)
        raise typer.Exit(code=2)

    targets: list[StatefulTarget] = discover_stateful_targets(source_root)
    harnesses: list[StatefulHarness] = []

    for target in targets:
        harness = synthesize_stateful_harness(
            target, module_import=module_import, max_steps=max_steps
        )
        harnesses.append(harness)

        if out_dir is not None:
            out_dir.mkdir(parents=True, exist_ok=True)
            target_path = out_dir / harness.filename
            target_path.write_text(harness.code, encoding="utf-8")

    if as_json:
        output: dict[str, Any] = {
            "targets": [t.to_dict() for t in targets],
            "harnesses": [h.to_dict() for h in harnesses],
        }
        typer.echo(json.dumps(output, indent=2))
    else:
        typer.echo(f"Found {len(targets)} targets.")
        typer.echo(f"Synthesized {len(harnesses)} harnesses.")
        if out_dir:
            typer.echo(f"Harnesses written to: {out_dir.resolve()}")
        for h in harnesses:
            typer.echo(f" - [{h.language}] {h.filename} (target: {h.target.file_path})")


if __name__ == "__main__":
    app()
