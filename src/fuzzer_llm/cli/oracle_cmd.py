"""`fuzzerllm oracle` — M239 metamorphic/differential oracle discovery & harness synthesis.

Purely static: this command never executes code from the scanned tree.
"""

from __future__ import annotations

import json
from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from fuzzer_llm.oracles.metamorphic import (
    OracleCandidate,
    SynthesizedOracleHarness,
    discover_oracle_candidates,
    synthesize_oracle_pack,
)

app = typer.Typer(
    name="oracle",
    help=(
        "Discover metamorphic/differential oracle candidate pairs via static "
        "analysis and optionally synthesize oracle harnesses."
    ),
    no_args_is_help=True,
)
console = Console()

SOURCE_ROOT_ARG = typer.Argument(
    Path("."),
    help="Source directory to statically scan for oracle candidate pairs.",
    exists=True,
    file_okay=False,
    dir_okay=True,
    resolve_path=True,
)
OUT_OPTION = typer.Option(
    None,
    "--out",
    help=(
        "Output directory. When provided, synthesize oracle harnesses plus an "
        "oracle_manifest.json into this directory."
    ),
    file_okay=False,
    dir_okay=True,
    resolve_path=True,
)
MAX_HARNESSES_OPTION = typer.Option(
    10,
    "--max-harnesses",
    min=1,
    help="Maximum number of oracle harnesses to synthesize.",
)
MODULE_IMPORT_OPTION = typer.Option(
    "target_pkg",
    "--module-import",
    help="Dotted import path of the package under test embedded into harnesses.",
)
JSON_OUTPUT_OPTION = typer.Option(
    False,
    "--json-output",
    help="Emit machine-readable JSON to stdout instead of a summary table.",
)


def _pair_label(candidate: OracleCandidate) -> str:
    partner = candidate.partner_func or "—"
    return f"{candidate.primary_func} / {partner}"


def _confidence_style(confidence: float) -> str:
    if confidence >= 0.75:
        return "green"
    if confidence >= 0.50:
        return "yellow"
    return "red"


def _render_table(candidates: list[OracleCandidate]) -> None:
    table = Table(title=f"Oracle candidates ({len(candidates)} discovered)")
    table.add_column("Kind", style="cyan", no_wrap=True)
    table.add_column("Lang", style="magenta", no_wrap=True)
    table.add_column("Primary / Partner", style="bold")
    table.add_column("Confidence", justify="right", no_wrap=True)
    table.add_column("File", overflow="fold")
    for candidate in candidates:
        table.add_row(
            candidate.oracle_kind,
            candidate.language,
            _pair_label(candidate),
            f"[{_confidence_style(candidate.confidence)}]{candidate.confidence:.2f}[/]",
            str(candidate.file_path),
        )
    console.print(table)


@app.command("oracle")
def oracle_command(
    source_root: Path = SOURCE_ROOT_ARG,
    out: Path | None = OUT_OPTION,
    max_harnesses: int = MAX_HARNESSES_OPTION,
    module_import: str = MODULE_IMPORT_OPTION,
    json_output: bool = JSON_OUTPUT_OPTION,
) -> None:
    """Discover oracle candidate pairs statically (no code execution)."""
    candidates = discover_oracle_candidates(source_root)

    harnesses: list[SynthesizedOracleHarness] | None = None
    manifest_path: Path | None = None
    if out is not None:
        out.mkdir(parents=True, exist_ok=True)
        harnesses = synthesize_oracle_pack(
            source_root,
            out,
            max_harnesses=max_harnesses,
            module_import=module_import,
        )
        manifest = {
            "source_root": str(source_root),
            "module_import": module_import,
            "max_harnesses": max_harnesses,
            "harnesses": [h.to_dict() for h in harnesses],
        }
        manifest_path = out / "oracle_manifest.json"
        manifest_path.write_text(
            json.dumps(manifest, indent=2, default=str) + "\n",
            encoding="utf-8",
        )

    if json_output:
        payload: dict[str, object] = {
            "source_root": str(source_root),
            "candidate_count": len(candidates),
            "candidates": [c.to_dict() for c in candidates],
        }
        if harnesses is not None:
            payload["harness_count"] = len(harnesses)
            payload["harnesses"] = [h.to_dict() for h in harnesses]
            payload["manifest"] = str(manifest_path)
        typer.echo(json.dumps(payload, indent=2, default=str))
        return

    if candidates:
        _render_table(candidates)
    else:
        typer.secho(
            "No oracle candidates discovered (static analysis only; nothing executed).",
            fg=typer.colors.YELLOW,
            err=True,
        )
    if harnesses is not None:
        typer.secho(
            f"Synthesized {len(harnesses)} harness(es); manifest written to {manifest_path}",
            fg=typer.colors.GREEN,
            err=True,
        )


if __name__ == "__main__":
    app()
