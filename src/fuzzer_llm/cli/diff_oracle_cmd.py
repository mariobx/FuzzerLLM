import json
from pathlib import Path

import typer

from fuzzer_llm.oracles.differential_runner import run_differential_campaign

# Module-level singletons to satisfy ruff B008 and avoid Typer name collisions
ARG_LEFT_BIN = typer.Argument(..., help="Reference binary path")
ARG_RIGHT_BIN = typer.Argument(..., help="Candidate binary path")
ARG_CORPUS_DIR = typer.Argument(..., help="Corpus directory")
OPT_LEFT_LABEL = typer.Option("reference", "--left-label", help="Label for left binary")
OPT_RIGHT_LABEL = typer.Option("candidate", "--right-label", help="Label for right binary")
OPT_TIMEOUT = typer.Option(3.0, "--timeout", help="Per-seed timeout in seconds")
OPT_MAX_SEEDS = typer.Option(100, "--max-seeds", help="Maximum seeds to evaluate")
OPT_DANGER = typer.Option(False, "--dangerously-execute-created-code", help="Required opt-in to execute binaries in bwrap")
OPT_JSON = typer.Option(False, "--json", help="Emit JSON report")


def diff_oracle_command(
    left_bin: Path = ARG_LEFT_BIN,
    right_bin: Path = ARG_RIGHT_BIN,
    corpus_dir: Path = ARG_CORPUS_DIR,
    left_label: str = OPT_LEFT_LABEL,
    right_label: str = OPT_RIGHT_LABEL,
    timeout: float = OPT_TIMEOUT,
    max_seeds: int = OPT_MAX_SEEDS,
    dangerously_execute_created_code: bool = OPT_DANGER,
    as_json: bool = OPT_JSON,
) -> None:
    """
    Run a differential fuzzing campaign between two binaries.
    """
    # Security Gate
    if not dangerously_execute_created_code:
        print(
            "Error: Execution of created code is disabled. Use --dangerously-execute-created-code.",
            flush=True,
        )
        raise typer.Exit(code=2)

    # Path Verification
    for path, name in [(left_bin, "left_bin"), (right_bin, "right_bin"), (corpus_dir, "corpus_dir")]:
        if not path.exists():
            print(f"Error: {name} path does not exist: {path}", flush=True)
            raise typer.Exit(code=2)

    try:
        report = run_differential_campaign(
            left_bin=left_bin,
            right_bin=right_bin,
            corpus_dir=corpus_dir,
            left_label=left_label,
            right_label=right_label,
            timeout_secs=timeout,
            max_seeds=max_seeds,
            dangerously_execute_created_code=dangerously_execute_created_code,
        )

        if as_json:
            print(json.dumps(report.to_dict(), indent=2))
        else:
            print(report.to_markdown())

        if len(report.divergences) > 0:
            raise typer.Exit(code=1)

    except typer.Exit:
        raise
    except Exception as exc:
        print(f"An error occurred during the campaign: {exc}", flush=True)
        raise typer.Exit(code=1) from exc


def get_app() -> typer.Typer:
    app = typer.Typer()
    app.command(name="diff-oracle")(diff_oracle_command)
    return app
