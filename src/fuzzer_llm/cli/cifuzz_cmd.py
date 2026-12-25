import json
from pathlib import Path

import typer

from fuzzer_llm.export.cifuzz_workflow import (
    CiFuzzConfig,
    render_cifuzz_workflow,
    write_cifuzz_workflow,
)

OPT_REPO_ROOT = typer.Argument(Path("."), help="Repository root")
OPT_BRANCH = typer.Option("main", "--branch", help="The default branch for the workflow")
OPT_DURATION = typer.Option(300, "--duration", help="Fuzzing duration in seconds")
OPT_WORKERS = typer.Option(2, "--workers", help="Number of parallel workers")
OPT_LANGUAGES = typer.Option(
    "python,c", "--languages", help="Comma-separated list of languages"
)
OPT_FILENAME = typer.Option(
    "fuzzerllm-cifuzz.yml", "--filename", help="Target filename for the workflow"
)
OPT_SARIF = typer.Option(True, "--upload-sarif/--no-upload-sarif", help="Upload SARIF results")
OPT_DRY_RUN = typer.Option(False, "--dry-run", help="Print YAML/JSON without writing to disk")
OPT_JSON = typer.Option(False, "--json", help="Output result as JSON")


def cifuzz_command(
    repo_root: Path = OPT_REPO_ROOT,
    branch: str = OPT_BRANCH,
    duration: int = OPT_DURATION,
    workers: int = OPT_WORKERS,
    languages: str = OPT_LANGUAGES,
    filename: str = OPT_FILENAME,
    upload_sarif: bool = OPT_SARIF,
    dry_run: bool = OPT_DRY_RUN,
    as_json: bool = OPT_JSON,
) -> None:
    """
    Generate and install the CIFuzz GitHub Actions workflow.
    """
    langs = [x.strip() for x in languages.split(",") if x.strip()] or ["python", "c"]

    cfg = CiFuzzConfig(
        default_branch=branch,
        fuzz_duration_secs=duration,
        workers=workers,
        languages=langs,
        upload_sarif=upload_sarif,
    )

    try:
        if dry_run:
            yaml_content = render_cifuzz_workflow(cfg)
            out_path = repo_root / ".github" / "workflows" / filename
            result = {
                "workflow_path": str(out_path),
                "yaml": yaml_content,
                "written": False,
            }
        else:
            out_path = write_cifuzz_workflow(repo_root, cfg, filename=filename)
            result = {
                "workflow_path": str(out_path),
                "yaml": render_cifuzz_workflow(cfg),
                "written": True,
            }

        if as_json:
            typer.echo(json.dumps(result))
        elif dry_run:
            typer.echo(yaml_content)
        else:
            typer.echo(f"Wrote CIFuzz workflow to {out_path}")

    except ValueError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(code=2) from None
    except Exception as exc:
        typer.echo(f"unexpected error: {exc}", err=True)
        raise typer.Exit(code=1) from None
