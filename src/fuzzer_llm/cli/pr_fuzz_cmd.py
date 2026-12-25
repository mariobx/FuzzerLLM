import json
from pathlib import Path

import typer

from fuzzer_llm.ingestion.pr_diff_fuzzer import (
    plan_pr_fuzzing,
    plan_pr_fuzzing_from_git,
)

app = typer.Typer(help="PR Diff Fuzzing CLI")

ARG_SOURCE_ROOT = typer.Argument(Path("."), help="Repository root directory.")
OPT_BASE = typer.Option("HEAD~1", "--base", help="Base git revision.")
OPT_HEAD = typer.Option("HEAD", "--head", help="Head git revision.")
OPT_DIFF_FILE = typer.Option(None, "--diff-file", help="Optional unified diff file instead of running git diff.")
OPT_OUT = typer.Option(None, "--out", help="Optional directory to write pr_fuzz_plan.json and pr_fuzz_plan.md.")
OPT_JSON = typer.Option(False, "--json-output", help="Print JSON plan to stdout.")


@app.command("pr-fuzz")
def pr_fuzz_command(
    source_root: Path = ARG_SOURCE_ROOT,
    base: str = OPT_BASE,
    head: str = OPT_HEAD,
    diff_file: Path | None = OPT_DIFF_FILE,
    out: Path | None = OPT_OUT,
    json_output: bool = OPT_JSON,
) -> None:
    """
    Analyze a PR diff to generate a fuzzing plan.
    """
    if diff_file is not None:
        diff_text = diff_file.read_text(encoding="utf-8")
        plan = plan_pr_fuzzing(
            source_root=source_root,
            diff_text=diff_text,
            base_ref=base,
            head_ref=head,
        )
    else:
        plan = plan_pr_fuzzing_from_git(
            source_root=source_root,
            base_ref=base,
            head_ref=head,
        )

    if out is not None:
        out.mkdir(parents=True, exist_ok=True)
        json_path = out / "pr_fuzz_plan.json"
        md_path = out / "pr_fuzz_plan.md"

        with json_path.open("w", encoding="utf-8") as f:
            json.dump(plan.to_dict(), f, indent=2)

        md_path.write_text(plan.to_markdown(), encoding="utf-8")

    if json_output:
        print(json.dumps(plan.to_dict(), indent=2))
    else:
        print(plan.to_markdown())


if __name__ == "__main__":
    app()
