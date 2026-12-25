import json
import sys
from pathlib import Path

import typer

from fuzzer_llm.benchmarks.arena_bench import (
    plan_benchmark_suite,
    run_benchmark_suite,
)

bench_app = typer.Typer(help="M253/M254 Benchmark CLI")

OPT_BENCHMARKS = typer.Option("", "--benchmarks", help="Comma-separated IDs or empty for all")
OPT_DURATION = typer.Option(5, "--duration", help="Seconds per trial")
OPT_PLAN = typer.Option(False, "--plan", help="List/plan benchmarks without executing")
OPT_DANGER = typer.Option(
    False, "--dangerously-execute-created-code", help="REQUIRED to compile and run benchmarks"
)
OPT_JSON = typer.Option(False, "--json", help="Output results as JSON")
OPT_OUT_MD = typer.Option(None, "--out-md", help="Path to save Markdown scoreboard")


@bench_app.command("bench")
def bench_command(
    benchmarks: str = OPT_BENCHMARKS,
    duration: int = OPT_DURATION,
    plan_only: bool = OPT_PLAN,
    dangerously_execute_created_code: bool = OPT_DANGER,
    as_json: bool = OPT_JSON,
    out_markdown: Path | None = OPT_OUT_MD,
) -> None:
    """Run the M253/M254 benchmark suite."""
    ids = [x.strip() for x in benchmarks.split(",") if x.strip()] or None

    if plan_only:
        plan = plan_benchmark_suite(benchmark_ids=ids, duration_secs=duration)
        if as_json:
            print(json.dumps(plan, indent=2))
        else:
            print(json.dumps(plan, indent=2))
        raise typer.Exit(code=0)

    if not dangerously_execute_created_code:
        print(
            "Refusing to compile/execute benchmark targets without "
            "--dangerously-execute-created-code (pass --plan for safe dry-run).",
            file=sys.stderr,
        )
        raise typer.Exit(code=2)

    scoreboard = run_benchmark_suite(
        benchmark_ids=ids,
        duration_secs=duration,
        dangerously_execute_created_code=True,
    )

    md_content = scoreboard.to_markdown()

    if out_markdown:
        out_markdown.write_text(md_content, encoding="utf-8")

    if as_json:
        print(json.dumps(scoreboard.to_dict(), indent=2))
    else:
        print(md_content)


if __name__ == "__main__":
    bench_app()
