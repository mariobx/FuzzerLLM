import json
import sys
from pathlib import Path

import typer

from fuzzer_llm.benchmarks.seed_ablation_bench import run_checksum_ablation_bench
from fuzzer_llm.verification.aflpp_ensemble_planner import plan_aflpp_ensemble

app = typer.Typer()

# Constants for Ruff B008 compliance
ARG_TARGET_NAME = typer.Argument(..., help="Name of the target to plan for.")
OPT_CORES = typer.Option(4, "--cores", help="Number of cores to allocate.")
OPT_SYNC_DIR = typer.Option("./afl-out", "--sync-dir", help="Directory for AFL sync.")
OPT_INPUT_DIR = typer.Option("./seeds", "--input-dir", help="Directory containing seeds.")
OPT_CMPLOG = typer.Option(True, "--has-cmplog", help="Whether to use cmplog binary.")
OPT_ASAN = typer.Option(True, "--has-asan", help="Whether to use ASAN binary.")
OPT_UBSAN = typer.Option(False, "--has-ubsan", help="Whether to use UBSAN binary.")
OPT_SCRIPT_OUT = typer.Option(None, "--script-out", help="Path to write the shell script.")
OPT_JSON = typer.Option(False, "--json", help="Output result as JSON.")

OPT_MAX_RUNS = typer.Option(20000, "--max-runs", help="Maximum executions per arm.")
OPT_TIMEOUT = typer.Option(15.0, "--timeout", help="Timeout in seconds per execution.")
OPT_DANGER = typer.Option(False, "--dangerously-execute-created-code", help="Allow execution of generated code.")


@app.command("aflpp-plan")
def aflpp_plan_command(
    target_name: str = ARG_TARGET_NAME,
    cores: int = OPT_CORES,
    sync_dir: str = OPT_SYNC_DIR,
    input_dir: str = OPT_INPUT_DIR,
    has_cmplog: bool = OPT_CMPLOG,
    has_asan: bool = OPT_ASAN,
    has_ubsan: bool = OPT_UBSAN,
    script_out: Path | None = OPT_SCRIPT_OUT,
    json_output: bool = OPT_JSON,
):
    """Generate an AFL++ ensemble execution plan."""
    try:
        plan = plan_aflpp_ensemble(
            target_name,
            total_cores=cores,
            sync_dir=sync_dir,
            input_dir=input_dir,
            cmplog_binary_path=None if not has_cmplog else "./cmplog",
            asan_binary_path=None if not has_asan else "./asan",
            ubsan_binary_path=None if not has_ubsan else "./ubsan",
        )
        if script_out:
            script_out.write_text(plan.to_shell_script())

        if json_output:
            print(json.dumps(plan.to_dict(), indent=2))
        else:
            print(plan.to_markdown())
    except typer.Exit:
        raise
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        raise typer.Exit(code=1) from exc


@app.command("ablation-bench")
def ablation_bench_command(
    max_runs: int = OPT_MAX_RUNS,
    timeout_secs: float = OPT_TIMEOUT,
    dangerously_execute_created_code: bool = OPT_DANGER,
    json_output: bool = OPT_JSON,
):
    """Run ablation benchmark to compare different fuzzing configurations."""
    try:
        if not dangerously_execute_created_code:
            print("Refusing to execute live ablation benchmark without --dangerously-execute-created-code.")
            raise typer.Exit(code=2)

        rep = run_checksum_ablation_bench(
            max_runs=max_runs,
            timeout_secs=timeout_secs,
            dangerously_execute_created_code=True,
        )

        if json_output:
            print(json.dumps(rep.to_dict(), indent=2))
        else:
            print(rep.to_markdown())
    except typer.Exit:
        raise
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        raise typer.Exit(code=1) from exc


if __name__ == "__main__":
    app()
