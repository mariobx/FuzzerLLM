import json
from pathlib import Path
from typing import Any

import typer

from fuzzer_llm.ingestion.api_surface_diff import analyze_unified_diff
from fuzzer_llm.verification.bandit_scheduler import TargetTelemetryState, allocate_bandit_cores
from fuzzer_llm.verification.corpus_profiler import profile_corpus_directory
from fuzzer_llm.verification.cov_merger import LaneCoverageInput, merge_ensemble_coverage, parse_lcov_to_units
from fuzzer_llm.verification.coverage_velocity import CoverageSample, analyze_coverage_velocity
from fuzzer_llm.verification.crash_bisector import plan_git_bisect, run_git_bisect_in_bwrap

app = typer.Typer(help="M305 Extra Operations CLI")

ARG_CORPUS_DIR = typer.Argument(..., help="Directory containing the seed corpus")
ARG_DIFF_FILE = typer.Argument(..., help="Path to the unified diff file")
ARG_TARGETS_JSON = typer.Argument(..., help="JSON file containing TargetTelemetryState list")
ARG_SAMPLES_JSON = typer.Argument(..., help="JSON file containing CoverageSample list")
ARG_LCOV_FILES = typer.Argument(..., help="Paths to lcov files, one per coverage lane")
ARG_REPO_DIR = typer.Argument(..., help="Path to the git repository")

OPT_JSON = typer.Option(False, "--json", help="Output results in JSON format")
OPT_TOTAL_CORES = typer.Option(16, "--total-cores", help="Total cores for bandit allocation")
OPT_TOTAL_ROUNDS = typer.Option(10, "--total-rounds", help="Total rounds for bandit allocation")
OPT_GOOD_REF = typer.Option("HEAD", "--good-ref", help="The last known good commit/ref")
OPT_BAD_REF = typer.Option("HEAD", "--bad-ref", help="The first known bad commit/ref")
OPT_SOURCE_FILE = typer.Option("src/main.c", "--source-file", help="Relative path to source file for bisect")
OPT_POV_FILE = typer.Option(Path("pov.bin"), "--pov-file", help="Path to the POV file")
OPT_LIVE = typer.Option(False, "--live", help="Run live bisect in bwrap")
OPT_DANGEROUS = typer.Option(False, "--dangerously-execute-created-code", help="Allow execution of generated code")


def _print_report(report: Any, json_mode: bool) -> None:
    try:
        if json_mode:
            if hasattr(report, "to_dict"):
                print(json.dumps(report.to_dict(), indent=2))
            else:
                print(json.dumps(report, indent=2))
        else:
            if hasattr(report, "to_markdown"):
                print(report.to_markdown())
            else:
                print(str(report))
    except Exception as exc:
        typer.echo(f"Error formatting report: {exc}", err=True)
        raise typer.Exit(code=1) from exc


@app.command()
def profile_corpus_command(
    corpus_dir: Path = ARG_CORPUS_DIR,
    json_output: bool = OPT_JSON,
) -> None:
    """Profile a seed corpus for entropy and distribution."""
    try:
        report = profile_corpus_directory(corpus_dir)
        _print_report(report, json_output)
    except typer.Exit:
        raise
    except Exception as exc:
        typer.echo(f"Profiling failed: {exc}", err=True)
        raise typer.Exit(code=1) from exc


@app.command()
def pr_surface_command(
    diff_file: Path = ARG_DIFF_FILE,
    json_output: bool = OPT_JSON,
) -> None:
    """Analyze a unified diff for API surface changes and risk."""
    try:
        diff_text = diff_file.read_text(encoding="utf-8", errors="replace")
        report = analyze_unified_diff(diff_text)
        _print_report(report, json_output)
    except typer.Exit:
        raise
    except Exception as exc:
        typer.echo(f"Diff analysis failed: {exc}", err=True)
        raise typer.Exit(code=1) from exc


@app.command()
def bandit_plan_command(
    targets_json: Path = ARG_TARGETS_JSON,
    total_cores: int = OPT_TOTAL_CORES,
    total_rounds: int = OPT_TOTAL_ROUNDS,
    json_output: bool = OPT_JSON,
) -> None:
    """Allocate bandit cores based on target telemetry."""
    try:
        raw = targets_json.read_text(encoding="utf-8", errors="replace")
        data = json.loads(raw)
        if isinstance(data, dict):
            records = data.get("targets", [])
        else:
            records = data
        states: list[TargetTelemetryState] = []
        for rec in records:
            states.append(
                TargetTelemetryState(
                    target_id=str(rec.get("target_id", "unknown")),
                    current_cores=int(rec.get("current_cores", 1)),
                    execs_total=int(rec.get("execs_total", 0)),
                    execs_per_sec=float(rec.get("execs_per_sec", 0.0)),
                    cov_edges=int(rec.get("cov_edges", 0)),
                    recent_edge_gain=int(rec.get("recent_edge_gain", 0)),
                    plateau_secs=float(rec.get("plateau_secs", 0.0)),
                    crashes_found=int(rec.get("crashes_found", 0)),
                    static_roi_score=float(rec.get("static_roi_score", 1.0)),
                    pulls=int(rec.get("pulls", 1)),
                )
            )
        report = allocate_bandit_cores(states, total_cores=total_cores, total_rounds=total_rounds)
        _print_report(report, json_output)
    except typer.Exit:
        raise
    except Exception as exc:
        typer.echo(f"Bandit planning failed: {exc}", err=True)
        raise typer.Exit(code=1) from exc


@app.command()
def bisect_crash_command(
    repo_dir: Path = ARG_REPO_DIR,
    good_ref: str = OPT_GOOD_REF,
    bad_ref: str = OPT_BAD_REF,
    source_file: str = OPT_SOURCE_FILE,
    pov_file: Path = OPT_POV_FILE,
    live: bool = OPT_LIVE,
    dangerously_execute_created_code: bool = OPT_DANGEROUS,
    json_output: bool = OPT_JSON,
) -> None:
    """Plan or execute a git bisect to find a crash culprit."""
    try:
        if live and not dangerously_execute_created_code:
            typer.echo(
                "Live bisect requires --dangerously-execute-created-code to proceed.",
                err=True,
            )
            raise typer.Exit(code=2)

        if live:
            report = run_git_bisect_in_bwrap(
                repo_dir=repo_dir,
                good_ref=good_ref,
                bad_ref=bad_ref,
                source_file_rel=source_file,
                pov_bytes=pov_file.read_bytes(),
                work_dir=repo_dir / ".fuzzerllm_bisect_tmp",
                dangerously_execute_created_code=True,
            )
        else:
            report = plan_git_bisect(
                repo_dir=repo_dir,
                good_ref=good_ref,
                bad_ref=bad_ref,
                build_cmd=f"clang -fsanitize=address -g -O1 {source_file} -o target",
                run_binary_rel="target",
                pov_path=pov_file,
            )
        _print_report(report, json_output)
    except typer.Exit:
        raise
    except Exception as exc:
        typer.echo(f"Bisect operation failed: {exc}", err=True)
        raise typer.Exit(code=1) from exc


@app.command()
def cov_velocity_command(
    samples_json: Path = ARG_SAMPLES_JSON,
    json_output: bool = OPT_JSON,
) -> None:
    """Analyze coverage velocity from a series of samples."""
    try:
        raw = samples_json.read_text(encoding="utf-8", errors="replace")
        data = json.loads(raw)
        if isinstance(data, dict):
            records = data.get("samples", [])
        else:
            records = data
        samples: list[CoverageSample] = [
            CoverageSample(
                elapsed_secs=float(rec["elapsed_secs"]),
                total_execs=int(rec["total_execs"]),
                cov_edges=int(rec["cov_edges"]),
            )
            for rec in records
        ]
        report = analyze_coverage_velocity(samples)
        _print_report(report, json_output)
    except typer.Exit:
        raise
    except Exception as exc:
        typer.echo(f"Coverage velocity analysis failed: {exc}", err=True)
        raise typer.Exit(code=1) from exc


@app.command()
def merge_cov_command(
    lcov_files: list[Path] = ARG_LCOV_FILES,
    json_output: bool = OPT_JSON,
) -> None:
    """Merge ensemble coverage from multiple lcov files."""
    try:
        lanes: list[LaneCoverageInput] = []
        for path in lcov_files:
            covered, total = parse_lcov_to_units(path.read_text(encoding="utf-8", errors="replace"))
            lanes.append(
                LaneCoverageInput(
                    lane_id=path.stem,
                    engine="llvm",
                    sanitizer="asan",
                    covered_units=covered,
                    total_units=total,
                )
            )
        report = merge_ensemble_coverage(lanes)
        _print_report(report, json_output)
    except typer.Exit:
        raise
    except Exception as exc:
        typer.echo(f"Coverage merge failed: {exc}", err=True)
        raise typer.Exit(code=1) from exc


if __name__ == "__main__":
    app()
