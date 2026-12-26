"""Typer CLI commands for the fuzzer-llm toolkit."""

from __future__ import annotations

import json
from pathlib import Path

import typer

from fuzzer_llm.ingestion.repo_readiness import assess_repo_readiness
from fuzzer_llm.remediation.regression_synth import (
    CrashRegressionSpec,
    synthesize_regression_test,
    write_regression_test,
)
from fuzzer_llm.verification.corpus_minimizer import (
    minimize_corpus_in_bwrap,
    minimize_corpus_offline,
)
from fuzzer_llm.verification.format_seed_bank import (
    detect_formats_for_project,
    export_format_seeds,
)
from fuzzer_llm.verification.harness_grader import grade_harness_file
from fuzzer_llm.verification.stall_detector import profile_sqlite_campaign

# ---------------------------------------------------------------------------
# Module-level Typer argument / option singletons (ruff B008 clean).
# ---------------------------------------------------------------------------

ARG_HARNESS_FILE = typer.Argument(..., help="Path to the harness source file to grade.")
ARG_SQLITE_DB = typer.Argument(..., help="Path to the SQLite telemetry database.")
ARG_INPUT_DIR = typer.Argument(..., help="Directory containing the corpus to minimize.")
ARG_OUTPUT_DIR = typer.Argument(..., help="Directory where the minimized corpus will be written.")
ARG_REPO_DIR = typer.Argument(..., help="Path to the repository root to assess.")
ARG_POV_FILE = typer.Argument(..., help="Path to the proof-of-vulnerability file.")
ARG_BASELINE_DB = typer.Argument(..., help="Path to the baseline SQLite database.")
ARG_CANDIDATE_DB = typer.Argument(..., help="Path to the candidate SQLite database.")

OPT_JSON = typer.Option(False, "--json", help="Emit machine-readable JSON instead of human-readable text.")
OPT_FORMATS = typer.Option(None, "--formats", help="Comma-separated list of seed formats (e.g. png,zip).")
OPT_DETECT = typer.Option(None, "--detect", help="Repository directory to auto-detect seed formats from.")
OPT_SEEDS_OUT = typer.Option(Path("seeds"), "--out", help="Output directory for exported seeds.")
OPT_REG_OUT = typer.Option(Path("regression"), "--out", help="Output directory for regression tests.")
OPT_CAMPAIGN_ID = typer.Option(None, "--campaign-id", help="Optional campaign identifier to filter telemetry.")
OPT_BINARY = typer.Option(None, "--binary", help="Path to the fuzz binary for bwrap-based corpus minimization.")
OPT_DANGEROUSLY_EXECUTE = typer.Option(False, "--dangerously-execute-created-code", help="Allow execution of generated code.")
OPT_MAX_FILES = typer.Option(200, "--max-files", help="Max files to scan for readiness.")
OPT_CRASH_ID = typer.Option(..., "--crash-id", help="Unique identifier for the crash.")
OPT_ERROR_KIND = typer.Option(..., "--error-kind", help="Kind of error (e.g. heap-buffer-overflow).")
OPT_TARGET_FUNC = typer.Option(..., "--target-func", help="Name of the target function under test.")
OPT_LANG = typer.Option(..., "--lang", help="Target language (e.g. c, cpp, rust, go).")
OPT_MODULE = typer.Option("target", "--module", help="Module or header name.")
OPT_BASE_LABEL = typer.Option(..., "--baseline-label", help="Label for the baseline campaign.")
OPT_CAND_LABEL = typer.Option(..., "--candidate-label", help="Label for the candidate campaign.")
OPT_DIFF_OUT = typer.Option(None, "--diff-out", help="Path to write the comparison report.")

app = typer.Typer()


# ---------------------------------------------------------------------------
# 1. grade-harness
# ---------------------------------------------------------------------------


@app.command("grade-harness-v1")
def grade_harness_command(
    harness_file: Path = ARG_HARNESS_FILE,
    json_mode: bool = OPT_JSON,
) -> None:
    """Grade a harness file and print the report."""
    try:
        report = grade_harness_file(harness_file)
        if json_mode:
            typer.echo(json.dumps(report.to_dict(), indent=2))
        else:
            typer.echo(report.to_markdown())
    except Exception as exc:
        typer.echo(f"Error grading harness: {exc}", err=True)
        raise typer.Exit(code=1) from None


# ---------------------------------------------------------------------------
# 2. seed-bank
# ---------------------------------------------------------------------------


@app.command("seed-bank")
def seed_bank_command(
    formats: str | None = OPT_FORMATS,
    detect: Path | None = OPT_DETECT,
    out: Path = OPT_SEEDS_OUT,
    json_mode: bool = OPT_JSON,
) -> None:
    """Export seed files for the requested formats."""
    if formats is None and detect is None:
        typer.echo("Error: provide --formats or --detect.", err=True)
        raise typer.Exit(code=2) from None

    try:
        if formats:
            fmt_list = [f.strip() for f in formats.split(",") if f.strip()]
        else:
            fmt_list = detect_formats_for_project(detect)  # type: ignore[arg-type]

        written = export_format_seeds(fmt_list, out)  # type: ignore[arg-type]

        if json_mode:
            typer.echo(json.dumps({"formats": fmt_list, "written": [str(p) for p in written]}, indent=2))
        else:
            typer.echo(f"Exported {len(written)} seeds in formats {fmt_list} to {out}")
    except Exception as exc:
        typer.echo(f"Error exporting seeds: {exc}", err=True)
        raise typer.Exit(code=1) from None


# ---------------------------------------------------------------------------
# 3. campaign-health
# ---------------------------------------------------------------------------


@app.command("campaign-health")
def campaign_health_command(
    sqlite_db: Path = ARG_SQLITE_DB,
    campaign_id: str | None = OPT_CAMPAIGN_ID,
    json_mode: bool = OPT_JSON,
) -> None:
    """Profile a SQLite telemetry campaign and report health."""
    try:
        report = profile_sqlite_campaign(sqlite_db, campaign_id=campaign_id)
        if json_mode:
            typer.echo(json.dumps(report.to_dict(), indent=2))
        else:
            typer.echo(report.to_markdown())
    except Exception as exc:
        typer.echo(f"Error profiling campaign: {exc}", err=True)
        raise typer.Exit(code=1) from None


# ---------------------------------------------------------------------------
# 4. minimize-corpus
# ---------------------------------------------------------------------------


@app.command("minimize-corpus")
def minimize_corpus_command(
    input_dir: Path = ARG_INPUT_DIR,
    output_dir: Path = ARG_OUTPUT_DIR,
    binary: Path | None = OPT_BINARY,
    dangerously_execute: bool = OPT_DANGEROUSLY_EXECUTE,
    json_mode: bool = OPT_JSON,
) -> None:
    """Minimize a corpus either offline (SimHash) or via bwrap execution."""
    try:
        if binary is not None:
            if not dangerously_execute:
                typer.echo("Error: --binary mode requires --dangerously-execute-created-code.", err=True)
                raise typer.Exit(code=2) from None
            stats = minimize_corpus_in_bwrap(
                binary, input_dir, output_dir, dangerously_execute_created_code=True
            )
        else:
            stats = minimize_corpus_offline(input_dir, output_dir)

        if json_mode:
            typer.echo(json.dumps(stats.to_dict(), indent=2))
        else:
            typer.echo(stats.to_markdown())
    except typer.Exit:
        raise
    except Exception as exc:
        typer.echo(f"Error minimizing corpus: {exc}", err=True)
        raise typer.Exit(code=1) from None


# ---------------------------------------------------------------------------
# 5. readiness
# ---------------------------------------------------------------------------


@app.command("readiness")
def readiness_command(
    repo_dir: Path = ARG_REPO_DIR,
    max_files: int = OPT_MAX_FILES,
    json_mode: bool = OPT_JSON,
) -> None:
    """Assess repository readiness for fuzzing."""
    try:
        report = assess_repo_readiness(repo_dir, max_files=max_files)
        if json_mode:
            typer.echo(json.dumps(report.to_dict(), indent=2))
        else:
            typer.echo(report.to_markdown())
    except Exception as exc:
        typer.echo(f"Error assessing readiness: {exc}", err=True)
        raise typer.Exit(code=1) from None


# ---------------------------------------------------------------------------
# 6. synth-regression
# ---------------------------------------------------------------------------


@app.command("synth-regression")
def synth_regression_command(
    pov_file: Path = ARG_POV_FILE,
    crash_id: str = OPT_CRASH_ID,
    error_kind: str = OPT_ERROR_KIND,
    target_func: str = OPT_TARGET_FUNC,
    lang: str = OPT_LANG,
    module_or_header: str = OPT_MODULE,
    out: Path = OPT_REG_OUT,
    json_mode: bool = OPT_JSON,
) -> None:
    """Synthesize a regression test from a proof-of-vulnerability file."""
    try:
        pov_bytes = pov_file.read_bytes()
        spec = CrashRegressionSpec(
            crash_id=crash_id,
            error_kind=error_kind,
            target_func=target_func,
            language=lang,  # type: ignore[arg-type]
            pov_bytes=pov_bytes,
            module_or_header=module_or_header,
        )
        artifact = synthesize_regression_test(spec)
        written_path = write_regression_test(artifact, out)

        if json_mode:
            typer.echo(json.dumps({**artifact.to_dict(), "written": str(written_path)}, indent=2))
        else:
            typer.echo(f"Synthesized regression test: {artifact.filename} -> {written_path}")
    except Exception as exc:
        typer.echo(f"Error synthesizing regression: {exc}", err=True)
        raise typer.Exit(code=1) from None


# ---------------------------------------------------------------------------
# 7. compare-db
# ---------------------------------------------------------------------------


@app.command("compare-db")
def compare_db_command(
    baseline_db: Path = ARG_BASELINE_DB,
    candidate_db: Path = ARG_CANDIDATE_DB,
    baseline_label: str = OPT_BASE_LABEL,
    candidate_label: str = OPT_CAND_LABEL,
    out: Path | None = OPT_DIFF_OUT,
    json_mode: bool = OPT_JSON,
) -> None:
    """Compare two campaign databases."""
    from fuzzer_llm.verification.campaign_compare import (
        compare_campaigns,
        write_campaign_diff_report,
    )

    try:
        report = compare_campaigns(
            baseline_db,
            candidate_db,
            baseline_label=baseline_label,
            candidate_label=candidate_label,
        )
        if out:
            write_campaign_diff_report(report, out)

        if json_mode:
            typer.echo(json.dumps(report.to_dict(), indent=2))
        else:
            typer.echo(report.to_markdown())
    except Exception as exc:
        typer.echo(f"Error comparing databases: {exc}", err=True)
        raise typer.Exit(code=1) from None


if __name__ == "__main__":
    app()
