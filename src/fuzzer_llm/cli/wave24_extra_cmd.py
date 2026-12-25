"""Wave 24 extra CLI commands: oss-fuzz-pack, branch-seeds, operator-bandit, sarif-pr-comment."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import typer

from fuzzer_llm.export.oss_fuzz_dockerfile_synth import (
    OssFuzzProjectSpec,
    synthesize_oss_fuzz_pack,
)
from fuzzer_llm.export.sarif_to_pr_comment import format_sarif_pr_comment
from fuzzer_llm.verification.branch_magic_extractor import (
    analyze_directory_for_branch_seeds,
    analyze_source_for_branch_seeds,
)
from fuzzer_llm.verification.mutation_feedback_scheduler import MutationOperatorScheduler

# Module-level option/argument constants (Ruff B008 compliance)
PROJECT_NAME_OPT = typer.Option(..., "--project-name", "-p", help="OSS-Fuzz project name.")
LANGUAGE_OPT = typer.Option("c", "--language", "-l", help="Target language.")
REPO_URL_OPT = typer.Option(
    "https://github.com/example/target", "--repo-url", "-r", help="Repository URL."
)
CONTACT_OPT = typer.Option("security@example.com", "--contact", help="Primary contact email.")
OUT_DIR_OPT = typer.Option(None, "--out-dir", "-o", help="Output directory.")
JSON_OUTPUT_OPT = typer.Option(False, "--json", help="Emit JSON output.")
TARGET_PATH_ARG = typer.Argument(..., help="Target file or directory path.")
OUTCOMES_JSON_OPT = typer.Option(None, "--outcomes-json", help="Path to outcomes JSON file.")
ALGORITHM_OPT = typer.Option("exp3", "--algorithm", help="Scheduler algorithm (exp3|ucb1).")
DEMO_OPT = typer.Option(False, "--demo", help="Use built-in demo outcomes.")
SARIF_FILE_ARG = typer.Argument(..., help="Path to SARIF 2.1.0 JSON file.")
SLA_VERDICT_OPT = typer.Option(None, "--sla-verdict", help="SLA verdict string.")
COVERAGE_DELTA_OPT = typer.Option(None, "--coverage-delta", help="Coverage delta percentage.")
REPRO_COMMAND_OPT = typer.Option("", "--repro-command", help="Repro command string.")
OUT_MD_OPT = typer.Option(None, "--out-md", help="Write markdown to this path.")


def oss_fuzz_pack_command(
    project_name: str = PROJECT_NAME_OPT,
    language: str = LANGUAGE_OPT,
    repo_url: str = REPO_URL_OPT,
    contact: str = CONTACT_OPT,
    out_dir: Path | None = OUT_DIR_OPT,
    json_output: bool = JSON_OUTPUT_OPT,
) -> None:
    """Synthesize an OSS-Fuzz project pack (Dockerfile + project.yaml)."""
    try:
        spec = OssFuzzProjectSpec(
            project_name=project_name,
            language=language,  # type: ignore[arg-type]
            repo_url=repo_url,
            primary_contact=contact,
        )
        pack = synthesize_oss_fuzz_pack(spec)
        if out_dir is not None:
            pack.write(out_dir)
        if json_output:
            typer.echo(json.dumps(pack.to_dict(), indent=2))
        else:
            typer.echo(pack.dockerfile + "\n---\n" + pack.project_yaml)
    except typer.Exit:
        raise
    except Exception as exc:
        raise typer.Exit(code=1) from exc


def branch_seeds_command(
    target_path: Path = TARGET_PATH_ARG,
    out_dir: Path | None = OUT_DIR_OPT,
    json_output: bool = JSON_OUTPUT_OPT,
) -> None:
    """Analyze source for branch constraints and synthesize seeds."""
    try:
        if target_path.is_dir():
            report = analyze_directory_for_branch_seeds(target_path)
        else:
            text = target_path.read_text(encoding="utf-8")
            report = analyze_source_for_branch_seeds(text, file_path=str(target_path))
        if out_dir is not None:
            report.write_artifacts(out_dir)
        if json_output:
            typer.echo(json.dumps(report.to_dict(), indent=2))
        else:
            typer.echo(report.to_markdown())
    except typer.Exit:
        raise
    except Exception as exc:
        raise typer.Exit(code=1) from exc


def operator_bandit_command(
    outcomes_json: Path | None = OUTCOMES_JSON_OPT,
    algorithm: str = ALGORITHM_OPT,
    demo: bool = DEMO_OPT,
    json_output: bool = JSON_OUTPUT_OPT,
) -> None:
    """Feed mutation outcomes into the operator scheduler and print a snapshot."""
    try:
        scheduler = MutationOperatorScheduler(algorithm=algorithm)  # type: ignore[arg-type]
        records: list[dict[str, Any]] = []
        if demo:
            records = [
                {"operator": "custom_mutator", "new_edges": 5, "new_features": 10, "new_crashes": 1},
                {"operator": "bitflip", "new_edges": 2, "new_features": 3, "new_crashes": 0},
                {"operator": "splice", "new_edges": 8, "new_features": 4, "new_crashes": 2},
            ]
        elif outcomes_json is not None:
            records = json.loads(outcomes_json.read_text(encoding="utf-8"))
        for rec in records:
            scheduler.record_outcome(
                rec["operator"],
                new_edges=rec.get("new_edges", 0),
                new_features=rec.get("new_features", 0),
                new_crashes=rec.get("new_crashes", 0),
            )
        snapshot = scheduler.snapshot()
        if json_output:
            typer.echo(json.dumps(snapshot.to_dict(), indent=2))
        else:
            typer.echo(snapshot.to_markdown())
    except typer.Exit:
        raise
    except Exception as exc:
        raise typer.Exit(code=1) from exc


def sarif_pr_comment_command(
    sarif_file: Path = SARIF_FILE_ARG,
    sla_verdict: str | None = SLA_VERDICT_OPT,
    coverage_delta: float | None = COVERAGE_DELTA_OPT,
    repro_command: str = REPRO_COMMAND_OPT,
    out_md: Path | None = OUT_MD_OPT,
    json_output: bool = JSON_OUTPUT_OPT,
) -> None:
    """Format a SARIF file into a PR comment report."""
    try:
        sarif: dict[str, Any] = json.loads(sarif_file.read_text(encoding="utf-8"))
        rep = format_sarif_pr_comment(
            sarif,
            sla_verdict=sla_verdict,
            coverage_delta_pct=coverage_delta,
            repro_command=repro_command,
        )
        if out_md is not None:
            out_md.write_text(rep.markdown, encoding="utf-8")
        if json_output:
            typer.echo(json.dumps(rep.to_dict(), indent=2))
        else:
            typer.echo(rep.markdown)
    except typer.Exit:
        raise
    except Exception as exc:
        raise typer.Exit(code=1) from exc
