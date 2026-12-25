import json
import sys
from pathlib import Path

import typer

from fuzzer_llm.ingestion.target_roi_scorer import score_repository_roi, score_source_file_roi
from fuzzer_llm.verification.harness_ab_bench import run_harness_ab_in_bwrap
from fuzzer_llm.verification.llvm_cov_diff import diff_lcov_reports
from fuzzer_llm.verification.structure_aware_mutator import mutate_corpus_directory

app = typer.Typer()

ARG_TARGET_PATH = typer.Argument(help="Path to the target repository or source file.")
ARG_BASELINE_LCOV = typer.Argument(help="Path to the baseline LCOV file.")
ARG_CANDIDATE_LCOV = typer.Argument(help="Path to the candidate LCOV file.")
ARG_CORPUS_DIR = typer.Argument(help="Directory containing the seed corpus.")
ARG_BASELINE_SRC = typer.Argument(help="Path to the baseline source code.")
ARG_CANDIDATE_SRC = typer.Argument(help="Path to the candidate source code.")

OPT_JSON = typer.Option(False, "--json", help="Output results in JSON format.")
OPT_OUT_DIR = typer.Option(Path("mutants"), "--out-dir", help="Directory to save mutated seeds.")
OPT_MAX_MUTANTS = typer.Option(16, "--max-mutants", help="Maximum mutants per seed.")
OPT_MAX_RUNS = typer.Option(2000, "--max-runs", help="Maximum number of harness executions.")
OPT_DANGEROUS = typer.Option(False, "--dangerously-execute-created-code", help="Allow execution of generated code.")

@app.command()
def score_roi_command(
    target_path: Path = ARG_TARGET_PATH,
    json_output: bool = OPT_JSON
) -> None:
    """Score the ROI of a repository or a single source file."""
    try:
        if target_path.is_dir():
            report = score_repository_roi(target_path)
        else:
            content = target_path.read_text(encoding="utf-8", errors="replace")
            report = score_source_file_roi(content, file_path=str(target_path))

        if json_output:
            print(json.dumps(report.to_dict(), indent=2))
        else:
            if hasattr(report, "to_markdown"):
                print(report.to_markdown())
            else:
                print(report)
    except typer.Exit:
        raise
    except Exception as exc:
        raise typer.Exit(code=1) from exc

@app.command()
def diff_lcov_command(
    baseline_lcov: Path = ARG_BASELINE_LCOV,
    candidate_lcov: Path = ARG_CANDIDATE_LCOV,
    json_output: bool = OPT_JSON
) -> None:
    """Compare two LCOV coverage reports."""
    try:
        base_text = baseline_lcov.read_text(encoding="utf-8", errors="replace")
        cand_text = candidate_lcov.read_text(encoding="utf-8", errors="replace")
        
        report = diff_lcov_reports(
            base_text,
            cand_text,
            baseline_label=baseline_lcov.stem,
            candidate_label=candidate_lcov.stem
        )

        if json_output:
            print(json.dumps(report.to_dict(), indent=2))
        else:
            print(report.to_markdown())
    except typer.Exit:
        raise
    except Exception as exc:
        raise typer.Exit(code=1) from exc

@app.command()
def mutate_corpus_command(
    corpus_dir: Path = ARG_CORPUS_DIR,
    out_dir: Path = OPT_OUT_DIR,
    max_mutants_per_seed: int = OPT_MAX_MUTANTS,
    json_output: bool = OPT_JSON
) -> None:
    """Generate mutants from a corpus directory using structure-aware mutation."""
    try:
        result = mutate_corpus_directory(
            corpus_dir, 
            out_dir, 
            max_mutants_per_seed=max_mutants_per_seed
        )
        if json_output:
            print(json.dumps(result, indent=2))
        else:
            print(f"Mutation complete. Result: {result}")
    except typer.Exit:
        raise
    except Exception as exc:
        raise typer.Exit(code=1) from exc

@app.command()
def ab_bench_command(
    baseline_source: Path = ARG_BASELINE_SRC,
    candidate_source: Path = ARG_CANDIDATE_SRC,
    max_runs: int = OPT_MAX_RUNS,
    dangerously_execute_created_code: bool = OPT_DANGEROUS,
    json_output: bool = OPT_JSON
) -> None:
    """A/B benchmark baseline vs candidate source code."""
    try:
        if not dangerously_execute_created_code:
            print(
                "Error: Execution of generated code is disabled. "
                "Use --dangerously-execute-created-code to enable.",
                file=sys.stderr
            )
            raise typer.Exit(code=2)

        report = run_harness_ab_in_bwrap(
            baseline_source,
            candidate_source,
            max_runs=max_runs,
            dangerously_execute_created_code=True
        )

        if json_output:
            print(json.dumps(report.to_dict(), indent=2))
        else:
            print(report.to_markdown())
    except typer.Exit:
        raise
    except Exception as exc:
        raise typer.Exit(code=1) from exc

if __name__ == "__main__":
    app()
