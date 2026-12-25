"""`fuzzerllm patch` CLI: verify a candidate C/C++ patch against a crashing PoV.

This command is part of the M237 PoV Patch Verification workflow. It applies a
unified diff to the target source, recompiles inside a bubblewrap sandbox, and
re-runs the PoV (plus optional benign regression inputs) to decide whether the
patch truly remediates the crash.
"""

from __future__ import annotations

import json
from pathlib import Path

import typer

from fuzzer_llm.remediation.patch_verifier import (
    PatchVerificationResult,
    export_remediation_report,
    verify_c_patch_against_pov,
)

app = typer.Typer(
    name="patch",
    help="Verify a candidate patch against a crashing PoV (M237 remediation).",
    add_completion=False,
    context_settings={"help_option_names": ["-h", "--help"]},
)

# Module-level Argument/Option singletons (avoids B008 function-call-in-default).
SOURCE_DIR_ARG = typer.Argument(
    ...,
    help="Path to the repository / source directory containing the harness.",
    exists=True,
    file_okay=False,
    dir_okay=True,
    readable=True,
    resolve_path=True,
)
HARNESS_OPT = typer.Option(
    ...,
    "--harness",
    help="Relative path (inside source_dir) of the C/C++ harness file.",
)
POV_OPT = typer.Option(
    ...,
    "--pov",
    help="Path to the crashing PoV input file.",
    exists=True,
    file_okay=True,
    dir_okay=False,
    readable=True,
    resolve_path=True,
)
DIFF_OPT = typer.Option(
    ...,
    "--diff",
    help="Path to a unified diff (.patch) file to verify.",
    exists=True,
    file_okay=True,
    dir_okay=False,
    readable=True,
    resolve_path=True,
)
OUT_OPT = typer.Option(
    Path("remediation_out"),
    "--out",
    help="Output directory for JSON + Markdown remediation reports.",
    file_okay=False,
    dir_okay=True,
)
CRASH_ID_OPT = typer.Option(
    "crash",
    "--crash-id",
    help="Crash identifier used when naming exported report files.",
)
REGRESSION_OPT = typer.Option(
    None,
    "--regression",
    help="Optional benign input path; repeat for multiple regression inputs.",
    exists=True,
    file_okay=True,
    dir_okay=False,
    readable=True,
    resolve_path=True,
)
DANGEROUS_OPT = typer.Option(
    False,
    "--dangerously-execute-created-code",
    help=(
        "HARD GATE: acknowledge that patch verification compiles and executes "
        "target code inside bwrap. Required to run."
    ),
)
JSON_OUTPUT_OPT = typer.Option(
    False,
    "--json-output",
    help="Print the raw JSON summary to stdout instead of the human summary.",
)


def _emit_json_summary(
    result: PatchVerificationResult,
    json_path: Path,
    markdown_path: Path,
) -> None:
    """Print the machine-readable JSON summary to stdout."""
    payload = result.to_dict()
    payload["report_json"] = str(json_path)
    payload["report_markdown"] = str(markdown_path)
    typer.echo(json.dumps(payload, indent=2, sort_keys=True))


def _emit_human_summary(
    result: PatchVerificationResult,
    json_path: Path,
    markdown_path: Path,
) -> None:
    """Print a clean human-readable summary of the verification outcome."""
    cwe = result.classification
    typer.secho("=== Patch Verification Summary ===", bold=True)
    typer.echo(f"CWE:              {cwe.cwe_id} ({cwe.cwe_name})")
    typer.echo(f"Severity:         {cwe.severity}")
    typer.echo(f"CVSS Estimate:    {cwe.cvss_estimate:.1f}")
    typer.echo(
        "Before Crashed:   "
        + ("yes" if result.before and result.before.crashed else "no")
    )
    typer.echo(
        "After Crashed:    "
        + ("yes" if result.after and result.after.crashed else "no")
    )
    typer.echo(
        f"Regressions:      {result.regression_failures}/{result.regression_total} "
        f"failed (passed={result.regression_passed})"
    )
    typer.echo(f"Patch Applied:    {'yes' if result.patch_applied else 'no'}")
    if result.error:
        typer.secho(f"Error:            {result.error}", fg=typer.colors.YELLOW)

    if result.verified:
        typer.secho("Verdict:          VERIFIED", fg=typer.colors.GREEN, bold=True)
    else:
        typer.secho("Verdict:          NOT VERIFIED", fg=typer.colors.RED, bold=True)

    typer.echo(f"Report (JSON):    {json_path}")
    typer.echo(f"Report (Markdown): {markdown_path}")


@app.command("patch")
def patch_command(
    source_dir: Path = SOURCE_DIR_ARG,
    harness: str = HARNESS_OPT,
    pov: Path = POV_OPT,
    diff: Path = DIFF_OPT,
    out: Path = OUT_OPT,
    crash_id: str = CRASH_ID_OPT,
    regression: list[Path] | None = REGRESSION_OPT,
    dangerously_execute_created_code: bool = DANGEROUS_OPT,
    json_output: bool = JSON_OUTPUT_OPT,
) -> None:
    """Verify a unified-diff patch remediates a crashing PoV."""
    # ---- HARD SAFETY GATE --------------------------------------------------
    if not dangerously_execute_created_code:
        typer.secho(
            "SECURITY REFUSAL: patch verification compiles & executes target "
            "code inside bwrap and requires --dangerously-execute-created-code.",
            fg=typer.colors.RED,
            err=True,
        )
        raise typer.Exit(code=2)

    patch_diff = diff.read_text(encoding="utf-8")
    regression_inputs = list(regression) if regression else None

    result = verify_c_patch_against_pov(
        source_dir,
        harness,
        pov,
        patch_diff,
        dangerously_execute_created_code=dangerously_execute_created_code,
        regression_inputs=regression_inputs,
    )

    json_path, markdown_path = export_remediation_report(
        result, out, crash_id=crash_id
    )

    if json_output:
        _emit_json_summary(result, json_path, markdown_path)
    else:
        _emit_human_summary(result, json_path, markdown_path)

    raise typer.Exit(code=0 if result.verified else 1)
