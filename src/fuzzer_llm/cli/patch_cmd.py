"""`fuzzerllm patch` CLI: verify a candidate patch against a crashing PoV.

This command is part of the M237 PoV Patch Verification workflow. It applies a
unified diff to the target source, recompiles inside a bubblewrap sandbox, and
re-runs the PoV (plus optional benign regression inputs) to decide whether the
patch truly remediates the crash.

Wave C extensions (M503/M505/M506):
  * ``--language`` selects the verification backend (C vs. polyglot).
  * ``--apply-patch`` explicitly opts in to mutating ``source_dir`` — by
    default the command only *verifies* the diff and exports a remediation
    bundle (reports + regression test + ``<crash_id>.patch``).
  * ``--target-func`` names the entry point embedded in synthesized
    regression tests.
"""

from __future__ import annotations

import json
from dataclasses import fields as _dataclass_fields
from pathlib import Path

import typer

from fuzzer_llm.remediation.autocoderover import verify_polyglot_patch_against_pov
from fuzzer_llm.remediation.patch_verifier import (
    PatchVerificationResult,
    apply_unified_diff_safely,
    export_remediation_report,
    verify_c_patch_against_pov,
)
from fuzzer_llm.remediation.regression_synth import (
    CrashRegressionSpec,
    RegLanguage,
    synthesize_regression_test,
    write_regression_test,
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
LANGUAGE_OPT = typer.Option(
    "c",
    "--language",
    help="Target language: c, cpp, python, rust, go.",
)
APPLY_PATCH_OPT = typer.Option(
    False,
    "--apply-patch",
    help=(
        "Explicit opt-in: apply verified patch to source_dir. "
        "Default False (exports .patch bundle only without mutating source_dir)."
    ),
)
TARGET_FUNC_OPT = typer.Option(
    "fuzz_target",
    "--target-func",
    help="Target function name for synthesized regression test.",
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

# CLI language string -> RegLanguage enum member name.  Kept as strings so an
# unknown language fails gracefully at validation time instead of import time.
_LANGUAGE_TO_ENUM = {
    "c": "C",
    "cpp": "CPP",
    "c++": "CPP",
    "python": "PYTHON",
    "rust": "RUST",
    "go": "GO",
    "javascript": "JAVASCRIPT",
}


def _emit_json_summary(
    result: PatchVerificationResult,
    json_path: Path,
    markdown_path: Path,
    regression_path: Path | None = None,
    patch_applied_to_source: bool = False,
) -> None:
    """Print the machine-readable JSON summary to stdout."""
    payload = result.to_dict()
    payload["report_json"] = str(json_path)
    payload["report_markdown"] = str(markdown_path)
    if regression_path is not None:
        payload["regression_test"] = str(regression_path)
    payload["patch_applied_to_source"] = patch_applied_to_source
    typer.echo(json.dumps(payload, indent=2, sort_keys=True))


def _emit_human_summary(
    result: PatchVerificationResult,
    json_path: Path,
    markdown_path: Path,
    regression_path: Path | None = None,
    patch_applied_to_source: bool = False,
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
    typer.echo(
        "Source Mutated:   " + ("yes" if patch_applied_to_source else "no (default: exports only)")
    )
    if result.error:
        typer.secho(f"Error:            {result.error}", fg=typer.colors.YELLOW)

    if result.verified:
        typer.secho("Verdict:          VERIFIED", fg=typer.colors.GREEN, bold=True)
    else:
        typer.secho("Verdict:          NOT VERIFIED", fg=typer.colors.RED, bold=True)

    typer.echo(f"Report (JSON):    {json_path}")
    typer.echo(f"Report (Markdown): {markdown_path}")
    if regression_path is not None:
        typer.echo(f"Regression Test:  {regression_path}")


def _resolve_language(language: str) -> tuple[str, RegLanguage]:
    """Normalize the --language flag and return (normalized, RegLanguage)."""
    language_norm = language.strip().lower()
    member_name = _LANGUAGE_TO_ENUM.get(language_norm)
    if member_name is None:
        typer.secho(
            f"ERROR: unsupported --language {language!r} "
            "(expected one of: c, cpp, python, rust, go).",
            fg=typer.colors.RED,
            err=True,
        )
        raise typer.Exit(code=2)
    return ("cpp" if language_norm == "c++" else language_norm), RegLanguage[member_name]


def _build_regression_spec(
    *,
    crash_id: str,
    reg_language: RegLanguage,
    target_func: str,
    harness: str,
    pov_bytes: bytes,
    result: PatchVerificationResult,
) -> CrashRegressionSpec:
    """Build a CrashRegressionSpec, tolerating minor field-name drift."""
    before = result.before
    error_kind = getattr(before, "error_kind", "") if before else ""
    candidates: dict[str, object] = {
        "crash_id": crash_id,
        "language": reg_language,
        "target_function": target_func,
        "target_func": target_func,
        "harness_path": harness,
        "harness": harness,
        "source_path": harness,
        "source_file": harness,
        "pov_bytes": pov_bytes,
        "error_kind": error_kind,
        "cwe_id": getattr(result.classification, "cwe_id", ""),
    }
    available = {f.name for f in _dataclass_fields(CrashRegressionSpec)}
    return CrashRegressionSpec(
        **{name: value for name, value in candidates.items() if name in available}
    )


@app.command("patch")
def patch_command(
    source_dir: Path = SOURCE_DIR_ARG,
    harness: str = HARNESS_OPT,
    pov: Path = POV_OPT,
    diff: Path = DIFF_OPT,
    out: Path = OUT_OPT,
    crash_id: str = CRASH_ID_OPT,
    regression: list[Path] | None = REGRESSION_OPT,
    language: str = LANGUAGE_OPT,
    apply_patch: bool = APPLY_PATCH_OPT,
    target_func: str = TARGET_FUNC_OPT,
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

    language_norm, reg_language = _resolve_language(language)

    patch_diff = diff.read_text(encoding="utf-8")
    pov_bytes = pov.read_bytes()
    regression_inputs = list(regression) if regression else None

    # ---- Verification backend (C vs. polyglot) ------------------------------
    if language_norm == "c":
        result = verify_c_patch_against_pov(
            source_dir,
            harness,
            pov,
            patch_diff,
            dangerously_execute_created_code=dangerously_execute_created_code,
            regression_inputs=regression_inputs,
        )
    else:
        result = verify_polyglot_patch_against_pov(
            source_dir,
            harness,
            pov,
            patch_diff,
            language=language_norm,
            dangerously_execute_created_code=dangerously_execute_created_code,
            regression_inputs=regression_inputs,
        )

    # ---- Export remediation bundle (reports + regression test + .patch) -----
    out.mkdir(parents=True, exist_ok=True)
    json_path, markdown_path = export_remediation_report(
        result,
        out,
        crash_id=crash_id,
        pov_bytes=pov_bytes,
        patch_diff=patch_diff,
    )

    try:
        spec = _build_regression_spec(
            crash_id=crash_id,
            reg_language=reg_language,
            target_func=target_func,
            harness=harness,
            pov_bytes=pov_bytes,
            result=result,
        )
        regression_path: Path | None = write_regression_test(
            synthesize_regression_test(spec), out
        )
    except Exception as exc:  # noqa: BLE001 - regression export must not fail verification
        typer.secho(
            f"WARNING: regression test synthesis failed: {exc}",
            fg=typer.colors.YELLOW,
            err=True,
        )
        regression_path = None

    # ---- Optional, explicit source_dir mutation -----------------------------
    # NEVER applied unless BOTH --apply-patch was given AND the patch verified.
    patch_applied_to_source = False
    if apply_patch and result.verified:
        apply_result = apply_unified_diff_safely(source_dir, patch_diff)
        patch_applied_to_source = bool(getattr(apply_result, "applied", apply_result))
        if patch_applied_to_source:
            typer.secho(
                f"Patch applied to source_dir: {source_dir}",
                fg=typer.colors.GREEN,
            )
        else:
            reason = getattr(apply_result, "error", "unknown error")
            typer.secho(
                f"WARNING: --apply-patch requested but patch application "
                f"failed: {reason}",
                fg=typer.colors.YELLOW,
                err=True,
            )

    # ---- Output -------------------------------------------------------------
    if json_output:
        _emit_json_summary(
            result, json_path, markdown_path, regression_path, patch_applied_to_source
        )
    else:
        _emit_human_summary(
            result, json_path, markdown_path, regression_path, patch_applied_to_source
        )

    raise typer.Exit(code=0 if result.verified else 1)