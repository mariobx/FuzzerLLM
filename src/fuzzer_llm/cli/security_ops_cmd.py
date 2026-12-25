"""Security-ops CLI commands (audit, dict-optimize, triage, sarif-diff)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import typer

from fuzzer_llm.export.executive_audit_report import (
    build_executive_audit_report,
    write_executive_audit_bundle,
)
from fuzzer_llm.verification.dict_optimizer import merge_dict_files
from fuzzer_llm.verification.exploitability_matrix import triage_crash_list
from fuzzer_llm.verification.sarif_diff import diff_sarif_files

app = typer.Typer(help="Enterprise security-ops commands (static/offline).")

ARG_REPO_ROOT = typer.Argument(
    ...,
    help="Repository root to audit.",
    show_default=False,
)
ARG_DICT_FILES = typer.Argument(
    ...,
    help="One or more fuzz-dictionary files to merge.",
    show_default=False,
)
ARG_CRASHES_JSON = typer.Argument(
    ...,
    help="Path to a JSON file containing a list of crash dicts.",
    show_default=False,
)
ARG_BASE_SARIF = typer.Argument(
    ...,
    help="Baseline SARIF file.",
    show_default=False,
)
ARG_CAND_SARIF = typer.Argument(
    ...,
    help="Candidate SARIF file.",
    show_default=False,
)

OPT_SQLITE_DB = typer.Option(
    None,
    "--sqlite-db",
    help="Optional SQLite DB path for campaign metrics.",
    show_default=False,
)
OPT_PROJECT_NAME = typer.Option(
    None,
    "--project-name",
    help="Override the project name in the audit report.",
    show_default=False,
)
OPT_AUDIT_OUT = typer.Option(
    None,
    "--out",
    help="Directory to write the audit bundle (markdown/html/json).",
    show_default=False,
)
OPT_DICT_OUT = typer.Option(
    Path("merged.dict"),
    "--out",
    help="Output path for the merged dictionary.",
    show_default=False,
)
OPT_MAX_TOKENS = typer.Option(
    256,
    "--max-tokens",
    help="Maximum number of tokens in the merged dictionary.",
    show_default=False,
)
OPT_JSON = typer.Option(
    False,
    "--json",
    help="Emit machine-readable JSON instead of human-readable text.",
    show_default=False,
)
OPT_FAIL_ON_NEW = typer.Option(
    False,
    "--fail-on-new",
    help="Exit with code 1 if the candidate introduces new findings.",
    show_default=False,
)


def _emit_json(payload: Any) -> None:
    typer.echo(json.dumps(payload, indent=2, sort_keys=True))


def _emit_text(text: str) -> None:
    typer.echo(text)


def _emit(payload: Any, json_mode: bool, text: str) -> None:
    if json_mode:
        _emit_json(payload)
    else:
        _emit_text(text)


@app.command("audit-report")
def audit_report_command(
    repo_root: Path = ARG_REPO_ROOT,
    sqlite_db: Path | None = OPT_SQLITE_DB,
    project_name: str | None = OPT_PROJECT_NAME,
    out: Path | None = OPT_AUDIT_OUT,
    json_mode: bool = OPT_JSON,
) -> None:
    """Build an executive audit report for a repository."""
    try:
        report = build_executive_audit_report(
            repo_root,
            project_name=project_name,
            sqlite_db=sqlite_db,
        )
        if out is not None:
            write_executive_audit_bundle(report, out)
        _emit(report.to_dict(), json_mode, report.to_markdown())
    except Exception as exc:
        raise typer.Exit(code=1) from exc


@app.command("optimize-dict")
def optimize_dict_command(
    dict_files: list[Path] = ARG_DICT_FILES,
    out: Path = OPT_DICT_OUT,
    max_tokens: int = OPT_MAX_TOKENS,
    json_mode: bool = OPT_JSON,
) -> None:
    """Merge and optimize fuzz dictionaries."""
    try:
        report = merge_dict_files(
            dict_files,
            out,
            max_tokens=max_tokens,
        )
        _emit(report.to_dict(), json_mode, report.to_markdown())
    except Exception as exc:
        raise typer.Exit(code=1) from exc


@app.command("triage-exploit")
def triage_exploit_command(
    crashes_json: Path = ARG_CRASHES_JSON,
    json_mode: bool = OPT_JSON,
) -> None:
    """Triage a list of crashes for exploitability."""
    try:
        raw: Any = json.loads(crashes_json.read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            crashes: list[dict[str, Any]] = raw.get("crashes", [])
        elif isinstance(raw, list):
            crashes = raw
        else:
            crashes = []
        result: dict[str, Any] = triage_crash_list(crashes)
        if json_mode:
            _emit_json(result)
        else:
            _emit_text(_render_triage_table(result))
    except Exception as exc:
        raise typer.Exit(code=1) from exc


@app.command("diff-sarif")
def diff_sarif_command(
    baseline_sarif: Path = ARG_BASE_SARIF,
    candidate_sarif: Path = ARG_CAND_SARIF,
    fail_on_new: bool = OPT_FAIL_ON_NEW,
    json_mode: bool = OPT_JSON,
) -> None:
    """Diff two SARIF files and report new/fixed findings."""
    try:
        report = diff_sarif_files(baseline_sarif, candidate_sarif)
        _emit(report.to_dict(), json_mode, report.to_pr_markdown())
        if fail_on_new and report.verdict == "FAIL_NEW_FINDINGS":
            raise typer.Exit(code=1)
    except typer.Exit:
        raise
    except Exception as exc:
        raise typer.Exit(code=1) from exc


def _render_triage_table(result: dict[str, Any]) -> str:
    """Render a crisp human-readable triage summary table."""
    lines: list[str] = []
    lines.append("Crash Triage Summary")
    lines.append("=" * 60)
    lines.append("")

    counts: dict[str, int] = result.get("counts", {})
    total: int = result.get("total", 0)
    lines.append(f"Total crashes: {total}")
    lines.append("")
    lines.append("Exploitability breakdown:")
    for tier in ("EXPLOITABLE", "PROBABLY_EXPLOITABLE", "DOS_ONLY", "UNKNOWN"):
        n = counts.get(tier, 0)
        lines.append(f"  {tier:<24} {n}")
    lines.append("")

    assessments: list[dict[str, Any]] = result.get("assessments", [])
    if assessments:
        lines.append("Top findings:")
        lines.append(f"  {'ID':<12} {'Tier':<24} {'CWE':<10} {'CVSS':>6}")
        lines.append("  " + "-" * 56)
        for a in assessments[:10]:
            cid = str(a.get("crash_id", "?"))[:12]
            tier = str(a.get("exploitability", "UNKNOWN"))
            cwe = str(a.get("cwe_id", "?"))
            cvss = a.get("cvss_estimate", 0.0)
            lines.append(f"  {cid:<12} {tier:<24} {cwe:<10} {cvss:>6.1f}")
        lines.append("")

    return "\n".join(lines)


if __name__ == "__main__":
    app()
