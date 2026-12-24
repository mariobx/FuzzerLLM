"""Typer CLI subcommand for offline crash triage.

Zero target execution: this only reads crash log/trace files, parses the
stack traces, deduplicates them by call-stack similarity, and renders a
report. It never runs the fuzzer's target binary.
"""

from __future__ import annotations

from pathlib import Path

import typer

from fuzzer_llm.export.clusterfuzz_issue import format_clusterfuzz_issue
from fuzzer_llm.export.crash_report import render_crash_markdown, write_crash_reports
from fuzzer_llm.verification.crash_deduper import dedupe_crashes
from fuzzer_llm.verification.stack_parser import parse_stack_trace

READABLE_EXTENSIONS = (".log", ".txt", ".trace")


def triage_command(
    crashes_dir: Path = typer.Argument(  # noqa: B008
        ..., help="Directory containing crash log/trace files."
    ),
    out_dir: Path | None = typer.Option(  # noqa: B008
        None, "--out-dir", help="Optional directory to write crash_buckets.json, crash_report.md, and clusterfuzz_issues.md."
    ),
    threshold: float = typer.Option(
        0.6,
        "--threshold",
        min=0.0,
        max=1.0,
        help="LCS call-stack similarity threshold (0.0-1.0).",
    ),
) -> None:
    """Read, parse, deduplicate, and report crashes offline."""
    if not crashes_dir.is_dir():
        typer.echo(f"error: crashes directory not found: {crashes_dir}", err=True)
        raise typer.Exit(code=1)

    files = sorted(
        p for p in crashes_dir.rglob("*") if p.is_file() and p.suffix.lower() in READABLE_EXTENSIONS
    )

    parsed_list: list[tuple[str, object]] = []
    for path in files:
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        if not text.strip():
            continue
        parsed_list.append((str(path.relative_to(crashes_dir)), parse_stack_trace(text)))

    buckets = dedupe_crashes(parsed_list, similarity_threshold=threshold)

    if out_dir is not None:
        write_crash_reports(buckets, out_dir)
        issues_md = "\n\n---\n\n".join(format_clusterfuzz_issue(b) for b in buckets)
        if issues_md:
            issues_md += "\n"
        else:
            issues_md = "# ClusterFuzz Issues\n\n_No crash buckets detected._\n"
        issues_path = out_dir / "clusterfuzz_issues.md"
        issues_path.write_text(issues_md, encoding="utf-8")
        typer.echo(f"Wrote crash buckets to {out_dir / 'crash_buckets.json'}")
        typer.echo(f"Wrote crash report to {out_dir / 'crash_report.md'}")
        typer.echo(f"Wrote ClusterFuzz issues to {issues_path}")
    else:
        typer.echo(render_crash_markdown(buckets))


__all__ = ["triage_command"]
