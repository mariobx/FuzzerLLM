"""Typer CLI subcommand for offline crash triage.

Zero target execution: this only reads crash log/trace files, parses the
stack traces, deduplicates them by call-stack similarity, and renders a
report. It never runs the fuzzer's target binary.
"""

from __future__ import annotations

from pathlib import Path

import typer

from fuzzer_llm.export.crash_report import render_crash_markdown, write_crash_reports
from fuzzer_llm.verification.crash_deduper import dedupe_crashes
from fuzzer_llm.verification.stack_parser import parse_stack_trace

READABLE_EXTENSIONS = (".log", ".txt", ".trace")


def triage_command(
    crashes_dir: Path = typer.Argument(  # noqa: B008
        ..., help="Directory containing crash log/trace files."
    ),
    out_dir: Path | None = typer.Option(  # noqa: B008
        None, "--out-dir", help="Optional directory to write crash_buckets.json and crash_report.md."
    ),
    threshold: float = typer.Option(
        0.6, "--threshold", help="LCS call-stack similarity threshold (0.0-1.0)."
    ),
) -> None:
    """Read, parse, deduplicate, and report crashes offline."""
    if not crashes_dir.is_dir():
        print(f"error: crashes directory not found: {crashes_dir}")
        raise typer.Exit(code=1)

    files = sorted(
        p for p in crashes_dir.iterdir() if p.is_file() and p.suffix.lower() in READABLE_EXTENSIONS
    )

    parsed_list: list[tuple[str, object]] = []
    for path in files:
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        if not text.strip():
            continue
        parsed_list.append((path.name, parse_stack_trace(text)))

    buckets = dedupe_crashes(parsed_list, similarity_threshold=threshold)

    if out_dir is not None:
        write_crash_reports(buckets, out_dir)
        print(f"Wrote crash buckets to {out_dir / 'crash_buckets.json'}")
        print(f"Wrote crash report to {out_dir / 'crash_report.md'}")
    else:
        print(render_crash_markdown(buckets))


__all__ = ["triage_command"]
