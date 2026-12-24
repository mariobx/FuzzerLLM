from __future__ import annotations

import sys
from pathlib import Path

import typer

from fuzzer_llm.verification.corpus_summary import summarize_run_corpus


def corpus_health_command(
    run_dir: Path,
    min_entropy: float = 1.5,
    max_duplicate_ratio: float = 0.25,
) -> None:
    """
    Check the health of the fuzzer corpus in the specified directory.
    """
    if not run_dir.is_dir():
        print(f"Error: {run_dir} is not a directory.", file=sys.stderr)
        raise typer.Exit(code=2)

    s = summarize_run_corpus(
        run_dir, min_entropy=min_entropy, max_duplicate_ratio=max_duplicate_ratio
    )

    print(f"bundles_scanned: {s.bundles_scanned}")
    print(f"total_seeds: {s.total_seeds} (unique={s.total_unique})")
    print(f"avg_entropy: {s.avg_entropy:.2f} bits/byte")

    if s.low_diversity_bundles:
        print(f"low_diversity: {', '.join(s.low_diversity_bundles)}")

    if s.high_duplicate_bundles:
        print(f"high_duplicate: {', '.join(s.high_duplicate_bundles)}")
