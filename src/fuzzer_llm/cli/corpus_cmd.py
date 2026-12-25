from __future__ import annotations

import sys
from pathlib import Path

import typer

from fuzzer_llm.verification.corpus_analytics import analyze_corpus, distill_corpus
from fuzzer_llm.verification.corpus_summary import summarize_run_corpus

OPT_ANALYTICS = typer.Option(
    False, "--analytics", help="Run SimHash near-duplicate & format fingerprinting analytics."
)
OPT_DISTILL_OUT = typer.Option(
    None, "--distill-out", help="Optional output directory to write a non-mutating SimHash-distilled corpus."
)


def corpus_health_command(
    run_dir: Path,
    min_entropy: float = 1.5,
    max_duplicate_ratio: float = 0.25,
    analytics: bool = OPT_ANALYTICS,
    distill_out: Path | None = OPT_DISTILL_OUT,
) -> None:
    """
    Check the health of the fuzzer corpus in the specified directory.
    """
    if not run_dir.is_dir():
        print(f"Error: {run_dir} is not a directory.", file=sys.stderr)
        raise typer.Exit(code=2)

    if distill_out is not None:
        distill_out.mkdir(parents=True, exist_ok=True)
        report = distill_corpus(run_dir, distill_out)
        print(
            f"distilled: kept={len(report.recommended_keep)} "
            f"pruned={len(report.recommended_prune)} "
            f"clusters={report.near_duplicate_clusters} out={distill_out}"
        )
        return

    if analytics:
        report = analyze_corpus(run_dir)
        print(report.to_markdown())
        return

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
