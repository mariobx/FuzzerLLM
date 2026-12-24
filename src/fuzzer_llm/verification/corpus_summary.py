from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from fuzzer_llm.verification.seed_quality import SeedCorpusMetrics, evaluate_seed_corpus


@dataclass(frozen=True)
class RunCorpusSummary:
    """Aggregated metrics for all seed corpora found within a run directory."""

    run_dir: str
    bundles_scanned: int
    total_seeds: int
    total_unique: int
    avg_entropy: float
    low_diversity_bundles: list[str] = field(default_factory=list)
    high_duplicate_bundles: list[str] = field(default_factory=list)


def summarize_run_corpus(
    run_dir: Path,
    *,
    min_entropy: float = 1.5,
    max_duplicate_ratio: float = 0.25,
) -> RunCorpusSummary:
    """
    Summarize seed corpus quality across all bundles under run_dir (zero exec).

    Scans direct child directories of run_dir containing a seeds/ subdirectory.
    Flags bundles with low entropy or high duplicate ratios.
    """
    bundles_scanned = 0
    total_seeds = 0
    total_unique = 0
    sum_entropy = 0.0
    low_diversity_bundles: list[str] = []
    high_duplicate_bundles: list[str] = []

    # Iterate through direct children of run_dir in deterministic order
    for bundle_path in sorted(run_dir.iterdir()):
        if not bundle_path.is_dir():
            continue

        # Check if it contains a seeds/ subdirectory
        seed_dir = bundle_path / "seeds"
        if not seed_dir.is_dir():
            continue

        metrics: SeedCorpusMetrics = evaluate_seed_corpus(bundle_path)
        bundles_scanned += 1

        # Aggregate global stats
        total_seeds += metrics.seed_count
        total_unique += metrics.unique_count
        sum_entropy += metrics.avg_entropy

        # Flag low diversity: seed_count > 0 and entropy < threshold
        if metrics.seed_count > 0 and metrics.avg_entropy < min_entropy:
            low_diversity_bundles.append(bundle_path.name)

        # Flag high duplicates: seed_count > 1 and duplicate_ratio > threshold
        if metrics.seed_count > 1 and metrics.duplicate_ratio > max_duplicate_ratio:
            high_duplicate_bundles.append(bundle_path.name)

    # Calculate global average entropy
    avg_entropy = sum_entropy / bundles_scanned if bundles_scanned > 0 else 0.0

    return RunCorpusSummary(
        run_dir=str(run_dir),
        bundles_scanned=bundles_scanned,
        total_seeds=total_seeds,
        total_unique=total_unique,
        avg_entropy=avg_entropy,
        low_diversity_bundles=sorted(low_diversity_bundles),
        high_duplicate_bundles=sorted(high_duplicate_bundles),
    )
