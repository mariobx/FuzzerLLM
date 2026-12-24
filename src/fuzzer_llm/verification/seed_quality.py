from __future__ import annotations

import hashlib
import math
from collections import Counter
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class SeedCorpusMetrics:
    """Metrics representing the quality and diversity of a seed corpus."""

    bundle_dir: str
    seed_count: int
    unique_count: int
    total_bytes: int
    min_bytes: int
    max_bytes: int
    avg_entropy: float
    duplicate_ratio: float


def shannon_entropy(data: bytes) -> float:
    """Return Shannon entropy in bits/byte (0.0 for empty bytes)."""
    if not data:
        return 0.0

    counts = Counter(data)
    total_len = len(data)
    entropy = 0.0

    for count in counts.values():
        probability = count / total_len
        entropy -= probability * math.log2(probability)

    return entropy


def evaluate_seed_corpus(bundle_dir: Path) -> SeedCorpusMetrics:
    """Evaluate bundle_dir/seeds without executing any target code."""
    seeds_dir = bundle_dir / "seeds"

    if not seeds_dir.is_dir():
        return SeedCorpusMetrics(
            bundle_dir=str(bundle_dir),
            seed_count=0,
            unique_count=0,
            total_bytes=0,
            min_bytes=0,
            max_bytes=0,
            avg_entropy=0.0,
            duplicate_ratio=0.0,
        )

    seed_files = list(seeds_dir.glob("*"))
    # Filter out directories if any exist in the seeds folder
    seed_files = [f for f in seed_files if f.is_file()]

    seed_count = len(seed_files)
    if seed_count == 0:
        return SeedCorpusMetrics(
            bundle_dir=str(bundle_dir),
            seed_count=0,
            unique_count=0,
            total_bytes=0,
            min_bytes=0,
            max_bytes=0,
            avg_entropy=0.0,
            duplicate_ratio=0.0,
        )

    total_bytes = 0
    min_bytes = float("inf")
    max_bytes = 0
    total_entropy = 0.0
    seen_hashes = set()
    unique_count = 0

    for seed_path in seed_files:
        content = seed_path.read_bytes()
        content_len = len(content)

        # Uniqueness check via SHA256
        content_hash = hashlib.sha256(content).digest()
        if content_hash not in seen_hashes:
            seen_hashes.add(content_hash)
            unique_count += 1

        # Metrics accumulation
        total_bytes += content_len
        if content_len < min_bytes:
            min_bytes = content_len
        if content_len > max_bytes:
            max_bytes = content_len

        total_entropy += shannon_entropy(content)

    # Handle edge case where min_bytes was never updated (though seed_count > 0)
    actual_min_bytes = int(min_bytes) if min_bytes != float("inf") else 0

    return SeedCorpusMetrics(
        bundle_dir=str(bundle_dir),
        seed_count=seed_count,
        unique_count=unique_count,
        total_bytes=total_bytes,
        min_bytes=actual_min_bytes,
        max_bytes=max_bytes,
        avg_entropy=total_entropy / seed_count,
        duplicate_ratio=1.0 - (unique_count / seed_count),
    )
