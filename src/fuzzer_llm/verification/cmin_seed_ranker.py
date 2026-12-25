from __future__ import annotations

import collections
import dataclasses
import hashlib
import math
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal


@dataclass(frozen=True)
class SeedRankEntry:
    """Represents the calculated energy and structural metrics for a single seed file."""
    filename: str
    size_bytes: int
    sha256: str
    entropy_bits: float
    distinct_bytes: int
    printable_ratio: float
    is_duplicate: bool
    energy_score: float
    tier: Literal["HOT", "WARM", "COLD", "PRUNE"]

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)

@dataclass(frozen=True)
class SeedRankReport:
    """A summary report of the entire seed corpus ranking."""
    corpus_dir: str
    total_seeds: int
    unique_seeds: int
    duplicate_seeds: int
    hot_count: int
    prune_count: int
    entries: list[SeedRankEntry]

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)

    def to_markdown(self) -> str:
        """Generates a Markdown table of the top 20 seeds and summary metrics."""
        lines = ["# Seed Corpus Rank Report", ""]
        lines.append(f"**Directory:** `{self.corpus_dir}`")
        lines.append(f"- **Total Seeds:** {self.total_seeds}")
        lines.append(f"- **Unique Seeds:** {self.unique_seeds}")
        lines.append(f"- **Duplicates:** {self.duplicate_seeds}")
        lines.append(f"- **HOT Tier:** {self.hot_count}")
        lines.append(f"- **PRUNE Tier:** {self.prune_count}")
        lines.append("")
        lines.append("| Rank | Filename | Size | Entropy | Tier | Score |")
        lines.append("| :--- | :--- | :--- | :--- | :--- | :--- |")
        
        for i, entry in enumerate(self.entries[:20], 1):
            lines.append(
                f"| {i} | {entry.filename} | {entry.size_bytes}B | {entry.entropy_bits:.2f} | "
                f"{entry.tier} | {entry.energy_score:.1f} |"
            )
        
        if len(self.entries) > 20:
            lines.append(f"\n*Showing top 20 of {len(self.entries)} entries.*")
            
        return "\n".join(lines)

def rank_corpus_seeds(corpus_dir: Path, *, max_seed_bytes: int = 1_048_576) -> SeedRankReport:
    """
    Analyzes a corpus directory to rank seeds based on structural diversity and compactness.
    
    Returns a SeedRankReport containing sorted entries.
    """
    if not corpus_dir.is_dir():
        return SeedRankReport(str(corpus_dir), 0, 0, 0, 0, 0, [])

    all_files = sorted([
        f for f in corpus_dir.iterdir() 
        if f.is_file() and not f.name.startswith(".")
    ])

    if not all_files:
        return SeedRankReport(str(corpus_dir), 0, 0, 0, 0, 0, [])

    seen_hashes: dict[str, Path] = {}
    
    # First pass: Deduplication and basic metadata
    file_data_cache: list[tuple[Path, str, bytes]] = []
    
    for file_path in all_files:
        try:
            sha256_hash = hashlib.sha256()
            with file_path.open("rb") as f:
                chunk = f.read(max_seed_bytes)
                sha256_hash.update(chunk)
            
            digest = sha256_hash.hexdigest()
            file_data_cache.append((file_path, digest, chunk))
        except OSError:
            continue

    # Track prefix frequencies for rarity scoring
    prefix_counts: dict[bytes, int] = collections.Counter()
    
    # Second pass: Calculate metrics
    processed_entries: list[SeedRankEntry] = []
    unique_hashes: set[str] = set()

    # Pre-calculate prefix counts for unique files
    for _path, digest, chunk in file_data_cache:
        if digest not in unique_hashes:
            unique_hashes.add(digest)
            if len(chunk) >= 4:
                prefix_counts[chunk[:4]] += 1

    for path, digest, chunk in file_data_cache:
        is_duplicate = digest in seen_hashes
        if not is_duplicate:
            seen_hashes[digest] = path
        else:
            # Duplicate logic
            processed_entries.append(SeedRankEntry(
                filename=path.name,
                size_bytes=path.stat().st_size,
                sha256=digest,
                entropy_bits=0.0,
                distinct_bytes=0,
                printable_ratio=0.0,
                is_duplicate=True,
                energy_score=0.0,
                tier="PRUNE"
            ))
            continue

        # Calculate metrics for unique seeds
        size = len(chunk)
        if size == 0:
            processed_entries.append(SeedRankEntry(
                filename=path.name, size_bytes=0, sha256=digest,
                entropy_bits=0.0, distinct_bytes=0, printable_ratio=0.0,
                is_duplicate=False, energy_score=0.0, tier="PRUNE"
            ))
            continue

        # Entropy and byte distribution
        counts = collections.Counter(chunk)
        distinct_bytes = len(counts)
        entropy = 0.0
        if size > 0:
            for count in counts.values():
                p = count / size
                entropy -= p * math.log2(p)
        
        # Printable ratio
        printable_count = sum(1 for b in chunk if 32 <= b <= 126 or b in (9, 10, 13))
        printable_ratio = printable_count / size

        # Scoring Logic
        score = 0.0

        # 1. Size Score (Reward 4B - 4KB, penalize > 64KB)
        if 4 <= size <= 4096:
            score += 30.0
        elif 4097 <= size <= 65536:
            score += 15.0
        elif size > 65536:
            score -= 20.0
        else:
            score -= 10.0

        # 2. Entropy Score (Reward structural complexity 1.5 - 6.8)
        if 1.5 <= entropy <= 6.8:
            score += 40.0
        elif 0.5 <= entropy < 1.5:
            score += 10.0
        elif 6.8 < entropy <= 7.8:
            score += 5.0
        else:
            score -= 10.0

        # 3. Prefix Rarity (Reward unique 4-byte starts)
        if size >= 4:
            prefix = chunk[:4]
            if prefix_counts[prefix] == 1:
                score += 20.0
            elif prefix_counts[prefix] < 5:
                score += 10.0

        # 4. Printable Ratio (Reward semi-structured text/code)
        if 0.3 <= printable_ratio <= 0.9:
            score += 10.0

        # Clamp score 0..100
        final_score = max(0.0, min(100.0, score))

        # Determine Tier
        if final_score >= 70.0:
            tier = "HOT"
        elif final_score >= 40.0:
            tier = "WARM"
        elif final_score > 0.0:
            tier = "COLD"
        else:
            tier = "PRUNE"

        processed_entries.append(SeedRankEntry(
            filename=path.name,
            size_bytes=path.stat().st_size,
            sha256=digest,
            entropy_bits=entropy,
            distinct_bytes=distinct_bytes,
            printable_ratio=printable_ratio,
            is_duplicate=False,
            energy_score=final_score,
            tier=tier
        ))

    # Sort: energy_score DESC, size_bytes ASC, filename ASC
    processed_entries.sort(key=lambda x: (-x.energy_score, x.size_bytes, x.filename))

    # Aggregate stats
    total = len(all_files)
    unique = len(unique_hashes)
    duplicates = total - unique
    hot = sum(1 for e in processed_entries if e.tier == "HOT")
    prune = sum(1 for e in processed_entries if e.tier == "PRUNE")

    return SeedRankReport(
        corpus_dir=str(corpus_dir),
        total_seeds=total,
        unique_seeds=unique,
        duplicate_seeds=duplicates,
        hot_count=hot,
        prune_count=prune,
        entries=processed_entries
    )

__all__ = ["SeedRankEntry", "SeedRankReport", "rank_corpus_seeds"]
