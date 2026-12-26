"""Wave S M630: 64-Bit SimHash Structural Corpus Seed Deduplicator and Clusterer."""
from __future__ import annotations

from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from hashlib import blake2b
from pathlib import Path

MASK64: int = 0xFFFFFFFFFFFFFFFF


@dataclass(frozen=True)
class SeedCluster:
    """A single deduplicated cluster of structurally similar seeds."""

    cluster_id: str
    representative_id: str
    member_ids: tuple[str, ...]
    simhash_hex: str

    def to_dict(self) -> dict:
        return {
            "cluster_id": self.cluster_id,
            "representative_id": self.representative_id,
            "member_ids": list(self.member_ids),
            "simhash_hex": self.simhash_hex,
        }


@dataclass(frozen=True)
class CorpusClusterReport:
    """Aggregated summary of a corpus clustering pass."""

    total_seeds: int
    cluster_count: int
    duplicate_count: int
    bloat_ratio: float
    representatives: tuple[str, ...]
    clusters: tuple[SeedCluster, ...]

    def to_dict(self) -> dict:
        return {
            "total_seeds": self.total_seeds,
            "cluster_count": self.cluster_count,
            "duplicate_count": self.duplicate_count,
            "bloat_ratio": self.bloat_ratio,
            "representatives": list(self.representatives),
            "clusters": [c.to_dict() for c in self.clusters],
        }


def simhash64(data: bytes) -> int:
    """Compute a deterministic 64-bit SimHash over byte n-grams.

    Uses 3-grams normally, falling back to 1-grams when ``len(data) < 3``.
    Returns ``0`` on empty input. Each gram contributes an 8-byte blake2b
    digest whose bits are voted into a running 64-bit accumulator.
    """
    if not data:
        return 0
    n = 3 if len(data) >= 3 else 1
    gram_counts: Counter[bytes] = Counter()
    for i in range(len(data) - n + 1):
        gram_counts[data[i : i + n]] += 1
    counts = [0] * 64
    for gram, weight in gram_counts.items():
        val = int.from_bytes(blake2b(gram, digest_size=8).digest(), "big")
        for bit_idx in range(64):
            counts[bit_idx] += weight if ((val >> bit_idx) & 1) else -weight
    result = 0
    for pos in range(64):
        if counts[pos] > 0:
            result |= 1 << pos
    return result & MASK64


def hamming_distance64(a: int, b: int) -> int:
    """Return the Hamming distance between two 64-bit integers."""
    return ((a ^ b) & MASK64).bit_count()


def _normalize_max_hamming(max_hamming: int) -> int:
    if max_hamming < 0:
        return 0
    if max_hamming > 64:
        return 64
    return max_hamming


def _as_seed_map(seeds):
    if isinstance(seeds, dict):
        return dict(seeds)
    return dict(seeds)


def cluster_corpus_seeds(
    seeds: dict[str, bytes] | Sequence[tuple[str, bytes]], *, max_hamming: int = 6
) -> CorpusClusterReport:
    """Cluster byte-varying seeds into structurally distinct groups.

    The smallest seed (by byte length, then id) in each cluster becomes the
    representative. A single-pass greedy algorithm assigns each seed to the
    first existing cluster whose representative is within ``max_hamming`` bits,
    otherwise it opens a new cluster.
    """
    seed_map = _as_seed_map(seeds)
    if not seed_map:
        return CorpusClusterReport(
            total_seeds=0,
            cluster_count=0,
            duplicate_count=0,
            bloat_ratio=0.0,
            representatives=(),
            clusters=(),
        )

    capped: dict[str, bytes] = {}
    for seed_id, data in seed_map.items():
        capped[seed_id] = data[:8192]

    ordered = sorted(capped.items(), key=lambda kv: (len(kv[1]), kv[0]))
    normalized = _normalize_max_hamming(max_hamming)

    rep_ids: list[str] = []
    rep_hashes: list[int] = []
    members: list[list[str]] = []

    for seed_id, data in ordered:
        digest = simhash64(data)
        placed = False
        for idx, rep_hash in enumerate(rep_hashes):
            if hamming_distance64(digest, rep_hash) <= normalized:
                members[idx].append(seed_id)
                placed = True
                break
        if not placed:
            rep_ids.append(seed_id)
            rep_hashes.append(digest)
            members.append([seed_id])

    clusters: list[SeedCluster] = []
    for pos, rep_id in enumerate(rep_ids):
        cluster_members = sorted(members[pos])
        clusters.append(
            SeedCluster(
                cluster_id=f"cluster_{pos:04d}",
                representative_id=rep_id,
                member_ids=tuple(cluster_members),
                simhash_hex=f"{rep_hashes[pos]:016x}",
            )
        )

    total_seeds = len(capped)
    cluster_count = len(clusters)
    duplicate_count = total_seeds - cluster_count
    bloat_ratio = duplicate_count / total_seeds if total_seeds else 0.0

    return CorpusClusterReport(
        total_seeds=total_seeds,
        cluster_count=cluster_count,
        duplicate_count=duplicate_count,
        bloat_ratio=bloat_ratio,
        representatives=tuple(rep_ids),
        clusters=tuple(clusters),
    )


def cluster_corpus_dir(
    corpus_dir: Path, *, max_hamming: int = 6, max_files: int = 512
) -> CorpusClusterReport:
    """Cluster every seed file found under ``corpus_dir``.

    Files are read with an 8192-byte cap and a 1000-file ceiling. Selection is
    deterministic: files are sorted by name, then the first ``max_files`` are
    loaded.
    """
    if not corpus_dir.is_dir():
        raise NotADirectoryError(corpus_dir)

    all_files = sorted(corpus_dir.iterdir())
    candidate_files = all_files[:max_files]

    seeds: dict[str, bytes] = {}
    for path in candidate_files:
        if not path.is_file():
            continue
        if path.name in seeds:
            continue
        raw = path.read_bytes()[:8192]
        seeds[path.name] = raw

    return cluster_corpus_seeds(seeds, max_hamming=max_hamming)