"""Corpus analytics, near-duplicate clustering, and seed distillation engine."""

from __future__ import annotations

import hashlib
import json
import math
import shutil
import struct
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal


@dataclass
class SeedMetrics:
    """Per-file metrics for a single corpus seed."""

    filename: str
    path: str
    sha256: str
    size_bytes: int
    entropy: float
    entropy_band: Literal["structured", "mixed", "random"]
    format_guess: str
    shingle_hash: int
    efficiency_score: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "filename": self.filename,
            "path": self.path,
            "sha256": self.sha256,
            "size_bytes": self.size_bytes,
            "entropy": self.entropy,
            "entropy_band": self.entropy_band,
            "format_guess": self.format_guess,
            "shingle_hash": self.shingle_hash,
            "efficiency_score": self.efficiency_score,
        }


@dataclass
class CorpusAnalyticsReport:
    """Aggregated analytics report for a corpus directory."""

    corpus_dir: str
    total_files: int
    total_bytes: int
    unique_sha256_count: int
    exact_duplicate_count: int
    near_duplicate_clusters: int
    size_min: int
    size_p50: int
    size_p95: int
    size_max: int
    mean_entropy: float
    entropy_bands: dict[str, int]
    format_histogram: dict[str, int]
    recommended_keep: list[str]
    recommended_prune: list[str]
    seeds: list[SeedMetrics]

    def to_dict(self) -> dict[str, Any]:
        return {
            "corpus_dir": self.corpus_dir,
            "total_files": self.total_files,
            "total_bytes": self.total_bytes,
            "unique_sha256_count": self.unique_sha256_count,
            "exact_duplicate_count": self.exact_duplicate_count,
            "near_duplicate_clusters": self.near_duplicate_clusters,
            "size_min": self.size_min,
            "size_p50": self.size_p50,
            "size_p95": self.size_p95,
            "size_max": self.size_max,
            "mean_entropy": self.mean_entropy,
            "entropy_bands": self.entropy_bands,
            "format_histogram": self.format_histogram,
            "recommended_keep": self.recommended_keep,
            "recommended_prune": self.recommended_prune,
            "seeds": [s.to_dict() for s in self.seeds],
        }

    def to_markdown(self) -> str:
        lines: list[str] = []
        lines.append("# Corpus Analytics Report")
        lines.append("")
        lines.append(f"- **Corpus dir:** `{self.corpus_dir}`")
        lines.append(f"- **Total files:** {self.total_files}")
        lines.append(f"- **Total bytes:** {self.total_bytes}")
        lines.append(f"- **Unique SHA-256 count:** {self.unique_sha256_count}")
        lines.append(f"- **Exact duplicate count:** {self.exact_duplicate_count}")
        lines.append(f"- **Near-duplicate clusters:** {self.near_duplicate_clusters}")
        lines.append(f"- **Size min / p50 / p95 / max:** {self.size_min} / {self.size_p50} / {self.size_p95} / {self.size_max}")
        lines.append(f"- **Mean entropy:** {self.mean_entropy:.4f}")
        lines.append("")
        lines.append("## Entropy Bands")
        lines.append("")
        lines.append("| Band | Count |")
        lines.append("|------|-------|")
        for band in ("structured", "mixed", "random"):
            lines.append(f"| {band} | {self.entropy_bands.get(band, 0)} |")
        lines.append("")
        lines.append("## Format Histogram")
        lines.append("")
        lines.append("| Format | Count |")
        lines.append("|--------|-------|")
        for fmt, cnt in sorted(self.format_histogram.items(), key=lambda x: -x[1]):
            lines.append(f"| {fmt} | {cnt} |")
        lines.append("")
        lines.append(f"## Recommended Keep ({len(self.recommended_keep)})")
        lines.append("")
        for name in self.recommended_keep:
            lines.append(f"- `{name}`")
        lines.append("")
        lines.append(f"## Recommended Prune ({len(self.recommended_prune)})")
        lines.append("")
        for name in self.recommended_prune:
            lines.append(f"- `{name}`")
        lines.append("")
        return "\n".join(lines)


def compute_shannon_entropy(data: bytes) -> float:
    """Compute Shannon entropy (bits per byte) of *data*."""
    if not data:
        return 0.0
    freq: Counter[int] = Counter(data)
    total = len(data)
    entropy = 0.0
    for count in freq.values():
        p = count / total
        entropy -= p * math.log2(p)
    return entropy


def detect_seed_format(data: bytes) -> str:
    """Guess the file format from magic bytes and content heuristics."""
    if not data:
        return "empty"
    if data[:4] == b"\x89PNG":
        return "png"
    if data[:4] == b"PK\x03\x04":
        return "zip"
    if data[:5] == b"%PDF-":
        return "pdf"
    if data[:4] == b"\x7fELF":
        return "elf"
    if data[:2] == b"\x1f\x8b":
        return "gzip"
    stripped = data.strip()
    if stripped[:1] in (b"{", b"["):
        try:
            json.loads(stripped)
            return "json"
        except (json.JSONDecodeError, ValueError):
            pass
    if stripped[:1] == b"<":
        return "xml_html"
    try:
        data.decode("ascii")
        return "ascii_text"
    except UnicodeDecodeError:
        pass
    try:
        data.decode("utf-8")
        return "utf8_text"
    except UnicodeDecodeError:
        pass
    return "binary"


def compute_simhash64(data: bytes, shingle_size: int = 4) -> int:
    """Compute a deterministic 64-bit SimHash over unique *shingle_size*-byte shingles."""
    if len(data) < shingle_size:
        return 0
    shingles: set[bytes] = set()
    for i in range(len(data) - shingle_size + 1):
        shingles.add(data[i : i + shingle_size])
    if not shingles:
        return 0
    v = [0] * 64
    for shingle in shingles:
        h = struct.unpack("<Q", hashlib.blake2b(shingle, digest_size=8).digest())[0]
        for bit in range(64):
            if h & (1 << bit):
                v[bit] += 1
            else:
                v[bit] -= 1
    result = 0
    for bit in range(64):
        if v[bit] > 0:
            result |= 1 << bit
    return result


def hamming_distance(a: int, b: int) -> int:
    """Return the Hamming distance between two 64-bit integers."""
    return (a ^ b).bit_count()


def _classify_entropy_band(entropy: float) -> Literal["structured", "mixed", "random"]:
    if entropy < 3.5:
        return "structured"
    if entropy <= 6.5:
        return "mixed"
    return "random"


def _percentile(sorted_values: list[int], pct: float) -> int:
    if not sorted_values:
        return 0
    k = (len(sorted_values) - 1) * pct
    f = math.floor(k)
    c = math.ceil(k)
    if f == c:
        return sorted_values[int(k)]
    return int(sorted_values[f] * (c - k) + sorted_values[c] * (k - f))


def analyze_corpus(
    corpus_dir: Path,
    *,
    near_dup_hamming: int = 6,
    max_files: int = 5000,
) -> CorpusAnalyticsReport:
    """Analyze all regular files in *corpus_dir* and produce a report."""
    if not corpus_dir.is_dir():
        raise FileNotFoundError(f"Corpus directory not found: {corpus_dir}")

    seeds: list[SeedMetrics] = []
    total_bytes = 0
    seen: int = 0

    for entry in sorted(corpus_dir.iterdir()):
        if seen >= max_files:
            break
        if entry.is_symlink() or entry.is_dir():
            continue
        if not entry.is_file():
            continue
        seen += 1
        data = entry.read_bytes()
        sha256 = hashlib.sha256(data).hexdigest()
        size = len(data)
        total_bytes += size
        entropy = compute_shannon_entropy(data)
        band = _classify_entropy_band(entropy)
        fmt = detect_seed_format(data)
        shingle_hash = compute_simhash64(data)
        # Efficiency: smaller + more distinct shingles + informative structure
        distinct_shingles = len(set(data[i : i + 4] for i in range(max(0, size - 3)))) if size >= 4 else 0
        size_factor = 1.0 / (1.0 + size / 1024.0)
        distinct_factor = distinct_shingles / max(size, 1)
        structure_factor = 1.0 if band == "structured" else (0.5 if band == "mixed" else 0.2)
        efficiency = size_factor * distinct_factor * structure_factor
        seeds.append(
            SeedMetrics(
                filename=entry.name,
                path=str(entry),
                sha256=sha256,
                size_bytes=size,
                entropy=entropy,
                entropy_band=band,
                format_guess=fmt,
                shingle_hash=shingle_hash,
                efficiency_score=efficiency,
            )
        )

    # Exact duplicates
    sha_counts: Counter[str] = Counter(s.sha256 for s in seeds)
    exact_duplicate_count = sum(c - 1 for c in sha_counts.values() if c > 1)
    unique_sha256_count = len(sha_counts)

    # Near-duplicate clustering: same format_guess and hamming_distance <= near_dup_hamming
    # Group by format first, then cluster within each format group
    format_groups: dict[str, list[SeedMetrics]] = {}
    for s in seeds:
        format_groups.setdefault(s.format_guess, []).append(s)

    keep: list[str] = []
    prune: list[str] = []
    near_dup_clusters = 0

    for _fmt, group in format_groups.items():
        # Cluster within this format group
        assigned: list[list[SeedMetrics]] = []
        for s in group:
            placed = False
            for cluster in assigned:
                if hamming_distance(s.shingle_hash, cluster[0].shingle_hash) <= near_dup_hamming:
                    cluster.append(s)
                    placed = True
                    break
            if not placed:
                assigned.append([s])

        for cluster in assigned:
            if len(cluster) > 1:
                near_dup_clusters += 1
            # Pick smallest seed per cluster
            cluster_sorted = sorted(cluster, key=lambda x: (x.size_bytes, x.filename))
            keep.append(cluster_sorted[0].filename)
            for redundant in cluster_sorted[1:]:
                prune.append(redundant.filename)

    # Exact duplicates: for each SHA-256 with count > 1, keep the first (smallest) and prune the rest
    sha_groups: dict[str, list[SeedMetrics]] = {}
    for s in seeds:
        sha_groups.setdefault(s.sha256, []).append(s)
    for _sha, group in sha_groups.items():
        if len(group) > 1:
            group_sorted = sorted(group, key=lambda x: (x.size_bytes, x.filename))
            # The first is already in keep (as cluster representative or unique)
            for redundant in group_sorted[1:]:
                if redundant.filename not in prune:
                    prune.append(redundant.filename)

    # Ensure keep contains all unique-format exemplars that are not already in a near-dup cluster
    # (singletons are already added as their own cluster representative)

    # Size statistics
    sizes = sorted(s.size_bytes for s in seeds)
    size_min = sizes[0] if sizes else 0
    size_max = sizes[-1] if sizes else 0
    size_p50 = _percentile(sizes, 0.50)
    size_p95 = _percentile(sizes, 0.95)

    # Entropy statistics
    mean_entropy = sum(s.entropy for s in seeds) / len(seeds) if seeds else 0.0
    entropy_bands: dict[str, int] = {"structured": 0, "mixed": 0, "random": 0}
    for s in seeds:
        entropy_bands[s.entropy_band] += 1

    # Format histogram
    format_histogram: dict[str, int] = {}
    for s in seeds:
        format_histogram[s.format_guess] = format_histogram.get(s.format_guess, 0) + 1

    return CorpusAnalyticsReport(
        corpus_dir=str(corpus_dir),
        total_files=len(seeds),
        total_bytes=total_bytes,
        unique_sha256_count=unique_sha256_count,
        exact_duplicate_count=exact_duplicate_count,
        near_duplicate_clusters=near_dup_clusters,
        size_min=size_min,
        size_p50=size_p50,
        size_p95=size_p95,
        size_max=size_max,
        mean_entropy=mean_entropy,
        entropy_bands=entropy_bands,
        format_histogram=format_histogram,
        recommended_keep=keep,
        recommended_prune=prune,
        seeds=seeds,
    )


def distill_corpus(
    corpus_dir: Path,
    out_dir: Path,
    *,
    near_dup_hamming: int = 6,
) -> CorpusAnalyticsReport:
    """Analyze *corpus_dir* and copy only recommended-keep seeds into *out_dir*."""
    report = analyze_corpus(corpus_dir, near_dup_hamming=near_dup_hamming)
    out_dir.mkdir(parents=True, exist_ok=True)
    for s in report.seeds:
        if s.filename in report.recommended_keep:
            shutil.copy2(s.path, out_dir / s.filename)
    return report
