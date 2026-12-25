"""Corpus entropy, size-distribution & diversity profiler.

Pure-stdlib, fully static/offline profiling of a fuzzing corpus directory to
diagnose speed/diversity bottlenecks such as oversized seeds, low-entropy
padding, duplicate byte clusters, and missing ASCII/binary byte coverage.
"""

from __future__ import annotations

import hashlib
import math
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

__all__ = [
    "CorpusProfileReport",
    "shannon_entropy_bytes",
    "profile_corpus_directory",
]

_MAGIC_PREFIX_THRESHOLD = 16
_MAX_MAGIC_PREFIX_LENGTH = 4
_DEFAULT_OVERSIZE_THRESHOLD = 65536
_DEFAULT_MAX_SEEDS = 5000


def shannon_entropy_bytes(data: bytes) -> float:
    """Return the exact Shannon entropy of ``data`` in bits per byte.

    Returns ``0.0`` for empty or byte-constant input and ``8.0`` for a uniform
    distribution over all 256 byte values.
    """

    if not data:
        return 0.0

    counts: Counter[int] = Counter(data)
    total = sum(counts.values())
    entropy = 0.0
    for count in counts.values():
        p = count / total
        if p > 0.0:
            entropy -= p * math.log2(p)
    return entropy


def _magic_prefix_family(data: bytes) -> str | None:
    """Return a normalized magic-header family key for ``data``.

    Only the leading printable ASCII / hex region is considered. Returns ``None``
    when the data does not begin with a recognizable ASCII/hex header.
    """

    if not data:
        return None

    prefix = bytearray()
    for byte in data:
        if 0x20 <= byte <= 0x7E:
            prefix.append(byte)
            if len(prefix) >= _MAX_MAGIC_PREFIX_LENGTH:
                break
        else:
            break

    if not prefix:
        return None

    return prefix.decode("ascii", errors="ignore")


@dataclass
class CorpusProfileReport:
    """Aggregated profiling results for a fuzzing corpus directory."""

    corpus_dir: str
    seed_count: int = 0
    total_bytes: int = 0
    min_bytes: int = 0
    p50_bytes: int = 0
    p90_bytes: int = 0
    p99_bytes: int = 0
    max_bytes: int = 0
    mean_shannon_entropy: float = 0.0
    distinct_byte_values_seen: int = 0
    byte_space_coverage_pct: float = 0.0
    oversized_seed_count: int = 0
    empty_seed_count: int = 0
    duplicate_sha256_count: int = 0
    magic_prefixes: dict[str, int] = field(default_factory=dict)
    health_warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation of the report."""

        return {
            "corpus_dir": self.corpus_dir,
            "seed_count": self.seed_count,
            "total_bytes": self.total_bytes,
            "min_bytes": self.min_bytes,
            "p50_bytes": self.p50_bytes,
            "p90_bytes": self.p90_bytes,
            "p99_bytes": self.p99_bytes,
            "max_bytes": self.max_bytes,
            "mean_shannon_entropy": round(self.mean_shannon_entropy, 6),
            "distinct_byte_values_seen": self.distinct_byte_values_seen,
            "byte_space_coverage_pct": round(self.byte_space_coverage_pct, 6),
            "oversized_seed_count": self.oversized_seed_count,
            "empty_seed_count": self.empty_seed_count,
            "duplicate_sha256_count": self.duplicate_sha256_count,
            "magic_prefixes": dict(sorted(self.magic_prefixes.items())),
            "health_warnings": list(self.health_warnings),
        }

    def to_markdown(self) -> str:
        """Return a human-readable Markdown rendering of the report."""

        lines: list[str] = ["# Corpus Profile Report", ""]
        lines.append(f"- **Corpus directory:** `{self.corpus_dir}`")
        lines.append(f"- **Seed count:** {self.seed_count}")
        lines.append(f"- **Total bytes:** {self.total_bytes:,}")
        lines.append(
            f"- **Size (min/median/p50/p90/p99/max):** "
            f"{self.min_bytes} / {self.p50_bytes} / {self.p90_bytes} / "
            f"{self.p99_bytes} / {self.max_bytes}",
        )
        lines.append(
            f"- **Mean Shannon entropy:** {self.mean_shannon_entropy:.4f} bits/byte",
        )
        lines.append(
            f"- **Distinct byte values:** {self.distinct_byte_values_seen}/256 "
            f"({self.byte_space_coverage_pct:.2f}% coverage)",
        )
        lines.append(f"- **Oversized seeds:** {self.oversized_seed_count}")
        lines.append(f"- **Empty seeds:** {self.empty_seed_count}")
        lines.append(f"- **Duplicate seeds (SHA-256):** {self.duplicate_sha256_count}")
        if self.magic_prefixes:
            magic_lines = ", ".join(
                f"`{prefix}` ({count})" for prefix, count in self.magic_prefixes.items()
            )
            lines.append(f"- **Magic prefixes:** {magic_lines}")
        else:
            lines.append("- **Magic prefixes:** none detected")
        lines.append("")
        if self.health_warnings:
            lines.append("## Health Warnings")
            lines.append("")
            for warning in self.health_warnings:
                lines.append(f"- {warning}")
            lines.append("")
        return "\n".join(lines)


def _percentile(sorted_sizes: list[int], percentile: float) -> int:
    """Return the ``percentile`` (0-100) of an already-sorted size list."""

    if not sorted_sizes:
        return 0

    if percentile <= 0:
        return sorted_sizes[0]

    if percentile >= 100:
        return sorted_sizes[-1]

    rank = (percentile / 100.0) * (len(sorted_sizes) - 1)
    lower = int(math.floor(rank))
    upper = int(math.ceil(rank))
    if lower == upper:
        return sorted_sizes[lower]

    weight = rank - lower
    return int(round(sorted_sizes[lower] * (1.0 - weight) + sorted_sizes[upper] * weight))


def profile_corpus_directory(
    corpus_dir: Path,
    *,
    oversize_threshold_bytes: int = _DEFAULT_OVERSIZE_THRESHOLD,
    max_seeds: int = _DEFAULT_MAX_SEEDS,
) -> CorpusProfileReport:
    """Profile every seed file under ``corpus_dir`` and return a report.

    Raises:
        FileNotFoundError: if ``corpus_dir`` does not exist.
    """

    if not corpus_dir.exists():
        raise FileNotFoundError(f"Corpus directory not found: {corpus_dir}")

    report = CorpusProfileReport(corpus_dir=str(corpus_dir))
    sizes: list[int] = []
    entropy_sum = 0.0
    byte_histogram = Counter[int]()
    sha256_counts: Counter[str] = Counter()
    magic_counter: Counter[str] = Counter()
    empty_count = 0
    oversized_count = 0
    processed = 0

    for entry in sorted(corpus_dir.rglob("*")):
        if not entry.is_file():
            continue

        if processed >= max_seeds:
            break

        processed += 1
        data = entry.read_bytes()
        size = len(data)
        sizes.append(size)
        report.total_bytes += size

        entropy = shannon_entropy_bytes(data)
        entropy_sum += entropy

        byte_histogram.update(data)

        digest = hashlib.sha256(data).hexdigest()
        sha256_counts[digest] += 1

        family = _magic_prefix_family(data)
        if family is not None:
            magic_counter[family] += 1

        if size == 0:
            empty_count += 1
        elif size > oversize_threshold_bytes:
            oversized_count += 1

    report.seed_count = processed
    report.mean_shannon_entropy = entropy_sum / processed if processed else 0.0
    report.empty_seed_count = empty_count
    report.oversized_seed_count = oversized_count

    if sizes:
        sorted_sizes = sorted(sizes)
        report.min_bytes = sorted_sizes[0]
        report.p50_bytes = _percentile(sorted_sizes, 50.0)
        report.p90_bytes = _percentile(sorted_sizes, 90.0)
        report.p99_bytes = _percentile(sorted_sizes, 99.0)
        report.max_bytes = sorted_sizes[-1]

    report.distinct_byte_values_seen = len(byte_histogram)
    report.byte_space_coverage_pct = (
        len(byte_histogram) / 256.0 * 100.0
    )

    report.duplicate_sha256_count = sum(
        count - 1 for count in sha256_counts.values() if count > 1
    )

    report.magic_prefixes = {
        family: count
        for family, count in magic_counter.most_common(4)
    }

    _apply_health_warnings(report)
    return report


def _apply_health_warnings(report: CorpusProfileReport) -> None:
    """Populate ``report.health_warnings`` with actionable diagnostics."""

    warnings: list[str] = []

    if report.seed_count == 0:
        warnings.append("Corpus is empty")
        report.health_warnings = warnings
        return

    if report.oversized_seed_count > 0:
        warnings.append(
            f"Oversized seeds (>64KiB) slow exec/s ({report.oversized_seed_count} found)",
        )

    if report.empty_seed_count > 0:
        warnings.append(f"Empty seeds detected ({report.empty_seed_count} found)")

    if report.duplicate_sha256_count > 0:
        warnings.append(
            "Duplicate seeds detected — run fuzzerllm minimize-corpus",
        )

    if report.byte_space_coverage_pct < 25.0:
        warnings.append(
            "Low byte-space diversity (<25% of 0x00..0xFF seen)",
        )

    if report.mean_shannon_entropy < 1.0:
        warnings.append(
            "Very low mean entropy — corpus may be dominated by padding",
        )

    report.health_warnings = warnings
