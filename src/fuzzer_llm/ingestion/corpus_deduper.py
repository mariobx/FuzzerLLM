"""Static seed corpus deduplicator and minimizer.

Provides pure static utilities to deduplicate a corpus of seed entries by
exact byte content and near-duplicate structural similarity, then minimize the
resulting set while respecting byte and count budgets.
"""
from __future__ import annotations

import hashlib
from typing import Any


def _raw_bytes(entry: dict[str, Any]) -> bytes:
    """Return the raw bytes backing a seed entry."""
    content_hex = entry.get("content_hex")
    if content_hex:
        return bytes.fromhex(content_hex)
    content_utf8 = entry.get("content_utf8") or ""
    return content_utf8.encode("utf-8")


def _shingles(data: bytes) -> set[bytes]:
    """Return the set of 3-byte shingles for ``data``."""
    if len(data) < 3:
        return {data}
    return {data[i:i + 3] for i in range(len(data) - 2)}


def _jaccard(a: set[bytes], b: set[bytes]) -> float:
    """Return the Jaccard similarity between two shingle sets."""
    if not a and not b:
        return 1.0
    intersection = len(a & b)
    union = len(a | b)
    if union == 0:
        return 0.0
    return intersection / union


def dedupe_and_minimize_seeds(
    seeds: list[dict[str, Any]],
    *,
    max_bytes: int = 8192,
    similarity_threshold: float = 0.85,
    max_seeds: int = 16,
) -> list[dict[str, Any]]:
    """Deduplicate and minimize a list of seed entries.

    Performs exact SHA-256 deduplication, skips near-duplicates using 3-byte
    shingle Jaccard similarity, and returns a compact, diverse set bounded by
    ``max_bytes`` cumulative size and ``max_seeds`` count.
    """
    kept: list[dict[str, Any]] = []
    kept_shingles: list[set[bytes]] = []
    kept_bytes: list[bytes] = []
    used_bytes = 0

    for entry in seeds:
        raw = _raw_bytes(entry)
        digest = hashlib.sha256(raw).hexdigest()

        if any(existing["sha256"] == digest for existing in kept):
            existing = next(
                e for e in kept if e["sha256"] == digest
            )
            if len(raw) < len(_raw_bytes(existing)):
                kept.remove(existing)
                kept_shingles.remove(existing["shingles"])
                kept_bytes.remove(existing["raw"])
                used_bytes -= len(existing["raw"])
            else:
                continue

        shingles = _shingles(raw)
        if any(
            _jaccard(shingles, existing_shingles) >= similarity_threshold
            for existing_shingles in kept_shingles
        ):
            continue

        if len(kept) >= max_seeds or used_bytes + len(raw) > max_bytes:
            continue

        kept.append(
            {
                **entry,
                "sha256": digest,
                "shingles": shingles,
                "raw": raw,
            }
        )
        kept_shingles.append(shingles)
        kept_bytes.append(raw)
        used_bytes += len(raw)

    kept.sort(key=lambda e: (len(_raw_bytes(e)), e.get("name", "")))
    return kept


def corpus_stats(seeds: list[dict[str, Any]]) -> dict[str, int]:
    """Return aggregate statistics for a list of seed entries."""
    sizes = [len(_raw_bytes(entry)) for entry in seeds]
    if not sizes:
        return {
            "count": 0,
            "total_bytes": 0,
            "max_seed_bytes": 0,
            "min_seed_bytes": 0,
        }
    total = sum(sizes)
    return {
        "count": len(sizes),
        "total_bytes": total,
        "max_seed_bytes": max(sizes),
        "min_seed_bytes": min(sizes),
    }
