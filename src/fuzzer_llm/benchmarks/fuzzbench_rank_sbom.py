from __future__ import annotations

import hashlib
import math
from pathlib import Path
from typing import Any

MAX_ENGINES = 64
MAX_TRIALS = 1_000
MAX_CORPUS_FILES = 10_000
SCHEMA_VERSION = "1.0"


def rank_engines_friedman(engine_scores: dict[str, list[float]]) -> dict[str, Any]:
    """
    Performs non-parametric Friedman test ranking for multiple fuzzing engines.
    Calculates mean ranks, mean scores, chi2 statistic, and pairwise comparisons.
    """
    result_template = {
        "engines": [],
        "friedman_chi2": 0.0,
        "trials_used": 0,
        "pairwise": {},
    }

    if not isinstance(engine_scores, dict) or not engine_scores:
        return result_template

    # Sanitize and cap engine count
    sorted_engine_names = sorted(engine_scores.keys())[:MAX_ENGINES]
    cleaned: dict[str, list[float]] = {}

    for name in sorted_engine_names:
        scores = engine_scores[name]
        if not isinstance(scores, list):
            continue
        # Keep only finite real numbers and cap at MAX_TRIALS
        valid_scores = [
            float(s) for s in scores
            if isinstance(s, (int, float)) and math.isfinite(float(s))
        ][:MAX_TRIALS]
        if valid_scores:
            cleaned[name] = valid_scores

    if not cleaned:
        return result_template

    # Use the minimum number of trials available across all engines
    trials_used = min((len(v) for v in cleaned.values()), default=0)
    if trials_used == 0:
        return result_template

    engine_names = sorted(cleaned.keys())
    k = len(engine_names)
    n = trials_used

    # Prepare rank accumulation
    sum_ranks: dict[str, float] = {name: 0.0 for name in engine_names}
    sum_scores: dict[str, float] = {name: 0.0 for name in engine_names}
    pairwise: dict[str, dict[str, dict[str, int]]] = {
        a: {b: {"wins": 0, "ties": 0, "losses": 0} for b in engine_names if a != b}
        for a in engine_names
    }

    for t in range(n):
        # Collect scores for this specific trial
        trial_data: list[tuple[str, float]] = []
        for name in engine_names:
            trial_data.append((name, cleaned[name][t]))

        # Sort descending: best score = rank 1
        # Using stable sort on score descending
        trial_data.sort(key=lambda x: x[1], reverse=True)

        # Handle ties using midranks
        i = 0
        while i < len(trial_data):
            j = i
            while j < len(trial_data) - 1 and trial_data[j + 1][1] == trial_data[i][1]:
                j += 1

            # Ranks are 1-indexed. If i=0, j=0, rank is 1.
            # Average rank for ties: sum of positions / count
            # Positions are [i+1, ..., j+1]
            avg_rank = (i + 1 + j + 1) / 2.0

            for idx in range(i, j + 1):
                name, score = trial_data[idx]
                sum_ranks[name] += avg_rank
                sum_scores[name] += score
            i = j + 1

        # Pairwise comparison for this trial
        for idx_a in range(len(trial_data)):
            for idx_b in range(len(trial_data)):
                if idx_a == idx_b:
                    continue
                name_a, score_a = trial_data[idx_a]
                name_b, score_b = trial_data[idx_b]

                if score_a > score_b:
                    pairwise[name_a][name_b]["wins"] += 1
                elif score_a < score_b:
                    pairwise[name_a][name_b]["losses"] += 1
                else:
                    pairwise[name_a][name_b]["ties"] += 1

    # Calculate statistics
    final_stats: list[dict[str, Any]] = []
    mean_ranks_list: list[float] = []

    for name in engine_names:
        m_rank = round(sum_ranks[name] / n, 4)
        m_score = round(sum_scores[name] / n, 4)
        mean_ranks_list.append(m_rank)
        final_stats.append({
            "name": name,
            "mean_rank": m_rank,
            "mean_score": m_score
        })

    # Friedman chi2 formula
    chi2 = 0.0
    if k >= 2 and n >= 1:
        # sum((r - (k+1)/2)^2)
        sum_sq_diff = sum((r - (k + 1) / 2.0) ** 2 for r in mean_ranks_list)
        chi2 = (12.0 * n / (k * (k + 1.0))) * sum_sq_diff
        chi2 = round(chi2, 4)

    # Deterministic sort of engines: (mean_rank, engine_name)
    final_stats.sort(key=lambda x: (x["mean_rank"], x["name"]))

    return {
        "engines": [s["name"] for s in final_stats],
        "engine_details": final_stats,
        "friedman_chi2": chi2,
        "trials_used": trials_used,
        "pairwise": pairwise,
    }


def build_corpus_sbom(
    corpus_dir: Path,
    *,
    campaign_id: str = "offline",
    max_files: int = MAX_CORPUS_FILES
) -> dict[str, Any]:
    """
    Generates a deterministic SBOM for a corpus directory.
    Includes file paths, sizes, and SHA-256 hashes.
    """
    try:
        root = Path(corpus_dir).resolve()
    except (OSError, ValueError):
        return {}

    if not root.is_dir():
        return {}

    entries: list[dict[str, Any]] = []
    total_bytes = 0
    limit = max(1, min(max_files, MAX_CORPUS_FILES))

    # Collect files
    files_to_process: list[Path] = []
    for p in root.rglob("*"):
        # Prevent path traversal: ensure resolved path is within root
        try:
            if not p.resolve().is_relative_to(root):
                continue
        except (OSError, ValueError):
            continue

        if p.is_file() and not p.is_symlink():
            files_to_process.append(p)

    # Sort files by relative path to ensure deterministic processing
    files_to_process.sort(key=lambda x: x.relative_to(root).as_posix())
    files_to_process = files_to_process[:limit]

    digest_payload_parts: list[str] = []

    for p in files_to_process:
        rel_path = p.relative_to(root).as_posix()
        size = p.stat().st_size
        
        sha256_hash = hashlib.sha256()
        try:
            with p.open("rb") as f:
                while chunk := f.read(65536):
                    sha256_hash.update(chunk)
            file_sha = sha256_hash.hexdigest()
        except OSError:
            continue

        entries.append({
            "rel_path": rel_path,
            "size_bytes": size,
            "sha256": file_sha
        })
        total_bytes += size
        # Prepare part for corpus_digest: "rel_path:size_bytes:sha256\n"
        digest_payload_parts.append(f"{rel_path}:{size}:{file_sha}\n")

    # Compute final corpus digest
    corpus_digest_raw = "".join(digest_payload_parts).encode("utf-8")
    corpus_digest = hashlib.sha256(corpus_digest_raw).hexdigest()

    return {
        "schema_version": SCHEMA_VERSION,
        "campaign_id": str(campaign_id),
        "total_files": len(entries),
        "total_bytes": total_bytes,
        "corpus_digest": corpus_digest,
        "entries": entries,
    }