"""Dual-mode corpus minimizer: offline SimHash distillation and bwrap-sandboxed libFuzzer -merge=1."""

from __future__ import annotations

import hashlib
import re
import shutil
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

__all__ = [
    "CorpusMinimizeStats",
    "minimize_corpus_offline",
    "minimize_corpus_in_bwrap",
]


@dataclass
class CorpusMinimizeStats:
    """Statistics for a corpus minimization run."""

    mode: Literal["offline_simhash", "bwrap_libfuzzer_merge"]
    input_dir: str
    output_dir: str
    seeds_before: int
    seeds_after: int
    bytes_before: int
    bytes_after: int
    seed_reduction_pct: float
    byte_reduction_pct: float
    features_retained: int = 0
    elapsed_secs: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "input_dir": self.input_dir,
            "output_dir": self.output_dir,
            "seeds_before": self.seeds_before,
            "seeds_after": self.seeds_after,
            "bytes_before": self.bytes_before,
            "bytes_after": self.bytes_after,
            "seed_reduction_pct": self.seed_reduction_pct,
            "byte_reduction_pct": self.byte_reduction_pct,
            "features_retained": self.features_retained,
            "elapsed_secs": self.elapsed_secs,
        }

    def to_markdown(self) -> str:
        lines = [
            "# Corpus Minimization Report",
            "",
            f"- **Mode:** `{self.mode}`",
            f"- **Input dir:** `{self.input_dir}`",
            f"- **Output dir:** `{self.output_dir}`",
            f"- **Seeds before:** {self.seeds_before}",
            f"- **Seeds after:** {self.seeds_after}",
            f"- **Bytes before:** {self.bytes_before}",
            f"- **Bytes after:** {self.bytes_after}",
            f"- **Seed reduction:** {self.seed_reduction_pct:.2f}%",
            f"- **Byte reduction:** {self.byte_reduction_pct:.2f}%",
            f"- **Features retained:** {self.features_retained}",
            f"- **Elapsed:** {self.elapsed_secs:.3f}s",
            "",
        ]
        return "\n".join(lines)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _simhash_64(data: bytes) -> int:
    """Compute a 64-bit SimHash fingerprint from byte 2-grams."""
    v = [0] * 64
    n = len(data)
    if n < 2:
        for i in range(n):
            b = data[i]
            for bit in range(64):
                if b & (1 << bit):
                    v[bit] += 1
                else:
                    v[bit] -= 1
    else:
        for i in range(n - 1):
            gram = (data[i] << 8) | data[i + 1]
            for bit in range(64):
                if gram & (1 << bit):
                    v[bit] += 1
                else:
                    v[bit] -= 1
    h = 0
    for bit in range(64):
        if v[bit] > 0:
            h |= 1 << bit
    return h


def _hamming(a: int, b: int) -> int:
    return bin(a ^ b).count("1")


def _diversity_score(data: bytes) -> int:
    """Distinct byte + 2-gram diversity count."""
    distinct_bytes = len(set(data))
    n = len(data)
    if n >= 2:
        distinct_grams = len({(data[i] << 8) | data[i + 1] for i in range(n - 1)})
    else:
        distinct_grams = 0
    return distinct_bytes + distinct_grams


def _list_seeds(directory: Path) -> list[Path]:
    """Return sorted list of regular files in directory (non-recursive)."""
    if not directory.is_dir():
        return []
    return sorted(p for p in directory.iterdir() if p.is_file())


def _total_bytes(paths: list[Path]) -> int:
    return sum(p.stat().st_size for p in paths)


def minimize_corpus_offline(
    input_dir: Path,
    output_dir: Path,
    *,
    hamming_threshold: int = 4,
    max_seed_bytes: int = 1048576,
) -> CorpusMinimizeStats:
    """Zero-execution offline distillation: deduplicate exact SHA256 and near-duplicate SimHash buckets.

    Keeps the smallest representative seed per equivalence class, weighted by distinct byte/2-gram diversity.
    Never mutates the input corpus.
    """
    t0 = time.monotonic()

    input_dir = Path(input_dir)
    output_dir = Path(output_dir)

    if not input_dir.is_dir():
        raise FileNotFoundError(f"Input corpus directory not found: {input_dir}")

    output_dir.mkdir(parents=True, exist_ok=True)

    seeds = _list_seeds(input_dir)
    seeds_before = len(seeds)
    bytes_before = _total_bytes(seeds)

    # Phase 1: exact SHA256 deduplication
    sha_map: dict[str, Path] = {}
    for p in seeds:
        data = p.read_bytes()
        if len(data) > max_seed_bytes:
            continue
        digest = _sha256(data)
        if digest not in sha_map:
            sha_map[digest] = p
        else:
            existing = sha_map[digest]
            if len(data) < existing.stat().st_size:
                sha_map[digest] = p

    # Phase 2: SimHash near-duplicate clustering
    # Group by SimHash, then within each group, cluster by hamming distance
    simhash_groups: dict[int, list[Path]] = {}
    for _digest, p in sha_map.items():
        data = p.read_bytes()
        sh = _simhash_64(data)
        simhash_groups.setdefault(sh, []).append(p)

    # For each SimHash group, find representatives using hamming threshold
    representatives: list[Path] = []
    for _sh, group in simhash_groups.items():
        # Sort by size ascending, then by diversity descending
        group_sorted = sorted(
            group,
            key=lambda p: (p.stat().st_size, -_diversity_score(p.read_bytes())),
        )
        cluster_reps: list[Path] = []
        for p in group_sorted:
            data = p.read_bytes()
            sh_p = _simhash_64(data)
            is_near_dup = False
            for rep in cluster_reps:
                rep_data = rep.read_bytes()
                sh_rep = _simhash_64(rep_data)
                if _hamming(sh_p, sh_rep) <= hamming_threshold:
                    is_near_dup = True
                    break
            if not is_near_dup:
                cluster_reps.append(p)
        representatives.extend(cluster_reps)

    # Copy representatives to output_dir
    seeds_after = 0
    bytes_after = 0
    for p in representatives:
        data = p.read_bytes()
        dest = output_dir / p.name
        shutil.copy2(p, dest)
        seeds_after += 1
        bytes_after += len(data)

    seed_reduction_pct = (
        (seeds_before - seeds_after) / seeds_before * 100.0 if seeds_before > 0 else 0.0
    )
    byte_reduction_pct = (
        (bytes_before - bytes_after) / bytes_before * 100.0 if bytes_before > 0 else 0.0
    )

    elapsed = time.monotonic() - t0

    return CorpusMinimizeStats(
        mode="offline_simhash",
        input_dir=str(input_dir),
        output_dir=str(output_dir),
        seeds_before=seeds_before,
        seeds_after=seeds_after,
        bytes_before=bytes_before,
        bytes_after=bytes_after,
        seed_reduction_pct=seed_reduction_pct,
        byte_reduction_pct=byte_reduction_pct,
        features_retained=seeds_after,
        elapsed_secs=elapsed,
    )


def minimize_corpus_in_bwrap(
    binary_path: Path,
    input_dir: Path,
    output_dir: Path,
    *,
    timeout_secs: float = 30.0,
    dangerously_execute_created_code: bool = False,
) -> CorpusMinimizeStats:
    """Live bwrap-sandboxed libFuzzer -merge=1 minimization.

    Strictly gated by `dangerously_execute_created_code=True`.
    Runs the compiled libFuzzer binary with `-merge=1 /out_corpus /in_corpus`
    inside a zero-network bwrap sandbox.
    """
    if not dangerously_execute_created_code:
        raise PermissionError(
            "minimize_corpus_in_bwrap requires dangerously_execute_created_code=True"
        )

    t0 = time.monotonic()

    binary_path = Path(binary_path)
    input_dir = Path(input_dir)
    output_dir = Path(output_dir)

    if not binary_path.is_file():
        raise FileNotFoundError(f"libFuzzer binary not found: {binary_path}")
    if not input_dir.is_dir():
        raise FileNotFoundError(f"Input corpus directory not found: {input_dir}")

    output_dir.mkdir(parents=True, exist_ok=True)

    seeds = _list_seeds(input_dir)
    seeds_before = len(seeds)
    bytes_before = _total_bytes(seeds)

    bin_dir = str(binary_path.parent)
    in_dir = str(input_dir)
    out_dir = str(output_dir)
    bin_name = binary_path.name

    bwrap_cmd = [
        "bwrap",
        "--unshare-all",
        "--unshare-net",
        "--die-with-parent",
        "--cap-drop", "ALL",
        "--clearenv",
        "--ro-bind", "/usr", "/usr",
        "--ro-bind-try", "/lib", "/lib",
        "--ro-bind-try", "/lib64", "/lib64",
        "--ro-bind-try", "/bin", "/bin",
        "--ro-bind", bin_dir, bin_dir,
        "--ro-bind", in_dir, "/in_corpus",
        "--bind", out_dir, "/out_corpus",
        "--proc", "/proc",
        "--dev", "/dev",
        "--setenv", "ASAN_OPTIONS", "detect_leaks=0:abort_on_error=1",
        "--setenv", "LSAN_OPTIONS", "detect_leaks=0",
        f"{bin_dir}/{bin_name}",
        "-merge=1",
        "/out_corpus",
        "/in_corpus",
    ]

    try:
        result = subprocess.run(
            bwrap_cmd,
            capture_output=True,
            text=True,
            timeout=timeout_secs,
        )
    except subprocess.TimeoutExpired as err:
        raise TimeoutError(
            f"bwrap libFuzzer -merge=1 timed out after {timeout_secs}s"
        ) from err

    if result.returncode != 0:
        stderr = result.stderr.strip()
        raise RuntimeError(
            f"libFuzzer -merge=1 failed (rc={result.returncode}): {stderr}"
        )

    # Parse libFuzzer merge output for edge coverage retention.
    # LibFuzzer prints "MERGE-OUTER: ... edges" (and "cov:" / "ft:") to stderr, not stdout.
    combined = f"{result.stderr}\n{result.stdout}"
    features_retained = 0
    for line in combined.splitlines():
        m = re.search(r"(\d+)\s+(?:edges|new\s+features|features)", line, re.IGNORECASE)
        if m:
            count = int(m.group(1))
            if count > features_retained:
                features_retained = count

    out_seeds = _list_seeds(output_dir)
    seeds_after = len(out_seeds)
    bytes_after = _total_bytes(out_seeds)

    seed_reduction_pct = (
        (seeds_before - seeds_after) / seeds_before * 100.0 if seeds_before > 0 else 0.0
    )
    byte_reduction_pct = (
        (bytes_before - bytes_after) / bytes_before * 100.0 if bytes_before > 0 else 0.0
    )

    elapsed = time.monotonic() - t0

    return CorpusMinimizeStats(
        mode="bwrap_libfuzzer_merge",
        input_dir=str(input_dir),
        output_dir=str(output_dir),
        seeds_before=seeds_before,
        seeds_after=seeds_after,
        bytes_before=bytes_before,
        bytes_after=bytes_after,
        seed_reduction_pct=seed_reduction_pct,
        byte_reduction_pct=byte_reduction_pct,
        features_retained=features_retained,
        elapsed_secs=elapsed,
    )
