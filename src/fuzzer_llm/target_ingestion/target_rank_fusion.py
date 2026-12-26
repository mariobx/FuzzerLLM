"""M670: Multi-Signal Reciprocal Rank Fusion (RRF) Target Prioritizer.

Pure stdlib, 100% offline, ZERO code execution. Combines ranked target lists
from sink reachability, blast radius, and parser boundary signals into a
unified prioritized ranking via Reciprocal Rank Fusion.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from fuzzer_llm.target_ingestion.blast_radius import (
    score_repo_blast_radius,
)
from fuzzer_llm.target_ingestion.sink_reachability import (
    SinkReachabilityEntry,
    scan_repo_sink_reachability,
)

_MAX_TOP_K = 500


@dataclass(frozen=True)
class FusedTargetRank:
    """A single fused target with its RRF score and contributing signals."""

    rank: int
    target_key: str
    file_path: str
    function_name: str
    language: str
    rrf_score: float
    signal_ranks: dict[str, int]
    reasons: tuple[str, ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "rank": self.rank,
            "target_key": self.target_key,
            "file_path": self.file_path,
            "function_name": self.function_name,
            "language": self.language,
            "rrf_score": self.rrf_score,
            "signal_ranks": dict(self.signal_ranks),
            "reasons": list(self.reasons),
        }


@dataclass(frozen=True)
class TargetRankFusionReport:
    """Aggregated report from multi-signal RRF target fusion."""

    repo_dir: str
    files_scanned: int
    signals_used: tuple[str, ...]
    rrf_k: int
    ranked_targets: tuple[FusedTargetRank, ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "repo_dir": self.repo_dir,
            "files_scanned": self.files_scanned,
            "signals_used": list(self.signals_used),
            "rrf_k": self.rrf_k,
            "ranked_targets": [t.to_dict() for t in self.ranked_targets],
        }


def fuse_ranked_lists(
    signal_lists: dict[str, list[str]],
    *,
    rrf_k: int = 60,
    top_k: int = 25,
) -> list[tuple[str, float, dict[str, int]]]:
    """Pure Reciprocal Rank Fusion over multiple ranked item lists.

    For each signal list, each unique item at 1-indexed rank ``r`` receives
    ``1.0 / (max(1, rrf_k) + r)``. Scores are summed across all signals,
    sorted descending by total RRF score with ties broken lexicographically
    by item key, then truncated to ``max(1, min(top_k, 500))`` items.

    Returns a list of ``(item_key, fused_score, signal_ranks)`` tuples.
    """
    k = max(1, rrf_k)
    cap = max(1, min(top_k, _MAX_TOP_K))

    scores: dict[str, float] = {}
    ranks: dict[str, dict[str, int]] = {}

    for signal_name, items in signal_lists.items():
        seen: set[str] = set()
        for r, item in enumerate(items, start=1):
            if item in seen:
                continue
            seen.add(item)
            scores[item] = scores.get(item, 0.0) + 1.0 / (k + r)
            ranks.setdefault(item, {})[signal_name] = r

    sorted_items = sorted(scores.keys(), key=lambda i: (-scores[i], i))
    result: list[tuple[str, float, dict[str, int]]] = []
    for item in sorted_items[:cap]:
        result.append((item, scores[item], ranks[item]))
    return result


def _build_reasons(
    target_key: str,
    signal_ranks: dict[str, int],
    sink_by_key: dict[str, SinkReachabilityEntry],
) -> tuple[str, ...]:
    """Build human-readable concise reasons for a fused target."""
    reasons: list[str] = []
    entry = sink_by_key.get(target_key)
    if entry is not None:
        if "sink_reachability" in signal_ranks:
            hops = entry.hops_to_sink
            sinks_str = ",".join(entry.direct_sinks[:3]) if entry.direct_sinks else "none"
            reasons.append(
                f"sink rank #{signal_ranks['sink_reachability']} "
                f"(hops={hops}, sinks={sinks_str})"
            )
        if "parser_boundary" in signal_ranks and entry.is_parser_boundary:
            reasons.append("parser boundary function")
    if "blast_radius" in signal_ranks:
        reasons.append(f"blast rank #{signal_ranks['blast_radius']}")
    return tuple(reasons)


def fuse_repo_target_ranks(
    repo_dir: Path,
    *,
    max_files: int = 200,
    top_k: int = 25,
    rrf_k: int = 60,
) -> TargetRankFusionReport:
    """Run sink reachability and blast radius scans, then fuse via RRF.

    Builds three complementary ranked lists over candidate targets:

    1. ``sink_reachability`` -- functions ordered by composite score.
    2. ``blast_radius`` -- candidates ordered by parent module blast score.
    3. ``parser_boundary`` -- parser/deserialization boundary functions.

    Returns a :class:`TargetRankFusionReport` with fused rankings.
    """
    sink_report = scan_repo_sink_reachability(
        repo_dir, max_files=max_files, top_k=200,
    )
    blast_report = score_repo_blast_radius(
        repo_dir, max_files=max_files, top_k=200,
    )

    # Index sink entries by target key for fast lookup.
    sink_by_key: dict[str, SinkReachabilityEntry] = {}
    for entry in sink_report.ranked_targets:
        key = f"{entry.file_path}::{entry.function_name}"
        sink_by_key[key] = entry

    blast_entries = {e.module_path: e for e in blast_report.ranked_modules}

    # --- Signal 1: sink reachability ranked by composite score ---------------
    sink_list: list[str] = []
    for entry in sorted(
        sink_report.ranked_targets, key=lambda e: -e.composite_score,
    ):
        sink_list.append(f"{entry.file_path}::{entry.function_name}")

    # --- Signal 2: blast radius -- order candidates by module blast score ----
    blast_list: list[str] = []
    for entry in sorted(
        blast_report.ranked_modules, key=lambda e: -e.blast_score,
    ):
        if "parser_deser" in entry.boundary_tags or "network" in entry.boundary_tags:
            blast_list.append(f"{entry.module_path}::<module>")
        else:
            blast_list.append(entry.module_path)

    # --- Signal 3: parser boundary functions ---------------------------------
    parser_list: list[str] = []
    for entry in sorted(
        sink_report.ranked_targets, key=lambda e: -e.composite_score,
    ):
        is_parser = entry.is_parser_boundary
        if not is_parser:
            mod_entry = blast_entries.get(entry.file_path)
            if mod_entry is not None:
                is_parser = bool(
                    {"parser_deser", "network"} & set(mod_entry.boundary_tags)
                )
        if is_parser:
            parser_list.append(f"{entry.file_path}::{entry.function_name}")

    signal_lists: dict[str, list[str]] = {
        "sink_reachability": sink_list,
        "blast_radius": blast_list,
        "parser_boundary": parser_list,
    }

    fused = fuse_ranked_lists(signal_lists, rrf_k=rrf_k, top_k=top_k)

    ranked_targets: list[FusedTargetRank] = []
    for rank_idx, (target_key, score, sig_ranks) in enumerate(fused, start=1):
        parts = target_key.rsplit("::", 1)
        file_path = parts[0] if len(parts) == 2 else target_key
        function_name = parts[1] if len(parts) == 2 else ""

        # Determine language from the sink index or default.
        lang = "unknown"
        sink_entry = sink_by_key.get(target_key)
        if sink_entry is not None:
            lang = sink_entry.language

        reasons = _build_reasons(target_key, sig_ranks, sink_by_key)

        ranked_targets.append(FusedTargetRank(
            rank=rank_idx,
            target_key=target_key,
            file_path=file_path,
            function_name=function_name,
            language=lang,
            rrf_score=round(score, 6),
            signal_ranks=dict(sig_ranks),
            reasons=reasons,
        ))

    signals_used = tuple(signal_lists.keys())
    files_scanned = max(sink_report.files_scanned, blast_report.files_scanned)

    return TargetRankFusionReport(
        repo_dir=str(repo_dir),
        files_scanned=files_scanned,
        signals_used=signals_used,
        rrf_k=rrf_k,
        ranked_targets=tuple(ranked_targets),
    )