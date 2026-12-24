from __future__ import annotations

from pathlib import Path
from typing import Any

from fuzzer_llm.export.directed_export import write_directed_bundle
from fuzzer_llm.ingestion.directed_distance import compute_callgraph_distances, rank_by_distance


def export_directed_artifacts(
    symbols: list[Any],
    target_ids: set[str],
    out_dir: Path,
    *,
    top_n: int = 20,
) -> dict[str, Any]:
    """Build (caller, callee) edges from symbol callee_names, compute BFS distances, and export files."""
    target_id_map: dict[str, Any] = {sym.target_id: sym for sym in symbols}
    edges: list[tuple[str, str]] = []

    for sym in symbols:
        for callee_name in sym.callee_names:
            callee_sym = target_id_map.get(callee_name)
            if callee_sym is None:
                continue
            edges.append((sym.target_id, callee_sym.target_id))

    distances = compute_callgraph_distances(edges, target_ids)
    cfg_path, json_path = write_directed_bundle(distances, out_dir)

    return {
        "distance_cfg": str(cfg_path),
        "libafl_targets": str(json_path),
        "node_count": len(distances),
        "top_nodes": rank_by_distance(distances, top_n=top_n),
    }
